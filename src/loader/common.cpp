#include "loader/common.hpp"

#include <algorithm>
#include <map>

#include "analysis/metadata.hpp"
#include "loader/ctr_view.hpp"
#include "loader/gba_view.hpp"
#include "loader/nds_view.hpp"
#include "loader/nx_view.hpp"
#include "util.hpp"

namespace armgame::loader {

using namespace BinaryNinja;

std::vector<AddrRange> subtract_ranges(uint64_t base, uint64_t size,
                                       const std::vector<AddrRange>& occupied) {
  if (size == 0) return {};
  const uint64_t end = (size > UINT64_MAX - base) ? UINT64_MAX : (base + size);
  std::vector<AddrRange> sorted = occupied;
  std::sort(sorted.begin(), sorted.end(),
            [](const AddrRange& a, const AddrRange& b) { return a.start < b.start; });

  std::vector<AddrRange> out;
  uint64_t cur = base;
  for (const auto& r : sorted) {
    if (r.end <= r.start || r.end <= cur) continue;
    if (r.start >= end) break;
    if (r.start > cur) out.push_back({cur, r.start});
    cur = std::max(cur, r.end);
    if (cur >= end) break;
  }
  if (cur < end) out.push_back({cur, end});
  return out;
}

BinaryView* root_view(BinaryView* view) {
  BinaryView* cur = view;
  while (cur && cur->GetParentView()) {
    cur = cur->GetParentView();
  }
  return cur;
}

bool is_bndb_reopen(BinaryView* view) {
  return view && view->GetFile() && view->GetFile()->IsBackedByDatabase(view->GetTypeName());
}

void map_data_region(BinaryView* view, const std::string& region_name, uint64_t va,
                     const uint8_t* data, size_t len, uint32_t flags) {
  if (!view || !data || len == 0) return;
  if (is_bndb_reopen(view)) return;
  auto mm = view->GetMemoryMap();
  if (!mm) return;
  if (mm->GetMemoryRegionInfo(region_name).has_value()) return;
  DataBuffer db(data, len);
  mm->AddDataMemoryRegion(region_name, va, db, flags);
}

void define_mmio_regs(BinaryView* view, const std::vector<armgame::data::MmioReg>& regs) {
  if (!view) return;
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto u64 = Type::IntegerType(8, false);
  auto arr16 = Type::ArrayType(u8, 16);

  for (const auto& r : regs) {
    if (!view->IsValidOffset(r.addr)) continue;
    view->DefineAutoSymbol(new Symbol(DataSymbol, r.name, r.addr));
    Ref<Type> t;
    if (r.type_name) {
      t = view->GetTypeByName(QualifiedName(r.type_name));
    }
    if (!t) {
      switch (r.width) {
        case 1: t = u8; break;
        case 2: t = u16; break;
        case 4: t = u32; break;
        case 8: t = u64; break;
        case 16: t = arr16; break;
        default: t = Type::ArrayType(u8, r.width); break;
      }
    }
    view->DefineDataVariable(r.addr, t);
    if (r.desc && r.desc[0] != '\0') {
      view->SetCommentForAddress(r.addr, r.desc);
    }
  }
}

Ref<Type> define_maybe_demangled(BinaryView* view, BNSymbolType sym_type, const std::string& raw_name,
                                 uint64_t addr, Platform* target_plat, bool create_function) {
  if (!view || raw_name.empty()) return nullptr;
  Platform* plat = target_plat ? target_plat : view->GetDefaultPlatform().GetPtr();

  std::string short_name = raw_name;
  std::string full_name = raw_name;
  Ref<Type> dem_type;

  if (plat && raw_name.size() >= 2 && raw_name[0] == '_' && raw_name[1] == 'Z') {
    if (auto res = DemangleGNU3(plat, raw_name, true)) {
      if (res->name.size() > 0) {
        full_name = res->name.GetString();
        short_name = res->name.back();
        if (res->type && res->type->GetClass() == FunctionTypeClass) {
          const std::string before = res->type->GetStringBeforeName();
          full_name = (before.empty() ? full_name : (before + " " + full_name)) +
                      res->type->GetStringAfterName();
        }
      }
      dem_type = res->type;
    }
  }

  view->DefineAutoSymbol(new Symbol(sym_type, short_name, full_name, raw_name, addr));

  if ((create_function || sym_type == FunctionSymbol) && plat && view->IsOffsetExecutable(addr)) {
    auto fn = view->GetAnalysisFunction(plat, addr);
    if (!fn && create_function) {
      fn = view->AddFunctionForAnalysis(plat, addr);
    }
    if (fn && dem_type && dem_type->GetClass() == FunctionTypeClass && !fn->HasUserType()) {
      fn->SetAutoType(dem_type);
    }
  }
  return dem_type;
}

void define_extern_symbol(BinaryView* view, const std::string& raw_name, uint64_t addr,
                          uint64_t slot_size, size_t ptr_size, Platform* target_plat) {
  if (!view || raw_name.empty()) return;
  Ref<Type> dem_type = define_maybe_demangled(view, ExternalSymbol, raw_name, addr, target_plat, false);
  if (dem_type && dem_type->GetClass() == FunctionTypeClass) {
    view->DefineDataVariable(addr, dem_type);
  } else if (ptr_size > 0 && slot_size > ptr_size) {
    view->DefineDataVariable(
        addr, Type::ArrayType(Type::PointerType(ptr_size, Type::VoidType()), slot_size / ptr_size));
  }
}

ExternSlotAllocator::ExternSlotAllocator(uint64_t base_va, uint64_t ptr_size, uint64_t va_limit,
                                         uint64_t max_slot)
    : m_base(base_va),
      m_ptr_size(std::max<uint64_t>(ptr_size, 1ULL)),
      m_limit(va_limit),
      m_max_slot(std::max<uint64_t>(max_slot, m_ptr_size)) {
  m_next = (m_base <= m_limit && m_ptr_size <= m_limit - m_base) ? (m_base + m_ptr_size) : m_base;
}

void ExternSlotAllocator::reserve(const std::string& name, uint64_t st_size, int64_t addend) {
  if (name.empty()) return;
  uint64_t need = m_ptr_size;
  if (st_size > need) {
    need = align_up64(std::min<uint64_t>(st_size, m_max_slot), m_ptr_size);
  }
  // Reserve >= 3*W for Itanium vtables/VTTs so runtime `&_ZTV + 2*W` via GOT never collides.
  if (name.rfind("_ZTV", 0) == 0 || name.rfind("_ZTT", 0) == 0) {
    need = std::max<uint64_t>(need, 3ULL * m_ptr_size);
  }
  if (addend > 0) {
    const uint64_t max_add = (m_max_slot > m_ptr_size) ? (m_max_slot - m_ptr_size) : 0ULL;
    const uint64_t capped_add = std::min<uint64_t>(static_cast<uint64_t>(addend), max_add);
    need = std::max<uint64_t>(need, align_up64(capped_add + m_ptr_size, m_ptr_size));
  }
  auto& cur = m_needed[name];
  if (need > cur) cur = need;
}

uint64_t ExternSlotAllocator::alloc(const std::string& name) {
  if (auto it = m_addrs.find(name); it != m_addrs.end()) return it->second;
  uint64_t slot = m_ptr_size;
  if (auto sit = m_needed.find(name); sit != m_needed.end() && sit->second > slot) {
    slot = sit->second;
  }
  if (m_next >= m_limit || slot > m_limit - m_next) {
    slot = m_ptr_size;
    if (m_next >= m_limit || slot > m_limit - m_next) return 0;
  }
  const uint64_t va = m_next;
  m_next += slot;
  m_addrs[name] = va;
  m_sizes[name] = slot;
  return va;
}

void ExternSlotAllocator::map_section(BinaryView* view) const {
  if (!view || m_addrs.empty() || m_next <= m_base || m_limit <= m_base) return;
  const uint64_t ext_len =
      std::min<uint64_t>(align_up64(m_next - m_base, 0x1000ULL), m_limit - m_base);
  if (ext_len == 0) return;
  view->AddAutoSegment(m_base, ext_len, 0, 0, SegmentReadable);
  view->AddAutoSection(".extern", m_base, ext_len, ExternalSectionSemantics);
}

void ExternSlotAllocator::define_symbols(BinaryView* view, Platform* target_plat) const {
  if (!view) return;
  for (const auto& [ename, eva] : m_addrs) {
    const auto sit = m_sizes.find(ename);
    const uint64_t slot_sz = (sit != m_sizes.end()) ? sit->second : m_ptr_size;
    define_extern_symbol(view, ename, eva, slot_sz, static_cast<size_t>(m_ptr_size), target_plat);
  }
}

void store_armgame_context(BinaryView* view, const std::string& console, const std::string& abi_float,
                           const std::vector<std::pair<uint64_t, uint64_t>>& code_ranges,
                           const std::vector<uint64_t>& irq_vectors) {
  if (!view) return;
  std::map<std::string, Ref<Metadata>> root;
  root["version"] = new Metadata(static_cast<uint64_t>(1));
  root["console"] = new Metadata(console);
  if (!abi_float.empty()) {
    root["abi_float"] = new Metadata(abi_float);
  }
  std::vector<Ref<Metadata>> ranges_arr;
  ranges_arr.reserve(code_ranges.size());
  for (const auto& [lo, hi] : code_ranges) {
    if (lo < hi) {
      std::vector<Ref<Metadata>> pair_arr{new Metadata(lo), new Metadata(hi)};
      ranges_arr.push_back(new Metadata(pair_arr));
    }
  }
  root["code_ranges"] = new Metadata(ranges_arr);

  if (!irq_vectors.empty()) {
    std::vector<Ref<Metadata>> irq_arr;
    irq_arr.reserve(irq_vectors.size());
    for (uint64_t v : irq_vectors) irq_arr.push_back(new Metadata(v));
    root["irq_vectors"] = new Metadata(irq_arr);
  }
  view->StoreMetadata(armgame::analysis::kContextKey, new Metadata(root), MetadataStorePersistent);
}

void add_data_tag_once(BinaryView* view, uint64_t addr, const std::string& type_name,
                       const std::string& icon, const std::string& text) {
  if (!view) return;
  if (!view->GetTagType(type_name)) {
    view->AddTagType(new TagType(view, type_name, icon));
  }
  for (const auto& t : view->GetDataTags(addr)) {
    if (t && t->GetData() == text) return;
  }
  view->CreateAutoDataTag(addr, type_name, text, true);
}

void register_armgame_loaders() {
  register_gba_view_type();
  register_nds_view_types();
  register_ctr_view_types();
  register_nx_view_types();
}

} // namespace armgame::loader

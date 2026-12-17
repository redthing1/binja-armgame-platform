#include "loader/ctr_view.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "loader/common.hpp"
#include "loader/ctr_format.hpp"
#include "platform/types.hpp"
#include "util.hpp"

namespace armgame::loader {

using namespace BinaryNinja;

namespace {

constexpr const char* kCxiExeViewName = "3DS CXIEXE";
constexpr const char* kCro0ViewName = "3DS CRO0";
constexpr const char* k3dsxViewName = "3DSX";

constexpr uint64_t kCtrUserlandStart = 0x1FF80000ULL;
constexpr uint64_t kCtrUserlandEnd = 0x1FF83000ULL;
constexpr uint64_t kCtrPostUserlandBase = 0x20000000ULL;
constexpr uint64_t kCtrMaxVa = 0xF0000000ULL;

// Advance a CRO placement cursor in 64-bit arithmetic so it never wraps 32-bit VA space
// or overlaps 3DS ARM11 userland pages (0x1FF80000..0x1FF82FFF).
std::optional<uint32_t> advance_avoiding_userland(uint64_t cursor, uint64_t seg_sz) {
  if (seg_sz == 0 || seg_sz > kCtrMaxVa) return std::nullopt;
  uint64_t va = align_up64(cursor, 0x1000ULL);
  if (va >= kCtrMaxVa || seg_sz > kCtrMaxVa - va) return std::nullopt;
  if (va < kCtrUserlandEnd && va + seg_sz > kCtrUserlandStart) {
    va = kCtrPostUserlandBase;
    if (va >= kCtrMaxVa || seg_sz > kCtrMaxVa - va) return std::nullopt;
  }
  return static_cast<uint32_t>(va);
}

// Map ARM11 userland virtual pages shared by ALL 3DS views (CONFIG_MEM, SHARED_PAGE, TLS0).
// Never maps privileged ARM9 0x10000000 physical MMIO.
void map_ctr_userland_pages(BinaryView* view, bool reopen, const CtrExHeaderInfo* exh = nullptr) {
  view->AddAutoSegment(0x1FF80000ULL, 0x1000ULL, 0, 0, SegmentReadable);
  view->AddAutoSection(".config_mem", 0x1FF80000ULL, 0x1000ULL, ReadOnlyDataSectionSemantics);

  view->AddAutoSegment(0x1FF81000ULL, 0x1000ULL, 0, 0, SegmentReadable);
  view->AddAutoSection(".shared_page", 0x1FF81000ULL, 0x1000ULL, ReadOnlyDataSectionSemantics);

  view->AddAutoSegment(0x1FF82000ULL, 0x1000ULL, 0, 0, SegmentReadable | SegmentWritable);
  view->AddAutoSection(".tls0", 0x1FF82000ULL, 0x1000ULL, ReadWriteDataSectionSemantics);

  // Only map privileged physical IO mirror pages if ExHeader ACI explicitly grants them.
  if (exh) {
    for (uint32_t pa : exh->mapped_io_pages) {
      view->AddAutoSegment(pa, 0x1000ULL, 0, 0, SegmentReadable | SegmentWritable);
      view->AddAutoSection(".io_" + hex_u32(pa), pa, 0x1000ULL, ReadWriteDataSectionSemantics);
    }
  }

  if (reopen) return;

  auto u8 = Type::IntegerType(1, false);
  auto u32 = Type::IntegerType(4, false);
  auto u64 = Type::IntegerType(8, false);
  auto f32 = Type::FloatType(4);

  auto def_u = [&](uint64_t addr, const char* name, Ref<Type> t, const char* comment) {
    view->DefineAutoSymbol(new Symbol(DataSymbol, name, addr));
    view->DefineDataVariable(addr, t);
    if (comment) view->SetCommentForAddress(addr, comment);
  };

  // CONFIG_MEM (0x1FF80000)
  def_u(0x1FF80000ULL, "CFG_KERNEL_VERSION", u32, "3DS Kernel Version");
  def_u(0x1FF80004ULL, "CFG_UPDATE_FLAG", u32, "Kernel Update Flag");
  def_u(0x1FF80008ULL, "CFG_NS_TID", u64, "NS Title ID");
  def_u(0x1FF80010ULL, "CFG_SYS_CORE_VER", u32, "Sys Core Version");
  def_u(0x1FF80014ULL, "CFG_UNIT_INFO", u8, "Unit Info (0=Retail, 1=Dev)");
  def_u(0x1FF80030ULL, "CFG_APPMEMTYPE", u32, "Application Memory Mode");
  def_u(0x1FF80040ULL, "CFG_APPMEMALLOC", u32, "Application Memory Allocation Limit");
  def_u(0x1FF80060ULL, "CFG_FIRM_VERSION", u32, "FIRM Version");

  // SHARED_PAGE (0x1FF81000)
  def_u(0x1FF81000ULL, "SHARED_DATETIME_TICK_COUNTER", u32, "DateTime Update Counter");
  def_u(0x1FF81004ULL, "SHARED_RUNNING_HW", u8, "Running Hardware Product Code");
  def_u(0x1FF81020ULL, "SHARED_DATETIME_0", u64, "DateTime Snapshot 0");
  def_u(0x1FF81040ULL, "SHARED_DATETIME_1", u64, "DateTime Snapshot 1");
  def_u(0x1FF81064ULL, "SHARED_WIFI_MACADDR", Type::ArrayType(u8, 6), "WiFi MAC Address");
  def_u(0x1FF81080ULL, "SHARED_3D_SLIDERSTATE", f32, "3D Depth Slider State (0.0..1.0)");

  // TLS0 (0x1FF82000)
  view->DefineAutoSymbol(new Symbol(DataSymbol, "CTR_TLS0", 0x1FF82000ULL));
  if (auto tls_t = view->GetTypeByName(QualifiedName("CtrThreadLocalRegion"))) {
    view->DefineDataVariable(0x1FF82000ULL, tls_t);
  }
}

ExternSlotAllocator make_ctr_extern_allocator(uint64_t after_va) {
  uint64_t base = align_up64(after_va, 0x1000ULL);
  if (base >= kCtrUserlandStart && base < kCtrUserlandEnd) {
    base = kCtrPostUserlandBase;
  }
  if (base >= kCtrMaxVa) {
    return ExternSlotAllocator(kCtrMaxVa, 4ULL, kCtrMaxVa, 0x1000ULL);
  }
  const uint64_t limit = (base < kCtrUserlandStart) ? kCtrUserlandStart : kCtrMaxVa;
  return ExternSlotAllocator(base, 4ULL, limit, 0x1000ULL);
}

void define_cro_symbol(BinaryView* view, Platform* arm_plat, Platform* thumb_plat,
                       const std::string& name, uint32_t raw_va, bool is_code_seg,
                       const DemangleSettings* cached_settings = nullptr) {
  if (raw_va == 0) return;
  const bool is_thumb = is_code_seg && ((raw_va & 1U) != 0U);
  const uint32_t va = is_code_seg ? (raw_va & ~1U) : raw_va;
  if (!view->IsValidOffset(va)) return;
  define_maybe_demangled(view, is_code_seg ? FunctionSymbol : DataSymbol, name, va,
                         is_thumb ? thumb_plat : arm_plat, is_code_seg, NoBinding, cached_settings);
}

// Shared CRO / CRS module representation and linking/mapping/symbol helpers
// used uniformly by both `CxiExeView` (multi-module CXI + CRS + CROs) and standalone `Cro0View`.
struct LoadedCroModule {
  std::string name;
  CroImage img;
  const uint8_t* raw_ptr = nullptr;
  size_t raw_len = 0;
  std::unordered_map<uint32_t, uint32_t> seg_bases;
  std::unordered_map<uint32_t, std::vector<uint8_t>> seg_bufs;
  std::unordered_map<uint32_t, uint32_t> bss_sizes;
  bool is_crs = false;

  bool seg_is_code(uint32_t sidx) const {
    for (const auto& s : img.segments) {
      if (s.index == sidx) return s.type == CroSegmentType::Code;
    }
    return sidx == 0;
  }
};

void place_cro_segments(LoadedCroModule& lm, uint64_t& cursor_va) {
  for (const auto& s : lm.img.segments) {
    const uint32_t seg_sz =
        (s.type == CroSegmentType::Bss && s.size == 0) ? lm.img.bss_size : s.size;
    if (seg_sz == 0) continue;
    if (s.type != CroSegmentType::Bss &&
        static_cast<uint64_t>(s.file_offset) + static_cast<uint64_t>(seg_sz) > lm.raw_len) {
      continue;
    }
    const auto va_opt = advance_avoiding_userland(cursor_va, seg_sz);
    if (!va_opt) continue;
    const uint32_t va = *va_opt;
    lm.seg_bases[s.index] = va;
    if (s.type == CroSegmentType::Bss) {
      lm.bss_sizes[s.index] = seg_sz;
    } else {
      lm.seg_bufs[s.index].assign(lm.raw_ptr + s.file_offset, lm.raw_ptr + s.file_offset + seg_sz);
    }
    cursor_va = align_up64(static_cast<uint64_t>(va) + seg_sz, 0x1000ULL);
  }
}

void link_and_map_cro_modules(BinaryView* view, std::vector<LoadedCroModule>& mods,
                              const std::unordered_map<uint32_t, uint32_t>& crs_seg_bases,
                              bool single_module_mode, ExternSlotAllocator& ext_tbl,
                              std::vector<std::pair<uint64_t, uint64_t>>& code_ranges) {
  std::unordered_map<std::string, uint32_t> global_named_exports;
  std::unordered_map<std::string, size_t> mod_by_name;
  const LoadedCroModule* crs_loaded = nullptr;

  for (size_t i = 0; i < mods.size(); ++i) {
    const auto& lm = mods[i];
    if (lm.is_crs && !crs_loaded) crs_loaded = &lm;
    mod_by_name[lm.name] = i;
    for (const auto& exp : lm.img.named_exports) {
      if (auto it = lm.seg_bases.find(static_cast<uint32_t>(exp.seg_index)); it != lm.seg_bases.end()) {
        if (lm.is_crs) {
          global_named_exports[exp.name] = it->second + exp.seg_offset;
        } else {
          global_named_exports.try_emplace(exp.name, it->second + exp.seg_offset);
        }
      }
    }
  }

  auto resolve_static_anon = [&](const CroAnonImport& sai) -> uint32_t {
    if (crs_loaded) {
      if (auto sb = crs_loaded->seg_bases.find(static_cast<uint32_t>(sai.seg_index));
          sb != crs_loaded->seg_bases.end()) {
        return sb->second + sai.seg_offset;
      }
    }
    if (auto sb = crs_seg_bases.find(static_cast<uint32_t>(sai.seg_index)); sb != crs_seg_bases.end()) {
      return sb->second + sai.seg_offset;
    }
    return 0;
  };

  // Pre-scan unresolved import batches to reserve exact `.extern` slot widths (incl. positive addends).
  for (const auto& lm : mods) {
    if (lm.is_crs) continue;
    for (const auto& imp : lm.img.named_imports) {
      if (global_named_exports.count(imp.name)) continue;
      if (imp.name == "__aeabi_atexit" && global_named_exports.count("nnroAeabiAtexit_")) continue;
      ext_tbl.reserve(imp.name, 0, cro_batch_max_pos_addend(lm.raw_ptr, lm.raw_len, imp.batch_offset));
    }
    for (const auto& imod : lm.img.import_modules) {
      const LoadedCroModule* provider = nullptr;
      if (auto it = mod_by_name.find(imod.module_name); it != mod_by_name.end()) {
        provider = &mods[it->second];
      }
      for (const auto& ii : imod.indexed_imports) {
        if (provider && ii.export_index < provider->img.indexed_exports.size() &&
            provider->img.indexed_exports[ii.export_index].seg_index >= 0 &&
            provider->seg_bases.count(static_cast<uint32_t>(provider->img.indexed_exports[ii.export_index].seg_index))) {
          continue;
        }
        ext_tbl.reserve(imod.module_name + "_idx_" + std::to_string(ii.export_index), 0,
                        cro_batch_max_pos_addend(lm.raw_ptr, lm.raw_len, ii.batch_offset));
      }
      for (const auto& ai : imod.anon_imports) {
        if (provider && provider->seg_bases.count(static_cast<uint32_t>(ai.seg_index))) continue;
        ext_tbl.reserve(imod.module_name + "_seg" + std::to_string(ai.seg_index) + "_" + hex_u32(ai.seg_offset),
                        0, cro_batch_max_pos_addend(lm.raw_ptr, lm.raw_len, ai.batch_offset));
      }
    }
    for (const auto& sai : lm.img.static_anon_imports) {
      if (resolve_static_anon(sai) != 0) continue;
      ext_tbl.reserve("static_seg" + std::to_string(sai.seg_index) + "_" + hex_u32(sai.seg_offset),
                      0, cro_batch_max_pos_addend(lm.raw_ptr, lm.raw_len, sai.batch_offset));
    }
  }

  // Apply relocations and map every CRO module's segments via MemoryMap + auto-sections.
  std::unordered_map<std::string, size_t> sec_counts;
  for (size_t mi = 0; mi < mods.size(); ++mi) {
    auto& lm = mods[mi];
    if (lm.is_crs) continue;

    // 1. Internal relocations
    for (const auto& r : lm.img.internal_relocs) {
      auto bit = lm.seg_bufs.find(static_cast<uint32_t>(r.target_seg_index));
      auto pbase = lm.seg_bases.find(static_cast<uint32_t>(r.target_seg_index));
      auto sbase = lm.seg_bases.find(r.sym_seg_index);
      if (bit == lm.seg_bufs.end() || pbase == lm.seg_bases.end() || sbase == lm.seg_bases.end()) continue;
      apply_cro_reloc(bit->second.data(), bit->second.size(), r.target_offset,
                      pbase->second + r.target_offset, r.type, sbase->second, r.addend);
    }

    // 2. Named imports (incl. __aeabi_atexit -> nnroAeabiAtexit_ fallback)
    for (const auto& imp : lm.img.named_imports) {
      uint32_t target_va = 0;
      if (auto it = global_named_exports.find(imp.name); it != global_named_exports.end()) {
        target_va = it->second;
      } else if (imp.name == "__aeabi_atexit") {
        if (auto it2 = global_named_exports.find("nnroAeabiAtexit_"); it2 != global_named_exports.end()) {
          target_va = it2->second;
        }
      }
      if (target_va == 0) target_va = static_cast<uint32_t>(ext_tbl.alloc(imp.name));
      if (target_va != 0) {
        apply_cro_reloc_batch(lm.raw_ptr, lm.raw_len, imp.batch_offset, target_va, lm.seg_bufs, lm.seg_bases);
      }
    }

    // 3. Per-module indexed & anonymous imports
    for (const auto& imod : lm.img.import_modules) {
      const LoadedCroModule* provider = nullptr;
      if (auto it = mod_by_name.find(imod.module_name); it != mod_by_name.end()) {
        provider = &mods[it->second];
      }
      for (const auto& ii : imod.indexed_imports) {
        uint32_t target_va = 0;
        if (provider && ii.export_index < provider->img.indexed_exports.size()) {
          const auto& ex = provider->img.indexed_exports[ii.export_index];
          if (ex.seg_index >= 0) {
            if (auto sb = provider->seg_bases.find(static_cast<uint32_t>(ex.seg_index));
                sb != provider->seg_bases.end()) {
              target_va = sb->second + ex.seg_offset;
            }
          }
        }
        if (target_va == 0) {
          target_va = static_cast<uint32_t>(
              ext_tbl.alloc(imod.module_name + "_idx_" + std::to_string(ii.export_index)));
        }
        if (target_va != 0) {
          apply_cro_reloc_batch(lm.raw_ptr, lm.raw_len, ii.batch_offset, target_va, lm.seg_bufs, lm.seg_bases);
        }
      }
      for (const auto& ai : imod.anon_imports) {
        uint32_t target_va = 0;
        if (provider) {
          if (auto sb = provider->seg_bases.find(static_cast<uint32_t>(ai.seg_index));
              sb != provider->seg_bases.end()) {
            target_va = sb->second + ai.seg_offset;
          }
        }
        if (target_va == 0) {
          target_va = static_cast<uint32_t>(ext_tbl.alloc(
              imod.module_name + "_seg" + std::to_string(ai.seg_index) + "_" + hex_u32(ai.seg_offset)));
        }
        if (target_va != 0) {
          apply_cro_reloc_batch(lm.raw_ptr, lm.raw_len, ai.batch_offset, target_va, lm.seg_bufs, lm.seg_bases);
        }
      }
    }

    // 4. Static anonymous imports (into CRS/CXI or fallback to `.extern`)
    for (const auto& sai : lm.img.static_anon_imports) {
      uint32_t target_va = resolve_static_anon(sai);
      if (target_va == 0) {
        target_va = static_cast<uint32_t>(
            ext_tbl.alloc("static_seg" + std::to_string(sai.seg_index) + "_" + hex_u32(sai.seg_offset)));
      }
      if (target_va != 0) {
        apply_cro_reloc_batch(lm.raw_ptr, lm.raw_len, sai.batch_offset, target_va, lm.seg_bufs, lm.seg_bases);
      }
    }

    // 5. Map relocated segments into view
    const std::string sec_pfx = single_module_mode ? "." : (lm.name + ".");
    for (const auto& s : lm.img.segments) {
      auto bit = lm.seg_bases.find(s.index);
      if (bit == lm.seg_bases.end()) continue;
      const uint32_t va = bit->second;
      if (s.type == CroSegmentType::Bss) {
        const uint32_t bsz = lm.bss_sizes[s.index];
        const std::string base_name = sec_pfx + "bss";
        view->AddAutoSegment(va, bsz, 0, 0, SegmentReadable | SegmentWritable);
        view->AddAutoSection(unique_section_name(base_name, sec_counts[base_name]++), va, bsz,
                             ReadWriteDataSectionSemantics);
      } else if (auto dbit = lm.seg_bufs.find(s.index); dbit != lm.seg_bufs.end() && !dbit->second.empty()) {
        const bool is_code = (s.type == CroSegmentType::Code);
        const bool is_ro = (s.type == CroSegmentType::ROData);
        const uint32_t sflags = is_code ? (SegmentReadable | SegmentExecutable)
                                        : (is_ro ? SegmentReadable : (SegmentReadable | SegmentWritable));
        const BNSectionSemantics sem = is_code ? ReadOnlyCodeSectionSemantics
                                               : (is_ro ? ReadOnlyDataSectionSemantics
                                                        : ReadWriteDataSectionSemantics);
        const char* sname = is_code ? "text" : (is_ro ? "rodata" : "data");
        const std::string base_name = sec_pfx + sname;
        const std::string reg_name = single_module_mode
                                         ? ("ctr.cro.seg" + std::to_string(s.index))
                                         : ("ctr.cro." + std::to_string(mi) + "." + std::to_string(s.index));
        map_data_region(view, reg_name, va, dbit->second.data(), dbit->second.size(), sflags);
        view->AddAutoSection(unique_section_name(base_name, sec_counts[base_name]++), va,
                             dbit->second.size(), sem);
        if (is_code) code_ranges.emplace_back(va, va + dbit->second.size());
      }
    }
  }

  ext_tbl.map_section(view);
}

void define_cro_module_symbols(BinaryView* view, Platform* arm_plat, Platform* thumb_plat,
                               const LoadedCroModule& lm, bool prefix_hooks,
                               bool add_onload_entry, const DemangleSettings* cached_settings = nullptr) {
  const DemangleSettings dcfg = cached_settings ? *cached_settings : DemangleSettings::for_view(view);
  for (const auto& exp : lm.img.named_exports) {
    if (auto it = lm.seg_bases.find(static_cast<uint32_t>(exp.seg_index)); it != lm.seg_bases.end()) {
      define_cro_symbol(view, arm_plat, thumb_plat, exp.name, it->second + exp.seg_offset,
                        lm.seg_is_code(static_cast<uint32_t>(exp.seg_index)), &dcfg);
    }
  }
  for (const auto& exp : lm.img.indexed_exports) {
    if (exp.seg_index < 0) continue;
    if (auto it = lm.seg_bases.find(static_cast<uint32_t>(exp.seg_index)); it != lm.seg_bases.end()) {
      const bool is_code = lm.seg_is_code(static_cast<uint32_t>(exp.seg_index));
      const uint32_t raw_va = it->second + exp.seg_offset;
      const uint32_t va = is_code ? (raw_va & ~1U) : raw_va;
      if (!view->GetSymbolByAddress(va)) {
        const std::string iname = prefix_hooks ? (lm.name + "_" + exp.name) : exp.name;
        define_cro_symbol(view, arm_plat, thumb_plat, iname, raw_va, is_code, &dcfg);
      }
    }
  }
  if (!lm.is_crs) {
    auto seed_hook = [&](uint32_t tag, const char* hook_name, bool is_entry) {
      uint32_t si = 0, so = 0;
      if (!decode_cro_tag(tag, si, so)) return;
      if (auto it = lm.seg_bases.find(si); it != lm.seg_bases.end()) {
        const uint32_t raw_va = it->second + so;
        const std::string hname = prefix_hooks ? (lm.name + "::" + hook_name) : std::string(hook_name);
        define_cro_symbol(view, arm_plat, thumb_plat, hname, raw_va, true, &dcfg);
        if (is_entry) {
          view->AddEntryPointForAnalysis((raw_va & 1U) ? thumb_plat : arm_plat, raw_va & ~1U);
        }
      }
    };
    seed_hook(lm.img.on_load_tag, "OnLoad", add_onload_entry);
    seed_hook(lm.img.on_exit_tag, "OnExit", false);
    seed_hook(lm.img.on_unresolved_tag, "OnUnresolved", false);
  }
}

// ============================================================================
// 1. 3DS CXIEXE v2 View (single CXI OR multi-module CXI + CRS + CRO bundle)
// ============================================================================

class CxiExeView : public BinaryView {
 public:
  CxiExeView(BinaryView* data, bool parse_only)
      : BinaryView(kCxiExeViewName, data->GetFile(), data), m_parse_only(parse_only) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    const size_t total_len = static_cast<size_t>(raw->GetLength());
    DataBuffer all = raw->ReadBuffer(0, total_len);
    const auto* bytes = static_cast<const uint8_t*>(all.GetData());

    CxiExeHeader hdr;
    if (!parse_cxiexe_v2(bytes, all.GetLength(), hdr)) return false;

    auto arm_plat = Platform::GetByName("ctr-arm11");
    auto thumb_plat = Platform::GetByName("ctr-arm11-thumb");
    if (!arm_plat || !thumb_plat) {
      LogError("3DS CXIEXE loader: platform 'ctr-arm11' is not registered.");
      return false;
    }
    SetDefaultArchitecture(arm_plat->GetArchitecture());
    SetDefaultPlatform(arm_plat);

    const CxiModuleEntry* code_mod = nullptr;
    const CxiModuleEntry* exh_mod = nullptr;
    const CxiModuleEntry* crs_mod = nullptr;
    std::vector<const CxiModuleEntry*> cro_mods;

    for (const auto& m : hdr.modules) {
      switch (m.kind) {
        case CxiModuleKind::Code:
          if (!code_mod) code_mod = &m;
          break;
        case CxiModuleKind::ExHeader:
          if (!exh_mod) exh_mod = &m;
          break;
        case CxiModuleKind::Crs:
          if (!crs_mod) crs_mod = &m;
          break;
        case CxiModuleKind::Cro:
          cro_mods.push_back(&m);
          break;
      }
    }
    if (!code_mod) return false;

    std::optional<CtrExHeaderInfo> exh;
    if (exh_mod && exh_mod->payload_size >= 0x400U) {
      CtrExHeaderInfo tmp;
      if (parse_ctr_exheader(bytes + exh_mod->payload_off, exh_mod->payload_size, tmp)) {
        exh = std::move(tmp);
      }
    }

    const uint32_t text_addr = code_mod->text_addr ? code_mod->text_addr
                                                   : (exh && exh->text_addr ? exh->text_addr : 0x00100000U);
    const uint32_t text_sz = code_mod->text_size ? code_mod->text_size
                                                 : (exh && exh->text_size ? exh->text_size : code_mod->payload_size);
    const uint32_t rodata_addr = code_mod->rodata_addr ? code_mod->rodata_addr
                                                       : (exh ? exh->rodata_addr : 0U);
    const uint32_t rodata_sz = code_mod->rodata_size ? code_mod->rodata_size
                                                     : (exh ? exh->rodata_size : 0U);
    const uint32_t data_addr = code_mod->data_addr ? code_mod->data_addr
                                                   : (exh ? exh->data_addr : 0U);
    const uint32_t data_sz = code_mod->data_size ? code_mod->data_size
                                                 : (exh ? exh->data_size : 0U);
    const uint32_t bss_sz = code_mod->bss_size ? code_mod->bss_size : (exh ? exh->bss_size : 0U);

    m_entry_point = text_addr;
    SetOriginalImageBase(text_addr);
    if (m_parse_only) return true;

    const bool reopen = is_bndb_reopen(this);
    if (!reopen) armgame::platform::define_ctr_types(this);

    std::vector<AddrRange> occupied;
    std::vector<std::pair<uint64_t, uint64_t>> code_ranges;
    uint64_t highest_va = text_addr;

    auto record_range = [&](uint64_t va, uint64_t sz) {
      if (sz > 0 && va <= kCtrMaxVa && sz <= kCtrMaxVa - va) {
        occupied.push_back({va, va + sz});
        highest_va = std::max(highest_va, va + sz);
      }
    };

    BeginBulkAddSegments();

    // Map main CXI .code directly from parent view (zero copy).
    const uint32_t text_file_len = std::min<uint32_t>(text_sz, code_mod->payload_size);
    if (text_file_len > 0) {
      AddAutoSegment(text_addr, text_file_len, code_mod->payload_off, text_file_len,
                     SegmentReadable | SegmentExecutable);
      AddAutoSection(".text", text_addr, text_file_len, ReadOnlyCodeSectionSemantics);
      record_range(text_addr, text_file_len);
      code_ranges.emplace_back(text_addr, static_cast<uint64_t>(text_addr) + text_file_len);
    }

    if (rodata_addr >= text_addr && rodata_sz > 0) {
      const uint64_t ro_rel = (exh && exh->text_pages > 0)
                                  ? (static_cast<uint64_t>(exh->text_pages) * 0x1000ULL)
                                  : static_cast<uint64_t>(rodata_addr - text_addr);
      if (ro_rel < code_mod->payload_size) {
        const uint64_t ro_len = std::min<uint64_t>(rodata_sz, code_mod->payload_size - ro_rel);
        AddAutoSegment(rodata_addr, ro_len, static_cast<uint64_t>(code_mod->payload_off) + ro_rel, ro_len,
                       SegmentReadable);
        AddAutoSection(".rodata", rodata_addr, ro_len, ReadOnlyDataSectionSemantics);
        record_range(rodata_addr, ro_len);
      }
    }

    if (data_addr >= text_addr && data_sz > 0) {
      const uint64_t da_rel = (exh && exh->text_pages > 0)
                                  ? ((static_cast<uint64_t>(exh->text_pages) + exh->rodata_pages) * 0x1000ULL)
                                  : static_cast<uint64_t>(data_addr - text_addr);
      const uint64_t da_file_len = (da_rel < code_mod->payload_size)
                                       ? std::min<uint64_t>(data_sz, code_mod->payload_size - da_rel)
                                       : 0ULL;
      const uint64_t da_file_off =
          da_file_len ? (static_cast<uint64_t>(code_mod->payload_off) + da_rel) : 0ULL;
      AddAutoSegment(data_addr, data_sz, da_file_off, da_file_len,
                     SegmentReadable | SegmentWritable);
      AddAutoSection(".data", data_addr, data_sz, ReadWriteDataSectionSemantics);
      record_range(data_addr, data_sz);
    }

    uint32_t bss_base = 0;
    bool has_bss = false;
    if (bss_sz > 0) {
      const uint64_t bss_base64 =
          (data_addr != 0) ? (static_cast<uint64_t>(data_addr) + data_sz) : align_up64(highest_va, 0x1000ULL);
      if (bss_base64 < kCtrMaxVa && bss_sz <= kCtrMaxVa - bss_base64) {
        bss_base = static_cast<uint32_t>(bss_base64);
        has_bss = true;
        const auto pieces = subtract_ranges(bss_base64, bss_sz, occupied);
        for (size_t i = 0; i < pieces.size(); ++i) {
          const auto& piece = pieces[i];
          AddAutoSegment(piece.start, piece.end - piece.start, 0, 0, SegmentReadable | SegmentWritable);
          AddAutoSection(unique_section_name(".bss", i), piece.start, piece.end - piece.start,
                         ReadWriteDataSectionSemantics);
          record_range(piece.start, piece.end - piece.start);
        }
      }
    }

    // Bind CRS segments 0..3 directly to CXI .text/.rodata/.data/.bss.
    std::unordered_map<uint32_t, uint32_t> crs_seg_bases;
    crs_seg_bases[0] = text_addr;
    if (rodata_addr != 0) crs_seg_bases[1] = rodata_addr;
    if (data_addr != 0) crs_seg_bases[2] = data_addr;
    if (has_bss) crs_seg_bases[3] = bss_base;

    std::vector<LoadedCroModule> loaded_mods;
    if (crs_mod) {
      CroImage crs;
      if (parse_cro0(bytes + crs_mod->payload_off, crs_mod->payload_size, crs)) {
        LoadedCroModule lm;
        lm.name = crs.module_name.empty() ? "static.crs" : crs.module_name;
        lm.img = std::move(crs);
        lm.raw_ptr = bytes + crs_mod->payload_off;
        lm.raw_len = crs_mod->payload_size;
        lm.is_crs = true;
        for (const auto& s : lm.img.segments) {
          const uint32_t stype = static_cast<uint32_t>(s.type);
          if (auto it = crs_seg_bases.find(stype); it != crs_seg_bases.end()) {
            lm.seg_bases[s.index] = it->second;
          }
        }
        loaded_mods.push_back(std::move(lm));
      }
    }

    uint64_t next_cro_va = align_up64(highest_va, 0x1000ULL);
    for (const CxiModuleEntry* cm : cro_mods) {
      CroImage cro;
      if (!parse_cro0(bytes + cm->payload_off, cm->payload_size, cro)) continue;
      LoadedCroModule lm;
      lm.name = !cro.module_name.empty()
                    ? cro.module_name
                    : (!cm->name.empty() ? cm->name : ("cro" + std::to_string(loaded_mods.size())));
      lm.img = std::move(cro);
      lm.raw_ptr = bytes + cm->payload_off;
      lm.raw_len = cm->payload_size;
      lm.is_crs = false;
      if (cm->text_addr != 0 && cm->text_addr >= next_cro_va && cm->text_addr < kCtrMaxVa) {
        next_cro_va = align_up64(cm->text_addr, 0x1000ULL);
      }
      place_cro_segments(lm, next_cro_va);
      loaded_mods.push_back(std::move(lm));
    }

    ExternSlotAllocator ext_tbl = make_ctr_extern_allocator(next_cro_va);
    link_and_map_cro_modules(this, loaded_mods, crs_seg_bases, false, ext_tbl, code_ranges);
    map_ctr_userland_pages(this, reopen, exh ? &*exh : nullptr);
    EndBulkAddSegments();

    // Always restore auto ExternalSymbols in `.extern` (including across `.bndb` reopen).
    ext_tbl.define_symbols(this, arm_plat, reopen);

    if (!reopen) {
      BulkSymbolModification bulk_syms(this);
      const DemangleSettings dcfg = DemangleSettings::for_view(this);
      AddEntryPointForAnalysis(arm_plat, m_entry_point);
      DefineAutoSymbol(new Symbol(FunctionSymbol, "_start", m_entry_point));

      for (const auto& lm : loaded_mods) {
        define_cro_module_symbols(this, arm_plat, thumb_plat, lm, true, false, &dcfg);
      }

      for (const auto& sym : hdr.symbols) {
        const bool is_data = (sym.kind == 2U);
        const bool is_thumb = (sym.kind == 3U) || (!is_data && (sym.addr & 1U) != 0U);
        const uint32_t va = is_data ? sym.addr : (sym.addr & ~1U);
        if (!IsValidOffset(va)) continue;
        define_maybe_demangled(this, is_data ? DataSymbol : FunctionSymbol, sym.name, va,
                               is_thumb ? thumb_plat : arm_plat, !is_data, NoBinding, &dcfg);
      }

      std::ostringstream oss;
      oss << "3DS CXIEXE v2";
      const uint64_t pid = hdr.program_id ? hdr.program_id : (exh ? exh->program_id : 0ULL);
      if (pid != 0) oss << " | ProgramID: " << hex_u64(pid);
      if (exh && !exh->app_name.empty()) oss << " | App: " << exh->app_name;
      if (crs_mod) oss << " | CRS: linked";
      if (!cro_mods.empty()) oss << " | CROs: " << cro_mods.size();
      if (exh && !exh->services.empty()) {
        oss << "\nServices (" << exh->services.size() << "): ";
        for (size_t i = 0; i < exh->services.size(); ++i) {
          if (i > 0) oss << ", ";
          oss << exh->services[i];
        }
      }
      SetCommentForAddress(m_entry_point, oss.str());

      if (exh) {
        std::map<std::string, Ref<Metadata>> md;
        md["app_name"] = new Metadata(exh->app_name);
        md["program_id"] = new Metadata(pid);
        md["stack_size"] = new Metadata(static_cast<uint64_t>(exh->stack_size));
        std::vector<Ref<Metadata>> svcs;
        for (const auto& s : exh->services) svcs.push_back(new Metadata(s));
        md["services"] = new Metadata(svcs);
        std::vector<Ref<Metadata>> asvcs;
        for (uint8_t id : exh->allowed_svcs) asvcs.push_back(new Metadata(static_cast<uint64_t>(id)));
        md["allowed_svcs"] = new Metadata(asvcs);
        StoreMetadata("ctr.exheader", new Metadata(md), MetadataStorePersistent);
      }

      store_armgame_context(this, "ctr", code_ranges);
    }

    armgame::analysis::ensure_edit_notification(this);
    return true;
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_parse_only = false;
  uint64_t m_entry_point = 0x00100000ULL;
};

// ============================================================================
// 2. Standalone 3DS CRO0 / CRS View
// ============================================================================

class Cro0View : public BinaryView {
 public:
  Cro0View(BinaryView* data, bool parse_only)
      : BinaryView(kCro0ViewName, data->GetFile(), data), m_parse_only(parse_only) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    DataBuffer all = raw->ReadBuffer(0, static_cast<size_t>(raw->GetLength()));
    const auto* bytes = static_cast<const uint8_t*>(all.GetData());
    const size_t len = all.GetLength();

    CroImage cro;
    if (!parse_cro0(bytes, len, cro)) return false;

    auto arm_plat = Platform::GetByName("ctr-arm11");
    auto thumb_plat = Platform::GetByName("ctr-arm11-thumb");
    if (!arm_plat || !thumb_plat) return false;
    SetDefaultArchitecture(arm_plat->GetArchitecture());
    SetDefaultPlatform(arm_plat);

    LoadedCroModule lm;
    lm.name = cro.module_name.empty() ? "cro" : cro.module_name;
    lm.img = std::move(cro);
    lm.raw_ptr = bytes;
    lm.raw_len = len;
    lm.is_crs = false;

    uint64_t next_va = 0x00100000ULL;
    place_cro_segments(lm, next_va);
    SetOriginalImageBase(0x00100000U);

    uint32_t onload_va = 0;
    {
      uint32_t si = 0, so = 0;
      if (decode_cro_tag(lm.img.on_load_tag, si, so)) {
        if (auto it = lm.seg_bases.find(si); it != lm.seg_bases.end()) {
          onload_va = it->second + so;
          m_entry_point = onload_va & ~1U;
        }
      }
      if (m_entry_point == 0) {
        for (const auto& s : lm.img.segments) {
          if (s.type == CroSegmentType::Code) {
            if (auto it = lm.seg_bases.find(s.index); it != lm.seg_bases.end()) {
              m_entry_point = it->second;
              break;
            }
          }
        }
      }
    }

    if (m_parse_only) return true;

    const bool reopen = is_bndb_reopen(this);
    if (!reopen) armgame::platform::define_ctr_types(this);

    std::vector<LoadedCroModule> mods;
    mods.push_back(std::move(lm));
    ExternSlotAllocator ext_tbl = make_ctr_extern_allocator(next_va);
    std::vector<std::pair<uint64_t, uint64_t>> code_ranges;

    BeginBulkAddSegments();
    link_and_map_cro_modules(this, mods, {}, true, ext_tbl, code_ranges);
    map_ctr_userland_pages(this, reopen);
    EndBulkAddSegments();

    // Always restore auto ExternalSymbols in `.extern` (including across `.bndb` reopen).
    ext_tbl.define_symbols(this, arm_plat, reopen);

    if (!reopen) {
      BulkSymbolModification bulk_syms(this);
      define_cro_module_symbols(this, arm_plat, thumb_plat, mods[0], false, true);
      if (onload_va == 0 && m_entry_point != 0) {
        AddEntryPointForAnalysis(arm_plat, m_entry_point);
      }
      if (m_entry_point != 0) {
        SetCommentForAddress(m_entry_point, "3DS CRO0 Module: " +
                                                (mods[0].img.module_name.empty() ? "<unnamed>"
                                                                                 : mods[0].img.module_name));
      }
      store_armgame_context(this, "ctr", code_ranges);
    }

    armgame::analysis::ensure_edit_notification(this);
    return true;
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_parse_only = false;
  uint64_t m_entry_point = 0;
};

// ============================================================================
// 3. 3DSX Homebrew View
// ============================================================================

class ThreeDsxView : public BinaryView {
 public:
  ThreeDsxView(BinaryView* data, bool parse_only)
      : BinaryView(k3dsxViewName, data->GetFile(), data), m_parse_only(parse_only) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    DataBuffer all = raw->ReadBuffer(0, static_cast<size_t>(raw->GetLength()));

    ThreeDsxImage img;
    if (!parse_and_relocate_3dsx(static_cast<const uint8_t*>(all.GetData()), all.GetLength(),
                                 0x00100000U, img)) {
      return false;
    }

    auto arm_plat = Platform::GetByName("ctr-arm11");
    if (!arm_plat) return false;
    SetDefaultArchitecture(arm_plat->GetArchitecture());
    SetDefaultPlatform(arm_plat);

    m_entry_point = img.code_va;
    SetOriginalImageBase(img.base_addr);
    if (m_parse_only) return true;

    const bool reopen = is_bndb_reopen(this);
    if (!reopen) armgame::platform::define_ctr_types(this);

    std::vector<std::pair<uint64_t, uint64_t>> code_ranges;

    BeginBulkAddSegments();
    if (!img.code_bytes.empty()) {
      map_data_region(this, "ctr.3dsx.text", img.code_va, img.code_bytes.data(), img.code_bytes.size(),
                      SegmentReadable | SegmentExecutable);
      AddAutoSection(".text", img.code_va, img.code_bytes.size(), ReadOnlyCodeSectionSemantics);
      code_ranges.emplace_back(img.code_va, img.code_va + img.code_bytes.size());
    }
    if (!img.rodata_bytes.empty()) {
      map_data_region(this, "ctr.3dsx.rodata", img.rodata_va, img.rodata_bytes.data(),
                      img.rodata_bytes.size(), SegmentReadable);
      AddAutoSection(".rodata", img.rodata_va, img.rodata_bytes.size(), ReadOnlyDataSectionSemantics);
    }
    if (!img.data_bytes.empty()) {
      map_data_region(this, "ctr.3dsx.data", img.data_va, img.data_bytes.data(), img.data_bytes.size(),
                      SegmentReadable | SegmentWritable);
      AddAutoSection(".data", img.data_va, img.data_bytes.size(), ReadWriteDataSectionSemantics);
    }
    if (img.bss_size > 0) {
      AddAutoSegment(img.bss_va, img.bss_size, 0, 0, SegmentReadable | SegmentWritable);
      AddAutoSection(".bss", img.bss_va, img.bss_size, ReadWriteDataSectionSemantics);
    }
    map_ctr_userland_pages(this, reopen);
    EndBulkAddSegments();

    if (!reopen) {
      BulkSymbolModification bulk_syms(this);
      AddEntryPointForAnalysis(arm_plat, m_entry_point);
      DefineAutoSymbol(new Symbol(FunctionSymbol, "_start", m_entry_point));
      SetCommentForAddress(m_entry_point, "3DSX Homebrew Executable");
      store_armgame_context(this, "ctr", code_ranges);
    }

    armgame::analysis::ensure_edit_notification(this);
    return true;
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_parse_only = false;
  uint64_t m_entry_point = 0x00100000ULL;
};

// ---- BinaryViewTypes ----

class CxiExeViewType : public BinaryViewType {
 public:
  CxiExeViewType() : BinaryViewType(kCxiExeViewName, "Nintendo 3DS CXIEXE v2") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new CxiExeView(data, false); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new CxiExeView(data, true); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < kCxiExeHeaderSize) return false;
    DataBuffer hdr = data->ReadBuffer(0, kCxiExeHeaderSize);
    return is_cxiexe_v2_magic(static_cast<const uint8_t*>(hdr.GetData()), hdr.GetLength());
  }
};

class Cro0ViewType : public BinaryViewType {
 public:
  Cro0ViewType() : BinaryViewType(kCro0ViewName, "Nintendo 3DS CRO0 Module") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new Cro0View(data, false); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new Cro0View(data, true); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x138U) return false;
    DataBuffer hdr = data->ReadBuffer(0, 0x138U);
    return is_cro0_magic(static_cast<const uint8_t*>(hdr.GetData()), hdr.GetLength());
  }
};

class ThreeDsxViewType : public BinaryViewType {
 public:
  ThreeDsxViewType() : BinaryViewType(k3dsxViewName, "Nintendo 3DS 3DSX Homebrew") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new ThreeDsxView(data, false); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new ThreeDsxView(data, true); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 32U) return false;
    DataBuffer hdr = data->ReadBuffer(0, 32U);
    return is_3dsx_magic(static_cast<const uint8_t*>(hdr.GetData()), hdr.GetLength());
  }
};

} // namespace

void register_ctr_view_types() {
  static CxiExeViewType* s_cxi = new CxiExeViewType();
  static Cro0ViewType* s_cro = new Cro0ViewType();
  static ThreeDsxViewType* s_3dsx = new ThreeDsxViewType();
  BinaryViewType::Register(s_cxi);
  BinaryViewType::Register(s_cro);
  BinaryViewType::Register(s_3dsx);
}

} // namespace armgame::loader

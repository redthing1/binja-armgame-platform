#include "loader/nx_view.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "loader/common.hpp"
#include "loader/nx_format.hpp"
#include "platform/types.hpp"
#include "util.hpp"

namespace armgame::loader {

using namespace BinaryNinja;

namespace {

constexpr const char* kNso0ViewName = "Switch NSO0";
constexpr const char* kNro0ViewName = "Switch NRO0";
constexpr const char* kKip1ViewName = "Switch KIP1";
constexpr const char* kNxExeViewName = "Switch NXEXE";

constexpr uint64_t kDefaultNx64Base = 0x7100000000ULL;
constexpr uint64_t kDefaultNx32Base = 0x00100000ULL;

std::string hex_build_id(const std::array<uint8_t, 32>& id) {
  bool any = false;
  for (uint8_t b : id) {
    if (b != 0) {
      any = true;
      break;
    }
  }
  if (!any) return {};
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');
  for (uint8_t b : id) oss << std::setw(2) << static_cast<unsigned>(b);
  return oss.str();
}

// Shared Switch module mapping + rtld linking + GOT/PLT + unwind + symbol seeding engine
// used uniformly by Switch NSO0, NRO0, KIP1, and multi-NSO NXEXE v2 views!
bool finalize_nx_view(BinaryView* view, std::vector<NxModuleImage>& mods, bool is_64bit,
                      const NxNpdmInfo* npdm, const std::vector<NxExeSymbolEntry>& extra_syms,
                      const std::unordered_map<uint32_t, size_t>& hdr_to_mod_idx,
                      uint64_t& out_entry_point) {
  if (!view || mods.empty()) return false;

  auto main_plat = Platform::GetByName(is_64bit ? "nx-aarch64" : "nx-aarch32");
  auto thumb_plat = is_64bit ? Ref<Platform>() : Platform::GetByName("nx-aarch32-thumb");
  if (!main_plat) {
    LogError("Switch loader: platform '%s' is not registered.", is_64bit ? "nx-aarch64" : "nx-aarch32");
    return false;
  }
  view->SetDefaultArchitecture(main_plat->GetArchitecture());
  view->SetDefaultPlatform(main_plat);

  const bool reopen = is_bndb_reopen(view);
  if (!reopen) {
    if (is_64bit) armgame::platform::define_nx64_types(view);
    else armgame::platform::define_nx32_types(view);
  }

  // Assign page-aligned base addresses for any module with base_addr == 0, then parse MOD0/.dynamic
  // BEFORE advancing `next_va` so MOD0-discovered BSS ranges never overlap the next module!
  uint64_t next_va = is_64bit ? kDefaultNx64Base : kDefaultNx32Base;
  for (auto& m : mods) {
    if (m.base_addr == 0) {
      m.base_addr = align_up64(next_va, 0x1000ULL);
    }
    analyze_nx_module_elf(m);
    const uint64_t mod_end = std::max<uint64_t>(
        m.base_addr + m.flat.size(),
        m.base_addr + static_cast<uint64_t>(m.bss.off) + static_cast<uint64_t>(m.bss.size));
    next_va = align_up64(mod_end + 0x1000ULL, 0x1000ULL);
  }

  // Re-check highest VA after MOD0 may have populated BSS sizes.
  uint64_t max_va = next_va;
  for (const auto& m : mods) {
    const uint64_t end_va = std::max<uint64_t>(
        m.base_addr + m.flat.size(),
        m.base_addr + static_cast<uint64_t>(m.bss.off) + static_cast<uint64_t>(m.bss.size));
    if (end_va > max_va) max_va = end_va;
  }
  const uint64_t extern_base = align_up64(max_va + 0x1000ULL, 0x1000ULL);

  // Two-pass Horizon rtld linking across all modules in-memory before MemoryMap creation!
  NxLinkResult linked = link_nx_modules(mods, is_64bit, extern_base);

  const bool multi_mod = (mods.size() > 1);
  std::vector<std::pair<uint64_t, uint64_t>> code_ranges;

  // Map every module's relocated segments & auto-sections.
  for (size_t mi = 0; mi < mods.size(); ++mi) {
    const auto& m = mods[mi];
    const std::string pfx = multi_mod ? (m.name + ".") : ".";
    const std::string reg_pfx = "nx.mod" + std::to_string(mi);

    auto map_slice = [&](const char* suffix, const NxSegmentRange& seg, uint32_t flags,
                         BNSectionSemantics sem) {
      if (seg.size == 0 || seg.off >= m.flat.size()) return;
      const size_t avail = std::min<size_t>(seg.size, m.flat.size() - seg.off);
      if (avail == 0) return;
      const uint64_t va = m.base_addr + seg.off;
      map_data_region(view, reg_pfx + "." + suffix, va, m.flat.data() + seg.off, avail, flags);
      view->AddAutoSection(pfx + suffix, va, avail, sem);
      if ((flags & SegmentExecutable) != 0) code_ranges.emplace_back(va, va + avail);
    };

    // NRO0 FlagAlignedHeader: first 0x1000 page is read-only header, remaining .text is RX!
    if (m.flag_aligned_header && m.text.off == 0 && m.text.size > 0x1000U) {
      map_slice("hdr", {0, 0x1000U}, SegmentReadable, ReadOnlyDataSectionSemantics);
      map_slice("text", {0x1000U, m.text.size - 0x1000U}, SegmentReadable | SegmentExecutable,
                ReadOnlyCodeSectionSemantics);
    } else {
      map_slice("text", m.text, SegmentReadable | SegmentExecutable, ReadOnlyCodeSectionSemantics);
    }
    map_slice("rodata", m.rodata, SegmentReadable, ReadOnlyDataSectionSemantics);
    map_slice("data", m.data, SegmentReadable | SegmentWritable, ReadWriteDataSectionSemantics);

    // Mark .got / .got.plt with ReadOnlyDataSectionSemantics so BN propagates constant GOT pointers!
    const uint64_t mod_end = m.base_addr + m.flat.size();
    if (m.mod0 && m.mod0->lny_got_end_va > m.mod0->lny_got_start_va &&
        m.mod0->lny_got_start_va >= m.base_addr && m.mod0->lny_got_end_va <= mod_end) {
      view->AddAutoSection(pfx + "got", m.mod0->lny_got_start_va,
                           m.mod0->lny_got_end_va - m.mod0->lny_got_start_va,
                           ReadOnlyDataSectionSemantics);
    } else if (m.dyn && m.dyn->pltgot_va != 0) {
      uint64_t got_lo = m.dyn->pltgot_va;
      uint64_t got_hi = m.dyn->pltgot_va;
      const uint64_t w = is_64bit ? 8ULL : 4ULL;
      for (const auto& [gva, _] : linked.got_targets) {
        if (gva >= m.base_addr + m.data.off && gva < m.base_addr + m.data.off + m.data.size) {
          got_lo = std::min(got_lo, gva);
          got_hi = std::max(got_hi, gva + w);
        }
      }
      if (got_hi > got_lo && (got_hi - got_lo) <= 0x400000ULL) {
        view->AddAutoSection(pfx + "got", got_lo, got_hi - got_lo, ReadOnlyDataSectionSemantics);
      }
    }

    // Carve BSS cleanly after .data without overlapping .data.
    if (m.bss.size > 0) {
      std::vector<AddrRange> occ;
      if (m.data.size > 0) occ.push_back({m.base_addr + m.data.off, m.base_addr + m.data.off + m.data.size});
      for (const auto& piece : subtract_ranges(m.base_addr + m.bss.off, m.bss.size, occ)) {
        view->AddAutoSegment(piece.start, piece.end - piece.start, 0, 0, SegmentReadable | SegmentWritable);
        view->AddAutoSection(pfx + "bss", piece.start, piece.end - piece.start,
                             ReadWriteDataSectionSemantics);
      }
    }
  }

  // Non-exec compact .extern segment for unresolved imports (never disassembled!).
  if (!linked.extern_symbols.empty()) {
    const uint64_t ext_len = align_up64(linked.extern_end_va - extern_base, 0x1000ULL);
    view->AddAutoSegment(extern_base, ext_len, 0, 0, SegmentReadable);
    view->AddAutoSection(".extern", extern_base, ext_len, ExternalSectionSemantics);
  }

  // Pick entry point: prefer `main` module if present in multi-NSO bundle, else module 0.
  size_t entry_mod_idx = 0;
  for (size_t i = 0; i < mods.size(); ++i) {
    if (mods[i].name == "main") {
      entry_mod_idx = i;
      break;
    }
  }
  const auto& emod = mods[entry_mod_idx];
  uint64_t entry_va = emod.base_addr + emod.text.off;
  if (emod.flag_aligned_header && emod.text.off == 0 && emod.text.size > 0x1000U) {
    entry_va += 0x1000ULL;
  }
  // If entry word is 0 (null start stub), prefer DT_INIT if valid!
  bool entry_is_thumb = false;
  const uint64_t entry_off = entry_va - emod.base_addr;
  if (entry_off + 4ULL <= emod.flat.size() && rd_u32_le(emod.flat.data() + entry_off) == 0U &&
      emod.dyn && emod.dyn->init_va != 0) {
    const bool init_thumb = !is_64bit && ((emod.dyn->init_va & 1ULL) != 0ULL);
    const uint64_t init_va = init_thumb ? (emod.dyn->init_va & ~1ULL) : emod.dyn->init_va;
    if (view->IsOffsetExecutable(init_va)) {
      entry_va = init_va;
      entry_is_thumb = init_thumb;
    }
  }
  out_entry_point = entry_va;

  if (!reopen) {
    const size_t ptr_sz = is_64bit ? 8U : 4U;
    auto const_pvoid = Type::PointerType(ptr_sz, Type::VoidType(), true);

    // 1. Define ExternalSymbols in .extern (demangled, with function or slot-sized DataVars).
    for (const auto& [ename, eva] : linked.extern_symbols) {
      const auto sit = linked.extern_slot_sizes.find(ename);
      const uint64_t slot_sz = (sit != linked.extern_slot_sizes.end()) ? sit->second : ptr_sz;
      define_extern_symbol(view, ename, eva, slot_sz, ptr_sz, main_plat);
    }

    // 2. Define const pointer DataVars & ImportAddressSymbols on resolved GOT slots (without
    //    appending "@got": BN renders @GOT automatically and derives PLT names from these symbols).
    for (const auto& [gva, target] : linked.got_targets) {
      (void)target;
      Ref<Type> got_type = const_pvoid;
      if (auto sit = linked.got_sym_names.find(gva); sit != linked.got_sym_names.end()) {
        Ref<Type> dem_type =
            define_maybe_demangled(view, ImportAddressSymbol, sit->second, gva, main_plat, false);
        if (dem_type && dem_type->GetClass() == FunctionTypeClass) {
          got_type = Type::PointerType(ptr_sz, dem_type, true);
        }
      }
      view->DefineDataVariable(gva, got_type);
    }

    // 3. Per-module symbols, unwind functions, init/fini arrays, PLT stubs, and metadata!
    std::vector<Ref<Metadata>> api_md;
    for (size_t mi = 0; mi < mods.size(); ++mi) {
      const auto& m = mods[mi];
      const uint64_t text_lo = m.base_addr + m.text.off;
      const uint64_t text_hi = text_lo + m.text.size;

      // .dynsym exports (demangled with BN 6.0 DemangleGNU3 + function prototypes!)
      if (m.dyn) {
        for (const auto& sym : m.dyn->symbols) {
          if (sym.shndx == 0 || sym.name.empty()) continue;
          const uint64_t raw_va = m.base_addr + sym.value;
          const bool is_func = (sym.type == 2U /* STT_FUNC */) ||
                               (sym.type == 0U && (raw_va & ~1ULL) >= text_lo && (raw_va & ~1ULL) < text_hi);
          const bool is_thumb = !is_64bit && is_func && ((raw_va & 1ULL) != 0ULL);
          const uint64_t va = is_func ? (raw_va & ~1ULL) : raw_va;
          if (!view->IsValidOffset(va)) continue;
          Platform* tp = is_thumb ? thumb_plat.GetPtr() : main_plat.GetPtr();
          define_maybe_demangled(view, is_func ? FunctionSymbol : DataSymbol, sym.name, va, tp, is_func);
        }

        // Seed DT_INIT, DT_FINI, DT_PREINIT_ARRAY, DT_INIT_ARRAY, DT_FINI_ARRAY (post-reloc!).
        auto seed_init_fn = [&](uint64_t raw_va) {
          if (raw_va == 0 || raw_va == ~0ULL) return;
          const bool is_thumb = !is_64bit && ((raw_va & 1ULL) != 0ULL);
          const uint64_t va = is_64bit ? raw_va : (raw_va & ~1ULL);
          if (view->IsOffsetExecutable(va)) {
            Platform* tp = (is_thumb && thumb_plat) ? thumb_plat.GetPtr() : main_plat.GetPtr();
            view->AddFunctionForAnalysis(tp, va);
          }
        };
        if (m.dyn->init_va != 0) seed_init_fn(m.dyn->init_va);
        if (m.dyn->fini_va != 0) seed_init_fn(m.dyn->fini_va);

        auto walk_ptr_array = [&](uint64_t arr_va, uint64_t arr_sz) {
          if (arr_va == 0 || arr_sz == 0) return;
          const size_t n = std::min<size_t>(static_cast<size_t>(arr_sz / ptr_sz), 8192U);
          for (size_t i = 0; i < n; ++i) {
            uint8_t b[8]{};
            if (view->Read(b, arr_va + i * ptr_sz, ptr_sz) != ptr_sz) break;
            const uint64_t fptr = is_64bit ? rd_u64_le(b) : static_cast<uint64_t>(rd_u32_le(b));
            seed_init_fn(fptr);
          }
        };
        walk_ptr_array(m.dyn->preinit_array_va, m.dyn->preinit_arraysz);
        walk_ptr_array(m.dyn->init_array_va, m.dyn->init_arraysz);
        walk_ptr_array(m.dyn->fini_array_va, m.dyn->fini_arraysz);
      }

      // Instant function discovery via .eh_frame_hdr/.eh_frame (AArch64) or .ARM.exidx (AArch32)!
      for (uint64_t fn_va : parse_nx_unwind_functions(m, is_64bit)) {
        if (!view->IsOffsetExecutable(fn_va)) continue;
        if (!is_64bit) {
          // AArch32 .ARM.exidx omits Thumb bit 0: do not add conflicting ARM duplicates on .dynsym
          // Thumb functions, and use Thumb platform for halfword-aligned (`addr % 4 == 2`) entries.
          if (!view->GetAnalysisFunctionsForAddress(fn_va).empty()) continue;
          Platform* tp = ((fn_va & 3ULL) != 0ULL && thumb_plat) ? thumb_plat.GetPtr() : main_plat.GetPtr();
          view->AddFunctionForAnalysis(tp, fn_va);
        } else {
          view->AddFunctionForAnalysis(main_plat, fn_va);
        }
      }

      // Fast C++ AArch64 PLT scanner: name every PLT stub cleanly!
      if (is_64bit) {
        for (const auto& stub : scan_aarch64_plt_stubs(m)) {
          if (auto nit = linked.got_sym_names.find(stub.got_va); nit != linked.got_sym_names.end()) {
            if (!view->GetSymbolByAddress(stub.stub_va)) {
              define_maybe_demangled(view, ImportedFunctionSymbol, nit->second, stub.stub_va,
                                     main_plat, true);
            }
          }
        }
      }

      for (const auto& api : m.api_info_entries) {
        api_md.push_back(new Metadata(api));
      }
      if (m.zbic_warning) {
        LogWarn("Switch NSO0 '%s': ZBIC compression flag (0x80) is set; binary may not be standard LZ4.",
                m.name.c_str());
      }
    }

    // Apply optional bundled symbols from NXEXE v2.
    for (const auto& s : extra_syms) {
      const bool is_data = (s.kind == 2U);
      const bool is_thumb = !is_64bit && ((s.kind == 3U) || (!is_data && (s.addr & 1ULL) != 0ULL));
      uint64_t raw_va = s.addr;
      if (!view->IsValidOffset(is_data ? raw_va : (raw_va & ~1ULL))) {
        if (auto mit = hdr_to_mod_idx.find(s.mod_idx); mit != hdr_to_mod_idx.end()) {
          raw_va = mods[mit->second].base_addr + raw_va;
        } else if (hdr_to_mod_idx.empty() && s.mod_idx < mods.size()) {
          raw_va = mods[s.mod_idx].base_addr + raw_va;
        }
      }
      const uint64_t va = is_data ? raw_va : (raw_va & ~1ULL);
      if (!view->IsValidOffset(va)) continue;
      define_maybe_demangled(view, is_data ? DataSymbol : FunctionSymbol, s.name, va,
                             is_thumb ? thumb_plat.GetPtr() : main_plat.GetPtr(), !is_data);
    }

    // Entry points for all modules (primary entry + each module's entry).
    Platform* entry_plat = (entry_is_thumb && thumb_plat) ? thumb_plat.GetPtr() : main_plat.GetPtr();
    view->AddEntryPointForAnalysis(entry_plat, out_entry_point);
    if (!view->GetSymbolByAddress(out_entry_point)) {
      view->DefineAutoSymbol(new Symbol(FunctionSymbol, "_start", out_entry_point));
    }

    // Build concise summary comment at entry point & persist metadata.
    std::ostringstream oss;
    oss << view->GetTypeName() << " (" << (is_64bit ? "AArch64" : "AArch32") << ")";
    if (npdm && !npdm->title_name.empty()) oss << " | Title: " << npdm->title_name;
    if (npdm && npdm->program_id != 0) oss << " | ProgramID: " << hex_u64(npdm->program_id);
    else if (mods[0].kip_program_id != 0) oss << " | ProgramID: " << hex_u64(mods[0].kip_program_id);
    if (multi_mod) {
      oss << " | Modules (" << mods.size() << "): ";
      for (size_t i = 0; i < mods.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << mods[i].name << "@" << hex_u64(mods[i].base_addr);
      }
    } else if (auto bid = hex_build_id(mods[0].build_id); !bid.empty()) {
      oss << " | BuildID: " << bid.substr(0, 16);
    }
    if (!api_md.empty()) {
      oss << "\nSDK/Middleware (" << api_md.size() << "): ";
      for (size_t i = 0; i < std::min<size_t>(api_md.size(), 6U); ++i) {
        if (i > 0) oss << "; ";
        oss << api_md[i]->GetString();
      }
    }
    view->SetCommentForAddress(out_entry_point, oss.str());

    if (!api_md.empty()) {
      view->StoreMetadata("nx.api_info", new Metadata(api_md), MetadataStorePersistent);
    }
    if (npdm) {
      std::map<std::string, Ref<Metadata>> nmd;
      nmd["title_name"] = new Metadata(npdm->title_name);
      nmd["program_id"] = new Metadata(npdm->program_id);
      nmd["is_64bit"] = new Metadata(npdm->is_64bit);
      std::vector<Ref<Metadata>> sacs;
      for (const auto& s : npdm->sac_services) sacs.push_back(new Metadata(s));
      nmd["sac_services"] = new Metadata(sacs);
      std::vector<Ref<Metadata>> svcs;
      for (uint8_t id : npdm->allowed_svcs) svcs.push_back(new Metadata(static_cast<uint64_t>(id)));
      nmd["allowed_svcs"] = new Metadata(svcs);
      view->StoreMetadata("nx.npdm", new Metadata(nmd), MetadataStorePersistent);
    } else if (mods[0].kind == NxModuleKind::Kip && !mods[0].kip_allowed_svcs.empty()) {
      std::vector<Ref<Metadata>> svcs;
      for (uint8_t id : mods[0].kip_allowed_svcs) svcs.push_back(new Metadata(static_cast<uint64_t>(id)));
      view->StoreMetadata("nx.kip.allowed_svcs", new Metadata(svcs), MetadataStorePersistent);
    }

    store_armgame_context(view, "nx", is_64bit ? "aapcs64" : "hard", code_ranges);
  }

  armgame::analysis::ensure_edit_notification(view);
  return true;
}

// ---- Concrete BinaryView Subclasses ----

class NxSingleModuleView : public BinaryView {
 public:
  NxSingleModuleView(const char* view_name, BinaryView* data, NxModuleKind kind)
      : BinaryView(view_name, data->GetFile(), data), m_kind(kind) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    DataBuffer all = raw->ReadBuffer(0, static_cast<size_t>(raw->GetLength()));
    const auto* bytes = static_cast<const uint8_t*>(all.GetData());

    NxModuleImage mod;
    bool ok = false;
    switch (m_kind) {
      case NxModuleKind::Nso: ok = parse_nso0(bytes, all.GetLength(), mod); break;
      case NxModuleKind::Nro: ok = parse_nro0(bytes, all.GetLength(), mod); break;
      case NxModuleKind::Kip: ok = parse_kip1(bytes, all.GetLength(), mod); break;
      default: return false;
    }
    if (!ok) return false;

    // Pre-probe arch via MOD0/.dynamic if not explicitly specified by header (KIP1 sets has_explicit_arch).
    if (!mod.has_explicit_arch) {
      mod.base_addr = kDefaultNx64Base;
      analyze_nx_module_elf(mod);
      mod.base_addr = mod.is_64bit ? kDefaultNx64Base : kDefaultNx32Base;
      mod.mod0.reset();
      mod.dyn.reset();
    }
    m_is_64bit = mod.is_64bit;
    std::vector<NxModuleImage> mods;
    mods.push_back(std::move(mod));
    return finalize_nx_view(this, mods, m_is_64bit, nullptr, {}, {}, m_entry_point);
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return m_is_64bit ? 8 : 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  NxModuleKind m_kind;
  bool m_is_64bit = true;
  uint64_t m_entry_point = 0;
};

class NxExeView : public BinaryView {
 public:
  explicit NxExeView(BinaryView* data) : BinaryView(kNxExeViewName, data->GetFile(), data) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    DataBuffer all = raw->ReadBuffer(0, static_cast<size_t>(raw->GetLength()));
    const auto* bytes = static_cast<const uint8_t*>(all.GetData());

    NxExeHeader hdr;
    if (!parse_nxexe_v2(bytes, all.GetLength(), hdr)) return false;

    std::optional<NxNpdmInfo> npdm;
    std::vector<NxModuleImage> mods;
    bool is_64bit = (hdr.flags & 1U) == 0U;

    // Pre-scan NPDM first so `is_64bit` is resolved before constructing executable modules.
    for (const auto& entry : hdr.modules) {
      if (entry.kind != NxModuleKind::Npdm) continue;
      NxNpdmInfo tmp;
      if (parse_npdm(bytes + entry.payload_off, entry.payload_size, tmp)) {
        is_64bit = tmp.is_64bit;
        npdm = std::move(tmp);
        break;
      }
    }

    std::unordered_map<uint32_t, size_t> hdr_to_mod_idx;
    for (size_t hi = 0; hi < hdr.modules.size(); ++hi) {
      const auto& entry = hdr.modules[hi];
      if (entry.kind == NxModuleKind::Npdm) continue;
      const uint8_t* pay = bytes + entry.payload_off;

      NxModuleImage mod;
      mod.name = entry.name.empty() ? ("mod_" + std::to_string(mods.size())) : entry.name;
      mod.kind = entry.kind;
      mod.base_addr = entry.base_addr;
      mod.text = {entry.text_off, entry.text_size};
      mod.rodata = {entry.rodata_off, entry.rodata_size};
      mod.data = {entry.data_off, entry.data_size};
      mod.bss = {entry.bss_off, entry.bss_size};
      mod.mod0_off = entry.mod0_off;
      mod.flag_aligned_header = (entry.flags & 2U) != 0U;
      mod.build_id = entry.build_id;
      mod.has_explicit_arch = true;
      mod.is_64bit = is_64bit;
      mod.flat.assign(pay, pay + entry.payload_size);
      hdr_to_mod_idx[static_cast<uint32_t>(hi)] = mods.size();
      mods.push_back(std::move(mod));
    }
    if (mods.empty()) return false;

    // Assign default base if header supplied an explicit container base and mod[0] didn't specify one.
    if (hdr.base_addr != 0 && mods[0].base_addr == 0) {
      mods[0].base_addr = hdr.base_addr;
    }

    m_is_64bit = is_64bit;
    return finalize_nx_view(this, mods, m_is_64bit, npdm ? &*npdm : nullptr, hdr.symbols,
                            hdr_to_mod_idx, m_entry_point);
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return m_is_64bit ? 8 : 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_is_64bit = true;
  uint64_t m_entry_point = 0;
};

// ---- BinaryViewTypes ----

class Nso0ViewType : public BinaryViewType {
 public:
  Nso0ViewType() : BinaryViewType(kNso0ViewName, "Nintendo Switch NSO0") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new NxSingleModuleView(kNso0ViewName, data, NxModuleKind::Nso); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new NxSingleModuleView(kNso0ViewName, data, NxModuleKind::Nso); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x100U) return false;
    DataBuffer h = data->ReadBuffer(0, 0x100U);
    return is_nso0_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

class Nro0ViewType : public BinaryViewType {
 public:
  Nro0ViewType() : BinaryViewType(kNro0ViewName, "Nintendo Switch NRO0") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new NxSingleModuleView(kNro0ViewName, data, NxModuleKind::Nro); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new NxSingleModuleView(kNro0ViewName, data, NxModuleKind::Nro); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x80U) return false;
    DataBuffer h = data->ReadBuffer(0, 0x80U);
    return is_nro0_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

class Kip1ViewType : public BinaryViewType {
 public:
  Kip1ViewType() : BinaryViewType(kKip1ViewName, "Nintendo Switch KIP1") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new NxSingleModuleView(kKip1ViewName, data, NxModuleKind::Kip); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new NxSingleModuleView(kKip1ViewName, data, NxModuleKind::Kip); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x100U) return false;
    DataBuffer h = data->ReadBuffer(0, 0x100U);
    return is_kip1_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

class NxExeViewType : public BinaryViewType {
 public:
  NxExeViewType() : BinaryViewType(kNxExeViewName, "Nintendo Switch NXEXE v2") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new NxExeView(data); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new NxExeView(data); }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < kNxExeHeaderSize) return false;
    DataBuffer h = data->ReadBuffer(0, kNxExeHeaderSize);
    return is_nxexe_v2_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

} // namespace

void register_nx_view_types() {
  static Nso0ViewType* s_nso = new Nso0ViewType();
  static Nro0ViewType* s_nro = new Nro0ViewType();
  static Kip1ViewType* s_kip = new Kip1ViewType();
  static NxExeViewType* s_nxexe = new NxExeViewType();
  BinaryViewType::Register(s_nso);
  BinaryViewType::Register(s_nro);
  BinaryViewType::Register(s_kip);
  BinaryViewType::Register(s_nxexe);
}

} // namespace armgame::loader

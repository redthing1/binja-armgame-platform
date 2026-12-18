#include "loader/nx_view.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <limits>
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

bool is_arm_mapping_symbol(const std::string& name) {
  if (name.size() < 2 || name[0] != '$') return false;
  const char c = name[1];
  if (c != 'x' && c != 'd' && c != 'a' && c != 't') return false;
  return name.size() == 2 || name[2] == '.';
}

BNSymbolBinding elf_binding_to_bn(uint8_t bind) {
  switch (bind) {
    case 0U: return LocalBinding;
    case 1U: return GlobalBinding;
    case 2U: return WeakBinding;
    default: return NoBinding;
  }
}

// Heuristic for AArch32 `.ARM.exidx` entries (which strip Thumb bit 0):
// halfword-aligned entries are guaranteed Thumb; 4-byte-aligned entries starting with a classic
// Thumb-1 `push {..., lr}` (0xB5xx) or Thumb-2 `push.w {..., lr}` (0xE92D) are also Thumb.
bool exidx_entry_looks_thumb(const NxModuleImage& mod, uint64_t fn_va) {
  if ((fn_va & 3ULL) != 0ULL) return true;
  if (fn_va < mod.base_addr) return false;
  const uint64_t rel = fn_va - mod.base_addr;
  if (rel + 4ULL > mod.flat.size()) return false;
  const uint16_t hw0 = rd_u16_le(mod.flat.data() + rel);
  const uint16_t hw1 = rd_u16_le(mod.flat.data() + rel + 2U);
  if ((hw0 & 0xFF00U) == 0xB500U) return true;
  if (hw0 == 0xE92DU && (hw1 & 0x4000U) != 0U) return true;
  return false;
}

uint64_t module_entry_va(const NxModuleImage& mod, bool is_64bit, bool& out_thumb) {
  out_thumb = false;
  const uint64_t text_lo = mod.base_addr + mod.text.off;
  const uint64_t text_hi = text_lo + mod.text.size;
  uint64_t entry_va = text_lo;
  if (mod.flag_aligned_header && mod.text.off == 0 && mod.text.size > 0x1000U) {
    entry_va += 0x1000ULL;
  }
  const uint64_t entry_off = entry_va - mod.base_addr;
  if (entry_off + 4ULL <= mod.flat.size() && rd_u32_le(mod.flat.data() + entry_off) == 0U &&
      mod.dyn && mod.dyn->init_va != 0) {
    const bool init_thumb = !is_64bit && ((mod.dyn->init_va & 1ULL) != 0ULL);
    const uint64_t init_va = init_thumb ? (mod.dyn->init_va & ~1ULL) : mod.dyn->init_va;
    if (init_va >= text_lo && init_va < text_hi) {
      entry_va = init_va;
      out_thumb = init_thumb;
    }
  }
  return entry_va;
}

// Shared Switch module mapping + rtld linking + GOT/PLT + unwind + symbol seeding engine
// used uniformly by Switch NSO0, NRO0, KIP1, and multi-NSO NXEXE v2 views.
bool finalize_nx_view(BinaryView* view, std::vector<NxModuleImage>& mods, bool is_64bit,
                      bool parse_only, const NxNpdmInfo* npdm,
                      const std::vector<NxExeSymbolEntry>& extra_syms,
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

  auto checked_add = [](uint64_t a, uint64_t b, uint64_t& out) -> bool {
    if (a > std::numeric_limits<uint64_t>::max() - b) return false;
    out = a + b;
    return true;
  };
  auto checked_align_up = [](uint64_t v, uint64_t align, uint64_t& out) -> bool {
    if (v > std::numeric_limits<uint64_t>::max() - (align - 1ULL)) return false;
    out = (v + (align - 1ULL)) & ~(align - 1ULL);
    return true;
  };

  // Assign page-aligned base addresses for any module with base_addr == 0, then parse MOD0/.dynamic
  // BEFORE advancing `next_va` so MOD0-discovered BSS ranges never overlap the next module.
  uint64_t next_va = is_64bit ? kDefaultNx64Base : kDefaultNx32Base;
  for (auto& m : mods) {
    if (m.base_addr == 0) {
      if (!checked_align_up(next_va, 0x1000ULL, m.base_addr)) return false;
    }
    analyze_nx_module_elf(m);
    uint64_t flat_end = 0;
    uint64_t text_start = 0, text_end = 0;
    uint64_t ro_start = 0, ro_end = 0;
    uint64_t bss_start = 0, bss_end = 0;
    uint64_t data_start = 0, data_end = 0;
    if (!checked_add(m.base_addr, m.flat.size(), flat_end) ||
        !checked_add(m.base_addr, static_cast<uint64_t>(m.text.off), text_start) ||
        !checked_add(text_start, static_cast<uint64_t>(m.text.size), text_end) ||
        !checked_add(m.base_addr, static_cast<uint64_t>(m.rodata.off), ro_start) ||
        !checked_add(ro_start, static_cast<uint64_t>(m.rodata.size), ro_end) ||
        !checked_add(m.base_addr, static_cast<uint64_t>(m.bss.off), bss_start) ||
        !checked_add(bss_start, static_cast<uint64_t>(m.bss.size), bss_end) ||
        !checked_add(m.base_addr, static_cast<uint64_t>(m.data.off), data_start) ||
        !checked_add(data_start, static_cast<uint64_t>(m.data.size), data_end)) {
      LogError("Switch loader: module '%s' address range overflows 64-bit address space.", m.name.c_str());
      return false;
    }
    const uint64_t mod_end = std::max<uint64_t>({flat_end, text_end, ro_end, bss_end, data_end});
    uint64_t padded_end = 0;
    uint64_t aligned_end = 0;
    if (!checked_add(mod_end, 0x1000ULL, padded_end) ||
        !checked_align_up(padded_end, 0x1000ULL, aligned_end)) {
      LogError("Switch loader: module '%s' end address overflows 64-bit address space.", m.name.c_str());
      return false;
    }
    next_va = std::max(next_va, aligned_end);
  }

  // Pick entry point: prefer `main` module if present in multi-NSO bundle, else module 0.
  size_t entry_mod_idx = 0;
  for (size_t i = 0; i < mods.size(); ++i) {
    if (mods[i].name == "main") {
      entry_mod_idx = i;
      break;
    }
  }
  bool entry_is_thumb = false;
  out_entry_point = module_entry_va(mods[entry_mod_idx], is_64bit, entry_is_thumb);
  view->SetOriginalImageBase(mods[entry_mod_idx].base_addr);

  if (parse_only) return true;

  if (!reopen) {
    if (is_64bit) armgame::platform::define_nx64_types(view);
    else armgame::platform::define_nx32_types(view);
  }

  uint64_t max_va = next_va;
  for (const auto& m : mods) {
    const uint64_t end_va = std::max<uint64_t>(
        m.base_addr + m.flat.size(),
        m.base_addr + static_cast<uint64_t>(m.bss.off) + static_cast<uint64_t>(m.bss.size));
    if (end_va > max_va) max_va = end_va;
  }
  uint64_t extern_padded = 0;
  uint64_t extern_base = 0;
  if (!checked_add(max_va, 0x1000ULL, extern_padded) ||
      !checked_align_up(extern_padded, 0x1000ULL, extern_base)) {
    LogError("Switch loader: .extern base address overflows 64-bit address space.");
    return false;
  }

  // Two-pass Horizon rtld linking across all modules in-memory before MemoryMap creation.
  NxLinkResult linked = link_nx_modules(mods, is_64bit, extern_base);

  const bool multi_mod = (mods.size() > 1);
  const uint64_t ptr_w = is_64bit ? 8ULL : 4ULL;
  std::vector<std::pair<uint64_t, uint64_t>> code_ranges;

  view->BeginBulkAddSegments();

  // Map every module's relocated segments & non-overlapping auto-sections.
  for (size_t mi = 0; mi < mods.size(); ++mi) {
    const auto& m = mods[mi];
    const std::string pfx = multi_mod ? (m.name + ".") : ".";
    const std::string reg_pfx = "nx.mod" + std::to_string(mi);

    auto map_slice = [&](const char* suffix, const NxSegmentRange& seg, uint32_t flags,
                         BNSectionSemantics sem, bool add_section) {
      if (seg.size == 0 || seg.off >= m.flat.size()) return;
      const size_t avail = std::min<size_t>(seg.size, m.flat.size() - seg.off);
      if (avail == 0) return;
      const uint64_t va = m.base_addr + seg.off;
      map_data_region(view, reg_pfx + "." + suffix, va, m.flat.data() + seg.off, avail, flags);
      if (add_section) {
        view->AddAutoSection(pfx + suffix, va, avail, sem);
      }
      if ((flags & SegmentExecutable) != 0) code_ranges.emplace_back(va, va + avail);
    };

    if (m.flag_aligned_header && m.text.off == 0 && m.text.size > 0x1000U) {
      map_slice("hdr", {0, 0x1000U}, SegmentReadable, ReadOnlyDataSectionSemantics, true);
      map_slice("text", {0x1000U, m.text.size - 0x1000U}, SegmentReadable | SegmentExecutable,
                ReadOnlyCodeSectionSemantics, true);
    } else {
      map_slice("text", m.text, SegmentReadable | SegmentExecutable, ReadOnlyCodeSectionSemantics, true);
    }
    map_slice("rodata", m.rodata, SegmentReadable, ReadOnlyDataSectionSemantics, true);

    // Map .data region, then carve non-overlapping .data.rel.ro, .got, and writable .data sections.
    if (m.data.size > 0 && m.data.off < m.flat.size()) {
      const size_t data_avail = std::min<size_t>(m.data.size, m.flat.size() - m.data.off);
      const uint64_t data_lo = m.base_addr + m.data.off;
      const uint64_t data_hi = data_lo + data_avail;
      map_slice("data", m.data, SegmentReadable | SegmentWritable, ReadWriteDataSectionSemantics, false);

      std::vector<AddrRange> ro_occupied;

      // 1) Explicit LNY0 GOT bounds, or contiguous runs of GOT slots (gap <= 0x100) inside .data.
      std::vector<AddrRange> got_ranges;
      if (m.mod0 && m.mod0->lny_got_end_va > m.mod0->lny_got_start_va &&
          m.mod0->lny_got_start_va >= data_lo && m.mod0->lny_got_end_va <= data_hi) {
        got_ranges.push_back({m.mod0->lny_got_start_va, m.mod0->lny_got_end_va});
      } else {
        std::vector<uint64_t> slot_vas;
        for (const auto& [gva, _] : linked.got_slots) {
          if (gva >= data_lo && gva + ptr_w <= data_hi) slot_vas.push_back(gva);
        }
        if (m.dyn && m.dyn->pltgot_va >= data_lo && m.dyn->pltgot_va + ptr_w <= data_hi) {
          slot_vas.push_back(m.dyn->pltgot_va);
        }
        std::sort(slot_vas.begin(), slot_vas.end());
        slot_vas.erase(std::unique(slot_vas.begin(), slot_vas.end()), slot_vas.end());
        for (uint64_t gva : slot_vas) {
          if (!got_ranges.empty() && gva <= got_ranges.back().end + 0x100ULL) {
            got_ranges.back().end = std::max(got_ranges.back().end, gva + ptr_w);
          } else {
            got_ranges.push_back({gva, gva + ptr_w});
          }
        }
      }
      for (size_t gi = 0; gi < got_ranges.size(); ++gi) {
        const auto& r = got_ranges[gi];
        view->AddAutoSection(unique_section_name(pfx + "got", gi), r.start, r.end - r.start,
                             ReadOnlyDataSectionSemantics);
        ro_occupied.push_back(r);
      }

      // 2) LNY1 / LNY2 `.data.rel.ro` range carved around `.got` (enables BN Itanium RTTI scanning!).
      if (m.mod0 && m.mod0->full_relro_end_va > m.mod0->relro_start_va) {
        const uint64_t relro_lo = std::max(m.mod0->relro_start_va, data_lo);
        const uint64_t relro_hi = std::min(m.mod0->full_relro_end_va, data_hi);
        if (relro_hi > relro_lo) {
          const auto relro_pieces = subtract_ranges(relro_lo, relro_hi - relro_lo, ro_occupied);
          for (size_t ri = 0; ri < relro_pieces.size(); ++ri) {
            const auto& r = relro_pieces[ri];
            view->AddAutoSection(unique_section_name(pfx + "data.rel.ro", ri), r.start, r.end - r.start,
                                 ReadOnlyDataSectionSemantics);
            ro_occupied.push_back(r);
          }
        }
      }

      // 3) Remaining writable `.data` pieces.
      const auto data_pieces = subtract_ranges(data_lo, data_avail, ro_occupied);
      for (size_t di = 0; di < data_pieces.size(); ++di) {
        const auto& r = data_pieces[di];
        view->AddAutoSection(unique_section_name(pfx + "data", di), r.start, r.end - r.start,
                             ReadWriteDataSectionSemantics);
      }
    }

    // Carve BSS cleanly after .data without overlapping .data.
    if (m.bss.size > 0) {
      std::vector<AddrRange> occ;
      if (m.data.size > 0) occ.push_back({m.base_addr + m.data.off, m.base_addr + m.data.off + m.data.size});
      const auto bss_pieces = subtract_ranges(m.base_addr + m.bss.off, m.bss.size, occ);
      for (size_t bi = 0; bi < bss_pieces.size(); ++bi) {
        const auto& piece = bss_pieces[bi];
        view->AddAutoSegment(piece.start, piece.end - piece.start, 0, 0, SegmentReadable | SegmentWritable);
        view->AddAutoSection(unique_section_name(pfx + "bss", bi), piece.start, piece.end - piece.start,
                             ReadWriteDataSectionSemantics);
      }
    }
  }

  // Non-exec compact .extern segment for unresolved imports (never disassembled).
  linked.extern_alloc.map_section(view);
  view->EndBulkAddSegments();

  // ALWAYS define auto ExternalSymbols in `.extern` on both fresh open and `.bndb` reopen
  // (BN strips auto ExternalSymbols on snapshot deserialize and replays user renames after Init).
  linked.extern_alloc.define_symbols(view, main_plat, reopen);

  if (!reopen) {
    BulkSymbolModification bulk_syms(view);
    const DemangleSettings dcfg = DemangleSettings::for_view(view);
    const size_t ptr_sz = static_cast<size_t>(ptr_w);
    auto const_pvoid = Type::PointerType(ptr_sz, Type::VoidType(), true);
    auto u_word = Type::IntegerType(ptr_sz, false);
    auto init_fn_ptr = Type::PointerType(ptr_sz, Type::FunctionType(Type::VoidType(), nullptr, {}), true);

    // 1. GOT slots: only tag EXTERNAL imports as ImportAddressSymbol; in-image/cross-NSO and
    //    IRELATIVE slots receive typed const pointer DataVariables without misleading import tags.
    std::unordered_map<uint64_t, Ref<Symbol>> ext_got_syms;
    for (const auto& [gva, slot] : linked.got_slots) {
      if (!view->IsValidOffset(gva)) continue;
      Ref<Type> got_type = const_pvoid;
      if (slot.is_external && !slot.sym_name.empty()) {
        DemangledSymbol dem =
            define_maybe_demangled(view, ImportAddressSymbol, slot.sym_name, gva, main_plat, false,
                                   NoBinding, &dcfg);
        if (dem.symbol) ext_got_syms[gva] = dem.symbol;
        if (dem.type && dem.type->GetClass() == FunctionTypeClass) {
          got_type = Type::PointerType(ptr_sz, dem.type, true);
        }
      }
      view->DefineDataVariable(gva, got_type);
    }

    // 1b. R_*_COPY data imports, TLS descriptor slots, and IRELATIVE resolver functions.
    for (const auto& [cva, cname] : linked.copy_imports) {
      if (view->IsValidOffset(cva)) {
        define_maybe_demangled(view, ImportedDataSymbol, cname, cva, main_plat, false, NoBinding, &dcfg);
      }
    }
    for (uint64_t tva : linked.tls_slots) {
      if (view->IsValidOffset(tva)) {
        DataVariable existing;
        if (!view->GetDataVariableAtAddress(tva, existing)) {
          view->DefineDataVariable(tva, u_word);
        }
      }
    }
    for (uint64_t rva : linked.irelative_resolvers) {
      const bool is_thumb = !is_64bit && ((rva & 1ULL) != 0ULL);
      const uint64_t va = is_64bit ? rva : (rva & ~1ULL);
      if (view->IsOffsetExecutable(va)) {
        const Ref<Platform>& tp = (is_thumb && thumb_plat) ? thumb_plat : main_plat;
        view->AddFunctionForAnalysis(tp, va);
      }
    }

    // 2. Per-module exports, init/fini arrays, unwind functions, PLT stubs, and metadata.
    std::vector<Ref<Metadata>> api_md;
    for (size_t mi = 0; mi < mods.size(); ++mi) {
      const auto& m = mods[mi];
      const uint64_t text_lo = m.base_addr + m.text.off;
      const uint64_t text_hi = text_lo + m.text.size;

      if (m.dyn) {
        for (const auto& sym : m.dyn->symbols) {
          if (sym.shndx == 0 || sym.shndx == 0xFFF1U || sym.shndx == 0xFFF2U ||
              sym.type == 6U /* STT_TLS */ || sym.name.empty() || is_arm_mapping_symbol(sym.name)) {
            continue;
          }
          const uint64_t raw_va = m.base_addr + sym.value;
          const bool is_func = (sym.type == 2U /* STT_FUNC */ || sym.type == 10U /* STT_GNU_IFUNC */) ||
                               (sym.type == 0U && (raw_va & ~1ULL) >= text_lo && (raw_va & ~1ULL) < text_hi);
          const bool is_thumb = !is_64bit && is_func && ((raw_va & 1ULL) != 0ULL);
          const uint64_t va = is_func ? (raw_va & ~1ULL) : raw_va;
          if (!view->IsValidOffset(va)) continue;
          const Ref<Platform>& tp = (is_thumb && thumb_plat) ? thumb_plat : main_plat;
          define_maybe_demangled(view, is_func ? FunctionSymbol : DataSymbol, sym.name, va, tp,
                                 is_func, elf_binding_to_bn(sym.bind), &dcfg);
        }

        auto seed_init_fn = [&](uint64_t raw_va) {
          if (raw_va == 0 || raw_va == ~0ULL || (!is_64bit && raw_va == 0xFFFFFFFFULL)) return;
          const bool is_thumb = !is_64bit && ((raw_va & 1ULL) != 0ULL);
          const uint64_t va = is_64bit ? raw_va : (raw_va & ~1ULL);
          if (view->IsOffsetExecutable(va)) {
            const Ref<Platform>& tp = (is_thumb && thumb_plat) ? thumb_plat : main_plat;
            view->AddFunctionForAnalysis(tp, va);
          }
        };
        if (m.dyn->init_va != 0) seed_init_fn(m.dyn->init_va);
        if (m.dyn->fini_va != 0) seed_init_fn(m.dyn->fini_va);

        auto walk_ptr_array = [&](uint64_t arr_va, uint64_t arr_sz) {
          if (arr_va == 0 || arr_sz < ptr_w) return;
          const size_t n = std::min<size_t>(static_cast<size_t>(arr_sz / ptr_sz), 8192U);
          if (n > 0 && view->IsValidOffset(arr_va)) {
            DataVariable existing;
            if (!view->GetDataVariableAtAddress(arr_va, existing)) {
              view->DefineDataVariable(arr_va, Type::ArrayType(init_fn_ptr, n));
            }
          }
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

      // Instant function discovery via .eh_frame_hdr/.eh_frame (AArch64) or .ARM.exidx (AArch32).
      for (uint64_t fn_va : parse_nx_unwind_functions(m, is_64bit)) {
        if (!view->IsOffsetExecutable(fn_va)) continue;
        if (!is_64bit) {
          if (!view->GetAnalysisFunctionsForAddress(fn_va).empty()) continue;
          const bool looks_thumb = exidx_entry_looks_thumb(m, fn_va);
          const Ref<Platform>& tp = (looks_thumb && thumb_plat) ? thumb_plat : main_plat;
          view->AddFunctionForAnalysis(tp, fn_va);
        } else {
          view->AddFunctionForAnalysis(main_plat, fn_va);
        }
      }

      // PLT stub discovery (both AArch64 and AArch32):
      // - External imports use BN's `DefineImportedFunction(gotSym, pltFunc)` (matching stock ElfView:
      //   attaches ImportedFunctionSymbol without duplicates and applies platform/type-library prototypes).
      // - In-image/cross-NSO PLT stubs become normal functions (lifted_rewrites folds direct callers
      //   to the executable target unless the user overrides the stub).
      const auto stubs = is_64bit ? scan_aarch64_plt_stubs(m) : scan_arm32_plt_stubs(m);
      for (const auto& stub : stubs) {
        auto git = linked.got_slots.find(stub.got_va);
        if (git == linked.got_slots.end()) continue;
        auto plt_fn = view->AddFunctionForAnalysis(main_plat, stub.stub_va);
        if (!plt_fn) continue;
        if (git->second.is_external) {
          if (auto sit = ext_got_syms.find(stub.got_va); sit != ext_got_syms.end() && sit->second) {
            view->DefineImportedFunction(sit->second, plt_fn);
          }
        } else if (!git->second.sym_name.empty() && !view->GetSymbolByAddress(stub.stub_va)) {
          // Name in-image/cross-NSO PLT thunks distinctly from the target `.dynsym` implementation.
          std::string short_name = git->second.sym_name;
          std::string full_name = git->second.sym_name;
          DemanglerConfig cfg(main_plat, view, dcfg.simplify_templates);
          if (auto res = Demangler::DemangleAny(git->second.sym_name, cfg)) {
            if (res->name.size() > 0) {
              short_name = res->name.GetString();
              full_name = short_name;
              if (res->type) full_name += res->type->GetStringAfterName();
            }
          }
          view->DefineAutoSymbol(new Symbol(FunctionSymbol, "j_" + short_name, "j_" + full_name,
                                            "j_" + git->second.sym_name, stub.stub_va));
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
      // Resolve module-relative addresses first when `mod_idx` identifies a module whose base > s.addr.
      std::optional<size_t> target_mod;
      if (auto mit = hdr_to_mod_idx.find(s.mod_idx); mit != hdr_to_mod_idx.end()) {
        target_mod = mit->second;
      } else if (hdr_to_mod_idx.empty() && s.mod_idx < mods.size()) {
        target_mod = s.mod_idx;
      }
      if (target_mod && raw_va < mods[*target_mod].base_addr) {
        raw_va = mods[*target_mod].base_addr + raw_va;
      } else if (!view->IsValidOffset(is_data ? raw_va : (raw_va & ~1ULL)) && target_mod) {
        raw_va = mods[*target_mod].base_addr + raw_va;
      }
      const uint64_t va = is_data ? raw_va : (raw_va & ~1ULL);
      if (!view->IsValidOffset(va)) continue;
      const Ref<Platform>& tp = (is_thumb && thumb_plat) ? thumb_plat : main_plat;
      define_maybe_demangled(view, is_data ? DataSymbol : FunctionSymbol, s.name, va, tp, !is_data,
                             NoBinding, &dcfg);
    }

    // Entry points: primary entry point plus each additional module's `_start`.
    const Ref<Platform>& entry_plat = (entry_is_thumb && thumb_plat) ? thumb_plat : main_plat;
    view->AddEntryPointForAnalysis(entry_plat, out_entry_point);
    if (!view->GetSymbolByAddress(out_entry_point)) {
      view->DefineAutoSymbol(new Symbol(FunctionSymbol, "_start", out_entry_point));
    }
    for (size_t mi = 0; mi < mods.size(); ++mi) {
      if (mi == entry_mod_idx) continue;
      bool mod_thumb = false;
      const uint64_t m_entry = module_entry_va(mods[mi], is_64bit, mod_thumb);
      if (!view->IsOffsetExecutable(m_entry)) continue;
      const Ref<Platform>& mp = (mod_thumb && thumb_plat) ? thumb_plat : main_plat;
      view->AddEntryPointForAnalysis(mp, m_entry);
      if (!view->GetSymbolByAddress(m_entry)) {
        view->DefineAutoSymbol(new Symbol(FunctionSymbol, mods[mi].name + "_start", m_entry));
      }
    }

    // Summary comment at entry point & persistent metadata.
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

    store_armgame_context(view, "nx", code_ranges);
  }

  armgame::analysis::ensure_edit_notification(view);
  return true;
}

// ---- Concrete BinaryView Subclasses ----

class NxSingleModuleView : public BinaryView {
 public:
  NxSingleModuleView(const char* view_name, BinaryView* data, NxModuleKind kind, bool parse_only)
      : BinaryView(view_name, data->GetFile(), data), m_kind(kind), m_parse_only(parse_only) {}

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

    if (!mod.has_explicit_arch) {
      mod.is_64bit = probe_nx_module_is_64bit(mod);
    }
    mod.base_addr = mod.is_64bit ? kDefaultNx64Base : kDefaultNx32Base;
    m_is_64bit = mod.is_64bit;

    std::vector<NxModuleImage> mods;
    mods.push_back(std::move(mod));
    return finalize_nx_view(this, mods, m_is_64bit, m_parse_only, nullptr, {}, {}, m_entry_point);
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return m_is_64bit ? 8 : 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  NxModuleKind m_kind;
  bool m_parse_only = false;
  bool m_is_64bit = true;
  uint64_t m_entry_point = 0;
};

class NxExeView : public BinaryView {
 public:
  NxExeView(BinaryView* data, bool parse_only)
      : BinaryView(kNxExeViewName, data->GetFile(), data), m_parse_only(parse_only) {}

  bool Init() override {
    auto raw = GetParentView();
    if (!raw) return false;
    DataBuffer all = raw->ReadBuffer(0, static_cast<size_t>(raw->GetLength()));
    const auto* bytes = static_cast<const uint8_t*>(all.GetData());

    NxExeHeader hdr;
    if (!parse_nxexe_v2(bytes, all.GetLength(), hdr)) return false;

    std::optional<NxNpdmInfo> npdm;
    std::vector<NxModuleImage> mods;
    const bool arch_explicit = (hdr.flags & 2U) != 0U;
    bool is_64bit = (hdr.flags & 1U) == 0U;

    for (const auto& entry : hdr.modules) {
      if (entry.kind != NxModuleKind::Npdm) continue;
      NxNpdmInfo tmp;
      if (parse_npdm(bytes + entry.payload_off, entry.payload_size, tmp)) {
        if (!arch_explicit && is_64bit) is_64bit = tmp.is_64bit;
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

    if (hdr.base_addr != 0 && mods[0].base_addr == 0) {
      mods[0].base_addr = hdr.base_addr;
    }

    m_is_64bit = is_64bit;
    return finalize_nx_view(this, mods, m_is_64bit, m_parse_only, npdm ? &*npdm : nullptr,
                            hdr.symbols, hdr_to_mod_idx, m_entry_point);
  }

  BNEndianness PerformGetDefaultEndianness() const override { return LittleEndian; }
  size_t PerformGetAddressSize() const override { return m_is_64bit ? 8 : 4; }
  bool PerformIsExecutable() const override { return true; }
  uint64_t PerformGetEntryPoint() const override { return m_entry_point; }

 private:
  bool m_parse_only = false;
  bool m_is_64bit = true;
  uint64_t m_entry_point = 0;
};

// ---- BinaryViewTypes ----

class Nso0ViewType : public BinaryViewType {
 public:
  Nso0ViewType() : BinaryViewType(kNso0ViewName, "Nintendo Switch NSO0") {}
  Ref<BinaryView> Create(BinaryView* data) override {
    return new NxSingleModuleView(kNso0ViewName, data, NxModuleKind::Nso, false);
  }
  Ref<BinaryView> Parse(BinaryView* data) override {
    return new NxSingleModuleView(kNso0ViewName, data, NxModuleKind::Nso, true);
  }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x100U) return false;
    DataBuffer h = data->ReadBuffer(0, 0x100U);
    return is_nso0_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

class Nro0ViewType : public BinaryViewType {
 public:
  Nro0ViewType() : BinaryViewType(kNro0ViewName, "Nintendo Switch NRO0") {}
  Ref<BinaryView> Create(BinaryView* data) override {
    return new NxSingleModuleView(kNro0ViewName, data, NxModuleKind::Nro, false);
  }
  Ref<BinaryView> Parse(BinaryView* data) override {
    return new NxSingleModuleView(kNro0ViewName, data, NxModuleKind::Nro, true);
  }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x80U) return false;
    DataBuffer h = data->ReadBuffer(0, 0x80U);
    return is_nro0_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

class Kip1ViewType : public BinaryViewType {
 public:
  Kip1ViewType() : BinaryViewType(kKip1ViewName, "Nintendo Switch KIP1") {}
  Ref<BinaryView> Create(BinaryView* data) override {
    return new NxSingleModuleView(kKip1ViewName, data, NxModuleKind::Kip, false);
  }
  Ref<BinaryView> Parse(BinaryView* data) override {
    return new NxSingleModuleView(kKip1ViewName, data, NxModuleKind::Kip, true);
  }
  bool IsTypeValidForData(BinaryView* data) override {
    if (!data || data->GetLength() < 0x100U) return false;
    DataBuffer h = data->ReadBuffer(0, 0x100U);
    return is_kip1_magic(static_cast<const uint8_t*>(h.GetData()), h.GetLength());
  }
};

class NxExeViewType : public BinaryViewType {
 public:
  NxExeViewType() : BinaryViewType(kNxExeViewName, "Nintendo Switch NXEXE v2") {}
  Ref<BinaryView> Create(BinaryView* data) override { return new NxExeView(data, false); }
  Ref<BinaryView> Parse(BinaryView* data) override { return new NxExeView(data, true); }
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

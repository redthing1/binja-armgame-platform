#include "analysis/gba_discover.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "lowlevelilinstruction.h"
#include "mediumlevelilinstruction.h"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

constexpr uint64_t kGbaEwramStart = 0x02000000ULL;
constexpr uint64_t kGbaEwramEnd = 0x02040000ULL;
constexpr uint64_t kGbaIwramStart = 0x03000000ULL;
constexpr uint64_t kGbaIwramEnd = 0x03008000ULL;
constexpr uint64_t kGbaRomStart = 0x080000C0ULL;
constexpr uint64_t kGbaRomMax = 0x0A000000ULL;
constexpr uint64_t kGbaIrqVectorPhys = 0x03007FFCULL;

constexpr uint64_t kGbaDma3Sad = 0x040000D4ULL;
constexpr uint64_t kGbaDma3Dad = 0x040000D8ULL;
constexpr uint64_t kGbaDma3CntL = 0x040000DCULL;
constexpr uint64_t kGbaDma3CntH = 0x040000DEULL;

constexpr uint64_t kMaxDiscoverRounds = 3;

bool is_gba_irq_vector_addr(uint64_t addr, const std::set<uint64_t>& extra_vectors) {
  // GBA hardware mirrors 32 KB IWRAM across 0x03000000..0x03FFFFFF (e.g. 0x03007FFC & 0x03FFFFFC).
  if (addr <= 0xFFFFFFFFULL && (addr & 0xFF007FFFULL) == kGbaIrqVectorPhys) return true;
  return extra_vectors.count(addr) != 0;
}

bool is_iwram_addr(uint64_t addr) {
  // Include 0x03000000..0x03007FFF and hardware mirror 0x03FF8000..0x03FFFFFF.
  return (addr >= kGbaIwramStart && addr < kGbaIwramEnd) ||
         (addr >= 0x03FF8000ULL && addr <= 0x03FFFFFFULL);
}

bool is_ewram_addr(uint64_t addr) {
  return addr >= kGbaEwramStart && addr < kGbaEwramEnd;
}

inline bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) { return read_view_u16(view, addr, out); }
inline bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) { return read_view_u32(view, addr, out); }

std::optional<uint64_t> eval_const(const MediumLevelILInstruction& expr) {
  if (expr.operation == MLIL_CONST || expr.operation == MLIL_CONST_PTR) {
    return static_cast<uint64_t>(expr.GetConstant());
  }
  const auto rv = expr.GetValue();
  if (rv.state == ConstantValue || rv.state == ConstantPointerValue) {
    return static_cast<uint64_t>(rv.value);
  }
  return std::nullopt;
}

bool in_ranges(uint64_t addr, const std::vector<std::pair<uint64_t, uint64_t>>& ranges) {
  for (const auto& [lo, hi] : ranges) {
    if (addr >= lo && addr < hi) return true;
  }
  return false;
}

std::vector<std::pair<uint64_t, uint64_t>> get_code_ranges(BinaryView* view) {
  if (auto ctx = load_loader_context(view); ctx && !ctx->code_ranges.empty()) {
    return ctx->code_ranges;
  }
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  for (const auto& seg : view->GetSegments()) {
    if (!seg || (seg->GetFlags() & SegmentExecutable) == 0) continue;
    if (seg->GetStart() >= kGbaRomStart && seg->GetStart() < kGbaRomMax) {
      const uint64_t lo = std::max<uint64_t>(seg->GetStart(), kGbaRomStart);
      const uint64_t hi = std::min<uint64_t>(seg->GetEnd(), kGbaRomMax);
      if (lo < hi) ranges.emplace_back(lo, hi);
    } else if (seg->GetStart() >= 0x08000000ULL && seg->GetEnd() > kGbaRomStart) {
      const uint64_t hi = std::min<uint64_t>(seg->GetEnd(), kGbaRomMax);
      if (kGbaRomStart < hi) ranges.emplace_back(kGbaRomStart, hi);
    } else if (seg->GetStart() >= kGbaEwramStart && seg->GetStart() < kGbaEwramEnd &&
               seg->GetDataLength() > 0) {
      // Multiboot ROMs execute directly out of EWRAM (0x02000000..0x0203FFFF).
      const uint64_t lo = std::max<uint64_t>(seg->GetStart(), kGbaEwramStart + 0xC0ULL);
      const uint64_t hi = std::min<uint64_t>(seg->GetStart() + seg->GetDataLength(), kGbaEwramEnd);
      if (lo < hi) ranges.emplace_back(lo, hi);
    }
  }
  return ranges;
}

// Strict ARMv4T / Thumb-1 prologue + bounded first-block probe to avoid false positives on ROM assets.
bool validate_gba_function_candidate(BinaryView* view, Architecture* arm_arch, Architecture* thumb_arch,
                                     uint64_t raw_ptr,
                                     const std::vector<std::pair<uint64_t, uint64_t>>& rom_ranges,
                                     bool& out_is_thumb, uint64_t& out_addr) {
  out_is_thumb = (raw_ptr & 1ULL) != 0ULL;
  out_addr = raw_ptr & ~1ULL;

  if (!in_ranges(out_addr, rom_ranges)) return false;
  if (!out_is_thumb && (out_addr & 3ULL) != 0ULL) return false;
  if (out_is_thumb && (out_addr & 1ULL) != 0ULL) return false;

  Architecture* arch = out_is_thumb ? thumb_arch : arm_arch;
  if (!arch) return false;

  bool has_strict_prologue = false;
  if (out_is_thumb) {
    uint16_t hw0 = 0;
    if (!read_u16(view, out_addr, hw0)) return false;
    if (hw0 == 0x0000U || hw0 == 0xFFFFU) return false;
    // `push {..., lr}` (0xB5xx) or `sub sp, #imm` (0xB080..0xB0FF)
    has_strict_prologue = ((hw0 & 0xFF00U) == 0xB500U) || ((hw0 & 0xFF80U) == 0xB080U);
  } else {
    uint32_t w0 = 0;
    if (!read_u32(view, out_addr, w0)) return false;
    if (w0 == 0x00000000U || w0 == 0xFFFFFFFFU) return false;
    // `stmfd sp!, {..., lr}` / `str lr, [sp, #-4]!` / `sub sp, sp, #imm`
    has_strict_prologue = ((w0 & 0xFFFF4000U) == 0xE92D4000U) || (w0 == 0xE52DE004U) ||
                          ((w0 & 0xFFFFF000U) == 0xE24DD000U);
  }

  uint64_t pc = out_addr;
  size_t zero_run = 0;
  bool clean_leaf_ret = false;
  for (int step = 0; step < 16; ++step) {
    uint8_t buf[4]{};
    const size_t got = view->Read(buf, pc, 4U);
    if (got < (out_is_thumb ? 2U : 4U)) return false;

    if (out_is_thumb && buf[0] == 0 && buf[1] == 0) {
      if (++zero_run >= 3) return false;
    } else if (!out_is_thumb && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0) {
      return false;
    } else {
      zero_run = 0;
    }

    InstructionInfo info;
    if (!arch->GetInstructionInfo(buf, pc, got, info) || info.length == 0 || info.length > got) {
      return false;
    }

    bool ended = false;
    for (size_t i = 0; i < info.branchCount; ++i) {
      const auto bt = info.branchType[i];
      if (bt == FunctionReturn) {
        clean_leaf_ret = true;
        ended = true;
      } else if (bt == UnconditionalBranch || bt == TrueBranch || bt == FalseBranch ||
                 bt == IndirectBranch || bt == UnresolvedBranch) {
        ended = true;
      }
    }
    pc += info.length;
    if (ended) break;
  }

  return has_strict_prologue || clean_leaf_ret;
}

void clear_auto_copy_tags(Function* fn) {
  if (!fn) return;
  for (const auto& ref : fn->GetAutoAddressTagReferences()) {
    if (ref.tag && ref.tag->GetType() && ref.tag->GetType()->GetName() == "IWRAM Copy") {
      fn->RemoveAutoAddressTag(ref.arch, ref.addr, ref.tag);
    }
  }
}

void add_copy_tag(BinaryView* view, Function* fn, Architecture* arch, uint64_t addr,
                  const std::string& text) {
  if (!view || !fn || !arch) return;
  if (!view->GetTagType("IWRAM Copy")) {
    view->AddTagType(new TagType(view, "IWRAM Copy", "C"));
  }
  for (const auto& t : fn->GetAddressTags(arch, addr)) {
    if (t && t->GetData() == text) return;
  }
  fn->CreateAutoAddressTag(arch, addr, "IWRAM Copy", text, true);
}

void collect_const_rom_addrs_expr(const MediumLevelILInstruction& expr,
                                  const std::vector<std::pair<uint64_t, uint64_t>>& rom_ranges,
                                  std::set<uint64_t>& out) {
  expr.VisitExprs([&](const MediumLevelILInstruction& sub) {
    if (auto v = eval_const(sub)) {
      if (in_ranges(*v & ~1ULL, rom_ranges)) out.insert(*v);
    }
    return true;
  });
}

void collect_llil_rom_refs(BinaryView* view, Function* fn,
                           const std::vector<std::pair<uint64_t, uint64_t>>& rom_ranges,
                           std::set<uint64_t>& out) {
  auto llil = fn->GetLowLevelIL();
  if (!llil) return;
  const size_t n = llil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    llil->GetInstruction(i).VisitExprs([&](const LowLevelILInstruction& sub) {
      if (sub.operation == LLIL_CONST_PTR || sub.operation == LLIL_CONST) {
        const uint64_t v = static_cast<uint64_t>(sub.GetConstant());
        if (in_ranges(v & ~1ULL, rom_ranges)) {
          out.insert(v);
          if ((v & 3ULL) == 0ULL) {
            uint32_t lit = 0;
            if (read_u32(view, v, lit) && in_ranges(lit & ~1U, rom_ranges)) {
              out.insert(lit);
            }
          }
        }
      }
      return true;
    });
  }
}

bool get_discover_state(BinaryView* view, uint64_t gen, uint64_t& out_round, bool& out_done) {
  out_round = 0;
  out_done = false;
  auto md = view->QueryMetadata(kGbaDiscoveredKey);
  if (!md) return false;
  if (md->IsUnsignedInteger()) {
    if (md->GetUnsignedInteger() == gen) {
      out_round = kMaxDiscoverRounds;
      out_done = true;
      return true;
    }
    return false;
  }
  if (!md->IsKeyValueStore()) return false;
  auto kv = md->GetKeyValueStore();
  auto gIt = kv.find("generation");
  if (gIt == kv.end() || !gIt->second || !gIt->second->IsUnsignedInteger() ||
      gIt->second->GetUnsignedInteger() != gen) {
    return false;
  }
  if (auto rIt = kv.find("round"); rIt != kv.end() && rIt->second && rIt->second->IsUnsignedInteger()) {
    out_round = rIt->second->GetUnsignedInteger();
  }
  if (auto dIt = kv.find("done"); dIt != kv.end() && dIt->second && dIt->second->IsBoolean()) {
    out_done = dIt->second->GetBoolean();
  }
  return true;
}

void store_discover_state(BinaryView* view, uint64_t gen, uint64_t round, bool done) {
  std::map<std::string, Ref<Metadata>> kv;
  kv["generation"] = new Metadata(gen);
  kv["round"] = new Metadata(round);
  kv["done"] = new Metadata(done);
  view->StoreMetadata(kGbaDiscoveredKey, new Metadata(kv), MetadataStorePersistent);
}

void run_gba_discover(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view || !is_gba_platform(view->GetDefaultPlatform())) return;

  const uint64_t gen = ensure_context_generation(view);
  uint64_t round = 0;
  bool done = false;
  if (get_discover_state(view, gen, round, done) && (done || round >= kMaxDiscoverRounds)) {
    return;
  }

  auto gba_arm = Platform::GetByName("gba-arm");
  auto gba_thumb = Platform::GetByName("gba-thumb");
  if (!gba_arm || !gba_thumb) return;
  auto arm_arch = gba_arm->GetArchitecture();
  auto thumb_arch = gba_thumb->GetArchitecture();

  std::set<uint64_t> extra_irq_vectors;
  if (auto lctx = load_loader_context(view)) {
    for (uint64_t v : lctx->irq_vectors) extra_irq_vectors.insert(v);
  }

  const auto rom_ranges = get_code_ranges(view);
  std::set<uint64_t> referenced_rom_ptrs;
  size_t added_funcs = 0;
  constexpr size_t kMaxAddedFuncs = 4096;

  auto register_candidate = [&](uint64_t addr, bool is_thumb, const char* auto_name) -> bool {
    if (added_funcs >= kMaxAddedFuncs) return false;
    auto target_plat = is_thumb ? gba_thumb : gba_arm;
    if (!view->GetAnalysisFunctionsForAddress(addr).empty()) {
      if (auto_name && !view->GetSymbolByAddress(addr)) {
        view->DefineAutoSymbol(new Symbol(FunctionSymbol, auto_name, addr));
      }
      return false;
    }
    // Pass autoDiscovered=false: IRQ handlers and table callbacks lack direct code/data xrefs and
    // would otherwise be pruned by BN's unreferenced auto-function pass.
    if (view->AddFunctionForAnalysis(target_plat, addr, false)) {
      ++added_funcs;
      if (auto_name && !view->GetSymbolByAddress(addr)) {
        view->DefineAutoSymbol(new Symbol(FunctionSymbol, auto_name, addr));
      }
      return true;
    }
    return false;
  };

  for (const auto& fn : view->GetAnalysisFunctionList()) {
    if (!fn) continue;
    collect_llil_rom_refs(view, fn, rom_ranges, referenced_rom_ptrs);

    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;

    const size_t n = mlil->GetInstructionCount();
    for (size_t i = 0; i < n; ++i) {
      const auto ins = mlil->GetInstruction(i);
      collect_const_rom_addrs_expr(ins, rom_ranges, referenced_rom_ptrs);

      // Stage A: Hardware IRQ handler store (`*(0x03007FFC / 0x03FFFFFC) = handler`).
      if (ins.operation == MLIL_STORE) {
        const auto dst_val = eval_const(ins.GetDestExpr<MLIL_STORE>());
        const auto src_val = eval_const(ins.GetSourceExpr<MLIL_STORE>());
        if (dst_val && src_val && is_gba_irq_vector_addr(*dst_val, extra_irq_vectors)) {
          const bool is_thumb = (*src_val & 1ULL) != 0ULL;
          const uint64_t handler = *src_val & ~1ULL;
          if (in_ranges(handler, rom_ranges) || is_iwram_addr(handler) || is_ewram_addr(handler)) {
            register_candidate(handler, is_thumb, "gba_irq_handler");
          }
        }
      }
    }
  }

  // Stage B: Validate direct referenced ROM/Multiboot function pointers AND contiguous pointer tables.
  std::set<uint64_t> scanned_tables;
  for (uint64_t ref_val : referenced_rom_ptrs) {
    if (added_funcs >= kMaxAddedFuncs) break;

    bool is_thumb = false;
    uint64_t fn_addr = 0;
    if (validate_gba_function_candidate(view, arm_arch, thumb_arch, ref_val, rom_ranges, is_thumb,
                                        fn_addr)) {
      register_candidate(fn_addr, is_thumb, nullptr);
    }

    if ((ref_val & 3ULL) == 0ULL && scanned_tables.insert(ref_val).second) {
      for (size_t idx = 0; idx < 256 && added_funcs < kMaxAddedFuncs; ++idx) {
        uint32_t entry = 0;
        if (!read_u32(view, ref_val + idx * 4ULL, entry)) break;
        if (entry == 0U || !in_ranges(entry & ~1U, rom_ranges)) break;
        if (validate_gba_function_candidate(view, arm_arch, thumb_arch, entry, rom_ranges, is_thumb,
                                            fn_addr)) {
          register_candidate(fn_addr, is_thumb, nullptr);
        } else {
          break;
        }
      }
    }
  }

  // Advance bounded fixpoint round: if new functions were discovered and round + 1 < kMaxDiscoverRounds,
  // schedule another module update pass so all bounded rounds converge on initial open (not reopen).
  const uint64_t next_round = round + 1;
  const bool reached_fixpoint = (added_funcs == 0) || (next_round >= kMaxDiscoverRounds);
  store_discover_state(view, gen, next_round, reached_fixpoint);
  if (!reached_fixpoint) {
    view->UpdateAnalysis();
  }
}

// Stage C: Non-invasive ROM -> IWRAM/EWRAM copy tagging (runs post-update so tags are never wiped).
void run_gba_tag_copies(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view || !is_gba_platform(view->GetDefaultPlatform())) return;
  const uint64_t gen = ensure_context_generation(view);
  const auto funcs = view->GetAnalysisFunctionList();
  const uint64_t func_count = static_cast<uint64_t>(funcs.size());
  const uint64_t func_hash = hash_function_starts(funcs);
  bool cache_valid = false;
  std::set<uint64_t> cached_tagged_addrs;
  if (auto md = view->QueryMetadata(kGbaCopiesTaggedKey); md && md->IsKeyValueStore()) {
    auto kv = md->GetKeyValueStore();
    if (kv.count("generation") && kv["generation"] && kv["generation"]->IsUnsignedInteger() &&
        kv["generation"]->GetUnsignedInteger() == gen && kv.count("func_count") && kv["func_count"] &&
        kv["func_count"]->IsUnsignedInteger() && kv["func_count"]->GetUnsignedInteger() == func_count &&
        kv.count("func_hash") && kv["func_hash"] && kv["func_hash"]->IsUnsignedInteger() &&
        kv["func_hash"]->GetUnsignedInteger() == func_hash && func_count > 0 && kv.count("tagged_addrs") &&
        kv["tagged_addrs"] && kv["tagged_addrs"]->IsArray()) {
      cache_valid = true;
      for (const auto& item : kv["tagged_addrs"]->GetArray()) {
        if (item && item->IsUnsignedInteger()) cached_tagged_addrs.insert(item->GetUnsignedInteger());
      }
    }
  }
  const auto rom_ranges = get_code_ranges(view);

  auto dest_region_label = [](uint64_t dst) -> const char* {
    if (is_iwram_addr(dst)) return "IWRAM";
    if (is_ewram_addr(dst)) return "EWRAM";
    return nullptr;
  };
  auto has_auto_copy_tag = [](Function* fn) -> bool {
    for (const auto& ref : fn->GetAutoAddressTagReferences()) {
      if (ref.tag && ref.tag->GetType() && ref.tag->GetType()->GetName() == "IWRAM Copy") return true;
    }
    return false;
  };

  std::set<uint64_t> tagged_addrs;
  for (const auto& fn : funcs) {
    if (!fn) continue;
    if (cache_valid) {
      if (!cached_tagged_addrs.count(fn->GetStart()) || has_auto_copy_tag(fn)) continue;
    }
    clear_auto_copy_tags(fn);
    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;
    const FunctionArchLookup arches(fn);
    auto arch_at = [&](uint64_t addr) -> Ref<Architecture> { return arches.at(addr); };

    std::optional<uint64_t> dma3_src;
    std::optional<uint64_t> dma3_dst;
    std::optional<uint16_t> dma3_cnt_l;
    bool fn_tagged = false;

    auto emit_dma3_tag = [&](uint64_t at_addr, uint16_t cnt_l, uint16_t cnt_h) {
      if (!dma3_src || !dma3_dst) return;
      // Require DMA_ENABLE (bit 15 of DMA3CNT_H / bit 31 of 32-bit DMA3CNT).
      if ((cnt_h & 0x8000U) == 0U) return;
      // Skip SRC_FIXED fill mode (bits [8:7] of DMA3CNT_H == 2, i.e., bits [24:23] of DMA3CNT == 2).
      if (((cnt_h >> 7) & 0x3U) == 2U) {
        dma3_src.reset();
        dma3_dst.reset();
        dma3_cnt_l.reset();
        return;
      }
      const char* region = dest_region_label(*dma3_dst);
      if (!region) {
        dma3_src.reset();
        dma3_dst.reset();
        dma3_cnt_l.reset();
        return;
      }
      const uint32_t words = cnt_l ? static_cast<uint32_t>(cnt_l) : 0x10000U;
      const uint32_t bytes = words * ((cnt_h & (1U << 10)) ? 4U : 2U);
      std::ostringstream oss;
      oss << "DMA3 ROM 0x" << std::hex << *dma3_src << " -> " << region << " 0x" << *dma3_dst
          << std::dec << " (" << bytes << " bytes)";
      add_copy_tag(view, fn, arch_at(at_addr), at_addr, oss.str());
      fn_tagged = true;
      dma3_src.reset();
      dma3_dst.reset();
      dma3_cnt_l.reset();
    };

    const size_t n = mlil->GetInstructionCount();
    for (size_t i = 0; i < n; ++i) {
      const auto ins = mlil->GetInstruction(i);
      if (ins.operation == MLIL_STORE) {
        const auto dst_val = eval_const(ins.GetDestExpr<MLIL_STORE>());
        const auto src_val = eval_const(ins.GetSourceExpr<MLIL_STORE>());
        if (dst_val) {
          if (*dst_val == kGbaDma3Sad) {
            if (src_val && in_ranges(*src_val, rom_ranges)) {
              dma3_src = *src_val;
            } else {
              dma3_src.reset();
            }
          } else if (*dst_val == kGbaDma3Dad) {
            if (src_val && dest_region_label(*src_val)) {
              dma3_dst = *src_val;
            } else {
              dma3_dst.reset();
            }
          } else if (*dst_val == kGbaDma3CntL) {
            const size_t sz = ins.size;
            if (!src_val) {
              dma3_cnt_l.reset();
            } else if (sz == 2) {
              dma3_cnt_l = static_cast<uint16_t>(*src_val & 0xFFFFU);
            } else {
              const uint32_t cnt = static_cast<uint32_t>(*src_val);
              emit_dma3_tag(ins.address, static_cast<uint16_t>(cnt & 0xFFFFU),
                            static_cast<uint16_t>(cnt >> 16));
            }
          } else if (*dst_val == kGbaDma3CntH) {
            if (src_val && dma3_cnt_l) {
              emit_dma3_tag(ins.address, *dma3_cnt_l, static_cast<uint16_t>(*src_val & 0xFFFFU));
            } else {
              dma3_cnt_l.reset();
            }
          }
        }
      } else if (ins.operation == MLIL_SYSCALL || ins.operation == MLIL_SYSCALL_UNTYPED ||
                 ins.operation == MLIL_CALL || ins.operation == MLIL_CALL_UNTYPED ||
                 ins.operation == MLIL_TAILCALL || ins.operation == MLIL_TAILCALL_UNTYPED) {
        const auto params = ins.GetParameterExprs();
        uint32_t swi_num = 0;
        size_t base_idx = 0;

        if (ins.operation == MLIL_SYSCALL || ins.operation == MLIL_SYSCALL_UNTYPED) {
          Ref<Architecture> ins_arch = arch_at(ins.address);
          const bool ins_thumb = ins_arch && ins_arch->GetName().find("thumb") != std::string::npos;
          if (ins_thumb) {
            uint16_t hw = 0;
            if (read_u16(view, ins.address, hw) && (hw & 0xFF00U) == 0xDF00U) swi_num = hw & 0xFFU;
          } else {
            uint32_t w = 0;
            if (read_u32(view, ins.address, w) && (w & 0x0F000000U) == 0x0F000000U) {
              const uint32_t imm24 = w & 0x00FFFFFFU;
              swi_num = (imm24 > 0xFFU) ? ((imm24 >> 16) & 0xFFU) : imm24;
            }
          }
          if (params.size() >= 4) {
            if (auto p0 = eval_const(params[0]); p0 && (*p0 == 0x0B || *p0 == 0x0C)) {
              if (swi_num == 0) swi_num = static_cast<uint32_t>(*p0);
              if (*p0 == swi_num) base_idx = 1;
            }
          }
        } else {
          // Match wrapper calls (including disambiguated `BIOS_CpuSet_<addr>` and tailcalls).
          const auto dest = ins.GetDestExpr();
          if (dest.operation == MLIL_CONST_PTR || dest.operation == MLIL_CONST) {
            if (auto sym = view->GetSymbolByAddress(static_cast<uint64_t>(dest.GetConstant()))) {
              const std::string sname = sym->GetShortName();
              if (sname.rfind("BIOS_CpuSet", 0) == 0 || sname == "CpuSet") swi_num = 0x0B;
              else if (sname.rfind("BIOS_CpuFastSet", 0) == 0 || sname == "CpuFastSet") swi_num = 0x0C;
            }
          }
        }

        if ((swi_num == 0x0B || swi_num == 0x0C) && params.size() >= base_idx + 3) {
          const auto src_val = eval_const(params[base_idx + 0]);
          const auto dst_val = eval_const(params[base_idx + 1]);
          const auto mode_val = eval_const(params[base_idx + 2]);
          if (src_val && dst_val && mode_val && in_ranges(*src_val, rom_ranges)) {
            const char* region = dest_region_label(*dst_val);
            const uint32_t mode = static_cast<uint32_t>(*mode_val);
            // Skip fixed-source fill mode (bit 24 == 1 in both CpuSet and CpuFastSet).
            if (region && (mode & (1U << 24)) == 0U) {
              const uint32_t count = mode & 0x1FFFFFU;
              const uint32_t elem_bytes = (swi_num == 0x0C || (mode & (1U << 26))) ? 4U : 2U;
              const uint32_t total_bytes = count * elem_bytes;
              if (total_bytes > 0) {
                std::ostringstream oss;
                oss << "ROM 0x" << std::hex << *src_val << " -> " << region << " 0x" << *dst_val
                    << std::dec << " (" << total_bytes << " bytes)";
                add_copy_tag(view, fn, arch_at(ins.address), ins.address, oss.str());
                fn_tagged = true;
              }
            }
          }
        }
      }
    }
    if (fn_tagged) tagged_addrs.insert(fn->GetStart());
  }

  if (!cache_valid) {
    std::map<std::string, Ref<Metadata>> done_kv;
    done_kv["generation"] = new Metadata(gen);
    done_kv["func_count"] = new Metadata(func_count);
    done_kv["func_hash"] = new Metadata(func_hash);
    std::vector<Ref<Metadata>> tagged_arr;
    tagged_arr.reserve(tagged_addrs.size());
    for (uint64_t a : tagged_addrs) tagged_arr.push_back(new Metadata(a));
    done_kv["tagged_addrs"] = new Metadata(tagged_arr);
    view->StoreMetadata(kGbaCopiesTaggedKey, new Metadata(done_kv), MetadataStorePersistent);
  }
}

} // namespace

bool register_gba_discover_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kDiscoverConfig = R"({
    "name": "analysis.armgame.gbaDiscover",
    "title": "GBA IRQ & Pointer-Table Function Discovery",
    "description": "Discovers the GBA hardware IRQ handler (0x03007FFC / 0x03FFFFFC) and referenced ROM/EWRAM function pointer tables.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["gba-arm", "gba-thumb"]
        }
      ]
    },
    "dependencies": {
      "downstream": ["core.module.update"]
    }
  })";
  auto act1 = moduleWorkflow->RegisterActivity(kDiscoverConfig, run_gba_discover);
  return act1 && moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.gbaDiscover");
}

bool register_gba_tag_copies_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kTagConfig = R"({
    "name": "analysis.armgame.gbaTagCopies",
    "title": "Tag GBA ROM-to-RAM Code Copies",
    "description": "Adds non-invasive copy tags for BIOS CpuSet/CpuFastSet and DMA3 transfers from ROM to IWRAM/EWRAM.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["gba-arm", "gba-thumb"]
        }
      ]
    }
  })";
  auto act2 = moduleWorkflow->RegisterActivity(kTagConfig, run_gba_tag_copies);
  return act2 && moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.gbaTagCopies");
}

} // namespace armgame::analysis

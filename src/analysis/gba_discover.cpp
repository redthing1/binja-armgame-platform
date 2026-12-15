#include "analysis/gba_discover.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "lowlevelilinstruction.h"
#include "mediumlevelilinstruction.h"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

constexpr uint64_t kGbaRomStart = 0x080000C0ULL;
constexpr uint64_t kGbaRomMax = 0x0A000000ULL;
constexpr uint64_t kGbaIwramStart = 0x03000000ULL;
constexpr uint64_t kGbaIwramEnd = 0x03008000ULL;
constexpr uint64_t kGbaIrqVectorPhys = 0x03007FFCULL;
constexpr uint64_t kGbaDma3Sad = 0x040000D4ULL;
constexpr uint64_t kGbaDma3Dad = 0x040000D8ULL;
constexpr uint64_t kGbaDma3CntL = 0x040000DCULL;

bool is_gba_irq_vector_addr(uint64_t addr, const std::set<uint64_t>& extra_vectors) {
  // GBA hardware mirrors 32 KB IWRAM across 0x03000000..0x03FFFFFF (e.g. 0x03007FFC & 0x03FFFFFC).
  if ((addr & 0xFF007FFFULL) == kGbaIrqVectorPhys) return true;
  return extra_vectors.count(addr) != 0;
}

bool is_iwram_addr(uint64_t addr) {
  return addr >= kGbaIwramStart && addr < kGbaIwramEnd;
}

bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) {
  uint8_t b[2];
  if (view->Read(b, addr, 2) != 2) return false;
  out = static_cast<uint16_t>(b[0] | (static_cast<uint16_t>(b[1]) << 8));
  return true;
}

bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) {
  uint8_t b[4];
  if (view->Read(b, addr, 4) != 4) return false;
  out = static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
        (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24);
  return true;
}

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

std::vector<std::pair<uint64_t, uint64_t>> get_rom_ranges(BinaryView* view) {
  if (auto ctx = load_loader_context(view); ctx && !ctx->code_ranges.empty()) {
    return ctx->code_ranges;
  }
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  for (const auto& seg : view->GetSegments()) {
    if (!seg || (seg->GetFlags() & SegmentExecutable) == 0) continue;
    const uint64_t lo = std::max<uint64_t>(seg->GetStart(), kGbaRomStart);
    const uint64_t hi = std::min<uint64_t>(seg->GetEnd(), kGbaRomMax);
    if (lo < hi) ranges.emplace_back(lo, hi);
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

  // Decode up to 16 sequential instructions in the entry block; every instruction must decode cleanly.
  uint64_t pc = out_addr;
  size_t zero_run = 0;
  bool clean_leaf_ret = false;
  for (int step = 0; step < 16; ++step) {
    uint8_t buf[4];
    const size_t max_len = out_is_thumb ? 4U : 4U;
    const size_t got = view->Read(buf, pc, max_len);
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
      } else if (bt == UnconditionalBranch || bt == TrueBranch || bt == FalseBranch) {
        ended = true;
      } else if (bt == IndirectBranch || bt == UnresolvedBranch) {
        ended = true;
      }
    }
    pc += info.length;
    if (ended) break;
  }

  return has_strict_prologue || clean_leaf_ret;
}

void add_iwram_tag(BinaryView* view, Function* fn, Architecture* arch, uint64_t addr,
                   const std::string& text) {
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
  if (auto v = eval_const(expr)) {
    if (in_ranges(*v & ~1ULL, rom_ranges)) out.insert(*v);
  }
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

void run_gba_discover(Ref<AnalysisContext> ctx) {
  auto view = ctx->GetBinaryView();
  if (!view || !is_gba_platform(view->GetDefaultPlatform())) return;

  const uint64_t gen = ensure_context_generation(view);
  if (auto md = view->QueryMetadata(kGbaDiscoveredKey); md && md->IsUnsignedInteger() &&
      md->GetUnsignedInteger() == gen) {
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

  const auto rom_ranges = get_rom_ranges(view);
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
    if (view->AddFunctionForAnalysis(target_plat, addr)) {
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

      // Stage A: Hardware IRQ handler store (`*(0x03007FFC) = handler`).
      if (ins.operation == MLIL_STORE) {
        const auto dst_val = eval_const(ins.GetDestExpr<MLIL_STORE>());
        const auto src_val = eval_const(ins.GetSourceExpr<MLIL_STORE>());
        if (dst_val && src_val && is_gba_irq_vector_addr(*dst_val, extra_irq_vectors)) {
          const bool is_thumb = (*src_val & 1ULL) != 0ULL;
          const uint64_t handler = *src_val & ~1ULL;
          if (in_ranges(handler, rom_ranges) || is_iwram_addr(handler)) {
            register_candidate(handler, is_thumb, "gba_irq_handler");
          }
        }
      }
    }
  }

  // Stage B: Validate direct referenced ROM function pointers AND contiguous pointer tables.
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

  view->StoreMetadata(kGbaDiscoveredKey, new Metadata(gen), MetadataStorePersistent);
}

// Stage C: Non-invasive ROM -> IWRAM copy tagging (runs post-update so tags are never wiped).
void run_gba_tag_copies(Ref<AnalysisContext> ctx) {
  auto view = ctx->GetBinaryView();
  if (!view || !is_gba_platform(view->GetDefaultPlatform())) return;
  const auto rom_ranges = get_rom_ranges(view);

  for (const auto& fn : view->GetAnalysisFunctionList()) {
    if (!fn) continue;
    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;
    auto arch = fn->GetArchitecture();

    std::optional<uint64_t> dma3_src;
    std::optional<uint64_t> dma3_dst;

    const size_t n = mlil->GetInstructionCount();
    for (size_t i = 0; i < n; ++i) {
      const auto ins = mlil->GetInstruction(i);
      if (ins.operation == MLIL_STORE) {
        const auto dst_val = eval_const(ins.GetDestExpr<MLIL_STORE>());
        const auto src_val = eval_const(ins.GetSourceExpr<MLIL_STORE>());
        if (dst_val && src_val) {
          if (*dst_val == kGbaDma3Sad && in_ranges(*src_val, rom_ranges)) {
            dma3_src = *src_val;
          } else if (*dst_val == kGbaDma3Dad && is_iwram_addr(*src_val)) {
            dma3_dst = *src_val;
          } else if (*dst_val == kGbaDma3CntL && dma3_src && dma3_dst) {
            const uint32_t cnt = static_cast<uint32_t>(*src_val);
            const uint32_t words = (cnt & 0xFFFFU) ? (cnt & 0xFFFFU) : 0x10000U;
            const uint32_t bytes = words * ((cnt & (1U << 26)) ? 4U : 2U);
            std::ostringstream oss;
            oss << "DMA3 ROM 0x" << std::hex << *dma3_src << " -> IWRAM 0x" << *dma3_dst << std::dec
                << " (" << bytes << " bytes)";
            add_iwram_tag(view, fn, arch, ins.address, oss.str());
            dma3_src.reset();
            dma3_dst.reset();
          }
        }
      } else if (ins.operation == MLIL_SYSCALL || ins.operation == MLIL_SYSCALL_UNTYPED) {
        const auto params = ins.GetParameterExprs();
        size_t base_idx = 0;
        uint32_t swi_num = 0;
        if (params.size() >= 4) {
          if (auto p0 = eval_const(params[0]); p0 && (*p0 == 0x0B || *p0 == 0x0C)) {
            swi_num = static_cast<uint32_t>(*p0);
            base_idx = 1;
          }
        }
        if (swi_num == 0 && params.size() >= 3) {
          uint8_t raw[4];
          if (view->Read(raw, ins.address, 4) >= 2) {
            swi_num = (arch->GetName() == "thumb-v4t" && raw[1] == 0xDF) ? raw[0] : raw[2];
          }
        }
        if ((swi_num == 0x0B || swi_num == 0x0C) && params.size() >= base_idx + 3) {
          const auto src_val = eval_const(params[base_idx + 0]);
          const auto dst_val = eval_const(params[base_idx + 1]);
          const auto mode_val = eval_const(params[base_idx + 2]);
          if (src_val && dst_val && mode_val && in_ranges(*src_val, rom_ranges) &&
              is_iwram_addr(*dst_val)) {
            const uint32_t mode = static_cast<uint32_t>(*mode_val);
            const uint32_t count = mode & 0x1FFFFFU;
            const uint32_t elem_bytes = (swi_num == 0x0C || (mode & (1U << 26))) ? 4U : 2U;
            const uint32_t total_bytes = count * elem_bytes;
            std::ostringstream oss;
            oss << "ROM 0x" << std::hex << *src_val << " -> IWRAM 0x" << *dst_val << std::dec
                << " (" << total_bytes << " bytes)";
            add_iwram_tag(view, fn, arch, ins.address, oss.str());
          }
        }
      }
    }
  }
}

} // namespace

bool register_gba_discover_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kDiscoverConfig = R"({
    "name": "analysis.armgame.gbaDiscover",
    "title": "GBA IRQ & Pointer-Table Function Discovery",
    "description": "Discovers the GBA hardware IRQ handler (0x03007FFC) and referenced ROM function pointer tables.",
    "role": "action",
    "eligibility": {
      "runOnce": true,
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
  static const char* kTagConfig = R"({
    "name": "analysis.armgame.gbaTagCopies",
    "title": "Tag GBA ROM-to-IWRAM Code Copies",
    "description": "Adds non-invasive IWRAM Copy tags for BIOS CpuSet/CpuFastSet and DMA3 transfers from ROM to IWRAM.",
    "role": "action",
    "eligibility": {
      "runOnce": true,
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["gba-arm", "gba-thumb"]
        }
      ]
    }
  })";
  auto act1 = moduleWorkflow->RegisterActivity(kDiscoverConfig, run_gba_discover);
  auto act2 = moduleWorkflow->RegisterActivity(kTagConfig, run_gba_tag_copies);
  return act1 && act2 &&
         moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.gbaDiscover") &&
         moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.gbaTagCopies");
}

} // namespace armgame::analysis

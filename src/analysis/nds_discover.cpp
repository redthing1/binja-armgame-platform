#include "analysis/nds_discover.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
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

constexpr uint64_t kMaxDiscoverRounds = 3;

inline bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) { return read_view_u32(view, addr, out); }
inline bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) { return read_view_u16(view, addr, out); }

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

bool is_valid_code_ptr(BinaryView* view, Architecture* arm_arch, Architecture* thumb_arch,
                       uint32_t raw_ptr, bool require_strict_prologue) {
  if (raw_ptr == 0 || raw_ptr == 0xFFFFFFFFU) return false;
  const bool is_thumb = (raw_ptr & 1U) != 0U;
  const uint64_t addr = static_cast<uint64_t>(raw_ptr & ~1U);
  if (!is_thumb && (addr & 3ULL) != 0ULL) return false;
  if (!view->IsOffsetExecutable(addr)) return false;

  Architecture* arch = is_thumb ? thumb_arch : arm_arch;
  if (!arch) return false;

  bool has_prologue = false;
  if (is_thumb) {
    uint16_t hw0 = 0;
    if (!read_u16(view, addr, hw0) || hw0 == 0 || hw0 == 0xFFFFU) return false;
    has_prologue = ((hw0 & 0xFF00U) == 0xB500U) || ((hw0 & 0xFF80U) == 0xB080U);
  } else {
    uint32_t w0 = 0;
    if (!read_u32(view, addr, w0) || w0 == 0 || w0 == 0xFFFFFFFFU) return false;
    // `stmfd sp!, {..., lr}`, `str lr, [sp, #-4]!`, `sub sp, sp, #imm`, or `b target` / `bx lr`
    has_prologue = ((w0 & 0xFFFF4000U) == 0xE92D4000U) || (w0 == 0xE52DE004U) ||
                   ((w0 & 0xFFFFF000U) == 0xE24DD000U) || ((w0 & 0xFF000000U) == 0xEA000000U) ||
                   (w0 == 0xE12FFF1EU);
  }

  uint64_t pc = addr;
  bool leaf_ret = false;
  for (int step = 0; step < 12; ++step) {
    uint8_t buf[4]{};
    const size_t got = view->Read(buf, pc, 4);
    if (got < (is_thumb ? 2U : 4U)) return false;
    if (!is_thumb && rd_u32_le(buf) == 0U) return false;
    InstructionInfo info;
    if (!arch->GetInstructionInfo(buf, pc, got, info) || info.length == 0 || info.length > got) {
      return false;
    }
    bool ended = false;
    for (size_t i = 0; i < info.branchCount; ++i) {
      if (info.branchType[i] == FunctionReturn) {
        leaf_ret = true;
        ended = true;
      } else if (info.branchType[i] == UnconditionalBranch || info.branchType[i] == TrueBranch ||
                 info.branchType[i] == FalseBranch || info.branchType[i] == IndirectBranch ||
                 info.branchType[i] == UnresolvedBranch) {
        ended = true;
      }
    }
    pc += info.length;
    if (ended) break;
  }
  return require_strict_prologue ? (has_prologue || leaf_ret) : true;
}

bool get_discover_state(BinaryView* view, uint64_t gen, uint64_t& out_round, bool& out_done) {
  out_round = 0;
  out_done = false;
  auto md = view->QueryMetadata(kNdsDiscoveredKey);
  if (!md || !md->IsKeyValueStore()) return false;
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
  view->StoreMetadata(kNdsDiscoveredKey, new Metadata(kv), MetadataStorePersistent);
}

void run_nds_discover(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto default_plat = view->GetDefaultPlatform();
  if (!is_nds_platform(default_plat)) return;

  const uint64_t gen = ensure_context_generation(view);
  uint64_t round = 0;
  bool done = false;
  if (get_discover_state(view, gen, round, done) && (done || round >= kMaxDiscoverRounds)) {
    return;
  }

  const bool is_arm9 = is_nds9_platform(default_plat);
  auto arm_plat = Platform::GetByName(is_arm9 ? "nds-arm9" : "nds-arm7");
  auto thumb_plat = Platform::GetByName(is_arm9 ? "nds-arm9-thumb" : "nds-arm7-thumb");
  if (!arm_plat || !thumb_plat) return;
  auto arm_arch = arm_plat->GetArchitecture();
  auto thumb_arch = thumb_plat->GetArchitecture();

  std::set<uint64_t> irq_vectors;
  if (auto lctx = load_loader_context(view)) {
    for (uint64_t v : lctx->irq_vectors) irq_vectors.insert(v);
  }
  if (irq_vectors.empty()) {
    if (is_arm9) {
      irq_vectors.insert({0x027E3FFCULL, 0x027C3FFCULL, 0x023C3FFCULL, 0x02FE3FFCULL});
    } else {
      irq_vectors.insert(0x0380FFFCULL);
    }
  }

  size_t added_funcs = 0;
  constexpr size_t kMaxAddedFuncs = 2048;

  auto seed_function = [&](uint32_t raw_ptr, const std::string& auto_name) -> bool {
    if (added_funcs >= kMaxAddedFuncs) return false;
    const bool is_thumb = (raw_ptr & 1U) != 0U;
    const uint64_t addr = static_cast<uint64_t>(raw_ptr & ~1U);
    if (!view->IsOffsetExecutable(addr)) return false;
    auto target_plat = is_thumb ? thumb_plat : arm_plat;
    if (!view->GetAnalysisFunctionsForAddress(addr).empty()) {
      if (!auto_name.empty() && !view->GetSymbolByAddress(addr)) {
        view->DefineAutoSymbol(new Symbol(FunctionSymbol, auto_name, addr));
      }
      return false;
    }
    // Pass autoDiscovered=false: IRQ/thread callbacks lack direct code/data xrefs and would
    // otherwise be pruned by BN's unreferenced auto-function pass.
    if (view->AddFunctionForAnalysis(target_plat, addr, false)) {
      ++added_funcs;
      if (!auto_name.empty() && !view->GetSymbolByAddress(addr)) {
        view->DefineAutoSymbol(new Symbol(FunctionSymbol, auto_name, addr));
      }
      return true;
    }
    return false;
  };

  uint64_t irq_handler_addr = 0;
  if (auto sym = view->GetSymbolByRawName("OS_IrqHandler")) {
    irq_handler_addr = sym->GetAddress();
  }

  // Stage A: Scan functions for:
  //   1) Stores to hardware IRQ vector (`DTCM + 0x3FFC` on ARM9 / `0x0380FFFC` on ARM7) -> `OS_IrqHandler`
  //   2) Calls to `OS_CreateThread` -> seed thread entry point (arg 1)
  //   3) Calls to `OS_SetIrqFunction` -> seed IRQ callback (arg 1)
  for (const auto& fn : view->GetAnalysisFunctionList()) {
    if (!fn) continue;
    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;

    const size_t n = mlil->GetInstructionCount();
    for (size_t i = 0; i < n; ++i) {
      const auto ins = mlil->GetInstruction(i);
      if (ins.operation == MLIL_STORE) {
        const auto dst = eval_const(ins.GetDestExpr<MLIL_STORE>());
        const auto src = eval_const(ins.GetSourceExpr<MLIL_STORE>());
        if (dst && src && irq_vectors.count(*dst)) {
          const uint32_t raw = static_cast<uint32_t>(*src);
          if (is_valid_code_ptr(view, arm_arch, thumb_arch, raw, false)) {
            seed_function(raw, "OS_IrqHandler");
            irq_handler_addr = raw & ~1U;
          }
        }
      } else if (ins.operation == MLIL_CALL || ins.operation == MLIL_CALL_UNTYPED ||
                 ins.operation == MLIL_TAILCALL || ins.operation == MLIL_TAILCALL_UNTYPED) {
        const auto dest = ins.GetDestExpr();
        if (dest.operation == MLIL_CONST_PTR || dest.operation == MLIL_CONST) {
          const uint64_t callee_va = static_cast<uint64_t>(dest.GetConstant());
          const auto params = ins.GetParameterExprs();
          bool matched_named = false;
          if (auto sym = view->GetSymbolByAddress(callee_va)) {
            const std::string sname = sym->GetShortName();
            if ((sname == "OS_CreateThread" || sname.find("CreateThread") != std::string::npos) &&
                params.size() >= 2) {
              matched_named = true;
              if (auto entry = eval_const(params[1])) {
                const uint32_t raw = static_cast<uint32_t>(*entry);
                if (is_valid_code_ptr(view, arm_arch, thumb_arch, raw, true)) {
                  seed_function(raw, {});
                }
              }
            } else if ((sname == "OS_SetIrqFunction" || sname.find("SetIrqFunction") != std::string::npos) &&
                       params.size() >= 2) {
              matched_named = true;
              if (auto cb = eval_const(params[1])) {
                const uint32_t raw = static_cast<uint32_t>(*cb);
                if (is_valid_code_ptr(view, arm_arch, thumb_arch, raw, true)) {
                  seed_function(raw, {});
                }
              }
            }
          }
          // Structural NitroSDK `OS_CreateThread(OSThread* t, void (*fn)(void*), void* arg, void* stack, u32 sz, u32 prio)`
          // recognition for stripped retail ROMs.
          if (!matched_named && params.size() >= 5) {
            const auto p_tcb = eval_const(params[0]);
            const auto p_entry = eval_const(params[1]);
            const auto p_stk = eval_const(params[3]);
            const auto p_sz = eval_const(params[4]);
            const auto p_prio = (params.size() >= 6) ? eval_const(params[5]) : std::optional<uint64_t>{16ULL};
            auto is_ram_ptr = [&](uint64_t a) {
              return (a & 3ULL) == 0ULL && a >= 0x02000000ULL && a < 0x03810000ULL &&
                     view->IsOffsetWritable(a);
            };
            if (p_tcb && p_entry && p_stk && p_sz && p_prio && is_ram_ptr(*p_tcb) && is_ram_ptr(*p_stk) &&
                *p_sz >= 0x80ULL && *p_sz <= 0x40000ULL && (*p_sz & 3ULL) == 0ULL && *p_prio <= 31ULL) {
              const uint32_t raw = static_cast<uint32_t>(*p_entry);
              if (is_valid_code_ptr(view, arm_arch, thumb_arch, raw, true)) {
                seed_function(raw, {});
              }
            }
          }
        }
      }
    }
  }

  // Stage B: Recover `OS_IRQTable[22]` from `OS_IrqHandler`'s LLIL/MLIL constants and literal pools
  // (including ITCM `0x01FF8000..0x01FFFFFF` where NitroSDK ARM9 commonly places `OS_IrqHandler`).
  if (irq_handler_addr != 0) {
    auto irq_fns = view->GetAnalysisFunctionsForAddress(irq_handler_addr);
    for (const auto& irq_fn : irq_fns) {
      if (!irq_fn) continue;
      std::set<uint64_t> candidates;
      auto consider_addr = [&](uint64_t v) {
        if ((v & 3ULL) != 0ULL) return;
        if (v >= 0x02000000ULL && v < 0x04000000ULL && view->IsValidOffset(v)) {
          candidates.insert(v);
        }
        // Follow 1-hop literal pool dereference (covers both ITCM 0x01FF8000+ and Main RAM pools).
        if (v >= 0x01FF8000ULL && v < 0x04000000ULL && view->IsValidOffset(v)) {
          uint32_t ind = 0;
          if (read_u32(view, v, ind) && (ind & 3U) == 0U && ind >= 0x02000000U && ind < 0x04000000U &&
              view->IsValidOffset(ind)) {
            candidates.insert(ind);
          }
        }
      };
      if (auto llil = irq_fn->GetLowLevelIL()) {
        const size_t n = llil->GetInstructionCount();
        for (size_t i = 0; i < n; ++i) {
          llil->GetInstruction(i).VisitExprs([&](const LowLevelILInstruction& sub) {
            if (sub.operation == LLIL_CONST_PTR || sub.operation == LLIL_CONST) {
              consider_addr(static_cast<uint64_t>(sub.GetConstant()));
            }
            return true;
          });
        }
      }
      if (auto mlil = irq_fn->GetMediumLevelIL()) {
        const size_t n = mlil->GetInstructionCount();
        for (size_t i = 0; i < n; ++i) {
          mlil->GetInstruction(i).VisitExprs([&](const MediumLevelILInstruction& sub) {
            if (auto c = eval_const(sub)) consider_addr(*c);
            return true;
          });
        }
      }
      for (uint64_t tbl_va : candidates) {
        if (!view->IsOffsetWritable(tbl_va)) continue;
        // NitroSDK `OS_IRQTable` has 22 entries (NTR) or 32 entries (TWL); all non-zero entries
        // must be valid executable code pointers and at least 2 must be populated.
        size_t non_zero = 0;
        bool valid_table = true;
        std::vector<std::pair<size_t, uint32_t>> handlers;
        for (size_t idx = 0; idx < 22; ++idx) {
          uint32_t ent = 0;
          if (!read_u32(view, tbl_va + idx * 4ULL, ent)) {
            valid_table = false;
            break;
          }
          if (ent == 0U) continue;
          if (!is_valid_code_ptr(view, arm_arch, thumb_arch, ent, true)) {
            valid_table = false;
            break;
          }
          ++non_zero;
          handlers.emplace_back(idx, ent);
        }
        if (valid_table && non_zero >= 2) {
          if (!view->GetSymbolByAddress(tbl_va)) {
            view->DefineAutoSymbol(new Symbol(DataSymbol, "OS_IRQTable", tbl_va));
          }
          auto fn_ptr_t = Type::PointerType(4, Type::FunctionType(Type::VoidType(), nullptr, {}));
          DataVariable existing;
          if (!view->GetDataVariableAtAddress(tbl_va, existing)) {
            view->DefineDataVariable(tbl_va, Type::ArrayType(fn_ptr_t, 22));
          }
          for (const auto& [idx, raw] : handlers) {
            seed_function(raw, "nds_irq_" + std::to_string(idx));
          }
          break;
        }
      }
    }
  }

  // Stage C: Discover NitroSDK CRT0 `__sinit__` static constructor tables from entry function(s).
  // NitroSDK CRT0 loads a pointer to a NULL-terminated table of `void (*)(void)` constructors.
  const uint64_t entry_va = view->GetEntryPoint();
  if (entry_va != 0) {
    std::set<Ref<Function>> crt_fns;
    for (const auto& f : view->GetAnalysisFunctionsForAddress(entry_va)) {
      if (f) crt_fns.insert(f);
    }
    // Include direct 1-hop callees from entry (e.g. `NitroStartUp` / `_start_autoload_done`).
    std::vector<Ref<Function>> init_list(crt_fns.begin(), crt_fns.end());
    for (const auto& f : init_list) {
      for (const auto& site : f->GetCallSites()) {
        for (uint64_t callee_va : view->GetCodeReferencesFrom(ReferenceSource{f, site.arch, site.addr})) {
          for (const auto& cf : view->GetAnalysisFunctionsForAddress(callee_va)) {
            if (cf && crt_fns.size() < 8) crt_fns.insert(cf);
          }
        }
      }
    }

    std::set<uint64_t> ptr_candidates;
    for (const auto& f : crt_fns) {
      auto llil = f->GetLowLevelIL();
      if (!llil) continue;
      const size_t n = llil->GetInstructionCount();
      for (size_t i = 0; i < n; ++i) {
        llil->GetInstruction(i).VisitExprs([&](const LowLevelILInstruction& sub) {
          if (sub.operation == LLIL_CONST_PTR || sub.operation == LLIL_CONST) {
            const uint64_t v = static_cast<uint64_t>(sub.GetConstant());
            if ((v & 3ULL) == 0ULL && view->IsValidOffset(v) && v >= 0x01FF8000ULL &&
                v < 0x04000000ULL) {
              ptr_candidates.insert(v);
              // Also follow one indirection (literal pool word pointing to `__sinit__` table).
              uint32_t ind = 0;
              if (read_u32(view, v, ind) && (ind & 3U) == 0U && ind >= 0x01FF8000U &&
                  ind < 0x04000000U && view->IsValidOffset(ind)) {
                ptr_candidates.insert(ind);
              }
            }
          }
          return true;
        });
      }
    }

    for (uint64_t tbl_va : ptr_candidates) {
      if (added_funcs >= kMaxAddedFuncs) break;
      // Validate a NULL-terminated table of >= 2 strict-prologue code pointers (avoids random single pointers).
      std::vector<uint32_t> ctors;
      bool terminated = false;
      for (size_t idx = 0; idx < 256; ++idx) {
        uint32_t ent = 0;
        if (!read_u32(view, tbl_va + idx * 4ULL, ent)) break;
        if (ent == 0U) {
          terminated = true;
          break;
        }
        if (!is_valid_code_ptr(view, arm_arch, thumb_arch, ent, true)) {
          ctors.clear();
          break;
        }
        ctors.push_back(ent);
      }
      if (!terminated || ctors.size() < 2) continue;
      // Verify entries are distinct or mostly distinct (reject repeated constant words).
      std::set<uint32_t> uniq(ctors.begin(), ctors.end());
      if (uniq.size() < 2) continue;

      if (!view->GetSymbolByAddress(tbl_va)) {
        view->DefineAutoSymbol(new Symbol(DataSymbol, "__sinit__", tbl_va));
      }
      auto fn_ptr_t = Type::PointerType(4, Type::FunctionType(Type::VoidType(), nullptr, {}));
      DataVariable existing;
      if (!view->GetDataVariableAtAddress(tbl_va, existing)) {
        view->DefineDataVariable(tbl_va, Type::ArrayType(fn_ptr_t, ctors.size() + 1));
      }
      for (uint32_t raw : ctors) {
        seed_function(raw, {});
      }
    }
  }

  const uint64_t next_round = round + 1;
  const bool reached_fixpoint = (added_funcs == 0) || (next_round >= kMaxDiscoverRounds);
  store_discover_state(view, gen, next_round, reached_fixpoint);
  if (!reached_fixpoint) {
    view->UpdateAnalysis();
  }
}

} // namespace

bool register_nds_discover_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.ndsDiscover",
    "title": "NDS IRQ, CRT0 & Thread Discovery",
    "description": "Discovers OS_IrqHandler, OS_IRQTable, NitroSDK CRT0 __sinit__ static constructors, and OS_CreateThread entries.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": ["nds-arm9", "nds-arm9-thumb", "nds-arm7", "nds-arm7-thumb"]
        }
      ]
    },
    "dependencies": {
      "downstream": ["core.module.update"]
    }
  })";
  auto act = moduleWorkflow->RegisterActivity(kConfig, run_nds_discover);
  return act && moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.ndsDiscover");
}

} // namespace armgame::analysis

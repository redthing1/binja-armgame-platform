#include "analysis/lifted_rewrites.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "analysis/metadata.hpp"
#include "analysis/switch_helpers.hpp"
#include "analysis/veneers.hpp"
#include "arch/cp15_intrinsics.hpp"
#include "armv7.h"
#include "il.h"
#include "lowlevelilinstruction.h"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;
using namespace armv7;

namespace {

constexpr uint64_t kArm64SysregTpidrroEl0 = 56963ULL;

bool is_exec_addr(BinaryView* view, uint64_t addr) {
  auto seg = view->GetSegmentAt(addr);
  return seg && (seg->GetFlags() & SegmentExecutable) != 0;
}

Ref<Platform> platform_for_mode(Platform* base, bool thumb) {
  if (!base) return nullptr;
  const std::string name = base->GetName();
  const bool base_thumb = name.size() >= 6 && name.substr(name.size() - 6) == "-thumb";
  if (base_thumb == thumb) return base;

  if (thumb) {
    if (auto p = Platform::GetByName(name + "-thumb")) return p;
  } else if (base_thumb) {
    if (auto p = Platform::GetByName(name.substr(0, name.size() - 6))) return p;
  }
  return base;
}

bool match_coproc_get_tls(const LowLevelILInstruction& instr, Architecture* arch,
                          std::vector<RegisterOrFlag>& out_regs) {
  if (instr.operation != LLIL_INTRINSIC) return false;
  if (arch->GetIntrinsicName(instr.GetIntrinsic()) != "Coproc_GetOneWord") return false;
  auto params = instr.GetParameterExprs();
  if (params.size() != 5) return false;
  auto const_eq = [&](size_t idx, int64_t expected) {
    return params[idx].operation == LLIL_CONST && params[idx].GetConstant() == expected;
  };
  if (!const_eq(0, 15) || !const_eq(1, 0) || !const_eq(2, 13) || !const_eq(3, 0) || !const_eq(4, 3)) {
    return false;
  }
  for (const auto& rf : instr.GetOutputRegisterOrFlagList<LLIL_INTRINSIC>()) out_regs.push_back(rf);
  return !out_regs.empty();
}

bool match_arm64_mrs_tpidrro(const LowLevelILInstruction& instr, Architecture* arch,
                             std::vector<RegisterOrFlag>& out_regs) {
  if (instr.operation != LLIL_INTRINSIC) return false;
  if (arch->GetIntrinsicName(instr.GetIntrinsic()) != "_ReadMSR") return false;
  auto params = instr.GetParameterExprs();
  if (params.size() != 1) return false;
  if (params[0].operation != LLIL_CONST ||
      static_cast<uint64_t>(params[0].GetConstant()) != kArm64SysregTpidrroEl0) {
    return false;
  }
  for (const auto& rf : instr.GetOutputRegisterOrFlagList<LLIL_INTRINSIC>()) out_regs.push_back(rf);
  return !out_regs.empty();
}

bool is_armv4t_thumb_interwork_ret(BinaryView* view, Function* fn, const LowLevelILInstruction& instr) {
  // GCC ARMv4T `-mthumb-interwork` epilogue: function starts with `push {..., lr}` (0xB5xx)
  // and returns via `pop {rK}; bx rK` (`0xBC00 | (1 << rK)` immediately before `0x4700 | (rK << 3)`, rK in 0..3).
  if (instr.operation != LLIL_JUMP || instr.address < fn->GetStart() + 2) return false;
  const auto dst = instr.GetDestExpr<LLIL_JUMP>();
  if (dst.operation != LLIL_REG) return false;
  const uint32_t reg = dst.GetSourceRegister<LLIL_REG>();
  if (reg < REG_R0 || reg > REG_R3) return false;
  const uint32_t ridx = reg - REG_R0;

  uint8_t entry_bytes[2];
  if (view->Read(entry_bytes, fn->GetStart(), 2) != 2) return false;
  if ((rd_u16_le(entry_bytes) & 0xFF00U) != 0xB500U) return false;

  uint8_t epilogue[4];
  if (view->Read(epilogue, instr.address - 2, 4) != 4) return false;
  const uint16_t prev_hw = rd_u16_le(epilogue);
  const uint16_t cur_hw = rd_u16_le(epilogue + 2);
  return prev_hw == static_cast<uint16_t>(0xBC00U | (1U << ridx)) &&
         cur_hw == static_cast<uint16_t>(0x4700U | (ridx << 3));
}

void run_lifted_rewrites(Ref<AnalysisContext> ctx) {
  auto fn = ctx->GetFunction();
  auto view = ctx->GetBinaryView();
  auto llil = ctx->GetLiftedILFunction();
  if (!fn || !view || !llil) return;

  auto plat = fn->GetPlatform();
  auto arch = fn->GetArchitecture();
  if (!plat || !arch || !is_armgame_platform(plat)) return;

  const bool swi_shift = is_gba_platform(plat) || is_nds_platform(plat);
  const bool is_armv4t = (is_gba_platform(plat) || is_nds7_platform(plat));
  const bool is_armv4t_thumb = is_armv4t && arch->GetName().rfind("thumb", 0) == 0;
  const bool is_ctr = is_ctr_platform(plat);
  const bool is_nx64 = is_nx64_platform(plat);
  const bool is_nx32 = is_nx32_platform(plat);
  const bool check_arm_stubs = is_gba_platform(plat) || is_nds_platform(plat) || is_ctr || is_nx32;

  bool changed = false;
  const size_t count = llil->GetInstructionCount();

  for (size_t i = 0; i < count; ++i) {
    const auto instr = llil->GetInstruction(i);
    llil->SetCurrentAddress(arch, instr.address);

    // 1. GBA / NDS ARM SWI immediate normalization: `swi #0x0B0000` -> `0x0B`.
    if (swi_shift && instr.operation == LLIL_SET_REG) {
      if (instr.GetDestRegister<LLIL_SET_REG>() == FAKEREG_SYSCALL_INFO) {
        const auto src = instr.GetSourceExpr<LLIL_SET_REG>();
        if (src.operation == LLIL_CONST) {
          const uint64_t v = static_cast<uint64_t>(src.GetConstant());
          if (v >= 0x10000ULL && (v & 0xFFFFULL) == 0ULL) {
            llil->ReplaceExpr(src.exprIndex, llil->Const(4, v >> 16));
            changed = true;
            continue;
          }
        }
      }
    }

    // 2. Horizon OS TLS intrinsic rewrites (`__ctr_get_tls`, `__nx_get_tls`, `__nx32_get_tls`).
    if (is_ctr || is_nx32) {
      std::vector<RegisterOrFlag> outs;
      if (match_coproc_get_tls(instr, arch, outs)) {
        const uint32_t intrin = is_ctr ? cp15::INTRIN_CTR_GET_TLS : cp15::INTRIN_NX32_GET_TLS;
        llil->ReplaceExpr(instr.exprIndex, llil->Intrinsic(outs, intrin, {}));
        changed = true;
        continue;
      }
    } else if (is_nx64) {
      std::vector<RegisterOrFlag> outs;
      if (match_arm64_mrs_tpidrro(instr, arch, outs)) {
        llil->ReplaceExpr(instr.exprIndex, llil->Intrinsic(outs, cp15::INTRIN_NX_GET_TLS, {}));
        changed = true;
        continue;
      }
    }

    // 2b. ARMv4T Thumb `-mthumb-interwork` return epilogue (`pop {rK}; bx rK` -> `ret(rK)`).
    if (is_armv4t_thumb && is_armv4t_thumb_interwork_ret(view, fn, instr)) {
      const auto dst = instr.GetDestExpr<LLIL_JUMP>();
      llil->ReplaceExpr(instr.exprIndex, llil->Return(dst.exprIndex));
      changed = true;
      continue;
    }

    // 3. Switch helpers, `_call_via_r0..r12`, and ARM<->Thumb / long-branch / PLT veneers.
    if (check_arm_stubs &&
        (instr.operation == LLIL_CALL || instr.operation == LLIL_TAILCALL || instr.operation == LLIL_JUMP)) {
      const auto dest = instr.GetDestExpr();
      if (dest.operation != LLIL_CONST_PTR && dest.operation != LLIL_CONST) continue;
      const uint64_t raw_target = static_cast<uint64_t>(dest.GetConstant());
      const uint64_t target = raw_target & ~1ULL;
      const bool target_thumb = call_target_is_thumb(view, arch, instr.address, raw_target);

      // 3a. Thumb switch-table helper (direct or via veneer) -> JumpTo.
      if (instr.operation == LLIL_CALL && arch->GetName().rfind("thumb", 0) == 0 && !is_nx32) {
        auto helper = find_switch_helper(view, target);
        if (!helper) {
          if (auto resolved = resolve_veneer(view, target, target_thumb, is_armv4t)) {
            helper = find_switch_helper(view, resolved->target);
          }
        }
        if (helper) {
          if (auto tbl = parse_switch_table(view, arch, *helper, fn->GetStart(), instr.address)) {
            std::map<uint64_t, BNLowLevelILLabel*> case_labels;
            bool all_found = !tbl->case_targets.empty();
            for (size_t idx = 0; idx < tbl->case_targets.size(); ++idx) {
              BNLowLevelILLabel* lbl = llil->GetLabelForAddress(arch, tbl->case_targets[idx]);
              if (!lbl) {
                all_found = false;
                break;
              }
              case_labels[idx] = lbl;
            }
            if (all_found) {
              const uint32_t idx_reg_id = REG_R0 + tbl->index_reg;
              BNLowLevelILLabel* def_lbl =
                  tbl->default_target ? llil->GetLabelForAddress(arch, *tbl->default_target) : nullptr;
              if (def_lbl) {
                LowLevelILLabel sw_lbl;
                llil->MarkLabel(sw_lbl);
                llil->AddInstruction(llil->JumpTo(llil->Register(4, idx_reg_id), case_labels));
                const ExprId cond = llil->CompareUnsignedGreaterEqual(
                    4, llil->Register(4, idx_reg_id), llil->Const(4, tbl->case_targets.size()));
                llil->ReplaceExpr(instr.exprIndex, llil->If(cond, *def_lbl, sw_lbl));
              } else {
                llil->ReplaceExpr(instr.exprIndex, llil->JumpTo(llil->Register(4, idx_reg_id), case_labels));
              }
              changed = true;
              continue;
            }
          }
        }
      }

      // 3b. Live-byte `_call_via_r0..r12` -> `call(rN)` / `jump(rN)`.
      if (auto reg = match_call_via(view, target, target_thumb)) {
        llil->ReplaceExpr(dest.exprIndex, llil->Register(4, REG_R0 + *reg));
        changed = true;
        continue;
      }

      // 3c. Live-byte ARM<->Thumb, long-branch, and ARM EABI PLT veneers -> direct target.
      if (auto resolved = resolve_veneer(view, target, target_thumb, is_armv4t)) {
        llil->ReplaceExpr(dest.exprIndex, llil->ConstPointer(4, resolved->target));
        if (is_exec_addr(view, resolved->target)) {
          if (auto target_plat = platform_for_mode(plat, resolved->target_thumb)) {
            if (!view->GetAnalysisFunction(target_plat, resolved->target)) {
              view->AddFunctionForAnalysis(target_plat, resolved->target);
            }
          }
        }
        changed = true;
        continue;
      }
    }

    // 4. AArch64 Switch PLT veneers (classic, -z now, BTI-prefixed) & LLD range-extension thunks.
    if (is_nx64 &&
        (instr.operation == LLIL_CALL || instr.operation == LLIL_TAILCALL || instr.operation == LLIL_JUMP)) {
      const auto dest = instr.GetDestExpr();
      if (dest.operation != LLIL_CONST_PTR && dest.operation != LLIL_CONST) continue;
      const uint64_t target = static_cast<uint64_t>(dest.GetConstant());
      if (auto resolved = resolve_aarch64_plt_veneer(view, target)) {
        llil->ReplaceExpr(dest.exprIndex, llil->ConstPointer(8, *resolved));
        if (is_exec_addr(view, *resolved) && !view->GetAnalysisFunction(plat, *resolved)) {
          view->AddFunctionForAnalysis(plat, *resolved);
        }
        changed = true;
        continue;
      }
    }
  }

  if (changed) {
    llil->Finalize();
  }
}

} // namespace

bool register_lifted_rewrites_activity(Workflow* functionWorkflow) {
  if (!functionWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.liftedRewrites",
    "title": "ARM Game Lifted IL Rewrites",
    "description": "Normalizes GBA/NDS ARM SWIs, _call_via_rN trampolines, ARM/Thumb/AArch64 veneers, switch helpers, interworking returns, and Horizon TLS reads.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": [
            "gba-arm", "gba-thumb",
            "nds-arm9", "nds-arm9-thumb",
            "nds-arm7", "nds-arm7-thumb",
            "ctr-arm11", "ctr-arm11-thumb",
            "nx-aarch64", "nx-aarch32", "nx-aarch32-thumb"
          ]
        }
      ]
    }
  })";
  auto act = functionWorkflow->RegisterActivity(kConfig, run_lifted_rewrites);
  return act && functionWorkflow->InsertAfter("core.function.generateLiftedIL",
                                              "analysis.armgame.liftedRewrites");
}

} // namespace armgame::analysis

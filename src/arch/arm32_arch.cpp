#include "arch/arm32_arch.hpp"

#include <cstring>
#include <type_traits>

#include "arch/cp15_intrinsics.hpp"
#include "arch/isa_filter.hpp"
#include "arch/thumb1_arch.hpp"
#include "arch/vfpv2.hpp"
#include "arch/armv7_disasm.hpp"
#include "il.h"
#include "lowlevelilinstruction.h"
#include "util.hpp"

namespace armgame {

using namespace BinaryNinja;
using namespace armv7;

namespace {

constexpr size_t kMaxCoalesceInstrs = 64;

inline bool is_arm_unconditional(Condition c) { return UNCONDITIONAL(c); }

bool is_related_condition(Condition orig, Condition cand) {
  switch (orig) {
    case COND_EQ: return cand == COND_EQ || cand == COND_NE;
    case COND_NE: return cand == COND_NE || cand == COND_EQ;
    case COND_CS: return cand == COND_CS || cand == COND_CC;
    case COND_CC: return cand == COND_CC || cand == COND_CS;
    case COND_MI: return cand == COND_MI || cand == COND_PL;
    case COND_PL: return cand == COND_PL || cand == COND_MI;
    case COND_VS: return cand == COND_VS || cand == COND_VC;
    case COND_VC: return cand == COND_VC || cand == COND_VS;
    case COND_HI: return cand == COND_HI || cand == COND_LS;
    case COND_LS: return cand == COND_LS || cand == COND_HI;
    case COND_GE: return cand == COND_GE || cand == COND_LT;
    case COND_LT: return cand == COND_LT || cand == COND_GE;
    case COND_GT: return cand == COND_GT || cand == COND_LE;
    case COND_LE: return cand == COND_LE || cand == COND_GT;
    default: return false;
  }
}

bool instr_sets_flags(const Instruction& instr) {
  if (instr.setsFlags) return true;
  switch (instr.operation) {
    case ARMV7_CMP:
    case ARMV7_CMN:
    case ARMV7_TST:
    case ARMV7_TEQ:
    case ARMV7_BL:
    case ARMV7_BLX:
    case ARMV7_SVC:
      return true;
    default:
      return false;
  }
}

// Upstream armv7.c stores 16-bit REG_LIST bitmasks in `InstructionOperand::reg` (a C enum field).
// Reading the bitmask via memcpy avoids C++ `-fsanitize=enum` UB when the mask exceeds enum enumerators.
inline uint32_t reg_list_mask(const InstructionOperand& op) {
  std::underlying_type_t<Register> raw = 0;
  static_assert(sizeof(raw) == sizeof(op.reg));
  std::memcpy(&raw, &op.reg, sizeof(raw));
  return static_cast<uint32_t>(raw);
}

bool can_coalesce_after(const Instruction& instr) {
  switch (instr.operation) {
    case ARMV7_BX:
    case ARMV7_B:
    case ARMV7_SVC:
    case ARMV7_UDF:
      return false;
    case ARMV7_POP:
      if (instr.operands[0].cls == REG_LIST && (reg_list_mask(instr.operands[0]) & static_cast<uint32_t>(REG_LIST_PC)) != 0U) {
        return false;
      }
      return true;
    case ARMV7_LDM:
    case ARMV7_LDMDA:
    case ARMV7_LDMDB:
    case ARMV7_LDMIA:
    case ARMV7_LDMIB:
      if (instr.operands[1].cls == REG_LIST && (reg_list_mask(instr.operands[1]) & static_cast<uint32_t>(REG_LIST_PC)) != 0U) {
        return false;
      }
      return true;
    default:
      if (instr.operands[0].cls == REG && instr.operands[0].reg == REG_PC) return false;
      return true;
  }
}

bool is_arm_interworking_insn(IsaProfile profile, uint32_t w) {
  const uint32_t cond = w >> 28;
  // Unconditional BLX imm (ARMv5T+)
  if (cond == 0xFU) return has_v5_interworking_loads(profile) && (w & 0x0E000000U) == 0x0A000000U;
  // BX reg (ARMv4T+)
  if ((w & 0x0FFFFFF0U) == 0x012FFF10U) return true;
  if (!has_v5_interworking_loads(profile)) return false;
  // BLX reg (ARMv5T+)
  if ((w & 0x0FFFFFF0U) == 0x012FFF30U) return true;
  const uint32_t top3 = (w >> 25) & 7U;
  // LDR pc (immediate or register offset, word load L=1, B=0, Rd=15)
  if ((top3 == 2U || (top3 == 3U && ((w >> 4) & 1U) == 0U)) && ((w >> 20) & 1U) == 1U && ((w >> 22) & 1U) == 0U &&
      ((w >> 12) & 0xFU) == 15U) {
    return true;
  }
  // LDM / POP with PC in register list (L=1, bit 15 set)
  if (top3 == 4U && ((w >> 20) & 1U) == 1U && ((w >> 15) & 1U) == 1U) return true;
  return false;
}

bool is_custom_lifted_arm32(IsaProfile profile, uint32_t w) {
  if (has_vfpv2(profile) && is_arm32_vfp_encoding(w)) return true;
  // Check CP15 MRC/MCR that cp15_intrinsics handles.
  const uint32_t cond = w >> 28;
  if (cond != 0xFU && (w & 0x0F000F10U) == 0x0E000F10U && ((w >> 21) & 7U) == 0U) return true;
  return false;
}

bool is_indirect_call_branch_op(Operation op) {
  switch (op) {
    case ARMV7_ADC:
    case ARMV7_ADD:
    case ARMV7_AND:
    case ARMV7_ASR:
    case ARMV7_BIC:
    case ARMV7_EOR:
    case ARMV7_LDR:
    case ARMV7_LSL:
    case ARMV7_LSR:
    case ARMV7_MOV:
    case ARMV7_MVN:
    case ARMV7_ORR:
    case ARMV7_ROR:
    case ARMV7_RRX:
    case ARMV7_RSB:
    case ARMV7_RSC:
    case ARMV7_SUB:
    case ARMV7_SBC:
    case ARMV7_BX:
      return true;
    default:
      return false;
  }
}

bool is_mov_lr_pc_or_add_lr_pc_0(const Instruction& instr, uint64_t addr) {
  if (!is_arm_unconditional(instr.cond)) return false;
  if (instr.operation == ARMV7_MOV && instr.operands[0].cls == REG && instr.operands[0].reg == REG_LR &&
      instr.operands[1].cls == REG && instr.operands[1].reg == REG_PC) {
    return true;
  }
  // Upstream armv7_decompose normalizes `add lr, pc, #0` (0xE28FE000) into `ARMV7_ADR lr, (addr + 8)`.
  if (instr.operation == ARMV7_ADR && instr.operands[0].cls == REG && instr.operands[0].reg == REG_LR &&
      instr.operands[1].cls == LABEL && instr.operands[1].imm == static_cast<uint32_t>(addr + 8ULL)) {
    return true;
  }
  return false;
}

} // namespace

ArmGameArchitecture::ArmGameArchitecture(IsaProfile profile, Ref<Architecture> stockArm)
    : Architecture(arm_arch_name(profile)), m_profile(profile), m_stockArm(std::move(stockArm)) {}

uint32_t ArmGameArchitecture::GetStackPointerRegister() { return REG_SP; }
uint32_t ArmGameArchitecture::GetLinkRegister() { return REG_LR; }

Ref<Architecture> ArmGameArchitecture::GetAssociatedArchitectureByAddress(uint64_t& addr) {
  if (addr & 1ULL) {
    addr &= ~1ULL;
    return m_thumb ? m_thumb : Ref<Architecture>(this);
  }
  return this;
}

std::string ArmGameArchitecture::GetRegisterName(uint32_t reg) { return m_stockArm->GetRegisterName(reg); }

std::string ArmGameArchitecture::GetFlagName(uint32_t flag) {
  if (has_vfpv2(m_profile)) {
    switch (flag) {
      case vfpv2::IL_FLAG_FN: return "fn";
      case vfpv2::IL_FLAG_FZ: return "fz";
      case vfpv2::IL_FLAG_FC: return "fc";
      case vfpv2::IL_FLAG_FV: return "fv";
      default: break;
    }
  }
  return m_stockArm->GetFlagName(flag);
}

std::string ArmGameArchitecture::GetFlagWriteTypeName(uint32_t flags) {
  if (has_vfpv2(m_profile) && flags == vfpv2::IL_FLAGWRITE_FPSCR_COMPARE) return "fpscr";
  return m_stockArm->GetFlagWriteTypeName(flags);
}

BNFlagRole ArmGameArchitecture::GetFlagRole(uint32_t flag, uint32_t semClass) {
  if (has_vfpv2(m_profile)) {
    switch (flag) {
      case vfpv2::IL_FLAG_FN:
      case vfpv2::IL_FLAG_FZ:
      case vfpv2::IL_FLAG_FC:
      case vfpv2::IL_FLAG_FV:
        return SpecialFlagRole;
      default: break;
    }
  }
  return m_stockArm->GetFlagRole(flag, semClass);
}

std::vector<uint32_t> ArmGameArchitecture::GetAllFlags() {
  auto flags = m_stockArm->GetAllFlags();
  if (has_vfpv2(m_profile)) {
    flags.push_back(vfpv2::IL_FLAG_FN);
    flags.push_back(vfpv2::IL_FLAG_FZ);
    flags.push_back(vfpv2::IL_FLAG_FC);
    flags.push_back(vfpv2::IL_FLAG_FV);
  }
  return flags;
}

std::vector<uint32_t> ArmGameArchitecture::GetAllFlagWriteTypes() {
  auto types = m_stockArm->GetAllFlagWriteTypes();
  if (has_vfpv2(m_profile)) types.push_back(vfpv2::IL_FLAGWRITE_FPSCR_COMPARE);
  return types;
}

std::vector<uint32_t> ArmGameArchitecture::GetFlagsWrittenByFlagWriteType(uint32_t flags) {
  if (has_vfpv2(m_profile) && flags == vfpv2::IL_FLAGWRITE_FPSCR_COMPARE) {
    return {vfpv2::IL_FLAG_FN, vfpv2::IL_FLAG_FZ, vfpv2::IL_FLAG_FC, vfpv2::IL_FLAG_FV};
  }
  return m_stockArm->GetFlagsWrittenByFlagWriteType(flags);
}

std::vector<uint32_t> ArmGameArchitecture::GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond,
                                                                            uint32_t semClass) {
  return m_stockArm->GetFlagsRequiredForFlagCondition(cond, semClass);
}

size_t ArmGameArchitecture::GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType,
                                                   uint32_t flag, BNRegisterOrConstant* operands,
                                                   size_t operandCount, LowLevelILFunction& il) {
  if (has_vfpv2(m_profile) && writeType == vfpv2::IL_FLAGWRITE_FPSCR_COMPARE && op == LLIL_FSUB && operandCount >= 2) {
    ExprId lhs = il.GetExprForRegisterOrConstant(operands[0], size);
    ExprId rhs = il.GetExprForRegisterOrConstant(operands[1], size);
    switch (flag) {
      case vfpv2::IL_FLAG_FN: return il.FloatCompareLessThan(size, lhs, rhs);
      case vfpv2::IL_FLAG_FZ: return il.FloatCompareEqual(size, lhs, rhs);
      case vfpv2::IL_FLAG_FC: return il.Not(1, il.FloatCompareLessThan(size, lhs, rhs));
      case vfpv2::IL_FLAG_FV: return il.FloatCompareUnordered(size, lhs, rhs);
      default: break;
    }
  }
  return m_stockArm->GetFlagWriteLowLevelIL(op, size, writeType, flag, operands, operandCount, il);
}

std::vector<uint32_t> ArmGameArchitecture::GetAllIntrinsics() {
  std::vector<uint32_t> v;
  for (uint32_t id : m_stockArm->GetAllIntrinsics()) {
    if (!cp15::is_custom_intrinsic(id)) v.push_back(id);
  }
  cp15::append_profile_intrinsics(m_profile, v);
  return v;
}
std::string ArmGameArchitecture::GetIntrinsicName(uint32_t intrinsic) {
  if (cp15::is_custom_intrinsic(intrinsic)) return cp15::intrinsic_name(intrinsic);
  return m_stockArm->GetIntrinsicName(intrinsic);
}
std::vector<NameAndType> ArmGameArchitecture::GetIntrinsicInputs(uint32_t intrinsic) {
  if (cp15::is_custom_intrinsic(intrinsic)) return cp15::intrinsic_inputs(intrinsic);
  return m_stockArm->GetIntrinsicInputs(intrinsic);
}
std::vector<Confidence<Ref<Type>>> ArmGameArchitecture::GetIntrinsicOutputs(uint32_t intrinsic) {
  if (cp15::is_custom_intrinsic(intrinsic)) return cp15::intrinsic_outputs(intrinsic);
  return m_stockArm->GetIntrinsicOutputs(intrinsic);
}

std::vector<uint32_t> ArmGameArchitecture::GetSystemRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(has_vfpv2(m_profile) ? 45 : 37);
  for (uint32_t r = REGS_APSR; r <= REGS_APSR_NZCV; ++r) regs.push_back(r);
  if (has_vfpv2(m_profile)) {
    for (uint32_t r = REGS_FPSID; r <= REGS_FPINST2; ++r) regs.push_back(r);
  }
  return regs;
}

std::vector<uint32_t> ArmGameArchitecture::GetFullWidthRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(has_vfpv2(m_profile) ? 96 : 56);
  for (uint32_t r = REG_R0; r <= REG_R15; ++r) regs.push_back(r);
  if (has_vfpv2(m_profile)) {
    for (uint32_t s = REG_S0; s <= REG_S31; ++s) regs.push_back(s);
  }
  regs.push_back(FAKEREG_SYSCALL_INFO);
  const auto sys = GetSystemRegisters();
  regs.insert(regs.end(), sys.begin(), sys.end());
  return regs;
}

std::vector<uint32_t> ArmGameArchitecture::GetAllRegisters() {
  return GetFullWidthRegisters();
}

BNRegisterInfo ArmGameArchitecture::GetRegisterInfo(uint32_t reg) {
  if (reg >= REG_R0 && reg <= REG_R15) return {reg, 0, 4, NoExtend};
  if (reg >= REGS_APSR && reg <= REGS_APSR_NZCV) return {reg, 0, 4, NoExtend};
  if (has_vfpv2(m_profile)) {
    if (reg >= REG_S0 && reg <= REG_S31) return {reg, 0, 4, NoExtend};
    if (reg >= REGS_FPSID && reg <= REGS_FPINST2) return {reg, 0, 4, NoExtend};
  }
  if (reg == FAKEREG_SYSCALL_INFO) return {FAKEREG_SYSCALL_INFO, 0, 4, NoExtend};
  return {0, 0, 0, NoExtend};
}

bool ArmGameArchitecture::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                                             InstructionInfo& result) {
  if (maxLen < 4) return false;
  const uint32_t w = rd_u32_le(data);
  if (!is_valid_arm32_encoding(m_profile, w)) return false;

  // VFPv2 instructions never branch; avoid stock armv7 mis-decode errors on valid VFPv2.
  if (has_vfpv2(m_profile) && is_arm32_vfp_encoding(w)) {
    result.length = 4;
    return true;
  }

  if (!m_stockArm->GetInstructionInfo(data, addr, maxLen, result)) return false;

  // Remap stock branch arch pointers to our profile's ARM/Thumb pair BEFORE adding profile branches.
  for (size_t i = 0; i < result.branchCount; ++i) {
    if (result.branchArch[i]) {
      if (result.branchArch[i] == m_stockArm->GetObject()) {
        result.branchArch[i] = GetObject();
      } else if (m_thumb) {
        result.branchArch[i] = m_thumb->GetObject();
      }
    }
  }

  // Stock armv7 only emits SystemCall for `svc #0` (Linux EABI). Console SWI/SVC uses non-zero
  // immediate numbers (e.g. svc #0x03 svcExitProcess, swi #0x260000 BIOS_HardReset).
  const uint32_t cond = w >> 28;
  if (cond != 0xFU && (w & 0x0F000000U) == 0x0F000000U) {
    bool has_sc = false;
    bool has_false = false;
    for (size_t i = 0; i < result.branchCount; ++i) {
      if (result.branchType[i] == SystemCall) has_sc = true;
      if (result.branchType[i] == FalseBranch) has_false = true;
    }
    if (!has_sc) result.AddBranch(SystemCall);
    if (cond < 14U && !has_false) result.AddBranch(FalseBranch, addr + 4, this);
  }

  // Restrict archTransitionByTargetAddr strictly to architecturally interworking instructions:
  // ARMv4T: BX only; ARMv5TE/ARMv6K: BX, BLX, LDR pc, LDM/POP {pc} (never ALU writes to pc!).
  if (result.archTransitionByTargetAddr && !is_arm_interworking_insn(m_profile, w)) {
    result.archTransitionByTargetAddr = false;
  }

  return true;
}

bool ArmGameArchitecture::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                             std::vector<InstructionTextToken>& result) {
  if (len < 4) return false;
  const uint32_t w = rd_u32_le(data);
  if (!is_valid_arm32_encoding(m_profile, w)) return false;
  if (has_vfpv2(m_profile) && is_arm32_vfp_encoding(w)) {
    len = 4;
    return vfpv2::format_text(w, addr, result, false);
  }
  return m_stockArm->GetInstructionText(data, addr, len, result);
}

bool ArmGameArchitecture::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                                   LowLevelILFunction& il) {
  if (len < 4) return false;
  const uint32_t w = rd_u32_le(data);
  if (!is_valid_arm32_encoding(m_profile, w)) return false;

  if (has_vfpv2(m_profile) && is_arm32_vfp_encoding(w)) {
    len = 4;
    return vfpv2::lift(il, w, addr, vfpv2::RegModel::SplitSingle);
  }
  if (cp15::lift_arm32_cp15(m_profile, il, w)) {
    len = 4;
    return true;
  }

  Instruction instr;
  std::memset(&instr, 0, sizeof(instr));
  if (armv7_decompose(w, &instr, static_cast<uint32_t>(addr), 0) != 0) return false;

  // Conditional instruction coalescing (matches upstream arch_armv7 GetCoalescedLowLevelIL)
  // so `moveq`/`movne` sequences form clean if/else diamonds without phantom parameters.
  if (!is_arm_unconditional(instr.cond)) {
    size_t remaining = std::min<size_t>(len / 4, kMaxCoalesceInstrs);
    Instruction coalesced[kMaxCoalesceInstrs];
    bool lift_mask[kMaxCoalesceInstrs];
    coalesced[0] = instr;
    lift_mask[0] = true;
    const Condition base_cond = instr.cond;
    size_t disassembled = 1;

    bool cond_valid[2] = {true, true};
    const bool starts_with_svc = (instr.operation == ARMV7_SVC);
    if (instr_sets_flags(instr)) {
      cond_valid[0] = true;
      cond_valid[1] = true;
    }
    if (!can_coalesce_after(instr)) cond_valid[0] = false;

    for (; !starts_with_svc && disassembled < remaining && (cond_valid[0] || cond_valid[1]); ++disassembled) {
      const size_t consumed = disassembled * 4;
      const uint32_t nw = rd_u32_le(data + consumed);
      if (!is_valid_arm32_encoding(m_profile, nw) || is_custom_lifted_arm32(m_profile, nw)) break;
      auto& ni = coalesced[disassembled];
      std::memset(&ni, 0, sizeof(ni));
      if (armv7_decompose(nw, &ni, static_cast<uint32_t>(addr + consumed), 0) != 0) break;
      if (is_arm_unconditional(ni.cond) || !is_related_condition(base_cond, ni.cond)) break;
      if (ni.operation == ARMV7_SVC) break;
      const size_t side = (ni.cond != base_cond) ? 1 : 0;
      lift_mask[disassembled] = cond_valid[side];
      if (lift_mask[disassembled]) {
        if (instr_sets_flags(ni)) {
          cond_valid[0] = true;
          cond_valid[1] = true;
        }
        if (!can_coalesce_after(ni)) cond_valid[side] = false;
      }
    }

    if (disassembled == 1) {
      len = 4;
      return GetLowLevelILForArmInstruction(this, addr, il, instr, 4);
    }

    LowLevelILLabel done_label;
    LowLevelILLabel cond_labels[2];
    BNLowLevelILLabel* done_existing = il.GetLabelForAddress(this, addr + disassembled * 4);
    BNLowLevelILLabel* done_to_use = done_existing ? done_existing : &done_label;

    for (size_t block_start = 0; block_start < disassembled;) {
      auto& begin_instr = coalesced[block_start];
      const size_t state_idx = (begin_instr.cond != base_cond) ? 1 : 0;

      size_t next_flag_set = block_start;
      for (; next_flag_set < disassembled; ++next_flag_set) {
        if (!lift_mask[next_flag_set]) continue;
        if (instr_sets_flags(coalesced[next_flag_set])) break;
      }

      size_t other_next = block_start + 1;
      for (; other_next < disassembled; ++other_next) {
        if (!lift_mask[other_next]) continue;
        if (coalesced[other_next].cond != begin_instr.cond) break;
      }
      const bool has_other = (other_next < disassembled);

      il.SetCurrentAddress(this, addr + block_start * 4);
      il.AddInstruction(il.If(GetCondition(il, begin_instr.cond), cond_labels[state_idx],
                              has_other ? cond_labels[1 - state_idx] : *done_to_use));

      size_t next_bs = next_flag_set + 1;
      while (next_bs < disassembled && !lift_mask[next_bs]) ++next_bs;

      auto lift_side = [&](Condition lift_cond) {
        const size_t sidx = (lift_cond != base_cond) ? 1 : 0;
        il.MarkLabel(cond_labels[sidx]);
        cond_labels[sidx] = LowLevelILLabel();

        bool exhausted = true;
        for (size_t i = next_flag_set + 1; i < disassembled && exhausted; ++i) {
          if (lift_mask[i] && coalesced[i].cond == lift_cond) exhausted = false;
        }

        for (size_t i = block_start; i <= next_flag_set && i < disassembled; ++i) {
          if (!lift_mask[i] || coalesced[i].cond != lift_cond) continue;
          auto& ci = coalesced[i];
          const uint64_t ia = addr + i * 4;
          il.SetCurrentAddress(this, ia);
          ci.cond = COND_NONE;
          GetLowLevelILForArmInstruction(this, ia, il, ci, 4);
          ci.cond = lift_cond;
        }

        if (next_bs < disassembled && next_flag_set < disassembled && coalesced[next_flag_set].cond == lift_cond) {
          return;
        } else if (exhausted) {
          il.AddInstruction(il.Goto(*done_to_use));
        } else {
          il.AddInstruction(il.Goto(cond_labels[sidx]));
        }
      };

      bool lift_after = false;
      if (has_other && other_next <= next_flag_set) {
        if (next_bs < disassembled && next_flag_set < disassembled && coalesced[next_flag_set].cond == begin_instr.cond) {
          lift_side(coalesced[other_next].cond);
        } else {
          lift_after = true;
        }
      }
      lift_side(begin_instr.cond);
      if (lift_after) lift_side(coalesced[other_next].cond);
      block_start = next_bs;
    }

    if (!done_existing) il.MarkLabel(done_label);
    len = disassembled * 4;
    return done_existing == nullptr;
  }

  // ARMv4T / classic ARM indirect call sequence: `mov lr, pc; bx rN` (or `add lr, pc, #0; <pc-branch>`).
  if (len >= 8 && is_mov_lr_pc_or_add_lr_pc_0(instr, addr)) {
    const uint32_t w2 = rd_u32_le(data + 4);
    if (is_valid_arm32_encoding(m_profile, w2) && !is_custom_lifted_arm32(m_profile, w2)) {
      Instruction branch_instr;
      std::memset(&branch_instr, 0, sizeof(branch_instr));
      if (armv7_decompose(w2, &branch_instr, static_cast<uint32_t>(addr + 4), 0) == 0 &&
          is_arm_unconditional(branch_instr.cond) && is_indirect_call_branch_op(branch_instr.operation) &&
          (branch_instr.operation == ARMV7_BX ||
           (branch_instr.operands[0].cls == REG && branch_instr.operands[0].reg == REG_PC))) {
        len = 8;
        il.SetCurrentAddress(this, addr + 4);
        size_t first_idx = il.GetInstructionCount();
        GetLowLevelILForArmInstruction(this, addr + 4, il, branch_instr, 4);
        for (size_t idx = first_idx; idx < il.GetInstructionCount(); ++idx) {
          if (auto tgt = il.GetInstruction(idx); tgt.operation == LLIL_JUMP) {
            il.ReplaceExpr(tgt.exprIndex, il.Call(tgt.GetDestExpr<LLIL_JUMP>().exprIndex));
            return true;
          }
        }
        return true;
      }
    }
  }

  len = 4;
  return GetLowLevelILForArmInstruction(this, addr, il, instr, 4);
}

void ArmGameArchitecture::set_thumb(Thumb1Architecture* thumb) {
  m_thumb = thumb;
  m_thumb_impl = thumb;
}

void ArmGameArchitecture::AnalyzeBasicBlocks(Function* function, BasicBlockAnalysisContext& context) {
  analyze_basic_blocks_with_thumb1_switches(function, context, m_thumb_impl);
}

bool ArmGameArchitecture::CanAssemble() { return m_stockArm->CanAssemble(); }
bool ArmGameArchitecture::Assemble(const std::string& code, uint64_t addr, DataBuffer& result, std::string& errors) {
  return m_stockArm->Assemble(code, addr, result, errors);
}
bool ArmGameArchitecture::IsNeverBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->IsNeverBranchPatchAvailable(data, addr, len);
}
bool ArmGameArchitecture::IsAlwaysBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->IsAlwaysBranchPatchAvailable(data, addr, len);
}
bool ArmGameArchitecture::IsInvertBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->IsInvertBranchPatchAvailable(data, addr, len);
}
bool ArmGameArchitecture::IsSkipAndReturnZeroPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->IsSkipAndReturnZeroPatchAvailable(data, addr, len);
}
bool ArmGameArchitecture::IsSkipAndReturnValuePatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->IsSkipAndReturnValuePatchAvailable(data, addr, len);
}
bool ArmGameArchitecture::ConvertToNop(uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->ConvertToNop(data, addr, len);
}
bool ArmGameArchitecture::AlwaysBranch(uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->AlwaysBranch(data, addr, len);
}
bool ArmGameArchitecture::InvertBranch(uint8_t* data, uint64_t addr, size_t len) {
  return m_stockArm->InvertBranch(data, addr, len);
}
bool ArmGameArchitecture::SkipAndReturnValue(uint8_t* data, uint64_t addr, size_t len, uint64_t value) {
  return m_stockArm->SkipAndReturnValue(data, addr, len, value);
}

} // namespace armgame

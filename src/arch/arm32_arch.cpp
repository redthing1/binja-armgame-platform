#include "arch/arm32_arch.hpp"

#include <cstring>

#include "arch/cp15_intrinsics.hpp"
#include "arch/isa_filter.hpp"
#include "arch/vfpv2.hpp"
#include "armv7.h"
#include "il.h"

namespace armgame {

namespace {

inline uint32_t read_u32le(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

} // namespace

using namespace BinaryNinja;
using namespace armv7;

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
std::string ArmGameArchitecture::GetFlagName(uint32_t flag) { return m_stockArm->GetFlagName(flag); }
std::string ArmGameArchitecture::GetFlagWriteTypeName(uint32_t flags) {
  return m_stockArm->GetFlagWriteTypeName(flags);
}
BNFlagRole ArmGameArchitecture::GetFlagRole(uint32_t flag, uint32_t semClass) {
  return m_stockArm->GetFlagRole(flag, semClass);
}
std::vector<uint32_t> ArmGameArchitecture::GetAllFlags() { return m_stockArm->GetAllFlags(); }
std::vector<uint32_t> ArmGameArchitecture::GetAllFlagWriteTypes() { return m_stockArm->GetAllFlagWriteTypes(); }
std::vector<uint32_t> ArmGameArchitecture::GetFlagsWrittenByFlagWriteType(uint32_t flags) {
  return m_stockArm->GetFlagsWrittenByFlagWriteType(flags);
}
std::vector<uint32_t> ArmGameArchitecture::GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond,
                                                                            uint32_t semClass) {
  return m_stockArm->GetFlagsRequiredForFlagCondition(cond, semClass);
}
size_t ArmGameArchitecture::GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType,
                                                   uint32_t flag, BNRegisterOrConstant* operands,
                                                   size_t operandCount, LowLevelILFunction& il) {
  return m_stockArm->GetFlagWriteLowLevelIL(op, size, writeType, flag, operands, operandCount, il);
}

std::vector<uint32_t> ArmGameArchitecture::GetAllIntrinsics() {
  auto v = m_stockArm->GetAllIntrinsics();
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

std::vector<uint32_t> ArmGameArchitecture::GetFullWidthRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(has_vfpv2(m_profile) ? 50 : 18);
  for (uint32_t r = REG_R0; r <= REG_R15; ++r) regs.push_back(r);
  if (has_vfpv2(m_profile)) {
    for (uint32_t s = REG_S0; s <= REG_S31; ++s) regs.push_back(s);
  }
  regs.push_back(FAKEREG_SYSCALL_INFO);
  return regs;
}

std::vector<uint32_t> ArmGameArchitecture::GetAllRegisters() {
  auto regs = GetFullWidthRegisters();
  if (has_vfpv2(m_profile)) regs.push_back(REGS_FPSCR);
  return regs;
}

BNRegisterInfo ArmGameArchitecture::GetRegisterInfo(uint32_t reg) {
  if (has_vfpv2(m_profile)) {
    if (reg >= REG_S0 && reg <= REG_S31) return {reg, 0, 4, NoExtend};
    if (reg == REGS_FPSCR) return {REGS_FPSCR, 0, 4, NoExtend};
  }
  if (reg == FAKEREG_SYSCALL_INFO) return {FAKEREG_SYSCALL_INFO, 0, 4, NoExtend};
  return m_stockArm->GetRegisterInfo(reg);
}

bool ArmGameArchitecture::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                                             InstructionInfo& result) {
  if (maxLen < 4) return false;
  const uint32_t w = read_u32le(data);
  if (!is_valid_arm32_encoding(m_profile, w)) return false;

  // VFPv2 instructions never branch; avoid stock armv7 mis-decode errors on valid VFPv2.
  if (has_vfpv2(m_profile) && is_arm32_vfp_encoding(w)) {
    result.length = 4;
    return true;
  }

  if (!m_stockArm->GetInstructionInfo(data, addr, maxLen, result)) return false;

  // Remap stock branch arch pointers to our profile's ARM/Thumb pair.
  for (size_t i = 0; i < result.branchCount; ++i) {
    if (result.branchArch[i]) {
      if (result.branchArch[i] == m_stockArm->GetObject()) {
        result.branchArch[i] = GetObject();
      } else if (m_thumb) {
        result.branchArch[i] = m_thumb->GetObject();
      }
    }
  }

  // ARMv4T: only BX switches ARM<->Thumb state; LDR pc / LDM {pc} / POP {pc} stay in ARM mode.
  if (!has_v5_interworking_loads(m_profile) && (w & 0x0FFFFFF0U) != 0x012FFF10U) {
    result.archTransitionByTargetAddr = false;
  }

  return true;
}

bool ArmGameArchitecture::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                             std::vector<InstructionTextToken>& result) {
  if (len < 4) return false;
  const uint32_t w = read_u32le(data);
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
  const uint32_t w = read_u32le(data);
  if (!is_valid_arm32_encoding(m_profile, w)) return false;
  len = 4;

  if (has_vfpv2(m_profile) && is_arm32_vfp_encoding(w)) {
    return vfpv2::lift(il, w, addr, vfpv2::RegModel::SplitSingle);
  }
  if (cp15::lift_arm32_cp15(m_profile, il, w)) {
    return true;
  }

  Instruction instr;
  std::memset(&instr, 0, sizeof(instr));
  if (armv7_decompose(w, &instr, static_cast<uint32_t>(addr), 0) != 0) return false;
  GetLowLevelILForArmInstruction(this, addr, il, instr, 4);
  return true;
}

} // namespace armgame

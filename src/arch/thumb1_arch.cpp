#include "arch/thumb1_arch.hpp"

#include <cstring>

#include "arch/isa_filter.hpp"
#include "armv7.h"
#include "il.h"
#include "spec.h"
#include "disassembler.h"

namespace armgame {

namespace {

inline uint16_t read_u16le(const uint8_t* p) {
  return static_cast<uint16_t>(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
}

inline uint32_t thumb_arch_mask(IsaProfile profile) {
  switch (profile) {
    case IsaProfile::Armv4T: return ARCH_ARMv4T;
    case IsaProfile::Armv5TE: return ARCH_ARMv5T;
    case IsaProfile::Armv6KVfpv2: return ARCH_ARMv6;
  }
  return ARCH_ARMv4T;
}

bool decode_thumb1(IsaProfile profile, const uint8_t* data, uint64_t addr, size_t maxLen,
                   decomp_result& res, size_t& instrLen) {
  if (maxLen < 2) return false;
  const uint16_t hw0 = read_u16le(data);

  // In Thumb-1 (no Thumb-2), the ONLY valid 32-bit instructions are:
  //   BL  imm: hw0 in 0xF000..0xF7FF, hw1 in 0xF800..0xFFFF (ARMv4T+)
  //   BLX imm: hw0 in 0xF000..0xF7FF, hw1 in 0xE800..0xEFFF with bit0 == 0 (ARMv5T+)
  // Reject all other 0xE800..0xFFFF encodings (Thumb-2 32-bit ops & orphaned BL halves).
  if (hw0 >= 0xE800U) {
    if (hw0 < 0xF000U || hw0 > 0xF7FFU) return false;
    if (maxLen < 4) return false;
    const uint16_t hw1 = read_u16le(data + 2);
    const bool is_bl = (hw1 & 0xF800U) == 0xF800U;
    const bool is_blx = (hw1 & 0xF801U) == 0xE800U;
    if (!is_bl && !(is_blx && profile != IsaProfile::Armv4T)) return false;
  } else {
    if (!is_valid_thumb16_encoding(profile, hw0)) return false;
  }

  decomp_request req = {};
  std::memset(&res, 0, sizeof(res));
  req.addr = static_cast<uint32_t>(addr);
  req.arch = thumb_arch_mask(profile);
  req.instrSet = INSTRSET_THUMB;
  req.instr_word16 = hw0;
  if (hw0 >= 0xF000U && maxLen >= 4) {
    req.instr_word32 = (uint32_t(hw0) << 16) | read_u16le(data + 2);
  }
  if (thumb_decompose(&req, &res) != STATUS_OK) return false;
  instrLen = res.instrSize / 8U;
  if (instrLen != 2U && instrLen != 4U) return false;
  if (instrLen > maxLen) return false;
  return true;
}

} // namespace

using namespace BinaryNinja;
using namespace armv7;

Thumb1Architecture::Thumb1Architecture(IsaProfile profile, Ref<Architecture> stockThumb, Ref<Architecture> arm)
    : Architecture(thumb_arch_name(profile)),
      m_profile(profile),
      m_stockThumb(std::move(stockThumb)),
      m_arm(std::move(arm)) {}

uint32_t Thumb1Architecture::GetStackPointerRegister() { return REG_SP; }
uint32_t Thumb1Architecture::GetLinkRegister() { return REG_LR; }

Ref<Architecture> Thumb1Architecture::GetAssociatedArchitectureByAddress(uint64_t& addr) {
  if (addr & 1ULL) {
    addr &= ~1ULL;
    return this;
  }
  return m_arm;
}

std::string Thumb1Architecture::GetRegisterName(uint32_t reg) { return m_arm->GetRegisterName(reg); }
std::string Thumb1Architecture::GetFlagName(uint32_t flag) { return m_arm->GetFlagName(flag); }
std::string Thumb1Architecture::GetFlagWriteTypeName(uint32_t flags) { return m_arm->GetFlagWriteTypeName(flags); }
BNFlagRole Thumb1Architecture::GetFlagRole(uint32_t flag, uint32_t semClass) {
  return m_arm->GetFlagRole(flag, semClass);
}
std::vector<uint32_t> Thumb1Architecture::GetAllFlags() { return m_arm->GetAllFlags(); }
std::vector<uint32_t> Thumb1Architecture::GetAllFlagWriteTypes() { return m_arm->GetAllFlagWriteTypes(); }
std::vector<uint32_t> Thumb1Architecture::GetFlagsWrittenByFlagWriteType(uint32_t flags) {
  return m_arm->GetFlagsWrittenByFlagWriteType(flags);
}
std::vector<uint32_t> Thumb1Architecture::GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond,
                                                                           uint32_t semClass) {
  return m_arm->GetFlagsRequiredForFlagCondition(cond, semClass);
}
size_t Thumb1Architecture::GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType,
                                                  uint32_t flag, BNRegisterOrConstant* operands,
                                                  size_t operandCount, LowLevelILFunction& il) {
  return m_arm->GetFlagWriteLowLevelIL(op, size, writeType, flag, operands, operandCount, il);
}

std::vector<uint32_t> Thumb1Architecture::GetAllIntrinsics() { return m_arm->GetAllIntrinsics(); }
std::string Thumb1Architecture::GetIntrinsicName(uint32_t intrinsic) { return m_arm->GetIntrinsicName(intrinsic); }
std::vector<NameAndType> Thumb1Architecture::GetIntrinsicInputs(uint32_t intrinsic) {
  return m_arm->GetIntrinsicInputs(intrinsic);
}
std::vector<Confidence<Ref<Type>>> Thumb1Architecture::GetIntrinsicOutputs(uint32_t intrinsic) {
  return m_arm->GetIntrinsicOutputs(intrinsic);
}

std::vector<uint32_t> Thumb1Architecture::GetFullWidthRegisters() { return m_arm->GetFullWidthRegisters(); }
std::vector<uint32_t> Thumb1Architecture::GetAllRegisters() { return m_arm->GetAllRegisters(); }
BNRegisterInfo Thumb1Architecture::GetRegisterInfo(uint32_t reg) { return m_arm->GetRegisterInfo(reg); }

bool Thumb1Architecture::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                                            InstructionInfo& result) {
  decomp_result res;
  size_t instrLen = 0;
  if (!decode_thumb1(m_profile, data, addr, maxLen, res, instrLen)) return false;
  if (!m_stockThumb->GetInstructionInfo(data, addr, instrLen, result)) return false;

  for (size_t i = 0; i < result.branchCount; ++i) {
    if (result.branchArch[i]) {
      if (result.branchArch[i] == m_stockThumb->GetObject()) {
        result.branchArch[i] = GetObject();
      } else {
        result.branchArch[i] = m_arm->GetObject();
      }
    }
  }

  // ARMv4T: only BX switches mode; POP {..., pc} stays in Thumb mode.
  const uint16_t hw0 = read_u16le(data);
  if (!has_v5_interworking_loads(m_profile) && (hw0 & 0xFF87U) != 0x4700U) {
    result.archTransitionByTargetAddr = false;
  }

  return true;
}

bool Thumb1Architecture::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                            std::vector<InstructionTextToken>& result) {
  decomp_result res;
  size_t instrLen = 0;
  if (!decode_thumb1(m_profile, data, addr, len, res, instrLen)) return false;
  size_t stockLen = instrLen;
  if (!m_stockThumb->GetInstructionText(data, addr, stockLen, result)) return false;
  len = instrLen;
  return true;
}

bool Thumb1Architecture::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                                  LowLevelILFunction& il) {
  decomp_result res;
  size_t instrLen = 0;
  if (!decode_thumb1(m_profile, data, addr, len, res, instrLen)) return false;
  len = instrLen;
  GetLowLevelILForThumbInstruction(this, il, &res, false);
  return true;
}

} // namespace armgame

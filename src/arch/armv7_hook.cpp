#include "arch/armv7_hook.hpp"

#include <algorithm>

#include "arch/cp15_intrinsics.hpp"
#include "arch/vfpv2.hpp"
#include "arch/armv7_disasm.hpp"
#include "il.h"
#include "util.hpp"

namespace armgame {

using namespace BinaryNinja;
using namespace armv7;

namespace {

// Stock armv7/thumb2 lifts `vpush`/`vpop {d8, d9, ...}` as separate 8-byte partial subregister
// pushes/pops on `q4..q7`, preventing BN from proving full-width `q4..q7` callee-save restoration
// and leaking bogus `int128_t` parameters. Coalescing aligned `(d(2k), d(2k+1))` pairs into
// 16-byte `q(k)` pushes/pops preserves the exact little-endian stack layout while keeping full-width SSA.
bool try_lift_vpush_vpop_quads(LowLevelILFunction& il, const uint8_t* data, size_t max_len,
                               bool is_thumb, BNEndianness endian) {
  if (endian != LittleEndian || max_len < 4) return false;
  bool is_vpush = false;
  bool is_vpop = false;
  uint32_t start = 0;
  uint32_t imm8 = 0;
  if (!is_thumb) {
    const uint32_t w = rd_u32_le(data);
    is_vpush = (w & 0xFFBF0F00U) == 0xED2D0B00U;
    is_vpop = (w & 0xFFBF0F00U) == 0xECBD0B00U;
    start = (((w >> 22) & 1U) << 4) | ((w >> 12) & 0xFU);
    imm8 = w & 0xFFU;
  } else {
    const uint16_t hw0 = rd_u16_le(data);
    const uint16_t hw1 = rd_u16_le(data + 2);
    is_vpush = ((hw0 & 0xFFBFU) == 0xED2DU) && ((hw1 & 0x0F00U) == 0x0B00U);
    is_vpop = ((hw0 & 0xFFBFU) == 0xECBDU) && ((hw1 & 0x0F00U) == 0x0B00U);
    start = (((hw0 >> 6) & 1U) << 4) | ((hw1 >> 12) & 0xFU);
    imm8 = hw1 & 0xFFU;
  }
  if ((!is_vpush && !is_vpop) || (imm8 & 1U) != 0U || imm8 < 4U) return false;
  const uint32_t count = imm8 / 2U;
  if (count > 16U || start + count > 32U) return false;

  // Require at least one aligned even pair `(2k, 2k+1)` inside `[start, start + count)`.
  const uint32_t first_even = (start + 1U) & ~1U;
  if (first_even + 2U > start + count) return false;

  if (is_vpush) {
    for (uint32_t idx = start + count; idx > start;) {
      if (idx >= start + 2U && (idx & 1U) == 0U) {
        il.AddInstruction(il.Push(16, il.Register(16, REG_Q0 + ((idx - 2U) / 2U))));
        idx -= 2U;
      } else {
        il.AddInstruction(il.Push(8, il.Register(8, REG_D0 + (idx - 1U))));
        idx -= 1U;
      }
    }
  } else {
    for (uint32_t idx = start; idx < start + count;) {
      if (idx + 2U <= start + count && (idx & 1U) == 0U) {
        il.AddInstruction(il.SetRegister(16, REG_Q0 + (idx / 2U), il.Pop(16)));
        idx += 2U;
      } else {
        il.AddInstruction(il.SetRegister(8, REG_D0 + idx, il.Pop(8)));
        idx += 1U;
      }
    }
  }
  return true;
}

void push_unique_reg(std::vector<uint32_t>& regs, uint32_t reg) {
  if (std::find(regs.begin(), regs.end(), reg) == regs.end()) regs.push_back(reg);
}

void append_missing_special_regs(std::vector<uint32_t>& regs, bool include_m_profile) {
  for (uint32_t r = REGS_APSR; r <= REGS_APSR_NZCV; ++r) push_unique_reg(regs, r);
  for (uint32_t r = REGS_FPSID; r <= REGS_FPINST2; ++r) push_unique_reg(regs, r);
  if (include_m_profile) {
    for (uint32_t r = REGS_MSP; r <= REGS_CONTROL; ++r) push_unique_reg(regs, r);
  }
}

} // namespace

Armv7BugfixHook::Armv7BugfixHook(Architecture* base, bool isThumb)
    : ArchitectureHook(base), m_isThumb(isThumb) {}

std::vector<uint32_t> Armv7BugfixHook::GetFullWidthRegisters() {
  auto regs = ArchitectureHook::GetFullWidthRegisters();
  push_unique_reg(regs, FAKEREG_SYSCALL_INFO);
  append_missing_special_regs(regs, m_isThumb);
  return regs;
}

std::vector<uint32_t> Armv7BugfixHook::GetAllRegisters() {
  auto regs = ArchitectureHook::GetAllRegisters();
  push_unique_reg(regs, FAKEREG_SYSCALL_INFO);
  append_missing_special_regs(regs, m_isThumb);
  return regs;
}

std::vector<uint32_t> Armv7BugfixHook::GetSystemRegisters() {
  auto regs = ArchitectureHook::GetSystemRegisters();
  append_missing_special_regs(regs, m_isThumb);
  return regs;
}

BNRegisterInfo Armv7BugfixHook::GetRegisterInfo(uint32_t reg) {
  if (reg == FAKEREG_SYSCALL_INFO) return {FAKEREG_SYSCALL_INFO, 0, 4, NoExtend};
  return ArchitectureHook::GetRegisterInfo(reg);
}

std::vector<uint32_t> Armv7BugfixHook::GetAllIntrinsics() {
  auto v = ArchitectureHook::GetAllIntrinsics();
  v.push_back(cp15::INTRIN_NX32_GET_TLS);
  return v;
}

std::string Armv7BugfixHook::GetIntrinsicName(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX32_GET_TLS) return "__nx32_get_tls";
  return ArchitectureHook::GetIntrinsicName(intrinsic);
}

std::vector<NameAndType> Armv7BugfixHook::GetIntrinsicInputs(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX32_GET_TLS) return {};
  return ArchitectureHook::GetIntrinsicInputs(intrinsic);
}

std::vector<Confidence<Ref<Type>>> Armv7BugfixHook::GetIntrinsicOutputs(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX32_GET_TLS) {
    Ref<NamedTypeReference> ntr = new NamedTypeReference(StructNamedTypeClass, "nx.NxThreadLocalRegion32",
                                                         QualifiedName("NxThreadLocalRegion32"));
    return {Type::PointerType(4, Type::NamedType(ntr))};
  }
  return ArchitectureHook::GetIntrinsicOutputs(intrinsic);
}

bool Armv7BugfixHook::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                                         InstructionInfo& result) {
  if (!ArchitectureHook::GetInstructionInfo(data, addr, maxLen, result)) return false;
  // Stock armv7 only emits SystemCall for `svc #0`; nx-aarch32 uses non-zero SVC immediates.
  if (!m_isThumb && maxLen >= 4) {
    const uint32_t w = rd_u32_le(data);
    const uint32_t cond = w >> 28;
    if (cond != 0xFU && (w & 0x0F000000U) == 0x0F000000U) {
      bool has_sc = false;
      bool has_false = false;
      for (size_t i = 0; i < result.branchCount; ++i) {
        if (result.branchType[i] == SystemCall) has_sc = true;
        if (result.branchType[i] == FalseBranch) has_false = true;
      }
      if (!has_sc) result.AddBranch(SystemCall);
      if (cond < 14U && !has_false) result.AddBranch(FalseBranch, addr + 4, m_base);
    }
  }
  return true;
}

bool Armv7BugfixHook::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                         std::vector<InstructionTextToken>& result) {
  if (!m_isThumb && len >= 4) {
    const uint32_t w = rd_u32_le(data);
    if (vfpv2::is_stock_armv7_broken_vfp(w)) {
      len = 4;
      return vfpv2::format_text(w, addr, result, true);
    }
  }
  return ArchitectureHook::GetInstructionText(data, addr, len, result);
}

bool Armv7BugfixHook::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                               LowLevelILFunction& il) {
  if (try_lift_vpush_vpop_quads(il, data, len, m_isThumb, GetEndianness())) {
    len = 4;
    return true;
  }
  if (!m_isThumb && len >= 4) {
    const uint32_t w = rd_u32_le(data);
    if (vfpv2::is_stock_armv7_broken_vfp(w)) {
      len = 4;
      return vfpv2::lift(il, w, addr, vfpv2::RegModel::NativeDouble);
    }
  }
  return ArchitectureHook::GetInstructionLowLevelIL(data, addr, len, il);
}

} // namespace armgame

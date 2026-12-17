#include "arch/armv7_hook.hpp"

#include <algorithm>

#include "arch/cp15_intrinsics.hpp"
#include "arch/vfpv2.hpp"
#include "armv7.h"
#include "il.h"

namespace armgame {

using namespace BinaryNinja;
using namespace armv7;

namespace {

inline uint32_t read_u32le(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

} // namespace

Armv7BugfixHook::Armv7BugfixHook(Architecture* base, bool isThumb)
    : ArchitectureHook(base), m_isThumb(isThumb) {}

std::vector<uint32_t> Armv7BugfixHook::GetFullWidthRegisters() {
  auto regs = ArchitectureHook::GetFullWidthRegisters();
  if (std::find(regs.begin(), regs.end(), FAKEREG_SYSCALL_INFO) == regs.end()) {
    regs.push_back(FAKEREG_SYSCALL_INFO);
  }
  return regs;
}

std::vector<uint32_t> Armv7BugfixHook::GetAllRegisters() {
  auto regs = ArchitectureHook::GetAllRegisters();
  if (std::find(regs.begin(), regs.end(), FAKEREG_SYSCALL_INFO) == regs.end()) {
    regs.push_back(FAKEREG_SYSCALL_INFO);
  }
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
    auto ntr = new NamedTypeReference(StructNamedTypeClass, "nx.NxThreadLocalRegion32",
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
    const uint32_t w = read_u32le(data);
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
    const uint32_t w = read_u32le(data);
    if (vfpv2::is_stock_armv7_broken_vfp(w)) {
      len = 4;
      return vfpv2::format_text(w, addr, result, true);
    }
  }
  return ArchitectureHook::GetInstructionText(data, addr, len, result);
}

bool Armv7BugfixHook::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                               LowLevelILFunction& il) {
  if (!m_isThumb && len >= 4) {
    const uint32_t w = read_u32le(data);
    if (vfpv2::is_stock_armv7_broken_vfp(w)) {
      len = 4;
      return vfpv2::lift(il, w, addr, vfpv2::RegModel::NativeDouble);
    }
  }
  return ArchitectureHook::GetInstructionLowLevelIL(data, addr, len, il);
}

} // namespace armgame

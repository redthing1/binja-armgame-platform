#pragma once

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame {

// Exact arch/arm64 sysreg ID for TPIDRRO_EL0 (S3_3_c13_c0_3).
constexpr uint32_t kArm64SysregTpidrroEl0 = 56963;

class Aarch64TlsHook : public BinaryNinja::ArchitectureHook {
  std::unordered_set<uint32_t> m_scalar_fp_regs;
  uint32_t m_v[32]{};
  uint32_t m_syscall_info = BN_INVALID_REGISTER;

 public:
  explicit Aarch64TlsHook(BinaryNinja::Architecture* base);

  std::vector<uint32_t> GetFullWidthRegisters() override;
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override;
  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                BinaryNinja::LowLevelILFunction& il) override;
  std::vector<uint32_t> GetAllIntrinsics() override;
  std::string GetIntrinsicName(uint32_t intrinsic) override;
  std::vector<BinaryNinja::NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override;
  std::vector<BinaryNinja::Confidence<BinaryNinja::Ref<BinaryNinja::Type>>> GetIntrinsicOutputs(
      uint32_t intrinsic) override;
};

} // namespace armgame

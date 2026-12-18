#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame {

// Minimal bugfix hook on stock armv7/thumb2 for nx-aarch32 (and general armv7 correctness):
// 1. Exposes FAKEREG_SYSCALL_INFO in GetFullWidthRegisters() so SYSCALLS works on armv7/thumb2.
// 2. Fixes the 6 broken/unimplemented ARM-mode VFP instructions while preserving NEON q0..q15.
// 3. Adds __nx32_get_tls intrinsic (only emitted by nx-aarch32 Lifted-IL workflow).
class Armv7BugfixHook : public BinaryNinja::ArchitectureHook {
  bool m_isThumb;

 public:
  Armv7BugfixHook(BinaryNinja::Architecture* base, bool isThumb);

  std::vector<uint32_t> GetFullWidthRegisters() override;
  std::vector<uint32_t> GetAllRegisters() override;
  std::vector<uint32_t> GetSystemRegisters() override;
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override;

  std::vector<uint32_t> GetAllIntrinsics() override;
  std::string GetIntrinsicName(uint32_t intrinsic) override;
  std::vector<BinaryNinja::NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override;
  std::vector<BinaryNinja::Confidence<BinaryNinja::Ref<BinaryNinja::Type>>> GetIntrinsicOutputs(
      uint32_t intrinsic) override;

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                          BinaryNinja::InstructionInfo& result) override;
  bool GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                          std::vector<BinaryNinja::InstructionTextToken>& result) override;
  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                BinaryNinja::LowLevelILFunction& il) override;
};

} // namespace armgame

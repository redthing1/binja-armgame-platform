#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "arch/isa_profile.hpp"
#include "binaryninjaapi.h"

namespace armgame {

class Thumb1Architecture : public BinaryNinja::Architecture {
  IsaProfile m_profile;
  BinaryNinja::Ref<BinaryNinja::Architecture> m_stockThumb;
  BinaryNinja::Ref<BinaryNinja::Architecture> m_arm;

 public:
  Thumb1Architecture(IsaProfile profile, BinaryNinja::Ref<BinaryNinja::Architecture> stockThumb,
                     BinaryNinja::Ref<BinaryNinja::Architecture> arm);

  IsaProfile profile() const { return m_profile; }
  BinaryNinja::Ref<BinaryNinja::Architecture> arm() const { return m_arm; }

  BNEndianness GetEndianness() const override { return LittleEndian; }
  size_t GetAddressSize() const override { return 4; }
  size_t GetDefaultIntegerSize() const override { return 4; }
  size_t GetInstructionAlignment() const override { return 2; }
  size_t GetMaxInstructionLength() const override { return 4; }
  uint32_t GetStackPointerRegister() override;
  uint32_t GetLinkRegister() override;

  BinaryNinja::Ref<BinaryNinja::Architecture> GetAssociatedArchitectureByAddress(uint64_t& addr) override;

  std::string GetRegisterName(uint32_t reg) override;
  std::string GetFlagName(uint32_t flag) override;
  std::string GetFlagWriteTypeName(uint32_t flags) override;
  BNFlagRole GetFlagRole(uint32_t flag, uint32_t semClass) override;
  std::vector<uint32_t> GetAllFlags() override;
  std::vector<uint32_t> GetAllFlagWriteTypes() override;
  std::vector<uint32_t> GetFlagsWrittenByFlagWriteType(uint32_t flags) override;
  std::vector<uint32_t> GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond, uint32_t semClass) override;
  size_t GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType, uint32_t flag,
                                BNRegisterOrConstant* operands, size_t operandCount,
                                BinaryNinja::LowLevelILFunction& il) override;

  std::vector<uint32_t> GetAllIntrinsics() override;
  std::string GetIntrinsicName(uint32_t intrinsic) override;
  std::vector<BinaryNinja::NameAndType> GetIntrinsicInputs(uint32_t intrinsic) override;
  std::vector<BinaryNinja::Confidence<BinaryNinja::Ref<BinaryNinja::Type>>> GetIntrinsicOutputs(
      uint32_t intrinsic) override;

  std::vector<uint32_t> GetFullWidthRegisters() override;
  std::vector<uint32_t> GetAllRegisters() override;
  std::vector<uint32_t> GetSystemRegisters() override;
  BNRegisterInfo GetRegisterInfo(uint32_t reg) override;

  bool GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                          BinaryNinja::InstructionInfo& result) override;
  bool GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                          std::vector<BinaryNinja::InstructionTextToken>& result) override;
  bool GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                BinaryNinja::LowLevelILFunction& il) override;
  void AnalyzeBasicBlocks(BinaryNinja::Function* function,
                          BinaryNinja::BasicBlockAnalysisContext& context) override;

  bool CanAssemble() override;
  bool Assemble(const std::string& code, uint64_t addr, BinaryNinja::DataBuffer& result,
                std::string& errors) override;
  bool IsNeverBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) override;
  bool IsAlwaysBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) override;
  bool IsInvertBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) override;
  bool IsSkipAndReturnZeroPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) override;
  bool IsSkipAndReturnValuePatchAvailable(const uint8_t* data, uint64_t addr, size_t len) override;
  bool ConvertToNop(uint8_t* data, uint64_t addr, size_t len) override;
  bool AlwaysBranch(uint8_t* data, uint64_t addr, size_t len) override;
  bool InvertBranch(uint8_t* data, uint64_t addr, size_t len) override;
  bool SkipAndReturnValue(uint8_t* data, uint64_t addr, size_t len, uint64_t value) override;
};

// Delegates basic-block discovery to Binary Ninja's stock DefaultAnalyzeBasicBlocks while
// converting validated Thumb-1 switch-helper calls (`__ARM_common_switch*` / `__gnu_thumb1_case_*`)
// into UnresolvedBranch so stock discovery stops cleanly before inline jump tables and expands
// case targets natively once `analysis.armgame.inlineSwitches` sets auto indirect branches.
void analyze_basic_blocks_with_thumb1_switches(BinaryNinja::Function* function,
                                               BinaryNinja::BasicBlockAnalysisContext& context,
                                               Thumb1Architecture* thumb_arch);

} // namespace armgame

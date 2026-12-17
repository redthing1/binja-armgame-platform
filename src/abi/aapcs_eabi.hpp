#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::abi {

// ARM IHI 0042 Base AAPCS (softfp / integer-only):
// - r0..r3 args, r4..r11 (including r9!) callee-saved, r12 & lr caller-saved.
// - On VFPv2 architectures (has_vfpv2 = true), softfp still clobbers s0..s15 and preserves s16..s31,
//   and is ineligible for heuristics so it does not compete with default aapcs-vfp.
// - 64-bit scalars and 8-byte aligned composites align to even register pairs (r0:r1, r2:r3)
//   and 8-byte stack slots.
class AapcsEabiConvention : public BinaryNinja::CallingConvention {
 public:
  explicit AapcsEabiConvention(BinaryNinja::Architecture* arch, bool has_vfpv2 = false,
                               const std::string& name = "aapcs-eabi");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  BinaryNinja::Variable GetIndirectReturnValueLocation() override;
  bool IsEligibleForHeuristics() override { return !m_has_vfpv2; }

  bool IsArgumentTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
  std::vector<BinaryNinja::ValueLocation> GetParameterLocations(
      BinaryNinja::BinaryView* view, const std::optional<BinaryNinja::ValueLocation>& returnValue,
      const std::vector<BinaryNinja::FunctionParameter>& params,
      const std::optional<std::set<uint32_t>>& permittedRegs) override;

 private:
  bool m_has_vfpv2 = false;
};

} // namespace armgame::abi

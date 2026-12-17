#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::abi {

// ARM IHI 0042 Section 6 AAPCS-VFP (hardfp) for ARM11 VFPv2 (full-width s0..s31):
// - Int args r0..r3, Float/HFA args s0..s15 with CPRC backfilling & spill termination.
// - Caller-saved: r0..r3, r12, lr, s0..s15; Callee-saved: r4..r11, s16..s31.
class AapcsVfpConvention : public BinaryNinja::CallingConvention {
 public:
  explicit AapcsVfpConvention(BinaryNinja::Architecture* arch, const std::string& name = "aapcs-vfp");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetFloatArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  uint32_t GetFloatReturnValueRegister() override;
  BinaryNinja::Variable GetIndirectReturnValueLocation() override;

  bool IsArgumentTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
  std::vector<BinaryNinja::ValueLocation> GetParameterLocations(
      BinaryNinja::BinaryView* view, const std::optional<BinaryNinja::ValueLocation>& returnValue,
      const std::vector<BinaryNinja::FunctionParameter>& params,
      const std::optional<std::set<uint32_t>>& permittedRegs) override;
};

// ARM IHI 0042 AAPCS-VFP (hardfp) for stock armv7/thumb2 (Switch Horizon NX AArch32), where BN's
// full-width SIMD/VFP registers are q0..q15:
// - Caller-saved: r0..r3, r12, lr, q0..q3 (d0..d7), q8..q15 (d16..d31).
// - Callee-saved: r4..r11 (including r9!), q4..q7 (d8..d15 / s16..s31).
// - Float/vector return: q0 (offset 0 = s0/d0/q0); Int args r0..r3; Float/vector args q0..q3.
class Armv7VfpConvention : public BinaryNinja::CallingConvention {
 public:
  explicit Armv7VfpConvention(BinaryNinja::Architecture* arch, const std::string& name = "aapcs-vfp");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetFloatArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  uint32_t GetFloatReturnValueRegister() override;
  BinaryNinja::Variable GetIndirectReturnValueLocation() override;

  bool IsArgumentTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
  std::vector<BinaryNinja::ValueLocation> GetParameterLocations(
      BinaryNinja::BinaryView* view, const std::optional<BinaryNinja::ValueLocation>& returnValue,
      const std::vector<BinaryNinja::FunctionParameter>& params,
      const std::optional<std::set<uint32_t>>& permittedRegs) override;
};

} // namespace armgame::abi

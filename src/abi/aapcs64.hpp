#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::abi {

// ARM IHI 0055 AAPCS64 for Nintendo Switch Horizon NX (AArch64):
// - Integer args x0..x7, FP/SIMD/HFA args v0..v7, indirect return pointer in x8.
// - Caller-saved: x0..x18, lr, v0..v7, v16..v31 (Horizon NX uses TPIDRRO_EL0 for TLS, not x18).
// - Callee-saved: x19..x28, fp, v8..v15 (full-width v8..v15 for BN d8..d15 preservation tracking).
// - Full AAPCS64 HFA (1..4 float/double/__fp16/fp128 leaves in v0..v7), 16-byte composite alignment,
//   no register/stack split, and >16-byte non-HFA composite pass-by-pointer.
class Aapcs64Convention : public BinaryNinja::CallingConvention {
 public:
  explicit Aapcs64Convention(BinaryNinja::Architecture* arch, const std::string& name = "aapcs64");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetFloatArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  uint32_t GetFloatReturnValueRegister() override;
  BinaryNinja::Variable GetIndirectReturnValueLocation() override;

  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  bool IsArgumentTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  bool IsNonRegisterArgumentIndirect(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;

  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
  std::vector<BinaryNinja::ValueLocation> GetParameterLocations(
      BinaryNinja::BinaryView* view, const std::optional<BinaryNinja::ValueLocation>& returnValue,
      const std::vector<BinaryNinja::FunctionParameter>& params,
      const std::optional<std::set<uint32_t>>& permittedRegs) override;

 private:
  std::array<uint32_t, 29> m_x{};
  uint32_t m_fp = BN_INVALID_REGISTER;
  uint32_t m_lr = BN_INVALID_REGISTER;
  std::array<uint32_t, 32> m_v{};
};

} // namespace armgame::abi

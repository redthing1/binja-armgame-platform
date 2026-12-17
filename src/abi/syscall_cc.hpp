#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::abi {

// GBA / NDS BIOS SWI convention (r0..r3 in; r0 or BiosDivOut [r0, r1, r3] out).
class SwiCallingConvention : public BinaryNinja::CallingConvention {
 public:
  SwiCallingConvention(BinaryNinja::Architecture* arch, const std::string& name);

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  bool IsEligibleForHeuristics() override { return false; }

  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
};

// 3DS Horizon CTR SVC convention (r0..r5 in/out; r6..r11, lr, s0..s31 preserved).
class CtrSvcCallingConvention : public BinaryNinja::CallingConvention {
 public:
  explicit CtrSvcCallingConvention(BinaryNinja::Architecture* arch, const std::string& name = "ctr-svc");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  bool IsEligibleForHeuristics() override { return false; }

  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
};

// Switch Horizon NX AArch64 SVC convention (x0..x7 in/out; x0..x18 clobbered; x19..x28, fp, lr, v0..v31 preserved).
class Nx64SvcCallingConvention : public BinaryNinja::CallingConvention {
 public:
  explicit Nx64SvcCallingConvention(BinaryNinja::Architecture* arch, const std::string& name = "nx-svc64");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  bool IsEligibleForHeuristics() override { return false; }

  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;

 private:
  std::array<uint32_t, 29> m_x{};
  uint32_t m_fp = BN_INVALID_REGISTER;
  uint32_t m_lr = BN_INVALID_REGISTER;
  uint32_t m_syscall_info = BN_INVALID_REGISTER;
  std::array<uint32_t, 32> m_v{};
};

// Switch Horizon NX AArch32 SVC convention (r0..r7 in/out; r8..r11, lr, q0..q15 preserved).
class Nx32SvcCallingConvention : public BinaryNinja::CallingConvention {
 public:
  explicit Nx32SvcCallingConvention(BinaryNinja::Architecture* arch, const std::string& name = "nx-svc32");

  std::vector<uint32_t> GetIntegerArgumentRegisters() override;
  std::vector<uint32_t> GetCallerSavedRegisters() override;
  std::vector<uint32_t> GetCalleeSavedRegisters() override;
  uint32_t GetIntegerReturnValueRegister() override;
  uint32_t GetHighIntegerReturnValueRegister() override;
  bool IsEligibleForHeuristics() override { return false; }

  bool IsReturnTypeRegisterCompatible(BinaryNinja::BinaryView* view, BinaryNinja::Type* type) override;
  BinaryNinja::ValueLocation GetReturnValueLocation(BinaryNinja::BinaryView* view,
                                                    const BinaryNinja::ReturnValue& result) override;
};

} // namespace armgame::abi

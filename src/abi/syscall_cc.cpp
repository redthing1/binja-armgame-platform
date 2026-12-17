#include "abi/syscall_cc.hpp"

#include "abi/aapcs_common.hpp"
#include "armv7.h"
#include "il.h"

namespace armgame::abi {

using namespace BinaryNinja;
using namespace armv7;

// === GBA / NDS BIOS SWI ===

SwiCallingConvention::SwiCallingConvention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {}

std::vector<uint32_t> SwiCallingConvention::GetIntegerArgumentRegisters() {
  return {FAKEREG_SYSCALL_INFO, REG_R0, REG_R1, REG_R2, REG_R3};
}

std::vector<uint32_t> SwiCallingConvention::GetCallerSavedRegisters() {
  return {REG_R0, REG_R1, REG_R2, REG_R3, REG_R12, FAKEREG_SYSCALL_INFO};
}

std::vector<uint32_t> SwiCallingConvention::GetCalleeSavedRegisters() {
  return {REG_R4, REG_R5, REG_R6, REG_R7, REG_R8, REG_R9, REG_R10, REG_R11, REG_LR};
}

uint32_t SwiCallingConvention::GetIntegerReturnValueRegister() { return REG_R0; }
uint32_t SwiCallingConvention::GetHighIntegerReturnValueRegister() { return REG_R1; }

bool SwiCallingConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  return t && t->GetClass() != VoidTypeClass && t->GetWidth() <= 16;
}

ValueLocation SwiCallingConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == StructureTypeClass) {
    auto s = t->GetStructure();
    if (s) {
      const auto members = s->GetMembers();
      // Special GBATEK hardware ABI for BIOS_Div / BIOS_DivArm:
      // r0 = quot, r1 = rem, r3 = abs_quot (r2 is clobbered/unused!)
      if (members.size() == 3 && members[0].name == "quot" && members[1].name == "rem" &&
          members[2].name == "abs_quot") {
        return ValueLocation({
            ValueLocationComponent(Variable::Register(REG_R0), static_cast<int64_t>(members[0].offset), 4),
            ValueLocationComponent(Variable::Register(REG_R1), static_cast<int64_t>(members[1].offset), 4),
            ValueLocationComponent(Variable::Register(REG_R3), static_cast<int64_t>(members[2].offset), 4),
        });
      }
      if (!members.empty() && members.size() <= 4) {
        std::vector<ValueLocationComponent> comps;
        comps.reserve(members.size());
        for (size_t i = 0; i < members.size(); ++i) {
          auto mt = members[i].type.GetValue();
          comps.emplace_back(Variable::Register(REG_R0 + static_cast<uint32_t>(i)),
                             static_cast<int64_t>(members[i].offset), mt ? mt->GetWidth() : 4);
        }
        return ValueLocation(comps);
      }
    }
  }
  return GetDefaultReturnValueLocation(view, result);
}

// === 3DS Horizon CTR SVC ===

CtrSvcCallingConvention::CtrSvcCallingConvention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {}

std::vector<uint32_t> CtrSvcCallingConvention::GetIntegerArgumentRegisters() {
  return {FAKEREG_SYSCALL_INFO, REG_R0, REG_R1, REG_R2, REG_R3, REG_R4, REG_R5};
}

std::vector<uint32_t> CtrSvcCallingConvention::GetCallerSavedRegisters() {
  // r4 & r5 are return registers for 6-register SVCs (svcQueryMemory / svcQueryProcessMemory / svcQueryDebugProcessMemory).
  return {REG_R0, REG_R1, REG_R2, REG_R3, REG_R4, REG_R5, REG_R12, FAKEREG_SYSCALL_INFO};
}

std::vector<uint32_t> CtrSvcCallingConvention::GetCalleeSavedRegisters() {
  std::vector<uint32_t> regs{REG_R6, REG_R7, REG_R8, REG_R9, REG_R10, REG_R11, REG_LR};
  regs.reserve(regs.size() + 32);
  for (uint32_t i = 0; i < 32U; ++i) regs.push_back(REG_S0 + i);
  return regs;
}

uint32_t CtrSvcCallingConvention::GetIntegerReturnValueRegister() { return REG_R0; }
uint32_t CtrSvcCallingConvention::GetHighIntegerReturnValueRegister() { return REG_R1; }

bool CtrSvcCallingConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  return t && t->GetClass() != VoidTypeClass && t->GetWidth() <= 24;
}

ValueLocation CtrSvcCallingConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == StructureTypeClass) {
    auto s = t->GetStructure();
    if (s) {
      const auto members = s->GetMembers();
      if (!members.empty() && members.size() <= 6) {
        std::vector<ValueLocationComponent> comps;
        uint32_t reg_idx = 0;
        for (const auto& m : members) {
          auto mt = m.type.GetValue();
          const size_t w = mt ? mt->GetWidth() : 4;
          const uint32_t nregs = static_cast<uint32_t>((w + 3) / 4);
          if (reg_idx + nregs > 6U) break;
          for (uint32_t j = 0; j < nregs; ++j) {
            const size_t chunk = (j + 1U == nregs && (w % 4U) != 0U) ? (w % 4U) : 4U;
            comps.emplace_back(Variable::Register(REG_R0 + reg_idx++),
                               static_cast<int64_t>(m.offset + j * 4U), chunk);
          }
        }
        if (!comps.empty()) return ValueLocation(comps);
      }
    }
  }
  return GetDefaultReturnValueLocation(view, result);
}

// === Switch Horizon NX AArch64 SVC ===

Nx64SvcCallingConvention::Nx64SvcCallingConvention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {}

std::vector<uint32_t> Nx64SvcCallingConvention::GetIntegerArgumentRegisters() {
  auto arch = GetArchitecture();
  std::vector<uint32_t> regs;
  regs.reserve(9);
  regs.push_back(arch->GetRegisterByName("syscall_info"));
  for (int i = 0; i <= 7; ++i) regs.push_back(arch->GetRegisterByName("x" + std::to_string(i)));
  return regs;
}

std::vector<uint32_t> Nx64SvcCallingConvention::GetCallerSavedRegisters() {
  auto arch = GetArchitecture();
  std::vector<uint32_t> regs;
  regs.reserve(20);
  // Horizon/Mesosphere SvcEntry zeroes/clobbers x0..x18 across SVC transitions.
  for (int i = 0; i <= 18; ++i) regs.push_back(arch->GetRegisterByName("x" + std::to_string(i)));
  regs.push_back(arch->GetRegisterByName("syscall_info"));
  return regs;
}

std::vector<uint32_t> Nx64SvcCallingConvention::GetCalleeSavedRegisters() {
  auto arch = GetArchitecture();
  std::vector<uint32_t> regs;
  regs.reserve(12 + 32);
  for (int i = 19; i <= 30; ++i) regs.push_back(arch->GetRegisterByName("x" + std::to_string(i)));
  for (int i = 0; i <= 31; ++i) regs.push_back(arch->GetRegisterByName("v" + std::to_string(i)));
  return regs;
}

uint32_t Nx64SvcCallingConvention::GetIntegerReturnValueRegister() {
  return GetArchitecture()->GetRegisterByName("x0");
}
uint32_t Nx64SvcCallingConvention::GetHighIntegerReturnValueRegister() {
  return GetArchitecture()->GetRegisterByName("x1");
}

bool Nx64SvcCallingConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  return t && t->GetClass() != VoidTypeClass && t->GetWidth() <= 64;
}

ValueLocation Nx64SvcCallingConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto arch = GetArchitecture();
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == StructureTypeClass) {
    auto s = t->GetStructure();
    if (s) {
      const auto members = s->GetMembers();
      if (!members.empty() && members.size() <= 8) {
        std::vector<ValueLocationComponent> comps;
        comps.reserve(members.size());
        for (size_t i = 0; i < members.size(); ++i) {
          auto mt = members[i].type.GetValue();
          comps.emplace_back(Variable::Register(arch->GetRegisterByName("x" + std::to_string(i))),
                             static_cast<int64_t>(members[i].offset), mt ? mt->GetWidth() : 8);
        }
        return ValueLocation(comps);
      }
    }
  }
  return GetDefaultReturnValueLocation(view, result);
}

// === Switch Horizon NX AArch32 SVC ===

Nx32SvcCallingConvention::Nx32SvcCallingConvention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {}

std::vector<uint32_t> Nx32SvcCallingConvention::GetIntegerArgumentRegisters() {
  return {FAKEREG_SYSCALL_INFO, REG_R0, REG_R1, REG_R2, REG_R3, REG_R4, REG_R5, REG_R6, REG_R7};
}

std::vector<uint32_t> Nx32SvcCallingConvention::GetCallerSavedRegisters() {
  return {REG_R0, REG_R1, REG_R2, REG_R3, REG_R4, REG_R5, REG_R6, REG_R7, REG_R12, FAKEREG_SYSCALL_INFO};
}

std::vector<uint32_t> Nx32SvcCallingConvention::GetCalleeSavedRegisters() {
  std::vector<uint32_t> regs{REG_R8, REG_R9, REG_R10, REG_R11, REG_LR};
  regs.reserve(regs.size() + 16);
  for (uint32_t i = 0; i < 16U; ++i) regs.push_back(REG_Q0 + i);
  return regs;
}

uint32_t Nx32SvcCallingConvention::GetIntegerReturnValueRegister() { return REG_R0; }
uint32_t Nx32SvcCallingConvention::GetHighIntegerReturnValueRegister() { return REG_R1; }

bool Nx32SvcCallingConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  return t && t->GetClass() != VoidTypeClass && t->GetWidth() <= 32;
}

ValueLocation Nx32SvcCallingConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == StructureTypeClass) {
    auto s = t->GetStructure();
    if (s) {
      const auto members = s->GetMembers();
      if (!members.empty() && members.size() <= 8) {
        std::vector<ValueLocationComponent> comps;
        uint32_t reg_idx = 0;
        for (const auto& m : members) {
          auto mt = m.type.GetValue();
          const size_t w = mt ? mt->GetWidth() : 4;
          const uint32_t nregs = static_cast<uint32_t>((w + 3) / 4);
          if (reg_idx + nregs > 8U) break;
          for (uint32_t j = 0; j < nregs; ++j) {
            const size_t chunk = (j + 1U == nregs && (w % 4U) != 0U) ? (w % 4U) : 4U;
            comps.emplace_back(Variable::Register(REG_R0 + reg_idx++),
                               static_cast<int64_t>(m.offset + j * 4U), chunk);
          }
        }
        if (!comps.empty()) return ValueLocation(comps);
      }
    }
  }
  return GetDefaultReturnValueLocation(view, result);
}

} // namespace armgame::abi

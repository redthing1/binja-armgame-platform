#include "abi/aapcs_eabi.hpp"

#include "abi/aapcs_common.hpp"
#include "arch/armv7_disasm.hpp"

namespace armgame::abi {

using namespace BinaryNinja;
using namespace armv7;

AapcsEabiConvention::AapcsEabiConvention(Architecture* arch, bool has_vfpv2, const std::string& name)
    : CallingConvention(arch, name), m_has_vfpv2(has_vfpv2) {}

std::vector<uint32_t> AapcsEabiConvention::GetIntegerArgumentRegisters() {
  return {REG_R0, REG_R1, REG_R2, REG_R3};
}

std::vector<uint32_t> AapcsEabiConvention::GetCallerSavedRegisters() {
  std::vector<uint32_t> regs{REG_R0, REG_R1, REG_R2, REG_R3, REG_R12, REG_LR};
  if (m_has_vfpv2) {
    regs.reserve(regs.size() + 16);
    for (uint32_t i = 0; i < 16U; ++i) regs.push_back(REG_S0 + i);
  }
  return regs;
}

std::vector<uint32_t> AapcsEabiConvention::GetCalleeSavedRegisters() {
  std::vector<uint32_t> regs{REG_R4, REG_R5, REG_R6, REG_R7, REG_R8, REG_R9, REG_R10, REG_R11};
  if (m_has_vfpv2) {
    regs.reserve(regs.size() + 16);
    for (uint32_t i = 16U; i < 32U; ++i) regs.push_back(REG_S0 + i);
  }
  return regs;
}

uint32_t AapcsEabiConvention::GetIntegerReturnValueRegister() { return REG_R0; }
uint32_t AapcsEabiConvention::GetHighIntegerReturnValueRegister() { return REG_R1; }

Variable AapcsEabiConvention::GetIndirectReturnValueLocation() { return Variable::Register(REG_R0); }

bool AapcsEabiConvention::IsArgumentTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsArgumentTypeRegisterCompatible(t);
  }
  return t->GetWidth() <= 16;
}

bool AapcsEabiConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsReturnTypeRegisterCompatible(t);
  }
  // Base AAPCS §5.4: fundamental types <= 8 bytes return in r0/r0:r1; composites <= 4 bytes return in r0.
  if (t->GetClass() == StructureTypeClass || t->GetClass() == ArrayTypeClass) {
    return t->GetWidth() <= 4;
  }
  return t->GetWidth() <= 8;
}

ValueLocation AapcsEabiConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return GetDefaultReturnValueLocation(view, result);
  }
  if (IsReturnTypeRegisterCompatible(view, t)) {
    const size_t w = t->GetWidth();
    if (w <= 4) return ValueLocation(Variable::Register(REG_R0));
    return ValueLocation({
        ValueLocationComponent(Variable::Register(REG_R0), 0, 4),
        ValueLocationComponent(Variable::Register(REG_R1), 4, w - 4),
    });
  }
  return ValueLocation({GetIndirectReturnValueLocation()}, true, std::nullopt);
}

std::vector<ValueLocation> AapcsEabiConvention::GetParameterLocations(
    BinaryView* view, const std::optional<ValueLocation>& returnValue,
    const std::vector<FunctionParameter>& params, const std::optional<std::set<uint32_t>>& permittedRegs) {
  std::vector<ValueLocation> locs;
  locs.reserve(params.size());
  uint32_t ncrn = (returnValue.has_value() && returnValue->indirect) ? 1U : 0U;
  int64_t nsaa = 0;

  for (const auto& p : params) {
    if (p.locationSource == CustomLocationSource) {
      locs.push_back(p.location);
      Ref<Type> ct = resolve_type(view, p.type.GetValue());
      advance_custom_aapcs32_cursors(p.location, ncrn, nsaa, nullptr, nullptr, ct ? ct->GetWidth() : 4U);
      continue;
    }
    Ref<Type> t = resolve_type(view, p.type.GetValue());
    bool indirect = false;
    if (t && (t->GetClass() == ArrayTypeClass || p.locationSource == PassByReferenceLocationSource) &&
        p.locationSource != PassByValueLocationSource) {
      t = Type::PointerType(4, t);
      indirect = true;
    }
    locs.push_back(allocate_aapcs_core_or_stack(t, ncrn, nsaa, permittedRegs, indirect));
  }
  return locs;
}

} // namespace armgame::abi

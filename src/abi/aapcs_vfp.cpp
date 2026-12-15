#include "abi/aapcs_vfp.hpp"

#include <algorithm>

#include "abi/aapcs_common.hpp"
#include "armv7.h"

namespace armgame::abi {

using namespace BinaryNinja;
using namespace armv7;

namespace {

int64_t align_up(int64_t val, int64_t align) {
  if (align <= 1) return val;
  const int64_t rem = val % align;
  return rem ? (val + (align - rem)) : val;
}

} // namespace

AapcsVfpConvention::AapcsVfpConvention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {}

std::vector<uint32_t> AapcsVfpConvention::GetIntegerArgumentRegisters() {
  return {REG_R0, REG_R1, REG_R2, REG_R3};
}

std::vector<uint32_t> AapcsVfpConvention::GetFloatArgumentRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(16);
  for (uint32_t i = 0; i < 16U; ++i) regs.push_back(REG_S0 + i);
  return regs;
}

std::vector<uint32_t> AapcsVfpConvention::GetCallerSavedRegisters() {
  std::vector<uint32_t> regs{REG_R0, REG_R1, REG_R2, REG_R3, REG_R12, REG_LR};
  regs.reserve(regs.size() + 16);
  for (uint32_t i = 0; i < 16U; ++i) regs.push_back(REG_S0 + i);
  return regs;
}

std::vector<uint32_t> AapcsVfpConvention::GetCalleeSavedRegisters() {
  std::vector<uint32_t> regs{REG_R4, REG_R5, REG_R6, REG_R7, REG_R8, REG_R9, REG_R10, REG_R11};
  regs.reserve(regs.size() + 16);
  for (uint32_t i = 16U; i < 32U; ++i) regs.push_back(REG_S0 + i);
  return regs;
}

uint32_t AapcsVfpConvention::GetIntegerReturnValueRegister() { return REG_R0; }
uint32_t AapcsVfpConvention::GetHighIntegerReturnValueRegister() { return REG_R1; }
uint32_t AapcsVfpConvention::GetFloatReturnValueRegister() { return REG_S0; }
Variable AapcsVfpConvention::GetIndirectReturnValueLocation() { return Variable::Register(REG_R0); }

bool AapcsVfpConvention::IsArgumentTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (classify_hfa(view, t).is_hfa) return true;
  return t->GetWidth() <= 16;
}

bool AapcsVfpConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (classify_hfa(view, t).is_hfa) return true;
  if (t->GetClass() == StructureTypeClass || t->GetClass() == ArrayTypeClass) {
    return t->GetWidth() <= 4;
  }
  return t->GetWidth() <= 8;
}

ValueLocation AapcsVfpConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();

  const auto hfa = classify_hfa(view, t);
  if (hfa.is_hfa) {
    const uint32_t s_count = static_cast<uint32_t>(hfa.count * (hfa.elem_size / 4U));
    if (s_count == 1U) {
      return ValueLocation(Variable::Register(REG_S0));
    }
    std::vector<ValueLocationComponent> comps;
    comps.reserve(s_count);
    for (uint32_t i = 0; i < s_count; ++i) {
      comps.emplace_back(Variable::Register(REG_S0 + i), static_cast<int64_t>(i * 4U), 4U);
    }
    return ValueLocation(comps);
  }

  if (IsReturnTypeRegisterCompatible(view, t)) {
    if (t->GetWidth() <= 4) return ValueLocation(Variable::Register(REG_R0));
    return ValueLocation({
        ValueLocationComponent(Variable::Register(REG_R0), 0, 4),
        ValueLocationComponent(Variable::Register(REG_R1), 4, 4),
    });
  }
  return ValueLocation({GetIndirectReturnValueLocation()}, true, std::nullopt);
}

std::vector<ValueLocation> AapcsVfpConvention::GetParameterLocations(
    BinaryView* view, const std::optional<ValueLocation>& returnValue,
    const std::vector<FunctionParameter>& params, const std::optional<std::set<uint32_t>>& permittedRegs) {
  std::vector<ValueLocation> locs;
  locs.reserve(params.size());

  bool s_used[16] = {};
  bool vfp_spilled = false;
  uint32_t ncrn = (returnValue.has_value() && returnValue->indirect) ? 1U : 0U;
  int64_t nsaa = 0;

  for (const auto& p : params) {
    if (p.locationSource == CustomLocationSource) {
      locs.push_back(p.location);
      continue;
    }

    Ref<Type> t = resolve_type(view, p.type.GetValue());
    if (t && (t->GetClass() == ArrayTypeClass || p.locationSource == PassByReferenceLocationSource) &&
        p.locationSource != PassByValueLocationSource) {
      t = Type::PointerType(4, t);
    }
    if (!t) {
      nsaa = align_up(nsaa, 4);
      locs.emplace_back(Variable::StackOffset(nsaa));
      nsaa += 4;
      continue;
    }

    // AAPCS-VFP Rules C.1 & C.2 (Co-processor Register Candidates — floats, doubles, HFAs)
    const auto hfa = classify_hfa(view, t);
    if (hfa.is_hfa) {
      if (!vfp_spilled) {
        const uint32_t s_need = static_cast<uint32_t>(hfa.count * (hfa.elem_size / 4U));
        const uint32_t s_step = (hfa.elem_size == 8U) ? 2U : 1U;
        int found = -1;
        for (uint32_t i = 0; i + s_need <= 16U; i += s_step) {
          bool ok = true;
          for (uint32_t j = 0; j < s_need; ++j) {
            if (s_used[i + j] || (permittedRegs.has_value() && !permittedRegs->contains(REG_S0 + i + j))) {
              ok = false;
              break;
            }
          }
          if (ok) {
            found = static_cast<int>(i);
            break;
          }
        }
        if (found >= 0) {
          for (uint32_t j = 0; j < s_need; ++j) s_used[found + j] = true;
          if (s_need == 1U) {
            locs.emplace_back(Variable::Register(REG_S0 + static_cast<uint32_t>(found)));
          } else {
            std::vector<ValueLocationComponent> comps;
            comps.reserve(s_need);
            for (uint32_t j = 0; j < s_need; ++j) {
              comps.emplace_back(Variable::Register(REG_S0 + static_cast<uint32_t>(found) + j),
                                 static_cast<int64_t>(j * 4U), 4U);
            }
            locs.emplace_back(comps);
          }
          continue;
        }
        // Rule C.2.cp: once any CPRC spills to stack, all remaining VFP regs are marked unavailable!
        vfp_spilled = true;
      }

      const int64_t align = static_cast<int64_t>(std::max<size_t>(4, hfa.elem_size));
      nsaa = align_up(nsaa, align);
      locs.emplace_back(Variable::StackOffset(nsaa));
      nsaa += static_cast<int64_t>(((t->GetWidth() + 3) / 4) * 4);
      continue;
    }

    // Non-CPRC: base AAPCS integer/pointer/composite rules C.3..C.6
    locs.push_back(allocate_aapcs_core_or_stack(t, ncrn, nsaa, permittedRegs));
  }
  return locs;
}

} // namespace armgame::abi

#include "abi/aapcs_vfp.hpp"

#include <algorithm>

#include "abi/aapcs_common.hpp"
#include "arch/armv7_disasm.hpp"
#include "util.hpp"

namespace armgame::abi {

using namespace BinaryNinja;
using namespace armv7;

// === ARM11 VFPv2 AAPCS-VFP (full-width s0..s31) ===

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
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsArgumentTypeRegisterCompatible(t);
  }
  if (classify_hfa(view, t).is_hfa) return true;
  return t->GetWidth() <= 16;
}

bool AapcsVfpConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsReturnTypeRegisterCompatible(t);
  }
  if (classify_hfa(view, t).is_hfa) return true;
  if (t->GetClass() == StructureTypeClass || t->GetClass() == ArrayTypeClass) {
    return t->GetWidth() <= 4;
  }
  return t->GetWidth() <= 8;
}

ValueLocation AapcsVfpConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return GetDefaultReturnValueLocation(view, result);
  }

  const auto hfa = classify_hfa(view, t);
  if (hfa.is_hfa) {
    const uint32_t s_count = static_cast<uint32_t>(hfa.count * (hfa.elem_size / 4U));
    if (s_count == 1U) return ValueLocation(Variable::Register(REG_S0));
    std::vector<ValueLocationComponent> comps;
    comps.reserve(s_count);
    for (uint32_t i = 0; i < s_count; ++i) {
      comps.emplace_back(Variable::Register(REG_S0 + i), static_cast<int64_t>(i * 4U), 4U);
    }
    return ValueLocation(comps);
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
      Ref<Type> ct = resolve_type(view, p.type.GetValue());
      advance_custom_aapcs32_cursors(p.location, ncrn, nsaa, s_used, nullptr, ct ? ct->GetWidth() : 4U);
      continue;
    }

    Ref<Type> t = resolve_type(view, p.type.GetValue());
    bool indirect = false;
    if (t && (t->GetClass() == ArrayTypeClass || p.locationSource == PassByReferenceLocationSource) &&
        p.locationSource != PassByValueLocationSource) {
      t = Type::PointerType(4, t);
      indirect = true;
    }
    if (!t) {
      locs.push_back(allocate_aapcs_core_or_stack(nullptr, ncrn, nsaa, permittedRegs, indirect));
      continue;
    }

    // AAPCS-VFP Rules C.1 & C.2 (Co-processor Register Candidates — floats, doubles, HFAs)
    const auto hfa = indirect ? HfaInfo{} : classify_hfa(view, t);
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
        // Rule C.2.cp: once any CPRC spills to stack, all remaining VFP regs are marked unavailable.
        vfp_spilled = true;
      }

      const size_t hfa_bytes = hfa.count * hfa.elem_size;
      const int64_t align =
          static_cast<int64_t>(std::clamp<size_t>(std::max<size_t>({4U, hfa.elem_size, t->GetAlignment()}), 4, 8));
      nsaa = align_up_i64(nsaa, align);
      locs.emplace_back(Variable::StackOffset(nsaa));
      nsaa += static_cast<int64_t>(((hfa_bytes + 3U) / 4U) * 4U);
      continue;
    }

    // Non-CPRC: base AAPCS integer/pointer/composite rules C.3..C.6
    locs.push_back(allocate_aapcs_core_or_stack(t, ncrn, nsaa, permittedRegs, indirect));
  }
  return locs;
}

// === Stock armv7 / thumb2 AAPCS-VFP (full-width q0..q15, Switch NX AArch32) ===
// Stock Binary Ninja armv7/thumb2 models s0..s31 and d0..d31 as subregisters of full-width q0..q15,
// so CallingConvention parameter and return locations must target full-width q registers (`q0..q3`)
// for Binary Ninja to bind variables and prove callee-save (`q4..q7`) preservation.
// HFAs (`float[1..4]` in `q0`, `double[1..2]` in `q0`, `double[3..4]` in `q0:q1`) map bit-exact
// onto `q` registers; separate scalar floats use consecutive full-width `q0..q3`.

Armv7VfpConvention::Armv7VfpConvention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {}

std::vector<uint32_t> Armv7VfpConvention::GetIntegerArgumentRegisters() {
  return {REG_R0, REG_R1, REG_R2, REG_R3};
}

std::vector<uint32_t> Armv7VfpConvention::GetFloatArgumentRegisters() {
  return {REG_Q0, REG_Q1, REG_Q2, REG_Q3};
}

std::vector<uint32_t> Armv7VfpConvention::GetCallerSavedRegisters() {
  std::vector<uint32_t> regs{REG_R0, REG_R1, REG_R2, REG_R3, REG_R12, REG_LR,
                             REG_Q0, REG_Q1, REG_Q2, REG_Q3};
  regs.reserve(regs.size() + 8);
  for (uint32_t i = 8U; i < 16U; ++i) regs.push_back(REG_Q0 + i);
  return regs;
}

std::vector<uint32_t> Armv7VfpConvention::GetCalleeSavedRegisters() {
  return {REG_R4, REG_R5, REG_R6, REG_R7, REG_R8, REG_R9, REG_R10, REG_R11,
          REG_Q4, REG_Q5, REG_Q6, REG_Q7};
}

uint32_t Armv7VfpConvention::GetIntegerReturnValueRegister() { return REG_R0; }
uint32_t Armv7VfpConvention::GetHighIntegerReturnValueRegister() { return REG_R1; }
uint32_t Armv7VfpConvention::GetFloatReturnValueRegister() { return REG_Q0; }
Variable Armv7VfpConvention::GetIndirectReturnValueLocation() { return Variable::Register(REG_R0); }

bool Armv7VfpConvention::IsArgumentTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsArgumentTypeRegisterCompatible(t);
  }
  if (classify_hfa(view, t).is_hfa) return true;
  return t->GetWidth() <= 16;
}

bool Armv7VfpConvention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsReturnTypeRegisterCompatible(t);
  }
  if (classify_hfa(view, t).is_hfa) return true;
  if (t->GetClass() == StructureTypeClass || t->GetClass() == ArrayTypeClass) {
    return t->GetWidth() <= 4;
  }
  return t->GetWidth() <= 8;
}

ValueLocation Armv7VfpConvention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  auto t = resolve_type(view, result.type.GetValue());
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return GetDefaultReturnValueLocation(view, result);
  }
  const auto hfa = classify_hfa(view, t);
  if (hfa.is_hfa) {
    const size_t total = hfa.count * hfa.elem_size;
    if (total <= 16U) return ValueLocation(Variable::Register(REG_Q0));
    return ValueLocation({
        ValueLocationComponent(Variable::Register(REG_Q0), 0, 16),
        ValueLocationComponent(Variable::Register(REG_Q1), 16, total - 16U),
    });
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

std::vector<ValueLocation> Armv7VfpConvention::GetParameterLocations(
    BinaryView* view, const std::optional<ValueLocation>& returnValue,
    const std::vector<FunctionParameter>& params, const std::optional<std::set<uint32_t>>& permittedRegs) {
  std::vector<ValueLocation> locs;
  locs.reserve(params.size());

  uint32_t ncrn = (returnValue.has_value() && returnValue->indirect) ? 1U : 0U;
  uint32_t q_idx = 0;
  int64_t nsaa = 0;

  for (const auto& p : params) {
    if (p.locationSource == CustomLocationSource) {
      locs.push_back(p.location);
      Ref<Type> ct = resolve_type(view, p.type.GetValue());
      advance_custom_aapcs32_cursors(p.location, ncrn, nsaa, nullptr, &q_idx, ct ? ct->GetWidth() : 4U);
      continue;
    }

    Ref<Type> t = resolve_type(view, p.type.GetValue());
    bool indirect = false;
    if (t && (t->GetClass() == ArrayTypeClass || p.locationSource == PassByReferenceLocationSource) &&
        p.locationSource != PassByValueLocationSource) {
      t = Type::PointerType(4, t);
      indirect = true;
    }
    if (!t) {
      locs.push_back(allocate_aapcs_core_or_stack(nullptr, ncrn, nsaa, permittedRegs, indirect));
      continue;
    }

    const auto hfa = indirect ? HfaInfo{} : classify_hfa(view, t);
    if (hfa.is_hfa) {
      const size_t total = hfa.count * hfa.elem_size;
      const uint32_t q_need = (total <= 16U) ? 1U : 2U;
      bool permitted = (q_idx + q_need <= 4U);
      if (permitted && permittedRegs.has_value()) {
        for (uint32_t j = 0; j < q_need; ++j) {
          if (!permittedRegs->contains(REG_Q0 + q_idx + j)) {
            permitted = false;
            break;
          }
        }
      }
      if (permitted) {
        if (q_need == 1U) {
          locs.emplace_back(Variable::Register(REG_Q0 + q_idx));
        } else {
          locs.emplace_back(std::vector<ValueLocationComponent>{
              ValueLocationComponent(Variable::Register(REG_Q0 + q_idx), 0, 16),
              ValueLocationComponent(Variable::Register(REG_Q0 + q_idx + 1U), 16, total - 16U),
          });
        }
        q_idx += q_need;
        continue;
      }
      q_idx = 4U;
      const int64_t align =
          static_cast<int64_t>(std::clamp<size_t>(std::max<size_t>({4U, hfa.elem_size, t->GetAlignment()}), 4, 8));
      nsaa = align_up_i64(nsaa, align);
      locs.emplace_back(Variable::StackOffset(nsaa));
      nsaa += static_cast<int64_t>(((total + 3U) / 4U) * 4U);
      continue;
    }

    locs.push_back(allocate_aapcs_core_or_stack(t, ncrn, nsaa, permittedRegs, indirect));
  }
  return locs;
}

} // namespace armgame::abi

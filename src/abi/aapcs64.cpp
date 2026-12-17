#include "abi/aapcs64.hpp"

#include <algorithm>
#include <string>

#include "abi/aapcs_common.hpp"
#include "util.hpp"

namespace armgame::abi {

using namespace BinaryNinja;

Aapcs64Convention::Aapcs64Convention(Architecture* arch, const std::string& name)
    : CallingConvention(arch, name) {
  for (uint32_t i = 0; i < 29U; ++i) {
    m_x[i] = arch->GetRegisterByName("x" + std::to_string(i));
  }
  m_fp = arch->GetRegisterByName("fp");
  m_lr = arch->GetRegisterByName("lr");
  for (uint32_t i = 0; i < 32U; ++i) {
    m_v[i] = arch->GetRegisterByName("v" + std::to_string(i));
  }
}

std::vector<uint32_t> Aapcs64Convention::GetIntegerArgumentRegisters() {
  return {m_x[0], m_x[1], m_x[2], m_x[3], m_x[4], m_x[5], m_x[6], m_x[7]};
}

std::vector<uint32_t> Aapcs64Convention::GetFloatArgumentRegisters() {
  return {m_v[0], m_v[1], m_v[2], m_v[3], m_v[4], m_v[5], m_v[6], m_v[7]};
}

std::vector<uint32_t> Aapcs64Convention::GetCallerSavedRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(19 + 1 + 8 + 16);
  for (uint32_t i = 0; i <= 18U; ++i) regs.push_back(m_x[i]);
  regs.push_back(m_lr);
  for (uint32_t i = 0; i <= 7U; ++i) regs.push_back(m_v[i]);
  for (uint32_t i = 16U; i <= 31U; ++i) regs.push_back(m_v[i]);
  return regs;
}

std::vector<uint32_t> Aapcs64Convention::GetCalleeSavedRegisters() {
  std::vector<uint32_t> regs;
  regs.reserve(10 + 1 + 8);
  for (uint32_t i = 19U; i <= 28U; ++i) regs.push_back(m_x[i]);
  regs.push_back(m_fp);
  for (uint32_t i = 8U; i <= 15U; ++i) regs.push_back(m_v[i]);
  return regs;
}

uint32_t Aapcs64Convention::GetIntegerReturnValueRegister() { return m_x[0]; }
uint32_t Aapcs64Convention::GetHighIntegerReturnValueRegister() { return m_x[1]; }
uint32_t Aapcs64Convention::GetFloatReturnValueRegister() { return m_v[0]; }
Variable Aapcs64Convention::GetIndirectReturnValueLocation() { return Variable::Register(m_x[8]); }

bool Aapcs64Convention::IsReturnTypeRegisterCompatible(BinaryView* view, Type* type) {
  if (!type) return false;
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsReturnTypeRegisterCompatible(t);
  }
  if (t->IsFloat()) return true;
  if (classify_hfa(view, t, true).is_hfa) return true;
  return t->GetWidth() <= 16;
}

bool Aapcs64Convention::IsArgumentTypeRegisterCompatible(BinaryView* view, Type* type) {
  if (!type) return false;
  auto t = resolve_type(view, type);
  if (!t || t->GetClass() == VoidTypeClass) return false;
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return DefaultIsArgumentTypeRegisterCompatible(t);
  }
  if (t->IsFloat()) return true;
  if (classify_hfa(view, t, true).is_hfa) return true;
  return t->GetWidth() <= 16;
}

bool Aapcs64Convention::IsNonRegisterArgumentIndirect(BinaryView*, Type*) { return true; }

ValueLocation Aapcs64Convention::GetReturnValueLocation(BinaryView* view, const ReturnValue& result) {
  Ref<Type> raw = result.type.GetValue();
  if (!raw || raw->IsVoid()) return ValueLocation();
  auto t = resolve_type(view, raw);
  if (!t || t->GetClass() == VoidTypeClass) return ValueLocation();
  if (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0) {
    return GetDefaultReturnValueLocation(view, result);
  }

  if (t->IsFloat()) return ValueLocation(Variable::Register(m_v[0]));

  const auto hfa = classify_hfa(view, t, true);
  if (hfa.is_hfa) {
    if (hfa.count == 1U) return ValueLocation(Variable::Register(m_v[0]));
    std::vector<ValueLocationComponent> comps;
    comps.reserve(hfa.count);
    for (size_t i = 0; i < hfa.count; ++i) {
      comps.emplace_back(Variable::Register(m_v[i]), static_cast<int64_t>(i * hfa.elem_size), hfa.elem_size);
    }
    return ValueLocation(comps);
  }

  const size_t width = t->GetWidth();
  if (width <= 8) return ValueLocation(Variable::Register(m_x[0]));
  if (width <= 16) {
    return ValueLocation({
        ValueLocationComponent(Variable::Register(m_x[0]), 0, 8),
        ValueLocationComponent(Variable::Register(m_x[1]), 8, width - 8),
    });
  }
  return ValueLocation({GetIndirectReturnValueLocation()}, true, std::nullopt);
}

std::vector<ValueLocation> Aapcs64Convention::GetParameterLocations(
    BinaryView* view, const std::optional<ValueLocation>& returnValue,
    const std::vector<FunctionParameter>& params, const std::optional<std::set<uint32_t>>& permittedRegs) {
  std::vector<ValueLocation> locs;
  locs.reserve(params.size());

  uint32_t ngrn = 0;
  uint32_t nsrn = 0;
  int64_t nsaa = 0;

  // Indirect return in x8 does not consume x0..x7, but handle any custom return location that does.
  if (returnValue.has_value() && returnValue->indirect) {
    for (const auto& c : returnValue->components) {
      if (c.variable.type == RegisterVariableSourceType) {
        const uint32_t r = static_cast<uint32_t>(c.variable.storage);
        for (uint32_t i = 0; i < 8U; ++i) {
          if (r == m_x[i] && i + 1U > ngrn) ngrn = i + 1U;
          if (r == m_v[i] && i + 1U > nsrn) nsrn = i + 1U;
        }
      } else if (c.variable.type == StackVariableSourceType && c.variable.storage >= nsaa) {
        nsaa = align_up_i64(c.variable.storage + 8, 8);
      }
    }
  }

  auto allocate_int_or_stack = [&](size_t width, size_t align, bool indirect) -> ValueLocation {
    const uint32_t nregs = (width <= 8U) ? 1U : 2U;
    if (align >= 16U && (ngrn & 1U)) ++ngrn;
    if (ngrn + nregs <= 8U) {
      bool permitted = true;
      if (permittedRegs.has_value()) {
        for (uint32_t j = 0; j < nregs; ++j) {
          if (!permittedRegs->contains(m_x[ngrn + j])) {
            permitted = false;
            break;
          }
        }
      }
      if (permitted) {
        if (nregs == 1U) {
          const uint32_t reg = m_x[ngrn++];
          return ValueLocation({ValueLocationComponent(Variable::Register(reg))}, indirect, std::nullopt);
        }
        std::vector<ValueLocationComponent> comps;
        comps.reserve(2);
        comps.emplace_back(Variable::Register(m_x[ngrn]), 0, 8);
        comps.emplace_back(Variable::Register(m_x[ngrn + 1U]), 8, width - 8U);
        ngrn += 2U;
        return ValueLocation(comps, indirect, std::nullopt);
      }
    }
    ngrn = 8U;
    const int64_t slot_align = static_cast<int64_t>(std::clamp<size_t>(align, 8, 16));
    nsaa = align_up_i64(nsaa, slot_align);
    ValueLocation loc({ValueLocationComponent(Variable::StackOffset(nsaa))}, indirect, std::nullopt);
    nsaa += align_up_i64(static_cast<int64_t>(std::max<size_t>(1, width)), 8);
    return loc;
  };

  for (const auto& p : params) {
    if (p.locationSource == CustomLocationSource) {
      locs.push_back(p.location);
      Ref<Type> ct = resolve_type(view, p.type.GetValue());
      const size_t fallback_sz =
          (!p.location.indirect && p.location.components.size() == 1U && ct) ? std::max<size_t>(8U, ct->GetWidth())
                                                                             : 8U;
      for (const auto& c : p.location.components) {
        if (c.variable.type == RegisterVariableSourceType) {
          const uint32_t r = static_cast<uint32_t>(c.variable.storage);
          for (uint32_t i = 0; i < 8U; ++i) {
            if (r == m_x[i] && i + 1U > ngrn) ngrn = i + 1U;
            if (r == m_v[i] && i + 1U > nsrn) nsrn = i + 1U;
          }
        } else if (c.variable.type == StackVariableSourceType) {
          const int64_t sz = static_cast<int64_t>(c.size.value_or(fallback_sz));
          const int64_t end = align_up_i64(c.variable.storage + std::max<int64_t>(8, sz), 8);
          if (end > nsaa) nsaa = end;
        }
      }
      continue;
    }

    Ref<Type> t = resolve_type(view, p.type.GetValue());
    bool indirect = false;
    if (t && (t->GetClass() == ArrayTypeClass || p.locationSource == PassByReferenceLocationSource) &&
        p.locationSource != PassByValueLocationSource) {
      t = Type::PointerType(8, t);
      indirect = true;
    }
    if (!t || (t->GetClass() == NamedTypeReferenceClass && t->GetWidth() == 0)) {
      locs.push_back(allocate_int_or_stack(8, 8, indirect));
      continue;
    }

    // AAPCS64 Stage C.1..C.3: Floating-point scalars & HFAs (1..4 leaves) in v0..v7.
    if (!indirect) {
      const HfaInfo hfa = t->IsFloat() ? HfaInfo{true, t->GetWidth(), 1} : classify_hfa(view, t, true);
      if (hfa.is_hfa) {
        if (nsrn + hfa.count <= 8U) {
          bool permitted = true;
          if (permittedRegs.has_value()) {
            for (size_t i = 0; i < hfa.count; ++i) {
              if (!permittedRegs->contains(m_v[nsrn + i])) {
                permitted = false;
                break;
              }
            }
          }
          if (permitted) {
            if (hfa.count == 1U) {
              locs.emplace_back(Variable::Register(m_v[nsrn++]));
            } else {
              std::vector<ValueLocationComponent> comps;
              comps.reserve(hfa.count);
              for (size_t i = 0; i < hfa.count; ++i) {
                comps.emplace_back(Variable::Register(m_v[nsrn + i]), static_cast<int64_t>(i * hfa.elem_size),
                                   hfa.elem_size);
              }
              nsrn += static_cast<uint32_t>(hfa.count);
              locs.emplace_back(comps);
            }
            continue;
          }
        }
        // Rule C.3: spilling an FP/HFA parameter exhausts NSRN and spills wholly to stack.
        nsrn = 8U;
        const size_t hfa_bytes = hfa.count * hfa.elem_size;
        const size_t natural_align = std::max<size_t>({8U, hfa.elem_size, t->GetAlignment()});
        const int64_t align = static_cast<int64_t>(std::clamp<size_t>(natural_align, 8, 16));
        nsaa = align_up_i64(nsaa, align);
        locs.emplace_back(Variable::StackOffset(nsaa));
        nsaa += align_up_i64(static_cast<int64_t>(std::max<size_t>(1, hfa_bytes)), 8);
        continue;
      }
    }

    // AAPCS64 Stage B.4: Non-HFA composite > 16 bytes is passed by hidden pointer.
    if (!indirect && t->GetWidth() > 16U) {
      locs.push_back(allocate_int_or_stack(8, 8, true));
      continue;
    }

    // AAPCS64 Stage C.7..C.12: Integrals, pointers, and <= 16-byte composites.
    locs.push_back(allocate_int_or_stack(t->GetWidth(), t->GetAlignment(), indirect));
  }
  return locs;
}

} // namespace armgame::abi

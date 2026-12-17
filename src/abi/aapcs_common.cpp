#include "abi/aapcs_common.hpp"

#include <algorithm>
#include <string>

#include "armv7.h"

namespace armgame::abi {

using namespace BinaryNinja;
using namespace armv7;

namespace {

bool collect_hfa_leaves(BinaryView* view, Ref<Type> type, size_t& elem_size, size_t& count,
                        std::set<std::string>& seen) {
  std::string key;
  if (type && type->GetClass() == NamedTypeReferenceClass) {
    if (auto ntr = type->GetNamedTypeReference()) {
      key = ntr->GetTypeId().empty() ? ntr->GetName().GetString() : ntr->GetTypeId();
      if (!key.empty() && !seen.insert(key).second) return false;
    }
  }
  struct SeenGuard {
    std::set<std::string>& s;
    std::string k;
    ~SeenGuard() {
      if (!k.empty()) s.erase(k);
    }
  } guard{seen, key};

  type = resolve_type(view, type);
  if (!type) return false;

  if (type->IsFloat() && (type->GetWidth() == 4 || type->GetWidth() == 8)) {
    if (elem_size == 0) elem_size = type->GetWidth();
    if (elem_size != type->GetWidth()) return false;
    return ++count <= 4;
  }

  if (type->GetClass() == ArrayTypeClass) {
    const uint64_t n = type->GetElementCount();
    if (n == 0 || n > 4) return false;
    auto elem = type->GetChildType().GetValue();
    for (uint64_t i = 0; i < n; ++i) {
      if (!collect_hfa_leaves(view, elem, elem_size, count, seen)) return false;
    }
    return true;
  }

  if (type->GetClass() == StructureTypeClass) {
    auto s = type->GetStructure();
    if (!s) return false;
    const auto members = s->GetMembers();
    if (members.empty()) return false;
    if (s->GetStructureType() == StructStructureType) {
      uint64_t expected_off = 0;
      for (const auto& m : members) {
        if (m.offset != expected_off) return false; // padding or bitfield gap disqualifies HFA
        auto mt = m.type.GetValue();
        if (!mt || mt->GetWidth() == 0) return false;
        if (!collect_hfa_leaves(view, mt, elem_size, count, seen)) return false;
        expected_off += mt->GetWidth();
      }
      return expected_off == type->GetWidth();
    }
    if (s->GetStructureType() == UnionStructureType) {
      // ARM AAPCS §4.3.5.1: A union is an HFA if all members are HFAs with the same base type
      // and the union size equals max_member_count * elem_size (<= 4 elements total).
      size_t max_member_leaves = 0;
      for (const auto& m : members) {
        if (m.offset != 0) return false;
        auto mt = m.type.GetValue();
        if (!mt || mt->GetWidth() == 0) return false;
        size_t m_count = 0;
        if (!collect_hfa_leaves(view, mt, elem_size, m_count, seen)) return false;
        if (m_count > max_member_leaves) max_member_leaves = m_count;
      }
      if (max_member_leaves == 0 || elem_size == 0) return false;
      if (max_member_leaves * elem_size != type->GetWidth()) return false;
      count += max_member_leaves;
      return count <= 4;
    }
    return false;
  }

  return false;
}

int64_t align_up(int64_t val, int64_t align) {
  if (align <= 1) return val;
  const int64_t rem = val % align;
  return rem ? (val + (align - rem)) : val;
}

} // namespace

Ref<Type> resolve_type(BinaryView* view, Ref<Type> type) {
  std::set<std::string> seen;
  while (type && type->GetClass() == NamedTypeReferenceClass && view) {
    auto ntr = type->GetNamedTypeReference();
    if (!ntr) break;
    const std::string key = ntr->GetTypeId().empty() ? ntr->GetName().GetString() : ntr->GetTypeId();
    if (!seen.insert(key).second) break;
    auto resolved = type->DerefNamedTypeReference(view);
    if (!resolved) break;
    type = resolved;
  }
  return type;
}

HfaInfo classify_hfa(BinaryView* view, Ref<Type> type) {
  HfaInfo info;
  std::set<std::string> seen;
  if (collect_hfa_leaves(view, std::move(type), info.elem_size, info.count, seen) && info.count >= 1 &&
      info.count <= 4) {
    info.is_hfa = true;
  }
  return info;
}

ValueLocation allocate_aapcs_core_or_stack(Ref<Type> type, uint32_t& ncrn, int64_t& nsaa,
                                           const std::optional<std::set<uint32_t>>& permitted_regs) {
  const size_t width = type ? std::max<size_t>(1, type->GetWidth()) : 4;
  const size_t align = std::clamp<size_t>(type ? type->GetAlignment() : 4, 4, 8);
  const uint32_t words = static_cast<uint32_t>((width + 3) / 4);

  // Rule C.3: if alignment == 8, round NCRN up to next even register.
  if (align >= 8 && (ncrn & 1U)) ++ncrn;

  // Rule C.4: fits completely in remaining core registers r0..r3 (regardless of prior VFP stack spills;
  // core register exhaustion is tracked by ncrn == 4).
  if (ncrn + words <= 4U) {
    bool all_permitted = true;
    if (permitted_regs.has_value()) {
      for (uint32_t j = 0; j < words; ++j) {
        if (!permitted_regs->contains(REG_R0 + ncrn + j)) {
          all_permitted = false;
          break;
        }
      }
    }
    if (all_permitted) {
      if (words == 1U) {
        // Single-component ValueLocation leaves .size unset for BN heuristic matching.
        const uint32_t reg = REG_R0 + ncrn;
        ncrn += 1U;
        return ValueLocation(Variable::Register(reg));
      }
      std::vector<ValueLocationComponent> comps;
      comps.reserve(words);
      for (uint32_t j = 0; j < words; ++j) {
        comps.emplace_back(Variable::Register(REG_R0 + ncrn + j), static_cast<int64_t>(j * 4U), 4U);
      }
      ncrn += words;
      return ValueLocation(comps);
    }
  }

  // Rule C.5: composite larger than remaining core regs with NSAA == 0 splits across r[ncrn..3] + stack.
  if (nsaa == 0 && ncrn < 4U && type && type->GetClass() == StructureTypeClass && words > (4U - ncrn)) {
    bool all_permitted = true;
    const uint32_t reg_words = 4U - ncrn;
    if (permitted_regs.has_value()) {
      for (uint32_t j = 0; j < reg_words; ++j) {
        if (!permitted_regs->contains(REG_R0 + ncrn + j)) {
          all_permitted = false;
          break;
        }
      }
    }
    if (all_permitted) {
      std::vector<ValueLocationComponent> comps;
      for (uint32_t j = 0; j < reg_words; ++j) {
        comps.emplace_back(Variable::Register(REG_R0 + ncrn + j), static_cast<int64_t>(j * 4U), 4U);
      }
      const uint32_t stack_bytes = (words - reg_words) * 4U;
      comps.emplace_back(Variable::StackOffset(0), static_cast<int64_t>(reg_words * 4U), stack_bytes);
      ncrn = 4U;
      nsaa = static_cast<int64_t>(stack_bytes);
      return ValueLocation(comps);
    }
  }

  // Rule C.6: spill completely onto naturally aligned stack slot; mark NCRN exhausted.
  ncrn = 4U;
  nsaa = align_up(nsaa, static_cast<int64_t>(align));
  ValueLocation loc(Variable::StackOffset(nsaa));
  nsaa += static_cast<int64_t>(words * 4U);
  return loc;
}

} // namespace armgame::abi

#include "abi/aapcs_common.hpp"

#include <algorithm>
#include <limits>
#include <string>

#include "arch/armv7_disasm.hpp"
#include "util.hpp"

namespace armgame::abi {

using namespace BinaryNinja;
using namespace armv7;

namespace {

bool is_hfa_scalar_float(const Ref<Type>& type, bool allow_extended_float) {
  if (!type || !type->IsFloat()) return false;
  const size_t w = type->GetWidth();
  if (w == 4 || w == 8) return true;
  return allow_extended_float && (w == 2 || w == 16);
}

bool collect_hfa_leaves(BinaryView* view, Ref<Type> type, bool allow_extended_float, size_t& elem_size,
                        size_t& count, std::set<std::string>& seen) {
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

  if (is_hfa_scalar_float(type, allow_extended_float)) {
    if (elem_size == 0) elem_size = type->GetWidth();
    if (elem_size != type->GetWidth()) return false;
    return ++count <= 4;
  }

  if (type->GetClass() == ArrayTypeClass) {
    const uint64_t n = type->GetElementCount();
    if (n == 0 || n > 4) return false;
    auto elem = type->GetChildType().GetValue();
    for (uint64_t i = 0; i < n; ++i) {
      if (!collect_hfa_leaves(view, elem, allow_extended_float, elem_size, count, seen)) return false;
    }
    return true;
  }

  if (type->GetClass() == StructureTypeClass) {
    auto s = type->GetStructure();
    if (!s) return false;
    std::vector<StructureMember> members;
    if (view) {
      const auto inherited = s->GetMembersIncludingInherited(view->GetTypeContainer());
      members.reserve(inherited.size());
      for (const auto& im : inherited) members.push_back(im.member);
    } else {
      members = s->GetMembers();
    }
    if (members.empty()) return false;
    std::stable_sort(members.begin(), members.end(),
                     [](const StructureMember& a, const StructureMember& b) { return a.offset < b.offset; });
    if (s->GetStructureType() == StructStructureType || s->GetStructureType() == ClassStructureType) {
      uint64_t expected_off = 0;
      for (const auto& m : members) {
        if (m.offset != expected_off) return false; // padding or bitfield gap disqualifies HFA
        auto mt = m.type.GetValue();
        if (!mt) return false;
        const size_t before = count;
        if (!collect_hfa_leaves(view, mt, allow_extended_float, elem_size, count, seen)) return false;
        if (count <= before || elem_size == 0) return false;
        expected_off += (count - before) * elem_size;
      }
      return expected_off == type->GetWidth();
    }
    if (s->GetStructureType() == UnionStructureType) {
      // ARM AAPCS §4.3.5.1 / AAPCS64 §5.9.5: A union is an HFA if all members are HFAs with the
      // same base type and the union size equals max_member_count * elem_size (<= 4 elements total).
      size_t max_member_leaves = 0;
      for (const auto& m : members) {
        if (m.offset != 0) return false;
        auto mt = m.type.GetValue();
        if (!mt) return false;
        size_t m_count = 0;
        if (!collect_hfa_leaves(view, mt, allow_extended_float, elem_size, m_count, seen)) return false;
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

HfaInfo classify_hfa(BinaryView* view, Ref<Type> type, bool allow_extended_float) {
  HfaInfo info;
  std::set<std::string> seen;
  if (collect_hfa_leaves(view, std::move(type), allow_extended_float, info.elem_size, info.count, seen) &&
      info.count >= 1 && info.count <= 4) {
    info.is_hfa = true;
  }
  return info;
}

void advance_custom_aapcs32_cursors(const ValueLocation& loc, uint32_t& ncrn, int64_t& nsaa, bool* s_used_16,
                                    uint32_t* q_idx, size_t fallback_stack_size) {
  const size_t default_sz =
      (!loc.indirect && loc.components.size() == 1U) ? std::max<size_t>(4U, fallback_stack_size) : 4U;
  for (const auto& c : loc.components) {
    if (c.variable.type == RegisterVariableSourceType) {
      const uint32_t r = static_cast<uint32_t>(c.variable.storage);
      if (r >= REG_R0 && r <= REG_R3) {
        const uint32_t next_r = (r - REG_R0) + 1U;
        if (next_r > ncrn) ncrn = next_r;
      } else if (s_used_16 && r >= REG_S0 && r < REG_S0 + 16U) {
        s_used_16[r - REG_S0] = true;
      } else if (q_idx && r >= REG_Q0 && r < REG_Q0 + 4U) {
        const uint32_t next_q = (r - REG_Q0) + 1U;
        if (next_q > *q_idx) *q_idx = next_q;
      }
    } else if (c.variable.type == StackVariableSourceType) {
      const int64_t sz = static_cast<int64_t>(c.size.value_or(default_sz));
      const int64_t end = align_up_i64(c.variable.storage + std::max<int64_t>(4, sz), 4);
      if (end > nsaa) nsaa = end;
    }
  }
}

ValueLocation allocate_aapcs_core_or_stack(Ref<Type> type, uint32_t& ncrn, int64_t& nsaa,
                                           const std::optional<std::set<uint32_t>>& permitted_regs, bool indirect) {
  const size_t width = type ? std::max<size_t>(1, type->GetWidth()) : 4;
  const size_t align = std::clamp<size_t>(type ? type->GetAlignment() : 4, 4, 8);
  const uint64_t width_u64 = static_cast<uint64_t>(width);
  const uint64_t words = (width_u64 > std::numeric_limits<uint64_t>::max() - 3ULL)
                             ? (std::numeric_limits<uint64_t>::max() / 4ULL)
                             : ((width_u64 + 3ULL) / 4ULL);

  // Rule C.3: if alignment == 8, round NCRN up to next even register.
  if (align >= 8 && (ncrn & 1U)) ++ncrn;

  // Rule C.4: fits completely in remaining core registers r0..r3.
  if (ncrn <= 4U && words <= static_cast<uint64_t>(4U - ncrn)) {
    const uint32_t words32 = static_cast<uint32_t>(words);
    bool all_permitted = true;
    if (permitted_regs.has_value()) {
      for (uint32_t j = 0; j < words32; ++j) {
        if (!permitted_regs->contains(REG_R0 + ncrn + j)) {
          all_permitted = false;
          break;
        }
      }
    }
    if (all_permitted) {
      if (words32 == 1U) {
        const uint32_t reg = REG_R0 + ncrn;
        ncrn += 1U;
        return ValueLocation({ValueLocationComponent(Variable::Register(reg))}, indirect, std::nullopt);
      }
      std::vector<ValueLocationComponent> comps;
      comps.reserve(words32);
      for (uint32_t j = 0; j < words32; ++j) {
        const size_t off = j * 4U;
        const size_t chunk = std::min<size_t>(4U, width - off);
        comps.emplace_back(Variable::Register(REG_R0 + ncrn + j), static_cast<int64_t>(off), chunk);
      }
      ncrn += words32;
      return ValueLocation(comps, indirect, std::nullopt);
    }
  }

  // Rule C.5: composite larger than remaining core regs with NSAA == 0 splits across r[ncrn..3] + stack.
  if (!indirect && nsaa == 0 && ncrn < 4U && type && type->GetClass() == StructureTypeClass &&
      words > static_cast<uint64_t>(4U - ncrn)) {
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
      comps.reserve(reg_words + 1U);
      for (uint32_t j = 0; j < reg_words; ++j) {
        comps.emplace_back(Variable::Register(REG_R0 + ncrn + j), static_cast<int64_t>(j * 4U), 4U);
      }
      const size_t reg_bytes = reg_words * 4U;
      const size_t tail_bytes = width - reg_bytes;
      comps.emplace_back(Variable::StackOffset(0), static_cast<int64_t>(reg_bytes), tail_bytes);
      ncrn = 4U;
      const uint64_t tail_words = std::min<uint64_t>(
          words - reg_words, static_cast<uint64_t>(std::numeric_limits<int64_t>::max() / 4));
      nsaa = static_cast<int64_t>(tail_words * 4ULL);
      return ValueLocation(comps);
    }
  }

  // Rule C.6: spill completely onto naturally aligned stack slot; mark NCRN exhausted.
  ncrn = 4U;
  nsaa = align_up_i64(nsaa, static_cast<int64_t>(align));
  ValueLocation loc({ValueLocationComponent(Variable::StackOffset(nsaa))}, indirect, std::nullopt);
  const uint64_t max_add_words =
      static_cast<uint64_t>(std::max<int64_t>(0, std::numeric_limits<int64_t>::max() - nsaa)) / 4ULL;
  nsaa += static_cast<int64_t>(std::min<uint64_t>(words, max_add_words) * 4ULL);
  return loc;
}

} // namespace armgame::abi

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::abi {

struct HfaInfo {
  bool is_hfa = false;
  size_t elem_size = 0; // 4 (float) or 8 (double)
  size_t count = 0;     // 1..4
};

// Dereference NamedTypeReference chains safely with cycle detection.
BinaryNinja::Ref<BinaryNinja::Type> resolve_type(BinaryNinja::BinaryView* view,
                                                 BinaryNinja::Ref<BinaryNinja::Type> type);

// Classify ARM IHI 0042 Homogeneous Floating-Point Aggregates (1..4 identical float or double leaves).
HfaInfo classify_hfa(BinaryNinja::BinaryView* view, BinaryNinja::Ref<BinaryNinja::Type> type);

// Base AAPCS Stage C integer/composite allocation helper (Rules C.3 .. C.6), shared between
// AapcsEabiConvention and AapcsVfpConvention.
BinaryNinja::ValueLocation allocate_aapcs_core_or_stack(
    BinaryNinja::Ref<BinaryNinja::Type> type, uint32_t& ncrn, int64_t& nsaa,
    const std::optional<std::set<uint32_t>>& permitted_regs);

} // namespace armgame::abi

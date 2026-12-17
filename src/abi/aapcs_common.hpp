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
  size_t elem_size = 0; // 2 (__fp16), 4 (float), 8 (double), or 16 (long double / 128b)
  size_t count = 0;     // 1..4
};

// Dereference NamedTypeReference chains safely with cycle detection.
BinaryNinja::Ref<BinaryNinja::Type> resolve_type(BinaryNinja::BinaryView* view,
                                                 BinaryNinja::Ref<BinaryNinja::Type> type);

// Classify ARM Homogeneous Floating-Point Aggregates (1..4 packed identical floating leaves).
// When allow_extended_float is true (AAPCS64), also accepts 2-byte (__fp16) and 16-byte floats.
HfaInfo classify_hfa(BinaryNinja::BinaryView* view, BinaryNinja::Ref<BinaryNinja::Type> type,
                     bool allow_extended_float = false);

// Advance ARM32 AAPCS cursors (ncrn, nsaa, and optional s_used[16] or q_idx) past a CustomLocationSource parameter.
void advance_custom_aapcs32_cursors(const BinaryNinja::ValueLocation& loc, uint32_t& ncrn, int64_t& nsaa,
                                    bool* s_used_16 = nullptr, uint32_t* q_idx = nullptr,
                                    size_t fallback_stack_size = 4U);

// Base AAPCS32 Stage C integer/composite allocation helper (Rules C.3 .. C.6), shared across
// AapcsEabiConvention, AapcsVfpConvention, and Armv7VfpConvention.
BinaryNinja::ValueLocation allocate_aapcs_core_or_stack(
    BinaryNinja::Ref<BinaryNinja::Type> type, uint32_t& ncrn, int64_t& nsaa,
    const std::optional<std::set<uint32_t>>& permitted_regs, bool indirect = false);

} // namespace armgame::abi

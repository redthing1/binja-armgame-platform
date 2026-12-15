#pragma once

#include <cstdint>

#include "arch/isa_profile.hpp"

namespace armgame {

// Exact O(1) ARM32 encoding validator per ARM Architecture Reference Manual.
bool is_valid_arm32_encoding(IsaProfile profile, uint32_t word);

// Exact O(1) 16-bit Thumb-1 encoding validator per ARM Architecture Reference Manual.
bool is_valid_thumb16_encoding(IsaProfile profile, uint16_t hw);

// Returns true if the ARM32 word is a VFP coprocessor (cp10/cp11) encoding.
inline bool is_arm32_vfp_encoding(uint32_t word) {
  const uint32_t cond = word >> 28;
  if (cond == 0xF) return false;
  const uint32_t top3 = (word >> 25) & 7U;
  if (top3 != 6U && !(top3 == 7U && ((word >> 24) & 1U) == 0U)) return false;
  const uint32_t cp = (word >> 8) & 0xFU;
  return cp == 10U || cp == 11U;
}

// Returns true if the ARM32 word is a valid VFPv2 encoding (ARM DDI 0100I).
bool is_valid_vfpv2_encoding(uint32_t word);

} // namespace armgame

#pragma once

#include <cstdint>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::vfpv2 {

enum class RegModel : uint8_t {
  SplitSingle,  // ARM11 VFPv2: s0..s31 full-width; d0..d15 lifted via s(2k), s(2k+1)
  NativeDouble, // Stock armv7/NEON hook: d0..d31 native 8-byte sub-registers
};

// Format accurate ARM unified disassembly text for any valid VFPv2 instruction.
bool format_text(uint32_t word, uint64_t addr, std::vector<BinaryNinja::InstructionTextToken>& out,
                 bool allow_vfpv3_d16 = false);

// Lift any valid VFPv2 instruction into BN LLIL.
bool lift(BinaryNinja::LowLevelILFunction& il, uint32_t word, uint64_t addr, RegModel model);

// True if the ARM32 word is one of the 6 instructions broken/missing in stock arch_armv7.
bool is_stock_armv7_broken_vfp(uint32_t word);

} // namespace armgame::vfpv2

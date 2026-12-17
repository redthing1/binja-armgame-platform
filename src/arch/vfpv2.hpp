#pragma once

#include <cstdint>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::vfpv2 {

// Separate FPSCR condition flags for Armv6KVfpv2 so integer flag-setters scheduled between
// vcmp/vcmpe and vmrs apsr_nzcv, fpscr do not clobber the floating-point comparison result.
constexpr uint32_t IL_FLAG_FN = 16;
constexpr uint32_t IL_FLAG_FZ = 18;
constexpr uint32_t IL_FLAG_FC = 20;
constexpr uint32_t IL_FLAG_FV = 22;
constexpr uint32_t IL_FLAGWRITE_FPSCR_COMPARE = 16;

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

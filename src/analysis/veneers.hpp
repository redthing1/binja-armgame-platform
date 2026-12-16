#pragma once

#include <cstdint>
#include <optional>

#include "binaryninjaapi.h"

namespace armgame::analysis {

struct ResolvedVeneer {
  uint64_t target = 0;
  bool target_thumb = false;
};

// Determines whether a call/branch instruction at `caller_addr` enters its target in Thumb mode.
bool call_target_is_thumb(BinaryNinja::BinaryView* view, BinaryNinja::Architecture* caller_arch,
                          uint64_t caller_addr, uint64_t target);

// Live-byte match for ARMv4T/Thumb-1 `_call_via_r0..r12` (`bx rN`). Returns 0..12 if matched.
std::optional<uint8_t> match_call_via(BinaryNinja::BinaryView* view, uint64_t target,
                                      bool target_thumb);

// Live-byte resolution for GCC/ARMCC/CodeWarrior ARM<->Thumb and long-branch linker veneers.
std::optional<ResolvedVeneer> resolve_veneer(BinaryNinja::BinaryView* view, uint64_t entry,
                                             bool entry_thumb, bool is_armv4t);

// Live-byte resolution for AArch64 local PLT thunks (`adrp x16; ldr x17, [x16,#off]; add x16; br x17`)
// whose GOT slot resolves to an executable target inside the view.
std::optional<uint64_t> resolve_aarch64_plt_veneer(BinaryNinja::BinaryView* view, uint64_t entry);

} // namespace armgame::analysis

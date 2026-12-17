#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "binaryninjaapi.h"

namespace armgame::analysis {

struct LoaderContext;

struct ResolvedVeneer {
  uint64_t target = 0;
  bool target_thumb = false;
};

struct DecodedPltStub {
  uint64_t got_addr = 0;
  size_t stub_len = 0;
};

// Determines whether a call/branch instruction at `caller_addr` enters its target in Thumb mode.
bool call_target_is_thumb(BinaryNinja::BinaryView* view, BinaryNinja::Architecture* caller_arch,
                          uint64_t caller_addr, uint64_t target);

// Live-byte match for ARMv4T/Thumb-1 `_call_via_r0..r12` (`bx rN`). Returns 0..12 if matched.
// Pass `cached_ctx` when calling in a tight loop to avoid re-deserializing view metadata.
std::optional<uint8_t> match_call_via(BinaryNinja::BinaryView* view, uint64_t target,
                                      bool target_thumb, const LoaderContext* cached_ctx = nullptr);

// Shared PLT stub decoders used by both the Switch loader and lifted-IL veneer resolution.
// Decodes AArch64 PLT stubs (optional `bti c`/`jc`, 3-insn `-z now` or 4-insn classic `adrp+ldr[+add]+br`).
std::optional<DecodedPltStub> decode_aarch64_plt_stub_bytes(const uint8_t* code, size_t avail, uint64_t entry);
std::optional<DecodedPltStub> decode_aarch64_plt_stub(BinaryNinja::BinaryView* view, uint64_t entry);

// Decodes ARM32 EABI PLT stubs (`add ip, pc, #hi; add ip, ip, #mid; ldr pc, [ip, #±lo]!` and
// PIC `ldr ip, [pc, #4]; add ip, pc, ip; ldr pc, [ip]; .word got_rel`).
std::optional<DecodedPltStub> decode_arm32_plt_stub_bytes(const uint8_t* code, size_t avail, uint64_t entry);
std::optional<DecodedPltStub> decode_arm32_plt_stub(BinaryNinja::BinaryView* view, uint64_t entry);

// Live-byte resolution for GCC/ARMCC/CodeWarrior ARM<->Thumb, long-branch, and local ARM32 PLT veneers.
// Resolves ONLY to executable targets inside the view (never into non-executable `.extern` or lazy PLT0).
// When `respect_user_overrides` is true, stops at any hop carrying a user symbol, prototype, or `can_return`.
std::optional<ResolvedVeneer> resolve_veneer(BinaryNinja::BinaryView* view, uint64_t entry,
                                             bool entry_thumb, bool is_armv4t,
                                             bool respect_user_overrides = true);

// Live-byte resolution for AArch64 LLD range-extension thunks and local/cross-NSO PLT stubs whose
// read-only/GOT slot resolves to an executable target inside the view (never `.extern` or lazy PLT0).
// When `respect_user_overrides` is true, stops at any hop carrying a user symbol, prototype, or `can_return`.
std::optional<uint64_t> resolve_aarch64_plt_veneer(BinaryNinja::BinaryView* view, uint64_t entry,
                                                   bool respect_user_overrides = true);

} // namespace armgame::analysis

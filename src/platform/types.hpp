#pragma once

#include "binaryninjaapi.h"

namespace armgame::platform {

// Non-syscall OS / hardware struct & typedef definitions (idempotent).
// Note: Syscall-owned typedefs (CtrResult, NxResult, Svc*Out, BiosDivOut) live strictly inside
// each platform's SYSCALLS TypeLibrary to prevent duplicate type definitions.
void define_gba_types(BinaryNinja::BinaryView* view);
void define_nds_types(BinaryNinja::BinaryView* view);
void define_ctr_types(BinaryNinja::BinaryView* view);
void define_nx64_types(BinaryNinja::BinaryView* view);
void define_nx32_types(BinaryNinja::BinaryView* view);

// Defines the appropriate platform types for the view's default platform (if it is an armgame platform).
void define_platform_types_for_view(BinaryNinja::BinaryView* view);

// Registers analysis.armgame.platformTypes into core.module.update so reopened .bndb files always have types.
bool register_platform_type_activity(BinaryNinja::Workflow* moduleWorkflow);

} // namespace armgame::platform

#pragma once

#include "binaryninjaapi.h"

namespace armgame::analysis {

// Registers GBA hardware IRQ vector and referenced pointer-table discovery.
bool register_gba_discover_activity(BinaryNinja::Workflow* moduleWorkflow);
// Registers GBA ROM-to-RAM copy tagging (must run after svcWrappers so BIOS_CpuSet* names exist).
bool register_gba_tag_copies_activity(BinaryNinja::Workflow* moduleWorkflow);

} // namespace armgame::analysis

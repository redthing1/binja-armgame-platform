#pragma once

#include "binaryninjaapi.h"

namespace armgame::analysis {

// Registers GBA hardware IRQ vector, referenced pointer-table, and IWRAM copy discovery.
bool register_gba_discover_activity(BinaryNinja::Workflow* moduleWorkflow);

} // namespace armgame::analysis

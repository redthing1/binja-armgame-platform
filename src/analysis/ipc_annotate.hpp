#pragma once

#include "binaryninjaapi.h"

namespace armgame::analysis {

// Registers non-invasive `analysis.armgame.ipcAnnotate` on `core.module.metaAnalysis`.
bool register_ipc_annotate_activity(BinaryNinja::Workflow* moduleWorkflow);

} // namespace armgame::analysis

#pragma once

#include "binaryninjaapi.h"

namespace armgame::analysis {

// Registers `analysis.armgame.svcWrappers` on `core.module.metaAnalysis`.
bool register_svc_wrappers_activity(BinaryNinja::Workflow* moduleWorkflow);

} // namespace armgame::analysis

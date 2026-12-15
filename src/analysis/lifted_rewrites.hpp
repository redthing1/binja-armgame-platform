#pragma once

#include "binaryninjaapi.h"

namespace armgame::analysis {

bool register_lifted_rewrites_activity(BinaryNinja::Workflow* functionWorkflow);

} // namespace armgame::analysis

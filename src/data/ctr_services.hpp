#pragma once

#include <cstdint>
#include <string_view>

namespace armgame::data {

// Look up a 3DS Horizon IPC command name for a known service handle (e.g. ("gsp::Gpu", 0x000C) -> "TriggerCmdReqQueue").
// Returns nullptr if the service or command ID is unknown.
const char* lookup_ctr_ipc_command(std::string_view service, uint16_t cmd_id);

} // namespace armgame::data

#pragma once

#include "binaryninjaapi.h"

namespace armgame::platform {

void register_ctr_platforms(BinaryNinja::Ref<BinaryNinja::Architecture> arm6,
                            BinaryNinja::Ref<BinaryNinja::Architecture> thumb6);

} // namespace armgame::platform

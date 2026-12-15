#pragma once

#include "binaryninjaapi.h"

namespace armgame::platform {

void register_gba_platforms(BinaryNinja::Ref<BinaryNinja::Architecture> arm4,
                            BinaryNinja::Ref<BinaryNinja::Architecture> thumb4);

} // namespace armgame::platform

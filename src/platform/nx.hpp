#pragma once

#include "binaryninjaapi.h"

namespace armgame::platform {

void register_nx_platforms(BinaryNinja::Ref<BinaryNinja::Architecture> arm64,
                           BinaryNinja::Ref<BinaryNinja::Architecture> arm32,
                           BinaryNinja::Ref<BinaryNinja::Architecture> thumb32);

} // namespace armgame::platform

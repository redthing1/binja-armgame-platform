#pragma once

#include <string>
#include <utility>
#include <vector>

#include "binaryninjaapi.h"

namespace armgame::platform {

void adjust_clang_target(BinaryNinja::Ref<BinaryNinja::TypeParser> parser,
                         std::vector<std::string>& arguments, const std::string& triple);

} // namespace armgame::platform

#include "platform/clang_target.hpp"

namespace armgame::platform {

void adjust_clang_target(BinaryNinja::Ref<BinaryNinja::TypeParser> parser,
                         std::vector<std::string>& arguments, const std::string& triple) {
  if (!parser || parser->GetName() != "ClangTypeParser") return;
  bool replaced = false;
  for (size_t i = 0; i < arguments.size(); ++i) {
    if (arguments[i].rfind("--target=", 0) == 0) {
      arguments[i] = "--target=" + triple;
      replaced = true;
    } else if (arguments[i] == "-target" && i + 1 < arguments.size()) {
      arguments[i + 1] = triple;
      replaced = true;
    }
  }
  if (!replaced) {
    arguments.push_back("--target=" + triple);
  }
}

} // namespace armgame::platform

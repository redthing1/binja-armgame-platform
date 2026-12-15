#include <iostream>
#include <string>

#include "binaryninjaapi.h"
#include "test_harness.hpp"

extern "C" bool CorePluginInit();

TEST_CASE("stock armv7, thumb2, and aarch64 architectures are available") {
  REQUIRE(BinaryNinja::Architecture::GetByName("armv7") != nullptr);
  REQUIRE(BinaryNinja::Architecture::GetByName("thumb2") != nullptr);
  REQUIRE(BinaryNinja::Architecture::GetByName("aarch64") != nullptr);
}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "usage: armgame_platform_test <bundled-plugin-directory> [filter]\n";
    return 2;
  }
  BinaryNinja::SetBundledPluginDirectory(argv[1]);
  if (!BinaryNinja::InitPlugins(false) || !CorePluginInit()) {
    std::cerr << "failed to initialize Binary Ninja or ARM Game Platform\n";
    return 1;
  }
  std::string filter = (argc >= 3) ? argv[2] : "";
  const int rc = armgame::test::run_all(filter);
  BNShutdown();
  return rc;
}

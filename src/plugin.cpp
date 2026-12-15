#include "binaryninjaapi.h"

using namespace BinaryNinja;

namespace armgame {
void init_placeholder();
}

extern "C" {

BN_DECLARE_CORE_ABI_VERSION

BINARYNINJAPLUGIN void CorePluginDependencies() {
  AddRequiredPluginDependency("arch_armv7");
  AddRequiredPluginDependency("arch_arm64");
}

BINARYNINJAPLUGIN bool CorePluginInit() {
  auto armv7 = Architecture::GetByName("armv7");
  auto thumb2 = Architecture::GetByName("thumb2");
  auto arm64 = Architecture::GetByName("aarch64");
  if (!armv7 || !thumb2 || !arm64) {
    LogError("ARM Game Platform requires the ARMv7 and ARM64 architecture plugins.");
    return false;
  }
  armgame::init_placeholder();
  return true;
}

}

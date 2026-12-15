#include "abi/aapcs_eabi.hpp"
#include "arch/aarch64_hook.hpp"
#include "arch/arm32_arch.hpp"
#include "arch/armv7_hook.hpp"
#include "arch/isa_profile.hpp"
#include "arch/thumb1_arch.hpp"
#include "binaryninjaapi.h"

using namespace BinaryNinja;

extern "C" {

BN_DECLARE_CORE_ABI_VERSION

BINARYNINJAPLUGIN void CorePluginDependencies() {
  AddRequiredPluginDependency("arch_armv7");
  AddRequiredPluginDependency("arch_arm64");
}

BINARYNINJAPLUGIN bool CorePluginInit() {
  auto stockArm = Architecture::GetByName("armv7");
  auto stockThumb = Architecture::GetByName("thumb2");
  auto stockArm64 = Architecture::GetByName("aarch64");
  if (!stockArm || !stockThumb || !stockArm64) {
    LogError("ARM Game Platform requires the ARMv7 and ARM64 architecture plugins.");
    return false;
  }

  // Register minimal additive/bugfix hooks on stock armv7/thumb2 and aarch64.
  Architecture::Register(new armgame::Armv7BugfixHook(stockArm, false));
  Architecture::Register(new armgame::Armv7BugfixHook(stockThumb, true));
  Architecture::Register(new armgame::Aarch64TlsHook(stockArm64));

  for (armgame::IsaProfile profile :
       {armgame::IsaProfile::Armv4T, armgame::IsaProfile::Armv5TE, armgame::IsaProfile::Armv6KVfpv2}) {
    auto* arm = new armgame::ArmGameArchitecture(profile, stockArm);
    auto* thumb = new armgame::Thumb1Architecture(profile, stockThumb, arm);
    arm->set_thumb(thumb);
    Architecture::Register(arm);
    Architecture::Register(thumb);

    auto* armEabi = new armgame::abi::AapcsEabiConvention(arm);
    arm->RegisterCallingConvention(armEabi);
    arm->SetDefaultCallingConvention(armEabi);
    arm->SetCdeclCallingConvention(armEabi);

    auto* thumbEabi = new armgame::abi::AapcsEabiConvention(thumb);
    thumb->RegisterCallingConvention(thumbEabi);
    thumb->SetDefaultCallingConvention(thumbEabi);
    thumb->SetCdeclCallingConvention(thumbEabi);
  }

  return true;
}

}

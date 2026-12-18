#include "abi/aapcs64.hpp"
#include "abi/aapcs_eabi.hpp"
#include "abi/aapcs_vfp.hpp"
#include "abi/syscall_cc.hpp"
#include "analysis/arm_switch_workflow.hpp"
#include "analysis/gba_discover.hpp"
#include "analysis/ipc_annotate.hpp"
#include "analysis/lifted_rewrites.hpp"
#include "analysis/nds_discover.hpp"
#include "analysis/svc_wrappers.hpp"
#include "analysis/switch_helpers.hpp"
#include "arch/aarch64_hook.hpp"
#include "arch/arm32_arch.hpp"
#include "arch/armv7_hook.hpp"
#include "arch/isa_profile.hpp"
#include "arch/thumb1_arch.hpp"
#include "binaryninjaapi.h"
#include "loader/common.hpp"
#include "platform/ctr.hpp"
#include "platform/gba.hpp"
#include "platform/nds.hpp"
#include "platform/nx.hpp"
#include "platform/types.hpp"
#include "render/ctr_renderers.hpp"
#include "render/gba_nds_renderers.hpp"
#include "render/nx_renderers.hpp"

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

  auto hookedArm = Architecture::GetByName("armv7");
  auto hookedThumb = Architecture::GetByName("thumb2");
  auto hookedArm64 = Architecture::GetByName("aarch64");
  if (!hookedArm || !hookedThumb || !hookedArm64) {
    LogError("ARM Game Platform failed to retrieve hooked ARMv7/ARM64 architectures.");
    return false;
  }

  auto reg_cc = [](const Ref<Architecture>& arch, Ref<CallingConvention> cc) {
    arch->RegisterCallingConvention(cc);
    return cc;
  };

  reg_cc(hookedArm64, new armgame::abi::Aapcs64Convention(hookedArm64));
  reg_cc(hookedArm64, new armgame::abi::Nx64SvcCallingConvention(hookedArm64));
  reg_cc(hookedArm, new armgame::abi::Armv7VfpConvention(hookedArm));
  reg_cc(hookedArm, new armgame::abi::Nx32SvcCallingConvention(hookedArm));
  reg_cc(hookedThumb, new armgame::abi::Armv7VfpConvention(hookedThumb));
  reg_cc(hookedThumb, new armgame::abi::Nx32SvcCallingConvention(hookedThumb));

  for (armgame::IsaProfile profile :
       {armgame::IsaProfile::Armv4T, armgame::IsaProfile::Armv5TE, armgame::IsaProfile::Armv6KVfpv2}) {
    auto* arm = new armgame::ArmGameArchitecture(profile, stockArm);
    auto* thumb = new armgame::Thumb1Architecture(profile, stockThumb, arm);
    arm->set_thumb(thumb);
    Architecture::Register(arm);
    Architecture::Register(thumb);

    const bool vfpv2 = armgame::has_vfpv2(profile);
    Ref<CallingConvention> armEabi = reg_cc(arm, new armgame::abi::AapcsEabiConvention(arm, vfpv2));
    Ref<CallingConvention> thumbEabi = reg_cc(thumb, new armgame::abi::AapcsEabiConvention(thumb, vfpv2));

    if (vfpv2) {
      Ref<CallingConvention> armVfp = reg_cc(arm, new armgame::abi::AapcsVfpConvention(arm));
      arm->SetDefaultCallingConvention(armVfp);
      arm->SetCdeclCallingConvention(armVfp);

      Ref<CallingConvention> thumbVfp = reg_cc(thumb, new armgame::abi::AapcsVfpConvention(thumb));
      thumb->SetDefaultCallingConvention(thumbVfp);
      thumb->SetCdeclCallingConvention(thumbVfp);

      reg_cc(arm, new armgame::abi::CtrSvcCallingConvention(arm));
      reg_cc(thumb, new armgame::abi::CtrSvcCallingConvention(thumb));
    } else {
      arm->SetDefaultCallingConvention(armEabi);
      arm->SetCdeclCallingConvention(armEabi);
      thumb->SetDefaultCallingConvention(thumbEabi);
      thumb->SetCdeclCallingConvention(thumbEabi);

      if (profile == armgame::IsaProfile::Armv4T) {
        reg_cc(arm, new armgame::abi::SwiCallingConvention(arm, "gba-swi"));
        reg_cc(thumb, new armgame::abi::SwiCallingConvention(thumb, "gba-swi"));
        reg_cc(arm, new armgame::abi::SwiCallingConvention(arm, "nds7-swi"));
        reg_cc(thumb, new armgame::abi::SwiCallingConvention(thumb, "nds7-swi"));
      } else {
        reg_cc(arm, new armgame::abi::SwiCallingConvention(arm, "nds9-swi"));
        reg_cc(thumb, new armgame::abi::SwiCallingConvention(thumb, "nds9-swi"));
      }
    }
  }

  auto arm4 = Architecture::GetByName("arm-v4t");
  auto thumb4 = Architecture::GetByName("thumb-v4t");
  auto arm5 = Architecture::GetByName("arm-v5te");
  auto thumb5 = Architecture::GetByName("thumb-v5te");
  auto arm6 = Architecture::GetByName("arm-v6k-vfpv2");
  auto thumb6 = Architecture::GetByName("thumb-v6k-vfpv2");
  if (!arm4 || !thumb4 || !arm5 || !thumb5 || !arm6 || !thumb6) {
    LogError("ARM Game Platform failed to retrieve registered ARMv4T/v5TE/v6K architectures.");
    return false;
  }
  armgame::platform::register_gba_platforms(arm4, thumb4);
  armgame::platform::register_nds_platforms(arm5, thumb5, arm4, thumb4);
  armgame::platform::register_ctr_platforms(arm6, thumb6);
  armgame::platform::register_nx_platforms(hookedArm64, hookedArm, hookedThumb);

  armgame::render::register_ctr_renderers();
  armgame::render::register_nx_renderers();
  armgame::render::register_gba_nds_renderers();
  armgame::loader::register_armgame_loaders();

  auto baseModWf = Workflow::Get("core.module.metaAnalysis");
  if (!baseModWf) {
    LogError("ARM Game Platform could not find core.module.metaAnalysis workflow.");
    return false;
  }
  auto modWf = baseModWf->Clone("core.module.metaAnalysis");
  if (!armgame::platform::register_platform_type_activity(modWf) ||
      !armgame::analysis::register_switch_helpers_activity(modWf) ||
      !armgame::analysis::register_gba_discover_activity(modWf) ||
      !armgame::analysis::register_nds_discover_activity(modWf) ||
      !armgame::analysis::register_svc_wrappers_activity(modWf) ||
      !armgame::analysis::register_gba_tag_copies_activity(modWf) ||
      !armgame::analysis::register_ipc_annotate_activity(modWf) || !Workflow::RegisterWorkflow(modWf)) {
    LogError("ARM Game Platform failed to register module workflow.");
    return false;
  }

  auto baseFnWf = Workflow::Get("core.function.metaAnalysis");
  if (!baseFnWf) {
    LogError("ARM Game Platform could not find core.function.metaAnalysis workflow.");
    return false;
  }
  auto fnWf = baseFnWf->Clone("core.function.metaAnalysis");
  if (!armgame::analysis::register_lifted_rewrites_activity(fnWf) ||
      !armgame::analysis::register_arm_switch_workflow(fnWf) || !Workflow::RegisterWorkflow(fnWf)) {
    LogError("ARM Game Platform failed to register function workflow.");
    return false;
  }

  return true;
}

}

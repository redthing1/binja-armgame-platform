#include "platform/gba.hpp"

#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#include "platform/clang_target.hpp"
#include "platform/types.hpp"

namespace armgame::platform {

using namespace BinaryNinja;

namespace {

class GbaPlatform : public Platform {
 public:
  GbaPlatform(Architecture* arch, const std::string& name) : Platform(arch, name) {}

  void BinaryViewInit(BinaryView* view) override {
    define_gba_types(view);
    if (view && view->GetFile() && !view->GetFile()->IsBackedByDatabase()) {
      // Unpartitioned GBA ROMs interleave code and assets; disable blind Itanium RTTI
      // and pointer sweeps in favor of armgame's strict ARMv4T/Thumb-1 gbaDiscover pass.
      auto settings = Settings::Instance();
      settings->Set("analysis.rtti.rttiAnalysis", false, view);
      settings->Set("analysis.rtti.vftAnalysis", false, view);
      settings->Set("analysis.pointerSweep.autorun", false, view);
    }
  }

  void AdjustTypeParserInput(Ref<TypeParser> parser, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>&) override {
    adjust_clang_target(std::move(parser), arguments, "armv4t-none-eabi");
  }
};

void register_gba_syscalls(Ref<Architecture> arch, Ref<Platform> plat, Ref<CallingConvention> swiCc) {
  Ref<TypeLibrary> tl = new TypeLibrary(arch, "SYSCALLS");
  tl->AddPlatform(plat);

  auto v = Type::VoidType();
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto i16 = Type::IntegerType(2, true);
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto pvoid = Type::PointerType(4, v);
  auto pcvoid = Type::PointerType(4, Type::VoidType(), true);

  StructureBuilder divSb;
  divSb.AddMemberAtOffset(i32, "quot", 0);
  divSb.AddMemberAtOffset(i32, "rem", 4);
  divSb.AddMemberAtOffset(u32, "abs_quot", 8);
  divSb.SetWidth(12);
  auto divOut = Type::StructureType(divSb.Finalize());
  tl->AddNamedType(QualifiedName("BiosDivOut"), divOut);
  auto divOutRef = Type::NamedType(QualifiedName("BiosDivOut"), divOut);

  auto add = [&](uint32_t id, const char* name, Ref<Type> ret,
                 std::initializer_list<std::pair<const char*, Ref<Type>>> args, bool noreturn = false) {
    std::vector<FunctionParameter> params;
    for (const auto& [pname, ptype] : args) params.emplace_back(pname, ptype);
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), swiCc, params);
    tb.SetSystemCall(true, id);
    if (noreturn) tb.SetFunctionCanReturn(false);
    tl->AddNamedObject(QualifiedName(name), tb.Finalize());
  };

  // Authoritative GBATEK GBA BIOS SWI table (0x00 .. 0x2A)
  add(0x00, "BIOS_SoftReset", v, {}, true);
  add(0x01, "BIOS_RegisterRamReset", v, {{"flags", u32}});
  add(0x02, "BIOS_Halt", v, {});
  add(0x03, "BIOS_Stop", v, {});
  add(0x04, "BIOS_IntrWait", v, {{"discard", u32}, {"irq_flags", u32}});
  add(0x05, "BIOS_VBlankIntrWait", v, {});
  add(0x06, "BIOS_Div", divOutRef, {{"numerator", i32}, {"denominator", i32}});
  add(0x07, "BIOS_DivArm", divOutRef, {{"denominator", i32}, {"numerator", i32}});
  add(0x08, "BIOS_Sqrt", u16, {{"value", u32}});
  add(0x09, "BIOS_ArcTan", i16, {{"tan", i16}});
  add(0x0A, "BIOS_ArcTan2", u16, {{"x", i16}, {"y", i16}});
  add(0x0B, "BIOS_CpuSet", v, {{"src", pcvoid}, {"dst", pvoid}, {"mode", u32}});
  add(0x0C, "BIOS_CpuFastSet", v, {{"src", pcvoid}, {"dst", pvoid}, {"mode", u32}});
  add(0x0D, "BIOS_GetBiosChecksum", u32, {});
  add(0x0E, "BIOS_BgAffineSet", v, {{"src", pcvoid}, {"dst", pvoid}, {"count", u32}});
  add(0x0F, "BIOS_ObjAffineSet", v, {{"src", pcvoid}, {"dst", pvoid}, {"count", u32}, {"offset", u32}});
  add(0x10, "BIOS_BitUnPack", v, {{"src", pcvoid}, {"dst", pvoid}, {"info", pcvoid}});
  add(0x11, "BIOS_LZ77UnCompWram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x12, "BIOS_LZ77UnCompVram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x13, "BIOS_HuffUnComp", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x14, "BIOS_RLUnCompWram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x15, "BIOS_RLUnCompVram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x16, "BIOS_Diff8bitUnFilterWram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x17, "BIOS_Diff8bitUnFilterVram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x18, "BIOS_Diff16bitUnFilter", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x19, "BIOS_SoundBias", v, {{"level", u32}});
  add(0x1A, "BIOS_SoundDriverInit", v, {{"sound_area", pvoid}});
  add(0x1B, "BIOS_SoundDriverMode", v, {{"mode", u32}});
  add(0x1C, "BIOS_SoundDriverMain", v, {});
  add(0x1D, "BIOS_SoundDriverVSync", v, {});
  add(0x1E, "BIOS_SoundChannelClear", v, {});
  add(0x1F, "BIOS_MidiKey2Freq", u32, {{"wave_data", pcvoid}, {"mk", u8}, {"fp", u8}});
  add(0x20, "BIOS_SoundWhatever0", v, {});
  add(0x21, "BIOS_SoundWhatever1", v, {});
  add(0x22, "BIOS_SoundWhatever2", v, {});
  add(0x23, "BIOS_SoundWhatever3", v, {});
  add(0x24, "BIOS_SoundWhatever4", v, {});
  add(0x25, "BIOS_MultiBoot", i32, {{"param", pvoid}, {"transfer_mode", u32}});
  add(0x26, "BIOS_HardReset", v, {}, true);
  add(0x27, "BIOS_CustomHalt", v, {{"reserved0", u32}, {"reserved1", u32}, {"halt_cnt", u8}});
  add(0x28, "BIOS_SoundDriverVSyncOff", v, {});
  add(0x29, "BIOS_SoundDriverVSyncOn", v, {});
  add(0x2A, "BIOS_SoundGetJumpList", v, {{"dst", pvoid}});

  tl->Finalize();
  tl->Register();
}

} // namespace

void register_gba_platforms(Ref<Architecture> arm4, Ref<Architecture> thumb4) {
  auto armCc = arm4->GetDefaultCallingConvention();
  auto thumbCc = thumb4->GetDefaultCallingConvention();
  auto armSwi = arm4->GetCallingConventionByName("gba-swi");
  auto thumbSwi = thumb4->GetCallingConventionByName("gba-swi");

  auto* gbaArm = new GbaPlatform(arm4, "gba-arm");
  gbaArm->RegisterDefaultCallingConvention(armCc);
  gbaArm->RegisterCdeclCallingConvention(armCc);
  gbaArm->SetSystemCallConvention(armSwi);
  Platform::Register("gba", gbaArm);

  auto* gbaThumb = new GbaPlatform(thumb4, "gba-thumb");
  gbaThumb->RegisterDefaultCallingConvention(thumbCc);
  gbaThumb->RegisterCdeclCallingConvention(thumbCc);
  gbaThumb->SetSystemCallConvention(thumbSwi);
  Platform::Register("gba", gbaThumb);

  gbaArm->AddRelatedPlatform(thumb4, gbaThumb);
  gbaThumb->AddRelatedPlatform(arm4, gbaArm);

  register_gba_syscalls(arm4, gbaArm, armSwi);
  register_gba_syscalls(thumb4, gbaThumb, thumbSwi);
}

} // namespace armgame::platform

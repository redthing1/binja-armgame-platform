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

Ref<Type> const_ptr(size_t width, Ref<Type> pointee) {
  return Type::PointerType(width, TypeBuilder(std::move(pointee)).SetConst(true).Finalize());
}

void register_gba_syscalls(Ref<Architecture> arch, Ref<Platform> plat) {
  Ref<TypeLibrary> tl = new TypeLibrary(arch, "SYSCALLS");
  tl->AddPlatform(plat);

  auto v = Type::VoidType();
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto i16 = Type::IntegerType(2, true);
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto pvoid = Type::PointerType(4, v);
  auto pcvoid = const_ptr(4, v);

  auto add_struct = [&](const char* name, Ref<Type> st) {
    tl->AddNamedType(QualifiedName(name), st);
    return Type::NamedType(QualifiedName(name), std::move(st));
  };

  StructureBuilder bg_src;
  bg_src.AddMemberAtOffset(i32, "tex_x", 0x00);
  bg_src.AddMemberAtOffset(i32, "tex_y", 0x04);
  bg_src.AddMemberAtOffset(i16, "scr_x", 0x08);
  bg_src.AddMemberAtOffset(i16, "scr_y", 0x0A);
  bg_src.AddMemberAtOffset(i16, "sx", 0x0C);
  bg_src.AddMemberAtOffset(i16, "sy", 0x0E);
  bg_src.AddMemberAtOffset(u16, "alpha", 0x10);
  bg_src.SetWidth(0x14);
  auto pBgSrc = const_ptr(4, add_struct("GbaBgAffineSrc", Type::StructureType(bg_src.Finalize())));

  StructureBuilder bg_dst;
  bg_dst.AddMemberAtOffset(i16, "pa", 0x00);
  bg_dst.AddMemberAtOffset(i16, "pb", 0x02);
  bg_dst.AddMemberAtOffset(i16, "pc", 0x04);
  bg_dst.AddMemberAtOffset(i16, "pd", 0x06);
  bg_dst.AddMemberAtOffset(i32, "dx", 0x08);
  bg_dst.AddMemberAtOffset(i32, "dy", 0x0C);
  bg_dst.SetWidth(0x10);
  auto pBgDst = Type::PointerType(4, add_struct("GbaBgAffineDst", Type::StructureType(bg_dst.Finalize())));

  StructureBuilder obj_src;
  obj_src.AddMemberAtOffset(i16, "sx", 0x00);
  obj_src.AddMemberAtOffset(i16, "sy", 0x02);
  obj_src.AddMemberAtOffset(u16, "alpha", 0x04);
  obj_src.SetWidth(0x08);
  auto pObjSrc = const_ptr(4, add_struct("GbaObjAffineSrc", Type::StructureType(obj_src.Finalize())));

  StructureBuilder obj_dst;
  obj_dst.AddMemberAtOffset(i16, "pa", 0x00);
  obj_dst.AddMemberAtOffset(i16, "pb", 0x02);
  obj_dst.AddMemberAtOffset(i16, "pc", 0x04);
  obj_dst.AddMemberAtOffset(i16, "pd", 0x06);
  obj_dst.SetWidth(0x08);
  auto pObjDst = Type::PointerType(4, add_struct("GbaObjAffineDst", Type::StructureType(obj_dst.Finalize())));

  StructureBuilder unpack;
  unpack.AddMemberAtOffset(u16, "src_len", 0x00);
  unpack.AddMemberAtOffset(u8, "src_bit_width", 0x02);
  unpack.AddMemberAtOffset(u8, "dst_bit_width", 0x03);
  unpack.AddMemberAtOffset(u32, "data_offset_and_zero_flag", 0x04);
  unpack.SetWidth(0x08);
  auto pUnpack = const_ptr(4, add_struct("GbaBitUnPackParam", Type::StructureType(unpack.Finalize())));

  StructureBuilder mb;
  mb.AddMemberAtOffset(Type::ArrayType(u32, 5), "reserved1", 0x00);
  mb.AddMemberAtOffset(u8, "handshake_data", 0x14);
  mb.AddMemberAtOffset(u8, "padding", 0x15);
  mb.AddMemberAtOffset(u16, "handshake_timeout", 0x16);
  mb.AddMemberAtOffset(u8, "probe_count", 0x18);
  mb.AddMemberAtOffset(Type::ArrayType(u8, 3), "client_data", 0x19);
  mb.AddMemberAtOffset(u8, "palette_data", 0x1C);
  mb.AddMemberAtOffset(u8, "response_bit", 0x1D);
  mb.AddMemberAtOffset(u8, "client_bit", 0x1E);
  mb.AddMemberAtOffset(u8, "reserved2", 0x1F);
  mb.AddMemberAtOffset(pvoid, "boot_srcp", 0x20);
  mb.AddMemberAtOffset(pvoid, "boot_endp", 0x24);
  mb.AddMemberAtOffset(pvoid, "masterp", 0x28);
  mb.AddMemberAtOffset(Type::ArrayType(pvoid, 3), "reserved_slavep", 0x2C);
  mb.AddMemberAtOffset(Type::ArrayType(u32, 4), "system_work2", 0x38);
  mb.AddMemberAtOffset(u8, "sendflag", 0x48);
  mb.AddMemberAtOffset(u8, "probe_target_bit", 0x49);
  mb.AddMemberAtOffset(u8, "check_wait", 0x4A);
  mb.AddMemberAtOffset(u8, "server_type", 0x4B);
  mb.SetWidth(0x4C);
  auto pMbParam = Type::PointerType(4, add_struct("GbaMultiBootParam", Type::StructureType(mb.Finalize())));

  StructureBuilder divSb;
  divSb.AddMemberAtOffset(i32, "quot", 0);
  divSb.AddMemberAtOffset(i32, "rem", 4);
  divSb.AddMemberAtOffset(u32, "abs_quot", 8);
  divSb.SetWidth(12);
  auto divOutRef = add_struct("BiosDivOut", Type::StructureType(divSb.Finalize()));

  auto add = [&](uint32_t id, const char* name, Ref<Type> ret,
                 std::initializer_list<std::pair<const char*, Ref<Type>>> args, bool noreturn = false) {
    std::vector<FunctionParameter> params;
    for (const auto& [pname, ptype] : args) params.emplace_back(pname, ptype);
    // Leave CC unspecified (nullptr) matching stock BN SYSCALLS type libraries so
    // GetSystemCallType() applies cleanly to AAPCS wrappers without shifting args by 1.
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), nullptr, params);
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
  add(0x0E, "BIOS_BgAffineSet", v, {{"src", pBgSrc}, {"dst", pBgDst}, {"count", u32}});
  add(0x0F, "BIOS_ObjAffineSet", v, {{"src", pObjSrc}, {"dst", pObjDst}, {"count", u32}, {"offset", u32}});
  add(0x10, "BIOS_BitUnPack", v, {{"src", pcvoid}, {"dst", pvoid}, {"info", pUnpack}});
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
  add(0x25, "BIOS_MultiBoot", i32, {{"param", pMbParam}, {"transfer_mode", u32}});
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

  Ref<Platform> gbaArm = new GbaPlatform(arm4, "gba-arm");
  gbaArm->RegisterDefaultCallingConvention(armCc);
  gbaArm->RegisterCdeclCallingConvention(armCc);
  gbaArm->RegisterCallingConvention(armSwi);
  gbaArm->SetSystemCallConvention(armSwi);
  Platform::Register("gba", gbaArm);

  Ref<Platform> gbaThumb = new GbaPlatform(thumb4, "gba-thumb");
  gbaThumb->RegisterDefaultCallingConvention(thumbCc);
  gbaThumb->RegisterCdeclCallingConvention(thumbCc);
  gbaThumb->RegisterCallingConvention(thumbSwi);
  gbaThumb->SetSystemCallConvention(thumbSwi);
  Platform::Register("gba", gbaThumb);

  gbaArm->AddRelatedPlatform(thumb4, gbaThumb);
  gbaThumb->AddRelatedPlatform(arm4, gbaArm);

  register_gba_syscalls(arm4, gbaArm);
  register_gba_syscalls(thumb4, gbaThumb);
}

} // namespace armgame::platform

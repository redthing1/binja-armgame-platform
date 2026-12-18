#include "platform/nds.hpp"

#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

#include "platform/clang_target.hpp"
#include "platform/types.hpp"

namespace armgame::platform {

using namespace BinaryNinja;

namespace {

class NdsPlatform : public Platform {
  std::string m_triple;

 public:
  NdsPlatform(Architecture* arch, const std::string& name, std::string triple)
      : Platform(arch, name), m_triple(std::move(triple)) {}

  void BinaryViewInit(BinaryView* view) override { define_nds_types(view); }

  void AdjustTypeParserInput(Ref<TypeParser> parser, std::vector<std::string>& arguments,
                             std::vector<std::pair<std::string, std::string>>&) override {
    adjust_clang_target(std::move(parser), arguments, m_triple);
  }
};

Ref<Type> const_ptr(size_t width, Ref<Type> pointee) {
  return Type::PointerType(width, TypeBuilder(std::move(pointee)).SetConst(true).Finalize());
}

void register_nds_syscalls(Ref<Architecture> arch, Ref<Platform> plat, bool isArm9) {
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

  StructureBuilder unpack;
  unpack.AddMemberAtOffset(u16, "src_len", 0x00);
  unpack.AddMemberAtOffset(u8, "src_bit_width", 0x02);
  unpack.AddMemberAtOffset(u8, "dst_bit_width", 0x03);
  unpack.AddMemberAtOffset(u32, "data_offset_and_zero_flag", 0x04);
  unpack.SetWidth(0x08);
  auto unpackTy = Type::StructureType(unpack.Finalize());
  tl->AddNamedType(QualifiedName("NdsBitUnPackParam"), unpackTy);
  auto pUnpack = const_ptr(4, Type::NamedType(QualifiedName("NdsBitUnPackParam"), unpackTy));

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
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), nullptr, params);
    tb.SetSystemCall(true, id);
    if (noreturn) tb.SetFunctionCanReturn(false);
    tl->AddNamedObject(QualifiedName(name), tb.Finalize());
  };

  // Shared GBATEK NDS BIOS SWIs
  add(0x00, "BIOS_SoftReset", v, {}, true);
  add(0x03, "BIOS_WaitByLoop", v, {{"count", i32}});
  add(0x04, "BIOS_IntrWait", v, {{"discard", u32}, {"irq_flags", u32}});
  add(0x05, "BIOS_VBlankIntrWait", v, {});
  add(0x06, "BIOS_Halt", v, {});
  add(0x09, "BIOS_Div", divOutRef, {{"numerator", i32}, {"denominator", i32}});
  add(0x0B, "BIOS_CpuSet", v, {{"src", pcvoid}, {"dst", pvoid}, {"mode", u32}});
  add(0x0C, "BIOS_CpuFastSet", v, {{"src", pcvoid}, {"dst", pvoid}, {"mode", u32}});
  add(0x0D, "BIOS_Sqrt", u16, {{"value", u32}});
  add(0x0E, "BIOS_GetCRC16", u16, {{"initial", u16}, {"buf", pcvoid}, {"length", u32}});
  add(0x0F, "BIOS_IsDebugger", u32, {});
  add(0x10, "BIOS_BitUnPack", v, {{"src", pcvoid}, {"dst", pvoid}, {"info", pUnpack}});
  add(0x11, "BIOS_LZ77UnCompWram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x12, "BIOS_LZ77UnCompVram", i32,
      {{"src", pcvoid}, {"dst", pvoid}, {"param", pvoid}, {"callbacks", pcvoid}});
  add(0x13, "BIOS_HuffUnComp", i32,
      {{"src", pcvoid}, {"dst", pvoid}, {"param", pvoid}, {"callbacks", pcvoid}});
  add(0x14, "BIOS_RLUnCompWram", v, {{"src", pcvoid}, {"dst", pvoid}});
  add(0x15, "BIOS_RLUnCompVram", i32,
      {{"src", pcvoid}, {"dst", pvoid}, {"param", pvoid}, {"callbacks", pcvoid}});

  if (isArm9) {
    add(0x16, "BIOS_Diff8bitUnFilterWram", v, {{"src", pcvoid}, {"dst", pvoid}});
    add(0x18, "BIOS_Diff16bitUnFilter", v, {{"src", pcvoid}, {"dst", pvoid}});
    add(0x1F, "BIOS_CustomPost", v, {{"value", u32}});
  } else {
    add(0x07, "BIOS_Sleep", v, {});
    add(0x08, "BIOS_SoundBias", v, {{"level", u32}, {"delay", i32}});
    add(0x1A, "BIOS_GetSineTable", i16, {{"index", i32}});
    add(0x1B, "BIOS_GetPitchTable", u16, {{"index", i32}});
    add(0x1C, "BIOS_GetVolumeTable", u8, {{"index", i32}});
    add(0x1D, "BIOS_GetBootProcs", u32, {});
    add(0x1F, "BIOS_CustomHalt", v, {{"reserved0", u32}, {"reserved1", u32}, {"mode", u8}});
  }

  tl->Finalize();
  tl->Register();
}

} // namespace

void register_nds_platforms(Ref<Architecture> arm5, Ref<Architecture> thumb5,
                            Ref<Architecture> arm4, Ref<Architecture> thumb4) {
  // NDS ARM9 (ARMv5TE)
  auto arm9Cc = arm5->GetDefaultCallingConvention();
  auto thumb9Cc = thumb5->GetDefaultCallingConvention();
  auto arm9Swi = arm5->GetCallingConventionByName("nds9-swi");
  auto thumb9Swi = thumb5->GetCallingConventionByName("nds9-swi");

  Ref<Platform> nds9 = new NdsPlatform(arm5, "nds-arm9", "armv5te-none-eabi");
  nds9->RegisterDefaultCallingConvention(arm9Cc);
  nds9->RegisterCdeclCallingConvention(arm9Cc);
  nds9->RegisterCallingConvention(arm9Swi);
  nds9->SetSystemCallConvention(arm9Swi);
  Platform::Register("nds", nds9);

  Ref<Platform> nds9Thumb = new NdsPlatform(thumb5, "nds-arm9-thumb", "armv5te-none-eabi");
  nds9Thumb->RegisterDefaultCallingConvention(thumb9Cc);
  nds9Thumb->RegisterCdeclCallingConvention(thumb9Cc);
  nds9Thumb->RegisterCallingConvention(thumb9Swi);
  nds9Thumb->SetSystemCallConvention(thumb9Swi);
  Platform::Register("nds", nds9Thumb);

  nds9->AddRelatedPlatform(thumb5, nds9Thumb);
  nds9Thumb->AddRelatedPlatform(arm5, nds9);
  register_nds_syscalls(arm5, nds9, true);
  register_nds_syscalls(thumb5, nds9Thumb, true);

  // NDS ARM7 (ARMv4T)
  auto arm7Cc = arm4->GetDefaultCallingConvention();
  auto thumb7Cc = thumb4->GetDefaultCallingConvention();
  auto arm7Swi = arm4->GetCallingConventionByName("nds7-swi");
  auto thumb7Swi = thumb4->GetCallingConventionByName("nds7-swi");

  Ref<Platform> nds7 = new NdsPlatform(arm4, "nds-arm7", "armv4t-none-eabi");
  nds7->RegisterDefaultCallingConvention(arm7Cc);
  nds7->RegisterCdeclCallingConvention(arm7Cc);
  nds7->RegisterCallingConvention(arm7Swi);
  nds7->SetSystemCallConvention(arm7Swi);
  Platform::Register("nds", nds7);

  Ref<Platform> nds7Thumb = new NdsPlatform(thumb4, "nds-arm7-thumb", "armv4t-none-eabi");
  nds7Thumb->RegisterDefaultCallingConvention(thumb7Cc);
  nds7Thumb->RegisterCdeclCallingConvention(thumb7Cc);
  nds7Thumb->RegisterCallingConvention(thumb7Swi);
  nds7Thumb->SetSystemCallConvention(thumb7Swi);
  Platform::Register("nds", nds7Thumb);

  nds7->AddRelatedPlatform(thumb4, nds7Thumb);
  nds7Thumb->AddRelatedPlatform(arm4, nds7);
  register_nds_syscalls(arm4, nds7, false);
  register_nds_syscalls(thumb4, nds7Thumb, false);
}

} // namespace armgame::platform

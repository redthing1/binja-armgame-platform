#include "platform/types.hpp"

#include <string>

#include "analysis/metadata.hpp"

namespace armgame::platform {

using namespace BinaryNinja;

namespace {

void define_if_missing(BinaryView* view, const std::string& id, const std::string& name, Ref<Type> type) {
  if (!view || view->GetTypeById(id)) return;
  view->DefineType(id, QualifiedName(name), std::move(type));
}

void init_view_state(BinaryView* view) {
  armgame::analysis::ensure_context_generation(view);
  armgame::analysis::ensure_edit_notification(view);
}

} // namespace

void define_gba_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto i16 = Type::IntegerType(2, true);
  auto i32 = Type::IntegerType(4, true);
  auto ch = Type::IntegerType(1, true);

  StructureBuilder hdr;
  hdr.AddMemberAtOffset(u32, "entry_branch", 0x00);
  hdr.AddMemberAtOffset(Type::ArrayType(u8, 156), "nintendo_logo", 0x04);
  hdr.AddMemberAtOffset(Type::ArrayType(ch, 12), "game_title", 0xA0);
  hdr.AddMemberAtOffset(Type::ArrayType(ch, 4), "game_code", 0xAC);
  hdr.AddMemberAtOffset(Type::ArrayType(ch, 2), "maker_code", 0xB0);
  hdr.AddMemberAtOffset(u8, "fixed_96", 0xB2);
  hdr.AddMemberAtOffset(u8, "main_unit_code", 0xB3);
  hdr.AddMemberAtOffset(u8, "device_type", 0xB4);
  hdr.AddMemberAtOffset(Type::ArrayType(u8, 7), "reserved_b5", 0xB5);
  hdr.AddMemberAtOffset(u8, "software_version", 0xBC);
  hdr.AddMemberAtOffset(u8, "header_checksum", 0xBD);
  hdr.AddMemberAtOffset(u16, "reserved_be", 0xBE);
  hdr.SetWidth(0xC0);
  define_if_missing(view, "gba.GbaRomHeader", "GbaRomHeader", Type::StructureType(hdr.Finalize()));

  StructureBuilder bg_src;
  bg_src.AddMemberAtOffset(i32, "tex_x", 0x00);
  bg_src.AddMemberAtOffset(i32, "tex_y", 0x04);
  bg_src.AddMemberAtOffset(i16, "scr_x", 0x08);
  bg_src.AddMemberAtOffset(i16, "scr_y", 0x0A);
  bg_src.AddMemberAtOffset(i16, "sx", 0x0C);
  bg_src.AddMemberAtOffset(i16, "sy", 0x0E);
  bg_src.AddMemberAtOffset(u16, "alpha", 0x10);
  bg_src.SetWidth(0x14);
  define_if_missing(view, "gba.GbaBgAffineSrc", "GbaBgAffineSrc", Type::StructureType(bg_src.Finalize()));

  StructureBuilder bg_dst;
  bg_dst.AddMemberAtOffset(i16, "pa", 0x00);
  bg_dst.AddMemberAtOffset(i16, "pb", 0x02);
  bg_dst.AddMemberAtOffset(i16, "pc", 0x04);
  bg_dst.AddMemberAtOffset(i16, "pd", 0x06);
  bg_dst.AddMemberAtOffset(i32, "dx", 0x08);
  bg_dst.AddMemberAtOffset(i32, "dy", 0x0C);
  bg_dst.SetWidth(0x10);
  define_if_missing(view, "gba.GbaBgAffineDst", "GbaBgAffineDst", Type::StructureType(bg_dst.Finalize()));

  StructureBuilder unpack;
  unpack.AddMemberAtOffset(u16, "src_len", 0x00);
  unpack.AddMemberAtOffset(u8, "src_bit_width", 0x02);
  unpack.AddMemberAtOffset(u8, "dst_bit_width", 0x03);
  unpack.AddMemberAtOffset(u32, "data_offset_and_zero_flag", 0x04);
  unpack.SetWidth(0x08);
  define_if_missing(view, "gba.GbaBitUnPackParam", "GbaBitUnPackParam", Type::StructureType(unpack.Finalize()));
}

void define_nds_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto ptr = Type::PointerType(4, Type::VoidType());

  StructureBuilder unpack;
  unpack.AddMemberAtOffset(u16, "src_len", 0x00);
  unpack.AddMemberAtOffset(u8, "src_bit_width", 0x02);
  unpack.AddMemberAtOffset(u8, "dst_bit_width", 0x03);
  unpack.AddMemberAtOffset(u32, "data_offset_and_zero_flag", 0x04);
  unpack.SetWidth(0x08);
  define_if_missing(view, "nds.NdsBitUnPackParam", "NdsBitUnPackParam", Type::StructureType(unpack.Finalize()));

  StructureBuilder ovl;
  ovl.AddMemberAtOffset(u32, "overlay_id", 0x00);
  ovl.AddMemberAtOffset(ptr, "ram_address", 0x04);
  ovl.AddMemberAtOffset(u32, "ram_size", 0x08);
  ovl.AddMemberAtOffset(u32, "bss_size", 0x0C);
  ovl.AddMemberAtOffset(ptr, "static_init_start", 0x10);
  ovl.AddMemberAtOffset(ptr, "static_init_end", 0x14);
  ovl.AddMemberAtOffset(u32, "file_id", 0x18);
  ovl.AddMemberAtOffset(u32, "flags", 0x1C);
  ovl.SetWidth(0x20);
  define_if_missing(view, "nds.NdsOverlayEntry", "NdsOverlayEntry", Type::StructureType(ovl.Finalize()));
}

void define_ctr_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  auto u32 = Type::IntegerType(4, false);

  define_if_missing(view, "ctr.CtrIpcHeader", "CtrIpcHeader", u32);
  auto hdrRef = Type::NamedType(
      new NamedTypeReference(TypedefNamedTypeClass, "ctr.CtrIpcHeader", QualifiedName("CtrIpcHeader")));

  StructureBuilder cmdBuf;
  cmdBuf.AddMemberAtOffset(hdrRef, "header", 0x00);
  cmdBuf.AddMemberAtOffset(Type::ArrayType(u32, 63), "args", 0x04);
  cmdBuf.SetWidth(0x100);
  define_if_missing(view, "ctr.CtrIpcCommandBuf", "CtrIpcCommandBuf", Type::StructureType(cmdBuf.Finalize()));

  auto cmdBufRef = Type::NamedType(
      new NamedTypeReference(StructNamedTypeClass, "ctr.CtrIpcCommandBuf", QualifiedName("CtrIpcCommandBuf")));
  StructureBuilder tls;
  tls.AddMemberAtOffset(Type::ArrayType(u32, 0x20), "user_tls", 0x00);
  tls.AddMemberAtOffset(cmdBufRef, "ipc_cmd", 0x80);
  tls.AddMemberAtOffset(Type::ArrayType(u32, 0x20), "static_bufs", 0x180);
  tls.SetWidth(0x200);
  define_if_missing(view, "ctr.CtrThreadLocalRegion", "CtrThreadLocalRegion", Type::StructureType(tls.Finalize()));

  StructureBuilder memInfo;
  memInfo.AddMemberAtOffset(u32, "base_addr", 0x00);
  memInfo.AddMemberAtOffset(u32, "size", 0x04);
  memInfo.AddMemberAtOffset(u32, "perm", 0x08);
  memInfo.AddMemberAtOffset(u32, "state", 0x0C);
  memInfo.SetWidth(0x10);
  define_if_missing(view, "ctr.CtrMemoryInfo", "CtrMemoryInfo", Type::StructureType(memInfo.Finalize()));

  StructureBuilder pageInfo;
  pageInfo.AddMemberAtOffset(u32, "flags", 0x00);
  pageInfo.SetWidth(0x04);
  define_if_missing(view, "ctr.CtrPageInfo", "CtrPageInfo", Type::StructureType(pageInfo.Finalize()));
}

void define_nx64_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto ptr = Type::PointerType(8, Type::VoidType());

  define_if_missing(view, "nx.NxHipcHeader", "NxHipcHeader", u32);

  StructureBuilder cmifIn;
  cmifIn.AddMemberAtOffset(u32, "magic", 0x00);
  cmifIn.AddMemberAtOffset(u32, "version", 0x04);
  cmifIn.AddMemberAtOffset(u32, "cmd_id", 0x08);
  cmifIn.AddMemberAtOffset(u32, "token", 0x0C);
  cmifIn.SetWidth(0x10);
  define_if_missing(view, "nx.NxCmifInHeader", "NxCmifInHeader", Type::StructureType(cmifIn.Finalize()));

  StructureBuilder cmifOut;
  cmifOut.AddMemberAtOffset(u32, "magic", 0x00);
  cmifOut.AddMemberAtOffset(u32, "version", 0x04);
  cmifOut.AddMemberAtOffset(u32, "result", 0x08);
  cmifOut.AddMemberAtOffset(u32, "token", 0x0C);
  cmifOut.SetWidth(0x10);
  define_if_missing(view, "nx.NxCmifOutHeader", "NxCmifOutHeader", Type::StructureType(cmifOut.Finalize()));

  StructureBuilder tlr;
  tlr.AddMemberAtOffset(Type::ArrayType(u32, 0x40), "ipc_msg_buf", 0x00);
  tlr.AddMemberAtOffset(u16, "disable_counter", 0x100);
  tlr.AddMemberAtOffset(u16, "interrupt_flag", 0x102);
  tlr.AddMemberAtOffset(Type::ArrayType(u8, 0x7C), "reserved", 0x104);
  tlr.AddMemberAtOffset(Type::ArrayType(ptr, 10), "tls_slots", 0x180);
  tlr.AddMemberAtOffset(ptr, "locale_ptr", 0x1D0);
  tlr.AddMemberAtOffset(i64, "errno_val", 0x1D8);
  tlr.AddMemberAtOffset(Type::ArrayType(u8, 0x10), "thread_data", 0x1E0);
  tlr.AddMemberAtOffset(ptr, "eh_globals", 0x1F0);
  tlr.AddMemberAtOffset(ptr, "thread_ptr", 0x1F8);
  tlr.SetWidth(0x200);
  define_if_missing(view, "nx.NxThreadLocalRegion", "NxThreadLocalRegion", Type::StructureType(tlr.Finalize()));

  StructureBuilder memInfo;
  memInfo.AddMemberAtOffset(u64, "addr", 0x00);
  memInfo.AddMemberAtOffset(u64, "size", 0x08);
  memInfo.AddMemberAtOffset(u32, "type", 0x10);
  memInfo.AddMemberAtOffset(u32, "attr", 0x14);
  memInfo.AddMemberAtOffset(u32, "perm", 0x18);
  memInfo.AddMemberAtOffset(u32, "device_ref_count", 0x1C);
  memInfo.AddMemberAtOffset(u32, "ipc_ref_count", 0x20);
  memInfo.AddMemberAtOffset(u32, "padding", 0x24);
  memInfo.SetWidth(0x28);
  define_if_missing(view, "nx.NxMemoryInfo", "NxMemoryInfo", Type::StructureType(memInfo.Finalize()));
}

void define_nx32_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto u64 = Type::IntegerType(8, false);
  auto ptr = Type::PointerType(4, Type::VoidType());

  define_if_missing(view, "nx.NxHipcHeader", "NxHipcHeader", u32);

  StructureBuilder tlr;
  tlr.AddMemberAtOffset(Type::ArrayType(u32, 0x40), "ipc_msg_buf", 0x00);
  tlr.AddMemberAtOffset(u16, "disable_counter", 0x100);
  tlr.AddMemberAtOffset(u16, "interrupt_flag", 0x102);
  tlr.AddMemberAtOffset(Type::ArrayType(u8, 0x7C), "reserved", 0x104);
  tlr.AddMemberAtOffset(Type::ArrayType(ptr, 16), "tls_slots", 0x180);
  tlr.AddMemberAtOffset(ptr, "thread_ptr", 0x1FC);
  tlr.SetWidth(0x200);
  define_if_missing(view, "nx.NxThreadLocalRegion32", "NxThreadLocalRegion32", Type::StructureType(tlr.Finalize()));

  StructureBuilder memInfo;
  memInfo.AddMemberAtOffset(u64, "addr", 0x00);
  memInfo.AddMemberAtOffset(u64, "size", 0x08);
  memInfo.AddMemberAtOffset(u32, "type", 0x10);
  memInfo.AddMemberAtOffset(u32, "attr", 0x14);
  memInfo.AddMemberAtOffset(u32, "perm", 0x18);
  memInfo.AddMemberAtOffset(u32, "device_ref_count", 0x1C);
  memInfo.AddMemberAtOffset(u32, "ipc_ref_count", 0x20);
  memInfo.AddMemberAtOffset(u32, "padding", 0x24);
  memInfo.SetWidth(0x28);
  define_if_missing(view, "nx.NxMemoryInfo", "NxMemoryInfo", Type::StructureType(memInfo.Finalize()));
}

void define_platform_types_for_view(BinaryView* view) {
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!plat) return;
  const std::string name = plat->GetName();
  if (name == "gba-arm" || name == "gba-thumb") {
    define_gba_types(view);
  } else if (name == "nds-arm9" || name == "nds-arm9-thumb" || name == "nds-arm7" || name == "nds-arm7-thumb") {
    define_nds_types(view);
  } else if (name == "ctr-arm11" || name == "ctr-arm11-thumb") {
    define_ctr_types(view);
  } else if (name == "nx-aarch64") {
    define_nx64_types(view);
  } else if (name == "nx-aarch32" || name == "nx-aarch32-thumb") {
    define_nx32_types(view);
  }
}

bool register_platform_type_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  auto act = moduleWorkflow->RegisterActivity(
      R"({"name":"analysis.armgame.platformTypes","title":"Define ARM Game Platform Types","role":"action"})",
      [](Ref<AnalysisContext> ctx) {
        define_platform_types_for_view(ctx->GetBinaryView());
      });
  return act && moduleWorkflow->Insert("core.module.update", "analysis.armgame.platformTypes");
}

} // namespace armgame::platform

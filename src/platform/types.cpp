#include "platform/types.hpp"

#include <initializer_list>
#include <string>

#include "analysis/metadata.hpp"

namespace armgame::platform {

using namespace BinaryNinja;

namespace {

void define_if_missing(BinaryView* view, const std::string& id, const std::string& name, Ref<Type> type) {
  if (!view || view->GetTypeById(id)) return;
  view->DefineType(id, QualifiedName(name), std::move(type));
}

void import_syscalls_types(BinaryView* view, std::initializer_list<const char*> names) {
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!plat) return;
  auto libs = plat->GetTypeLibrariesByName("SYSCALLS");
  if (libs.empty() || !libs[0]) return;
  Ref<TypeLibrary> lib = libs[0];
  for (const char* name : names) {
    QualifiedName qn(name);
    if (!view->GetTypeByName(qn)) {
      view->ImportTypeLibraryType(lib, qn);
    }
  }
}

void init_view_state(BinaryView* view) {
  armgame::analysis::ensure_context_generation(view);
}

void define_nx_common_ipc_types(BinaryView* view) {
  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);

  define_if_missing(view, "nx.NxHipcHeader", "NxHipcHeader", u32);
  auto hdrRef = Type::NamedType(
      new NamedTypeReference(TypedefNamedTypeClass, "nx.NxHipcHeader", QualifiedName("NxHipcHeader")));

  StructureBuilder ipcBuf;
  ipcBuf.AddMemberAtOffset(hdrRef, "header", 0x00);
  ipcBuf.AddMemberAtOffset(Type::ArrayType(u32, 63), "data", 0x04);
  ipcBuf.SetWidth(0x100);
  define_if_missing(view, "nx.NxIpcMessageBuf", "NxIpcMessageBuf", Type::StructureType(ipcBuf.Finalize()));

  define_if_missing(view, "nx.NxHipcHeader1", "NxHipcHeader1", u32);
  define_if_missing(view, "nx.NxHipcSpecialHeader", "NxHipcSpecialHeader", u32);

  StructureBuilder cmifIn;
  cmifIn.AddMemberAtOffset(u32, "magic", 0x00);
  cmifIn.AddMemberAtOffset(u32, "version", 0x04);
  cmifIn.AddMemberAtOffset(u32, "cmd_id", 0x08);
  cmifIn.AddMemberAtOffset(u32, "token", 0x0C);
  cmifIn.SetWidth(0x10);
  define_if_missing(view, "nx.NxCmifInHeader", "NxCmifInHeader", Type::StructureType(cmifIn.Finalize()));

  Ref<Type> nxResRef = u32;
  if (view->GetTypeByName(QualifiedName("NxResult"))) {
    nxResRef = Type::NamedType(view, QualifiedName("NxResult"));
  }
  StructureBuilder cmifOut;
  cmifOut.AddMemberAtOffset(u32, "magic", 0x00);
  cmifOut.AddMemberAtOffset(u32, "version", 0x04);
  cmifOut.AddMemberAtOffset(nxResRef, "result", 0x08);
  cmifOut.AddMemberAtOffset(u32, "token", 0x0C);
  cmifOut.SetWidth(0x10);
  define_if_missing(view, "nx.NxCmifOutHeader", "NxCmifOutHeader", Type::StructureType(cmifOut.Finalize()));

  StructureBuilder domIn;
  domIn.AddMemberAtOffset(u8, "type", 0x00);
  domIn.AddMemberAtOffset(u8, "num_in_objects", 0x01);
  domIn.AddMemberAtOffset(u16, "data_size", 0x02);
  domIn.AddMemberAtOffset(u32, "object_id", 0x04);
  domIn.AddMemberAtOffset(u32, "padding", 0x08);
  domIn.AddMemberAtOffset(u32, "token", 0x0C);
  domIn.SetWidth(0x10);
  define_if_missing(view, "nx.NxCmifDomainInHeader", "NxCmifDomainInHeader", Type::StructureType(domIn.Finalize()));

  StructureBuilder domOut;
  domOut.AddMemberAtOffset(u32, "num_out_objects", 0x00);
  domOut.AddMemberAtOffset(Type::ArrayType(u32, 3), "padding", 0x04);
  domOut.SetWidth(0x10);
  define_if_missing(view, "nx.NxCmifDomainOutHeader", "NxCmifDomainOutHeader", Type::StructureType(domOut.Finalize()));
}

} // namespace

void define_gba_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  import_syscalls_types(view, {"BiosDivOut", "GbaBgAffineSrc", "GbaBgAffineDst",
                               "GbaObjAffineSrc", "GbaObjAffineDst", "GbaBitUnPackParam",
                               "GbaMultiBootParam"});

  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto ch = Type::IntegerType(1, true);

  define_if_missing(view, "gba.GbaIrqMask", "GbaIrqMask", u16);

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
}

void define_nds_types(BinaryView* view) {
  if (!view) return;
  init_view_state(view);
  import_syscalls_types(view, {"BiosDivOut", "NdsBitUnPackParam"});

  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto ch = Type::IntegerType(1, true);
  auto ptr = Type::PointerType(4, Type::VoidType());

  define_if_missing(view, "nds.NdsIrqMask", "NdsIrqMask", u32);
  define_if_missing(view, "nds.NdsGxPackedCmd", "NdsGxPackedCmd", u32);

  StructureBuilder hdr;
  hdr.AddMemberAtOffset(Type::ArrayType(ch, 12), "game_title", 0x00);
  hdr.AddMemberAtOffset(Type::ArrayType(ch, 4), "game_code", 0x0C);
  hdr.AddMemberAtOffset(Type::ArrayType(ch, 2), "maker_code", 0x10);
  hdr.AddMemberAtOffset(u8, "unit_code", 0x12);
  hdr.AddMemberAtOffset(u8, "encryption_seed", 0x13);
  hdr.AddMemberAtOffset(u8, "device_capacity", 0x14);
  hdr.AddMemberAtOffset(Type::ArrayType(u8, 7), "reserved_15", 0x15);
  hdr.AddMemberAtOffset(u8, "dsi_flags", 0x1C);
  hdr.AddMemberAtOffset(u8, "nds_region", 0x1D);
  hdr.AddMemberAtOffset(u8, "rom_version", 0x1E);
  hdr.AddMemberAtOffset(u8, "autostart", 0x1F);
  hdr.AddMemberAtOffset(u32, "arm9_rom_offset", 0x20);
  hdr.AddMemberAtOffset(ptr, "arm9_entry_address", 0x24);
  hdr.AddMemberAtOffset(ptr, "arm9_ram_address", 0x28);
  hdr.AddMemberAtOffset(u32, "arm9_size", 0x2C);
  hdr.AddMemberAtOffset(u32, "arm7_rom_offset", 0x30);
  hdr.AddMemberAtOffset(ptr, "arm7_entry_address", 0x34);
  hdr.AddMemberAtOffset(ptr, "arm7_ram_address", 0x38);
  hdr.AddMemberAtOffset(u32, "arm7_size", 0x3C);
  hdr.AddMemberAtOffset(u32, "fnt_offset", 0x40);
  hdr.AddMemberAtOffset(u32, "fnt_size", 0x44);
  hdr.AddMemberAtOffset(u32, "fat_offset", 0x48);
  hdr.AddMemberAtOffset(u32, "fat_size", 0x4C);
  hdr.AddMemberAtOffset(u32, "arm9_overlay_offset", 0x50);
  hdr.AddMemberAtOffset(u32, "arm9_overlay_size", 0x54);
  hdr.AddMemberAtOffset(u32, "arm7_overlay_offset", 0x58);
  hdr.AddMemberAtOffset(u32, "arm7_overlay_size", 0x5C);
  hdr.AddMemberAtOffset(u32, "port_40001a4_normal", 0x60);
  hdr.AddMemberAtOffset(u32, "port_40001a4_key1", 0x64);
  hdr.AddMemberAtOffset(u32, "icon_banner_offset", 0x68);
  hdr.AddMemberAtOffset(u16, "secure_area_crc", 0x6C);
  hdr.AddMemberAtOffset(u16, "secure_area_delay", 0x6E);
  hdr.AddMemberAtOffset(ptr, "arm9_autoload_hook", 0x70);
  hdr.AddMemberAtOffset(ptr, "arm7_autoload_hook", 0x74);
  hdr.AddMemberAtOffset(Type::ArrayType(u8, 8), "secure_area_disable", 0x78);
  hdr.AddMemberAtOffset(u32, "total_rom_size", 0x80);
  hdr.AddMemberAtOffset(u32, "rom_header_size", 0x84);
  hdr.AddMemberAtOffset(u32, "arm9_module_params_offset", 0x88);
  hdr.AddMemberAtOffset(u32, "arm7_module_params_offset", 0x8C);
  hdr.AddMemberAtOffset(Type::ArrayType(u8, 156), "nintendo_logo", 0xC0);
  hdr.AddMemberAtOffset(u16, "nintendo_logo_crc", 0x15C);
  hdr.AddMemberAtOffset(u16, "header_crc", 0x15E);
  hdr.SetWidth(0x160);
  define_if_missing(view, "nds.NdsRomHeader", "NdsRomHeader", Type::StructureType(hdr.Finalize()));

  StructureBuilder mp;
  mp.AddMemberAtOffset(ptr, "autoload_list_start", 0x00);
  mp.AddMemberAtOffset(ptr, "autoload_list_end", 0x04);
  mp.AddMemberAtOffset(ptr, "autoload_start", 0x08);
  mp.AddMemberAtOffset(ptr, "static_bss_start", 0x0C);
  mp.AddMemberAtOffset(ptr, "static_bss_end", 0x10);
  mp.AddMemberAtOffset(u32, "compressed_static_end", 0x14);
  mp.AddMemberAtOffset(u32, "sdk_version_id", 0x18);
  mp.AddMemberAtOffset(u32, "nitro_code_be", 0x1C);
  mp.AddMemberAtOffset(u32, "nitro_code_le", 0x20);
  mp.SetWidth(0x24);
  define_if_missing(view, "nds.NdsModuleParams", "NdsModuleParams", Type::StructureType(mp.Finalize()));

  StructureBuilder mp7;
  mp7.AddMemberAtOffset(ptr, "autoload_list_start", 0x00);
  mp7.AddMemberAtOffset(ptr, "autoload_list_end", 0x04);
  mp7.AddMemberAtOffset(ptr, "autoload_start", 0x08);
  mp7.AddMemberAtOffset(ptr, "static_bss_start", 0x0C);
  mp7.AddMemberAtOffset(ptr, "static_bss_end", 0x10);
  mp7.AddMemberAtOffset(u32, "compressed_static_end", 0x14);
  mp7.SetWidth(0x18);
  define_if_missing(view, "nds.NdsArm7ModuleParams", "NdsArm7ModuleParams", Type::StructureType(mp7.Finalize()));

  StructureBuilder dbi;
  dbi.AddMemberAtOffset(ptr, "ltd_autoload_list_start", 0x00);
  dbi.AddMemberAtOffset(ptr, "ltd_autoload_list_end", 0x04);
  dbi.AddMemberAtOffset(ptr, "ltd_autoload_start", 0x08);
  dbi.AddMemberAtOffset(u32, "compressed_static_end", 0x0C);
  dbi.AddMemberAtOffset(u32, "twl_code_be", 0x10);
  dbi.AddMemberAtOffset(u32, "twl_code_le", 0x14);
  dbi.SetWidth(0x18);
  define_if_missing(view, "nds.NdsDsiBuildInfo", "NdsDsiBuildInfo", Type::StructureType(dbi.Finalize()));

  StructureBuilder al;
  al.AddMemberAtOffset(ptr, "vma", 0x00);
  al.AddMemberAtOffset(u32, "size", 0x04);
  al.AddMemberAtOffset(u32, "bss_size", 0x08);
  al.SetWidth(0x0C);
  define_if_missing(view, "nds.NdsAutoloadEntry", "NdsAutoloadEntry", Type::StructureType(al.Finalize()));

  StructureBuilder al16;
  al16.AddMemberAtOffset(ptr, "vma", 0x00);
  al16.AddMemberAtOffset(u32, "size", 0x04);
  al16.AddMemberAtOffset(ptr, "static_init_table", 0x08);
  al16.AddMemberAtOffset(u32, "bss_size", 0x0C);
  al16.SetWidth(0x10);
  define_if_missing(view, "nds.NdsTwlAutoloadEntry", "NdsTwlAutoloadEntry", Type::StructureType(al16.Finalize()));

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
  import_syscalls_types(view, {"CtrResult", "CtrHandle"});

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
  import_syscalls_types(view, {"NxResult", "NxHandle"});

  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto ptr = Type::PointerType(8, Type::VoidType());

  define_nx_common_ipc_types(view);
  auto ipcBufRef = Type::NamedType(
      new NamedTypeReference(StructNamedTypeClass, "nx.NxIpcMessageBuf", QualifiedName("NxIpcMessageBuf")));

  StructureBuilder tlr;
  tlr.AddMemberAtOffset(ipcBufRef, "ipc_msg_buf", 0x00);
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
  import_syscalls_types(view, {"NxResult", "NxHandle"});

  auto u8 = Type::IntegerType(1, false);
  auto u16 = Type::IntegerType(2, false);
  auto u32 = Type::IntegerType(4, false);
  auto u64 = Type::IntegerType(8, false);
  auto ptr = Type::PointerType(4, Type::VoidType());

  define_nx_common_ipc_types(view);
  auto ipcBufRef = Type::NamedType(
      new NamedTypeReference(StructNamedTypeClass, "nx.NxIpcMessageBuf", QualifiedName("NxIpcMessageBuf")));

  StructureBuilder tlr;
  tlr.AddMemberAtOffset(ipcBufRef, "ipc_msg_buf", 0x00);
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
        auto view = ctx->GetBinaryView();
        define_platform_types_for_view(view);
        if (view && armgame::analysis::is_armgame_platform(view->GetDefaultPlatform())) {
          armgame::analysis::ensure_edit_notification(view);
        }
      });
  return act && moduleWorkflow->Insert("core.module.update", "analysis.armgame.platformTypes");
}

} // namespace armgame::platform

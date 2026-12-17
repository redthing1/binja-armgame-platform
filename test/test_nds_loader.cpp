#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "loader/decompress.hpp"
#include "loader/gba_format.hpp"
#include "loader/nds_format.hpp"
#include "util.hpp"

namespace {

using namespace BinaryNinja;
using namespace armgame;
using namespace armgame::loader;
using namespace armgame::test;

// Build a valid synthetic NDS/DSi ROM with ARM9 + ARM7 + BuildInfo + 16B autoloads + FAT + 2 overlays!
std::vector<uint8_t> build_synthetic_nds_rom(bool dsi = false) {
  std::vector<uint8_t> rom(0xA000, 0);
  std::memcpy(rom.data() + 0x00, "TESTNDS\0\0\0\0\0", 12);
  std::memcpy(rom.data() + 0x0C, "NTRJ", 4);
  std::memcpy(rom.data() + 0x10, "01", 2);
  rom[0x12] = dsi ? 0x02 : 0x00; // DSi hybrid vs NTR

  // ARM9 binary @ ROM 0x4000, RAM 0x02000000, entry 0x02000000, size 0x400
  wr_u32_le(rom.data() + 0x20, 0x4000);
  wr_u32_le(rom.data() + 0x24, 0x02000000);
  wr_u32_le(rom.data() + 0x28, 0x02000000);
  wr_u32_le(rom.data() + 0x2C, 0x0400);

  // ARM7 binary @ ROM 0x5000, RAM 0x027E0000 (proves ARM7 0x027E0000 is executable RAM, NOT DTCM!), size 0x200
  wr_u32_le(rom.data() + 0x30, 0x5000);
  wr_u32_le(rom.data() + 0x34, 0x027E0000);
  wr_u32_le(rom.data() + 0x38, 0x027E0000);
  wr_u32_le(rom.data() + 0x3C, 0x0200);

  // FAT @ 0x6000 (2 files: file 0 -> 0x7000..0x7100, file 1 -> 0x7200..0x7300)
  wr_u32_le(rom.data() + 0x48, 0x6000);
  wr_u32_le(rom.data() + 0x4C, 16);
  wr_u32_le(rom.data() + 0x6000, 0x7000);
  wr_u32_le(rom.data() + 0x6004, 0x7100);
  wr_u32_le(rom.data() + 0x6008, 0x7200);
  wr_u32_le(rom.data() + 0x600C, 0x7300);

  // ARM9 Overlay Table @ 0x6100 (2 overlapping overlays at slot 0x02080000, file_ids 0 and 1!)
  wr_u32_le(rom.data() + 0x50, 0x6100);
  wr_u32_le(rom.data() + 0x54, 64);
  for (uint32_t i = 0; i < 2; ++i) {
    uint8_t* ep = rom.data() + 0x6100 + i * 32U;
    wr_u32_le(ep + 0x00, i);               // overlay_id
    wr_u32_le(ep + 0x04, 0x02080000);      // ram_address (shared slot!)
    wr_u32_le(ep + 0x08, 0x100);           // ram_size
    wr_u32_le(ep + 0x0C, 0x40);            // bss_size
    wr_u32_le(ep + 0x10, 0x02080080);      // sinit_start
    wr_u32_le(ep + 0x14, 0x02080084);      // sinit_end (1 ctor)
    wr_u32_le(ep + 0x18, i);               // file_id
    wr_u32_le(ep + 0x1C, 0x00000100);      // flags (uncompressed)
  }

  // ARM9 BuildInfo offset in header @ 0x88 -> relative offset 0x100 inside ARM9!
  wr_u32_le(rom.data() + 0x88, 0x100);

  if (dsi) {
    // Configure DSi MBK1..8: Bank A (ARM9, 256K @ 0x03000000..0x03040000), Bank B (ARM9, 256K @ 0x03020000..0x03060000)
    // Bank A priority should carve out 0x03020000..0x03040000 from Bank B!
    wr_u32_le(rom.data() + 0x180, 0x80808080U); // MBK1: all 4 Bank A slots enabled for ARM9 (master=0)
    wr_u32_le(rom.data() + 0x184, 0x80808080U); // MBK2: Bank B slots 0..3 ARM9
    wr_u32_le(rom.data() + 0x188, 0x80808080U); // MBK3: Bank B slots 4..7 ARM9
    // MBK6 (ARM9 Bank A): start=0x03000000 ((0<<4)), size=3 (256K -> 3<<12), end=0x03040000 ((4<<20))
    wr_u32_le(rom.data() + 0x194, (4U << 20) | (3U << 12) | (0U << 4));
    // MBK7 (ARM9 Bank B): start=0x03020000 ((4<<3)), size=3 (256K -> 3<<12), end=0x03060000 ((12<<19))
    wr_u32_le(rom.data() + 0x198, (12U << 19) | (3U << 12) | (4U << 3));
  }

  // Logo & Header CRC16-MODBUS
  const uint16_t lcrc = crc16_modbus(rom.data() + 0x0C0, 156);
  wr_u16_le(rom.data() + 0x15C, lcrc);
  const uint16_t hcrc = crc16_modbus(rom.data() + 0x000, 0x15E);
  wr_u16_le(rom.data() + 0x15E, hcrc);

  // ARM9 entry @ 0x02000000 (ROM 0x4000):
  //   sets OS_IRQ_VECTOR (0x027E3FFC) = 0x02000060 (OS_IrqHandler)
  //   writes NdsIrqMask (IRQ_VBLANK | IRQ_IPC_RECV = 0x40001) to IE (0x04000210)
  //   writes packed GXFIFO cmd (0x00001511 = MTX_PUSH + MTX_IDENTITY) to GXFIFO (0x04000400)
  put32(rom, 0x4000, {
      0xE59F0028, // ldr r0, [pc, #0x28] -> 0x30: 0x027E3FFC
      0xE59F1028, // ldr r1, [pc, #0x28] -> 0x34: 0x02000060
      0xE5801000, // str r1, [r0]
      0xE59F0024, // ldr r0, [pc, #0x24] -> 0x38: 0x04000210 (IE)
      0xE59F1024, // ldr r1, [pc, #0x24] -> 0x3C: 0x00040001
      0xE5801000, // str r1, [r0]
      0xE59F0020, // ldr r0, [pc, #0x20] -> 0x40: 0x04000400 (GXFIFO)
      0xE59F1020, // ldr r1, [pc, #0x20] -> 0x44: 0x00001511
      0xE5801000, // str r1, [r0]
      0xE12FFF1E, // bx lr
  });
  put32(rom, 0x4030, {0x027E3FFC, 0x02000060, 0x04000210, 0x00040001, 0x04000400, 0x00001511});

  // OS_IrqHandler @ 0x02000060 (ROM 0x4060): bx lr
  put32(rom, 0x4060, {0xE12FFF1E});

  // ARM9 BuildInfo @ +0x100 (ROM 0x4100): 1 autoload block (ITCM @ 0x01FF8000, 16B entry format!)
  //   autoload_blocks @ +0x140 (0x10 bytes), autoload_list @ +0x150..+0x160 (16 bytes -> exact sum!)
  put32(rom, 0x4100, {
      0x02000150, // autoload_list_start
      0x02000160, // autoload_list_end (16 bytes = 1 × 16-byte entry!)
      0x02000140, // autoload_start
      0x02000400, // static_bss_start
      0x02000500, // static_bss_end
      0x00000000, // compressed_static_end (uncompressed)
      0x05020000, // sdk_version_id
      0xDEC00621, // nitro_code_be
      0x2106C0DE, // nitro_code_le
  });
  // ITCM autoload block payload @ +0x140 (16 bytes): [0..7] = ctor fn `mov r0,#3; bx lr`; [8..15] = NULL-terminated ctor_table
  put32(rom, 0x4140, {0xE3A00003, 0xE12FFF1E, 0x01FF8000, 0x00000000});
  // 16-byte autoload entry @ +0x150: {vma=0x01FF8000, size=16, ctor_table=0x01FF8008, bss=0x20}
  put32(rom, 0x4150, {0x01FF8000, 0x10, 0x01FF8008, 0x20});

  // ARM7 entry @ 0x027E0000 (ROM 0x5000): `mov r0, #9; bx lr`
  put32(rom, 0x5000, {0xE3A00009, 0xE12FFF1E});

  // Overlay 0 payload @ ROM 0x7000 (RAM 0x02080000): ctor @ +0x00, sinit table @ +0x80 -> 0x02080000
  put32(rom, 0x7000, {0xE3A00055, 0xE12FFF1E});
  put32(rom, 0x7080, {0x02080000});

  // Overlay 1 payload @ ROM 0x7200 (RAM 0x02080000): ctor @ +0x00, sinit table @ +0x80 -> 0x02080000
  put32(rom, 0x7200, {0xE3A00066, 0xE12FFF1E});
  put32(rom, 0x7280, {0x02080000});

  return rom;
}

TEST_CASE("NDS/DSi loaders parse 16B autoloads, DSi MBK NWRAM, overlays, OS_IrqHandler, and NdsIrqMask/NdsGxPackedCmd") {
  // 1. Test DSi MBK1..9 NWRAM priority math (Bank A > Bank B).
  auto dsi_rom = build_synthetic_nds_rom(true);
  NdsRomHeader dh;
  REQUIRE(parse_nds_header(dsi_rom.data(), dsi_rom.size(), dsi_rom.size(), dh));
  REQUIRE(dh.is_dsi);
  auto nw = compute_dsi_nwram_windows(dh, true);
  REQUIRE(nw.size() == 2);
  CHECK_MSG(nw[0].bank == 'A' && nw[0].start == 0x03000000U && nw[0].size == 0x40000U,
            "expected Bank A 0x03000000..0x03040000");
  CHECK_MSG(nw[1].bank == 'B' && nw[1].start == 0x03040000U && nw[1].size == 0x20000U,
            "expected Bank B carved to 0x03040000..0x03060000 by Bank A priority");

  // 2. Test overlay selector ("auto", "none", "1", "auto+1").
  auto ovls = parse_nds_overlays(dsi_rom.data() + 0x6100, 64, dsi_rom.data() + 0x6000, 16, dsi_rom.size());
  REQUIRE(ovls.size() == 2);
  auto sel_auto = select_nds_overlays(ovls, "auto");
  REQUIRE(sel_auto.size() == 1 && sel_auto[0] == 0);
  auto sel_none = select_nds_overlays(ovls, "none");
  REQUIRE(sel_none.empty());
  auto sel_one = select_nds_overlays(ovls, "auto+1");
  REQUIRE(sel_one.size() == 1 && sel_one[0] == 1);
  // Overflowing 32-bit ram_size + bss_size must still detect overlap in 64-bit!
  std::vector<NdsOverlayEntry> huge_ovls(2);
  huge_ovls[0].overlay_id = 0; huge_ovls[0].ram_address = 0x02080000U; huge_ovls[0].ram_size = 0x80000000U;
  huge_ovls[0].bss_size = 0x80000000U; huge_ovls[0].rom_start = 0; huge_ovls[0].rom_end = 0x10;
  huge_ovls[1].overlay_id = 1; huge_ovls[1].ram_address = 0x02080000U; huge_ovls[1].ram_size = 0x100U;
  huge_ovls[1].rom_start = 0x10; huge_ovls[1].rom_end = 0x20;
  auto sel_huge = select_nds_overlays(huge_ovls, "auto");
  CHECK_MSG(sel_huge.size() == 1 && sel_huge[0] == 0, "64-bit total_mem_size overlap must not wrap to 0");

  // 3. Open NDS ARM9 view on synthetic DSi ROM.
  auto arm9_type = BinaryViewType::GetByName("NDS ARM9");
  auto arm7_type = BinaryViewType::GetByName("NDS ARM7");
  REQUIRE(arm9_type && arm7_type);

  auto raw = new BinaryData(new FileMetadata(), dsi_rom.data(), dsi_rom.size());
  REQUIRE(arm9_type->IsTypeValidForData(raw));
  auto bv9 = arm9_type->Create(raw);
  REQUIRE(bv9 && bv9->Init());
  bv9->UpdateAnalysisAndWait();

  CHECK_MSG(bv9->GetDefaultPlatform()->GetName() == "nds-arm9", "expected nds-arm9");
  CHECK_MSG(bv9->GetSectionByName(".itcm") != nullptr, "expected .itcm autoload section");
  CHECK_MSG(bv9->GetSectionByName(".ovl_0") != nullptr, "expected auto-selected .ovl_0 section");
  CHECK_MSG(bv9->GetSectionByName(".io.dsi") != nullptr, "expected DSi .io.dsi section");
  CHECK_MSG(bv9->GetSectionByName(".nwram_A") != nullptr, "expected DSi .nwram_A section");
  // Verify all section names in DSi ARM9 view are unique (no duplicate `.ram` sections around DTCM).
  {
    std::vector<std::string> sec_names;
    for (const auto& s : bv9->GetSections()) sec_names.push_back(s->GetName());
    std::sort(sec_names.begin(), sec_names.end());
    CHECK_MSG(std::adjacent_find(sec_names.begin(), sec_names.end()) == sec_names.end(),
              "duplicate section name found in NDS/DSi ARM9 view");
  }

  auto p9 = Platform::GetByName("nds-arm9");
  // ITCM 16B autoload ctor table walked -> function @ 0x01FF8000 seeded!
  CHECK_MSG(bv9->GetAnalysisFunction(p9, 0x01FF8000ULL) != nullptr, "expected 16B autoload ctor @ ITCM");
  // Overlay 0 .sinit -> function @ 0x02080000 seeded!
  CHECK_MSG(bv9->GetAnalysisFunction(p9, 0x02080000ULL) != nullptr, "expected ovl0 .sinit ctor");
  // ndsDiscover -> OS_IrqHandler discovered at 0x02000060!
  auto irq_sym = bv9->GetSymbolByAddress(0x02000060ULL);
  CHECK_MSG(irq_sym && irq_sym->GetShortName() == "OS_IrqHandler", "expected OS_IrqHandler discovered");

  // NdsIrqMask & NdsGxPackedCmd HLIL ConstantRenderers fired on IE & GXFIFO writes!
  auto start9 = bv9->GetAnalysisFunction(p9, 0x02000000ULL);
  REQUIRE(start9 != nullptr);
  const std::string h9 = dump_hlil(start9);
  CHECK_MSG(h9.find("IRQ_VBLANK") != std::string::npos && h9.find("IRQ_IPC_RECV") != std::string::npos,
            "expected NdsIrqMask render in ARM9 entry, got:\n" << h9);
  CHECK_MSG(h9.find("GX_PACK(MTX_PUSH, MTX_IDENTITY") != std::string::npos,
            "expected NdsGxPackedCmd render in ARM9 entry, got:\n" << h9);

  // 4. Open NDS ARM7 view: 0x027E0000 must be executable Main RAM (NEVER DTCM!).
  auto raw7 = new BinaryData(new FileMetadata(), dsi_rom.data(), dsi_rom.size());
  auto bv7 = arm7_type->Create(raw7);
  REQUIRE(bv7 && bv7->Init());
  bv7->UpdateAnalysisAndWait();
  CHECK_MSG(bv7->GetDefaultPlatform()->GetName() == "nds-arm7", "expected nds-arm7");
  CHECK_MSG(bv7->IsOffsetExecutable(0x027E0000ULL), "ARM7 0x027E0000 must be executable Main RAM");
  CHECK_MSG(bv7->GetSectionByName(".dtcm") == nullptr, "ARM7 must not have DTCM");

  // 5. .bndb save & reopen preserves MemoryMap autoloads & overlays!
  const std::string tmp_path =
      (std::filesystem::temp_directory_path() / "armgame_test_nds_loader.bndb").string();
  std::filesystem::remove(tmp_path);
  REQUIRE(bv9->CreateDatabase(tmp_path));
  bv9->GetFile()->Close();
  auto r9 = Load(tmp_path, true);
  REQUIRE(r9 != nullptr);
  r9->UpdateAnalysisAndWait();
  uint8_t check_b[4]{};
  REQUIRE(r9->Read(check_b, 0x02080000ULL, 4) == 4);
  CHECK_MSG(rd_u32_le(check_b) == 0xE3A00055U, "reopened NDS .bndb lost overlay 0 bytes");
  r9->GetFile()->Close();
  std::filesystem::remove(tmp_path);
}

TEST_CASE("NDS BLZ-8 real compressed payload, BuildInfo offset disambiguation, ITCM OS_IRQTable, and stripped OS_CreateThread") {
  // 1. Real backward-LZ77 (BLZ-8) decompression of 24-byte "ABCD"*6 payload!
  //    Forward stream: {0x01, 0x70, 0x01, 0x70, 'A','B','C','D', 0x0C} + 8B footer (comp_size=17, init=8, extra=7)
  std::vector<uint8_t> blz = {0x01, 0x70, 0x01, 0x70, 'A', 'B', 'C', 'D', 0x0C};
  blz.resize(17, 0);
  wr_u32_le(blz.data() + 9, (8U << 24) | 17U);
  wr_u32_le(blz.data() + 13, 7U);
  auto dec = decompress_blz8(blz.data(), blz.size());
  REQUIRE(dec.has_value());
  CHECK_MSG(std::string(dec->begin(), dec->end()) == "ABCDABCDABCDABCDABCDABCD",
            "real BLZ-8 decompression mismatch");

  // 2. BuildInfo header offset >= 0x4000 works for BOTH file-absolute (hdr_off - rom_offset) and relative hdr_off!
  NdsRomHeader h;
  h.arm9.rom_offset = 0x4000;
  h.arm9.ram_address = 0x02000000;
  h.arm9.size = 0x5000;
  h.arm9_build_info_off = 0x4200; // Could be file-absolute (+0x200) OR relative (+0x4200)!
  std::vector<uint8_t> a9_abs(0x5000, 0);
  put32(a9_abs, 0x200, {0x02000400, 0x02000400, 0x02000400, 0x02004800, 0x02005000, 0, 0x04020000, 0xDEC00621, 0x2106C0DE});
  auto bi_abs = find_nds_build_info(h, true, a9_abs.data(), a9_abs.size(), nullptr, 0);
  REQUIRE(bi_abs.has_value());
  CHECK_MSG(bi_abs->struct_va == 0x02000200U, "expected file-absolute BuildInfo at 0x02000200");

  std::vector<uint8_t> a9_rel(0x5000, 0);
  put32(a9_rel, 0x4200, {0x02004400, 0x02004400, 0x02004400, 0x02004800, 0x02005000, 0, 0x04020000, 0xDEC00621, 0x2106C0DE});
  auto bi_rel = find_nds_build_info(h, true, a9_rel.data(), a9_rel.size(), nullptr, 0);
  REQUIRE(bi_rel.has_value());
  CHECK_MSG(bi_rel->struct_va == 0x02004200U, "expected relative BuildInfo at 0x02004200");

  // 3. Stage B ITCM OS_IrqHandler -> OS_IRQTable[22] via ITCM literal pool + stripped OS_CreateThread discovery!
  auto p9 = Platform::GetByName("nds-arm9");
  auto p9t = Platform::GetByName("nds-arm9-thumb");
  REQUIRE(p9 && p9t);
  std::vector<uint8_t> ram(0x1000, 0);
  // Entry @ 0x02000000:
  //   writes OS_IrqHandler (0x01FF8000 in ITCM!) to DTCM IRQ vector (0x027E3FFC)
  //   then calls stripped OS_CreateThread @ 0x02000200 with:
  //     r0 = tcb (0x02000800), r1 = thread_fn (0x02000301 Thumb!), r2 = 0, r3 = stack (0x02000C00),
  //     [sp] = stack_sz (0x400), [sp+4] = prio (16)
  put32(ram, 0x00, {
      0xE92D4000, // +0x00: push {lr}
      0xE24DD008, // +0x04: sub sp, sp, #8
      0xE59F0034, // +0x08: ldr r0, [0x44] = 0x027E3FFC
      0xE59F1034, // +0x0C: ldr r1, [0x48] = 0x01FF8000 (ITCM OS_IrqHandler)
      0xE5801000, // +0x10: str r1, [r0]
      0xE3A00B01, // +0x14: mov r0, #0x400 (stack_sz)
      0xE58D0000, // +0x18: str r0, [sp, #0]
      0xE3A00010, // +0x1C: mov r0, #16 (prio)
      0xE58D0004, // +0x20: str r0, [sp, #4]
      0xE59F0024, // +0x24: ldr r0, [0x50] = 0x02000800 (tcb)
      0xE59F1024, // +0x28: ldr r1, [0x54] = 0x02000301 (Thumb thread entry)
      0xE3A02000, // +0x2C: mov r2, #0
      0xE59F3020, // +0x30: ldr r3, [0x58] = 0x02000C00 (stack)
      0xEB000071, // +0x34: bl 0x02000200 (stripped OS_CreateThread: (0x200 - 0x3C)/4 = 0x71)
      0xE28DD008, // +0x38: add sp, sp, #8
      0xE8BD8000, // +0x3C: pop {pc}
      0xE1A00000, // +0x40: nop
      0x027E3FFC, // +0x44
      0x01FF8000, // +0x48
      0x00000000, // +0x4C
      0x02000800, // +0x50
      0x02000301, // +0x54
      0x02000C00, // +0x58
  });
  // Stripped OS_CreateThread @ 0x02000200: reads all 6 params (r0=tcb, r1=fn, r2=arg, r3=stack, [sp]=sz, [sp+4]=prio)
  put32(ram, 0x200, {0xE5801000, 0xE5802004, 0xE5803008, 0xE59DC000, 0xE580C00C, 0xE59DC004, 0xE580C010, 0xE12FFF1E});
  // Thumb thread entry @ 0x02000300: `push {lr}; movs r0, #1; pop {pc}`
  put16(ram, 0x300, {0xB500, 0x2001, 0xBD00});
  // ARM IRQ callbacks @ 0x02000340 and 0x02000350: `push {lr}; mov r0, #2; pop {pc}`
  put32(ram, 0x340, {0xE92D4000, 0xE3A00002, 0xE8BD8000, 0xE1A00000});
  put32(ram, 0x350, {0xE92D4000, 0xE3A00003, 0xE8BD8000});
  // OS_IRQTable[22] @ 0x02000400: 2 valid entries ([0]=VBlank, [1]=HBlank), rest 0
  put32(ram, 0x400, {0x02000340, 0x02000350});

  // ITCM @ 0x01FF8000: OS_IrqHandler loads OS_IRQTable address from ITCM literal pool @ 0x01FF8010!
  std::vector<uint8_t> itcm(0x40, 0);
  put32(itcm, 0x00, {0xE59F0008, 0xE5901000, 0xE12FFF11, 0xE12FFF1E, 0x02000400});

  auto v = make_view(p9, 0x02000000ULL, ram);
  v->AddAutoSection(".arm9.text", 0x02000000ULL, 0x400ULL, ReadOnlyCodeSectionSemantics);
  // Map writable data/stack/OS_IRQTable region (0x02000400..0x02001000) cleanly!
  auto mm = v->GetMemoryMap();
  REQUIRE(mm != nullptr);
  mm->RemoveMemoryRegion("main");
  mm->AddDataMemoryRegion("arm9.text", 0x02000000ULL, DataBuffer(ram.data(), 0x400U),
                          SegmentReadable | SegmentExecutable);
  mm->AddDataMemoryRegion("arm9.data", 0x02000400ULL, DataBuffer(ram.data() + 0x400U, 0xC00U),
                          SegmentReadable | SegmentWritable);
  mm->AddDataMemoryRegion("itcm", 0x01FF8000ULL, DataBuffer(itcm.data(), itcm.size()),
                          SegmentReadable | SegmentExecutable);
  v->AddAutoSegment(0x027E0000ULL, 0x4000ULL, 0, 0, SegmentReadable | SegmentWritable);
  v->AddFunctionForAnalysis(p9, 0x02000000ULL);
  v->UpdateAnalysisAndWait();

  CHECK_MSG(v->GetAnalysisFunction(p9, 0x02000340ULL) != nullptr,
            "expected OS_IRQTable[0] callback discovered via ITCM OS_IrqHandler literal pool");
  CHECK_MSG(v->GetAnalysisFunction(p9t, 0x02000300ULL) != nullptr,
            "expected Thumb thread entry discovered via structural stripped OS_CreateThread");
}

TEST_CASE("DSi split NWRAM bank uses unique section names and non-default loader.nds.overlay persists across .bndb reopen") {
  // 1. Place Bank A (64K @ 0x03020000..0x03030000) in the middle of Bank B (256K @ 0x03000000..0x03040000)
  //    so Bank B splits into two non-contiguous windows that must get distinct section names.
  auto split_rom = build_synthetic_nds_rom(true);
  // MBK6 (Bank A): start=0x03020000 (2<<4), size=1 (64K -> 1<<12), end=0x03030000 (3<<20)
  wr_u32_le(split_rom.data() + 0x194, (3U << 20) | (1U << 12) | (2U << 4));
  // MBK7 (Bank B): start=0x03000000 (0<<3), size=3 (256K -> 3<<12), end=0x03040000 (8<<19)
  wr_u32_le(split_rom.data() + 0x198, (8U << 19) | (3U << 12) | (0U << 3));

  DataBuffer rom_buf(split_rom.data(), split_rom.size());
  auto bv = Load(rom_buf, false, R"({"loader.nds.overlay":"1","analysis.linearSweep.autorun":false})");
  REQUIRE(bv != nullptr);
  CHECK_MSG(bv->GetTypeName() == "NDS ARM9", "expected NDS ARM9 default view, got " << bv->GetTypeName());

  // Both pieces of split Bank B must exist with distinct section names.
  CHECK_MSG(bv->GetSectionByName(".nwram_A") != nullptr, "expected .nwram_A");
  CHECK_MSG(bv->GetSectionByName(".nwram_B") != nullptr, "expected first split .nwram_B piece");
  CHECK_MSG(bv->GetSectionByName(".nwram_B.1") != nullptr, "expected second split .nwram_B.1 piece");
  {
    std::vector<std::string> names;
    for (const auto& s : bv->GetSections()) names.push_back(s->GetName());
    std::sort(names.begin(), names.end());
    CHECK_MSG(std::adjacent_find(names.begin(), names.end()) == names.end(),
              "split DSi NWRAM created duplicate section names");
  }

  // Non-default `loader.nds.overlay = "1"` must map `.ovl_1` (not `.ovl_0`) and survive `.bndb` reopen!
  CHECK_MSG(bv->GetSectionByName(".ovl_1") != nullptr, "expected .ovl_1 when loader.nds.overlay=1");
  CHECK_MSG(bv->GetSectionByName(".ovl_0") == nullptr, "unexpected .ovl_0 when loader.nds.overlay=1");

  const std::string tmp_path =
      (std::filesystem::temp_directory_path() / "armgame_test_nds_ovl_reopen.bndb").string();
  std::filesystem::remove(tmp_path);
  REQUIRE(bv->CreateDatabase(tmp_path));
  bv->GetFile()->Close();

  auto rbv = Load(tmp_path, true);
  REQUIRE(rbv != nullptr);
  CHECK_MSG(rbv->GetSectionByName(".ovl_1") != nullptr, "reopened NDS .bndb lost non-default .ovl_1");
  CHECK_MSG(rbv->GetSectionByName(".ovl_0") == nullptr, "reopened NDS .bndb reverted to default .ovl_0");
  CHECK_MSG(rbv->GetSectionByName(".nwram_B.1") != nullptr, "reopened NDS .bndb lost .nwram_B.1");
  rbv->GetFile()->Close();
  std::filesystem::remove(tmp_path);

  // 2. extract_nds_autoloads must unconditionally reject overlapping blocks_off (even on fallback passes).
  {
    std::vector<uint8_t> img(0x100, 0);
    // 12B autoload descriptor @ +0x40..0x4C: vma=0x01FF8000, size=0x20, bss=0
    wr_u32_le(img.data() + 0x40, 0x01FF8000U);
    wr_u32_le(img.data() + 0x44, 0x20U);
    wr_u32_le(img.data() + 0x48, 0U);
    // Case A: blocks_start inside [list_start, list_end) (+0x44)
    auto ov1 = extract_nds_autoloads(img, 0x02000000U, 0x02000040U, 0x0200004CU, 0x02000044U);
    CHECK_MSG(ov1.empty(), "extract_nds_autoloads must reject blocks_off inside [list_off, list_end_off)");
    // Case B: blocks_start before list (+0x30) with payload size 0x20 overrunning into +0x40..0x4C
    auto ov2 = extract_nds_autoloads(img, 0x02000000U, 0x02000040U, 0x0200004CU, 0x02000030U);
    CHECK_MSG(ov2.empty(), "extract_nds_autoloads must reject blocks_off < list_off overrunning list_off");
  }
}

} // namespace

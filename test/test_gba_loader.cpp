#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "loader/gba_format.hpp"
#include "util.hpp"

namespace {

using namespace BinaryNinja;
using namespace armgame;
using namespace armgame::loader;
using namespace armgame::test;

// Build a synthetic valid GBA ROM with blank-logo or real-CRC logo, valid complement checksum, and entry.
std::vector<uint8_t> build_synthetic_gba_rom(size_t total_size, bool multiboot = false) {
  std::vector<uint8_t> rom(std::max<size_t>(total_size, 0x200), 0);
  // Entry @ 0x00: `b +0xC0` -> imm24 = (0xC0 - 8) / 4 = 0x2E => 0xEA00002E
  put32(rom, 0x00, {0xEA00002E});
  // Title (12B @ 0xA0), Game Code (4B @ 0xAC), Maker Code (2B @ 0xB0), Fixed 0x96 (@ 0xB2)
  std::memcpy(rom.data() + 0xA0, "TESTGBA\0\0\0\0\0", 12);
  std::memcpy(rom.data() + 0xAC, "AGBE", 4);
  std::memcpy(rom.data() + 0xB0, "01", 2);
  rom[0xB2] = 0x96;
  rom[0xBC] = 1; // rev 1

  uint32_t sum = 0;
  for (size_t i = 0xA0; i <= 0xBC; ++i) sum += rom[i];
  rom[0xBD] = static_cast<uint8_t>((-(static_cast<int32_t>(sum) + 0x19)) & 0xFF);

  if (multiboot) {
    // Multiboot entry at 0xC0: `b 0x02000100` (delta = 0x38 => imm24 = 0x0E)
    put32(rom, 0xC0, {0xEA00000E});
    // Minimal ARM return at 0x100: `mov r0, #1; bx lr`
    put32(rom, 0x100, {0xE3A00001, 0xE12FFF1E});
  } else {
    // CRT0 at 0x080000C0:
    //   0x0C0: ldr r0, [pc, #0x14]   (0x0DC -> 0x04000200 REG_IE)
    //   0x0C4: mov r1, #0x05         (IRQ_VBLANK | IRQ_VCOUNT)
    //   0x0C8: strh r1, [r0]
    //   0x0CC: ldr r1, [pc, #0x0C]   (0x0E0 -> 0x08000101 Thumb AgbMain)
    //   0x0D0: mov lr, pc            (ARMv4T indirect call pattern!)
    //   0x0D4: bx  r1
    //   0x0D8: bx  lr
    //   0x0DC: .word 0x04000200
    //   0x0E0: .word 0x08000101
    put32(rom, 0xC0,
          {0xE59F0014, 0xE3A01005, 0xE1C010B0, 0xE59F100C, 0xE1A0E00F, 0xE12FFF11, 0xE12FFF1E,
           0x04000200, 0x08000101});
    // Thumb AgbMain @ 0x08000100: `push {lr}; movs r0, #7; pop {r1}; bx r1`
    put16(rom, 0x100, {0xB500, 0x2007, 0xBC02, 0x4708});
  }
  return rom;
}

TEST_CASE("GBA loader opens cart and multiboot ROMs, lowers ARMv4T mov lr,pc + bx, renders GbaIrqMask, and roundtrips bndb") {
  // 1. Reject 16 KiB GBA BIOS (7 consecutive ARM branches).
  std::vector<uint8_t> bios(0x4000, 0);
  put32(bios, 0, {0xEA000018, 0xEA000017, 0xEA000016, 0xEA000015, 0xEA000014, 0xEA000013, 0xEA000012});
  bios[0xB2] = 0x96;
  uint32_t bsum = 0;
  for (size_t i = 0xA0; i <= 0xBC; ++i) bsum += bios[i];
  bios[0xBD] = static_cast<uint8_t>((-(static_cast<int32_t>(bsum) + 0x19)) & 0xFF);
  GbaHeader bh;
  CHECK_MSG(!parse_gba_header(bios.data(), bios.size(), bios.size(), bh), "16 KiB GBA BIOS must be rejected");

  // 2. Open synthetic Cartridge ROM via BinaryViewType::GetByName("GBA").
  auto rom = build_synthetic_gba_rom(0x400, false);
  auto gba_type = BinaryViewType::GetByName("GBA");
  REQUIRE(gba_type != nullptr);

  auto raw = new BinaryData(new FileMetadata(), rom.data(), rom.size());
  REQUIRE(gba_type->IsTypeValidForData(raw));
  auto bv = gba_type->Create(raw);
  REQUIRE(bv != nullptr);
  REQUIRE(bv->Init());
  bv->UpdateAnalysisAndWait();

  CHECK_MSG(bv->GetDefaultPlatform()->GetName() == "gba-arm", "expected gba-arm");
  CHECK_MSG(bv->GetEntryPoint() == 0x08000000ULL, "expected cart entry 0x08000000");
  CHECK_MSG(bv->IsValidOffset(0x03FFFFFCULL), "expected .iwram.mirror at 0x03FFFFFC");
  CHECK_MSG(bv->IsValidOffset(0x04000800ULL), "expected .io.memcnt at 0x04000800");
  CHECK_MSG(bv->GetSymbolByAddress(0x04000200ULL) != nullptr, "expected REG_IE symbol");

  // Check ARMv4T `mov lr, pc; bx r1` call lowering AND `GbaIrqMask` HLIL rendering!
  auto gba_arm = Platform::GetByName("gba-arm");
  auto gba_thumb = Platform::GetByName("gba-thumb");
  auto crt0 = bv->GetAnalysisFunction(gba_arm, 0x080000C0ULL);
  REQUIRE(crt0 != nullptr);
  const std::string hlil = dump_hlil(crt0);
  CHECK_MSG(hlil.find("IRQ_VBLANK") != std::string::npos, "expected GbaIrqMask rendering, got:\n" << hlil);
  CHECK_MSG(bv->GetAnalysisFunction(gba_thumb, 0x08000100ULL) != nullptr,
            "expected Thumb AgbMain discovered via mov lr,pc; bx r1:\n" << hlil);

  // Check ARMv4T Thumb `pop {r1}; bx r1` return epilogue recovery!
  auto main_fn = bv->GetAnalysisFunction(gba_thumb, 0x08000100ULL);
  REQUIRE(main_fn != nullptr);
  const std::string mhlil = dump_hlil(main_fn);
  CHECK_MSG(mhlil.find("return 7") != std::string::npos,
            "expected Thumb pop {r1}; bx r1 to lift as return 7, got:\n" << mhlil);

  // 3. Multiboot detection & load into EWRAM 0x02000000 (including non-branch entry at 0xC0).
  auto mb = build_synthetic_gba_rom(0x400, true);
  auto mb_raw = new BinaryData(new FileMetadata(), mb.data(), mb.size());
  REQUIRE(gba_type->IsTypeValidForData(mb_raw));
  auto mb_bv = gba_type->Create(mb_raw);
  REQUIRE(mb_bv && mb_bv->Init());
  CHECK_MSG(mb_bv->GetEntryPoint() == 0x020000C0ULL, "expected multiboot entry 0x020000C0");
  CHECK_MSG(mb_bv->GetSectionByName(".mb.rom") != nullptr, "expected .mb.rom section");

  // Multiboot detected via EWRAM literal pool with non-B instruction at 0xC0 (`mov r0, #1; bx lr`) -> still 0x020000C0!
  auto mb2 = build_synthetic_gba_rom(0x400, true);
  put32(mb2, 0xC0, {0xE3A00001, 0xE12FFF1E, 0x02000100, 0x02000120, 0x02000140});
  auto mb2_bv = gba_type->Create(new BinaryData(new FileMetadata(), mb2.data(), mb2.size()));
  REQUIRE(mb2_bv && mb2_bv->Init());
  CHECK_MSG(mb2_bv->GetEntryPoint() == 0x020000C0ULL, "non-B multiboot entry at 0xC0 must still be 0x020000C0");

  // 4. .bndb save/reopen preserves segments, symbols, and mode (including explicit loader.gba.mode override!).
  const std::string tmp_path =
      (std::filesystem::temp_directory_path() / "armgame_test_gba_loader.bndb").string();
  std::filesystem::remove(tmp_path);
  REQUIRE(bv->CreateDatabase(tmp_path));
  bv->GetFile()->Close();
  auto rview = Load(tmp_path, true);
  REQUIRE(rview != nullptr);
  rview->UpdateAnalysisAndWait();
  CHECK_MSG(rview->IsValidOffset(0x03FFFFFCULL), "reopened GBA missing .iwram.mirror");
  CHECK_MSG(rview->GetSymbolByAddress(0x04000200ULL) != nullptr, "reopened GBA missing REG_IE");
  rview->GetFile()->Close();
  std::filesystem::remove(tmp_path);

  // Explicit `loader.gba.mode = "cart"` override on a multiboot-looking ROM survives .bndb save/reopen!
  const std::string tmp_cart =
      (std::filesystem::temp_directory_path() / "armgame_test_gba_cart_override.bndb").string();
  std::filesystem::remove(tmp_cart);
  {
    DataBuffer mb_buf(mb.data(), mb.size());
    auto forced = Load(mb_buf, false, R"({"loader.gba.mode":"cart","analysis.linearSweep.autorun":false})");
    REQUIRE(forced != nullptr);
    CHECK_MSG(forced->GetEntryPoint() == 0x08000000ULL,
              "forced cart mode expected entry 0x08000000, got " << std::hex << forced->GetEntryPoint());
    REQUIRE(forced->CreateDatabase(tmp_cart));
    forced->GetFile()->Close();
  }
  {
    auto rforced = Load(tmp_cart, true);
    REQUIRE(rforced != nullptr);
    CHECK_MSG(rforced->GetEntryPoint() == 0x08000000ULL,
              "reopened forced cart mode lost override, got " << std::hex << rforced->GetEntryPoint());
    CHECK_MSG(rforced->GetSectionByName(".rom") != nullptr && rforced->GetSectionByName(".mb.rom") == nullptr,
              "reopened forced cart mode must keep .rom section");
    rforced->GetFile()->Close();
  }
  std::filesystem::remove(tmp_cart);
}

TEST_CASE("ARMv4T Thumb bx pc at halfword-aligned address jumps to (addr+4)&~3 and inline ARM switch recovers targets") {
  auto gba_arm = Platform::GetByName("gba-arm");
  auto gba_thumb = Platform::GetByName("gba-thumb");
  REQUIRE(gba_arm && gba_thumb);

  // 1. Thumb `bx pc` (`0x4778`) at addr + 2 (`addr % 4 == 2`): target MUST be `(addr + 4) & ~3` = addr + 4!
  std::vector<uint8_t> code(0x80, 0);
  // +0x00: nop (0x46C0), +0x02: bx pc (0x4778) -> ARM @ +0x04: mov r0, #42; bx lr
  put16(code, 0x00, {0x46C0, 0x4778});
  put32(code, 0x04, {0xE3A0002A, 0xE12FFF1E});

  InstructionInfo info;
  uint8_t bxpc[2] = {0x78, 0x47};
  REQUIRE(gba_thumb->GetArchitecture()->GetInstructionInfo(bxpc, 0x08000002ULL, 2, info));
  REQUIRE(info.branchCount == 1);
  CHECK_MSG(info.branchTarget[0] == 0x08000004ULL,
            "bx pc at 0x08000002 must target 0x08000004, got " << std::hex << info.branchTarget[0]);
  CHECK_MSG(info.branchArch[0] == gba_arm->GetArchitecture()->GetObject(), "bx pc must switch to ARM arch");

  // 2. Inline ARM `cmp r0, #2; addls pc, pc, r0, lsl #2; b default` switch table recovery.
  // +0x20: cmp r0, #2              (E3500002)
  // +0x24: addls pc, pc, r0, lsl #2 (908FF100) -> table @ +0x2C (3 slots: +0x2C, +0x30, +0x34)
  // +0x28: b +0x50 (default)       (EA000008 -> 0x28+8+0x20 = 0x50)
  // +0x2C: b +0x38 (case 0)        (EA000001 -> 0x2C+8+4 = 0x38)
  // +0x30: b +0x40 (case 1)        (EA000002 -> 0x30+8+8 = 0x40)
  // +0x34: b +0x48 (case 2)        (EA000003 -> 0x34+8+0xC = 0x48)
  // +0x38: mov r0, #10; bx lr
  // +0x40: mov r0, #20; bx lr
  // +0x48: mov r0, #30; bx lr
  // +0x50: mov r0, #99; bx lr
  put32(code, 0x20, {0xE3500002, 0x908FF100, 0xEA000008, 0xEA000001, 0xEA000002, 0xEA000003,
                     0xE3A0000A, 0xE12FFF1E, 0xE3A00014, 0xE12FFF1E, 0xE3A0001E, 0xE12FFF1E,
                     0xE3A00063, 0xE12FFF1E});

  auto view = make_view(gba_arm, 0x08000000ULL, code);
  view->AddFunctionForAnalysis(gba_arm, 0x08000020ULL);
  view->UpdateAnalysisAndWait();

  auto sw_fn = view->GetAnalysisFunction(gba_arm, 0x08000020ULL);
  REQUIRE(sw_fn != nullptr);
  const std::string shlil = dump_hlil(sw_fn);
  CHECK_MSG(shlil.find("0xa") != std::string::npos && shlil.find("0x14") != std::string::npos &&
                shlil.find("0x1e") != std::string::npos,
            "expected all 3 inline ARM switch cases recovered, got:\n" << shlil);
}

} // namespace

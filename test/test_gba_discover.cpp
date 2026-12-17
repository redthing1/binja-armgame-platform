#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace {

using namespace BinaryNinja;
using namespace armgame::test;

TEST_CASE("GBA discovery finds 0x03007FFC IRQ vector, referenced pointer-table targets, and IWRAM copies") {
  auto gbaArm = Platform::GetByName("gba-arm");
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaArm && gbaThumb);

  const uint64_t base = 0x08000000;
  std::vector<uint8_t> rom(0x400, 0);

  // Entry @ 0x08000000: b 0x080000C0 (delta = 0xB8 => imm24 = 0x2E => EA00002E)
  put32(rom, 0x00, {0xEA00002E});

  // Main ARM init @ 0x080000C0:
  //   0x0C0: ldr r0, [pc, #0x38]  (pc=0xC8 -> 0x100: 0x03007FFC IRQ_HANDLER)
  //   0x0C4: ldr r1, [pc, #0x38]  (pc=0xCC -> 0x104: 0x08000200 ARM IRQ handler)
  //   0x0C8: str r1, [r0]
  //   0x0CC: ldr r0, [pc, #0x34]  (pc=0xD4 -> 0x108: 0x08000300 ROM src for IWRAM copy)
  //   0x0D0: ldr r1, [pc, #0x34]  (pc=0xD8 -> 0x10C: 0x03000000 IWRAM dst)
  //   0x0D4: mov r2, #0x10        (16 words = 64 bytes for CpuFastSet)
  //   0x0D8: swi #0x0C0000        (BIOS_CpuFastSet)
  //   0x0DC: ldr r3, [pc, #0x2C]  (pc=0xE4 -> 0x110: 0x08000180 pointer table)
  //   0x0E0: ldr r0, [r3]         (reference table)
  //   0x0E4: bx  lr
  put32(rom, 0xC0, {
      0xE59F0038, // ldr r0, [0x100]
      0xE59F1038, // ldr r1, [0x104]
      0xE5801000, // str r1, [r0]
      0xE59F0034, // ldr r0, [0x108]
      0xE59F1034, // ldr r1, [0x10C]
      0xE3A02010, // mov r2, #0x10
      0xEF0C0000, // swi #0x0C0000 (BIOS_CpuFastSet)
      0xE59F302C, // ldr r3, [0x110]
      0xE5930000, // ldr r0, [r3]
      0xE12FFF1E, // bx lr
  });

  // Literal pool @ 0x08000100:
  put32(rom, 0x100, {
      0x03007FFC, // IRQ_HANDLER
      0x08000200, // ARM IRQ handler target
      0x08000300, // ROM src for IWRAM copy
      0x03000000, // IWRAM dst
      0x08000180, // Pointer table address
  });

  // Pointer table @ 0x08000180:
  //   [0] = 0x08000221 (Thumb callback with push {lr} prologue)
  //   [1] = 0x08000240 (ARM callback with stmfd sp!, {r4, lr} prologue)
  //   [2] = 0x00000000 (null terminator)
  put32(rom, 0x180, {0x08000221, 0x08000240, 0x00000000});

  // ARM IRQ handler @ 0x08000200: mov r0, #1 ; bx lr
  put32(rom, 0x200, {0xE3A00001, 0xE12FFF1E});

  // Thumb callback @ 0x08000220: push {lr} ; movs r0, #5 ; pop {pc}
  put16(rom, 0x220, {0xB500, 0x2005, 0xBD00});

  // ARM callback @ 0x08000240: stmfd sp!, {r4, lr} ; mov r0, #9 ; ldmfd sp!, {r4, pc}
  put32(rom, 0x240, {0xE92D4010, 0xE3A00009, 0xE8BD8010});

  auto view = make_view(gbaArm, base, rom);
  // Also map IWRAM so 0x03007FFC / 0x03000000 are valid memory addresses.
  view->AddAutoSegment(0x03000000, 0x8000, 0, 0, SegmentReadable | SegmentWritable | SegmentExecutable);
  view->AddFunctionForAnalysis(gbaArm, base + 0x00);
  view->AddFunctionForAnalysis(gbaArm, base + 0xC0);
  view->UpdateAnalysisAndWait();

  // Stage A: IRQ handler discovered and named `gba_irq_handler`.
  auto irq_fn = view->GetAnalysisFunction(gbaArm, base + 0x200);
  CHECK_MSG(irq_fn != nullptr, "expected ARM IRQ handler at 0x08000200");
  auto irq_sym = view->GetSymbolByAddress(base + 0x200);
  CHECK_MSG(irq_sym && irq_sym->GetShortName() == "gba_irq_handler",
            "expected gba_irq_handler symbol");

  // Stage B: Both Thumb and ARM pointer-table callbacks discovered on their right platforms!
  CHECK_MSG(view->GetAnalysisFunction(gbaThumb, base + 0x220) != nullptr,
            "expected Thumb callback at 0x08000220");
  CHECK_MSG(view->GetAnalysisFunction(gbaArm, base + 0x240) != nullptr,
            "expected ARM callback at 0x08000240");

  // Stage C: IWRAM copy tag created at BIOS_CpuFastSet call site.
  auto init_fn = view->GetAnalysisFunction(gbaArm, base + 0xC0);
  REQUIRE(init_fn != nullptr);
  bool found_copy_tag = false;
  for (const auto& tref : init_fn->GetAutoAddressTagsInRange(gbaArm->GetArchitecture(), base + 0xC0, base + 0x100)) {
    if (tref.tag && tref.tag->GetData().find("ROM 0x8000300 -> IWRAM 0x3000000 (64 bytes)") != std::string::npos) {
      found_copy_tag = true;
    }
  }
  CHECK_MSG(found_copy_tag, "expected IWRAM copy tag on BIOS_CpuFastSet site, hlil:\n" << dump_hlil(init_fn));
}

TEST_CASE("GBA copy tagging runs after svcWrappers, handles split DMA3CNT_L/H, and rejects DMA3 fill mode") {
  auto gbaArm = Platform::GetByName("gba-arm");
  REQUIRE(gbaArm != nullptr);

  const uint64_t base = 0x08000000;
  std::vector<uint8_t> rom(0x400, 0);

  // Unnamed BIOS_CpuFastSet wrapper @ +0x60: `swi #0x0C0000; bx lr`
  put32(rom, 0x60, {0xEF0C0000, 0xE12FFF1E});

  // Caller @ +0x80:
  //   1) Calls unnamed wrapper @ +0x60 (auto-named BIOS_CpuFastSet by svcWrappers) for ROM 0x08000340 -> IWRAM 0x03000100 (32B)
  //   2) Split DMA3CNT_L + DMA3CNT_H (0x8400 = enable + 32-bit + src_inc) for ROM 0x08000380 -> IWRAM 0x03000200 (64B)
  //   3) Combined DMA3CNT with SRC_FIXED bit 24 (0x85000010) to IWRAM 0x03000300 (must NOT be tagged!)
  put32(rom, 0x80, {
      0xE92D4000, // +0x80: push {lr}
      0xE59F0044, // +0x84: ldr r0, [0xD0] = 0x08000340
      0xE59F1044, // +0x88: ldr r1, [0xD4] = 0x03000100
      0xE3A02008, // +0x8C: mov r2, #8 (32 bytes)
      0xEBFFFFF2, // +0x90: bl +0x60 (BIOS_CpuFastSet)
      0xE59F303C, // +0x94: ldr r3, [0xD8] = 0x040000D4 (REG_DMA3SAD)
      0xE59F003C, // +0x98: ldr r0, [0xDC] = 0x08000380
      0xE59F103C, // +0x9C: ldr r1, [0xE0] = 0x03000200
      0xE5830000, // +0xA0: str r0, [r3, #0]
      0xE5831004, // +0xA4: str r1, [r3, #4]
      0xE3A02010, // +0xA8: mov r2, #0x10 (16 words = 64B)
      0xE1C320B8, // +0xAC: strh r2, [r3, #8]  (DMA3CNT_L)
      0xE3A02B21, // +0xB0: mov r2, #0x8400    (enable | 32-bit)
      0xE1C320BA, // +0xB4: strh r2, [r3, #10] (DMA3CNT_H)
      0xE5830000, // +0xB8: str r0, [r3, #0]   (rewrite valid ROM DMA3SAD so SRC_FIXED guard is exercised!)
      0xE59F1020, // +0xBC: ldr r1, [0xE4] = 0x03000300
      0xE5831004, // +0xC0: str r1, [r3, #4]
      0xE59F201C, // +0xC4: ldr r2, [0xE8] = 0x85000010 (SRC_FIXED fill mode!)
      0xE5832008, // +0xC8: str r2, [r3, #8]
      0xE8BD8000, // +0xCC: pop {pc}
      0x08000340, // +0xD0
      0x03000100, // +0xD4
      0x040000D4, // +0xD8
      0x08000380, // +0xDC
      0x03000200, // +0xE0
      0x03000300, // +0xE4
      0x85000010, // +0xE8
  });

  auto view = make_view(gbaArm, base, rom);
  view->AddAutoSegment(0x03000000, 0x8000, 0, 0, SegmentReadable | SegmentWritable | SegmentExecutable);
  view->AddAutoSegment(0x04000000, 0x400, 0, 0, SegmentReadable | SegmentWritable);
  view->AddFunctionForAnalysis(gbaArm, base + 0x80);
  view->UpdateAnalysisAndWait();

  auto wrap_sym = view->GetSymbolByAddress(base + 0x60);
  CHECK_MSG(wrap_sym && wrap_sym->GetShortName().rfind("BIOS_CpuFastSet", 0) == 0,
            "expected unnamed wrapper to be auto-named BIOS_CpuFastSet");

  auto fn = view->GetAnalysisFunction(gbaArm, base + 0x80);
  REQUIRE(fn != nullptr);
  bool found_wrap_tag = false;
  bool found_dma3_split_tag = false;
  bool found_fill_tag = false;
  for (const auto& tref : fn->GetAutoAddressTagsInRange(gbaArm->GetArchitecture(), base + 0x80, base + 0xD0)) {
    if (!tref.tag) continue;
    const std::string d = tref.tag->GetData();
    if (d.find("ROM 0x8000340 -> IWRAM 0x3000100 (32 bytes)") != std::string::npos) found_wrap_tag = true;
    if (d.find("ROM 0x8000380 -> IWRAM 0x3000200 (64 bytes)") != std::string::npos) found_dma3_split_tag = true;
    if (d.find("0x3000300") != std::string::npos) found_fill_tag = true;
  }
  CHECK_MSG(found_wrap_tag, "expected copy tag on auto-named BIOS_CpuFastSet wrapper call:\n" << dump_hlil(fn));
  CHECK_MSG(found_dma3_split_tag, "expected copy tag on split DMA3CNT_L/H:\n" << dump_hlil(fn));
  CHECK_MSG(!found_fill_tag, "DMA3 SRC_FIXED fill mode must NOT be tagged as a ROM->RAM copy!");
}

} // namespace

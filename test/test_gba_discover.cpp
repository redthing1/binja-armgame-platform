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

} // namespace

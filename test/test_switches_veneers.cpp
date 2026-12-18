#include "analysis/switch_helpers.hpp"
#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace {

using namespace BinaryNinja;
using namespace armgame::test;

void put_thumb_bl(std::vector<uint8_t>& buf, size_t off, uint64_t from, uint64_t to) {
  const int32_t delta = static_cast<int32_t>(to - (from + 4));
  const uint16_t hw0 = static_cast<uint16_t>(0xF000U | ((static_cast<uint32_t>(delta) >> 12) & 0x7FFU));
  const uint16_t hw1 = static_cast<uint16_t>(0xF800U | ((static_cast<uint32_t>(delta) >> 1) & 0x7FFU));
  put16(buf, off, {hw0, hw1});
}

void put_thumb_blx_arm(std::vector<uint8_t>& buf, size_t off, uint64_t from, uint64_t to) {
  const uint64_t pc = (from + 4) & ~3ULL;
  const int32_t delta = static_cast<int32_t>(to - pc);
  const uint16_t hw0 = static_cast<uint16_t>(0xF000U | ((static_cast<uint32_t>(delta) >> 12) & 0x7FFU));
  const uint16_t hw1 = static_cast<uint16_t>(0xE800U | ((static_cast<uint32_t>(delta) >> 1) & 0x7FEU));
  put16(buf, off, {hw0, hw1});
}

TEST_CASE("GBA ARM SWI >> 16 normalizes ARM-mode swi #0x0B0000 to BIOS_CpuSet") {
  auto plat = Platform::GetByName("gba-arm");
  REQUIRE(plat != nullptr);
  std::vector<uint8_t> code;
  // swi #0x0B0000 ; bx lr
  put32(code, 0, {0xEF0B0000, 0xE12FFF1E});

  auto view = make_view(plat, 0x08000000, code);
  view->AddFunctionForAnalysis(plat, 0x08000000);
  view->UpdateAnalysisAndWait();

  const std::string hlil = dump_hlil(view->GetAnalysisFunction(plat, 0x08000000));
  CHECK_MSG(hlil.find("BIOS_CpuSet") != std::string::npos, "hlil:\n" << hlil);
}

TEST_CASE("GBA Thumb _call_via_r3 rewrites to indirect register call") {
  auto plat = Platform::GetByName("gba-thumb");
  REQUIRE(plat != nullptr);
  const uint64_t base = 0x08000000;
  std::vector<uint8_t> code(0x40, 0);

  // caller @ 0x08000000: push {lr} ; bl 0x08000020 (_call_via_r3) ; pop {pc}
  put16(code, 0x00, {0xB500});
  put_thumb_bl(code, 0x02, base + 0x02, base + 0x20);
  put16(code, 0x06, {0xBD00});

  // _call_via_r3 @ 0x08000020 (unnamed!): bx r3 (0x4718)
  put16(code, 0x20, {0x4718});

  auto view = make_view(plat, base, code);
  view->AddFunctionForAnalysis(plat, base);
  view->UpdateAnalysisAndWait();

  auto fn = view->GetAnalysisFunction(plat, base);
  REQUIRE(fn != nullptr);
  const std::string hlil = dump_hlil(fn);
  // Should invoke indirect function pointer (r3 / arg4) instead of calling sub_8000020!
  CHECK_MSG(hlil.find("8000020") == std::string::npos, "expected _call_via_r3 rewrite, hlil:\n" << hlil);
  CHECK_MSG(hlil.find("arg") != std::string::npos || hlil.find("r3") != std::string::npos, "hlil:\n" << hlil);
}

TEST_CASE("Thumb-to-ARM and ARM-to-Thumb veneers resolve directly to target functions") {
  auto gbaThumb = Platform::GetByName("gba-thumb");
  auto gbaArm = Platform::GetByName("gba-arm");
  REQUIRE(gbaThumb && gbaArm);
  const uint64_t base = 0x08000000;
  std::vector<uint8_t> code(0x80, 0);

  // Thumb caller @ 0x08000000: push {lr} ; bl veneer_t2a (0x08000020) ; pop {pc}
  put16(code, 0x00, {0xB500});
  put_thumb_bl(code, 0x02, base + 0x02, base + 0x20);
  put16(code, 0x06, {0xBD00});

  // Thumb->ARM veneer @ 0x08000020: bx pc (4778) ; nop (46C0) ; b 0x08000040 (EA000005)
  //   At 0x24: pc = 0x2C, target = 0x40 => delta = 0x14 => imm24 = 5 => 0xEA000005
  put16(code, 0x20, {0x4778, 0x46C0});
  put32(code, 0x24, {0xEA000005});

  // ARM target @ 0x08000040 (`arm_leaf`): add r0, r0, #42 ; bx lr
  put32(code, 0x40, {0xE280002A, 0xE12FFF1E});

  // ARM caller @ 0x08000050: push {lr} ; bl veneer_a2t (0x08000060) ; pop {pc}
  //   At 0x54: pc = 0x5C, target = 0x60 => delta = 4 => imm24 = 1 => 0xEB000001
  put32(code, 0x50, {0xE92D4000, 0xEB000001, 0xE8BD8000});

  // ARM->Thumb long-branch veneer @ 0x08000060:
  //   ldr ip, [pc, #0] ; bx ip ; .word (0x08000070 | 1)
  put32(code, 0x60, {0xE59FC000, 0xE12FFF1C, static_cast<uint32_t>((base + 0x70) | 1U)});

  // Thumb target @ 0x08000070 (`thumb_leaf`): adds r0, #7 ; bx lr
  put16(code, 0x70, {0x3007, 0x4770});

  auto view = make_view(gbaThumb, base, code);
  view->DefineAutoSymbol(new Symbol(FunctionSymbol, "arm_leaf", base + 0x40));
  view->DefineAutoSymbol(new Symbol(FunctionSymbol, "thumb_leaf", base + 0x70));
  view->AddFunctionForAnalysis(gbaThumb, base + 0x00);
  view->AddFunctionForAnalysis(gbaArm, base + 0x50);
  view->UpdateAnalysisAndWait();

  const std::string ht = dump_hlil(view->GetAnalysisFunction(gbaThumb, base + 0x00));
  const std::string ha = dump_hlil(view->GetAnalysisFunction(gbaArm, base + 0x50));
  CHECK_MSG(ht.find("arm_leaf") != std::string::npos, "Thumb->ARM veneer failed, hlil:\n" << ht);
  CHECK_MSG(ha.find("thumb_leaf") != std::string::npos, "ARM->Thumb veneer failed, hlil:\n" << ha);
  // Verify discovered targets use the exact target mode platform (`gba-arm` / `gba-thumb`)!
  CHECK_MSG(view->GetAnalysisFunction(gbaArm, base + 0x40) != nullptr,
            "GBA Thumb->ARM veneer must discover target on gba-arm");
  CHECK_MSG(view->GetAnalysisFunction(gbaThumb, base + 0x70) != nullptr,
            "GBA ARM->Thumb veneer must discover target on gba-thumb");
}

TEST_CASE("ARMCC __ARM_common_switch8 recovers CFG, table DataVar, and HLIL switch without symbols") {
  auto nds9Thumb = Platform::GetByName("nds-arm9-thumb");
  REQUIRE(nds9Thumb != nullptr);
  const uint64_t base = 0x02000000;
  std::vector<uint8_t> code(0x100, 0);

  // ARM-mode RVCT __ARM_common_switch8 @ 0x02000080 (UNNAMED!):
  //   ldrb r12, [lr, #-1]       (E55EC001)
  //   cmp  r0, r12              (E150000C)
  //   movcs r0, r12             (21A0000C)
  //   ldrb r12, [lr, r0]        (E7DEC000)
  //   add  lr, lr, r12, lsl #1  (E08EE08C)
  //   bx   lr                   (E12FFF1E)
  put32(code, 0x80, {0xE55EC001, 0xE150000C, 0x21A0000C, 0xE7DEC000, 0xE08EE08C, 0xE12FFF1E});

  // Thumb function @ 0x02000000:
  //   0x00: blx 0x02000080 (__ARM_common_switch8)
  //   0x04: inline table: N=3, off0=3 (0x0A), off1=5 (0x0E), off2=7 (0x12), def=9 (0x16)
  //         bytes at 0x04..0x08 (5 bytes), 1 pad byte at 0x09
  //   0x0A: case 0: movs r0, #10 ; bx lr
  //   0x0E: case 1: movs r0, #20 ; bx lr
  //   0x12: case 2: movs r0, #30 ; bx lr
  //   0x16: default: movs r0, #99 ; bx lr
  put_thumb_blx_arm(code, 0x00, base + 0x00, base + 0x80);
  code[0x04] = 3; // N = 3
  code[0x05] = 3; // 0x04 + 6 = 0x0A
  code[0x06] = 5; // 0x04 + 10 = 0x0E
  code[0x07] = 7; // 0x04 + 14 = 0x12
  code[0x08] = 9; // 0x04 + 18 = 0x16 (default)
  code[0x09] = 0; // alignment pad
  put16(code, 0x0A, {0x200A, 0x4770});
  put16(code, 0x0E, {0x2014, 0x4770});
  put16(code, 0x12, {0x201E, 0x4770});
  put16(code, 0x16, {0x2063, 0x4770});

  auto view = make_view(nds9Thumb, base, code);
  view->AddFunctionForAnalysis(nds9Thumb, base + 0x00);
  view->UpdateAnalysisAndWait();

  // Verify table DataVar was defined at 0x02000004 (5 bytes: uint8_t[5]).
  DataVariable dv;
  CHECK(view->GetDataVariableAtAddress(base + 0x04, dv));
  CHECK_MSG(dv.address == base + 0x04, "expected DataVar at 0x02000004");

  auto fn = view->GetAnalysisFunction(nds9Thumb, base + 0x00);
  REQUIRE(fn != nullptr);
  const std::string hlil = dump_hlil(fn);
  CHECK_MSG(hlil.find("switch") != std::string::npos, "expected HLIL switch, got:\n" << hlil);
  CHECK_MSG(hlil.find("0xa") != std::string::npos && hlil.find("0x14") != std::string::npos &&
                hlil.find("0x1e") != std::string::npos && hlil.find("0x63") != std::string::npos,
            "missing case/default constants in HLIL:\n" << hlil);
}

TEST_CASE("GCC __gnu_thumb1_case_uqi recovers CFG, table DataVar, and HLIL switch without symbols") {
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaThumb != nullptr);
  const uint64_t base = 0x08000000;
  std::vector<uint8_t> code(0x100, 0);

  // Unnamed GCC __gnu_thumb1_case_uqi @ 0x08000080:
  //   push {r1} ; mov r1, lr ; lsrs r1, #1 ; lsls r1, #1 ; ldrb r1, [r1, r0] ;
  //   lsls r1, #1 ; add lr, lr, r1 ; pop {r1} ; bx lr
  put16(code, 0x80, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});

  // Thumb function @ 0x08000000:
  //   0x00: cmp r0, #2          (2802)
  //   0x02: bhi 0x18            (D809 -> pc=0x06, target=0x06 + 18 = 0x18)
  //   0x04: bl  0x08000080      (4 bytes)
  //   0x08: table[3] = {2, 4, 6} -> targets 0x0C, 0x10, 0x14 (+ 1 byte pad at 0x0B)
  //   0x0C: case 0: movs r0, #11 ; bx lr
  //   0x10: case 1: movs r0, #22 ; bx lr
  //   0x14: case 2: movs r0, #33 ; bx lr
  //   0x18: default: movs r0, #77 ; bx lr
  put16(code, 0x00, {0x2802, 0xD809});
  put_thumb_bl(code, 0x04, base + 0x04, base + 0x80);
  code[0x08] = 2; // 0x08 + 4 = 0x0C
  code[0x09] = 4; // 0x08 + 8 = 0x10
  code[0x0A] = 6; // 0x08 + 12 = 0x14
  code[0x0B] = 0; // pad
  put16(code, 0x0C, {0x200B, 0x4770});
  put16(code, 0x10, {0x2016, 0x4770});
  put16(code, 0x14, {0x2021, 0x4770});
  put16(code, 0x18, {0x204D, 0x4770});

  auto view = make_view(gbaThumb, base, code);
  view->AddFunctionForAnalysis(gbaThumb, base + 0x00);
  view->UpdateAnalysisAndWait();

  DataVariable dv;
  CHECK(view->GetDataVariableAtAddress(base + 0x08, dv));
  CHECK_MSG(dv.address == base + 0x08, "expected DataVar at 0x08000008");

  auto fn = view->GetAnalysisFunction(gbaThumb, base + 0x00);
  REQUIRE(fn != nullptr);
  const std::string hlil = dump_hlil(fn);
  CHECK_MSG(hlil.find("switch") != std::string::npos, "expected HLIL switch, got:\n" << hlil);
  CHECK_MSG(hlil.find("0xb") != std::string::npos && hlil.find("0x16") != std::string::npos &&
                hlil.find("0x21") != std::string::npos && hlil.find("0x4d") != std::string::npos,
            "missing case/default constants in HLIL:\n" << hlil);
}

TEST_CASE("Thumb-1 inline ldrb+add pc jump table and NDS7 BIOS_CustomHalt 1-arg vs 3-arg wrapper distinction") {
  // 1. Inline Thumb-1 `ldrb r1,[r1,r0]; lsls r1,#1; add pc, r1` jump table!
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaThumb != nullptr);
  const uint64_t base = 0x08000000;
  std::vector<uint8_t> code(0x60, 0);
  // +0x00: cmp r0, #2 (2802)
  // +0x02: bhi +0x1E (pc=0x06, delta=0x18 => imm8=12 => D80C)
  // +0x04: adr r1, #0x04 ((0x04+4)&~3 + 4 = 0x0C => A101)
  // +0x06: ldrb r1, [r1, r0] (5C09)
  // +0x08: lsls r1, r1, #1 (0049)
  // +0x0A: add pc, r1 (448F) -> pc = 0x0E
  // +0x0C: table[3] = {2, 4, 6}, pad = 0 -> targets 0x12, 0x16, 0x1A
  // +0x12: case 0: movs r0, #11; bx lr
  // +0x16: case 1: movs r0, #22; bx lr
  // +0x1A: case 2: movs r0, #33; bx lr
  // +0x1E: default: movs r0, #77; bx lr
  put16(code, 0x00, {0x2802, 0xD80C, 0xA101, 0x5C09, 0x0049, 0x448F});
  code[0x0C] = 2; code[0x0D] = 4; code[0x0E] = 6; code[0x0F] = 0;
  put16(code, 0x12, {0x200B, 0x4770});
  put16(code, 0x16, {0x2016, 0x4770});
  put16(code, 0x1A, {0x2021, 0x4770});
  put16(code, 0x1E, {0x204D, 0x4770});

  auto v = make_view(gbaThumb, base, code);
  v->AddFunctionForAnalysis(gbaThumb, base);
  v->UpdateAnalysisAndWait();
  auto fn = v->GetAnalysisFunction(gbaThumb, base);
  REQUIRE(fn != nullptr);
  const std::string hlil = dump_hlil(fn);
  CHECK_MSG(hlil.find("0xb") != std::string::npos && hlil.find("0x16") != std::string::npos &&
                hlil.find("0x21") != std::string::npos,
            "expected Thumb-1 inline ldrb+add pc switch targets recovered, got:\n" << hlil);

  // 2. NDS7 BIOS_CustomHalt: 1-arg wrapper (`mov r2, r0; swi #0x1F`) gets 1 param; direct `swi #0x1F` keeps 3 params!
  auto nds7 = Platform::GetByName("nds-arm7");
  REQUIRE(nds7 != nullptr);
  std::vector<uint8_t> ncode(0x40, 0);
  put32(ncode, 0x00, {0xE1A02000, 0xEF1F0000, 0xE12FFF1E}); // mov r2, r0; swi #0x1F0000; bx lr
  put32(ncode, 0x20, {0xEF1F0000, 0xE12FFF1E});             // swi #0x1F0000; bx lr
  auto nv = make_view(nds7, 0x02380000ULL, ncode);
  nv->AddFunctionForAnalysis(nds7, 0x02380000ULL);
  nv->AddFunctionForAnalysis(nds7, 0x02380020ULL);
  nv->UpdateAnalysisAndWait();
  auto f1 = nv->GetAnalysisFunction(nds7, 0x02380000ULL);
  auto f3 = nv->GetAnalysisFunction(nds7, 0x02380020ULL);
  REQUIRE(f1 && f3);
  CHECK_MSG(f1->GetType()->GetParameters().size() == 1, "mov r2,r0 + swi 0x1F must be 1-arg CustomHalt");
  CHECK_MSG(f3->GetType()->GetParameters().size() == 3, "direct swi 0x1F must remain 3-arg CustomHalt");
}

TEST_CASE("User overrides halt multi-hop veneer folding and mixed Thumb->ARM BIOS SWI shims are recognized") {
  // 1. Multi-hop ARM veneer chain: caller -> hop1 (+0x20) -> hop2 (+0x40, user-named!) -> leaf (+0x60).
  //    Folding must stop at the user-annotated intermediate hop (+0x40) rather than skipping to +0x60!
  auto gbaArm = Platform::GetByName("gba-arm");
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaArm && gbaThumb);
  const uint64_t base = 0x08000000ULL;
  std::vector<uint8_t> code(0x80, 0);
  // +0x00 caller: push {lr}; bl +0x20; pop {pc}
  put32(code, 0x00, {0xE92D4000U, 0xEB000005U, 0xE8BD8000U});
  // +0x20 hop1: ldr ip, [pc, #0]; bx ip; .word base+0x40
  put32(code, 0x20, {0xE59FC000U, 0xE12FFF1CU, static_cast<uint32_t>(base + 0x40)});
  // +0x40 hop2 (user-overridden!): ldr ip, [pc, #0]; bx ip; .word base+0x60
  put32(code, 0x40, {0xE59FC000U, 0xE12FFF1CU, static_cast<uint32_t>(base + 0x60)});
  // +0x60 leaf: add r0, r0, #9; bx lr
  put32(code, 0x60, {0xE2800009U, 0xE12FFF1EU});

  auto v = make_view(gbaArm, base, code);
  v->DefineUserSymbol(new Symbol(FunctionSymbol, "user_mid_stub", base + 0x40));
  v->DefineAutoSymbol(new Symbol(FunctionSymbol, "leaf_impl", base + 0x60));
  v->AddFunctionForAnalysis(gbaArm, base + 0x00);
  v->UpdateAnalysisAndWait();
  const std::string h = dump_hlil(v->GetAnalysisFunction(gbaArm, base + 0x00));
  CHECK_MSG(h.find("user_mid_stub") != std::string::npos,
            "multi-hop veneer folding skipped user-annotated intermediate stub:\n" << h);
  CHECK_MSG(h.find("leaf_impl") == std::string::npos,
            "caller should target user_mid_stub, not leaf_impl:\n" << h);

  // 2. Mixed Thumb->ARM BIOS SWI wrapper: `bx pc; nop; swi #0x0B0000; bx lr` (BIOS_CpuSet)!
  std::vector<uint8_t> swi_code(0x20, 0);
  put16(swi_code, 0x00, {0x4778U, 0x46C0U}); // bx pc; nop
  put32(swi_code, 0x04, {0xEF0B0000U, 0xE12FFF1EU}); // swi #0x0B0000; bx lr
  auto sv = make_view(gbaThumb, base, swi_code);
  sv->AddFunctionForAnalysis(gbaThumb, base);
  sv->UpdateAnalysisAndWait();
  auto sfn = sv->GetAnalysisFunction(gbaThumb, base);
  auto sym = sv->GetSymbolByAddress(base);
  CHECK_MSG(sym && sym->GetShortName() == "BIOS_CpuSet",
            "mixed Thumb->ARM SWI wrapper was not recognized as BIOS_CpuSet (got "
                << (sym ? sym->GetShortName() : "<none>")
                << ", bbs=" << (sfn ? sfn->GetBasicBlocks().size() : 0)
                << ", hlil=\n" << (sfn ? dump_hlil(sfn) : "<null>") << ")");
}

TEST_CASE("Thumb ARMCC switch helper (tbl_reg!=r0) and ARM/Thumb inline switch clobber guards") {
  auto gbaArm = Platform::GetByName("gba-arm");
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaArm && gbaThumb);

  // 1. Thumb-mode ARMCC __ARM_common_switch8 helper using `mov r1, lr` (tbl_reg == 1 != r0) -> structural detection!
  {
    const uint64_t base = 0x08000000ULL;
    std::vector<uint8_t> code(0x80, 0);
    // Helper @ +0x40 (Thumb):
    //   push {r1, r2}   (B406, distinct from GCC B402/B403)
    //   mov  r1, lr     (4671)
    //   subs r1, #1     (3901)
    //   ldrb r2, [r1,#0](780A, bits[5:3] == 1 for tbl_reg=r1)
    //   cmp  r0, r2     (4290)
    //   bcs  +2         (D201)
    //   ldrb r2, [r1,r0](5C0A)
    //   add  lr, r2     (4496)
    //   pop  {r1, r2}   (BC06)
    //   bx   lr         (4770)
    put16(code, 0x40, {0xB406U, 0x4671U, 0x3901U, 0x780AU, 0x4290U, 0xD201U, 0x5C0AU, 0x4496U, 0xBC06U, 0x4770U});
    auto v = make_view(gbaThumb, base, code, true);
    const auto helpers = armgame::analysis::detect_and_store_switch_helpers(v);
    bool found = false;
    for (const auto& h : helpers) {
      if (h.address == base + 0x40 && h.kind == armgame::analysis::SwitchHelperKind::ArmccSwitch8 &&
          h.index_reg == 0U) {
        found = true;
      }
    }
    CHECK_MSG(found, "Thumb-mode ARMCC switch helper with tbl_reg=r1 must be structurally detected");
  }

  // 2. Inline ARM `ldrls pc, [pc, r0, lsl #2]` with intervening `ldrh r4, [r5]` (L=1, bit20=1, NOT flag-setting!)
  //    MUST recover the switch; while intervening `mov r0, r4` (writes idx_reg r0) MUST NOT recover!
  {
    const uint64_t base = 0x08000000ULL;
    auto build_arm_sw = [&](uint32_t middle_insn) {
      std::vector<uint8_t> code(0x80, 0);
      // +0x00: cmp r0, #1          (E3500001)
      // +0x04: <middle_insn>
      // +0x08: ldrls pc, [pc, r0, lsl #2] (979FF100)  table_va = +0x10
      // +0x0C: bx lr               (E12FFF1E)
      // +0x10: .word base+0x20, base+0x28
      // +0x20: mov r0, #1; bx lr
      // +0x28: mov r0, #2; bx lr
      put32(code, 0x00, {0xE3500001U, middle_insn, 0x979FF100U, 0xE12FFF1EU,
                         static_cast<uint32_t>(base + 0x20), static_cast<uint32_t>(base + 0x28)});
      put32(code, 0x20, {0xE3A00001U, 0xE12FFF1EU, 0xE3A00002U, 0xE12FFF1EU});
      auto v = make_view(gbaArm, base, code);
      v->AddFunctionForAnalysis(gbaArm, base);
      v->UpdateAnalysisAndWait();
      return v;
    };
    // Benign `ldrh r4, [r5]` (0xE1D540B0: op_class=0, bit20=1 (L), bit7=1, bit4=1, op2=1)
    auto v_ok = build_arm_sw(0xE1D540B0U);
    auto f_ok = v_ok->GetAnalysisFunction(gbaArm, base);
    REQUIRE(f_ok != nullptr);
    CHECK_MSG(f_ok->GetIndirectBranchesAt(gbaArm->GetArchitecture(), base + 0x08).size() == 2U,
              "benign LDRH between CMP and LDRLS PC must NOT abort ARM inline switch recovery");

    // Clobbering `mov r0, r4` (0xE1A00004: overwrites idx_reg r0 without setting flags!)
    auto v_clob = build_arm_sw(0xE1A00004U);
    auto f_clob = v_clob->GetAnalysisFunction(gbaArm, base);
    REQUIRE(f_clob != nullptr);
    CHECK_MSG(f_clob->GetIndirectBranchesAt(gbaArm->GetArchitecture(), base + 0x08).empty(),
              "intervening mov r0, r4 (clobbering idx_reg) must abort ARM inline switch recovery");

    // Clobbering `swp r0, r4, [r5]` (0xE1050094), `vmrs apsr_nzcv, fpscr` (0xEEF1FA10),
    // and `vmov r0, r1, d0` (0xEC510B10) must abort ARM inline switch recovery.
    for (uint32_t clob_w : {0xE1050094U, 0xEEF1FA10U, 0xEC510B10U}) {
      auto ctrArm = Platform::GetByName("ctr-arm11");
      REQUIRE(ctrArm != nullptr);
      std::vector<uint8_t> code(0x80, 0);
      put32(code, 0x00, {0xE3500001U, clob_w, 0x979FF100U, 0xE12FFF1EU,
                         static_cast<uint32_t>(base + 0x20), static_cast<uint32_t>(base + 0x28)});
      put32(code, 0x20, {0xE3A00001U, 0xE12FFF1EU, 0xE3A00002U, 0xE12FFF1EU});
      auto vc = make_view(ctrArm, base, code);
      vc->AddFunctionForAnalysis(ctrArm, base);
      vc->UpdateAnalysisAndWait();
      auto fc = vc->GetAnalysisFunction(ctrArm, base);
      REQUIRE(fc != nullptr);
      REQUIRE(fc->GetBasicBlockAtAddress(ctrArm->GetArchitecture(), base + 0x08) != nullptr);
      CHECK_MSG(fc->GetIndirectBranchesAt(ctrArm->GetArchitecture(), base + 0x08).empty(),
                "intervening clobber word 0x" << std::hex << clob_w << " must abort ARM inline switch recovery");
    }
  }
}

TEST_CASE("Switch table DataVariable guards preserve overlapping user DataVariables") {
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaThumb != nullptr);

  const uint64_t base = 0x08000000ULL;
  std::vector<uint8_t> code(0x80, 0);
  auto view = make_view(gbaThumb, base, code);

  // Case 1: User-defined array starting BEFORE table_addr and overlapping into it.
  view->DefineUserDataVariable(base + 0x20, Type::ArrayType(Type::IntegerType(1, false), 16));
  armgame::analysis::ParsedSwitchTable tbl1;
  tbl1.table_addr = base + 0x24;
  tbl1.table_bytes = 8;
  tbl1.elem_size = 1;
  armgame::analysis::define_switch_table_datavar(view, tbl1);

  DataVariable dv1;
  REQUIRE(view->GetDataVariableAtAddress(base + 0x24, dv1));
  CHECK_MSG(dv1.address == base + 0x20 && !dv1.autoDiscovered,
            "overlapping user DataVariable before table_addr was clobbered");

  // Case 2: User-defined DataVariable starting INSIDE (table_addr, table_end).
  view->DefineUserDataVariable(base + 0x44, Type::IntegerType(4, false));
  armgame::analysis::ParsedSwitchTable tbl2;
  tbl2.table_addr = base + 0x40;
  tbl2.table_bytes = 8;
  tbl2.elem_size = 1;
  armgame::analysis::define_switch_table_datavar(view, tbl2);

  DataVariable dv2;
  CHECK_MSG(!view->GetDataVariableAtAddress(base + 0x40, dv2),
            "auto switch table was created over an interior user DataVariable");
  REQUIRE(view->GetDataVariableAtAddress(base + 0x44, dv2));
  CHECK_MSG(dv2.address == base + 0x44 && !dv2.autoDiscovered,
            "interior user DataVariable was clobbered");
}

TEST_CASE("Thumb1Architecture::AnalyzeBasicBlocks records invalid entry blocks and stops at next function") {
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaThumb != nullptr);

  const uint64_t base = 0x08000000ULL;
  std::vector<uint8_t> code(0x80, 0);
  // Seed a GCC Thumb-1 switch helper at +0x00 so Thumb1Architecture::AnalyzeBasicBlocks runs its custom path.
  put16(code, 0x00, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});
  // Invalid Thumb-1 opcode at +0x40 (0xE800 is rejected in Thumb-1).
  put16(code, 0x40, {0xE800, 0x4770});
  // Adjacent functions at +0x60 (`movs r0, #1`, falls through) and +0x62 (`movs r0, #2; bx lr`).
  put16(code, 0x60, {0x2001, 0x2002, 0x4770});

  auto view = make_view(gbaThumb, base, code);
  view->AddFunctionForAnalysis(gbaThumb, base + 0x40);
  view->AddFunctionForAnalysis(gbaThumb, base + 0x60);
  view->AddFunctionForAnalysis(gbaThumb, base + 0x62);
  view->UpdateAnalysisAndWait();

  auto bad_fn = view->GetAnalysisFunction(gbaThumb, base + 0x40);
  REQUIRE(bad_fn != nullptr);
  const auto bad_bbs = bad_fn->GetBasicBlocks();
  REQUIRE(bad_bbs.size() == 1U);
  CHECK_MSG(bad_bbs[0]->HasInvalidInstructions(), "expected invalid-entry block to be marked invalid");
  CHECK_MSG(bad_bbs[0]->GetLength() == 2U, "expected invalid-entry block length 2, got " << bad_bbs[0]->GetLength());

  auto ft_fn = view->GetAnalysisFunction(gbaThumb, base + 0x60);
  REQUIRE(ft_fn != nullptr);
  const auto ft_bbs = ft_fn->GetBasicBlocks();
  REQUIRE(ft_bbs.size() == 1U);
  CHECK_MSG(ft_bbs[0]->GetEnd() == base + 0x62,
            "expected fallthrough function to stop at next function start 0x" << std::hex << (base + 0x62)
                                                                            << ", got 0x" << ft_bbs[0]->GetEnd());
  CHECK_MSG(ft_bbs[0]->IsFallThroughToFunction(), "expected fallthrough block flag to be set");
}

TEST_CASE("Nested, veneer-reached, and mixed ARM->Thumb Thumb-1 switch helpers recover cleanly") {
  // 1. Nested GCC __gnu_thumb1_case_uqi switches (Switch #2 inside case 1 of Switch #1).
  {
    auto gbaThumb = Platform::GetByName("gba-thumb");
    REQUIRE(gbaThumb != nullptr);
    const uint64_t base = 0x08000000ULL;
    std::vector<uint8_t> code(0x120, 0);

    // Unnamed GCC __gnu_thumb1_case_uqi @ +0x80
    put16(code, 0x80, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});

    // +0x00: cmp r0, #1; bhi +0x3C (pc=0x06, delta=0x36 => imm8=0x1B => 0xD81B); bl +0x80
    put16(code, 0x00, {0x2801, 0xD81B});
    put_thumb_bl(code, 0x04, base + 0x04, base + 0x80);
    // +0x08: outer table[2] = {1 (-> 0x0A), 3 (-> 0x0E)}
    code[0x08] = 1;
    code[0x09] = 3;
    // +0x0A: outer case 0: movs r0, #10; bx lr
    put16(code, 0x0A, {0x200A, 0x4770});
    // +0x0E: outer case 1 -> inner switch on r1: movs r0, r1; cmp r0, #2; bhi +0x38 (pc=0x16, delta=0x22 => 0xD811); bl +0x80
    put16(code, 0x0E, {0x0008, 0x2802, 0xD811});
    put_thumb_bl(code, 0x14, base + 0x14, base + 0x80);
    // +0x18: inner table[3] = {2 (-> 0x1C), 4 (-> 0x20), 6 (-> 0x24)}, pad=0
    code[0x18] = 2;
    code[0x19] = 4;
    code[0x1A] = 6;
    code[0x1B] = 0;
    put16(code, 0x1C, {0x2029, 0x4770}); // 0x29 (41)
    put16(code, 0x20, {0x202A, 0x4770}); // 0x2A (42)
    put16(code, 0x24, {0x202B, 0x4770}); // 0x2B (43)
    put16(code, 0x38, {0x202C, 0x4770}); // 0x2C (44, inner default)
    put16(code, 0x3C, {0x2063, 0x4770}); // 0x63 (99, outer default)

    auto view = make_view(gbaThumb, base, code);
    view->AddFunctionForAnalysis(gbaThumb, base);
    view->UpdateAnalysisAndWait();

    DataVariable dv_outer, dv_inner;
    CHECK_MSG(view->GetDataVariableAtAddress(base + 0x08, dv_outer) && dv_outer.address == base + 0x08,
              "expected outer switch table DataVar at +0x08");
    CHECK_MSG(view->GetDataVariableAtAddress(base + 0x18, dv_inner) && dv_inner.address == base + 0x18,
              "expected inner switch table DataVar at +0x18");

    auto fn = view->GetAnalysisFunction(gbaThumb, base);
    REQUIRE(fn != nullptr);
    const std::string hlil = dump_hlil(fn);
    CHECK_MSG(hlil.find("0xa") != std::string::npos && hlil.find("0x29") != std::string::npos &&
                  hlil.find("0x2a") != std::string::npos && hlil.find("0x2b") != std::string::npos &&
                  hlil.find("0x2c") != std::string::npos && hlil.find("0x63") != std::string::npos,
              "nested Thumb-1 switches missing leaf constants in HLIL:\n" << hlil);
  }

  // 2. Veneer-reached ARMCC __ARM_common_switch8 (Thumb `bl veneer` -> ARM helper on GBA Thumb-1).
  {
    auto gbaThumb = Platform::GetByName("gba-thumb");
    REQUIRE(gbaThumb != nullptr);
    const uint64_t base = 0x08000000ULL;
    std::vector<uint8_t> code(0x100, 0);

    // Thumb->ARM veneer @ +0x80: bx pc; nop; b +0xA0 (pc=0x8C, delta=0x14 => imm24=5 => 0xEA000005)
    put16(code, 0x80, {0x4778, 0x46C0});
    put32(code, 0x84, {0xEA000005});
    // ARM-mode RVCT __ARM_common_switch8 @ +0xA0
    put32(code, 0xA0, {0xE55EC001, 0xE150000C, 0x21A0000C, 0xE7DEC000, 0xE08EE08C, 0xE12FFF1E});

    // Thumb caller @ +0x00: bl +0x80 (veneer -> helper)
    put_thumb_bl(code, 0x00, base + 0x00, base + 0x80);
    code[0x04] = 2; // N = 2
    code[0x05] = 2; // +0x04 + 4 = +0x08
    code[0x06] = 4; // +0x04 + 8 = +0x0C
    code[0x07] = 6; // +0x04 + 12 = +0x10 (default)
    put16(code, 0x08, {0x2011, 0x4770}); // 0x11
    put16(code, 0x0C, {0x2022, 0x4770}); // 0x22
    put16(code, 0x10, {0x2033, 0x4770}); // 0x33

    auto view = make_view(gbaThumb, base, code);
    view->AddFunctionForAnalysis(gbaThumb, base);
    view->UpdateAnalysisAndWait();

    auto fn = view->GetAnalysisFunction(gbaThumb, base);
    REQUIRE(fn != nullptr);
    const std::string hlil = dump_hlil(fn);
    CHECK_MSG(hlil.find("switch") != std::string::npos && hlil.find("0x11") != std::string::npos &&
                  hlil.find("0x22") != std::string::npos && hlil.find("0x33") != std::string::npos,
              "veneer-reached Thumb-1 switch helper failed, HLIL:\n" << hlil);
  }

  // 3. Mixed ARM-entry function (`nds-arm9`) branching via ARM pointer table into a Thumb-1 switch helper block!
  {
    auto nds9Arm = Platform::GetByName("nds-arm9");
    REQUIRE(nds9Arm != nullptr);
    const uint64_t base = 0x02000000ULL;
    std::vector<uint8_t> code(0x100, 0);

    // ARM-mode RVCT __ARM_common_switch8 @ +0xA0
    put32(code, 0xA0, {0xE55EC001, 0xE150000C, 0x21A0000C, 0xE7DEC000, 0xE08EE08C, 0xE12FFF1E});

    // ARM entry @ +0x00: cmp r0, #1; ldrls pc, [pc, r0, lsl #2]; b +0x38 (default); table @ +0x0C
    put32(code, 0x00, {0xE3500001U, 0x979FF100U, 0xEA00000AU,
                       static_cast<uint32_t>(base + 0x14), static_cast<uint32_t>((base + 0x1C) | 1U)});
    // +0x14 (ARM case 0): mov r0, #5; bx lr
    put32(code, 0x14, {0xE3A00005U, 0xE12FFF1EU});
    // +0x1C (Thumb case 1): movs r0, r1; nop; blx +0xA0
    put16(code, 0x1C, {0x0008, 0x46C0});
    put_thumb_blx_arm(code, 0x20, base + 0x20, base + 0xA0);
    // +0x24: switch8 table: N=2, off0=2 (+0x28), off1=4 (+0x2C), def=6 (+0x30)
    code[0x24] = 2;
    code[0x25] = 2;
    code[0x26] = 4;
    code[0x27] = 6;
    put16(code, 0x28, {0x2033, 0x4770}); // 0x33
    put16(code, 0x2C, {0x2034, 0x4770}); // 0x34
    put16(code, 0x30, {0x2035, 0x4770}); // 0x35
    // +0x38 (ARM default): mov r0, #0; bx lr
    put32(code, 0x38, {0xE3A00000U, 0xE12FFF1EU});

    auto view = make_view(nds9Arm, base, code);
    view->AddFunctionForAnalysis(nds9Arm, base);
    view->UpdateAnalysisAndWait();

    DataVariable dv_thumb_tbl;
    CHECK_MSG(view->GetDataVariableAtAddress(base + 0x24, dv_thumb_tbl) && dv_thumb_tbl.address == base + 0x24,
              "expected Thumb switch table DataVar at +0x24 in mixed ARM-entry function");

    auto fn = view->GetAnalysisFunction(nds9Arm, base);
    REQUIRE(fn != nullptr);
    const std::string hlil = dump_hlil(fn);
    CHECK_MSG(hlil.find("return 5") != std::string::npos && hlil.find("0x33") != std::string::npos &&
                  hlil.find("0x34") != std::string::npos && hlil.find("0x35") != std::string::npos,
              "mixed ARM->Thumb switch helper missing constants in HLIL:\n" << hlil);
  }
}

TEST_CASE("Thumb-1 switch helper respects user indirect branch overrides and reflects live table edits") {
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaThumb != nullptr);
  const uint64_t base = 0x08000000ULL;

  auto make_uqi_code = [&]() {
    std::vector<uint8_t> code(0x100, 0);
    put16(code, 0x80, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});
    put16(code, 0x00, {0x2802, 0xD809});
    put_thumb_bl(code, 0x04, base + 0x04, base + 0x80);
    code[0x08] = 2; // -> +0x0C
    code[0x09] = 4; // -> +0x10
    code[0x0A] = 6; // -> +0x14
    code[0x0B] = 0;
    put16(code, 0x0C, {0x200B, 0x4770}); // 0x0B
    put16(code, 0x10, {0x2016, 0x4770}); // 0x16
    put16(code, 0x14, {0x2021, 0x4770}); // 0x21
    put16(code, 0x18, {0x204D, 0x4770}); // 0x4D (default)
    put16(code, 0x1C, {0x2058, 0x4770}); // 0x58 (alternate case target for live edit)
    return code;
  };

  // 1. Non-tautological superset user override: adding an extra target (+0x1C) keeps all 3 table blocks
  //    present in the function, proving both try_thumb1_switch_helper and lifted_rewrites honor the override.
  {
    auto view = make_view(gbaThumb, base, make_uqi_code());
    view->AddFunctionForAnalysis(gbaThumb, base);
    view->UpdateAnalysisAndWait();

    auto fn = view->GetAnalysisFunction(gbaThumb, base);
    REQUIRE(fn != nullptr);
    auto arch = gbaThumb->GetArchitecture();
    CHECK(fn->GetIndirectBranchesAt(arch, base + 0x04).size() == 3U);
    CHECK(dump_hlil(fn).find("switch") != std::string::npos);

    fn->SetUserIndirectBranches(arch, base + 0x04,
                                {ArchAndAddr(arch, base + 0x0C), ArchAndAddr(arch, base + 0x10),
                                 ArchAndAddr(arch, base + 0x14), ArchAndAddr(arch, base + 0x1C)});
    view->UpdateAnalysisAndWait();

    const auto ibs = fn->GetIndirectBranchesAt(arch, base + 0x04);
    REQUIRE(ibs.size() == 4U);
    for (const auto& ib : ibs) {
      CHECK_MSG(!ib.autoDefined, "user indirect branch override was clobbered by auto recovery");
    }
    CHECK_MSG(fn->GetBasicBlockAtAddress(arch, base + 0x1C) != nullptr,
              "expected user-added target block +0x1C in CFG");
    CHECK_MSG(dump_hlil(fn).find("switch") == std::string::npos,
              "lifted_rewrites must not contradict mismatched superset user indirect branches");
  }

  // 2. Automatic live byte edit >24 bytes into a 30-entry inline switch table (NO manual fn->Reanalyze()).
  {
    std::vector<uint8_t> code(0x100, 0);
    put16(code, 0x80, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});
    // +0x00: cmp r0, #29 (0x281D); bhi +0x32 (pc=0x06, delta=0x2C => imm8=0x16 => 0xD816); bl +0x80
    put16(code, 0x00, {0x281D, 0xD816});
    put_thumb_bl(code, 0x04, base + 0x04, base + 0x80);
    // +0x08..+0x25: 30-byte table targeting +0x26 (off=15) and +0x2A (off=17).
    for (size_t k = 0; k < 30; ++k) {
      code[0x08 + k] = (k % 2 == 0) ? 15 : 17;
    }
    put16(code, 0x26, {0x200B, 0x4770}); // 0x0B
    put16(code, 0x2A, {0x2016, 0x4770}); // 0x16
    put16(code, 0x2E, {0x2058, 0x4770}); // 0x58 (alternate case target for live edit)
    put16(code, 0x32, {0x204D, 0x4770}); // 0x4D (default)

    auto view = make_view(gbaThumb, base, code);
    view->AddFunctionForAnalysis(gbaThumb, base);
    view->UpdateAnalysisAndWait();

    auto fn = view->GetAnalysisFunction(gbaThumb, base);
    REQUIRE(fn != nullptr);
    CHECK(dump_hlil(fn).find("0x58") == std::string::npos);

    // Patch entry #28 at +0x24 (28 bytes into the table, outside the 24-byte lookback window)
    // and rely solely on EditInvalidationNotification + UpdateAnalysisAndWait() (no manual Reanalyze).
    const uint8_t new_off = 19; // 0x08 + 2*19 = 0x2E
    REQUIRE(view->Write(base + 0x24, &new_off, 1) == 1);
    view->UpdateAnalysisAndWait();

    bool saw_2e = false;
    for (const auto& ib : fn->GetIndirectBranchesAt(gbaThumb->GetArchitecture(), base + 0x04)) {
      if (ib.destAddr == base + 0x2E) saw_2e = true;
    }
    CHECK_MSG(saw_2e, "expected automatic live-edit invalidation to pick up +0x2E from entry #28");
    const std::string hlil = dump_hlil(fn);
    CHECK_MSG(hlil.find("0x58") != std::string::npos, "expected live-edited case constant 0x58 in HLIL:\n" << hlil);
  }
}

TEST_CASE("Thumb-1 switch neutralizes synthetic table jump, preserves tail-called default, and survives BNDB reopen") {
  // 1. Inline table bytes matching Thumb `bx r3` (0x4718 = {0x18, 0x47}) must NEVER be fed to match_call_via.
  {
    auto gbaThumb = Platform::GetByName("gba-thumb");
    REQUIRE(gbaThumb != nullptr);
    const uint64_t base = 0x08000000ULL;
    std::vector<uint8_t> code(0x100, 0);

    put16(code, 0xC0, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});
    // +0x00: cmp r0, #1; bhi +0xA0 (pc=0x06, delta=0x9A => imm8=0x4D => 0xD84D); bl +0xC0
    put16(code, 0x00, {0x2801, 0xD84D});
    put_thumb_bl(code, 0x04, base + 0x04, base + 0xC0);
    // +0x08: table bytes {0x18, 0x47} == Thumb `bx r3` (0x4718)! Targets: +0x38, +0x96.
    code[0x08] = 0x18;
    code[0x09] = 0x47;
    put16(code, 0x38, {0x2011, 0x4770}); // 0x11
    put16(code, 0x96, {0x2022, 0x4770}); // 0x22
    put16(code, 0xA0, {0x2033, 0x4770}); // 0x33 (default)

    auto view = make_view(gbaThumb, base, code);
    view->AddFunctionForAnalysis(gbaThumb, base);
    view->UpdateAnalysisAndWait();

    auto fn = view->GetAnalysisFunction(gbaThumb, base);
    REQUIRE(fn != nullptr);
    auto lifted = fn->GetLiftedIL();
    REQUIRE(lifted != nullptr);
    for (size_t i = 0; i < lifted->GetInstructionCount(); ++i) {
      const auto ins = lifted->GetInstruction(i);
      CHECK_MSG(ins.operation != LLIL_TAILCALL,
                "synthetic table jump was wrongly rewritten to LLIL_TAILCALL via raw table bytes");
    }
    const std::string hlil = dump_hlil(fn);
    CHECK_MSG(hlil.find("switch") != std::string::npos && hlil.find("0x11") != std::string::npos &&
                  hlil.find("0x22") != std::string::npos && hlil.find("0x33") != std::string::npos,
              "expected clean HLIL switch despite bx-r3-shaped table bytes:\n" << hlil);
  }

  // 2. ARMCC __ARM_common_switch8 whose default_target starts an existing function must tail-call it, not drop it.
  {
    auto nds9Thumb = Platform::GetByName("nds-arm9-thumb");
    REQUIRE(nds9Thumb != nullptr);
    const uint64_t base = 0x02000000ULL;
    std::vector<uint8_t> code(0x100, 0);

    put32(code, 0x80, {0xE55EC001, 0xE150000C, 0x21A0000C, 0xE7DEC000, 0xE08EE08C, 0xE12FFF1E});
    put_thumb_blx_arm(code, 0x00, base + 0x00, base + 0x80);
    code[0x04] = 3;
    code[0x05] = 3; // +0x0A
    code[0x06] = 5; // +0x0E
    code[0x07] = 7; // +0x12
    code[0x08] = 9; // +0x16 (existing function!)
    code[0x09] = 0;
    put16(code, 0x0A, {0x200A, 0x4770});
    put16(code, 0x0E, {0x2014, 0x4770});
    put16(code, 0x12, {0x201E, 0x4770});
    put16(code, 0x16, {0x2063, 0x4770});

    auto view = make_view(nds9Thumb, base, code);
    view->DefineAutoSymbol(new Symbol(FunctionSymbol, "switch_default_tail", base + 0x16));
    view->AddFunctionForAnalysis(nds9Thumb, base + 0x16);
    view->AddFunctionForAnalysis(nds9Thumb, base + 0x00);
    view->UpdateAnalysisAndWait();

    auto fn = view->GetAnalysisFunction(nds9Thumb, base + 0x00);
    REQUIRE(fn != nullptr);
    const std::string hlil = dump_hlil(fn);
    CHECK_MSG(hlil.find("switch") != std::string::npos && hlil.find("switch_default_tail") != std::string::npos &&
                  hlil.find("0xa") != std::string::npos && hlil.find("0x14") != std::string::npos &&
                  hlil.find("0x1e") != std::string::npos,
              "expected tail-called default_target preserved in HLIL:\n" << hlil);
  }

  // 3. Thumb-1 switch helper function survives .bndb save & reopen cleanly with 0 translation errors.
  {
    struct TransErrCapture final : public LogListener {
      std::mutex mu;
      std::vector<std::string> errors;
      void LogMessage(size_t, BNLogLevel level, const std::string& msg, const std::string&, size_t) override {
        if (level >= ErrorLog &&
            (msg.find("Failed to translate saved") != std::string::npos ||
             msg.find("Unable to restore arch id mappings") != std::string::npos)) {
          std::lock_guard<std::mutex> lk(mu);
          errors.push_back(msg);
        }
      }
      BNLogLevel GetLogLevel() override { return ErrorLog; }
    };

    auto nds9Thumb = Platform::GetByName("nds-arm9-thumb");
    REQUIRE(nds9Thumb != nullptr);
    const uint64_t base = 0x02000000ULL;
    std::vector<uint8_t> code(0x100, 0);
    put32(code, 0x80, {0xE55EC001, 0xE150000C, 0x21A0000C, 0xE7DEC000, 0xE08EE08C, 0xE12FFF1E});
    put_thumb_blx_arm(code, 0x00, base + 0x00, base + 0x80);
    code[0x04] = 3;
    code[0x05] = 3;
    code[0x06] = 5;
    code[0x07] = 7;
    code[0x08] = 9;
    code[0x09] = 0;
    put16(code, 0x0A, {0x200A, 0x4770});
    put16(code, 0x0E, {0x2014, 0x4770});
    put16(code, 0x12, {0x201E, 0x4770});
    put16(code, 0x16, {0x2063, 0x4770});

    struct ScopedListener {
      LogListener* l;
      explicit ScopedListener(LogListener* listener) : l(listener) { LogListener::RegisterLogListener(l); }
      ~ScopedListener() { LogListener::UnregisterLogListener(l); }
    };
    struct ScopedTempFile {
      std::filesystem::path p;
      explicit ScopedTempFile(std::filesystem::path path) : p(std::move(path)) {
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
      ~ScopedTempFile() {
        std::error_code ec;
        std::filesystem::remove(p, ec);
      }
    };

    struct ScopedViewClose {
      Ref<BinaryView> bv;
      explicit ScopedViewClose(Ref<BinaryView> v) : bv(std::move(v)) {}
      ~ScopedViewClose() {
        if (bv && bv->GetFile()) bv->GetFile()->Close();
      }
    };

    ScopedTempFile tmp(std::filesystem::temp_directory_path() / "armgame_thumb1_switch_reopen.bndb");

    {
      DataBuffer buf(code.data(), code.size());
      const std::string opts =
          R"({"loader.architecture":"thumb-v5te","loader.platform":"nds-arm9-thumb","loader.imageBase":33554432,"loader.entryPointOffset":0,"analysis.linearSweep.autorun":false,"analysis.pointerSweep.autorun":false})";
      ScopedViewClose closer(Load(buf, false, opts));
      auto& bv = closer.bv;
      REQUIRE(bv != nullptr);
      bv->AddFunctionForAnalysis(nds9Thumb, base);
      bv->UpdateAnalysisAndWait();
      REQUIRE(bv->CreateDatabase(tmp.p.string()));
    }

    TransErrCapture cap;
    {
      ScopedListener guard(&cap);
      ScopedViewClose closer(Load(tmp.p.string(), true));
      auto& bv2 = closer.bv;
      REQUIRE(bv2 != nullptr);
      bv2->UpdateAnalysisAndWait();

      DataVariable dv;
      CHECK_MSG(bv2->GetDataVariableAtAddress(base + 0x04, dv) && dv.address == base + 0x04,
                "expected switch table DataVar preserved across reopen");
      auto fn2 = bv2->GetAnalysisFunction(nds9Thumb, base);
      REQUIRE(fn2 != nullptr);
      CHECK(fn2->GetIndirectBranchesAt(nds9Thumb->GetArchitecture(), base).size() == 4U);
      const std::string hlil2 = dump_hlil(fn2);
      CHECK_MSG(hlil2.find("switch") != std::string::npos && hlil2.find("0xa") != std::string::npos &&
                    hlil2.find("0x14") != std::string::npos && hlil2.find("0x1e") != std::string::npos &&
                    hlil2.find("0x63") != std::string::npos,
                "Thumb-1 switch HLIL degraded after .bndb reopen:\n" << hlil2);
    }

    CHECK_MSG(cap.errors.empty(), "Thumb-1 switch reopen produced translation errors: "
                                      << (cap.errors.empty() ? "" : cap.errors[0]));
  }
}

} // namespace

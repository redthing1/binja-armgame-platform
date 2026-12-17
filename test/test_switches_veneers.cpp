#include "analysis/switch_helpers.hpp"
#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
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

TEST_CASE("ARMCC __ARM_common_switch8 recovers Pass-1 CFG, table DataVar, and HLIL switch without symbols") {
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

TEST_CASE("GCC __gnu_thumb1_case_uqi recovers Pass-1 CFG, table DataVar, and HLIL switch without symbols") {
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

} // namespace

#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace {

using namespace BinaryNinja;
using namespace armgame::test;

TEST_CASE("all platforms register with related ARM/Thumb pairs and Clang target triples") {
  const char* names[] = {
      "gba-arm",    "gba-thumb",  "nds-arm9",   "nds-arm9-thumb", "nds-arm7",
      "nds-arm7-thumb", "ctr-arm11", "ctr-arm11-thumb", "nx-aarch64", "nx-aarch32",
      "nx-aarch32-thumb",
  };
  for (const char* name : names) {
    auto p = Platform::GetByName(name);
    REQUIRE(p != nullptr);
    CHECK(p->GetSystemCallConvention() != nullptr);
    auto libs = p->GetTypeLibrariesByName("SYSCALLS");
    REQUIRE(!libs.empty() && libs[0] != nullptr);
    CHECK_MSG(!libs[0]->GetNamedObjects().empty(), name << " SYSCALLS has no named objects");
  }
  // Verify BIOS structs referenced by GBA/NDS SYSCALLS are defined inside SYSCALLS itself (no dangling NTRs).
  {
    auto gbaLibs = Platform::GetByName("gba-arm")->GetTypeLibrariesByName("SYSCALLS");
    REQUIRE(!gbaLibs.empty());
    for (const char* ty : {"GbaBgAffineSrc", "GbaBgAffineDst", "GbaObjAffineSrc", "GbaObjAffineDst",
                           "GbaBitUnPackParam", "GbaMultiBootParam", "BiosDivOut"}) {
      CHECK_MSG(gbaLibs[0]->GetNamedType(QualifiedName(ty)) != nullptr, "missing " << ty << " in gba SYSCALLS");
    }
    auto ndsLibs = Platform::GetByName("nds-arm7")->GetTypeLibrariesByName("SYSCALLS");
    REQUIRE(!ndsLibs.empty());
    CHECK(ndsLibs[0]->GetNamedType(QualifiedName("NdsBitUnPackParam")) != nullptr);
    CHECK(ndsLibs[0]->GetNamedType(QualifiedName("BiosDivOut")) != nullptr);
  }

  auto check_pair = [](const char* aName, const char* bName) {
    auto a = Platform::GetByName(aName);
    auto b = Platform::GetByName(bName);
    REQUIRE(a && b);
    auto rb = a->GetRelatedPlatform(b->GetArchitecture());
    auto ra = b->GetRelatedPlatform(a->GetArchitecture());
    CHECK_MSG(rb && rb->GetName() == bName, aName << " -> " << (rb ? rb->GetName() : "null"));
    CHECK_MSG(ra && ra->GetName() == aName, bName << " -> " << (ra ? ra->GetName() : "null"));
  };
  check_pair("gba-arm", "gba-thumb");
  check_pair("nds-arm9", "nds-arm9-thumb");
  check_pair("nds-arm7", "nds-arm7-thumb");
  check_pair("ctr-arm11", "ctr-arm11-thumb");
  check_pair("nx-aarch32", "nx-aarch32-thumb");

  // Verify Clang target triples via AdjustTypeParserInput on all 5 platform families.
  auto parser = TypeParser::GetDefault();
  REQUIRE(parser != nullptr);
  auto check_triple = [&](const char* platName, const char* expectedTriple) {
    auto p = Platform::GetByName(platName);
    std::vector<std::string> args{"-target", "x86_64-pc-linux-gnu"};
    std::vector<std::pair<std::string, std::string>> sources;
    p->AdjustTypeParserInput(parser, args, sources);
    bool found = false;
    for (size_t i = 0; i + 1 < args.size(); ++i) {
      if (args[i] == "-target" && args[i + 1] == expectedTriple) found = true;
    }
    CHECK_MSG(found, platName << " expected triple " << expectedTriple);
  };
  check_triple("gba-arm", "armv4t-none-eabi");
  check_triple("nds-arm9", "armv5te-none-eabi");
  check_triple("nds-arm7", "armv4t-none-eabi");
  check_triple("ctr-arm11", "armv6k-none-eabihf");
  check_triple("ctr-arm11-thumb", "armv6k-none-eabihf");
  check_triple("nx-aarch32", "armv7a-none-eabihf");
  check_triple("nx-aarch32-thumb", "armv7a-none-eabihf");
  check_triple("nx-aarch64", "aarch64-none-elf");
}

TEST_CASE("GBA Thumb BIOS SWIs resolve BIOS_CpuSet and BIOS_Div r0/r1/r3 outputs") {
  auto plat = Platform::GetByName("gba-thumb");
  REQUIRE(plat != nullptr);
  std::vector<uint8_t> code;
  // swi #0x0B (BIOS_CpuSet) ; bx lr
  put16(code, 0, {0xDF0B, 0x4770});
  // swi #0x06 (BIOS_Div) ; add r0, r0, r1 ; add r0, r0, r3 ; bx lr
  put16(code, 8, {0xDF06, 0x1840, 0x18C0, 0x4770});

  auto view = make_view(plat, 0x08000000, code);
  view->AddFunctionForAnalysis(plat, 0x08000000);
  view->AddFunctionForAnalysis(plat, 0x08000008);
  view->UpdateAnalysisAndWait();

  CHECK(view->GetTypeByName(QualifiedName("GbaRomHeader")) != nullptr);

  auto fn0 = view->GetAnalysisFunction(plat, 0x08000000);
  REQUIRE(fn0 != nullptr);
  const std::string hlil0 = dump_hlil(fn0);
  CHECK_MSG(hlil0.find("BIOS_CpuSet") != std::string::npos, "hlil0:\n" << hlil0);

  auto fn1 = view->GetAnalysisFunction(plat, 0x08000008);
  REQUIRE(fn1 != nullptr);
  const std::string hlil1 = dump_hlil(fn1);
  CHECK_MSG(hlil1.find("BIOS_Div") != std::string::npos, "hlil1:\n" << hlil1);
  // r0 (quot), r1 (rem), r3 (abs_quot) all come from BIOS_Div -> no bogus arg3 for r3
  CHECK_MSG(hlil1.find("arg3") == std::string::npos, "hlil1:\n" << hlil1);
}

TEST_CASE("NDS ARM9 and ARM7 resolve distinct BIOS SWI tables") {
  auto nds9t = Platform::GetByName("nds-arm9-thumb");
  auto nds7t = Platform::GetByName("nds-arm7-thumb");
  REQUIRE(nds9t && nds7t);

  // swi #0x1F ; bx lr -> ARM9: BIOS_CustomPost, ARM7: BIOS_CustomHalt
  // swi #0x1A ; bx lr -> ARM7: BIOS_GetSineTable
  std::vector<uint8_t> code;
  put16(code, 0, {0xDF1F, 0x4770, 0xDF1A, 0x4770});

  auto v9 = make_view(nds9t, 0x02000000, code);
  v9->AddFunctionForAnalysis(nds9t, 0x02000000);
  v9->UpdateAnalysisAndWait();
  const std::string h9 = dump_hlil(v9->GetAnalysisFunction(nds9t, 0x02000000));
  CHECK_MSG(h9.find("BIOS_CustomPost") != std::string::npos, "h9:\n" << h9);

  auto v7 = make_view(nds7t, 0x02380000, code);
  v7->AddFunctionForAnalysis(nds7t, 0x02380000);
  v7->AddFunctionForAnalysis(nds7t, 0x02380004);
  v7->UpdateAnalysisAndWait();
  const std::string h7a = dump_hlil(v7->GetAnalysisFunction(nds7t, 0x02380000));
  const std::string h7b = dump_hlil(v7->GetAnalysisFunction(nds7t, 0x02380004));
  CHECK_MSG(h7a.find("BIOS_CustomHalt") != std::string::npos, "h7a:\n" << h7a);
  CHECK_MSG(h7b.find("BIOS_GetSineTable") != std::string::npos, "h7b:\n" << h7b);

  // Conditional ARM `swieq #0x00` (noreturn BIOS_SoftReset) MUST emit both SystemCall and
  // ARM-mode FalseBranch on both custom arm-v4t and hooked stock armv7 without switching to Thumb!
  auto arm4 = Architecture::GetByName("arm-v4t");
  auto armv7 = Architecture::GetByName("armv7");
  REQUIRE(arm4 && armv7);
  for (uint32_t id : arm4->GetAllIntrinsics()) {
    CHECK_MSG(!arm4->GetIntrinsicName(id).empty(), "custom arm-v4t must not expose empty-named intrinsics");
  }
  uint8_t swieq0[4] = {0x00, 0x00, 0x00, 0x0F}; // swieq #0x00
  for (auto* a : {arm4.GetPtr(), armv7.GetPtr()}) {
    InstructionInfo ii;
    REQUIRE(a->GetInstructionInfo(swieq0, 0x08000000ULL, 4, ii));
    bool has_sc = false, has_false_arm = false;
    for (size_t i = 0; i < ii.branchCount; ++i) {
      if (ii.branchType[i] == SystemCall) has_sc = true;
      if (ii.branchType[i] == FalseBranch && ii.branchTarget[i] == 0x08000004ULL &&
          ii.branchArch[i] == a->GetObject()) {
        has_false_arm = true;
      }
    }
    CHECK_MSG(has_sc && has_false_arm,
              "conditional swieq #0 must emit SystemCall + ARM-mode FalseBranch on " << a->GetName());
  }
  // End-to-end ARM function with conditional noreturn `swieq #0x00` keeps fallthrough block in ARM mode!
  auto gbaArm = Platform::GetByName("gba-arm");
  REQUIRE(gbaArm != nullptr);
  std::vector<uint8_t> ccode;
  // cmp r0, #0 (E3500000); swieq #0x00 (0F000000); mov r0, #1 (E3A00001); bx lr (E12FFF1E)
  put32(ccode, 0, {0xE3500000U, 0x0F000000U, 0xE3A00001U, 0xE12FFF1EU});
  auto cv = make_view(gbaArm, 0x08000000ULL, ccode);
  cv->AddFunctionForAnalysis(gbaArm, 0x08000000ULL);
  cv->UpdateAnalysisAndWait();
  auto cfn = cv->GetAnalysisFunction(gbaArm, 0x08000000ULL);
  REQUIRE(cfn != nullptr);
  for (const auto& bb : cfn->GetBasicBlocks()) {
    CHECK_MSG(bb->GetArchitecture()->GetName() == "arm-v4t",
              "fallthrough after conditional swieq must stay arm-v4t, got " << bb->GetArchitecture()->GetName());
  }
  const std::string ch = dump_hlil(cfn);
  CHECK_MSG(ch.find("BIOS_SoftReset") != std::string::npos && ch.find("return 1") != std::string::npos,
            "expected BIOS_SoftReset + fallthrough return 1 in HLIL, got:\n" << ch);
}

TEST_CASE("3DS CTR SVCs resolve multi-reg outputs and avoid CtrResult type duplication") {
  auto plat = Platform::GetByName("ctr-arm11");
  REQUIRE(plat != nullptr);
  std::vector<uint8_t> code;
  // fn0 @ 0x100000: svcSendSyncRequest wrapper: svc 0x32 ; bx lr
  put32(code, 0x00, {0xEF000032, 0xE12FFF1E});
  // fn1 @ 0x100010: svcConnectToPort wrapper:
  //   str r0, [sp, #-4]! ; svc 0x2D ; ldr r3, [sp], #4 ; str r1, [r3] ; bx lr
  put32(code, 0x10, {0xE52D0004, 0xEF00002D, 0xE49D3004, 0xE5831000, 0xE12FFF1E});
  // fn2 @ 0x100030: svcQueryMemory wrapper:
  //   push {r0, r1, r4-r6} ; svc 0x02 ; ldr r6, [sp] ; stm r6, {r1-r4} ;
  //   ldr r6, [sp, #4] ; str r5, [r6] ; add sp, sp, #8 ; pop {r4-r6} ; bx lr
  put32(code, 0x30,
        {0xE92D0073, 0xEF000002, 0xE59D6000, 0xE886001E, 0xE59D6004, 0xE5865000, 0xE28DD008, 0xE8BD0070, 0xE12FFF1E});

  auto view = make_view(plat, 0x00100000, code);
  view->AddFunctionForAnalysis(plat, 0x00100000);
  view->AddFunctionForAnalysis(plat, 0x00100010);
  view->AddFunctionForAnalysis(plat, 0x00100030);
  view->UpdateAnalysisAndWait();

  CHECK(view->GetTypeByName(QualifiedName("CtrThreadLocalRegion")) != nullptr);
  CHECK(view->GetTypeByName(QualifiedName("CtrResult")) != nullptr);
  CHECK(view->GetTypeByName(QualifiedName("CtrResult_1")) == nullptr);

  const std::string h0 = dump_hlil(view->GetAnalysisFunction(plat, 0x00100000));
  const std::string h1 = dump_hlil(view->GetAnalysisFunction(plat, 0x00100010));
  const std::string h2 = dump_hlil(view->GetAnalysisFunction(plat, 0x00100030));

  CHECK_MSG(h0.find("svcSendSyncRequest") != std::string::npos, "h0:\n" << h0);
  CHECK_MSG(h1.find("svcConnectToPort") != std::string::npos, "h1:\n" << h1);
  CHECK_MSG(h2.find("svcQueryMemory") != std::string::npos, "h2:\n" << h2);
  // svcQueryMemory defines r1..r5 -> none of r1..r5 should leak as undefined/arg registers!
  CHECK_MSG(h2.find("arg4") == std::string::npos, "h2:\n" << h2);
}

TEST_CASE("Switch NX AArch64 and AArch32 SVCs resolve cleanly via SYSCALLS") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  std::vector<uint8_t> code64;
  // fn0 @ 0x7100000000: svcSendSyncRequest: svc #0x21 ; ret
  put32(code64, 0x00, {0xD4000421, 0xD65F03C0});
  // fn1 @ 0x7100000010: svcGetInfo wrapper:
  //   str x0, [sp, #-16]! ; svc #0x29 ; ldr x2, [sp], #16 ; str x1, [x2] ; ret
  put32(code64, 0x10, {0xF81F0FE0, 0xD4000521, 0xF84107E2, 0xF9000041, 0xD65F03C0});

  auto v64 = make_view(nx64, 0x7100000000ULL, code64);
  v64->AddFunctionForAnalysis(nx64, 0x7100000000ULL);
  v64->AddFunctionForAnalysis(nx64, 0x7100000010ULL);
  v64->UpdateAnalysisAndWait();

  CHECK(v64->GetTypeByName(QualifiedName("NxThreadLocalRegion")) != nullptr);
  CHECK(v64->GetTypeByName(QualifiedName("NxResult")) != nullptr);
  CHECK(v64->GetTypeByName(QualifiedName("NxResult_1")) == nullptr);

  const std::string h64a = dump_hlil(v64->GetAnalysisFunction(nx64, 0x7100000000ULL));
  const std::string h64b = dump_hlil(v64->GetAnalysisFunction(nx64, 0x7100000010ULL));
  CHECK_MSG(h64a.find("svcSendSyncRequest") != std::string::npos, "h64a:\n" << h64a);
  CHECK_MSG(h64b.find("svcGetInfo") != std::string::npos, "h64b:\n" << h64b);

  auto nx32 = Platform::GetByName("nx-aarch32");
  REQUIRE(nx32 != nullptr);
  std::vector<uint8_t> code32;
  // svc #0x21 ; bx lr
  put32(code32, 0x00, {0xEF000021, 0xE12FFF1E});
  auto v32 = make_view(nx32, 0x00100000, code32);
  v32->AddFunctionForAnalysis(nx32, 0x00100000);
  v32->UpdateAnalysisAndWait();
  CHECK(v32->GetTypeByName(QualifiedName("NxThreadLocalRegion32")) != nullptr);
  const std::string h32 = dump_hlil(v32->GetAnalysisFunction(nx32, 0x00100000));
  CHECK_MSG(h32.find("svcSendSyncRequest") != std::string::npos, "h32:\n" << h32);

  // Verify exact parameter counts on 3DS svcRun (2 args) and NX32 svcKernelDebug (4 args).
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  auto ctr_libs = ctr->GetTypeLibrariesByName("SYSCALLS");
  REQUIRE(!ctr_libs.empty());
  auto run_ty = ctr_libs[0]->GetNamedObject(QualifiedName("svcRun"));
  REQUIRE(run_ty != nullptr);
  CHECK_MSG(run_ty->GetParameters().size() == 2U,
            "3DS svcRun (0x12) must take 2 args (process, info), got " << run_ty->GetParameters().size());
  auto kd32_ty = v32->GetSystemCallType(nx32, 0x3C);
  REQUIRE(kd32_ty != nullptr);
  CHECK_MSG(kd32_ty->GetParameters().size() == 4U,
            "NX32 svcKernelDebug (0x3C) must take 4 args, got " << kd32_ty->GetParameters().size());
}

} // namespace

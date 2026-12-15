#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace {

using namespace BinaryNinja;
using namespace armgame::test;

TEST_CASE("Horizon TLS reads lift to typed __ctr_get_tls, __nx_get_tls, and __nx32_get_tls") {
  // 1. 3DS CTR: mrc p15, 0, r0, c13, c0, 3 ; ldr r0, [r0, #0x80] ; bx lr
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  std::vector<uint8_t> ctr_code;
  put32(ctr_code, 0, {0xEE1D0F70, 0xE5900080, 0xE12FFF1E});
  auto v_ctr = make_view(ctr, 0x00100000, ctr_code);
  v_ctr->AddFunctionForAnalysis(ctr, 0x00100000);
  v_ctr->UpdateAnalysisAndWait();
  const std::string h_ctr = dump_hlil(v_ctr->GetAnalysisFunction(ctr, 0x00100000));
  CHECK_MSG(h_ctr.find("__ctr_get_tls") != std::string::npos, "CTR TLS HLIL:\n" << h_ctr);
  CHECK_MSG(h_ctr.find("ipc_cmd") != std::string::npos, "expected CtrThreadLocalRegion->ipc_cmd, got:\n" << h_ctr);

  // 2. Switch NX64: mrs x0, tpidrro_el0 ; ldr w0, [x0] ; ret
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  std::vector<uint8_t> nx64_code;
  put32(nx64_code, 0, {0xD53BD060, 0xB9400000, 0xD65F03C0});
  auto v_nx64 = make_view(nx64, 0x7100000000ULL, nx64_code);
  v_nx64->AddFunctionForAnalysis(nx64, 0x7100000000ULL);
  v_nx64->UpdateAnalysisAndWait();
  const std::string h_nx64 = dump_hlil(v_nx64->GetAnalysisFunction(nx64, 0x7100000000ULL));
  CHECK_MSG(h_nx64.find("__nx_get_tls") != std::string::npos, "NX64 TLS HLIL:\n" << h_nx64);
  CHECK_MSG(h_nx64.find("ipc_msg_buf") != std::string::npos, "expected NxThreadLocalRegion->ipc_msg_buf:\n" << h_nx64);

  // 3. Switch NX32: mrc p15, 0, r0, c13, c0, 3 ; ldr r0, [r0] ; bx lr
  auto nx32 = Platform::GetByName("nx-aarch32");
  REQUIRE(nx32 != nullptr);
  std::vector<uint8_t> nx32_code;
  put32(nx32_code, 0, {0xEE1D0F70, 0xE5900000, 0xE12FFF1E});
  auto v_nx32 = make_view(nx32, 0x00100000, nx32_code);
  v_nx32->AddFunctionForAnalysis(nx32, 0x00100000);
  v_nx32->UpdateAnalysisAndWait();
  const std::string h_nx32 = dump_hlil(v_nx32->GetAnalysisFunction(nx32, 0x00100000));
  CHECK_MSG(h_nx32.find("__nx32_get_tls") != std::string::npos, "NX32 TLS HLIL:\n" << h_nx32);
}

TEST_CASE("3DS CTR SVC wrapper recognition auto-names, types, and preserves user symbols") {
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  const uint64_t base = 0x00100000;
  std::vector<uint8_t> code(0x100, 0);

  // Unnamed wrapper 0 @ +0x00: svcSendSyncRequest (`svc 0x32 ; bx lr`)
  put32(code, 0x00, {0xEF000032, 0xE12FFF1E});
  // Unnamed wrapper 1 @ +0x10: svcConnectToPort (`str r0, [sp, #-4]! ; svc 0x2D ; ldr r3, [sp], #4 ; str r1, [r3] ; bx lr`)
  put32(code, 0x10, {0xE52D0004, 0xEF00002D, 0xE49D3004, 0xE5831000, 0xE12FFF1E});
  // Unnamed wrapper 2 @ +0x30: svcControlMemory
  //   push {r0, r4} ; ldr r0, [sp, #8] ; ldr r4, [sp, #12] ; svc 0x01 ;
  //   ldr r2, [sp], #4 ; str r1, [r2] ; ldr r4, [sp], #4 ; bx lr
  put32(code, 0x30,
        {0xE92D0011, 0xE59D0008, 0xE59D400C, 0xEF000001, 0xE49D2004, 0xE5821000, 0xE49D4004, 0xE12FFF1E});
  // User-named wrapper 3 @ +0x60: svcCloseHandle (`svc 0x23 ; bx lr`)
  put32(code, 0x60, {0xEF000023, 0xE12FFF1E});

  auto view = make_view(ctr, base, code);
  view->DefineUserSymbol(new Symbol(FunctionSymbol, "my_custom_close", base + 0x60));
  view->AddFunctionForAnalysis(ctr, base + 0x00);
  view->AddFunctionForAnalysis(ctr, base + 0x10);
  view->AddFunctionForAnalysis(ctr, base + 0x30);
  view->AddFunctionForAnalysis(ctr, base + 0x60);
  view->UpdateAnalysisAndWait();

  auto s0 = view->GetSymbolByAddress(base + 0x00);
  auto s1 = view->GetSymbolByAddress(base + 0x10);
  auto s2 = view->GetSymbolByAddress(base + 0x30);
  auto s3 = view->GetSymbolByAddress(base + 0x60);
  REQUIRE(s0 && s1 && s2 && s3);
  CHECK_MSG(s0->GetShortName() == "svcSendSyncRequest", "s0=" << s0->GetShortName());
  CHECK_MSG(s1->GetShortName() == "svcConnectToPort", "s1=" << s1->GetShortName());
  CHECK_MSG(s2->GetShortName() == "svcControlMemory", "s2=" << s2->GetShortName());
  CHECK_MSG(s3->GetShortName() == "my_custom_close", "user symbol overwritten: " << s3->GetShortName());

  // Verify svcControlMemory got 6 canonical C parameters starting with addr_out* and returning CtrResult.
  auto f2 = view->GetAnalysisFunction(ctr, base + 0x30);
  REQUIRE(f2 != nullptr);
  auto t2 = f2->GetType();
  REQUIRE(t2 != nullptr);
  CHECK_MSG(t2->GetParameters().size() == 6, "svcControlMemory params=" << t2->GetParameters().size());
  CHECK_MSG(t2->GetString().find("CtrResult") != std::string::npos, "t2=" << t2->GetString());
}

TEST_CASE("3DS CTR IPC annotation tags constant CTR_IPC_CMD writes on svcSendSyncRequest callers") {
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  const uint64_t base = 0x00100000;
  std::vector<uint8_t> code(0x80, 0);

  // svcSendSyncRequest wrapper @ +0x40
  put32(code, 0x40, {0xEF000032, 0xE12FFF1E});

  // Caller @ +0x00:
  //   push {r4, lr}             (E92D4010)
  //   mrc  p15, 0, r1, c13,c0,3 (EE1D1F70)
  //   ldr  r2, [pc, #0x10]      (E59F2010 -> at 0x08: pc=0x10, 0x10+0x10 = 0x20)
  //   str  r2, [r1, #0x80]      (E5812080)
  //   bl   0x00100040           (at 0x10: pc=0x18, delta=0x28 => imm24=10 => EB00000A)
  //   pop  {r4, pc}             (E8BD8010)
  //   nop, nop
  //   .word 0x00010042          (@ +0x20: cmd_id=0x0001, norm=1, trans=2)
  put32(code, 0x00, {0xE92D4010, 0xEE1D1F70, 0xE59F2010, 0xE5812080, 0xEB00000A, 0xE8BD8010, 0xE1A00000, 0xE1A00000, 0x00010042});

  auto view = make_view(ctr, base, code);
  view->AddFunctionForAnalysis(ctr, base + 0x00);
  view->UpdateAnalysisAndWait();

  auto caller = view->GetAnalysisFunction(ctr, base + 0x00);
  REQUIRE(caller != nullptr);
  bool found_tag = false;
  for (const auto& tref : caller->GetAutoAddressTagsInRange(ctr->GetArchitecture(), base, base + 0x40)) {
    if (tref.tag && tref.tag->GetData() == "CTR IPC 0x0001 (1, 2)") found_tag = true;
  }
  CHECK_MSG(found_tag, "expected 'CTR IPC 0x0001 (1, 2)' tag on caller");
}

TEST_CASE("Switch NX64 SVC wrappers and CMIF SFCI IPC annotation work end-to-end") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  const uint64_t base = 0x7100000000ULL;
  std::vector<uint8_t> code(0x100, 0);

  // Unnamed svcSendSyncRequest wrapper @ +0x60: svc #0x21 ; ret
  put32(code, 0x60, {0xD4000421, 0xD65F03C0});
  // Unnamed svcGetInfo wrapper @ +0x70: str x0, [sp, #-16]! ; svc #0x29 ; ldr x2, [sp], #16 ; str x1, [x2] ; ret
  put32(code, 0x70, {0xF81F0FE0, 0xD4000521, 0xF84107E2, 0xF9000041, 0xD65F03C0});

  // Caller @ +0x00:
  //   stp  x29, x30, [sp, #-16]!  (A9BF7BFD)
  //   mrs  x1, tpidrro_el0        (D53BD061)
  //   movz w2, #0x4653            (5288CA62)
  //   movk w2, #0x4943, lsl #16   (72A92862)  -> w2 = "SFCI" (0x49434653)
  //   str  w2, [x1, #0x10]        (B9001022)
  //   movz w3, #0x1E              (528003C3)  -> cmd_id = 0x1E
  //   str  w3, [x1, #0x18]        (B9001823)
  //   bl   +0x60                  (at 0x1C: delta = +0x44 => imm26 = 0x11 => 94000011)
  //   ldp  x29, x30, [sp], #16    (A8C17BFD)
  //   ret                         (D65F03C0)
  put32(code, 0x00,
        {0xA9BF7BFD, 0xD53BD061, 0x5288CA62, 0x72A92862, 0xB9001022, 0x528003C3, 0xB9001823, 0x94000011, 0xA8C17BFD,
         0xD65F03C0});

  auto view = make_view(nx64, base, code);
  view->AddFunctionForAnalysis(nx64, base + 0x00);
  view->AddFunctionForAnalysis(nx64, base + 0x70);
  view->UpdateAnalysisAndWait();

  auto symSend = view->GetSymbolByAddress(base + 0x60);
  auto symInfo = view->GetSymbolByAddress(base + 0x70);
  REQUIRE(symSend && symInfo);
  CHECK_MSG(symSend->GetShortName() == "svcSendSyncRequest", "symSend=" << symSend->GetShortName());
  CHECK_MSG(symInfo->GetShortName() == "svcGetInfo", "symInfo=" << symInfo->GetShortName());

  auto caller = view->GetAnalysisFunction(nx64, base + 0x00);
  REQUIRE(caller != nullptr);
  bool found_cmif = false;
  for (const auto& tref : caller->GetAutoAddressTagsInRange(nx64->GetArchitecture(), base, base + 0x40)) {
    if (tref.tag && tref.tag->GetData() == "CMIF cmd 0x1e") found_cmif = true;
  }
  CHECK_MSG(found_cmif, "expected 'CMIF cmd 0x1e' tag on NX64 caller, hlil:\n" << dump_hlil(caller));
}

} // namespace

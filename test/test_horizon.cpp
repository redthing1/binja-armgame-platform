#include "analysis/metadata.hpp"
#include "data/ctr_services.hpp"
#include "loader/common.hpp"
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
  CHECK_MSG(!f2->HasUserType(), "SVC wrapper prototype must remain auto-discovered, not user type");
}

TEST_CASE("3DS CTR SVC wrappers preserve exact structs/noreturn and reject inlined IPC client methods") {
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  const uint64_t base = 0x00100000;
  std::vector<uint8_t> code(0x140, 0);

  // +0x00: real svcQueryMemory thin stub (48 bytes):
  //   push {r0,r1,r4,r5,r6}; svc #2; ldr r6,[sp]; str r1,[r6]; str r2,[r6,#4];
  //   str r3,[r6,#8]; str r4,[r6,#12]; ldr r6,[sp,#4]; str r5,[r6];
  //   add sp,sp,#8; pop {r4,r5,r6}; bx lr
  put32(code, 0x00,
        {0xE92D0073, 0xEF000002, 0xE59D6000, 0xE5861000, 0xE5862004, 0xE5863008,
         0xE586400C, 0xE59D6004, 0xE5865000, 0xE28DD008, 0xE8BD0070, 0xE12FFF1E});

  // +0x40: real svcExitProcess thin stub: svc #3 ; bx lr
  put32(code, 0x40, {0xEF000003, 0xE12FFF1E});

  // +0x60: inlined CTR IPC client method (short 1-block function with TLS write + inlined svc #0x32):
  //   push {r4, lr}             (E92D4010)
  //   mrc  p15, 0, r4, c13,c0,3 (EE1D4F70)
  //   ldr  r0, [pc, #0x24]      (E59F0024 -> +0x68+8+0x24 = +0x94: 0x00010002)
  //   str  r0, [r4, #0x80]!     (E5A40080)
  //   mov  r0, #0x20            (E3A00020)
  //   str  r0, [r4, #0x4]       (E5840004)
  //   mov  r0, #0x10            (E3A00010)
  //   svc  #0x32                (EF000032)
  //   tst  r0, #0x80000000      (E3100102)
  //   ldreq r0, [r4, #0x4]      (05940004)
  //   pop  {r4, pc}             (E8BD8010)
  //   nop, nop
  //   .word 0x00010002          (@ +0x94: cmd_id=0x0001, norm=0, trans=2)
  put32(code, 0x60,
        {0xE92D4010, 0xEE1D4F70, 0xE59F0024, 0xE5A40080, 0xE3A00020, 0xE5840004,
         0xE3A00010, 0xEF000032, 0xE3100102, 0x05940004, 0xE8BD8010, 0xE1A00000,
         0xE1A00000, 0x00010002});

  auto view = make_view(ctr, base, code);
  view->AddFunctionForAnalysis(ctr, base + 0x00);
  view->AddFunctionForAnalysis(ctr, base + 0x40);
  view->AddFunctionForAnalysis(ctr, base + 0x60);
  view->UpdateAnalysisAndWait();

  // 1. svcQueryMemory retains CtrMemoryInfo* and named parameters across analysis.
  auto f_qm = view->GetAnalysisFunction(ctr, base + 0x00);
  REQUIRE(f_qm != nullptr);
  auto s_qm = view->GetSymbolByAddress(base + 0x00);
  REQUIRE(s_qm != nullptr);
  CHECK_MSG(s_qm->GetShortName() == "svcQueryMemory", "s_qm=" << s_qm->GetShortName());
  auto t_qm = f_qm->GetType();
  REQUIRE(t_qm != nullptr);
  CHECK_MSG(t_qm->GetString().find("CtrMemoryInfo") != std::string::npos, "t_qm=" << t_qm->GetString());
  const auto qm_params = f_qm->GetParameterVariables().GetValue();
  REQUIRE(qm_params.size() == 3);
  CHECK_MSG(f_qm->GetVariableName(qm_params[0]) == "info", "p0=" << f_qm->GetVariableName(qm_params[0]));

  // 2. svcExitProcess retains noreturn.
  auto f_ex = view->GetAnalysisFunction(ctr, base + 0x40);
  REQUIRE(f_ex != nullptr);
  auto s_ex = view->GetSymbolByAddress(base + 0x40);
  REQUIRE(s_ex != nullptr);
  CHECK_MSG(s_ex->GetShortName() == "svcExitProcess", "s_ex=" << s_ex->GetShortName());
  CHECK_MSG(!f_ex->CanReturn().GetValue(), "svcExitProcess should be noreturn");

  // 3. Inlined IPC client method is NOT misnamed as svcSendSyncRequest, yet STILL gets its IPC tag.
  auto f_ipc = view->GetAnalysisFunction(ctr, base + 0x60);
  REQUIRE(f_ipc != nullptr);
  auto s_ipc = f_ipc->GetSymbol();
  REQUIRE(s_ipc != nullptr);
  CHECK_MSG(s_ipc->GetShortName().rfind("svcSendSyncRequest", 0) != 0,
            "inlined IPC client method misnamed as SVC wrapper: " << s_ipc->GetShortName());
  bool found_ipc_tag = false;
  for (const auto& tref : f_ipc->GetAutoAddressTagsInRange(ctr->GetArchitecture(), base + 0x60, base + 0x94)) {
    if (tref.tag && tref.tag->GetData() == "CTR IPC 0x0001 (0, 2)") found_ipc_tag = true;
  }
  CHECK_MSG(found_ipc_tag, "expected 'CTR IPC 0x0001 (0, 2)' tag on inlined IPC method");

  // 4. Function that overwrites r0 after `svc #0x23` (`svc #0x23; mov r0, #0; bx lr`) must NOT be named svcCloseHandle.
  std::vector<uint8_t> neg_code(0x20, 0);
  put32(neg_code, 0x00, {0xEF000023, 0xE3A00000, 0xE12FFF1E});
  auto neg_view = make_view(ctr, base, neg_code);
  neg_view->AddFunctionForAnalysis(ctr, base);
  neg_view->UpdateAnalysisAndWait();
  auto neg_sym = neg_view->GetSymbolByAddress(base);
  CHECK_MSG(!neg_sym || neg_sym->GetShortName().rfind("svcCloseHandle", 0) != 0,
            "post-SVC r0 overwrite must not be misnamed svcCloseHandle: "
                << (neg_sym ? neg_sym->GetShortName() : "<none>"));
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

  // Out-of-order cmdbuf[2] written BEFORE cmdbuf[1] for srv:GetServiceHandle ("gsp::Gpu") recovers full 8-char name
  // and registers g_ctr_srv_gsp_Gpu on the stored handle global!
  // Hold TLS in r6 (callee-saved across inlined `svc #0x32`, unlike r4 which CTR SVC clobbers)
  // and keep the two literal words non-adjacent so MLIL preserves separate out-of-order 32-bit stores.
  std::vector<uint8_t> ooo(0x80, 0);
  // +0x00:
  //   push {r6, lr}            (E92D4040)
  //   mrc  p15, 0, r6, c13,c0,3(EE1D6F70)
  //   ldr  r2, [pc, #0x30]     (+0x08 -> +0x40: "gsp:" = 0x3A707367)
  //   ldr  r3, [pc, #0x34]     (+0x0C -> +0x48: ":Gpu" = 0x7570473A)
  //   str  r3, [r6, #0x88]     (cmdbuf[2] FIRST!)
  //   str  r2, [r6, #0x84]     (cmdbuf[1] SECOND!)
  //   ldr  r1, [pc, #0x24]     (+0x18 -> +0x44: 0x00050100)
  //   str  r1, [r6, #0x80]     (cmdbuf[0])
  //   mov  r1, #8              (E3A01008)
  //   str  r1, [r6, #0x8C]     (cmdbuf[3] = len 8)
  //   svc  #0x32               (EF000032)
  //   ldr  r0, [r6, #0x8C]     (E596008C -> returned handle from cmdbuf[3])
  //   ldr  r1, [pc, #0x14]     (+0x30 -> +0x4C: 0x00100100 writable global)
  //   str  r0, [r1]            (E5810000)
  //   pop  {r6, pc}            (E8BD8040)
  put32(ooo, 0x00, {0xE92D4040U, 0xEE1D6F70U, 0xE59F2030U, 0xE59F3034U, 0xE5863088U, 0xE5862084U,
                    0xE59F1024U, 0xE5861080U, 0xE3A01008U, 0xE586108CU, 0xEF000032U, 0xE596008CU,
                    0xE59F1014U, 0xE5810000U, 0xE8BD8040U, 0xE1A00000U});
  put32(ooo, 0x40, {0x3A707367U, 0x00050100U, 0x7570473AU, 0x00100100U});
  auto ooo_view = make_view(ctr, base, ooo);
  ooo_view->AddAutoSegment(0x00100100ULL, 0x100ULL, 0, 0, SegmentReadable | SegmentWritable);
  ooo_view->AddFunctionForAnalysis(ctr, base);
  ooo_view->UpdateAnalysisAndWait();
  auto gsp_sym = ooo_view->GetSymbolByAddress(0x00100100ULL);
  CHECK_MSG(gsp_sym && gsp_sym->GetShortName() == "g_ctr_srv_gsp_Gpu",
            "expected synthesized MLIL_CONST_DATA memcpy to recover full 8-char 'gsp::Gpu', got: "
                << (gsp_sym ? gsp_sym->GetShortName() : "<none>"));

  // Also test true separate out-of-order stores (cmdbuf[2], then cmdbuf[0], then cmdbuf[1] -> no memcpy folding):
  std::vector<uint8_t> ooo2 = ooo;
  // Swap insns +0x14 (str r2, [r6, #0x84]) with +0x18/+0x1C (ldr r1, [pc,#0x28]; str r1, [r6, #0x80]):
  //   +0x10: str r3, [r6, #0x88]     (cmdbuf[2] FIRST!)
  //   +0x14: ldr r1, [pc, #0x28]     (+0x14+8+0x28 = +0x44: 0x00050100)
  //   +0x18: str r1, [r6, #0x80]     (cmdbuf[0] in between!)
  //   +0x1C: str r2, [r6, #0x84]     (cmdbuf[1] AFTER cmdbuf[2]!)
  put32(ooo2, 0x10, {0xE5863088U, 0xE59F1028U, 0xE5861080U, 0xE5862084U});
  auto ooo2_view = make_view(ctr, base, ooo2);
  ooo2_view->AddAutoSegment(0x00100100ULL, 0x100ULL, 0, 0, SegmentReadable | SegmentWritable);
  ooo2_view->AddFunctionForAnalysis(ctr, base);
  ooo2_view->UpdateAnalysisAndWait();
  auto gsp_sym2 = ooo2_view->GetSymbolByAddress(0x00100100ULL);
  CHECK_MSG(gsp_sym2 && gsp_sym2->GetShortName() == "g_ctr_srv_gsp_Gpu",
            "expected separate out-of-order cmdbuf[2]/cmdbuf[1] stores to recover 'gsp::Gpu', got: "
                << (gsp_sym2 ? gsp_sym2->GetShortName() : "<none>"));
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
  bool found_dup_generic = false;
  for (const auto& tref : caller->GetAutoAddressTagsInRange(nx64->GetArchitecture(), base, base + 0x40)) {
    if (!tref.tag) continue;
    if (tref.tag->GetData() == "CMIF cmd 0x1e") found_cmif = true;
    if (tref.tag->GetData() == "CMIF request") found_dup_generic = true;
  }
  CHECK_MSG(found_cmif, "expected 'CMIF cmd 0x1e' tag on NX64 caller, hlil:\n" << dump_hlil(caller));
  CHECK_MSG(!found_dup_generic, "must NOT emit duplicate generic 'CMIF request' alongside 'CMIF cmd 0x1e'");

  // Verify NxCmifOutHeader.result is a resolved 4-byte NxResult NamedTypeReference!
  auto cmif_out = view->GetTypeByName(QualifiedName("NxCmifOutHeader"));
  REQUIRE(cmif_out && cmif_out->GetStructure());
  bool found_nx_result_field = false;
  for (const auto& m : cmif_out->GetStructure()->GetMembers()) {
    if (m.name == "result" && m.type.GetValue() &&
        m.type.GetValue()->GetString().find("NxResult") != std::string::npos) {
      auto t = m.type.GetValue();
      CHECK_MSG(t->GetWidth() == 4, "NxCmifOutHeader.result width must be 4, got " << t->GetWidth());
      auto ntr = t->GetNamedTypeReference();
      CHECK_MSG(ntr != nullptr && view->GetTypeByRef(ntr) != nullptr,
                "NxCmifOutHeader.result NamedTypeReference must resolve on BinaryView!");
      found_nx_result_field = true;
    }
  }
  CHECK_MSG(found_nx_result_field, "NxCmifOutHeader.result must be typed as NxResult");

  // Verify Switch C wrapper overrides for 0x2E, 0x2F, 0x54 (real C wrappers saving out-ptrs & storing post-SVC)!
  std::vector<uint8_t> wcode(0x80, 0);
  // +0x00: svcGetDebugFutureThreadInfo (0x2E): `str x0,[sp,#-16]!; svc #0x2E; ldr x3,[sp],#16; str x1,[x3]; ret`
  put32(wcode, 0x00, {0xF81F0FE0, 0xD40005C1, 0xF84107E3, 0xF9000061, 0xD65F03C0});
  // +0x20: svcGetLastThreadInfo (0x2F): `str x0,[sp,#-16]!; svc #0x2F; ldr x3,[sp],#16; str x1,[x3]; ret`
  put32(wcode, 0x20, {0xF81F0FE0, 0xD40005E1, 0xF84107E3, 0xF9000061, 0xD65F03C0});
  // +0x40: svcQueryPhysicalAddress (0x54): `str x0,[sp,#-16]!; svc #0x54; ldr x3,[sp],#16; stp x1,x2,[x3]; ret`
  put32(wcode, 0x40, {0xF81F0FE0, 0xD4000A81, 0xF84107E3, 0xA9000861, 0xD65F03C0});
  auto wv = make_view(nx64, base, wcode);
  wv->AddFunctionForAnalysis(nx64, base + 0x00);
  wv->AddFunctionForAnalysis(nx64, base + 0x20);
  wv->AddFunctionForAnalysis(nx64, base + 0x40);
  wv->UpdateAnalysisAndWait();
  auto f2e = wv->GetAnalysisFunction(nx64, base + 0x00);
  auto f2f = wv->GetAnalysisFunction(nx64, base + 0x20);
  auto f54 = wv->GetAnalysisFunction(nx64, base + 0x40);
  REQUIRE(f2e && f2f && f54);
  CHECK_MSG(f2e->GetType()->GetParameters().size() == 4, "svcGetDebugFutureThreadInfo C wrapper should have 4 params");
  CHECK_MSG(f2f->GetType()->GetParameters().size() == 3, "svcGetLastThreadInfo C wrapper should have 3 params");
  CHECK_MSG(f54->GetType()->GetParameters().size() == 2, "svcQueryPhysicalAddress C wrapper should have 2 params");
}

TEST_CASE("Switch NX64 local PLT veneers resolve directly and annotate 64-bit packed SFCI CMIF requests") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  const uint64_t base = 0x7100000000ULL;
  std::vector<uint8_t> code(0x1000, 0);

  // Local target @ +0x200: nn::sf::hipc::SendSyncRequest (svc #0x21 ; ret)
  put32(code, 0x200, {0xD4000421, 0xD65F03C0});

  // Local PLT thunk @ +0x100 -> GOT @ +0x800 (same 4KB page, offset 0x800):
  //   adrp x16, +0           (90000010)
  //   ldr  x17, [x16, #0x800](F9440211 -> imm12 = 0x100 => 0xF9400211 | (0x100 << 10) = 0xF9440211)
  //   add  x16, x16, #0x800  (91200210 -> imm12 = 0x800 => 0x91000210 | (0x800 << 10) = 0x91200210)
  //   br   x17               (D61F0220)
  put32(code, 0x100, {0x90000010, 0xF9440211, 0x91200210, 0xD61F0220});

  // Write local target address (base + 0x200) into GOT slot @ +0x800.
  const uint64_t target_addr = base + 0x200;
  for (size_t i = 0; i < 8; ++i) {
    code[0x800 + i] = static_cast<uint8_t>((target_addr >> (i * 8)) & 0xFFU);
  }

  // Caller @ +0x00: writes 64-bit packed SFCI+ver1 (0x0000000149434653) and constant cmd_id 0x2A,
  // then calls through the local PLT stub @ +0x100:
  //   stp  x29, x30, [sp, #-16]!  (A9BF7BFD)
  //   mrs  x1, tpidrro_el0        (D53BD061)
  //   movz x2, #0x4653            (D288CA62)
  //   movk x2, #0x4943, lsl #16   (F2A92862)
  //   movk x2, #0x1, lsl #32      (F2C00022)
  //   movz x3, #0x2A              (D2800543)
  //   stp  x2, x3, [x1, #0x10]    (A9010C22)
  //   bl   +0x100                 (at 0x1C: delta = +0xE4 => imm26 = 0x39 => 94000039)
  //   ldp  x29, x30, [sp], #16    (A8C17BFD)
  //   ret                         (D65F03C0)
  put32(code, 0x00,
        {0xA9BF7BFD, 0xD53BD061, 0xD288CA62, 0xF2A92862, 0xF2C00022, 0xD2800543, 0xA9010C22, 0x94000039, 0xA8C17BFD,
         0xD65F03C0});

  auto view = make_view(nx64, base, code);
  view->DefineAutoSymbol(new Symbol(FunctionSymbol, "_ZN2nn2sf4hipc15SendSyncRequestENS_3svc6HandleEPvm", target_addr));
  view->AddFunctionForAnalysis(nx64, base + 0x00);
  view->UpdateAnalysisAndWait();

  auto caller = view->GetAnalysisFunction(nx64, base + 0x00);
  REQUIRE(caller != nullptr);
  const std::string hlil = dump_hlil(caller);
  CHECK_MSG(hlil.find("SendSyncRequest") != std::string::npos,
            "expected local AArch64 PLT veneer to resolve directly to SendSyncRequest, got:\n" << hlil);

  bool found_cmif = false;
  for (const auto& tref : caller->GetAutoAddressTagsInRange(nx64->GetArchitecture(), base, base + 0x40)) {
    if (tref.tag && tref.tag->GetData() == "CMIF cmd 0x2a") found_cmif = true;
  }
  CHECK_MSG(found_cmif, "expected 'CMIF cmd 0x2a' tag for 64-bit packed SFCI+ver1, hlil:\n" << hlil);

  // Spot-check verified 3DS Horizon IPC command tables across APT, BOSS, AM:app, PTM, DSP, FS, FRD, CECD, AC.
  using armgame::data::lookup_ctr_ipc_command;
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x0027)) == "CloseApplication");
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x003B)) == "CancelLibraryApplet");
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x0043)) == "NotifyToWait");
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x0044)) == "GetSharedFont");
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x0046)) == "Wrap");
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x0055)) == "SetScreenCapturePostPermission");
  CHECK(std::string(lookup_ctr_ipc_command("apt:U", 0x0102)) == "CheckNew3DS");
  CHECK(std::string(lookup_ctr_ipc_command("boss:U", 0x0009)) == "SetOptoutFlag");
  CHECK(std::string(lookup_ctr_ipc_command("boss:U", 0x000B)) == "RegisterTask");
  CHECK(std::string(lookup_ctr_ipc_command("boss:U", 0x001C)) == "StartTask");
  CHECK(std::string(lookup_ctr_ipc_command("boss:U", 0x0027)) == "GetNsDataHeaderInfo");
  CHECK(std::string(lookup_ctr_ipc_command("boss:U", 0x0028)) == "ReadNsData");
  CHECK(std::string(lookup_ctr_ipc_command("am:app", 0x1008)) == "GetItemRights");
  CHECK(std::string(lookup_ctr_ipc_command("ptm:u", 0x000F)) == "GetStepHistoryAll");
  CHECK(std::string(lookup_ctr_ipc_command("ptm:s", 0x0818)) == "ConfigureNew3DSCPU");
  CHECK(std::string(lookup_ctr_ipc_command("ptm:sysm", 0x0818)) == "ConfigureNew3DSCPU");
  CHECK(std::string(lookup_ctr_ipc_command("dsp::DSP", 0x001F)) == "GetHeadphoneStatus");
  CHECK(std::string(lookup_ctr_ipc_command("frd:u", 0x0032)) == "SetClientSdkVersion");
}

TEST_CASE("SVC wrapper matching with intrinsics and null-platform demangling hold Ref<T> safely") {
  auto ctr = Platform::GetByName("ctr-arm11");
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(ctr && nx64);
  const uint64_t base = 0x00100000;
  std::vector<uint8_t> code(0x80, 0);

  // +0x00: leaf function with ARMv6K `yield` intrinsic (0xE320F001) + `svc #0x23; bx lr`.
  // +0x20: leaf function with CP15 TLS intrinsic (`mrc p15,0,r1,c13,c0,3`) + `svc #0x32; bx lr`.
  // Neither saves `lr`, so match_thin_svc_wrapper reaches arch_for_function_address() -> GetIntrinsicName().
  put32(code, 0x00, {0xE320F001U, 0xEF000023U, 0xE12FFF1EU});
  put32(code, 0x20, {0xEE1D1F70U, 0xEF000032U, 0xE12FFF1EU});
  // +0x40: simple leaf target for define_maybe_demangled(..., target_plat=nullptr).
  put32(code, 0x40, {0xE12FFF1EU});

  auto view = make_view(ctr, base, code);
  view->AddFunctionForAnalysis(ctr, base + 0x00);
  view->AddFunctionForAnalysis(ctr, base + 0x20);
  auto dem = armgame::loader::define_maybe_demangled(view, FunctionSymbol, "_ZN3foo3barEv", base + 0x40, nullptr, true);
  view->UpdateAnalysisAndWait();

  // Both non-benign-intrinsic leaf functions must execute cleanly and NOT be misnamed as thin SVC wrappers.
  auto f0 = view->GetAnalysisFunction(ctr, base + 0x00);
  auto f1 = view->GetAnalysisFunction(ctr, base + 0x20);
  REQUIRE(f0 && f1);
  CHECK_MSG(f0->GetSymbol()->GetShortName().rfind("svcCloseHandle", 0) != 0,
            "yield + svc must not be named svcCloseHandle: " << f0->GetSymbol()->GetShortName());
  CHECK_MSG(f1->GetSymbol()->GetShortName().rfind("svcSendSyncRequest", 0) != 0,
            "leaf intrinsic + svc must not be named svcSendSyncRequest: " << f1->GetSymbol()->GetShortName());

  // Returned Ref<Architecture> from arch_for_function_address remains alive for virtual calls.
  Ref<Architecture> resolved = armgame::analysis::arch_for_function_address(f1, base + 0x20);
  REQUIRE(resolved != nullptr);
  CHECK(resolved->GetName() == "arm-v6k-vfpv2");
  CHECK(!resolved->GetAllIntrinsics().empty());

  // define_maybe_demangled with target_plat == nullptr demangles and defines function safely.
  REQUIRE(dem.symbol != nullptr);
  CHECK_MSG(dem.symbol->GetShortName() == "foo::bar", "dem=" << dem.symbol->GetShortName());
  CHECK(view->GetAnalysisFunction(ctr, base + 0x40) != nullptr);

  // On nx-aarch64, benign `bti c` (0xD503245F) and `paciasp`/`autiasp` (0xD503233F/0xD50323BF) around
  // `svc #0x16; ret` exercise the benign-hint intrinsic path and still recognize `svcCloseHandle`.
  std::vector<uint8_t> nx_code(0x40, 0);
  put32(nx_code, 0x00, {0xD503245FU, 0xD40002C1U, 0xD65F03C0U});
  put32(nx_code, 0x20, {0xD503233FU, 0xD40002C1U, 0xD50323BFU, 0xD65F03C0U});
  auto nx_view = make_view(nx64, 0x7100000000ULL, nx_code);
  nx_view->AddFunctionForAnalysis(nx64, 0x7100000000ULL);
  nx_view->AddFunctionForAnalysis(nx64, 0x7100000020ULL);
  nx_view->UpdateAnalysisAndWait();
  auto nx_sym0 = nx_view->GetSymbolByAddress(0x7100000000ULL);
  auto nx_sym1 = nx_view->GetSymbolByAddress(0x7100000020ULL);
  REQUIRE(nx_sym0 != nullptr);
  REQUIRE(nx_sym1 != nullptr);
  CHECK_MSG(nx_sym0->GetShortName() == "svcCloseHandle", "nx_sym0=" << nx_sym0->GetShortName());
  CHECK_MSG(nx_sym1->GetShortName().rfind("svcCloseHandle", 0) == 0, "nx_sym1=" << nx_sym1->GetShortName());
}

} // namespace

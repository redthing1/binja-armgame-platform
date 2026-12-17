#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include "binaryninjaapi.h"

namespace {

using namespace BinaryNinja;
using namespace armgame::test;

TEST_CASE("3DS CTR ConstantRenderers format CtrIpcHeader and CtrResult without leaking into plain uint32") {
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  const uint64_t base = 0x00100000;
  std::vector<uint8_t> code(0x100, 0);

  // fn0 @ +0x00: writes CtrIpcHeader 0x00010042 to __ctr_get_tls()->ipc_cmd.header, calls svcSendSyncRequest,
  //              compares result against 0xD8A04401 (Permanent, InvalidState, FS, 1) and returns 0/1.
  //   0x00: push {r4, lr}            (E92D4010)
  //   0x04: mrc p15, 0, r1, c13,c0,3 (EE1D1F70)
  //   0x08: ldr r2, [pc, #0x20]      (pc=0x10 -> 0x30: 0x00010042)
  //   0x0C: str r2, [r1, #0x80]      (E5812080)
  //   0x10: svc #0x32                (EF000032)
  //   0x14: ldr r2, [pc, #0x18]      (pc=0x1C -> 0x34: 0xD8A04401)
  //   0x18: cmp r0, r2               (E1500002)
  //   0x1C: moveq r0, #1             (03A00001)
  //   0x20: movne r0, #0             (13A00000)
  //   0x24: pop {r4, pc}             (E8BD8010)
  put32(code, 0x00, {0xE92D4010, 0xEE1D1F70, 0xE59F2020, 0xE5812080, 0xEF000032, 0xE59F2018, 0xE1500002,
                     0x03A00001, 0x13A00000, 0xE8BD8010});
  put32(code, 0x30, {0x00010042, 0xD8A04401});

  // fn1 @ +0x40: returns CtrResult 0 (OK) when typed as `CtrResult fn1(void)`:
  //   mov r0, #0 ; bx lr
  put32(code, 0x40, {0xE3A00000, 0xE12FFF1E});

  // fn2 @ +0x60: plain `uint32_t fn2(void)` returning 0xD8A04401 (MUST NOT render as CTR_RESULT!)
  //   ldr r0, [pc, #0] ; bx lr ; .word 0xD8A04401
  put32(code, 0x60, {0xE59F0000, 0xE12FFF1E, 0xD8A04401});

  // fn3 @ +0x80: bitfield mask on CtrResult (`res & 0x07E00000`) MUST NOT render mask as CTR_RESULT!
  //   svc #0x32 ; and r0, r0, #0x07E00000 (0xE200067E = ror(0x7E, 12) = 0x07E00000) ; bx lr
  put32(code, 0x80, {0xEF000032, 0xE200067E, 0xE12FFF1E});

  auto view = make_view(ctr, base, code);
  view->AddFunctionForAnalysis(ctr, base + 0x00);
  view->AddFunctionForAnalysis(ctr, base + 0x40);
  view->AddFunctionForAnalysis(ctr, base + 0x60);
  view->AddFunctionForAnalysis(ctr, base + 0x80);
  view->UpdateAnalysisAndWait();

  // Explicitly type fn1 as `CtrResult fn1(void)` and fn2 as `uint32_t fn2(void)`.
  auto f1 = view->GetAnalysisFunction(ctr, base + 0x40);
  auto f2 = view->GetAnalysisFunction(ctr, base + 0x60);
  auto f3 = view->GetAnalysisFunction(ctr, base + 0x80);
  REQUIRE(f1 && f2 && f3);
  auto resT = Type::NamedType(view, QualifiedName("CtrResult"));
  REQUIRE(resT != nullptr);
  f1->SetUserType(Type::FunctionType(resT, ctr->GetDefaultCallingConvention(), {}));
  f2->SetUserType(Type::FunctionType(Type::IntegerType(4, false), ctr->GetDefaultCallingConvention(), {}));
  view->UpdateAnalysisAndWait();

  const std::string h0 = dump_hlil(view->GetAnalysisFunction(ctr, base + 0x00));
  const std::string h1 = dump_hlil(f1);
  const std::string h2 = dump_hlil(f2);
  const std::string h3 = dump_hlil(f3);

  CHECK_MSG(h0.find("CTR_IPC_CMD(0x0001, 1, 2)") != std::string::npos, "h0:\n" << h0);
  CHECK_MSG(h0.find("CTR_RESULT(Permanent, InvalidState, FS, 1)") != std::string::npos, "h0:\n" << h0);
  CHECK_MSG(h1.find("CTR_RESULT_OK") != std::string::npos, "h1:\n" << h1);
  CHECK_MSG(h2.find("CTR_RESULT") == std::string::npos && h2.find("CTR_IPC_CMD") == std::string::npos,
            "plain uint32 leaked into CTR renderer! h2:\n" << h2);
  CHECK_MSG(h3.find("CTR_RESULT") == std::string::npos, "bitmask rendered as CTR_RESULT! h3:\n" << h3);
}

TEST_CASE("Switch NX ConstantRenderers format NxResult and NxHipcHeader without leaking into plain uint32") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  const uint64_t base = 0x7100000000ULL;
  std::vector<uint8_t> code(0x100, 0);

  // fn0 @ +0x00: calls svcSendSyncRequest, checks against 0x202 (FS, 1) and 0xE401 (Kernel, InvalidHandle)
  //   0x00: svc #0x21          (D4000421)
  //   0x04: movz w1, #0x202    (52804041)
  //   0x08: cmp w0, w1         (6B01001F)
  //   0x0C: b.eq +0x14 (->0x20)(540000A0)
  //   0x10: movz w1, #0xE401   (529C8021)
  //   0x14: cmp w0, w1         (6B01001F)
  //   0x18: cset w0, eq        (1A9F17E0)
  //   0x1C: ret                (D65F03C0)
  //   0x20: movz w0, #2        (52800040)
  //   0x24: ret                (D65F03C0)
  put32(code, 0x00, {0xD4000421, 0x52804041, 0x6B01001F, 0x540000A0, 0x529C8021, 0x6B01001F, 0x1A9F17E0,
                     0xD65F03C0, 0x52800040, 0xD65F03C0});

  // fn1 @ +0x40: returns NxResult 0 (OK)
  put32(code, 0x40, {0x52800000, 0xD65F03C0});

  // fn2 @ +0x50: returns NxHipcHeader 0x00100004 (Request, stat=0, send=1, recv=0, exch=0)
  //   movz w0, #4 ; movk w0, #0x0010, lsl #16 ; ret
  put32(code, 0x50, {0x52800080, 0x72A00200, 0xD65F03C0});

  // fn3 @ +0x60: plain `uint32_t fn3(void)` returning 0x202 (MUST NOT render as NX_RESULT!)
  put32(code, 0x60, {0x52804040, 0xD65F03C0});

  // fn4 @ +0x70: returns NxHipcHeader 0x80000004 (bit 31 set: Request, exch=8!)
  //   movz w0, #4 ; movk w0, #0x8000, lsl #16 ; ret
  put32(code, 0x70, {0x52800080, 0x72B00000, 0xD65F03C0});

  auto view = make_view(nx64, base, code);
  view->AddFunctionForAnalysis(nx64, base + 0x00);
  view->AddFunctionForAnalysis(nx64, base + 0x40);
  view->AddFunctionForAnalysis(nx64, base + 0x50);
  view->AddFunctionForAnalysis(nx64, base + 0x60);
  view->AddFunctionForAnalysis(nx64, base + 0x70);
  view->UpdateAnalysisAndWait();

  auto f1 = view->GetAnalysisFunction(nx64, base + 0x40);
  auto f2 = view->GetAnalysisFunction(nx64, base + 0x50);
  auto f3 = view->GetAnalysisFunction(nx64, base + 0x60);
  auto f4 = view->GetAnalysisFunction(nx64, base + 0x70);
  REQUIRE(f1 && f2 && f3 && f4);
  auto resT = Type::NamedType(view, QualifiedName("NxResult"));
  auto hipcT = Type::NamedType(view, QualifiedName("NxHipcHeader"));
  REQUIRE(resT && hipcT);
  f1->SetUserType(Type::FunctionType(resT, nx64->GetDefaultCallingConvention(), {}));
  f2->SetUserType(Type::FunctionType(hipcT, nx64->GetDefaultCallingConvention(), {}));
  f3->SetUserType(Type::FunctionType(Type::IntegerType(4, false), nx64->GetDefaultCallingConvention(), {}));
  f4->SetUserType(Type::FunctionType(hipcT, nx64->GetDefaultCallingConvention(), {}));
  view->UpdateAnalysisAndWait();

  const std::string h0 = dump_hlil(view->GetAnalysisFunction(nx64, base + 0x00));
  const std::string h1 = dump_hlil(f1);
  const std::string h2 = dump_hlil(f2);
  const std::string h3 = dump_hlil(f3);
  const std::string h4 = dump_hlil(f4);

  CHECK_MSG(h0.find("NX_RESULT(FS, 1)") != std::string::npos, "h0:\n" << h0);
  CHECK_MSG(h0.find("NX_RESULT(Kernel, InvalidHandle)") != std::string::npos, "h0:\n" << h0);
  CHECK_MSG(h1.find("NX_RESULT_OK") != std::string::npos, "h1:\n" << h1);
  CHECK_MSG(h2.find("NX_HIPC_HDR(Request, stat=0, send=1, recv=0, exch=0)") != std::string::npos,
            "h2:\n" << h2);
  CHECK_MSG(h3.find("NX_RESULT") == std::string::npos && h3.find("NX_HIPC_HDR") == std::string::npos,
            "plain uint32 leaked into NX renderer! h3:\n" << h3);
  CHECK_MSG(h4.find("NX_HIPC_HDR(Request, stat=0, send=0, recv=0, exch=8)") != std::string::npos,
            "bit-31 NxHipcHeader (exch=8) failed to render, h4:\n" << h4);
}

TEST_CASE("GbaIrqMask multi-flag renderer parenthesizes under higher-precedence bitwise AND") {
  auto gba = Platform::GetByName("gba-arm");
  REQUIRE(gba != nullptr);
  const uint64_t base = 0x08000000ULL;
  std::vector<uint8_t> code(0x20, 0);
  // `and r0, r0, #5 ; bx lr` with param/ret typed as GbaIrqMask -> `(IRQ_VBLANK | IRQ_VCOUNT)`!
  put32(code, 0x00, {0xE2000005U, 0xE12FFF1EU});
  auto view = make_view(gba, base, code);
  view->AddFunctionForAnalysis(gba, base);
  view->UpdateAnalysisAndWait();
  auto fn = view->GetAnalysisFunction(gba, base);
  REQUIRE(fn != nullptr);
  auto maskT = Type::NamedType(view, QualifiedName("GbaIrqMask"));
  REQUIRE(maskT != nullptr);
  fn->SetUserType(Type::FunctionType(maskT, gba->GetDefaultCallingConvention(), {{"m", maskT}}));
  view->UpdateAnalysisAndWait();
  const std::string hlil = dump_hlil(fn);
  CHECK_MSG(hlil.find("(IRQ_VBLANK | IRQ_VCOUNT)") != std::string::npos,
            "expected parenthesized multi-flag GbaIrqMask under &, got:\n" << hlil);
}

TEST_CASE("HLIL_SYSCALL argument rendering accounts for syscall_info slot at args[0]") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  // `mov w0, #0x202 ; svc #0x28 (svcReturnFromException(NxResult res)) ; ret`
  // Must render `NX_RESULT(FS, 1)` on the NxResult argument (args[1]), NOT shift onto syscall number (args[0])!
  std::vector<uint8_t> code;
  put32(code, 0, {0x52804040U, 0xD4000501U, 0xD65F03C0U});
  auto view = make_view(nx64, 0x7100000000ULL, code);
  view->AddFunctionForAnalysis(nx64, 0x7100000000ULL);
  view->UpdateAnalysisAndWait();
  auto fn = view->GetAnalysisFunction(nx64, 0x7100000000ULL);
  REQUIRE(fn != nullptr);
  const std::string hlil = dump_hlil(fn);
  CHECK_MSG(hlil.find("svcReturnFromException") != std::string::npos &&
                hlil.find("NX_RESULT(FS, 1)") != std::string::npos,
            "expected HLIL_SYSCALL argument 0x202 to render as NX_RESULT(FS, 1), got:\n" << hlil);
}

} // namespace

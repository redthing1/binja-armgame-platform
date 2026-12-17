#include "arch/vfpv2.hpp"
#include "test_harness.hpp"
#include "test_helpers.hpp"

using namespace BinaryNinja;
using namespace armgame::test;

namespace {

std::vector<uint8_t> u32_bytes(uint32_t w) {
  std::vector<uint8_t> b;
  put32(b, 0, {w});
  return b;
}

std::string lift_words_llil(Ref<Architecture> arch, std::initializer_list<uint32_t> words, uint64_t base = 0x100000) {
  std::vector<uint8_t> code;
  put32(code, 0, words);
  auto view = make_view(arch->GetStandalonePlatform(), base, code);
  view->AddFunctionForAnalysis(arch->GetStandalonePlatform(), base);
  view->UpdateAnalysisAndWait();
  auto fn = view->GetAnalysisFunction(arch->GetStandalonePlatform(), base);
  REQUIRE(fn != nullptr);
  return dump_llil(fn);
}

} // namespace

TEST_CASE("VFPv2 disassembly fixes stock armv7 vmov corruption and formats all op families") {
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(arm11 != nullptr);

  // Stock armv7 silently mis-decoded these as vmov.f32 d16, #2.0 / vmov.f64 q1, #2.125!
  CHECK(disasm_one(arm11, u32_bytes(0xeeb08a40U)) == "vmov.f32    s16, s0");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb02b41U)) == "vmov.f64    d2, d1");

  // Unary, compare, convert
  CHECK(disasm_one(arm11, u32_bytes(0xeeb10a41U)) == "vneg.f32    s0, s2");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb10b41U)) == "vneg.f64    d0, d1");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb00ac1U)) == "vabs.f32    s0, s2");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb10ac1U)) == "vsqrt.f32   s0, s2");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb40a41U)) == "vcmp.f32    s0, s2");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb50ac0U)) == "vcmpe.f32   s0, #0.0");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb70ac0U)) == "vcvt.f64.f32 d0, s0");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb70bc0U)) == "vcvt.f32.f64 s0, d0");
  CHECK(disasm_one(arm11, u32_bytes(0xeeb80ac0U)) == "vcvt.f32.s32 s0, s0");
  CHECK(disasm_one(arm11, u32_bytes(0xeebd0a40U)) == "vcvtr.s32.f32 s0, s0");
  CHECK(disasm_one(arm11, u32_bytes(0xeebd0ac0U)) == "vcvt.s32.f32 s0, s0");

  // Binary ops
  CHECK(disasm_one(arm11, u32_bytes(0xee300a20U)) == "vadd.f32    s0, s0, s1");
  CHECK(disasm_one(arm11, u32_bytes(0xee300b01U)) == "vadd.f64    d0, d0, d1");
  CHECK(disasm_one(arm11, u32_bytes(0xee810a02U)) == "vdiv.f32    s0, s2, s4");

  // Transfers, stack, fldmx/fstmx, vmrs
  CHECK(disasm_one(arm11, u32_bytes(0xee000a10U)) == "vmov        s0, r0");
  CHECK(disasm_one(arm11, u32_bytes(0xee100a10U)) == "vmov        r0, s0");
  CHECK(disasm_one(arm11, u32_bytes(0xec410a10U)) == "vmov        s0, s1, r0, r1");
  CHECK(disasm_one(arm11, u32_bytes(0xec510b10U)) == "vmov        r0, r1, d0");
  CHECK(disasm_one(arm11, u32_bytes(0xed2d8b02U)) == "vpush       {d8}");
  CHECK(disasm_one(arm11, u32_bytes(0xecbd8b02U)) == "vpop        {d8}");
  CHECK(disasm_one(arm11, u32_bytes(0xec900b05U)) == "fldmxia     r0, {d0, d1}");
  CHECK(disasm_one(arm11, u32_bytes(0xeef1fa10U)) == "vmrs        apsr_nzcv, fpscr");
  CHECK(disasm_one(arm11, u32_bytes(0xed9f0a02U), 0x100000) == "vldr        s0, [0x100010]");
}

TEST_CASE("VFPv2 lifting has zero unimplemented instructions and zero D/Q register leakage") {
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(arm11 != nullptr);

  // Exercise all previously broken/unimplemented ops plus double arithmetic & vpush/vpop
  const std::string llil = lift_words_llil(
      arm11, {
                 0xed2d8b02U, // vpush {d8}
                 0xeeb08a40U, // vmov.f32 s16, s0
                 0xeeb10a40U, // vneg.f32 s0, s0
                 0xeeb10b41U, // vneg.f64 d0, d1
                 0xee300b01U, // vadd.f64 d0, d0, d1
                 0xeebd0a40U, // vcvtr.s32.f32 s0, s0
                 0xec410a10U, // vmov s0, s1, r0, r1
                 0xec510a10U, // vmov r0, r1, s0, s1
                 0xec900b03U, // fldmxia r0, {d0}
                 0xeef1fa10U, // vmrs apsr_nzcv, fpscr
                 0xecbd8b02U, // vpop {d8}
                 0xe12fff1eU, // bx lr
             });
  CHECK_MSG(llil.find("unimplemented") == std::string::npos, "Unexpected unimplemented in:\n" << llil);
  CHECK_MSG(llil.find("q0") == std::string::npos && llil.find("d0") == std::string::npos &&
                llil.find("d8") == std::string::npos,
            "Unexpected D/Q register leakage in:\n" << llil);
  // vpush {d8} must push s17 then s16; vpop {d8} must pop s16 then s17
  CHECK_MSG(llil.find("push(s17)") != std::string::npos, llil);
  CHECK_MSG(llil.find("push(s16)") != std::string::npos, llil);
  CHECK_MSG(llil.find("s16 = pop") != std::string::npos, llil);
  CHECK_MSG(llil.find("s17 = pop") != std::string::npos, llil);
  // vmov.f32 s16, s0 must copy s0, not constant 0x40000000
  CHECK_MSG(llil.find("s16 = s0") != std::string::npos, llil);
  CHECK_MSG(llil.find("0x40000000") == std::string::npos, llil);

  // Fixed-zero bits in VMOV sN<->rT and VMRS/VMSR must reject malformed encodings!
  for (uint32_t bad : {0xee000a30U, 0xee000a11U, 0xeef1fa30U, 0xeef1fa11U}) {
    InstructionInfo info;
    CHECK_MSG(!arm11->GetInstructionInfo(u32_bytes(bad).data(), 0x100000, 4, info),
              "invalid VFPv2 encoding 0x" << std::hex << bad << " should be rejected");
  }
}

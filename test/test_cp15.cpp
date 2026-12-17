#include <algorithm>

#include "arch/cp15_intrinsics.hpp"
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

std::string lift_llil(Ref<Architecture> arch, std::initializer_list<uint32_t> words) {
  std::vector<uint8_t> code;
  put32(code, 0, words);
  auto view = make_view(arch->GetStandalonePlatform(), 0x100000, code);
  view->AddFunctionForAnalysis(arch->GetStandalonePlatform(), 0x100000);
  view->UpdateAnalysisAndWait();
  auto fn = view->GetAnalysisFunction(arch->GetStandalonePlatform(), 0x100000);
  REQUIRE(fn != nullptr);
  return dump_llil(fn);
}

} // namespace

TEST_CASE("ARMv6K CP15 barriers and MPIDR lift to clean named intrinsics") {
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(arm11 != nullptr);

  const std::string llil = lift_llil(arm11, {
      0xee070f9aU, // mcr p15, 0, r0, c7, c10, 4 (__dsb)
      0xee070fbaU, // mcr p15, 0, r0, c7, c10, 5 (__dmb)
      0xee070f95U, // mcr p15, 0, r0, c7, c5, 4  (__isb)
      0xee100fb0U, // mrc p15, 0, r0, c0, c0, 5  (__mpidr)
      0xe12fff1eU, // bx lr
  });
  CHECK_MSG(llil.find("__dsb") != std::string::npos, llil);
  CHECK_MSG(llil.find("__dmb") != std::string::npos, llil);
  CHECK_MSG(llil.find("__isb") != std::string::npos, llil);
  CHECK_MSG(llil.find("__mpidr") != std::string::npos, llil);
}

TEST_CASE("ARMv5TE CP15 cache, TCM, SCTLR, and PU intrinsics lift cleanly") {
  auto arm9 = Architecture::GetByName("arm-v5te");
  REQUIRE(arm9 != nullptr);

  const std::string llil = lift_llil(arm9, {
      0xee070f9aU, // mcr p15, 0, r0, c7, c10, 4 (__cp15_drain_write_buffer)
      0xee070f90U, // mcr p15, 0, r0, c7, c0, 4  (__cp15_wfi)
      0xee110f10U, // mrc p15, 0, r0, c1, c0, 0  (__cp15_read_sctlr)
      0xee010f10U, // mcr p15, 0, r0, c1, c0, 0  (__cp15_write_sctlr)
      0xee090f11U, // mcr p15, 0, r0, c9, c1, 0  (__cp15_set_dtcm)
      0xee190f10U, // mrc p15, 0, r0, c9, c0, 0  (__cp15_get_dcache_lockdown)
      0xee090f30U, // mcr p15, 0, r0, c9, c0, 1  (__cp15_set_icache_lockdown)
      0xee060f13U, // mcr p15, 0, r0, c6, c3, 0  (__cp15_set_pu_region(3, r0))
      0xee070f3eU, // mcr p15, 0, r0, c7, c14, 1 (__cp15_dcache_clean_invalidate)
      0xee070f5eU, // mcr p15, 0, r0, c7, c14, 2 (__cp15_dcache_clean_invalidate_index)
      0xe12fff1eU, // bx lr
  });
  CHECK_MSG(llil.find("__cp15_drain_write_buffer") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_wfi") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_read_sctlr") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_write_sctlr") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_set_dtcm") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_get_dcache_lockdown") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_set_icache_lockdown") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_set_pu_region") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_dcache_clean_invalidate(") != std::string::npos, llil);
  CHECK_MSG(llil.find("__cp15_dcache_clean_invalidate_index(") != std::string::npos, llil);
}

TEST_CASE("stock aarch64 and armv7/thumb2 hooks register cleanly and fix armv7 VFP & syscall_info") {
  auto arm64 = Architecture::GetByName("aarch64");
  auto armv7 = Architecture::GetByName("armv7");
  auto thumb2 = Architecture::GetByName("thumb2");
  REQUIRE(arm64 && armv7 && thumb2);

  // aarch64 has __nx_get_tls
  CHECK(arm64->GetIntrinsicName(armgame::cp15::INTRIN_NX_GET_TLS) == "__nx_get_tls");

  // armv7 & thumb2 expose syscall_info in GetFullWidthRegisters()
  const uint32_t sc = armv7->GetRegisterByName("syscall_info");
  auto fwArm = armv7->GetFullWidthRegisters();
  auto fwThumb = thumb2->GetFullWidthRegisters();
  CHECK(std::find(fwArm.begin(), fwArm.end(), sc) != fwArm.end());
  CHECK(std::find(fwThumb.begin(), fwThumb.end(), sc) != fwThumb.end());

  // armv7 hook fixes vmov.f32 s16, s0 text and vneg.f32 lifting while preserving NEON q0
  CHECK(disasm_one(armv7, u32_bytes(0xeeb08a40U)) == "vmov.f32    s16, s0");
  const std::string llil = lift_llil(armv7, {0xeeb08a40U, 0xeeb10a40U, 0xe12fff1eU});
  CHECK_MSG(llil.find("unimplemented") == std::string::npos, llil);
  CHECK_MSG(llil.find("s16 = s0") != std::string::npos, llil);
}

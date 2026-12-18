#include <algorithm>
#include <set>
#include <unordered_set>

#include "arch/arm32_arch.hpp"
#include "arch/isa_filter.hpp"
#include "arch/thumb1_arch.hpp"
#include "test_harness.hpp"
#include "test_helpers.hpp"

using namespace BinaryNinja;
using namespace armgame;
using namespace armgame::test;

namespace {

bool decodes_info(Ref<Architecture> arch, const std::vector<uint8_t>& bytes, uint64_t addr = 0x100000) {
  InstructionInfo info;
  return arch->GetInstructionInfo(bytes.data(), addr, bytes.size(), info);
}

std::vector<uint8_t> u32_bytes(uint32_t w) {
  std::vector<uint8_t> b;
  put32(b, 0, {w});
  return b;
}

std::vector<uint8_t> u16_bytes(std::initializer_list<uint16_t> hws) {
  std::vector<uint8_t> b;
  put16(b, 0, hws);
  return b;
}

} // namespace

TEST_CASE("armgame architectures register cleanly with expected register models") {
  for (IsaProfile p : {IsaProfile::Armv4T, IsaProfile::Armv5TE, IsaProfile::Armv6KVfpv2}) {
    auto arm = Architecture::GetByName(arm_arch_name(p));
    auto thumb = Architecture::GetByName(thumb_arch_name(p));
    REQUIRE(arm != nullptr);
    REQUIRE(thumb != nullptr);
    CHECK(arm->GetAddressSize() == 4);
    CHECK(arm->GetInstructionAlignment() == 4);
    CHECK(thumb->GetInstructionAlignment() == 2);

    // Interworking address association
    uint64_t a = 0x100001;
    CHECK(arm->GetAssociatedArchitectureByAddress(a)->GetObject() == thumb->GetObject());
    CHECK(a == 0x100000);
    a = 0x100000;
    CHECK(thumb->GetAssociatedArchitectureByAddress(a)->GetObject() == arm->GetObject());
    CHECK(a == 0x100000);

    // FAKEREG_SYSCALL_INFO must be in GetFullWidthRegisters()
    const uint32_t scReg = arm->GetRegisterByName("syscall_info");
    auto fw = arm->GetFullWidthRegisters();
    CHECK(std::find(fw.begin(), fw.end(), scReg) != fw.end());

    // s0..s31 full-width ONLY on ARMv6K+VFPv2
    const uint32_t s0 = arm->GetRegisterByName("s0");
    const uint32_t s31 = arm->GetRegisterByName("s31");
    if (has_vfpv2(p)) {
      CHECK(std::find(fw.begin(), fw.end(), s0) != fw.end());
      CHECK(std::find(fw.begin(), fw.end(), s31) != fw.end());
      CHECK(arm->GetRegisterInfo(s0).fullWidthRegister == s0);
      CHECK(arm->GetRegisterInfo(s0).size == 4);
      CHECK(arm->GetRegisterInfo(s31).fullWidthRegister == s31);
      CHECK(arm->GetRegisterInfo(s31).size == 4);
    } else {
      CHECK(std::find(fw.begin(), fw.end(), s0) == fw.end());
    }
  }
}

TEST_CASE("ARM32 ISA profile filter enforces ARMv4T, ARMv5TE, and ARMv6K+VFPv2 boundaries") {
  auto v4 = Architecture::GetByName("arm-v4t");
  auto v5 = Architecture::GetByName("arm-v5te");
  auto v6 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(v4 && v5 && v6);

  // Common ARMv4T ops valid everywhere
  for (uint32_t w : {0xe1a00000U /* mov r0,r0 */, 0xe12fff1eU /* bx lr */, 0xef00000bU /* swi #0xb */,
                     0xe92d4010U /* push {r4,lr} */, 0xe8bd8010U /* pop {r4,pc} */}) {
    CHECK(decodes_info(v4, u32_bytes(w)));
    CHECK(decodes_info(v5, u32_bytes(w)));
    CHECK(decodes_info(v6, u32_bytes(w)));
  }

  // ARMv5TE ops: rejected on v4T, accepted on v5TE and v6K
  for (uint32_t w : {0xe16f0f11U /* clz r0,r1 */, 0xe12fff33U /* blx r3 */, 0xfa000010U /* blx #imm */,
                     0xe1000051U /* qadd r0,r1,r0 */, 0xe1002183U /* smlabb */, 0xe1c020d0U /* ldrd r2,[r0] */}) {
    CHECK_MSG(!decodes_info(v4, u32_bytes(w)), "v4t should reject 0x" << std::hex << w);
    CHECK_MSG(decodes_info(v5, u32_bytes(w)), "v5te should accept 0x" << std::hex << w);
    CHECK_MSG(decodes_info(v6, u32_bytes(w)), "v6k should accept 0x" << std::hex << w);
  }

  // ARMv6K + VFPv2 ops: rejected on v4T and v5TE, accepted on v6K
  for (uint32_t w : {0xe6bf0f31U /* rev r0,r1 */, 0xe1901f9fU /* ldrex r1,[r0] */, 0xf57ff01fU /* clrex */,
                     0xee300a21U /* vadd.f32 s0,s0,s2 */, 0xeeb08a40U /* vmov.f32 s16,s0 */,
                     0xed2d8b02U /* vpush {d8} */}) {
    CHECK_MSG(!decodes_info(v4, u32_bytes(w)), "v4t should reject 0x" << std::hex << w);
    CHECK_MSG(!decodes_info(v5, u32_bytes(w)), "v5te should reject 0x" << std::hex << w);
    CHECK_MSG(decodes_info(v6, u32_bytes(w)), "v6k should accept 0x" << std::hex << w);
  }

  // ARMv7 / VFPv3 / NEON ops: rejected on ALL three profiles
  for (uint32_t w : {0xe3010234U /* movw r0,#0x1234 */, 0xe3410234U /* movt r0,#0x1234 */,
                     0xe710f112U /* sdiv r0,r2,r1 */, 0xe6ff0f31U /* rbit r0,r1 */,
                     0xf57ff05fU /* dmb sy */, 0xf2000800U /* vadd.i8 d0,d0,d0 (NEON) */,
                     0xeeb00a00U /* vmov.f32 s0,#2.0 (VFPv3 imm) */,
                     0xee700b01U /* vadd.f64 d16,d0,d1 (VFPv3 D16+) */}) {
    CHECK_MSG(!decodes_info(v4, u32_bytes(w)), "v4t should reject 0x" << std::hex << w);
    CHECK_MSG(!decodes_info(v5, u32_bytes(w)), "v5te should reject 0x" << std::hex << w);
    CHECK_MSG(!decodes_info(v6, u32_bytes(w)), "v6k should reject 0x" << std::hex << w);
  }
}

TEST_CASE("Thumb-1 profile filter rejects Thumb-2 and enforces v4T/v5TE/v6 boundaries") {
  auto t4 = Architecture::GetByName("thumb-v4t");
  auto t5 = Architecture::GetByName("thumb-v5te");
  auto t6 = Architecture::GetByName("thumb-v6k-vfpv2");
  REQUIRE(t4 && t5 && t6);

  // Common Thumb-1 ops
  CHECK(decodes_info(t4, u16_bytes({0xb510})));         // push {r4, lr}
  CHECK(decodes_info(t4, u16_bytes({0x4770})));         // bx lr
  CHECK(decodes_info(t4, u16_bytes({0xdf0b})));         // swi #0xb
  CHECK(decodes_info(t4, u16_bytes({0xf000, 0xf810}))); // bl +0x20

  // ARMv5T Thumb BLX: rejected on v4T, accepted on v5TE & v6K
  CHECK(!decodes_info(t4, u16_bytes({0x4798})));        // blx r3
  CHECK(decodes_info(t5, u16_bytes({0x4798})));
  CHECK(decodes_info(t6, u16_bytes({0x4798})));
  CHECK(!decodes_info(t4, u16_bytes({0xf000, 0xe810}))); // blx #imm
  CHECK(decodes_info(t5, u16_bytes({0xf000, 0xe810})));

  // ARMv6 Thumb REV / SXTH: rejected on v4T & v5TE, accepted on v6K
  CHECK(!decodes_info(t4, u16_bytes({0xba00})));        // rev r0, r0
  CHECK(!decodes_info(t5, u16_bytes({0xba00})));
  CHECK(decodes_info(t6, u16_bytes({0xba00})));
  CHECK(!decodes_info(t4, u16_bytes({0xb200})));        // sxth r0, r0
  CHECK(!decodes_info(t5, u16_bytes({0xb200})));
  CHECK(decodes_info(t6, u16_bytes({0xb200})));

  // 32-bit & 16-bit Thumb-2 instructions: rejected on ALL three profiles
  CHECK(!decodes_info(t4, u16_bytes({0xe92d, 0x41f0}))); // push.w {r4-r8, lr}
  CHECK(!decodes_info(t5, u16_bytes({0xe92d, 0x41f0})));
  CHECK(!decodes_info(t6, u16_bytes({0xe92d, 0x41f0})));
  CHECK(!decodes_info(t6, u16_bytes({0xf241, 0x2034}))); // movw r0, #0x1234
  CHECK(!decodes_info(t6, u16_bytes({0xb108})));         // cbz r0, +2
  CHECK(!decodes_info(t6, u16_bytes({0xbf08})));         // it eq
  CHECK(!decodes_info(t4, u16_bytes({0xbe00})));         // bkpt #0 (ARMv5T+)
  CHECK(decodes_info(t5, u16_bytes({0xbe00})));
  CHECK(!decodes_info(t5, u16_bytes({0xb672})));         // cpsid i (ARMv6+)
  CHECK(decodes_info(t6, u16_bytes({0xb672})));
}

TEST_CASE("ARMv4T LDR PC does not toggle Thumb mode while BX does") {
  auto v4 = Architecture::GetByName("arm-v4t");
  auto v5 = Architecture::GetByName("arm-v5te");
  REQUIRE(v4 && v5);

  // ldr pc, [r0] (0xe590f000)
  InstructionInfo info4, info5;
  REQUIRE(v4->GetInstructionInfo(u32_bytes(0xe590f000U).data(), 0x100000, 4, info4));
  REQUIRE(v5->GetInstructionInfo(u32_bytes(0xe590f000U).data(), 0x100000, 4, info5));
  CHECK(!info4.archTransitionByTargetAddr);
  CHECK(info5.archTransitionByTargetAddr);

  // bx r0 (0xe12fff10) MUST allow transition on both v4T and v5TE
  InstructionInfo bx4, bx5;
  REQUIRE(v4->GetInstructionInfo(u32_bytes(0xe12fff10U).data(), 0x100000, 4, bx4));
  REQUIRE(v5->GetInstructionInfo(u32_bytes(0xe12fff10U).data(), 0x100000, 4, bx5));
  CHECK(bx4.archTransitionByTargetAddr);
  CHECK(bx5.archTransitionByTargetAddr);

  // ARMv4T indirect call idiom `add lr, pc, #0; bx r3` (0xE28FE000, 0xE12FFF13) must lift to LLIL_CALL!
  std::vector<uint8_t> call_code;
  put32(call_code, 0, {0xE28FE000U, 0xE12FFF13U, 0xE12FFF1EU});
  auto v4p = Platform::GetByName("gba-arm");
  REQUIRE(v4p != nullptr);
  auto view = make_view(v4p, 0x08000000ULL, call_code);
  view->AddFunctionForAnalysis(v4p, 0x08000000ULL);
  view->UpdateAnalysisAndWait();
  auto fn = view->GetAnalysisFunction(v4p, 0x08000000ULL);
  REQUIRE(fn != nullptr);
  const std::string llil = dump_llil(fn);
  CHECK_MSG(llil.find("call(r3)") != std::string::npos,
            "`add lr, pc, #0; bx r3` must lift to LLIL_CALL, got:\n" << llil);

  // ARMv6K hint encoding requires bits[15:12]==0xF and bits[11:8]==0 (reject 0xE320F100 and 0xE3200000).
  auto v6 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(v6 != nullptr);
  CHECK(decodes_info(v6, u32_bytes(0xE320F000U)));  // valid NOP
  CHECK(!decodes_info(v6, u32_bytes(0xE320F100U))); // non-zero bits[11:8]
  CHECK(!decodes_info(v6, u32_bytes(0xE3200000U))); // bits[15:12] != 0xF
}

TEST_CASE("armgame and hooked architectures satisfy register-table invariants and apsr_g system reg semantics") {
  const char* arm32_arches[] = {"arm-v4t", "thumb-v4t",     "arm-v5te", "thumb-v5te",
                                "arm-v6k-vfpv2", "thumb-v6k-vfpv2", "armv7", "thumb2"};
  for (const char* name : arm32_arches) {
    auto arch = Architecture::GetByName(name);
    REQUIRE(arch != nullptr);

    const auto all_vec = arch->GetAllRegisters();
    const auto fw_vec = arch->GetFullWidthRegisters();
    const auto sys_vec = arch->GetSystemRegisters();
    const std::unordered_set<uint32_t> all_set(all_vec.begin(), all_vec.end());
    const std::unordered_set<uint32_t> fw_set(fw_vec.begin(), fw_vec.end());
    const std::unordered_set<uint32_t> sys_set(sys_vec.begin(), sys_vec.end());
    CHECK_MSG(all_set.size() == all_vec.size(), name << ": duplicate IDs in GetAllRegisters()");
    CHECK_MSG(fw_set.size() == fw_vec.size(), name << ": duplicate IDs in GetFullWidthRegisters()");
    CHECK_MSG(sys_set.size() == sys_vec.size(), name << ": duplicate IDs in GetSystemRegisters()");

    // Every full-width and system register must be in GetAllRegisters().
    for (uint32_t r : fw_vec) {
      CHECK_MSG(all_set.count(r) == 1U, name << ": full-width reg " << r << " missing from GetAllRegisters()");
    }
    for (uint32_t r : sys_vec) {
      CHECK_MSG(all_set.count(r) == 1U, name << ": system reg " << r << " missing from GetAllRegisters()");
    }

    // Every register in GetAllRegisters() must have a unique name, reverse-map via GetRegisterByName,
    // and reference a fullWidthRegister that is in GetFullWidthRegisters().
    std::set<std::string> seen_names;
    for (uint32_t r : all_vec) {
      const std::string rname = arch->GetRegisterName(r);
      CHECK_MSG(!rname.empty() && rname != "unknown", name << ": bad reg name for id " << r);
      CHECK_MSG(seen_names.insert(rname).second, name << ": duplicate reg name " << rname);
      CHECK_MSG(arch->GetRegisterByName(rname) == r,
                name << ": GetRegisterByName(" << rname << ")=" << arch->GetRegisterByName(rname) << " != " << r);
      const BNRegisterInfo info = arch->GetRegisterInfo(r);
      CHECK_MSG(info.size > 0, name << ": zero size for reg " << rname);
      CHECK_MSG(fw_set.count(info.fullWidthRegister) == 1U,
                name << ": fullWidthRegister " << info.fullWidthRegister << " for " << rname
                     << " missing from GetFullWidthRegisters()");
    }

    // apsr_g (ID 130) must be registered as a full-width system register everywhere so BNDB reopen
    // translates (1, 130) cleanly and `sel` never invents a bogus `@ apsr_g` parameter.
    const uint32_t apsr_g = arch->GetRegisterByName("apsr_g");
    CHECK_MSG(apsr_g != BN_INVALID_REGISTER, name << ": apsr_g missing from GetRegisterByName");
    CHECK_MSG(all_set.count(apsr_g) == 1U, name << ": apsr_g missing from GetAllRegisters");
    CHECK_MSG(fw_set.count(apsr_g) == 1U, name << ": apsr_g missing from GetFullWidthRegisters");
    CHECK_MSG(sys_set.count(apsr_g) == 1U, name << ": apsr_g missing from GetSystemRegisters");
  }

  // Aarch64TlsHook must expose `syscall_info` in GetFullWidthRegisters().
  auto a64 = Architecture::GetByName("aarch64");
  REQUIRE(a64 != nullptr);
  const uint32_t a64_sys = a64->GetRegisterByName("syscall_info");
  CHECK(a64_sys != BN_INVALID_REGISTER);
  const auto a64_fw = a64->GetFullWidthRegisters();
  CHECK_MSG(std::find(a64_fw.begin(), a64_fw.end(), a64_sys) != a64_fw.end(),
            "aarch64 syscall_info must be in GetFullWidthRegisters()");

  // Standalone `sel r0, r1, r2; bx lr` must NOT fabricate an `apsr_g` parameter on ctr-arm11, nx-aarch32, or nx-aarch32-thumb.
  for (const char* pname : {"ctr-arm11", "nx-aarch32", "nx-aarch32-thumb"}) {
    auto plat = Platform::GetByName(pname);
    REQUIRE(plat != nullptr);
    std::vector<uint8_t> code;
    if (std::string(pname) == "nx-aarch32-thumb") {
      put16(code, 0, {0xFAA1U, 0xF082U /* sel r0, r1, r2 */, 0x4770U /* bx lr */});
    } else {
      put32(code, 0, {0xE6810FB2U /* sel r0, r1, r2 */, 0xE12FFF1EU /* bx lr */});
    }
    auto view = make_view(plat, 0x00100000ULL, code);
    view->AddFunctionForAnalysis(plat, 0x00100000ULL);
    view->UpdateAnalysisAndWait();
    auto fn = view->GetAnalysisFunction(plat, 0x00100000ULL);
    REQUIRE(fn != nullptr);
    const std::string sig = fn->GetType()->GetString();
    CHECK_MSG(sig.find("apsr_g") == std::string::npos, pname << " leaked apsr_g param: " << sig);
  }
}

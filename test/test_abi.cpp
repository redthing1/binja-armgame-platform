#include "abi/aapcs_common.hpp"
#include "arch/armv7_disasm.hpp"
#include "test_harness.hpp"
#include "util.hpp"
#include "test_helpers.hpp"

#include <algorithm>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace BinaryNinja;
using namespace armv7;
using namespace armgame::test;

namespace {

Ref<Type> make_vec3() {
  auto f32 = Type::FloatType(4);
  StructureBuilder sb;
  sb.AddMemberAtOffset(f32, "x", 0);
  sb.AddMemberAtOffset(f32, "y", 4);
  sb.AddMemberAtOffset(f32, "z", 8);
  sb.SetWidth(12);
  return Type::StructureType(sb.Finalize());
}

Ref<Type> make_mixed_struct() {
  StructureBuilder sb;
  sb.AddMemberAtOffset(Type::IntegerType(4, true), "i", 0);
  sb.AddMemberAtOffset(Type::FloatType(4), "f", 4);
  sb.SetWidth(8);
  return Type::StructureType(sb.Finalize());
}

} // namespace

TEST_CASE("aapcs-eabi preserves r9 and enforces 64-bit even-register pair alignment") {
  auto arm4 = Architecture::GetByName("arm-v4t");
  REQUIRE(arm4 != nullptr);
  auto cc = arm4->GetDefaultCallingConvention();
  REQUIRE(cc != nullptr);
  CHECK(cc->GetName() == "aapcs-eabi");

  // r9 must be callee-saved (eliminates bogus r9 parameters on GBA/NDS)
  auto saved = cc->GetCalleeSavedRegisters();
  CHECK(std::find(saved.begin(), saved.end(), REG_R9) != saved.end());

  // (int a, uint64_t b, int c) -> a=r0, b=[r2@0, r3@4], c=stack[0]
  auto i32 = Type::IntegerType(4, true);
  auto u64 = Type::IntegerType(8, false);
  auto layout = cc->GetCallLayout(nullptr, ReturnValue(u64), {{"a", i32}, {"b", u64}, {"c", i32}});
  REQUIRE(layout.parameters.size() == 3);
  REQUIRE(layout.parameters[0].components.size() == 1);
  CHECK(layout.parameters[0].components[0].variable.storage == REG_R0);
  REQUIRE(layout.parameters[1].components.size() == 2);
  CHECK(layout.parameters[1].components[0].variable.storage == REG_R2);
  CHECK(layout.parameters[1].components[1].variable.storage == REG_R3);
  REQUIRE(layout.parameters[2].components.size() == 1);
  CHECK(layout.parameters[2].components[0].variable.type == StackVariableSourceType);
  CHECK(layout.parameters[2].components[0].variable.storage == 0);

  // End-to-end HLIL check: push {r9, lr}; mov r9, r0; mov r0, r9; pop {r9, pc} -> no r9 param!
  std::vector<uint8_t> code;
  put32(code, 0, {0xe92d4200U, 0xe1a09000U, 0xe1a00009U, 0xe8bd8200U});
  auto view = make_view(arm4->GetStandalonePlatform(), 0x100000, code);
  view->AddFunctionForAnalysis(arm4->GetStandalonePlatform(), 0x100000);
  view->UpdateAnalysisAndWait();
  auto fn = view->GetAnalysisFunction(arm4->GetStandalonePlatform(), 0x100000);
  REQUIRE(fn != nullptr);
  CHECK_MSG(fn->GetParameterVariables()->size() == 1, fn->GetType()->GetString());
}

TEST_CASE("aapcs-vfp enforces CPRC backfilling, HFA classification, and stack spill termination") {
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(arm11 != nullptr);
  auto cc = arm11->GetDefaultCallingConvention();
  REQUIRE(cc != nullptr);
  CHECK(cc->GetName() == "aapcs-vfp");

  auto f32 = Type::FloatType(4);
  auto f64 = Type::FloatType(8);
  auto vec3 = make_vec3();
  auto mixed = make_mixed_struct();

  CHECK(armgame::abi::classify_hfa(nullptr, vec3).is_hfa);
  CHECK(armgame::abi::classify_hfa(nullptr, vec3).count == 3);
  CHECK(!armgame::abi::classify_hfa(nullptr, mixed).is_hfa);

  // 1. CPRC backfilling: (float a, double b, float c) -> a=s0, b=[s2,s3], c=s1
  {
    auto l = cc->GetCallLayout(nullptr, ReturnValue(f64), {{"a", f32}, {"b", f64}, {"c", f32}});
    REQUIRE(l.parameters.size() == 3);
    CHECK(l.parameters[0].components[0].variable.storage == REG_S0);
    REQUIRE(l.parameters[1].components.size() == 2);
    CHECK(l.parameters[1].components[0].variable.storage == REG_S2);
    CHECK(l.parameters[1].components[1].variable.storage == REG_S3);
    CHECK(l.parameters[2].components[0].variable.storage == REG_S1);
    REQUIRE(l.returnValue.has_value());
    REQUIRE(l.returnValue->components.size() == 2);
    CHECK(l.returnValue->components[0].variable.storage == REG_S0);
    CHECK(l.returnValue->components[1].variable.storage == REG_S1);
  }

  // 2. HFA args & return: Vec3 add(Vec3 a, Vec3 b) -> a=[s0,s1,s2], b=[s3,s4,s5], ret=[s0,s1,s2]
  {
    auto l = cc->GetCallLayout(nullptr, ReturnValue(vec3), {{"a", vec3}, {"b", vec3}});
    REQUIRE(l.parameters.size() == 2);
    REQUIRE(l.parameters[0].components.size() == 3);
    CHECK(l.parameters[0].components[0].variable.storage == REG_S0);
    CHECK(l.parameters[0].components[2].variable.storage == REG_S2);
    REQUIRE(l.parameters[1].components.size() == 3);
    CHECK(l.parameters[1].components[0].variable.storage == REG_S3);
    CHECK(l.parameters[1].components[2].variable.storage == REG_S5);
    REQUIRE(l.returnValue.has_value());
    CHECK(!l.returnValue->indirect);
    REQUIRE(l.returnValue->components.size() == 3);
    CHECK(l.returnValue->components[2].variable.storage == REG_S2);
  }

  // 3. AAPCS-VFP Rule C.2.cp spill termination:
  //    7 doubles consume s0..s13 (leaving s14, s15 free).
  //    Next Vec3 (3 floats) cannot fit -> spills to stack[0] AND terminates VFP allocation!
  //    Next float MUST spill to stack[12] even though s14/s15 are unused!
  {
    std::vector<FunctionParameter> params;
    for (int i = 0; i < 7; ++i) params.push_back({"d" + std::to_string(i), f64});
    params.push_back({"v", vec3});
    params.push_back({"tail", f32});
    auto l = cc->GetCallLayout(nullptr, ReturnValue(Type::VoidType()), params);
    REQUIRE(l.parameters.size() == 9);
    CHECK(l.parameters[6].components[0].variable.storage == REG_S12);
    CHECK(l.parameters[6].components[1].variable.storage == REG_S13);
    CHECK(l.parameters[7].components[0].variable.type == StackVariableSourceType);
    CHECK(l.parameters[7].components[0].variable.storage == 0);
    CHECK(l.parameters[8].components[0].variable.type == StackVariableSourceType);
    CHECK(l.parameters[8].components[0].variable.storage == 12);
  }
}

TEST_CASE("aapcs-vfp decompiles untyped float, callee-saved vpush d8, and typed double cleanly") {
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(arm11 != nullptr);
  auto plat = arm11->GetStandalonePlatform();
  auto cc = arm11->GetDefaultCallingConvention();

  std::vector<uint8_t> code(0x80, 0);
  // 0x100000: vpush {d8}; vmov.f32 s16, s0; vadd.f32 s0, s16, s1; vpop {d8}; bx lr
  put32(code, 0x00, {0xed2d8b02U, 0xeeb08a40U, 0xee380a20U, 0xecbd8b02U, 0xe12fff1eU});
  // 0x100020: double add(double a, double b) -> vadd.f64 d0, d0, d1; bx lr
  put32(code, 0x20, {0xee300b01U, 0xe12fff1eU});

  auto view = make_view(plat, 0x100000, code);
  view->AddFunctionForAnalysis(plat, 0x100000);
  view->AddFunctionForAnalysis(plat, 0x100020);
  view->UpdateAnalysisAndWait();

  auto f0 = view->GetAnalysisFunction(plat, 0x100000);
  REQUIRE(f0 != nullptr);
  const std::string hlil0 = dump_hlil(f0);
  CHECK_MSG(hlil0.find("return arg1 + arg2") != std::string::npos, hlil0);

  auto f64 = Type::FloatType(8);
  auto f1 = view->GetAnalysisFunction(plat, 0x100020);
  REQUIRE(f1 != nullptr);
  f1->SetUserType(Type::FunctionType(f64, cc, {{"a", f64}, {"b", f64}}));
  view->UpdateAnalysisAndWait();
  const std::string hlil1 = dump_hlil(f1);
  // Both a AND b must be bound (no unbound s2/s3!)
  CHECK_MSG(hlil1.find("a:4.d") != std::string::npos, hlil1);
  CHECK_MSG(hlil1.find("b:4.d") != std::string::npos, hlil1);
  CHECK_MSG(hlil1.find("s3:s2") == std::string::npos, hlil1);
}

TEST_CASE("syscall calling conventions compute exact multi-register return locations") {
  auto arm4 = Architecture::GetByName("arm-v4t");
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  auto arm64 = Architecture::GetByName("aarch64");
  auto armv7 = Architecture::GetByName("armv7");
  REQUIRE(arm4 && arm11 && arm64 && armv7);

  // BIOS_Div returns {quot -> r0, rem -> r1, abs_quot -> r3} (skipping r2!)
  {
    auto swi = arm4->GetCallingConventionByName("gba-swi");
    REQUIRE(swi != nullptr);
    CHECK(!swi->IsEligibleForHeuristics());
    auto i32 = Type::IntegerType(4, true);
    auto u32 = Type::IntegerType(4, false);
    StructureBuilder sb;
    sb.AddMemberAtOffset(i32, "quot", 0);
    sb.AddMemberAtOffset(i32, "rem", 4);
    sb.AddMemberAtOffset(u32, "abs_quot", 8);
    auto divOut = Type::StructureType(sb.Finalize());
    auto loc = swi->GetReturnValueLocation(nullptr, ReturnValue(divOut));
    REQUIRE(loc.components.size() == 3);
    CHECK(loc.components[0].variable.storage == REG_R0);
    CHECK(loc.components[1].variable.storage == REG_R1);
    CHECK(loc.components[2].variable.storage == REG_R3);
  }

  // CTR SVC returns up to 4 words in r0..r3 (incl. 64-bit out member across r1:r2)
  {
    auto ctr = arm11->GetCallingConventionByName("ctr-svc");
    REQUIRE(ctr != nullptr);
    auto u32 = Type::IntegerType(4, false);
    auto u64 = Type::IntegerType(8, false);
    StructureBuilder sb;
    sb.AddMemberAtOffset(u32, "result", 0);
    sb.AddMemberAtOffset(u64, "value", 8);
    auto outTy = Type::StructureType(sb.Finalize());
    auto loc = ctr->GetReturnValueLocation(nullptr, ReturnValue(outTy));
    REQUIRE(loc.components.size() == 3);
    CHECK(loc.components[0].variable.storage == REG_R0);
    CHECK(loc.components[1].variable.storage == REG_R1);
    CHECK(loc.components[2].variable.storage == REG_R2);
  }

  // NX64 SVC returns {result -> x0, value -> x1}
  {
    auto nx64 = arm64->GetCallingConventionByName("nx-svc64");
    REQUIRE(nx64 != nullptr);
    auto u32 = Type::IntegerType(4, false);
    auto u64 = Type::IntegerType(8, false);
    StructureBuilder sb;
    sb.AddMemberAtOffset(u32, "result", 0);
    sb.AddMemberAtOffset(u64, "value", 8);
    auto outTy = Type::StructureType(sb.Finalize());
    auto loc = nx64->GetReturnValueLocation(nullptr, ReturnValue(outTy));
    REQUIRE(loc.components.size() == 2);
    CHECK(loc.components[0].variable.storage == arm64->GetRegisterByName("x0"));
    CHECK(loc.components[1].variable.storage == arm64->GetRegisterByName("x1"));
  }

  // NX32 SVC returns up to 8 words in r0..r7
  {
    auto nx32 = armv7->GetCallingConventionByName("nx-svc32");
    REQUIRE(nx32 != nullptr);
    auto u32 = Type::IntegerType(4, false);
    StructureBuilder sb;
    sb.AddMemberAtOffset(u32, "result", 0);
    sb.AddMemberAtOffset(u32, "out0", 4);
    sb.AddMemberAtOffset(u32, "out1", 8);
    auto outTy = Type::StructureType(sb.Finalize());
    auto loc = nx32->GetReturnValueLocation(nullptr, ReturnValue(outTy));
    REQUIRE(loc.components.size() == 3);
    CHECK(loc.components[0].variable.storage == REG_R0);
    CHECK(loc.components[1].variable.storage == REG_R1);
    CHECK(loc.components[2].variable.storage == REG_R2);
  }
}

TEST_CASE("universal calling convention invariants hold across all armgame platforms without altering stock defaults") {
  // Stock BN platforms must keep their stock default calling conventions.
  for (const char* stock_name : {"linux-aarch64", "linux-armv7", "linux-thumb2"}) {
    auto sp = Platform::GetByName(stock_name);
    if (!sp) continue;
    auto scc = sp->GetDefaultCallingConvention();
    REQUIRE(scc != nullptr);
    CHECK_MSG(scc->GetName() == "cdecl",
              stock_name << " stock default CC was modified to " << scc->GetName());
  }

  const std::pair<const char*, const char*> expected_defaults[] = {
      {"gba-arm", "aapcs-eabi"},
      {"gba-thumb", "aapcs-eabi"},
      {"nds-arm9", "aapcs-eabi"},
      {"nds-arm9-thumb", "aapcs-eabi"},
      {"nds-arm7", "aapcs-eabi"},
      {"nds-arm7-thumb", "aapcs-eabi"},
      {"ctr-arm11", "aapcs-vfp"},
      {"ctr-arm11-thumb", "aapcs-vfp"},
      {"nx-aarch64", "aapcs64"},
      {"nx-aarch32", "aapcs-vfp"},
      {"nx-aarch32-thumb", "aapcs-vfp"},
  };

  for (const auto& [plat_name, def_cc_name] : expected_defaults) {
    auto plat = Platform::GetByName(plat_name);
    REQUIRE(plat != nullptr);
    auto arch = plat->GetArchitecture();
    REQUIRE(arch != nullptr);
    auto def_cc = plat->GetDefaultCallingConvention();
    REQUIRE(def_cc != nullptr);
    CHECK_MSG(def_cc->GetName() == def_cc_name,
              plat_name << " default CC expected " << def_cc_name << ", got " << def_cc->GetName());

    std::vector<Ref<CallingConvention>> ccs = plat->GetCallingConventions();
    ccs.push_back(def_cc);
    if (auto sys_cc = plat->GetSystemCallConvention()) ccs.push_back(sys_cc);

    for (const auto& cc : ccs) {
      REQUIRE(cc != nullptr);
      const std::string tag = std::string(plat_name) + "/" + cc->GetName();
      auto check_valid_reg = [&](uint32_t r, const char* kind) {
        CHECK_MSG(r != BN_INVALID_REGISTER, tag << " has BN_INVALID_REGISTER in " << kind);
        CHECK_MSG(!arch->GetRegisterName(r).empty(),
                  tag << " has unnamed register id " << r << " in " << kind);
      };
      auto check_full_width = [&](uint32_t r, const char* kind) {
        check_valid_reg(r, kind);
        const auto info = arch->GetRegisterInfo(r);
        CHECK_MSG(info.fullWidthRegister == r,
                  tag << " register " << arch->GetRegisterName(r) << " in " << kind
                      << " is not full-width (fullWidth=" << arch->GetRegisterName(info.fullWidthRegister) << ")");
      };

      const auto caller_saved = cc->GetCallerSavedRegisters();
      const auto callee_saved = cc->GetCalleeSavedRegisters();
      std::set<uint32_t> caller_set;
      for (uint32_t r : caller_saved) {
        check_full_width(r, "caller-saved");
        caller_set.insert(r);
      }
      for (uint32_t r : callee_saved) {
        check_full_width(r, "callee-saved");
        CHECK_MSG(caller_set.count(r) == 0,
                  tag << " register " << arch->GetRegisterName(r) << " is both caller- and callee-saved");
      }
      for (uint32_t r : cc->GetIntegerArgumentRegisters()) check_valid_reg(r, "int-arg");
      for (uint32_t r : cc->GetFloatArgumentRegisters()) check_valid_reg(r, "float-arg");
      for (uint32_t r : cc->GetImplicitlyDefinedRegisters()) check_valid_reg(r, "implicitly-defined");
      for (uint32_t r : {cc->GetIntegerReturnValueRegister(), cc->GetHighIntegerReturnValueRegister(),
                         cc->GetFloatReturnValueRegister(), cc->GetGlobalPointerRegister()}) {
        if (r != BN_INVALID_REGISTER) check_valid_reg(r, "return/gp");
      }
    }
  }

  // arm-v6k-vfpv2 aapcs-eabi must save s16..s31, clobber s0..s15, and stay ineligible for heuristics.
  auto arm11 = Architecture::GetByName("arm-v6k-vfpv2");
  REQUIRE(arm11 != nullptr);
  auto eabi11 = arm11->GetCallingConventionByName("aapcs-eabi");
  REQUIRE(eabi11 != nullptr);
  CHECK(!eabi11->IsEligibleForHeuristics());
  auto eabi11_callee = eabi11->GetCalleeSavedRegisters();
  auto eabi11_caller = eabi11->GetCallerSavedRegisters();
  CHECK(std::find(eabi11_callee.begin(), eabi11_callee.end(), REG_S16) != eabi11_callee.end());
  CHECK(std::find(eabi11_callee.begin(), eabi11_callee.end(), REG_S31) != eabi11_callee.end());
  CHECK(std::find(eabi11_caller.begin(), eabi11_caller.end(), REG_S0) != eabi11_caller.end());
  CHECK(std::find(eabi11_caller.begin(), eabi11_caller.end(), REG_S15) != eabi11_caller.end());
}

TEST_CASE("nx-aarch64 aapcs64 preserves v8..v15, handles HFA and >16B indirect structs, and nx-svc64 preserves fp/lr") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  auto arm64 = nx64->GetArchitecture();
  auto cc = nx64->GetDefaultCallingConvention();
  REQUIRE(arm64 && cc);
  CHECK(cc->GetName() == "aapcs64");

  const uint32_t v0 = arm64->GetRegisterByName("v0");
  const uint32_t v1 = arm64->GetRegisterByName("v1");
  const uint32_t v2 = arm64->GetRegisterByName("v2");
  const uint32_t v8 = arm64->GetRegisterByName("v8");
  const uint32_t v15 = arm64->GetRegisterByName("v15");
  const uint32_t x0 = arm64->GetRegisterByName("x0");
  const uint32_t x2 = arm64->GetRegisterByName("x2");
  const uint32_t x3 = arm64->GetRegisterByName("x3");
  const uint32_t x8 = arm64->GetRegisterByName("x8");
  const uint32_t fp = arm64->GetRegisterByName("fp");
  const uint32_t lr = arm64->GetRegisterByName("lr");

  const auto saved = cc->GetCalleeSavedRegisters();
  CHECK(std::find(saved.begin(), saved.end(), v8) != saved.end());
  CHECK(std::find(saved.begin(), saved.end(), v15) != saved.end());

  auto svc64 = nx64->GetSystemCallConvention();
  REQUIRE(svc64 != nullptr);
  const auto svc_saved = svc64->GetCalleeSavedRegisters();
  CHECK(std::find(svc_saved.begin(), svc_saved.end(), fp) != svc_saved.end());
  CHECK(std::find(svc_saved.begin(), svc_saved.end(), lr) != svc_saved.end());

  // 1. HFA Vec3 passes in v0..v2 and returns in v0..v2 (not indirect).
  auto vec3 = make_vec3();
  {
    auto l = cc->GetCallLayout(nullptr, ReturnValue(vec3), {{"a", vec3}});
    REQUIRE(l.parameters.size() == 1);
    REQUIRE(l.parameters[0].components.size() == 3);
    CHECK(l.parameters[0].components[0].variable.storage == v0);
    CHECK(l.parameters[0].components[1].variable.storage == v1);
    CHECK(l.parameters[0].components[2].variable.storage == v2);
    REQUIRE(l.returnValue.has_value());
    CHECK(!l.returnValue->indirect);
    REQUIRE(l.returnValue->components.size() == 3);
    CHECK(l.returnValue->components[2].variable.storage == v2);
  }

  // 2. 16-byte aligned int128 aligns to even register pair (x0 -> i32, x2:x3 -> i128).
  {
    auto i32 = Type::IntegerType(4, true);
    auto u128 = Type::IntegerType(16, false);
    auto l = cc->GetCallLayout(nullptr, ReturnValue(Type::VoidType()), {{"a", i32}, {"b", u128}});
    REQUIRE(l.parameters.size() == 2);
    REQUIRE(l.parameters[1].components.size() == 2);
    CHECK(l.parameters[1].components[0].variable.storage == x2);
    CHECK(l.parameters[1].components[1].variable.storage == x3);
  }

  // 3. 16-byte struct when only x7 remains must spill completely to stack (never split x7 + stack).
  {
    auto u64 = Type::IntegerType(8, false);
    StructureBuilder sb16;
    sb16.AddMemberAtOffset(u64, "lo", 0);
    sb16.AddMemberAtOffset(u64, "hi", 8);
    sb16.SetWidth(16);
    auto s16 = Type::StructureType(sb16.Finalize());
    std::vector<FunctionParameter> ps;
    for (int i = 0; i < 7; ++i) ps.push_back({"p" + std::to_string(i), u64});
    ps.push_back({"pair", s16});
    auto l = cc->GetCallLayout(nullptr, ReturnValue(Type::VoidType()), ps);
    REQUIRE(l.parameters.size() == 8);
    REQUIRE(!l.parameters[7].components.empty());
    CHECK(l.parameters[7].components[0].variable.type == StackVariableSourceType);
    CHECK(l.parameters[7].components[0].variable.storage == 0);
  }

  // 4. >16B non-HFA composite passes indirectly in x0 and returns indirectly via x8.
  {
    auto u64 = Type::IntegerType(8, false);
    StructureBuilder sb24;
    sb24.AddMemberAtOffset(u64, "a", 0);
    sb24.AddMemberAtOffset(u64, "b", 8);
    sb24.AddMemberAtOffset(u64, "c", 16);
    sb24.SetWidth(24);
    auto s24 = Type::StructureType(sb24.Finalize());
    auto l = cc->GetCallLayout(nullptr, ReturnValue(s24), {{"in", s24}});
    REQUIRE(l.parameters.size() == 1);
    CHECK(l.parameters[0].indirect);
    REQUIRE(l.parameters[0].components.size() == 1);
    CHECK(l.parameters[0].components[0].variable.storage == x0);
    REQUIRE(l.returnValue.has_value());
    CHECK(l.returnValue->indirect);
    REQUIRE(l.returnValue->components.size() == 1);
    CHECK(l.returnValue->components[0].variable.storage == x8);
  }

  // 5. End-to-end HLIL: saving/restoring d8/d9 (including across branches and `fmov s8, wzr; mov v0.16b, v8.16b`)
  //    produces ZERO bogus FP parameters!
  std::vector<uint8_t> code(0xA0, 0);
  // fn0 @ +0x00: stp d8, d9, [sp, #-16]! ; mov x0, #42 ; ldp d8, d9, [sp], #16 ; ret
  put32(code, 0x00, {0x6DBF27E8U, 0xD2800540U, 0x6CC127E8U, 0xD65F03C0U});
  // fn1 @ +0x20: stp d8, d9, [sp, #-16]! ; fmov d8, d0 ; fadd d0, d8, d1 ; ldp d8, d9, [sp], #16 ; ret
  put32(code, 0x20, {0x6DBF27E8U, 0x1E604008U, 0x1E612900U, 0x6CC127E8U, 0xD65F03C0U});
  // fn2 @ +0x40: sub sp, sp, #16; str d8, [sp]; cbz x0, +0x10; fmov s8, wzr; fadd s0, s8, s0; b +4; ldr d8, [sp]; add sp, sp, #16; ret
  put32(code, 0x40, {0xD10043FFU, 0xFD0003E8U, 0xB4000080U, 0x1E2703E8U, 0x1E202900U, 0x14000001U,
                     0xFD4003E8U, 0x910043FFU, 0xD65F03C0U});
  // fn3 @ +0x70: sub sp, sp, #16; str d8, [sp]; cbz x0, +0x10; fmov s8, wzr; mov v0.16b, v8.16b; b +4; ldr d8, [sp]; add sp, sp, #16; ret
  put32(code, 0x70, {0xD10043FFU, 0xFD0003E8U, 0xB4000080U, 0x1E2703E8U, 0x4EA81D00U, 0x14000001U,
                     0xFD4003E8U, 0x910043FFU, 0xD65F03C0U});

  auto view = make_view(nx64, 0x7100000000ULL, code);
  view->AddFunctionForAnalysis(nx64, 0x7100000000ULL);
  view->AddFunctionForAnalysis(nx64, 0x7100000020ULL);
  view->AddFunctionForAnalysis(nx64, 0x7100000040ULL);
  view->AddFunctionForAnalysis(nx64, 0x7100000070ULL);
  view->UpdateAnalysisAndWait();

  auto f0 = view->GetAnalysisFunction(nx64, 0x7100000000ULL);
  auto f1 = view->GetAnalysisFunction(nx64, 0x7100000020ULL);
  auto f2 = view->GetAnalysisFunction(nx64, 0x7100000040ULL);
  auto f3 = view->GetAnalysisFunction(nx64, 0x7100000070ULL);
  REQUIRE(f0 && f1 && f2 && f3);
  CHECK_MSG(f0->GetParameterVariables()->empty(),
            "d8/d9 save/restore must not leak bogus FP params, got: " << f0->GetType()->GetString());
  CHECK_MSG(f1->GetParameterVariables()->size() == 2,
            "expected exactly 2 float params (d0, d1), got: " << f1->GetType()->GetString());
  auto has_callee_fp_param = [&](const Ref<Function>& fn) {
    for (const auto& pv : fn->GetParameterVariables().GetValue()) {
      if (pv.type == RegisterVariableSourceType) {
        const uint32_t full = arm64->GetRegisterInfo(static_cast<uint32_t>(pv.storage)).fullWidthRegister;
        for (uint32_t i = 8U; i <= 15U; ++i) {
          if (full == arm64->GetRegisterByName("v" + std::to_string(i))) return true;
        }
      }
    }
    return false;
  };
  CHECK_MSG(!has_callee_fp_param(f2),
            "branched d8 save/restore leaked v8: " << f2->GetType()->GetString() << "\n" << dump_hlil(f2));
  CHECK_MSG(!has_callee_fp_param(f3),
            "branched fmov s8 + mov v0.16b, v8.16b leaked v8: " << f3->GetType()->GetString() << "\n" << dump_hlil(f3));
  const std::string h1 = dump_hlil(f1);
  CHECK_MSG(h1.find("d8") == std::string::npos && h1.find("d9") == std::string::npos &&
                h1.find("v8") == std::string::npos && h1.find("v9") == std::string::npos,
            "d8/d9 leaked into HLIL:\n" << h1);
}

TEST_CASE("nx-aarch32 aapcs-vfp preserves q4..q7 and aapcs-eabi CustomLocationSource / PassByReference work cleanly") {
  auto nx32 = Platform::GetByName("nx-aarch32");
  auto nx32t = Platform::GetByName("nx-aarch32-thumb");
  REQUIRE(nx32 && nx32t);
  std::vector<uint8_t> code(0x60, 0);
  // fn0 @ +0x00 (ARM): vpush {d8-d9}; mov r0, #5; vpop {d8-d9}; bx lr -> 0 params!
  put32(code, 0x00, {0xED2D8B04U, 0xE3A00005U, 0xECBD8B04U, 0xE12FFF1EU});
  // fn1 @ +0x20 (ARM): vpush {d8-d9}; vmov.f32 s16, s0; vadd.f32 s0, s16, s4; vpop {d8-d9}; bx lr -> 2 float params!
  put32(code, 0x20, {0xED2D8B04U, 0xEEB08A40U, 0xEE380A02U, 0xECBD8B04U, 0xE12FFF1EU});
  // fn2 @ +0x40 (Thumb-2): vpush {d8-d9}; movs r0, #9; vpop {d8-d9}; bx lr -> 0 params!
  put16(code, 0x40, {0xED2DU, 0x8B04U, 0x2009U, 0xECBDU, 0x8B04U, 0x4770U});
  auto view = make_view(nx32, 0x00100000ULL, code);
  view->AddFunctionForAnalysis(nx32, 0x00100000ULL);
  view->AddFunctionForAnalysis(nx32, 0x00100020ULL);
  view->AddFunctionForAnalysis(nx32t, 0x00100040ULL);
  view->UpdateAnalysisAndWait();

  auto f0 = view->GetAnalysisFunction(nx32, 0x00100000ULL);
  auto f1 = view->GetAnalysisFunction(nx32, 0x00100020ULL);
  auto f2 = view->GetAnalysisFunction(nx32t, 0x00100040ULL);
  REQUIRE(f0 && f1 && f2);
  CHECK_MSG(f0->GetParameterVariables()->empty(),
            "nx-aarch32 vpush {d8-d9} must not leak FP params: " << f0->GetType()->GetString());
  CHECK_MSG(f1->GetParameterVariables()->size() == 2,
            "nx-aarch32 expected 2 float params: " << f1->GetType()->GetString());
  CHECK_MSG(f2->GetParameterVariables()->empty(),
            "nx-aarch32-thumb vpush {d8-d9} must not leak FP params: " << f2->GetType()->GetString());

  // CustomLocationSource advances cursor on aapcs-eabi, and PassByReferenceLocationSource sets indirect=true.
  auto arm4 = Architecture::GetByName("arm-v4t");
  REQUIRE(arm4 != nullptr);
  auto eabi = arm4->GetDefaultCallingConvention();
  REQUIRE(eabi != nullptr);
  auto i32 = Type::IntegerType(4, true);
  FunctionParameter custom_p("p0", i32, CustomLocationSource, ValueLocation(Variable::Register(REG_R0)));
  FunctionParameter normal_p{"p1", i32};
  auto cl = eabi->GetCallLayout(nullptr, ReturnValue(Type::VoidType()), {custom_p, normal_p});
  REQUIRE(cl.parameters.size() == 2);
  REQUIRE(cl.parameters[1].components.size() == 1);
  CHECK_MSG(cl.parameters[1].components[0].variable.storage == REG_R1,
            "after custom r0 param, next default param must allocate r1, not collide with r0");

  StructureBuilder sb_nonpod;
  sb_nonpod.AddMemberAtOffset(i32, "x", 0);
  sb_nonpod.SetWidth(4);
  sb_nonpod.SetStructureType(ClassStructureType);
  auto nonpod_ty = Type::StructureType(sb_nonpod.Finalize());
  FunctionParameter pbr_p("obj", nonpod_ty, PassByReferenceLocationSource, ValueLocation());
  auto pbr = eabi->GetCallLayout(nullptr, ReturnValue(Type::VoidType()), {pbr_p});
  REQUIRE(pbr.parameters.size() == 1);
  CHECK(pbr.parameters[0].indirect);
  REQUIRE(pbr.parameters[0].components.size() == 1);
  CHECK(pbr.parameters[0].components[0].variable.storage == REG_R0);
}

TEST_CASE("AAPCS64/HFA NamedTypeReference width=0 resolution, Armv7Vfp HFA, and AArch64/ARMv7 lifter bounds") {
  auto nx64 = Platform::GetByName("nx-aarch64");
  auto nx32 = Platform::GetByName("nx-aarch32");
  REQUIRE(nx64 && nx32);
  auto cc64 = nx64->GetDefaultCallingConvention();
  auto cc32 = nx32->GetDefaultCallingConvention();
  auto arm64 = nx64->GetArchitecture();
  auto arm32 = nx32->GetArchitecture();
  REQUIRE(cc64 && cc32 && arm64 && arm32);

  std::vector<uint8_t> nop(0x10, 0);
  put32(nop, 0, {0xD65F03C0U});
  auto v64 = make_view(nx64, 0x7100000000ULL, nop, true);

  // Define named types in view and construct NamedTypeReferences with cached width == 0!
  auto f32 = Type::FloatType(4);
  auto f64 = Type::FloatType(8);
  auto f16 = Type::FloatType(2);
  auto u64 = Type::IntegerType(8, false);
  auto make_ntr = [](BNNamedTypeReferenceClass cls, const std::string& id, const std::string& name) {
    Ref<NamedTypeReference> ntr = new NamedTypeReference(cls, id, QualifiedName(name));
    return Type::NamedType(ntr);
  };
  v64->DefineType("t.f32", QualifiedName("MyF32"), f32);
  auto ntr_f32 = make_ntr(TypedefNamedTypeClass, "t.f32", "MyF32");
  REQUIRE(ntr_f32->GetWidth() == 0);

  // Struct HFA whose members are width=0 NamedTypeReferences (MyF32 x, y, z)
  StructureBuilder sb_vec3;
  sb_vec3.AddMemberAtOffset(ntr_f32, "x", 0);
  sb_vec3.AddMemberAtOffset(ntr_f32, "y", 4);
  sb_vec3.AddMemberAtOffset(ntr_f32, "z", 8);
  sb_vec3.SetWidth(12);
  auto vec3_ty = Type::StructureType(sb_vec3.Finalize());
  v64->DefineType("t.vec3", QualifiedName("MyVec3"), vec3_ty);
  auto ntr_vec3 = make_ntr(StructNamedTypeClass, "t.vec3", "MyVec3");
  REQUIRE(ntr_vec3->GetWidth() == 0);

  // Big >16B struct (24B) referenced by width=0 NTR -> MUST return indirectly in x8, NOT x0!
  StructureBuilder sb_big;
  sb_big.AddMemberAtOffset(u64, "a", 0);
  sb_big.AddMemberAtOffset(u64, "b", 8);
  sb_big.AddMemberAtOffset(u64, "c", 16);
  sb_big.SetWidth(24);
  v64->DefineType("t.big24", QualifiedName("Big24"), Type::StructureType(sb_big.Finalize()));
  auto ntr_big = make_ntr(StructNamedTypeClass, "t.big24", "Big24");
  REQUIRE(ntr_big->GetWidth() == 0);

  // Union HFA with width=0 NTR member + fp16 array HFA
  StructureBuilder sb_u;
  sb_u.SetStructureType(UnionStructureType);
  sb_u.AddMemberAtOffset(ntr_f32, "s", 0);
  sb_u.AddMemberAtOffset(Type::ArrayType(ntr_f32, 2), "arr", 0);
  sb_u.SetWidth(8);
  auto union_hfa = Type::StructureType(sb_u.Finalize());

  auto fp16_arr = Type::ArrayType(f16, 4);

  const uint32_t v0 = arm64->GetRegisterByName("v0");
  const uint32_t v1 = arm64->GetRegisterByName("v1");
  const uint32_t v2 = arm64->GetRegisterByName("v2");
  const uint32_t x8 = arm64->GetRegisterByName("x8");

  CHECK_MSG(!cc64->IsReturnTypeRegisterCompatible(v64, ntr_big),
            "width=0 NTR to 24B struct must NOT be return-register-compatible");
  CHECK_MSG(!cc64->IsArgumentTypeRegisterCompatible(v64, ntr_big),
            "width=0 NTR to 24B struct must NOT be arg-register-compatible");
  auto big_ret = cc64->GetReturnValueLocation(v64, ReturnValue(ntr_big));
  CHECK_MSG(big_ret.indirect && big_ret.components.size() == 1 &&
                big_ret.components[0].variable.storage == x8,
            "width=0 NTR to 24B struct must return indirectly via x8");

  CHECK_MSG(cc64->IsReturnTypeRegisterCompatible(v64, ntr_vec3),
            "width=0 NTR to HFA Vec3 must be return-register-compatible");
  auto vec3_ret = cc64->GetReturnValueLocation(v64, ReturnValue(ntr_vec3));
  REQUIRE(vec3_ret.components.size() == 3U);
  CHECK(vec3_ret.components[0].variable.storage == v0);
  CHECK(vec3_ret.components[1].variable.storage == v1);
  CHECK(vec3_ret.components[2].variable.storage == v2);

  auto f32_ret = cc64->GetReturnValueLocation(v64, ReturnValue(ntr_f32));
  REQUIRE(f32_ret.components.size() == 1U);
  CHECK(f32_ret.components[0].variable.storage == v0);

  auto u_ret = cc64->GetReturnValueLocation(v64, ReturnValue(union_hfa));
  REQUIRE(u_ret.components.size() == 2U);
  CHECK(u_ret.components[0].variable.storage == v0 && u_ret.components[1].variable.storage == v1);

  auto h16_ret = cc64->GetReturnValueLocation(v64, ReturnValue(fp16_arr));
  REQUIRE(h16_ret.components.size() == 4U);

  // Armv7VfpConvention HFA support: Vec3 (12B) in q0; double[3] (24B) in q0:q1!
  auto d3_ty = Type::ArrayType(f64, 3);
  CHECK_MSG(cc32->IsReturnTypeRegisterCompatible(v64, ntr_vec3), "nx-aarch32 Vec3 HFA must return in q0");
  auto v32_ret = cc32->GetReturnValueLocation(v64, ReturnValue(ntr_vec3));
  REQUIRE(v32_ret.components.size() == 1U);
  CHECK(v32_ret.components[0].variable.storage == REG_Q0);
  auto d3_ret = cc32->GetReturnValueLocation(v64, ReturnValue(d3_ty));
  REQUIRE(d3_ret.components.size() == 2U);
  CHECK(d3_ret.components[0].variable.storage == REG_Q0 && d3_ret.components[1].variable.storage == REG_Q1);

  // Aarch64TlsHook: unallocated LDR Dt register-offset encoding (option=000 -> 0xFC600808)
  // must NOT mutate `il` with a stray `v8 = 0` when base lifting fails!
  {
    uint8_t bad_ldr[4];
    armgame::wr_u32_le(bad_ldr, 0xFC600808U); // Rt=8 (d8), option=000 (unallocated!)
    Ref<LowLevelILFunction> il = new LowLevelILFunction(arm64, nullptr);
    size_t len = 4;
    const bool ok = arm64->GetInstructionLowLevelIL(bad_ldr, 0x1000, len, *il);
    CHECK_MSG(!ok, "unallocated LDR Dt register-offset (option=000) should fail lifting");
    for (size_t i = 0; i < il->GetInstructionCount(); ++i) {
      CHECK_MSG(il->GetInstruction(i).operation != LLIL_SET_REG,
                "failed AArch64 lift must not emit orphan v8=0 SetRegister instruction");
    }
  }

  // Armv7BugfixHook: `vpush` with imm8=34 (count=17 > 16) is UNPREDICTABLE and must NOT be coalesced into 16B q pushes.
  {
    uint8_t bad_vpush[4];
    armgame::wr_u32_le(bad_vpush, 0xED2D0B22U); // ARM vpush {d0..d16} -> imm8=34 (count=17)
    Ref<LowLevelILFunction> il = new LowLevelILFunction(arm32, nullptr);
    size_t len = 4;
    arm32->GetInstructionLowLevelIL(bad_vpush, 0x1000, len, *il);
    for (size_t i = 0; i < il->GetInstructionCount(); ++i) {
      const auto ins = il->GetInstruction(i);
      CHECK_MSG(!(ins.operation == LLIL_PUSH && ins.size == 16),
                "vpush count=17 (>16) must not be lifted by try_lift_vpush_vpop_quads");
    }
  }

  // SwiCallingConvention: return struct containing a non-4B width=0 NamedTypeReference member resolves its exact width.
  {
    auto gba = Platform::GetByName("gba-arm");
    REQUIRE(gba != nullptr);
    auto swi_cc = gba->GetSystemCallConvention();
    REQUIRE(swi_cc != nullptr);
    v64->DefineType("t.u16", QualifiedName("MyU16"), Type::IntegerType(2, false));
    auto ntr_u16 = make_ntr(TypedefNamedTypeClass, "t.u16", "MyU16");
    REQUIRE(ntr_u16->GetWidth() == 0);
    StructureBuilder sb_swi;
    sb_swi.AddMemberAtOffset(ntr_u16, "a", 0);
    sb_swi.AddMemberAtOffset(ntr_u16, "b", 2);
    sb_swi.SetWidth(4);
    auto swi_ret = swi_cc->GetReturnValueLocation(v64, ReturnValue(Type::StructureType(sb_swi.Finalize())));
    REQUIRE(swi_ret.components.size() == 2U);
    CHECK_MSG(swi_ret.components[0].size.value_or(0) == 2U && swi_ret.components[1].size.value_or(0) == 2U,
              "SwiCallingConvention must resolve non-4B width=0 NTR struct member widths");
  }

  // Unresolved width=0 NamedTypeReference must delegate consistently on all 32-bit AAPCS conventions.
  {
    auto unres = make_ntr(StructNamedTypeClass, "t.missing", "OpaqueStruct");
    REQUIRE(unres->GetWidth() == 0);
    for (const char* pname : {"gba-arm", "ctr-arm11", "nx-aarch32"}) {
      auto p = Platform::GetByName(pname);
      REQUIRE(p != nullptr);
      auto cc = p->GetDefaultCallingConvention();
      REQUIRE(cc != nullptr);
      CHECK_MSG(cc->IsReturnTypeRegisterCompatible(nullptr, unres) == cc->DefaultIsReturnTypeRegisterCompatible(unres),
                "unresolved width=0 NTR return compatibility mismatch on " << pname);
      CHECK_MSG(cc->IsArgumentTypeRegisterCompatible(nullptr, unres) ==
                    cc->DefaultIsArgumentTypeRegisterCompatible(unres),
                "unresolved width=0 NTR arg compatibility mismatch on " << pname);
    }
  }

  // Spilled ArrayType(width=0 NTR float, 3) HFA advances stack cursor by 12B (not 0B or 8B) on all VFP/64 CCs.
  {
    auto arr_ntr3 = Type::ArrayType(ntr_f32, 3);
    REQUIRE(arr_ntr3->GetWidth() == 0);
    auto f32_p = FunctionParameter{"f", f32};
    auto arr_p = FunctionParameter("hfa", arr_ntr3, PassByValueLocationSource, ValueLocation());
    auto tail_p = FunctionParameter{"tail", f32};

    // AAPCS64: 8 floats exhaust v0..v7 -> arr_ntr3 spills at [sp+0] (12B -> rounded to 16B) -> tail at [sp+16]!
    std::vector<FunctionParameter> p64(8, f32_p);
    p64.push_back(arr_p);
    p64.push_back(tail_p);
    auto l64 = cc64->GetCallLayout(v64, ReturnValue(Type::VoidType()), p64);
    REQUIRE(l64.parameters.size() == 10U);
    CHECK_MSG(l64.parameters[8].components[0].variable.storage == 0 &&
                  l64.parameters[9].components[0].variable.storage == 16,
              "AAPCS64 spilled ArrayType(ntr_f32,3) HFA failed to advance nsaa by 16");

    // CTR AAPCS-VFP: 16 floats exhaust s0..s15 -> arr_ntr3 spills at [sp+0] (12B) -> tail at [sp+12]!
    auto ctr_cc = Platform::GetByName("ctr-arm11")->GetDefaultCallingConvention();
    std::vector<FunctionParameter> pctr(16, f32_p);
    pctr.push_back(arr_p);
    pctr.push_back(tail_p);
    auto lctr = ctr_cc->GetCallLayout(v64, ReturnValue(Type::VoidType()), pctr);
    REQUIRE(lctr.parameters.size() == 18U);
    CHECK_MSG(lctr.parameters[16].components[0].variable.storage == 0 &&
                  lctr.parameters[17].components[0].variable.storage == 12,
              "CTR AAPCS-VFP spilled ArrayType(ntr_f32,3) HFA failed to advance nsaa by 12");

    // NX32 Armv7Vfp: 4 floats exhaust q0..q3 -> arr_ntr3 spills at [sp+0] (12B) -> tail at [sp+12]!
    std::vector<FunctionParameter> p32(4, f32_p);
    p32.push_back(arr_p);
    p32.push_back(tail_p);
    auto l32 = cc32->GetCallLayout(v64, ReturnValue(Type::VoidType()), p32);
    REQUIRE(l32.parameters.size() == 6U);
    CHECK_MSG(l32.parameters[4].components[0].variable.storage == 0 &&
                  l32.parameters[5].components[0].variable.storage == 12,
              "NX32 Armv7Vfp spilled ArrayType(ntr_f32,3) HFA failed to advance nsaa by 12");
  }

  // CustomLocationSource indirect stack slot & overlapping stack advance cleanly without colliding.
  {
    auto big24 = v64->GetTypeById("t.big24");
    REQUIRE(big24 != nullptr);
    ValueLocation custom_stack_ind;
    custom_stack_ind.indirect = true;
    custom_stack_ind.components.push_back(
        ValueLocationComponent(Variable(StackVariableSourceType, 0, 8), 0, std::nullopt));
    FunctionParameter p_custom_ind("ci", big24, CustomLocationSource, custom_stack_ind);
    std::vector<FunctionParameter> ps64;
    for (int i = 0; i < 8; ++i) ps64.push_back({"x" + std::to_string(i), u64});
    ps64.push_back(p_custom_ind);
    ps64.push_back({"next_stack", u64});
    auto l = cc64->GetCallLayout(v64, ReturnValue(Type::VoidType()), ps64);
    REQUIRE(l.parameters.size() == 10U);
    // Custom indirect pointer at [sp+8] occupies [8, 16), NOT [8, 32) (size of big24)!
    CHECK_MSG(l.parameters[9].components[0].variable.storage == 16,
              "indirect custom stack param should advance nsaa by pointer size (8) to 16, got "
                  << l.parameters[9].components[0].variable.storage);
  }
}

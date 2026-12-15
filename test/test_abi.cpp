#include "abi/aapcs_common.hpp"
#include "armv7.h"
#include "test_harness.hpp"
#include "test_helpers.hpp"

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

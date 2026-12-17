#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"

namespace {

using namespace BinaryNinja;
using namespace armgame::test;

TEST_CASE("database save and reopen preserves platform types, SYSCALLS, and ConstantRenderers") {
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  const uint64_t base = 0x00100000;
  std::vector<uint8_t> code(0x80, 0);

  // fn0 @ 0x00100000:
  //   push {r4, lr} ; mrc p15, 0, r1, c13, c0, 3 ; ldr r2, [pc, #0x10] (pc=0x10 -> 0x20: 0x00010042) ;
  //   str r2, [r1, #0x80] ; svc #0x32 ; pop {r4, pc}
  put32(code, 0x00, {0xE92D4010, 0xEE1D1F70, 0xE59F2010, 0xE5812080, 0xEF000032, 0xE8BD8010, 0xE1A00000, 0xE1A00000,
                     0x00010042});

  const auto tmp_path =
      std::filesystem::temp_directory_path() / "armgame_platform_persistence_test.bndb";
  std::error_code ec;
  std::filesystem::remove(tmp_path, ec);

  {
    DataBuffer buf(code.data(), code.size());
    const std::string opts =
        R"({"loader.architecture":"arm-v6k-vfpv2","loader.platform":"ctr-arm11","loader.imageBase":1048576,"loader.entryPointOffset":0,"analysis.linearSweep.autorun":false,"analysis.pointerSweep.autorun":false})";
    auto view = Load(buf, false, opts);
    REQUIRE(view != nullptr);
    view->AddFunctionForAnalysis(ctr, base);
    view->UpdateAnalysisAndWait();

    const std::string before = dump_hlil(view->GetAnalysisFunction(ctr, base));
    CHECK_MSG(before.find("CTR_IPC_CMD(0x0001, 1, 2)") != std::string::npos, "before:\n" << before);
    CHECK_MSG(before.find("svcSendSyncRequest") != std::string::npos, "before:\n" << before);

    REQUIRE(view->CreateDatabase(tmp_path.string()));
    view->GetFile()->Close();
  }

  {
    auto reopened = Load(tmp_path.string(), true);
    REQUIRE(reopened != nullptr);
    reopened->UpdateAnalysisAndWait();

    REQUIRE(reopened->GetDefaultPlatform() != nullptr);
    CHECK_MSG(reopened->GetDefaultPlatform()->GetName() == "ctr-arm11",
              "plat=" << reopened->GetDefaultPlatform()->GetName());
    CHECK(reopened->GetTypeByName(QualifiedName("CtrThreadLocalRegion")) != nullptr);
    CHECK(reopened->GetTypeByName(QualifiedName("CtrResult")) != nullptr);
    CHECK(reopened->GetTypeByName(QualifiedName("CtrResult_1")) == nullptr);

    auto fn = reopened->GetAnalysisFunction(ctr, base);
    REQUIRE(fn != nullptr);
    const std::string after = dump_hlil(fn);
    CHECK_MSG(after.find("__ctr_get_tls") != std::string::npos, "after:\n" << after);
    CHECK_MSG(after.find("CTR_IPC_CMD(0x0001, 1, 2)") != std::string::npos, "after:\n" << after);
    CHECK_MSG(after.find("svcSendSyncRequest") != std::string::npos, "after:\n" << after);

    // Explicitly reanalyze after database reopen and confirm idempotent IPC tags are restored.
    fn->Reanalyze();
    reopened->UpdateAnalysisAndWait();
    bool has_ipc_tag = false;
    for (const auto& tref : fn->GetAutoAddressTagsInRange(ctr->GetArchitecture(), base, base + 0x20)) {
      if (tref.tag && tref.tag->GetData() == "CTR IPC 0x0001 (1, 2)") has_ipc_tag = true;
    }
    CHECK_MSG(has_ipc_tag, "expected IPC tag to be restored after reanalysis on reopened database");
    reopened->GetFile()->Close();
  }

  std::filesystem::remove(tmp_path, ec);
}

TEST_CASE("live byte edits increment armgame.context_generation and reanalyze veneer callers") {
  auto gbaArm = Platform::GetByName("gba-arm");
  auto gbaThumb = Platform::GetByName("gba-thumb");
  REQUIRE(gbaArm && gbaThumb);

  const uint64_t base = 0x08000000;
  std::vector<uint8_t> code(0x80, 0);

  // Caller @ +0x00: push {lr} ; bl +0x20 (veneer) ; pop {pc}
  //   at 0x04: pc=0x0C, target=0x20 => delta=0x14 => imm24=5 => EB000005
  put32(code, 0x00, {0xE92D4000, 0xEB000005, 0xE8BD8000});

  // ARM->Thumb veneer @ +0x20: ldr ip, [pc, #0] ; bx ip ; .word (base + 0x40 | 1)
  put32(code, 0x20, {0xE59FC000, 0xE12FFF1C, static_cast<uint32_t>((base + 0x40) | 1U)});

  // target_a @ +0x40: movs r0, #1 ; bx lr
  put16(code, 0x40, {0x2001, 0x4770});
  // target_b @ +0x50: movs r0, #2 ; bx lr
  put16(code, 0x50, {0x2002, 0x4770});

  auto view = make_view(gbaArm, base, code);
  view->DefineAutoSymbol(new Symbol(FunctionSymbol, "target_a", base + 0x40));
  view->DefineAutoSymbol(new Symbol(FunctionSymbol, "target_b", base + 0x50));
  view->AddFunctionForAnalysis(gbaArm, base + 0x00);
  view->UpdateAnalysisAndWait();

  const uint64_t gen0 = armgame::analysis::get_context_generation(view);
  const std::string h_before = dump_hlil(view->GetAnalysisFunction(gbaArm, base + 0x00));
  CHECK_MSG(h_before.find("target_a") != std::string::npos, "before edit:\n" << h_before);

  // Live byte edit: redirect veneer literal pool @ +0x28 from target_a to target_b!
  const uint32_t new_target = static_cast<uint32_t>((base + 0x50) | 1U);
  uint8_t patch[4] = {
      static_cast<uint8_t>(new_target & 0xFFU),
      static_cast<uint8_t>((new_target >> 8) & 0xFFU),
      static_cast<uint8_t>((new_target >> 16) & 0xFFU),
      static_cast<uint8_t>((new_target >> 24) & 0xFFU),
  };
  CHECK(view->Write(base + 0x28, patch, sizeof(patch)) == sizeof(patch));
  view->UpdateAnalysisAndWait();

  const uint64_t gen1 = armgame::analysis::get_context_generation(view);
  CHECK_MSG(gen1 > gen0, "expected context_generation to increment after byte edit");

  const std::string h_after = dump_hlil(view->GetAnalysisFunction(gbaArm, base + 0x00));
  CHECK_MSG(h_after.find("target_b") != std::string::npos, "after edit expected target_b:\n" << h_after);

  // Verify live byte edits preserve auto-detected switch helpers (re-populated after invalidation).
  std::vector<uint8_t> scode(0x40, 0);
  put16(scode, 0x00, {0xB402, 0x4671, 0x0849, 0x0049, 0x5C09, 0x0049, 0x448E, 0xBC02, 0x4770});
  put16(scode, 0x20, {0x2001, 0x4770});
  auto sview = make_view(gbaThumb, base, scode);
  sview->AddFunctionForAnalysis(gbaThumb, base + 0x20);
  sview->UpdateAnalysisAndWait();
  auto has_helper = [&](const std::vector<armgame::analysis::SwitchHelperInfo>& hs, uint64_t addr) {
    for (const auto& h : hs) {
      if (h.address == addr) return true;
    }
    return false;
  };
  CHECK_MSG(has_helper(armgame::analysis::load_switch_helpers(sview), base),
            "expected __gnu_thumb1_case_uqi detected before edit");
  uint8_t nop_patch[2] = {0xC0, 0x46};
  CHECK(sview->Write(base + 0x20, nop_patch, sizeof(nop_patch)) == sizeof(nop_patch));
  sview->UpdateAnalysisAndWait();
  CHECK_MSG(has_helper(armgame::analysis::load_switch_helpers(sview), base),
            "expected __gnu_thumb1_case_uqi preserved after live byte edit");
}

} // namespace

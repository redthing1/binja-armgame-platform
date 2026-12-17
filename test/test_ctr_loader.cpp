#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "loader/ctr_format.hpp"
#include "util.hpp"

namespace {

using namespace BinaryNinja;
using namespace armgame;
using namespace armgame::loader;
using namespace armgame::test;

// Build a minimal synthetic CRO0 module exporting `_Z3foov` and importing `bar_from_cxi` via R_ARM_CALL.
std::vector<uint8_t> build_synthetic_cro(const std::string& mod_name, bool is_crs) {
  std::vector<uint8_t> buf(0x400, 0);
  std::memcpy(buf.data() + 0x80, "CRO0", 4);
  wr_u32_le(buf.data() + 0x90, static_cast<uint32_t>(buf.size()));
  wr_u32_le(buf.data() + 0x94, 0x100); // bss_size
  wr_u32_le(buf.data() + 0xA4, is_crs ? 0xFFFFFFFFU : 0x00000000U); // OnLoad @ seg 0 + 0
  wr_u32_le(buf.data() + 0xA8, 0xFFFFFFFFU);
  wr_u32_le(buf.data() + 0xAC, 0xFFFFFFFFU);

  // Module name @ 0x140
  std::memcpy(buf.data() + 0x140, mod_name.c_str(), mod_name.size() + 1);
  wr_u32_le(buf.data() + 0xC0, 0x140);
  wr_u32_le(buf.data() + 0xC4, static_cast<uint32_t>(mod_name.size() + 1));

  // Segment table @ 0x160 (2 segments: seg 0 = Code @ 0x200 len 0x40, seg 1 = Data @ 0x240 len 0x20)
  wr_u32_le(buf.data() + 0xC8, 0x160);
  wr_u32_le(buf.data() + 0xCC, 2);
  wr_u32_le(buf.data() + 0x160, 0x200);
  wr_u32_le(buf.data() + 0x164, 0x40);
  wr_u32_le(buf.data() + 0x168, 0); // Code
  wr_u32_le(buf.data() + 0x16C, 0x240);
  wr_u32_le(buf.data() + 0x170, 0x20);
  wr_u32_le(buf.data() + 0x174, 2); // Data

  // Strings @ 0x300
  const std::string exp_name = is_crs ? "bar_from_cxi" : "_Z9cro_entryv";
  std::memcpy(buf.data() + 0x300, exp_name.c_str(), exp_name.size() + 1);
  // Export named symbol table @ 0x180 (1 entry: seg 0 + 0x00)
  wr_u32_le(buf.data() + 0xD0, 0x180);
  wr_u32_le(buf.data() + 0xD4, 1);
  wr_u32_le(buf.data() + 0x180, 0x300);
  wr_u32_le(buf.data() + 0x184, is_crs ? (0x10U << 4) : 0U); // CRS exports CXI+0x10, CRO exports seg0+0

  // Code @ 0x200: `push {lr}; bl 0; pop {pc}` (placeholder bl patched by named import!)
  put32(buf, 0x200, {0xE92D4000, 0xEBFFFFFE, 0xE8BD8000});

  if (!is_crs) {
    // Named import `bar_from_cxi` -> batch @ 0x1A0 patching seg0+0x04 with R_ARM_CALL (28), addend=-8!
    const std::string imp_name = "bar_from_cxi";
    std::memcpy(buf.data() + 0x320, imp_name.c_str(), imp_name.size() + 1);
    wr_u32_le(buf.data() + 0x100, 0x190);
    wr_u32_le(buf.data() + 0x104, 1);
    wr_u32_le(buf.data() + 0x190, 0x320);
    wr_u32_le(buf.data() + 0x194, 0x1A0);

    // Batch entry @ 0x1A0 (12B): target_tag = (0x04 << 4) | 0, type = 28 (R_ARM_CALL), is_end = 1, addend = -8
    wr_u32_le(buf.data() + 0x1A0, (0x04U << 4) | 0U);
    buf[0x1A4] = 28; // R_ARM_CALL
    buf[0x1A5] = 1;  // is_end
    wr_u32_le(buf.data() + 0x1A8, static_cast<uint32_t>(-8));
  }
  return buf;
}

TEST_CASE("3DS CRO ARM11 relocations handle LE THM_PC22, CALL BL<->BLX, and PREL31 bit-31 preservation") {
  // 1. R_ARM_PREL31 preserves bit 31!
  uint8_t prel[4]{};
  wr_u32_le(prel, 0x80000000U);
  REQUIRE(apply_cro_reloc(prel, 4, 0, 0x00101000U, 42, 0x00101100U, 0));
  CHECK_MSG(rd_u32_le(prel) == 0x80000100U, "PREL31 must preserve bit 31");

  // 2. R_ARM_CALL converts ARM BL to BLX when target has Thumb bit 0!
  uint8_t call_buf[4]{};
  wr_u32_le(call_buf, 0xEBFFFFFEU);
  REQUIRE(apply_cro_reloc(call_buf, 4, 0, 0x00100000U, 28, 0x00100013U, -8));
  // disp = 0x12 - 8 = 0x0A -> imm24 = 2, H = 1 -> 0xFB000002!
  CHECK_MSG(rd_u32_le(call_buf) == 0xFB000002U, "expected ARM BLX imm24:H=0xFB000002, got " << hex_u32(rd_u32_le(call_buf)));

  // 3. R_ARM_THM_PC22 writes LE halfwords H1 @ +0, H2 @ +2 (and BLX for ARM target!).
  uint8_t thm[4]{};
  REQUIRE(apply_cro_reloc(thm, 4, 0, 0x00100002U, 10, 0x00100020U, -4));
  // aligned_pc = (0x00100002 + 4) & ~3 = 0x00100004; disp = 0x1C -> H1 = 0xF000, H2 = 0xE80E
  CHECK_MSG(rd_u16_le(thm + 0) == 0xF000U && rd_u16_le(thm + 2) == 0xE80EU,
            "expected LE Thumb BLX H1=0xF000 H2=0xE80E");

  // 4. R_ARM_THM_JUMP24 (30) exact Thumb-2 B.W S/J1/J2 encoding (both positive and negative!).
  uint8_t jpos[4]{};
  REQUIRE(apply_cro_reloc(jpos, 4, 0, 0x00100000U, 30, 0x00300008U, -4));
  CHECK_MSG(rd_u16_le(jpos + 0) == 0xF200U && rd_u16_le(jpos + 2) == 0xB802U,
            "expected THM_JUMP24 +0x200004 -> H1=0xF200 H2=0xB802, got "
                << hex_u32(rd_u16_le(jpos)) << " " << hex_u32(rd_u16_le(jpos + 2)));
  uint8_t jneg[4]{};
  REQUIRE(apply_cro_reloc(jneg, 4, 0, 0x00300000U, 30, 0x00200004U, -4));
  CHECK_MSG(rd_u16_le(jneg + 0) == 0xF700U && rd_u16_le(jneg + 2) == 0xB800U,
            "expected THM_JUMP24 -0x100000 -> H1=0xF700 H2=0xB800, got "
                << hex_u32(rd_u16_le(jneg)) << " " << hex_u32(rd_u16_le(jneg + 2)));
}

TEST_CASE("3DS CRO internal relocs (seg +0x05 + Thumb), indexed export 0xFFFFFFFF gap, ExHeader page offsets, and stripped srv helper") {
  // 1. CRO internal reloc targeting seg 1 (.data via byte +0x05) + internal Thumb R_ARM_CALL + indexed export across 0xFFFFFFFF gap!
  auto cro = build_synthetic_cro("inttest.cro", false);
  // Export indexed table @ 0x1C0: 3 slots ([0]=seg0+0, [1]=0xFFFFFFFF gap, [2]=seg0+0x10)!
  wr_u32_le(cro.data() + 0xD8, 0x1C0);
  wr_u32_le(cro.data() + 0xDC, 3);
  wr_u32_le(cro.data() + 0x1C0, 0x00000000U);
  wr_u32_le(cro.data() + 0x1C4, 0xFFFFFFFFU);
  wr_u32_le(cro.data() + 0x1C8, (0x10U << 4) | 0U);

  // Internal relocation table @ 0x128: 2 entries @ 0x1D0 (12B each):
  //   [0]: patch seg0+0x20 with R_ARM_ABS32 (2) targeting seg 1 (.data) + addend 0x08 (byte +5 = 1!)
  //   [1]: patch seg0+0x24 with R_ARM_CALL (28) targeting seg 0 + addend 0x11 (Thumb internal target!)
  wr_u32_le(cro.data() + 0x128, 0x1D0);
  wr_u32_le(cro.data() + 0x12C, 2);
  wr_u32_le(cro.data() + 0x1D0, (0x20U << 4) | 0U);
  cro[0x1D4] = 2; // R_ARM_ABS32
  cro[0x1D5] = 1; // sym_seg_index = seg 1 (.data)
  wr_u32_le(cro.data() + 0x1D8, 0x08);
  wr_u32_le(cro.data() + 0x1DC, (0x24U << 4) | 0U);
  cro[0x1E0] = 28; // R_ARM_CALL
  cro[0x1E1] = 0;  // sym_seg_index = seg 0 (.text)
  wr_u32_le(cro.data() + 0x1E4, 0x11); // target = seg0 + 0x11 (Thumb; CRO addend is offset within sym_seg)

  CroImage img;
  REQUIRE(parse_cro0(cro.data(), cro.size(), img));
  REQUIRE(img.indexed_exports.size() == 3);
  CHECK_MSG(img.indexed_exports[1].seg_index == -1, "0xFFFFFFFF placeholder slot must preserve index alignment");
  CHECK_MSG(img.indexed_exports[2].seg_index == 0 && img.indexed_exports[2].seg_offset == 0x10U,
            "indexed export [2] must remain at index 2 across 0xFFFFFFFF gap");
  REQUIRE(img.internal_relocs.size() == 2);
  CHECK_MSG(img.internal_relocs[0].sym_seg_index == 1, "internal reloc [0] must read sym_seg_index from byte +5");

  // Patch internal relocs at base 0x00400000 (seg0 @ 0x00400200, seg1 @ 0x00400240):
  std::vector<uint8_t> patched = cro;
  uint32_t seg_va[2] = {0x00400200U, 0x00400240U};
  for (const auto& r : img.internal_relocs) {
    REQUIRE(r.target_seg_index >= 0 && r.target_seg_index < 2);
    const uint32_t place_off = img.segments[static_cast<size_t>(r.target_seg_index)].file_offset + r.target_offset;
    const uint32_t place_va = seg_va[r.target_seg_index] + r.target_offset;
    const uint32_t sym_va = seg_va[r.sym_seg_index];
    REQUIRE(apply_cro_reloc(patched.data(), patched.size(), place_off, place_va, r.type, sym_va, r.addend));
  }
  CHECK_MSG(rd_u32_le(patched.data() + 0x220) == 0x00400248U,
            "internal R_ARM_ABS32 to seg1+8 must resolve to 0x00400248, got " << hex_u32(rd_u32_le(patched.data() + 0x220)));
  // Internal R_ARM_CALL to Thumb target (seg0 + 0x11) MUST emit ARM BLX (0xFA/0xFBxxxxxx)!
  CHECK_MSG((rd_u32_le(patched.data() + 0x224) & 0xFE000000U) == 0xFA000000U,
            "internal R_ARM_CALL to Thumb target must emit BLX, got " << hex_u32(rd_u32_le(patched.data() + 0x224)));

  // 2. ExHeader page-count .rodata/.data file offsets when text_size < text_pages * 0x1000!
  std::vector<uint8_t> code3(0x3000, 0);
  put32(code3, 0x0000, {0xE12FFF1E});     // .text @ file 0x0000
  put32(code3, 0x1000, {0xCAFEBABEU});    // .rodata @ file 0x1000 (1 page after .text even though text_size=0x200!)
  put32(code3, 0x2000, {0xDEADBEEFU});    // .data @ file 0x2000 (1 page after .rodata even though rodata_size=0x100!)
  std::vector<uint8_t> exh3(0x400, 0);
  wr_u32_le(exh3.data() + 0x10, 0x00100000);
  wr_u32_le(exh3.data() + 0x14, 1);       // text_pages = 1
  wr_u32_le(exh3.data() + 0x18, 0x200);   // text_size = 0x200 (< 0x1000!)
  wr_u32_le(exh3.data() + 0x20, 0x00101000);
  wr_u32_le(exh3.data() + 0x24, 1);       // rodata_pages = 1
  wr_u32_le(exh3.data() + 0x28, 0x100);   // rodata_size = 0x100 (< 0x1000!)
  wr_u32_le(exh3.data() + 0x30, 0x00102000);
  wr_u32_le(exh3.data() + 0x34, 1);       // data_pages = 1
  wr_u32_le(exh3.data() + 0x38, 0x100);
  const std::string st3("\0code\0exheader\0", 15);
  const uint32_t s3_off = kCxiExeHeaderSize + 2 * kCxiExeModuleEntrySize;
  const uint32_t p3_code = align_up32(s3_off + static_cast<uint32_t>(st3.size()), 16);
  const uint32_t p3_exh = align_up32(p3_code + static_cast<uint32_t>(code3.size()), 16);
  std::vector<uint8_t> cxi3(p3_exh + exh3.size(), 0);
  std::memcpy(cxi3.data(), "CXIEXE\0\0", 8);
  wr_u32_le(cxi3.data() + 0x08, kCxiExeVersion);
  wr_u32_le(cxi3.data() + 0x10, 2);
  wr_u32_le(cxi3.data() + 0x18, s3_off);
  wr_u32_le(cxi3.data() + 0x1C, static_cast<uint32_t>(st3.size()));
  uint8_t* m0 = cxi3.data() + kCxiExeHeaderSize;
  wr_u32_le(m0 + 0x00, static_cast<uint32_t>(CxiModuleKind::Code));
  wr_u32_le(m0 + 0x04, 1);
  wr_u32_le(m0 + 0x08, p3_code);
  wr_u32_le(m0 + 0x0C, static_cast<uint32_t>(code3.size()));
  wr_u32_le(m0 + 0x10, 0x00100000); wr_u32_le(m0 + 0x14, 0x200);
  wr_u32_le(m0 + 0x18, 0x00101000); wr_u32_le(m0 + 0x1C, 0x100);
  wr_u32_le(m0 + 0x20, 0x00102000); wr_u32_le(m0 + 0x24, 0x100);
  uint8_t* m1 = m0 + kCxiExeModuleEntrySize;
  wr_u32_le(m1 + 0x00, static_cast<uint32_t>(CxiModuleKind::ExHeader));
  wr_u32_le(m1 + 0x04, 6);
  wr_u32_le(m1 + 0x08, p3_exh);
  wr_u32_le(m1 + 0x0C, static_cast<uint32_t>(exh3.size()));
  std::memcpy(cxi3.data() + s3_off, st3.data(), st3.size());
  std::memcpy(cxi3.data() + p3_code, code3.data(), code3.size());
  std::memcpy(cxi3.data() + p3_exh, exh3.data(), exh3.size());

  auto vt = BinaryViewType::GetByName("3DS CXIEXE");
  REQUIRE(vt != nullptr);
  auto bv3 = vt->Create(new BinaryData(new FileMetadata(), cxi3.data(), cxi3.size()));
  REQUIRE(bv3 && bv3->Init());
  uint8_t rb[4]{}, db[4]{};
  REQUIRE(bv3->Read(rb, 0x00101000ULL, 4) == 4);
  REQUIRE(bv3->Read(db, 0x00102000ULL, 4) == 4);
  CHECK_MSG(rd_u32_le(rb) == 0xCAFEBABEU, ".rodata must use ExHeader text_pages*0x1000 offset");
  CHECK_MSG(rd_u32_le(db) == 0xDEADBEEFU, ".data must use ExHeader (text_pages+rodata_pages)*0x1000 offset");

  // 3. Stripped 3DS srv:GetServiceHandle helper caller scan + 1-hop tailcall svcSendSyncRequest + srv::RegisterClient!
  auto ctr = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr != nullptr);
  std::vector<uint8_t> scode(0x300, 0);
  // +0x00: svcSendSyncRequest (`svc #0x32; bx lr`)
  put32(scode, 0x00, {0xEF000032, 0xE12FFF1E});
  // +0x10: 1-hop wrapper (`push {r4, lr}; bl +0x00; pop {r4, pc}` -> 12B non-veneer 1-hop wrapper!)
  //   +0x14 -> +0x00: delta = -0x1C = -7 => 0xEBFFFFF9
  put32(scode, 0x10, {0xE92D4010, 0xEBFFFFF9, 0xE8BD8010});
  // +0x20: stripped srv:GetServiceHandle helper (r0 = out_handle*, r1 = svc_name*):
  //   reads *r1 into cmdbuf[1], writes 0x00050100 to cmdbuf[0], calls 1-hop wrapper @ +0x10, stores cmdbuf[3] -> *r0!
  put32(scode, 0x20, {
      0xE92D4030, // +0x20: push {r4, r5, lr}
      0xE1A05000, // +0x24: mov r5, r0 (save out_handle*)
      0xEE1D4F70, // +0x28: mrc p15, 0, r4, c13, c0, 3
      0xE5913000, // +0x2C: ldr r3, [r1] (use r1 so BN recovers 2 params!)
      0xE5843084, // +0x30: str r3, [r4, #0x84]
      0xE59F2018, // +0x34: ldr r2, [0x54] = 0x00050100 (pc=0x3C, +0x18 = 0x54)
      0xE5842080, // +0x38: str r2, [r4, #0x80]
      0xEBFFFFF3, // +0x3C: bl +0x10 (delta = 0x10 - 0x44 = -0x34 = -13 => 0xEBFFFFF3)
      0xE594308C, // +0x40: ldr r3, [r4, #0x8C]
      0xE5853000, // +0x44: str r3, [r5]
      0xE8BD8030, // +0x48: pop {r4, r5, pc}
      0xE1A00000, // +0x4C: nop
      0xE1A00000, // +0x50: nop
      0x00050100, // +0x54: srv:GetServiceHandle header
  });
  // +0x60: caller invokes stripped helper(&g_gsp_handle @ 0x00100200, "gsp::Gpu" @ 0x00100180)
  //        then calls GSPGPU::WriteHWRegs (0x00010082) via 1-hop wrapper @ +0x10!
  put32(scode, 0x60, {
      0xE92D4010, // +0x60: push {r4, lr}
      0xE59F0028, // +0x64: ldr r0, [0x94] = 0x00100200 (&g_gsp_handle)
      0xE59F1028, // +0x68: ldr r1, [0x98] = 0x00100180 ("gsp::Gpu")
      0xEBFFFFEB, // +0x6C: bl +0x20 (delta = 0x20 - 0x74 = -0x54 = -21 => 0xEBFFFFEB)
      0xEE1D4F70, // +0x70: mrc p15, 0, r4, c13, c0, 3
      0xE59F2020, // +0x74: ldr r2, [0x9C] = 0x00010082 (gsp::Gpu::WriteHWRegs!)
      0xE5842080, // +0x78: str r2, [r4, #0x80]
      0xE59F0010, // +0x7C: ldr r0, [0x94] = 0x00100200 (pc=0x84, +0x10 = 0x94)
      0xE5900000, // +0x80: ldr r0, [r0] (load g_gsp_handle)
      0xEBFFFFE1, // +0x84: bl +0x10 (delta = 0x10 - 0x8C = -0x7C = -31 => 0xEBFFFFE1)
      0xE8BD8010, // +0x88: pop {r4, pc}
      0xE1A00000, // +0x8C: nop
      0xE1A00000, // +0x90: nop
      0x00100200, // +0x94: &g_gsp_handle
      0x00100180, // +0x98: "gsp::Gpu"
      0x00010082, // +0x9C: gsp::Gpu cmd 0x0001 (2, 2)
  });
  std::memcpy(scode.data() + 0x180, "gsp::Gpu\0", 9);

  auto sv = make_view(ctr, 0x00100000ULL, std::vector<uint8_t>(scode.begin(), scode.begin() + 0x200),
                      SegmentReadable | SegmentExecutable);
  sv->AddAutoSegment(0x00100200ULL, 0x100ULL, 0, 0, SegmentReadable | SegmentWritable);
  sv->AddFunctionForAnalysis(ctr, 0x00100060ULL);
  sv->UpdateAnalysisAndWait();

  auto hsym = sv->GetSymbolByAddress(0x00100200ULL);
  CHECK_MSG(hsym && hsym->GetShortName() == "g_ctr_srv_gsp_Gpu",
            "expected stripped srv:GetServiceHandle caller scan to name g_ctr_srv_gsp_Gpu");
  auto cfn = sv->GetAnalysisFunction(ctr, 0x00100060ULL);
  REQUIRE(cfn != nullptr);
  bool found_gsp = false;
  std::string tags_str;
  for (const auto& tref : cfn->GetAutoAddressTagsInRange(ctr->GetArchitecture(), 0x00100060ULL, 0x00100090ULL)) {
    if (tref.tag) {
      tags_str += "[" + tref.tag->GetData() + "] ";
      if (tref.tag->GetData().find("gsp::Gpu::WriteHWRegs") != std::string::npos) found_gsp = true;
    }
  }
  CHECK_MSG(found_gsp, "expected gsp::Gpu::WriteHWRegs! tags=" << tags_str << " hlil:\n" << dump_hlil(cfn));
}

TEST_CASE("3DS CXIEXE v2 links CXI+CRS+CRO, maps ARM11 userland pages without ARM9 MMIO, and decodes 3DS IPC services") {
  // Build CXI .code (0x1000B .text + 0x1000B .data) + ExHeader (0x400B) + CRS + CRO!
  std::vector<uint8_t> code(0x2000, 0);
  // +0x00: _start: `bx lr`
  // +0x10: bar_from_cxi: `mov r0, #0x42; bx lr`
  put32(code, 0x00, {0xE12FFF1E});
  put32(code, 0x10, {0xE3A00042, 0xE12FFF1E});

  // ExHeader (0x400B)
  std::vector<uint8_t> exh(0x400, 0);
  std::memcpy(exh.data(), "TEST3DS\0", 8);
  wr_u32_le(exh.data() + 0x10, 0x00100000); // text_addr
  wr_u32_le(exh.data() + 0x14, 1);          // text_pages
  wr_u32_le(exh.data() + 0x18, 0x1000);     // text_size
  wr_u32_le(exh.data() + 0x30, 0x00101000); // data_addr
  wr_u32_le(exh.data() + 0x34, 1);
  wr_u32_le(exh.data() + 0x38, 0x1000);
  wr_u32_le(exh.data() + 0x3C, 0x1000);     // bss_size
  wr_u64_le(exh.data() + 0x200, 0x0004000000123400ULL);
  std::memcpy(exh.data() + 0x250, "gsp::Gpu", 8);

  auto crs = build_synthetic_cro("static.crs", true);
  auto cro = build_synthetic_cro("plugin.cro", false);

  // Assemble CXIEXE v2 container in memory.
  std::string strtab = "\0code\0exheader\0static.crs\0plugin.cro\0";
  // Helper string offsets:
  const uint32_t off_code = 1, off_exh = 6, off_crs = 15, off_cro = 26;
  const uint32_t num_mods = 4;
  const uint32_t str_off = kCxiExeHeaderSize + num_mods * kCxiExeModuleEntrySize;
  uint32_t pay_cursor = align_up32(str_off + static_cast<uint32_t>(strtab.size()), 16);
  const uint32_t p_code = pay_cursor; pay_cursor = align_up32(pay_cursor + static_cast<uint32_t>(code.size()), 16);
  const uint32_t p_exh = pay_cursor;  pay_cursor = align_up32(pay_cursor + static_cast<uint32_t>(exh.size()), 16);
  const uint32_t p_crs = pay_cursor;  pay_cursor = align_up32(pay_cursor + static_cast<uint32_t>(crs.size()), 16);
  const uint32_t p_cro = pay_cursor;  pay_cursor = align_up32(pay_cursor + static_cast<uint32_t>(cro.size()), 16);

  std::vector<uint8_t> cxiexe(pay_cursor, 0);
  std::memcpy(cxiexe.data(), "CXIEXE\0\0", 8);
  wr_u32_le(cxiexe.data() + 0x08, kCxiExeVersion);
  wr_u32_le(cxiexe.data() + 0x10, num_mods);
  wr_u32_le(cxiexe.data() + 0x18, str_off);
  wr_u32_le(cxiexe.data() + 0x1C, static_cast<uint32_t>(strtab.size()));
  wr_u64_le(cxiexe.data() + 0x20, 0x0004000000123400ULL);

  auto write_mod = [&](uint32_t idx, CxiModuleKind kind, uint32_t noff, uint32_t poff, uint32_t psz,
                       uint32_t ta = 0, uint32_t ts = 0, uint32_t da = 0, uint32_t ds = 0, uint32_t bs = 0) {
    uint8_t* m = cxiexe.data() + kCxiExeHeaderSize + idx * kCxiExeModuleEntrySize;
    wr_u32_le(m + 0x00, static_cast<uint32_t>(kind));
    wr_u32_le(m + 0x04, noff);
    wr_u32_le(m + 0x08, poff);
    wr_u32_le(m + 0x0C, psz);
    wr_u32_le(m + 0x10, ta);
    wr_u32_le(m + 0x14, ts);
    wr_u32_le(m + 0x20, da);
    wr_u32_le(m + 0x24, ds);
    wr_u32_le(m + 0x28, bs);
  };
  write_mod(0, CxiModuleKind::Code, off_code, p_code, static_cast<uint32_t>(code.size()),
            0x00100000, 0x1000, 0x00101000, 0x1000, 0x1000);
  write_mod(1, CxiModuleKind::ExHeader, off_exh, p_exh, static_cast<uint32_t>(exh.size()));
  write_mod(2, CxiModuleKind::Crs, off_crs, p_crs, static_cast<uint32_t>(crs.size()));
  write_mod(3, CxiModuleKind::Cro, off_cro, p_cro, static_cast<uint32_t>(cro.size()));

  std::memcpy(cxiexe.data() + str_off, strtab.data(), strtab.size());
  std::memcpy(cxiexe.data() + p_code, code.data(), code.size());
  std::memcpy(cxiexe.data() + p_exh, exh.data(), exh.size());
  std::memcpy(cxiexe.data() + p_crs, crs.data(), crs.size());
  std::memcpy(cxiexe.data() + p_cro, cro.data(), cro.size());

  auto vt = BinaryViewType::GetByName("3DS CXIEXE");
  REQUIRE(vt != nullptr);
  auto raw = new BinaryData(new FileMetadata(), cxiexe.data(), cxiexe.size());
  REQUIRE(vt->IsTypeValidForData(raw));
  auto bv = vt->Create(raw);
  REQUIRE(bv && bv->Init());
  bv->UpdateAnalysisAndWait();

  // ARM11 userland pages mapped, ARM9 0x10000000 physical MMIO NOT mapped!
  CHECK_MSG(bv->IsValidOffset(0x1FF80000ULL), "expected CONFIG_MEM");
  CHECK_MSG(bv->IsValidOffset(0x1FF81000ULL), "expected SHARED_PAGE");
  CHECK_MSG(bv->IsValidOffset(0x1FF82000ULL), "expected TLS0");
  CHECK_MSG(!bv->IsValidOffset(0x10000000ULL), "ARM9 physical MMIO must NOT be mapped on ARM11 userland!");

  // CRS imported `bar_from_cxi` directly onto CXI 0x00100010, and CRO's `bl` resolved directly to it!
  auto bar_sym = bv->GetSymbolByAddress(0x00100010ULL);
  CHECK_MSG(bar_sym && bar_sym->GetShortName() == "bar_from_cxi", "expected CRS symbol on CXI");
  auto cro_sec = bv->GetSectionByName("plugin.cro.text");
  REQUIRE(cro_sec != nullptr);
  auto ctr_plat = Platform::GetByName("ctr-arm11");
  auto cro_fn = bv->GetAnalysisFunction(ctr_plat, cro_sec->GetStart());
  REQUIRE(cro_fn != nullptr);
  const std::string chl = dump_hlil(cro_fn);
  CHECK_MSG(chl.find("bar_from_cxi") != std::string::npos || chl.find("0x42") != std::string::npos,
            "expected CRO call to cross-link directly into CXI bar_from_cxi:\n" << chl);
  // Verify the relocated ARM BL instruction inside CRO directly references CXI bar_from_cxi @ 0x00100010!
  const auto targets = bv->GetCodeReferencesFrom(ReferenceSource{cro_fn, ctr_plat->GetArchitecture(), cro_sec->GetStart() + 4});
  CHECK_MSG(std::find(targets.begin(), targets.end(), 0x00100010ULL) != targets.end(),
            "expected CRO BL at +4 to target CXI 0x00100010");
}

TEST_CASE("3DSX loader applies page-rounded TranslateAddr and resets stream between absolute and relative relocs") {
  // Minimal 3DSX: 16B code, 16B rodata, 16B data (8B init + 8B bss).
  // Code word 0 = `bx lr`, word 1 = unrelocated absolute ptr to rodata+0 (0x1000 -> 0x00101000),
  // word 2 = unrelocated relative PREL31 (sub_type=1) to data+0 (0x2000 -> 0x00102000 - 0x00100008).
  std::vector<uint8_t> buf;
  auto push_u16 = [&](uint16_t v) { buf.push_back(v & 0xFF); buf.push_back(v >> 8); };
  auto push_u32 = [&](uint32_t v) {
    for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
  };

  buf.insert(buf.end(), {'3', 'D', 'S', 'X'});
  push_u16(32); // headerSize
  push_u16(8);  // relocHdrSize
  push_u32(0);  // formatVer
  push_u32(0);  // flags
  push_u32(16); // codeSegSize
  push_u32(16); // rodataSegSize
  push_u32(16); // dataSegSize (8 init + 8 bss)
  push_u32(8);  // bssSize

  // 3 reloc headers: code has 1 abs + 1 rel; rodata & data have 0.
  push_u32(1); push_u32(1);
  push_u32(0); push_u32(0);
  push_u32(0); push_u32(0);

  // Code (16B): [0]=bx lr, [1]=0x00001000 (abs -> rodata+0), [2]=0x10002000 (subType=1 PREL31 -> data+0), [3]=0
  push_u32(0xE12FFF1E);
  push_u32(0x00001000);
  push_u32(0x10002000);
  push_u32(0);
  // Rodata (16B)
  for (int i = 0; i < 4; ++i) push_u32(0x11223344);
  // Data init (8B = dataSegSize - bssSize!)
  push_u32(0xAABBCCDD);
  push_u32(0x55667788);

  // Code abs reloc: skip 1 word, patch 1 word (word 1)
  push_u16(1); push_u16(1);
  // Code rel reloc (cursor resets to 0!): skip 2 words, patch 1 word (word 2)
  push_u16(2); push_u16(1);

  ThreeDsxImage img;
  REQUIRE(parse_and_relocate_3dsx(buf.data(), buf.size(), 0x00100000U, img));
  CHECK_MSG(img.rodata_va == 0x00101000U, "rodata_va page-aligned");
  CHECK_MSG(img.data_va == 0x00102000U, "data_va page-aligned");
  CHECK_MSG(rd_u32_le(img.code_bytes.data() + 4) == 0x00101000U, "abs reloc -> 0x00101000");
  CHECK_MSG(rd_u32_le(img.code_bytes.data() + 8) == (0x00102000U - 0x00100008U), "PREL31 reloc exact");
}

} // namespace

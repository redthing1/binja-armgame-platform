#include "test_harness.hpp"
#include "test_helpers.hpp"

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

#include "binaryninjaapi.h"
#include "loader/decompress.hpp"
#include "loader/nx_format.hpp"
#include "util.hpp"

namespace {

using namespace BinaryNinja;
using namespace armgame;
using namespace armgame::loader;
using namespace armgame::test;

// Build a minimal flat 64-bit Switch module with MOD0, .dynamic, .dynsym, .dynstr, RELA/JMPREL,
// .eh_frame_hdr, and a BTI-prefixed PLT stub!
struct SyntheticNxModule {
  std::vector<uint8_t> flat;
  uint32_t text_off = 0, text_size = 0x1000;
  uint32_t rodata_off = 0x1000, rodata_size = 0x1000;
  uint32_t data_off = 0x2000, data_size = 0x1000;
  uint32_t bss_off = 0x3000, bss_size = 0x1000;
  uint32_t mod0_off = 0x100;
};

SyntheticNxModule build_nx64_module(bool is_sdk_provider) {
  SyntheticNxModule m;
  m.flat.assign(0x3000, 0);

  // .text @ +0x0000:
  //   +0x00: b +0x20 (0x14000008)
  //   +0x04: mod0_off = 0x100
  put32(m.flat, 0x00, {0x14000008, m.mod0_off});

  if (is_sdk_provider) {
    // sdk export `_ZN2nn2fs10MountRomImplEv` @ +0x20: `mov w0, #0x77; ret`
    put32(m.flat, 0x20, {0x52800EE0, 0xD65F03C0});
  } else {
    // main entry @ +0x20: `stp x29, x30, [sp, #-16]!; bl +0x80 (PLT @ +0xA0); ldp x29, x30, [sp], #16; ret`
    // +0x24 -> +0xA0: delta = +0x7C => imm26 = 0x1F => 0x9400001F
    put32(m.flat, 0x20, {0xA9BF7BFD, 0x9400001F, 0xA8C17BFD, 0xD65F03C0});

    // BTI-prefixed PLT stub @ +0xA0 -> GOT slot @ +0x2200 (2 pages ahead: imm21 = 2!):
    //   +0xA0: bti c                 (D503245F)
    //   +0xA4: adrp x16, +0x2000     (D0000010 -> immlo=2 (bits 30:29=10 -> 0xD0...), immhi=0)
    //   +0xA8: ldr x17, [x16, #0x200](F9410211 -> imm12 = 0x40 => 0xF9400211 | (0x40<<10) = 0xF9410211)
    //   +0xAC: add x16, x16, #0x200  (91080210 -> imm12 = 0x200 => 0x91000210 | (0x200<<10) = 0x91080210)
    //   +0xB0: br x17                (D61F0220)
    put32(m.flat, 0xA0, {0xD503245F, 0xD0000010, 0xF9410211, 0x91080210, 0xD61F0220});
  }

  // MOD0 @ +0x100:
  std::memcpy(m.flat.data() + 0x100, "MOD0", 4);
  wr_u32_le(m.flat.data() + 0x104, 0x2000 - 0x100); // dynamic @ +0x2000
  wr_u32_le(m.flat.data() + 0x108, 0x3000 - 0x100); // bss_start
  wr_u32_le(m.flat.data() + 0x10C, 0x4000 - 0x100); // bss_end
  wr_u32_le(m.flat.data() + 0x110, 0x1400 - 0x100); // eh_frame_hdr_start @ +0x1400
  wr_u32_le(m.flat.data() + 0x114, 0x1420 - 0x100); // eh_frame_hdr_end @ +0x1420

  // .dynstr @ +0x1000
  const std::string sname = "_ZN2nn2fs12MountRomImplEv";
  m.flat[0x1000] = 0;
  std::memcpy(m.flat.data() + 0x1001, sname.c_str(), sname.size() + 1);

  // .dynsym @ +0x1100 (2 entries × 24B: [0]=null, [1]=_ZN2nn2fs10MountRomImplEv)
  uint8_t* sym1 = m.flat.data() + 0x1100 + 24;
  wr_u32_le(sym1 + 0, 1);                          // st_name = 1
  sym1[4] = static_cast<uint8_t>((1U << 4) | 2U);  // STB_GLOBAL | STT_FUNC
  sym1[5] = 0;                                     // STV_DEFAULT
  wr_u16_le(sym1 + 6, is_sdk_provider ? 1U : 0U);  // defined in sdk, undefined in main!
  wr_u64_le(sym1 + 8, is_sdk_provider ? 0x20ULL : 0ULL);
  wr_u64_le(sym1 + 16, 8ULL);

  // .hash @ +0x1200 (nbucket=1, nchain=2)
  wr_u32_le(m.flat.data() + 0x1200, 1);
  wr_u32_le(m.flat.data() + 0x1204, 2);

  // .jmprel @ +0x1300 (main only: 1 R_AARCH64_JUMP_SLOT at GOT +0x2200 -> sym 1)
  if (!is_sdk_provider) {
    uint8_t* r = m.flat.data() + 0x1300;
    wr_u64_le(r + 0, 0x2200ULL);
    wr_u64_le(r + 8, (1ULL << 32) | 1026ULL); // sym=1, R_AARCH64_JUMP_SLOT
    wr_u64_le(r + 16, 0ULL);
  }

  // .eh_frame_hdr v1 @ +0x1400 (1 FDE pointing to +0x20 via DW_EH_PE_datarel | DW_EH_PE_sdata4 = 0x3B)
  m.flat[0x1400] = 1;    // version
  m.flat[0x1401] = 0xFF; // eh_frame_ptr_enc = omit
  m.flat[0x1402] = 0x03; // fde_count_enc = udata4
  m.flat[0x1403] = 0x3B; // table_enc = datarel | sdata4
  wr_u32_le(m.flat.data() + 0x1404, 1); // fde_count = 1
  wr_u32_le(m.flat.data() + 0x1408, static_cast<uint32_t>(0x20 - 0x1400)); // fn_va - eh_hdr_va
  wr_u32_le(m.flat.data() + 0x140C, 0);

  // .dynamic @ +0x2000
  size_t dpos = 0x2000;
  auto push_dyn = [&](uint64_t tag, uint64_t val) {
    wr_u64_le(m.flat.data() + dpos, tag);
    wr_u64_le(m.flat.data() + dpos + 8, val);
    dpos += 16;
  };
  push_dyn(4, 0x1200);  // DT_HASH
  push_dyn(5, 0x1000);  // DT_STRTAB
  push_dyn(10, 0x100);  // DT_STRSZ
  push_dyn(6, 0x1100);  // DT_SYMTAB
  push_dyn(11, 24);     // DT_SYMENT
  push_dyn(3, 0x2200);  // DT_PLTGOT
  if (!is_sdk_provider) {
    push_dyn(23, 0x1300); // DT_JMPREL
    push_dyn(2, 24);      // DT_PLTRELSZ
    push_dyn(20, 7);      // DT_PLTREL = DT_RELA
    push_dyn(9, 24);      // DT_RELAENT
  }
  push_dyn(0, 0);

  return m;
}

TEST_CASE("Switch LZ4 block and KIP1 BLZ12 decompressors handle overlapping RLE and bounds checks") {
  // 1. Raw LZ4 block: 2 literals ('A','B'), then match offset=2 len=10 -> "ABABABABABAB" (12B)
  const uint8_t lz4_in[] = {
      0x26, // lit_len=2, match_len=6+4=10
      'A', 'B',
      0x02, 0x00, // offset = 2
  };
  auto dec = decompress_lz4_block(lz4_in, sizeof(lz4_in), 12);
  REQUIRE(dec.has_value());
  CHECK_MSG(std::string(dec->begin(), dec->end()) == "ABABABABABAB", "LZ4 overlapping RLE mismatch");

  // Truncated LZ4 returns nullopt cleanly.
  CHECK_MSG(!decompress_lz4_block(lz4_in, 2, 12).has_value(), "truncated LZ4 must fail");

  // 2. KIP1 BLZ12 uncompressed passthrough (comp_size=0) & REAL compressed BLZ12 payload!
  std::vector<uint8_t> uncomp(16, 0x42);
  wr_u32_le(uncomp.data() + 4, 0);
  auto bdec = decompress_blz12(uncomp.data(), uncomp.size());
  REQUIRE(bdec.has_value() && bdec->size() == 16);
  CHECK_MSG(!decompress_blz12(uncomp.data(), uncomp.size(), 8).has_value(),
            "uncompressed passthrough must honor max_out cap");

  std::vector<uint8_t> blz12 = {0x01, 0x70, 0x01, 0x70, 'A', 'B', 'C', 'D', 0x0C};
  blz12.resize(21, 0);
  wr_u32_le(blz12.data() + 9, 21U);  // comp_size
  wr_u32_le(blz12.data() + 13, 12U); // init_size
  wr_u32_le(blz12.data() + 17, 3U);  // addl_size -> out_size = 24
  auto b12 = decompress_blz12(blz12.data(), blz12.size());
  REQUIRE(b12.has_value());
  CHECK_MSG(std::string(b12->begin(), b12->end()) == "ABCDABCDABCDABCDABCDABCD",
            "real KIP1 BLZ-12 decompression mismatch");

  // 3. Compressed KIP1 end-to-end parse_kip1 + huge dsz OOM rejection!
  std::vector<uint8_t> kip(0x100 + blz12.size(), 0);
  std::memcpy(kip.data(), "KIP1", 4);
  std::memcpy(kip.data() + 4, "TestKip", 7);
  kip[0x1F] = 0x09; // bit 0: .text BLZ12 compressed; bit 3: 64-bit
  wr_u32_le(kip.data() + 0x20, 0);                        // text moff
  wr_u32_le(kip.data() + 0x24, 24);                       // text dsz
  wr_u32_le(kip.data() + 0x28, static_cast<uint32_t>(blz12.size())); // text csz
  std::memcpy(kip.data() + 0x100, blz12.data(), blz12.size());
  NxModuleImage kimg;
  REQUIRE(parse_kip1(kip.data(), kip.size(), kimg));
  CHECK_MSG(kimg.is_64bit && kimg.flat.size() == 24 &&
                std::string(kimg.flat.begin(), kimg.flat.end()) == "ABCDABCDABCDABCDABCDABCD",
            "KIP1 compressed .text parse mismatch");
  wr_u32_le(kip.data() + 0x24, 0xFFFF0000U); // hostile 4 GiB dsz -> must fail cleanly without OOM!
  NxModuleImage bad_kip;
  CHECK_MSG(!parse_kip1(kip.data(), kip.size(), bad_kip), "hostile KIP1 huge dsz must be rejected");
}

TEST_CASE("Switch dynamic linker handles DT_RELR, DT_INIT=0, chained LNY0+LNY1, SAC 3-bit len, NRO aligned header, AArch32 trailing NPDM + .ARM.exidx, and malformed bounds") {
  // 1. NPDM SAC bit-7 is_host flag masked with 0x07 (0x86 -> len 7 = "fsp-srv", NOT len 7 with bit3!)
  std::vector<uint8_t> npdm32(0x100, 0);
  std::memcpy(npdm32.data(), "META", 4);
  npdm32[0x0C] = 0x00; // 32-bit!
  std::memcpy(npdm32.data() + 0x10, "NX32App", 7);
  wr_u32_le(npdm32.data() + 0x70, 0x80);
  wr_u32_le(npdm32.data() + 0x74, 0x80);
  std::memcpy(npdm32.data() + 0x80, "ACI0", 4);
  wr_u32_le(npdm32.data() + 0xA8, 0x40);
  wr_u32_le(npdm32.data() + 0xAC, 8);
  npdm32[0xC0] = 0x8E; // bit 7 host + bit 3 garbage + low 3 bits = 6 -> len = 7!
  std::memcpy(npdm32.data() + 0xC1, "fsp-srv", 7);
  NxNpdmInfo ni;
  REQUIRE(parse_npdm(npdm32.data(), npdm32.size(), ni));
  CHECK_MSG(!ni.is_64bit, "expected 32-bit NPDM");
  REQUIRE(ni.sac_services.size() == 1);
  CHECK_MSG(ni.sac_services[0] == "fsp-srv", "NPDM SAC must mask length with 0x07, got: " << ni.sac_services[0]);

  // 2. DT_RELR multi-bitmap, DT_INIT=0 guard, chained LNY0+LNY1, and malformed bounds (overflow r.offset, tiny DT_RELAENT, overflow .eh_frame rec_len).
  auto mod = build_nx64_module(true);
  // Chain LNY0 at MOD0+0x1C and LNY1 at MOD0+0x28!
  std::memcpy(mod.flat.data() + 0x11C, "LNY0", 4);
  wr_u32_le(mod.flat.data() + 0x120, 0x2200 - 0x100);
  wr_u32_le(mod.flat.data() + 0x124, 0x2210 - 0x100);
  std::memcpy(mod.flat.data() + 0x128, "LNY1", 4);
  wr_u32_le(mod.flat.data() + 0x12C, 0x2000 - 0x100);
  wr_u32_le(mod.flat.data() + 0x130, 0x2300 - 0x100);
  // Put DT_RELR table @ +0x1500: address 0x2400, then bitmap covering +8 (bit 1) -> 0x2408 and +16 (bit 2) -> 0x2410!
  wr_u64_le(mod.flat.data() + 0x1500, 0x2400ULL);
  wr_u64_le(mod.flat.data() + 0x1508, 0x07ULL); // bit 0=bitmap flag, bit 1 -> +0x2408, bit 2 -> +0x2410
  wr_u64_le(mod.flat.data() + 0x2400, 0x10ULL);
  wr_u64_le(mod.flat.data() + 0x2408, 0x20ULL);
  wr_u64_le(mod.flat.data() + 0x2410, 0x30ULL);
  // Append DT_INIT=0 (must stay 0!), DT_RELR/DT_RELRSZ, and undersized DT_RELAENT=4 (must be ignored safely!) to .dynamic
  size_t dpos = 0x2000 + 6 * 16; // overwrite null terminator
  auto push_dyn = [&](uint64_t tag, uint64_t val) {
    wr_u64_le(mod.flat.data() + dpos, tag);
    wr_u64_le(mod.flat.data() + dpos + 8, val);
    dpos += 16;
  };
  push_dyn(12, 0);      // DT_INIT = 0 -> must NOT become base_addr!
  push_dyn(36, 0x1500); // DT_RELR
  push_dyn(35, 16);     // DT_RELRSZ
  push_dyn(7, 0x1300);  // DT_RELA
  push_dyn(8, 24);      // DT_RELASZ
  push_dyn(9, 4);       // DT_RELAENT = 4 (< 24 -> must be rejected safely without OOB!)
  push_dyn(0, 0);

  NxModuleImage img;
  img.flat = mod.flat;
  img.base_addr = 0x7100000000ULL;
  img.text = {0, 0x1000};
  img.rodata = {0x1000, 0x1000};
  img.data = {0x2000, 0x1000};
  img.mod0_off = 0x100;
  analyze_nx_module_elf(img);
  REQUIRE(img.mod0.has_value() && img.dyn.has_value());
  CHECK_MSG(img.mod0->lny_got_start_va == 0x7100002200ULL, "chained LNY0 missing");
  CHECK_MSG(img.mod0->relro_start_va == 0x7100002000ULL, "chained LNY1 missing");
  CHECK_MSG(img.dyn->init_va == 0ULL, "DT_INIT=0 must remain 0, not base_addr!");
  CHECK_MSG(img.dyn->relocs.empty(), "undersized DT_RELAENT=4 must not produce relocs");
  // Inject overflow reloc offset to test overflow-safe guard under ASan/UBSan:
  img.dyn->relocs.push_back({UINT64_MAX - 2ULL, 0, 1027U, 0, true, false});
  img.dyn->relr_offsets.push_back(UINT64_MAX - 2ULL);
  std::vector<NxModuleImage> mods = {img};
  link_nx_modules(mods, true, 0x7200000000ULL);
  CHECK_MSG(rd_u64_le(mods[0].flat.data() + 0x2400) == 0x7100000010ULL, "DT_RELR base entry mismatch");
  CHECK_MSG(rd_u64_le(mods[0].flat.data() + 0x2408) == 0x7100000020ULL, "DT_RELR bitmap bit1 mismatch");
  CHECK_MSG(rd_u64_le(mods[0].flat.data() + 0x2410) == 0x7100000030ULL, "DT_RELR bitmap bit2 mismatch");

  // 3. Hostile .eh_frame 64-bit rec_len = UINT64_MAX - 8 & wraparound text.off = 0xFFFFFFFCU must not crash under ASan/UBSan!
  NxModuleImage bad_text;
  bad_text.flat.assign(0x40, 0);
  bad_text.base_addr = 0x7100000000ULL;
  bad_text.text = {0xFFFFFFFCU, 0x10U};
  bad_text.mod0_off = 0;
  analyze_nx_module_elf(bad_text);
  CHECK_MSG(!bad_text.mod0.has_value(), "wraparound text.off must not OOB read");

  NxModuleImage bad_eh = img;
  bad_eh.flat[0x1400] = 1;
  bad_eh.flat[0x1401] = 0x3B; // eh_frame_ptr = datarel sdata4 -> +0x1600
  bad_eh.flat[0x1402] = 0xFF;
  bad_eh.flat[0x1403] = 0xFF;
  wr_u32_le(bad_eh.flat.data() + 0x1404, 0x200);
  wr_u32_le(bad_eh.flat.data() + 0x1600, 0xFFFFFFFFU);
  wr_u64_le(bad_eh.flat.data() + 0x1604, UINT64_MAX - 8ULL);
  auto eh_funcs = parse_nx_unwind_functions(bad_eh, true);
  CHECK_MSG(eh_funcs.empty(), "hostile overflow .eh_frame rec_len must exit cleanly");

  // 4. NRO0 FlagAlignedHeader -> first 0x1000 page is read-only .hdr, executable .text/entry starts at base + 0x1000!
  std::vector<uint8_t> nro(0x3000, 0);
  wr_u32_le(nro.data() + 0x08, 1U); // FlagAlignedHeader
  std::memcpy(nro.data() + 0x10, "NRO0", 4);
  wr_u32_le(nro.data() + 0x18, 0x3000);
  wr_u32_le(nro.data() + 0x20, 0x0000); wr_u32_le(nro.data() + 0x24, 0x2000);
  wr_u32_le(nro.data() + 0x28, 0x2000); wr_u32_le(nro.data() + 0x2C, 0x1000);
  put32(nro, 0x1000, {0xD65F03C0}); // ret @ +0x1000
  auto nro_vt = BinaryViewType::GetByName("Switch NRO0");
  REQUIRE(nro_vt != nullptr);
  auto nro_bv = nro_vt->Create(new BinaryData(new FileMetadata(), nro.data(), nro.size()));
  REQUIRE(nro_bv && nro_bv->Init());
  CHECK_MSG(nro_bv->GetEntryPoint() == 0x7100001000ULL,
            "NRO0 FlagAlignedHeader entry must be +0x1000, got " << std::hex << nro_bv->GetEntryPoint());
  CHECK_MSG(nro_bv->GetSectionByName(".hdr") != nullptr, "expected .hdr read-only header section");

  // 5. NXEXE v2 with trailing 32-bit NPDM + AArch32 .ARM.exidx Thumb function!
  std::vector<uint8_t> flat32(0x2000, 0);
  put32(flat32, 0x00, {0xEA000006, 0x100});       // b +0x20; mod0_off = 0x100
  put32(flat32, 0x20, {0xE12FFF1E});              // ARM entry @ +0x20: bx lr
  put16(flat32, 0x32, {0x2005, 0x4770});          // Thumb fn @ +0x32 (mod 4 == 2!): movs r0,#5; bx lr
  std::memcpy(flat32.data() + 0x100, "MOD0", 4);
  wr_u32_le(flat32.data() + 0x110, 0x1000 - 0x100); // .ARM.exidx start @ +0x1000
  wr_u32_le(flat32.data() + 0x114, 0x1008 - 0x100); // .ARM.exidx end @ +0x1008 (1 entry)
  // prel31 from +0x1000 to +0x32: delta = 0x32 - 0x1000 = -0xFCE -> mask 31 bits
  wr_u32_le(flat32.data() + 0x1000, static_cast<uint32_t>(0x32 - 0x1000) & 0x7FFFFFFFU);
  wr_u32_le(flat32.data() + 0x1004, 0x80B0B0B0U); // compact unwind word

  const std::string st32("\0main\0main.npdm\0", 16);
  const uint32_t s32_off = kNxExeHeaderSize + 2 * kNxExeModuleEntrySize;
  const uint32_t p32_main = align_up32(s32_off + static_cast<uint32_t>(st32.size()), 16);
  const uint32_t p32_npdm = align_up32(p32_main + static_cast<uint32_t>(flat32.size()), 16);
  std::vector<uint8_t> nx32(p32_npdm + npdm32.size(), 0);
  std::memcpy(nx32.data(), "NXEXE\0\0\0", 8);
  wr_u32_le(nx32.data() + 0x08, kNxExeVersion);
  wr_u32_le(nx32.data() + 0x0C, 0); // header flags=0 -> MUST still detect 32-bit from trailing NPDM!
  wr_u32_le(nx32.data() + 0x10, 2);
  wr_u32_le(nx32.data() + 0x18, s32_off);
  wr_u32_le(nx32.data() + 0x1C, static_cast<uint32_t>(st32.size()));
  wr_u64_le(nx32.data() + 0x20, 0x00100000ULL);
  uint8_t* xm0 = nx32.data() + kNxExeHeaderSize;
  wr_u32_le(xm0 + 0x00, static_cast<uint32_t>(NxModuleKind::Nso));
  wr_u32_le(xm0 + 0x04, 1);
  wr_u32_le(xm0 + 0x10, p32_main); wr_u32_le(xm0 + 0x14, static_cast<uint32_t>(flat32.size()));
  wr_u32_le(xm0 + 0x18, 0);        wr_u32_le(xm0 + 0x1C, 0x1000);
  wr_u32_le(xm0 + 0x20, 0x1000);   wr_u32_le(xm0 + 0x24, 0x1000);
  wr_u32_le(xm0 + 0x38, 0x100);
  uint8_t* xm1 = xm0 + kNxExeModuleEntrySize;
  wr_u32_le(xm1 + 0x00, static_cast<uint32_t>(NxModuleKind::Npdm));
  wr_u32_le(xm1 + 0x04, 6);
  wr_u32_le(xm1 + 0x10, p32_npdm); wr_u32_le(xm1 + 0x14, static_cast<uint32_t>(npdm32.size()));
  std::memcpy(nx32.data() + s32_off, st32.data(), st32.size());
  std::memcpy(nx32.data() + p32_main, flat32.data(), flat32.size());
  std::memcpy(nx32.data() + p32_npdm, npdm32.data(), npdm32.size());

  auto nx_vt = BinaryViewType::GetByName("Switch NXEXE");
  REQUIRE(nx_vt != nullptr);
  auto bv32 = nx_vt->Create(new BinaryData(new FileMetadata(), nx32.data(), nx32.size()));
  REQUIRE(bv32 && bv32->Init());
  bv32->UpdateAnalysisAndWait();
  CHECK_MSG(bv32->GetDefaultPlatform()->GetName() == "nx-aarch32",
            "trailing 32-bit NPDM must select nx-aarch32, got " << bv32->GetDefaultPlatform()->GetName());
  auto nx32t = Platform::GetByName("nx-aarch32-thumb");
  CHECK_MSG(bv32->GetAnalysisFunction(nx32t, 0x00100032ULL) != nullptr,
            "AArch32 .ARM.exidx halfword-aligned function must seed on nx-aarch32-thumb");

  // Explicit header arch override (bit 1 = explicit_arch) must NOT be clobbered by NPDM!
  auto nx64_forced = nx32;
  wr_u32_le(nx64_forced.data() + 0x0C, 2U); // explicit_arch=1, is_aarch32=0 -> nx-aarch64 despite 32-bit NPDM
  auto bv_forced64 = nx_vt->Create(new BinaryData(new FileMetadata(), nx64_forced.data(), nx64_forced.size()));
  REQUIRE(bv_forced64 && bv_forced64->Init());
  CHECK_MSG(bv_forced64->GetDefaultPlatform()->GetName() == "nx-aarch64",
            "explicit_arch=1 + is_aarch32=0 must override 32-bit NPDM, got "
                << bv_forced64->GetDefaultPlatform()->GetName());

  auto nx32_forced = nx32;
  nx32_forced[p32_npdm + 0x0C] = 0x01; // 64-bit NPDM
  wr_u32_le(nx32_forced.data() + 0x0C, 3U); // explicit_arch=1, is_aarch32=1 -> nx-aarch32 despite 64-bit NPDM
  auto bv_forced32 = nx_vt->Create(new BinaryData(new FileMetadata(), nx32_forced.data(), nx32_forced.size()));
  REQUIRE(bv_forced32 && bv_forced32->Init());
  CHECK_MSG(bv_forced32->GetDefaultPlatform()->GetName() == "nx-aarch32",
            "explicit_arch=1 + is_aarch32=1 must override 64-bit NPDM, got "
                << bv_forced32->GetDefaultPlatform()->GetName());
}

TEST_CASE("Switch NXEXE v2 multi-NSO rtld cross-links main PLT into sdk, runs eh_frame_hdr discovery, and roundtrips bndb") {
  auto main_mod = build_nx64_module(false);
  auto sdk_mod = build_nx64_module(true);

  // Build NPDM ("META" + "ACI0") declaring 64-bit + program_id + SAC "fsp-srv"
  std::vector<uint8_t> npdm(0x100, 0);
  std::memcpy(npdm.data(), "META", 4);
  npdm[0x0C] = 0x01; // 64-bit
  std::memcpy(npdm.data() + 0x10, "TestNXApp", 9);
  wr_u32_le(npdm.data() + 0x70, 0x80); // aci0_off
  wr_u32_le(npdm.data() + 0x74, 0x80); // aci0_size
  std::memcpy(npdm.data() + 0x80, "ACI0", 4);
  wr_u64_le(npdm.data() + 0x90, 0x0100ABCD00001000ULL);
  wr_u32_le(npdm.data() + 0xA8, 0x40); // sac_off relative to ACI0
  wr_u32_le(npdm.data() + 0xAC, 8);    // sac_size: ctrl=6 (len=7) + "fsp-srv"
  npdm[0xC0] = 6;
  std::memcpy(npdm.data() + 0xC1, "fsp-srv", 7);

  // Assemble NXEXE v2 with 3 modules: main, sdk, main.npdm!
  const std::string strtab("\0main\0sdk\0main.npdm\0", 20);
  const uint32_t off_main = 1, off_sdk = 6, off_npdm = 10;
  const uint32_t num_mods = 3;
  const uint32_t str_off = kNxExeHeaderSize + num_mods * kNxExeModuleEntrySize;
  uint32_t pcur = align_up32(str_off + static_cast<uint32_t>(strtab.size()), 16);
  const uint32_t p_main = pcur; pcur = align_up32(pcur + static_cast<uint32_t>(main_mod.flat.size()), 16);
  const uint32_t p_sdk = pcur;  pcur = align_up32(pcur + static_cast<uint32_t>(sdk_mod.flat.size()), 16);
  const uint32_t p_npdm = pcur; pcur = align_up32(pcur + static_cast<uint32_t>(npdm.size()), 16);

  std::vector<uint8_t> nxexe(pcur, 0);
  std::memcpy(nxexe.data(), "NXEXE\0\0\0", 8);
  wr_u32_le(nxexe.data() + 0x08, kNxExeVersion);
  wr_u32_le(nxexe.data() + 0x0C, 0); // 64-bit
  wr_u32_le(nxexe.data() + 0x10, num_mods);
  wr_u32_le(nxexe.data() + 0x18, str_off);
  wr_u32_le(nxexe.data() + 0x1C, static_cast<uint32_t>(strtab.size()));
  wr_u64_le(nxexe.data() + 0x20, 0x7100000000ULL);

  auto write_mod = [&](uint32_t idx, NxModuleKind kind, uint32_t noff, uint32_t poff, uint32_t psz,
                       const SyntheticNxModule* sm) {
    uint8_t* m = nxexe.data() + kNxExeHeaderSize + idx * kNxExeModuleEntrySize;
    wr_u32_le(m + 0x00, static_cast<uint32_t>(kind));
    wr_u32_le(m + 0x04, noff);
    wr_u64_le(m + 0x08, 0); // auto-place sequentially
    wr_u32_le(m + 0x10, poff);
    wr_u32_le(m + 0x14, psz);
    if (sm) {
      wr_u32_le(m + 0x18, sm->text_off);   wr_u32_le(m + 0x1C, sm->text_size);
      wr_u32_le(m + 0x20, sm->rodata_off); wr_u32_le(m + 0x24, sm->rodata_size);
      wr_u32_le(m + 0x28, sm->data_off);   wr_u32_le(m + 0x2C, sm->data_size);
      wr_u32_le(m + 0x30, sm->bss_off);    wr_u32_le(m + 0x34, sm->bss_size);
      wr_u32_le(m + 0x38, sm->mod0_off);
    }
  };
  write_mod(0, NxModuleKind::Nso, off_main, p_main, static_cast<uint32_t>(main_mod.flat.size()), &main_mod);
  write_mod(1, NxModuleKind::Nso, off_sdk, p_sdk, static_cast<uint32_t>(sdk_mod.flat.size()), &sdk_mod);
  write_mod(2, NxModuleKind::Npdm, off_npdm, p_npdm, static_cast<uint32_t>(npdm.size()), nullptr);

  std::memcpy(nxexe.data() + str_off, strtab.data(), strtab.size());
  std::memcpy(nxexe.data() + p_main, main_mod.flat.data(), main_mod.flat.size());
  std::memcpy(nxexe.data() + p_sdk, sdk_mod.flat.data(), sdk_mod.flat.size());
  std::memcpy(nxexe.data() + p_npdm, npdm.data(), npdm.size());

  auto vt = BinaryViewType::GetByName("Switch NXEXE");
  REQUIRE(vt != nullptr);
  auto raw = new BinaryData(new FileMetadata(), nxexe.data(), nxexe.size());
  REQUIRE(vt->IsTypeValidForData(raw));
  auto bv = vt->Create(raw);
  REQUIRE(bv && bv->Init());
  bv->UpdateAnalysisAndWait();

  CHECK_MSG(bv->GetDefaultPlatform()->GetName() == "nx-aarch64", "expected nx-aarch64");
  CHECK_MSG(bv->GetSectionByName("main.text") != nullptr, "expected main.text");
  CHECK_MSG(bv->GetSectionByName("sdk.text") != nullptr, "expected sdk.text");
  CHECK_MSG(bv->GetSectionByName(".extern") == nullptr, "all main imports resolved by sdk -> no .extern needed!");

  // Verify main's entry (+0x20) calls straight into demangled `nn::fs::MountRomImpl` in sdk via BTI PLT!
  auto nx64 = Platform::GetByName("nx-aarch64");
  auto main_fn = bv->GetAnalysisFunction(nx64, 0x7100000020ULL);
  REQUIRE(main_fn != nullptr);
  const std::string mhlil = dump_hlil(main_fn);
  CHECK_MSG(mhlil.find("MountRomImpl") != std::string::npos || mhlil.find("0x77") != std::string::npos,
            "expected main BTI PLT call to cross-link into sdk nn::fs::MountRomImpl, got:\n" << mhlil);
  // Verify sdk's demangled MountRomImpl symbol exists in sdk.text and no @got duplicates exist!
  auto sdk_sec = bv->GetSectionByName("sdk.text");
  REQUIRE(sdk_sec != nullptr);
  auto sdk_sym = bv->GetSymbolByAddress(sdk_sec->GetStart() + 0x20ULL);
  CHECK_MSG(sdk_sym && sdk_sym->GetFullName().find("MountRomImpl") != std::string::npos,
            "expected demangled nn::fs::MountRomImpl in sdk.text");
  // Cross-NSO GOT/PLT resolving to in-image sdk::MountRomImpl is NOT an external import,
  // and its PLT stub in main.text receives a distinct `j_` thunk name.
  CHECK_MSG(bv->GetSymbolsOfType(ImportedFunctionSymbol).empty(),
            "in-image cross-NSO PLT must not create false ImportedFunctionSymbol");
  CHECK_MSG(bv->GetSymbolsOfType(ImportAddressSymbol).empty(),
            "in-image cross-NSO GOT must not create false ImportAddressSymbol");
  auto plt_sym = bv->GetSymbolByAddress(0x71000000A0ULL);
  CHECK_MSG(plt_sym && plt_sym->GetRawName() == "j__ZN2nn2fs12MountRomImplEv",
            "expected distinct j_ thunk name on cross-NSO PLT stub, got "
                << (plt_sym ? plt_sym->GetRawName() : "<none>"));

  // Verify NPDM metadata persisted!
  auto npdm_md = bv->QueryMetadata("nx.npdm");
  REQUIRE(npdm_md && npdm_md->IsKeyValueStore());
  auto nkv = npdm_md->GetKeyValueStore();
  CHECK_MSG(nkv["program_id"]->GetUnsignedInteger() == 0x0100ABCD00001000ULL, "expected NPDM program_id");

  // .bndb save/reopen preserves multi-NSO MemoryMap regions!
  const std::string tmp_path =
      (std::filesystem::temp_directory_path() / "armgame_test_nx_loader.bndb").string();
  std::filesystem::remove(tmp_path);
  REQUIRE(bv->CreateDatabase(tmp_path));
  bv->GetFile()->Close();
  auto rnx = Load(tmp_path, true);
  REQUIRE(rnx != nullptr);
  rnx->UpdateAnalysisAndWait();
  CHECK_MSG(rnx->GetSectionByName("sdk.text") != nullptr, "reopened NXEXE missing sdk.text");
  rnx->GetFile()->Close();
  std::filesystem::remove(tmp_path);
}

TEST_CASE("nx64 svcSendSyncRequest x0 width, aapcs-vfp Rule C.4, and VFPv2 FPSCR separation") {
  // 1. nx-aarch64 svcSendSyncRequest binds x0 (not w0), showing handle argument cleanly in HLIL.
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  std::vector<uint8_t> scode;
  // `mov w0, #0x1234; svc #0x21; ret`
  put32(scode, 0, {0x52824680, 0xD4000421, 0xD65F03C0});
  auto sv = make_view(nx64, 0x7100000000ULL, scode);
  sv->AddFunctionForAnalysis(nx64, 0x7100000000ULL);
  sv->UpdateAnalysisAndWait();
  const std::string sh = dump_hlil(sv->GetAnalysisFunction(nx64, 0x7100000000ULL));
  CHECK_MSG(sh.find("svcSendSyncRequest") != std::string::npos && sh.find("0x1234") != std::string::npos,
            "expected nx64 svcSendSyncRequest to bind x0 argument 0x1234, got:\n" << sh);

  // 2. aapcs-vfp Rule C.4: integer args still allocate into r0..r3 after 17 floats spill to stack.
  auto ctr_arm = Platform::GetByName("ctr-arm11");
  REQUIRE(ctr_arm != nullptr);
  auto cc = ctr_arm->GetDefaultCallingConvention();
  REQUIRE(cc != nullptr);
  std::vector<FunctionParameter> params;
  for (int i = 0; i < 17; ++i) params.push_back({"f" + std::to_string(i), Type::FloatType(4)});
  params.push_back({"i0", Type::IntegerType(4, false)}); // 18th arg (int) MUST go into r0, NOT stack!
  auto layout = cc->GetCallLayout(nullptr, ReturnValue(Type::VoidType()), params);
  REQUIRE(layout.parameters.size() == 18);
  REQUIRE(layout.parameters[17].components.size() == 1);
  CHECK_MSG(layout.parameters[17].components[0].variable.type == RegisterVariableSourceType,
            "Rule C.4 violation: integer arg after float spill must still use r0!");

  // 3. VFPv2 FPSCR separation: intervening `subs r0, r0, #1` between `vcmp` and `vmrs apsr_nzcv, fpscr`
  //    must not clobber the floating-point comparison.
  std::vector<uint8_t> vcode;
  // vcmp.f32 s0, s1 (EEB40A60); subs r0, r0, #1 (E2500001); vmrs apsr_nzcv, fpscr (EEF1FA10);
  // movgt r0, #1 (C3A00001); movle r0, #0 (D3A00000); bx lr (E12FFF1E)
  put32(vcode, 0, {0xEEB40A60, 0xE2500001, 0xEEF1FA10, 0xC3A00001, 0xD3A00000, 0xE12FFF1E});
  auto vv = make_view(ctr_arm, 0x00100000ULL, vcode);
  vv->AddFunctionForAnalysis(ctr_arm, 0x00100000ULL);
  vv->UpdateAnalysisAndWait();
  const std::string vh = dump_hlil(vv->GetAnalysisFunction(ctr_arm, 0x00100000ULL));
  CHECK_MSG(vh.find("unimplemented") == std::string::npos, "VFPv2 FPSCR must not emit unimplemented:\n" << vh);
  CHECK_MSG(vh.find("arg2") != std::string::npos && vh.find("arg3") != std::string::npos &&
                vh.find("is_unordered") != std::string::npos,
            "expected VFPv2 FPSCR float comparison preserved across intervening subs, got:\n" << vh);
}

TEST_CASE("Switch NSO0 GOT/PLT has no duplicate @got ImportedFunctionSymbols and .extern reserves RTTI/addend slots") {
  // Build a standalone 64-bit Switch NSO0 with:
  // - 2 classic 4-insn PLT stubs (triggering BN's built-in AArch64 RecognizeELFPLTEntries):
  //   * +0x80 -> GOT +0x2200 -> `_Znwm` (mangled C++)
  //   * +0x90 -> GOT +0x2208 -> `malloc` (plain C)
  // - Entry @ +0x20 calling `_Znwm(0x40)` via PLT +0x80
  // - RELA ABS64 relocs into .extern:
  //   * +0x2300: `_ZTVN10__cxxabiv117__class_type_infoE` + 0x10 (Itanium RTTI vtable address point)
  //   * +0x2308: `ext_foo` + 0
  //   * +0x2310: `ext_bar` + 0
  //   * +0x2318: `ext_table` + 0x28
  //   * +0x2320: `ext_tail` + 0
  std::vector<uint8_t> flat(0x3000, 0);
  put32(flat, 0x00, {0x14000008, 0x100}); // b +0x20; mod0_off = 0x100

  // Entry @ +0x20: stp x29, x30, [sp, #-16]!; mov x0, #0x40; bl +0x80; ldp x29, x30, [sp], #16; ret
  // +0x28 -> +0x80: delta = +0x58 => imm26 = 0x16 => 0x94000016
  put32(flat, 0x20, {0xA9BF7BFD, 0xD2800800, 0x94000016, 0xA8C17BFD, 0xD65F03C0});

  // Classic 4-insn PLT stub #1 @ +0x80 -> GOT @ +0x2200 (2 pages ahead: adrp x16, +0x2000 = 0xD0000010)
  put32(flat, 0x80, {0xD0000010, 0xF9410211, 0x91080210, 0xD61F0220});
  // Classic 4-insn PLT stub #2 @ +0x90 -> GOT @ +0x2208 (ldr [x16, #0x208] -> imm12=0x41 -> 0xF9410611; add #0x208 -> 0x91082210)
  put32(flat, 0x90, {0xD0000010, 0xF9410611, 0x91082210, 0xD61F0220});

  // MOD0 @ +0x100
  std::memcpy(flat.data() + 0x100, "MOD0", 4);
  wr_u32_le(flat.data() + 0x104, 0x2000 - 0x100); // dynamic @ +0x2000
  wr_u32_le(flat.data() + 0x108, 0x3000 - 0x100); // bss_start
  wr_u32_le(flat.data() + 0x10C, 0x3000 - 0x100); // bss_end

  // .dynstr @ +0x1000
  const std::vector<std::string> sym_names = {
      "_Znwm",
      "malloc",
      "_ZTVN10__cxxabiv117__class_type_infoE",
      "ext_foo",
      "ext_bar",
      "ext_table",
      "ext_tail",
  };
  std::vector<uint32_t> name_offs;
  size_t spos = 1;
  flat[0x1000] = 0;
  for (const auto& nm : sym_names) {
    name_offs.push_back(static_cast<uint32_t>(spos));
    std::memcpy(flat.data() + 0x1000 + spos, nm.c_str(), nm.size() + 1);
    spos += nm.size() + 1;
  }

  // .dynsym @ +0x1200 (1 null + 7 undefined symbols)
  for (size_t i = 0; i < sym_names.size(); ++i) {
    uint8_t* sp = flat.data() + 0x1200 + (i + 1) * 24U;
    wr_u32_le(sp + 0, name_offs[i]);
    const uint8_t stype = (i < 2) ? 2U /* STT_FUNC */ : 1U /* STT_OBJECT */;
    sp[4] = static_cast<uint8_t>((1U << 4) | stype);
    sp[5] = 0;
    wr_u16_le(sp + 6, 0); // SHN_UNDEF
    wr_u64_le(sp + 8, 0);
    wr_u64_le(sp + 16, 0);
  }

  // .hash @ +0x1400 (nbucket=1, nchain=8)
  wr_u32_le(flat.data() + 0x1400, 1);
  wr_u32_le(flat.data() + 0x1404, 8);

  // .rela.dyn @ +0x1500 (5 ABS64 relocations in order: _ZTV +0x10, ext_foo, ext_bar, ext_table +0x28, ext_tail)
  auto write_rela = [&](size_t off, uint64_t r_off, uint32_t sym_idx, uint32_t rtype, int64_t add) {
    uint8_t* rp = flat.data() + off;
    wr_u64_le(rp + 0, r_off);
    wr_u64_le(rp + 8, (static_cast<uint64_t>(sym_idx) << 32) | rtype);
    wr_u64_le(rp + 16, static_cast<uint64_t>(add));
  };
  write_rela(0x1500 + 0 * 24, 0x2300ULL, 3, 257U, 0x10); // _ZTV... + 0x10
  write_rela(0x1500 + 1 * 24, 0x2308ULL, 4, 257U, 0);    // ext_foo
  write_rela(0x1500 + 2 * 24, 0x2310ULL, 5, 257U, 0);    // ext_bar
  write_rela(0x1500 + 3 * 24, 0x2318ULL, 6, 257U, 0x28); // ext_table + 0x28
  write_rela(0x1500 + 4 * 24, 0x2320ULL, 7, 257U, 0);    // ext_tail

  // .rela.plt (JMPREL) @ +0x1600 (2 JUMP_SLOT relocations: _Znwm, malloc)
  write_rela(0x1600 + 0 * 24, 0x2200ULL, 1, 1026U, 0);
  write_rela(0x1600 + 1 * 24, 0x2208ULL, 2, 1026U, 0);

  // .dynamic @ +0x2000
  size_t dpos = 0x2000;
  auto push_dyn = [&](uint64_t tag, uint64_t val) {
    wr_u64_le(flat.data() + dpos, tag);
    wr_u64_le(flat.data() + dpos + 8, val);
    dpos += 16;
  };
  push_dyn(4, 0x1400);    // DT_HASH
  push_dyn(5, 0x1000);    // DT_STRTAB
  push_dyn(10, 0x200);    // DT_STRSZ
  push_dyn(6, 0x1200);    // DT_SYMTAB
  push_dyn(11, 24);       // DT_SYMENT
  push_dyn(7, 0x1500);    // DT_RELA
  push_dyn(8, 5 * 24);    // DT_RELASZ
  push_dyn(9, 24);        // DT_RELAENT
  push_dyn(3, 0x2200);    // DT_PLTGOT
  push_dyn(23, 0x1600);   // DT_JMPREL
  push_dyn(2, 2 * 24);    // DT_PLTRELSZ
  push_dyn(20, 7);        // DT_PLTREL = DT_RELA
  push_dyn(0, 0);

  // Wrap into an uncompressed NSO0 file (0x100 header + flat).
  std::vector<uint8_t> nso(0x100 + flat.size(), 0);
  std::memcpy(nso.data(), "NSO0", 4);
  wr_u32_le(nso.data() + 0x10, 0x100);  wr_u32_le(nso.data() + 0x14, 0x0000); wr_u32_le(nso.data() + 0x18, 0x1000);
  wr_u32_le(nso.data() + 0x20, 0x1100); wr_u32_le(nso.data() + 0x24, 0x1000); wr_u32_le(nso.data() + 0x28, 0x1000);
  wr_u32_le(nso.data() + 0x30, 0x2100); wr_u32_le(nso.data() + 0x34, 0x2000); wr_u32_le(nso.data() + 0x38, 0x1000);
  wr_u32_le(nso.data() + 0x60, 0x1000); // text fsz
  wr_u32_le(nso.data() + 0x64, 0x1000); // ro fsz
  wr_u32_le(nso.data() + 0x68, 0x1000); // data fsz
  std::memcpy(nso.data() + 0x100, flat.data(), flat.size());

  auto vt = BinaryViewType::GetByName("Switch NSO0");
  REQUIRE(vt != nullptr);
  auto raw = new BinaryData(new FileMetadata(), nso.data(), nso.size());
  REQUIRE(vt->IsTypeValidForData(raw));
  auto bv = vt->Create(raw);
  REQUIRE(bv && bv->Init());

  // Type `.data + 0x300` as a pointer so BN generates data xrefs for the RTTI vtable pointer!
  bv->DefineDataVariable(0x7100002300ULL, Type::PointerType(8, Type::VoidType()));
  bv->UpdateAnalysisAndWait();

  // 1. Verify NO duplicate ImportedFunctionSymbols and NO `@got` suffix on GOT/PLT symbols!
  auto plt_syms = bv->GetSymbolsOfType(ImportedFunctionSymbol);
  CHECK_MSG(plt_syms.size() == 2U,
            "expected exactly 2 ImportedFunctionSymbols (no @got duplicates), got " << plt_syms.size());
  for (const auto& s : bv->GetSymbols()) {
    CHECK_MSG(s->GetRawName().find("@got") == std::string::npos,
              "unexpected @got suffix in symbol raw name: " << s->GetRawName());
  }
  auto plt1_syms = bv->GetSymbols(0x7100000080ULL, 1);
  CHECK_MSG(plt1_syms.size() == 1U && plt1_syms[0]->GetRawName() == "_Znwm",
            "expected single demangled _Znwm ImportedFunctionSymbol at PLT #1");
  auto got1 = bv->GetSymbolByAddress(0x7100002200ULL);
  REQUIRE(got1 != nullptr);
  CHECK_MSG(got1->GetType() == ImportAddressSymbol && got1->GetRawName() == "_Znwm" &&
                got1->GetShortName() == "operator new",
            "expected demangled ImportAddressSymbol _Znwm at GOT #1, got raw=" << got1->GetRawName()
                                                                                << " short=" << got1->GetShortName());

  // Verify caller HLIL recovers full `operator new(0x40)` prototype across PLT!
  auto nx64 = Platform::GetByName("nx-aarch64");
  auto entry_fn = bv->GetAnalysisFunction(nx64, 0x7100000020ULL);
  REQUIRE(entry_fn != nullptr);
  const std::string ehlil = dump_hlil(entry_fn);
  CHECK_MSG(ehlil.find("operator new") != std::string::npos && ehlil.find("0x40") != std::string::npos,
            "expected caller HLIL to show operator new(0x40), got:\n" << ehlil);

  // 2. Verify single .extern section and RTTI vtable / positive-addend slot spacing (ZERO collisions!).
  size_t extern_sec_count = 0;
  for (const auto& sec : bv->GetSections()) {
    if (sec->GetName() == ".extern") ++extern_sec_count;
  }
  CHECK_MSG(extern_sec_count == 1U, "expected single .extern section, got " << extern_sec_count);
  auto ext_sec = bv->GetSectionByName(".extern");
  REQUIRE(ext_sec != nullptr);
  auto ztv_sym = bv->GetSymbolByRawName("_ZTVN10__cxxabiv117__class_type_infoE");
  auto foo_sym = bv->GetSymbolByRawName("ext_foo");
  auto bar_sym = bv->GetSymbolByRawName("ext_bar");
  auto tbl_sym = bv->GetSymbolByRawName("ext_table");
  auto tail_sym = bv->GetSymbolByRawName("ext_tail");
  REQUIRE(ztv_sym && foo_sym && bar_sym && tbl_sym && tail_sym);
  CHECK_MSG(ztv_sym->GetAddress() >= ext_sec->GetStart() && ztv_sym->GetAddress() < ext_sec->GetEnd(),
            "expected _ZTV ExternalSymbol to stay inside loader .extern section");

  uint8_t ptr_buf[8]{};
  REQUIRE(bv->Read(ptr_buf, 0x7100002300ULL, 8) == 8);
  const uint64_t rtti_ptr = rd_u64_le(ptr_buf);
  CHECK_MSG(rtti_ptr == ztv_sym->GetAddress() + 0x10ULL,
            "expected RTTI pointer == &_ZTV + 0x10, got rtti_ptr=" << std::hex << rtti_ptr
            << " ztv=" << ztv_sym->GetAddress() << " foo=" << foo_sym->GetAddress()
            << " bar=" << bar_sym->GetAddress());
  CHECK_MSG(rtti_ptr < foo_sym->GetAddress() && rtti_ptr < bar_sym->GetAddress(),
            "expected &_ZTV + 0x10 strictly before following .extern symbols");
  CHECK_MSG(bv->GetSymbolByAddress(rtti_ptr) == nullptr,
            "expected no colliding .extern symbol at &_ZTV + 0x10");
  // Data refs to ext_foo / ext_bar may only come from their own real reloc sites (+0x2308 / +0x2310),
  // NEVER spuriously from &_ZTV + 0x10 at 0x7100002300!
  for (uint64_t ref : bv->GetDataReferences(foo_sym->GetAddress())) {
    CHECK_MSG(ref != 0x7100002300ULL, "spurious RTTI ref from 0x7100002300 to ext_foo");
    CHECK_MSG(ref == 0x7100002308ULL, "unexpected data ref to ext_foo from " << std::hex << ref);
  }
  for (uint64_t ref : bv->GetDataReferences(bar_sym->GetAddress())) {
    CHECK_MSG(ref != 0x7100002300ULL, "spurious RTTI ref from 0x7100002300 to ext_bar");
    CHECK_MSG(ref == 0x7100002310ULL, "unexpected data ref to ext_bar from " << std::hex << ref);
  }
  DataVariable ztv_dv, foo_dv;
  CHECK_MSG(bv->GetDataVariableAtAddress(rtti_ptr, ztv_dv) && ztv_dv.address == ztv_sym->GetAddress() &&
                ztv_dv.type.GetValue() && ztv_dv.type.GetValue()->GetClass() == StructureTypeClass,
            "expected non-array StructureType DataVariable at &_ZTV + 0x10 resolving back to _ZTV start");
  CHECK_MSG(bv->GetDataVariableAtAddress(foo_sym->GetAddress(), foo_dv) && foo_dv.type.GetValue() &&
                foo_dv.type.GetValue()->GetClass() == VoidTypeClass,
            "expected VoidType DataVariable on untyped single-slot .extern symbol");

  REQUIRE(bv->Read(ptr_buf, 0x7100002318ULL, 8) == 8);
  const uint64_t tbl_ptr = rd_u64_le(ptr_buf);
  CHECK_MSG(tbl_ptr == tbl_sym->GetAddress() + 0x28ULL, "expected table pointer == &ext_table + 0x28");
  CHECK_MSG(tbl_ptr < tail_sym->GetAddress(), "expected &ext_table + 0x28 strictly before ext_tail");
  CHECK_MSG(bv->GetSymbolByAddress(tbl_ptr) == nullptr, "expected no colliding symbol at &ext_table + 0x28");
}

TEST_CASE("Switch NSO0 external PLT preserves tailcalls, honors user prototypes/noreturn/renames, and survives bndb reopen") {
  std::vector<uint8_t> flat(0x3000, 0);
  put32(flat, 0x00, {0x14000008U, 0x200U}); // b +0x20; mod0_off = 0x200

  // +0x20: tailcall_memmove: mov x1, x2; mov x2, x3; b +0x100 (memmove)
  put32(flat, 0x20, {0xAA0203E1U, 0xAA0303E2U, 0x14000036U});
  // +0x40: tailcall_lock: ldr x8, [x0, #0x18]; ldr x0, [x8, #0x18]; b +0x110 (pthread_mutex_lock)
  put32(flat, 0x40, {0xF9400C08U, 0xF9400D00U, 0x14000032U});
  // +0x60: call_stop_audio: stp x29, x30, [sp, #-16]!; add x0, x0, #0xea8; bl +0x120; mov w0, #1; ldp ...; ret
  put32(flat, 0x60, {0xA9BF7BFDU, 0x913AA000U, 0x9400002EU, 0x52800020U, 0xA8C17BFDU, 0xD65F03C0U});

  // External PLT stubs -> GOT @ +0x2200, +0x2208, +0x2210
  put32(flat, 0x100, {0xD0000010U, 0xF9410211U, 0x91080210U, 0xD61F0220U});
  put32(flat, 0x110, {0xD0000010U, 0xF9410611U, 0x91082210U, 0xD61F0220U});
  put32(flat, 0x120, {0xD0000010U, 0xF9410A11U, 0x91084210U, 0xD61F0220U});

  // MOD0 @ +0x200 with LNY1 (.data.rel.ro @ +0x2000..+0x2280)
  std::memcpy(flat.data() + 0x200, "MOD0", 4);
  wr_u32_le(flat.data() + 0x204, 0x2000 - 0x200);
  wr_u32_le(flat.data() + 0x208, 0x3000 - 0x200);
  wr_u32_le(flat.data() + 0x20C, 0x3000 - 0x200);
  std::memcpy(flat.data() + 0x21C, "LNY1", 4);
  wr_u32_le(flat.data() + 0x220, 0x2000 - 0x200);
  wr_u32_le(flat.data() + 0x224, 0x2280 - 0x200);

  const std::vector<std::string> syms = {
      "memmove",
      "pthread_mutex_lock",
      "_ZN2nn5audio12StopAudioOutEPNS0_8AudioOutE",
      "_ZTVN10__cxxabiv117__class_type_infoE",
      "__cxa_pure_virtual",
  };
  std::vector<uint32_t> noffs;
  size_t spos = 1;
  flat[0x1000] = 0;
  for (const auto& s : syms) {
    noffs.push_back(static_cast<uint32_t>(spos));
    std::memcpy(flat.data() + 0x1000 + spos, s.c_str(), s.size() + 1);
    spos += s.size() + 1;
  }
  for (size_t i = 0; i < syms.size(); ++i) {
    uint8_t* sp = flat.data() + 0x1200 + (i + 1) * 24U;
    wr_u32_le(sp + 0, noffs[i]);
    sp[4] = static_cast<uint8_t>((1U << 4) | (i < 3 || i == 4 ? 2U : 1U));
    wr_u16_le(sp + 6, 0);
  }
  wr_u32_le(flat.data() + 0x1400, 1);
  wr_u32_le(flat.data() + 0x1404, static_cast<uint32_t>(syms.size() + 1));

  auto write_rela = [&](size_t off, uint64_t r_off, uint32_t sidx, uint32_t rtype, int64_t add) {
    uint8_t* rp = flat.data() + off;
    wr_u64_le(rp + 0, r_off);
    wr_u64_le(rp + 8, (static_cast<uint64_t>(sidx) << 32) | rtype);
    wr_u64_le(rp + 16, static_cast<uint64_t>(add));
  };
  write_rela(0x1500 + 0 * 24, 0x2300ULL, 4, 257U, 0x10); // _ZTV + 0x10
  write_rela(0x1500 + 1 * 24, 0x2308ULL, 5, 257U, 0);    // __cxa_pure_virtual
  write_rela(0x1600 + 0 * 24, 0x2200ULL, 1, 1026U, 0);   // memmove
  write_rela(0x1600 + 1 * 24, 0x2208ULL, 2, 1026U, 0);   // pthread_mutex_lock
  write_rela(0x1600 + 2 * 24, 0x2210ULL, 3, 1026U, 0);   // StopAudioOut

  size_t dpos = 0x2000;
  auto push_dyn = [&](uint64_t tag, uint64_t val) {
    wr_u64_le(flat.data() + dpos, tag);
    wr_u64_le(flat.data() + dpos + 8, val);
    dpos += 16;
  };
  push_dyn(4, 0x1400);
  push_dyn(5, 0x1000);
  push_dyn(10, 0x200);
  push_dyn(6, 0x1200);
  push_dyn(11, 24);
  push_dyn(7, 0x1500);
  push_dyn(8, 2 * 24);
  push_dyn(9, 24);
  push_dyn(3, 0x2200);
  push_dyn(23, 0x1600);
  push_dyn(2, 3 * 24);
  push_dyn(20, 7);
  push_dyn(0, 0);

  std::vector<uint8_t> nso(0x100 + flat.size(), 0);
  std::memcpy(nso.data(), "NSO0", 4);
  wr_u32_le(nso.data() + 0x10, 0x100);  wr_u32_le(nso.data() + 0x14, 0x0000); wr_u32_le(nso.data() + 0x18, 0x1000);
  wr_u32_le(nso.data() + 0x20, 0x1100); wr_u32_le(nso.data() + 0x24, 0x1000); wr_u32_le(nso.data() + 0x28, 0x1000);
  wr_u32_le(nso.data() + 0x30, 0x2100); wr_u32_le(nso.data() + 0x34, 0x2000); wr_u32_le(nso.data() + 0x38, 0x1000);
  wr_u32_le(nso.data() + 0x60, 0x1000);
  wr_u32_le(nso.data() + 0x64, 0x1000);
  wr_u32_le(nso.data() + 0x68, 0x1000);
  std::memcpy(nso.data() + 0x100, flat.data(), flat.size());

  auto vt = BinaryViewType::GetByName("Switch NSO0");
  REQUIRE(vt != nullptr);
  auto bv = vt->Create(new BinaryData(new FileMetadata(), nso.data(), nso.size()));
  REQUIRE(bv && bv->Init());
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  bv->AddFunctionForAnalysis(nx64, 0x7100000020ULL);
  bv->AddFunctionForAnalysis(nx64, 0x7100000040ULL);
  bv->AddFunctionForAnalysis(nx64, 0x7100000060ULL);
  bv->UpdateAnalysisAndWait();

  // 1. Verify section carving (.got, .data.rel.ro, .data non-overlapping with proper semantics).
  auto got_sec = bv->GetSectionByName(".got");
  auto relro_sec = bv->GetSectionByName(".data.rel.ro");
  auto data_sec = bv->GetSectionByName(".data");
  REQUIRE(got_sec && relro_sec && data_sec);
  CHECK(got_sec->GetSemantics() == ReadOnlyDataSectionSemantics);
  CHECK(relro_sec->GetSemantics() == ReadOnlyDataSectionSemantics);
  CHECK(data_sec->GetStart() >= 0x7100002280ULL);

  // 2. Verify external symbol counts & NO LLIL calls/jumps into .extern!
  auto ext_sec = bv->GetSectionByName(".extern");
  REQUIRE(ext_sec != nullptr);
  CHECK_MSG(bv->GetSymbolsOfType(ExternalSymbol).size() == 5U,
            "expected 5 ExternalSymbols, got " << bv->GetSymbolsOfType(ExternalSymbol).size());
  CHECK_MSG(bv->GetSymbolsOfType(ImportAddressSymbol).size() == 3U, "expected 3 ImportAddressSymbols");
  CHECK_MSG(bv->GetSymbolsOfType(ImportedFunctionSymbol).size() == 3U, "expected 3 ImportedFunctionSymbols");

  auto f_memmove = bv->GetAnalysisFunction(nx64, 0x7100000020ULL);
  auto f_lock = bv->GetAnalysisFunction(nx64, 0x7100000040ULL);
  auto f_audio = bv->GetAnalysisFunction(nx64, 0x7100000060ULL);
  REQUIRE(f_memmove && f_lock && f_audio);

  const std::string h_memmove_0 = dump_hlil(f_memmove);
  const std::string h_lock_0 = dump_hlil(f_lock);
  CHECK_MSG(h_memmove_0.find("memmove") != std::string::npos && h_memmove_0.find("jump(") == std::string::npos,
            "external PLT tailcall memmove degraded to jump:\n" << h_memmove_0);
  CHECK_MSG(h_lock_0.find("pthread_mutex_lock") != std::string::npos && h_lock_0.find("jump(") == std::string::npos &&
                h_lock_0.find("0x18") != std::string::npos,
            "external PLT tailcall pthread_mutex_lock degraded or DCE'd arg:\n" << h_lock_0);

  // 3. First verify unmodified .bndb save & reopen preserves exact External/ImportAddress/ImportedFunction counts!
  const std::string tmp_clean =
      (std::filesystem::temp_directory_path() / "armgame_test_nx_extern_reopen_clean.bndb").string();
  std::filesystem::remove(tmp_clean);
  REQUIRE(bv->CreateDatabase(tmp_clean));
  {
    auto rclean = Load(tmp_clean, true);
    REQUIRE(rclean != nullptr);
    rclean->UpdateAnalysisAndWait();
    CHECK_MSG(rclean->GetSymbolsOfType(ExternalSymbol).size() == 5U,
              "unmodified reopen ExternalSymbol count mismatch, got "
                  << rclean->GetSymbolsOfType(ExternalSymbol).size());
    CHECK_MSG(rclean->GetSymbolsOfType(ImportAddressSymbol).size() == 3U,
              "unmodified reopen ImportAddressSymbol count mismatch");
    CHECK_MSG(rclean->GetSymbolsOfType(ImportedFunctionSymbol).size() == 3U,
              "unmodified reopen ImportedFunctionSymbol count mismatch");
    rclean->GetFile()->Close();
  }
  std::filesystem::remove(tmp_clean);

  // 4. User prototype, can_return=false, and user rename on PLT stubs MUST propagate to callers!
  auto plt_memmove = bv->GetAnalysisFunction(nx64, 0x7100000100ULL);
  auto plt_audio = bv->GetAnalysisFunction(nx64, 0x7100000120ULL);
  REQUIRE(plt_memmove && plt_audio);
  auto vp = Type::PointerType(8, Type::VoidType());
  auto cc64 = nx64->GetDefaultCallingConvention();
  plt_audio->SetUserType(Type::FunctionType(Type::VoidType(), cc64, {{"audio_out", vp}}));
  plt_audio->SetCanReturn(false);
  bv->DefineUserSymbol(new Symbol(ImportedFunctionSymbol, "my_memmove", 0x7100000100ULL));

  // Also test user rename on an .extern symbol survives reopen (user symbol takes precedence at address)!
  auto pure_sym = bv->GetSymbolByRawName("__cxa_pure_virtual");
  REQUIRE(pure_sym != nullptr);
  const uint64_t pure_addr = pure_sym->GetAddress();
  bv->DefineUserSymbol(new Symbol(ExternalSymbol, "user_pure_virt", pure_addr));

  auto ztv_sym = bv->GetSymbolByRawName("_ZTVN10__cxxabiv117__class_type_infoE");
  REQUIRE(ztv_sym != nullptr);
  const uint64_t ztv_addr = ztv_sym->GetAddress();

  bv->UpdateAnalysisAndWait();
  const size_t ext_count_with_user = bv->GetSymbolsOfType(ExternalSymbol).size();
  const size_t imp_count_with_user = bv->GetSymbolsOfType(ImportedFunctionSymbol).size();
  const std::string h_memmove_1 = dump_hlil(f_memmove);
  const std::string h_audio_1 = dump_hlil(f_audio);
  CHECK_MSG(h_memmove_1.find("my_memmove") != std::string::npos,
            "user rename on PLT stub did not propagate:\n" << h_memmove_1);
  CHECK_MSG(h_audio_1.find("StopAudioOut(arg1 + 0xea8)") != std::string::npos,
            "1-arg user prototype on PLT stub did not suppress phantom arg2:\n" << h_audio_1);
  CHECK_MSG(h_audio_1.find("return 1") == std::string::npos,
            "can_return=false on PLT stub did not eliminate dead post-call return 1:\n" << h_audio_1);

  // 5. .bndb save & reopen MUST preserve ALL .extern ExternalSymbols, user renames, and clean PLT HLIL!
  const std::string tmp_path =
      (std::filesystem::temp_directory_path() / "armgame_test_nx_extern_reopen.bndb").string();
  std::filesystem::remove(tmp_path);
  REQUIRE(bv->CreateDatabase(tmp_path));
  bv->GetFile()->Close();

  auto rbv = Load(tmp_path, true);
  REQUIRE(rbv != nullptr);
  rbv->UpdateAnalysisAndWait();

  CHECK_MSG(rbv->GetSymbolsOfType(ExternalSymbol).size() == ext_count_with_user,
            "ExternalSymbol count changed on reopen! expected " << ext_count_with_user << ", got "
                                                                << rbv->GetSymbolsOfType(ExternalSymbol).size());
  CHECK_MSG(rbv->GetSymbolsOfType(ImportAddressSymbol).size() == 3U, "ImportAddressSymbols changed on reopen");
  CHECK_MSG(rbv->GetSymbolsOfType(ImportedFunctionSymbol).size() == imp_count_with_user,
            "ImportedFunctionSymbol count changed on reopen! expected "
                << imp_count_with_user << ", got " << rbv->GetSymbolsOfType(ImportedFunctionSymbol).size());
  auto rztv = rbv->GetSymbolByAddress(ztv_addr);
  CHECK_MSG(rztv && rztv->GetType() == ExternalSymbol &&
                rztv->GetRawName() == "_ZTVN10__cxxabiv117__class_type_infoE",
            "reopened _ZTV ExternalSymbol missing at " << std::hex << ztv_addr);
  auto rpure = rbv->GetSymbolByAddress(pure_addr);
  CHECK_MSG(rpure && rpure->GetShortName() == "user_pure_virt",
            "reopened user rename on .extern lost");

  const std::string rh_lock = dump_hlil(rbv->GetAnalysisFunction(nx64, 0x7100000040ULL));
  const std::string rh_audio = dump_hlil(rbv->GetAnalysisFunction(nx64, 0x7100000060ULL));
  const std::string rh_memmove = dump_hlil(rbv->GetAnalysisFunction(nx64, 0x7100000020ULL));
  CHECK_MSG(rh_lock.find("pthread_mutex_lock") != std::string::npos && rh_lock.find("jump(") == std::string::npos,
            "reopened tailcall degraded:\n" << rh_lock);
  CHECK_MSG(rh_memmove.find("my_memmove") != std::string::npos,
            "reopened user rename on PLT stub lost:\n" << rh_memmove);
  CHECK_MSG(rh_audio.find("StopAudioOut(arg1 + 0xea8)") != std::string::npos &&
                rh_audio.find("return 1") == std::string::npos,
            "reopened PLT user prototype / noreturn lost:\n" << rh_audio);

  rbv->GetFile()->Close();
  std::filesystem::remove(tmp_path);
}

TEST_CASE("Switch AArch32 NSO0 ARM32 PLT scans external vs local stubs cleanly and Kip1View opens") {
  // 1. AArch32 Switch NSO0 with 1 external ARM32 PLT stub + 1 local ARM32 PLT stub.
  std::vector<uint8_t> flat(0x3000, 0);
  put32(flat, 0x00, {0xEA000006U, 0x100U}); // b +0x20; mod0_off = 0x100
  // +0x20: caller: push {lr}; bl +0x80 (ext_arm32_fn); bl +0x90 (local_arm32_fn); pop {pc}
  put32(flat, 0x20, {0xE92D4000U, 0xEB000015U, 0xEB000018U, 0xE8BD8000U});
  // +0x40: local_arm32_fn: mov r0, #0x33; bx lr
  put32(flat, 0x40, {0xE3A00033U, 0xE12FFF1EU});
  // +0x80: ARM32 PLT #1 -> GOT +0x2200 (ext_arm32_fn)
  put32(flat, 0x80, {0xE28FC600U, 0xE28CCA02U, 0xE5BCF178U});
  // +0x90: ARM32 PLT #2 -> GOT +0x2204 (local_arm32_fn)
  put32(flat, 0x90, {0xE28FC600U, 0xE28CCA02U, 0xE5BCF16CU});

  std::memcpy(flat.data() + 0x100, "MOD0", 4);
  wr_u32_le(flat.data() + 0x104, 0x2000 - 0x100);
  wr_u32_le(flat.data() + 0x108, 0x3000 - 0x100);
  wr_u32_le(flat.data() + 0x10C, 0x3000 - 0x100);

  const std::string strtab("\0ext_arm32_fn\0local_arm32_fn\0", 29);
  std::memcpy(flat.data() + 0x1000, strtab.data(), strtab.size());
  // 32-bit Elf32_Sym @ +0x1100 (16B each): [1]=ext_arm32_fn (UNDEF), [2]=local_arm32_fn (+0x40)
  uint8_t* s1 = flat.data() + 0x1100 + 16;
  wr_u32_le(s1 + 0, 1); s1[12] = (1U << 4) | 2U; wr_u16_le(s1 + 14, 0);
  uint8_t* s2 = flat.data() + 0x1100 + 32;
  wr_u32_le(s2 + 0, 14); wr_u32_le(s2 + 4, 0x40); wr_u32_le(s2 + 8, 8); s2[12] = (1U << 4) | 2U; wr_u16_le(s2 + 14, 1);

  wr_u32_le(flat.data() + 0x1200, 1);
  wr_u32_le(flat.data() + 0x1204, 3);
  // 32-bit Elf32_Rel JMPREL @ +0x1300 (8B each): R_ARM_JUMP_SLOT = 22
  wr_u32_le(flat.data() + 0x1300, 0x2200U); wr_u32_le(flat.data() + 0x1304, (1U << 8) | 22U);
  wr_u32_le(flat.data() + 0x1308, 0x2204U); wr_u32_le(flat.data() + 0x130C, (2U << 8) | 22U);

  size_t dpos = 0x2000;
  auto push_dyn32 = [&](uint32_t tag, uint32_t val) {
    wr_u32_le(flat.data() + dpos, tag);
    wr_u32_le(flat.data() + dpos + 4, val);
    dpos += 8;
  };
  push_dyn32(4, 0x1200);   // DT_HASH
  push_dyn32(5, 0x1000);   // DT_STRTAB
  push_dyn32(10, 0x100);   // DT_STRSZ
  push_dyn32(6, 0x1100);   // DT_SYMTAB
  push_dyn32(11, 16);      // DT_SYMENT
  push_dyn32(3, 0x2200);   // DT_PLTGOT
  push_dyn32(23, 0x1300);  // DT_JMPREL
  push_dyn32(2, 16);       // DT_PLTRELSZ
  push_dyn32(20, 17);      // DT_PLTREL = DT_REL
  push_dyn32(19, 8);       // DT_RELENT
  push_dyn32(0, 0);

  std::vector<uint8_t> nso32(0x100 + flat.size(), 0);
  std::memcpy(nso32.data(), "NSO0", 4);
  wr_u32_le(nso32.data() + 0x10, 0x100);  wr_u32_le(nso32.data() + 0x14, 0x0000); wr_u32_le(nso32.data() + 0x18, 0x1000);
  wr_u32_le(nso32.data() + 0x20, 0x1100); wr_u32_le(nso32.data() + 0x24, 0x1000); wr_u32_le(nso32.data() + 0x28, 0x1000);
  wr_u32_le(nso32.data() + 0x30, 0x2100); wr_u32_le(nso32.data() + 0x34, 0x2000); wr_u32_le(nso32.data() + 0x38, 0x1000);
  wr_u32_le(nso32.data() + 0x60, 0x1000);
  wr_u32_le(nso32.data() + 0x64, 0x1000);
  wr_u32_le(nso32.data() + 0x68, 0x1000);
  std::memcpy(nso32.data() + 0x100, flat.data(), flat.size());

  auto nso_vt = BinaryViewType::GetByName("Switch NSO0");
  REQUIRE(nso_vt != nullptr);
  auto bv32 = nso_vt->Create(new BinaryData(new FileMetadata(), nso32.data(), nso32.size()));
  REQUIRE(bv32 && bv32->Init());
  bv32->UpdateAnalysisAndWait();

  CHECK_MSG(bv32->GetDefaultPlatform()->GetName() == "nx-aarch32",
            "expected nx-aarch32, got " << bv32->GetDefaultPlatform()->GetName());
  CHECK_MSG(bv32->GetSymbolsOfType(ExternalSymbol).size() == 1U, "expected 1 ARM32 ExternalSymbol");
  CHECK_MSG(bv32->GetSymbolsOfType(ImportAddressSymbol).size() == 1U, "expected 1 ARM32 ImportAddressSymbol");
  CHECK_MSG(bv32->GetSymbolsOfType(ImportedFunctionSymbol).size() == 1U, "expected 1 ARM32 ImportedFunctionSymbol");

  auto nx32p = Platform::GetByName("nx-aarch32");
  auto caller32 = bv32->GetAnalysisFunction(nx32p, bv32->GetStart() + 0x20ULL);
  REQUIRE(caller32 != nullptr);
  const std::string h32 = dump_hlil(caller32);
  CHECK_MSG(h32.find("ext_arm32_fn") != std::string::npos, "expected external ARM32 PLT call:\n" << h32);
  CHECK_MSG(h32.find("local_arm32_fn") != std::string::npos || h32.find("0x33") != std::string::npos,
            "expected local ARM32 PLT call folded to local_arm32_fn:\n" << h32);

  // 2. Kip1View opens cleanly end-to-end.
  std::vector<uint8_t> kip(0x100 + 0x1000, 0);
  std::memcpy(kip.data(), "KIP1", 4);
  std::memcpy(kip.data() + 4, "MiniKip", 7);
  kip[0x1F] = 0x08; // 64-bit, uncompressed
  wr_u32_le(kip.data() + 0x20, 0);      // text moff
  wr_u32_le(kip.data() + 0x24, 0x1000); // text dsz
  wr_u32_le(kip.data() + 0x28, 0x1000); // text csz
  put32(kip, 0x100, {0xD65F03C0U});     // ret
  auto kip_vt = BinaryViewType::GetByName("Switch KIP1");
  REQUIRE(kip_vt != nullptr);
  auto kip_raw = new BinaryData(new FileMetadata(), kip.data(), kip.size());
  REQUIRE(kip_vt->IsTypeValidForData(kip_raw));
  auto kbv = kip_vt->Create(kip_raw);
  REQUIRE(kbv && kbv->Init());
  CHECK_MSG(kbv->GetDefaultPlatform()->GetName() == "nx-aarch64", "expected nx-aarch64 for 64-bit KIP1");
}

TEST_CASE("Switch .eh_frame_hdr search table, .eh_frame DWARF64/indirect fallback, R_AARCH64_COPY in .bss, TLS, IRELATIVE, and 64-bit DT_REL") {
  // 1. Verify .eh_frame_hdr search table discovers an unreferenced, unexported function at +0x80 on PIE base 0x7100000000.
  auto sm = build_nx64_module(true);
  // Add an unreferenced leaf function at +0x80 (`mov w0, #0x44; ret`) and point .eh_frame_hdr at it.
  put32(sm.flat, 0x80, {0x52800880U, 0xD65F03C0U});
  // .eh_frame_hdr @ +0x1400: ver=1, eh_ptr=omit(0xFF), fde_count=udata4(0x03)=1, table=datarel|sdata4(0x3B)
  wr_u32_le(sm.flat.data() + 0x1404, 1U); // fde_count = 1 (must NOT be rebased by base_addr!)
  wr_u32_le(sm.flat.data() + 0x1408, static_cast<uint32_t>(0x80 - 0x1400));
  wr_u32_le(sm.flat.data() + 0x140C, 0x10U);

  // Add .bss (offset 0x3000, size 0x1000) and test R_AARCH64_COPY @ 0x3010 (in .bss beyond flat.size()),
  // R_AARCH64_TLS_TPREL64 @ 0x2500, R_AARCH64_IRELATIVE @ 0x2508 -> +0x90, and 64-bit DT_REL @ 0x1600!
  put32(sm.flat, 0x90, {0x52800AA0U, 0xD65F03C0U}); // IRELATIVE resolver @ +0x90
  // Extend strtab + symtab with [2] = "copied_global" (UNDEF, object)
  const size_t copy_name_off = 0x40;
  std::memcpy(sm.flat.data() + 0x1000 + copy_name_off, "copied_global\0", 14);
  uint8_t* sym2 = sm.flat.data() + 0x1100 + 2 * 24;
  wr_u32_le(sym2 + 0, static_cast<uint32_t>(copy_name_off));
  sym2[4] = (1U << 4) | 1U; // STB_GLOBAL | STT_OBJECT
  wr_u16_le(sym2 + 6, 0);   // SHN_UNDEF
  wr_u32_le(sm.flat.data() + 0x1204, 3); // DT_HASH nchain = 3

  // DT_RELA @ +0x1500 (3 entries * 24B = 72B):
  //   [0]: R_AARCH64_COPY (1024) at 0x3010 (.bss!) for sym 2
  //   [1]: R_AARCH64_TLS_TPREL64 (1030) at 0x2500
  //   [2]: R_AARCH64_IRELATIVE (1032) at 0x2508 addend=0x90
  wr_u64_le(sm.flat.data() + 0x1500, 0x3010ULL);
  wr_u64_le(sm.flat.data() + 0x1508, (2ULL << 32) | 1024ULL);
  wr_u64_le(sm.flat.data() + 0x1510, 0ULL);

  wr_u64_le(sm.flat.data() + 0x1518, 0x2500ULL);
  wr_u64_le(sm.flat.data() + 0x1520, 1030ULL);
  wr_u64_le(sm.flat.data() + 0x1528, 0ULL);

  wr_u64_le(sm.flat.data() + 0x1530, 0x2508ULL);
  wr_u64_le(sm.flat.data() + 0x1538, 1032ULL);
  wr_u64_le(sm.flat.data() + 0x1540, 0x90ULL);

  // 64-bit DT_REL @ +0x1600 (1 entry * 16B): R_AARCH64_RELATIVE (1027) at 0x2510 with implicit addend 0x20
  wr_u64_le(sm.flat.data() + 0x2510, 0x20ULL);
  wr_u64_le(sm.flat.data() + 0x1600, 0x2510ULL);
  wr_u64_le(sm.flat.data() + 0x1608, 1027ULL);

  // Append DT_RELA/RELASZ/RELAENT and DT_REL/RELSZ/RELENT into .dynamic
  size_t dpos = 0x2000 + 6 * 16;
  auto push_d = [&](uint64_t tag, uint64_t val) {
    wr_u64_le(sm.flat.data() + dpos, tag);
    wr_u64_le(sm.flat.data() + dpos + 8, val);
    dpos += 16;
  };
  push_d(7, 0x1500);  // DT_RELA
  push_d(8, 72);      // DT_RELASZ
  push_d(9, 24);      // DT_RELAENT
  push_d(17, 0x1600); // DT_REL
  push_d(18, 16);     // DT_RELSZ
  push_d(19, 16);     // DT_RELENT
  push_d(0, 0);

  // Wrap into NSO0 with .bss size = 0x1000.
  std::vector<uint8_t> nso(0x100 + sm.flat.size(), 0);
  std::memcpy(nso.data(), "NSO0", 4);
  wr_u32_le(nso.data() + 0x10, 0x100);  wr_u32_le(nso.data() + 0x14, 0x0000); wr_u32_le(nso.data() + 0x18, 0x1000);
  wr_u32_le(nso.data() + 0x20, 0x1100); wr_u32_le(nso.data() + 0x24, 0x1000); wr_u32_le(nso.data() + 0x28, 0x1000);
  wr_u32_le(nso.data() + 0x30, 0x2100); wr_u32_le(nso.data() + 0x34, 0x2000); wr_u32_le(nso.data() + 0x38, 0x1000);
  wr_u32_le(nso.data() + 0x3C, 0x1000); // bss_size
  wr_u32_le(nso.data() + 0x60, 0x1000);
  wr_u32_le(nso.data() + 0x64, 0x1000);
  wr_u32_le(nso.data() + 0x68, 0x1000);
  std::memcpy(nso.data() + 0x100, sm.flat.data(), sm.flat.size());

  auto nso_vt = BinaryViewType::GetByName("Switch NSO0");
  REQUIRE(nso_vt != nullptr);
  auto bv = nso_vt->Create(new BinaryData(new FileMetadata(), nso.data(), nso.size()));
  REQUIRE(bv && bv->Init());
  bv->UpdateAnalysisAndWait();

  const uint64_t base = bv->GetStart();
  auto nx64 = Platform::GetByName("nx-aarch64");
  REQUIRE(nx64 != nullptr);
  CHECK_MSG(bv->GetAnalysisFunction(nx64, base + 0x80ULL) != nullptr,
            ".eh_frame_hdr search table failed to discover unreferenced function at +0x80");
  CHECK_MSG(bv->GetAnalysisFunction(nx64, base + 0x90ULL) != nullptr,
            "R_AARCH64_IRELATIVE failed to seed resolver at +0x90");
  auto copy_sym = bv->GetSymbolByAddress(base + 0x3010ULL);
  CHECK_MSG(copy_sym && copy_sym->GetType() == ImportedDataSymbol && copy_sym->GetRawName() == "copied_global",
            "R_AARCH64_COPY in .bss failed to define ImportedDataSymbol at +0x3010");
  DataVariable tls_dv;
  CHECK_MSG(bv->GetDataVariableAtAddress(base + 0x2500ULL, tls_dv),
            "R_AARCH64_TLS_TPREL64 failed to define TLS slot DataVariable at +0x2500");
  uint64_t rel_val = 0;
  REQUIRE(read_view_u64(bv, base + 0x2510ULL, rel_val));
  CHECK_MSG(rel_val == base + 0x20ULL,
            "64-bit DT_REL R_AARCH64_RELATIVE failed: got 0x" << std::hex << rel_val);

  // 2. Direct unit test of .eh_frame DWARF64 CIE/FDE fallback walker with DW_EH_PE_indirect (0x9B).
  NxModuleImage ehmod;
  ehmod.base_addr = 0x7100000000ULL;
  ehmod.text = {0, 0x1000};
  ehmod.flat.assign(0x2000, 0);
  ehmod.mod0 = NxMod0Info{};
  ehmod.mod0->eh_frame_hdr_start_va = ehmod.base_addr + 0x1400ULL;
  ehmod.mod0->eh_frame_hdr_end_va = ehmod.base_addr + 0x1420ULL;
  // .eh_frame_hdr @ +0x1400: ver=1, eh_ptr=pcrel|sdata4(0x1B) -> +0x1500, fde_count=omit(0xFF), table=omit(0xFF)
  ehmod.flat[0x1400] = 1;
  ehmod.flat[0x1401] = 0x1B;
  ehmod.flat[0x1402] = 0xFF;
  ehmod.flat[0x1403] = 0xFF;
  wr_u32_le(ehmod.flat.data() + 0x1404, static_cast<uint32_t>(0x1500 - 0x1404));
  // Indirect pointer slot @ +0x1700 holding target VA `base + 0x140`
  wr_u64_le(ehmod.flat.data() + 0x1700, ehmod.base_addr + 0x140ULL);
  // DWARF64 CIE @ +0x1500: length=0xFFFFFFFF, len64=18, cie_id=0 (8B), ver=1, aug="zR\0", caf=1, daf=1, ra=30, aug_len=1, fde_enc=0x9B (pcrel|sdata4|indirect)
  size_t p = 0x1500;
  wr_u32_le(ehmod.flat.data() + p, 0xFFFFFFFFU); p += 4;
  wr_u64_le(ehmod.flat.data() + p, 18ULL); p += 8; // body = 8(id)+1(ver)+3("zR\0")+1(caf)+1(daf)+1(ra)+1(alen)+1(enc)+1(pad) = 18
  wr_u64_le(ehmod.flat.data() + p, 0ULL); p += 8;
  ehmod.flat[p++] = 1;
  ehmod.flat[p++] = 'z'; ehmod.flat[p++] = 'R'; ehmod.flat[p++] = 0;
  ehmod.flat[p++] = 1; ehmod.flat[p++] = 1; ehmod.flat[p++] = 30;
  ehmod.flat[p++] = 1; ehmod.flat[p++] = 0x9B; ehmod.flat[p++] = 0;
  // DWARF64 FDE right after CIE: length=0xFFFFFFFF, len64=16, cie_ptr=(body - 0x1500), pc_begin=pcrel to 0x1700
  const size_t fde_body = p + 12;
  wr_u32_le(ehmod.flat.data() + p, 0xFFFFFFFFU); p += 4;
  wr_u64_le(ehmod.flat.data() + p, 16ULL); p += 8;
  wr_u64_le(ehmod.flat.data() + p, static_cast<uint64_t>(fde_body - 0x1500)); p += 8;
  const int32_t pc_rel = static_cast<int32_t>(0x1700 - static_cast<int64_t>(p));
  wr_u32_le(ehmod.flat.data() + p, static_cast<uint32_t>(pc_rel)); p += 4;
  wr_u32_le(ehmod.flat.data() + p, 0x20U); p += 4;
  wr_u32_le(ehmod.flat.data() + p, 0U); // terminator

  const auto eh_fns = parse_nx_unwind_functions(ehmod, true);
  REQUIRE(eh_fns.size() == 1U);
  CHECK_MSG(eh_fns[0] == ehmod.base_addr + 0x140ULL,
            "DWARF64 .eh_frame indirect FDE returned wrong address: 0x" << std::hex << eh_fns[0]);
}

TEST_CASE("Switch NXEXE v2 rejects overflowing base_addr near UINT64_MAX") {
  // Build minimal valid NXEXE v2 container (0x28 header + 1x 0x60 module entry + strtab + 0x100 payload)
  // with module base_addr near UINT64_MAX so base_addr + size / mod_end + 0x1000 overflows uint64_t.
  std::vector<uint8_t> buf(0x28 + 0x60 + 0x10 + 0x100, 0);
  std::memcpy(buf.data(), "NXEXE\0\0\0", 8);
  wr_u32_le(buf.data() + 0x08, 2);    // version 2
  wr_u32_le(buf.data() + 0x0C, 0);    // flags (64-bit)
  wr_u32_le(buf.data() + 0x10, 1);    // num_mods = 1
  wr_u32_le(buf.data() + 0x14, 0);    // num_syms = 0
  wr_u32_le(buf.data() + 0x18, 0x88); // strtab_off
  wr_u32_le(buf.data() + 0x1C, 0x10); // strtab_size
  wr_u64_le(buf.data() + 0x20, 0);    // hdr.base_addr

  // strtab @ 0x88: "main\0"
  std::memcpy(buf.data() + 0x88, "main", 5);

  // Module entry @ 0x28
  uint8_t* mp = buf.data() + 0x28;
  wr_u32_le(mp + 0x00, 1);                     // NxModuleKind::Nso
  wr_u32_le(mp + 0x04, 0);                     // name_off = 0 ("main")
  wr_u64_le(mp + 0x08, UINT64_MAX - 0x800ULL); // overflowing base_addr!
  wr_u32_le(mp + 0x10, 0x98);                  // payload_off
  wr_u32_le(mp + 0x14, 0x100);                 // payload_size
  wr_u32_le(mp + 0x18, 0);                     // text_off
  wr_u32_le(mp + 0x1C, 0x100);                 // text_size

  auto vt = BinaryViewType::GetByName("Switch NXEXE");
  REQUIRE(vt != nullptr);
  Ref<BinaryView> raw = new BinaryData(new FileMetadata(), buf.data(), buf.size());
  REQUIRE(vt->IsTypeValidForData(raw));
  auto bv = vt->Create(raw);
  // BinaryViewType::Create runs Init() internally and returns nullptr when Init() fails!
  CHECK_MSG(!bv, "expected Switch NXEXE Create/Init to reject overflowing base_addr near UINT64_MAX");
}

} // namespace

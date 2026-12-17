#include "loader/nds_format.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>
#include <set>
#include <sstream>

#include "loader/common.hpp"
#include "loader/decompress.hpp"
#include "loader/gba_format.hpp"
#include "util.hpp"

namespace armgame::loader {

namespace {

constexpr uint32_t kNitroMagicBe = 0xDEC00621U;
constexpr uint32_t kNitroMagicLe = 0x2106C0DEU;
constexpr uint32_t kTwlMagicBe = 0xDEC01463U;
constexpr uint32_t kTwlMagicLe = 0x6314C0DEU;

bool is_plausible_nds_vma(uint32_t addr) {
  // ITCM (0x01FF8000..0x02000000), Main RAM (0x02000000..0x03000000), WRAM/NWRAM (0x03000000..0x04000000)
  return (addr >= 0x01FF8000U && addr < 0x04000000U);
}

bool validate_build_info(const NdsBuildInfo& bi, uint32_t ram_addr, size_t prog_len) {
  if (bi.autoload_list_start < ram_addr || bi.autoload_list_end < bi.autoload_list_start) return false;
  if (bi.autoload_start < ram_addr) return false;
  if (bi.static_bss_start > bi.static_bss_end) return false;
  if (bi.compressed_static_end != 0) {
    if (bi.compressed_static_end <= ram_addr ||
        bi.compressed_static_end - ram_addr > prog_len + 0x100000U) {
      return false;
    }
  }
  // Upper sanity limit (16 MiB DSi Main RAM).
  if (bi.autoload_list_end - ram_addr > 0x01000000U) return false;
  if (bi.autoload_start - ram_addr > 0x01000000U) return false;
  return true;
}

bool read_build_info_at(const uint8_t* prog_bytes, size_t prog_len, uint32_t ram_addr, size_t off,
                        bool short_arm7, NdsBuildInfo& out) {
  const size_t need = short_arm7 ? 0x18U : 0x24U;
  if (off + need > prog_len) return false;
  NdsBuildInfo bi;
  bi.struct_va = ram_addr + static_cast<uint32_t>(off);
  bi.autoload_list_start = rd_u32_le(prog_bytes + off + 0x00);
  bi.autoload_list_end = rd_u32_le(prog_bytes + off + 0x04);
  bi.autoload_start = rd_u32_le(prog_bytes + off + 0x08);
  bi.static_bss_start = rd_u32_le(prog_bytes + off + 0x0C);
  bi.static_bss_end = rd_u32_le(prog_bytes + off + 0x10);
  bi.compressed_static_end = rd_u32_le(prog_bytes + off + 0x14);
  bi.is_arm7_short = short_arm7;
  if (!short_arm7) {
    bi.sdk_version_id = rd_u32_le(prog_bytes + off + 0x18);
  }
  if (!validate_build_info(bi, ram_addr, prog_len)) return false;
  out = bi;
  return true;
}

bool ranges_overlap(uint64_t a_start, uint64_t a_size, uint64_t b_start, uint64_t b_size) {
  if (a_size == 0 || b_size == 0) return false;
  const uint64_t a_end = (a_size > UINT64_MAX - a_start) ? UINT64_MAX : (a_start + a_size);
  const uint64_t b_end = (b_size > UINT64_MAX - b_start) ? UINT64_MAX : (b_start + b_size);
  return a_start < b_end && b_start < a_end;
}

} // namespace

bool parse_nds_header(const uint8_t* data, size_t avail_len, size_t total_file_size, NdsRomHeader& out) {
  if (!data || avail_len < 0x160U || total_file_size < 0x160U) return false;

  const uint16_t logo_crc = rd_u16_le(data + 0x15C);
  const uint16_t header_crc = rd_u16_le(data + 0x15E);
  if (crc16_modbus(data + 0x0C0, 156) != logo_crc) return false;
  if (crc16_modbus(data + 0x000, 0x15E) != header_crc) return false;

  NdsRomHeader h;
  h.title = clean_ascii(data + 0x00, 12);
  h.game_code = clean_ascii(data + 0x0C, 4);
  h.maker_code = clean_ascii(data + 0x10, 2);
  h.unit_code = data[0x12];
  h.rom_version = data[0x1E];
  h.autostart = data[0x1F];

  h.arm9.rom_offset = rd_u32_le(data + 0x20);
  h.arm9.entry_address = rd_u32_le(data + 0x24);
  h.arm9.ram_address = rd_u32_le(data + 0x28);
  h.arm9.size = rd_u32_le(data + 0x2C);

  h.arm7.rom_offset = rd_u32_le(data + 0x30);
  h.arm7.entry_address = rd_u32_le(data + 0x34);
  h.arm7.ram_address = rd_u32_le(data + 0x38);
  h.arm7.size = rd_u32_le(data + 0x3C);

  // Sanity-check ARM9/ARM7 bounds against file size.
  if (h.arm9.size == 0 || static_cast<uint64_t>(h.arm9.rom_offset) + h.arm9.size > total_file_size) {
    return false;
  }
  if (h.arm7.size == 0 || static_cast<uint64_t>(h.arm7.rom_offset) + h.arm7.size > total_file_size) {
    return false;
  }

  h.fnt_offset = rd_u32_le(data + 0x40);
  h.fnt_size = rd_u32_le(data + 0x44);
  h.fat_offset = rd_u32_le(data + 0x48);
  h.fat_size = rd_u32_le(data + 0x4C);
  h.arm9_ovl_offset = rd_u32_le(data + 0x50);
  h.arm9_ovl_size = rd_u32_le(data + 0x54);
  h.arm7_ovl_offset = rd_u32_le(data + 0x58);
  h.arm7_ovl_size = rd_u32_le(data + 0x5C);
  h.secure_area_crc = rd_u16_le(data + 0x6C);
  h.arm9_autoload_hook = rd_u32_le(data + 0x70);
  h.arm7_autoload_hook = rd_u32_le(data + 0x74);
  h.total_rom_size = rd_u32_le(data + 0x80);
  h.rom_header_size = rd_u32_le(data + 0x84);
  h.arm9_build_info_off = rd_u32_le(data + 0x88);
  h.arm7_build_info_off = rd_u32_le(data + 0x8C);
  h.logo_crc = logo_crc;
  h.header_crc = header_crc;

  if ((h.unit_code & 0x02U) != 0U && avail_len >= 0x240U) {
    h.is_dsi = true;
    for (size_t i = 0; i < 5; ++i) h.mbk1_5[i] = rd_u32_le(data + 0x180 + i * 4U);
    for (size_t i = 0; i < 3; ++i) h.mbk6_8_arm9[i] = rd_u32_le(data + 0x194 + i * 4U);
    for (size_t i = 0; i < 3; ++i) h.mbk6_8_arm7[i] = rd_u32_le(data + 0x1A0 + i * 4U);
    h.mbk9 = rd_u32_le(data + 0x1AC);
    h.dsi_flags = data[0x1BF];
    h.modcrypt_flag = (h.dsi_flags & 0x02U) != 0U;

    h.arm9i.rom_offset = rd_u32_le(data + 0x1C0);
    h.arm9i.ram_address = rd_u32_le(data + 0x1C8);
    h.arm9i.size = rd_u32_le(data + 0x1CC);

    h.arm7i.rom_offset = rd_u32_le(data + 0x1D0);
    h.arm7i.ram_address = rd_u32_le(data + 0x1D8);
    h.arm7i.size = rd_u32_le(data + 0x1DC);

    h.arm9_twl_build_info_off = rd_u32_le(data + 0x218);
    h.arm7_twl_build_info_off = rd_u32_le(data + 0x21C);
    h.modcrypt1_off = rd_u32_le(data + 0x220);
    h.modcrypt1_size = rd_u32_le(data + 0x224);
    h.modcrypt2_off = rd_u32_le(data + 0x228);
    h.modcrypt2_size = rd_u32_le(data + 0x22C);
  }

  out = std::move(h);
  return true;
}

NdsSecureAreaState inspect_nds_secure_area(const NdsRomHeader& hdr, const uint8_t* arm9_bytes,
                                           size_t arm9_len) {
  if (hdr.arm9.rom_offset != 0x4000U || !arm9_bytes || arm9_len < 0x800U) {
    return NdsSecureAreaState::NotApplicable;
  }
  const uint32_t w0 = rd_u32_le(arm9_bytes + 0);
  const uint32_t w1 = rd_u32_le(arm9_bytes + 4);
  if (w0 == 0xE7FFDEFFU && w1 == 0xE7FFDEFFU) return NdsSecureAreaState::Decrypted;
  if (std::memcmp(arm9_bytes, "encryObj", 8) == 0) return NdsSecureAreaState::Decrypted;

  bool first256_zero = true;
  for (size_t i = 0; i < 256; ++i) {
    if (arm9_bytes[i] != 0) {
      first256_zero = false;
      break;
    }
  }
  if (first256_zero) return NdsSecureAreaState::Decrypted;

  const size_t crc_len = std::min<size_t>(arm9_len, 0x4000U);
  if (crc16_modbus(arm9_bytes, crc_len) == hdr.secure_area_crc) {
    return NdsSecureAreaState::Encrypted;
  }
  return NdsSecureAreaState::Unknown;
}

std::optional<NdsBuildInfo> find_nds_build_info(const NdsRomHeader& hdr, bool is_arm9,
                                                const uint8_t* prog_bytes, size_t prog_len,
                                                const uint8_t* footer12, size_t footer_len) {
  if (!prog_bytes || prog_len < 0x18U) return std::nullopt;
  const NdsArmBinary& prog = is_arm9 ? hdr.arm9 : hdr.arm7;
  const uint32_t hdr_off = is_arm9 ? hdr.arm9_build_info_off : hdr.arm7_build_info_off;
  NdsBuildInfo bi;

  // 1. Header field 0x88 (ARM9) / 0x8C (ARM7).
  // Try BOTH `hdr_off` directly (relative inside binary) and `hdr_off - prog.rom_offset` (absolute ROM offset).
  // On ARM9, prefer candidates backed by the NitroSDK magic (`0xDEC00621`/`0x2106C0DE`) so a coincidental
  // offset does not shadow the real BuildInfo.
  if (hdr_off != 0) {
    std::vector<uint32_t> cands;
    cands.push_back(hdr_off);
    if (hdr_off >= prog.rom_offset && prog.rom_offset != 0) cands.push_back(hdr_off - prog.rom_offset);

    if (is_arm9) {
      for (uint32_t rel : cands) {
        if (static_cast<uint64_t>(rel) + 0x24ULL <= prog_len &&
            rd_u32_le(prog_bytes + rel + 0x1C) == kNitroMagicBe &&
            rd_u32_le(prog_bytes + rel + 0x20) == kNitroMagicLe &&
            read_build_info_at(prog_bytes, prog_len, prog.ram_address, rel, false, bi)) {
          return bi;
        }
      }
    } else {
      for (uint32_t rel : cands) {
        if (read_build_info_at(prog_bytes, prog_len, prog.ram_address, rel, true, bi)) return bi;
        if (read_build_info_at(prog_bytes, prog_len, prog.ram_address, rel, false, bi)) return bi;
      }
    }
  }

  // 2. ARM9 12-byte Nitro footer immediately following ARM9 binary in ROM (`0xDEC00621`, `params_off`, `hmac_off`).
  if (is_arm9 && footer12 && footer_len >= 12U && rd_u32_le(footer12) == kNitroMagicBe) {
    const uint32_t params_off = rd_u32_le(footer12 + 4);
    if (read_build_info_at(prog_bytes, prog_len, prog.ram_address, params_off, false, bi)) return bi;
  }

  // 3. Scan binary for NitroSDK ModuleParams magic (`0xDEC00621` at +0x1C, `0x2106C0DE` at +0x20).
  for (size_t off = 0; off + 0x24U <= prog_len; off += 4U) {
    if (rd_u32_le(prog_bytes + off + 0x1C) == kNitroMagicBe &&
        rd_u32_le(prog_bytes + off + 0x20) == kNitroMagicLe) {
      if (read_build_info_at(prog_bytes, prog_len, prog.ram_address, off, false, bi)) return bi;
    }
  }

  // 4. ARM7 fallback: NitroSDK CRT0 stores BuildInfo pointer at `autoload_hook - 4` or in early literal pool.
  if (!is_arm9) {
    if (static_cast<uint64_t>(hdr.arm7_autoload_hook) >= static_cast<uint64_t>(prog.ram_address) + 4ULL &&
        static_cast<uint64_t>(hdr.arm7_autoload_hook - prog.ram_address) <= prog_len) {
      const size_t ptr_off = static_cast<size_t>(hdr.arm7_autoload_hook - prog.ram_address - 4U);
      const uint32_t candidate_va = rd_u32_le(prog_bytes + ptr_off);
      if (candidate_va >= prog.ram_address &&
          static_cast<uint64_t>(candidate_va - prog.ram_address) + 0x18ULL <= prog_len) {
        if (read_build_info_at(prog_bytes, prog_len, prog.ram_address,
                               static_cast<size_t>(candidate_va - prog.ram_address), true, bi)) {
          return bi;
        }
      }
    }
    // Scan first 512 bytes for ARM7 CRT0 `ldr r0, [pc, #imm]` pointing to a valid 24-byte BuildInfo.
    const size_t scan_end = std::min<size_t>(prog_len, 0x200U) & ~size_t{3};
    for (size_t off = 0; off + 4U <= scan_end; off += 4U) {
      const uint32_t w = rd_u32_le(prog_bytes + off);
      // `ldr r0, [pc, #imm12]` (`0xE59F0xxx`)
      if ((w & 0xFFFFF000U) == 0xE59F0000U) {
        const size_t pool = off + 8U + (w & 0xFFFU);
        if (pool + 4U <= prog_len) {
          const uint32_t va = rd_u32_le(prog_bytes + pool);
          if (va >= prog.ram_address && static_cast<uint64_t>(va - prog.ram_address) + 0x18ULL <= prog_len) {
            if (read_build_info_at(prog_bytes, prog_len, prog.ram_address,
                                   static_cast<size_t>(va - prog.ram_address), true, bi)) {
              // Extra validation: autoload_list_start < autoload_list_end for ARM7 autoloads.
              if (bi.autoload_list_end > bi.autoload_list_start &&
                  ((bi.autoload_list_end - bi.autoload_list_start) % 12U == 0U ||
                   (bi.autoload_list_end - bi.autoload_list_start) % 16U == 0U)) {
                return bi;
              }
            }
          }
        }
      }
    }
  }
  return std::nullopt;
}

std::optional<NdsDsiBuildInfo> find_nds_dsi_build_info(const NdsRomHeader& hdr, bool is_arm9,
                                                       const uint8_t* prog_bytes, size_t prog_len) {
  if (!hdr.is_dsi || !prog_bytes || prog_len < 0x18U) return std::nullopt;
  const NdsArmBinary& base_prog = is_arm9 ? hdr.arm9 : hdr.arm7;
  const NdsArmBinary& ext_prog = is_arm9 ? hdr.arm9i : hdr.arm7i;
  const uint32_t hdr_off = is_arm9 ? hdr.arm9_twl_build_info_off : hdr.arm7_twl_build_info_off;

  auto try_at = [&](size_t off) -> std::optional<NdsDsiBuildInfo> {
    if (off + 0x18U > prog_len) return std::nullopt;
    if (rd_u32_le(prog_bytes + off + 0x10) != kTwlMagicBe ||
        rd_u32_le(prog_bytes + off + 0x14) != kTwlMagicLe) {
      return std::nullopt;
    }
    NdsDsiBuildInfo d;
    d.struct_va = base_prog.ram_address + static_cast<uint32_t>(off);
    d.ltd_autoload_list_start = rd_u32_le(prog_bytes + off + 0x00);
    d.ltd_autoload_list_end = rd_u32_le(prog_bytes + off + 0x04);
    d.ltd_autoload_start = rd_u32_le(prog_bytes + off + 0x08);
    d.compressed_static_end = rd_u32_le(prog_bytes + off + 0x0C);
    if (d.ltd_autoload_list_end < d.ltd_autoload_list_start) return std::nullopt;
    if (ext_prog.size > 0 && d.compressed_static_end != 0 &&
        d.compressed_static_end < ext_prog.ram_address) {
      return std::nullopt;
    }
    return d;
  };

  if (hdr_off != 0) {
    if (auto res = try_at(hdr_off)) return res;
    if (hdr_off >= base_prog.rom_offset && base_prog.rom_offset != 0) {
      if (auto res = try_at(hdr_off - base_prog.rom_offset)) return res;
    }
  }
  for (size_t off = 0; off + 0x18U <= prog_len; off += 4U) {
    if (auto res = try_at(off)) return res;
  }
  return std::nullopt;
}

bool decompress_nds_static_image(std::vector<uint8_t>& buf, uint32_t ram_addr, uint32_t compressed_end) {
  if (compressed_end == 0 || compressed_end <= ram_addr) return false;
  const size_t comp_len = static_cast<size_t>(compressed_end - ram_addr);
  if (comp_len < 8U || comp_len > buf.size()) return false;
  // Uncompressed zero-footer: return false so the caller keeps zero-copy parent-view mapping.
  if ((rd_u32_le(buf.data() + comp_len - 8U) & 0x00FFFFFFU) == 0U) return false;
  auto decomp = decompress_blz8(buf.data(), comp_len);
  if (!decomp) return false;
  // Preserve any uncompressed tail after `compressed_static_end`.
  if (comp_len < buf.size()) {
    decomp->insert(decomp->end(), buf.begin() + static_cast<std::ptrdiff_t>(comp_len), buf.end());
  }
  buf = std::move(*decomp);
  return true;
}

std::vector<NdsAutoloadBlock> extract_nds_autoloads(std::vector<uint8_t>& buf, uint32_t ram_addr,
                                                    uint32_t list_start, uint32_t list_end,
                                                    uint32_t blocks_start) {
  if (list_end <= list_start || list_start < ram_addr || blocks_start < ram_addr) return {};
  const size_t list_off = static_cast<size_t>(list_start - ram_addr);
  const size_t list_end_off = static_cast<size_t>(list_end - ram_addr);
  const size_t blocks_off = static_cast<size_t>(blocks_start - ram_addr);
  if (list_end_off > buf.size() || blocks_off > buf.size()) return {};

  const size_t list_bytes = list_end_off - list_off;

  auto try_parse = [&](size_t stride, bool require_exact_span) -> std::optional<std::vector<NdsAutoloadBlock>> {
    if (list_bytes == 0 || (list_bytes % stride) != 0) return std::nullopt;
    const size_t count = list_bytes / stride;
    if (count > 32U) return std::nullopt;

    uint64_t total_payload = 0;
    std::vector<NdsAutoloadBlock> out;
    out.reserve(count);
    size_t cursor = blocks_off;
    for (size_t i = 0; i < count; ++i) {
      const uint8_t* ep = buf.data() + list_off + i * stride;
      const uint32_t vma = rd_u32_le(ep + 0);
      const uint32_t sz = rd_u32_le(ep + 4);
      const uint32_t ctor = (stride == 16U) ? rd_u32_le(ep + 8) : 0U;
      const uint32_t bss = (stride == 16U) ? rd_u32_le(ep + 12) : rd_u32_le(ep + 8);
      if (!is_plausible_nds_vma(vma)) return std::nullopt;
      if (sz > 0x01000000U || bss > 0x01000000U) return std::nullopt;
      if (stride == 16U && ctor != 0U && ((ctor & 3U) != 0U || !is_plausible_nds_vma(ctor))) {
        return std::nullopt;
      }
      if (cursor + sz > buf.size()) return std::nullopt;
      total_payload += sz;
      NdsAutoloadBlock blk;
      blk.index = static_cast<uint32_t>(i);
      blk.vma = vma;
      blk.bss_size = bss;
      blk.ctor_table_va = ctor;
      blk.is_16byte = (stride == 16U);
      blk.data.assign(buf.begin() + static_cast<std::ptrdiff_t>(cursor),
                      buf.begin() + static_cast<std::ptrdiff_t>(cursor + sz));
      cursor += sz;
      out.push_back(std::move(blk));
    }
    // Reject any autoload block layout overlapping the autoload descriptor list [list_off, list_end_off).
    if (blocks_off > list_off && blocks_off < list_end_off) return std::nullopt;
    if (total_payload > 0 && blocks_off < list_end_off && blocks_off + total_payload > list_off) {
      return std::nullopt;
    }
    if (require_exact_span) {
      if (blocks_off < list_off && blocks_off + total_payload != list_off) return std::nullopt;
      if (blocks_off >= list_end_off && blocks_off + total_payload != buf.size()) return std::nullopt;
    }
    return out;
  };

  std::optional<std::vector<NdsAutoloadBlock>> parsed;
  if ((parsed = try_parse(12U, true)) || (parsed = try_parse(16U, true)) ||
      (parsed = try_parse(12U, false)) || (parsed = try_parse(16U, false))) {
    // Only truncate static Main RAM image when autoload blocks are packed at the tail (after the list);
    // never slice off the autoload list / static code when `blocks_off < list_off`.
    if (blocks_off >= list_end_off && blocks_off < buf.size()) {
      buf.resize(blocks_off);
    }
    return std::move(*parsed);
  }
  return {};
}

bool looks_like_modcrypt_ciphertext(const NdsRomHeader& hdr, bool is_arm9, const uint8_t* data,
                                    size_t len) {
  if (!hdr.is_dsi || !hdr.modcrypt_flag || !data || len < 64U) return false;
  const NdsArmBinary& ext = is_arm9 ? hdr.arm9i : hdr.arm7i;
  const bool in_mc1 = (hdr.modcrypt1_size > 0) &&
                      ranges_overlap(ext.rom_offset, ext.size, hdr.modcrypt1_off, hdr.modcrypt1_size);
  const bool in_mc2 = (hdr.modcrypt2_size > 0) &&
                      ranges_overlap(ext.rom_offset, ext.size, hdr.modcrypt2_off, hdr.modcrypt2_size);
  if (!in_mc1 && !in_mc2) return false;

  // Plaintext ARM/Thumb binaries have strong 0xE condition density or zero-padding/valid pointers;
  // AES-CTR ciphertext is uniformly distributed (~1/16 words have cond==0xE).
  const size_t words = std::min<size_t>(len / 4U, 64U);
  size_t arm_al = 0;
  size_t zero_words = 0;
  for (size_t i = 0; i < words; ++i) {
    const uint32_t w = rd_u32_le(data + i * 4U);
    if (w == 0) ++zero_words;
    if ((w >> 28) == 0xEU) ++arm_al;
  }
  return (arm_al < words / 4U) && (zero_words < words / 8U);
}

std::vector<NdsNwramWindow> compute_dsi_nwram_windows(const NdsRomHeader& hdr, bool is_arm9) {
  if (!hdr.is_dsi) return {};
  const uint32_t cpu = is_arm9 ? 0U : 1U;
  const uint32_t* mbk_range = is_arm9 ? hdr.mbk6_8_arm9 : hdr.mbk6_8_arm7;

  auto bank_has_cpu_slot = [&](int bank_idx) -> bool {
    if (bank_idx == 0) {
      // Bank A: MBK1 (4 slots)
      for (int s = 0; s < 4; ++s) {
        const uint8_t b = static_cast<uint8_t>((hdr.mbk1_5[0] >> (s * 8)) & 0xFFU);
        if ((b & 0x80U) != 0U && (b & 0x03U) == cpu) return true;
      }
      return false;
    }
    // Bank B: MBK2..3 (8 slots), Bank C: MBK4..5 (8 slots)
    const size_t base_reg = (bank_idx == 1) ? 1U : 3U;
    for (int s = 0; s < 8; ++s) {
      const uint8_t b = static_cast<uint8_t>((hdr.mbk1_5[base_reg + (s >> 2)] >> ((s & 3) * 8)) & 0xFFU);
      if ((b & 0x80U) != 0U && (b & 0x03U) == cpu) return true;
    }
    return false;
  };

  std::vector<NdsNwramWindow> raw_windows;
  const char bank_names[3] = {'A', 'B', 'C'};
  for (int num = 0; num < 3; ++num) {
    if (!bank_has_cpu_slot(num)) continue;
    uint32_t val = mbk_range[num];
    uint32_t start = 0;
    uint32_t end = 0;
    uint32_t img_size = 0;
    if (num == 0) {
      val &= ~0xE00FC00FU;
      start = 0x03000000U + (((val >> 4) & 0xFFU) << 16);
      end = 0x03000000U + (((val >> 20) & 0x1FFU) << 16);
      const uint32_t sz_code = (val >> 12) & 0x3U;
      img_size = (sz_code == 0) ? 0U : (0x8000U << sz_code); // 1->64K, 2->128K, 3->256K
    } else {
      val &= ~0xE007C007U;
      start = 0x03000000U + (((val >> 3) & 0x1FFU) << 15);
      end = 0x03000000U + (((val >> 19) & 0x3FFU) << 15);
      const uint32_t sz_code = (val >> 12) & 0x3U;
      if (sz_code == 1U) img_size = 0x8000U;       // 32K
      else if (sz_code == 2U) img_size = 0x10000U; // 64K
      else if (sz_code == 3U) img_size = 0x40000U; // 256K
    }
    if (img_size == 0) continue;
    if (end > 0x04000000U) end = 0x04000000U;
    if (start < 0x03000000U || start >= end) continue;
    const uint32_t clamped_len = std::min<uint32_t>(end - start, img_size);
    if (clamped_len > 0) {
      raw_windows.push_back({bank_names[num], start, clamped_len});
    }
  }

  // Hardware priority: Bank A > Bank B > Bank C. Carve out overlaps deterministically.
  std::vector<NdsNwramWindow> result;
  std::vector<AddrRange> occupied;
  for (const auto& w : raw_windows) {
    for (const auto& piece : subtract_ranges(w.start, w.size, occupied)) {
      result.push_back({w.bank, static_cast<uint32_t>(piece.start),
                        static_cast<uint32_t>(piece.end - piece.start)});
      occupied.push_back(piece);
    }
  }
  return result;
}

std::vector<NdsOverlayEntry> parse_nds_overlays(const uint8_t* ovl_bytes, size_t ovl_len,
                                                const uint8_t* fat_bytes, size_t fat_len,
                                                size_t total_rom_size) {
  if (!ovl_bytes || ovl_len < 32U || !fat_bytes || fat_len < 8U) return {};
  const size_t num_ovl = ovl_len / 32U;
  const size_t num_fat = fat_len / 8U;

  std::vector<NdsOverlayEntry> out;
  out.reserve(num_ovl);
  for (size_t i = 0; i < num_ovl; ++i) {
    const uint8_t* e = ovl_bytes + i * 32U;
    NdsOverlayEntry o;
    o.overlay_id = rd_u32_le(e + 0x00);
    o.ram_address = rd_u32_le(e + 0x04);
    o.ram_size = rd_u32_le(e + 0x08);
    o.bss_size = rd_u32_le(e + 0x0C);
    o.sinit_start = rd_u32_le(e + 0x10);
    o.sinit_end = rd_u32_le(e + 0x14);
    o.file_id = rd_u32_le(e + 0x18);
    o.flags = rd_u32_le(e + 0x1C);

    if (o.file_id < num_fat) {
      const uint32_t fstart = rd_u32_le(fat_bytes + o.file_id * 8U);
      const uint32_t fend = rd_u32_le(fat_bytes + o.file_id * 8U + 4U);
      if (fstart < fend && fend <= total_rom_size) {
        o.rom_start = fstart;
        o.rom_end = fend;
      }
    }
    out.push_back(o);
  }
  std::sort(out.begin(), out.end(),
            [](const NdsOverlayEntry& a, const NdsOverlayEntry& b) { return a.overlay_id < b.overlay_id; });
  return out;
}

std::vector<uint32_t> select_nds_overlays(const std::vector<NdsOverlayEntry>& overlays,
                                          const std::string& spec) {
  if (overlays.empty()) return {};

  std::string s;
  for (char c : spec) {
    if (!std::isspace(static_cast<unsigned char>(c))) {
      s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
  }
  if (s.empty()) s = "auto";
  if (s == "none" || s == "off") return {};

  std::map<uint32_t, const NdsOverlayEntry*> by_id;
  for (const auto& o : overlays) by_id[o.overlay_id] = &o;

  bool fill_auto = false;
  std::string list_part;
  if (s == "auto") {
    fill_auto = true;
  } else if (s.rfind("auto+", 0) == 0) {
    fill_auto = true;
    list_part = s.substr(5);
  } else {
    list_part = s;
  }

  std::vector<uint32_t> explicit_ids;
  if (!list_part.empty()) {
    std::stringstream ss(list_part);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
      if (tok.empty()) continue;
      const size_t dash = tok.find('-');
      if (dash != std::string::npos) {
        try {
          const uint32_t lo = static_cast<uint32_t>(std::stoul(tok.substr(0, dash)));
          const uint32_t hi = static_cast<uint32_t>(std::stoul(tok.substr(dash + 1)));
          for (uint64_t id = lo; id <= hi && id - lo < 4096ULL; ++id) {
            explicit_ids.push_back(static_cast<uint32_t>(id));
          }
        } catch (...) {
        }
      } else {
        try {
          explicit_ids.push_back(static_cast<uint32_t>(std::stoul(tok)));
        } catch (...) {
        }
      }
    }
  }

  std::vector<const NdsOverlayEntry*> chosen;
  std::set<uint32_t> chosen_ids;

  auto try_add = [&](const NdsOverlayEntry* o) {
    if (!o || o->rom_end <= o->rom_start || o->ram_size == 0) return;
    if (chosen_ids.count(o->overlay_id)) return;
    for (const auto* existing : chosen) {
      if (ranges_overlap(o->ram_address, o->total_mem_size(),
                         existing->ram_address, existing->total_mem_size())) {
        return;
      }
    }
    chosen.push_back(o);
    chosen_ids.insert(o->overlay_id);
  };

  // Explicit IDs get priority over their RAM slots.
  for (uint32_t id : explicit_ids) {
    if (auto it = by_id.find(id); it != by_id.end()) try_add(it->second);
  }
  if (fill_auto) {
    for (const auto& o : overlays) try_add(&o);
  }

  std::vector<uint32_t> out(chosen_ids.begin(), chosen_ids.end());
  return out;
}

std::string format_nds_overlay_catalog(const std::vector<NdsOverlayEntry>& overlays) {
  if (overlays.empty()) return "No overlays present.";
  std::map<uint32_t, std::vector<uint32_t>> by_slot;
  for (const auto& o : overlays) by_slot[o.ram_address].push_back(o.overlay_id);

  std::ostringstream oss;
  oss << overlays.size() << " overlay(s) across " << by_slot.size() << " RAM slot(s): ";
  size_t shown_slots = 0;
  for (const auto& [va, ids] : by_slot) {
    if (shown_slots > 0) oss << "; ";
    if (shown_slots >= 8) {
      oss << "... (+" << (by_slot.size() - shown_slots) << " more slots)";
      break;
    }
    oss << hex_u32(va) << "=[";
    size_t i = 0;
    while (i < ids.size()) {
      size_t j = i;
      while (j + 1 < ids.size() && ids[j + 1] == ids[j] + 1) ++j;
      if (i > 0) oss << ",";
      if (j > i + 1) oss << ids[i] << "-" << ids[j];
      else if (j == i + 1) oss << ids[i] << "," << ids[j];
      else oss << ids[i];
      i = j + 1;
    }
    oss << "]";
    ++shown_slots;
  }
  return oss.str();
}

} // namespace armgame::loader

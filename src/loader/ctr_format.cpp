#include "loader/ctr_format.hpp"

#include <algorithm>
#include <cstring>

#include "util.hpp"

namespace armgame::loader {

namespace {

std::string read_cstr_bounded(const uint8_t* base, size_t total_len, uint32_t off, size_t max_len = 512) {
  if (!base || off >= total_len) return {};
  const size_t avail = std::min<size_t>(total_len - off, max_len);
  const char* p = reinterpret_cast<const char*>(base + off);
  return std::string(p, strnlen(p, avail));
}

} // namespace

bool is_cxiexe_v2_magic(const uint8_t* data, size_t len) {
  if (!data || len < kCxiExeHeaderSize) return false;
  return std::memcmp(data, "CXIEXE\0\0", 8) == 0 && rd_u32_le(data + 8) == kCxiExeVersion;
}

bool parse_cxiexe_v2(const uint8_t* data, size_t len, CxiExeHeader& out) {
  if (!is_cxiexe_v2_magic(data, len)) return false;

  CxiExeHeader h;
  h.version = rd_u32_le(data + 0x08);
  h.flags = rd_u32_le(data + 0x0C);
  const uint32_t num_mods = rd_u32_le(data + 0x10);
  const uint32_t num_syms = rd_u32_le(data + 0x14);
  const uint32_t strtab_off = rd_u32_le(data + 0x18);
  const uint32_t strtab_size = rd_u32_le(data + 0x1C);
  h.program_id = rd_u64_le(data + 0x20);

  if (num_mods == 0 || num_mods > 4096U || num_syms > 2000000U) return false;
  const uint64_t mod_table_end =
      static_cast<uint64_t>(kCxiExeHeaderSize) + static_cast<uint64_t>(num_mods) * kCxiExeModuleEntrySize;
  const uint64_t sym_table_end = mod_table_end + static_cast<uint64_t>(num_syms) * kCxiExeSymbolEntrySize;
  if (sym_table_end > len) return false;
  if (strtab_size > 0 && static_cast<uint64_t>(strtab_off) + strtab_size > len) return false;

  auto get_str = [&](uint32_t soff) -> std::string {
    if (strtab_size == 0 || soff >= strtab_size) return {};
    return read_cstr_bounded(data + strtab_off, strtab_size, soff, 1024);
  };

  h.modules.reserve(num_mods);
  for (uint32_t i = 0; i < num_mods; ++i) {
    const uint8_t* mp = data + kCxiExeHeaderSize + static_cast<size_t>(i) * kCxiExeModuleEntrySize;
    CxiModuleEntry m;
    m.kind = static_cast<CxiModuleKind>(rd_u32_le(mp + 0x00));
    m.name = get_str(rd_u32_le(mp + 0x04));
    m.payload_off = rd_u32_le(mp + 0x08);
    m.payload_size = rd_u32_le(mp + 0x0C);
    m.text_addr = rd_u32_le(mp + 0x10);
    m.text_size = rd_u32_le(mp + 0x14);
    m.rodata_addr = rd_u32_le(mp + 0x18);
    m.rodata_size = rd_u32_le(mp + 0x1C);
    m.data_addr = rd_u32_le(mp + 0x20);
    m.data_size = rd_u32_le(mp + 0x24);
    m.bss_size = rd_u32_le(mp + 0x28);
    m.flags = rd_u32_le(mp + 0x2C);
    if (static_cast<uint64_t>(m.payload_off) + m.payload_size > len) return false;
    h.modules.push_back(std::move(m));
  }

  h.symbols.reserve(num_syms);
  for (uint32_t i = 0; i < num_syms; ++i) {
    const uint8_t* sp = data + mod_table_end + static_cast<size_t>(i) * kCxiExeSymbolEntrySize;
    CxiSymbolEntry s;
    s.addr = rd_u32_le(sp + 0x00);
    s.size = rd_u32_le(sp + 0x04);
    s.name = get_str(rd_u32_le(sp + 0x08));
    s.kind = rd_u32_le(sp + 0x0C);
    if (!s.name.empty()) h.symbols.push_back(std::move(s));
  }

  out = std::move(h);
  return true;
}

bool parse_ctr_exheader(const uint8_t* data, size_t len, CtrExHeaderInfo& out) {
  if (!data || len < 0x400U) return false;
  CtrExHeaderInfo info;
  info.app_name = read_cstr_bounded(data, 8, 0, 8);
  info.sci_flags = data[0x00D];
  info.text_addr = rd_u32_le(data + 0x010);
  info.text_pages = rd_u32_le(data + 0x014);
  info.text_size = rd_u32_le(data + 0x018);
  info.stack_size = rd_u32_le(data + 0x01C);
  info.rodata_addr = rd_u32_le(data + 0x020);
  info.rodata_pages = rd_u32_le(data + 0x024);
  info.rodata_size = rd_u32_le(data + 0x028);
  info.data_addr = rd_u32_le(data + 0x030);
  info.data_pages = rd_u32_le(data + 0x034);
  info.data_size = rd_u32_le(data + 0x038);
  info.bss_size = rd_u32_le(data + 0x03C);
  info.program_id = rd_u64_le(data + 0x200);

  // Service Access Control: up to 32 × 8-byte ASCII names at 0x250..0x34F.
  for (size_t i = 0; i < 32U; ++i) {
    const uint8_t* sp = data + 0x250 + i * 8U;
    if (sp[0] == 0) break;
    std::string svc = read_cstr_bounded(sp, 8, 0, 8);
    if (!svc.empty()) info.services.push_back(std::move(svc));
  }

  // ARM11 Kernel Capabilities: 28 × u32 descriptors at 0x370..0x3DF.
  for (size_t i = 0; i < 28U; ++i) {
    const uint32_t desc = rd_u32_le(data + 0x370 + i * 4U);
    if (desc == 0xFFFFFFFFU || desc == 0U) continue;
    // SVC access mask: 11110_ttt_mmmmmmmmmmmmmmmmmmmmmmmm
    if ((desc >> 27) == 0x1EU) {
      const uint32_t tbl = (desc >> 24) & 0x7U;
      for (uint32_t b = 0; b < 24U; ++b) {
        if (desc & (1U << b)) {
          const uint32_t svc_id = tbl * 24U + b;
          if (svc_id < 0x100U) info.allowed_svcs.push_back(static_cast<uint8_t>(svc_id));
        }
      }
    } else if ((desc >> 20) == 0xFFFU) {
      // Static single-page IO mapping (privileged processes only).
      const uint32_t pa = (desc & 0xFFFFFU) << 12;
      if (pa >= 0x1EC00000U && pa < 0x1F000000U) {
        info.mapped_io_pages.push_back(pa);
      }
    }
  }

  out = std::move(info);
  return true;
}

bool decode_cro_tag(uint32_t tag, uint32_t& seg_index, uint32_t& seg_offset) {
  if (tag == 0xFFFFFFFFU) return false;
  seg_index = tag & 0xFU;
  seg_offset = tag >> 4;
  return true;
}

bool is_cro0_magic(const uint8_t* data, size_t len) {
  if (!data || len < 0x138U) return false;
  return std::memcmp(data + 0x80, "CRO0", 4) == 0 || std::memcmp(data + 0x80, "FIXD", 4) == 0;
}

bool parse_cro0(const uint8_t* data, size_t len, CroImage& out) {
  if (!is_cro0_magic(data, len)) return false;

  CroImage img;
  img.file_size = rd_u32_le(data + 0x90);
  img.bss_size = rd_u32_le(data + 0x94);
  img.on_load_tag = rd_u32_le(data + 0xA4);
  img.on_exit_tag = rd_u32_le(data + 0xA8);
  img.on_unresolved_tag = rd_u32_le(data + 0xAC);

  const uint32_t mod_name_off = rd_u32_le(data + 0xC0);
  const uint32_t mod_name_sz = rd_u32_le(data + 0xC4);
  if (mod_name_off > 0 && mod_name_off < len) {
    img.module_name = read_cstr_bounded(data, len, mod_name_off, std::max<size_t>(mod_name_sz, 1));
  } else {
    const uint32_t name_off = rd_u32_le(data + 0x84);
    if (name_off > 0 && name_off < len) img.module_name = read_cstr_bounded(data, len, name_off, 256);
  }

  // Segment table (0xC8, 12B per entry: {offset, size, type}). Keyed by table index `0..seg_num-1`!
  const uint32_t seg_off = rd_u32_le(data + 0xC8);
  const uint32_t seg_num = rd_u32_le(data + 0xCC);
  if (seg_num > 16U) return false;
  for (uint32_t i = 0; i < seg_num; ++i) {
    const uint64_t pos = static_cast<uint64_t>(seg_off) + i * 12ULL;
    if (pos + 12ULL > len) break;
    CroSegment s;
    s.index = i;
    s.file_offset = rd_u32_le(data + pos + 0);
    s.size = rd_u32_le(data + pos + 4);
    s.type = static_cast<CroSegmentType>(rd_u32_le(data + pos + 8));
    img.segments.push_back(s);
  }

  // Export Named Symbol Table (0xD0, 8B per entry: {name_off, seg_tag}).
  const uint32_t exp_named_off = rd_u32_le(data + 0xD0);
  const uint32_t exp_named_num = std::min<uint32_t>(rd_u32_le(data + 0xD4), 200000U);
  for (uint32_t i = 0; i < exp_named_num; ++i) {
    const uint64_t pos = static_cast<uint64_t>(exp_named_off) + i * 8ULL;
    if (pos + 8ULL > len) break;
    const uint32_t noff = rd_u32_le(data + pos + 0);
    const uint32_t tag = rd_u32_le(data + pos + 4);
    uint32_t si = 0, so = 0;
    if (!decode_cro_tag(tag, si, so)) continue;
    std::string ename = read_cstr_bounded(data, len, noff, 512);
    if (ename.empty()) ename = "cro_export_" + std::to_string(i);
    img.named_exports.push_back({std::move(ename), static_cast<int32_t>(si), so, i});
  }

  // Export Indexed Symbol Table (0xD8, 4B per entry: {seg_tag}).
  // Preserve 1:1 positional indexing even for 0xFFFFFFFF unused slots!
  const uint32_t exp_idx_off = rd_u32_le(data + 0xD8);
  const uint32_t exp_idx_num = std::min<uint32_t>(rd_u32_le(data + 0xDC), 200000U);
  img.indexed_exports.reserve(exp_idx_num);
  for (uint32_t i = 0; i < exp_idx_num; ++i) {
    const uint64_t pos = static_cast<uint64_t>(exp_idx_off) + i * 4ULL;
    if (pos + 4ULL > len) break;
    uint32_t si = 0, so = 0;
    if (!decode_cro_tag(rd_u32_le(data + pos), si, so)) {
      img.indexed_exports.push_back({"", -1, 0, i});
      continue;
    }
    img.indexed_exports.push_back(
        {"cro_idx_export_" + std::to_string(i), static_cast<int32_t>(si), so, i});
  }

  // Import Named Symbol Table (0x100, 8B per entry: {name_off, batch_off}).
  const uint32_t imp_named_off = rd_u32_le(data + 0x100);
  const uint32_t imp_named_num = std::min<uint32_t>(rd_u32_le(data + 0x104), 200000U);
  for (uint32_t i = 0; i < imp_named_num; ++i) {
    const uint64_t pos = static_cast<uint64_t>(imp_named_off) + i * 8ULL;
    if (pos + 8ULL > len) break;
    const uint32_t noff = rd_u32_le(data + pos + 0);
    const uint32_t boff = rd_u32_le(data + pos + 4);
    std::string iname = read_cstr_bounded(data, len, noff, 512);
    if (!iname.empty()) img.named_imports.push_back({std::move(iname), boff});
  }

  // Import Module Table (0xF0, 20B per entry: {name_off, idx_off, idx_num, anon_off, anon_num}).
  const uint32_t imp_mod_off = rd_u32_le(data + 0xF0);
  const uint32_t imp_mod_num = std::min<uint32_t>(rd_u32_le(data + 0xF4), 1024U);
  for (uint32_t i = 0; i < imp_mod_num; ++i) {
    const uint64_t pos = static_cast<uint64_t>(imp_mod_off) + i * 20ULL;
    if (pos + 20ULL > len) break;
    CroImportModule im;
    im.module_name = read_cstr_bounded(data, len, rd_u32_le(data + pos + 0), 256);
    const uint32_t idx_off = rd_u32_le(data + pos + 4);
    const uint32_t idx_num = std::min<uint32_t>(rd_u32_le(data + pos + 8), 200000U);
    const uint32_t anon_off = rd_u32_le(data + pos + 12);
    const uint32_t anon_num = std::min<uint32_t>(rd_u32_le(data + pos + 16), 200000U);

    for (uint32_t j = 0; j < idx_num; ++j) {
      const uint64_t p = static_cast<uint64_t>(idx_off) + j * 8ULL;
      if (p + 8ULL > len) break;
      im.indexed_imports.push_back({rd_u32_le(data + p + 0), rd_u32_le(data + p + 4)});
    }
    for (uint32_t j = 0; j < anon_num; ++j) {
      const uint64_t p = static_cast<uint64_t>(anon_off) + j * 8ULL;
      if (p + 8ULL > len) break;
      uint32_t si = 0, so = 0;
      if (decode_cro_tag(rd_u32_le(data + p + 0), si, so)) {
        im.anon_imports.push_back({static_cast<int32_t>(si), so, rd_u32_le(data + p + 4)});
      }
    }
    img.import_modules.push_back(std::move(im));
  }

  // Static Anonymous Symbol Table (0x120, 8B per entry: {seg_tag, batch_off} — patches pointing into CRS/CXI).
  const uint32_t stat_anon_off = rd_u32_le(data + 0x120);
  const uint32_t stat_anon_num = std::min<uint32_t>(rd_u32_le(data + 0x124), 200000U);
  for (uint32_t i = 0; i < stat_anon_num; ++i) {
    const uint64_t p = static_cast<uint64_t>(stat_anon_off) + i * 8ULL;
    if (p + 8ULL > len) break;
    uint32_t si = 0, so = 0;
    if (decode_cro_tag(rd_u32_le(data + p + 0), si, so)) {
      img.static_anon_imports.push_back({static_cast<int32_t>(si), so, rd_u32_le(data + p + 4)});
    }
  }

  // Internal Relocation Table (0x128, 12B per entry).
  const uint32_t rel_off = rd_u32_le(data + 0x128);
  const uint32_t rel_num = std::min<uint32_t>(rd_u32_le(data + 0x12C), 500000U);
  img.internal_relocs.reserve(rel_num);
  for (uint32_t i = 0; i < rel_num; ++i) {
    const uint64_t pos = static_cast<uint64_t>(rel_off) + i * 12ULL;
    if (pos + 12ULL > len) break;
    uint32_t tseg = 0, toff = 0;
    if (!decode_cro_tag(rd_u32_le(data + pos + 0), tseg, toff)) continue;
    CroRelocEntry r;
    r.target_seg_index = static_cast<int32_t>(tseg);
    r.target_offset = toff;
    r.type = data[pos + 4];
    r.sym_seg_index = data[pos + 5]; // Internal Relocation Table byte +0x05 is referred segment index!
    r.is_end = false;
    r.is_last = data[pos + 6] != 0;
    r.addend = rd_i32_le(data + pos + 8);
    img.internal_relocs.push_back(r);
  }

  out = std::move(img);
  return true;
}

bool apply_cro_reloc(uint8_t* buf, size_t buf_len, uint32_t off, uint32_t patch_va,
                     uint8_t reloc_type, uint32_t sym_va, int32_t addend) {
  if (!buf || static_cast<uint64_t>(off) + 4ULL > buf_len) return false;
  uint8_t* dest = buf + off;
  const uint32_t target = static_cast<uint32_t>(static_cast<int64_t>(sym_va) + addend);

  switch (reloc_type) {
    case 0: // R_ARM_NONE
      return true;
    case 2:  // R_ARM_ABS32
    case 38: // R_ARM_TARGET1
    case 55: // R_ARM_ABS32_NOI
      wr_u32_le(dest, target);
      return true;
    case 3:  // R_ARM_REL32
    case 56: // R_ARM_REL32_NOI
      wr_u32_le(dest, target - patch_va);
      return true;
    case 10: // R_ARM_THM_PC22 (Thumb-1 32-bit BL / BLX; CRO addend already carries -4)
    case 30: // R_ARM_THM_JUMP24 (Thumb-2 B.W with J1/J2 sign-extension encoding)
    {
      const bool target_is_thumb = (target & 1U) != 0U;
      if (reloc_type == 30) {
        const int32_t disp =
            static_cast<int32_t>(static_cast<int64_t>(target & ~1U) - static_cast<int64_t>(patch_va));
        const uint32_t u = static_cast<uint32_t>(disp);
        const uint32_t s = (u >> 24) & 1U;
        const uint32_t i1 = (u >> 23) & 1U;
        const uint32_t i2 = (u >> 22) & 1U;
        const uint32_t j1 = (~(i1 ^ s)) & 1U;
        const uint32_t j2 = (~(i2 ^ s)) & 1U;
        const uint16_t hw1 = static_cast<uint16_t>(0xF000U | (s << 10) | ((u >> 12) & 0x3FFU));
        const uint16_t hw2 =
            static_cast<uint16_t>(0x9000U | (j1 << 13) | (j2 << 11) | ((u >> 1) & 0x7FFU));
        wr_u16_le(dest + 0, hw1);
        wr_u16_le(dest + 2, hw2);
        return true;
      }
      int32_t disp = 0;
      uint16_t hw2_op = 0xF800U;
      if (!target_is_thumb) {
        // Thumb BLX to ARM target: align PC down to 4 bytes (`(P + 4) & ~3`), bit 0 of hw2 MUST be 0.
        // `target` already carries the CRO `-4` PC bias, so actual ARM destination is `target + 4`.
        const uint32_t aligned_pc = (patch_va + 4U) & ~3U;
        const int64_t actual_target = static_cast<int64_t>(target & ~1U) + 4LL;
        disp = static_cast<int32_t>(actual_target - static_cast<int64_t>(aligned_pc));
        hw2_op = 0xE800U;
      } else {
        disp = static_cast<int32_t>(static_cast<int64_t>(target & ~1U) - static_cast<int64_t>(patch_va));
        hw2_op = 0xF800U;
      }
      const uint16_t hw1 = static_cast<uint16_t>(0xF000U | ((static_cast<uint32_t>(disp) >> 12) & 0x7FFU));
      uint16_t hw2 = static_cast<uint16_t>(hw2_op | ((static_cast<uint32_t>(disp) >> 1) & 0x7FFU));
      if (hw2_op == 0xE800U) hw2 &= static_cast<uint16_t>(~1U);
      wr_u16_le(dest + 0, hw1);
      wr_u16_le(dest + 2, hw2);
      return true;
    }
    case 28: // R_ARM_CALL (ARM BL <-> BLX interworking; CRO addend already carries -8)
    {
      const uint32_t orig = rd_u32_le(dest);
      const bool target_is_thumb = (target & 1U) != 0U;
      const int32_t disp =
          static_cast<int32_t>(static_cast<int64_t>(target & ~1U) - static_cast<int64_t>(patch_va));
      const uint32_t imm24 = (static_cast<uint32_t>(disp) >> 2) & 0x00FFFFFFU;
      if (target_is_thumb) {
        const uint32_t hbit = (static_cast<uint32_t>(disp) >> 1) & 1U;
        wr_u32_le(dest, 0xFA000000U | (hbit << 24) | imm24);
      } else {
        uint32_t op = orig & 0xFF000000U;
        if ((op & 0xFE000000U) == 0xFA000000U) op = 0xEB000000U; // convert BLX back to BL if ARM
        wr_u32_le(dest, op | imm24);
      }
      return true;
    }
    case 29: // R_ARM_JUMP24
    {
      const uint32_t orig = rd_u32_le(dest);
      const int32_t disp =
          static_cast<int32_t>(static_cast<int64_t>(target & ~1U) - static_cast<int64_t>(patch_va));
      wr_u32_le(dest, (orig & 0xFF000000U) | ((static_cast<uint32_t>(disp) >> 2) & 0x00FFFFFFU));
      return true;
    }
    case 42: // R_ARM_PREL31 (strictly preserve bit 31!)
    {
      const uint32_t orig = rd_u32_le(dest);
      const uint32_t delta = (target - patch_va) & 0x7FFFFFFFU;
      wr_u32_le(dest, (orig & 0x80000000U) | delta);
      return true;
    }
    default:
      return false;
  }
}

uint32_t cro_batch_max_pos_addend(const uint8_t* cro_raw, size_t cro_len, uint32_t batch_file_off) {
  if (!cro_raw || batch_file_off == 0 || batch_file_off >= cro_len) return 0;
  uint32_t max_add = 0;
  uint64_t pos = batch_file_off;
  for (size_t iter = 0; iter < 65536U && pos + 12ULL <= cro_len; ++iter, pos += 12ULL) {
    const uint8_t rtype = cro_raw[pos + 4];
    const bool is_end = cro_raw[pos + 5] != 0;
    const int32_t addend = rd_i32_le(cro_raw + pos + 8);
    if (addend > 0 && (rtype == 2U /* R_ARM_ABS32 */ || rtype == 3U /* R_ARM_REL32 */ ||
                       rtype == 38U /* R_ARM_TARGET1 */ || rtype == 42U /* R_ARM_PREL31 */)) {
      const uint32_t capped = std::min<uint32_t>(static_cast<uint32_t>(addend), 0x0FFCU);
      if (capped > max_add) max_add = capped;
    }
    if (is_end) break;
  }
  return max_add;
}

size_t apply_cro_reloc_batch(const uint8_t* cro_raw, size_t cro_len, uint32_t batch_file_off,
                             uint32_t sym_va,
                             std::unordered_map<uint32_t, std::vector<uint8_t>>& seg_bufs,
                             const std::unordered_map<uint32_t, uint32_t>& seg_bases) {
  if (!cro_raw || batch_file_off == 0 || batch_file_off >= cro_len) return 0;
  size_t applied = 0;
  uint64_t pos = batch_file_off;
  for (size_t iter = 0; iter < 65536U && pos + 12ULL <= cro_len; ++iter, pos += 12ULL) {
    uint32_t tseg = 0, toff = 0;
    const uint32_t tag = rd_u32_le(cro_raw + pos + 0);
    const uint8_t rtype = cro_raw[pos + 4];
    const bool is_end = cro_raw[pos + 5] != 0;
    const int32_t addend = rd_i32_le(cro_raw + pos + 8);
    if (decode_cro_tag(tag, tseg, toff)) {
      auto buf_it = seg_bufs.find(tseg);
      auto base_it = seg_bases.find(tseg);
      if (buf_it != seg_bufs.end() && base_it != seg_bases.end()) {
        if (apply_cro_reloc(buf_it->second.data(), buf_it->second.size(), toff,
                            base_it->second + toff, rtype, sym_va, addend)) {
          ++applied;
        }
      }
    }
    if (is_end) break;
  }
  return applied;
}

bool is_3dsx_magic(const uint8_t* data, size_t len) {
  return data && len >= 32U && std::memcmp(data, "3DSX", 4) == 0;
}

bool parse_and_relocate_3dsx(const uint8_t* data, size_t len, uint32_t base_addr, ThreeDsxImage& out) {
  if (!is_3dsx_magic(data, len)) return false;

  const uint16_t hdr_size = rd_u16_le(data + 0x04);
  const uint16_t reloc_hdr_size = rd_u16_le(data + 0x06);
  const uint32_t code_sz = rd_u32_le(data + 0x10);
  const uint32_t rodata_sz = rd_u32_le(data + 0x14);
  const uint32_t data_seg_sz = rd_u32_le(data + 0x18);
  const uint32_t bss_sz = rd_u32_le(data + 0x1C);

  if (hdr_size < 32U || reloc_hdr_size < 8U || (reloc_hdr_size % 4U) != 0U) return false;
  if (data_seg_sz < bss_sz) return false;
  if (code_sz > 64U * 1024U * 1024U || rodata_sz > 64U * 1024U * 1024U ||
      data_seg_sz > 64U * 1024U * 1024U) {
    return false;
  }

  const uint32_t data_init_sz = data_seg_sz - bss_sz;
  const uint32_t n_reloc_tables = reloc_hdr_size / 4U;

  uint64_t cursor = hdr_size;
  if (cursor + static_cast<uint64_t>(3U) * reloc_hdr_size > len) return false;

  std::vector<uint32_t> reloc_counts(3U * n_reloc_tables, 0);
  for (uint32_t i = 0; i < 3U * n_reloc_tables; ++i) {
    reloc_counts[i] = rd_u32_le(data + cursor + i * 4U);
  }
  cursor += static_cast<uint64_t>(3U) * reloc_hdr_size;

  if (cursor + code_sz + rodata_sz + data_init_sz > len) return false;

  const uint32_t seg_sizes[3] = {
      align_up32(code_sz, 0x1000U),
      align_up32(rodata_sz, 0x1000U),
      align_up32(data_seg_sz, 0x1000U),
  };
  const uint32_t seg_addrs[3] = {
      base_addr,
      base_addr + seg_sizes[0],
      base_addr + seg_sizes[0] + seg_sizes[1],
  };
  const uint32_t offsets[2] = {seg_sizes[0], seg_sizes[0] + seg_sizes[1]};

  auto translate_addr = [&](uint32_t raw_off) -> uint32_t {
    if (raw_off < offsets[0]) return seg_addrs[0] + raw_off;
    if (raw_off < offsets[1]) return seg_addrs[1] + (raw_off - offsets[0]);
    return seg_addrs[2] + (raw_off - offsets[1]);
  };

  std::vector<uint8_t> seg_bufs[3];
  seg_bufs[0].assign(seg_sizes[0], 0);
  seg_bufs[1].assign(seg_sizes[1], 0);
  seg_bufs[2].assign(seg_sizes[2], 0);

  if (code_sz > 0) std::memcpy(seg_bufs[0].data(), data + cursor, code_sz);
  cursor += code_sz;
  if (rodata_sz > 0) std::memcpy(seg_bufs[1].data(), data + cursor, rodata_sz);
  cursor += rodata_sz;
  if (data_init_sz > 0) std::memcpy(seg_bufs[2].data(), data + cursor, data_init_sz);
  cursor += data_init_sz;

  // Apply 3DSX absolute (j=0) and relative (j=1) relocation streams per segment.
  for (uint32_t i = 0; i < 3U; ++i) {
    const size_t max_words = seg_bufs[i].size() / 4U;
    for (uint32_t j = 0; j < n_reloc_tables; ++j) {
      const uint32_t n_relocs = reloc_counts[i * n_reloc_tables + j];
      const uint64_t byte_len = static_cast<uint64_t>(n_relocs) * 4ULL;
      if (cursor + byte_len > len) return false;
      if (j >= 2U) {
        cursor += byte_len;
        continue;
      }

      // Reset word cursor to start of segment between absolute and relative streams!
      size_t word_idx = 0;
      for (uint32_t k = 0; k < n_relocs; ++k) {
        const uint16_t skip = rd_u16_le(data + cursor + k * 4U);
        const uint16_t patch = rd_u16_le(data + cursor + k * 4U + 2U);
        word_idx += skip;
        for (uint16_t m = 0; m < patch && word_idx < max_words; ++m, ++word_idx) {
          uint8_t* p = seg_bufs[i].data() + word_idx * 4U;
          const uint32_t orig = rd_u32_le(p);
          const uint32_t sub_type = orig >> 28;
          const uint32_t target_va = translate_addr(orig & 0x0FFFFFFFU);
          if (j == 0U) {
            if (sub_type == 0U) wr_u32_le(p, target_va);
          } else {
            const uint32_t in_addr = seg_addrs[i] + static_cast<uint32_t>(word_idx * 4U);
            const uint32_t rel = target_va - in_addr;
            if (sub_type == 0U) {
              wr_u32_le(p, rel);
            } else if (sub_type == 1U) {
              wr_u32_le(p, rel & 0x7FFFFFFFU); // R_ARM_PREL31
            }
          }
        }
      }
      cursor += byte_len;
    }
  }

  out = ThreeDsxImage{};
  out.base_addr = base_addr;
  out.code_va = seg_addrs[0];
  out.code_size = code_sz;
  out.rodata_va = seg_addrs[1];
  out.rodata_size = rodata_sz;
  out.data_va = seg_addrs[2];
  out.data_init_size = data_init_sz;
  out.bss_va = seg_addrs[2] + data_init_sz;
  out.bss_size = bss_sz;
  out.code_bytes.assign(seg_bufs[0].begin(), seg_bufs[0].begin() + code_sz);
  out.rodata_bytes.assign(seg_bufs[1].begin(), seg_bufs[1].begin() + rodata_sz);
  out.data_bytes.assign(seg_bufs[2].begin(), seg_bufs[2].begin() + data_init_sz);
  return true;
}

} // namespace armgame::loader

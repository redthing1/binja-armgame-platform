#include "loader/nx_format.hpp"

#include <algorithm>
#include <cstring>
#include <set>

#include "analysis/veneers.hpp"
#include "loader/decompress.hpp"
#include "util.hpp"

namespace armgame::loader {

namespace {

void parse_kac_descriptors(const uint8_t* kac, size_t kac_len, std::vector<uint8_t>& allowed_svcs) {
  for (size_t off = 0; off + 4U <= kac_len; off += 4U) {
    const uint32_t d = rd_u32_le(kac + off);
    if (d == 0xFFFFFFFFU) continue;
    // Horizon KAC EnableInterrupts / SvcAccess: lowest 5 bits == 0b01111 (0x0F)
    if ((d & 0x1FU) == 0x0FU) {
      const uint32_t idx = (d >> 29) & 0x7U;
      const uint32_t mask = (d >> 5) & 0x00FFFFFFU;
      for (uint32_t b = 0; b < 24U; ++b) {
        if (mask & (1U << b)) {
          const uint32_t svc_id = idx * 24U + b;
          if (svc_id < 0xC0U) allowed_svcs.push_back(static_cast<uint8_t>(svc_id));
        }
      }
    }
  }
}

void parse_api_info(NxModuleImage& mod) {
  if (mod.hdr_api_info_size == 0) return;
  const uint64_t off = static_cast<uint64_t>(mod.rodata.off) + mod.hdr_api_info_off;
  if (off >= mod.flat.size()) return;
  const size_t len = std::min<size_t>(mod.hdr_api_info_size, mod.flat.size() - static_cast<size_t>(off));
  size_t pos = 0;
  while (pos < len) {
    while (pos < len && mod.flat[off + pos] == 0) ++pos;
    if (pos >= len) break;
    const size_t start = pos;
    while (pos < len && mod.flat[off + pos] != 0) ++pos;
    std::string entry(reinterpret_cast<const char*>(mod.flat.data() + off + start), pos - start);
    if (!entry.empty()) mod.api_info_entries.push_back(std::move(entry));
  }
}

bool va_to_flat_off(const NxModuleImage& mod, uint64_t va, size_t need, size_t& out_off) {
  if (va < mod.base_addr) return false;
  const uint64_t rel = va - mod.base_addr;
  if (rel > mod.flat.size() || need > mod.flat.size() - rel) return false;
  out_off = static_cast<size_t>(rel);
  return true;
}

std::optional<size_t> locate_mod0_offset(const NxModuleImage& mod) {
  if (mod.flat.size() < 0x20U) return std::nullopt;
  uint32_t moff = mod.mod0_off;
  if (moff == 0 && static_cast<uint64_t>(mod.text.off) + 8ULL <= mod.flat.size()) {
    moff = rd_u32_le(mod.flat.data() + mod.text.off + 4U);
  }
  const uint64_t rel_from_text = static_cast<uint64_t>(mod.text.off) + moff;
  if (rel_from_text + 0x1CU <= mod.flat.size() &&
      std::memcmp(mod.flat.data() + rel_from_text, "MOD0", 4) == 0) {
    return static_cast<size_t>(rel_from_text);
  }
  if (mod.text.off != 0 && static_cast<uint64_t>(moff) + 0x1CU <= mod.flat.size() &&
      std::memcmp(mod.flat.data() + moff, "MOD0", 4) == 0) {
    return static_cast<size_t>(moff);
  }
  return std::nullopt;
}

bool detect_64bit_from_dynamic(const NxModuleImage& mod, size_t dyn_off) {
  int votes64 = 0;
  int votes32 = 0;

  // Test 64-bit layout: 16B entries (u64 tag, u64 val).
  for (size_t i = 0; i < 64 && dyn_off + (i + 1) * 16U <= mod.flat.size(); ++i) {
    const uint64_t tag = rd_u64_le(mod.flat.data() + dyn_off + i * 16U);
    const uint64_t val = rd_u64_le(mod.flat.data() + dyn_off + i * 16U + 8U);
    if (tag == 0) break;
    if ((tag >> 32) != 0) {
      votes32 += 10;
      break;
    }
    if (tag == 11 /* DT_SYMENT */) {
      if (val == 24) votes64 += 20;
      else if (val == 16) votes32 += 20;
    }
    if (tag == 9 /* DT_RELAENT */ && val == 24) votes64 += 15;
    if (tag == 19 /* DT_RELENT */ && val == 8) votes32 += 15;
    if (tag <= 40 || (tag >= 0x60000000ULL && tag <= 0x7FFFFFFFULL)) ++votes64;
  }

  // Test 32-bit layout: 8B entries (u32 tag, u32 val).
  for (size_t i = 0; i < 64 && dyn_off + (i + 1) * 8U <= mod.flat.size(); ++i) {
    const uint32_t tag = rd_u32_le(mod.flat.data() + dyn_off + i * 8U);
    const uint32_t val = rd_u32_le(mod.flat.data() + dyn_off + i * 8U + 4U);
    if (tag == 0) break;
    if (tag == 11 && val == 16) votes32 += 20;
    if (tag == 19 && val == 8) votes32 += 15;
  }
  return votes64 >= votes32;
}

uint32_t count_symbols_from_gnu_hash(const uint8_t* base, size_t total_len, size_t off, bool is_64bit) {
  if (off + 16U > total_len) return 0;
  const uint32_t nbuckets = rd_u32_le(base + off + 0);
  const uint32_t symoffset = rd_u32_le(base + off + 4);
  const uint32_t bloom_size = rd_u32_le(base + off + 8);
  if (nbuckets == 0 || nbuckets > 1000000U || bloom_size > 1000000U) return 0;

  const size_t word_sz = is_64bit ? 8U : 4U;
  const uint64_t buckets_off = static_cast<uint64_t>(off) + 16ULL + static_cast<uint64_t>(bloom_size) * word_sz;
  const uint64_t chains_off = buckets_off + static_cast<uint64_t>(nbuckets) * 4ULL;
  if (chains_off > total_len) return 0;

  uint32_t max_sym = 0;
  for (uint32_t i = 0; i < nbuckets; ++i) {
    const uint32_t b = rd_u32_le(base + buckets_off + i * 4ULL);
    if (b > max_sym) max_sym = b;
  }
  if (max_sym < symoffset) return symoffset;

  uint64_t idx = max_sym;
  const uint64_t max_idx = static_cast<uint64_t>(symoffset) + 2000000ULL;
  while (idx < max_idx) {
    const uint64_t coff = chains_off + (idx - symoffset) * 4ULL;
    if (coff + 4ULL > total_len) break;
    const uint32_t h = rd_u32_le(base + coff);
    ++idx;
    if (h & 1U) break;
  }
  return static_cast<uint32_t>(std::min<uint64_t>(idx, UINT32_MAX));
}

// DWARF ULEB128 / SLEB128 readers for .eh_frame_hdr / .eh_frame
bool read_uleb128(const uint8_t* p, size_t len, size_t& pos, uint64_t& out) {
  out = 0;
  unsigned shift = 0;
  while (pos < len && shift < 64U) {
    const uint8_t b = p[pos++];
    out |= static_cast<uint64_t>(b & 0x7FU) << shift;
    if ((b & 0x80U) == 0U) return true;
    shift += 7U;
  }
  return false;
}

bool read_sleb128(const uint8_t* p, size_t len, size_t& pos, int64_t& out) {
  uint64_t u = 0;
  unsigned shift = 0;
  while (pos < len && shift < 64U) {
    const uint8_t b = p[pos++];
    u |= static_cast<uint64_t>(b & 0x7FU) << shift;
    shift += 7U;
    if ((b & 0x80U) == 0U) {
      if (shift < 64U && (b & 0x40U)) u |= (~uint64_t{0} << shift);
      out = static_cast<int64_t>(u);
      return true;
    }
  }
  return false;
}

bool read_eh_pointer(const NxModuleImage& mod, const uint8_t* base, size_t len, size_t& pos, uint8_t enc,
                     uint64_t base_va, uint64_t datarel_base, bool is_64bit, uint64_t& out_val,
                     bool rebase_absptr = true) {
  if (enc == 0xFFU /* DW_EH_PE_omit */) return false;
  const uint64_t cur_va = base_va + pos;
  const uint8_t fmt = enc & 0x0FU;
  const uint8_t app = enc & 0x70U;
  const bool indirect = (enc & 0x80U) != 0U;

  int64_t s = 0;
  uint64_t u = 0;
  bool is_signed = false;
  switch (fmt) {
    case 0x00: // absptr
      if (is_64bit) {
        if (pos + 8U > len) return false;
        u = rd_u64_le(base + pos);
        pos += 8U;
      } else {
        if (pos + 4U > len) return false;
        u = rd_u32_le(base + pos);
        pos += 4U;
      }
      break;
    case 0x01: // uleb128
      if (!read_uleb128(base, len, pos, u)) return false;
      break;
    case 0x02: // udata2
      if (pos + 2U > len) return false;
      u = rd_u16_le(base + pos);
      pos += 2U;
      break;
    case 0x03: // udata4
      if (pos + 4U > len) return false;
      u = rd_u32_le(base + pos);
      pos += 4U;
      break;
    case 0x04: // udata8
      if (pos + 8U > len) return false;
      u = rd_u64_le(base + pos);
      pos += 8U;
      break;
    case 0x09: // sleb128
      if (!read_sleb128(base, len, pos, s)) return false;
      is_signed = true;
      break;
    case 0x0A: // sdata2
      if (pos + 2U > len) return false;
      s = static_cast<int16_t>(rd_u16_le(base + pos));
      pos += 2U;
      is_signed = true;
      break;
    case 0x0B: // sdata4
      if (pos + 4U > len) return false;
      s = rd_i32_le(base + pos);
      pos += 4U;
      is_signed = true;
      break;
    case 0x0C: // sdata8
      if (pos + 8U > len) return false;
      s = rd_i64_le(base + pos);
      pos += 8U;
      is_signed = true;
      break;
    default:
      return false;
  }

  const uint64_t val_u = is_signed ? static_cast<uint64_t>(s) : u;
  uint64_t resolved = 0;
  switch (app) {
    case 0x00: // DW_EH_PE_absptr (rebase relative pointer values for PIE modules if not already rebased)
      resolved = (rebase_absptr && val_u != 0 && val_u < mod.base_addr && val_u < mod.flat.size())
                     ? (mod.base_addr + val_u)
                     : val_u;
      break;
    case 0x10: // DW_EH_PE_pcrel
      resolved = cur_va + val_u;
      break;
    case 0x30: // DW_EH_PE_datarel
      resolved = datarel_base + val_u;
      break;
    default:
      return false;
  }

  if (indirect) {
    size_t ind_off = 0;
    const size_t ptr_w = is_64bit ? 8U : 4U;
    if (!va_to_flat_off(mod, resolved, ptr_w, ind_off)) return false;
    resolved = is_64bit ? rd_u64_le(mod.flat.data() + ind_off) : rd_u32_le(mod.flat.data() + ind_off);
  }
  out_val = resolved;
  return true;
}

bool is_nx_symbol_reloc(uint32_t rtype, bool is_64bit) {
  if (is_64bit) {
    return rtype == 257U /* R_AARCH64_ABS64 */ || rtype == 258U /* R_AARCH64_ABS32 */ ||
           rtype == 260U /* R_AARCH64_PREL64 */ || rtype == 261U /* R_AARCH64_PREL32 */ ||
           rtype == 1024U /* R_AARCH64_COPY */ || rtype == 1025U /* R_AARCH64_GLOB_DAT */ ||
           rtype == 1026U /* R_AARCH64_JUMP_SLOT */;
  }
  return rtype == 2U /* R_ARM_ABS32 */ || rtype == 3U /* R_ARM_REL32 */ ||
         rtype == 20U /* R_ARM_COPY */ || rtype == 21U /* R_ARM_GLOB_DAT */ ||
         rtype == 22U /* R_ARM_JUMP_SLOT */ || rtype == 38U /* R_ARM_TARGET1 */ ||
         rtype == 42U /* R_ARM_PREL31 */ || rtype == 55U /* R_ARM_ABS32_NOI */ ||
         rtype == 56U /* R_ARM_REL32_NOI */;
}

bool is_nx_tls_reloc(uint32_t rtype, bool is_64bit) {
  if (is_64bit) {
    return rtype == 1028U /* TLS_DTPMOD64 */ || rtype == 1029U /* TLS_DTPREL64 */ ||
           rtype == 1030U /* TLS_TPREL64 */ || rtype == 1031U /* TLSDESC */;
  }
  return rtype == 13U /* TLS_DESC */ || rtype == 17U /* TLS_DTPMOD32 */ ||
         rtype == 18U /* TLS_DTPOFF32 */ || rtype == 19U /* TLS_TPOFF32 */;
}

int64_t decode_nx_reloc_addend(const NxModuleImage& mod, const NxReloc& r, bool is_64bit) {
  if (r.has_explicit_addend) {
    return is_64bit ? r.addend : static_cast<int64_t>(static_cast<int32_t>(r.addend));
  }
  if (r.offset > mod.flat.size()) return 0;
  const size_t avail = mod.flat.size() - static_cast<size_t>(r.offset);
  if (is_64bit) {
    if ((r.type == 257U || r.type == 260U) && avail >= 8U) {
      return rd_i64_le(mod.flat.data() + r.offset);
    }
    if ((r.type == 258U || r.type == 261U) && avail >= 4U) {
      return rd_i32_le(mod.flat.data() + r.offset);
    }
    return 0;
  }
  if (avail >= 4U) {
    if (r.type == 2U || r.type == 3U || r.type == 38U || r.type == 55U || r.type == 56U) {
      return rd_i32_le(mod.flat.data() + r.offset);
    }
    if (r.type == 42U /* R_ARM_PREL31 */) {
      const uint32_t raw = rd_u32_le(mod.flat.data() + r.offset);
      return static_cast<int32_t>(raw << 1) >> 1;
    }
  }
  return 0;
}

} // namespace

bool is_nso0_magic(const uint8_t* data, size_t len) {
  return data && len >= 0x100U && std::memcmp(data, "NSO0", 4) == 0;
}

bool is_nro0_magic(const uint8_t* data, size_t len) {
  return data && len >= 0x80U && std::memcmp(data + 0x10, "NRO0", 4) == 0;
}

bool is_kip1_magic(const uint8_t* data, size_t len) {
  return data && len >= 0x100U && std::memcmp(data, "KIP1", 4) == 0;
}

bool is_nxexe_v2_magic(const uint8_t* data, size_t len) {
  return data && len >= kNxExeHeaderSize && std::memcmp(data, "NXEXE\0\0\0", 8) == 0 &&
         rd_u32_le(data + 8) == kNxExeVersion;
}

bool parse_nso0(const uint8_t* data, size_t len, NxModuleImage& out) {
  if (!is_nso0_magic(data, len)) return false;

  NxModuleImage mod;
  mod.kind = NxModuleKind::Nso;
  const uint32_t flags = rd_u32_le(data + 0x0C);
  mod.zbic_warning = (flags & 0x80U) != 0U;

  const uint32_t text_foff = rd_u32_le(data + 0x10);
  const uint32_t text_moff = rd_u32_le(data + 0x14);
  const uint32_t text_sz = rd_u32_le(data + 0x18);
  const uint32_t mod_name_off = rd_u32_le(data + 0x1C);

  const uint32_t ro_foff = rd_u32_le(data + 0x20);
  const uint32_t ro_moff = rd_u32_le(data + 0x24);
  const uint32_t ro_sz = rd_u32_le(data + 0x28);
  const uint32_t mod_name_sz = rd_u32_le(data + 0x2C);

  const uint32_t da_foff = rd_u32_le(data + 0x30);
  const uint32_t da_moff = rd_u32_le(data + 0x34);
  const uint32_t da_sz = rd_u32_le(data + 0x38);
  const uint32_t bss_sz = rd_u32_le(data + 0x3C);

  std::memcpy(mod.build_id.data(), data + 0x40, 32U);
  const uint32_t text_csz = rd_u32_le(data + 0x60);
  const uint32_t ro_csz = rd_u32_le(data + 0x64);
  const uint32_t da_csz = rd_u32_le(data + 0x68);

  mod.hdr_api_info_off = rd_u32_le(data + 0x88);
  mod.hdr_api_info_size = rd_u32_le(data + 0x8C);
  mod.hdr_dynsym_size = rd_u32_le(data + 0x9C);

  if (mod_name_off > 0 && mod_name_sz > 0 && static_cast<uint64_t>(mod_name_off) + mod_name_sz <= len) {
    mod.name = read_cstr_bounded(data, len, mod_name_off, mod_name_sz);
  }
  if (mod.name.empty()) mod.name = "main";

  auto load_seg = [&](uint32_t foff, uint32_t csz, uint32_t dsz, bool compressed,
                      std::vector<uint8_t>& dst) -> bool {
    if (dsz == 0) return true;
    const uint32_t src_len = compressed ? csz : dsz;
    if (static_cast<uint64_t>(foff) + src_len > len) return false;
    if (compressed) {
      auto dec = decompress_lz4_block(data + foff, src_len, dsz);
      if (!dec) return false;
      dst = std::move(*dec);
    } else {
      dst.assign(data + foff, data + foff + dsz);
    }
    return true;
  };

  std::vector<uint8_t> text_buf, ro_buf, da_buf;
  if (!load_seg(text_foff, text_csz, text_sz, (flags & 1U) != 0U, text_buf)) return false;
  if (!load_seg(ro_foff, ro_csz, ro_sz, (flags & 2U) != 0U, ro_buf)) return false;
  if (!load_seg(da_foff, da_csz, da_sz, (flags & 4U) != 0U, da_buf)) return false;

  const uint64_t flat_end = std::max<uint64_t>(
      {static_cast<uint64_t>(text_moff) + text_buf.size(),
       static_cast<uint64_t>(ro_moff) + ro_buf.size(),
       static_cast<uint64_t>(da_moff) + da_buf.size()});
  if (flat_end == 0 || flat_end > 512ULL * 1024ULL * 1024ULL) return false;

  mod.flat.assign(static_cast<size_t>(flat_end), 0);
  if (!text_buf.empty()) std::memcpy(mod.flat.data() + text_moff, text_buf.data(), text_buf.size());
  if (!ro_buf.empty()) std::memcpy(mod.flat.data() + ro_moff, ro_buf.data(), ro_buf.size());
  if (!da_buf.empty()) std::memcpy(mod.flat.data() + da_moff, da_buf.data(), da_buf.size());

  mod.text = {text_moff, text_sz};
  mod.rodata = {ro_moff, ro_sz};
  mod.data = {da_moff, da_sz};
  mod.bss = {da_moff + da_sz, bss_sz};
  if (static_cast<uint64_t>(text_moff) + 8ULL <= mod.flat.size()) {
    mod.mod0_off = rd_u32_le(mod.flat.data() + text_moff + 4U);
  }

  parse_api_info(mod);
  out = std::move(mod);
  return true;
}

bool parse_nro0(const uint8_t* data, size_t len, NxModuleImage& out) {
  if (!is_nro0_magic(data, len)) return false;

  const uint32_t nro_size = rd_u32_le(data + 0x18);
  if (nro_size < 0x80U || nro_size > len) return false;

  const uint32_t text_off = rd_u32_le(data + 0x20);
  const uint32_t text_sz = rd_u32_le(data + 0x24);
  const uint32_t ro_off = rd_u32_le(data + 0x28);
  const uint32_t ro_sz = rd_u32_le(data + 0x2C);
  const uint32_t da_off = rd_u32_le(data + 0x30);
  const uint32_t da_sz = rd_u32_le(data + 0x34);
  const uint32_t bss_sz = rd_u32_le(data + 0x38);

  if (static_cast<uint64_t>(text_off) + text_sz > nro_size ||
      static_cast<uint64_t>(ro_off) + ro_sz > nro_size ||
      static_cast<uint64_t>(da_off) + da_sz > nro_size) {
    return false;
  }

  NxModuleImage mod;
  mod.kind = NxModuleKind::Nro;
  mod.name = "nro";
  mod.mod0_off = rd_u32_le(data + 0x04);
  mod.flag_aligned_header = (rd_u32_le(data + 0x08) & 1U) != 0U;

  std::memcpy(mod.build_id.data(), data + 0x40, 32U);
  mod.hdr_api_info_off = rd_u32_le(data + 0x68);
  mod.hdr_api_info_size = rd_u32_le(data + 0x6C);
  mod.hdr_dynsym_size = rd_u32_le(data + 0x7C);

  // Trim any trailing ASET homebrew asset section at nro_size.
  mod.flat.assign(data, data + nro_size);
  mod.text = {text_off, text_sz};
  mod.rodata = {ro_off, ro_sz};
  mod.data = {da_off, da_sz};
  mod.bss = {da_off + da_sz, bss_sz};

  parse_api_info(mod);
  out = std::move(mod);
  return true;
}

bool parse_kip1(const uint8_t* data, size_t len, NxModuleImage& out) {
  if (!is_kip1_magic(data, len)) return false;

  NxModuleImage mod;
  mod.kind = NxModuleKind::Kip;
  mod.name = read_cstr_bounded(data, 16, 0x04, 12);
  if (mod.name.empty()) mod.name = "kip";
  mod.kip_program_id = rd_u64_le(data + 0x10);
  const uint8_t flags = data[0x1F];
  mod.has_explicit_arch = true;
  mod.is_64bit = (flags & 0x08U) != 0U;

  struct KipSec {
    uint32_t moff = 0, dsz = 0, csz = 0;
  };
  KipSec secs[4]{};
  for (int i = 0; i < 4; ++i) {
    const uint8_t* sp = data + 0x20 + i * 16U;
    secs[i].moff = rd_u32_le(sp + 0);
    secs[i].dsz = rd_u32_le(sp + 4);
    secs[i].csz = rd_u32_le(sp + 8);
  }
  parse_kac_descriptors(data + 0x80, 0x80U, mod.kip_allowed_svcs);

  constexpr uint64_t kMaxKipFlatSize = 256ULL * 1024ULL * 1024ULL;
  size_t fpos = 0x100U;
  std::vector<uint8_t> bufs[3];
  for (int i = 0; i < 3; ++i) {
    if (secs[i].dsz > kMaxKipFlatSize ||
        static_cast<uint64_t>(secs[i].moff) + secs[i].dsz > kMaxKipFlatSize) {
      return false;
    }
    if (secs[i].csz > 0) {
      if (secs[i].csz > len - fpos) return false;
      const bool comp = (flags & (1U << i)) != 0U;
      if (comp) {
        auto dec = decompress_blz12(data + fpos, secs[i].csz, static_cast<size_t>(kMaxKipFlatSize));
        if (!dec) return false;
        bufs[i] = std::move(*dec);
      } else {
        bufs[i].assign(data + fpos, data + fpos + secs[i].csz);
      }
      fpos += secs[i].csz;
    }
    if (bufs[i].size() > kMaxKipFlatSize) return false;
    if (bufs[i].size() < secs[i].dsz) bufs[i].resize(secs[i].dsz, 0);
  }

  const uint64_t flat_end = std::max<uint64_t>(
      {static_cast<uint64_t>(secs[0].moff) + bufs[0].size(),
       static_cast<uint64_t>(secs[1].moff) + bufs[1].size(),
       static_cast<uint64_t>(secs[2].moff) + bufs[2].size()});
  if (flat_end == 0 || flat_end > kMaxKipFlatSize) return false;

  mod.flat.assign(static_cast<size_t>(flat_end), 0);
  for (int i = 0; i < 3; ++i) {
    if (!bufs[i].empty()) std::memcpy(mod.flat.data() + secs[i].moff, bufs[i].data(), bufs[i].size());
  }
  mod.text = {secs[0].moff, static_cast<uint32_t>(bufs[0].size())};
  mod.rodata = {secs[1].moff, static_cast<uint32_t>(bufs[1].size())};
  mod.data = {secs[2].moff, static_cast<uint32_t>(bufs[2].size())};
  mod.bss = {secs[3].moff ? secs[3].moff : (secs[2].moff + static_cast<uint32_t>(bufs[2].size())),
             secs[3].dsz};
  if (static_cast<uint64_t>(secs[0].moff) + 8ULL <= mod.flat.size()) {
    mod.mod0_off = rd_u32_le(mod.flat.data() + secs[0].moff + 4U);
  }

  out = std::move(mod);
  return true;
}

bool parse_npdm(const uint8_t* data, size_t len, NxNpdmInfo& out) {
  if (!data || len < 0x80U || std::memcmp(data, "META", 4) != 0) return false;
  NxNpdmInfo info;
  info.is_64bit = (data[0x0C] & 1U) != 0U;
  info.title_name = read_cstr_bounded(data, len, 0x10, 16);

  const uint32_t aci0_off = rd_u32_le(data + 0x70);
  const uint32_t aci0_sz = rd_u32_le(data + 0x74);
  if (aci0_sz >= 0x40U && static_cast<uint64_t>(aci0_off) + aci0_sz <= len &&
      std::memcmp(data + aci0_off, "ACI0", 4) == 0) {
    const uint8_t* aci = data + aci0_off;
    info.program_id = rd_u64_le(aci + 0x10);
    const uint32_t sac_off = rd_u32_le(aci + 0x28);
    const uint32_t sac_sz = rd_u32_le(aci + 0x2C);
    const uint32_t kac_off = rd_u32_le(aci + 0x30);
    const uint32_t kac_sz = rd_u32_le(aci + 0x34);

    if (static_cast<uint64_t>(sac_off) + sac_sz <= aci0_sz) {
      size_t pos = 0;
      while (pos < sac_sz) {
        const uint8_t ctrl = aci[sac_off + pos++];
        const size_t slen = static_cast<size_t>(ctrl & 0x07U) + 1U;
        if (pos + slen > sac_sz) break;
        std::string sname = read_cstr_bounded(aci + sac_off, sac_sz, pos, slen);
        pos += slen;
        if (!sname.empty()) info.sac_services.push_back(std::move(sname));
      }
    }
    if (static_cast<uint64_t>(kac_off) + kac_sz <= aci0_sz) {
      parse_kac_descriptors(aci + kac_off, kac_sz, info.allowed_svcs);
    }
  }
  out = std::move(info);
  return true;
}

bool parse_nxexe_v2(const uint8_t* data, size_t len, NxExeHeader& out) {
  if (!is_nxexe_v2_magic(data, len)) return false;

  NxExeHeader h;
  h.version = rd_u32_le(data + 0x08);
  h.flags = rd_u32_le(data + 0x0C);
  const uint32_t num_mods = rd_u32_le(data + 0x10);
  const uint32_t num_syms = rd_u32_le(data + 0x14);
  const uint32_t strtab_off = rd_u32_le(data + 0x18);
  const uint32_t strtab_size = rd_u32_le(data + 0x1C);
  h.base_addr = rd_u64_le(data + 0x20);

  if (num_mods == 0 || num_mods > 256U || num_syms > 4000000U) return false;
  const uint64_t mod_end =
      static_cast<uint64_t>(kNxExeHeaderSize) + static_cast<uint64_t>(num_mods) * kNxExeModuleEntrySize;
  const uint64_t sym_end = mod_end + static_cast<uint64_t>(num_syms) * kNxExeSymbolEntrySize;
  if (sym_end > len) return false;
  if (strtab_size > 0 && static_cast<uint64_t>(strtab_off) + strtab_size > len) return false;

  auto get_str = [&](uint32_t soff) -> std::string {
    if (strtab_size == 0 || soff >= strtab_size) return {};
    return read_cstr_bounded(data + strtab_off, strtab_size, soff, 2048);
  };

  h.modules.reserve(num_mods);
  for (uint32_t i = 0; i < num_mods; ++i) {
    const uint8_t* mp = data + kNxExeHeaderSize + static_cast<size_t>(i) * kNxExeModuleEntrySize;
    NxExeModuleEntry m;
    m.kind = static_cast<NxModuleKind>(rd_u32_le(mp + 0x00));
    m.name = get_str(rd_u32_le(mp + 0x04));
    m.base_addr = rd_u64_le(mp + 0x08);
    m.payload_off = rd_u32_le(mp + 0x10);
    m.payload_size = rd_u32_le(mp + 0x14);
    m.text_off = rd_u32_le(mp + 0x18);
    m.text_size = rd_u32_le(mp + 0x1C);
    m.rodata_off = rd_u32_le(mp + 0x20);
    m.rodata_size = rd_u32_le(mp + 0x24);
    m.data_off = rd_u32_le(mp + 0x28);
    m.data_size = rd_u32_le(mp + 0x2C);
    m.bss_off = rd_u32_le(mp + 0x30);
    m.bss_size = rd_u32_le(mp + 0x34);
    m.mod0_off = rd_u32_le(mp + 0x38);
    m.flags = rd_u32_le(mp + 0x3C);
    std::memcpy(m.build_id.data(), mp + 0x40, 32U);
    if (static_cast<uint64_t>(m.payload_off) + m.payload_size > len) return false;
    h.modules.push_back(std::move(m));
  }

  h.symbols.reserve(num_syms);
  for (uint32_t i = 0; i < num_syms; ++i) {
    const uint8_t* sp = data + mod_end + static_cast<size_t>(i) * kNxExeSymbolEntrySize;
    NxExeSymbolEntry s;
    s.addr = rd_u64_le(sp + 0x00);
    s.size = rd_u64_le(sp + 0x08);
    s.name = get_str(rd_u32_le(sp + 0x10));
    const uint32_t km = rd_u32_le(sp + 0x14);
    s.kind = static_cast<uint8_t>(km & 0xFFU);
    s.mod_idx = km >> 8;
    if (!s.name.empty()) h.symbols.push_back(std::move(s));
  }

  out = std::move(h);
  return true;
}

bool probe_nx_module_is_64bit(const NxModuleImage& mod) {
  if (mod.has_explicit_arch) return mod.is_64bit;
  auto mod0_rel = locate_mod0_offset(mod);
  if (!mod0_rel) return true;
  const int32_t dyn_delta = rd_i32_le(mod.flat.data() + *mod0_rel + 0x04);
  if (dyn_delta == 0) return true;
  const int64_t dyn_off = static_cast<int64_t>(*mod0_rel) + static_cast<int64_t>(dyn_delta);
  if (dyn_off < 0 || static_cast<uint64_t>(dyn_off) + 16ULL > mod.flat.size()) return true;
  return detect_64bit_from_dynamic(mod, static_cast<size_t>(dyn_off));
}

void analyze_nx_module_elf(NxModuleImage& mod) {
  auto mod0_rel_opt = locate_mod0_offset(mod);
  if (!mod0_rel_opt) return;
  const size_t mod0_rel = *mod0_rel_opt;

  // Signed int32 offsets relative to mod0_va.
  const uint64_t mod0_va = mod.base_addr + mod0_rel;
  auto rel_va = [&](int32_t delta) -> uint64_t {
    if (delta == 0) return 0;
    return mod0_va + static_cast<uint64_t>(static_cast<int64_t>(delta));
  };

  NxMod0Info m0;
  m0.mod0_va = mod0_va;
  m0.dynamic_va = rel_va(rd_i32_le(mod.flat.data() + mod0_rel + 0x04));
  m0.bss_start_va = rel_va(rd_i32_le(mod.flat.data() + mod0_rel + 0x08));
  m0.bss_end_va = rel_va(rd_i32_le(mod.flat.data() + mod0_rel + 0x0C));
  m0.eh_frame_hdr_start_va = rel_va(rd_i32_le(mod.flat.data() + mod0_rel + 0x10));
  m0.eh_frame_hdr_end_va = rel_va(rd_i32_le(mod.flat.data() + mod0_rel + 0x14));

  // Optional chained libnx LNY0/LNY1/LNY2 extensions right after MOD0 (+0x1C, +0x28, +0x34).
  for (size_t ext_off = 0x1CU; ext_off <= 0x34U && mod0_rel + ext_off + 12U <= mod.flat.size();
       ext_off += 12U) {
    const uint8_t* ext = mod.flat.data() + mod0_rel + ext_off;
    if (std::memcmp(ext, "LNY0", 4) == 0) {
      m0.lny_got_start_va = rel_va(rd_i32_le(ext + 4));
      m0.lny_got_end_va = rel_va(rd_i32_le(ext + 8));
    } else if (std::memcmp(ext, "LNY1", 4) == 0) {
      m0.relro_start_va = rel_va(rd_i32_le(ext + 4));
      m0.full_relro_end_va = rel_va(rd_i32_le(ext + 8));
    } else if (std::memcmp(ext, "LNY2", 4) == 0) {
      if (m0.relro_start_va == 0) m0.relro_start_va = rel_va(rd_i32_le(ext + 4));
      if (m0.full_relro_end_va == 0) m0.full_relro_end_va = rel_va(rd_i32_le(ext + 8));
    } else {
      break;
    }
  }
  mod.mod0 = m0;

  // Update BSS bounds from MOD0 if module header left bss empty.
  if (mod.bss.size == 0 && m0.bss_end_va > m0.bss_start_va && m0.bss_start_va >= mod.base_addr &&
      m0.bss_start_va - mod.base_addr <= UINT32_MAX &&
      m0.bss_end_va - m0.bss_start_va <= UINT32_MAX) {
    mod.bss.off = static_cast<uint32_t>(m0.bss_start_va - mod.base_addr);
    mod.bss.size = static_cast<uint32_t>(m0.bss_end_va - m0.bss_start_va);
  }

  // Parse .dynamic
  size_t dyn_off = 0;
  if (m0.dynamic_va == 0 || !va_to_flat_off(mod, m0.dynamic_va, 16U, dyn_off)) return;

  if (!mod.has_explicit_arch) {
    mod.is_64bit = detect_64bit_from_dynamic(mod, dyn_off);
  }
  const bool is64 = mod.is_64bit;
  const size_t ent_sz = is64 ? 16U : 8U;

  NxDynamicInfo dyn;
  dyn.syment = is64 ? 24U : 16U;
  dyn.relaent = is64 ? 24U : 12U;
  dyn.relent = is64 ? 16U : 8U;
  dyn.relrent = is64 ? 8U : 4U;
  dyn.pltrel_type = is64 ? 7ULL : 17ULL;

  for (size_t pos = dyn_off; pos + ent_sz <= mod.flat.size(); pos += ent_sz) {
    const uint64_t tag = is64 ? rd_u64_le(mod.flat.data() + pos) : rd_u32_le(mod.flat.data() + pos);
    const uint64_t val =
        is64 ? rd_u64_le(mod.flat.data() + pos + 8U) : rd_u32_le(mod.flat.data() + pos + 4U);
    if (tag == 0) break;
    switch (tag) {
      case 2: dyn.pltrelsz = val; break;
      case 3: if (val) dyn.pltgot_va = mod.base_addr + val; break;
      case 4: if (val) dyn.hash_va = mod.base_addr + val; break;
      case 5: if (val) dyn.strtab_va = mod.base_addr + val; break;
      case 6: if (val) dyn.symtab_va = mod.base_addr + val; break;
      case 7: if (val) dyn.rela_va = mod.base_addr + val; break;
      case 8: dyn.relasz = val; break;
      case 9: if (val) dyn.relaent = val; break;
      case 10: dyn.strsz = val; break;
      case 11: if (val) dyn.syment = val; break;
      case 12: if (val) dyn.init_va = mod.base_addr + val; break;
      case 13: if (val) dyn.fini_va = mod.base_addr + val; break;
      case 17: if (val) dyn.rel_va = mod.base_addr + val; break;
      case 18: dyn.relsz = val; break;
      case 19: if (val) dyn.relent = val; break;
      case 20: dyn.pltrel_type = val; break;
      case 23: if (val) dyn.jmprel_va = mod.base_addr + val; break;
      case 25: if (val) dyn.init_array_va = mod.base_addr + val; break;
      case 26: if (val) dyn.fini_array_va = mod.base_addr + val; break;
      case 27: dyn.init_arraysz = val; break;
      case 28: dyn.fini_arraysz = val; break;
      case 32: if (val) dyn.preinit_array_va = mod.base_addr + val; break;
      case 33: dyn.preinit_arraysz = val; break;
      case 35: case 0x6FFFE001ULL: dyn.relrsz = val; break;
      case 36: case 0x6FFFE000ULL: if (val) dyn.relr_va = mod.base_addr + val; break;
      case 37: case 0x6FFFE003ULL: if (val) dyn.relrent = val; break;
      case 0x6FFFFEF5ULL: if (val) dyn.gnu_hash_va = mod.base_addr + val; break;
      default: break;
    }
  }

  // Parse .dynsym (priority: NSO/NRO header dynsym_size -> DT_HASH -> DT_GNU_HASH -> strtab-symtab).
  size_t sym_off = 0, str_off = 0;
  const bool have_sym = (dyn.symtab_va != 0 && va_to_flat_off(mod, dyn.symtab_va, dyn.syment, sym_off));
  const bool have_str = (dyn.strtab_va != 0 && va_to_flat_off(mod, dyn.strtab_va, 1U, str_off));
  const size_t str_len = have_str ? std::min<size_t>(dyn.strsz ? dyn.strsz : (mod.flat.size() - str_off),
                                                     mod.flat.size() - str_off)
                                  : 0U;

  if (have_sym && dyn.syment >= (is64 ? 24U : 16U)) {
    uint32_t nsyms = 0;
    if (mod.hdr_dynsym_size > 0) {
      nsyms = static_cast<uint32_t>(mod.hdr_dynsym_size / dyn.syment);
    }
    if (nsyms == 0 && dyn.hash_va != 0) {
      size_t hoff = 0;
      if (va_to_flat_off(mod, dyn.hash_va, 8U, hoff)) {
        nsyms = rd_u32_le(mod.flat.data() + hoff + 4U);
      }
    }
    if (nsyms == 0 && dyn.gnu_hash_va != 0) {
      size_t ghoff = 0;
      if (va_to_flat_off(mod, dyn.gnu_hash_va, 16U, ghoff)) {
        nsyms = count_symbols_from_gnu_hash(mod.flat.data(), mod.flat.size(), ghoff, is64);
      }
    }
    if (nsyms == 0 && have_str && str_off > sym_off) {
      nsyms = static_cast<uint32_t>((str_off - sym_off) / dyn.syment);
    }
    const size_t max_possible = (mod.flat.size() - sym_off) / dyn.syment;
    nsyms = static_cast<uint32_t>(std::min<size_t>(nsyms, std::min<size_t>(max_possible, 2000000U)));

    dyn.symbols.reserve(nsyms);
    for (uint32_t i = 0; i < nsyms; ++i) {
      const uint8_t* sp = mod.flat.data() + sym_off + static_cast<size_t>(i) * dyn.syment;
      NxDynSymbol sym;
      sym.index = i;
      const uint32_t name_off = rd_u32_le(sp + 0);
      if (is64) {
        const uint8_t info = sp[4];
        sym.bind = info >> 4;
        sym.type = info & 0xFU;
        sym.visibility = sp[5] & 0x3U;
        sym.shndx = rd_u16_le(sp + 6);
        sym.value = rd_u64_le(sp + 8);
        sym.size = rd_u64_le(sp + 16);
      } else {
        sym.value = rd_u32_le(sp + 4);
        sym.size = rd_u32_le(sp + 8);
        const uint8_t info = sp[12];
        sym.bind = info >> 4;
        sym.type = info & 0xFU;
        sym.visibility = sp[13] & 0x3U;
        sym.shndx = rd_u16_le(sp + 14);
      }
      if (have_str && name_off < str_len) {
        sym.name = read_cstr_bounded(mod.flat.data() + str_off, str_len, name_off, 2048);
      }
      dyn.symbols.push_back(std::move(sym));
    }
  }

  auto parse_rel_table = [&](uint64_t tbl_va, uint64_t tbl_sz, uint64_t stride, bool is_rela,
                             bool is_jmprel) {
    const uint64_t min_stride = is64 ? (is_rela ? 24ULL : 16ULL) : (is_rela ? 12ULL : 8ULL);
    if (tbl_va == 0 || tbl_sz == 0 || tbl_sz > mod.flat.size() || stride < min_stride) return;
    size_t toff = 0;
    if (!va_to_flat_off(mod, tbl_va, static_cast<size_t>(tbl_sz), toff)) return;
    const size_t count = static_cast<size_t>(tbl_sz / stride);
    for (size_t i = 0; i < count; ++i) {
      const uint8_t* rp = mod.flat.data() + toff + i * static_cast<size_t>(stride);
      NxReloc r;
      r.has_explicit_addend = is_rela;
      r.is_jmprel = is_jmprel;
      if (is64) {
        r.offset = rd_u64_le(rp + 0);
        const uint64_t info = rd_u64_le(rp + 8);
        r.sym_idx = static_cast<uint32_t>(info >> 32);
        r.type = static_cast<uint32_t>(info & 0xFFFFFFFFULL);
        r.addend = is_rela ? rd_i64_le(rp + 16) : 0;
      } else {
        r.offset = rd_u32_le(rp + 0);
        const uint32_t info = rd_u32_le(rp + 4);
        r.sym_idx = info >> 8;
        r.type = info & 0xFFU;
        r.addend = is_rela ? rd_i32_le(rp + 8) : 0;
      }
      dyn.relocs.push_back(r);
    }
  };

  parse_rel_table(dyn.rela_va, dyn.relasz, dyn.relaent, true, false);
  parse_rel_table(dyn.rel_va, dyn.relsz, dyn.relent, false, false);
  if (dyn.jmprel_va != 0 && dyn.pltrelsz != 0) {
    const bool jmp_is_rela = (dyn.pltrel_type == 7ULL);
    parse_rel_table(dyn.jmprel_va, dyn.pltrelsz, jmp_is_rela ? dyn.relaent : dyn.relent, jmp_is_rela, true);
  }

  // Parse DT_RELR (unconditionally advance `where += (8*W - 1) * W` on every bitmap).
  if (dyn.relr_va != 0 && dyn.relrsz != 0 && dyn.relrsz <= mod.flat.size()) {
    const size_t w = is64 ? 8U : 4U;
    size_t roff = 0;
    if (va_to_flat_off(mod, dyn.relr_va, static_cast<size_t>(dyn.relrsz), roff)) {
      const size_t nwords = static_cast<size_t>(dyn.relrsz) / w;
      uint64_t where = 0;
      for (size_t i = 0; i < nwords; ++i) {
        const uint64_t entry =
            is64 ? rd_u64_le(mod.flat.data() + roff + i * 8U) : rd_u32_le(mod.flat.data() + roff + i * 4U);
        if ((entry & 1ULL) == 0ULL) {
          where = entry;
          dyn.relr_offsets.push_back(where);
          where += w;
        } else {
          const unsigned bits = static_cast<unsigned>(8U * w - 1U);
          for (unsigned b = 0; b < bits; ++b) {
            if ((entry >> (b + 1U)) & 1ULL) {
              dyn.relr_offsets.push_back(where + static_cast<uint64_t>(b) * w);
            }
          }
          where += static_cast<uint64_t>(bits) * w;
        }
      }
    }
  }

  mod.dyn = std::move(dyn);
}

NxLinkResult link_nx_modules(std::vector<NxModuleImage>& mods, bool is_64bit, uint64_t extern_base) {
  NxLinkResult res;
  const uint64_t w = is_64bit ? 8ULL : 4ULL;
  const uint64_t max_slot = is_64bit ? 0x10000ULL : 0x1000ULL;
  const uint64_t ext_va_limit = is_64bit ? (UINT64_MAX - 0x100000ULL) : 0xF0000000ULL;
  res.extern_alloc = ExternSlotAllocator(extern_base, w, ext_va_limit, max_slot);

  // Build global Horizon rtld export lookup (load order: rtld -> main -> wkc* -> subsdk* -> sdk).
  // First STB_GLOBAL wins; first STB_WEAK serves as fallback if no STB_GLOBAL exists in any module.
  struct GlobalExport {
    uint64_t va = 0;
    bool is_weak = true;
  };
  std::unordered_map<std::string, GlobalExport> global_exports;

  for (const auto& mod : mods) {
    if (!mod.dyn) continue;
    for (const auto& sym : mod.dyn->symbols) {
      if (sym.shndx == 0 || sym.shndx == 0xFFF1U /* SHN_ABS */ || sym.shndx == 0xFFF2U /* SHN_COMMON */ ||
          sym.type == 6U /* STT_TLS */ || sym.name.empty()) {
        continue;
      }
      if (sym.bind != 1U /* STB_GLOBAL */ && sym.bind != 2U /* STB_WEAK */) continue;
      if (sym.visibility == 2U /* STV_HIDDEN */ || sym.visibility == 1U /* STV_INTERNAL */) continue;
      const uint64_t va = mod.base_addr + sym.value;
      const bool weak = (sym.bind == 2U);
      auto it = global_exports.find(sym.name);
      if (it == global_exports.end()) {
        global_exports[sym.name] = {va, weak};
      } else if (it->second.is_weak && !weak) {
        it->second = {va, false};
      }
    }
  }

  // Pre-scan symbol-bearing relocations so each .extern slot accommodates st_size, positive
  // relocation addends (e.g., Itanium RTTI `_ZTV... + 0x10`), and vtable address points.
  for (const auto& mod : mods) {
    if (!mod.dyn) continue;
    const auto& syms = mod.dyn->symbols;
    for (const auto& r : mod.dyn->relocs) {
      if (!is_nx_symbol_reloc(r.type, is_64bit)) continue;
      if (r.type == 1024U /* R_AARCH64_COPY */ || r.type == 20U /* R_ARM_COPY */) continue;
      if (r.offset > mod.flat.size() || mod.flat.size() - r.offset < 4U) continue;
      if (r.sym_idx >= syms.size()) continue;
      const auto& s = syms[r.sym_idx];
      if (s.shndx != 0 || s.name.empty() || global_exports.find(s.name) != global_exports.end()) {
        continue;
      }
      res.extern_alloc.reserve(s.name, s.size, decode_nx_reloc_addend(mod, r, is_64bit));
    }
  }

  // Pass 1: Per-module RELR, RELATIVE/IRELATIVE, and TLS slot recording.
  for (auto& mod : mods) {
    if (!mod.dyn) continue;

    for (uint64_t rel_off : mod.dyn->relr_offsets) {
      if (rel_off <= mod.flat.size() && w <= mod.flat.size() - rel_off) {
        uint8_t* p = mod.flat.data() + rel_off;
        if (is_64bit) wr_u64_le(p, rd_u64_le(p) + mod.base_addr);
        else wr_u32_le(p, rd_u32_le(p) + static_cast<uint32_t>(mod.base_addr));
      }
    }

    for (const auto& r : mod.dyn->relocs) {
      if (r.offset > mod.flat.size() || mod.flat.size() - r.offset < 4U) continue;
      const uint64_t place_va = mod.base_addr + r.offset;
      if (is_nx_tls_reloc(r.type, is_64bit)) {
        res.tls_slots.push_back(place_va);
        continue;
      }
      if (is_64bit) {
        if (r.type == 1027U /* R_AARCH64_RELATIVE */ || r.type == 1032U /* R_AARCH64_IRELATIVE */) {
          if (mod.flat.size() - r.offset < 8U) continue;
          const int64_t add = r.has_explicit_addend ? r.addend : rd_i64_le(mod.flat.data() + r.offset);
          const uint64_t val = mod.base_addr + static_cast<uint64_t>(add);
          wr_u64_le(mod.flat.data() + r.offset, val);
          if (r.type == 1032U) {
            res.got_slots[place_va] = {val, {}, false, true};
            res.irelative_resolvers.push_back(val);
          }
        }
      } else {
        if (r.type == 23U /* R_ARM_RELATIVE */ || r.type == 160U /* R_ARM_IRELATIVE */) {
          const int32_t add =
              r.has_explicit_addend ? static_cast<int32_t>(r.addend) : rd_i32_le(mod.flat.data() + r.offset);
          const uint32_t val = static_cast<uint32_t>(mod.base_addr + static_cast<uint64_t>(static_cast<int64_t>(add)));
          wr_u32_le(mod.flat.data() + r.offset, val);
          if (r.type == 160U) {
            res.got_slots[place_va] = {val, {}, false, true};
            res.irelative_resolvers.push_back(val);
          }
        }
      }
    }
  }

  // Pass 2: Cross-module symbol-bearing relocations (respecting STV_PROTECTED/HIDDEN/INTERNAL & STB_LOCAL).
  for (auto& mod : mods) {
    if (!mod.dyn) continue;
    const auto& syms = mod.dyn->symbols;

    for (const auto& r : mod.dyn->relocs) {
      if (!is_nx_symbol_reloc(r.type, is_64bit)) continue;
      if (r.offset > UINT64_MAX - mod.base_addr) continue;
      const uint64_t place_va = mod.base_addr + r.offset;
      // R_*_COPY targets `.dynbss` inside `.bss` (often beyond `mod.flat.size()`).
      if (r.type == 1024U /* R_AARCH64_COPY */ || r.type == 20U /* R_ARM_COPY */) {
        if (r.sym_idx < syms.size() && !syms[r.sym_idx].name.empty()) {
          res.copy_imports[place_va] = syms[r.sym_idx].name;
        }
        continue;
      }
      if (r.offset > mod.flat.size() || mod.flat.size() - r.offset < 4U) continue;

      uint64_t sym_va = 0;
      std::string sym_name;
      bool resolved_external = false;

      if (r.sym_idx < syms.size()) {
        const auto& s = syms[r.sym_idx];
        sym_name = s.name;
        const uint64_t local_va = (s.shndx == 0xFFF1U /* SHN_ABS */) ? s.value : (mod.base_addr + s.value);
        const bool force_local =
            (s.shndx != 0) && (s.shndx == 0xFFF1U || s.bind == 0U || s.visibility == 3U /* STV_PROTECTED */ ||
                               s.visibility == 2U /* STV_HIDDEN */ ||
                               s.visibility == 1U /* STV_INTERNAL */ || s.name.empty());
        if (force_local) {
          sym_va = local_va;
        } else if (!s.name.empty()) {
          if (auto git = global_exports.find(s.name); git != global_exports.end()) {
            sym_va = git->second.va;
          } else if (s.shndx != 0) {
            sym_va = local_va;
          } else {
            sym_va = res.extern_alloc.alloc(s.name);
            resolved_external = (sym_va != 0);
          }
        }
      }
      if (sym_va == 0) continue;

      uint8_t* dest = mod.flat.data() + r.offset;
      const uint64_t add_u = static_cast<uint64_t>(decode_nx_reloc_addend(mod, r, is_64bit));
      if (is_64bit) {
        switch (r.type) {
          case 257U: // R_AARCH64_ABS64
          case 1025U: // R_AARCH64_GLOB_DAT
          case 1026U: // R_AARCH64_JUMP_SLOT
          {
            if (mod.flat.size() - r.offset < 8U) break;
            const uint64_t val = sym_va + add_u;
            wr_u64_le(dest, val);
            if (r.type == 1025U || r.type == 1026U || r.is_jmprel) {
              res.got_slots[place_va] = {val, sym_name, resolved_external, false};
            }
            break;
          }
          case 258U: // R_AARCH64_ABS32
            wr_u32_le(dest, static_cast<uint32_t>(sym_va + add_u));
            break;
          case 260U: // R_AARCH64_PREL64
            if (mod.flat.size() - r.offset >= 8U) {
              wr_u64_le(dest, sym_va + add_u - place_va);
            }
            break;
          case 261U: // R_AARCH64_PREL32
            wr_u32_le(dest, static_cast<uint32_t>(sym_va + add_u - place_va));
            break;
          default:
            break;
        }
      } else {
        switch (r.type) {
          case 2U:  // R_ARM_ABS32
          case 38U: // R_ARM_TARGET1
          case 55U: // R_ARM_ABS32_NOI
            wr_u32_le(dest, static_cast<uint32_t>(sym_va + add_u));
            break;
          case 3U:  // R_ARM_REL32
          case 56U: // R_ARM_REL32_NOI
            wr_u32_le(dest, static_cast<uint32_t>(sym_va + add_u - place_va));
            break;
          case 42U: { // R_ARM_PREL31 (preserves top bit 31)
            const uint32_t orig = rd_u32_le(dest);
            const uint32_t delta = static_cast<uint32_t>(sym_va + add_u - place_va);
            wr_u32_le(dest, (orig & 0x80000000U) | (delta & 0x7FFFFFFFU));
            break;
          }
          case 21U: // R_ARM_GLOB_DAT
          case 22U: // R_ARM_JUMP_SLOT
          {
            const uint32_t val = static_cast<uint32_t>(sym_va + add_u);
            wr_u32_le(dest, val);
            res.got_slots[place_va] = {val, sym_name, resolved_external, false};
            break;
          }
          default:
            break;
        }
      }
    }
  }

  return res;
}

std::vector<NxPltStub> scan_aarch64_plt_stubs(const NxModuleImage& mod) {
  std::vector<NxPltStub> out;
  if (mod.text.size < 12U || static_cast<uint64_t>(mod.text.off) + mod.text.size > mod.flat.size()) {
    return out;
  }

  const uint8_t* tp = mod.flat.data() + mod.text.off;
  const size_t sz = mod.text.size;
  for (size_t off = 0; off + 12U <= sz; ) {
    const uint64_t va = mod.base_addr + mod.text.off + off;
    if (auto dec = analysis::decode_aarch64_plt_stub_bytes(tp + off, sz - off, va)) {
      out.push_back({va, dec->got_addr});
      off += dec->stub_len;
      continue;
    }
    off += 4U;
  }
  return out;
}

std::vector<NxPltStub> scan_arm32_plt_stubs(const NxModuleImage& mod) {
  std::vector<NxPltStub> out;
  if (mod.text.size < 12U || static_cast<uint64_t>(mod.text.off) + mod.text.size > mod.flat.size()) {
    return out;
  }

  const uint8_t* tp = mod.flat.data() + mod.text.off;
  const size_t sz = mod.text.size;
  for (size_t off = 0; off + 12U <= sz; ) {
    const uint64_t va = mod.base_addr + mod.text.off + off;
    if (auto dec = analysis::decode_arm32_plt_stub_bytes(tp + off, sz - off, va)) {
      out.push_back({va, dec->got_addr});
      off += dec->stub_len;
      continue;
    }
    off += 4U;
  }
  return out;
}

std::vector<uint64_t> parse_nx_unwind_functions(const NxModuleImage& mod, bool is_64bit) {
  std::vector<uint64_t> funcs;
  if (!mod.mod0) return funcs;
  const uint64_t start_va = mod.mod0->eh_frame_hdr_start_va;
  const uint64_t end_va = mod.mod0->eh_frame_hdr_end_va;
  if (start_va == 0 || end_va <= start_va || end_va - start_va > mod.flat.size()) return funcs;

  size_t off = 0;
  const size_t span = static_cast<size_t>(end_va - start_va);
  if (!va_to_flat_off(mod, start_va, span, off)) return funcs;

  const uint64_t text_lo = mod.base_addr + mod.text.off;
  const uint64_t text_hi = text_lo + mod.text.size;

  if (!is_64bit) {
    // AArch32 `.ARM.exidx`: 8-byte entries {prel31_func_off, unwind_word}.
    const size_t n = span / 8U;
    funcs.reserve(n);
    for (size_t i = 0; i < n; ++i) {
      const uint8_t* ep = mod.flat.data() + off + i * 8U;
      const uint32_t raw_off = rd_u32_le(ep + 0);
      const uint32_t unwind = rd_u32_le(ep + 4);
      if (i + 1 == n && unwind == 1U) continue;
      const int32_t rel = static_cast<int32_t>(raw_off << 1) >> 1;
      const uint64_t entry_va = start_va + i * 8ULL;
      const uint64_t fn_va = entry_va + static_cast<uint64_t>(static_cast<int64_t>(rel));
      if ((fn_va & 1ULL) == 0ULL && fn_va >= text_lo && fn_va < text_hi) funcs.push_back(fn_va);
    }
    return funcs;
  }

  // AArch64 DWARF `.eh_frame_hdr` v1
  const uint8_t* p = mod.flat.data() + off;
  if (span < 4U || p[0] != 1U) return funcs;
  const uint8_t eh_frame_ptr_enc = p[1];
  const uint8_t fde_count_enc = p[2];
  const uint8_t table_enc = p[3];

  size_t pos = 4U;
  uint64_t eh_frame_va = 0;
  uint64_t fde_count = 0;
  if (eh_frame_ptr_enc != 0xFFU) {
    if (!read_eh_pointer(mod, p, span, pos, eh_frame_ptr_enc, start_va, start_va, true, eh_frame_va)) {
      return funcs;
    }
  }
  if (fde_count_enc != 0xFFU) {
    // fde_count is an integer count, never a module-relative address.
    if (!read_eh_pointer(mod, p, span, pos, fde_count_enc, start_va, start_va, true, fde_count, false)) {
      return funcs;
    }
  }

  if (table_enc != 0xFFU && fde_count > 0 && fde_count <= 2000000U) {
    funcs.reserve(std::min<size_t>(static_cast<size_t>(fde_count), span / 2U));
    for (uint64_t i = 0; i < fde_count && pos < span; ++i) {
      uint64_t fn_va = 0, fde_va = 0;
      if (!read_eh_pointer(mod, p, span, pos, table_enc, start_va, start_va, true, fn_va)) break;
      if (!read_eh_pointer(mod, p, span, pos, table_enc, start_va, start_va, true, fde_va)) break;
      if ((fn_va & 3ULL) == 0ULL && fn_va >= text_lo && fn_va < text_hi) {
        funcs.push_back(fn_va);
      }
    }
    if (!funcs.empty()) return funcs;
  }

  // Fallback: walk `.eh_frame` CIE/FDE records directly if search table was omitted.
  size_t eh_off = 0;
  if (eh_frame_va != 0 && va_to_flat_off(mod, eh_frame_va, 8U, eh_off)) {
    const size_t eh_max = mod.flat.size() - eh_off;
    const uint8_t* ep = mod.flat.data() + eh_off;
    std::unordered_map<size_t, uint8_t> cie_fde_enc;
    size_t cur = 0;
    while (cur + 4U <= eh_max) {
      uint64_t rec_len = rd_u32_le(ep + cur);
      size_t hdr_sz = 4U;
      if (rec_len == 0) break;
      const bool dwarf64 = (rec_len == 0xFFFFFFFFULL);
      if (dwarf64) {
        if (cur + 12U > eh_max) break;
        rec_len = rd_u64_le(ep + cur + 4U);
        hdr_sz = 12U;
      }
      const size_t id_sz = dwarf64 ? 8U : 4U;
      if (rec_len < id_sz || rec_len > eh_max - cur - hdr_sz) break;
      const size_t body = cur + hdr_sz;
      const size_t rec_end = body + static_cast<size_t>(rec_len);
      const uint64_t cie_id = dwarf64 ? rd_u64_le(ep + body) : static_cast<uint64_t>(rd_u32_le(ep + body));
      if (cie_id == 0ULL) {
        uint8_t fde_enc = 0x00U;
        size_t q = body + id_sz;
        if (q < rec_end) {
          const uint8_t ver = ep[q++];
          const size_t aug_start = q;
          while (q < rec_end && ep[q] != 0) ++q;
          const std::string aug(reinterpret_cast<const char*>(ep + aug_start), q - aug_start);
          if (q < rec_end) ++q; // skip NUL
          if (ver >= 4U && q + 2U <= rec_end) q += 2U;
          uint64_t dummy_u = 0;
          int64_t dummy_s = 0;
          read_uleb128(ep, rec_end, q, dummy_u);
          read_sleb128(ep, rec_end, q, dummy_s);
          if (ver == 1U) {
            if (q < rec_end) ++q;
          } else {
            read_uleb128(ep, rec_end, q, dummy_u);
          }
          if (!aug.empty() && aug[0] == 'z') {
            uint64_t aug_len = 0;
            read_uleb128(ep, rec_end, q, aug_len);
            for (size_t ai = 1; ai < aug.size() && q < rec_end; ++ai) {
              if (aug[ai] == 'R') {
                fde_enc = ep[q++];
                break;
              } else if (aug[ai] == 'L') {
                ++q;
              } else if (aug[ai] == 'P') {
                const uint8_t penc = ep[q++];
                uint64_t tmp = 0;
                read_eh_pointer(mod, ep, rec_end, q, penc, eh_frame_va, start_va, true, tmp);
              }
            }
          }
        }
        cie_fde_enc[cur] = fde_enc;
      } else if (body >= cie_id) {
        const size_t cie_pos = static_cast<size_t>(body - cie_id);
        const uint8_t fde_enc = cie_fde_enc.count(cie_pos) ? cie_fde_enc[cie_pos] : 0x1BU;
        size_t q = body + id_sz;
        uint64_t fn_va = 0;
        if (read_eh_pointer(mod, ep, rec_end, q, fde_enc, eh_frame_va, start_va, true, fn_va)) {
          if ((fn_va & 3ULL) == 0ULL && fn_va >= text_lo && fn_va < text_hi) {
            funcs.push_back(fn_va);
          }
        }
      }
      cur = rec_end;
    }
  }

  return funcs;
}

} // namespace armgame::loader

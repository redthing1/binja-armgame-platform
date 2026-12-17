#include "loader/gba_format.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "util.hpp"

namespace armgame::loader {

namespace {

constexpr size_t kGbaHeaderSize = 0xC0;
constexpr size_t kGbaMaxRomSize = 0x02000000; // 32 MiB
constexpr size_t kGbaMaxMbSize = 0x00040000;  // 256 KiB
constexpr uint16_t kNintendoLogoCrc = 0xCF56U;

std::string clean_ascii(const uint8_t* p, size_t n) {
  std::string s;
  s.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    if (p[i] == 0) break;
    if (p[i] >= 0x20 && p[i] <= 0x7E) s.push_back(static_cast<char>(p[i]));
  }
  while (!s.empty() && s.back() == ' ') s.pop_back();
  return s;
}

bool is_known_other_magic(const uint8_t* d, size_t n) {
  if (n < 4) return false;
  if (std::memcmp(d, "\x7F" "ELF", 4) == 0) return true;
  if (std::memcmp(d, "NSO0", 4) == 0 || std::memcmp(d, "KIP1", 4) == 0) return true;
  if (std::memcmp(d, "3DSX", 4) == 0 || std::memcmp(d, "Yaz0", 4) == 0) return true;
  if (std::memcmp(d, "MZ", 2) == 0 || std::memcmp(d, "PK\x03\x04", 4) == 0) return true;
  if (n >= 8 && (std::memcmp(d, "CXIEXE\0\0", 8) == 0 || std::memcmp(d, "NXEXE\0\0\0", 8) == 0 ||
                 std::memcmp(d, "GCWIIEXE", 8) == 0)) {
    return true;
  }
  if (n >= 0x14 && std::memcmp(d + 0x10, "NRO0", 4) == 0) return true;
  if (n >= 0x84 && (std::memcmp(d + 0x80, "CRO0", 4) == 0 || std::memcmp(d + 0x80, "FIXD", 4) == 0)) {
    return true;
  }
  return false;
}

// 16 KiB GBA BIOS starts with 7 unconditional ARM branch instructions (exception vector table).
bool looks_like_gba_bios(const uint8_t* d, size_t avail_len, size_t total_file_size) {
  if (total_file_size != 0x4000 || avail_len < 0x20) return false;
  for (size_t off = 0; off < 0x1C; off += 4) {
    if ((rd_u32_le(d + off) & 0xFF000000U) != 0xEA000000U) return false;
  }
  return true;
}

// Exact mGBA-style multiboot heuristic (plus literal-pool EWRAM vs ROM vote).
bool detect_multiboot(const uint8_t* data, size_t avail_len, size_t total_file_size) {
  if (total_file_size > kGbaMaxMbSize) return false;
  if (avail_len >= 0xC4) {
    const uint32_t w_c0 = rd_u32_le(data + 0xC0);
    if ((w_c0 & 0xFF000000U) == 0xEA000000U) {
      int32_t imm = static_cast<int32_t>(w_c0 & 0x00FFFFFFU);
      if (imm & 0x00800000) imm |= ~0x00FFFFFF;
      // mGBA GBAIsMB: positive branch target at 0xC0, excluding common cart CRT0 patterns (24, 28).
      if (imm > 0 && imm != 24 && imm != 28) {
        const uint64_t target_off = 0xC8ULL + static_cast<uint64_t>(imm) * 4ULL;
        if (target_off < total_file_size) return true;
      }
    }
  }
  // Literal-pool pointer vote across first 4 KiB.
  const size_t scan_end = std::min<size_t>(avail_len, 0x1000U) & ~size_t{3};
  uint32_t ewram_votes = 0;
  uint32_t rom_votes = 0;
  for (size_t off = 0xC0; off + 4 <= scan_end; off += 4) {
    const uint32_t w = rd_u32_le(data + off);
    const uint32_t aligned = w & ~1U;
    if (aligned >= 0x020000C0U && aligned < 0x02000000U + total_file_size) ++ewram_votes;
    if (aligned >= 0x080000C0U && aligned < 0x08000000U + total_file_size) ++rom_votes;
  }
  return ewram_votes >= 2 && ewram_votes > rom_votes * 2;
}

} // namespace

uint16_t crc16_modbus(const uint8_t* data, size_t len) {
  uint16_t crc = 0xFFFFU;
  for (size_t i = 0; i < len; ++i) {
    crc ^= static_cast<uint16_t>(data[i]);
    for (int bit = 0; bit < 8; ++bit) {
      if (crc & 1U) {
        crc = static_cast<uint16_t>((crc >> 1) ^ 0xA001U);
      } else {
        crc = static_cast<uint16_t>(crc >> 1);
      }
    }
  }
  return crc;
}

bool parse_gba_header(const uint8_t* data, size_t avail_len, size_t total_file_size, GbaHeader& out) {
  if (!data || avail_len < kGbaHeaderSize) return false;
  if (total_file_size < kGbaHeaderSize || total_file_size > kGbaMaxRomSize) return false;
  if (is_known_other_magic(data, avail_len)) return false;
  if (looks_like_gba_bios(data, avail_len, total_file_size)) return false;

  // Fixed byte 0x96 at offset 0xB2.
  if (data[0xB2] != 0x96U) return false;

  // 29-byte header complement checksum across 0xA0..0xBC.
  uint32_t sum = 0;
  for (size_t i = 0xA0; i <= 0xBC; ++i) sum += data[i];
  const uint8_t expected_comp = static_cast<uint8_t>((-(static_cast<int32_t>(sum) + 0x19)) & 0xFF);
  if (data[0xBD] != expected_comp) return false;

  // Nintendo logo at 0x04..0x9F (156 bytes). Mask debug flags (bits 2 and 7) at header 0x9C (logo[0x98]).
  std::array<uint8_t, 156> logo{};
  std::memcpy(logo.data(), data + 0x04, logo.size());
  bool all_zero = true;
  for (uint8_t b : logo) {
    if (b != 0) {
      all_zero = false;
      break;
    }
  }
  bool logo_ok = false;
  if (!all_zero) {
    logo[0x98] &= static_cast<uint8_t>(~0x84U);
    logo_ok = (crc16_modbus(logo.data(), logo.size()) == kNintendoLogoCrc);
    if (!logo_ok) return false;
  }

  // Entry word at 0x00 must be a plausible ARM instruction (or empty-logo homebrew must be ARM B).
  const uint32_t entry_w = rd_u32_le(data + 0x00);
  const bool entry_is_b = (entry_w & 0xFF000000U) == 0xEA000000U;
  if (all_zero && !entry_is_b) return false;
  if (!entry_is_b) {
    // Allow unconditional ARM data-processing / load-to-pc / branch-link at 0x00.
    const uint32_t cond = (entry_w >> 28) & 0xFU;
    if (cond != 0xEU) return false;
  }

  out = GbaHeader{};
  out.entry_insn = entry_w;
  out.title = clean_ascii(data + 0xA0, 12);
  out.game_code = clean_ascii(data + 0xAC, 4);
  out.maker_code = clean_ascii(data + 0xB0, 2);
  out.unit_code = data[0xB3];
  out.device_type = data[0xB4];
  out.software_version = data[0xBC];
  out.complement = data[0xBD];
  out.logo_valid = logo_ok;
  out.logo_empty = all_zero;
  out.is_multiboot = detect_multiboot(data, avail_len, total_file_size);

  if (out.is_multiboot && avail_len >= 0xC4 && rd_u32_le(data + 0xC0) != 0U) {
    out.entry_point = 0x020000C0U;
  } else {
    out.entry_point = out.is_multiboot ? 0x02000000U : 0x08000000U;
  }
  return true;
}

} // namespace armgame::loader

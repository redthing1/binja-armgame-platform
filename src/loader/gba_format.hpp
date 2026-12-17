#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace armgame::loader {

struct GbaHeader {
  uint32_t entry_insn = 0;
  std::string title;
  std::string game_code;
  std::string maker_code;
  uint8_t unit_code = 0;
  uint8_t device_type = 0;
  uint8_t software_version = 0;
  uint8_t complement = 0;
  bool logo_valid = false;
  bool logo_empty = false;
  bool is_multiboot = false;
  uint32_t entry_point = 0x08000000U;
};

// CRC-16/MODBUS (init 0xFFFF, reflected poly 0xA001) used by GBA/NDS Nintendo logo and NDS header.
uint16_t crc16_modbus(const uint8_t* data, size_t len);

// Strict GBA ROM header validation (cartridge and multiboot). Rejects 16 KiB GBA BIOS and non-GBA binaries.
bool parse_gba_header(const uint8_t* data, size_t avail_len, size_t total_file_size, GbaHeader& out);

} // namespace armgame::loader

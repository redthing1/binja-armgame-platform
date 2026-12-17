#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace armgame::loader {

struct NdsArmBinary {
  uint32_t rom_offset = 0;
  uint32_t entry_address = 0;
  uint32_t ram_address = 0;
  uint32_t size = 0;
};

struct NdsRomHeader {
  std::string title;
  std::string game_code;
  std::string maker_code;
  uint8_t unit_code = 0; // bit 1 = DSi (TWL) support, bit 0 = DSi-only
  uint8_t rom_version = 0;
  uint8_t autostart = 0;

  NdsArmBinary arm9;
  NdsArmBinary arm7;

  uint32_t fnt_offset = 0;
  uint32_t fnt_size = 0;
  uint32_t fat_offset = 0;
  uint32_t fat_size = 0;
  uint32_t arm9_ovl_offset = 0;
  uint32_t arm9_ovl_size = 0;
  uint32_t arm7_ovl_offset = 0;
  uint32_t arm7_ovl_size = 0;

  uint16_t secure_area_crc = 0;
  uint32_t arm9_autoload_hook = 0;
  uint32_t arm7_autoload_hook = 0;
  uint32_t total_rom_size = 0;
  uint32_t rom_header_size = 0;
  uint32_t arm9_build_info_off = 0;
  uint32_t arm7_build_info_off = 0;
  uint16_t logo_crc = 0;
  uint16_t header_crc = 0;

  // DSi (TWL) extended fields (valid when is_dsi == true)
  bool is_dsi = false;
  uint32_t mbk1_5[5]{};
  uint32_t mbk6_8_arm9[3]{};
  uint32_t mbk6_8_arm7[3]{};
  uint32_t mbk9 = 0;
  uint8_t dsi_flags = 0;
  bool modcrypt_flag = false;
  NdsArmBinary arm9i;
  NdsArmBinary arm7i;
  uint32_t arm9_twl_build_info_off = 0;
  uint32_t arm7_twl_build_info_off = 0;
  uint32_t modcrypt1_off = 0;
  uint32_t modcrypt1_size = 0;
  uint32_t modcrypt2_off = 0;
  uint32_t modcrypt2_size = 0;
};

struct NdsBuildInfo {
  uint32_t struct_va = 0;
  uint32_t autoload_list_start = 0;
  uint32_t autoload_list_end = 0;
  uint32_t autoload_start = 0;
  uint32_t static_bss_start = 0;
  uint32_t static_bss_end = 0;
  uint32_t compressed_static_end = 0;
  uint32_t sdk_version_id = 0;
  bool is_arm7_short = false;
};

struct NdsDsiBuildInfo {
  uint32_t struct_va = 0;
  uint32_t ltd_autoload_list_start = 0;
  uint32_t ltd_autoload_list_end = 0;
  uint32_t ltd_autoload_start = 0;
  uint32_t compressed_static_end = 0;
};

struct NdsAutoloadBlock {
  uint32_t index = 0;
  uint32_t vma = 0;
  uint32_t bss_size = 0;
  uint32_t ctor_table_va = 0; // 16-byte entry format: NULL-terminated table of void(*)(void)
  bool is_16byte = false;
  std::vector<uint8_t> data;
};

struct NdsOverlayEntry {
  uint32_t overlay_id = 0;
  uint32_t ram_address = 0;
  uint32_t ram_size = 0;
  uint32_t bss_size = 0;
  uint32_t sinit_start = 0;
  uint32_t sinit_end = 0;
  uint32_t file_id = 0;
  uint32_t flags = 0;
  uint32_t rom_start = 0;
  uint32_t rom_end = 0;

  bool is_compressed() const { return (flags & 0x01000000U) != 0U; }
  uint32_t compressed_size() const { return flags & 0x00FFFFFFU; }
  uint64_t total_mem_size() const { return static_cast<uint64_t>(ram_size) + bss_size; }
};

struct NdsNwramWindow {
  char bank = 'A'; // 'A', 'B', or 'C'
  uint32_t start = 0;
  uint32_t size = 0;
};

enum class NdsSecureAreaState : uint8_t {
  NotApplicable,
  Decrypted,
  Encrypted,
  Unknown,
};

// Strict NDS/DSi ROM header parser (verifies Nintendo Logo CRC16 and Header CRC16).
bool parse_nds_header(const uint8_t* data, size_t avail_len, size_t total_file_size, NdsRomHeader& out);

// Check ARM9 Secure Area state (0x4000..0x47FF).
NdsSecureAreaState inspect_nds_secure_area(const NdsRomHeader& hdr, const uint8_t* arm9_bytes, size_t arm9_len);

// Locate BuildInfo / ModuleParams inside raw ARM9/ARM7 binary (header 0x88/0x8C, footer, magic, ARM7 hook).
std::optional<NdsBuildInfo> find_nds_build_info(const NdsRomHeader& hdr, bool is_arm9,
                                                const uint8_t* prog_bytes, size_t prog_len,
                                                const uint8_t* footer12, size_t footer_len);

// Locate DSiBuildInfo (0xDEC01463) inside ARM9/ARM7 binary.
std::optional<NdsDsiBuildInfo> find_nds_dsi_build_info(const NdsRomHeader& hdr, bool is_arm9,
                                                       const uint8_t* prog_bytes, size_t prog_len);

// Decompress BLZ-8 static prefix (if compressed_static_end > ram_address), preserving uncompressed tail.
bool decompress_nds_static_image(std::vector<uint8_t>& buf, uint32_t ram_addr, uint32_t compressed_end);

// Parse 12-byte or 16-byte autoload entries and split autoload payloads out of `buf` (truncating `buf` at blocks_off).
std::vector<NdsAutoloadBlock> extract_nds_autoloads(std::vector<uint8_t>& buf, uint32_t ram_addr,
                                                    uint32_t list_start, uint32_t list_end,
                                                    uint32_t blocks_start);

// Heuristic check for whether a DSi arm9i/arm7i payload is still Modcrypt-encrypted ciphertext.
bool looks_like_modcrypt_ciphertext(const NdsRomHeader& hdr, bool is_arm9, const uint8_t* data, size_t len);

// Compute DSi NWRAM-A/B/C virtual windows for ARM9 (`cpu=0`) or ARM7 (`cpu=1`) from MBK1..8,
// carved in hardware priority order (Bank A > Bank B > Bank C).
std::vector<NdsNwramWindow> compute_dsi_nwram_windows(const NdsRomHeader& hdr, bool is_arm9);

// Parse NDS overlay table joined with FAT[entry.file_id].
std::vector<NdsOverlayEntry> parse_nds_overlays(const uint8_t* ovl_bytes, size_t ovl_len,
                                                const uint8_t* fat_bytes, size_t fat_len,
                                                size_t total_rom_size);

// Resolve `loader.nds.overlay` specification ("auto", "none", "0,5,12-14", "auto+5,12") into sorted non-overlapping IDs.
std::vector<uint32_t> select_nds_overlays(const std::vector<NdsOverlayEntry>& overlays,
                                          const std::string& spec);

// Format compact slot-grouped summary string for the `loader.nds.overlay` setting description.
std::string format_nds_overlay_catalog(const std::vector<NdsOverlayEntry>& overlays);

} // namespace armgame::loader

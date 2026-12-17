#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace armgame::loader {

// Nintendo Backward-LZ77 (8-byte footer: top/bottom sizes + extra_size) used by NDS/DSi & 3DS ExeFS `.code`.
std::optional<std::vector<uint8_t>> decompress_blz8(const uint8_t* data, size_t size,
                                                    size_t max_out = 64U * 1024U * 1024U);

// Switch KIP1 Backward-LZ77 (12-byte footer: comp_size, init_size, addl_size).
std::optional<std::vector<uint8_t>> decompress_blz12(const uint8_t* data, size_t size,
                                                     size_t max_out = 64U * 1024U * 1024U);

// Raw LZ4 block decompression (Switch NSO0 segments). Strict bounds & byte-by-byte overlapping copy.
std::optional<std::vector<uint8_t>> decompress_lz4_block(const uint8_t* src, size_t src_size,
                                                         size_t expected_out_size,
                                                         size_t max_out = 256U * 1024U * 1024U);

} // namespace armgame::loader

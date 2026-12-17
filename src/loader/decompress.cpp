#include "loader/decompress.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <limits>

#include "util.hpp"

namespace armgame::loader {

namespace {

// Shared backward-LZ77 core used by both 8-byte footer (NDS/3DS) and 12-byte footer (Switch KIP1).
std::optional<std::vector<uint8_t>> decompress_blz_core(const uint8_t* data, size_t total_size,
                                                        size_t comp_size, size_t init_size,
                                                        size_t addl_size, size_t footer_len,
                                                        size_t max_out) {
  constexpr size_t kMaxObj = static_cast<size_t>(std::numeric_limits<ptrdiff_t>::max());
  const size_t limit = std::min<size_t>(max_out, kMaxObj);
  if (!data || footer_len == 0 || total_size < footer_len || total_size > limit) return std::nullopt;
  if (comp_size < footer_len || comp_size > total_size) return std::nullopt;
  if (init_size < footer_len || init_size > comp_size) return std::nullopt;
  if (addl_size > limit - total_size) return std::nullopt;

  const size_t out_size = total_size + addl_size;
  const size_t prefix_len = total_size - comp_size;
  if (out_size == 0 || out_size > kMaxObj || prefix_len > kMaxObj) return std::nullopt;

  std::vector<uint8_t> out(out_size, 0);
  if (prefix_len > 0) {
    std::memcpy(out.data(), data, prefix_len);
  }

  size_t src = total_size - init_size;
  size_t dst = out_size;
  const size_t src_min = prefix_len;
  const size_t dst_min = prefix_len;

  while (src > src_min && dst > dst_min) {
    const uint8_t flags = data[--src];
    for (int bit = 0; bit < 8; ++bit) {
      if (dst <= dst_min) break;
      if ((flags & (0x80U >> bit)) == 0U) {
        if (src <= src_min) return std::nullopt;
        out[--dst] = data[--src];
      } else {
        if (src < src_min + 2U) return std::nullopt;
        const uint8_t hi = data[--src];
        const uint8_t lo = data[--src];
        const size_t length = static_cast<size_t>((hi >> 4) & 0x0FU) + 3U;
        const size_t disp = (static_cast<size_t>(hi & 0x0FU) << 8) | static_cast<size_t>(lo);
        const size_t offset = disp + 3U;
        if (dst < dst_min + length) return std::nullopt;
        for (size_t i = 0; i < length; ++i) {
          const size_t ref_idx = dst - 1U + offset;
          if (ref_idx >= out_size) return std::nullopt;
          out[dst - 1U] = out[ref_idx];
          --dst;
        }
      }
      if (src == src_min) break;
    }
  }

  if (dst != dst_min) return std::nullopt;
  return out;
}

} // namespace

std::optional<std::vector<uint8_t>> decompress_blz8(const uint8_t* data, size_t size,
                                                    size_t max_out) {
  if (!data || size < 8U) return std::nullopt;
  const uint32_t buffertop_and_bottom = rd_u32_le(data + size - 8U);
  const uint32_t extra_size = rd_u32_le(data + size - 4U);
  const size_t comp_size = buffertop_and_bottom & 0x00FFFFFFU;
  const size_t init_size = (buffertop_and_bottom >> 24) & 0xFFU;
  if (comp_size == 0) {
    const size_t limit = std::min<size_t>(max_out, static_cast<size_t>(std::numeric_limits<ptrdiff_t>::max()));
    if (size > limit) return std::nullopt;
    // Uncompressed (Nintendo SDK writes 0 footer if not compressed)
    return std::vector<uint8_t>(data, data + size);
  }
  return decompress_blz_core(data, size, comp_size, init_size, extra_size, 8U, max_out);
}

std::optional<std::vector<uint8_t>> decompress_blz12(const uint8_t* data, size_t size,
                                                     size_t max_out) {
  if (!data || size < 12U) return std::nullopt;
  const uint32_t comp_size = rd_u32_le(data + size - 12U);
  const uint32_t init_size = rd_u32_le(data + size - 8U);
  const uint32_t addl_size = rd_u32_le(data + size - 4U);
  if (comp_size == 0) {
    const size_t limit = std::min<size_t>(max_out, static_cast<size_t>(std::numeric_limits<ptrdiff_t>::max()));
    if (size > limit) return std::nullopt;
    return std::vector<uint8_t>(data, data + size);
  }
  return decompress_blz_core(data, size, comp_size, init_size, addl_size, 12U, max_out);
}

std::optional<std::vector<uint8_t>> decompress_lz4_block(const uint8_t* src, size_t src_size,
                                                         size_t expected_out_size, size_t max_out) {
  const size_t limit = std::min<size_t>(max_out, static_cast<size_t>(std::numeric_limits<ptrdiff_t>::max()));
  if (!src && src_size > 0) return std::nullopt;
  if (expected_out_size > limit) return std::nullopt;
  std::vector<uint8_t> out;
  out.resize(expected_out_size);
  if (expected_out_size == 0) return out;

  size_t si = 0;
  size_t di = 0;
  while (si < src_size) {
    const uint8_t token = src[si++];
    size_t lit_len = token >> 4;
    if (lit_len == 15U) {
      while (true) {
        if (si >= src_size) return std::nullopt;
        const uint8_t extra = src[si++];
        lit_len += extra;
        if (lit_len > expected_out_size - di) return std::nullopt;
        if (extra != 255U) break;
      }
    }
    if (lit_len > src_size - si || lit_len > expected_out_size - di) return std::nullopt;
    if (lit_len > 0) {
      std::memcpy(out.data() + di, src + si, lit_len);
      si += lit_len;
      di += lit_len;
    }
    if (si >= src_size) break; // Final sequence has no match!

    if (src_size - si < 2U) return std::nullopt;
    const size_t offset = static_cast<size_t>(rd_u16_le(src + si));
    si += 2U;
    if (offset == 0 || offset > di) return std::nullopt;

    size_t match_len = (token & 0x0FU) + 4U;
    if ((token & 0x0FU) == 15U) {
      while (true) {
        if (si >= src_size) return std::nullopt;
        const uint8_t extra = src[si++];
        match_len += extra;
        if (match_len > expected_out_size - di) return std::nullopt;
        if (extra != 255U) break;
      }
    }
    if (match_len > expected_out_size - di) return std::nullopt;
    // Byte-by-byte copy handles overlapping RLE matches (offset < match_len) safely.
    for (size_t i = 0; i < match_len; ++i) {
      out[di + i] = out[di + i - offset];
    }
    di += match_len;
  }

  if (di != expected_out_size) return std::nullopt;
  return out;
}

} // namespace armgame::loader

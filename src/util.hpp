#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <string>

#include "binaryninjaapi.h"

namespace armgame {

inline uint16_t rd_u16_le(const uint8_t* p) {
  return static_cast<uint16_t>(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
}

inline uint32_t rd_u32_le(const uint8_t* p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

inline int32_t rd_i32_le(const uint8_t* p) {
  return static_cast<int32_t>(rd_u32_le(p));
}

inline uint64_t rd_u64_le(const uint8_t* p) {
  return uint64_t(rd_u32_le(p)) | (uint64_t(rd_u32_le(p + 4)) << 32);
}

inline int64_t rd_i64_le(const uint8_t* p) {
  return static_cast<int64_t>(rd_u64_le(p));
}

inline void wr_u16_le(uint8_t* p, uint16_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void wr_u32_le(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void wr_u64_le(uint8_t* p, uint64_t v) {
  wr_u32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
  wr_u32_le(p + 4, static_cast<uint32_t>(v >> 32));
}

inline uint64_t align_up64(uint64_t v, uint64_t a) {
  if (a <= 1) return v;
  const uint64_t r = v % a;
  if (!r) return v;
  const uint64_t add = a - r;
  return (v > UINT64_MAX - add) ? UINT64_MAX : (v + add);
}

inline uint32_t align_up32(uint32_t v, uint32_t a) {
  if (a <= 1) return v;
  const uint32_t r = v % a;
  if (!r) return v;
  const uint32_t add = a - r;
  return (v > UINT32_MAX - add) ? UINT32_MAX : (v + add);
}

inline int64_t align_up_i64(int64_t v, int64_t a) {
  if (a <= 1) return v;
  int64_t r = v % a;
  if (r < 0) r += a;
  if (!r) return v;
  const int64_t add = a - r;
  return (v > std::numeric_limits<int64_t>::max() - add) ? std::numeric_limits<int64_t>::max() : (v + add);
}

inline bool read_view_u16(BinaryNinja::BinaryView* view, uint64_t addr, uint16_t& out) {
  if (!view) return false;
  uint8_t b[2];
  if (view->Read(b, addr, 2) != 2) return false;
  out = rd_u16_le(b);
  return true;
}

inline bool read_view_u32(BinaryNinja::BinaryView* view, uint64_t addr, uint32_t& out) {
  if (!view) return false;
  uint8_t b[4];
  if (view->Read(b, addr, 4) != 4) return false;
  out = rd_u32_le(b);
  return true;
}

inline bool read_view_u64(BinaryNinja::BinaryView* view, uint64_t addr, uint64_t& out) {
  if (!view) return false;
  uint8_t b[8];
  if (view->Read(b, addr, 8) != 8) return false;
  out = rd_u64_le(b);
  return true;
}

inline std::string clean_ascii(const uint8_t* p, size_t n) {
  std::string out;
  out.reserve(n);
  for (size_t i = 0; i < n; ++i) {
    if (p[i] == 0) break;
    if (p[i] >= 0x20 && p[i] < 0x7F) out.push_back(static_cast<char>(p[i]));
  }
  while (!out.empty() && out.back() == ' ') out.pop_back();
  return out;
}

inline std::string read_cstr_bounded(const uint8_t* buf, size_t len, size_t off, size_t max_len = 1024) {
  if (!buf || off >= len) return {};
  const size_t avail = std::min<size_t>(len - off, max_len);
  size_t n = 0;
  while (n < avail && buf[off + n] != 0) ++n;
  return std::string(reinterpret_cast<const char*>(buf + off), n);
}

inline std::string hex_u32(uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof(buf), "0x%08x", v);
  return std::string(buf);
}

inline std::string hex_u64(uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(v));
  return std::string(buf);
}

} // namespace armgame

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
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
  return r ? (v + (a - r)) : v;
}

inline uint32_t align_up32(uint32_t v, uint32_t a) {
  if (a <= 1) return v;
  const uint32_t r = v % a;
  return r ? (v + (a - r)) : v;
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

inline std::optional<uint64_t> query_u64_metadata(BinaryNinja::BinaryView* view, const std::string& key) {
  if (!view) return std::nullopt;
  auto md = view->QueryMetadata(key);
  if (!md) return std::nullopt;
  if (md->IsUnsignedInteger()) return md->GetUnsignedInteger();
  if (md->IsSignedInteger() && md->GetSignedInteger() >= 0) return static_cast<uint64_t>(md->GetSignedInteger());
  return std::nullopt;
}

inline std::optional<std::string> query_string_metadata(BinaryNinja::BinaryView* view, const std::string& key) {
  if (!view) return std::nullopt;
  auto md = view->QueryMetadata(key);
  if (!md || !md->IsString()) return std::nullopt;
  return md->GetString();
}

} // namespace armgame

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace armgame::loader {

// ---- CXIEXE v2 (Zero-JSON Binary Format) ----

constexpr uint32_t kCxiExeVersion = 2;
constexpr size_t kCxiExeHeaderSize = 40;
constexpr size_t kCxiExeModuleEntrySize = 48;
constexpr size_t kCxiExeSymbolEntrySize = 16;

enum class CxiModuleKind : uint32_t {
  Code = 1,
  ExHeader = 2,
  Crs = 3,
  Cro = 4,
};

struct CxiModuleEntry {
  CxiModuleKind kind = CxiModuleKind::Code;
  std::string name;
  uint32_t payload_off = 0;
  uint32_t payload_size = 0;
  uint32_t text_addr = 0;
  uint32_t text_size = 0;
  uint32_t rodata_addr = 0;
  uint32_t rodata_size = 0;
  uint32_t data_addr = 0;
  uint32_t data_size = 0;
  uint32_t bss_size = 0;
  uint32_t flags = 0;
};

struct CxiSymbolEntry {
  uint32_t addr = 0;
  uint32_t size = 0;
  std::string name;
  uint32_t kind = 0; // 0=auto/func, 1=func, 2=data, 3=thumb_func
};

struct CxiExeHeader {
  uint32_t version = 0;
  uint32_t flags = 0;
  uint64_t program_id = 0;
  std::vector<CxiModuleEntry> modules;
  std::vector<CxiSymbolEntry> symbols;
};

// ---- 3DS ExHeader (0x400 bytes SCI + ACI) ----

struct CtrExHeaderInfo {
  std::string app_name;
  uint8_t sci_flags = 0;
  uint32_t text_addr = 0;
  uint32_t text_pages = 0;
  uint32_t text_size = 0;
  uint32_t stack_size = 0;
  uint32_t rodata_addr = 0;
  uint32_t rodata_pages = 0;
  uint32_t rodata_size = 0;
  uint32_t data_addr = 0;
  uint32_t data_pages = 0;
  uint32_t data_size = 0;
  uint32_t bss_size = 0;
  uint64_t program_id = 0;
  std::vector<std::string> services;
  std::vector<uint8_t> allowed_svcs;
  std::vector<uint32_t> mapped_io_pages;
};

// ---- 3DS CRO0 / CRS Dynamic Module ----

enum class CroSegmentType : uint32_t {
  Code = 0,
  ROData = 1,
  Data = 2,
  Bss = 3,
};

struct CroSegment {
  uint32_t index = 0;
  uint32_t file_offset = 0;
  uint32_t size = 0;
  CroSegmentType type = CroSegmentType::Code;
};

struct CroExport {
  std::string name;
  int32_t seg_index = -1;
  uint32_t seg_offset = 0;
  uint32_t export_idx = 0;
};

struct CroRelocEntry {
  int32_t target_seg_index = -1;
  uint32_t target_offset = 0;
  uint8_t type = 0;
  bool is_end = false;
  bool is_last = false;
  uint8_t sym_seg_index = 0;
  int32_t addend = 0;
};

struct CroNamedImport {
  std::string name;
  uint32_t batch_offset = 0;
};

struct CroIndexedImport {
  uint32_t export_index = 0;
  uint32_t batch_offset = 0;
};

struct CroAnonImport {
  int32_t seg_index = -1;
  uint32_t seg_offset = 0;
  uint32_t batch_offset = 0;
};

struct CroImportModule {
  std::string module_name;
  std::vector<CroIndexedImport> indexed_imports;
  std::vector<CroAnonImport> anon_imports;
};

struct CroImage {
  std::string module_name;
  uint32_t file_size = 0;
  uint32_t bss_size = 0;
  uint32_t on_load_tag = 0xFFFFFFFFU;
  uint32_t on_exit_tag = 0xFFFFFFFFU;
  uint32_t on_unresolved_tag = 0xFFFFFFFFU;
  std::vector<CroSegment> segments;
  std::vector<CroExport> named_exports;
  std::vector<CroExport> indexed_exports;
  std::vector<CroNamedImport> named_imports;
  std::vector<CroImportModule> import_modules;
  std::vector<CroAnonImport> static_anon_imports;
  std::vector<CroRelocEntry> internal_relocs;
};

// ---- 3DSX Homebrew ----

struct ThreeDsxImage {
  uint32_t base_addr = 0x00100000U;
  uint32_t code_va = 0;
  uint32_t code_size = 0;
  uint32_t rodata_va = 0;
  uint32_t rodata_size = 0;
  uint32_t data_va = 0;
  uint32_t data_init_size = 0;
  uint32_t bss_va = 0;
  uint32_t bss_size = 0;
  std::vector<uint8_t> code_bytes;
  std::vector<uint8_t> rodata_bytes;
  std::vector<uint8_t> data_bytes;
};

// Parse CXIEXE v2 header, module table, and symbol table.
bool is_cxiexe_v2_magic(const uint8_t* data, size_t len);
bool parse_cxiexe_v2(const uint8_t* data, size_t len, CxiExeHeader& out);

// Parse 3DS 0x400-byte ExHeader (SCI + ACI).
bool parse_ctr_exheader(const uint8_t* data, size_t len, CtrExHeaderInfo& out);

// Parse CRO0/FIXD dynamic module.
bool is_cro0_magic(const uint8_t* data, size_t len);
bool parse_cro0(const uint8_t* data, size_t len, CroImage& out);

// Decode a CRO segment tag into (segment_index, offset_within_segment). Returns false for 0xFFFFFFFF.
bool decode_cro_tag(uint32_t tag, uint32_t& seg_index, uint32_t& seg_offset);

// Apply one ARM11 CRO relocation in-place onto `buf` at `off` (where `patch_va` is VA of `buf + off`).
// Exact ARM11 encodings: ABS32, REL32, THM_PC22 (LE H1/H2 + BLX align), CALL (BL<->BLX), JUMP24, THM_JUMP24,
// TARGET1, PREL31 (preserving bit 31), NOI.
bool apply_cro_reloc(uint8_t* buf, size_t buf_len, uint32_t off, uint32_t patch_va,
                     uint8_t reloc_type, uint32_t sym_va, int32_t addend);

// Walk a CRO relocation batch and return the largest positive addend (capped to 0xFFC) for .extern sizing.
uint32_t cro_batch_max_pos_addend(const uint8_t* cro_raw, size_t cro_len, uint32_t batch_file_off);

// Walk and apply a CRO relocation batch starting at `batch_file_off` inside raw CRO bytes `cro_raw`.
size_t apply_cro_reloc_batch(const uint8_t* cro_raw, size_t cro_len, uint32_t batch_file_off,
                             uint32_t sym_va,
                             std::unordered_map<uint32_t, std::vector<uint8_t>>& seg_bufs,
                             const std::unordered_map<uint32_t, uint32_t>& seg_bases);

// Parse and relocate a 3DSX homebrew image in-memory.
bool is_3dsx_magic(const uint8_t* data, size_t len);
bool parse_and_relocate_3dsx(const uint8_t* data, size_t len, uint32_t base_addr, ThreeDsxImage& out);

} // namespace armgame::loader

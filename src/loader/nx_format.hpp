#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "loader/common.hpp"

namespace armgame::loader {

// ---- NXEXE v2 (Zero-JSON Binary Multi-NSO Container) ----

constexpr uint32_t kNxExeVersion = 2;
constexpr size_t kNxExeHeaderSize = 40;
constexpr size_t kNxExeModuleEntrySize = 96;
constexpr size_t kNxExeSymbolEntrySize = 24;

enum class NxModuleKind : uint32_t {
  Nso = 1,
  Nro = 2,
  Kip = 3,
  Npdm = 4,
};

struct NxExeModuleEntry {
  NxModuleKind kind = NxModuleKind::Nso;
  std::string name;
  uint64_t base_addr = 0; // 0 = auto-place sequentially
  uint32_t payload_off = 0;
  uint32_t payload_size = 0;
  uint32_t text_off = 0;
  uint32_t text_size = 0;
  uint32_t rodata_off = 0;
  uint32_t rodata_size = 0;
  uint32_t data_off = 0;
  uint32_t data_size = 0;
  uint32_t bss_off = 0;
  uint32_t bss_size = 0;
  uint32_t mod0_off = 0;
  uint32_t flags = 0;
  std::array<uint8_t, 32> build_id{};
};

struct NxExeSymbolEntry {
  uint64_t addr = 0;
  uint64_t size = 0;
  std::string name;
  uint8_t kind = 0; // 0=auto/func, 1=func, 2=data, 3=thumb_func
  uint32_t mod_idx = 0;
};

struct NxExeHeader {
  uint32_t version = 0;
  uint32_t flags = 0; // bit 0 = is_aarch32, bit 1 = explicit_arch (do not override from NPDM)
  uint64_t base_addr = 0;
  std::vector<NxExeModuleEntry> modules;
  std::vector<NxExeSymbolEntry> symbols;
};

// ---- NPDM (META / ACI0) ----

struct NxNpdmInfo {
  std::string title_name;
  bool is_64bit = true;
  uint64_t program_id = 0;
  std::vector<std::string> sac_services;
  std::vector<uint8_t> allowed_svcs;
};

// ---- Decoded Switch Executable Module (NSO0 / NRO0 / KIP1 / NXEXE module) ----

struct NxSegmentRange {
  uint32_t off = 0;
  uint32_t size = 0;
};

struct NxMod0Info {
  uint64_t mod0_va = 0;
  uint64_t dynamic_va = 0;
  uint64_t bss_start_va = 0;
  uint64_t bss_end_va = 0;
  uint64_t eh_frame_hdr_start_va = 0;
  uint64_t eh_frame_hdr_end_va = 0;
  // Optional libnx LNY0/LNY1/LNY2 or Horizon 19.0+ extensions
  uint64_t lny_got_start_va = 0;
  uint64_t lny_got_end_va = 0;
  uint64_t relro_start_va = 0;
  uint64_t full_relro_end_va = 0;
};

struct NxDynSymbol {
  uint32_t index = 0;
  std::string name;
  uint64_t value = 0; // relative to module base (before adding base_addr)
  uint64_t size = 0;
  uint8_t bind = 0;       // STB_LOCAL=0, STB_GLOBAL=1, STB_WEAK=2
  uint8_t type = 0;       // STT_NOTYPE=0, STT_OBJECT=1, STT_FUNC=2, STT_TLS=6, STT_GNU_IFUNC=10
  uint8_t visibility = 0; // STV_DEFAULT=0, STV_INTERNAL=1, STV_HIDDEN=2, STV_PROTECTED=3
  uint16_t shndx = 0;
};

struct NxReloc {
  uint64_t offset = 0; // relative to module base
  uint32_t sym_idx = 0;
  uint32_t type = 0;
  int64_t addend = 0;
  bool has_explicit_addend = false;
  bool is_jmprel = false;
};

struct NxDynamicInfo {
  uint64_t strtab_va = 0;
  uint64_t strsz = 0;
  uint64_t symtab_va = 0;
  uint64_t syment = 0;
  uint64_t hash_va = 0;
  uint64_t gnu_hash_va = 0;
  uint64_t rela_va = 0;
  uint64_t relasz = 0;
  uint64_t relaent = 0;
  uint64_t rel_va = 0;
  uint64_t relsz = 0;
  uint64_t relent = 0;
  uint64_t jmprel_va = 0;
  uint64_t pltrelsz = 0;
  uint64_t pltrel_type = 7; // DT_RELA=7, DT_REL=17
  uint64_t pltgot_va = 0;
  uint64_t relr_va = 0;
  uint64_t relrsz = 0;
  uint64_t relrent = 0;
  uint64_t init_va = 0;
  uint64_t fini_va = 0;
  uint64_t preinit_array_va = 0;
  uint64_t preinit_arraysz = 0;
  uint64_t init_array_va = 0;
  uint64_t init_arraysz = 0;
  uint64_t fini_array_va = 0;
  uint64_t fini_arraysz = 0;

  std::vector<NxDynSymbol> symbols;
  std::vector<NxReloc> relocs;
  std::vector<uint64_t> relr_offsets; // relative to module base
};

struct NxModuleImage {
  std::string name;
  NxModuleKind kind = NxModuleKind::Nso;
  uint64_t base_addr = 0;
  NxSegmentRange text;
  NxSegmentRange rodata;
  NxSegmentRange data;
  NxSegmentRange bss;
  uint32_t mod0_off = 0;
  bool flag_aligned_header = false; // NRO0 FlagAlignedHeader (first 0x1000 page RO)
  bool has_explicit_arch = false;
  bool is_64bit = true;
  bool zbic_warning = false;
  uint32_t hdr_dynsym_size = 0;
  uint32_t hdr_api_info_off = 0; // relative to rodata
  uint32_t hdr_api_info_size = 0;
  std::array<uint8_t, 32> build_id{};
  uint64_t kip_program_id = 0;
  std::vector<uint8_t> kip_allowed_svcs;
  std::vector<std::string> api_info_entries;

  // Flat decompressed module buffer [0 .. max(text,rodata,data end)), mutated in-place by relocs.
  std::vector<uint8_t> flat;

  std::optional<NxMod0Info> mod0;
  std::optional<NxDynamicInfo> dyn;
};

struct NxPltStub {
  uint64_t stub_va = 0;
  uint64_t got_va = 0;
};

struct NxGotSlot {
  uint64_t target_va = 0;
  std::string sym_name;
  bool is_external = false;  // true iff target resides in synthetic `.extern`
  bool is_irelative = false; // true iff populated via R_*_IRELATIVE
};

struct NxLinkResult {
  std::unordered_map<uint64_t, NxGotSlot> got_slots;        // got_va -> target & classification
  std::unordered_map<uint64_t, std::string> copy_imports;   // place_va -> R_*_COPY symbol name
  std::vector<uint64_t> tls_slots;                          // GOT slots holding TLS descriptors/offsets
  std::vector<uint64_t> irelative_resolvers;                // resolver function VAs from IRELATIVE
  ExternSlotAllocator extern_alloc;
};

// Magic checks
bool is_nso0_magic(const uint8_t* data, size_t len);
bool is_nro0_magic(const uint8_t* data, size_t len);
bool is_kip1_magic(const uint8_t* data, size_t len);
bool is_nxexe_v2_magic(const uint8_t* data, size_t len);

// Container / module parsers
bool parse_nso0(const uint8_t* data, size_t len, NxModuleImage& out);
bool parse_nro0(const uint8_t* data, size_t len, NxModuleImage& out);
bool parse_kip1(const uint8_t* data, size_t len, NxModuleImage& out);
bool parse_npdm(const uint8_t* data, size_t len, NxNpdmInfo& out);
bool parse_nxexe_v2(const uint8_t* data, size_t len, NxExeHeader& out);

// Lightweight 64-bit vs 32-bit probe from MOD0/.dynamic (no symbol/reloc parsing).
bool probe_nx_module_is_64bit(const NxModuleImage& mod);

// Parse MOD0, detect 64-bit vs 32-bit if unknown, and parse .dynamic / .dynsym / RELA / REL / RELR / JMPREL.
void analyze_nx_module_elf(NxModuleImage& mod);

// Two-pass Horizon rtld cross-module linker over 1 or more modules (mutating mod.flat in-place).
NxLinkResult link_nx_modules(std::vector<NxModuleImage>& mods, bool is_64bit, uint64_t extern_base);

// Single-pass PLT scanners backed by the shared decoders in `analysis/veneers.hpp`.
std::vector<NxPltStub> scan_aarch64_plt_stubs(const NxModuleImage& mod);
std::vector<NxPltStub> scan_arm32_plt_stubs(const NxModuleImage& mod);

// Instant function discovery via DWARF .eh_frame_hdr / .eh_frame (AArch64) or .ARM.exidx (AArch32).
std::vector<uint64_t> parse_nx_unwind_functions(const NxModuleImage& mod, bool is_64bit);

} // namespace armgame::loader

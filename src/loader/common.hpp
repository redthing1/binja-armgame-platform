#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "binaryninjaapi.h"
#include "data/mmio_db.hpp"

namespace armgame::loader {

struct AddrRange {
  uint64_t start = 0;
  uint64_t end = 0; // exclusive
};

// Subtract `occupied` intervals from [base, base + size), returning sorted non-empty remaining pieces.
std::vector<AddrRange> subtract_ranges(uint64_t base, uint64_t size,
                                       const std::vector<AddrRange>& occupied);

// Walk parent chain to the underlying Raw view.
BinaryNinja::BinaryView* root_view(BinaryNinja::BinaryView* view);

// True if `view` is reopening an existing .bndb snapshot for its own BinaryViewType.
bool is_bndb_reopen(BinaryNinja::BinaryView* view);

// Map an in-memory buffer into `view` via BN 6.0 MemoryMap (never mutates parent Raw view,
// safe on .bndb reopen — skips AddDataMemoryRegion if backed by DB or region already exists).
void map_data_region(BinaryNinja::BinaryView* view, const std::string& region_name, uint64_t va,
                     const uint8_t* data, size_t len, uint32_t flags);

// Define MMIO symbols, typed DataVars (respecting width and optional platform typedef), and comments.
void define_mmio_regs(BinaryNinja::BinaryView* view, const std::vector<armgame::data::MmioReg>& regs);

// Define a symbol (and if FunctionSymbol with demangled FunctionType, attach auto prototype)
// using BN 6.0 DemangleGNU3. `target_plat` overrides default platform (e.g. Thumb vs ARM).
// Returns the demangled Type (if any).
BinaryNinja::Ref<BinaryNinja::Type> define_maybe_demangled(
    BinaryNinja::BinaryView* view, BNSymbolType sym_type, const std::string& raw_name, uint64_t addr,
    BinaryNinja::Platform* target_plat = nullptr, bool create_function = false);

// Define an ExternalSymbol in a loader-managed `.extern` section (kept in InternalNameSpace so
// Binary Ninja's FinalizeNewSegments does not auto-relocate symbols away from pre-patched pointers)
// and attach either its demangled function DataVariable or a slot-sized pointer array DataVariable
// when `slot_size > ptr_size`.
void define_extern_symbol(BinaryNinja::BinaryView* view, const std::string& raw_name, uint64_t addr,
                          uint64_t slot_size, size_t ptr_size,
                          BinaryNinja::Platform* target_plat = nullptr);

// Shared allocator for loader-managed `.extern` sections (Switch NSO/NRO/KIP/NXEXE and 3DS CRO):
// reserves per-symbol widths accommodating st_size, positive relocation addends (e.g. Itanium RTTI
// `_ZTV... + 2*W`), and vtable address points without colliding with subsequent `.extern` symbols.
class ExternSlotAllocator {
 public:
  ExternSlotAllocator(uint64_t base_va, uint64_t ptr_size, uint64_t va_limit, uint64_t max_slot);

  void reserve(const std::string& name, uint64_t st_size = 0, int64_t addend = 0);
  uint64_t alloc(const std::string& name);

  void map_section(BinaryNinja::BinaryView* view) const;
  void define_symbols(BinaryNinja::BinaryView* view, BinaryNinja::Platform* target_plat = nullptr) const;

  uint64_t base_va() const { return m_base; }
  uint64_t end_va() const { return m_next; }
  bool empty() const { return m_addrs.empty(); }
  const std::unordered_map<std::string, uint64_t>& addrs() const { return m_addrs; }
  const std::unordered_map<std::string, uint64_t>& sizes() const { return m_sizes; }

 private:
  uint64_t m_base = 0;
  uint64_t m_next = 0;
  uint64_t m_ptr_size = 4;
  uint64_t m_limit = 0;
  uint64_t m_max_slot = 0;
  std::unordered_map<std::string, uint64_t> m_needed;
  std::unordered_map<std::string, uint64_t> m_addrs;
  std::unordered_map<std::string, uint64_t> m_sizes;
};

// Persist standard `armgame.context` metadata consumed by analysis workflows.
void store_armgame_context(BinaryNinja::BinaryView* view, const std::string& console,
                           const std::string& abi_float,
                           const std::vector<std::pair<uint64_t, uint64_t>>& code_ranges,
                           const std::vector<uint64_t>& irq_vectors = {});

// Add a view-level data tag at `addr` only if an identical tag is not already present.
void add_data_tag_once(BinaryNinja::BinaryView* view, uint64_t addr, const std::string& type_name,
                       const std::string& icon, const std::string& text);

// Register all native C++ ARM game BinaryViewTypes.
void register_armgame_loaders();

} // namespace armgame::loader

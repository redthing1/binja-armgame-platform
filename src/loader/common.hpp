#pragma once

#include <cstdint>
#include <string>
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
void define_maybe_demangled(BinaryNinja::BinaryView* view, BNSymbolType sym_type,
                            const std::string& raw_name, uint64_t addr,
                            BinaryNinja::Platform* target_plat = nullptr,
                            bool create_function = false);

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

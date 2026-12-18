#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"

namespace armgame::analysis {

struct ParsedSwitchTable {
  uint64_t table_addr = 0;
  size_t table_bytes = 0;
  size_t elem_size = 1; // 1, 2, or 4
  bool elem_signed = false;
  uint8_t index_reg = 0;
  std::vector<uint64_t> case_targets; // case 0 .. N-1
  std::optional<uint64_t> default_target;
};

// Scans executable code for ARMCC and GCC Thumb-1 switch helpers and caches in armgame.switch_helpers.
std::vector<SwitchHelperInfo> detect_and_store_switch_helpers(BinaryNinja::BinaryView* view);

// Parses and validates the inline switch table immediately following a `bl helper` at `call_addr`.
std::optional<ParsedSwitchTable> parse_switch_table(BinaryNinja::BinaryView* view,
                                                    BinaryNinja::Architecture* thumb_arch,
                                                    const SwitchHelperInfo& helper,
                                                    uint64_t func_start, uint64_t call_addr);

// Synchronized helper that defines an auto-discovered switch-table DataVariable without
// clobbering any overlapping user-defined DataVariable (or any existing DataVariable at
// `table_addr` when `overwrite_auto` is false).
void define_auto_switch_table_datavar(BinaryNinja::BinaryView* view, uint64_t table_addr,
                                      size_t table_bytes, const BinaryNinja::Ref<BinaryNinja::Type>& type,
                                      bool overwrite_auto = false);

// Defines a read-only typed array DataVar covering the inline switch table if not user-defined.
void define_switch_table_datavar(BinaryNinja::BinaryView* view, const ParsedSwitchTable& tbl);

// Registers the module workflow activity `analysis.armgame.detectHelpers`.
bool register_switch_helpers_activity(BinaryNinja::Workflow* moduleWorkflow);

} // namespace armgame::analysis

#pragma once

#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"

namespace armgame::render {

bool type_has_name(BinaryNinja::Type* type, const char* expected);

bool unwrap_cast_parents(const BinaryNinja::HighLevelILInstruction& instr,
                         BinaryNinja::HighLevelILInstruction& out_child,
                         BinaryNinja::HighLevelILInstruction& out_parent);

bool is_bitwise_operand(const BinaryNinja::HighLevelILInstruction& instr);

// Returns true if the surrounding HLIL expression context expects a constant of typedef `expected`
// (handles comparisons, casts, R_VALUE `& 0x3fffff`, assignments, var inits, returns, switch cases,
// call arguments, syscall return values, and SSA def/PHI producer tracing).
bool parent_context_matches(const BinaryNinja::HighLevelILInstruction& instr, const char* expected,
                            bool allow_ordered_cmp = false, bool allow_bitwise = false);

} // namespace armgame::render

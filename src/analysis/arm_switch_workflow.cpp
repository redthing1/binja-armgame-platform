#include "analysis/arm_switch_workflow.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <vector>

#include "analysis/metadata.hpp"
#include "lowlevelilinstruction.h"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

constexpr uint32_t kMaxInlineCases = 512;

uint32_t decode_arm_imm12(uint32_t imm12) {
  const uint32_t rot = ((imm12 >> 8) & 0xFU) * 2U;
  const uint32_t val = imm12 & 0xFFU;
  if (rot == 0) return val;
  return (val >> rot) | (val << (32U - rot));
}

bool has_existing_branches(Function* fn, Architecture* arch, uint64_t addr,
                           const std::set<uint64_t>& desired) {
  const auto existing = fn->GetIndirectBranchesAt(arch, addr);
  if (existing.empty()) return false;
  std::set<uint64_t> cur;
  for (const auto& ib : existing) {
    if (!ib.autoDefined) return true; // Always respect user indirect branches.
    cur.insert(ib.destAddr);
  }
  return cur == desired;
}

// Look back in `bb` (and 1-hop predecessors) for an ARM `cmp rIdx, #imm` bound check.
// If `dispatch_cond` is LS (9) or LO (3), the dispatch itself carries the bound guard!
// Otherwise look for a branch (`bhi`/`bhs`/`bgt`/`bge`) out of `bb` or predecessor.
std::optional<uint32_t> find_arm_case_count(BinaryView* view, const Ref<BasicBlock>& bb,
                                            uint64_t dispatch_addr, uint32_t idx_reg,
                                            uint32_t dispatch_cond) {
  auto scan_words = [&](uint64_t start, size_t byte_len, bool is_pred,
                        uint64_t child_start) -> std::optional<uint32_t> {
    if (byte_len < 4 || byte_len > 1024) return std::nullopt;
    DataBuffer buf = view->ReadBuffer(start, byte_len);
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t nw = buf.GetLength() / 4;
    if (nw == 0) return std::nullopt;

    // For a predecessor block, inspect its terminating conditional branch.
    uint32_t guard_cond = dispatch_cond;
    bool guard_branches_to_switch = false;
    if (is_pred) {
      const uint32_t last = rd_u32_le(p + (nw - 1) * 4);
      if ((last & 0x0F000000U) != 0x0A000000U) return std::nullopt; // must be `b<cond>`
      const uint32_t c = (last >> 28) & 0xFU;
      if (c == 0xEU || c == 0xFU) return std::nullopt;
      int32_t imm24 = static_cast<int32_t>(last & 0x00FFFFFFU);
      if (imm24 & 0x00800000) imm24 |= ~0x00FFFFFF;
      const uint64_t br_va = start + (nw - 1) * 4ULL;
      const uint64_t target = (br_va + 8ULL + static_cast<int64_t>(imm24) * 4LL) & 0xFFFFFFFFULL;
      guard_cond = c;
      guard_branches_to_switch = (target == child_start);
    }

    for (int k = static_cast<int>(nw) - (is_pred ? 2 : 1); k >= 0; --k) {
      const uint32_t w = rd_u32_le(p + k * 4);
      // `cmp rIdx, #imm12` -> cond 001 1010 1 Rn 0000 imm12 (0x03500000 | Rn<<16)
      if ((w & 0x0FFF0000U) == (0x03500000U | (idx_reg << 16))) {
        const uint32_t imm = decode_arm_imm12(w & 0xFFFU);
        if (imm == 0 || imm > kMaxInlineCases) return std::nullopt;
        if (!is_pred) {
          if (guard_cond == 0x9U || guard_cond == 0xDU) return imm + 1U; // LS / LE
          if (guard_cond == 0x3U || guard_cond == 0xBU) return imm;      // LO / LT
          return std::nullopt;
        }
        // Predecessor branch:
        //   bhi (8) / bgt (12) default -> imm + 1 cases
        //   bhs (2) / bge (10) default -> imm cases
        //   bls (9) / ble (13) switch  -> imm + 1 cases
        //   blo (3) / blt (11) switch  -> imm cases
        if (!guard_branches_to_switch) {
          if (guard_cond == 0x8U || guard_cond == 0xCU) return imm + 1U;
          if (guard_cond == 0x2U || guard_cond == 0xAU) return imm;
        } else {
          if (guard_cond == 0x9U || guard_cond == 0xDU) return imm + 1U;
          if (guard_cond == 0x3U || guard_cond == 0xBU) return imm;
        }
        return std::nullopt;
      }
      // Stop if another instruction sets flags (S bit on data processing) or overwrites idx_reg.
      const uint32_t op_class = (w >> 25) & 7U;
      if ((op_class == 0U || op_class == 1U) && ((w >> 20) & 1U) != 0U) break;
    }
    return std::nullopt;
  };

  if (dispatch_cond == 0x9U || dispatch_cond == 0x3U || dispatch_cond == 0xDU ||
      dispatch_cond == 0xBU) {
    const uint64_t lo = (dispatch_addr > bb->GetStart() + 32) ? (dispatch_addr - 32) : bb->GetStart();
    if (auto c = scan_words(lo, static_cast<size_t>(dispatch_addr - lo), false, 0)) return c;
  }

  for (const auto& edge : bb->GetIncomingEdges()) {
    if (!edge.target || edge.target->GetStart() == bb->GetStart()) continue;
    if (!edge.target->GetArchitecture() ||
        edge.target->GetArchitecture()->GetName().find("thumb") != std::string::npos) {
      continue;
    }
    if (auto c = scan_words(edge.target->GetStart(), static_cast<size_t>(edge.target->GetLength()),
                            true, bb->GetStart())) {
      return c;
    }
  }
  return std::nullopt;
}

void try_arm_inline_switch(BinaryView* view, Function* fn, Architecture* arch, Platform* plat,
                           const Ref<BasicBlock>& bb) {
  if (bb->GetLength() < 4) return;
  const uint64_t last_addr = bb->GetEnd() - 4;
  // Do not touch indirect branches already resolved by BN or by user.
  if (!fn->GetIndirectBranchesAt(arch, last_addr).empty()) return;

  uint8_t b[4]{};
  if (view->Read(b, last_addr, 4) != 4) return;
  const uint32_t w = rd_u32_le(b);
  const uint32_t cond = (w >> 28) & 0xFU;
  if (cond == 0xFU) return;

  const uint64_t fn_start = fn->GetStart();
  const uint64_t table_va = last_addr + 8ULL;

  // Pattern 1: `add[ls/lo] pc, pc, rX, lsl #2` (branch-table dispatch)
  if ((w & 0x0FFFFFF0U) == 0x008FF100U) {
    const uint32_t rX = w & 0xFU;
    if (rX == 15U) return;
    auto count_opt = find_arm_case_count(view, bb, last_addr, rX, cond);
    if (!count_opt || *count_opt < 2 || *count_opt > kMaxInlineCases) return;
    const uint32_t count = *count_opt;

    std::vector<ArchAndAddr> targets;
    std::set<uint64_t> seen;
    for (uint32_t i = 0; i < count; ++i) {
      const uint64_t slot_va = table_va + static_cast<uint64_t>(i) * 4ULL;
      if (!view->IsOffsetExecutable(slot_va)) return;
      uint8_t sb[4]{};
      if (view->Read(sb, slot_va, 4) != 4) return;
      const uint32_t sw = rd_u32_le(sb);
      // Verify instruction at slot decodes cleanly (typically `b target`, `bx lr`, or case start).
      InstructionInfo sinfo;
      if (sw == 0 || !arch->GetInstructionInfo(sb, slot_va, 4, sinfo) || sinfo.length != 4) return;
      if (seen.insert(slot_va).second) targets.emplace_back(arch, slot_va);
    }
    if (targets.size() >= 2 && !has_existing_branches(fn, arch, last_addr, seen)) {
      fn->SetAutoIndirectBranches(arch, last_addr, targets);
    }
    return;
  }

  // Pattern 2: `ldr[ls/lo] pc, [pc, rX, lsl #2]` (inline 32-bit pointer table)
  if ((w & 0x0FFFFFF0U) == 0x079FF100U) {
    const uint32_t rX = w & 0xFU;
    if (rX == 15U) return;
    auto count_opt = find_arm_case_count(view, bb, last_addr, rX, cond);
    if (!count_opt || *count_opt < 2 || *count_opt > kMaxInlineCases) return;
    const uint32_t count = *count_opt;
    const uint64_t table_end = table_va + static_cast<uint64_t>(count) * 4ULL;

    const bool ldr_pc_interworks = !is_gba_platform(plat) && !is_nds7_platform(plat);
    uint64_t thumb_probe = table_va | 1ULL;
    Ref<Architecture> thumb_arch = arch->GetAssociatedArchitectureByAddress(thumb_probe);
    if (!thumb_arch) thumb_arch = arch;

    DataBuffer tbuf = view->ReadBuffer(table_va, static_cast<size_t>(count) * 4U);
    if (tbuf.GetLength() < static_cast<size_t>(count) * 4U) return;
    const auto* tp = static_cast<const uint8_t*>(tbuf.GetData());

    std::vector<ArchAndAddr> targets;
    std::set<uint64_t> seen;
    for (uint32_t i = 0; i < count; ++i) {
      const uint32_t raw = rd_u32_le(tp + i * 4U);
      const bool tgt_thumb = ldr_pc_interworks && ((raw & 1U) != 0U);
      const uint64_t tgt = static_cast<uint64_t>(raw & ~1U);
      if (!tgt_thumb && (tgt & 3ULL) != 0ULL) return;
      if (!view->IsOffsetExecutable(tgt)) return;
      if (tgt >= table_va && tgt < table_end) return;
      if (tgt + 0x8000ULL < fn_start || tgt > fn_start + 0x40000ULL) return;
      if (seen.insert(tgt).second) {
        targets.emplace_back(tgt_thumb ? thumb_arch.GetPtr() : arch, tgt);
      }
    }
    if (targets.size() >= 2 && !has_existing_branches(fn, arch, last_addr, seen)) {
      DataVariable existing;
      if (!view->GetDataVariableAtAddress(table_va, existing)) {
        view->DefineDataVariable(table_va, Type::ArrayType(Type::PointerType(4, Type::VoidType()), count));
      }
      fn->SetAutoIndirectBranches(arch, last_addr, targets);
    }
  }
}

void try_thumb1_inline_switch(BinaryView* view, Function* fn, Architecture* arch,
                              const Ref<BasicBlock>& bb) {
  if (bb->GetLength() < 4) return;
  const uint64_t dispatch_addr = bb->GetEnd() - 2;
  if (!fn->GetIndirectBranchesAt(arch, dispatch_addr).empty()) return;

  uint8_t last_b[2]{};
  if (view->Read(last_b, dispatch_addr, 2) != 2) return;
  const uint16_t last_hw = rd_u16_le(last_b);

  // Pattern A: `mov pc, rT` (0x4687 mask 0xFF87) with `ldr rT, [rBase, rIdx<<2]` pointer table.
  // Pattern B: `add pc, rT` (0x4487 mask 0xFF87) with `ldrb`/`ldrh`/`ldrsb`/`ldrsh` offset table.
  const bool is_mov_pc = (last_hw & 0xFF87U) == 0x4687U;
  const bool is_add_pc = (last_hw & 0xFF87U) == 0x4487U;
  if (!is_mov_pc && !is_add_pc) return;
  const uint32_t target_reg = (last_hw >> 3) & 0xFU;
  if (target_reg > 7U) return; // inline table loads use low register r0..r7

  const uint64_t scan_lo = (bb->GetEnd() > bb->GetStart() + 32) ? (bb->GetEnd() - 32) : bb->GetStart();
  DataBuffer code = view->ReadBuffer(scan_lo, static_cast<size_t>(dispatch_addr - scan_lo));
  const auto* p = static_cast<const uint8_t*>(code.GetData());
  const size_t nhw = code.GetLength() / 2;
  if (nhw < 2) return;

  int ldr_idx = -1;
  uint32_t reg_a = 0;
  uint32_t reg_b = 0;
  uint32_t elem_size = 4;
  bool elem_signed = false;
  uint32_t scale_shift = 0;

  // Optional `lsls rT, rT, #1` immediately before `add pc, rT` (scaled halfword/byte jump offsets).
  uint32_t search_reg = target_reg;
  int search_end = static_cast<int>(nhw) - 1;
  if (is_add_pc && search_end >= 0) {
    const uint16_t prev = rd_u16_le(p + search_end * 2);
    // `lsls rd, rm, #imm5` (00000 imm5 rm rd) where imm5 in {1, 2}
    if ((prev & 0xF800U) == 0x0000U && (prev & 7U) == search_reg) {
      const uint32_t sh = (prev >> 6) & 0x1FU;
      if (sh == 1U || sh == 2U) {
        scale_shift = sh;
        search_reg = (prev >> 3) & 7U;
        --search_end;
      }
    }
  }

  for (int k = search_end; k >= 0; --k) {
    const uint16_t hw = rd_u16_le(p + k * 2);
    if ((hw & 7U) != search_reg) continue;
    if (is_mov_pc && (hw & 0xFE00U) == 0x5800U) {
      // `ldr rT, [rn, rm]`
      ldr_idx = k;
      reg_a = (hw >> 3) & 7U;
      reg_b = (hw >> 6) & 7U;
      elem_size = 4;
      break;
    }
    if (is_add_pc) {
      const uint16_t op = hw & 0xFE00U;
      if (op == 0x5C00U) { // ldrb rT, [rn, rm]
        ldr_idx = k; elem_size = 1; elem_signed = false;
      } else if (op == 0x5600U) { // ldrsb rT, [rn, rm]
        ldr_idx = k; elem_size = 1; elem_signed = true;
      } else if (op == 0x5A00U) { // ldrh rT, [rn, rm]
        ldr_idx = k; elem_size = 2; elem_signed = false;
      } else if (op == 0x5E00U) { // ldrsh rT, [rn, rm]
        ldr_idx = k; elem_size = 2; elem_signed = true;
      } else if (op == 0x5800U) { // ldr rT, [rn, rm]
        ldr_idx = k; elem_size = 4; elem_signed = true;
      }
      if (ldr_idx >= 0) {
        reg_a = (hw >> 3) & 7U;
        reg_b = (hw >> 6) & 7U;
        break;
      }
    }
  }
  if (ldr_idx < 0) return;

  auto resolve_pc_const = [&](uint32_t reg, int before_idx) -> std::optional<uint64_t> {
    for (int k = before_idx - 1; k >= 0; --k) {
      const uint16_t hw = rd_u16_le(p + k * 2);
      const uint64_t pc = scan_lo + static_cast<uint64_t>(k) * 2ULL;
      if ((hw & 0xF800U) == 0x4800U && ((hw >> 8) & 7U) == reg) {
        const uint64_t pool = ((pc + 4ULL) & ~3ULL) + static_cast<uint64_t>(hw & 0xFFU) * 4ULL;
        uint8_t lb[4]{};
        if (view->Read(lb, pool, 4) == 4) return static_cast<uint64_t>(rd_u32_le(lb));
        return std::nullopt;
      }
      if ((hw & 0xF800U) == 0xA000U && ((hw >> 8) & 7U) == reg) {
        return ((pc + 4ULL) & ~3ULL) + static_cast<uint64_t>(hw & 0xFFU) * 4ULL;
      }
    }
    return std::nullopt;
  };

  uint64_t table_va = 0;
  uint32_t off_reg = 0;
  if (auto bva = resolve_pc_const(reg_a, ldr_idx)) {
    table_va = *bva;
    off_reg = reg_b;
  } else if (auto bva = resolve_pc_const(reg_b, ldr_idx)) {
    table_va = *bva;
    off_reg = reg_a;
  } else {
    return;
  }
  if ((elem_size == 4 && (table_va & 3ULL) != 0ULL) || (elem_size == 2 && (table_va & 1ULL) != 0ULL) ||
      !view->IsValidOffset(table_va)) {
    return;
  }

  // Trace `lsls rOff, rKey, #(1|2)` (for halfword/word table indexing).
  uint32_t key_reg = off_reg;
  const uint32_t expect_idx_shift = (elem_size == 4) ? 2U : (elem_size == 2 ? 1U : 0U);
  if (expect_idx_shift != 0U) {
    for (int k = ldr_idx - 1; k >= 0; --k) {
      const uint16_t hw = rd_u16_le(p + k * 2);
      if ((hw & 0xF800U) == 0x0000U && (hw & 7U) == key_reg && (((hw >> 6) & 0x1FU) == expect_idx_shift)) {
        key_reg = (hw >> 3) & 7U;
        break;
      }
    }
  }

  // Find `cmp rKey, #imm` + `bhi`/`bhs`/`bgt`/`bge` in immediate predecessor(s).
  std::optional<uint32_t> count_opt;
  for (const auto& edge : bb->GetIncomingEdges()) {
    if (!edge.target || edge.target->GetStart() == bb->GetStart()) continue;
    const auto pb = edge.target;
    if (!pb->GetArchitecture() || pb->GetArchitecture()->GetName().find("thumb") == std::string::npos) continue;
    if (pb->GetLength() < 4 || pb->GetLength() > 512) continue;
    DataBuffer pbuf = view->ReadBuffer(pb->GetStart(), static_cast<size_t>(pb->GetLength()));
    const auto* pp = static_cast<const uint8_t*>(pbuf.GetData());
    const size_t pnhw = pbuf.GetLength() / 2;
    if (pnhw < 2) continue;
    const uint16_t br = rd_u16_le(pp + (pnhw - 1) * 2);
    if ((br & 0xF000U) != 0xD000U) continue;
    const uint32_t c = (br >> 8) & 0xFU;
    if (c >= 14U) continue;
    const int32_t disp = static_cast<int8_t>(br & 0xFFU) * 2;
    const uint64_t br_va = pb->GetStart() + (pnhw - 1) * 2ULL;
    const uint64_t br_tgt = (br_va + 4ULL + disp) & 0xFFFFFFFFULL;
    const bool to_switch = (br_tgt == bb->GetStart());

    for (int k = static_cast<int>(pnhw) - 2; k >= 0; --k) {
      const uint16_t hw = rd_u16_le(pp + k * 2);
      if ((hw & 0xF800U) == 0x2800U && ((hw >> 8) & 7U) == key_reg) {
        const uint32_t imm = hw & 0xFFU;
        if (imm == 0) break;
        if (!to_switch) {
          if (c == 0x8U || c == 0xCU) count_opt = imm + 1U;
          else if (c == 0x2U || c == 0xAU) count_opt = imm;
        } else {
          if (c == 0x9U || c == 0xDU) count_opt = imm + 1U;
          else if (c == 0x3U || c == 0xBU) count_opt = imm;
        }
        break;
      }
      // Stop if an intervening Thumb-1 ALU/shift/cmp instruction modifies NZCV flags.
      if ((hw & 0xC000U) == 0x0000U || (hw & 0xFC00U) == 0x4000U || (hw & 0xFF00U) == 0x4500U) {
        break;
      }
    }
    if (count_opt) break;
  }

  if (!count_opt || *count_opt < 2 || *count_opt > kMaxInlineCases) return;
  const uint32_t count = *count_opt;
  const size_t table_bytes = static_cast<size_t>(count) * elem_size;
  const uint64_t table_end = table_va + table_bytes;
  const uint64_t fn_start = fn->GetStart();
  const uint64_t add_base = dispatch_addr + 4ULL;

  DataBuffer tbuf = view->ReadBuffer(table_va, table_bytes);
  if (tbuf.GetLength() < table_bytes) return;
  const auto* tp = static_cast<const uint8_t*>(tbuf.GetData());

  std::vector<ArchAndAddr> targets;
  std::set<uint64_t> seen;
  for (uint32_t i = 0; i < count; ++i) {
    uint64_t tgt = 0;
    if (is_mov_pc) {
      const uint32_t raw = rd_u32_le(tp + i * 4U);
      tgt = static_cast<uint64_t>(raw & ~1U);
    } else {
      int64_t off = 0;
      if (elem_size == 1) {
        off = elem_signed ? static_cast<int64_t>(static_cast<int8_t>(tp[i])) : static_cast<int64_t>(tp[i]);
      } else if (elem_size == 2) {
        const uint16_t raw = rd_u16_le(tp + i * 2U);
        off = elem_signed ? static_cast<int64_t>(static_cast<int16_t>(raw)) : static_cast<int64_t>(raw);
      } else {
        off = static_cast<int64_t>(static_cast<int32_t>(rd_u32_le(tp + i * 4U)));
      }
      tgt = static_cast<uint64_t>(static_cast<int64_t>(add_base) + (off << scale_shift)) & ~1ULL;
    }
    if (!view->IsOffsetExecutable(tgt)) return;
    if (tgt >= table_va && tgt < table_end) return;
    if (tgt + 0x8000ULL < fn_start || tgt > fn_start + 0x40000ULL) return;
    if (seen.insert(tgt).second) targets.emplace_back(arch, tgt);
  }
  if (targets.size() >= 2 && !has_existing_branches(fn, arch, dispatch_addr, seen)) {
    DataVariable existing;
    if (!view->GetDataVariableAtAddress(table_va, existing)) {
      Ref<Type> et = is_mov_pc ? Type::PointerType(4, Type::VoidType())
                               : Type::IntegerType(elem_size, elem_signed);
      view->DefineDataVariable(table_va, Type::ArrayType(et, count));
    }
    fn->SetAutoIndirectBranches(arch, dispatch_addr, targets);
  }
}

void run_arm_inline_switch_recovery(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto fn = ctx->GetFunction();
  auto view = ctx->GetBinaryView();
  if (!fn || !view) return;
  auto plat = fn->GetPlatform();
  if (!plat || is_nx64_platform(plat) || !is_armgame_platform(plat)) return;

  for (const auto& bb : fn->GetBasicBlocks()) {
    if (!bb) continue;
    auto bb_arch = bb->GetArchitecture();
    if (!bb_arch) bb_arch = fn->GetArchitecture();
    if (!bb_arch) continue;
    const bool is_thumb = bb_arch->GetName().find("thumb") != std::string::npos;
    if (is_thumb) {
      try_thumb1_inline_switch(view, fn, bb_arch, bb);
    } else {
      try_arm_inline_switch(view, fn, bb_arch, plat, bb);
    }
  }
}

} // namespace

bool register_arm_switch_workflow(Workflow* fnWorkflow) {
  if (!fnWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.inlineSwitches",
    "title": "Recover Inline ARM/Thumb Switch Tables",
    "description": "Bounded fallback for unresolved inline ARM add/ldr pc and Thumb-1 pointer-table jump switches.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": [
            "gba-arm", "gba-thumb",
            "nds-arm9", "nds-arm9-thumb", "nds-arm7", "nds-arm7-thumb",
            "ctr-arm11", "ctr-arm11-thumb",
            "nx-aarch32", "nx-aarch32-thumb"
          ]
        }
      ]
    }
  })";
  auto act = fnWorkflow->RegisterActivity(kConfig, run_arm_inline_switch_recovery);
  return act && fnWorkflow->Insert("core.function.generateMediumLevelIL", "analysis.armgame.inlineSwitches");
}

} // namespace armgame::analysis

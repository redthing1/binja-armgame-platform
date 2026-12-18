#include "analysis/arm_switch_workflow.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <unordered_map>
#include <vector>

#include "analysis/metadata.hpp"
#include "analysis/switch_helpers.hpp"
#include "analysis/veneers.hpp"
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

bool arm_modifies_flags(uint32_t w) {
  const uint32_t cond = w >> 28;
  if (cond == 0xFU) {
    // Unconditional BLX imm clobbers flags/caller-saved regs.
    return (w & 0x0E000000U) == 0x0A000000U;
  }
  const uint32_t op_class = (w >> 25) & 7U;
  if (op_class == 0U) {
    const uint32_t bit7 = (w >> 7) & 1U;
    const uint32_t bit4 = (w >> 4) & 1U;
    if (bit7 == 1U && bit4 == 1U) {
      const uint32_t op2 = (w >> 5) & 3U;
      if (op2 == 0U) {
        // Multiplies set flags when S=bit20; LDREX/STREX (bits[24:23]==3) do not.
        return (((w >> 23) & 3U) != 3U) && (((w >> 20) & 1U) != 0U);
      }
      // Extra load/store (LDRH/STRH/LDRSB/LDRSH/LDRD/STRD): bit 20 is L, not S.
      return false;
    }
    if (((w >> 23) & 3U) == 2U && ((w >> 20) & 1U) == 0U) {
      if ((w & 0x0FFFFFF0U) == 0x012FFF30U) return true; // BLX reg
      // MSR cpsr_f (op=1, op2=0, mask bit 3 = bit 19)
      if (((w >> 21) & 3U) == 1U && ((w >> 4) & 0xFU) == 0U && ((w >> 19) & 1U) != 0U) return true;
      return false;
    }
    return ((w >> 20) & 1U) != 0U;
  }
  if (op_class == 1U) {
    if (((w >> 23) & 3U) == 2U && ((w >> 20) & 1U) == 0U) {
      // MSR cpsr_f, #imm
      return ((w >> 21) & 3U) == 1U && ((w >> 19) & 1U) != 0U;
    }
    return ((w >> 20) & 1U) != 0U;
  }
  if (op_class == 5U) return ((w >> 24) & 1U) != 0U; // BL
  if (op_class == 7U) {
    // SVC or MRC with Rt==15 (including VMRS APSR_nzcv, FPSCR) overwrites NZCV flags.
    return ((w >> 24) & 1U) != 0U ||
           (((w >> 20) & 1U) != 0U && ((w >> 4) & 1U) != 0U && ((w >> 12) & 0xFU) == 15U);
  }
  return false;
}

bool arm_writes_reg(uint32_t w, uint32_t reg) {
  const uint32_t cond = w >> 28;
  const uint32_t rd = (w >> 12) & 0xFU;
  const uint32_t rn = (w >> 16) & 0xFU;
  if (cond == 0xFU) {
    if ((w & 0x0E000000U) == 0x0A000000U) return reg <= 3U || reg == 12U || reg == 14U; // BLX imm
    if ((w & 0x0FF00000U) == 0x0C500000U) return rd == reg || rn == reg;                // MRRC2
    if (((w >> 25) & 7U) == 6U && ((w >> 21) & 1U) != 0U) return rn == reg;             // LDC2/STC2 writeback
    return false;
  }
  const uint32_t op_class = (w >> 25) & 7U;
  if (op_class == 0U) {
    const uint32_t bit7 = (w >> 7) & 1U;
    const uint32_t bit4 = (w >> 4) & 1U;
    if (bit7 == 1U && bit4 == 1U) {
      const uint32_t op2 = (w >> 5) & 3U;
      if (op2 == 0U) {
        const uint32_t op = (w >> 20) & 0x1FU;
        if (op == 0x1BU) return rd == reg || (rd + 1U) == reg;                // LDREXD Rt, Rt2
        if ((op & 0x18U) == 0x18U || (op & 0x18U) == 0x10U) return rd == reg; // LDREX/STREX*, SWP/SWPB
        // MUL/MLA/MLS write Rn; UMAAL (op==4) and *MULL/*MLAL (bit3==1) write both Rn and Rd.
        return rn == reg || ((op == 4U || (op & 0x08U) != 0U) && rd == reg);
      }
      // Extra load/store: LDRH/LDRSB/LDRSH (L=1), LDRD (L=0, op2=2) + writeback (P=0 || W=1)
      const bool L = ((w >> 20) & 1U) != 0U;
      const bool P = ((w >> 24) & 1U) != 0U;
      const bool W = ((w >> 21) & 1U) != 0U;
      if (L && rd == reg) return true;
      if (!L && op2 == 2U && (rd == reg || (rd + 1U) == reg)) return true; // LDRD
      if ((!P || W) && rn == reg) return true;
      return false;
    }
    if (((w >> 23) & 3U) == 2U && ((w >> 20) & 1U) == 0U) {
      const uint32_t op2 = (w >> 4) & 0xFU;
      const uint32_t op = (w >> 21) & 3U;
      if (op2 == 3U) return reg <= 3U || reg == 12U || reg == 14U; // BLX reg
      if ((op2 == 0U && (op == 0U || op == 2U)) || (op2 == 1U && op == 3U) || op2 == 5U) {
        return rd == reg; // MRS, CLZ, QADD/QSUB/QDADD/QDSUB
      }
      if (bit7 == 1U && bit4 == 0U) {
        // Halfword DSP multiplies write Rn (and Rd for SMLALxy when op==2)
        return rn == reg || (op == 2U && rd == reg);
      }
      return false;
    }
    const uint32_t opc = (w >> 21) & 0xFU;
    if (opc >= 8U && opc <= 11U) return false; // TST/TEQ/CMP/CMN
    return rd == reg;
  }
  if (op_class == 1U) {
    if (((w >> 23) & 3U) == 2U && ((w >> 20) & 1U) == 0U) {
      const uint32_t op = (w >> 21) & 3U;
      return (op == 0U || op == 2U) && rd == reg; // MOVW / MOVT
    }
    const uint32_t opc = (w >> 21) & 0xFU;
    if (opc >= 8U && opc <= 11U) return false; // TST/TEQ/CMP/CMN
    return rd == reg;
  }
  if (op_class == 2U || (op_class == 3U && ((w >> 4) & 1U) == 0U)) {
    const bool L = ((w >> 20) & 1U) != 0U;
    const bool P = ((w >> 24) & 1U) != 0U;
    const bool W = ((w >> 21) & 1U) != 0U;
    if (L && rd == reg) return true;
    if ((!P || W) && rn == reg) return true;
    return false;
  }
  if (op_class == 3U && ((w >> 4) & 1U) == 1U) {
    return rd == reg || rn == reg; // Media instructions write Rd (or Rn for SDIV/UDIV/SMMUL)
  }
  if (op_class == 4U) {
    const bool L = ((w >> 20) & 1U) != 0U;
    const bool W = ((w >> 21) & 1U) != 0U;
    if (L && (w & (1U << reg)) != 0U) return true;
    if (W && rn == reg) return true;
    return false;
  }
  if (op_class == 5U) return ((w >> 24) & 1U) != 0U && (reg <= 3U || reg == 12U || reg == 14U); // BL
  if (op_class == 6U) {
    if ((w & 0x0FF00000U) == 0x0C500000U) return rd == reg || rn == reg; // MRRC / 64-bit VMOV Rt,Rt2,dM
    if (((w >> 21) & 1U) != 0U) return rn == reg;                        // VLDM/VSTM/VPUSH/VPOP/LDC/STC writeback
    return false;
  }
  if (op_class == 7U) {
    if (((w >> 24) & 1U) != 0U) return reg <= 3U || reg == 12U || reg == 14U; // SVC
    if (((w >> 4) & 1U) != 0U && ((w >> 20) & 1U) != 0U) return rd == reg;    // MRC
  }
  return false;
}

bool thumb16_writes_low_reg(uint16_t hw, uint32_t reg) {
  if (reg > 7U) return false;
  if ((hw & 0xE000U) == 0x0000U) return (hw & 7U) == reg; // LSL/LSR/ASR/ADD/SUB 3-op
  if ((hw & 0xF800U) == 0x2000U || (hw & 0xF000U) == 0x3000U) return ((hw >> 8) & 7U) == reg; // MOV/ADD/SUB imm8
  if ((hw & 0xFC00U) == 0x4000U) {
    const uint32_t op = (hw >> 6) & 0xFU;
    if (op == 8U || op == 10U || op == 11U) return false; // TST/CMP/CMN
    return (hw & 7U) == reg;
  }
  if ((hw & 0xFF00U) == 0x4400U || (hw & 0xFF00U) == 0x4600U) {
    return ((hw & 0x0080U) == 0U) && ((hw & 7U) == reg); // hi-reg ADD/MOV to low reg
  }
  if ((hw & 0xFF80U) == 0x4780U || (hw & 0xFF00U) == 0xDF00U || (hw & 0xF000U) == 0xF000U ||
      (hw & 0xF800U) == 0xE800U) {
    return reg <= 3U; // BLX/SWI/BL clobber r0..r3
  }
  if ((hw & 0xF800U) == 0x4800U || (hw & 0xF800U) == 0x9800U || (hw & 0xF000U) == 0xA000U) {
    return ((hw >> 8) & 7U) == reg; // LDR [pc], LDR [sp], ADR/ADD sp
  }
  if ((hw & 0xFE00U) == 0x5600U || (hw & 0xF800U) == 0x5800U || (hw & 0xF800U) == 0x6800U ||
      (hw & 0xF800U) == 0x7800U || (hw & 0xF800U) == 0x8800U) {
    return (hw & 7U) == reg; // LDRSB/LDR/LDRH/LDRB/LDRSH
  }
  if ((hw & 0xFF00U) == 0xB200U || (hw & 0xFF00U) == 0xBA00U) return (hw & 7U) == reg; // SXTH/UXTH/REV*
  if ((hw & 0xFE00U) == 0xBC00U) return (hw & (1U << reg)) != 0U; // POP
  if ((hw & 0xF800U) == 0xC800U) {
    return (hw & (1U << reg)) != 0U || ((hw >> 8) & 7U) == reg; // LDMIA + base writeback
  }
  if ((hw & 0xF800U) == 0xC000U) return ((hw >> 8) & 7U) == reg; // STMIA base writeback
  return false;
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
      // `cmp rIdx, #imm12` -> cond(!=0xF) 001 1010 1 Rn 0000 imm12 (0x03500000 | Rn<<16)
      if ((w >> 28) != 0xFU && (w & 0x0FFF0000U) == (0x03500000U | (idx_reg << 16))) {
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
      // Stop if an intervening instruction modifies flags or overwrites idx_reg.
      if (arm_modifies_flags(w) || arm_writes_reg(w, idx_reg)) break;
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
    if (targets.size() >= 2) {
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
        Ref<Architecture> tgt_arch = tgt_thumb ? thumb_arch : Ref<Architecture>(arch);
        targets.emplace_back(tgt_arch, tgt);
      }
    }
    if (targets.size() >= 2) {
      define_auto_switch_table_datavar(view, table_va, static_cast<size_t>(count) * 4U,
                                       Type::ArrayType(Type::PointerType(4, Type::VoidType()), count), false);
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
      if (thumb16_writes_low_reg(hw, reg)) return std::nullopt;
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
      // Stop if an intervening Thumb-1 ALU/shift/cmp, BL/BLX/SWI, or write to key_reg clobbers flags/index.
      if ((hw & 0xC000U) == 0x0000U || (hw & 0xFC00U) == 0x4000U || (hw & 0xFF00U) == 0x4500U ||
          (hw & 0xFF80U) == 0x4780U || (hw & 0xFF00U) == 0xDF00U || (hw & 0xF000U) == 0xF000U ||
          (hw & 0xF800U) == 0xE800U || thumb16_writes_low_reg(hw, key_reg)) {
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
      tgt = static_cast<uint64_t>(static_cast<int64_t>(add_base) + off * (1LL << scale_shift)) & ~1ULL;
    }
    if (!view->IsOffsetExecutable(tgt)) return;
    if (tgt >= table_va && tgt < table_end) return;
    if (tgt + 0x8000ULL < fn_start || tgt > fn_start + 0x40000ULL) return;
    if (seen.insert(tgt).second) targets.emplace_back(arch, tgt);
  }
  if (targets.size() >= 2) {
    Ref<Type> et = is_mov_pc ? Type::PointerType(4, Type::VoidType())
                             : Type::IntegerType(elem_size, elem_signed);
    define_auto_switch_table_datavar(view, table_va, table_bytes, Type::ArrayType(et, count), false);
    fn->SetAutoIndirectBranches(arch, dispatch_addr, targets);
  }
}

bool try_thumb1_switch_helper(BinaryView* view, Function* fn, Architecture* arch, Platform* plat,
                              const Ref<BasicBlock>& bb,
                              const std::unordered_map<uint64_t, SwitchHelperInfo>& helper_map) {
  if (helper_map.empty() || bb->GetLength() < 4) return false;
  const uint64_t call_addr = bb->GetEnd() - 4;
  uint8_t b[4]{};
  if (view->Read(b, call_addr, 4) != 4) return false;
  const uint16_t hw0 = rd_u16_le(b);
  // In Thumb-1, 0xF000..0xF7FF is exclusively the leading halfword of a 32-bit BL / BLX.
  if (hw0 < 0xF000U || hw0 > 0xF7FFU) return false;

  const auto existing = fn->GetIndirectBranchesAt(arch, call_addr);
  for (const auto& ib : existing) {
    if (!ib.autoDefined) return true; // Preserve explicit user indirect-branch overrides.
  }

  InstructionInfo info;
  if (!arch->GetInstructionInfo(b, call_addr, 4, info) || info.length != 4) return false;

  const bool is_armv4t = is_gba_platform(plat) || is_nds7_platform(plat);
  for (size_t i = 0; i < info.branchCount; ++i) {
    if (info.branchType[i] != CallDestination) continue;
    uint64_t call_target = info.branchTarget[i] & ~1ULL;
    auto hit = helper_map.find(call_target);
    if (hit == helper_map.end()) {
      const bool target_is_thumb = info.branchArch[i] ? (info.branchArch[i] == arch->GetObject()) : true;
      if (auto resolved = resolve_veneer(view, call_target, target_is_thumb, is_armv4t, false)) {
        hit = helper_map.find(resolved->target & ~1ULL);
      }
    }
    if (hit == helper_map.end()) continue;
    auto tbl = parse_switch_table(view, arch, hit->second, fn->GetStart(), call_addr);
    if (!tbl) continue;

    std::set<uint64_t> unique_targets(tbl->case_targets.begin(), tbl->case_targets.end());
    if (tbl->default_target) unique_targets.insert(*tbl->default_target);
    if (unique_targets.empty()) continue;

    bool matches_existing = (existing.size() == unique_targets.size());
    if (matches_existing) {
      std::set<uint64_t> cur;
      for (const auto& ib : existing) {
        if (!ib.destArch || ib.destArch->GetObject() != arch->GetObject()) {
          matches_existing = false;
          break;
        }
        cur.insert(ib.destAddr);
      }
      if (matches_existing) matches_existing = (cur == unique_targets);
    }

    bool table_datavar_matches = false;
    DataVariable existing_dv;
    if (view->GetDataVariableAtAddress(tbl->table_addr, existing_dv) && existing_dv.address == tbl->table_addr) {
      if (!existing_dv.autoDiscovered) {
        table_datavar_matches = true; // Never overwrite user DataVariables.
      } else if (existing_dv.type.GetValue() && existing_dv.type->GetWidth() == tbl->table_bytes) {
        table_datavar_matches = true;
      }
    }
    if (!table_datavar_matches) {
      define_switch_table_datavar(view, *tbl);
    }

    if (!matches_existing) {
      std::vector<ArchAndAddr> targets;
      targets.reserve(unique_targets.size());
      for (uint64_t t : unique_targets) targets.emplace_back(arch, t);
      fn->SetAutoIndirectBranches(arch, call_addr, targets);
    }
    return true;
  }
  return false;
}

void run_arm_inline_switch_recovery(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto fn = ctx->GetFunction();
  auto view = ctx->GetBinaryView();
  if (!fn || !view) return;
  auto plat = fn->GetPlatform();
  if (!plat || is_nx64_platform(plat) || !is_armgame_platform(plat)) return;

  std::shared_ptr<const SwitchHelperMap> helper_map;
  auto get_helper_map = [&]() -> const SwitchHelperMap& {
    if (!helper_map) helper_map = get_switch_helper_map(view);
    return *helper_map;
  };

  for (const auto& bb : fn->GetBasicBlocks()) {
    if (!bb) continue;
    auto bb_arch = bb->GetArchitecture();
    if (!bb_arch) bb_arch = fn->GetArchitecture();
    if (!bb_arch) continue;
    const bool is_thumb = bb_arch->GetName().find("thumb") != std::string::npos;
    if (is_thumb) {
      // Pure 16-bit Thumb-1 scanner applies only to Thumb-1 architectures (not Thumb-2 nx-aarch32-thumb).
      if (!is_nx32_platform(plat)) {
        if (bb->GetLength() >= 4) {
          uint8_t lead[2]{};
          if (view->Read(lead, bb->GetEnd() - 4, 2) == 2) {
            const uint16_t hw0 = rd_u16_le(lead);
            if (hw0 >= 0xF000U && hw0 <= 0xF7FFU &&
                try_thumb1_switch_helper(view, fn, bb_arch, plat, bb, get_helper_map())) {
              continue;
            }
          }
        }
        try_thumb1_inline_switch(view, fn, bb_arch, bb);
      }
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
  return act && fnWorkflow->InsertAfter("core.function.analyzeIndirectBranches", "analysis.armgame.inlineSwitches");
}

} // namespace armgame::analysis

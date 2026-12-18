#include "analysis/veneers.hpp"

#include "analysis/metadata.hpp"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

bool is_exec_addr(BinaryView* view, uint64_t addr) {
  return view && view->IsOffsetExecutable(addr);
}

// Only dereference GOT / read-only slots when folding PLT veneers; never treat arbitrary
// mutable `.data` function pointers as constant linker-bound PLT entries.
bool is_got_or_readonly_addr(BinaryView* view, uint64_t addr) {
  if (!view || !view->IsValidOffset(addr)) return false;
  for (const auto& sec : view->GetSectionsAt(addr)) {
    if (!sec) continue;
    if (sec->GetSemantics() == ReadOnlyDataSectionSemantics) return true;
    const std::string& name = sec->GetName();
    if (name == ".got" || name == ".got.plt" || name.find(".got") != std::string::npos ||
        name.find(".data.rel.ro") != std::string::npos) {
      return true;
    }
  }
  auto seg = view->GetSegmentAt(addr);
  return seg && (seg->GetFlags() & SegmentWritable) == 0;
}

// Reject unresolved lazy-binding GOT slots that still point back to `.plt[0]`.
// AArch64 `.plt[0]` starts with `stp x16, x30, [sp, #-16]!` (0xA9BF7BF0) or `bti c; stp ...`.
bool is_aarch64_plt0_stub(BinaryView* view, uint64_t addr) {
  uint32_t w0 = 0;
  if (!read_view_u32(view, addr, w0)) return false;
  if (w0 == 0xD503245FU || w0 == 0xD50324DFU) {
    if (!read_view_u32(view, addr + 4, w0)) return false;
  }
  return w0 == 0xA9BF7BF0U; // stp x16, x30, [sp, #-16]!
}

// ARM32 `.plt[0]` starts with `str lr, [sp, #-4]!` (0xE52DE004) followed by `ldr lr, [pc, #4]`.
bool is_arm32_plt0_stub(BinaryView* view, uint64_t addr) {
  uint32_t w0 = 0, w1 = 0;
  if (!read_view_u32(view, addr, w0) || !read_view_u32(view, addr + 4, w1)) return false;
  return w0 == 0xE52DE004U && w1 == 0xE59FE004U;
}

int32_t sext24(uint32_t v) {
  v &= 0x00FFFFFFU;
  if (v & 0x00800000U) v |= 0xFF000000U;
  return static_cast<int32_t>(v);
}

uint32_t arm_ror32(uint32_t imm8, uint32_t rot) {
  const uint32_t shift = (rot & 0xFU) * 2U;
  if (shift == 0U) return imm8;
  return (imm8 >> shift) | (imm8 << (32U - shift));
}

bool decode_arm_add_sub_imm(uint32_t w, uint32_t rd, uint32_t rn, int64_t& delta) {
  // Unconditional `add rd, rn, #imm` (0xE2800000) or `sub rd, rn, #imm` (0xE2400000)
  const uint32_t op = w & 0xFFF00000U;
  if (op != (0xE2800000U | (rn << 16)) && op != (0xE2400000U | (rn << 16))) return false;
  if (((w >> 12) & 0xFU) != rd) return false;
  const uint32_t val = arm_ror32(w & 0xFFU, (w >> 8) & 0xFU);
  delta = (op == (0xE2800000U | (rn << 16))) ? static_cast<int64_t>(val) : -static_cast<int64_t>(val);
  return true;
}

bool is_thumb_arch_name(const std::string& name) {
  return name.rfind("thumb", 0) == 0;
}

std::optional<uint64_t> decode_adrp_page(uint32_t w, uint64_t pc, uint32_t& rd_out) {
  // `adrp Xd, page`: op=1 (bit 31), op2=10000 (bits 28:24)
  if ((w & 0x9F000000U) != 0x90000000U) return std::nullopt;
  rd_out = w & 0x1FU;
  const uint64_t imm21 =
      (static_cast<uint64_t>((w >> 5) & 0x7FFFFU) << 2) | static_cast<uint64_t>((w >> 29) & 0x3U);
  const uint64_t sext = (imm21 & 0x100000ULL) ? (imm21 | ~0x1FFFFFULL) : imm21;
  return (pc & ~0xFFFULL) + (sext << 12);
}

std::optional<ResolvedVeneer> resolve_arm_step(BinaryView* view, uint64_t addr, bool is_armv4t) {
  if ((addr & 3ULL) != 0ULL) return std::nullopt;

  // ARM32 EABI PLT stubs: fold ONLY when GOT slot is in GOT/RO data and points to an executable
  // in-image target (never `.extern` and never lazy `.plt[0]`).
  if (auto plt = decode_arm32_plt_stub(view, addr)) {
    uint32_t slot = 0;
    if (is_got_or_readonly_addr(view, plt->got_addr) && read_view_u32(view, plt->got_addr, slot)) {
      const uint64_t dst = slot & ~1ULL;
      const bool dst_thumb = !is_armv4t && ((slot & 1U) != 0U);
      if (dst != addr && is_exec_addr(view, dst) && !is_arm32_plt0_stub(view, dst)) {
        return ResolvedVeneer{dst, dst_thumb};
      }
    }
    return std::nullopt;
  }

  uint32_t w0 = 0;
  if (!read_view_u32(view, addr, w0)) return std::nullopt;

  // 1. ldr ip, [pc, #0] ; bx ip ; .word target
  if (w0 == 0xE59FC000U) {
    uint32_t w1 = 0, lit = 0;
    if (read_view_u32(view, addr + 4, w1) && w1 == 0xE12FFF1CU && read_view_u32(view, addr + 8, lit)) {
      const uint64_t dst = lit & ~1ULL;
      if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (lit & 1U) != 0U};
    }
  }

  // 2. ldr ip, [pc, #4] ; add ip, pc, ip ; bx ip ; .word rel_offset (PIC long veneer)
  if (w0 == 0xE59FC004U) {
    uint32_t w1 = 0, w2 = 0, rel = 0;
    if (read_view_u32(view, addr + 4, w1) && w1 == 0xE08FC00CU && read_view_u32(view, addr + 8, w2) &&
        w2 == 0xE12FFF1CU && read_view_u32(view, addr + 12, rel)) {
      const uint32_t raw = static_cast<uint32_t>(addr + 12U) + rel;
      const uint64_t dst = raw & ~1ULL;
      if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
    }
  }

  // 3. ldr pc, [pc, #-4] ; .word target
  if (w0 == 0xE51FF004U) {
    uint32_t lit = 0;
    if (read_view_u32(view, addr + 4, lit)) {
      const uint64_t dst = lit & ~1ULL;
      const bool dst_thumb = !is_armv4t && ((lit & 1U) != 0U);
      if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, dst_thumb};
    }
  }

  // 4. ARMCC short/medium PIC ARM->Thumb veneers:
  //    a) add/sub ip, pc, #imm ; bx ip                      (e.g. CTR SDK `add ip, pc, #1; bx ip`)
  //    b) add/sub ip, pc, #hi ; add/sub ip, ip, #lo ; bx ip
  int64_t d0 = 0;
  if (decode_arm_add_sub_imm(w0, 12U, 15U, d0)) {
    uint32_t w1 = 0;
    if (read_view_u32(view, addr + 4, w1)) {
      if (w1 == 0xE12FFF1CU) { // bx ip
        const uint32_t raw = static_cast<uint32_t>(static_cast<int64_t>(addr + 8ULL) + d0);
        const uint64_t dst = raw & ~1ULL;
        if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
      }
      int64_t d1 = 0;
      uint32_t w2 = 0;
      if (decode_arm_add_sub_imm(w1, 12U, 12U, d1) && read_view_u32(view, addr + 8, w2) &&
          w2 == 0xE12FFF1CU) {
        const uint32_t raw = static_cast<uint32_t>(static_cast<int64_t>(addr + 8ULL) + d0 + d1);
        const uint64_t dst = raw & ~1ULL;
        if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
      }
    }
  }

  return std::nullopt;
}

std::optional<ResolvedVeneer> resolve_arm_after_bx_pc(BinaryView* view, uint64_t arm_addr,
                                                      bool is_armv4t) {
  if ((arm_addr & 3ULL) != 0ULL) return std::nullopt;
  if (auto v = resolve_arm_step(view, arm_addr, is_armv4t)) return v;

  uint32_t w = 0;
  if (!read_view_u32(view, arm_addr, w)) return std::nullopt;
  // Unconditional ARM `b target` (`0xEAxxxxxx`) directly after Thumb `bx pc`.
  if ((w & 0xFF000000U) == 0xEA000000U) {
    const int64_t off = static_cast<int64_t>(sext24(w)) * 4;
    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(arm_addr) + 8 + off) & 0xFFFFFFFFULL;
    if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, false};
  }
  return std::nullopt;
}

std::optional<ResolvedVeneer> resolve_thumb_step(BinaryView* view, uint64_t addr, bool is_armv4t) {
  if ((addr & 1ULL) != 0ULL) return std::nullopt;
  uint16_t h0 = 0;
  if (!read_view_u16(view, addr, h0)) return std::nullopt;

  // 1. Thumb->ARM `bx pc` (`0x4778`): jumps to Align(addr + 4, 4).
  if (h0 == 0x4778U) {
    const uint64_t arm_pc = (addr + 4ULL) & ~3ULL;
    return resolve_arm_after_bx_pc(view, arm_pc, is_armv4t);
  }

  // 2. Thumb long-branch veneer:
  //    push {rN}       : 0xB400 | (1 << N)
  //    ldr rN, [pc,#k] : 0x4800 | (N << 8) | imm8
  //    mov ip, rN      : 0x4684 | (N << 3)
  //    pop {rN}        : 0xBC00 | (1 << N)
  //    bx ip           : 0x4760
  if ((h0 & 0xFF00U) == 0xB400U) {
    const uint16_t mask = h0 & 0xFFU;
    if (mask != 0U && (mask & (mask - 1U)) == 0U) {
      uint8_t n = 0;
      while (((mask >> n) & 1U) == 0U) ++n;
      uint16_t h1 = 0, h2 = 0, h3 = 0, h4 = 0;
      if (read_view_u16(view, addr + 2, h1) && read_view_u16(view, addr + 4, h2) &&
          read_view_u16(view, addr + 6, h3) && read_view_u16(view, addr + 8, h4)) {
        if ((h1 & 0xFF00U) == static_cast<uint16_t>(0x4800U | (n << 8)) &&
            h2 == static_cast<uint16_t>(0x4684U | (n << 3)) &&
            h3 == static_cast<uint16_t>(0xBC00U | mask) && h4 == 0x4760U) {
          const uint64_t lit_addr = (((addr + 2ULL) + 4ULL) & ~3ULL) + static_cast<uint64_t>(h1 & 0xFFU) * 4ULL;
          uint32_t lit = 0;
          if (read_view_u32(view, lit_addr, lit)) {
            const uint64_t dst = lit & ~1ULL;
            if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (lit & 1U) != 0U};
          }
        }
      }
    }
  }

  return std::nullopt;
}

std::optional<uint64_t> resolve_aarch64_step(BinaryView* view, uint64_t entry) {
  if ((entry & 3ULL) != 0ULL) return std::nullopt;

  // Case A: PLT stub (`[bti c/jc;] adrp x16/x17; ldr x17/x16, [x16/x17, #off]; [add ...;] br x17/x16`).
  // Fold ONLY when GOT slot is in GOT/RO data and holds an executable in-image target (never `.extern`).
  if (auto plt = decode_aarch64_plt_stub(view, entry)) {
    uint64_t dst = 0;
    if (is_got_or_readonly_addr(view, plt->got_addr) && read_view_u64(view, plt->got_addr, dst)) {
      if (dst != entry && (dst & 3ULL) == 0ULL && is_exec_addr(view, dst) &&
          !is_aarch64_plt0_stub(view, dst)) {
        return dst;
      }
    }
    return std::nullopt;
  }

  // Case B: LLD AArch64 range-extension thunk: `[bti c/jc;] adrp x16/x17, page; add x16/x17, x16/x17, #off; br x16/x17`
  uint64_t pc = entry;
  uint32_t w0 = 0;
  if (!read_view_u32(view, pc, w0)) return std::nullopt;
  if (w0 == 0xD503245FU || w0 == 0xD50324DFU) {
    pc += 4;
    if (!read_view_u32(view, pc, w0)) return std::nullopt;
  }

  uint32_t rd = 0;
  auto page = decode_adrp_page(w0, pc, rd);
  if (!page || (rd != 16U && rd != 17U)) return std::nullopt;

  uint32_t w1 = 0, w2 = 0;
  if (!read_view_u32(view, pc + 4, w1) || !read_view_u32(view, pc + 8, w2)) return std::nullopt;
  const uint32_t expect_add = 0x91000000U | (rd << 5) | rd;
  const uint32_t expect_br = 0xD61F0000U | (rd << 5);
  if ((w1 & 0xFFC003FFU) == expect_add && w2 == expect_br) {
    const uint64_t off = static_cast<uint64_t>((w1 >> 10) & 0xFFFU);
    const uint64_t dst = *page + off;
    if (dst != entry && (dst & 3ULL) == 0ULL && is_exec_addr(view, dst) &&
        !is_aarch64_plt0_stub(view, dst)) {
      return dst;
    }
  }
  return std::nullopt;
}

} // namespace

bool call_target_is_thumb(BinaryView* view, Architecture* caller_arch, uint64_t caller_addr,
                          uint64_t target) {
  if (!view || !caller_arch) return false;
  if ((target & 1ULL) != 0ULL) return true;
  const bool caller_thumb = is_thumb_arch_name(caller_arch->GetName());

  if (caller_thumb) {
    uint16_t h0 = 0, h1 = 0;
    if (read_view_u16(view, caller_addr, h0) && read_view_u16(view, caller_addr + 2, h1)) {
      if ((h0 & 0xF800U) == 0xF000U && (h1 & 0xD001U) == 0xC000U) {
        return false; // BLX switches to ARM
      }
    }
    return true;
  }

  uint32_t w = 0;
  if (read_view_u32(view, caller_addr, w)) {
    if ((w & 0xFE000000U) == 0xFA000000U) return true; // ARM BLX imm
  }
  return false;
}

std::optional<uint8_t> match_call_via(BinaryView* view, uint64_t target, bool target_thumb,
                                      const LoaderContext* cached_ctx) {
  if (!view) return std::nullopt;
  const uint64_t addr = target & ~1ULL;

  if (cached_ctx) {
    for (const auto& [cv_addr, reg] : cached_ctx->call_via) {
      if (cv_addr == addr) return reg;
    }
  } else if (auto ctx = load_loader_context(view)) {
    for (const auto& [cv_addr, reg] : ctx->call_via) {
      if (cv_addr == addr) return reg;
    }
  }

  if (target_thumb) {
    uint16_t hw = 0;
    if (!read_view_u16(view, addr, hw)) return std::nullopt;
    if ((hw & 0xFF87U) == 0x4700U) {
      const uint8_t reg = static_cast<uint8_t>((hw >> 3) & 0xFU);
      if (reg <= 12U) return reg;
    }
    return std::nullopt;
  }

  if ((addr & 3ULL) != 0ULL) return std::nullopt;
  uint32_t w = 0;
  if (!read_view_u32(view, addr, w)) return std::nullopt;
  if ((w & 0xFFFFFFF0U) == 0xE12FFF10U) {
    const uint8_t reg = static_cast<uint8_t>(w & 0xFU);
    if (reg <= 12U) return reg;
  }
  return std::nullopt;
}

std::optional<DecodedPltStub> decode_aarch64_plt_stub_bytes(const uint8_t* code, size_t avail, uint64_t entry) {
  if (!code || (entry & 3ULL) != 0ULL || avail < 12) return std::nullopt;
  size_t off = 0;
  uint32_t w0 = rd_u32_le(code);

  // Optional `bti c` (0xD503245F) / `bti jc` (0xD50324DF) landing pad.
  if (w0 == 0xD503245FU || w0 == 0xD50324DFU) {
    off += 4;
    if (avail < off + 12) return std::nullopt;
    w0 = rd_u32_le(code + off);
  }

  uint32_t rn = 0;
  auto page = decode_adrp_page(w0, entry + off, rn);
  if (!page || (rn != 16U && rn != 17U)) return std::nullopt;

  const uint32_t w1 = rd_u32_le(code + off + 4);
  const uint32_t w2 = rd_u32_le(code + off + 8);
  // `ldr Xt, [Xn, #uimm12*8]`: 0xF9400000 | (imm12 << 10) | (rn << 5) | rt
  if ((w1 & 0xFFC003E0U) != (0xF9400000U | (rn << 5))) return std::nullopt;
  const uint32_t rt = w1 & 0x1FU;
  if (rt != 16U && rt != 17U) return std::nullopt;
  const uint64_t got_off = static_cast<uint64_t>((w1 >> 10) & 0xFFFU) << 3;
  const uint32_t expect_br = 0xD61F0000U | (rt << 5);

  if (w2 == expect_br) {
    return DecodedPltStub{*page + got_off, off + 12};
  }
  // 4-instruction classic PLT: `add Xn, Xn, #got_off; br Xt`
  const uint32_t expect_add = 0x91000000U | (rn << 5) | rn;
  if (avail >= off + 16 && (w2 & 0xFFC003FFU) == expect_add) {
    const uint64_t add_off = static_cast<uint64_t>((w2 >> 10) & 0xFFFU);
    const uint32_t w3 = rd_u32_le(code + off + 12);
    if (add_off == got_off && w3 == expect_br) {
      return DecodedPltStub{*page + got_off, off + 16};
    }
  }
  return std::nullopt;
}

std::optional<DecodedPltStub> decode_aarch64_plt_stub(BinaryView* view, uint64_t entry) {
  if (!view || (entry & 3ULL) != 0ULL) return std::nullopt;
  uint8_t buf[20]{};
  const size_t got = view->Read(buf, entry, sizeof(buf));
  return decode_aarch64_plt_stub_bytes(buf, got, entry);
}

std::optional<DecodedPltStub> decode_arm32_plt_stub_bytes(const uint8_t* code, size_t avail, uint64_t entry) {
  if (!code || (entry & 3ULL) != 0ULL || avail < 12) return std::nullopt;
  const uint32_t w0 = rd_u32_le(code);
  const uint32_t w1 = rd_u32_le(code + 4);
  const uint32_t w2 = rd_u32_le(code + 8);

  // Pattern 1: `add ip, pc, #hi ; add ip, ip, #mid ; ldr pc, [ip, #±lo]!`
  int64_t d0 = 0, d1 = 0;
  if (decode_arm_add_sub_imm(w0, 12U, 15U, d0) && decode_arm_add_sub_imm(w1, 12U, 12U, d1) &&
      (w2 & 0xFF5FF000U) == 0xE51CF000U) {
    const int64_t u_sign = ((w2 >> 23) & 1U) ? 1 : -1;
    const uint64_t got_addr =
        static_cast<uint32_t>(static_cast<int64_t>(entry + 8ULL) + d0 + d1 + u_sign * static_cast<int64_t>(w2 & 0xFFFU));
    return DecodedPltStub{got_addr, 12};
  }

  // Pattern 2: `ldr ip, [pc, #4] ; add ip, pc, ip ; ldr pc, [ip] ; .word got_rel`
  if (avail >= 16 && w0 == 0xE59FC004U && w1 == 0xE08FC00CU && w2 == 0xE59CF000U) {
    const uint32_t rel = rd_u32_le(code + 12);
    const uint64_t got_addr = static_cast<uint32_t>(entry + 12U) + rel;
    return DecodedPltStub{got_addr, 16};
  }
  return std::nullopt;
}

std::optional<DecodedPltStub> decode_arm32_plt_stub(BinaryView* view, uint64_t entry) {
  if (!view || (entry & 3ULL) != 0ULL) return std::nullopt;
  uint8_t buf[16]{};
  const size_t got = view->Read(buf, entry, sizeof(buf));
  return decode_arm32_plt_stub_bytes(buf, got, entry);
}

bool has_user_override(BinaryView* view, uint64_t target_addr) {
  if (!view) return false;
  if (auto sym = view->GetSymbolByAddress(target_addr); sym && !sym->IsAutoDefined()) {
    return true;
  }
  for (const auto& fn : view->GetAnalysisFunctionsForAddress(target_addr)) {
    if (!fn) continue;
    if (fn->HasUserType()) return true;
    if (fn->CanReturn().GetConfidence() == BN_FULL_CONFIDENCE) return true;
  }
  return false;
}

std::optional<ResolvedVeneer> resolve_veneer(BinaryView* view, uint64_t entry, bool entry_thumb,
                                             bool is_armv4t, bool respect_user_overrides) {
  if (!view) return std::nullopt;
  const uint64_t entry_addr = entry & ~1ULL;
  uint64_t cur = entry_addr;
  bool cur_thumb = entry_thumb;
  bool resolved_any = false;
  uint64_t seen_addr[4] = {entry_addr, 0, 0, 0};
  bool seen_thumb[4] = {entry_thumb, false, false, false};
  size_t seen_count = 1;

  for (int hop = 0; hop < 3; ++hop) {
    if (respect_user_overrides && has_user_override(view, cur)) break;
    auto next = cur_thumb ? resolve_thumb_step(view, cur, is_armv4t)
                          : resolve_arm_step(view, cur, is_armv4t);
    if (!next) break;
    for (size_t s = 0; s < seen_count; ++s) {
      if (next->target == seen_addr[s] && next->target_thumb == seen_thumb[s]) return std::nullopt;
    }
    cur = next->target;
    cur_thumb = next->target_thumb;
    seen_addr[seen_count] = cur;
    seen_thumb[seen_count] = cur_thumb;
    ++seen_count;
    resolved_any = true;
  }

  if (!resolved_any) return std::nullopt;
  return ResolvedVeneer{cur, cur_thumb};
}

std::optional<uint64_t> resolve_aarch64_plt_veneer(BinaryView* view, uint64_t entry,
                                                   bool respect_user_overrides) {
  if (!view || (entry & 3ULL) != 0ULL) return std::nullopt;
  uint64_t cur = entry;
  bool resolved_any = false;

  // Follow up to 2 hops (e.g., LLD range-extension thunk -> local/cross-NSO PLT -> executable target).
  for (int hop = 0; hop < 2; ++hop) {
    if (respect_user_overrides && has_user_override(view, cur)) break;
    auto next = resolve_aarch64_step(view, cur);
    if (!next) break;
    if (*next == cur) return std::nullopt;
    cur = *next;
    resolved_any = true;
  }

  if (!resolved_any || cur == entry) return std::nullopt;
  return cur;
}

} // namespace armgame::analysis

#include "analysis/veneers.hpp"

#include "analysis/metadata.hpp"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) {
  uint8_t b[2];
  if (view->Read(b, addr, 2) != 2) return false;
  out = rd_u16_le(b);
  return true;
}

bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) {
  uint8_t b[4];
  if (view->Read(b, addr, 4) != 4) return false;
  out = rd_u32_le(b);
  return true;
}

bool read_u64(BinaryView* view, uint64_t addr, uint64_t& out) {
  uint8_t b[8];
  if (view->Read(b, addr, 8) != 8) return false;
  out = rd_u64_le(b);
  return true;
}

bool is_exec_addr(BinaryView* view, uint64_t addr) {
  auto seg = view->GetSegmentAt(addr);
  return seg && (seg->GetFlags() & SegmentExecutable) != 0;
}

bool is_external_addr(BinaryView* view, uint64_t addr) {
  for (const auto& sec : view->GetSectionsAt(addr)) {
    if (sec && sec->GetSemantics() == ExternalSectionSemantics) return true;
  }
  if (auto sym = view->GetSymbolByAddress(addr)) {
    const auto st = sym->GetType();
    if (st == ExternalSymbol || st == ImportedFunctionSymbol || st == ImportAddressSymbol) return true;
  }
  return false;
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

std::optional<ResolvedVeneer> resolve_arm_step(BinaryView* view, uint64_t addr, bool is_armv4t) {
  if ((addr & 3ULL) != 0ULL) return std::nullopt;
  uint32_t w0 = 0;
  if (!read_u32(view, addr, w0)) return std::nullopt;

  // 1. ldr ip, [pc, #0] ; bx ip ; .word target
  if (w0 == 0xE59FC000U) {
    uint32_t w1 = 0, lit = 0;
    if (read_u32(view, addr + 4, w1) && w1 == 0xE12FFF1CU && read_u32(view, addr + 8, lit)) {
      const uint64_t dst = lit & ~1ULL;
      if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, (lit & 1U) != 0U};
    }
  }

  // 2. ldr ip, [pc, #4] ; add ip, pc, ip ; bx ip ; .word rel_offset (PIC long veneer)
  //    or ARM ELF PLT: ldr ip, [pc, #4] ; add ip, pc, ip ; ldr pc, [ip] ; .word got_rel
  if (w0 == 0xE59FC004U) {
    uint32_t w1 = 0, w2 = 0, rel = 0;
    if (read_u32(view, addr + 4, w1) && w1 == 0xE08FC00CU && read_u32(view, addr + 8, w2) &&
        read_u32(view, addr + 12, rel)) {
      const uint32_t raw = static_cast<uint32_t>(addr + 12U) + rel;
      if (w2 == 0xE12FFF1CU) {
        const uint64_t dst = raw & ~1ULL;
        if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
      } else if (w2 == 0xE59CF000U) { // ldr pc, [ip]
        uint32_t slot = 0;
        if (read_u32(view, raw, slot)) {
          const uint64_t dst = slot & ~1ULL;
          const bool dst_thumb = !is_armv4t && ((slot & 1U) != 0U);
          if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, dst_thumb};
        }
      }
    }
  }

  // 3. ldr pc, [pc, #-4] ; .word target
  if (w0 == 0xE51FF004U) {
    uint32_t lit = 0;
    if (read_u32(view, addr + 4, lit)) {
      const uint64_t dst = lit & ~1ULL;
      const bool dst_thumb = !is_armv4t && ((lit & 1U) != 0U);
      if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, dst_thumb};
    }
  }

  // 4. ARMCC short/medium PIC ARM->Thumb veneers & ARM EABI PLT stubs:
  //    a) add/sub ip, pc, #imm ; bx ip                      (e.g. CTR SDK `add ip, pc, #1; bx ip`)
  //    b) add/sub ip, pc, #hi ; add/sub ip, ip, #lo ; bx ip
  //    c) add ip, pc, #hi ; add ip, ip, #mid ; ldr pc, [ip, #±lo]!  (ARM EABI PLT)
  int64_t d0 = 0;
  if (decode_arm_add_sub_imm(w0, 12U, 15U, d0)) {
    uint32_t w1 = 0;
    if (read_u32(view, addr + 4, w1)) {
      if (w1 == 0xE12FFF1CU) { // bx ip
        const uint32_t raw = static_cast<uint32_t>(static_cast<int64_t>(addr + 8ULL) + d0);
        const uint64_t dst = raw & ~1ULL;
        if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
      }
      int64_t d1 = 0;
      uint32_t w2 = 0;
      if (decode_arm_add_sub_imm(w1, 12U, 12U, d1) && read_u32(view, addr + 8, w2)) {
        const int64_t base = static_cast<int64_t>(addr + 8ULL) + d0 + d1;
        if (w2 == 0xE12FFF1CU) { // bx ip
          const uint32_t raw = static_cast<uint32_t>(base);
          const uint64_t dst = raw & ~1ULL;
          if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
        }
        // ldr pc, [ip, #±imm12]{!} : 0xE59CFxxx / 0xE5BCFxxx / 0xE51CFxxx / 0xE53CFxxx
        if ((w2 & 0xFF5FF000U) == 0xE51CF000U) {
          const int64_t u_sign = ((w2 >> 23) & 1U) ? 1 : -1;
          const uint64_t got_addr = static_cast<uint32_t>(base + u_sign * static_cast<int64_t>(w2 & 0xFFFU));
          uint32_t slot = 0;
          if (read_u32(view, got_addr, slot)) {
            const uint64_t dst = slot & ~1ULL;
            const bool dst_thumb = !is_armv4t && ((slot & 1U) != 0U);
            if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, dst_thumb};
          }
        }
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
  if (!read_u32(view, arm_addr, w)) return std::nullopt;
  // Unconditional ARM `b target` (`0xEAxxxxxx`) directly after Thumb `bx pc`.
  if ((w & 0xFF000000U) == 0xEA000000U) {
    const int64_t off = static_cast<int64_t>(sext24(w)) * 4;
    const uint64_t dst = static_cast<uint64_t>(static_cast<int64_t>(arm_addr) + 8 + off);
    if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, false};
  }
  return std::nullopt;
}

std::optional<ResolvedVeneer> resolve_thumb_step(BinaryView* view, uint64_t addr, bool is_armv4t) {
  if ((addr & 1ULL) != 0ULL) return std::nullopt;
  uint16_t h0 = 0;
  if (!read_u16(view, addr, h0)) return std::nullopt;

  // 1. Thumb->ARM `bx pc` (`0x4778`): jumps to Align(addr + 4, 4).
  //    When addr % 4 == 0, the 2-byte padding halfword at addr + 2 is never executed.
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
      if (read_u16(view, addr + 2, h1) && read_u16(view, addr + 4, h2) &&
          read_u16(view, addr + 6, h3) && read_u16(view, addr + 8, h4)) {
        if ((h1 & 0xFF00U) == static_cast<uint16_t>(0x4800U | (n << 8)) &&
            h2 == static_cast<uint16_t>(0x4684U | (n << 3)) &&
            h3 == static_cast<uint16_t>(0xBC00U | mask) && h4 == 0x4760U) {
          const uint64_t lit_addr = (((addr + 2ULL) + 4ULL) & ~3ULL) + static_cast<uint64_t>(h1 & 0xFFU) * 4ULL;
          uint32_t lit = 0;
          if (read_u32(view, lit_addr, lit)) {
            const uint64_t dst = lit & ~1ULL;
            if (is_exec_addr(view, dst) || is_external_addr(view, dst)) return ResolvedVeneer{dst, (lit & 1U) != 0U};
          }
        }
      }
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
    if (read_u16(view, caller_addr, h0) && read_u16(view, caller_addr + 2, h1)) {
      if ((h0 & 0xF800U) == 0xF000U && (h1 & 0xD001U) == 0xC000U) {
        return false; // BLX switches to ARM
      }
    }
    return true;
  }

  uint32_t w = 0;
  if (read_u32(view, caller_addr, w)) {
    if ((w & 0xFE000000U) == 0xFA000000U) return true; // ARM BLX imm
  }
  return false;
}

std::optional<uint8_t> match_call_via(BinaryView* view, uint64_t target, bool target_thumb) {
  if (!view) return std::nullopt;
  const uint64_t addr = target & ~1ULL;

  if (auto ctx = load_loader_context(view)) {
    for (const auto& [cv_addr, reg] : ctx->call_via) {
      if (cv_addr == addr) return reg;
    }
  }

  if (target_thumb) {
    uint16_t hw = 0;
    if (!read_u16(view, addr, hw)) return std::nullopt;
    if ((hw & 0xFF87U) == 0x4700U) {
      const uint8_t reg = static_cast<uint8_t>((hw >> 3) & 0xFU);
      if (reg <= 12U) return reg;
    }
    return std::nullopt;
  }

  if ((addr & 3ULL) != 0ULL) return std::nullopt;
  uint32_t w = 0;
  if (!read_u32(view, addr, w)) return std::nullopt;
  if ((w & 0xFFFFFFF0U) == 0xE12FFF10U) {
    const uint8_t reg = static_cast<uint8_t>(w & 0xFU);
    if (reg <= 12U) return reg;
  }
  return std::nullopt;
}

std::optional<ResolvedVeneer> resolve_veneer(BinaryView* view, uint64_t entry, bool entry_thumb,
                                             bool is_armv4t) {
  if (!view) return std::nullopt;
  uint64_t cur = entry & ~1ULL;
  bool cur_thumb = entry_thumb;
  bool resolved_any = false;

  for (int hop = 0; hop < 3; ++hop) {
    auto next = cur_thumb ? resolve_thumb_step(view, cur, is_armv4t)
                          : resolve_arm_step(view, cur, is_armv4t);
    if (!next) break;
    if (next->target == cur && next->target_thumb == cur_thumb) return std::nullopt;
    cur = next->target;
    cur_thumb = next->target_thumb;
    resolved_any = true;
  }

  if (!resolved_any) return std::nullopt;
  return ResolvedVeneer{cur, cur_thumb};
}

std::optional<uint64_t> resolve_aarch64_plt_veneer(BinaryView* view, uint64_t entry) {
  if (!view || (entry & 3ULL) != 0ULL) return std::nullopt;
  uint64_t pc = entry;
  uint32_t w0 = 0;
  if (!read_u32(view, pc, w0)) return std::nullopt;

  // Optional `bti c` (0xD503245F) / `bti jc` (0xD50324DF) landing pad on modern Switch SDKs.
  // Crucially, `adrp` executes at `pc = entry + 4`, NOT `entry`!
  if (w0 == 0xD503245FU || w0 == 0xD50324DFU) {
    pc += 4;
    if (!read_u32(view, pc, w0)) return std::nullopt;
  }

  // First instruction must be `adrp x16, page`.
  if ((w0 & 0x9F00001FU) != 0x90000010U) return std::nullopt;
  const uint64_t imm21 =
      (static_cast<uint64_t>((w0 >> 5) & 0x7FFFFU) << 2) | static_cast<uint64_t>((w0 >> 29) & 0x3U);
  const int64_t simm = (imm21 & 0x100000ULL) ? static_cast<int64_t>(imm21 | ~0x1FFFFFULL)
                                             : static_cast<int64_t>(imm21);
  const uint64_t page = (pc & ~0xFFFULL) + static_cast<uint64_t>(simm << 12);

  uint32_t w1 = 0, w2 = 0;
  if (!read_u32(view, pc + 4, w1) || !read_u32(view, pc + 8, w2)) return std::nullopt;

  // Case A: LLD AArch64 range-extension thunk: `[bti c ;] adrp x16, page ; add x16, x16, #off ; br x16`
  if ((w1 & 0xFFC003FFU) == 0x91000210U && w2 == 0xD61F0200U) {
    const uint64_t off = static_cast<uint64_t>((w1 >> 10) & 0xFFFU);
    const uint64_t dst = page + off;
    if (dst != entry && (dst & 3ULL) == 0ULL && (is_exec_addr(view, dst) || is_external_addr(view, dst))) {
      return dst;
    }
    return std::nullopt;
  }

  // Case B: PLT stub: `[bti c ;] adrp x16, page ; ldr x17, [x16, #off] ; [add x16, x16, #off ;] br x17`
  if ((w1 & 0xFFC003FFU) != 0xF9400211U) return std::nullopt;
  const uint64_t got_off = static_cast<uint64_t>((w1 >> 10) & 0xFFFU) << 3;
  if (w2 == 0xD61F0220U) {
    // 3-instruction `-z now` PLT stub (no `add x16`).
  } else if ((w2 & 0xFFC003FFU) == 0x91000210U) {
    uint32_t w3 = 0;
    if (!read_u32(view, pc + 12, w3) || w3 != 0xD61F0220U) return std::nullopt;
    const uint64_t add_off = static_cast<uint64_t>((w2 >> 10) & 0xFFFU);
    if (add_off != got_off) return std::nullopt;
  } else {
    return std::nullopt;
  }

  uint64_t dst = 0;
  if (!read_u64(view, page + got_off, dst)) return std::nullopt;
  if (dst == entry || (dst & 3ULL) != 0ULL) return std::nullopt;
  if (!is_exec_addr(view, dst) && !is_external_addr(view, dst)) return std::nullopt;
  return dst;
}

} // namespace armgame::analysis

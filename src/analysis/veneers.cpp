#include "analysis/veneers.hpp"

#include "analysis/metadata.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) {
  uint8_t b[2];
  if (view->Read(b, addr, 2) != 2) return false;
  out = static_cast<uint16_t>(b[0] | (static_cast<uint16_t>(b[1]) << 8));
  return true;
}

bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) {
  uint8_t b[4];
  if (view->Read(b, addr, 4) != 4) return false;
  out = static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
        (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24);
  return true;
}

bool read_u64(BinaryView* view, uint64_t addr, uint64_t& out) {
  uint8_t b[8];
  if (view->Read(b, addr, 8) != 8) return false;
  out = static_cast<uint64_t>(b[0]) | (static_cast<uint64_t>(b[1]) << 8) |
        (static_cast<uint64_t>(b[2]) << 16) | (static_cast<uint64_t>(b[3]) << 24) |
        (static_cast<uint64_t>(b[4]) << 32) | (static_cast<uint64_t>(b[5]) << 40) |
        (static_cast<uint64_t>(b[6]) << 48) | (static_cast<uint64_t>(b[7]) << 56);
  return true;
}

bool is_exec_addr(BinaryView* view, uint64_t addr) {
  auto seg = view->GetSegmentAt(addr);
  return seg && (seg->GetFlags() & SegmentExecutable) != 0;
}

int32_t sext24(uint32_t v) {
  v &= 0x00FFFFFFU;
  if (v & 0x00800000U) v |= 0xFF000000U;
  return static_cast<int32_t>(v);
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
      if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (lit & 1U) != 0U};
    }
  }

  // 2. ldr ip, [pc, #4] ; add ip, pc, ip ; bx ip ; .word rel_offset (PIC long veneer)
  if (w0 == 0xE59FC004U) {
    uint32_t w1 = 0, w2 = 0, rel = 0;
    if (read_u32(view, addr + 4, w1) && w1 == 0xE08FC00CU && read_u32(view, addr + 8, w2) &&
        w2 == 0xE12FFF1CU && read_u32(view, addr + 12, rel)) {
      // `add ip, pc, ip` at addr+4 reads pc = addr + 12.
      const uint32_t raw = static_cast<uint32_t>(addr + 12U) + rel;
      const uint64_t dst = raw & ~1ULL;
      if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (raw & 1U) != 0U};
    }
  }

  // 3. ldr pc, [pc, #-4] ; .word target
  if (w0 == 0xE51FF004U) {
    uint32_t lit = 0;
    if (read_u32(view, addr + 4, lit)) {
      const uint64_t dst = lit & ~1ULL;
      // On ARMv4T, ldr pc does not interwork (always stays ARM).
      const bool dst_thumb = !is_armv4t && ((lit & 1U) != 0U);
      if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, dst_thumb};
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

  // 1. Thumb->ARM `bx pc` (`0x4778`):
  //    Target PC is Align(addr + 4, 4). If addr % 4 == 0, expect `nop` (`0x46C0` or `0x0000`)
  //    at addr + 2 and ARM branch at addr + 4. If addr % 4 == 2, ARM branch is at addr + 4?
  //    Wait: ARM manual `bx pc` in Thumb reads PC = addr + 4, and for `bx` bit[1:0] = 00 ->
  //    Actually in Thumb `bx pc` reads PC = (addr + 4) & ~2 (on ARMv4T/v5T/v6, `bx pc`
  //    transitions to ARM at `Align(addr + 4, 4)`):
  //      addr % 4 == 0 => Align(addr + 4, 4) == addr + 4 (2-byte nop at addr + 2).
  //      addr % 4 == 2 => Align(addr + 4, 4) == addr + 2 (Wait: (addr+4)&~3 = addr+2! Let's check:
  //        0x1002 + 4 = 0x1006, 0x1006 & ~3 = 0x1004 = addr + 2! No nop needed!).
  if (h0 == 0x4778U) {
    const uint64_t arm_pc = (addr + 4ULL) & ~3ULL;
    if (arm_pc == addr + 4ULL) {
      uint16_t pad = 0;
      if (!read_u16(view, addr + 2, pad)) return std::nullopt;
      if (pad != 0x46C0U && pad != 0x0000U && pad != 0xBF00U) return std::nullopt;
    }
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
            if (is_exec_addr(view, dst)) return ResolvedVeneer{dst, (lit & 1U) != 0U};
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
      // Thumb 32-bit BLX imm: first halfword 11110..., second halfword 11101... (bit 12 == 0)
      if ((h0 & 0xF800U) == 0xF000U && (h1 & 0xD001U) == 0xC000U) {
        return false; // BLX switches to ARM
      }
    }
    return true;
  }

  uint32_t w = 0;
  if (read_u32(view, caller_addr, w)) {
    // ARM BLX imm: 1111 101H imm24
    if ((w & 0xFE000000U) == 0xFA000000U) return true;
  }
  return false;
}

std::optional<uint8_t> match_call_via(BinaryView* view, uint64_t target, bool target_thumb) {
  if (!view) return std::nullopt;
  const uint64_t addr = target & ~1ULL;

  // Check loader-supplied explicit call_via map first if present.
  if (auto ctx = load_loader_context(view)) {
    for (const auto& [cv_addr, reg] : ctx->call_via) {
      if (cv_addr == addr) return reg;
    }
  }

  if (target_thumb) {
    uint16_t hw = 0;
    if (!read_u16(view, addr, hw)) return std::nullopt;
    // Thumb `bx rN`: 0100 0111 0 Rm[3:0] 000  (exclude r13/sp, r14/lr, r15/pc!)
    if ((hw & 0xFF87U) == 0x4700U) {
      const uint8_t reg = static_cast<uint8_t>((hw >> 3) & 0xFU);
      if (reg <= 12U) return reg;
    }
    return std::nullopt;
  }

  if ((addr & 3ULL) != 0ULL) return std::nullopt;
  uint32_t w = 0;
  if (!read_u32(view, addr, w)) return std::nullopt;
  // ARM `bx rN` (unconditional): 0xE12FFF10 | rN (rN <= 12)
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
  uint32_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
  if (!read_u32(view, entry, w0) || !read_u32(view, entry + 4, w1) ||
      !read_u32(view, entry + 8, w2) || !read_u32(view, entry + 12, w3)) {
    return std::nullopt;
  }
  // adrp x16, page ; ldr x17, [x16, #off] ; add x16, x16, #off ; br x17
  if ((w0 & 0x9F00001FU) != 0x90000010U) return std::nullopt;
  if ((w1 & 0xFFC003FFU) != 0xF9400211U) return std::nullopt;
  if ((w2 & 0xFFC003FFU) != 0x91000210U) return std::nullopt;
  if (w3 != 0xD61F0220U) return std::nullopt;

  const uint64_t imm21 =
      (static_cast<uint64_t>((w0 >> 5) & 0x7FFFFU) << 2) | static_cast<uint64_t>((w0 >> 29) & 0x3U);
  const int64_t simm = (imm21 & 0x100000ULL) ? static_cast<int64_t>(imm21 | ~0x1FFFFFULL)
                                             : static_cast<int64_t>(imm21);
  const uint64_t page = (entry & ~0xFFFULL) + static_cast<uint64_t>(simm << 12);
  const uint64_t got_off = static_cast<uint64_t>((w1 >> 10) & 0xFFFU) << 3;
  const uint64_t add_off = static_cast<uint64_t>((w2 >> 10) & 0xFFFU);
  if (add_off != got_off) return std::nullopt;

  uint64_t dst = 0;
  if (!read_u64(view, page + got_off, dst)) return std::nullopt;
  if (dst == entry || (dst & 3ULL) != 0ULL || !is_exec_addr(view, dst)) return std::nullopt;
  return dst;
}

} // namespace armgame::analysis

#include "analysis/switch_helpers.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <mutex>
#include <set>
#include <string>

#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

inline uint16_t rd16(const uint8_t* p) { return rd_u16_le(p); }
inline uint32_t rd32(const uint8_t* p) { return rd_u32_le(p); }
inline bool read_u8(BinaryView* view, uint64_t addr, uint8_t& out) { return view->Read(&out, addr, 1) == 1; }
inline bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) { return read_view_u16(view, addr, out); }
inline bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) { return read_view_u32(view, addr, out); }

std::optional<SwitchHelperKind> match_helper_symbol_name(const std::string& name) {
  if (name == "__ARM_common_switch8" || name == "__ARM_switch8") return SwitchHelperKind::ArmccSwitch8;
  if (name == "__ARM_common_switch16" || name == "__ARM_switch16") return SwitchHelperKind::ArmccSwitch16;
  if (name == "__ARM_common_switch32" || name == "__ARM_switch32") return SwitchHelperKind::ArmccSwitch32;
  if (name == "__gnu_thumb1_case_uqi") return SwitchHelperKind::GccThumb1Uqi;
  if (name == "__gnu_thumb1_case_sqi") return SwitchHelperKind::GccThumb1Sqi;
  if (name == "__gnu_thumb1_case_uhi") return SwitchHelperKind::GccThumb1Uhi;
  if (name == "__gnu_thumb1_case_shi") return SwitchHelperKind::GccThumb1Shi;
  if (name == "__gnu_thumb1_case_si") return SwitchHelperKind::GccThumb1Si;
  return std::nullopt;
}

// Structural matcher for GCC lib1funcs.S Thumb-1 switch helpers at `buf[0..avail)`.
std::optional<SwitchHelperInfo> match_gcc_thumb1_helper(const uint8_t* buf, size_t avail, uint64_t addr) {
  if (avail < 16) return std::nullopt;
  const uint16_t h0 = rd16(buf + 0);
  const uint16_t h1 = rd16(buf + 2);
  // Canonical prefix: `push {r1}` (0xB402) or `push {r0, r1}` (0xB403), then `mov r1, lr` (0x4671)
  if ((h0 != 0xB402U && h0 != 0xB403U) || h1 != 0x4671U) return std::nullopt;

  // Scan up to 12 halfwords for the indexed load + `bx lr` (0x4770).
  const size_t max_hw = std::min<size_t>(avail / 2, 13);
  std::optional<SwitchHelperKind> kind;
  bool saw_lr_update = false;
  bool saw_pop = false;
  const uint16_t expected_pop = (h0 == 0xB402U) ? 0xBC02U : 0xBC03U;

  for (size_t i = 2; i < max_hw; ++i) {
    const uint16_t hw = rd16(buf + i * 2);
    if (hw == 0x5C09U) kind = SwitchHelperKind::GccThumb1Uqi; // ldrb r1, [r1, r0]
    else if (hw == 0x5609U) kind = SwitchHelperKind::GccThumb1Sqi; // ldrsb r1, [r1, r0]
    else if (hw == 0x5A09U) kind = SwitchHelperKind::GccThumb1Uhi; // ldrh r1, [r1, r0]
    else if (hw == 0x5E09U) kind = SwitchHelperKind::GccThumb1Shi; // ldrsh r1, [r1, r0]
    else if (hw == 0x5808U || hw == 0x5809U) kind = SwitchHelperKind::GccThumb1Si; // ldr r0/r1, [r1, r0]
    else if (hw == 0x448EU || hw == 0x4486U || hw == 0x4686U || hw == 0x468EU) saw_lr_update = true;
    else if (hw == expected_pop) saw_pop = true;
    else if (hw == 0x4770U || hw == 0x46F7U) { // bx lr OR mov pc, lr (GCC __gnu_thumb1_case_si / non-interwork)
      if (kind && saw_lr_update && saw_pop) {
        return SwitchHelperInfo{addr, *kind, 0};
      }
      return std::nullopt;
    }
  }
  return std::nullopt;
}

// Structural matcher for ARMCC/RVCT Thumb-1 `__ARM_common_switch8/16/32` at `buf[0..avail)`.
std::optional<SwitchHelperInfo> match_armcc_thumb_helper(const uint8_t* buf, size_t avail, uint64_t addr) {
  if (avail < 16) return std::nullopt;
  const uint16_t h0 = rd16(buf + 0);
  size_t pos = 0;
  bool has_push = false;
  if ((h0 & 0xFF00U) == 0xB400U) { // push {rlist}
    has_push = true;
    pos = 1;
  }
  if ((pos + 1) * 2 > avail) return std::nullopt;
  const uint16_t mv = rd16(buf + pos * 2);
  // `mov rT, lr`: 0100 0110 0 1110 Rd[2:0] => 0x4670 .. 0x4677
  if ((mv & 0xFFF8U) != 0x4670U) return std::nullopt;
  // Exclude GCC prefix already matched above.
  if (has_push && (h0 == 0xB402U || h0 == 0xB403U) && mv == 0x4671U) {
    if (match_gcc_thumb1_helper(buf, avail, addr)) return std::nullopt;
  }

  const uint8_t tbl_reg = static_cast<uint8_t>(mv & 7U);
  const size_t max_hw = std::min<size_t>(avail / 2, 18);
  bool saw_clear_t = false;
  bool saw_count_load = false;
  bool saw_cmp = false;
  bool saw_idx_load = false;
  bool saw_lr_add = false;
  uint8_t idx_reg = 0;
  SwitchHelperKind kind = SwitchHelperKind::ArmccSwitch8;

  for (size_t i = pos + 1; i < max_hw; ++i) {
    const uint16_t hw = rd16(buf + i * 2);
    // Clear bit 0 of tbl_reg: `subs rT, #1` (0x3801 | (tbl_reg<<8)) or `lsrs/lsls`
    if (hw == static_cast<uint16_t>(0x3801U | (tbl_reg << 8)) ||
        hw == static_cast<uint16_t>(0x0840U | (tbl_reg << 3) | tbl_reg)) {
      saw_clear_t = true;
    }
    // Load count from [rT, #0]: ldrb (0x7800), ldrh (0x8800), ldr (0x6800)
    if ((hw & 0xFFF8U) == static_cast<uint16_t>(0x7800U | (tbl_reg << 3))) {
      saw_count_load = true;
      kind = SwitchHelperKind::ArmccSwitch8;
    } else if ((hw & 0xFFF8U) == static_cast<uint16_t>(0x8800U | (tbl_reg << 3))) {
      saw_count_load = true;
      kind = SwitchHelperKind::ArmccSwitch16;
    } else if ((hw & 0xFFF8U) == static_cast<uint16_t>(0x6800U | (tbl_reg << 3))) {
      saw_count_load = true;
      kind = SwitchHelperKind::ArmccSwitch32;
    }
    // Compare index vs count: `cmp rIdx, rCnt` (0x4280..0x42BF)
    if ((hw & 0xFFC0U) == 0x4280U && saw_count_load && !saw_cmp) {
      saw_cmp = true;
      idx_reg = static_cast<uint8_t>(hw & 7U);
    }
    // Indexed load: ldrb [rN, rM] (0x5C00), ldrh [rN, rM] (0x5A00), ldr [rN, rM] (0x5800)
    if ((hw & 0xFE00U) == 0x5C00U || (hw & 0xFE00U) == 0x5A00U || (hw & 0xFE00U) == 0x5800U) {
      saw_idx_load = true;
    }
    // Update lr/pc: `add lr, rK` (0x4486..0x44BE) or `mov lr, rK` (0x4686..0x46BE)
    if ((hw & 0xFF87U) == 0x4486U || (hw & 0xFF87U) == 0x4686U) {
      saw_lr_add = true;
    }
    if (hw == 0x4770U || hw == 0x46F7U) { // bx lr / mov pc, lr
      if (saw_clear_t && saw_count_load && saw_cmp && saw_idx_load && saw_lr_add) {
        return SwitchHelperInfo{addr, kind, idx_reg};
      }
      return std::nullopt;
    }
  }
  return std::nullopt;
}

// Structural matcher for ARM-mode RVCT `__ARM_common_switch8/16/32`.
std::optional<SwitchHelperInfo> match_armcc_arm_helper(const uint8_t* buf, size_t avail, uint64_t addr) {
  if ((addr & 3ULL) != 0ULL || avail < 24) return std::nullopt;
  const uint32_t w0 = rd32(buf);
  // Look for `ldrb r12, [lr, #-1]` (0xE55EC001), `sub r12, lr, #1` (0xE24EC001),
  // `bic r12, lr, #1` (0xE3CEC001), or `bic r12, lr, #3` (0xE3CEC003)
  if (w0 != 0xE55EC001U && w0 != 0xE24EC001U && w0 != 0xE3CEC001U && w0 != 0xE3CEC003U) return std::nullopt;

  bool saw_cmp = false;
  bool saw_clamp = false;
  bool saw_idx_load = false;
  bool saw_add_lr = false;
  uint8_t idx_reg = 0;
  SwitchHelperKind kind = SwitchHelperKind::ArmccSwitch8;

  const size_t max_w = std::min<size_t>(avail / 4, 12);
  for (size_t i = 1; i < max_w; ++i) {
    const uint32_t w = rd32(buf + i * 4);
    if ((w & 0xFFF0FFFFU) == 0xE150000CU) { // cmp rIdx, r12
      saw_cmp = true;
      idx_reg = static_cast<uint8_t>((w >> 16) & 0xFU);
    }
    if ((w & 0xFFFF0FFFU) == 0x21A0000CU || (w & 0x0FF00000U) == 0x07D00000U) {
      saw_clamp = true;
    }
    // ldrb [lr, rIdx] (0x07DEC000)
    if ((w & 0x0FFFF000U) == 0x07DEC000U) {
      saw_idx_load = true;
      kind = SwitchHelperKind::ArmccSwitch8;
    }
    // ldrh / ldrsh r12, [lr/r12, rIdx, lsl #1] (extra load/store: bits[27:25]=000, bit7=1, bit4=1, L=1)
    if ((w & 0x0E10F090U) == 0x0010C090U && (((w >> 5) & 3U) == 1U || ((w >> 5) & 3U) == 3U)) {
      saw_idx_load = true;
      kind = SwitchHelperKind::ArmccSwitch16;
    }
    // ldr r12, [r12/lr, rIdx, lsl #2]
    if ((w & 0x0FF0FFF0U) == 0x0790C100U && (((w >> 16) & 0xFU) == 12U || ((w >> 16) & 0xFU) == 14U)) {
      saw_idx_load = true;
      kind = SwitchHelperKind::ArmccSwitch32;
    }
    // `add lr, lr, r12, lsl #1` (0xE08EE08C) or `add lr, lr, r12` (0xE08EE00C)
    if (w == 0xE08EE08CU || w == 0xE08EE00CU) {
      saw_add_lr = true;
    }
    if (w == 0xE12FFF1EU) { // bx lr
      if (saw_cmp && saw_clamp && saw_idx_load && saw_add_lr && idx_reg <= 7U) {
        return SwitchHelperInfo{addr, kind, idx_reg};
      }
      return std::nullopt;
    }
  }
  return std::nullopt;
}

bool is_valid_thumb_case_target(BinaryView* view, Architecture* thumb_arch, uint64_t target,
                                uint64_t seg_start, uint64_t seg_end) {
  if ((target & 1ULL) != 0ULL) return false;
  if (target < seg_start || target + 2 > seg_end) return false;
  uint8_t buf[4];
  const size_t n = view->Read(buf, target, sizeof(buf));
  if (n < 2) return false;
  InstructionInfo info;
  return thumb_arch->GetInstructionInfo(buf, target, n, info) && info.length >= 2 && info.length <= n;
}

// Extracts upper case count N for GCC `__gnu_thumb1_case_*` by scanning backward for
// `cmp rIdx, #imm8` (or `ldr rK, [pc, #imm]; cmp rIdx, rK`, tracking `mov r0, rS`)
// paired with unsigned range branch (`bhi`/`bcs`/`bls`/`bcc`).
std::optional<size_t> extract_gcc_case_count(BinaryView* view, uint64_t func_start, uint64_t call_addr,
                                             uint8_t idx_reg) {
  if (call_addr < 4 || idx_reg > 7) return std::nullopt;
  const uint64_t scan_lo = std::max<uint64_t>(func_start, (call_addr >= 40) ? (call_addr - 40) : 0);
  std::optional<size_t> cmp_val;
  bool inclusive = true;
  bool saw_branch = false;
  uint8_t tracked_reg = idx_reg;
  std::optional<uint8_t> pending_cmp_reg;

  for (uint64_t a = call_addr - 2; a >= scan_lo; a -= 2) {
    uint16_t hw = 0;
    if (!read_u16(view, a, hw)) break;
    // Skip second halfword of a 32-bit Thumb BL/BLX (`hw_prev` in 0xF000..0xF7FF).
    if (a >= scan_lo + 2) {
      uint16_t prev_hw = 0;
      if (read_u16(view, a - 2, prev_hw) && prev_hw >= 0xF000U && prev_hw <= 0xF7FFU &&
          ((hw & 0xF800U) == 0xF800U || (hw & 0xF801U) == 0xE800U)) {
        a -= 2;
        if (a < scan_lo + 2) break;
        continue;
      }
    }

    const uint16_t op = hw & 0xFF00U;
    // `mov r0, rS` (high-reg form 0x4600) does not affect flags and may be scheduled between cmp and b<cond>.
    if ((hw & 0xFF87U) == static_cast<uint16_t>(0x4600U | tracked_reg)) {
      const uint8_t src = static_cast<uint8_t>((hw >> 3) & 0xFU);
      if (src <= 7U) {
        tracked_reg = src;
        if (a < scan_lo + 2) break;
        continue;
      }
    }
    if (!saw_branch) {
      // Track `adds r0, rS, #0` (0x1C00 | (rS<<3) | r0) before BL.
      if ((hw & 0xFFC7U) == static_cast<uint16_t>(0x1C00U | tracked_reg)) {
        tracked_reg = static_cast<uint8_t>((hw >> 3) & 7U);
      } else if (op == 0xD800U) {
        saw_branch = true;
        inclusive = true;
      } else if (op == 0xD200U) {
        saw_branch = true;
        inclusive = false;
      } else if (op == 0xD900U) {
        saw_branch = true;
        inclusive = true;
      } else if (op == 0xD300U) {
        saw_branch = true;
        inclusive = false;
      }
    } else if (pending_cmp_reg) {
      // Look for `ldr rK, [pc, #imm8*4]` (0x4800 | (rK<<8) | imm8) loading bound > 255.
      if ((hw & 0xFF00U) == static_cast<uint16_t>(0x4800U | (*pending_cmp_reg << 8))) {
        const uint64_t lit_addr = ((a + 4ULL) & ~3ULL) + static_cast<uint64_t>(hw & 0xFFU) * 4ULL;
        uint32_t lit = 0;
        if (read_u32(view, lit_addr, lit) && lit <= 1024U) {
          cmp_val = lit;
          break;
        }
      }
    } else if (op == static_cast<uint16_t>(0x2800U | (tracked_reg << 8))) {
      cmp_val = static_cast<size_t>(hw & 0xFFU);
      break;
    } else if ((hw & 0xFFC7U) == static_cast<uint16_t>(0x4280U | tracked_reg)) {
      // `cmp rTracked, rK` (for N > 255 loaded from literal pool).
      pending_cmp_reg = static_cast<uint8_t>((hw >> 3) & 7U);
    }
    if (a < scan_lo + 2) break;
  }

  if (!cmp_val) return std::nullopt;
  const size_t count = inclusive ? (*cmp_val + 1U) : *cmp_val;
  if (count == 0 || count > 1024) return std::nullopt;
  return count;
}

void run_detect_helpers(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view || !is_armgame_platform(view->GetDefaultPlatform())) return;
  detect_and_store_switch_helpers(view);
}

std::mutex& switch_datavar_mutex() {
  static auto* mu = new std::mutex();
  return *mu;
}

} // namespace

std::vector<SwitchHelperInfo> detect_and_store_switch_helpers(BinaryView* view) {
  if (!view) return {};
  const uint64_t gen = ensure_context_generation(view);

  // Skip rescanning if cache is already fresh for this generation.
  if (auto md = view->QueryMetadata(kSwitchHelpersKey); md && md->IsKeyValueStore()) {
    auto kv = md->GetKeyValueStore();
    auto genIt = kv.find("generation");
    if (genIt != kv.end() && genIt->second && genIt->second->IsUnsignedInteger() &&
        genIt->second->GetUnsignedInteger() == gen) {
      return load_switch_helpers(view);
    }
  }

  std::vector<SwitchHelperInfo> found;
  std::set<uint64_t> seen_addrs;
  auto record = [&](const SwitchHelperInfo& info) {
    const uint64_t a = info.address & ~1ULL;
    if (seen_addrs.insert(a).second) {
      found.push_back({a, info.kind, info.index_reg});
    }
  };

  // 1. Check existing symbols first, inspecting live bytes to recover non-r0 index registers.
  for (const auto& sym : view->GetSymbols()) {
    if (!sym) continue;
    if (auto kind = match_helper_symbol_name(sym->GetShortName())) {
      const uint64_t addr = sym->GetAddress() & ~1ULL;
      uint8_t probe[48];
      uint8_t idx_reg = 0;
      const size_t got = view->Read(probe, addr, sizeof(probe));
      if (got >= 16) {
        if (auto info = match_armcc_thumb_helper(probe, got, addr)) idx_reg = info->index_reg;
        else if (auto info = match_armcc_arm_helper(probe, got, addr)) idx_reg = info->index_reg;
      }
      record({addr, *kind, idx_reg});
    }
  }

  // 2. Structural scan over executable code segments (bounded to <= 32 MB total).
  constexpr size_t kChunkSize = 64 * 1024;
  constexpr size_t kOverlap = 64;
  size_t total_scanned = 0;
  std::vector<uint8_t> chunk;

  for (const auto& seg : view->GetSegments()) {
    if (!seg || (seg->GetFlags() & SegmentExecutable) == 0) continue;
    const uint64_t seg_start = seg->GetStart();
    const uint64_t seg_end = seg->GetEnd();
    if (seg_end <= seg_start) continue;

    // Scan all file-backed executable segments (the 2-byte prefix filter keeps full-ROM scans fast,
    // including single-segment GBA/NDS images).
    const uint64_t backed_end = std::min<uint64_t>(seg_end, seg_start + seg->GetDataLength());
    if (backed_end <= seg_start) continue;

    for (uint64_t off = seg_start; off < backed_end && total_scanned < (32U * 1024U * 1024U);
         off += kChunkSize) {
      const size_t to_read = static_cast<size_t>(std::min<uint64_t>(kChunkSize + kOverlap, backed_end - off));
      chunk.resize(to_read);
      const size_t got = view->Read(chunk.data(), off, to_read);
      if (got < 16) break;
      const size_t scan_limit = std::min<size_t>(got - 16, kChunkSize);
      total_scanned += scan_limit;

      for (size_t i = 0; i <= scan_limit; i += 2) {
        const uint16_t hw = rd16(chunk.data() + i);
        // Fast prefix filter for GCC Thumb-1, ARMCC Thumb-1, and ARMCC ARM-mode helpers.
        if (hw == 0xB402U || hw == 0xB403U) {
          if (auto info = match_gcc_thumb1_helper(chunk.data() + i, got - i, off + i)) {
            record(*info);
            continue;
          }
        }
        if ((hw & 0xFF00U) == 0xB400U || (hw & 0xFFF8U) == 0x4670U) {
          if (auto info = match_armcc_thumb_helper(chunk.data() + i, got - i, off + i)) {
            record(*info);
            continue;
          }
        }
        if (((off + i) & 3ULL) == 0ULL && i + 24 <= got && (hw == 0xC001U || hw == 0xC003U)) {
          if (auto info = match_armcc_arm_helper(chunk.data() + i, got - i, off + i)) {
            record(*info);
            continue;
          }
        }
      }
    }
  }

  store_switch_helpers(view, gen, found);

  // Mark any existing helper functions as non-returning so BN never falls through into tables.
  for (const auto& h : found) {
    for (const auto& fn : view->GetAnalysisFunctionsForAddress(h.address)) {
      if (fn) fn->SetAutoCanReturn(false);
    }
  }

  return load_switch_helpers(view);
}

std::optional<ParsedSwitchTable> parse_switch_table(BinaryView* view, Architecture* thumb_arch,
                                                    const SwitchHelperInfo& helper,
                                                    uint64_t func_start, uint64_t call_addr) {
  if (!view || !thumb_arch) return std::nullopt;
  auto seg = view->GetSegmentAt(call_addr);
  if (!seg || (seg->GetFlags() & SegmentExecutable) == 0) return std::nullopt;
  const uint64_t seg_start = seg->GetStart();
  const uint64_t seg_end = seg->GetEnd();

  ParsedSwitchTable out;
  out.index_reg = helper.index_reg;

  switch (helper.kind) {
    case SwitchHelperKind::ArmccSwitch8: {
      const uint64_t tbl = call_addr + 4;
      uint8_t n = 0;
      if (!read_u8(view, tbl, n) || n == 0 || n > 254) return std::nullopt;
      out.table_addr = tbl;
      out.elem_size = 1;
      out.elem_signed = false;
      out.table_bytes = static_cast<size_t>(n) + 2U;
      out.case_targets.reserve(n);
      for (size_t i = 0; i < n; ++i) {
        uint8_t off = 0;
        if (!read_u8(view, tbl + 1 + i, off)) return std::nullopt;
        const uint64_t target = tbl + static_cast<uint64_t>(off) * 2ULL;
        if (target < tbl + out.table_bytes ||
            !is_valid_thumb_case_target(view, thumb_arch, target, seg_start, seg_end)) {
          return std::nullopt;
        }
        out.case_targets.push_back(target);
      }
      uint8_t def_off = 0;
      if (!read_u8(view, tbl + 1 + n, def_off)) return std::nullopt;
      const uint64_t def_target = tbl + static_cast<uint64_t>(def_off) * 2ULL;
      if (def_target < tbl + out.table_bytes ||
          !is_valid_thumb_case_target(view, thumb_arch, def_target, seg_start, seg_end)) {
        return std::nullopt;
      }
      out.default_target = def_target;
      return out;
    }

    case SwitchHelperKind::ArmccSwitch16: {
      const uint64_t tbl = call_addr + 4;
      uint16_t n = 0;
      if (!read_u16(view, tbl, n) || n == 0 || n > 1024) return std::nullopt;
      out.table_addr = tbl;
      out.elem_size = 2;
      out.elem_signed = true;
      out.table_bytes = (static_cast<size_t>(n) + 2U) * 2U;
      out.case_targets.reserve(n);
      auto inside_table = [&](uint64_t t) { return t >= tbl && t < tbl + out.table_bytes; };
      for (size_t i = 0; i < n; ++i) {
        uint16_t raw = 0;
        if (!read_u16(view, tbl + 2 + i * 2, raw)) return std::nullopt;
        const int64_t off = static_cast<int16_t>(raw);
        const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(tbl) + off * 2);
        if (inside_table(target) || !is_valid_thumb_case_target(view, thumb_arch, target, seg_start, seg_end)) {
          return std::nullopt;
        }
        out.case_targets.push_back(target);
      }
      uint16_t def_raw = 0;
      if (!read_u16(view, tbl + 2 + n * 2, def_raw)) return std::nullopt;
      const uint64_t def_target =
          static_cast<uint64_t>(static_cast<int64_t>(tbl) + static_cast<int64_t>(static_cast<int16_t>(def_raw)) * 2);
      if (inside_table(def_target) || !is_valid_thumb_case_target(view, thumb_arch, def_target, seg_start, seg_end)) {
        return std::nullopt;
      }
      out.default_target = def_target;
      return out;
    }

    case SwitchHelperKind::ArmccSwitch32: {
      const uint64_t tbl = (call_addr + 4 + 3) & ~3ULL;
      uint32_t n = 0;
      if (!read_u32(view, tbl, n) || n == 0 || n > 1024) return std::nullopt;
      out.table_addr = tbl;
      out.elem_size = 4;
      out.elem_signed = true;
      out.table_bytes = (static_cast<size_t>(n) + 2U) * 4U;
      out.case_targets.reserve(n);
      auto inside_table = [&](uint64_t t) { return t >= tbl && t < tbl + out.table_bytes; };
      for (size_t i = 0; i < n; ++i) {
        uint32_t raw = 0;
        if (!read_u32(view, tbl + 4 + i * 4, raw)) return std::nullopt;
        const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(tbl) + static_cast<int32_t>(raw)) & ~1ULL;
        if (inside_table(target) || !is_valid_thumb_case_target(view, thumb_arch, target, seg_start, seg_end)) {
          return std::nullopt;
        }
        out.case_targets.push_back(target);
      }
      uint32_t def_raw = 0;
      if (!read_u32(view, tbl + 4 + n * 4, def_raw)) return std::nullopt;
      const uint64_t def_target =
          static_cast<uint64_t>(static_cast<int64_t>(tbl) + static_cast<int32_t>(def_raw)) & ~1ULL;
      if (inside_table(def_target) || !is_valid_thumb_case_target(view, thumb_arch, def_target, seg_start, seg_end)) {
        return std::nullopt;
      }
      out.default_target = def_target;
      return out;
    }

    case SwitchHelperKind::GccThumb1Uqi:
    case SwitchHelperKind::GccThumb1Sqi:
    case SwitchHelperKind::GccThumb1Uhi:
    case SwitchHelperKind::GccThumb1Shi:
    case SwitchHelperKind::GccThumb1Si: {
      auto count_opt = extract_gcc_case_count(view, func_start, call_addr, helper.index_reg);
      if (!count_opt) return std::nullopt;
      const size_t n = *count_opt;
      const bool is_si = (helper.kind == SwitchHelperKind::GccThumb1Si);
      const uint64_t tbl = is_si ? ((call_addr + 4 + 3) & ~3ULL) : (call_addr + 4);
      out.table_addr = tbl;
      out.elem_size = is_si ? 4 : ((helper.kind == SwitchHelperKind::GccThumb1Uhi ||
                                    helper.kind == SwitchHelperKind::GccThumb1Shi)
                                       ? 2
                                       : 1);
      out.elem_signed = (helper.kind == SwitchHelperKind::GccThumb1Sqi ||
                         helper.kind == SwitchHelperKind::GccThumb1Shi || is_si);
      out.table_bytes = n * out.elem_size;
      out.case_targets.reserve(n);

      for (size_t i = 0; i < n; ++i) {
        int64_t delta = 0;
        if (out.elem_size == 1) {
          uint8_t b = 0;
          if (!read_u8(view, tbl + i, b)) return std::nullopt;
          delta = out.elem_signed ? (static_cast<int64_t>(static_cast<int8_t>(b)) * 2)
                                  : (static_cast<int64_t>(b) * 2);
        } else if (out.elem_size == 2) {
          uint16_t h = 0;
          if (!read_u16(view, tbl + i * 2, h)) return std::nullopt;
          delta = out.elem_signed ? (static_cast<int64_t>(static_cast<int16_t>(h)) * 2)
                                  : (static_cast<int64_t>(h) * 2);
        } else {
          uint32_t w = 0;
          if (!read_u32(view, tbl + i * 4, w)) return std::nullopt;
          delta = static_cast<int64_t>(static_cast<int32_t>(w));
        }
        const uint64_t target = static_cast<uint64_t>(static_cast<int64_t>(tbl) + delta) & ~1ULL;
        if ((target >= tbl && target < tbl + out.table_bytes) ||
            !is_valid_thumb_case_target(view, thumb_arch, target, seg_start, seg_end)) {
          return std::nullopt;
        }
        out.case_targets.push_back(target);
      }
      return out;
    }
  }
  return std::nullopt;
}

void define_auto_switch_table_datavar(BinaryView* view, uint64_t table_addr, size_t table_bytes,
                                      const Ref<Type>& type, bool overwrite_auto) {
  if (!view || !type || table_bytes == 0) return;
  if (table_addr > std::numeric_limits<uint64_t>::max() - table_bytes) return;
  const uint64_t table_end = table_addr + table_bytes;

  std::lock_guard<std::mutex> lock(switch_datavar_mutex());

  // Check any DataVariable covering `table_addr` (including one starting BEFORE `table_addr`).
  DataVariable existing;
  if (view->GetDataVariableAtAddress(table_addr, existing)) {
    if (!existing.autoDiscovered) return;
    if (!overwrite_auto) return;
  }

  // Check any user-defined DataVariable starting inside `(table_addr, table_end)`.
  uint64_t cur = table_addr;
  while (cur < table_end) {
    const uint64_t next = view->GetNextDataVariableStartAfterAddress(cur);
    if (next <= cur || next >= table_end) break;
    DataVariable dv;
    if (view->GetDataVariableAtAddress(next, dv) && dv.address == next && !dv.autoDiscovered) {
      return;
    }
    cur = next;
  }

  view->DefineDataVariable(table_addr, type);
}

void define_switch_table_datavar(BinaryView* view, const ParsedSwitchTable& tbl) {
  if (!view || tbl.table_bytes == 0 || tbl.elem_size == 0) return;
  const size_t count = tbl.table_bytes / tbl.elem_size;
  if (count == 0) return;
  auto elem = Type::IntegerType(tbl.elem_size, tbl.elem_signed);
  define_auto_switch_table_datavar(view, tbl.table_addr, tbl.table_bytes, Type::ArrayType(elem, count), true);
}

bool register_switch_helpers_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.detectHelpers",
    "title": "Detect ARM Game Switch Helpers",
    "description": "Structurally detects ARMCC and GCC Thumb-1 switch helpers before function analysis.",
    "role": "action",
    "eligibility": {
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": [
            "gba-arm", "gba-thumb",
            "nds-arm9", "nds-arm9-thumb",
            "nds-arm7", "nds-arm7-thumb",
            "ctr-arm11", "ctr-arm11-thumb"
          ]
        }
      ]
    }
  })";
  auto act = moduleWorkflow->RegisterActivity(kConfig, run_detect_helpers);
  return act && moduleWorkflow->InsertAfter("analysis.armgame.platformTypes",
                                            "analysis.armgame.detectHelpers");
}

} // namespace armgame::analysis

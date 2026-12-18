#include "arch/vfpv2.hpp"

#include <cstdio>
#include <string>

#include "arch/isa_filter.hpp"
#include "arch/armv7_disasm.hpp"
#include "il.h"
#include "lowlevelilinstruction.h"

namespace armgame::vfpv2 {

using namespace BinaryNinja;
using namespace armv7;

namespace {

constexpr const char* kCondSuffix[16] = {
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "",   "",
};

constexpr const char* kArmRegName[16] = {
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7",
    "r8", "r9", "r10", "r11", "ip", "sp", "lr", "pc",
};

std::string s_reg_name(uint32_t s) { return "s" + std::to_string(s); }
std::string d_reg_name(uint32_t d) { return "d" + std::to_string(d); }

const char* vfp_sysreg_name(uint32_t reg) {
  switch (reg) {
    case 0: return "fpsid";
    case 1: return "fpscr";
    case 6: return "mvfr1";
    case 7: return "mvfr0";
    case 8: return "fpexc";
    case 9: return "fpinst";
    case 10: return "fpinst2";
    default: return nullptr;
  }
}

uint32_t vfp_sysreg_id(uint32_t reg) {
  switch (reg) {
    case 0: return REGS_FPSID;
    case 1: return REGS_FPSCR;
    case 6: return REGS_MVFR1;
    case 7: return REGS_MVFR0;
    case 8: return REGS_FPEXC;
    case 9: return REGS_FPINST;
    case 10: return REGS_FPINST2;
    default: return REGS_FPSCR;
  }
}

void emit_mnem(std::vector<InstructionTextToken>& out, const std::string& mnem) {
  out.emplace_back(InstructionToken, mnem);
  const size_t pad = (mnem.size() < 12) ? (12 - mnem.size()) : 1;
  out.emplace_back(TextToken, std::string(pad, ' '));
}

void emit_comma(std::vector<InstructionTextToken>& out) { out.emplace_back(OperandSeparatorToken, ", "); }

void emit_reg(std::vector<InstructionTextToken>& out, const std::string& name) {
  out.emplace_back(RegisterToken, name);
}

void emit_hex(std::vector<InstructionTextToken>& out, int64_t val, bool with_hash = true) {
  char buf[32];
  if (val < 0) {
    std::snprintf(buf, sizeof(buf), "%s-0x%llx", with_hash ? "#" : "", static_cast<unsigned long long>(-val));
  } else {
    std::snprintf(buf, sizeof(buf), "%s0x%llx", with_hash ? "#" : "", static_cast<unsigned long long>(val));
  }
  out.emplace_back(IntegerToken, buf, static_cast<uint64_t>(val));
}

void emit_reg_list(std::vector<InstructionTextToken>& out, bool is_double, uint32_t start, uint32_t count) {
  out.emplace_back(TextToken, "{");
  for (uint32_t i = 0; i < count; ++i) {
    if (i > 0) emit_comma(out);
    emit_reg(out, is_double ? d_reg_name(start + i) : s_reg_name(start + i));
  }
  out.emplace_back(TextToken, "}");
}

// Read double register d:
// In SplitSingle mode, buffer s(2d) and s(2d+1) through LLIL_TEMP before RegisterSplit
// so multi-register incoming double parameters bind reliably.
ExprId read_d(LowLevelILFunction& il, uint32_t d, RegModel model, uint32_t temp_base) {
  if (model == RegModel::NativeDouble) {
    return il.Register(8, REG_D0 + d);
  }
  const uint32_t s_lo = REG_S0 + 2U * d;
  const uint32_t s_hi = s_lo + 1U;
  il.AddInstruction(il.SetRegister(4, LLIL_TEMP(temp_base), il.Register(4, s_lo)));
  il.AddInstruction(il.SetRegister(4, LLIL_TEMP(temp_base + 1U), il.Register(4, s_hi)));
  return il.RegisterSplit(4, LLIL_TEMP(temp_base + 1U), LLIL_TEMP(temp_base));
}

ExprId write_d(LowLevelILFunction& il, uint32_t d, ExprId val, RegModel model) {
  if (model == RegModel::NativeDouble) {
    return il.SetRegister(8, REG_D0 + d, val);
  }
  const uint32_t s_lo = REG_S0 + 2U * d;
  const uint32_t s_hi = s_lo + 1U;
  return il.SetRegisterSplit(4, s_hi, s_lo, val);
}

template <typename Fn>
void cond_wrap(LowLevelILFunction& il, uint32_t cond, Fn&& body) {
  if (cond >= 14U) {
    body();
    return;
  }
  LowLevelILLabel t, f;
  il.AddInstruction(il.If(GetCondition(il, static_cast<Condition>(cond)), t, f));
  il.MarkLabel(t);
  body();
  il.MarkLabel(f);
}

} // namespace

bool is_stock_armv7_broken_vfp(uint32_t w) {
  if (!is_arm32_vfp_encoding(w)) return false;
  const uint32_t top3 = (w >> 25) & 7U;
  const uint32_t cp = (w >> 8) & 0xFU;
  const bool is_double = (cp == 11U);

  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 0U) {
    const uint32_t opc1 = (((w >> 23) & 1U) << 3) | (((w >> 20) & 3U) << 1) | ((w >> 6) & 1U);
    if (opc1 == 0xFU) {
      const uint32_t opc2 = (w >> 16) & 0xFU;
      const uint32_t op7 = (w >> 7) & 1U;
      if (opc2 == 0U && op7 == 0U) return true;                  // VMOV (reg) - silently corrupted in stock armv7!
      if (opc2 == 1U && op7 == 0U) return true;                  // VNEG - unimplemented in ARM il.cpp!
      if ((opc2 == 12U || opc2 == 13U) && op7 == 0U) return true; // VCVTR - unimplemented in ARM il.cpp!
    }
    return false;
  }
  if (top3 == 6U) {
    const uint32_t P = (w >> 24) & 1U, U = (w >> 23) & 1U, D = (w >> 22) & 1U, W = (w >> 21) & 1U;
    const uint32_t imm8 = w & 0xFFU;
    // Dual-single VMOV (sM, sM+1 <-> rT, rT2)
    if (!is_double && P == 0U && U == 0U && D == 1U && W == 0U && ((w >> 6) & 3U) == 0U && ((w >> 4) & 1U) == 1U) {
      const uint32_t sm = ((w & 0xFU) << 1) | ((w >> 5) & 1U);
      if (sm + 1U < 32U) return true;
    }
    // FLDMX / FSTMX (double multi load/store with odd imm8 >= 3, count <= 16, d0..d31 bounds)
    if (is_double && ((P == 0U && U == 1U) || (P == 1U && U == 0U && W == 1U)) && (imm8 & 1U) != 0U &&
        imm8 >= 3U) {
      const uint32_t start = (((w >> 12) & 0xFU) | (D << 4));
      const uint32_t count = imm8 / 2U;
      if (count <= 16U && start + count <= 32U) return true;
    }
  }
  return false;
}

bool format_text(uint32_t w, uint64_t addr, std::vector<InstructionTextToken>& out, bool allow_vfpv3_d16) {
  if (!is_arm32_vfp_encoding(w)) return false;
  if (!allow_vfpv3_d16 && !is_valid_vfpv2_encoding(w)) return false;

  const uint32_t cond = w >> 28;
  const std::string cs = kCondSuffix[cond];
  const uint32_t cp = (w >> 8) & 0xFU;
  const bool is_double = (cp == 11U);
  const std::string dt = is_double ? ".f64" : ".f32";
  const uint32_t top3 = (w >> 25) & 7U;
  const uint32_t max_d = allow_vfpv3_d16 ? 32U : 16U;

  // 1. VFPv2 data processing
  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 0U) {
    const uint32_t opc1 = (((w >> 23) & 1U) << 3) | (((w >> 20) & 3U) << 1) | ((w >> 6) & 1U);
    const uint32_t vd = is_double ? ((((w >> 22) & 1U) << 4) | ((w >> 12) & 0xFU))
                                  : ((((w >> 12) & 0xFU) << 1) | ((w >> 22) & 1U));
    const uint32_t vn = is_double ? ((((w >> 7) & 1U) << 4) | ((w >> 16) & 0xFU))
                                  : ((((w >> 16) & 0xFU) << 1) | ((w >> 7) & 1U));
    const uint32_t vm = is_double ? ((((w >> 5) & 1U) << 4) | (w & 0xFU))
                                  : (((w & 0xFU) << 1) | ((w >> 5) & 1U));
    auto rname = [&](uint32_t r) { return is_double ? d_reg_name(r) : s_reg_name(r); };

    if (opc1 <= 8U) {
      if (is_double && (vd >= max_d || vn >= max_d || vm >= max_d)) return false;
      static constexpr const char* kBinOps[9] = {
          "vmla", "vmls", "vnmls", "vnmla", "vmul", "vnmul", "vadd", "vsub", "vdiv",
      };
      emit_mnem(out, std::string(kBinOps[opc1]) + cs + dt);
      emit_reg(out, rname(vd));
      emit_comma(out);
      emit_reg(out, rname(vn));
      emit_comma(out);
      emit_reg(out, rname(vm));
      return true;
    }

    if (opc1 == 0xFU) {
      const uint32_t opc2 = (w >> 16) & 0xFU;
      const uint32_t op7 = (w >> 7) & 1U;
      if (opc2 == 0U || opc2 == 1U) {
        if (is_double && (vd >= max_d || vm >= max_d)) return false;
        const char* op = (opc2 == 0U) ? (op7 ? "vabs" : "vmov") : (op7 ? "vsqrt" : "vneg");
        emit_mnem(out, std::string(op) + cs + dt);
        emit_reg(out, rname(vd));
        emit_comma(out);
        emit_reg(out, rname(vm));
        return true;
      }
      if (opc2 == 4U || opc2 == 5U) {
        if (is_double && (vd >= max_d || (opc2 == 4U && vm >= max_d))) return false;
        emit_mnem(out, std::string(op7 ? "vcmpe" : "vcmp") + cs + dt);
        emit_reg(out, rname(vd));
        emit_comma(out);
        if (opc2 == 5U) {
          out.emplace_back(FloatingPointToken, "#0.0");
        } else {
          emit_reg(out, rname(vm));
        }
        return true;
      }
      if (opc2 == 7U && op7 == 1U) {
        if (!is_double) {
          const uint32_t dd = (((w >> 22) & 1U) << 4) | ((w >> 12) & 0xFU);
          if (dd >= max_d) return false;
          emit_mnem(out, "vcvt" + cs + ".f64.f32");
          emit_reg(out, d_reg_name(dd));
          emit_comma(out);
          emit_reg(out, s_reg_name(vm));
        } else {
          const uint32_t sd = (((w >> 12) & 0xFU) << 1) | ((w >> 22) & 1U);
          if (vm >= max_d) return false;
          emit_mnem(out, "vcvt" + cs + ".f32.f64");
          emit_reg(out, s_reg_name(sd));
          emit_comma(out);
          emit_reg(out, d_reg_name(vm));
        }
        return true;
      }
      if (opc2 == 8U) {
        if (is_double && vd >= max_d) return false;
        const uint32_t sm = ((w & 0xFU) << 1) | ((w >> 5) & 1U);
        emit_mnem(out, "vcvt" + cs + dt + (op7 ? ".s32" : ".u32"));
        emit_reg(out, rname(vd));
        emit_comma(out);
        emit_reg(out, s_reg_name(sm));
        return true;
      }
      if (opc2 == 12U || opc2 == 13U) {
        if (is_double && vm >= max_d) return false;
        const uint32_t sd = (((w >> 12) & 0xFU) << 1) | ((w >> 22) & 1U);
        const char* base = op7 ? "vcvt" : "vcvtr";
        const char* dst_dt = (opc2 == 13U) ? ".s32" : ".u32";
        emit_mnem(out, std::string(base) + cs + dst_dt + dt);
        emit_reg(out, s_reg_name(sd));
        emit_comma(out);
        emit_reg(out, rname(vm));
        return true;
      }
    }
    return false;
  }

  // 2. 32-bit ARM<->VFP transfers & VMRS/VMSR
  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 1U) {
    const uint32_t opc1 = (w >> 21) & 7U;
    const uint32_t L = (w >> 20) & 1U;
    const uint32_t rt = (w >> 12) & 0xFU;
    if (!is_double && opc1 == 0U && ((w >> 5) & 3U) == 0U && (w & 0xFU) == 0U) {
      const uint32_t sn = (((w >> 16) & 0xFU) << 1) | ((w >> 7) & 1U);
      emit_mnem(out, "vmov" + cs);
      if (L) {
        emit_reg(out, kArmRegName[rt]);
        emit_comma(out);
        emit_reg(out, s_reg_name(sn));
      } else {
        emit_reg(out, s_reg_name(sn));
        emit_comma(out);
        emit_reg(out, kArmRegName[rt]);
      }
      return true;
    }
    if (is_double && (opc1 == 0U || opc1 == 2U) && ((w >> 5) & 3U) == 0U && (w & 0xFU) == 0U) {
      const uint32_t dn = (((w >> 7) & 1U) << 4) | ((w >> 16) & 0xFU);
      if (dn >= max_d) return false;
      const uint32_t lane = opc1 >> 1;
      emit_mnem(out, "vmov" + cs + ".32");
      auto emit_scalar = [&]() {
        emit_reg(out, d_reg_name(dn));
        out.emplace_back(TextToken, "[" + std::to_string(lane) + "]");
      };
      if (L) {
        emit_reg(out, kArmRegName[rt]);
        emit_comma(out);
        emit_scalar();
      } else {
        emit_scalar();
        emit_comma(out);
        emit_reg(out, kArmRegName[rt]);
      }
      return true;
    }
    if (!is_double && opc1 == 7U && ((w >> 5) & 7U) == 0U && (w & 0xFU) == 0U) {
      const uint32_t sreg = (w >> 16) & 0xFU;
      const char* sname = vfp_sysreg_name(sreg);
      if (!sname) return false;
      if (L) {
        emit_mnem(out, "vmrs" + cs);
        emit_reg(out, (rt == 15U && sreg == 1U) ? "apsr_nzcv" : kArmRegName[rt]);
        emit_comma(out);
        emit_reg(out, sname);
      } else {
        emit_mnem(out, "vmsr" + cs);
        emit_reg(out, sname);
        emit_comma(out);
        emit_reg(out, kArmRegName[rt]);
      }
      return true;
    }
    return false;
  }

  // 3. Extension load/store & 64-bit dual-ARM VMOV
  if (top3 == 6U) {
    const uint32_t P = (w >> 24) & 1U, U = (w >> 23) & 1U, D = (w >> 22) & 1U;
    const uint32_t W = (w >> 21) & 1U, L = (w >> 20) & 1U;
    const uint32_t rn = (w >> 16) & 0xFU, vd_f = (w >> 12) & 0xFU, imm8 = w & 0xFFU;

    // 64-bit dual-ARM VMOV
    if (P == 0U && U == 0U && D == 1U && W == 0U && ((w >> 6) & 3U) == 0U && ((w >> 4) & 1U) == 1U) {
      const uint32_t rt2 = rn, rt = vd_f;
      emit_mnem(out, "vmov" + cs);
      if (!is_double) {
        const uint32_t sm = ((w & 0xFU) << 1) | ((w >> 5) & 1U);
        if (sm + 1U >= 32U) return false;
        if (L) {
          emit_reg(out, kArmRegName[rt]);
          emit_comma(out);
          emit_reg(out, kArmRegName[rt2]);
          emit_comma(out);
          emit_reg(out, s_reg_name(sm));
          emit_comma(out);
          emit_reg(out, s_reg_name(sm + 1U));
        } else {
          emit_reg(out, s_reg_name(sm));
          emit_comma(out);
          emit_reg(out, s_reg_name(sm + 1U));
          emit_comma(out);
          emit_reg(out, kArmRegName[rt]);
          emit_comma(out);
          emit_reg(out, kArmRegName[rt2]);
        }
      } else {
        const uint32_t dm = (((w >> 5) & 1U) << 4) | (w & 0xFU);
        if (dm >= max_d) return false;
        if (L) {
          emit_reg(out, kArmRegName[rt]);
          emit_comma(out);
          emit_reg(out, kArmRegName[rt2]);
          emit_comma(out);
          emit_reg(out, d_reg_name(dm));
        } else {
          emit_reg(out, d_reg_name(dm));
          emit_comma(out);
          emit_reg(out, kArmRegName[rt]);
          emit_comma(out);
          emit_reg(out, kArmRegName[rt2]);
        }
      }
      return true;
    }

    // VLDR / VSTR
    if (P == 1U && W == 0U) {
      const int64_t off = static_cast<int64_t>(imm8) * 4 * (U ? 1 : -1);
      const uint32_t vd = is_double ? ((D << 4) | vd_f) : ((vd_f << 1) | D);
      if (is_double && vd >= max_d) return false;
      emit_mnem(out, std::string(L ? "vldr" : "vstr") + cs);
      emit_reg(out, is_double ? d_reg_name(vd) : s_reg_name(vd));
      emit_comma(out);
      out.emplace_back(BeginMemoryOperandToken, "[");
      if (rn == 15U) {
        const uint64_t target = static_cast<uint32_t>(addr + 8 + off);
        char buf[32];
        std::snprintf(buf, sizeof(buf), "0x%llx", static_cast<unsigned long long>(target));
        out.emplace_back(PossibleAddressToken, buf, target);
      } else {
        emit_reg(out, kArmRegName[rn]);
        if (off != 0) {
          emit_comma(out);
          emit_hex(out, off);
        }
      }
      out.emplace_back(EndMemoryOperandToken, "]");
      return true;
    }

    // VPUSH / VPOP / VLDM / VSTM / FLDMX / FSTMX
    if ((P == 0U && U == 1U) || (P == 1U && U == 0U && W == 1U)) {
      const bool is_flx = is_double && ((imm8 & 1U) != 0U);
      const uint32_t start = is_double ? ((D << 4) | vd_f) : ((vd_f << 1) | D);
      const uint32_t count = is_double ? (imm8 / 2U) : imm8;
      if (count == 0U) return false;
      if (is_double && (count > 16U || start + count > max_d)) return false;
      if (!is_double && start + count > 32U) return false;

      if (rn == 13U && W == 1U && !L && P == 1U && U == 0U && !is_flx) {
        emit_mnem(out, "vpush" + cs);
        emit_reg_list(out, is_double, start, count);
        return true;
      }
      if (rn == 13U && W == 1U && L && P == 0U && U == 1U && !is_flx) {
        emit_mnem(out, "vpop" + cs);
        emit_reg_list(out, is_double, start, count);
        return true;
      }

      const char* base = is_flx ? (L ? "fldmx" : "fstmx") : (L ? "vldm" : "vstm");
      const char* amode = (P == 1U && U == 0U) ? "db" : "ia";
      emit_mnem(out, std::string(base) + amode + cs);
      emit_reg(out, kArmRegName[rn]);
      if (W) out.emplace_back(TextToken, "!");
      emit_comma(out);
      emit_reg_list(out, is_double, start, count);
      return true;
    }
  }
  return false;
}

bool lift(LowLevelILFunction& il, uint32_t w, uint64_t addr, RegModel model) {
  if (!is_arm32_vfp_encoding(w)) return false;
  const bool allow_d16 = (model == RegModel::NativeDouble);
  if (!allow_d16 && !is_valid_vfpv2_encoding(w)) return false;

  const uint32_t cond = w >> 28;
  const uint32_t cp = (w >> 8) & 0xFU;
  const bool is_double = (cp == 11U);
  const uint32_t top3 = (w >> 25) & 7U;
  const uint32_t max_d = allow_d16 ? 32U : 16U;

  // 1. VFPv2 data processing
  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 0U) {
    const uint32_t opc1 = (((w >> 23) & 1U) << 3) | (((w >> 20) & 3U) << 1) | ((w >> 6) & 1U);
    const uint32_t vd = is_double ? ((((w >> 22) & 1U) << 4) | ((w >> 12) & 0xFU))
                                  : ((((w >> 12) & 0xFU) << 1) | ((w >> 22) & 1U));
    const uint32_t vn = is_double ? ((((w >> 7) & 1U) << 4) | ((w >> 16) & 0xFU))
                                  : ((((w >> 16) & 0xFU) << 1) | ((w >> 7) & 1U));
    const uint32_t vm = is_double ? ((((w >> 5) & 1U) << 4) | (w & 0xFU))
                                  : (((w & 0xFU) << 1) | ((w >> 5) & 1U));
    const size_t sz = is_double ? 8 : 4;

    auto read_v = [&](uint32_t r, uint32_t temp_base) -> ExprId {
      return is_double ? read_d(il, r, model, temp_base) : il.Register(4, REG_S0 + r);
    };
    auto write_v = [&](uint32_t r, ExprId val) -> ExprId {
      return is_double ? write_d(il, r, val, model) : il.SetRegister(4, REG_S0 + r, val);
    };

    if (opc1 <= 8U) {
      if (is_double && (vd >= max_d || vn >= max_d || vm >= max_d)) return false;
      cond_wrap(il, cond, [&]() {
        switch (opc1) {
          case 0U: { // VMLA: vd + vn * vm
            ExprId a = read_v(vd, 0), b = read_v(vn, 2), c = read_v(vm, 4);
            il.AddInstruction(write_v(vd, il.FloatAdd(sz, a, il.FloatMult(sz, b, c))));
            break;
          }
          case 1U: { // VMLS: vd - vn * vm
            ExprId a = read_v(vd, 0), b = read_v(vn, 2), c = read_v(vm, 4);
            il.AddInstruction(write_v(vd, il.FloatSub(sz, a, il.FloatMult(sz, b, c))));
            break;
          }
          case 2U: { // VNMLS: -(vd - vn * vm) = vn * vm - vd
            ExprId a = read_v(vd, 0), b = read_v(vn, 2), c = read_v(vm, 4);
            il.AddInstruction(write_v(vd, il.FloatSub(sz, il.FloatMult(sz, b, c), a)));
            break;
          }
          case 3U: { // VNMLA: -(vd + vn * vm)
            ExprId a = read_v(vd, 0), b = read_v(vn, 2), c = read_v(vm, 4);
            il.AddInstruction(write_v(vd, il.FloatNeg(sz, il.FloatAdd(sz, a, il.FloatMult(sz, b, c)))));
            break;
          }
          case 4U: { // VMUL
            ExprId b = read_v(vn, 0), c = read_v(vm, 2);
            il.AddInstruction(write_v(vd, il.FloatMult(sz, b, c)));
            break;
          }
          case 5U: { // VNMUL
            ExprId b = read_v(vn, 0), c = read_v(vm, 2);
            il.AddInstruction(write_v(vd, il.FloatNeg(sz, il.FloatMult(sz, b, c))));
            break;
          }
          case 6U: { // VADD
            ExprId b = read_v(vn, 0), c = read_v(vm, 2);
            il.AddInstruction(write_v(vd, il.FloatAdd(sz, b, c)));
            break;
          }
          case 7U: { // VSUB
            ExprId b = read_v(vn, 0), c = read_v(vm, 2);
            il.AddInstruction(write_v(vd, il.FloatSub(sz, b, c)));
            break;
          }
          case 8U: { // VDIV
            ExprId b = read_v(vn, 0), c = read_v(vm, 2);
            il.AddInstruction(write_v(vd, il.FloatDiv(sz, b, c)));
            break;
          }
        }
      });
      return true;
    }

    if (opc1 == 0xFU) {
      const uint32_t opc2 = (w >> 16) & 0xFU;
      const uint32_t op7 = (w >> 7) & 1U;
      if (opc2 == 0U || opc2 == 1U) {
        if (is_double && (vd >= max_d || vm >= max_d)) return false;
        cond_wrap(il, cond, [&]() {
          ExprId src = read_v(vm, 0);
          ExprId res = src;
          if (opc2 == 0U && op7 == 1U) res = il.FloatAbs(sz, src);
          else if (opc2 == 1U && op7 == 0U) res = il.FloatNeg(sz, src);
          else if (opc2 == 1U && op7 == 1U) res = il.FloatSqrt(sz, src);
          il.AddInstruction(write_v(vd, res));
        });
        return true;
      }
      if (opc2 == 4U || opc2 == 5U) {
        if (is_double && (vd >= max_d || (opc2 == 4U && vm >= max_d))) return false;
        cond_wrap(il, cond, [&]() {
          ExprId lhs = read_v(vd, 0);
          ExprId rhs = (opc2 == 5U) ? il.FloatConstRaw(sz, 0) : read_v(vm, 2);
          const uint32_t fwt =
              (model == RegModel::SplitSingle) ? IL_FLAGWRITE_FPSCR_COMPARE : IL_FLAGWRITE_FLOAT_COMPARE;
          il.AddInstruction(il.FloatSub(sz, lhs, rhs, fwt));
        });
        return true;
      }
      if (opc2 == 7U && op7 == 1U) {
        if (!is_double) {
          const uint32_t dd = (((w >> 22) & 1U) << 4) | ((w >> 12) & 0xFU);
          if (dd >= max_d) return false;
          cond_wrap(il, cond, [&]() {
            il.AddInstruction(write_d(il, dd, il.FloatConvert(8, il.Register(4, REG_S0 + vm)), model));
          });
        } else {
          const uint32_t sd = (((w >> 12) & 0xFU) << 1) | ((w >> 22) & 1U);
          if (vm >= max_d) return false;
          cond_wrap(il, cond, [&]() {
            ExprId src = read_d(il, vm, model, 0);
            il.AddInstruction(il.SetRegister(4, REG_S0 + sd, il.FloatConvert(4, src)));
          });
        }
        return true;
      }
      if (opc2 == 8U) {
        if (is_double && vd >= max_d) return false;
        const uint32_t sm = ((w & 0xFU) << 1) | ((w >> 5) & 1U);
        cond_wrap(il, cond, [&]() {
          ExprId src = op7 ? il.IntToFloat(sz, il.Register(4, REG_S0 + sm))
                           : il.IntToFloat(sz, il.ZeroExtend(8, il.Register(4, REG_S0 + sm)));
          il.AddInstruction(write_v(vd, src));
        });
        return true;
      }
      if (opc2 == 12U || opc2 == 13U) {
        if (is_double && vm >= max_d) return false;
        const uint32_t sd = (((w >> 12) & 0xFU) << 1) | ((w >> 22) & 1U);
        cond_wrap(il, cond, [&]() {
          ExprId src = read_v(vm, 0);
          ExprId rounded = op7 ? src : il.RoundToInt(sz, src);
          ExprId conv = (opc2 == 12U) ? il.LowPart(4, il.FloatToInt(8, rounded)) : il.FloatToInt(4, rounded);
          il.AddInstruction(il.SetRegister(4, REG_S0 + sd, conv));
        });
        return true;
      }
    }
    return false;
  }

  // 2. 32-bit ARM<->VFP transfers & VMRS/VMSR
  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 1U) {
    const uint32_t opc1 = (w >> 21) & 7U;
    const uint32_t L = (w >> 20) & 1U;
    const uint32_t rt = (w >> 12) & 0xFU;
    if (!is_double && opc1 == 0U && ((w >> 5) & 3U) == 0U && (w & 0xFU) == 0U) {
      const uint32_t sn = (((w >> 16) & 0xFU) << 1) | ((w >> 7) & 1U);
      cond_wrap(il, cond, [&]() {
        if (L) il.AddInstruction(il.SetRegister(4, REG_R0 + rt, il.Register(4, REG_S0 + sn)));
        else il.AddInstruction(il.SetRegister(4, REG_S0 + sn, il.Register(4, REG_R0 + rt)));
      });
      return true;
    }
    if (is_double && (opc1 == 0U || opc1 == 2U) && ((w >> 5) & 3U) == 0U && (w & 0xFU) == 0U) {
      const uint32_t dn = (((w >> 7) & 1U) << 4) | ((w >> 16) & 0xFU);
      if (dn >= max_d) return false;
      const uint32_t lane = opc1 >> 1;
      cond_wrap(il, cond, [&]() {
        if (model == RegModel::SplitSingle) {
          const uint32_t sreg = REG_S0 + 2U * dn + lane;
          if (L) il.AddInstruction(il.SetRegister(4, REG_R0 + rt, il.Register(4, sreg)));
          else il.AddInstruction(il.SetRegister(4, sreg, il.Register(4, REG_R0 + rt)));
        } else {
          if (L) {
            ExprId dval = il.Register(8, REG_D0 + dn);
            ExprId part = lane ? il.LowPart(4, il.LogicalShiftRight(8, dval, il.Const(1, 32))) : il.LowPart(4, dval);
            il.AddInstruction(il.SetRegister(4, REG_R0 + rt, part));
          } else {
            ExprId dval = il.Register(8, REG_D0 + dn);
            ExprId rval = il.ZeroExtend(8, il.Register(4, REG_R0 + rt));
            ExprId merged = lane
                ? il.Or(8, il.And(8, dval, il.Const(8, 0x00000000FFFFFFFFULL)),
                        il.ShiftLeft(8, rval, il.Const(1, 32)))
                : il.Or(8, il.And(8, dval, il.Const(8, 0xFFFFFFFF00000000ULL)), rval);
            il.AddInstruction(il.SetRegister(8, REG_D0 + dn, merged));
          }
        }
      });
      return true;
    }
    if (!is_double && opc1 == 7U && ((w >> 5) & 7U) == 0U && (w & 0xFU) == 0U) {
      const uint32_t sreg = (w >> 16) & 0xFU;
      if (!vfp_sysreg_name(sreg)) return false;
      cond_wrap(il, cond, [&]() {
        if (L && rt == 15U && sreg == 1U) {
          if (model == RegModel::SplitSingle) {
            // Transfer FPSCR NZCV flags into APSR NZCV.
            il.AddInstruction(il.SetFlag(IL_FLAG_N, il.Flag(IL_FLAG_FN)));
            il.AddInstruction(il.SetFlag(IL_FLAG_Z, il.Flag(IL_FLAG_FZ)));
            il.AddInstruction(il.SetFlag(IL_FLAG_C, il.Flag(IL_FLAG_FC)));
            il.AddInstruction(il.SetFlag(IL_FLAG_V, il.Flag(IL_FLAG_FV)));
          } else {
            il.AddInstruction(il.Nop());
          }
        } else if (L) {
          il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(REG_R0 + rt)}, ARMV7_INTRIN_VMRS,
                                         {il.Const(4, vfp_sysreg_id(sreg))}));
        } else {
          il.AddInstruction(il.Intrinsic({}, ARMV7_INTRIN_VMSR,
                                         {il.Const(4, vfp_sysreg_id(sreg)), il.Register(4, REG_R0 + rt)}));
        }
      });
      return true;
    }
    return false;
  }

  // 3. Extension load/store & 64-bit dual-ARM VMOV
  if (top3 == 6U) {
    const uint32_t P = (w >> 24) & 1U, U = (w >> 23) & 1U, D = (w >> 22) & 1U;
    const uint32_t W = (w >> 21) & 1U, L = (w >> 20) & 1U;
    const uint32_t rn = (w >> 16) & 0xFU, vd_f = (w >> 12) & 0xFU, imm8 = w & 0xFFU;

    // 64-bit dual-ARM VMOV
    if (P == 0U && U == 0U && D == 1U && W == 0U && ((w >> 6) & 3U) == 0U && ((w >> 4) & 1U) == 1U) {
      const uint32_t rt2 = rn, rt = vd_f;
      if (!is_double) {
        const uint32_t sm = ((w & 0xFU) << 1) | ((w >> 5) & 1U);
        if (sm + 1U >= 32U) return false;
        cond_wrap(il, cond, [&]() {
          if (L) {
            il.AddInstruction(il.SetRegister(4, REG_R0 + rt, il.Register(4, REG_S0 + sm)));
            il.AddInstruction(il.SetRegister(4, REG_R0 + rt2, il.Register(4, REG_S0 + sm + 1U)));
          } else {
            il.AddInstruction(il.SetRegister(4, REG_S0 + sm, il.Register(4, REG_R0 + rt)));
            il.AddInstruction(il.SetRegister(4, REG_S0 + sm + 1U, il.Register(4, REG_R0 + rt2)));
          }
        });
      } else {
        const uint32_t dm = (((w >> 5) & 1U) << 4) | (w & 0xFU);
        if (dm >= max_d) return false;
        cond_wrap(il, cond, [&]() {
          if (model == RegModel::SplitSingle) {
            const uint32_t s_lo = REG_S0 + 2U * dm;
            if (L) {
              il.AddInstruction(il.SetRegister(4, REG_R0 + rt, il.Register(4, s_lo)));
              il.AddInstruction(il.SetRegister(4, REG_R0 + rt2, il.Register(4, s_lo + 1U)));
            } else {
              il.AddInstruction(il.SetRegister(4, s_lo, il.Register(4, REG_R0 + rt)));
              il.AddInstruction(il.SetRegister(4, s_lo + 1U, il.Register(4, REG_R0 + rt2)));
            }
          } else {
            if (L) {
              il.AddInstruction(il.SetRegisterSplit(4, REG_R0 + rt2, REG_R0 + rt, il.Register(8, REG_D0 + dm)));
            } else {
              il.AddInstruction(il.SetRegister(8, REG_D0 + dm, il.RegisterSplit(4, REG_R0 + rt2, REG_R0 + rt)));
            }
          }
        });
      }
      return true;
    }

    // VLDR / VSTR
    if (P == 1U && W == 0U) {
      const int64_t off = static_cast<int64_t>(imm8) * 4 * (U ? 1 : -1);
      auto make_ea = [&]() -> ExprId {
        if (rn == 15U) return il.ConstPointer(4, static_cast<uint32_t>(addr + 8 + off));
        if (off == 0) return il.Register(4, REG_R0 + rn);
        if (off > 0) return il.Add(4, il.Register(4, REG_R0 + rn), il.Const(4, static_cast<uint64_t>(off)));
        return il.Sub(4, il.Register(4, REG_R0 + rn), il.Const(4, static_cast<uint64_t>(-off)));
      };
      if (is_double) {
        const uint32_t dd = (D << 4) | vd_f;
        if (dd >= max_d) return false;
        cond_wrap(il, cond, [&]() {
          if (L) il.AddInstruction(write_d(il, dd, il.Load(8, make_ea()), model));
          else il.AddInstruction(il.Store(8, make_ea(), read_d(il, dd, model, 0)));
        });
      } else {
        const uint32_t sd = (vd_f << 1) | D;
        cond_wrap(il, cond, [&]() {
          if (L) il.AddInstruction(il.SetRegister(4, REG_S0 + sd, il.Load(4, make_ea())));
          else il.AddInstruction(il.Store(4, make_ea(), il.Register(4, REG_S0 + sd)));
        });
      }
      return true;
    }

    // VPUSH / VPOP / VLDM / VSTM / FLDMX / FSTMX
    if ((P == 0U && U == 1U) || (P == 1U && U == 0U && W == 1U)) {
      const bool is_flx = is_double && ((imm8 & 1U) != 0U);
      const uint32_t start = is_double ? ((D << 4) | vd_f) : ((vd_f << 1) | D);
      const uint32_t count = is_double ? (imm8 / 2U) : imm8;
      const uint32_t byte_count = imm8 * 4U;
      if (count == 0U) return false;
      if (is_double && (count > 16U || start + count > max_d)) return false;
      if (!is_double && start + count > 32U) return false;

      cond_wrap(il, cond, [&]() {
        // VPUSH on SP
        if (rn == 13U && W == 1U && !L && P == 1U && U == 0U && !is_flx) {
          for (int i = static_cast<int>(count) - 1; i >= 0; --i) {
            const uint32_t r = start + static_cast<uint32_t>(i);
            if (!is_double) {
              il.AddInstruction(il.Push(4, il.Register(4, REG_S0 + r)));
            } else if (model == RegModel::SplitSingle) {
              const uint32_t s_lo = REG_S0 + 2U * r;
              il.AddInstruction(il.Push(4, il.Register(4, s_lo + 1U)));
              il.AddInstruction(il.Push(4, il.Register(4, s_lo)));
            } else {
              il.AddInstruction(il.Push(8, il.Register(8, REG_D0 + r)));
            }
          }
          return;
        }
        // VPOP on SP
        if (rn == 13U && W == 1U && L && P == 0U && U == 1U && !is_flx) {
          for (uint32_t i = 0; i < count; ++i) {
            const uint32_t r = start + i;
            if (!is_double) {
              il.AddInstruction(il.SetRegister(4, REG_S0 + r, il.Pop(4)));
            } else if (model == RegModel::SplitSingle) {
              const uint32_t s_lo = REG_S0 + 2U * r;
              il.AddInstruction(il.SetRegister(4, s_lo, il.Pop(4)));
              il.AddInstruction(il.SetRegister(4, s_lo + 1U, il.Pop(4)));
            } else {
              il.AddInstruction(il.SetRegister(8, REG_D0 + r, il.Pop(8)));
            }
          }
          return;
        }
        // General VLDM / VSTM / FLDMX / FSTMX
        const bool dec_before = (P == 1U && U == 0U);
        ExprId base = dec_before
            ? il.Sub(4, il.Register(4, REG_R0 + rn), il.Const(4, byte_count))
            : il.Register(4, REG_R0 + rn);
        il.AddInstruction(il.SetRegister(4, LLIL_TEMP(0), base));
        const uint32_t step = is_double ? 8U : 4U;
        for (uint32_t i = 0; i < count; ++i) {
          ExprId ea = (i == 0U)
              ? il.Register(4, LLIL_TEMP(0))
              : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, i * step));
          if (!is_double) {
            if (L) il.AddInstruction(il.SetRegister(4, REG_S0 + start + i, il.Load(4, ea)));
            else il.AddInstruction(il.Store(4, ea, il.Register(4, REG_S0 + start + i)));
          } else {
            if (L) il.AddInstruction(write_d(il, start + i, il.Load(8, ea), model));
            else il.AddInstruction(il.Store(8, ea, read_d(il, start + i, model, 2)));
          }
        }
        if (W) {
          ExprId wb = dec_before
              ? il.Register(4, LLIL_TEMP(0))
              : il.Add(4, il.Register(4, LLIL_TEMP(0)), il.Const(4, byte_count));
          il.AddInstruction(il.SetRegister(4, REG_R0 + rn, wb));
        }
      });
      return true;
    }
  }
  return false;
}

} // namespace armgame::vfpv2

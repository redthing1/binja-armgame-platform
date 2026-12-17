#include "arch/isa_filter.hpp"

namespace armgame {

bool is_valid_vfpv2_encoding(uint32_t w) {
  if (!is_arm32_vfp_encoding(w)) return false;
  const uint32_t cp = (w >> 8) & 0xFU;
  const bool is_double = (cp == 11U);
  const uint32_t top3 = (w >> 25) & 7U;

  // 1. VFPv2 data processing: cond 1110 ... 101x ... 0 ...
  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 0U) {
    // Reject VFPv3/v4 d16..d31 on cp11 (D=bit22, N=bit7, M=bit5 must be 0 when used as double reg).
    const uint32_t opc1 = (((w >> 23) & 1U) << 3) | (((w >> 20) & 3U) << 1) | ((w >> 6) & 1U);
    if (opc1 <= 8U) {
      // VMLA/VMLS/VNMLS/VNMLA/VMUL/VNMUL/VADD/VSUB/VDIV (bit23=0 for opc1 0..7; bit23=1,21:20=00,bit6=0 for VDIV)
      if (is_double && (((w >> 22) & 1U) || ((w >> 7) & 1U) || ((w >> 5) & 1U))) return false;
      return true;
    }
    if (opc1 == 0xFU) {
      // Unary / compare / convert
      const uint32_t opc2 = (w >> 16) & 0xFU;
      // Reject VFPv3 VMOV immediate (opc1 == 0xE / 0xF with bit6 == 0, already excluded since opc1==0xF has bit6==1)
      if (opc2 == 0U || opc2 == 1U) {
        // VMOV (reg), VABS, VNEG, VSQRT
        if (is_double && (((w >> 22) & 1U) || ((w >> 5) & 1U))) return false;
        return true;
      }
      if (opc2 == 4U || opc2 == 5U) {
        // VCMP, VCMPE (vs reg or #0.0)
        if (is_double && (((w >> 22) & 1U) || (opc2 == 4U && ((w >> 5) & 1U)))) return false;
        return true;
      }
      if (opc2 == 7U && ((w >> 7) & 1U) == 1U) {
        // VCVT f64<->f32
        if (!is_double && ((w >> 22) & 1U)) return false; // dd < 16
        if (is_double && ((w >> 5) & 1U)) return false;   // dm < 16
        return true;
      }
      if (opc2 == 8U) {
        // VCVT f32/f64 from s32/u32 (vm is always single)
        if (is_double && ((w >> 22) & 1U)) return false;
        return true;
      }
      if (opc2 == 12U || opc2 == 13U) {
        // VCVT/VCVTR u32/s32 from f32/f64 (vd is always single)
        if (is_double && ((w >> 5) & 1U)) return false;
        return true;
      }
      return false; // Reject VFPv3 fixed-point VCVT (opc2=10,11,14,15) and VFPv4 VRINT*/VMAXNM
    }
    return false; // Reject VFPv3 VMOV imm (opc1=0xE) and VFPv4 VFMA/VFMS/VFNMA/VFNMS (opc1=0x9..0xD)
  }

  // 2. VFPv2 32-bit ARM<->VFP transfer & VMRS/VMSR: cond 1110 ... 101x ... 1 ...
  if (top3 == 7U && ((w >> 24) & 1U) == 0U && ((w >> 4) & 1U) == 1U) {
    const uint32_t opc1 = (w >> 21) & 7U;
    if (!is_double) {
      if (opc1 == 0U) return ((w >> 5) & 3U) == 0U && (w & 0xFU) == 0U; // VMOV sN <-> rT
      if (opc1 == 7U) {
        if (((w >> 5) & 7U) != 0U || (w & 0xFU) != 0U) return false;
        const uint32_t sreg = (w >> 16) & 0xFU;
        return sreg == 0U || sreg == 1U || sreg == 6U || sreg == 7U || sreg == 8U || sreg == 9U || sreg == 10U;
      }
      return false;
    } else {
      // VMOV dN[0/1] <-> rT (FMDLR/FMRDL opc1=0, FMDHR/FMRDH opc1=2; N=bit7 must be 0 for d0..d15)
      if ((opc1 == 0U || opc1 == 2U) && ((w >> 7) & 1U) == 0U && ((w >> 5) & 3U) == 0U && (w & 0xFU) == 0U) return true;
      return false;
    }
  }

  // 3. VFPv2 extension register load/store & 64-bit dual-ARM VMOV: cond 110 ... 101x
  if (top3 == 6U) {
    const uint32_t P = (w >> 24) & 1U;
    const uint32_t U = (w >> 23) & 1U;
    const uint32_t D = (w >> 22) & 1U;
    const uint32_t W = (w >> 21) & 1U;
    const uint32_t imm8 = w & 0xFFU;

    // 64-bit VMOV (two ARM regs <-> sM,sM+1 or dM): P=0, U=0, D=1, W=0, bits[7:6]==0, bit4==1
    if (P == 0U && U == 0U && D == 1U && W == 0U) {
      if (((w >> 6) & 3U) != 0U || ((w >> 4) & 1U) != 1U) return false;
      if (is_double) {
        if ((w >> 5) & 1U) return false; // d0..d15 only
      } else {
        const uint32_t sm = ((w & 0xFU) << 1) | ((w >> 5) & 1U);
        if (sm + 1U >= 32U) return false;
      }
      return true;
    }
    // VLDR / VSTR: P=1, W=0
    if (P == 1U && W == 0U) {
      if (is_double && D != 0U) return false; // d0..d15 only
      return true;
    }
    // VLDM / VSTM / VPUSH / VPOP / FLDMX / FSTMX: (P=0,U=1) or (P=1,U=0,W=1)
    if ((P == 0U && U == 1U) || (P == 1U && U == 0U && W == 1U)) {
      if (imm8 == 0U) return false;
      if (is_double) {
        if (D != 0U) return false; // d0..d15 only
        const uint32_t dd = (w >> 12) & 0xFU;
        const uint32_t dcount = imm8 / 2U;
        if (dcount == 0U || dd + dcount > 16U) return false;
      } else {
        const uint32_t sd = (((w >> 12) & 0xFU) << 1) | D;
        if (sd + imm8 > 32U) return false;
      }
      return true;
    }
    return false;
  }

  return false;
}

bool is_valid_arm32_encoding(IsaProfile profile, uint32_t w) {
  const uint32_t cond = w >> 28;

  // === Unconditional encoding space (cond == 0xF) ===
  if (cond == 0xFU) {
    if (profile == IsaProfile::Armv4T) return false;

    const uint32_t cp = (w >> 8) & 0xFU;
    // ARMv5TE+ unconditional encodings:
    // BLX (immediate)
    if ((w & 0x0E000000U) == 0x0A000000U) return true;
    // PLD (cache preload)
    if ((w & 0x0D70F000U) == 0x0550F000U) {
      if (((w >> 25) & 1U) == 0U || ((w >> 4) & 1U) == 0U) return true;
      return false;
    }
    // Coprocessor 2: LDC2/STC2 (excluding MCRR2/MRRC2 on v5TE), CDP2/MCR2/MRC2 (non-VFP)
    if ((w & 0x0E000000U) == 0x0C000000U && cp != 10U && cp != 11U) {
      const uint32_t pudw = (w >> 21) & 0xFU;
      if (pudw == 0U) return false;
      if (pudw == 2U) return profile == IsaProfile::Armv6KVfpv2; // MCRR2/MRRC2 is ARMv6+
      return true;
    }
    if ((w & 0x0F000000U) == 0x0E000000U && cp != 10U && cp != 11U) return true;

    if (profile == IsaProfile::Armv5TE) return false;

    // ARMv6K additional unconditional encodings:
    // CPS: 1111 0001 0000 imod[1:0] mmod 0 0000 0000 0000 A I F 0 mode[4:0]
    if ((w & 0x0FF1FE20U) == 0x01000000U) return true;
    // SETEND: 1111 0001 0000 0001 0000 00 E 0 0000 0000
    if ((w & 0x0FFFFDFFU) == 0x01010000U) return true;
    // SRS: 1111 100 P U 1 W 0 1101 0000 0101 000 mode[4:0]
    if ((w & 0x0E5FFFE0U) == 0x084D0500U) return true;
    // RFE: 1111 100 P U 0 W 1 Rn 0000 1010 0000 0000
    if ((w & 0x0E50FFFFU) == 0x08100A00U) return true;
    // CLREX (ARMv6K)
    if (w == 0xF57FF01FU) return true;

    // Reject all NEON, ARMv7 DMB/DSB/ISB, PLI, etc.
    return false;
  }

  // === Conditional encoding space (cond != 0xF) ===
  const uint32_t top3 = (w >> 25) & 7U;

  // 000: Data processing reg, multiplies, extra load/store, misc
  if (top3 == 0U) {
    const uint32_t bit7 = (w >> 7) & 1U;
    const uint32_t bit4 = (w >> 4) & 1U;
    if (bit7 == 1U && bit4 == 1U) {
      const uint32_t op2 = (w >> 5) & 3U;
      if (op2 == 0U) {
        const uint32_t op = (w >> 20) & 0x1FU;
        // MLS is ARMv6T2/v7
        if (op == 0x06U) return false;
        // UMAAL is ARMv6+
        if (op == 0x04U && profile != IsaProfile::Armv6KVfpv2) return false;
        // LDREX/STREX family (bits[24:23]==11) is ARMv6/v6K+
        if ((op & 0x18U) == 0x18U && profile != IsaProfile::Armv6KVfpv2) return false;
        return true;
      }
      // Extra load/store: LDRH/STRH/LDRSB/LDRSH/LDRD/STRD
      const uint32_t P = (w >> 24) & 1U;
      const uint32_t W = (w >> 21) & 1U;
      const uint32_t L = (w >> 20) & 1U;
      // Unprivileged halfword (LDRHT/STRHT/LDRSBT/LDRSHT: P=0, W=1) is ARMv6T2/v7
      if (P == 0U && W == 1U) return false;
      // LDRD/STRD (L=0, op2 in {2,3}) is ARMv5TE+
      if (L == 0U && op2 >= 2U && profile == IsaProfile::Armv4T) return false;
      return true;
    }

    // Misc instructions: bits[24:23]==10, bit20==0
    if (((w >> 23) & 3U) == 2U && ((w >> 20) & 1U) == 0U) {
      const uint32_t op2 = (w >> 4) & 0xFU;
      const uint32_t op = (w >> 21) & 3U;
      if (op2 == 0U) return true; // MRS / MSR (reg)
      if (op2 == 1U) {
        if (op == 1U) return true;                                  // BX (ARMv4T+)
        if (op == 3U) return profile != IsaProfile::Armv4T;         // CLZ (ARMv5T+)
        return false;
      }
      if (op2 == 2U) return profile == IsaProfile::Armv6KVfpv2;     // BXJ (ARMv5TEJ/ARMv6K; ARM946E-S lacks Jazelle)
      if (op2 == 3U) return profile != IsaProfile::Armv4T;          // BLX reg (ARMv5T+)
      if (op2 == 5U) return profile != IsaProfile::Armv4T;          // QADD/QSUB/QDADD/QDSUB (ARMv5TE+)
      if (op2 == 7U) {
        if (op == 1U) return profile != IsaProfile::Armv4T;         // BKPT (ARMv5T+)
        return false;                                               // Reject SMC/HVC/ERET
      }
      if (bit7 == 1U && bit4 == 0U) {
        // Halfword DSP multiplies (SMLAxy, SMLAWy, SMULWy, SMLALxy, SMULxy) are ARMv5TE+
        return profile != IsaProfile::Armv4T;
      }
      return false;
    }
    return true;
  }

  // 001: Data processing immediate, MOVW/MOVT, MSR imm, hints
  if (top3 == 1U) {
    if (((w >> 23) & 3U) == 2U && ((w >> 20) & 1U) == 0U) {
      const uint32_t op = (w >> 21) & 3U;
      if (op == 0U || op == 2U) return false; // MOVW / MOVT are ARMv6T2/v7
      if (op == 1U && ((w >> 16) & 0xFU) == 0U) {
        // ARMv6K hints: NOP(0), YIELD(1), WFE(2), WFI(3), SEV(4); bits[15:12]==0xF, bits[11:8]==0
        if (profile != IsaProfile::Armv6KVfpv2) return false;
        return ((w >> 12) & 0xFU) == 0xFU && (w & 0x0FFFU) <= 4U;
      }
      return true; // MSR immediate
    }
    return true;
  }

  // 011: Load/store register offset & Media instructions
  if (top3 == 3U) {
    if (((w >> 4) & 1U) == 1U) {
      // Media instructions are ARMv6+ only
      if (profile != IsaProfile::Armv6KVfpv2) return false;
      // Reject ARMv7-only media instructions
      if ((w & 0x0FD000F0U) == 0x07100010U) return false; // SDIV / UDIV
      if ((w & 0x0FFF0FF0U) == 0x06FF0F30U) return false; // RBIT
      if ((w & 0x0FA00070U) == 0x07A00050U) return false; // SBFX / UBFX
      if ((w & 0x0FE00070U) == 0x07C00010U) return false; // BFC / BFI
      return true;
    }
    return true;
  }

  // 110: Coprocessor load/store & MCRR/MRRC
  if (top3 == 6U) {
    const uint32_t cp = (w >> 8) & 0xFU;
    if (cp == 10U || cp == 11U) {
      return profile == IsaProfile::Armv6KVfpv2 && is_valid_vfpv2_encoding(w);
    }
    const uint32_t pudw = (w >> 21) & 0xFU;
    if (pudw == 0U) return false;
    if (pudw == 2U && profile == IsaProfile::Armv4T) return false; // MCRR/MRRC is ARMv5TE+
    return true;
  }

  // 111: Coprocessor data/reg transfer & SWI/SVC
  if (top3 == 7U) {
    if (((w >> 24) & 1U) == 1U) return true; // SWI / SVC
    const uint32_t cp = (w >> 8) & 0xFU;
    if (cp == 10U || cp == 11U) {
      return profile == IsaProfile::Armv6KVfpv2 && is_valid_vfpv2_encoding(w);
    }
    return true;
  }

  // 010 (load/store imm), 100 (LDM/STM), 101 (B/BL)
  return true;
}

bool is_valid_thumb16_encoding(IsaProfile profile, uint16_t hw) {
  // Reject Thumb-2-only 16-bit encodings across all Thumb-1 profiles:
  // CBZ / CBNZ (0xB1xx, 0xB3xx, 0xB9xx, 0xBBxx)
  if ((hw & 0xF500U) == 0xB100U) return false;
  // IT block and Thumb-2 16-bit hints (0xBF00..0xBFFF)
  if ((hw & 0xFF00U) == 0xBF00U) return false;

  // ARMv6-only 16-bit Thumb encodings (reject on ARMv4T & ARMv5TE):
  // SXTH / SXTB / UXTH / UXTB (0xB200..0xB2FF)
  if ((hw & 0xFF00U) == 0xB200U) return profile == IsaProfile::Armv6KVfpv2;
  // REV / REV16 / REVSH (0xBA00..0xBA7F, 0xBAC0..0xBAFF; 0xBA80..0xBABF undefined)
  if ((hw & 0xFF00U) == 0xBA00U) {
    if ((hw & 0x00C0U) == 0x0080U) return false;
    return profile == IsaProfile::Armv6KVfpv2;
  }
  // SETEND (0xB650 / 0xB658) & CPS (0xB660..0xB67F, bit 3 == 0)
  if ((hw & 0xFF00U) == 0xB600U) {
    if (profile != IsaProfile::Armv6KVfpv2) return false;
    return ((hw & 0xFFF7U) == 0xB650U) || ((hw & 0xFFE8U) == 0xB660U);
  }

  // ARMv5T-only 16-bit Thumb encodings (reject on ARMv4T):
  // BLX Rm (0x4780..0x47FF, bits[2:0] == 0)
  if ((hw & 0xFF80U) == 0x4780U) {
    if ((hw & 7U) != 0U) return false;
    return profile != IsaProfile::Armv4T;
  }
  // BKPT (0xBE00..0xBEFF)
  if ((hw & 0xFF00U) == 0xBE00U) return profile != IsaProfile::Armv4T;

  return true;
}

} // namespace armgame

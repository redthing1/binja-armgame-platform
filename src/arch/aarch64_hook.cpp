#include "arch/aarch64_hook.hpp"

#include <algorithm>

#include "arch/cp15_intrinsics.hpp"
#include "util.hpp"

namespace armgame {

using namespace BinaryNinja;

Aarch64TlsHook::Aarch64TlsHook(Architecture* base) : ArchitectureHook(base) {
  // ARMv8-A §C1.2.4: scalar writes to Bn/Hn/Sn/Dn always zero-extend into 128-bit Vn
  // (vector lane writes like `ins v0.s[0], w0` use REG_V0_S0..V31_D1, not Bn/Hn/Sn/Dn).
  // Keep callee-saved d8..d15 as NoExtend so BN's `__saved_v8..v15` recognizer matches
  // bare `d8..d15 = var` restores without an intervening MLIL_ZX wrapper.
  static constexpr char kPrefixes[] = {'b', 'h', 's'};
  for (char pfx : kPrefixes) {
    for (uint32_t i = 0; i < 32U; ++i) {
      const uint32_t rid = base->GetRegisterByName(std::string(1, pfx) + std::to_string(i));
      if (rid != BN_INVALID_REGISTER) m_scalar_fp_regs.insert(rid);
    }
  }
  for (uint32_t i = 0; i < 32U; ++i) {
    if (i < 8U || i > 15U) {
      const uint32_t did = base->GetRegisterByName("d" + std::to_string(i));
      if (did != BN_INVALID_REGISTER) m_scalar_fp_regs.insert(did);
    }
    m_v[i] = base->GetRegisterByName("v" + std::to_string(i));
  }
  m_syscall_info = base->GetRegisterByName("syscall_info");
}

std::vector<uint32_t> Aarch64TlsHook::GetFullWidthRegisters() {
  auto regs = ArchitectureHook::GetFullWidthRegisters();
  if (m_syscall_info != BN_INVALID_REGISTER &&
      std::find(regs.begin(), regs.end(), m_syscall_info) == regs.end()) {
    regs.push_back(m_syscall_info);
  }
  return regs;
}

BNRegisterInfo Aarch64TlsHook::GetRegisterInfo(uint32_t reg) {
  BNRegisterInfo info = ArchitectureHook::GetRegisterInfo(reg);
  if (m_scalar_fp_regs.count(reg) != 0U) {
    info.extend = ZeroExtendToFullWidth;
  }
  return info;
}

bool Aarch64TlsHook::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                              LowLevelILFunction& il) {
  // ARMv8-A §C1.2.4: 64-bit scalar FP loads into callee-saved d8..d15 always zero bits 64..127 of v8..v15.
  // Pre-clearing `vN = 0` before the 64-bit `dN = [addr]` load prevents PartialAccessAnalysis PHI merges
  // across branches without wrapping the load in MLIL_ZX, allowing BN's `__saved_v8..v15` pass to
  // eliminate AAPCS64 callee-save pairs cleanly.
  if (len >= 4) {
    const uint32_t w = rd_u32_le(data);
    uint32_t clear_regs[2] = {0, 0};
    size_t clear_count = 0;
    auto queue_clear = [&](uint32_t rt) {
      if (rt >= 8U && rt <= 15U && m_v[rt] != BN_INVALID_REGISTER) {
        if (clear_count == 0 || clear_regs[0] != m_v[rt]) {
          clear_regs[clear_count++] = m_v[rt];
        }
      }
    };
    if ((w & 0xFFC00000U) == 0xFD400000U || // LDR Dt, [Xn|SP, #pimm]
        (w & 0xFFE00400U) == 0xFC400400U || // LDR Dt, [Xn|SP], #simm / [Xn|SP, #simm]!
        (w & 0xFFE00C00U) == 0xFC400000U || // LDUR Dt, [Xn|SP, #simm]
        (w & 0xFFE04C00U) == 0xFC604800U || // LDR Dt, [Xn|SP, Xm/Wm] (option<1> == 1)
        (w & 0xFF000000U) == 0x5C000000U) { // LDR Dt, label
      queue_clear(w & 31U);
    } else if ((w & 0xFE400000U) == 0x6C400000U) { // LDP/LDNP Dt1, Dt2, [...]
      queue_clear(w & 31U);
      queue_clear((w >> 10) & 31U);
    }
    if (clear_count > 0) {
      // Confirm base decoder accepts the instruction before mutating `il`.
      InstructionInfo info;
      if (ArchitectureHook::GetInstructionInfo(data, addr, len, info) && info.length == 4) {
        for (size_t i = 0; i < clear_count; ++i) {
          il.AddInstruction(il.SetRegister(16, clear_regs[i], il.Const(16, 0)));
        }
      }
    }
  }
  return ArchitectureHook::GetInstructionLowLevelIL(data, addr, len, il);
}

std::vector<uint32_t> Aarch64TlsHook::GetAllIntrinsics() {
  auto v = ArchitectureHook::GetAllIntrinsics();
  v.push_back(cp15::INTRIN_NX_GET_TLS);
  return v;
}

std::string Aarch64TlsHook::GetIntrinsicName(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX_GET_TLS) return "__nx_get_tls";
  return ArchitectureHook::GetIntrinsicName(intrinsic);
}

std::vector<NameAndType> Aarch64TlsHook::GetIntrinsicInputs(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX_GET_TLS) return {};
  return ArchitectureHook::GetIntrinsicInputs(intrinsic);
}

std::vector<Confidence<Ref<Type>>> Aarch64TlsHook::GetIntrinsicOutputs(uint32_t intrinsic) {
  if (intrinsic == cp15::INTRIN_NX_GET_TLS) {
    Ref<NamedTypeReference> ntr = new NamedTypeReference(StructNamedTypeClass, "nx.NxThreadLocalRegion",
                                                         QualifiedName("NxThreadLocalRegion"));
    return {Type::PointerType(8, Type::NamedType(ntr))};
  }
  return ArchitectureHook::GetIntrinsicOutputs(intrinsic);
}

} // namespace armgame

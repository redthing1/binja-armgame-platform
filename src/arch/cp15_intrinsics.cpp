#include "arch/cp15_intrinsics.hpp"

#include "armv7.h"
#include "il.h"
#include "lowlevelilinstruction.h"

namespace armgame::cp15 {

using namespace BinaryNinja;
using namespace armv7;

namespace {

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

void append_profile_intrinsics(IsaProfile profile, std::vector<uint32_t>& out) {
  if (profile == IsaProfile::Armv6KVfpv2) {
    out.push_back(INTRIN_CTR_GET_TLS);
    out.push_back(INTRIN_ARM11_DSB);
    out.push_back(INTRIN_ARM11_DMB);
    out.push_back(INTRIN_ARM11_ISB);
    out.push_back(INTRIN_ARM11_MPIDR);
  } else if (profile == IsaProfile::Armv5TE) {
    out.push_back(INTRIN_CP15_DRAIN_WB);
    out.push_back(INTRIN_CP15_WFI);
    out.push_back(INTRIN_CP15_ICACHE_INV);
    out.push_back(INTRIN_CP15_DCACHE_INV);
    out.push_back(INTRIN_CP15_DCACHE_CLEAN_INV);
    out.push_back(INTRIN_CP15_READ_SCTLR);
    out.push_back(INTRIN_CP15_WRITE_SCTLR);
    out.push_back(INTRIN_CP15_SET_DTCM);
    out.push_back(INTRIN_CP15_SET_ITCM);
    out.push_back(INTRIN_CP15_SET_PU_REGION);
  }
}

bool is_custom_intrinsic(uint32_t id) { return id >= 0x10000U; }

std::string intrinsic_name(uint32_t id) {
  switch (id) {
    case INTRIN_CTR_GET_TLS: return "__ctr_get_tls";
    case INTRIN_ARM11_DSB: return "__dsb";
    case INTRIN_ARM11_DMB: return "__dmb";
    case INTRIN_ARM11_ISB: return "__isb";
    case INTRIN_ARM11_MPIDR: return "__mpidr";
    case INTRIN_CP15_DRAIN_WB: return "__cp15_drain_write_buffer";
    case INTRIN_CP15_WFI: return "__cp15_wfi";
    case INTRIN_CP15_ICACHE_INV: return "__cp15_icache_invalidate";
    case INTRIN_CP15_DCACHE_INV: return "__cp15_dcache_invalidate";
    case INTRIN_CP15_DCACHE_CLEAN_INV: return "__cp15_dcache_clean_invalidate";
    case INTRIN_CP15_READ_SCTLR: return "__cp15_read_sctlr";
    case INTRIN_CP15_WRITE_SCTLR: return "__cp15_write_sctlr";
    case INTRIN_CP15_SET_DTCM: return "__cp15_set_dtcm";
    case INTRIN_CP15_SET_ITCM: return "__cp15_set_itcm";
    case INTRIN_CP15_SET_PU_REGION: return "__cp15_set_pu_region";
    default: return "";
  }
}

std::vector<NameAndType> intrinsic_inputs(uint32_t id) {
  auto u32 = Type::IntegerType(4, false);
  switch (id) {
    case INTRIN_CP15_ICACHE_INV:
    case INTRIN_CP15_DCACHE_INV:
    case INTRIN_CP15_DCACHE_CLEAN_INV:
      return {NameAndType("addr", u32)};
    case INTRIN_CP15_WRITE_SCTLR:
    case INTRIN_CP15_SET_DTCM:
    case INTRIN_CP15_SET_ITCM:
      return {NameAndType("val", u32)};
    case INTRIN_CP15_SET_PU_REGION:
      return {NameAndType("region", u32), NameAndType("config", u32)};
    default:
      return {};
  }
}

std::vector<Confidence<Ref<Type>>> intrinsic_outputs(uint32_t id) {
  auto u32 = Type::IntegerType(4, false);
  switch (id) {
    case INTRIN_CTR_GET_TLS: {
      auto ntr = new NamedTypeReference(StructNamedTypeClass, "ctr.CtrThreadLocalRegion",
                                        QualifiedName("CtrThreadLocalRegion"));
      return {Type::PointerType(4, Type::NamedType(ntr))};
    }
    case INTRIN_ARM11_MPIDR:
    case INTRIN_CP15_READ_SCTLR:
      return {u32};
    default:
      return {};
  }
}

bool lift_arm32_cp15(IsaProfile profile, LowLevelILFunction& il, uint32_t w) {
  const uint32_t cond = w >> 28;
  if (cond == 0xFU) return false;
  // MRC / MCR p15: cond 1110 opc1[23:21] L[20] CRn[19:16] Rt[15:12] 1111 opc2[7:5] 1 CRm[3:0]
  if ((w & 0x0F000F10U) != 0x0E000F10U) return false;

  const bool is_mrc = ((w >> 20) & 1U) != 0U;
  const uint32_t opc1 = (w >> 21) & 7U;
  const uint32_t crn = (w >> 16) & 0xFU;
  const uint32_t rt = (w >> 12) & 0xFU;
  const uint32_t opc2 = (w >> 5) & 7U;
  const uint32_t crm = w & 0xFU;

  if (opc1 != 0U) return false;

  if (profile == IsaProfile::Armv6KVfpv2) {
    if (!is_mrc && crn == 7U && crm == 10U && opc2 == 4U) {
      cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, INTRIN_ARM11_DSB, {})); });
      return true;
    }
    if (!is_mrc && crn == 7U && crm == 10U && opc2 == 5U) {
      cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, INTRIN_ARM11_DMB, {})); });
      return true;
    }
    if (!is_mrc && crn == 7U && crm == 5U && opc2 == 4U) {
      cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, INTRIN_ARM11_ISB, {})); });
      return true;
    }
    if (is_mrc && crn == 0U && crm == 0U && opc2 == 5U && rt != 15U) {
      cond_wrap(il, cond, [&]() {
        il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(REG_R0 + rt)}, INTRIN_ARM11_MPIDR, {}));
      });
      return true;
    }
    return false;
  }

  if (profile == IsaProfile::Armv5TE) {
    if (!is_mrc && crn == 7U && crm == 10U && opc2 == 4U) {
      cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, INTRIN_CP15_DRAIN_WB, {})); });
      return true;
    }
    if (!is_mrc && crn == 7U && crm == 0U && opc2 == 4U) {
      cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, INTRIN_CP15_WFI, {})); });
      return true;
    }
    if (!is_mrc && crn == 7U && crm == 5U && (opc2 == 0U || opc2 == 1U)) {
      cond_wrap(il, cond, [&]() {
        il.AddInstruction(il.Intrinsic({}, INTRIN_CP15_ICACHE_INV, {il.Register(4, REG_R0 + rt)}));
      });
      return true;
    }
    if (!is_mrc && crn == 7U && crm == 6U && (opc2 == 0U || opc2 == 1U)) {
      cond_wrap(il, cond, [&]() {
        il.AddInstruction(il.Intrinsic({}, INTRIN_CP15_DCACHE_INV, {il.Register(4, REG_R0 + rt)}));
      });
      return true;
    }
    if (!is_mrc && crn == 7U && crm == 14U && (opc2 == 1U || opc2 == 2U)) {
      cond_wrap(il, cond, [&]() {
        il.AddInstruction(il.Intrinsic({}, INTRIN_CP15_DCACHE_CLEAN_INV, {il.Register(4, REG_R0 + rt)}));
      });
      return true;
    }
    if (crn == 1U && crm == 0U && opc2 == 0U && rt != 15U) {
      cond_wrap(il, cond, [&]() {
        if (is_mrc) {
          il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(REG_R0 + rt)}, INTRIN_CP15_READ_SCTLR, {}));
        } else {
          il.AddInstruction(il.Intrinsic({}, INTRIN_CP15_WRITE_SCTLR, {il.Register(4, REG_R0 + rt)}));
        }
      });
      return true;
    }
    if (!is_mrc && crn == 9U && crm == 1U && (opc2 == 0U || opc2 == 1U)) {
      const uint32_t intrin = (opc2 == 0U) ? INTRIN_CP15_SET_DTCM : INTRIN_CP15_SET_ITCM;
      cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, intrin, {il.Register(4, REG_R0 + rt)})); });
      return true;
    }
    if (!is_mrc && crn == 6U && crm <= 7U && opc2 == 0U) {
      cond_wrap(il, cond, [&]() {
        il.AddInstruction(
            il.Intrinsic({}, INTRIN_CP15_SET_PU_REGION, {il.Const(4, crm), il.Register(4, REG_R0 + rt)}));
      });
      return true;
    }
  }
  return false;
}

} // namespace armgame::cp15

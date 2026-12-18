#include "arch/cp15_intrinsics.hpp"

#include "arch/armv7_disasm.hpp"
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
    for (uint32_t id : {INTRIN_CTR_GET_TLS, INTRIN_ARM11_DSB, INTRIN_ARM11_DMB, INTRIN_ARM11_ISB,
                        INTRIN_ARM11_MPIDR, INTRIN_ARM11_WFI, INTRIN_ARM11_TPIDRURW}) {
      out.push_back(id);
    }
  } else if (profile == IsaProfile::Armv5TE) {
    for (uint32_t id = INTRIN_CP15_DRAIN_WB; id <= INTRIN_CP15_DCACHE_CLEAN_INV_INDEX; ++id) {
      out.push_back(id);
    }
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
    case INTRIN_ARM11_WFI: return "__wfi";
    case INTRIN_ARM11_TPIDRURW: return "__tpidrurw";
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
    case INTRIN_CP15_ICACHE_INV_ALL: return "__cp15_icache_invalidate_all";
    case INTRIN_CP15_DCACHE_INV_ALL: return "__cp15_dcache_invalidate_all";
    case INTRIN_CP15_DCACHE_CLEAN: return "__cp15_dcache_clean";
    case INTRIN_CP15_DCACHE_CLEAN_INDEX: return "__cp15_dcache_clean_index";
    case INTRIN_CP15_DCACHE_INV_INDEX: return "__cp15_dcache_invalidate_index";
    case INTRIN_CP15_ICACHE_PREFETCH: return "__cp15_icache_prefetch";
    case INTRIN_CP15_GET_DTCM: return "__cp15_get_dtcm";
    case INTRIN_CP15_GET_ITCM: return "__cp15_get_itcm";
    case INTRIN_CP15_GET_PU_REGION: return "__cp15_get_pu_region";
    case INTRIN_CP15_GET_PU_DCACHE: return "__cp15_get_pu_dcache";
    case INTRIN_CP15_SET_PU_DCACHE: return "__cp15_set_pu_dcache";
    case INTRIN_CP15_GET_PU_ICACHE: return "__cp15_get_pu_icache";
    case INTRIN_CP15_SET_PU_ICACHE: return "__cp15_set_pu_icache";
    case INTRIN_CP15_GET_PU_WRITEBUF: return "__cp15_get_pu_writebuf";
    case INTRIN_CP15_SET_PU_WRITEBUF: return "__cp15_set_pu_writebuf";
    case INTRIN_CP15_GET_PU_DATA_PERM: return "__cp15_get_pu_data_perm";
    case INTRIN_CP15_SET_PU_DATA_PERM: return "__cp15_set_pu_data_perm";
    case INTRIN_CP15_GET_PU_CODE_PERM: return "__cp15_get_pu_code_perm";
    case INTRIN_CP15_SET_PU_CODE_PERM: return "__cp15_set_pu_code_perm";
    case INTRIN_CP15_READ_ID: return "__cp15_read_id";
    case INTRIN_CP15_READ_CACHE_TYPE: return "__cp15_read_cache_type";
    case INTRIN_CP15_READ_TCM_SIZE: return "__cp15_read_tcm_size";
    case INTRIN_CP15_GET_TRACE_PID: return "__cp15_get_trace_pid";
    case INTRIN_CP15_SET_TRACE_PID: return "__cp15_set_trace_pid";
    case INTRIN_CP15_GET_DCACHE_LOCK: return "__cp15_get_dcache_lockdown";
    case INTRIN_CP15_SET_DCACHE_LOCK: return "__cp15_set_dcache_lockdown";
    case INTRIN_CP15_GET_ICACHE_LOCK: return "__cp15_get_icache_lockdown";
    case INTRIN_CP15_SET_ICACHE_LOCK: return "__cp15_set_icache_lockdown";
    case INTRIN_CP15_DCACHE_CLEAN_INV_INDEX: return "__cp15_dcache_clean_invalidate_index";
    default: return "";
  }
}

std::vector<NameAndType> intrinsic_inputs(uint32_t id) {
  auto u32 = Type::IntegerType(4, false);
  switch (id) {
    case INTRIN_CP15_ICACHE_INV:
    case INTRIN_CP15_DCACHE_INV:
    case INTRIN_CP15_DCACHE_CLEAN:
    case INTRIN_CP15_DCACHE_CLEAN_INV:
    case INTRIN_CP15_ICACHE_PREFETCH:
      return {NameAndType("addr", u32)};
    case INTRIN_CP15_DCACHE_CLEAN_INDEX:
    case INTRIN_CP15_DCACHE_INV_INDEX:
    case INTRIN_CP15_DCACHE_CLEAN_INV_INDEX:
      return {NameAndType("index", u32)};
    case INTRIN_CP15_WRITE_SCTLR:
    case INTRIN_CP15_SET_DTCM:
    case INTRIN_CP15_SET_ITCM:
    case INTRIN_CP15_SET_PU_DCACHE:
    case INTRIN_CP15_SET_PU_ICACHE:
    case INTRIN_CP15_SET_PU_WRITEBUF:
    case INTRIN_CP15_SET_PU_DATA_PERM:
    case INTRIN_CP15_SET_PU_CODE_PERM:
    case INTRIN_CP15_SET_TRACE_PID:
    case INTRIN_CP15_SET_DCACHE_LOCK:
    case INTRIN_CP15_SET_ICACHE_LOCK:
      return {NameAndType("val", u32)};
    case INTRIN_CP15_GET_PU_REGION:
      return {NameAndType("region", u32)};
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
      Ref<NamedTypeReference> ntr = new NamedTypeReference(StructNamedTypeClass, "ctr.CtrThreadLocalRegion",
                                                           QualifiedName("CtrThreadLocalRegion"));
      return {Type::PointerType(4, Type::NamedType(ntr))};
    }
    case INTRIN_ARM11_MPIDR:
    case INTRIN_ARM11_TPIDRURW:
    case INTRIN_CP15_READ_SCTLR:
    case INTRIN_CP15_GET_DTCM:
    case INTRIN_CP15_GET_ITCM:
    case INTRIN_CP15_GET_PU_REGION:
    case INTRIN_CP15_GET_PU_DCACHE:
    case INTRIN_CP15_GET_PU_ICACHE:
    case INTRIN_CP15_GET_PU_WRITEBUF:
    case INTRIN_CP15_GET_PU_DATA_PERM:
    case INTRIN_CP15_GET_PU_CODE_PERM:
    case INTRIN_CP15_READ_ID:
    case INTRIN_CP15_READ_CACHE_TYPE:
    case INTRIN_CP15_READ_TCM_SIZE:
    case INTRIN_CP15_GET_TRACE_PID:
    case INTRIN_CP15_GET_DCACHE_LOCK:
    case INTRIN_CP15_GET_ICACHE_LOCK:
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

  auto emit_noarg = [&](uint32_t id) {
    cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, id, {})); });
    return true;
  };
  auto emit_read = [&](uint32_t id) {
    if (rt == 15U) return false;
    cond_wrap(il, cond, [&]() {
      il.AddInstruction(il.Intrinsic({RegisterOrFlag::Register(REG_R0 + rt)}, id, {}));
    });
    return true;
  };
  auto emit_write = [&](uint32_t id) {
    cond_wrap(il, cond, [&]() { il.AddInstruction(il.Intrinsic({}, id, {il.Register(4, REG_R0 + rt)})); });
    return true;
  };

  if (profile == IsaProfile::Armv6KVfpv2) {
    if (!is_mrc && crn == 7U && crm == 10U && opc2 == 4U) return emit_noarg(INTRIN_ARM11_DSB);
    if (!is_mrc && crn == 7U && crm == 10U && opc2 == 5U) return emit_noarg(INTRIN_ARM11_DMB);
    if (!is_mrc && crn == 7U && crm == 5U && opc2 == 4U) return emit_noarg(INTRIN_ARM11_ISB);
    if (!is_mrc && crn == 7U && crm == 0U && opc2 == 4U) return emit_noarg(INTRIN_ARM11_WFI);
    if (is_mrc && crn == 0U && crm == 0U && opc2 == 5U) return emit_read(INTRIN_ARM11_MPIDR);
    if (is_mrc && crn == 13U && crm == 0U && opc2 == 2U) return emit_read(INTRIN_ARM11_TPIDRURW);
    return false;
  }

  if (profile == IsaProfile::Armv5TE) {
    // c0: ID / Cache Type / TCM Size
    if (is_mrc && crn == 0U && crm == 0U) {
      if (opc2 == 0U) return emit_read(INTRIN_CP15_READ_ID);
      if (opc2 == 1U) return emit_read(INTRIN_CP15_READ_CACHE_TYPE);
      if (opc2 == 2U) return emit_read(INTRIN_CP15_READ_TCM_SIZE);
    }
    // c1: Control register (SCTLR)
    if (crn == 1U && crm == 0U && opc2 == 0U) {
      return is_mrc ? emit_read(INTRIN_CP15_READ_SCTLR) : emit_write(INTRIN_CP15_WRITE_SCTLR);
    }
    // c2: PU Cacheability (data=opc2 0, code=opc2 1)
    if (crn == 2U && crm == 0U && (opc2 == 0U || opc2 == 1U)) {
      if (opc2 == 0U) return is_mrc ? emit_read(INTRIN_CP15_GET_PU_DCACHE) : emit_write(INTRIN_CP15_SET_PU_DCACHE);
      return is_mrc ? emit_read(INTRIN_CP15_GET_PU_ICACHE) : emit_write(INTRIN_CP15_SET_PU_ICACHE);
    }
    // c3: PU Data Write-Bufferability
    if (crn == 3U && crm == 0U && opc2 == 0U) {
      return is_mrc ? emit_read(INTRIN_CP15_GET_PU_WRITEBUF) : emit_write(INTRIN_CP15_SET_PU_WRITEBUF);
    }
    // c5: PU Access Permissions (legacy opc2=0/1 and extended opc2=2/3)
    if (crn == 5U && crm == 0U && opc2 <= 3U) {
      const bool is_code = (opc2 & 1U) != 0U;
      if (!is_code) return is_mrc ? emit_read(INTRIN_CP15_GET_PU_DATA_PERM) : emit_write(INTRIN_CP15_SET_PU_DATA_PERM);
      return is_mrc ? emit_read(INTRIN_CP15_GET_PU_CODE_PERM) : emit_write(INTRIN_CP15_SET_PU_CODE_PERM);
    }
    // c6: PU Region Base & Size (regions 0..7; opc2=0/1 alias on ARM946E-S)
    if (crn == 6U && crm <= 7U && opc2 <= 1U) {
      if (is_mrc) {
        if (rt == 15U) return false;
        cond_wrap(il, cond, [&]() {
          il.AddInstruction(
              il.Intrinsic({RegisterOrFlag::Register(REG_R0 + rt)}, INTRIN_CP15_GET_PU_REGION, {il.Const(4, crm)}));
        });
        return true;
      }
      cond_wrap(il, cond, [&]() {
        il.AddInstruction(
            il.Intrinsic({}, INTRIN_CP15_SET_PU_REGION, {il.Const(4, crm), il.Register(4, REG_R0 + rt)}));
      });
      return true;
    }
    // c7: Cache & Write Buffer Maintenance / Wait For Interrupt
    if (!is_mrc && crn == 7U) {
      if ((crm == 0U && opc2 == 4U) || (crm == 8U && opc2 == 2U)) return emit_noarg(INTRIN_CP15_WFI);
      if (crm == 10U && opc2 == 4U) return emit_noarg(INTRIN_CP15_DRAIN_WB);
      if (crm == 5U && opc2 == 0U) return emit_noarg(INTRIN_CP15_ICACHE_INV_ALL);
      if (crm == 5U && opc2 == 1U) return emit_write(INTRIN_CP15_ICACHE_INV);
      if (crm == 6U && opc2 == 0U) return emit_noarg(INTRIN_CP15_DCACHE_INV_ALL);
      if (crm == 6U && opc2 == 1U) return emit_write(INTRIN_CP15_DCACHE_INV);
      if (crm == 6U && opc2 == 2U) return emit_write(INTRIN_CP15_DCACHE_INV_INDEX);
      if (crm == 10U && opc2 == 1U) return emit_write(INTRIN_CP15_DCACHE_CLEAN);
      if (crm == 10U && opc2 == 2U) return emit_write(INTRIN_CP15_DCACHE_CLEAN_INDEX);
      if (crm == 13U && opc2 == 1U) return emit_write(INTRIN_CP15_ICACHE_PREFETCH);
      if (crm == 14U && opc2 == 1U) return emit_write(INTRIN_CP15_DCACHE_CLEAN_INV);
      if (crm == 14U && opc2 == 2U) return emit_write(INTRIN_CP15_DCACHE_CLEAN_INV_INDEX);
    }
    // c9: Cache lockdown (crm=0, opc2=0/1) and DTCM/ITCM region registers (crm=1, opc2=0/1)
    if (crn == 9U && crm == 0U && (opc2 == 0U || opc2 == 1U)) {
      if (opc2 == 0U) return is_mrc ? emit_read(INTRIN_CP15_GET_DCACHE_LOCK) : emit_write(INTRIN_CP15_SET_DCACHE_LOCK);
      return is_mrc ? emit_read(INTRIN_CP15_GET_ICACHE_LOCK) : emit_write(INTRIN_CP15_SET_ICACHE_LOCK);
    }
    if (crn == 9U && crm == 1U && (opc2 == 0U || opc2 == 1U)) {
      if (opc2 == 0U) return is_mrc ? emit_read(INTRIN_CP15_GET_DTCM) : emit_write(INTRIN_CP15_SET_DTCM);
      return is_mrc ? emit_read(INTRIN_CP15_GET_ITCM) : emit_write(INTRIN_CP15_SET_ITCM);
    }
    // c13: Trace Process ID
    if (crn == 13U && crm == 0U && opc2 == 1U) {
      return is_mrc ? emit_read(INTRIN_CP15_GET_TRACE_PID) : emit_write(INTRIN_CP15_SET_TRACE_PID);
    }
  }
  return false;
}

} // namespace armgame::cp15

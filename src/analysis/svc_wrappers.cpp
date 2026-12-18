#include "analysis/svc_wrappers.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "abi/aapcs_common.hpp"
#include "analysis/metadata.hpp"
#include "arch/armv7_disasm.hpp"
#include "lowlevelilinstruction.h"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;
using namespace armv7;

namespace {

enum class SwiVariant : uint8_t {
  Default,
  DivRem,
  DivAbs,
  SoundBiasSet,
  SoundBiasReset,
  CustomHalt1Arg,
};

struct MatchedSvc {
  uint32_t raw_imm = 0;
  uint32_t syscall_id = 0;
  bool has_post_svc_store = false;
  SwiVariant variant = SwiVariant::Default;
};

Ref<Type> const_ptr(size_t width, Ref<Type> pointee) {
  return Type::PointerType(width, TypeBuilder(pointee).SetConst(true).Finalize());
}

inline bool read_u16(BinaryView* view, uint64_t addr, uint16_t& out) { return read_view_u16(view, addr, out); }
inline bool read_u32(BinaryView* view, uint64_t addr, uint32_t& out) { return read_view_u32(view, addr, out); }

bool is_stack_addr(const LowLevelILInstruction& expr, uint32_t sp_reg) {
  if (expr.operation == LLIL_REG) {
    return expr.GetSourceRegister<LLIL_REG>() == sp_reg;
  }
  if (expr.operation == LLIL_ADD || expr.operation == LLIL_SUB) {
    const auto l = expr.GetLeftExpr();
    const auto r = expr.GetRightExpr();
    if (l.operation == LLIL_REG && l.GetSourceRegister<LLIL_REG>() == sp_reg &&
        (r.operation == LLIL_CONST || r.operation == LLIL_CONST_PTR)) {
      return true;
    }
  }
  return false;
}

bool expr_reads_reg(const LowLevelILInstruction& expr, uint32_t reg) {
  bool found = false;
  if (expr.operation == LLIL_REG && expr.GetSourceRegister<LLIL_REG>() == reg) return true;
  expr.VisitExprs([&](const LowLevelILInstruction& sub) {
    if (sub.operation == LLIL_REG && sub.GetSourceRegister<LLIL_REG>() == reg) {
      found = true;
      return false;
    }
    return true;
  });
  return found;
}

bool is_return_reg(Architecture* arch, uint32_t reg, bool nx64) {
  if (nx64) {
    return reg == arch->GetRegisterByName("x0") || reg == arch->GetRegisterByName("w0");
  }
  return reg == REG_R0;
}

bool is_benign_hint_intrinsic(Architecture* arch, uint32_t intrin_id) {
  const std::string name = arch->GetIntrinsicName(intrin_id);
  return name == "SystemHintOp_BTI" || name == "__hint" || name == "__pacia" || name == "__pacib" ||
         name == "__autia" || name == "__autib" || name == "__xpaci";
}

// Inspects a small linear leaf function for a thin GBA/NDS BIOS SWI or Horizon CTR/NX SVC wrapper.
std::optional<MatchedSvc> match_thin_svc_wrapper(BinaryView* view, Function* fn) {
  if (!view || !fn) return std::nullopt;
  auto plat = fn->GetPlatform();
  auto arch = fn->GetArchitecture();
  if (!plat || !arch || !is_armgame_platform(plat)) return std::nullopt;

  const bool is_swi = is_gba_platform(plat) || is_nds_platform(plat);
  const auto bbs = fn->GetBasicBlocks();
  if (bbs.empty() || bbs.size() > 2) return std::nullopt;

  uint64_t total_bytes = 0;
  for (const auto& bb : bbs) {
    if (!bb) return std::nullopt;
    total_bytes += bb->GetLength();
  }
  const uint64_t max_bytes = is_swi ? 32 : 96;
  if (total_bytes == 0 || total_bytes > max_bytes) return std::nullopt;

  const bool nx64 = is_nx64_platform(plat);

  // Fast raw-byte pre-filter: inspect each block with its own architecture (handles mixed Thumb->ARM shims).
  bool has_raw_svc = false;
  for (const auto& bb : bbs) {
    auto bb_arch = bb->GetArchitecture();
    if (!bb_arch) bb_arch = arch;
    const bool bb_thumb = !nx64 && bb_arch->GetName().rfind("thumb", 0) == 0;
    DataBuffer buf = view->ReadBuffer(bb->GetStart(), static_cast<size_t>(bb->GetLength()));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t n = buf.GetLength();
    if (nx64) {
      for (size_t off = 0; off + 4 <= n; off += 4) {
        if ((rd_u32_le(p + off) & 0xFFE0001FU) == 0xD4000001U) {
          has_raw_svc = true;
          break;
        }
      }
    } else if (bb_thumb) {
      for (size_t off = 0; off + 2 <= n; off += 2) {
        if ((rd_u16_le(p + off) & 0xFF00U) == 0xDF00U) {
          has_raw_svc = true;
          break;
        }
      }
    } else {
      for (size_t off = 0; off + 4 <= n; off += 4) {
        const uint32_t w = rd_u32_le(p + off);
        if ((w & 0x0F000000U) == 0x0F000000U && (w >> 28) != 0xFU) {
          has_raw_svc = true;
          break;
        }
      }
    }
    if (has_raw_svc) break;
  }
  if (!has_raw_svc) return std::nullopt;

  auto llil = fn->GetLowLevelIL();
  if (!llil) return std::nullopt;
  const uint32_t sp_reg = arch->GetStackPointerRegister();
  const uint32_t lr_reg = arch->GetLinkRegister();

  size_t svc_count = 0;
  size_t svc_idx = 0;
  uint64_t svc_addr = 0;
  bool has_post_store = false;
  std::optional<uint32_t> post_r0_from_reg;
  std::optional<uint64_t> pre_r0_const;
  bool pre_r1_from_r0 = false;
  bool pre_r2_from_r0 = false;

  const size_t n = llil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    const auto instr = llil->GetInstruction(i);
    if (instr.operation == LLIL_CALL || instr.operation == LLIL_TAILCALL) return std::nullopt;
    if (instr.operation == LLIL_INTRINSIC) {
      Ref<Architecture> ia = arch_for_function_address(fn, instr.address);
      if (!is_benign_hint_intrinsic(ia ? ia : arch, instr.GetIntrinsic())) {
        return std::nullopt;
      }
    }

    if (instr.operation == LLIL_SYSCALL) {
      ++svc_count;
      svc_idx = i;
      svc_addr = instr.address;
    } else if (svc_count == 0) {
      if (instr.operation == LLIL_IF) return std::nullopt;
      if (instr.operation == LLIL_PUSH) {
        if (expr_reads_reg(instr.GetSourceExpr<LLIL_PUSH>(), lr_reg)) return std::nullopt;
      } else if (instr.operation == LLIL_STORE) {
        // Reject non-leaf prologues saving lr/x30 (e.g. AArch64 `stp x29, x30, [sp, #-16]!`, ARM `str lr, [sp, #-4]!`).
        if (expr_reads_reg(instr.GetSourceExpr<LLIL_STORE>(), lr_reg)) return std::nullopt;
        if (!is_stack_addr(instr.GetDestExpr<LLIL_STORE>(), sp_reg)) return std::nullopt;
      } else if (is_swi && instr.operation == LLIL_SET_REG) {
        const uint32_t dreg = instr.GetDestRegister<LLIL_SET_REG>();
        const auto src = instr.GetSourceExpr<LLIL_SET_REG>();
        if (dreg == REG_R1 && src.operation == LLIL_REG && src.GetSourceRegister<LLIL_REG>() == REG_R0) {
          pre_r1_from_r0 = true;
        } else if (dreg == REG_R2 && src.operation == LLIL_REG && src.GetSourceRegister<LLIL_REG>() == REG_R0) {
          pre_r2_from_r0 = true;
        } else if (dreg == REG_R0 && src.operation == LLIL_CONST) {
          pre_r0_const = static_cast<uint64_t>(src.GetConstant());
        }
      }
    } else if (svc_count == 1 && i > svc_idx) {
      if (instr.operation == LLIL_IF) return std::nullopt;
      if (instr.operation == LLIL_STORE) {
        has_post_store = true;
      } else if (instr.operation == LLIL_SET_REG &&
                 is_return_reg(arch, instr.GetDestRegister<LLIL_SET_REG>(), nx64)) {
        const auto src = instr.GetSourceExpr<LLIL_SET_REG>();
        const uint32_t dst_reg = instr.GetDestRegister<LLIL_SET_REG>();
        if (src.operation == LLIL_REG && src.GetSourceRegister<LLIL_REG>() == dst_reg) {
          // Benign self-copy (`mov r0, r0` / `mov x0, x0`).
        } else if (is_swi && src.operation == LLIL_REG) {
          post_r0_from_reg = src.GetSourceRegister<LLIL_REG>();
        } else {
          // Post-SVC overwrite of r0/x0 (e.g. `svcCloseHandle(h); return 0;` or load into r0):
          // this is a caller returning a synthesized value, not a thin SVC wrapper.
          return std::nullopt;
        }
      }
    }
  }
  if (svc_count != 1) return std::nullopt;

  Ref<Architecture> svc_arch = arch_for_function_address(fn, svc_addr);
  const bool thumb = (svc_arch ? svc_arch : arch)->GetName().rfind("thumb", 0) == 0;
  uint32_t imm = 0;
  if (nx64) {
    uint32_t w = 0;
    if (!read_u32(view, svc_addr, w) || (w & 0xFFE0001FU) != 0xD4000001U) return std::nullopt;
    imm = (w >> 5) & 0xFFFFU;
  } else if (thumb) {
    uint16_t hw = 0;
    if (!read_u16(view, svc_addr, hw) || (hw & 0xFF00U) != 0xDF00U) return std::nullopt;
    imm = hw & 0xFFU;
  } else {
    uint32_t w = 0;
    if (!read_u32(view, svc_addr, w) || (w >> 28) == 0xFU || (w & 0x0F000000U) != 0x0F000000U) return std::nullopt;
    imm = w & 0x00FFFFFFU;
    if (is_swi && imm >= 0x10000U && (imm & 0xFFFFU) == 0U) imm >>= 16;
  }

  SwiVariant variant = SwiVariant::Default;
  if (is_swi) {
    const bool is_div_swi =
        (is_gba_platform(plat) && (imm == 0x06U || imm == 0x07U)) || (is_nds_platform(plat) && imm == 0x09U);
    if (is_div_swi && post_r0_from_reg) {
      if (*post_r0_from_reg == REG_R1) variant = SwiVariant::DivRem;
      else if (*post_r0_from_reg == REG_R3) variant = SwiVariant::DivAbs;
    } else if (is_nds7_platform(plat) && imm == 0x08U && pre_r1_from_r0 && pre_r0_const) {
      if (*pre_r0_const == 1ULL) variant = SwiVariant::SoundBiasSet;
      else if (*pre_r0_const == 0ULL) variant = SwiVariant::SoundBiasReset;
    } else if (is_nds7_platform(plat) && imm == 0x1FU && pre_r2_from_r0) {
      variant = SwiVariant::CustomHalt1Arg;
    }
  }

  const uint32_t sys_id = nx64 ? (0x40000000U | imm) : imm;
  return MatchedSvc{imm, sys_id, has_post_store, variant};
}

Ref<Type> make_named_or_fallback(BinaryView* view, const char* name, Ref<Type> fallback) {
  if (view) {
    if (auto existing = view->GetTypeByName(QualifiedName(name))) {
      return Type::NamedType(view, QualifiedName(name));
    }
  }
  return fallback;
}

struct SyscallEntry {
  std::string name;
  Ref<Type> type;
  Ref<TypeLibrary> library;
};

std::optional<SyscallEntry> lookup_syscall(BinaryView* view, Platform* plat, uint32_t syscall_id) {
  if (!plat) return std::nullopt;
  Ref<TypeLibrary> syscalls_tl;
  for (const auto& tl : plat->GetTypeLibrariesByName("SYSCALLS")) {
    if (tl) {
      syscalls_tl = tl;
      break;
    }
  }
  if (view) {
    const std::string vname = view->GetSystemCallName(plat, syscall_id);
    auto vtype = view->GetSystemCallType(plat, syscall_id);
    if (!vname.empty() && vtype) {
      return SyscallEntry{vname, vtype, syscalls_tl};
    }
  }
  if (syscalls_tl) {
    for (const auto& [qname, obj_type] : syscalls_tl->GetNamedObjects()) {
      if (obj_type && obj_type->IsSystemCall() && obj_type->GetSystemCallNumber() == syscall_id) {
        return SyscallEntry{qname.GetString(), obj_type, syscalls_tl};
      }
    }
  }
  return std::nullopt;
}

// Verifies that passthrough SYSCALLS parameters are already in canonical C register order (r0..r7 / x0..x7).
bool params_in_canonical_c_order(Architecture* arch, const std::vector<FunctionParameter>& params, bool nx64) {
  uint32_t expected_idx = 0;
  for (const auto& p : params) {
    if (p.locationSource == DefaultLocationSource) {
      ++expected_idx;
      continue;
    }
    if (p.location.indirect || p.location.components.empty()) return false;
    if (p.location.components.size() == 2 && !nx64) {
      const auto& v0 = p.location.components[0].variable;
      const auto& v1 = p.location.components[1].variable;
      if (v0.type != RegisterVariableSourceType || v1.type != RegisterVariableSourceType) return false;
      if (expected_idx == 0 && v0.storage == REG_R0 && v1.storage == REG_R1) {
        expected_idx = 2;
        continue;
      }
      if (expected_idx <= 2 && v0.storage == REG_R2 && v1.storage == REG_R3) {
        expected_idx = 4;
        continue;
      }
      // 32-bit Horizon SVCs with trailing 64-bit timeout/value in r3:r4 or r4:r5
      // (e.g. svcWaitForAddress, svcWaitProcessWideKeyAtomic, svcArbitrateAddress).
      if (expected_idx == 3 && v0.storage == REG_R3 && v1.storage == REG_R4) {
        expected_idx = 5;
        continue;
      }
      if (expected_idx == 4 && v0.storage == REG_R4 && v1.storage == REG_R5) {
        expected_idx = 6;
        continue;
      }
      return false;
    }
    if (p.location.components.size() != 1 || expected_idx >= 8U) return false;
    const auto& v0 = p.location.components[0].variable;
    if (v0.type != RegisterVariableSourceType) return false;
    const uint32_t expected_reg =
        nx64 ? arch->GetRegisterByName("x" + std::to_string(expected_idx)) : (REG_R0 + expected_idx);
    if (static_cast<uint32_t>(v0.storage) != expected_reg) return false;
    ++expected_idx;
  }
  return true;
}

Ref<Type> build_wrapper_type(BinaryView* view, Platform* plat, uint32_t raw_imm, Ref<Type> svc_type,
                             Ref<TypeLibrary> syscalls_tl, bool has_post_store, SwiVariant variant) {
  if (!view || !plat || !svc_type || svc_type->GetClass() != FunctionTypeClass) return nullptr;
  auto cc = plat->GetDefaultCallingConvention();
  auto arch = plat->GetArchitecture();
  if (!cc || !arch) return nullptr;

  const size_t ptr_sz = plat->GetAddressSize();
  auto v = Type::VoidType();
  auto u8 = Type::IntegerType(1, false);
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto b = Type::BoolType();
  auto pvoid = Type::PointerType(ptr_sz, v);
  auto pcvoid = const_ptr(ptr_sz, v);
  auto pu32 = Type::PointerType(ptr_sz, u32);
  auto pu64 = Type::PointerType(ptr_sz, u64);

  auto raw_ret = svc_type->GetChildType().GetValue();
  auto resolved_ret = armgame::abi::resolve_type(view, raw_ret);
  if (resolved_ret && resolved_ret->GetClass() == NamedTypeReferenceClass && syscalls_tl) {
    if (auto ntr = resolved_ret->GetNamedTypeReference()) {
      if (auto tl_type = syscalls_tl->GetNamedType(ntr->GetName())) {
        resolved_ret = tl_type;
      }
    }
  }
  const auto svc_params = svc_type->GetParameters();
  const bool can_return = svc_type->CanReturn().GetValue();

  auto finalize = [&](Ref<Type> ret, const std::vector<FunctionParameter>& params) -> Ref<Type> {
    if (!ret) return nullptr;
    for (const auto& p : params) {
      if (!p.type.GetValue()) return nullptr;
    }
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), cc, params);
    if (!can_return) tb.SetFunctionCanReturn(false);
    return tb.Finalize();
  };

  // GBA / NDS BIOS SWI special wrapper variants.
  if (is_gba_platform(plat) || is_nds_platform(plat)) {
    const bool is_div = (is_gba_platform(plat) && (raw_imm == 0x06U || raw_imm == 0x07U)) ||
                        (is_nds_platform(plat) && raw_imm == 0x09U);
    if (is_div) {
      std::vector<FunctionParameter> c_params;
      for (const auto& p : svc_params) c_params.emplace_back(p.name, p.type.GetValue());
      if (variant == SwiVariant::DivAbs) return finalize(u32, c_params);
      return finalize(i32, c_params); // Div (r0=quot) or DivRem (mov r0, r1 -> rem)
    }
    if (variant == SwiVariant::SoundBiasSet || variant == SwiVariant::SoundBiasReset) {
      return finalize(v, {{"delay", i32}});
    }
    if (variant == SwiVariant::CustomHalt1Arg) {
      // ARM7 CustomHalt wrapper moving `u8 mode` from r0 into r2.
      return finalize(v, {{"mode", u8}});
    }
    if (!has_post_store) {
      std::vector<FunctionParameter> c_params;
      c_params.reserve(svc_params.size());
      for (const auto& p : svc_params) c_params.emplace_back(p.name, p.type.GetValue());
      return finalize(raw_ret, c_params);
    }
    return nullptr;
  }

  // Explicit overrides for 3DS CTR wrappers whose SDK C parameter order is shuffled relative to kernel regs.
  if (is_ctr_platform(plat) && has_post_store) {
    auto resT = make_named_or_fallback(view, "CtrResult", u32);
    auto handleT = make_named_or_fallback(view, "CtrHandle", u32);
    auto phandle = Type::PointerType(4, handleT);
    auto pchandle = const_ptr(4, handleT);
    auto memInfo = make_named_or_fallback(view, "CtrMemoryInfo", u32);
    auto pMemInfo = Type::PointerType(4, memInfo);

    switch (raw_imm) {
      case 0x01:
        return finalize(resT, {{"addr_out", pu32},
                               {"addr0", u32},
                               {"addr1", u32},
                               {"size", u32},
                               {"op", u32},
                               {"perm", u32}});
      case 0x02:
        return finalize(resT, {{"info", pMemInfo}, {"page_flags", pu32}, {"addr", u32}});
      case 0x08:
        return finalize(resT, {{"thread", phandle},
                               {"entrypoint", pvoid},
                               {"arg", u32},
                               {"stack_top", pu32},
                               {"priority", i32},
                               {"processor_id", i32}});
      case 0x1E:
        return finalize(resT, {{"memblock", phandle},
                               {"addr", u32},
                               {"size", u32},
                               {"my_perm", u32},
                               {"other_perm", u32}});
      case 0x25:
        return finalize(resT, {{"out", Type::PointerType(4, i32)},
                               {"handles", pchandle},
                               {"handles_num", i32},
                               {"wait_all", b},
                               {"timeout_ns", i64}});
      case 0x3E:
        return finalize(resT, {{"out", pu64}, {"op", u32}, {"param1", u32}, {"param2", u64}});
      case 0x55:
        return finalize(resT, {{"dma", phandle},
                               {"dst_process", handleT},
                               {"dst_addr", u32},
                               {"src_process", handleT},
                               {"src_addr", u32},
                               {"size", u32},
                               {"cfg", pcvoid}});
      case 0x69:
        return finalize(resT, {{"info", pMemInfo}, {"page_flags", pu32}, {"debug", handleT}, {"addr", u32}});
      case 0x6D:
        return finalize(resT, {{"unused", Type::PointerType(4, i64)},
                               {"out", pu32},
                               {"debug", handleT},
                               {"thread_id", u32},
                               {"parameter", u32}});
      case 0x73:
        return finalize(resT, {{"out", phandle},
                               {"info", pcvoid},
                               {"text_lma", u32},
                               {"ro_lma", u32},
                               {"data_lma", u32}});
      case 0x7D:
        return finalize(resT, {{"info", pMemInfo}, {"page_flags", pu32}, {"process", handleT}, {"addr", u32}});
      default:
        break;
    }
  }

  // Explicit overrides for Switch NX wrappers where out-ptr is in x1/r1 or uses a struct pointer.
  if (is_nx_platform(plat) && has_post_store) {
    auto resT = make_named_or_fallback(view, "NxResult", u32);
    auto handleT = make_named_or_fallback(view, "NxHandle", u32);
    auto memInfo = make_named_or_fallback(view, "NxMemoryInfo", u32);
    auto pMemInfo = Type::PointerType(ptr_sz, memInfo);
    auto addrT = (ptr_sz == 8) ? u64 : u32;

    if (raw_imm == 0x06) {
      return finalize(resT, {{"meminfo", pMemInfo}, {"page_info", pu32}, {"addr", addrT}});
    }
    if (raw_imm == 0x2E) {
      return finalize(resT, {{"out_ctx", pvoid}, {"out_tid", pu64}, {"debug", handleT}, {"ns", i64}});
    }
    if (raw_imm == 0x2F) {
      return finalize(resT, {{"out_ctx", pvoid}, {"out_tls", Type::PointerType(ptr_sz, addrT)}, {"out_flags", pu32}});
    }
    if (raw_imm == 0x54) {
      return finalize(resT, {{"out_info", pvoid}, {"virt_addr", addrT}});
    }
    if (raw_imm == 0x69) {
      return finalize(resT, {{"meminfo", pMemInfo}, {"page_info", pu32}, {"debug", handleT}, {"addr", addrT}});
    }
    if (raw_imm == 0x76) {
      return finalize(resT, {{"meminfo", pMemInfo}, {"page_info", pu32}, {"proc", handleT}, {"addr", addrT}});
    }
    if (raw_imm == 0x7F) {
      return finalize(v, {{"args", Type::PointerType(ptr_sz, (ptr_sz == 8) ? u64 : u32)}});
    }
  }

  // Generic derivation from SYSCALLS multi-reg return struct (supports 2..8 members):
  // struct { Res res; T1 f1; ... } -> Res fn(T1* out_f1, ..., <inputs>...)
  if (has_post_store && resolved_ret && resolved_ret->GetClass() == StructureTypeClass) {
    auto s = resolved_ret->GetStructure();
    if (s) {
      const auto members = s->GetMembers();
      if (members.size() >= 2 && members.size() <= 8 && members[0].name == "res") {
        std::vector<FunctionParameter> c_params;
        for (size_t i = 1; i < members.size(); ++i) {
          auto mt = members[i].type.GetValue();
          if (!mt) continue;
          c_params.emplace_back("out_" + members[i].name, Type::PointerType(ptr_sz, mt));
        }
        for (const auto& p : svc_params) {
          c_params.emplace_back(p.name, p.type.GetValue());
        }
        return finalize(members[0].type.GetValue(), c_params);
      }
    }
  }

  // Direct passthrough wrapper (no post-SVC stores): reject multi-reg kernel return structs and
  // non-canonical shuffled register inputs so we never mis-type a partial/inlined caller.
  if (!has_post_store) {
    if (resolved_ret && resolved_ret->GetClass() == StructureTypeClass) return nullptr;
    if (!params_in_canonical_c_order(arch, svc_params, is_nx64_platform(plat))) return nullptr;
    std::vector<FunctionParameter> c_params;
    c_params.reserve(svc_params.size());
    for (const auto& p : svc_params) {
      c_params.emplace_back(p.name, p.type.GetValue());
    }
    return finalize(raw_ret, c_params);
  }

  return nullptr;
}

std::string resolved_wrapper_name(const std::string& base_name, SwiVariant variant) {
  switch (variant) {
    case SwiVariant::DivRem: return base_name + "Rem";
    case SwiVariant::DivAbs: return base_name + "Abs";
    case SwiVariant::SoundBiasSet: return "BIOS_SoundBiasSet";
    case SwiVariant::SoundBiasReset: return "BIOS_SoundBiasReset";
    case SwiVariant::CustomHalt1Arg:
    case SwiVariant::Default: return base_name;
  }
  return base_name;
}

bool should_auto_name(BinaryView* view, uint64_t addr) {
  auto sym = view->GetSymbolByAddress(addr);
  if (!sym) return true;
  if (!sym->IsAutoDefined()) return false;
  const std::string name = sym->GetShortName();
  return name.rfind("sub_", 0) == 0 || name.rfind("j_", 0) == 0 || name.empty();
}

void run_svc_wrappers(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto default_plat = view->GetDefaultPlatform();
  if (!is_armgame_platform(default_plat)) return;

  const uint64_t gen = ensure_context_generation(view);
  const auto funcs = view->GetAnalysisFunctionList();
  const uint64_t func_count = static_cast<uint64_t>(funcs.size());
  const uint64_t func_hash = hash_function_starts(funcs);

  std::set<uint64_t> already_done;
  uint64_t prev_scanned = 0;
  uint64_t prev_hash = 0;
  bool has_prev_hash = false;
  if (auto md = view->QueryMetadata(kSvcWrappersKey); md && md->IsKeyValueStore()) {
    auto kv = md->GetKeyValueStore();
    if (kv.count("generation") && kv["generation"] && kv["generation"]->IsUnsignedInteger() &&
        kv["generation"]->GetUnsignedInteger() == gen) {
      if (kv.count("scanned_func_count") && kv["scanned_func_count"] &&
          kv["scanned_func_count"]->IsUnsignedInteger()) {
        prev_scanned = kv["scanned_func_count"]->GetUnsignedInteger();
      }
      if (kv.count("scanned_func_hash") && kv["scanned_func_hash"] &&
          kv["scanned_func_hash"]->IsUnsignedInteger()) {
        prev_hash = kv["scanned_func_hash"]->GetUnsignedInteger();
        has_prev_hash = true;
      }
      if (kv.count("addresses") && kv["addresses"] && kv["addresses"]->IsArray()) {
        for (const auto& item : kv["addresses"]->GetArray()) {
          if (item && item->IsUnsignedInteger()) already_done.insert(item->GetUnsignedInteger());
        }
      }
      if (prev_scanned == func_count && has_prev_hash && prev_hash == func_hash && func_count > 0) return;
    }
  }

  std::set<uint64_t> applied = already_done;
  bool changed_metadata = false;

  for (const auto& fn : funcs) {
    if (!fn) continue;
    const uint64_t start = fn->GetStart();
    if (already_done.count(start)) continue;

    auto matched = match_thin_svc_wrapper(view, fn);
    if (!matched) continue;

    auto plat = fn->GetPlatform();
    auto entry = lookup_syscall(view, plat, matched->syscall_id);
    if (!entry) continue;
    const std::string svc_name = resolved_wrapper_name(entry->name, matched->variant);
    auto svc_type = entry->type;

    if (should_auto_name(view, start)) {
      std::string chosen = svc_name;
      if (auto existing = view->GetSymbolByRawName(chosen); existing && existing->GetAddress() != start) {
        std::ostringstream oss;
        oss << svc_name << "_" << std::hex << start;
        chosen = oss.str();
      }
      view->DefineAutoSymbol(new Symbol(FunctionSymbol, chosen, start));
    }

    if (!fn->HasUserType()) {
      if (auto c_type = build_wrapper_type(view, plat, matched->raw_imm, svc_type, entry->library,
                                           matched->has_post_svc_store, matched->variant)) {
        fn->ApplyAutoDiscoveredType(c_type);
      }
    }

    applied.insert(start);
    changed_metadata = true;
  }

  if (changed_metadata || prev_scanned != func_count || !has_prev_hash || prev_hash != func_hash) {
    std::vector<Ref<Metadata>> arr;
    arr.reserve(applied.size());
    for (uint64_t a : applied) arr.push_back(new Metadata(a));
    std::map<std::string, Ref<Metadata>> root;
    root["version"] = new Metadata(static_cast<uint64_t>(1));
    root["generation"] = new Metadata(gen);
    root["scanned_func_count"] = new Metadata(func_count);
    root["scanned_func_hash"] = new Metadata(func_hash);
    root["addresses"] = new Metadata(arr);
    view->StoreMetadata(kSvcWrappersKey, new Metadata(root), MetadataStorePersistent);
  }
}

} // namespace

bool register_svc_wrappers_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.svcWrappers",
    "title": "Recognize BIOS SWI and Horizon SVC Wrappers",
    "description": "Identifies thin GBA/NDS BIOS SWI and 3DS/Switch Horizon SVC wrappers and applies canonical C prototypes and names.",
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
            "ctr-arm11", "ctr-arm11-thumb",
            "nx-aarch64", "nx-aarch32", "nx-aarch32-thumb"
          ]
        }
      ]
    },
    "dependencies": {
      "downstream": ["core.module.update"]
    }
  })";
  auto act = moduleWorkflow->RegisterActivity(kConfig, run_svc_wrappers);
  return act && moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.svcWrappers");
}

} // namespace armgame::analysis

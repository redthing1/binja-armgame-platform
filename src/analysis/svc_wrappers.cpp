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
#include "lowlevelilinstruction.h"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

struct MatchedSvc {
  uint32_t raw_imm = 0;
  uint32_t syscall_id = 0;
  bool has_post_svc_store = false;
};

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

bool is_return_reg(Architecture* arch, uint32_t reg, bool nx64) {
  if (nx64) {
    return reg == arch->GetRegisterByName("x0") || reg == arch->GetRegisterByName("w0");
  }
  return reg == arch->GetRegisterByName("r0");
}

// Inspects a small linear leaf function for a thin SDK SVC stub pattern.
std::optional<MatchedSvc> match_thin_svc_wrapper(BinaryView* view, Function* fn) {
  if (!view || !fn) return std::nullopt;
  auto plat = fn->GetPlatform();
  auto arch = fn->GetArchitecture();
  if (!plat || !arch || !is_horizon_platform(plat)) return std::nullopt;

  const auto bbs = fn->GetBasicBlocks();
  if (bbs.empty() || bbs.size() > 2) return std::nullopt;

  uint64_t total_bytes = 0;
  for (const auto& bb : bbs) {
    if (!bb) return std::nullopt;
    total_bytes += bb->GetLength();
  }
  if (total_bytes == 0 || total_bytes > 64) return std::nullopt;

  auto llil = fn->GetLowLevelIL();
  if (!llil) return std::nullopt;

  const bool nx64 = is_nx64_platform(plat);
  const uint32_t sp_reg = arch->GetStackPointerRegister();
  const uint32_t lr_reg = arch->GetLinkRegister();

  size_t svc_count = 0;
  size_t svc_idx = 0;
  uint64_t svc_addr = 0;
  bool has_post_store = false;

  const size_t n = llil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    const auto instr = llil->GetInstruction(i);
    // Thin SVC stubs are pure register/stack wrappers: never call, tailcall, or invoke TLS/CP15 intrinsics.
    if (instr.operation == LLIL_CALL || instr.operation == LLIL_TAILCALL ||
        instr.operation == LLIL_INTRINSIC) {
      return std::nullopt;
    }
    if (instr.operation == LLIL_SYSCALL) {
      ++svc_count;
      svc_idx = i;
      svc_addr = instr.address;
    } else if (svc_count == 0) {
      if (instr.operation == LLIL_IF) return std::nullopt;
      if (instr.operation == LLIL_PUSH) {
        const auto src = instr.GetSourceExpr<LLIL_PUSH>();
        if (src.operation == LLIL_REG && src.GetSourceRegister<LLIL_REG>() == lr_reg) {
          return std::nullopt;
        }
      } else if (instr.operation == LLIL_STORE) {
        if (!is_stack_addr(instr.GetDestExpr<LLIL_STORE>(), sp_reg)) return std::nullopt;
      }
    } else if (svc_count == 1 && i > svc_idx) {
      if (instr.operation == LLIL_STORE) {
        has_post_store = true;
      } else if (instr.operation == LLIL_SET_REG &&
                 is_return_reg(arch, instr.GetDestRegister<LLIL_SET_REG>(), nx64) &&
                 instr.GetSourceExpr<LLIL_SET_REG>().operation == LLIL_LOAD) {
        // IPC client methods read a response word into r0/x0 after svc; thin stubs return the kernel Result.
        return std::nullopt;
      }
    }
  }
  if (svc_count != 1) return std::nullopt;

  // Decode exact raw `svc #imm` immediate from the instruction bytes.
  const bool thumb = arch->GetName().rfind("thumb", 0) == 0;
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
    if (!read_u32(view, svc_addr, w) || (w & 0x0F000000U) != 0x0F000000U) return std::nullopt;
    imm = w & 0x00FFFFFFU;
  }

  const uint32_t sys_id = nx64 ? (0x40000000U | imm) : imm;
  return MatchedSvc{imm, sys_id, has_post_store};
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

// Reconstructs the canonical C SDK wrapper prototype from the SYSCALLS signature.
Ref<Type> build_wrapper_type(BinaryView* view, Platform* plat, uint32_t raw_imm, Ref<Type> svc_type,
                             Ref<TypeLibrary> syscalls_tl, bool has_post_store) {
  if (!view || !plat || !svc_type || svc_type->GetClass() != FunctionTypeClass) return nullptr;
  auto cc = plat->GetDefaultCallingConvention();
  if (!cc) return nullptr;

  const size_t ptr_sz = plat->GetAddressSize();
  auto u32 = Type::IntegerType(4, false);
  auto i32 = Type::IntegerType(4, true);
  auto u64 = Type::IntegerType(8, false);
  auto i64 = Type::IntegerType(8, true);
  auto b = Type::BoolType();
  auto pvoid = Type::PointerType(ptr_sz, Type::VoidType());
  auto pcvoid = Type::PointerType(ptr_sz, Type::VoidType(), true);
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

  auto finalize = [&](Ref<Type> ret, const std::vector<FunctionParameter>& params) {
    TypeBuilder tb = TypeBuilder::FunctionType(std::move(ret), cc, params);
    if (!can_return) tb.SetFunctionCanReturn(false);
    return tb.Finalize();
  };

  // Explicit overrides for 3DS CTR wrappers whose SDK C parameter order is shuffled relative to kernel regs.
  if (is_ctr_platform(plat) && has_post_store) {
    auto resT = make_named_or_fallback(view, "CtrResult", u32);
    auto handleT = make_named_or_fallback(view, "CtrHandle", u32);
    auto phandle = Type::PointerType(4, handleT);
    auto pchandle = Type::PointerType(4, handleT, true);
    auto memInfo = make_named_or_fallback(view, "CtrMemoryInfo", u32);
    auto pMemInfo = Type::PointerType(4, memInfo);

    switch (raw_imm) {
      case 0x01: // svcControlMemory(u32* addr_out, u32 addr0, u32 addr1, u32 size, u32 op, u32 perm)
        return finalize(resT, {{"addr_out", pu32},
                               {"addr0", u32},
                               {"addr1", u32},
                               {"size", u32},
                               {"op", u32},
                               {"perm", u32}});
      case 0x02: // svcQueryMemory(CtrMemoryInfo* info, u32* page_flags, u32 addr)
        return finalize(resT, {{"info", pMemInfo}, {"page_flags", pu32}, {"addr", u32}});
      case 0x08: // svcCreateThread(Handle* thread, void* entry, u32 arg, u32* stack_top, s32 prio, s32 cpu)
        return finalize(resT, {{"thread", phandle},
                               {"entrypoint", pvoid},
                               {"arg", u32},
                               {"stack_top", pu32},
                               {"priority", i32},
                               {"processor_id", i32}});
      case 0x1E: // svcCreateMemoryBlock(Handle* out, u32 addr, u32 size, u32 my_perm, u32 other_perm)
        return finalize(resT, {{"memblock", phandle},
                               {"addr", u32},
                               {"size", u32},
                               {"my_perm", u32},
                               {"other_perm", u32}});
      case 0x25: // svcWaitSynchronizationN(s32* out, const Handle* handles, s32 num, bool wait_all, s64 ns)
        return finalize(resT, {{"out", Type::PointerType(4, i32)},
                               {"handles", pchandle},
                               {"handles_num", i32},
                               {"wait_all", b},
                               {"timeout_ns", i64}});
      case 0x3E: // svcControlPerformanceCounter(u64* out, u32 op, u32 param1, u64 param2)
        return finalize(resT, {{"out", pu64}, {"op", u32}, {"param1", u32}, {"param2", u64}});
      case 0x55: // svcStartInterProcessDma(Handle* dma, Handle dst_proc, u32 dst, Handle src_proc, u32 src, u32 size, const void* cfg)
        return finalize(resT, {{"dma", phandle},
                               {"dst_process", handleT},
                               {"dst_addr", u32},
                               {"src_process", handleT},
                               {"src_addr", u32},
                               {"size", u32},
                               {"cfg", pcvoid}});
      case 0x69: // svcQueryDebugProcessMemory(CtrMemoryInfo* info, u32* page_flags, Handle debug, u32 addr)
        return finalize(resT, {{"info", pMemInfo}, {"page_flags", pu32}, {"debug", handleT}, {"addr", u32}});
      case 0x6D: // svcGetDebugThreadParam(s64* unused, u32* out, Handle debug, u32 tid, u32 param)
        return finalize(resT, {{"unused", Type::PointerType(4, i64)},
                               {"out", pu32},
                               {"debug", handleT},
                               {"thread_id", u32},
                               {"parameter", u32}});
      case 0x73: // svcCreateCodeSet(Handle* out, const void* info, u32 text, u32 ro, u32 data)
        return finalize(resT, {{"out", phandle},
                               {"info", pcvoid},
                               {"text_lma", u32},
                               {"ro_lma", u32},
                               {"data_lma", u32}});
      case 0x7D: // svcQueryProcessMemory(CtrMemoryInfo* info, u32* page_flags, Handle proc, u32 addr)
        return finalize(resT, {{"info", pMemInfo}, {"page_flags", pu32}, {"process", handleT}, {"addr", u32}});
      default:
        break;
    }
  }

  // Explicit overrides for Switch NX wrappers where out-ptr is in x1 (not x0): Query*Memory.
  if (is_nx_platform(plat) && has_post_store) {
    auto resT = make_named_or_fallback(view, "NxResult", u32);
    auto handleT = make_named_or_fallback(view, "NxHandle", u32);
    auto memInfo = make_named_or_fallback(view, "NxMemoryInfo", u32);
    auto pMemInfo = Type::PointerType(ptr_sz, memInfo);
    auto addrT = (ptr_sz == 8) ? u64 : u32;

    if (raw_imm == 0x06) {
      return finalize(resT, {{"meminfo", pMemInfo}, {"page_info", pu32}, {"addr", addrT}});
    }
    if (raw_imm == 0x69) {
      return finalize(resT, {{"meminfo", pMemInfo}, {"page_info", pu32}, {"debug", handleT}, {"addr", addrT}});
    }
    if (raw_imm == 0x76) {
      return finalize(resT, {{"meminfo", pMemInfo}, {"page_info", pu32}, {"proc", handleT}, {"addr", addrT}});
    }
  }

  // Generic derivation from SYSCALLS multi-reg return struct:
  // struct { Res res; T1 f1; [T2 f2;] } -> Res fn(T1* out_f1, [T2* out_f2,] <inputs>...)
  if (has_post_store && resolved_ret && resolved_ret->GetClass() == StructureTypeClass) {
    auto s = resolved_ret->GetStructure();
    if (s) {
      const auto members = s->GetMembers();
      if (members.size() >= 2 && members.size() <= 3 && members[0].name == "res") {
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

  // Direct passthrough wrapper (no post-SVC stores): same return type & params in C ABI.
  if (!has_post_store) {
    std::vector<FunctionParameter> c_params;
    c_params.reserve(svc_params.size());
    for (const auto& p : svc_params) {
      c_params.emplace_back(p.name, p.type.GetValue());
    }
    return finalize(raw_ret, c_params);
  }

  return nullptr;
}

bool should_auto_name(BinaryView* view, uint64_t addr) {
  auto sym = view->GetSymbolByAddress(addr);
  if (!sym) return true;
  if (!sym->IsAutoDefined()) return false; // Never override user-defined symbol!
  const std::string name = sym->GetShortName();
  return name.rfind("sub_", 0) == 0 || name.rfind("j_", 0) == 0 || name.empty();
}

void run_svc_wrappers(Ref<AnalysisContext> ctx) {
  auto view = ctx->GetBinaryView();
  if (!view || !is_horizon_platform(view->GetDefaultPlatform())) return;

  const uint64_t gen = ensure_context_generation(view);
  std::set<uint64_t> already_done;
  if (auto md = view->QueryMetadata(kSvcWrappersKey); md && md->IsKeyValueStore()) {
    auto kv = md->GetKeyValueStore();
    if (kv.count("generation") && kv["generation"] && kv["generation"]->IsUnsignedInteger() &&
        kv["generation"]->GetUnsignedInteger() == gen && kv.count("addresses") && kv["addresses"] &&
        kv["addresses"]->IsArray()) {
      for (const auto& item : kv["addresses"]->GetArray()) {
        if (item && item->IsUnsignedInteger()) already_done.insert(item->GetUnsignedInteger());
      }
    }
  }

  std::set<uint64_t> applied = already_done;
  bool changed_metadata = false;

  for (const auto& fn : view->GetAnalysisFunctionList()) {
    if (!fn) continue;
    const uint64_t start = fn->GetStart();
    if (already_done.count(start)) continue;

    auto matched = match_thin_svc_wrapper(view, fn);
    if (!matched) continue;

    auto plat = fn->GetPlatform();
    auto entry = lookup_syscall(view, plat, matched->syscall_id);
    if (!entry) continue;
    const std::string& svc_name = entry->name;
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
                                           matched->has_post_svc_store)) {
        fn->ApplyAutoDiscoveredType(c_type);
      }
    }

    applied.insert(start);
    changed_metadata = true;
  }

  if (changed_metadata) {
    std::vector<Ref<Metadata>> arr;
    arr.reserve(applied.size());
    for (uint64_t a : applied) arr.push_back(new Metadata(a));
    std::map<std::string, Ref<Metadata>> root;
    root["version"] = new Metadata(static_cast<uint64_t>(1));
    root["generation"] = new Metadata(gen);
    root["addresses"] = new Metadata(arr);
    view->StoreMetadata(kSvcWrappersKey, new Metadata(root), MetadataStorePersistent);
  }
}

} // namespace

bool register_svc_wrappers_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.svcWrappers",
    "title": "Recognize Horizon SVC Wrappers",
    "description": "Identifies thin 3DS CTR and Switch NX SVC wrappers and applies canonical C prototypes and names.",
    "role": "action",
    "eligibility": {
      "runOnce": true,
      "predicates": [
        {
          "type": "platform",
          "operator": "in",
          "value": [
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

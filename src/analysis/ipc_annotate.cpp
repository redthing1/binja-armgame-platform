#include "analysis/ipc_annotate.hpp"

#include <cstdint>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>

#include "analysis/metadata.hpp"
#include "mediumlevelilinstruction.h"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

constexpr uint32_t kCtrSvcSendSyncRequest = 0x32;
constexpr uint32_t kNxSvcSendSyncRequest = 0x21;
constexpr uint32_t kNxSvcSendSyncRequestUserBuf = 0x22;
constexpr uint32_t kCmifMagicSfci = 0x49434653U; // "SFCI"

bool is_send_sync_call(BinaryView* view, Platform* plat, const MediumLevelILInstruction& instr,
                       bool is_ctr) {
  if (instr.operation == MLIL_SYSCALL || instr.operation == MLIL_SYSCALL_UNTYPED) {
    // Check raw instruction / platform syscall name via address lookup or MLIL SSA?
    // Even simpler: check raw bytes at instr.address or function's LLIL syscall constant.
    uint8_t buf[4];
    if (view->Read(buf, instr.address, 4) >= 2) {
      if (is_nx64_platform(plat)) {
        const uint32_t w = static_cast<uint32_t>(buf[0]) | (static_cast<uint32_t>(buf[1]) << 8) |
                           (static_cast<uint32_t>(buf[2]) << 16) | (static_cast<uint32_t>(buf[3]) << 24);
        if ((w & 0xFFE0001FU) == 0xD4000001U) {
          const uint32_t imm = (w >> 5) & 0xFFFFU;
          return imm == kNxSvcSendSyncRequest || imm == kNxSvcSendSyncRequestUserBuf;
        }
      } else {
        const uint32_t w = static_cast<uint32_t>(buf[0]) | (static_cast<uint32_t>(buf[1]) << 8) |
                           (static_cast<uint32_t>(buf[2]) << 16) | (static_cast<uint32_t>(buf[3]) << 24);
        const uint16_t hw = static_cast<uint16_t>(w & 0xFFFFU);
        const uint32_t imm = ((hw & 0xFF00U) == 0xDF00U) ? (hw & 0xFFU) : (w & 0x00FFFFFFU);
        return is_ctr ? (imm == kCtrSvcSendSyncRequest)
                      : (imm == kNxSvcSendSyncRequest || imm == kNxSvcSendSyncRequestUserBuf);
      }
    }
    return false;
  }

  if (instr.operation == MLIL_CALL || instr.operation == MLIL_CALL_UNTYPED ||
      instr.operation == MLIL_TAILCALL || instr.operation == MLIL_TAILCALL_UNTYPED) {
    const auto dest = instr.GetDestExpr();
    if (dest.operation == MLIL_CONST_PTR || dest.operation == MLIL_CONST) {
      const uint64_t target = static_cast<uint64_t>(dest.GetConstant());
      if (auto sym = view->GetSymbolByAddress(target)) {
        const std::string name = sym->GetShortName();
        if (name.rfind("svcSendSyncRequest", 0) == 0) return true;
        if (!is_ctr && name.find("SendSyncRequest") != std::string::npos) return true;
      }
    }
  }
  return false;
}

bool has_ipc_tag_at(Function* fn, Architecture* arch, uint64_t addr, const std::string& data) {
  for (const auto& tag : fn->GetAddressTags(arch, addr)) {
    if (tag && tag->GetData() == data) return true;
  }
  return false;
}

void add_ipc_tag(BinaryView* view, Function* fn, Architecture* arch, uint64_t addr,
                 const std::string& text) {
  if (!view->GetTagType("IPC")) {
    view->AddTagType(new TagType(view, "IPC", "I"));
  }
  if (!has_ipc_tag_at(fn, arch, addr, text)) {
    fn->CreateAutoAddressTag(arch, addr, "IPC", text, true);
  }
}

std::optional<uint64_t> eval_const(const MediumLevelILInstruction& expr) {
  if (expr.operation == MLIL_CONST || expr.operation == MLIL_CONST_PTR) {
    return static_cast<uint64_t>(expr.GetConstant());
  }
  if (expr.operation == MLIL_CONST_DATA) {
    const auto [buf, builtin_type] = expr.GetConstantData().ToDataBuffer();
    (void)builtin_type;
    if (buf.GetLength() >= 4) {
      const uint8_t* p = static_cast<const uint8_t*>(buf.GetData());
      uint64_t v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                   (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
      return v;
    }
  }
  const auto rv = expr.GetValue();
  if (rv.state == ConstantValue || rv.state == ConstantPointerValue) {
    return static_cast<uint64_t>(rv.value);
  }
  return std::nullopt;
}

bool decompose_ptr_offset(const MediumLevelILInstruction& expr, Variable& base, int64_t& off) {
  if (expr.operation == MLIL_VAR) {
    base = expr.GetSourceVariable();
    off = 0;
    return true;
  }
  if (expr.operation == MLIL_ADD) {
    const auto l = expr.GetLeftExpr();
    const auto r = expr.GetRightExpr();
    if (l.operation == MLIL_VAR && r.operation == MLIL_CONST) {
      base = l.GetSourceVariable();
      off = r.GetConstant();
      return true;
    }
  }
  return false;
}

bool extract_store(const MediumLevelILInstruction& ins, Variable& base, int64_t& off,
                   MediumLevelILInstruction& src_out) {
  if (ins.operation == MLIL_STORE) {
    src_out = ins.GetSourceExpr<MLIL_STORE>();
    return decompose_ptr_offset(ins.GetDestExpr<MLIL_STORE>(), base, off);
  }
  if (ins.operation == MLIL_STORE_STRUCT) {
    src_out = ins.GetSourceExpr<MLIL_STORE_STRUCT>();
    int64_t inner_off = 0;
    if (!decompose_ptr_offset(ins.GetDestExpr<MLIL_STORE_STRUCT>(), base, inner_off)) return false;
    off = inner_off + ins.GetOffset<MLIL_STORE_STRUCT>();
    return true;
  }
  return false;
}

void annotate_ctr_function(BinaryView* view, Function* fn, Ref<MediumLevelILFunction> mlil) {
  auto arch = fn->GetArchitecture();
  std::set<Variable> tls_vars;
  std::set<Variable> cmdbuf_vars;
  bool calls_send_sync = false;

  const size_t n = mlil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    const auto ins = mlil->GetInstruction(i);
    if (ins.operation == MLIL_INTRINSIC) {
      if (arch->GetIntrinsicName(ins.GetIntrinsic()) == "__ctr_get_tls") {
        for (const auto& v : ins.GetOutputVariables()) tls_vars.insert(v);
      }
    } else if (ins.operation == MLIL_SET_VAR) {
      const auto src = ins.GetSourceExpr<MLIL_SET_VAR>();
      const auto dst = ins.GetDestVariable<MLIL_SET_VAR>();
      Variable base;
      int64_t off = 0;
      if (decompose_ptr_offset(src, base, off)) {
        if (off == 0) {
          if (tls_vars.count(base)) tls_vars.insert(dst);
          if (cmdbuf_vars.count(base)) cmdbuf_vars.insert(dst);
        } else if (off == 0x80 && tls_vars.count(base)) {
          cmdbuf_vars.insert(dst);
        }
      }
    }
    if (is_send_sync_call(view, fn->GetPlatform(), ins, true)) {
      calls_send_sync = true;
    }
  }
  if (!calls_send_sync || (tls_vars.empty() && cmdbuf_vars.empty())) return;

  for (size_t i = 0; i < n; ++i) {
    const auto ins = mlil->GetInstruction(i);
    Variable base;
    int64_t off = 0;
    MediumLevelILInstruction src;
    if (!extract_store(ins, base, off, src)) continue;
    auto cval = eval_const(src);
    if (!cval) continue;
    const bool writes_hdr = (tls_vars.count(base) && off == 0x80) ||
                            (cmdbuf_vars.count(base) && off == 0);
    if (!writes_hdr) continue;

    const uint32_t hdr = static_cast<uint32_t>(*cval);
    const uint32_t cmd_id = hdr >> 16;
    const uint32_t norm = (hdr >> 6) & 0x3FU;
    const uint32_t trans = hdr & 0x3FU;
    if (cmd_id == 0 || (norm + trans) > 63U) continue;

    std::ostringstream oss;
    oss << "CTR IPC 0x" << std::hex << std::setw(4) << std::setfill('0') << cmd_id << std::dec
        << " (" << norm << ", " << trans << ")";
    add_ipc_tag(view, fn, arch, ins.address, oss.str());
  }
}

bool is_sfci_magic(uint64_t val) {
  return (val & 0xFFFFFFFFULL) == kCmifMagicSfci && (val >> 32) <= 1ULL;
}

void annotate_nx_function(BinaryView* view, Function* fn, Ref<MediumLevelILFunction> mlil) {
  auto arch = fn->GetArchitecture();
  bool calls_send_sync = false;
  bool saw_sfci = false;
  bool tagged_cmd = false;
  uint64_t sfci_addr = 0;
  std::optional<int64_t> sfci_off;
  Variable sfci_base;
  bool has_sfci_base = false;

  const size_t n = mlil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    if (is_send_sync_call(view, fn->GetPlatform(), mlil->GetInstruction(i), false)) {
      calls_send_sync = true;
      break;
    }
  }
  if (!calls_send_sync) return;

  for (size_t i = 0; i < n; ++i) {
    const auto ins = mlil->GetInstruction(i);
    Variable base;
    int64_t off = 0;

    // BN folds 4-byte ASCII constant stores ("SFCI") into synthetic `__builtin_strncpy(dest, "SFCI", 4)`.
    if (ins.operation == MLIL_CALL || ins.operation == MLIL_CALL_UNTYPED) {
      const auto params = ins.GetParameterExprs();
      if (params.size() >= 2 && decompose_ptr_offset(params[0], base, off)) {
        if (auto cval = eval_const(params[1]); cval && is_sfci_magic(*cval)) {
          saw_sfci = true;
          sfci_addr = ins.address;
          has_sfci_base = true;
          sfci_base = base;
          sfci_off = off;
          continue;
        }
      }
    }

    // Stack-staged CmifInHeader (`var = 0x149434653` copied into TLS via memcpy).
    if (ins.operation == MLIL_SET_VAR) {
      if (auto cval = eval_const(ins.GetSourceExpr<MLIL_SET_VAR>()); cval && is_sfci_magic(*cval)) {
        saw_sfci = true;
        sfci_addr = ins.address;
        has_sfci_base = false;
        sfci_off = std::nullopt;
        continue;
      }
    }

    MediumLevelILInstruction src;
    if (!extract_store(ins, base, off, src)) continue;
    auto cval = eval_const(src);
    if (!cval) continue;
    const uint64_t val = *cval;

    if (is_sfci_magic(val)) {
      saw_sfci = true;
      sfci_addr = ins.address;
      has_sfci_base = true;
      sfci_base = base;
      sfci_off = off;
      continue;
    }

    if (saw_sfci && has_sfci_base && sfci_off && base == sfci_base && off == (*sfci_off + 8)) {
      const uint32_t cmd_id = static_cast<uint32_t>(val);
      std::ostringstream oss;
      oss << "CMIF cmd 0x" << std::hex << cmd_id;
      add_ipc_tag(view, fn, arch, sfci_addr, oss.str());
      saw_sfci = false;
      tagged_cmd = true;
    }
  }

  if (saw_sfci && !tagged_cmd) {
    add_ipc_tag(view, fn, arch, sfci_addr, "CMIF request");
  }
}

void run_ipc_annotate(Ref<AnalysisContext> ctx) {
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!is_horizon_platform(plat)) return;
  const bool is_ctr = is_ctr_platform(plat);

  for (const auto& fn : view->GetAnalysisFunctionList()) {
    if (!fn) continue;
    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;
    if (is_ctr) {
      annotate_ctr_function(view, fn, mlil);
    } else {
      annotate_nx_function(view, fn, mlil);
    }
  }
}

} // namespace

bool register_ipc_annotate_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.ipcAnnotate",
    "title": "Tag Horizon IPC Call Sites",
    "description": "Adds non-invasive IPC tags for constant 3DS CTR and Switch NX CMIF command IDs on svcSendSyncRequest callers.",
    "role": "action",
    "eligibility": {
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
    }
  })";
  auto act = moduleWorkflow->RegisterActivity(kConfig, run_ipc_annotate);
  return act && moduleWorkflow->Insert("core.module.finishUpdate", "analysis.armgame.ipcAnnotate");
}

} // namespace armgame::analysis

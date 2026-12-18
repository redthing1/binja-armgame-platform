#include "analysis/ipc_annotate.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "analysis/metadata.hpp"
#include "data/ctr_services.hpp"
#include "mediumlevelilinstruction.h"
#include "util.hpp"

namespace armgame::analysis {

using namespace BinaryNinja;

namespace {

constexpr uint32_t kCtrSvcSendSyncRequest = 0x32;
constexpr uint32_t kCtrSrvGetServiceHandleHdr = 0x00050100U;
constexpr uint64_t kCtrTls0CmdBufAddr = 0x1FF82080ULL;

constexpr uint32_t kNxSvcConnectToNamedPort = 0x1F;
constexpr uint32_t kNxSvcSendSyncRequest = 0x21;
constexpr uint32_t kNxSvcSendSyncRequestUserBuf = 0x22;
constexpr uint32_t kCmifMagicSfci = 0x49434653U; // "SFCI"

std::optional<uint32_t> decode_svc_imm(BinaryView* view, Architecture* arch, Platform* plat, uint64_t addr) {
  if (!view || !arch) return std::nullopt;
  uint8_t buf[4]{};
  if (is_nx64_platform(plat)) {
    if (view->Read(buf, addr, 4) != 4) return std::nullopt;
    const uint32_t w = rd_u32_le(buf);
    if ((w & 0xFFE0001FU) == 0xD4000001U) return (w >> 5) & 0xFFFFU;
    return std::nullopt;
  }
  const bool is_thumb = arch->GetName().find("thumb") != std::string::npos;
  if (is_thumb) {
    if (view->Read(buf, addr, 2) != 2) return std::nullopt;
    const uint16_t hw = rd_u16_le(buf);
    if ((hw & 0xFF00U) == 0xDF00U) return static_cast<uint32_t>(hw & 0xFFU);
    return std::nullopt;
  }
  if (view->Read(buf, addr, 4) != 4) return std::nullopt;
  const uint32_t w = rd_u32_le(buf);
  if ((w & 0x0F000000U) == 0x0F000000U && (w >> 28) != 0xFU) return w & 0x00FFFFFFU;
  return std::nullopt;
}

bool is_call_like(BNMediumLevelILOperation op) {
  return op == MLIL_CALL || op == MLIL_CALL_UNTYPED || op == MLIL_TAILCALL || op == MLIL_TAILCALL_UNTYPED;
}

bool is_send_sync_call(BinaryView* view, Architecture* arch, Platform* plat,
                       const MediumLevelILInstruction& instr, bool is_ctr,
                       const std::set<uint64_t>* extra_helpers = nullptr) {
  if (instr.operation == MLIL_SYSCALL || instr.operation == MLIL_SYSCALL_UNTYPED) {
    auto imm = decode_svc_imm(view, arch, plat, instr.address);
    if (!imm) return false;
    return is_ctr ? (*imm == kCtrSvcSendSyncRequest)
                  : (*imm == kNxSvcSendSyncRequest || *imm == kNxSvcSendSyncRequestUserBuf);
  }
  if (is_call_like(instr.operation)) {
    const auto dest = instr.GetDestExpr();
    if (dest.operation == MLIL_CONST_PTR || dest.operation == MLIL_CONST) {
      const uint64_t target = static_cast<uint64_t>(dest.GetConstant());
      if (extra_helpers && extra_helpers->count(target)) return true;
      if (auto sym = view->GetSymbolByAddress(target)) {
        const std::string name = sym->GetShortName();
        if (name.rfind("svcSendSyncRequest", 0) == 0) return true;
        if (!is_ctr && name.find("SendSyncRequest") != std::string::npos) return true;
      }
    }
  }
  return false;
}

void clear_auto_ipc_tags(Function* fn) {
  if (!fn) return;
  for (const auto& ref : fn->GetAutoAddressTagReferences()) {
    if (ref.tag && ref.tag->GetType() && ref.tag->GetType()->GetName() == "IPC") {
      fn->RemoveAutoAddressTag(ref.arch, ref.addr, ref.tag);
    }
  }
}

void add_ipc_tag(BinaryView* view, Function* fn, Architecture* arch, uint64_t addr,
                 const std::string& text) {
  if (!view || !fn || !arch) return;
  if (!view->GetTagType("IPC")) {
    view->AddTagType(new TagType(view, "IPC", "I"));
  }
  for (const auto& tag : fn->GetAddressTags(arch, addr)) {
    if (tag && tag->GetData() == text) return;
  }
  fn->CreateAutoAddressTag(arch, addr, "IPC", text, true);
}

std::optional<uint64_t> eval_const(const MediumLevelILInstruction& expr) {
  if (expr.operation == MLIL_CONST || expr.operation == MLIL_CONST_PTR) {
    return static_cast<uint64_t>(expr.GetConstant());
  }
  if (expr.operation == MLIL_CONST_DATA) {
    const auto [buf, builtin_type] = expr.GetConstantData().ToDataBuffer();
    (void)builtin_type;
    if (buf.GetLength() >= 4) {
      const auto* p = static_cast<const uint8_t*>(buf.GetData());
      if (buf.GetLength() >= 8) return rd_u64_le(p);
      return static_cast<uint64_t>(rd_u32_le(p));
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
  if (expr.operation == MLIL_ADD || expr.operation == MLIL_SUB) {
    const auto l = expr.GetLeftExpr();
    const auto r = expr.GetRightExpr();
    if (l.operation == MLIL_VAR && r.operation == MLIL_CONST) {
      base = l.GetSourceVariable();
      const uint64_t rhs = static_cast<uint64_t>(r.GetConstant());
      const uint64_t delta = (expr.operation == MLIL_ADD) ? rhs : (0ULL - rhs);
      off = static_cast<int64_t>(delta);
      return true;
    }
    // Nested `(base + off1) + off2`
    int64_t inner = 0;
    if (r.operation == MLIL_CONST && decompose_ptr_offset(l, base, inner)) {
      const uint64_t rhs = static_cast<uint64_t>(r.GetConstant());
      const uint64_t delta = (expr.operation == MLIL_ADD) ? rhs : (0ULL - rhs);
      off = static_cast<int64_t>(static_cast<uint64_t>(inner) + delta);
      return true;
    }
  }
  if (expr.operation == MLIL_ADDRESS_OF) {
    base = expr.GetSourceVariable();
    off = 0;
    return true;
  }
  if (expr.operation == MLIL_ADDRESS_OF_FIELD) {
    base = expr.GetSourceVariable();
    off = expr.GetOffset();
    return true;
  }
  return false;
}

bool extract_store(const MediumLevelILInstruction& ins, Variable& base, int64_t& off,
                   MediumLevelILInstruction& src_out, bool& is_const_addr, uint64_t& const_addr) {
  is_const_addr = false;
  const_addr = 0;
  if (ins.operation == MLIL_STORE) {
    src_out = ins.GetSourceExpr<MLIL_STORE>();
    const auto dst = ins.GetDestExpr<MLIL_STORE>();
    if (decompose_ptr_offset(dst, base, off)) return true;
    if (auto c = eval_const(dst)) {
      is_const_addr = true;
      const_addr = *c;
      return true;
    }
    return false;
  }
  if (ins.operation == MLIL_STORE_STRUCT) {
    src_out = ins.GetSourceExpr<MLIL_STORE_STRUCT>();
    int64_t inner_off = 0;
    if (!decompose_ptr_offset(ins.GetDestExpr<MLIL_STORE_STRUCT>(), base, inner_off)) return false;
    off = static_cast<int64_t>(static_cast<uint64_t>(inner_off) +
                               static_cast<uint64_t>(ins.GetOffset<MLIL_STORE_STRUCT>()));
    return true;
  }
  return false;
}

std::optional<std::string> read_ascii_service_name(BinaryView* view, uint64_t addr, size_t max_len = 16) {
  if (!view || !view->IsValidOffset(addr)) return std::nullopt;
  uint8_t buf[32]{};
  const size_t want = std::min<size_t>(max_len, sizeof(buf));
  const size_t got = view->Read(buf, addr, want);
  if (got == 0) return std::nullopt;
  std::string out;
  for (size_t i = 0; i < got; ++i) {
    if (buf[i] == 0) break;
    if (buf[i] < 0x20 || buf[i] > 0x7E) return std::nullopt;
    out.push_back(static_cast<char>(buf[i]));
  }
  if (out.empty() || out.size() >= want) return std::nullopt;
  return out;
}

std::string extract_service_name_from_words(uint32_t w0, uint32_t w1, uint32_t len_hint) {
  uint8_t raw[8]{};
  wr_u32_le(raw + 0, w0);
  wr_u32_le(raw + 4, w1);
  const size_t limit = (len_hint >= 1 && len_hint <= 8) ? len_hint : 8U;
  std::string out;
  for (size_t i = 0; i < limit; ++i) {
    if (raw[i] == 0) break;
    if (raw[i] < 0x20 || raw[i] > 0x7E) return {};
    out.push_back(static_cast<char>(raw[i]));
  }
  return out;
}

std::string sanitize_symbol_fragment(const std::string& s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (std::isalnum(static_cast<unsigned char>(c))) {
      out.push_back(c);
    } else if (!out.empty() && out.back() != '_') {
      out.push_back('_');
    }
  }
  while (!out.empty() && out.back() == '_') out.pop_back();
  return out.empty() ? "unknown" : out;
}

// Track CTR TLS / cmdbuf pointers in instruction order (handles pre-indexed `str r1, [r4, #0x80]!`).
enum class CtrPtrRole : uint8_t { None, Tls, CmdBuf };

void update_ctr_ptr_roles(Architecture* arch, const MediumLevelILInstruction& ins,
                          std::map<Variable, CtrPtrRole>& roles) {
  if (ins.operation == MLIL_INTRINSIC) {
    if (arch && arch->GetIntrinsicName(ins.GetIntrinsic()) == "__ctr_get_tls") {
      for (const auto& v : ins.GetOutputVariables()) roles[v] = CtrPtrRole::Tls;
    }
    return;
  }
  if (ins.operation == MLIL_SET_VAR) {
    const auto dst = ins.GetDestVariable<MLIL_SET_VAR>();
    const auto src = ins.GetSourceExpr<MLIL_SET_VAR>();
    Variable base;
    int64_t off = 0;
    if (decompose_ptr_offset(src, base, off)) {
      const auto it = roles.find(base);
      const CtrPtrRole base_role = (it != roles.end()) ? it->second : CtrPtrRole::None;
      if (off == 0) {
        if (base_role != CtrPtrRole::None) {
          roles[dst] = base_role;
          return;
        }
      } else if (off == 0x80 && base_role == CtrPtrRole::Tls) {
        roles[dst] = CtrPtrRole::CmdBuf;
        return;
      }
    }
    if (auto c = eval_const(src); c && *c == kCtrTls0CmdBufAddr) {
      roles[dst] = CtrPtrRole::CmdBuf;
      return;
    }
    // Reassigned to something unrelated -> clear stale role on dst.
    roles.erase(dst);
  }
}

bool is_ctr_cmdbuf_slot(const std::map<Variable, CtrPtrRole>& roles, const Variable& base, int64_t off,
                        bool is_const_addr, uint64_t const_addr, int64_t slot_byte_off) {
  if (is_const_addr) return const_addr == kCtrTls0CmdBufAddr + static_cast<uint64_t>(slot_byte_off);
  const auto it = roles.find(base);
  if (it == roles.end()) return false;
  if (it->second == CtrPtrRole::Tls) return off == (0x80 + slot_byte_off);
  if (it->second == CtrPtrRole::CmdBuf) return off == slot_byte_off;
  return false;
}

bool is_ctr_cmdbuf_load(const std::map<Variable, CtrPtrRole>& roles,
                        const MediumLevelILInstruction& expr, int64_t slot_byte_off) {
  if (expr.operation == MLIL_LOAD) {
    const auto addr = expr.GetSourceExpr<MLIL_LOAD>();
    Variable lbase;
    int64_t loff = 0;
    if (decompose_ptr_offset(addr, lbase, loff) &&
        is_ctr_cmdbuf_slot(roles, lbase, loff, false, 0, slot_byte_off)) {
      return true;
    }
    if (auto c = eval_const(addr); c && is_ctr_cmdbuf_slot(roles, lbase, 0, true, *c, slot_byte_off)) {
      return true;
    }
    return false;
  }
  if (expr.operation == MLIL_LOAD_STRUCT) {
    Variable lbase;
    int64_t inner_off = 0;
    if (decompose_ptr_offset(expr.GetSourceExpr<MLIL_LOAD_STRUCT>(), lbase, inner_off)) {
      const int64_t total_off = static_cast<int64_t>(
          static_cast<uint64_t>(inner_off) + static_cast<uint64_t>(expr.GetOffset<MLIL_LOAD_STRUCT>()));
      return is_ctr_cmdbuf_slot(roles, lbase, total_off, false, 0, slot_byte_off);
    }
  }
  return false;
}

// Pass 1 for 3DS CTR: discover global CtrHandle -> service name mappings from srv:GetServiceHandle
// (`0x00050100`), `svcConnectToPort("srv:")`, or existing `g_ctr_srv_*` symbols.
void collect_ctr_service_handles(BinaryView* view, const std::vector<Ref<Function>>& candidates,
                                 const std::set<uint64_t>& send_sync_helpers,
                                 std::unordered_map<uint64_t, std::string>& handle_map) {
  // Seed from existing auto/user `g_ctr_srv_*` symbols for incremental / reopen consistency.
  for (const auto& sym : view->GetSymbols()) {
    if (!sym) continue;
    const std::string name = sym->GetShortName();
    if (name.rfind("g_ctr_srv_", 0) == 0 && name.size() > 10) {
      const std::string frag = name.substr(10);
      static constexpr std::pair<const char*, const char*> kFragToSvc[] = {
          {"srv", "srv:"},       {"gsp_Gpu", "gsp::Gpu"}, {"hid_USER", "hid:USER"},
          {"fs_USER", "fs:USER"},{"dsp_DSP", "dsp::DSP"},  {"cfg_u", "cfg:u"},
          {"cfg_s", "cfg:s"},    {"cfg_i", "cfg:i"},      {"apt_U", "apt:U"},
          {"apt_S", "apt:S"},    {"apt_A", "apt:A"},      {"am_app", "am:app"},
          {"ldr_ro", "ldr:ro"},  {"ndm_u", "ndm:u"},      {"ac_u", "ac:u"},
          {"ac_i", "ac:i"},      {"soc_U", "soc:U"},      {"boss_U", "boss:U"},
          {"boss_P", "boss:P"},  {"frd_u", "frd:u"},      {"frd_a", "frd:a"},
          {"cecd_u", "cecd:u"},  {"cecd_s", "cecd:s"},    {"ptm_u", "ptm:u"},
          {"ptm_s", "ptm:s"},
      };
      for (const auto& [k, v] : kFragToSvc) {
        if (frag == k) {
          handle_map[sym->GetAddress()] = v;
          break;
        }
      }
    }
  }

  auto register_handle = [&](uint64_t global_va, const std::string& svc_name) {
    if (svc_name.empty() || !view->IsValidOffset(global_va)) return;
    handle_map[global_va] = svc_name;
    auto seg = view->GetSegmentAt(global_va);
    if (!seg || (seg->GetFlags() & SegmentWritable) == 0) return;
    if (!view->GetSymbolByAddress(global_va)) {
      const std::string sym_name = "g_ctr_srv_" + sanitize_symbol_fragment(svc_name);
      view->DefineAutoSymbol(new Symbol(DataSymbol, sym_name, global_va));
    }
    if (auto htype = view->GetTypeByName(QualifiedName("CtrHandle"))) {
      DataVariable existing;
      if (!view->GetDataVariableAtAddress(global_va, existing)) {
        view->DefineDataVariable(global_va, htype);
      }
    }
  };

  std::set<uint64_t> get_service_helpers;

  for (const auto& fn : candidates) {
    if (!fn) continue;
    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;
    auto plat = fn->GetPlatform();
    const FunctionArchLookup arches(fn);

    std::map<Variable, CtrPtrRole> roles;
    bool saw_get_service_hdr = false;
    bool has_name_w0 = false;
    uint32_t name_w0 = 0, name_w1 = 0, name_len = 8;
    std::string direct_svc_name;
    bool saw_send_sync = false;
    std::set<Variable> out_handle_vars;

    const size_t n = mlil->GetInstructionCount();
    for (size_t i = 0; i < n; ++i) {
      const auto ins = mlil->GetInstruction(i);
      Ref<Architecture> arch = arches.at(ins.address);
      update_ctr_ptr_roles(arch, ins, roles);

      // Direct `svcConnectToPort(&g_srvHandle, "srv:")` or `srvGetServiceHandle(&g_handle, "gsp::Gpu")`
      if (is_call_like(ins.operation) || ins.operation == MLIL_SYSCALL ||
          ins.operation == MLIL_SYSCALL_UNTYPED) {
        const auto params = ins.GetParameterExprs();
        if (is_call_like(ins.operation)) {
          const auto dest = ins.GetDestExpr();
          if (dest.operation == MLIL_CONST_PTR || dest.operation == MLIL_CONST) {
            if (auto sym = view->GetSymbolByAddress(static_cast<uint64_t>(dest.GetConstant()))) {
              const std::string sname = sym->GetShortName();
              if (sname.find("GetServiceHandle") != std::string::npos ||
                  sname.rfind("svcConnectToPort", 0) == 0) {
                std::optional<uint64_t> out_ptr;
                std::optional<std::string> svc;
                for (const auto& p : params) {
                  if (auto c = eval_const(p)) {
                    if (auto s = read_ascii_service_name(view, *c, 12); s && s->size() >= 3) {
                      svc = *s;
                    } else if (!out_ptr && view->IsOffsetWritable(*c)) {
                      out_ptr = *c;
                    }
                  }
                }
                if (out_ptr && svc) register_handle(*out_ptr, *svc);
              }
            }
          }
        }
        if (is_send_sync_call(view, arch, plat, ins, true, &send_sync_helpers) && saw_get_service_hdr) {
          saw_send_sync = true;
          // Only record as a generic stripped srv:GetServiceHandle helper when the function
          // does NOT hardcode a constant service name internally (avoids false positives on inlined init funcs).
          if (direct_svc_name.empty() && !has_name_w0) {
            get_service_helpers.insert(fn->GetStart());
          }
        }
        // Track `__builtin_strncpy` / `memcpy` (including BN's synthesized `MLIL_CONST_DATA` copy)
        // writing the 8-byte service name into `cmdbuf[1]`.
        if (is_call_like(ins.operation) && params.size() >= 2) {
          Variable base;
          int64_t off = 0;
          if (decompose_ptr_offset(params[0], base, off) &&
              is_ctr_cmdbuf_slot(roles, base, off, false, 0, 4)) {
            std::optional<std::string> svc;
            if (params[1].operation == MLIL_CONST_DATA) {
              const auto [buf, builtin_type] = params[1].GetConstantData().ToDataBuffer();
              (void)builtin_type;
              const auto* p = static_cast<const uint8_t*>(buf.GetData());
              const size_t lim = std::min<size_t>(buf.GetLength(), 8U);
              std::string s;
              bool ok = true;
              for (size_t k = 0; k < lim; ++k) {
                if (p[k] == 0) break;
                if (p[k] < 0x20 || p[k] > 0x7E) {
                  ok = false;
                  break;
                }
                s.push_back(static_cast<char>(p[k]));
              }
              if (ok && !s.empty()) svc = std::move(s);
            } else if (auto c = eval_const(params[1])) {
              svc = read_ascii_service_name(view, *c, 9);
            }
            if (svc) {
              if (saw_send_sync) {
                saw_get_service_hdr = false;
                saw_send_sync = false;
                out_handle_vars.clear();
              }
              direct_svc_name = *svc;
              has_name_w0 = false;
              name_w0 = 0;
              name_w1 = 0;
              name_len = 8;
            }
          }
        }
      }

      // Track writes to cmdbuf[0..3] for `srv:GetServiceHandle` (`0x00050100`) regardless of write order.
      auto reset_srv_state = [&]() {
        direct_svc_name.clear();
        has_name_w0 = false;
        name_w0 = 0;
        name_w1 = 0;
        name_len = 8;
        saw_get_service_hdr = false;
        saw_send_sync = false;
        out_handle_vars.clear();
      };
      Variable base;
      int64_t off = 0;
      MediumLevelILInstruction src;
      bool is_caddr = false;
      uint64_t caddr = 0;
      if (extract_store(ins, base, off, src, is_caddr, caddr)) {
        if (auto cval = eval_const(src)) {
          if (is_ctr_cmdbuf_slot(roles, base, off, is_caddr, caddr, 0)) {
            if (static_cast<uint32_t>(*cval) == kCtrSrvGetServiceHandleHdr) {
              if (saw_send_sync) reset_srv_state();
              saw_get_service_hdr = true;
              saw_send_sync = false;
              out_handle_vars.clear();
            } else {
              reset_srv_state();
            }
          } else if (is_ctr_cmdbuf_slot(roles, base, off, is_caddr, caddr, 4)) {
            if (saw_send_sync) reset_srv_state();
            direct_svc_name.clear();
            has_name_w0 = true;
            name_w0 = static_cast<uint32_t>(*cval);
            // Only overwrite cmdbuf[2] (`name_w1`) when a 64-bit store covers both slots;
            // a 32-bit store to cmdbuf[1] must preserve any earlier out-of-order write to cmdbuf[2].
            if (ins.size >= 8) {
              name_w1 = static_cast<uint32_t>(*cval >> 32);
            }
          } else if (is_ctr_cmdbuf_slot(roles, base, off, is_caddr, caddr, 8)) {
            if (saw_send_sync) reset_srv_state();
            name_w1 = static_cast<uint32_t>(*cval);
          } else if (is_ctr_cmdbuf_slot(roles, base, off, is_caddr, caddr, 12)) {
            if (saw_send_sync) reset_srv_state();
            name_len = static_cast<uint32_t>(*cval);
          }
        }
        // Store of returned handle (`cmdbuf[3]`) into global address!
        const bool src_is_handle =
            (src.operation == MLIL_VAR && out_handle_vars.count(src.GetSourceVariable()) != 0) ||
            is_ctr_cmdbuf_load(roles, src, 12);
        if (saw_send_sync && is_caddr && src_is_handle) {
          std::string svc = direct_svc_name;
          if (svc.empty() && has_name_w0) {
            svc = extract_service_name_from_words(name_w0, name_w1, name_len);
          }
          if (!svc.empty()) {
            register_handle(caddr, svc);
            reset_srv_state();
          }
        }
      }

      // Track load of `cmdbuf[3]` (`tls + 0x8C`) after `svcSendSyncRequest`.
      if (saw_send_sync && ins.operation == MLIL_SET_VAR) {
        const auto dst = ins.GetDestVariable<MLIL_SET_VAR>();
        const auto s = ins.GetSourceExpr<MLIL_SET_VAR>();
        if (is_ctr_cmdbuf_load(roles, s, 12)) {
          out_handle_vars.insert(dst);
        } else if (s.operation == MLIL_VAR && out_handle_vars.count(s.GetSourceVariable())) {
          out_handle_vars.insert(dst);
        }
      }
    }
  }

  // Structural caller scan for stripped `srv:GetServiceHandle` helper(s): extract `(out_global, "service")` args.
  std::set<uint64_t> scanned_callers;
  for (uint64_t helper_va : get_service_helpers) {
    for (const auto& ref : view->GetCodeReferences(helper_va)) {
      auto caller = ref.func;
      if (!caller || !scanned_callers.insert(caller->GetStart()).second) continue;
      auto mlil = caller->GetMediumLevelIL();
      if (!mlil) continue;
      const size_t n = mlil->GetInstructionCount();
      for (size_t i = 0; i < n; ++i) {
        const auto ins = mlil->GetInstruction(i);
        if (!is_call_like(ins.operation)) continue;
        const auto dest = ins.GetDestExpr();
        if (dest.operation != MLIL_CONST_PTR && dest.operation != MLIL_CONST) continue;
        if (!get_service_helpers.count(static_cast<uint64_t>(dest.GetConstant()))) continue;
        std::optional<uint64_t> out_ptr;
        std::optional<std::string> svc;
        for (const auto& p : ins.GetParameterExprs()) {
          if (auto c = eval_const(p)) {
            // CTR service names are architecturally capped at 8 bytes (+ NUL = 9).
            if (auto s = read_ascii_service_name(view, *c, 9); s && s->size() >= 3) {
              svc = *s;
            } else if (!out_ptr && view->IsOffsetWritable(*c)) {
              out_ptr = *c;
            }
          }
        }
        if (out_ptr && svc) register_handle(*out_ptr, *svc);
      }
    }
  }
}

void annotate_ctr_function(BinaryView* view, Function* fn, Ref<MediumLevelILFunction> mlil,
                           const std::set<uint64_t>& send_sync_helpers,
                           const std::unordered_map<uint64_t, std::string>& handle_map) {
  clear_auto_ipc_tags(fn);
  auto fn_arch = fn->GetArchitecture();
  auto plat = fn->GetPlatform();
  const FunctionArchLookup arches(fn);
  std::map<Variable, CtrPtrRole> roles;
  std::map<Variable, std::string> var_service;
  bool calls_send_sync = false;
  std::string fn_service;

  struct PendingHeader {
    uint64_t addr = 0;
    Ref<Architecture> arch;
    uint32_t hdr = 0;
    size_t idx = 0;
  };
  std::vector<PendingHeader> headers;
  std::vector<std::pair<size_t, std::string>> send_sync_services;

  const size_t n = mlil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    const auto ins = mlil->GetInstruction(i);
    Ref<Architecture> arch = arches.at(ins.address);
    update_ctr_ptr_roles(arch, ins, roles);

    // Track variables loaded from known global service handles (`r0 = *g_ctr_srv_gsp_Gpu`).
    if (ins.operation == MLIL_SET_VAR) {
      const auto dst = ins.GetDestVariable<MLIL_SET_VAR>();
      const auto src = ins.GetSourceExpr<MLIL_SET_VAR>();
      if (src.operation == MLIL_LOAD) {
        if (auto c = eval_const(src.GetSourceExpr<MLIL_LOAD>())) {
          if (auto it = handle_map.find(*c); it != handle_map.end()) {
            var_service[dst] = it->second;
          }
        }
      } else if (src.operation == MLIL_VAR) {
        if (auto it = var_service.find(src.GetSourceVariable()); it != var_service.end()) {
          var_service[dst] = it->second;
        }
      }
    }

    // Detect `svcSendSyncRequest` and capture the service name of its handle parameter if known.
    if (is_send_sync_call(view, arch, plat, ins, true, &send_sync_helpers)) {
      calls_send_sync = true;
      std::string svc;
      const auto params = ins.GetParameterExprs();
      for (const auto& p : params) {
        if (p.operation == MLIL_VAR) {
          if (auto it = var_service.find(p.GetSourceVariable()); it != var_service.end()) {
            svc = it->second;
            break;
          }
        } else if (p.operation == MLIL_LOAD) {
          if (auto c = eval_const(p.GetSourceExpr<MLIL_LOAD>())) {
            if (auto it = handle_map.find(*c); it != handle_map.end()) {
              svc = it->second;
              break;
            }
          }
        }
      }
      if (!svc.empty() && fn_service.empty()) fn_service = svc;
      send_sync_services.emplace_back(i, svc);
    }

    // Detect constant CTR IPC header writes into `cmdbuf[0]` (`tls + 0x80`).
    Variable base;
    int64_t off = 0;
    MediumLevelILInstruction src;
    bool is_caddr = false;
    uint64_t caddr = 0;
    if (!extract_store(ins, base, off, src, is_caddr, caddr)) continue;
    if (!is_ctr_cmdbuf_slot(roles, base, off, is_caddr, caddr, 0)) continue;
    auto cval = eval_const(src);
    if (!cval) continue;

    const uint32_t hdr = static_cast<uint32_t>(*cval);
    const uint32_t cmd_id = hdr >> 16;
    const uint32_t reserved = (hdr >> 12) & 0xFU;
    const uint32_t norm = (hdr >> 6) & 0x3FU;
    const uint32_t trans = hdr & 0x3FU;
    if (cmd_id == 0 || reserved != 0 || (norm + trans) > 63U) continue;
    headers.push_back({ins.address, arch, hdr, i});
  }

  if (!calls_send_sync || headers.empty()) return;

  for (const auto& h : headers) {
    // Pair with the nearest subsequent `svcSendSyncRequest` call's service, falling back to `fn_service`.
    std::string svc;
    for (const auto& [sidx, sname] : send_sync_services) {
      if (sidx >= h.idx && !sname.empty()) {
        svc = sname;
        break;
      }
    }
    if (svc.empty()) svc = fn_service;

    const uint16_t cmd_id = static_cast<uint16_t>(h.hdr >> 16);
    const uint32_t norm = (h.hdr >> 6) & 0x3FU;
    const uint32_t trans = h.hdr & 0x3FU;
    const char* cmd_name = svc.empty() ? nullptr : armgame::data::lookup_ctr_ipc_command(svc, cmd_id);

    std::ostringstream oss;
    if (cmd_name) {
      std::string display_svc = svc;
      if (!display_svc.empty() && display_svc.back() == ':') display_svc.pop_back();
      oss << "CTR IPC " << display_svc << "::" << cmd_name << " (0x" << std::hex << std::setw(4)
          << std::setfill('0') << cmd_id << std::dec << ", " << norm << ", " << trans << ")";
    } else if (!svc.empty()) {
      oss << "CTR IPC " << svc << " 0x" << std::hex << std::setw(4) << std::setfill('0') << cmd_id
          << std::dec << " (" << norm << ", " << trans << ")";
    } else {
      oss << "CTR IPC 0x" << std::hex << std::setw(4) << std::setfill('0') << cmd_id << std::dec
          << " (" << norm << ", " << trans << ")";
    }
    add_ipc_tag(view, fn, h.arch ? h.arch : fn_arch, h.addr, oss.str());
  }
}

bool is_sfci_magic(uint64_t val) {
  return (val & 0xFFFFFFFFULL) == kCmifMagicSfci && (val >> 32) <= 1ULL;
}

void annotate_nx_function(BinaryView* view, Function* fn, Ref<MediumLevelILFunction> mlil) {
  clear_auto_ipc_tags(fn);
  auto fn_arch = fn->GetArchitecture();
  auto plat = fn->GetPlatform();
  const FunctionArchLookup arches(fn);
  const bool nx64 = is_nx64_platform(plat);
  auto arch_at = [&](uint64_t addr) -> Ref<Architecture> {
    return nx64 ? fn_arch : arches.at(addr);
  };

  struct ConstStore {
    size_t idx = 0;
    uint64_t addr = 0;
    Variable base;
    int64_t off = 0;
    uint64_t val = 0;
  };
  struct SfciSite {
    size_t idx = 0;
    uint64_t addr = 0;
    bool has_base = false;
    Variable base;
    int64_t off = 0;
    bool is_stack_var = false;
    int64_t stack_off = 0;
  };

  bool calls_send_sync = false;
  std::set<Variable> tls_vars;
  std::vector<ConstStore> stores;
  std::vector<SfciSite> sfci_sites;
  std::vector<uint64_t> reg_sfci_addrs;
  std::vector<std::pair<int64_t, uint64_t>> stack_const_writes; // (stack_off, val)
  std::vector<std::pair<uint64_t, uint32_t>> tipc_hdr_writes;   // (addr, hdr0)

  const size_t n = mlil->GetInstructionCount();
  for (size_t i = 0; i < n; ++i) {
    const auto ins = mlil->GetInstruction(i);
    Ref<Architecture> arch = arch_at(ins.address);

    // Track `__nx_get_tls` / `__nx32_get_tls` for FW 12+ TIPC detection.
    if (arch && ins.operation == MLIL_INTRINSIC) {
      const std::string iname = arch->GetIntrinsicName(ins.GetIntrinsic());
      if (iname == "__nx_get_tls" || iname == "__nx32_get_tls") {
        for (const auto& v : ins.GetOutputVariables()) tls_vars.insert(v);
      }
    }

    if (is_send_sync_call(view, arch, plat, ins, false)) {
      calls_send_sync = true;
    }

    // Tag `svcConnectToNamedPort` / `nn::sm::GetServiceHandle` service names.
    if (ins.operation == MLIL_SYSCALL || ins.operation == MLIL_SYSCALL_UNTYPED) {
      if (auto imm = decode_svc_imm(view, arch, plat, ins.address); imm && *imm == kNxSvcConnectToNamedPort) {
        for (const auto& p : ins.GetParameterExprs()) {
          if (auto c = eval_const(p)) {
            if (auto s = read_ascii_service_name(view, *c, 16); s && s->size() >= 2) {
              add_ipc_tag(view, fn, arch, ins.address, "NX Port \"" + *s + "\"");
              break;
            }
          }
        }
      }
    } else if (is_call_like(ins.operation)) {
      const auto dest = ins.GetDestExpr();
      const auto params = ins.GetParameterExprs();
      if (dest.operation == MLIL_CONST_PTR || dest.operation == MLIL_CONST) {
        if (auto sym = view->GetSymbolByAddress(static_cast<uint64_t>(dest.GetConstant()))) {
          const std::string sname = sym->GetShortName();
          if (sname.find("GetServiceHandle") != std::string::npos ||
              sname.find("ConnectToNamedPort") != std::string::npos) {
            for (const auto& p : params) {
              if (auto c = eval_const(p)) {
                if (auto s = read_ascii_service_name(view, *c, 16); s && s->size() >= 2) {
                  add_ipc_tag(view, fn, arch, ins.address, "NX Service \"" + *s + "\"");
                  break;
                }
              }
            }
          }
        }
      }
      // BN folds 4-byte ASCII constant stores ("SFCI") into `__builtin_strncpy(dest, "SFCI", 4)`.
      Variable base;
      int64_t off = 0;
      if (params.size() >= 2 && decompose_ptr_offset(params[0], base, off)) {
        if (auto cval = eval_const(params[1]); cval && is_sfci_magic(*cval)) {
          sfci_sites.push_back({i, ins.address, true, base, off, false, 0});
          continue;
        }
      }
    }

    if (ins.operation == MLIL_SET_VAR) {
      const auto dst = ins.GetDestVariable<MLIL_SET_VAR>();
      const auto src = ins.GetSourceExpr<MLIL_SET_VAR>();
      Variable base;
      int64_t off = 0;
      if (decompose_ptr_offset(src, base, off) && off == 0 && tls_vars.count(base)) {
        tls_vars.insert(dst);
      }
      if (auto cval = eval_const(src)) {
        if (dst.type == StackVariableSourceType) {
          stack_const_writes.emplace_back(dst.storage, *cval);
          if (is_sfci_magic(*cval)) {
            sfci_sites.push_back({i, ins.address, false, Variable{}, 0, true, dst.storage});
          }
        } else if (is_sfci_magic(*cval)) {
          reg_sfci_addrs.push_back(ins.address);
        }
      }
      continue;
    }

    Variable base;
    int64_t off = 0;
    MediumLevelILInstruction src;
    bool is_caddr = false;
    uint64_t caddr = 0;
    if (!extract_store(ins, base, off, src, is_caddr, caddr) || is_caddr) continue;
    auto cval = eval_const(src);
    if (!cval) continue;
    const uint64_t val = *cval;

    // Record TIPC header writes into `tls + 0` (`type == 15` Close or `type >= 16` Request).
    if (off == 0 && tls_vars.count(base)) {
      const uint32_t hdr0 = static_cast<uint32_t>(val);
      const uint32_t typ = hdr0 & 0xFFFFU;
      if (typ == 15U || (typ >= 16U && typ < 0x1000U)) {
        tipc_hdr_writes.emplace_back(ins.address, hdr0);
      }
    }

    if (is_sfci_magic(val)) {
      sfci_sites.push_back({i, ins.address, true, base, off, false, 0});
    } else {
      stores.push_back({i, ins.address, base, off, val});
    }
  }

  // Order-independent CMIF matching (works even when `cmd_id` is stored before `"SFCI"`,
  // via `stp`, stack-staged `memcpy`, or in nnSdk proxy functions without inline `svc #0x21`!).
  for (const auto& site : sfci_sites) {
    std::optional<uint32_t> cmd_id;
    bool is_domain = false;

    if (site.has_base) {
      size_t best_dist = SIZE_MAX;
      for (const auto& st : stores) {
        if (st.base != site.base) continue;
        if (st.off == site.off + 8) {
          const size_t dist = (st.idx > site.idx) ? (st.idx - site.idx) : (site.idx - st.idx);
          if (dist < best_dist) {
            best_dist = dist;
            cmd_id = static_cast<uint32_t>(st.val & 0xFFFFFFFFULL);
          }
        } else if (st.off == site.off - 0x10 && !(tls_vars.count(site.base) && st.off == 0)) {
          const uint8_t dom_cmd = static_cast<uint8_t>(st.val & 0xFFU);
          if (dom_cmd == 1U || dom_cmd == 2U) is_domain = true;
        }
      }
    } else if (site.is_stack_var) {
      for (const auto& [soff, sval] : stack_const_writes) {
        if (soff == site.stack_off + 8) {
          cmd_id = static_cast<uint32_t>(sval & 0xFFFFFFFFULL);
        } else if (soff == site.stack_off - 0x10) {
          const uint8_t dom_cmd = static_cast<uint8_t>(sval & 0xFFU);
          if (dom_cmd == 1U || dom_cmd == 2U) is_domain = true;
        }
      }
    }

    if (cmd_id) {
      std::ostringstream oss;
      oss << "CMIF cmd 0x" << std::hex << *cmd_id;
      if (is_domain) oss << " (Domain)";
      add_ipc_tag(view, fn, arch_at(site.addr), site.addr, oss.str());
    } else if (calls_send_sync) {
      add_ipc_tag(view, fn, arch_at(site.addr), site.addr, is_domain ? "CMIF request (Domain)" : "CMIF request");
    }
  }
  if (calls_send_sync && sfci_sites.empty() && !reg_sfci_addrs.empty()) {
    add_ipc_tag(view, fn, arch_at(reg_sfci_addrs.front()), reg_sfci_addrs.front(), "CMIF request");
  }

  // FW 12+ TIPC requests (only when no CMIF `"SFCI"` was emitted and function invokes SendSyncRequest).
  if (calls_send_sync && sfci_sites.empty() && reg_sfci_addrs.empty()) {
    for (const auto& [taddr, hdr0] : tipc_hdr_writes) {
      const uint32_t typ = hdr0 & 0xFFFFU;
      if (typ == 15U) {
        add_ipc_tag(view, fn, arch_at(taddr), taddr, "TIPC Close");
      } else if (typ >= 16U && typ < 0x1000U) {
        std::ostringstream oss;
        oss << "TIPC cmd 0x" << std::hex << (typ - 16U);
        add_ipc_tag(view, fn, arch_at(taddr), taddr, oss.str());
      }
    }
  }
}

bool has_auto_ipc_tag(Function* fn) {
  if (!fn) return false;
  for (const auto& ref : fn->GetAutoAddressTagReferences()) {
    if (ref.tag && ref.tag->GetType() && ref.tag->GetType()->GetName() == "IPC") {
      return true;
    }
  }
  return false;
}

bool raw_function_may_use_ipc(BinaryView* view, Function* fn, bool is_ctr, bool is_nx64) {
  auto fn_arch = fn->GetArchitecture();
  if (!fn_arch) return false;

  for (const auto& bb : fn->GetBasicBlocks()) {
    if (!bb || bb->GetLength() == 0) continue;
    Ref<Architecture> bb_arch = bb->GetArchitecture();
    if (!bb_arch) bb_arch = fn_arch;
    const bool is_thumb = !is_nx64 && bb_arch->GetName().find("thumb") != std::string::npos;
    DataBuffer buf = view->ReadBuffer(bb->GetStart(), static_cast<size_t>(bb->GetLength()));
    const auto* p = static_cast<const uint8_t*>(buf.GetData());
    const size_t n = buf.GetLength();
    if (is_ctr) {
      if (is_thumb) {
        for (size_t off = 0; off + 2 <= n; off += 2) {
          const uint16_t hw = rd_u16_le(p + off);
          if (hw == 0xDF32U || hw == 0xDF2DU) return true;
        }
      } else {
        for (size_t off = 0; off + 4 <= n; off += 4) {
          const uint32_t w = rd_u32_le(p + off);
          const uint32_t cond = w >> 28;
          if (cond != 0xFU &&
              ((w & 0x0FFFFFFFU) == 0x0F000032U || (w & 0x0FFFFFFFU) == 0x0F00002DU)) {
            return true;
          }
        }
      }
    } else if (is_nx64) {
      for (size_t off = 0; off + 4 <= n; off += 4) {
        const uint32_t w = rd_u32_le(p + off);
        if (w == 0xD40003E1U || w == 0xD4000421U || w == 0xD4000441U) return true;
        // `mrs xN, tpidrro_el0` (0xD53BD060 | Rt): catches TLS-based CMIF/Domain/TIPC even when "SFCI" is in .rodata.
        if ((w & 0xFFFFFFE0U) == 0xD53BD060U) return true;
        if ((w & 0x1F800000U) == 0x12800000U) {
          const uint32_t imm16 = (w >> 5) & 0xFFFFU;
          if (imm16 == 0x4653U || imm16 == 0x4943U) return true;
        }
        if (w == kCmifMagicSfci) return true;
      }
    } else {
      if (is_thumb) {
        for (size_t off = 0; off + 2 <= n; off += 2) {
          const uint16_t hw0 = rd_u16_le(p + off);
          if (hw0 == 0xDF1FU || hw0 == 0xDF21U || hw0 == 0xDF22U) return true;
          if (off + 4 <= n) {
            const uint16_t hw1 = rd_u16_le(p + off + 2);
            // Thumb-2 `mrc p15, #0, rN, c13, c0, #3` (`__nx32_get_tls`).
            if (hw0 == 0xEE1DU && (hw1 & 0x0FFFU) == 0x0F70U) return true;
            // Thumb-2 `movw`/`movt` immediate construction of "SFCI" halves (`0x4653` / `0x4943`).
            if ((hw0 & 0xFB70U) == 0xF240U && (hw1 & 0x8000U) == 0U) {
              const uint32_t imm16 = ((static_cast<uint32_t>(hw0 & 0xFU) << 12) |
                                      (static_cast<uint32_t>((hw0 >> 10) & 1U) << 11) |
                                      (static_cast<uint32_t>((hw1 >> 12) & 7U) << 8) |
                                      static_cast<uint32_t>(hw1 & 0xFFU));
              if (imm16 == 0x4653U || imm16 == 0x4943U) return true;
            }
            if (rd_u32_le(p + off) == kCmifMagicSfci) return true;
          }
        }
      } else {
        for (size_t off = 0; off + 4 <= n; off += 4) {
          const uint32_t w = rd_u32_le(p + off);
          const uint32_t cond = w >> 28;
          if (cond != 0xFU) {
            const uint32_t low28 = w & 0x0FFFFFFFU;
            if (low28 == 0x0F00001FU || low28 == 0x0F000021U || low28 == 0x0F000022U) return true;
            // ARM `mrc p15, #0, rN, c13, c0, #3` (`__nx32_get_tls`).
            if ((w & 0x0FFF0FFFU) == 0x0E1D0F70U) return true;
            if ((w & 0x0FB00000U) == 0x03000000U) {
              const uint32_t imm16 = (((w >> 16) & 0xFU) << 12) | (w & 0xFFFU);
              if (imm16 == 0x4653U || imm16 == 0x4943U) return true;
            }
          }
          if (w == kCmifMagicSfci) return true;
        }
      }
    }
  }
  return false;
}

bool load_ipc_cache(BinaryView* view, uint64_t gen, uint64_t func_count, uint64_t func_hash,
                    std::set<uint64_t>& out_tagged_addrs,
                    std::unordered_map<uint64_t, std::string>& out_ctr_handles) {
  auto md = view->QueryMetadata(kIpcAnnotatedKey);
  if (!md || !md->IsKeyValueStore()) return false;
  auto kv = md->GetKeyValueStore();
  auto gIt = kv.find("generation");
  auto cIt = kv.find("func_count");
  auto hHashIt = kv.find("func_hash");
  if (gIt == kv.end() || !gIt->second || !gIt->second->IsUnsignedInteger() ||
      gIt->second->GetUnsignedInteger() != gen) {
    return false;
  }
  if (cIt == kv.end() || !cIt->second || !cIt->second->IsUnsignedInteger() ||
      cIt->second->GetUnsignedInteger() != func_count) {
    return false;
  }
  if (hHashIt == kv.end() || !hHashIt->second || !hHashIt->second->IsUnsignedInteger() ||
      hHashIt->second->GetUnsignedInteger() != func_hash) {
    return false;
  }
  if (func_count == 0) return false;
  auto tIt = kv.find("tagged_addrs");
  if (tIt == kv.end() || !tIt->second || !tIt->second->IsArray()) return false;
  for (const auto& item : tIt->second->GetArray()) {
    if (item && item->IsUnsignedInteger()) out_tagged_addrs.insert(item->GetUnsignedInteger());
  }
  if (auto hIt = kv.find("ctr_handles"); hIt != kv.end() && hIt->second && hIt->second->IsKeyValueStore()) {
    for (const auto& [k, v] : hIt->second->GetKeyValueStore()) {
      if (k.empty() || !v || !v->IsString()) continue;
      char* end = nullptr;
      const unsigned long long addr = std::strtoull(k.c_str(), &end, 0);
      if (end && *end == '\0') out_ctr_handles[static_cast<uint64_t>(addr)] = v->GetString();
    }
  }
  return true;
}

void store_ipc_cache(BinaryView* view, uint64_t gen, uint64_t func_count, uint64_t func_hash,
                     const std::set<uint64_t>& tagged_addrs,
                     const std::unordered_map<uint64_t, std::string>& ctr_handles) {
  std::map<std::string, Ref<Metadata>> kv;
  kv["generation"] = new Metadata(gen);
  kv["func_count"] = new Metadata(func_count);
  kv["func_hash"] = new Metadata(func_hash);
  std::vector<Ref<Metadata>> tarr;
  tarr.reserve(tagged_addrs.size());
  for (uint64_t a : tagged_addrs) tarr.push_back(new Metadata(a));
  kv["tagged_addrs"] = new Metadata(tarr);
  if (!ctr_handles.empty()) {
    std::map<std::string, Ref<Metadata>> hkv;
    for (const auto& [addr, svc] : ctr_handles) {
      hkv[std::to_string(addr)] = new Metadata(svc);
    }
    kv["ctr_handles"] = new Metadata(hkv);
  }
  view->StoreMetadata(kIpcAnnotatedKey, new Metadata(kv), MetadataStorePersistent);
}

void run_ipc_annotate(Ref<AnalysisContext> ctx) {
  if (!ctx) return;
  auto view = ctx->GetBinaryView();
  if (!view) return;
  auto plat = view->GetDefaultPlatform();
  if (!is_horizon_platform(plat)) return;
  const bool is_ctr = is_ctr_platform(plat);
  const bool is_nx64 = is_nx64_platform(plat);

  const uint64_t gen = ensure_context_generation(view);
  const auto funcs = view->GetAnalysisFunctionList();
  const uint64_t func_count = static_cast<uint64_t>(funcs.size());
  const uint64_t func_hash = hash_function_starts(funcs);
  std::set<uint64_t> cached_tagged_addrs;
  std::unordered_map<uint64_t, std::string> ctr_handles;
  const bool cache_valid = load_ipc_cache(view, gen, func_count, func_hash, cached_tagged_addrs, ctr_handles);

  std::set<uint64_t> send_sync_helpers;
  if (is_ctr) {
    for (const auto& sym : view->GetSymbols()) {
      if (sym && sym->GetShortName().rfind("svcSendSyncRequest", 0) == 0) {
        send_sync_helpers.insert(sym->GetAddress());
      }
    }
    std::vector<uint64_t> base_helpers(send_sync_helpers.begin(), send_sync_helpers.end());
    for (uint64_t hva : base_helpers) {
      for (const auto& ref : view->GetCodeReferences(hva)) {
        auto caller = ref.func;
        if (!caller || send_sync_helpers.count(caller->GetStart())) continue;
        const auto bbs = caller->GetBasicBlocks();
        if (bbs.size() == 1 && bbs[0] && bbs[0]->GetLength() <= 16) {
          send_sync_helpers.insert(caller->GetStart());
        }
      }
    }
  }

  // Fast O(tagged) reopen path: skip raw byte scanning and untagged MLIL lifting entirely,
  // only re-annotating previously-tagged functions whose auto IPC tags were cleared by `fn->Reanalyze()`.
  if (cache_valid) {
    if (is_ctr && ctr_handles.empty()) {
      collect_ctr_service_handles(view, {}, send_sync_helpers, ctr_handles);
    }
    for (uint64_t addr : cached_tagged_addrs) {
      for (const auto& fn : view->GetAnalysisFunctionsForAddress(addr)) {
        if (!fn || has_auto_ipc_tag(fn)) continue;
        auto mlil = fn->GetMediumLevelIL();
        if (!mlil) continue;
        if (is_ctr) {
          annotate_ctr_function(view, fn, mlil, send_sync_helpers, ctr_handles);
        } else {
          annotate_nx_function(view, fn, mlil);
        }
      }
    }
    return;
  }

  // Build candidate function list without forcing MLIL lifting on tens of thousands of unrelated functions.
  std::vector<Ref<Function>> candidates;
  if (funcs.size() <= 128) {
    candidates = funcs;
  } else {
    std::set<uint64_t> seen;
    auto add_candidate = [&](const Ref<Function>& fn) {
      if (fn && seen.insert(fn->GetStart()).second) candidates.push_back(fn);
    };

    for (uint64_t hva : send_sync_helpers) {
      for (const auto& ref : view->GetCodeReferences(hva)) add_candidate(ref.func);
    }

    for (const auto& sym : view->GetSymbols()) {
      if (!sym) continue;
      const std::string sname = sym->GetShortName();
      bool is_ipc_sym = false;
      if (is_ctr) {
        is_ipc_sym = (sname.rfind("svcSendSyncRequest", 0) == 0 ||
                      sname.rfind("svcConnectToPort", 0) == 0 ||
                      sname.find("GetServiceHandle") != std::string::npos);
      } else {
        is_ipc_sym = (sname.rfind("svcSendSyncRequest", 0) == 0 ||
                      sname.find("SendSyncRequest") != std::string::npos ||
                      sname.rfind("svcConnectToNamedPort", 0) == 0 ||
                      sname.find("GetServiceHandle") != std::string::npos);
      }
      if (!is_ipc_sym) continue;
      for (const auto& ref : view->GetCodeReferences(sym->GetAddress())) {
        add_candidate(ref.func);
      }
    }

    // For Switch NX, also scan read-only data sections for `"SFCI"` literals referenced via `adrp+ldr`
    // so stack-staged proxy functions without inline `svc` or `movz` are still discovered.
    if (!is_ctr) {
      constexpr size_t kChunk = 64 * 1024;
      std::vector<uint8_t> ro_buf;
      size_t ro_scanned = 0;
      for (const auto& sec : view->GetSections()) {
        if (!sec || sec->GetSemantics() != ReadOnlyDataSectionSemantics) continue;
        const uint64_t sec_start = sec->GetStart();
        const uint64_t sec_end = sec->GetEnd();
        for (uint64_t off = sec_start; off < sec_end && ro_scanned < (32U * 1024U * 1024U); off += kChunk) {
          const size_t want = static_cast<size_t>(std::min<uint64_t>(kChunk + 4, sec_end - off));
          ro_buf.resize(want);
          const size_t got = view->Read(ro_buf.data(), off, want);
          if (got < 4) break;
          const size_t limit = std::min<size_t>(got - 4, kChunk);
          ro_scanned += limit;
          for (size_t i = 0; i <= limit; i += 4) {
            if (rd_u32_le(ro_buf.data() + i) == kCmifMagicSfci) {
              for (const auto& ref : view->GetCodeReferences(off + i)) {
                add_candidate(ref.func);
              }
            }
          }
        }
      }
    }

    for (const auto& fn : funcs) {
      if (!fn || seen.count(fn->GetStart())) continue;
      if (raw_function_may_use_ipc(view, fn, is_ctr, is_nx64)) {
        add_candidate(fn);
      }
    }
  }

  if (is_ctr) {
    collect_ctr_service_handles(view, candidates, send_sync_helpers, ctr_handles);
  }

  std::set<uint64_t> tagged_addrs;
  for (const auto& fn : candidates) {
    if (!fn) continue;
    auto mlil = fn->GetMediumLevelIL();
    if (!mlil) continue;
    if (is_ctr) {
      annotate_ctr_function(view, fn, mlil, send_sync_helpers, ctr_handles);
    } else {
      annotate_nx_function(view, fn, mlil);
    }
    if (has_auto_ipc_tag(fn)) tagged_addrs.insert(fn->GetStart());
  }

  store_ipc_cache(view, gen, func_count, func_hash, tagged_addrs, ctr_handles);
}

} // namespace

bool register_ipc_annotate_activity(Workflow* moduleWorkflow) {
  if (!moduleWorkflow) return false;
  static const char* kConfig = R"({
    "name": "analysis.armgame.ipcAnnotate",
    "title": "Tag Horizon IPC Call Sites",
    "description": "Adds non-invasive IPC tags for 3DS CTR service commands and Switch NX CMIF/Domain/TIPC requests.",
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

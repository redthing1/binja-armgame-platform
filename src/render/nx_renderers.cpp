#include "render/nx_renderers.hpp"

#include <cstdint>
#include <string>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "render/hlil_type_match.hpp"
#include "render/nx_tables.hpp"

namespace armgame::render {

using namespace BinaryNinja;

namespace {

bool is_nx_hlil_func(HighLevelILFunction* func) {
  if (!func) return false;
  auto fn = func->GetFunction();
  return fn && analysis::is_nx_platform(fn->GetPlatform());
}

class NxResultRenderer : public ConstantRenderer {
 public:
  NxResultRenderer() : ConstantRenderer("armgame.nx.result") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!is_nx_hlil_func(func) || !type) return false;
    if (type_has_name(type, "NxResult")) return true;
    return type->GetClass() == IntegerTypeClass && (type->GetWidth() == 4 || type->GetWidth() == 8);
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_nx_hlil_func(instr.function) || is_bitwise_operand(instr)) return false;
    if (!type_has_name(type, "NxResult") && !parent_context_matches(instr, "NxResult")) {
      return false;
    }

    const uint64_t u64 = static_cast<uint64_t>(val);
    if (u64 > 0xFFFFFFFFULL) return false;
    const uint32_t u = static_cast<uint32_t>(u64);
    if (u == 0) {
      tokens.Append(CodeSymbolToken, "NX_RESULT_OK");
      return true;
    }

    // Horizon NX Result layout: bits[8:0] = module (nonzero for errors), bits[21:9] = description,
    // bits[31:22] = reserved (must be 0; rejects sentinel constants like 0x80000000 or 0xFFFFFFFF).
    if ((u >> 22) != 0U) return false;
    const uint32_t mod = u & 0x1FFU;
    const uint32_t desc = (u >> 9) & 0x1FFFU;
    if (mod == 0U) return false;

    const char* mod_s = nx_module_name(mod);
    const char* desc_s = (mod == 1U) ? nx_kernel_desc_name(desc) : nullptr;

    tokens.Append(CodeSymbolToken, "NX_RESULT");
    tokens.AppendOpenParen();
    if (mod_s) tokens.Append(TypeNameToken, mod_s);
    else tokens.Append(IntegerToken, std::to_string(mod), mod);
    tokens.Append(TextToken, ", ");
    if (desc_s) tokens.Append(TypeNameToken, desc_s);
    else tokens.Append(IntegerToken, std::to_string(desc), desc);
    tokens.AppendCloseParen();
    return true;
  }
};

class NxHipcHeaderRenderer : public ConstantRenderer {
 public:
  NxHipcHeaderRenderer() : ConstantRenderer("armgame.nx.hipc_header") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!is_nx_hlil_func(func) || !type) return false;
    if (type_has_name(type, "NxHipcHeader") || type_has_name(type, "NxIpcMessageBuf")) return true;
    return type->GetClass() == IntegerTypeClass && (type->GetWidth() == 4 || type->GetWidth() == 8);
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_nx_hlil_func(instr.function) || is_bitwise_operand(instr)) return false;
    if (!type_has_name(type, "NxHipcHeader") && !type_has_name(type, "NxIpcMessageBuf") &&
        !parent_context_matches(instr, "NxHipcHeader")) {
      return false;
    }

    const uint64_t u64 = static_cast<uint64_t>(val);
    // Accept both zero-extended and sign-extended 32-bit HIPC headers (e.g. exch_buf >= 8 sets bit 31).
    const uint64_t hi = u64 >> 32;
    if (hi != 0ULL && hi != 0xFFFFFFFFULL) return false;
    const uint32_t u = static_cast<uint32_t>(u64);
    const uint32_t msg_type = u & 0xFFFFU;
    const uint32_t send_stat = (u >> 16) & 0xFU;
    const uint32_t send_buf = (u >> 20) & 0xFU;
    const uint32_t recv_buf = (u >> 24) & 0xFU;
    const uint32_t exch_buf = (u >> 28) & 0xFU;

    // FW 12.0+ TIPC request: type >= 16 encodes command_id = type - 16 directly in Header0.
    if (msg_type >= 16U && msg_type < 0x1000U && send_stat == 0U) {
      const uint32_t tipc_cmd = msg_type - 16U;
      tokens.Append(CodeSymbolToken, "NX_TIPC_HDR");
      tokens.AppendOpenParen();
      tokens.Append(TextToken, "cmd=");
      tokens.Append(IntegerToken, std::to_string(tipc_cmd), tipc_cmd);
      tokens.Append(TextToken, ", send=");
      tokens.Append(IntegerToken, std::to_string(send_buf), send_buf);
      tokens.Append(TextToken, ", recv=");
      tokens.Append(IntegerToken, std::to_string(recv_buf), recv_buf);
      tokens.Append(TextToken, ", exch=");
      tokens.Append(IntegerToken, std::to_string(exch_buf), exch_buf);
      tokens.AppendCloseParen();
      return true;
    }

    const char* type_s = nx_hipc_type_name(msg_type);
    if (!type_s && msg_type > 15U) return false;

    tokens.Append(CodeSymbolToken, "NX_HIPC_HDR");
    tokens.AppendOpenParen();
    if (type_s) tokens.Append(TypeNameToken, type_s);
    else tokens.Append(IntegerToken, std::to_string(msg_type), msg_type);
    tokens.Append(TextToken, ", stat=");
    tokens.Append(IntegerToken, std::to_string(send_stat), send_stat);
    tokens.Append(TextToken, ", send=");
    tokens.Append(IntegerToken, std::to_string(send_buf), send_buf);
    tokens.Append(TextToken, ", recv=");
    tokens.Append(IntegerToken, std::to_string(recv_buf), recv_buf);
    tokens.Append(TextToken, ", exch=");
    tokens.Append(IntegerToken, std::to_string(exch_buf), exch_buf);
    tokens.AppendCloseParen();
    return true;
  }
};

} // namespace

void register_nx_renderers() {
  ConstantRenderer::Register(new NxResultRenderer());
  ConstantRenderer::Register(new NxHipcHeaderRenderer());
}

} // namespace armgame::render

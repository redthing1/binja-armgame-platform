#include "render/nx_renderers.hpp"

#include <cstdint>
#include <string>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "render/nx_tables.hpp"

namespace armgame::render {

using namespace BinaryNinja;

namespace {

bool type_has_name(Type* type, const char* expected) {
  if (!type) return false;
  if (auto rn = type->GetRegisteredName()) {
    if (rn->GetName().GetString() == expected) return true;
  }
  if (type->GetClass() == NamedTypeReferenceClass) {
    if (auto ntr = type->GetNamedTypeReference()) {
      if (ntr->GetName().GetString() == expected) return true;
    }
  }
  return false;
}

bool expr_has_type_name(const HighLevelILInstruction& expr, const char* expected) {
  auto t = expr.GetType().GetValue();
  return t && type_has_name(t, expected);
}

bool parent_context_matches(const HighLevelILInstruction& instr, const char* expected) {
  if (!instr.function) return false;
  const auto parent = instr.GetParent();
  if (parent.exprIndex == instr.exprIndex) return false;

  switch (parent.operation) {
    case HLIL_CMP_E:
    case HLIL_CMP_NE: {
      const auto left = parent.GetLeftExpr();
      const auto right = parent.GetRightExpr();
      if (left.exprIndex == instr.exprIndex) return expr_has_type_name(right, expected);
      if (right.exprIndex == instr.exprIndex) return expr_has_type_name(left, expected);
      return false;
    }
    case HLIL_ASSIGN: {
      const auto dest = parent.GetDestExpr<HLIL_ASSIGN>();
      return dest.exprIndex != instr.exprIndex && expr_has_type_name(dest, expected);
    }
    case HLIL_VAR_INIT: {
      const auto var = parent.GetDestVariable<HLIL_VAR_INIT>();
      auto fn = instr.function->GetFunction();
      if (!fn) return false;
      auto vt = fn->GetVariableType(var).GetValue();
      return vt && type_has_name(vt, expected);
    }
    case HLIL_RET: {
      auto fn = instr.function->GetFunction();
      if (!fn) return false;
      auto rt = fn->GetReturnType().GetValue();
      return rt && type_has_name(rt, expected);
    }
    default:
      return false;
  }
}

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
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_nx_hlil_func(instr.function)) return false;
    if (!type_has_name(type, "NxResult") && !parent_context_matches(instr, "NxResult")) {
      return false;
    }

    const uint32_t u = static_cast<uint32_t>(val);
    if (u == 0) {
      tokens.Append(CodeSymbolToken, "NX_RESULT_OK");
      return true;
    }

    const uint32_t mod = u & 0x1FFU;
    const uint32_t desc = (u >> 9) & 0x1FFFU;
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
    if (type_has_name(type, "NxHipcHeader")) return true;
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_nx_hlil_func(instr.function)) return false;
    if (!type_has_name(type, "NxHipcHeader") && !parent_context_matches(instr, "NxHipcHeader")) {
      return false;
    }

    const uint32_t u = static_cast<uint32_t>(val);
    const uint32_t msg_type = u & 0xFFFFU;
    const uint32_t send_stat = (u >> 16) & 0xFU;
    const uint32_t send_buf = (u >> 20) & 0xFU;
    const uint32_t recv_buf = (u >> 24) & 0xFU;
    const uint32_t exch_buf = (u >> 28) & 0xFU;

    const char* type_s = nx_hipc_type_name(msg_type);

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

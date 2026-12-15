#include "render/ctr_renderers.hpp"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "render/ctr_tables.hpp"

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

bool is_ctr_hlil_func(HighLevelILFunction* func) {
  if (!func) return false;
  auto fn = func->GetFunction();
  return fn && analysis::is_ctr_platform(fn->GetPlatform());
}

class CtrIpcHeaderRenderer : public ConstantRenderer {
 public:
  CtrIpcHeaderRenderer() : ConstantRenderer("armgame.ctr.ipc_header") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!is_ctr_hlil_func(func) || !type) return false;
    if (type_has_name(type, "CtrIpcHeader") || type_has_name(type, "CtrIpcCommandBuf")) return true;
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_ctr_hlil_func(instr.function)) return false;

    bool matched = type_has_name(type, "CtrIpcHeader") || type_has_name(type, "CtrIpcCommandBuf") ||
                   parent_context_matches(instr, "CtrIpcHeader");
    if (!matched && instr.function) {
      const auto parent = instr.GetParent();
      if (parent.operation == HLIL_ASSIGN) {
        const auto dest = parent.GetDestExpr<HLIL_ASSIGN>();
        if (dest.operation == HLIL_DEREF_FIELD && dest.GetOffset<HLIL_DEREF_FIELD>() == 0 &&
            expr_has_type_name(dest, "CtrIpcHeader")) {
          matched = true;
        }
      }
    }
    if (!matched) return false;

    const uint32_t u = static_cast<uint32_t>(val);
    const uint32_t cmd_id = u >> 16;
    const uint32_t normal = (u >> 6) & 0x3FU;
    const uint32_t translate = u & 0x3FU;

    std::ostringstream cmd_hex;
    cmd_hex << "0x" << std::hex << std::setw(4) << std::setfill('0') << cmd_id;

    tokens.Append(CodeSymbolToken, "CTR_IPC_CMD");
    tokens.AppendOpenParen();
    tokens.Append(IntegerToken, cmd_hex.str(), cmd_id);
    tokens.Append(TextToken, ", ");
    tokens.Append(IntegerToken, std::to_string(normal), normal);
    tokens.Append(TextToken, ", ");
    tokens.Append(IntegerToken, std::to_string(translate), translate);
    tokens.AppendCloseParen();
    return true;
  }
};

class CtrResultRenderer : public ConstantRenderer {
 public:
  CtrResultRenderer() : ConstantRenderer("armgame.ctr.result") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!is_ctr_hlil_func(func) || !type) return false;
    if (type_has_name(type, "CtrResult")) return true;
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_ctr_hlil_func(instr.function)) return false;
    if (!type_has_name(type, "CtrResult") && !parent_context_matches(instr, "CtrResult")) {
      return false;
    }

    const uint32_t u = static_cast<uint32_t>(val);
    if (u == 0) {
      tokens.Append(CodeSymbolToken, "CTR_RESULT_OK");
      return true;
    }

    const uint32_t level = (u >> 27) & 0x1FU;
    const uint32_t summary = (u >> 21) & 0x3FU;
    const uint32_t mod = (u >> 10) & 0xFFU;
    const uint32_t desc = u & 0x3FFU;

    const char* lvl_s = ctr_level_name(level);
    const char* sum_s = ctr_summary_name(summary);
    const char* mod_s = ctr_module_name(mod);
    const char* desc_s = ctr_common_desc_name(desc);

    tokens.Append(CodeSymbolToken, "CTR_RESULT");
    tokens.AppendOpenParen();
    if (lvl_s) tokens.Append(TypeNameToken, lvl_s);
    else tokens.Append(IntegerToken, std::to_string(level), level);
    tokens.Append(TextToken, ", ");
    if (sum_s) tokens.Append(TypeNameToken, sum_s);
    else tokens.Append(IntegerToken, std::to_string(summary), summary);
    tokens.Append(TextToken, ", ");
    if (mod_s) tokens.Append(TypeNameToken, mod_s);
    else tokens.Append(IntegerToken, std::to_string(mod), mod);
    tokens.Append(TextToken, ", ");
    if (desc_s) tokens.Append(TypeNameToken, desc_s);
    else tokens.Append(IntegerToken, std::to_string(desc), desc);
    tokens.AppendCloseParen();
    return true;
  }
};

} // namespace

void register_ctr_renderers() {
  ConstantRenderer::Register(new CtrIpcHeaderRenderer());
  ConstantRenderer::Register(new CtrResultRenderer());
}

} // namespace armgame::render

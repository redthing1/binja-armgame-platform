#include "render/ctr_renderers.hpp"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "render/ctr_tables.hpp"
#include "render/hlil_type_match.hpp"

namespace armgame::render {

using namespace BinaryNinja;

namespace {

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
    return type->GetClass() == IntegerTypeClass && (type->GetWidth() == 4 || type->GetWidth() == 8);
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_ctr_hlil_func(instr.function) || is_bitwise_operand(instr)) return false;

    const bool matched = type_has_name(type, "CtrIpcHeader") || type_has_name(type, "CtrIpcCommandBuf") ||
                         parent_context_matches(instr, "CtrIpcHeader");
    if (!matched) return false;

    const uint64_t hi = static_cast<uint64_t>(val) >> 32;
    if (hi != 0ULL && hi != 0xFFFFFFFFULL) return false;
    const uint32_t u = static_cast<uint32_t>(val);
    // Bits [15:12] are architecturally reserved (0) in 3DS IPC headers.
    if (((u >> 12) & 0xFU) != 0U) return false;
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
    return type->GetClass() == IntegerTypeClass && (type->GetWidth() == 4 || type->GetWidth() == 8);
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (!is_ctr_hlil_func(instr.function) || is_bitwise_operand(instr)) return false;
    const bool direct = type_has_name(type, "CtrResult");
    if (!direct && !parent_context_matches(instr, "CtrResult", /*allow_ordered_cmp=*/true)) {
      return false;
    }

    const uint64_t hi = static_cast<uint64_t>(val) >> 32;
    if (hi != 0ULL && hi != 0xFFFFFFFFULL) return false;
    const uint32_t u = static_cast<uint32_t>(val);
    if (u == 0) {
      // Preserve clean `(int32_t)res < 0` / `res >= 0` R_FAILED/R_SUCCEEDED checks as numeric 0 or OK.
      tokens.Append(CodeSymbolToken, "CTR_RESULT_OK");
      return true;
    }

    // Guard against reserved bits [20:18] being non-zero or plain boolean/small integer `1`
    // (common in `if (res < 0) flag = 1;` where BN unifies local types).
    if (((u >> 18) & 0x7U) != 0U) return false;
    const uint32_t level = (u >> 27) & 0x1FU;
    const uint32_t summary = (u >> 21) & 0x3FU;
    const uint32_t mod = (u >> 10) & 0xFFU;
    const uint32_t desc = u & 0x3FFU;

    const char* lvl_s = ctr_level_name(level);
    if (!lvl_s) return false;
    // Plain non-error `level=0, summary=0, mod=0, desc<16` is almost never a real CTR_RESULT code
    // unless explicitly typed as CtrResult and not a bare boolean `1`.
    if (level == 0U && summary == 0U && mod == 0U && desc < 16U) return false;

    const char* sum_s = ctr_summary_name(summary);
    const char* mod_s = ctr_module_name(mod);
    const char* desc_s = ctr_common_desc_name(desc);

    tokens.Append(CodeSymbolToken, "CTR_RESULT");
    tokens.AppendOpenParen();
    tokens.Append(TypeNameToken, lvl_s);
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

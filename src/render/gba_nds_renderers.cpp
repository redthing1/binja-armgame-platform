#include "render/gba_nds_renderers.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include "analysis/metadata.hpp"
#include "binaryninjaapi.h"
#include "highlevelilinstruction.h"
#include "render/hlil_type_match.hpp"

namespace armgame::render {

using namespace BinaryNinja;

namespace {

const char* gba_irq_bit_name(uint32_t bit) {
  static constexpr const char* kBits[14] = {
      "IRQ_VBLANK", "IRQ_HBLANK", "IRQ_VCOUNT", "IRQ_TIMER0", "IRQ_TIMER1", "IRQ_TIMER2", "IRQ_TIMER3",
      "IRQ_SERIAL", "IRQ_DMA0",   "IRQ_DMA1",   "IRQ_DMA2",   "IRQ_DMA3",   "IRQ_KEYPAD", "IRQ_GAMEPAK",
  };
  return (bit < 14U) ? kBits[bit] : nullptr;
}

const char* nds_irq_bit_name(uint32_t bit) {
  static constexpr const char* kBits[25] = {
      "IRQ_VBLANK",    "IRQ_HBLANK",   "IRQ_VCOUNT",    "IRQ_TIMER0",   "IRQ_TIMER1",
      "IRQ_TIMER2",    "IRQ_TIMER3",   "IRQ_RTC",       "IRQ_DMA0",     "IRQ_DMA1",
      "IRQ_DMA2",      "IRQ_DMA3",     "IRQ_KEYPAD",    "IRQ_GBA_SLOT", nullptr,
      nullptr,         "IRQ_IPC_SYNC", "IRQ_IPC_EMPTY", "IRQ_IPC_RECV", "IRQ_CARD_DATA",
      "IRQ_CARD_IREQ", "IRQ_GXFIFO",   "IRQ_LID",       "IRQ_SPI",      "IRQ_WIFI",
  };
  return (bit < 25U) ? kBits[bit] : nullptr;
}

const char* nds_gx_cmd_name(uint8_t cmd) {
  switch (cmd) {
    case 0x00: return "NOP";
    case 0x10: return "MTX_MODE";
    case 0x11: return "MTX_PUSH";
    case 0x12: return "MTX_POP";
    case 0x13: return "MTX_STORE";
    case 0x14: return "MTX_RESTORE";
    case 0x15: return "MTX_IDENTITY";
    case 0x16: return "MTX_LOAD_4x4";
    case 0x17: return "MTX_LOAD_4x3";
    case 0x18: return "MTX_MULT_4x4";
    case 0x19: return "MTX_MULT_4x3";
    case 0x1A: return "MTX_MULT_3x3";
    case 0x1B: return "MTX_SCALE";
    case 0x1C: return "MTX_TRANS";
    case 0x20: return "COLOR";
    case 0x21: return "NORMAL";
    case 0x22: return "TEXCOORD";
    case 0x23: return "VTX_16";
    case 0x24: return "VTX_10";
    case 0x25: return "VTX_XY";
    case 0x26: return "VTX_XZ";
    case 0x27: return "VTX_YZ";
    case 0x28: return "VTX_DIFF";
    case 0x29: return "POLYGON_ATTR";
    case 0x2A: return "TEXIMAGE_PARAM";
    case 0x2B: return "PLTT_BASE";
    case 0x30: return "DIF_AMB";
    case 0x31: return "SPE_EMI";
    case 0x32: return "LIGHT_VECTOR";
    case 0x33: return "LIGHT_COLOR";
    case 0x34: return "SHININESS";
    case 0x40: return "BEGIN_VTXS";
    case 0x41: return "END_VTXS";
    case 0x50: return "SWAP_BUFFERS";
    case 0x60: return "VIEWPORT";
    case 0x70: return "BOX_TEST";
    case 0x71: return "POS_TEST";
    case 0x72: return "VEC_TEST";
    default: return nullptr;
  }
}

bool render_irq_bitmask(uint32_t u, uint32_t valid_mask, const char* (*name_fn)(uint32_t),
                        HighLevelILTokenEmitter& tokens, BNOperatorPrecedence precedence) {
  if (u == 0 || (u & ~valid_mask) != 0U) return false;
  std::vector<const char*> names;
  for (uint32_t b = 0; b < 32U; ++b) {
    if ((u & (1U << b)) != 0U) {
      const char* n = name_fn(b);
      if (!n) return false;
      names.push_back(n);
    }
  }
  if (names.empty()) return false;
  const bool need_parens = names.size() > 1 && precedence > BitwiseOrOperatorPrecedence;
  if (need_parens) tokens.AppendOpenParen();
  for (size_t i = 0; i < names.size(); ++i) {
    if (i > 0) tokens.Append(OperationToken, " | ");
    tokens.Append(TypeNameToken, names[i]);
  }
  if (need_parens) tokens.AppendCloseParen();
  return true;
}

class GbaIrqMaskRenderer : public ConstantRenderer {
 public:
  GbaIrqMaskRenderer() : ConstantRenderer("armgame.gba.irq_mask") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!func || !type) return false;
    auto fn = func->GetFunction();
    if (!fn || !analysis::is_gba_platform(fn->GetPlatform())) return false;
    if (type_has_name(type, "GbaIrqMask")) return true;
    return type->GetClass() == IntegerTypeClass && (type->GetWidth() == 2 || type->GetWidth() == 4);
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence precedence) override {
    if (!type_has_name(type, "GbaIrqMask") &&
        !parent_context_matches(instr, "GbaIrqMask", /*allow_ordered_cmp=*/false, /*allow_bitwise=*/true)) {
      return false;
    }
    if (val < 0 || val > 0x3FFF) return false;
    return render_irq_bitmask(static_cast<uint32_t>(val), 0x3FFFU, gba_irq_bit_name, tokens, precedence);
  }
};

class NdsIrqMaskRenderer : public ConstantRenderer {
 public:
  NdsIrqMaskRenderer() : ConstantRenderer("armgame.nds.irq_mask") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!func || !type) return false;
    auto fn = func->GetFunction();
    if (!fn || !analysis::is_nds_platform(fn->GetPlatform())) return false;
    if (type_has_name(type, "NdsIrqMask")) return true;
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence precedence) override {
    if (!type_has_name(type, "NdsIrqMask") &&
        !parent_context_matches(instr, "NdsIrqMask", /*allow_ordered_cmp=*/false, /*allow_bitwise=*/true)) {
      return false;
    }
    const uint64_t u64 = static_cast<uint64_t>(val);
    if (u64 > 0xFFFFFFFFULL) return false;
    return render_irq_bitmask(static_cast<uint32_t>(u64), 0x01FF3FFFU, nds_irq_bit_name, tokens, precedence);
  }
};

class NdsGxPackedCmdRenderer : public ConstantRenderer {
 public:
  NdsGxPackedCmdRenderer() : ConstantRenderer("armgame.nds.gx_cmd") {}

  bool IsValidForType(HighLevelILFunction* func, Type* type) override {
    if (!func || !type) return false;
    auto fn = func->GetFunction();
    if (!fn || !analysis::is_nds9_platform(fn->GetPlatform())) return false;
    if (type_has_name(type, "NdsGxPackedCmd")) return true;
    return type->GetClass() == IntegerTypeClass && type->GetWidth() == 4;
  }

  bool RenderConstant(const HighLevelILInstruction& instr, Type* type, int64_t val,
                      HighLevelILTokenEmitter& tokens, DisassemblySettings*,
                      BNOperatorPrecedence) override {
    if (is_bitwise_operand(instr)) return false;
    if (!type_has_name(type, "NdsGxPackedCmd") && !parent_context_matches(instr, "NdsGxPackedCmd")) return false;
    const uint64_t u64 = static_cast<uint64_t>(val);
    if (u64 == 0 || u64 > 0xFFFFFFFFULL) return false;
    const uint32_t u = static_cast<uint32_t>(u64);
    const uint8_t c[4] = {
        static_cast<uint8_t>(u & 0xFFU),
        static_cast<uint8_t>((u >> 8) & 0xFFU),
        static_cast<uint8_t>((u >> 16) & 0xFFU),
        static_cast<uint8_t>((u >> 24) & 0xFFU),
    };
    const char* n[4] = {nds_gx_cmd_name(c[0]), nds_gx_cmd_name(c[1]), nds_gx_cmd_name(c[2]), nds_gx_cmd_name(c[3])};
    if (!n[0] || !n[1] || !n[2] || !n[3]) return false;

    tokens.Append(CodeSymbolToken, "GX_PACK");
    tokens.AppendOpenParen();
    for (int i = 0; i < 4; ++i) {
      if (i > 0) tokens.Append(TextToken, ", ");
      tokens.Append(TypeNameToken, n[i]);
    }
    tokens.AppendCloseParen();
    return true;
  }
};

} // namespace

void register_gba_nds_renderers() {
  ConstantRenderer::Register(new GbaIrqMaskRenderer());
  ConstantRenderer::Register(new NdsIrqMaskRenderer());
  ConstantRenderer::Register(new NdsGxPackedCmdRenderer());
}

} // namespace armgame::render

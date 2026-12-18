#include "arch/thumb1_arch.hpp"

#include <cstring>
#include <map>
#include <memory>
#include <set>
#include <vector>

#include "analysis/metadata.hpp"
#include "analysis/switch_helpers.hpp"
#include "analysis/veneers.hpp"
#include "arch/isa_filter.hpp"
#include "arch/armv7_disasm.hpp"
#include "il.h"
#include "lowlevelilinstruction.h"
#include "spec.h"
#include "disassembler.h"
#include "util.hpp"

namespace armgame {

namespace {

// Thread-local scope active ONLY during stock DefaultAnalyzeBasicBlocks on this worker thread.
// `helper_map` is lazily fetched on the first Thumb-1 CallDestination so pure-ARM and leaf Thumb
// functions pay zero cache/metadata overhead.
struct Thumb1SwitchBlockScope {
  BinaryNinja::BinaryView* view = nullptr;
  Thumb1Architecture* thumb_arch = nullptr;
  uint64_t func_start = 0;
  std::shared_ptr<const analysis::SwitchHelperMap> helper_map;
  std::map<uint64_t, std::set<BinaryNinja::ArchAndAddr>>* direct_refs = nullptr;
  Thumb1SwitchBlockScope* prev = nullptr;
};

thread_local Thumb1SwitchBlockScope* g_switch_block_scope = nullptr;

// RAII pause prevents re-entrancy when `resolve_veneer` or `parse_switch_table` inspects instructions.
struct PauseSwitchBlockScope {
  Thumb1SwitchBlockScope* saved;
  PauseSwitchBlockScope() : saved(g_switch_block_scope) { g_switch_block_scope = nullptr; }
  ~PauseSwitchBlockScope() { g_switch_block_scope = saved; }
  PauseSwitchBlockScope(const PauseSwitchBlockScope&) = delete;
  PauseSwitchBlockScope& operator=(const PauseSwitchBlockScope&) = delete;
  PauseSwitchBlockScope(PauseSwitchBlockScope&&) = delete;
  PauseSwitchBlockScope& operator=(PauseSwitchBlockScope&&) = delete;
};

inline uint32_t thumb_arch_mask(IsaProfile profile) {
  switch (profile) {
    case IsaProfile::Armv4T: return ARCH_ARMv4T;
    case IsaProfile::Armv5TE: return ARCH_ARMv5T;
    case IsaProfile::Armv6KVfpv2: return ARCH_ARMv6;
  }
  return ARCH_ARMv4T;
}

bool decode_thumb1(IsaProfile profile, const uint8_t* data, uint64_t addr, size_t maxLen,
                   decomp_result& res, size_t& instrLen) {
  if (maxLen < 2) return false;
  const uint16_t hw0 = rd_u16_le(data);

  // In Thumb-1 (no Thumb-2), the ONLY valid 32-bit instructions are:
  //   BL  imm: hw0 in 0xF000..0xF7FF, hw1 in 0xF800..0xFFFF (ARMv4T+)
  //   BLX imm: hw0 in 0xF000..0xF7FF, hw1 in 0xE800..0xEFFF with bit0 == 0 (ARMv5T+)
  // Reject all other 0xE800..0xFFFF encodings (Thumb-2 32-bit ops & orphaned BL halves).
  if (hw0 >= 0xE800U) {
    if (hw0 < 0xF000U || hw0 > 0xF7FFU) return false;
    if (maxLen < 4) return false;
    const uint16_t hw1 = rd_u16_le(data + 2);
    const bool is_bl = (hw1 & 0xF800U) == 0xF800U;
    const bool is_blx = (hw1 & 0xF801U) == 0xE800U;
    if (!is_bl && !(is_blx && profile != IsaProfile::Armv4T)) return false;
  } else {
    if (!is_valid_thumb16_encoding(profile, hw0)) return false;
  }

  decomp_request req = {};
  std::memset(&res, 0, sizeof(res));
  req.addr = static_cast<uint32_t>(addr);
  req.arch = thumb_arch_mask(profile);
  req.instrSet = INSTRSET_THUMB;
  req.instr_word16 = hw0;
  if (hw0 >= 0xF000U && maxLen >= 4) {
    req.instr_word32 = (uint32_t(hw0) << 16) | rd_u16_le(data + 2);
  }
  if (thumb_decompose(&req, &res) != STATUS_OK) return false;
  instrLen = res.instrSize / 8U;
  if (instrLen != 2U && instrLen != 4U) return false;
  if (instrLen > maxLen) return false;
  return true;
}

} // namespace

using namespace BinaryNinja;
using namespace armv7;

Thumb1Architecture::Thumb1Architecture(IsaProfile profile, Ref<Architecture> stockThumb, Ref<Architecture> arm)
    : Architecture(thumb_arch_name(profile)),
      m_profile(profile),
      m_stockThumb(std::move(stockThumb)),
      m_arm(std::move(arm)) {}

uint32_t Thumb1Architecture::GetStackPointerRegister() { return REG_SP; }
uint32_t Thumb1Architecture::GetLinkRegister() { return REG_LR; }

Ref<Architecture> Thumb1Architecture::GetAssociatedArchitectureByAddress(uint64_t& addr) {
  if (addr & 1ULL) {
    addr &= ~1ULL;
    return this;
  }
  return m_arm;
}

std::string Thumb1Architecture::GetRegisterName(uint32_t reg) { return m_arm->GetRegisterName(reg); }
std::string Thumb1Architecture::GetFlagName(uint32_t flag) { return m_arm->GetFlagName(flag); }
std::string Thumb1Architecture::GetFlagWriteTypeName(uint32_t flags) { return m_arm->GetFlagWriteTypeName(flags); }
BNFlagRole Thumb1Architecture::GetFlagRole(uint32_t flag, uint32_t semClass) {
  return m_arm->GetFlagRole(flag, semClass);
}
std::vector<uint32_t> Thumb1Architecture::GetAllFlags() { return m_arm->GetAllFlags(); }
std::vector<uint32_t> Thumb1Architecture::GetAllFlagWriteTypes() { return m_arm->GetAllFlagWriteTypes(); }
std::vector<uint32_t> Thumb1Architecture::GetFlagsWrittenByFlagWriteType(uint32_t flags) {
  return m_arm->GetFlagsWrittenByFlagWriteType(flags);
}
std::vector<uint32_t> Thumb1Architecture::GetFlagsRequiredForFlagCondition(BNLowLevelILFlagCondition cond,
                                                                           uint32_t semClass) {
  return m_arm->GetFlagsRequiredForFlagCondition(cond, semClass);
}
size_t Thumb1Architecture::GetFlagWriteLowLevelIL(BNLowLevelILOperation op, size_t size, uint32_t writeType,
                                                  uint32_t flag, BNRegisterOrConstant* operands,
                                                  size_t operandCount, LowLevelILFunction& il) {
  return m_arm->GetFlagWriteLowLevelIL(op, size, writeType, flag, operands, operandCount, il);
}

std::vector<uint32_t> Thumb1Architecture::GetAllIntrinsics() { return m_arm->GetAllIntrinsics(); }
std::string Thumb1Architecture::GetIntrinsicName(uint32_t intrinsic) { return m_arm->GetIntrinsicName(intrinsic); }
std::vector<NameAndType> Thumb1Architecture::GetIntrinsicInputs(uint32_t intrinsic) {
  return m_arm->GetIntrinsicInputs(intrinsic);
}
std::vector<Confidence<Ref<Type>>> Thumb1Architecture::GetIntrinsicOutputs(uint32_t intrinsic) {
  return m_arm->GetIntrinsicOutputs(intrinsic);
}

std::vector<uint32_t> Thumb1Architecture::GetFullWidthRegisters() { return m_arm->GetFullWidthRegisters(); }
std::vector<uint32_t> Thumb1Architecture::GetAllRegisters() { return m_arm->GetAllRegisters(); }
std::vector<uint32_t> Thumb1Architecture::GetSystemRegisters() { return m_arm->GetSystemRegisters(); }
BNRegisterInfo Thumb1Architecture::GetRegisterInfo(uint32_t reg) { return m_arm->GetRegisterInfo(reg); }

bool Thumb1Architecture::GetInstructionInfo(const uint8_t* data, uint64_t addr, size_t maxLen,
                                            InstructionInfo& result) {
  decomp_result res;
  size_t instrLen = 0;
  if (!decode_thumb1(m_profile, data, addr, maxLen, res, instrLen)) return false;

  const uint16_t hw0 = rd_u16_le(data);
  // Thumb `bx pc` (0x4778) jumps to ARM mode at Align(PC, 4) = (addr + 4) & ~3.
  // Stock thumb2 leaves it unresolved / off by +2 when addr % 4 == 2.
  if (hw0 == 0x4778U) {
    result.length = 2;
    result.AddBranch(UnconditionalBranch, (addr + 4ULL) & ~3ULL, m_arm);
    return true;
  }

  if (!m_stockThumb->GetInstructionInfo(data, addr, instrLen, result)) return false;

  for (size_t i = 0; i < result.branchCount; ++i) {
    if (result.branchArch[i]) {
      if (result.branchArch[i] == m_stockThumb->GetObject()) {
        result.branchArch[i] = GetObject();
      } else {
        result.branchArch[i] = m_arm->GetObject();
      }
    }
  }

  // ARMv4T: only BX switches mode; POP {..., pc} stays in Thumb mode.
  if (!has_v5_interworking_loads(m_profile) && (hw0 & 0xFF87U) != 0x4700U) {
    result.archTransitionByTargetAddr = false;
  }

  // During stock DefaultAnalyzeBasicBlocks, convert validated Thumb-1 switch-helper calls into
  // UnresolvedBranch so stock discovery stops before the inline jump table and expands case edges
  // natively from indirectBranches without duplicating DefaultAnalyzeBasicBlocks.
  if (g_switch_block_scope && g_switch_block_scope->thumb_arch == this) {
    Thumb1SwitchBlockScope& scope = *g_switch_block_scope;
    for (size_t i = 0; i < result.branchCount; ++i) {
      if (result.branchType[i] != CallDestination) continue;
      if (!scope.helper_map) {
        scope.helper_map = analysis::get_switch_helper_map(scope.view);
      }
      if (!scope.helper_map || scope.helper_map->empty()) break;

      PauseSwitchBlockScope pause;
      const uint64_t orig_target = result.branchTarget[i] & ~1ULL;
      uint64_t call_target = orig_target;
      const bool target_is_thumb = result.branchArch[i] ? (result.branchArch[i] == GetObject()) : true;
      auto hit = scope.helper_map->find(call_target);
      if (hit == scope.helper_map->end()) {
        if (auto resolved = analysis::resolve_veneer(scope.view, call_target, target_is_thumb,
                                                     m_profile == IsaProfile::Armv4T, false)) {
          hit = scope.helper_map->find(resolved->target & ~1ULL);
          if (hit != scope.helper_map->end()) call_target = hit->first;
        }
      }
      if (hit != scope.helper_map->end()) {
        if (analysis::parse_switch_table(scope.view, this, hit->second, scope.func_start, addr)) {
          if (scope.direct_refs) {
            (*scope.direct_refs)[call_target].emplace(this, addr);
            if (orig_target != call_target) {
              (*scope.direct_refs)[orig_target].emplace(this, addr);
            }
          }
          result.branchType[i] = UnresolvedBranch;
          result.branchTarget[i] = 0;
          result.branchArch[i] = nullptr;
        }
      }
    }
  }

  return true;
}

bool Thumb1Architecture::GetInstructionText(const uint8_t* data, uint64_t addr, size_t& len,
                                            std::vector<InstructionTextToken>& result) {
  decomp_result res;
  size_t instrLen = 0;
  if (!decode_thumb1(m_profile, data, addr, len, res, instrLen)) return false;
  size_t stockLen = instrLen;
  if (!m_stockThumb->GetInstructionText(data, addr, stockLen, result)) return false;
  len = instrLen;
  return true;
}

bool Thumb1Architecture::GetInstructionLowLevelIL(const uint8_t* data, uint64_t addr, size_t& len,
                                                  LowLevelILFunction& il) {
  decomp_result res;
  size_t instrLen = 0;
  if (!decode_thumb1(m_profile, data, addr, len, res, instrLen)) return false;
  len = instrLen;

  const uint16_t hw0 = rd_u16_le(data);
  if (hw0 == 0x4778U) {
    const uint64_t target = (addr + 4ULL) & ~3ULL;
    if (BNLowLevelILLabel* lbl = il.GetLabelForAddress(m_arm, target)) {
      il.AddInstruction(il.Goto(*lbl));
    } else {
      il.AddInstruction(il.Jump(il.ConstPointer(4, target)));
    }
    return true;
  }
  // Thumb-1 `mov pc, rM` (0x4687 | (rm<<3)) and `add pc, rM` (0x4487 | (rm<<3)) stay in Thumb mode
  // and architecturally clear bit 0 (`& ~1`).
  if ((hw0 & 0xFF87U) == 0x4687U) {
    const uint32_t rm = (hw0 >> 3) & 0xFU;
    ExprId dst = (rm == 15U) ? il.ConstPointer(4, (addr + 4ULL) & ~1ULL)
                             : il.And(4, il.Register(4, REG_R0 + rm), il.Const(4, ~1U));
    il.AddInstruction(il.Jump(dst));
    return true;
  }
  if ((hw0 & 0xFF87U) == 0x4487U) {
    const uint32_t rm = (hw0 >> 3) & 0xFU;
    ExprId rhs = (rm == 15U) ? il.Const(4, addr + 4ULL) : il.Register(4, REG_R0 + rm);
    il.AddInstruction(il.Jump(il.And(4, il.Add(4, il.Const(4, addr + 4ULL), rhs), il.Const(4, ~1U))));
    return true;
  }

  GetLowLevelILForThumbInstruction(this, il, &res, false);
  return true;
}

void analyze_basic_blocks_with_thumb1_switches(Function* function, BasicBlockAnalysisContext& context,
                                               Thumb1Architecture* thumb_arch) {
  auto view = function ? function->GetView() : nullptr;
  if (!view || !thumb_arch) {
    Architecture::DefaultAnalyzeBasicBlocks(function, context);
    return;
  }

  struct ScopeGuard {
    Thumb1SwitchBlockScope scope;
    ScopeGuard(BinaryView* v, Thumb1Architecture* arch, uint64_t start,
               std::map<uint64_t, std::set<ArchAndAddr>>* refs) {
      scope.view = v;
      scope.thumb_arch = arch;
      scope.func_start = start;
      scope.direct_refs = refs;
      scope.prev = g_switch_block_scope;
      g_switch_block_scope = &scope;
    }
    ~ScopeGuard() { g_switch_block_scope = scope.prev; }
    ScopeGuard(const ScopeGuard&) = delete;
    ScopeGuard& operator=(const ScopeGuard&) = delete;
    ScopeGuard(ScopeGuard&&) = delete;
    ScopeGuard& operator=(ScopeGuard&&) = delete;
  };

  ScopeGuard guard(view, thumb_arch, function->GetStart(), &context.GetDirectCodeReferences());
  Architecture::DefaultAnalyzeBasicBlocks(function, context);
}

void Thumb1Architecture::AnalyzeBasicBlocks(Function* function, BasicBlockAnalysisContext& context) {
  analyze_basic_blocks_with_thumb1_switches(function, context, this);
}

bool Thumb1Architecture::CanAssemble() { return m_stockThumb->CanAssemble(); }
bool Thumb1Architecture::Assemble(const std::string& code, uint64_t addr, DataBuffer& result, std::string& errors) {
  return m_stockThumb->Assemble(code, addr, result, errors);
}
bool Thumb1Architecture::IsNeverBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->IsNeverBranchPatchAvailable(data, addr, len);
}
bool Thumb1Architecture::IsAlwaysBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->IsAlwaysBranchPatchAvailable(data, addr, len);
}
bool Thumb1Architecture::IsInvertBranchPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->IsInvertBranchPatchAvailable(data, addr, len);
}
bool Thumb1Architecture::IsSkipAndReturnZeroPatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->IsSkipAndReturnZeroPatchAvailable(data, addr, len);
}
bool Thumb1Architecture::IsSkipAndReturnValuePatchAvailable(const uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->IsSkipAndReturnValuePatchAvailable(data, addr, len);
}
bool Thumb1Architecture::ConvertToNop(uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->ConvertToNop(data, addr, len);
}
bool Thumb1Architecture::AlwaysBranch(uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->AlwaysBranch(data, addr, len);
}
bool Thumb1Architecture::InvertBranch(uint8_t* data, uint64_t addr, size_t len) {
  return m_stockThumb->InvertBranch(data, addr, len);
}
bool Thumb1Architecture::SkipAndReturnValue(uint8_t* data, uint64_t addr, size_t len, uint64_t value) {
  return m_stockThumb->SkipAndReturnValue(data, addr, len, value);
}

} // namespace armgame

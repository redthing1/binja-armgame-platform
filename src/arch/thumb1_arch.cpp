#include "arch/thumb1_arch.hpp"

#include <cstring>
#include <map>
#include <queue>
#include <set>
#include <span>
#include <unordered_map>
#include <vector>

#include "analysis/metadata.hpp"
#include "analysis/switch_helpers.hpp"
#include "analysis/veneers.hpp"
#include "arch/isa_filter.hpp"
#include "armv7.h"
#include "il.h"
#include "lowlevelilinstruction.h"
#include "spec.h"
#include "disassembler.h"
#include "util.hpp"

namespace armgame {

namespace {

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

void Thumb1Architecture::AnalyzeBasicBlocks(Function* function, BasicBlockAnalysisContext& context) {
  auto view = function ? function->GetView() : nullptr;
  if (!view) {
    DefaultAnalyzeBasicBlocks(function, context);
    return;
  }

  const auto helpers_vec = analysis::load_switch_helpers(view);
  if (helpers_vec.empty()) {
    DefaultAnalyzeBasicBlocks(function, context);
    return;
  }

  std::unordered_map<uint64_t, analysis::SwitchHelperInfo> helper_map;
  helper_map.reserve(helpers_vec.size());
  for (const auto& h : helpers_vec) helper_map[h.address & ~1ULL] = h;

  const auto func_platform = function->GetPlatform();
  const auto func_start = function->GetStart();
  const auto indirect_branches = context.GetIndirectBranches();
  const auto& indirect_no_ret = context.GetIndirectNoReturnCalls();
  auto& direct_refs = context.GetDirectCodeReferences();
  auto& direct_no_ret = context.GetDirectNoReturnCalls();
  auto instr_data = context.GetLifterInstructionData();
  const bool translate_tail_calls = context.GetTranslateTailCalls();
  const uint64_t max_size = context.GetMaxFunctionSize();
  uint64_t total_size = 0;

  const bool has_segments = !view->GetSegments().empty();
  auto is_valid_exec = [&](uint64_t target) {
    if (!view->IsValidOffset(target)) return false;
    return !has_segments || view->IsOffsetExecutable(target);
  };

  std::queue<ArchAndAddr> work;
  std::set<ArchAndAddr> seen;
  std::map<ArchAndAddr, Ref<BasicBlock>> instr_blocks;

  ArchAndAddr entry(this, func_start);
  work.push(entry);
  seen.insert(entry);

  while (!work.empty()) {
    if (view->AnalysisIsAborted()) return;
    ArchAndAddr loc = work.front();
    work.pop();

    Ref<BasicBlock> block = context.CreateBasicBlock(loc.arch, loc.address);
    bool ended = false;

    while (!ended) {
      if (view->AnalysisIsAborted()) return;

      if (auto it = instr_blocks.find(loc); it != instr_blocks.end()) {
        Ref<BasicBlock> target_block = it->second;
        if (target_block->GetStart() == loc.address) {
          block->AddPendingOutgoingEdge(UnconditionalBranch, loc.address, loc.arch,
                                        block->GetStart() != loc.address);
        } else {
          Ref<BasicBlock> split = context.CreateBasicBlock(loc.arch, loc.address);
          if (instr_data) {
            std::span<const uint8_t> tail = instr_data->Get(target_block, loc.address);
            std::vector<uint8_t> copy(tail.begin(), tail.end());
            instr_data->Append(split, copy);
          }
          split->SetFallThroughToFunction(target_block->IsFallThroughToFunction());
          split->SetUndeterminedOutgoingEdges(target_block->HasUndeterminedOutgoingEdges());
          split->SetCanExit(target_block->CanExit());
          split->SetEnd(target_block->GetEnd());

          target_block->SetFallThroughToFunction(false);
          target_block->SetUndeterminedOutgoingEdges(false);
          target_block->SetCanExit(true);
          target_block->SetEnd(loc.address);

          for (uint64_t a = loc.address; a < split->GetEnd(); a += 2) {
            auto k = instr_blocks.find(ArchAndAddr(loc.arch, a));
            if (k != instr_blocks.end() && k->second == target_block) k->second = split;
          }
          for (const auto& edge : target_block->GetPendingOutgoingEdges()) {
            split->AddPendingOutgoingEdge(edge.type, edge.target, edge.arch, edge.fallThrough);
          }
          target_block->ClearPendingOutgoingEdges();
          target_block->AddPendingOutgoingEdge(UnconditionalBranch, loc.address, loc.arch, true);
          seen.insert(loc);
          context.AddFunctionBasicBlock(split);
          block->AddPendingOutgoingEdge(UnconditionalBranch, loc.address, loc.arch,
                                        block->GetStart() != loc.address);
        }
        break;
      }

      uint8_t opcode[4];
      const size_t avail = view->Read(opcode, loc.address, loc.arch->GetMaxInstructionLength());
      if (avail < 2) {
        block->SetHasInvalidInstructions(true);
        break;
      }

      InstructionInfo info;
      if (!loc.arch->GetInstructionInfo(opcode, loc.address, avail, info) || info.length == 0 ||
          info.length > avail) {
        block->SetHasInvalidInstructions(true);
        break;
      }

      instr_blocks[loc] = block;
      bool ends_block = false;

      for (size_t i = 0; i < info.branchCount; ++i) {
        const auto bt = info.branchType[i];
        if (bt == CallDestination) {
          if (loc.arch->GetObject() == GetObject()) {
            uint64_t call_target = info.branchTarget[i] & ~1ULL;
            auto hit = helper_map.find(call_target);
            if (hit == helper_map.end()) {
              const bool target_is_thumb =
                  info.branchArch[i] ? (info.branchArch[i] == GetObject()) : true;
              if (auto resolved = analysis::resolve_veneer(view, info.branchTarget[i] & ~1ULL, target_is_thumb,
                                                           m_profile == IsaProfile::Armv4T, false)) {
                hit = helper_map.find(resolved->target & ~1ULL);
                if (hit != helper_map.end()) call_target = hit->first;
              }
            }
            if (hit != helper_map.end()) {
              if (auto tbl = analysis::parse_switch_table(view, this, hit->second, func_start, loc.address)) {
                analysis::define_switch_table_datavar(view, *tbl);
                direct_refs[call_target].emplace(loc);
                std::set<uint64_t> unique_targets(tbl->case_targets.begin(), tbl->case_targets.end());
                if (tbl->default_target) unique_targets.insert(*tbl->default_target);
                for (uint64_t t : unique_targets) {
                  direct_refs[t].emplace(loc);
                  ArchAndAddr dst(this, t);
                  block->AddPendingOutgoingEdge(IndirectBranch, t, this);
                  if (seen.insert(dst).second) work.push(dst);
                }
                ends_block = true;
                continue;
              }
            }
          }

          if (is_valid_exec(info.branchTarget[i])) {
            Ref<Architecture> dst_arch =
                info.branchArch[i] ? Ref<Architecture>(new CoreArchitecture(info.branchArch[i])) : loc.arch;
            Ref<Platform> dst_plat = func_platform;
            if (dst_arch->GetObject() != func_platform->GetArchitecture()->GetObject()) {
              if (auto rel = func_platform->GetRelatedPlatform(dst_arch)) dst_plat = rel;
            }
            if (auto callee = view->AddFunctionForAnalysis(dst_plat, info.branchTarget[i], true)) {
              context.AddTempOutgoingReference(callee);
              direct_refs[info.branchTarget[i]].emplace(loc);
              if (!callee->CanReturn()) {
                direct_no_ret.insert(loc);
                ends_block = true;
                block->SetCanExit(false);
              }
            }
          }
        } else if (bt == UnconditionalBranch || bt == TrueBranch || bt == FalseBranch) {
          ends_block = true;
          if (is_valid_exec(info.branchTarget[i])) {
            Ref<Architecture> dst_arch =
                info.branchArch[i] ? Ref<Architecture>(new CoreArchitecture(info.branchArch[i])) : loc.arch;
            Ref<Platform> dst_plat = func_platform;
            if (dst_arch->GetObject() != func_platform->GetArchitecture()->GetObject()) {
              if (auto rel = func_platform->GetRelatedPlatform(dst_arch)) dst_plat = rel;
            }
            direct_refs[info.branchTarget[i]].emplace(loc);
            auto other = function->GetCalleeForAnalysis(dst_plat, info.branchTarget[i], true);
            if (translate_tail_calls && other && other->GetStart() != func_start && bt == UnconditionalBranch) {
              context.AddTempOutgoingReference(other);
              if (!other->CanReturn()) {
                direct_no_ret.insert(loc);
                block->SetCanExit(false);
              }
            } else {
              ArchAndAddr dst(dst_arch, info.branchTarget[i]);
              block->AddPendingOutgoingEdge(bt, dst.address, dst.arch);
              if (seen.insert(dst).second) work.push(dst);
            }
          }
        } else if (bt == SystemCall) {
          uint32_t sc_id = 0xFFFFFFFFU;
          if (info.length == 2 && opcode[1] == 0xDFU) {
            sc_id = opcode[0];
          } else if (info.length == 4) {
            const uint32_t w = rd_u32_le(opcode);
            if ((w >> 28) != 0xFU && (w & 0x0F000000U) == 0x0F000000U) {
              sc_id = w & 0x00FFFFFFU;
              if ((sc_id & 0xFFFFU) == 0U && sc_id != 0U) sc_id >>= 16;
            }
          }
          if (sc_id != 0xFFFFFFFFU) {
            Ref<Platform> sc_plat = func_platform;
            if (loc.arch->GetObject() != func_platform->GetArchitecture()->GetObject()) {
              if (auto rel = func_platform->GetRelatedPlatform(loc.arch)) sc_plat = rel;
            }
            if (auto sc_type = sc_plat ? sc_plat->GetSystemCallType(sc_id) : nullptr) {
              if (!sc_type->CanReturn()) {
                ends_block = true;
                if (info.branchCount == 1) {
                  direct_no_ret.insert(loc);
                  block->SetCanExit(false);
                }
              }
            }
          }
        } else if (bt == FunctionReturn) {
          ends_block = true;
        } else if (bt == IndirectBranch || bt == UnresolvedBranch || bt == ExceptionBranch) {
          ends_block = true;
          if (bt == IndirectBranch || bt == UnresolvedBranch) {
            Ref<LowLevelILFunction> tmp_il = new LowLevelILFunction(loc.arch, nullptr);
            size_t tmp_len = info.length;
            loc.arch->GetInstructionLowLevelIL(opcode, loc.address, tmp_len, *tmp_il);
            for (size_t idx = 0; idx < tmp_il->GetInstructionCount(); ++idx) {
              if ((*tmp_il)[idx].operation == LLIL_CALL) {
                ends_block = false;
                break;
              }
            }
          }
          if (auto ib = indirect_branches.find(loc); ib != indirect_branches.end()) {
            for (const auto& target_aa : ib->second) {
              direct_refs[target_aa.address].emplace(loc);
              block->AddPendingOutgoingEdge(IndirectBranch, target_aa.address, target_aa.arch);
              if (seen.insert(target_aa).second) work.push(target_aa);
            }
          } else if (bt == ExceptionBranch) {
            block->SetCanExit(false);
          } else if (ends_block) {
            block->SetUndeterminedOutgoingEdges(true);
          }
        }
      }

      if (indirect_no_ret.count(loc)) {
        ends_block = true;
        block->SetCanExit(false);
      }

      loc.address += info.length;
      if (instr_data) instr_data->Append(block, std::span<const uint8_t>(opcode, info.length));
      total_size += info.length;

      if (ends_block) break;
      if (max_size && total_size > max_size) {
        context.SetMaxSizeReached(true);
        break;
      }
    }

    if (block->GetStart() < loc.address) {
      block->SetEnd(loc.address);
      context.AddFunctionBasicBlock(block);
    }
  }

  context.Finalize();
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

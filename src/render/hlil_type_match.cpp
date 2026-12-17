#include "render/hlil_type_match.hpp"

using namespace BinaryNinja;

namespace armgame::render {

namespace {

Ref<Type> resolve_callee_func_type(const HighLevelILInstruction& call_expr) {
  if (!call_expr.function) return nullptr;
  HighLevelILInstruction dest;
  switch (call_expr.operation) {
    case HLIL_CALL:
      dest = call_expr.GetDestExpr<HLIL_CALL>();
      break;
    case HLIL_CALL_SSA:
      dest = call_expr.GetDestExpr<HLIL_CALL_SSA>();
      break;
    case HLIL_TAILCALL:
      dest = call_expr.GetDestExpr<HLIL_TAILCALL>();
      break;
    default:
      return nullptr;
  }

  if (dest.operation == HLIL_CONST_PTR || dest.operation == HLIL_IMPORT) {
    const uint64_t addr = dest.GetConstant();
    if (auto fn = call_expr.function->GetFunction()) {
      if (auto view = fn->GetView()) {
        if (auto plat = fn->GetPlatform()) {
          if (auto callee = view->GetAnalysisFunction(plat, addr)) {
            if (auto fty = callee->GetType()) return fty;
          }
        }
        auto funcs = view->GetAnalysisFunctionsForAddress(addr);
        if (!funcs.empty() && funcs[0]) {
          if (auto fty = funcs[0]->GetType()) return fty;
        }
      }
    }
  }

  if (auto dt = dest.GetType().GetValue()) {
    if (dt->GetClass() == FunctionTypeClass) return dt;
    if (dt->GetClass() == PointerTypeClass) {
      if (auto ct = dt->GetChildType().GetValue(); ct && ct->GetClass() == FunctionTypeClass) return ct;
    }
  }
  return nullptr;
}

bool expr_has_type_name(const HighLevelILInstruction& expr, const char* expected, int depth = 0);

bool ssa_var_has_type_name(HighLevelILFunction* ssa, Function* fn, const SSAVariable& sv, const char* expected,
                           int depth) {
  if (!ssa || !fn || depth > 4) return false;
  if (auto vt = fn->GetVariableType(sv.var).GetValue(); vt && type_has_name(vt, expected)) return true;
  const size_t def_idx = ssa->GetSSAVarDefinition(sv);
  if (def_idx >= ssa->GetExprCount()) return false;
  const auto def = ssa->GetExpr(def_idx);
  switch (def.operation) {
    case HLIL_VAR_INIT_SSA:
      return expr_has_type_name(def.GetSourceExpr<HLIL_VAR_INIT_SSA>(), expected, depth + 1);
    case HLIL_ASSIGN:
      return expr_has_type_name(def.GetSourceExpr<HLIL_ASSIGN>(), expected, depth + 1);
    case HLIL_ASSIGN_MEM_SSA:
      return expr_has_type_name(def.GetSourceExpr<HLIL_ASSIGN_MEM_SSA>(), expected, depth + 1);
    case HLIL_ASSIGN_UNPACK:
      return expr_has_type_name(def.GetSourceExpr<HLIL_ASSIGN_UNPACK>(), expected, depth + 1);
    case HLIL_ASSIGN_UNPACK_MEM_SSA:
      return expr_has_type_name(def.GetSourceExpr<HLIL_ASSIGN_UNPACK_MEM_SSA>(), expected, depth + 1);
    case HLIL_VAR_PHI: {
      for (const auto& src_sv : def.GetSourceSSAVariables<HLIL_VAR_PHI>()) {
        if (src_sv == sv) continue;
        if (ssa_var_has_type_name(ssa, fn, src_sv, expected, depth + 1)) return true;
      }
      return false;
    }
    default:
      return false;
  }
}

bool is_const_u64(const HighLevelILInstruction& e, uint64_t val) {
  return (e.operation == HLIL_CONST || e.operation == HLIL_CONST_PTR) &&
         static_cast<uint64_t>(e.GetConstant()) == val;
}

bool expr_has_type_name(const HighLevelILInstruction& expr, const char* expected, int depth) {
  if (depth > 4 || !expr.function) return false;
  if (auto t = expr.GetType().GetValue(); t && type_has_name(t, expected)) return true;

  switch (expr.operation) {
    case HLIL_SX:
    case HLIL_ZX:
    case HLIL_LOW_PART:
      return expr_has_type_name(expr.GetSourceExpr(), expected, depth + 1);

    case HLIL_AND: {
      // Switch Horizon R_VALUE(res) masks result with 0x3FFFFF (bits [21:0]).
      const auto l = expr.GetLeftExpr();
      const auto r = expr.GetRightExpr();
      if (is_const_u64(r, 0x3FFFFFULL)) return expr_has_type_name(l, expected, depth + 1);
      if (is_const_u64(l, 0x3FFFFFULL)) return expr_has_type_name(r, expected, depth + 1);
      return false;
    }

    case HLIL_CALL:
    case HLIL_CALL_SSA:
    case HLIL_TAILCALL: {
      if (auto fty = resolve_callee_func_type(expr)) {
        if (auto rt = fty->GetChildType().GetValue(); rt && type_has_name(rt, expected)) return true;
      }
      return false;
    }

    case HLIL_VAR:
    case HLIL_VAR_SSA: {
      auto fn = expr.function->GetFunction();
      if (!fn) return false;
      const Variable var =
          (expr.operation == HLIL_VAR) ? expr.GetVariable<HLIL_VAR>() : expr.GetSSAVariable<HLIL_VAR_SSA>().var;
      if (auto vt = fn->GetVariableType(var).GetValue(); vt && type_has_name(vt, expected)) return true;

      Ref<HighLevelILFunction> ssa = expr.function->GetSSAForm();
      if (!ssa) return false;
      SSAVariable sv;
      if (expr.operation == HLIL_VAR_SSA) {
        sv = expr.GetSSAVariable<HLIL_VAR_SSA>();
      } else {
        const size_t ssa_idx = expr.function->GetSSAExprIndex(expr.exprIndex);
        if (ssa_idx >= ssa->GetExprCount()) return false;
        const auto ssa_e = ssa->GetExpr(ssa_idx);
        if (ssa_e.operation != HLIL_VAR_SSA) return false;
        sv = ssa_e.GetSSAVariable<HLIL_VAR_SSA>();
      }
      return ssa_var_has_type_name(ssa, fn, sv, expected, depth + 1);
    }

    default:
      return false;
  }
}

} // namespace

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

bool unwrap_cast_parents(const HighLevelILInstruction& instr, HighLevelILInstruction& out_child,
                         HighLevelILInstruction& out_parent) {
  if (!instr.function || !instr.HasParent()) return false;
  HighLevelILInstruction cur = instr;
  HighLevelILInstruction parent = cur.GetParent();
  for (int hop = 0; hop < 3 && parent.exprIndex != cur.exprIndex &&
                    (parent.operation == HLIL_SX || parent.operation == HLIL_ZX || parent.operation == HLIL_LOW_PART);
       ++hop) {
    if (!parent.HasParent()) return false;
    cur = parent;
    parent = cur.GetParent();
  }
  if (parent.exprIndex == cur.exprIndex) return false;
  out_child = cur;
  out_parent = parent;
  return true;
}

bool is_bitwise_operand(const HighLevelILInstruction& instr) {
  HighLevelILInstruction cur, parent;
  if (!unwrap_cast_parents(instr, cur, parent)) return false;
  switch (parent.operation) {
    case HLIL_AND:
    case HLIL_OR:
    case HLIL_XOR:
    case HLIL_NOT:
    case HLIL_LSL:
    case HLIL_LSR:
    case HLIL_ASR:
    case HLIL_ROL:
    case HLIL_ROR:
      return true;
    default:
      return false;
  }
}

bool parent_context_matches(const HighLevelILInstruction& instr, const char* expected,
                            bool allow_ordered_cmp, bool allow_bitwise) {
  HighLevelILInstruction cur, parent;
  if (!unwrap_cast_parents(instr, cur, parent)) return false;

  switch (parent.operation) {
    case HLIL_CMP_SLT:
    case HLIL_CMP_SGE:
    case HLIL_CMP_SLE:
    case HLIL_CMP_SGT:
    case HLIL_CMP_ULT:
    case HLIL_CMP_UGE:
    case HLIL_CMP_ULE:
    case HLIL_CMP_UGT:
      if (!allow_ordered_cmp) return false;
      [[fallthrough]];
    case HLIL_CMP_E:
    case HLIL_CMP_NE: {
      const auto left = parent.GetLeftExpr();
      const auto right = parent.GetRightExpr();
      if (left.exprIndex == cur.exprIndex) return expr_has_type_name(right, expected);
      if (right.exprIndex == cur.exprIndex) return expr_has_type_name(left, expected);
      return false;
    }
    case HLIL_OR:
    case HLIL_AND:
    case HLIL_XOR: {
      if (!allow_bitwise) return false;
      const auto left = parent.GetLeftExpr();
      const auto right = parent.GetRightExpr();
      if (left.exprIndex == cur.exprIndex) return expr_has_type_name(right, expected);
      if (right.exprIndex == cur.exprIndex) return expr_has_type_name(left, expected);
      return false;
    }
    case HLIL_ASSIGN: {
      const auto dest = parent.GetDestExpr<HLIL_ASSIGN>();
      return dest.exprIndex != cur.exprIndex && expr_has_type_name(dest, expected);
    }
    case HLIL_ASSIGN_MEM_SSA: {
      const auto dest = parent.GetDestExpr<HLIL_ASSIGN_MEM_SSA>();
      return dest.exprIndex != cur.exprIndex && expr_has_type_name(dest, expected);
    }
    case HLIL_VAR_INIT: {
      const auto var = parent.GetDestVariable<HLIL_VAR_INIT>();
      auto fn = instr.function->GetFunction();
      if (!fn) return false;
      auto vt = fn->GetVariableType(var).GetValue();
      return vt && type_has_name(vt, expected);
    }
    case HLIL_VAR_INIT_SSA: {
      const auto sv = parent.GetDestSSAVariable<HLIL_VAR_INIT_SSA>();
      auto fn = instr.function->GetFunction();
      if (!fn) return false;
      auto vt = fn->GetVariableType(sv.var).GetValue();
      return vt && type_has_name(vt, expected);
    }
    case HLIL_RET: {
      auto fn = instr.function->GetFunction();
      if (!fn) return false;
      auto rt = fn->GetReturnType().GetValue();
      return rt && type_has_name(rt, expected);
    }
    case HLIL_CASE: {
      if (!parent.HasParent()) return false;
      const auto sw = parent.GetParent();
      if (sw.operation != HLIL_SWITCH) return false;
      return expr_has_type_name(sw.GetConditionExpr<HLIL_SWITCH>(), expected);
    }
    case HLIL_CALL:
    case HLIL_CALL_SSA:
    case HLIL_TAILCALL: {
      auto fty = resolve_callee_func_type(parent);
      if (!fty) return false;
      const auto params = fty->GetParameters();
      const auto args = parent.GetParameterExprs();
      size_t idx = 0;
      for (const auto& arg : args) {
        if (arg.exprIndex == cur.exprIndex) {
          if (idx < params.size()) {
            auto pt = params[idx].type.GetValue();
            return pt && type_has_name(pt, expected);
          }
          return false;
        }
        ++idx;
      }
      return false;
    }
    default:
      return false;
  }
}

} // namespace armgame::render

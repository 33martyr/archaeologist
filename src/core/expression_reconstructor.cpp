#include "archaeologist/expression_reconstructor.hpp"

#include <cstdio>

namespace archaeologist {

namespace {

uint64_t ssa_key(uint32_t slot, uint32_t ver) {
    return (static_cast<uint64_t>(slot) << 32) | static_cast<uint64_t>(ver);
}

std::string binary_op_str(IROp op) {
    switch (op) {
        case IROp::Add:        return "+";
        case IROp::Sub:        return "-";
        case IROp::Mul:        return "*";
        case IROp::Div:        return "/";
        case IROp::Mod:        return "%";
        case IROp::BitAnd:     return "&";
        case IROp::BitOr:      return "|";
        case IROp::BitXor:     return "^";
        case IROp::Shl:        return "<<";
        case IROp::Shr:        return ">>";
        case IROp::Sar:        return ">>";
        case IROp::CmpEq:      return "==";
        case IROp::CmpNe:      return "!=";
        case IROp::CmpLt:      return "<";
        case IROp::CmpLe:      return "<=";
        case IROp::CmpGt:      return ">";
        case IROp::CmpGe:      return ">=";
        case IROp::LogicalAnd: return "&&";
        case IROp::LogicalOr:  return "||";
        case IROp::PtrAdd:     return "+";
        default:               return "+";
    }
}

std::string invert_cmp_op(const std::string& op) {
    if (op == "==") return "!=";
    if (op == "!=") return "==";
    if (op == "<")  return ">=";
    if (op == "<=") return ">";
    if (op == ">")  return "<=";
    if (op == ">=") return "<";
    return {};
}

std::string resolve_member_name(const ExpressionContext& ctx, int32_t offset, IRType& out_type) {
    if (ctx.owner_class && ctx.session && offset >= 0) {
        for (const auto& f : ctx.owner_class->fields) {
            if (static_cast<int32_t>(f.offset) == offset) {
                return ctx.session->effective_field_name(*ctx.owner_class, f);
            }
        }
    }
    (void)out_type;
    char buf[32];
    if (offset >= 0) {
        std::snprintf(buf, sizeof(buf), "field_0x%X", static_cast<unsigned>(offset));
    } else {
        std::snprintf(buf, sizeof(buf), "field_neg_0x%X", static_cast<unsigned>(-offset));
    }
    return buf;
}

bool is_same_member_expr(const CppExprPtr& a, const CppExprPtr& b) {
    if (!a || !b || a->kind != CppExprKind::MemberAccess || b->kind != CppExprKind::MemberAccess) return false;
    if (a->member != b->member) return false;
    if (!a->lhs || !b->lhs || a->lhs->kind != CppExprKind::Identifier || b->lhs->kind != CppExprKind::Identifier) return false;
    return a->lhs->text == b->lhs->text;
}

} // namespace

void ExpressionReconstructor::prepare_context(const IRFunction& fn, ExpressionContext& ctx) {
    ctx.ssa_expr_cache.clear();
    ctx.ssa_use_count.clear();
    ctx.phi_copies_by_pred.clear();

    for (const auto& bb : fn.blocks) {
        for (const auto& insn : bb.instructions) {
            if (insn.is_dead) continue;
            if (insn.op == IROp::Phi && insn.dst.kind == IRValueKind::VReg && insn.dst.ssa_version > 0) {
                const std::string pname = "phi_v" + std::to_string(insn.dst.slot_id) + "_" + std::to_string(insn.dst.ssa_version);
                ctx.ssa_expr_cache[ssa_key(insn.dst.slot_id, insn.dst.ssa_version)] =
                    CppExpr::make_ident(pname, insn.result_type, insn.origin_rva);
                for (const auto& [pred_bb, val] : insn.phi_incoming) {
                    if (val.kind == IRValueKind::Undef) continue;
                    ctx.phi_copies_by_pred[pred_bb].push_back(PhiCopySpec{pname, insn.result_type, val, insn.origin_rva});
                }
            }
            for (const auto& op : insn.operands) {
                if (op.kind == IRValueKind::VReg && op.ssa_version > 0) {
                    ++ctx.ssa_use_count[ssa_key(op.slot_id, op.ssa_version)];
                }
            }
            for (const auto& [pred, val] : insn.phi_incoming) {
                (void)pred;
                if (val.kind == IRValueKind::VReg && val.ssa_version > 0) {
                    ++ctx.ssa_use_count[ssa_key(val.slot_id, val.ssa_version)];
                }
            }
        }
    }
}

CppExprPtr ExpressionReconstructor::lift_value(const IRValue& val, const ExpressionContext& ctx, uint32_t origin_rva) {
    switch (val.kind) {
        case IRValueKind::ConstInt:
            return CppExpr::make_int(val.int_val, val.type, origin_rva);
        case IRValueKind::ConstFloat:
            return CppExpr::make_float(val.float_val, val.type, origin_rva);
        case IRValueKind::Param:
            return CppExpr::make_ident(!val.name.empty() ? val.name : ("arg" + std::to_string(val.slot_id + 1)), val.type, origin_rva);
        case IRValueKind::StackSlot:
            return CppExpr::make_ident(val.to_string(), val.type, origin_rva);
        case IRValueKind::Global: {
            std::string gname = val.to_string();
            if (ctx.session) {
                for (const auto& g : ctx.session->model.globals) {
                    if (g.rva == val.global_rva && !g.inferred_name.empty()) {
                        gname = g.inferred_name;
                        break;
                    }
                }
            }
            return CppExpr::make_ident(std::move(gname), val.type, origin_rva);
        }
        case IRValueKind::VReg: {
            if (val.ssa_version > 0) {
                if (auto it = ctx.ssa_expr_cache.find(ssa_key(val.slot_id, val.ssa_version)); it != ctx.ssa_expr_cache.end()) {
                    return it->second;
                }
            }
            return CppExpr::make_ident("v" + std::to_string(val.slot_id) + "_" + std::to_string(val.ssa_version), val.type, origin_rva);
        }
        default:
            return CppExpr::make_ident("undef", val.type, origin_rva);
    }
}

CppExprPtr ExpressionReconstructor::reconstruct_block_statements(
    const IRBasicBlock& bb,
    ExpressionContext& ctx,
    std::vector<CppStmtPtr>& out_stmts,
    bool invert_branch_cond) {
    CppExprPtr branch_cond = nullptr;

    for (const auto& insn : bb.instructions) {
        if (insn.is_dead || insn.op == IROp::Nop || insn.op == IROp::Phi || insn.op == IROp::Branch) {
            continue;
        }

        if (insn.op == IROp::Unsupported) {
            out_stmts.push_back(CppStmt::make_comment(
                "[UNSUPPORTED @ " + format_rva_hex(insn.origin_rva) + "] " + insn.source_text + " (" + insn.unsupported_reason + ")",
                insn.origin_rva));
            continue;
        }

        if (insn.op == IROp::CondBranch) {
            if (!insn.operands.empty()) {
                branch_cond = lift_value(insn.operands[0], ctx, insn.origin_rva);
                if (invert_branch_cond && branch_cond) {
                    if (branch_cond->kind == CppExprKind::Binary) {
                        const std::string inv = invert_cmp_op(branch_cond->text);
                        if (!inv.empty()) {
                            branch_cond = CppExpr::make_binary(inv, branch_cond->lhs, branch_cond->rhs, IRType::make_bool(), insn.origin_rva);
                        } else {
                            branch_cond = CppExpr::make_unary("!", branch_cond, IRType::make_bool(), insn.origin_rva);
                        }
                    } else {
                        branch_cond = CppExpr::make_unary("!", branch_cond, IRType::make_bool(), insn.origin_rva);
                    }
                }
            }
            continue;
        }

        if (insn.op == IROp::Switch) {
            if (!insn.operands.empty()) {
                branch_cond = lift_value(insn.operands[0], ctx, insn.origin_rva);
            }
            continue;
        }

        if (insn.op == IROp::Return) {
            if (ctx.suppress_return_value) {
                // C++ constructors/destructors return `this` in RAX at ABI level; omit invalid `return this;`
                continue;
            }
            CppExprPtr rv = insn.operands.empty() ? nullptr : lift_value(insn.operands[0], ctx, insn.origin_rva);
            out_stmts.push_back(CppStmt::make_return(std::move(rv), insn.origin_rva));
            continue;
        }

        if (insn.op == IROp::Store && insn.operands.size() == 2) {
            auto dst_e = lift_value(insn.operands[0], ctx, insn.origin_rva);
            auto val_e = lift_value(insn.operands[1], ctx, insn.origin_rva);
            if (insn.operands[0].kind == IRValueKind::StackSlot || insn.operands[0].kind == IRValueKind::Global) {
                out_stmts.push_back(CppStmt::make_assign(dst_e, val_e, insn.origin_rva));
            } else {
                out_stmts.push_back(CppStmt::make_assign(CppExpr::make_deref(dst_e, insn.operands[1].type, insn.origin_rva), val_e, insn.origin_rva));
            }
            continue;
        }

        if (insn.op == IROp::FieldStore && insn.operands.size() == 2) {
            auto base_e = lift_value(insn.operands[0], ctx, insn.origin_rva);
            auto val_e = lift_value(insn.operands[1], ctx, insn.origin_rva);
            // Compiler-managed vptr initialization at `this + 0x0` in constructors/destructors
            if (ctx.suppress_return_value && insn.field_offset == 0 &&
                base_e && base_e->kind == CppExprKind::Identifier && base_e->text == "this") {
                out_stmts.push_back(CppStmt::make_comment("vptr initialized by compiler ABI @ " + format_rva_hex(insn.origin_rva), insn.origin_rva));
                continue;
            }
            IRType ft = insn.operands[1].type;
            const std::string mname = resolve_member_name(ctx, insn.field_offset, ft);
            auto lhs_m = CppExpr::make_member(base_e, mname, true, ft, insn.origin_rva);

            // Idiom recovery: `this->health = this->health + amount` -> `this->health += amount;`
            if (val_e && val_e->kind == CppExprKind::Binary && is_same_member_expr(lhs_m, val_e->lhs) &&
                (val_e->text == "+" || val_e->text == "-" || val_e->text == "*" ||
                 val_e->text == "&" || val_e->text == "|" || val_e->text == "^")) {
                out_stmts.push_back(CppStmt::make_compound_assign(val_e->text + "=", lhs_m, val_e->rhs, insn.origin_rva));
            } else {
                out_stmts.push_back(CppStmt::make_assign(lhs_m, val_e, insn.origin_rva));
            }
            continue;
        }

        // Build RHS expression for value-producing instructions
        CppExprPtr rhs = nullptr;
        switch (insn.op) {
            case IROp::Assign:
                if (!insn.operands.empty()) rhs = lift_value(insn.operands[0], ctx, insn.origin_rva);
                break;
            case IROp::Add: case IROp::Sub: case IROp::Mul: case IROp::Div: case IROp::Mod:
            case IROp::BitAnd: case IROp::BitOr: case IROp::BitXor:
            case IROp::Shl: case IROp::Shr: case IROp::Sar:
            case IROp::CmpEq: case IROp::CmpNe: case IROp::CmpLt: case IROp::CmpLe:
            case IROp::CmpGt: case IROp::CmpGe:
            case IROp::LogicalAnd: case IROp::LogicalOr: case IROp::PtrAdd:
                if (insn.operands.size() == 2) {
                    rhs = CppExpr::make_binary(
                        binary_op_str(insn.op),
                        lift_value(insn.operands[0], ctx, insn.origin_rva),
                        lift_value(insn.operands[1], ctx, insn.origin_rva),
                        insn.result_type,
                        insn.origin_rva);
                }
                break;
            case IROp::Neg:
                if (!insn.operands.empty()) rhs = CppExpr::make_unary("-", lift_value(insn.operands[0], ctx, insn.origin_rva), insn.result_type, insn.origin_rva);
                break;
            case IROp::BitNot:
                if (!insn.operands.empty()) rhs = CppExpr::make_unary("~", lift_value(insn.operands[0], ctx, insn.origin_rva), insn.result_type, insn.origin_rva);
                break;
            case IROp::LogicalNot:
                if (!insn.operands.empty()) rhs = CppExpr::make_unary("!", lift_value(insn.operands[0], ctx, insn.origin_rva), insn.result_type, insn.origin_rva);
                break;
            case IROp::Select:
                if (insn.operands.size() == 3) {
                    rhs = CppExpr::make_ternary(
                        lift_value(insn.operands[0], ctx, insn.origin_rva),
                        lift_value(insn.operands[1], ctx, insn.origin_rva),
                        lift_value(insn.operands[2], ctx, insn.origin_rva),
                        insn.result_type,
                        insn.origin_rva);
                }
                break;
            case IROp::ZeroExtend: case IROp::SignExtend: case IROp::Truncate:
            case IROp::IntToFloat: case IROp::FloatToInt: case IROp::BitCast:
                if (!insn.operands.empty()) {
                    rhs = CppExpr::make_cast(
                        insn.result_type.to_cpp_type(),
                        lift_value(insn.operands[0], ctx, insn.origin_rva),
                        insn.result_type,
                        insn.origin_rva);
                }
                break;
            case IROp::Load:
                if (!insn.operands.empty()) {
                    auto src_e = lift_value(insn.operands[0], ctx, insn.origin_rva);
                    if (insn.operands[0].kind == IRValueKind::StackSlot || insn.operands[0].kind == IRValueKind::Global) {
                        rhs = src_e;
                    } else {
                        rhs = CppExpr::make_deref(src_e, insn.result_type, insn.origin_rva);
                    }
                }
                break;
            case IROp::FieldLoad:
                if (!insn.operands.empty()) {
                    IRType ft = insn.result_type;
                    const std::string mname = resolve_member_name(ctx, insn.field_offset, ft);
                    rhs = CppExpr::make_member(lift_value(insn.operands[0], ctx, insn.origin_rva), mname, true, ft, insn.origin_rva);
                }
                break;
            case IROp::AddressOf:
                if (!insn.operands.empty()) {
                    rhs = CppExpr::make_addrof(lift_value(insn.operands[0], ctx, insn.origin_rva), insn.result_type, insn.origin_rva);
                }
                break;
            case IROp::Call: {
                std::vector<CppExprPtr> cargs;
                for (const auto& op : insn.operands) cargs.push_back(lift_value(op, ctx, insn.origin_rva));
                rhs = CppExpr::make_call(insn.call_target_name, std::move(cargs), insn.result_type, insn.origin_rva);
                break;
            }
            case IROp::IndirectCall: {
                if (!insn.operands.empty()) {
                    auto fptr = lift_value(insn.operands[0], ctx, insn.origin_rva);
                    std::vector<CppExprPtr> cargs;
                    for (size_t i = 1; i < insn.operands.size(); ++i) cargs.push_back(lift_value(insn.operands[i], ctx, insn.origin_rva));
                    rhs = CppExpr::make_icall(std::move(fptr), std::move(cargs), insn.result_type, insn.origin_rva);
                }
                break;
            }
            default:
                break;
        }

        if (!rhs) continue;

        if (insn.dst.kind == IRValueKind::VReg && insn.dst.ssa_version > 0) {
            const uint64_t key = ssa_key(insn.dst.slot_id, insn.dst.ssa_version);
            const uint32_t uses = ctx.ssa_use_count.contains(key) ? ctx.ssa_use_count[key] : 0u;
            const bool is_call = (insn.op == IROp::Call || insn.op == IROp::IndirectCall);

            if (is_call && uses == 0) {
                out_stmts.push_back(CppStmt::make_expr(rhs, insn.origin_rva));
            } else if (!is_call && uses <= 1) {
                // Fold single-use pure expression directly into consumer
                ctx.ssa_expr_cache[key] = rhs;
            } else {
                const std::string vname = "v" + std::to_string(insn.dst.slot_id) + "_" + std::to_string(insn.dst.ssa_version);
                out_stmts.push_back(CppStmt::make_vardecl(insn.result_type.to_cpp_type(), vname, rhs, insn.origin_rva));
                ctx.ssa_expr_cache[key] = CppExpr::make_ident(vname, insn.result_type, insn.origin_rva);
            }
        } else if (insn.has_side_effects) {
            out_stmts.push_back(CppStmt::make_expr(rhs, insn.origin_rva));
        }
    }

    // Emit SSA Phi-deconstruction copies at the end of this predecessor block (before branch/loop exit)
    if (auto pit = ctx.phi_copies_by_pred.find(bb.id); pit != ctx.phi_copies_by_pred.end()) {
        for (const auto& pc : pit->second) {
            auto lhs_id = CppExpr::make_ident(pc.phi_var_name, pc.phi_type, pc.origin_rva);
            auto rhs_e = lift_value(pc.incoming_val, ctx, pc.origin_rva);
            if (!(rhs_e && rhs_e->kind == CppExprKind::Identifier && rhs_e->text == pc.phi_var_name)) {
                out_stmts.push_back(CppStmt::make_assign(std::move(lhs_id), std::move(rhs_e), pc.origin_rva));
            }
        }
    }

    return branch_cond;
}

} // namespace archaeologist

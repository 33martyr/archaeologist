#include "archaeologist/cpp_ast.hpp"

namespace archaeologist {

CppExprPtr CppExpr::make_int(int64_t v, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::IntLiteral;
    e->int_val = v;
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_float(double v, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::FloatLiteral;
    e->float_val = v;
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_ident(std::string name, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Identifier;
    e->text = std::move(name);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_unary(std::string op, CppExprPtr operand, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Unary;
    e->text = std::move(op);
    e->lhs = std::move(operand);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_binary(std::string op, CppExprPtr lhs, CppExprPtr rhs, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Binary;
    e->text = std::move(op);
    e->lhs = std::move(lhs);
    e->rhs = std::move(rhs);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_member(CppExprPtr base, std::string member, bool arrow, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::MemberAccess;
    e->lhs = std::move(base);
    e->member = std::move(member);
    e->is_arrow = arrow;
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_deref(CppExprPtr ptr, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Dereference;
    e->lhs = std::move(ptr);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_addrof(CppExprPtr target, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::AddressOf;
    e->lhs = std::move(target);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_cast(std::string target_type, CppExprPtr expr, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Cast;
    e->text = std::move(target_type);
    e->lhs = std::move(expr);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_call(std::string callee, std::vector<CppExprPtr> args, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Call;
    e->text = std::move(callee);
    e->args = std::move(args);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_icall(CppExprPtr fn_ptr, std::vector<CppExprPtr> args, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::IndirectCall;
    e->lhs = std::move(fn_ptr);
    e->args = std::move(args);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppExprPtr CppExpr::make_ternary(CppExprPtr cond, CppExprPtr true_val, CppExprPtr false_val, IRType t, uint32_t rva) {
    auto e = std::make_shared<CppExpr>();
    e->kind = CppExprKind::Ternary;
    e->cond = std::move(cond);
    e->lhs = std::move(true_val);
    e->rhs = std::move(false_val);
    e->type = std::move(t);
    e->origin_rva = rva;
    return e;
}

CppStmtPtr CppStmt::make_block(std::vector<CppStmtPtr> stmts) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Block;
    s->body = std::move(stmts);
    return s;
}

CppStmtPtr CppStmt::make_vardecl(std::string type, std::string name, CppExprPtr init, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::VarDecl;
    s->type_name = std::move(type);
    s->text = std::move(name);
    s->expr = std::move(init);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_assign(CppExprPtr lhs, CppExprPtr rhs, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Assign;
    s->lhs = std::move(lhs);
    s->expr = std::move(rhs);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_compound_assign(std::string op, CppExprPtr lhs, CppExprPtr rhs, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::CompoundAssign;
    s->text = std::move(op);
    s->lhs = std::move(lhs);
    s->expr = std::move(rhs);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_expr(CppExprPtr expr, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::ExprStmt;
    s->expr = std::move(expr);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_if(CppExprPtr cond, std::vector<CppStmtPtr> then_b, std::vector<CppStmtPtr> else_b, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::If;
    s->expr = std::move(cond);
    s->body = std::move(then_b);
    s->else_body = std::move(else_b);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_while(CppExprPtr cond, std::vector<CppStmtPtr> body, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::While;
    s->expr = std::move(cond);
    s->body = std::move(body);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_dowhile(CppExprPtr cond, std::vector<CppStmtPtr> body, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::DoWhile;
    s->expr = std::move(cond);
    s->body = std::move(body);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_return(CppExprPtr val, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Return;
    s->expr = std::move(val);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_break(uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Break;
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_continue(uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Continue;
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_label(std::string label, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Label;
    s->text = std::move(label);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_goto(std::string label, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Goto;
    s->text = std::move(label);
    s->origin_rva = rva;
    return s;
}

CppStmtPtr CppStmt::make_comment(std::string text, uint32_t rva) {
    auto s = std::make_shared<CppStmt>();
    s->kind = CppStmtKind::Comment;
    s->text = std::move(text);
    s->origin_rva = rva;
    return s;
}

} // namespace archaeologist

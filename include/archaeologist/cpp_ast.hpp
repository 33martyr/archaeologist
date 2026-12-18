#pragma once

#include "archaeologist/instruction_ir.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace archaeologist {

enum class CppExprKind : uint8_t {
    IntLiteral,
    FloatLiteral,
    Identifier,
    Unary,
    Binary,
    MemberAccess,
    Dereference,
    AddressOf,
    Cast,
    Call,
    IndirectCall,
    Ternary
};

struct CppExpr;
using CppExprPtr = std::shared_ptr<CppExpr>;

struct CppExpr {
    CppExprKind kind = CppExprKind::Identifier;
    uint32_t origin_rva = 0;
    IRType type = IRType::make_unknown(64);

    int64_t int_val = 0;
    double float_val = 0.0;
    std::string text;       // Identifier, operator ("+", "==", "!"), cast type, or call target
    std::string member;     // Member name for MemberAccess
    bool is_arrow = true;   // `->` vs `.`

    CppExprPtr lhs;
    CppExprPtr rhs;
    CppExprPtr cond;
    std::vector<CppExprPtr> args;

    static CppExprPtr make_int(int64_t v, IRType t, uint32_t rva = 0);
    static CppExprPtr make_float(double v, IRType t, uint32_t rva = 0);
    static CppExprPtr make_ident(std::string name, IRType t, uint32_t rva = 0);
    static CppExprPtr make_unary(std::string op, CppExprPtr operand, IRType t, uint32_t rva = 0);
    static CppExprPtr make_binary(std::string op, CppExprPtr lhs, CppExprPtr rhs, IRType t, uint32_t rva = 0);
    static CppExprPtr make_member(CppExprPtr base, std::string member, bool arrow, IRType t, uint32_t rva = 0);
    static CppExprPtr make_deref(CppExprPtr ptr, IRType t, uint32_t rva = 0);
    static CppExprPtr make_addrof(CppExprPtr target, IRType t, uint32_t rva = 0);
    static CppExprPtr make_cast(std::string target_type, CppExprPtr expr, IRType t, uint32_t rva = 0);
    static CppExprPtr make_call(std::string callee, std::vector<CppExprPtr> args, IRType t, uint32_t rva = 0);
    static CppExprPtr make_icall(CppExprPtr fn_ptr, std::vector<CppExprPtr> args, IRType t, uint32_t rva = 0);
    static CppExprPtr make_ternary(CppExprPtr cond, CppExprPtr true_val, CppExprPtr false_val, IRType t, uint32_t rva = 0);
};

enum class CppStmtKind : uint8_t {
    Block,
    VarDecl,
    Assign,
    CompoundAssign,
    ExprStmt,
    If,
    While,
    DoWhile,
    Switch,
    Return,
    Break,
    Continue,
    Label,
    Goto,
    Comment
};

struct CppStmt;
using CppStmtPtr = std::shared_ptr<CppStmt>;

struct CppSwitchCase {
    int64_t value = 0;
    std::vector<CppStmtPtr> body;
};

struct CppStmt {
    CppStmtKind kind = CppStmtKind::Comment;
    uint32_t origin_rva = 0;

    std::string text;       // Var name, compound op ("+=", "-="), label name, or comment text
    std::string type_name;  // Type for VarDecl
    CppExprPtr lhs;
    CppExprPtr expr;        // Condition, RHS, return value, or switch selector

    std::vector<CppStmtPtr> body;
    std::vector<CppStmtPtr> else_body;
    std::vector<CppSwitchCase> switch_cases;
    std::vector<CppStmtPtr> switch_default;

    static CppStmtPtr make_block(std::vector<CppStmtPtr> stmts = {});
    static CppStmtPtr make_vardecl(std::string type, std::string name, CppExprPtr init = nullptr, uint32_t rva = 0);
    static CppStmtPtr make_assign(CppExprPtr lhs, CppExprPtr rhs, uint32_t rva = 0);
    static CppStmtPtr make_compound_assign(std::string op, CppExprPtr lhs, CppExprPtr rhs, uint32_t rva = 0);
    static CppStmtPtr make_expr(CppExprPtr expr, uint32_t rva = 0);
    static CppStmtPtr make_if(CppExprPtr cond, std::vector<CppStmtPtr> then_b, std::vector<CppStmtPtr> else_b = {}, uint32_t rva = 0);
    static CppStmtPtr make_while(CppExprPtr cond, std::vector<CppStmtPtr> body, uint32_t rva = 0);
    static CppStmtPtr make_dowhile(CppExprPtr cond, std::vector<CppStmtPtr> body, uint32_t rva = 0);
    static CppStmtPtr make_return(CppExprPtr val = nullptr, uint32_t rva = 0);
    static CppStmtPtr make_break(uint32_t rva = 0);
    static CppStmtPtr make_continue(uint32_t rva = 0);
    static CppStmtPtr make_label(std::string label, uint32_t rva = 0);
    static CppStmtPtr make_goto(std::string label, uint32_t rva = 0);
    static CppStmtPtr make_comment(std::string text, uint32_t rva = 0);
};

struct CppParamDecl {
    std::string type;
    std::string name;
    bool is_this = false;
    double confidence = 0.75;
};

struct CppLocalVarDecl {
    std::string type;
    std::string name;
    int32_t stack_offset = 0;
    double confidence = 0.75;
};

struct CppFunction {
    uint32_t origin_rva = 0;
    uint32_t end_rva = 0;
    std::string name;
    std::string qualified_class;
    std::string class_key;
    bool is_method = false;
    bool is_exported = false;
    bool is_constructor = false;
    bool is_destructor = false;

    std::string return_type = "void";
    std::vector<CppParamDecl> params;
    std::vector<CppLocalVarDecl> locals;
    std::vector<CppStmtPtr> body;

    uint32_t lifted_instructions = 0;
    uint32_t unsupported_instructions = 0;
    bool used_irreducible_fallback = false;
    bool is_unresolved = false;
    std::string unresolved_reason;
    double confidence = 0.0;
    std::vector<std::string> diagnostics;
};

} // namespace archaeologist

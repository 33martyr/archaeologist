#include "archaeologist/cpp_codegen.hpp"

#include <cstdio>
#include <sstream>

namespace archaeologist {

namespace {

std::string make_indent(int level, int spaces) {
    return std::string(static_cast<size_t>(std::max(0, level * spaces)), ' ');
}

std::string rva_suffix(uint32_t rva, const CodegenOptions& opts) {
    if (!opts.emit_rva_comments || rva == 0) return {};
    char buf[32];
    std::snprintf(buf, sizeof(buf), " // @ 0x%X", rva);
    return buf;
}

} // namespace

std::string CppCodegen::emit_expr(const CppExprPtr& expr) {
    if (!expr) return "/* <null_expr> */";
    char buf[64];

    switch (expr->kind) {
        case CppExprKind::IntLiteral:
            if (expr->int_val >= -1024 && expr->int_val <= 1024) {
                return std::to_string(expr->int_val);
            }
            std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(expr->int_val));
            return buf;
        case CppExprKind::FloatLiteral:
            std::snprintf(buf, sizeof(buf), "%.6g%s", expr->float_val, expr->type.bit_width <= 32 ? "f" : "");
            return buf;
        case CppExprKind::Identifier:
            return expr->text;
        case CppExprKind::Unary:
            return expr->text + "(" + emit_expr(expr->lhs) + ")";
        case CppExprKind::Binary: {
            const std::string l = emit_expr(expr->lhs);
            const std::string r = emit_expr(expr->rhs);
            const bool paren_l = expr->lhs && expr->lhs->kind == CppExprKind::Binary;
            const bool paren_r = expr->rhs && expr->rhs->kind == CppExprKind::Binary;
            return (paren_l ? ("(" + l + ")") : l) + " " + expr->text + " " + (paren_r ? ("(" + r + ")") : r);
        }
        case CppExprKind::MemberAccess:
            return emit_expr(expr->lhs) + (expr->is_arrow ? "->" : ".") + expr->member;
        case CppExprKind::Dereference:
            return "*(" + emit_expr(expr->lhs) + ")";
        case CppExprKind::AddressOf:
            return "&(" + emit_expr(expr->lhs) + ")";
        case CppExprKind::Cast:
            return "static_cast<" + expr->text + ">(" + emit_expr(expr->lhs) + ")";
        case CppExprKind::Call: {
            std::ostringstream oss;
            oss << expr->text << "(";
            for (size_t i = 0; i < expr->args.size(); ++i) {
                if (i > 0) oss << ", ";
                oss << emit_expr(expr->args[i]);
            }
            oss << ")";
            return oss.str();
        }
        case CppExprKind::IndirectCall: {
            std::ostringstream oss;
            oss << "(" << emit_expr(expr->lhs) << ")(";
            for (size_t i = 0; i < expr->args.size(); ++i) {
                if (i > 0) oss << ", ";
                oss << emit_expr(expr->args[i]);
            }
            oss << ")";
            return oss.str();
        }
        case CppExprKind::Ternary:
            return "((" + emit_expr(expr->cond) + ") ? (" + emit_expr(expr->lhs) + ") : (" + emit_expr(expr->rhs) + "))";
    }
    return "/* <unknown_expr> */";
}

std::string CppCodegen::emit_stmt(const CppStmtPtr& stmt, int indent_level, const CodegenOptions& opts) {
    if (!stmt) return {};
    const std::string ind = make_indent(indent_level, opts.indent_spaces);
    std::ostringstream oss;

    switch (stmt->kind) {
        case CppStmtKind::Block:
            oss << ind << "{\n";
            for (const auto& s : stmt->body) oss << emit_stmt(s, indent_level + 1, opts);
            oss << ind << "}\n";
            break;
        case CppStmtKind::VarDecl:
            oss << ind << stmt->type_name << " " << stmt->text;
            if (stmt->expr) oss << " = " << emit_expr(stmt->expr);
            oss << ";" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::Assign:
            oss << ind << emit_expr(stmt->lhs) << " = " << emit_expr(stmt->expr)
                << ";" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::CompoundAssign:
            oss << ind << emit_expr(stmt->lhs) << " " << stmt->text << " " << emit_expr(stmt->expr)
                << ";" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::ExprStmt:
            oss << ind << emit_expr(stmt->expr) << ";" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::If:
            oss << ind << "if (" << emit_expr(stmt->expr) << ") {" << rva_suffix(stmt->origin_rva, opts) << "\n";
            for (const auto& s : stmt->body) oss << emit_stmt(s, indent_level + 1, opts);
            if (!stmt->else_body.empty()) {
                oss << ind << "} else {\n";
                for (const auto& s : stmt->else_body) oss << emit_stmt(s, indent_level + 1, opts);
            }
            oss << ind << "}\n";
            break;
        case CppStmtKind::While:
            oss << ind << "while (" << emit_expr(stmt->expr) << ") {" << rva_suffix(stmt->origin_rva, opts) << "\n";
            for (const auto& s : stmt->body) oss << emit_stmt(s, indent_level + 1, opts);
            oss << ind << "}\n";
            break;
        case CppStmtKind::DoWhile:
            oss << ind << "do {" << rva_suffix(stmt->origin_rva, opts) << "\n";
            for (const auto& s : stmt->body) oss << emit_stmt(s, indent_level + 1, opts);
            oss << ind << "} while (" << emit_expr(stmt->expr) << ");\n";
            break;
        case CppStmtKind::Switch:
            oss << ind << "switch (" << emit_expr(stmt->expr) << ") {" << rva_suffix(stmt->origin_rva, opts) << "\n";
            for (const auto& sc : stmt->switch_cases) {
                oss << make_indent(indent_level + 1, opts.indent_spaces) << "case " << sc.value << ":\n";
                for (const auto& s : sc.body) oss << emit_stmt(s, indent_level + 2, opts);
                oss << make_indent(indent_level + 2, opts.indent_spaces) << "break;\n";
            }
            if (!stmt->switch_default.empty()) {
                oss << make_indent(indent_level + 1, opts.indent_spaces) << "default:\n";
                for (const auto& s : stmt->switch_default) oss << emit_stmt(s, indent_level + 2, opts);
                oss << make_indent(indent_level + 2, opts.indent_spaces) << "break;\n";
            }
            oss << ind << "}\n";
            break;
        case CppStmtKind::Return:
            oss << ind << "return";
            if (stmt->expr) oss << " " << emit_expr(stmt->expr);
            oss << ";" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::Break:
            oss << ind << "break;" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::Continue:
            oss << ind << "continue;" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::Label:
            oss << make_indent(std::max(0, indent_level - 1), opts.indent_spaces) << stmt->text << ":\n";
            break;
        case CppStmtKind::Goto:
            oss << ind << "goto " << stmt->text << ";" << rva_suffix(stmt->origin_rva, opts) << "\n";
            break;
        case CppStmtKind::Comment:
            oss << ind << "/* " << stmt->text << " */\n";
            break;
    }
    return oss.str();
}

std::string CppCodegen::emit_function_signature(const CppFunction& fn, bool qualify_class) {
    std::ostringstream oss;
    if (!fn.is_constructor && !fn.is_destructor) {
        oss << fn.return_type << " ";
    }
    if (qualify_class && fn.is_method && !fn.qualified_class.empty()) {
        oss << fn.qualified_class << "::";
    }
    oss << fn.name << "(";
    bool first = true;
    for (const auto& p : fn.params) {
        if (p.is_this) continue;
        if (!first) oss << ", ";
        first = false;
        oss << p.type << " " << p.name;
    }
    oss << ")";
    return oss.str();
}

std::string CppCodegen::emit_function(const CppFunction& fn, const CodegenOptions& opts) {
    std::ostringstream oss;
    if (opts.emit_provenance_header) {
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "// Reconstructed Function @ RVA 0x%X (Confidence: %d%%, Lifted: %u, Unsupported: %u)\n",
                      fn.origin_rva,
                      static_cast<int>(fn.confidence * 100.0 + 0.5),
                      fn.lifted_instructions,
                      fn.unsupported_instructions);
        oss << buf;
        if (fn.used_irreducible_fallback) {
            oss << "// Note: Contains documented goto fallback for irreducible control flow.\n";
        }
        if (fn.is_unresolved) {
            oss << "// UNRESOLVED: " << fn.unresolved_reason << "\n";
        }
    }

    oss << emit_function_signature(fn, true) << " {\n";
    for (const auto& loc : fn.locals) {
        oss << make_indent(1, opts.indent_spaces) << loc.type << " " << loc.name << " = {};\n";
    }
    for (const auto& s : fn.body) {
        oss << emit_stmt(s, 1, opts);
    }
    oss << "}\n";
    return oss.str();
}

} // namespace archaeologist

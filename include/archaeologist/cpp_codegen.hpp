#pragma once

#include "archaeologist/cpp_ast.hpp"

#include <string>

namespace archaeologist {

struct CodegenOptions {
    bool emit_rva_comments = true;
    bool emit_provenance_header = true;
    int indent_spaces = 4;
};

class CppCodegen {
public:
    static std::string emit_expr(const CppExprPtr& expr);
    static std::string emit_stmt(const CppStmtPtr& stmt, int indent_level, const CodegenOptions& opts);
    static std::string emit_function_signature(const CppFunction& fn, bool qualify_class = true);
    static std::string emit_function(const CppFunction& fn, const CodegenOptions& opts = {});
};

} // namespace archaeologist

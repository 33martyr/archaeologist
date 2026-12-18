#pragma once

#include "archaeologist/cpp_ast.hpp"
#include "archaeologist/instruction_ir.hpp"
#include "archaeologist/model.hpp"

#include <unordered_map>
#include <vector>

namespace archaeologist {

struct ExpressionContext {
    const AnalysisSession* session = nullptr;
    const ReconstructedClass* owner_class = nullptr;
    std::unordered_map<uint64_t, CppExprPtr> ssa_expr_cache;
    std::unordered_map<uint64_t, uint32_t> ssa_use_count;
};

class ExpressionReconstructor {
public:
    // Precomputes SSA use counts across the IRFunction so single-use expressions
    // can be cleanly folded into readable C++ expressions (e.g. `this->health += amount;`).
    static void prepare_context(const IRFunction& fn, ExpressionContext& ctx);

    // Converts an IRValue into a CppExpr using the current SSA expression cache.
    static CppExprPtr lift_value(const IRValue& val, const ExpressionContext& ctx, uint32_t origin_rva = 0);

    // Converts the non-terminator instructions of an IRBasicBlock into C++ statements.
    // Returns the condition expression if the block ends in a CondBranch/Switch.
    static CppExprPtr reconstruct_block_statements(
        const IRBasicBlock& bb,
        ExpressionContext& ctx,
        std::vector<CppStmtPtr>& out_stmts,
        bool invert_branch_cond = false);
};

} // namespace archaeologist

#include "archaeologist/function_reconstructor.hpp"
#include "archaeologist/control_flow_reconstructor.hpp"
#include "archaeologist/dataflow_analyzer.hpp"
#include "archaeologist/expression_reconstructor.hpp"
#include "archaeologist/instruction_lifter.hpp"
#include "archaeologist/ssa_builder.hpp"
#include "archaeologist/type_reconstructor.hpp"

#include <cstdio>
#include <unordered_set>

namespace archaeologist {

namespace {

std::string sanitize_ident(const std::string& raw, uint32_t fallback_rva) {
    if (raw.empty()) {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "func_0x%X", fallback_rva);
        return buf;
    }
    std::string out;
    for (char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty() || (out[0] >= '0' && out[0] <= '9')) out = "fn_" + out;
    return out;
}

std::string resolve_export_name_for_rva(const PEImage& pe, uint32_t func_rva) {
    if (auto it = pe.exports_by_rva().find(func_rva); it != pe.exports_by_rva().end()) {
        return it->second;
    }
    // Check if an exported ILT `E9 rel32` jump thunk targets `func_rva`
    for (const auto& exp : pe.exports()) {
        const uint8_t* p = pe.ptr_at_rva(exp.rva, 5);
        if (p && p[0] == 0xE9) {
            int32_t rel = 0;
            std::memcpy(&rel, p + 1, sizeof(rel));
            const uint32_t target = static_cast<uint32_t>(static_cast<int64_t>(exp.rva + 5) + rel);
            if (target == func_rva) return exp.name;
        }
    }
    return {};
}

} // namespace

CppFunction FunctionReconstructor::reconstruct_function(
    const PEImage& pe,
    const AnalysisSession& session,
    const AnalyzedFunction& fn) {
    // Determine if this is an exported C free function (never misattribute extern "C" exports as class methods)
    const std::string export_name = resolve_export_name_for_rva(pe, fn.rva);
    AnalyzedFunction eff_fn = fn;
    if (!export_name.empty()) {
        eff_fn.name = export_name;
        if (eff_fn.behavior != FunctionBehavior::Constructor &&
            eff_fn.behavior != FunctionBehavior::Destructor &&
            eff_fn.behavior != FunctionBehavior::DeletingDestructor) {
            eff_fn.attributed_class_key.clear();
        }
    }

    // 1. Lift machine code into Typed IR
    IRFunction ir = InstructionLifter::lift_function(pe, session, eff_fn);

    // 2. Construct SSA form
    (void)SSABuilder::construct_ssa(ir);

    // 3. Run Dataflow & Conservative Alias optimization
    (void)DataflowAnalyzer::analyze_and_optimize(ir);

    // 4. Refine types with RTTI / VTable / ABI metadata
    TypeReconstructor::refine_function_types(session, ir);

    // 5. Reconstruct structured control flow
    StructuredCFGResult scfg = ControlFlowReconstructor::reconstruct(ir);

    // 6. Assemble CppFunction AST
    CppFunction out;
    out.origin_rva = eff_fn.rva;
    out.end_rva = eff_fn.end_rva;
    out.class_key = eff_fn.attributed_class_key;
    out.is_method = !eff_fn.attributed_class_key.empty();
    out.is_exported = !export_name.empty();
    out.is_constructor = (eff_fn.behavior == FunctionBehavior::Constructor);
    out.is_destructor = (eff_fn.behavior == FunctionBehavior::Destructor || eff_fn.behavior == FunctionBehavior::DeletingDestructor);
    out.lifted_instructions = ir.lifted_instruction_count;
    out.unsupported_instructions = ir.unsupported_instruction_count;
    out.used_irreducible_fallback = scfg.used_irreducible_fallback;
    out.confidence = ir.overall_confidence;
    out.diagnostics = ir.diagnostics;

    const ReconstructedClass* owner = out.is_method ? session.model.find_class(out.class_key) : nullptr;
    if (owner) {
        out.qualified_class = session.effective_qualified_name(*owner);
        const std::string short_c = owner->short_name.empty() ? "Class" : owner->short_name;
        if (out.is_constructor) {
            out.name = short_c;
        } else if (out.is_destructor) {
            out.name = "~" + short_c;
        } else {
            out.name = sanitize_ident(eff_fn.name, eff_fn.rva);
        }
    } else {
        out.name = sanitize_ident(eff_fn.name, eff_fn.rva);
    }

    out.return_type = (out.is_constructor || out.is_destructor) ? "void" : ir.return_type.to_cpp_type();

    for (const auto& p : ir.parameters) {
        CppParamDecl pd;
        pd.type = p.type.to_cpp_type();
        pd.name = p.name;
        pd.is_this = p.is_this_ptr;
        pd.confidence = p.confidence;
        out.params.push_back(std::move(pd));
    }

    for (const auto& sv : ir.stack_vars) {
        if (sv.read_count == 0 && sv.write_count == 0) continue;
        CppLocalVarDecl ld;
        ld.type = sv.type.to_cpp_type();
        ld.name = sv.name;
        ld.stack_offset = sv.frame_offset;
        ld.confidence = sv.confidence;
        out.locals.push_back(std::move(ld));
    }

    if (ir.blocks.empty() || ir.lifted_instruction_count == 0) {
        out.is_unresolved = true;
        out.unresolved_reason = "No liftable instructions recovered at RVA " + format_rva_hex(fn.rva);
        out.body.push_back(CppStmt::make_comment("UNRESOLVED FUNCTION: " + out.unresolved_reason, fn.rva));
        return out;
    }

    // Collect Goto targets so we emit labels only where jumped to
    std::unordered_set<uint32_t> goto_targets;
    auto scan_gotos = [&](auto&& self, const StructuredRegionPtr& reg) -> void {
        if (!reg) return;
        if (reg->kind == StructuredRegionKind::GotoBlock) goto_targets.insert(reg->target_block_id);
        for (const auto& c : reg->children) self(self, c);
        for (const auto& c : reg->else_children) self(self, c);
        for (const auto& [v, cs] : reg->switch_cases) {
            (void)v;
            for (const auto& c : cs) self(self, c);
        }
    };
    scan_gotos(scan_gotos, scfg.root);

    ExpressionContext ectx;
    ectx.session = &session;
    ectx.owner_class = owner;
    ectx.suppress_return_value = (out.is_constructor || out.is_destructor);
    ExpressionReconstructor::prepare_context(ir, ectx);

    // Declare local variables for all live SSA Phi nodes
    std::unordered_set<std::string> declared_phis;
    for (const auto& [pred_bb, copies] : ectx.phi_copies_by_pred) {
        (void)pred_bb;
        for (const auto& pc : copies) {
            if (declared_phis.insert(pc.phi_var_name).second) {
                CppLocalVarDecl ld;
                ld.type = pc.phi_type.to_cpp_type();
                ld.name = pc.phi_var_name;
                ld.confidence = 0.85;
                out.locals.push_back(std::move(ld));
            }
        }
    }

    auto lower_region = [&](auto&& self, const StructuredRegionPtr& reg, std::vector<CppStmtPtr>& dst) -> void {
        if (!reg) return;

        switch (reg->kind) {
            case StructuredRegionKind::Sequence:
                for (const auto& c : reg->children) self(self, c, dst);
                break;

            case StructuredRegionKind::BasicBlock: {
                if (goto_targets.contains(reg->block_id)) {
                    dst.push_back(CppStmt::make_label("bb_" + std::to_string(reg->block_id), ir.blocks[reg->block_id].start_rva));
                }
                (void)ExpressionReconstructor::reconstruct_block_statements(ir.blocks[reg->block_id], ectx, dst, false);
                break;
            }

            case StructuredRegionKind::IfElse: {
                if (goto_targets.contains(reg->block_id)) {
                    dst.push_back(CppStmt::make_label("bb_" + std::to_string(reg->block_id), ir.blocks[reg->block_id].start_rva));
                }
                auto cond = ExpressionReconstructor::reconstruct_block_statements(
                    ir.blocks[reg->block_id], ectx, dst, reg->invert_condition);
                if (!cond) cond = CppExpr::make_ident("/* unresolved_cond */ true", IRType::make_bool(), ir.blocks[reg->block_id].start_rva);

                std::vector<CppStmtPtr> then_b, else_b;
                for (const auto& c : reg->children) self(self, c, then_b);
                for (const auto& c : reg->else_children) self(self, c, else_b);
                dst.push_back(CppStmt::make_if(std::move(cond), std::move(then_b), std::move(else_b), ir.blocks[reg->block_id].start_rva));
                break;
            }

            case StructuredRegionKind::WhileLoop: {
                if (goto_targets.contains(reg->block_id)) {
                    dst.push_back(CppStmt::make_label("bb_" + std::to_string(reg->block_id), ir.blocks[reg->block_id].start_rva));
                }
                auto cond = ExpressionReconstructor::reconstruct_block_statements(
                    ir.blocks[reg->block_id], ectx, dst, reg->invert_condition);
                if (!cond) cond = CppExpr::make_ident("/* unresolved_loop_cond */ true", IRType::make_bool(), ir.blocks[reg->block_id].start_rva);

                std::vector<CppStmtPtr> loop_b;
                for (const auto& c : reg->children) self(self, c, loop_b);
                dst.push_back(CppStmt::make_while(std::move(cond), std::move(loop_b), ir.blocks[reg->block_id].start_rva));
                break;
            }

            case StructuredRegionKind::DoWhileLoop: {
                std::vector<CppStmtPtr> loop_b;
                for (const auto& c : reg->children) self(self, c, loop_b);
                auto cond = ExpressionReconstructor::reconstruct_block_statements(
                    ir.blocks[reg->block_id], ectx, loop_b, reg->invert_condition);
                if (!cond) cond = CppExpr::make_ident("false", IRType::make_bool(), ir.blocks[reg->block_id].start_rva);
                dst.push_back(CppStmt::make_dowhile(std::move(cond), std::move(loop_b), ir.blocks[reg->block_id].start_rva));
                break;
            }

            case StructuredRegionKind::SwitchRegion: {
                auto sel = ExpressionReconstructor::reconstruct_block_statements(
                    ir.blocks[reg->block_id], ectx, dst, false);
                if (!sel) sel = CppExpr::make_ident("/* switch_selector */ 0", IRType::make_int(32, false), ir.blocks[reg->block_id].start_rva);

                auto sw = std::make_shared<CppStmt>();
                sw->kind = CppStmtKind::Switch;
                sw->origin_rva = ir.blocks[reg->block_id].start_rva;
                sw->expr = std::move(sel);
                for (const auto& [val, cregs] : reg->switch_cases) {
                    CppSwitchCase sc;
                    sc.value = val;
                    for (const auto& c : cregs) self(self, c, sc.body);
                    sw->switch_cases.push_back(std::move(sc));
                }
                dst.push_back(std::move(sw));
                break;
            }

            case StructuredRegionKind::GotoBlock: {
                dst.push_back(CppStmt::make_comment("Irreducible CFG fallback edge to bb_" + std::to_string(reg->target_block_id), 0));
                dst.push_back(CppStmt::make_goto("bb_" + std::to_string(reg->target_block_id), 0));
                break;
            }
        }
    };

    lower_region(lower_region, scfg.root, out.body);

    if (out.unsupported_instructions > out.lifted_instructions) {
        out.is_unresolved = true;
        out.unresolved_reason = "Majority of instructions (" + std::to_string(out.unsupported_instructions) +
                                "/" + std::to_string(out.lifted_instructions + out.unsupported_instructions) +
                                ") were unlifted.";
    }

    return out;
}

} // namespace archaeologist

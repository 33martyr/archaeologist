#pragma once

#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

#include <cstdint>
#include <limits>
#include <vector>

namespace archaeologist {

struct BasicBlock {
    uint32_t id = 0;
    uint32_t start_rva = 0;
    uint32_t end_rva = 0;
    uint32_t instruction_count = 0;
    bool is_exit_block = false;
    bool is_loop_header = false;
    bool has_call = false;
    bool has_indirect_call = false;
    bool has_indirect_jump = false;
    uint32_t idom = (std::numeric_limits<uint32_t>::max)();
    uint32_t loop_depth = 0;
    uint64_t wl_color = 0;
    std::vector<uint32_t> successors;
    std::vector<uint32_t> predecessors;
};

struct FunctionCFG {
    uint32_t func_rva = 0;
    std::vector<BasicBlock> blocks;
    uint32_t edge_count = 0;
    uint32_t cyclomatic_complexity = 1;
    uint32_t loop_backedge_count = 0;
    uint32_t max_loop_depth = 0;
    uint32_t direct_call_count = 0;
    uint32_t indirect_call_count = 0;
    uint32_t switch_jump_count = 0;
    bool has_tail_call = false;
    uint64_t topology_hash = 0;
    std::vector<uint64_t> wl_block_colors;
};

class CFGAnalyzer {
public:
    // Builds full intra-procedural Basic-Block Control-Flow Graph with dominators,
    // natural loop nesting, and 2-round iterative Weisfeiler-Lehman graph refinement.
    static FunctionCFG build_function_cfg(
        const PEImage& pe,
        uint32_t func_rva,
        uint32_t max_end_rva = 0,
        std::vector<uint32_t>* out_mnemonic_trigrams = nullptr,
        std::vector<int32_t>* out_accessed_disps = nullptr);

    // Populates CFG metrics & address-invariant structural fingerprints on all `session.model.functions`
    static void analyze_all(const PEImage& pe, AnalysisSession& session);

    // RVA-invariant structural similarity in [0.0, 1.0] between two functions across different builds
    static double compute_function_similarity(
        const AnalyzedFunction& a,
        const AnalyzedFunction& b);

    // RVA-invariant structural similarity in [0.0, 1.0] between two `/GR-` anonymous classes across builds
    static double compute_nortti_class_similarity(
        const AnalysisSession& sa,
        const ReconstructedClass& ca,
        const AnalysisSession& sb,
        const ReconstructedClass& cb);
};

} // namespace archaeologist

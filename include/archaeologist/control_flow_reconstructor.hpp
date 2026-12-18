#pragma once

#include "archaeologist/instruction_ir.hpp"

#include <cstdint>
#include <memory>
#include <utility>
#include <vector>

namespace archaeologist {

enum class StructuredRegionKind : uint8_t {
    Sequence,
    BasicBlock,
    IfElse,
    WhileLoop,
    DoWhileLoop,
    SwitchRegion,
    GotoBlock
};

struct StructuredRegion;
using StructuredRegionPtr = std::shared_ptr<StructuredRegion>;

struct StructuredRegion {
    StructuredRegionKind kind = StructuredRegionKind::BasicBlock;
    uint32_t block_id = 0;           // Primary block ID (for BasicBlock, IfElse cond, While header, Switch)
    uint32_t target_block_id = 0;    // Target for GotoBlock
    bool invert_condition = false;   // True when structured branch flips CondBranch condition

    std::vector<StructuredRegionPtr> children;
    std::vector<StructuredRegionPtr> else_children;
    std::vector<std::pair<int64_t, std::vector<StructuredRegionPtr>>> switch_cases;
    std::vector<StructuredRegionPtr> switch_default;
};

struct StructuredCFGResult {
    StructuredRegionPtr root;
    bool used_irreducible_fallback = false;
    uint32_t if_regions = 0;
    uint32_t loop_regions = 0;
    uint32_t switch_regions = 0;
    uint32_t goto_fallbacks = 0;
};

class ControlFlowReconstructor {
public:
    // Computes post-dominators and structures an IRFunction's CFG into nested
    // Sequence / IfElse / WhileLoop / DoWhileLoop / SwitchRegion trees with
    // safe GotoBlock fallbacks when irreducible flow is detected.
    static StructuredCFGResult reconstruct(IRFunction& fn);
};

} // namespace archaeologist

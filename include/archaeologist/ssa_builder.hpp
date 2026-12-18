#pragma once

#include "archaeologist/instruction_ir.hpp"

#include <cstdint>
#include <vector>

namespace archaeologist {

struct SSABuildStats {
    uint32_t phi_nodes_inserted = 0;
    uint32_t ssa_values_created = 0;
};

class SSABuilder {
public:
    // Computes dominance frontiers, inserts minimal Phi nodes for VReg slots,
    // and performs dominator-tree SSA variable renaming (binding entry parameters).
    static SSABuildStats construct_ssa(IRFunction& fn);
};

} // namespace archaeologist

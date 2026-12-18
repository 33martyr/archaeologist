#pragma once

#include "archaeologist/instruction_ir.hpp"

#include <cstdint>

namespace archaeologist {

struct DataflowStats {
    uint32_t constants_folded = 0;
    uint32_t copies_propagated = 0;
    uint32_t expressions_simplified = 0;
    uint32_t dead_instructions_eliminated = 0;
    uint32_t memory_versions = 0;
};

class DataflowAnalyzer {
public:
    // Runs SSA constant propagation, copy propagation, algebraic simplification,
    // conservative memory alias versioning, and dead-code elimination.
    static DataflowStats analyze_and_optimize(IRFunction& fn);
};

} // namespace archaeologist

#pragma once

#include "archaeologist/cpp_ast.hpp"
#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

namespace archaeologist {

class FunctionReconstructor {
public:
    // Full per-function reconstruction pipeline:
    //   Lift (Zydis -> Typed IR) -> SSA -> Dataflow/Alias -> Type Refinement
    //   -> CFG Structuring -> Expression Reconstruction -> CppFunction AST
    static CppFunction reconstruct_function(
        const PEImage& pe,
        const AnalysisSession& session,
        const AnalyzedFunction& fn);
};

} // namespace archaeologist

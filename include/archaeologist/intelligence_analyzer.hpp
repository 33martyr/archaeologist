#pragma once

#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

namespace archaeologist {

class IntelligenceAnalyzer {
public:
    // Executes Layer A (Function Intelligence), Layer B (Cross-Reference Graph),
    // Layer C (Strings, Globals, Constants), interprocedural pointer-target recovery,
    // and 4-axis explainable confidence scoring.
    static void analyze(const PEImage& pe, AnalysisSession& session);
    static void recompute_confidence_scores(AnalysisSession& session);
};

} // namespace archaeologist

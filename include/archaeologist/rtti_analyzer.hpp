#pragma once

#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

namespace archaeologist {

class RTTIAnalyzer {
public:
    static void analyze(const PEImage& pe, AnalysisSession& session);
};

} // namespace archaeologist

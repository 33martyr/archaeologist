#pragma once

#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

#include <vector>

namespace archaeologist {

class DisasmAnalyzer {
public:
    static void analyze(const PEImage& pe, AnalysisSession& session);

    // Produces annotated disassembly lines for the GUI inspector
    static std::vector<DisasmLine> disassemble_function(
        const PEImage& pe,
        const AnalysisSession& session,
        uint32_t func_rva,
        size_t max_instructions = 128);
};

} // namespace archaeologist

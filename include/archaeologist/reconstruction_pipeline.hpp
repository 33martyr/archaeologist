#pragma once

#include "archaeologist/cpp_ast.hpp"
#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace archaeologist {

struct ReconstructionOptions {
    bool reconstruct_runtime_classes = false;
    uint32_t max_functions = 2000;
};

struct ReconstructionResult {
    std::string binary_name;
    std::vector<CppFunction> functions;
    std::unordered_map<uint32_t, size_t> func_index_by_rva;

    uint32_t total_functions_reconstructed = 0;
    uint32_t unresolved_functions = 0;
    uint32_t total_lifted_instructions = 0;
    uint32_t total_unsupported_instructions = 0;
    double mean_confidence = 0.0;

    const CppFunction* find_function(uint32_t rva) const;
};

class ReconstructionPipeline {
public:
    // Runs the full v4 binary-to-C++ reconstruction pipeline across all eligible
    // functions and class methods in `session`.
    static ReconstructionResult run(
        const PEImage& pe,
        const AnalysisSession& session,
        const ReconstructionOptions& opts = {});
};

} // namespace archaeologist

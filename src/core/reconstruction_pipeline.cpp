#include "archaeologist/reconstruction_pipeline.hpp"
#include "archaeologist/function_reconstructor.hpp"

namespace archaeologist {

const CppFunction* ReconstructionResult::find_function(uint32_t rva) const {
    auto it = func_index_by_rva.find(rva);
    if (it == func_index_by_rva.end() || it->second >= functions.size()) return nullptr;
    return &functions[it->second];
}

ReconstructionResult ReconstructionPipeline::run(
    const PEImage& pe,
    const AnalysisSession& session,
    const ReconstructionOptions& opts) {
    ReconstructionResult res;
    res.binary_name = session.model.binary.file_name;

    double conf_sum = 0.0;
    uint32_t count = 0;

    for (const auto& fn : session.model.functions) {
        if (count >= opts.max_functions) break;

        if (!opts.reconstruct_runtime_classes && !fn.attributed_class_key.empty()) {
            if (const auto* cls = session.model.find_class(fn.attributed_class_key)) {
                if (cls->domain == ClassDomain::RuntimeOrSTL) continue;
            }
        }

        CppFunction cfn = FunctionReconstructor::reconstruct_function(pe, session, fn);
        res.total_lifted_instructions += cfn.lifted_instructions;
        res.total_unsupported_instructions += cfn.unsupported_instructions;
        if (cfn.is_unresolved) ++res.unresolved_functions;
        conf_sum += cfn.confidence;

        res.func_index_by_rva[cfn.origin_rva] = res.functions.size();
        res.functions.push_back(std::move(cfn));
        ++count;
    }

    res.total_functions_reconstructed = count;
    res.mean_confidence = count > 0 ? (conf_sum / static_cast<double>(count)) : 0.0;
    return res;
}

} // namespace archaeologist

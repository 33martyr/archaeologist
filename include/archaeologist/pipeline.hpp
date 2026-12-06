#pragma once

#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

#include <filesystem>
#include <string>

namespace archaeologist {

struct PipelineOptions {
    std::filesystem::path binary_path;
    std::filesystem::path pdb_path;
    std::filesystem::path ida_json_path;
    bool auto_load_adjacent_pdb = false;
    bool validate_with_pdb = true;
    bool enrich_with_pdb = true;
};

class AnalysisPipeline {
public:
    bool run(const PipelineOptions& opts, AnalysisSession& session, std::string* err = nullptr);
    const PEImage& pe_image() const { return pe_; }

private:
    PEImage pe_;
};

} // namespace archaeologist

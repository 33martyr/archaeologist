#pragma once

#include "archaeologist/model.hpp"

#include <filesystem>
#include <string>

namespace archaeologist {

struct PdbOptions {
    bool validate_binary_inference = true;
    bool enrich_model = true;
};

class PDBEnricher {
public:
    static bool is_supported();
    static bool apply_pdb(
        const std::filesystem::path& pdb_path,
        AnalysisSession& session,
        const PdbOptions& options = {},
        std::string* err = nullptr);
};

} // namespace archaeologist

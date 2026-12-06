#pragma once

#include "archaeologist/model.hpp"

#include <filesystem>
#include <string>

namespace archaeologist {

class IDAImporter {
public:
    static bool import_json(
        const std::filesystem::path& json_path,
        AnalysisSession& session,
        std::string* err = nullptr);
};

} // namespace archaeologist

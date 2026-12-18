#pragma once

#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"
#include "archaeologist/reconstruction_pipeline.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist {

struct ProjectGenerationOptions {
    bool emit_rva_comments = true;
    bool generate_dll_compat_target = true;
};

struct GeneratedProjectSummary {
    std::filesystem::path root_dir;
    uint32_t class_headers_written = 0;
    uint32_t class_sources_written = 0;
    uint32_t free_functions_written = 0;
    uint32_t unresolved_items = 0;
    std::vector<std::filesystem::path> generated_files;
};

class ProjectGenerator {
public:
    // Generates the full v4 ReconstructedProject/ directory structure:
    //   CMakeLists.txt, README.md,
    //   include/reconstructed/{classes,types,functions,imports}/,
    //   src/{classes,functions,globals.cpp},
    //   metadata/{binary,classes,functions,evidence,unresolved}.json,
    //   reports/reconstruction.md
    static bool generate_project(
        const PEImage& pe,
        const AnalysisSession& session,
        const ReconstructionResult& recon,
        const std::filesystem::path& output_dir,
        GeneratedProjectSummary& out_summary,
        const ProjectGenerationOptions& opts = {},
        std::string* err = nullptr);
};

} // namespace archaeologist

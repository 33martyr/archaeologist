#pragma once

#include "archaeologist/model.hpp"

#include <filesystem>
#include <string>

namespace archaeologist {

struct ExportOptions {
    bool exclude_runtime_stl = true;
    bool emit_layout_padding = true;
    bool emit_abi_comments = true;
    bool emit_inherited_vtable_comments = false;
    bool emit_static_asserts = true;
    bool emit_cmake_project = true;
    bool emit_html_report = true;
};

struct ExportResult {
    uint32_t headers_written = 0;
    uint32_t sources_written = 0;
    std::filesystem::path output_dir;
    std::filesystem::path report_html_path;
};

class ProjectExporter {
public:
    static std::string cpp_safe_class_name(const AnalysisSession& session, const ReconstructedClass& cls);
    static std::string header_filename_for_class(const AnalysisSession& session, const ReconstructedClass& cls);

    static std::string generate_header_for_class(
        const AnalysisSession& session,
        const ReconstructedClass& cls,
        const ExportOptions& opts = {});

    static std::string generate_source_for_class(
        const AnalysisSession& session,
        const ReconstructedClass& cls,
        const ExportOptions& opts = {});

    static bool export_project(
        const AnalysisSession& session,
        const std::filesystem::path& out_dir,
        const ExportOptions& opts = {},
        ExportResult* out_result = nullptr,
        std::string* err = nullptr);
};

} // namespace archaeologist

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist {

struct ToolchainDetection {
    bool has_cmake = false;
    bool has_msvc = false;
    bool has_clang = false;
    bool has_ninja = false;
    std::string cmake_path;
    std::string msvc_path;
    std::string clang_path;
};

struct BuildDiagnostic {
    std::string severity; // "error" or "warning"
    std::string category; // "missing_declaration", "type_mismatch", "unresolved_dependency", "syntax_or_other"
    std::string message;
};

struct BuildValidationReport {
    ToolchainDetection toolchain;
    std::filesystem::path project_dir;
    bool configured_ok = false;
    bool compiled_ok = false;
    int configure_exit_code = -1;
    int build_exit_code = -1;
    double elapsed_ms = 0.0;

    std::vector<BuildDiagnostic> diagnostics;
    std::string raw_output;
};

class BuildValidator {
public:
    static ToolchainDetection detect_toolchain(const std::string& compiler_hint = {});

    // Configures and builds a generated ReconstructedProject/ via CMake + MSVC/Ninja,
    // captures diagnostics, and writes `reports/compilation.md`.
    static BuildValidationReport validate_project(
        const std::filesystem::path& project_dir,
        const std::string& compiler_hint = {});

    static std::string format_markdown_report(const BuildValidationReport& rep);
};

} // namespace archaeologist

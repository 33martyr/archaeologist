#pragma once

#include "archaeologist/model.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist {

enum class CrossModuleLinkKind {
    ImportExportSymbol,
    DelayImportSymbol,
    DynamicImportSymbol,
    UserToKernelDeviceLink,
    UserToKernelIoctl
};

enum class LinkCertainty {
    Confirmed,
    Possible
};

std::string format_cross_module_link_kind(CrossModuleLinkKind kind);
std::string format_link_certainty(LinkCertainty certainty);

struct EcosystemModuleSummary {
    std::string file_name;
    std::string file_path;
    BinaryRole role = BinaryRole::UserModePE;
    bool is_64bit = true;
    uint32_t app_classes = 0;
    uint32_t functions = 0;
    uint32_t exports = 0;
    uint32_t imports = 0;
    uint32_t ioctls = 0;
};

struct CrossModuleLink {
    CrossModuleLinkKind kind = CrossModuleLinkKind::ImportExportSymbol;
    LinkCertainty certainty = LinkCertainty::Confirmed;
    double confidence = 0.95;       // 0.0 - 1.0 calibrated link confidence
    std::string from_module;
    std::string to_module;
    std::string artifact_name;      // Exported symbol, "\\.\DeviceName", or "IOCTL 0x80006004"
    uint32_t from_rva = 0;          // Call-site / string-ref / IAT RVA in `from_module`
    uint32_t to_rva = 0;            // Export entrypoint / IOCTL handler RVA in `to_module`
    std::string target_subsystem;   // Attributed C++ class or WDM handler label in `to_module`
    std::string evidence;           // Explicit RVA-backed explanation & argument-recovery trail
};

struct EcosystemReport {
    std::vector<EcosystemModuleSummary> modules;
    std::vector<CrossModuleLink> links;
    std::vector<std::string> external_system_dependencies;
};

class EcosystemAnalyzer {
public:
    static std::vector<std::filesystem::path> discover_modules_in_directory(
        const std::filesystem::path& dir_path);

    static bool analyze_modules(
        const std::vector<std::filesystem::path>& module_paths,
        EcosystemReport& out_report,
        std::string* err = nullptr);

    static std::string format_markdown_report(const EcosystemReport& rep);
    static std::string to_json_string(const EcosystemReport& rep);
    static bool write_reports(
        const EcosystemReport& rep,
        const std::filesystem::path& out_dir,
        std::string* err = nullptr);
};

} // namespace archaeologist

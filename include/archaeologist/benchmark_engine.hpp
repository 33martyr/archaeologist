#pragma once

#include "archaeologist/model.hpp"

#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist {

struct CorpusTargetSpec {
    std::string name;
    std::string compiler_flags_desc;
    std::filesystem::path binary_path;
    std::filesystem::path pdb_path; // Empty for unfamiliar real-world binaries without PDBs
};

struct SingleBenchmarkResult {
    std::string name;
    std::string compiler_flags_desc;
    bool has_pdb_ground_truth = false;
    bool succeeded = false;
    double elapsed_ms = 0.0;
    uint32_t app_classes = 0;
    uint32_t nortti_classes = 0;
    uint32_t vtables = 0;
    uint32_t functions = 0;
    uint32_t xrefs = 0;
    uint32_t invalid_vtable_targets = 0;
    uint32_t overlapping_field_errors = 0;
    bool headers_compile_clean = false;
    bool headers_compile_tested = false;
    PdbValidationReport validation;
};

struct CorpusBenchmarkSummary {
    std::vector<SingleBenchmarkResult> results;
    std::vector<CalibrationBucket> aggregate_calibration;
    uint32_t total_class_tp = 0;
    uint32_t total_class_fp = 0;
    uint32_t total_class_fn = 0;
    uint32_t total_sizeof_exact_tp = 0;
    uint32_t total_sizeof_exact_fp = 0;
    uint32_t total_field_tp = 0;
    uint32_t total_field_fp = 0;
    uint32_t total_field_fn = 0;
    double aggregate_ece = 0.0;
};

class BenchmarkEngine {
public:
    static std::vector<CorpusTargetSpec> discover_default_corpus(const std::filesystem::path& bin_dir);

    static CorpusBenchmarkSummary run_suite(
        const std::vector<CorpusTargetSpec>& targets,
        const std::filesystem::path& compiler_cl_exe = {},
        const std::filesystem::path& scratch_dir = {});

    static std::string format_markdown_report(const CorpusBenchmarkSummary& summary);
    static bool write_reports(
        const CorpusBenchmarkSummary& summary,
        const std::filesystem::path& out_dir,
        std::string* err = nullptr);
};

} // namespace archaeologist

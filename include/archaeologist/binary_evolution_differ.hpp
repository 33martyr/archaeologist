#pragma once

#include "archaeologist/model.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist {

enum class DiffChangeKind {
    Added,
    Removed,
    Modified,
    Unchanged
};

struct FieldEvolutionDelta {
    DiffChangeKind kind = DiffChangeKind::Modified;
    uint32_t old_offset = 0;
    uint32_t new_offset = 0;
    std::string old_decl;
    std::string new_decl;
    std::string summary;
};

struct ClassEvolutionDiff {
    DiffChangeKind kind = DiffChangeKind::Unchanged;
    std::string class_name;
    std::string old_key;
    std::string new_key;

    uint32_t old_sizeof = 0;
    uint32_t new_sizeof = 0;
    uint32_t old_vtable_slots = 0;
    uint32_t new_vtable_slots = 0;
    double old_confidence = 0.0;
    double new_confidence = 0.0;

    bool is_abi_breaking = false;
    std::vector<std::string> breaking_reasons;
    std::vector<FieldEvolutionDelta> field_deltas;
    std::vector<std::string> relation_deltas;
};

struct FunctionEvolutionDiff {
    DiffChangeKind kind = DiffChangeKind::Modified;
    std::string semantic_id;   // e.g. "Engine::CEntityManager::vslot#1" or "BootSampleEngine"
    uint32_t old_rva = 0;
    uint32_t new_rva = 0;
    uint32_t old_insn_count = 0;
    uint32_t new_insn_count = 0;
    std::string old_behavior;
    std::string new_behavior;
    int32_t callee_delta = 0;
    std::vector<std::string> evidence_notes;
};

struct SecuritySurfaceDelta {
    std::vector<std::string> mitigation_changes;
    std::vector<std::string> ioctl_changes;
    std::vector<std::string> capability_changes;
};

struct BinaryEvolutionReport {
    std::string baseline_binary;
    std::string updated_binary;

    uint32_t classes_added = 0;
    uint32_t classes_removed = 0;
    uint32_t classes_modified = 0;
    uint32_t classes_unchanged = 0;

    uint32_t vtables_modified = 0;
    uint32_t abi_breaking_classes = 0;

    uint32_t functions_added = 0;
    uint32_t functions_removed = 0;
    uint32_t functions_modified = 0;

    std::vector<ClassEvolutionDiff> class_diffs;
    std::vector<FunctionEvolutionDiff> function_diffs;
    SecuritySurfaceDelta security_deltas;
};

class BinaryEvolutionDiffer {
public:
    static BinaryEvolutionReport compare(
        const AnalysisSession& baseline,
        const AnalysisSession& updated);

    static std::string format_markdown_report(const BinaryEvolutionReport& rep);
    static std::string to_json_string(const BinaryEvolutionReport& rep);
    static bool write_reports(
        const BinaryEvolutionReport& rep,
        const std::filesystem::path& out_dir,
        std::string* err = nullptr);
};

} // namespace archaeologist

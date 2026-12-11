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

enum class ABICompatibilityStatus {
    ABICompatible,
    ABIBreaking,
    Unknown
};

enum class MatchCertainty {
    ExactSymbol,
    ConfidentStructural,
    UncertainMatch,
    Unmatched
};

enum class VTableSlotDiffKind {
    Unchanged,
    Added,
    Removed,
    Reordered,
    ImplementationChanged,
    ThunkChanged
};

std::string format_abi_compatibility_status(ABICompatibilityStatus status);
std::string format_match_certainty(MatchCertainty certainty);
std::string format_vtable_slot_diff_kind(VTableSlotDiffKind kind);

struct HeaderDiffLine {
    char op = ' '; // ' ' unchanged, '-' removed from v1, '+' added in v2
    uint32_t old_line_num = 0;
    uint32_t new_line_num = 0;
    std::string text;
};

struct FieldEvolutionDelta {
    DiffChangeKind kind = DiffChangeKind::Modified;
    uint32_t old_offset = 0;
    uint32_t new_offset = 0;
    std::string old_decl;
    std::string new_decl;
    std::string summary;
};

struct VTableSlotDiff {
    uint32_t slot_index = 0;
    uint32_t matched_new_slot = 0; // Populated when kind == Reordered
    VTableSlotDiffKind kind = VTableSlotDiffKind::Unchanged;
    uint32_t old_target_rva = 0;
    uint32_t new_target_rva = 0;
    int32_t old_this_adjust = 0;
    int32_t new_this_adjust = 0;
    double cfg_similarity = 1.0;
    std::string summary;
};

struct ClassEvolutionDiff {
    DiffChangeKind kind = DiffChangeKind::Unchanged;
    std::string class_name;       // Display name (or "AnonClass_0xA -> AnonClass_0xB" for /GR-)
    std::string old_class_name;
    std::string new_class_name;
    std::string old_key;
    std::string new_key;

    std::string match_method = "Exact RTTI / Symbol";
    MatchCertainty match_certainty = MatchCertainty::ExactSymbol;
    double match_similarity = 1.0;
    double match_ambiguity_margin = 1.0;

    uint32_t old_sizeof = 0;
    uint32_t new_sizeof = 0;
    uint32_t old_vtable_slots = 0;
    uint32_t new_vtable_slots = 0;
    double old_confidence = 0.0;
    double new_confidence = 0.0;

    ABICompatibilityStatus abi_status = ABICompatibilityStatus::ABICompatible;
    bool is_abi_breaking = false;
    std::vector<std::string> breaking_reasons;
    std::vector<std::string> compatibility_notes;     // Non-breaking & unknown-evidence explanations
    std::vector<std::string> migration_advisories;    // Downstream SDK / modding / preservation impact
    std::vector<FieldEvolutionDelta> field_deltas;
    std::vector<VTableSlotDiff> vtable_slot_diffs;
    std::vector<std::string> relation_deltas;

    // Side-by-side & LCS unified C++20 header diff
    std::string old_header_code;
    std::string new_header_code;
    std::vector<HeaderDiffLine> header_diff_lines;
};

struct FunctionEvolutionDiff {
    DiffChangeKind kind = DiffChangeKind::Modified;
    std::string semantic_id;   // e.g. "Engine::CEntityManager::vslot#1" or "BootSampleEngine"
    uint32_t old_rva = 0;
    uint32_t new_rva = 0;
    uint32_t old_insn_count = 0;
    uint32_t new_insn_count = 0;
    uint32_t old_basic_blocks = 1;
    uint32_t new_basic_blocks = 1;
    uint32_t old_cyclomatic = 1;
    uint32_t new_cyclomatic = 1;
    double cfg_similarity = 1.0;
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
    uint32_t nortti_cfg_matched_classes = 0;
    uint32_t uncertain_nortti_matches = 0;

    uint32_t vtables_modified = 0;
    uint32_t abi_breaking_classes = 0;
    uint32_t abi_unknown_classes = 0;

    uint32_t functions_added = 0;
    uint32_t functions_removed = 0;
    uint32_t functions_modified = 0;

    // Binary Compatibility Intelligence Summary
    double compatibility_score = 100.0; // 0.0 - 100.0
    std::string compatibility_verdict = "ABI Compatible";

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

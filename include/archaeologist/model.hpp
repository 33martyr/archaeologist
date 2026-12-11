#pragma once

#include "archaeologist/security_surface.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace archaeologist {

enum EvidenceSource : uint32_t {
    Evidence_None        = 0,
    Evidence_PEExport    = 1u << 0,
    Evidence_RTTI        = 1u << 1,
    Evidence_VTableScan  = 1u << 2,
    Evidence_Disassembly = 1u << 3,
    Evidence_SizedDelete = 1u << 4,
    Evidence_OperatorNew = 1u << 5,
    Evidence_PDB         = 1u << 6,
    Evidence_IDA         = 1u << 7,
    Evidence_UserEdited  = 1u << 8,
};

enum class ClassDomain : uint8_t {
    Application = 0,
    RuntimeOrSTL = 1,
};

enum class FunctionBehavior : uint8_t {
    Unknown = 0,
    Constructor,
    Destructor,
    DeletingDestructor,
    FactorySpawner,
    MemoryAllocator,
    Initializer,
    SerializerOrHasher,
    FrameUpdateTick,
    Accessor,
    DispatcherManager,
    ImportThunk,
};

enum class RelationKind : uint8_t {
    Inherits = 0,
    Constructs,
    HoldsPointer,
    CallsMethod,
};

enum class XrefKind : uint8_t {
    ConstructsObject = 0,
    ReferencesVTable,
    CallsMethod,
    AccessesGlobal,
    ReferencesString,
};

std::string format_evidence_sources(uint32_t mask);
std::string format_function_behavior(FunctionBehavior b);
std::string format_relation_kind(RelationKind k);
std::string format_xref_kind(XrefKind k);
std::string format_rva_hex(uint32_t rva);
std::string sanitize_cpp_identifier(const std::string& raw, const std::string& fallback = "Unnamed");
ClassDomain classify_class_domain(const std::string& full_demangled_name);

struct ConfidenceBreakdown {
    double identity_score = 0.0;    // Is this a real class & is its hierarchy verified?
    double vtable_score = 0.0;      // Are executable vtable slots mapped?
    double size_score = 0.0;        // 0.0 when sizeof == 0; >0.9 when sized-delete or op-new verified
    double layout_score = 0.0;      // Observed field accesses & type certainty
    std::vector<std::string> reasons;
};

struct BaseClassRef {
    std::string class_key;
    std::string display_name;
    int32_t offset = 0;                 // mdisp
    int32_t vbtable_ptr_offset = -1;    // pdisp (-1 if non-virtual)
    int32_t vbtable_index_offset = 0;   // vdisp
    bool is_virtual = false;
    bool is_direct = true;
    std::string access = "public";
};

struct InferredParam {
    std::string type = "uint64_t";
    std::string name = "arg1";
};

struct DisasmLine {
    uint32_t rva = 0;
    std::string bytes_hex;
    std::string text;
    std::string annotation;
};

struct VirtualMethod {
    uint32_t slot_index = 0;
    uint32_t vtable_rva = 0;
    uint32_t raw_entry_rva = 0;
    uint32_t target_rva = 0;
    int32_t this_adjust_offset = 0;
    bool is_adjustor_thunk = false;
    bool is_pure_virtual = false;
    bool is_destructor = false;
    bool is_deleting_destructor = false;
    bool is_inherited_unmodified = false;
    bool is_icf_shared = false;

    std::string inferred_name;
    std::string mangled_name;
    std::string return_type = "void";
    std::vector<InferredParam> params;

    double confidence = 0.55;
    uint32_t sources = Evidence_VTableScan;
};

struct MemberField {
    uint32_t offset = 0;
    uint32_t size = 4;
    std::string inferred_name;
    std::string inferred_type = "uint32_t";
    uint32_t read_count = 0;
    uint32_t write_count = 0;
    bool written_in_ctor = false;
    bool is_vptr = false;
    double confidence = 0.50;
    uint32_t sources = Evidence_Disassembly;

    // Explicit separation between observed instruction facts vs guessed C++ type
    std::string observed_access;
    std::string type_certainty;
    std::string pointed_class_key;
    std::string evidence_note;
};

struct DiscoveredFunction {
    uint32_t rva = 0;
    uint32_t size_bytes = 0;
    std::string kind;
    std::string name;
};

struct VTableInfo {
    uint32_t rva = 0;
    uint32_t col_rva = 0;
    std::string owner_class_key;
    uint32_t subobject_offset = 0;
    std::string for_base_name;
    std::vector<VirtualMethod> methods;
    double confidence = 0.85;
    uint32_t sources = Evidence_VTableScan;
};

struct ReconstructedClass {
    std::string key;
    std::string raw_rtti_name;
    std::string full_demangled_name;
    std::string namespace_name;
    std::string short_name;
    ClassDomain domain = ClassDomain::Application;

    bool is_struct = false;
    bool has_rtti = false;
    bool has_multiple_inheritance = false;
    bool has_virtual_inheritance = false;

    uint32_t inferred_size = 0;
    uint32_t inferred_alignment = 8;
    double size_confidence = 0.0;
    bool size_is_exact = false;
    std::string size_source_note;

    std::vector<BaseClassRef> base_classes;
    std::vector<size_t> vtable_indices;
    std::vector<MemberField> fields;
    std::vector<DiscoveredFunction> special_functions;
    std::vector<std::string> semantic_hints; // Associated debug/subsystem strings & globals

    ConfidenceBreakdown confidence_breakdown;
    double overall_confidence = 0.0;
    uint32_t sources = Evidence_None;
};

// Layer A: Function Intelligence entry
struct AnalyzedFunction {
    uint32_t rva = 0;
    uint32_t end_rva = 0;
    uint32_t instruction_count = 0;
    std::string name;
    FunctionBehavior behavior = FunctionBehavior::Unknown;
    std::string attributed_class_key;
    double confidence = 0.50;
    std::vector<std::string> reasons;   // Explicit "Why this classification?" evidence

    std::vector<uint32_t> callee_rvas;
    std::vector<uint32_t> caller_rvas;
    std::vector<uint32_t> string_rvas;
    std::vector<uint32_t> global_rvas;

    // Control-Flow Graph (CFG) & RVA-Invariant Structural Fingerprint
    uint32_t basic_block_count = 1;
    uint32_t cfg_edge_count = 0;
    uint32_t cyclomatic_complexity = 1;
    uint32_t loop_backedge_count = 0;
    uint32_t max_loop_depth = 0;
    uint32_t direct_call_count = 0;
    uint32_t indirect_call_count = 0;
    uint32_t switch_jump_count = 0;
    bool has_tail_call = false;
    uint64_t cfg_topology_hash = 0;
    std::vector<uint64_t> wl_block_colors; // Sorted 2-round Weisfeiler-Lehman refined block hashes
    std::vector<uint32_t> mnemonic_trigrams;
    std::vector<int32_t> accessed_disps;
};

// Architectural / Subsystem edge between two classes
struct ClassRelation {
    std::string from_class_key;
    std::string to_class_key;
    RelationKind kind = RelationKind::Constructs;
    uint32_t evidence_rva = 0;
    uint32_t field_offset = 0;
    std::string label;
    std::string rationale;
};

// Layer B: Cross-Reference Intelligence entry
struct CrossReference {
    XrefKind kind = XrefKind::CallsMethod;
    uint32_t from_func_rva = 0;
    uint32_t instruction_rva = 0;
    uint32_t target_rva = 0;
    std::string from_class_key;
    std::string target_class_key;
    std::string detail;
};

// Layer C: Semantic Discovery leads
struct DiscoveredString {
    uint32_t rva = 0;
    std::string value;
    bool is_utf16 = false;
    std::string category;               // "Subsystem/Class", "Diagnostic/Log", "Path/Asset", "Identifier"
    double relevance = 0.5;
    std::vector<uint32_t> xref_func_rvas;
    std::vector<std::string> associated_class_keys;
};

struct DiscoveredGlobal {
    uint32_t rva = 0;
    std::string inferred_name;
    std::string inferred_type = "uint64_t";
    std::string pointed_class_key;
    std::vector<uint32_t> reader_func_rvas;
    std::vector<uint32_t> writer_func_rvas;
};

struct NotableConstant {
    uint32_t instruction_rva = 0;
    uint32_t func_rva = 0;
    std::string value_repr;
    std::string meaning;
};

struct BinaryMetadata {
    std::string file_path;
    std::string file_name;
    bool is_64bit = true;
    uint64_t image_base = 0;
    uint32_t image_size = 0;
    uint32_t entry_point_rva = 0;
    uint32_t pointer_size = 8;
    std::string pdb_path_hint;
    uint32_t section_count = 0;
    uint32_t export_count = 0;
    uint32_t import_count = 0;
    uint32_t runtime_function_count = 0;
};

struct AnalysisModel {
    BinaryMetadata binary;
    std::vector<VTableInfo> vtables;
    std::vector<ReconstructedClass> classes;

    // Binary Intelligence layers
    std::vector<AnalyzedFunction> functions;
    std::vector<ClassRelation> class_relations;
    std::vector<CrossReference> xrefs;
    std::vector<DiscoveredString> strings;
    std::vector<DiscoveredGlobal> globals;
    std::vector<NotableConstant> constants;
    SecuritySurfaceReport security;

    std::unordered_map<std::string, size_t> class_index_by_key;
    std::unordered_map<uint32_t, size_t> function_index_by_rva;
    std::unordered_map<uint32_t, std::string> method_owner_by_rva;

    void rebuild_indices();
    ReconstructedClass* find_class(const std::string& key);
    const ReconstructedClass* find_class(const std::string& key) const;
    const ReconstructedClass* find_class_by_name(const std::string& full_or_short_name) const;
    ReconstructedClass* find_class_by_name_mut(const std::string& full_or_short_name);

    const AnalyzedFunction* find_function(uint32_t rva) const;
    AnalyzedFunction* find_function_mut(uint32_t rva);
    const AnalyzedFunction* find_containing_function(uint32_t code_rva) const;
};

// Non-destructive user edit layer
struct ClassOverride {
    std::string custom_short_name;
    std::string custom_namespace;
    uint32_t custom_size = 0;
    std::string comment;
    bool excluded = false;
    bool has_graph_pos = false;
    float graph_x = 0.0f;
    float graph_y = 0.0f;
};

struct FieldOverride {
    std::string custom_name;
    std::string custom_type;
    std::string comment;
};

struct MethodOverride {
    std::string custom_name;
    std::string custom_return_type;
    std::string custom_params_decl;
    std::string comment;
};

struct UserOverlay {
    std::unordered_map<std::string, ClassOverride> classes;
    std::unordered_map<std::string, FieldOverride> fields;
    std::unordered_map<std::string, MethodOverride> methods;

    static std::string make_field_key(const std::string& class_key, uint32_t offset);
    static std::string make_method_key(uint32_t vtable_rva, uint32_t slot_index);
    void clear();
};

struct CalibrationBucket {
    double min_conf = 0.0;
    double max_conf = 1.0;
    uint32_t total_predictions = 0;
    uint32_t correct_predictions = 0;
    double sum_predicted_conf = 0.0;

    double mean_predicted() const {
        return total_predictions > 0 ? (sum_predicted_conf / static_cast<double>(total_predictions)) : 0.0;
    }
    double empirical_accuracy() const {
        return total_predictions > 0 ? (static_cast<double>(correct_predictions) / static_cast<double>(total_predictions)) : 0.0;
    }
};

struct PdbValidationReport {
    bool evaluated = false;
    std::string pdb_path;
    uint32_t binary_classes_count = 0;
    uint32_t pdb_udt_count = 0;
    uint32_t pdb_polymorphic_udt_count = 0;
    uint32_t matched_classes = 0;

    // Measurable Class Discovery TP / FP / FN
    uint32_t class_tp = 0;
    uint32_t class_fp = 0;
    uint32_t class_fn = 0;

    uint32_t exact_inheritance_matches = 0;
    uint32_t exact_sizeof_matches = 0;

    // Measurable sizeof(T) exact vs lower-bound claims
    uint32_t sizeof_exact_claims = 0;
    uint32_t sizeof_exact_tp = 0;
    uint32_t sizeof_exact_fp = 0;
    uint32_t sizeof_bound_claims = 0;
    uint32_t sizeof_bound_valid = 0;

    // Measurable Member Field TP / FP / FN
    uint32_t binary_fields_checked = 0;
    uint32_t exact_field_offset_matches = 0;
    uint32_t exact_field_type_matches = 0;
    uint32_t field_offset_fp = 0;
    uint32_t field_offset_fn = 0;
    uint32_t field_type_fp = 0;

    std::vector<CalibrationBucket> calibration_buckets;
    std::vector<std::string> notes;

    double class_precision() const { return (class_tp + class_fp) > 0 ? static_cast<double>(class_tp) / (class_tp + class_fp) : 1.0; }
    double class_recall() const    { return (class_tp + class_fn) > 0 ? static_cast<double>(class_tp) / (class_tp + class_fn) : 1.0; }
    double field_precision() const { return (exact_field_offset_matches + field_offset_fp) > 0 ? static_cast<double>(exact_field_offset_matches) / (exact_field_offset_matches + field_offset_fp) : 1.0; }
    double field_recall() const    { return (exact_field_offset_matches + field_offset_fn) > 0 ? static_cast<double>(exact_field_offset_matches) / (exact_field_offset_matches + field_offset_fn) : 1.0; }
    double expected_calibration_error() const;
};

struct AnalysisSession {
    AnalysisModel model;
    UserOverlay overlay;
    PdbValidationReport pdb_validation;
    std::vector<std::string> logs;
    std::string loaded_pdb_path;
    std::string loaded_ida_json_path;

    void log(const std::string& msg);

    std::string effective_short_name(const ReconstructedClass& cls) const;
    std::string effective_namespace(const ReconstructedClass& cls) const;
    std::string effective_qualified_name(const ReconstructedClass& cls) const;
    uint32_t effective_size(const ReconstructedClass& cls) const;

    std::string effective_field_name(const ReconstructedClass& cls, const MemberField& fld) const;
    std::string effective_field_type(const ReconstructedClass& cls, const MemberField& fld) const;

    std::string effective_method_name(const VirtualMethod& m) const;
    std::string effective_method_return_type(const VirtualMethod& m) const;
    std::string effective_method_params(const VirtualMethod& m) const;

    std::string format_func_display(uint32_t func_rva) const;

    bool save_session_file(const std::filesystem::path& path, std::string* err = nullptr) const;
    bool load_session_overlay(const std::filesystem::path& path, std::string* err = nullptr);
};

} // namespace archaeologist

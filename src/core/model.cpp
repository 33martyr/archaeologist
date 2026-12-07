#include "archaeologist/model.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace archaeologist {

std::string format_evidence_sources(uint32_t mask) {
    if (mask == Evidence_None) return "Heuristic";
    std::vector<std::string> parts;
    if (mask & Evidence_UserEdited)  parts.emplace_back("User");
    if (mask & Evidence_PDB)         parts.emplace_back("PDB");
    if (mask & Evidence_IDA)         parts.emplace_back("IDA");
    if (mask & Evidence_RTTI)        parts.emplace_back("RTTI");
    if (mask & Evidence_PEExport)    parts.emplace_back("Export");
    if (mask & Evidence_SizedDelete) parts.emplace_back("SizedDelete");
    if (mask & Evidence_OperatorNew) parts.emplace_back("OpNew");
    if (mask & Evidence_VTableScan)  parts.emplace_back("VTable");
    if (mask & Evidence_Disassembly) parts.emplace_back("Disasm");

    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out += "+";
        out += parts[i];
    }
    return out;
}

std::string format_function_behavior(FunctionBehavior b) {
    switch (b) {
        case FunctionBehavior::Constructor:        return "Constructor";
        case FunctionBehavior::Destructor:         return "Destructor";
        case FunctionBehavior::DeletingDestructor: return "Deleting Dtor";
        case FunctionBehavior::FactorySpawner:     return "Factory / Spawner";
        case FunctionBehavior::MemoryAllocator:    return "Allocator / Free";
        case FunctionBehavior::Initializer:        return "Bulk State Writer";
        case FunctionBehavior::SerializerOrHasher: return "Bitwise Mix / Hash";
        case FunctionBehavior::FrameUpdateTick:    return "FP State Mutator";
        case FunctionBehavior::Accessor:           return "Field Accessor";
        case FunctionBehavior::DispatcherManager:  return "Virtual Dispatch / Loop";
        case FunctionBehavior::ImportThunk:        return "Import Thunk";
        default:                                   return "Unknown";
    }
}

std::string format_relation_kind(RelationKind k) {
    switch (k) {
        case RelationKind::Inherits:     return "Inherits";
        case RelationKind::Constructs:   return "Constructs";
        case RelationKind::HoldsPointer: return "Composes (Ptr)";
        case RelationKind::CallsMethod:  return "Calls";
    }
    return "Relates";
}

std::string format_xref_kind(XrefKind k) {
    switch (k) {
        case XrefKind::ConstructsObject: return "Constructs";
        case XrefKind::ReferencesVTable: return "VTable Ref";
        case XrefKind::CallsMethod:      return "Method Call";
        case XrefKind::AccessesGlobal:   return "Global Ref";
        case XrefKind::ReferencesString: return "String Ref";
    }
    return "Xref";
}

ClassDomain classify_class_domain(const std::string& full_demangled_name) {
    if (full_demangled_name.starts_with("std::") ||
        full_demangled_name.starts_with("stdext::") ||
        full_demangled_name == "type_info" ||
        full_demangled_name == "bad_alloc" ||
        full_demangled_name == "bad_cast" ||
        full_demangled_name == "exception" ||
        full_demangled_name.starts_with("__crt") ||
        full_demangled_name.starts_with("_Facet") ||
        full_demangled_name.starts_with("_Locimp") ||
        full_demangled_name.starts_with("__std_")) {
        return ClassDomain::RuntimeOrSTL;
    }
    return ClassDomain::Application;
}

std::string format_rva_hex(uint32_t rva) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%X", rva);
    return buf;
}

std::string sanitize_cpp_identifier(const std::string& raw, const std::string& fallback) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char ch : raw) {
        if (std::isalnum(ch) || ch == '_') {
            out.push_back(static_cast<char>(ch));
        } else if (ch == ':' || ch == '<' || ch == '>' || ch == ',' || ch == ' ' || ch == '*' || ch == '&' || ch == '-') {
            if (out.empty() || out.back() != '_') {
                out.push_back('_');
            }
        }
    }
    while (!out.empty() && out.back() == '_') {
        out.pop_back();
    }
    if (out.empty()) {
        return fallback;
    }
    if (std::isdigit(static_cast<unsigned char>(out.front()))) {
        out.insert(out.begin(), '_');
    }
    return out;
}

void AnalysisModel::rebuild_indices() {
    class_index_by_key.clear();
    method_owner_by_rva.clear();
    function_index_by_rva.clear();

    for (size_t i = 0; i < classes.size(); ++i) {
        class_index_by_key[classes[i].key] = i;
        for (size_t vt_idx : classes[i].vtable_indices) {
            if (vt_idx < vtables.size()) {
                for (const auto& m : vtables[vt_idx].methods) {
                    if (!m.is_inherited_unmodified && !m.is_icf_shared && m.target_rva != 0) {
                        method_owner_by_rva[m.target_rva] = classes[i].key;
                    }
                }
            }
        }
        for (const auto& sf : classes[i].special_functions) {
            if (sf.rva != 0) {
                method_owner_by_rva[sf.rva] = classes[i].key;
            }
        }
    }

    for (size_t i = 0; i < functions.size(); ++i) {
        function_index_by_rva[functions[i].rva] = i;
    }
}

ReconstructedClass* AnalysisModel::find_class(const std::string& key) {
    auto it = class_index_by_key.find(key);
    if (it == class_index_by_key.end() || it->second >= classes.size()) return nullptr;
    return &classes[it->second];
}

const ReconstructedClass* AnalysisModel::find_class(const std::string& key) const {
    auto it = class_index_by_key.find(key);
    if (it == class_index_by_key.end() || it->second >= classes.size()) return nullptr;
    return &classes[it->second];
}

const ReconstructedClass* AnalysisModel::find_class_by_name(const std::string& full_or_short_name) const {
    for (const auto& cls : classes) {
        if (cls.full_demangled_name == full_or_short_name || cls.short_name == full_or_short_name) {
            return &cls;
        }
    }
    return nullptr;
}

ReconstructedClass* AnalysisModel::find_class_by_name_mut(const std::string& full_or_short_name) {
    for (auto& cls : classes) {
        if (cls.full_demangled_name == full_or_short_name || cls.short_name == full_or_short_name) {
            return &cls;
        }
    }
    return nullptr;
}

const AnalyzedFunction* AnalysisModel::find_function(uint32_t rva) const {
    auto it = function_index_by_rva.find(rva);
    if (it == function_index_by_rva.end() || it->second >= functions.size()) return nullptr;
    return &functions[it->second];
}

AnalyzedFunction* AnalysisModel::find_function_mut(uint32_t rva) {
    auto it = function_index_by_rva.find(rva);
    if (it == function_index_by_rva.end() || it->second >= functions.size()) return nullptr;
    return &functions[it->second];
}

const AnalyzedFunction* AnalysisModel::find_containing_function(uint32_t code_rva) const {
    if (auto* exact = find_function(code_rva)) return exact;
    for (const auto& fn : functions) {
        if (code_rva >= fn.rva && code_rva < fn.end_rva) {
            return &fn;
        }
    }
    return nullptr;
}

std::string UserOverlay::make_field_key(const std::string& class_key, uint32_t offset) {
    return class_key + "#" + std::to_string(offset);
}

std::string UserOverlay::make_method_key(uint32_t vtable_rva, uint32_t slot_index) {
    return format_rva_hex(vtable_rva) + "#" + std::to_string(slot_index);
}

void UserOverlay::clear() {
    classes.clear();
    fields.clear();
    methods.clear();
}

double PdbValidationReport::expected_calibration_error() const {
    uint32_t total = 0;
    for (const auto& b : calibration_buckets) total += b.total_predictions;
    if (total == 0) return 0.0;
    double weighted_err = 0.0;
    for (const auto& b : calibration_buckets) {
        if (b.total_predictions == 0) continue;
        const double diff = std::abs(b.mean_predicted() - b.empirical_accuracy());
        weighted_err += diff * (static_cast<double>(b.total_predictions) / static_cast<double>(total));
    }
    return weighted_err;
}

void AnalysisSession::log(const std::string& msg) {
    logs.push_back(msg);
}

std::string AnalysisSession::effective_short_name(const ReconstructedClass& cls) const {
    auto it = overlay.classes.find(cls.key);
    if (it != overlay.classes.end() && !it->second.custom_short_name.empty()) {
        return it->second.custom_short_name;
    }
    return cls.short_name.empty() ? "Class_Unknown" : cls.short_name;
}

std::string AnalysisSession::effective_namespace(const ReconstructedClass& cls) const {
    auto it = overlay.classes.find(cls.key);
    if (it != overlay.classes.end() && !it->second.custom_namespace.empty()) {
        if (it->second.custom_namespace == "<global>") return "";
        return it->second.custom_namespace;
    }
    return cls.namespace_name;
}

std::string AnalysisSession::effective_qualified_name(const ReconstructedClass& cls) const {
    const std::string ns = effective_namespace(cls);
    const std::string sn = effective_short_name(cls);
    return ns.empty() ? sn : (ns + "::" + sn);
}

uint32_t AnalysisSession::effective_size(const ReconstructedClass& cls) const {
    auto it = overlay.classes.find(cls.key);
    if (it != overlay.classes.end() && it->second.custom_size > 0) {
        return it->second.custom_size;
    }
    return cls.inferred_size;
}

std::string AnalysisSession::effective_field_name(const ReconstructedClass& cls, const MemberField& fld) const {
    auto it = overlay.fields.find(UserOverlay::make_field_key(cls.key, fld.offset));
    if (it != overlay.fields.end() && !it->second.custom_name.empty()) {
        return it->second.custom_name;
    }
    return fld.inferred_name;
}

std::string AnalysisSession::effective_field_type(const ReconstructedClass& cls, const MemberField& fld) const {
    auto it = overlay.fields.find(UserOverlay::make_field_key(cls.key, fld.offset));
    if (it != overlay.fields.end() && !it->second.custom_type.empty()) {
        return it->second.custom_type;
    }
    if (!fld.pointed_class_key.empty()) {
        if (const auto* target = model.find_class(fld.pointed_class_key)) {
            return effective_qualified_name(*target) + "*";
        }
    }
    return fld.inferred_type;
}

std::string AnalysisSession::effective_method_name(const VirtualMethod& m) const {
    auto it = overlay.methods.find(UserOverlay::make_method_key(m.vtable_rva, m.slot_index));
    if (it != overlay.methods.end() && !it->second.custom_name.empty()) {
        return it->second.custom_name;
    }
    return m.inferred_name;
}

std::string AnalysisSession::effective_method_return_type(const VirtualMethod& m) const {
    auto it = overlay.methods.find(UserOverlay::make_method_key(m.vtable_rva, m.slot_index));
    if (it != overlay.methods.end() && !it->second.custom_return_type.empty()) {
        return it->second.custom_return_type;
    }
    return m.return_type;
}

std::string AnalysisSession::effective_method_params(const VirtualMethod& m) const {
    auto it = overlay.methods.find(UserOverlay::make_method_key(m.vtable_rva, m.slot_index));
    if (it != overlay.methods.end() && !it->second.custom_params_decl.empty()) {
        return it->second.custom_params_decl;
    }
    std::ostringstream oss;
    for (size_t i = 0; i < m.params.size(); ++i) {
        if (i > 0) oss << ", ";
        oss << m.params[i].type << " " << m.params[i].name;
    }
    return oss.str();
}

std::string AnalysisSession::format_func_display(uint32_t func_rva) const {
    if (const auto* fn = model.find_function(func_rva)) {
        if (!fn->attributed_class_key.empty()) {
            if (const auto* cls = model.find_class(fn->attributed_class_key)) {
                if (fn->name.find("::") == std::string::npos) {
                    return effective_short_name(*cls) + "::" + fn->name + " (" + format_rva_hex(func_rva) + ")";
                }
            }
        }
        return fn->name + " (" + format_rva_hex(func_rva) + ")";
    }
    return "sub_" + format_rva_hex(func_rva);
}

bool AnalysisSession::save_session_file(const std::filesystem::path& path, std::string* err) const {
    try {
        nlohmann::json j;
        j["schema"] = "abi_archaeologist_session_v2";
        j["binary_path"] = model.binary.file_path;
        j["pdb_path"] = loaded_pdb_path;
        j["ida_json_path"] = loaded_ida_json_path;

        nlohmann::json jc = nlohmann::json::object();
        for (const auto& [k, v] : overlay.classes) {
            jc[k] = {
                {"custom_short_name", v.custom_short_name},
                {"custom_namespace", v.custom_namespace},
                {"custom_size", v.custom_size},
                {"comment", v.comment},
                {"excluded", v.excluded},
                {"has_graph_pos", v.has_graph_pos},
                {"graph_x", v.graph_x},
                {"graph_y", v.graph_y}
            };
        }
        j["class_overrides"] = std::move(jc);

        nlohmann::json jf = nlohmann::json::object();
        for (const auto& [k, v] : overlay.fields) {
            jf[k] = {
                {"custom_name", v.custom_name},
                {"custom_type", v.custom_type},
                {"comment", v.comment}
            };
        }
        j["field_overrides"] = std::move(jf);

        nlohmann::json jm = nlohmann::json::object();
        for (const auto& [k, v] : overlay.methods) {
            jm[k] = {
                {"custom_name", v.custom_name},
                {"custom_return_type", v.custom_return_type},
                {"custom_params_decl", v.custom_params_decl},
                {"comment", v.comment}
            };
        }
        j["method_overrides"] = std::move(jm);

        std::ofstream ofs(path);
        if (!ofs) {
            if (err) *err = "Cannot open file for writing: " + path.string();
            return false;
        }
        ofs << j.dump(2);
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = ex.what();
        return false;
    }
}

bool AnalysisSession::load_session_overlay(const std::filesystem::path& path, std::string* err) {
    try {
        std::ifstream ifs(path);
        if (!ifs) {
            if (err) *err = "Cannot open session file: " + path.string();
            return false;
        }
        nlohmann::json j = nlohmann::json::parse(ifs);
        overlay.clear();

        if (j.contains("class_overrides") && j["class_overrides"].is_object()) {
            for (auto& [k, v] : j["class_overrides"].items()) {
                ClassOverride co;
                co.custom_short_name = v.value("custom_short_name", "");
                co.custom_namespace  = v.value("custom_namespace", "");
                co.custom_size       = v.value("custom_size", 0u);
                co.comment           = v.value("comment", "");
                co.excluded          = v.value("excluded", false);
                co.has_graph_pos     = v.value("has_graph_pos", false);
                co.graph_x           = v.value("graph_x", 0.0f);
                co.graph_y           = v.value("graph_y", 0.0f);
                overlay.classes[k]   = std::move(co);
            }
        }
        if (j.contains("field_overrides") && j["field_overrides"].is_object()) {
            for (auto& [k, v] : j["field_overrides"].items()) {
                FieldOverride fo;
                fo.custom_name = v.value("custom_name", "");
                fo.custom_type = v.value("custom_type", "");
                fo.comment     = v.value("comment", "");
                overlay.fields[k] = std::move(fo);
            }
        }
        if (j.contains("method_overrides") && j["method_overrides"].is_object()) {
            for (auto& [k, v] : j["method_overrides"].items()) {
                MethodOverride mo;
                mo.custom_name        = v.value("custom_name", "");
                mo.custom_return_type = v.value("custom_return_type", "");
                mo.custom_params_decl = v.value("custom_params_decl", "");
                mo.comment            = v.value("comment", "");
                overlay.methods[k]    = std::move(mo);
            }
        }
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = ex.what();
        return false;
    }
}

} // namespace archaeologist

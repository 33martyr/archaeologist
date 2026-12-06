#include "archaeologist/ida_importer.hpp"
#include "archaeologist/demangler.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <unordered_map>

namespace archaeologist {

namespace {

uint32_t parse_json_u32(const nlohmann::json& val) {
    if (val.is_number_unsigned() || val.is_number_integer()) {
        return static_cast<uint32_t>(val.get<uint64_t>());
    }
    if (val.is_string()) {
        const std::string s = val.get<std::string>();
        return static_cast<uint32_t>(std::strtoull(s.c_str(), nullptr, 0));
    }
    return 0;
}

} // namespace

bool IDAImporter::import_json(
    const std::filesystem::path& json_path,
    AnalysisSession& session,
    std::string* err) {
    try {
        std::ifstream ifs(json_path);
        if (!ifs) {
            if (err) *err = "Unable to open IDA JSON file: " + json_path.string();
            return false;
        }
        const nlohmann::json root = nlohmann::json::parse(ifs);

        uint32_t updated_funcs = 0;
        uint32_t updated_classes = 0;

        // 1. Import function symbols & prototypes mapped by RVA
        if (root.contains("functions") && root["functions"].is_array()) {
            std::unordered_map<uint32_t, const nlohmann::json*> fn_by_rva;
            for (const auto& f : root["functions"]) {
                if (!f.contains("rva")) continue;
                const uint32_t rva = parse_json_u32(f["rva"]);
                if (rva != 0) fn_by_rva[rva] = &f;
            }

            for (auto& vt : session.model.vtables) {
                for (auto& vm : vt.methods) {
                    auto it = fn_by_rva.find(vm.target_rva);
                    if (it == fn_by_rva.end()) it = fn_by_rva.find(vm.raw_entry_rva);
                    if (it == fn_by_rva.end()) continue;

                    const nlohmann::json& fj = *it->second;
                    std::string fname = fj.value("name", "");
                    if (fname.starts_with("?")) {
                        auto dem = Demangler::demangle_symbol(fname);
                        if (dem.valid && !dem.function_name.empty()) {
                            vm.inferred_name = dem.function_name;
                            if (!dem.return_type.empty()) vm.return_type = dem.return_type;
                            if (!dem.params.empty()) vm.params = dem.params;
                        }
                    } else if (!fname.empty()) {
                        std::string ns_part, short_fn;
                        Demangler::split_namespace_and_name(fname, ns_part, short_fn);
                        vm.inferred_name = short_fn.empty() ? fname : short_fn;
                    }

                    if (fj.contains("return_type") && fj["return_type"].is_string()) {
                        const std::string rt = fj["return_type"].get<std::string>();
                        if (!rt.empty()) vm.return_type = rt;
                    }
                    if (fj.contains("params") && fj["params"].is_array()) {
                        vm.params.clear();
                        size_t idx = 1;
                        for (const auto& pj : fj["params"]) {
                            InferredParam ip;
                            ip.type = pj.value("type", "uint64_t");
                            ip.name = pj.value("name", "arg" + std::to_string(idx++));
                            vm.params.push_back(std::move(ip));
                        }
                    }

                    vm.sources |= Evidence_IDA;
                    vm.confidence = std::max(vm.confidence, 0.96);
                    ++updated_funcs;
                }
            }
        }

        // 2. Import local types / structs / classes
        const char* cls_keys[] = {"classes", "structs"};
        for (const char* key_name : cls_keys) {
            if (!root.contains(key_name) || !root[key_name].is_array()) continue;
            for (const auto& cj : root[key_name]) {
                const std::string cname = Demangler::clean_type_string(cj.value("name", ""));
                if (cname.empty()) continue;

                ReconstructedClass* cls = session.model.find_class_by_name_mut(cname);
                if (!cls) {
                    std::string ns_part, short_n;
                    Demangler::split_namespace_and_name(cname, ns_part, short_n);
                    cls = session.model.find_class_by_name_mut(short_n);
                }
                if (!cls) continue;

                if (cj.contains("size")) {
                    const uint32_t sz = parse_json_u32(cj["size"]);
                    if (sz > 0) {
                        cls->inferred_size = sz;
                        cls->size_confidence = std::max(cls->size_confidence, 0.96);
                        cls->size_source_note = "IDA Local Type struct size";
                    }
                }

                if (cj.contains("fields") && cj["fields"].is_array()) {
                    for (const auto& fj : cj["fields"]) {
                        if (!fj.contains("offset")) continue;
                        const uint32_t foff = parse_json_u32(fj["offset"]);
                        const std::string fname = fj.value("name", "");
                        const std::string ftype = fj.value("type", "");
                        const uint32_t fsize = fj.contains("size") ? parse_json_u32(fj["size"]) : 4u;

                        bool matched = false;
                        for (auto& existing : cls->fields) {
                            if (existing.offset == foff) {
                                if (!fname.empty()) existing.inferred_name = fname;
                                if (!ftype.empty()) existing.inferred_type = ftype;
                                if (fsize > 0) existing.size = fsize;
                                existing.sources |= Evidence_IDA;
                                existing.confidence = std::max(existing.confidence, 0.96);
                                existing.evidence_note = "IDA Struct Member";
                                matched = true;
                                break;
                            }
                        }
                        if (!matched && !fname.empty()) {
                            MemberField mf;
                            mf.offset = foff;
                            mf.size = fsize > 0 ? fsize : 4u;
                            mf.inferred_name = fname;
                            mf.inferred_type = ftype.empty() ? "uint32_t" : ftype;
                            mf.sources = Evidence_IDA;
                            mf.confidence = 0.96;
                            mf.evidence_note = "IDA Struct Member";
                            cls->fields.push_back(std::move(mf));
                        }
                    }
                    std::sort(cls->fields.begin(), cls->fields.end(),
                              [](const MemberField& a, const MemberField& b) { return a.offset < b.offset; });
                }

                cls->sources |= Evidence_IDA;
                cls->overall_confidence = std::max(cls->overall_confidence, 0.96);
                ++updated_classes;
            }
        }

        session.loaded_ida_json_path = json_path.string();
        session.log("[IDA Import] Imported '" + json_path.filename().string() + "': upgraded " +
                    std::to_string(updated_classes) + " classes and " + std::to_string(updated_funcs) + " virtual methods.");
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = std::string("IDA JSON parse error: ") + ex.what();
        return false;
    }
}

} // namespace archaeologist

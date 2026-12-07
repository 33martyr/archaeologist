#include "archaeologist/binary_evolution_differ.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

namespace {

uint32_t primary_vtable_slot_count(const AnalysisSession& s, const ReconstructedClass& cls) {
    for (size_t vti : cls.vtable_indices) {
        if (s.model.vtables[vti].subobject_offset == 0) {
            return static_cast<uint32_t>(s.model.vtables[vti].methods.size());
        }
    }
    return 0;
}

std::string structural_nortti_fingerprint(const AnalysisSession& s, const ReconstructedClass& cls) {
    std::ostringstream oss;
    oss << "sz=" << s.effective_size(cls) << "|vt=" << primary_vtable_slot_count(s, cls) << "|f=";
    for (const auto& f : cls.fields) {
        oss << f.offset << ":" << f.size << ",";
    }
    return oss.str();
}

std::set<std::string> collect_class_outgoing_relations(const AnalysisSession& s, const std::string& class_key) {
    std::set<std::string> rels;
    for (const auto& r : s.model.class_relations) {
        if (r.from_class_key != class_key) continue;
        const auto* dst = s.model.find_class(r.to_class_key);
        const std::string dst_name = dst ? s.effective_qualified_name(*dst) : r.to_class_key;
        std::string kind_str = "RelatesTo";
        switch (r.kind) {
            case RelationKind::Inherits:     kind_str = "Inherits"; break;
            case RelationKind::HoldsPointer: kind_str = "ComposesPtr"; break;
            case RelationKind::Constructs:   kind_str = "Constructs"; break;
            case RelationKind::CallsMethod:  kind_str = "CallsMethod"; break;
        }
        rels.insert(kind_str + " -> " + dst_name);
    }
    return rels;
}

struct SemanticFuncMapEntry {
    std::string semantic_id;
    const AnalyzedFunction* fn = nullptr;
};

std::map<std::string, const AnalyzedFunction*> build_semantic_function_map(const AnalysisSession& s) {
    std::map<std::string, const AnalyzedFunction*> out;

    // 1. VTable slot anchors (`ClassName::vslot#K`)
    for (const auto& cls : s.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string cname = s.effective_qualified_name(cls);
        for (size_t vti : cls.vtable_indices) {
            const auto& vt = s.model.vtables[vti];
            if (vt.subobject_offset != 0) continue;
            for (const auto& vm : vt.methods) {
                if (vm.is_inherited_unmodified || vm.target_rva == 0) continue;
                if (const auto* fn = s.model.find_function(vm.target_rva)) {
                    const std::string id = cname + "::vslot#" + std::to_string(vm.slot_index);
                    out.emplace(id, fn);
                }
            }
        }
        // 2. Discovered constructors (`ClassName::Ctor#N`)
        uint32_t ctor_ord = 0;
        for (const auto& sf : cls.special_functions) {
            if (sf.kind == "Constructor") {
                if (const auto* fn = s.model.find_function(sf.rva)) {
                    const std::string id = cname + "::Constructor#" + std::to_string(ctor_ord++);
                    out.emplace(id, fn);
                }
            }
        }
    }

    // 3. Named / exported / symbol-attributed functions (excluding RVA-derived `sub_0x...` / `Function_0x...` labels
    //    and constructors already anchored by `ClassName::Constructor#N` above)
    for (const auto& fn : s.model.functions) {
        if (fn.name.empty() || fn.name.starts_with("sub_") || fn.name.starts_with("Function_0x") ||
            fn.name.starts_with("AnonClass_") || fn.behavior == FunctionBehavior::Constructor ||
            fn.behavior == FunctionBehavior::Destructor || fn.behavior == FunctionBehavior::DeletingDestructor) {
            continue;
        }
        if (!fn.attributed_class_key.empty()) {
            if (const auto* cls = s.model.find_class(fn.attributed_class_key)) {
                if (cls->domain == ClassDomain::RuntimeOrSTL) continue;
            }
        }
        out.emplace(fn.name, &fn);
    }

    return out;
}

std::set<std::string> collect_fn_strings(const AnalysisSession& s, const AnalyzedFunction& fn) {
    std::set<std::string> res;
    for (uint32_t srva : fn.string_rvas) {
        for (const auto& ds : s.model.strings) {
            if (ds.rva == srva) {
                res.insert(ds.value);
                break;
            }
        }
    }
    return res;
}

} // namespace

BinaryEvolutionReport BinaryEvolutionDiffer::compare(
    const AnalysisSession& baseline,
    const AnalysisSession& updated) {
    BinaryEvolutionReport rep;
    rep.baseline_binary = baseline.model.binary.file_name;
    rep.updated_binary = updated.model.binary.file_name;

    // -------------------------------------------------------------------------
    // 1. Pair Application Classes across Version A & Version B
    // -------------------------------------------------------------------------
    std::map<std::string, const ReconstructedClass*> base_by_name;
    std::unordered_multimap<std::string, const ReconstructedClass*> base_nortti_by_fp;

    for (const auto& cls : baseline.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string qname = baseline.effective_qualified_name(cls);
        if (cls.has_rtti || !qname.starts_with("AnonClass_")) {
            base_by_name[qname] = &cls;
        } else {
            base_nortti_by_fp.emplace(structural_nortti_fingerprint(baseline, cls), &cls);
        }
    }

    std::unordered_set<std::string> matched_base_keys;

    for (const auto& new_cls : updated.model.classes) {
        if (new_cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string new_qname = updated.effective_qualified_name(new_cls);

        const ReconstructedClass* old_cls = nullptr;
        if (auto it = base_by_name.find(new_qname); it != base_by_name.end()) {
            old_cls = it->second;
        } else if (!new_cls.has_rtti && new_qname.starts_with("AnonClass_")) {
            const std::string fp = structural_nortti_fingerprint(updated, new_cls);
            auto range = base_nortti_by_fp.equal_range(fp);
            for (auto fit = range.first; fit != range.second; ++fit) {
                if (!matched_base_keys.contains(fit->second->key)) {
                    old_cls = fit->second;
                    break;
                }
            }
        }

        if (!old_cls) {
            ++rep.classes_added;
            ClassEvolutionDiff cd;
            cd.kind = DiffChangeKind::Added;
            cd.class_name = new_qname;
            cd.new_key = new_cls.key;
            cd.new_sizeof = updated.effective_size(new_cls);
            cd.new_vtable_slots = primary_vtable_slot_count(updated, new_cls);
            cd.new_confidence = new_cls.overall_confidence;
            rep.class_diffs.push_back(std::move(cd));
            continue;
        }

        matched_base_keys.insert(old_cls->key);

        ClassEvolutionDiff cd;
        cd.class_name = new_qname;
        cd.old_key = old_cls->key;
        cd.new_key = new_cls.key;
        cd.old_sizeof = baseline.effective_size(*old_cls);
        cd.new_sizeof = updated.effective_size(new_cls);
        cd.old_vtable_slots = primary_vtable_slot_count(baseline, *old_cls);
        cd.new_vtable_slots = primary_vtable_slot_count(updated, new_cls);
        cd.old_confidence = old_cls->overall_confidence;
        cd.new_confidence = new_cls.overall_confidence;

        if (cd.old_sizeof != cd.new_sizeof) {
            cd.is_abi_breaking = true;
            cd.breaking_reasons.push_back(
                "sizeof(" + new_qname + ") changed: " + format_rva_hex(cd.old_sizeof) +
                " -> " + format_rva_hex(cd.new_sizeof));
        }
        if (cd.old_vtable_slots != cd.new_vtable_slots) {
            cd.is_abi_breaking = true;
            ++rep.vtables_modified;
            cd.breaking_reasons.push_back(
                "Primary VTable slot count changed: " + std::to_string(cd.old_vtable_slots) +
                " -> " + std::to_string(cd.new_vtable_slots));
        }

        // Compare member fields by byte offset
        std::map<uint32_t, const MemberField*> old_fields;
        std::map<uint32_t, const MemberField*> new_fields;
        for (const auto& f : old_cls->fields) old_fields[f.offset] = &f;
        for (const auto& f : new_cls.fields)  new_fields[f.offset] = &f;

        for (const auto& [off, nf] : new_fields) {
            const std::string new_t = updated.effective_field_type(new_cls, *nf);
            const std::string new_n = updated.effective_field_name(new_cls, *nf);
            auto oit = old_fields.find(off);
            if (oit == old_fields.end()) {
                FieldEvolutionDelta fd;
                fd.kind = DiffChangeKind::Added;
                fd.new_offset = off;
                fd.new_decl = new_t + " " + new_n;
                fd.summary = "Added member at +" + format_rva_hex(off) + ": " + fd.new_decl;
                if (cd.old_sizeof > 0 && off < cd.old_sizeof) {
                    cd.is_abi_breaking = true;
                }
                cd.field_deltas.push_back(std::move(fd));
            } else {
                const std::string old_t = baseline.effective_field_type(*old_cls, *oit->second);
                const std::string old_n = baseline.effective_field_name(*old_cls, *oit->second);
                if (old_t != new_t || oit->second->size != nf->size) {
                    FieldEvolutionDelta fd;
                    fd.kind = DiffChangeKind::Modified;
                    fd.old_offset = off;
                    fd.new_offset = off;
                    fd.old_decl = old_t + " " + old_n;
                    fd.new_decl = new_t + " " + new_n;
                    fd.summary = "Member at +" + format_rva_hex(off) + " changed type: " + old_t + " -> " + new_t;
                    if (oit->second->size != nf->size) cd.is_abi_breaking = true;
                    cd.field_deltas.push_back(std::move(fd));
                }
            }
        }
        for (const auto& [off, of] : old_fields) {
            if (!new_fields.contains(off)) {
                const std::string old_t = baseline.effective_field_type(*old_cls, *of);
                const std::string old_n = baseline.effective_field_name(*old_cls, *of);
                FieldEvolutionDelta fd;
                fd.kind = DiffChangeKind::Removed;
                fd.old_offset = off;
                fd.old_decl = old_t + " " + old_n;
                fd.summary = "Removed/shifted member at +" + format_rva_hex(off) + ": " + fd.old_decl;
                cd.is_abi_breaking = true;
                cd.field_deltas.push_back(std::move(fd));
            }
        }

        // Compare architectural subsystem relations
        const auto old_rels = collect_class_outgoing_relations(baseline, old_cls->key);
        const auto new_rels = collect_class_outgoing_relations(updated, new_cls.key);
        for (const auto& nr : new_rels) {
            if (!old_rels.contains(nr)) cd.relation_deltas.push_back("+ Gained relationship: " + nr);
        }
        for (const auto& orl : old_rels) {
            if (!new_rels.contains(orl)) cd.relation_deltas.push_back("- Dropped relationship: " + orl);
        }

        const bool modified = cd.is_abi_breaking || !cd.field_deltas.empty() || !cd.relation_deltas.empty();
        if (modified) {
            cd.kind = DiffChangeKind::Modified;
            ++rep.classes_modified;
            if (cd.is_abi_breaking) ++rep.abi_breaking_classes;
        } else {
            cd.kind = DiffChangeKind::Unchanged;
            ++rep.classes_unchanged;
        }
        rep.class_diffs.push_back(std::move(cd));
    }

    for (const auto& old_cls : baseline.model.classes) {
        if (old_cls.domain == ClassDomain::RuntimeOrSTL) continue;
        if (matched_base_keys.contains(old_cls.key)) continue;

        ++rep.classes_removed;
        ++rep.abi_breaking_classes;
        ClassEvolutionDiff cd;
        cd.kind = DiffChangeKind::Removed;
        cd.class_name = baseline.effective_qualified_name(old_cls);
        cd.old_key = old_cls.key;
        cd.old_sizeof = baseline.effective_size(old_cls);
        cd.old_vtable_slots = primary_vtable_slot_count(baseline, old_cls);
        cd.old_confidence = old_cls.overall_confidence;
        cd.is_abi_breaking = true;
        cd.breaking_reasons.push_back("Class removed from updated binary");
        rep.class_diffs.push_back(std::move(cd));
    }

    // Sort class_diffs so Modified/Added/Removed appear before Unchanged
    std::sort(rep.class_diffs.begin(), rep.class_diffs.end(), [](const ClassEvolutionDiff& a, const ClassEvolutionDiff& b) {
        const bool au = (a.kind == DiffChangeKind::Unchanged);
        const bool bu = (b.kind == DiffChangeKind::Unchanged);
        if (au != bu) return au < bu;
        return a.class_name < b.class_name;
    });

    // -------------------------------------------------------------------------
    // 2. Function Implementation & Behavioral Evolution
    // -------------------------------------------------------------------------
    const auto old_fn_map = build_semantic_function_map(baseline);
    const auto new_fn_map = build_semantic_function_map(updated);

    for (const auto& [sem_id, nfn] : new_fn_map) {
        auto oit = old_fn_map.find(sem_id);
        if (oit == old_fn_map.end()) {
            ++rep.functions_added;
            FunctionEvolutionDiff fd;
            fd.kind = DiffChangeKind::Added;
            fd.semantic_id = sem_id;
            fd.new_rva = nfn->rva;
            fd.new_insn_count = nfn->instruction_count;
            fd.new_behavior = format_function_behavior(nfn->behavior);
            fd.evidence_notes.push_back("New routine @ RVA " + format_rva_hex(nfn->rva) +
                                        " (" + std::to_string(nfn->instruction_count) + " insns)");
            rep.function_diffs.push_back(std::move(fd));
            continue;
        }

        const auto* ofn = oit->second;
        const int32_t insn_delta = static_cast<int32_t>(nfn->instruction_count) - static_cast<int32_t>(ofn->instruction_count);
        const int32_t callee_delta = static_cast<int32_t>(nfn->callee_rvas.size()) - static_cast<int32_t>(ofn->callee_rvas.size());
        const std::string obeh = format_function_behavior(ofn->behavior);
        const std::string nbeh = format_function_behavior(nfn->behavior);

        const auto old_strs = collect_fn_strings(baseline, *ofn);
        const auto new_strs = collect_fn_strings(updated, *nfn);
        std::vector<std::string> added_strs;
        for (const auto& ns : new_strs) {
            if (!old_strs.contains(ns)) added_strs.push_back(ns);
        }

        if (insn_delta != 0 || callee_delta != 0 || obeh != nbeh || !added_strs.empty()) {
            ++rep.functions_modified;
            FunctionEvolutionDiff fd;
            fd.kind = DiffChangeKind::Modified;
            fd.semantic_id = sem_id;
            fd.old_rva = ofn->rva;
            fd.new_rva = nfn->rva;
            fd.old_insn_count = ofn->instruction_count;
            fd.new_insn_count = nfn->instruction_count;
            fd.old_behavior = obeh;
            fd.new_behavior = nbeh;
            fd.callee_delta = callee_delta;

            if (insn_delta != 0) {
                fd.evidence_notes.push_back(
                    "Instructions " + std::string(insn_delta > 0 ? "+" : "") + std::to_string(insn_delta) +
                    " (" + std::to_string(ofn->instruction_count) + " @ " + format_rva_hex(ofn->rva) +
                    " -> " + std::to_string(nfn->instruction_count) + " @ " + format_rva_hex(nfn->rva) + ")");
            }
            if (callee_delta != 0) {
                fd.evidence_notes.push_back(
                    std::string(callee_delta > 0 ? "+" : "") + std::to_string(callee_delta) +
                    " internal callee dependency delta");
            }
            if (obeh != nbeh) {
                fd.evidence_notes.push_back("Behavioral role shifted: " + obeh + " -> " + nbeh);
            }
            for (const auto& as : added_strs) {
                fd.evidence_notes.push_back("New string reference: \"" + as + "\"");
            }
            rep.function_diffs.push_back(std::move(fd));
        }
    }

    for (const auto& [sem_id, ofn] : old_fn_map) {
        if (!new_fn_map.contains(sem_id)) {
            ++rep.functions_removed;
            FunctionEvolutionDiff fd;
            fd.kind = DiffChangeKind::Removed;
            fd.semantic_id = sem_id;
            fd.old_rva = ofn->rva;
            fd.old_insn_count = ofn->instruction_count;
            fd.old_behavior = format_function_behavior(ofn->behavior);
            fd.evidence_notes.push_back("Removed routine formerly @ RVA " + format_rva_hex(ofn->rva));
            rep.function_diffs.push_back(std::move(fd));
        }
    }

    // -------------------------------------------------------------------------
    // 3. Security Surface Deltas (Mitigations, IOCTLs & Capabilities)
    // -------------------------------------------------------------------------
    std::map<std::string, std::string> old_mits;
    for (const auto& m : baseline.model.security.mitigations) old_mits[m.name] = m.status;
    for (const auto& m : updated.model.security.mitigations) {
        auto it = old_mits.find(m.name);
        if (it != old_mits.end() && it->second != m.status) {
            rep.security_deltas.mitigation_changes.push_back(
                m.name + ": " + it->second + " -> " + m.status);
        }
    }

    std::set<uint32_t> old_ioctls;
    std::set<uint32_t> new_ioctls;
    for (const auto& io : baseline.model.security.driver.ioctls) old_ioctls.insert(io.ioctl_code);
    for (const auto& io : updated.model.security.driver.ioctls) {
        new_ioctls.insert(io.ioctl_code);
        if (!old_ioctls.contains(io.ioctl_code)) {
            rep.security_deltas.ioctl_changes.push_back(
                "+ Added IOCTL " + format_rva_hex(io.ioctl_code) + " (" + io.transfer_method +
                ") @ RVA " + format_rva_hex(io.handler_func_rva));
        }
    }
    for (const auto& io : baseline.model.security.driver.ioctls) {
        if (!new_ioctls.contains(io.ioctl_code)) {
            rep.security_deltas.ioctl_changes.push_back(
                "- Removed IOCTL " + format_rva_hex(io.ioctl_code) + " (" + io.transfer_method + ")");
        }
    }

    std::set<std::string> old_caps;
    std::set<std::string> new_caps;
    for (const auto& c : baseline.model.security.capabilities) old_caps.insert(c.category + ": " + c.capability);
    for (const auto& c : updated.model.security.capabilities) {
        const std::string key = c.category + ": " + c.capability;
        new_caps.insert(key);
        if (!old_caps.contains(key)) {
            rep.security_deltas.capability_changes.push_back(
                "+ New capability: [" + c.category + "] " + c.capability + " (" + c.evidence + ")");
        }
    }
    for (const auto& key : old_caps) {
        if (!new_caps.contains(key)) {
            rep.security_deltas.capability_changes.push_back("- Removed capability: " + key);
        }
    }

    return rep;
}

std::string BinaryEvolutionDiffer::format_markdown_report(const BinaryEvolutionReport& rep) {
    std::ostringstream oss;
    oss << "# ABI Archaeologist — Binary Evolution & ABI Drift Report\n\n";
    oss << "- **Baseline (Version A):** `" << rep.baseline_binary << "`\n";
    oss << "- **Updated (Version B):** `" << rep.updated_binary << "`\n\n";

    oss << "## 1. Executive Architecture Delta\n\n";
    oss << "| Metric | Count |\n| :--- | ---: |\n";
    oss << "| Classes Added | " << rep.classes_added << " |\n";
    oss << "| Classes Modified | " << rep.classes_modified << " |\n";
    oss << "| Classes Removed | " << rep.classes_removed << " |\n";
    oss << "| Classes Unchanged | " << rep.classes_unchanged << " |\n";
    oss << "| ABI-Breaking Class Changes | **" << rep.abi_breaking_classes << "** |\n";
    oss << "| Modified VTables | " << rep.vtables_modified << " |\n";
    oss << "| Functions Added / Modified / Removed | "
        << rep.functions_added << " / " << rep.functions_modified << " / " << rep.functions_removed << " |\n\n";

    oss << "## 2. Class & Subsystem Layout Changes\n\n";
    bool any_cls_change = false;
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged) continue;
        any_cls_change = true;
        const char* badge = cd.kind == DiffChangeKind::Added ? "[ADDED]"
                          : cd.kind == DiffChangeKind::Removed ? "[REMOVED]"
                          : (cd.is_abi_breaking ? "[MODIFIED — ABI BREAKING]" : "[MODIFIED]");
        oss << "### " << badge << " `" << cd.class_name << "`\n";
        if (cd.kind == DiffChangeKind::Added) {
            oss << "- New `sizeof`: `" << format_rva_hex(cd.new_sizeof) << "` | VTable slots: `" << cd.new_vtable_slots << "`\n";
        } else if (cd.kind == DiffChangeKind::Removed) {
            oss << "- Former `sizeof`: `" << format_rva_hex(cd.old_sizeof) << "` | VTable slots: `" << cd.old_vtable_slots << "`\n";
        } else {
            oss << "- `sizeof`: `" << format_rva_hex(cd.old_sizeof) << "` -> `" << format_rva_hex(cd.new_sizeof)
                << "` | VTable slots: `" << cd.old_vtable_slots << "` -> `" << cd.new_vtable_slots << "`\n";
            for (const auto& br : cd.breaking_reasons) oss << "- **ABI Break:** " << br << "\n";
            for (const auto& fd : cd.field_deltas) oss << "- " << fd.summary << "\n";
            for (const auto& rd : cd.relation_deltas) oss << "- " << rd << "\n";
        }
        oss << "\n";
    }
    if (!any_cls_change) oss << "_No application class or layout changes detected._\n\n";

    oss << "## 3. Function Implementation & Dependency Evolution\n\n";
    if (rep.function_diffs.empty()) {
        oss << "_No matched function implementation changes detected._\n\n";
    } else {
        for (const auto& fd : rep.function_diffs) {
            const char* tag = fd.kind == DiffChangeKind::Added ? "[NEW]"
                            : fd.kind == DiffChangeKind::Removed ? "[REMOVED]"
                            : "[CHANGED]";
            oss << "- **" << tag << " `" << fd.semantic_id << "`**";
            if (fd.old_rva && fd.new_rva) {
                oss << " (`" << format_rva_hex(fd.old_rva) << "` -> `" << format_rva_hex(fd.new_rva) << "`)";
            } else if (fd.new_rva) {
                oss << " (`" << format_rva_hex(fd.new_rva) << "`)";
            }
            oss << "\n";
            for (const auto& en : fd.evidence_notes) {
                oss << "  - " << en << "\n";
            }
        }
        oss << "\n";
    }

    oss << "## 4. Security Surface Deltas\n\n";
    if (rep.security_deltas.mitigation_changes.empty() &&
        rep.security_deltas.ioctl_changes.empty() &&
        rep.security_deltas.capability_changes.empty()) {
        oss << "_No security mitigation, IOCTL, or capability deltas detected._\n";
    } else {
        for (const auto& m : rep.security_deltas.mitigation_changes) oss << "- **Mitigation:** " << m << "\n";
        for (const auto& i : rep.security_deltas.ioctl_changes)      oss << "- **IOCTL:** " << i << "\n";
        for (const auto& c : rep.security_deltas.capability_changes) oss << "- " << c << "\n";
    }

    return oss.str();
}

std::string BinaryEvolutionDiffer::to_json_string(const BinaryEvolutionReport& rep) {
    nlohmann::json j;
    j["schema"] = "abi_archaeologist_evolution_v1";
    j["baseline_binary"] = rep.baseline_binary;
    j["updated_binary"] = rep.updated_binary;
    j["summary"] = {
        {"classes_added", rep.classes_added},
        {"classes_modified", rep.classes_modified},
        {"classes_removed", rep.classes_removed},
        {"classes_unchanged", rep.classes_unchanged},
        {"abi_breaking_classes", rep.abi_breaking_classes},
        {"vtables_modified", rep.vtables_modified},
        {"functions_added", rep.functions_added},
        {"functions_modified", rep.functions_modified},
        {"functions_removed", rep.functions_removed}
    };

    nlohmann::json c_arr = nlohmann::json::array();
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged) continue;
        nlohmann::json f_arr = nlohmann::json::array();
        for (const auto& fd : cd.field_deltas) f_arr.push_back(fd.summary);
        c_arr.push_back({
            {"class_name", cd.class_name},
            {"change", cd.kind == DiffChangeKind::Added ? "added" : (cd.kind == DiffChangeKind::Removed ? "removed" : "modified")},
            {"old_sizeof", cd.old_sizeof},
            {"new_sizeof", cd.new_sizeof},
            {"old_vtable_slots", cd.old_vtable_slots},
            {"new_vtable_slots", cd.new_vtable_slots},
            {"abi_breaking", cd.is_abi_breaking},
            {"breaking_reasons", cd.breaking_reasons},
            {"field_deltas", f_arr},
            {"relation_deltas", cd.relation_deltas}
        });
    }
    j["class_diffs"] = std::move(c_arr);

    nlohmann::json fn_arr = nlohmann::json::array();
    for (const auto& fd : rep.function_diffs) {
        fn_arr.push_back({
            {"semantic_id", fd.semantic_id},
            {"change", fd.kind == DiffChangeKind::Added ? "added" : (fd.kind == DiffChangeKind::Removed ? "removed" : "modified")},
            {"old_rva", format_rva_hex(fd.old_rva)},
            {"new_rva", format_rva_hex(fd.new_rva)},
            {"old_insn_count", fd.old_insn_count},
            {"new_insn_count", fd.new_insn_count},
            {"old_behavior", fd.old_behavior},
            {"new_behavior", fd.new_behavior},
            {"callee_delta", fd.callee_delta},
            {"evidence", fd.evidence_notes}
        });
    }
    j["function_diffs"] = std::move(fn_arr);

    j["security_deltas"] = {
        {"mitigation_changes", rep.security_deltas.mitigation_changes},
        {"ioctl_changes", rep.security_deltas.ioctl_changes},
        {"capability_changes", rep.security_deltas.capability_changes}
    };

    return j.dump(2);
}

bool BinaryEvolutionDiffer::write_reports(
    const BinaryEvolutionReport& rep,
    const std::filesystem::path& out_dir,
    std::string* err) {
    std::error_code ec;
    std::filesystem::create_directories(out_dir, ec);
    if (ec) {
        if (err) *err = "Failed creating diff output directory: " + ec.message();
        return false;
    }
    {
        std::ofstream md(out_dir / "evolution_report.md", std::ios::binary);
        if (!md) {
            if (err) *err = "Failed writing evolution_report.md";
            return false;
        }
        md << format_markdown_report(rep);
    }
    {
        std::ofstream jf(out_dir / "evolution_diff.json", std::ios::binary);
        if (!jf) {
            if (err) *err = "Failed writing evolution_diff.json";
            return false;
        }
        jf << to_json_string(rep);
    }
    return true;
}

} // namespace archaeologist

#include "archaeologist/binary_evolution_differ.hpp"
#include "archaeologist/cfg_analyzer.hpp"
#include "archaeologist/project_exporter.hpp"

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

std::vector<std::string> split_header_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream iss(text);
    std::string ln;
    while (std::getline(iss, ln)) {
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
        // Omit file-specific top banner lines ("// Binary: ...") so diff highlights true ABI & layout drift
        if (ln.starts_with("// ") && (ln.find("Reconstructed by ABI Archaeologist") != std::string::npos ||
                                      ln.find("Binary: ") != std::string::npos)) {
            continue;
        }
        lines.push_back(std::move(ln));
    }
    return lines;
}

std::vector<HeaderDiffLine> compute_lcs_header_diff(const std::string& old_hdr, const std::string& new_hdr) {
    const auto a = split_header_lines(old_hdr);
    const auto b = split_header_lines(new_hdr);
    const size_t n = a.size();
    const size_t m = b.size();

    std::vector<HeaderDiffLine> out;
    if (n == 0 && m == 0) return out;
    if (n * m > 160000) {
        // Fallback linear emission for unusually massive headers
        for (size_t i = 0; i < n; ++i) out.push_back(HeaderDiffLine{'-', static_cast<uint32_t>(i + 1), 0, a[i]});
        for (size_t j = 0; j < m; ++j) out.push_back(HeaderDiffLine{'+', 0, static_cast<uint32_t>(j + 1), b[j]});
        return out;
    }

    std::vector<uint32_t> dp((n + 1) * (m + 1), 0);
    auto at = [&](size_t i, size_t j) -> uint32_t& { return dp[i * (m + 1) + j]; };

    for (size_t i = n; i > 0; --i) {
        for (size_t j = m; j > 0; --j) {
            if (a[i - 1] == b[j - 1]) {
                at(i - 1, j - 1) = at(i, j) + 1;
            } else {
                at(i - 1, j - 1) = std::max(at(i, j - 1), at(i - 1, j));
            }
        }
    }

    size_t i = 0, j = 0;
    while (i < n && j < m) {
        if (a[i] == b[j]) {
            out.push_back(HeaderDiffLine{' ', static_cast<uint32_t>(i + 1), static_cast<uint32_t>(j + 1), a[i]});
            ++i;
            ++j;
        } else if (at(i + 1, j) >= at(i, j + 1)) {
            out.push_back(HeaderDiffLine{'-', static_cast<uint32_t>(i + 1), 0, a[i]});
            ++i;
        } else {
            out.push_back(HeaderDiffLine{'+', 0, static_cast<uint32_t>(j + 1), b[j]});
            ++j;
        }
    }
    while (i < n) {
        out.push_back(HeaderDiffLine{'-', static_cast<uint32_t>(i + 1), 0, a[i]});
        ++i;
    }
    while (j < m) {
        out.push_back(HeaderDiffLine{'+', 0, static_cast<uint32_t>(j + 1), b[j]});
        ++j;
    }
    return out;
}

std::set<std::string> collect_class_outgoing_relations(
    const AnalysisSession& s,
    const std::string& class_key,
    const std::unordered_map<std::string, std::string>& canonical_name_by_key) {
    std::set<std::string> rels;
    for (const auto& r : s.model.class_relations) {
        if (r.from_class_key != class_key) continue;
        std::string dst_name;
        if (auto cit = canonical_name_by_key.find(r.to_class_key); cit != canonical_name_by_key.end()) {
            dst_name = cit->second;
        } else if (const auto* dst = s.model.find_class(r.to_class_key)) {
            dst_name = s.effective_qualified_name(*dst);
        } else {
            dst_name = r.to_class_key;
        }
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

std::map<std::string, const AnalyzedFunction*> build_semantic_function_map(
    const AnalysisSession& s,
    const std::unordered_map<std::string, std::string>& canonical_class_id_by_key) {
    std::map<std::string, const AnalyzedFunction*> out;

    for (const auto& cls : s.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;
        std::string cname = s.effective_qualified_name(cls);
        if (auto it = canonical_class_id_by_key.find(cls.key); it != canonical_class_id_by_key.end()) {
            cname = it->second;
        }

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
    // 1A. Pair RTTI / Symbol-Named Application Classes + Bipartite CFG Pairing for /GR- Classes
    // -------------------------------------------------------------------------
    std::map<std::string, const ReconstructedClass*> base_by_name;
    std::vector<const ReconstructedClass*> base_nortti_pool;
    std::vector<const ReconstructedClass*> upd_nortti_pool;

    for (const auto& cls : baseline.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string qname = baseline.effective_qualified_name(cls);
        if (cls.has_rtti || !qname.starts_with("AnonClass_")) {
            base_by_name[qname] = &cls;
        } else {
            base_nortti_pool.push_back(&cls);
        }
    }

    for (const auto& cls : updated.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string qname = updated.effective_qualified_name(cls);
        if (!cls.has_rtti && qname.starts_with("AnonClass_")) {
            upd_nortti_pool.push_back(&cls);
        }
    }

    // Greedy best-first bipartite CFG + VTable + Layout matching across `/GR-` anonymous classes
    struct CandidatePair {
        size_t base_idx = 0;
        size_t upd_idx = 0;
        double similarity = 0.0;
    };
    std::vector<CandidatePair> candidates;
    for (size_t bi = 0; bi < base_nortti_pool.size(); ++bi) {
        for (size_t ui = 0; ui < upd_nortti_pool.size(); ++ui) {
            const double sim = CFGAnalyzer::compute_nortti_class_similarity(
                baseline, *base_nortti_pool[bi], updated, *upd_nortti_pool[ui]);
            if (sim >= 0.62) {
                candidates.push_back(CandidatePair{bi, ui, sim});
            }
        }
    }
    std::sort(candidates.begin(), candidates.end(), [](const CandidatePair& a, const CandidatePair& b) {
        return a.similarity > b.similarity;
    });

    std::unordered_set<size_t> used_base_nortti;
    std::unordered_set<size_t> used_upd_nortti;
    std::unordered_map<std::string, std::pair<const ReconstructedClass*, double>> nortti_match_for_upd_key;
    std::unordered_map<std::string, std::string> canonical_base_name;
    std::unordered_map<std::string, std::string> canonical_upd_name;

    for (const auto& cp : candidates) {
        if (used_base_nortti.contains(cp.base_idx) || used_upd_nortti.contains(cp.upd_idx)) continue;
        used_base_nortti.insert(cp.base_idx);
        used_upd_nortti.insert(cp.upd_idx);
        const auto* bcls = base_nortti_pool[cp.base_idx];
        const auto* ucls = upd_nortti_pool[cp.upd_idx];
        nortti_match_for_upd_key[ucls->key] = {bcls, cp.similarity};
        const std::string shared_label = baseline.effective_qualified_name(*bcls);
        canonical_base_name[bcls->key] = shared_label;
        canonical_upd_name[ucls->key] = shared_label;
        ++rep.nortti_cfg_matched_classes;
    }

    ExportOptions hdr_opts;
    hdr_opts.emit_abi_comments = false;
    hdr_opts.emit_static_asserts = true;
    hdr_opts.emit_layout_padding = true;

    // -------------------------------------------------------------------------
    // 1B. Diff Matched, Added, and Removed Classes + Migration Advisories & Header Diffs
    // -------------------------------------------------------------------------
    std::unordered_set<std::string> matched_base_keys;

    for (const auto& new_cls : updated.model.classes) {
        if (new_cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string new_qname = updated.effective_qualified_name(new_cls);

        const ReconstructedClass* old_cls = nullptr;
        std::string match_method = "Exact RTTI / Symbol";
        double match_sim = 1.0;

        if (auto it = base_by_name.find(new_qname); it != base_by_name.end()) {
            old_cls = it->second;
        } else if (auto nit = nortti_match_for_upd_key.find(new_cls.key); nit != nortti_match_for_upd_key.end()) {
            old_cls = nit->second.first;
            match_sim = nit->second.second;
            char sim_buf[64];
            std::snprintf(sim_buf, sizeof(sim_buf), "CFG + VTable Structural Match (%d%%)",
                          static_cast<int>(match_sim * 100.0 + 0.5));
            match_method = sim_buf;
        }

        if (!old_cls) {
            ++rep.classes_added;
            ClassEvolutionDiff cd;
            cd.kind = DiffChangeKind::Added;
            cd.class_name = new_qname;
            cd.new_class_name = new_qname;
            cd.new_key = new_cls.key;
            cd.new_sizeof = updated.effective_size(new_cls);
            cd.new_vtable_slots = primary_vtable_slot_count(updated, new_cls);
            cd.new_confidence = new_cls.overall_confidence;
            cd.new_header_code = ProjectExporter::generate_header_for_class(updated, new_cls, hdr_opts);
            cd.header_diff_lines = compute_lcs_header_diff("", cd.new_header_code);
            rep.class_diffs.push_back(std::move(cd));
            continue;
        }

        matched_base_keys.insert(old_cls->key);
        const std::string old_qname = baseline.effective_qualified_name(*old_cls);

        ClassEvolutionDiff cd;
        cd.old_class_name = old_qname;
        cd.new_class_name = new_qname;
        cd.class_name = (old_qname == new_qname) ? new_qname : (old_qname + " -> " + new_qname);
        cd.old_key = old_cls->key;
        cd.new_key = new_cls.key;
        cd.match_method = match_method;
        cd.match_similarity = match_sim;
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

            if (cd.new_sizeof > cd.old_sizeof && cd.old_sizeof > 0) {
                const uint32_t delta = cd.new_sizeof - cd.old_sizeof;
                cd.migration_advisories.push_back(
                    "Allocation Impact: External callers/mods allocating " + format_rva_hex(cd.old_sizeof) +
                    " bytes under-allocate by +" + std::to_string(delta) + " bytes; update SDK sizeof & derived subobject offsets.");
            } else if (cd.new_sizeof < cd.old_sizeof && cd.new_sizeof > 0) {
                cd.migration_advisories.push_back(
                    "Layout Shrinkage: Object shrank from " + format_rva_hex(cd.old_sizeof) + " to " +
                    format_rva_hex(cd.new_sizeof) + "; field reads >= +" + format_rva_hex(cd.new_sizeof) + " are out-of-bounds.");
            }
        }
        if (cd.old_vtable_slots != cd.new_vtable_slots) {
            cd.is_abi_breaking = true;
            ++rep.vtables_modified;
            cd.breaking_reasons.push_back(
                "Primary VTable slot count changed: " + std::to_string(cd.old_vtable_slots) +
                " -> " + std::to_string(cd.new_vtable_slots));
            cd.migration_advisories.push_back(
                "VTable Dispatch Impact: Primary virtual table changed (" + std::to_string(cd.old_vtable_slots) +
                " -> " + std::to_string(cd.new_vtable_slots) +
                " slots); audit derived class overrides and fixed-index virtual hooks >= slot #" +
                std::to_string(std::min(cd.old_vtable_slots, cd.new_vtable_slots)) + ".");
        }

        // Compare member fields by byte offset & detect shifted member offsets
        std::map<uint32_t, const MemberField*> old_fields;
        std::map<uint32_t, const MemberField*> new_fields;
        for (const auto& f : old_cls->fields) old_fields[f.offset] = &f;
        for (const auto& f : new_cls.fields)  new_fields[f.offset] = &f;

        std::vector<std::pair<uint32_t, std::string>> added_offset_types;
        std::vector<std::pair<uint32_t, std::string>> removed_Or_replaced_old_types;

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
                added_offset_types.emplace_back(off, new_t);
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
                    removed_Or_replaced_old_types.emplace_back(off, old_t);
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
                removed_Or_replaced_old_types.emplace_back(off, old_t);
            }
        }

        // Emit explicit offset-shift migration hints when a displaced field reappears at a higher/lower offset
        for (const auto& [old_off, old_t] : removed_Or_replaced_old_types) {
            for (const auto& [new_off, new_t] : added_offset_types) {
                if (old_t == new_t && old_off != new_off) {
                    const int32_t shift = static_cast<int32_t>(new_off) - static_cast<int32_t>(old_off);
                    cd.migration_advisories.push_back(
                        "Offset Migration: Candidate `" + old_t + "` field shifted +" +
                        format_rva_hex(old_off) + " -> +" + format_rva_hex(new_off) +
                        " (" + (shift > 0 ? "+" : "") + std::to_string(shift) + " bytes).");
                    break;
                }
            }
        }

        // Compare architectural subsystem relations
        const auto old_rels = collect_class_outgoing_relations(baseline, old_cls->key, canonical_base_name);
        const auto new_rels = collect_class_outgoing_relations(updated, new_cls.key, canonical_upd_name);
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
            cd.old_header_code = ProjectExporter::generate_header_for_class(baseline, *old_cls, hdr_opts);
            cd.new_header_code = ProjectExporter::generate_header_for_class(updated, new_cls, hdr_opts);
            cd.header_diff_lines = compute_lcs_header_diff(cd.old_header_code, cd.new_header_code);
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
        const std::string old_qname = baseline.effective_qualified_name(old_cls);
        ClassEvolutionDiff cd;
        cd.kind = DiffChangeKind::Removed;
        cd.class_name = old_qname;
        cd.old_class_name = old_qname;
        cd.old_key = old_cls.key;
        cd.old_sizeof = baseline.effective_size(old_cls);
        cd.old_vtable_slots = primary_vtable_slot_count(baseline, old_cls);
        cd.old_confidence = old_cls.overall_confidence;
        cd.is_abi_breaking = true;
        cd.breaking_reasons.push_back("Class removed from updated binary");
        cd.migration_advisories.push_back("Subsystem Removed: Remove references, pointers, and hooks targeting `" + old_qname + "`.");
        cd.old_header_code = ProjectExporter::generate_header_for_class(baseline, old_cls, hdr_opts);
        cd.header_diff_lines = compute_lcs_header_diff(cd.old_header_code, "");
        rep.class_diffs.push_back(std::move(cd));
    }

    std::sort(rep.class_diffs.begin(), rep.class_diffs.end(), [](const ClassEvolutionDiff& a, const ClassEvolutionDiff& b) {
        const bool au = (a.kind == DiffChangeKind::Unchanged);
        const bool bu = (b.kind == DiffChangeKind::Unchanged);
        if (au != bu) return au < bu;
        return a.class_name < b.class_name;
    });

    // -------------------------------------------------------------------------
    // 2. Function Implementation, CFG Complexity & Behavioral Evolution
    // -------------------------------------------------------------------------
    const auto old_fn_map = build_semantic_function_map(baseline, canonical_base_name);
    const auto new_fn_map = build_semantic_function_map(updated, canonical_upd_name);

    for (const auto& [sem_id, nfn] : new_fn_map) {
        auto oit = old_fn_map.find(sem_id);
        if (oit == old_fn_map.end()) {
            ++rep.functions_added;
            FunctionEvolutionDiff fd;
            fd.kind = DiffChangeKind::Added;
            fd.semantic_id = sem_id;
            fd.new_rva = nfn->rva;
            fd.new_insn_count = nfn->instruction_count;
            fd.new_basic_blocks = nfn->basic_block_count;
            fd.new_cyclomatic = nfn->cyclomatic_complexity;
            fd.new_behavior = format_function_behavior(nfn->behavior);
            fd.evidence_notes.push_back("New routine @ RVA " + format_rva_hex(nfn->rva) +
                                        " (" + std::to_string(nfn->instruction_count) + " insns, " +
                                        std::to_string(nfn->basic_block_count) + " BBs, CC=" +
                                        std::to_string(nfn->cyclomatic_complexity) + ")");
            rep.function_diffs.push_back(std::move(fd));
            continue;
        }

        const auto* ofn = oit->second;
        const int32_t insn_delta = static_cast<int32_t>(nfn->instruction_count) - static_cast<int32_t>(ofn->instruction_count);
        const int32_t callee_delta = static_cast<int32_t>(nfn->callee_rvas.size()) - static_cast<int32_t>(ofn->callee_rvas.size());
        const int32_t cc_delta = static_cast<int32_t>(nfn->cyclomatic_complexity) - static_cast<int32_t>(ofn->cyclomatic_complexity);
        const std::string obeh = format_function_behavior(ofn->behavior);
        const std::string nbeh = format_function_behavior(nfn->behavior);
        const double cfg_sim = CFGAnalyzer::compute_function_similarity(*ofn, *nfn);

        const auto old_strs = collect_fn_strings(baseline, *ofn);
        const auto new_strs = collect_fn_strings(updated, *nfn);
        std::vector<std::string> added_strs;
        for (const auto& ns : new_strs) {
            if (!old_strs.contains(ns)) added_strs.push_back(ns);
        }

        if (insn_delta != 0 || callee_delta != 0 || cc_delta != 0 || obeh != nbeh || !added_strs.empty()) {
            ++rep.functions_modified;
            FunctionEvolutionDiff fd;
            fd.kind = DiffChangeKind::Modified;
            fd.semantic_id = sem_id;
            fd.old_rva = ofn->rva;
            fd.new_rva = nfn->rva;
            fd.old_insn_count = ofn->instruction_count;
            fd.new_insn_count = nfn->instruction_count;
            fd.old_basic_blocks = ofn->basic_block_count;
            fd.new_basic_blocks = nfn->basic_block_count;
            fd.old_cyclomatic = ofn->cyclomatic_complexity;
            fd.new_cyclomatic = nfn->cyclomatic_complexity;
            fd.cfg_similarity = cfg_sim;
            fd.old_behavior = obeh;
            fd.new_behavior = nbeh;
            fd.callee_delta = callee_delta;

            if (insn_delta != 0 || fd.old_basic_blocks != fd.new_basic_blocks) {
                fd.evidence_notes.push_back(
                    "CFG: " + std::to_string(ofn->basic_block_count) + " -> " + std::to_string(nfn->basic_block_count) +
                    " BBs (CC " + std::to_string(ofn->cyclomatic_complexity) + " -> " +
                    std::to_string(nfn->cyclomatic_complexity) + "), Instructions " +
                    std::string(insn_delta >= 0 ? "+" : "") + std::to_string(insn_delta) +
                    " (" + std::to_string(ofn->instruction_count) + " @ " + format_rva_hex(ofn->rva) +
                    " -> " + std::to_string(nfn->instruction_count) + " @ " + format_rva_hex(nfn->rva) +
                    ", CFG similarity " + std::to_string(static_cast<int>(cfg_sim * 100.0 + 0.5)) + "%)");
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
            fd.old_basic_blocks = ofn->basic_block_count;
            fd.old_cyclomatic = ofn->cyclomatic_complexity;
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
    oss << "# ABI Archaeologist — Binary Evolution, ABI Drift & SDK Migration Report\n\n";
    oss << "- **Baseline (Version A):** `" << rep.baseline_binary << "`\n";
    oss << "- **Updated (Version B):** `" << rep.updated_binary << "`\n\n";

    oss << "## 1. Executive Architecture Delta\n\n";
    oss << "| Metric | Count |\n| :--- | ---: |\n";
    oss << "| Classes Added | " << rep.classes_added << " |\n";
    oss << "| Classes Modified | " << rep.classes_modified << " |\n";
    oss << "| Classes Removed | " << rep.classes_removed << " |\n";
    oss << "| Classes Unchanged | " << rep.classes_unchanged << " |\n";
    if (rep.nortti_cfg_matched_classes > 0) {
        oss << "| `/GR-` Classes Matched via CFG + VTable | " << rep.nortti_cfg_matched_classes << " |\n";
    }
    oss << "| ABI-Breaking Class Changes | **" << rep.abi_breaking_classes << "** |\n";
    oss << "| Modified VTables | " << rep.vtables_modified << " |\n";
    oss << "| Functions Added / Modified / Removed | "
        << rep.functions_added << " / " << rep.functions_modified << " / " << rep.functions_removed << " |\n\n";

    oss << "## 2. Class Layout Drift, SDK Migration Impact & Header Diffs\n\n";
    bool any_cls_change = false;
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged) continue;
        any_cls_change = true;
        const char* badge = cd.kind == DiffChangeKind::Added ? "[ADDED]"
                          : cd.kind == DiffChangeKind::Removed ? "[REMOVED]"
                          : (cd.is_abi_breaking ? "[MODIFIED — ABI BREAKING]" : "[MODIFIED]");
        oss << "### " << badge << " `" << cd.class_name << "`\n";
        oss << "- **Match Strategy:** " << cd.match_method << "\n";
        if (cd.kind == DiffChangeKind::Added) {
            oss << "- New `sizeof`: `" << format_rva_hex(cd.new_sizeof) << "` | VTable slots: `" << cd.new_vtable_slots << "`\n";
        } else if (cd.kind == DiffChangeKind::Removed) {
            oss << "- Former `sizeof`: `" << format_rva_hex(cd.old_sizeof) << "` | VTable slots: `" << cd.old_vtable_slots << "`\n";
        } else {
            oss << "- `sizeof`: `" << format_rva_hex(cd.old_sizeof) << "` -> `" << format_rva_hex(cd.new_sizeof)
                << "` | VTable slots: `" << cd.old_vtable_slots << "` -> `" << cd.new_vtable_slots << "`\n";
            for (const auto& br : cd.breaking_reasons) oss << "- **ABI Break:** " << br << "\n";
            for (const auto& ma : cd.migration_advisories) oss << "- **Migration Impact:** " << ma << "\n";
            for (const auto& fd : cd.field_deltas) oss << "- " << fd.summary << "\n";
            for (const auto& rd : cd.relation_deltas) oss << "- " << rd << "\n";
        }

        if (!cd.header_diff_lines.empty() && cd.kind == DiffChangeKind::Modified) {
            oss << "\n```diff\n";
            for (const auto& dl : cd.header_diff_lines) {
                oss << dl.op << " " << dl.text << "\n";
            }
            oss << "```\n";
        }
        oss << "\n";
    }
    if (!any_cls_change) oss << "_No application class or layout changes detected._\n\n";

    oss << "## 3. Function CFG & Dependency Evolution\n\n";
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
    j["schema"] = "abi_archaeologist_evolution_v2";
    j["baseline_binary"] = rep.baseline_binary;
    j["updated_binary"] = rep.updated_binary;
    j["summary"] = {
        {"classes_added", rep.classes_added},
        {"classes_modified", rep.classes_modified},
        {"classes_removed", rep.classes_removed},
        {"classes_unchanged", rep.classes_unchanged},
        {"nortti_cfg_matched_classes", rep.nortti_cfg_matched_classes},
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
            {"match_method", cd.match_method},
            {"match_similarity", cd.match_similarity},
            {"change", cd.kind == DiffChangeKind::Added ? "added" : (cd.kind == DiffChangeKind::Removed ? "removed" : "modified")},
            {"old_sizeof", cd.old_sizeof},
            {"new_sizeof", cd.new_sizeof},
            {"old_vtable_slots", cd.old_vtable_slots},
            {"new_vtable_slots", cd.new_vtable_slots},
            {"abi_breaking", cd.is_abi_breaking},
            {"breaking_reasons", cd.breaking_reasons},
            {"migration_advisories", cd.migration_advisories},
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
            {"old_basic_blocks", fd.old_basic_blocks},
            {"new_basic_blocks", fd.new_basic_blocks},
            {"old_cyclomatic", fd.old_cyclomatic},
            {"new_cyclomatic", fd.new_cyclomatic},
            {"cfg_similarity", fd.cfg_similarity},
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

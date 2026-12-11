#include "archaeologist/binary_evolution_differ.hpp"
#include "archaeologist/cfg_analyzer.hpp"
#include "archaeologist/project_exporter.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

std::string format_abi_compatibility_status(ABICompatibilityStatus status) {
    switch (status) {
        case ABICompatibilityStatus::ABICompatible: return "ABI Compatible";
        case ABICompatibilityStatus::ABIBreaking:   return "ABI Breaking";
        case ABICompatibilityStatus::Unknown:       return "Unknown (Insufficient Evidence)";
    }
    return "Unknown";
}

std::string format_match_certainty(MatchCertainty certainty) {
    switch (certainty) {
        case MatchCertainty::ExactSymbol:         return "Exact Symbol / RTTI";
        case MatchCertainty::ConfidentStructural: return "Confident Structural Match";
        case MatchCertainty::UncertainMatch:      return "Uncertain Match (Low Margin)";
        case MatchCertainty::Unmatched:           return "Unmatched";
    }
    return "Unknown";
}

std::string format_vtable_slot_diff_kind(VTableSlotDiffKind kind) {
    switch (kind) {
        case VTableSlotDiffKind::Unchanged:             return "Unchanged";
        case VTableSlotDiffKind::Added:                 return "Added";
        case VTableSlotDiffKind::Removed:               return "Removed";
        case VTableSlotDiffKind::Reordered:             return "Reordered";
        case VTableSlotDiffKind::ImplementationChanged: return "Implementation Changed";
        case VTableSlotDiffKind::ThunkChanged:          return "Adjustor Thunk Changed";
    }
    return "Unknown";
}

namespace {

const VTableInfo* find_primary_vtable(const AnalysisSession& s, const ReconstructedClass& cls) {
    for (size_t vti : cls.vtable_indices) {
        if (s.model.vtables[vti].subobject_offset == 0) {
            return &s.model.vtables[vti];
        }
    }
    return nullptr;
}

uint32_t primary_vtable_slot_count(const AnalysisSession& s, const ReconstructedClass& cls) {
    if (const auto* vt = find_primary_vtable(s, cls)) {
        return static_cast<uint32_t>(vt->methods.size());
    }
    return 0;
}

// Exact Kuhn-Munkres (Hungarian) maximum-weight bipartite matching solver.
// Input: rows x cols matrix of non-negative weights in [0.0, 1.0].
// Output: for each row i in [0, rows), returns assigned col j in [0, cols) or -1.
std::vector<int> solve_max_weight_bipartite(const std::vector<std::vector<double>>& sim_matrix) {
    const size_t rows = sim_matrix.size();
    if (rows == 0) return {};
    const size_t cols = sim_matrix[0].size();
    if (cols == 0) return std::vector<int>(rows, -1);

    const size_t n = std::max(rows, cols);
    constexpr int64_t kScale = 100000;
    constexpr int64_t kInf = (std::numeric_limits<int64_t>::max)() / 4;

    // Cost matrix (1-indexed): minimize cost = (kScale - weight)
    std::vector<std::vector<int64_t>> cost(n + 1, std::vector<int64_t>(n + 1, kScale));
    for (size_t i = 0; i < rows; ++i) {
        for (size_t j = 0; j < cols; ++j) {
            const int64_t w = static_cast<int64_t>(std::llround(std::clamp(sim_matrix[i][j], 0.0, 1.0) * kScale));
            cost[i + 1][j + 1] = kScale - w;
        }
    }

    std::vector<int64_t> u(n + 1, 0), v(n + 1, 0);
    std::vector<size_t> p(n + 1, 0), way(n + 1, 0);

    for (size_t i = 1; i <= n; ++i) {
        p[0] = i;
        size_t j0 = 0;
        std::vector<int64_t> minv(n + 1, kInf);
        std::vector<uint8_t> used(n + 1, 0);
        do {
            used[j0] = 1;
            const size_t i0 = p[j0];
            int64_t delta = kInf;
            size_t j1 = 0;
            for (size_t j = 1; j <= n; ++j) {
                if (!used[j]) {
                    const int64_t cur = cost[i0][j] - u[i0] - v[j];
                    if (cur < minv[j]) {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if (minv[j] < delta) {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            for (size_t j = 0; j <= n; ++j) {
                if (used[j]) {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
        } while (p[j0] != 0);

        do {
            const size_t j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
        } while (j0 != 0);
    }

    std::vector<int> assignment(rows, -1);
    for (size_t j = 1; j <= cols; ++j) {
        if (p[j] >= 1 && p[j] <= rows) {
            assignment[p[j] - 1] = static_cast<int>(j - 1);
        }
    }
    return assignment;
}

std::vector<std::string> split_header_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::istringstream iss(text);
    std::string ln;
    while (std::getline(iss, ln)) {
        if (!ln.empty() && ln.back() == '\r') ln.pop_back();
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
        uint32_t dtor_ord = 0;
        for (const auto& sf : cls.special_functions) {
            if (sf.kind == "Constructor") {
                if (const auto* fn = s.model.find_function(sf.rva)) {
                    const std::string id = cname + "::Constructor#" + std::to_string(ctor_ord++);
                    out.emplace(id, fn);
                }
            } else if (sf.kind == "Destructor" || sf.kind == "DeletingDestructor") {
                if (const auto* fn = s.model.find_function(sf.rva)) {
                    const std::string id = cname + "::Destructor#" + std::to_string(dtor_ord++);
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
    // 1A. Pair RTTI/Symbol-Named Classes + Global Maximum-Weight Bipartite Matching for /GR-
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

    struct StructuralMatchInfo {
        const ReconstructedClass* base_cls = nullptr;
        double similarity = 0.0;
        double ambiguity_margin = 1.0;
        MatchCertainty certainty = MatchCertainty::ConfidentStructural;
    };
    std::unordered_map<std::string, StructuralMatchInfo> nortti_match_for_upd_key;
    std::unordered_map<std::string, std::string> canonical_base_name;
    std::unordered_map<std::string, std::string> canonical_upd_name;

    if (!base_nortti_pool.empty() && !upd_nortti_pool.empty()) {
        std::vector<std::vector<double>> sim_mat(
            base_nortti_pool.size(), std::vector<double>(upd_nortti_pool.size(), 0.0));
        for (size_t bi = 0; bi < base_nortti_pool.size(); ++bi) {
            for (size_t ui = 0; ui < upd_nortti_pool.size(); ++ui) {
                sim_mat[bi][ui] = CFGAnalyzer::compute_nortti_class_similarity(
                    baseline, *base_nortti_pool[bi], updated, *upd_nortti_pool[ui]);
            }
        }

        const auto assignment = solve_max_weight_bipartite(sim_mat);
        constexpr double kMinAcceptSim = 0.58;
        constexpr double kAmbiguityMargin = 0.06;

        for (size_t bi = 0; bi < assignment.size(); ++bi) {
            const int ui_signed = assignment[bi];
            if (ui_signed < 0) continue;
            const size_t ui = static_cast<size_t>(ui_signed);
            const double best_sim = sim_mat[bi][ui];
            if (best_sim < kMinAcceptSim) continue;

            // Compute ambiguity margin against runner-up competitors in both row & column
            double runner_up = 0.0;
            for (size_t j = 0; j < upd_nortti_pool.size(); ++j) {
                if (j != ui) runner_up = std::max(runner_up, sim_mat[bi][j]);
            }
            for (size_t i = 0; i < base_nortti_pool.size(); ++i) {
                if (i != bi) runner_up = std::max(runner_up, sim_mat[i][ui]);
            }
            const double margin = std::max(0.0, best_sim - runner_up);
            const bool is_uncertain = (margin < kAmbiguityMargin);

            const auto* bcls = base_nortti_pool[bi];
            const auto* ucls = upd_nortti_pool[ui];
            StructuralMatchInfo smi;
            smi.base_cls = bcls;
            smi.similarity = best_sim;
            smi.ambiguity_margin = margin;
            smi.certainty = is_uncertain ? MatchCertainty::UncertainMatch : MatchCertainty::ConfidentStructural;
            nortti_match_for_upd_key[ucls->key] = smi;

            const std::string shared_label = baseline.effective_qualified_name(*bcls);
            canonical_base_name[bcls->key] = shared_label;
            canonical_upd_name[ucls->key] = shared_label;
            ++rep.nortti_cfg_matched_classes;
            if (is_uncertain) ++rep.uncertain_nortti_matches;
        }
    }

    ExportOptions hdr_opts;
    hdr_opts.emit_abi_comments = false;
    hdr_opts.emit_static_asserts = true;
    hdr_opts.emit_layout_padding = true;

    // -------------------------------------------------------------------------
    // 1B. Diff Matched, Added, and Removed Classes with Tri-State ABI Verdict & Per-Slot VTable Analysis
    // -------------------------------------------------------------------------
    std::unordered_set<std::string> matched_base_keys;

    for (const auto& new_cls : updated.model.classes) {
        if (new_cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string new_qname = updated.effective_qualified_name(new_cls);

        const ReconstructedClass* old_cls = nullptr;
        std::string match_method = "Exact RTTI / Symbol";
        MatchCertainty match_cert = MatchCertainty::ExactSymbol;
        double match_sim = 1.0;
        double match_margin = 1.0;

        if (auto it = base_by_name.find(new_qname); it != base_by_name.end()) {
            old_cls = it->second;
        } else if (auto nit = nortti_match_for_upd_key.find(new_cls.key); nit != nortti_match_for_upd_key.end()) {
            old_cls = nit->second.base_cls;
            match_sim = nit->second.similarity;
            match_margin = nit->second.ambiguity_margin;
            match_cert = nit->second.certainty;
            char sim_buf[96];
            std::snprintf(sim_buf, sizeof(sim_buf),
                          match_cert == MatchCertainty::UncertainMatch
                              ? "Hungarian CFG + VTable (%d%%, UNCERTAIN margin %.2f)"
                              : "Hungarian CFG + VTable (%d%%, margin %.2f)",
                          static_cast<int>(match_sim * 100.0 + 0.5),
                          match_margin);
            match_method = sim_buf;
        }

        if (!old_cls) {
            ++rep.classes_added;
            ClassEvolutionDiff cd;
            cd.kind = DiffChangeKind::Added;
            cd.class_name = new_qname;
            cd.new_class_name = new_qname;
            cd.new_key = new_cls.key;
            cd.match_certainty = MatchCertainty::Unmatched;
            cd.new_sizeof = updated.effective_size(new_cls);
            cd.new_vtable_slots = primary_vtable_slot_count(updated, new_cls);
            cd.new_confidence = new_cls.overall_confidence;
            cd.abi_status = ABICompatibilityStatus::ABICompatible;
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
        cd.match_certainty = match_cert;
        cd.match_similarity = match_sim;
        cd.match_ambiguity_margin = match_margin;
        cd.old_sizeof = baseline.effective_size(*old_cls);
        cd.new_sizeof = updated.effective_size(new_cls);
        cd.old_vtable_slots = primary_vtable_slot_count(baseline, *old_cls);
        cd.new_vtable_slots = primary_vtable_slot_count(updated, new_cls);
        cd.old_confidence = old_cls->overall_confidence;
        cd.new_confidence = new_cls.overall_confidence;

        bool has_confirmed_abi_break = false;
        bool has_unknown_layout_evidence = false;

        if (match_cert == MatchCertainty::UncertainMatch) {
            cd.compatibility_notes.push_back(
                "Ambiguous /GR- structural match (margin < 0.06 vs competing class); verify manually before applying SDK migration.");
        }

        // 1) Sizeof Comparison — NEVER classify Unknown (0) -> Known as a false ABI break!
        if (cd.old_sizeof > 0 && cd.new_sizeof > 0) {
            if (cd.old_sizeof != cd.new_sizeof) {
                has_confirmed_abi_break = true;
                cd.breaking_reasons.push_back(
                    "sizeof(" + new_qname + ") changed: " + format_rva_hex(cd.old_sizeof) +
                    " -> " + format_rva_hex(cd.new_sizeof));

                if (cd.new_sizeof > cd.old_sizeof) {
                    const uint32_t delta = cd.new_sizeof - cd.old_sizeof;
                    cd.migration_advisories.push_back(
                        "Allocation Impact: External callers/mods allocating " + format_rva_hex(cd.old_sizeof) +
                        " bytes under-allocate by +" + std::to_string(delta) + " bytes; update SDK sizeof & derived subobject offsets.");
                } else {
                    cd.migration_advisories.push_back(
                        "Layout Shrinkage: Object shrank from " + format_rva_hex(cd.old_sizeof) + " to " +
                        format_rva_hex(cd.new_sizeof) + "; field reads >= +" + format_rva_hex(cd.new_sizeof) + " are out-of-bounds.");
                }
            }
        } else if (cd.old_sizeof != cd.new_sizeof || (cd.old_sizeof == 0 && cd.new_sizeof == 0)) {
            has_unknown_layout_evidence = true;
            cd.compatibility_notes.push_back(
                "Incomplete sizeof evidence (" +
                (cd.old_sizeof > 0 ? format_rva_hex(cd.old_sizeof) : std::string("UNKNOWN")) + " -> " +
                (cd.new_sizeof > 0 ? format_rva_hex(cd.new_sizeof) : std::string("UNKNOWN")) +
                "); cannot confirm or rule out object size ABI compatibility.");
        }

        // 2) Per-Slot Primary VTable Comparison (Added, Removed, Reordered, ThunkChanged, ImplementationChanged)
        const VTableInfo* old_vt = find_primary_vtable(baseline, *old_cls);
        const VTableInfo* new_vt = find_primary_vtable(updated, new_cls);
        bool vtable_mutated = false;

        if (old_vt && new_vt) {
            const size_t old_n = old_vt->methods.size();
            const size_t new_n = new_vt->methods.size();
            const size_t common_n = std::min(old_n, new_n);

            // Precompute pairwise slot CFG similarity matrix for reorder detection
            std::vector<std::vector<double>> slot_sim(old_n, std::vector<double>(new_n, 0.0));
            for (size_t i = 0; i < old_n; ++i) {
                const auto* fna = baseline.model.find_function(old_vt->methods[i].target_rva);
                for (size_t j = 0; j < new_n; ++j) {
                    const auto* fnb = updated.model.find_function(new_vt->methods[j].target_rva);
                    if (fna && fnb) {
                        slot_sim[i][j] = CFGAnalyzer::compute_function_similarity(*fna, *fnb);
                    }
                }
            }

            bool detected_reorder = false;
            for (size_t s = 0; s < common_n; ++s) {
                const auto& om = old_vt->methods[s];
                const auto& nm = new_vt->methods[s];
                const double same_sim = slot_sim[s][s];

                VTableSlotDiff sd;
                sd.slot_index = static_cast<uint32_t>(s);
                sd.matched_new_slot = static_cast<uint32_t>(s);
                sd.old_target_rva = om.target_rva;
                sd.new_target_rva = nm.target_rva;
                sd.old_this_adjust = om.this_adjust_offset;
                sd.new_this_adjust = nm.this_adjust_offset;
                sd.cfg_similarity = same_sim;

                // Check adjustor thunk / this-pointer offset change
                if (om.is_adjustor_thunk != nm.is_adjustor_thunk || om.this_adjust_offset != nm.this_adjust_offset) {
                    sd.kind = VTableSlotDiffKind::ThunkChanged;
                    sd.summary = "vslot#" + std::to_string(s) + " adjustor thunk changed (this_adjust " +
                                 std::to_string(om.this_adjust_offset) + " -> " + std::to_string(nm.this_adjust_offset) + ")";
                    has_confirmed_abi_break = true;
                    vtable_mutated = true;
                    cd.breaking_reasons.push_back(sd.summary);
                    cd.vtable_slot_diffs.push_back(std::move(sd));
                    continue;
                }

                // Check for slot reordering: old slot s matches another slot j != s far better than slot s
                size_t best_j = s;
                double best_j_sim = same_sim;
                for (size_t j = 0; j < new_n; ++j) {
                    if (j != s && slot_sim[s][j] > best_j_sim) {
                        best_j_sim = slot_sim[s][j];
                        best_j = j;
                    }
                }
                if (best_j != s && best_j_sim >= 0.85 && best_j_sim > same_sim + 0.15) {
                    sd.kind = VTableSlotDiffKind::Reordered;
                    sd.matched_new_slot = static_cast<uint32_t>(best_j);
                    sd.cfg_similarity = best_j_sim;
                    sd.summary = "vslot#" + std::to_string(s) + " reordered -> vslot#" + std::to_string(best_j) +
                                 " (CFG match " + std::to_string(static_cast<int>(best_j_sim * 100.0 + 0.5)) +
                                 "% vs " + std::to_string(static_cast<int>(same_sim * 100.0 + 0.5)) + "% in-place)";
                    has_confirmed_abi_break = true;
                    vtable_mutated = true;
                    detected_reorder = true;
                    cd.breaking_reasons.push_back(sd.summary);
                    cd.vtable_slot_diffs.push_back(std::move(sd));
                    continue;
                }

                // Check for in-place virtual method implementation change (non-ABI-breaking)
                const auto* fna = baseline.model.find_function(om.target_rva);
                const auto* fnb = updated.model.find_function(nm.target_rva);
                const bool impl_changed =
                    (same_sim < 0.95) ||
                    (fna && fnb && (fna->basic_block_count != fnb->basic_block_count ||
                                    fna->cyclomatic_complexity != fnb->cyclomatic_complexity));
                if (impl_changed) {
                    sd.kind = VTableSlotDiffKind::ImplementationChanged;
                    sd.summary = "vslot#" + std::to_string(s) + " implementation changed (CFG similarity " +
                                 std::to_string(static_cast<int>(same_sim * 100.0 + 0.5)) + "%)";
                    cd.vtable_slot_diffs.push_back(std::move(sd));
                }
            }

            if (new_n > old_n) {
                has_confirmed_abi_break = true;
                vtable_mutated = true;
                for (size_t s = old_n; s < new_n; ++s) {
                    VTableSlotDiff sd;
                    sd.slot_index = static_cast<uint32_t>(s);
                    sd.matched_new_slot = static_cast<uint32_t>(s);
                    sd.kind = VTableSlotDiffKind::Added;
                    sd.new_target_rva = new_vt->methods[s].target_rva;
                    sd.summary = "vslot#" + std::to_string(s) + " added @ " + format_rva_hex(sd.new_target_rva);
                    cd.vtable_slot_diffs.push_back(std::move(sd));
                }
            } else if (old_n > new_n) {
                has_confirmed_abi_break = true;
                vtable_mutated = true;
                for (size_t s = new_n; s < old_n; ++s) {
                    VTableSlotDiff sd;
                    sd.slot_index = static_cast<uint32_t>(s);
                    sd.kind = VTableSlotDiffKind::Removed;
                    sd.old_target_rva = old_vt->methods[s].target_rva;
                    sd.summary = "vslot#" + std::to_string(s) + " removed (formerly @ " + format_rva_hex(sd.old_target_rva) + ")";
                    cd.vtable_slot_diffs.push_back(std::move(sd));
                }
            }

            if (old_n != new_n) {
                cd.breaking_reasons.push_back(
                    "Primary VTable slot count changed: " + std::to_string(old_n) +
                    " -> " + std::to_string(new_n));
                cd.migration_advisories.push_back(
                    "VTable Dispatch Impact: Primary virtual table changed (" + std::to_string(old_n) +
                    " -> " + std::to_string(new_n) +
                    " slots); audit derived class overrides and fixed-index virtual hooks >= slot #" +
                    std::to_string(common_n) + ".");
            }
            if (detected_reorder) {
                cd.migration_advisories.push_back(
                    "VTable Reorder Impact: Virtual method slots shifted indices without changing slot count; fixed-index virtual calls/hooks will invoke the wrong method.");
            }
        } else if (cd.old_vtable_slots != cd.new_vtable_slots) {
            has_confirmed_abi_break = true;
            vtable_mutated = true;
            cd.breaking_reasons.push_back(
                "Primary VTable presence/slot count changed: " + std::to_string(cd.old_vtable_slots) +
                " -> " + std::to_string(cd.new_vtable_slots));
        }

        if (vtable_mutated) {
            ++rep.vtables_modified;
        }

        // 3) Compare member fields by byte offset & detect shifted member offsets
        std::map<uint32_t, const MemberField*> old_fields;
        std::map<uint32_t, const MemberField*> new_fields;
        for (const auto& f : old_cls->fields) old_fields[f.offset] = &f;
        for (const auto& f : new_cls.fields)  new_fields[f.offset] = &f;

        std::vector<std::pair<uint32_t, std::string>> added_offset_types;
        std::vector<std::pair<uint32_t, std::string>> removed_or_replaced_old_types;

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
                    has_confirmed_abi_break = true;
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
                    if (oit->second->size != nf->size) has_confirmed_abi_break = true;
                    cd.field_deltas.push_back(std::move(fd));
                    removed_or_replaced_old_types.emplace_back(off, old_t);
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
                has_confirmed_abi_break = true;
                cd.field_deltas.push_back(std::move(fd));
                removed_or_replaced_old_types.emplace_back(off, old_t);
            }
        }

        for (const auto& [old_off, old_t] : removed_or_replaced_old_types) {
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

        // 4) Compare architectural subsystem relations
        const auto old_rels = collect_class_outgoing_relations(baseline, old_cls->key, canonical_base_name);
        const auto new_rels = collect_class_outgoing_relations(updated, new_cls.key, canonical_upd_name);
        for (const auto& nr : new_rels) {
            if (!old_rels.contains(nr)) cd.relation_deltas.push_back("+ Gained relationship: " + nr);
        }
        for (const auto& orl : old_rels) {
            if (!new_rels.contains(orl)) cd.relation_deltas.push_back("- Dropped relationship: " + orl);
        }

        // 5) Assign Tri-State ABI Verdict
        if (has_confirmed_abi_break) {
            cd.abi_status = ABICompatibilityStatus::ABIBreaking;
            cd.is_abi_breaking = true;
            ++rep.abi_breaking_classes;
        } else if (has_unknown_layout_evidence) {
            cd.abi_status = ABICompatibilityStatus::Unknown;
            cd.is_abi_breaking = false;
            ++rep.abi_unknown_classes;
        } else {
            cd.abi_status = ABICompatibilityStatus::ABICompatible;
            cd.is_abi_breaking = false;
        }

        const bool modified = cd.is_abi_breaking || !cd.field_deltas.empty() || !cd.relation_deltas.empty() ||
                              !cd.vtable_slot_diffs.empty();
        if (modified) {
            cd.kind = DiffChangeKind::Modified;
            ++rep.classes_modified;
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
        cd.match_certainty = MatchCertainty::Unmatched;
        cd.old_sizeof = baseline.effective_size(old_cls);
        cd.old_vtable_slots = primary_vtable_slot_count(baseline, old_cls);
        cd.old_confidence = old_cls.overall_confidence;
        cd.abi_status = ABICompatibilityStatus::ABIBreaking;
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

    // -------------------------------------------------------------------------
    // 4. Binary Compatibility Intelligence Score & Verdict (0 - 100%)
    // -------------------------------------------------------------------------
    const uint32_t baseline_surface = rep.classes_modified + rep.classes_unchanged + rep.classes_removed;
    if (baseline_surface == 0) {
        rep.compatibility_score = 100.0;
        rep.compatibility_verdict = "No Baseline Classes to Compare";
    } else {
        const double break_ratio = static_cast<double>(rep.abi_breaking_classes) / static_cast<double>(baseline_surface);
        const double vtable_penalty = std::min(25.0, static_cast<double>(rep.vtables_modified) * 6.0);
        const double unknown_penalty = std::min(15.0, static_cast<double>(rep.abi_unknown_classes) * 2.5);
        rep.compatibility_score = std::clamp(100.0 - (break_ratio * 75.0) - vtable_penalty - unknown_penalty, 0.0, 100.0);

        if (rep.abi_breaking_classes == 0 && rep.abi_unknown_classes == 0) {
            rep.compatibility_verdict = "ABI Compatible (Drop-In Safe)";
        } else if (rep.abi_breaking_classes == 0 && rep.abi_unknown_classes > 0) {
            rep.compatibility_verdict = "Unverified / Partial Evidence (No Confirmed Breaks)";
        } else if (rep.compatibility_score >= 70.0) {
            rep.compatibility_verdict = "Minor ABI Migration Required";
        } else {
            rep.compatibility_verdict = "Breaking ABI Changes Detected (SDK Rebuild Required)";
        }
    }

    return rep;
}

std::string BinaryEvolutionDiffer::format_markdown_report(const BinaryEvolutionReport& rep) {
    std::ostringstream oss;
    oss << "# ABI Archaeologist — Binary Compatibility & Evolution Intelligence Report\n\n";
    oss << "- **Baseline (Version A):** `" << rep.baseline_binary << "`\n";
    oss << "- **Updated (Version B):** `" << rep.updated_binary << "`\n";
    char score_buf[64];
    std::snprintf(score_buf, sizeof(score_buf), "%.1f / 100.0", rep.compatibility_score);
    oss << "- **Binary Compatibility Score:** **`" << score_buf << "`** — *" << rep.compatibility_verdict << "*\n\n";

    oss << "## 1. Executive Architecture Delta\n\n";
    oss << "| Metric | Count |\n| :--- | ---: |\n";
    oss << "| Classes Added | " << rep.classes_added << " |\n";
    oss << "| Classes Modified | " << rep.classes_modified << " |\n";
    oss << "| Classes Removed | " << rep.classes_removed << " |\n";
    oss << "| Classes Unchanged | " << rep.classes_unchanged << " |\n";
    if (rep.nortti_cfg_matched_classes > 0) {
        oss << "| `/GR-` Classes Matched (Hungarian CFG + VTable) | " << rep.nortti_cfg_matched_classes
            << " (" << rep.uncertain_nortti_matches << " uncertain) |\n";
    }
    oss << "| Confirmed ABI-Breaking Classes | **" << rep.abi_breaking_classes << "** |\n";
    oss << "| Unknown-Verdict Classes (Insufficient Layout Evidence) | " << rep.abi_unknown_classes << " |\n";
    oss << "| Modified VTables | " << rep.vtables_modified << " |\n";
    oss << "| Functions Added / Modified / Removed | "
        << rep.functions_added << " / " << rep.functions_modified << " / " << rep.functions_removed << " |\n\n";

    oss << "## 2. Class Layout Drift, VTable Slot Analysis, SDK Migration Impact & Header Diffs\n\n";
    bool any_cls_change = false;
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged && cd.abi_status != ABICompatibilityStatus::Unknown) continue;
        any_cls_change = true;
        const char* badge = cd.kind == DiffChangeKind::Added ? "[ADDED]"
                          : cd.kind == DiffChangeKind::Removed ? "[REMOVED]"
                          : (cd.abi_status == ABICompatibilityStatus::ABIBreaking ? "[MODIFIED — ABI BREAKING]"
                             : (cd.abi_status == ABICompatibilityStatus::Unknown ? "[UNKNOWN ABI STATUS]" : "[MODIFIED — ABI COMPATIBLE]"));
        oss << "### " << badge << " `" << cd.class_name << "`\n";
        oss << "- **Match Strategy:** " << cd.match_method << " (`" << format_match_certainty(cd.match_certainty) << "`)\n";
        oss << "- **ABI Verdict:** **" << format_abi_compatibility_status(cd.abi_status) << "**\n";
        if (cd.kind == DiffChangeKind::Added) {
            oss << "- New `sizeof`: `" << format_rva_hex(cd.new_sizeof) << "` | VTable slots: `" << cd.new_vtable_slots << "`\n";
        } else if (cd.kind == DiffChangeKind::Removed) {
            oss << "- Former `sizeof`: `" << format_rva_hex(cd.old_sizeof) << "` | VTable slots: `" << cd.old_vtable_slots << "`\n";
        } else {
            oss << "- `sizeof`: `" << (cd.old_sizeof ? format_rva_hex(cd.old_sizeof) : std::string("UNKNOWN"))
                << "` -> `" << (cd.new_sizeof ? format_rva_hex(cd.new_sizeof) : std::string("UNKNOWN"))
                << "` | VTable slots: `" << cd.old_vtable_slots << "` -> `" << cd.new_vtable_slots << "`\n";
            for (const auto& br : cd.breaking_reasons) oss << "- **ABI Break:** " << br << "\n";
            for (const auto& cn : cd.compatibility_notes) oss << "- **Evidence Note:** " << cn << "\n";
            for (const auto& ma : cd.migration_advisories) oss << "- **Migration Impact:** " << ma << "\n";
            for (const auto& vs : cd.vtable_slot_diffs) {
                oss << "- **VTable [" << format_vtable_slot_diff_kind(vs.kind) << "]:** " << vs.summary << "\n";
            }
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
    j["schema"] = "abi_archaeologist_evolution_v3";
    j["baseline_binary"] = rep.baseline_binary;
    j["updated_binary"] = rep.updated_binary;
    j["compatibility_score"] = rep.compatibility_score;
    j["compatibility_verdict"] = rep.compatibility_verdict;
    j["summary"] = {
        {"classes_added", rep.classes_added},
        {"classes_modified", rep.classes_modified},
        {"classes_removed", rep.classes_removed},
        {"classes_unchanged", rep.classes_unchanged},
        {"nortti_cfg_matched_classes", rep.nortti_cfg_matched_classes},
        {"uncertain_nortti_matches", rep.uncertain_nortti_matches},
        {"abi_breaking_classes", rep.abi_breaking_classes},
        {"abi_unknown_classes", rep.abi_unknown_classes},
        {"vtables_modified", rep.vtables_modified},
        {"functions_added", rep.functions_added},
        {"functions_modified", rep.functions_modified},
        {"functions_removed", rep.functions_removed}
    };

    nlohmann::json c_arr = nlohmann::json::array();
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged && cd.abi_status != ABICompatibilityStatus::Unknown) continue;
        nlohmann::json f_arr = nlohmann::json::array();
        for (const auto& fd : cd.field_deltas) f_arr.push_back(fd.summary);
        nlohmann::json vs_arr = nlohmann::json::array();
        for (const auto& vs : cd.vtable_slot_diffs) {
            vs_arr.push_back({
                {"slot_index", vs.slot_index},
                {"matched_new_slot", vs.matched_new_slot},
                {"kind", format_vtable_slot_diff_kind(vs.kind)},
                {"old_target_rva", format_rva_hex(vs.old_target_rva)},
                {"new_target_rva", format_rva_hex(vs.new_target_rva)},
                {"cfg_similarity", vs.cfg_similarity},
                {"summary", vs.summary}
            });
        }
        c_arr.push_back({
            {"class_name", cd.class_name},
            {"match_method", cd.match_method},
            {"match_certainty", format_match_certainty(cd.match_certainty)},
            {"match_similarity", cd.match_similarity},
            {"match_ambiguity_margin", cd.match_ambiguity_margin},
            {"change", cd.kind == DiffChangeKind::Added ? "added" : (cd.kind == DiffChangeKind::Removed ? "removed" : (cd.kind == DiffChangeKind::Modified ? "modified" : "unchanged"))},
            {"old_sizeof", cd.old_sizeof},
            {"new_sizeof", cd.new_sizeof},
            {"old_vtable_slots", cd.old_vtable_slots},
            {"new_vtable_slots", cd.new_vtable_slots},
            {"abi_status", format_abi_compatibility_status(cd.abi_status)},
            {"abi_breaking", cd.is_abi_breaking},
            {"breaking_reasons", cd.breaking_reasons},
            {"compatibility_notes", cd.compatibility_notes},
            {"migration_advisories", cd.migration_advisories},
            {"vtable_slot_diffs", vs_arr},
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

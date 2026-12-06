#include "archaeologist/ida_importer.hpp"
#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/pipeline.hpp"
#include "archaeologist/project_exporter.hpp"

#include <cstdio>
#include <filesystem>
#include <iostream>
#include <map>
#include <string>

namespace {

void print_usage() {
    std::cout <<
        "ABI Archaeologist CLI v2.0 — C++ Binary Intelligence & Reconstruction Engine\n\n"
        "Usage:\n"
        "  archaeologist-cli <binary.dll|exe> [options]\n\n"
        "Options:\n"
        "  -o, --out <dir>           Output folder for reconstructed C++20 project (default: ./Reconstructed)\n"
        "  --pdb <file.pdb>          Validate & enrich reconstruction with PDB ground-truth symbols\n"
        "  --validate-pdb <file.pdb> Benchmark pure-binary inference accuracy against PDB without overwriting\n"
        "  --ida <file.json>         Import IDA / Ghidra JSON metadata (.ida_arch.json)\n"
        "  --session <file.archproj> Apply saved user rename/retype session overlay\n"
        "  --include-stl             Include STL / CRT runtime classes in exported headers\n"
        "  --no-padding              Omit explicit ABI byte-padding arrays in generated headers\n"
        "  --no-export               Run intelligence analysis & print report without writing files\n"
        "  -h, --help                Show this help message\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    archaeologist::PipelineOptions pipe_opts;
    archaeologist::ExportOptions exp_opts;
    std::filesystem::path out_dir = "Reconstructed";
    std::filesystem::path session_path;
    std::filesystem::path validate_only_pdb;
    bool do_export = true;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if ((arg == "-o" || arg == "--out") && i + 1 < argc) {
            out_dir = argv[++i];
        } else if (arg == "--pdb" && i + 1 < argc) {
            pipe_opts.pdb_path = argv[++i];
            pipe_opts.validate_with_pdb = true;
            pipe_opts.enrich_with_pdb = true;
        } else if (arg == "--validate-pdb" && i + 1 < argc) {
            validate_only_pdb = argv[++i];
        } else if (arg == "--ida" && i + 1 < argc) {
            pipe_opts.ida_json_path = argv[++i];
        } else if (arg == "--session" && i + 1 < argc) {
            session_path = argv[++i];
        } else if (arg == "--include-stl") {
            exp_opts.exclude_runtime_stl = false;
        } else if (arg == "--no-padding") {
            exp_opts.emit_layout_padding = false;
        } else if (arg == "--no-export") {
            do_export = false;
        } else if (arg[0] != '-' && pipe_opts.binary_path.empty()) {
            pipe_opts.binary_path = arg;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 1;
        }
    }

    if (pipe_opts.binary_path.empty()) {
        std::cerr << "Error: Missing input binary path.\n";
        return 1;
    }

    archaeologist::AnalysisPipeline pipeline;
    archaeologist::AnalysisSession session;
    std::string err;
    if (!pipeline.run(pipe_opts, session, &err)) {
        std::cerr << "Analysis failed: " << err << "\n";
        return 2;
    }

    if (!validate_only_pdb.empty()) {
        archaeologist::PdbOptions vopts;
        vopts.validate_binary_inference = true;
        vopts.enrich_model = false;
        if (!archaeologist::PDBEnricher::apply_pdb(validate_only_pdb, session, vopts, &err)) {
            std::cerr << "PDB validation warning: " << err << "\n";
        }
    }

    if (!session_path.empty() && !session.load_session_overlay(session_path, &err)) {
        std::cerr << "Session overlay error: " << err << "\n";
        return 3;
    }

    for (const auto& l : session.logs) {
        std::cout << l << "\n";
    }

    std::cout << "\n=== 1. Application Subsystems & 4-Axis Reliability ===\n";
    for (const auto& cls : session.model.classes) {
        if (exp_opts.exclude_runtime_stl && cls.domain == archaeologist::ClassDomain::RuntimeOrSTL) continue;
        const auto& cb = cls.confidence_breakdown;
        std::printf("  %-34s | sizeof: 0x%-4X | fields: %-2zu | Score: %3d%% [Id:%3d%% VT:%3d%% Sz:%3d%% Lay:%3d%%]\n",
                    session.effective_qualified_name(cls).c_str(),
                    session.effective_size(cls),
                    cls.fields.size(),
                    static_cast<int>(cls.overall_confidence * 100.0 + 0.5),
                    static_cast<int>(cb.identity_score * 100.0 + 0.5),
                    static_cast<int>(cb.vtable_score * 100.0 + 0.5),
                    static_cast<int>(cb.size_score * 100.0 + 0.5),
                    static_cast<int>(cb.layout_score * 100.0 + 0.5));
    }

    std::cout << "\n=== 2. Discovered Subsystem Relationships ===\n";
    for (const auto& rel : session.model.class_relations) {
        if (rel.kind == archaeologist::RelationKind::Inherits) continue;
        const auto* fc = session.model.find_class(rel.from_class_key);
        const auto* tc = session.model.find_class(rel.to_class_key);
        if (!fc || !tc) continue;
        std::printf("  %-30s --[%-14s]--> %-30s (%s)\n",
                    session.effective_qualified_name(*fc).c_str(),
                    archaeologist::format_relation_kind(rel.kind).c_str(),
                    session.effective_qualified_name(*tc).c_str(),
                    rel.label.c_str());
    }

    std::map<archaeologist::FunctionBehavior, size_t> fn_counts;
    for (const auto& fn : session.model.functions) ++fn_counts[fn.behavior];
    std::cout << "\n=== 3. Function Intelligence Breakdown (" << session.model.functions.size() << " functions) ===\n";
    for (const auto& [beh, cnt] : fn_counts) {
        std::printf("  %-22s : %zu\n", archaeologist::format_function_behavior(beh).c_str(), cnt);
    }

    std::cout << "\n=== 4. Top Semantic Leads (Globals & Subsystem Strings) ===\n";
    for (const auto& g : session.model.globals) {
        if (!g.pointed_class_key.empty()) {
            std::printf("  [Singleton Global] %-28s : %s\n", g.inferred_name.c_str(), g.inferred_type.c_str());
        }
    }
    size_t str_printed = 0;
    for (const auto& s : session.model.strings) {
        if (s.xref_func_rvas.empty()) continue;
        std::printf("  [String @ %-7s] (%s) \"%s\" -> %zu code xref(s)\n",
                    archaeologist::format_rva_hex(s.rva).c_str(), s.category.c_str(),
                    s.value.c_str(), s.xref_func_rvas.size());
        if (++str_printed >= 8) break;
    }

    if (session.pdb_validation.evaluated) {
        const auto& v = session.pdb_validation;
        std::cout << "\n=== 5. PDB Ground-Truth Validation ===\n"
                  << "  Matched Classes         : " << v.matched_classes << " / " << v.binary_classes_count << "\n"
                  << "  Exact Inheritance Match : " << v.exact_inheritance_matches << " / " << v.matched_classes << "\n"
                  << "  Exact sizeof(T) Match   : " << v.exact_sizeof_matches << " / " << v.matched_classes << "\n"
                  << "  Exact Field Offsets     : " << v.exact_field_offset_matches << " / " << v.binary_fields_checked << "\n"
                  << "  Compatible Field Types  : " << v.exact_field_type_matches << " / " << v.binary_fields_checked << "\n";
    }

    if (do_export) {
        archaeologist::ExportResult res;
        if (!archaeologist::ProjectExporter::export_project(session, out_dir, exp_opts, &res, &err)) {
            std::cerr << "Export failed: " << err << "\n";
            return 4;
        }
        std::cout << "\n[Export Complete] Generated " << res.headers_written << " app headers, "
                  << res.sources_written << " sources, intelligence JSONs, and HTML report in:\n  "
                  << std::filesystem::absolute(out_dir).string() << "\n";
    }

    return 0;
}

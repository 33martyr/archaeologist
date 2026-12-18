#include "archaeologist/benchmark_engine.hpp"
#include "archaeologist/binary_evolution_differ.hpp"
#include "archaeologist/build_validator.hpp"
#include "archaeologist/dataflow_analyzer.hpp"
#include "archaeologist/ecosystem_analyzer.hpp"
#include "archaeologist/ida_importer.hpp"
#include "archaeologist/instruction_lifter.hpp"
#include "archaeologist/patch_lab.hpp"
#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/pipeline.hpp"
#include "archaeologist/project_exporter.hpp"
#include "archaeologist/project_generator.hpp"
#include "archaeologist/reconstruction_pipeline.hpp"
#include "archaeologist/ssa_builder.hpp"

#include <windows.h>

#include <cstdio>
#include <filesystem>
#include <iostream>
#include <map>
#include <string>

namespace {

std::filesystem::path get_cli_exe_dir() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return std::filesystem::path(buf).parent_path();
}

void print_usage() {
    std::cout <<
        "ABI Archaeologist CLI — C++ Binary Intelligence, Calibration & Reconstruction Engine\n\n"
        "Usage:\n"
        "  archaeologist-cli <binary.dll|exe|sys> [options]\n"
        "  archaeologist-cli <v1.dll> --diff <v2.dll> [-o <diff_report_dir>]\n"
        "  archaeologist-cli --ecosystem <dir> [-o <ecosystem_report_dir>]\n"
        "  archaeologist-cli --benchmark [-o <report_dir>] [--benchmark-real <extra.dll>]\n\n"
        "Options:\n"
        "  -o, --out <dir|file>      Output folder for project / diff / ecosystem / benchmark reports\n"
        "  --diff <updated_pe>       Run Architecture-Aware Binary Evolution & ABI Drift comparison (v1 -> v2)\n"
        "  --ecosystem <dir>         Analyze all PE modules (.exe/.dll/.sys) in <dir> into a cross-binary graph\n"
        "  --ecosystem-mod <pe>      Add an explicit PE module to multi-module ecosystem analysis (repeatable)\n"
        "  --apply-patch <manifest>  Apply SHA-256-verified .archpatch manifest to <binary> and write to -o <file>\n"
        "  --benchmark               Run multi-regime compiler corpus + calibration + real-world DLL benchmark\n"
        "  --benchmark-real <dll>    Include an additional unfamiliar real-world PE binary in --benchmark\n"
        "  --pdb <file.pdb>          Validate & enrich reconstruction with PDB ground-truth symbols\n"
        "  --validate-pdb <file.pdb> Benchmark pure-binary inference accuracy against PDB without overwriting\n"
        "  --ida <file.json>         Import IDA / Ghidra JSON metadata (.ida_arch.json)\n"
        "  --session <file.archproj> Apply saved user rename/retype session overlay\n"
        "  --include-stl             Include STL / CRT runtime classes in exported headers\n"
        "  --no-padding              Omit explicit ABI byte-padding arrays in generated headers\n"
        "  --no-export               Run intelligence analysis & print report without writing files\n"
        "  --reconstruct-v4          Generate full Archaeologist v4 ReconstructedProject/ (IR/SSA/AST/CMake)\n"
        "  --validate-build          Run CMake + MSVC BuildValidator on the generated v4 project\n"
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
    std::filesystem::path out_dir;
    std::filesystem::path session_path;
    std::filesystem::path validate_only_pdb;
    std::filesystem::path diff_target_path;
    std::filesystem::path patch_manifest_path;
    std::filesystem::path ecosystem_dir_path;
    std::vector<std::filesystem::path> ecosystem_mod_paths;
    std::vector<std::filesystem::path> extra_real_binaries;
    bool run_benchmark = false;
    bool do_export = true;
    bool run_reconstruct_v4 = false;
    bool run_validate_build = false;
    uint32_t dump_ir_rva = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if (arg == "--benchmark") {
            run_benchmark = true;
        } else if (arg == "--benchmark-real" && i + 1 < argc) {
            extra_real_binaries.emplace_back(argv[++i]);
        } else if (arg == "--diff" && i + 1 < argc) {
            diff_target_path = argv[++i];
        } else if (arg == "--ecosystem" && i + 1 < argc) {
            ecosystem_dir_path = argv[++i];
        } else if (arg == "--ecosystem-mod" && i + 1 < argc) {
            ecosystem_mod_paths.emplace_back(argv[++i]);
        } else if (arg == "--apply-patch" && i + 1 < argc) {
            patch_manifest_path = argv[++i];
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
        } else if (arg == "--reconstruct-v4") {
            run_reconstruct_v4 = true;
        } else if (arg == "--validate-build") {
            run_validate_build = true;
            run_reconstruct_v4 = true;
        } else if (arg == "--dump-ir" && i + 1 < argc) {
            dump_ir_rva = static_cast<uint32_t>(std::stoul(argv[++i], nullptr, 0));
        } else if (arg[0] != '-' && pipe_opts.binary_path.empty()) {
            pipe_opts.binary_path = arg;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 1;
        }
    }

    if (run_benchmark) {
        const auto bin_dir = get_cli_exe_dir();
        auto targets = archaeologist::BenchmarkEngine::discover_default_corpus(bin_dir);
        for (const auto& ext : extra_real_binaries) {
            if (std::filesystem::exists(ext)) {
                targets.push_back(archaeologist::CorpusTargetSpec{
                    "RealWorld: " + ext.filename().string(),
                    "External Unfamiliar PE Binary",
                    ext,
                    {}
                });
            }
        }
        if (targets.empty()) {
            std::cerr << "No benchmark corpus targets found in " << bin_dir.string() << "\n";
            return 2;
        }

        std::filesystem::path cl_exe;
#ifdef ARCHAEOLOGIST_CXX_COMPILER
        cl_exe = ARCHAEOLOGIST_CXX_COMPILER;
#endif
        const auto report_dir = out_dir.empty() ? (bin_dir / "benchmark_reports") : out_dir;
        const auto summary = archaeologist::BenchmarkEngine::run_suite(
            targets, cl_exe, bin_dir / "benchmark_compile_scratch");

        std::cout << archaeologist::BenchmarkEngine::format_markdown_report(summary) << "\n";

        std::string err;
        if (!archaeologist::BenchmarkEngine::write_reports(summary, report_dir, &err)) {
            std::cerr << "Failed writing benchmark reports: " << err << "\n";
            return 3;
        }
        std::cout << "[Benchmark Saved] " << (report_dir / "benchmark_report.md").string()
                  << " & " << (report_dir / "benchmark_results.json").string() << "\n";
        return 0;
    }

    if (!ecosystem_dir_path.empty() || !ecosystem_mod_paths.empty()) {
        std::vector<std::filesystem::path> mods = ecosystem_mod_paths;
        if (!ecosystem_dir_path.empty()) {
            auto discovered = archaeologist::EcosystemAnalyzer::discover_modules_in_directory(ecosystem_dir_path);
            mods.insert(mods.end(), discovered.begin(), discovered.end());
        }
        archaeologist::EcosystemReport eco_rep;
        std::string err;
        if (!archaeologist::EcosystemAnalyzer::analyze_modules(mods, eco_rep, &err)) {
            std::cerr << "Ecosystem analysis failed: " << err << "\n";
            return 2;
        }
        std::cout << archaeologist::EcosystemAnalyzer::format_markdown_report(eco_rep) << "\n";
        if (do_export) {
            const auto eco_out = out_dir.empty() ? std::filesystem::path("EcosystemGraph") : out_dir;
            if (!archaeologist::EcosystemAnalyzer::write_reports(eco_rep, eco_out, &err)) {
                std::cerr << "Failed writing ecosystem reports: " << err << "\n";
                return 4;
            }
            std::cout << "[Ecosystem Graph Saved] " << (eco_out / "ecosystem_report.md").string()
                      << " & " << (eco_out / "ecosystem_graph.json").string() << "\n";
        }
        return 0;
    }

    if (!patch_manifest_path.empty()) {
        if (pipe_opts.binary_path.empty() || out_dir.empty()) {
            std::cerr << "Usage: archaeologist-cli <source_pe> --apply-patch <manifest.archpatch> -o <patched_output_pe>\n";
            return 1;
        }
        archaeologist::PatchManifest manifest;
        std::string err;
        if (!archaeologist::ControlledPatchLab::load_manifest(patch_manifest_path, manifest, &err) ||
            !archaeologist::ControlledPatchLab::apply_manifest(pipe_opts.binary_path, manifest, out_dir, &err)) {
            std::cerr << "Controlled Patch Lab error: " << err << "\n";
            return 2;
        }
        std::cout << "[Patch Lab] Verified SHA-256 & applied " << manifest.hunks.size()
                  << " hunk(s) -> " << out_dir.string() << "\n";
        return 0;
    }

    if (out_dir.empty()) out_dir = diff_target_path.empty() ? "Reconstructed" : "EvolutionDiff";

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

    if (!diff_target_path.empty()) {
        archaeologist::AnalysisPipeline pipe_b;
        archaeologist::AnalysisSession session_b;
        archaeologist::PipelineOptions opts_b;
        opts_b.binary_path = diff_target_path;
        opts_b.auto_load_adjacent_pdb = false;
        if (!pipe_b.run(opts_b, session_b, &err)) {
            std::cerr << "Updated binary analysis failed: " << err << "\n";
            return 2;
        }
        const auto evo = archaeologist::BinaryEvolutionDiffer::compare(session, session_b);
        std::cout << archaeologist::BinaryEvolutionDiffer::format_markdown_report(evo) << "\n";
        if (dump_ir_rva != 0) {
        const auto* fn = session.model.find_function(dump_ir_rva);
        if (!fn) {
            std::cerr << "Function not found at RVA " << archaeologist::format_rva_hex(dump_ir_rva) << "\n";
            return 2;
        }
        auto ir = archaeologist::InstructionLifter::lift_function(pipeline.pe_image(), session, *fn);
        std::cout << "=== PRE-SSA IR ===\n" << ir.dump_text() << "\n";
        (void)archaeologist::SSABuilder::construct_ssa(ir);
        (void)archaeologist::DataflowAnalyzer::analyze_and_optimize(ir);
        std::cout << "=== POST-SSA + DATAFLOW IR ===\n" << ir.dump_text() << "\n";
        return 0;
    }

    if (run_reconstruct_v4) {
        const auto v4_out = out_dir.empty() ? (std::filesystem::current_path() / "ReconstructedProject") : out_dir;
        const auto recon = archaeologist::ReconstructionPipeline::run(pipeline.pe_image(), session);
        archaeologist::GeneratedProjectSummary gsum;
        if (!archaeologist::ProjectGenerator::generate_project(
                pipeline.pe_image(), session, recon, v4_out, gsum, {}, &err)) {
            std::cerr << "v4 Project generation failed: " << err << "\n";
            return 4;
        }
        std::cout << "\n[v4 ReconstructedProject Generated] " << v4_out.string()
                  << " (" << gsum.class_headers_written << " class headers, "
                  << recon.total_functions_reconstructed << " functions, "
                  << recon.total_lifted_instructions << " lifted insns, "
                  << recon.total_unsupported_instructions << " unsupported)\n";

        if (run_validate_build) {
            const auto val = archaeologist::BuildValidator::validate_project(v4_out, ARCHAEOLOGIST_CXX_COMPILER);
            std::cout << archaeologist::BuildValidator::format_markdown_report(val) << "\n";
            if (!val.compiled_ok) return 5;
        }
        return 0;
    }

    if (do_export) {
            if (!archaeologist::BinaryEvolutionDiffer::write_reports(evo, out_dir, &err)) {
                std::cerr << "Failed writing evolution diff reports: " << err << "\n";
                return 4;
            }
            std::cout << "[Evolution Diff Saved] " << (out_dir / "evolution_report.md").string()
                      << " & " << (out_dir / "evolution_diff.json").string() << "\n";
        }
        return 0;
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
        std::printf("  %-24s : %zu\n", archaeologist::format_function_behavior(beh).c_str(), cnt);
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

    if (session.model.security.evaluated) {
        const auto& sec = session.model.security;
        std::cout << "\n=== 5. Security Surface & Driver Intelligence ("
                  << archaeologist::format_binary_role(sec.driver.role) << ") ===\n";
        for (const auto& m : sec.mitigations) {
            std::printf("  [Mitigation] %-28s : %-30s | %s\n",
                        m.name.c_str(), m.status.c_str(), m.structural_evidence.c_str());
        }
        if (sec.driver.is_kernel_driver() || !sec.driver.dispatch_slots.empty() || !sec.driver.ioctls.empty()) {
            std::printf("  [DriverEntry] Raw Entry: %-8s -> Unwrapped DriverEntry: %-8s | Unload: %s\n",
                        archaeologist::format_rva_hex(sec.driver.raw_entry_rva).c_str(),
                        archaeologist::format_rva_hex(sec.driver.real_driver_entry_rva).c_str(),
                        archaeologist::format_rva_hex(sec.driver.driver_unload_rva).c_str());
            for (const auto& di : sec.driver.device_interfaces) {
                std::printf("  [Device Lead] %-26s : %s (xref fn %s)\n",
                            di.kind.c_str(), di.path.c_str(),
                            archaeologist::format_rva_hex(di.xref_func_rva).c_str());
            }
            for (const auto& io : sec.driver.ioctls) {
                std::printf("  [IOCTL %-10s] %-16s | %-22s | Handler %s (cmp @ %s)\n",
                            archaeologist::format_rva_hex(io.ioctl_code).c_str(),
                            io.transfer_method.c_str(), io.required_access.c_str(),
                            archaeologist::format_rva_hex(io.handler_func_rva).c_str(),
                            archaeologist::format_rva_hex(io.cmp_insn_rva).c_str());
            }
        }
        size_t cap_printed = 0;
        for (const auto& c : sec.capabilities) {
            std::printf("  [Capability] [%-25s] %s (%s)\n",
                        c.category.c_str(), c.capability.c_str(), c.evidence.c_str());
            if (++cap_printed >= 10) break;
        }
    }

    if (session.pdb_validation.evaluated) {
        const auto& v = session.pdb_validation;
        std::cout << "\n=== 5. PDB Ground-Truth Validation (TP / FP / FN) ===\n"
                  << "  Classes TP / FP / FN    : " << v.class_tp << " / " << v.class_fp << " / " << v.class_fn
                  << " (Prec " << static_cast<int>(v.class_precision() * 100.0 + 0.5) << "%, Rec "
                  << static_cast<int>(v.class_recall() * 100.0 + 0.5) << "%)\n"
                  << "  Exact sizeof(T) Claims  : " << v.sizeof_exact_tp << " / " << v.sizeof_exact_claims << " exact\n"
                  << "  Field Offsets TP/FP/FN  : " << v.exact_field_offset_matches << " / " << v.field_offset_fp
                  << " / " << v.field_offset_fn << " (Prec " << static_cast<int>(v.field_precision() * 100.0 + 0.5)
                  << "%, Rec " << static_cast<int>(v.field_recall() * 100.0 + 0.5) << "%)\n"
                  << "  Calibration Error (ECE) : " << static_cast<int>(v.expected_calibration_error() * 100.0 + 0.5) << "%\n";
    }

    if (dump_ir_rva != 0) {
        const auto* fn = session.model.find_function(dump_ir_rva);
        if (!fn) {
            std::cerr << "Function not found at RVA " << archaeologist::format_rva_hex(dump_ir_rva) << "\n";
            return 2;
        }
        auto ir = archaeologist::InstructionLifter::lift_function(pipeline.pe_image(), session, *fn);
        std::cout << "=== PRE-SSA IR ===\n" << ir.dump_text() << "\n";
        (void)archaeologist::SSABuilder::construct_ssa(ir);
        (void)archaeologist::DataflowAnalyzer::analyze_and_optimize(ir);
        std::cout << "=== POST-SSA + DATAFLOW IR ===\n" << ir.dump_text() << "\n";
        return 0;
    }

    if (run_reconstruct_v4) {
        const auto v4_out = out_dir.empty() ? (std::filesystem::current_path() / "ReconstructedProject") : out_dir;
        const auto recon = archaeologist::ReconstructionPipeline::run(pipeline.pe_image(), session);
        archaeologist::GeneratedProjectSummary gsum;
        if (!archaeologist::ProjectGenerator::generate_project(
                pipeline.pe_image(), session, recon, v4_out, gsum, {}, &err)) {
            std::cerr << "v4 Project generation failed: " << err << "\n";
            return 4;
        }
        std::cout << "\n[v4 ReconstructedProject Generated] " << v4_out.string()
                  << " (" << gsum.class_headers_written << " class headers, "
                  << recon.total_functions_reconstructed << " functions, "
                  << recon.total_lifted_instructions << " lifted insns, "
                  << recon.total_unsupported_instructions << " unsupported)\n";

        if (run_validate_build) {
            const auto val = archaeologist::BuildValidator::validate_project(v4_out, ARCHAEOLOGIST_CXX_COMPILER);
            std::cout << archaeologist::BuildValidator::format_markdown_report(val) << "\n";
            if (!val.compiled_ok) return 5;
        }
        return 0;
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

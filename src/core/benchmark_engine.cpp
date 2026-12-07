#include "archaeologist/benchmark_engine.hpp"
#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/pipeline.hpp"
#include "archaeologist/project_exporter.hpp"

#include <nlohmann/json.hpp>
#include <windows.h>

#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace archaeologist {

std::vector<CorpusTargetSpec> BenchmarkEngine::discover_default_corpus(const std::filesystem::path& bin_dir) {
    std::vector<CorpusTargetSpec> specs;

    auto add_if_exists = [&](const std::string& name, const std::string& flags,
                             const std::filesystem::path& dll, const std::filesystem::path& pdb) {
        if (std::filesystem::exists(dll)) {
            specs.push_back(CorpusTargetSpec{
                name, flags, dll, std::filesystem::exists(pdb) ? pdb : std::filesystem::path{}
            });
        }
    };

    // 1. Multi-subsystem Game Engine fixture
    add_if_exists("SampleGameEngine (O2/NoInline)", "/O2 /Ob0 /GR /Zi",
                  bin_dir / "stripped" / "SampleGameEngine_stripped.dll",
                  bin_dir / "SampleGameEngine.pdb");

    // 2. 5-Regime Compiler Optimization & ABI Matrix
    const auto cdir = bin_dir / "corpus";
    add_if_exists("Corpus_Od_Debug", "/Od /GR /Zi (Unoptimized Debug)",
                  cdir / "stripped" / "Corpus_Od_Debug.dll", cdir / "Corpus_Od_Debug.pdb");
    add_if_exists("Corpus_O1_Size", "/O1 /Os /GR /OPT:ICF (Size Opt + ICF)",
                  cdir / "stripped" / "Corpus_O1_Size.dll", cdir / "Corpus_O1_Size.pdb");
    add_if_exists("Corpus_O2_Inlined", "/O2 /Ob2 /GR /OPT:ICF (Full Inlining + ICF)",
                  cdir / "stripped" / "Corpus_O2_Inlined.dll", cdir / "Corpus_O2_Inlined.pdb");
    add_if_exists("Corpus_LTCG", "/O2 /Ob2 /GL /LTCG /OPT:ICF (Whole-Program LTCG)",
                  cdir / "stripped" / "Corpus_LTCG.dll", cdir / "Corpus_LTCG.pdb");
    add_if_exists("Corpus_NoRTTI", "/O2 /Ob2 /GR- /OPT:ICF (RTTI Disabled)",
                  cdir / "stripped" / "Corpus_NoRTTI.dll", cdir / "Corpus_NoRTTI.pdb");

    // 3. Unfamiliar Real-World Production C++ Binaries (Zero PDBs — structural & compilation stress test!)
    add_if_exists("RealWorld: msdia140.dll", "Microsoft Production COM/C++ DLL (~2.7 MB, Unrelated)",
                  bin_dir / "msdia140.dll", {});
    add_if_exists("RealWorld: dbghelp.dll", "Windows SDK Production DLL (System32, Unrelated)",
                  "C:\\Windows\\System32\\dbghelp.dll", {});

    return specs;
}

CorpusBenchmarkSummary BenchmarkEngine::run_suite(
    const std::vector<CorpusTargetSpec>& targets,
    const std::filesystem::path& compiler_cl_exe,
    const std::filesystem::path& scratch_dir) {
    CorpusBenchmarkSummary summary;
    summary.aggregate_calibration = {
        CalibrationBucket{0.00, 0.50, 0, 0, 0.0},
        CalibrationBucket{0.50, 0.75, 0, 0, 0.0},
        CalibrationBucket{0.75, 0.90, 0, 0, 0.0},
        CalibrationBucket{0.90, 1.01, 0, 0, 0.0},
    };

    const bool can_compile_check = !compiler_cl_exe.empty() && std::filesystem::exists(compiler_cl_exe) && !scratch_dir.empty();
    std::wstring extra_sys_inc_flags_w;
    if (can_compile_check) {
        std::filesystem::path cl_norm = compiler_cl_exe;
        cl_norm.make_preferred();
        const auto cl_dir = cl_norm.parent_path().wstring();
        wchar_t cur_path[32767]{};
        if (GetEnvironmentVariableW(L"PATH", cur_path, 32767) > 0) {
            const std::wstring new_path = cl_dir + L";" + cur_path;
            SetEnvironmentVariableW(L"PATH", new_path.c_str());
        }
        const auto msvc_inc = cl_norm.parent_path().parent_path().parent_path().parent_path() / "include";
        if (std::filesystem::exists(msvc_inc)) {
            extra_sys_inc_flags_w += L" /I\"" + msvc_inc.wstring() + L"\"";
        }
        const std::filesystem::path kits_inc = "C:\\Program Files (x86)\\Windows Kits\\10\\Include";
        if (std::filesystem::exists(kits_inc)) {
            std::filesystem::path best_ver_dir;
            for (const auto& entry : std::filesystem::directory_iterator(kits_inc)) {
                if (entry.is_directory() && std::filesystem::exists(entry.path() / "ucrt" / "corecrt.h")) {
                    if (best_ver_dir.empty() || entry.path().filename().string() > best_ver_dir.filename().string()) {
                        best_ver_dir = entry.path();
                    }
                }
            }
            if (!best_ver_dir.empty()) {
                for (const char* sub : {"ucrt", "shared", "um"}) {
                    if (std::filesystem::exists(best_ver_dir / sub)) {
                        auto p = best_ver_dir / sub;
                        p.make_preferred();
                        extra_sys_inc_flags_w += L" /I\"" + p.wstring() + L"\"";
                    }
                }
            }
        }
    }

    for (const auto& spec : targets) {
        SingleBenchmarkResult res;
        res.name = spec.name;
        res.compiler_flags_desc = spec.compiler_flags_desc;
        res.has_pdb_ground_truth = !spec.pdb_path.empty() && std::filesystem::exists(spec.pdb_path);

        AnalysisPipeline pipeline;
        AnalysisSession session;
        PipelineOptions opts;
        opts.binary_path = spec.binary_path;
        opts.auto_load_adjacent_pdb = false;

        const auto t0 = std::chrono::steady_clock::now();
        std::string err;
        res.succeeded = pipeline.run(opts, session, &err);
        const auto t1 = std::chrono::steady_clock::now();
        res.elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        if (!res.succeeded) {
            summary.results.push_back(std::move(res));
            continue;
        }

        // Count application classes & check structural soundness invariants
        for (const auto& cls : session.model.classes) {
            if (cls.domain == ClassDomain::Application) {
                ++res.app_classes;
                if (!cls.has_rtti) ++res.nortti_classes;
            }
            uint32_t prev_end = 0;
            for (const auto& f : cls.fields) {
                if (f.offset < prev_end) ++res.overlapping_field_errors;
                prev_end = f.offset + f.size;
            }
        }
        for (const auto& vt : session.model.vtables) {
            if (vt.rva == 0) continue;
            for (const auto& m : vt.methods) {
                if (m.raw_entry_rva != 0 && !pipeline.pe_image().is_code_rva(m.raw_entry_rva)) {
                    ++res.invalid_vtable_targets;
                }
            }
        }

        res.vtables = static_cast<uint32_t>(session.model.vtables.size());
        res.functions = static_cast<uint32_t>(session.model.functions.size());
        res.xrefs = static_cast<uint32_t>(session.model.xrefs.size());

        // Export generated C++20 headers & run real `cl.exe /std:c++20 /Zs` syntax + static_assert check!
        if (can_compile_check && res.app_classes > 0) {
            const auto target_out = scratch_dir / sanitize_cpp_identifier(spec.name, "bench");
            std::filesystem::remove_all(target_out);
            ExportOptions eopts;
            eopts.exclude_runtime_stl = true;
            eopts.emit_layout_padding = true;
            eopts.emit_static_asserts = true;
            eopts.emit_html_report = false;

            if (ProjectExporter::export_project(session, target_out, eopts, nullptr, &err)) {
                const auto verify_tu = target_out / "verify_tu.cpp";
                {
                    std::ofstream ofs(verify_tu);
                    ofs << "#define ABI_ARCHAEOLOGIST_VERIFY_OFFSETS 1\n";
                    size_t included = 0;
                    for (const auto& entry : std::filesystem::directory_iterator(target_out / "include")) {
                        if (entry.path().extension() == ".hpp") {
                            ofs << "#include \"" << entry.path().filename().string() << "\"\n";
                            if (++included >= 500) break;
                        }
                    }
                    ofs << "int bench_tu_entry() { return 0; }\n";
                }
                std::filesystem::path cl_norm = compiler_cl_exe;
                cl_norm.make_preferred();
                auto inc_norm = target_out / "include";
                inc_norm.make_preferred();
                auto tu_norm = verify_tu;
                tu_norm.make_preferred();

                std::wstring cmd_w = L"\"" + cl_norm.wstring() + L"\" /nologo /std:c++20 /EHsc /Zs" +
                                     extra_sys_inc_flags_w + L" /I\"" + inc_norm.wstring() +
                                     L"\" \"" + tu_norm.wstring() + L"\"";

                SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
                const auto log_file = target_out / "cl_verify.log";
                HANDLE nul_h = CreateFileW(log_file.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                           &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                STARTUPINFOW si{};
                si.cb = sizeof(si);
                if (nul_h != INVALID_HANDLE_VALUE) {
                    si.dwFlags = STARTF_USESTDHANDLES;
                    si.hStdOutput = nul_h;
                    si.hStdError = nul_h;
                    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
                }
                PROCESS_INFORMATION pi{};
                DWORD exit_code = 1;
                if (CreateProcessW(cl_norm.c_str(), cmd_w.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                    WaitForSingleObject(pi.hProcess, 30000);
                    GetExitCodeProcess(pi.hProcess, &exit_code);
                    CloseHandle(pi.hProcess);
                    CloseHandle(pi.hThread);
                }
                if (nul_h != INVALID_HANDLE_VALUE) CloseHandle(nul_h);

                res.headers_compile_tested = true;
                res.headers_compile_clean = (exit_code == 0);
            }
        }

        // Ground-Truth PDB Evaluation (without overwriting binary model)
        if (res.has_pdb_ground_truth && PDBEnricher::is_supported()) {
            PdbOptions popts;
            popts.validate_binary_inference = true;
            popts.enrich_model = false;
            if (PDBEnricher::apply_pdb(spec.pdb_path, session, popts, &err)) {
                res.validation = session.pdb_validation;
                summary.total_class_tp += res.validation.class_tp;
                summary.total_class_fp += res.validation.class_fp;
                summary.total_class_fn += res.validation.class_fn;
                summary.total_sizeof_exact_tp += res.validation.sizeof_exact_tp;
                summary.total_sizeof_exact_fp += res.validation.sizeof_exact_fp;
                summary.total_field_tp += res.validation.exact_field_offset_matches;
                summary.total_field_fp += res.validation.field_offset_fp;
                summary.total_field_fn += res.validation.field_offset_fn;

                for (size_t bi = 0; bi < summary.aggregate_calibration.size() &&
                                    bi < res.validation.calibration_buckets.size(); ++bi) {
                    summary.aggregate_calibration[bi].total_predictions += res.validation.calibration_buckets[bi].total_predictions;
                    summary.aggregate_calibration[bi].correct_predictions += res.validation.calibration_buckets[bi].correct_predictions;
                    summary.aggregate_calibration[bi].sum_predicted_conf += res.validation.calibration_buckets[bi].sum_predicted_conf;
                }
            }
        }

        summary.results.push_back(std::move(res));
    }

    // Compute aggregate Expected Calibration Error (ECE)
    uint32_t grand_total_preds = 0;
    for (const auto& b : summary.aggregate_calibration) grand_total_preds += b.total_predictions;
    if (grand_total_preds > 0) {
        double weighted = 0.0;
        for (const auto& b : summary.aggregate_calibration) {
            if (b.total_predictions == 0) continue;
            weighted += std::abs(b.mean_predicted() - b.empirical_accuracy()) *
                        (static_cast<double>(b.total_predictions) / static_cast<double>(grand_total_preds));
        }
        summary.aggregate_ece = weighted;
    }

    return summary;
}

std::string BenchmarkEngine::format_markdown_report(const CorpusBenchmarkSummary& summary) {
    std::ostringstream md;
    md << "# ABI Archaeologist — Multi-Regime Corpus & Calibration Benchmark\n\n";

    md << "## 1. Controlled Ground-Truth Corpus (Pure Binary vs. PDB)\n\n";
    md << "| Target Binary | Compiler Regime | Time | Class TP/FP/FN | Class Prec / Rec | Exact `sizeof` Prec | Field Offset Prec / Rec | `cl.exe /Zs` |\n";
    md << "| :--- | :--- | ---: | :---: | :---: | :---: | :---: | :---: |\n";

    for (const auto& r : summary.results) {
        if (!r.has_pdb_ground_truth) continue;
        const auto& v = r.validation;
        char line[512];
        const double sz_prec = v.sizeof_exact_claims > 0
                                   ? (100.0 * v.sizeof_exact_tp / v.sizeof_exact_claims)
                                   : 100.0;
        std::snprintf(line, sizeof(line),
                      "| **%s** | `%s` | %.1f ms | %u / %u / %u | %.1f%% / %.1f%% | %.1f%% (%u/%u) | %.1f%% / %.1f%% | %s |\n",
                      r.name.c_str(),
                      r.compiler_flags_desc.c_str(),
                      r.elapsed_ms,
                      v.class_tp, v.class_fp, v.class_fn,
                      v.class_precision() * 100.0, v.class_recall() * 100.0,
                      sz_prec, v.sizeof_exact_tp, v.sizeof_exact_claims,
                      v.field_precision() * 100.0, v.field_recall() * 100.0,
                      !r.headers_compile_tested ? "N/A" : (r.headers_compile_clean ? "PASS" : "FAIL"));
        md << line;
    }

    md << "\n## 2. Empirical Confidence Calibration (Predicted Score vs. Measured Precision)\n\n";
    md << "| Confidence Bucket | Predictions ($N$) | Mean Predicted Confidence | Measured Empirical Accuracy | Calibration Gap |\n";
    md << "| :--- | ---: | ---: | ---: | ---: |\n";
    for (const auto& b : summary.aggregate_calibration) {
        char line[256];
        const int hi_pct = static_cast<int>(std::min(100.0, b.max_conf * 100.0));
        const int lo_pct = static_cast<int>(b.min_conf * 100.0);
        if (b.total_predictions == 0) {
            std::snprintf(line, sizeof(line), "| `%d%% - %d%%` | 0 | — | — | — |\n", lo_pct, hi_pct);
        } else {
            const double mp = b.mean_predicted() * 100.0;
            const double ea = b.empirical_accuracy() * 100.0;
            std::snprintf(line, sizeof(line), "| `%d%% - %d%%` | %u | %.1f%% | **%.1f%%** | %+.1f%% |\n",
                          lo_pct, hi_pct, b.total_predictions, mp, ea, ea - mp);
        }
        md << line;
    }
    char ece_buf[128];
    std::snprintf(ece_buf, sizeof(ece_buf), "\n**Aggregate Expected Calibration Error (ECE):** `%.2f%%`\n",
                  summary.aggregate_ece * 100.0);
    md << ece_buf;

    md << "\n## 3. Unfamiliar Real-World Production Binaries (Structural & Header Soundness)\n\n";
    md << "| Production Binary | Description | Time | App Classes (RTTI / `/GR-`) | VTables | Functions | Xrefs | Soundness Errors | `cl.exe /Zs` |\n";
    md << "| :--- | :--- | ---: | :---: | ---: | ---: | ---: | :---: | :---: |\n";
    for (const auto& r : summary.results) {
        if (r.has_pdb_ground_truth) continue;
        char line[512];
        std::snprintf(line, sizeof(line),
                      "| **%s** | %s | %.1f ms | %u (%u / %u) | %u | %u | %u | %u | %s |\n",
                      r.name.c_str(),
                      r.compiler_flags_desc.c_str(),
                      r.elapsed_ms,
                      r.app_classes, r.app_classes - r.nortti_classes, r.nortti_classes,
                      r.vtables, r.functions, r.xrefs,
                      r.invalid_vtable_targets + r.overlapping_field_errors,
                      !r.headers_compile_tested ? "N/A" : (r.headers_compile_clean ? "PASS" : "FAIL"));
        md << line;
    }

    return md.str();
}

bool BenchmarkEngine::write_reports(
    const CorpusBenchmarkSummary& summary,
    const std::filesystem::path& out_dir,
    std::string* err) {
    try {
        std::filesystem::create_directories(out_dir);
        {
            std::ofstream md_ofs(out_dir / "benchmark_report.md");
            if (!md_ofs) {
                if (err) *err = "Cannot write benchmark_report.md";
                return false;
            }
            md_ofs << format_markdown_report(summary);
        }

        nlohmann::json j;
        j["aggregate"] = {
            {"class_tp", summary.total_class_tp},
            {"class_fp", summary.total_class_fp},
            {"class_fn", summary.total_class_fn},
            {"sizeof_exact_tp", summary.total_sizeof_exact_tp},
            {"sizeof_exact_fp", summary.total_sizeof_exact_fp},
            {"field_tp", summary.total_field_tp},
            {"field_fp", summary.total_field_fp},
            {"field_fn", summary.total_field_fn},
            {"expected_calibration_error", summary.aggregate_ece}
        };

        nlohmann::json jbuckets = nlohmann::json::array();
        for (const auto& b : summary.aggregate_calibration) {
            jbuckets.push_back({
                {"range", {b.min_conf, std::min(1.0, b.max_conf)}},
                {"predictions", b.total_predictions},
                {"correct", b.correct_predictions},
                {"mean_predicted", b.mean_predicted()},
                {"empirical_accuracy", b.empirical_accuracy()}
            });
        }
        j["calibration_buckets"] = std::move(jbuckets);

        nlohmann::json jtargets = nlohmann::json::array();
        for (const auto& r : summary.results) {
            jtargets.push_back({
                {"name", r.name},
                {"flags", r.compiler_flags_desc},
                {"has_pdb", r.has_pdb_ground_truth},
                {"elapsed_ms", r.elapsed_ms},
                {"app_classes", r.app_classes},
                {"nortti_classes", r.nortti_classes},
                {"vtables", r.vtables},
                {"functions", r.functions},
                {"xrefs", r.xrefs},
                {"headers_compile_clean", r.headers_compile_clean},
                {"class_tp", r.validation.class_tp},
                {"class_fp", r.validation.class_fp},
                {"class_fn", r.validation.class_fn},
                {"sizeof_exact_tp", r.validation.sizeof_exact_tp},
                {"sizeof_exact_claims", r.validation.sizeof_exact_claims},
                {"field_tp", r.validation.exact_field_offset_matches},
                {"field_fp", r.validation.field_offset_fp},
                {"field_fn", r.validation.field_offset_fn}
            });
        }
        j["targets"] = std::move(jtargets);

        std::ofstream j_ofs(out_dir / "benchmark_results.json");
        j_ofs << j.dump(2);
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = ex.what();
        return false;
    }
}

} // namespace archaeologist

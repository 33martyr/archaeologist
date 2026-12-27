#include "archaeologist/benchmark_engine.hpp"
#include "archaeologist/binary_evolution_differ.hpp"
#include "archaeologist/build_validator.hpp"
#include "archaeologist/cfg_analyzer.hpp"
#include "archaeologist/control_flow_reconstructor.hpp"
#include "archaeologist/cpp_codegen.hpp"
#include "archaeologist/dataflow_analyzer.hpp"
#include "archaeologist/disasm_analyzer.hpp"
#include "archaeologist/ecosystem_analyzer.hpp"
#include "archaeologist/function_reconstructor.hpp"
#include "archaeologist/ida_importer.hpp"
#include "archaeologist/instruction_lifter.hpp"
#include "archaeologist/intelligence_analyzer.hpp"
#include "archaeologist/patch_lab.hpp"
#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/pipeline.hpp"
#include "archaeologist/project_exporter.hpp"
#include "archaeologist/project_generator.hpp"
#include "archaeologist/reconstruction_pipeline.hpp"
#include "archaeologist/security_surface.hpp"
#include "archaeologist/ssa_builder.hpp"

#include <nlohmann/json.hpp>
#include <windows.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace {

int g_checks = 0;
int g_failures = 0;
int g_skips = 0;

void check_cond(bool cond, const char* expr, int line, const std::string& detail = {}) {
    ++g_checks;
    if (!cond) {
        std::cerr << "[FAIL] Line " << line << ": " << expr;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << "\n";
        ++g_failures;
    }
}

bool require_prerequisite(bool available, const std::string& reason, bool allow_skips, int line) {
    ++g_checks;
    if (available) return true;
    ++g_skips;
    if (allow_skips) {
        std::cout << "[SKIP] Line " << line << ": " << reason << " (--allow-skips active)\n";
    } else {
        std::cerr << "[FAIL] Line " << line << ": Mandatory validation prerequisite unavailable: " << reason
                  << " (pass --allow-skips to downgrade to warning)\n";
        ++g_failures;
    }
    return false;
}

#define CHECK(expr) check_cond((expr), #expr, __LINE__)
#define CHECK_MSG(expr, msg) check_cond((expr), #expr, __LINE__, (msg))
#define REQUIRE_PREREQ(cond, reason, allow_skips) require_prerequisite((cond), (reason), (allow_skips), __LINE__)

std::filesystem::path get_exe_dir() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return std::filesystem::path(buf).parent_path();
}

} // namespace

int main(int argc, char** argv) {
    bool allow_skips = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--allow-skips") allow_skips = true;
    }

    const auto bin_dir = get_exe_dir();
    const auto stripped_dll = bin_dir / "stripped" / "SampleGameEngine_stripped.dll";

    std::cout << "[Test] Running ABI Archaeologist Binary Intelligence, Corpus & Real-World Regression Suite...\n";
    CHECK_MSG(std::filesystem::exists(stripped_dll), stripped_dll.string());

    // =========================================================================
    // 1. PURE BINARY INTELLIGENCE & SUBSYSTEM ARCHITECTURE RECOVERY
    // =========================================================================
    archaeologist::AnalysisPipeline pipeline;
    archaeologist::AnalysisSession session;
    archaeologist::PipelineOptions opts;
    opts.binary_path = stripped_dll;
    opts.auto_load_adjacent_pdb = false;

    std::string err;
    CHECK_MSG(pipeline.run(opts, session, &err), err);

    const auto* cls_mgr    = session.model.find_class_by_name("Engine::CEntityManager");
    const auto* cls_ctrl   = session.model.find_class_by_name("Engine::CPlayerController");
    const auto* cls_weapon = session.model.find_class_by_name("Engine::CWeaponSystem");
    const auto* cls_player = session.model.find_class_by_name("Engine::CPlayer");
    const auto* cls_render = session.model.find_class_by_name("Engine::CRenderer");
    const auto* cls_std    = session.model.find_class_by_name("type_info");

    CHECK(cls_mgr != nullptr);
    CHECK(cls_ctrl != nullptr);
    CHECK(cls_weapon != nullptr);
    CHECK(cls_player != nullptr);
    CHECK(cls_render != nullptr);
    CHECK(cls_std != nullptr);

    if (cls_mgr) CHECK(cls_mgr->domain == archaeologist::ClassDomain::Application);
    if (cls_std) CHECK(cls_std->domain == archaeologist::ClassDomain::RuntimeOrSTL);

    if (cls_player) {
        CHECK(cls_player->confidence_breakdown.identity_score >= 0.90);
        CHECK(cls_player->confidence_breakdown.size_score >= 0.90);
        CHECK(cls_player->confidence_breakdown.reasons.size() == 4);
    }

    // Verify Subsystem Relations & non-empty explainable `rationale`
    bool mgr_spawns_player = false;
    bool player_holds_weapon_or_renderer = false;
    for (const auto& rel : session.model.class_relations) {
        CHECK_MSG(!rel.rationale.empty(), "Every ClassRelation must explain why it was inferred");
        if (cls_mgr && cls_player &&
            rel.from_class_key == cls_mgr->key && rel.to_class_key == cls_player->key &&
            rel.kind == archaeologist::RelationKind::Constructs) {
            mgr_spawns_player = true;
        }
        if (cls_player && rel.from_class_key == cls_player->key &&
            rel.kind == archaeologist::RelationKind::HoldsPointer &&
            ((cls_weapon && rel.to_class_key == cls_weapon->key) ||
             (cls_render && rel.to_class_key == cls_render->key))) {
            player_holds_weapon_or_renderer = true;
        }
    }
    CHECK_MSG(mgr_spawns_player, "Expected CEntityManager --[Constructs]--> CPlayer relation");
    CHECK_MSG(player_holds_weapon_or_renderer, "Expected CPlayer --[HoldsPointer]--> CWeaponSystem/CRenderer relation");

    // Verify Global Singleton & String Leads
    bool found_typed_singleton = false;
    for (const auto& g : session.model.globals) {
        if (cls_mgr && g.pointed_class_key == cls_mgr->key) found_typed_singleton = true;
    }
    CHECK_MSG(found_typed_singleton, "Expected g_WorldEntityManager resolved to Engine::CEntityManager*");

    // =========================================================================
    // 2. MULTI-REGIME COMPILER CORPUS + EMPIRICAL CALIBRATION + REAL-WORLD DLLs
    // =========================================================================
    const auto targets = archaeologist::BenchmarkEngine::discover_default_corpus(bin_dir);
    CHECK_MSG(targets.size() >= 6, "Expected SampleGameEngine + 5 Corpus regimes (+ optional system DLLs)");

    const std::filesystem::path cl_exe = ARCHAEOLOGIST_CXX_COMPILER;
    const bool has_compiler = REQUIRE_PREREQ(
        !cl_exe.empty() && std::filesystem::exists(cl_exe),
        "MSVC cl.exe compiler not found at '" + cl_exe.string() + "' for generated C++20 header verification",
        allow_skips);
    const bool has_dia = REQUIRE_PREREQ(
        archaeologist::PDBEnricher::is_supported(),
        "Microsoft DIA SDK (msdia140.dll) unavailable for ground-truth PDB calibration",
        allow_skips);

    const auto summary = archaeologist::BenchmarkEngine::run_suite(
        targets, cl_exe, bin_dir / "test_bench_scratch");

    // Load committed golden regression baseline
    const std::filesystem::path baseline_path =
        std::filesystem::path(ARCHAEOLOGIST_SOURCE_DIR) / "tests" / "fixtures" / "expected_corpus_baseline.json";
    CHECK_MSG(std::filesystem::exists(baseline_path), baseline_path.string());

    nlohmann::json baseline;
    if (std::filesystem::exists(baseline_path)) {
        std::ifstream ifs(baseline_path);
        baseline = nlohmann::json::parse(ifs);
    }
    CHECK_MSG(baseline.contains("targets") && baseline.contains("calibration_thresholds"),
              "Malformed expected_corpus_baseline.json");

    size_t baseline_targets_verified = 0;
    for (const auto& r : summary.results) {
        CHECK_MSG(r.succeeded, "Failed analyzing " + r.name);
        CHECK_MSG(r.invalid_vtable_targets == 0, r.name + " had vtable slots outside executable code!");
        CHECK_MSG(r.overlapping_field_errors == 0, r.name + " had overlapping reconstructed member fields!");

        if (has_compiler) {
            CHECK_MSG(r.headers_compile_tested,
                      "Header compilation verification was unexpectedly skipped on " + r.name);
            CHECK_MSG(r.headers_compile_clean,
                      "MSVC cl.exe /std:c++20 /Zs header compilation failed on " + r.name);
        }

        if (baseline.contains("targets") && baseline["targets"].contains(r.name)) {
            ++baseline_targets_verified;
            const auto& exp = baseline["targets"][r.name];
            CHECK_MSG(r.app_classes >= exp.value("min_app_classes", 1u),
                      r.name + " app_classes=" + std::to_string(r.app_classes));
            if (exp.contains("min_nortti_classes")) {
                CHECK_MSG(r.nortti_classes >= exp.value("min_nortti_classes", 1u),
                          r.name + " nortti_classes=" + std::to_string(r.nortti_classes));
            }
            CHECK_MSG(r.has_pdb_ground_truth, "Missing expected PDB file on disk for corpus target " + r.name);
            if (has_dia && r.has_pdb_ground_truth) {
                const auto& v = r.validation;
                CHECK_MSG(v.evaluated, "DIA PDB ground-truth evaluator did not execute for " + r.name);
                CHECK_MSG(v.class_precision() >= exp.value("min_class_precision", 0.80),
                          r.name + " class_precision=" + std::to_string(v.class_precision()));
                const double sz_prec = v.sizeof_exact_claims > 0
                                           ? (static_cast<double>(v.sizeof_exact_tp) / v.sizeof_exact_claims)
                                           : 1.0;
                CHECK_MSG(sz_prec >= exp.value("min_sizeof_exact_precision", 0.80),
                          r.name + " sizeof_exact_prec=" + std::to_string(sz_prec));
                CHECK_MSG(v.field_precision() >= exp.value("min_field_offset_precision", 0.75),
                          r.name + " field_precision=" + std::to_string(v.field_precision()));
                // Lower-bound estimates must NEVER overestimate true PDB sizeof!
                CHECK_MSG(v.sizeof_bound_valid == v.sizeof_bound_claims,
                          r.name + " lower-bound sizeof overestimated true PDB sizeof!");
            }
        }
    }
    CHECK_MSG(baseline_targets_verified == 6,
              "Expected all 6 controlled baseline targets to execute; ran " + std::to_string(baseline_targets_verified));

    if (has_dia) {
        CHECK_MSG(!summary.aggregate_calibration.empty(), "Aggregate calibration buckets were empty");
        if (!summary.aggregate_calibration.empty() && baseline.contains("calibration_thresholds")) {
            const auto& high_bucket = summary.aggregate_calibration.back(); // [90% - 100%]
            CHECK_MSG(high_bucket.total_predictions > 0, "Expected >0 predictions in 90-100% calibration bucket");
            const double min_acc = baseline["calibration_thresholds"].value("min_high_confidence_bucket_accuracy", 0.90);
            const double max_ece = baseline["calibration_thresholds"].value("max_expected_calibration_error", 0.12);
            CHECK_MSG(high_bucket.empirical_accuracy() >= min_acc,
                      "90-100% bucket empirical accuracy=" + std::to_string(high_bucket.empirical_accuracy()));
            CHECK_MSG(summary.aggregate_ece <= max_ece,
                      "Aggregate ECE=" + std::to_string(summary.aggregate_ece));
        }
    }

    // =========================================================================
    // 3. v3 SECURITY SURFACE, MULTI-SIGNAL DRIVER CLASSIFICATION, EVOLUTION & PATCH LAB
    // =========================================================================
    // 3A. Verify PE Security Mitigations distinguish Metadata vs Structural Verification vs Enforcement
    CHECK(session.model.security.evaluated);
    CHECK(session.model.security.driver.role == archaeologist::BinaryRole::UserModePE);
    CHECK(!session.model.security.mitigations.empty());
    for (const auto& mit : session.model.security.mitigations) {
        CHECK(!mit.metadata_claim.empty());
        CHECK(!mit.structural_evidence.empty());
        CHECK(!mit.enforcement_note.empty());
    }
    for (const auto& sec_info : session.model.security.sections) {
        CHECK(sec_info.shannon_entropy >= 0.0 && sec_info.shannon_entropy <= 8.01);
        CHECK(!sec_info.is_rwx);
    }

    // 3B. Verify IMAGE_SUBSYSTEM_NATIVE alone is NOT misclassified as a Kernel Driver!
    const auto native_user_exe = bin_dir / "SampleNativeUserNT.exe";
    CHECK_MSG(std::filesystem::exists(native_user_exe), native_user_exe.string());
    if (std::filesystem::exists(native_user_exe)) {
        archaeologist::AnalysisPipeline nat_pipe;
        archaeologist::AnalysisSession nat_sess;
        archaeologist::PipelineOptions nat_opts;
        nat_opts.binary_path = native_user_exe;
        CHECK_MSG(nat_pipe.run(nat_opts, nat_sess, &err), err);
        CHECK(nat_sess.model.security.driver.pe_subsystem == IMAGE_SUBSYSTEM_NATIVE);
        CHECK_MSG(nat_sess.model.security.driver.role == archaeologist::BinaryRole::NativeUserModeNT,
                  "IMAGE_SUBSYSTEM_NATIVE binary with only ntdll.dll must NOT be misclassified as a kernel driver!");
        CHECK(!nat_sess.model.security.driver.is_kernel_driver());
    }

    // 3C. Verify WDM Kernel Driver Surface, GsDriverEntry Unwrap, IRP Dispatch & CTL_CODE IOCTL Decoding
    const auto mock_drv_sys = bin_dir / "SampleMockDriver.sys";
    CHECK_MSG(std::filesystem::exists(mock_drv_sys), mock_drv_sys.string());
    if (std::filesystem::exists(mock_drv_sys)) {
        archaeologist::AnalysisPipeline drv_pipe;
        archaeologist::AnalysisSession drv_sess;
        archaeologist::PipelineOptions drv_opts;
        drv_opts.binary_path = mock_drv_sys;
        CHECK_MSG(drv_pipe.run(drv_opts, drv_sess, &err), err);

        const auto& drv = drv_sess.model.security.driver;
        CHECK(drv.is_kernel_driver());
        CHECK(drv.role == archaeologist::BinaryRole::KernelDriver_WDM);
        CHECK(drv.real_driver_entry_rva != 0);
        CHECK(drv.driver_unload_rva != 0);

        bool found_dev_obj = false;
        bool found_symlink = false;
        for (const auto& di : drv.device_interfaces) {
            if (di.path == "\\Device\\SampleGuardDrv" && di.kind == "Device Object") found_dev_obj = true;
            if (di.path == "\\DosDevices\\SampleGuardDrv" && di.kind == "Symbolic Link") found_symlink = true;
        }
        CHECK_MSG(found_dev_obj, "Expected UTF-16LE \\Device\\SampleGuardDrv discovery");
        CHECK_MSG(found_symlink, "Expected UTF-16LE \\DosDevices\\SampleGuardDrv discovery");

        bool found_irp_device_ctl = false;
        for (const auto& sl : drv.dispatch_slots) {
            if (sl.irp_major_index == 14 && sl.irp_major_name == "IRP_MJ_DEVICE_CONTROL" && sl.handler_rva != 0) {
                found_irp_device_ctl = true;
            }
        }
        CHECK_MSG(found_irp_device_ctl, "Expected DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] recovery");

        bool found_buffered_ioctl = false;
        bool found_neither_ioctl = false;
        for (const auto& io : drv.ioctls) {
            if (io.ioctl_code == 0x80006004u && io.transfer_method == "METHOD_BUFFERED" &&
                io.required_access == "FILE_READ_ACCESS") {
                found_buffered_ioctl = true;
            }
            if (io.ioctl_code == 0x8000200Bu && io.transfer_method == "METHOD_NEITHER" &&
                io.required_access == "FILE_ANY_ACCESS" && io.risk_note.find("HIGH RISK") != std::string::npos) {
                found_neither_ioctl = true;
            }
        }
        CHECK_MSG(found_buffered_ioctl, "Expected decoded CTL_CODE 0x80006004 (METHOD_BUFFERED, FILE_READ_ACCESS)");
        CHECK_MSG(found_neither_ioctl, "Expected decoded CTL_CODE 0x8000200B (METHOD_NEITHER, FILE_ANY_ACCESS, HIGH RISK)");
        CHECK_MSG(drv.ioctls.size() == 2, "Expected exact 2 decoded IOCTLs with 0 64-bit constant false positives");

        bool found_rdtsc_cap = false;
        for (const auto& cap : drv_sess.model.security.capabilities) {
            if (cap.capability.find("timestamp counter") != std::string::npos && cap.instruction_rva != 0) {
                found_rdtsc_cap = true;
            }
        }
        CHECK_MSG(found_rdtsc_cap, "Expected RVA-cited RDTSC capability finding in SampleMockDriver.sys");
    }

    // 3D. Verify Architecture-Aware Binary Evolution Differ (SampleGameEngine v1 -> v2) & IDA Annotation Export
    const auto stripped_v2_dll = bin_dir / "stripped" / "SampleGameEngine_v2_stripped.dll";
    CHECK_MSG(std::filesystem::exists(stripped_v2_dll), stripped_v2_dll.string());
    if (std::filesystem::exists(stripped_v2_dll)) {
        archaeologist::AnalysisPipeline pipe_v2;
        archaeologist::AnalysisSession sess_v2;
        archaeologist::PipelineOptions opts_v2;
        opts_v2.binary_path = stripped_v2_dll;
        opts_v2.auto_load_adjacent_pdb = false;
        CHECK_MSG(pipe_v2.run(opts_v2, sess_v2, &err), err);

        const auto evo = archaeologist::BinaryEvolutionDiffer::compare(session, sess_v2);
        CHECK_MSG(evo.classes_added >= 1, "Expected Engine::CTelemetryService detected as Added");
        CHECK_MSG(evo.classes_modified >= 3, "Expected CEntityManager, CPlayer, and CWeaponSystem detected as Modified");
        CHECK_MSG(evo.abi_breaking_classes >= 3, "Expected >=3 ABI-breaking class evolutions");
        CHECK_MSG(evo.vtables_modified >= 1, "Expected CWeaponSystem VTable expansion detected");
        CHECK_MSG(evo.functions_modified >= 1, "Expected function implementation & dependency evolution detected");

        bool saw_telemetry_added = false;
        bool saw_mgr_new_dep = false;
        for (const auto& cd : evo.class_diffs) {
            if (cd.class_name == "Engine::CTelemetryService" && cd.kind == archaeologist::DiffChangeKind::Added) {
                saw_telemetry_added = true;
            }
            if (cd.class_name == "Engine::CEntityManager") {
                CHECK(cd.old_sizeof == 0x28 && cd.new_sizeof == 0x30);
                for (const auto& rd : cd.relation_deltas) {
                    if (rd.find("Engine::CTelemetryService") != std::string::npos) saw_mgr_new_dep = true;
                }
            }
        }
        CHECK_MSG(saw_telemetry_added, "Expected Engine::CTelemetryService in class_diffs");
        CHECK_MSG(saw_mgr_new_dep, "Expected CEntityManager -> CTelemetryService new dependency delta");

        const auto evo_out = bin_dir / "test_bench_scratch" / "evo_diff_test";
        CHECK_MSG(archaeologist::BinaryEvolutionDiffer::write_reports(evo, evo_out, &err), err);
        CHECK(std::filesystem::exists(evo_out / "evolution_report.md"));
        CHECK(std::filesystem::exists(evo_out / "evolution_diff.json"));

        // Verify IDA annotation & security JSON bundles are emitted by ProjectExporter
        archaeologist::ExportOptions eopts;
        eopts.emit_html_report = false;
        const auto ida_out = bin_dir / "test_bench_scratch" / "ida_bundle_test";
        CHECK_MSG(archaeologist::ProjectExporter::export_project(sess_v2, ida_out, eopts, nullptr, &err), err);
        CHECK(std::filesystem::exists(ida_out / "metadata" / "ida_annotations.json"));
        CHECK(std::filesystem::exists(ida_out / "metadata" / "security_surface.json"));
    }

    // 3E. Verify Controlled Patch Lab (SHA-256 Verification, Instruction-Aligned NOP, CheckSum & Exact Revert)
    {
        CHECK(!pipeline.pe_image().exports().empty());
        const uint32_t target_fn_rva = pipeline.pe_image().exports().front().rva;
        archaeologist::PatchHunk hunk;
        CHECK_MSG(archaeologist::ControlledPatchLab::create_instruction_aligned_nop_hunk(
                      pipeline.pe_image(), target_fn_rva, 4, "Test fault-injection NOP hunk", hunk, &err),
                  err);
        CHECK(hunk.expected_original_bytes.size() >= 4);
        CHECK(hunk.expected_original_bytes.size() == hunk.patched_bytes.size());

        archaeologist::PatchManifest manifest;
        manifest.target_file_name = stripped_dll.filename().string();
        manifest.original_sha256 = archaeologist::ControlledPatchLab::compute_sha256_hex(pipeline.pe_image().raw_bytes());
        manifest.notes = "Automated round-trip Controlled Patch Lab test";
        manifest.hunks.push_back(hunk);
        CHECK(manifest.original_sha256.size() == 64);

        const auto patch_dir = bin_dir / "test_bench_scratch" / "patch_lab_test";
        const auto manifest_path = patch_dir / "test.archpatch";
        const auto patched_dll = patch_dir / "SampleGameEngine_patched.dll";
        const auto restored_dll = patch_dir / "SampleGameEngine_restored.dll";

        CHECK_MSG(archaeologist::ControlledPatchLab::save_manifest(manifest, manifest_path, &err), err);
        archaeologist::PatchManifest loaded_manifest;
        CHECK_MSG(archaeologist::ControlledPatchLab::load_manifest(manifest_path, loaded_manifest, &err), err);

        // Must refuse destructive in-place overwrite of source binary!
        std::string expected_refusal;
        CHECK(!archaeologist::ControlledPatchLab::apply_manifest(stripped_dll, loaded_manifest, stripped_dll, &expected_refusal));

        CHECK_MSG(archaeologist::ControlledPatchLab::apply_manifest(stripped_dll, loaded_manifest, patched_dll, &err), err);
        const std::string patched_sha = archaeologist::ControlledPatchLab::compute_file_sha256_hex(patched_dll, &err);
        CHECK(patched_sha != manifest.original_sha256);

        // Verify updated PE OptionalHeader.CheckSum matches computed RFC-1071 PE checksum!
        archaeologist::PEImage patched_pe;
        CHECK_MSG(patched_pe.load(patched_dll, &err), err);
        archaeologist::AnalysisSession patched_sess;
        archaeologist::SecuritySurfaceAnalyzer::analyze(patched_pe, patched_sess);
        CHECK(patched_sess.model.security.pe_checksum_header == patched_sess.model.security.pe_checksum_computed);

        // Revert and verify byte-exact SHA-256 restoration!
        CHECK_MSG(archaeologist::ControlledPatchLab::revert_and_verify(
                      patched_dll, loaded_manifest, restored_dll,
                      session.model.security.pe_checksum_header, &err),
                  err);
        const std::string restored_sha = archaeologist::ControlledPatchLab::compute_file_sha256_hex(restored_dll, &err);
        CHECK_MSG(restored_sha == manifest.original_sha256,
                  "Restored binary SHA-256 must match original binary byte-for-byte!");
    }

    // =========================================================================
    // 4. v3.1 BASIC-BLOCK CFG, /GR- STRIPPED EVOLUTION & MULTI-MODULE ECOSYSTEM
    // =========================================================================
    // 4A. Verify Basic-Block CFG & Address-Invariant Structural Fingerprinting
    bool saw_multiblock_cfg = false;
    for (const auto& fn : session.model.functions) {
        CHECK(fn.basic_block_count >= 1);
        CHECK(fn.cyclomatic_complexity >= 1);
        CHECK(fn.cfg_topology_hash != 0);
        CHECK(archaeologist::CFGAnalyzer::compute_function_similarity(fn, fn) >= 0.999);
        if (fn.basic_block_count >= 3 && fn.cyclomatic_complexity >= 2) {
            saw_multiblock_cfg = true;
        }
    }
    CHECK_MSG(saw_multiblock_cfg, "Expected multi-block branching functions with Cyclomatic Complexity >= 2");

    // 4B. Verify LCS Header Diffs & SDK/Modding Migration Advisories on SampleGameEngine v1 -> v2
    {
        archaeologist::AnalysisPipeline p2;
        archaeologist::AnalysisSession s2;
        archaeologist::PipelineOptions o2;
        o2.binary_path = stripped_v2_dll;
        CHECK_MSG(p2.run(o2, s2, &err), err);
        const auto evo = archaeologist::BinaryEvolutionDiffer::compare(session, s2);
        bool saw_hdr_diff_and_migration = false;
        for (const auto& cd : evo.class_diffs) {
            if (cd.class_name == "Engine::CEntityManager") {
                CHECK(!cd.migration_advisories.empty());
                CHECK(!cd.header_diff_lines.empty());
                saw_hdr_diff_and_migration = true;
            }
        }
        CHECK_MSG(saw_hdr_diff_and_migration, "Expected LCS header diff & migration advisories on CEntityManager");
    }

    // 4C. Verify CFG-Backed Evolution Diff across Stripped `/GR-` (No-RTTI) Binaries!
    {
        const auto nortti_v1 = bin_dir / "corpus" / "stripped" / "Corpus_NoRTTI.dll";
        const auto nortti_v2 = bin_dir / "corpus" / "stripped" / "Corpus_NoRTTI_v2.dll";
        CHECK_MSG(std::filesystem::exists(nortti_v1), nortti_v1.string());
        CHECK_MSG(std::filesystem::exists(nortti_v2), nortti_v2.string());
        if (std::filesystem::exists(nortti_v1) && std::filesystem::exists(nortti_v2)) {
            archaeologist::AnalysisPipeline np1, np2;
            archaeologist::AnalysisSession ns1, ns2;
            archaeologist::PipelineOptions no1, no2;
            no1.binary_path = nortti_v1;
            no2.binary_path = nortti_v2;
            CHECK_MSG(np1.run(no1, ns1, &err), err);
            CHECK_MSG(np2.run(no2, ns2, &err), err);

            const auto nevo = archaeologist::BinaryEvolutionDiffer::compare(ns1, ns2);
            CHECK_MSG(nevo.nortti_cfg_matched_classes >= 4,
                      "Expected >=4 stripped /GR- AnonClass instances paired across versions via CFG+VTable similarity!");
            CHECK_MSG(nevo.classes_modified >= 1 && nevo.abi_breaking_classes >= 1,
                      "Expected modified /GR- CAudioBus AnonClass sizeof 0x18->0x20 ABI break detected without RTTI!");
        }
    }

    // 4D. Verify Multi-Module Ecosystem Graph (`SampleGameClient.exe` -> `SampleGameEngine.dll` + `SampleMockDriver.sys`)
    {
        const auto client_exe = bin_dir / "SampleGameClient.exe";
        const auto engine_dll = bin_dir / "SampleGameEngine.dll";
        const auto driver_sys = bin_dir / "SampleMockDriver.sys";
        CHECK_MSG(std::filesystem::exists(client_exe), client_exe.string());
        if (std::filesystem::exists(client_exe) && std::filesystem::exists(engine_dll) && std::filesystem::exists(driver_sys)) {
            archaeologist::EcosystemReport eco;
            CHECK_MSG(archaeologist::EcosystemAnalyzer::analyze_modules(
                          {client_exe, engine_dll, driver_sys}, eco, &err),
                      err);
            CHECK(eco.modules.size() == 3);

            bool saw_pe_import_export = false;
            bool saw_dynamic_getproc = false;
            bool saw_dev_symlink_link = false;
            bool saw_user_to_kernel_ioctl = false;
            bool saw_nt_stack_ioctl = false;
            for (const auto& l : eco.links) {
                if (l.kind == archaeologist::CrossModuleLinkKind::ImportExportSymbol &&
                    l.certainty == archaeologist::LinkCertainty::Confirmed &&
                    l.from_module == "SampleGameClient.exe" && l.to_module == "SampleGameEngine.dll" &&
                    l.artifact_name == "BootSampleEngine") {
                    saw_pe_import_export = true;
                }
                if (l.kind == archaeologist::CrossModuleLinkKind::DynamicImportSymbol &&
                    l.certainty == archaeologist::LinkCertainty::Possible &&
                    l.from_module == "SampleGameClient.exe" && l.to_module == "SampleGameEngine.dll" &&
                    l.artifact_name == "BootSampleEngine") {
                    saw_dynamic_getproc = true;
                }
                if (l.kind == archaeologist::CrossModuleLinkKind::UserToKernelDeviceLink &&
                    l.from_module == "SampleGameClient.exe" && l.to_module == "SampleMockDriver.sys") {
                    saw_dev_symlink_link = true;
                }
                if (l.kind == archaeologist::CrossModuleLinkKind::UserToKernelIoctl &&
                    l.certainty == archaeologist::LinkCertainty::Confirmed &&
                    l.from_module == "SampleGameClient.exe" && l.to_module == "SampleMockDriver.sys" &&
                    l.artifact_name.find("0x80006004") != std::string::npos) {
                    saw_user_to_kernel_ioctl = true;
                }
                if (l.kind == archaeologist::CrossModuleLinkKind::UserToKernelIoctl &&
                    l.certainty == archaeologist::LinkCertainty::Confirmed &&
                    l.from_module == "SampleGameClient.exe" && l.to_module == "SampleMockDriver.sys" &&
                    l.artifact_name.find("0x8000200B") != std::string::npos &&
                    l.evidence.find("NtDeviceIoControlFile") != std::string::npos) {
                    saw_nt_stack_ioctl = true;
                }
            }
            CHECK_MSG(saw_pe_import_export, "Expected Confirmed SampleGameClient.exe -> SampleGameEngine.dll!BootSampleEngine link");
            CHECK_MSG(saw_dynamic_getproc, "Expected Possible GetProcAddress(\"BootSampleEngine\") dynamic import link");
            CHECK_MSG(saw_dev_symlink_link, "Expected SampleGameClient.exe \\\\.\\SampleGuardDrv -> SampleMockDriver.sys link");
            CHECK_MSG(saw_user_to_kernel_ioctl, "Expected DeviceIoControl(0x80006004) -> SampleMockDriver.sys handler link");
            CHECK_MSG(saw_nt_stack_ioctl, "Expected NtDeviceIoControlFile(0x8000200B via [rsp+0x28]) -> SampleMockDriver.sys METHOD_NEITHER link");
        }
    }

    // -------------------------------------------------------------------------
    // 5. v3.2 Trustworthiness: Adversarial CFG, VTable Reorder, Hungarian Ambiguity,
    //    Tri-State Unknown ABI Verdict & Malformed-PE Parser Fuzz Resilience
    // -------------------------------------------------------------------------
    // 5A. Adversarial CFG (Dominators, Nested Loops >= 2, Large Function > 400 insns) & VTable Slot Reordering
    {
        const auto adv_v1 = bin_dir / "corpus" / "stripped" / "AdversarialCFG_v1.dll";
        const auto adv_v2 = bin_dir / "corpus" / "stripped" / "AdversarialCFG_v2.dll";
        CHECK_MSG(std::filesystem::exists(adv_v1), adv_v1.string());
        CHECK_MSG(std::filesystem::exists(adv_v2), adv_v2.string());
        if (std::filesystem::exists(adv_v1) && std::filesystem::exists(adv_v2)) {
            archaeologist::AnalysisPipeline ap1, ap2;
            archaeologist::AnalysisSession as1, as2;
            archaeologist::PipelineOptions ao1, ao2;
            ao1.binary_path = adv_v1;
            ao2.binary_path = adv_v2;
            CHECK_MSG(ap1.run(ao1, as1, &err), err);
            CHECK_MSG(ap2.run(ao2, as2, &err), err);

            bool saw_nested_loop = false;
            bool saw_large_fn = false;
            bool saw_wl_colors = false;
            for (const auto& fn : as1.model.functions) {
                if (fn.max_loop_depth >= 2) saw_nested_loop = true;
                if (fn.instruction_count > 400 || fn.basic_block_count >= 15) saw_large_fn = true;
                if (fn.wl_block_colors.size() >= 4) saw_wl_colors = true;
            }
            CHECK_MSG(saw_nested_loop, "Expected Cooper-Harvey-Kennedy dominator loop analysis to detect max_loop_depth >= 2");
            CHECK_MSG(saw_large_fn, "Expected large function (>400 insns / >=15 BBs) decoded without 380-instruction truncation");
            CHECK_MSG(saw_wl_colors, "Expected 2-round Weisfeiler-Lehman refined block colors populated");

            // Silent VTable slot reordering: same slot count (3 == 3), swapped vslot#1 <-> vslot#2!
            const auto aevo = archaeologist::BinaryEvolutionDiffer::compare(as1, as2);
            bool saw_vtable_reorder = false;
            for (const auto& cd : aevo.class_diffs) {
                if (cd.class_name.find("CReorderTarget") != std::string::npos) {
                    CHECK(cd.old_vtable_slots == cd.new_vtable_slots);
                    CHECK(cd.abi_status == archaeologist::ABICompatibilityStatus::ABIBreaking);
                    for (const auto& vs : cd.vtable_slot_diffs) {
                        if (vs.kind == archaeologist::VTableSlotDiffKind::Reordered) {
                            saw_vtable_reorder = true;
                        }
                    }
                }
            }
            CHECK_MSG(saw_vtable_reorder, "Expected silent VTable slot reordering detected even when slot count is unchanged!");
            CHECK(aevo.compatibility_score < 100.0);
        }
    }

    // 5B. Hungarian Global Bipartite Matching & Ambiguity Margin (`UncertainMatch`) on Twin /GR- Classes
    {
        const auto an1 = bin_dir / "corpus" / "stripped" / "AdversarialCFG_NoRTTI_v1.dll";
        const auto an2 = bin_dir / "corpus" / "stripped" / "AdversarialCFG_NoRTTI_v2.dll";
        if (std::filesystem::exists(an1) && std::filesystem::exists(an2)) {
            archaeologist::AnalysisPipeline p1, p2;
            archaeologist::AnalysisSession s1, s2;
            archaeologist::PipelineOptions o1, o2;
            o1.binary_path = an1;
            o2.binary_path = an2;
            CHECK_MSG(p1.run(o1, s1, &err), err);
            CHECK_MSG(p2.run(o2, s2, &err), err);

            const auto nevo = archaeologist::BinaryEvolutionDiffer::compare(s1, s2);
            CHECK_MSG(nevo.nortti_cfg_matched_classes >= 2, "Expected Hungarian matcher to pair /GR- classes");
            CHECK_MSG(nevo.uncertain_nortti_matches >= 1,
                      "Expected competing structurally identical twin /GR- classes to trigger UncertainMatch ambiguity margin!");
        }
    }

    // 5C. Tri-State ABI Verdict: Unknown (0) -> Known size MUST NOT produce a false ABI Break!
    {
        archaeologist::AnalysisSession s_old, s_new;
        s_old.model.binary.file_name = "Synthetic_v1.dll";
        s_new.model.binary.file_name = "Synthetic_v2.dll";
        archaeologist::ReconstructedClass c_old, c_new;
        c_old.key = "Synth::CUnknownSize";
        c_old.full_demangled_name = "Synth::CUnknownSize";
        c_old.short_name = "CUnknownSize";
        c_old.has_rtti = true;
        c_old.domain = archaeologist::ClassDomain::Application;
        c_old.inferred_size = 0; // Unknown in v1!

        c_new = c_old;
        c_new.inferred_size = 0x40; // Known in v2!

        s_old.model.classes.push_back(c_old);
        s_new.model.classes.push_back(c_new);
        s_old.model.rebuild_indices();
        s_new.model.rebuild_indices();

        const auto sevo = archaeologist::BinaryEvolutionDiffer::compare(s_old, s_new);
        CHECK(sevo.abi_breaking_classes == 0);
        CHECK(sevo.abi_unknown_classes == 1);
        CHECK(sevo.class_diffs.size() == 1);
        if (!sevo.class_diffs.empty()) {
            CHECK(sevo.class_diffs[0].abi_status == archaeologist::ABICompatibilityStatus::Unknown);
            CHECK(!sevo.class_diffs[0].is_abi_breaking);
        }
    }

    // 5D. Malformed PE Parser Resilience & Deterministic Fuzzing (Zero Crashes / Safe Rejection)
    {
        std::string perr;
        archaeologist::PEImage pe_bad;
        CHECK(!pe_bad.load_from_memory({}, "empty.bin", &perr));
        CHECK(!pe_bad.load_from_memory(std::vector<uint8_t>(32, 0x41), "garbage32.bin", &perr));

        // Valid MZ magic but out-of-bounds e_lfanew
        std::vector<uint8_t> bad_lfanew(128, 0);
        bad_lfanew[0] = 'M'; bad_lfanew[1] = 'Z';
        bad_lfanew[0x3C] = 0xFF; bad_lfanew[0x3D] = 0xFF; bad_lfanew[0x3E] = 0x7F;
        CHECK(!pe_bad.load_from_memory(bad_lfanew, "bad_lfanew.bin", &perr));

        // Minimal PE32+ with one section (RVA 0x1000 -> file 0x200) holding `payload` as the given data directory
        auto make_pe = [](size_t dir_index, uint32_t dir_size, const void* payload, size_t payload_size) {
            std::vector<uint8_t> img(0x400, 0);
            IMAGE_DOS_HEADER dos{};
            dos.e_magic = IMAGE_DOS_SIGNATURE;
            dos.e_lfanew = 0x40;
            IMAGE_NT_HEADERS64 nt{};
            nt.Signature = IMAGE_NT_SIGNATURE;
            nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            nt.FileHeader.NumberOfSections = 1;
            nt.FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
            nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
            nt.OptionalHeader.SizeOfImage = 0x2000;
            nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
            nt.OptionalHeader.DataDirectory[dir_index] = {0x1000, dir_size};
            IMAGE_SECTION_HEADER sec{};
            sec.VirtualAddress = 0x1000;
            sec.Misc.VirtualSize = 0x200;
            sec.PointerToRawData = 0x200;
            sec.SizeOfRawData = 0x200;
            std::memcpy(img.data(), &dos, sizeof(dos));
            std::memcpy(img.data() + 0x40, &nt, sizeof(nt));
            std::memcpy(img.data() + 0x40 + sizeof(nt), &sec, sizeof(sec));
            std::memcpy(img.data() + 0x200, payload, payload_size);
            return img;
        };

        // Relocation block whose size wraps 32-bit arithmetic back to the previous block (used to loop forever)
        {
            const IMAGE_BASE_RELOCATION blocks[2] = {{0x1000, 8}, {0x1000, 0xFFFFFFF8u}};
            archaeologist::PEImage reloc_pe;
            CHECK_MSG(reloc_pe.load_from_memory(
                          make_pe(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0x100, blocks, sizeof(blocks)), "reloc_wrap.bin", &perr),
                      perr);
        }

        // CodeView entries whose offset + size wraps 32 bits (used to read out of bounds)
        {
            IMAGE_DEBUG_DIRECTORY dbg[2]{};
            dbg[0].Type = IMAGE_DEBUG_TYPE_CODEVIEW;
            dbg[0].PointerToRawData = 0xFFFFFF00u;
            dbg[0].SizeOfData = 0x200;
            dbg[1].Type = IMAGE_DEBUG_TYPE_CODEVIEW;
            dbg[1].AddressOfRawData = 0x1100;
            dbg[1].SizeOfData = 0xFFFFFFF0u;
            archaeologist::PEImage debug_pe;
            CHECK_MSG(debug_pe.load_from_memory(
                          make_pe(IMAGE_DIRECTORY_ENTRY_DEBUG, sizeof(dbg), dbg, sizeof(dbg)), "debug_wrap.bin", &perr),
                      perr);
        }

        // Deterministic byte-mutation fuzzing of a real PE image (64 mutated variants)
        const auto& real_bytes = pipeline.pe_image().raw_bytes();
        CHECK(real_bytes.size() > 1024);
        uint32_t rng = 0xC0FFEE42u;
        auto next_rand = [&]() -> uint32_t {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            return rng;
        };
        uint32_t fuzz_survived = 0;
        for (int iter = 0; iter < 64; ++iter) {
            std::vector<uint8_t> mut = real_bytes;
            if (iter % 4 == 0) {
                // Truncate at random header/section boundary
                mut.resize(next_rand() % 1024u);
            } else {
                // Mutate 12 bytes in headers & directory tables
                for (int k = 0; k < 12; ++k) {
                    const size_t pos = next_rand() % std::min<size_t>(mut.size(), 2048);
                    mut[pos] = static_cast<uint8_t>(next_rand() & 0xFFu);
                }
            }
            archaeologist::PEImage fuzz_pe;
            (void)fuzz_pe.load_from_memory(std::move(mut), "fuzz_iter.pe", &perr);
            ++fuzz_survived;
        }
        CHECK(fuzz_survived == 64);
    }

    // -------------------------------------------------------------------------
    // 6. Archaeologist v4: Typed IR, Zydis Lifting, SSA/Dataflow, CFG Structuring,
    //    C++ AST/Codegen, Full ProjectGenerator & Live CMake/MSVC BuildValidator
    // -------------------------------------------------------------------------
    {
        const auto v4_dll = bin_dir / "stripped" / "V4ReconCorpus_stripped.dll";
        CHECK_MSG(std::filesystem::exists(v4_dll), v4_dll.string());
        if (std::filesystem::exists(v4_dll)) {
            archaeologist::AnalysisPipeline vp;
            archaeologist::AnalysisSession vs;
            archaeologist::PipelineOptions vo;
            vo.binary_path = v4_dll;
            CHECK_MSG(vp.run(vo, vs, &err), err);

            // 6A. Run full v4 ReconstructionPipeline across V4ReconCorpus_stripped.dll
            const auto recon = archaeologist::ReconstructionPipeline::run(vp.pe_image(), vs);
            CHECK_MSG(recon.total_functions_reconstructed >= 6,
                      "Expected >=6 reconstructed functions in V4ReconCorpus_stripped.dll");
            CHECK(recon.total_lifted_instructions > 50);
            CHECK(recon.mean_confidence >= 0.65);

            // 6B. Verify SSA + Dataflow + Structured Control Flow (`if` / `while`) & `this->... += ...` idiom
            bool saw_compound_member_add = false;
            bool saw_structured_if = false;
            bool saw_structured_loop = false;
            bool saw_explicit_unsupported_diag = false;

            for (const auto& cf : recon.functions) {
                const std::string code = archaeologist::CppCodegen::emit_function(cf);
                if (code.find("this->") != std::string::npos && code.find("+=") != std::string::npos) {
                    saw_compound_member_add = true;
                }
                if (code.find("if (") != std::string::npos) {
                    saw_structured_if = true;
                }
                if (code.find("while (") != std::string::npos) {
                    saw_structured_loop = true;
                }
                if (cf.unsupported_instructions > 0 && code.find("[UNSUPPORTED @") != std::string::npos) {
                    saw_explicit_unsupported_diag = true;
                }
            }
            CHECK_MSG(saw_compound_member_add, "Expected CCombatActor::ApplyHealthDelta reconstructed as `this->field += ...`");
            CHECK_MSG(saw_structured_if, "Expected structured `if (...)` control flow reconstructed from CFG");
            CHECK_MSG(saw_structured_loop, "Expected structured `while (...)` loop reconstructed from CFG");
            CHECK_MSG(saw_explicit_unsupported_diag, "Expected unlifted instructions explicitly preserved with `[UNSUPPORTED @ 0x...]` provenance");

            // 6C. Verify SSA Builder & Dataflow Analyzer directly on a lifted function
            if (!vs.model.functions.empty()) {
                auto ir = archaeologist::InstructionLifter::lift_function(vp.pe_image(), vs, vs.model.functions.front());
                CHECK(!ir.blocks.empty());
                const auto ssa_stats = archaeologist::SSABuilder::construct_ssa(ir);
                CHECK(ir.is_ssa);
                (void)ssa_stats;
                const auto df_stats = archaeologist::DataflowAnalyzer::analyze_and_optimize(ir);
                (void)df_stats;
            }

            // 6D. Generate full v4 ReconstructedProject/ and verify every required directory & metadata JSON
            const auto proj_dir = bin_dir / "v4_test_reconstructed_project";
            std::error_code ec;
            std::filesystem::remove_all(proj_dir, ec);
            archaeologist::GeneratedProjectSummary gsum;
            CHECK_MSG(archaeologist::ProjectGenerator::generate_project(
                          vp.pe_image(), vs, recon, proj_dir, gsum, {}, &err),
                      err);
            CHECK(gsum.class_headers_written >= 1);
            CHECK(gsum.class_sources_written >= 1);
            CHECK(std::filesystem::exists(proj_dir / "CMakeLists.txt"));
            CHECK(std::filesystem::exists(proj_dir / "README.md"));
            CHECK(std::filesystem::exists(proj_dir / "include" / "reconstructed" / "types" / "common_types.hpp"));
            CHECK(std::filesystem::exists(proj_dir / "include" / "reconstructed" / "imports" / "external_imports.hpp"));
            CHECK(std::filesystem::exists(proj_dir / "src" / "globals.cpp"));
            CHECK(std::filesystem::exists(proj_dir / "metadata" / "binary.json"));
            CHECK(std::filesystem::exists(proj_dir / "metadata" / "classes.json"));
            CHECK(std::filesystem::exists(proj_dir / "metadata" / "functions.json"));
            CHECK(std::filesystem::exists(proj_dir / "metadata" / "evidence.json"));
            CHECK(std::filesystem::exists(proj_dir / "metadata" / "unresolved.json"));
            CHECK(std::filesystem::exists(proj_dir / "reports" / "reconstruction.md"));

            // 6E. Live BuildValidator: configure & compile the generated CMake project with MSVC!
            const auto val = archaeologist::BuildValidator::validate_project(proj_dir, ARCHAEOLOGIST_CXX_COMPILER);
            CHECK_MSG(val.toolchain.has_cmake, "Expected CMake detected by BuildValidator");
            CHECK_MSG(val.configured_ok, "Expected generated v4 ReconstructedProject CMake configure PASS:\n" + val.raw_output);
            CHECK_MSG(val.compiled_ok, "Expected generated v4 ReconstructedProject reconstructed_lib compile PASS:\n" + val.raw_output);
            CHECK(std::filesystem::exists(proj_dir / "reports" / "compilation.md"));

            // 6F. Verify cryptographic Authenticode PKCS#7 / WinVerifyTrust on signed Microsoft production DLL (`msdia140.dll`)
            const auto signed_dll = bin_dir / "msdia140.dll";
            if (std::filesystem::exists(signed_dll)) {
                archaeologist::AnalysisPipeline sp;
                archaeologist::AnalysisSession ss;
                archaeologist::PipelineOptions so;
                so.binary_path = signed_dll;
                CHECK_MSG(sp.run(so, ss, &err), err);
                CHECK(ss.model.security.authenticode.has_signature_blob);
                CHECK_MSG(ss.model.security.authenticode.wintrust_verified,
                          "Expected WinVerifyTrust PASS on Microsoft-signed msdia140.dll: " + ss.model.security.authenticode.trust_summary);
                CHECK_MSG(!ss.model.security.authenticode.signer_subject.empty(),
                          "Expected PKCS#7 signer subject extracted from msdia140.dll");
            }
        }
    }

    if (g_failures == 0) {
        std::cout << "[PASS] Executed " << g_checks << " assertions across " << summary.results.size()
                  << " targets (" << g_skips << " skipped).\n";
        return 0;
    }
    std::cerr << "[FAILED] " << g_failures << " of " << g_checks << " check(s) failed ("
              << g_skips << " skipped).\n";
    return 1;
}

#include "archaeologist/benchmark_engine.hpp"
#include "archaeologist/disasm_analyzer.hpp"
#include "archaeologist/ida_importer.hpp"
#include "archaeologist/intelligence_analyzer.hpp"
#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/pipeline.hpp"
#include "archaeologist/project_exporter.hpp"

#include <nlohmann/json.hpp>
#include <windows.h>

#include <cstdlib>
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

    if (g_failures == 0) {
        std::cout << "[PASS] Executed " << g_checks << " assertions across " << summary.results.size()
                  << " targets (" << g_skips << " skipped).\n";
        return 0;
    }
    std::cerr << "[FAILED] " << g_failures << " of " << g_checks << " check(s) failed ("
              << g_skips << " skipped).\n";
    return 1;
}

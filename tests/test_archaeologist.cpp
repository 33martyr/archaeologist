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

int g_failures = 0;

void check_cond(bool cond, const char* expr, int line, const std::string& detail = {}) {
    if (!cond) {
        std::cerr << "[FAIL] Line " << line << ": " << expr;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) check_cond((expr), #expr, __LINE__)
#define CHECK_MSG(expr, msg) check_cond((expr), #expr, __LINE__, (msg))

std::filesystem::path get_exe_dir() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return std::filesystem::path(buf).parent_path();
}

} // namespace

int main() {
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

    for (const auto& r : summary.results) {
        CHECK_MSG(r.succeeded, "Failed analyzing " + r.name);
        CHECK_MSG(r.invalid_vtable_targets == 0, r.name + " had vtable slots outside executable code!");
        CHECK_MSG(r.overlapping_field_errors == 0, r.name + " had overlapping reconstructed member fields!");
        if (r.headers_compile_tested) {
            CHECK_MSG(r.headers_compile_clean,
                      "MSVC cl.exe /std:c++20 /Zs header compilation failed on " + r.name);
        }

        if (baseline.contains("targets") && baseline["targets"].contains(r.name)) {
            const auto& exp = baseline["targets"][r.name];
            CHECK_MSG(r.app_classes >= exp.value("min_app_classes", 1u),
                      r.name + " app_classes=" + std::to_string(r.app_classes));
            if (exp.contains("min_nortti_classes")) {
                CHECK_MSG(r.nortti_classes >= exp.value("min_nortti_classes", 1u),
                          r.name + " nortti_classes=" + std::to_string(r.nortti_classes));
            }
            if (r.has_pdb_ground_truth && archaeologist::PDBEnricher::is_supported()) {
                const auto& v = r.validation;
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

    if (archaeologist::PDBEnricher::is_supported() && !summary.aggregate_calibration.empty()) {
        const auto& high_bucket = summary.aggregate_calibration.back(); // [90% - 100%]
        if (high_bucket.total_predictions > 0 && baseline.contains("calibration_thresholds")) {
            const double min_acc = baseline["calibration_thresholds"].value("min_high_confidence_bucket_accuracy", 0.85);
            const double max_ece = baseline["calibration_thresholds"].value("max_expected_calibration_error", 0.22);
            CHECK_MSG(high_bucket.empirical_accuracy() >= min_acc,
                      "90-100% bucket empirical accuracy=" + std::to_string(high_bucket.empirical_accuracy()));
            CHECK_MSG(summary.aggregate_ece <= max_ece,
                      "Aggregate ECE=" + std::to_string(summary.aggregate_ece));
        }
    }

    if (g_failures == 0) {
        std::cout << "[PASS] All Binary Intelligence, 5-Regime Corpus, Calibration & Real-World DLL checks passed!\n";
        return 0;
    }
    std::cerr << "[FAILED] " << g_failures << " check(s) failed.\n";
    return 1;
}

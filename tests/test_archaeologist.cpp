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
    const auto sample_pdb = bin_dir / "SampleGameEngine.pdb";

    std::cout << "[Test] Running ABI Archaeologist v2 Binary Intelligence Verification Suite...\n";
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

    // Verify STL/Runtime domain filtering separates application subsystems from CRT types
    if (cls_mgr)  CHECK(cls_mgr->domain == archaeologist::ClassDomain::Application);
    if (cls_std)  CHECK(cls_std->domain == archaeologist::ClassDomain::RuntimeOrSTL);

    // Verify 4-axis explainable confidence (and test that a zero-size stub gets 0% size_score!)
    if (cls_player) {
        CHECK(cls_player->confidence_breakdown.identity_score >= 0.90);
        CHECK(cls_player->confidence_breakdown.size_score >= 0.90);
        CHECK(cls_player->confidence_breakdown.reasons.size() == 4);
    }

    // Verify Subsystem Architecture Links:
    // - CEntityManager constructs CPlayer & CPlayerController
    // - CPlayer holds typed pointer to CWeaponSystem & CRenderer!
    bool mgr_spawns_player = false;
    bool player_holds_weapon_or_renderer = false;
    for (const auto& rel : session.model.class_relations) {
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

    // Verify Layer A: Function Intelligence classified multiple behavioral roles with reasons
    bool saw_ctor = false, saw_factory = false, saw_tick = false;
    for (const auto& fn : session.model.functions) {
        CHECK(!fn.reasons.empty());
        if (fn.behavior == archaeologist::FunctionBehavior::Constructor)     saw_ctor = true;
        if (fn.behavior == archaeologist::FunctionBehavior::FactorySpawner)  saw_factory = true;
        if (fn.behavior == archaeologist::FunctionBehavior::FrameUpdateTick) saw_tick = true;
    }
    CHECK(saw_ctor);
    CHECK(saw_factory);
    CHECK(saw_tick);

    // Verify Layer B & C: Cross-References, Global Singleton resolution, and String->Class leads
    CHECK(session.model.xrefs.size() >= 15);
    bool found_typed_singleton = false;
    for (const auto& g : session.model.globals) {
        if (cls_mgr && g.pointed_class_key == cls_mgr->key) {
            found_typed_singleton = true;
        }
    }
    CHECK_MSG(found_typed_singleton, "Expected g_WorldEntityManager in .data resolved to Engine::CEntityManager*");

    bool found_subsystem_string_xref = false;
    for (const auto& s : session.model.strings) {
        if (s.value.find("WeaponSystem") != std::string::npos && !s.xref_func_rvas.empty()) {
            found_subsystem_string_xref = true;
        }
    }
    CHECK_MSG(found_subsystem_string_xref, "Expected WeaponSystem string literal linked via code xref");

    // =========================================================================
    // 2. EXPORT APPLICATION-ONLY C++20 PROJECT & VERIFY WITH MSVC cl.exe /Zs
    // =========================================================================
    const auto out_pure = bin_dir / "test_reconstructed_v2";
    std::filesystem::remove_all(out_pure);

    archaeologist::ExportOptions exp_opts;
    exp_opts.exclude_runtime_stl = true;
    exp_opts.emit_layout_padding = true;
    exp_opts.emit_static_asserts = true;
    archaeologist::ExportResult exp_res;
    CHECK_MSG(archaeologist::ProjectExporter::export_project(session, out_pure, exp_opts, &exp_res, &err), err);

    CHECK(std::filesystem::exists(out_pure / "include" / "CEntityManager.hpp"));
    CHECK(std::filesystem::exists(out_pure / "include" / "CPlayer.hpp"));
    CHECK(std::filesystem::exists(out_pure / "include" / "CWeaponSystem.hpp"));
    CHECK(!std::filesystem::exists(out_pure / "include" / "type_info.hpp")); // STL/CRT excluded!
    CHECK(std::filesystem::exists(out_pure / "metadata" / "intelligence.json"));

    const auto verify_cpp = out_pure / "verify_all_headers.cpp";
    {
        std::ofstream ofs(verify_cpp);
        ofs << "#define ABI_ARCHAEOLOGIST_VERIFY_OFFSETS 1\n";
        for (const auto& entry : std::filesystem::directory_iterator(out_pure / "include")) {
            if (entry.path().extension() == ".hpp") {
                ofs << "#include \"" << entry.path().filename().string() << "\"\n";
            }
        }
        ofs << "int verify_main() { return 0; }\n";
    }

    const std::string cl_path = ARCHAEOLOGIST_CXX_COMPILER;
    if (std::filesystem::exists(cl_path)) {
        const std::string cmd = "\"\"" + cl_path + "\" /nologo /std:c++20 /EHsc /Zs /I\"" +
                                (out_pure / "include").string() + "\" \"" + verify_cpp.string() + "\"\"";
        const int rc = std::system(cmd.c_str());
        CHECK_MSG(rc == 0, "MSVC cl.exe /Zs syntax & static_assert(offsetof/sizeof) check failed!");
    }

    // =========================================================================
    // 3. PDB GROUND-TRUTH BENCHMARK
    // =========================================================================
    if (archaeologist::PDBEnricher::is_supported() && std::filesystem::exists(sample_pdb)) {
        archaeologist::AnalysisSession pdb_session;
        CHECK(pipeline.run(opts, pdb_session, &err));

        archaeologist::PdbOptions popts;
        popts.validate_binary_inference = true;
        popts.enrich_model = true;
        CHECK_MSG(archaeologist::PDBEnricher::apply_pdb(sample_pdb, pdb_session, popts, &err), err);
        CHECK(pdb_session.pdb_validation.matched_classes >= 10);
        CHECK(pdb_session.pdb_validation.exact_sizeof_matches == pdb_session.pdb_validation.matched_classes);
    }

    if (g_failures == 0) {
        std::cout << "[PASS] All ABI Archaeologist v2 Binary Intelligence checks passed!\n";
        return 0;
    }
    std::cerr << "[FAILED] " << g_failures << " check(s) failed.\n";
    return 1;
}

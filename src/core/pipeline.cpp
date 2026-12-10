#include "archaeologist/pipeline.hpp"
#include "archaeologist/cfg_analyzer.hpp"
#include "archaeologist/disasm_analyzer.hpp"
#include "archaeologist/ida_importer.hpp"
#include "archaeologist/intelligence_analyzer.hpp"
#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/rtti_analyzer.hpp"
#include "archaeologist/security_surface.hpp"

#include <chrono>

namespace archaeologist {

bool AnalysisPipeline::run(const PipelineOptions& opts, AnalysisSession& session, std::string* err) {
    const auto t0 = std::chrono::steady_clock::now();

    session.model = AnalysisModel{};
    session.pdb_validation = PdbValidationReport{};
    session.loaded_pdb_path.clear();
    session.loaded_ida_json_path.clear();
    session.logs.clear();

    session.log("[PE] Loading binary: " + opts.binary_path.string());
    if (!pe_.load(opts.binary_path, err)) {
        return false;
    }

    auto& bm = session.model.binary;
    bm.file_path = opts.binary_path.string();
    bm.file_name = opts.binary_path.filename().string();
    bm.is_64bit = pe_.is_64bit();
    bm.pointer_size = pe_.pointer_size();
    bm.image_base = pe_.image_base();
    bm.image_size = pe_.image_size();
    bm.entry_point_rva = pe_.entry_point_rva();
    bm.pdb_path_hint = pe_.pdb_path_hint();
    bm.section_count = static_cast<uint32_t>(pe_.sections().size());
    bm.export_count = static_cast<uint32_t>(pe_.exports().size());
    bm.import_count = static_cast<uint32_t>(pe_.imports_by_iat_rva().size());
    bm.runtime_function_count = static_cast<uint32_t>(pe_.runtime_functions().size());

    session.log("[PE] Parsed " + std::string(bm.is_64bit ? "PE32+ (x64)" : "PE32 (x86)") +
                " image: " + std::to_string(bm.section_count) + " sections, " +
                std::to_string(bm.export_count) + " exports, " +
                std::to_string(bm.import_count) + " imports, " +
                std::to_string(bm.runtime_function_count) + " .pdata functions.");

    RTTIAnalyzer::analyze(pe_, session);
    DisasmAnalyzer::analyze(pe_, session);
    IntelligenceAnalyzer::analyze(pe_, session);
    CFGAnalyzer::analyze_all(pe_, session);
    SecuritySurfaceAnalyzer::analyze(pe_, session);

    std::filesystem::path pdb_to_use = opts.pdb_path;
    if (pdb_to_use.empty() && opts.auto_load_adjacent_pdb) {
        auto adj = opts.binary_path;
        adj.replace_extension(".pdb");
        if (std::filesystem::exists(adj)) {
            pdb_to_use = adj;
        }
    }

    if (!pdb_to_use.empty()) {
        std::string pdb_err;
        PdbOptions popts;
        popts.validate_binary_inference = opts.validate_with_pdb;
        popts.enrich_model = opts.enrich_with_pdb;
        if (!PDBEnricher::apply_pdb(pdb_to_use, session, popts, &pdb_err)) {
            session.log("[PDB Warning] " + pdb_err);
        }
    }

    if (!opts.ida_json_path.empty()) {
        std::string ida_err;
        if (!IDAImporter::import_json(opts.ida_json_path, session, &ida_err)) {
            session.log("[IDA Warning] " + ida_err);
        }
    }

    const auto t1 = std::chrono::steady_clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    session.log("[Pipeline] Reconstruction completed in " + std::to_string(ms) + " ms.");
    return true;
}

} // namespace archaeologist

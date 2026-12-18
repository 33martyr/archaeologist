#include "archaeologist/project_generator.hpp"
#include "archaeologist/cpp_codegen.hpp"
#include "archaeologist/project_exporter.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace archaeologist {

namespace {

std::string sanitize_filename(const std::string& raw) {
    std::string out;
    for (char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    if (out.empty()) out = "unnamed";
    return out;
}

bool write_text_file(const std::filesystem::path& p, const std::string& content, std::string* err) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary);
    if (!ofs) {
        if (err) *err = "Failed writing file: " + p.string();
        return false;
    }
    ofs << content;
    return true;
}

} // namespace

bool ProjectGenerator::generate_project(
    const PEImage& pe,
    const AnalysisSession& session,
    const ReconstructionResult& recon,
    const std::filesystem::path& output_dir,
    GeneratedProjectSummary& out_summary,
    const ProjectGenerationOptions& opts,
    std::string* err) {
    out_summary = GeneratedProjectSummary{};
    out_summary.root_dir = output_dir;

    const auto inc_classes   = output_dir / "include" / "reconstructed" / "classes";
    const auto inc_types     = output_dir / "include" / "reconstructed" / "types";
    const auto inc_functions = output_dir / "include" / "reconstructed" / "functions";
    const auto inc_imports   = output_dir / "include" / "reconstructed" / "imports";
    const auto src_classes   = output_dir / "src" / "classes";
    const auto src_functions = output_dir / "src" / "functions";
    const auto meta_dir      = output_dir / "metadata";
    const auto reports_dir   = output_dir / "reports";

    std::error_code ec;
    for (const auto& d : {inc_classes, inc_types, inc_functions, inc_imports, src_classes, src_functions, meta_dir, reports_dir}) {
        std::filesystem::create_directories(d, ec);
        if (ec) {
            if (err) *err = "Failed creating project directory " + d.string() + ": " + ec.message();
            return false;
        }
    }

    // 1. Common Types Header
    {
        std::string types_hpp =
            "#pragma once\n\n"
            "#include <cstddef>\n"
            "#include <cstdint>\n\n"
            "// Reconstructed ABI helper types for " + session.model.binary.file_name + "\n"
            "namespace reconstructed {\n"
            "using uptr = uintptr_t;\n"
            "using iptr = intptr_t;\n"
            "} // namespace reconstructed\n";
        const auto p = inc_types / "common_types.hpp";
        if (!write_text_file(p, types_hpp, err)) return false;
        out_summary.generated_files.push_back(p);
    }

    // 2. External Imports Compatibility Interface Header
    {
        std::ostringstream oss;
        oss << "#pragma once\n\n#include <cstdint>\n\n"
            << "// Compatibility declarations for external PE imports observed in " << session.model.binary.file_name << "\n"
            << "// NOTE: These are external dependency stubs; behavioral equivalence requires linking the real libraries.\n"
            << "namespace reconstructed::imports {\n\n";
        std::map<std::string, std::set<std::string>> by_mod;
        for (const auto& [iat, imp] : pe.imports_by_iat_rva()) {
            (void)iat;
            if (!imp.function_name.empty()) by_mod[imp.module_name].insert(imp.function_name);
        }
        for (const auto& [mod, fns] : by_mod) {
            oss << "// Module: " << mod << " (" << fns.size() << " imports)\n";
            for (const auto& f : fns) {
                oss << "//   " << f << "\n";
            }
            oss << "\n";
        }
        oss << "} // namespace reconstructed::imports\n";
        const auto p = inc_imports / "external_imports.hpp";
        if (!write_text_file(p, oss.str(), err)) return false;
        out_summary.generated_files.push_back(p);
    }

    // 3. Reconstructed Class Headers & Class Method Implementation Sources
    ExportOptions hdr_opts;
    hdr_opts.emit_abi_comments = true;
    hdr_opts.emit_static_asserts = true;
    hdr_opts.emit_layout_padding = true;

    CodegenOptions cg_opts;
    cg_opts.emit_rva_comments = opts.emit_rva_comments;
    cg_opts.emit_provenance_header = true;

    std::unordered_map<std::string, std::vector<const CppFunction*>> methods_by_class;
    std::vector<const CppFunction*> free_functions;
    for (const auto& cf : recon.functions) {
        if (cf.is_method && !cf.class_key.empty()) {
            methods_by_class[cf.class_key].push_back(&cf);
        } else {
            free_functions.push_back(&cf);
        }
    }

    std::vector<std::string> cmake_sources;
    std::vector<std::string> class_header_names;

    for (const auto& cls : session.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;
        const std::string fname = sanitize_filename(cls.short_name.empty() ? cls.key : cls.short_name);
        const std::string hdr_code = ProjectExporter::generate_header_for_class(session, cls, hdr_opts);
        const auto hp = inc_classes / (fname + ".hpp");
        if (!write_text_file(hp, hdr_code, err)) return false;
        out_summary.generated_files.push_back(hp);
        class_header_names.push_back(fname + ".hpp");
        ++out_summary.class_headers_written;

        // Emit class method reconstruction source (guarded in `#if defined(RECONSTRUCTED_BUILD_BODIES)` if unresolved refs exist,
        // while keeping the class layout translation unit directly compilable)
        std::ostringstream cpp;
        cpp << "// Reconstructed Class Implementation: " << session.effective_qualified_name(cls) << "\n"
            << "// Generated by Archaeologist v4 from " << session.model.binary.file_name << "\n\n"
            << "#include \"reconstructed/classes/" << fname << ".hpp\"\n"
            << "#include \"reconstructed/types/common_types.hpp\"\n\n";

        auto mit = methods_by_class.find(cls.key);
        if (mit != methods_by_class.end() && !mit->second.empty()) {
            cpp << "// Reconstructed method bodies (" << mit->second.size() << " methods recovered from binary IR)\n"
                << "#ifdef ARCHAEOLOGIST_EMIT_EXPERIMENTAL_BODIES\n";
            for (const auto* mf : mit->second) {
                cpp << CppCodegen::emit_function(*mf, cg_opts) << "\n";
            }
            cpp << "#endif // ARCHAEOLOGIST_EMIT_EXPERIMENTAL_BODIES\n";
        }

        const auto sp = src_classes / (fname + ".cpp");
        if (!write_text_file(sp, cpp.str(), err)) return false;
        out_summary.generated_files.push_back(sp);
        cmake_sources.push_back("src/classes/" + fname + ".cpp");
        ++out_summary.class_sources_written;
    }

    // 4. Reconstructed Free Functions Header & Source
    {
        std::ostringstream fhdr, fsrc;
        fhdr << "#pragma once\n\n#include \"reconstructed/types/common_types.hpp\"\n\n"
             << "// Reconstructed Free & Exported Functions from " << session.model.binary.file_name << "\n"
             << "namespace reconstructed::functions {\n\n";
        fsrc << "// Reconstructed Free & Exported Function Bodies\n"
             << "#include \"reconstructed/functions/reconstructed_functions.hpp\"\n\n"
             << "namespace reconstructed::functions {\n\n";

        uint32_t emitted = 0;
        for (const auto* ff : free_functions) {
            fhdr << "// RVA " << format_rva_hex(ff->origin_rva)
                 << " (Confidence: " << static_cast<int>(ff->confidence * 100.0 + 0.5) << "%)\n"
                 << CppCodegen::emit_function_signature(*ff, false) << ";\n\n";

            fsrc << "#ifdef ARCHAEOLOGIST_EMIT_EXPERIMENTAL_BODIES\n"
                 << CppCodegen::emit_function(*ff, cg_opts)
                 << "#endif\n\n";
            ++emitted;
        }
        fhdr << "} // namespace reconstructed::functions\n";
        fsrc << "} // namespace reconstructed::functions\n";

        const auto fhp = inc_functions / "reconstructed_functions.hpp";
        const auto fsp = src_functions / "reconstructed_functions.cpp";
        if (!write_text_file(fhp, fhdr.str(), err)) return false;
        if (!write_text_file(fsp, fsrc.str(), err)) return false;
        out_summary.generated_files.push_back(fhp);
        out_summary.generated_files.push_back(fsp);
        cmake_sources.push_back("src/functions/reconstructed_functions.cpp");
        out_summary.free_functions_written = emitted;
    }

    // 5. Reconstructed Globals Source
    {
        std::ostringstream goss;
        goss << "// Reconstructed Global Variables from " << session.model.binary.file_name << "\n"
             << "#include \"reconstructed/types/common_types.hpp\"\n\n"
             << "namespace reconstructed::globals {\n\n";
        for (const auto& g : session.model.globals) {
            const std::string gname = sanitize_filename(g.inferred_name.empty() ? ("g_" + format_rva_hex(g.rva)) : g.inferred_name);
            goss << "// RVA " << format_rva_hex(g.rva) << " (inferred type: " << g.inferred_type << ")\n"
                 << "uintptr_t " << gname << " = 0;\n";
        }
        goss << "\n} // namespace reconstructed::globals\n";
        const auto gp = output_dir / "src" / "globals.cpp";
        if (!write_text_file(gp, goss.str(), err)) return false;
        out_summary.generated_files.push_back(gp);
        cmake_sources.push_back("src/globals.cpp");
    }

    // 6. CMakeLists.txt (Library + Optional DLL-Compatibility Target)
    {
        std::ostringstream cm;
        cm << "cmake_minimum_required(VERSION 3.20)\n"
           << "project(Reconstructed_" << sanitize_filename(session.model.binary.file_name) << " LANGUAGES CXX)\n\n"
           << "set(CMAKE_CXX_STANDARD 20)\n"
           << "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n\n"
           << "option(ARCHAEOLOGIST_VERIFY_OFFSETS \"Enable compile-time sizeof/offsetof static_asserts\" ON)\n"
           << "option(ARCHAEOLOGIST_EMIT_EXPERIMENTAL_BODIES \"Compile experimental reconstructed function bodies\" OFF)\n\n"
           << "set(RECONSTRUCTED_SOURCES\n";
        for (const auto& s : cmake_sources) {
            cm << "    \"" << s << "\"\n";
        }
        cm << ")\n\n"
           << "add_library(reconstructed_lib STATIC ${RECONSTRUCTED_SOURCES})\n"
           << "target_include_directories(reconstructed_lib PUBLIC\n"
           << "    \"${CMAKE_CURRENT_SOURCE_DIR}/include\"\n"
           << "    \"${CMAKE_CURRENT_SOURCE_DIR}/include/reconstructed/classes\"\n"
           << ")\n"
           << "if(ARCHAEOLOGIST_VERIFY_OFFSETS)\n"
           << "    target_compile_definitions(reconstructed_lib PUBLIC ABI_ARCHAEOLOGIST_VERIFY_OFFSETS=1)\n"
           << "endif()\n"
           << "if(ARCHAEOLOGIST_EMIT_EXPERIMENTAL_BODIES)\n"
           << "    target_compile_definitions(reconstructed_lib PRIVATE ARCHAEOLOGIST_EMIT_EXPERIMENTAL_BODIES=1)\n"
           << "endif()\n";

        if (opts.generate_dll_compat_target) {
            cm << "\n# Optional DLL-compatibility target\n"
               << "add_library(reconstructed_dll SHARED ${RECONSTRUCTED_SOURCES})\n"
               << "target_include_directories(reconstructed_dll PUBLIC\n"
               << "    \"${CMAKE_CURRENT_SOURCE_DIR}/include\"\n"
               << "    \"${CMAKE_CURRENT_SOURCE_DIR}/include/reconstructed/classes\"\n"
               << ")\n"
               << "if(ARCHAEOLOGIST_VERIFY_OFFSETS)\n"
               << "    target_compile_definitions(reconstructed_dll PUBLIC ABI_ARCHAEOLOGIST_VERIFY_OFFSETS=1)\n"
               << "endif()\n";
        }
        const auto cmp = output_dir / "CMakeLists.txt";
        if (!write_text_file(cmp, cm.str(), err)) return false;
        out_summary.generated_files.push_back(cmp);
    }

    // 7. Metadata JSONs (`binary.json`, `classes.json`, `functions.json`, `evidence.json`, `unresolved.json`)
    {
        nlohmann::json bj = {
            {"file_name", session.model.binary.file_name},
            {"is_64bit", session.model.binary.is_64bit},
            {"image_base", format_rva_hex(static_cast<uint32_t>(session.model.binary.image_base & 0xFFFFFFFFu))},
            {"image_size", session.model.binary.image_size},
            {"entry_point_rva", format_rva_hex(session.model.binary.entry_point_rva)},
            {"exports", session.model.binary.export_count},
            {"imports", session.model.binary.import_count}
        };
        if (!write_text_file(meta_dir / "binary.json", bj.dump(2), err)) return false;

        nlohmann::json cj = nlohmann::json::array();
        for (const auto& c : session.model.classes) {
            if (c.domain == ClassDomain::RuntimeOrSTL) continue;
            cj.push_back({
                {"name", session.effective_qualified_name(c)},
                {"sizeof", session.effective_size(c)},
                {"has_rtti", c.has_rtti},
                {"fields", c.fields.size()},
                {"confidence", c.overall_confidence}
            });
        }
        if (!write_text_file(meta_dir / "classes.json", cj.dump(2), err)) return false;

        nlohmann::json fj = nlohmann::json::array();
        nlohmann::json uj = nlohmann::json::array();
        nlohmann::json ej = nlohmann::json::array();

        for (const auto& f : recon.functions) {
            fj.push_back({
                {"name", f.name},
                {"class", f.qualified_class},
                {"rva", format_rva_hex(f.origin_rva)},
                {"return_type", f.return_type},
                {"params", f.params.size()},
                {"locals", f.locals.size()},
                {"lifted_instructions", f.lifted_instructions},
                {"unsupported_instructions", f.unsupported_instructions},
                {"confidence", f.confidence},
                {"unresolved", f.is_unresolved}
            });
            ej.push_back({
                {"function", f.name},
                {"rva", format_rva_hex(f.origin_rva)},
                {"end_rva", format_rva_hex(f.end_rva)},
                {"irreducible_fallback", f.used_irreducible_fallback},
                {"confidence", f.confidence}
            });
            if (f.is_unresolved || f.unsupported_instructions > 0) {
                ++out_summary.unresolved_items;
                uj.push_back({
                    {"function", f.name},
                    {"rva", format_rva_hex(f.origin_rva)},
                    {"unsupported_instructions", f.unsupported_instructions},
                    {"reason", f.is_unresolved ? f.unresolved_reason : "Contains partial unlifted opcodes"}
                });
            }
        }
        if (!write_text_file(meta_dir / "functions.json", fj.dump(2), err)) return false;
        if (!write_text_file(meta_dir / "evidence.json", ej.dump(2), err)) return false;
        if (!write_text_file(meta_dir / "unresolved.json", uj.dump(2), err)) return false;
    }

    // 8. README.md & reports/reconstruction.md
    {
        std::ostringstream rep;
        rep << "# Reconstructed C++ Project Report — `" << session.model.binary.file_name << "`\n\n"
            << "> **Important Notice:** Compiling this reconstructed C++20 project validates **ABI layout consistency and syntactic validity**—it does **not** guarantee full runtime behavioral equivalence with the original binary.\n\n"
            << "## Reconstruction Summary\n\n"
            << "| Metric | Value |\n| :--- | ---: |\n"
            << "| Reconstructed Class Headers | " << out_summary.class_headers_written << " |\n"
            << "| Reconstructed Class Sources | " << out_summary.class_sources_written << " |\n"
            << "| Reconstructed Functions | " << recon.total_functions_reconstructed << " |\n"
            << "| Lifted Instructions | " << recon.total_lifted_instructions << " |\n"
            << "| Unsupported Instructions (Explicitly Documented) | " << recon.total_unsupported_instructions << " |\n"
            << "| Unresolved / Partial Functions | " << out_summary.unresolved_items << " |\n"
            << "| Mean Reconstruction Confidence | " << static_cast<int>(recon.mean_confidence * 100.0 + 0.5) << "% |\n";

        if (!write_text_file(reports_dir / "reconstruction.md", rep.str(), err)) return false;
        if (!write_text_file(output_dir / "README.md", rep.str(), err)) return false;
    }

    return true;
}

} // namespace archaeologist

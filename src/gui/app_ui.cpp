#include "app_ui.hpp"
#include "archaeologist/cpp_codegen.hpp"
#include "archaeologist/disasm_analyzer.hpp"
#include "archaeologist/function_reconstructor.hpp"
#include "archaeologist/ida_importer.hpp"
#include "archaeologist/pdb_enricher.hpp"

#include <imgui_internal.h>
#include <misc/cpp/imgui_stdlib.h>

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shobjidl.h>

#include <algorithm>
#include <cstdio>

namespace archaeologist::gui {

namespace {

bool str_icontains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                          [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); });
    return it != hay.end();
}

void apply_archaeologist_theme() {
    ImGuiStyle& st = ImGui::GetStyle();
    st.WindowRounding = 5.0f;
    st.ChildRounding = 5.0f;
    st.FrameRounding = 4.0f;
    st.GrabRounding = 4.0f;
    st.PopupRounding = 5.0f;
    st.TabRounding = 4.0f;
    st.FrameBorderSize = 1.0f;
    st.WindowBorderSize = 1.0f;
    st.ItemSpacing = ImVec2(8.0f, 6.0f);
    st.FramePadding = ImVec2(8.0f, 5.0f);

    ImVec4* c = st.Colors;
    c[ImGuiCol_Text]                 = ImVec4(0.91f, 0.94f, 0.98f, 1.00f);
    c[ImGuiCol_TextDisabled]         = ImVec4(0.50f, 0.56f, 0.65f, 1.00f);
    c[ImGuiCol_WindowBg]             = ImVec4(0.08f, 0.10f, 0.14f, 1.00f);
    c[ImGuiCol_ChildBg]              = ImVec4(0.07f, 0.09f, 0.12f, 1.00f);
    c[ImGuiCol_PopupBg]              = ImVec4(0.10f, 0.13f, 0.18f, 0.98f);
    c[ImGuiCol_Border]               = ImVec4(0.20f, 0.25f, 0.32f, 1.00f);
    c[ImGuiCol_FrameBg]              = ImVec4(0.12f, 0.15f, 0.21f, 1.00f);
    c[ImGuiCol_FrameBgHovered]       = ImVec4(0.17f, 0.22f, 0.30f, 1.00f);
    c[ImGuiCol_FrameBgActive]        = ImVec4(0.20f, 0.27f, 0.38f, 1.00f);
    c[ImGuiCol_TitleBg]              = ImVec4(0.06f, 0.08f, 0.11f, 1.00f);
    c[ImGuiCol_TitleBgActive]        = ImVec4(0.10f, 0.15f, 0.22f, 1.00f);
    c[ImGuiCol_MenuBarBg]            = ImVec4(0.07f, 0.09f, 0.13f, 1.00f);
    c[ImGuiCol_Header]               = ImVec4(0.15f, 0.28f, 0.44f, 0.75f);
    c[ImGuiCol_HeaderHovered]        = ImVec4(0.20f, 0.37f, 0.58f, 0.85f);
    c[ImGuiCol_HeaderActive]         = ImVec4(0.24f, 0.44f, 0.68f, 1.00f);
    c[ImGuiCol_Button]               = ImVec4(0.15f, 0.27f, 0.42f, 1.00f);
    c[ImGuiCol_ButtonHovered]        = ImVec4(0.21f, 0.37f, 0.57f, 1.00f);
    c[ImGuiCol_ButtonActive]         = ImVec4(0.25f, 0.45f, 0.69f, 1.00f);
    c[ImGuiCol_Tab]                  = ImVec4(0.10f, 0.14f, 0.20f, 1.00f);
    c[ImGuiCol_TabHovered]           = ImVec4(0.20f, 0.35f, 0.54f, 1.00f);
    c[ImGuiCol_TabSelected]          = ImVec4(0.16f, 0.29f, 0.46f, 1.00f);
    c[ImGuiCol_TabDimmed]            = ImVec4(0.08f, 0.11f, 0.15f, 1.00f);
    c[ImGuiCol_TabDimmedSelected]    = ImVec4(0.13f, 0.22f, 0.34f, 1.00f);
    c[ImGuiCol_TableHeaderBg]        = ImVec4(0.11f, 0.15f, 0.21f, 1.00f);
    c[ImGuiCol_TableRowBg]           = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);
    c[ImGuiCol_TableRowBgAlt]        = ImVec4(1.00f, 1.00f, 1.00f, 0.025f);
}

void draw_mini_score_bar(const char* label, double score) {
    const float f = static_cast<float>(std::clamp(score, 0.0, 1.0));
    ImVec4 col = f >= 0.80f ? ImVec4(0.22f, 0.72f, 0.44f, 1.0f)
               : f >= 0.45f ? ImVec4(0.82f, 0.60f, 0.20f, 1.0f)
                            : ImVec4(0.75f, 0.26f, 0.26f, 1.0f);
    ImGui::PushStyleColor(ImGuiCol_PlotHistogram, col);
    char overlay[48];
    std::snprintf(overlay, sizeof(overlay), "%s: %d%%", label, static_cast<int>(f * 100.0f + 0.5f));
    ImGui::ProgressBar(f, ImVec2(-1.0f, 18.0f), overlay);
    ImGui::PopStyleColor();
}

} // namespace

void ArchaeologistAppUI::initialize(void* native_hwnd, ImFont* ui_font, ImFont* mono_font) {
    hwnd_ = native_hwnd;
    ui_font_ = ui_font;
    mono_font_ = mono_font;
    apply_archaeologist_theme();
    session_.log("[ABI Archaeologist v3] C++ Binary Architecture, Security Surface & Evolution Engine ready.");
}

std::filesystem::path ArchaeologistAppUI::find_sample_v2_dll_path() const {
    wchar_t exe_buf[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_buf, MAX_PATH) > 0) {
        const auto exe_dir = std::filesystem::path(exe_buf).parent_path();
        const auto stripped = exe_dir / "stripped" / "SampleGameEngine_v2_stripped.dll";
        if (std::filesystem::exists(stripped)) return stripped;
        const auto direct = exe_dir / "SampleGameEngine_v2.dll";
        if (std::filesystem::exists(direct)) return direct;
    }
    return {};
}

std::filesystem::path ArchaeologistAppUI::find_sample_dll_path() const {
    wchar_t exe_buf[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_buf, MAX_PATH) > 0) {
        const auto exe_dir = std::filesystem::path(exe_buf).parent_path();
        const auto stripped = exe_dir / "stripped" / "SampleGameEngine_stripped.dll";
        if (std::filesystem::exists(stripped)) return stripped;
        const auto direct = exe_dir / "SampleGameEngine.dll";
        if (std::filesystem::exists(direct)) return direct;
    }
    return {};
}

bool ArchaeologistAppUI::load_binary(const std::filesystem::path& binary_path) {
    PipelineOptions opts;
    opts.binary_path = binary_path;
    opts.auto_load_adjacent_pdb = false;

    session_.overlay.clear();
    std::string err;
    if (!pipeline_.run(opts, session_, &err)) {
        status_banner_ = "Error: " + err;
        session_.log("[Error] " + err);
        return false;
    }

    graph_.reset_for_session(session_);
    selected_class_key_.clear();
    disasm_lines_.clear();
    current_disasm_rva_ = 0;
    has_evolution_report_ = false;
    diff_overlay_on_graph_ = false;
    selected_evo_class_name_.clear();

    for (const auto& c : session_.model.classes) {
        if (c.domain == ClassDomain::Application && !c.fields.empty()) {
            selected_class_key_ = c.key;
            break;
        }
    }
    if (selected_class_key_.empty() && !session_.model.classes.empty()) {
        selected_class_key_ = session_.model.classes.front().key;
    }
    if (selected_class_key_.empty() && session_.model.security.evaluated) {
        inspector_tab_request_ = 4; // Focus Security & Driver Surface automatically on non-C++ / .sys binaries
    }

    size_t app_cls = 0;
    for (const auto& c : session_.model.classes) {
        if (c.domain == ClassDomain::Application) ++app_cls;
    }

    status_banner_ = "Analyzed " + binary_path.filename().string() + " — " +
                     std::to_string(app_cls) + " app classes, " +
                     std::to_string(session_.model.functions.size()) + " functions, " +
                     std::to_string(session_.model.xrefs.size()) + " xrefs";
    return true;
}

bool ArchaeologistAppUI::compare_with_binary(const std::filesystem::path& updated_binary_path) {
    if (session_.model.binary.file_path.empty()) {
        status_banner_ = "Load a baseline PE binary (Version A) first before running Binary Evolution Diff.";
        return false;
    }
    PipelineOptions opts_b;
    opts_b.binary_path = updated_binary_path;
    opts_b.auto_load_adjacent_pdb = false;
    diff_session_ = AnalysisSession{};
    std::string err;
    if (!diff_pipeline_.run(opts_b, diff_session_, &err)) {
        status_banner_ = "Diff target error: " + err;
        session_.log("[Evolution Error] " + err);
        return false;
    }
    evolution_report_ = BinaryEvolutionDiffer::compare(session_, diff_session_);
    has_evolution_report_ = true;
    diff_overlay_on_graph_ = true;
    diff_graph_.reset_for_session(diff_session_);
    diff_selected_class_key_.clear();
    selected_evo_class_name_.clear();

    for (const auto& cd : evolution_report_.class_diffs) {
        if (cd.kind == DiffChangeKind::Modified && cd.is_abi_breaking && !cd.new_key.empty()) {
            diff_selected_class_key_ = cd.new_key;
            selected_evo_class_name_ = cd.class_name;
            break;
        }
    }
    if (diff_selected_class_key_.empty() && !diff_session_.model.classes.empty()) {
        diff_selected_class_key_ = diff_session_.model.classes.front().key;
    }

    inspector_tab_request_ = 5; // Focus Binary Evolution tab
    status_banner_ = "Evolution Diff: " + evolution_report_.baseline_binary + " -> " +
                     evolution_report_.updated_binary + " (+" +
                     std::to_string(evolution_report_.classes_added) + " added, ~" +
                     std::to_string(evolution_report_.classes_modified) + " modified, " +
                     std::to_string(evolution_report_.abi_breaking_classes) + " ABI-breaking)";
    session_.log("[Evolution] " + status_banner_);
    return true;
}

bool ArchaeologistAppUI::analyze_ecosystem_directory(const std::filesystem::path& dir_path) {
    const auto mods = EcosystemAnalyzer::discover_modules_in_directory(dir_path);
    if (mods.empty()) {
        status_banner_ = "No PE binaries (.exe/.dll/.sys) found in " + dir_path.string();
        return false;
    }
    std::string err;
    if (!EcosystemAnalyzer::analyze_modules(mods, ecosystem_report_, &err)) {
        status_banner_ = "Ecosystem error: " + err;
        return false;
    }
    has_ecosystem_report_ = true;
    inspector_tab_request_ = 6; // Focus Ecosystem tab
    status_banner_ = "Ecosystem Graph: Analyzed " + std::to_string(ecosystem_report_.modules.size()) +
                     " modules and mapped " + std::to_string(ecosystem_report_.links.size()) + " cross-binary bindings";
    session_.log("[Ecosystem] " + status_banner_);
    return true;
}

bool ArchaeologistAppUI::attach_pdb(const std::filesystem::path& pdb_path, bool enrich) {
    if (session_.model.binary.file_path.empty()) {
        status_banner_ = "Load a PE binary (.dll/.exe) first before attaching a PDB.";
        return false;
    }
    PdbOptions popts;
    popts.validate_binary_inference = true;
    popts.enrich_model = enrich;
    std::string err;
    if (!PDBEnricher::apply_pdb(pdb_path, session_, popts, &err)) {
        status_banner_ = "PDB Error: " + err;
        session_.log("[PDB Error] " + err);
        return false;
    }
    graph_.auto_layout(session_);
    status_banner_ = (enrich ? "Validated & enriched with PDB: " : "Validated binary inference against PDB: ") +
                     pdb_path.filename().string();
    return true;
}

bool ArchaeologistAppUI::import_ida_json(const std::filesystem::path& json_path) {
    if (session_.model.binary.file_path.empty()) {
        status_banner_ = "Load a PE binary (.dll/.exe) first before importing IDA JSON.";
        return false;
    }
    std::string err;
    if (!IDAImporter::import_json(json_path, session_, &err)) {
        status_banner_ = "IDA Import Error: " + err;
        session_.log("[IDA Import Error] " + err);
        return false;
    }
    graph_.auto_layout(session_);
    status_banner_ = "Imported IDA metadata: " + json_path.filename().string();
    return true;
}

bool ArchaeologistAppUI::export_to_directory(const std::filesystem::path& out_dir) {
    if (session_.model.classes.empty()) {
        status_banner_ = "Nothing to export — load a C++ binary first.";
        return false;
    }
    ExportResult res;
    std::string err;
    if (!ProjectExporter::export_project(session_, out_dir, export_opts_, &res, &err)) {
        status_banner_ = "Export failed: " + err;
        session_.log("[Export Error] " + err);
        return false;
    }
    const std::string msg = "Exported " + std::to_string(res.headers_written) + " headers, " +
                            std::to_string(res.sources_written) + " sources & intelligence JSONs to " + out_dir.string();
    status_banner_ = msg;
    session_.log("[Export] " + msg);
    return true;
}

void ArchaeologistAppUI::handle_dropped_file(const std::filesystem::path& path) {
    std::string ext = path.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (ext == ".dll" || ext == ".exe" || ext == ".sys" || ext == ".asi") {
        load_binary(path);
    } else if (ext == ".pdb") {
        attach_pdb(path, true);
    } else if (ext == ".archproj") {
        std::string err;
        if (session_.load_session_overlay(path, &err)) {
            graph_.reset_for_session(session_);
            status_banner_ = "Loaded session overlay: " + path.filename().string();
        } else {
            status_banner_ = "Session load error: " + err;
        }
    } else if (ext == ".json") {
        import_ida_json(path);
    } else {
        load_binary(path);
    }
}

void ArchaeologistAppUI::jump_to_function_asm(uint32_t func_rva, const std::string& label) {
    current_disasm_rva_ = func_rva;
    current_disasm_label_ = label;
    disasm_lines_ = DisasmAnalyzer::disassemble_function(pipeline_.pe_image(), session_, func_rva, 160);
    current_reconstructed_cpp_.clear();
    current_recon_lifted_ = 0;
    current_recon_unsupported_ = 0;
    current_recon_confidence_ = 0.0;
    if (const auto* fn = session_.model.find_function(func_rva)) {
        if (!fn->attributed_class_key.empty()) {
            selected_class_key_ = fn->attributed_class_key;
        }
        const auto cfn = FunctionReconstructor::reconstruct_function(pipeline_.pe_image(), session_, *fn);
        current_reconstructed_cpp_ = CppCodegen::emit_function(cfn);
        current_recon_lifted_ = cfn.lifted_instructions;
        current_recon_unsupported_ = cfn.unsupported_instructions;
        current_recon_confidence_ = cfn.confidence;
    }
    inspector_tab_request_ = 3; // Switch right pane to Disassembly & Function Intelligence tab
}

void ArchaeologistAppUI::build_default_dock_layout(ImGuiID dockspace_id) {
    ImGui::DockBuilderRemoveNode(dockspace_id);
    ImGui::DockBuilderAddNode(dockspace_id, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(dockspace_id, ImGui::GetMainViewport()->WorkSize);

    ImGuiID dock_main = dockspace_id;
    ImGuiID dock_bottom = ImGui::DockBuilderSplitNode(dock_main, ImGuiDir_Down, 0.20f, nullptr, &dock_main);
    ImGuiID dock_left   = ImGui::DockBuilderSplitNode(dock_main, ImGuiDir_Left, 0.24f, nullptr, &dock_main);
    ImGuiID dock_right  = ImGui::DockBuilderSplitNode(dock_main, ImGuiDir_Right, 0.39f, nullptr, &dock_main);

    ImGui::DockBuilderDockWindow("Binary Intelligence Explorer", dock_left);
    ImGui::DockBuilderDockWindow("Subsystem & Class Architecture Graph", dock_main);
    ImGui::DockBuilderDockWindow("Intelligence & Reconstruction Inspector", dock_right);
    ImGui::DockBuilderDockWindow("Archaeologist Log & PDB Validator", dock_bottom);
    ImGui::DockBuilderFinish(dockspace_id);
}

void ArchaeologistAppUI::render_frame() {
    draw_toolbar();

    ImGuiViewport* viewport = ImGui::GetMainViewport();
    const float toolbar_h = 74.0f;
    ImGui::SetNextWindowPos(ImVec2(viewport->WorkPos.x, viewport->WorkPos.y + toolbar_h));
    ImGui::SetNextWindowSize(ImVec2(viewport->WorkSize.x, viewport->WorkSize.y - toolbar_h));
    ImGui::SetNextWindowViewport(viewport->ID);

    ImGuiWindowFlags host_flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
                                  ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                                  ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
                                  ImGuiWindowFlags_NoBackground;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.0f, 0.0f));
    ImGui::Begin("##DockSpaceHost", nullptr, host_flags);
    ImGui::PopStyleVar();

    const ImGuiID dockspace_id = ImGui::GetID("ABIArchaeologistDockSpaceV2");
    if (!dock_initialized_) {
        build_default_dock_layout(dockspace_id);
        dock_initialized_ = true;
    }
    ImGui::DockSpace(dockspace_id, ImVec2(0.0f, 0.0f), ImGuiDockNodeFlags_None);
    ImGui::End();

    ImGui::Begin("Binary Intelligence Explorer");
    draw_browser_panel();
    ImGui::End();

    ImGui::Begin("Subsystem & Class Architecture Graph");
    if (has_evolution_report_) {
        ImGui::PushStyleColor(ImGuiCol_CheckMark, ImVec4(0.98f, 0.65f, 0.22f, 1.0f));
        ImGui::Checkbox("Visual Evolution Diff Overlay (v1 -> v2)", &diff_overlay_on_graph_);
        ImGui::PopStyleColor();
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.62f, 1.0f), "+%u New", evolution_report_.classes_added);
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.98f, 0.62f, 0.24f, 1.0f), "| %u ABI Breaks", evolution_report_.abi_breaking_classes);
    }
    GraphNavigationAction nav_action;
    if (has_evolution_report_ && diff_overlay_on_graph_) {
        if (diff_graph_.draw(diff_session_, diff_selected_class_key_, mono_font_, &nav_action, &evolution_report_)) {
            for (const auto& cd : evolution_report_.class_diffs) {
                if (cd.new_key == diff_selected_class_key_) {
                    selected_evo_class_name_ = cd.class_name;
                    if (!cd.old_key.empty()) selected_class_key_ = cd.old_key;
                    break;
                }
            }
            inspector_tab_request_ = 5;
        }
    } else {
        if (graph_.draw(session_, selected_class_key_, mono_font_, &nav_action)) {
            disasm_lines_.clear();
            current_disasm_rva_ = 0;
        }
    }
    if (nav_action.jump_to_asm && nav_action.target_func_rva != 0) {
        jump_to_function_asm(nav_action.target_func_rva, nav_action.label);
    } else if (nav_action.request_inspector_tab >= 0) {
        inspector_tab_request_ = nav_action.request_inspector_tab;
    }
    ImGui::End();

    ImGui::Begin("Intelligence & Reconstruction Inspector");
    draw_inspector_panel();
    ImGui::End();

    ImGui::Begin("Archaeologist Log & PDB Validator");
    draw_console_panel();
    ImGui::End();
}

void ArchaeologistAppUI::draw_toolbar() {
    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(ImVec2(vp->WorkSize.x, 74.0f));

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar |
                             ImGuiWindowFlags_NoSavedSettings;

    ImGui::PushStyleColor(ImGuiCol_WindowBg, ImVec4(0.06f, 0.08f, 0.12f, 1.0f));
    ImGui::Begin("##TopToolbar", nullptr, flags);

    if (ImGui::Button("Open Binary (.dll/.exe)")) {
        auto p = open_file_dialog(L"PE Binaries (*.dll;*.exe;*.sys)\0*.dll;*.exe;*.sys\0All Files (*.*)\0*.*\0",
                                  L"Select Compiled C++ Binary");
        if (!p.empty()) load_binary(p);
    }
    ImGui::SameLine();

    const auto sample_dll = find_sample_dll_path();
    if (!sample_dll.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.13f, 0.42f, 0.32f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.17f, 0.54f, 0.41f, 1.0f));
        if (ImGui::Button("Load Sample Engine DLL")) {
            load_binary(sample_dll);
        }
        ImGui::PopStyleColor(2);
        ImGui::SameLine();
    }

    if (ImGui::Button("Attach PDB...")) {
        auto p = open_file_dialog(L"Program Database (*.pdb)\0*.pdb\0All Files (*.*)\0*.*\0",
                                  L"Attach PDB for Ground-Truth Validation & Enrichment");
        if (!p.empty()) attach_pdb(p, true);
    }
    ImGui::SameLine();

    if (ImGui::Button("Import IDA JSON...")) {
        auto p = open_file_dialog(L"IDA Archaeologist JSON (*.json)\0*.json\0All Files (*.*)\0*.*\0",
                                  L"Import IDA / External Tool JSON");
        if (!p.empty()) import_ida_json(p);
    }
    ImGui::SameLine();

    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.38f, 0.24f, 0.52f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.48f, 0.32f, 0.65f, 1.0f));
    if (ImGui::Button("Compare Version (Diff)...")) {
        auto p = open_file_dialog(L"PE Binaries (*.dll;*.exe;*.sys)\0*.dll;*.exe;*.sys\0All Files (*.*)\0*.*\0",
                                  L"Select Updated Binary (Version B) for Architecture Evolution Diff");
        if (!p.empty()) compare_with_binary(p);
    }
    ImGui::PopStyleColor(2);
    ImGui::SameLine();

    if (ImGui::Button("Security Surface")) {
        inspector_tab_request_ = 4;
    }
    ImGui::SameLine();

    if (ImGui::Button("Ecosystem Folder...")) {
        auto dir = pick_folder_dialog(L"Select Folder Containing Multi-Module PE Ecosystem (.exe/.dll/.sys)");
        if (!dir.empty()) analyze_ecosystem_directory(dir);
    }
    ImGui::SameLine();

    if (ImGui::Button("Save Session")) {
        auto p = save_file_dialog(L"Archaeologist Session (*.archproj)\0*.archproj\0", L"archproj", L"Save Session Overlay");
        if (!p.empty()) {
            std::string err;
            if (session_.save_session_file(p, &err)) status_banner_ = "Saved session: " + p.filename().string();
            else status_banner_ = "Save error: " + err;
        }
    }
    ImGui::SameLine();

    if (ImGui::Button("Load Session")) {
        auto p = open_file_dialog(L"Archaeologist Session (*.archproj)\0*.archproj\0", L"Load Session Overlay");
        if (!p.empty()) handle_dropped_file(p);
    }
    ImGui::SameLine();

    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.16f, 0.38f, 0.62f, 1.0f));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.22f, 0.49f, 0.78f, 1.0f));
    if (ImGui::Button("Export C++ Project...")) {
        auto dir = pick_folder_dialog(L"Select Destination Folder for Reconstructed C++ Project");
        if (!dir.empty()) {
            const auto target = dir / "Reconstructed";
            if (export_to_directory(target)) {
                const auto report = target / "reconstruction_report.html";
                if (std::filesystem::exists(report)) {
                    ShellExecuteW(nullptr, L"open", report.wstring().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
            }
        }
    }
    ImGui::PopStyleColor(2);

    ImGui::Spacing();
    ImGui::TextColored(ImVec4(0.45f, 0.78f, 1.0f, 1.0f), "C++ BINARY INTELLIGENCE");
    ImGui::SameLine();
    ImGui::TextDisabled("|");
    ImGui::SameLine();
    ImGui::TextUnformatted(status_banner_.c_str());

    if (!session_.model.binary.file_name.empty()) {
        ImGui::SameLine(vp->WorkSize.x - 490.0f);
        ImGui::TextColored(ImVec4(0.60f, 0.88f, 0.68f, 1.0f),
                           "%s | %zu Classes | %zu Functions | %zu Xrefs | %zu Strings",
                           session_.model.binary.is_64bit ? "PE64" : "PE32",
                           session_.model.classes.size(),
                           session_.model.functions.size(),
                           session_.model.xrefs.size(),
                           session_.model.strings.size());
    }

    ImGui::End();
    ImGui::PopStyleColor();
}

void ArchaeologistAppUI::draw_browser_panel() {
    if (ImGui::BeginTabBar("##IntelExplorerTabs")) {
        // TAB 1: Subsystems & Classes (filtered to Application classes by default!)
        if (ImGui::BeginTabItem("Classes")) {
            ImGui::SetNextItemWidth(-115.0f);
            ImGui::InputTextWithHint("##cls_filter", "Filter classes...", &browser_search_);
            ImGui::SameLine();
            bool show_stl = graph_.show_stl_runtime();
            if (ImGui::Checkbox("STL/CRT", &show_stl)) {
                graph_.set_show_stl_runtime(show_stl);
                graph_.auto_layout(session_);
            }

            if (ImGui::BeginTable("##ClassesTable", 3,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Subsystem / Class", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 56.0f);
                ImGui::TableSetupColumn("Score", ImGuiTableColumnFlags_WidthFixed, 46.0f);
                ImGui::TableHeadersRow();

                for (const auto& cls : session_.model.classes) {
                    if (!show_stl && cls.domain == ClassDomain::RuntimeOrSTL) continue;
                    const std::string qname = session_.effective_qualified_name(cls);
                    if (!str_icontains(qname, browser_search_)) continue;

                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    const bool is_sel = (selected_class_key_ == cls.key);
                    if (ImGui::Selectable((qname + "##" + cls.key).c_str(), is_sel, ImGuiSelectableFlags_SpanAllColumns)) {
                        selected_class_key_ = cls.key;
                        disasm_lines_.clear();
                        current_disasm_rva_ = 0;
                        if (graph_.neighborhood_only()) {
                            graph_.set_neighborhood_only(true, session_, selected_class_key_);
                        }
                    }
                    ImGui::TableSetColumnIndex(1);
                    const uint32_t sz = session_.effective_size(cls);
                    if (sz == 0) ImGui::TextColored(ImVec4(0.92f, 0.65f, 0.30f, 1.0f), "?");
                    else         ImGui::Text("0x%X", sz);

                    ImGui::TableSetColumnIndex(2);
                    const int pct = static_cast<int>(cls.overall_confidence * 100.0 + 0.5);
                    ImVec4 col = (sz == 0) ? ImVec4(0.90f, 0.55f, 0.30f, 1.0f)
                               : (pct >= 85 ? ImVec4(0.35f, 0.90f, 0.55f, 1.0f) : ImVec4(0.92f, 0.75f, 0.35f, 1.0f));
                    ImGui::TextColored(col, "%d%%", pct);
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        // TAB 2: Layer A — Function Intelligence Catalog
        if (ImGui::BeginTabItem("Functions")) {
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputTextWithHint("##fn_search", "Filter functions / class...", &func_search_);

            const char* role_names[] = {
                "All Active Functions",
                "Factory / Spawner",
                "Constructor",
                "FP State Mutator",
                "Virtual Dispatch / Loop",
                "Bitwise Mix / Hash",
                "Field Accessor",
                "Bulk State Writer",
                "Allocator / Free"
            };
            int cur_filter_idx = behavior_filter_ + 1;
            ImGui::SetNextItemWidth(-1.0f);
            if (ImGui::Combo("##role_filter", &cur_filter_idx, role_names, IM_ARRAYSIZE(role_names))) {
                behavior_filter_ = cur_filter_idx - 1;
            }

            if (ImGui::BeginTable("##FuncsTable", 3,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Behavior", ImGuiTableColumnFlags_WidthFixed, 108.0f);
                ImGui::TableSetupColumn("RVA", ImGuiTableColumnFlags_WidthFixed, 58.0f);
                ImGui::TableHeadersRow();

                for (const auto& fn : session_.model.functions) {
                    if (fn.behavior == FunctionBehavior::ImportThunk) continue;
                    if (behavior_filter_ == 0 && fn.behavior != FunctionBehavior::FactorySpawner) continue;
                    if (behavior_filter_ == 1 && fn.behavior != FunctionBehavior::Constructor) continue;
                    if (behavior_filter_ == 2 && fn.behavior != FunctionBehavior::FrameUpdateTick) continue;
                    if (behavior_filter_ == 3 && fn.behavior != FunctionBehavior::DispatcherManager) continue;
                    if (behavior_filter_ == 4 && fn.behavior != FunctionBehavior::SerializerOrHasher) continue;
                    if (behavior_filter_ == 5 && fn.behavior != FunctionBehavior::Accessor) continue;
                    if (behavior_filter_ == 6 && fn.behavior != FunctionBehavior::Initializer) continue;
                    if (behavior_filter_ == 7 && fn.behavior != FunctionBehavior::MemoryAllocator) continue;

                    const std::string disp = session_.format_func_display(fn.rva);
                    const std::string bstr = format_function_behavior(fn.behavior);
                    if (!str_icontains(disp, func_search_) && !str_icontains(bstr, func_search_)) continue;

                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    if (ImGui::Selectable((disp + "##fn_" + std::to_string(fn.rva)).c_str(),
                                          current_disasm_rva_ == fn.rva,
                                          ImGuiSelectableFlags_SpanAllColumns)) {
                        jump_to_function_asm(fn.rva, disp);
                    }
                    if (ImGui::IsItemHovered() && !fn.reasons.empty()) {
                        ImGui::SetTooltip("Why %s:\n- %s", bstr.c_str(), fn.reasons.front().c_str());
                    }
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextColored(ImVec4(0.55f, 0.82f, 1.0f, 1.0f), "%s", bstr.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ImGui::Text("0x%X", fn.rva);
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        // TAB 3: Layer C — Semantic Discovery Leads (Strings, Globals, Constants)
        if (ImGui::BeginTabItem("Leads")) {
            ImGui::SetNextItemWidth(-1.0f);
            ImGui::InputTextWithHint("##lead_search", "Filter strings / globals...", &lead_search_);

            ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "Global Objects & Singletons (%zu)", session_.model.globals.size());
            if (ImGui::BeginTable("##GlobalsTbl", 3,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY,
                                  ImVec2(0.0f, 125.0f))) {
                ImGui::TableSetupColumn("Global", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Inferred Type", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Xrefs", ImGuiTableColumnFlags_WidthFixed, 42.0f);
                ImGui::TableHeadersRow();

                for (const auto& g : session_.model.globals) {
                    if (!str_icontains(g.inferred_name, lead_search_) && !str_icontains(g.inferred_type, lead_search_)) continue;
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    if (ImGui::Selectable((g.inferred_name + "##g_" + std::to_string(g.rva)).c_str(), false, ImGuiSelectableFlags_SpanAllColumns)) {
                        if (!g.pointed_class_key.empty()) selected_class_key_ = g.pointed_class_key;
                        if (!g.writer_func_rvas.empty()) {
                            jump_to_function_asm(g.writer_func_rvas.front(), session_.format_func_display(g.writer_func_rvas.front()));
                        } else if (!g.reader_func_rvas.empty()) {
                            jump_to_function_asm(g.reader_func_rvas.front(), session_.format_func_display(g.reader_func_rvas.front()));
                        }
                    }
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.62f, 1.0f), "%s", g.inferred_type.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ImGui::Text("%zu", g.reader_func_rvas.size() + g.writer_func_rvas.size());
                }
                ImGui::EndTable();
            }

            ImGui::Separator();
            ImGui::TextColored(ImVec4(0.55f, 0.85f, 1.0f, 1.0f), "Semantic Strings & Xrefs (%zu)", session_.model.strings.size());
            if (ImGui::BeginTable("##StringsTbl", 3,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("String Literal", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Lead Type", ImGuiTableColumnFlags_WidthFixed, 95.0f);
                ImGui::TableSetupColumn("Xrefs", ImGuiTableColumnFlags_WidthFixed, 38.0f);
                ImGui::TableHeadersRow();

                for (const auto& s : session_.model.strings) {
                    if (!str_icontains(s.value, lead_search_) && !str_icontains(s.category, lead_search_)) continue;
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    if (ImGui::Selectable((s.value + "##s_" + std::to_string(s.rva)).c_str(), false, ImGuiSelectableFlags_SpanAllColumns)) {
                        if (!s.associated_class_keys.empty()) selected_class_key_ = s.associated_class_keys.front();
                        if (!s.xref_func_rvas.empty()) {
                            jump_to_function_asm(s.xref_func_rvas.front(), session_.format_func_display(s.xref_func_rvas.front()));
                        }
                    }
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextDisabled("%s", s.category.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ImGui::Text("%zu", s.xref_func_rvas.size());
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

void ArchaeologistAppUI::draw_inspector_panel() {
    if (session_.model.binary.file_path.empty()) {
        ImGui::TextDisabled("Load or drop a PE binary (.dll, .exe, or .sys) to inspect architecture, security surface, and evolution.");
        return;
    }

    const ReconstructedClass* cls = session_.model.find_class(selected_class_key_);
    if (cls) {
        const uint32_t eff_sz = session_.effective_size(*cls);
        ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "%s", session_.effective_qualified_name(*cls).c_str());
        ImGui::SameLine();
        if (eff_sz == 0) {
            ImGui::TextColored(ImVec4(0.95f, 0.62f, 0.28f, 1.0f), "(sizeof: UNKNOWN | %s)", format_evidence_sources(cls->sources).c_str());
        } else {
            ImGui::TextDisabled("(sizeof 0x%X | %s)", eff_sz, format_evidence_sources(cls->sources).c_str());
        }
    } else {
        ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "%s", session_.model.binary.file_name.c_str());
        ImGui::SameLine();
        ImGui::TextDisabled("(%s)", format_binary_role(session_.model.security.driver.role).c_str());
    }

    if (ImGui::BeginTabBar("##InspectorTabsV2")) {
        if (cls) {
        // TAB 1: Evidence, Xrefs & Layout Intelligence (Primary tab!)
        ImGuiTabItemFlags ev_flags = (inspector_tab_request_ == 0) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("Intelligence & Xrefs", nullptr, ev_flags)) {
            if (inspector_tab_request_ == 0) inspector_tab_request_ = -1;
            ImGui::BeginChild("##IntelScroll", ImVec2(0.0f, 0.0f), false);

            // Section A: 4-Axis Explainable Confidence Breakdown
            ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f),
                               "1. Evidence & Reliability Breakdown (Overall: %d%%)",
                               static_cast<int>(cls->overall_confidence * 100.0 + 0.5));
            const auto& cb = cls->confidence_breakdown;
            if (ImGui::BeginTable("##ScoreBars", 2, ImGuiTableFlags_SizingStretchSame)) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); draw_mini_score_bar("Identity", cb.identity_score);
                ImGui::TableSetColumnIndex(1); draw_mini_score_bar("VTable", cb.vtable_score);
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); draw_mini_score_bar("sizeof(T)", cb.size_score);
                ImGui::TableSetColumnIndex(1); draw_mini_score_bar("Layout", cb.layout_score);
                ImGui::EndTable();
            }
            for (const auto& reason : cb.reasons) {
                ImGui::BulletText("%s", reason.c_str());
            }

            if (!cls->semantic_hints.empty()) {
                ImGui::Spacing();
                ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "Semantic Leads Associated With Class:");
                for (const auto& h : cls->semantic_hints) {
                    ImGui::BulletText("%s", h.c_str());
                }
            }

            // Section B: Layer B — Cross-Reference Intelligence
            ImGui::Separator();
            ImGui::TextColored(ImVec4(0.98f, 0.65f, 0.35f, 1.0f),
                               "2. Cross-Reference Intelligence (Who constructs, owns, or calls this?)");

            if (ImGui::BeginTable("##XrefTable", 4,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable,
                                  ImVec2(0.0f, 175.0f))) {
                ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, 86.0f);
                ImGui::TableSetupColumn("From Function / Subsystem", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Evidence Detail", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Go", ImGuiTableColumnFlags_WidthFixed, 42.0f);
                ImGui::TableHeadersRow();

                int xref_shown = 0;
                for (const auto& xr : session_.model.xrefs) {
                    if (xr.target_class_key != cls->key && xr.from_class_key != cls->key) continue;
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(xr.kind == XrefKind::ConstructsObject
                                           ? ImVec4(0.98f, 0.62f, 0.30f, 1.0f)
                                           : ImVec4(0.55f, 0.84f, 1.0f, 1.0f),
                                       "%s", format_xref_kind(xr.kind).c_str());
                    ImGui::TableSetColumnIndex(1);
                    const std::string caller_lbl = session_.format_func_display(xr.from_func_rva);
                    ImGui::TextUnformatted(caller_lbl.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextUnformatted(xr.detail.c_str());
                    ImGui::TableSetColumnIndex(3);
                    ImGui::PushID(xref_shown++);
                    if (ImGui::SmallButton("ASM")) {
                        jump_to_function_asm(xr.from_func_rva, caller_lbl);
                    }
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }

            // Section C: Layer D — Observed vs Inferred Object Layout
            ImGui::Separator();
            ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.62f, 1.0f),
                               "3. Object Layout (Observed Instruction Access vs Inferred C++ Type)");
            if (cls->fields.empty()) {
                ImGui::TextDisabled("No own data member accesses observed in analyzed methods.");
            } else if (ImGui::BeginTable("##ObsLayoutTable", 4,
                                         ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
                ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, 52.0f);
                ImGui::TableSetupColumn("Observed Access", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Inferred Type & Name", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Type Certainty", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                for (const auto& f : cls->fields) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::Text("+0x%02X", f.offset);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextUnformatted(f.observed_access.c_str());
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextColored(ImVec4(0.55f, 0.92f, 0.72f, 1.0f), "%s %s",
                                       session_.effective_field_type(*cls, f).c_str(),
                                       session_.effective_field_name(*cls, f).c_str());
                    ImGui::TableSetColumnIndex(3);
                    ImGui::TextDisabled("%s", f.type_certainty.c_str());
                }
                ImGui::EndTable();
            }

            ImGui::EndChild();
            ImGui::EndTabItem();
        }

        // TAB 2: Reconstructed C++ Header (Secondary Output)
        ImGuiTabItemFlags hdr_flags = (inspector_tab_request_ == 1) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("C++ Header (.hpp)", nullptr, hdr_flags)) {
            ImGui::Checkbox("Padding", &export_opts_.emit_layout_padding);
            ImGui::SameLine();
            ImGui::Checkbox("ABI Comments", &export_opts_.emit_abi_comments);
            ImGui::SameLine();
            ImGui::Checkbox("static_assert", &export_opts_.emit_static_asserts);
            ImGui::SameLine();

            const std::string header_text = ProjectExporter::generate_header_for_class(session_, *cls, export_opts_);
            if (ImGui::Button("Copy Header")) {
                ImGui::SetClipboardText(header_text.c_str());
                status_banner_ = "Copied " + ProjectExporter::header_filename_for_class(session_, *cls) + " to clipboard.";
            }

            if (mono_font_) ImGui::PushFont(mono_font_);
            ImGui::InputTextMultiline("##live_header_code",
                                      const_cast<char*>(header_text.c_str()),
                                      header_text.size() + 1,
                                      ImVec2(-1.0f, -1.0f),
                                      ImGuiInputTextFlags_ReadOnly);
            if (mono_font_) ImGui::PopFont();
            ImGui::EndTabItem();
        }

        // TAB 3: Non-Destructive Rename & Retype Editor
        ImGuiTabItemFlags edit_flags = (inspector_tab_request_ == 2) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("Edit Overlay", nullptr, edit_flags)) {
            ImGui::BeginChild("##EditScroll", ImVec2(0.0f, 0.0f), false);

            auto& co = session_.overlay.classes[cls->key];
            std::string edit_short = co.custom_short_name.empty() ? cls->short_name : co.custom_short_name;
            if (ImGui::InputText("Class Name", &edit_short)) co.custom_short_name = edit_short;

            std::string edit_ns = co.custom_namespace.empty() ? cls->namespace_name : co.custom_namespace;
            if (ImGui::InputText("Namespace", &edit_ns)) co.custom_namespace = edit_ns.empty() ? "<global>" : edit_ns;

            int sz_val = static_cast<int>(session_.effective_size(*cls));
            if (ImGui::InputInt("sizeof (bytes)", &sz_val, 4, 16)) {
                if (sz_val >= 0) co.custom_size = static_cast<uint32_t>(sz_val);
            }
            ImGui::InputText("Analyst Note", &co.comment);
            ImGui::Checkbox("Exclude from Project Export", &co.excluded);

            ImGui::Separator();
            ImGui::TextColored(ImVec4(0.45f, 0.78f, 1.0f, 1.0f), "Virtual Methods");
            for (size_t vti : cls->vtable_indices) {
                const auto& vt = session_.model.vtables[vti];
                if (ImGui::BeginTable(("##EditVT_" + std::to_string(vti)).c_str(), 5,
                                      ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                    ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 26.0f);
                    ImGui::TableSetupColumn("Return", ImGuiTableColumnFlags_WidthFixed, 80.0f);
                    ImGui::TableSetupColumn("Method Name", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("Params", ImGuiTableColumnFlags_WidthStretch);
                    ImGui::TableSetupColumn("ASM", ImGuiTableColumnFlags_WidthFixed, 42.0f);
                    ImGui::TableHeadersRow();

                    for (const auto& vm : vt.methods) {
                        if (vm.is_inherited_unmodified) continue;
                        const std::string mkey = UserOverlay::make_method_key(vm.vtable_rva, vm.slot_index);
                        auto& mo = session_.overlay.methods[mkey];

                        ImGui::PushID(mkey.c_str());
                        ImGui::TableNextRow();
                        ImGui::TableSetColumnIndex(0); ImGui::Text("%u", vm.slot_index);

                        ImGui::TableSetColumnIndex(1);
                        std::string rtype = session_.effective_method_return_type(vm);
                        ImGui::SetNextItemWidth(-1.0f);
                        if (ImGui::InputText("##ret", &rtype)) mo.custom_return_type = rtype;

                        ImGui::TableSetColumnIndex(2);
                        std::string mname = session_.effective_method_name(vm);
                        ImGui::SetNextItemWidth(-1.0f);
                        if (ImGui::InputText("##mname", &mname)) mo.custom_name = mname;

                        ImGui::TableSetColumnIndex(3);
                        std::string pdecl = session_.effective_method_params(vm);
                        ImGui::SetNextItemWidth(-1.0f);
                        if (ImGui::InputText("##params", &pdecl)) mo.custom_params_decl = pdecl;

                        ImGui::TableSetColumnIndex(4);
                        if (vm.target_rva != 0 && !vm.is_pure_virtual && ImGui::SmallButton("ASM")) {
                            jump_to_function_asm(vm.target_rva, mname);
                        }
                        ImGui::PopID();
                    }
                    ImGui::EndTable();
                }
            }

            ImGui::Separator();
            ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.62f, 1.0f), "Member Offsets & Types");
            if (!cls->fields.empty() && ImGui::BeginTable("##EditFields", 3,
                                                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, 54.0f);
                ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 130.0f);
                ImGui::TableSetupColumn("Field Name", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();

                for (const auto& f : cls->fields) {
                    const std::string fkey = UserOverlay::make_field_key(cls->key, f.offset);
                    auto& fo = session_.overlay.fields[fkey];
                    ImGui::PushID(fkey.c_str());
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::Text("+0x%02X", f.offset);

                    ImGui::TableSetColumnIndex(1);
                    std::string ftype = session_.effective_field_type(*cls, f);
                    ImGui::SetNextItemWidth(-1.0f);
                    if (ImGui::InputText("##ftype", &ftype)) fo.custom_type = ftype;

                    ImGui::TableSetColumnIndex(2);
                    std::string fname = session_.effective_field_name(*cls, f);
                    ImGui::SetNextItemWidth(-1.0f);
                    if (ImGui::InputText("##fname", &fname)) fo.custom_name = fname;
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }

            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        } // end if (cls)

        // TAB 4: Function Intelligence + Annotated Zydis Disassembler
        ImGuiTabItemFlags asm_flags = (inspector_tab_request_ == 3) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("Function & ASM", nullptr, asm_flags)) {
            if (inspector_tab_request_ == 3) inspector_tab_request_ = -1;

            if (ImGui::BeginCombo("Routine", current_disasm_label_.empty() ? "Select routine..." : current_disasm_label_.c_str())) {
                for (const auto& fn : session_.model.functions) {
                    if (cls && fn.attributed_class_key != cls->key) continue;
                    const std::string lbl = "[" + format_function_behavior(fn.behavior) + "] " + session_.format_func_display(fn.rva);
                    if (ImGui::Selectable(lbl.c_str(), current_disasm_rva_ == fn.rva)) {
                        jump_to_function_asm(fn.rva, lbl);
                        inspector_tab_request_ = -1;
                    }
                }
                ImGui::EndCombo();
            }

            if (disasm_lines_.empty() && current_disasm_rva_ == 0) {
                for (const auto& fn : session_.model.functions) {
                    if (!cls || fn.attributed_class_key == cls->key) {
                        current_disasm_rva_ = fn.rva;
                        current_disasm_label_ = session_.format_func_display(fn.rva);
                        disasm_lines_ = DisasmAnalyzer::disassemble_function(pipeline_.pe_image(), session_, fn.rva, 160);
                        break;
                    }
                }
            }

            // Show Function Intelligence card right above disassembly!
            if (const auto* fn_info = session_.model.find_function(current_disasm_rva_)) {
                ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "Behavior: %s (%d%%)",
                                   format_function_behavior(fn_info->behavior).c_str(),
                                   static_cast<int>(fn_info->confidence * 100.0 + 0.5));
                for (const auto& r : fn_info->reasons) {
                    ImGui::BulletText("Why: %s", r.c_str());
                }
                ImGui::TextDisabled("CFG: %u Basic Block(s), %u Edge(s), Cyclomatic Complexity=%u, Loop(s)=%u",
                                    fn_info->basic_block_count, fn_info->cfg_edge_count,
                                    fn_info->cyclomatic_complexity, fn_info->loop_backedge_count);
                ImGui::TextDisabled("Callers: %zu  |  Callees: %zu  |  Strings: %zu  |  Globals: %zu",
                                    fn_info->caller_rvas.size(), fn_info->callee_rvas.size(),
                                    fn_info->string_rvas.size(), fn_info->global_rvas.size());
                ImGui::Separator();
            }

            if (mono_font_) ImGui::PushFont(mono_font_);
            if (ImGui::BeginTable("##DisasmTable", 3,
                                  ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                                  ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableSetupColumn("RVA", ImGuiTableColumnFlags_WidthFixed, 72.0f);
                ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Field / ABI Access", ImGuiTableColumnFlags_WidthFixed, 195.0f);
                ImGui::TableHeadersRow();

                for (const auto& ln : disasm_lines_) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0); ImGui::TextDisabled("0x%06X", ln.rva);
                    ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(ln.text.c_str());
                    ImGui::TableSetColumnIndex(2);
                    if (!ln.annotation.empty()) {
                        ImGui::TextColored(ImVec4(0.45f, 0.92f, 0.62f, 1.0f), "%s", ln.annotation.c_str());
                    }
                }
                ImGui::EndTable();
            }
            if (mono_font_) ImGui::PopFont();
            ImGui::EndTabItem();
        }

        // TAB 5: Security Surface & Driver Intelligence
        ImGuiTabItemFlags sec_flags = (inspector_tab_request_ == 4) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("Security Surface", nullptr, sec_flags)) {
            if (inspector_tab_request_ == 4) inspector_tab_request_ = -1;
            draw_security_surface_tab();
            ImGui::EndTabItem();
        }

        // TAB 6: Architecture-Aware Binary Evolution (Version A -> Version B Diff)
        ImGuiTabItemFlags evo_flags = (inspector_tab_request_ == 5) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("Binary Evolution", nullptr, evo_flags)) {
            if (inspector_tab_request_ == 5) inspector_tab_request_ = -1;
            draw_binary_evolution_tab();
            ImGui::EndTabItem();
        }

        // TAB 7: Multi-Module Ecosystem Graph
        ImGuiTabItemFlags eco_flags = (inspector_tab_request_ == 6) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("Ecosystem", nullptr, eco_flags)) {
            if (inspector_tab_request_ == 6) inspector_tab_request_ = -1;
            draw_ecosystem_tab();
            ImGui::EndTabItem();
        }

        // TAB 8: Reconstructed C++ Source (v4 IR/SSA/AST)
        ImGuiTabItemFlags cpp_flags = (inspector_tab_request_ == 7) ? ImGuiTabItemFlags_SetSelected : 0;
        if (ImGui::BeginTabItem("C++ Source (v4)", nullptr, cpp_flags)) {
            if (inspector_tab_request_ == 7) inspector_tab_request_ = -1;
            draw_reconstructed_cpp_tab();
            ImGui::EndTabItem();
        }

        ImGui::EndTabBar();
    }
}

void ArchaeologistAppUI::draw_reconstructed_cpp_tab() {
    if (current_disasm_rva_ == 0 || current_reconstructed_cpp_.empty()) {
        ImGui::TextDisabled("Select any function or virtual method to inspect its reconstructed C++20 body (IR -> SSA -> CFG -> AST).");
        return;
    }
    ImGui::TextColored(ImVec4(0.45f, 0.85f, 1.0f, 1.0f), "%s @ %s",
                       current_disasm_label_.c_str(), format_rva_hex(current_disasm_rva_).c_str());
    ImGui::TextDisabled("Confidence: %d%%  |  Lifted: %u insns  |  Unsupported: %u insns  |  RVA provenance inline",
                        static_cast<int>(current_recon_confidence_ * 100.0 + 0.5),
                        current_recon_lifted_, current_recon_unsupported_);
    ImGui::SameLine();
    if (ImGui::SmallButton("View Supporting ASM")) {
        inspector_tab_request_ = 3;
    }
    ImGui::Separator();

    if (mono_font_) ImGui::PushFont(mono_font_);
    ImGui::InputTextMultiline(
        "##ReconCppView",
        &current_reconstructed_cpp_,
        ImVec2(-1.0f, -1.0f),
        ImGuiInputTextFlags_ReadOnly);
    if (mono_font_) ImGui::PopFont();
}

void ArchaeologistAppUI::draw_security_surface_tab() {
    const auto& sec = session_.model.security;
    if (!sec.evaluated) {
        ImGui::TextDisabled("No PE security surface evaluation available.");
        return;
    }

    ImGui::BeginChild("##SecSurfaceScroll", ImVec2(0.0f, 0.0f), false);

    // 1. Multi-Signal Binary Role & Driver Classification
    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "1. Binary Role & Multi-Signal Evidence");
    ImGui::Text("Classified Role: %s  (%d%% confidence)",
                format_binary_role(sec.driver.role).c_str(),
                static_cast<int>(sec.driver.role_confidence * 100.0 + 0.5));
    for (const auto& ev : sec.driver.classification_evidence) {
        ImGui::BulletText("%s", ev.c_str());
    }
    ImGui::TextDisabled("PE Header CheckSum: 0x%08X (Computed: 0x%08X)  |  Overlay: %llu bytes",
                        sec.pe_checksum_header, sec.pe_checksum_computed,
                        static_cast<unsigned long long>(sec.overlay_bytes));

    // 2. PE Hardening & Mitigation Audit (Metadata Claim vs Structural Evidence vs Enforcement)
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "2. Hardening & Mitigation Audit (Metadata vs. Enforcement)");
    if (ImGui::BeginTable("##MitTbl", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Mitigation", ImGuiTableColumnFlags_WidthFixed, 175.0f);
        ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 155.0f);
        ImGui::TableSetupColumn("Structural Evidence (Hover for Runtime Enforcement Note)", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        for (const auto& m : sec.mitigations) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(m.name.c_str());
            ImGui::TableSetColumnIndex(1);
            const ImVec4 col = m.is_warning ? ImVec4(0.95f, 0.58f, 0.25f, 1.0f) : ImVec4(0.42f, 0.90f, 0.62f, 1.0f);
            ImGui::TextColored(col, "%s", m.status.c_str());
            ImGui::TableSetColumnIndex(2);
            ImGui::TextUnformatted(m.structural_evidence.c_str());
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
                ImGui::PushTextWrapPos(ImGui::GetFontSize() * 30.0f);
                ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "%s", m.name.c_str());
                ImGui::Text("Header Claim: %s", m.metadata_claim.c_str());
                ImGui::Text("Structural:   %s", m.structural_evidence.c_str());
                ImGui::Separator();
                ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "Runtime Enforcement Note:");
                ImGui::TextUnformatted(m.enforcement_note.c_str());
                ImGui::PopTextWrapPos();
                ImGui::EndTooltip();
            }
        }
        ImGui::EndTable();
    }

    // 3. Driver Surface, Device Objects & Decoded CTL_CODE IOCTL Dispatch
    if (sec.driver.is_kernel_driver() || !sec.driver.dispatch_slots.empty() ||
        !sec.driver.ioctls.empty() || !sec.driver.device_interfaces.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(ImVec4(0.95f, 0.72f, 0.32f, 1.0f), "3. Kernel Driver Attack Surface & IOCTL Dispatch");
        ImGui::Text("Raw Entry: 0x%X  ->  Real DriverEntry: 0x%X  |  DriverUnload: 0x%X",
                    sec.driver.raw_entry_rva, sec.driver.real_driver_entry_rva, sec.driver.driver_unload_rva);
        if (sec.driver.real_driver_entry_rva != 0) {
            ImGui::SameLine();
            if (ImGui::SmallButton("DriverEntry ASM")) {
                jump_to_function_asm(sec.driver.real_driver_entry_rva, "DriverEntry");
            }
        }
        ImGui::BulletText("Access Control: %s", sec.driver.access_control_summary.c_str());

        for (const auto& di : sec.driver.device_interfaces) {
            ImGui::BulletText("[%s] %s (@ 0x%X)", di.kind.c_str(), di.path.c_str(), di.string_rva);
        }

        if (!sec.driver.ioctls.empty() &&
            ImGui::BeginTable("##IoctlTbl", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
            ImGui::TableSetupColumn("IOCTL Code", ImGuiTableColumnFlags_WidthFixed, 92.0f);
            ImGui::TableSetupColumn("Transfer Method", ImGuiTableColumnFlags_WidthFixed, 138.0f);
            ImGui::TableSetupColumn("Access", ImGuiTableColumnFlags_WidthFixed, 140.0f);
            ImGui::TableSetupColumn("Assessment", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Go", ImGuiTableColumnFlags_WidthFixed, 42.0f);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < sec.driver.ioctls.size(); ++i) {
                const auto& io = sec.driver.ioctls[i];
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::Text("0x%08X", io.ioctl_code);
                ImGui::TableSetColumnIndex(1);
                const bool high_risk = (io.transfer_method == "METHOD_NEITHER");
                ImGui::TextColored(high_risk ? ImVec4(0.98f, 0.42f, 0.35f, 1.0f) : ImVec4(0.45f, 0.88f, 0.65f, 1.0f),
                                   "%s", io.transfer_method.c_str());
                ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(io.required_access.c_str());
                ImGui::TableSetColumnIndex(3); ImGui::TextDisabled("%s", io.risk_note.c_str());
                ImGui::TableSetColumnIndex(4);
                ImGui::PushID(static_cast<int>(i + 5000));
                if (io.handler_func_rva != 0 && ImGui::SmallButton("ASM")) {
                    jump_to_function_asm(io.handler_func_rva, "IOCTL_Handler_" + format_rva_hex(io.ioctl_code));
                }
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    // 4. Section Permissions & Entropy
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "4. PE Section Permissions & Shannon Entropy");
    if (ImGui::BeginTable("##SecEntTbl", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV)) {
        ImGui::TableSetupColumn("Section", ImGuiTableColumnFlags_WidthFixed, 90.0f);
        ImGui::TableSetupColumn("RVA / Size", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Perm", ImGuiTableColumnFlags_WidthFixed, 60.0f);
        ImGui::TableSetupColumn("Entropy (0..8 bits/B)", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();
        for (const auto& s : sec.sections) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(s.name.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::TextDisabled("0x%X (0x%X)", s.virtual_address, s.virtual_size);
            ImGui::TableSetColumnIndex(2);
            ImGui::TextColored(s.is_rwx ? ImVec4(0.98f, 0.38f, 0.35f, 1.0f) : ImVec4(0.75f, 0.82f, 0.90f, 1.0f),
                               "%s", s.permissions.c_str());
            ImGui::TableSetColumnIndex(3);
            ImGui::Text("%.2f%s", s.shannon_entropy, s.is_high_entropy ? "  [High Entropy / Packed?]" : "");
        }
        ImGui::EndTable();
    }

    // 5. RVA-Cited Capability Findings
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f),
                       "5. RVA-Cited Capability Intelligence (%zu findings)", sec.capabilities.size());
    if (!sec.capabilities.empty() &&
        ImGui::BeginTable("##CapTbl", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Category", ImGuiTableColumnFlags_WidthFixed, 145.0f);
        ImGui::TableSetupColumn("Capability", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Supporting RVA Evidence", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Go", ImGuiTableColumnFlags_WidthFixed, 42.0f);
        ImGui::TableHeadersRow();
        for (size_t i = 0; i < sec.capabilities.size(); ++i) {
            const auto& c = sec.capabilities[i];
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextColored(ImVec4(0.92f, 0.74f, 0.35f, 1.0f), "%s", c.category.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(c.capability.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::TextDisabled("%s", c.evidence.c_str());
            ImGui::TableSetColumnIndex(3);
            if (c.function_rva != 0) {
                ImGui::PushID(static_cast<int>(i + 9000));
                if (ImGui::SmallButton("ASM")) {
                    jump_to_function_asm(c.function_rva, session_.format_func_display(c.function_rva));
                }
                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }

    ImGui::EndChild();
}

void ArchaeologistAppUI::draw_binary_evolution_tab() {
    if (ImGui::Button("Select Updated Binary (Version B)...")) {
        auto p = open_file_dialog(L"PE Binaries (*.dll;*.exe;*.sys)\0*.dll;*.exe;*.sys\0All Files (*.*)\0*.*\0",
                                  L"Select Updated Binary (Version B)");
        if (!p.empty()) compare_with_binary(p);
    }
    const auto sample_v2 = find_sample_v2_dll_path();
    if (!sample_v2.empty()) {
        ImGui::SameLine();
        if (ImGui::Button("Demo: Diff SampleEngine v1 -> v2")) {
            compare_with_binary(sample_v2);
        }
    }
    if (has_evolution_report_) {
        ImGui::SameLine();
        ImGui::Checkbox("Split v1/v2 .hpp", &side_by_side_header_diff_);
    }

    if (!has_evolution_report_) {
        ImGui::Spacing();
        ImGui::TextDisabled("Compare the loaded baseline binary against an updated release to visualize ABI drift,");
        ImGui::TextDisabled("SDK/modding migration impact, side-by-side C++20 header diffs, and CFG function evolution.");
        return;
    }

    const auto& rep = evolution_report_;
    ImGui::Separator();
    ImGui::BeginChild("##EvoScroll", ImVec2(0.0f, 0.0f), false);

    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f),
                       "Architecture Evolution: %s  ->  %s",
                       rep.baseline_binary.c_str(), rep.updated_binary.c_str());
    ImGui::BulletText("Classes: +%u Added  |  ~%u Modified  |  -%u Removed  |  %u Unchanged",
                      rep.classes_added, rep.classes_modified, rep.classes_removed, rep.classes_unchanged);
    ImGui::BulletText("ABI & Modding Impact: %u ABI-breaking class(es)  |  %u modified VTable(s)  |  %u /GR- CFG-paired",
                      rep.abi_breaking_classes, rep.vtables_modified, rep.nortti_cfg_matched_classes);
    ImGui::BulletText("Functions: +%u New  |  ~%u Modified  |  -%u Removed",
                      rep.functions_added, rep.functions_modified, rep.functions_removed);

    // Focused C++20 Header Diff & Migration Impact for Selected Modified/Added Class
    const ClassEvolutionDiff* focused_cd = nullptr;
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged) continue;
        if (!selected_evo_class_name_.empty() && cd.class_name == selected_evo_class_name_) {
            focused_cd = &cd;
            break;
        }
    }
    if (!focused_cd) {
        for (const auto& cd : rep.class_diffs) {
            if (cd.kind != DiffChangeKind::Unchanged) {
                focused_cd = &cd;
                break;
            }
        }
    }

    if (focused_cd) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(ImVec4(0.98f, 0.68f, 0.28f, 1.0f),
                           "Selected Class C++20 Layout Diff & Migration Impact: %s",
                           focused_cd->class_name.c_str());
        for (const auto& ma : focused_cd->migration_advisories) {
            ImGui::TextColored(ImVec4(0.95f, 0.80f, 0.42f, 1.0f), "  * %s", ma.c_str());
        }
        for (const auto& rd : focused_cd->relation_deltas) {
            ImGui::TextColored(ImVec4(0.45f, 0.90f, 0.65f, 1.0f), "  %s", rd.c_str());
        }

        if (mono_font_) ImGui::PushFont(mono_font_);
        if (side_by_side_header_diff_) {
            if (ImGui::BeginTable("##SplitHdrDiff", 2, ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
                ImGui::TableSetupColumn(("Version A (" + rep.baseline_binary + ")").c_str(), ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn(("Version B (" + rep.updated_binary + ")").c_str(), ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::BeginChild("##OldHdrPane", ImVec2(0.0f, 210.0f), true);
                ImGui::TextUnformatted(focused_cd->old_header_code.empty() ? "// (Class absent in Version A)" : focused_cd->old_header_code.c_str());
                ImGui::EndChild();
                ImGui::TableSetColumnIndex(1);
                ImGui::BeginChild("##NewHdrPane", ImVec2(0.0f, 210.0f), true);
                ImGui::TextUnformatted(focused_cd->new_header_code.empty() ? "// (Class removed in Version B)" : focused_cd->new_header_code.c_str());
                ImGui::EndChild();
                ImGui::EndTable();
            }
        } else if (!focused_cd->header_diff_lines.empty()) {
            ImGui::BeginChild("##UnifiedHdrDiff", ImVec2(0.0f, 215.0f), true);
            const auto& dlines = focused_cd->header_diff_lines;
            bool skipped_gap = false;
            for (size_t li = 0; li < dlines.size(); ++li) {
                const auto& dl = dlines[li];
                bool near_change = (dl.op != ' ') || (li == 0) || (dl.text.starts_with("class ")) || (dl.text == "};");
                if (!near_change) {
                    for (size_t k = (li > 2 ? li - 2 : 0); k <= std::min(dlines.size() - 1, li + 2); ++k) {
                        if (dlines[k].op != ' ') { near_change = true; break; }
                    }
                }
                if (!near_change) {
                    if (!skipped_gap) {
                        ImGui::TextDisabled("  ...");
                        skipped_gap = true;
                    }
                    continue;
                }
                skipped_gap = false;
                if (dl.op == '+') {
                    ImGui::TextColored(ImVec4(0.38f, 0.94f, 0.58f, 1.0f), "+ %s", dl.text.c_str());
                } else if (dl.op == '-') {
                    ImGui::TextColored(ImVec4(0.98f, 0.44f, 0.40f, 1.0f), "- %s", dl.text.c_str());
                } else {
                    ImGui::TextDisabled("  %s", dl.text.c_str());
                }
            }
            ImGui::EndChild();
        }
        if (mono_font_) ImGui::PopFont();
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(ImVec4(0.95f, 0.72f, 0.32f, 1.0f), "1. All Changed Classes (Click to inspect C++20 Header Diff)");
    for (const auto& cd : rep.class_diffs) {
        if (cd.kind == DiffChangeKind::Unchanged) continue;
        const ImVec4 col = cd.kind == DiffChangeKind::Added ? ImVec4(0.42f, 0.90f, 0.62f, 1.0f)
                         : cd.kind == DiffChangeKind::Removed ? ImVec4(0.95f, 0.42f, 0.38f, 1.0f)
                         : (cd.is_abi_breaking ? ImVec4(0.98f, 0.58f, 0.25f, 1.0f) : ImVec4(0.55f, 0.82f, 1.0f, 1.0f));
        const char* tag = cd.kind == DiffChangeKind::Added ? "[+ADDED]"
                        : cd.kind == DiffChangeKind::Removed ? "[-REMOVED]"
                        : (cd.is_abi_breaking ? "[ABI BREAK]" : "[~MODIFIED]");

        char row_lbl[256];
        std::snprintf(row_lbl, sizeof(row_lbl), "%s %s  (sizeof 0x%X -> 0x%X | VT %u -> %u)##evo_%s",
                      tag, cd.class_name.c_str(), cd.old_sizeof, cd.new_sizeof,
                      cd.old_vtable_slots, cd.new_vtable_slots, cd.class_name.c_str());
        ImGui::PushStyleColor(ImGuiCol_Text, col);
        if (ImGui::Selectable(row_lbl, selected_evo_class_name_ == cd.class_name)) {
            selected_evo_class_name_ = cd.class_name;
            if (!cd.new_key.empty()) diff_selected_class_key_ = cd.new_key;
        }
        ImGui::PopStyleColor();
        for (const auto& fd : cd.field_deltas)    ImGui::BulletText("%s", fd.summary.c_str());
        for (const auto& rd : cd.relation_deltas) ImGui::BulletText("%s", rd.c_str());
        ImGui::Spacing();
    }

    ImGui::Separator();
    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f), "2. Function CFG & Dependency Evolution");
    for (const auto& fd : rep.function_diffs) {
        ImGui::TextColored(ImVec4(0.85f, 0.90f, 0.98f, 1.0f), "%s  (0x%X -> 0x%X)",
                           fd.semantic_id.c_str(), fd.old_rva, fd.new_rva);
        for (const auto& en : fd.evidence_notes) {
            ImGui::BulletText("%s", en.c_str());
        }
    }

    if (!rep.security_deltas.mitigation_changes.empty() ||
        !rep.security_deltas.ioctl_changes.empty() ||
        !rep.security_deltas.capability_changes.empty()) {
        ImGui::Spacing();
        ImGui::Separator();
        ImGui::TextColored(ImVec4(0.95f, 0.58f, 0.30f, 1.0f), "3. Security Surface Deltas");
        for (const auto& m : rep.security_deltas.mitigation_changes) ImGui::BulletText("Mitigation: %s", m.c_str());
        for (const auto& i : rep.security_deltas.ioctl_changes)      ImGui::BulletText("IOCTL: %s", i.c_str());
        for (const auto& c : rep.security_deltas.capability_changes) ImGui::BulletText("%s", c.c_str());
    }

    ImGui::EndChild();
}

void ArchaeologistAppUI::draw_ecosystem_tab() {
    if (ImGui::Button("Analyze Ecosystem Directory (.exe + .dll + .sys)...")) {
        auto dir = pick_folder_dialog(L"Select Folder Containing Multi-Module PE Ecosystem");
        if (!dir.empty()) analyze_ecosystem_directory(dir);
    }

    if (!has_ecosystem_report_) {
        ImGui::Spacing();
        ImGui::TextDisabled("Load a multi-binary application directory to map cross-module PE import/export bindings,");
        ImGui::TextDisabled("\\DosDevices\\ symbolic links, and user-mode DeviceIoControl -> kernel .sys IOCTL handlers.");
        return;
    }

    ImGui::Separator();
    ImGui::BeginChild("##EcoScroll", ImVec2(0.0f, 0.0f), false);
    ImGui::TextColored(ImVec4(0.45f, 0.82f, 1.0f, 1.0f),
                       "1. Ecosystem Modules (%zu binaries)", ecosystem_report_.modules.size());
    if (ImGui::BeginTable("##EcoModTbl", 5, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Role", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Classes", ImGuiTableColumnFlags_WidthFixed, 60.0f);
        ImGui::TableSetupColumn("Exports", ImGuiTableColumnFlags_WidthFixed, 60.0f);
        ImGui::TableSetupColumn("IOCTLs", ImGuiTableColumnFlags_WidthFixed, 60.0f);
        ImGui::TableHeadersRow();
        for (const auto& m : ecosystem_report_.modules) {
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(m.file_name.c_str());
            ImGui::TableSetColumnIndex(1); ImGui::TextDisabled("%s", format_binary_role(m.role).c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%u", m.app_classes);
            ImGui::TableSetColumnIndex(3); ImGui::Text("%u", m.exports);
            ImGui::TableSetColumnIndex(4); ImGui::Text("%u", m.ioctls);
        }
        ImGui::EndTable();
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::TextColored(ImVec4(0.45f, 0.88f, 0.62f, 1.0f),
                       "2. RVA-Cited Cross-Binary Bindings (%zu links)", ecosystem_report_.links.size());
    for (const auto& l : ecosystem_report_.links) {
        ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "[%s] %s -> %s (%s)",
                           format_cross_module_link_kind(l.kind).c_str(),
                           l.from_module.c_str(), l.to_module.c_str(), l.artifact_name.c_str());
        ImGui::BulletText("%s", l.evidence.c_str());
    }
    ImGui::EndChild();
}

void ArchaeologistAppUI::draw_console_panel() {
    if (ImGui::BeginTabBar("##ConsoleTabs")) {
        if (ImGui::BeginTabItem("Analysis Log")) {
            if (mono_font_) ImGui::PushFont(mono_font_);
            ImGui::BeginChild("##LogScroll", ImVec2(0.0f, 0.0f), false);
            for (const auto& entry : session_.logs) {
                ImGui::TextUnformatted(entry.c_str());
            }
            ImGui::EndChild();
            if (mono_font_) ImGui::PopFont();
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("Notable Constants")) {
            if (ImGui::BeginTable("##ConstTbl", 3, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY)) {
                ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Constant", ImGuiTableColumnFlags_WidthFixed, 140.0f);
                ImGui::TableSetupColumn("Semantic Meaning", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                for (const auto& nc : session_.model.constants) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    const std::string fl = session_.format_func_display(nc.func_rva);
                    if (ImGui::Selectable((fl + "##nc_" + std::to_string(nc.instruction_rva)).c_str(), false, ImGuiSelectableFlags_SpanAllColumns)) {
                        jump_to_function_asm(nc.func_rva, fl);
                    }
                    ImGui::TableSetColumnIndex(1); ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "%s", nc.value_repr.c_str());
                    ImGui::TableSetColumnIndex(2); ImGui::TextUnformatted(nc.meaning.c_str());
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }

        if (ImGui::BeginTabItem("PDB Validation Scorecard")) {
            const auto& v = session_.pdb_validation;
            if (!v.evaluated) {
                ImGui::TextDisabled("Attach a .pdb file to measure TP/FP/FN precision, recall, and confidence calibration against ground-truth symbols.");
            } else {
                ImGui::TextColored(ImVec4(0.42f, 0.90f, 0.62f, 1.0f),
                                   "Empirical Ground-Truth Calibration vs %s (ECE: %.1f%%)",
                                   v.pdb_path.c_str(), v.expected_calibration_error() * 100.0);
                ImGui::BulletText("Class Discovery TP / FP / FN: %u / %u / %u  (Precision %.1f%%, Recall %.1f%%)",
                                  v.class_tp, v.class_fp, v.class_fn, v.class_precision() * 100.0, v.class_recall() * 100.0);
                ImGui::BulletText("Exact sizeof(T) Claims: %u / %u exact  |  Lower-Bound Claims <= True Size: %u / %u",
                                  v.sizeof_exact_tp, v.sizeof_exact_claims, v.sizeof_bound_valid, v.sizeof_bound_claims);
                ImGui::BulletText("Member Field Offsets TP / FP / FN: %u / %u / %u  (Precision %.1f%%, Recall %.1f%%)",
                                  v.exact_field_offset_matches, v.field_offset_fp, v.field_offset_fn,
                                  v.field_precision() * 100.0, v.field_recall() * 100.0);
                ImGui::BulletText("Compatible C++ Field Types: %u / %u",
                                  v.exact_field_type_matches, v.exact_field_offset_matches);
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

std::filesystem::path ArchaeologistAppUI::open_file_dialog(const wchar_t* filter, const wchar_t* title) {
    wchar_t file_buf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = static_cast<HWND>(hwnd_);
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&ofn)) return std::filesystem::path(file_buf);
    return {};
}

std::filesystem::path ArchaeologistAppUI::save_file_dialog(const wchar_t* filter, const wchar_t* default_ext, const wchar_t* title) {
    wchar_t file_buf[MAX_PATH]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = static_cast<HWND>(hwnd_);
    ofn.lpstrFilter = filter;
    ofn.lpstrDefExt = default_ext;
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetSaveFileNameW(&ofn)) return std::filesystem::path(file_buf);
    return {};
}

std::filesystem::path ArchaeologistAppUI::pick_folder_dialog(const wchar_t* title) {
    std::filesystem::path chosen;
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg))) && dlg) {
        DWORD opts = 0;
        if (SUCCEEDED(dlg->GetOptions(&opts))) {
            dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        }
        dlg->SetTitle(title);
        if (SUCCEEDED(dlg->Show(static_cast<HWND>(hwnd_)))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item)) && item) {
                PWSTR psz = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &psz)) && psz) {
                    chosen = std::filesystem::path(psz);
                    CoTaskMemFree(psz);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return chosen;
}

void ArchaeologistAppUI::apply_demo_stage(int stage) {
    if (session_.model.classes.empty()) return;

    const auto* mgr = session_.model.find_class_by_name("Engine::CEntityManager");
    const auto* plr = session_.model.find_class_by_name("Engine::CPlayer");

    if (stage == 0) {
        // Stage 0: Full Subsystem Graph + Intelligence & Xrefs on CEntityManager
        if (mgr) selected_class_key_ = mgr->key;
        graph_.set_neighborhood_only(false, session_, selected_class_key_);
        inspector_tab_request_ = 0;
    } else if (stage == 1) {
        // Stage 1: 1-Hop Neighborhood Focus on CPlayer showing base CActor + composed CWeaponSystem + spawner CEntityManager
        if (plr) selected_class_key_ = plr->key;
        graph_.set_neighborhood_only(true, session_, selected_class_key_);
        inspector_tab_request_ = 0;
    } else if (stage == 2) {
        // Stage 2: Function Intelligence + Annotated Zydis Disassembly of CEntityManager::SpawnLocalPlayer
        if (mgr) {
            selected_class_key_ = mgr->key;
            graph_.set_neighborhood_only(true, session_, selected_class_key_);
            for (size_t vti : mgr->vtable_indices) {
                const auto& vt = session_.model.vtables[vti];
                if (vt.methods.size() > 1 && vt.methods[1].target_rva != 0) {
                    jump_to_function_asm(vt.methods[1].target_rva, session_.format_func_display(vt.methods[1].target_rva));
                    break;
                }
            }
        }
        inspector_tab_request_ = 3;
    } else if (stage == 3) {
        // Stage 3: Live Reconstructed C++20 Header Preview of CEntityManager.hpp
        if (mgr) selected_class_key_ = mgr->key;
        graph_.set_neighborhood_only(false, session_, selected_class_key_);
        inspector_tab_request_ = 1;
    }
}

} // namespace archaeologist::gui

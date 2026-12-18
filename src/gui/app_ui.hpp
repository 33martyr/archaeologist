#pragma once

#include "archaeologist/binary_evolution_differ.hpp"
#include "archaeologist/cpp_ast.hpp"
#include "archaeologist/ecosystem_analyzer.hpp"
#include "archaeologist/pipeline.hpp"
#include "archaeologist/project_exporter.hpp"
#include "class_graph_canvas.hpp"

#include <imgui.h>

#include <filesystem>
#include <string>
#include <vector>

namespace archaeologist::gui {

class ArchaeologistAppUI {
public:
    void initialize(void* native_hwnd, ImFont* ui_font, ImFont* mono_font);
    void render_frame();
    void handle_dropped_file(const std::filesystem::path& path);

    bool load_binary(const std::filesystem::path& binary_path);
    bool compare_with_binary(const std::filesystem::path& updated_binary_path);
    bool analyze_ecosystem_directory(const std::filesystem::path& dir_path);
    bool attach_pdb(const std::filesystem::path& pdb_path, bool enrich = true);
    bool import_ida_json(const std::filesystem::path& json_path);
    bool export_to_directory(const std::filesystem::path& out_dir);
    void apply_demo_stage(int stage);

private:
    void build_default_dock_layout(ImGuiID dockspace_id);
    void draw_toolbar();
    void draw_browser_panel();
    void draw_inspector_panel();
    void draw_security_surface_tab();
    void draw_binary_evolution_tab();
    void draw_ecosystem_tab();
    void draw_reconstructed_cpp_tab();
    void draw_console_panel();

    std::filesystem::path open_file_dialog(const wchar_t* filter, const wchar_t* title);
    std::filesystem::path save_file_dialog(const wchar_t* filter, const wchar_t* default_ext, const wchar_t* title);
    std::filesystem::path pick_folder_dialog(const wchar_t* title);
    std::filesystem::path find_sample_dll_path() const;
    std::filesystem::path find_sample_v2_dll_path() const;

    void jump_to_function_asm(uint32_t func_rva, const std::string& label);

    void* hwnd_ = nullptr;
    ImFont* ui_font_ = nullptr;
    ImFont* mono_font_ = nullptr;
    bool dock_initialized_ = false;

    AnalysisPipeline pipeline_;
    AnalysisSession session_;
    ClassGraphCanvas graph_;
    ExportOptions export_opts_{};

    std::string selected_class_key_;
    std::string browser_search_;
    std::string func_search_;
    std::string lead_search_;
    int behavior_filter_ = -1; // -1 = All non-thunk functions
    std::string status_banner_ = "Ready — Drop a compiled C++ PE (.dll / .exe) to run Binary Intelligence";

    int inspector_tab_request_ = -1;
    uint32_t current_disasm_rva_ = 0;
    std::string current_disasm_label_;
    std::vector<DisasmLine> disasm_lines_;
    std::string current_reconstructed_cpp_;
    uint32_t current_recon_lifted_ = 0;
    uint32_t current_recon_unsupported_ = 0;
    double current_recon_confidence_ = 0.0;

    bool has_evolution_report_ = false;
    bool diff_overlay_on_graph_ = false;
    bool side_by_side_header_diff_ = false;
    AnalysisPipeline diff_pipeline_;
    AnalysisSession diff_session_;
    ClassGraphCanvas diff_graph_;
    std::string diff_selected_class_key_;
    std::string selected_evo_class_name_;
    BinaryEvolutionReport evolution_report_;

    bool has_ecosystem_report_ = false;
    EcosystemReport ecosystem_report_;
};

} // namespace archaeologist::gui

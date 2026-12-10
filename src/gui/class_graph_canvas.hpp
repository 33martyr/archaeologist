#pragma once

#include "archaeologist/binary_evolution_differ.hpp"
#include "archaeologist/model.hpp"

#include <imgui.h>

#include <string>
#include <unordered_map>

namespace archaeologist::gui {

struct GraphNodeVisual {
    ImVec2 pos{0.0f, 0.0f};
    ImVec2 size{296.0f, 120.0f};
    int layer = 0;
};

struct GraphNavigationAction {
    bool jump_to_asm = false;
    uint32_t target_func_rva = 0;
    std::string label;
    int request_inspector_tab = -1; // 0: Intel/Xrefs, 1: Header, 2: Edit, 3: Function & ASM
};

class ClassGraphCanvas {
public:
    void reset_for_session(AnalysisSession& session);
    void auto_layout(AnalysisSession& session, const std::string& focus_center_key = {});
    void zoom_to_fit(const AnalysisSession& session, ImVec2 canvas_size);
    void focus_class(const std::string& class_key, ImVec2 canvas_size);

    bool show_stl_runtime() const { return show_stl_runtime_; }
    void set_show_stl_runtime(bool v) { show_stl_runtime_ = v; }

    bool neighborhood_only() const { return neighborhood_only_; }
    void set_neighborhood_only(bool v, AnalysisSession& session, const std::string& center_key);

    bool draw(
        AnalysisSession& session,
        std::string& selected_class_key,
        ImFont* mono_font,
        GraphNavigationAction* out_nav = nullptr,
        const BinaryEvolutionReport* evo_overlay = nullptr);

private:
    bool is_class_visible_domain(const ReconstructedClass& cls) const;
    ImVec2 compute_node_size(const AnalysisSession& session, const ReconstructedClass& cls) const;

    std::unordered_map<std::string, GraphNodeVisual> nodes_;
    ImVec2 pan_{60.0f, 60.0f};
    float zoom_ = 0.95f;
    bool needs_initial_fit_ = true;

    std::string dragging_key_;
    std::string context_menu_key_;
    std::string search_query_;
    float min_confidence_ = 0.0f;
    bool show_stl_runtime_ = false;
    bool show_subsystem_edges_ = true;
    bool neighborhood_only_ = false;
    bool show_methods_ = true;
    bool show_fields_ = true;
    bool show_minimap_ = true;
};

} // namespace archaeologist::gui

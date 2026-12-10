#include "class_graph_canvas.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <unordered_set>

namespace archaeologist::gui {

namespace {

bool icontains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                          [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); });
    return it != hay.end();
}

ImU32 confidence_header_color(const ReconstructedClass& cls) {
    if (cls.sources & Evidence_PDB)     return IM_COL32(26, 118, 72, 255);
    if (cls.inferred_size == 0)         return IM_COL32(118, 74, 24, 255);
    if (!cls.has_rtti)                  return IM_COL32(92, 68, 128, 255); // Purple-Slate (/GR- anonymous class)
    if (cls.overall_confidence >= 0.85) return IM_COL32(26, 88, 138, 255);
    if (cls.overall_confidence >= 0.65) return IM_COL32(58, 74, 124, 255);
    return IM_COL32(126, 84, 24, 255);
}

void draw_arrow_head(ImDrawList* dl, ImVec2 tip, ImVec2 from_dir, float size, ImU32 col) {
    const float len = std::sqrt(from_dir.x * from_dir.x + from_dir.y * from_dir.y);
    if (len < 1e-4f) return;
    const ImVec2 u{from_dir.x / len, from_dir.y / len};
    const ImVec2 n{-u.y, u.x};
    const ImVec2 p1{tip.x + u.x * size + n.x * (size * 0.55f), tip.y + u.y * size + n.y * (size * 0.55f)};
    const ImVec2 p2{tip.x + u.x * size - n.x * (size * 0.55f), tip.y + u.y * size - n.y * (size * 0.55f)};
    dl->AddTriangleFilled(tip, p1, p2, col);
}

// Minimum distance from screen point `pt` to cubic Bezier curve sampled in 14 segments
float dist_to_cubic_bezier(ImVec2 pt, ImVec2 p0, ImVec2 p1, ImVec2 p2, ImVec2 p3) {
    float best_d2 = 1e18f;
    ImVec2 prev = p0;
    constexpr int kSteps = 14;
    for (int i = 1; i <= kSteps; ++i) {
        const float t = static_cast<float>(i) / static_cast<float>(kSteps);
        const float u = 1.0f - t;
        const ImVec2 cur{
            u*u*u*p0.x + 3.0f*u*u*t*p1.x + 3.0f*u*t*t*p2.x + t*t*t*p3.x,
            u*u*u*p0.y + 3.0f*u*u*t*p1.y + 3.0f*u*t*t*p2.y + t*t*t*p3.y
        };
        const float vx = cur.x - prev.x;
        const float vy = cur.y - prev.y;
        const float wx = pt.x - prev.x;
        const float wy = pt.y - prev.y;
        const float vlen2 = vx*vx + vy*vy;
        float proj = (vlen2 > 1e-4f) ? ((wx*vx + wy*vy) / vlen2) : 0.0f;
        proj = std::clamp(proj, 0.0f, 1.0f);
        const float dx = pt.x - (prev.x + proj * vx);
        const float dy = pt.y - (prev.y + proj * vy);
        best_d2 = std::min(best_d2, dx*dx + dy*dy);
        prev = cur;
    }
    return std::sqrt(best_d2);
}

std::unordered_set<std::string> collect_one_hop_neighborhood(
    const AnalysisSession& session,
    const std::string& center_key) {
    std::unordered_set<std::string> keep;
    if (center_key.empty()) return keep;
    keep.insert(center_key);

    if (const auto* c = session.model.find_class(center_key)) {
        for (const auto& b : c->base_classes) {
            if (b.is_direct) keep.insert(b.class_key);
        }
    }
    for (const auto& other : session.model.classes) {
        for (const auto& b : other.base_classes) {
            if (b.is_direct && b.class_key == center_key) {
                keep.insert(other.key);
            }
        }
    }
    for (const auto& rel : session.model.class_relations) {
        if (rel.from_class_key == center_key) keep.insert(rel.to_class_key);
        if (rel.to_class_key == center_key)   keep.insert(rel.from_class_key);
    }
    return keep;
}

} // namespace

bool ClassGraphCanvas::is_class_visible_domain(const ReconstructedClass& cls) const {
    if (!show_stl_runtime_ && cls.domain == ClassDomain::RuntimeOrSTL) {
        return false;
    }
    return true;
}

ImVec2 ClassGraphCanvas::compute_node_size(const AnalysisSession& session, const ReconstructedClass& cls) const {
    float h = 58.0f;
    if (show_methods_) {
        size_t own_methods = 0;
        if (!cls.vtable_indices.empty()) {
            const auto& vt = session.model.vtables[cls.vtable_indices.front()];
            for (const auto& m : vt.methods) {
                if (!m.is_inherited_unmodified) ++own_methods;
            }
        }
        const size_t shown = std::min<size_t>(own_methods, 4);
        if (shown > 0) {
            h += 20.0f + static_cast<float>(shown) * 17.0f;
            if (own_methods > shown) h += 15.0f;
        }
    }
    if (show_fields_ && !cls.fields.empty()) {
        const size_t shown = std::min<size_t>(cls.fields.size(), 5);
        h += 20.0f + static_cast<float>(shown) * 17.0f;
        if (cls.fields.size() > shown) h += 15.0f;
    }
    return ImVec2(296.0f, std::max(84.0f, h + 10.0f));
}

void ClassGraphCanvas::set_neighborhood_only(bool v, AnalysisSession& session, const std::string& center_key) {
    neighborhood_only_ = v;
    auto_layout(session, center_key);
    needs_initial_fit_ = true;
}

void ClassGraphCanvas::reset_for_session(AnalysisSession& session) {
    nodes_.clear();
    dragging_key_.clear();
    context_menu_key_.clear();

    // Auto-enable 1-Hop Neighborhood Focus on large real-world binaries (> 55 app classes) so initial view is crisp!
    size_t app_count = 0;
    for (const auto& c : session.model.classes) {
        if (c.domain == ClassDomain::Application) ++app_count;
    }
    neighborhood_only_ = (app_count > 55);

    auto_layout(session);

    for (const auto& cls : session.model.classes) {
        auto it = session.overlay.classes.find(cls.key);
        if (it != session.overlay.classes.end() && it->second.has_graph_pos) {
            nodes_[cls.key].pos = ImVec2(it->second.graph_x, it->second.graph_y);
        }
    }
    needs_initial_fit_ = true;
}

void ClassGraphCanvas::auto_layout(AnalysisSession& session, const std::string& focus_center_key) {
    const auto& classes = session.model.classes;
    if (classes.empty()) return;

    std::unordered_set<std::string> allowed_set;
    if (neighborhood_only_ && !focus_center_key.empty()) {
        allowed_set = collect_one_hop_neighborhood(session, focus_center_key);
    }

    std::unordered_map<std::string, int> depth_memo;
    std::unordered_set<std::string> visiting;

    auto calc_depth = [&](auto& self, const std::string& key) -> int {
        if (auto it = depth_memo.find(key); it != depth_memo.end()) return it->second;
        if (visiting.contains(key)) return 0;
        visiting.insert(key);

        int d = 0;
        if (const auto* cls = session.model.find_class(key)) {
            for (const auto& b : cls->base_classes) {
                if (b.is_direct && session.model.find_class(b.class_key) != nullptr) {
                    if (!allowed_set.empty() && !allowed_set.contains(b.class_key)) continue;
                    d = std::max(d, 1 + self(self, b.class_key));
                }
            }
        }
        visiting.erase(key);
        depth_memo[key] = d;
        return d;
    };

    std::map<int, std::vector<const ReconstructedClass*>> layers;
    for (const auto& cls : classes) {
        if (!is_class_visible_domain(cls)) continue;
        if (!allowed_set.empty() && !allowed_set.contains(cls.key)) continue;
        const int d = calc_depth(calc_depth, cls.key);
        layers[d].push_back(&cls);
        nodes_[cls.key].layer = d;
        nodes_[cls.key].size = compute_node_size(session, cls);
    }

    const float x_gap = 72.0f;
    const float y_gap = 105.0f;
    float current_y = 40.0f;

    for (auto& [layer_idx, vec] : layers) {
        if (layer_idx == 0) {
            std::sort(vec.begin(), vec.end(), [&](const ReconstructedClass* a, const ReconstructedClass* b) {
                return session.effective_qualified_name(*a) < session.effective_qualified_name(*b);
            });
        } else {
            std::sort(vec.begin(), vec.end(), [&](const ReconstructedClass* a, const ReconstructedClass* b) {
                auto avg_parent_x = [&](const ReconstructedClass* c) {
                    float sum = 0.0f;
                    int cnt = 0;
                    for (const auto& br : c->base_classes) {
                        if (br.is_direct && nodes_.contains(br.class_key)) {
                            sum += nodes_[br.class_key].pos.x;
                            ++cnt;
                        }
                    }
                    return cnt > 0 ? (sum / static_cast<float>(cnt)) : 0.0f;
                };
                const float ax = avg_parent_x(a);
                const float bx = avg_parent_x(b);
                if (std::abs(ax - bx) > 1.0f) return ax < bx;
                return session.effective_qualified_name(*a) < session.effective_qualified_name(*b);
            });
        }

        // Wrap wide layers to match canvas aspect ratio (3 cards/row in 1-hop focus, 5 cards/row in full view)
        const size_t max_cards_per_row = (!allowed_set.empty() && allowed_set.size() <= 10) ? 3u : 5u;
        for (size_t row_start = 0; row_start < vec.size(); row_start += max_cards_per_row) {
            const size_t row_end = std::min(vec.size(), row_start + max_cards_per_row);
            float total_row_w = 0.0f;
            float max_row_h = 100.0f;
            for (size_t i = row_start; i < row_end; ++i) {
                const ImVec2 sz = compute_node_size(session, *vec[i]);
                nodes_[vec[i]->key].size = sz;
                total_row_w += sz.x;
                if (i + 1 < row_end) total_row_w += x_gap;
                max_row_h = std::max(max_row_h, sz.y);
            }

            float cur_x = -total_row_w * 0.5f + 600.0f;
            for (size_t i = row_start; i < row_end; ++i) {
                auto& nv = nodes_[vec[i]->key];
                nv.pos = ImVec2(cur_x, current_y);
                cur_x += nv.size.x + x_gap;
            }
            current_y += max_row_h + y_gap;
        }
    }
}

void ClassGraphCanvas::zoom_to_fit(const AnalysisSession& session, ImVec2 canvas_size) {
    if (nodes_.empty() || canvas_size.x < 80.0f || canvas_size.y < 80.0f) return;

    float min_x = 1e9f, min_y = 1e9f, max_x = -1e9f, max_y = -1e9f;
    for (const auto& cls : session.model.classes) {
        if (!is_class_visible_domain(cls)) continue;
        auto it = nodes_.find(cls.key);
        if (it == nodes_.end()) continue;
        min_x = std::min(min_x, it->second.pos.x);
        min_y = std::min(min_y, it->second.pos.y);
        max_x = std::max(max_x, it->second.pos.x + it->second.size.x);
        max_y = std::max(max_y, it->second.pos.y + it->second.size.y);
    }
    if (min_x >= max_x || min_y >= max_y) return;

    const float world_w = (max_x - min_x) + 130.0f;
    const float world_h = (max_y - min_y) + 130.0f;
    zoom_ = std::clamp(std::min(canvas_size.x / world_w, canvas_size.y / world_h), 0.22f, 1.15f);

    const float cx = (min_x + max_x) * 0.5f;
    const float cy = (min_y + max_y) * 0.5f;
    pan_.x = canvas_size.x * 0.5f - cx * zoom_;
    pan_.y = canvas_size.y * 0.5f - cy * zoom_;
}

void ClassGraphCanvas::focus_class(const std::string& class_key, ImVec2 canvas_size) {
    auto it = nodes_.find(class_key);
    if (it == nodes_.end() || canvas_size.x < 50.0f) return;
    const float cx = it->second.pos.x + it->second.size.x * 0.5f;
    const float cy = it->second.pos.y + it->second.size.y * 0.5f;
    pan_.x = canvas_size.x * 0.5f - cx * zoom_;
    pan_.y = canvas_size.y * 0.5f - cy * zoom_;
}

bool ClassGraphCanvas::draw(
    AnalysisSession& session,
    std::string& selected_class_key,
    ImFont* mono_font,
    GraphNavigationAction* out_nav,
    const BinaryEvolutionReport* evo_overlay) {
    bool selection_changed = false;

    std::unordered_map<std::string, const ClassEvolutionDiff*> evo_by_new_key;
    if (evo_overlay) {
        for (const auto& cd : evo_overlay->class_diffs) {
            if (!cd.new_key.empty()) evo_by_new_key[cd.new_key] = &cd;
        }
    }

    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(7.0f, 6.0f));
    ImGui::SetNextItemWidth(150.0f);
    char filter_buf[128]{};
    std::snprintf(filter_buf, sizeof(filter_buf), "%s", search_query_.c_str());
    if (ImGui::InputTextWithHint("##graph_search", "Search graph...", filter_buf, sizeof(filter_buf))) {
        search_query_ = filter_buf;
    }
    ImGui::SameLine();
    ImGui::Checkbox("Links", &show_subsystem_edges_);
    ImGui::SameLine();
    if (ImGui::Checkbox("1-Hop Focus", &neighborhood_only_)) {
        auto_layout(session, selected_class_key);
        needs_initial_fit_ = true;
    }
    ImGui::SameLine();
    if (ImGui::Checkbox("STL/CRT", &show_stl_runtime_)) {
        auto_layout(session, selected_class_key);
        needs_initial_fit_ = true;
    }
    ImGui::SameLine();
    if (ImGui::Checkbox("Methods", &show_methods_)) {
        for (const auto& c : session.model.classes) nodes_[c.key].size = compute_node_size(session, c);
    }
    ImGui::SameLine();
    if (ImGui::Checkbox("Fields", &show_fields_)) {
        for (const auto& c : session.model.classes) nodes_[c.key].size = compute_node_size(session, c);
    }
    ImGui::SameLine();
    if (ImGui::Button("Auto-Layout")) {
        auto_layout(session, selected_class_key);
        needs_initial_fit_ = true;
    }
    ImGui::SameLine();
    const ImVec2 avail_preview = ImGui::GetContentRegionAvail();
    if (ImGui::Button("Fit")) {
        zoom_to_fit(session, ImVec2(avail_preview.x, avail_preview.y - 30.0f));
    }
    ImGui::SameLine();
    if (ImGui::Button("Center") && !selected_class_key.empty()) {
        focus_class(selected_class_key, ImVec2(avail_preview.x, avail_preview.y - 30.0f));
    }
    ImGui::PopStyleVar();

    const ImVec2 canvas_p0 = ImGui::GetCursorScreenPos();
    ImVec2 canvas_sz = ImGui::GetContentRegionAvail();
    canvas_sz.x = std::max(canvas_sz.x, 64.0f);
    canvas_sz.y = std::max(canvas_sz.y, 64.0f);
    const ImVec2 canvas_p1{canvas_p0.x + canvas_sz.x, canvas_p0.y + canvas_sz.y};

    std::unordered_set<std::string> neighborhood_keys;
    if (neighborhood_only_ && !selected_class_key.empty()) {
        neighborhood_keys = collect_one_hop_neighborhood(session, selected_class_key);
    }

    if (needs_initial_fit_ && !nodes_.empty() && canvas_sz.x > 120.0f && canvas_sz.y > 120.0f) {
        if (neighborhood_only_ && !selected_class_key.empty()) {
            auto_layout(session, selected_class_key);
        }
        // Fit strictly to currently visible nodes
        float min_x = 1e9f, min_y = 1e9f, max_x = -1e9f, max_y = -1e9f;
        for (const auto& cls : session.model.classes) {
            if (!is_class_visible_domain(cls)) continue;
            if (neighborhood_only_ && !neighborhood_keys.empty() && !neighborhood_keys.contains(cls.key)) continue;
            auto it = nodes_.find(cls.key);
            if (it == nodes_.end()) continue;
            min_x = std::min(min_x, it->second.pos.x);
            min_y = std::min(min_y, it->second.pos.y);
            max_x = std::max(max_x, it->second.pos.x + it->second.size.x);
            max_y = std::max(max_y, it->second.pos.y + it->second.size.y);
        }
        if (max_x > min_x && max_y > min_y) {
            zoom_ = std::clamp(std::min(canvas_sz.x / ((max_x - min_x) + 120.0f),
                                        canvas_sz.y / ((max_y - min_y) + 120.0f)), 0.25f, 1.15f);
            pan_.x = canvas_sz.x * 0.5f - ((min_x + max_x) * 0.5f) * zoom_;
            pan_.y = canvas_sz.y * 0.5f - ((min_y + max_y) * 0.5f) * zoom_;
        }
        needs_initial_fit_ = false;
    }

    ImGui::InvisibleButton("##class_graph_surface", canvas_sz,
                           ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight | ImGuiButtonFlags_MouseButtonMiddle);
    const bool canvas_hovered = ImGui::IsItemHovered();
    const ImGuiIO& io = ImGui::GetIO();

    if (canvas_hovered && std::abs(io.MouseWheel) > 0.001f) {
        const ImVec2 mouse_local{io.MousePos.x - canvas_p0.x, io.MousePos.y - canvas_p0.y};
        const ImVec2 world_before{(mouse_local.x - pan_.x) / zoom_, (mouse_local.y - pan_.y) / zoom_};
        zoom_ = std::clamp(zoom_ * std::pow(1.12f, io.MouseWheel), 0.20f, 2.40f);
        pan_.x = mouse_local.x - world_before.x * zoom_;
        pan_.y = mouse_local.y - world_before.y * zoom_;
    }

    if (canvas_hovered && (ImGui::IsMouseDragging(ImGuiMouseButton_Right, 4.0f) ||
                           ImGui::IsMouseDragging(ImGuiMouseButton_Middle, 0.0f))) {
        pan_.x += io.MouseDelta.x;
        pan_.y += io.MouseDelta.y;
    }

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(canvas_p0, canvas_p1, true);

    dl->AddRectFilled(canvas_p0, canvas_p1, IM_COL32(11, 15, 22, 255));
    const float grid_step = 40.0f * zoom_;
    if (grid_step >= 12.0f) {
        const ImU32 grid_col = IM_COL32(28, 36, 48, 170);
        for (float x = std::fmod(pan_.x, grid_step); x < canvas_sz.x; x += grid_step) {
            if (x >= 0.0f) dl->AddLine(ImVec2(canvas_p0.x + x, canvas_p0.y), ImVec2(canvas_p0.x + x, canvas_p1.y), grid_col);
        }
        for (float y = std::fmod(pan_.y, grid_step); y < canvas_sz.y; y += grid_step) {
            if (y >= 0.0f) dl->AddLine(ImVec2(canvas_p0.x, canvas_p0.y + y), ImVec2(canvas_p1.x, canvas_p0.y + y), grid_col);
        }
    }

    if (session.model.classes.empty()) {
        const char* msg = "Drop a compiled C++ .dll / .exe here, or click 'Load Sample Engine DLL' in the toolbar";
        const ImVec2 ts = ImGui::CalcTextSize(msg);
        dl->AddText(ImVec2(canvas_p0.x + (canvas_sz.x - ts.x) * 0.5f, canvas_p0.y + (canvas_sz.y - ts.y) * 0.5f),
                    IM_COL32(130, 148, 172, 220), msg);
        dl->PopClipRect();
        return false;
    }

    auto to_screen = [&](ImVec2 world) -> ImVec2 {
        return ImVec2(canvas_p0.x + pan_.x + world.x * zoom_, canvas_p0.y + pan_.y + world.y * zoom_);
    };

    std::unordered_set<std::string> visible_keys;
    std::unordered_set<std::string> matched_keys;
    for (const auto& cls : session.model.classes) {
        if (!is_class_visible_domain(cls)) continue;
        if (neighborhood_only_ && !neighborhood_keys.empty() && !neighborhood_keys.contains(cls.key)) continue;
        if (cls.overall_confidence + 1e-4 < min_confidence_) continue;
        auto ov_it = session.overlay.classes.find(cls.key);
        if (ov_it != session.overlay.classes.end() && ov_it->second.excluded) continue;
        visible_keys.insert(cls.key);

        bool match = icontains(session.effective_qualified_name(cls), search_query_);
        if (!match) {
            for (const auto& f : cls.fields) {
                if (icontains(session.effective_field_name(cls, f), search_query_) ||
                    icontains(session.effective_field_type(cls, f), search_query_)) {
                    match = true;
                    break;
                }
            }
        }
        if (match) matched_keys.insert(cls.key);
    }

    // Node Hit-Testing first so node hover takes priority over wire hover
    std::string hovered_key;
    if (canvas_hovered) {
        for (auto it = session.model.classes.rbegin(); it != session.model.classes.rend(); ++it) {
            if (!visible_keys.contains(it->key)) continue;
            const auto& nv = nodes_[it->key];
            const ImVec2 s0 = to_screen(nv.pos);
            const ImVec2 s1{s0.x + nv.size.x * zoom_, s0.y + nv.size.y * zoom_};
            if (io.MousePos.x >= s0.x && io.MousePos.x <= s1.x && io.MousePos.y >= s0.y && io.MousePos.y <= s1.y) {
                hovered_key = it->key;
                break;
            }
        }
    }

    const ClassRelation* hovered_relation = nullptr;
    float best_edge_dist = 9.0f;

    // 1A. Draw Inheritance Edges (Base bottom -> Derived top) + Edge Hit-Testing
    for (const auto& rel : session.model.class_relations) {
        if (rel.kind != RelationKind::Inherits) continue;
        if (!visible_keys.contains(rel.from_class_key) || !visible_keys.contains(rel.to_class_key)) continue;
        auto child_it = nodes_.find(rel.from_class_key);
        auto base_it = nodes_.find(rel.to_class_key);
        if (child_it == nodes_.end() || base_it == nodes_.end()) continue;

        const ImVec2 p_base = to_screen(ImVec2(
            base_it->second.pos.x + base_it->second.size.x * 0.5f,
            base_it->second.pos.y + base_it->second.size.y));
        const ImVec2 p_child = to_screen(ImVec2(
            child_it->second.pos.x + child_it->second.size.x * 0.5f,
            child_it->second.pos.y));
        const float dy = std::max(40.0f * zoom_, std::abs(p_child.y - p_base.y) * 0.48f);
        const ImVec2 c1{p_base.x, p_base.y + dy};
        const ImVec2 c2{p_child.x, p_child.y - dy};

        if (canvas_hovered && hovered_key.empty()) {
            const float d = dist_to_cubic_bezier(io.MousePos, p_base, c1, c2, p_child);
            if (d < best_edge_dist) {
                best_edge_dist = d;
                hovered_relation = &rel;
            }
        }

        const bool is_edge_hov = (hovered_relation == &rel);
        const bool edge_selected = is_edge_hov || (selected_class_key == rel.from_class_key || selected_class_key == rel.to_class_key);
        const bool is_virt = (rel.label == "virtual base");
        ImU32 wire_col = IM_COL32(78, 168, 222, 185);
        if (is_virt)              wire_col = edge_selected ? IM_COL32(255, 215, 90, 255) : IM_COL32(224, 172, 52, 205);
        else if (rel.field_offset > 0) wire_col = edge_selected ? IM_COL32(215, 150, 255, 255) : IM_COL32(168, 108, 230, 205);
        else if (edge_selected)   wire_col = IM_COL32(115, 225, 255, 255);

        const float thickness = (is_edge_hov ? 3.6f : (edge_selected ? 2.7f : 1.9f)) * std::clamp(zoom_, 0.65f, 1.3f);
        dl->AddBezierCubic(p_base, c1, c2, p_child, wire_col, thickness);
        draw_arrow_head(dl, p_base, ImVec2(0.0f, 1.0f), 9.0f * std::clamp(zoom_, 0.6f, 1.25f), wire_col);

        if (zoom_ >= 0.55f && (rel.field_offset > 0 || is_virt)) {
            const ImVec2 mid{(p_base.x + p_child.x) * 0.5f, (p_base.y + p_child.y) * 0.5f};
            const ImVec2 ts = ImGui::CalcTextSize(rel.label.c_str());
            dl->AddRectFilled(ImVec2(mid.x - ts.x * 0.5f - 5.0f, mid.y - ts.y * 0.5f - 2.0f),
                              ImVec2(mid.x + ts.x * 0.5f + 5.0f, mid.y + ts.y * 0.5f + 2.0f),
                              IM_COL32(18, 22, 32, 235), 4.0f);
            dl->AddText(ImVec2(mid.x - ts.x * 0.5f, mid.y - ts.y * 0.5f), wire_col, rel.label.c_str());
        }
    }

    // 1B. Draw Subsystem Architecture Edges + Edge Hit-Testing
    if (show_subsystem_edges_) {
        for (const auto& rel : session.model.class_relations) {
            if (rel.kind == RelationKind::Inherits) continue;
            if (!visible_keys.contains(rel.from_class_key) || !visible_keys.contains(rel.to_class_key)) continue;
            auto fit = nodes_.find(rel.from_class_key);
            auto tit = nodes_.find(rel.to_class_key);
            if (fit == nodes_.end() || tit == nodes_.end()) continue;

            const bool from_is_left = (fit->second.pos.x <= tit->second.pos.x);
            const ImVec2 p_from = to_screen(ImVec2(
                from_is_left ? (fit->second.pos.x + fit->second.size.x) : fit->second.pos.x,
                fit->second.pos.y + fit->second.size.y * 0.42f));
            const ImVec2 p_to = to_screen(ImVec2(
                from_is_left ? tit->second.pos.x : (tit->second.pos.x + tit->second.size.x),
                tit->second.pos.y + tit->second.size.y * 0.42f));
            const float dx = (from_is_left ? 1.0f : -1.0f) * std::max(55.0f * zoom_, std::abs(p_to.x - p_from.x) * 0.40f);
            const ImVec2 c1{p_from.x + dx, p_from.y};
            const ImVec2 c2{p_to.x - dx, p_to.y};

            if (canvas_hovered && hovered_key.empty()) {
                const float d = dist_to_cubic_bezier(io.MousePos, p_from, c1, c2, p_to);
                if (d < best_edge_dist) {
                    best_edge_dist = d;
                    hovered_relation = &rel;
                }
            }

            const bool is_edge_hov = (hovered_relation == &rel);
            const bool active = is_edge_hov || (selected_class_key == rel.from_class_key || selected_class_key == rel.to_class_key);
            ImU32 col = IM_COL32(72, 214, 142, active ? 255 : 175);
            if (rel.kind == RelationKind::Constructs)   col = IM_COL32(250, 146, 72, active ? 255 : 185);
            else if (rel.kind == RelationKind::CallsMethod) col = IM_COL32(148, 198, 235, active ? 245 : 135);

            dl->AddBezierCubic(p_from, c1, c2, p_to, col,
                               (is_edge_hov ? 3.5f : (active ? 2.6f : 1.7f)) * std::clamp(zoom_, 0.65f, 1.25f));
            draw_arrow_head(dl, p_to, ImVec2(from_is_left ? -1.0f : 1.0f, 0.0f), 8.5f * std::clamp(zoom_, 0.6f, 1.2f), col);

            if (zoom_ >= 0.52f && !rel.label.empty()) {
                const ImVec2 mid{(p_from.x + p_to.x) * 0.5f, (p_from.y + p_to.y) * 0.5f - 8.0f * zoom_};
                const ImVec2 ts = ImGui::CalcTextSize(rel.label.c_str());
                dl->AddRectFilled(ImVec2(mid.x - ts.x * 0.5f - 5.0f, mid.y - ts.y * 0.5f - 2.0f),
                                  ImVec2(mid.x + ts.x * 0.5f + 5.0f, mid.y + ts.y * 0.5f + 2.0f),
                                  IM_COL32(14, 18, 26, 235), 4.0f);
                dl->AddRect(ImVec2(mid.x - ts.x * 0.5f - 5.0f, mid.y - ts.y * 0.5f - 2.0f),
                            ImVec2(mid.x + ts.x * 0.5f + 5.0f, mid.y + ts.y * 0.5f + 2.0f), col, 4.0f);
                dl->AddText(ImVec2(mid.x - ts.x * 0.5f, mid.y - ts.y * 0.5f), col, rel.label.c_str());
            }
        }
    }

    // Edge Hover Rationale Tooltip & Click-to-Disassembly!
    if (hovered_relation != nullptr) {
        const auto* fc = session.model.find_class(hovered_relation->from_class_key);
        const auto* tc = session.model.find_class(hovered_relation->to_class_key);
        ImGui::BeginTooltip();
        ImGui::TextColored(ImVec4(0.48f, 0.86f, 1.0f, 1.0f), "%s  --[%s]-->  %s",
                           fc ? session.effective_qualified_name(*fc).c_str() : hovered_relation->from_class_key.c_str(),
                           format_relation_kind(hovered_relation->kind).c_str(),
                           tc ? session.effective_qualified_name(*tc).c_str() : hovered_relation->to_class_key.c_str());
        if (!hovered_relation->rationale.empty()) {
            ImGui::TextWrapped("Why inferred: %s", hovered_relation->rationale.c_str());
        }
        if (hovered_relation->evidence_rva != 0) {
            ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.35f, 1.0f), "Left-click wire to inspect evidence assembly");
        }
        ImGui::EndTooltip();

        if (ImGui::IsMouseClicked(ImGuiMouseButton_Left) && hovered_relation->evidence_rva != 0 && out_nav != nullptr) {
            selected_class_key = hovered_relation->from_class_key;
            selection_changed = true;
            const auto* fn = session.model.find_containing_function(hovered_relation->evidence_rva);
            const uint32_t fn_rva = fn ? fn->rva : hovered_relation->evidence_rva;
            out_nav->jump_to_asm = true;
            out_nav->target_func_rva = fn_rva;
            out_nav->label = session.format_func_display(fn_rva);
        }
    }

    // 2. Node Click, Right-Click Context Menu Trigger & Dragging
    if (canvas_hovered) {
        if (ImGui::IsMouseClicked(ImGuiMouseButton_Left) && hovered_relation == nullptr) {
            if (!hovered_key.empty()) {
                if (selected_class_key != hovered_key) {
                    selected_class_key = hovered_key;
                    selection_changed = true;
                    if (neighborhood_only_) {
                        auto_layout(session, selected_class_key);
                        needs_initial_fit_ = true;
                    }
                }
                dragging_key_ = hovered_key;
            } else {
                dragging_key_.clear();
            }
        }
        if (ImGui::IsMouseReleased(ImGuiMouseButton_Right) && !ImGui::IsMouseDragging(ImGuiMouseButton_Right, 4.0f)) {
            if (!hovered_key.empty()) {
                selected_class_key = hovered_key;
                context_menu_key_ = hovered_key;
                selection_changed = true;
                ImGui::OpenPopup("##GraphNodeContextPopup");
            }
        }
    }

    if (!dragging_key_.empty()) {
        if (ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
            if (std::abs(io.MouseDelta.x) > 0.0f || std::abs(io.MouseDelta.y) > 0.0f) {
                auto& nv = nodes_[dragging_key_];
                nv.pos.x += io.MouseDelta.x / zoom_;
                nv.pos.y += io.MouseDelta.y / zoom_;
                auto& co = session.overlay.classes[dragging_key_];
                co.has_graph_pos = true;
                co.graph_x = nv.pos.x;
                co.graph_y = nv.pos.y;
            }
        } else {
            dragging_key_.clear();
        }
    }

    // 3. Draw Class Cards
    if (mono_font) ImGui::PushFont(mono_font);
    const float base_font_sz = ImGui::GetFontSize();
    const float scaled_font = base_font_sz * zoom_;

    for (const auto& cls : session.model.classes) {
        if (!visible_keys.contains(cls.key)) continue;
        auto& nv = nodes_[cls.key];
        nv.size = compute_node_size(session, cls);

        const ImVec2 s0 = to_screen(nv.pos);
        const ImVec2 s1{s0.x + nv.size.x * zoom_, s0.y + nv.size.y * zoom_};
        if (s1.x < canvas_p0.x || s0.x > canvas_p1.x || s1.y < canvas_p0.y || s0.y > canvas_p1.y) {
            continue;
        }

        const bool is_sel = (selected_class_key == cls.key);
        const bool is_hov = (hovered_key == cls.key);
        const ClassEvolutionDiff* evo_cd = nullptr;
        if (auto eit = evo_by_new_key.find(cls.key); eit != evo_by_new_key.end()) {
            evo_cd = eit->second;
        }

        const bool is_unchanged_in_diff = (evo_overlay != nullptr && evo_cd != nullptr &&
                                           evo_cd->kind == DiffChangeKind::Unchanged);
        const bool is_dimmed = (!search_query_.empty() && !matched_keys.contains(cls.key));
        const int alpha = is_dimmed ? 95 : (is_unchanged_in_diff && !is_sel ? 165 : 255);

        const float rounding = 7.0f * zoom_;
        const float hdr_h = 48.0f * zoom_;

        dl->AddRectFilled(ImVec2(s0.x + 4.0f * zoom_, s0.y + 5.0f * zoom_),
                          ImVec2(s1.x + 4.0f * zoom_, s1.y + 5.0f * zoom_),
                          IM_COL32(0, 0, 0, is_dimmed ? 40 : 120), rounding);
        dl->AddRectFilled(s0, s1, IM_COL32(22, 27, 36, alpha), rounding);

        ImU32 hdr_col = confidence_header_color(cls);
        ImU32 border_col = IM_COL32(58, 70, 88, alpha);
        float border_w = 1.3f;

        if (evo_overlay && evo_cd) {
            if (evo_cd->kind == DiffChangeKind::Added) {
                hdr_col = IM_COL32(20, 128, 72, 255);
                border_col = IM_COL32(68, 236, 142, 255);
                border_w = 2.4f;
            } else if (evo_cd->kind == DiffChangeKind::Modified && evo_cd->is_abi_breaking) {
                hdr_col = IM_COL32(168, 78, 16, 255);
                border_col = IM_COL32(255, 168, 52, 255);
                border_w = 2.4f;
            } else if (evo_cd->kind == DiffChangeKind::Modified) {
                hdr_col = IM_COL32(24, 98, 152, 255);
                border_col = IM_COL32(88, 198, 255, 255);
                border_w = 2.1f;
            } else {
                hdr_col = IM_COL32(36, 44, 56, alpha);
            }
        }

        if (is_dimmed) hdr_col = (hdr_col & 0x00FFFFFFu) | (static_cast<ImU32>(alpha) << 24);
        dl->AddRectFilled(s0, ImVec2(s1.x, s0.y + hdr_h), hdr_col, rounding, ImDrawFlags_RoundCornersTop);

        if (is_sel) {
            border_col = IM_COL32(96, 212, 255, 255);
            border_w = 3.0f;
        } else if (!search_query_.empty() && matched_keys.contains(cls.key)) {
            border_col = IM_COL32(72, 232, 152, 240);
            border_w = 2.2f;
        } else if (is_hov && border_w < 2.0f) {
            border_col = IM_COL32(130, 165, 210, 240);
            border_w = 1.8f;
        }
        dl->AddRect(s0, s1, border_col, rounding, 0, border_w);

        if (zoom_ >= 0.16f) {
            dl->PushClipRect(s0, s1, true);

            std::string title = (zoom_ >= 0.34f) ? session.effective_qualified_name(cls) : cls.short_name;
            if (evo_overlay && evo_cd) {
                if (evo_cd->kind == DiffChangeKind::Added) title = "[+NEW] " + title;
                else if (evo_cd->kind == DiffChangeKind::Modified && evo_cd->is_abi_breaking) title = "[ABI BREAK] " + title;
                else if (evo_cd->kind == DiffChangeKind::Modified) title = "[~MOD] " + title;
            }
            dl->AddText(ImGui::GetFont(), std::max(9.5f, scaled_font * 1.05f),
                        ImVec2(s0.x + 10.0f * zoom_, s0.y + 6.0f * zoom_),
                        IM_COL32(245, 250, 255, alpha), title.c_str());

            if (zoom_ >= 0.23f) {
                char meta_line[128];
                const uint32_t eff_sz = session.effective_size(cls);
                const int pct = static_cast<int>(cls.overall_confidence * 100.0 + 0.5);
                if (evo_overlay && evo_cd && evo_cd->kind == DiffChangeKind::Modified) {
                    std::snprintf(meta_line, sizeof(meta_line), "sizeof: 0x%X->0x%X  |  VT: %u->%u slots",
                                  evo_cd->old_sizeof, evo_cd->new_sizeof,
                                  evo_cd->old_vtable_slots, evo_cd->new_vtable_slots);
                } else if (eff_sz == 0) {
                    std::snprintf(meta_line, sizeof(meta_line), "sizeof: UNKNOWN  |  ev: %d%%", pct);
                } else {
                    std::snprintf(meta_line, sizeof(meta_line), "sizeof: 0x%X%s  |  ev: %d%%%s%s%s",
                                  eff_sz,
                                  (cls.sources & (Evidence_SizedDelete | Evidence_OperatorNew | Evidence_PDB)) ? "" : " (min)",
                                  pct,
                                  !cls.has_rtti ? " [/GR-]" : "",
                                  cls.has_multiple_inheritance ? " [MI]" : "",
                                  cls.has_virtual_inheritance ? " [VI]" : "");
                }
                dl->AddText(ImGui::GetFont(), std::max(8.0f, scaled_font * 0.82f),
                            ImVec2(s0.x + 10.0f * zoom_, s0.y + 26.0f * zoom_),
                            IM_COL32(215, 228, 244, alpha), meta_line);
            }

            float cy = s0.y + hdr_h + 6.0f * zoom_;

            if (zoom_ >= 0.27f && show_methods_ && !cls.vtable_indices.empty()) {
                const auto& vt = session.model.vtables[cls.vtable_indices.front()];
                size_t shown = 0;
                size_t total_own = 0;
                for (const auto& m : vt.methods) {
                    if (!m.is_inherited_unmodified) ++total_own;
                }
                if (total_own > 0) {
                    dl->AddText(ImGui::GetFont(), scaled_font * 0.80f,
                                ImVec2(s0.x + 10.0f * zoom_, cy),
                                IM_COL32(95, 185, 245, alpha), "VIRTUAL METHODS");
                    cy += 16.0f * zoom_;

                    for (const auto& m : vt.methods) {
                        if (m.is_inherited_unmodified) continue;
                        if (shown >= 4) break;
                        char mline[128];
                        std::snprintf(mline, sizeof(mline), "[#%u] %s()%s",
                                      m.slot_index,
                                      session.effective_method_name(m).c_str(),
                                      m.is_pure_virtual ? " = 0" : "");
                        dl->AddText(ImGui::GetFont(), scaled_font * 0.85f,
                                    ImVec2(s0.x + 12.0f * zoom_, cy),
                                    IM_COL32(215, 224, 235, alpha), mline);
                        cy += 16.5f * zoom_;
                        ++shown;
                    }
                    if (total_own > shown) {
                        char more[48];
                        std::snprintf(more, sizeof(more), "  +%zu more virtuals...", total_own - shown);
                        dl->AddText(ImGui::GetFont(), scaled_font * 0.80f,
                                    ImVec2(s0.x + 12.0f * zoom_, cy),
                                    IM_COL32(135, 150, 170, alpha), more);
                        cy += 15.0f * zoom_;
                    }
                    cy += 4.0f * zoom_;
                }
            }

            if (zoom_ >= 0.27f && show_fields_ && !cls.fields.empty()) {
                dl->AddLine(ImVec2(s0.x + 8.0f * zoom_, cy), ImVec2(s1.x - 8.0f * zoom_, cy),
                            IM_COL32(45, 55, 70, alpha));
                cy += 3.0f * zoom_;
                dl->AddText(ImGui::GetFont(), scaled_font * 0.80f,
                            ImVec2(s0.x + 10.0f * zoom_, cy),
                            IM_COL32(108, 218, 154, alpha), "OBSERVED MEMBERS");
                cy += 16.0f * zoom_;

                size_t shown = 0;
                for (const auto& f : cls.fields) {
                    if (shown >= 5) break;
                    char fline[128];
                    std::snprintf(fline, sizeof(fline), "+0x%02X  %s %s",
                                  f.offset,
                                  session.effective_field_type(cls, f).c_str(),
                                  session.effective_field_name(cls, f).c_str());
                    dl->AddText(ImGui::GetFont(), scaled_font * 0.85f,
                                ImVec2(s0.x + 12.0f * zoom_, cy),
                                IM_COL32(210, 225, 215, alpha), fline);
                    cy += 16.5f * zoom_;
                    ++shown;
                }
                if (cls.fields.size() > shown) {
                    char more[48];
                    std::snprintf(more, sizeof(more), "  +%zu more fields...", cls.fields.size() - shown);
                    dl->AddText(ImGui::GetFont(), scaled_font * 0.80f,
                                ImVec2(s0.x + 12.0f * zoom_, cy),
                                IM_COL32(135, 150, 170, alpha), more);
                }
            }

            dl->PopClipRect();
        }
    }

    if (mono_font) ImGui::PopFont();

    // 4. Legend + Corner Minimap
    const ImVec2 leg_p{canvas_p0.x + 12.0f, canvas_p1.y - 28.0f};
    dl->AddRectFilled(ImVec2(leg_p.x - 6.0f, leg_p.y - 4.0f), ImVec2(leg_p.x + 655.0f, leg_p.y + 20.0f),
                      IM_COL32(15, 20, 28, 225), 5.0f);
    if (evo_overlay) {
        dl->AddText(leg_p, IM_COL32(68, 236, 142, 255), "[+NEW] Added");
        dl->AddText(ImVec2(leg_p.x + 115.0f, leg_p.y), IM_COL32(255, 168, 52, 255), "[ABI BREAK] Layout/VTable Shift");
        dl->AddText(ImVec2(leg_p.x + 355.0f, leg_p.y), IM_COL32(88, 198, 255, 255), "[~MOD] Updated");
        dl->AddText(ImVec2(leg_p.x + 480.0f, leg_p.y), IM_COL32(145, 160, 180, 220), "| Slate = ABI Compatible");
    } else {
        dl->AddText(leg_p, IM_COL32(115, 195, 245, 255), "Inherits");
        dl->AddText(ImVec2(leg_p.x + 70.0f, leg_p.y), IM_COL32(190, 130, 250, 255), "MI (+off)");
        dl->AddText(ImVec2(leg_p.x + 155.0f, leg_p.y), IM_COL32(235, 185, 65, 255), "Virtual Base");
        dl->AddText(ImVec2(leg_p.x + 258.0f, leg_p.y), IM_COL32(82, 224, 150, 255), "Composes (Ptr)");
        dl->AddText(ImVec2(leg_p.x + 382.0f, leg_p.y), IM_COL32(250, 146, 72, 255), "Spawns");
        dl->AddText(ImVec2(leg_p.x + 450.0f, leg_p.y), IM_COL32(155, 170, 192, 230), "| Right-click node / hover wire");
    }

    if (show_minimap_ && !nodes_.empty() && canvas_sz.x > 360.0f && canvas_sz.y > 260.0f) {
        const ImVec2 mm_sz{175.0f, 115.0f};
        const ImVec2 mm_p0{canvas_p1.x - mm_sz.x - 12.0f, canvas_p1.y - mm_sz.y - 12.0f};
        const ImVec2 mm_p1{mm_p0.x + mm_sz.x, mm_p0.y + mm_sz.y};
        dl->AddRectFilled(mm_p0, mm_p1, IM_COL32(14, 18, 26, 225), 6.0f);
        dl->AddRect(mm_p0, mm_p1, IM_COL32(60, 75, 98, 220), 6.0f);

        float min_x = 1e9f, min_y = 1e9f, max_x = -1e9f, max_y = -1e9f;
        for (const auto& [k, nv] : nodes_) {
            if (!visible_keys.contains(k)) continue;
            min_x = std::min(min_x, nv.pos.x);
            min_y = std::min(min_y, nv.pos.y);
            max_x = std::max(max_x, nv.pos.x + nv.size.x);
            max_y = std::max(max_y, nv.pos.y + nv.size.y);
        }
        if (max_x > min_x && max_y > min_y) {
            const float pad = 60.0f;
            min_x -= pad; min_y -= pad; max_x += pad; max_y += pad;
            const float s = std::min(mm_sz.x / (max_x - min_x), mm_sz.y / (max_y - min_y));

            for (const auto& [k, nv] : nodes_) {
                if (!visible_keys.contains(k)) continue;
                const ImVec2 n0{mm_p0.x + (nv.pos.x - min_x) * s, mm_p0.y + (nv.pos.y - min_y) * s};
                const ImVec2 n1{n0.x + std::max(4.0f, nv.size.x * s), n0.y + std::max(3.0f, nv.size.y * s)};
                const ImU32 c = (k == selected_class_key) ? IM_COL32(96, 215, 255, 255) : IM_COL32(82, 118, 162, 200);
                dl->AddRectFilled(n0, n1, c, 2.0f);
            }
        }
    }

    dl->PopClipRect();

    // 5. Right-Click Class Investigation Context Menu!
    if (ImGui::BeginPopup("##GraphNodeContextPopup")) {
        if (const auto* ctx_cls = session.model.find_class(context_menu_key_)) {
            ImGui::TextColored(ImVec4(0.45f, 0.84f, 1.0f, 1.0f), "%s", session.effective_qualified_name(*ctx_cls).c_str());
            ImGui::Separator();

            if (ImGui::BeginMenu("Follow Constructors")) {
                bool any_ctor = false;
                for (const auto& sf : ctx_cls->special_functions) {
                    if (sf.kind == "Constructor") {
                        any_ctor = true;
                        const std::string lbl = sf.name + " @ " + format_rva_hex(sf.rva);
                        if (ImGui::MenuItem(lbl.c_str()) && out_nav != nullptr) {
                            out_nav->jump_to_asm = true;
                            out_nav->target_func_rva = sf.rva;
                            out_nav->label = lbl;
                        }
                    }
                }
                if (!any_ctor) {
                    ImGui::TextDisabled("No standalone out-of-line constructor (may be inlined)");
                }
                ImGui::EndMenu();
            }

            if (ImGui::BeginMenu("Who Constructs / Spawns This?")) {
                bool any_spawner = false;
                for (const auto& xr : session.model.xrefs) {
                    if (xr.kind == XrefKind::ConstructsObject && xr.target_class_key == ctx_cls->key) {
                        any_spawner = true;
                        const std::string caller = session.format_func_display(xr.from_func_rva) + " — " + xr.detail;
                        if (ImGui::MenuItem(caller.c_str()) && out_nav != nullptr) {
                            out_nav->jump_to_asm = true;
                            out_nav->target_func_rva = xr.from_func_rva;
                            out_nav->label = session.format_func_display(xr.from_func_rva);
                        }
                    }
                }
                if (!any_spawner) {
                    ImGui::TextDisabled("No heap/direct construction xrefs observed");
                }
                ImGui::EndMenu();
            }

            if (ImGui::MenuItem("Inspect Evidence, Xrefs & Layout") && out_nav != nullptr) {
                out_nav->request_inspector_tab = 0;
            }
            if (ImGui::MenuItem("Open Reconstructed C++ Header (.hpp)") && out_nav != nullptr) {
                out_nav->request_inspector_tab = 1;
            }
            ImGui::Separator();
            if (ImGui::MenuItem(neighborhood_only_ ? "Exit 1-Hop Focus (Show All Subsystems)" : "Isolate 1-Hop Neighborhood")) {
                set_neighborhood_only(!neighborhood_only_, session, ctx_cls->key);
            }
        }
        ImGui::EndPopup();
    }

    return selection_changed;
}

} // namespace archaeologist::gui

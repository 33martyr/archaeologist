#include "archaeologist/control_flow_reconstructor.hpp"

#include <algorithm>
#include <unordered_set>

namespace archaeologist {

namespace {

constexpr uint32_t kInvalidBlock = 0xFFFFFFFFu;

void compute_post_dominators(IRFunction& fn) {
    const size_t n = fn.blocks.size();
    if (n == 0) return;

    // Virtual exit node has index n
    const size_t v_exit = n;
    std::vector<std::vector<uint32_t>> rev_preds(n + 1);
    for (size_t i = 0; i < n; ++i) {
        if (fn.blocks[i].successors.empty() || fn.blocks[i].is_exit) {
            rev_preds[i].push_back(static_cast<uint32_t>(v_exit));
        }
        for (uint32_t s : fn.blocks[i].successors) {
            if (s < n) rev_preds[i].push_back(s);
        }
    }

    // Iterative post-dominator sets (compact bit-vectors or sorted vectors for small/medium CFGs)
    std::vector<uint32_t> pidom(n + 1, kInvalidBlock);
    pidom[v_exit] = static_cast<uint32_t>(v_exit);

    // Simple reverse-order DFS from virtual exit
    std::vector<std::vector<uint32_t>> rev_succs(n + 1);
    for (size_t i = 0; i < n; ++i) {
        for (uint32_t s : rev_preds[i]) {
            rev_succs[s].push_back(static_cast<uint32_t>(i));
        }
    }

    std::vector<uint8_t> vis(n + 1, 0);
    std::vector<uint32_t> postorder;
    std::vector<std::pair<uint32_t, size_t>> st;
    st.emplace_back(static_cast<uint32_t>(v_exit), 0u);
    vis[v_exit] = 1;
    while (!st.empty()) {
        auto& [u, idx] = st.back();
        if (idx < rev_succs[u].size()) {
            const uint32_t v = rev_succs[u][idx++];
            if (!vis[v]) {
                vis[v] = 1;
                st.emplace_back(v, 0u);
            }
        } else {
            postorder.push_back(u);
            st.pop_back();
        }
    }

    std::vector<uint32_t> rpo(postorder.rbegin(), postorder.rend());
    std::vector<uint32_t> rpo_idx(n + 1, kInvalidBlock);
    for (size_t i = 0; i < rpo.size(); ++i) rpo_idx[rpo[i]] = static_cast<uint32_t>(i);

    auto intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
        int guard = 0;
        while (b1 != b2 && guard++ < static_cast<int>(n) * 2 + 4) {
            while (rpo_idx[b1] > rpo_idx[b2] && pidom[b1] != b1) b1 = pidom[b1];
            while (rpo_idx[b2] > rpo_idx[b1] && pidom[b2] != b2) b2 = pidom[b2];
            if (pidom[b1] == b1 && pidom[b2] == b2 && b1 != b2) return static_cast<uint32_t>(v_exit);
        }
        return b1;
    };

    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 128) {
        changed = false;
        for (size_t i = 1; i < rpo.size(); ++i) {
            const uint32_t b = rpo[i];
            uint32_t new_pid = kInvalidBlock;
            for (uint32_t s : rev_preds[b]) {
                if (pidom[s] != kInvalidBlock) {
                    new_pid = (new_pid == kInvalidBlock) ? s : intersect(s, new_pid);
                }
            }
            if (new_pid != kInvalidBlock && pidom[b] != new_pid) {
                pidom[b] = new_pid;
                changed = true;
            }
        }
    }

    for (size_t i = 0; i < n; ++i) {
        fn.blocks[i].post_idom = (pidom[i] < n) ? pidom[i] : kInvalidBlock;
    }
}

const IRInstruction* find_terminator(const IRBasicBlock& bb) {
    for (auto it = bb.instructions.rbegin(); it != bb.instructions.rend(); ++it) {
        if (it->is_dead) continue;
        if (it->op == IROp::Branch || it->op == IROp::CondBranch ||
            it->op == IROp::Switch || it->op == IROp::Return) {
            return &(*it);
        }
    }
    return nullptr;
}

} // namespace

StructuredCFGResult ControlFlowReconstructor::reconstruct(IRFunction& fn) {
    StructuredCFGResult res;
    res.root = std::make_shared<StructuredRegion>();
    res.root->kind = StructuredRegionKind::Sequence;
    if (fn.blocks.empty()) return res;

    compute_post_dominators(fn);

    std::unordered_set<uint32_t> emitted;

    auto structure_from = [&](auto&& self, uint32_t cur, uint32_t stop_block, uint32_t active_loop_hdr, int depth) -> std::vector<StructuredRegionPtr> {
        std::vector<StructuredRegionPtr> seq;
        if (depth > 48) return seq;

        while (cur < fn.blocks.size() && cur != stop_block) {
            if (cur == active_loop_hdr) {
                break; // Back-edge to active loop header handled implicitly by loop construct
            }
            if (emitted.contains(cur)) {
                auto g = std::make_shared<StructuredRegion>();
                g->kind = StructuredRegionKind::GotoBlock;
                g->target_block_id = cur;
                seq.push_back(std::move(g));
                res.used_irreducible_fallback = true;
                ++res.goto_fallbacks;
                break;
            }

            const auto& bb = fn.blocks[cur];
            const IRInstruction* term = find_terminator(bb);

            // 1. Natural Loop Header -> DoWhileLoop (self-loop) or WhileLoop
            if (bb.is_loop_header && cur != active_loop_hdr && term && term->op == IROp::CondBranch) {
                emitted.insert(cur);
                const uint32_t t_bb = term->true_block;
                const uint32_t f_bb = term->false_block;

                // Single-block bottom-tested loop (`do { cur } while (cond);`)
                if (t_bb == cur || f_bb == cur) {
                    const bool back_on_true = (t_bb == cur);
                    const uint32_t exit_block = back_on_true ? f_bb : t_bb;
                    auto loop = std::make_shared<StructuredRegion>();
                    loop->kind = StructuredRegionKind::DoWhileLoop;
                    loop->block_id = cur;
                    loop->invert_condition = !back_on_true;
                    seq.push_back(std::move(loop));
                    ++res.loop_regions;

                    cur = exit_block;
                    continue;
                }

                const bool t_in_loop = (t_bb < fn.blocks.size() && fn.blocks[t_bb].loop_depth >= bb.loop_depth && t_bb != stop_block);
                const bool f_in_loop = (f_bb < fn.blocks.size() && fn.blocks[f_bb].loop_depth >= bb.loop_depth && f_bb != stop_block);

                if (t_in_loop != f_in_loop) {
                    const uint32_t body_start = t_in_loop ? t_bb : f_bb;
                    const uint32_t exit_block = t_in_loop ? f_bb : t_bb;

                    auto loop = std::make_shared<StructuredRegion>();
                    loop->kind = StructuredRegionKind::WhileLoop;
                    loop->block_id = cur;
                    loop->invert_condition = !t_in_loop;
                    loop->children = self(self, body_start, exit_block, cur, depth + 1);
                    seq.push_back(std::move(loop));
                    ++res.loop_regions;

                    cur = exit_block;
                    continue;
                }
            }

            emitted.insert(cur);

            // 2. Switch statement
            if (term && term->op == IROp::Switch) {
                auto sw = std::make_shared<StructuredRegion>();
                sw->kind = StructuredRegionKind::SwitchRegion;
                sw->block_id = cur;
                const uint32_t merge = (bb.post_idom < fn.blocks.size()) ? bb.post_idom : stop_block;
                for (const auto& [val, cbb] : term->switch_cases) {
                    if (cbb < fn.blocks.size() && cbb != merge && !emitted.contains(cbb)) {
                        sw->switch_cases.emplace_back(val, self(self, cbb, merge, active_loop_hdr, depth + 1));
                    }
                }
                seq.push_back(std::move(sw));
                ++res.switch_regions;
                cur = merge;
                continue;
            }

            // 3. Conditional Branch -> If / Else diamond using post-dominator merge
            if (term && term->op == IROp::CondBranch) {
                const uint32_t t_bb = term->true_block;
                const uint32_t f_bb = term->false_block;
                const uint32_t merge = (bb.post_idom < fn.blocks.size()) ? bb.post_idom : stop_block;

                auto if_node = std::make_shared<StructuredRegion>();
                if_node->kind = StructuredRegionKind::IfElse;
                if_node->block_id = cur;

                if (t_bb == merge && f_bb != merge) {
                    // Single-arm if with inverted condition (`if (!cond) { false_arm }`)
                    if_node->invert_condition = true;
                    if_node->children = self(self, f_bb, merge, active_loop_hdr, depth + 1);
                } else {
                    if (t_bb != merge) {
                        if_node->children = self(self, t_bb, merge, active_loop_hdr, depth + 1);
                    }
                    if (f_bb != merge) {
                        if_node->else_children = self(self, f_bb, merge, active_loop_hdr, depth + 1);
                    }
                }
                seq.push_back(std::move(if_node));
                ++res.if_regions;

                cur = merge;
                continue;
            }

            // 4. Plain BasicBlock
            auto bnode = std::make_shared<StructuredRegion>();
            bnode->kind = StructuredRegionKind::BasicBlock;
            bnode->block_id = cur;
            seq.push_back(std::move(bnode));

            if (term && term->op == IROp::Branch) {
                cur = term->true_block;
            } else {
                break; // Return or exit block
            }
        }
        return seq;
    };

    res.root->children = structure_from(structure_from, 0u, kInvalidBlock, kInvalidBlock, 0);
    return res;
}

} // namespace archaeologist

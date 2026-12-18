#include "archaeologist/ssa_builder.hpp"

#include <algorithm>
#include <queue>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

namespace {

constexpr uint32_t kInvalidId = 0xFFFFFFFFu;

void ensure_dominators(IRFunction& fn) {
    const size_t n = fn.blocks.size();
    if (n == 0) return;

    // If CFGAnalyzer already populated valid idom[0] == 0, keep it; otherwise recompute
    if (fn.blocks[0].idom == 0) return;

    std::vector<uint8_t> visited(n, 0);
    std::vector<uint32_t> postorder;
    std::vector<std::pair<uint32_t, size_t>> st;
    st.emplace_back(0u, 0u);
    visited[0] = 1;
    while (!st.empty()) {
        auto& [u, idx] = st.back();
        if (idx < fn.blocks[u].successors.size()) {
            const uint32_t v = fn.blocks[u].successors[idx++];
            if (v < n && !visited[v]) {
                visited[v] = 1;
                st.emplace_back(v, 0u);
            }
        } else {
            postorder.push_back(u);
            st.pop_back();
        }
    }

    std::vector<uint32_t> rpo(postorder.rbegin(), postorder.rend());
    std::vector<uint32_t> rpo_idx(n, kInvalidId);
    for (size_t i = 0; i < rpo.size(); ++i) rpo_idx[rpo[i]] = static_cast<uint32_t>(i);

    for (auto& bb : fn.blocks) bb.idom = kInvalidId;
    fn.blocks[0].idom = 0;

    auto intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
        while (b1 != b2) {
            while (rpo_idx[b1] > rpo_idx[b2]) b1 = fn.blocks[b1].idom;
            while (rpo_idx[b2] > rpo_idx[b1]) b2 = fn.blocks[b2].idom;
        }
        return b1;
    };

    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 128) {
        changed = false;
        for (size_t i = 1; i < rpo.size(); ++i) {
            const uint32_t b = rpo[i];
            uint32_t new_idom = kInvalidId;
            for (uint32_t p : fn.blocks[b].predecessors) {
                if (p < n && fn.blocks[p].idom != kInvalidId) {
                    new_idom = (new_idom == kInvalidId) ? p : intersect(p, new_idom);
                }
            }
            if (new_idom != kInvalidId && fn.blocks[b].idom != new_idom) {
                fn.blocks[b].idom = new_idom;
                changed = true;
            }
        }
    }
}

} // namespace

SSABuildStats SSABuilder::construct_ssa(IRFunction& fn) {
    SSABuildStats stats;
    const size_t n = fn.blocks.size();
    if (n == 0) return stats;

    ensure_dominators(fn);

    // 1. Compute Dominance Frontiers DF[b]
    std::vector<std::set<uint32_t>> df(n);
    std::vector<std::vector<uint32_t>> dom_children(n);
    for (size_t b = 0; b < n; ++b) {
        if (b != 0 && fn.blocks[b].idom < n) {
            dom_children[fn.blocks[b].idom].push_back(static_cast<uint32_t>(b));
        }
        if (fn.blocks[b].predecessors.size() >= 2) {
            for (uint32_t p : fn.blocks[b].predecessors) {
                if (p >= n || fn.blocks[p].idom == kInvalidId) continue;
                uint32_t runner = p;
                int guard = 0;
                while (runner != fn.blocks[b].idom && runner < n && guard++ < static_cast<int>(n) + 2) {
                    df[runner].insert(static_cast<uint32_t>(b));
                    if (runner == fn.blocks[runner].idom) break;
                    runner = fn.blocks[runner].idom;
                }
            }
        }
    }

    // 2. Collect defining blocks for each VReg slot
    std::unordered_map<uint32_t, std::set<uint32_t>> def_blocks_by_slot;
    std::unordered_map<uint32_t, IRType> type_by_slot;
    for (const auto& p : fn.parameters) {
        def_blocks_by_slot[p.abstract_reg_slot].insert(0u);
        type_by_slot[p.abstract_reg_slot] = p.type;
    }
    for (uint32_t bi = 0; bi < n; ++bi) {
        for (const auto& insn : fn.blocks[bi].instructions) {
            if (insn.dst.kind == IRValueKind::VReg) {
                def_blocks_by_slot[insn.dst.slot_id].insert(bi);
                if (!type_by_slot.contains(insn.dst.slot_id)) {
                    type_by_slot[insn.dst.slot_id] = insn.result_type;
                }
            }
        }
    }

    // 3. Insert Phi nodes at iterated dominance frontiers for multi-block slots
    for (const auto& [slot, def_blocks] : def_blocks_by_slot) {
        if (def_blocks.size() <= 1 && !fn.blocks[0].is_loop_header) continue;
        std::queue<uint32_t> worklist;
        std::unordered_set<uint32_t> has_phi;
        std::unordered_set<uint32_t> in_worklist;
        for (uint32_t db : def_blocks) {
            worklist.push(db);
            in_worklist.insert(db);
        }

        while (!worklist.empty()) {
            const uint32_t x = worklist.front();
            worklist.pop();
            for (uint32_t y : df[x]) {
                if (has_phi.contains(y)) continue;
                has_phi.insert(y);

                IRInstruction phi;
                phi.id = fn.next_insn_id++;
                phi.block_id = y;
                phi.origin_rva = fn.blocks[y].start_rva;
                phi.op = IROp::Phi;
                phi.result_type = type_by_slot.contains(slot) ? type_by_slot[slot] : IRType::make_int(64, false);
                phi.dst = IRValue::vreg(slot, phi.result_type, 0);
                fn.blocks[y].instructions.insert(fn.blocks[y].instructions.begin(), std::move(phi));
                ++stats.phi_nodes_inserted;

                if (!in_worklist.contains(y)) {
                    in_worklist.insert(y);
                    worklist.push(y);
                }
            }
        }
    }

    // 4. Dominator-tree DFS SSA variable renaming
    std::unordered_map<uint32_t, uint32_t> next_ver;
    std::unordered_map<uint32_t, std::vector<IRValue>> value_stack;

    // Seed formal parameters on entry stacks
    for (const auto& p : fn.parameters) {
        value_stack[p.abstract_reg_slot].push_back(IRValue::param(p.index, p.type, p.name));
    }

    auto push_new_def = [&](IRValue& dst) {
        if (dst.kind != IRValueKind::VReg) return;
        const uint32_t v = ++next_ver[dst.slot_id];
        dst.ssa_version = v;
        value_stack[dst.slot_id].push_back(dst);
        ++stats.ssa_values_created;
    };

    auto rewrite_use = [&](IRValue& op) {
        if (op.kind != IRValueKind::VReg) return;
        auto it = value_stack.find(op.slot_id);
        if (it != value_stack.end() && !it->second.empty()) {
            const IRValue& top = it->second.back();
            if (top.kind == IRValueKind::Param) {
                op = top;
            } else {
                op.ssa_version = top.ssa_version;
                if (op.type.kind == IRTypeKind::Unknown) op.type = top.type;
            }
        }
    };

    auto rename_block = [&](auto&& self, uint32_t b) -> void {
        std::vector<uint32_t> pushed_slots;

        for (auto& insn : fn.blocks[b].instructions) {
            if (insn.op != IROp::Phi) {
                for (auto& op : insn.operands) {
                    rewrite_use(op);
                }
            }
            if (insn.dst.kind == IRValueKind::VReg) {
                const uint32_t slot = insn.dst.slot_id;
                push_new_def(insn.dst);
                pushed_slots.push_back(slot);
            }
        }

        // Fill Phi operands in CFG successors
        for (uint32_t succ : fn.blocks[b].successors) {
            if (succ >= n) continue;
            for (auto& insn : fn.blocks[succ].instructions) {
                if (insn.op != IROp::Phi) break;
                const uint32_t slot = insn.dst.slot_id;
                IRValue incoming = IRValue::vreg(slot, insn.result_type, 0);
                auto it = value_stack.find(slot);
                if (it != value_stack.end() && !it->second.empty()) {
                    incoming = it->second.back();
                } else {
                    incoming.kind = IRValueKind::Undef;
                }
                insn.phi_incoming.emplace_back(b, incoming);
            }
        }

        for (uint32_t child : dom_children[b]) {
            self(self, child);
        }

        for (auto it = pushed_slots.rbegin(); it != pushed_slots.rend(); ++it) {
            auto& stk = value_stack[*it];
            if (!stk.empty()) stk.pop_back();
        }
    };

    rename_block(rename_block, 0u);
    fn.is_ssa = true;
    return stats;
}

} // namespace archaeologist

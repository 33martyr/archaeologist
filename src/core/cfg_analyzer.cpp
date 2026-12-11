#include "archaeologist/cfg_analyzer.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <map>
#include <queue>
#include <set>
#include <unordered_map>

namespace archaeologist {

namespace {

constexpr uint32_t kInvalidBlockId = (std::numeric_limits<uint32_t>::max)();

uint64_t fnv1a_mix64(uint64_t h, uint64_t val) {
    for (int i = 0; i < 8; ++i) {
        h ^= (val & 0xFFull);
        h *= 0x100000001B3ull;
        val >>= 8;
    }
    return h;
}

uint32_t hash_trigram(uint16_t m0, uint16_t m1, uint16_t m2) {
    uint32_t h = 0x811C9DC5u;
    auto step = [&](uint16_t v) {
        h ^= (v & 0xFFu);
        h *= 0x01000193u;
        h ^= ((v >> 8) & 0xFFu);
        h *= 0x01000193u;
    };
    step(m0);
    step(m1);
    step(m2);
    return h;
}

template <typename T>
double sorted_jaccard(const std::vector<T>& a, const std::vector<T>& b) {
    if (a.empty() && b.empty()) return 1.0;
    if (a.empty() || b.empty()) return 0.0;
    size_t i = 0, j = 0, inter = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] == b[j]) {
            ++inter;
            ++i;
            ++j;
        } else if (a[i] < b[j]) {
            ++i;
        } else {
            ++j;
        }
    }
    const size_t uni = a.size() + b.size() - inter;
    return uni > 0 ? (static_cast<double>(inter) / static_cast<double>(uni)) : 1.0;
}

uint32_t bucket_insn_count(uint32_t cnt) {
    if (cnt <= 2) return 1;
    if (cnt <= 5) return 2;
    if (cnt <= 10) return 3;
    if (cnt <= 20) return 4;
    if (cnt <= 40) return 5;
    return 6;
}

struct DecodedInsnNode {
    uint32_t rva = 0;
    uint32_t len = 0;
    uint16_t mnemonic = 0;
    bool is_cond_br = false;
    bool is_uncond_jmp = false;
    bool is_indirect_jmp = false;
    bool is_tail_call = false;
    bool is_call = false;
    bool is_indirect_call = false;
    bool is_ret_or_trap = false;
    uint32_t branch_target_rva = 0;
};

// Cooper-Harvey-Kennedy iterative dominator algorithm on reachable blocks from entry (0)
void compute_dominators_and_loops(FunctionCFG& cfg) {
    const size_t n = cfg.blocks.size();
    if (n == 0) return;

    // 1. Compute Reverse Post-Order (RPO) from entry block 0
    std::vector<uint8_t> visited(n, 0);
    std::vector<uint32_t> postorder;
    postorder.reserve(n);

    // Iterative DFS to avoid stack overflow on massive functions
    std::vector<std::pair<uint32_t, size_t>> dfs_stack;
    dfs_stack.emplace_back(0u, 0u);
    visited[0] = 1;
    while (!dfs_stack.empty()) {
        auto& [u, idx] = dfs_stack.back();
        if (idx < cfg.blocks[u].successors.size()) {
            const uint32_t v = cfg.blocks[u].successors[idx++];
            if (v < n && !visited[v]) {
                visited[v] = 1;
                dfs_stack.emplace_back(v, 0u);
            }
        } else {
            postorder.push_back(u);
            dfs_stack.pop_back();
        }
    }

    std::vector<uint32_t> rpo(postorder.rbegin(), postorder.rend());
    std::vector<uint32_t> rpo_index(n, kInvalidBlockId);
    for (size_t i = 0; i < rpo.size(); ++i) {
        rpo_index[rpo[i]] = static_cast<uint32_t>(i);
    }

    // 2. Iterative immediate dominator computation
    std::vector<uint32_t> idom(n, kInvalidBlockId);
    idom[0] = 0;

    auto intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
        uint32_t f1 = b1;
        uint32_t f2 = b2;
        while (f1 != f2) {
            while (rpo_index[f1] > rpo_index[f2]) {
                f1 = idom[f1];
            }
            while (rpo_index[f2] > rpo_index[f1]) {
                f2 = idom[f2];
            }
        }
        return f1;
    };

    bool changed = true;
    int guard = 0;
    while (changed && guard++ < 128) {
        changed = false;
        for (size_t ri = 1; ri < rpo.size(); ++ri) {
            const uint32_t b = rpo[ri];
            uint32_t new_idom = kInvalidBlockId;
            for (uint32_t p : cfg.blocks[b].predecessors) {
                if (p < n && idom[p] != kInvalidBlockId) {
                    if (new_idom == kInvalidBlockId) {
                        new_idom = p;
                    } else {
                        new_idom = intersect(p, new_idom);
                    }
                }
            }
            if (new_idom != kInvalidBlockId && idom[b] != new_idom) {
                idom[b] = new_idom;
                changed = true;
            }
        }
    }

    for (size_t i = 0; i < n; ++i) {
        cfg.blocks[i].idom = idom[i];
    }

    auto dominates = [&](uint32_t dom, uint32_t node) -> bool {
        if (dom >= n || node >= n || idom[node] == kInvalidBlockId) return false;
        uint32_t cur = node;
        int hops = 0;
        while (cur != dom && cur != 0 && cur != kInvalidBlockId && hops++ < static_cast<int>(n) + 2) {
            cur = idom[cur];
        }
        return cur == dom;
    };

    // 3. Natural loop detection via dominator back-edges (u -> h where h dominates u)
    cfg.loop_backedge_count = 0;
    std::map<uint32_t, std::set<uint32_t>> loop_bodies_by_header;
    for (uint32_t u = 0; u < n; ++u) {
        if (idom[u] == kInvalidBlockId) continue;
        for (uint32_t h : cfg.blocks[u].successors) {
            if (dominates(h, u)) {
                ++cfg.loop_backedge_count;
                cfg.blocks[h].is_loop_header = true;

                auto& body = loop_bodies_by_header[h];
                body.insert(h);
                if (!body.contains(u)) {
                    std::queue<uint32_t> q;
                    body.insert(u);
                    q.push(u);
                    while (!q.empty()) {
                        const uint32_t curr = q.front();
                        q.pop();
                        for (uint32_t pred : cfg.blocks[curr].predecessors) {
                            if (pred < n && idom[pred] != kInvalidBlockId && !body.contains(pred)) {
                                body.insert(pred);
                                q.push(pred);
                            }
                        }
                    }
                }
            }
        }
    }

    cfg.max_loop_depth = 0;
    for (const auto& [header, body] : loop_bodies_by_header) {
        (void)header;
        for (uint32_t b : body) {
            ++cfg.blocks[b].loop_depth;
            if (cfg.blocks[b].loop_depth > cfg.max_loop_depth) {
                cfg.max_loop_depth = cfg.blocks[b].loop_depth;
            }
        }
    }
}

// True 2-round iterative Weisfeiler-Lehman (WL) graph color refinement
void compute_iterative_wl_colors(FunctionCFG& cfg) {
    const size_t n = cfg.blocks.size();
    if (n == 0) return;

    std::vector<uint64_t> colors(n, 0);
    // Round 0: structural local block feature color
    for (size_t i = 0; i < n; ++i) {
        const auto& bb = cfg.blocks[i];
        uint64_t c = 0xCBF29CE484222325ull;
        c = fnv1a_mix64(c, bb.predecessors.size());
        c = fnv1a_mix64(c, bb.successors.size());
        c = fnv1a_mix64(c, bucket_insn_count(bb.instruction_count));
        const uint64_t flags = (bb.is_exit_block ? 1ull : 0ull) |
                               (bb.is_loop_header ? 2ull : 0ull) |
                               (bb.has_call ? 4ull : 0ull) |
                               (bb.has_indirect_call ? 8ull : 0ull) |
                               (bb.has_indirect_jump ? 16ull : 0ull) |
                               (static_cast<uint64_t>(std::min<uint32_t>(bb.loop_depth, 7u)) << 5);
        c = fnv1a_mix64(c, flags);
        colors[i] = c;
    }

    // Rounds 1 & 2: neighborhood color aggregation (separate sorted predecessor & successor multisets)
    std::vector<uint64_t> next_colors(n, 0);
    std::vector<uint64_t> neighbor_buf;
    for (uint64_t round = 1; round <= 2; ++round) {
        for (size_t i = 0; i < n; ++i) {
            const auto& bb = cfg.blocks[i];
            uint64_t h = 0xCBF29CE484222325ull;
            h = fnv1a_mix64(h, round);
            h = fnv1a_mix64(h, colors[i]);

            neighbor_buf.clear();
            for (uint32_t p : bb.predecessors) {
                if (p < n) neighbor_buf.push_back(colors[p]);
            }
            std::sort(neighbor_buf.begin(), neighbor_buf.end());
            h = fnv1a_mix64(h, 0x50524544ull); // "PRED"
            for (uint64_t pc : neighbor_buf) h = fnv1a_mix64(h, pc);

            neighbor_buf.clear();
            for (uint32_t s : bb.successors) {
                if (s < n) neighbor_buf.push_back(colors[s]);
            }
            std::sort(neighbor_buf.begin(), neighbor_buf.end());
            h = fnv1a_mix64(h, 0x53554343ull); // "SUCC"
            for (uint64_t sc : neighbor_buf) h = fnv1a_mix64(h, sc);

            next_colors[i] = h;
        }
        colors.swap(next_colors);
    }

    cfg.wl_block_colors.resize(n);
    for (size_t i = 0; i < n; ++i) {
        cfg.blocks[i].wl_color = colors[i];
        cfg.wl_block_colors[i] = colors[i];
    }
    std::sort(cfg.wl_block_colors.begin(), cfg.wl_block_colors.end());

    // Fold sorted WL multiset + graph invariants into a single canonical topology hash
    uint64_t topo = 0xCBF29CE484222325ull;
    topo = fnv1a_mix64(topo, cfg.blocks.size());
    topo = fnv1a_mix64(topo, cfg.edge_count);
    topo = fnv1a_mix64(topo, cfg.loop_backedge_count);
    topo = fnv1a_mix64(topo, cfg.max_loop_depth);
    for (uint64_t wc : cfg.wl_block_colors) {
        topo = fnv1a_mix64(topo, wc);
    }
    cfg.topology_hash = topo;
}

} // namespace

FunctionCFG CFGAnalyzer::build_function_cfg(
    const PEImage& pe,
    uint32_t func_rva,
    uint32_t max_end_rva,
    std::vector<uint32_t>* out_mnemonic_trigrams,
    std::vector<int32_t>* out_accessed_disps) {
    FunctionCFG cfg;
    cfg.func_rva = func_rva;
    if (!pe.is_code_rva(func_rva)) return cfg;

    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    uint32_t pdata_end = 0;
    if (auto pit = pe.runtime_functions().find(func_rva); pit != pe.runtime_functions().end() && pit->second > func_rva) {
        pdata_end = pit->second;
    }

    // Use the full .pdata RuntimeFunction span (up to 64KB / 16,384 insns) so large functions are never truncated
    uint32_t hard_cap = func_rva + 0x4000u;
    int max_steps = 4096;
    if (pdata_end > func_rva) {
        hard_cap = std::min(pdata_end, func_rva + 0x10000u);
        max_steps = 16384;
    } else if (max_end_rva > func_rva) {
        hard_cap = std::min(max_end_rva, func_rva + 0x4000u);
    }

    std::vector<DecodedInsnNode> insns;
    insns.reserve(64);
    std::set<uint32_t> leaders;
    leaders.insert(func_rva);

    std::vector<uint16_t> mnem_seq;
    std::set<int32_t> disp_set;

    uint32_t cur = func_rva;
    uint32_t max_forward_branch = pdata_end;

    for (int step = 0; step < max_steps && cur < hard_cap; ++step) {
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p || !pe.is_code_rva(cur)) break;

        ZydisDecodedInstruction zi{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, hard_cap - cur), &zi, ops)) || zi.length == 0) {
            break;
        }

        // Skip alignment INT3 padding past the last reachable branch target
        if (zi.mnemonic == ZYDIS_MNEMONIC_INT3 && cur >= max_forward_branch && !insns.empty()) {
            break;
        }

        DecodedInsnNode node;
        node.rva = cur;
        node.len = zi.length;
        node.mnemonic = static_cast<uint16_t>(zi.mnemonic);
        node.is_cond_br = (zi.meta.category == ZYDIS_CATEGORY_COND_BR);
        node.is_uncond_jmp = (zi.mnemonic == ZYDIS_MNEMONIC_JMP);
        node.is_call = (zi.mnemonic == ZYDIS_MNEMONIC_CALL);
        node.is_ret_or_trap = (zi.mnemonic == ZYDIS_MNEMONIC_RET || zi.mnemonic == ZYDIS_MNEMONIC_INT3 ||
                               zi.mnemonic == ZYDIS_MNEMONIC_UD2);

        if (node.is_call && zi.operand_count_visible >= 1) {
            if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER ||
                (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base != ZYDIS_REGISTER_RIP)) {
                node.is_indirect_call = true;
                ++cfg.indirect_call_count;
            } else {
                ++cfg.direct_call_count;
            }
        }

        mnem_seq.push_back(node.mnemonic);

        if (out_accessed_disps && zi.mnemonic != ZYDIS_MNEMONIC_LEA) {
            for (uint8_t oi = 0; oi < zi.operand_count_visible; ++oi) {
                const auto& op = ops[oi];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    op.mem.base != ZYDIS_REGISTER_RIP &&
                    op.mem.base != ZYDIS_REGISTER_RSP &&
                    op.mem.base != ZYDIS_REGISTER_RBP &&
                    op.mem.base != ZYDIS_REGISTER_ESP &&
                    op.mem.disp.has_displacement &&
                    op.mem.disp.value >= 0 && op.mem.disp.value <= 0x2000) {
                    disp_set.insert(static_cast<int32_t>(op.mem.disp.value));
                }
            }
        }

        if (node.is_cond_br || node.is_uncond_jmp) {
            if (zi.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], pe.image_base() + cur, &va))) {
                    if (auto trva = pe.va_to_rva(va)) {
                        if (*trva >= func_rva && *trva < hard_cap) {
                            node.branch_target_rva = *trva;
                            if (*trva > cur && pdata_end == 0) {
                                max_forward_branch = std::max(max_forward_branch, *trva + 8u);
                            }
                        } else if (node.is_uncond_jmp) {
                            node.is_tail_call = true;
                            cfg.has_tail_call = true;
                        }
                    }
                }
            } else if (node.is_uncond_jmp && zi.operand_count_visible >= 1) {
                // Indirect jump: switch jump table (`jmp rax` / `jmp [rcx + rax*8]`) or IAT tail jump
                if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP) {
                    node.is_tail_call = true;
                    cfg.has_tail_call = true;
                } else {
                    node.is_indirect_jmp = true;
                    ++cfg.switch_jump_count;
                }
            }
        }

        insns.push_back(node);
        const uint32_t next_rva = cur + zi.length;

        if (node.is_cond_br) {
            if (node.branch_target_rva != 0) leaders.insert(node.branch_target_rva);
            leaders.insert(next_rva);
        } else if (node.is_uncond_jmp) {
            if (node.branch_target_rva != 0) leaders.insert(node.branch_target_rva);
            if (next_rva < max_forward_branch || (node.is_indirect_jmp && pdata_end > next_rva)) {
                leaders.insert(next_rva);
            } else {
                break; // Tail jump exiting function
            }
        } else if (node.is_ret_or_trap) {
            if (next_rva < max_forward_branch) {
                leaders.insert(next_rva);
            } else {
                break;
            }
        }

        cur = next_rva;
    }

    if (out_mnemonic_trigrams) {
        out_mnemonic_trigrams->clear();
        if (mnem_seq.size() >= 3) {
            out_mnemonic_trigrams->reserve(mnem_seq.size() - 2);
            for (size_t i = 0; i + 2 < mnem_seq.size(); ++i) {
                out_mnemonic_trigrams->push_back(hash_trigram(mnem_seq[i], mnem_seq[i + 1], mnem_seq[i + 2]));
            }
            std::sort(out_mnemonic_trigrams->begin(), out_mnemonic_trigrams->end());
            out_mnemonic_trigrams->erase(
                std::unique(out_mnemonic_trigrams->begin(), out_mnemonic_trigrams->end()),
                out_mnemonic_trigrams->end());
        } else if (!mnem_seq.empty()) {
            const uint16_t m0 = mnem_seq[0];
            const uint16_t m1 = mnem_seq.size() > 1 ? mnem_seq[1] : 0;
            out_mnemonic_trigrams->push_back(hash_trigram(m0, m1, 0));
        }
    }
    if (out_accessed_disps) {
        out_accessed_disps->assign(disp_set.begin(), disp_set.end());
    }

    if (insns.empty()) return cfg;

    // Partition decoded instructions into BasicBlocks at valid leader RVAs
    std::unordered_map<uint32_t, size_t> insn_idx_by_rva;
    insn_idx_by_rva.reserve(insns.size());
    for (size_t i = 0; i < insns.size(); ++i) insn_idx_by_rva[insns[i].rva] = i;

    std::vector<uint32_t> valid_leaders;
    for (uint32_t lrva : leaders) {
        if (insn_idx_by_rva.contains(lrva)) valid_leaders.push_back(lrva);
    }
    if (valid_leaders.empty()) valid_leaders.push_back(insns.front().rva);

    std::unordered_map<uint32_t, uint32_t> block_id_by_start_rva;
    cfg.blocks.resize(valid_leaders.size());
    for (size_t bi = 0; bi < valid_leaders.size(); ++bi) {
        auto& bb = cfg.blocks[bi];
        bb.id = static_cast<uint32_t>(bi);
        bb.start_rva = valid_leaders[bi];
        block_id_by_start_rva[bb.start_rva] = bb.id;

        const size_t start_i = insn_idx_by_rva[bb.start_rva];
        const size_t end_i = (bi + 1 < valid_leaders.size())
                                 ? insn_idx_by_rva[valid_leaders[bi + 1]]
                                 : insns.size();
        bb.instruction_count = static_cast<uint32_t>(end_i > start_i ? (end_i - start_i) : 1);
        for (size_t ii = start_i; ii < end_i; ++ii) {
            if (insns[ii].is_call) bb.has_call = true;
            if (insns[ii].is_indirect_call) bb.has_indirect_call = true;
            if (insns[ii].is_indirect_jmp) bb.has_indirect_jump = true;
        }
        const auto& last_insn = insns[end_i > start_i ? (end_i - 1) : start_i];
        bb.end_rva = last_insn.rva + last_insn.len;
        bb.is_exit_block = last_insn.is_ret_or_trap || last_insn.is_tail_call;
    }

    // Wire directed CFG edges
    auto add_edge = [&](uint32_t from_id, uint32_t to_id) {
        auto& src = cfg.blocks[from_id];
        if (std::find(src.successors.begin(), src.successors.end(), to_id) == src.successors.end()) {
            src.successors.push_back(to_id);
            cfg.blocks[to_id].predecessors.push_back(from_id);
            ++cfg.edge_count;
        }
    };

    for (size_t bi = 0; bi < cfg.blocks.size(); ++bi) {
        const size_t end_i = (bi + 1 < valid_leaders.size())
                                 ? insn_idx_by_rva[valid_leaders[bi + 1]]
                                 : insns.size();
        if (end_i == 0) continue;
        const auto& term = insns[end_i - 1];

        if (term.is_cond_br) {
            if (auto tit = block_id_by_start_rva.find(term.branch_target_rva); tit != block_id_by_start_rva.end()) {
                add_edge(static_cast<uint32_t>(bi), tit->second);
            }
            if (bi + 1 < cfg.blocks.size()) {
                add_edge(static_cast<uint32_t>(bi), static_cast<uint32_t>(bi + 1));
            }
        } else if (term.is_uncond_jmp) {
            if (auto tit = block_id_by_start_rva.find(term.branch_target_rva); tit != block_id_by_start_rva.end()) {
                add_edge(static_cast<uint32_t>(bi), tit->second);
            } else if (term.is_indirect_jmp) {
                // Switch jump table: conservatively link to following unreachable case blocks inside function
                // that have no static predecessor so dominators & WL refinement reflect switch fan-out
                for (size_t ci = bi + 1; ci < cfg.blocks.size(); ++ci) {
                    if (cfg.blocks[ci].predecessors.empty()) {
                        add_edge(static_cast<uint32_t>(bi), static_cast<uint32_t>(ci));
                    }
                }
            }
        } else if (!term.is_ret_or_trap) {
            if (bi + 1 < cfg.blocks.size()) {
                add_edge(static_cast<uint32_t>(bi), static_cast<uint32_t>(bi + 1));
            }
        }
    }

    const int32_t n = static_cast<int32_t>(cfg.blocks.size());
    const int32_t e = static_cast<int32_t>(cfg.edge_count);
    cfg.cyclomatic_complexity = static_cast<uint32_t>(std::max<int32_t>(1, e - n + 2));

    // Compute exact Cooper-Harvey-Kennedy dominators, natural loop nesting, and 2-round WL refinement
    compute_dominators_and_loops(cfg);
    compute_iterative_wl_colors(cfg);
    return cfg;
}

void CFGAnalyzer::analyze_all(const PEImage& pe, AnalysisSession& session) {
    uint32_t total_blocks = 0;
    uint32_t total_edges = 0;
    uint32_t total_loops = 0;

    for (auto& fn : session.model.functions) {
        const auto cfg = build_function_cfg(
            pe, fn.rva, fn.end_rva, &fn.mnemonic_trigrams, &fn.accessed_disps);
        fn.basic_block_count = std::max<uint32_t>(1u, static_cast<uint32_t>(cfg.blocks.size()));
        fn.cfg_edge_count = cfg.edge_count;
        fn.cyclomatic_complexity = cfg.cyclomatic_complexity;
        fn.loop_backedge_count = cfg.loop_backedge_count;
        fn.max_loop_depth = cfg.max_loop_depth;
        fn.direct_call_count = cfg.direct_call_count;
        fn.indirect_call_count = cfg.indirect_call_count;
        fn.switch_jump_count = cfg.switch_jump_count;
        fn.has_tail_call = cfg.has_tail_call;
        fn.cfg_topology_hash = cfg.topology_hash;
        fn.wl_block_colors = cfg.wl_block_colors;

        total_blocks += fn.basic_block_count;
        total_edges += fn.cfg_edge_count;
        total_loops += fn.loop_backedge_count;
    }

    session.log("[CFG] Constructed dominator-annotated CFGs with 2-round WL refinement across " +
                std::to_string(session.model.functions.size()) + " functions (" +
                std::to_string(total_blocks) + " basic blocks, " +
                std::to_string(total_edges) + " CFG edges, " +
                std::to_string(total_loops) + " natural loop back-edges).");
}

double CFGAnalyzer::compute_function_similarity(
    const AnalyzedFunction& a,
    const AnalyzedFunction& b) {
    if (a.cfg_topology_hash != 0 && a.cfg_topology_hash == b.cfg_topology_hash &&
        a.mnemonic_trigrams == b.mnemonic_trigrams &&
        a.accessed_disps == b.accessed_disps) {
        return 1.0;
    }

    const double wl_sim = sorted_jaccard(a.wl_block_colors, b.wl_block_colors);
    const double trigram_sim = sorted_jaccard(a.mnemonic_trigrams, b.mnemonic_trigrams);
    const double disp_sim = (a.accessed_disps.empty() && b.accessed_disps.empty())
                                ? trigram_sim
                                : sorted_jaccard(a.accessed_disps, b.accessed_disps);

    auto ratio = [](uint32_t x, uint32_t y) -> double {
        const uint32_t mx = std::max(x, y);
        return mx > 0 ? (static_cast<double>(std::min(x, y)) / static_cast<double>(mx)) : 1.0;
    };

    const double bb_ratio = ratio(a.basic_block_count, b.basic_block_count);
    const double cc_ratio = ratio(a.cyclomatic_complexity, b.cyclomatic_complexity);
    const double loop_ratio = ratio(a.max_loop_depth + 1u, b.max_loop_depth + 1u);
    const double call_ratio = ratio(a.direct_call_count + a.indirect_call_count + 1u,
                                    b.direct_call_count + b.indirect_call_count + 1u);

    const double shape_sim = 0.30 * bb_ratio + 0.30 * cc_ratio + 0.20 * loop_ratio + 0.20 * call_ratio;

    return std::clamp(0.40 * trigram_sim + 0.25 * wl_sim + 0.20 * disp_sim + 0.15 * shape_sim, 0.0, 1.0);
}

double CFGAnalyzer::compute_nortti_class_similarity(
    const AnalysisSession& sa,
    const ReconstructedClass& ca,
    const AnalysisSession& sb,
    const ReconstructedClass& cb) {
    const VTableInfo* vta = nullptr;
    const VTableInfo* vtb = nullptr;
    for (size_t idx : ca.vtable_indices) {
        if (sa.model.vtables[idx].subobject_offset == 0) { vta = &sa.model.vtables[idx]; break; }
    }
    for (size_t idx : cb.vtable_indices) {
        if (sb.model.vtables[idx].subobject_offset == 0) { vtb = &sb.model.vtables[idx]; break; }
    }

    double vt_sim = 0.0;
    if (vta && vtb && !vta->methods.empty() && !vtb->methods.empty()) {
        const size_t common_slots = std::min(vta->methods.size(), vtb->methods.size());
        const size_t max_slots = std::max(vta->methods.size(), vtb->methods.size());
        if (max_slots > common_slots * 2 + 2) return 0.0;

        double sum_slot_sim = 0.0;
        size_t compared = 0;
        for (size_t s = 0; s < common_slots; ++s) {
            const auto* fna = sa.model.find_function(vta->methods[s].target_rva);
            const auto* fnb = sb.model.find_function(vtb->methods[s].target_rva);
            if (fna && fnb) {
                sum_slot_sim += compute_function_similarity(*fna, *fnb);
                ++compared;
            }
        }
        const double slot_count_penalty = static_cast<double>(common_slots) / static_cast<double>(max_slots);
        vt_sim = (compared > 0 ? (sum_slot_sim / static_cast<double>(compared)) : 0.0) *
                 (0.75 + 0.25 * slot_count_penalty);
    }

    std::vector<uint32_t> fa_offs, fb_offs;
    for (const auto& f : ca.fields) fa_offs.push_back(f.offset);
    for (const auto& f : cb.fields) fb_offs.push_back(f.offset);
    const double field_sim = (fa_offs.empty() && fb_offs.empty()) ? vt_sim : sorted_jaccard(fa_offs, fb_offs);

    const uint32_t sza = sa.effective_size(ca);
    const uint32_t szb = sb.effective_size(cb);
    double size_sim = 0.5;
    if (sza > 0 && szb > 0) {
        size_sim = static_cast<double>(std::min(sza, szb)) / static_cast<double>(std::max(sza, szb));
    } else if (sza == 0 && szb == 0) {
        size_sim = 1.0;
    }

    return std::clamp(0.65 * vt_sim + 0.25 * field_sim + 0.10 * size_sim, 0.0, 1.0);
}

} // namespace archaeologist

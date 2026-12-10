#include "archaeologist/cfg_analyzer.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cmath>
#include <map>
#include <set>
#include <unordered_map>

namespace archaeologist {

namespace {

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

struct DecodedInsnNode {
    uint32_t rva = 0;
    uint32_t len = 0;
    uint16_t mnemonic = 0;
    bool is_cond_br = false;
    bool is_uncond_jmp = false;
    bool is_ret_or_trap = false;
    uint32_t branch_target_rva = 0;
};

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

    uint32_t hard_cap = func_rva + 0x800u;
    if (pdata_end > func_rva) {
        hard_cap = std::min(pdata_end, func_rva + 0x1000u);
    } else if (max_end_rva > func_rva) {
        hard_cap = std::min(max_end_rva, func_rva + 0x800u);
    }

    std::vector<DecodedInsnNode> insns;
    insns.reserve(64);
    std::set<uint32_t> leaders;
    leaders.insert(func_rva);

    std::vector<uint16_t> mnem_seq;
    std::set<int32_t> disp_set;

    uint32_t cur = func_rva;
    uint32_t max_forward_branch = pdata_end;

    for (int step = 0; step < 380 && cur < hard_cap; ++step) {
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p || !pe.is_code_rva(cur)) break;

        ZydisDecodedInstruction zi{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, hard_cap - cur), &zi, ops)) || zi.length == 0) {
            break;
        }

        // Skip alignment INT3 / NOP padding past the last reachable branch target
        if (zi.mnemonic == ZYDIS_MNEMONIC_INT3 && cur >= max_forward_branch && !insns.empty()) {
            break;
        }

        DecodedInsnNode node;
        node.rva = cur;
        node.len = zi.length;
        node.mnemonic = static_cast<uint16_t>(zi.mnemonic);
        node.is_cond_br = (zi.meta.category == ZYDIS_CATEGORY_COND_BR);
        node.is_uncond_jmp = (zi.mnemonic == ZYDIS_MNEMONIC_JMP);
        node.is_ret_or_trap = (zi.mnemonic == ZYDIS_MNEMONIC_RET || zi.mnemonic == ZYDIS_MNEMONIC_INT3);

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

        if ((node.is_cond_br || node.is_uncond_jmp) &&
            zi.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], pe.image_base() + cur, &va))) {
                if (auto trva = pe.va_to_rva(va); trva && *trva >= func_rva && *trva < hard_cap) {
                    node.branch_target_rva = *trva;
                    if (*trva > cur && pdata_end == 0) {
                        max_forward_branch = std::max(max_forward_branch, *trva + 8u);
                    }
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
            if (next_rva < max_forward_branch) {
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
            // Very short 1-2 instruction thunks/getters: hash padded sequence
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
        const auto& last_insn = insns[end_i > start_i ? (end_i - 1) : start_i];
        bb.end_rva = last_insn.rva + last_insn.len;
        bb.is_exit_block = last_insn.is_ret_or_trap || (last_insn.is_uncond_jmp && last_insn.branch_target_rva == 0);
    }

    // Wire directed CFG edges & detect loop back-edges
    auto add_edge = [&](uint32_t from_id, uint32_t to_id) {
        auto& src = cfg.blocks[from_id];
        if (std::find(src.successors.begin(), src.successors.end(), to_id) == src.successors.end()) {
            src.successors.push_back(to_id);
            cfg.blocks[to_id].predecessors.push_back(from_id);
            ++cfg.edge_count;
            if (cfg.blocks[to_id].start_rva <= src.start_rva) {
                ++cfg.loop_backedge_count;
            }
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

    // Compute RVA-invariant Weisfeiler-Lehman 1-round topological + block-size hash
    uint64_t topo = 0xCBF29CE484222325ull;
    topo = fnv1a_mix64(topo, cfg.blocks.size());
    topo = fnv1a_mix64(topo, cfg.edge_count);
    topo = fnv1a_mix64(topo, cfg.loop_backedge_count);
    for (const auto& bb : cfg.blocks) {
        const uint64_t deg_sig = (static_cast<uint64_t>(bb.predecessors.size()) << 32) |
                                 (static_cast<uint64_t>(bb.successors.size()) << 16) |
                                 static_cast<uint64_t>(std::min<uint32_t>(bb.instruction_count, 0xFFFFu));
        topo = fnv1a_mix64(topo, deg_sig);
    }
    cfg.topology_hash = topo;
    return cfg;
}

void CFGAnalyzer::analyze_all(const PEImage& pe, AnalysisSession& session) {
    uint32_t total_blocks = 0;
    uint32_t total_edges = 0;

    for (auto& fn : session.model.functions) {
        const auto cfg = build_function_cfg(
            pe, fn.rva, fn.end_rva, &fn.mnemonic_trigrams, &fn.accessed_disps);
        fn.basic_block_count = std::max<uint32_t>(1u, static_cast<uint32_t>(cfg.blocks.size()));
        fn.cfg_edge_count = cfg.edge_count;
        fn.cyclomatic_complexity = cfg.cyclomatic_complexity;
        fn.loop_backedge_count = cfg.loop_backedge_count;
        fn.cfg_topology_hash = cfg.topology_hash;

        total_blocks += fn.basic_block_count;
        total_edges += fn.cfg_edge_count;
    }

    session.log("[CFG] Constructed basic-block control-flow graphs across " +
                std::to_string(session.model.functions.size()) + " functions (" +
                std::to_string(total_blocks) + " basic blocks, " +
                std::to_string(total_edges) + " CFG edges).");
}

double CFGAnalyzer::compute_function_similarity(
    const AnalyzedFunction& a,
    const AnalyzedFunction& b) {
    if (a.cfg_topology_hash != 0 && a.cfg_topology_hash == b.cfg_topology_hash &&
        a.mnemonic_trigrams == b.mnemonic_trigrams) {
        return 1.0;
    }

    const double trigram_sim = sorted_jaccard(a.mnemonic_trigrams, b.mnemonic_trigrams);
    const double disp_sim = (a.accessed_disps.empty() && b.accessed_disps.empty())
                                ? trigram_sim
                                : sorted_jaccard(a.accessed_disps, b.accessed_disps);

    const double max_bb = static_cast<double>(std::max(a.basic_block_count, b.basic_block_count));
    const double min_bb = static_cast<double>(std::min(a.basic_block_count, b.basic_block_count));
    const double bb_ratio = max_bb > 0.0 ? (min_bb / max_bb) : 1.0;

    const double max_cc = static_cast<double>(std::max(a.cyclomatic_complexity, b.cyclomatic_complexity));
    const double min_cc = static_cast<double>(std::min(a.cyclomatic_complexity, b.cyclomatic_complexity));
    const double cc_ratio = max_cc > 0.0 ? (min_cc / max_cc) : 1.0;

    const double topo_sim = 0.5 * bb_ratio + 0.5 * cc_ratio;
    return std::clamp(0.60 * trigram_sim + 0.25 * disp_sim + 0.15 * topo_sim, 0.0, 1.0);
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
        // Reject wildly disproportionate vtables (e.g. 2-slot interface vs 18-slot service)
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

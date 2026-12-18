#include "archaeologist/dataflow_analyzer.hpp"

#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

namespace {

uint64_t ssa_key(uint32_t slot_id, uint32_t ver) {
    return (static_cast<uint64_t>(slot_id) << 32) | static_cast<uint64_t>(ver);
}

bool is_pure_op(IROp op) {
    switch (op) {
        case IROp::Store:
        case IROp::FieldStore:
        case IROp::Call:
        case IROp::IndirectCall:
        case IROp::Branch:
        case IROp::CondBranch:
        case IROp::Switch:
        case IROp::Return:
        case IROp::Unsupported:
            return false;
        default:
            return true;
    }
}

bool try_fold_binary_int(IROp op, int64_t a, int64_t b, int64_t& out) {
    switch (op) {
        case IROp::Add:    out = a + b; return true;
        case IROp::Sub:    out = a - b; return true;
        case IROp::Mul:    out = a * b; return true;
        case IROp::Div:    if (b == 0) return false; out = a / b; return true;
        case IROp::Mod:    if (b == 0) return false; out = a % b; return true;
        case IROp::BitAnd: out = a & b; return true;
        case IROp::BitOr:  out = a | b; return true;
        case IROp::BitXor: out = a ^ b; return true;
        case IROp::Shl:    out = (b >= 0 && b < 64) ? (a << b) : 0; return true;
        case IROp::Shr:    out = (b >= 0 && b < 64) ? static_cast<int64_t>(static_cast<uint64_t>(a) >> b) : 0; return true;
        case IROp::Sar:    out = (b >= 0 && b < 64) ? (a >> b) : 0; return true;
        case IROp::CmpEq:  out = (a == b) ? 1 : 0; return true;
        case IROp::CmpNe:  out = (a != b) ? 1 : 0; return true;
        case IROp::CmpLt:  out = (a < b) ? 1 : 0; return true;
        case IROp::CmpLe:  out = (a <= b) ? 1 : 0; return true;
        case IROp::CmpGt:  out = (a > b) ? 1 : 0; return true;
        case IROp::CmpGe:  out = (a >= b) ? 1 : 0; return true;
        default:           return false;
    }
}

} // namespace

DataflowStats DataflowAnalyzer::analyze_and_optimize(IRFunction& fn) {
    DataflowStats stats;
    if (fn.blocks.empty()) return stats;

    // 1. Conservative Memory Dependency Versioning
    // Any Store, FieldStore, Call, IndirectCall, or Unsupported instruction advances mem_version
    // so downstream passes never assume distinct pointers cannot alias.
    uint32_t cur_mem_ver = 0;
    for (auto& bb : fn.blocks) {
        for (auto& insn : bb.instructions) {
            if (insn.op == IROp::Store || insn.op == IROp::FieldStore ||
                insn.op == IROp::Call || insn.op == IROp::IndirectCall ||
                insn.op == IROp::Unsupported) {
                ++cur_mem_ver;
            }
            insn.mem_version = cur_mem_ver;
        }
    }
    stats.memory_versions = cur_mem_ver;

    // 2. Iterative Constant Propagation, Copy Propagation & Algebraic Simplification
    for (int iter = 0; iter < 4; ++iter) {
        bool changed = false;
        std::unordered_map<uint64_t, IRValue> replacement;

        for (auto& bb : fn.blocks) {
            for (auto& insn : bb.instructions) {
                if (insn.is_dead) continue;

                // Simplify trivial Phi nodes (all non-undef incoming values identical)
                if (insn.op == IROp::Phi && !insn.phi_incoming.empty()) {
                    IRValue common;
                    bool all_same = true;
                    for (const auto& [pred, val] : insn.phi_incoming) {
                        (void)pred;
                        if (val.kind == IRValueKind::Undef) continue;
                        if (val.kind == IRValueKind::VReg && val.slot_id == insn.dst.slot_id &&
                            val.ssa_version == insn.dst.ssa_version) {
                            continue; // Self-referential loop phi
                        }
                        if (!common.is_valid()) {
                            common = val;
                        } else if (common.kind != val.kind || common.slot_id != val.slot_id ||
                                   common.ssa_version != val.ssa_version || common.int_val != val.int_val) {
                            all_same = false;
                            break;
                        }
                    }
                    if (all_same && common.is_valid()) {
                        insn.op = IROp::Assign;
                        insn.operands = {common};
                        insn.phi_incoming.clear();
                        ++stats.expressions_simplified;
                        changed = true;
                    }
                }

                // Substitute known copies/constants in operands
                for (auto& op : insn.operands) {
                    if (op.kind == IRValueKind::VReg && op.ssa_version > 0) {
                        auto it = replacement.find(ssa_key(op.slot_id, op.ssa_version));
                        if (it != replacement.end()) {
                            op = it->second;
                            ++stats.copies_propagated;
                            changed = true;
                        }
                    }
                }
                for (auto& [pred, val] : insn.phi_incoming) {
                    (void)pred;
                    if (val.kind == IRValueKind::VReg && val.ssa_version > 0) {
                        auto it = replacement.find(ssa_key(val.slot_id, val.ssa_version));
                        if (it != replacement.end()) {
                            val = it->second;
                            ++stats.copies_propagated;
                            changed = true;
                        }
                    }
                }

                // Fold binary constants & algebraic identities
                if (insn.operands.size() == 2 && insn.dst.kind == IRValueKind::VReg) {
                    const auto& a = insn.operands[0];
                    const auto& b = insn.operands[1];
                    if (a.kind == IRValueKind::ConstInt && b.kind == IRValueKind::ConstInt) {
                        int64_t folded = 0;
                        if (try_fold_binary_int(insn.op, a.int_val, b.int_val, folded)) {
                            insn.op = IROp::Assign;
                            insn.operands = {IRValue::const_int(folded, insn.result_type.bit_width, insn.result_type.is_signed)};
                            ++stats.constants_folded;
                            changed = true;
                        }
                    } else if (b.kind == IRValueKind::ConstInt) {
                        if ((insn.op == IROp::Add || insn.op == IROp::Sub || insn.op == IROp::BitOr ||
                             insn.op == IROp::BitXor || insn.op == IROp::Shl || insn.op == IROp::Shr) && b.int_val == 0) {
                            insn.op = IROp::Assign;
                            insn.operands = {a};
                            ++stats.expressions_simplified;
                            changed = true;
                        } else if ((insn.op == IROp::Mul || insn.op == IROp::Div) && b.int_val == 1) {
                            insn.op = IROp::Assign;
                            insn.operands = {a};
                            ++stats.expressions_simplified;
                            changed = true;
                        } else if ((insn.op == IROp::Mul || insn.op == IROp::BitAnd) && b.int_val == 0) {
                            insn.op = IROp::Assign;
                            insn.operands = {IRValue::const_int(0, insn.result_type.bit_width, insn.result_type.is_signed)};
                            ++stats.expressions_simplified;
                            changed = true;
                        }
                    }
                }

                // Record copy/constant replacement for SSA dst
                if (insn.op == IROp::Assign && insn.dst.kind == IRValueKind::VReg &&
                    insn.dst.ssa_version > 0 && insn.operands.size() == 1) {
                    const auto& src = insn.operands[0];
                    if (src.kind == IRValueKind::ConstInt || src.kind == IRValueKind::ConstFloat ||
                        src.kind == IRValueKind::Param ||
                        (src.kind == IRValueKind::VReg && src.ssa_version > 0)) {
                        replacement[ssa_key(insn.dst.slot_id, insn.dst.ssa_version)] = src;
                    }
                }
            }
        }

        if (!changed) break;
    }

    // 3. Dead-Code Elimination (mark unused pure SSA instructions dead)
    for (int pass = 0; pass < 4; ++pass) {
        std::unordered_set<uint64_t> used_ssa;
        for (const auto& bb : fn.blocks) {
            for (const auto& insn : bb.instructions) {
                if (insn.is_dead) continue;
                for (const auto& op : insn.operands) {
                    if (op.kind == IRValueKind::VReg && op.ssa_version > 0) {
                        used_ssa.insert(ssa_key(op.slot_id, op.ssa_version));
                    }
                }
                for (const auto& [pred, val] : insn.phi_incoming) {
                    (void)pred;
                    if (val.kind == IRValueKind::VReg && val.ssa_version > 0) {
                        used_ssa.insert(ssa_key(val.slot_id, val.ssa_version));
                    }
                }
            }
        }

        bool eliminated_any = false;
        for (auto& bb : fn.blocks) {
            for (auto& insn : bb.instructions) {
                if (insn.is_dead || !is_pure_op(insn.op) || insn.has_side_effects) continue;
                if (insn.dst.kind == IRValueKind::VReg && insn.dst.ssa_version > 0) {
                    if (!used_ssa.contains(ssa_key(insn.dst.slot_id, insn.dst.ssa_version))) {
                        insn.is_dead = true;
                        ++stats.dead_instructions_eliminated;
                        eliminated_any = true;
                    }
                }
            }
        }
        if (!eliminated_any) break;
    }

    return stats;
}

} // namespace archaeologist

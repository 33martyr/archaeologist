#include "archaeologist/instruction_lifter.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unordered_map>

namespace archaeologist {

namespace {

int map_zydis_reg_to_slot(ZydisRegister reg, bool& out_is_float, uint16_t& out_bits) {
    out_is_float = false;
    out_bits = 64;
    switch (reg) {
        case ZYDIS_REGISTER_AL:  out_bits = 8;  return ir_slot::kRetValInt;
        case ZYDIS_REGISTER_AX:  out_bits = 16; return ir_slot::kRetValInt;
        case ZYDIS_REGISTER_EAX: out_bits = 32; return ir_slot::kRetValInt;
        case ZYDIS_REGISTER_RAX: out_bits = 64; return ir_slot::kRetValInt;

        case ZYDIS_REGISTER_CL:  out_bits = 8;  return ir_slot::kArg0Int;
        case ZYDIS_REGISTER_CX:  out_bits = 16; return ir_slot::kArg0Int;
        case ZYDIS_REGISTER_ECX: out_bits = 32; return ir_slot::kArg0Int;
        case ZYDIS_REGISTER_RCX: out_bits = 64; return ir_slot::kArg0Int;

        case ZYDIS_REGISTER_DL:  out_bits = 8;  return ir_slot::kArg1Int;
        case ZYDIS_REGISTER_DX:  out_bits = 16; return ir_slot::kArg1Int;
        case ZYDIS_REGISTER_EDX: out_bits = 32; return ir_slot::kArg1Int;
        case ZYDIS_REGISTER_RDX: out_bits = 64; return ir_slot::kArg1Int;

        case ZYDIS_REGISTER_BL:  out_bits = 8;  return ir_slot::kCalleeSave0;
        case ZYDIS_REGISTER_BX:  out_bits = 16; return ir_slot::kCalleeSave0;
        case ZYDIS_REGISTER_EBX: out_bits = 32; return ir_slot::kCalleeSave0;
        case ZYDIS_REGISTER_RBX: out_bits = 64; return ir_slot::kCalleeSave0;

        case ZYDIS_REGISTER_SPL: out_bits = 8;  return ir_slot::kStackPtr;
        case ZYDIS_REGISTER_SP:  out_bits = 16; return ir_slot::kStackPtr;
        case ZYDIS_REGISTER_ESP: out_bits = 32; return ir_slot::kStackPtr;
        case ZYDIS_REGISTER_RSP: out_bits = 64; return ir_slot::kStackPtr;

        case ZYDIS_REGISTER_BPL: out_bits = 8;  return ir_slot::kFramePtr;
        case ZYDIS_REGISTER_BP:  out_bits = 16; return ir_slot::kFramePtr;
        case ZYDIS_REGISTER_EBP: out_bits = 32; return ir_slot::kFramePtr;
        case ZYDIS_REGISTER_RBP: out_bits = 64; return ir_slot::kFramePtr;

        case ZYDIS_REGISTER_SIL: out_bits = 8;  return ir_slot::kCalleeSave1;
        case ZYDIS_REGISTER_SI:  out_bits = 16; return ir_slot::kCalleeSave1;
        case ZYDIS_REGISTER_ESI: out_bits = 32; return ir_slot::kCalleeSave1;
        case ZYDIS_REGISTER_RSI: out_bits = 64; return ir_slot::kCalleeSave1;

        case ZYDIS_REGISTER_DIL: out_bits = 8;  return ir_slot::kCalleeSave2;
        case ZYDIS_REGISTER_DI:  out_bits = 16; return ir_slot::kCalleeSave2;
        case ZYDIS_REGISTER_EDI: out_bits = 32; return ir_slot::kCalleeSave2;
        case ZYDIS_REGISTER_RDI: out_bits = 64; return ir_slot::kCalleeSave2;

        case ZYDIS_REGISTER_R8B: out_bits = 8;  return ir_slot::kArg2Int;
        case ZYDIS_REGISTER_R8W: out_bits = 16; return ir_slot::kArg2Int;
        case ZYDIS_REGISTER_R8D: out_bits = 32; return ir_slot::kArg2Int;
        case ZYDIS_REGISTER_R8:  out_bits = 64; return ir_slot::kArg2Int;

        case ZYDIS_REGISTER_R9B: out_bits = 8;  return ir_slot::kArg3Int;
        case ZYDIS_REGISTER_R9W: out_bits = 16; return ir_slot::kArg3Int;
        case ZYDIS_REGISTER_R9D: out_bits = 32; return ir_slot::kArg3Int;
        case ZYDIS_REGISTER_R9:  out_bits = 64; return ir_slot::kArg3Int;

        case ZYDIS_REGISTER_R10B: out_bits = 8;  return ir_slot::kScratch0;
        case ZYDIS_REGISTER_R10W: out_bits = 16; return ir_slot::kScratch0;
        case ZYDIS_REGISTER_R10D: out_bits = 32; return ir_slot::kScratch0;
        case ZYDIS_REGISTER_R10:  out_bits = 64; return ir_slot::kScratch0;

        case ZYDIS_REGISTER_R11B: out_bits = 8;  return ir_slot::kScratch1;
        case ZYDIS_REGISTER_R11W: out_bits = 16; return ir_slot::kScratch1;
        case ZYDIS_REGISTER_R11D: out_bits = 32; return ir_slot::kScratch1;
        case ZYDIS_REGISTER_R11:  out_bits = 64; return ir_slot::kScratch1;

        case ZYDIS_REGISTER_R12B: out_bits = 8;  return ir_slot::kCalleeSave3;
        case ZYDIS_REGISTER_R12W: out_bits = 16; return ir_slot::kCalleeSave3;
        case ZYDIS_REGISTER_R12D: out_bits = 32; return ir_slot::kCalleeSave3;
        case ZYDIS_REGISTER_R12:  out_bits = 64; return ir_slot::kCalleeSave3;

        case ZYDIS_REGISTER_R13B: out_bits = 8;  return ir_slot::kCalleeSave4;
        case ZYDIS_REGISTER_R13W: out_bits = 16; return ir_slot::kCalleeSave4;
        case ZYDIS_REGISTER_R13D: out_bits = 32; return ir_slot::kCalleeSave4;
        case ZYDIS_REGISTER_R13:  out_bits = 64; return ir_slot::kCalleeSave4;

        case ZYDIS_REGISTER_R14B: out_bits = 8;  return ir_slot::kCalleeSave5;
        case ZYDIS_REGISTER_R14W: out_bits = 16; return ir_slot::kCalleeSave5;
        case ZYDIS_REGISTER_R14D: out_bits = 32; return ir_slot::kCalleeSave5;
        case ZYDIS_REGISTER_R14:  out_bits = 64; return ir_slot::kCalleeSave5;

        case ZYDIS_REGISTER_R15B: out_bits = 8;  return ir_slot::kCalleeSave6;
        case ZYDIS_REGISTER_R15W: out_bits = 16; return ir_slot::kCalleeSave6;
        case ZYDIS_REGISTER_R15D: out_bits = 32; return ir_slot::kCalleeSave6;
        case ZYDIS_REGISTER_R15:  out_bits = 64; return ir_slot::kCalleeSave6;

        default:
            break;
    }

    if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15) {
        out_is_float = true;
        out_bits = 64;
        return static_cast<int>(ir_slot::kFpBase + (reg - ZYDIS_REGISTER_XMM0));
    }
    return -1;
}

bool is_nonvolatile_x64_slot(uint32_t slot) {
    return slot == ir_slot::kCalleeSave0 || slot == ir_slot::kFramePtr ||
           slot == ir_slot::kCalleeSave1 || slot == ir_slot::kCalleeSave2 ||
           slot == ir_slot::kCalleeSave3 || slot == ir_slot::kCalleeSave4 ||
           slot == ir_slot::kCalleeSave5 || slot == ir_slot::kCalleeSave6;
}

struct FlagCompareState {
    bool valid = false;
    IRValue lhs;
    IRValue rhs;
    bool is_test = false; // `test a, b` compares `(a & b)` against 0
    bool is_float = false;
};

IROp map_jcc_to_cmp_op(ZydisMnemonic m, bool& out_signed) {
    out_signed = true;
    switch (m) {
        case ZYDIS_MNEMONIC_JZ:   return IROp::CmpEq;
        case ZYDIS_MNEMONIC_JNZ:  return IROp::CmpNe;
        case ZYDIS_MNEMONIC_JL:   out_signed = true;  return IROp::CmpLt;
        case ZYDIS_MNEMONIC_JLE:  out_signed = true;  return IROp::CmpLe;
        case ZYDIS_MNEMONIC_JNLE: out_signed = true;  return IROp::CmpGt;
        case ZYDIS_MNEMONIC_JNL:  out_signed = true;  return IROp::CmpGe;
        case ZYDIS_MNEMONIC_JB:   out_signed = false; return IROp::CmpLt;
        case ZYDIS_MNEMONIC_JBE:  out_signed = false; return IROp::CmpLe;
        case ZYDIS_MNEMONIC_JNBE: out_signed = false; return IROp::CmpGt;
        case ZYDIS_MNEMONIC_JNB:  out_signed = false; return IROp::CmpGe;
        case ZYDIS_MNEMONIC_JS:   out_signed = true;  return IROp::CmpLt;
        case ZYDIS_MNEMONIC_JNS:  out_signed = true;  return IROp::CmpGe;
        default:                  return IROp::CmpNe;
    }
}

IROp map_setcc_to_cmp_op(ZydisMnemonic m, bool& out_signed) {
    out_signed = true;
    switch (m) {
        case ZYDIS_MNEMONIC_SETZ:   return IROp::CmpEq;
        case ZYDIS_MNEMONIC_SETNZ:  return IROp::CmpNe;
        case ZYDIS_MNEMONIC_SETL:   out_signed = true;  return IROp::CmpLt;
        case ZYDIS_MNEMONIC_SETLE:  out_signed = true;  return IROp::CmpLe;
        case ZYDIS_MNEMONIC_SETNLE: out_signed = true;  return IROp::CmpGt;
        case ZYDIS_MNEMONIC_SETNL:  out_signed = true;  return IROp::CmpGe;
        case ZYDIS_MNEMONIC_SETB:   out_signed = false; return IROp::CmpLt;
        case ZYDIS_MNEMONIC_SETBE:  out_signed = false; return IROp::CmpLe;
        case ZYDIS_MNEMONIC_SETNBE: out_signed = false; return IROp::CmpGt;
        case ZYDIS_MNEMONIC_SETNB:  out_signed = false; return IROp::CmpGe;
        default:                    return IROp::CmpNe;
    }
}

IROp map_cmov_to_cmp_op(ZydisMnemonic m, bool& out_signed) {
    out_signed = true;
    switch (m) {
        case ZYDIS_MNEMONIC_CMOVZ:   return IROp::CmpEq;
        case ZYDIS_MNEMONIC_CMOVNZ:  return IROp::CmpNe;
        case ZYDIS_MNEMONIC_CMOVL:   out_signed = true;  return IROp::CmpLt;
        case ZYDIS_MNEMONIC_CMOVLE:  out_signed = true;  return IROp::CmpLe;
        case ZYDIS_MNEMONIC_CMOVNLE: out_signed = true;  return IROp::CmpGt;
        case ZYDIS_MNEMONIC_CMOVNL:  out_signed = true;  return IROp::CmpGe;
        case ZYDIS_MNEMONIC_CMOVB:   out_signed = false; return IROp::CmpLt;
        case ZYDIS_MNEMONIC_CMOVBE:  out_signed = false; return IROp::CmpLe;
        case ZYDIS_MNEMONIC_CMOVNBE: out_signed = false; return IROp::CmpGt;
        case ZYDIS_MNEMONIC_CMOVNB:  out_signed = false; return IROp::CmpGe;
        case ZYDIS_MNEMONIC_CMOVS:   out_signed = true;  return IROp::CmpLt;
        case ZYDIS_MNEMONIC_CMOVNS:  out_signed = true;  return IROp::CmpGe;
        default:                     return IROp::CmpNe;
    }
}

std::string format_zydis_text(const ZydisFormatter& fmt, const ZydisDecodedInstruction& insn,
                              const ZydisDecodedOperand* ops, uint64_t addr) {
    char buf[160]{};
    if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&fmt, &insn, ops, insn.operand_count_visible, buf, sizeof(buf), addr, nullptr))) {
        return buf;
    }
    return ZydisMnemonicGetString(insn.mnemonic);
}

} // namespace

IRFunction InstructionLifter::lift_function(
    const PEImage& pe,
    const AnalysisSession& session,
    const AnalyzedFunction& fn) {
    IRFunction ir;
    ir.rva = fn.rva;
    ir.end_rva = fn.end_rva;
    ir.name = fn.name;
    ir.attributed_class_key = fn.attributed_class_key;
    ir.is_method = !fn.attributed_class_key.empty();
    ir.is_64bit = pe.is_64bit();

    const FunctionCFG cfg = CFGAnalyzer::build_function_cfg(pe, fn.rva, fn.end_rva);
    if (cfg.blocks.empty()) {
        ir.diagnostics.push_back("No decodable basic blocks found at RVA.");
        return ir;
    }

    // Mirror CFG structure into IRBasicBlocks
    ir.blocks.resize(cfg.blocks.size());
    std::unordered_map<uint32_t, uint32_t> block_by_start_rva;
    for (size_t i = 0; i < cfg.blocks.size(); ++i) {
        auto& ib = ir.blocks[i];
        const auto& cb = cfg.blocks[i];
        ib.id = cb.id;
        ib.start_rva = cb.start_rva;
        ib.end_rva = cb.end_rva;
        ib.is_exit = cb.is_exit_block;
        ib.is_loop_header = cb.is_loop_header;
        ib.idom = cb.idom;
        ib.loop_depth = cb.loop_depth;
        ib.predecessors = cb.predecessors;
        ib.successors = cb.successors;
        block_by_start_rva[ib.start_rva] = ib.id;
    }

    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }
    ZydisFormatter fmt{};
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);

    // Track stack frame size & slot accesses
    int32_t frame_alloc_size = 0;
    std::unordered_map<int32_t, IRStackVariable> stack_map;
    auto touch_stack_slot = [&](int32_t offset, uint32_t byte_size, IRType t, bool is_write, bool is_saved = false) -> IRValue {
        auto& sv = stack_map[offset];
        if (sv.name.empty()) {
            sv.frame_offset = offset;
            sv.byte_size = byte_size;
            sv.type = t;
            sv.is_parameter_home = (offset >= 0x8 && offset <= 0x20);
            sv.is_saved_nonvolatile = is_saved;
            char nbuf[48];
            if (offset < 0) {
                std::snprintf(nbuf, sizeof(nbuf), "local_%X", static_cast<unsigned>(-offset));
            } else {
                std::snprintf(nbuf, sizeof(nbuf), "stack_%X", static_cast<unsigned>(offset));
            }
            sv.name = nbuf;
        } else if (byte_size > sv.byte_size) {
            sv.byte_size = byte_size;
            sv.type = t;
        }
        if (is_write) ++sv.write_count;
        else ++sv.read_count;
        return IRValue::stack_slot(offset, t, sv.name);
    };

    // Track which ABI argument slots are read before being written (for entry parameter recovery)
    uint32_t reg_written_mask = 0;
    uint32_t reg_live_in_mask = 0;
    uint32_t fp_written_mask = 0;
    uint32_t fp_live_in_mask = 0;
    bool writes_int_ret = false;
    bool writes_fp_ret = false;
    IRType inferred_ret_type = IRType::make_void();

    auto note_slot_read = [&](uint32_t slot, bool is_fp) {
        if (!is_fp && slot < 16) {
            if ((reg_written_mask & (1u << slot)) == 0) reg_live_in_mask |= (1u << slot);
        } else if (is_fp && slot >= ir_slot::kFpBase && slot < ir_slot::kFpBase + 16) {
            const uint32_t bit = 1u << (slot - ir_slot::kFpBase);
            if ((fp_written_mask & bit) == 0) fp_live_in_mask |= bit;
        }
    };
    auto note_slot_write = [&](uint32_t slot, bool is_fp, const IRType& t) {
        if (!is_fp && slot < 16) {
            reg_written_mask |= (1u << slot);
            if (slot == ir_slot::kRetValInt) {
                writes_int_ret = true;
                inferred_ret_type = t;
            }
        } else if (is_fp && slot >= ir_slot::kFpBase && slot < ir_slot::kFpBase + 16) {
            fp_written_mask |= (1u << (slot - ir_slot::kFpBase));
            if (slot == ir_slot::kFpBase) {
                writes_fp_ret = true;
                inferred_ret_type = t;
            }
        }
    };

    // Lift each basic block linearly
    for (uint32_t bi = 0; bi < ir.blocks.size(); ++bi) {
        uint32_t cur = ir.blocks[bi].start_rva;
        const uint32_t end = ir.blocks[bi].end_rva;
        FlagCompareState flags{};

        while (cur < end) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;

            ZydisDecodedInstruction zi{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, end - cur), &zi, ops)) || zi.length == 0) {
                break;
            }

            const std::string mnem = ZydisMnemonicGetString(zi.mnemonic);
            const std::string text = format_zydis_text(fmt, zi, ops, pe.image_base() + cur);

            auto make_base = [&](IROp op) -> IRInstruction {
                IRInstruction insn;
                insn.origin_rva = cur;
                insn.origin_size = zi.length;
                insn.source_mnemonic = mnem;
                insn.source_text = text;
                insn.op = op;
                insn.confidence = 0.90;
                return insn;
            };

            // Helper: lift an operand as an rvalue (emits Load/PtrAdd if memory)
            auto lift_read_operand = [&](const ZydisDecodedOperand& op, bool prefer_float = false, uint16_t float_bits = 32) -> IRValue {
                if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const uint16_t bits = op.size > 0 ? op.size : 64;
                    return IRValue::const_int(op.imm.is_signed ? op.imm.value.s : static_cast<int64_t>(op.imm.value.u), bits, op.imm.is_signed);
                }
                if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    bool is_fp = false;
                    uint16_t bits = 64;
                    const int slot = map_zydis_reg_to_slot(op.reg.value, is_fp, bits);
                    if (slot >= 0) {
                        note_slot_read(static_cast<uint32_t>(slot), is_fp);
                        IRType t = is_fp ? IRType::make_float(prefer_float ? float_bits : 32)
                                         : IRType::make_int(bits, false);
                        return IRValue::vreg(static_cast<uint32_t>(slot), t);
                    }
                    return IRValue::none();
                }
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    const uint16_t bits = op.size > 0 ? op.size : (prefer_float ? float_bits : 64);
                    IRType val_type = prefer_float ? IRType::make_float(bits) : IRType::make_int(bits, false);

                    // RIP-relative global memory access
                    if (op.mem.base == ZYDIS_REGISTER_RIP) {
                        ZyanU64 va = 0;
                        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &op, pe.image_base() + cur, &va))) {
                            if (auto rva = pe.va_to_rva(va)) {
                                // Check for floating-point constant in .rdata
                                if (prefer_float && pe.is_rdata_or_data_rva(*rva)) {
                                    if (bits == 32) {
                                        if (auto u = pe.read_u32(*rva)) {
                                            float fv = 0.0f;
                                            std::memcpy(&fv, &*u, sizeof(fv));
                                            return IRValue::const_float(fv, 32);
                                        }
                                    } else if (bits == 64) {
                                        if (auto u = pe.read_u64(*rva)) {
                                            double dv = 0.0;
                                            std::memcpy(&dv, &*u, sizeof(dv));
                                            return IRValue::const_float(dv, 64);
                                        }
                                    }
                                }
                                auto gv = IRValue::global(*rva, val_type);
                                auto ld = make_base(IROp::Load);
                                ld.result_type = val_type;
                                ld.dst = IRValue::vreg(ir.alloc_vreg_slot(), val_type);
                                ld.operands.push_back(gv);
                                return ir.append_insn(bi, std::move(ld)).dst;
                            }
                        }
                    }

                    // Stack-frame local or argument home access ([rsp + disp] or [rbp + disp])
                    if (op.mem.base == ZYDIS_REGISTER_RSP || op.mem.base == ZYDIS_REGISTER_ESP ||
                        op.mem.base == ZYDIS_REGISTER_RBP || op.mem.base == ZYDIS_REGISTER_EBP) {
                        int32_t disp = op.mem.disp.has_displacement ? static_cast<int32_t>(op.mem.disp.value) : 0;
                        if (op.mem.base == ZYDIS_REGISTER_RSP || op.mem.base == ZYDIS_REGISTER_ESP) {
                            disp -= frame_alloc_size; // Convert RSP-relative to canonical frame-relative offset
                        }
                        if (op.mem.index == ZYDIS_REGISTER_NONE) {
                            auto sv = touch_stack_slot(disp, std::max<uint32_t>(1, bits / 8), val_type, false);
                            auto ld = make_base(IROp::Load);
                            ld.result_type = val_type;
                            ld.dst = IRValue::vreg(ir.alloc_vreg_slot(), val_type);
                            ld.operands.push_back(sv);
                            return ir.append_insn(bi, std::move(ld)).dst;
                        }
                    }

                    // Base + displacement struct field load ([base + disp])
                    bool base_fp = false;
                    uint16_t base_bits = 64;
                    const int base_slot = map_zydis_reg_to_slot(op.mem.base, base_fp, base_bits);
                    if (base_slot >= 0 && op.mem.index == ZYDIS_REGISTER_NONE) {
                        note_slot_read(static_cast<uint32_t>(base_slot), false);
                        const int32_t disp = op.mem.disp.has_displacement ? static_cast<int32_t>(op.mem.disp.value) : 0;
                        auto base_val = IRValue::vreg(static_cast<uint32_t>(base_slot), IRType::make_ptr("void", base_bits));
                        auto fld = make_base(IROp::FieldLoad);
                        fld.result_type = val_type;
                        fld.dst = IRValue::vreg(ir.alloc_vreg_slot(), val_type);
                        fld.operands.push_back(base_val);
                        fld.field_offset = disp;
                        return ir.append_insn(bi, std::move(fld)).dst;
                    }

                    // Base + index*scale + disp indexed memory load
                    if (base_slot >= 0) {
                        note_slot_read(static_cast<uint32_t>(base_slot), false);
                        IRValue addr = IRValue::vreg(static_cast<uint32_t>(base_slot), IRType::make_ptr("void", base_bits));
                        bool idx_fp = false;
                        uint16_t idx_bits = 64;
                        const int idx_slot = map_zydis_reg_to_slot(op.mem.index, idx_fp, idx_bits);
                        if (idx_slot >= 0) {
                            note_slot_read(static_cast<uint32_t>(idx_slot), false);
                            IRValue idx_val = IRValue::vreg(static_cast<uint32_t>(idx_slot), IRType::make_int(idx_bits, false));
                            if (op.mem.scale > 1) {
                                auto mul = make_base(IROp::Mul);
                                mul.result_type = IRType::make_int(64, false);
                                mul.dst = IRValue::vreg(ir.alloc_vreg_slot(), mul.result_type);
                                mul.operands = {idx_val, IRValue::const_int(op.mem.scale, 64, false)};
                                idx_val = ir.append_insn(bi, std::move(mul)).dst;
                            }
                            auto pa = make_base(IROp::PtrAdd);
                            pa.result_type = IRType::make_ptr("void", base_bits);
                            pa.dst = IRValue::vreg(ir.alloc_vreg_slot(), pa.result_type);
                            pa.operands = {addr, idx_val};
                            addr = ir.append_insn(bi, std::move(pa)).dst;
                        }
                        if (op.mem.disp.has_displacement && op.mem.disp.value != 0) {
                            auto pa = make_base(IROp::PtrAdd);
                            pa.result_type = IRType::make_ptr("void", base_bits);
                            pa.dst = IRValue::vreg(ir.alloc_vreg_slot(), pa.result_type);
                            pa.operands = {addr, IRValue::const_int(op.mem.disp.value, 64, true)};
                            addr = ir.append_insn(bi, std::move(pa)).dst;
                        }
                        auto ld = make_base(IROp::Load);
                        ld.result_type = val_type;
                        ld.dst = IRValue::vreg(ir.alloc_vreg_slot(), val_type);
                        ld.operands.push_back(addr);
                        return ir.append_insn(bi, std::move(ld)).dst;
                    }
                }
                return IRValue::none();
            };

            // Helper: emit a write to a register or memory operand
            auto lift_write_operand = [&](const ZydisDecodedOperand& dst_op, const IRValue& val, bool is_float_val = false) -> bool {
                if (dst_op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    bool is_fp = false;
                    uint16_t bits = 64;
                    const int slot = map_zydis_reg_to_slot(dst_op.reg.value, is_fp, bits);
                    if (slot < 0) return false;
                    IRType t = is_fp ? (is_float_val ? val.type : IRType::make_float(32))
                                     : IRType::make_int(bits, val.type.is_signed);
                    note_slot_write(static_cast<uint32_t>(slot), is_fp, t);
                    auto insn = make_base(IROp::Assign);
                    insn.result_type = t;
                    insn.dst = IRValue::vreg(static_cast<uint32_t>(slot), t);
                    insn.operands.push_back(val);
                    ir.append_insn(bi, std::move(insn));
                    return true;
                }
                if (dst_op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    const uint16_t bits = dst_op.size > 0 ? dst_op.size : val.type.bit_width;
                    IRType val_type = is_float_val ? IRType::make_float(bits) : IRType::make_int(bits, val.type.is_signed);

                    if (dst_op.mem.base == ZYDIS_REGISTER_RIP) {
                        ZyanU64 va = 0;
                        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &dst_op, pe.image_base() + cur, &va))) {
                            if (auto rva = pe.va_to_rva(va)) {
                                auto st = make_base(IROp::Store);
                                st.has_side_effects = true;
                                st.operands = {IRValue::global(*rva, val_type), val};
                                ir.append_insn(bi, std::move(st));
                                return true;
                            }
                        }
                    }

                    if (dst_op.mem.base == ZYDIS_REGISTER_RSP || dst_op.mem.base == ZYDIS_REGISTER_ESP ||
                        dst_op.mem.base == ZYDIS_REGISTER_RBP || dst_op.mem.base == ZYDIS_REGISTER_EBP) {
                        int32_t disp = dst_op.mem.disp.has_displacement ? static_cast<int32_t>(dst_op.mem.disp.value) : 0;
                        if (dst_op.mem.base == ZYDIS_REGISTER_RSP || dst_op.mem.base == ZYDIS_REGISTER_ESP) {
                            disp -= frame_alloc_size;
                        }
                        if (dst_op.mem.index == ZYDIS_REGISTER_NONE) {
                            auto sv = touch_stack_slot(disp, std::max<uint32_t>(1, bits / 8), val_type, true);
                            auto st = make_base(IROp::Store);
                            st.has_side_effects = true;
                            st.operands = {sv, val};
                            ir.append_insn(bi, std::move(st));
                            return true;
                        }
                    }

                    bool base_fp = false;
                    uint16_t base_bits = 64;
                    const int base_slot = map_zydis_reg_to_slot(dst_op.mem.base, base_fp, base_bits);
                    if (base_slot >= 0 && dst_op.mem.index == ZYDIS_REGISTER_NONE) {
                        note_slot_read(static_cast<uint32_t>(base_slot), false);
                        const int32_t disp = dst_op.mem.disp.has_displacement ? static_cast<int32_t>(dst_op.mem.disp.value) : 0;
                        auto fs = make_base(IROp::FieldStore);
                        fs.has_side_effects = true;
                        fs.field_offset = disp;
                        fs.operands = {IRValue::vreg(static_cast<uint32_t>(base_slot), IRType::make_ptr("void", base_bits)), val};
                        ir.append_insn(bi, std::move(fs));
                        return true;
                    }
                }
                return false;
            };

            bool handled = false;

            // --- Prologue / Epilogue & No-op Alignment ---
            if (zi.mnemonic == ZYDIS_MNEMONIC_NOP || zi.mnemonic == ZYDIS_MNEMONIC_INT3) {
                handled = true;
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_PUSH && zi.operand_count_visible == 1) {
                frame_alloc_size += pe.pointer_size();
                if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    bool fp = false; uint16_t b = 64;
                    const int slot = map_zydis_reg_to_slot(ops[0].reg.value, fp, b);
                    if (slot >= 0 && is_nonvolatile_x64_slot(static_cast<uint32_t>(slot))) {
                        touch_stack_slot(-frame_alloc_size, pe.pointer_size(), IRType::make_int(b, false), true, true);
                    }
                }
                handled = true;
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_POP && zi.operand_count_visible == 1) {
                frame_alloc_size = std::max(0, frame_alloc_size - static_cast<int32_t>(pe.pointer_size()));
                handled = true;
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_SUB || zi.mnemonic == ZYDIS_MNEMONIC_ADD) &&
                       zi.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       (ops[0].reg.value == ZYDIS_REGISTER_RSP || ops[0].reg.value == ZYDIS_REGISTER_ESP) &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const int32_t delta = static_cast<int32_t>(ops[1].imm.value.u);
                if (zi.mnemonic == ZYDIS_MNEMONIC_SUB) frame_alloc_size += delta;
                else frame_alloc_size = std::max(0, frame_alloc_size - delta);
                handled = true;
            }
            // --- Data Movement & Casts ---
            else if ((zi.mnemonic == ZYDIS_MNEMONIC_MOV || zi.mnemonic == ZYDIS_MNEMONIC_MOVSS ||
                      zi.mnemonic == ZYDIS_MNEMONIC_MOVSD || zi.mnemonic == ZYDIS_MNEMONIC_MOVAPS ||
                      zi.mnemonic == ZYDIS_MNEMONIC_MOVUPS || zi.mnemonic == ZYDIS_MNEMONIC_MOVD ||
                      zi.mnemonic == ZYDIS_MNEMONIC_MOVQ) && zi.operand_count_visible == 2) {
                const bool is_flt = (zi.mnemonic == ZYDIS_MNEMONIC_MOVSS || zi.mnemonic == ZYDIS_MNEMONIC_MOVSD ||
                                     zi.mnemonic == ZYDIS_MNEMONIC_MOVAPS || zi.mnemonic == ZYDIS_MNEMONIC_MOVUPS);
                const uint16_t fbits = (zi.mnemonic == ZYDIS_MNEMONIC_MOVSD) ? 64 : 32;
                auto rhs = lift_read_operand(ops[1], is_flt, fbits);
                if (rhs.is_valid()) {
                    handled = lift_write_operand(ops[0], rhs, is_flt);
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_MOVZX || zi.mnemonic == ZYDIS_MNEMONIC_MOVSX ||
                        zi.mnemonic == ZYDIS_MNEMONIC_MOVSXD) && zi.operand_count_visible == 2) {
                auto rhs = lift_read_operand(ops[1], false);
                if (rhs.is_valid() && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    bool fp = false; uint16_t dst_bits = 64;
                    const int slot = map_zydis_reg_to_slot(ops[0].reg.value, fp, dst_bits);
                    if (slot >= 0) {
                        const bool is_signed = (zi.mnemonic != ZYDIS_MNEMONIC_MOVZX);
                        IRType t = IRType::make_int(dst_bits, is_signed);
                        note_slot_write(static_cast<uint32_t>(slot), false, t);
                        auto cast = make_base(is_signed ? IROp::SignExtend : IROp::ZeroExtend);
                        cast.result_type = t;
                        cast.dst = IRValue::vreg(static_cast<uint32_t>(slot), t);
                        cast.operands.push_back(rhs);
                        ir.append_insn(bi, std::move(cast));
                        handled = true;
                    }
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_CVTSI2SS || zi.mnemonic == ZYDIS_MNEMONIC_CVTSI2SD ||
                        zi.mnemonic == ZYDIS_MNEMONIC_CVTSS2SD || zi.mnemonic == ZYDIS_MNEMONIC_CVTSD2SS ||
                        zi.mnemonic == ZYDIS_MNEMONIC_CVTTSS2SI || zi.mnemonic == ZYDIS_MNEMONIC_CVTTSD2SI) &&
                       zi.operand_count_visible == 2) {
                const bool to_float = (zi.mnemonic == ZYDIS_MNEMONIC_CVTSI2SS || zi.mnemonic == ZYDIS_MNEMONIC_CVTSI2SD ||
                                       zi.mnemonic == ZYDIS_MNEMONIC_CVTSS2SD || zi.mnemonic == ZYDIS_MNEMONIC_CVTSD2SS);
                const uint16_t dst_bits = (zi.mnemonic == ZYDIS_MNEMONIC_CVTSI2SD || zi.mnemonic == ZYDIS_MNEMONIC_CVTSS2SD) ? 64 : 32;
                const bool src_is_flt = (zi.mnemonic != ZYDIS_MNEMONIC_CVTSI2SS && zi.mnemonic != ZYDIS_MNEMONIC_CVTSI2SD);
                auto rhs = lift_read_operand(ops[1], src_is_flt, (zi.mnemonic == ZYDIS_MNEMONIC_CVTSD2SS || zi.mnemonic == ZYDIS_MNEMONIC_CVTTSD2SI) ? 64 : 32);
                if (rhs.is_valid() && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    bool fp = false; uint16_t rbits = 64;
                    const int slot = map_zydis_reg_to_slot(ops[0].reg.value, fp, rbits);
                    if (slot >= 0) {
                        IRType t = to_float ? IRType::make_float(dst_bits) : IRType::make_int(rbits, true);
                        note_slot_write(static_cast<uint32_t>(slot), fp, t);
                        auto cvt = make_base(to_float ? IROp::IntToFloat : IROp::FloatToInt);
                        cvt.result_type = t;
                        cvt.dst = IRValue::vreg(static_cast<uint32_t>(slot), t);
                        cvt.operands.push_back(rhs);
                        ir.append_insn(bi, std::move(cvt));
                        handled = true;
                    }
                }
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_LEA && zi.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                bool dfp = false; uint16_t dbits = 64;
                const int dslot = map_zydis_reg_to_slot(ops[0].reg.value, dfp, dbits);
                if (dslot >= 0) {
                    if (ops[1].mem.base == ZYDIS_REGISTER_RIP) {
                        ZyanU64 va = 0;
                        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[1], pe.image_base() + cur, &va))) {
                            if (auto rva = pe.va_to_rva(va)) {
                                IRType pt = IRType::make_ptr("void", dbits);
                                note_slot_write(static_cast<uint32_t>(dslot), false, pt);
                                auto insn = make_base(IROp::AddressOf);
                                insn.result_type = pt;
                                insn.dst = IRValue::vreg(static_cast<uint32_t>(dslot), pt);
                                insn.operands.push_back(IRValue::global(*rva, pt));
                                ir.append_insn(bi, std::move(insn));
                                handled = true;
                            }
                        }
                    } else if (ops[1].mem.base == ZYDIS_REGISTER_RSP || ops[1].mem.base == ZYDIS_REGISTER_RBP) {
                        int32_t disp = ops[1].mem.disp.has_displacement ? static_cast<int32_t>(ops[1].mem.disp.value) : 0;
                        if (ops[1].mem.base == ZYDIS_REGISTER_RSP) disp -= frame_alloc_size;
                        auto sv = touch_stack_slot(disp, 8, IRType::make_int(64, false), false);
                        IRType pt = IRType::make_ptr("void", dbits);
                        note_slot_write(static_cast<uint32_t>(dslot), false, pt);
                        auto insn = make_base(IROp::AddressOf);
                        insn.result_type = pt;
                        insn.dst = IRValue::vreg(static_cast<uint32_t>(dslot), pt);
                        insn.operands.push_back(sv);
                        ir.append_insn(bi, std::move(insn));
                        handled = true;
                    } else {
                        bool bfp = false; uint16_t bbits = 64;
                        const int bslot = map_zydis_reg_to_slot(ops[1].mem.base, bfp, bbits);
                        bool ifp = false; uint16_t ibits = 64;
                        const int islot = map_zydis_reg_to_slot(ops[1].mem.index, ifp, ibits);
                        if (bslot >= 0 || islot >= 0) {
                            IRValue acc = IRValue::none();
                            if (bslot >= 0) {
                                note_slot_read(static_cast<uint32_t>(bslot), false);
                                acc = IRValue::vreg(static_cast<uint32_t>(bslot), IRType::make_int(dbits, true));
                            }
                            if (islot >= 0) {
                                note_slot_read(static_cast<uint32_t>(islot), false);
                                IRValue iv = IRValue::vreg(static_cast<uint32_t>(islot), IRType::make_int(dbits, true));
                                if (ops[1].mem.scale > 1) {
                                    auto m = make_base(IROp::Mul);
                                    m.result_type = IRType::make_int(dbits, true);
                                    m.dst = IRValue::vreg(ir.alloc_vreg_slot(), m.result_type);
                                    m.operands = {iv, IRValue::const_int(ops[1].mem.scale, dbits, true)};
                                    iv = ir.append_insn(bi, std::move(m)).dst;
                                }
                                if (acc.is_valid()) {
                                    auto a = make_base(IROp::Add);
                                    a.result_type = IRType::make_int(dbits, true);
                                    a.dst = IRValue::vreg(ir.alloc_vreg_slot(), a.result_type);
                                    a.operands = {acc, iv};
                                    acc = ir.append_insn(bi, std::move(a)).dst;
                                } else {
                                    acc = iv;
                                }
                            }
                            if (ops[1].mem.disp.has_displacement && ops[1].mem.disp.value != 0) {
                                auto a = make_base(IROp::Add);
                                a.result_type = IRType::make_int(dbits, true);
                                a.dst = IRValue::vreg(ir.alloc_vreg_slot(), a.result_type);
                                a.operands = {acc, IRValue::const_int(ops[1].mem.disp.value, dbits, true)};
                                acc = ir.append_insn(bi, std::move(a)).dst;
                            }
                            note_slot_write(static_cast<uint32_t>(dslot), false, acc.type);
                            auto asg = make_base(IROp::Assign);
                            asg.result_type = acc.type;
                            asg.dst = IRValue::vreg(static_cast<uint32_t>(dslot), acc.type);
                            asg.operands.push_back(acc);
                            ir.append_insn(bi, std::move(asg));
                            handled = true;
                        }
                    }
                }
            }
            // --- Integer & SSE Arithmetic / Bitwise ---
            else if (zi.mnemonic == ZYDIS_MNEMONIC_XOR && zi.operand_count_visible == 2 &&
                     ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                     ops[0].reg.value == ops[1].reg.value) {
                bool fp = false; uint16_t bits = 64;
                const int slot = map_zydis_reg_to_slot(ops[0].reg.value, fp, bits);
                if (slot >= 0) {
                    IRType t = IRType::make_int(bits, false);
                    note_slot_write(static_cast<uint32_t>(slot), false, t);
                    auto insn = make_base(IROp::Assign);
                    insn.result_type = t;
                    insn.dst = IRValue::vreg(static_cast<uint32_t>(slot), t);
                    insn.operands.push_back(IRValue::const_int(0, bits, false));
                    ir.append_insn(bi, std::move(insn));
                    handled = true;
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_XORPS || zi.mnemonic == ZYDIS_MNEMONIC_XORPD) &&
                       zi.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       ops[0].reg.value == ops[1].reg.value) {
                bool fp = false; uint16_t bits = 64;
                const int slot = map_zydis_reg_to_slot(ops[0].reg.value, fp, bits);
                if (slot >= 0) {
                    const uint16_t fbits = (zi.mnemonic == ZYDIS_MNEMONIC_XORPD) ? 64 : 32;
                    IRType t = IRType::make_float(fbits);
                    note_slot_write(static_cast<uint32_t>(slot), true, t);
                    auto insn = make_base(IROp::Assign);
                    insn.result_type = t;
                    insn.dst = IRValue::vreg(static_cast<uint32_t>(slot), t);
                    insn.operands.push_back(IRValue::const_float(0.0, fbits));
                    ir.append_insn(bi, std::move(insn));
                    handled = true;
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_ADD || zi.mnemonic == ZYDIS_MNEMONIC_SUB ||
                        zi.mnemonic == ZYDIS_MNEMONIC_AND || zi.mnemonic == ZYDIS_MNEMONIC_OR ||
                        zi.mnemonic == ZYDIS_MNEMONIC_XOR || zi.mnemonic == ZYDIS_MNEMONIC_SHL ||
                        zi.mnemonic == ZYDIS_MNEMONIC_SHR || zi.mnemonic == ZYDIS_MNEMONIC_SAR ||
                        zi.mnemonic == ZYDIS_MNEMONIC_ADDSS || zi.mnemonic == ZYDIS_MNEMONIC_SUBSS ||
                        zi.mnemonic == ZYDIS_MNEMONIC_MULSS || zi.mnemonic == ZYDIS_MNEMONIC_DIVSS ||
                        zi.mnemonic == ZYDIS_MNEMONIC_ADDSD || zi.mnemonic == ZYDIS_MNEMONIC_SUBSD ||
                        zi.mnemonic == ZYDIS_MNEMONIC_MULSD || zi.mnemonic == ZYDIS_MNEMONIC_DIVSD) &&
                       zi.operand_count_visible == 2) {
                IROp iop = IROp::Add;
                bool is_flt = false;
                uint16_t fbits = 32;
                switch (zi.mnemonic) {
                    case ZYDIS_MNEMONIC_ADD:   iop = IROp::Add; break;
                    case ZYDIS_MNEMONIC_SUB:   iop = IROp::Sub; break;
                    case ZYDIS_MNEMONIC_AND:   iop = IROp::BitAnd; break;
                    case ZYDIS_MNEMONIC_OR:    iop = IROp::BitOr; break;
                    case ZYDIS_MNEMONIC_XOR:   iop = IROp::BitXor; break;
                    case ZYDIS_MNEMONIC_SHL:   iop = IROp::Shl; break;
                    case ZYDIS_MNEMONIC_SHR:   iop = IROp::Shr; break;
                    case ZYDIS_MNEMONIC_SAR:   iop = IROp::Sar; break;
                    case ZYDIS_MNEMONIC_ADDSS: iop = IROp::Add; is_flt = true; fbits = 32; break;
                    case ZYDIS_MNEMONIC_SUBSS: iop = IROp::Sub; is_flt = true; fbits = 32; break;
                    case ZYDIS_MNEMONIC_MULSS: iop = IROp::Mul; is_flt = true; fbits = 32; break;
                    case ZYDIS_MNEMONIC_DIVSS: iop = IROp::Div; is_flt = true; fbits = 32; break;
                    case ZYDIS_MNEMONIC_ADDSD: iop = IROp::Add; is_flt = true; fbits = 64; break;
                    case ZYDIS_MNEMONIC_SUBSD: iop = IROp::Sub; is_flt = true; fbits = 64; break;
                    case ZYDIS_MNEMONIC_MULSD: iop = IROp::Mul; is_flt = true; fbits = 64; break;
                    case ZYDIS_MNEMONIC_DIVSD: iop = IROp::Div; is_flt = true; fbits = 64; break;
                    default: break;
                }
                auto lhs = lift_read_operand(ops[0], is_flt, fbits);
                auto rhs = lift_read_operand(ops[1], is_flt, fbits);
                if (lhs.is_valid() && rhs.is_valid()) {
                    auto bin = make_base(iop);
                    bin.result_type = is_flt ? IRType::make_float(fbits) : lhs.type;
                    bin.dst = IRValue::vreg(ir.alloc_vreg_slot(), bin.result_type);
                    bin.operands = {lhs, rhs};
                    IRValue res = ir.append_insn(bi, std::move(bin)).dst;
                    handled = lift_write_operand(ops[0], res, is_flt);
                    if (!is_flt && handled) {
                        flags.valid = true;
                        flags.lhs = res;
                        flags.rhs = IRValue::const_int(0, res.type.bit_width, true);
                        flags.is_test = false;
                        flags.is_float = false;
                    }
                }
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_IMUL && (zi.operand_count_visible == 2 || zi.operand_count_visible == 3)) {
                auto lhs = lift_read_operand(zi.operand_count_visible == 3 ? ops[1] : ops[0], false);
                auto rhs = lift_read_operand(zi.operand_count_visible == 3 ? ops[2] : ops[1], false);
                if (lhs.is_valid() && rhs.is_valid()) {
                    auto mul = make_base(IROp::Mul);
                    mul.result_type = IRType::make_int(lhs.type.bit_width, true);
                    mul.dst = IRValue::vreg(ir.alloc_vreg_slot(), mul.result_type);
                    mul.operands = {lhs, rhs};
                    IRValue res = ir.append_insn(bi, std::move(mul)).dst;
                    handled = lift_write_operand(ops[0], res, false);
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_INC || zi.mnemonic == ZYDIS_MNEMONIC_DEC) && zi.operand_count_visible == 1) {
                auto v = lift_read_operand(ops[0], false);
                if (v.is_valid()) {
                    auto op_i = make_base(zi.mnemonic == ZYDIS_MNEMONIC_INC ? IROp::Add : IROp::Sub);
                    op_i.result_type = v.type;
                    op_i.dst = IRValue::vreg(ir.alloc_vreg_slot(), v.type);
                    op_i.operands = {v, IRValue::const_int(1, v.type.bit_width, true)};
                    IRValue res = ir.append_insn(bi, std::move(op_i)).dst;
                    handled = lift_write_operand(ops[0], res, false);
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_NEG || zi.mnemonic == ZYDIS_MNEMONIC_NOT) && zi.operand_count_visible == 1) {
                auto v = lift_read_operand(ops[0], false);
                if (v.is_valid()) {
                    auto u = make_base(zi.mnemonic == ZYDIS_MNEMONIC_NEG ? IROp::Neg : IROp::BitNot);
                    u.result_type = v.type;
                    u.dst = IRValue::vreg(ir.alloc_vreg_slot(), v.type);
                    u.operands = {v};
                    IRValue res = ir.append_insn(bi, std::move(u)).dst;
                    handled = lift_write_operand(ops[0], res, false);
                }
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_CDQ || zi.mnemonic == ZYDIS_MNEMONIC_CQO ||
                       zi.mnemonic == ZYDIS_MNEMONIC_CWDE || zi.mnemonic == ZYDIS_MNEMONIC_CDQE) {
                // Sign-extension into RAX/RDX (paired with IDIV or 32->64 widening)
                if (zi.mnemonic == ZYDIS_MNEMONIC_CDQE || zi.mnemonic == ZYDIS_MNEMONIC_CWDE) {
                    const uint16_t dst_b = (zi.mnemonic == ZYDIS_MNEMONIC_CDQE) ? 64 : 32;
                    IRType t = IRType::make_int(dst_b, true);
                    auto cvt = make_base(IROp::SignExtend);
                    cvt.result_type = t;
                    cvt.dst = IRValue::vreg(ir_slot::kRetValInt, t);
                    cvt.operands.push_back(IRValue::vreg(ir_slot::kRetValInt, IRType::make_int(dst_b / 2, true)));
                    note_slot_write(ir_slot::kRetValInt, false, t);
                    ir.append_insn(bi, std::move(cvt));
                }
                handled = true;
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_IDIV || zi.mnemonic == ZYDIS_MNEMONIC_DIV) && zi.operand_count_visible == 1) {
                auto divisor = lift_read_operand(ops[0], false);
                if (divisor.is_valid()) {
                    const bool is_s = (zi.mnemonic == ZYDIS_MNEMONIC_IDIV);
                    IRType t = IRType::make_int(divisor.type.bit_width, is_s);
                    IRValue dividend = IRValue::vreg(ir_slot::kRetValInt, t);
                    auto q = make_base(IROp::Div);
                    q.result_type = t;
                    q.dst = IRValue::vreg(ir_slot::kRetValInt, t);
                    q.operands = {dividend, divisor};
                    note_slot_write(ir_slot::kRetValInt, false, t);
                    ir.append_insn(bi, std::move(q));

                    auto rem = make_base(IROp::Mod);
                    rem.result_type = t;
                    rem.dst = IRValue::vreg(ir_slot::kArg1Int, t);
                    rem.operands = {dividend, divisor};
                    note_slot_write(ir_slot::kArg1Int, false, t);
                    ir.append_insn(bi, std::move(rem));
                    handled = true;
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_ROL || zi.mnemonic == ZYDIS_MNEMONIC_ROR) && zi.operand_count_visible == 2) {
                auto lhs = lift_read_operand(ops[0], false);
                auto amt = lift_read_operand(ops[1], false);
                if (lhs.is_valid() && amt.is_valid()) {
                    const uint16_t bits = lhs.type.bit_width > 0 ? lhs.type.bit_width : 32;
                    auto p1 = make_base(zi.mnemonic == ZYDIS_MNEMONIC_ROL ? IROp::Shl : IROp::Shr);
                    p1.result_type = lhs.type;
                    p1.dst = IRValue::vreg(ir.alloc_vreg_slot(), lhs.type);
                    p1.operands = {lhs, amt};
                    IRValue v1 = ir.append_insn(bi, std::move(p1)).dst;

                    auto sub_amt = make_base(IROp::Sub);
                    sub_amt.result_type = amt.type;
                    sub_amt.dst = IRValue::vreg(ir.alloc_vreg_slot(), amt.type);
                    sub_amt.operands = {IRValue::const_int(bits, amt.type.bit_width, false), amt};
                    IRValue inv_amt = ir.append_insn(bi, std::move(sub_amt)).dst;

                    auto p2 = make_base(zi.mnemonic == ZYDIS_MNEMONIC_ROL ? IROp::Shr : IROp::Shl);
                    p2.result_type = lhs.type;
                    p2.dst = IRValue::vreg(ir.alloc_vreg_slot(), lhs.type);
                    p2.operands = {lhs, inv_amt};
                    IRValue v2 = ir.append_insn(bi, std::move(p2)).dst;

                    auto bor = make_base(IROp::BitOr);
                    bor.result_type = lhs.type;
                    bor.dst = IRValue::vreg(ir.alloc_vreg_slot(), lhs.type);
                    bor.operands = {v1, v2};
                    IRValue res = ir.append_insn(bi, std::move(bor)).dst;
                    handled = lift_write_operand(ops[0], res, false);
                }
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_BSWAP && zi.operand_count_visible == 1) {
                auto v = lift_read_operand(ops[0], false);
                if (v.is_valid()) {
                    auto call_bs = make_base(IROp::Call);
                    call_bs.call_target_name = (v.type.bit_width == 64) ? "_byteswap_uint64" : "_byteswap_ulong";
                    call_bs.result_type = v.type;
                    call_bs.dst = IRValue::vreg(ir.alloc_vreg_slot(), v.type);
                    call_bs.operands = {v};
                    IRValue res = ir.append_insn(bi, std::move(call_bs)).dst;
                    handled = lift_write_operand(ops[0], res, false);
                }
            } else if ((zi.mnemonic == ZYDIS_MNEMONIC_XADD || zi.mnemonic == ZYDIS_MNEMONIC_XCHG) && zi.operand_count_visible == 2) {
                auto a = lift_read_operand(ops[0], false);
                auto b = lift_read_operand(ops[1], false);
                if (a.is_valid() && b.is_valid()) {
                    if (zi.mnemonic == ZYDIS_MNEMONIC_XADD) {
                        auto sum = make_base(IROp::Add);
                        sum.result_type = a.type;
                        sum.dst = IRValue::vreg(ir.alloc_vreg_slot(), a.type);
                        sum.operands = {a, b};
                        IRValue sres = ir.append_insn(bi, std::move(sum)).dst;
                        (void)lift_write_operand(ops[1], a, false);
                        handled = lift_write_operand(ops[0], sres, false);
                    } else {
                        (void)lift_write_operand(ops[1], a, false);
                        handled = lift_write_operand(ops[0], b, false);
                    }
                }
            }
            // --- Comparisons & Flag Consumers ---
            else if ((zi.mnemonic == ZYDIS_MNEMONIC_CMP || zi.mnemonic == ZYDIS_MNEMONIC_TEST ||
                      zi.mnemonic == ZYDIS_MNEMONIC_COMISS || zi.mnemonic == ZYDIS_MNEMONIC_UCOMISS ||
                      zi.mnemonic == ZYDIS_MNEMONIC_COMISD || zi.mnemonic == ZYDIS_MNEMONIC_UCOMISD) &&
                     zi.operand_count_visible == 2) {
                const bool is_flt = (zi.mnemonic != ZYDIS_MNEMONIC_CMP && zi.mnemonic != ZYDIS_MNEMONIC_TEST);
                const uint16_t fbits = (zi.mnemonic == ZYDIS_MNEMONIC_COMISD || zi.mnemonic == ZYDIS_MNEMONIC_UCOMISD) ? 64 : 32;
                auto lhs = lift_read_operand(ops[0], is_flt, fbits);
                auto rhs = lift_read_operand(ops[1], is_flt, fbits);
                if (lhs.is_valid() && rhs.is_valid()) {
                    flags.valid = true;
                    flags.lhs = lhs;
                    flags.rhs = rhs;
                    flags.is_test = (zi.mnemonic == ZYDIS_MNEMONIC_TEST);
                    flags.is_float = is_flt;
                    handled = true;
                }
            } else if (zi.meta.category == ZYDIS_CATEGORY_CMOV && zi.operand_count_visible == 2) {
                bool is_signed = true;
                const IROp cmp_op = map_cmov_to_cmp_op(zi.mnemonic, is_signed);
                auto cur_dst = lift_read_operand(ops[0], false);
                auto src_val = lift_read_operand(ops[1], false);
                if (cur_dst.is_valid() && src_val.is_valid()) {
                    IRValue cond_val;
                    if (flags.valid) {
                        IRValue lhs = flags.lhs;
                        IRValue rhs = flags.is_test
                                          ? IRValue::const_int(0, flags.lhs.type.bit_width, is_signed)
                                          : flags.rhs;
                        auto c = make_base(cmp_op);
                        c.result_type = IRType::make_bool();
                        c.dst = IRValue::vreg(ir.alloc_vreg_slot(), IRType::make_bool());
                        c.operands = {lhs, rhs};
                        cond_val = ir.append_insn(bi, std::move(c)).dst;
                    } else {
                        cond_val = IRValue::vreg(ir_slot::kFlagCond, IRType::make_bool());
                    }
                    auto sel = make_base(IROp::Select);
                    sel.result_type = cur_dst.type;
                    sel.dst = IRValue::vreg(ir.alloc_vreg_slot(), cur_dst.type);
                    sel.operands = {cond_val, src_val, cur_dst};
                    IRValue res = ir.append_insn(bi, std::move(sel)).dst;
                    handled = lift_write_operand(ops[0], res, false);
                }
            } else if (zi.meta.category == ZYDIS_CATEGORY_SETCC && zi.operand_count_visible == 1) {
                bool is_signed = true;
                const IROp cmp_op = map_setcc_to_cmp_op(zi.mnemonic, is_signed);
                IRValue cond_val;
                if (flags.valid) {
                    auto c = make_base(cmp_op);
                    c.result_type = IRType::make_bool();
                    c.dst = IRValue::vreg(ir.alloc_vreg_slot(), IRType::make_bool());
                    c.operands = {flags.lhs, flags.is_test ? IRValue::const_int(0, flags.lhs.type.bit_width, is_signed) : flags.rhs};
                    cond_val = ir.append_insn(bi, std::move(c)).dst;
                } else {
                    cond_val = IRValue::vreg(ir_slot::kFlagCond, IRType::make_bool());
                }
                handled = lift_write_operand(ops[0], cond_val, false);
            }
            // --- Control Flow: Conditional Branch, Unconditional Jump, Call, Return ---
            else if (zi.meta.category == ZYDIS_CATEGORY_COND_BR && zi.operand_count_visible >= 1 &&
                     ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 va = 0;
                uint32_t true_bb = 0xFFFFFFFFu;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], pe.image_base() + cur, &va))) {
                    if (auto trva = pe.va_to_rva(va); trva && block_by_start_rva.contains(*trva)) {
                        true_bb = block_by_start_rva[*trva];
                    }
                }
                const uint32_t false_bb = (bi + 1 < ir.blocks.size()) ? (bi + 1) : 0xFFFFFFFFu;

                bool is_signed = true;
                const IROp cmp_op = map_jcc_to_cmp_op(zi.mnemonic, is_signed);
                IRValue cond_vreg;
                if (flags.valid) {
                    IRValue lhs = flags.lhs;
                    IRValue rhs = flags.rhs;
                    if (flags.is_test) {
                        if (!(lhs.kind == rhs.kind && lhs.slot_id == rhs.slot_id && lhs.kind == IRValueKind::VReg)) {
                            auto band = make_base(IROp::BitAnd);
                            band.result_type = lhs.type;
                            band.dst = IRValue::vreg(ir.alloc_vreg_slot(), lhs.type);
                            band.operands = {lhs, rhs};
                            lhs = ir.append_insn(bi, std::move(band)).dst;
                        }
                        rhs = IRValue::const_int(0, lhs.type.bit_width, is_signed);
                    }
                    auto cmp = make_base(cmp_op);
                    cmp.result_type = IRType::make_bool();
                    cmp.dst = IRValue::vreg(ir.alloc_vreg_slot(), IRType::make_bool());
                    cmp.operands = {lhs, rhs};
                    cond_vreg = ir.append_insn(bi, std::move(cmp)).dst;
                } else {
                    cond_vreg = IRValue::vreg(ir_slot::kFlagCond, IRType::make_bool());
                }

                auto br = make_base(IROp::CondBranch);
                br.operands.push_back(cond_vreg);
                br.true_block = true_bb;
                br.false_block = false_bb;
                ir.append_insn(bi, std::move(br));
                handled = true;
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_JMP && zi.operand_count_visible >= 1) {
                if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], pe.image_base() + cur, &va))) {
                        if (auto trva = pe.va_to_rva(va)) {
                            if (block_by_start_rva.contains(*trva)) {
                                auto br = make_base(IROp::Branch);
                                br.true_block = block_by_start_rva[*trva];
                                ir.append_insn(bi, std::move(br));
                                handled = true;
                            } else {
                                // Tail call to external/other function
                                auto tc = make_base(IROp::Call);
                                tc.has_side_effects = true;
                                tc.call_target_rva = *trva;
                                if (const auto* imp = pe.resolve_import_target(*trva)) {
                                    tc.call_target_name = imp->function_name;
                                } else if (const auto* tf = session.model.find_function(*trva)) {
                                    tc.call_target_name = tf->name;
                                } else {
                                    char nb[32];
                                    std::snprintf(nb, sizeof(nb), "sub_%X", *trva);
                                    tc.call_target_name = nb;
                                }
                                tc.result_type = IRType::make_int(64, false);
                                tc.dst = IRValue::vreg(ir_slot::kRetValInt, tc.result_type);
                                ir.append_insn(bi, std::move(tc));

                                auto rt = make_base(IROp::Return);
                                rt.operands.push_back(IRValue::vreg(ir_slot::kRetValInt, tc.result_type));
                                ir.append_insn(bi, std::move(rt));
                                handled = true;
                            }
                        }
                    }
                } else {
                    // Switch indirect jump
                    auto sw = make_base(IROp::Switch);
                    auto idx_op = lift_read_operand(ops[0], false);
                    if (idx_op.is_valid()) sw.operands.push_back(idx_op);
                    for (size_t si = 0; si < ir.blocks[bi].successors.size(); ++si) {
                        sw.switch_cases.emplace_back(static_cast<int64_t>(si), ir.blocks[bi].successors[si]);
                    }
                    sw.switch_default_block = ir.blocks[bi].successors.empty() ? bi : ir.blocks[bi].successors.back();
                    ir.append_insn(bi, std::move(sw));
                    handled = true;
                }
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_CALL && zi.operand_count_visible >= 1) {
                uint32_t target_rva = 0;
                bool is_indirect = false;
                if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], pe.image_base() + cur, &va))) {
                        target_rva = pe.va_to_rva(va).value_or(0);
                    }
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], pe.image_base() + cur, &va))) {
                        target_rva = pe.va_to_rva(va).value_or(0);
                    }
                    if (!pe.resolve_import_target(target_rva)) is_indirect = true;
                } else {
                    is_indirect = true;
                }

                auto call_i = make_base(is_indirect ? IROp::IndirectCall : IROp::Call);
                call_i.has_side_effects = true;
                call_i.call_target_rva = target_rva;
                call_i.result_type = IRType::make_int(64, false);
                call_i.dst = IRValue::vreg(ir_slot::kRetValInt, call_i.result_type);
                note_slot_write(ir_slot::kRetValInt, false, call_i.result_type);

                if (is_indirect) {
                    auto fn_ptr = lift_read_operand(ops[0], false);
                    call_i.operands.push_back(fn_ptr.is_valid() ? fn_ptr : IRValue::vreg(ir.alloc_vreg_slot(), IRType::make_ptr("void")));
                } else {
                    if (const auto* imp = pe.resolve_import_target(target_rva)) {
                        call_i.call_target_name = imp->function_name;
                    } else if (const auto* tf = session.model.find_function(target_rva)) {
                        call_i.call_target_name = tf->name;
                    } else {
                        char nb[32];
                        std::snprintf(nb, sizeof(nb), "sub_%X", target_rva);
                        call_i.call_target_name = nb;
                    }
                }

                // Capture Win64 argument registers that were populated prior to this call
                for (uint32_t aslot : {ir_slot::kArg0Int, ir_slot::kArg1Int, ir_slot::kArg2Int, ir_slot::kArg3Int}) {
                    if ((reg_written_mask & (1u << aslot)) != 0) {
                        call_i.operands.push_back(IRValue::vreg(aslot, IRType::make_int(64, false)));
                    }
                }

                ir.append_insn(bi, std::move(call_i));
                handled = true;
            } else if (zi.mnemonic == ZYDIS_MNEMONIC_RET) {
                auto rt = make_base(IROp::Return);
                if (writes_fp_ret) {
                    rt.operands.push_back(IRValue::vreg(ir_slot::kFpBase, inferred_ret_type));
                } else if (writes_int_ret) {
                    rt.operands.push_back(IRValue::vreg(ir_slot::kRetValInt, inferred_ret_type));
                }
                ir.append_insn(bi, std::move(rt));
                handled = true;
            }

            if (handled) {
                ++ir.lifted_instruction_count;
            } else {
                ++ir.unsupported_instruction_count;
                auto uns = make_base(IROp::Unsupported);
                uns.has_side_effects = true;
                uns.confidence = 0.0;
                uns.unsupported_reason = "Unlifted x86/x64 opcode: " + mnem;
                ir.append_insn(bi, std::move(uns));
            }

            cur += zi.length;
        }

        // Ensure non-exit fallthrough blocks end with an explicit Branch if they have a single successor
        auto& b_insns = ir.blocks[bi].instructions;
        const bool ends_with_term = !b_insns.empty() &&
            (b_insns.back().op == IROp::Branch || b_insns.back().op == IROp::CondBranch ||
             b_insns.back().op == IROp::Return || b_insns.back().op == IROp::Switch);
        if (!ends_with_term && !ir.blocks[bi].successors.empty()) {
            IRInstruction fall;
            fall.origin_rva = ir.blocks[bi].end_rva;
            fall.op = IROp::Branch;
            fall.true_block = ir.blocks[bi].successors[0];
            ir.append_insn(bi, std::move(fall));
        }
    }

    // Populate recovered MSVC x64 formal parameters from live-in ABI argument registers
    if (pe.is_64bit()) {
        const uint32_t int_arg_slots[4] = {ir_slot::kArg0Int, ir_slot::kArg1Int, ir_slot::kArg2Int, ir_slot::kArg3Int};
        for (uint32_t i = 0; i < 4; ++i) {
            const bool int_used = (reg_live_in_mask & (1u << int_arg_slots[i])) != 0 || (i == 0 && ir.is_method);
            const bool fp_used = (fp_live_in_mask & (1u << i)) != 0;
            if (int_used) {
                IRParameter p;
                p.index = static_cast<uint32_t>(ir.parameters.size());
                p.abstract_reg_slot = int_arg_slots[i];
                p.is_float_reg = false;
                p.is_this_ptr = (i == 0 && ir.is_method);
                p.type = p.is_this_ptr ? IRType::make_ptr("void", 64) : IRType::make_int(64, true);
                p.name = p.is_this_ptr ? "this" : ("arg" + std::to_string(i + 1));
                p.confidence = p.is_this_ptr ? 0.92 : 0.78;
                ir.parameters.push_back(std::move(p));
            } else if (fp_used) {
                IRParameter p;
                p.index = static_cast<uint32_t>(ir.parameters.size());
                p.abstract_reg_slot = ir_slot::kFpBase + i;
                p.is_float_reg = true;
                p.type = IRType::make_float(32);
                p.name = "farg" + std::to_string(i + 1);
                p.confidence = 0.82;
                ir.parameters.push_back(std::move(p));
            }
        }
    }

    // Finalize return type & stack variables
    ir.return_type = (writes_fp_ret || writes_int_ret) ? inferred_ret_type : IRType::make_void();
    for (auto& [off, sv] : stack_map) {
        if (!sv.is_saved_nonvolatile) {
            ir.stack_vars.push_back(std::move(sv));
        }
    }
    std::sort(ir.stack_vars.begin(), ir.stack_vars.end(),
              [](const IRStackVariable& a, const IRStackVariable& b) { return a.frame_offset < b.frame_offset; });

    const uint32_t total = ir.lifted_instruction_count + ir.unsupported_instruction_count;
    ir.overall_confidence = total > 0
        ? (static_cast<double>(ir.lifted_instruction_count) / static_cast<double>(total))
        : 0.0;

    return ir;
}

} // namespace archaeologist

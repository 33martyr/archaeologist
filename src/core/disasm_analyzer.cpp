#include "archaeologist/disasm_analyzer.hpp"
#include "archaeologist/demangler.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

namespace {

ZydisRegister canonical_gpr64(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_RAX: case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_AL: case ZYDIS_REGISTER_AH: return ZYDIS_REGISTER_RAX;
        case ZYDIS_REGISTER_RBX: case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_BL: case ZYDIS_REGISTER_BH: return ZYDIS_REGISTER_RBX;
        case ZYDIS_REGISTER_RCX: case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_CH: return ZYDIS_REGISTER_RCX;
        case ZYDIS_REGISTER_RDX: case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_DH: return ZYDIS_REGISTER_RDX;
        case ZYDIS_REGISTER_RSI: case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_SIL: return ZYDIS_REGISTER_RSI;
        case ZYDIS_REGISTER_RDI: case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_DIL: return ZYDIS_REGISTER_RDI;
        case ZYDIS_REGISTER_RBP: case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_BPL: return ZYDIS_REGISTER_RBP;
        case ZYDIS_REGISTER_RSP: case ZYDIS_REGISTER_ESP: case ZYDIS_REGISTER_SP: case ZYDIS_REGISTER_SPL: return ZYDIS_REGISTER_RSP;
        case ZYDIS_REGISTER_R8:  case ZYDIS_REGISTER_R8D:  case ZYDIS_REGISTER_R8W:  case ZYDIS_REGISTER_R8B:  return ZYDIS_REGISTER_R8;
        case ZYDIS_REGISTER_R9:  case ZYDIS_REGISTER_R9D:  case ZYDIS_REGISTER_R9W:  case ZYDIS_REGISTER_R9B:  return ZYDIS_REGISTER_R9;
        case ZYDIS_REGISTER_R10: case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R10B: return ZYDIS_REGISTER_R10;
        case ZYDIS_REGISTER_R11: case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11W: case ZYDIS_REGISTER_R11B: return ZYDIS_REGISTER_R11;
        case ZYDIS_REGISTER_R12: case ZYDIS_REGISTER_R12D: case ZYDIS_REGISTER_R12W: case ZYDIS_REGISTER_R12B: return ZYDIS_REGISTER_R12;
        case ZYDIS_REGISTER_R13: case ZYDIS_REGISTER_R13D: case ZYDIS_REGISTER_R13W: case ZYDIS_REGISTER_R13B: return ZYDIS_REGISTER_R13;
        case ZYDIS_REGISTER_R14: case ZYDIS_REGISTER_R14D: case ZYDIS_REGISTER_R14W: case ZYDIS_REGISTER_R14B: return ZYDIS_REGISTER_R14;
        case ZYDIS_REGISTER_R15: case ZYDIS_REGISTER_R15D: case ZYDIS_REGISTER_R15W: case ZYDIS_REGISTER_R15B: return ZYDIS_REGISTER_R15;
        default: return reg;
    }
}

bool is_sse_single_mnemonic(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_MOVSS:
        case ZYDIS_MNEMONIC_ADDSS:
        case ZYDIS_MNEMONIC_SUBSS:
        case ZYDIS_MNEMONIC_MULSS:
        case ZYDIS_MNEMONIC_DIVSS:
        case ZYDIS_MNEMONIC_MINSS:
        case ZYDIS_MNEMONIC_MAXSS:
        case ZYDIS_MNEMONIC_SQRTSS:
        case ZYDIS_MNEMONIC_COMISS:
        case ZYDIS_MNEMONIC_UCOMISS:
        case ZYDIS_MNEMONIC_CVTSS2SD:
        case ZYDIS_MNEMONIC_CVTTSS2SI:
        case ZYDIS_MNEMONIC_CVTSI2SS:
            return true;
        default:
            return false;
    }
}

bool is_sse_double_mnemonic(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_MOVSD:
        case ZYDIS_MNEMONIC_ADDSD:
        case ZYDIS_MNEMONIC_SUBSD:
        case ZYDIS_MNEMONIC_MULSD:
        case ZYDIS_MNEMONIC_DIVSD:
        case ZYDIS_MNEMONIC_MINSD:
        case ZYDIS_MNEMONIC_MAXSD:
        case ZYDIS_MNEMONIC_SQRTSD:
        case ZYDIS_MNEMONIC_COMISD:
        case ZYDIS_MNEMONIC_UCOMISD:
        case ZYDIS_MNEMONIC_CVTSD2SS:
        case ZYDIS_MNEMONIC_CVTTSD2SI:
        case ZYDIS_MNEMONIC_CVTSI2SD:
            return true;
        default:
            return false;
    }
}

uint32_t get_function_end_rva(const PEImage& pe, uint32_t start_rva, uint32_t default_span = 0x400) {
    auto it = pe.runtime_functions().find(start_rva);
    if (it != pe.runtime_functions().end() && it->second > start_rva) {
        return std::min(it->second, start_rva + 0x4000u);
    }
    const auto* sec = pe.section_for_rva(start_rva);
    if (!sec) return start_rva;
    return std::min(sec->virtual_address + sec->raw_size, start_rva + default_span);
}

void init_zydis_decoder(const PEImage& pe, ZydisDecoder& dec) {
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }
}

std::string gpr_type_for_reg_width(ZydisRegister reg, bool is_64bit) {
    switch (reg) {
        case ZYDIS_REGISTER_CL: case ZYDIS_REGISTER_DL: case ZYDIS_REGISTER_R8B: case ZYDIS_REGISTER_R9B: case ZYDIS_REGISTER_AL:
            return "bool";
        case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_R8W: case ZYDIS_REGISTER_R9W: case ZYDIS_REGISTER_AX:
            return "int16_t";
        case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R9D: case ZYDIS_REGISTER_EAX:
            return "int32_t";
        default:
            return is_64bit ? "uint64_t" : "uint32_t";
    }
}

struct FieldObservation {
    uint32_t offset = 0;
    uint32_t byte_size = 4;
    uint32_t reads = 0;
    uint32_t writes = 0;
    uint32_t nonzero_or_reg_writes = 0;
    double float_score = 0.0;
    double double_score = 0.0;
    double bool_score = 0.0;
    double signed_int_score = 0.0;
    double unsigned_int_score = 0.0;
    double pointer_score = 0.0;
    std::string pointed_class;
    std::set<std::string> seen_in;
};

// Inspects the first few instructions at `rva` for ILT jump stubs or multiple-inheritance adjustor thunks
void resolve_thunk(const PEImage& pe, const ZydisDecoder& dec, VirtualMethod& vm) {
    uint32_t cur = vm.raw_entry_rva;
    for (int hop = 0; hop < 3; ++hop) {
        const uint8_t* p = pe.ptr_at_rva(cur, 16);
        if (!p) break;

        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 16, &insn, ops))) break;

        // Direct unconditional JMP (e.g. ILT stub)
        if (insn.mnemonic == ZYDIS_MNEMONIC_JMP && insn.operand_count_visible >= 1 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            ZyanU64 abs_va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &abs_va))) {
                if (auto target = pe.va_to_rva(abs_va); target && pe.is_code_rva(*target)) {
                    cur = *target;
                    vm.target_rva = cur;
                    continue;
                }
            }
        }

        // Adjustor thunk: `sub rcx, imm` or `add rcx, -imm` followed by `jmp target`
        if ((insn.mnemonic == ZYDIS_MNEMONIC_SUB || insn.mnemonic == ZYDIS_MNEMONIC_ADD) &&
            insn.operand_count_visible >= 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            canonical_gpr64(ops[0].reg.value) == ZYDIS_REGISTER_RCX &&
            ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            int32_t adj = static_cast<int32_t>(ops[1].imm.value.s);
            if (insn.mnemonic == ZYDIS_MNEMONIC_ADD) adj = -adj;

            const uint32_t next_rva = cur + insn.length;
            const uint8_t* p2 = pe.ptr_at_rva(next_rva, 16);
            if (p2) {
                ZydisDecodedInstruction insn2{};
                ZydisDecodedOperand ops2[ZYDIS_MAX_OPERAND_COUNT]{};
                if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p2, 16, &insn2, ops2)) &&
                    insn2.mnemonic == ZYDIS_MNEMONIC_JMP &&
                    ops2[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 abs_va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn2, &ops2[0], pe.image_base() + next_rva, &abs_va))) {
                        if (auto target = pe.va_to_rva(abs_va); target && pe.is_code_rva(*target)) {
                            vm.is_adjustor_thunk = true;
                            vm.this_adjust_offset = adj;
                            cur = *target;
                            vm.target_rva = cur;
                            continue;
                        }
                    }
                }
            }
        }
        break;
    }
}

// Checks if a virtual method is a MSVC scalar/vector deleting destructor and extracts sized-delete `sizeof(T)`
std::optional<uint32_t> analyze_deleting_destructor(
    const PEImage& pe,
    const ZydisDecoder& dec,
    uint32_t func_rva,
    bool& out_is_deleting_dtor) {
    out_is_deleting_dtor = false;
    const uint32_t end_rva = get_function_end_rva(pe, func_rva, 0x180);
    uint32_t cur = func_rva;

    std::unordered_set<ZydisRegister> flags_aliases = { ZYDIS_REGISTER_RDX };
    std::optional<int64_t> flags_rsp_slot;
    bool saw_flag_bit0_test = false;
    std::optional<uint32_t> pending_edx_size;

    for (int steps = 0; steps < 96 && cur < end_rva; ++steps) {
        const size_t avail = std::min<size_t>(16, end_rva - cur);
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;

        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, avail, &insn, ops))) break;

        // Track stack frame adjustments for `/Od` debug home-space spills (`mov [rsp+10h], edx; sub rsp, 28h`)
        if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH && flags_rsp_slot.has_value()) {
            *flags_rsp_slot += static_cast<int64_t>(pe.pointer_size());
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB && insn.operand_count_visible >= 2 &&
                   ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   canonical_gpr64(ops[0].reg.value) == ZYDIS_REGISTER_RSP &&
                   ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && flags_rsp_slot.has_value()) {
            *flags_rsp_slot += static_cast<int64_t>(ops[1].imm.value.s);
        }

        // Track copies & `/Od` home-space spills/reloads of EDX (`mov ebx, edx`, `mov [rsp+10h], edx`, `mov eax, [rsp+38h]`)
        if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2) {
            if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
                const ZydisRegister src = canonical_gpr64(ops[1].reg.value);
                if (flags_aliases.contains(src)) {
                    flags_aliases.insert(dst);
                } else if (dst != ZYDIS_REGISTER_RDX) {
                    flags_aliases.erase(dst);
                }
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       canonical_gpr64(ops[0].mem.base) == ZYDIS_REGISTER_RSP &&
                       ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       flags_aliases.contains(canonical_gpr64(ops[1].reg.value))) {
                flags_rsp_slot = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       canonical_gpr64(ops[1].mem.base) == ZYDIS_REGISTER_RSP &&
                       ops[1].mem.index == ZYDIS_REGISTER_NONE) {
                const int64_t disp = ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0;
                const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
                if (flags_rsp_slot.has_value() && disp == *flags_rsp_slot) {
                    flags_aliases.insert(dst);
                } else {
                    flags_aliases.erase(dst);
                }
            }
        }

        // Detect `test dl/bl/dil, 1`, `and eax, 1` (/Od), or `test byte ptr [rsp+slot], 1` characteristic of scalar deleting dtor
        if ((insn.mnemonic == ZYDIS_MNEMONIC_TEST || insn.mnemonic == ZYDIS_MNEMONIC_AND) &&
            insn.operand_count_visible >= 2 &&
            ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            ops[1].imm.value.u == 1) {
            if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                flags_aliases.contains(canonical_gpr64(ops[0].reg.value))) {
                saw_flag_bit0_test = true;
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       canonical_gpr64(ops[0].mem.base) == ZYDIS_REGISTER_RSP &&
                       ops[0].mem.index == ZYDIS_REGISTER_NONE && flags_rsp_slot.has_value()) {
                const int64_t disp = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
                if (disp == *flags_rsp_slot) saw_flag_bit0_test = true;
            }
        }

        // Detect `mov edx, <sizeof>` (or `mov ecx, <sizeof>` on x86) after flag test
        if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
            const uint64_t imm = ops[1].imm.value.u;
            if (dst == ZYDIS_REGISTER_RDX && imm >= pe.pointer_size() && imm <= 0x100000u) {
                pending_edx_size = static_cast<uint32_t>(imm);
            }
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1) {
            uint32_t call_target_rva = 0;
            if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 abs_va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &abs_va))) {
                    call_target_rva = pe.va_to_rva(abs_va).value_or(0);
                }
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP) {
                ZyanU64 abs_va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &abs_va))) {
                    call_target_rva = pe.va_to_rva(abs_va).value_or(0);
                }
            }

            bool is_delete_call = false;
            if (call_target_rva != 0) {
                if (const auto* imp = pe.resolve_import_target(call_target_rva)) {
                    if (Demangler::is_any_operator_delete_symbol(imp->function_name) ||
                        imp->function_name == "free" || imp->function_name == "_free_base") {
                        is_delete_call = true;
                    }
                }
            }

            if (saw_flag_bit0_test && (is_delete_call || pending_edx_size.has_value())) {
                out_is_deleting_dtor = true;
                if (pending_edx_size.has_value()) {
                    return pending_edx_size;
                }
            }
            pending_edx_size.reset();
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
        cur += insn.length;
    }

    return std::nullopt;
}

void analyze_function_fields(
    const PEImage& pe,
    const ZydisDecoder& dec,
    uint32_t func_rva,
    int32_t initial_this_offset,
    const std::string& fn_label,
    const std::unordered_map<uint32_t, std::string>& primary_vt_to_class_name,
    std::map<uint32_t, FieldObservation>& out_obs) {
    const uint32_t end_rva = get_function_end_rva(pe, func_rva, 0x300);
    uint32_t cur = func_rva;

    // Map register -> current byte adjustment from complete object `this`
    std::unordered_map<ZydisRegister, int32_t> this_regs;
    this_regs[ZYDIS_REGISTER_RCX] = initial_this_offset;
    std::optional<int64_t> this_rsp_slot;
    int32_t this_rsp_suboff = initial_this_offset;

    // Track registers recently loaded from `[this + disp]` so if they are dereferenced we boost pointer confidence
    std::unordered_map<ZydisRegister, uint32_t> reg_loaded_from_field;
    std::unordered_map<ZydisRegister, uint32_t> reg_holds_rva;

    for (int steps = 0; steps < 220 && cur < end_rva; ++steps) {
        const size_t avail = std::min<size_t>(16, end_rva - cur);
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;

        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, avail, &insn, ops))) break;

        // Track RIP-relative LEA (`lea rax, [rip + vftable]`)
        if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible == 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP) {
            ZyanU64 abs_va = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pe.image_base() + cur, &abs_va))) {
                if (auto target_rva = pe.va_to_rva(abs_va)) {
                    reg_holds_rva[canonical_gpr64(ops[0].reg.value)] = *target_rva;
                }
            }
        }

        // Check memory operands first (before clobbering destination registers)
        for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
            const auto& op = ops[oi];
            if (op.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;

            const ZydisRegister base_reg = canonical_gpr64(op.mem.base);

            // Did we dereference a register previously loaded from `[this + field_off]`? -> That field is a pointer!
            auto loaded_it = reg_loaded_from_field.find(base_reg);
            if (loaded_it != reg_loaded_from_field.end()) {
                auto obs_it = out_obs.find(loaded_it->second);
                if (obs_it != out_obs.end()) {
                    obs_it->second.pointer_score += 4.5;
                }
            }

            auto this_it = this_regs.find(base_reg);
            if (this_it == this_regs.end()) continue;
            if (op.mem.index != ZYDIS_REGISTER_NONE) continue; // Skip indexed array calculations for scalar offset pass

            const int64_t raw_disp = op.mem.disp.has_displacement ? op.mem.disp.value : 0;
            const int64_t effective_off = raw_disp + this_it->second;
            if (effective_off < static_cast<int64_t>(pe.pointer_size()) || effective_off > 0x10000) continue;

            // Ignore `lea reg, [this + off]` subobject address calculation (not a memory read/write)
            if (insn.mnemonic == ZYDIS_MNEMONIC_LEA) continue;

            const uint32_t off_u32 = static_cast<uint32_t>(effective_off);
            uint32_t byte_sz = op.size / 8u;
            if (byte_sz == 0 || byte_sz > 16) continue;

            // Skip vptr writes (`mov [this+off], vtable_reg`) so secondary vptrs aren't mistaken for user fields
            if (oi == 0 && insn.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                auto vt_reg_it = reg_holds_rva.find(canonical_gpr64(ops[1].reg.value));
                if (vt_reg_it != reg_holds_rva.end() && primary_vt_to_class_name.contains(vt_reg_it->second)) {
                    continue;
                }
            }

            // Skip bulk 16-byte SIMD zeroing (`movups [this+off], xmm0`) if scalar accesses will refine individual fields
            if (byte_sz == 16 && (insn.mnemonic == ZYDIS_MNEMONIC_MOVUPS || insn.mnemonic == ZYDIS_MNEMONIC_MOVAPS)) {
                continue;
            }

            auto& obs = out_obs[off_u32];
            obs.offset = off_u32;
            if (obs.reads == 0 && obs.writes == 0) {
                obs.byte_size = byte_sz;
            } else if (byte_sz < obs.byte_size && byte_sz >= 1) {
                // Prefer finer-grained scalar access over wider bulk store
                obs.byte_size = byte_sz;
            }

            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)  ++obs.reads;
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
                ++obs.writes;
                const bool is_zero_imm_store =
                    (insn.mnemonic == ZYDIS_MNEMONIC_MOV && oi == 0 && insn.operand_count_visible >= 2 &&
                     ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.u == 0);
                if (!is_zero_imm_store) {
                    ++obs.nonzero_or_reg_writes;
                }
            }
            if (!obs.reads && !obs.writes) ++obs.reads;
            obs.seen_in.insert(fn_label);

            if (is_sse_single_mnemonic(insn.mnemonic) && byte_sz == 4) {
                obs.float_score += 5.0;
            } else if (is_sse_double_mnemonic(insn.mnemonic) && byte_sz == 8) {
                obs.double_score += 5.0;
            } else if (byte_sz == 1) {
                if (insn.mnemonic == ZYDIS_MNEMONIC_CMP && insn.operand_count_visible >= 2 &&
                    ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.u <= 1) {
                    obs.bool_score += 3.5;
                } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible >= 2 &&
                           ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.u <= 1) {
                    obs.bool_score += 3.0;
                } else {
                    obs.bool_score += 1.5;
                }
            } else if (byte_sz == 4) {
                // Check if storing IEEE-754 float bit pattern in constructor (e.g. 100.0f = 0x42C80000)
                if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && oi == 0 && insn.operand_count_visible == 2 &&
                    ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const uint32_t imm32 = static_cast<uint32_t>(ops[1].imm.value.u);
                    const uint32_t exp_bits = (imm32 >> 23) & 0xFFu;
                    if (imm32 != 0 && exp_bits >= 0x78u && exp_bits <= 0x8Cu && (imm32 & 0xFFFFu) == 0) {
                        obs.float_score += 2.2; // Strong float literal heuristic (e.g. 0.5f..8192.0f)
                    } else {
                        obs.signed_int_score += 1.5;
                    }
                } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOVSXD) {
                    obs.signed_int_score += 3.0;
                } else {
                    obs.signed_int_score += 2.0;
                }
            } else if (byte_sz == 8 && pe.is_64bit()) {
                obs.unsigned_int_score += 1.5;
            }

            // Record if loaded into a GPR (`mov rax, [this + off]`)
            if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && oi == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                byte_sz == pe.pointer_size()) {
                reg_loaded_from_field[canonical_gpr64(ops[0].reg.value)] = off_u32;
            }
        }

        // Track stack frame shifts for `/Od` debug home-space `this` spills (`mov [rsp+8], rcx; sub rsp, 28h`)
        if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH && this_rsp_slot.has_value()) {
            *this_rsp_slot += static_cast<int64_t>(pe.pointer_size());
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB && insn.operand_count_visible >= 2 &&
                   ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   canonical_gpr64(ops[0].reg.value) == ZYDIS_REGISTER_RSP &&
                   ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && this_rsp_slot.has_value()) {
            *this_rsp_slot += static_cast<int64_t>(ops[1].imm.value.s);
        }

        // Update register alias tracking (`mov rbx, rcx`, `/Od` stack home spill/reload)
        if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            canonical_gpr64(ops[0].mem.base) == ZYDIS_REGISTER_RSP &&
            ops[0].mem.index == ZYDIS_REGISTER_NONE &&
            ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const ZydisRegister src = canonical_gpr64(ops[1].reg.value);
            if (this_regs.contains(src)) {
                this_rsp_slot = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
                this_rsp_suboff = this_regs[src];
            }
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
            if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const ZydisRegister src = canonical_gpr64(ops[1].reg.value);
                if (this_regs.contains(src)) {
                    this_regs[dst] = this_regs[src];
                } else {
                    this_regs.erase(dst);
                }
                if (reg_loaded_from_field.contains(src) && dst == ZYDIS_REGISTER_RCX) {
                    // Passed loaded field as `this` (RCX) to a member call -> object pointer!
                    out_obs[reg_loaded_from_field[src]].pointer_score += 3.5;
                }
            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       canonical_gpr64(ops[1].mem.base) == ZYDIS_REGISTER_RSP &&
                       ops[1].mem.index == ZYDIS_REGISTER_NONE &&
                       this_rsp_slot.has_value() &&
                       (ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0) == *this_rsp_slot) {
                this_regs[dst] = this_rsp_suboff;
                reg_loaded_from_field.erase(dst);
            } else if (ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY) {
                this_regs.erase(dst);
                reg_loaded_from_field.erase(dst);
            } else {
                this_regs.erase(dst);
            }
        } else if (insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
            const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
            this_regs.erase(dst);
            reg_loaded_from_field.erase(dst);
            if (insn.mnemonic != ZYDIS_MNEMONIC_LEA) {
                reg_holds_rva.erase(dst);
            }
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
            // Volatile Win64 registers are clobbered across calls
            this_regs.erase(ZYDIS_REGISTER_RAX);
            this_regs.erase(ZYDIS_REGISTER_RCX);
            this_regs.erase(ZYDIS_REGISTER_RDX);
            this_regs.erase(ZYDIS_REGISTER_R8);
            this_regs.erase(ZYDIS_REGISTER_R9);
            reg_loaded_from_field.clear();
            reg_holds_rva.clear();
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
        cur += insn.length;
    }
}

void infer_win64_signature(const PEImage& pe, const ZydisDecoder& dec, VirtualMethod& vm) {
    if (vm.is_pure_virtual || vm.target_rva == 0) return;
    if ((vm.sources & (Evidence_PEExport | Evidence_PDB | Evidence_IDA)) != 0) return;
    if (vm.is_destructor || vm.is_deleting_destructor) {
        vm.return_type = "";
        vm.params.clear();
        return;
    }

    const uint32_t end_rva = get_function_end_rva(pe, vm.target_rva, 0x180);
    uint32_t cur = vm.target_rva;

    std::unordered_set<ZydisRegister> written_regs;
    std::string slot_type[4]; // 1: RDX/XMM1, 2: R8/XMM2, 3: R9/XMM3
    bool slot_used[4]{false, false, false, false};

    std::string last_ret_type = "void";
    int insns_since_ret_write = 999;

    for (int steps = 0; steps < 64 && cur < end_rva; ++steps) {
        const size_t avail = std::min<size_t>(16, end_rva - cur);
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;

        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, avail, &insn, ops))) break;

        ++insns_since_ret_write;

        // Detect `xor reg, reg` zeroing idiom (writes without genuinely reading)
        const bool is_zero_idiom =
            (insn.mnemonic == ZYDIS_MNEMONIC_XOR || insn.mnemonic == ZYDIS_MNEMONIC_XORPS || insn.mnemonic == ZYDIS_MNEMONIC_PXOR) &&
            insn.operand_count_visible >= 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            ops[0].reg.value == ops[1].reg.value;

        if (!is_zero_idiom && steps < 24) {
            for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
                const auto& op = ops[oi];
                auto check_reg_read = [&](ZydisRegister r) {
                    const ZydisRegister canon = canonical_gpr64(r);
                    if (written_regs.contains(canon)) return;
                    if (canon == ZYDIS_REGISTER_RDX && !slot_used[1]) {
                        slot_used[1] = true;
                        slot_type[1] = gpr_type_for_reg_width(r, pe.is_64bit());
                    } else if (canon == ZYDIS_REGISTER_R8 && !slot_used[2]) {
                        slot_used[2] = true;
                        slot_type[2] = gpr_type_for_reg_width(r, pe.is_64bit());
                    } else if (canon == ZYDIS_REGISTER_R9 && !slot_used[3]) {
                        slot_used[3] = true;
                        slot_type[3] = gpr_type_for_reg_width(r, pe.is_64bit());
                    } else if (r == ZYDIS_REGISTER_XMM1 && !slot_used[1]) {
                        slot_used[1] = true;
                        slot_type[1] = is_sse_double_mnemonic(insn.mnemonic) ? "double" : "float";
                    } else if (r == ZYDIS_REGISTER_XMM2 && !slot_used[2]) {
                        slot_used[2] = true;
                        slot_type[2] = is_sse_double_mnemonic(insn.mnemonic) ? "double" : "float";
                    } else if (r == ZYDIS_REGISTER_XMM3 && !slot_used[3]) {
                        slot_used[3] = true;
                        slot_type[3] = is_sse_double_mnemonic(insn.mnemonic) ? "double" : "float";
                    }
                };

                if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) {
                    // Saving volatile argument register to stack home space (`mov [rsp+10h], rdx`) in debug/non-opt code
                    // or copying to callee-saved reg counts as parameter consumption
                    check_reg_read(op.reg.value);
                } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    if (op.mem.base != ZYDIS_REGISTER_NONE) check_reg_read(op.mem.base);
                    if (op.mem.index != ZYDIS_REGISTER_NONE) check_reg_read(op.mem.index);
                }
            }
        }

        // Track register writes
        for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
            const auto& op = ops[oi];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                const ZydisRegister r = op.reg.value;
                const ZydisRegister canon = canonical_gpr64(r);
                written_regs.insert(canon);

                if (canon == ZYDIS_REGISTER_RAX) {
                    if (r == ZYDIS_REGISTER_AL || insn.mnemonic == ZYDIS_MNEMONIC_SETZ || insn.mnemonic == ZYDIS_MNEMONIC_SETNZ) {
                        last_ret_type = "bool";
                    } else if (r == ZYDIS_REGISTER_EAX) {
                        last_ret_type = is_zero_idiom ? "int32_t" : "int32_t";
                    } else {
                        last_ret_type = "uint64_t";
                    }
                    insns_since_ret_write = 0;
                } else if (r == ZYDIS_REGISTER_XMM0) {
                    last_ret_type = is_sse_double_mnemonic(insn.mnemonic) ? "double" : "float";
                    insns_since_ret_write = 0;
                }
            }
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
            // A call clobbers volatile arg registers, so stop entry-arg liveness after first call
            written_regs.insert(ZYDIS_REGISTER_RDX);
            written_regs.insert(ZYDIS_REGISTER_R8);
            written_regs.insert(ZYDIS_REGISTER_R9);
            written_regs.insert(ZYDIS_REGISTER_XMM1);
            written_regs.insert(ZYDIS_REGISTER_XMM2);
            written_regs.insert(ZYDIS_REGISTER_XMM3);
            insns_since_ret_write = 999; // Reset unless call result itself is immediately returned
        }

        if (insn.mnemonic == ZYDIS_MNEMONIC_RET) {
            if (insns_since_ret_write <= 6) {
                vm.return_type = last_ret_type;
            } else {
                vm.return_type = "void";
            }
            break;
        }
        if (insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
        cur += insn.length;
    }

    int max_slot = 0;
    for (int s = 3; s >= 1; --s) {
        if (slot_used[s]) {
            max_slot = s;
            break;
        }
    }
    vm.params.clear();
    for (int s = 1; s <= max_slot; ++s) {
        std::string t = slot_used[s] ? slot_type[s] : "uint64_t";
        vm.params.push_back(InferredParam{t, "arg" + std::to_string(s)});
    }
    vm.sources |= Evidence_Disassembly;
    vm.confidence = std::max(vm.confidence, 0.72);
}

} // namespace

void DisasmAnalyzer::analyze(const PEImage& pe, AnalysisSession& session) {
    auto& model = session.model;
    ZydisDecoder dec{};
    init_zydis_decoder(pe, dec);

    // Map primary vtable RVAs -> class key & display name
    std::unordered_map<uint32_t, std::string> vt_rva_to_class_key;
    std::unordered_map<uint32_t, std::string> vt_rva_to_class_name;
    std::unordered_set<uint32_t> all_vtable_fn_rvas;

    for (auto& vt : model.vtables) {
        if (vt.rva != 0) {
            vt_rva_to_class_key[vt.rva] = vt.owner_class_key;
            if (const auto* c = model.find_class(vt.owner_class_key)) {
                vt_rva_to_class_name[vt.rva] = c->full_demangled_name;
            }
        }
        for (auto& vm : vt.methods) {
            if (vm.raw_entry_rva != 0 && !vm.is_pure_virtual) {
                const uint32_t old_target = vm.target_rva;
                resolve_thunk(pe, dec, vm);
                if (vm.target_rva != old_target && (vm.sources & Evidence_PEExport) == 0 &&
                    vm.inferred_name.starts_with("Function_")) {
                    vm.inferred_name = "Function_" + format_rva_hex(vm.target_rva);
                }
                all_vtable_fn_rvas.insert(vm.raw_entry_rva);
                all_vtable_fn_rvas.insert(vm.target_rva);
            }
        }
    }

    // Re-evaluate inherited unmodified slots now that thunks are resolved
    for (auto& cls : model.classes) {
        if (cls.vtable_indices.empty()) continue;
        VTableInfo& primary_vt = model.vtables[cls.vtable_indices.front()];
        if (primary_vt.subobject_offset != 0 || primary_vt.rva == 0) continue;

        const ReconstructedClass* primary_base = nullptr;
        for (const auto& b : cls.base_classes) {
            if (b.is_direct && !b.is_virtual && b.offset == 0) {
                primary_base = model.find_class(b.class_key);
                break;
            }
        }
        if (!primary_base || primary_base->vtable_indices.empty()) continue;
        const VTableInfo& base_vt = model.vtables[primary_base->vtable_indices.front()];
        if (base_vt.subobject_offset != 0 || base_vt.rva == 0) continue;

        const size_t common = std::min(primary_vt.methods.size(), base_vt.methods.size());
        for (size_t s = 0; s < common; ++s) {
            if (primary_vt.methods[s].target_rva == base_vt.methods[s].target_rva &&
                primary_vt.methods[s].target_rva != 0) {
                primary_vt.methods[s].is_inherited_unmodified = true;
            }
        }
    }

    // Detect `/OPT:ICF` (Identical COMDAT Folding) where unrelated root hierarchies share an identical virtual body RVA
    std::unordered_map<uint32_t, std::set<std::string>> rva_root_families;
    auto root_family_of = [&](const ReconstructedClass& c) -> std::string {
        std::string root = c.key;
        for (const auto& b : c.base_classes) {
            if (b.offset == 0 && !b.is_virtual) root = b.class_key;
        }
        return root;
    };
    for (const auto& cls : model.classes) {
        const std::string fam = root_family_of(cls);
        for (size_t vti : cls.vtable_indices) {
            for (const auto& vm : model.vtables[vti].methods) {
                if (!vm.is_inherited_unmodified && !vm.is_pure_virtual && vm.target_rva != 0) {
                    rva_root_families[vm.target_rva].insert(fam);
                }
            }
        }
    }
    for (auto& vt : model.vtables) {
        for (auto& vm : vt.methods) {
            if (vm.target_rva != 0 && rva_root_families[vm.target_rva].size() > 1) {
                vm.is_icf_shared = true;
            }
        }
    }

    // Pass 1: Detect scalar/vector deleting destructors inside vtables & extract exact C++14 sized-delete `sizeof(T)`
    uint32_t sized_delete_hits = 0;
    for (auto& cls : model.classes) {
        for (size_t vti : cls.vtable_indices) {
            auto& vt = model.vtables[vti];
            for (auto& vm : vt.methods) {
                if (vm.is_inherited_unmodified || vm.is_pure_virtual || vm.target_rva == 0) continue;
                bool is_del_dtor = false;
                auto sz = analyze_deleting_destructor(pe, dec, vm.target_rva, is_del_dtor);
                if (is_del_dtor) {
                    vm.is_deleting_destructor = true;
                    vm.is_destructor = true;
                    vm.inferred_name = "~" + cls.short_name;
                    vm.return_type = "";
                    vm.params.clear();
                    vm.confidence = 0.94;
                    vm.sources |= Evidence_Disassembly;

                    if (vt.subobject_offset == 0 && sz.has_value() && *sz > cls.inferred_size) {
                        cls.inferred_size = *sz;
                        cls.size_confidence = 0.95;
                        cls.sources |= Evidence_SizedDelete;
                        cls.size_source_note = "Sized operator delete in virtual destructor (" + format_rva_hex(vm.target_rva) + ")";
                        ++sized_delete_hits;
                    }
                }
            }
        }
    }

    // Pass 2: Scan `.pdata` functions, exports, AND direct `CALL rel32` targets (leaf functions!)
    // for constructors/destructors writing `[this] = vtable` and `operator new(size)` -> `ctor` sequences.
    auto unwrap_ilt_jmp = [&](uint32_t rva) -> uint32_t {
        uint32_t cur = rva;
        for (int hop = 0; hop < 3; ++hop) {
            const uint8_t* p = pe.ptr_at_rva(cur, 5);
            if (!p) break;
            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, 16, &insn, ops))) break;
            if (insn.mnemonic == ZYDIS_MNEMONIC_JMP && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                    if (auto t = pe.va_to_rva(va); t && pe.is_code_rva(*t)) {
                        cur = *t;
                        continue;
                    }
                }
            }
            break;
        }
        return cur;
    };

    std::map<uint32_t, uint32_t> func_map;
    for (const auto& [b, e] : pe.runtime_functions()) {
        if (pe.is_code_rva(b) && e > b) func_map[b] = e;
    }
    for (const auto& exp : pe.exports()) {
        if (pe.is_code_rva(exp.rva)) {
            const uint32_t real_rva = unwrap_ilt_jmp(exp.rva);
            if (!func_map.contains(real_rva)) func_map[real_rva] = get_function_end_rva(pe, real_rva, 0x200);
        }
    }

    // Harvest direct CALL targets so Win64 leaf constructors (which lack .pdata entries!) are discovered!
    std::vector<uint32_t> leaf_candidates;
    for (const auto& [b, e] : func_map) {
        uint32_t cur = b;
        const uint32_t lim = std::min(e, b + 0x400u);
        for (int s = 0; s < 140 && cur < lim; ++s) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;
            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, lim - cur), &insn, ops))) break;
            if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                    if (auto t = pe.va_to_rva(va); t && pe.is_code_rva(*t)) {
                        leaf_candidates.push_back(unwrap_ilt_jmp(*t));
                    }
                }
            }
            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }
    }
    for (uint32_t lc : leaf_candidates) {
        if (!func_map.contains(lc)) {
            func_map[lc] = get_function_end_rva(pe, lc, 0x100);
        }
    }
    for (auto it = func_map.begin(); it != func_map.end(); ++it) {
        auto nxt = std::next(it);
        if (nxt != func_map.end() && it->second > nxt->first) {
            it->second = nxt->first;
        }
    }

    std::vector<std::pair<uint32_t, uint32_t>> funcs_to_scan(func_map.begin(), func_map.end());

    std::unordered_map<uint32_t, std::string> ctor_rva_to_class_key;
    // Records inlined construction sites `(caller_rva, vptr_store_rva, base_reg)` per class key under /O2 & /LTCG!
    struct InlinedCtorWindow {
        uint32_t next_insn_rva = 0;
        uint32_t func_end_rva = 0;
        ZydisRegister obj_reg = ZYDIS_REGISTER_NONE;
        std::unordered_map<ZydisRegister, uint32_t> init_reg_vt_rva;
        std::unordered_set<ZydisRegister> init_rdata_regs;
    };
    std::unordered_map<std::string, std::vector<InlinedCtorWindow>> inlined_ctor_windows;
    uint32_t discovered_ctors = 0;

    for (const auto& [fn_begin, fn_end] : funcs_to_scan) {
        if (all_vtable_fn_rvas.contains(fn_begin)) continue; // Already in a vtable
        uint32_t cur = fn_begin;
        const uint32_t limit = std::min(fn_end, fn_begin + 0x450u);

        std::unordered_set<ZydisRegister> this_aliases = { ZYDIS_REGISTER_RCX };
        std::optional<int64_t> this_rsp_slot;
        std::unordered_map<ZydisRegister, uint32_t> alloc_reg_sizes; // reg -> operator new(size)
        std::unordered_map<ZydisRegister, std::pair<std::string, uint32_t>> alloc_reg_final_class; // reg -> (last_ckey, rva)
        std::optional<uint32_t> pending_ecx_size;
        std::unordered_map<ZydisRegister, uint32_t> reg_vt_rva;
        std::unordered_set<ZydisRegister> reg_rdata_ptr;
        std::vector<std::string> primary_vts_written_to_this0;

        auto commit_inlined_alloc = [&](ZydisRegister r) {
            auto fit = alloc_reg_final_class.find(r);
            auto sit = alloc_reg_sizes.find(r);
            if (fit != alloc_reg_final_class.end() && sit != alloc_reg_sizes.end() && sit->second > 0) {
                if (auto* cls = model.find_class(fit->second.first)) {
                    if (cls->size_confidence < 0.90) {
                        cls->inferred_size = sit->second;
                        cls->size_confidence = 0.90;
                        cls->sources |= Evidence_OperatorNew;
                        cls->size_source_note = "Inlined operator new(" + std::to_string(sit->second) +
                                                ") + final vptr store @ " + format_rva_hex(fit->second.second);
                    }
                }
            }
            alloc_reg_final_class.erase(r);
            alloc_reg_sizes.erase(r);
        };

        for (int steps = 0; steps < 150 && cur < limit; ++steps) {
            const size_t avail = std::min<size_t>(16, limit - cur);
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;

            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, avail, &insn, ops))) break;

            if (insn.mnemonic == ZYDIS_MNEMONIC_PUSH && this_rsp_slot.has_value()) {
                *this_rsp_slot += static_cast<int64_t>(pe.pointer_size());
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB && insn.operand_count_visible >= 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       canonical_gpr64(ops[0].reg.value) == ZYDIS_REGISTER_RSP &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && this_rsp_slot.has_value()) {
                *this_rsp_slot += static_cast<int64_t>(ops[1].imm.value.s);
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                canonical_gpr64(ops[0].mem.base) == ZYDIS_REGISTER_RSP &&
                ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                this_aliases.contains(canonical_gpr64(ops[1].reg.value))) {
                this_rsp_slot = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
                if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && dst == ZYDIS_REGISTER_RCX) {
                    commit_inlined_alloc(dst);
                    const uint64_t imm = ops[1].imm.value.u;
                    if (imm >= pe.pointer_size() && imm <= 0x100000u) {
                        pending_ecx_size = static_cast<uint32_t>(imm);
                    }
                    this_aliases.erase(dst);
                    reg_vt_rva.erase(dst);
                    reg_rdata_ptr.erase(dst);
                } else if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const ZydisRegister src = canonical_gpr64(ops[1].reg.value);
                    if (dst != src) commit_inlined_alloc(dst);
                    if (this_aliases.contains(src)) this_aliases.insert(dst); else this_aliases.erase(dst);
                    if (alloc_reg_sizes.contains(src)) alloc_reg_sizes[dst] = alloc_reg_sizes[src];
                    if (alloc_reg_final_class.contains(src)) alloc_reg_final_class[dst] = alloc_reg_final_class[src];
                    if (reg_vt_rva.contains(src)) reg_vt_rva[dst] = reg_vt_rva[src]; else reg_vt_rva.erase(dst);
                    if (reg_rdata_ptr.contains(src)) reg_rdata_ptr.insert(dst); else reg_rdata_ptr.erase(dst);
                } else if (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                           canonical_gpr64(ops[1].mem.base) == ZYDIS_REGISTER_RSP &&
                           ops[1].mem.index == ZYDIS_REGISTER_NONE &&
                           this_rsp_slot.has_value() &&
                           (ops[1].mem.disp.has_displacement ? ops[1].mem.disp.value : 0) == *this_rsp_slot) {
                    commit_inlined_alloc(dst);
                    this_aliases.insert(dst);
                    reg_vt_rva.erase(dst);
                    reg_rdata_ptr.erase(dst);
                } else {
                    this_aliases.erase(dst);
                    reg_vt_rva.erase(dst);
                    reg_rdata_ptr.erase(dst);
                    commit_inlined_alloc(dst);
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP) {
                const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
                this_aliases.erase(dst);
                commit_inlined_alloc(dst);
                reg_vt_rva.erase(dst);
                reg_rdata_ptr.erase(dst);
                ZyanU64 abs_va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pe.image_base() + cur, &abs_va))) {
                    if (auto rva = pe.va_to_rva(abs_va)) {
                        if (vt_rva_to_class_key.contains(*rva)) {
                            reg_vt_rva[dst] = *rva;
                            reg_rdata_ptr.insert(dst);
                        } else if (pe.is_rdata_or_data_rva(*rva)) {
                            reg_rdata_ptr.insert(dst);
                        }
                    }
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                       ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const int64_t disp = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
                const ZydisRegister mem_base = canonical_gpr64(ops[0].mem.base);
                auto it = reg_vt_rva.find(canonical_gpr64(ops[1].reg.value));
                if (it != reg_vt_rva.end() && disp == 0 && ops[0].mem.index == ZYDIS_REGISTER_NONE) {
                    const std::string& ckey = vt_rva_to_class_key[it->second];
                    bool is_primary_vt = false;
                    for (const auto& vt : model.vtables) {
                        if (vt.rva == it->second && vt.subobject_offset == 0) {
                            is_primary_vt = true;
                            break;
                        }
                    }
                    if (is_primary_vt) {
                        if (this_aliases.contains(mem_base)) {
                            primary_vts_written_to_this0.push_back(ckey);
                        } else {
                            // Inlined constructor writing `[alloc_reg + 0] = vftable` inside a caller!
                            // Overwriting `alloc_reg_final_class[mem_base]` ensures only the MOST-DERIVED vtable
                            // written to that heap block receives the `operator new(size)`!
                            inlined_ctor_windows[ckey].push_back(
                                InlinedCtorWindow{cur + insn.length, limit, mem_base, reg_vt_rva, reg_rdata_ptr});
                            if (alloc_reg_sizes.contains(mem_base)) {
                                alloc_reg_final_class[mem_base] = {ckey, cur};
                            }
                        }
                    }
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                this_aliases.erase(ZYDIS_REGISTER_RAX);
                this_aliases.erase(ZYDIS_REGISTER_RCX);
                this_aliases.erase(ZYDIS_REGISTER_RDX);
                this_aliases.erase(ZYDIS_REGISTER_R8);
                this_aliases.erase(ZYDIS_REGISTER_R9);
                commit_inlined_alloc(ZYDIS_REGISTER_RCX);
                commit_inlined_alloc(ZYDIS_REGISTER_RDX);
                commit_inlined_alloc(ZYDIS_REGISTER_R8);
                commit_inlined_alloc(ZYDIS_REGISTER_R9);
                commit_inlined_alloc(ZYDIS_REGISTER_RAX);
                reg_vt_rva.clear();
                reg_rdata_ptr.clear();
                if (pending_ecx_size.has_value()) {
                    alloc_reg_sizes[ZYDIS_REGISTER_RAX] = *pending_ecx_size;
                    pending_ecx_size.reset();
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }
        // Commit any callee-saved registers holding inlined allocations at function exit
        std::vector<ZydisRegister> rem_regs;
        for (const auto& [r, _] : alloc_reg_final_class) rem_regs.push_back(r);
        for (ZydisRegister r : rem_regs) commit_inlined_alloc(r);

        if (!primary_vts_written_to_this0.empty()) {
            const std::string& first_cls = primary_vts_written_to_this0.front();
            const std::string& last_cls = primary_vts_written_to_this0.back();

            bool is_dtor_order = false;
            if (first_cls != last_cls) {
                if (const auto* fc = model.find_class(first_cls)) {
                    for (const auto& b : fc->base_classes) {
                        if (b.class_key == last_cls) {
                            is_dtor_order = true;
                            break;
                        }
                    }
                }
            }

            auto exp_it = pe.exports_by_rva().find(fn_begin);
            if (exp_it != pe.exports_by_rva().end() && exp_it->second.starts_with("??1")) {
                is_dtor_order = true;
            }

            const std::string& owner_key = is_dtor_order ? first_cls : last_cls;
            if (ReconstructedClass* owner = model.find_class(owner_key)) {
                DiscoveredFunction df;
                df.rva = fn_begin;
                df.size_bytes = fn_end - fn_begin;
                df.kind = is_dtor_order ? "Destructor" : "Constructor";
                df.name = is_dtor_order ? ("~" + owner->short_name) : owner->short_name;
                owner->special_functions.push_back(std::move(df));
                if (!is_dtor_order) {
                    ctor_rva_to_class_key[fn_begin] = owner_key;
                    ++discovered_ctors;
                }
            }
        }
    }

    // Scan for `mov ecx, <size>; call alloc; ... call ctor` to infer sizes for out-of-line constructors
    for (const auto& [fn_begin, fn_end] : funcs_to_scan) {
        uint32_t cur = fn_begin;
        const uint32_t limit = std::min(fn_end, fn_begin + 0x400u);
        std::optional<uint32_t> last_ecx_imm;
        std::optional<uint32_t> recent_alloc_size;
        int since_alloc = 999;

        for (int steps = 0; steps < 140 && cur < limit; ++steps) {
            const size_t avail = std::min<size_t>(16, limit - cur);
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;

            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, avail, &insn, ops))) break;

            ++since_alloc;

            if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                canonical_gpr64(ops[0].reg.value) == ZYDIS_REGISTER_RCX &&
                ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const uint64_t imm = ops[1].imm.value.u;
                if (imm >= pe.pointer_size() && imm <= 0x100000u) {
                    last_ecx_imm = static_cast<uint32_t>(imm);
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 abs_va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &abs_va))) {
                    if (auto raw_target = pe.va_to_rva(abs_va)) {
                        const uint32_t target = unwrap_ilt_jmp(*raw_target);
                        auto ctor_it = ctor_rva_to_class_key.find(target);
                        if (ctor_it != ctor_rva_to_class_key.end() && recent_alloc_size.has_value() && since_alloc <= 10) {
                            if (auto* cls = model.find_class(ctor_it->second)) {
                                if (cls->size_confidence < 0.90) {
                                    cls->inferred_size = *recent_alloc_size;
                                    cls->size_confidence = 0.90;
                                    cls->sources |= Evidence_OperatorNew;
                                    cls->size_source_note = "operator new(" + std::to_string(*recent_alloc_size) + ") before ctor";
                                }
                            }
                            recent_alloc_size.reset();
                        } else if (last_ecx_imm.has_value()) {
                            recent_alloc_size = last_ecx_imm;
                            since_alloc = 0;
                        }
                    }
                }
                last_ecx_imm.reset();
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }
    }

    // Pass 3: Sort class processing in topological order (base classes before derived classes)
    std::vector<size_t> topo_order;
    topo_order.reserve(model.classes.size());
    std::unordered_set<std::string> visited_topo;
    auto visit_topo = [&](auto& self, size_t idx) -> void {
        const std::string key = model.classes[idx].key;
        if (visited_topo.contains(key)) return;
        visited_topo.insert(key);
        for (const auto& b : model.classes[idx].base_classes) {
            auto bit = model.class_index_by_key.find(b.class_key);
            if (bit != model.class_index_by_key.end()) {
                self(self, bit->second);
            }
        }
        topo_order.push_back(idx);
    };
    for (size_t i = 0; i < model.classes.size(); ++i) {
        visit_topo(visit_topo, i);
    }

    // Pass 4: Infer member fields & signatures per class in topological order
    uint32_t total_fields = 0;
    for (size_t cidx : topo_order) {
        auto& cls = model.classes[cidx];

        // Compute minimum own-field offset from direct base layouts + secondary vtable/vbtable pointers
        uint32_t own_min_offset = cls.vtable_indices.empty() ? 0u : pe.pointer_size();
        std::unordered_set<uint32_t> reserved_abi_offsets;
        if (!cls.vtable_indices.empty()) {
            reserved_abi_offsets.insert(0);
        }
        for (size_t vti : cls.vtable_indices) {
            reserved_abi_offsets.insert(model.vtables[vti].subobject_offset);
        }

        for (const auto& b : cls.base_classes) {
            if (b.offset >= 0) {
                reserved_abi_offsets.insert(static_cast<uint32_t>(b.offset));
                if (const auto* bcls = model.find_class(b.class_key)) {
                    if (!b.is_virtual && bcls->inferred_size > 0) {
                        own_min_offset = std::max(own_min_offset, static_cast<uint32_t>(b.offset) + bcls->inferred_size);
                    } else if (!bcls->vtable_indices.empty()) {
                        own_min_offset = std::max(own_min_offset, static_cast<uint32_t>(b.offset) + pe.pointer_size());
                    }
                }
            }
            if (b.vbtable_ptr_offset >= 0) {
                reserved_abi_offsets.insert(static_cast<uint32_t>(b.vbtable_ptr_offset));
                own_min_offset = std::max(own_min_offset, static_cast<uint32_t>(b.vbtable_ptr_offset) + pe.pointer_size());
            }
        }

        std::map<uint32_t, FieldObservation> raw_obs;

        // Analyze constructors & destructors of this class
        for (const auto& sf : cls.special_functions) {
            analyze_function_fields(pe, dec, sf.rva, 0, sf.kind, vt_rva_to_class_name, raw_obs);
        }

        // Also harvest immediate field initializations following inlined `[alloc_reg + 0] = vftable` sites (/O2 & /LTCG)
        auto inl_it = inlined_ctor_windows.find(cls.key);
        if (inl_it != inlined_ctor_windows.end()) {
            for (const auto& win : inl_it->second) {
                uint32_t cur = win.next_insn_rva;
                const ZydisRegister tracked_reg = win.obj_reg;
                std::unordered_map<ZydisRegister, uint32_t> local_vt_rva = win.init_reg_vt_rva;
                std::unordered_set<ZydisRegister> local_rdata_regs = win.init_rdata_regs;

                for (int s = 0; s < 24 && cur < win.func_end_rva; ++s) {
                    const uint8_t* p = pe.ptr_at_rva(cur, 1);
                    if (!p) break;
                    ZydisDecodedInstruction insn{};
                    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
                    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, win.func_end_rva - cur), &insn, ops))) break;

                    // Track RIP-relative LEA of vtables / vbtable metadata inside the window
                    if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible == 2 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP) {
                        const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
                        if (dst == tracked_reg) break;
                        local_vt_rva.erase(dst);
                        local_rdata_regs.erase(dst);
                        ZyanU64 abs_va = 0;
                        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pe.image_base() + cur, &abs_va))) {
                            if (auto rva = pe.va_to_rva(abs_va)) {
                                if (vt_rva_to_class_key.contains(*rva)) {
                                    local_vt_rva[dst] = *rva;
                                    local_rdata_regs.insert(dst);
                                } else if (pe.is_rdata_or_data_rva(*rva)) {
                                    local_rdata_regs.insert(dst);
                                }
                            }
                        }
                        cur += insn.length;
                        continue;
                    }

                    // If `tracked_reg` itself is overwritten, stop immediately!
                    if (insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                        const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
                        if (dst == tracked_reg) break;
                        if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                            ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            const ZydisRegister src = canonical_gpr64(ops[1].reg.value);
                            if (local_vt_rva.contains(src)) local_vt_rva[dst] = local_vt_rva[src];
                            else local_vt_rva.erase(dst);
                            if (local_rdata_regs.contains(src)) local_rdata_regs.insert(dst);
                            else local_rdata_regs.erase(dst);
                        } else {
                            local_vt_rva.erase(dst);
                            local_rdata_regs.erase(dst);
                        }
                    }

                    // Stop window if another vtable overwrites `[tracked_reg + 0]` (derived class taking over after inlined base ctor!)
                    if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        canonical_gpr64(ops[0].mem.base) == tracked_reg &&
                        (!ops[0].mem.disp.has_displacement || ops[0].mem.disp.value == 0)) {
                        break;
                    }

                    if (insn.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        canonical_gpr64(ops[0].mem.base) == tracked_reg &&
                        ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                        insn.mnemonic != ZYDIS_MNEMONIC_LEA) {
                        const int64_t disp = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;

                        // Check if storing a vtable or `.rdata` vbtable pointer into `[tracked_reg + disp]`!
                        if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            const ZydisRegister src_r = canonical_gpr64(ops[1].reg.value);
                            auto vtit = local_vt_rva.find(src_r);
                            if (vtit != local_vt_rva.end()) {
                                const std::string& vt_owner = vt_rva_to_class_key[vtit->second];
                                if (vt_owner != cls.key) {
                                    // Another base/derived subobject constructor has started at `[tracked_reg + disp]`!
                                    break;
                                }
                                // Own secondary/virtual-base vftable store — not a data field!
                                cur += insn.length;
                                continue;
                            }
                            if (local_rdata_regs.contains(src_r)) {
                                // `.rdata` pointer store (e.g. `vbtable` installation) — skip so vbptr isn't treated as data!
                                cur += insn.length;
                                continue;
                            }
                        }

                        const uint32_t bsz = ops[0].size / 8u;
                        if (disp >= static_cast<int64_t>(pe.pointer_size()) && disp <= 0x4000 && bsz >= 1 && bsz <= 8) {
                            auto& obs = raw_obs[static_cast<uint32_t>(disp)];
                            obs.offset = static_cast<uint32_t>(disp);
                            if (obs.reads == 0 && obs.writes == 0) obs.byte_size = bsz;
                            else if (bsz < obs.byte_size) obs.byte_size = bsz;
                            ++obs.writes;
                            obs.seen_in.insert("Constructor");
                            if (is_sse_single_mnemonic(insn.mnemonic) && bsz == 4) {
                                obs.float_score += 5.0;
                                ++obs.nonzero_or_reg_writes;
                            } else if (is_sse_double_mnemonic(insn.mnemonic) && bsz == 8) {
                                obs.double_score += 5.0;
                                ++obs.nonzero_or_reg_writes;
                            } else if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                                const uint64_t uimm = ops[1].imm.value.u;
                                if (uimm != 0) ++obs.nonzero_or_reg_writes;
                                if (bsz == 4) {
                                    const uint32_t imm32 = static_cast<uint32_t>(uimm);
                                    const uint32_t exp_bits = (imm32 >> 23) & 0xFFu;
                                    if (imm32 != 0 && exp_bits >= 0x78u && exp_bits <= 0x8Cu && (imm32 & 0xFFFFu) == 0) {
                                        obs.float_score += 2.2;
                                    } else {
                                        obs.signed_int_score += 1.5;
                                    }
                                } else if (bsz == 1 && uimm <= 1) {
                                    obs.bool_score += 2.6;
                                }
                            } else {
                                ++obs.nonzero_or_reg_writes;
                            }
                        }
                    }

                    if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                        if (tracked_reg == ZYDIS_REGISTER_RAX || tracked_reg == ZYDIS_REGISTER_RCX ||
                            tracked_reg == ZYDIS_REGISTER_RDX || tracked_reg == ZYDIS_REGISTER_R8 ||
                            tracked_reg == ZYDIS_REGISTER_R9) {
                            break;
                        }
                    }
                    if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
                    cur += insn.length;
                }
            }
        }

        // Analyze own/overridden virtual methods + infer signatures
        for (size_t vti : cls.vtable_indices) {
            auto& vt = model.vtables[vti];
            for (auto& vm : vt.methods) {
                if (vm.is_inherited_unmodified || vm.is_pure_virtual || vm.target_rva == 0) continue;

                infer_win64_signature(pe, dec, vm);

                const int32_t init_this_off = vm.is_adjustor_thunk
                                                  ? 0
                                                  : static_cast<int32_t>(vt.subobject_offset);
                analyze_function_fields(pe, dec, vm.target_rva, init_this_off, vm.inferred_name, vt_rva_to_class_name, raw_obs);
            }
        }

        // Filter & materialize non-overlapping own fields
        cls.fields.clear();
        uint32_t next_free_off = own_min_offset;
        uint32_t max_seen_end = own_min_offset;

        for (const auto& [off, obs] : raw_obs) {
            if (reserved_abi_offsets.contains(off)) continue;
            if (off < next_free_off) continue;
            if (cls.inferred_size > 0 && off + obs.byte_size > cls.inferred_size) continue;

            MemberField mf;
            mf.offset = off;
            mf.size = obs.byte_size;
            mf.read_count = obs.reads;
            mf.write_count = obs.writes;
            mf.written_in_ctor = obs.seen_in.contains("Constructor");
            mf.sources = Evidence_Disassembly;

            char name_buf[32];
            std::snprintf(name_buf, sizeof(name_buf), "field_0x%X", off);
            mf.inferred_name = name_buf;

            mf.observed_access = std::to_string(obs.byte_size) + "B access (" +
                                 std::to_string(obs.reads) + "R/" + std::to_string(obs.writes) + "W" +
                                 (mf.written_in_ctor ? ", ctor-init" : "") + ")";

            if (obs.byte_size == 4 && obs.float_score >= obs.signed_int_score && obs.float_score > 0.0) {
                mf.inferred_type = "float";
                mf.type_certainty = (obs.float_score >= 4.5) ? "High (SSE scalar float ops)" : "Medium (IEEE-754 literal)";
                mf.confidence = (obs.float_score >= 4.5) ? std::min(0.92, 0.75 + 0.05 * (obs.reads + obs.writes)) : 0.65;
            } else if (obs.byte_size == 8 && obs.double_score > 0.0 && obs.double_score >= obs.pointer_score) {
                mf.inferred_type = "double";
                mf.type_certainty = "High (SSE scalar double ops)";
                mf.confidence = std::min(0.92, 0.75 + 0.05 * (obs.reads + obs.writes));
            } else if (obs.byte_size == pe.pointer_size() && obs.pointer_score >= 3.0) {
                mf.inferred_type = obs.pointed_class.empty() ? "void*" : (obs.pointed_class + "*");
                mf.type_certainty = "High (Dereferenced pointer)";
                mf.confidence = 0.84;
            } else if (obs.byte_size == 1) {
                mf.inferred_type = (obs.bool_score >= 2.5) ? "bool" : "uint8_t";
                mf.type_certainty = (obs.bool_score >= 2.5) ? "Medium (0/1 byte flag)" : "Ambiguous 1B (uint8_t/bool/char)";
                mf.confidence = (obs.bool_score >= 2.5) ? 0.74 : 0.52;
            } else if (obs.byte_size == 2) {
                mf.inferred_type = "int16_t";
                mf.type_certainty = "Ambiguous 2B scalar (int16_t/uint16_t)";
                mf.confidence = 0.55;
            } else if (obs.byte_size == 4) {
                if (obs.reads == 0 && obs.nonzero_or_reg_writes == 0) {
                    mf.inferred_type = "uint32_t";
                    mf.type_certainty = "Unknown 4B scalar (zero-init only; int32/uint32/float)";
                    mf.confidence = 0.40;
                } else {
                    mf.inferred_type = "int32_t";
                    mf.type_certainty = (obs.reads > 0) ? "Medium (32-bit GPR integer ops)" : "Ambiguous 4B scalar (write-only)";
                    mf.confidence = (obs.reads > 0) ? std::min(0.82, 0.62 + 0.05 * (obs.reads + obs.writes)) : 0.48;
                }
            } else if (obs.byte_size == 8) {
                mf.inferred_type = "uint64_t";
                mf.type_certainty = (obs.reads == 0 && obs.nonzero_or_reg_writes == 0)
                                        ? "Unknown 8B slot (zero-init only; ptr/int64/double)"
                                        : "Ambiguous 8B (uint64_t/int64_t/undereferenced ptr)";
                mf.confidence = (obs.reads == 0 && obs.nonzero_or_reg_writes == 0) ? 0.38 : 0.54;
            } else {
                mf.inferred_type = "uint8_t[" + std::to_string(obs.byte_size) + "]";
                mf.type_certainty = "Raw byte span";
                mf.confidence = 0.45;
            }

            std::string ev = std::to_string(obs.reads) + "R/" + std::to_string(obs.writes) + "W in ";
            size_t cnt = 0;
            for (const auto& fn : obs.seen_in) {
                if (cnt > 0) ev += ", ";
                ev += fn;
                if (++cnt >= 2) break;
            }
            mf.evidence_note = std::move(ev);

            next_free_off = off + mf.size;
            max_seen_end = std::max(max_seen_end, next_free_off);
            cls.fields.push_back(std::move(mf));
            ++total_fields;
        }

        // Fallback size estimation if neither sized-delete nor operator-new caught `sizeof(T)`
        if (cls.inferred_size == 0 && max_seen_end > 0) {
            const uint32_t align = cls.inferred_alignment > 0 ? cls.inferred_alignment : pe.pointer_size();
            cls.inferred_size = ((max_seen_end + align - 1u) / align) * align;
            cls.size_confidence = cls.fields.empty() ? 0.50 : 0.68;
            cls.size_source_note = "Aligned upper bound of accessed fields/vptrs";
        }

        // Compute overall class confidence score
        double conf = cls.has_rtti ? 0.78 : 0.48;
        if (!cls.vtable_indices.empty()) conf += 0.07;
        if (cls.size_confidence >= 0.90) conf += 0.08;
        if (!cls.fields.empty()) conf += 0.04;
        cls.overall_confidence = std::min(0.97, conf);
    }

    model.rebuild_indices();

    session.log("[Disasm] Resolved adjustor thunks, found " + std::to_string(discovered_ctors) +
                " constructors, " + std::to_string(sized_delete_hits) +
                " exact C++14 sized-delete class sizes, and " + std::to_string(total_fields) + " member fields.");
}

std::vector<DisasmLine> DisasmAnalyzer::disassemble_function(
    const PEImage& pe,
    const AnalysisSession& session,
    uint32_t func_rva,
    size_t max_instructions) {
    std::vector<DisasmLine> out;
    if (!pe.is_loaded() || !pe.is_code_rva(func_rva)) return out;

    ZydisDecoder dec{};
    init_zydis_decoder(pe, dec);
    ZydisFormatter fmt{};
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);

    // Find owning class if known so we can annotate `[rcx + disp]` with reconstructed field names!
    const ReconstructedClass* owner_cls = nullptr;
    auto owner_it = session.model.method_owner_by_rva.find(func_rva);
    if (owner_it != session.model.method_owner_by_rva.end()) {
        owner_cls = session.model.find_class(owner_it->second);
    }
    if (!owner_cls) {
        for (const auto& c : session.model.classes) {
            for (const auto& sf : c.special_functions) {
                if (sf.rva == func_rva) {
                    owner_cls = &c;
                    break;
                }
            }
            if (owner_cls) break;
        }
    }

    const uint32_t end_rva = get_function_end_rva(pe, func_rva, 0x300);
    uint32_t cur = func_rva;
    std::unordered_set<ZydisRegister> this_aliases = { ZYDIS_REGISTER_RCX };

    for (size_t i = 0; i < max_instructions && cur < end_rva; ++i) {
        const size_t avail = std::min<size_t>(16, end_rva - cur);
        const uint8_t* p = pe.ptr_at_rva(cur, 1);
        if (!p) break;

        ZydisDecodedInstruction insn{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, avail, &insn, ops))) break;

        char text_buf[256]{};
        const uint64_t runtime_va = pe.image_base() + cur;
        ZydisFormatterFormatInstruction(&fmt, &insn, ops, insn.operand_count_visible, text_buf, sizeof(text_buf), runtime_va, ZYAN_NULL);

        std::string hex;
        for (uint8_t b = 0; b < insn.length; ++b) {
            char hb[4];
            std::snprintf(hb, sizeof(hb), "%02X ", p[b]);
            hex += hb;
        }

        std::string note;
        for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
            const auto& op = ops[oi];
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                this_aliases.contains(canonical_gpr64(op.mem.base)) &&
                op.mem.index == ZYDIS_REGISTER_NONE && owner_cls != nullptr) {
                const int64_t disp = op.mem.disp.has_displacement ? op.mem.disp.value : 0;
                if (disp == 0) {
                    note = "this->vptr";
                } else if (disp > 0) {
                    for (const auto& f : owner_cls->fields) {
                        if (f.offset == static_cast<uint32_t>(disp)) {
                            note = "this->" + session.effective_field_name(*owner_cls, f) +
                                   " (" + session.effective_field_type(*owner_cls, f) + ")";
                            break;
                        }
                    }
                    if (note.empty()) {
                        note = "this + " + format_rva_hex(static_cast<uint32_t>(disp));
                    }
                }
            }
        }

        // Update alias tracking
        if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
            ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const ZydisRegister dst = canonical_gpr64(ops[0].reg.value);
            const ZydisRegister src = canonical_gpr64(ops[1].reg.value);
            if (this_aliases.contains(src)) this_aliases.insert(dst);
            else this_aliases.erase(dst);
        }

        DisasmLine line;
        line.rva = cur;
        line.bytes_hex = std::move(hex);
        line.text = text_buf;
        line.annotation = std::move(note);
        out.push_back(std::move(line));

        if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
        cur += insn.length;
    }

    return out;
}

} // namespace archaeologist

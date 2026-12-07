#include "archaeologist/intelligence_analyzer.hpp"
#include "archaeologist/demangler.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

namespace {

ZydisRegister canon_reg64(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_RAX: case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_AX: case ZYDIS_REGISTER_AL: return ZYDIS_REGISTER_RAX;
        case ZYDIS_REGISTER_RBX: case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_BX: case ZYDIS_REGISTER_BL: return ZYDIS_REGISTER_RBX;
        case ZYDIS_REGISTER_RCX: case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_CX: case ZYDIS_REGISTER_CL: return ZYDIS_REGISTER_RCX;
        case ZYDIS_REGISTER_RDX: case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_DX: case ZYDIS_REGISTER_DL: return ZYDIS_REGISTER_RDX;
        case ZYDIS_REGISTER_RSI: case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_SI: case ZYDIS_REGISTER_SIL: return ZYDIS_REGISTER_RSI;
        case ZYDIS_REGISTER_RDI: case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_DI: case ZYDIS_REGISTER_DIL: return ZYDIS_REGISTER_RDI;
        case ZYDIS_REGISTER_RBP: case ZYDIS_REGISTER_EBP: case ZYDIS_REGISTER_BP: case ZYDIS_REGISTER_BPL: return ZYDIS_REGISTER_RBP;
        case ZYDIS_REGISTER_R8:  case ZYDIS_REGISTER_R8D:  case ZYDIS_REGISTER_R8W:  case ZYDIS_REGISTER_R8B:  return ZYDIS_REGISTER_R8;
        case ZYDIS_REGISTER_R9:  case ZYDIS_REGISTER_R9D:  case ZYDIS_REGISTER_R9W:  case ZYDIS_REGISTER_R9B:  return ZYDIS_REGISTER_R9;
        case ZYDIS_REGISTER_R10: case ZYDIS_REGISTER_R10D: case ZYDIS_REGISTER_R10W: case ZYDIS_REGISTER_R10B: return ZYDIS_REGISTER_R10;
        case ZYDIS_REGISTER_R11: case ZYDIS_REGISTER_R11D: case ZYDIS_REGISTER_R11W: case ZYDIS_REGISTER_R11B: return ZYDIS_REGISTER_R11;
        default: return reg;
    }
}

bool contains_ci(const std::string& hay, const char* needle) {
    const std::string n(needle);
    auto it = std::search(hay.begin(), hay.end(), n.begin(), n.end(),
                          [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); });
    return it != hay.end();
}

void classify_string_lead(DiscoveredString& ds) {
    const auto& s = ds.value;
    if (s.find("::") != std::string::npos ||
        contains_ci(s, "Manager") || contains_ci(s, "Controller") ||
        contains_ci(s, "System") || contains_ci(s, "Pipeline") ||
        contains_ci(s, "Renderer") || contains_ci(s, "Entity") ||
        contains_ci(s, "Player") || contains_ci(s, "Weapon") ||
        contains_ci(s, "Component") || contains_ci(s, "Archive")) {
        ds.category = "Subsystem / Class Hint";
        ds.relevance = 0.95;
    } else if (s.find('%') != std::string::npos ||
               contains_ci(s, "error") || contains_ci(s, "warn") ||
               contains_ci(s, "assert") || contains_ci(s, "failed") ||
               s.front() == '[') {
        ds.category = "Diagnostic / Log";
        ds.relevance = 0.86;
    } else if (contains_ci(s, ".json") || contains_ci(s, ".ini") ||
               contains_ci(s, ".hlsl") || contains_ci(s, ".pak") ||
               contains_ci(s, ".bin") || s.find('\\') != std::string::npos ||
               s.find('/') != std::string::npos) {
        ds.category = "Asset / File Path";
        ds.relevance = 0.80;
    } else {
        ds.category = "String Literal";
        ds.relevance = 0.55;
    }
}

// Extracts clean printable ASCII strings from non-executable readable sections
void scan_rdata_strings(const PEImage& pe, std::vector<DiscoveredString>& out_strings,
                        std::unordered_map<uint32_t, size_t>& rva_to_str_idx) {
    out_strings.clear();
    rva_to_str_idx.clear();

    for (const auto& sec : pe.sections()) {
        if (!sec.is_readable() || sec.is_executable() || sec.is_writable()) continue;
        const uint8_t* base = pe.ptr_at_rva(sec.virtual_address, 1);
        if (!base || sec.raw_size < 6) continue;

        uint32_t i = 0;
        while (i + 5 < sec.raw_size) {
            uint32_t start = i;
            std::string buf;
            while (i < sec.raw_size && buf.size() < 240) {
                const unsigned char ch = base[i];
                if (ch == 0) break;
                if (ch >= 0x20 && ch <= 0x7E) {
                    buf.push_back(static_cast<char>(ch));
                    ++i;
                } else {
                    buf.clear();
                    break;
                }
            }

            if (i < sec.raw_size && base[i] == 0 && buf.size() >= 5) {
                // Skip RTTI mangled names (.?AV..., .?AU...) and noisy compiler/CRT boilerplate
                const bool is_rtti_noise = buf.starts_with(".?A") || buf.starts_with("??_") ||
                                           buf == "bad allocation" || buf == "bad array new length" ||
                                           buf == "Unknown exception";
                bool has_alpha = false;
                for (unsigned char c : buf) {
                    if (std::isalpha(c)) { has_alpha = true; break; }
                }

                if (!is_rtti_noise && has_alpha && out_strings.size() < 2000) {
                    DiscoveredString ds;
                    ds.rva = sec.virtual_address + start;
                    ds.value = std::move(buf);
                    classify_string_lead(ds);
                    const size_t idx = out_strings.size();
                    out_strings.push_back(std::move(ds));
                    rva_to_str_idx[sec.virtual_address + start] = idx;
                }
                ++i;
            } else {
                i = start + 1;
            }
        }
    }
}

bool is_writable_data_rva(const PEImage& pe, uint32_t rva) {
    const auto* sec = pe.section_for_rva(rva);
    return sec != nullptr && sec->is_readable() && sec->is_writable() && !sec->is_executable();
}

// Follows compiler-generated direct `JMP rel32` (ILT) stubs so CALL targets match real function bodies
uint32_t unwrap_direct_jmp_stub(const PEImage& pe, const ZydisDecoder& dec, uint32_t rva) {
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
                if (auto target = pe.va_to_rva(va); target && pe.is_code_rva(*target)) {
                    cur = *target;
                    continue;
                }
            }
        }
        break;
    }
    return cur;
}

void check_notable_constant(uint32_t insn_rva, uint32_t fn_rva, uint64_t imm, std::vector<NotableConstant>& out) {
    if (out.size() >= 256) return;
    if (imm == 0x3C888889u || imm == 0x3C83126Fu) {
        out.push_back({insn_rva, fn_rva, "0.016f / 60Hz dt", "Fixed simulation timestep (~16.6ms)"});
    } else if (imm == 0x40490FDBu) {
        out.push_back({insn_rva, fn_rva, "3.1415927f", "IEEE-754 float PI (geometry / angles)"});
    } else if (imm == 0x400CCCCDu) {
        out.push_back({insn_rva, fn_rva, "2.20f", "sRGB Gamma curve constant"});
    } else if (imm == 0xCBF29CE484222325ull || imm == 0x100000001B3ull || imm == 0x811C9DC5u) {
        out.push_back({insn_rva, fn_rva, format_rva_hex(static_cast<uint32_t>(imm)), "FNV-1a hash constant"});
    } else if (imm == 0x9E3779B9u) {
        out.push_back({insn_rva, fn_rva, "0x9E3779B9", "Golden-ratio hash mix constant"});
    }
}

} // namespace

void IntelligenceAnalyzer::analyze(const PEImage& pe, AnalysisSession& session) {
    auto& model = session.model;
    model.functions.clear();
    model.class_relations.clear();
    model.xrefs.clear();
    model.strings.clear();
    model.globals.clear();
    model.constants.clear();

    ZydisDecoder dec{};
    if (pe.is_64bit()) {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    }

    // 1. Scan .rdata string literals for Semantic Discovery
    std::unordered_map<uint32_t, size_t> str_idx_by_rva;
    scan_rdata_strings(pe, model.strings, str_idx_by_rva);

    // Build fast lookup maps for VTables, Constructors, and Class Methods
    std::unordered_map<uint32_t, std::string> vt_rva_to_class;
    std::unordered_map<uint32_t, std::string> ctor_rva_to_class;
    std::unordered_map<uint32_t, std::string> dtor_rva_to_class;
    std::unordered_map<uint32_t, std::string> del_dtor_rva_to_class;
    std::unordered_map<uint32_t, std::string> method_rva_to_class;

    // Map (slot_index, param_count) -> candidate target classes for virtual call target inference
    for (const auto& cls : model.classes) {
        for (const auto& sf : cls.special_functions) {
            if (sf.kind == "Constructor") ctor_rva_to_class[sf.rva] = cls.key;
            else if (sf.kind == "Destructor") dtor_rva_to_class[sf.rva] = cls.key;
            method_rva_to_class[sf.rva] = cls.key;
        }
        for (size_t vti : cls.vtable_indices) {
            const auto& vt = model.vtables[vti];
            if (vt.rva != 0) vt_rva_to_class[vt.rva] = cls.key;
            for (const auto& vm : vt.methods) {
                if (!vm.is_inherited_unmodified && vm.target_rva != 0) {
                    method_rva_to_class[vm.target_rva] = cls.key;
                    if (vm.is_deleting_destructor) del_dtor_rva_to_class[vm.target_rva] = cls.key;
                    else if (vm.is_destructor) dtor_rva_to_class[vm.target_rva] = cls.key;
                }
            }
        }
    }

    // 2. Collect seed function RVAs (.pdata + exports + vtable methods + discovered CALL targets)
    std::map<uint32_t, uint32_t> fn_bounds; // begin_rva -> end_rva
    for (const auto& [b, e] : pe.runtime_functions()) {
        if (pe.is_code_rva(b) && e > b) fn_bounds[b] = e;
    }
    for (const auto& exp : pe.exports()) {
        if (pe.is_code_rva(exp.rva)) {
            const uint32_t real_exp = unwrap_direct_jmp_stub(pe, dec, exp.rva);
            if (!fn_bounds.contains(real_exp)) {
                fn_bounds[real_exp] = real_exp + 0x180;
            }
        }
    }
    for (const auto& [m_rva, _] : method_rva_to_class) {
        if (pe.is_code_rva(m_rva) && !fn_bounds.contains(m_rva)) {
            fn_bounds[m_rva] = m_rva + 0x180;
        }
    }

    // Quick pass to harvest direct CALL targets (catches leaf getters/setters omitted from .pdata!)
    std::vector<uint32_t> extra_call_targets;
    for (const auto& [b, e] : fn_bounds) {
        uint32_t cur = b;
        const uint32_t lim = std::min(e, b + 0x400u);
        for (int s = 0; s < 150 && cur < lim; ++s) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;
            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, lim - cur), &insn, ops))) break;
            if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                    if (auto trva = pe.va_to_rva(va); trva && pe.is_code_rva(*trva)) {
                        extra_call_targets.push_back(unwrap_direct_jmp_stub(pe, dec, *trva));
                    }
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }
    }
    for (uint32_t trva : extra_call_targets) {
        if (!fn_bounds.contains(trva)) {
            fn_bounds[trva] = trva + 0x120;
        }
    }

    // Fix overlapping upper bounds so adjacent leaf functions don't bleed into the next function
    for (auto it = fn_bounds.begin(); it != fn_bounds.end(); ++it) {
        auto nxt = std::next(it);
        if (nxt != fn_bounds.end() && it->second > nxt->first) {
            it->second = nxt->first;
        }
    }

    // Track interprocedural constructor parameter types:
    // Record: when caller constructs Class X and passes it in RDX/R8/R9 to Constructor of Class Y!
    // key: ctor_rva -> map<arg_reg, constructed_class_key>
    std::unordered_map<uint32_t, std::unordered_map<ZydisRegister, std::string>> ctor_arg_class_hints;

    // Also track for each constructor: which entry arg register (RDX/R8/R9) is stored into which `[this + disp]`!
    std::unordered_map<uint32_t, std::unordered_map<ZydisRegister, uint32_t>> ctor_arg_stored_to_offset;

    std::map<uint32_t, DiscoveredGlobal> globals_map;
    std::set<std::tuple<std::string, std::string, RelationKind>> seen_relations;

    auto add_class_relation = [&](const std::string& from_k, const std::string& to_k,
                                  RelationKind kind, uint32_t ev_rva, uint32_t foff,
                                  const std::string& lbl, const std::string& why) {
        if (from_k.empty() || to_k.empty() || from_k == to_k) return;
        if (const auto* fc = model.find_class(from_k)) {
            for (const auto& b : fc->base_classes) {
                if (b.class_key == to_k) return;
            }
        }
        auto key = std::make_tuple(from_k, to_k, kind);
        if (seen_relations.contains(key)) return;
        seen_relations.insert(key);
        model.class_relations.push_back(ClassRelation{from_k, to_k, kind, ev_rva, foff, lbl, why});
    };

    // 3. Full Function Intelligence + Xref Sweep
    model.functions.reserve(fn_bounds.size());

    for (const auto& [fn_begin, fn_end] : fn_bounds) {
        AnalyzedFunction af;
        af.rva = fn_begin;
        af.end_rva = fn_end;

        // Initial naming & attribution from exports or known class methods
        if (auto exp_it = pe.exports_by_rva().find(fn_begin); exp_it != pe.exports_by_rva().end()) {
            auto dem = Demangler::demangle_symbol(exp_it->second);
            af.name = (dem.valid && !dem.function_name.empty()) ? dem.function_name : exp_it->second;
        } else {
            af.name = "sub_" + format_rva_hex(fn_begin);
        }

        if (auto mit = method_rva_to_class.find(fn_begin); mit != method_rva_to_class.end()) {
            af.attributed_class_key = mit->second;
            if (const auto* cls = model.find_class(mit->second)) {
                for (size_t vti : cls->vtable_indices) {
                    for (const auto& vm : model.vtables[vti].methods) {
                        if (!vm.is_inherited_unmodified && vm.target_rva == fn_begin) {
                            af.name = vm.inferred_name;
                        }
                    }
                }
                for (const auto& sf : cls->special_functions) {
                    if (sf.rva == fn_begin) af.name = sf.name;
                }
            }
        }

        // Check if this is an import thunk stub (`jmp [rip + iat]`)
        if (const auto* imp = pe.resolve_import_target(fn_begin)) {
            af.behavior = FunctionBehavior::ImportThunk;
            af.name = imp->function_name.empty() ? ("imp_" + format_rva_hex(fn_begin)) : imp->function_name;
            af.confidence = 0.99;
            af.reasons.push_back("Indirect JMP stub to imported symbol " + imp->module_name + "!" + af.name);
            af.instruction_count = 1;
            model.functions.push_back(std::move(af));
            continue;
        }

        // Behavioral counters during Zydis scan
        uint32_t sse_math_ops = 0;
        uint32_t bitwise_hash_ops = 0;
        uint32_t indirect_vcalls = 0;
        uint32_t this_field_reads = 0;
        uint32_t this_field_writes = 0;
        uint32_t backward_branches = 0;
        bool calls_alloc = false;
        bool calls_free = false;
        std::string constructed_class_in_body;
        uint32_t constructed_ctor_rva = 0;

        // Track register provenance inside function:
        // - `this_aliases`: registers holding entry `RCX`
        // - `entry_arg_regs`: registers still holding original entry `RDX`, `R8`, `R9`
        // - `reg_class_instance`: registers holding a freshly constructed or loaded `Class*`!
        std::unordered_set<ZydisRegister> this_aliases = { ZYDIS_REGISTER_RCX };
        std::unordered_map<ZydisRegister, ZydisRegister> entry_arg_regs = {
            {ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RDX},
            {ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R8},
            {ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R9}
        };
        std::unordered_map<ZydisRegister, std::string> reg_class_instance;
        std::unordered_map<ZydisRegister, std::string> reg_loaded_vtable_class;
        if (!af.attributed_class_key.empty()) {
            reg_class_instance[ZYDIS_REGISTER_RCX] = af.attributed_class_key;
        }

        bool just_called_alloc = false;
        int insns_since_alloc = 999;

        uint32_t cur = fn_begin;
        const uint32_t limit = std::min(fn_end, fn_begin + 0x500u);

        for (uint32_t step = 0; step < 220 && cur < limit; ++step) {
            const uint8_t* p = pe.ptr_at_rva(cur, 1);
            if (!p) break;

            ZydisDecodedInstruction insn{};
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, limit - cur), &insn, ops))) break;

            ++af.instruction_count;
            ++insns_since_alloc;

            // Feature counting
            if (insn.mnemonic == ZYDIS_MNEMONIC_ADDSS || insn.mnemonic == ZYDIS_MNEMONIC_SUBSS ||
                insn.mnemonic == ZYDIS_MNEMONIC_MULSS || insn.mnemonic == ZYDIS_MNEMONIC_DIVSS ||
                insn.mnemonic == ZYDIS_MNEMONIC_ADDSD || insn.mnemonic == ZYDIS_MNEMONIC_SUBSD ||
                insn.mnemonic == ZYDIS_MNEMONIC_MULSD || insn.mnemonic == ZYDIS_MNEMONIC_DIVSD) {
                ++sse_math_ops;
            }
            if (insn.mnemonic == ZYDIS_MNEMONIC_SHL || insn.mnemonic == ZYDIS_MNEMONIC_SHR ||
                insn.mnemonic == ZYDIS_MNEMONIC_ROL || insn.mnemonic == ZYDIS_MNEMONIC_ROR) {
                ++bitwise_hash_ops;
            }
            if (insn.mnemonic == ZYDIS_MNEMONIC_XOR && insn.operand_count_visible >= 2 &&
                !(ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                  ops[0].reg.value == ops[1].reg.value)) {
                ++bitwise_hash_ops;
            }

            // Detect backward conditional jumps (loops)
            if (insn.meta.category == ZYDIS_CATEGORY_COND_BR && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ZyanU64 br_va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &br_va))) {
                    if (auto br_rva = pe.va_to_rva(br_va); br_rva && *br_rva >= fn_begin && *br_rva < cur) {
                        ++backward_branches;
                    }
                }
            }

            // Check operands for immediates, RIP-relative Strings/VTables/Globals, and `[this + disp]` stores
            bool set_loaded_vtable_this_insn = false;
            bool set_class_instance_this_insn = false;
            for (uint8_t oi = 0; oi < insn.operand_count_visible; ++oi) {
                const auto& op = ops[oi];
                if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    check_notable_constant(cur, fn_begin, op.imm.value.u, model.constants);
                } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 abs_va = 0;
                    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &op, pe.image_base() + cur, &abs_va))) continue;
                    auto ref_rva = pe.va_to_rva(abs_va);
                    if (!ref_rva) continue;

                    // Check constant float/double loaded from .rdata pool!
                    if (pe.is_rdata_or_data_rva(*ref_rva) && !is_writable_data_rva(pe, *ref_rva) &&
                        insn.mnemonic != ZYDIS_MNEMONIC_LEA) {
                        if (op.size == 32) {
                            if (auto u32 = pe.read_u32(*ref_rva)) {
                                check_notable_constant(cur, fn_begin, *u32, model.constants);
                            }
                        } else if (op.size == 64) {
                            if (auto u64 = pe.read_u64(*ref_rva)) {
                                check_notable_constant(cur, fn_begin, *u64, model.constants);
                            }
                        }
                    }

                    // 1. VTable reference?
                    if (auto vtit = vt_rva_to_class.find(*ref_rva); vtit != vt_rva_to_class.end()) {
                        if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && oi == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            reg_loaded_vtable_class[canon_reg64(ops[0].reg.value)] = vtit->second;
                            set_loaded_vtable_this_insn = true;
                        }
                        model.xrefs.push_back(CrossReference{
                            XrefKind::ReferencesVTable, fn_begin, cur, *ref_rva,
                            af.attributed_class_key, vtit->second,
                            "LEA vtable " + format_rva_hex(*ref_rva)
                        });
                    }

                    // 2. String literal reference?
                    if (auto sit = str_idx_by_rva.find(*ref_rva); sit != str_idx_by_rva.end()) {
                        auto& ds = model.strings[sit->second];
                        if (std::find(ds.xref_func_rvas.begin(), ds.xref_func_rvas.end(), fn_begin) == ds.xref_func_rvas.end()) {
                            ds.xref_func_rvas.push_back(fn_begin);
                        }
                        if (std::find(af.string_rvas.begin(), af.string_rvas.end(), *ref_rva) == af.string_rvas.end()) {
                            af.string_rvas.push_back(*ref_rva);
                        }
                        model.xrefs.push_back(CrossReference{
                            XrefKind::ReferencesString, fn_begin, cur, *ref_rva,
                            af.attributed_class_key, af.attributed_class_key,
                            "\"" + ds.value.substr(0, 48) + "\""
                        });
                    }

                    // 3. Writable `.data` Global variable reference?
                    if (is_writable_data_rva(pe, *ref_rva) && insn.mnemonic != ZYDIS_MNEMONIC_CALL && insn.mnemonic != ZYDIS_MNEMONIC_JMP) {
                        auto& g = globals_map[*ref_rva];
                        if (g.rva == 0) {
                            g.rva = *ref_rva;
                            g.inferred_name = "g_Global_" + format_rva_hex(*ref_rva);
                        }
                        const bool is_write = (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
                        auto& vec = is_write ? g.writer_func_rvas : g.reader_func_rvas;
                        if (std::find(vec.begin(), vec.end(), fn_begin) == vec.end()) vec.push_back(fn_begin);
                        if (std::find(af.global_rvas.begin(), af.global_rvas.end(), *ref_rva) == af.global_rvas.end()) {
                            af.global_rvas.push_back(*ref_rva);
                        }

                        // Did we write a known class instance pointer into this global (`mov [rip + g_Mgr], rax`)?
                        std::string stored_cls;
                        if (is_write && oi == 0 && insn.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            auto rcit = reg_class_instance.find(canon_reg64(ops[1].reg.value));
                            if (rcit != reg_class_instance.end()) {
                                stored_cls = rcit->second;
                                g.pointed_class_key = stored_cls;
                                if (const auto* sc = model.find_class(stored_cls)) {
                                    g.inferred_type = sc->full_demangled_name + "*";
                                    g.inferred_name = "g_" + sc->short_name + "_" + format_rva_hex(*ref_rva);
                                }
                            }
                        } else if (!is_write && oi == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && !g.pointed_class_key.empty()) {
                            reg_class_instance[canon_reg64(ops[0].reg.value)] = g.pointed_class_key;
                            set_class_instance_this_insn = true;
                        }

                        model.xrefs.push_back(CrossReference{
                            XrefKind::AccessesGlobal, fn_begin, cur, *ref_rva,
                            af.attributed_class_key,
                            !stored_cls.empty() ? stored_cls : g.pointed_class_key,
                            (is_write ? "Writes global " : "Reads global ") + g.inferred_name
                        });
                    }
                } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && this_aliases.contains(canon_reg64(op.mem.base))) {
                    const int64_t disp = op.mem.disp.has_displacement ? op.mem.disp.value : 0;
                    if (disp >= static_cast<int64_t>(pe.pointer_size()) && insn.mnemonic != ZYDIS_MNEMONIC_LEA) {
                        if (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)  ++this_field_reads;
                        if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) ++this_field_writes;

                        // In a constructor: track if `[this + disp]` stores an entry parameter (`RDX`/`R8`/`R9`)
                        // OR stores a freshly constructed child class pointer (`mov [this + 0x40], rax`)!
                        // Strictly require full pointer-width store (`op.size == ptr_bits`) and pointer-sized field (`f.size == ptr_size`)
                        // so 32-bit writes (e.g. `mov [rcx+8], eax` after `mov eax, 1`) never upgrade a 4B field to an 8B pointer!
                        if (oi == 0 && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
                            insn.operand_count_visible >= 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            const uint32_t ptr_bits = pe.pointer_size() * 8u;
                            const ZydisRegister src_r = canon_reg64(ops[1].reg.value);
                            if (op.size == ptr_bits && ops[1].size == ptr_bits &&
                                ctor_rva_to_class.contains(fn_begin) && entry_arg_regs.contains(src_r)) {
                                ctor_arg_stored_to_offset[fn_begin][entry_arg_regs[src_r]] = static_cast<uint32_t>(disp);
                            }
                            if (op.size == ptr_bits && ops[1].size == ptr_bits &&
                                !af.attributed_class_key.empty() && reg_class_instance.contains(src_r)) {
                                const std::string& target_ckey = reg_class_instance[src_r];
                                bool matched_ptr_field = false;
                                if (auto* owner_cls = model.find_class(af.attributed_class_key)) {
                                    for (auto& f : owner_cls->fields) {
                                        if (f.offset == static_cast<uint32_t>(disp) && f.size == pe.pointer_size()) {
                                            f.pointed_class_key = target_ckey;
                                            f.type_certainty = "High (Constructed object pointer stored)";
                                            f.confidence = std::max(f.confidence, 0.92);
                                            matched_ptr_field = true;
                                        }
                                    }
                                }
                                if (matched_ptr_field) {
                                    add_class_relation(
                                        af.attributed_class_key, target_ckey,
                                        RelationKind::HoldsPointer, cur, static_cast<uint32_t>(disp),
                                        "+0x" + format_rva_hex(static_cast<uint32_t>(disp)).substr(2),
                                        "Stores constructed object pointer into [this + " +
                                            format_rva_hex(static_cast<uint32_t>(disp)) + "] @ RVA " + format_rva_hex(cur));
                                }
                            }
                        }
                    }
                } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && oi == 0 &&
                           (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
                           insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible >= 2 &&
                           ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                           op.mem.index == ZYDIS_REGISTER_NONE &&
                           (!op.mem.disp.has_displacement || op.mem.disp.value == 0)) {
                    // Detect `/O2` / `/LTCG` INLINED constructor writing `[alloc_reg + 0] = Class::vftable`!
                    const ZydisRegister obj_r = canon_reg64(op.mem.base);
                    const ZydisRegister vt_r = canon_reg64(ops[1].reg.value);
                    if (!this_aliases.contains(obj_r) && obj_r != ZYDIS_REGISTER_RSP &&
                        reg_loaded_vtable_class.contains(vt_r)) {
                        const std::string& inl_cls_key = reg_loaded_vtable_class[vt_r];
                        reg_class_instance[obj_r] = inl_cls_key;
                        constructed_class_in_body = inl_cls_key;
                        constructed_ctor_rva = cur;
                        const auto* tcls = model.find_class(inl_cls_key);
                        const std::string tname = tcls ? tcls->short_name : inl_cls_key;
                        model.xrefs.push_back(CrossReference{
                            XrefKind::ConstructsObject, fn_begin, cur, cur,
                            af.attributed_class_key, inl_cls_key,
                            "Inlined vptr construction of " + tname
                        });
                        if (!af.attributed_class_key.empty()) {
                            add_class_relation(
                                af.attributed_class_key, inl_cls_key,
                                RelationKind::Constructs, cur, 0, "spawns " + tname,
                                "Inlined constructor installs " + tname + " vptr @ RVA " + format_rva_hex(cur));
                        }
                    }
                }
            }

            // Handle Direct & Indirect CALLs
            if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1) {
                uint32_t target_rva = 0;
                if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                        if (auto raw_t = pe.va_to_rva(va)) {
                            target_rva = unwrap_direct_jmp_stub(pe, dec, *raw_t);
                        }
                    }
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                        target_rva = pe.va_to_rva(va).value_or(0);
                    }
                } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    // Virtual call through vtable pointer (`call qword ptr [rax + 0x10]`)!
                    ++indirect_vcalls;
                }

                if (target_rva != 0) {
                    if (std::find(af.callee_rvas.begin(), af.callee_rvas.end(), target_rva) == af.callee_rvas.end()) {
                        af.callee_rvas.push_back(target_rva);
                    }

                    // Check if calling allocator / deallocator
                    if (const auto* imp = pe.resolve_import_target(target_rva)) {
                        if (Demangler::is_operator_new_symbol(imp->function_name) ||
                            imp->function_name == "malloc" || imp->function_name == "HeapAlloc") {
                            calls_alloc = true;
                            just_called_alloc = true;
                            insns_since_alloc = 0;
                        }
                        if (Demangler::is_any_operator_delete_symbol(imp->function_name) ||
                            imp->function_name == "free" || imp->function_name == "_free_base") {
                            calls_free = true;
                        }
                    } else {
                        // Even if operator new is a local CRT wrapper stub in .text, check if exported/named
                        auto eit = pe.exports_by_rva().find(target_rva);
                        if (eit != pe.exports_by_rva().end() && Demangler::is_operator_new_symbol(eit->second)) {
                            calls_alloc = true;
                            just_called_alloc = true;
                            insns_since_alloc = 0;
                        }
                    }

                    // Check if calling a known Class Constructor!
                    if (auto cit = ctor_rva_to_class.find(target_rva); cit != ctor_rva_to_class.end()) {
                        // Avoid counting base-constructor calls inside a derived constructor as external object spawning!
                        bool is_base_ctor_call = false;
                        if (ctor_rva_to_class.contains(fn_begin) && !af.attributed_class_key.empty()) {
                            if (const auto* self_cls = model.find_class(af.attributed_class_key)) {
                                for (const auto& b : self_cls->base_classes) {
                                    if (b.class_key == cit->second) {
                                        is_base_ctor_call = true;
                                        break;
                                    }
                                }
                            }
                        }

                        if (!is_base_ctor_call) {
                            constructed_class_in_body = cit->second;
                            constructed_ctor_rva = target_rva;

                            // Record interprocedural arg hints passed in RDX/R8/R9 to this constructor!
                            for (ZydisRegister arg_r : {ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9}) {
                                if (reg_class_instance.contains(arg_r)) {
                                    ctor_arg_class_hints[target_rva][arg_r] = reg_class_instance[arg_r];
                                }
                            }

                            const auto* tcls = model.find_class(cit->second);
                            const std::string tname = tcls ? tcls->short_name : cit->second;
                            model.xrefs.push_back(CrossReference{
                                XrefKind::ConstructsObject, fn_begin, cur, target_rva,
                                af.attributed_class_key, cit->second,
                                (just_called_alloc && insns_since_alloc <= 10)
                                    ? ("Heap-allocates & constructs " + tname)
                                    : ("Invokes " + tname + " constructor")
                            });

                            if (!af.attributed_class_key.empty()) {
                                add_class_relation(
                                    af.attributed_class_key, cit->second,
                                    RelationKind::Constructs, cur, 0, "spawns " + tname,
                                    "Invokes " + tname + " constructor (" + format_rva_hex(target_rva) +
                                        ") @ RVA " + format_rva_hex(cur));
                            }

                            // MSVC constructors return `this` in RAX!
                            reg_class_instance[ZYDIS_REGISTER_RAX] = cit->second;
                        }
                    } else if (auto mit = method_rva_to_class.find(target_rva); mit != method_rva_to_class.end()) {
                        model.xrefs.push_back(CrossReference{
                            XrefKind::CallsMethod, fn_begin, cur, target_rva,
                            af.attributed_class_key, mit->second,
                            "Calls method @ " + format_rva_hex(target_rva)
                        });
                        if (!af.attributed_class_key.empty()) {
                            add_class_relation(
                                af.attributed_class_key, mit->second,
                                RelationKind::CallsMethod, cur, 0, "calls",
                                "Direct call to member routine " + format_rva_hex(target_rva) +
                                    " @ RVA " + format_rva_hex(cur));
                        }
                    }

                    // Also check if calling a Factory export (`CreateSampleRenderer`) whose return RAX we'll know on pass 2
                }

                // Clear volatile register tracking across CALL (except RAX if just set by constructor above)
                const std::string saved_rax = reg_class_instance.contains(ZYDIS_REGISTER_RAX)
                                                  ? reg_class_instance[ZYDIS_REGISTER_RAX] : "";
                entry_arg_regs.clear();
                this_aliases.erase(ZYDIS_REGISTER_RCX);
                this_aliases.erase(ZYDIS_REGISTER_RDX);
                this_aliases.erase(ZYDIS_REGISTER_R8);
                this_aliases.erase(ZYDIS_REGISTER_R9);
                reg_class_instance.erase(ZYDIS_REGISTER_RCX);
                reg_class_instance.erase(ZYDIS_REGISTER_RDX);
                reg_class_instance.erase(ZYDIS_REGISTER_R8);
                reg_class_instance.erase(ZYDIS_REGISTER_R9);
                reg_loaded_vtable_class.clear();
                if (!saved_rax.empty() && ctor_rva_to_class.contains(target_rva)) {
                    reg_class_instance[ZYDIS_REGISTER_RAX] = saved_rax;
                } else {
                    reg_class_instance.erase(ZYDIS_REGISTER_RAX);
                }
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                       ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       ops[0].size == pe.pointer_size() * 8u && ops[1].size == pe.pointer_size() * 8u) {
                const ZydisRegister dst = canon_reg64(ops[0].reg.value);
                const ZydisRegister src = canon_reg64(ops[1].reg.value);
                if (this_aliases.contains(src)) this_aliases.insert(dst); else this_aliases.erase(dst);
                if (entry_arg_regs.contains(src)) entry_arg_regs[dst] = entry_arg_regs[src]; else entry_arg_regs.erase(dst);
                if (reg_class_instance.contains(src)) reg_class_instance[dst] = reg_class_instance[src]; else reg_class_instance.erase(dst);
                if (reg_loaded_vtable_class.contains(src)) reg_loaded_vtable_class[dst] = reg_loaded_vtable_class[src]; else reg_loaded_vtable_class.erase(dst);
            } else if (insn.operand_count_visible >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                // Any non-pointer-copy write (`mov eax, 1`, `xor eax, eax`, `lea`, arithmetic, memory load)
                // invalidates stale `this` / argument / class-instance tracking on `dst`!
                const ZydisRegister dst = canon_reg64(ops[0].reg.value);
                this_aliases.erase(dst);
                entry_arg_regs.erase(dst);
                if (!set_class_instance_this_insn) {
                    reg_class_instance.erase(dst);
                }
                if (!set_loaded_vtable_this_insn) {
                    reg_loaded_vtable_class.erase(dst);
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_JMP && insn.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                // Follow short forward unconditional jumps (`jmp short L_done` skipping `xor eax, eax` null-alloc fallback)
                ZyanU64 jmp_va = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &jmp_va))) {
                    if (auto jmp_rva = pe.va_to_rva(jmp_va);
                        jmp_rva && *jmp_rva > cur && *jmp_rva <= cur + 16u && *jmp_rva < limit) {
                        cur = *jmp_rva;
                        continue;
                    }
                }
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
            cur += insn.length;
        }

        // 4. Explainable Behavioral Classification ("Why did this function receive its category?")
        if (del_dtor_rva_to_class.contains(fn_begin)) {
            af.behavior = FunctionBehavior::DeletingDestructor;
            af.confidence = 0.96;
            af.reasons.push_back("VTable slot testing delete-flag bit (DL & 1) and invoking sized operator delete");
        } else if (ctor_rva_to_class.contains(fn_begin)) {
            af.behavior = FunctionBehavior::Constructor;
            af.confidence = 0.94;
            af.reasons.push_back("Installs primary class vftable into [rcx+0x0] and initializes " +
                                 std::to_string(this_field_writes) + " member write(s)");
        } else if (dtor_rva_to_class.contains(fn_begin)) {
            af.behavior = FunctionBehavior::Destructor;
            af.confidence = 0.92;
            af.reasons.push_back("Restores class vftable on entry before base teardown");
        } else if (!constructed_class_in_body.empty() && af.attributed_class_key.empty()) {
            af.behavior = FunctionBehavior::FactorySpawner;
            af.attributed_class_key = constructed_class_in_body;
            af.confidence = 0.90;
            const auto* c = model.find_class(constructed_class_in_body);
            af.reasons.push_back("Constructs " + (c ? c->full_demangled_name : constructed_class_in_body) +
                                 " via ctor @ " + format_rva_hex(constructed_ctor_rva) +
                                 (calls_alloc ? " on heap-allocated memory" : ""));
        } else if ((calls_alloc || calls_free) && af.instruction_count <= 14 && af.callee_rvas.size() <= 2) {
            af.behavior = FunctionBehavior::MemoryAllocator;
            af.confidence = 0.88;
            af.reasons.push_back("Thin wrapper (" + std::to_string(af.instruction_count) +
                                 " insns) forwarding directly to heap allocator/deallocator");
        } else if (af.instruction_count <= 8 && af.callee_rvas.empty() &&
                   (this_field_reads + this_field_writes) >= 1 && (this_field_reads + this_field_writes) <= 2) {
            af.behavior = FunctionBehavior::Accessor;
            af.confidence = 0.88;
            af.reasons.push_back("Compact leaf routine (" + std::to_string(af.instruction_count) +
                                 " insns, 0 calls) performing direct [this + offset] field access");
        } else if (bitwise_hash_ops >= 2 && this_field_reads >= 1) {
            af.behavior = FunctionBehavior::SerializerOrHasher;
            af.confidence = 0.82;
            af.reasons.push_back("Bitwise shift/XOR state accumulation (" + std::to_string(bitwise_hash_ops) +
                                 " bit-mix ops) over object fields");
        } else if (sse_math_ops >= 2 && this_field_writes >= 1) {
            af.behavior = FunctionBehavior::FrameUpdateTick;
            af.confidence = 0.84;
            af.reasons.push_back("Executes " + std::to_string(sse_math_ops) +
                                 " SSE scalar float/double arithmetic updates on [this + offset] state");
        } else if (indirect_vcalls >= 1 || backward_branches >= 1) {
            af.behavior = FunctionBehavior::DispatcherManager;
            af.confidence = 0.78;
            if (indirect_vcalls >= 1) {
                af.reasons.push_back("Dispatches " + std::to_string(indirect_vcalls) + " indirect virtual call(s) on managed object pointer(s)");
            }
            if (backward_branches >= 1) {
                af.reasons.push_back("Contains " + std::to_string(backward_branches) + " iteration loop(s)");
            }
        } else if (this_field_writes >= 3 && backward_branches == 0) {
            af.behavior = FunctionBehavior::Initializer;
            af.confidence = 0.76;
            af.reasons.push_back("Writes " + std::to_string(this_field_writes) + " object state fields without loops");
        } else {
            af.behavior = FunctionBehavior::Unknown;
            af.confidence = 0.50;
            af.reasons.push_back(std::to_string(af.instruction_count) + " instructions, " +
                                 std::to_string(af.callee_rvas.size()) + " direct call(s)");
        }

        model.functions.push_back(std::move(af));
    }

    // 5. Materialize Globals & back-link Caller RVAs + String->Class Semantic Hints
    for (auto& [_, g] : globals_map) {
        model.globals.push_back(std::move(g));
    }

    model.rebuild_indices();

    for (const auto& fn : model.functions) {
        for (uint32_t callee : fn.callee_rvas) {
            if (auto* target_fn = model.find_function_mut(callee)) {
                if (std::find(target_fn->caller_rvas.begin(), target_fn->caller_rvas.end(), fn.rva) == target_fn->caller_rvas.end()) {
                    target_fn->caller_rvas.push_back(fn.rva);
                }
            }
        }
    }

    // Associate strings with classes via referencing functions
    for (auto& ds : model.strings) {
        for (uint32_t fn_rva : ds.xref_func_rvas) {
            if (const auto* fn = model.find_function(fn_rva)) {
                if (!fn->attributed_class_key.empty()) {
                    if (std::find(ds.associated_class_keys.begin(), ds.associated_class_keys.end(), fn->attributed_class_key) ==
                        ds.associated_class_keys.end()) {
                        ds.associated_class_keys.push_back(fn->attributed_class_key);
                    }
                    if (auto* cls = model.find_class(fn->attributed_class_key)) {
                        if (cls->semantic_hints.size() < 8) {
                            cls->semantic_hints.push_back("String in " + fn->name + ": \"" + ds.value + "\"");
                        }
                    }
                }
            }
        }
    }

    // Sort strings so referenced & high-relevance subsystem leads appear at the top!
    std::sort(model.strings.begin(), model.strings.end(), [](const DiscoveredString& a, const DiscoveredString& b) {
        const bool ax = !a.xref_func_rvas.empty();
        const bool bx = !b.xref_func_rvas.empty();
        if (ax != bx) return ax > bx;
        if (std::abs(a.relevance - b.relevance) > 1e-3) return a.relevance > b.relevance;
        return a.rva < b.rva;
    });

    // 6. Apply interprocedural constructor-parameter -> pointer-field resolution
    for (const auto& [ctor_rva, arg_to_cls] : ctor_arg_class_hints) {
        auto off_map_it = ctor_arg_stored_to_offset.find(ctor_rva);
        if (off_map_it == ctor_arg_stored_to_offset.end()) continue;
        auto owner_it = ctor_rva_to_class.find(ctor_rva);
        if (owner_it == ctor_rva_to_class.end()) continue;

        if (auto* owner_cls = model.find_class(owner_it->second)) {
            for (const auto& [arg_reg, passed_cls_key] : arg_to_cls) {
                auto foff_it = off_map_it->second.find(arg_reg);
                if (foff_it == off_map_it->second.end()) continue;
                const uint32_t foff = foff_it->second;
                for (auto& fld : owner_cls->fields) {
                    if (fld.offset == foff && fld.size == pe.pointer_size()) {
                        fld.pointed_class_key = passed_cls_key;
                        fld.type_certainty = "High (Interprocedural ctor arg)";
                        fld.confidence = std::max(fld.confidence, 0.90);
                        add_class_relation(
                            owner_cls->key, passed_cls_key,
                            RelationKind::HoldsPointer, ctor_rva, foff,
                            "+0x" + format_rva_hex(foff).substr(2),
                            "Constructor @ " + format_rva_hex(ctor_rva) +
                                " stores interprocedurally-passed instance pointer into [this + " +
                                format_rva_hex(foff) + "]");
                    }
                }
            }
        }
    }

    // Also add explicit Inheritance relations to `model.class_relations` for unified querying
    for (const auto& cls : model.classes) {
        for (const auto& b : cls.base_classes) {
            if (b.is_direct && model.find_class(b.class_key) != nullptr) {
                model.class_relations.push_back(ClassRelation{
                    cls.key, b.class_key, RelationKind::Inherits, 0,
                    static_cast<uint32_t>(std::max(0, b.offset)),
                    b.is_virtual ? "virtual base" : (b.offset > 0 ? ("+" + format_rva_hex(b.offset)) : "primary base"),
                    b.is_virtual
                        ? ("RTTI BaseClassDescriptor virtual base (pdisp=" + std::to_string(b.vbtable_ptr_offset) + ")")
                        : ("RTTI BaseClassDescriptor direct base at subobject offset +" + format_rva_hex(static_cast<uint32_t>(std::max(0, b.offset))))
                });
            }
        }
    }

    // 7. Compute honest, transparent 4-axis confidence scores
    recompute_confidence_scores(session);

    session.log("[Intelligence] Classified " + std::to_string(model.functions.size()) +
                " functions, mapped " + std::to_string(model.xrefs.size()) + " cross-references, " +
                std::to_string(model.globals.size()) + " globals, and " +
                std::to_string(model.strings.size()) + " string leads.");
}

void IntelligenceAnalyzer::recompute_confidence_scores(AnalysisSession& session) {
    const uint32_t ptr_sz = session.model.binary.pointer_size;

    for (auto& cls : session.model.classes) {
        ConfidenceBreakdown cb;

        // Axis 1: Identity & Hierarchy
        if (cls.sources & Evidence_PDB) {
            cb.identity_score = 1.0;
            cb.reasons.push_back("Identity (100%): Confirmed by PDB UDT symbol definition.");
        } else if (cls.has_rtti) {
            cb.identity_score = 0.95;
            cb.reasons.push_back("Identity (95%): Verified via RTTI TypeDescriptor & ClassHierarchyDescriptor.");
        } else {
            cb.identity_score = 0.45;
            cb.reasons.push_back("Identity (45%): Synthetic class inferred without RTTI metadata.");
        }

        // Axis 2: VTable & Method Attribution
        bool has_real_vt = false;
        size_t slot_total = 0;
        for (size_t vti : cls.vtable_indices) {
            if (session.model.vtables[vti].rva != 0) {
                has_real_vt = true;
                slot_total += session.model.vtables[vti].methods.size();
            }
        }
        if (has_real_vt) {
            cb.vtable_score = (cls.sources & Evidence_PDB) ? 1.0 : 0.94;
            cb.reasons.push_back("VTable (" + std::to_string(static_cast<int>(cb.vtable_score * 100)) +
                                 "%): Mapped " + std::to_string(slot_total) + " relocated virtual slot(s) in .rdata.");
        } else if (!cls.vtable_indices.empty()) {
            cb.vtable_score = 0.60;
            cb.reasons.push_back("VTable (60%): Standalone vtable stripped/inlined; synthesized from derived MI subobject.");
        } else {
            cb.vtable_score = 0.0;
            cb.reasons.push_back("VTable (0%): No executable vtable found in image.");
        }

        // Axis 3: Object Size (`sizeof`) — NEVER claim confidence when `sizeof == 0`!
        if (cls.inferred_size == 0) {
            cb.size_score = 0.0;
            cb.reasons.push_back("Size (0% — UNKNOWN): No sized-delete, allocation site, or member access observed.");
        } else if (cls.sources & Evidence_PDB) {
            cb.size_score = 1.0;
            cb.reasons.push_back("Size (100%): Exact sizeof=" + format_rva_hex(cls.inferred_size) + " from PDB.");
        } else if (cls.sources & Evidence_SizedDelete) {
            cb.size_score = 0.95;
            cb.reasons.push_back("Size (95%): Exact sizeof=" + format_rva_hex(cls.inferred_size) +
                                 " passed to C++14 sized operator delete.");
        } else if (cls.sources & Evidence_OperatorNew) {
            cb.size_score = 0.90;
            cb.reasons.push_back("Size (90%): Allocation size " + format_rva_hex(cls.inferred_size) +
                                 " passed to operator new() before constructor.");
        } else {
            cb.size_score = 0.45;
            cb.reasons.push_back("Size (45% — Lower Bound): Estimated >= " + format_rva_hex(cls.inferred_size) +
                                 " from highest observed field offset; unaccessed tail fields may exist.");
        }

        // Axis 4: Member Layout & Type Certainty
        uint32_t base_footprint = cls.vtable_indices.empty() ? 0u : ptr_sz;
        for (const auto& b : cls.base_classes) {
            if (b.is_direct && !b.is_virtual) {
                if (const auto* bc = session.model.find_class(b.class_key)) {
                    base_footprint = std::max(base_footprint, static_cast<uint32_t>(b.offset) + bc->inferred_size);
                }
            }
        }

        if (cls.sources & Evidence_PDB) {
            cb.layout_score = 1.0;
            cb.reasons.push_back("Layout (100%): Member names, offsets, and C++ types verified via PDB.");
        } else if (cls.inferred_size > 0 && cls.inferred_size <= base_footprint) {
            cb.layout_score = 0.90;
            cb.reasons.push_back("Layout (90%): Pure interface / empty derived payload (no room for hidden fields).");
        } else if (!cls.fields.empty()) {
            uint32_t covered_bytes = 0;
            double avg_field_conf = 0.0;
            for (const auto& f : cls.fields) {
                covered_bytes += f.size;
                avg_field_conf += f.confidence;
            }
            avg_field_conf /= static_cast<double>(cls.fields.size());
            const uint32_t own_span = (cls.inferred_size > base_footprint)
                                          ? (cls.inferred_size - base_footprint)
                                          : covered_bytes;
            const double coverage = own_span > 0
                                        ? std::min(1.0, static_cast<double>(covered_bytes) / static_cast<double>(own_span))
                                        : 0.5;
            cb.layout_score = std::clamp(0.45 * coverage + 0.55 * avg_field_conf, 0.25, 0.94);
            cb.reasons.push_back("Layout (" + std::to_string(static_cast<int>(cb.layout_score * 100 + 0.5)) +
                                 "%): Observed " + std::to_string(cls.fields.size()) + " field(s) covering " +
                                 std::to_string(covered_bytes) + "/" + std::to_string(own_span) + " own payload bytes.");
        } else if (cls.inferred_size > base_footprint) {
            cb.layout_score = 0.15;
            cb.reasons.push_back("Layout (15%): Payload has " + std::to_string(cls.inferred_size - base_footprint) +
                                 " unmapped byte(s) with 0 direct field accesses observed.");
        } else {
            cb.layout_score = 0.0;
            cb.reasons.push_back("Layout (0%): No member layout evidence observed.");
        }

        cls.confidence_breakdown = std::move(cb);
        cls.overall_confidence =
            0.25 * cls.confidence_breakdown.identity_score +
            0.20 * cls.confidence_breakdown.vtable_score +
            0.30 * cls.confidence_breakdown.size_score +
            0.25 * cls.confidence_breakdown.layout_score;
    }
}

} // namespace archaeologist

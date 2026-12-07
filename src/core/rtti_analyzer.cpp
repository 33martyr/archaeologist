#include "archaeologist/rtti_analyzer.hpp"
#include "archaeologist/demangler.hpp"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace archaeologist {

namespace {

constexpr uint32_t CHD_MULTINH = 0x01;
constexpr uint32_t CHD_VIRTINH = 0x02;
constexpr uint32_t BCD_PRIVORPROTBASE = 0x08;
constexpr uint32_t BCD_VBOFCONTOBJ = 0x10;
constexpr uint32_t BCD_HASPCHD = 0x40;

struct ParsedCOL {
    uint32_t col_rva = 0;
    uint32_t signature = 0;
    uint32_t offset = 0;
    uint32_t cd_offset = 0;
    uint32_t type_desc_rva = 0;
    uint32_t chd_rva = 0;
    std::string raw_type_name;
};

std::optional<uint32_t> decode_rtti_ref(const PEImage& pe, uint32_t raw_val) {
    if (raw_val == 0) return std::nullopt;
    if (pe.is_64bit()) {
        if (raw_val < pe.image_size()) return raw_val;
        return std::nullopt;
    } else {
        return pe.va_to_rva(static_cast<uint64_t>(raw_val));
    }
}

std::optional<std::string> read_type_descriptor_name(const PEImage& pe, uint32_t td_rva) {
    if (!pe.is_rdata_or_data_rva(td_rva)) return std::nullopt;
    const uint32_t name_off = pe.pointer_size() * 2u; // pVFTable + spare
    auto s = pe.read_cstring(td_rva + name_off, 512);
    if (!s || s->size() < 5) return std::nullopt;
    if (!s->starts_with(".?AV") && !s->starts_with(".?AU") && !s->starts_with(".?AT")) {
        return std::nullopt;
    }
    return s;
}

std::optional<ParsedCOL> try_parse_col(const PEImage& pe, uint32_t col_rva) {
    if (!pe.is_rdata_or_data_rva(col_rva)) return std::nullopt;
    const size_t min_bytes = pe.is_64bit() ? 24u : 20u;
    if (!pe.ptr_at_rva(col_rva, min_bytes)) return std::nullopt;

    const uint32_t sig = pe.read_u32(col_rva).value_or(0xFFFFFFFFu);
    if (pe.is_64bit()) {
        if (sig != 1u) return std::nullopt;
        const uint32_t self_rva = pe.read_u32(col_rva + 20).value_or(0);
        if (self_rva != col_rva) return std::nullopt;
    } else {
        if (sig != 0u) return std::nullopt;
    }

    const uint32_t offset = pe.read_u32(col_rva + 4).value_or(0);
    const uint32_t cd_offset = pe.read_u32(col_rva + 8).value_or(0);
    if (offset > 0x1000000u || cd_offset > 0x1000000u) return std::nullopt;

    auto td_rva = decode_rtti_ref(pe, pe.read_u32(col_rva + 12).value_or(0));
    auto chd_rva = decode_rtti_ref(pe, pe.read_u32(col_rva + 16).value_or(0));
    if (!td_rva || !chd_rva || !pe.is_rdata_or_data_rva(*chd_rva)) return std::nullopt;

    auto raw_name = read_type_descriptor_name(pe, *td_rva);
    if (!raw_name) return std::nullopt;

    // Validate ClassHierarchyDescriptor header
    const uint32_t num_bases = pe.read_u32(*chd_rva + 8).value_or(0);
    auto bca_rva = decode_rtti_ref(pe, pe.read_u32(*chd_rva + 12).value_or(0));
    if (num_bases == 0 || num_bases > 512 || !bca_rva || !pe.is_rdata_or_data_rva(*bca_rva)) {
        return std::nullopt;
    }

    ParsedCOL out;
    out.col_rva = col_rva;
    out.signature = sig;
    out.offset = offset;
    out.cd_offset = cd_offset;
    out.type_desc_rva = *td_rva;
    out.chd_rva = *chd_rva;
    out.raw_type_name = std::move(*raw_name);
    return out;
}

ReconstructedClass& ensure_rtti_class(AnalysisModel& model, const std::string& raw_rtti_name, uint32_t ptr_size) {
    auto it = model.class_index_by_key.find(raw_rtti_name);
    if (it != model.class_index_by_key.end()) {
        return model.classes[it->second];
    }

    DemangledTypeInfo dem = Demangler::demangle_rtti_type(raw_rtti_name);
    ReconstructedClass cls;
    cls.key = raw_rtti_name;
    cls.raw_rtti_name = raw_rtti_name;
    cls.has_rtti = true;
    cls.is_struct = dem.is_struct;
    cls.inferred_alignment = ptr_size;
    cls.sources = Evidence_RTTI;
    cls.overall_confidence = 0.85;

    if (dem.valid) {
        cls.full_demangled_name = dem.full_name;
        cls.namespace_name = dem.namespace_name;
        cls.short_name = dem.short_name;
    } else {
        cls.full_demangled_name = sanitize_cpp_identifier(raw_rtti_name, "Class_RTTI");
        cls.short_name = cls.full_demangled_name;
    }
    cls.domain = classify_class_domain(cls.full_demangled_name);

    const size_t idx = model.classes.size();
    model.classes.push_back(std::move(cls));
    model.class_index_by_key[raw_rtti_name] = idx;
    return model.classes[idx];
}

// Recursively parses a ClassHierarchyDescriptor so abstract/inlined base classes also get full hierarchy nodes
void populate_hierarchy_from_chd(
    const PEImage& pe,
    AnalysisModel& model,
    const std::string& raw_type_name,
    uint32_t chd_rva,
    std::unordered_set<std::string>& visited_chd) {
    if (visited_chd.contains(raw_type_name)) return;
    visited_chd.insert(raw_type_name);

    ensure_rtti_class(model, raw_type_name, pe.pointer_size());

    const uint32_t chd_attrs = pe.read_u32(chd_rva + 4).value_or(0);
    const uint32_t num_bases = pe.read_u32(chd_rva + 8).value_or(0);
    auto bca_rva = decode_rtti_ref(pe, pe.read_u32(chd_rva + 12).value_or(0));
    if (!bca_rva || num_bases == 0 || num_bases > 512) return;

    struct RawBCD {
        std::string raw_name;
        uint32_t num_contained = 0;
        int32_t mdisp = 0;
        int32_t pdisp = -1;
        int32_t vdisp = 0;
        uint32_t attrs = 0;
        std::optional<uint32_t> sub_chd_rva;
    };

    std::vector<RawBCD> bcds;
    bcds.reserve(num_bases);

    for (uint32_t i = 0; i < num_bases; ++i) {
        auto bcd_rva = decode_rtti_ref(pe, pe.read_u32(*bca_rva + i * 4u).value_or(0));
        if (!bcd_rva || !pe.ptr_at_rva(*bcd_rva, 24)) break;

        auto base_td = decode_rtti_ref(pe, pe.read_u32(*bcd_rva).value_or(0));
        if (!base_td) break;
        auto base_name = read_type_descriptor_name(pe, *base_td);
        if (!base_name) break;

        RawBCD entry;
        entry.raw_name = *base_name;
        entry.num_contained = pe.read_u32(*bcd_rva + 4).value_or(0);
        entry.mdisp = pe.read_i32(*bcd_rva + 8).value_or(0);
        entry.pdisp = pe.read_i32(*bcd_rva + 12).value_or(-1);
        entry.vdisp = pe.read_i32(*bcd_rva + 16).value_or(0);
        entry.attrs = pe.read_u32(*bcd_rva + 20).value_or(0);
        if ((entry.attrs & BCD_HASPCHD) != 0 && pe.ptr_at_rva(*bcd_rva, 28)) {
            entry.sub_chd_rva = decode_rtti_ref(pe, pe.read_u32(*bcd_rva + 24).value_or(0));
        }
        bcds.push_back(std::move(entry));
    }

    // Ensure every base class exists as a node in the model (and recursively parse its CHD if available)
    for (size_t i = 1; i < bcds.size(); ++i) {
        ensure_rtti_class(model, bcds[i].raw_name, pe.pointer_size());
        if (bcds[i].sub_chd_rva.has_value()) {
            populate_hierarchy_from_chd(pe, model, bcds[i].raw_name, *bcds[i].sub_chd_rva, visited_chd);
        }
    }

    // Compute which entries in bcds[1..N-1] are DIRECT bases using pre-order subtree skip:
    // bcds[0] is the class itself; starting at idx = 1, bcds[idx] is a direct base and covers `num_contained` descendants.
    std::unordered_set<size_t> direct_indices;
    size_t cursor = 1;
    while (cursor < bcds.size()) {
        direct_indices.insert(cursor);
        cursor += 1u + static_cast<size_t>(bcds[cursor].num_contained);
    }

    // Re-fetch pointer after any vector reallocations inside model.classes
    ReconstructedClass* cls = model.find_class(raw_type_name);
    if (!cls) return;

    cls->has_multiple_inheritance = (chd_attrs & CHD_MULTINH) != 0;
    cls->has_virtual_inheritance = (chd_attrs & CHD_VIRTINH) != 0;
    cls->base_classes.clear();

    std::unordered_set<std::string> seen_direct_virtual;
    for (size_t i = 1; i < bcds.size(); ++i) {
        const auto& b = bcds[i];
        const auto* base_cls = model.find_class(b.raw_name);

        BaseClassRef ref;
        ref.class_key = b.raw_name;
        ref.display_name = base_cls ? base_cls->full_demangled_name : b.raw_name;
        ref.offset = b.mdisp;
        ref.vbtable_ptr_offset = b.pdisp;
        ref.vbtable_index_offset = b.vdisp;
        ref.is_virtual = (b.pdisp != -1) || ((b.attrs & BCD_VBOFCONTOBJ) != 0);
        if (ref.is_virtual) {
            cls->has_virtual_inheritance = true;
        }
        ref.is_direct = direct_indices.contains(i);
        ref.access = (b.attrs & BCD_PRIVORPROTBASE) ? "protected" : "public";

        if (ref.is_direct && ref.is_virtual) {
            if (seen_direct_virtual.contains(ref.class_key)) {
                ref.is_direct = false;
            } else {
                seen_direct_virtual.insert(ref.class_key);
            }
        }
        cls->base_classes.push_back(std::move(ref));
    }
}

} // namespace

void RTTIAnalyzer::analyze(const PEImage& pe, AnalysisSession& session) {
    auto& model = session.model;
    const uint32_t ptr_size = pe.pointer_size();

    // Map exported vtable symbols (`??_7...`) if present
    std::unordered_map<uint32_t, std::string> exported_vtables;
    for (const auto& exp : pe.exports()) {
        if (exp.name.starts_with("??_7")) {
            exported_vtables[exp.rva] = exp.name;
        }
    }

    // Step 1: Find all RTTI Complete Object Locator references in readable data sections
    struct CandidateVTable {
        uint32_t vtable_rva = 0;
        ParsedCOL col;
    };
    std::vector<CandidateVTable> candidates;
    std::unordered_set<uint32_t> col_meta_slot_rvas;

    for (const auto& sec : pe.sections()) {
        if (!sec.is_readable() || sec.is_executable()) continue;
        const uint32_t span = std::min(sec.raw_size, sec.virtual_size > 0 ? sec.virtual_size : sec.raw_size);
        if (span < ptr_size * 2u) continue;

        for (uint32_t off = 0; off + ptr_size * 2u <= span; off += ptr_size) {
            const uint32_t meta_rva = sec.virtual_address + off;
            if (pe.has_relocations() && !pe.is_relocated_rva(meta_rva)) continue;

            auto col_ptr_rva = pe.read_ptr_as_rva(meta_rva);
            if (!col_ptr_rva) continue;

            auto parsed_col = try_parse_col(pe, *col_ptr_rva);
            if (!parsed_col) continue;

            const uint32_t vt_rva = meta_rva + ptr_size;
            if (pe.has_relocations() && !pe.is_relocated_rva(vt_rva)) continue;
            auto first_fn = pe.read_ptr_as_rva(vt_rva);
            if (!first_fn || !pe.is_code_rva(*first_fn)) continue;

            col_meta_slot_rvas.insert(meta_rva);
            candidates.push_back(CandidateVTable{vt_rva, std::move(*parsed_col)});
        }
    }

    // Step 2: Populate full class hierarchy from every discovered CHD
    std::unordered_set<std::string> visited_chd;
    for (const auto& cand : candidates) {
        populate_hierarchy_from_chd(pe, model, cand.col.raw_type_name, cand.col.chd_rva, visited_chd);
    }

    // Step 3: Extract VTable slot arrays
    std::unordered_set<uint32_t> claimed_vtable_slots;
    for (const auto& cand : candidates) {
        VTableInfo vt;
        vt.rva = cand.vtable_rva;
        vt.col_rva = cand.col.col_rva;
        vt.owner_class_key = cand.col.raw_type_name;
        vt.subobject_offset = cand.col.offset;
        vt.confidence = 0.95;
        vt.sources = Evidence_RTTI | Evidence_VTableScan;
        if (exported_vtables.contains(vt.rva)) {
            vt.sources |= Evidence_PEExport;
        }

        for (uint32_t slot = 0; slot < 512; ++slot) {
            const uint32_t slot_rva = cand.vtable_rva + slot * ptr_size;
            if (slot > 0 && col_meta_slot_rvas.contains(slot_rva)) break;
            if (slot > 0 && exported_vtables.contains(slot_rva)) break;
            if (pe.has_relocations() && !pe.is_relocated_rva(slot_rva)) break;

            auto fn_rva = pe.read_ptr_as_rva(slot_rva);
            if (!fn_rva || !pe.is_code_rva(*fn_rva)) break;

            claimed_vtable_slots.insert(slot_rva);

            VirtualMethod vm;
            vm.slot_index = slot;
            vm.vtable_rva = vt.rva;
            vm.raw_entry_rva = *fn_rva;
            vm.target_rva = *fn_rva;
            vm.inferred_name = "Function_" + format_rva_hex(*fn_rva);
            vm.sources = Evidence_RTTI | Evidence_VTableScan;
            vm.confidence = 0.75;

            // Check if target is _purecall import thunk
            if (const auto* imp = pe.resolve_import_target(*fn_rva)) {
                if (Demangler::is_purecall_symbol(imp->function_name)) {
                    vm.is_pure_virtual = true;
                    vm.inferred_name = "PureVirtual_" + std::to_string(slot);
                    vm.confidence = 0.95;
                }
            }

            // Enrich if exported C++ method
            auto exp_it = pe.exports_by_rva().find(*fn_rva);
            if (exp_it != pe.exports_by_rva().end()) {
                vm.mangled_name = exp_it->second;
                auto dem_sym = Demangler::demangle_symbol(exp_it->second);
                if (dem_sym.valid && !dem_sym.function_name.empty()) {
                    vm.inferred_name = dem_sym.function_name;
                    if (!dem_sym.return_type.empty()) vm.return_type = dem_sym.return_type;
                    vm.params = dem_sym.params;
                    vm.is_destructor = dem_sym.is_destructor;
                    vm.is_deleting_destructor = dem_sym.is_deleting_destructor;
                    vm.sources |= Evidence_PEExport;
                    vm.confidence = 0.98;
                }
            }

            vt.methods.push_back(std::move(vm));
        }

        if (!vt.methods.empty()) {
            ReconstructedClass* owner = model.find_class(vt.owner_class_key);
            if (owner && vt.subobject_offset > 0) {
                for (const auto& b : owner->base_classes) {
                    if (b.offset == static_cast<int32_t>(vt.subobject_offset) && b.is_direct) {
                        vt.for_base_name = b.display_name;
                        break;
                    }
                }
                if (vt.for_base_name.empty()) {
                    for (const auto& b : owner->base_classes) {
                        if (b.offset == static_cast<int32_t>(vt.subobject_offset)) {
                            vt.for_base_name = b.display_name;
                            break;
                        }
                    }
                }
            }

            const size_t vt_idx = model.vtables.size();
            model.vtables.push_back(std::move(vt));
            if (owner) {
                owner->vtable_indices.push_back(vt_idx);
                owner->sources |= Evidence_VTableScan;
            }
        }
    }

    // Step 3B: Conservative `/GR-` (No-RTTI) VTable Recovery
    // Only accepts an unclaimed `.rdata` relocated code-pointer array if `.text` contains an explicit
    // vptr installation (`lea reg, [rip + table]; mov [obj_reg + 0], reg`), avoiding switch-table false positives.
    uint32_t nortti_classes_found = 0;
    if (pe.is_64bit()) {
        ZydisDecoder dec{};
        ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

        std::unordered_set<uint32_t> existing_vt_rvas;
        for (const auto& vt : model.vtables) {
            if (vt.rva != 0) existing_vt_rvas.insert(vt.rva);
        }

        auto is_candidate_vtable_head = [&](uint32_t rva) -> bool {
            if (rva == 0 || (rva % ptr_size) != 0) return false;
            if (existing_vt_rvas.contains(rva) || claimed_vtable_slots.contains(rva) || col_meta_slot_rvas.contains(rva)) return false;
            if (!pe.is_rdata_or_data_rva(rva)) return false;
            if (pe.has_relocations() && !pe.is_relocated_rva(rva)) return false;
            auto fn0 = pe.read_ptr_as_rva(rva);
            return fn0.has_value() && pe.is_code_rva(*fn0);
        };

        std::set<uint32_t> verified_nortti_vt_rvas;
        auto scan_range_for_vptr_stores = [&](uint32_t begin_rva, uint32_t end_rva) {
            uint32_t cur = begin_rva;
            const uint32_t lim = std::min(end_rva, begin_rva + 0x500u);
            std::unordered_map<ZydisRegister, uint32_t> reg_cand_vt;

            for (int step = 0; step < 180 && cur < lim; ++step) {
                const uint8_t* p = pe.ptr_at_rva(cur, 1);
                if (!p) break;
                ZydisDecodedInstruction insn{};
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, lim - cur), &insn, ops))) break;

                if (insn.mnemonic == ZYDIS_MNEMONIC_LEA && insn.operand_count_visible == 2 &&
                    ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].mem.base == ZYDIS_REGISTER_RIP) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[1], pe.image_base() + cur, &va))) {
                        if (auto trva = pe.va_to_rva(va); trva && is_candidate_vtable_head(*trva)) {
                            reg_cand_vt[ops[0].reg.value] = *trva;
                        } else {
                            reg_cand_vt.erase(ops[0].reg.value);
                        }
                    }
                } else if (insn.mnemonic == ZYDIS_MNEMONIC_MOV && insn.operand_count_visible == 2 &&
                           ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                           ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    auto it = reg_cand_vt.find(ops[1].reg.value);
                    const int64_t disp = ops[0].mem.disp.has_displacement ? ops[0].mem.disp.value : 0;
                    if (it != reg_cand_vt.end() && ops[0].mem.index == ZYDIS_REGISTER_NONE &&
                        ops[0].mem.base != ZYDIS_REGISTER_RSP && disp == 0) {
                        verified_nortti_vt_rvas.insert(it->second);
                    }
                } else if (insn.mnemonic == ZYDIS_MNEMONIC_CALL) {
                    reg_cand_vt.clear();
                }

                if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
                cur += insn.length;
            }
        };

        for (const auto& [b, e] : pe.runtime_functions()) {
            scan_range_for_vptr_stores(b, e);
        }
        for (const auto& exp : pe.exports()) {
            if (pe.is_code_rva(exp.rva)) scan_range_for_vptr_stores(exp.rva, exp.rva + 0x200u);
        }
        // Also harvest direct CALL rel32 targets (for leaf `/GR-` constructors omitted from .pdata!)
        for (const auto& [b, e] : pe.runtime_functions()) {
            uint32_t cur = b;
            const uint32_t lim = std::min(e, b + 0x300u);
            for (int s = 0; s < 100 && cur < lim; ++s) {
                const uint8_t* p = pe.ptr_at_rva(cur, 1);
                if (!p) break;
                ZydisDecodedInstruction insn{};
                ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, p, std::min<size_t>(16, lim - cur), &insn, ops))) break;
                if (insn.mnemonic == ZYDIS_MNEMONIC_CALL && insn.operand_count_visible >= 1 &&
                    ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    ZyanU64 va = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &ops[0], pe.image_base() + cur, &va))) {
                        if (auto trva = pe.va_to_rva(va); trva && pe.is_code_rva(*trva) && !pe.runtime_functions().contains(*trva)) {
                            scan_range_for_vptr_stores(*trva, *trva + 0x120u);
                        }
                    }
                }
                if (insn.mnemonic == ZYDIS_MNEMONIC_RET || insn.mnemonic == ZYDIS_MNEMONIC_INT3) break;
                cur += insn.length;
            }
        }

        for (uint32_t vt_rva : verified_nortti_vt_rvas) {
            if (claimed_vtable_slots.contains(vt_rva)) continue;
            VTableInfo vt;
            vt.rva = vt_rva;
            vt.col_rva = 0;
            const std::string synth_name = "AnonClass_" + format_rva_hex(vt_rva);
            vt.owner_class_key = synth_name;
            vt.subobject_offset = 0;
            vt.confidence = 0.65;
            vt.sources = Evidence_VTableScan | Evidence_Disassembly;

            for (uint32_t slot = 0; slot < 256; ++slot) {
                const uint32_t slot_rva = vt_rva + slot * ptr_size;
                if (slot > 0 && (col_meta_slot_rvas.contains(slot_rva) ||
                                 verified_nortti_vt_rvas.contains(slot_rva) ||
                                 existing_vt_rvas.contains(slot_rva) ||
                                 claimed_vtable_slots.contains(slot_rva))) {
                    break;
                }
                if (pe.has_relocations() && !pe.is_relocated_rva(slot_rva)) break;
                auto fn_rva = pe.read_ptr_as_rva(slot_rva);
                if (!fn_rva || !pe.is_code_rva(*fn_rva)) break;

                claimed_vtable_slots.insert(slot_rva);
                VirtualMethod vm;
                vm.slot_index = slot;
                vm.vtable_rva = vt_rva;
                vm.raw_entry_rva = *fn_rva;
                vm.target_rva = *fn_rva;
                vm.inferred_name = "Function_" + format_rva_hex(*fn_rva);
                vm.sources = Evidence_VTableScan;
                vm.confidence = 0.60;
                if (const auto* imp = pe.resolve_import_target(*fn_rva)) {
                    if (Demangler::is_purecall_symbol(imp->function_name)) {
                        vm.is_pure_virtual = true;
                        vm.inferred_name = "PureVirtual_" + std::to_string(slot);
                    }
                }
                vt.methods.push_back(std::move(vm));
            }

            if (!vt.methods.empty()) {
                ReconstructedClass cls;
                cls.key = synth_name;
                cls.full_demangled_name = synth_name;
                cls.short_name = synth_name;
                cls.has_rtti = false;
                cls.domain = ClassDomain::Application;
                cls.inferred_alignment = ptr_size;
                cls.sources = Evidence_VTableScan | Evidence_Disassembly;
                cls.overall_confidence = 0.50;

                const size_t vt_idx = model.vtables.size();
                model.vtables.push_back(std::move(vt));
                cls.vtable_indices.push_back(vt_idx);

                const size_t cidx = model.classes.size();
                model.classes.push_back(std::move(cls));
                model.class_index_by_key[synth_name] = cidx;
                ++nortti_classes_found;
            }
        }
    }

    // Sort each class's vtables so primary vtable (subobject_offset == 0) comes first
    for (auto& cls : model.classes) {
        std::sort(cls.vtable_indices.begin(), cls.vtable_indices.end(), [&](size_t a, size_t b) {
            if (model.vtables[a].subobject_offset != model.vtables[b].subobject_offset) {
                return model.vtables[a].subobject_offset < model.vtables[b].subobject_offset;
            }
            return model.vtables[a].rva < model.vtables[b].rva;
        });
    }

    // Step 4: Synthesize abstract interface vtables for pure-interface bases whose own vtable was inlined/stripped
    for (size_t ci = 0; ci < model.classes.size(); ++ci) {
        if (!model.classes[ci].vtable_indices.empty()) continue;
        const std::string target_key = model.classes[ci].key;

        // Look for any derived class that has a secondary (or primary) vtable corresponding to this base
        size_t donor_vt_idx = static_cast<size_t>(-1);
        for (const auto& other : model.classes) {
            if (other.key == target_key) continue;
            for (const auto& b : other.base_classes) {
                if (b.class_key == target_key && b.is_direct && b.offset > 0) {
                    for (size_t vti : other.vtable_indices) {
                        if (model.vtables[vti].subobject_offset == static_cast<uint32_t>(b.offset)) {
                            donor_vt_idx = vti;
                            break;
                        }
                    }
                }
            }
            if (donor_vt_idx != static_cast<size_t>(-1)) break;
        }

        if (donor_vt_idx != static_cast<size_t>(-1)) {
            const auto& donor = model.vtables[donor_vt_idx];
            VTableInfo synth;
            synth.rva = 0; // Synthetic abstract vtable
            synth.owner_class_key = target_key;
            synth.subobject_offset = 0;
            synth.confidence = 0.78;
            synth.sources = Evidence_RTTI;

            for (uint32_t s = 0; s < donor.methods.size(); ++s) {
                VirtualMethod vm;
                vm.slot_index = s;
                vm.vtable_rva = 0;
                vm.is_pure_virtual = true;
                vm.inferred_name = "InterfaceSlot_" + std::to_string(s);
                vm.return_type = donor.methods[s].return_type;
                vm.params = donor.methods[s].params;
                vm.confidence = 0.72;
                vm.sources = Evidence_RTTI;
                synth.methods.push_back(std::move(vm));
            }
            const size_t new_vt_idx = model.vtables.size();
            model.vtables.push_back(std::move(synth));
            model.classes[ci].vtable_indices.push_back(new_vt_idx);
        }
    }

    // Step 5: Mark inherited unmodified virtual methods by comparing derived primary vtables against primary base vtables
    for (auto& cls : model.classes) {
        if (cls.vtable_indices.empty()) continue;
        VTableInfo& primary_vt = model.vtables[cls.vtable_indices.front()];
        if (primary_vt.subobject_offset != 0 || primary_vt.rva == 0) continue;

        // Find primary direct base at offset 0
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
            if (primary_vt.methods[s].raw_entry_rva == base_vt.methods[s].raw_entry_rva &&
                primary_vt.methods[s].raw_entry_rva != 0) {
                primary_vt.methods[s].is_inherited_unmodified = true;
            }
        }
    }

    model.rebuild_indices();

    session.log("[RTTI] Discovered " + std::to_string(model.classes.size() - nortti_classes_found) +
                " RTTI classes, " + std::to_string(nortti_classes_found) +
                " no-RTTI (/GR-) vtable classes, and " + std::to_string(model.vtables.size()) + " vtables.");
}

} // namespace archaeologist

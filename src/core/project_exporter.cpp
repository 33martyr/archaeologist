#include "archaeologist/project_exporter.hpp"
#include "archaeologist/demangler.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <unordered_set>

namespace archaeologist {

namespace {

std::vector<std::string> split_namespace_parts(const std::string& ns) {
    std::vector<std::string> parts;
    if (ns.empty()) return parts;
    size_t start = 0;
    while (start < ns.size()) {
        size_t pos = ns.find("::", start);
        std::string token = (pos == std::string::npos) ? ns.substr(start) : ns.substr(start, pos - start);
        token = sanitize_cpp_identifier(token, "ns");
        if (!token.empty()) parts.push_back(token);
        if (pos == std::string::npos) break;
        start = pos + 2;
    }
    return parts;
}

std::string qualified_cpp_name(const AnalysisSession& session, const ReconstructedClass& cls) {
    const auto ns_parts = split_namespace_parts(session.effective_namespace(cls));
    std::string out;
    for (const auto& p : ns_parts) {
        out += p + "::";
    }
    out += ProjectExporter::cpp_safe_class_name(session, cls);
    return out;
}

// Formats `float[4]` + `m_pos` -> `float m_pos[4]` for valid C++ syntax
std::string format_field_decl(const std::string& raw_type, const std::string& field_name) {
    const size_t bracket = raw_type.find('[');
    if (bracket != std::string::npos && raw_type.back() == ']') {
        return raw_type.substr(0, bracket) + " " + field_name + raw_type.substr(bracket);
    }
    return raw_type + " " + field_name;
}

// Sanitizes unknown/unreconstructed UDT references in inferred types to `void*` or valid names
std::string resolve_safe_cpp_type(
    const AnalysisSession& session,
    const std::string& raw_type,
    std::set<std::string>& referenced_class_keys) {
    if (raw_type.empty()) return "void";
    std::string t = raw_type;
    bool is_ptr = false;
    bool is_ref = false;
    bool is_const = false;

    if (t.starts_with("const ")) {
        is_const = true;
        t = t.substr(6);
    }
    while (!t.empty() && (t.back() == '*' || t.back() == '&' || t.back() == ' ')) {
        if (t.back() == '*') is_ptr = true;
        if (t.back() == '&') is_ref = true;
        t.pop_back();
    }

    static const std::unordered_set<std::string> builtins = {
        "void", "bool", "char", "wchar_t", "short", "int", "long", "float", "double",
        "int8_t", "int16_t", "int32_t", "int64_t",
        "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "uintptr_t"
    };

    const size_t arr_pos = t.find('[');
    const std::string base_t = (arr_pos == std::string::npos) ? t : t.substr(0, arr_pos);
    const std::string arr_suffix = (arr_pos == std::string::npos) ? "" : t.substr(arr_pos);

    if (builtins.contains(base_t)) {
        return raw_type;
    }

    if (const auto* target_cls = session.model.find_class_by_name(base_t)) {
        referenced_class_keys.insert(target_cls->key);
        std::string resolved = (is_const ? "const " : "") + qualified_cpp_name(session, *target_cls) + arr_suffix;
        if (is_ptr) resolved += "*";
        else if (is_ref) resolved += "&";
        return resolved;
    }

    // Unknown external UDT not in reconstructed set: fall back safely so headers compile standalone
    if (is_ptr || is_ref) {
        return is_const ? "const void*" : "void*";
    }
    return "uint64_t" + arr_suffix;
}

std::string html_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default:  out.push_back(c); break;
        }
    }
    return out;
}

struct PreparedMethod {
    const VirtualMethod* vm = nullptr;
    std::string clean_name;
    std::string ret_type;
    std::string params_decl;
    bool is_dtor = false;
    bool is_pure = false;
    bool is_override = false;
};

// Finds the root-most primary base class virtual method that introduced `slot_index`
// so `override` declarations share the exact C++ method name and signature of the base slot.
const VirtualMethod* find_originating_slot_method(
    const AnalysisSession& session,
    const ReconstructedClass& cls,
    uint32_t slot_index) {
    const ReconstructedClass* cur = &cls;
    const VirtualMethod* best = nullptr;

    for (int depth = 0; depth < 32 && cur != nullptr; ++depth) {
        const ReconstructedClass* primary_base = nullptr;
        for (const auto& b : cur->base_classes) {
            if (b.is_direct && !b.is_virtual && b.offset == 0) {
                primary_base = session.model.find_class(b.class_key);
                break;
            }
        }
        if (!primary_base || primary_base->vtable_indices.empty()) break;
        const auto& bvt = session.model.vtables[primary_base->vtable_indices.front()];
        if (bvt.subobject_offset != 0 || slot_index >= bvt.methods.size()) break;
        best = &bvt.methods[slot_index];
        cur = primary_base;
    }
    return best;
}

std::vector<PreparedMethod> collect_class_methods(
    const AnalysisSession& session,
    const ReconstructedClass& cls,
    std::set<std::string>& referenced_class_keys) {
    std::vector<PreparedMethod> result;
    if (cls.vtable_indices.empty()) return result;

    // Determine primary base slot count for `override` annotation
    size_t primary_base_slots = 0;
    for (const auto& b : cls.base_classes) {
        if (b.is_direct && !b.is_virtual && b.offset == 0) {
            if (const auto* bcls = session.model.find_class(b.class_key)) {
                if (!bcls->vtable_indices.empty()) {
                    primary_base_slots = session.model.vtables[bcls->vtable_indices.front()].methods.size();
                }
            }
            break;
        }
    }

    bool emitted_dtor = false;
    std::unordered_set<std::string> used_signatures;

    const std::string cls_cpp_name = ProjectExporter::cpp_safe_class_name(session, cls);

    for (size_t vti_pos = 0; vti_pos < cls.vtable_indices.size(); ++vti_pos) {
        const auto& vt = session.model.vtables[cls.vtable_indices[vti_pos]];
        const bool is_primary_vt = (vt.subobject_offset == 0);

        // Secondary vtables represent overrides of secondary base interfaces; only emit methods
        // that were actually overridden or thunked onto this derived class
        if (!is_primary_vt) {
            for (const auto& vm : vt.methods) {
                if (vm.is_inherited_unmodified || vm.is_destructor || vm.is_deleting_destructor) continue;
                if (!vm.is_adjustor_thunk && vm.sources == (Evidence_RTTI | Evidence_VTableScan)) continue;

                PreparedMethod pm;
                pm.vm = &vm;
                pm.is_pure = vm.is_pure_virtual;
                pm.is_override = false;

                std::string mname = sanitize_cpp_identifier(session.effective_method_name(vm), "Method");
                pm.ret_type = resolve_safe_cpp_type(session, session.effective_method_return_type(vm), referenced_class_keys);

                std::ostringstream poss;
                auto ov_it = session.overlay.methods.find(UserOverlay::make_method_key(vm.vtable_rva, vm.slot_index));
                if (ov_it != session.overlay.methods.end() && !ov_it->second.custom_params_decl.empty()) {
                    poss << ov_it->second.custom_params_decl;
                } else {
                    for (size_t pi = 0; pi < vm.params.size(); ++pi) {
                        if (pi > 0) poss << ", ";
                        poss << resolve_safe_cpp_type(session, vm.params[pi].type, referenced_class_keys)
                             << " " << sanitize_cpp_identifier(vm.params[pi].name, "arg" + std::to_string(pi + 1));
                    }
                }
                pm.params_decl = poss.str();

                std::string sig_key = mname + "(" + pm.params_decl + ")";
                if (used_signatures.contains(sig_key)) continue;
                used_signatures.insert(sig_key);
                pm.clean_name = std::move(mname);
                result.push_back(std::move(pm));
            }
            continue;
        }

        for (const auto& vm : vt.methods) {
            if (vm.is_inherited_unmodified) continue;

            PreparedMethod pm;
            pm.vm = &vm;
            pm.is_dtor = vm.is_destructor || vm.is_deleting_destructor;
            pm.is_pure = vm.is_pure_virtual;
            pm.is_override = (!pm.is_dtor && vm.slot_index < primary_base_slots);

            if (pm.is_dtor) {
                if (emitted_dtor) continue;
                emitted_dtor = true;
                pm.clean_name = "~" + cls_cpp_name;
                pm.is_pure = false;
                result.push_back(std::move(pm));
                continue;
            }

            const VirtualMethod* sig_source = &vm;
            if (pm.is_override) {
                if (const auto* orig = find_originating_slot_method(session, cls, vm.slot_index)) {
                    sig_source = orig;
                }
            }

            std::string raw_mname = session.effective_method_name(*sig_source);
            if (raw_mname.starts_with("~")) {
                if (emitted_dtor) continue;
                emitted_dtor = true;
                pm.is_dtor = true;
                pm.clean_name = "~" + cls_cpp_name;
                result.push_back(std::move(pm));
                continue;
            }

            std::string mname = sanitize_cpp_identifier(raw_mname, "Function_" + format_rva_hex(sig_source->target_rva));
            if (mname == cls_cpp_name) {
                mname += "_Method";
            }
            pm.ret_type = resolve_safe_cpp_type(session, session.effective_method_return_type(*sig_source), referenced_class_keys);

            std::ostringstream poss;
            auto ov_it = session.overlay.methods.find(UserOverlay::make_method_key(sig_source->vtable_rva, sig_source->slot_index));
            if (ov_it != session.overlay.methods.end() && !ov_it->second.custom_params_decl.empty()) {
                poss << ov_it->second.custom_params_decl;
            } else {
                for (size_t pi = 0; pi < sig_source->params.size(); ++pi) {
                    if (pi > 0) poss << ", ";
                    poss << resolve_safe_cpp_type(session, sig_source->params[pi].type, referenced_class_keys)
                         << " " << sanitize_cpp_identifier(sig_source->params[pi].name, "arg" + std::to_string(pi + 1));
                }
            }
            pm.params_decl = poss.str();

            // Deterministically disambiguate ICF-folded duplicate slot signatures in the originating vtable
            // so base declarations and derived `override` declarations always agree on `_SlotN` even on partial overrides!
            bool dup_in_origin_vt = false;
            for (const auto& cand_vt : session.model.vtables) {
                if (cand_vt.rva == sig_source->vtable_rva) {
                    for (const auto& earlier : cand_vt.methods) {
                        if (earlier.slot_index >= sig_source->slot_index) break;
                        if (earlier.is_destructor || earlier.is_deleting_destructor) continue;
                        const std::string ename = sanitize_cpp_identifier(
                            session.effective_method_name(earlier), "Function_" + format_rva_hex(earlier.target_rva));
                        if (ename == mname && earlier.params.size() == sig_source->params.size()) {
                            bool same_params = true;
                            for (size_t pi = 0; pi < earlier.params.size(); ++pi) {
                                if (earlier.params[pi].type != sig_source->params[pi].type) {
                                    same_params = false;
                                    break;
                                }
                            }
                            if (same_params) {
                                dup_in_origin_vt = true;
                                break;
                            }
                        }
                    }
                    break;
                }
            }

            std::string sig_key = mname + "(" + pm.params_decl + ")";
            if (dup_in_origin_vt || used_signatures.contains(sig_key)) {
                mname += "_Slot" + std::to_string(vm.slot_index);
                sig_key = mname + "(" + pm.params_decl + ")";
            }
            used_signatures.insert(sig_key);
            pm.clean_name = std::move(mname);
            result.push_back(std::move(pm));
        }
    }

    return result;
}

} // namespace

std::string ProjectExporter::cpp_safe_class_name(const AnalysisSession& session, const ReconstructedClass& cls) {
    return sanitize_cpp_identifier(session.effective_short_name(cls), "ReconstructedClass");
}

std::string ProjectExporter::header_filename_for_class(const AnalysisSession& session, const ReconstructedClass& cls) {
    const std::string short_id = cpp_safe_class_name(session, cls);
    // Disambiguate only if another class shares the same short identifier
    size_t collisions = 0;
    for (const auto& other : session.model.classes) {
        if (cpp_safe_class_name(session, other) == short_id) {
            ++collisions;
        }
    }
    if (collisions > 1 && !session.effective_namespace(cls).empty()) {
        return sanitize_cpp_identifier(session.effective_namespace(cls) + "_" + short_id) + ".hpp";
    }
    return short_id + ".hpp";
}

std::string ProjectExporter::generate_header_for_class(
    const AnalysisSession& session,
    const ReconstructedClass& cls,
    const ExportOptions& opts) {
    std::set<std::string> referenced_class_keys;
    const auto methods = collect_class_methods(session, cls, referenced_class_keys);

    struct ResolvedField {
        const MemberField* mf = nullptr;
        std::string safe_type;
        std::string safe_name;
    };
    std::vector<ResolvedField> resolved_fields;
    std::unordered_set<std::string> used_field_names;
    for (const auto& f : cls.fields) {
        ResolvedField rf;
        rf.mf = &f;
        rf.safe_type = resolve_safe_cpp_type(session, session.effective_field_type(cls, f), referenced_class_keys);
        rf.safe_name = sanitize_cpp_identifier(session.effective_field_name(cls, f), "field_" + format_rva_hex(f.offset));
        if (used_field_names.contains(rf.safe_name)) {
            rf.safe_name += "_" + format_rva_hex(f.offset);
        }
        used_field_names.insert(rf.safe_name);
        resolved_fields.push_back(std::move(rf));
    }

    std::set<std::string> direct_base_headers;
    std::unordered_set<std::string> direct_base_keys;
    for (const auto& b : cls.base_classes) {
        if (!b.is_direct) continue;
        if (const auto* bcls = session.model.find_class(b.class_key)) {
            direct_base_headers.insert(header_filename_for_class(session, *bcls));
            direct_base_keys.insert(bcls->key);
        }
    }

    std::ostringstream out;
    const std::string hdr_name = header_filename_for_class(session, cls);
    const std::string cls_name = cpp_safe_class_name(session, cls);
    const uint32_t eff_size = session.effective_size(cls);

    out << "// " << hdr_name << " — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)\n";
    if (opts.emit_abi_comments) {
        const auto& cb = cls.confidence_breakdown;
        out << "// Binary: " << session.model.binary.file_name
            << " | Overall: " << static_cast<int>(cls.overall_confidence * 100.0 + 0.5) << "%"
            << " [Identity " << static_cast<int>(cb.identity_score * 100.0 + 0.5) << "%"
            << ", VTable " << static_cast<int>(cb.vtable_score * 100.0 + 0.5) << "%"
            << ", Size " << static_cast<int>(cb.size_score * 100.0 + 0.5) << "%"
            << ", Layout " << static_cast<int>(cb.layout_score * 100.0 + 0.5) << "%]\n";
        if (!cls.raw_rtti_name.empty()) {
            out << "// Mangled RTTI: " << cls.raw_rtti_name << "\n";
        }
        if (eff_size > 0) {
            out << "// sizeof: " << format_rva_hex(eff_size) << " (" << eff_size << " bytes)";
            if (!cls.size_source_note.empty()) out << " — " << cls.size_source_note;
            out << "\n";
        } else {
            out << "// sizeof: UNKNOWN (0% size confidence — no allocation, sized-delete, or field access observed)\n";
        }
        for (const auto& hint : cls.semantic_hints) {
            out << "// Semantic Lead: " << hint << "\n";
        }
    }
    out << "#pragma once\n\n";
    out << "#include <cstddef>\n";
    out << "#include <cstdint>\n";

    for (const auto& bh : direct_base_headers) {
        if (bh != hdr_name) {
            out << "#include \"" << bh << "\"\n";
        }
    }
    out << "\n";

    // Emit forward declarations for referenced pointer/ref classes that are not direct bases
    for (const auto& rkey : referenced_class_keys) {
        if (rkey == cls.key || direct_base_keys.contains(rkey)) continue;
        const auto* rcls = session.model.find_class(rkey);
        if (!rcls) continue;
        const auto rns = split_namespace_parts(session.effective_namespace(*rcls));
        for (const auto& p : rns) out << "namespace " << p << " { ";
        out << (rcls->is_struct ? "struct " : "class ") << cpp_safe_class_name(session, *rcls) << ";";
        for (size_t i = 0; i < rns.size(); ++i) out << " }";
        out << "\n";
    }
    if (!referenced_class_keys.empty()) out << "\n";

    auto ov_cls_it = session.overlay.classes.find(cls.key);
    if (ov_cls_it != session.overlay.classes.end() && !ov_cls_it->second.comment.empty()) {
        out << "// User Note: " << ov_cls_it->second.comment << "\n";
    }

    const auto ns_parts = split_namespace_parts(session.effective_namespace(cls));
    for (const auto& p : ns_parts) {
        out << "namespace " << p << " {\n";
    }
    if (!ns_parts.empty()) out << "\n";

    // Inheritance list
    std::vector<const BaseClassRef*> direct_bases;
    for (const auto& b : cls.base_classes) {
        if (b.is_direct && session.model.find_class(b.class_key) != nullptr) {
            direct_bases.push_back(&b);
        }
    }

    // Detect `#pragma pack(1/2/4)` or unaligned 8-byte fields in real-world binaries (e.g. msdia140.dll / dbghelp.dll)
    bool needs_pragma_pack = false;
    if (!cls.has_virtual_inheritance) {
        const uint32_t ptr_align = session.model.binary.pointer_size;
        for (const auto& rf : resolved_fields) {
            const uint32_t natural_align = std::min<uint32_t>(rf.mf->size, ptr_align);
            if (natural_align > 1 && (rf.mf->offset % natural_align) != 0) {
                needs_pragma_pack = true;
                break;
            }
        }
        if (direct_bases.empty() && eff_size > 0 &&
            (!cls.vtable_indices.empty() || !resolved_fields.empty()) && (eff_size % ptr_align) != 0) {
            needs_pragma_pack = true;
        }
    }

    if (needs_pragma_pack) {
        out << "#pragma pack(push, 1)\n";
    }

    out << (cls.is_struct ? "struct " : "class ") << cls_name;
    if (!direct_bases.empty()) {
        out << " : ";
        for (size_t i = 0; i < direct_bases.size(); ++i) {
            if (i > 0) out << ", ";
            const auto* b = direct_bases[i];
            const auto* bcls = session.model.find_class(b->class_key);
            out << b->access << " ";
            if (b->is_virtual) out << "virtual ";
            out << qualified_cpp_name(session, *bcls);
        }
    }
    out << " {\n";

    // Public virtual methods section
    out << "public:\n";
    if (opts.emit_abi_comments && !cls.vtable_indices.empty()) {
        for (size_t vti : cls.vtable_indices) {
            const auto& vt = session.model.vtables[vti];
            if (vt.rva == 0) continue;
            out << "    // VTable @ RVA " << format_rva_hex(vt.rva)
                << " (subobject +" << format_rva_hex(vt.subobject_offset);
            if (!vt.for_base_name.empty()) out << " for " << vt.for_base_name;
            out << ", " << vt.methods.size() << " slots)\n";
        }
    }

    if (methods.empty()) {
        if (!cls.vtable_indices.empty()) {
            out << "    virtual ~" << cls_name << "() = default;\n";
        } else {
            out << "    // No virtual methods discovered\n";
        }
    } else {
        for (const auto& pm : methods) {
            out << "    virtual ";
            if (!pm.is_dtor) {
                out << pm.ret_type << " ";
            }
            out << pm.clean_name << "(" << pm.params_decl << ")";
            if (pm.is_override) out << " override";
            if (pm.is_pure) out << " = 0";
            out << ";";

            if (opts.emit_abi_comments && pm.vm != nullptr) {
                out << " // [slot #" << pm.vm->slot_index;
                if (pm.vm->target_rva != 0) out << " | RVA " << format_rva_hex(pm.vm->target_rva);
                out << " | " << static_cast<int>(pm.vm->confidence * 100.0 + 0.5) << "%]";
            }
            out << "\n";
        }
    }

    // Member fields & explicit ABI padding
    const uint32_t ptr_sz = session.model.binary.pointer_size;
    uint32_t layout_cursor = cls.vtable_indices.empty() ? 0u : ptr_sz;
    for (const auto* b : direct_bases) {
        if (!b->is_virtual) {
            if (const auto* bcls = session.model.find_class(b->class_key)) {
                const uint32_t bsz = session.effective_size(*bcls);
                if (bsz > 0) {
                    layout_cursor = std::max(layout_cursor, static_cast<uint32_t>(b->offset) + bsz);
                } else if (!bcls->vtable_indices.empty()) {
                    layout_cursor = std::max(layout_cursor, static_cast<uint32_t>(b->offset) + ptr_sz);
                }
            }
        }
    }

    const bool can_emit_exact_padding = opts.emit_layout_padding && !cls.has_virtual_inheritance;
    if (!resolved_fields.empty() || (can_emit_exact_padding && eff_size > layout_cursor && cls.size_confidence >= 0.85)) {
        out << "\npublic:\n";
        for (const auto& rf : resolved_fields) {
            const auto& f = *rf.mf;
            if (can_emit_exact_padding && f.offset > layout_cursor) {
                const uint32_t gap = f.offset - layout_cursor;
                out << "    uint8_t pad_" << format_rva_hex(layout_cursor) << "[" << format_rva_hex(gap) << "];\n";
                layout_cursor = f.offset;
            }
            out << "    " << format_field_decl(rf.safe_type, rf.safe_name) << ";";
            if (opts.emit_abi_comments) {
                out << " // +" << format_rva_hex(f.offset)
                    << " | " << (f.observed_access.empty() ? (std::to_string(f.size) + "B") : f.observed_access)
                    << " | Type: " << (f.type_certainty.empty() ? (std::to_string(static_cast<int>(f.confidence * 100.0 + 0.5)) + "%") : f.type_certainty);
            }
            out << "\n";
            layout_cursor = std::max(layout_cursor, f.offset + f.size);
        }

        if (can_emit_exact_padding && eff_size > layout_cursor && cls.size_confidence >= 0.85) {
            const uint32_t tail = eff_size - layout_cursor;
            out << "    uint8_t pad_" << format_rva_hex(layout_cursor) << "[" << format_rva_hex(tail) << "]; // Tail alignment/unreferenced bytes\n";
        }
    }

    out << "};\n";
    if (needs_pragma_pack) {
        out << "#pragma pack(pop)\n";
    }

    if (opts.emit_static_asserts && !cls.has_virtual_inheritance && !cls.has_multiple_inheritance && !resolved_fields.empty()) {
        out << "\n#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS\n";
        out << "#pragma warning(push)\n";
        out << "#pragma warning(disable : 4308 4644)\n";
        for (const auto& rf : resolved_fields) {
            out << "static_assert(offsetof(" << cls_name << ", " << rf.safe_name << ") == "
                << format_rva_hex(rf.mf->offset) << ", \"Offset mismatch for " << cls_name << "::" << rf.safe_name << "\");\n";
        }
        if (eff_size > 0 && cls.size_confidence >= 0.90) {
            out << "static_assert(sizeof(" << cls_name << ") == " << format_rva_hex(eff_size)
                << ", \"Size mismatch for " << cls_name << "\");\n";
        }
        out << "#pragma warning(pop)\n";
        out << "#endif\n";
    }

    if (!ns_parts.empty()) {
        out << "\n";
        for (size_t i = ns_parts.size(); i > 0; --i) {
            out << "} // namespace " << ns_parts[i - 1] << "\n";
        }
    }

    return out.str();
}

std::string ProjectExporter::generate_source_for_class(
    const AnalysisSession& session,
    const ReconstructedClass& cls,
    const ExportOptions& /*opts*/) {
    std::set<std::string> referenced_class_keys;
    const auto methods = collect_class_methods(session, cls, referenced_class_keys);

    bool has_non_pure = false;
    for (const auto& pm : methods) {
        if (!pm.is_pure) {
            has_non_pure = true;
            break;
        }
    }
    if (!has_non_pure) return {};

    std::ostringstream out;
    const std::string hdr_name = header_filename_for_class(session, cls);
    const std::string cls_name = cpp_safe_class_name(session, cls);

    out << "// Reconstructed implementation stubs for " << session.effective_qualified_name(cls) << "\n";
    out << "#include \"" << hdr_name << "\"\n\n";

    const auto ns_parts = split_namespace_parts(session.effective_namespace(cls));
    for (const auto& p : ns_parts) {
        out << "namespace " << p << " {\n";
    }
    if (!ns_parts.empty()) out << "\n";

    for (const auto& pm : methods) {
        if (pm.is_pure) continue;
        if (!pm.is_dtor) {
            out << pm.ret_type << " ";
        }
        out << cls_name << "::" << pm.clean_name << "(" << pm.params_decl << ") {\n";
        if (pm.vm != nullptr && pm.vm->target_rva != 0) {
            out << "    // Reconstructed stub — original binary RVA: " << format_rva_hex(pm.vm->target_rva) << "\n";
        }
        if (!pm.is_dtor && pm.ret_type != "void" && !pm.ret_type.empty()) {
            out << "    return {};\n";
        }
        out << "}\n\n";
    }

    for (size_t i = ns_parts.size(); i > 0; --i) {
        out << "} // namespace " << ns_parts[i - 1] << "\n";
    }

    return out.str();
}

bool ProjectExporter::export_project(
    const AnalysisSession& session,
    const std::filesystem::path& out_dir,
    const ExportOptions& opts,
    ExportResult* out_result,
    std::string* err) {
    try {
        const auto inc_dir = out_dir / "include";
        const auto src_dir = out_dir / "src";
        const auto meta_dir = out_dir / "metadata";

        std::filesystem::create_directories(inc_dir);
        std::filesystem::create_directories(src_dir);
        std::filesystem::create_directories(meta_dir);

        uint32_t hdr_count = 0;
        uint32_t src_count = 0;
        std::vector<std::string> generated_sources;
        std::vector<std::string> generated_headers;

        for (const auto& cls : session.model.classes) {
            if (opts.exclude_runtime_stl && cls.domain == ClassDomain::RuntimeOrSTL) {
                continue;
            }
            auto ov_it = session.overlay.classes.find(cls.key);
            if (ov_it != session.overlay.classes.end() && ov_it->second.excluded) {
                continue;
            }

            const std::string hdr_file = header_filename_for_class(session, cls);
            const std::string hdr_code = generate_header_for_class(session, cls, opts);
            {
                std::ofstream ofs(inc_dir / hdr_file);
                if (!ofs) {
                    if (err) *err = "Failed writing header: " + (inc_dir / hdr_file).string();
                    return false;
                }
                ofs << hdr_code;
                ++hdr_count;
                generated_headers.push_back("include/" + hdr_file);
            }

            const std::string src_code = generate_source_for_class(session, cls, opts);
            if (!src_code.empty()) {
                std::string src_file = hdr_file.substr(0, hdr_file.size() - 4) + ".cpp";
                std::ofstream ofs(src_dir / src_file);
                if (ofs) {
                    ofs << src_code;
                    ++src_count;
                    generated_sources.push_back("src/" + src_file);
                }
            }
        }

        // Emit metadata/classes.json
        {
            nlohmann::json jclasses = nlohmann::json::array();
            for (const auto& cls : session.model.classes) {
                nlohmann::json jbases = nlohmann::json::array();
                for (const auto& b : cls.base_classes) {
                    jbases.push_back({
                        {"name", b.display_name},
                        {"offset", b.offset},
                        {"is_virtual", b.is_virtual},
                        {"is_direct", b.is_direct},
                        {"access", b.access}
                    });
                }

                nlohmann::json jfields = nlohmann::json::array();
                for (const auto& f : cls.fields) {
                    jfields.push_back({
                        {"offset", f.offset},
                        {"offset_hex", format_rva_hex(f.offset)},
                        {"size", f.size},
                        {"name", session.effective_field_name(cls, f)},
                        {"type", session.effective_field_type(cls, f)},
                        {"confidence", f.confidence},
                        {"sources", format_evidence_sources(f.sources)},
                        {"evidence", f.evidence_note}
                    });
                }

                jclasses.push_back({
                    {"key", cls.key},
                    {"rtti_name", cls.raw_rtti_name},
                    {"qualified_name", session.effective_qualified_name(cls)},
                    {"short_name", session.effective_short_name(cls)},
                    {"namespace", session.effective_namespace(cls)},
                    {"header", header_filename_for_class(session, cls)},
                    {"sizeof", session.effective_size(cls)},
                    {"size_confidence", cls.size_confidence},
                    {"size_source", cls.size_source_note},
                    {"multiple_inheritance", cls.has_multiple_inheritance},
                    {"virtual_inheritance", cls.has_virtual_inheritance},
                    {"confidence", cls.overall_confidence},
                    {"sources", format_evidence_sources(cls.sources)},
                    {"bases", std::move(jbases)},
                    {"fields", std::move(jfields)}
                });
            }
            std::ofstream ofs(meta_dir / "classes.json");
            ofs << nlohmann::json{
                {"binary", session.model.binary.file_name},
                {"image_base", format_rva_hex(static_cast<uint32_t>(session.model.binary.image_base))},
                {"class_count", jclasses.size()},
                {"classes", std::move(jclasses)}
            }.dump(2);
        }

        // Emit metadata/vtables.json
        {
            nlohmann::json jvts = nlohmann::json::array();
            for (const auto& vt : session.model.vtables) {
                nlohmann::json jslots = nlohmann::json::array();
                for (const auto& vm : vt.methods) {
                    jslots.push_back({
                        {"slot", vm.slot_index},
                        {"raw_rva", format_rva_hex(vm.raw_entry_rva)},
                        {"target_rva", format_rva_hex(vm.target_rva)},
                        {"name", session.effective_method_name(vm)},
                        {"return_type", session.effective_method_return_type(vm)},
                        {"params", session.effective_method_params(vm)},
                        {"is_pure_virtual", vm.is_pure_virtual},
                        {"is_adjustor_thunk", vm.is_adjustor_thunk},
                        {"this_adjust_offset", vm.this_adjust_offset},
                        {"is_inherited_unmodified", vm.is_inherited_unmodified},
                        {"confidence", vm.confidence}
                    });
                }
                const auto* owner = session.model.find_class(vt.owner_class_key);
                jvts.push_back({
                    {"rva", format_rva_hex(vt.rva)},
                    {"col_rva", format_rva_hex(vt.col_rva)},
                    {"owner_class", owner ? session.effective_qualified_name(*owner) : vt.owner_class_key},
                    {"subobject_offset", vt.subobject_offset},
                    {"for_base", vt.for_base_name},
                    {"slots", std::move(jslots)}
                });
            }
            std::ofstream ofs(meta_dir / "vtables.json");
            ofs << nlohmann::json{
                {"vtable_count", jvts.size()},
                {"vtables", std::move(jvts)}
            }.dump(2);
        }

        // Emit metadata/intelligence.json (Functions, Subsystem Relations, Xrefs, Strings, Globals)
        {
            nlohmann::json jfuncs = nlohmann::json::array();
            for (const auto& fn : session.model.functions) {
                jfuncs.push_back({
                    {"rva", format_rva_hex(fn.rva)},
                    {"name", fn.name},
                    {"behavior", format_function_behavior(fn.behavior)},
                    {"attributed_class", fn.attributed_class_key},
                    {"confidence", fn.confidence},
                    {"reasons", fn.reasons},
                    {"instruction_count", fn.instruction_count},
                    {"caller_count", fn.caller_rvas.size()},
                    {"callee_count", fn.callee_rvas.size()}
                });
            }

            nlohmann::json jrels = nlohmann::json::array();
            for (const auto& rel : session.model.class_relations) {
                const auto* fc = session.model.find_class(rel.from_class_key);
                const auto* tc = session.model.find_class(rel.to_class_key);
                jrels.push_back({
                    {"from", fc ? session.effective_qualified_name(*fc) : rel.from_class_key},
                    {"to", tc ? session.effective_qualified_name(*tc) : rel.to_class_key},
                    {"kind", format_relation_kind(rel.kind)},
                    {"label", rel.label}
                });
            }

            nlohmann::json jstrs = nlohmann::json::array();
            for (const auto& s : session.model.strings) {
                if (s.xref_func_rvas.empty() && s.relevance < 0.80) continue;
                jstrs.push_back({
                    {"rva", format_rva_hex(s.rva)},
                    {"category", s.category},
                    {"value", s.value},
                    {"xref_count", s.xref_func_rvas.size()}
                });
            }

            nlohmann::json jglobals = nlohmann::json::array();
            for (const auto& g : session.model.globals) {
                jglobals.push_back({
                    {"rva", format_rva_hex(g.rva)},
                    {"name", g.inferred_name},
                    {"type", g.inferred_type},
                    {"readers", g.reader_func_rvas.size()},
                    {"writers", g.writer_func_rvas.size()}
                });
            }

            std::ofstream ofs(meta_dir / "intelligence.json");
            ofs << nlohmann::json{
                {"functions", std::move(jfuncs)},
                {"subsystem_relations", std::move(jrels)},
                {"semantic_strings", std::move(jstrs)},
                {"globals", std::move(jglobals)}
            }.dump(2);
        }

        // Emit metadata/security_surface.json & metadata/ida_annotations.json (for ida_apply_archaeologist.py)
        {
            const auto& sec = session.model.security;
            nlohmann::json jmits = nlohmann::json::array();
            for (const auto& m : sec.mitigations) {
                jmits.push_back({
                    {"name", m.name},
                    {"status", m.status},
                    {"metadata_claim", m.metadata_claim},
                    {"structural_evidence", m.structural_evidence},
                    {"enforcement_note", m.enforcement_note},
                    {"is_warning", m.is_warning}
                });
            }
            nlohmann::json jioctls = nlohmann::json::array();
            for (const auto& io : sec.driver.ioctls) {
                jioctls.push_back({
                    {"ioctl_code", format_rva_hex(io.ioctl_code)},
                    {"device_type", format_rva_hex(io.device_type)},
                    {"function_code", format_rva_hex(io.function_code)},
                    {"transfer_method", io.transfer_method},
                    {"required_access", io.required_access},
                    {"handler_rva", format_rva_hex(io.handler_func_rva)},
                    {"cmp_insn_rva", format_rva_hex(io.cmp_insn_rva)},
                    {"risk_note", io.risk_note}
                });
            }
            nlohmann::json jcaps = nlohmann::json::array();
            for (const auto& c : sec.capabilities) {
                jcaps.push_back({
                    {"category", c.category},
                    {"capability", c.capability},
                    {"status", c.status},
                    {"function_rva", format_rva_hex(c.function_rva)},
                    {"instruction_rva", format_rva_hex(c.instruction_rva)},
                    {"confidence", c.confidence},
                    {"evidence", c.evidence}
                });
            }
            std::ofstream sofs(meta_dir / "security_surface.json");
            sofs << nlohmann::json{
                {"binary_role", format_binary_role(sec.driver.role)},
                {"role_evidence", sec.driver.classification_evidence},
                {"mitigations", std::move(jmits)},
                {"ioctls", std::move(jioctls)},
                {"capabilities", std::move(jcaps)}
            }.dump(2);

            // IDA Pro annotation bundle (`tools/ida_apply_archaeologist.py`)
            nlohmann::json ida_structs = nlohmann::json::array();
            for (const auto& cls : session.model.classes) {
                if (opts.exclude_runtime_stl && cls.domain == ClassDomain::RuntimeOrSTL) continue;
                const std::string cname = sanitize_cpp_identifier(session.effective_qualified_name(cls), "ReconstructedStruct");
                std::ostringstream cdecl_oss;
                cdecl_oss << "struct " << cname << " { void* vftable; ";
                uint32_t cursor = session.model.binary.pointer_size;
                for (const auto& f : cls.fields) {
                    if (f.offset < cursor) continue;
                    if (f.offset > cursor) {
                        cdecl_oss << "unsigned char pad_" << std::hex << cursor << "[0x" << (f.offset - cursor) << "]; ";
                        cursor = f.offset;
                    }
                    std::string ftype = session.effective_field_type(cls, f);
                    if (ftype.find("::") != std::string::npos || ftype.ends_with("*")) ftype = "void*";
                    cdecl_oss << ftype << " " << sanitize_cpp_identifier(session.effective_field_name(cls, f), "field") << "; ";
                    cursor = f.offset + f.size;
                }
                const uint32_t eff_sz = session.effective_size(cls);
                if (eff_sz > cursor) {
                    cdecl_oss << "unsigned char pad_tail[0x" << std::hex << (eff_sz - cursor) << "]; ";
                }
                cdecl_oss << "};";
                ida_structs.push_back({
                    {"name", cname},
                    {"sizeof", eff_sz},
                    {"c_struct_decl", cdecl_oss.str()}
                });
            }

            nlohmann::json ida_vts = nlohmann::json::array();
            for (const auto& vt : session.model.vtables) {
                if (vt.rva == 0) continue;
                ida_vts.push_back({
                    {"rva", format_rva_hex(vt.rva)},
                    {"label", sanitize_cpp_identifier(vt.owner_class_key, "Class") + "_vftable_" + format_rva_hex(vt.rva)}
                });
            }

            nlohmann::json ida_fns = nlohmann::json::array();
            for (const auto& fn : session.model.functions) {
                std::string why;
                for (size_t ri = 0; ri < fn.reasons.size(); ++ri) {
                    if (ri > 0) why += "; ";
                    why += fn.reasons[ri];
                }
                ida_fns.push_back({
                    {"rva", format_rva_hex(fn.rva)},
                    {"name", sanitize_cpp_identifier(session.format_func_display(fn.rva), "arch_fn")},
                    {"comment", "Role: " + format_function_behavior(fn.behavior) + " — " + why}
                });
            }

            nlohmann::json ida_sec = nlohmann::json::array();
            for (const auto& c : sec.capabilities) {
                if (c.instruction_rva == 0) continue;
                ida_sec.push_back({
                    {"instruction_rva", format_rva_hex(c.instruction_rva)},
                    {"comment", "[" + c.category + "] " + c.capability + " (" + c.evidence + ")"}
                });
            }

            std::ofstream iofs(meta_dir / "ida_annotations.json");
            iofs << nlohmann::json{
                {"schema", "abi_archaeologist_ida_annotations_v1"},
                {"binary", session.model.binary.file_name},
                {"structs", std::move(ida_structs)},
                {"vtables", std::move(ida_vts)},
                {"functions", std::move(ida_fns)},
                {"security_findings", std::move(ida_sec)}
            }.dump(2);
        }

        // Emit Reconstructed/CMakeLists.txt so exported C++ project builds out of the box
        if (opts.emit_cmake_project) {
            std::ofstream ofs(out_dir / "CMakeLists.txt");
            ofs << "cmake_minimum_required(VERSION 3.20)\n";
            ofs << "project(ReconstructedProject LANGUAGES CXX)\n";
            ofs << "set(CMAKE_CXX_STANDARD 20)\n";
            ofs << "set(CMAKE_CXX_STANDARD_REQUIRED ON)\n\n";
            if (!generated_sources.empty()) {
                ofs << "add_library(ReconstructedSDK STATIC\n";
                for (const auto& s : generated_sources) {
                    ofs << "    " << s << "\n";
                }
                ofs << ")\n";
                ofs << "target_include_directories(ReconstructedSDK PUBLIC \"${CMAKE_CURRENT_SOURCE_DIR}/include\")\n";
            } else {
                ofs << "add_library(ReconstructedSDK INTERFACE)\n";
                ofs << "target_include_directories(ReconstructedSDK INTERFACE \"${CMAKE_CURRENT_SOURCE_DIR}/include\")\n";
            }
        }

        // Emit standalone HTML report
        const auto html_path = out_dir / "reconstruction_report.html";
        if (opts.emit_html_report) {
            std::ofstream h(html_path);
            h << "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n";
            h << "<title>ABI Archaeologist Report — " << html_escape(session.model.binary.file_name) << "</title>\n";
            h << "<style>\n"
                 "  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --cyan:#58a6ff; --green:#3fb950; --amber:#d29922; }\n"
                 "  body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 28px 40px; }\n"
                 "  h1 { margin: 0 0 6px; font-size: 26px; color: var(--cyan); }\n"
                 "  .sub { color: var(--muted); margin-bottom: 24px; font-size: 14px; }\n"
                 "  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 24px; }\n"
                 "  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 18px; }\n"
                 "  .kpi .val { font-size: 24px; font-weight: 700; color: var(--text); }\n"
                 "  .kpi .lbl { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }\n"
                 "  input#filter { width: 100%; box-sizing: border-box; padding: 10px 14px; background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 20px; font-size: 14px; }\n"
                 "  .cls-card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 18px 22px; margin-bottom: 18px; }\n"
                 "  .cls-hdr { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 12px; }\n"
                 "  .cls-title { font-family: Consolas, monospace; font-size: 18px; font-weight: 700; color: var(--cyan); }\n"
                 "  .badge { padding: 3px 9px; border-radius: 12px; font-size: 12px; font-weight: 600; margin-left: 6px; }\n"
                 "  .b-high { background: rgba(63,185,80,0.18); color: var(--green); border: 1px solid rgba(63,185,80,0.4); }\n"
                 "  .b-med  { background: rgba(210,153,34,0.18); color: var(--amber); border: 1px solid rgba(210,153,34,0.4); }\n"
                 "  table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; margin-bottom: 12px; }\n"
                 "  th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #21262d; font-family: Consolas, monospace; }\n"
                 "  th { color: var(--muted); font-family: 'Segoe UI', sans-serif; font-weight: 600; }\n"
                 "  pre { background: #090c10; border: 1px solid var(--border); border-radius: 6px; padding: 12px; overflow-x: auto; font-family: Consolas, monospace; font-size: 12.5px; color: #c9d1d9; }\n"
                 "</style>\n</head>\n<body>\n";

            h << "<h1>ABI Archaeologist — Binary Reconstruction Report</h1>\n";
            h << "<div class=\"sub\">Target Binary: <b>" << html_escape(session.model.binary.file_name)
              << "</b> (" << (session.model.binary.is_64bit ? "PE32+ x64" : "PE32 x86")
              << ") &bull; ImageBase: <code>0x" << std::hex << session.model.binary.image_base << std::dec << "</code></div>\n";

            size_t total_fields = 0;
            size_t total_slots = 0;
            for (const auto& c : session.model.classes) total_fields += c.fields.size();
            for (const auto& v : session.model.vtables) total_slots += v.methods.size();

            h << "<div class=\"kpis\">"
              << "<div class=\"kpi\"><div class=\"val\">" << session.model.classes.size() << "</div><div class=\"lbl\">Discovered Classes</div></div>"
              << "<div class=\"kpi\"><div class=\"val\">" << session.model.vtables.size() << "</div><div class=\"lbl\">VTables Mapped</div></div>"
              << "<div class=\"kpi\"><div class=\"val\">" << total_slots << "</div><div class=\"lbl\">Virtual Slots</div></div>"
              << "<div class=\"kpi\"><div class=\"val\">" << total_fields << "</div><div class=\"lbl\">Member Offsets</div></div>"
              << "<div class=\"kpi\"><div class=\"val\">" << hdr_count << "</div><div class=\"lbl\">Generated Headers</div></div>"
              << "</div>\n";

            h << "<input id=\"filter\" type=\"text\" placeholder=\"Filter classes, base types, methods, or member offsets...\" "
                 "oninput=\"const q=this.value.toLowerCase();document.querySelectorAll('.cls-card').forEach(el=>el.style.display=el.innerText.toLowerCase().includes(q)?'':'none');\">\n";

            for (const auto& cls : session.model.classes) {
                const int pct = static_cast<int>(cls.overall_confidence * 100.0 + 0.5);
                const char* bcls = pct >= 85 ? "b-high" : "b-med";
                h << "<div class=\"cls-card\">\n<div class=\"cls-hdr\"><div class=\"cls-title\">"
                  << html_escape(session.effective_qualified_name(cls)) << "</div><div>"
                  << "<span class=\"badge " << bcls << "\">Confidence " << pct << "%</span>"
                  << "<span class=\"badge b-med\">sizeof: " << format_rva_hex(session.effective_size(cls)) << "</span>"
                  << "<span class=\"badge b-med\">" << html_escape(format_evidence_sources(cls.sources)) << "</span>"
                  << "</div></div>\n";

                if (!cls.fields.empty()) {
                    h << "<table><thead><tr><th>Offset</th><th>Size</th><th>Type</th><th>Name</th><th>Evidence</th></tr></thead><tbody>\n";
                    for (const auto& f : cls.fields) {
                        h << "<tr><td>+" << format_rva_hex(f.offset) << "</td><td>" << f.size << "B</td><td>"
                          << html_escape(session.effective_field_type(cls, f)) << "</td><td>"
                          << html_escape(session.effective_field_name(cls, f)) << "</td><td>"
                          << html_escape(f.evidence_note) << "</td></tr>\n";
                    }
                    h << "</tbody></table>\n";
                }

                h << "<details><summary style=\"cursor:pointer;color:var(--cyan);font-size:13px;\">View Reconstructed Header ("
                  << html_escape(header_filename_for_class(session, cls)) << ")</summary><pre>"
                  << html_escape(generate_header_for_class(session, cls, opts)) << "</pre></details>\n";
                h << "</div>\n";
            }

            h << "</body>\n</html>\n";
        }

        if (out_result) {
            out_result->headers_written = hdr_count;
            out_result->sources_written = src_count;
            out_result->output_dir = out_dir;
            out_result->report_html_path = html_path;
        }
        return true;
    } catch (const std::exception& ex) {
        if (err) *err = std::string("Project export failed: ") + ex.what();
        return false;
    }
}

} // namespace archaeologist

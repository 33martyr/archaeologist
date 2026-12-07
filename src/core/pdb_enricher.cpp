#include "archaeologist/pdb_enricher.hpp"
#include "archaeologist/demangler.hpp"
#include "archaeologist/intelligence_analyzer.hpp"

#include <windows.h>

#if ARCHAEOLOGIST_HAS_DIA
#include <dia2.h>
#include <cvconst.h>
#endif

#include <algorithm>
#include <map>
#include <unordered_map>

namespace archaeologist {

bool PDBEnricher::is_supported() {
#if ARCHAEOLOGIST_HAS_DIA
    return true;
#else
    return false;
#endif
}

#if ARCHAEOLOGIST_HAS_DIA
namespace {

template <typename T>
class ComPtr {
public:
    ComPtr() = default;
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ComPtr(ComPtr&& o) noexcept : ptr_(o.ptr_) { o.ptr_ = nullptr; }
    ComPtr& operator=(ComPtr&& o) noexcept {
        if (this != &o) {
            reset();
            ptr_ = o.ptr_;
            o.ptr_ = nullptr;
        }
        return *this;
    }
    void reset() {
        if (ptr_) {
            ptr_->Release();
            ptr_ = nullptr;
        }
    }
    T** put() {
        reset();
        return &ptr_;
    }
    T* get() const { return ptr_; }
    T* operator->() const { return ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }
private:
    T* ptr_ = nullptr;
};

std::string bstr_to_utf8(BSTR bstr) {
    if (!bstr) return {};
    const int wlen = static_cast<int>(SysStringLen(bstr));
    if (wlen <= 0) return {};
    const int ulen = WideCharToMultiByte(CP_UTF8, 0, bstr, wlen, nullptr, 0, nullptr, nullptr);
    if (ulen <= 0) return {};
    std::string out(static_cast<size_t>(ulen), '\0');
    WideCharToMultiByte(CP_UTF8, 0, bstr, wlen, out.data(), ulen, nullptr, nullptr);
    return out;
}

std::string get_sym_name(IDiaSymbol* sym) {
    if (!sym) return {};
    BSTR b = nullptr;
    if (SUCCEEDED(sym->get_name(&b)) && b) {
        std::string s = bstr_to_utf8(b);
        SysFreeString(b);
        return s;
    }
    return {};
}

HRESULT create_dia_data_source(IDiaDataSource** out_source) {
    using DllGetClassObjectFn = HRESULT(WINAPI*)(REFCLSID, REFIID, LPVOID*);

    std::vector<std::wstring> dll_candidates;
    wchar_t exe_buf[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_buf, MAX_PATH) > 0) {
        std::filesystem::path exe_dir = std::filesystem::path(exe_buf).parent_path();
        dll_candidates.push_back((exe_dir / L"msdia140.dll").wstring());
    }
#ifdef ARCHAEOLOGIST_DIA_DLL_FALLBACK
    dll_candidates.push_back(ARCHAEOLOGIST_DIA_DLL_FALLBACK);
#endif
    dll_candidates.push_back(L"msdia140.dll");

    for (const auto& cand : dll_candidates) {
        HMODULE hmod = LoadLibraryW(cand.c_str());
        if (!hmod) continue;
        auto fn = reinterpret_cast<DllGetClassObjectFn>(GetProcAddress(hmod, "DllGetClassObject"));
        if (!fn) continue;

        ComPtr<IClassFactory> factory;
        if (SUCCEEDED(fn(__uuidof(DiaSource), IID_IClassFactory, reinterpret_cast<void**>(factory.put()))) && factory) {
            if (SUCCEEDED(factory->CreateInstance(nullptr, __uuidof(IDiaDataSource), reinterpret_cast<void**>(out_source)))) {
                return S_OK;
            }
        }
    }

    return CoCreateInstance(__uuidof(DiaSource), nullptr, CLSCTX_INPROC_SERVER,
                            __uuidof(IDiaDataSource), reinterpret_cast<void**>(out_source));
}

std::string format_dia_type(IDiaSymbol* type_sym, int depth = 0) {
    if (!type_sym || depth > 6) return "void*";
    DWORD tag = 0;
    if (FAILED(type_sym->get_symTag(&tag))) return "uint64_t";

    if (tag == SymTagBaseType) {
        DWORD bt = 0;
        ULONGLONG len = 0;
        type_sym->get_baseType(&bt);
        type_sym->get_length(&len);
        switch (bt) {
            case btVoid:  return "void";
            case btChar:  return "char";
            case btWChar: return "wchar_t";
            case btBool:  return "bool";
            case btInt:
            case btLong:
                if (len == 1) return "int8_t";
                if (len == 2) return "int16_t";
                if (len == 4) return "int32_t";
                return "int64_t";
            case btUInt:
            case btULong:
                if (len == 1) return "uint8_t";
                if (len == 2) return "uint16_t";
                if (len == 4) return "uint32_t";
                return "uint64_t";
            case btFloat:
                return (len == 8) ? "double" : "float";
            default:
                return (len == 4) ? "uint32_t" : "uint64_t";
        }
    } else if (tag == SymTagPointerType) {
        BOOL is_ref = FALSE;
        type_sym->get_reference(&is_ref);
        ComPtr<IDiaSymbol> pointee;
        if (SUCCEEDED(type_sym->get_type(pointee.put())) && pointee) {
            BOOL is_const = FALSE;
            pointee->get_constType(&is_const);
            std::string inner = format_dia_type(pointee.get(), depth + 1);
            if (is_const && !inner.starts_with("const ")) {
                inner = "const " + inner;
            }
            return inner + (is_ref ? "&" : "*");
        }
        return "void*";
    } else if (tag == SymTagUDT || tag == SymTagEnum || tag == SymTagTypedef) {
        std::string n = Demangler::clean_type_string(get_sym_name(type_sym));
        return n.empty() ? "void*" : n;
    } else if (tag == SymTagArrayType) {
        ComPtr<IDiaSymbol> elem;
        DWORD count = 0;
        type_sym->get_type(elem.put());
        type_sym->get_count(&count);
        std::string et = elem ? format_dia_type(elem.get(), depth + 1) : "uint8_t";
        return et + "[" + std::to_string(count > 0 ? count : 1) + "]";
    } else if (tag == SymTagFunctionType) {
        return "void*";
    }
    return "uint64_t";
}

bool types_roughly_compatible(const std::string& bin_t, const std::string& pdb_t) {
    if (bin_t == pdb_t) return true;
    if (bin_t.ends_with("*") && pdb_t.ends_with("*")) return true;
    if ((bin_t == "int32_t" || bin_t == "uint32_t") && (pdb_t == "int32_t" || pdb_t == "uint32_t" || pdb_t == "int")) return true;
    if ((bin_t == "int64_t" || bin_t == "uint64_t") && (pdb_t == "int64_t" || pdb_t == "uint64_t")) return true;
    if ((bin_t == "bool" || bin_t == "uint8_t") && pdb_t == "bool") return true;
    return false;
}

} // namespace
#endif

bool PDBEnricher::apply_pdb(
    const std::filesystem::path& pdb_path,
    AnalysisSession& session,
    const PdbOptions& options,
    std::string* err) {
#if !ARCHAEOLOGIST_HAS_DIA
    if (err) *err = "Built without Microsoft DIA SDK support.";
    return false;
#else
    if (!std::filesystem::exists(pdb_path)) {
        if (err) *err = "PDB file does not exist: " + pdb_path.string();
        return false;
    }

    CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    ComPtr<IDiaDataSource> source;
    if (FAILED(create_dia_data_source(source.put())) || !source) {
        if (err) *err = "Failed to initialize DIA SDK (msdia140.dll).";
        return false;
    }

    if (FAILED(source->loadDataFromPdb(pdb_path.wstring().c_str()))) {
        if (err) *err = "DIA SDK failed to load PDB: " + pdb_path.string();
        return false;
    }

    ComPtr<IDiaSession> dia_session;
    if (FAILED(source->openSession(dia_session.put())) || !dia_session) {
        if (err) *err = "DIA SDK failed to open symbol session.";
        return false;
    }

    ComPtr<IDiaSymbol> global;
    if (FAILED(dia_session->get_globalScope(global.put())) || !global) {
        if (err) *err = "DIA SDK failed to retrieve global scope.";
        return false;
    }

    PdbValidationReport report;
    report.evaluated = options.validate_binary_inference;
    report.pdb_path = pdb_path.string();
    report.calibration_buckets = {
        CalibrationBucket{0.00, 0.50, 0, 0, 0.0},
        CalibrationBucket{0.50, 0.75, 0, 0, 0.0},
        CalibrationBucket{0.75, 0.90, 0, 0, 0.0},
        CalibrationBucket{0.90, 1.01, 0, 0, 0.0},
    };
    auto record_calibration = [&](double conf, bool is_correct) {
        const double c = std::clamp(conf, 0.0, 1.0);
        for (auto& b : report.calibration_buckets) {
            if (c >= b.min_conf && c < b.max_conf) {
                ++b.total_predictions;
                if (is_correct) ++b.correct_predictions;
                b.sum_predicted_conf += c;
                break;
            }
        }
    };

    uint32_t app_bin_classes = 0;
    for (const auto& c : session.model.classes) {
        if (c.domain == ClassDomain::Application) ++app_bin_classes;
    }
    report.binary_classes_count = app_bin_classes;

    // Step 0: Map VTable RVAs (`??_7ClassName@@6B@...`) from PublicSymbols so `/GR-` (No-RTTI)
    // anonymous classes can also be matched & scored against PDB ground truth!
    std::unordered_map<uint32_t, std::string> pdb_vtable_rva_to_class;
    std::unordered_set<std::string> pdb_instantiated_vtable_classes;
    {
        ComPtr<IDiaEnumSymbols> enum_pubs;
        if (SUCCEEDED(global->findChildren(SymTagPublicSymbol, nullptr, nsNone, enum_pubs.put())) && enum_pubs) {
            ULONG pc = 0;
            while (true) {
                ComPtr<IDiaSymbol> psym;
                if (FAILED(enum_pubs->Next(1, psym.put(), &pc)) || pc != 1 || !psym) break;
                std::string mname = get_sym_name(psym.get());
                if (!mname.starts_with("??_7")) continue;

                DWORD rva = 0;
                if (FAILED(psym->get_relativeVirtualAddress(&rva)) || rva == 0) continue;

                // Demangle `??_7Foo@Bar@@6B...` -> `const Bar::Foo::`vftable''`
                auto dem = Demangler::demangle_symbol(mname);
                std::string owner = dem.owner_class;
                if (owner.empty()) {
                    const size_t vf_pos = dem.full_declaration.find("::`vftable'");
                    if (vf_pos != std::string::npos) {
                        owner = dem.full_declaration.substr(0, vf_pos);
                        if (owner.starts_with("const ")) owner = owner.substr(6);
                    }
                }
                owner = Demangler::clean_type_string(owner);
                if (!owner.empty() && classify_class_domain(owner) == ClassDomain::Application &&
                    !owner.starts_with("_") && !owner.starts_with("__")) {
                    pdb_vtable_rva_to_class[rva] = owner;
                    pdb_instantiated_vtable_classes.insert(owner);
                }
            }
        }
    }

    // Step 1: Enumerate all UDTs in the PDB, keeping the non-forward-decl definition (largest length) per UDT name
    struct PdbFieldInfo {
        uint32_t offset = 0;
        uint32_t size = 0;
        std::string name;
        std::string type;
    };
    struct PdbBaseInfo {
        std::string name;
        int32_t offset = 0;
        bool is_virtual = false;
    };
    struct PdbClassRecord {
        std::string name;
        uint32_t size = 0;
        std::vector<PdbBaseInfo> bases;
        std::map<uint32_t, PdbFieldInfo> fields;
    };

    std::unordered_map<std::string, PdbClassRecord> pdb_classes;
    ComPtr<IDiaEnumSymbols> enum_udts;
    if (SUCCEEDED(global->findChildren(SymTagUDT, nullptr, nsNone, enum_udts.put())) && enum_udts) {
        ULONG celt = 0;
        while (true) {
            ComPtr<IDiaSymbol> udt;
            if (FAILED(enum_udts->Next(1, udt.put(), &celt)) || celt != 1 || !udt) break;

            ULONGLONG len = 0;
            udt->get_length(&len);
            if (len == 0) continue; // Forward declaration

            std::string uname = Demangler::clean_type_string(get_sym_name(udt.get()));
            if (uname.empty() || classify_class_domain(uname) == ClassDomain::RuntimeOrSTL ||
                uname.starts_with("_") || uname.starts_with("__")) {
                continue;
            }

            auto& rec = pdb_classes[uname];
            if (rec.size > static_cast<uint32_t>(len)) continue;
            rec.name = uname;
            rec.size = static_cast<uint32_t>(len);
            rec.bases.clear();
            rec.fields.clear();

            // Base classes
            ComPtr<IDiaEnumSymbols> enum_bases;
            if (SUCCEEDED(udt->findChildren(SymTagBaseClass, nullptr, nsNone, enum_bases.put())) && enum_bases) {
                ULONG bc = 0;
                while (true) {
                    ComPtr<IDiaSymbol> bsym;
                    if (FAILED(enum_bases->Next(1, bsym.put(), &bc)) || bc != 1 || !bsym) break;
                    LONG boff = 0;
                    BOOL bvirt = FALSE;
                    bsym->get_offset(&boff);
                    bsym->get_virtualBaseClass(&bvirt);
                    rec.bases.push_back(PdbBaseInfo{
                        Demangler::clean_type_string(get_sym_name(bsym.get())),
                        static_cast<int32_t>(boff),
                        bvirt != FALSE
                    });
                }
            }

            // Data members
            ComPtr<IDiaEnumSymbols> enum_data;
            if (SUCCEEDED(udt->findChildren(SymTagData, nullptr, nsNone, enum_data.put())) && enum_data) {
                ULONG dc = 0;
                while (true) {
                    ComPtr<IDiaSymbol> dsym;
                    if (FAILED(enum_data->Next(1, dsym.put(), &dc)) || dc != 1 || !dsym) break;
                    DWORD data_kind = 0;
                    dsym->get_dataKind(&data_kind);
                    if (data_kind != DataIsMember) continue;

                    LONG foff = 0;
                    dsym->get_offset(&foff);
                    if (foff < 0) continue;

                    ComPtr<IDiaSymbol> ftype;
                    dsym->get_type(ftype.put());
                    ULONGLONG flen = 4;
                    if (ftype) ftype->get_length(&flen);

                    PdbFieldInfo fi;
                    fi.offset = static_cast<uint32_t>(foff);
                    fi.size = static_cast<uint32_t>(flen > 0 ? flen : 4);
                    fi.name = get_sym_name(dsym.get());
                    fi.type = format_dia_type(ftype.get());
                    rec.fields[fi.offset] = std::move(fi);
                }
            }
        }
    }

    report.pdb_udt_count = static_cast<uint32_t>(pdb_classes.size());
    uint32_t poly_pdb_count = 0;
    for (const auto& vcls : pdb_instantiated_vtable_classes) {
        if (pdb_classes.contains(vcls)) ++poly_pdb_count;
    }
    report.pdb_polymorphic_udt_count = poly_pdb_count;

    // Helper to resolve a direct member, an embedded POD sub-struct member, OR an inherited base-class member
    // (critical under `/O2`, `/LTCG`, and `/GR-` when intermediate base ctors/vtables are inlined into the derived layout!)
    auto find_pdb_field_at_offset = [&](auto& self, const PdbClassRecord& rec, uint32_t off, int depth) -> std::optional<PdbFieldInfo> {
        if (depth > 6) return std::nullopt;
        auto direct = rec.fields.find(off);
        if (direct != rec.fields.end()) {
            auto sub_it = pdb_classes.find(direct->second.type);
            if (sub_it != pdb_classes.end()) {
                auto inner0 = self(self, sub_it->second, 0, depth + 1);
                if (inner0.has_value()) {
                    inner0->offset = off;
                    return inner0;
                }
            }
            return direct->second;
        }
        for (const auto& [foff, fi] : rec.fields) {
            if (off > foff && off < foff + fi.size) {
                auto sub_it = pdb_classes.find(fi.type);
                if (sub_it != pdb_classes.end()) {
                    auto inner = self(self, sub_it->second, off - foff, depth + 1);
                    if (inner.has_value()) {
                        inner->offset = off;
                        return inner;
                    }
                }
            }
        }
        // Walk PDB base classes (handles inherited members materialized inside derived layout under /O2 or /GR-)
        for (const auto& base : rec.bases) {
            if (base.offset < 0 || off < static_cast<uint32_t>(base.offset)) continue;
            auto bit = pdb_classes.find(base.name);
            if (bit != pdb_classes.end()) {
                auto bres = self(self, bit->second, off - static_cast<uint32_t>(base.offset), depth + 1);
                if (bres.has_value()) {
                    bres->offset = off;
                    return bres;
                }
            }
        }
        return std::nullopt;
    };

    // Count true scalar/member slots in a PDB class record (expanding 1-level embedded POD structs)
    auto count_true_own_fields = [&](const PdbClassRecord& rec) -> uint32_t {
        uint32_t cnt = 0;
        for (const auto& [foff, fi] : rec.fields) {
            auto sub_it = pdb_classes.find(fi.type);
            if (sub_it != pdb_classes.end() && !sub_it->second.fields.empty()) {
                cnt += static_cast<uint32_t>(sub_it->second.fields.size());
            } else {
                ++cnt;
            }
        }
        return cnt;
    };

    // Step 2: Validate binary inference (TP / FP / FN + Confidence Calibration) & optionally enrich classes
    std::unordered_set<std::string> matched_pdb_names;
    for (auto& cls : session.model.classes) {
        if (cls.domain == ClassDomain::RuntimeOrSTL) continue;

        auto it = pdb_classes.find(cls.full_demangled_name);
        if (it == pdb_classes.end()) {
            it = pdb_classes.find(cls.short_name);
        }
        // Fallback for `/GR-` (No-RTTI) classes: match by primary VTable RVA against `??_7` PublicSymbol!
        if (it == pdb_classes.end() && !cls.vtable_indices.empty()) {
            const uint32_t vt_rva = session.model.vtables[cls.vtable_indices.front()].rva;
            auto pub_it = pdb_vtable_rva_to_class.find(vt_rva);
            if (pub_it != pdb_vtable_rva_to_class.end()) {
                it = pdb_classes.find(pub_it->second);
            }
        }

        if (it == pdb_classes.end()) {
            // Check if it's a compiler/CRT internal helper vs genuine application FP
            if (!cls.short_name.starts_with("_") && !cls.short_name.starts_with("__")) {
                ++report.class_fp;
            }
            continue;
        }

        const auto& prec = it->second;
        matched_pdb_names.insert(prec.name);
        ++report.matched_classes;
        ++report.class_tp;

        if (options.validate_binary_inference) {
            const bool exact_sz = (cls.inferred_size == prec.size);
            if (exact_sz) {
                ++report.exact_sizeof_matches;
            } else {
                report.notes.push_back("[Size Diff] " + prec.name + ": binary=" +
                                       std::to_string(cls.inferred_size) + " vs PDB=" + std::to_string(prec.size));
            }

            if (cls.confidence_breakdown.size_score >= 0.85) {
                ++report.sizeof_exact_claims;
                if (exact_sz) ++report.sizeof_exact_tp;
                else          ++report.sizeof_exact_fp;
                record_calibration(cls.confidence_breakdown.size_score, exact_sz);
            } else if (cls.inferred_size > 0) {
                ++report.sizeof_bound_claims;
                if (cls.inferred_size <= prec.size) ++report.sizeof_bound_valid;
            }

            size_t direct_bin_bases = 0;
            for (const auto& b : cls.base_classes) {
                if (b.is_direct) ++direct_bin_bases;
            }
            const bool inh_ok = (direct_bin_bases == prec.bases.size());
            if (inh_ok) {
                ++report.exact_inheritance_matches;
            }
            if (cls.has_rtti) {
                record_calibration(cls.confidence_breakdown.identity_score, inh_ok);
            }

            uint32_t cls_field_tp = 0;
            for (const auto& bf : cls.fields) {
                ++report.binary_fields_checked;
                const std::string eff_t = session.effective_field_type(cls, bf);
                auto pf_opt = find_pdb_field_at_offset(find_pdb_field_at_offset, prec, bf.offset, 0);
                if (pf_opt.has_value()) {
                    ++report.exact_field_offset_matches;
                    ++cls_field_tp;
                    const bool type_ok = types_roughly_compatible(eff_t, pf_opt->type);
                    if (type_ok) ++report.exact_field_type_matches;
                    else         ++report.field_type_fp;
                    record_calibration(bf.confidence, type_ok);
                } else {
                    ++report.field_offset_fp;
                    record_calibration(bf.confidence, false);
                }
            }

            const uint32_t true_own_cnt = count_true_own_fields(prec);
            if (true_own_cnt > cls_field_tp) {
                report.field_offset_fn += (true_own_cnt - cls_field_tp);
            }
        }

        if (options.enrich_model) {
            if (!cls.has_rtti) {
                cls.full_demangled_name = prec.name;
                Demangler::split_namespace_and_name(prec.name, cls.namespace_name, cls.short_name);
            }
            cls.inferred_size = prec.size;
            cls.size_confidence = 1.0;
            cls.size_source_note = "PDB UDT definition";
            cls.sources |= Evidence_PDB;
            cls.overall_confidence = 1.0;

            cls.fields.clear();
            for (const auto& [off, pf] : prec.fields) {
                MemberField mf;
                mf.offset = pf.offset;
                mf.size = pf.size;
                mf.inferred_name = pf.name;
                mf.inferred_type = pf.type;
                mf.confidence = 1.0;
                mf.sources = Evidence_PDB;
                mf.observed_access = "PDB Symbol Definition";
                mf.type_certainty = "Confirmed (PDB)";
                mf.evidence_note = "PDB Symbol";
                cls.fields.push_back(std::move(mf));
            }
        }
    }

    for (const auto& vcls : pdb_instantiated_vtable_classes) {
        if (pdb_classes.contains(vcls) && !matched_pdb_names.contains(vcls)) {
            ++report.class_fn;
        }
    }

    // Step 3: Enrich Virtual Method names & parameter lists via `findSymbolByRVA`
    uint32_t enriched_methods = 0;
    if (options.enrich_model) {
        for (auto& vt : session.model.vtables) {
            for (auto& vm : vt.methods) {
                if (vm.is_pure_virtual || vm.target_rva == 0) continue;

                ComPtr<IDiaSymbol> fn_sym;
                if (FAILED(dia_session->findSymbolByRVA(vm.target_rva, SymTagFunction, fn_sym.put())) || !fn_sym) {
                    continue;
                }

                std::string raw_fn_name = Demangler::clean_type_string(get_sym_name(fn_sym.get()));
                if (!raw_fn_name.empty()) {
                    std::string ns_part, short_fn;
                    Demangler::split_namespace_and_name(raw_fn_name, ns_part, short_fn);
                    if (short_fn.find("`scalar deleting destructor'") != std::string::npos ||
                        short_fn.find("`vector deleting destructor'") != std::string::npos ||
                        short_fn.starts_with("~")) {
                        vm.is_destructor = true;
                        if (const auto* owner = session.model.find_class(vt.owner_class_key)) {
                            vm.inferred_name = "~" + owner->short_name;
                        }
                        vm.return_type.clear();
                        vm.params.clear();
                    } else if (!short_fn.empty()) {
                        vm.inferred_name = short_fn;
                    }
                }

                if (!vm.is_destructor) {
                    // Collect parameter names from DataIsParam children
                    std::vector<std::string> param_names;
                    ComPtr<IDiaEnumSymbols> enum_params;
                    if (SUCCEEDED(fn_sym->findChildren(SymTagData, nullptr, nsNone, enum_params.put())) && enum_params) {
                        ULONG pc = 0;
                        while (true) {
                            ComPtr<IDiaSymbol> psym;
                            if (FAILED(enum_params->Next(1, psym.put(), &pc)) || pc != 1 || !psym) break;
                            DWORD dk = 0;
                            psym->get_dataKind(&dk);
                            if (dk == DataIsParam) {
                                std::string pname = get_sym_name(psym.get());
                                if (pname != "this") {
                                    param_names.push_back(pname);
                                }
                            }
                        }
                    }

                    // Collect return & parameter types from SymTagFunctionType
                    ComPtr<IDiaSymbol> fn_type;
                    if (SUCCEEDED(fn_sym->get_type(fn_type.put())) && fn_type) {
                        ComPtr<IDiaSymbol> ret_type;
                        if (SUCCEEDED(fn_type->get_type(ret_type.put())) && ret_type) {
                            vm.return_type = format_dia_type(ret_type.get());
                        }

                        ComPtr<IDiaEnumSymbols> enum_args;
                        if (SUCCEEDED(fn_type->findChildren(SymTagFunctionArgType, nullptr, nsNone, enum_args.put())) && enum_args) {
                            vm.params.clear();
                            ULONG ac = 0;
                            size_t idx = 0;
                            while (true) {
                                ComPtr<IDiaSymbol> asym;
                                if (FAILED(enum_args->Next(1, asym.put(), &ac)) || ac != 1 || !asym) break;
                                ComPtr<IDiaSymbol> atype;
                                asym->get_type(atype.put());
                                std::string tstr = format_dia_type(atype.get());
                                std::string nstr = (idx < param_names.size() && !param_names[idx].empty())
                                                       ? param_names[idx]
                                                       : ("arg" + std::to_string(idx + 1));
                                vm.params.push_back(InferredParam{std::move(tstr), std::move(nstr)});
                                ++idx;
                            }
                        }
                    }
                }

                vm.confidence = 1.0;
                vm.sources |= Evidence_PDB;
                ++enriched_methods;
            }
        }
        session.loaded_pdb_path = pdb_path.string();
    }

    if (options.validate_binary_inference) {
        session.pdb_validation = report;
        session.log("[PDB Validation] Matched " + std::to_string(report.matched_classes) +
                    " classes, exact sizeof=" + std::to_string(report.exact_sizeof_matches) +
                    "/" + std::to_string(report.matched_classes) +
                    ", exact field offsets=" + std::to_string(report.exact_field_offset_matches) +
                    "/" + std::to_string(report.binary_fields_checked) + ".");
    }
    if (options.enrich_model) {
        IntelligenceAnalyzer::recompute_confidence_scores(session);
        session.log("[PDB Enrich] Applied PDB symbols from '" + pdb_path.filename().string() +
                    "' (" + std::to_string(enriched_methods) + " virtual methods upgraded).");
    }

    return true;
#endif
}

} // namespace archaeologist

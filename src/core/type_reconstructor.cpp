#include "archaeologist/type_reconstructor.hpp"

namespace archaeologist {

namespace {

IRType parse_cpp_type_to_ir(const std::string& cpp_t) {
    if (cpp_t == "void")     return IRType::make_void();
    if (cpp_t == "bool")     return IRType::make_bool();
    if (cpp_t == "float")    return IRType::make_float(32);
    if (cpp_t == "double")   return IRType::make_float(64);
    if (cpp_t == "int8_t")   return IRType::make_int(8, true);
    if (cpp_t == "uint8_t")  return IRType::make_int(8, false);
    if (cpp_t == "int16_t")  return IRType::make_int(16, true);
    if (cpp_t == "uint16_t") return IRType::make_int(16, false);
    if (cpp_t == "int32_t" || cpp_t == "int")  return IRType::make_int(32, true);
    if (cpp_t == "uint32_t") return IRType::make_int(32, false);
    if (cpp_t == "int64_t")  return IRType::make_int(64, true);
    if (cpp_t == "uint64_t") return IRType::make_int(64, false);
    if (!cpp_t.empty() && cpp_t.back() == '*') {
        return IRType::make_ptr(cpp_t.substr(0, cpp_t.size() - 1), 64);
    }
    return IRType::make_struct(cpp_t, 64);
}

} // namespace

void TypeReconstructor::refine_function_types(const AnalysisSession& session, IRFunction& fn) {
    const ReconstructedClass* owner = nullptr;
    if (!fn.attributed_class_key.empty()) {
        owner = session.model.find_class(fn.attributed_class_key);
    }

    // 1. Bind `this` parameter type to reconstructed class pointer
    if (owner) {
        const std::string qname = session.effective_qualified_name(*owner);
        for (auto& p : fn.parameters) {
            if (p.is_this_ptr) {
                p.type = IRType::make_ptr(qname, fn.is_64bit ? 64 : 32);
                p.name = "this";
                p.confidence = std::max(p.confidence, owner->confidence_breakdown.identity_score);
            }
        }

        // Propagate virtual method signature evidence from VTable analysis when available
        for (size_t vti : owner->vtable_indices) {
            const auto& vt = session.model.vtables[vti];
            for (const auto& vm : vt.methods) {
                if (vm.target_rva == fn.rva) {
                    if (!vm.return_type.empty() && fn.return_type.kind == IRTypeKind::Unknown) {
                        fn.return_type = parse_cpp_type_to_ir(vm.return_type);
                    }
                    // Refine non-this parameter types if VTable analysis recovered narrower types
                    size_t non_this_idx = 0;
                    for (auto& p : fn.parameters) {
                        if (p.is_this_ptr) continue;
                        if (non_this_idx < vm.params.size()) {
                            p.type = parse_cpp_type_to_ir(vm.params[non_this_idx].type);
                        }
                        ++non_this_idx;
                    }
                    break;
                }
            }
        }

        // 2. Annotate FieldLoad / FieldStore instructions against `this` with recovered field names & types
        for (auto& bb : fn.blocks) {
            for (auto& insn : bb.instructions) {
                if ((insn.op == IROp::FieldLoad || insn.op == IROp::FieldStore) &&
                    !insn.operands.empty() && insn.operands[0].kind == IRValueKind::Param &&
                    insn.operands[0].name == "this" && insn.field_offset >= 0) {
                    for (const auto& f : owner->fields) {
                        if (static_cast<int32_t>(f.offset) == insn.field_offset) {
                            insn.field_name = session.effective_field_name(*owner, f);
                            const IRType ft = parse_cpp_type_to_ir(session.effective_field_type(*owner, f));
                            if (insn.op == IROp::FieldLoad) {
                                insn.result_type = ft;
                                insn.dst.type = ft;
                            }
                            insn.confidence = std::max(insn.confidence, f.confidence);
                            break;
                        }
                    }
                }
            }
        }
    }
}

} // namespace archaeologist

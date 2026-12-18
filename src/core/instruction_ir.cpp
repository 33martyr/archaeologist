#include "archaeologist/instruction_ir.hpp"

#include <cstdio>
#include <sstream>

namespace archaeologist {

std::string IRType::to_cpp_type() const {
    switch (kind) {
        case IRTypeKind::Void:
            return "void";
        case IRTypeKind::Bool:
            return "bool";
        case IRTypeKind::Int:
            if (is_signed) {
                switch (bit_width) {
                    case 8:  return "int8_t";
                    case 16: return "int16_t";
                    case 32: return "int32_t";
                    case 64: return "int64_t";
                    default: return "int64_t";
                }
            } else {
                switch (bit_width) {
                    case 8:  return "uint8_t";
                    case 16: return "uint16_t";
                    case 32: return "uint32_t";
                    case 64: return "uint64_t";
                    default: return "uint64_t";
                }
            }
        case IRTypeKind::Float:
            return (bit_width >= 64) ? "double" : "float";
        case IRTypeKind::Pointer:
            if (type_name.empty()) return "void*";
            if (type_name.back() == '*') return type_name;
            return type_name + "*";
        case IRTypeKind::Struct:
            return type_name.empty() ? "uint8_t" : type_name;
        case IRTypeKind::Unknown:
        default:
            switch (bit_width) {
                case 8:  return "uint8_t";
                case 16: return "uint16_t";
                case 32: return "uint32_t";
                default: return "uint64_t";
            }
    }
}

std::string IRValue::to_string() const {
    char buf[64];
    switch (kind) {
        case IRValueKind::None:
            return "<none>";
        case IRValueKind::ConstInt:
            if (int_val >= -1024 && int_val <= 1024) {
                return std::to_string(int_val);
            }
            std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(int_val));
            return buf;
        case IRValueKind::ConstFloat:
            std::snprintf(buf, sizeof(buf), "%.6g", float_val);
            return buf;
        case IRValueKind::VReg:
            if (!name.empty()) {
                return ssa_version > 0 ? (name + "." + std::to_string(ssa_version)) : name;
            }
            if (ssa_version > 0) {
                return "v" + std::to_string(slot_id) + "." + std::to_string(ssa_version);
            }
            return "v" + std::to_string(slot_id);
        case IRValueKind::Param:
            return !name.empty() ? name : ("arg" + std::to_string(slot_id));
        case IRValueKind::StackSlot:
            if (!name.empty()) return name;
            if (stack_offset < 0) {
                std::snprintf(buf, sizeof(buf), "local_0x%X", static_cast<unsigned>(-stack_offset));
            } else {
                std::snprintf(buf, sizeof(buf), "stack_arg_0x%X", static_cast<unsigned>(stack_offset));
            }
            return buf;
        case IRValueKind::Global:
            if (!name.empty()) return name;
            std::snprintf(buf, sizeof(buf), "g_0x%X", global_rva);
            return buf;
        case IRValueKind::Undef:
            return "undef";
    }
    return "<invalid>";
}

std::string format_ir_op(IROp op) {
    switch (op) {
        case IROp::Nop:          return "nop";
        case IROp::Assign:       return "assign";
        case IROp::Phi:          return "phi";
        case IROp::Add:          return "add";
        case IROp::Sub:          return "sub";
        case IROp::Mul:          return "mul";
        case IROp::Div:          return "div";
        case IROp::Mod:          return "mod";
        case IROp::Neg:          return "neg";
        case IROp::BitAnd:       return "and";
        case IROp::BitOr:        return "or";
        case IROp::BitXor:       return "xor";
        case IROp::BitNot:       return "not";
        case IROp::Shl:          return "shl";
        case IROp::Shr:          return "shr";
        case IROp::Sar:          return "sar";
        case IROp::CmpEq:        return "cmp.eq";
        case IROp::CmpNe:        return "cmp.ne";
        case IROp::CmpLt:        return "cmp.lt";
        case IROp::CmpLe:        return "cmp.le";
        case IROp::CmpGt:        return "cmp.gt";
        case IROp::CmpGe:        return "cmp.ge";
        case IROp::LogicalAnd:   return "land";
        case IROp::LogicalOr:    return "lor";
        case IROp::LogicalNot:   return "lnot";
        case IROp::Select:       return "select";
        case IROp::ZeroExtend:   return "zext";
        case IROp::SignExtend:   return "sext";
        case IROp::Truncate:     return "trunc";
        case IROp::IntToFloat:   return "itof";
        case IROp::FloatToInt:   return "ftoi";
        case IROp::BitCast:      return "bitcast";
        case IROp::PtrAdd:       return "ptradd";
        case IROp::Load:         return "load";
        case IROp::Store:        return "store";
        case IROp::FieldLoad:    return "field.load";
        case IROp::FieldStore:   return "field.store";
        case IROp::AddressOf:    return "addrof";
        case IROp::Call:         return "call";
        case IROp::IndirectCall: return "icall";
        case IROp::Branch:       return "br";
        case IROp::CondBranch:   return "cbr";
        case IROp::Switch:       return "switch";
        case IROp::Return:       return "ret";
        case IROp::Unsupported:  return "unsupported";
    }
    return "unknown";
}

std::string IRInstruction::to_string() const {
    std::ostringstream oss;
    char rva_buf[32];
    std::snprintf(rva_buf, sizeof(rva_buf), "0x%X", origin_rva);
    oss << "[" << rva_buf << "] ";

    if (dst.is_valid()) {
        oss << dst.to_string() << " : " << result_type.to_cpp_type() << " = ";
    }
    oss << format_ir_op(op);

    if (op == IROp::Phi) {
        oss << " (";
        for (size_t i = 0; i < phi_incoming.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << "bb" << phi_incoming[i].first << ":" << phi_incoming[i].second.to_string();
        }
        oss << ")";
    } else if (op == IROp::Branch) {
        oss << " bb" << true_block;
    } else if (op == IROp::CondBranch) {
        oss << " " << (operands.empty() ? "?" : operands[0].to_string())
            << " ? bb" << true_block << " : bb" << false_block;
    } else if (op == IROp::Call) {
        oss << " " << (!call_target_name.empty() ? call_target_name : "sub") << "(";
        for (size_t i = 0; i < operands.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << operands[i].to_string();
        }
        oss << ")";
    } else if (op == IROp::Unsupported) {
        oss << " \"" << source_text << "\" // " << unsupported_reason;
    } else {
        for (size_t i = 0; i < operands.size(); ++i) {
            oss << (i == 0 ? " " : ", ") << operands[i].to_string();
        }
        if (op == IROp::FieldLoad || op == IROp::FieldStore) {
            oss << " [+" << field_offset << "]";
        }
    }
    return oss.str();
}

IRInstruction& IRFunction::append_insn(uint32_t block_id, IRInstruction insn) {
    insn.id = next_insn_id++;
    insn.block_id = block_id;
    blocks[block_id].instructions.push_back(std::move(insn));
    return blocks[block_id].instructions.back();
}

std::string IRFunction::dump_text() const {
    std::ostringstream oss;
    oss << "ir_func " << name << " @ 0x" << std::hex << rva << std::dec
        << " -> " << return_type.to_cpp_type() << "\n";
    for (const auto& bb : blocks) {
        oss << "  bb" << bb.id << " [0x" << std::hex << bb.start_rva << "..0x" << bb.end_rva << std::dec << "]:\n";
        for (const auto& insn : bb.instructions) {
            if (insn.is_dead) continue;
            oss << "    " << insn.to_string() << "\n";
        }
    }
    return oss.str();
}

} // namespace archaeologist

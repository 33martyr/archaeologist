#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace archaeologist {

enum class IRTypeKind : uint8_t {
    Void,
    Bool,
    Int,
    Float,
    Pointer,
    Struct,
    Unknown
};

struct IRType {
    IRTypeKind kind = IRTypeKind::Unknown;
    uint16_t bit_width = 64;
    bool is_signed = false;
    std::string type_name; // Pointee / struct / class name when known

    static IRType make_void() { return IRType{IRTypeKind::Void, 0, false, "void"}; }
    static IRType make_bool() { return IRType{IRTypeKind::Bool, 1, false, "bool"}; }
    static IRType make_int(uint16_t bits, bool is_signed = false) {
        return IRType{IRTypeKind::Int, bits, is_signed, {}};
    }
    static IRType make_float(uint16_t bits = 32) {
        return IRType{IRTypeKind::Float, bits, true, bits == 64 ? "double" : "float"};
    }
    static IRType make_ptr(std::string pointee = "void", uint16_t ptr_bits = 64) {
        return IRType{IRTypeKind::Pointer, ptr_bits, false, std::move(pointee)};
    }
    static IRType make_struct(std::string name, uint16_t bits = 64) {
        return IRType{IRTypeKind::Struct, bits, false, std::move(name)};
    }
    static IRType make_unknown(uint16_t bits = 64) {
        return IRType{IRTypeKind::Unknown, bits, false, {}};
    }

    bool operator==(const IRType& o) const {
        return kind == o.kind && bit_width == o.bit_width &&
               is_signed == o.is_signed && type_name == o.type_name;
    }
    bool operator!=(const IRType& o) const { return !(*this == o); }

    std::string to_cpp_type() const;
};

enum class IRValueKind : uint8_t {
    None,
    ConstInt,
    ConstFloat,
    VReg,      // Architecture-independent abstract register / temporary slot
    Param,     // Formal function parameter (index 0..N)
    StackSlot, // Local stack variable identified by frame-relative offset
    Global,    // Global address / symbol RVA
    Undef
};

struct IRValue {
    IRValueKind kind = IRValueKind::None;
    IRType type = IRType::make_unknown(64);

    int64_t int_val = 0;
    double float_val = 0.0;
    uint32_t slot_id = 0;      // Abstract VReg ID or Param index
    uint32_t ssa_version = 0;  // 0 = pre-SSA; >= 1 = SSA definition version
    int32_t stack_offset = 0;  // Frame-relative byte offset for StackSlot
    uint32_t global_rva = 0;   // Image RVA for Global
    std::string name;          // Optional symbolic / recovered name

    static IRValue none() { return IRValue{}; }
    static IRValue const_int(int64_t v, uint16_t bits = 64, bool is_signed = true) {
        IRValue r;
        r.kind = IRValueKind::ConstInt;
        r.type = IRType::make_int(bits, is_signed);
        r.int_val = v;
        return r;
    }
    static IRValue const_float(double v, uint16_t bits = 64) {
        IRValue r;
        r.kind = IRValueKind::ConstFloat;
        r.type = IRType::make_float(bits);
        r.float_val = v;
        return r;
    }
    static IRValue vreg(uint32_t id, IRType t = IRType::make_int(64, false), uint32_t ver = 0) {
        IRValue r;
        r.kind = IRValueKind::VReg;
        r.type = std::move(t);
        r.slot_id = id;
        r.ssa_version = ver;
        return r;
    }
    static IRValue param(uint32_t idx, IRType t, std::string n = {}) {
        IRValue r;
        r.kind = IRValueKind::Param;
        r.type = std::move(t);
        r.slot_id = idx;
        r.name = std::move(n);
        return r;
    }
    static IRValue stack_slot(int32_t offset, IRType t, std::string n = {}) {
        IRValue r;
        r.kind = IRValueKind::StackSlot;
        r.type = std::move(t);
        r.stack_offset = offset;
        r.name = std::move(n);
        return r;
    }
    static IRValue global(uint32_t rva, IRType t, std::string n = {}) {
        IRValue r;
        r.kind = IRValueKind::Global;
        r.type = std::move(t);
        r.global_rva = rva;
        r.name = std::move(n);
        return r;
    }

    bool is_valid() const { return kind != IRValueKind::None; }
    bool is_ssa_var() const { return kind == IRValueKind::VReg; }
    std::string to_string() const;
};

enum class IROp : uint8_t {
    Nop,
    Assign,
    Phi,

    // Arithmetic
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Neg,

    // Bitwise
    BitAnd,
    BitOr,
    BitXor,
    BitNot,
    Shl,
    Shr,
    Sar,

    // Comparisons (result is Bool)
    CmpEq,
    CmpNe,
    CmpLt,
    CmpLe,
    CmpGt,
    CmpGe,

    // Logical & Conditional Select
    LogicalAnd,
    LogicalOr,
    LogicalNot,
    Select,     // dst = ops[0] ? ops[1] : ops[2]

    // Conversions & Pointer Arithmetic
    ZeroExtend,
    SignExtend,
    Truncate,
    IntToFloat,
    FloatToInt,
    BitCast,
    PtrAdd,

    // Memory & Struct Fields
    Load,       // dst = *ops[0]
    Store,      // *ops[0] = ops[1]
    FieldLoad,  // dst = ops[0]->field_offset
    FieldStore, // ops[0]->field_offset = ops[1]
    AddressOf,  // dst = &ops[0]

    // Control Flow & Calls
    Call,         // dst = call_target(ops...)
    IndirectCall, // dst = (*ops[0])(ops[1..])
    Branch,       // goto true_block
    CondBranch,   // if (ops[0]) goto true_block else goto false_block
    Switch,       // switch (ops[0])
    Return,       // return ops[0] (optional)

    // Explicit unsupported/unmodeled instruction record
    Unsupported
};

std::string format_ir_op(IROp op);

struct IRInstruction {
    uint32_t id = 0;
    uint32_t block_id = 0;

    // Binary Provenance
    uint32_t origin_rva = 0;
    uint32_t origin_size = 0;
    std::string source_mnemonic;
    std::string source_text;
    double confidence = 0.90;

    IROp op = IROp::Nop;
    IRType result_type = IRType::make_void();
    IRValue dst;
    std::vector<IRValue> operands;

    // Phi-node incoming pairs: (predecessor_block_id, value)
    std::vector<std::pair<uint32_t, IRValue>> phi_incoming;

    // Call metadata
    uint32_t call_target_rva = 0;
    std::string call_target_name;

    // Struct field metadata
    int32_t field_offset = 0;
    std::string field_name;

    // Branch / Switch targets (block IDs)
    uint32_t true_block = 0;
    uint32_t false_block = 0;
    std::vector<std::pair<int64_t, uint32_t>> switch_cases;
    uint32_t switch_default_block = 0;

    // Memory / alias tracking version
    uint32_t mem_version = 0;
    bool has_side_effects = false;
    bool is_dead = false;

    std::string unsupported_reason;

    std::string to_string() const;
};

struct IRBasicBlock {
    uint32_t id = 0;
    uint32_t start_rva = 0;
    uint32_t end_rva = 0;
    bool is_exit = false;
    bool is_loop_header = false;
    uint32_t idom = 0xFFFFFFFFu;
    uint32_t post_idom = 0xFFFFFFFFu;
    uint32_t loop_depth = 0;

    std::vector<uint32_t> predecessors;
    std::vector<uint32_t> successors;
    std::vector<IRInstruction> instructions;
};

struct IRStackVariable {
    int32_t frame_offset = 0; // Negative = local, Positive = incoming stack arg/shadow
    uint32_t byte_size = 4;
    IRType type = IRType::make_int(32, true);
    std::string name;
    bool is_parameter_home = false;
    bool is_saved_nonvolatile = false;
    uint32_t read_count = 0;
    uint32_t write_count = 0;
    double confidence = 0.70;
};

struct IRParameter {
    uint32_t index = 0;
    uint32_t abstract_reg_slot = 0; // Architectural-independent VReg slot initialized at entry
    bool is_float_reg = false;
    bool is_this_ptr = false;
    IRType type = IRType::make_int(64, false);
    std::string name;
    double confidence = 0.75;
};

struct IRFunction {
    uint32_t rva = 0;
    uint32_t end_rva = 0;
    std::string name;
    std::string attributed_class_key;
    bool is_method = false;
    bool is_64bit = true;
    bool is_ssa = false;

    IRType return_type = IRType::make_void();
    std::vector<IRParameter> parameters;
    std::vector<IRStackVariable> stack_vars;
    std::vector<IRBasicBlock> blocks;

    uint32_t next_insn_id = 1;
    uint32_t next_vreg_slot = 64; // 0..63 reserved for architectural-mapped abstract slots
    uint32_t lifted_instruction_count = 0;
    uint32_t unsupported_instruction_count = 0;
    double overall_confidence = 0.0;
    std::vector<std::string> diagnostics;

    uint32_t alloc_vreg_slot() { return next_vreg_slot++; }
    IRInstruction& append_insn(uint32_t block_id, IRInstruction insn);
    std::string dump_text() const;
};

} // namespace archaeologist

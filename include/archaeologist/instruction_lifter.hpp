#pragma once

#include "archaeologist/cfg_analyzer.hpp"
#include "archaeologist/instruction_ir.hpp"
#include "archaeologist/model.hpp"
#include "archaeologist/pe_image.hpp"

#include <cstdint>

namespace archaeologist {

// Abstract architecture-independent register slots reserved for lifting Windows x64/x86 ABI
// (IR itself never depends on x86 register names; these indices map to abstract VReg slots 0..31)
namespace ir_slot {
    constexpr uint32_t kRetValInt   = 0;  // ABI integer return value (RAX / EAX)
    constexpr uint32_t kArg0Int     = 1;  // ABI integer arg0 / this (RCX)
    constexpr uint32_t kArg1Int     = 2;  // ABI integer arg1 (RDX)
    constexpr uint32_t kCalleeSave0 = 3;  // RBX
    constexpr uint32_t kStackPtr    = 4;  // RSP / ESP
    constexpr uint32_t kFramePtr    = 5;  // RBP / EBP
    constexpr uint32_t kCalleeSave1 = 6;  // RSI
    constexpr uint32_t kCalleeSave2 = 7;  // RDI
    constexpr uint32_t kArg2Int     = 8;  // ABI integer arg2 (R8)
    constexpr uint32_t kArg3Int     = 9;  // ABI integer arg3 (R9)
    constexpr uint32_t kScratch0    = 10; // R10
    constexpr uint32_t kScratch1    = 11; // R11
    constexpr uint32_t kCalleeSave3 = 12; // R12
    constexpr uint32_t kCalleeSave4 = 13; // R13
    constexpr uint32_t kCalleeSave5 = 14; // R14
    constexpr uint32_t kCalleeSave6 = 15; // R15
    constexpr uint32_t kFpBase      = 16; // XMM0..XMM15 -> slots 16..31 (XMM0 = ret/arg0 float)
    constexpr uint32_t kFlagCond    = 32; // Abstract condition value produced by CMP/TEST
} // namespace ir_slot

class InstructionLifter {
public:
    // Lifts a single function's Zydis machine code + CFG into an architecture-independent Typed IRFunction.
    // Unsupported instructions are explicitly preserved as `IROp::Unsupported` with diagnostics.
    static IRFunction lift_function(
        const PEImage& pe,
        const AnalysisSession& session,
        const AnalyzedFunction& fn);
};

} // namespace archaeologist

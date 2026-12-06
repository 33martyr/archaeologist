// CBinaryArchive.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 71% [Identity 95%, VTable 94%, Size 45%, Layout 59%]
// Mangled RTTI: .?AVCBinaryArchive@Engine@@
// sizeof: 0x48 (72 bytes) — Aligned upper bound of accessed fields/vptrs
#pragma once

#include <cstddef>
#include <cstdint>
#include "CStreamReader.hpp"
#include "CStreamWriter.hpp"

namespace Engine {

class CBinaryArchive : public Engine::CStreamReader, public Engine::CStreamWriter {
public:
    // VTable @ RVA 0x8CF8 (subobject +0x0, 2 slots)
    // VTable @ RVA 0x8D18 (subobject +0x18 for Engine::CStreamWriter, 1 slots)
    // VTable @ RVA 0x8D30 (subobject +0x38, 2 slots)
    virtual uint64_t Function_0x2210(); // [slot #1 | RVA 0x2210 | 75%]
    virtual int32_t Function_0x25A0(int32_t arg1); // [slot #0 | RVA 0x25A0 | 75%]
    virtual int32_t Function_0x2260(); // [slot #1 | RVA 0x2260 | 75%]

public:
    int32_t field_0x40; // +0x40 | 4B access (1R/0W) | Type: Medium (32-bit GPR integer ops)
};

} // namespace Engine

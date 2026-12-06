// CStreamReader.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 69% [Identity 95%, VTable 94%, Size 45%, Layout 52%]
// Mangled RTTI: .?AVCStreamReader@Engine@@
// sizeof: 0x28 (40 bytes) — Aligned upper bound of accessed fields/vptrs
#pragma once

#include <cstddef>
#include <cstdint>
#include "CDiamondResource.hpp"

namespace Engine {

class CStreamReader : public virtual Engine::CDiamondResource {
public:
    // VTable @ RVA 0x8C78 (subobject +0x0, 1 slots)
    // VTable @ RVA 0x8C90 (subobject +0x18, 2 slots)
    virtual int32_t Function_0x22B0(int32_t arg1); // [slot #0 | RVA 0x22B0 | 75%]
    virtual int32_t Function_0x2260(); // [slot #1 | RVA 0x2260 | 75%]

public:
    int32_t field_0x10; // +0x10 | 4B access (2R/2W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    int32_t field_0x20; // +0x20 | 4B access (1R/0W) | Type: Medium (32-bit GPR integer ops)
};

} // namespace Engine

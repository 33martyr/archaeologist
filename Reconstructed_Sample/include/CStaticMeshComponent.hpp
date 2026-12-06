// CStaticMeshComponent.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 88% [Identity 95%, VTable 94%, Size 95%, Layout 68%]
// Mangled RTTI: .?AVCStaticMeshComponent@Engine@@
// sizeof: 0x38 (56 bytes) — Sized operator delete in virtual destructor (0x1FF0)
#pragma once

#include <cstddef>
#include <cstdint>
#include "CEntity.hpp"
#include "IRenderable.hpp"
#include "ISerializable.hpp"

namespace Engine {

class CStaticMeshComponent : public Engine::CEntity, public Engine::IRenderable, public Engine::ISerializable {
public:
    // VTable @ RVA 0x8BE8 (subobject +0x0, 4 slots)
    // VTable @ RVA 0x8C18 (subobject +0x18 for Engine::IRenderable, 2 slots)
    // VTable @ RVA 0x8C38 (subobject +0x20 for Engine::ISerializable, 2 slots)
    virtual ~CStaticMeshComponent(); // [slot #0 | RVA 0x1FF0 | 94%]
    virtual float Function_0x2180(int32_t arg1); // [slot #1 | RVA 0x2180 | 75%]
    virtual uint64_t Function_0x2160(); // [slot #1 | RVA 0x2160 | 75%]

public:
    int32_t field_0x28; // +0x28 | 4B access (1R/1W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    float field_0x2C; // +0x2C | 4B access (0R/2W, ctor-init) | Type: High (SSE scalar float ops)
    bool field_0x30; // +0x30 | 1B access (1R/1W, ctor-init) | Type: Medium (0/1 byte flag)
    uint8_t pad_0x31[0x7]; // Tail alignment/unreferenced bytes
};

} // namespace Engine

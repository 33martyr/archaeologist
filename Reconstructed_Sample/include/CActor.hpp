// CActor.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 91% [Identity 95%, VTable 94%, Size 95%, Layout 82%]
// Mangled RTTI: .?AVCActor@Engine@@
// sizeof: 0x28 (40 bytes) — Sized operator delete in virtual destructor (0x1E40)
#pragma once

#include <cstddef>
#include <cstdint>
#include "CEntity.hpp"

namespace Engine {

class CActor : public Engine::CEntity {
public:
    // VTable @ RVA 0x89A8 (subobject +0x0, 5 slots)
    virtual ~CActor(); // [slot #0 | RVA 0x1E40 | 94%]
    virtual float Function_0x24D0(float arg1) override; // [slot #1 | RVA 0x2490 | 75%]
    virtual void Function_0x2310(float arg1, float arg2, float arg3); // [slot #4 | RVA 0x2310 | 75%]

public:
    float field_0x18; // +0x18 | 4B access (1R/3W, ctor-init) | Type: High (SSE scalar float ops)
    float field_0x1C; // +0x1C | 4B access (0R/2W, ctor-init) | Type: High (SSE scalar float ops)
    float field_0x20; // +0x20 | 4B access (0R/2W, ctor-init) | Type: High (SSE scalar float ops)
    uint8_t pad_0x24[0x4]; // Tail alignment/unreferenced bytes
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CActor, field_0x18) == 0x18, "Offset mismatch for CActor::field_0x18");
static_assert(offsetof(CActor, field_0x1C) == 0x1C, "Offset mismatch for CActor::field_0x1C");
static_assert(offsetof(CActor, field_0x20) == 0x20, "Offset mismatch for CActor::field_0x20");
static_assert(sizeof(CActor) == 0x28, "Size mismatch for CActor");
#pragma warning(pop)
#endif

} // namespace Engine

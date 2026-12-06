// CNPC.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 93% [Identity 95%, VTable 94%, Size 95%, Layout 90%]
// Mangled RTTI: .?AVCNPC@Engine@@
// sizeof: 0x30 (48 bytes) — Sized operator delete in virtual destructor (0x1F30)
#pragma once

#include <cstddef>
#include <cstdint>
#include "CActor.hpp"

namespace Engine {

class CNPC : public Engine::CActor {
public:
    // VTable @ RVA 0x8A40 (subobject +0x0, 6 slots)
    virtual ~CNPC(); // [slot #0 | RVA 0x1F30 | 94%]
    virtual float Function_0x24D0(float arg1) override; // [slot #1 | RVA 0x24F0 | 75%]
    virtual int32_t Function_0x2230(); // [slot #5 | RVA 0x2230 | 75%]

public:
    int32_t field_0x28; // +0x28 | 4B access (1R/1W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    float field_0x2C; // +0x2C | 4B access (1R/2W, ctor-init) | Type: High (SSE scalar float ops)
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CNPC, field_0x28) == 0x28, "Offset mismatch for CNPC::field_0x28");
static_assert(offsetof(CNPC, field_0x2C) == 0x2C, "Offset mismatch for CNPC::field_0x2C");
static_assert(sizeof(CNPC) == 0x30, "Size mismatch for CNPC");
#pragma warning(pop)
#endif

} // namespace Engine

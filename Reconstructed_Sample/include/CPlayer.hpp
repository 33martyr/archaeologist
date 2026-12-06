// CPlayer.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 93% [Identity 95%, VTable 94%, Size 95%, Layout 87%]
// Mangled RTTI: .?AVCPlayer@Engine@@
// sizeof: 0x50 (80 bytes) — Sized operator delete in virtual destructor (0x1F60)
#pragma once

#include <cstddef>
#include <cstdint>
#include "CActor.hpp"

namespace Engine { class CWeaponSystem; }

namespace Engine {

class CPlayer : public Engine::CActor {
public:
    // VTable @ RVA 0x89E8 (subobject +0x0, 8 slots)
    virtual ~CPlayer(); // [slot #0 | RVA 0x1F60 | 94%]
    virtual float Function_0x24D0(float arg1) override; // [slot #1 | RVA 0x2530 | 75%]
    virtual uint64_t Function_0x22C0(); // [slot #5 | RVA 0x22C0 | 75%]
    virtual float Function_0x2110(float arg1); // [slot #6 | RVA 0x2110 | 75%]
    virtual int32_t Function_0x2250(); // [slot #7 | RVA 0x2250 | 75%]

public:
    float field_0x28; // +0x28 | 4B access (2R/3W, ctor-init) | Type: High (SSE scalar float ops)
    float field_0x2C; // +0x2C | 4B access (1R/1W, ctor-init) | Type: High (SSE scalar float ops)
    int32_t field_0x30; // +0x30 | 4B access (1R/1W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    uint8_t pad_0x34[0x4];
    double field_0x38; // +0x38 | 8B access (1R/1W) | Type: High (SSE scalar double ops)
    void* field_0x40; // +0x40 | 8B access (1R/1W, ctor-init) | Type: High (Dereferenced pointer)
    Engine::CWeaponSystem* field_0x48; // +0x48 | 8B access (1R/1W, ctor-init) | Type: High (Constructed object pointer stored)
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CPlayer, field_0x28) == 0x28, "Offset mismatch for CPlayer::field_0x28");
static_assert(offsetof(CPlayer, field_0x2C) == 0x2C, "Offset mismatch for CPlayer::field_0x2C");
static_assert(offsetof(CPlayer, field_0x30) == 0x30, "Offset mismatch for CPlayer::field_0x30");
static_assert(offsetof(CPlayer, field_0x38) == 0x38, "Offset mismatch for CPlayer::field_0x38");
static_assert(offsetof(CPlayer, field_0x40) == 0x40, "Offset mismatch for CPlayer::field_0x40");
static_assert(offsetof(CPlayer, field_0x48) == 0x48, "Offset mismatch for CPlayer::field_0x48");
static_assert(sizeof(CPlayer) == 0x50, "Size mismatch for CPlayer");
#pragma warning(pop)
#endif

} // namespace Engine

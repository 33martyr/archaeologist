// CWeaponSystem.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 90% [Identity 95%, VTable 94%, Size 95%, Layout 78%]
// Mangled RTTI: .?AVCWeaponSystem@Engine@@
// sizeof: 0x18 (24 bytes) — Sized operator delete in virtual destructor (0x2080)
// Semantic Lead: String in CWeaponSystem: "WeaponSystem::InitializeLoadout"
// Semantic Lead: String in Function_0x21B0: "WeaponSystem::FirePrimary"
#pragma once

#include <cstddef>
#include <cstdint>

namespace Engine {

class CWeaponSystem {
public:
    // VTable @ RVA 0x8908 (subobject +0x0, 3 slots)
    virtual ~CWeaponSystem(); // [slot #0 | RVA 0x2080 | 94%]
    virtual bool Function_0x21B0(float arg1); // [slot #1 | RVA 0x21B0 | 75%]
    virtual int32_t Function_0x2200(); // [slot #2 | RVA 0x2200 | 75%]

public:
    int32_t field_0x8; // +0x8 | 4B access (2R/2W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    float field_0xC; // +0xC | 4B access (1R/3W, ctor-init) | Type: High (SSE scalar float ops)
    float field_0x10; // +0x10 | 4B access (0R/1W, ctor-init) | Type: Medium (IEEE-754 literal)
    uint8_t pad_0x14[0x4]; // Tail alignment/unreferenced bytes
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CWeaponSystem, field_0x8) == 0x8, "Offset mismatch for CWeaponSystem::field_0x8");
static_assert(offsetof(CWeaponSystem, field_0xC) == 0xC, "Offset mismatch for CWeaponSystem::field_0xC");
static_assert(offsetof(CWeaponSystem, field_0x10) == 0x10, "Offset mismatch for CWeaponSystem::field_0x10");
static_assert(sizeof(CWeaponSystem) == 0x18, "Size mismatch for CWeaponSystem");
#pragma warning(pop)
#endif

} // namespace Engine

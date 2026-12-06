// CPlayerController.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 91% [Identity 95%, VTable 94%, Size 95%, Layout 82%]
// Mangled RTTI: .?AVCPlayerController@Engine@@
// sizeof: 0x18 (24 bytes) — Sized operator delete in virtual destructor (0x1F90)
// Semantic Lead: String in CPlayerController: "PlayerController::PossessPawn"
#pragma once

#include <cstddef>
#include <cstdint>

namespace Engine {

class CPlayerController {
public:
    // VTable @ RVA 0x8A88 (subobject +0x0, 2 slots)
    virtual ~CPlayerController(); // [slot #0 | RVA 0x1F90 | 94%]
    virtual uint64_t Function_0x2280(float arg1, float arg2); // [slot #1 | RVA 0x2280 | 75%]

public:
    void* field_0x8; // +0x8 | 8B access (1R/1W, ctor-init) | Type: High (Dereferenced pointer)
    float field_0x10; // +0x10 | 4B access (1R/2W, ctor-init) | Type: High (SSE scalar float ops)
    uint8_t pad_0x14[0x4]; // Tail alignment/unreferenced bytes
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CPlayerController, field_0x8) == 0x8, "Offset mismatch for CPlayerController::field_0x8");
static_assert(offsetof(CPlayerController, field_0x10) == 0x10, "Offset mismatch for CPlayerController::field_0x10");
static_assert(sizeof(CPlayerController) == 0x18, "Size mismatch for CPlayerController");
#pragma warning(pop)
#endif

} // namespace Engine

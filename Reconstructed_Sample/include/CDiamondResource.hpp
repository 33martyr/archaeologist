// CDiamondResource.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 87% [Identity 95%, VTable 94%, Size 95%, Layout 62%]
// Mangled RTTI: .?AVCDiamondResource@Engine@@
// sizeof: 0x10 (16 bytes) — Sized operator delete in virtual destructor (0x1EA0)
#pragma once

#include <cstddef>
#include <cstdint>

namespace Engine {

class CDiamondResource {
public:
    // VTable @ RVA 0x8C58 (subobject +0x0, 2 slots)
    virtual ~CDiamondResource(); // [slot #0 | RVA 0x1EA0 | 94%]
    virtual int32_t Function_0x2260(); // [slot #1 | RVA 0x2260 | 75%]

public:
    int32_t field_0x8; // +0x8 | 4B access (1R/1W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    uint8_t pad_0xC[0x4]; // Tail alignment/unreferenced bytes
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CDiamondResource, field_0x8) == 0x8, "Offset mismatch for CDiamondResource::field_0x8");
static_assert(sizeof(CDiamondResource) == 0x10, "Size mismatch for CDiamondResource");
#pragma warning(pop)
#endif

} // namespace Engine

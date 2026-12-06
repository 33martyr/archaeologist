// CEntity.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 89% [Identity 95%, VTable 94%, Size 95%, Layout 73%]
// Mangled RTTI: .?AVCEntity@Engine@@
// sizeof: 0x18 (24 bytes) — Sized operator delete in virtual destructor (0x1ED0)
#pragma once

#include <cstddef>
#include <cstdint>

namespace Engine {

class CEntity {
public:
    // VTable @ RVA 0x8978 (subobject +0x0, 4 slots)
    virtual ~CEntity(); // [slot #0 | RVA 0x1ED0 | 94%]
    virtual float Function_0x24D0(float arg1); // [slot #1 | RVA 0x24D0 | 75%]
    virtual int32_t Function_0x2220(); // [slot #2 | RVA 0x2220 | 75%]
    virtual int32_t Function_0x2270(); // [slot #3 | RVA 0x2270 | 75%]

public:
    uint64_t field_0x8; // +0x8 | 8B access (1R/2W, ctor-init) | Type: Ambiguous 8B (uint64_t/int64_t/undereferenced ptr)
    int32_t field_0x10; // +0x10 | 4B access (1R/1W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    bool field_0x14; // +0x14 | 1B access (2R/1W, ctor-init) | Type: Medium (0/1 byte flag)
    uint8_t pad_0x15[0x3]; // Tail alignment/unreferenced bytes
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CEntity, field_0x8) == 0x8, "Offset mismatch for CEntity::field_0x8");
static_assert(offsetof(CEntity, field_0x10) == 0x10, "Offset mismatch for CEntity::field_0x10");
static_assert(offsetof(CEntity, field_0x14) == 0x14, "Offset mismatch for CEntity::field_0x14");
static_assert(sizeof(CEntity) == 0x18, "Size mismatch for CEntity");
#pragma warning(pop)
#endif

} // namespace Engine

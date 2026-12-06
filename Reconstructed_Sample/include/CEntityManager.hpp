// CEntityManager.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 93% [Identity 95%, VTable 94%, Size 95%, Layout 88%]
// Mangled RTTI: .?AVCEntityManager@Engine@@
// sizeof: 0x28 (40 bytes) — Sized operator delete in virtual destructor (0x1F00)
// Semantic Lead: String in CEntityManager: "[EntityManager] Initialized world registry"
// Semantic Lead: String in Function_0x23B0: "[EntityManager] Spawning local CPlayer & CPlayerController"
// Semantic Lead: String in Function_0x2330: "[EntityManager] Spawning AI CNPC"
#pragma once

#include <cstddef>
#include <cstdint>

namespace Engine { class CPlayer; }
namespace Engine { class CPlayerController; }
namespace Engine { class CRenderer; }

namespace Engine {

class CEntityManager {
public:
    // VTable @ RVA 0x8AD0 (subobject +0x0, 4 slots)
    virtual ~CEntityManager(); // [slot #0 | RVA 0x1F00 | 94%]
    virtual uint64_t Function_0x23B0(int32_t arg1); // [slot #1 | RVA 0x23B0 | 75%]
    virtual void Function_0x2330(int32_t arg1); // [slot #2 | RVA 0x2330 | 75%]
    virtual uint64_t Function_0x2460(float arg1); // [slot #3 | RVA 0x2460 | 75%]

public:
    Engine::CRenderer* field_0x8; // +0x8 | 8B access (1R/1W, ctor-init) | Type: High (Interprocedural ctor arg)
    Engine::CPlayer* field_0x10; // +0x10 | 8B access (2R/2W, ctor-init) | Type: High (Constructed object pointer stored)
    Engine::CPlayerController* field_0x18; // +0x18 | 8B access (1R/2W, ctor-init) | Type: High (Constructed object pointer stored)
    int32_t field_0x20; // +0x20 | 4B access (4R/3W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    uint8_t pad_0x24[0x4]; // Tail alignment/unreferenced bytes
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CEntityManager, field_0x8) == 0x8, "Offset mismatch for CEntityManager::field_0x8");
static_assert(offsetof(CEntityManager, field_0x10) == 0x10, "Offset mismatch for CEntityManager::field_0x10");
static_assert(offsetof(CEntityManager, field_0x18) == 0x18, "Offset mismatch for CEntityManager::field_0x18");
static_assert(offsetof(CEntityManager, field_0x20) == 0x20, "Offset mismatch for CEntityManager::field_0x20");
static_assert(sizeof(CEntityManager) == 0x28, "Size mismatch for CEntityManager");
#pragma warning(pop)
#endif

} // namespace Engine

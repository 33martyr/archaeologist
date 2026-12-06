// CRenderer.hpp — Reconstructed by ABI Archaeologist (Binary Intelligence Engine)
// Binary: SampleGameEngine_stripped.dll | Overall: 89% [Identity 95%, VTable 94%, Size 95%, Layout 71%]
// Mangled RTTI: .?AVCRenderer@Engine@@
// sizeof: 0x20 (32 bytes) — Sized operator delete in virtual destructor (0x1FC0)
// Semantic Lead: String in CRenderer: "RenderPipeline::InitDevice(dx11)"
// Semantic Lead: String in Function_0x2140: "RenderPipeline::BeginShadowPass"
#pragma once

#include <cstddef>
#include <cstdint>

namespace Engine {

class CRenderer {
public:
    // VTable @ RVA 0x8888 (subobject +0x0, 4 slots)
    virtual ~CRenderer(); // [slot #0 | RVA 0x1FC0 | 94%]
    virtual uint64_t Function_0x2140(int32_t arg1, int32_t arg2); // [slot #1 | RVA 0x2140 | 75%]
    virtual float Function_0x2240(); // [slot #2 | RVA 0x2240 | 75%]
    virtual void Function_0x2300(float arg1); // [slot #3 | RVA 0x2300 | 75%]

public:
    int32_t field_0x8; // +0x8 | 4B access (0R/2W, ctor-init) | Type: Ambiguous 4B scalar (write-only)
    int32_t field_0xC; // +0xC | 4B access (0R/2W, ctor-init) | Type: Ambiguous 4B scalar (write-only)
    float field_0x10; // +0x10 | 4B access (1R/2W, ctor-init) | Type: High (SSE scalar float ops)
    uint8_t pad_0x14[0x4];
    uint64_t field_0x18; // +0x18 | 8B access (1R/2W, ctor-init) | Type: Ambiguous 8B (uint64_t/int64_t/undereferenced ptr)
};

#ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
#pragma warning(push)
#pragma warning(disable : 4308 4644)
static_assert(offsetof(CRenderer, field_0x8) == 0x8, "Offset mismatch for CRenderer::field_0x8");
static_assert(offsetof(CRenderer, field_0xC) == 0xC, "Offset mismatch for CRenderer::field_0xC");
static_assert(offsetof(CRenderer, field_0x10) == 0x10, "Offset mismatch for CRenderer::field_0x10");
static_assert(offsetof(CRenderer, field_0x18) == 0x18, "Offset mismatch for CRenderer::field_0x18");
static_assert(sizeof(CRenderer) == 0x20, "Size mismatch for CRenderer");
#pragma warning(pop)
#endif

} // namespace Engine

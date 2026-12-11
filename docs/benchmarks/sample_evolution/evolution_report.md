# ABI Archaeologist — Binary Compatibility & Evolution Intelligence Report

- **Baseline (Version A):** `SampleGameEngine_stripped.dll`
- **Updated (Version B):** `SampleGameEngine_v2_stripped.dll`
- **Binary Compatibility Score:** **`79.0 / 100.0`** — *Minor ABI Migration Required*

## 1. Executive Architecture Delta

| Metric | Count |
| :--- | ---: |
| Classes Added | 1 |
| Classes Modified | 3 |
| Classes Removed | 0 |
| Classes Unchanged | 12 |
| Confirmed ABI-Breaking Classes | **3** |
| Unknown-Verdict Classes (Insufficient Layout Evidence) | 0 |
| Modified VTables | 1 |
| Functions Added / Modified / Removed | 5 / 6 / 0 |

## 2. Class Layout Drift, VTable Slot Analysis, SDK Migration Impact & Header Diffs

### [MODIFIED — ABI BREAKING] `Engine::CEntityManager`
- **Match Strategy:** Exact RTTI / Symbol (`Exact Symbol / RTTI`)
- **ABI Verdict:** **ABI Breaking**
- `sizeof`: `0x28` -> `0x30` | VTable slots: `4` -> `4`
- **ABI Break:** sizeof(Engine::CEntityManager) changed: 0x28 -> 0x30
- **Migration Impact:** Allocation Impact: External callers/mods allocating 0x28 bytes under-allocate by +8 bytes; update SDK sizeof & derived subobject offsets.
- **Migration Impact:** Offset Migration: Candidate `int32_t` field shifted +0x20 -> +0x28 (+8 bytes).
- **VTable [Implementation Changed]:** vslot#1 implementation changed (CFG similarity 61%)
- **VTable [Implementation Changed]:** vslot#2 implementation changed (CFG similarity 80%)
- **VTable [Implementation Changed]:** vslot#3 implementation changed (CFG similarity 30%)
- Member at +0x20 changed type: int32_t -> Engine::CTelemetryService*
- Added member at +0x28: int32_t field_0x28
- + Gained relationship: ComposesPtr -> Engine::CTelemetryService
- + Gained relationship: Constructs -> Engine::CTelemetryService

```diff
  #pragma once
  
  #include <cstddef>
  #include <cstdint>
  
  namespace Engine { class CPlayer; }
  namespace Engine { class CPlayerController; }
  namespace Engine { class CRenderer; }
+ namespace Engine { class CTelemetryService; }
  
  namespace Engine {
  
  class CEntityManager {
  public:
      virtual ~CEntityManager();
-     virtual uint64_t Function_0x23B0(int32_t arg1);
-     virtual void Function_0x2330(int32_t arg1);
-     virtual uint64_t Function_0x2460(float arg1);
+     virtual uint64_t Function_0x2580(int32_t arg1);
+     virtual void Function_0x2500(int32_t arg1);
+     virtual void Function_0x2640(float arg1);
  
  public:
      Engine::CRenderer* field_0x8;
      Engine::CPlayer* field_0x10;
      Engine::CPlayerController* field_0x18;
-     int32_t field_0x20;
-     uint8_t pad_0x24[0x4]; // Tail alignment/unreferenced bytes
+     Engine::CTelemetryService* field_0x20;
+     int32_t field_0x28;
+     uint8_t pad_0x2C[0x4]; // Tail alignment/unreferenced bytes
  };
  
  #ifdef ABI_ARCHAEOLOGIST_VERIFY_OFFSETS
  #pragma warning(push)
  #pragma warning(disable : 4308 4644)
  static_assert(offsetof(CEntityManager, field_0x8) == 0x8, "Offset mismatch for CEntityManager::field_0x8");
  static_assert(offsetof(CEntityManager, field_0x10) == 0x10, "Offset mismatch for CEntityManager::field_0x10");
  static_assert(offsetof(CEntityManager, field_0x18) == 0x18, "Offset mismatch for CEntityManager::field_0x18");
  static_assert(offsetof(CEntityManager, field_0x20) == 0x20, "Offset mismatch for CEntityManager::field_0x20");
- static_assert(sizeof(CEntityManager) == 0x28, "Size mismatch for CEntityManager");
+ static_assert(offsetof(CEntityManager, field_0x28) == 0x28, "Offset mismatch for CEntityManager::field_0x28");
+ static_assert(sizeof(CEntityManager) == 0x30, "Size mismatch for CEntityManager");
  #pragma warning(pop)
  #endif
  
  } // namespace Engine
```

### [MODIFIED — ABI BREAKING] `Engine::CPlayer`
- **Match Strategy:** Exact RTTI / Symbol (`Exact Symbol / RTTI`)
- **ABI Verdict:** **ABI Breaking**
- `sizeof`: `0x50` -> `0x58` | VTable slots: `8` -> `8`
- **ABI Break:** sizeof(Engine::CPlayer) changed: 0x50 -> 0x58
- **Migration Impact:** Allocation Impact: External callers/mods allocating 0x50 bytes under-allocate by +8 bytes; update SDK sizeof & derived subobject offsets.
- **VTable [Implementation Changed]:** vslot#1 implementation changed (CFG similarity 57%)
- **VTable [Implementation Changed]:** vslot#6 implementation changed (CFG similarity 56%)
- Added member at +0x50: double field_0x50

```diff
  #pragma once
  
  #include <cstddef>
  #include <cstdint>
  #include "CActor.hpp"
  
  namespace Engine { class CWeaponSystem; }
  
  namespace Engine {
  
  class CPlayer : public Engine::CActor {
  public:
      virtual ~CPlayer();
-     virtual float Function_0x24D0(float arg1) override;
-     virtual uint64_t Function_0x22C0();
-     virtual float Function_0x2110(float arg1);
-     virtual int32_t Function_0x2250();
+     virtual float Function_0x26E0(float arg1) override;
+     virtual uint64_t Function_0x2490();
+     virtual float Function_0x2220(float arg1);
+     virtual int32_t Function_0x23B0();
  
  public:
      float field_0x28;
      float field_0x2C;
      int32_t field_0x30;
      uint8_t pad_0x34[0x4];
      double field_0x38;
      void* field_0x40;
      Engine::CWeaponSystem* field_0x48;
+     double field_0x50;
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
- static_assert(sizeof(CPlayer) == 0x50, "Size mismatch for CPlayer");
+ static_assert(offsetof(CPlayer, field_0x50) == 0x50, "Offset mismatch for CPlayer::field_0x50");
+ static_assert(sizeof(CPlayer) == 0x58, "Size mismatch for CPlayer");
  #pragma warning(pop)
  #endif
  
  } // namespace Engine
```

### [ADDED] `Engine::CTelemetryService`
- **Match Strategy:** Exact RTTI / Symbol (`Unmatched`)
- **ABI Verdict:** **ABI Compatible**
- New `sizeof`: `0x18` | VTable slots: `3`

### [MODIFIED — ABI BREAKING] `Engine::CWeaponSystem`
- **Match Strategy:** Exact RTTI / Symbol (`Exact Symbol / RTTI`)
- **ABI Verdict:** **ABI Breaking**
- `sizeof`: `0x18` -> `0x18` | VTable slots: `3` -> `4`
- **ABI Break:** Primary VTable slot count changed: 3 -> 4
- **Migration Impact:** VTable Dispatch Impact: Primary virtual table changed (3 -> 4 slots); audit derived class overrides and fixed-index virtual hooks >= slot #3.
- **VTable [Added]:** vslot#3 added @ 0x2470
- Member at +0x10 changed type: float -> uint64_t

```diff
  #pragma once
  
  #include <cstddef>
  #include <cstdint>
  
  namespace Engine {
  
  class CWeaponSystem {
  public:
      virtual ~CWeaponSystem();
-     virtual bool Function_0x21B0(float arg1);
-     virtual int32_t Function_0x2200();
+     virtual bool Function_0x2300(float arg1);
+     virtual int32_t Function_0x2350();
+     virtual int32_t Function_0x2470(int32_t arg1);
  
  public:
      int32_t field_0x8;
      float field_0xC;
-     float field_0x10;
-     uint8_t pad_0x14[0x4]; // Tail alignment/unreferenced bytes
+     uint64_t field_0x10;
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
```

## 3. Function CFG & Dependency Evolution

- **[CHANGED] `Engine::CEntityManager::Constructor#0`** (`0x1940` -> `0x1990`)
  - CFG: 1 -> 3 BBs (CC 1 -> 2), Instructions +13 (11 @ 0x1940 -> 24 @ 0x1990, CFG similarity 30%)
  - +2 internal callee dependency delta
  - New string reference: "[EntityManager] Initialized world registry v2 + telemetry"
- **[CHANGED] `Engine::CEntityManager::vslot#1`** (`0x23B0` -> `0x2580`)
  - CFG: 5 -> 7 BBs (CC 3 -> 4), Instructions +6 (35 @ 0x23B0 -> 41 @ 0x2580, CFG similarity 61%)
  - Behavioral role shifted: Bulk State Writer -> Virtual Dispatch / Loop
- **[CHANGED] `Engine::CEntityManager::vslot#3`** (`0x2460` -> `0x2640`)
  - CFG: 10 -> 5 BBs (CC 1 -> 2), Instructions +13 (8 @ 0x2460 -> 21 @ 0x2640, CFG similarity 30%)
  - Behavioral role shifted: Field Accessor -> Virtual Dispatch / Loop
- **[CHANGED] `Engine::CPlayer::Constructor#0`** (`0x19E0` -> `0x1A80`)
  - CFG: 3 -> 3 BBs (CC 1 -> 2), Instructions +2 (34 @ 0x19E0 -> 36 @ 0x1A80, CFG similarity 66%)
- **[CHANGED] `Engine::CPlayer::vslot#1`** (`0x2530` -> `0x2740`)
  - CFG: 3 -> 4 BBs (CC 2 -> 3), Instructions +6 (24 @ 0x2530 -> 30 @ 0x2740, CFG similarity 57%)
- **[CHANGED] `Engine::CPlayer::vslot#6`** (`0x2110` -> `0x2220`)
  - CFG: 10 -> 12 BBs (CC 1 -> 1), Instructions +10 (9 @ 0x2110 -> 19 @ 0x2220, CFG similarity 56%)
  - Behavioral role shifted: Unknown -> FP State Mutator
- **[NEW] `Engine::CTelemetryService::Constructor#0`** (`0x1D20`)
  - New routine @ RVA 0x1D20 (10 insns, 1 BBs, CC=1)
- **[NEW] `Engine::CTelemetryService::vslot#0`** (`0x2160`)
  - New routine @ RVA 0x2160 (11 insns, 3 BBs, CC=2)
- **[NEW] `Engine::CTelemetryService::vslot#1`** (`0x2420`)
  - New routine @ RVA 0x2420 (15 insns, 1 BBs, CC=1)
- **[NEW] `Engine::CTelemetryService::vslot#2`** (`0x2370`)
  - New routine @ RVA 0x2370 (2 insns, 1 BBs, CC=1)
- **[NEW] `Engine::CWeaponSystem::vslot#3`** (`0x2470`)
  - New routine @ RVA 0x2470 (6 insns, 1 BBs, CC=1)

## 4. Security Surface Deltas

- + New capability: [Environment & Telemetry] Reads CPU timestamp counter (high-res timing / anti-debug delta) (Executes RDTSC/RDTSCP @ RVA 0x2431)

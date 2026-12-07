# ABI Archaeologist — Binary Evolution & ABI Drift Report

- **Baseline (Version A):** `SampleGameEngine_stripped.dll`
- **Updated (Version B):** `SampleGameEngine_v2_stripped.dll`

## 1. Executive Architecture Delta

| Metric | Count |
| :--- | ---: |
| Classes Added | 1 |
| Classes Modified | 3 |
| Classes Removed | 0 |
| Classes Unchanged | 12 |
| ABI-Breaking Class Changes | **3** |
| Modified VTables | 1 |
| Functions Added / Modified / Removed | 5 / 6 / 0 |

## 2. Class & Subsystem Layout Changes

### [MODIFIED — ABI BREAKING] `Engine::CEntityManager`
- `sizeof`: `0x28` -> `0x30` | VTable slots: `4` -> `4`
- **ABI Break:** sizeof(Engine::CEntityManager) changed: 0x28 -> 0x30
- Member at +0x20 changed type: int32_t -> Engine::CTelemetryService*
- Added member at +0x28: int32_t field_0x28
- + Gained relationship: ComposesPtr -> Engine::CTelemetryService
- + Gained relationship: Constructs -> Engine::CTelemetryService

### [MODIFIED — ABI BREAKING] `Engine::CPlayer`
- `sizeof`: `0x50` -> `0x58` | VTable slots: `8` -> `8`
- **ABI Break:** sizeof(Engine::CPlayer) changed: 0x50 -> 0x58
- Added member at +0x50: double field_0x50

### [ADDED] `Engine::CTelemetryService`
- New `sizeof`: `0x18` | VTable slots: `3`

### [MODIFIED — ABI BREAKING] `Engine::CWeaponSystem`
- `sizeof`: `0x18` -> `0x18` | VTable slots: `3` -> `4`
- **ABI Break:** Primary VTable slot count changed: 3 -> 4
- Member at +0x10 changed type: float -> uint64_t

## 3. Function Implementation & Dependency Evolution

- **[CHANGED] `Engine::CEntityManager::Constructor#0`** (`0x1940` -> `0x1990`)
  - Instructions +13 (11 @ 0x1940 -> 24 @ 0x1990)
  - +2 internal callee dependency delta
  - New string reference: "[EntityManager] Initialized world registry v2 + telemetry"
- **[CHANGED] `Engine::CEntityManager::vslot#1`** (`0x23B0` -> `0x2580`)
  - Instructions +6 (35 @ 0x23B0 -> 41 @ 0x2580)
  - Behavioral role shifted: Bulk State Writer -> Virtual Dispatch / Loop
- **[CHANGED] `Engine::CEntityManager::vslot#3`** (`0x2460` -> `0x2640`)
  - Instructions +13 (8 @ 0x2460 -> 21 @ 0x2640)
  - Behavioral role shifted: Field Accessor -> Virtual Dispatch / Loop
- **[CHANGED] `Engine::CPlayer::Constructor#0`** (`0x19E0` -> `0x1A80`)
  - Instructions +2 (34 @ 0x19E0 -> 36 @ 0x1A80)
- **[CHANGED] `Engine::CPlayer::vslot#1`** (`0x2530` -> `0x2740`)
  - Instructions +6 (24 @ 0x2530 -> 30 @ 0x2740)
- **[CHANGED] `Engine::CPlayer::vslot#6`** (`0x2110` -> `0x2220`)
  - Instructions +10 (9 @ 0x2110 -> 19 @ 0x2220)
  - Behavioral role shifted: Unknown -> FP State Mutator
- **[NEW] `Engine::CTelemetryService::Constructor#0`** (`0x1D20`)
  - New routine @ RVA 0x1D20 (10 insns)
- **[NEW] `Engine::CTelemetryService::vslot#0`** (`0x2160`)
  - New routine @ RVA 0x2160 (11 insns)
- **[NEW] `Engine::CTelemetryService::vslot#1`** (`0x2420`)
  - New routine @ RVA 0x2420 (15 insns)
- **[NEW] `Engine::CTelemetryService::vslot#2`** (`0x2370`)
  - New routine @ RVA 0x2370 (2 insns)
- **[NEW] `Engine::CWeaponSystem::vslot#3`** (`0x2470`)
  - New routine @ RVA 0x2470 (6 insns)

## 4. Security Surface Deltas

- + New capability: [Environment & Telemetry] Reads CPU timestamp counter (high-res timing / anti-debug delta) (Executes RDTSC/RDTSCP @ RVA 0x2431)

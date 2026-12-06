# ABI Archaeologist

**C++ Binary Intelligence & Reconstruction Engine for Windows PE Binaries (`x64` / `x86`)**

ABI Archaeologist is a standalone **C++20** static binary intelligence engine, interactive reverse-engineering workbench (`Win32` + `DirectX 11` + `Dear ImGui Docking`), CLI analyzer, and compilable C++20 SDK generator.

Instead of attempting lossy pseudocode decompilation or dumping flat RTTI tables full of `std::` noise, ABI Archaeologist focuses on **architectural recovery**: discovering how application subsystems (`EntityManager`, `PlayerController`, `WeaponSystem`, `Renderer`) construct, own, and call one another, classifying functions by behavior, linking strings and globals back to classes, and backing every reconstruction score with explicit instruction-level evidence.

---

## Core Purpose: Answering Questions Assembly Makes Hard

| Reverse Engineer's Question | What ABI Archaeologist Provides | Underlying Binary Evidence |
| :--- | :--- | :--- |
| **What application subsystems exist?** | Domain-filtered class & interface catalog (`Application` vs. `Runtime/STL`) | Self-validated MSVC RTTI (`COL` / `CHD` / `BCD`), `.reloc`-verified VTables, demangled `TypeDescriptor` names |
| **How do subsystems connect?** | Interactive **Subsystem & Class Architecture Graph** | Inheritance (`Primary`, `MI +offset`, `Virtual`) + **Constructs/Spawns** + **Composes (`Class*`)** edges |
| **How are objects allocated & sized?** | Exact `sizeof(T)` vs. lower-bound field estimates | C++14 sized `operator delete(ptr, size)` in deleting dtors, `operator new(size)` → ctor sequences |
| **What does this function probably do?** | **Function Intelligence** behavioral role + *"Why?"* bullets | Zydis instruction profiling (vptr writes, heap allocs, SSE sim math, bit-mix hashing, vcall loops, leaf accessors) |
| **Where is this class or object used?** | **Cross-Reference (Xref) Intelligence** with 1-click jump to ASM | Constructor call sites, VTable `LEA` refs, direct/virtual calls, `.data` global singletons, `.rdata` string refs |
| **What leads should I investigate first?** | **Semantic Discovery** (ranked strings, typed globals, constants) | Subsystem/log/path string Xrefs attributed to classes, `.data` singleton pointer tracking, IEEE-754 / hash constants |
| **What does this object contain?** | **Observed Access vs. Inferred Type** member layout | Topological `[this + disp]` alias tracking, SSE `float`/`double` ops, interprocedural ctor-arg pointer typing |
| **How reliable is this reconstruction?** | **4-Axis Explainable Reliability Breakdown** + PDB benchmark | Independent `Identity`, `VTable`, `sizeof(T)` (`0%` if unknown), and `Layout` sub-scores + DIA SDK validator |

---

## Architecture & Multi-Pass Pipeline

```mermaid
flowchart LR
    Bin["Compiled PE Binary\n(.dll / .exe)"] --> PE["1. PEImage Parser\nSections, .reloc, Imports,\nExports, .pdata, RSDS"]
    PE --> RTTI["2. RTTI & VTable Pass\nCOL/CHD/BCD Hierarchy,\nMI/VI Offsets, Domain Filter"]
    RTTI --> Disasm["3. Zydis Layout Pass\nILT & Adjustor Thunks,\nLeaf Ctors, Sized Delete,\nFields & Win64 Signatures"]
    Disasm --> Intel["4. Binary Intelligence Pass\nFunction Roles, Xref Graph,\nSubsystem Links, Strings,\nGlobals & 4-Axis Scores"]

    PDB["Optional .pdb\n(Microsoft DIA SDK)"] -. "Validate & Enrich" .-> Intel
    IDA["Optional .ida_arch.json\n(IDAPython 7/8/9 Bridge)"] -. "Import Types/Names" .-> Intel
    Overlay["User Overlay\n(.archproj Session)"] -. "Non-Destructive Edits" .-> Out

    Intel --> GUI["Interactive Desktop Workbench\n(ABIArchaeologist.exe)"]
    Intel --> Out["Exported C++20 Project\ninclude/, src/, CMakeLists.txt,\nmetadata/*.json, HTML Report"]
```

---

## Deep Dive: The Four Intelligence Pillars

### 1. Function Intelligence (Layer A)
Win64 `.pdata` unwind tables omit leaf functions—which in optimized MSVC binaries often include **root-class constructors** and **field getters/setters**. ABI Archaeologist harvests `.pdata`, PE exports, VTable slots, **and** unwrapped ILT (`E9 rel32`) direct `CALL` targets across `.text`, classifying every discovered routine with explicit human-readable evidence:
- **`Constructor` / `Destructor` / `Deleting Dtor`**: Verified via `[rcx+0x0]` vftable installation order, base constructor chaining, and `test dl, 1` + sized `operator delete` patterns.
- **`Factory / Spawner`**: Allocates heap memory (`operator new`), invokes a class constructor, and returns the typed instance in `RAX`.
- **`Update / Sim Tick`**: Performs repeated SSE scalar floating-point (`addss`, `mulss`, `subss`, `addsd`) read-modify-write updates on `[this + offset]` fields.
- **`Manager / Dispatch`**: Iterates state via backward loop branches or dispatches indirect virtual calls (`call [rax + slot*8]`) across managed pointers.
- **`Serializer / Hash`**: Accumulates object fields through bitwise shift/rotate/XOR mixing (`FNV-1a` / custom state hashes).
- **`Field Accessor`**: Compact leaf routine (`<= 8` instructions, zero calls) reading or writing `[this + offset]`.
- **`Subsystem Init`** & **`Allocator / Free`**: Constant/pointer bulk state setup and thin CRT heap wrappers.

### 2. Cross-Reference & Subsystem Graph Intelligence (Layer B)
- **Domain Noise Filtering**: Separates target `Application` classes from `RuntimeOrSTL` (`std::*`, `type_info`, `bad_alloc`, `__crt*`) so runtime internals do not drown out real architecture (toggleable anytime via `Show STL/CRT` or `--include-stl`).
- **Architectural Relationships**: Beyond `Inherits` (primary, multiple-inheritance `+offset`, and `virtual` diamond bases), the analyzer tracks:
  - **`Constructs` (`A -> B`)**: Methods of class `A` allocate and construct instances of class `B` (e.g., `CEntityManager` spawns `CPlayer`, `CNPC`, and `CPlayerController`).
  - **`Composes / HoldsPointer` (`A -> B*`)**: Constructors or methods of `A` store a `B*` instance into `[this + offset]`—resolved both when `A` constructs `B` directly and **interprocedurally** when a caller constructs `B` and passes it in `RDX`/`R8`/`R9` to `A`'s constructor.
  - **`CallsMethod` (`A -> B`)**: Direct cross-class method invocations.

### 3. Semantic Discovery & Investigative Leads (Layer C)
- **Ranked `.rdata` Strings → Function → Class Attribution**: Extracts printable strings, filters out mangled RTTI noise, categorizes leads (`Subsystem / Class Hint`, `Diagnostic / Log`, `Asset / File Path`), resolves `LEA [rip + disp]` code Xrefs, and attaches string leads directly to the owning class and method.
- **Writable `.data` Global & Singleton Resolution**: Tracks `[rip + disp]` reads and writes into writable `.data` sections. When a boot or factory routine stores a newly constructed class instance into a global pointer, ABI Archaeologist automatically types and names it (e.g., `g_CEntityManager_0xC7D8 : Engine::CEntityManager*`).
- **Notable Constants**: Flags simulation/graphics/hash constants in code and `.rdata` pools (`60Hz` `0.016f` timestep, `3.14159f` PI, `2.2f` sRGB gamma, `FNV-1a` primes, golden-ratio hash mix).

### 4. Object Layout & 4-Axis Explainable Reliability (Layer D)
- **Observed Access vs. Guessed Type**: Every reconstructed member records *both* the raw instruction fact (`8B access: 1R/2W, ctor-init`) and its separate type-inference confidence (`High: SSE scalar float ops`, `High: Interprocedural ctor arg`, `Medium: 32-bit GPR integer ops`, or `Ambiguous 4B scalar`).
- **4-Axis Reliability Breakdown**: Replaces opaque single-number confidence scores with four transparent axes and justification bullets:
  1. **Identity (`0–100%`)**: PDB symbol (`100%`), self-referential RTTI `COL` + `CHD` (`95%`), or synthetic vtable (`45%`).
  2. **VTable (`0–100%`)**: Relocated executable slots mapped in `.rdata` (`94–100%`), synthesized pure-interface vtable (`60%`), or none (`0%`).
  3. **`sizeof(T)` (`0–100%`)**: Strictly **`0% (UNKNOWN)`** when no size evidence exists; `45%` when estimated only from highest field access; `90%` via `operator new(size)`; `95%` via C++14 sized `operator delete`; `100%` via PDB.
  4. **Member Layout (`0–100%`)**: Payload byte coverage `[base_end .. sizeof)` weighted by per-field type certainty.

---

## Recoverability & Honest Limitations

| Artifact / Structure | Stripped PE (with RTTI) | Stripped PE (`/GR-`, No RTTI) | PE + `.pdb` or `.ida_arch.json` |
| :--- | :--- | :--- | :--- |
| **Class Hierarchy & Names** | High (demangled RTTI `COL`/`CHD`) | Partial (vtable clustering only; names lost) | Exact (`100%` UDT & base graph) |
| **VTables & Virtual Overrides** | High (`.reloc`-bounded slots + thunks) | Medium–High (vptr store scanning) | Exact (with original method names) |
| **Exact `sizeof(Class)`** | High when virtual dtor uses C++14 sized delete or `new` site is visible | Medium–High (sized delete / `new` sites) | Exact (`SymTagUDT` length) |
| **Member Offsets & Primitives** | Partial–High for accessed fields; unreferenced padding stays `uint8_t[]` | Partial–High for `[rcx + disp]` accesses | Exact (all members, bitfields & UDTs) |
| **Typed Class Pointers (`Foo*`)** | Recovered when constructed/passed into ctor; otherwise `void*` | `void*` | Exact pointer/reference types |
| **Original Local/Field Names** | Lost (semantic string hints surfaced where available) | Lost | Exact (`m_health`, `deltaTime`, etc.) |
| **Original C++ Method Bodies** | Not decompiled (inspectable via annotated Zydis ASM) | Not decompiled | Not decompiled |

---

## Interactive Desktop Workbench (`ABIArchaeologist.exe`)

Built natively with **Win32 + Direct3D 11 + Dear ImGui Docking** for zero-bloat, 60 FPS responsiveness:

- **Drag-and-Drop Workflow**: Drop `.dll`/`.exe` (analyze binary), `.pdb` (validate & enrich), `.json` (import IDA types/names), or `.archproj` (restore manual edits & node coordinates) directly onto the window.
- **Left Dock — Binary Intelligence Explorer**:
  - **Classes**: Domain-filtered subsystem list with `sizeof` and reliability scores.
  - **Functions**: Behavioral catalog filterable by role (`Factory / Spawner`, `Constructor`, `Update / Sim Tick`, `Manager / Dispatch`, `Serializer / Hash`, `Field Accessor`, etc.) with hover *"Why?"* tooltips.
  - **Leads**: Discovered `.data` global singletons and ranked `.rdata` string leads with Xref counts.
- **Center Dock — Subsystem & Class Architecture Graph**:
  - Sugiyama-style hierarchical auto-layout, cursor-centered mouse-wheel zoom, right/middle-drag pan, draggable class cards, search highlighting, and corner minimap.
  - Color-coded Bézier wires for **Inherits**, **MI (`+offset`)**, **Virtual Base**, **Composes (`Ptr`)**, and **Constructs / Spawns**.
- **Right Dock — Intelligence & Reconstruction Inspector**:
  - **Intelligence & Xrefs**: 4-axis reliability bars + reasons, semantic string leads, interactive Xref table (`ASM` jump button on every row), and Observed-vs-Inferred member layout table.
  - **C++ Header (`.hpp`)**: Live C++20 header preview updating on every keystroke, with toggles for byte padding, ABI comments, and `static_assert` guards.
  - **Edit Overlay**: Non-destructive `UserOverlay` editor for renaming classes, namespaces, virtual methods, parameters, and member types—persisted to `.archproj` so re-running analysis or attaching a PDB never overwrites manual work.
  - **Function & ASM**: Annotated Zydis Intel-syntax disassembler highlighting `this->field (type)` accesses alongside the function's behavioral classification, callers, and callees.
- **Bottom Dock — Console, Notable Constants & PDB Validation Scorecard**:
  - Benchmarks pure-binary inference accuracy (*before* overwriting) against PDB ground truth (`Matched Classes`, `Exact Inheritance`, `Exact sizeof(T)`, `Exact Field Offsets`, `Compatible Field Types`).

---

## Example: Pure-Binary Reconstruction Output

Generated in **4 ms** from `SampleGameEngine_stripped.dll` (compiled with `/O2`, stripped of its PDB, and exporting **zero** C++ class symbols):

```cpp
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
    Engine::CRenderer* field_0x8;          // +0x8  | 8B access (1R/1W, ctor-init) | Type: High (Interprocedural ctor arg)
    Engine::CPlayer* field_0x10;           // +0x10 | 8B access (2R/2W, ctor-init) | Type: High (Constructed object pointer stored)
    Engine::CPlayerController* field_0x18; // +0x18 | 8B access (1R/2W, ctor-init) | Type: High (Constructed object pointer stored)
    int32_t field_0x20;                    // +0x20 | 4B access (4R/3W, ctor-init) | Type: Medium (32-bit GPR integer ops)
    uint8_t pad_0x24[0x4];                 // Tail alignment/unreferenced bytes
};

} // namespace Engine
```

### Exported Project Tree

```text
Reconstructed/
├── CMakeLists.txt                # Ready-to-build C++20 static library target
├── include/                      # Application headers with byte-accurate padding & static_asserts
│   ├── CEntityManager.hpp
│   ├── CPlayerController.hpp
│   ├── CPlayer.hpp
│   ├── CWeaponSystem.hpp
│   └── CRenderer.hpp
├── src/                          # Compilable method implementation stubs annotated with binary RVAs
├── metadata/
│   ├── classes.json              # Full class hierarchy, layouts & 4-axis confidence metadata
│   ├── vtables.json              # Primary & secondary VTable maps and adjustor thunk offsets
│   └── intelligence.json         # Classified functions, subsystem links, strings & globals
└── reconstruction_report.html    # Standalone searchable dark-mode HTML5 report
```

---

## Repository Layout

```text
archaeologist/
├── CMakeLists.txt                # C++20 CMake build (Zydis, Dear ImGui Docking, nlohmann/json, DIA SDK)
├── build.bat                     # One-command Visual Studio + Ninja build & CTest runner
├── include/archaeologist/
│   ├── model.hpp                 # Two-layer IR (AnalysisModel + non-destructive UserOverlay)
│   ├── pe_image.hpp              # PE32 / PE32+ parser (.reloc, exports, imports/thunks, .pdata, RSDS)
│   ├── demangler.hpp             # Thread-safe MSVC RTTI & symbol demangler
│   ├── rtti_analyzer.hpp         # MSVC RTTI hierarchy & VTable reconstructor
│   ├── disasm_analyzer.hpp       # Zydis constructor, sized-delete, member offset & signature engine
│   ├── intelligence_analyzer.hpp # Function roles, Xrefs, subsystem relations, leads & 4-axis scoring
│   ├── pdb_enricher.hpp          # Registration-free DIA SDK PDB validator & symbol enricher
│   ├── ida_importer.hpp          # IDA / external JSON interchange importer
│   ├── project_exporter.hpp      # C++20 SDK, JSON metadata & HTML report generator
│   └── pipeline.hpp              # Analysis pass orchestrator
├── src/
│   ├── core/                     # Core static analysis & reconstruction library (archaeologist_core)
│   ├── cli/main_cli.cpp          # Batch CLI & intelligence report generator (archaeologist-cli.exe)
│   └── gui/                      # Native Win32 + DX11 + ImGui Docking workbench (ABIArchaeologist.exe)
├── samples/sample_engine/        # Realistic multi-subsystem C++20 DLL fixture (SampleGameEngine.dll)
├── tests/test_archaeologist.cpp  # E2E CTest suite (binary intel, PDB benchmark & cl.exe /Zs header check)
└── tools/ida_export_archaeologist.py # IDAPython 7.x / 8.x / 9.x exporter script
```

---

## Building & Usage

### Prerequisites
- **Windows 10 / 11 (x64)**
- **Visual Studio 2022 or newer** (MSVC C++20 workload, bundled CMake & Ninja; optional **DIA SDK** auto-detected for native `.pdb` enrichment and `msdia140.dll` registration-free staging)

### Build & Run End-to-End Tests

```bat
build.bat --test
```

The E2E test suite (`archaeologist-tests.exe`) compiles `SampleGameEngine.dll`, strips its PDB into an isolated directory, verifies subsystem link recovery, global singleton typing, behavioral function classification, 100% PDB `sizeof` benchmarking, and invokes **`cl.exe /std:c++20 /Zs -DABI_ARCHAEOLOGIST_VERIFY_OFFSETS`** across every generated C++ header to verify zero syntax errors and byte-exact `offsetof`/`sizeof` `static_assert` layout alignment.

### Launch the Desktop Workbench

```powershell
# Open empty workbench (drag-and-drop any .dll/.exe or click "Load Sample Engine DLL"):
.\build\bin\ABIArchaeologist.exe

# Or load a target binary directly on startup:
.\build\bin\ABIArchaeologist.exe .\build\bin\stripped\SampleGameEngine_stripped.dll
```

### Command-Line Interface (`archaeologist-cli.exe`)

```powershell
# Full Binary Intelligence report + C++20 project export:
.\build\bin\archaeologist-cli.exe GameEngine.dll -o .\Reconstructed

# Benchmark pure-binary inference accuracy against a PDB without overwriting inferred names:
.\build\bin\archaeologist-cli.exe .\build\bin\stripped\SampleGameEngine_stripped.dll --validate-pdb .\build\bin\SampleGameEngine.pdb --no-export

# Enrich reconstruction with PDB symbols, IDA JSON metadata, and a saved .archproj user overlay:
.\build\bin\archaeologist-cli.exe GameEngine.dll --pdb GameEngine.pdb --ida GameEngine.ida_arch.json --session MyEdits.archproj -o .\EngineSDK
```

### IDA Pro Integration (`IDA 7.x / 8.x / 9.x`)
1. In IDA Pro, open `File -> Script file...` and run [`tools/ida_export_archaeologist.py`](tools/ida_export_archaeologist.py) to export renamed functions, prototypes, and local C++ structs to `<binary>.ida_arch.json`.
2. Drag-and-drop `<binary>.ida_arch.json` onto `ABIArchaeologist.exe` (or pass `--ida <binary>.ida_arch.json` to `archaeologist-cli.exe`).

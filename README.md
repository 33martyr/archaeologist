# ABI Archaeologist

[![Windows CI](https://github.com/33martyr/archaeologist/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**C++ Binary Intelligence, Security Surface & Architecture Evolution Platform for Windows PE Binaries (`x64` / `x86`)**

ABI Archaeologist is a standalone **C++20** static binary intelligence platform, interactive reverse-engineering workbench (`Win32` + `DirectX 11` + `Dear ImGui Docking`), architecture-aware binary differ, security surface & driver inspector, and compilable C++20 SDK generator.

> **Positioning:** *IDA tells you what is inside a binary. ABI Archaeologist tells you how the software is put together, what security surface it exposes, and how its architecture changes across releases.*

Rather than attempting lossy pseudocode decompilation or confidently inventing fields that machine code does not prove, ABI Archaeologist takes an **evidence-first** approach across five pillars: **Architecture Intelligence**, **Binary Evolution Intelligence**, **Security Surface & Driver Intelligence**, **Evidence Intelligence**, and **Bidirectional IDA Pro Interoperability**.

![ABI Archaeologist Interactive Walkthrough](docs/media/demo.gif)

---

## Visual Walkthrough

| 1-Hop Subsystem Neighborhood (`CPlayer`) | Annotated Zydis Disassembly & Function Role |
| :---: | :---: |
| ![1-Hop Neighborhood Focus](docs/media/02_neighborhood_focus.png) | ![Function Intelligence & Zydis ASM](docs/media/03_function_disassembly.png) |
| **Live Reconstructed C++20 Header (`CEntityManager.hpp`)** | **Unfamiliar Production DLL (`msdia140.dll`, 271 Classes)** |
| ![Live Reconstructed Header](docs/media/04_reconstructed_header.png) | ![Real-World Production Binary msdia140.dll](docs/media/05_realworld_msdia140.png) |

---

## Empirical Benchmark Corpus & Confidence Calibration

All benchmarks below are reproducible via `archaeologist-cli.exe --benchmark -o docs/benchmarks` (full methodology and reproduction steps in [`BENCHMARKS.md`](BENCHMARKS.md), generated report in [`docs/benchmarks/benchmark_report.md`](docs/benchmarks/benchmark_report.md)) and enforced on every push by [`tests/fixtures/expected_corpus_baseline.json`](tests/fixtures/expected_corpus_baseline.json) in GitHub Actions CI.

### 1. Multi-Regime Compiler Corpus (Pure Stripped Binary vs. Ground-Truth PDB)

The corpus compiles complex C++20 hierarchies—4-level single inheritance, empty-base optimization (`EBO`), embedded POD composition, multiple inheritance with adjustor thunks, virtual diamond inheritance (`vbtable`), `/OPT:ICF`-foldable twin virtual getters, and intentionally unreferenced dead fields—across **five MSVC compiler regimes** plus `SampleGameEngine`:

| Target Binary | MSVC Compiler Regime | Time | Class TP / FP / FN | Class Prec / Rec | Exact `sizeof` Prec | Field Offset Prec / Rec | `cl.exe /Zs` |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| **`SampleGameEngine`** | `/O2 /Ob0 /GR /Zi` | 8.1 ms | 15 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (13/13) | **91.7%** / **94.3%** | **PASS** |
| **`Corpus_Od_Debug`** | `/Od /GR /Zi` (Unoptimized + Stack Spills) | 4.7 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (9/9) | **85.7%** / **90.0%** | **PASS** |
| **`Corpus_O1_Size`** | `/O1 /Os /GR /OPT:ICF` (Size Opt + ICF) | 2.5 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (5/5) | **84.2%** / **66.7%** | **PASS** |
| **`Corpus_O2_Inlined`** | `/O2 /Ob2 /GR /OPT:ICF` (Full Inlining + ICF) | 2.3 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (4/4) | **83.3%** / **62.5%** | **PASS** |
| **`Corpus_LTCG`** | `/O2 /Ob2 /GL /LTCG /OPT:ICF` (Whole-Program LTCG) | 3.6 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (5/5) | **85.0%** / **70.8%** | **PASS** |
| **`Corpus_NoRTTI`** | `/O2 /Ob2 /GR- /OPT:ICF` (RTTI Disabled) | 2.3 ms | 5 / 0 / 2 | **100.0%** / **71.4%** | **80.0%** (4/5) | **100.0%** / **96.2%** | **PASS** |

*Every exported header across every target is compiled by `cl.exe /std:c++20 /Zs -DABI_ARCHAEOLOGIST_VERIFY_OFFSETS` to verify zero C++ syntax errors, non-overlapping member layouts, and byte-exact `sizeof` / `offsetof` `static_assert` invariants.*

### 2. Measurable Confidence Calibration (What Does a `94%` Score Actually Mean?)

Instead of treating confidence as an arbitrary heuristic sum, ABI Archaeologist bins every atomic prediction (class identity, exact `sizeof(T)` claims, and inferred member offset/type predictions, $N = 247$ across the corpus) and compares **Mean Predicted Confidence** against **Measured Empirical Accuracy** vs. PDB ground truth:

| Confidence Bucket | Atomic Predictions ($N$) | Mean Predicted Confidence | Measured Empirical Accuracy | Calibration Gap |
| :--- | ---: | ---: | ---: | ---: |
| `0% – 50%` *(Low / Zero-Init Ambiguous)* | 3 | 45.3% | **100.0%** | +54.7% *(conservative)* |
| `50% – 75%` *(Medium / Width-Only Scalar)* | 53 | 65.7% | **86.8%** | +21.1% *(conservative)* |
| `75% – 90%` *(Strong Instruction Evidence)* | 54 | 81.7% | **83.3%** | **+1.7%** |
| `90% – 100%` *(High / RTTI + Sized-Delete + SSE/Ptr)* | 137 | 94.0% | **95.6%** | **+1.7%** |

- **Aggregate Expected Calibration Error (ECE):** **`6.47%`**
- **Zero Overconfidence:** In every bucket, measured empirical accuracy meets or exceeds predicted confidence. High-confidence predictions (`90%–100%`, mean `94.0%`) achieve **`95.6%`** empirical precision.

### 3. Unfamiliar Real-World Production Binaries (Structural & Header Soundness)

Validating only on synthetic samples we control is insufficient. The benchmark and CTest suite also analyze unrelated, stripped Microsoft production binaries on disk, auditing for invalid vtable code targets, overlapping fields, alignment violations, and full `cl.exe /std:c++20 /Zs` compilation of all generated C++20 headers:

| Production Binary | Profile | Analysis Time | Recovered App Classes (`RTTI` / `/GR-`) | VTables | Classified Functions | Xrefs | Soundness Errors | `cl.exe /Zs` (`static_assert`) |
| :--- | :--- | ---: | :---: | ---: | ---: | ---: | :---: | :---: |
| **`msdia140.dll`** | Microsoft DIA SDK Production COM/C++ DLL (~2.7 MB) | 516.6 ms | **271** (`6` RTTI / `265` `/GR-` COM) | 288 | 7,369 | 4,639 | **0** | **PASS** (all 271 headers) |
| **`dbghelp.dll`** | Windows System32 Production DLL (`C:\Windows\System32`) | 431.3 ms | **262** (`0` RTTI / `262` `/GR-`) | 279 | 6,815 | 5,800 | **0** | **PASS** (all 262 headers) |

---

## Technical Cautions & Compiler Optimization Realities

Recovering C++ architecture from optimized machine code is fundamentally lossy. ABI Archaeologist is designed around **trustworthy conservatism**—preferring `Unknown` or explicit byte padding over fabricated class layouts:

1. **Constructor Inlining (`/O2 /Ob2`, `/LTCG`)**: Aggressive optimization frequently inlines base and derived constructors directly into allocation callers (`ExerciseCorpusWorkload`), eliminating standalone constructor symbols. ABI Archaeologist tracks `operator new(size)` allocations to the *final* primary vtable installed at `[reg + 0]` (`100%` exact `sizeof` precision on `Corpus_O2_Inlined` and `Corpus_LTCG`) and stops inlined field-harvesting windows as soon as a sibling/derived vtable or `.rdata` `vbtable` is installed.
2. **Dead & Unreferenced Fields (Precision over Recall)**: Notice in the corpus table that under `/O1`, `/O2`, and `/LTCG`, **Field Offset Recall drops to `62.5%–70.8%`** while **Precision holds at `83.3%–85.0%`**. When the compiler eliminates stores to unreferenced fields (such as `CNode::m_deadUnreferencedPadding`) or folds constants, no binary evidence of that member exists. Rather than guessing, ABI Archaeologist leaves unreferenced spans as explicit `uint8_t pad_0xXX[N]` byte arrays so downstream offsets remain byte-accurate.
3. **`/OPT:ICF` Identical COMDAT Folding**: Linker ICF merges byte-identical virtual functions across completely unrelated classes (e.g., `CNode::GetChannelOrUid` and `CAudioBus::GetChannelId` both compiling to `mov eax, [rcx+8]; ret`). ABI Archaeologist detects virtual target RVAs shared across disjoint root hierarchies, flags them `[ICF-shared]`, and avoids false cross-hierarchy ownership merges.
4. **`/GR-` (RTTI Disabled) Trade-offs**: Without RTTI `CompleteObjectLocator` metadata, naive `.rdata` pointer scanning misclassifies `switch` jump tables and function-pointer arrays as vtables. ABI Archaeologist gates `/GR-` `AnonClass_0xXXXX` creation strictly on `.reloc`-backed executable pointer arrays referenced by `.text` `LEA reg, [rip + table]` + `[obj + 0] = reg` vptr stores—yielding **`100.0%` class precision (`0` false positives)** on `Corpus_NoRTTI`, while honestly missing pure abstract base interfaces whose vptr writes were completely optimized out (`71.4%` recall).
5. **Zero-Init Ambiguity & Conservative Function Labels**: A constructor instruction `mov dword ptr [rcx+0x10], 0` could initialize an `int32_t`, `uint32_t`, `float`, or `enum`. Zero-only stores are capped at **`38%–40%` confidence** (`Unknown 4B/8B scalar (zero-init only)`). Likewise, methods performing SSE scalar math are labeled **`FP State Mutator`** (not assumed to be a game `Update()` loop), non-loop multi-field writers are labeled **`Bulk State Writer`**, and functions lacking structural markers are reported as **`Unknown`**.
6. **Packed Production Structs (`#pragma pack`)**: Production Win32/COM binaries (`msdia140.dll`, `dbghelp.dll`) frequently use `#pragma pack(4)` or unaligned 8-byte fields (`offset % 8 == 4`). The C++20 exporter automatically detects non-natural field alignment or tail size and wraps affected structs in `#pragma pack(push, 1)` / `#pragma pack(pop)` so `offsetof` and `sizeof` match the binary layout identically.

---

## Core Capabilities

| Reverse Engineer's Question | What ABI Archaeologist Provides | Underlying Binary Evidence |
| :--- | :--- | :--- |
| **What application subsystems exist?** | Domain-filtered class catalog (`Application` vs. `Runtime/STL` + `/GR-` `AnonClass_*`) | MSVC RTTI (`COL`/`CHD`/`BCD`) + `.text`-verified `/GR-` vptr installations |
| **How do subsystems connect & *why*?** | Interactive **Architecture Graph** with edge-hover *"Why inferred?"* tooltips | `Inherits` (`Primary`, `MI +off`, `Virtual`), `Constructs/Spawns`, `Composes (Ptr)` with exact RVA rationales |
| **How are objects allocated & sized?** | Exact `sizeof(T)` vs. `(min)` lower-bound field estimates (`0%` if unknown) | C++14 sized `operator delete(ptr, size)`, out-of-line & inlined `operator new(size)` tracking |
| **What does this function do?** | Conservative **Function Intelligence** role + explicit *"Why?"* bullets | Zydis instruction profiling (`/Od` stack-home spills, vptr stores, heap allocs, SSE mutators, bit-mixers, vcall loops) |
| **Where is this class constructed or used?** | **Cross-Reference (Xref) Intelligence** + right-click graph navigation | 1-click jump from graph wires, node context menus, or Xref rows directly to annotated Zydis assembly |
| **What leads should I inspect first?** | **Semantic Discovery** (ranked strings, typed `.data` singletons, constants) | `.rdata` string `LEA` Xrefs attributed to classes, `.data` global instance stores (`g_WorldEntityManager`) |
| **How trustworthy is each claim?** | **4-Axis Reliability Breakdown** + **TP/FP/FN & ECE Calibration Scorecard** | Separate `Identity`, `VTable`, `sizeof(T)`, and `Layout` sub-scores validated against DIA SDK PDB symbols |
| **What changed between releases?** | **Architecture-Aware Binary Evolution (`--diff`)** | Added/removed/modified classes, `sizeof` & VTable ABI breaks, new subsystem dependencies, function RVA & behavior deltas |
| **What security surface is exposed?** | **PE Security & Driver/IOCTL Intelligence** | Metadata-vs-enforcement mitigations, multi-signal WDM/KMDF driver classification, `MajorFunction` & `CTL_CODE` (`METHOD_NEITHER`) audit, RVA-cited capabilities |

---

## v3 Capabilities: Binary Evolution, Security Surface & IDA Interoperability

### 1. Architecture-Aware Binary Evolution (`--diff`)
Load two versions of a `.dll`, `.exe`, or `.sys` (in the **`Binary Evolution`** workspace tab or via `archaeologist-cli v1.dll --diff v2.dll`) to track structural drift across releases (sample output in [`docs/benchmarks/sample_evolution/evolution_report.md`](docs/benchmarks/sample_evolution/evolution_report.md)):
- **ABI-Breaking Layout & VTable Drift**: Detects added/removed classes, `sizeof(T)` expansion/shrinkage, primary VTable slot additions/reorderings, and shifted or retyped member offsets.
- **Subsystem Dependency Evolution**: Flags newly introduced or dropped `Constructs` and `Composes (Ptr)` relationships (e.g., `Engine::CEntityManager` gaining an `Engine::CTelemetryService*` dependency).
- **Function & Security Surface Deltas**: Pairs virtual slots, constructors, and named functions across shifted RVAs (`old_rva -> new_rva`), reporting instruction deltas, callee dependency shifts, new string references, mitigation regressions, and newly added IOCTLs or capabilities.

### 2. PE Hardening, Multi-Signal Driver Surface & Capability Intelligence
- **Metadata vs. Enforcement Mitigation Audit**: Distinguishes PE header flags (`DYNAMIC_BASE`, `GUARD_CF`, `NX_COMPAT`, `CET_COMPAT`) from verified binary structures (`.reloc` presence, `LoadConfig.GuardCFFunctionTable`, `/GS` cookie VA, pre-entry TLS callbacks, Authenticode blob presence, per-section Shannon entropy, and `RWX` / HVCI compatibility caveats).
- **Evidence-Based Driver & IOCTL Inspector**: Classifies `UserModePE`, `NativeUserModeNT` (avoiding false driver classification on `ntdll.dll`-only `IMAGE_SUBSYSTEM_NATIVE` images), `KernelDriver_WDM`, `KernelDriver_WDF`, and `KernelMinifilter` using multi-signal evidence; unwraps `/GS` `GsDriverEntry` stubs; recovers `DriverObject->MajorFunction` handlers and `\Device\` / `\DosDevices\` UTF-16LE objects; and decodes `CTL_CODE` IOCTL constants (`METHOD_BUFFERED` vs. high-risk `METHOD_NEITHER` raw user pointers).
- **RVA-Cited Capability Findings & Controlled Patch Lab**: Every security-relevant capability cites supporting imports, constants, or opcodes (`RDTSC`, `CPUID`, `SYSCALL`) with exact RVAs and 1-click Zydis ASM navigation. For authorized fault-injection testing on owned binaries, `ControlledPatchLab` supports instruction-aligned `.archpatch` manifests with CNG SHA-256 verification, RFC-1071 PE checksum updates, non-destructive output enforcement, and byte-exact revert verification.

### 3. Bidirectional IDA Pro Interoperability (`IDA 7.x / 8.x / 9.x`)
- **IDA → ABI Archaeologist**: Run [`tools/ida_export_archaeologist.py`](tools/ida_export_archaeologist.py) in IDA to export user-renamed functions, prototypes, and structs to `<binary>.ida_arch.json`.
- **ABI Archaeologist → IDA**: Every project export generates `metadata/ida_annotations.json`; run [`tools/ida_apply_archaeologist.py`](tools/ida_apply_archaeologist.py) in IDA to import reconstructed C++ structs, name vtables and unnamed `sub_*` routines, and attach RVA-cited behavioral and security evidence comments without clobbering existing symbols.

---

## Interactive Desktop Workbench (`ABIArchaeologist.exe`)

Built natively with **Win32 + Direct3D 11 + Dear ImGui Docking** for instant startup and 60 FPS navigation even on 270+ class production DLLs:

- **Interactive Graph Exploration**:
  - **Hover Any Relationship Wire**: Displays an immediate *"Why Was This Relationship Inferred?"* rationale tooltip citing the exact instruction RVA, constructor target, or `[this + offset]` pointer store, with **left-click on any wire** jumping straight to that instruction in the Zydis `Function & ASM` tab.
  - **Right-Click Any Class Card**: Context menu to **Follow Constructors** (`[rcx+0] = vftable`), inspect **Who Constructs / Spawns This?**, jump directly to any **Virtual Method Slot** in assembly, or toggle **1-Hop Neighborhood Isolation** (enabled automatically on large binaries with `>55` classes so graphs stay clean and readable).
- **Drag-and-Drop Workflow**: Drop `.dll`/`.exe` (analyze binary), `.pdb` (score TP/FP/FN calibration & enrich), `.json` (import IDA types/names), or `.archproj` (restore non-destructive user renames & node coordinates).
- **Non-Destructive `UserOverlay` & Live C++20 Header Preview**: Rename classes, namespaces, virtual methods, and member types with instant `.hpp` preview and `static_assert` layout verification guards.

---

## Building, Testing & CLI Usage

### Prerequisites
- **Windows 10 / 11 (x64)**
- **Visual Studio 2022 or newer** (MSVC C++20 workload, bundled CMake & Ninja; optional **DIA SDK** auto-detected for native `.pdb` calibration and registration-free `msdia140.dll` staging)

### One-Command Build & Regression Test Suite

```bat
build.bat --test
```

Compiles the core library, CLI, DirectX 11 GUI, `SampleGameEngine.dll`, and all 5 `Corpus_*` compiler-regime DLLs, then runs `archaeologist-tests.exe` to verify subsystem graph recovery, empirical PDB calibration thresholds against [`tests/fixtures/expected_corpus_baseline.json`](tests/fixtures/expected_corpus_baseline.json), unfamiliar real-world DLL soundness (`msdia140.dll`, `dbghelp.dll`), and `cl.exe /std:c++20 /Zs` `static_assert` compilation across all reconstructed headers.

### Desktop Workbench & CLI Commands

```powershell
# Launch the interactive DirectX 11 workbench:
.\build\bin\ABIArchaeologist.exe .\build\bin\stripped\SampleGameEngine_stripped.dll

# Analyze any PE binary (.dll / .exe / .sys) and export C++20 SDK + IDA & Security JSONs:
.\build\bin\archaeologist-cli.exe TargetBinary.dll -o .\Reconstructed

# Run Architecture-Aware Binary Evolution & ABI Drift comparison between two releases:
.\build\bin\archaeologist-cli.exe .\build\bin\stripped\SampleGameEngine_stripped.dll --diff .\build\bin\stripped\SampleGameEngine_v2_stripped.dll -o .\docs\benchmarks\sample_evolution

# Audit a Windows kernel driver (.sys) for WDM IRP handlers, decoded CTL_CODE IOCTLs & RVA-cited capabilities:
.\build\bin\archaeologist-cli.exe .\build\bin\SampleMockDriver.sys --no-export

# Apply a SHA-256-verified .archpatch manifest to an owned test binary (writes to separate output path):
.\build\bin\archaeologist-cli.exe OwnedTest.dll --apply-patch Experiment.archpatch -o OwnedTest_patched.dll

# Run the full 5-regime + real-world DLL empirical benchmark & confidence calibration suite:
.\build\bin\archaeologist-cli.exe --benchmark -o .\docs\benchmarks

# Validate pure-binary precision/recall & ECE calibration against a PDB without overwriting inferred names:
.\build\bin\archaeologist-cli.exe .\build\bin\corpus\Corpus_O2_Inlined.dll --validate-pdb .\build\bin\corpus\Corpus_O2_Inlined.pdb --no-export

# Enrich reconstruction with PDB symbols, IDA Pro JSON export, and a saved .archproj user overlay:
.\build\bin\archaeologist-cli.exe TargetBinary.dll --pdb TargetBinary.pdb --ida TargetBinary.ida_arch.json --session MyEdits.archproj -o .\EngineSDK
```

### IDA Pro Integration (`IDA 7.x / 8.x / 9.x`)
Run [`tools/ida_export_archaeologist.py`](tools/ida_export_archaeologist.py) inside IDA (`File -> Script file...`) to export demangled names, function prototypes, and local C++ structs to `<binary>.ida_arch.json`, then drop it onto `ABIArchaeologist.exe` or pass `--ida`.

---

## Repository Layout

```text
archaeologist/
├── .github/workflows/ci.yml          # Automated Windows MSVC build, CTest & benchmark artifact CI
├── BENCHMARKS.md                     # Step-by-step corpus, calibration & real-world reproduction guide
├── LICENSE                           # MIT License
├── CMakeLists.txt                    # C++20 CMake build (Zydis, Dear ImGui Docking, nlohmann/json, DIA SDK)
├── build.bat                         # One-command Visual Studio + Ninja build & CTest runner
├── docs/
│   ├── benchmarks/                   # Generated empirical corpus & calibration report (.md + .json)
│   └── media/                        # DirectX 11 workbench walkthrough GIF & high-res screenshots
├── include/archaeologist/            # Core IR, PE parser, analyzers, PDB validator, benchmark & exporter headers
├── src/
│   ├── core/                         # Static analysis, /GR- & RTTI recovery, calibration & SDK exporter
│   ├── cli/main_cli.cpp              # Batch CLI & `--benchmark` runner (archaeologist-cli.exe)
│   └── gui/                          # Win32 + DirectX 11 + ImGui Docking workbench (ABIArchaeologist.exe)
├── samples/
│   ├── sample_engine/                # Multi-subsystem game engine DLL fixture (SampleGameEngine.dll)
│   └── corpus/corpus_hierarchy.cpp   # Ground-truth hierarchy compiled across /Od, /O1, /O2, /LTCG, and /GR-
├── tests/
│   ├── fixtures/expected_corpus_baseline.json # Committed golden regression & calibration thresholds
│   └── test_archaeologist.cpp        # End-to-end CTest suite + real-world DLL cl.exe /Zs layout validator
└── tools/ida_export_archaeologist.py # IDAPython 7.x / 8.x / 9.x bridge script
```

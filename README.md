# ABI Archaeologist

[![Windows CI](https://github.com/33martyr/archaeologist/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**C++ Binary Intelligence, Security Surface & Architecture Evolution Platform for Windows PE Binaries (`x64` / `x86`)**

ABI Archaeologist is a standalone **C++20** static binary intelligence platform, interactive reverse-engineering workbench (`Win32` + `DirectX 11` + `Dear ImGui Docking`), architecture-aware binary differ, Windows PE / `.sys` driver surface inspector, and compilable C++20 SDK generator.

> **Core Distinction:** *IDA Pro and Ghidra tell you what instructions and functions are inside a binary. ABI Archaeologist tells you how a compiled C++ application is put together as subsystems, how trustworthy each inferred layout is, what Windows security/driver surface it exposes, and how its ABI changed across releases.*

![ABI Archaeologist Interactive Walkthrough](docs/media/demo.gif)

---

## How ABI Archaeologist Compares to IDA Pro / Ghidra

ABI Archaeologist is **not** a replacement for IDA Pro or Ghidra—it operates one abstraction layer higher and integrates bidirectionally with IDA (`7.x / 8.x / 9.x`).

| Dimension | IDA Pro / Ghidra | ABI Archaeologist |
| :--- | :--- | :--- |
| **Primary Unit of Analysis** | **Functions, basic blocks & instructions** (CFG & C-like pseudocode) | **C++ classes, subsystems & ABI layouts** (`Inherits`, `Constructs/Spawns`, `Composes Class*`) |
| **First-Minute Workflow** | Drops into entrypoints/exports and thousands of `sub_XXXX` routines | Maps an interactive **Subsystem Architecture Graph** in `<1s` with RVA-cited edge rationales |
| **C++ Layout Reconstruction** | Manual struct creation (or flat RTTI dumps cluttered with `std::*` noise) | Filters `Application` vs. `Runtime/STL`, infers `sizeof(T)`, and separates **observed byte accesses** from **inferred C++ types** |
| **Confidence & Calibration** | Implicit (a type is either applied or absent) | **Empirically calibrated 4-axis scores** (`Identity`, `VTable`, `sizeof`, `Layout`) validated against PDBs (`ECE = 6.47%`) |
| **Version-to-Version Diffing** | External CFG plugins (`BinDiff` / `Diaphora`) focused on basic-block matching | Built-in **Architecture-Aware Binary Evolution (`--diff`)**: `sizeof` & VTable ABI breaks, shifted member offsets, new subsystem dependencies |
| **Windows PE & `.sys` Triage** | Manual reversing of `DriverEntry` & `IRP_MJ_DEVICE_CONTROL` switch trees | Automated metadata-vs-enforcement mitigation audit, multi-signal driver classification, WDM `MajorFunction` & `CTL_CODE` (`METHOD_NEITHER`) decoding |
| **Decompilation & Debugging** | **Full C pseudocode decompiler**, interactive debuggers, 60+ architectures | **No pseudocode decompiler or debugger**; static Windows PE (`x64`/`x86`) Zydis assembly inspection |
| **Deliverable Output** | `.i64` / `.idb` / `.gpr` project database | Compilable **C++20 SDK** (`cl.exe /Zs` `static_assert`-verified `.hpp` headers), Markdown/HTML/JSON reports, and IDA annotation bundles |

---

## Visual Walkthrough

| 1-Hop Subsystem Neighborhood (`CPlayer`) | Annotated Zydis Disassembly & Function Role |
| :---: | :---: |
| ![1-Hop Neighborhood Focus](docs/media/02_neighborhood_focus.png) | ![Function Intelligence & Zydis ASM](docs/media/03_function_disassembly.png) |
| **Live Reconstructed C++20 Header (`CEntityManager.hpp`)** | **Unfamiliar Production DLL (`msdia140.dll`, 271 Classes)** |
| ![Live Reconstructed Header](docs/media/04_reconstructed_header.png) | ![Real-World Production Binary msdia140.dll](docs/media/05_realworld_msdia140.png) |

---

## Six-Stage Analysis Pipeline

Each target flows through a deterministic **6-stage static pipeline** (powering the **5 capability pillars** detailed below):

```mermaid
flowchart LR
    Bin["Compiled PE Binary\n(.dll / .exe / .sys)"] --> PE["1. PEImage Parser\nSections, .reloc, Imports,\nExports, .pdata, LoadConfig, TLS"]
    PE --> RTTI["2. RTTI & /GR- VTable Pass\nCOL/CHD/BCD Hierarchy,\n.text vptr Gating, Domain Filter"]
    RTTI --> Disasm["3. Zydis Layout Pass\n/Od Stack Spills, Inlined Ctors,\nSized Delete, /OPT:ICF, Fields"]
    Disasm --> Intel["4. Architecture Intelligence\nFunction Roles, Xrefs, Globals,\nStrings & 4-Axis Reliability"]
    Intel --> Sec["5. Security & Driver Pass\nMitigations, Multi-Signal .sys Role,\nIRP_MJ Dispatch, CTL_CODE & Caps"]

    BinB["Updated Binary (v2)"] -. "--diff" .-> Diff["6. Binary Evolution Differ\nABI Breaks, Layout/VTable Drift,\nDependency & Security Deltas"]
    Sec --> Diff

    PDB["Optional .pdb\n(Microsoft DIA SDK)"] -. "TP/FP/FN & ECE Calibration" .-> Intel
    IDAIn["IDA -> Archaeologist\n(ida_export_archaeologist.py)"] -. "Import Names/Types" .-> Intel

    Sec --> GUI["DirectX 11 Research Workbench\n(ABIArchaeologist.exe)"]
    Sec --> Out["Exported C++20 SDK & Reports\ninclude/*.hpp, metadata/*.json,\nida_annotations.json, HTML"]
    Out -. "Archaeologist -> IDA\n(ida_apply_archaeologist.py)" .-> IDAOut["IDA Pro 7 / 8 / 9\nStructs, VTables & Comments"]
```

---

## Five Capability Pillars

### 1. Architecture & Layout Intelligence
- **Subsystem Relationship Recovery**: Reconstructs `Inherits` (primary, multiple-inheritance `+offset` with adjustor thunks, and `virtual` diamond `vbtable` bases), `Constructs / Spawns` (`A` allocates and invokes `B`'s constructor), and `Composes (Ptr)` (`A` stores `B*` into `[this + offset]`, including interprocedural constructor arguments).
- **Observed Access vs. Inferred Type**: Every member field records raw instruction evidence (`8B access: 1R/2W, ctor-init`) separately from type certainty (`High: SSE scalar float ops`, `High: Constructed object pointer`, `Medium: 32-bit GPR integer ops`, or `Unknown 4B scalar (zero-init only)`).
- **4-Axis Explainable Reliability**: Independent `Identity`, `VTable`, `sizeof(T)` (strictly `0% UNKNOWN` when unobserved), and `Layout` sub-scores backed by human-readable justification bullets.

### 2. Architecture-Aware Binary Evolution (`--diff`)
Compares **Version A** vs. **Version B** of a `.dll`, `.exe`, or `.sys` (sample output in [`docs/benchmarks/sample_evolution/evolution_report.md`](docs/benchmarks/sample_evolution/evolution_report.md)):
- **Class & VTable ABI Drift**: Flags added/removed classes, `sizeof(T)` changes, primary VTable slot additions/removals, and shifted or retyped member fields.
- **Component Dependency Shifts**: Surfaces newly gained or dropped `Constructs` and `Composes (Ptr)` edges across subsystems (e.g., `Engine::CEntityManager` gaining an `Engine::CTelemetryService*` dependency).
- **Function & Security Surface Deltas**: Pairs virtual slots (`Class::vslot#K`), constructors, and named exports across shifted RVAs (`old_rva -> new_rva`), reporting instruction count deltas, internal callee dependency deltas, new string references, mitigation regressions, and new IOCTLs or capabilities.

### 3. Security Surface & Kernel Driver Intelligence
- **Metadata vs. Enforcement Mitigation Audit**: Distinguishes PE header bits (`DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `GUARD_CF`, `NX_COMPAT`, `CET_COMPAT`) from verified binary tables (`.reloc` presence, `LoadConfig.GuardCFFunctionTable` count, `/GS` cookie VA, pre-entry TLS callback RVAs, embedded Authenticode certificate size, per-section Shannon entropy, and static `RWX` / HVCI compatibility caveats).
- **Multi-Signal Driver Classification**: Never treats `IMAGE_SUBSYSTEM_NATIVE` alone as proof of a kernel driver—distinguishes `NativeUserModeNT` (`ntdll.dll`-only native images like `smss.exe`/`autochk.exe`) from `KernelDriver_WDM`, `KernelDriver_WDF`, and `KernelMinifilter` using executive imports, kernel paging sections (`INIT`/`PAGE`), entrypoints, and device strings.
- **WDM Dispatch & `CTL_CODE` IOCTL Decoder**: Unwraps `/GS` `GsDriverEntry` stubs to locate `DriverEntry`, recovers `DriverObject->DriverUnload` (`+0x68`) and `MajorFunction[0..27]` (`+0x70..+0x148`), extracts ASCII/UTF-16LE `\Device\`, `\DosDevices\`, and SDDL strings, checks `IoCreateDevice` vs. `IoCreateDeviceSecure`, and decodes 32-bit `CTL_CODE` constants (`METHOD_BUFFERED` vs. high-risk **`METHOD_NEITHER`** raw user-pointer handling).
- **RVA-Cited Capabilities & Controlled Patch Lab**: Maps imports, hash constants, and privileged/telemetry opcodes (`RDTSC`, `CPUID`, `SYSCALL`) to exact instruction RVAs. Includes `ControlledPatchLab` for authorized fault-injection experiments on owned test binaries (Zydis instruction-aligned `.archpatch` JSON manifests, Windows CNG SHA-256 verification, in-place overwrite refusal, RFC-1071 PE checksum recalculation, and byte-exact revert verification).

### 4. Empirical PDB Calibration & Real-World Soundness
All numbers below are reproducible via `archaeologist-cli.exe --benchmark -o docs/benchmarks` (full methodology in [`BENCHMARKS.md`](BENCHMARKS.md)) and enforced in CI against [`tests/fixtures/expected_corpus_baseline.json`](tests/fixtures/expected_corpus_baseline.json):

#### Controlled Multi-Regime Corpus (Pure Stripped Binary vs. Held-Out PDB)

| Target Binary | MSVC Compiler Regime | Time | Class TP / FP / FN | Class Prec / Rec | Exact `sizeof` Prec | Field Offset Prec / Rec | `cl.exe /Zs` |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| **`SampleGameEngine`** | `/O2 /Ob0 /GR /Zi` | 8.1 ms | 15 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (13/13) | **91.7%** / **94.3%** | **PASS** |
| **`Corpus_Od_Debug`** | `/Od /GR /Zi` (Unoptimized + Stack Spills) | 4.7 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (9/9) | **85.7%** / **90.0%** | **PASS** |
| **`Corpus_O1_Size`** | `/O1 /Os /GR /OPT:ICF` (Size Opt + ICF) | 2.5 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (5/5) | **84.2%** / **66.7%** | **PASS** |
| **`Corpus_O2_Inlined`** | `/O2 /Ob2 /GR /OPT:ICF` (Full Inlining + ICF) | 2.3 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (4/4) | **83.3%** / **62.5%** | **PASS** |
| **`Corpus_LTCG`** | `/O2 /Ob2 /GL /LTCG /OPT:ICF` (Whole-Program LTCG) | 3.6 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (5/5) | **85.0%** / **70.8%** | **PASS** |
| **`Corpus_NoRTTI`** | `/O2 /Ob2 /GR- /OPT:ICF` (RTTI Disabled) | 2.3 ms | 5 / 0 / 2 | **100.0%** / **71.4%** | **80.0%** (4/5) | **100.0%** / **96.2%** | **PASS** |

#### Measurable Confidence Calibration ($N = 247$ Atomic Predictions)

| Confidence Bucket | Predictions ($N$) | Mean Predicted Confidence | Measured Empirical Accuracy | Calibration Gap |
| :--- | ---: | ---: | ---: | ---: |
| `0% – 50%` *(Zero-Init Ambiguous)* | 3 | 45.3% | **100.0%** | +54.7% *(conservative)* |
| `50% – 75%` *(Width-Only Scalar)* | 53 | 65.7% | **86.8%** | +21.1% *(conservative)* |
| `75% – 90%` *(Strong Instruction Evidence)* | 54 | 81.7% | **83.3%** | **+1.7%** |
| `90% – 100%` *(RTTI + Sized-Delete + SSE/Ptr)* | 137 | 94.0% | **95.6%** | **+1.7%** |

- **Aggregate Expected Calibration Error (ECE):** **`6.47%`** (zero overconfident buckets).

#### Unfamiliar Production Binaries (Zero-PDB Structural & `cl.exe /Zs` Soundness)

| Production Binary | Profile | Time | Recovered App Classes (`RTTI` / `/GR-`) | VTables | Functions | Xrefs | Soundness Errors | `cl.exe /Zs` (`static_assert`) |
| :--- | :--- | ---: | :---: | ---: | ---: | ---: | :---: | :---: |
| **`msdia140.dll`** | Microsoft DIA SDK Production COM/C++ DLL (~2.7 MB) | 516.6 ms | **271** (`6` RTTI / `265` `/GR-` COM) | 288 | 7,369 | 4,639 | **0** | **PASS** (all 271 headers) |
| **`dbghelp.dll`** | Windows System32 Production DLL (`C:\Windows\System32`) | 431.3 ms | **262** (`0` RTTI / `262` `/GR-`) | 279 | 6,815 | 5,800 | **0** | **PASS** (all 262 headers) |

> **Soundness vs. Ground-Truth Correctness:** On stripped third-party binaries without PDBs, `cl.exe /std:c++20 /Zs` `PASS` proves **internal ABI layout self-consistency and valid C++20 compilation** (zero overlapping members, valid alignment/packing, and exact byte-offset accounting)—*not* semantic ground-truth accuracy, which is measured independently by the held-out DIA PDB comparisons in the controlled corpus above.

### 5. Bidirectional IDA Pro Interoperability
- **IDA → ABI Archaeologist**: [`tools/ida_export_archaeologist.py`](tools/ida_export_archaeologist.py) exports renamed functions, prototypes, and local structs from IDA to `.ida_arch.json`.
- **ABI Archaeologist → IDA**: Every export writes `metadata/ida_annotations.json`; [`tools/ida_apply_archaeologist.py`](tools/ida_apply_archaeologist.py) imports reconstructed C++ structs, names vtables and `sub_*` constructors/methods, and attaches RVA-cited behavioral and security comments in IDA without overwriting user symbols.

---

## Current Scope vs. What Is Missing (Honest Limitations & Roadmap)

To evaluate ABI Archaeologist objectively against full reverse-engineering suites and future research goals, here is what is **implemented today** vs. **what is not yet implemented**:

| Area | Status Today (`v3.0`) | What Is Missing / Planned Next |
| :--- | :--- | :--- |
| **Runtime Behavior Correlation** | **Static analysis only** (imports, strings, Zydis instructions, dispatch tables) | **Runtime Behavior Lab (ETW / Trace Importer)**: correlating live VM execution traces (process/module loads, `DeviceIoControl` calls, registry/network events) back to static functions and classes |
| **Multi-Binary Ecosystem Graph** | **Single-PE analysis** + **2-version (`v1 -> v2`) evolution diffing** | **Unified Multi-Module Workspace**: loading `Client.exe` + `Engine.dll` + `Service.exe` + `Driver.sys` together to graph cross-binary imports, IPC, and user-to-kernel IOCTL callers |
| **Compiler & OS ABI Coverage** | **Windows PE (`x64` / `x86`) + MSVC ABI** (RTTI, `/GR-`, `#pragma pack`) | **Itanium C++ ABI (`Clang` / `GCC` / MinGW)** (`_ZTV` / `__si_class_type_info`) and **ELF / Mach-O** containers |
| **Decompilation & Dataflow Depth** | Bounded Zydis register/stack-spill tracking + forward-branch scanning | **Full CFG / SSA Lifting**: loop-carried pointer alias analysis, indirect call devirtualization across arbitrary call depth, and C pseudocode generation (currently delegated to IDA/Ghidra) |
| **Kernel Driver Frameworks** | **WDM** `DriverObject->MajorFunction` & `CTL_CODE` decoding; KMDF/Minifilter role detection | **Deep KMDF & Minifilter Callback Extraction**: decoding `WDF_DRIVER_CONFIG` / `WdfIoQueueCreate` dispatch tables and `FLT_OPERATION_REGISTRATION` callback arrays |
| **Dead / Optimized-Out C++ State** | Leaves unreferenced member spans as byte-accurate `uint8_t pad_0xXX[N]` (`62.5%–70.8%` field recall under `/O2` & `/LTCG`) | Inherent static limit without symbols: completely dead fields and fully inlined pure-interface `/GR-` bases leave zero machine-code footprint |
| **Authenticode Verification** | Detects embedded `WIN_CERTIFICATE` presence and byte length | **Cryptographic PKCS#7 / WinTrust / Catalog Verification**: checking certificate chains, timestamps, and revocation lists |

---

## Building, Testing & CLI Usage

### Prerequisites
- **Windows 10 / 11 (x64)**
- **Visual Studio 2022 or newer** (MSVC C++20 workload, bundled CMake & Ninja; **DIA SDK** auto-detected for native `.pdb` calibration and registration-free `msdia140.dll` staging)

### Build & Run Strict Verification Suite (`217` Assertions, `0` Silent Skips)

```bat
build.bat --test
```

### Desktop Workbench & CLI Quick Reference

```powershell
# Launch interactive DirectX 11 workbench (Architecture, Security Surface & Binary Evolution tabs):
.\build\bin\ABIArchaeologist.exe .\build\bin\stripped\SampleGameEngine_stripped.dll

# Reconstruct a PE binary (.dll / .exe / .sys) into a compilable C++20 SDK + IDA & Security JSONs:
.\build\bin\archaeologist-cli.exe TargetBinary.dll -o .\Reconstructed

# Run Architecture-Aware Binary Evolution & ABI Drift comparison between two releases:
.\build\bin\archaeologist-cli.exe .\build\bin\stripped\SampleGameEngine_stripped.dll --diff .\build\bin\stripped\SampleGameEngine_v2_stripped.dll -o .\docs\benchmarks\sample_evolution

# Audit a Windows kernel driver (.sys) for WDM IRP handlers, decoded CTL_CODE IOCTLs & RVA-cited capabilities:
.\build\bin\archaeologist-cli.exe .\build\bin\SampleMockDriver.sys --no-export

# Apply a SHA-256-verified .archpatch manifest to an owned test binary (non-destructive separate output):
.\build\bin\archaeologist-cli.exe OwnedTest.dll --apply-patch Experiment.archpatch -o OwnedTest_patched.dll

# Reproduce the 5-regime compiler corpus, ECE calibration & real-world DLL benchmark report:
.\build\bin\archaeologist-cli.exe --benchmark -o .\docs\benchmarks
```

---

## Repository Layout

```text
archaeologist/
├── .github/workflows/ci.yml          # Windows MSVC build, strict CTest & benchmark artifact CI
├── BENCHMARKS.md                     # Reproducible corpus, DIA ground-truth & ECE methodology
├── LICENSE                           # MIT License
├── CMakeLists.txt                    # C++20 CMake build (Zydis, Dear ImGui Docking, nlohmann/json, DIA SDK)
├── build.bat                         # One-command Visual Studio + Ninja build & CTest runner
├── docs/
│   ├── benchmarks/                   # Multi-regime calibration report + v1->v2 sample evolution diff
│   └── media/                        # DirectX 11 workbench walkthrough GIF & high-res screenshots
├── include/archaeologist/            # Core IR, PE, RTTI/Disasm/Intel, Security, Evolution & Patch Lab headers
├── src/
│   ├── core/                         # Static analysis, /GR- recovery, security/driver audit, diff & exporter
│   ├── cli/main_cli.cpp              # Batch CLI, `--diff`, `--apply-patch` & `--benchmark` runner
│   └── gui/                          # Win32 + DirectX 11 + ImGui Docking research workbench
├── samples/
│   ├── sample_engine/                # SampleGameEngine v1 & v2 DLL fixtures (architecture & evolution tests)
│   ├── corpus/corpus_hierarchy.cpp   # Ground-truth hierarchy compiled across /Od, /O1, /O2, /LTCG, and /GR-
│   └── mock_driver/                  # WDM SampleMockDriver.sys & Native-NT SampleNativeUserNT.exe fixtures
├── tests/
│   ├── fixtures/expected_corpus_baseline.json # Committed golden regression & calibration thresholds
│   └── test_archaeologist.cpp        # 217-assertion E2E test suite (0 silent skips)
└── tools/
    ├── ida_export_archaeologist.py   # IDAPython 7/8/9: IDA Pro -> ABI Archaeologist exporter
    └── ida_apply_archaeologist.py    # IDAPython 7/8/9: ABI Archaeologist -> IDA Pro struct/comment importer
```

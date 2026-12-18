# ABI Archaeologist

[![Windows CI](https://github.com/33martyr/archaeologist/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Native Binary-to-C++20 Reconstruction, Kernel Driver / Anti-Cheat Architecture & Binary Evolution Platform for Windows PE Binaries (`.exe` / `.dll` / `.sys`, `x64` & `x86`)**

ABI Archaeologist is a standalone **C++20** static binary reconstruction and reverse-engineering workbench (`Win32` + `DirectX 11` + `Dear ImGui Docking`). Drop in a Windows executable, DLL, kernel driver (`.sys`), or anti-cheat component to reconstruct its C++ class architecture, lift machine code through Typed IR → SSA → Dataflow → Structured CFG → C++ AST, inspect WDM/KMDF/Minifilter & Authenticode security surfaces, diff ABI evolution across releases, and export a build-validated CMake C++20 project.

> **Core Distinction:** *IDA Pro and Ghidra help you browse assembly and individual functions. ABI Archaeologist reconstructs how compiled Windows software—user-mode `.exe`/`.dll` subsystems and kernel-mode `.sys` drivers—is architected as C++ classes, reconstructed C++20 source, cross-module IOCTL boundaries, and release-to-release ABI compatibility.*

![ABI Archaeologist Interactive Walkthrough](docs/media/demo.gif)

---

## How ABI Archaeologist Compares to IDA Pro / Ghidra

ABI Archaeologist integrates bidirectionally with IDA (`7.x / 8.x / 9.x`) while focusing on architecture-level C++ reconstruction, driver/anti-cheat surface mapping, and version evolution.

| Dimension | IDA Pro / Ghidra | ABI Archaeologist (`v4.1`) |
| :--- | :--- | :--- |
| **Primary Unit of Analysis** | Functions, basic blocks & assembly listings | **Reconstructed C++20 classes, function bodies, subsystem graphs & cross-module user↔kernel edges** |
| **Binary-to-C++ Reconstruction** | Per-function C pseudocode | Full **Typed IR → SSA → Dataflow → Structured CFG → C++ AST → CMake Project** pipeline (`--reconstruct-v4`) with inline `@ 0xRVA` provenance & `BuildValidator` |
| **C++ Layout & Calibration** | Manual struct creation / raw RTTI dumps | Separates `Application` vs. `Runtime/STL`, recovers `sizeof(T)` & member offsets, and provides empirically calibrated **4-axis confidence** (`ECE = 6.47%`) |
| **Version-to-Version Diffing** | External CFG plugins (`BinDiff` / `Diaphora`) | Built-in **Visual Binary Evolution (`--diff`)**: Compatibility Score (`0–100`), tri-state `ABIBreaking`/`Compatible`/`Unknown` verdicts, VTable reorder detection, Hungarian `/GR-` matching & C++20 `.hpp` diffs |
| **Kernel Drivers & Anti-Cheat Surface** | Manual `DriverEntry`, IOCTL & callback reversing | Automated **WDM/KMDF/Minifilter** role detection, `IRP_MJ` dispatch & `CTL_CODE` (`METHOD_NEITHER`) decoding, kernel integrity callback mapping (`ObRegisterCallbacks`, `PsSet*NotifyRoutine*`, `FltRegisterFilter`), and **WinVerifyTrust + PKCS#7 Authenticode** chain verification |
| **Multi-Module Ecosystem** | Separate per-binary databases | **`--ecosystem` Multi-Module Graph**: links `.exe` `DeviceIoControl` / `NtDeviceIoControlFile` call sites, imports, delay-imports & `GetProcAddress` directly to `.dll` exports and `.sys` IOCTL handlers |
| **Deliverable Output** | `.i64` / `.idb` / `.gpr` database | **Build-validated `ReconstructedProject/`** (`CMakeLists.txt`, `include/reconstructed/`, `src/`, `metadata/*.json`, `reports/`) + IDA round-trip bundles |

---

## Visual Walkthrough

| Flagship Visual Binary Evolution & C++20 `.hpp` Diff (`v1 → v2`) | Subsystem Architecture Graph (`SampleGameEngine.dll`) |
| :---: | :---: |
| ![Visual Binary Evolution Overlay & Header Diff](docs/media/06_visual_binary_evolution.png) | ![Subsystem Architecture Graph](docs/media/01_architecture_graph.png) |
| **1-Hop Subsystem Neighborhood (`CPlayer`)** | **Annotated Zydis Disassembly & Function Intelligence** |
| ![1-Hop Neighborhood Focus](docs/media/02_neighborhood_focus.png) | ![Function Intelligence & Zydis ASM](docs/media/03_function_disassembly.png) |
| **Live Reconstructed C++20 Header (`CEntityManager.hpp`)** | **Unfamiliar Production DLL (`msdia140.dll`, 271 Classes)** |
| ![Live Reconstructed Header](docs/media/04_reconstructed_header.png) | ![Real-World Production Binary msdia140.dll](docs/media/05_realworld_msdia140.png) |

---

## End-to-End v4.1 Reconstruction & Intelligence Pipeline

```mermaid
flowchart LR
    Bin["Windows PE Binary\n(.exe / .dll / .sys)"] --> PE["1. PEImage Parser\nSections, .reloc, Imports/Delay,\nExports, Chained .pdata, LoadConfig"]
    PE --> RTTI["2. RTTI & /GR- VTable Pass\nCOL/CHD/BCD Hierarchy,\n.text vptr Gating, Domain Filter"]
    RTTI --> CFG["3. Dominator CFG & WL Pass\nFull .pdata Blocks, Natural Loops,\n2-Round WL Fingerprints"]
    CFG --> Lift["4. v4 Lifter, SSA & Dataflow\nTyped IR, Dominance Frontiers,\nPhi Placement, Const/Copy/DCE"]
    Lift --> AST["5. CFG Structuring & C++ AST\nif/else, while/do-while, switch,\nthis->member Idioms & Codegen"]
    AST --> Proj["6. ProjectGenerator & BuildValidator\nReconstructedProject/ + CMake,\nMSVC Compile & Diagnostics"]

    CFG --> Sec["Security, Authenticode & Driver Pass\nWinVerifyTrust PKCS#7, WDM/KMDF/\nMinifilter, Callbacks & CTL_CODEs"]
    BinB["Updated Release (v2)\nor Sibling Modules (.exe/.sys)"] -. "--diff / --ecosystem" .-> Correlate["Evolution & Ecosystem Engine\nHungarian /GR- Matching, .hpp Diff,\nImport->Export & User->Kernel IOCTLs"]
    Sec --> Correlate

    PDB["Optional .pdb\n(Microsoft DIA SDK)"] -. "TP/FP/FN & ECE Calibration" .-> RTTI
    IDAIn["IDA -> Archaeologist\n(ida_export_archaeologist.py)"] -. "Import Names/Types" .-> RTTI

    Correlate --> GUI["DirectX 11 Workbench\n(ABIArchaeologist.exe)\nGraph, Diff, Security & C++ Source (v4)"]
    Proj -. "Archaeologist -> IDA\n(ida_apply_archaeologist.py)" .-> IDAOut["IDA Pro 7 / 8 / 9\nStructs, VTables & Comments"]
```

---

## Core Capabilities

### 1. Native Binary-to-C++20 Reconstruction Engine (`--reconstruct-v4`, `--validate-build`)
- **Architecture-Independent Typed IR & Zydis x64 Lifter**: Lifts x64 integer, SSE, `CMOVcc`, `IDIV`/`DIV`, `CDQ`/`CQO`, `ROL`/`ROR`, `BSWAP`, `XADD`/`XCHG`, `LEA`, stack-local, RIP-relative global, direct/indirect call, and branch instructions with full `@ 0xRVA` provenance. Any unlifted opcode is explicitly preserved as `IROp::Unsupported` and emitted as a documented `/* [UNSUPPORTED @ 0x...] */` comment—never silently dropped or faked.
- **SSA Construction & Dataflow Engine**: Computes dominance frontiers, minimal Phi-node placement, SSA renaming, constant/copy propagation, algebraic simplification, dead-code elimination, and conservative memory dependency versioning across stores and calls.
- **Structured Control Flow, Expression Reconstruction & C++ AST**: Recovers `if` / `else`, `while`, `do-while`, `switch` / `case`, documented `goto` fallbacks for irreducible CFGs, Phi-deconstruction copies, ternary expressions, and idiomatic member updates (`this->field_0x8 += arg2;`).
- **Full CMake Project Generator & `BuildValidator`**: Generates a structured `ReconstructedProject/` (`CMakeLists.txt` with static library + DLL-compatibility targets, `include/reconstructed/{classes,types,functions,imports}/`, `src/`, `metadata/*.json`, `reports/reconstruction.md`) and validates configure + compilation via MSVC/CMake (`reports/compilation.md`).

### 2. Kernel Driver, Anti-Cheat Architecture & Security Surface Intelligence
- **Cryptographic Authenticode PKCS#7 & WinTrust Verification**: Runs offline-safe `WinVerifyTrust` chain verification and `CryptQueryObject` PKCS#7 parsing to recover the signer subject CN, issuer CN, digest algorithm (`SHA-256`/`SHA-1`/`SHA-384`), and trust status alongside pre-entry TLS callback auditing.
- **Multi-Signal Binary Role & Driver Classification**: Distinguishes standard user-mode PEs, `NativeUserModeNT` (`ntdll.dll`-only native images), `KernelDriver_WDM`, `KernelDriver_WDF` (KMDF), and `KernelMinifilter` using executive imports, kernel paging sections (`INIT`/`PAGE`), entrypoints, and `\Device\`/`\DosDevices\` namespace strings.
- **WDM Dispatch, `CTL_CODE` IOCTLs & Kernel Callback Mapping**: Unwraps `/GS` `GsDriverEntry` stubs, recovers `DriverUnload` and `MajorFunction[0..27]`, decodes 32-bit `CTL_CODE` constants (`METHOD_BUFFERED` vs. high-risk **`METHOD_NEITHER`**), checks `IoCreateDevice` vs. `IoCreateDeviceSecure` / SDDL ACLs, and maps KMDF (`WdfDriverCreate`, `WdfIoQueueCreate`), Minifilter (`FltRegisterFilter`, `FltCreateCommunicationPort`), and kernel integrity/monitoring callbacks (`ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutine`, `PsSetLoadImageNotifyRoutine`, `CmRegisterCallback`, `MmCopyVirtualMemory`, `EtwRegister`) to exact instruction RVAs.
- **Metadata vs. Enforcement Mitigation Audit & Controlled Patch Lab**: Verifies ASLR/High-Entropy VA, CFG (`LoadConfig.GuardCFFunctionTable`), `/GS`, DEP/NX, CET Shadow Stack, W^X / HVCI section readiness, and SHA-256-verified non-destructive `.archpatch` manifests for authorized test binaries.

### 3. Flagship Visual Binary Evolution, `.hpp` Diffs & `/GR-` Matching (`--diff`)
- **Binary Compatibility Score (`0–100`) & Tri-State ABI Verdicts**: Strictly separates **`ABIBreaking`**, **`ABICompatible`**, and **`Unknown`** (insufficient layout evidence), preventing false ABI breaks when `sizeof` is unobserved in one release.
- **Per-Slot VTable Comparison & Visual Graph Overlay**: Detects silent VTable slot reordering (even when slot count is unchanged), adjustor thunk shifts, and in-place virtual method edits alongside DirectX 11 canvas overlays (`[+NEW]`, `[ABI BREAK]`, `[~MOD]`), LCS C++20 `.hpp` diffs, and SDK migration advisories.
- **Global Hungarian `/GR-` Matching**: Uses exact Kuhn-Munkres maximum-weight bipartite matching over 2-round Weisfeiler-Lehman CFG + VTable + layout similarity, flagging low-margin pairs (`< 0.06`) as **`UncertainMatch`**.

### 4. Multi-Module Ecosystem Graph (`--ecosystem`)
- **Cross-Binary Import, Delay-Import & Dynamic `GetProcAddress` Resolution**: Connects `.exe`, `.dll`, and `.sys` binaries across PE imports, `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`, and `GetProcAddress` string xrefs—tagging every link **`Confirmed`** or **`Possible`** with calibrated confidence and exact RVAs.
- **API-Aware User-to-Kernel IOCTL Correlation**: Traces both register-passed **`DeviceIoControl`** (x64 `EDX/RDX` / x86 arg2) and stack-passed **`NtDeviceIoControlFile` / `ZwDeviceIoControlFile`** (x64 `[rsp+0x28]` arg6 / x86 arg6) directly to matching kernel `.sys` `IRP_MJ_DEVICE_CONTROL` `CTL_CODE` handlers.

### 5. Empirical PDB Calibration & Real-World Soundness
All figures below are reproducible via `archaeologist-cli.exe --benchmark -o docs/benchmarks` ([`BENCHMARKS.md`](BENCHMARKS.md)) and enforced in CI against [`tests/fixtures/expected_corpus_baseline.json`](tests/fixtures/expected_corpus_baseline.json):

| Target Binary | MSVC Compiler Regime | Time | Class TP / FP / FN | Class Prec / Rec | Exact `sizeof` Prec | Field Offset Prec / Rec | `cl.exe /Zs` |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| **`SampleGameEngine`** | `/O2 /Ob0 /GR /Zi` | 8.1 ms | 15 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (13/13) | **91.7%** / **94.3%** | **PASS** |
| **`Corpus_Od_Debug`** | `/Od /GR /Zi` | 4.7 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (9/9) | **85.7%** / **90.0%** | **PASS** |
| **`Corpus_O1_Size`** | `/O1 /Os /GR /OPT:ICF` | 2.5 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (5/5) | **84.2%** / **66.7%** | **PASS** |
| **`Corpus_O2_Inlined`** | `/O2 /Ob2 /GR /OPT:ICF` | 2.3 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (4/4) | **83.3%** / **62.5%** | **PASS** |
| **`Corpus_LTCG`** | `/O2 /Ob2 /GL /LTCG /OPT:ICF` | 3.6 ms | 13 / 0 / 0 | **100.0%** / **100.0%** | **100.0%** (5/5) | **85.0%** / **70.8%** | **PASS** |
| **`Corpus_NoRTTI`** | `/O2 /Ob2 /GR- /OPT:ICF` | 2.3 ms | 5 / 0 / 2 | **100.0%** / **71.4%** | **80.0%** (4/5) | **100.0%** / **96.2%** | **PASS** |

- **Aggregate Expected Calibration Error (ECE):** **`6.47%`** across $N = 247$ atomic predictions (zero overconfident buckets).
- **Production DLL Soundness:** **`msdia140.dll`** (`271` recovered classes, `0` soundness errors, `WinVerifyTrust` verified, all `271` headers `cl.exe /Zs` PASS) and **`dbghelp.dll`** (`262` `/GR-` classes, `0` soundness errors, all `262` headers `cl.exe /Zs` PASS).

### 6. Bidirectional IDA Pro Interoperability
- **IDA → ABI Archaeologist**: [`tools/ida_export_archaeologist.py`](tools/ida_export_archaeologist.py) exports renamed functions, prototypes, and local structs from IDA to `.ida_arch.json`.
- **ABI Archaeologist → IDA**: Every export writes `metadata/ida_annotations.json`; [`tools/ida_apply_archaeologist.py`](tools/ida_apply_archaeologist.py) imports reconstructed C++ structs, names vtables and `sub_*` routines, and attaches RVA-cited behavioral and security comments in IDA without overwriting user symbols.

---

## Building, Testing & CLI Usage

### Prerequisites
- **Windows 10 / 11 (x64)**
- **Visual Studio 2022 or newer** (MSVC C++20 workload, bundled CMake & Ninja; **DIA SDK** auto-detected for native `.pdb` calibration and zero-registration `msdia140.dll` staging)

### Build & Run Strict Verification Suite (`842` Assertions Across 8 Targets, `0` Silent Skips)

```bat
build.bat --test
```

### Desktop Workbench & CLI Quick Reference

```powershell
# Launch interactive DirectX 11 workbench (Architecture, C++ Source v4, Visual Evolution & Security Surface):
.\build\bin\ABIArchaeologist.exe .\build\bin\stripped\SampleGameEngine_stripped.dll

# Reconstruct a Windows PE (.exe / .dll / .sys) into a full v4 CMake C++20 project & validate its MSVC build:
.\build\bin\archaeologist-cli.exe TargetBinary.dll --reconstruct-v4 --validate-build -o .\ReconstructedProject

# Inspect Pre-SSA & Post-SSA + Dataflow Typed IR for a specific function RVA:
.\build\bin\archaeologist-cli.exe TargetBinary.dll --dump-ir 0x1760

# Run Binary Evolution, Compatibility Score, VTable Reorder & C++20 .hpp Diff (RTTI or /GR-):
.\build\bin\archaeologist-cli.exe .\build\bin\stripped\SampleGameEngine_stripped.dll --diff .\build\bin\stripped\SampleGameEngine_v2_stripped.dll -o .\docs\benchmarks\sample_evolution

# Build a Multi-Module Ecosystem Graph (.exe + .dll + .sys imports, symlinks & user->kernel IOCTLs):
.\build\bin\archaeologist-cli.exe --ecosystem-mod .\build\bin\SampleGameClient.exe --ecosystem-mod .\build\bin\stripped\SampleGameEngine_stripped.dll --ecosystem-mod .\build\bin\SampleMockDriver.sys -o .\docs\benchmarks\sample_ecosystem

# Audit a Windows kernel driver (.sys) for Authenticode, WDM/KMDF/Minifilter callbacks & decoded CTL_CODE IOCTLs:
.\build\bin\archaeologist-cli.exe .\build\bin\SampleMockDriver.sys --no-export

# Reproduce the 5-regime compiler corpus, ECE calibration & real-world DLL benchmark report:
.\build\bin\archaeologist-cli.exe --benchmark -o .\docs\benchmarks
```

---

## Repository Layout

```text
archaeologist/
├── .github/workflows/ci.yml          # MSVC x64/x86, clang-cl CI, CTest & Windows x64 release packaging
├── BENCHMARKS.md                     # Reproducible corpus, DIA ground-truth, ECE & v3.2/v4 scorecard
├── LICENSE                           # MIT License
├── CMakeLists.txt                    # C++20 CMake build (v4.0+, Zydis, ImGui Docking, nlohmann/json, DIA, WinTrust)
├── build.bat                         # One-command Visual Studio + Ninja build & CTest runner
├── docs/
│   ├── V4_ARCHITECTURE.md            # Archaeologist v4 binary-to-C++ reconstruction architecture
│   ├── V4_IMPLEMENTATION_PLAN.md     # Phased v4 compiler/reconstruction implementation plan
│   ├── V4_STATUS.md                  # Phase-by-phase implementation status
│   ├── benchmarks/                   # Calibration report + sample_evolution & sample_ecosystem reports
│   └── media/                        # DirectX 11 workbench walkthrough GIF & 6 high-res screenshots
├── include/archaeologist/            # PE, RTTI, CFG, IR/Lifter/SSA/Dataflow/AST/Codegen, Security, Diff, Ecosystem & BuildValidator
├── src/
│   ├── core/                         # Core static analysis, v4 reconstruction engine, Authenticode/driver audit & project generator
│   ├── cli/main_cli.cpp              # Batch CLI (`--reconstruct-v4`, `--validate-build`, `--dump-ir`, `--diff`, `--ecosystem`, `--benchmark`)
│   └── gui/                          # Win32 + DirectX 11 + ImGui Docking workbench (Graph, C++ Source v4, Diff & Security)
├── samples/
│   ├── sample_engine/                # SampleGameEngine v1/v2 DLLs + SampleGameClient.exe ecosystem caller
│   ├── corpus/                       # Multi-regime hierarchy, adversarial CFG, V4ReconCorpus & ProofFixture DLLs
│   └── mock_driver/                  # WDM SampleMockDriver.sys & Native-NT SampleNativeUserNT.exe fixtures
├── tests/
│   ├── fixtures/expected_corpus_baseline.json # Committed golden regression & calibration thresholds
│   └── test_archaeologist.cpp        # 842-assertion E2E, adversarial CFG, malformed-PE, v4 & WinTrust test suite (0 skips)
└── tools/
    ├── ida_export_archaeologist.py   # IDAPython 7/8/9: IDA Pro -> ABI Archaeologist exporter
    └── ida_apply_archaeologist.py    # IDAPython 7/8/9: ABI Archaeologist -> IDA Pro struct/comment importer
```

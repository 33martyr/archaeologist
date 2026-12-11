# ABI Archaeologist — Reproducible Benchmark & Calibration Methodology

This document specifies the exact target binaries, compiler configurations, ground-truth extraction rules, metric definitions, sample counts, and commands required to reproduce every benchmark and confidence-calibration figure reported in [`README.md`](README.md) and [`docs/benchmarks/benchmark_report.md`](docs/benchmarks/benchmark_report.md).

---

## 1. Environment & Prerequisites

- **OS**: Windows 10 or Windows 11 (`x64`)
- **Toolchain**: Visual Studio 2022 or newer (`MSVC x64` C++20 compiler `cl.exe`, bundled CMake 3.24+, Ninja, and Microsoft **DIA SDK** `msdia140.dll`)
- **Zero COM Registration Required**: `CMakeLists.txt` automatically locates the Visual Studio DIA SDK (`DIA SDK/bin/amd64/msdia140.dll`), copies `msdia140.dll` next to the built binaries in `build/bin/`, and loads `DllGetClassObject` directly at runtime without `regsvr32` or Administrator privileges.

### One-Command Reproduction

From a standard command prompt or PowerShell window at the repository root:

```bat
REM 1. Build engine, 5-regime corpus DLLs + PDBs, and run strict regression assertions (0 silent skips):
build.bat --test

REM 2. Regenerate Markdown & JSON empirical benchmark reports (run inside VS x64 Developer Prompt so cl.exe /Zs finds standard headers):
.\build\bin\archaeologist-cli.exe --benchmark -o .\docs\benchmarks
```

To inspect the per-binary ground-truth calibration of any single target directly:

```powershell
.\build\bin\archaeologist-cli.exe .\build\bin\corpus\Corpus_O2_Inlined.dll --validate-pdb .\build\bin\corpus\Corpus_O2_Inlined.pdb --no-export
.\build\bin\archaeologist-cli.exe .\build\bin\corpus\Corpus_NoRTTI.dll --validate-pdb .\build\bin\corpus\Corpus_NoRTTI.pdb --no-export
```

---

## 2. Target Corpus Specifications

### A. Controlled Ground-Truth Corpus (Pure Binary vs. PDB)

All controlled targets are analyzed in **pure binary mode** (`opts.auto_load_adjacent_pdb = false`): ABI Archaeologist sees **only** the compiled PE image bytes during reconstruction. Only *after* pure-binary inference finishes does `PDBEnricher::validate_against_pdb` open the held-out `.pdb` via DIA SDK to score True Positives (TP), False Positives (FP), False Negatives (FN), and confidence calibration.

| Target Name | Source File | Exact MSVC Compile Flags | Exact Linker Flags | Architectural Stress Patterns |
| :--- | :--- | :--- | :--- | :--- |
| **`SampleGameEngine`** | [`samples/sample_engine/sample_engine.cpp`](samples/sample_engine/sample_engine.cpp) | `/std:c++20 /GR /Zi /O2 /Ob0` | `/DEBUG /OPT:NOREF /OPT:NOICF` | 15 subsystems (`CEntityManager`, `CPlayer`, `CNPC`, `CPlayerController`, `CWeaponSystem`, `CRenderer`), MI adjustor thunks, virtual diamond (`CBinaryArchive`), `.data` singleton, opaque C exports only |
| **`Corpus_Od_Debug`** | [`samples/corpus/corpus_hierarchy.cpp`](samples/corpus/corpus_hierarchy.cpp) | `/std:c++20 /Od /GR /Zi` | `/DEBUG /OPT:NOREF /OPT:NOICF` | Unoptimized x64 home-space stack spilling (`mov [rsp+8], rcx`), incremental ILT `E9 rel32` jump thunks |
| **`Corpus_O1_Size`** | [`samples/corpus/corpus_hierarchy.cpp`](samples/corpus/corpus_hierarchy.cpp) | `/std:c++20 /O1 /Os /GR /Zi` | `/DEBUG /OPT:REF /OPT:ICF` | Size-optimized codegen + linker Identical COMDAT Folding (`/OPT:ICF`) merging byte-identical virtual getters across unrelated hierarchies (`CNode::GetChannelOrUid` & `CAudioBus::GetChannelId`) |
| **`Corpus_O2_Inlined`** | [`samples/corpus/corpus_hierarchy.cpp`](samples/corpus/corpus_hierarchy.cpp) | `/std:c++20 /O2 /Ob2 /GR /Zi` | `/DEBUG /OPT:REF /OPT:ICF` | Aggressive constructor & base-subobject inlining inside allocation caller (`ExerciseCorpusWorkload`), dead-store elimination on `CNode::m_deadUnreferencedPadding` |
| **`Corpus_LTCG`** | [`samples/corpus/corpus_hierarchy.cpp`](samples/corpus/corpus_hierarchy.cpp) | `/std:c++20 /O2 /Ob2 /GL /GR /Zi` | `/DEBUG /LTCG /OPT:REF /OPT:ICF` | Whole-program Link-Time Code Generation (`/GL /LTCG`) + interprocedural register allocation & COMDAT folding |
| **`Corpus_NoRTTI`** | [`samples/corpus/corpus_hierarchy.cpp`](samples/corpus/corpus_hierarchy.cpp) | `/std:c++20 /O2 /Ob2 /GR- /Zi` | `/DEBUG /OPT:REF /OPT:ICF` | Complete absence of MSVC RTTI (`TypeDescriptor` / `COL` / `CHD` stripped by `/GR-`); tests conservative `.text` vptr-installation discovery (`AnonClass_0xXXXX`) |

### B. Unfamiliar Real-World Production Binaries (Zero-PDB Structural & Compiler Soundness)

`BenchmarkEngine::discover_default_corpus` ([`src/core/benchmark_engine.cpp`](src/core/benchmark_engine.cpp)) automatically discovers two unrelated production Microsoft DLLs present on standard Windows + Visual Studio machines:

1. **`msdia140.dll`** (`build/bin/msdia140.dll`, staged from Visual Studio `DIA SDK/bin/amd64/msdia140.dll`, ~2.7 MB x64 production COM/C++ binary). Contains a mix of RTTI classes (such as internal `undname` AST nodes `DNameNode`, `pairNode`, `charNode`) and 260+ `/GR-` COM implementation classes, including `#pragma pack(4)` / unaligned 8-byte fields.
2. **`dbghelp.dll`** (`C:\Windows\System32\dbghelp.dll`, Windows SDK / OS production x64 DLL compiled completely with `/GR-`).

Because public Microsoft symbol servers are not queried offline during tests, real-world binaries are evaluated on **deterministic structural & compiler soundness**:
1. **`invalid_vtable_targets == 0`**: Every recovered vtable slot in `.rdata` must resolve to an executable code section RVA.
2. **`overlapping_field_errors == 0`**: Every reconstructed class must have strictly monotonic, non-overlapping member fields (`field[i].offset + field[i].size <= field[i+1].offset`) bounded within `inferred_size`.
3. **`cl.exe /std:c++20 /Zs -DABI_ARCHAEOLOGIST_VERIFY_OFFSETS` (`PASS`)**: Every single generated `.hpp` header (all **271** headers for `msdia140.dll` and all **262** headers for `dbghelp.dll`) is included into an auto-generated `_verify_all.cpp` translation unit and syntax/layout-checked by MSVC `cl.exe`, proving that every `static_assert(sizeof(T) == ...)` and `static_assert(offsetof(T, field_0xXX) == 0xXX)` holds under standard C++20 ABI layout rules.

---

## 3. Ground-Truth PDB Matching & Metric Definitions

Implemented in [`src/core/pdb_enricher.cpp`](src/core/pdb_enricher.cpp) (`PDBEnricher::validate_against_pdb`):

1. **Class Matching (`TP / FP / FN`)**:
   - **With RTTI**: Matched by normalized demangled `SymTagUDT` name (`Application` domain classes only, excluding CRT/STL internals such as `type_info` or `std::*`).
   - **Without RTTI (`/GR-`)**: Matched by primary vtable RVA against DIA `SymTagPublicSymbol` entries for `??_7<Class>@@6B@` (`Class::'vftable'`).
   - **True Positive (`TP`)**: Reconstructed `Application` class matches a ground-truth polymorphic application UDT in the PDB.
   - **False Positive (`FP`)**: Reconstructed `Application` class does not correspond to any ground-truth UDT or vtable symbol (e.g., if a `switch` jump table or function-pointer array were misclassified as a class). Across all 6 corpus regimes, **`Class FP = 0` (`100.0%` precision)**.
   - **False Negative (`FN`)**: Ground-truth polymorphic application UDT defined in the project namespace (`Engine::*` or `Corpus::*`) that was not recovered from the binary (e.g., `2` pure abstract base interfaces under `Corpus_NoRTTI` whose inlined vptr stores were completely eliminated by `/O2 /Ob2`).

2. **`sizeof(T)` Precision vs. Lower-Bound Soundness**:
   - **Exact `sizeof` Claims**: Only classes with explicit allocation/deallocation size evidence (`Evidence_SizedDelete` from C++14 `operator delete(ptr, size)` or `Evidence_OperatorNew` from `operator new(size)`) claim an exact size (`size_score >= 0.90`). Precision is `sizeof_exact_tp / sizeof_exact_claims`.
   - **Lower-Bound `(min)` Claims**: When only `[this + disp]` accesses are observed, ABI Archaeologist marks size as a lower bound (`size_score = 0.45`). Lower-bound soundness requires `inferred_size <= pdb_udt_size` (`100%` valid across all corpus targets).

3. **Member Field Offset Precision & Recall**:
   - DIA `SymTagUDT` lists direct non-inherited `SymTagData` members. Because `/O2` inlining and `/GR-` lack base-boundary metadata and may observe embedded struct members (`m_transform.x`, `m_transform.y`, `m_transform.scale`) or inherited base fields directly on a derived pointer, `find_pdb_field_at_offset` recursively resolves offsets through both `SymTagBaseClass` subobjects and nested `SymTagUDT` value members.
   - **Field Offset TP**: Reconstructed field offset matches a true scalar/pointer member offset in the PDB UDT layout.
   - **Field Offset FP**: Reconstructed field offset does not match any true member offset (e.g., if an internal scratch store or ABI metadata pointer leaked).
   - **Field Offset FN**: True non-inherited PDB member offset that was never reconstructed (such as `CNode::m_deadUnreferencedPadding`, intentionally unread so optimized builds test honest recall limits).

4. **Confidence Calibration & Expected Calibration Error (ECE)**:
   - Every atomic prediction evaluated against PDB ground truth—(a) class identity (`identity_score`), (b) exact `sizeof(T)` claim (`size_confidence`), and (c) per-field layout/type prediction (`field.confidence`)—is recorded as a pair $(p_i, y_i) \in [0, 1] \times \{0, 1\}$ ($N = 247$ total predictions across the 6-binary corpus).
   - Predictions are partitioned into $B = 4$ fixed confidence intervals: `[0%, 50%)`, `[50%, 75%)`, `[75%, 90%)`, and `[90%, 100%]`.
   - For each bucket $b$ with $n_b$ predictions, mean predicted confidence $\text{conf}(b) = \frac{1}{n_b}\sum_{i \in b} p_i$ is compared against empirical accuracy $\text{acc}(b) = \frac{1}{n_b}\sum_{i \in b} y_i$:
     $$\text{ECE} = \sum_{b=1}^{B} \frac{n_b}{N} \left| \text{acc}(b) - \text{conf}(b) \right|$$

---

## 4. Current Baseline Results (`v3.2.0`)

### Controlled Corpus Summary

| Target Binary | Time | Class TP / FP / FN | Class Prec / Rec | Exact `sizeof` Prec | Field Offset Prec / Rec | `cl.exe /Zs` |
| :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| **`SampleGameEngine`** (`/O2 /Ob0 /GR`) | 8.1 ms | 15 / 0 / 0 | 100.0% / 100.0% | 100.0% (13/13) | 91.7% / 94.3% | PASS |
| **`Corpus_Od_Debug`** (`/Od /GR`) | 4.7 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (9/9) | 85.7% / 90.0% | PASS |
| **`Corpus_O1_Size`** (`/O1 /Os /GR /OPT:ICF`) | 2.5 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (5/5) | 84.2% / 66.7% | PASS |
| **`Corpus_O2_Inlined`** (`/O2 /Ob2 /GR /OPT:ICF`) | 2.3 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (4/4) | 83.3% / 62.5% | PASS |
| **`Corpus_LTCG`** (`/O2 /Ob2 /GL /LTCG /OPT:ICF`) | 3.6 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (5/5) | 85.0% / 70.8% | PASS |
| **`Corpus_NoRTTI`** (`/O2 /Ob2 /GR- /OPT:ICF`) | 2.3 ms | 5 / 0 / 2 | 100.0% / 71.4% | 80.0% (4/5) | 100.0% / 96.2% | PASS |

### Empirical Confidence Calibration ($N = 247$)

| Confidence Bucket | Predictions ($N$) | Mean Predicted Confidence | Measured Empirical Accuracy | Calibration Gap |
| :--- | ---: | ---: | ---: | ---: |
| `0% – 50%` | 3 | 45.3% | **100.0%** | +54.7% |
| `50% – 75%` | 53 | 65.7% | **86.8%** | +21.1% |
| `75% – 90%` | 54 | 81.7% | **83.3%** | +1.7% |
| `90% – 100%` | 137 | 94.0% | **95.6%** | +1.7% |

- **Aggregate Expected Calibration Error (ECE):** **`6.47%`**
- **Note on Sample Independence & Small Low-Confidence Bucket:** Atomic predictions within a single binary share compiler codegen characteristics, so per-binary metrics are reported individually above alongside the pooled $N = 247$ ECE. The lowest bucket (`0% – 50%`) currently contains $N = 3$ zero-initialized ambiguous fields and should be interpreted qualitatively until expanded with larger held-out PDB corpora.

---

## 5. `v3.2.0` Trustworthiness, Adversarial CFG, ABI Evolution & Ecosystem Scorecard

In addition to the 6-binary PDB calibration corpus above, `archaeologist-tests.exe` (`817` assertions across 8 targets, `0` silent skips) enforces the following `v3.2` trustworthiness checks on every CI run:

| Verification Dimension | Target / Fixture | Measured Result |
| :--- | :--- | :--- |
| **CFG Dominators & Nested Loops** | `AdversarialCFG_v1.dll` (`CControlFlowStress::NestedLoopSum`) | Cooper-Harvey-Kennedy dominators detect `max_loop_depth >= 2` and natural loop headers |
| **Large-Function CFG Completeness** | `AdversarialCFG_v1.dll` (`CControlFlowStress::LargeRoutine`) | Decodes full `.pdata` span (`>400` instructions / `>=15` basic blocks) with zero 380-instruction truncation |
| **2-Round Iterative WL Refinement** | `AdversarialCFG_v1.dll` | Populates sorted 2-round Weisfeiler-Lehman refined block color multisets (`wl_block_colors`) |
| **Silent VTable Slot Reordering** | `AdversarialCFG_v1 -> v2` (`CReorderTarget`, `3 == 3` slots) | Caught as `VTableSlotDiffKind::Reordered` + `ABICompatibilityStatus::ABIBreaking` |
| **Hungarian `/GR-` Matching & Ambiguity** | `Corpus_NoRTTI -> v2` & `AdversarialCFG_NoRTTI_v1 -> v2` | Global Kuhn-Munkres assignment pairs `>=4` `/GR-` classes; competing twin classes (`CTwinAlpha`/`CTwinBeta`) explicitly flagged `MatchCertainty::UncertainMatch` (`margin < 0.06`) |
| **Unknown-Size False-Positive Prevention** | Synthetic `sizeof: 0 (Unknown) -> 0x40` | Classified `ABICompatibilityStatus::Unknown` (`0%` false-positive `ABIBreaking` rate) |
| **API-Aware Ecosystem IOCTL Recovery** | `SampleGameClient.exe` + `SampleGameEngine.dll` + `SampleMockDriver.sys` | Recovers `DeviceIoControl(0x80006004)` (`x64 EDX/RDX`, Confirmed 94%), `NtDeviceIoControlFile(0x8000200B)` (`x64 [rsp+0x28]`, Confirmed 93%), and `GetProcAddress("BootSampleEngine")` (Possible 78%) |
| **Malformed-PE Parser Fuzz Resilience** | Empty/truncated headers, invalid `e_lfanew` + 64 deterministic byte-mutated PEs | `64 / 64` survived via `PEImage::load_from_memory` with `0` crashes or out-of-bounds reads |


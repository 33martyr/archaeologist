# Archaeologist v4 — Native Binary-to-C++ Reconstruction Architecture

## 1. Repository Audit Summary (v3.2.0 Baseline)

A direct audit of `C:\Users\007\Desktop\archaeologist\archaeologist` confirmed a clean, warning-free **C++20** CMake/Ninja build (`Visual Studio 2026 / MSVC x64`, `Zydis v4.1.1`, `nlohmann/json v3.11.3`, `Dear ImGui v1.93.1-docking`, Microsoft DIA SDK) passing all `817` E2E assertions (`0` skipped).

### Existing Modules Reused Directly by v4
- **`PEImage`** (`pe_image.hpp/.cpp`): Full PE32/PE32+ parsing, sections, `.reloc`, exports, imports, delay-load imports, `.pdata` `RUNTIME_FUNCTION` bounds, debug directory, and `load_from_memory`.
- **`CFGAnalyzer`** (`cfg_analyzer.hpp/.cpp`): Full `.pdata`-bounded Zydis basic-block CFG recovery, Cooper-Harvey-Kennedy immediate dominators (`idom`), natural loop detection, switch/indirect-branch tracking, and 2-round WL hashes.
- **`RTTIAnalyzer` & `DisasmAnalyzer`** (`rtti_analyzer.hpp/.cpp`, `disasm_analyzer.hpp/.cpp`): MSVC RTTI (`COL`/`CHD`/`BCD`) + `/GR-` vptr discovery, `sizeof(T)` recovery, member field access offsets, and observed-vs-inferred type evidence.
- **`IntelligenceAnalyzer`** (`intelligence_analyzer.hpp/.cpp`): Function behavior roles, cross-references, strings, globals, and 4-axis reliability scoring.
- **`SecuritySurfaceAnalyzer` & `EcosystemAnalyzer`** (`security_surface.hpp/.cpp`, `ecosystem_analyzer.hpp/.cpp`): Defensive PE mitigation audit, WDM driver/IOCTL surface, and multi-module dependency graphs.
- **`ProjectExporter`** (`project_exporter.hpp/.cpp`): Validated C++20 `.hpp` class layout generation with `static_assert(sizeof/offsetof)`.

### Gaps Addressed by v4
Previously, Archaeologist reconstructed class layouts, vtables, relationships, and metadata, while emitting stub headers/implementations rather than real reconstructed C++ function bodies. **Archaeologist v4** adds a full compiler-grade binary-to-C++ reconstruction backend on top of the existing `AnalysisPipeline` and `AnalysisSession`.

---

## 2. End-to-End v4 Reconstruction Pipeline

```text
PE BINARY (.exe / .dll / .sys)
    |
    v
EXISTING BINARY ANALYSIS (AnalysisPipeline: PE, RTTI, VTables, Fields, CFG, Security)
    |
    v
INSTRUCTION COLLECTION & LIFTING (InstructionLifter -> Architecture-Independent Typed IR)
    |
    v
SSA CONSTRUCTION (SSABuilder: Dominance Frontiers, Phi Placement, Variable Renaming)
    |
    v
DATAFLOW & ALIAS ANALYSIS (DataflowAnalyzer: Const/Copy Prop, DCE, Stack/Local Recovery, Aliasing)
    |
    v
TYPE & VARIABLE RECOVERY (TypeReconstructor: Class/Struct/Arg/Return/Member Resolution)
    |
    v
CONTROL-FLOW STRUCTURING (ControlFlowReconstructor: Dom/Post-Dom, if/else/while/do-while/switch)
    |
    v
EXPRESSION & FUNCTION RECONSTRUCTION (ExpressionReconstructor + FunctionReconstructor)
    |
    v
C++ AST & CODE GENERATION (CppAST + CppCodegen: Syntactically Valid C++20 + Provenance Comments)
    |
    v
FULL PROJECT GENERATION (ProjectGenerator: ReconstructedProject/ + CMakeLists.txt + Metadata)
    |
    v
BUILD VALIDATION (BuildValidator: MSVC/CMake Configure + Compile + Diagnostic Capture)
```

---

## 3. Core Architectural Principles

1. **Architecture-Independent Typed IR (`instruction_ir.hpp/.cpp`)**:
   - No x86/x64 register names in IR opcodes or value storage (`VirtualReg` / `Param` / `StackSlot` / `Global` / `ConstInt` / `ConstFloat` / `Temp`).
   - Every IR instruction preserves `origin_rva`, `origin_size`, `source_mnemonic`, `block_id`, `result_type`, `confidence`, and explicit `Unsupported` records when an opcode cannot be faithfully lifted.
2. **Honest Evidence & Zero Fabrication**:
   - Unsupported instructions emit explicit `IRKind::Unsupported` nodes and structured C++ comments (`/* [UNSUPPORTED @ 0x...]: ... */`).
   - Unresolved external calls or irreducible CFG regions are explicitly marked and logged in `metadata/unresolved.json`—never masked with fabricated `return {}` bodies.
3. **Separation of Concerns**:
   - Semantic reconstruction produces a typed `CppAST` (`CppFunction`, `CppStmt`, `CppExpr`).
   - `CppCodegen` is a pure formatting pass over `CppAST`.
   - `BuildValidator` measures compilation success independently from behavioral equivalence.

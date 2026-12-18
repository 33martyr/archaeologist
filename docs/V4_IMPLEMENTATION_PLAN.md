# Archaeologist v4 — Phased Implementation Plan

## Phase 1: Repository Audit & Design Documentation
- Inspect `CMakeLists.txt`, `include/archaeologist/`, `src/core/`, `src/cli/`, `src/gui/`, and `tests/`.
- Verify clean baseline build (`build.bat --test`).
- Author `docs/V4_ARCHITECTURE.md`, `docs/V4_IMPLEMENTATION_PLAN.md`, and `docs/V4_STATUS.md`.

## Phase 2: Architecture-Independent Typed IR & Zydis x64 Instruction Lifter
- Implement `include/archaeologist/instruction_ir.hpp` & `src/core/instruction_ir.cpp`:
  - `IRType`, `IRValue`, `IRInstruction`, `IRBasicBlock`, `IRFunction` with full RVA/size/confidence provenance.
- Implement `include/archaeologist/instruction_lifter.hpp` & `src/core/instruction_lifter.cpp`:
  - Lift Zydis x64 basic blocks from `CFGAnalyzer::build_function_cfg` into `IRFunction`.
  - Support MSVC x64 ABI (`RCX`/`RDX`/`R8`/`R9`, `XMM0`–`XMM3`, `RAX`/`XMM0` returns, shadow space, stack locals, RIP-relative globals, indirect calls, integer/SSE arithmetic, compares, branches, casts).
  - Emit explicit `IRKind::Unsupported` diagnostics for unlifted instructions.
- Build and run unit/regression tests.

## Phase 3: SSA Construction & Dataflow / Alias Engine
- Implement `include/archaeologist/ssa_builder.hpp` & `src/core/ssa_builder.cpp`:
  - Immediate dominators, dominance frontiers, minimal phi-node insertion, and SSA value renaming.
- Implement `include/archaeologist/dataflow_analyzer.hpp` & `src/core/dataflow_analyzer.cpp`:
  - Constant propagation, copy propagation, algebraic simplification, dead-code elimination, stack-slot local variable recovery, register lifetime tracking, and conservative memory alias/dependency tracking.
- Build and run regression tests.

## Phase 4: Control-Flow Structuring, Expression Reconstruction & C++ AST/Codegen
- Implement `include/archaeologist/control_flow_reconstructor.hpp` & `src/core/control_flow_reconstructor.cpp`:
  - Post-dominators, natural loops (`while` / `do-while`), `if` / `else` / `else if`, `switch` / `case` / `default`, and documented label/`goto` fallback for irreducible CFGs.
- Implement `include/archaeologist/cpp_ast.hpp` & `src/core/cpp_ast.cpp`.
- Implement `include/archaeologist/expression_reconstructor.hpp` & `src/core/expression_reconstructor.cpp`.
- Implement `include/archaeologist/cpp_codegen.hpp` & `src/core/cpp_codegen.cpp`.
- Build and run regression tests.

## Phase 5: Type/Class Integration & Function Reconstruction Pipeline
- Implement `include/archaeologist/type_reconstructor.hpp` & `src/core/type_reconstructor.cpp` integrating existing `AnalysisSession` RTTI/VTable/field layouts.
- Implement `include/archaeologist/function_reconstructor.hpp` & `src/core/function_reconstructor.cpp` recovering arguments, return types, `this->member` accesses, calls, and structured bodies.
- Implement `include/archaeologist/reconstruction_pipeline.hpp` & `src/core/reconstruction_pipeline.cpp` orchestrating the full v4 pipeline.

## Phase 6: Full Reconstructed C++ Project Generator
- Implement `include/archaeologist/project_generator.hpp` & `src/core/project_generator.cpp`:
  - Emit `ReconstructedProject/` with `CMakeLists.txt` (library + DLL-compatibility targets), `README.md`, `include/reconstructed/{classes,types,functions,imports}/`, `src/{classes,functions,globals.cpp}`, `metadata/{binary,classes,functions,evidence,unresolved}.json`, and `reports/reconstruction.md`.

## Phase 7: Build Validation, CLI/GUI Integration & Corpus E2E Tests
- Implement `include/archaeologist/build_validator.hpp` & `src/core/build_validator.cpp`:
  - Detect MSVC/CMake/Clang, configure and compile the generated project, parse diagnostics, and write `reports/compilation.md`.
- Wire `--reconstruct-v4` + `--validate-build` in `src/cli/main_cli.cpp`.
- Add Reconstructed C++ Function Source Viewer + RVA evidence pane in `src/gui/app_ui.hpp/.cpp`.
- Add controlled C++ ground-truth reconstruction corpus (`samples/corpus/v4_reconstruction_corpus.cpp`) and E2E tests in `tests/test_archaeologist.cpp`.

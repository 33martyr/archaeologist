# ABI Archaeologist — Multi-Regime Corpus & Calibration Benchmark

## 1. Controlled Ground-Truth Corpus (Pure Binary vs. PDB)

| Target Binary | Compiler Regime | Time | Class TP/FP/FN | Class Prec / Rec | Exact `sizeof` Prec | Field Offset Prec / Rec | `cl.exe /Zs` |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: | :---: |
| **SampleGameEngine (O2/NoInline)** | `/O2 /Ob0 /GR /Zi` | 8.1 ms | 15 / 0 / 0 | 100.0% / 100.0% | 100.0% (13/13) | 91.7% / 94.3% | PASS |
| **Corpus_Od_Debug** | `/Od /GR /Zi (Unoptimized Debug)` | 4.7 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (9/9) | 85.7% / 90.0% | PASS |
| **Corpus_O1_Size** | `/O1 /Os /GR /OPT:ICF (Size Opt + ICF)` | 2.5 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (5/5) | 84.2% / 66.7% | PASS |
| **Corpus_O2_Inlined** | `/O2 /Ob2 /GR /OPT:ICF (Full Inlining + ICF)` | 2.3 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (4/4) | 83.3% / 62.5% | PASS |
| **Corpus_LTCG** | `/O2 /Ob2 /GL /LTCG /OPT:ICF (Whole-Program LTCG)` | 3.6 ms | 13 / 0 / 0 | 100.0% / 100.0% | 100.0% (5/5) | 85.0% / 70.8% | PASS |
| **Corpus_NoRTTI** | `/O2 /Ob2 /GR- /OPT:ICF (RTTI Disabled)` | 2.3 ms | 5 / 0 / 2 | 100.0% / 71.4% | 80.0% (4/5) | 100.0% / 96.2% | PASS |

## 2. Empirical Confidence Calibration (Predicted Score vs. Measured Precision)

| Confidence Bucket | Predictions ($N$) | Mean Predicted Confidence | Measured Empirical Accuracy | Calibration Gap |
| :--- | ---: | ---: | ---: | ---: |
| `0% - 50%` | 3 | 45.3% | **100.0%** | +54.7% |
| `50% - 75%` | 53 | 65.7% | **86.8%** | +21.1% |
| `75% - 90%` | 54 | 81.7% | **83.3%** | +1.7% |
| `90% - 100%` | 137 | 94.0% | **95.6%** | +1.7% |

**Aggregate Expected Calibration Error (ECE):** `6.47%`

## 3. Unfamiliar Real-World Production Binaries (Structural & Header Soundness)

| Production Binary | Description | Time | App Classes (RTTI / `/GR-`) | VTables | Functions | Xrefs | Soundness Errors | `cl.exe /Zs` |
| :--- | :--- | ---: | :---: | ---: | ---: | ---: | :---: | :---: |
| **RealWorld: msdia140.dll** | Microsoft Production COM/C++ DLL (~2.7 MB, Unrelated) | 516.6 ms | 271 (6 / 265) | 288 | 7369 | 4639 | 0 | PASS |
| **RealWorld: dbghelp.dll** | Windows SDK Production DLL (System32, Unrelated) | 431.3 ms | 262 (0 / 262) | 279 | 6815 | 5800 | 0 | PASS |

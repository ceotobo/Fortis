# AI-Use Log

Running notes for the AI Engineering Reflection appendix (max 500 words).
Log each significant use: what was asked, what AI produced, what was wrong or
unverified, and how it was checked.

| Date | Task | AI contribution | Issue / hallucination | How I validated |
|---|---|---|---|---|
| 2026-12-15 | Planning | Read the repo, proposed enhancement set mapped to Table 9 | Suggestions only; I chose the final set | Checked against brief Tables 8–10 |
| 2026-12-15 | F1 setup abort | Diagnosed PowerShell 5.1 stderr + `Stop` behaviour, proposed `Invoke-Native` fix | — | Re-ran `setup.ps1` on my machine; engine step passed |
| 2026-12-15 | F2 test failures | Found the leaked `active_model.json` and the order dependency; wrote the conftest fix | First pass only flagged `FORTIS_LLM_BACKEND`; the real cause was found on a second look | Reproduced from clean state: 10 fail → fix → 239 pass ×3; then 239 pass on Windows |
| 2026-12-15 | F3 GPU wheel | Predicted no cu124 wheel for the RTX 5080 | **Wrong**: `pip download` showed the wheel exists | Tested before acting |
| 2026-12-15 | F3b DLLs | Diagnosed CUDA 12 vs 13 DLL mismatch; proposed pip CUDA runtime | First fix (`os.add_dll_directory`) **did not work** | Per-DLL load diagnostic proved PATH was needed |
| 2026-12-15 | F3c crash | Explained 0xc000001d as AVX-512 vs CPU mismatch | First blamed a stale process: partly right, but not the root cause | Clean restart, then build flags vs `IsProcessorFeaturePresent` |
| 2026-12-15 | F3c fix | Recommended building from source (10–30 min) | Skipped a cheaper check | **I** asked to try 0.3.36/0.3.38, which found a version regression; pin chosen |
| 2026-12-15 | F3c versions | Assumed the crashing CPU wheel was 0.3.37 | **Wrong**: it was 0.3.38 (version never printed) | Pinned and printed the version each time |
| 2026-12-15 | Test file | Wrote `test_cuda_runtime.py` | Test used `C:\existing` as PATH, which breaks on Linux (`:` separator) | Ran the suite, fixed the test, not the code |

## Lessons so far
- AI predictions are hypotheses: record them as such until tested on my hardware.
- An AI fix that passes once can hide a bug that depends on leftover state; test from a clean state.
- AI jumped to the most thorough fix; my question about other versions found a simpler one. Challenge the first recommendation.
- Always print the version or state being tested: an assumption about what got installed was wrong once.
- Isolate experiments (throwaway venvs) so the working setup is never at risk.

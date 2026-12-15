# Deployment Log — Stage 1

Each failure records: symptom → diagnosis → root cause → fix → verification.
Screenshots are in [`screenshots/`](screenshots/).

| # | Date | Failure | Status | Commit |
|---|---|---|---|---|
| F1 | 2026-12-15 | `setup.ps1` aborts at llama.cpp engine install | Fixed | `62e30a6` |
| F2 | 2026-12-15 | 10 self-tests fail on a fresh machine | Fixed | `62e30a6` |
| F3 | 2026-12-15 | AI engine cannot run on this machine (GPU or CPU) | Fixed | see commit |
| F4 | 2026-12-15 | Embeddings: `Torch not compiled with CUDA enabled` | Open (auto-falls back to CPU) | — |
| F5 | 2026-12-15 | Stale Fortis instance kept running during engine reinstall | Mitigated (procedure) | — |

---

## F1 — `setup.ps1` aborts at the engine install step

**Symptom.** After dependencies installed, setup stopped with a red
`NativeCommandError` at `setup.ps1:76`:
`WARNING: Skipping llama_cpp_python as it is not installed.`
Screenshot: `screenshots/F1-setup-abort.png`

**Diagnosis.** The warning itself is harmless — on a fresh install there is
nothing to uninstall. The problem is how the script handles it:

- Line 4 sets `$ErrorActionPreference = "Stop"`.
- Line 76 runs `pip uninstall ... 2>$null`.
- In Windows PowerShell 5.1, redirecting a native program's stderr wraps each
  stderr line as an `ErrorRecord`. Under `Stop`, that is a terminating error.

**Why the upstream fix did not work.** Commit `1b59072` ("Tolerate missing
llama-cpp-python…") added `$LASTEXITCODE = 0` on the line *after* the
uninstall. The script has already terminated by then, so that line never runs.

**Fix.** Wrapped the three uninstall calls (lines 76, 89, 101) in the script's
existing `Invoke-Native` helper, which relaxes `$ErrorActionPreference` while
the native command runs:

```diff
- & $venvPy -m pip uninstall --disable-pip-version-check --yes llama_cpp_python 2>$null | Out-Null
+ Invoke-Native { & $venvPy -m pip uninstall --disable-pip-version-check --yes llama_cpp_python 2>&1 } | Out-Null
```

**Verification.** Re-ran setup; it passed the engine step
(`[ok] Engine installed (CPU)`). Screenshot: `screenshots/F1-fixed.png`

---

## F2 — 10 self-tests fail on a fresh machine

**Symptom.** `10 failed, 229 passed`. All failures were report tests that got
"No model is loaded… placeholder (stub) data" instead of a generated report.
Screenshot: `screenshots/F2-10-failed.png`

**Diagnosis.** `desktop/tests/conftest.py` redirects the database, Chroma,
uploads and reports into a temp folder — but **not the models folder**.
`test_tiers_roles.py` calls `set_selection()` with a fake GGUF path, which
writes `active_model.json` into the user's real `%APPDATA%\Fortis\models`.
The report tests only pass when that leaked file already exists.

- First run on a clean machine → report tests run before `test_tiers_roles`
  → no "model" → 10 fail.
- Every later run → leaked file present → all pass.

Reproduced in a clean Linux environment: deleting `active_model.json` gave
10 failures; an immediate second run gave 239 passed. The results depended
on whether the tests had run before, not on the code (an order-dependent test).

**Side effect.** After running the tests, the real app's active model pointed
at a fake temp file.

**Fix** (`desktop/tests/conftest.py`):
1. Set `FORTIS_DATA_DIR` and `FORTIS_MODELS_DIR` to the temp folder; clear
   `FORTIS_MODEL_PATH` and `FORTIS_LLM_BACKEND` so the user's environment
   cannot leak in.
2. Added an autouse fixture `_assume_model_loaded` so report-generation tests
   state their assumption explicitly. Tests of the stub safety gate still
   override it with `True`.
3. Deleted the leaked `%APPDATA%\Fortis\models\active_model.json`.

**Verification.** 239 passed, three consecutive runs from clean state, and
also with `FORTIS_LLM_BACKEND=stub` set. On Windows: `239 passed`,
`[ok] Self-tests passed`, app window opened.
Screenshots: `screenshots/F2-fixed-239-passed.png`, `screenshots/app-running.png`

---

## F3 — The AI engine cannot run on this machine

Three separate faults were stacked; each only became visible after the
previous one was fixed.

### F3a — Real error hidden by setup.ps1
**Symptom.** `CUDA wheel failed to install or import - cleaning up and trying
the CPU wheel...` → `[ok] Engine installed (CPU)`. No reason given.

**Diagnosis.** Initial hypothesis (AI): no cu124 wheel for this setup. Tested with
`pip download ... --index-url .../whl/cu124` → the wheel **exists**
(`llama_cpp_python-0.3.37-py3-none-win_amd64.whl`, 594 MB). Hypothesis rejected:
the failure is at import time. Screenshot: `F3-wheel-exists.png`

### F3b — CUDA 12 vs CUDA 13 DLL mismatch
**Symptom.** Installing the wheel in a throwaway venv and importing it:
`Could not find module '...\llama_cpp\lib\llama.dll' (or one of its dependencies)`.
Screenshot: `F3-dll-missing.png`

**Root cause.** The cu124 wheel links against `cudart64_12.dll`,
`cublas64_12.dll`, `cublasLt64_12.dll`. The machine has CUDA Toolkit **13.0**
(`CUDA_PATH = ...\CUDA\v13.0`), which provides `*_13.dll`. CUDA DLL names carry
the major version, so 13.x cannot satisfy a 12.x dependency.
Screenshot: `F3-cuda13-vs-cuda12.png`

**Options considered.**
| Option | Decision |
|---|---|
| Install CUDA 12 Toolkit system-wide (~3 GB) | Rejected — manual, not scriptable |
| Install CUDA 12 runtime as pip packages in the venv | **Chosen** — self-contained, scripted, independent of the machine's CUDA |

**Fix.** `setup.ps1` installs `nvidia-cuda-runtime-cu12==12.4.*` and
`nvidia-cublas-cu12==12.4.*`; new module `engine/cuda_runtime.py` puts their
`bin` folders on `PATH` before `llama_cpp` loads. `os.add_dll_directory`
alone was tested and **did not work**; adding to `PATH` did (llama-cpp-python
resolves dependent DLLs via `PATH`). Covered by `desktop/tests/test_cuda_runtime.py`.
Verified: every DLL loads, `found 1 CUDA devices ... RTX 5080`,
`GPU offload: True`. Screenshot: `F3-gpu-import-ok.png`

### F3c — Illegal instruction (0xc000001d): prebuilt engine needs AVX-512
**Symptom.** First chat → UI shows "network error"; log shows
`OSError: [WinError -1073741795] Windows Error 0xc000001d` in
`llama_init_from_model`. The model **had** loaded into VRAM (4.5 GB in
`nvidia-smi`), so the CUDA side worked. Screenshots:
`F3-illegal-instruction-fresh.png`, `F3-vram-4p5gb.png`

**Diagnosis.** `0xc000001d` = STATUS_ILLEGAL_INSTRUCTION (a CPU instruction the
processor does not support). Compared the build's compiled features with the CPU:

| | Build (`llama_print_system_info`) | Intel Core Ultra 7 265 (`IsProcessorFeaturePresent`) |
|---|---|---|
| AVX2 | 1 | True |
| AVX-512 | **1** | **False** |

Screenshot: `F3-avx512-confirmed.png`

**Is the CPU fallback safe?** The setup guide says CPU-only "works too". Tested
the latest CPU wheel — it crashes with the same error. On this machine **neither
prebuilt engine could answer a single question.** Screenshot: `F3-cpu-wheel-crash-0338.png`

**Is it a version regression?** Listed versions on both indexes and tested each:

| Version | CPU wheel | CUDA cu124 wheel |
|---|---|---|
| 0.3.36 | No AVX-512 — safe | No AVX-512 — safe |
| 0.3.37 | not published | AVX-512 — crashes |
| 0.3.38 | AVX-512 — crashes | not published |

Screenshots: `F3-versions-list.png`, `F3-0336-cpu-no-avx512.png`,
`F3-0338-cpu-crash-confirmed.png`, `F3-0336-gpu-safe.png`

Prebuilt Windows wheels from 0.3.37 onward require AVX-512, which Intel removed
from recent consumer CPUs. `setup.ps1` always installed the latest version, so
every such machine was affected.

**Options considered.**
| Option | Pros | Cons | Decision |
|---|---|---|---|
| Build llama-cpp-python from source (VS 2022 + CUDA 13 already present) | Native sm_120 kernels, exact CPU flags | 10–30 min compile; needs MSVC + CUDA toolkit on every machine | Deferred — Stage 3 performance experiment |
| Unofficial community AVX2 wheel | Fast | Unknown builder — supply-chain risk in a security tool | Rejected |
| Switch to official `llama-server.exe` (auto CPU variant) | Official, robust | Architectural change, not a deployment fix | Rejected for Stage 1 |
| **Pin to 0.3.36** | One-line change, no compilers, works for GPU and CPU users | Older engine; no native Blackwell kernels (driver JIT) | **Chosen** |

**Fix.** `setup.ps1`: `$llamaSpec = "llama-cpp-python==0.3.36"` used in all
three install paths, with a comment explaining the regression.

**Verification.**
- Standalone test, Qwen3.5 4B Q4_K_M, full GPU offload: load 1.5 s; correct answer.
- First generation **1.8 tokens/s** (driver JIT-compiles kernels for compute
  capability 12.0, since the wheel ships ARCHS up to 900); second run
  **99.7 tokens/s** (JIT cache warm) — 55× faster. Screenshots:
  `F3-0336-first-answer.png`, `F3-0336-warm-99tps.png`
- `setup.ps1 -ReinstallEngine` → `[ok] Engine installed (GPU-accelerated)`,
  242 passed, Fortis answers in the app. Screenshot: `F3-pinned-setup-ok.png`

**Residual risk.** The pin must be revisited when a fixed upstream build is
published; native sm_120 build left as a measured Stage 3 option.

---

## F4 — Embeddings: `Torch not compiled with CUDA enabled` (open)

**Symptom.** Traceback on launch ending in
`AssertionError: Torch not compiled with CUDA enabled`, followed by
`Loading weights: 100%`.

**Diagnosis.** `core/embeddings.py` sees the NVIDIA GPU and tries
`device="cuda"`, but pip installed the CPU-only PyTorch build from PyPI. The
code catches the exception and falls back to CPU, so the app works; the GPU is
unused. Next: install a CUDA build of PyTorch and measure the speed-up.

---

## F5 — Stale Fortis instance during engine reinstall (mitigated)

**Symptom.** After `setup.ps1 -ReinstallEngine`, the app did not start:
`Port 8757 is already in use - another Fortis instance is likely running.`
The chat that followed went to the **old** process, which had already loaded
parts of the previous engine and then picked up the new engine files from
disk, crashing with `0xc000001d`. Screenshots: `F3-port-in-use.png`,
`F3-illegal-instruction-stale.png`

**Lesson / procedure.** Stop every Fortis process before reinstalling:
`Get-Process python | Where-Object { $_.Path -like "C:\Fortis\*" } | Stop-Process -Force`.
A clean restart was then used to separate this from the real AVX-512 fault (F3c).
Future work: make `-ReinstallEngine` refuse to run while port 8757 is in use.

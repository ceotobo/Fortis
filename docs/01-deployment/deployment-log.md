# Deployment Log — Stage 1

Each failure records: symptom → diagnosis → root cause → fix → verification.
Screenshots are in [`screenshots/`](screenshots/).

| # | Date | Failure | Status | Commit |
|---|---|---|---|---|
| F1 | 2026-12-15 | `setup.ps1` aborts at llama.cpp engine install | Fixed | `62e30a6` |
| F2 | 2026-12-15 | 10 self-tests fail on a fresh machine | Fixed | `62e30a6` |
| F3 | 2026-12-15 | llama.cpp CUDA wheel fails; engine falls back to CPU | Open | — |
| F4 | 2026-12-15 | Embeddings: `Torch not compiled with CUDA enabled` | Open (auto-falls back to CPU) | — |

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

## F3 — llama.cpp CUDA wheel fails on RTX 5080 (open)

**Symptom.** `CUDA wheel failed to install or import - cleaning up and trying
the CPU wheel...` → `[ok] Engine installed (CPU)`.

**Hypothesis (to verify).** `setup.ps1` installs from the `cu124` wheel index.
The RTX 5080 (Blackwell) is likely to need a newer CUDA build. Next: capture
the real pip/import error, then test a newer wheel.

---

## F4 — Embeddings: `Torch not compiled with CUDA enabled` (open)

**Symptom.** Traceback on launch ending in
`AssertionError: Torch not compiled with CUDA enabled`, followed by
`Loading weights: 100%`.

**Diagnosis.** `core/embeddings.py` sees the NVIDIA GPU and tries
`device="cuda"`, but pip installed the CPU-only PyTorch build from PyPI. The
code catches the exception and falls back to CPU, so the app works; the GPU is
unused. Next: install a CUDA build of PyTorch and measure the speed-up.

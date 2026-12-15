# AI-Use Log

Running notes for the AI Engineering Reflection appendix (max 500 words).
Log each significant use: what was asked, what AI produced, what was wrong or
unverified, and how it was checked.

| Date | Task | AI contribution | Issue / hallucination | How I validated |
|---|---|---|---|---|
| 2026-12-15 | Planning | Read the repo, proposed enhancement set mapped to Table 9 | Suggestions only; I chose the final set | Checked against brief Tables 8–10 |
| 2026-12-15 | F1 setup abort | Diagnosed PowerShell 5.1 stderr + `Stop` behaviour, proposed `Invoke-Native` fix | — | Re-ran `setup.ps1` on my machine; engine step passed |
| 2026-12-15 | F2 test failures | Found the leaked `active_model.json` and the order dependency; wrote the conftest fix | First pass only flagged `FORTIS_LLM_BACKEND`; the real cause was found on a second look | Reproduced from clean state: 10 fail → fix → 239 pass ×3; then 239 pass on Windows |
| 2026-12-15 | F3 GPU wheel | Predicted cu124 wheel may not support RTX 5080 | **Unverified prediction** — confirmed as a failure, root cause still to prove | Pending |

## Lessons so far
- AI predictions are hypotheses: record them as such until tested on my hardware.
- An AI fix that passes once can hide a bug that depends on leftover state; test from a clean state.

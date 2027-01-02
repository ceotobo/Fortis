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

| 2026-12-19 | Stage 2 harness | Designed dataset (31 items), metrics, runner, 29 tests | — | Unit tests; end-to-end run against a stub server |
| 2026-12-19 | Baseline scoring | Metrics v1 scored the baseline | **3 wrong verdicts** (fw-02, fw-07 false passes; pol-10 wrong section accepted) and false citation accusations | I sent the raw results; every answer read by hand; fixed + 8 regression tests |
| 2026-12-19 | Dataset design | Wrote only narrow policy questions | Harness would have reported the worst failure (S2-F08) as solved | Compared baseline with FT-13; broad questions planned for v1.1 |
| 2026-12-19 | Metric fix | Changed false-absence rule | My own change broke it (topic word matched as "fact") | Existing unit test caught it; reverted |

| 2026-12-19 | Dataset v1.1 | Added broad gap-review questions + metric | First metric: 5 false flags, 5 missed claims, "Version 3.2" read as a section | Sent the raw results; I read all 13 flagged sentences; 3 rounds of fixes, 11 regression tests; final verdicts match manual reading |

| 2026-12-19 | E1 design + build | Found the root cause in code (IDs and titles not indexed, titles dropped from context); wrote lookup + 21 tests | None found in the code; the first 3-run comparison suggested a recall regression | Ran doc-01 10× per mode: recall identical (0.925), so the dip was noise |


| 2026-12-20 | E3 build | Proposed rule-based /triage, wrote 50-message dataset, 32 tests | My own dataset used real local place names and possibly real phone numbers in a public repo; `refang` did not undo my own `defang`; blind test found a sender-name-as-link bug | Replaced with Ofcom drama numbers; unit test caught refang; bug fixed with a regression test, blind score recorded first |

| 2026-12-20 | E3 LLM baseline | Wrote the baseline mode; told the user 77% of answers repeated the scam link **live/clickable** | **Wrong**: all 23 were in code spans, which the UI does not linkify | Read all 50 answers and checked the UI's markdown-it settings; metric renamed and split |

| 2026-12-25 | E3 bias check | Suspected my own baseline question biased the model, and added a neutral-wording run | Hypothesis **wrong**: neutral wording raised false positives 55% → 75%; the scorer also counted off-topic refusals as correct | Read all 50 answers; two identical runs showed the change was the wording, not chance; refusals reported separately |

| 2026-12-25 | S2-F13 fix | Found the root cause; rejected saving command replies to history (would worsen S2-F11); fixed reload logic; behaviour check in jsdom + regression test | Also wrote a "commands without an engagement" change that could never run (input box is disabled until an engagement exists) | Reading the surrounding code; removed it to keep the fix focused |

| 2026-12-27 | S2-F11 fix | Moved the budget to the engine (real tokenizer) instead of tuning the 16-message window; graceful errors; 10 tests | My first version crashed 6 existing engine tests (their stand-in model had no `n_ctx`/`tokenize`) and wrongly rejected a deliberate `max_tokens=0` | Ran the full suite, not just my new tests; added a fallback and kept the caller's own limit |

| 2026-12-28 | S2-F14/F15 | Traced two Model-window problems the user spotted to a role-name mismatch and an all()/any() slip; ruled out the 8B suggestion as by design | My code comment contained a quoted role name, which made my own new UI test fail | Reworded the comment instead of weakening the test; confirmed the new tests fail on the old code |

| 2026-12-29 | S2-F06 + S2-F16 | Tested how each format handles escaped breaks, paths and markup before choosing a fix; found the PDF silently dropping evidence in `<...>` | The obvious fix (replace every `\\n`) would have corrupted Windows paths in evidence | Rule: unescape only when every backslash is a line-break escape; 18 tests on real DOCX/PPTX/PDF files |

| 2026-12-30 | S2-F17 | Traced the report failure to the prompt and schema allowing 3 frameworks while the mapping context offers 12; widened, normalised, and made unknown mappings non-fatal | My alias list missed the official spelling "MITRE ATT&CK" (the `&` is stripped, leaving "MITREATTCK") | Caught by checking real spellings before writing the tests; alias added and tested |

| 2026-12-31 | S2-F07 | Chose "analyse once, render many" with a content fingerprint over forcing determinism; cache deleted with the engagement; 9 tests with a deliberately non-deterministic fake | While checking the tests against the old code, my clean-up deleted the two new files (git stash does not keep untracked files) | Restored from a backup made beforehand; reran the full suite before packaging |

| 2026-12-31 | CI | Wrote the GitHub Actions workflow (Windows + Linux, CPU-only PyTorch) and quality gates on the frozen smishing split; checked the gate fails on a simulated regression | Could not reproduce the CI install here (sandbox blocks download.pytorch.org) | Said so instead of claiming it works; the first GitHub run is the real check |

| 2027-01-01 | E2 build | Measured the real policy (3,500 tokens) before designing; whole-document mode with an honest fallback; 23 tests on the real file | (1) First version would have warned "excerpts only" on engagements with no uploads; (2) detection missed pol-gap-03 and the "does this policy require" questions; (3) chunk labels defeated overlap removal (16.7 KB instead of 14 KB) | (1) caught reading my own code; (2) widened, recorded as tuned on the dataset, tested on unseen phrasings; (3) caught by a test, fixed |

| 2027-01-02 | E2 evaluation | Compared off/on, then read every flagged answer against the policy (both runs, so the check could not favour E2); traced worse citations to my own cut of framework references | My v1 design choice (2 framework refs instead of 4) caused outdated control IDs; the automatic gap metric miscounted 4 of 11 flagged answers | v2 keeps 4 refs and asks for a prioritised list; hand-checked figures reported next to automatic ones |

## Lessons so far
- AI predictions are hypotheses: record them as such until tested on my hardware.
- An AI fix that passes once can hide a bug that depends on leftover state; test from a clean state.
- AI jumped to the most thorough fix; my question about other versions found a simpler one. Challenge the first recommendation.
- Always print the version or state being tested: an assumption about what got installed was wrong once.
- Isolate experiments (throwaway venvs) so the working setup is never at risk.
- An automated metric is a claim too: read the answers behind the numbers before trusting them.
- Test what failed in practice: a dataset that only asks easy versions of a question hides the real failure.
- A summary number can be right by coincidence: the corrected mean equalled the first one while the underlying verdicts changed.
- Three runs are not enough to call a regression: ten runs showed the "drop" was sampling noise.
- Keep a test split the rules never see, and record its first score before fixing anything: a perfect dev score said nothing.
- Check data written for a public repo for personal details, even when it is "made up".
- Check how the output is actually displayed before claiming a UI risk: "repeats the link" and "the link is clickable" are different claims.
- Test your own suspicions too: the bias I expected went the other way, and a refusal scored as a "correct" answer hid how weak the baseline really was.
- Run the whole test suite after every change: my own new tests all passed while 6 existing ones broke.
- Using the app finds bugs that the tests miss: the existing tier tests only covered a file name where all() and any() happen to agree.
- Probe the edges before fixing: testing a Windows path and a config line in angle brackets exposed a worse, silent bug next to the visible one.
- One strict field should not sink a whole output: validate the parts that matter, and degrade the rest gracefully.
- Test against the real data, not assumptions: the chunk labels only showed up when the test used the real policy file.
- Check both sides by hand: correcting only the errors that flatter your enhancement would bias the result.

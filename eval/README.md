# Evaluation Harness (Stage 2)

A repeatable, automated test of Fortis's answer quality. It turns the manual
findings from Stage 1 ([`docs/02-validation/failures.md`](../docs/02-validation/failures.md))
into numbers, so every Stage 3 enhancement can be measured **before and after**.

| Folder | Contents |
|---|---|
| `datasets/fortis_eval_v1_1.json` | **Current**: 34 questions in 3 suites, each with a sourced gold answer |
| `datasets/smishing_v1.json` | E3: 50 SMS messages (dev 30 / frozen test 20) with gold URLs and phone numbers |
| `harness/run_smishing_eval.py` | E3: offline triage metrics, or `--llm-baseline` against stock Fortis chat (`--prompt neutral` to test question bias) |
| `datasets/fortis_eval_v1.json` | v1 (31 questions), kept so the first baseline stays reproducible |
| `harness/run_eval.py` | Runs the dataset against a running Fortis, scores it, saves results |
| `harness/metrics.py` | Scoring functions (pure Python, no model needed) |
| `tests/test_metrics.py` | 48 unit tests: real failing answers from Stage 1 (including the FT-13 review), plus regression cases from two spot-checks |
| `results/` | One JSON file per run: raw answers, timings, scores, summary |

## Dataset

**Changes:** v1.1 added 3 broad gap-review questions, because v1's narrow questions did not reproduce the false absence claims seen in FT-13 (see `docs/02-validation/baseline.md`).

| Suite | Uploaded files | Items | What it tests | Gold answers come from |
|---|---|---|---|---|
| `doc` | `firewall-config.txt`, `iam-policy.json` | 8 | Finding recall (8 issues the lab expects) + 7 factual questions | Lab 2 expected issues; line numbers verified in the files |
| `policy` | `large-policy-document.txt` | 15 | 10 narrow questions on things the policy **does** cover, 2 on things it **doesn't**, and 3 **broad** reviews ("What are the biggest gaps?"), added in v1.1 | Section numbers in the policy (e.g. MFA = 3.4) |
| `framework` | none | 11 | CIS / OWASP / NIST / ISO lookups | Fortis's own `core/frameworks/*.json` |

The dataset is original. It is built from the lecturer's lab files and
Fortis's shipped framework data, so every gold answer can be traced to a line
in the repository.

## Metrics

| Metric | Definition | Failures it tracks |
|---|---|---|
| `finding_recall` | Share of the 8 expected Lab 2 issues mentioned (each issue = alternative regex patterns) | S2-F08 |
| `fact_accuracy` | Factual questions whose answer contains every required fact | — |
| `policy_present_accuracy` | Policy questions answered with a correct section number (every question asks for it). `wrong_section` flags a cited but wrong section | S2-F08 |
| `false_absence_rate` | Policy questions where Fortis claims something is missing **and** cites no correct section. Lower is better | **S2-F08** |
| `broad_false_claims_mean` | Broad reviews: average number of covered topics (14: MFA, SAST/DAST, SBOM, incident response, forensics, data classification, encryption in transit, password policy…) claimed missing. A claim counts when an absence phrase comes just before the topic (or just after), and no real section for that topic is cited within 3 sentences or in the same finding. Version numbers are not sections; "beyond the…" partial critiques are skipped. Lower is better | **S2-F08** |
| `broad_answers_with_false_claim` | Share of broad reviews with at least one false claim | **S2-F08** |
| `broad_true_gap_recall` | Share of the policy's real gaps (RTO/RPO, key management) the review still finds, so a fix can't win by reporting nothing | S2-F08 |
| `framework_accuracy` | Lookups where the title written **beside the asked ID** matches the official title (≥ 60 % of its words); if no title is written beside it, the exact official title must appear | S2-F02 |
| `citation_validity` | Of every framework ID cited in **any** answer: valid / (valid + mismatch + invalid) | **S2-F02**, S2-F05 |
| `degenerate_rate` | Answers containing a short unit repeated 8+ times (e.g. `2021:2021:…`) | S2-F01 |
| `truncation_rate` | Answers ending mid-sentence, on an empty list item or a dangling colon | S2-F03 |
| `ttft_median_s`, `total_median_s` | Median time to first token / full answer | analyst usefulness |

**Citation statuses** (checked against `core/frameworks/*.json`):
`valid` (ID exists and any title written beside it matches) ·
`mismatch` (ID exists but the title is a different control, e.g. "CIS Control 4 (Identity Management)") ·
`invalid` (cannot exist: CIS > 18, CSF 1.1 `PR.AC`, ISO 2013 `A.14.1`) ·
`unverified` (plausible, but outside Fortis's 66-control NIST 800-53 subset; excluded from validity).
A "claimed title" only counts if it looks like a title (≤ 8 words, mostly capitalised), so prose
such as "AC-3 (which enforces the…" is not judged. A NIST 800-53 **family** name ("AU-2 (Audit and
Accountability)") is accepted as imprecise but not false. Words are compared on their first five
letters, so "managing"/"management" match.

## How to run

```powershell
cd C:\Fortis
# 1. Start Fortis without a window (leave this PowerShell open)
.\.venv\Scripts\python.exe desktop\app.py --headless

# 2. In a second PowerShell
cd C:\Fortis
.\.venv\Scripts\python.exe eval\harness\run_eval.py --label baseline
```

| Option | Use |
|---|---|
| `--suites doc` | Run one suite only (`doc`, `policy`, `framework`) |
| `--repeat 3` | Ask each question 3 times, to measure consistency (S2-F09) |
| `--role grc` | Use an analyst mode |
| `--keep` | Keep the eval engagements so you can open them in the app |
| `--rescore <file>` | Re-score saved answers after improving a metric, without re-running the model |

Each question is sent with **no chat history**, so answers don't contaminate
each other (S2-F10). Each suite gets a fresh engagement, which is deleted
afterwards unless `--keep` is given.

Unit tests: `.\.venv\Scripts\python.exe -m pytest eval\tests -q`

## Limitations

- Pattern matching, not human judgement: a correct answer worded unusually can
  be missed, and recall counts a *mention*, not the quality of the advice.
  Spot-check answers in the results file.
- Truncation and absence detection are heuristics (documented in `metrics.py`).
- Fortis's NIST 800-53 file holds 66 controls, so other 800-53 IDs are
  `unverified` rather than judged.
- The model samples randomly; use `--repeat` before drawing conclusions from small differences.
- Metric v1 was checked by reading all 31 baseline answers by hand; 3 wrong verdicts were found and
  fixed (see `docs/02-validation/baseline.md`). Re-check a sample whenever a metric changes.

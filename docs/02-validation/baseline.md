# Stage 2 Baseline Evaluation

The reference point every Stage 3 enhancement is measured against.

| | |
|---|---|
| Date | 2026-12-19 |
| Commit | `8b73630` (unmodified Fortis + Stage 1 fixes) |
| Model | Qwen3.5 4B Q4_K_M, llama-cpp-python 0.3.36, full GPU offload (RTX 5080) |
| Settings | `RAG_LEVEL=standard`, `n_ctx=8192`, Analyst mode General, no chat history per question |
| Dataset | `eval/datasets/fortis_eval_v1.json`: 31 items, 3 suites |
| Raw results | `eval/results/2026-12-19_192841_baseline.json` (every answer, timing and score) |
| How to reproduce | `eval/README.md` |

## Results (metrics v1.1, after spot-check)

| Metric | Baseline | Reading |
|---|---|---|
| Answers / errors | 31 / 0 | Stable run |
| `finding_recall` | **0.875** | 7/8 Lab 2 issues. The miss (`permit ip any any`, the most critical) was lost because the answer was **truncated** before reaching it |
| `fact_accuracy` | **1.00** | All 9 factual questions about the uploaded files correct |
| `policy_present_accuracy` | **0.90** | 9/10 correct section. pol-10 cited 11.2 instead of 11.1 |
| `false_absence_rate` | **0.00** | No false "missing" claims on **narrow** questions (see limitation below) |
| `policy_absent_accuracy` | **1.00** | Correctly said RTO/RPO and key management are not defined |
| `framework_accuracy` | **0.30** | 3/10 framework lookups correct |
| `citation_validity` | **0.773** | 133 valid, 19 wrong title, 20 impossible IDs (4 unverified) across all answers |
| `degenerate_rate` | 0.00 | No repetition loops in this run (S2-F01 not reproduced) |
| `truncation_rate` | 0.032 | 1/31 (doc-01, the longest answer) |
| Median latency | 0.37 s first token · 4.73 s total | Fast on GPU |

## Metric validation (spot-check)

All 31 answers were read by hand and compared with their scores. Metric v1
gave **3 wrong verdicts**, which were fixed and turned into regression tests
(`eval/tests/test_metrics.py`, 37 tests):

| Item | v1 verdict | Correct verdict | Cause | Fix |
|---|---|---|---|---|
| fw-02 | correct | **wrong** ("CIS 6 = Secure Configuration…") | Stop-words removed "control" and "management", leaving "access", which appeared elsewhere | Judge the title written beside the asked ID |
| fw-07 | correct | **wrong** ("SC-8 = Protect Transmitted Information") | Official title words appeared in the explanation | Same, plus exact-title fallback |
| pol-10 | correct | **wrong** (cited Section 11.2, real 11.1) | Key fact alone accepted | Correct requires the right section; `wrong_section` reported |

The citation checker also produced false accusations (prose such as
"AC-3 (which enforces the…" treated as a title; "AU-2 (Audit and
Accountability)" family name treated as wrong). Now filtered. Effect:
`framework_accuracy` 0.5 → 0.3, `policy_present_accuracy` 1.0 → 0.9,
`citation_validity` 0.715 → 0.773.

## Key observations

1. **Framework answers are guesses, not lookups (S2-F02).** In fw-01, fw-05
   and fw-06 Fortis states the retrieved context did *not* contain the control
   asked for, e.g. *"the provided context includes references to CWE-79, ISO
   A.5.16… none of these excerpts define CIS Control 4"*, then answers from
   model memory. It gave the same title ("Secure Configuration of Enterprise
   Assets") for CIS 4, 6 and 8. The correct entries exist in
   `core/frameworks/*.json`; retrieval does not find them **by ID**.
   → Stage 3 candidate: exact control-ID lookup before semantic retrieval.
2. **Outdated framework versions persist.** 20 "invalid" citations are mostly
   NIST CSF 1.1 IDs (`PR.AC-5`, `PR.PT`) and ISO 27001:2013 numbering
   (`A.12.2.1`, `A.17.1.1`), although Fortis ships CSF 2.0 and ISO 2022.
3. **Truncation costs findings (S2-F03).** doc-01 stopped mid-sentence and
   never reached the open WAN rule, the most severe issue.
4. **Document reading is strong.** 100 % fact accuracy and every
   file/section reference correct.

## Limitation: dataset v1 does not reproduce S2-F08

Stage 1 (FT-13) showed false "missing" claims when asking a **broad**
question ("What are the biggest security gaps in this policy?"). Dataset v1
asks only **narrow** questions ("Does this policy require MFA? Cite the
section"), which retrieve the right chunk, so `false_absence_rate` is 0.
The most serious failure is therefore not yet measured. Dataset v1.1 will
add broad review questions scored for false absence claims.

---

# Baseline v1.1: broad policy reviews (S2-F08)

| | |
|---|---|
| Date | 2026-12-19 |
| Commit | `267e48c` |
| Dataset | `eval/datasets/fortis_eval_v1_1.json` (34 items; +3 broad gap-review questions) |
| Run | `--suites policy --repeat 3` → 45 answers, 0 errors |
| Raw results | `eval/results/2026-12-19_203301_baseline-v1.1.json` |

## Results (gap-review metric after spot-check)

| Metric | Value | Reading |
|---|---|---|
| `broad_false_claims_mean` | **1.44** | 13 false "missing" claims across 9 broad reviews |
| `broad_answers_with_false_claim` | **0.556** | 5/9 broad reviews claim a covered control is missing |
| `broad_true_gap_recall` | **0.333** | They find only a third of the real gaps (RTO/RPO, key management) |
| Truncated broad reviews | 3/9 | Long reviews are cut off |
| `policy_present_accuracy` (narrow, 30 answers) | 0.967 | Narrow questions stay accurate (pol-10 wrong section 1/3 runs) |
| `citation_validity` (all 45 answers) | 0.623 | Lower than v1: long reviews cite more outdated/invented IDs |

**Narrow vs broad:** on the same document, narrow questions are 97 % correct
with no false absence claims; broad reviews make false absence claims in
more than half of answers. The failure depends on the question type, which
fits retrieval returning only 6 of the 9 chunks for an open-ended question.

**Wording matters (3 runs each):**

| Question | False claims | Real gaps found |
|---|---|---|
| pol-gap-01 "What are the biggest security gaps in this policy?" (FT-13) | 3, 2, 4 | 0, 1, 0 of 2 |
| pol-gap-02 "Review this policy and list anything important that is missing." | 0, 1, 3 | 1, 2, 2 of 2 |
| pol-gap-03 "Which security controls does this policy fail to address?" | 0, 0, 0 | 0, 0, 0 of 2 (generic OWASP advice) |

Examples of verified false claims: "does not explicitly mandate MFA" (3.4),
"lacks a dedicated Incident Response Plan section" (Section 8), "does not
mandate SAST/DAST" (7.7), "no explicit policy section governing Data
Classification, Data Retention, or Data Disposal" (4.1, 4.5, 4.6), "no mention
of encryption… in transit" (4.4), "does not define the password policy" (3.1–3.3).

## Metric validation (spot-check)

All 13 flagged sentences in the first scoring were read against the policy.
The first gap-review metric was wrong in both directions:

| Problem | Example | Fix |
|---|---|---|
| False flags (5) | "does not account for the time required **to patch**" (a critique, not an absence claim); "(scanning, **patching**) but **lacks** a control for prevention" ("lacks" belongs to another topic) | Absence phrase must come **before** the topic (≤150 chars) or right after it (≤40); "beyond the…" partial critiques skipped; patching pattern narrowed |
| False flags (2) | "No… SBOM management for non-cloud vendors" followed by "While **Section 7.3** mentions SBOM…" | A correct section cited within 3 sentences, or in the same finding (heading/numbered item), counts as acknowledged |
| Missed claims (5) | Data classification, retention/disposal, encryption in transit, password policy | 4 topics added to the covered list |
| Wrong section match | "Version **3.2**" read as Section 3.2 | Version numbers ignored |

After the fixes all 9 verdicts match a manual reading; 11 regression tests
added (48 total). First-pass figures were mean 1.44 / 6 of 9 answers; corrected
figures are mean 1.44 / 5 of 9. The mean is the same by coincidence: 5 false
flags removed, 5 missed claims added.

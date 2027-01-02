# E2 — Whole-document review for coverage and gap questions

**Table 9 requirement:** Engineering enhancement (retrieval)
**Status:** Done: built (1 Jan), evaluated, revised and re-evaluated (2 Jan)
**Fixes:** S2-F08 (false "missing" claims in broad policy reviews)

## Problem
Retrieval sends the model the 6 most relevant chunks (`TOP_K_USER_DOC=6`).
That suits a narrow question, but not a question about coverage or gaps:
`large-policy-document.txt` has 9 chunks, so a third of the policy is never
seen, and the model reports topics in those sections as missing.

- FT-13: "the policy lacks MFA, SAST/DAST, an SBOM, an IR plan and forensics",
  all present (sections 3.4, 7.1, 7.3, 8.2–8.5).
- Baseline v1.1 (`docs/02-validation/baseline.md`): **56%** of broad-review
  answers contained at least one false "missing" claim; true-gap recall 0.33.

A false "missing" claim is the most damaging error for a GRC adviser: it sends
a client to fix a control they already have, and undermines trust in every
other finding.

## Alternatives considered
| Option | Pros | Cons | Decision |
|---|---|---|---|
| Raise `TOP_K_USER_DOC` for everyone | One-line change | Every narrow question gets more noise and a longer prompt; still fails for longer documents | Rejected |
| Map-reduce over chunks (as `/report` does) | Scales to any length | Several model calls per question: slower, and each pass can still miss cross-section links | Rejected for chat; already used for reports |
| Prompt only ("don't claim things are missing") | Cheap | The model still cannot see the sections it needs | Used as the fallback only |
| **Send the whole document when the question needs it and it fits** | The model sees every section; narrow questions unchanged | Longer prompt for those questions; needs a fallback for long documents | **Chosen** |

## Implementation
- `core/whole_doc.py`:
  - `needs_whole_document()` recognises coverage, gap and absence questions
    (including yes/no "does the policy require/define X?", where the answer may
    be "no") and whole-document reviews or summaries. Narrow lookups ("what
    SSH version…", "how often must backups be tested…") keep normal retrieval.
  - `full_documents()` rebuilds each uploaded document from its chunks, in
    order, removing the ingestion labels and the chunk overlap: the rebuilt
    policy is 14,004 characters against 14,011 in the original.
  - If everything fits `FORTIS_WHOLE_DOC_BUDGET_TOKENS` (4,500), the whole
    documents are sent with the instruction to check every section before
    calling a topic missing, and to cite the section when it is covered.
  - If not, normal retrieval is used, but the model is told it has excerpts
    only and must say "not found in the excerpts reviewed", never "missing".
- `core/rag.py`: `build_context()` returns the context and its mode; detection
  uses the user's own words, not the condensed retrieval query.
- v1 cut framework references to 2 in whole-document mode; v2 keeps all 4 (see Evaluation).
- `FORTIS_WHOLE_DOC_REVIEW=0` switches E2 off, for a same-commit comparison.
- The policy prompt is 4,254 tokens, well within 8,192 with 2,048 reserved
  for the answer (and S2-F11's token budget still applies).

## Tests (`desktop/tests/test_whole_doc.py`, 23)
- Detection on phrasings **not** in the evaluation dataset, and narrow
  lookups that must keep retrieval.
- End to end with the real policy file: a gap question gets every numbered
  section, without duplicated overlap; a narrow question keeps retrieval; too
  long a document falls back to excerpts with the warning; the switch restores
  the old behaviour; an engagement with no uploads gets no warning; the
  prompt fits the context window.

**Honesty note:** the detection patterns were widened after checking them
against the fortis_eval v1.1 questions (pol-gap-03 "fail to address" and the
"does this policy require…" questions were first missed). The tests above
include eight phrasings that are not in the dataset to check it generalises.

## Evaluation (2 Jan)
Policy suite (15 questions, including the 3 broad gap reviews) × 3 runs,
commit 81cbc2d, Qwen3.5 4B Q4_K_M, the same server restarted with
`FORTIS_WHOLE_DOC_REVIEW=0` then `=1`. Results:
`eval/results/2027-01-02_113900_e2-off.json`, `…_115021_e2-on.json`.

| Metric | E2 off | E2 on (v1) |
|---|---|---|
| Broad reviews with a false "missing" claim (automatic) | 7/9 (78%) | 4/9 (44%) |
| **Broad reviews with a false "missing" claim (checked by hand)** | **6/9 (67%)** | **1/9 (11%)** |
| **False "missing" claims in total (checked by hand)** | **12** | **1** |
| True-gap recall (RTO/RPO, key management) | 0.278 | 0.333 |
| Narrow policy questions correct / false-absence rate | 1.0 / 0 | 1.0 / 0 |
| Citation validity | 0.742 | 0.638 |
| Truncated answers | 1/45 | 5/45 |
| Median total time | 3.59 s | 3.55 s |

**Checked by hand.** Every flagged claim was read against the policy:
- *E2 off:* 6 of 7 flagged answers were real and serious: "no MFA mandate"
  (3.4 requires MFA), "no Incident Response Plan" (section 8), "no backup
  testing" (4.7), "no data classification" (4.1), "silent on encryption in
  transit" (4.4), "no SAST/DAST" (7.1). One (pol-gap-03 #0) acknowledged
  section 8 and criticised something else: a scoring error.
- *E2 on:* only 1 of 4 was real ("missing SBOM requirements"; 7.3 requires
  one). The other three were fair critiques the metric mistook for absence
  claims: "no training for third parties" (section 12 covers employees only),
  "physical security of devices in transit" (not network encryption), and
  "training exists (section 12) but no effectiveness review".
- So the automatic metric **understated** E2's effect, and it penalises
  legitimate partial critiques. That is a limitation of the gap metric.

**Side effects found, and fixed (E2 v2).** Both were concentrated in the gap
reviews; narrow questions were unchanged.
- *Citations:* invalid citations in gap reviews rose from 19 to 44, almost
  all outdated control IDs from the model's memory (NIST CSF 1.1 `PR.AC-5`,
  `PR.PT-5`; ISO 27001:2013 `A.13.1.1`). The policy itself cites only ISO
  27001:2022. Cause: v1 cut framework references from 4 to 2 to make room.
  **v2 keeps all 4** (prompt 4,452 tokens, still within budget).
- *Truncation:* gap answers grew from about 7,000 to 8,600 characters and hit
  the 2,048-token answer limit. **v2 asks for a prioritised list** (each gap
  once, most important first, at most 8), which also suits a GRC client.
- v2 only changes whole-document mode, so the E2-off run remains the baseline.

### E2 v2 result (`eval/results/2027-01-02_121424_e2-on-v2.json`, commit 8d63c0d)

| Metric (policy suite × 3) | E2 off | E2 on (v1) | **E2 on (v2)** |
|---|---|---|---|
| Broad reviews with a false claim (automatic) | 7/9 (78%) | 4/9 (44%) | 3/9 (33%) |
| **Broad reviews with a false claim (hand-checked)** | **6/9 (67%)** | **1/9 (11%)** | **0/9 (0%)** |
| **False "missing" claims (hand-checked)** | **12** | **1** | **0** |
| True-gap recall (gold list) | 0.278 | 0.333 | 0.333 |
| Narrow questions correct / false-absence rate | 1.0 / 0 | 1.0 / 0 | 1.0 / 0 |
| Citation validity | 0.742 | 0.638 | **0.787** |
| Invalid citations (whole suite) | 28 | 51 | 35 |
| Truncated answers | 1/45 | 5/45 | **0/45** |
| Median total time | 3.59 s | 3.55 s | 4.03 s |

**Hand check of v2.** All three automatic flags describe things the policy
really lacks: awareness training for contractors and third parties (section 12
covers employees only), a risk assessment / risk management process (no such
section), and third-party risk management (only 2.9 on vendor access). None is
a false absence claim.

**What this shows about the metric and dataset.** Those last two are genuine
gaps that are not in the dataset's gold list (only RTO/RPO and key
management), so true-gap recall **understates** what the model finds; the gold
list should be extended. The gap metric also cannot tell a false absence claim
from a fair partial critique, so it overcounts false claims. Both are reported
in Critical Evaluation.

**Cost.** About 0.45 s more per answer (longer prompt). Citation errors remain
(for example "CIS Control 13" for third parties, which is Control 15); those
are counted in citation validity, which v2 improved over the baseline.

## Trade-offs and limitations
- Longer prompts for whole-document questions (about 4,300 vs 2,500 tokens),
  so slightly slower answers.
- Documents over the budget (about 18 KB of text) fall back to excerpts; the
  answer is then honest ("not found in the excerpts") but less complete.
- Detection is pattern-based: an unusual phrasing of a gap question may still
  get normal retrieval.

# E2 — Whole-document review for coverage and gap questions

**Table 9 requirement:** Engineering enhancement (retrieval)
**Status:** Built (1 Jan); evaluation on 2 Jan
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
- Framework references are cut to 2 in whole-document mode to leave room.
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

## Evaluation
To do (2 Jan): policy suite, E2 off vs on at the same commit, repeated runs;
broad-review false claims, true-gap recall, narrow accuracy, latency.

## Trade-offs and limitations
- Longer prompts for whole-document questions (about 4,300 vs 2,500 tokens),
  so slightly slower answers.
- Documents over the budget (about 18 KB of text) fall back to excerpts; the
  answer is then honest ("not found in the excerpts") but less complete.
- Detection is pattern-based: an unusual phrasing of a gap question may still
  get normal retrieval.

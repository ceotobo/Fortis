# E1 — Exact control-ID grounding

**Category (brief Table 8):** RAG Improvements (metadata filtering, context optimisation)
**Table 9 contribution:** measured with the Stage 2 harness (engineering) and the citation-validity metric
**Status:** Done — evaluated 2026-12-19 (commit `5cc925c`)
**Code:** `core/control_lookup.py` (new), `core/rag.py`, `core/config.py` · Tests: `desktop/tests/test_control_lookup.py` (21)
**Switch:** `FORTIS_EXACT_CONTROL_LOOKUP=0` reproduces the baseline on the same code

## Problem (evidence from Stage 2)
- `framework_accuracy` **0.30**: 3/10 lookups like "What is CIS Control 8?" correct.
- `citation_validity` **0.62–0.77**: about a quarter of cited control IDs wrong or impossible.
- Fortis said so itself (fw-01): *"the provided context includes references to CWE-79, ISO 27001 A.5.16… none of these excerpts define CIS Control 4"*, then answered from memory. It gave the same title for CIS 4, 6 and 8.

## Root cause (found by reading the code)
1. **IDs and titles are not searchable.** `seed_framework_chunks` stores only the description (`"Collect, alert on, review, and retain audit logs…"`). "CIS", "8" and "Audit Log Management" are not in the indexed text, so neither embeddings nor BM25 can match "CIS Control 8".
2. **Titles are dropped from the context.** Retrieved controls were shown as `[CIS_CONTROLS CIS-8] Collect…`, without the title, so the model supplied titles from memory.
3. The system prompt asks the model to use framework details "from your knowledge".

## Options considered
| Option | Pros | Cons | Decision |
|---|---|---|---|
| Re-embed framework entries with ID + title in the text | Fixes semantic search too | Changes the stored index; existing installs only re-seed with a forced rebuild; still probabilistic for exact IDs | Not chosen (possible future work) |
| LLM query rewriting to expand IDs | Flexible | Extra model call per question (latency); the model may "expand" to the wrong control, the very failure being fixed | Rejected |
| Stricter prompt only ("don't invent IDs") | Trivial | The baseline GRC prompt already says "Never invent control IDs" and was ignored (FT-13) | Rejected alone |
| **Deterministic ID detection + direct lookup from `core/frameworks/*.json`, titles in context** | Exact, no extra model call, explainable, unit-testable, switchable | Only helps when an ID appears in the question or retrieved hits; patterns need upkeep per framework | **Chosen** |

## Implementation
- `find_control_ids()` — patterns for CIS (`CIS Control 8`, `CIS-8`), OWASP (`A04`, `A04:2025`, only when "OWASP" is mentioned or `:2025` given), NIST CSF (`GV.SC`), NIST 800-53 (`SC-8`), ISO 27001:2022 (`A.8.24`), ATT&CK (`T1078`, `TA0001`), CWE (`CWE-79`), PCI DSS (`Requirement 8`). Only IDs present in Fortis's corpus are returned. Guards against version numbers ("CIS Controls v8.1", "8.1", "Version 3.2") and 2013 ISO numbering.
- `build_context_block()` puts up to 6 named controls first under *"Controls named in the question (exact match from Fortis framework data)"*, removes duplicates from the retrieved list, and adds titles to **every** framework line.
- One instruction added to the question: *"When a control appears in the framework references above, use its ID and title exactly as written there."*

## Evaluation

**Method.** Same commit (`5cc925c`), same model and settings; only
`FORTIS_EXACT_CONTROL_LOOKUP` changed (server restarted between runs).
Dataset v1.1, `doc` + `framework` suites, each question asked 3 times
(57 answers per mode). A suspected side effect was then re-tested with
doc-01 asked 10 times per mode.

**Results: doc + framework suites, 57 answers each**
(`eval/results/2026-12-19_205909_e1-off.json`, `2026-12-19_210639_e1-on.json`)

| Metric | E1 off | **E1 on** | Change |
|---|---|---|---|
| `framework_accuracy` | 0.267 (8/30) | **1.000 (30/30)** | +73 pts |
| `citation_validity` | 0.824 | **0.903** | +8 pts |
| Wrong-title citations (mismatch) | 45 | **18** | −60 % |
| Impossible IDs (invalid) | 23 | **9** | −61 % |
| `fact_accuracy` | 0.958 | 0.958 | = |
| `truncation_rate` | 0.07 | 0.00 | |
| Median answer time | 4.6 s | 3.6 s | |

**Side-effect check: doc-01, 10 answers each**
(`2026-12-19_211525_doc01-off.json`, `2026-12-19_212151_doc01-on.json`).
The 3-run comparison showed recall 0.958 → 0.917 (two answers omitted the MFA
deny statement). Re-tested with 10 runs to separate noise from regression:

| Metric | E1 off | E1 on |
|---|---|---|
| `finding_recall` | 0.925 | **0.925**: no regression; the 3-run dip was sampling noise |
| `citation_validity` | 0.622 | 0.669 (no IDs in the question: gain comes from titles on retrieved controls) |
| Impossible IDs | 28 | 13 |
| Truncated | 7/10 | 2/10 (observed; cause not established) |

**Spot-check.** Answers behind the verdicts were read, not only the scores.
E1 on: every lookup states the correct title up front, e.g. *"CIS Control 6… is
titled: CIS-6 — Access Control Management"*, *"SC-8 is titled: Transmission
Confidentiality and Integrity"*. E1 off: CIS 4, 6, 8 and 17 were all called
"Secure Configuration of Enterprise Assets"; OWASP A04 was called "Insecure
Design" (it is Cryptographic Failures).

**Not fixed.** fw-11 ("list the core functions of NIST CSF 2.0") still failed
once per mode: E1 on listed five functions without **Govern** (the CSF 1.1
list); E1 off omitted Identify. The question names no control ID, so E1 does
not apply: the model still falls back on outdated memory for framework
structure.

## Operational value
A GRC analyst mapping findings to controls, or an auditor checking a client's
claimed control coverage, now gets the right title for any control they name,
from data that is version-controlled and reviewable, instead of a confident
guess. In baseline testing 7/10 such lookups were wrong.

## Trade-offs and limitations
- Helps only when the ID is named. Answers that pick their own controls (e.g. broad policy reviews) benefit only from titles on retrieved hits.
- Pattern-based detection: unusual phrasings ("the eighth CIS control") are missed.
- Fortis's corpus is partial for some frameworks (66 NIST 800-53 controls); IDs outside it are not looked up.
- Security implication: the corpus becomes the source of truth, so a wrong entry in `core/frameworks/*.json` would now be repeated confidently. The files are version-controlled and their entries were checked against official titles in Stage 2.

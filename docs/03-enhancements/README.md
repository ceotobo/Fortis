# Stage 3 — Enhancements

One decision record per enhancement (copy `_template.md`). Each maps to a
row of the brief's Table 9.

| # | Enhancement | Table 9 requirement | Code location | Record | Status |
|---|---|---|---|---|---|
| — | Evaluation harness (Stage 2) | Engineering | `eval/` | `eval/README.md`, `docs/02-validation/baseline.md` | Done |
| — | Original dataset (34 items) | Original dataset | `eval/datasets/` | `eval/README.md` | Done |
| — | Citation validity, false-absence rate, truncation | Additional metric | `eval/harness/metrics.py` | `eval/README.md` | Done |
| E1 | Exact control-ID grounding | Engineering (RAG improvement) | `core/control_lookup.py`, `core/rag.py` | `E1-exact-control-grounding.md` | **Done**: framework accuracy 0.27 → 1.00, citation validity 0.82 → 0.90 |
| E2 | Whole-document review for coverage and gap questions | Engineering (RAG improvement) | `core/whole_doc.py`, `core/rag.py` | `E2-whole-document-review.md` | **Done**: real false "missing" claims 12 → 0 (hand-checked, 9 broad reviews); citation validity 0.742 → 0.787; truncation 0/45 |
| CI | GitHub Actions: full test suite on Windows and Linux on every push, plus quality gates on the frozen smishing test split | Engineering | `.github/workflows/tests.yml`, `eval/tests/test_quality_gates.py` | this table | **Done** (31 Dec) |
| E3 | Smishing triage (`/triage`) with IOC extraction | Security + Innovation | `core/smishing.py`, `server/orchestration.py` | `E3-smishing-triage.md` | **Done**: blind test F1 0.947, 0 false positives; stock chat: 55–75% false positives depending on wording |
| — | Smishing dataset (50 items, dev + frozen test) | Original dataset | `eval/datasets/smishing_v1.json` | `E3-smishing-triage.md` | Done |

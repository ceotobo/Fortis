# Stage 2 Failure Catalogue

Every wrong, hallucinated, degenerate or unhelpful answer. Recorded **before**
any fix so improvements can be measured.

| ID | Date | Model / RAG | Prompt | Category | What went wrong | Evidence |
|---|---|---|---|---|---|---|
| S2-F01 | 2026-12-15 | Qwen3.5 4B Q4_K_M, GPU, RAG standard | "What are the OWASP Top 10 risks I should check first in a new web application?" | Degenerate output + factual error | (1) Falls into an endless repetition loop: `A05:2021:2021:2021:...`. (2) Calls XSS the "primary risk" and lists Broken Access Control as A05 (it is **A01** in OWASP Top 10 2021). | `screenshots/S2-F01-repetition-loop.png` |

## Initial observations (to test, not conclusions)
- The engine samples at `temperature=0.2` with **no repetition or presence
  penalty** (`engine/llama_engine.py::_complete`). Small quantised models are
  prone to loops under these settings.
- Fortis ships `core/frameworks/owasp_top10.json`, but the answer contradicts it:
  check whether the framework chunks were retrieved for this query.
- Candidate metric: **degenerate-output rate**, the % of answers containing a
  repeated n-gram loop.

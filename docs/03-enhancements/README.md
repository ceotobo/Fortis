# Stage 3 — Enhancements

One decision record per enhancement (copy `_template.md`). Each maps to a
row of the brief's Table 9.

| # | Enhancement | Table 9 requirement | Code location | Record | Status |
|---|---|---|---|---|---|
| E1 | Evaluation harness + CI | Engineering | `eval/harness/`, `.github/workflows/` | `E1-eval-harness.md` | Planned |
| E2 | IOC extraction + CVE/KEV + ATT&CK enrichment | Security | `core/intel/` | `E2-ioc-enrichment.md` | Planned |
| E3 | Smishing/phishing triage agent | Innovation | `core/agents/` | `E3-smishing-agent.md` | Planned |
| E4 | Original evaluation dataset | Original dataset | `eval/datasets/` | `E4-dataset.md` | Planned |
| E5 | Citation hallucination rate + recall@k + latency | Additional metric | `eval/harness/metrics.py` | `E5-metrics.md` | Planned |
| E6 | GPU acceleration (llama.cpp + embeddings) | Engineering (performance) | `setup.ps1`, `engine/` | `E6-gpu.md` | Planned |

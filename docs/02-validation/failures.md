# Stage 2 Failure Catalogue

Every wrong, hallucinated, degenerate or unreliable behaviour, recorded
**before** any fix so improvements can be measured. Source test IDs refer to
[`../01-deployment/functional-tests.md`](../01-deployment/functional-tests.md).
Facts were checked against the uploaded files and Fortis's own reference data
(`core/frameworks/*.json`).

**Setup:** Qwen3.5 4B Q4_K_M, GPU, RAG_LEVEL standard, n_ctx 8192.

| ID | Category | Seen in | What went wrong | Verified against | Suspected cause (to test) |
|---|---|---|---|---|---|
| S2-F01 | Degenerate output | FT-03 | Endless repetition loop `A05:2021:2021:…` | Screenshot | `temperature=0.2`, no repeat/presence penalty in `engine/llama_engine.py::_complete` |
| S2-F02 | Citation hallucination: wrong or invented control IDs | FT-04, 07, 08, 09, 10, 13, 16 | CIS names wrong in every test (e.g. "CIS 4 Identity Mgmt": CIS-4 is Secure Configuration); NIST names wrong (SC-8 "Key Establishment" = SC-12); invented IDs (`DR.CN`, `PR.PA`); outdated CSF 1.1 `PR.AC-1`; OWASP 2025 numbering wrong; PCI 3.3 misused | `cis_controls.json`, `nist_800_53.json`, `nist_csf.json`, `owasp_top10.json`, `pci_dss.json` | Framework chunks not retrieved, or not used by the model |
| S2-F03 | Truncated answer | FT-07, FT-13 (×2) | Answer stops mid-sentence or at an empty list item | Screenshots | Output limit (2048 tokens) reached |
| S2-F04 | Internal inconsistency | FT-07 | Claims "14 critical and high-severity issues", lists 10 including Medium | Screenshot | — |
| S2-F05 | Fabricated quotation | FT-08 | Text in quotation marks presented as quoted from NIST, but invented | NIST titles in `nist_800_53.json` | Model generates plausible wording |
| S2-F06 | Report rendering bug | FT-10 | Literal `\n` in the Evidence field of the DOCX | `core/reports/docx_report.py:122` | Model returns escaped newlines; renderer copies the string unchanged. **Fixed (29 Dec):** undone once in the report schema, so DOCX, PPTX and PDF all benefit; the PPTX had the same fault. See below |
| S2-F07 | Inconsistent deliverables | FT-11 | Same engagement: DOCX 9 findings, PPTX 8, PDF 9 | Chat replies | `core/routers/report.py` re-runs the LLM analysis for every format. **Fixed (31 Dec):** one saved analysis reused for every format until documents, focus or model change; see below |
| S2-F08 | **False absence claims** | FT-13 | Says the policy lacks MFA, SAST/DAST, SBOM, an IR plan and forensics: all present (3.4, 2.7, 7.1, 7.3, 7.7, 8.2–8.5). GRC version: "Scanning Sections 1–12 reveals no section addressing Incident Response", but Section 8 is IR | `large-policy-document.txt` | 9 chunks, `TOP_K_USER_DOC=6`: unretrieved sections treated as missing. **Fixed by E2 (1–2 Jan):** whole document sent for coverage/gap questions; real false claims 12 → 0 in 9 broad reviews; see `docs/03-enhancements/E2-whole-document-review.md` |
| S2-F09 | Non-determinism | FT-04 | Same question twice, different CIS numbering each time | Screenshots | Sampling + no grounding |
| S2-F10 | Persona ignored mid-conversation | FT-13 | GRC after General in the same chat ≈ copy of the General answer; after Clear chat GRC changes | Screenshots | Chat history dominates the new system persona |
| S2-F11 | **Crash: context overflow** | FT-16 | `ValueError: Requested tokens (8794) exceed context window of 8192`; user sees "Internal Server Error" | Server log | History limited by message count (`_LLM_HISTORY_WINDOW = 16`, `core/rag.py:89`), not tokens; no graceful error. **Fixed (27 Dec):** token-budget trimming in the engine; see below |
| S2-F12 | Diagram not rendered | FT-16 | Mermaid fails: id `DMZ` used for a subgraph and a node; server validator passed it so no repair | Mermaid source | `core/structured.py::reply_has_valid_diagram` checks syntax only |
| S2-F13 | UI bug: slash replies hidden | FT-17 | `/whoami` and `/engagements` replies vanish; API returns them correctly | `/api/command` via PowerShell | `index.html:605` → `loadEngagements()` → `restoreChatHistory()` (line 465) redraws chat; slash turns aren't persisted. **Fixed (25 Dec):** history is only reloaded when the command changes the active engagement; see below |
| S2-F14 | UI bug: empty model section | Model window, 27 Dec (`S2-F14-F15-model-window-1.png`) | "Chat & analysis: No tiers available for this role", so the 0.8B tier cannot be chosen at all | `TIERS` roles in `engine/model_manager.py` | Dialog group filtered on role `general` (`index.html` `roleGroups`); tiers use `chat`. **Fixed (28 Dec):** group uses `chat`; test checks every tier role has a group |
| S2-F15 | Wrong model status | Model window, 27 Dec (`S2-F14-F15-model-window-2.png`) | Every model shows "will download from Hugging Face", including the active, already-downloaded Qwen3.5 4B; the "active" tag never appears | Active file shown at the bottom of the same window | `tier_status()` required **all** alternative name patterns (`-4b` and `_4b`) to match; no file has both. **Fixed (28 Dec):** `any`; 9 tests, one per real file name |
| S2-F16 | Report rendering bug (silent data loss) | Found while fixing S2-F06, 29 Dec | The PDF silently drops evidence in angle brackets: `<VirtualHost *:80> allows http` becomes ` allows http`; `permit <any> to <dmz>` becomes `permit  to `. Line breaks are flattened | `Paragraph(...).getPlainText()` on the same strings | reportlab `Paragraph` treats its text as markup; model text was passed unescaped (`core/reports/pdf_report.py`). **Fixed (29 Dec):** every model-written field is escaped, line breaks kept |
| S2-F17 | Report generation fails completely | `/report pdf` on an Apache config, 30 Dec (`S2-F17-report-fails-framework.png`) | "Report generation failed: findings.1.framework Input should be 'NIST_CSF', 'OWASP_TOP10' or 'CIS_CONTROLS' … input_value='NIST_800-53'": no report at all | Fortis ships 12 frameworks (`core/frameworks/_FILES`) | The report schema and prompt allowed only 3 framework names, but the mapping context offers controls from all 12; one valid but unlisted mapping failed the whole report. **Fixed (30 Dec):** all 12 accepted, common spellings normalised, an unknown framework drops only that mapping |

### S2-F13 fix (25 Dec)
- **Rejected fix:** saving command replies to the chat history. The model reads
  that history, so long `/triage` output would fill the context window and
  make S2-F11 (context overflow) more likely.
- **Chosen fix:** `loadEngagements('if-changed')` after a slash command rebuilds
  the chat only if the active engagement changed (`/use`, `/new-engagement`,
  `/close-engagement`), and then shows the command and reply again on top of
  the restored history.
- **Evidence:** a simulated-browser check (`desktop/tests/js/s2f13_check.js`,
  jsdom) run on the old and new `index.html`. Old: `/triage` reply wiped,
  `/use` reply wiped. New: both kept, and the old engagement's chat still
  clears on switch. A static regression test (`test_slash_command_reply_not_wiped`)
  guards the contract in pytest.

### S2-F11 fix (27 Dec)
- **Where:** `engine/context_budget.py`, called from `engine/llama_engine._complete()`,
  the single point every model call passes through (chat, streaming, structured
  turns, query condensing, reports).
- **How:** counts each message with the model's own tokenizer, reserves 2,048
  tokens for the answer, and drops the **oldest** history messages until the
  prompt fits `n_ctx`. The system persona and the current question are always
  kept, and history never starts with an orphan answer. If the question alone
  is too long, the answer reserve shrinks (minimum 512); if it still cannot fit,
  the user gets a plain explanation (stream) or HTTP 413 (`/chat`), never a 500.
- **Why not just lower the 16-message window:** any fixed count fails for some
  mix of long and short messages; only a token budget is always safe. The
  window stays as an upper bound on how much history is sent.
- **Evidence:** `desktop/tests/test_context_budget.py` (10 tests), including the
  S2-F11 numbers (16 × 600-token messages + 2,000-token context, about 12,000
  tokens against 8,192) and a wiring test that checks what the engine actually
  sends to the model. Three of these tests fail on the old code.
- **Proven in the app (28 Dec):** `eval/harness/long_chat_check.py` holds one
  conversation asking for ~600-word answers, sending the full history each turn
  as the UI does. Same machine, same model (Qwen3.5 4B Q4_K_M):

  | | Old code (`engine/llama_engine.py`, `core/routers/chat.py` from 526933a) | Fixed code (414fc1a) |
  |---|---|---|
  | Turns completed | **8 of 9**: turn 9 failed, server log "Requested tokens (8213) exceed context window of 8192" | **14 of 14** |
  | Largest history sent | ~8,974 tokens | ~15,685 tokens |
  | Server log | RuntimeError | "context budget: dropped 2–8 history message(s), prompt 4,987–6,133 tokens, answer reserve 2048" |

  Results: `eval/results/2026-12-28_161841_s2f11-before.json`,
  `…_162436_s2f11-after.json`. Screenshots: `S2-F11-before-*.png`, `S2-F11-after-*.png`.
- **Trade-off:** in a very long conversation the model no longer sees the
  oldest turns. That is better than a crash, but an analyst returning to
  something said 10 turns earlier should restate it. A summary of dropped
  turns would be future work.

### S2-F06 and S2-F16 fix (29 Dec)
- **S2-F06:** `core/reports/text.py` `unescape_model_text()` runs once, in the
  report schema's validators, on every model-written field, so all three
  formats get real line breaks. It only acts when **every** backslash in the
  text belongs to `\n`, `\r` or `\t`: evidence quoting a Windows path
  (`C:\new\temp\log.txt`) or a regex is left exactly as written. A blind
  replace would have corrupted those.
- **S2-F16:** `pdf_markup()` escapes `<`, `>` and `&` and turns line breaks into
  `<br/>` for every model-written PDF field, including the Mermaid source.
  Severity values are fixed literals and need no escaping.
- **Evidence:** `desktop/tests/test_report_text.py` (18 tests) builds real DOCX,
  PPTX and PDF files and checks the text inside them. On the old code 4 fail:
  literal `\n` in DOCX **and PPTX**, the schema not normalising, and the PDF
  dropping `<VirtualHost *:80>` and `<any>`/`<dmz>`.

### S2-F17 fix (30 Dec)
- **Found by using the app:** the check for S2-F16 needed a config with
  `<VirtualHost>` lines, and `/report pdf` on it failed outright.
- **Root cause:** a contradiction inside Fortis. `_framework_context_block()`
  gives the model controls from all 12 frameworks to map to, while the prompt
  and `FrameworkName` allowed only `NIST_CSF`, `OWASP_TOP10` and `CIS_CONTROLS`.
  Pydantic then rejected the whole `SecurityReport` over one finding.
- **Fix (`core/reports/schema.py`, `core/analysis.py`):**
  1. `FrameworkName` lists all 12 shipped frameworks, and the prompt lists
     them too. A test keeps the schema in step with `core/frameworks`.
  2. `normalise_framework()` maps common spellings ("NIST SP 800-53",
     "ISO/IEC 27001", "MITRE ATT&CK") to the right key.
  3. An unknown framework is logged and drops only that finding's
     `framework`/`control_id`; the finding itself and the report survive.
- **Evidence:** `desktop/tests/test_report_frameworks.py` (14 tests, including the
  exact failing report and all three formats rendering it). The old schema
  rejects that report with the same error as in the screenshot.

### S2-F07 fix (31 Dec)
- **Rejected fix:** making the model deterministic (temperature 0, fixed seed).
  It would hide the symptom for one model on one machine, and any change to
  documents or settings would still give a new analysis per format.
- **Chosen fix:** `core/report_cache.py`. The first `/report` runs the analysis
  and saves it; later formats reuse it while a fingerprint of the **content** of
  every uploaded document, the focus instructions and the model file is
  unchanged. Any change, or `refresh: true` on `/report/generate`, gives a fresh
  analysis. Placeholder (stub) reports are never saved; deleting an engagement
  deletes its saved analysis, since it holds client findings. The chat reply
  says when an analysis was reused.
- **Evidence:** `desktop/tests/test_report_cache.py` (9 tests) uses a fake
  analysis that returns a different number of findings on every call, like the
  real model. On the old code 5 fail, including DOCX/PPTX/PDF getting three
  different analyses.

- **Confirmed in the app (31 Dec):** `/report docx` then `/report pptx` on the
  Apache engagement: both 2 findings, High; the second reply says "Same analysis
  as your earlier report (2026-12-31T12:06:43)" (`S2-F07-fixed-*.png`).

### Confirmed in the app (30 Dec)
`/report pdf` on `apache-test.conf` (an Apache config with `<VirtualHost>` and
`<Directory>` blocks), Qwen3.5 4B Q4_K_M, commit 8118b38:
- **S2-F17:** the report was generated (2 findings, overall High), where an hour
  earlier the same request failed with the framework validation error
  (`S2-F17-fixed-report-generated.png`).
- **S2-F16:** the PDF evidence shows `<VirtualHost *:80>` and `</VirtualHost>` in full.
- **S2-F06:** the evidence keeps one config line per line.
- The finding is mapped to **CIS_BENCHMARKS 6.1**, one of the nine frameworks
  the old schema rejected (`S2-F06-F16-F17-fixed-pdf-evidence.png`).

## What works well (for balance)
- Reading uploaded files: 7.5/8 expected issues + 4 real extras (FT-07);
  every file/section citation verified correct (FT-09).
- Prioritisation matched the lab (FT-08).
- Speed: 0–2 s to first word, 8–15 s typical (warm GPU).

## Candidate metrics for the evaluation harness
| Metric | Measures | Failures it tracks |
|---|---|---|
| Finding recall / precision vs a gold list | Detection quality | S2-F08 |
| Citation validity rate: cited IDs that exist in `core/frameworks/*.json` with matching title | Citation hallucination | S2-F02, S2-F05 |
| Degenerate / truncated output rate | Output reliability | S2-F01, S2-F03 |
| Cross-format consistency | Deliverable reliability | S2-F07 |
| Latency: first token, total | Analyst usefulness | — |

# Functional Validation (Stage 1: Demonstrate Operation)

Hands-on check that each core feature works, based on the lecturer's lab
exercises (`training/01-lab-exercises.md`), the slash-command table in
`training/02-cheat-sheet.md`, and chat persistence described in `README.md`.
Each test compares actual behaviour with the lab's **expected result**.

**Setup under test:** Qwen3.5 4B Q4_K_M · llama-cpp-python 0.3.36 (CUDA, RTX 5080) ·
`FORTIS_N_CTX=8192` · `RAG_LEVEL=standard` · Analyst mode General unless stated.
**Date:** 2026-12-16.

**Timing:** *First word* = seconds from pressing Enter until text appears.
*Total* = seconds until the answer finishes. Phone stopwatch, so ±1 s.

**Result:** ✅ Pass · ⚠️ Partial (feature works; quality or reliability issue) · ❌ Fail
Quality problems found here are catalogued in
[`../02-validation/failures.md`](../02-validation/failures.md) (Stage 2).

| ID | Lab | Feature | Action | Expected (from lab) | Actual | First word (s) | Total (s) | Result | Failures | Evidence (`screenshots/`) |
|---|---|---|---|---|---|---|---|---|---|---|
| FT-01 | 1 | App launch + model | Run setup, open app | Window opens, tier selectable, green dot | As expected | — | — | ✅ | — | `F3-pinned-setup-ok.png` |
| FT-02 | 1 | Create engagement | + New engagement | Created and activated | As expected | — | — | ✅ | — | — |
| FT-03 | 1 | Framework chat | OWASP Top 10 question | Framework-grounded answer | Repetition loop; wrong OWASP numbering | — | — | ⚠️ | S2-F01 | `../../02-validation/screenshots/S2-F01-repetition-loop.png` |
| FT-04 | 1 | Structured comparison | NIST CSF 2.0 vs CIS v8.1 table | Table | Table renders. Cold: wrong function count and CIS names. Warm: 6 functions correct but 0/11 CIS names correct, numbering differs between runs | 25 (cold) / 4 (warm) | ~4 (warm) | ⚠️ | S2-F02, S2-F09 | `FT-04-cold.png`, `FT-04-warm.png` |
| FT-05 | 2 | Upload | `firewall-config.txt` | "ingested: N chunks" | 2 chunks | — | <1 | ✅ | — | `FT-05-upload-firewall.png` |
| FT-06 | 2 | Upload | `iam-policy.json` | "ingested: N chunks" | 2 chunks | — | <1 | ✅ | — | `FT-06-upload-iam.png` |
| FT-07 | 2 | Document analysis | "What are the security issues across the documents I uploaded?" | 8 listed issues | 7.5/8 found + 4 real extras; CIS mappings wrong; claims 14 issues but lists 10; answer cut off | 2 | 15 | ⚠️ | S2-F02, S2-F03, S2-F04 | `FT-07-doc-analysis-1..5.png` |
| FT-08 | 2 | Prioritisation | "Which finding is highest risk and why?" | WAN ACL or `Action: *` | IAM `Action: *` + MFA deny, then WAN ACL; complete | 1 | 8 | ✅ | S2-F02, S2-F05 | `FT-08-highest-risk-1..3.png` |
| FT-09 | 2 | Source grounding | "For each finding, tell me which file and section it came from." | Real files and sections | All sections verified against the file | 1 | 13 | ✅ | S2-F02 | `FT-09-grounding-1..4.png` |
| FT-10 | 3 | Report DOCX | "generate a docx report" | Report + count + rating + link | 9 findings, Critical; literal `\n` in Evidence; outdated `PR.AC-1` | — | 17 | ⚠️ | S2-F06, S2-F02 | `FT-10-docx-*.png` |
| FT-11 | 3 | Report PPTX + PDF | pptx, then pdf | Identical findings across formats | PPTX 8 findings, PDF 9, DOCX 9 | — | 11 / 14 | ⚠️ | S2-F07 | `FT-11-*.png` |
| FT-12 | 3 | Reports folder | Open reports folder | 3 files in `%APPDATA%\Fortis\reports` | 3 files, timestamped names | — | — | ✅ | — | `FT-12-reports-folder.png` |
| FT-13 | 4 | Personas (General → GRC) | `large-policy-document.txt`, "What are the biggest security gaps in this policy?" | GRC maps to control IDs, gap/finding/observation | General: headline gaps false (MFA, SAST/DAST, SBOM, IR plan all present in policy). GRC same chat: near-copy of General. GRC after Clear chat: new answer, but claims "no Incident Response section" (section 8 exists), invents IDs, cut off | 2 / 0 / 0 | 13 / 14 / 13 | ❌ | S2-F08, S2-F10, S2-F02, S2-F04 | `FT-13-general-*.png`, `FT-13-grc-same-chat-*.png`, `FT-13-grc-clean-*.png` |
| FT-14 | 4 | Code persona | — | — | **Skipped**: same feature as FT-13, little added value | — | — | — | — | — |
| FT-15 | 5 | Table output | — | Rendered table | **Covered** by FT-04 and FT-07 (tables rendered) | — | — | ✅ | — | `FT-04-warm.png`, `FT-07-doc-analysis-1.png` |
| FT-16 | 5 | Diagram | "Draw a network architecture diagram based on the firewall configuration." | Rendered flowchart | Long chat: **Internal Server Error** (8794 tokens > 8192). After Clear chat: accurate content but Mermaid fails to render (duplicate `DMZ` id); fallback notice shown | 7 | ~7 | ⚠️ | S2-F11, S2-F12 | `FT-16-*.png` |
| FT-17 | — | Slash commands | `/whoami`, `/engagements` | Engagement info and list | Server replies correctly (via `/api/command`); chat UI wipes the reply immediately | — | <1 | ⚠️ | S2-F13 | `FT-17-*.png` |
| FT-18 | — | Persistence | Restart app, open each engagement | History and files survive | Both engagements, files and chats restored; top bar briefly says "No engagement selected" | — | — | ✅ | — | `FT-18-*.png` |

## Summary

| Result | Count | Tests |
|---|---|---|
| ✅ Pass | 9 | FT-01, 02, 05, 06, 08, 09, 12, 15, 18 |
| ⚠️ Partial | 7 | FT-03, 04, 07, 10, 11, 16, 17 |
| ❌ Fail | 1 | FT-13 |
| Skipped | 1 | FT-14 |

**Every core feature operates**: chat, upload, document analysis, reports in
three formats, personas, tables, diagrams, slash commands and persistence.

**Performance (warm, GPU):** first word 0–2 s; typical answer 8–15 s;
reports 11–17 s. The first message after launch is slower (25 s) because the
model loads and the GPU kernels warm up.

**Pattern across tests:**
- **Strong:** reading uploaded files. Issues, evidence lines and sections cited
  from `firewall-config.txt` / `iam-policy.json` were real and correctly located.
- **Weak:** framework citations. CIS, NIST, OWASP, PCI and ATT&CK IDs are
  frequently wrong or invented, even though the correct data ships in
  `core/frameworks/*.json`.
- **Dangerous:** false absence claims on larger documents (FT-13), likely
  because only 6 of 9 chunks are retrieved.
- **Reliability:** context overflow crash, truncated answers, inconsistent
  reports, persona ignored mid-conversation, slash-command replies hidden.

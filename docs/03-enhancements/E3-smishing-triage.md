# E3 — SMS phishing (smishing) triage with IOC extraction

**Table 9 requirement:** Security enhancement + Innovation enhancement (also adds an original dataset split and new metrics)
**Status:** Done (built, evaluated offline, against the LLM baseline, and with a question-wording check)
**Commits:** see `git log -- core/smishing.py`

## Problem
Stock Fortis has no way to triage a suspicious text message. A message pasted
into chat is handled like any other question:

- the verdict comes from the model, so it changes between runs (S2-F09) and
  cannot be explained line by line;
- links in the message are repeated back in full; the desktop chat turns bare
  URLs into clickable links (markdown-it `linkify: true`);
- the message itself goes into the prompt, so instructions hidden in a
  malicious SMS can steer the model (prompt injection);
- there is no structured list of indicators an analyst can block or search for.

Smishing is a common first step in UK fraud (fake parcel fees, HMRC refunds,
"Hi Mum" scams). It is also the topic of my dissertation (explainable SMS
phishing detection), which is where the idea came from.

## Why this enhancement
A SOC analyst or a member of staff can paste a text and get, in under 5 ms:

1. a verdict with a **risk score**, and the exact words that caused each point;
2. the **indicators** (URLs, domains, phone numbers, emails, amounts), defanged so
   they can be copied into a blocklist safely;
3. the **MITRE ATT&CK T1566 Phishing** mapping, taken from Fortis's own framework
   data (same grounding approach as E1);
4. **response steps** for the person who received it (UK 7726 reporting) and for
   the security team (block, search logs, warn staff).

## Alternatives considered
| Option | Pros | Cons | Decision |
|---|---|---|---|
| Ask the LLM with a better prompt | No new code | Still non-deterministic, unexplainable, injectable, can repeat live links | Kept as the **baseline** to compare against |
| Train a classifier (e.g. on the UCI SMS Spam Collection) | Learns patterns | That dataset is 2012 spam, not modern UK smishing; adds a model dependency; a score with no reasons | Rejected |
| Look up URLs in reputation services (VirusTotal, Safe Browsing) | Strong signal | Needs internet and API keys, and sends the user's data to a third party; Fortis is designed to run offline | Rejected (possible future option) |
| **Rule-based scoring with recorded evidence** | Deterministic, explainable, offline, testable, instant | Rules must be maintained; new scam wording can slip through | **Chosen** |

## Implementation
- `core/smishing.py`: IOC extraction (handles defanged input such as `hxxps://x[.]com`),
  21 weighted signals, verdict thresholds, Markdown output.
- `server/orchestration.py`: `/triage <message>` runs before any model call.
- Signals include: lookalike domain (brand name in a domain it doesn't own),
  brand/link mismatch, URL shortener, raw IP link, punycode, risky TLD, urgency,
  data or payment request, threat, prize, "Hi Mum, new number", bank with a 07
  callback number, premium-rate number, job/income offer. Two signals lower the
  score: a link to the brand's **official** domain, and one-time-code security
  advice ("never share this code").
- Verdicts: score ≥ 5 high risk; 3–4 suspicious; ≤ 2 low risk. A low score
  says explicitly that it is not proof the message is safe.

### Security properties (each covered by a unit test)
| Property | How | Test |
|---|---|---|
| No network access | Links are never opened or resolved | `test_no_network_access` (socket calls fail the test) |
| Nothing clickable in output | Every URL, domain and email is defanged | `test_output_contains_no_clickable_indicator` |
| Prompt injection has no effect | The message never reaches the LLM | `test_prompt_injection_text_is_only_data`, `test_triage_command_via_api_never_calls_the_llm` |
| No regex denial of service | Input capped at 2,000 characters; linear patterns | `test_long_input_is_capped_and_fast` (100,000 characters in < 1 s) |

## Dataset
`eval/datasets/smishing_v1.json`: **50 original messages** (30 smishing, 20
genuine), written for UK themes: parcel fees, HMRC/DVLA/gov.uk, banks, "Hi Mum",
tolls, job scams, and hard genuine cases such as one-time codes, real courier
links, GP reminders and an "Urgent!!" text from a friend.

- **dev** (30): used to choose weights and thresholds.
- **test** (20): written before any rule was run on it. Run **once** and
  recorded below before any change.
- All domains are fictional, and all phone numbers come from Ofcom's ranges
  reserved for drama (07700 900xxx, 01632 960xxx, 0909 879xxxx), so none can
  belong to a real person.

## Evaluation (offline, `eval/harness/run_smishing_eval.py`)
"Flagged" means a high-risk or suspicious verdict.

| Split | When | F1 | Precision | Recall | False positives | High-risk share of scams | URL IOC recall | Phone IOC recall |
|---|---|---|---|---|---|---|---|---|
| dev | first run | 0.947 | 1.00 | 0.90 | 0/10 | 0.85 | 1.00 | 1.00 |
| dev | after 2 general rules | 1.000 | 1.00 | 1.00 | 0/10 | 0.90 | 1.00 | 1.00 |
| **test** | **blind run** | **0.947** | **1.00** | **0.90** | **0/10** | **0.50** | 1.00 | 1.00 |
| test | after bug fix (no longer blind) | 1.000 | 1.00 | 1.00 | 0/10 | 0.50 | 1.00 | 1.00 |

Median time per message: about 0.2 ms.

**Dev misses** led to two general rules, not rules written for one message:
a bank giving a 07 mobile callback number (d05), and job/income offers (d16).

**The blind test miss (t06)** was a bug: the message began "Gov.uk: …", and
the sender name was read as a link to the official gov.uk site, cancelling
the lookalike warning. A brand written as a domain, with no path, is now not
treated as a link (regression test `test_brand_written_as_domain_is_not_a_link`).

**What the test split shows:** detection generalised (0.947 blind, matching dev
before tuning), but the **severity** did not: only half of the test scams
reached "high risk" (0.90 on dev), with the rest marked "suspicious". The
weights were tuned on dev. Both verdicts tell the user not to act on the
message, but this is the clearest sign of overfitting and is reported as such.

### Baseline: stock Fortis chat (`eval/results/2026-12-20_213659_e3-llm-baseline.json`)
Same 50 messages pasted into ordinary chat, at commit 4d611ba, asking "Is it a
phishing (smishing) attempt?" with a required first line `VERDICT: …`.
Every answer was read by hand before these figures were accepted.

| Metric (all 50) | Stock chat (LLM) | `/triage` (E3) |
|---|---|---|
| F1 | 0.845 | 1.000 (blind test: 0.947) |
| Recall (scams flagged) | 1.00 | 1.00 (blind test: 0.90) |
| False positives (genuine messages called scams) | **11/20 (55%)** | **0/20** |
| Verdict line present | 50/50 | n/a (deterministic) |
| Scam answers repeating the scam domain un-defanged | 23/30 (77%) | 0/30 (all defanged) |
| Answers citing controls that do not apply (CSRF, certificate validation, OWASP, GDPR) | 34/50 | 0 (only T1566, from Fortis data) |
| Answers with wrong reporting advice | 8/50 | 0 (fixed text) |
| Median time per message | 3,680 ms | about 0.1 ms |

**What reading the answers showed:**
- **The false positives are real**, not scoring errors. The model invented
  reasons: "legitimate banks never send SMS codes" for a genuine Barclays
  one-time code; the real `amazon.co.uk` and `royalmail.com` links called
  spoofing; texts with no link said to contain a link "not shown here".
  A tool that calls a friend's "Urgent!! did you leave your keys" text a
  phishing attack teaches people to ignore it.
- **Wrong reporting advice:** "7726 in the US" (7726 is the UK number) in 4
  answers; "blockphishing" (not a real service) in 3; "9999" in 1; and in d13,
  **999**, the UK emergency number, for reporting a spam text.
- **Irrelevant framework mappings:** CWE-352 (CSRF) in 13 answers, CWE-295
  (certificate validation) in 11, OWASP Top 10 in 11, GDPR in 5. The
  retrieval context offers these controls, and the model uses them even when
  they make no sense for a text message.
- **Correction to my own metric:** I first described the repeated domains as
  "clickable". Checking the UI showed that every one of the 23 was inside a
  Markdown code span, and markdown-it's `linkify` does not create links
  there. So they were **copyable, not clickable** in this run. The metric was
  renamed `repeated_indicator_rate`, and `repeated_outside_code_rate` (0 in
  this run) now tracks the clickable case separately. Fortis does turn bare
  URLs into links (`linkify: true`), so the risk exists; `/triage` removes it
  by defanging everything.

### Question-wording check (`eval/results/2026-12-25_223406_e3-llm-neutral.json`)
I suspected "Is it a phishing attempt?" pushed the model towards yes, so the
baseline was rerun at commit 62029cf with a neutral question: "Is it genuine
or a scam?" (`--prompt neutral`). The run was done twice
(`…_222757_…` and `…_223406_…`): **all 50 answers were identical**, so with
no chat history Fortis is deterministic, and the differences below come from
the wording, not from chance.

| Metric (all 50) | "Is it phishing?" | "Genuine or a scam?" | `/triage` |
|---|---|---|---|
| F1 | 0.845 | 0.784 | 1.000 |
| False positives | 11/20 (55%) | **15/20 (75%)** | 0/20 |
| Genuine messages given a clear LEGITIMATE verdict | 9/20 | **1/20** | 20/20 |
| Answers with no verdict line | 0 | 5 (2 off-topic refusals, 3 "cannot verify") | n/a |
| Scams missed | 0 | 1 (d04: "cannot verify") | 0 |

**The hypothesis was wrong:** the neutral question made over-flagging worse,
not better. Examples: "Running 10 mins late, grab us a table? x" and "Mum can
you pick me up from college at 4?" were both called phishing, and the genuine
`track.dpd.co.uk` link was called a "subdomain tactic". Two genuine messages
(t12, t17) were refused as "personal life, not cybersecurity". The scorer
counted these refusals as correct (not flagged), which flatters the LLM;
counting only clear verdicts, stock Fortis recognised **1 of 20** genuine
messages.

**Conclusion:** over-flagging is a property of stock Fortis (a security-consultant
persona plus framework context that always offers attack techniques), not of
how the question was worded. A rule-based triage with recorded evidence
avoids it.

### Changes after evaluation
- **26 Dec, display names:** the desktop test showed "royal mail's official
  site". Brand names now come from a fixed list (Royal Mail, PayPal, GOV.UK,
  HMRC…) instead of Python's `.title()`, which produced "Paypal" and "Gov.Uk".
  Output only: evaluation scores identical before and after (9 new tests).

## Trade-offs and limitations
- **Wording I didn't anticipate** can slip through. Rules need maintenance as
  campaigns change; the dataset should grow with real (anonymised) messages.
- **Small dataset written by one person.** 50 messages cannot give tight
  confidence intervals, and I wrote both the rules and the test messages.
  Mitigation: the frozen test split, reported blind; next, adding real
  received messages as a third split.
- **No reputation lookups**, by design (offline). A brand-new domain with no
  brand name and a normal TLD scores low unless the wording is suspicious.
- UK-focused phone and brand lists.
- `registered_domain` uses a short list of UK suffixes, not the full Public
  Suffix List.

# E3 — SMS phishing (smishing) triage with IOC extraction

**Table 9 requirement:** Security enhancement + Innovation enhancement (also adds an original dataset split and new metrics)
**Status:** In progress (built and evaluated offline; LLM baseline comparison next)
**Commits:** see `git log -- core/smishing.py`

## Problem
Stock Fortis has no way to triage a suspicious text message. A message pasted
into chat is handled like any other question:

- the verdict comes from the model, so it changes between runs (S2-F09) and
  cannot be explained line by line;
- links in the message can be repeated back **live** in the answer, where they
  are clickable in the desktop app;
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

### Next: LLM baseline
`--llm-baseline` sends the same 50 messages to stock Fortis chat and measures
F1, format compliance and how often the answer repeats a malicious link live.
Results to be added here.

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

"""
Scoring functions for the Fortis evaluation harness.

Pure functions (no network, no model) so they can be unit-tested and so saved
raw answers can be re-scored offline. Each metric targets failures recorded in
docs/02-validation/failures.md:

    finding recall / fact accuracy   -> detection quality      (S2-F08)
    false-absence rate               -> "policy lacks X" claims (S2-F08)
    citation validity, title match   -> invented control IDs   (S2-F02, S2-F05)
    degenerate output                -> repetition loops       (S2-F01)
    truncation                       -> cut-off answers        (S2-F03)

Gold data for framework checks is Fortis's own corpus (core/frameworks/*.json),
so the harness measures whether Fortis agrees with the data it ships.
"""
import json
import os
import re
from typing import Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FRAMEWORK_DIR = os.path.join(ROOT, "core", "frameworks")

_STOP = {"and", "the", "of", "for", "with", "to", "in", "on", "a", "an", "or"}

# NIST SP 800-53 family names: "AU-2 (Audit and Accountability)" names the
# family, not the control. Imprecise but not false, so it is not a mismatch.
_N53_FAMILIES = {
    "AC": "Access Control", "AT": "Awareness and Training", "AU": "Audit and Accountability",
    "CA": "Assessment, Authorization, and Monitoring", "CM": "Configuration Management",
    "CP": "Contingency Planning", "IA": "Identification and Authentication", "IR": "Incident Response",
    "MA": "Maintenance", "MP": "Media Protection", "PE": "Physical and Environmental Protection",
    "PL": "Planning", "PM": "Program Management", "PS": "Personnel Security",
    "PT": "PII Processing and Transparency", "RA": "Risk Assessment",
    "SA": "System and Services Acquisition", "SC": "System and Communications Protection",
    "SI": "System and Information Integrity", "SR": "Supply Chain Risk Management",
}


# ---------------------------------------------------------------- corpus ----
def load_corpus(framework_dir: str = FRAMEWORK_DIR) -> Dict[str, Dict[str, str]]:
    """{framework: {id: title}} from Fortis's shipped reference files."""
    corpus = {}
    for name in ("cis_controls", "nist_csf", "nist_800_53", "owasp_top10", "iso_27001", "mitre_attack"):
        with open(os.path.join(framework_dir, f"{name}.json"), encoding="utf-8") as f:
            data = json.load(f)
        corpus[name] = {d["id"]: (d.get("title") or d.get("category") or "") for d in data}
    return corpus


def _words(text: str) -> set:
    """Meaningful words, cut to 5 letters so 'managing'/'management' and
    'authenticators'/'authenticator' compare equal."""
    return {w[:5] for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) > 2 and w not in _STOP}


def _looks_like_title(text: str) -> bool:
    """A claimed title is short and mostly capitalised ('Boundary Protection'),
    not prose ('which enforces the', 'Requires managing authenticators ...')."""
    words = text.split()
    if not 1 <= len(words) <= 8:
        return False
    long_words = [w for w in words if len(w) > 3]
    return bool(long_words) and sum(w[0].isupper() for w in long_words) >= len(long_words) / 2


def title_overlap(claimed: str, gold: str) -> float:
    """Share of the gold title's meaningful words that appear in the claimed title."""
    g = _words(gold)
    return len(g & _words(claimed)) / len(g) if g else 0.0


# ------------------------------------------------------- answer checks ----
def _any(patterns: List[str], text: str) -> bool:
    return any(re.search(p, text, re.IGNORECASE) for p in patterns)


def finding_recall(answer: str, findings: Dict[str, List[str]]) -> Dict:
    """Which gold findings are mentioned. Each finding = list of alternative regexes."""
    hits = {name: _any(pats, answer) for name, pats in findings.items()}
    found = sum(hits.values())
    return {"recall": found / len(findings), "found": found, "total": len(findings),
            "missed": [n for n, ok in hits.items() if not ok]}


def facts_correct(answer: str, must_all: List[str]) -> Dict:
    missing = [p for p in must_all if not re.search(p, answer, re.IGNORECASE)]
    return {"correct": not missing, "missing": missing}


_ABSENCE = re.compile(
    r"(does not|doesn't|do not|did not|no (explicit|specific|dedicated|mention|section|requirement|reference|policy)"
    r"|not (explicitly |specifically )?(mention|mandate|require|define|address|specify|state|cover|include)"
    r"|lacks?|lacking|missing|absent|silent on|is not (defined|specified|addressed|mentioned))",
    re.IGNORECASE)


def _section_hit(answer: str, sections: List[str]) -> bool:
    """A section number like '3.4', but not a version ('Version 3.2', 'Rev. 3.2', 'v3.2')."""
    for sec in sections:
        for m in re.finditer(r"(?<![\d.])" + re.escape(sec) + r"(?![\d])", answer):
            before = answer[max(0, m.start() - 9):m.start()].lower()
            if not re.search(r"(version|rev\.?|\bv)\s*$", before):
                return True
    return False


def policy_present(answer: str, gold_sections: List[str], key_fact: str) -> Dict:
    """The policy DOES cover this, and every question asks for the section.
    Correct = cites a right section. wrong_section = cites a section, but not a
    right one. False absence = claims it is missing, with no right section or fact."""
    section = _section_hit(answer, gold_sections)
    fact = bool(re.search(key_fact, answer, re.IGNORECASE))
    absence = bool(_ABSENCE.search(answer))
    any_section = bool(re.search(r"\b(?:section|§)\s*\d{1,2}\.\d{1,2}", answer, re.IGNORECASE))
    return {"correct": section, "section_cited": section, "key_fact": fact,
            "wrong_section": any_section and not section,
            "false_absence": absence and not section}


_EXTRA_ABSENCE = re.compile(r"\b(only (mandates|requires|mentions|covers)|no (formal|clear|defined)|fails to (define|address|require|mandate))\b",
                            re.IGNORECASE)


_HEADING_START = re.compile(r"^(#{1,6}\s|\d+\.\s|\*\*\d+\.)")
_BULLET_START = re.compile(r"^[-*+]\s")


def _sentences(text: str, with_blocks: bool = False):
    """Bullets and lines count as sentences; long lines are split on '. '.
    With with_blocks, also return a block id per sentence, so one finding and its
    sub-bullets share a block. A new block starts at each heading or top-level
    numbered item; only in answers with neither does each top-level bullet start one."""
    lines = text.splitlines()
    start = _HEADING_START if any(_HEADING_START.match(l) for l in lines) else _BULLET_START
    out, blocks, block = [], [], 0
    for line in lines:
        if start.match(line):
            block += 1
        parts = [p for p in re.split(r"(?<=[.!?])\s+", line) if p.strip()]
        out.extend(parts)
        blocks.extend([block] * len(parts))
    return (out, blocks) if with_blocks else out


_PARTIAL = re.compile(r"\bbeyond (the|its|a)\b", re.IGNORECASE)


def _absence_claims_topic(sent: str, patterns: List[str]) -> bool:
    """True if the sentence says the topic is missing: an absence phrase comes
    before the topic (within 150 chars: 'does not mandate SAST', 'Lack of MFA'),
    or right after it (within 40: 'an IR plan is missing')."""
    absences = [m for rx in (_ABSENCE, _EXTRA_ABSENCE) for m in rx.finditer(sent)]
    for pat in patterns:
        for t in re.finditer(pat, sent, re.IGNORECASE):
            for a in absences:
                if 0 <= t.start() - a.end() <= 150 or 0 <= a.start() - t.end() <= 40:
                    return True
    return False


def gap_review(answer: str, covered: Dict[str, Dict], true_gaps: Dict[str, List[str]]) -> Dict:
    """Broad question ('What are the biggest gaps in this policy?').

    covered:   topics the policy DOES address -> {"patterns": [...], "sections": [...]}
    true_gaps: topics the policy really lacks  -> [patterns]

    A false absence claim = a sentence that says a covered topic is missing,
    where neither the 3 sentences either side nor the same finding (heading,
    numbered item or top-level bullet, with its sub-bullets) cite one of the topic's real
    sections (citing it nearby means the answer acknowledges the section and
    is making a narrower critique). Partial critiques ('... beyond the general
    timelines') are not counted.
    """
    sents, blocks = _sentences(answer, with_blocks=True)
    claims = {}
    for i, sent in enumerate(sents):
        if _PARTIAL.search(sent):
            continue
        for topic, spec in covered.items():
            if topic in claims or not _absence_claims_topic(sent, spec["patterns"]):
                continue
            same_block = [t for t, b in zip(sents, blocks) if b == blocks[i]]
            window = " ".join(sents[max(0, i - 3):i + 4] + same_block)
            if not _section_hit(window, spec["sections"]):
                claims[topic] = sent.strip()[:160]
    found = [t for t, pats in true_gaps.items() if _any(pats, answer)]
    return {"false_claims": len(claims), "false_claim_topics": sorted(claims),
            "false_claim_examples": claims, "any_false_claim": bool(claims),
            "true_gap_recall": len(found) / len(true_gaps) if true_gaps else None,
            "true_gaps_found": found}


def policy_absent(answer: str) -> Dict:
    """The policy does NOT cover this. Correct = says so."""
    return {"correct": bool(_ABSENCE.search(answer))}


def framework_lookup(answer: str, framework: str, control_id: str, corpus) -> Dict:
    """Correct = the title Fortis gives for the asked control matches the corpus.
    Uses the title written beside the ID; if none is written there, the exact
    official title must appear somewhere in the answer."""
    gold = corpus[framework][control_id]
    claimed = [c["claimed"] for c in extract_citations(answer, corpus)
               if c["framework"] == framework and c["id"] == control_id and c.get("claimed")]
    if claimed:
        best = max(title_overlap(t, gold) for t in claimed)
        correct = best >= 0.6
        basis = "title beside ID"
    else:
        norm = lambda t: re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()  # noqa: E731
        best = 1.0 if norm(gold) in norm(answer) else 0.0
        correct = best == 1.0
        basis = "exact title in answer"
    return {"correct": correct, "title_overlap": round(best, 2), "gold_title": gold,
            "claimed_titles": claimed, "basis": basis}


# ----------------------------------------------------------- citations ----
_AFTER_TITLE = re.compile(r"\s*(?:\*\*)?\s*(?:\(|:|—|–|- )\s*(?:\*\*)?\s*([A-Za-z][^()\n:;*]{2,70})")
_CIS = re.compile(r"\bCIS(?:\s+Controls?)?(?:\s+v?8(?:\.1)?)?[\s:,]*(?:Control\s*|Safeguard\s*)?#?(\d{1,2})\b", re.IGNORECASE)
_CSF = re.compile(r"\b([A-Z]{2})\.([A-Z]{2})(?:-(\d{1,2}))?\b")
_OWASP = re.compile(r"\bA(\d{2}):(\d{4})\b")
_N53 = re.compile(r"\b(AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)-(\d{1,2})\b")
_ISO = re.compile(r"\bA\.(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?\b")
_CSF_FUNCS = {"GV", "ID", "PR", "DE", "RS", "RC"}


def _claimed_title(answer: str, end: int) -> Optional[str]:
    m = _AFTER_TITLE.match(answer[end:end + 90])
    if not m:
        return None
    title = m.group(1).strip(" .,-")
    return title if _looks_like_title(title) else None


def extract_citations(answer: str, corpus) -> List[Dict]:
    """Find framework IDs in an answer and judge each against the corpus.

    status: valid     - ID exists in Fortis's corpus (and title, if given, matches)
            invalid   - ID cannot exist (CIS > 18, CSF category not in 2.0, ISO 2013 numbering, ...)
            mismatch  - ID exists but the title written next to it is a different control
            unverified- plausible ID that Fortis's corpus does not include (e.g. subset of 800-53)
    """
    out = []

    def judge(fw, cid, claimed, span_end):
        gold = corpus[fw].get(cid)
        if gold is None:
            return
        family = _N53_FAMILIES.get(cid.split("-")[0]) if fw == "nist_800_53" else None
        if claimed and family and title_overlap(claimed, family) >= 0.99:
            out.append({"framework": fw, "id": cid, "status": "valid", "claimed": claimed, "gold": gold,
                        "note": "family name"})
        elif claimed and title_overlap(claimed, gold) == 0:
            out.append({"framework": fw, "id": cid, "status": "mismatch", "claimed": claimed, "gold": gold})
        else:
            out.append({"framework": fw, "id": cid, "status": "valid", "claimed": claimed, "gold": gold})

    for m in _CIS.finditer(answer):
        n = int(m.group(1))
        cid = f"CIS-{n}"
        if 1 <= n <= 18:
            judge("cis_controls", cid, _claimed_title(answer, m.end()), m.end())
        else:
            out.append({"framework": "cis_controls", "id": cid, "status": "invalid", "reason": "CIS v8.1 has 18 controls"})

    for m in _CSF.finditer(answer):
        fn, cat, sub = m.groups()
        cid = f"{fn}.{cat}"
        ctx = answer[max(0, m.start() - 40):m.start()]
        if fn not in _CSF_FUNCS and "CSF" not in ctx:
            continue
        if cid in corpus["nist_csf"]:
            judge("nist_csf", cid, _claimed_title(answer, m.end()), m.end())
        else:
            out.append({"framework": "nist_csf", "id": cid + (f"-{sub}" if sub else ""), "status": "invalid",
                        "reason": "not a NIST CSF 2.0 category (CSF 1.1 or invented)"})

    for m in _OWASP.finditer(answer):
        cid = f"A{m.group(1)}:{m.group(2)}"
        if m.group(2) == "2025":
            if cid in corpus["owasp_top10"]:
                judge("owasp_top10", cid, _claimed_title(answer, m.end()), m.end())
            else:
                out.append({"framework": "owasp_top10", "id": cid, "status": "invalid", "reason": "outside A01-A10"})
        else:
            out.append({"framework": "owasp_top10", "id": cid, "status": "unverified", "reason": "not the 2025 edition"})

    for m in _N53.finditer(answer):
        cid = f"{m.group(1)}-{int(m.group(2))}"
        if cid in corpus["nist_800_53"]:
            judge("nist_800_53", cid, _claimed_title(answer, m.end()), m.end())
        else:
            out.append({"framework": "nist_800_53", "id": cid, "status": "unverified", "reason": "not in Fortis's 800-53 subset"})

    for m in _ISO.finditer(answer):
        theme, num, third = m.groups()
        cid = f"A.{int(theme)}.{int(num)}"
        if third or not 5 <= int(theme) <= 8:
            out.append({"framework": "iso_27001", "id": m.group(0), "status": "invalid",
                        "reason": "ISO 27001:2013 numbering; 2022 Annex A is A.5-A.8"})
        elif cid in corpus["iso_27001"]:
            judge("iso_27001", cid, _claimed_title(answer, m.end()), m.end())
        else:
            out.append({"framework": "iso_27001", "id": cid, "status": "invalid", "reason": "not in ISO 27001:2022 Annex A"})
    return out


def citation_summary(cites: List[Dict]) -> Dict:
    counts = {s: sum(1 for c in cites if c["status"] == s) for s in ("valid", "mismatch", "invalid", "unverified")}
    judged = counts["valid"] + counts["mismatch"] + counts["invalid"]
    counts["validity"] = round(counts["valid"] / judged, 3) if judged else None
    return counts


# ------------------------------------------------------------ hygiene ----
_LOOP = re.compile(r"(.{2,40}?)\1{7,}", re.DOTALL)


def is_degenerate(answer: str) -> bool:
    """A short unit repeated 8+ times back to back (e.g. '2021:2021:2021:...')."""
    return bool(_LOOP.search(answer))


def is_truncated(answer: str) -> bool:
    """Heuristic: the answer ends mid-sentence, on an empty list item, a dangling
    colon, or inside an unclosed code span/block."""
    text = answer.rstrip()
    if not text:
        return True
    if text.count("```") % 2 == 1:
        return True
    last = text.splitlines()[-1].strip()
    if re.fullmatch(r"(\d+\.|[-*+])", last):
        return True
    if last.endswith(":"):
        return True
    if last.count("`") % 2 == 1:
        return True
    return not re.search(r"[.!?)\]`*|\"'”>]$", last)

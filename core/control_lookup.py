"""
Exact control-ID grounding (Stage 3 enhancement E1).

Problem (docs/02-validation/baseline.md): when a question names a control by
ID ("What is CIS Control 8?"), hybrid retrieval does not find it. Fortis stores
each control's description without its ID or title, so neither embeddings nor
BM25 can match "CIS 8". The model then answers from memory: 3/10 framework
lookups were correct, and it gave the same title for CIS 4, 6 and 8.

Fix: detect control IDs in the question with deterministic patterns and fetch
those entries directly from Fortis's own framework files. They are placed at
the top of the context, with their titles, as the authoritative reference.

Deterministic on purpose: no extra model call, no re-embedding of the store,
and every lookup can be unit-tested. Disable with FORTIS_EXACT_CONTROL_LOOKUP=0
to reproduce the baseline.
"""
import json
import os
import re
from functools import lru_cache
from typing import Dict, List, Tuple

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frameworks")

# Same framework names as core/frameworks/__init__.py, so context tags match.
_FILES = {
    "NIST_CSF": "nist_csf.json",
    "OWASP_TOP10": "owasp_top10.json",
    "CIS_CONTROLS": "cis_controls.json",
    "MITRE_ATTACK": "mitre_attack.json",
    "ISO_27001": "iso_27001.json",
    "PCI_DSS": "pci_dss.json",
    "NIST_800-53": "nist_800_53.json",
    "CWE_TOP25": "cwe_top25.json",
}

_N53_FAMILIES = "AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR"

# (framework, compiled pattern, function turning a match into the corpus id)
_PATTERNS: List[Tuple[str, "re.Pattern", object]] = [
    ("CIS_CONTROLS",
     re.compile(r"\bCIS(?:\s+Controls?)?(?:\s+v8(?:\.1)?)?[\s:,]*(?:Control\s*|Safeguard\s*)?#?(\d{1,2})\b(?!\.\d)",
                re.IGNORECASE),
     lambda m: f"CIS-{int(m.group(1))}"),
    ("OWASP_TOP10",
     re.compile(r"\bA(\d{1,2})(?::(2025))?\b(?!\.)"),
     lambda m: f"A{int(m.group(1)):02d}:2025"),
    ("NIST_CSF",
     re.compile(r"\b(GV|ID|PR|DE|RS|RC)\.([A-Z]{2})\b"),
     lambda m: f"{m.group(1)}.{m.group(2)}"),
    ("NIST_800-53",
     re.compile(rf"\b({_N53_FAMILIES})-(\d{{1,2}})\b"),
     lambda m: f"{m.group(1)}-{int(m.group(2))}"),
    ("ISO_27001",
     re.compile(r"\bA\.([5-8])\.(\d{1,2})\b(?!\.\d)"),
     lambda m: f"A.{m.group(1)}.{int(m.group(2))}"),
    ("MITRE_ATTACK",
     re.compile(r"\b(TA\d{4}|T\d{4})\b"),
     lambda m: m.group(1)),
    ("CWE_TOP25",
     re.compile(r"\bCWE-(\d{1,4})\b", re.IGNORECASE),
     lambda m: f"CWE-{int(m.group(1))}"),
    ("PCI_DSS",
     re.compile(r"\bPCI(?:\s+DSS)?(?:\s+v?4(?:\.0)?)?[^\n]{0,15}?\bReq(?:uirement)?\.?\s*(\d{1,2})\b", re.IGNORECASE),
     lambda m: f"Req{int(m.group(1))}"),
]


@lru_cache(maxsize=1)
def _corpus() -> Dict[str, Dict[str, Dict]]:
    out = {}
    for name, filename in _FILES.items():
        with open(os.path.join(_DIR, filename), encoding="utf-8") as f:
            out[name] = {entry["id"]: entry for entry in json.load(f)}
    return out


def title_of(entry: Dict) -> str:
    """Display title: 'title', else NIST CSF 'category', else CWE 'category'."""
    return entry.get("title") or entry.get("category") or ""


def find_control_ids(text: str) -> List[Tuple[str, str]]:
    """(framework, control_id) pairs named in the text that exist in the
    corpus, in order of first mention, without duplicates.

    OWASP 'A04' alone is ambiguous, so it only counts when 'OWASP' appears in
    the text or the ID carries ':2025'."""
    corpus = _corpus()
    found: List[Tuple[int, str, str]] = []
    has_owasp = "owasp" in text.lower()
    for framework, pattern, to_id in _PATTERNS:
        for m in pattern.finditer(text):
            if framework == "OWASP_TOP10" and not (has_owasp or m.group(2)):
                continue
            cid = to_id(m)
            if cid in corpus[framework]:
                found.append((m.start(), framework, cid))
    seen, ordered = set(), []
    for _, framework, cid in sorted(found):
        if (framework, cid) not in seen:
            seen.add((framework, cid))
            ordered.append((framework, cid))
    return ordered


def lookup(text: str, limit: int = 6) -> List[Dict]:
    """Corpus entries for the control IDs named in the text (at most `limit`)."""
    corpus = _corpus()
    out = []
    for framework, cid in find_control_ids(text)[:limit]:
        entry = corpus[framework][cid]
        out.append({"framework": framework, "control_id": cid, "title": title_of(entry),
                    "text": entry.get("text", ""), "version": entry.get("version", "")})
    return out


def format_entry(framework: str, control_id: str, title: str, text: str, version: str = "") -> str:
    """One context line, with the title (the baseline context omitted it)."""
    head = f"{framework} {control_id}"
    if title:
        head += f" — {title}"
    if version:
        head += f" ({version})"
    return f"[{head}] {text}"

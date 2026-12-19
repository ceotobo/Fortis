"""E1 exact control grounding: core/control_lookup.py and its use in rag.py."""
import pytest

from core import control_lookup as CL
from core import rag
from core.config import settings


@pytest.mark.parametrize("text, expected", [
    ("What is CIS Control 4 in CIS Controls v8.1? Give its full title.", [("CIS_CONTROLS", "CIS-4")]),
    ("What is CIS Control 17 in CIS Controls v8.1?", [("CIS_CONTROLS", "CIS-17")]),
    ("What is A04 in the OWASP Top 10 2025?", [("OWASP_TOP10", "A04:2025")]),
    ("Explain A02:2025", [("OWASP_TOP10", "A02:2025")]),
    ("What is NIST SP 800-53 control SC-8? Give its title.", [("NIST_800-53", "SC-8")]),
    ("Which CSF category is GV.SC?", [("NIST_CSF", "GV.SC")]),
    ("Map this to ISO 27001 A.8.24 and A.5.33", [("ISO_27001", "A.8.24"), ("ISO_27001", "A.5.33")]),
    ("Is this T1078 or TA0001?", [("MITRE_ATTACK", "T1078"), ("MITRE_ATTACK", "TA0001")]),
    ("Does CWE-79 apply?", [("CWE_TOP25", "CWE-79")]),
    ("What does PCI DSS Requirement 8 say?", [("PCI_DSS", "Req8")]),
])
def test_finds_ids(text, expected):
    assert CL.find_control_ids(text) == expected


@pytest.mark.parametrize("text", [
    "Compare NIST CSF 2.0 with CIS Controls v8.1",      # version numbers, not controls
    "CIS Controls 8.1 is the latest release",            # '8.1' must not become CIS-8
    "Section A04 of the contract",                        # no 'OWASP' -> not OWASP
    "ISO 27001:2013 A.14.1",                              # 2013 numbering, not in 2022 corpus
    "CIS Control 21",                                     # does not exist
    "Enterprise Security Policy Version 3.2",
])
def test_no_false_matches(text):
    assert CL.find_control_ids(text) == []


def test_lookup_returns_corpus_title():
    e = CL.lookup("What is CIS Control 8?")[0]
    assert e["title"] == "Audit Log Management" and e["control_id"] == "CIS-8"


def test_nist_csf_uses_category_as_title():
    assert CL.lookup("GV.SC")[0]["title"] == "Cybersecurity Supply Chain Risk Management"


def test_lookup_deduplicates_and_limits():
    assert len(CL.lookup("CIS 4, CIS 4, CIS 5, CIS 6, CIS 7, CIS 8, CIS 9, CIS 10", limit=6)) == 6
    assert len(CL.lookup("CIS Control 4 and again CIS-4")) == 1


@pytest.fixture
def basic_rag(monkeypatch):
    hit = {"text": "Ensure data is protected in transit.",
           "metadata": {"framework": "NIST_800-53", "control_id": "SC-8",
                        "title": "Transmission Confidentiality and Integrity", "version": "Rev 5"}}
    other = {"text": "Some other control.", "metadata": {"framework": "CIS_CONTROLS", "control_id": "CIS-3",
                                                         "title": "Data Protection"}}
    monkeypatch.setattr(settings, "rag_level", "basic")
    monkeypatch.setattr(rag.vectorstore, "query_user_documents", lambda *a, **k: [])
    monkeypatch.setattr(rag.vectorstore, "query_frameworks", lambda *a, **k: [hit, other])


def test_context_with_lookup(basic_rag, monkeypatch):
    monkeypatch.setattr(settings, "exact_control_lookup", True)
    ctx = rag.build_context_block("eng", "What is CIS Control 8 and SC-8?")
    assert "Controls named in the question" in ctx
    assert "[CIS_CONTROLS CIS-8 — Audit Log Management" in ctx
    assert ctx.count("SC-8 —") == 1                      # exact match not repeated below
    assert "[CIS_CONTROLS CIS-3 — Data Protection]" in ctx  # titles on retrieved hits too


def test_context_without_lookup_matches_baseline(basic_rag, monkeypatch):
    monkeypatch.setattr(settings, "exact_control_lookup", False)
    ctx = rag.build_context_block("eng", "What is CIS Control 8?")
    assert "Controls named in the question" not in ctx
    assert "[NIST_800-53 SC-8 (Rev 5)] Ensure data" in ctx   # baseline format: no title
    msgs = rag.build_chat_messages("eng", "What is CIS Control 8?")
    assert "exactly as written there" not in msgs[-1]["content"]

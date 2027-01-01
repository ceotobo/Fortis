"""E2: whole-document review for coverage and gap questions (S2-F08)."""
import os

import pytest
from fastapi.testclient import TestClient

from core import rag, whole_doc
from core.config import settings
from core.whole_doc import _strip_overlap, needs_whole_document

POLICY = os.path.join(os.path.dirname(__file__), "..", "..", "training", "sample-lab-docs",
                      "large-policy-document.txt")


# ---- which questions need the whole document ---------------------------------

@pytest.mark.parametrize("q", [
    # phrasings NOT in the fortis_eval dataset
    "What does our policy lack?",
    "Give me an overall assessment of the document.",
    "Does the standard mention encryption at rest?",
    "Which areas are not covered by this procedure?",
    "Summarise the entire policy for the board.",
    "Are there any weaknesses in how incidents are handled?",
    "Does this policy set out who approves exceptions?",
    "Which requirements does the policy fail to define?",
])
def test_coverage_and_gap_questions_use_the_whole_document(q):
    assert needs_whole_document(q)


@pytest.mark.parametrize("q", [
    "What SSH version is configured on the firewall?",
    "What is the hostname of the firewall?",
    "What is CIS Control 4 in CIS Controls v8.1?",
    "How often must backup restoration be tested under this policy?",
    "Which CloudTrail actions does the IAM policy allow?",
    "List the core functions of NIST CSF 2.0.",
])
def test_narrow_lookups_keep_normal_retrieval(q):
    assert not needs_whole_document(q)


def test_ingestion_labels_are_removed_before_joining():
    from core.whole_doc import _strip_header
    assert _strip_header("[From policy.txt]\nSection 1") == "Section 1"
    assert _strip_header("[From deck.pdf — pages 3-4]\nText") == "Text"
    assert _strip_header("No label here") == "No label here"


def test_overlap_between_chunks_is_removed():
    a = "Section 3. Access control. MFA is required for all remote access to systems."
    b = "MFA is required for all remote access to systems. Section 4. Data protection."
    assert _strip_overlap(a, b) == "Section 4. Data protection."
    assert _strip_overlap("no overlap here at all, really", "completely different text") == \
        "completely different text"


# ---- end to end with the real policy file ------------------------------------

@pytest.fixture
def policy_engagement():
    from server.app import app
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "T", "engagement_name": "e2 policy"}).json()
        with open(POLICY, "rb") as f:
            r = c.post("/upload", data={"engagement_id": eng["id"]},
                       files={"file": ("large-policy-document.txt", f.read(), "text/plain")})
        assert r.status_code == 200, r.text
        yield eng["id"]
        c.delete(f"/engagements/{eng['id']}")


def _prompt(eng_id, question):
    return rag.build_chat_messages(eng_id, question)[-1]["content"]


def test_gap_question_gets_every_section_of_the_policy(policy_engagement):
    prompt = _prompt(policy_engagement, "Review this policy and list anything important that is missing.")
    assert "=== Complete uploaded documents (every section, in order) ===" in prompt
    original = open(POLICY, encoding="utf-8").read()
    # S2-F08: sections 7 and 8 (SAST/DAST, SBOM, incident response) were among
    # the unretrieved chunks; every heading must now be present.
    headings = [line.strip() for line in original.splitlines() if line.strip()[:3].rstrip(".").isdigit()]
    assert headings and all(h in prompt for h in headings)
    assert whole_doc.FULL_INSTRUCTION.strip() in prompt


def test_document_text_is_not_duplicated_by_chunk_overlap(policy_engagement):
    prompt = _prompt(policy_engagement, "What are the biggest security gaps in this policy?")
    original = open(POLICY, encoding="utf-8").read()
    doc_part = prompt.split("[large-policy-document.txt — complete]")[1].split("\n\n===")[0]
    assert len(doc_part) < len(original) * 1.1


def test_narrow_question_keeps_retrieval(policy_engagement):
    prompt = _prompt(policy_engagement, "How often must backup restoration be tested under this policy?")
    assert "Retrieved excerpts" in prompt
    assert "Complete uploaded documents" not in prompt


def test_too_long_documents_fall_back_to_excerpts_with_a_warning(policy_engagement, monkeypatch):
    monkeypatch.setattr(settings, "whole_doc_budget_tokens", 500)
    prompt = _prompt(policy_engagement, "What are the biggest security gaps in this policy?")
    assert "Retrieved excerpts" in prompt
    assert whole_doc.PARTIAL_INSTRUCTION.strip() in prompt


def test_switch_off_restores_the_old_behaviour(policy_engagement, monkeypatch):
    monkeypatch.setattr(settings, "whole_doc_review", False)
    prompt = _prompt(policy_engagement, "What are the biggest security gaps in this policy?")
    assert "Complete uploaded documents" not in prompt
    assert "not found in the excerpts" not in prompt


def test_no_uploads_means_no_excerpt_warning():
    from server.app import app
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "T", "engagement_name": "e2 empty"}).json()
        prompt = _prompt(eng["id"], "Which ISO 27001 control covers cryptography?")
        c.delete(f"/engagements/{eng['id']}")
    assert "Complete uploaded documents" not in prompt
    assert whole_doc.PARTIAL_INSTRUCTION.strip() not in prompt


def test_whole_document_prompt_fits_the_context_window(policy_engagement):
    from core.token_utils import count_tokens
    msgs = rag.build_chat_messages(policy_engagement, "Review this policy and list anything important that is missing.")
    assert sum(count_tokens(m["content"]) for m in msgs) + 2048 <= settings.n_ctx

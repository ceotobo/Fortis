"""S2-F07: one analysis, every format. FT-11 got 9, 8 and 9 findings for the
DOCX, PPTX and PDF of the same engagement because each format re-ran the LLM."""
import os
import random

import pytest
from fastapi.testclient import TestClient

from core import report_cache
from core.reports.schema import Finding, SecurityReport


@pytest.fixture
def app_client(monkeypatch):
    """App with a fake, deliberately non-deterministic analysis: each call
    returns a different number of findings, like the real model (FT-11)."""
    import core.routers.report as report_router
    from server.app import app

    calls = {"n": 0}

    async def fake_analysis(engagement_id, focus_text=""):
        calls["n"] += 1
        n = random.Random(calls["n"]).randint(6, 10) + calls["n"]  # differs every call
        return SecurityReport(
            title="Review", client_context="c", scope="s", executive_summary="e",
            findings=[Finding(title=f"F{i}", severity="Medium", description="d", evidence="e",
                              remediation="r") for i in range(n)],
            overall_risk_rating="Medium", recommendations_summary=[])

    monkeypatch.setattr(report_router, "generate_security_report", fake_analysis)
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "T", "engagement_name": f"cache {random.random()}"}).json()
        yield c, eng["id"], calls


def upload(c, eng_id, text, name="firewall-config.txt"):
    r = c.post("/upload", data={"engagement_id": eng_id}, files={"file": (name, text.encode(), "text/plain")})
    assert r.status_code == 200, r.text


def report(c, eng_id, fmt, **extra):
    r = c.post("/report/generate", json={"engagement_id": eng_id, "format": fmt, **extra})
    assert r.status_code == 200, r.text
    return r.json()


def test_all_three_formats_share_one_analysis(app_client):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\ntelnet enabled\n")
    results = [report(c, eng, fmt) for fmt in ("docx", "pptx", "pdf")]
    assert calls["n"] == 1
    assert len({r["findings_count"] for r in results}) == 1
    assert [r["reused_analysis"] for r in results] == [False, True, True]


def test_changed_document_content_triggers_new_analysis(app_client):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx")
    upload(c, eng, "permit ip any any\nssh v1 enabled\n")          # same name, new content
    assert report(c, eng, "pdf")["reused_analysis"] is False
    assert calls["n"] == 2


def test_new_document_triggers_new_analysis(app_client):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx")
    upload(c, eng, '{"Statement": [{"Effect": "Allow", "Action": "*"}]}', name="iam-policy.json")
    report(c, eng, "docx")
    assert calls["n"] == 2


def test_different_focus_and_refresh_trigger_new_analysis(app_client):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx")
    report(c, eng, "docx", focus_instructions="PCI DSS only")
    assert calls["n"] == 2
    report(c, eng, "docx", focus_instructions="PCI DSS only", refresh=True)
    assert calls["n"] == 3


def test_model_change_triggers_new_analysis(app_client, monkeypatch):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx")
    monkeypatch.setattr(report_cache, "_model_name", lambda: "Llama-3.1-8B-Q3_K_M.gguf")
    report(c, eng, "docx")
    assert calls["n"] == 2


def test_placeholder_reports_are_never_saved(app_client, monkeypatch):
    from core import report_intent
    c, eng, calls = app_client
    monkeypatch.setattr(report_intent, "is_stub_backend", lambda: True)
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx", allow_stub=True)
    report(c, eng, "pdf", allow_stub=True)
    assert calls["n"] == 2
    assert not os.path.exists(report_cache._path(eng))


def test_deleting_the_engagement_deletes_its_saved_analysis(app_client):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx")
    assert os.path.exists(report_cache._path(eng))
    assert c.delete(f"/engagements/{eng}").status_code == 200
    assert not os.path.exists(report_cache._path(eng))


def test_corrupt_saved_analysis_is_ignored(app_client):
    c, eng, calls = app_client
    upload(c, eng, "permit ip any any\n")
    report(c, eng, "docx")
    with open(report_cache._path(eng), "w") as f:
        f.write("{not json")
    assert report(c, eng, "pdf")["reused_analysis"] is False
    assert calls["n"] == 2


def test_chat_reply_says_the_analysis_was_reused():
    from core.report_intent import format_report_reply
    base = {"engagement": {"client_name": "A", "engagement_name": "B"}, "format": "pdf",
            "findings_count": 9, "overall_risk_rating": "High", "download_url": "/x"}
    assert "Same analysis" in format_report_reply({**base, "reused_analysis": True, "analysed_at": "t"}, False)
    assert "Same analysis" not in format_report_reply({**base, "reused_analysis": False}, False)

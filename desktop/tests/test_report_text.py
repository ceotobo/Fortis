"""S2-F06 and S2-F16: report text must reach DOCX, PPTX and PDF unchanged."""
import pytest
from docx import Document
from pptx import Presentation

from core.reports import pdf_report
from core.reports.docx_report import render_docx
from core.reports.pptx_report import render_pptx
from core.reports.schema import Finding, SecurityReport
from core.reports.text import pdf_markup, unescape_model_text


# ---- unescape_model_text ---------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("line one\\nline two", "line one\nline two"),
    ("a\\r\\nb", "a\nb"),
    ("col1\\tcol2", "col1\tcol2"),
    ("no escapes here", "no escapes here"),
    ("real\nnewline already", "real\nnewline already"),
])
def test_double_escaped_breaks_are_undone(raw, expected):
    assert unescape_model_text(raw) == expected


@pytest.mark.parametrize("raw", [
    r"Log written to C:\new\temp\log.txt",       # Windows path containing \n and \t
    r"regex ^\d+\n$ matched",                    # regex with other escapes
    r"share \\fileserver\new",                   # UNC path
])
def test_paths_and_regexes_are_left_alone(raw):
    assert unescape_model_text(raw) == raw


def test_non_strings_pass_through():
    assert unescape_model_text(None) is None


# ---- pdf_markup ------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "<VirtualHost *:80> allows http",
    "ACL: permit <any> to <dmz>",
    "admin & root share keys",
    "x < 5 and y > 3",
])
def test_pdf_keeps_angle_brackets_and_ampersands(text):
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph
    assert Paragraph(pdf_markup(text), getSampleStyleSheet()["BodyText"]).getPlainText() == text


def test_pdf_keeps_line_breaks():
    assert pdf_markup("one\ntwo") == "one<br/>two"


# ---- end to end: build real report files -----------------------------------

EVIDENCE_RAW = "Line 12: <VirtualHost *:80>\\nLine 13: permit <any> to <dmz> & log"
EVIDENCE = "Line 12: <VirtualHost *:80>\nLine 13: permit <any> to <dmz> & log"


@pytest.fixture
def report():
    return SecurityReport(
        title="Firewall review",
        client_context="Context\\nsecond line",
        scope="Scope",
        executive_summary="Summary & next steps",
        findings=[Finding(title="HTTP allowed", severity="High", description="Plain HTTP\\nis allowed",
                          evidence=EVIDENCE_RAW, remediation="Redirect to HTTPS")],
        overall_risk_rating="High",
        recommendations_summary=["Use <TLS 1.2+>\\nonly"],
    )


def test_schema_normalises_once(report):
    assert report.findings[0].evidence == EVIDENCE
    assert report.client_context == "Context\nsecond line"
    assert report.recommendations_summary == ["Use <TLS 1.2+>\nonly"]


def test_docx_has_no_literal_backslash_n(report, tmp_path):
    path = render_docx(report, str(tmp_path / "r.docx"))
    text = "\n".join(p.text for p in Document(path).paragraphs)
    assert "\\n" not in text
    assert "<VirtualHost *:80>" in text and "permit <any> to <dmz>" in text


def test_pptx_has_no_literal_backslash_n(report, tmp_path):
    path = render_pptx(report, str(tmp_path / "r.pptx"))
    text = "\n".join(sh.text_frame.text for s in Presentation(path).slides for sh in s.shapes
                     if sh.has_text_frame)
    assert "\\n" not in text


def test_pdf_evidence_is_not_silently_dropped(report, tmp_path, monkeypatch):
    captured = []
    real = pdf_report.SimpleDocTemplate

    class Capture(real):
        def build(self, story, *a, **k):
            captured.extend(story)
            return super().build(story, *a, **k)

    monkeypatch.setattr(pdf_report, "SimpleDocTemplate", Capture)
    pdf_report.render_pdf(report, str(tmp_path / "r.pdf"))
    text = "\n".join(f.getPlainText() for f in captured if hasattr(f, "getPlainText"))
    assert "<VirtualHost *:80>" in text
    assert "permit <any> to <dmz> & log" in text
    assert "Summary & next steps" in text

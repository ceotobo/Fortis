"""S2-F17: a report must not fail because one finding maps to a framework
outside the original three. Seen on 30 Dec: /report pdf on an Apache config
failed with "findings.1.framework Input should be 'NIST_CSF', 'OWASP_TOP10'
or 'CIS_CONTROLS' ... input_value='NIST_800-53'"."""
import pytest

from core.reports.schema import FRAMEWORKS, SecurityReport, normalise_framework


def report_with(framework, control_id="SC-8"):
    return {
        "title": "Apache review", "client_context": "c", "scope": "s", "executive_summary": "e",
        "overall_risk_rating": "High", "recommendations_summary": ["r"],
        "findings": [
            {"title": "Directory listing on", "severity": "Medium", "description": "d",
             "evidence": "Options Indexes", "remediation": "Remove Indexes",
             "framework": "CIS_CONTROLS", "control_id": "4.1"},
            {"title": "No HTTPS redirect", "severity": "High", "description": "d",
             "evidence": "<VirtualHost *:80>", "remediation": "Redirect to HTTPS",
             "framework": framework, "control_id": control_id},
        ],
    }


def test_the_exact_failing_report_now_validates():
    r = SecurityReport.model_validate(report_with("NIST_800-53"))
    assert r.findings[1].framework == "NIST_800-53" and r.findings[1].control_id == "SC-8"


def test_schema_accepts_every_framework_fortis_ships():
    from core.frameworks import _FILES
    assert set(FRAMEWORKS) == set(_FILES), "schema and core/frameworks are out of step"


@pytest.mark.parametrize("written,key", [
    ("NIST SP 800-53", "NIST_800-53"), ("nist 800-53", "NIST_800-53"),
    ("ISO/IEC 27001", "ISO_27001"), ("MITRE ATT&CK", "MITRE_ATTACK"),
    ("OWASP Top 10", "OWASP_TOP10"), ("PCI DSS", "PCI_DSS"), ("SOC 2", "SOC_2"),
    ("CWE Top 25", "CWE_TOP25"), ("nist_csf", "NIST_CSF"),
])
def test_common_spellings_are_normalised(written, key):
    assert normalise_framework(written) == key
    assert SecurityReport.model_validate(report_with(written)).findings[1].framework == key


def test_unknown_framework_keeps_the_finding_and_drops_only_the_mapping():
    r = SecurityReport.model_validate(report_with("Made-up Standard 9000", "X.1"))
    assert len(r.findings) == 2
    assert r.findings[1].title == "No HTTPS redirect"
    assert r.findings[1].framework is None and r.findings[1].control_id is None
    assert r.findings[0].framework == "CIS_CONTROLS"   # other findings untouched


def test_report_prompt_lists_every_framework():
    import core.analysis as a
    for prompt in (a.FLAT_SYSTEM_PROMPT, a.REDUCE_SYSTEM_PROMPT):
        for key in FRAMEWORKS:
            assert f'"{key}"' in prompt


def test_all_three_formats_render_a_mixed_framework_report(tmp_path):
    from core.reports.docx_report import render_docx
    from core.reports.pdf_report import render_pdf
    from core.reports.pptx_report import render_pptx
    r = SecurityReport.model_validate(report_with("NIST_800-53"))
    for render, ext in ((render_docx, "docx"), (render_pptx, "pptx"), (render_pdf, "pdf")):
        out = render(r, str(tmp_path / f"r.{ext}"))
        assert (tmp_path / f"r.{ext}").stat().st_size > 0, out

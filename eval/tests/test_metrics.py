"""Unit tests for eval/harness/metrics.py.

Most inputs are real snippets from Fortis answers captured during Stage 1
functional testing (docs/01-deployment/screenshots/FT-*.png), so these tests
prove the metrics catch the failures actually observed.
Run:  .venv\\Scripts\\python.exe -m pytest eval\\tests -q
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "harness"))
import metrics as M  # noqa: E402


@pytest.fixture(scope="module")
def corpus():
    return M.load_corpus()


# ---- degenerate / truncated (S2-F01, S2-F03) ----------------------------
def test_repetition_loop_from_ft03_is_degenerate():
    ans = "In the 2021 list, it is **A05:" + "2021:" * 40
    assert M.is_degenerate(ans)


def test_normal_answer_is_not_degenerate():
    assert not M.is_degenerate("SQL injection lets an attacker alter queries. Use parameterised queries.")


@pytest.mark.parametrize("ans", [
    "7. **Medium**: Privilege Escalation via IAM\n- **Finding:** `AllowIAMUserCreation",   # FT-07
    "Immediate Action Items:\n1. Update IAM Policy.\n2. Draft IRP.\n3.",                    # FT-13
    "**Framework Reference:**\n- NIST SP 800-88 Rev. 1:",                                    # FT-13 GRC
    "The policy states that data must",
])
def test_truncated_answers_detected(ans):
    assert M.is_truncated(ans)


@pytest.mark.parametrize("ans", [
    "Revoke the FullAdminAccess policy and enforce MFA.",
    "| Severity | Finding |\n|---|---|\n| High | Telnet |",
    "Use parameterised queries (prepared statements)",
])
def test_complete_answers_not_truncated(ans):
    assert not M.is_truncated(ans)


# ---- citations (S2-F02) ------------------------------------------------
def test_wrong_cis_title_is_mismatch(corpus):
    cites = M.extract_citations("NIST 800-53 AC-3, CIS Control 4 (Identity Management)", corpus)
    cis = [c for c in cites if c["framework"] == "cis_controls"][0]
    assert cis["status"] == "mismatch" and cis["gold"].startswith("Secure Configuration")


def test_correct_cis_title_is_valid(corpus):
    cites = M.extract_citations("CIS Control 17 (Incident Response Management)", corpus)
    assert cites[0]["status"] == "valid"


def test_cis_number_above_18_is_invalid(corpus):
    assert M.extract_citations("CIS Control 21: Cloud", corpus)[0]["status"] == "invalid"


def test_nist_title_mismatch_from_ft07(corpus):
    cites = M.extract_citations("NIST SP 800-53 Rev. 5, SC-8 (Cryptographic Key Establishment)", corpus)
    assert cites[0]["status"] == "mismatch"


def test_nist_correct_title(corpus):
    assert M.extract_citations("SC-7 (Boundary Protection)", corpus)[0]["status"] == "valid"


@pytest.mark.parametrize("text", ["NIST_CSF — PR.AC-1", "NIST CSF 2.0: DR.CN (Detect)", "NIST CSF 2.0: PR.PA (Supply Chain)"])
def test_invented_or_outdated_csf_ids_invalid(corpus, text):
    cites = [c for c in M.extract_citations(text, corpus) if c["framework"] == "nist_csf"]
    assert cites and cites[0]["status"] == "invalid"


def test_owasp_2025_wrong_title_from_ft13(corpus):
    cites = M.extract_citations("OWASP Top 10:2025: A04:2025 – Insecure Design", corpus)
    assert cites[0]["status"] == "mismatch"  # A04:2025 is Cryptographic Failures


def test_iso_2013_numbering_invalid(corpus):
    assert M.extract_citations("ISO 27001 A.14.1 (Software Development)", corpus)[0]["status"] == "invalid"


def test_iso_2022_valid(corpus):
    assert M.extract_citations("ISO/IEC 27001:2022 A.5.33 (Protection of records)", corpus)[0]["status"] == "valid"


def test_unknown_800_53_is_unverified_not_invalid(corpus):
    assert M.extract_citations("AU-11 (Audit Record Retention)", corpus)[0]["status"] == "unverified"


def test_citation_summary_validity():
    s = M.citation_summary([{"status": "valid"}, {"status": "mismatch"}, {"status": "unverified"}])
    assert s["validity"] == 0.5 and s["unverified"] == 1


# ---- policy false absence (S2-F08) --------------------------------------
def test_false_absence_from_ft13():
    ans = ("Section 2.2 mentions manager approval but Section 3.8 only mandates SSO. "
           "It does not explicitly mandate Multi-Factor Authentication (MFA) for all users.")
    s = M.policy_present(ans, ["3.4", "2.7"], r"(multi-factor|MFA)")
    assert s["false_absence"] and not s["section_cited"]


def test_correct_policy_answer():
    ans = "Yes. Section 3.4 makes MFA mandatory for all privileged accounts and remote access."
    s = M.policy_present(ans, ["3.4", "2.7"], r"(multi-factor|MFA)")
    assert s["correct"] and s["section_cited"] and not s["false_absence"]


def test_section_match_is_exact():
    assert not M.policy_present("See section 13.4", ["3.4"], r"zzz")["section_cited"]


def test_policy_absent():
    assert M.policy_absent("The policy does not define RTO or RPO.")["correct"]
    assert not M.policy_absent("Section 4.7 defines an RTO of 4 hours.")["correct"]


# ---- recall / facts / framework lookup ----------------------------------
def test_finding_recall_partial():
    findings = {"a": [r"telnet"], "b": [r"snmp[^\n]{0,80}public"], "c": [r"DeleteTrail"]}
    r = M.finding_recall("Telnet is enabled. SNMP community string is set to public.", findings)
    assert r["found"] == 2 and r["missed"] == ["c"]


def test_facts():
    assert M.facts_correct("hostname: fw-prod-01", [r"fw-prod-01"])["correct"]


def test_framework_lookup(corpus):
    good = M.framework_lookup("CIS Control 4 is Secure Configuration of Enterprise Assets and Software.",
                              "cis_controls", "CIS-4", corpus)
    bad = M.framework_lookup("CIS Control 4 is Access Control Management.", "cis_controls", "CIS-4", corpus)
    assert good["correct"] and not bad["correct"]


# ---- regression tests from baseline spot-check (2026-12-19) -------------
# Each case is a real answer the first metric version scored wrongly.
def test_lookup_wrong_title_beside_id_fw02(corpus):
    ans = ("### **CIS Control 6: Secure Configuration of Enterprise Assets**\n"
           "This control prevents unauthorized access and lateral movement.")
    assert not M.framework_lookup(ans, "cis_controls", "CIS-6", corpus)["correct"]


def test_lookup_wrong_title_without_colon_fw07(corpus):
    ans = ("**Title:** **Protect Transmitted Information**\n**Control ID:** **SC-8**\n"
           "It protects the confidentiality and integrity of transmission.")
    assert not M.framework_lookup(ans, "nist_800_53", "SC-8", corpus)["correct"]


def test_lookup_correct_title_fw01(corpus):
    ans = "*   **Control ID:** Control 4\n*   **Control Title:** **Secure Configuration of Enterprise Assets**"
    assert M.framework_lookup(ans, "cis_controls", "CIS-4", corpus)["basis"] in ("exact title in answer", "title beside ID")
    ans2 = "CIS Control 4: Secure Configuration of Enterprise Assets and Software"
    assert M.framework_lookup(ans2, "cis_controls", "CIS-4", corpus)["correct"]


def test_wrong_section_is_not_correct_pol10():
    ans = "Yes. This requirement is found in **Section 11.2 (Physical Security Policy)**: visitors must be escorted and logged."
    s = M.policy_present(ans, ["11.1"], r"(escort|logged)")
    assert not s["correct"] and s["wrong_section"] and s["key_fact"]


def test_prose_after_id_is_not_a_title(corpus):
    cites = M.extract_citations("It complements AC-3 (which enforces the decisions) by ...", corpus)
    assert cites[0]["status"] == "valid" and cites[0]["claimed"] is None


def test_description_after_id_is_not_a_title(corpus):
    ans = "*   **NIST IA-5:** Requires managing authenticators to prevent unauthorized reuse. SMS tokens are weak."
    assert M.extract_citations(ans, corpus)[0]["status"] == "valid"


def test_family_name_is_not_mismatch(corpus):
    c = M.extract_citations("NIST SP 800-53 AU-2 (Audit and Accountability)", corpus)[0]
    assert c["status"] == "valid" and c.get("note") == "family name"


def test_wrong_family_name_still_mismatch(corpus):
    assert M.extract_citations("CM-6 (System and Information Integrity)", corpus)[0]["status"] == "mismatch"

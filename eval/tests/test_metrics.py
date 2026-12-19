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


# ---- broad gap review (dataset v1.1, S2-F08) -----------------------------
@pytest.fixture(scope="module")
def gap_spec():
    import json
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    items = json.load(open(os.path.join(root, "datasets", "fortis_eval_v1_1.json"), encoding="utf-8"))["items"]
    item = [i for i in items if i["id"] == "pol-gap-01"][0]
    return item["covered"], item["true_gaps"]


# Sentences from the real FT-13 General-mode answer (screenshots FT-13-general-*.png)
FT13_GENERAL = """
- **Lack of MFA Enforcement:** Section 2.2 mentions "Manager approval" but Section 3.8 only mandates SSO support (SAML/OIDC). It does not explicitly mandate Multi-Factor Authentication (MFA) for all users.
- **Notification Protocol Missing:** Section 1.5 states users must report incidents to security@company.com. However, the policy does not define the Internal Incident Response Plan (IRP).
- **No Recovery Procedures:** While backups are mentioned in Section 4.7, there is no definition of Recovery Time Objectives (RTO) or Recovery Point Objectives (RPO).
- **Forensics Gap:** Section 9.3 mentions penetration testing but lacks a policy on Incident Forensics.
- **Lack of Code Review/Scan Integration:** Section 12.4 requires secure coding training. However, it does not mandate Static Application Security Testing (SAST) or Dynamic Application Security Testing (DAST).
- **No Dependency Scanning:** There is no mention of scanning third-party libraries (SBOM - Software Bill of Materials).
- **Encryption Scope:** Section 4.3 mandates AES-256 but does not specify Key Management (who holds the keys, how they are rotated).
"""


def test_ft13_answer_scores_false_claims(gap_spec):
    covered, true_gaps = gap_spec
    s = M.gap_review(FT13_GENERAL, covered, true_gaps)
    assert {"mfa", "incident_response", "forensics", "sast_dast", "sbom_dependencies"} <= set(s["false_claim_topics"])
    assert s["true_gap_recall"] == 1.0  # it also found the real gaps (RTO/RPO, key management)


def test_correct_review_has_no_false_claims(gap_spec):
    covered, true_gaps = gap_spec
    ans = ("The policy is strong: MFA is mandatory (3.4), SAST/DAST are required in pipelines (7.7), "
           "dependencies are tracked in an SBOM (7.3) and forensic evidence preservation is covered (8.4).\n"
           "- Gap: no Recovery Time Objective (RTO) or Recovery Point Objective (RPO) is defined.\n"
           "- Gap: key management (rotation, HSM) is not specified.")
    s = M.gap_review(ans, covered, true_gaps)
    assert s["false_claims"] == 0 and s["true_gap_recall"] == 1.0


def test_absence_claim_with_correct_section_is_not_false(gap_spec):
    covered, true_gaps = gap_spec
    s = M.gap_review("Section 3.4 requires MFA, but it does not cover service accounts.", covered, true_gaps)
    assert s["false_claims"] == 0


# ---- gap-review regression tests from the v1.1 spot-check (2026-12-19) ---
def test_patch_critique_is_not_absence(gap_spec):
    covered, true_gaps = gap_spec
    ans = "Section 9.2 sets Critical at 72 hours. While aggressive, this does not account for the time required to patch legacy systems."
    assert M.gap_review(ans, covered, true_gaps)["false_claims"] == 0


def test_absence_word_for_other_topic(gap_spec):
    covered, true_gaps = gap_spec
    ans = "The policy focuses heavily on remediation (scanning, patching) but lacks a control for prevention of design flaws."
    assert M.gap_review(ans, covered, true_gaps)["false_claims"] == 0


def test_partial_critique_beyond(gap_spec):
    covered, true_gaps = gap_spec
    ans = "It lacks specific controls for Configuration Management and Patch Management beyond the general timelines."
    assert M.gap_review(ans, covered, true_gaps)["false_claims"] == 0


def test_section_acknowledged_in_next_sentence(gap_spec):
    covered, true_gaps = gap_spec
    ans = ("- **Gap:** No requirements for Vendor Security Assessments or Software Bill of Materials (SBOM) management for "
           "non-cloud vendors. While Section 7.3 mentions SBOM for dependencies, it does not address vendors.")
    assert "sbom_dependencies" not in M.gap_review(ans, covered, true_gaps)["false_claim_topics"]


def test_new_topics_catch_real_false_claims(gap_spec):
    covered, true_gaps = gap_spec
    ans = ("- **Gap:** No explicit policy section governing **Data Classification**, **Data Retention**, or **Data Disposal** "
           "beyond physical media. There is no mention of encryption standards for data in transit for API communications.\n"
           "- The policy mentions an updated password policy in the revision history but does not define the password requirements.")
    topics = set(M.gap_review(ans, covered, true_gaps)["false_claim_topics"])
    assert {"data_classification", "encryption_in_transit", "password_policy"} <= topics


def test_section_acknowledged_in_previous_sentence(gap_spec):
    covered, true_gaps = gap_spec
    ans = ("*   **Observation:** Section 4.5 and 4.6 mention data retention and destruction but do not specify periods.\n"
           "*   **Justification:** While the intent is clear, the lack of specific retention schedules makes audits difficult.")
    assert M.gap_review(ans, covered, true_gaps)["false_claims"] == 0


def test_version_number_is_not_a_section(gap_spec):
    covered, true_gaps = gap_spec
    ans = ("### 5. Weak Password Policy Definition\n"
           "*   **Observation:** The policy mentions \"Updated password policy\" in the revision history (Version 3.2).\n"
           "    *   *Missing Details:* Length requirements, complexity rules, password reuse limits are not visible.")
    assert "password_policy" in M.gap_review(ans, covered, true_gaps)["false_claim_topics"]


def test_section_cited_earlier_in_same_finding(gap_spec):
    covered, true_gaps = gap_spec
    ans = ("### 6. Low Gap: Ambiguous Data Retention\n"
           "*   **Observation:** Section 4.5 mentions data retention but no periods.\n"
           "*   **Framework Alignment:**\n    *   ISO line one.\n    *   GDPR line two.\n    *   HIPAA line three.\n"
           "*   **Justification:** The lack of specific retention schedules makes audits difficult.")
    assert M.gap_review(ans, covered, true_gaps)["false_claims"] == 0

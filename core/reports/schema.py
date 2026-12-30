import logging
import re
from typing import Dict, List, Literal, Optional, get_args
from pydantic import BaseModel, Field, field_validator, model_validator

from .text import unescape_model_text

logger = logging.getLogger(__name__)

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Informational"]
# S2-F17: every framework Fortis ships (core/frameworks/_FILES). The report
# prompt offers controls from all of them as mapping context, so accepting only
# three made the whole report fail when the model chose e.g. NIST_800-53.
# A test keeps this list in step with core/frameworks.
FrameworkName = Literal[
    "NIST_CSF", "OWASP_TOP10", "CIS_CONTROLS", "MITRE_ATTACK", "CIS_BENCHMARKS",
    "ISO_27001", "PCI_DSS", "SOC_2", "GDPR", "HIPAA", "NIST_800-53", "CWE_TOP25",
]
FRAMEWORKS = get_args(FrameworkName)

# Spellings models commonly use, compared with punctuation and spaces removed.
_FRAMEWORK_ALIASES = {
    "NISTCSF": "NIST_CSF", "CSF": "NIST_CSF", "NISTCSF20": "NIST_CSF",
    "OWASP": "OWASP_TOP10", "OWASPTOP10": "OWASP_TOP10", "OWASPTOP102025": "OWASP_TOP10",
    "CIS": "CIS_CONTROLS", "CISCONTROLS": "CIS_CONTROLS", "CISCONTROLSV81": "CIS_CONTROLS",
    "MITRE": "MITRE_ATTACK", "MITREATTACK": "MITRE_ATTACK", "MITREATTCK": "MITRE_ATTACK",
    "ATTACK": "MITRE_ATTACK", "ATTCK": "MITRE_ATTACK",
    "CISBENCHMARKS": "CIS_BENCHMARKS", "CISBENCHMARK": "CIS_BENCHMARKS",
    "ISO27001": "ISO_27001", "ISOIEC27001": "ISO_27001", "ISO270012022": "ISO_27001",
    "PCIDSS": "PCI_DSS", "PCI": "PCI_DSS", "PCIDSSV40": "PCI_DSS",
    "SOC2": "SOC_2", "SOC2TSC": "SOC_2", "GDPR": "GDPR", "HIPAA": "HIPAA",
    "NIST80053": "NIST_800-53", "NISTSP80053": "NIST_800-53", "80053": "NIST_800-53",
    "CWE": "CWE_TOP25", "CWETOP25": "CWE_TOP25",
}


def normalise_framework(value):
    """Map a model-written framework name to a Fortis key, or None if unknown."""
    if value is None:
        return None
    squashed = re.sub(r"[^A-Z0-9]", "", str(value).upper())
    if not squashed:
        return None
    for key in FRAMEWORKS:
        if re.sub(r"[^A-Z0-9]", "", key) == squashed:
            return key
    return _FRAMEWORK_ALIASES.get(squashed)


class Finding(BaseModel):
    title: str
    severity: SeverityLevel
    description: str
    evidence: str = Field(description="Quoted or paraphrased evidence from the source document")
    source_file: Optional[str] = None
    framework: Optional[FrameworkName] = None
    control_id: Optional[str] = None
    remediation: str

    # S2-F17: one unusable framework name must not fail the whole report.
    # Known spellings are normalised; an unknown framework drops the mapping
    # (framework and control_id) but keeps the finding.
    @model_validator(mode="before")
    @classmethod
    def _normalise_mapping(cls, data):
        if isinstance(data, dict) and data.get("framework") is not None:
            key = normalise_framework(data["framework"])
            if key is None:
                logger.warning("report: dropped unknown framework mapping %r / %r on finding %r",
                               data.get("framework"), data.get("control_id"), data.get("title"))
                data = {**data, "framework": None, "control_id": None}
            else:
                data = {**data, "framework": key}
        return data

    # S2-F06: undo double-escaped line breaks once, for every report format.
    @field_validator("title", "description", "evidence", "remediation", mode="before")
    @classmethod
    def _unescape(cls, v):
        return unescape_model_text(v)


class SecurityReport(BaseModel):
    title: str
    client_context: str = Field(description="One-paragraph summary of what was reviewed")
    scope: str
    executive_summary: str
    findings: List[Finding]
    overall_risk_rating: SeverityLevel
    recommendations_summary: List[str]
    diagram: Optional[str] = Field(default=None, description="Optional mermaid flowchart source describing the client architecture or data flow")

    @field_validator("title", "client_context", "scope", "executive_summary", mode="before")
    @classmethod
    def _unescape(cls, v):
        return unescape_model_text(v)

    @field_validator("recommendations_summary", mode="before")
    @classmethod
    def _unescape_list(cls, v):
        return [unescape_model_text(x) for x in v] if isinstance(v, list) else v

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def severity_counts(report: SecurityReport) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for finding in report.findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def framework_counts(report: SecurityReport) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in report.findings:
        if finding.framework:
            counts[finding.framework] = counts.get(finding.framework, 0) + 1
    return counts

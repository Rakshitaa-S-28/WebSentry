"""Shared domain enumerations for WebSentry backend models and APIs.

Using ``str, Enum`` ensures values serialize cleanly to JSON and MongoDB while
catching invalid values automatically during Pydantic validation.
"""

from __future__ import annotations

from enum import Enum


class AssessmentType(str, Enum):
    """The six modular security assessment engines supported by WebSentry."""

    DAST = "dast"
    SAST = "sast"
    SCA = "sca"
    API_SECURITY = "api_security"
    HTTP_ANALYSIS = "http_analysis"
    CONFIG_AUDIT = "config_audit"


class InputType(str, Enum):
    """The six input types accepted by WebSentry assessments."""

    WEBSITE_URL = "website_url"
    SOURCE_CODE = "source_code"
    DEPENDENCY_FILE = "dependency_file"
    API_SPEC = "api_spec"
    HTTP_TRAFFIC = "http_traffic"
    CONFIG_FILE = "config_file"


# Enforces sensible pairing between each assessment engine and its input type.
ASSESSMENT_INPUT_MAP: dict[AssessmentType, frozenset[InputType]] = {
    AssessmentType.DAST: frozenset({InputType.WEBSITE_URL}),
    AssessmentType.SAST: frozenset({InputType.SOURCE_CODE}),
    AssessmentType.SCA: frozenset({InputType.DEPENDENCY_FILE}),
    AssessmentType.API_SECURITY: frozenset({InputType.API_SPEC}),
    AssessmentType.HTTP_ANALYSIS: frozenset({InputType.HTTP_TRAFFIC}),
    AssessmentType.CONFIG_AUDIT: frozenset({InputType.CONFIG_FILE}),
}


class AssessmentStatus(str, Enum):
    """Lifecycle states for an assessment record."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, Enum):
    """Consistent vulnerability severity scale shared across all 6 modules."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class FindingStatus(str, Enum):
    """Triage status for a normalized vulnerability finding."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    CONFIRMED = "confirmed"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class ScannerSource(str, Enum):
    """Identifies which engine or analyzer produced a vulnerability finding."""

    OWASP_ZAP = "OWASP ZAP"
    SEMGREP = "Semgrep"
    OSV_SCANNER = "OSV-Scanner"
    API_ANALYZER = "API Security Assessment"
    HTTP_ANALYZER = "HTTP Traffic Analysis"
    CONFIG_ANALYZER = "Configuration Audit"


class LogLevel(str, Enum):
    """Severity level for auditable ``scan_logs`` entries."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ReportFormat(str, Enum):
    """Supported export formats for Phase 7 reports."""

    JSON = "json"
    PDF = "pdf"

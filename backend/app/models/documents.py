"""Document builder functions for WebSentry's five MongoDB collections.

These functions define the exact persisted document shape for each collection
in one central place, making relationships and timestamps consistent across
the entire backend:

1. ``users``           -> ``build_user_document``
2. ``assessments``     -> ``build_assessment_document``
3. ``vulnerabilities`` -> ``build_vulnerability_document``
4. ``scan_logs``       -> ``build_scan_log_document``
5. ``reports``         -> ``build_report_document``
"""

from __future__ import annotations

from typing import Any

from app.models.enums import (
    AssessmentStatus,
    AssessmentType,
    FindingStatus,
    InputType,
    LogLevel,
    ReportFormat,
    ScannerSource,
    Severity,
)
from app.utils.ids import generate_id, utc_now_iso


def build_user_document(
    *,
    email: str,
    password_hash: str,
    full_name: str = "",
    role: str = "user",
) -> dict[str, Any]:
    """Build a ``users`` document (authentication wiring arrives in Phase 4)."""
    now = utc_now_iso()
    return {
        "user_id": generate_id("usr"),
        "email": email.strip().lower(),
        "password_hash": password_hash,
        "full_name": full_name.strip(),
        "role": role,
        "is_active": True,
        "created_at": now,
        "updated_at": now,
    }


def build_assessment_document(
    *,
    user_id: str | None,
    assessment_type: AssessmentType,
    input_type: InputType,
    input_reference: str,
    assessment_id: str | None = None,
    target_authorized: bool = False,
    authorization_confirmed_at: str | None = None,
    input_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an ``assessments`` document starting strictly in ``queued`` state.

    Note: ``started_at`` and ``completed_at`` remain ``None`` until a real
    scanner actually begins and finishes execution in Phase 6.
    """
    return {
        "assessment_id": assessment_id or generate_id("asm"),
        "user_id": user_id,
        "assessment_type": assessment_type.value,
        "input_type": input_type.value,
        "input_reference": input_reference,
        "status": AssessmentStatus.QUEUED.value,
        "created_at": utc_now_iso(),
        "started_at": None,
        "completed_at": None,
        "findings_count": 0,
        "error_details": None,
        "target_authorized": target_authorized,
        "authorization_confirmed_at": authorization_confirmed_at,
        "input_metadata": input_metadata,
        "progress_stage": None,
        "progress_percent": 0,
        "scanner_name": None,
        "duration_ms": None,
    }


def build_vulnerability_document(
    *,
    assessment_id: str,
    title: str,
    severity: Severity,
    category: str,
    description: str,
    source: ScannerSource,
    affected_component: str,
    user_id: str | None = None,
    evidence: str = "",
    remediation: str = "",
    status: FindingStatus = FindingStatus.OPEN,
    fingerprint: str | None = None,
) -> dict[str, Any]:
    """Build a normalized ``vulnerabilities`` document shared by all 6 modules."""
    doc: dict[str, Any] = {
        "finding_id": generate_id("fnd"),
        "assessment_id": assessment_id,
        "user_id": user_id,
        "title": title.strip(),
        "severity": severity.value,
        "category": category.strip(),
        "description": description.strip(),
        "source": source.value,
        "affected_component": affected_component.strip(),
        "evidence": evidence,
        "remediation": remediation.strip(),
        "status": status.value,
        "detected_at": utc_now_iso(),
    }
    if fingerprint is not None:
        doc["fingerprint"] = fingerprint
    return doc


def build_scan_log_document(
    *,
    assessment_id: str,
    event: str,
    message: str,
    level: LogLevel = LogLevel.INFO,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build an auditable ``scan_logs`` event record."""
    return {
        "log_id": generate_id("log"),
        "assessment_id": assessment_id,
        "event": event,
        "level": level.value,
        "message": message,
        "metadata": metadata or {},
        "timestamp": utc_now_iso(),
    }


def build_report_document(
    *,
    assessment_id: str,
    user_id: str | None,
    report_format: ReportFormat,
    storage_reference: str,
    summary_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build a ``reports`` metadata document (PDF generation arrives in Phase 7)."""
    return {
        "report_id": generate_id("rpt"),
        "assessment_id": assessment_id,
        "user_id": user_id,
        "format": report_format.value,
        "storage_reference": storage_reference,
        "summary_counts": summary_counts
        or {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFORMATIONAL.value: 0,
        },
        "generated_at": utc_now_iso(),
    }

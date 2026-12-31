"""Business logic service for normalized vulnerability findings."""

from __future__ import annotations

from typing import Any

from app.models.documents import build_scan_log_document, build_vulnerability_document
from app.models.enums import FindingStatus, LogLevel, ScannerSource, Severity
from app.schemas.finding import FindingCreateSchema
from app.services.vulnerability_explanation_engine import (
    enrich_finding,
    enrich_findings,
)
from app.utils.ids import utc_now_iso
from app.utils.secret_redaction import redact_secrets

# Explicit triage lifecycle transition rules.
# Allows practical security triage workflows while preventing contradictory jumps
# (e.g. marking a false positive as resolved without reopening/confirming it first).
ALLOWED_FINDING_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.OPEN: frozenset(
        {
            FindingStatus.ACKNOWLEDGED,
            FindingStatus.CONFIRMED,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.RESOLVED,
            FindingStatus.FALSE_POSITIVE,
        }
    ),
    FindingStatus.ACKNOWLEDGED: frozenset(
        {
            FindingStatus.OPEN,
            FindingStatus.CONFIRMED,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.RESOLVED,
            FindingStatus.FALSE_POSITIVE,
        }
    ),
    FindingStatus.CONFIRMED: frozenset(
        {
            FindingStatus.OPEN,
            FindingStatus.ACKNOWLEDGED,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.RESOLVED,
            FindingStatus.FALSE_POSITIVE,
        }
    ),
    FindingStatus.ACCEPTED_RISK: frozenset(
        {
            FindingStatus.OPEN,
            FindingStatus.CONFIRMED,
            FindingStatus.RESOLVED,
        }
    ),
    FindingStatus.RESOLVED: frozenset(
        {
            FindingStatus.OPEN,
            FindingStatus.CONFIRMED,
        }
    ),
    FindingStatus.FALSE_POSITIVE: frozenset(
        {
            FindingStatus.OPEN,
            FindingStatus.ACKNOWLEDGED,
            FindingStatus.CONFIRMED,
        }
    ),
}


class FindingNotFoundError(LookupError):
    """Raised when a vulnerability finding ID does not exist or is not owned by user."""


class InvalidFindingTransitionError(ValueError):
    """Raised when a finding triage status transition is not permitted."""


class FindingService:
    """Provides owner-scoped read/filter queries, triage updates, and scanner persistence."""

    def __init__(self, repository: Any, assessment_repo: Any = None) -> None:
        self._repo = repository
        self._assessment_repo = assessment_repo

    def list_findings(
        self,
        *,
        owner_user_id: str | None = None,
        assessment_id: str | None = None,
        severity: Severity | None = None,
        source: ScannerSource | None = None,
        status: FindingStatus | None = None,
        limit: int = 20,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return paginated vulnerability findings scoped to ``owner_user_id``."""
        items, total = self._repo.list_all(
            assessment_id=assessment_id,
            user_id=owner_user_id,
            severity=severity.value if severity else None,
            source=source.value if source else None,
            status=status.value if status else None,
            limit=limit,
            skip=skip,
        )
        return enrich_findings(items), total

    def get_finding(
        self,
        finding_id: str,
        *,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch one finding, hiding records owned by other users as 404."""
        record = self._repo.get_by_id(finding_id)
        if record is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' was not found.")
        if owner_user_id is not None and record.get("user_id") != owner_user_id:
            raise FindingNotFoundError(f"Finding '{finding_id}' was not found.")
        return enrich_finding(record)

    def save_scanner_findings(
        self,
        assessment_id: str,
        findings: list[FindingCreateSchema],
        *,
        owner_user_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Persist validated findings emitted by a Phase 6 scanner module."""
        docs = [
            build_vulnerability_document(
                assessment_id=assessment_id,
                user_id=owner_user_id,
                title=item.title,
                severity=item.severity,
                category=item.category,
                description=item.description,
                source=item.source,
                affected_component=item.affected_component,
                evidence=item.evidence,
                remediation=item.remediation,
            )
            for item in findings
        ]
        return self._repo.create_many(docs)

    def update_finding_status(
        self,
        finding_id: str,
        new_status: FindingStatus,
        *,
        owner_user_id: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        """Validate and persist a triage status update without altering scan data."""
        record = self.get_finding(finding_id, owner_user_id=owner_user_id)
        raw_current = str(record.get("status", FindingStatus.OPEN.value))
        try:
            current_status = FindingStatus(raw_current)
        except ValueError:
            current_status = FindingStatus.OPEN

        sanitized_note: str | None = None
        if note is not None and note.strip():
            sanitized_note = redact_secrets(note.strip())

        if current_status != new_status:
            allowed = ALLOWED_FINDING_TRANSITIONS.get(current_status, frozenset())
            if new_status not in allowed:
                raise InvalidFindingTransitionError(
                    f"Cannot transition finding status from '{current_status.value}' "
                    f"to '{new_status.value}'."
                )
        elif sanitized_note is None:
            raise InvalidFindingTransitionError(
                f"Finding is already marked '{current_status.value}'."
            )

        updated_at = utc_now_iso()
        updated = self._repo.update_status(
            finding_id,
            new_status.value,
            updated_at=updated_at,
            triage_note=sanitized_note,
        )
        if updated is None:
            raise FindingNotFoundError(f"Finding '{finding_id}' was not found.")

        if self._assessment_repo is not None and record.get("assessment_id"):
            self._assessment_repo.record_log(
                build_scan_log_document(
                    assessment_id=str(record["assessment_id"]),
                    event="finding_status_updated",
                    level=LogLevel.INFO,
                    message=(
                        f"Finding '{finding_id}' triage status changed from "
                        f"'{current_status.value}' to '{new_status.value}'."
                    ),
                    metadata={
                        "finding_id": finding_id,
                        "previous_status": current_status.value,
                        "new_status": new_status.value,
                        "actor_user_id": owner_user_id,
                        "has_note": sanitized_note is not None,
                    },
                )
            )
        return updated

"""Business logic service for auditable assessment scan logs."""

from __future__ import annotations

from typing import Any

from app.models.enums import LogLevel
from app.services.assessment_service import AssessmentNotFoundError


class ScanLogService:
    """Reads chronological execution/lifecycle logs tied to an owner's assessment."""

    def __init__(self, assessment_repo: Any, scan_log_repo: Any) -> None:
        self._assessment_repo = assessment_repo
        self._scan_log_repo = scan_log_repo

    def list_logs_for_assessment(
        self,
        assessment_id: str,
        *,
        owner_user_id: str | None = None,
        level: LogLevel | None = None,
        limit: int = 50,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Verify assessment exists and belongs to ``owner_user_id`` before reading logs."""
        record = self._assessment_repo.get_by_id(assessment_id)
        if record is None or (
            owner_user_id is not None and record.get("user_id") != owner_user_id
        ):
            raise AssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )
        return self._scan_log_repo.list_for_assessment(
            assessment_id,
            level=level.value if level else None,
            limit=limit,
            skip=skip,
        )

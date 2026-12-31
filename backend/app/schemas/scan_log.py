"""Pydantic response schemas for auditable assessment scan logs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from app.models.enums import LogLevel


class ScanLogResponse(BaseModel):
    """Single lifecycle or execution event entry from ``scan_logs``."""

    log_id: str
    assessment_id: str
    event: str
    level: LogLevel
    message: str
    metadata: dict[str, Any]
    timestamp: str


class ScanLogListResponse(BaseModel):
    """Paginated list payload for ``GET /api/assessments/{id}/logs``."""

    items: list[ScanLogResponse]
    total: int
    limit: int
    skip: int

"""Pydantic response schemas for security report metadata."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ReportFormat


class ReportGenerateRequest(BaseModel):
    """Validated payload for ``POST /api/reports/generate``."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    assessment_id: str = Field(..., min_length=4, max_length=64)
    format: ReportFormat


class ReportResponse(BaseModel):
    """Metadata record from the ``reports`` collection (no absolute disk paths)."""

    report_id: str
    assessment_id: str
    user_id: str | None = None
    format: ReportFormat
    storage_reference: str
    summary_counts: dict[str, int]
    generated_at: str
    file_size_bytes: int | None = None
    assessment_type: str | None = None
    input_reference: str | None = None
    assessment_status: str | None = None
    report_valid: bool = True
    warning_message: str | None = None


class ReportListResponse(BaseModel):
    """Paginated list payload for ``GET /api/reports``."""

    items: list[ReportResponse]
    total: int
    limit: int
    skip: int

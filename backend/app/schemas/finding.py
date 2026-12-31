"""Normalized vulnerability finding schemas shared by all 6 modules."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import FindingStatus, ScannerSource, Severity


class FindingCreateSchema(BaseModel):
    """Input contract produced by every future scanner/analyzer wrapper."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(..., min_length=2, max_length=200)
    severity: Severity
    category: str = Field(..., min_length=2, max_length=120)
    description: str = Field(..., min_length=5, max_length=4000)
    source: ScannerSource
    affected_component: str = Field(..., min_length=1, max_length=512)
    evidence: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)


class FindingStatusUpdateRequest(BaseModel):
    """Strict triage-only payload for ``PATCH /api/findings/{finding_id}``.

    ``extra="forbid"`` ensures callers cannot modify scanner-generated fields
    such as ``severity``, ``evidence``, ``description``, ``source``, or
    ``affected_component``.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    status: FindingStatus
    note: str | None = Field(default=None, max_length=500)


class FindingExplanationSchema(BaseModel):
    """Read-only educational explanation attached dynamically to findings."""

    summary: str = ""
    why_it_matters: str = ""
    potential_impact: str = ""
    recommended_remediation: str = ""
    references: list[str] = Field(default_factory=list)
    explanation_available: bool = False


class FindingResponse(BaseModel):
    """Normalized vulnerability document shape returned by APIs."""

    finding_id: str
    assessment_id: str
    title: str
    severity: Severity
    category: str
    description: str
    source: ScannerSource
    affected_component: str
    evidence: str
    remediation: str
    status: FindingStatus
    detected_at: str
    updated_at: str | None = None
    triage_note: str | None = None
    explanation: FindingExplanationSchema | None = None


class FindingListResponse(BaseModel):
    """Paginated list payload for ``GET /api/findings``."""

    items: list[FindingResponse]
    total: int
    limit: int
    skip: int

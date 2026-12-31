"""Pydantic request and response schemas for assessment lifecycle endpoints."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.enums import (
    ASSESSMENT_INPUT_MAP,
    AssessmentStatus,
    AssessmentType,
    InputType,
)


class InputMetadataResponse(BaseModel):
    """Safe uploaded-artifact metadata (never exposes absolute server paths)."""

    display_name: str
    extension: str
    size_bytes: int
    sha256: str
    content_type: str | None = None
    validated_format: str
    extracted_files_count: int = 0


class AssessmentCreateRequest(BaseModel):
    """Validated payload for ``POST /api/assessments``.

    ``extra="forbid"`` rejects unexpected client fields (prevents mass
    assignment such as a caller trying to pass ``status="completed"``,
    ``user_id``, or ``findings_count``).
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    assessment_type: AssessmentType
    input_type: InputType
    input_reference: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="Authorized target URL or relative logical artifact reference.",
    )
    target_authorized: bool = Field(
        default=False,
        description=(
            "Explicit confirmation that you own or have permission to assess this target."
        ),
    )

    @model_validator(mode="after")
    def validate_type_and_input_match(self) -> AssessmentCreateRequest:
        allowed_inputs = ASSESSMENT_INPUT_MAP.get(self.assessment_type, frozenset())
        if self.input_type not in allowed_inputs:
            expected = ", ".join(sorted(i.value for i in allowed_inputs))
            raise ValueError(
                f"Input type '{self.input_type.value}' is not valid for "
                f"assessment type '{self.assessment_type.value}'. "
                f"Expected: {expected}."
            )
        if self.input_type == InputType.WEBSITE_URL and not self.target_authorized:
            raise ValueError(
                "You must confirm explicit authorization before submitting a website URL target."
            )
        return self


class AssessmentStatusUpdateRequest(BaseModel):
    """Validated payload for user-facing ``PATCH /api/assessments/{id}/status``.

    Note: Clients may only request ``cancelled`` (scanner-controlled states
    such as ``running``, ``completed``, and ``failed`` are rejected with 403
    at the service boundary, and clients cannot spoof ``findings_count``).
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    status: AssessmentStatus
    error_details: str | None = Field(default=None, max_length=1000)


class AssessmentResponse(BaseModel):
    """Full assessment record returned by the API."""

    assessment_id: str
    user_id: str | None = None
    assessment_type: AssessmentType
    input_type: InputType
    input_reference: str
    status: AssessmentStatus
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    findings_count: int = 0
    error_details: str | None = None
    target_authorized: bool = False
    authorization_confirmed_at: str | None = None
    input_metadata: InputMetadataResponse | None = None
    progress_stage: str | None = None
    progress_percent: int = 0
    scanner_name: str | None = None
    duration_ms: int | None = None
    scan_coverage: dict[str, Any] | None = None


class AssessmentRunResponse(BaseModel):
    """Response returned with ``202 Accepted`` when an assessment scan begins."""

    assessment_id: str
    status: AssessmentStatus
    scanner_name: str | None = None
    progress_stage: str | None = None
    message: str


class ScannerStatusItem(BaseModel):
    """Honest runtime availability report for one assessment engine."""

    assessment_type: AssessmentType
    module_name: str
    source: str
    available: bool
    reason: str


class ScannerStatusListResponse(BaseModel):
    """List payload for ``GET /api/scanners/status``."""

    items: list[ScannerStatusItem]


class AssessmentStatusResponse(BaseModel):
    """Concise status snapshot for ``GET /api/assessments/{id}/status``."""

    assessment_id: str
    status: AssessmentStatus
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    findings_count: int = 0
    error_details: str | None = None


class AssessmentListResponse(BaseModel):
    """Paginated list payload for ``GET /api/assessments``."""

    items: list[AssessmentResponse]
    total: int
    limit: int
    skip: int

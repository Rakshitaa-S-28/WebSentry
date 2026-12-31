"""Protected REST API routes for normalized vulnerability findings and triage."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status

from app.database.connection import db_manager
from app.database.repositories import AssessmentRepository, VulnerabilityRepository
from app.models.enums import FindingStatus, ScannerSource, Severity
from app.routes.auth import get_current_user
from app.schemas.finding import (
    FindingListResponse,
    FindingResponse,
    FindingStatusUpdateRequest,
)
from app.services.finding_service import (
    FindingNotFoundError,
    FindingService,
    InvalidFindingTransitionError,
)

router = APIRouter(prefix="/api/findings", tags=["Findings"])


def get_finding_service() -> FindingService:
    database = db_manager.get_database()
    return FindingService(
        VulnerabilityRepository(database),
        assessment_repo=AssessmentRepository(database),
    )


@router.get(
    "",
    response_model=FindingListResponse,
    summary="List current user's normalized vulnerability findings",
)
def list_findings(
    assessment_id: str | None = Query(default=None, min_length=4, max_length=64),
    severity: Severity | None = Query(default=None),
    source: ScannerSource | None = Query(default=None),
    finding_status: FindingStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=20, ge=1, le=100),
    skip: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: FindingService = Depends(get_finding_service),
) -> FindingListResponse:
    items, total = service.list_findings(
        owner_user_id=current_user["user_id"],
        assessment_id=assessment_id,
        severity=severity,
        source=source,
        status=finding_status,
        limit=limit,
        skip=skip,
    )
    return FindingListResponse(
        items=[FindingResponse(**item) for item in items],
        total=total,
        limit=limit,
        skip=skip,
    )


@router.get(
    "/{finding_id}",
    response_model=FindingResponse,
    summary="Retrieve a finding owned by the current user",
)
def get_finding(
    finding_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: FindingService = Depends(get_finding_service),
) -> FindingResponse:
    try:
        record = service.get_finding(
            finding_id,
            owner_user_id=current_user["user_id"],
        )
    except FindingNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return FindingResponse(**record)


@router.patch(
    "/{finding_id}",
    response_model=FindingResponse,
    summary="Update triage status for a finding owned by the current user",
)
def update_finding_status(
    payload: FindingStatusUpdateRequest,
    finding_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: FindingService = Depends(get_finding_service),
) -> FindingResponse:
    try:
        updated = service.update_finding_status(
            finding_id,
            payload.status,
            owner_user_id=current_user["user_id"],
            note=payload.note,
        )
    except FindingNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidFindingTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return FindingResponse(**updated)

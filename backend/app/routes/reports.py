"""Protected REST API routes for generating, listing, and downloading reports."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from fastapi.responses import FileResponse

from app.database.connection import db_manager
from app.database.repositories import (
    AssessmentRepository,
    ReportRepository,
    VulnerabilityRepository,
)
from app.models.enums import ReportFormat
from app.routes.auth import get_current_user
from app.schemas.report import (
    ReportGenerateRequest,
    ReportListResponse,
    ReportResponse,
)
from app.services.report_service import (
    ReportGenerationError,
    ReportNotEligibleError,
    ReportNotFoundError,
    ReportService,
)

router = APIRouter(prefix="/api/reports", tags=["Reports"])


def get_report_service() -> ReportService:
    database = db_manager.get_database()
    return ReportService(
        ReportRepository(database),
        assessment_repo=AssessmentRepository(database),
        vulnerability_repo=VulnerabilityRepository(database),
    )


@router.post(
    "/generate",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a downloadable PDF or JSON report for an owned assessment",
)
def generate_report(
    payload: ReportGenerateRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
    service: ReportService = Depends(get_report_service),
) -> ReportResponse:
    try:
        record = service.generate_report(
            assessment_id=payload.assessment_id,
            report_format=payload.format,
            owner_user_id=current_user["user_id"],
        )
    except ReportNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ReportNotEligibleError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ReportGenerationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
    return ReportResponse(**record)


@router.get(
    "",
    response_model=ReportListResponse,
    summary="List current user's security assessment reports",
)
def list_reports(
    assessment_id: str | None = Query(default=None, min_length=4, max_length=64),
    report_format: ReportFormat | None = Query(default=None, alias="format"),
    limit: int = Query(default=20, ge=1, le=100),
    skip: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: ReportService = Depends(get_report_service),
) -> ReportListResponse:
    items, total = service.list_reports(
        assessment_id=assessment_id,
        report_format=report_format,
        user_id=current_user["user_id"],
        limit=limit,
        skip=skip,
    )
    return ReportListResponse(
        items=[ReportResponse(**item) for item in items],
        total=total,
        limit=limit,
        skip=skip,
    )


@router.get(
    "/{report_id}",
    response_model=ReportResponse,
    summary="Retrieve report metadata owned by the current user",
)
def get_report(
    report_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: ReportService = Depends(get_report_service),
) -> ReportResponse:
    try:
        record = service.get_report(
            report_id,
            owner_user_id=current_user["user_id"],
        )
    except ReportNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return ReportResponse(**record)


@router.get(
    "/{report_id}/download",
    summary="Download a generated PDF or JSON report owned by the current user",
)
def download_report(
    report_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: ReportService = Depends(get_report_service),
) -> FileResponse:
    try:
        file_path, media_type, filename = service.resolve_download_file(
            report_id,
            owner_user_id=current_user["user_id"],
        )
    except ReportNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ReportNotEligibleError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ReportGenerationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    return FileResponse(
        path=file_path,
        media_type=media_type,
        filename=filename,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )

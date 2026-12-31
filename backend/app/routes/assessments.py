"""Protected REST API routes for assessment creation, uploads, lifecycle, and logs.

Every endpoint requires an authenticated JWT session via ``get_current_user``.
Owner ``user_id`` is derived strictly from the verified token.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Path,
    Query,
    UploadFile,
    status,
)

from app.config.settings import settings
from app.database.connection import db_manager
from app.database.repositories import AssessmentRepository, ScanLogRepository
from app.models.enums import AssessmentStatus, AssessmentType, InputType, LogLevel
from app.models.status_transitions import (
    ForbiddenStatusTransitionError,
    InvalidStatusTransitionError,
)
from app.routes.auth import get_current_user
from app.schemas.assessment import (
    AssessmentCreateRequest,
    AssessmentListResponse,
    AssessmentResponse,
    AssessmentRunResponse,
    AssessmentStatusResponse,
    AssessmentStatusUpdateRequest,
)
from app.schemas.scan_log import ScanLogListResponse, ScanLogResponse
from app.services.assessment_service import (
    AssessmentNotFoundError,
    AssessmentService,
)
from app.services.scan_log_service import ScanLogService
from app.services.scanner_orchestrator import (
    AssessmentNotRunnableError,
    ScannerOrchestrator,
    ScannerUnavailableError,
    get_scanner_orchestrator,
)
from app.utils.rate_limit import assessment_rate_limiter
from app.utils.ssrf import classify_url_validation_error, safe_url_origin_label

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/assessments", tags=["Assessments"])


def get_assessment_service() -> AssessmentService:
    database = db_manager.get_database()
    return AssessmentService(AssessmentRepository(database))


def get_scan_log_service() -> ScanLogService:
    database = db_manager.get_database()
    return ScanLogService(
        AssessmentRepository(database),
        ScanLogRepository(database),
    )


@router.post(
    "",
    response_model=AssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new queued assessment (URL or logical reference)",
)
def create_assessment(
    payload: AssessmentCreateRequest,
    current_user: dict[str, Any] = Depends(get_current_user),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentResponse:
    """Validate and queue a new assessment owned by the current user."""
    assessment_rate_limiter.check(
        current_user["user_id"],
        max_requests=settings.assessment_rate_limit_per_min,
    )
    try:
        record = service.create_assessment(
            payload,
            owner_user_id=current_user["user_id"],
        )
    except ValueError as exc:
        category = (
            classify_url_validation_error(exc)
            if payload.input_type == InputType.WEBSITE_URL
            else "other_validation_failure"
        )
        origin = (
            safe_url_origin_label(payload.input_reference)
            if payload.input_type == InputType.WEBSITE_URL
            else "<artifact>"
        )
        logger.warning(
            "Assessment validation rejected: category=%s type=%s input=%s target=%s",
            category,
            payload.assessment_type.value,
            payload.input_type.value,
            origin,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return AssessmentResponse(**record)


@router.post(
    "/upload",
    response_model=AssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload an authorized file/archive and queue an assessment",
)
def upload_assessment(
    assessment_type: AssessmentType = Form(...),
    input_type: InputType = Form(...),
    target_authorized: bool = Form(default=False),
    file: UploadFile = File(...),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentResponse:
    """Validate, stream-store, hash, and queue a file-based assessment."""
    assessment_rate_limiter.check(
        current_user["user_id"],
        max_requests=settings.assessment_rate_limit_per_min,
    )
    try:
        record = service.create_file_assessment(
            owner_user_id=current_user["user_id"],
            assessment_type=assessment_type,
            input_type=input_type,
            target_authorized=target_authorized,
            original_filename=file.filename or "",
            content_type=file.content_type,
            stream=file.file,
        )
    except ValueError as exc:
        # PayloadTooLargeError / UnsupportedFileTypeError handled by global handlers
        from app.utils.file_validation import (
            PayloadTooLargeError,
            UnsupportedFileTypeError,
        )

        if isinstance(exc, (PayloadTooLargeError, UnsupportedFileTypeError)):
            raise
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return AssessmentResponse(**record)


@router.get(
    "",
    response_model=AssessmentListResponse,
    summary="List current user's assessments",
)
def list_assessments(
    assessment_status: AssessmentStatus | None = Query(default=None, alias="status"),
    assessment_type: AssessmentType | None = Query(default=None),
    input_type: InputType | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    skip: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentListResponse:
    """List assessments owned by the authenticated user newest-first."""
    items, total = service.list_assessments(
        status=assessment_status,
        assessment_type=assessment_type,
        input_type=input_type,
        user_id=current_user["user_id"],
        limit=limit,
        skip=skip,
    )
    return AssessmentListResponse(
        items=[AssessmentResponse(**item) for item in items],
        total=total,
        limit=limit,
        skip=skip,
    )


@router.get(
    "/{assessment_id}",
    response_model=AssessmentResponse,
    summary="Retrieve an assessment owned by the current user",
)
def get_assessment(
    assessment_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentResponse:
    try:
        record = service.get_assessment(
            assessment_id,
            owner_user_id=current_user["user_id"],
        )
    except AssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return AssessmentResponse(**record)


@router.get(
    "/{assessment_id}/status",
    response_model=AssessmentStatusResponse,
    summary="Retrieve assessment lifecycle status",
)
def get_assessment_status(
    assessment_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentStatusResponse:
    try:
        record = service.get_assessment(
            assessment_id,
            owner_user_id=current_user["user_id"],
        )
    except AssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return AssessmentStatusResponse(
        assessment_id=record["assessment_id"],
        status=record["status"],
        created_at=record["created_at"],
        started_at=record.get("started_at"),
        completed_at=record.get("completed_at"),
        findings_count=record.get("findings_count", 0),
        error_details=record.get("error_details"),
    )


@router.patch(
    "/{assessment_id}/status",
    response_model=AssessmentResponse,
    summary="Cancel an assessment owned by the current user",
)
def update_assessment_status(
    payload: AssessmentStatusUpdateRequest,
    assessment_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentResponse:
    try:
        updated = service.transition_status_by_user(
            assessment_id,
            payload,
            owner_user_id=current_user["user_id"],
        )
    except ForbiddenStatusTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except AssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except InvalidStatusTransitionError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return AssessmentResponse(**updated)


@router.post(
    "/{assessment_id}/run",
    response_model=AssessmentRunResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Trigger execution of a queued authorized assessment",
)
def run_assessment(
    assessment_id: str = Path(..., min_length=4, max_length=64),
    current_user: dict[str, Any] = Depends(get_current_user),
    orchestrator: ScannerOrchestrator = Depends(get_scanner_orchestrator),
) -> AssessmentRunResponse:
    try:
        claimed = orchestrator.trigger_assessment(
            assessment_id,
            owner_user_id=current_user["user_id"],
        )
    except AssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AssessmentNotRunnableError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ScannerUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        logger.warning(
            "Assessment run rejected: category=%s assessment_id=%s",
            classify_url_validation_error(exc),
            assessment_id,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return AssessmentRunResponse(
        assessment_id=claimed["assessment_id"],
        status=claimed["status"],
        scanner_name=claimed.get("scanner_name"),
        progress_stage=claimed.get("progress_stage"),
        message="Assessment execution started in the background.",
    )


@router.get(
    "/{assessment_id}/logs",
    response_model=ScanLogListResponse,
    summary="Retrieve audit logs for an owned assessment",
)
def get_assessment_logs(
    assessment_id: str = Path(..., min_length=4, max_length=64),
    level: LogLevel | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    skip: int = Query(default=0, ge=0),
    current_user: dict[str, Any] = Depends(get_current_user),
    service: ScanLogService = Depends(get_scan_log_service),
) -> ScanLogListResponse:
    try:
        items, total = service.list_logs_for_assessment(
            assessment_id,
            owner_user_id=current_user["user_id"],
            level=level,
            limit=limit,
            skip=skip,
        )
    except AssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return ScanLogListResponse(
        items=[ScanLogResponse(**item) for item in items],
        total=total,
        limit=limit,
        skip=skip,
    )

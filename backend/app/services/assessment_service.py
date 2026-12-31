"""Business logic service for WebSentry assessment lifecycle management.

Separates validation, SSRF checks, isolated upload storage, ID generation,
audit logging, and status-transition rules from FastAPI routes and PyMongo.
"""

from __future__ import annotations

from typing import Any, BinaryIO

from app.config.settings import Settings, settings as default_settings
from app.models.documents import (
    build_assessment_document,
    build_scan_log_document,
)
from app.models.enums import (
    ASSESSMENT_INPUT_MAP,
    AssessmentStatus,
    AssessmentType,
    InputType,
    LogLevel,
)
from app.models.status_transitions import (
    TERMINAL_STATUSES,
    validate_status_transition,
    validate_user_status_request,
)
from app.schemas.assessment import (
    AssessmentCreateRequest,
    AssessmentStatusUpdateRequest,
)
from app.services.storage_service import StorageService
from app.utils.ids import generate_id, utc_now_iso
from app.utils.security import validate_safe_file_reference
from app.utils.ssrf import validate_url_with_dns


class AssessmentNotFoundError(LookupError):
    """Raised when an assessment ID does not exist or is not owned by the user."""


class AssessmentService:
    """Orchestrates assessment creation, uploads, retrieval, and transitions."""

    def __init__(
        self,
        repository: Any,
        app_settings: Settings = default_settings,
        storage_service: StorageService | None = None,
    ) -> None:
        self._repo = repository
        self._settings = app_settings
        self._storage = storage_service or StorageService(app_settings)

    def create_assessment(
        self,
        payload: AssessmentCreateRequest,
        *,
        owner_user_id: str,
    ) -> dict[str, Any]:
        """Validate target input and persist a new ``queued`` assessment."""
        auth_confirmed_at: str | None = None
        if payload.input_type == InputType.WEBSITE_URL:
            cleaned_reference, _resolved_ips = validate_url_with_dns(
                payload.input_reference,
                allow_private_targets=self._settings.allow_private_scan_targets,
                resolve_dns=self._settings.url_dns_resolve_check,
            )
            auth_confirmed_at = utc_now_iso() if payload.target_authorized else None
        else:
            cleaned_reference = validate_safe_file_reference(payload.input_reference)
            if payload.target_authorized:
                auth_confirmed_at = utc_now_iso()

        document = build_assessment_document(
            user_id=owner_user_id,
            assessment_type=payload.assessment_type,
            input_type=payload.input_type,
            input_reference=cleaned_reference,
            target_authorized=payload.target_authorized,
            authorization_confirmed_at=auth_confirmed_at,
        )
        created = self._repo.create(document)
        self._repo.record_log(
            build_scan_log_document(
                assessment_id=created["assessment_id"],
                event="assessment_created",
                level=LogLevel.INFO,
                message="Assessment record created and queued (no scanner executed).",
                metadata={
                    "assessment_type": created["assessment_type"],
                    "input_type": created["input_type"],
                    "target_authorized": created["target_authorized"],
                },
            )
        )
        return created

    def create_file_assessment(
        self,
        *,
        owner_user_id: str,
        assessment_type: AssessmentType,
        input_type: InputType,
        target_authorized: bool,
        original_filename: str,
        content_type: str | None,
        stream: BinaryIO,
    ) -> dict[str, Any]:
        """Validate, safely store an upload, and queue its assessment record.

        Cleans up disk files automatically if MongoDB persistence fails so no
        orphaned uploads remain on disk.
        """
        allowed_inputs = ASSESSMENT_INPUT_MAP.get(assessment_type, frozenset())
        if input_type not in allowed_inputs or input_type == InputType.WEBSITE_URL:
            raise ValueError(
                f"Input type '{input_type.value}' does not accept uploads for "
                f"assessment type '{assessment_type.value}'."
            )
        if not target_authorized:
            raise ValueError(
                "You must confirm permission to assess the uploaded artifact."
            )

        assessment_id = generate_id("asm")
        stored = self._storage.store_upload(
            user_id=owner_user_id,
            assessment_id=assessment_id,
            input_type=input_type,
            original_filename=original_filename,
            content_type=content_type,
            stream=stream,
        )

        document = build_assessment_document(
            assessment_id=assessment_id,
            user_id=owner_user_id,
            assessment_type=assessment_type,
            input_type=input_type,
            input_reference=stored.display_name,
            target_authorized=True,
            authorization_confirmed_at=utc_now_iso(),
            input_metadata=stored.to_metadata_dict(),
        )
        try:
            created = self._repo.create(document)
            self._repo.record_log(
                build_scan_log_document(
                    assessment_id=assessment_id,
                    event="assessment_upload_queued",
                    level=LogLevel.INFO,
                    message=(
                        f"Validated upload '{stored.display_name}' "
                        f"({stored.size_bytes} bytes) stored and queued (no scanner executed)."
                    ),
                    metadata={
                        "assessment_type": created["assessment_type"],
                        "input_type": created["input_type"],
                        "validated_format": stored.validated_format,
                        "extracted_files_count": stored.extracted_files_count,
                    },
                )
            )
            return created
        except Exception:
            self._storage.cleanup_assessment_storage(owner_user_id, assessment_id)
            raise

    def list_assessments(
        self,
        *,
        status: AssessmentStatus | None = None,
        assessment_type: AssessmentType | None = None,
        input_type: InputType | None = None,
        user_id: str | None = None,
        limit: int = 20,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return paginated assessments and total matching count."""
        return self._repo.list_all(
            status=status.value if status else None,
            assessment_type=assessment_type.value if assessment_type else None,
            input_type=input_type.value if input_type else None,
            user_id=user_id,
            limit=limit,
            skip=skip,
        )

    def get_assessment(
        self,
        assessment_id: str,
        *,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch an assessment by ID, hiding other users' records as 404."""
        record = self._repo.get_by_id(assessment_id)
        if record is None:
            raise AssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )
        if owner_user_id is not None and record.get("user_id") != owner_user_id:
            raise AssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )
        return record

    def transition_status_by_user(
        self,
        assessment_id: str,
        payload: AssessmentStatusUpdateRequest,
        *,
        owner_user_id: str,
    ) -> dict[str, Any]:
        """Handle a user-controlled status request (owner-checked cancellation only)."""
        validate_user_status_request(payload.status)
        self.get_assessment(assessment_id, owner_user_id=owner_user_id)
        return self.transition_status_internal(
            assessment_id,
            target_status=payload.status,
            error_details=payload.error_details,
            actor="user",
        )

    def transition_status_internal(
        self,
        assessment_id: str,
        *,
        target_status: AssessmentStatus,
        error_details: str | None = None,
        findings_count: int | None = None,
        actor: str = "scanner",
    ) -> dict[str, Any]:
        """Internal state-machine transition helper reserved for scanner execution."""
        record = self.get_assessment(assessment_id)
        current_status = AssessmentStatus(record["status"])

        validate_status_transition(current_status, target_status)

        now = utc_now_iso()
        updates: dict[str, Any] = {"status": target_status.value}

        if target_status == AssessmentStatus.RUNNING and record.get("started_at") is None:
            updates["started_at"] = now
        if target_status in TERMINAL_STATUSES:
            updates["completed_at"] = now
        if error_details is not None:
            updates["error_details"] = error_details
        if findings_count is not None:
            updates["findings_count"] = findings_count

        updated = self._repo.update_status(assessment_id, updates)
        if updated is None:
            raise AssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )

        self._repo.record_log(
            build_scan_log_document(
                assessment_id=assessment_id,
                event="status_transition",
                level=LogLevel.ERROR
                if target_status == AssessmentStatus.FAILED
                else LogLevel.INFO,
                message=(
                    f"Status changed from '{current_status.value}' "
                    f"to '{target_status.value}'."
                ),
                metadata={"actor": actor},
            )
        )
        return updated

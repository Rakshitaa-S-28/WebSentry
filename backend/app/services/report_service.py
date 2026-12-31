"""Business logic service for generating, listing, and downloading security reports."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.config.settings import Settings, settings as default_settings
from app.models.documents import build_report_document, build_scan_log_document
from app.models.enums import LogLevel, ReportFormat
from app.services.report_generator import (
    build_json_report_payload,
    compute_severity_counts,
    generate_pdf_bytes,
)
from app.services.vulnerability_explanation_engine import enrich_findings
from app.utils.ids import generate_id, utc_now_iso
from app.utils.secret_redaction import redact_secrets
from app.utils.security import resolve_safe_upload_path

MAX_REPORT_BYTES = 20 * 1024 * 1024  # 20 MB safety ceiling per generated report
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")

_FORMAT_MEDIA_TYPES: dict[ReportFormat, str] = {
    ReportFormat.PDF: "application/pdf",
    ReportFormat.JSON: "application/json",
}


class ReportNotFoundError(LookupError):
    """Raised when a report or target assessment does not exist or is not owned by user."""


class ReportNotEligibleError(ValueError):
    """Raised when an assessment has not completed and cannot serve as a completed report."""


class ReportGenerationError(RuntimeError):
    """Raised when report generation or safe storage fails."""


def _enrich_report_validity(
    record: dict[str, Any],
    assessment_repo: Any,
) -> dict[str, Any]:
    """Attach non-destructive validity status based on the linked assessment state."""
    enriched = dict(record)
    if assessment_repo is None or not record.get("assessment_id"):
        return enriched
    assessment = assessment_repo.get_by_id(record["assessment_id"])
    if assessment is None:
        enriched["assessment_status"] = "missing"
        enriched["report_valid"] = False
        enriched["warning_message"] = (
            "Linked assessment record could not be found; this report cannot be treated "
            "as a verified completed-scan report."
        )
        return enriched
    asm_status = str(assessment.get("status", "unknown"))
    enriched["assessment_status"] = asm_status
    if asm_status == "completed":
        enriched["report_valid"] = True
        cov = assessment.get("scan_coverage")
        if isinstance(cov, dict) and cov.get("warnings"):
            enriched["warning_message"] = " ".join(str(w) for w in cov["warnings"][:2])
        else:
            enriched["warning_message"] = None
    else:
        enriched["report_valid"] = False
        enriched["warning_message"] = (
            f"Incomplete/invalid audit record: linked assessment status is '{asm_status}' "
            f"(not completed). This record cannot be presented or downloaded as a valid "
            f"completed-scan report."
        )
    return enriched


class ReportService:
    """Provides owner-scoped report metadata lookup, generation, and safe downloads."""

    def __init__(
        self,
        repository: Any,
        assessment_repo: Any = None,
        vulnerability_repo: Any = None,
        app_settings: Settings = default_settings,
    ) -> None:
        self._repo = repository
        self._assessment_repo = assessment_repo
        self._vulnerability_repo = vulnerability_repo
        self._settings = app_settings
        self._base_dir = Path(app_settings.reports_dir).resolve()

    def list_reports(
        self,
        *,
        assessment_id: str | None = None,
        report_format: ReportFormat | None = None,
        user_id: str | None = None,
        limit: int = 20,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return paginated report metadata records with optional filters."""
        items, total = self._repo.list_all(
            assessment_id=assessment_id,
            report_format=report_format.value if report_format else None,
            user_id=user_id,
            limit=limit,
            skip=skip,
        )
        return [_enrich_report_validity(item, self._assessment_repo) for item in items], total

    def get_report(
        self,
        report_id: str,
        *,
        owner_user_id: str | None = None,
    ) -> dict[str, Any]:
        """Fetch one report metadata record, hiding foreign records as 404."""
        record = self._repo.get_by_id(report_id)
        if record is None:
            raise ReportNotFoundError(f"Report '{report_id}' was not found.")
        if owner_user_id is not None and record.get("user_id") != owner_user_id:
            raise ReportNotFoundError(f"Report '{report_id}' was not found.")
        return _enrich_report_validity(record, self._assessment_repo)

    def _fetch_all_assessment_findings(
        self,
        assessment_id: str,
        owner_user_id: str,
    ) -> list[dict[str, Any]]:
        """Collect all normalized findings belonging to the owner's assessment."""
        if self._vulnerability_repo is None:
            return []
        collected: list[dict[str, Any]] = []
        skip = 0
        page_size = 100
        while True:
            batch, total = self._vulnerability_repo.list_all(
                assessment_id=assessment_id,
                user_id=owner_user_id,
                limit=page_size,
                skip=skip,
            )
            collected.extend(batch)
            skip += len(batch)
            if not batch or skip >= total:
                break
        return enrich_findings(collected)

    def generate_report(
        self,
        *,
        assessment_id: str,
        report_format: ReportFormat,
        owner_user_id: str,
    ) -> dict[str, Any]:
        """Generate a real PDF or JSON report from stored data and save safely."""
        if self._assessment_repo is None:
            raise ReportGenerationError("Report generation repositories are not configured.")
        if not _SAFE_SEGMENT_RE.match(owner_user_id):
            raise ReportGenerationError("Invalid user identifier for report storage.")

        assessment = self._assessment_repo.get_by_id(assessment_id)
        if assessment is None or assessment.get("user_id") != owner_user_id:
            raise ReportNotFoundError(f"Assessment '{assessment_id}' was not found.")

        asm_status = str(assessment.get("status", "unknown"))
        if asm_status != "completed":
            raise ReportNotEligibleError(
                f"Cannot generate a security report while assessment status is '{asm_status}'. "
                f"Only completed assessments can produce completed-scan reports."
            )

        findings = self._fetch_all_assessment_findings(assessment_id, owner_user_id)
        summary_counts = compute_severity_counts(findings)

        report_id = generate_id("rpt")
        generated_at = utc_now_iso()
        ext = report_format.value
        if ext not in {"pdf", "json"}:
            raise ReportGenerationError(f"Unsupported report format: '{ext}'.")

        if report_format == ReportFormat.PDF:
            content_bytes = generate_pdf_bytes(
                report_id=report_id,
                generated_at=generated_at,
                assessment=assessment,
                findings=findings,
            )
        else:
            payload = build_json_report_payload(
                report_id=report_id,
                generated_at=generated_at,
                assessment=assessment,
                findings=findings,
            )
            content_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

        if not content_bytes:
            raise ReportGenerationError("Generated report payload was empty.")
        if len(content_bytes) > MAX_REPORT_BYTES:
            raise ReportGenerationError("Generated report exceeds the maximum allowed size.")

        relative_inside_base = f"{owner_user_id}/{report_id}.{ext}"
        dest_path = resolve_safe_upload_path(self._base_dir, relative_inside_base)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(content_bytes)

        storage_reference = f"reports/{relative_inside_base}"
        doc = build_report_document(
            assessment_id=assessment_id,
            user_id=owner_user_id,
            report_format=report_format,
            storage_reference=storage_reference,
            summary_counts=summary_counts,
        )
        doc["report_id"] = report_id
        doc["generated_at"] = generated_at
        doc["file_size_bytes"] = len(content_bytes)
        doc["assessment_type"] = assessment.get("assessment_type")
        doc["input_reference"] = redact_secrets(str(assessment.get("input_reference", "")))

        try:
            saved = self._repo.create(doc)
        except Exception:
            if dest_path.exists():
                dest_path.unlink(missing_ok=True)
            raise

        self._assessment_repo.record_log(
            build_scan_log_document(
                assessment_id=assessment_id,
                event="report_generated",
                level=LogLevel.INFO,
                message=f"Generated {ext.upper()} report '{report_id}' ({len(findings)} findings).",
                metadata={
                    "report_id": report_id,
                    "format": ext,
                    "file_size_bytes": len(content_bytes),
                    "findings_count": len(findings),
                    "actor_user_id": owner_user_id,
                },
            )
        )
        return _enrich_report_validity(saved, self._assessment_repo)

    def resolve_download_file(
        self,
        report_id: str,
        *,
        owner_user_id: str,
    ) -> tuple[Path, str, str]:
        """Resolve and validate an owner-scoped report file for safe download."""
        record = self.get_report(report_id, owner_user_id=owner_user_id)
        if not record.get("report_valid", True):
            raise ReportNotEligibleError(
                record.get("warning_message")
                or "This report is linked to an incomplete assessment and cannot be downloaded as a valid completed-scan report."
            )
        raw_format = str(record.get("format", "")).lower()
        try:
            report_format = ReportFormat(raw_format)
        except ValueError as exc:
            raise ReportNotFoundError(f"Report '{report_id}' has an unsupported format.") from exc

        ext = report_format.value
        expected_prefix = f"reports/{owner_user_id}/"
        storage_ref = str(record.get("storage_reference", "")).replace("\\", "/")
        if (
            not storage_ref.startswith(expected_prefix)
            or not storage_ref.endswith(f".{ext}")
            or ".." in storage_ref.split("/")
        ):
            raise ReportNotFoundError(f"Report file for '{report_id}' is unavailable.")

        relative_inside_base = storage_ref[len("reports/"):]
        try:
            resolved_path = resolve_safe_upload_path(self._base_dir, relative_inside_base)
        except ValueError as exc:
            raise ReportNotFoundError(f"Report file for '{report_id}' is unavailable.") from exc

        if not resolved_path.is_file() or not resolved_path.is_relative_to(self._base_dir):
            raise ReportNotFoundError(f"Report file for '{report_id}' was not found.")
        if resolved_path.stat().st_size > MAX_REPORT_BYTES:
            raise ReportGenerationError("Stored report exceeds the maximum allowed download size.")

        safe_report_id = report_id if _SAFE_SEGMENT_RE.match(report_id) else "report"
        download_name = f"websentry-report-{safe_report_id}.{ext}"
        return resolved_path, _FORMAT_MEDIA_TYPES[report_format], download_name

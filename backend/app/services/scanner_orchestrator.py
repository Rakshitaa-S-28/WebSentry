"""Central scanner orchestrator for WebSentry Phase 6.

Coordinates:
- ``ScannerRegistry`` mapping each ``AssessmentType`` to a ``BaseScanner``.
- Bounded in-process ``ThreadPoolExecutor`` (no Redis/Celery required).
- Per-engine ``threading.Lock`` so heavy engines run sequentially with themselves.
- Atomic MongoDB claim (``queued -> running``) to prevent duplicate execution.
- Mid-scan cancellation checks, safe single retry for transient errors only,
  SSRF revalidation before DAST runs, secret-redacted logging, and clean
  finding normalization/deduplication.
"""

from __future__ import annotations

import logging
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable

from app.config.settings import Settings, settings as default_settings
from app.database.connection import db_manager
from app.database.repositories import (
    AssessmentRepository,
    VulnerabilityRepository,
)
from app.models.documents import build_scan_log_document
from app.models.enums import (
    AssessmentStatus,
    AssessmentType,
    InputType,
    LogLevel,
    ScannerSource,
)
from app.scanners.base import BaseScanner, ScannerInput, ScannerRegistry
from app.services.assessment_service import AssessmentNotFoundError
from app.services.finding_normalizer import normalize_and_deduplicate_findings
from app.services.storage_service import StorageService
from app.utils.ids import utc_now_iso
from app.utils.secret_redaction import truncate_safe
from app.utils.ssrf import validate_url_with_dns
from app.utils.subprocess_runner import (
    SubprocessCancelledError,
    SubprocessTimeoutError,
)

logger = logging.getLogger(__name__)

_CANONICAL_SOURCE_MAP: dict[AssessmentType, tuple[str, ScannerSource]] = {
    AssessmentType.DAST: ("OWASP ZAP", ScannerSource.OWASP_ZAP),
    AssessmentType.SAST: ("Semgrep", ScannerSource.SEMGREP),
    AssessmentType.SCA: ("OSV-Scanner", ScannerSource.OSV_SCANNER),
    AssessmentType.API_SECURITY: ("API Security Analyzer", ScannerSource.API_ANALYZER),
    AssessmentType.HTTP_ANALYSIS: ("HTTP Traffic Analyzer", ScannerSource.HTTP_ANALYZER),
    AssessmentType.CONFIG_AUDIT: ("Configuration Analyzer", ScannerSource.CONFIG_ANALYZER),
}


class TransientScannerError(RuntimeError):
    """Raised ONLY for transient glitches eligible for one automatic retry."""


class ScannerUnavailableError(RuntimeError):
    """Raised when the requested scanner engine is not installed or unreachable (503)."""


class AssessmentNotRunnableError(RuntimeError):
    """Raised when an assessment cannot be started (already running/terminal -> 409)."""


class ScannerOrchestrator:
    """Thread-pooled, owner-scoped, atomic execution engine for all 6 modules."""

    def __init__(
        self,
        *,
        app_settings: Settings = default_settings,
        registry: ScannerRegistry | None = None,
        database_factory: Callable[[], Any] | None = None,
        storage_service: StorageService | None = None,
        max_retries: int = 1,
        retry_backoff_seconds: float = 2.0,
    ) -> None:
        self._settings = app_settings
        self._registry = registry or ScannerRegistry()
        self._database_factory = database_factory or db_manager.get_database
        self._storage = storage_service or StorageService(app_settings)
        self._max_retries = max(0, max_retries)
        self._retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, app_settings.max_concurrent_scans),
            thread_name_prefix="websentry-scan",
        )
        self._engine_locks: dict[AssessmentType, threading.Lock] = {
            a_type: threading.Lock() for a_type in AssessmentType
        }
        self._futures_lock = threading.Lock()
        self._futures: dict[str, Future[None]] = {}

    def register_scanner(self, scanner: BaseScanner) -> None:
        """Register or replace a ``BaseScanner`` implementation in the registry."""
        self._registry.register(scanner)

    def _timeout_for_type(self, assessment_type: AssessmentType) -> int:
        if assessment_type == AssessmentType.DAST:
            return self._settings.scanner_timeout_zap
        if assessment_type == AssessmentType.SAST:
            return self._settings.scanner_timeout_semgrep
        if assessment_type == AssessmentType.SCA:
            return self._settings.scanner_timeout_osv
        return self._settings.scanner_timeout_custom

    def _repos(self) -> tuple[AssessmentRepository, VulnerabilityRepository]:
        database = self._database_factory()
        return AssessmentRepository(database), VulnerabilityRepository(database)

    def list_scanner_statuses(self) -> list[dict[str, Any]]:
        """Report honest availability for all six WebSentry assessment engines."""
        statuses: list[dict[str, Any]] = []
        for assessment_type in AssessmentType:
            default_name, default_source = _CANONICAL_SOURCE_MAP[assessment_type]
            scanner = self._registry.get(assessment_type)
            if scanner is None:
                statuses.append(
                    {
                        "assessment_type": assessment_type.value,
                        "module_name": default_name,
                        "source": default_source.value,
                        "available": False,
                        "reason": "Engine integration has not been registered yet.",
                    }
                )
                continue
            try:
                available = bool(scanner.is_available())
                reason = (
                    "Ready."
                    if available
                    else f"{scanner.module_name} is not installed or unreachable on this host."
                )
            except Exception as exc:
                available = False
                reason = f"Availability check failed ({type(exc).__name__})."
            statuses.append(
                {
                    "assessment_type": assessment_type.value,
                    "module_name": scanner.module_name,
                    "source": scanner.source.value,
                    "available": available,
                    "reason": reason,
                }
            )
        return statuses

    def trigger_assessment(
        self,
        assessment_id: str,
        *,
        owner_user_id: str,
    ) -> dict[str, Any]:
        """Validate ownership/authorization/availability, atomically claim, and queue."""
        asm_repo, _ = self._repos()
        record = asm_repo.get_by_id(assessment_id)
        if record is None or record.get("user_id") != owner_user_id:
            raise AssessmentNotFoundError(
                f"Assessment '{assessment_id}' was not found."
            )

        if not record.get("target_authorized"):
            raise ValueError(
                "Target authorization confirmation is required before running an assessment."
            )

        current_status = record.get("status")
        if current_status != AssessmentStatus.QUEUED.value:
            raise AssessmentNotRunnableError(
                f"Assessment '{assessment_id}' is currently '{current_status}' and cannot be started."
            )

        assessment_type = AssessmentType(record["assessment_type"])
        scanner = self._registry.get(assessment_type)
        if scanner is None:
            raise ScannerUnavailableError(
                f"Scanner for '{assessment_type.value}' is not yet integrated."
            )
        if not scanner.is_available():
            raise ScannerUnavailableError(
                f"{scanner.module_name} is not installed or unreachable on this host."
            )

        # Atomic DB claim prevents duplicate execution under concurrent requests.
        claimed = asm_repo.claim_for_execution(
            assessment_id,
            scanner_name=scanner.module_name,
            started_at=utc_now_iso(),
            progress_stage="validating_target",
        )
        if claimed is None:
            raise AssessmentNotRunnableError(
                f"Assessment '{assessment_id}' was already claimed or is no longer queued."
            )

        asm_repo.record_log(
            build_scan_log_document(
                assessment_id=assessment_id,
                event="scan_claimed",
                level=LogLevel.INFO,
                message=f"Assessment claimed for execution by {scanner.module_name}.",
                metadata={
                    "assessment_type": assessment_type.value,
                    "scanner_name": scanner.module_name,
                },
            )
        )

        future = self._executor.submit(
            self._execute_assessment,
            assessment_id,
            owner_user_id,
            assessment_type,
            scanner,
        )
        with self._futures_lock:
            self._futures[assessment_id] = future
        future.add_done_callback(lambda _f, aid=assessment_id: self._cleanup_future(aid))
        return claimed

    def _cleanup_future(self, assessment_id: str) -> None:
        with self._futures_lock:
            self._futures.pop(assessment_id, None)

    def wait_for_assessment(self, assessment_id: str, timeout: float = 10.0) -> None:
        """Wait for an in-flight worker future (primarily for deterministic tests)."""
        with self._futures_lock:
            future = self._futures.get(assessment_id)
        if future is not None:
            future.result(timeout=timeout)

    def _is_cancelled(self, asm_repo: AssessmentRepository, assessment_id: str) -> bool:
        latest = asm_repo.get_by_id(assessment_id)
        return latest is None or latest.get("status") == AssessmentStatus.CANCELLED.value

    def _execute_assessment(
        self,
        assessment_id: str,
        owner_user_id: str,
        assessment_type: AssessmentType,
        scanner: BaseScanner,
    ) -> None:
        start_time = time.monotonic()
        asm_repo, vuln_repo = self._repos()
        engine_lock = self._engine_locks[assessment_type]

        try:
            with engine_lock:
                if self._is_cancelled(asm_repo, assessment_id):
                    return

                record = asm_repo.get_by_id(assessment_id)
                if record is None:
                    return

                input_type = InputType(record["input_type"])
                timeout_seconds = self._timeout_for_type(assessment_type)
                options: dict[str, Any] = {
                    "cancel_check": lambda: self._is_cancelled(asm_repo, assessment_id),
                    "max_output_bytes": self._settings.scanner_max_output_bytes,
                    "target_authorized": bool(record.get("target_authorized")),
                }

                # Defense-in-depth preflight validation immediately before scanning.
                if input_type == InputType.WEBSITE_URL:
                    cleaned_url, resolved_ips = validate_url_with_dns(
                        record["input_reference"],
                        allow_private_targets=self._settings.allow_private_scan_targets,
                        resolve_dns=self._settings.url_dns_resolve_check,
                    )
                    scan_target_ref = cleaned_url
                    options["resolved_ips"] = resolved_ips
                    options["allow_private_targets"] = (
                        self._settings.allow_private_scan_targets
                    )
                else:
                    target = self._storage.resolve_scan_target(owner_user_id, assessment_id)
                    scan_target_ref = str(target.extracted_dir or target.primary_path)
                    options["primary_path"] = str(target.primary_path)
                    options["extracted_dir"] = (
                        str(target.extracted_dir) if target.extracted_dir else None
                    )
                    options["is_archive"] = target.is_archive
                    meta = record.get("input_metadata") or {}
                    options["display_name"] = meta.get(
                        "display_name", record["input_reference"]
                    )

                asm_repo.record_log(
                    build_scan_log_document(
                        assessment_id=assessment_id,
                        event="scan_preflight_passed",
                        level=LogLevel.INFO,
                        message="Preflight security checks passed.",
                    )
                )
                asm_repo.update_progress(
                    assessment_id,
                    progress_stage="executing_scanner",
                    progress_percent=25,
                )

                scan_input = ScannerInput(
                    assessment_id=assessment_id,
                    assessment_type=assessment_type,
                    input_type=input_type,
                    input_reference=scan_target_ref,
                    timeout_seconds=timeout_seconds,
                    options=options,
                )

                result = None
                for attempt in range(self._max_retries + 1):
                    if self._is_cancelled(asm_repo, assessment_id):
                        return
                    try:
                        asm_repo.record_log(
                            build_scan_log_document(
                                assessment_id=assessment_id,
                                event="scanner_started",
                                level=LogLevel.INFO,
                                message=f"Started {scanner.module_name} (attempt {attempt + 1}).",
                                metadata={"attempt": attempt + 1},
                            )
                        )
                        result = scanner.execute(scan_input)
                        break
                    except TransientScannerError as exc:
                        if attempt >= self._max_retries:
                            raise
                        asm_repo.record_log(
                            build_scan_log_document(
                                assessment_id=assessment_id,
                                event="scan_retry",
                                level=LogLevel.WARNING,
                                message=truncate_safe(
                                    f"Transient error ({exc}); retrying once.", 500
                                ),
                                metadata={"attempt": attempt + 1},
                            )
                        )
                        if self._retry_backoff_seconds > 0:
                            time.sleep(self._retry_backoff_seconds)

                if result is None:
                    raise RuntimeError("Scanner completed without returning a result.")

                if self._is_cancelled(asm_repo, assessment_id):
                    asm_repo.record_log(
                        build_scan_log_document(
                            assessment_id=assessment_id,
                            event="scan_cancelled",
                            level=LogLevel.INFO,
                            message="Assessment cancelled mid-scan; findings discarded.",
                        )
                    )
                    return

                asm_repo.update_progress(
                    assessment_id,
                    progress_stage="normalizing_findings",
                    progress_percent=75,
                )
                normalized_docs, dropped_dupes = normalize_and_deduplicate_findings(
                    assessment_id=assessment_id,
                    findings=result.findings,
                    owner_user_id=owner_user_id,
                )
                for log_line in result.logs[:20]:
                    asm_repo.record_log(
                        build_scan_log_document(
                            assessment_id=assessment_id,
                            event="scanner_output",
                            level=LogLevel.INFO,
                            message=truncate_safe(log_line, 500),
                        )
                    )

                asm_repo.update_progress(
                    assessment_id,
                    progress_stage="persisting_results",
                    progress_percent=90,
                )

                # Re-check cancellation right before persisting findings.
                if self._is_cancelled(asm_repo, assessment_id):
                    return

                inserted_count, skipped_dupes = vuln_repo.create_many_deduped(
                    normalized_docs
                )
                duration_ms = int((time.monotonic() - start_time) * 1000)

                if self._is_cancelled(asm_repo, assessment_id):
                    return

                status_updates: dict[str, Any] = {
                    "status": AssessmentStatus.COMPLETED.value,
                    "completed_at": utc_now_iso(),
                    "findings_count": inserted_count,
                    "progress_stage": "completed",
                    "progress_percent": 100,
                    "duration_ms": duration_ms,
                }
                scan_coverage = (
                    result.raw_summary.get("scan_coverage")
                    if isinstance(result.raw_summary, dict)
                    else None
                )
                if isinstance(scan_coverage, dict):
                    status_updates["scan_coverage"] = scan_coverage

                asm_repo.update_status(assessment_id, status_updates)
                if isinstance(scan_coverage, dict):
                    cov_status = str(scan_coverage.get("coverage_status", "unknown"))
                    if cov_status != "full":
                        cov_warnings = scan_coverage.get("warnings") or []
                        asm_repo.record_log(
                            build_scan_log_document(
                                assessment_id=assessment_id,
                                event="scan_coverage_warning",
                                level=LogLevel.WARNING,
                                message=truncate_safe(
                                    f"Scan finished with coverage='{cov_status}': "
                                    + ("; ".join(str(w) for w in cov_warnings[:3]) or "Limited scan coverage."),
                                    500,
                                ),
                                metadata={
                                    "coverage_status": cov_status,
                                    "http_status": scan_coverage.get("http_status"),
                                    "spider_urls_found": scan_coverage.get("spider_urls_found"),
                                },
                            )
                        )
                asm_repo.record_log(
                    build_scan_log_document(
                        assessment_id=assessment_id,
                        event="scan_completed",
                        level=LogLevel.INFO,
                        message=(
                            f"{scanner.module_name} completed in {duration_ms} ms "
                            f"with {inserted_count} normalized findings."
                        ),
                        metadata={
                            "findings_count": inserted_count,
                            "duplicates_dropped": dropped_dupes + skipped_dupes,
                            "duration_ms": duration_ms,
                            **(
                                {"coverage_status": scan_coverage.get("coverage_status")}
                                if isinstance(scan_coverage, dict)
                                else {}
                            ),
                        },
                    )
                )
        except SubprocessCancelledError:
            asm_repo.record_log(
                build_scan_log_document(
                    assessment_id=assessment_id,
                    event="scan_cancelled",
                    level=LogLevel.INFO,
                    message="Scanner process stopped because assessment was cancelled.",
                )
            )
        except SubprocessTimeoutError as exc:
            self._mark_failed(asm_repo, assessment_id, start_time, str(exc))
        except Exception as exc:
            logger.warning(
                "Assessment %s failed with %s", assessment_id, type(exc).__name__
            )
            self._mark_failed(
                asm_repo,
                assessment_id,
                start_time,
                str(exc) or f"Scanner error ({type(exc).__name__}).",
            )

    def _mark_failed(
        self,
        asm_repo: AssessmentRepository,
        assessment_id: str,
        start_time: float,
        raw_reason: str,
    ) -> None:
        if self._is_cancelled(asm_repo, assessment_id):
            return
        duration_ms = int((time.monotonic() - start_time) * 1000)
        safe_reason = truncate_safe(raw_reason, 500)
        lower_reason = safe_reason.lower()
        if "timeout" in lower_reason or "timed out" in lower_reason:
            error_cat = "timeout"
        elif "tls" in lower_reason or "ssl" in lower_reason or "certificate" in lower_reason:
            error_cat = "tls_error"
        elif "resolve" in lower_reason or "dns" in lower_reason:
            error_cat = "dns_resolution_failure"
        elif "redirect" in lower_reason:
            error_cat = "redirect_validation_failure"
        elif "blocked" in lower_reason:
            error_cat = "blocked_address"
        else:
            error_cat = "execution_error"

        asm_repo.update_status(
            assessment_id,
            {
                "status": AssessmentStatus.FAILED.value,
                "completed_at": utc_now_iso(),
                "error_details": safe_reason,
                "progress_stage": "failed",
                "duration_ms": duration_ms,
                "scan_coverage": {
                    "coverage_status": "failed",
                    "reachability": "unreachable",
                    "error_category": error_cat,
                    "scanner_completed": False,
                    "warnings": [safe_reason],
                },
            },
        )
        asm_repo.record_log(
            build_scan_log_document(
                assessment_id=assessment_id,
                event="scan_failed",
                level=LogLevel.ERROR,
                message=f"Assessment failed: {safe_reason}",
                metadata={"duration_ms": duration_ms},
            )
        )

    def shutdown(self, wait: bool = False) -> None:
        """Stop accepting new scan tasks cleanly during app shutdown."""
        self._executor.shutdown(wait=wait)


def register_builtin_analyzers(orchestrator: ScannerOrchestrator) -> None:
    """Register all 6 WebSentry engines (6B analyzers, OSV, Semgrep, ZAP)."""
    from app.analyzers.api_analyzer import APISecurityAnalyzer
    from app.analyzers.config_analyzer import ConfigurationAnalyzer
    from app.analyzers.http_analyzer import HTTPTrafficAnalyzer
    from app.scanners.osv_scanner import OSVScanner
    from app.scanners.semgrep_scanner import SemgrepScanner
    from app.scanners.zap_scanner import OWASPZAPScanner

    orchestrator.register_scanner(APISecurityAnalyzer())
    orchestrator.register_scanner(HTTPTrafficAnalyzer())
    orchestrator.register_scanner(ConfigurationAnalyzer())
    orchestrator.register_scanner(OSVScanner(orchestrator._settings))
    orchestrator.register_scanner(SemgrepScanner(orchestrator._settings))
    orchestrator.register_scanner(OWASPZAPScanner(orchestrator._settings))


default_orchestrator = ScannerOrchestrator()
register_builtin_analyzers(default_orchestrator)


def get_scanner_orchestrator() -> ScannerOrchestrator:
    """FastAPI dependency returning the process-wide scanner orchestrator."""
    return default_orchestrator

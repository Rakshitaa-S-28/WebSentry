"""Shared safe file-reading, timeout, cancellation, and redaction helpers for analyzers."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable

from app.scanners.base import ScannerInput
from app.utils.secret_redaction import truncate_safe
from app.utils.subprocess_runner import (
    SubprocessCancelledError,
    SubprocessTimeoutError,
)


def resolve_display_name(scan_input: ScannerInput) -> str:
    """Return a safe user-facing filename (never exposing server upload paths)."""
    display = scan_input.options.get("display_name")
    if isinstance(display, str) and display.strip():
        return display.strip()[:120]
    return Path(scan_input.input_reference).name[:120] or "uploaded_file"


def read_bounded_utf8_file(file_path: Path, *, max_bytes: int) -> str:
    """Read a UTF-8 text file safely with strict existence, emptiness, and size checks."""
    if not file_path.exists() or not file_path.is_file():
        raise ValueError("Uploaded analysis target file could not be located.")

    size = file_path.stat().st_size
    if size == 0:
        raise ValueError("Uploaded file is empty and cannot be analyzed.")
    if size > max_bytes:
        raise ValueError(
            f"Uploaded file exceeds analyzer size limit ({max_bytes // (1024 * 1024)} MB)."
        )

    raw = file_path.read_bytes()
    if len(raw) > max_bytes:
        raise ValueError("Uploaded file exceeds analyzer size limit.")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Uploaded file is not valid UTF-8 text.") from exc


def check_guard(
    start_time: float,
    timeout_seconds: float,
    cancel_check: Callable[[], bool] | None,
) -> None:
    """Abort analysis promptly if cancelled or past its execution timeout."""
    if cancel_check is not None and cancel_check():
        raise SubprocessCancelledError("Assessment was cancelled during analysis.")
    if (time.monotonic() - start_time) >= timeout_seconds:
        raise SubprocessTimeoutError(
            f"Analyzer exceeded timeout limit ({int(timeout_seconds)} seconds)."
        )


def safe_evidence(text: str, max_len: int = 400) -> str:
    """Redact secrets and trim evidence snippets safely."""
    return truncate_safe(text, max_len)


def get_primary_path(scan_input: ScannerInput) -> Path:
    """Resolve the single stored input file path handed by the orchestrator."""
    opt_path = scan_input.options.get("primary_path")
    if isinstance(opt_path, str) and opt_path.strip():
        return Path(opt_path)
    return Path(scan_input.input_reference)


def get_cancel_check(scan_input: ScannerInput) -> Callable[[], bool] | None:
    check: Any = scan_input.options.get("cancel_check")
    return check if callable(check) else None

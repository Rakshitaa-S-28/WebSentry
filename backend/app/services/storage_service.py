"""Isolated per-user / per-assessment upload storage service for WebSentry.

Security guarantees:
- Writes strictly inside ``uploads/<user_id>/<assessment_id>/`` (outside frontend public dir).
- Uses server-generated UUID filenames (never trusts user-supplied filenames on disk).
- Streams uploads in 64 KB chunks and aborts immediately if size exceeds limit.
- Computes SHA-256 checksum while streaming.
- Extracts supported archives safely entry-by-entry (never ``extractall``).
- Never exposes absolute server filesystem paths in returned metadata.
- Provides rollback cleanup if database insertion fails.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from uuid import uuid4

from app.config.settings import Settings, settings as default_settings
from app.models.enums import InputType
from app.utils.archive_safety import safe_extract_archive
from app.utils.file_validation import (
    FileValidationError,
    PayloadTooLargeError,
    is_archive_extension,
    sanitize_display_filename,
    validate_file_signature,
    validate_filename_for_input_type,
    validate_structured_content,
)
from app.utils.security import resolve_safe_upload_path

_CHUNK_SIZE = 64 * 1024  # 64 KB


@dataclass(frozen=True)
class ScanTarget:
    """Resolved on-disk target handed strictly to internal Phase 6 scanners."""

    primary_path: Path
    is_archive: bool
    extracted_dir: Path | None = None


@dataclass(frozen=True)
class StoredUploadResult:
    """Safe metadata returned to the service/DB layer (no absolute disk paths)."""

    logical_reference: str
    display_name: str
    extension: str
    size_bytes: int
    sha256: str
    content_type: str | None
    validated_format: str
    extracted_files_count: int = 0

    def to_metadata_dict(self) -> dict[str, object]:
        return {
            "display_name": self.display_name,
            "extension": self.extension,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "content_type": self.content_type,
            "validated_format": self.validated_format,
            "extracted_files_count": self.extracted_files_count,
        }


class StorageService:
    """Manages isolated filesystem storage for uploaded assessment inputs."""

    def __init__(self, app_settings: Settings = default_settings) -> None:
        self._settings = app_settings
        self._base_dir = app_settings.upload_dir.resolve()

    def _assessment_dir(self, user_id: str, assessment_id: str) -> Path:
        relative = f"{user_id}/{assessment_id}"
        return resolve_safe_upload_path(self._base_dir, relative)

    def store_upload(
        self,
        *,
        user_id: str,
        assessment_id: str,
        input_type: InputType,
        original_filename: str,
        content_type: str | None,
        stream: BinaryIO,
    ) -> StoredUploadResult:
        """Validate, stream, hash, store, and optionally extract an uploaded file."""
        display_name = sanitize_display_filename(original_filename)
        extension, max_bytes = validate_filename_for_input_type(
            display_name,
            input_type,
            global_max_mb=self._settings.max_upload_size_mb,
        )

        # Build a clean server-generated filename preserving a safe extension.
        safe_ext = extension if extension.startswith(".") else f".{extension}"
        server_filename = f"{uuid4().hex}{safe_ext}"
        target_dir = self._assessment_dir(user_id, assessment_id)
        target_dir.mkdir(parents=True, exist_ok=True)
        dest_path = target_dir / server_filename

        hasher = hashlib.sha256()
        total_bytes = 0
        header = bytearray()
        # Keep non-archive payloads in memory (bounded <= 10 MB for text inputs)
        # so we can run safe UTF-8 / JSON / YAML / HAR parsing checks.
        is_archive = is_archive_extension(extension)
        buffered_chunks: list[bytes] | None = None if is_archive else []

        try:
            with dest_path.open("wb") as out_file:
                while True:
                    chunk = stream.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_bytes:
                        raise PayloadTooLargeError(
                            f"Uploaded file exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB)."
                        )
                    if len(header) < 64:
                        needed = 64 - len(header)
                        header.extend(chunk[:needed])
                    hasher.update(chunk)
                    out_file.write(chunk)
                    if buffered_chunks is not None:
                        buffered_chunks.append(chunk)

            if total_bytes == 0:
                raise FileValidationError("Uploaded file is empty.")

            validate_file_signature(bytes(header), extension)

            if is_archive:
                extracted_count = safe_extract_archive(
                    dest_path,
                    target_dir / "extracted",
                    max_files=self._settings.max_archive_files,
                    max_total_bytes=self._settings.max_extracted_size_mb * 1024 * 1024,
                    max_compression_ratio=self._settings.max_archive_compression_ratio,
                )
                validated_format = f"archive:{extension.lstrip('.')}"
            else:
                extracted_count = 0
                raw_bytes = b"".join(buffered_chunks or [])
                validated_format = validate_structured_content(
                    raw_bytes,
                    input_type,
                    extension,
                )

            logical_reference = f"uploads/{user_id}/{assessment_id}/{server_filename}"
            return StoredUploadResult(
                logical_reference=logical_reference,
                display_name=display_name,
                extension=safe_ext,
                size_bytes=total_bytes,
                sha256=hasher.hexdigest(),
                content_type=content_type,
                validated_format=validated_format,
                extracted_files_count=extracted_count,
            )
        except Exception:
            self.cleanup_assessment_storage(user_id, assessment_id)
            raise

    def resolve_scan_target(self, user_id: str, assessment_id: str) -> ScanTarget:
        """Return the isolated stored file (and extracted dir) for one assessment."""
        target_dir = self._assessment_dir(user_id, assessment_id)
        if not target_dir.is_dir():
            raise FileNotFoundError(
                f"Stored upload directory not found for assessment '{assessment_id}'."
            )
        files = sorted(
            path for path in target_dir.iterdir() if path.is_file()
        )
        if not files:
            raise FileNotFoundError(
                f"No uploaded file found for assessment '{assessment_id}'."
            )
        primary_path = files[0].resolve()
        if not primary_path.is_relative_to(self._base_dir):
            raise ValueError("Resolved scan target escapes the upload directory.")
        extracted_dir = target_dir / "extracted"
        has_extracted = extracted_dir.is_dir()
        if has_extracted and not extracted_dir.resolve().is_relative_to(self._base_dir):
            raise ValueError("Resolved extracted directory escapes the upload directory.")
        return ScanTarget(
            primary_path=primary_path,
            is_archive=has_extracted,
            extracted_dir=extracted_dir.resolve() if has_extracted else None,
        )

    def cleanup_assessment_storage(self, user_id: str, assessment_id: str) -> None:
        """Delete an assessment's isolated upload directory cleanly."""
        try:
            target_dir = self._assessment_dir(user_id, assessment_id)
        except ValueError:
            return
        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)
        # Clean up empty parent user directory if nothing else remains.
        user_dir = target_dir.parent
        if user_dir != self._base_dir and user_dir.exists():
            try:
                if not any(user_dir.iterdir()):
                    user_dir.rmdir()
            except OSError:
                pass

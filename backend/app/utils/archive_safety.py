"""Safe ZIP and TAR.GZ archive extraction with Zip-Slip & zip-bomb defenses.

Never calls ``extractall()``. Every member is validated entry-by-entry against:
- Path traversal (`..`), absolute paths, Windows drive letters, null bytes
- Symbolic links, hardlinks, FIFOs, and device files (strictly rejected)
- Nested archives (rejected to prevent recursive decompression bombs)
- Max extracted file count
- Max total extracted bytes
- Max compression ratio (uncompressed / compressed)
"""

from __future__ import annotations

import shutil
import tarfile
import zipfile
from pathlib import Path

from app.utils.file_validation import detect_extension, is_archive_extension
from app.utils.security import validate_archive_member_path

_CHUNK_SIZE = 64 * 1024  # 64 KB streaming chunks
_ZIP_SYMLINK_MODE = 0o120000


class ArchiveSecurityError(ValueError):
    """Raised when an archive violates traversal, symlink, or zip-bomb policy."""


def _assert_safe_member_name(name: str) -> None:
    if "\x00" in name:
        raise ArchiveSecurityError("Archive member contains a null byte.")
    ext = detect_extension(name)
    if is_archive_extension(ext):
        raise ArchiveSecurityError("Nested archives are not allowed.")


def safe_extract_archive(
    archive_path: Path,
    extract_dir: Path,
    *,
    max_files: int = 500,
    max_total_bytes: int = 50 * 1024 * 1024,
    max_compression_ratio: int = 50,
) -> int:
    """Safely extract a ``.zip``, ``.tar.gz``, or ``.tgz`` archive.

    Returns the number of extracted regular files. On any error, deletes
    ``extract_dir`` contents so no partial/unsafe files remain on disk.
    """
    extract_dir.mkdir(parents=True, exist_ok=True)
    ext = detect_extension(archive_path.name)
    compressed_size = max(archive_path.stat().st_size, 1)

    try:
        if ext == ".zip":
            return _extract_zip(
                archive_path,
                extract_dir,
                compressed_size=compressed_size,
                max_files=max_files,
                max_total_bytes=max_total_bytes,
                max_compression_ratio=max_compression_ratio,
            )
        if ext in {".tar.gz", ".tgz"}:
            return _extract_tar_gz(
                archive_path,
                extract_dir,
                compressed_size=compressed_size,
                max_files=max_files,
                max_total_bytes=max_total_bytes,
                max_compression_ratio=max_compression_ratio,
            )
        raise ArchiveSecurityError(f"Unsupported archive format: {ext}")
    except Exception:
        shutil.rmtree(extract_dir, ignore_errors=True)
        raise


def _extract_zip(
    archive_path: Path,
    extract_dir: Path,
    *,
    compressed_size: int,
    max_files: int,
    max_total_bytes: int,
    max_compression_ratio: int,
) -> int:
    file_count = 0
    total_written = 0

    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except zipfile.BadZipFile as exc:
        raise ArchiveSecurityError("Uploaded ZIP archive is corrupted or invalid.") from exc

    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue

            # Reject symlinks encoded in POSIX external_attr.
            mode = (info.external_attr >> 16) & 0o170000
            if mode == _ZIP_SYMLINK_MODE:
                raise ArchiveSecurityError("Symbolic links inside archives are blocked.")

            _assert_safe_member_name(info.filename)
            try:
                target_path = validate_archive_member_path(extract_dir, info.filename)
            except ValueError as exc:
                raise ArchiveSecurityError(str(exc)) from exc

            file_count += 1
            if file_count > max_files:
                raise ArchiveSecurityError(
                    f"Archive exceeds maximum allowed file count ({max_files})."
                )

            if info.file_size > max_total_bytes:
                raise ArchiveSecurityError(
                    "Archive entry exceeds maximum allowed extracted size."
                )

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > max_total_bytes:
                        raise ArchiveSecurityError(
                            "Archive exceeds maximum allowed extracted size."
                        )
                    if total_written > compressed_size * max_compression_ratio and total_written > 1024 * 1024:
                        raise ArchiveSecurityError(
                            "Archive compression ratio exceeds safe threshold (possible zip bomb)."
                        )
                    dst.write(chunk)

    return file_count


def _extract_tar_gz(
    archive_path: Path,
    extract_dir: Path,
    *,
    compressed_size: int,
    max_files: int,
    max_total_bytes: int,
    max_compression_ratio: int,
) -> int:
    file_count = 0
    total_written = 0

    try:
        tf = tarfile.open(archive_path, "r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise ArchiveSecurityError("Uploaded TAR.GZ archive is corrupted or invalid.") from exc

    with tf:
        for member in tf.getmembers():
            if member.isdir():
                continue
            if not member.isfile():
                raise ArchiveSecurityError(
                    "Symlinks, hardlinks, and special files inside archives are blocked."
                )

            _assert_safe_member_name(member.name)
            try:
                target_path = validate_archive_member_path(extract_dir, member.name)
            except ValueError as exc:
                raise ArchiveSecurityError(str(exc)) from exc

            file_count += 1
            if file_count > max_files:
                raise ArchiveSecurityError(
                    f"Archive exceeds maximum allowed file count ({max_files})."
                )

            src = tf.extractfile(member)
            if src is None:
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > max_total_bytes:
                        raise ArchiveSecurityError(
                            "Archive exceeds maximum allowed extracted size."
                        )
                    if total_written > compressed_size * max_compression_ratio and total_written > 1024 * 1024:
                        raise ArchiveSecurityError(
                            "Archive compression ratio exceeds safe threshold (possible zip bomb)."
                        )
                    dst.write(chunk)

    return file_count

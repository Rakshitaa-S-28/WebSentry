"""File validation, signature checking, and safe parser pre-checks.

Never executes, imports, or evaluates uploaded source code or configuration.
Uses ``yaml.safe_load`` exclusively (never ``yaml.load``).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import yaml

from app.models.enums import InputType

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._\-]")

# Binary executable magic signatures rejected for text/code/config uploads.
_EXECUTABLE_SIGNATURES: tuple[bytes, ...] = (
    b"MZ",                  # Windows PE / EXE / DLL
    b"\x7fELF",             # Linux ELF binary
    b"\xfe\xed\xfa\xce",    # Mach-O 32-bit BE
    b"\xfe\xed\xfa\xcf",    # Mach-O 64-bit BE
    b"\xce\xfa\xed\xfe",    # Mach-O 32-bit LE
    b"\xcf\xfa\xed\xfe",    # Mach-O 64-bit LE
    b"\xca\xfe\xba\xbe",    # Mach-O universal / Java class
)
_ZIP_SIGNATURES: tuple[bytes, ...] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_GZIP_SIGNATURE = b"\x1f\x8b"


class FileValidationError(ValueError):
    """Raised when an uploaded file fails extension, MIME, signature, or content checks."""


class UnsupportedFileTypeError(FileValidationError):
    """Raised when a file extension or MIME type is not on the allowlist (HTTP 415)."""


class PayloadTooLargeError(ValueError):
    """Raised when an uploaded file exceeds its configured size limit (HTTP 413)."""


@dataclass(frozen=True)
class InputUploadRule:
    """Validation policy for one file-based ``InputType``."""

    allowed_extensions: frozenset[str] = frozenset()
    allowed_exact_names: frozenset[str] = frozenset()
    allowed_archive_extensions: frozenset[str] = frozenset()
    max_size_mb: int = 25
    blocked_exact_names: frozenset[str] = frozenset()


INPUT_UPLOAD_RULES: dict[InputType, InputUploadRule] = {
    InputType.SOURCE_CODE: InputUploadRule(
        allowed_extensions=frozenset(
            {
                ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php",
                ".rb", ".cs", ".c", ".cpp", ".h", ".html", ".sql",
            }
        ),
        allowed_archive_extensions=frozenset({".zip", ".tar.gz", ".tgz"}),
        max_size_mb=25,
    ),
    InputType.DEPENDENCY_FILE: InputUploadRule(
        allowed_exact_names=frozenset(
            {
                "package-lock.json",
                "yarn.lock",
                "pnpm-lock.yaml",
                "requirements.txt",
                "pipfile.lock",
                "poetry.lock",
                "uv.lock",
                "go.mod",
                "cargo.lock",
                "composer.lock",
            }
        ),
        max_size_mb=5,
    ),
    InputType.API_SPEC: InputUploadRule(
        allowed_extensions=frozenset({".json", ".yaml", ".yml"}),
        max_size_mb=5,
    ),
    InputType.HTTP_TRAFFIC: InputUploadRule(
        allowed_extensions=frozenset({".har", ".json", ".txt", ".http", ".log"}),
        max_size_mb=10,
    ),
    InputType.CONFIG_FILE: InputUploadRule(
        allowed_extensions=frozenset(
            {".conf", ".ini", ".cfg", ".json", ".yaml", ".yml", ".toml", ".xml", ".nginx", ".htaccess"}
        ),
        allowed_exact_names=frozenset({".env.example", ".env.sample", ".htaccess"}),
        blocked_exact_names=frozenset({".env", ".env.local", ".env.production", ".env.development"}),
        max_size_mb=2,
    ),
}


def sanitize_display_filename(raw_name: str) -> str:
    """Return a safe display-only basename capped at 120 characters."""
    if not raw_name or _CONTROL_CHAR_RE.search(raw_name):
        raise FileValidationError("Uploaded filename is empty or contains invalid characters.")
    # Strip any Windows or POSIX directory prefix.
    base = PurePosixPath(raw_name.replace("\\", "/")).name.strip()
    if not base or base in {".", ".."}:
        raise FileValidationError("Uploaded filename is invalid.")
    cleaned = _UNSAFE_FILENAME_RE.sub("_", base)
    if not cleaned or cleaned in {".", ".."}:
        raise FileValidationError("Uploaded filename is invalid.")
    return cleaned[:120]


def detect_extension(filename: str) -> str:
    """Return lowercase extension supporting double extension ``.tar.gz``."""
    lower = filename.lower()
    if lower.endswith(".tar.gz"):
        return ".tar.gz"
    return PurePosixPath(lower).suffix


def is_archive_extension(extension: str) -> bool:
    return extension in {".zip", ".tar.gz", ".tgz"}


def validate_filename_for_input_type(
    display_name: str,
    input_type: InputType,
    *,
    global_max_mb: int = 25,
) -> tuple[str, int]:
    """Check extension/exact-name allowlist; return ``(extension, max_bytes)``."""
    rule = INPUT_UPLOAD_RULES.get(input_type)
    if rule is None:
        raise UnsupportedFileTypeError(
            f"Input type '{input_type.value}' does not accept file uploads."
        )

    lower_name = display_name.lower()
    if lower_name in rule.blocked_exact_names:
        raise UnsupportedFileTypeError(
            f"Uploading live environment file '{display_name}' is blocked to prevent "
            "accidental credential storage. Upload '.env.example' or '.env.sample' instead."
        )

    ext = detect_extension(display_name)
    allowed_exact = lower_name in rule.allowed_exact_names
    allowed_ext = ext in rule.allowed_extensions or ext in rule.allowed_archive_extensions

    if not allowed_exact and not allowed_ext:
        raise UnsupportedFileTypeError(
            f"File '{display_name}' is not an allowed format for '{input_type.value}'."
        )

    effective_max_mb = min(rule.max_size_mb, global_max_mb)
    return (ext or lower_name), effective_max_mb * 1024 * 1024


def validate_file_signature(header: bytes, extension: str) -> None:
    """Verify magic bytes match expected archive or non-binary text format."""
    if not header:
        raise FileValidationError("Uploaded file is empty.")

    if extension == ".zip":
        if not any(header.startswith(sig) for sig in _ZIP_SIGNATURES):
            raise FileValidationError("File signature does not match a valid ZIP archive.")
        return

    if extension in {".tar.gz", ".tgz"}:
        if not header.startswith(_GZIP_SIGNATURE):
            raise FileValidationError("File signature does not match a valid GZIP archive.")
        return

    # Non-archive inputs must never masquerade as native executables/binaries.
    if any(header.startswith(sig) for sig in _EXECUTABLE_SIGNATURES):
        raise FileValidationError("Executable or binary files are not allowed.")
    if b"\x00" in header:
        raise FileValidationError("Binary content is not allowed for this input type.")


def _check_nesting_depth(obj: Any, max_depth: int = 20, _depth: int = 0) -> None:
    if _depth > max_depth:
        raise FileValidationError("Structured document exceeds maximum allowed nesting depth.")
    if isinstance(obj, dict):
        for val in obj.values():
            _check_nesting_depth(val, max_depth, _depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_nesting_depth(item, max_depth, _depth + 1)


def validate_structured_content(
    content_bytes: bytes,
    input_type: InputType,
    extension: str,
) -> str:
    """Run safe, non-executing content sanity checks and return format label."""
    if is_archive_extension(extension):
        return f"archive:{extension.lstrip('.')}"

    try:
        text = content_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FileValidationError("File must be valid UTF-8 text.") from exc

    if input_type == InputType.API_SPEC:
        try:
            parsed = json.loads(text) if extension == ".json" else yaml.safe_load(text)
        except Exception as exc:
            raise FileValidationError(
                "API specification could not be parsed as valid JSON or YAML."
            ) from exc
        if not isinstance(parsed, dict):
            raise FileValidationError("API specification must be a JSON/YAML object.")
        _check_nesting_depth(parsed, max_depth=25)
        if not ("openapi" in parsed or "swagger" in parsed):
            raise FileValidationError(
                "API specification must contain an 'openapi' or 'swagger' field."
            )
        if not isinstance(parsed.get("paths"), dict):
            raise FileValidationError("API specification must contain a 'paths' object.")
        return "openapi" if "openapi" in parsed else "swagger"

    if input_type == InputType.DEPENDENCY_FILE and extension == ".json":
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise FileValidationError("Dependency JSON file is malformed.") from exc
        if not isinstance(parsed, dict):
            raise FileValidationError("Dependency JSON file must be an object.")
        _check_nesting_depth(parsed, max_depth=25)
        return "dependency-json"

    if input_type == InputType.HTTP_TRAFFIC and extension in {".har", ".json"}:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise FileValidationError("HTTP traffic JSON/HAR file is malformed.") from exc
        if not isinstance(parsed, dict):
            raise FileValidationError("HTTP traffic JSON/HAR file must be an object.")
        log_node = parsed.get("log")
        if not isinstance(log_node, dict) or not isinstance(log_node.get("entries"), list):
            raise FileValidationError("HTTP traffic JSON/HAR file must contain a 'log.entries' array.")
        return "har" if extension == ".har" else "http-json"

    if input_type == InputType.CONFIG_FILE:
        if extension == ".json":
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise FileValidationError("Configuration JSON file is malformed.") from exc
            if not isinstance(parsed, (dict, list)):
                raise FileValidationError("Configuration JSON must be an object or array.")
            _check_nesting_depth(parsed, max_depth=25)
            return "config-json"
        if extension in {".yaml", ".yml"}:
            try:
                parsed = yaml.safe_load(text)
            except yaml.YAMLError as exc:
                raise FileValidationError("Configuration YAML file is malformed.") from exc
            if parsed is not None and not isinstance(parsed, (dict, list)):
                raise FileValidationError("Configuration YAML must be a mapping or sequence.")
            _check_nesting_depth(parsed, max_depth=25)
            return "config-yaml"

    return f"text:{extension.lstrip('.')}"


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

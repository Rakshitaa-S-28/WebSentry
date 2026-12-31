"""Security foundation utilities for WebSentry.

These helpers establish defensive boundaries before file uploads (Phase 5)
and active/passive security scanners (Phase 6) are implemented:

1. Credential redaction for logs and diagnostics (`mask_mongodb_uri`).
2. SSRF-aware URL validation for authorized dynamic targets.
3. Safe input-reference validation (rejects null bytes & path traversal).
4. Isolated upload path resolution & Zip-Slip archive extraction protection.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.azure.internal",
    }
)


def mask_mongodb_uri(uri: str) -> str:
    """Mask username and password inside a MongoDB URI before logging.

    Example:
        ``mongodb+srv://alice:secret@cluster.example.net/db``
        -> ``mongodb+srv://***:***@cluster.example.net/db``
    """
    if not uri:
        return ""
    try:
        parsed = urlsplit(uri)
        if parsed.username is not None or parsed.password is not None:
            host = parsed.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port_part = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://***:***@{host}{port_part}{parsed.path}"
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    except Exception:
        # Never risk leaking the raw string if parsing fails.
        return "<redacted-mongodb-uri>"


def validate_url_target(
    raw_url: str,
    *,
    allow_private_targets: bool = False,
) -> str:
    """Validate an HTTP(S) target URL with baseline SSRF protections.

    Blocks:
    - Non-HTTP(S) schemes (e.g., ``file://``, ``gopher://``, ``ftp://``).
    - Embedded credentials (``https://user:pass@host``).
    - Control characters and malformed hostnames.
    - Loopback, private, link-local, multicast, reserved, and cloud-metadata
      IPs/hostnames unless ``allow_private_targets=True`` is explicitly set for
      an isolated lab environment.

    Note: Phase 6 DAST execution must ALSO resolve DNS and re-validate the
    resolved IP at connection time to defend against DNS rebinding.
    """
    url = raw_url.strip()
    if not url or _CONTROL_CHAR_RE.search(url):
        raise ValueError("Target URL must be non-empty and contain no control characters.")
    if len(url) > 2048:
        raise ValueError("Target URL exceeds maximum length of 2048 characters.")

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URL must not contain embedded credentials.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("Target URL must include a valid hostname.")

    if not allow_private_targets:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".internal"):
            raise ValueError("Private, loopback, or metadata hostnames are blocked.")
        try:
            ip_obj = ipaddress.ip_address(hostname)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                raise ValueError(
                    "Private, loopback, link-local, or reserved IP targets are blocked."
                )
        except ValueError as exc:
            # Re-raise our explicit SSRF error; ignore ip_address parse failures
            # because `hostname` is a normal domain name.
            if "blocked" in str(exc):
                raise

    return url


def validate_safe_file_reference(raw_ref: str) -> str:
    """Validate a logical file/artifact reference string (no real file read).

    Rejects control characters, drive-letter absolute paths, leading slashes,
    and parent-directory traversal segments (``..``).
    """
    ref = raw_ref.strip()
    if not ref or _CONTROL_CHAR_RE.search(ref):
        raise ValueError("Input reference must be non-empty and contain no control characters.")
    if len(ref) > 512:
        raise ValueError("Input reference exceeds maximum length of 512 characters.")
    if ref.startswith(("/", "\\")) or re.match(r"^[a-zA-Z]:", ref):
        raise ValueError("Input reference must be a relative logical reference, not an absolute path.")

    normalized = ref.replace("\\", "/")
    parts = [part for part in normalized.split("/") if part]
    if not parts or any(part == ".." for part in parts):
        raise ValueError("Input reference must not contain path traversal segments ('..').")

    return normalized


def resolve_safe_upload_path(base_dir: Path, relative_name: str) -> Path:
    """Resolve an upload path strictly inside ``base_dir`` (Phase 5 helper).

    Prevents directory traversal escapes such as ``../../etc/passwd``.
    """
    cleaned = validate_safe_file_reference(relative_name)
    resolved_base = base_dir.resolve()
    resolved_target = (resolved_base / cleaned).resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise ValueError("Resolved upload path escapes the isolated upload directory.")
    return resolved_target


def validate_archive_member_path(extract_dir: Path, member_name: str) -> Path:
    """Guard against Zip-Slip attacks during archive extraction (Phase 5 helper)."""
    return resolve_safe_upload_path(extract_dir, member_name)

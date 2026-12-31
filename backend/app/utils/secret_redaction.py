"""Secret redaction and safe text truncation helpers for WebSentry Phase 6.

Applied to scanner evidence, descriptions, error details, and scan logs
BEFORE anything is written to MongoDB or returned by an API endpoint.
"""

from __future__ import annotations

import re

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # MongoDB / DB / URI credentials: scheme://user:pass@host
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"),
        r"\1***:***@",
    ),
    # Authorization Bearer / Basic headers
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-~+/=]+"),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(?i)(authorization\s*[:=]\s*basic\s+)[A-Za-z0-9+/=]+"),
        r"\1[REDACTED]",
    ),
    # Standalone Bearer token strings
    (
        re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]{16,}"),
        r"\1[REDACTED]",
    ),
    # Cookie / Set-Cookie values
    (
        re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]{4,}"),
        r"\1[REDACTED]",
    ),
    # JWT-like 3-part base64url tokens
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    # Common cloud / API key prefixes
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    # Generic key/password/secret/token assignments (env, JSON, YAML, INI, query)
    (
        re.compile(
            r"""(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']?)([^"'\s&;,\r\n]{4,})"""
        ),
        r"\1[REDACTED]",
    ),
)


def redact_secrets(text: str | None) -> str:
    """Mask likely credentials, tokens, cookies, and API keys inside text."""
    if not text:
        return ""
    sanitized = str(text)
    for pattern, replacement in _REDACTION_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def truncate_safe(text: str | None, max_length: int) -> str:
    """Redact secrets and trim text cleanly to ``max_length`` characters."""
    cleaned = redact_secrets(text)
    if len(cleaned) <= max_length:
        return cleaned
    if max_length <= 3:
        return cleaned[:max_length]
    return cleaned[: max_length - 3] + "..."

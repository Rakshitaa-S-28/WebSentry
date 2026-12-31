"""Identifier and UTC timestamp helpers for WebSentry domain records."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


def generate_id(prefix: str) -> str:
    """Generate a readable, collision-resistant prefixed identifier.

    Example: ``generate_id("asm") -> "asm_4f8b92c1e7a04d53b219f8c4a12e6d30"``

    Using prefixed IDs instead of exposing raw MongoDB ObjectIds keeps API
    responses database-agnostic, human-readable in logs, and easy to correlate
    across assessments, findings, scan logs, and reports.
    """
    return f"{prefix}_{uuid4().hex}"

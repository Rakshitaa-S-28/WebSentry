"""Vulnerability normalization, secret redaction, and deduplication service.

Every finding emitted by any of WebSentry's 6 engines passes through this
module before being persisted to MongoDB so records share uniform severity
labels, safe truncated text, redacted evidence, and deterministic SHA-256
deduplication fingerprints.
"""

from __future__ import annotations

import hashlib
from typing import Any

from app.models.documents import build_vulnerability_document
from app.schemas.finding import FindingCreateSchema
from app.utils.secret_redaction import truncate_safe

_MAX_TITLE = 200
_MAX_CATEGORY = 120
_MAX_DESCRIPTION = 4000
_MAX_COMPONENT = 512
_MAX_EVIDENCE = 4000
_MAX_REMEDIATION = 4000


def compute_finding_fingerprint(
    *,
    assessment_id: str,
    source: str,
    title: str,
    affected_component: str,
    evidence_hint: str = "",
) -> str:
    """Compute a deterministic SHA-256 deduplication key for one finding."""
    canonical = "|".join(
        [
            assessment_id.strip(),
            source.strip().lower(),
            " ".join(title.lower().split()),
            affected_component.strip().lower(),
            " ".join(evidence_hint.lower().split())[:160],
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_and_deduplicate_findings(
    *,
    assessment_id: str,
    findings: list[FindingCreateSchema],
    owner_user_id: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Redact secrets, enforce bounds, deduplicate, and build MongoDB documents.

    Returns ``(unique_documents, duplicate_count_dropped)``.
    """
    seen_fingerprints: set[str] = set()
    documents: list[dict[str, Any]] = []
    dropped = 0

    for item in findings:
        title = truncate_safe(item.title, _MAX_TITLE).strip() or "Untitled Finding"
        category = truncate_safe(item.category, _MAX_CATEGORY).strip() or "Security"
        description = (
            truncate_safe(item.description, _MAX_DESCRIPTION).strip()
            or "No description provided."
        )
        affected = truncate_safe(item.affected_component, _MAX_COMPONENT).strip() or "/"
        evidence = truncate_safe(item.evidence, _MAX_EVIDENCE)
        remediation = truncate_safe(item.remediation, _MAX_REMEDIATION).strip()

        fingerprint = compute_finding_fingerprint(
            assessment_id=assessment_id,
            source=item.source.value,
            title=title,
            affected_component=affected,
            evidence_hint=evidence,
        )
        if fingerprint in seen_fingerprints:
            dropped += 1
            continue
        seen_fingerprints.add(fingerprint)

        documents.append(
            build_vulnerability_document(
                assessment_id=assessment_id,
                user_id=owner_user_id,
                title=title,
                severity=item.severity,
                category=category,
                description=description,
                source=item.source,
                affected_component=affected,
                evidence=evidence,
                remediation=remediation,
                fingerprint=fingerprint,
            )
        )

    return documents, dropped

"""MongoDB collection names and idempotent index definitions.

All five core collections for WebSentry:
- ``users``           : Account records (authentication implemented in Phase 4)
- ``assessments``     : Assessment jobs & lifecycle metadata
- ``vulnerabilities`` : Normalized findings shared by all 6 assessment modules
- ``scan_logs``       : Auditable execution & lifecycle events
- ``reports``         : Generated security assessment report metadata (Phase 7)

Relationships (logical foreign keys using prefixed IDs):
- ``users.user_id`` <- ``assessments.user_id``, ``reports.user_id``
- ``assessments.assessment_id`` <- ``vulnerabilities.assessment_id``,
  ``scan_logs.assessment_id``, ``reports.assessment_id``
"""

from __future__ import annotations

from typing import Any

from pymongo import ASCENDING, DESCENDING, IndexModel

USERS_COLLECTION = "users"
ASSESSMENTS_COLLECTION = "assessments"
VULNERABILITIES_COLLECTION = "vulnerabilities"
SCAN_LOGS_COLLECTION = "scan_logs"
REPORTS_COLLECTION = "reports"

ALL_COLLECTIONS: tuple[str, ...] = (
    USERS_COLLECTION,
    ASSESSMENTS_COLLECTION,
    VULNERABILITIES_COLLECTION,
    SCAN_LOGS_COLLECTION,
    REPORTS_COLLECTION,
)


def build_index_specs() -> dict[str, list[IndexModel]]:
    """Return idempotent index definitions for every WebSentry collection."""
    return {
        USERS_COLLECTION: [
            IndexModel([("user_id", ASCENDING)], unique=True, name="uq_users_user_id"),
            IndexModel([("email", ASCENDING)], unique=True, name="uq_users_email"),
        ],
        ASSESSMENTS_COLLECTION: [
            IndexModel(
                [("assessment_id", ASCENDING)],
                unique=True,
                name="uq_assessments_assessment_id",
            ),
            IndexModel(
                [("user_id", ASCENDING), ("created_at", DESCENDING)],
                name="ix_assessments_user_created",
            ),
            IndexModel(
                [("status", ASCENDING), ("created_at", DESCENDING)],
                name="ix_assessments_status_created",
            ),
            IndexModel(
                [("assessment_type", ASCENDING)],
                name="ix_assessments_type",
            ),
            IndexModel(
                [("user_id", ASCENDING), ("input_type", ASCENDING)],
                name="ix_assessments_user_input_type",
            ),
        ],
        VULNERABILITIES_COLLECTION: [
            IndexModel(
                [("finding_id", ASCENDING)],
                unique=True,
                name="uq_vulnerabilities_finding_id",
            ),
            IndexModel(
                [("assessment_id", ASCENDING), ("severity", ASCENDING)],
                name="ix_vulnerabilities_assessment_severity",
            ),
            IndexModel(
                [("user_id", ASCENDING), ("severity", ASCENDING)],
                name="ix_vulnerabilities_user_severity",
            ),
            IndexModel(
                [("source", ASCENDING)],
                name="ix_vulnerabilities_source",
            ),
            IndexModel(
                [("status", ASCENDING)],
                name="ix_vulnerabilities_status",
            ),
            IndexModel(
                [("assessment_id", ASCENDING), ("fingerprint", ASCENDING)],
                unique=True,
                partialFilterExpression={"fingerprint": {"$type": "string"}},
                name="uq_vulnerabilities_assessment_fingerprint",
            ),
        ],
        SCAN_LOGS_COLLECTION: [
            IndexModel(
                [("log_id", ASCENDING)],
                unique=True,
                name="uq_scan_logs_log_id",
            ),
            IndexModel(
                [("assessment_id", ASCENDING), ("timestamp", ASCENDING)],
                name="ix_scan_logs_assessment_time",
            ),
        ],
        REPORTS_COLLECTION: [
            IndexModel(
                [("report_id", ASCENDING)],
                unique=True,
                name="uq_reports_report_id",
            ),
            IndexModel(
                [("assessment_id", ASCENDING), ("generated_at", DESCENDING)],
                name="ix_reports_assessment_generated",
            ),
            IndexModel(
                [("user_id", ASCENDING)],
                name="ix_reports_user_id",
            ),
        ],
    }


def ensure_indexes(database: Any) -> dict[str, list[str]]:
    """Create indexes across all collections (safe to run repeatedly).

    In MongoDB, calling ``create_indexes`` also materializes each collection
    if it does not yet exist.
    """
    created: dict[str, list[str]] = {}
    for collection_name, index_models in build_index_specs().items():
        created[collection_name] = database[collection_name].create_indexes(
            index_models
        )
    return created


def verify_collections_and_indexes(database: Any) -> dict[str, object]:
    """Verify all five collections and expected index names exist."""
    existing_collections = set(database.list_collection_names())
    specs = build_index_specs()

    missing_collections = sorted(set(ALL_COLLECTIONS) - existing_collections)
    missing_indexes: dict[str, list[str]] = {}

    for collection_name, index_models in specs.items():
        if collection_name not in existing_collections:
            continue
        existing_index_names = set(database[collection_name].index_information().keys())
        expected_names = {
            model.document["name"]
            for model in index_models
            if "name" in model.document
        }
        missing = sorted(expected_names - existing_index_names)
        if missing:
            missing_indexes[collection_name] = missing

    return {
        "collections_present": sorted(existing_collections & set(ALL_COLLECTIONS)),
        "missing_collections": missing_collections,
        "missing_indexes": missing_indexes,
        "ok": not missing_collections and not missing_indexes,
    }

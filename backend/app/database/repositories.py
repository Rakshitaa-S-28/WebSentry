"""Database repository layer for WebSentry collections.

Keeping all PyMongo queries inside repository classes isolates database
concerns from FastAPI routes and business logic services:
- ``AssessmentRepository``    -> ``assessments`` (+ audit log writes)
- ``VulnerabilityRepository`` -> ``vulnerabilities``
- ``ScanLogRepository``       -> ``scan_logs``
- ``ReportRepository``        -> ``reports``

Duplicate key collisions from unique indexes are translated into
``DuplicateRecordError`` so services never depend on PyMongo exception types.
"""

from __future__ import annotations

from typing import Any

from pymongo import ASCENDING, DESCENDING, ReturnDocument
from pymongo.errors import BulkWriteError, DuplicateKeyError

from app.database.collections import (
    ASSESSMENTS_COLLECTION,
    REPORTS_COLLECTION,
    SCAN_LOGS_COLLECTION,
    USERS_COLLECTION,
    VULNERABILITIES_COLLECTION,
)

_NO_MONGO_ID = {"_id": 0}


class DuplicateRecordError(ValueError):
    """Raised when attempting to insert a document with a duplicate unique ID."""


def _copy_without_id(document: dict[str, Any]) -> dict[str, Any]:
    copied = dict(document)
    copied.pop("_id", None)
    return copied


class UserRepository:
    """Data-access methods for account records in the ``users`` collection."""

    def __init__(self, database: Any) -> None:
        self._collection = database[USERS_COLLECTION]

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        """Insert a new user record, rejecting duplicate email or user_id."""
        to_insert = dict(document)
        try:
            self._collection.insert_one(to_insert)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError("An account with this email already exists.") from exc
        return _copy_without_id(to_insert)

    def get_by_id(self, user_id: str) -> dict[str, Any] | None:
        """Fetch a user record by ``user_id``."""
        return self._collection.find_one({"user_id": user_id}, _NO_MONGO_ID)

    def get_by_email(self, email: str) -> dict[str, Any] | None:
        """Fetch a user record by normalized lowercase email."""
        return self._collection.find_one(
            {"email": email.strip().lower()}, _NO_MONGO_ID
        )

    def delete_by_id(self, user_id: str) -> bool:
        """Delete a user by ID (used for isolated test cleanup)."""
        result = self._collection.delete_one({"user_id": user_id})
        return result.deleted_count > 0


class AssessmentRepository:
    """Data-access methods for the ``assessments`` collection."""

    def __init__(self, database: Any) -> None:
        self._assessments = database[ASSESSMENTS_COLLECTION]
        self._scan_logs = database[SCAN_LOGS_COLLECTION]

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        """Insert a new assessment document, rejecting duplicate IDs cleanly."""
        to_insert = dict(document)
        try:
            self._assessments.insert_one(to_insert)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError(
                f"Assessment '{document.get('assessment_id')}' already exists."
            ) from exc
        return _copy_without_id(to_insert)

    def get_by_id(self, assessment_id: str) -> dict[str, Any] | None:
        """Fetch a single assessment record by ``assessment_id``."""
        return self._assessments.find_one(
            {"assessment_id": assessment_id}, _NO_MONGO_ID
        )

    def list_all(
        self,
        *,
        status: str | None = None,
        assessment_type: str | None = None,
        input_type: str | None = None,
        user_id: str | None = None,
        limit: int = 20,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List assessments newest-first with optional filters and pagination."""
        query: dict[str, Any] = {}
        if status is not None:
            query["status"] = status
        if assessment_type is not None:
            query["assessment_type"] = assessment_type
        if input_type is not None:
            query["input_type"] = input_type
        if user_id is not None:
            query["user_id"] = user_id

        total = int(self._assessments.count_documents(query))
        cursor = (
            self._assessments.find(query, _NO_MONGO_ID)
            .sort("created_at", DESCENDING)
            .skip(skip)
            .limit(limit)
        )
        return list(cursor), total

    def update_status(
        self,
        assessment_id: str,
        updates: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Apply validated lifecycle field updates and return the updated record."""
        self._assessments.update_one(
            {"assessment_id": assessment_id},
            {"$set": updates},
        )
        return self.get_by_id(assessment_id)

    def claim_for_execution(
        self,
        assessment_id: str,
        *,
        scanner_name: str,
        started_at: str,
        progress_stage: str = "validating_target",
    ) -> dict[str, Any] | None:
        """Atomically transition ``queued -> running`` so only one worker executes."""
        return self._assessments.find_one_and_update(
            {"assessment_id": assessment_id, "status": "queued"},
            {
                "$set": {
                    "status": "running",
                    "started_at": started_at,
                    "scanner_name": scanner_name,
                    "progress_stage": progress_stage,
                    "progress_percent": 5,
                }
            },
            projection=_NO_MONGO_ID,
            return_document=ReturnDocument.AFTER,
        )

    def update_progress(
        self,
        assessment_id: str,
        *,
        progress_stage: str,
        progress_percent: int,
    ) -> None:
        """Update progress only while assessment remains in ``running`` state."""
        self._assessments.update_one(
            {"assessment_id": assessment_id, "status": "running"},
            {
                "$set": {
                    "progress_stage": progress_stage,
                    "progress_percent": max(0, min(100, int(progress_percent))),
                }
            },
        )

    def delete_by_id(self, assessment_id: str) -> bool:
        """Delete an assessment by ID (used for isolated test cleanup)."""
        result = self._assessments.delete_one({"assessment_id": assessment_id})
        return result.deleted_count > 0

    def record_log(self, log_document: dict[str, Any]) -> dict[str, Any]:
        """Persist an auditable lifecycle/scanner event in ``scan_logs``."""
        to_insert = dict(log_document)
        try:
            self._scan_logs.insert_one(to_insert)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError(
                f"Scan log '{log_document.get('log_id')}' already exists."
            ) from exc
        return _copy_without_id(to_insert)


class VulnerabilityRepository:
    """Data-access methods for normalized findings in ``vulnerabilities``."""

    def __init__(self, database: Any) -> None:
        self._collection = database[VULNERABILITIES_COLLECTION]

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        """Insert a normalized vulnerability finding."""
        to_insert = dict(document)
        try:
            self._collection.insert_one(to_insert)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError(
                f"Finding '{document.get('finding_id')}' already exists."
            ) from exc
        return _copy_without_id(to_insert)

    def create_many(self, documents: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Bulk-insert normalized findings produced by a future scanner module."""
        if not documents:
            return []
        to_insert = [dict(doc) for doc in documents]
        try:
            self._collection.insert_many(to_insert, ordered=True)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError(
                "One or more findings have duplicate finding_id values."
            ) from exc
        return [_copy_without_id(doc) for doc in to_insert]

    def create_many_deduped(
        self, documents: list[dict[str, Any]]
    ) -> tuple[int, int]:
        """Insert findings ignoring duplicate fingerprints (code 11000).

        Returns ``(inserted_count, skipped_duplicate_count)``.
        """
        if not documents:
            return 0, 0
        to_insert = [dict(doc) for doc in documents]
        try:
            self._collection.insert_many(to_insert, ordered=False)
            return len(to_insert), 0
        except BulkWriteError as exc:
            write_errors = exc.details.get("writeErrors", [])
            non_dupe = [err for err in write_errors if err.get("code") != 11000]
            if non_dupe:
                raise
            inserted = int(exc.details.get("nInserted", 0))
            return inserted, len(write_errors)
        except DuplicateKeyError:
            # Compatibility with lightweight in-memory test fakes that raise single DuplicateKeyError.
            inserted = 0
            skipped = 0
            for doc in to_insert:
                try:
                    self._collection.insert_one(dict(doc))
                    inserted += 1
                except DuplicateKeyError:
                    skipped += 1
            return inserted, skipped

    def get_by_id(self, finding_id: str) -> dict[str, Any] | None:
        """Fetch a single vulnerability finding by ``finding_id``."""
        return self._collection.find_one({"finding_id": finding_id}, _NO_MONGO_ID)

    def list_all(
        self,
        *,
        assessment_id: str | None = None,
        user_id: str | None = None,
        severity: str | None = None,
        source: str | None = None,
        status: str | None = None,
        limit: int = 20,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List findings newest-first with optional filters and pagination."""
        query: dict[str, Any] = {}
        if assessment_id is not None:
            query["assessment_id"] = assessment_id
        if user_id is not None:
            query["user_id"] = user_id
        if severity is not None:
            query["severity"] = severity
        if source is not None:
            query["source"] = source
        if status is not None:
            query["status"] = status

        total = int(self._collection.count_documents(query))
        cursor = (
            self._collection.find(query, _NO_MONGO_ID)
            .sort("detected_at", DESCENDING)
            .skip(skip)
            .limit(limit)
        )
        return list(cursor), total

    def update_status(
        self,
        finding_id: str,
        new_status: str,
        *,
        updated_at: str | None = None,
        triage_note: str | None = None,
    ) -> dict[str, Any] | None:
        """Update finding triage status and return the updated document."""
        updates: dict[str, Any] = {"status": new_status}
        if updated_at is not None:
            updates["updated_at"] = updated_at
        if triage_note is not None:
            updates["triage_note"] = triage_note
        self._collection.update_one(
            {"finding_id": finding_id},
            {"$set": updates},
        )
        return self.get_by_id(finding_id)

    def delete_by_id(self, finding_id: str) -> bool:
        """Delete a finding by ID (used for isolated test cleanup)."""
        result = self._collection.delete_one({"finding_id": finding_id})
        return result.deleted_count > 0


class ScanLogRepository:
    """Data-access methods for auditable events in ``scan_logs``."""

    def __init__(self, database: Any) -> None:
        self._collection = database[SCAN_LOGS_COLLECTION]

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        """Insert a single scan log entry."""
        to_insert = dict(document)
        try:
            self._collection.insert_one(to_insert)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError(
                f"Scan log '{document.get('log_id')}' already exists."
            ) from exc
        return _copy_without_id(to_insert)

    def get_by_id(self, log_id: str) -> dict[str, Any] | None:
        """Fetch a single scan log entry by ``log_id``."""
        return self._collection.find_one({"log_id": log_id}, _NO_MONGO_ID)

    def list_for_assessment(
        self,
        assessment_id: str,
        *,
        level: str | None = None,
        limit: int = 50,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List chronological audit logs for one assessment."""
        query: dict[str, Any] = {"assessment_id": assessment_id}
        if level is not None:
            query["level"] = level

        total = int(self._collection.count_documents(query))
        cursor = (
            self._collection.find(query, _NO_MONGO_ID)
            .sort("timestamp", ASCENDING)
            .skip(skip)
            .limit(limit)
        )
        return list(cursor), total

    def delete_by_assessment(self, assessment_id: str) -> int:
        """Remove all logs for one assessment (used for isolated test cleanup)."""
        result = self._collection.delete_many({"assessment_id": assessment_id})
        return int(result.deleted_count)


class ReportRepository:
    """Data-access methods for generated report metadata in ``reports``."""

    def __init__(self, database: Any) -> None:
        self._collection = database[REPORTS_COLLECTION]

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        """Insert a new report metadata document."""
        to_insert = dict(document)
        try:
            self._collection.insert_one(to_insert)
        except DuplicateKeyError as exc:
            raise DuplicateRecordError(
                f"Report '{document.get('report_id')}' already exists."
            ) from exc
        return _copy_without_id(to_insert)

    def get_by_id(self, report_id: str) -> dict[str, Any] | None:
        """Fetch a single report record by ``report_id``."""
        return self._collection.find_one({"report_id": report_id}, _NO_MONGO_ID)

    def list_all(
        self,
        *,
        assessment_id: str | None = None,
        report_format: str | None = None,
        user_id: str | None = None,
        limit: int = 20,
        skip: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List report metadata newest-first with optional filters and pagination."""
        query: dict[str, Any] = {}
        if assessment_id is not None:
            query["assessment_id"] = assessment_id
        if report_format is not None:
            query["format"] = report_format
        if user_id is not None:
            query["user_id"] = user_id

        total = int(self._collection.count_documents(query))
        cursor = (
            self._collection.find(query, _NO_MONGO_ID)
            .sort("generated_at", DESCENDING)
            .skip(skip)
            .limit(limit)
        )
        return list(cursor), total

    def delete_by_id(self, report_id: str) -> bool:
        """Delete a report metadata record by ID (used for isolated test cleanup)."""
        result = self._collection.delete_one({"report_id": report_id})
        return result.deleted_count > 0

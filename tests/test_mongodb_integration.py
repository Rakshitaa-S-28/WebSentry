"""Opt-in REAL MongoDB integration tests (runs against a SEPARATE test database).

Skipped automatically when ``MONGODB_URI`` is not configured. Never runs
destructive operations against the primary ``MONGODB_DB_NAME`` database —
always targets ``MONGODB_TEST_DB_NAME`` (default: ``websentry_test``).
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config.settings import Settings  # noqa: E402
from app.database.collections import verify_collections_and_indexes  # noqa: E402
from app.database.connection import MongoDBManager  # noqa: E402
from app.database.repositories import (  # noqa: E402
    AssessmentRepository,
    DuplicateRecordError,
    ReportRepository,
    ScanLogRepository,
    UserRepository,
    VulnerabilityRepository,
)
from app.models.documents import (  # noqa: E402
    build_assessment_document,
    build_report_document,
    build_scan_log_document,
    build_user_document,
    build_vulnerability_document,
)
from app.models.enums import (  # noqa: E402
    AssessmentStatus,
    AssessmentType,
    FindingStatus,
    InputType,
    LogLevel,
    ReportFormat,
    ScannerSource,
    Severity,
)

HAS_LIVE_MONGODB = bool(os.getenv("MONGODB_URI", "").strip())


@unittest.skipUnless(
    HAS_LIVE_MONGODB,
    "MONGODB_URI is not configured; live MongoDB integration tests skipped.",
)
class LiveMongoDBIntegrationTests(unittest.TestCase):
    """Real CRUD, index verification, and duplicate-key tests on test DB."""

    @classmethod
    def setUpClass(cls) -> None:
        base_settings = Settings()
        test_db_name = base_settings.mongodb_test_db_name
        if test_db_name == base_settings.mongodb_db_name:
            raise RuntimeError(
                "Refusing to run integration tests against primary database. "
                "Set a separate MONGODB_TEST_DB_NAME."
            )
        cls.test_settings = Settings(
            mongodb_uri=base_settings.mongodb_uri,
            mongodb_db_name=test_db_name,
        )
        cls.manager = MongoDBManager(cls.test_settings)
        if not cls.manager.connect():
            raise RuntimeError("Could not connect to MongoDB test database.")
        cls.db = cls.manager.get_database()
        cls.asm_repo = AssessmentRepository(cls.db)
        cls.user_repo = UserRepository(cls.db)
        cls.vuln_repo = VulnerabilityRepository(cls.db)
        cls.log_repo = ScanLogRepository(cls.db)
        cls.report_repo = ReportRepository(cls.db)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.manager.disconnect()

    def test_ping_and_all_collections_indexes(self) -> None:
        self.assertTrue(self.manager.ping())
        report = verify_collections_and_indexes(self.db)
        self.assertTrue(report["ok"], msg=f"Index verification failed: {report}")

    def test_full_crud_lifecycle_and_cleanup(self) -> None:
        asm = build_assessment_document(
            user_id="usr_it_test",
            assessment_type=AssessmentType.DAST,
            input_type=InputType.WEBSITE_URL,
            input_reference="https://example.com",
            target_authorized=True,
            authorization_confirmed_at="2026-12-22T00:00:00+00:00",
            input_metadata={
                "display_name": "https://example.com",
                "validated_format": "url",
                "size_bytes": 0,
            },
        )
        vuln = build_vulnerability_document(
            assessment_id=asm["assessment_id"],
            title="Integration Test Finding",
            severity=Severity.MEDIUM,
            category="Test",
            description="Synthetic record deleted immediately after test.",
            source=ScannerSource.OWASP_ZAP,
            affected_component="/test",
        )
        log = build_scan_log_document(
            assessment_id=asm["assessment_id"],
            event="it_check",
            level=LogLevel.INFO,
            message="Integration log check.",
        )
        rpt = build_report_document(
            assessment_id=asm["assessment_id"],
            user_id="usr_it_test",
            report_format=ReportFormat.JSON,
            storage_reference="reports/it_test.json",
        )
        try:
            # Create & retrieve
            self.asm_repo.create(asm)
            fetched = self.asm_repo.get_by_id(asm["assessment_id"])
            self.assertIsNotNone(fetched)
            self.assertTrue(fetched["target_authorized"])
            self.assertEqual(fetched["input_metadata"]["validated_format"], "url")
            filtered_items, filtered_total = self.asm_repo.list_all(
                user_id="usr_it_test",
                input_type=InputType.WEBSITE_URL.value,
            )
            self.assertEqual(filtered_total, 1)
            self.assertEqual(filtered_items[0]["assessment_id"], asm["assessment_id"])
            with self.assertRaises(DuplicateRecordError):
                self.asm_repo.create(asm)

            # Update
            updated = self.asm_repo.update_status(
                asm["assessment_id"], {"status": AssessmentStatus.CANCELLED.value}
            )
            self.assertEqual(updated["status"], "cancelled")

            # Findings CRUD + atomic claim + fingerprint deduplication
            self.vuln_repo.create(vuln)
            self.assertEqual(
                self.vuln_repo.update_status(
                    vuln["finding_id"], FindingStatus.ACKNOWLEDGED.value
                )["status"],
                "acknowledged",
            )

            # Verify atomic claim_for_execution succeeds once and rejects second claim.
            queued_asm = build_assessment_document(
                user_id="usr_it_test",
                assessment_type=AssessmentType.API_SECURITY,
                input_type=InputType.API_SPEC,
                input_reference="openapi.yaml",
                target_authorized=True,
                authorization_confirmed_at="2026-12-22T00:00:00+00:00",
            )
            created_q = self.asm_repo.create(queued_asm)
            first_claim = self.asm_repo.claim_for_execution(
                created_q["assessment_id"],
                scanner_name="Stub",
                started_at="2026-12-22T00:00:01+00:00",
            )
            second_claim = self.asm_repo.claim_for_execution(
                created_q["assessment_id"],
                scanner_name="Stub",
                started_at="2026-12-22T00:00:02+00:00",
            )
            self.assertIsNotNone(first_claim)
            self.assertEqual(first_claim["status"], "running")
            self.assertIsNone(second_claim)

            # Verify fingerprint deduplication via unique partial index.
            fp = "a" * 64
            dup_a = build_vulnerability_document(
                assessment_id=created_q["assessment_id"],
                user_id="usr_it_test",
                title="Missing Auth",
                severity=Severity.HIGH,
                category="API Security",
                description="Test dedup finding A.",
                source=ScannerSource.API_ANALYZER,
                affected_component="/admin",
                fingerprint=fp,
            )
            dup_b = build_vulnerability_document(
                assessment_id=created_q["assessment_id"],
                user_id="usr_it_test",
                title="Missing Auth",
                severity=Severity.HIGH,
                category="API Security",
                description="Test dedup finding B (same fingerprint).",
                source=ScannerSource.API_ANALYZER,
                affected_component="/admin",
                fingerprint=fp,
            )
            inserted_count, skipped_count = self.vuln_repo.create_many_deduped(
                [dup_a, dup_b]
            )
            self.assertEqual(inserted_count, 1)
            self.assertEqual(skipped_count, 1)

            # Clean up Stage 6A synthetic records
            self.vuln_repo.delete_by_id(dup_a["finding_id"])
            self.vuln_repo.delete_by_id(dup_b["finding_id"])
            self.asm_repo.delete_by_id(created_q["assessment_id"])

            # Logs & reports CRUD
            self.log_repo.create(log)
            logs, total_logs = self.log_repo.list_for_assessment(asm["assessment_id"])
            self.assertEqual(total_logs, 1)
            self.assertEqual(logs[0]["log_id"], log["log_id"])

            self.report_repo.create(rpt)
            self.assertIsNotNone(self.report_repo.get_by_id(rpt["report_id"]))
        finally:
            self.report_repo.delete_by_id(rpt["report_id"])
            self.log_repo.delete_by_assessment(asm["assessment_id"])
            self.vuln_repo.delete_by_id(vuln["finding_id"])
            self.asm_repo.delete_by_id(asm["assessment_id"])

    def test_user_repository_crud_and_unique_email(self) -> None:
        user = build_user_document(
            email="it_phase4_user@example.com",
            password_hash="$2b$12$examplehashvalueonlyfortest000000000000000000000000",
            full_name="Integration Test User",
        )
        try:
            created = self.user_repo.create(user)
            self.assertEqual(created["email"], "it_phase4_user@example.com")
            self.assertIsNotNone(self.user_repo.get_by_email("it_phase4_user@example.com"))
            with self.assertRaises(DuplicateRecordError):
                self.user_repo.create(user)
        finally:
            self.user_repo.delete_by_id(user["user_id"])


if __name__ == "__main__":
    unittest.main()

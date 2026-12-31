"""Mock-based tests for expanded repositories and Milestone 2 API endpoints.

All tests in this module use an in-memory fake MongoDB database and do NOT
connect to a real MongoDB server.
"""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any
import unittest

from fastapi.testclient import TestClient
from pymongo import DESCENDING
from pymongo.errors import DuplicateKeyError

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.repositories import (  # noqa: E402
    AssessmentRepository,
    DuplicateRecordError,
    ReportRepository,
    ScanLogRepository,
    VulnerabilityRepository,
)
from app.main import app  # noqa: E402
from app.models.documents import (  # noqa: E402
    build_assessment_document,
    build_report_document,
    build_scan_log_document,
    build_vulnerability_document,
)
from app.models.enums import (  # noqa: E402
    AssessmentType,
    FindingStatus,
    InputType,
    LogLevel,
    ReportFormat,
    ScannerSource,
    Severity,
)
from app.routes.assessments import (  # noqa: E402
    get_assessment_service,
    get_scan_log_service,
)
from app.routes.auth import get_current_user  # noqa: E402
from app.routes.findings import get_finding_service  # noqa: E402
from app.routes.reports import get_report_service  # noqa: E402

_TEST_USER = {"user_id": "usr_alpha", "email": "alpha@example.com", "is_active": True}
from app.services.assessment_service import AssessmentService  # noqa: E402
from app.services.finding_service import FindingService  # noqa: E402
from app.services.report_service import ReportService  # noqa: E402
from app.services.scan_log_service import ScanLogService  # noqa: E402


class _FakeCursor:
    def __init__(self, items: list[dict[str, Any]]) -> None:
        self._items = items

    def sort(self, key: str, direction: int = 1) -> _FakeCursor:
        self._items.sort(key=lambda d: d.get(key) or "", reverse=(direction == DESCENDING))
        return self

    def skip(self, count: int) -> _FakeCursor:
        self._items = self._items[count:]
        return self

    def limit(self, count: int) -> _FakeCursor:
        self._items = self._items[:count]
        return self

    def __iter__(self):
        return iter(self._items)


class _FakeDeleteResult:
    def __init__(self, count: int) -> None:
        self.deleted_count = count


class _FakeCollection:
    def __init__(self, unique_field: str) -> None:
        self._unique = unique_field
        self._docs: list[dict[str, Any]] = []

    def insert_one(self, doc: dict[str, Any]) -> None:
        key_val = doc.get(self._unique)
        if any(existing.get(self._unique) == key_val for existing in self._docs):
            raise DuplicateKeyError(f"Duplicate {self._unique}: {key_val}")
        self._docs.append(dict(doc))

    def insert_many(self, docs: list[dict[str, Any]], ordered: bool = True) -> None:
        for doc in docs:
            self.insert_one(doc)

    def _matches(self, doc: dict[str, Any], query: dict[str, Any]) -> bool:
        return all(doc.get(k) == v for k, v in query.items())

    def _project(self, doc: dict[str, Any], projection: dict[str, int] | None) -> dict[str, Any]:
        out = dict(doc)
        if projection and projection.get("_id") == 0:
            out.pop("_id", None)
        return out

    def find_one(
        self, query: dict[str, Any], projection: dict[str, int] | None = None
    ) -> dict[str, Any] | None:
        for doc in self._docs:
            if self._matches(doc, query):
                return self._project(doc, projection)
        return None

    def find(
        self, query: dict[str, Any], projection: dict[str, int] | None = None
    ) -> _FakeCursor:
        matched = [
            self._project(doc, projection)
            for doc in self._docs
            if self._matches(doc, query)
        ]
        return _FakeCursor(matched)

    def count_documents(self, query: dict[str, Any]) -> int:
        return sum(1 for doc in self._docs if self._matches(doc, query))

    def update_one(self, query: dict[str, Any], update: dict[str, Any]) -> None:
        for doc in self._docs:
            if self._matches(doc, query):
                doc.update(update.get("$set", {}))
                return

    def find_one_and_update(
        self,
        query: dict[str, Any],
        update: dict[str, Any],
        projection: dict[str, int] | None = None,
        return_document: Any = None,
    ) -> dict[str, Any] | None:
        for doc in self._docs:
            if self._matches(doc, query):
                doc.update(update.get("$set", {}))
                return self._project(doc, projection)
        return None

    def delete_one(self, query: dict[str, Any]) -> _FakeDeleteResult:
        for idx, doc in enumerate(self._docs):
            if self._matches(doc, query):
                self._docs.pop(idx)
                return _FakeDeleteResult(1)
        return _FakeDeleteResult(0)

    def delete_many(self, query: dict[str, Any]) -> _FakeDeleteResult:
        before = len(self._docs)
        self._docs = [d for d in self._docs if not self._matches(d, query)]
        return _FakeDeleteResult(before - len(self._docs))


class _FakeDatabase:
    def __init__(self) -> None:
        self._cols = {
            "assessments": _FakeCollection("assessment_id"),
            "vulnerabilities": _FakeCollection("finding_id"),
            "scan_logs": _FakeCollection("log_id"),
            "reports": _FakeCollection("report_id"),
        }

    def __getitem__(self, name: str) -> _FakeCollection:
        return self._cols[name]


class RepositoryAndApiExpansionTests(unittest.TestCase):
    """Verify Vulnerability, ScanLog, and Report repositories & REST endpoints."""

    def setUp(self) -> None:
        self.db = _FakeDatabase()
        self.asm_repo = AssessmentRepository(self.db)
        self.vuln_repo = VulnerabilityRepository(self.db)
        self.log_repo = ScanLogRepository(self.db)
        self.report_repo = ReportRepository(self.db)

        app.dependency_overrides[get_assessment_service] = lambda: AssessmentService(
            self.asm_repo
        )
        app.dependency_overrides[get_finding_service] = lambda: FindingService(
            self.vuln_repo
        )
        app.dependency_overrides[get_scan_log_service] = lambda: ScanLogService(
            self.asm_repo, self.log_repo
        )
        app.dependency_overrides[get_report_service] = lambda: ReportService(
            self.report_repo
        )
        app.dependency_overrides[get_current_user] = lambda: _TEST_USER
        self.client = TestClient(app)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()

    def test_duplicate_key_error_is_translated(self) -> None:
        asm = build_assessment_document(
            user_id="usr_1",
            assessment_type=AssessmentType.DAST,
            input_type=InputType.WEBSITE_URL,
            input_reference="https://example.com",
        )
        self.asm_repo.create(asm)
        with self.assertRaises(DuplicateRecordError):
            self.asm_repo.create(asm)

        vuln = build_vulnerability_document(
            assessment_id=asm["assessment_id"],
            title="Duplicate Check",
            severity=Severity.LOW,
            category="Test",
            description="Verifies unique index collision handling.",
            source=ScannerSource.CONFIG_ANALYZER,
            affected_component="server.conf",
        )
        self.vuln_repo.create(vuln)
        with self.assertRaises(DuplicateRecordError):
            self.vuln_repo.create(vuln)

    def test_findings_endpoints_and_filters(self) -> None:
        asm_id = "asm_test0001"
        f1 = build_vulnerability_document(
            assessment_id=asm_id,
            user_id="usr_alpha",
            title="SQL Injection",
            severity=Severity.CRITICAL,
            category="Injection",
            description="Use parameterized queries.",
            source=ScannerSource.OWASP_ZAP,
            affected_component="/api/search",
        )
        f2 = build_vulnerability_document(
            assessment_id=asm_id,
            user_id="usr_alpha",
            title="Outdated Package",
            severity=Severity.HIGH,
            category="Dependency",
            description="Upgrade vulnerable package.",
            source=ScannerSource.OSV_SCANNER,
            affected_component="requirements.txt",
        )
        self.vuln_repo.create_many([f1, f2])

        all_res = self.client.get("/api/findings")
        self.assertEqual(all_res.status_code, 200)
        self.assertEqual(all_res.json()["total"], 2)

        filtered = self.client.get("/api/findings?severity=Critical&limit=10")
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.json()["total"], 1)
        self.assertEqual(filtered.json()["items"][0]["title"], "SQL Injection")

        detail = self.client.get(f"/api/findings/{f1['finding_id']}")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["finding_id"], f1["finding_id"])

        missing = self.client.get("/api/findings/fnd_missing123")
        self.assertEqual(missing.status_code, 404)

        updated = self.vuln_repo.update_status(
            f1["finding_id"], FindingStatus.RESOLVED.value
        )
        self.assertIsNotNone(updated)
        self.assertEqual(updated["status"], "resolved")
        self.assertTrue(self.vuln_repo.delete_by_id(f2["finding_id"]))

    def test_assessment_logs_endpoint(self) -> None:
        asm = build_assessment_document(
            user_id="usr_alpha",
            assessment_type=AssessmentType.API_SECURITY,
            input_type=InputType.API_SPEC,
            input_reference="specs/api.yaml",
        )
        self.asm_repo.create(asm)
        self.log_repo.create(
            build_scan_log_document(
                assessment_id=asm["assessment_id"],
                event="assessment_created",
                level=LogLevel.INFO,
                message="Queued.",
            )
        )
        self.log_repo.create(
            build_scan_log_document(
                assessment_id=asm["assessment_id"],
                event="validation_warning",
                level=LogLevel.WARNING,
                message="Example warning.",
            )
        )

        res = self.client.get(f"/api/assessments/{asm['assessment_id']}/logs")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["total"], 2)

        warn_res = self.client.get(
            f"/api/assessments/{asm['assessment_id']}/logs?level=warning"
        )
        self.assertEqual(warn_res.status_code, 200)
        self.assertEqual(warn_res.json()["total"], 1)

        missing = self.client.get("/api/assessments/asm_missing123/logs")
        self.assertEqual(missing.status_code, 404)

    def test_reports_endpoint_and_filters(self) -> None:
        r1 = build_report_document(
            assessment_id="asm_test0001",
            user_id="usr_alpha",
            report_format=ReportFormat.PDF,
            storage_reference="reports/r1.pdf",
        )
        r2 = build_report_document(
            assessment_id="asm_test0002",
            user_id="usr_beta",
            report_format=ReportFormat.JSON,
            storage_reference="reports/r2.json",
        )
        self.report_repo.create(r1)
        self.report_repo.create(r2)

        all_res = self.client.get("/api/reports")
        self.assertEqual(all_res.status_code, 200)
        self.assertEqual(all_res.json()["total"], 1)

        pdf_res = self.client.get("/api/reports?format=pdf")
        self.assertEqual(pdf_res.status_code, 200)
        self.assertEqual(pdf_res.json()["total"], 1)
        self.assertEqual(pdf_res.json()["items"][0]["report_id"], r1["report_id"])


if __name__ == "__main__":
    unittest.main()

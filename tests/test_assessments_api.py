"""Mock-based API tests for WebSentry assessment lifecycle & DB health routes.

Uses an in-memory fake repository injected via FastAPI dependency_overrides.
These tests do NOT connect to a real MongoDB instance.
"""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any
import unittest

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config.settings import Settings  # noqa: E402
from app.main import app  # noqa: E402
from app.routes.assessments import get_assessment_service  # noqa: E402
from app.routes.auth import get_current_user  # noqa: E402
from app.services.assessment_service import AssessmentService  # noqa: E402
from app.utils.rate_limit import assessment_rate_limiter  # noqa: E402

_TEST_USER = {"user_id": "usr_test_owner", "email": "owner@example.com", "is_active": True}


class InMemoryAssessmentRepository:
    """Simple dict-backed repository fake for unit-testing routes & services."""

    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.logs: list[dict[str, Any]] = []

    def create(self, document: dict[str, Any]) -> dict[str, Any]:
        stored = dict(document)
        self.records[stored["assessment_id"]] = stored
        return dict(stored)

    def get_by_id(self, assessment_id: str) -> dict[str, Any] | None:
        found = self.records.get(assessment_id)
        return dict(found) if found else None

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
        items = list(self.records.values())
        if status is not None:
            items = [i for i in items if i["status"] == status]
        if assessment_type is not None:
            items = [i for i in items if i["assessment_type"] == assessment_type]
        if input_type is not None:
            items = [i for i in items if i.get("input_type") == input_type]
        if user_id is not None:
            items = [i for i in items if i.get("user_id") == user_id]
        items.sort(key=lambda item: item["created_at"], reverse=True)
        return [dict(i) for i in items[skip : skip + limit]], len(items)

    def update_status(
        self,
        assessment_id: str,
        updates: dict[str, Any],
    ) -> dict[str, Any] | None:
        if assessment_id not in self.records:
            return None
        self.records[assessment_id].update(updates)
        return dict(self.records[assessment_id])

    def record_log(self, log_document: dict[str, Any]) -> dict[str, Any]:
        self.logs.append(dict(log_document))
        return dict(log_document)


class AssessmentApiTests(unittest.TestCase):
    """Verify CRUD, validation, state transitions, and graceful 503 when DB is off."""

    def setUp(self) -> None:
        assessment_rate_limiter.reset()
        self.fake_repo = InMemoryAssessmentRepository()
        self.service = AssessmentService(
            self.fake_repo,
            app_settings=Settings(url_dns_resolve_check=False),
        )
        app.dependency_overrides[get_assessment_service] = lambda: self.service
        app.dependency_overrides[get_current_user] = lambda: _TEST_USER
        self.client = TestClient(app)

    def tearDown(self) -> None:
        assessment_rate_limiter.reset()
        app.dependency_overrides.clear()

    def test_create_list_retrieve_and_status(self) -> None:
        create_res = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "dast",
                "input_type": "website_url",
                "input_reference": "https://example.com",
                "target_authorized": True,
            },
        )
        self.assertEqual(create_res.status_code, 201)
        created = create_res.json()
        asm_id = created["assessment_id"]
        self.assertEqual(created["status"], "queued")
        self.assertIsNone(created["started_at"])
        self.assertIsNone(created["completed_at"])
        self.assertEqual(created["findings_count"], 0)
        self.assertEqual(len(self.fake_repo.logs), 1)

        list_res = self.client.get("/api/assessments?status=queued&limit=10")
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(list_res.json()["total"], 1)

        get_res = self.client.get(f"/api/assessments/{asm_id}")
        self.assertEqual(get_res.status_code, 200)
        self.assertEqual(get_res.json()["input_reference"], "https://example.com")

        status_res = self.client.get(f"/api/assessments/{asm_id}/status")
        self.assertEqual(status_res.status_code, 200)
        self.assertEqual(status_res.json()["status"], "queued")

    def test_rejects_mismatched_type_and_extra_fields(self) -> None:
        mismatch = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "dast",
                "input_type": "source_code",
                "input_reference": "src/app.py",
            },
        )
        self.assertEqual(mismatch.status_code, 422)

        mass_assign = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "sast",
                "input_type": "source_code",
                "input_reference": "src/app.py",
                "status": "completed",
            },
        )
        self.assertEqual(mass_assign.status_code, 422)

    def test_rejects_ssrf_and_path_traversal(self) -> None:
        missing_auth = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "dast",
                "input_type": "website_url",
                "input_reference": "https://example.com",
                "target_authorized": False,
            },
        )
        self.assertEqual(missing_auth.status_code, 422)

        ssrf = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "dast",
                "input_type": "website_url",
                "input_reference": "http://127.0.0.1:8000",
                "target_authorized": True,
            },
        )
        self.assertEqual(ssrf.status_code, 400)

        traversal = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "config_audit",
                "input_type": "config_file",
                "input_reference": "../../etc/passwd",
            },
        )
        self.assertEqual(traversal.status_code, 400)

    def test_status_transition_validation(self) -> None:
        created = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "sca",
                "input_type": "dependency_file",
                "input_reference": "deps/package-lock.json",
            },
        ).json()
        asm_id = created["assessment_id"]

        # Clients MUST NOT set scanner-controlled states over HTTP (403).
        for forbidden_status in ("running", "completed", "failed"):
            res = self.client.patch(
                f"/api/assessments/{asm_id}/status",
                json={"status": forbidden_status},
            )
            self.assertEqual(res.status_code, 403)

        # Clients MUST NOT spoof findings_count (extra="forbid" -> 422).
        spoof = self.client.patch(
            f"/api/assessments/{asm_id}/status",
            json={"status": "cancelled", "findings_count": 42},
        )
        self.assertEqual(spoof.status_code, 422)

        # Valid user-controlled cancellation: queued -> cancelled.
        cancelled = self.client.patch(
            f"/api/assessments/{asm_id}/status",
            json={"status": "cancelled"},
        )
        self.assertEqual(cancelled.status_code, 200)
        self.assertEqual(cancelled.json()["status"], "cancelled")
        self.assertIsNotNone(cancelled.json()["completed_at"])

        # Cannot cancel an already terminal record (409).
        re_cancel = self.client.patch(
            f"/api/assessments/{asm_id}/status",
            json={"status": "cancelled"},
        )
        self.assertEqual(re_cancel.status_code, 409)

        # Internal scanner-only transition path works on a fresh queued record.
        second = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "sast",
                "input_type": "source_code",
                "input_reference": "src/main.py",
            },
        ).json()
        second_id = second["assessment_id"]
        from app.models.enums import AssessmentStatus

        running = self.service.transition_status_internal(
            second_id, target_status=AssessmentStatus.RUNNING
        )
        self.assertIsNotNone(running["started_at"])
        completed = self.service.transition_status_internal(
            second_id,
            target_status=AssessmentStatus.COMPLETED,
            findings_count=0,
        )
        self.assertIsNotNone(completed["completed_at"])

    def test_unknown_assessment_returns_404(self) -> None:
        res = self.client.get("/api/assessments/asm_doesnotexist")
        self.assertEqual(res.status_code, 404)

    def test_database_health_and_graceful_503_when_unconfigured(self) -> None:
        app.dependency_overrides.clear()
        app.dependency_overrides[get_current_user] = lambda: _TEST_USER
        health_db = self.client.get("/api/health/db")
        self.assertEqual(health_db.status_code, 200)
        body = health_db.json()
        self.assertIn(body["status"], {"not_configured", "unavailable"})
        self.assertFalse(body["connected"])

        unavailable = self.client.post(
            "/api/assessments",
            json={
                "assessment_type": "dast",
                "input_type": "website_url",
                "input_reference": "https://example.com",
                "target_authorized": True,
            },
        )
        self.assertEqual(unavailable.status_code, 503)


if __name__ == "__main__":
    unittest.main()

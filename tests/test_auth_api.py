"""Mock-based API tests for authentication flows and cross-user IDOR isolation."""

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
from app.database.repositories import (  # noqa: E402
    AssessmentRepository,
    ReportRepository,
    ScanLogRepository,
    UserRepository,
    VulnerabilityRepository,
)
from app.main import app  # noqa: E402
from app.models.documents import (  # noqa: E402
    build_report_document,
    build_vulnerability_document,
)
from app.models.enums import ReportFormat, ScannerSource, Severity  # noqa: E402
from app.routes.assessments import (  # noqa: E402
    get_assessment_service,
    get_scan_log_service,
)
from app.routes.auth import get_auth_service  # noqa: E402
from app.routes.findings import get_finding_service  # noqa: E402
from app.routes.reports import get_report_service  # noqa: E402
from app.services.assessment_service import AssessmentService  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402
from app.services.finding_service import FindingService  # noqa: E402
from app.services.report_service import ReportService  # noqa: E402
from app.services.scan_log_service import ScanLogService  # noqa: E402
from app.utils.rate_limit import assessment_rate_limiter  # noqa: E402
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
from test_repositories_and_apis import _FakeCollection, _FakeDatabase  # noqa: E402


class _FakeAuthDatabase(_FakeDatabase):
    def __init__(self) -> None:
        super().__init__()
        self._cols["users"] = _FakeCollection("email")


class AuthAndOwnershipApiTests(unittest.TestCase):
    """Verify registration, login, cookie/Bearer auth, logout, and IDOR defense."""

    def setUp(self) -> None:
        assessment_rate_limiter.reset()
        self.db = _FakeAuthDatabase()
        self.user_repo = UserRepository(self.db)
        self.asm_repo = AssessmentRepository(self.db)
        self.vuln_repo = VulnerabilityRepository(self.db)
        self.log_repo = ScanLogRepository(self.db)
        self.report_repo = ReportRepository(self.db)

        self.auth_service = AuthService(self.user_repo)
        app.dependency_overrides[get_auth_service] = lambda: self.auth_service
        app.dependency_overrides[get_assessment_service] = lambda: AssessmentService(
            self.asm_repo,
            app_settings=Settings(url_dns_resolve_check=False),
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
        self.client = TestClient(app)

    def tearDown(self) -> None:
        assessment_rate_limiter.reset()
        app.dependency_overrides.clear()

    def _register_and_login(self, email: str, password: str, name: str) -> dict[str, Any]:
        reg = self.client.post(
            "/api/auth/register",
            json={"full_name": name, "email": email, "password": password},
        )
        self.assertEqual(reg.status_code, 201)
        self.assertNotIn("password_hash", reg.json())

        login = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        self.assertEqual(login.status_code, 200)
        body = login.json()
        self.assertNotIn("password_hash", body["user"])
        return {"user": body["user"], "token": body["access_token"], "cookies": login.cookies}

    def test_register_duplicate_weak_password_and_generic_login_errors(self) -> None:
        weak = self.client.post(
            "/api/auth/register",
            json={"full_name": "Test", "email": "weak@example.com", "password": "onlyletters"},
        )
        self.assertEqual(weak.status_code, 422)

        first = self.client.post(
            "/api/auth/register",
            json={"full_name": "Alice", "email": "Alice@Example.com", "password": "Password1"},
        )
        self.assertEqual(first.status_code, 201)
        self.assertEqual(first.json()["email"], "alice@example.com")

        dup = self.client.post(
            "/api/auth/register",
            json={"full_name": "Alice 2", "email": "alice@example.com", "password": "Password2"},
        )
        self.assertEqual(dup.status_code, 409)

        # Stored password must be a bcrypt hash, never plaintext.
        stored = self.user_repo.get_by_email("alice@example.com")
        self.assertIsNotNone(stored)
        self.assertNotEqual(stored["password_hash"], "Password1")
        self.assertTrue(stored["password_hash"].startswith("$2"))

        wrong_email = self.client.post(
            "/api/auth/login",
            json={"email": "nobody@example.com", "password": "Password1"},
        )
        wrong_pw = self.client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword1"},
        )
        self.assertEqual(wrong_email.status_code, 401)
        self.assertEqual(wrong_pw.status_code, 401)
        self.assertEqual(wrong_email.json()["detail"], wrong_pw.json()["detail"])

    def test_cookie_and_bearer_auth_and_logout(self) -> None:
        # Unauthenticated calls must return 401.
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        self.assertEqual(self.client.get("/api/assessments").status_code, 401)
        self.assertEqual(self.client.get("/api/findings").status_code, 401)
        self.assertEqual(self.client.get("/api/reports").status_code, 401)

        alice = self._register_and_login("alice@example.com", "Password1", "Alice")
        # Cookie auth works automatically on TestClient.
        me_cookie = self.client.get("/api/auth/me")
        self.assertEqual(me_cookie.status_code, 200)
        self.assertEqual(me_cookie.json()["email"], "alice@example.com")

        # Logout clears cookie.
        out = self.client.post("/api/auth/logout")
        self.assertEqual(out.status_code, 200)
        self.client.cookies.clear()
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)

        # Bearer header auth works too (Swagger / API clients).
        me_bearer = self.client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {alice['token']}"},
        )
        self.assertEqual(me_bearer.status_code, 200)
        self.assertEqual(me_bearer.json()["user_id"], alice["user"]["user_id"])

    def test_cross_user_ownership_isolation_idor_defense(self) -> None:
        alice = self._register_and_login("alice@example.com", "Password1", "Alice")
        self.client.cookies.clear()
        bob = self._register_and_login("bob@example.com", "Password1", "Bob")
        self.client.cookies.clear()

        alice_headers = {"Authorization": f"Bearer {alice['token']}"}
        bob_headers = {"Authorization": f"Bearer {bob['token']}"}

        # Spoofing user_id in request body must be rejected (422 extra="forbid").
        spoof = self.client.post(
            "/api/assessments",
            headers=alice_headers,
            json={
                "assessment_type": "dast",
                "input_type": "website_url",
                "input_reference": "https://example.com",
                "target_authorized": True,
                "user_id": bob["user"]["user_id"],
            },
        )
        self.assertEqual(spoof.status_code, 422)

        # Alice creates an assessment.
        asm = self.client.post(
            "/api/assessments",
            headers=alice_headers,
            json={
                "assessment_type": "dast",
                "input_type": "website_url",
                "input_reference": "https://example.com",
                "target_authorized": True,
            },
        ).json()
        asm_id = asm["assessment_id"]
        self.assertEqual(asm["user_id"], alice["user"]["user_id"])

        # Seed a finding and report owned by Alice.
        finding = self.vuln_repo.create(
            build_vulnerability_document(
                assessment_id=asm_id,
                user_id=alice["user"]["user_id"],
                title="Alice Finding",
                severity=Severity.HIGH,
                category="XSS",
                description="Owner-scoped test finding.",
                source=ScannerSource.OWASP_ZAP,
                affected_component="/profile",
            )
        )
        self.report_repo.create(
            build_report_document(
                assessment_id=asm_id,
                user_id=alice["user"]["user_id"],
                report_format=ReportFormat.PDF,
                storage_reference="reports/alice.pdf",
            )
        )

        # Bob must NOT see or touch any of Alice's data.
        self.assertEqual(self.client.get("/api/assessments", headers=bob_headers).json()["total"], 0)
        self.assertEqual(self.client.get(f"/api/assessments/{asm_id}", headers=bob_headers).status_code, 404)
        self.assertEqual(self.client.get(f"/api/assessments/{asm_id}/status", headers=bob_headers).status_code, 404)
        self.assertEqual(self.client.get(f"/api/assessments/{asm_id}/logs", headers=bob_headers).status_code, 404)
        self.assertEqual(
            self.client.patch(
                f"/api/assessments/{asm_id}/status",
                headers=bob_headers,
                json={"status": "cancelled"},
            ).status_code,
            404,
        )
        self.assertEqual(self.client.get("/api/findings", headers=bob_headers).json()["total"], 0)
        self.assertEqual(
            self.client.get(f"/api/findings/{finding['finding_id']}", headers=bob_headers).status_code,
            404,
        )
        self.assertEqual(self.client.get("/api/reports", headers=bob_headers).json()["total"], 0)

        # Alice CAN access all of her own resources.
        self.assertEqual(self.client.get("/api/assessments", headers=alice_headers).json()["total"], 1)
        self.assertEqual(self.client.get(f"/api/assessments/{asm_id}", headers=alice_headers).status_code, 200)
        self.assertEqual(self.client.get(f"/api/assessments/{asm_id}/logs", headers=alice_headers).status_code, 200)
        self.assertEqual(self.client.get("/api/findings", headers=alice_headers).json()["total"], 1)
        self.assertEqual(self.client.get("/api/reports", headers=alice_headers).json()["total"], 1)

    def test_login_returns_503_on_database_connection_failure(self) -> None:
        from unittest.mock import patch
        from pymongo.errors import ServerSelectionTimeoutError

        with patch.object(
            self.user_repo,
            "get_by_email",
            side_effect=ServerSelectionTimeoutError("shard-00-00.xni6638.mongodb.net TLS alert"),
        ):
            res = self.client.post(
                "/api/auth/login",
                json={"email": "alice@example.com", "password": "StrongPassword!123"},
            )
        self.assertEqual(res.status_code, 503)
        detail = res.json()["detail"]
        self.assertIn("temporarily unavailable", detail.lower())
        self.assertNotIn("xni6638", detail)
        self.assertNotIn("unexpected internal server error", detail.lower())


if __name__ == "__main__":
    unittest.main()

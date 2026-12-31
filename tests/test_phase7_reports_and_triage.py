"""Offline Phase 7 tests for PDF/JSON Report Generation, Finding Triage, and Security Hardening."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config.settings import Settings
from app.database.repositories import (
    AssessmentRepository,
    ReportRepository,
    ScanLogRepository,
    UserRepository,
    VulnerabilityRepository,
)
from app.main import app
from app.models.documents import build_assessment_document, build_vulnerability_document
from app.models.enums import (
    AssessmentType,
    FindingStatus,
    InputType,
    ReportFormat,
    ScannerSource,
    Severity,
)
from app.routes.assessments import get_assessment_service, get_scan_log_service
from app.routes.auth import get_auth_service
from app.routes.findings import get_finding_service
from app.routes.reports import get_report_service
from app.services.assessment_service import AssessmentService
from app.services.auth_service import AuthService
from app.services.finding_service import FindingService
from app.services.report_generator import (
    build_json_report_payload,
    compute_severity_counts,
    extract_references,
    generate_pdf_bytes,
)
from app.services.report_service import ReportService
from app.services.scan_log_service import ScanLogService
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))
from test_repositories_and_apis import _FakeCollection, _FakeDatabase


class Phase7ReportsAndTriageTests(unittest.TestCase):
    """Covers report PDF/JSON exports, download security, finding triage, and headers."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="websentry_p7_test_")
        self.upload_dir = Path(self.tmp_dir.name) / "uploads"
        self.reports_dir = Path(self.tmp_dir.name) / "reports"
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        self.test_settings = Settings(
            mongodb_uri="",
            upload_dir=self.upload_dir,
            reports_dir=self.reports_dir,
            jwt_secret_key="phase7-unit-test-jwt-secret-key-do-not-use-in-prod",
        )

        self.fake_db = _FakeDatabase()
        self.fake_db._cols["users"] = _FakeCollection("email")
        self.user_repo = UserRepository(self.fake_db)
        self.asm_repo = AssessmentRepository(self.fake_db)
        self.vuln_repo = VulnerabilityRepository(self.fake_db)
        self.log_repo = ScanLogRepository(self.fake_db)
        self.report_repo = ReportRepository(self.fake_db)

        self.auth_service = AuthService(self.user_repo)
        self.asm_service = AssessmentService(self.asm_repo, app_settings=self.test_settings)
        self.finding_service = FindingService(self.vuln_repo, assessment_repo=self.asm_repo)
        self.log_service = ScanLogService(self.asm_repo, self.log_repo)
        self.report_service = ReportService(
            self.report_repo,
            assessment_repo=self.asm_repo,
            vulnerability_repo=self.vuln_repo,
            app_settings=self.test_settings,
        )

        app.dependency_overrides[get_auth_service] = lambda: self.auth_service
        app.dependency_overrides[get_assessment_service] = lambda: self.asm_service
        app.dependency_overrides[get_finding_service] = lambda: self.finding_service
        app.dependency_overrides[get_scan_log_service] = lambda: self.log_service
        app.dependency_overrides[get_report_service] = lambda: self.report_service

        self.client_a = TestClient(app)
        self.client_b = TestClient(app)
        self.anon_client = TestClient(app)

        reg_a = self.client_a.post(
            "/api/auth/register",
            json={
                "email": "alice.p7@example.com",
                "password": "StrongPassword!123",
                "full_name": "Alice Test",
            },
        )
        self.assertEqual(reg_a.status_code, 201, reg_a.text)
        self.user_a_id = reg_a.json()["user_id"]

        reg_b = self.client_b.post(
            "/api/auth/register",
            json={
                "email": "bob.p7@example.com",
                "password": "StrongPassword!123",
                "full_name": "Bob Test",
            },
        )
        self.assertEqual(reg_b.status_code, 201, reg_b.text)
        self.user_b_id = reg_b.json()["user_id"]

        login_a = self.client_a.post(
            "/api/auth/login",
            json={"email": "alice.p7@example.com", "password": "StrongPassword!123"},
        )
        self.assertEqual(login_a.status_code, 200, login_a.text)
        login_b = self.client_b.post(
            "/api/auth/login",
            json={"email": "bob.p7@example.com", "password": "StrongPassword!123"},
        )
        self.assertEqual(login_b.status_code, 200, login_b.text)

        # Seed Alice's assessment and two findings (including XML chars + fake secret).
        self.asm_a = build_assessment_document(
            user_id=self.user_a_id,
            assessment_type=AssessmentType.API_SECURITY,
            input_type=InputType.API_SPEC,
            input_reference="api_insecure.yaml",
            target_authorized=False,
            input_metadata={"display_name": "api_insecure.yaml"},
        )
        self.asm_a["status"] = "completed"
        self.asm_a["duration_ms"] = 412
        self.asm_a["scanner_name"] = "API Security Analyzer"
        self.asm_repo.create(self.asm_a)

        self.finding_1 = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Hardcoded <API> Token & Missing Auth (CWE-798)",
            severity=Severity.HIGH,
            category="Authentication / CVE-2024-12345",
            description="Endpoint exposes sensitive <script>alert(1)</script> data GHSA-aaaa-bbbb-cccc.",
            source=ScannerSource.API_ANALYZER,
            affected_component="openapi.yaml:/v1/admin",
            evidence="Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sigvalue123456",
            remediation="Require OAuth2/JWT bearer authentication and remove embedded tokens.",
            fingerprint="fp_p7_001",
        )
        self.finding_2 = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Insecure HTTP Server Declaration (CWE-319)",
            severity=Severity.MEDIUM,
            category="Transport Security",
            description="Server URL uses plaintext http:// instead of https://.",
            source=ScannerSource.API_ANALYZER,
            affected_component="openapi.yaml:servers[0]",
            evidence="url: http://api.example.test/v1",
            remediation="Use HTTPS exclusively.",
            fingerprint="fp_p7_002",
        )
        self.vuln_repo.create(self.finding_1)
        self.vuln_repo.create(self.finding_2)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()
        self.tmp_dir.cleanup()

    def test_report_generator_helpers_and_redaction(self) -> None:
        refs = extract_references(self.finding_1)
        self.assertIn("CVE-2024-12345", refs["cves"])
        self.assertIn("CWE-798", refs["cwes"])
        self.assertIn("GHSA-aaaa-bbbb-cccc", refs["ghsas"])

        counts = compute_severity_counts([self.finding_1, self.finding_2])
        self.assertEqual(counts["High"], 1)
        self.assertEqual(counts["Medium"], 1)
        self.assertEqual(counts["Critical"], 0)

        payload = build_json_report_payload(
            report_id="rpt_unit_01",
            generated_at="2026-12-28T00:00:00+00:00",
            assessment=self.asm_a,
            findings=[self.finding_1, self.finding_2],
        )
        self.assertEqual(payload["schema_version"], "1.0")
        self.assertEqual(payload["assessment"]["findings_count"], 2)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", json.dumps(payload))
        self.assertNotIn(str(self.reports_dir), json.dumps(payload))

        pdf_bytes = generate_pdf_bytes(
            report_id="rpt_unit_01",
            generated_at="2026-12-28T00:00:00+00:00",
            assessment=self.asm_a,
            findings=[self.finding_1, self.finding_2],
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1000)

    def test_generate_and_download_pdf_and_json_reports(self) -> None:
        # Unauthenticated blocked
        unauth = self.anon_client.post(
            "/api/reports/generate",
            json={"assessment_id": self.asm_a["assessment_id"], "format": "pdf"},
        )
        self.assertEqual(unauth.status_code, 401)

        # Generate PDF
        pdf_res = self.client_a.post(
            "/api/reports/generate",
            json={"assessment_id": self.asm_a["assessment_id"], "format": "pdf"},
        )
        self.assertEqual(pdf_res.status_code, 201, pdf_res.text)
        pdf_meta = pdf_res.json()
        self.assertEqual(pdf_meta["format"], "pdf")
        self.assertEqual(pdf_meta["summary_counts"]["High"], 1)
        self.assertEqual(pdf_meta["summary_counts"]["Medium"], 1)
        self.assertGreater(pdf_meta["file_size_bytes"], 500)
        self.assertNotIn(str(self.reports_dir), pdf_meta["storage_reference"])

        # Download PDF with security headers
        pdf_dl = self.client_a.get(f"/api/reports/{pdf_meta['report_id']}/download")
        self.assertEqual(pdf_dl.status_code, 200)
        self.assertTrue(pdf_dl.content.startswith(b"%PDF-"))
        self.assertIn("application/pdf", pdf_dl.headers["content-type"])
        self.assertIn("attachment;", pdf_dl.headers["content-disposition"])
        self.assertEqual(pdf_dl.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(pdf_dl.headers.get("cache-control"), "no-store")

        # Generate & download JSON
        json_res = self.client_a.post(
            "/api/reports/generate",
            json={"assessment_id": self.asm_a["assessment_id"], "format": "json"},
        )
        self.assertEqual(json_res.status_code, 201, json_res.text)
        json_meta = json_res.json()
        json_dl = self.client_a.get(f"/api/reports/{json_meta['report_id']}/download")
        self.assertEqual(json_dl.status_code, 200)
        parsed = json.loads(json_dl.content.decode("utf-8"))
        self.assertEqual(parsed["report"]["report_id"], json_meta["report_id"])
        self.assertEqual(parsed["severity_summary"]["High"], 1)
        self.assertEqual(len(parsed["findings"]), 2)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", json_dl.text)

        # GET metadata endpoint
        get_meta = self.client_a.get(f"/api/reports/{json_meta['report_id']}")
        self.assertEqual(get_meta.status_code, 200)
        self.assertEqual(get_meta.json()["report_id"], json_meta["report_id"])

        # Audit logs recorded
        logs, _ = self.log_repo.list_for_assessment(self.asm_a["assessment_id"])
        events = [entry["event"] for entry in logs]
        self.assertEqual(events.count("report_generated"), 2)

        # Cross-user IDOR returns 404 on generate, get, and download
        self.assertEqual(
            self.client_b.post(
                "/api/reports/generate",
                json={"assessment_id": self.asm_a["assessment_id"], "format": "pdf"},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client_b.get(f"/api/reports/{pdf_meta['report_id']}").status_code, 404
        )
        self.assertEqual(
            self.client_b.get(f"/api/reports/{pdf_meta['report_id']}/download").status_code,
            404,
        )

    def test_report_path_traversal_and_db_rollback(self) -> None:
        # Inject poisoned metadata trying path traversal outside reports_dir.
        evil_record = {
            "report_id": "rpt_evil_001",
            "assessment_id": self.asm_a["assessment_id"],
            "user_id": self.user_a_id,
            "format": ReportFormat.JSON.value,
            "storage_reference": f"reports/{self.user_a_id}/../../etc/passwd.json",
            "summary_counts": compute_severity_counts([]),
            "generated_at": "2026-12-28T00:00:00+00:00",
        }
        self.report_repo.create(evil_record)
        dl = self.client_a.get("/api/reports/rpt_evil_001/download")
        self.assertEqual(dl.status_code, 404)

        # Ensure written file is cleaned up if DB metadata create fails.
        with patch.object(self.report_repo, "create", side_effect=RuntimeError("db fail")):
            with self.assertRaises(RuntimeError):
                self.report_service.generate_report(
                    assessment_id=self.asm_a["assessment_id"],
                    report_format=ReportFormat.JSON,
                    owner_user_id=self.user_a_id,
                )
        leftover_files = list(self.reports_dir.rglob("*"))
        self.assertEqual([p for p in leftover_files if p.is_file()], [])

    def test_finding_triage_lifecycle_validation_and_idor(self) -> None:
        fid = self.finding_1["finding_id"]

        # Unauthenticated rejected
        self.assertEqual(
            self.anon_client.patch(f"/api/findings/{fid}", json={"status": "confirmed"}).status_code,
            401,
        )

        # Tampering with scanner-generated fields rejected (extra="forbid")
        tamper = self.client_a.patch(
            f"/api/findings/{fid}",
            json={"status": "confirmed", "severity": "Low"},
        )
        self.assertEqual(tamper.status_code, 422)

        tamper_ev = self.client_a.patch(
            f"/api/findings/{fid}",
            json={"status": "confirmed", "evidence": "edited"},
        )
        self.assertEqual(tamper_ev.status_code, 422)

        # Cross-user IDOR rejected as 404
        self.assertEqual(
            self.client_b.patch(f"/api/findings/{fid}", json={"status": "false_positive"}).status_code,
            404,
        )

        # Valid update: open -> false_positive with note containing a secret
        res = self.client_a.patch(
            f"/api/findings/{fid}",
            json={
                "status": "false_positive",
                "note": "Verified test token api_key=sk-1234567890abcdefghijklmnop",
            },
        )
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.assertEqual(body["status"], FindingStatus.FALSE_POSITIVE.value)
        self.assertIsNotNone(body["updated_at"])
        self.assertNotIn("sk-1234567890abcdefghijklmnop", body["triage_note"])
        # Original scanner evidence and severity remain unchanged
        self.assertEqual(body["severity"], Severity.HIGH.value)
        self.assertEqual(body["source"], ScannerSource.API_ANALYZER.value)

        # No-op same status without note rejected (409)
        noop = self.client_a.patch(
            f"/api/findings/{fid}", json={"status": "false_positive"}
        )
        self.assertEqual(noop.status_code, 409)

        # Invalid jump: false_positive -> resolved rejected (409)
        bad_jump = self.client_a.patch(
            f"/api/findings/{fid}", json={"status": "resolved"}
        )
        self.assertEqual(bad_jump.status_code, 409)

        # Valid reopen: false_positive -> confirmed -> resolved
        self.assertEqual(
            self.client_a.patch(f"/api/findings/{fid}", json={"status": "confirmed"}).status_code,
            200,
        )
        self.assertEqual(
            self.client_a.patch(f"/api/findings/{fid}", json={"status": "resolved"}).status_code,
            200,
        )

        # Audit logs recorded for each triage change
        logs, _ = self.log_repo.list_for_assessment(self.asm_a["assessment_id"])
        triage_events = [entry for entry in logs if entry["event"] == "finding_status_updated"]
        self.assertEqual(len(triage_events), 3)

    def test_security_headers_middleware(self) -> None:
        res = self.anon_client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(res.headers.get("x-frame-options"), "DENY")
        self.assertEqual(
            res.headers.get("referrer-policy"), "strict-origin-when-cross-origin"
        )
        self.assertIn("geolocation=()", res.headers.get("permissions-policy", ""))

        auth_res = self.anon_client.get("/api/auth/me")
        self.assertEqual(auth_res.status_code, 401)
        self.assertEqual(auth_res.headers.get("cache-control"), "no-store")

    def test_report_eligibility_zero_findings_legacy_invalid_and_isolation(self) -> None:
        # 1. Non-completed assessments (queued, running, failed, cancelled) rejected with 409.
        for bad_status in ("queued", "running", "failed", "cancelled"):
            asm_non = build_assessment_document(
                user_id=self.user_a_id,
                assessment_type=AssessmentType.DAST,
                input_type=InputType.WEBSITE_URL,
                input_reference="https://example.com",
                target_authorized=True,
            )
            asm_non["status"] = bad_status
            self.asm_repo.create(asm_non)
            resp = self.client_a.post(
                "/api/reports/generate",
                json={"assessment_id": asm_non["assessment_id"], "format": "pdf"},
            )
            self.assertEqual(resp.status_code, 409, f"Expected 409 for status={bad_status}: {resp.text}")

        # 2. Historical invalid report linked to a queued assessment: preserved, flagged, download blocked (409).
        queued_asm = build_assessment_document(
            user_id=self.user_a_id,
            assessment_type=AssessmentType.DAST,
            input_type=InputType.WEBSITE_URL,
            input_reference="https://legacy-queued.example.com",
            target_authorized=True,
        )
        self.asm_repo.create(queued_asm)
        legacy_file = self.reports_dir / self.user_a_id / "rpt_legacy_q1.pdf"
        legacy_file.parent.mkdir(parents=True, exist_ok=True)
        legacy_file.write_bytes(b"%PDF-1.4 legacy")
        self.report_repo.create(
            {
                "report_id": "rpt_legacy_q1",
                "assessment_id": queued_asm["assessment_id"],
                "user_id": self.user_a_id,
                "format": ReportFormat.PDF.value,
                "storage_reference": f"reports/{self.user_a_id}/rpt_legacy_q1.pdf",
                "summary_counts": compute_severity_counts([]),
                "generated_at": "2026-12-28T00:00:00+00:00",
                "file_size_bytes": 15,
            }
        )
        meta_res = self.client_a.get("/api/reports/rpt_legacy_q1")
        self.assertEqual(meta_res.status_code, 200)
        self.assertFalse(meta_res.json()["report_valid"])
        self.assertEqual(meta_res.json()["assessment_status"], "queued")
        self.assertIn("not completed", meta_res.json()["warning_message"].lower())

        dl_blocked = self.client_a.get("/api/reports/rpt_legacy_q1/download")
        self.assertEqual(dl_blocked.status_code, 409)
        # Audit record remains preserved in DB.
        self.assertIsNotNone(self.report_repo.get_by_id("rpt_legacy_q1"))

        # 3. Completed assessment with 0 findings produces qualified report & isolates from asm_a findings.
        clean_asm = build_assessment_document(
            user_id=self.user_a_id,
            assessment_type=AssessmentType.API_SECURITY,
            input_type=InputType.API_SPEC,
            input_reference="clean_api.yaml",
            target_authorized=True,
        )
        clean_asm["status"] = "completed"
        clean_asm["scanner_name"] = "API Security Analyzer"
        self.asm_repo.create(clean_asm)

        clean_json_res = self.client_a.post(
            "/api/reports/generate",
            json={"assessment_id": clean_asm["assessment_id"], "format": "json"},
        )
        self.assertEqual(clean_json_res.status_code, 201, clean_json_res.text)
        clean_dl = self.client_a.get(
            f"/api/reports/{clean_json_res.json()['report_id']}/download"
        )
        self.assertEqual(clean_dl.status_code, 200)
        clean_payload = json.loads(clean_dl.content.decode("utf-8"))
        self.assertEqual(clean_payload["findings"], [])
        self.assertIn(
            "does not prove the target is vulnerability-free",
            clean_payload["executive_summary"].lower(),
        )
        self.assertTrue(clean_payload["report"]["report_valid"])


if __name__ == "__main__":
    unittest.main()

"""Offline Phase 8 tests for the Shared Vulnerability Explanation Engine."""

from __future__ import annotations

import base64
import copy
import json
import re
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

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
    InputType,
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
    generate_pdf_bytes,
)
from app.services.report_service import ReportService
from app.services.scan_log_service import ScanLogService
from app.services.vulnerability_explanation_engine import (
    VulnerabilityExplanationEngine,
    enrich_finding,
    explain_finding,
)
from test_repositories_and_apis import _FakeCollection, _FakeDatabase


def _extract_pdf_text_streams(pdf_bytes: bytes) -> str:
    """Decode ASCII85+FlateDecode or raw FlateDecode streams from ReportLab PDF bytes."""
    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", pdf_bytes, re.DOTALL):
        raw = match.group(1).strip()
        decoded: bytes | None = None
        if raw.endswith(b"~>"):
            try:
                decoded = zlib.decompress(base64.a85decode(raw, adobe=True))
            except Exception:
                decoded = None
        if decoded is None:
            try:
                decoded = zlib.decompress(raw)
            except zlib.error:
                decoded = raw
        chunks.append(decoded.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


_PRESERVED_FIELDS = (
    "finding_id",
    "assessment_id",
    "title",
    "severity",
    "category",
    "description",
    "source",
    "affected_component",
    "evidence",
    "remediation",
    "status",
    "detected_at",
    "updated_at",
    "triage_note",
)


class ExplanationEngineUnitTests(unittest.TestCase):
    """Covers exact matching, immutability, fallback, and catalogue accuracy."""

    def setUp(self) -> None:
        self.engine = VulnerabilityExplanationEngine()

    def _make_zap_finding(
        self,
        title: str,
        *,
        severity: Severity = Severity.MEDIUM,
        affected_component: str = "GET https://example.test/",
        evidence: str = "Sample evidence",
        description: str = "Original ZAP description.",
        remediation: str = "Original ZAP remediation.",
        category: str = "Dynamic Application Security (DAST)",
        source: ScannerSource = ScannerSource.OWASP_ZAP,
        fingerprint: str = "fp_01",
    ) -> dict:
        return build_vulnerability_document(
            assessment_id="asm_p8_unit_01",
            user_id="usr_p8_unit_01",
            title=title,
            severity=severity,
            category=category,
            description=description,
            source=source,
            affected_component=affected_component,
            evidence=evidence,
            remediation=remediation,
            fingerprint=fingerprint,
        )

    def test_all_eight_approved_zap_finding_types_supported(self) -> None:
        cases = [
            ("Content Security Policy (CSP) Header Not Set", Severity.MEDIUM, "GET https://example.test/", "Content-Security-Policy"),
            ("Cross-Domain Misconfiguration", Severity.MEDIUM, "GET https://example.test/", "CORS"),
            ("Cross-Domain Misconfiguration", Severity.MEDIUM, "GET https://example.test/app.js", "CORS"),
            ("Missing Anti-clickjacking Header", Severity.MEDIUM, "GET https://example.test/", "frame-ancestors"),
            ("X-Content-Type-Options Header Missing", Severity.LOW, "GET https://example.test/", "nosniff"),
            ("Modern Web Application", Severity.INFORMATIONAL, "GET https://example.test/", "informational"),
            ("Re-examine Cache-control Directives", Severity.INFORMATIONAL, "GET https://example.test/", "informational"),
            ("Retrieved from Cache", Severity.INFORMATIONAL, "GET https://example.test/app.js", "informational"),
        ]
        for idx, (title, sev, component, keyword) in enumerate(cases, start=1):
            finding = self._make_zap_finding(
                title,
                severity=sev,
                affected_component=component,
                fingerprint=f"fp_case_{idx}",
            )
            snapshot = copy.deepcopy(finding)
            enriched = self.engine.enrich_finding(finding)
            explanation = enriched["explanation"]

            # Original input dict not mutated & all original fields preserved identically.
            self.assertEqual(finding, snapshot)
            self.assertNotIn("explanation", finding)
            self.assertEqual(set(enriched.keys()), set(snapshot.keys()) | {"explanation"})
            for field in _PRESERVED_FIELDS:
                if field in snapshot:
                    self.assertEqual(enriched[field], snapshot[field], f"Field '{field}' altered")
                else:
                    self.assertNotIn(field, enriched)

            self.assertTrue(explanation["explanation_available"], f"Missing for {title}")
            self.assertTrue(explanation["summary"])
            self.assertTrue(explanation["why_it_matters"])
            self.assertTrue(explanation["potential_impact"])
            self.assertTrue(explanation["recommended_remediation"])
            self.assertGreaterEqual(len(explanation["references"]), 2)
            self.assertIn(
                keyword.lower(),
                (
                    explanation["summary"]
                    + " "
                    + explanation["recommended_remediation"]
                ).lower(),
            )
            # Informational alerts explicitly preserve informational semantics.
            if sev == Severity.INFORMATIONAL:
                self.assertEqual(enriched["severity"], Severity.INFORMATIONAL.value)
                self.assertIn("informational", explanation["summary"].lower())

    def test_prompt_label_aliases_and_cross_domain_shared_explanation(self) -> None:
        homepage = self._make_zap_finding(
            "Cross-Domain Misconfiguration — homepage",
            affected_component="GET https://example.test/",
            evidence="Access-Control-Allow-Origin: * (homepage)",
            fingerprint="fp_cd_home",
        )
        app_js = self._make_zap_finding(
            "Cross-Domain Misconfiguration — app.js",
            affected_component="GET https://example.test/app.js",
            evidence="Access-Control-Allow-Origin: * (app.js)",
            fingerprint="fp_cd_js",
        )
        retrieved_js = self._make_zap_finding(
            "Retrieved from Cache — app.js",
            severity=Severity.INFORMATIONAL,
            affected_component="GET https://example.test/app.js",
            fingerprint="fp_cache_js",
        )
        csp_short = self._make_zap_finding(
            "CSP Header Not Set",
            fingerprint="fp_csp_short",
        )

        enr_home = enrich_finding(homepage)
        enr_js = enrich_finding(app_js)
        enr_cache = enrich_finding(retrieved_js)
        enr_csp = enrich_finding(csp_short)

        self.assertTrue(enr_home["explanation"]["explanation_available"])
        self.assertTrue(enr_js["explanation"]["explanation_available"])
        self.assertEqual(enr_home["explanation"], enr_js["explanation"])
        self.assertNotEqual(enr_home["affected_component"], enr_js["affected_component"])
        self.assertNotEqual(enr_home["evidence"], enr_js["evidence"])
        self.assertTrue(enr_cache["explanation"]["explanation_available"])
        self.assertTrue(enr_csp["explanation"]["explanation_available"])

    def test_unsupported_findings_and_strict_matching_return_fallback(self) -> None:
        unsupported_cases = [
            # Unknown ZAP alert
            self._make_zap_finding("Server Leaks Version Information", fingerprint="fp_u1"),
            # Broad/partial title must NOT falsely match
            self._make_zap_finding("Content Security Policy (CSP) Wildcard Directive", fingerprint="fp_u2"),
            self._make_zap_finding("Missing Custom Security Header", fingerprint="fp_u3"),
            # Non-ZAP source with identical title must NOT match ZAP catalogue
            self._make_zap_finding(
                "CSP Header Not Set",
                source=ScannerSource.HTTP_ANALYZER,
                fingerprint="fp_u4",
            ),
            self._make_zap_finding(
                "X-Content-Type-Options Header Missing",
                source=ScannerSource.CONFIG_ANALYZER,
                fingerprint="fp_u5",
            ),
            # Missing source
            {"title": "CSP Header Not Set"},
        ]
        for case in unsupported_cases:
            exp = explain_finding(case)
            self.assertFalse(exp["explanation_available"], f"Unexpected match for {case}")
            self.assertEqual(exp["summary"], "")
            self.assertEqual(exp["why_it_matters"], "")
            self.assertEqual(exp["potential_impact"], "")
            self.assertEqual(exp["recommended_remediation"], "")
            self.assertEqual(exp["references"], [])

        # Returned copies must not mutate module-level catalogue.
        valid = self._make_zap_finding("CSP Header Not Set", fingerprint="fp_mut")
        first = explain_finding(valid)
        first["references"].append("https://evil.example/tamper")
        first["summary"] = "tampered"
        second = explain_finding(valid)
        self.assertNotEqual(second["summary"], "tampered")
        self.assertNotIn("https://evil.example/tamper", second["references"])

    def test_catalogue_contains_no_invented_cwe_cve_wasc_identifiers(self) -> None:
        titles = [
            "CSP Header Not Set",
            "Cross-Domain Misconfiguration",
            "Missing Anti-clickjacking Header",
            "X-Content-Type-Options Header Missing",
            "Modern Web Application",
            "Re-examine Cache-control Directives",
            "Retrieved from Cache",
        ]
        for title in titles:
            exp = explain_finding(self._make_zap_finding(title, fingerprint=f"fp_{title}"))
            joined = " ".join(exp["references"])
            self.assertIsNone(re.search(r"\b(?:CVE|CWE|WASC)-\d+", joined))


class ExplanationApiAndReportIntegrationTests(unittest.TestCase):
    """Covers Findings API, ownership/PATCH protection, and PDF/JSON report exports."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="websentry_p8_test_")
        self.upload_dir = Path(self.tmp_dir.name) / "uploads"
        self.reports_dir = Path(self.tmp_dir.name) / "reports"
        self.upload_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        self.test_settings = Settings(
            mongodb_uri="",
            upload_dir=self.upload_dir,
            reports_dir=self.reports_dir,
            jwt_secret_key="phase8-unit-test-jwt-secret-key-do-not-use-in-prod",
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
                "email": "alice.p8@example.com",
                "password": "StrongPassword!123",
                "full_name": "Alice Phase8",
            },
        )
        self.assertEqual(reg_a.status_code, 201, reg_a.text)
        self.user_a_id = reg_a.json()["user_id"]

        reg_b = self.client_b.post(
            "/api/auth/register",
            json={
                "email": "bob.p8@example.com",
                "password": "StrongPassword!123",
                "full_name": "Bob Phase8",
            },
        )
        self.assertEqual(reg_b.status_code, 201, reg_b.text)
        self.user_b_id = reg_b.json()["user_id"]

        self.assertEqual(
            self.client_a.post(
                "/api/auth/login",
                json={"email": "alice.p8@example.com", "password": "StrongPassword!123"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client_b.post(
                "/api/auth/login",
                json={"email": "bob.p8@example.com", "password": "StrongPassword!123"},
            ).status_code,
            200,
        )

        self.asm_a = build_assessment_document(
            user_id=self.user_a_id,
            assessment_type=AssessmentType.DAST,
            input_type=InputType.WEBSITE_URL,
            input_reference="https://demo.example.test",
            target_authorized=True,
        )
        self.asm_a["status"] = "completed"
        self.asm_a["duration_ms"] = 1234
        self.asm_a["scanner_name"] = "OWASP ZAP"
        self.asm_repo.create(self.asm_a)

        self.zap_supported = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Content Security Policy (CSP) Header Not Set",
            severity=Severity.MEDIUM,
            category="CWE-693",
            description="Original ZAP CSP description.",
            source=ScannerSource.OWASP_ZAP,
            affected_component="GET https://demo.example.test/",
            evidence="Scanner: OWASP ZAP 2.17.1\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sigvalue123456",
            remediation="Original ZAP CSP remediation.",
            fingerprint="fp_p8_csp",
        )
        self.zap_cross_home = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Cross-Domain Misconfiguration",
            severity=Severity.MEDIUM,
            category="CWE-942",
            description="Original ZAP CORS description (home).",
            source=ScannerSource.OWASP_ZAP,
            affected_component="GET https://demo.example.test/",
            evidence="Access-Control-Allow-Origin: *",
            remediation="Original ZAP CORS remediation.",
            fingerprint="fp_p8_cors_home",
        )
        self.zap_cross_js = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Cross-Domain Misconfiguration",
            severity=Severity.MEDIUM,
            category="CWE-942",
            description="Original ZAP CORS description (app.js).",
            source=ScannerSource.OWASP_ZAP,
            affected_component="GET https://demo.example.test/app.js",
            evidence="Access-Control-Allow-Origin: * (js)",
            remediation="Original ZAP CORS remediation.",
            fingerprint="fp_p8_cors_js",
        )
        self.zap_info = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Modern Web Application",
            severity=Severity.INFORMATIONAL,
            category="Dynamic Application Security (DAST)",
            description="ZAP detected a modern web application.",
            source=ScannerSource.OWASP_ZAP,
            affected_component="GET https://demo.example.test/",
            evidence="<script>app()</script> & \"quoted\"",
            remediation="No fix required.",
            fingerprint="fp_p8_modern",
        )
        self.zap_unsupported = build_vulnerability_document(
            assessment_id=self.asm_a["assessment_id"],
            user_id=self.user_a_id,
            title="Custom Uncatalogued Alert <tag> & " + ("longtext " * 120),
            severity=Severity.LOW,
            category="CWE-200",
            description="Uncatalogued finding description " + ("detail " * 80),
            source=ScannerSource.OWASP_ZAP,
            affected_component="GET https://demo.example.test/info",
            evidence="<b>raw untrusted & evidence</b>",
            remediation="Review output.",
            fingerprint="fp_p8_unsupported",
        )
        for doc in (
            self.zap_supported,
            self.zap_cross_home,
            self.zap_cross_js,
            self.zap_info,
            self.zap_unsupported,
        ):
            self.vuln_repo.create(doc)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()
        self.tmp_dir.cleanup()

    def test_findings_api_returns_explanations_without_db_mutation(self) -> None:
        # Unauthenticated blocked
        self.assertEqual(self.anon_client.get("/api/findings").status_code, 401)

        # List endpoint returns explanations for supported & fallback for unsupported
        list_res = self.client_a.get(
            f"/api/findings?assessment_id={self.asm_a['assessment_id']}&limit=20"
        )
        self.assertEqual(list_res.status_code, 200, list_res.text)
        body = list_res.json()
        self.assertEqual(body["total"], 5)

        by_id = {item["finding_id"]: item for item in body["items"]}
        csp = by_id[self.zap_supported["finding_id"]]
        self.assertTrue(csp["explanation"]["explanation_available"])
        self.assertEqual(csp["description"], "Original ZAP CSP description.")
        self.assertEqual(csp["remediation"], "Original ZAP CSP remediation.")
        self.assertEqual(csp["severity"], "Medium")

        info = by_id[self.zap_info["finding_id"]]
        self.assertTrue(info["explanation"]["explanation_available"])
        self.assertEqual(info["severity"], "Informational")
        self.assertIn("informational", info["explanation"]["summary"].lower())

        unsup = by_id[self.zap_unsupported["finding_id"]]
        self.assertFalse(unsup["explanation"]["explanation_available"])

        # Detail endpoint matches & preserves original scanner data
        detail_res = self.client_a.get(f"/api/findings/{self.zap_supported['finding_id']}")
        self.assertEqual(detail_res.status_code, 200)
        self.assertEqual(detail_res.json()["explanation"], csp["explanation"])

        # Cross-user IDOR remains 404
        self.assertEqual(
            self.client_b.get(f"/api/findings/{self.zap_supported['finding_id']}").status_code,
            404,
        )

        # Client cannot submit or overwrite explanation via PATCH (extra="forbid" -> 422)
        tamper = self.client_a.patch(
            f"/api/findings/{self.zap_supported['finding_id']}",
            json={
                "status": "acknowledged",
                "explanation": {"summary": "injected", "explanation_available": True},
            },
        )
        self.assertEqual(tamper.status_code, 422)

        # Database record itself must NOT contain stored explanation data
        raw_db_doc = self.vuln_repo.get_by_id(self.zap_supported["finding_id"])
        self.assertIsNotNone(raw_db_doc)
        self.assertNotIn("explanation", raw_db_doc)

    def test_json_and_pdf_reports_share_same_explanation_and_preserve_totals(self) -> None:
        # Generate & download JSON report
        json_res = self.client_a.post(
            "/api/reports/generate",
            json={"assessment_id": self.asm_a["assessment_id"], "format": "json"},
        )
        self.assertEqual(json_res.status_code, 201, json_res.text)
        json_id = json_res.json()["report_id"]
        json_dl = self.client_a.get(f"/api/reports/{json_id}/download")
        self.assertEqual(json_dl.status_code, 200)
        parsed = json.loads(json_dl.content.decode("utf-8"))

        self.assertEqual(parsed["assessment"]["findings_count"], 5)
        self.assertEqual(
            parsed["severity_summary"],
            {"Critical": 0, "High": 0, "Medium": 3, "Low": 1, "Informational": 1},
        )
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", json_dl.text)

        api_csp = self.client_a.get(f"/api/findings/{self.zap_supported['finding_id']}").json()
        json_by_id = {f["finding_id"]: f for f in parsed["findings"]}
        self.assertEqual(
            json_by_id[self.zap_supported["finding_id"]]["explanation"],
            api_csp["explanation"],
        )
        self.assertEqual(
            json_by_id[self.zap_cross_home["finding_id"]]["explanation"],
            json_by_id[self.zap_cross_js["finding_id"]]["explanation"],
        )
        self.assertFalse(
            json_by_id[self.zap_unsupported["finding_id"]]["explanation"][
                "explanation_available"
            ]
        )

        # Generate & download PDF report
        pdf_res = self.client_a.post(
            "/api/reports/generate",
            json={"assessment_id": self.asm_a["assessment_id"], "format": "pdf"},
        )
        self.assertEqual(pdf_res.status_code, 201, pdf_res.text)
        pdf_id = pdf_res.json()["report_id"]
        pdf_dl = self.client_a.get(f"/api/reports/{pdf_id}/download")
        self.assertEqual(pdf_dl.status_code, 200)
        self.assertTrue(pdf_dl.content.startswith(b"%PDF-"))

        pdf_text = _extract_pdf_text_streams(pdf_dl.content)
        self.assertIn("Educational Context", pdf_text)
        self.assertIn("Explanation:", pdf_text)
        self.assertIn("Why It Matters:", pdf_text)
        self.assertIn("Potential Impact:", pdf_text)
        self.assertIn("Recommended Remediation:", pdf_text)
        self.assertIn("References:", pdf_text)
        self.assertIn("Original ZAP CSP description.", pdf_text)
        self.assertIn("Original ZAP CSP remediation.", pdf_text)
        self.assertIn("Evidence \\(Redacted\\):", pdf_text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", pdf_text)

        # Direct call to report_generator with raw unenriched finding stays backward compatible.
        raw_payload = build_json_report_payload(
            report_id="rpt_raw_compat",
            generated_at="2026-12-29T00:00:00+00:00",
            assessment=self.asm_a,
            findings=[self.zap_supported],
        )
        self.assertFalse(raw_payload["findings"][0]["explanation"]["explanation_available"])
        raw_pdf = generate_pdf_bytes(
            report_id="rpt_raw_compat",
            generated_at="2026-12-29T00:00:00+00:00",
            assessment=self.asm_a,
            findings=[self.zap_supported],
        )
        self.assertTrue(raw_pdf.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()

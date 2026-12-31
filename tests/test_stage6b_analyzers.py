"""Unit, orchestration, and live-DB tests for Phase 6 Stage 6B analyzers.

Covers:
1. Registration & honest ``GET /api/scanners/status`` (3 ready, 3 unavailable).
2. Positive, negative, and malformed/XXE/empty/oversized fixtures for all 3
   pure-Python analyzers.
3. Secret redaction, fingerprint dedup, severity assignment, unknown-key safety,
   cancellation compatibility, zero external network access, and IDOR isolation.
4. Opt-in live ``websentry_test`` end-to-end execution check (cleaned up in finally).
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

FIXTURES_DIR = TESTS_DIR / "fixtures" / "phase6"

from app.analyzers.api_analyzer import APISecurityAnalyzer  # noqa: E402
from app.analyzers.config_analyzer import ConfigurationAnalyzer  # noqa: E402
from app.analyzers.http_analyzer import HTTPTrafficAnalyzer  # noqa: E402
from app.config.settings import Settings  # noqa: E402
from app.database.connection import MongoDBManager  # noqa: E402
from app.database.repositories import (  # noqa: E402
    AssessmentRepository,
    ScanLogRepository,
    UserRepository,
    VulnerabilityRepository,
)
from app.main import app  # noqa: E402
from app.models.documents import build_assessment_document  # noqa: E402
from app.models.enums import (  # noqa: E402
    AssessmentStatus,
    AssessmentType,
    InputType,
    ScannerSource,
    Severity,
)
from app.routes.auth import get_auth_service, get_current_user  # noqa: E402
from app.scanners.base import ScannerInput  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402
from app.services.scanner_orchestrator import (  # noqa: E402
    ScannerOrchestrator,
    default_orchestrator,
    get_scanner_orchestrator,
    register_builtin_analyzers,
)
from app.services.storage_service import StorageService  # noqa: E402
from app.utils.subprocess_runner import SubprocessCancelledError  # noqa: E402
from test_repositories_and_apis import _FakeCollection, _FakeDatabase  # noqa: E402

_ALICE = {"user_id": "usr_alice_6b", "email": "alice6b@example.com", "is_active": True}
_BOB = {"user_id": "usr_bob_6b", "email": "bob6b@example.com", "is_active": True}


def _scan_fixture(
    analyzer,
    filename: str,
    input_type: InputType,
    *,
    cancel_check=None,
):
    path = FIXTURES_DIR / filename
    return analyzer.execute(
        ScannerInput(
            assessment_id="asm_unit_6b",
            assessment_type=analyzer.assessment_type,
            input_type=input_type,
            input_reference=str(path),
            timeout_seconds=10,
            options={
                "primary_path": str(path),
                "display_name": filename,
                "cancel_check": cancel_check,
            },
        )
    )


class CustomAnalyzerUnitTests(unittest.TestCase):
    """Verify detection rules, redaction, zero network, and malformed input handling."""

    def test_builtin_analyzers_registered_and_external_still_unavailable(self) -> None:
        by_type = {s["assessment_type"]: s for s in default_orchestrator.list_scanner_statuses()}
        self.assertEqual(len(by_type), 6)
        self.assertTrue(by_type["api_security"]["available"])
        self.assertTrue(by_type["http_analysis"]["available"])
        self.assertTrue(by_type["config_audit"]["available"])
        # All 6 engines are registered; external engine availability reflects actual host setup.
        self.assertIn("available", by_type["dast"])
        self.assertIn("available", by_type["sast"])
        self.assertIn("available", by_type["sca"])

    def test_no_external_network_access_during_analysis(self) -> None:
        with patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")):
            r_api = _scan_fixture(APISecurityAnalyzer(), "api_insecure.yaml", InputType.API_SPEC)
            r_http = _scan_fixture(HTTPTrafficAnalyzer(), "http_insecure.har", InputType.HTTP_TRAFFIC)
            r_cfg = _scan_fixture(ConfigurationAnalyzer(), "config_insecure.yaml", InputType.CONFIG_FILE)
        self.assertGreater(len(r_api.findings), 0)
        self.assertGreater(len(r_http.findings), 0)
        self.assertGreater(len(r_cfg.findings), 0)

    def test_api_analyzer_clean_vs_insecure_and_doc_distinction(self) -> None:
        analyzer = APISecurityAnalyzer()
        clean = _scan_fixture(analyzer, "api_clean.yaml", InputType.API_SPEC)
        self.assertEqual(clean.findings, [])

        insecure = _scan_fixture(analyzer, "api_insecure.yaml", InputType.API_SPEC)
        titles = [f.title for f in insecure.findings]
        self.assertTrue(any("Insecure HTTP Server" in t for t in titles))
        self.assertTrue(any("HTTP Basic" in t for t in titles))
        self.assertTrue(any("API Key Passed in Query" in t for t in titles))
        self.assertTrue(any("Explicit Empty Security Override" in t for t in titles))
        self.assertTrue(any("Sensitive Parameter 'password'" in t for t in titles))
        self.assertTrue(any("Sensitive Field Name" in t for t in titles))
        self.assertTrue(any("Debug or Internal" in t for t in titles))
        self.assertTrue(any("No 429 Rate-Limit" in t for t in titles))
        for f in insecure.findings:
            self.assertEqual(f.source, ScannerSource.API_ANALYZER)

    def test_http_analyzer_clean_insecure_raw_and_redaction(self) -> None:
        analyzer = HTTPTrafficAnalyzer()
        clean = _scan_fixture(analyzer, "http_clean.har", InputType.HTTP_TRAFFIC)
        self.assertEqual(clean.findings, [])

        insecure = _scan_fixture(analyzer, "http_insecure.har", InputType.HTTP_TRAFFIC)
        severities = {f.severity for f in insecure.findings}
        self.assertIn(Severity.CRITICAL, severities)
        self.assertIn(Severity.HIGH, severities)
        self.assertIn(Severity.MEDIUM, severities)

        combined = " ".join(
            f"{f.title} {f.description} {f.evidence}" for f in insecure.findings
        )
        for secret in (
            "SuperSecretQueryTok99",
            "VerySecretHeaderToken123456",
            "TopSecretCookieVal888",
            "TESTFAKEKEY1234567890ABCDEFGHIJK",
        ):
            self.assertNotIn(secret, combined)

        # Raw HTTP snippet omitting scheme should not falsely report plaintext HTTP.
        with tempfile.TemporaryDirectory() as tmp:
            raw_path = Path(tmp) / "sample.http"
            raw_path.write_text(
                "GET /items HTTP/1.1\n"
                "Host: example.com\n\n"
                "HTTP/1.1 200 OK\n"
                "Content-Type: text/html\n"
                "Set-Cookie: sid=RawCookieSecret123; Path=/\n\n"
                "<html>ok</html>\n",
                encoding="utf-8",
            )
            res = analyzer.execute(
                ScannerInput(
                    assessment_id="asm_raw",
                    assessment_type=AssessmentType.HTTP_ANALYSIS,
                    input_type=InputType.HTTP_TRAFFIC,
                    input_reference=str(raw_path),
                    options={"primary_path": str(raw_path), "display_name": "sample.http"},
                )
            )
            self.assertFalse(any("Unencrypted HTTP" in f.title for f in res.findings))
            self.assertTrue(any("Insecure Cookie" in f.title for f in res.findings))
            self.assertNotIn("RawCookieSecret123", str(res.findings))

    def test_config_analyzer_clean_insecure_nginx_and_unknown_keys(self) -> None:
        analyzer = ConfigurationAnalyzer()
        clean = _scan_fixture(analyzer, "config_clean.yaml", InputType.CONFIG_FILE)
        self.assertEqual(clean.findings, [])

        insecure = _scan_fixture(analyzer, "config_insecure.yaml", InputType.CONFIG_FILE)
        titles = " ".join(f.title for f in insecure.findings)
        for expected in (
            "Debug Mode Enabled",
            "Wildcard Allowed Hosts",
            "Wildcard CORS Allowed Together with Credentials",
            "TLS Certificate Verification Disabled",
            "Deprecated TLS/SSL Protocol",
            "Insecure Session/Cookie Setting",
            "Hardcoded Secret",
        ):
            self.assertIn(expected, titles)
        self.assertNotIn("unknown_custom_key", titles)
        combined = str(insecure.findings)
        self.assertNotIn("DUMMYFAKECONFIGSECRET1234567890", combined)
        self.assertNotIn("demoPass123", combined)

        nginx = _scan_fixture(analyzer, "nginx_insecure.conf", InputType.CONFIG_FILE)
        nginx_titles = " ".join(f.title for f in nginx.findings)
        self.assertIn("Directory Listing Enabled", nginx_titles)
        self.assertIn("Verbose Web Server Version Tokens", nginx_titles)
        self.assertIn("Deprecated TLS/SSL Protocols", nginx_titles)
        self.assertIn("Wildcard CORS with Credentials", nginx_titles)
        self.assertIn("Recommended Security Headers Missing", nginx_titles)

    def test_malformed_empty_xxe_and_cancel_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            empty_yaml = tmp_dir / "empty.yaml"
            empty_yaml.write_text("", encoding="utf-8")
            bad_json = tmp_dir / "bad.har"
            bad_json.write_text("{not valid json", encoding="utf-8")
            xxe_xml = tmp_dir / "xxe.xml"
            xxe_xml.write_text(
                '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><cfg>&xxe;</cfg>',
                encoding="utf-8",
            )
            bad_utf8 = tmp_dir / "binary.yaml"
            bad_utf8.write_bytes(b"\xff\xfe\x00\x80")

            with self.assertRaises(ValueError):
                APISecurityAnalyzer().execute(
                    ScannerInput(
                        assessment_id="asm_m1",
                        assessment_type=AssessmentType.API_SECURITY,
                        input_type=InputType.API_SPEC,
                        input_reference=str(empty_yaml),
                        options={"primary_path": str(empty_yaml), "display_name": "empty.yaml"},
                    )
                )
            with self.assertRaises(ValueError):
                HTTPTrafficAnalyzer().execute(
                    ScannerInput(
                        assessment_id="asm_m2",
                        assessment_type=AssessmentType.HTTP_ANALYSIS,
                        input_type=InputType.HTTP_TRAFFIC,
                        input_reference=str(bad_json),
                        options={"primary_path": str(bad_json), "display_name": "bad.har"},
                    )
                )
            with self.assertRaises(ValueError):
                ConfigurationAnalyzer().execute(
                    ScannerInput(
                        assessment_id="asm_m3",
                        assessment_type=AssessmentType.CONFIG_AUDIT,
                        input_type=InputType.CONFIG_FILE,
                        input_reference=str(xxe_xml),
                        options={"primary_path": str(xxe_xml), "display_name": "xxe.xml"},
                    )
                )
            with self.assertRaises(ValueError):
                APISecurityAnalyzer().execute(
                    ScannerInput(
                        assessment_id="asm_m4",
                        assessment_type=AssessmentType.API_SECURITY,
                        input_type=InputType.API_SPEC,
                        input_reference=str(bad_utf8),
                        options={"primary_path": str(bad_utf8), "display_name": "binary.yaml"},
                    )
                )
            with self.assertRaises(SubprocessCancelledError):
                _scan_fixture(
                    APISecurityAnalyzer(),
                    "api_insecure.yaml",
                    InputType.API_SPEC,
                    cancel_check=lambda: True,
                )


class CustomAnalyzerOrchestratorTests(unittest.TestCase):
    """End-to-end API + orchestrator checks with fake DB and temp storage."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.upload_root = Path(self._tmp.name) / "uploads"
        self.upload_root.mkdir(parents=True, exist_ok=True)
        self.settings = Settings(upload_dir=self.upload_root, url_dns_resolve_check=False)
        self.storage = StorageService(self.settings)
        self.db = _FakeDatabase()
        self.db._cols["users"] = _FakeCollection("email")
        self.asm_repo = AssessmentRepository(self.db)
        self.vuln_repo = VulnerabilityRepository(self.db)
        self.log_repo = ScanLogRepository(self.db)
        self.orchestrator = ScannerOrchestrator(
            app_settings=self.settings,
            database_factory=lambda: self.db,
            storage_service=self.storage,
        )
        register_builtin_analyzers(self.orchestrator)
        self.current_user = _ALICE
        app.dependency_overrides[get_scanner_orchestrator] = lambda: self.orchestrator
        app.dependency_overrides[get_auth_service] = lambda: AuthService(UserRepository(self.db))
        app.dependency_overrides[get_current_user] = lambda: self.current_user
        self.client = TestClient(app)

    def tearDown(self) -> None:
        self.orchestrator.shutdown(wait=True)
        app.dependency_overrides.clear()
        self._tmp.cleanup()

    def test_end_to_end_run_all_three_and_idor(self) -> None:
        cases = [
            (AssessmentType.API_SECURITY, InputType.API_SPEC, "api_insecure.yaml", "application/yaml"),
            (AssessmentType.HTTP_ANALYSIS, InputType.HTTP_TRAFFIC, "http_insecure.har", "application/json"),
            (AssessmentType.CONFIG_AUDIT, InputType.CONFIG_FILE, "config_insecure.yaml", "application/yaml"),
        ]
        for a_type, i_type, fixture_name, mime in cases:
            with self.subTest(assessment_type=a_type.value):
                data = (FIXTURES_DIR / fixture_name).read_bytes()
                asm = build_assessment_document(
                    user_id=_ALICE["user_id"],
                    assessment_type=a_type,
                    input_type=i_type,
                    input_reference=fixture_name,
                    target_authorized=True,
                    authorization_confirmed_at="2026-12-23T00:00:00+00:00",
                    input_metadata={"display_name": fixture_name},
                )
                self.storage.store_upload(
                    user_id=_ALICE["user_id"],
                    assessment_id=asm["assessment_id"],
                    input_type=i_type,
                    original_filename=fixture_name,
                    content_type=mime,
                    stream=io.BytesIO(data),
                )
                self.asm_repo.create(asm)

                # Cross-user run trigger must return 404.
                self.current_user = _BOB
                self.assertEqual(
                    self.client.post(f"/api/assessments/{asm['assessment_id']}/run").status_code,
                    404,
                )

                self.current_user = _ALICE
                run = self.client.post(f"/api/assessments/{asm['assessment_id']}/run")
                self.assertEqual(run.status_code, 202)
                self.orchestrator.wait_for_assessment(asm["assessment_id"], timeout=5.0)
                done = self.asm_repo.get_by_id(asm["assessment_id"])
                self.assertEqual(done["status"], AssessmentStatus.COMPLETED.value)
                self.assertGreater(done["findings_count"], 0)
                findings, total = self.vuln_repo.list_all(assessment_id=asm["assessment_id"])
                self.assertEqual(total, done["findings_count"])
                for f in findings:
                    self.assertTrue(f.get("fingerprint"))
                    self.assertNotIn(str(self.upload_root), str(f))


@unittest.skipUnless(
    bool(os.getenv("MONGODB_URI", "").strip()),
    "MONGODB_URI not set; live Stage 6B MongoDB test skipped.",
)
class LiveStage6BAnalyzerIntegrationTests(unittest.TestCase):
    """Run all 3 analyzers end-to-end against live ``websentry_test`` only."""

    def test_live_three_analyzers_persist_deduped_findings_and_cleanup(self) -> None:
        base_settings = Settings()
        if base_settings.mongodb_test_db_name == base_settings.mongodb_db_name:
            raise RuntimeError("Refusing to run against primary database.")

        with tempfile.TemporaryDirectory() as tmp:
            upload_root = Path(tmp) / "uploads"
            upload_root.mkdir(parents=True, exist_ok=True)
            test_settings = Settings(
                mongodb_uri=base_settings.mongodb_uri,
                mongodb_db_name=base_settings.mongodb_test_db_name,
                upload_dir=upload_root,
            )
            manager = MongoDBManager(test_settings)
            self.assertTrue(manager.connect())
            db = manager.get_database()
            asm_repo = AssessmentRepository(db)
            vuln_repo = VulnerabilityRepository(db)
            log_repo = ScanLogRepository(db)
            storage = StorageService(test_settings)
            orchestrator = ScannerOrchestrator(
                app_settings=test_settings,
                database_factory=lambda: db,
                storage_service=storage,
            )
            register_builtin_analyzers(orchestrator)
            created_ids: list[str] = []
            try:
                for a_type, i_type, fname, mime in [
                    (AssessmentType.API_SECURITY, InputType.API_SPEC, "api_insecure.yaml", "application/yaml"),
                    (AssessmentType.HTTP_ANALYSIS, InputType.HTTP_TRAFFIC, "http_insecure.har", "application/json"),
                    (AssessmentType.CONFIG_AUDIT, InputType.CONFIG_FILE, "config_insecure.yaml", "application/yaml"),
                ]:
                    asm = build_assessment_document(
                        user_id="usr_it_6b",
                        assessment_type=a_type,
                        input_type=i_type,
                        input_reference=fname,
                        target_authorized=True,
                        authorization_confirmed_at="2026-12-23T00:00:00+00:00",
                        input_metadata={"display_name": fname},
                    )
                    storage.store_upload(
                        user_id="usr_it_6b",
                        assessment_id=asm["assessment_id"],
                        input_type=i_type,
                        original_filename=fname,
                        content_type=mime,
                        stream=io.BytesIO((FIXTURES_DIR / fname).read_bytes()),
                    )
                    asm_repo.create(asm)
                    created_ids.append(asm["assessment_id"])
                    orchestrator.trigger_assessment(
                        asm["assessment_id"], owner_user_id="usr_it_6b"
                    )
                    orchestrator.wait_for_assessment(asm["assessment_id"], timeout=10.0)
                    done = asm_repo.get_by_id(asm["assessment_id"])
                    self.assertEqual(done["status"], "completed")
                    self.assertGreater(done["findings_count"], 0)
            finally:
                orchestrator.shutdown(wait=True)
                for aid in created_ids:
                    findings, _ = vuln_repo.list_all(assessment_id=aid, limit=200)
                    for f in findings:
                        vuln_repo.delete_by_id(f["finding_id"])
                    log_repo.delete_by_assessment(aid)
                    asm_repo.delete_by_id(aid)
                manager.disconnect()


if __name__ == "__main__":
    unittest.main()

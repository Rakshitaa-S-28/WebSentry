"""Tests for Phase 6 Stage 6C: OSV-Scanner Integration (SCA).

Clearly separated into three suites:
1. ``OSVScannerUnitTests``               -> 100% offline, mocked CLI results.
2. ``OSVScannerRealCLISmokeTests``       -> real OSV-Scanner v2.8.1 CLI smoke test
                                            (opt-in / skipped offline).
3. ``LiveStage6CMongoDBIntegrationTests``-> live ``websentry_test`` DB only
                                            (never touches production ``websentry``).
"""

from __future__ import annotations

import io
import os
from pathlib import Path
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

FIXTURES_DIR = TESTS_DIR / "fixtures" / "phase6c"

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
from app.scanners.osv_scanner import (  # noqa: E402
    OSVScanner,
    SUPPORTED_DEPENDENCY_FILES,
    resolve_osv_executable,
)
from app.services.auth_service import AuthService  # noqa: E402
from app.services.finding_normalizer import normalize_and_deduplicate_findings  # noqa: E402
from app.services.scanner_orchestrator import (  # noqa: E402
    ScannerOrchestrator,
    default_orchestrator,
    get_scanner_orchestrator,
    register_builtin_analyzers,
)
from app.services.storage_service import StorageService  # noqa: E402
from app.utils.subprocess_runner import (  # noqa: E402
    SubprocessCancelledError,
    SubprocessResult,
    SubprocessTimeoutError,
)
from test_repositories_and_apis import _FakeCollection, _FakeDatabase  # noqa: E402

_ALICE = {"user_id": "usr_alice_6c", "email": "alice6c@example.com", "is_active": True}
_BOB = {"user_id": "usr_bob_6c", "email": "bob6c@example.com", "is_active": True}
_RUN_LIVE_CLI = os.getenv("RUN_LIVE_OSV_CLI", "").strip().lower() in {"1", "true", "yes"}


def _make_scan_input(path: Path, display_name: str, *, cancel_check=None) -> ScannerInput:
    return ScannerInput(
        assessment_id="asm_osv_unit",
        assessment_type=AssessmentType.SCA,
        input_type=InputType.DEPENDENCY_FILE,
        input_reference=str(path),
        timeout_seconds=30,
        options={
            "primary_path": str(path),
            "display_name": display_name,
            "cancel_check": cancel_check,
        },
    )


class OSVScannerUnitTests(unittest.TestCase):
    """Offline deterministic unit & mock-orchestrator tests for OSVScanner."""

    def test_registration_and_executable_detection(self) -> None:
        statuses = {
            item["assessment_type"]: item
            for item in default_orchestrator.list_scanner_statuses()
        }
        self.assertIn("sca", statuses)
        self.assertEqual(statuses["sca"]["source"], ScannerSource.OSV_SCANNER.value)
        scanner = OSVScanner()
        self.assertEqual(scanner.assessment_type, AssessmentType.SCA)
        self.assertEqual(scanner.supported_input_types, frozenset({InputType.DEPENDENCY_FILE}))
        self.assertEqual(scanner.is_available(), resolve_osv_executable() is not None)
        if scanner.is_available():
            ver = scanner.get_version()
            self.assertIsNotNone(ver)
            self.assertIn("osv-scanner", ver.lower())

    def test_command_safety_staging_cleanup_and_normalization(self) -> None:
        sample_json = (FIXTURES_DIR / "osv_sample_vulns.json").read_text(encoding="utf-8")
        captured: dict[str, object] = {}

        def fake_run(cmd, **_kwargs):
            captured["cmd"] = list(cmd)
            staged_path = Path(cmd[cmd.index("--lockfile") + 1])
            captured["staged_path"] = staged_path
            captured["staged_name"] = staged_path.name
            captured["staged_exists_during_run"] = staged_path.is_file()
            captured["siblings_during_run"] = [p.name for p in staged_path.parent.iterdir()]
            return SubprocessResult(returncode=1, stdout=sample_json, stderr="", duration_ms=120)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # Upload stored under UUID name, plus an unrelated sibling file that must NOT be copied.
            uuid_file = tmp_dir / "a987654321.txt"
            uuid_file.write_text("requests==2.19.1\n", encoding="utf-8")
            sibling = tmp_dir / "unrelated_secret.py"
            sibling.write_text("SECRET='do-not-send'\n", encoding="utf-8")

            scanner = OSVScanner()
            with (
                patch.object(scanner, "executable_path", return_value="osv-scanner"),
                patch("app.scanners.osv_scanner.run_safe_subprocess", side_effect=fake_run),
            ):
                result = scanner.execute(_make_scan_input(uuid_file, "requirements.txt"))

            cmd = captured["cmd"]
            self.assertEqual(cmd[1:3], ["scan", "source"])
            self.assertIn("--lockfile", cmd)
            self.assertIn("--format", cmd)
            self.assertIn("json", cmd)
            self.assertIn("--no-resolve", cmd)
            self.assertNotIn("fix", cmd)
            self.assertNotIn("--call-analysis", cmd)
            self.assertNotIn("-r", cmd)
            self.assertNotIn("--offline", cmd)

            # Staged file used canonical display_name, no sibling copied, cleaned up after exit.
            self.assertTrue(captured["staged_exists_during_run"])
            self.assertEqual(captured["staged_name"], "requirements.txt")
            self.assertEqual(captured["siblings_during_run"], ["requirements.txt"])
            self.assertFalse(captured["staged_path"].exists())
            self.assertFalse(captured["staged_path"].parent.exists())

            # Original UUID file untouched.
            self.assertEqual(uuid_file.read_text(encoding="utf-8"), "requests==2.19.1\n")

            # Findings extracted, redaction applied, CVSS mapped conservatively.
            self.assertEqual(len(result.findings), 3)
            by_title = {f.title: f for f in result.findings}

            f_high = by_title["CVE-2018-18074 in requests@2.19.1"]
            self.assertEqual(f_high.severity, Severity.HIGH)
            self.assertEqual(f_high.source, ScannerSource.OSV_SCANNER)
            self.assertIn("2.20.0", f_high.remediation)
            self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2018-18074", f_high.evidence)
            self.assertNotIn("secretTokenValue999", f_high.description)
            self.assertNotIn(str(tmp_dir), f_high.affected_component)
            self.assertNotIn("C:\\Temp\\staged", f_high.affected_component)

            f_crit = by_title["CVE-2018-99999 in requests@2.19.1"]
            self.assertEqual(f_crit.severity, Severity.CRITICAL)
            self.assertIn("No fixed version was listed", f_crit.remediation)

            f_unknown = by_title["OSV-UNKNOWN-SEV-1 in requests@2.19.1"]
            self.assertEqual(f_unknown.severity, Severity.INFORMATIONAL)
            self.assertIn("Unknown", f_unknown.evidence)

            # Deduplication check via shared normalizer.
            docs, dropped = normalize_and_deduplicate_findings(
                assessment_id="asm_osv_unit",
                findings=[f_high, f_high],
                owner_user_id="usr_alice",
            )
            self.assertEqual(len(docs), 1)
            self.assertEqual(dropped, 1)

    def test_clean_exit_zero_and_errors_cleanup_temp_dir(self) -> None:
        clean_json = (FIXTURES_DIR / "osv_sample_clean.json").read_text(encoding="utf-8")
        seen_paths: list[Path] = []

        def fake_clean(cmd, **_kwargs):
            p = Path(cmd[cmd.index("--lockfile") + 1])
            seen_paths.append(p)
            return SubprocessResult(returncode=0, stdout=clean_json, stderr="", duration_ms=50)

        def fake_net_fail(cmd, **_kwargs):
            p = Path(cmd[cmd.index("--lockfile") + 1])
            seen_paths.append(p)
            return SubprocessResult(
                returncode=127,
                stdout="",
                stderr="Post https://api.osv.dev/v1/querybatch: dial tcp: no such host",
                duration_ms=40,
            )

        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "uuid.txt"
            req.write_text("fastapi==0.143.2\n", encoding="utf-8")
            scanner = OSVScanner()

            with (
                patch.object(scanner, "executable_path", return_value="osv-scanner"),
                patch("app.scanners.osv_scanner.run_safe_subprocess", side_effect=fake_clean),
            ):
                res = scanner.execute(_make_scan_input(req, "requirements.txt"))
                self.assertEqual(res.findings, [])

            with (
                patch.object(scanner, "executable_path", return_value="osv-scanner"),
                patch("app.scanners.osv_scanner.run_safe_subprocess", side_effect=fake_net_fail),
            ):
                with self.assertRaisesRegex(RuntimeError, "external OSV vulnerability service"):
                    scanner.execute(_make_scan_input(req, "requirements.txt"))

            for staged in seen_paths:
                self.assertFalse(staged.exists())

            # Timeout and cancellation propagate cleanly.
            with (
                patch.object(scanner, "executable_path", return_value="osv-scanner"),
                patch(
                    "app.scanners.osv_scanner.run_safe_subprocess",
                    side_effect=SubprocessTimeoutError("Scanner exceeded timeout limit (30 seconds)."),
                ),
            ):
                with self.assertRaises(SubprocessTimeoutError):
                    scanner.execute(_make_scan_input(req, "requirements.txt"))

            with (
                patch.object(scanner, "executable_path", return_value="osv-scanner"),
                patch(
                    "app.scanners.osv_scanner.run_safe_subprocess",
                    side_effect=SubprocessCancelledError("Cancelled"),
                ),
            ):
                with self.assertRaises(SubprocessCancelledError):
                    scanner.execute(_make_scan_input(req, "requirements.txt"))

    def test_unsupported_empty_malformed_and_oversized_inputs(self) -> None:
        scanner = OSVScanner()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            empty_file = tmp_dir / "empty.txt"
            empty_file.write_text("", encoding="utf-8")
            bad_ext = tmp_dir / "app.py"
            bad_ext.write_text("print('hi')\n", encoding="utf-8")
            pkg_json = tmp_dir / "package.json"
            pkg_json.write_text('{"name":"demo"}', encoding="utf-8")
            big_file = tmp_dir / "big.txt"
            big_file.write_bytes(b"a" * (5 * 1024 * 1024 + 10))
            good_req = tmp_dir / "ok.txt"
            good_req.write_text("requests==2.19.1\n", encoding="utf-8")

            with patch.object(scanner, "executable_path", return_value="osv-scanner"):
                with self.assertRaises(ValueError):
                    scanner.execute(_make_scan_input(empty_file, "requirements.txt"))
                with self.assertRaises(ValueError):
                    scanner.execute(_make_scan_input(bad_ext, "app.py"))
                with self.assertRaises(ValueError):
                    scanner.execute(_make_scan_input(pkg_json, "package.json"))
                with self.assertRaises(ValueError):
                    scanner.execute(_make_scan_input(big_file, "requirements.txt"))

                with patch(
                    "app.scanners.osv_scanner.run_safe_subprocess",
                    return_value=SubprocessResult(
                        returncode=0, stdout="{bad json", stderr="", duration_ms=10
                    ),
                ):
                    with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                        scanner.execute(_make_scan_input(good_req, "requirements.txt"))

        self.assertIn("yarn.lock", SUPPORTED_DEPENDENCY_FILES)
        self.assertIn("pnpm-lock.yaml", SUPPORTED_DEPENDENCY_FILES)
        self.assertIn("uv.lock", SUPPORTED_DEPENDENCY_FILES)

    def test_orchestrator_run_and_owner_isolation(self) -> None:
        sample_json = (FIXTURES_DIR / "osv_sample_vulns.json").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            upload_root = Path(tmp) / "uploads"
            upload_root.mkdir(parents=True, exist_ok=True)
            settings = Settings(upload_dir=upload_root, url_dns_resolve_check=False)
            storage = StorageService(settings)
            db = _FakeDatabase()
            db._cols["users"] = _FakeCollection("email")
            asm_repo = AssessmentRepository(db)
            vuln_repo = VulnerabilityRepository(db)
            orchestrator = ScannerOrchestrator(
                app_settings=settings,
                database_factory=lambda: db,
                storage_service=storage,
            )
            scanner = OSVScanner(settings)
            orchestrator.register_scanner(scanner)

            asm = build_assessment_document(
                user_id=_ALICE["user_id"],
                assessment_type=AssessmentType.SCA,
                input_type=InputType.DEPENDENCY_FILE,
                input_reference="requirements.txt",
                target_authorized=True,
                authorization_confirmed_at="2026-12-25T00:00:00+00:00",
                input_metadata={"display_name": "requirements.txt"},
            )
            storage.store_upload(
                user_id=_ALICE["user_id"],
                assessment_id=asm["assessment_id"],
                input_type=InputType.DEPENDENCY_FILE,
                original_filename="requirements.txt",
                content_type="text/plain",
                stream=io.BytesIO(b"requests==2.19.1\n"),
            )
            asm_repo.create(asm)

            app.dependency_overrides[get_scanner_orchestrator] = lambda: orchestrator
            app.dependency_overrides[get_auth_service] = lambda: AuthService(UserRepository(db))
            app.dependency_overrides[get_current_user] = lambda: _BOB
            client = TestClient(app)
            try:
                self.assertEqual(
                    client.post(f"/api/assessments/{asm['assessment_id']}/run").status_code,
                    404,
                )
                app.dependency_overrides[get_current_user] = lambda: _ALICE
                with (
                    patch.object(scanner, "executable_path", return_value="osv-scanner"),
                    patch(
                        "app.scanners.osv_scanner.run_safe_subprocess",
                        return_value=SubprocessResult(
                            returncode=1, stdout=sample_json, stderr="", duration_ms=100
                        ),
                    ),
                ):
                    res = client.post(f"/api/assessments/{asm['assessment_id']}/run")
                    self.assertEqual(res.status_code, 202)
                    orchestrator.wait_for_assessment(asm["assessment_id"], timeout=5.0)

                done = asm_repo.get_by_id(asm["assessment_id"])
                self.assertEqual(done["status"], AssessmentStatus.COMPLETED.value)
                self.assertEqual(done["findings_count"], 3)
                findings, total = vuln_repo.list_all(assessment_id=asm["assessment_id"])
                self.assertEqual(total, 3)
                for f in findings:
                    self.assertTrue(f.get("fingerprint"))
            finally:
                orchestrator.shutdown(wait=True)
                app.dependency_overrides.clear()


@unittest.skipUnless(
    _RUN_LIVE_CLI and OSVScanner().is_available(),
    "Real OSV-Scanner CLI smoke test skipped (set RUN_LIVE_OSV_CLI=1 to execute).",
)
class OSVScannerRealCLISmokeTests(unittest.TestCase):
    """Controlled live CLI smoke test using synthetic ``requests==2.19.1`` fixture."""

    def test_real_osv_cli_detects_known_vulnerabilities(self) -> None:
        scanner = OSVScanner()
        req_fixture = FIXTURES_DIR / "requirements.txt"
        result = scanner.execute(_make_scan_input(req_fixture, "requirements.txt"))
        self.assertGreater(len(result.findings), 0)
        self.assertTrue(any("requests@2.19.1" in f.title for f in result.findings))
        self.assertTrue(
            all(f.source == ScannerSource.OSV_SCANNER for f in result.findings)
        )


@unittest.skipUnless(
    _RUN_LIVE_CLI and bool(os.getenv("MONGODB_URI", "").strip()) and OSVScanner().is_available(),
    "Live Stage 6C MongoDB test skipped (requires RUN_LIVE_OSV_CLI=1 and MONGODB_URI).",
)
class LiveStage6CMongoDBIntegrationTests(unittest.TestCase):
    """End-to-end real OSV-Scanner persistence against ``websentry_test`` only."""

    def test_live_osv_persists_deduped_findings_and_cleans_up(self) -> None:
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
            aid = None
            try:
                req_bytes = (FIXTURES_DIR / "requirements.txt").read_bytes()
                asm = build_assessment_document(
                    user_id="usr_it_6c",
                    assessment_type=AssessmentType.SCA,
                    input_type=InputType.DEPENDENCY_FILE,
                    input_reference="requirements.txt",
                    target_authorized=True,
                    authorization_confirmed_at="2026-12-25T00:00:00+00:00",
                    input_metadata={"display_name": "requirements.txt"},
                )
                aid = asm["assessment_id"]
                storage.store_upload(
                    user_id="usr_it_6c",
                    assessment_id=aid,
                    input_type=InputType.DEPENDENCY_FILE,
                    original_filename="requirements.txt",
                    content_type="text/plain",
                    stream=io.BytesIO(req_bytes),
                )
                asm_repo.create(asm)
                orchestrator.trigger_assessment(aid, owner_user_id="usr_it_6c")
                orchestrator.wait_for_assessment(aid, timeout=60.0)
                done = asm_repo.get_by_id(aid)
                self.assertEqual(done["status"], "completed")
                self.assertGreater(done["findings_count"], 0)
                findings, total = vuln_repo.list_all(assessment_id=aid, limit=100)
                self.assertEqual(total, done["findings_count"])
                self.assertTrue(all(f.get("user_id") == "usr_it_6c" for f in findings))
            finally:
                orchestrator.shutdown(wait=True)
                if aid:
                    findings, _ = vuln_repo.list_all(assessment_id=aid, limit=200)
                    for f in findings:
                        vuln_repo.delete_by_id(f["finding_id"])
                    log_repo.delete_by_assessment(aid)
                    asm_repo.delete_by_id(aid)
                manager.disconnect()


if __name__ == "__main__":
    unittest.main()

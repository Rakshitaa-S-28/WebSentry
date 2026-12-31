"""Tests for Phase 6 Stage 6D: Semgrep SAST Integration.

Separated cleanly into:
1. ``SemgrepScannerUnitTests``            -> offline mocked CLI results.
2. ``SemgrepRealCLISmokeTests``           -> real Semgrep CE 1.190.0 CLI smoke test
                                             (set ``RUN_LIVE_SEMGREP_CLI=1``).
3. ``LiveStage6DMongoDBIntegrationTests`` -> live ``websentry_test`` DB only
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

FIXTURES_DIR = TESTS_DIR / "fixtures" / "phase6d"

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
from app.scanners.semgrep_scanner import (  # noqa: E402
    DEFAULT_RULES_PATH,
    SUPPORTED_SOURCE_EXTENSIONS,
    SemgrepScanner,
    resolve_semgrep_executable,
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

_ALICE = {"user_id": "usr_alice_6d", "email": "alice6d@example.com", "is_active": True}
_BOB = {"user_id": "usr_bob_6d", "email": "bob6d@example.com", "is_active": True}
_RUN_LIVE = os.getenv("RUN_LIVE_SEMGREP_CLI", "").strip().lower() in {"1", "true", "yes"}


def _make_input(
    path: Path,
    display_name: str,
    *,
    is_archive: bool = False,
    cancel_check=None,
) -> ScannerInput:
    opts = {
        "display_name": display_name,
        "is_archive": is_archive,
        "cancel_check": cancel_check,
    }
    if is_archive:
        opts["extracted_dir"] = str(path)
    else:
        opts["primary_path"] = str(path)
    return ScannerInput(
        assessment_id="asm_sg_unit",
        assessment_type=AssessmentType.SAST,
        input_type=InputType.SOURCE_CODE,
        input_reference=str(path),
        timeout_seconds=60,
        options=opts,
    )


class SemgrepScannerUnitTests(unittest.TestCase):
    """Offline deterministic tests for SemgrepScanner and orchestration safety."""

    def test_registration_and_rules_file_present(self) -> None:
        statuses = {
            s["assessment_type"]: s for s in default_orchestrator.list_scanner_statuses()
        }
        self.assertIn("sast", statuses)
        self.assertEqual(statuses["sast"]["source"], ScannerSource.SEMGREP.value)
        self.assertTrue(DEFAULT_RULES_PATH.is_file())
        scanner = SemgrepScanner()
        self.assertEqual(scanner.assessment_type, AssessmentType.SAST)
        self.assertEqual(scanner.supported_input_types, frozenset({InputType.SOURCE_CODE}))
        self.assertIn(".py", SUPPORTED_SOURCE_EXTENSIONS)
        self.assertIn(".js", SUPPORTED_SOURCE_EXTENSIONS)
        self.assertNotIn(".css", SUPPORTED_SOURCE_EXTENSIONS)
        self.assertEqual(scanner.is_available(), resolve_semgrep_executable() is not None)

    def test_command_safety_staging_no_raw_excerpt_and_severity_mapping(self) -> None:
        sample_json = (FIXTURES_DIR / "semgrep_sample_vulns.json").read_text(encoding="utf-8")
        captured: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = list(cmd)
            captured["extra_env"] = kwargs.get("extra_env")
            target = Path(cmd[-1])
            captured["target"] = target
            captured["siblings"] = [p.name for p in target.parent.iterdir()]
            return SubprocessResult(returncode=1, stdout=sample_json, stderr="", duration_ms=140)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            uuid_src = tmp_dir / "deadbeef.py"
            original_code = "subprocess.run(x, shell=True)\n"
            uuid_src.write_text(original_code, encoding="utf-8")
            sibling = tmp_dir / "other_user_secret.py"
            sibling.write_text("SECRET='must-not-scan'\n", encoding="utf-8")

            scanner = SemgrepScanner()
            with (
                patch.object(scanner, "executable_path", return_value="semgrep"),
                patch("app.scanners.semgrep_scanner.run_safe_subprocess", side_effect=fake_run),
            ):
                res = scanner.execute(_make_input(uuid_src, "app.py"))

            cmd = captured["cmd"]
            self.assertEqual(cmd[1], "scan")
            self.assertIn("--json", cmd)
            self.assertIn("--metrics=off", cmd)
            self.assertIn("--disable-version-check", cmd)
            self.assertIn("--exclude-binary-files", cmd)
            self.assertNotIn("--autofix", cmd)
            self.assertNotIn("--allow-local-builds", cmd)
            self.assertNotIn("auto", cmd)
            self.assertEqual(captured["extra_env"].get("SEMGREP_SEND_METRICS"), "off")
            self.assertEqual(captured["extra_env"].get("PYTHONUTF8"), "1")
            self.assertEqual(captured["siblings"], ["app.py"])
            self.assertFalse(captured["target"].exists())
            self.assertEqual(uuid_src.read_text(encoding="utf-8"), original_code)

            self.assertEqual(len(res.findings), 4)
            by_rule = {}
            for f in res.findings:
                for line in f.evidence.splitlines():
                    if line.startswith("Rule ID: "):
                        by_rule[line[len("Rule ID: "):].strip()] = f
                        break

            f_crit = by_rule["websentry.python.command-injection.subprocess-shell-true"]
            self.assertEqual(f_crit.title.split(" in ")[0], "Subprocess Shell True")
            self.assertEqual(f_crit.severity, Severity.CRITICAL)
            self.assertEqual(f_crit.source, ScannerSource.SEMGREP)
            self.assertIn("CWE-78", f_crit.evidence)
            self.assertIn("A03:2021", f_crit.evidence)
            self.assertIn("Confidence: HIGH", f_crit.evidence)
            self.assertIn("Semgrep 1.190.0", f_crit.evidence)
            self.assertIn("shell=False", f_crit.remediation)
            # Raw source-code excerpt containing secret MUST NOT be persisted.
            self.assertNotIn("RAWSECRETEXCERPT999999999999", f_crit.evidence)
            self.assertNotIn(str(tmp_dir), f_crit.affected_component)

            self.assertEqual(by_rule["websentry.python.crypto.weak-hash"].severity, Severity.MEDIUM)
            self.assertEqual(by_rule["websentry.python.info-rule"].severity, Severity.LOW)
            f_unk = by_rule["websentry.python.unknown-sev"]
            self.assertEqual(f_unk.severity, Severity.INFORMATIONAL)
            self.assertIn("Unknown", f_unk.evidence)

            # Verify local Windows path prefix is stripped from both title and Rule ID evidence
            from app.scanners.semgrep_scanner import _parse_semgrep_json
            win_json = (
                '{"version":"1.190.0","results":[{"check_id":'
                '"E.WebSentry.backend.app.scanners.rules.websentry_security.python-sql-injection",'
                '"path":"app.py","start":{"line":4,"col":1},"end":{"line":4,"col":20},'
                '"extra":{"message":"SQL injection risk detected.","severity":"ERROR","metadata":{}}}],"errors":[]}'
            )
            cleaned_findings, _ = _parse_semgrep_json(win_json, Path("."), "app.py", "1.190.0")
            self.assertEqual(cleaned_findings[0].title, "Python SQL Injection in app.py:4:1")
            self.assertIn("Rule ID: websentry_security.python-sql-injection", cleaned_findings[0].evidence)
            self.assertNotIn("E.WebSentry", cleaned_findings[0].title)
            self.assertNotIn("E.WebSentry", cleaned_findings[0].evidence)

            docs, dropped = normalize_and_deduplicate_findings(
                assessment_id="asm_sg_unit",
                findings=[f_crit, f_crit],
                owner_user_id="usr_alice",
            )
            self.assertEqual(len(docs), 1)
            self.assertEqual(dropped, 1)

    def test_archive_staging_skips_symlinks_and_unsupported_files(self) -> None:
        captured: dict[str, list[str]] = {}

        def fake_run(cmd, **_kwargs):
            stage_root = Path(cmd[-1])
            captured["files"] = sorted(
                p.relative_to(stage_root).as_posix()
                for p in stage_root.rglob("*")
                if p.is_file()
            )
            return SubprocessResult(
                returncode=0,
                stdout='{"version":"1.190.0","results":[],"errors":[]}',
                stderr="",
                duration_ms=20,
            )

        with tempfile.TemporaryDirectory() as tmp:
            extracted = Path(tmp) / "extracted"
            extracted.mkdir()
            (extracted / "main.py").write_text("x = 1\n", encoding="utf-8")
            (extracted / "index.js").write_text("const y = 2;\n", encoding="utf-8")
            (extracted / "styles.css").write_text("body {}\n", encoding="utf-8")
            (extracted / "notes.txt").write_text("ignore\n", encoding="utf-8")

            scanner = SemgrepScanner()
            with (
                patch.object(scanner, "executable_path", return_value="semgrep"),
                patch("app.scanners.semgrep_scanner.run_safe_subprocess", side_effect=fake_run),
            ):
                res = scanner.execute(_make_input(extracted, "project.zip", is_archive=True))
                self.assertEqual(res.findings, [])

        self.assertEqual(captured["files"], ["index.js", "main.py"])

    def test_unsupported_empty_malformed_auto_config_timeout_cancel(self) -> None:
        scanner = SemgrepScanner()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            empty_py = tmp_dir / "empty.py"
            empty_py.write_text("", encoding="utf-8")
            css_file = tmp_dir / "app.css"
            css_file.write_text("body { color: red; }\n", encoding="utf-8")
            ok_py = tmp_dir / "ok.py"
            ok_py.write_text("x = 1\n", encoding="utf-8")

            with patch.object(scanner, "executable_path", return_value="semgrep"):
                with self.assertRaises(ValueError):
                    scanner.execute(_make_input(empty_py, "empty.py"))
                with self.assertRaises(ValueError):
                    scanner.execute(_make_input(css_file, "app.css"))

                with patch(
                    "app.scanners.semgrep_scanner.run_safe_subprocess",
                    return_value=SubprocessResult(0, "{bad json", "", 10),
                ):
                    with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
                        scanner.execute(_make_input(ok_py, "ok.py"))

                with patch(
                    "app.scanners.semgrep_scanner.run_safe_subprocess",
                    return_value=SubprocessResult(2, "", "fatal error", 10),
                ):
                    with self.assertRaisesRegex(RuntimeError, "exit code 2"):
                        scanner.execute(_make_input(ok_py, "ok.py"))

                with patch(
                    "app.scanners.semgrep_scanner.run_safe_subprocess",
                    side_effect=SubprocessTimeoutError("timeout"),
                ):
                    with self.assertRaises(SubprocessTimeoutError):
                        scanner.execute(_make_input(ok_py, "ok.py"))

                with patch(
                    "app.scanners.semgrep_scanner.run_safe_subprocess",
                    side_effect=SubprocessCancelledError("cancelled"),
                ):
                    with self.assertRaises(SubprocessCancelledError):
                        scanner.execute(_make_input(ok_py, "ok.py"))

        auto_scanner = SemgrepScanner(Settings(semgrep_config="auto"))
        with patch.object(auto_scanner, "executable_path", return_value="semgrep"):
            with self.assertRaisesRegex(ValueError, "auto"):
                auto_scanner.execute(_make_input(FIXTURES_DIR / "clean_sample.py", "clean_sample.py"))

    def test_orchestrator_end_to_end_and_owner_isolation(self) -> None:
        sample_json = (FIXTURES_DIR / "semgrep_sample_vulns.json").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            upload_root = Path(tmp) / "uploads"
            upload_root.mkdir()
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
            scanner = SemgrepScanner(settings)
            orchestrator.register_scanner(scanner)

            asm = build_assessment_document(
                user_id=_ALICE["user_id"],
                assessment_type=AssessmentType.SAST,
                input_type=InputType.SOURCE_CODE,
                input_reference="vuln_sample.py",
                target_authorized=True,
                authorization_confirmed_at="2026-12-26T00:00:00+00:00",
                input_metadata={"display_name": "vuln_sample.py"},
            )
            storage.store_upload(
                user_id=_ALICE["user_id"],
                assessment_id=asm["assessment_id"],
                input_type=InputType.SOURCE_CODE,
                original_filename="vuln_sample.py",
                content_type="text/x-python",
                stream=io.BytesIO((FIXTURES_DIR / "vuln_sample.py").read_bytes()),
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
                    patch.object(scanner, "executable_path", return_value="semgrep"),
                    patch(
                        "app.scanners.semgrep_scanner.run_safe_subprocess",
                        return_value=SubprocessResult(1, sample_json, "", 80),
                    ),
                ):
                    res = client.post(f"/api/assessments/{asm['assessment_id']}/run")
                    self.assertEqual(res.status_code, 202)
                    orchestrator.wait_for_assessment(asm["assessment_id"], timeout=5.0)

                done = asm_repo.get_by_id(asm["assessment_id"])
                self.assertEqual(done["status"], AssessmentStatus.COMPLETED.value)
                self.assertEqual(done["findings_count"], 4)
                findings, total = vuln_repo.list_all(assessment_id=asm["assessment_id"])
                self.assertEqual(total, 4)
                self.assertTrue(all(f.get("fingerprint") for f in findings))
            finally:
                orchestrator.shutdown(wait=True)
                app.dependency_overrides.clear()


@unittest.skipUnless(
    _RUN_LIVE and SemgrepScanner().is_available(),
    "Real Semgrep CLI smoke test skipped (set RUN_LIVE_SEMGREP_CLI=1).",
)
class SemgrepRealCLISmokeTests(unittest.TestCase):
    """Real offline Semgrep CE 1.190.0 CLI tests against synthetic fixtures."""

    def test_real_semgrep_detects_python_and_js_and_clean_is_empty(self) -> None:
        scanner = SemgrepScanner()
        ver = scanner.get_version()
        self.assertIsNotNone(ver)

        vuln_py = scanner.execute(_make_input(FIXTURES_DIR / "vuln_sample.py", "vuln_sample.py"))
        self.assertGreaterEqual(len(vuln_py.findings), 3)
        joined = " ".join(f.title for f in vuln_py.findings)
        self.assertIn("subprocess-shell-true", joined)
        self.assertIn("sqli", joined)
        self.assertIn("weak-hash", joined)
        # Ensure raw dummy key never appears in persisted evidence.
        self.assertNotIn("TESTDUMMYFAKEKEY1234567890ABCDEFGH", str(vuln_py.findings))

        vuln_js = scanner.execute(_make_input(FIXTURES_DIR / "vuln_sample.js", "vuln_sample.js"))
        self.assertGreaterEqual(len(vuln_js.findings), 2)

        clean_py = scanner.execute(_make_input(FIXTURES_DIR / "clean_sample.py", "clean_sample.py"))
        self.assertEqual(clean_py.findings, [])


@unittest.skipUnless(
    _RUN_LIVE and bool(os.getenv("MONGODB_URI", "").strip()) and SemgrepScanner().is_available(),
    "Live Stage 6D MongoDB test skipped (requires RUN_LIVE_SEMGREP_CLI=1 and MONGODB_URI).",
)
class LiveStage6DMongoDBIntegrationTests(unittest.TestCase):
    """End-to-end real Semgrep persistence against ``websentry_test`` only."""

    def test_live_semgrep_persists_deduped_findings_and_cleans_up(self) -> None:
        base_settings = Settings()
        if base_settings.mongodb_test_db_name == base_settings.mongodb_db_name:
            raise RuntimeError("Refusing to run against primary database.")

        with tempfile.TemporaryDirectory() as tmp:
            upload_root = Path(tmp) / "uploads"
            upload_root.mkdir()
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
                asm = build_assessment_document(
                    user_id="usr_it_6d",
                    assessment_type=AssessmentType.SAST,
                    input_type=InputType.SOURCE_CODE,
                    input_reference="vuln_sample.py",
                    target_authorized=True,
                    authorization_confirmed_at="2026-12-26T00:00:00+00:00",
                    input_metadata={"display_name": "vuln_sample.py"},
                )
                aid = asm["assessment_id"]
                storage.store_upload(
                    user_id="usr_it_6d",
                    assessment_id=aid,
                    input_type=InputType.SOURCE_CODE,
                    original_filename="vuln_sample.py",
                    content_type="text/x-python",
                    stream=io.BytesIO((FIXTURES_DIR / "vuln_sample.py").read_bytes()),
                )
                asm_repo.create(asm)
                orchestrator.trigger_assessment(aid, owner_user_id="usr_it_6d")
                orchestrator.wait_for_assessment(aid, timeout=90.0)
                done = asm_repo.get_by_id(aid)
                self.assertEqual(done["status"], "completed")
                self.assertGreaterEqual(done["findings_count"], 3)
                findings, total = vuln_repo.list_all(assessment_id=aid, limit=100)
                self.assertEqual(total, done["findings_count"])
                self.assertTrue(all(f.get("user_id") == "usr_it_6d" for f in findings))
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

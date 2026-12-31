"""Unit and mock-API tests for Phase 6 Stage 6A orchestration & safety layers.

Runs completely offline using temporary directories and an in-memory fake DB.
Never executes real external security scanners or touches MongoDB.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from app.config.settings import Settings  # noqa: E402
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
from app.scanners.base import (  # noqa: E402
    BaseScanner,
    ScannerInput,
    ScannerResult,
)
from app.schemas.finding import FindingCreateSchema  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402
from app.services.finding_normalizer import (  # noqa: E402
    compute_finding_fingerprint,
    normalize_and_deduplicate_findings,
)
from app.services.scanner_orchestrator import (  # noqa: E402
    ScannerOrchestrator,
    TransientScannerError,
    get_scanner_orchestrator,
)
from app.services.storage_service import StorageService  # noqa: E402
from app.utils.secret_redaction import redact_secrets, truncate_safe  # noqa: E402
from app.utils.subprocess_runner import (  # noqa: E402
    SubprocessCancelledError,
    SubprocessOutputLimitError,
    SubprocessTimeoutError,
    build_sanitized_env,
    run_safe_subprocess,
)
from test_repositories_and_apis import _FakeCollection, _FakeDatabase  # noqa: E402

_ALICE = {"user_id": "usr_alice_6a", "email": "alice6a@example.com", "is_active": True}
_BOB = {"user_id": "usr_bob_6a", "email": "bob6a@example.com", "is_active": True}


class _ConfigurableStubScanner(BaseScanner):
    """Flexible stub scanner for exercising orchestrator execution paths."""

    def __init__(
        self,
        assessment_type: AssessmentType,
        source: ScannerSource,
        input_type: InputType,
        *,
        available: bool = True,
        execute_fn=None,
    ) -> None:
        self._assessment_type = assessment_type
        self._source = source
        self._input_type = input_type
        self._available = available
        self._execute_fn = execute_fn
        self.calls = 0

    @property
    def module_name(self) -> str:
        return f"Stub {self._source.value}"

    @property
    def source(self) -> ScannerSource:
        return self._source

    @property
    def assessment_type(self) -> AssessmentType:
        return self._assessment_type

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({self._input_type})

    def is_available(self) -> bool:
        return self._available

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        self.calls += 1
        if self._execute_fn is not None:
            return self._execute_fn(scan_input, self.calls)
        finding = FindingCreateSchema(
            title="Insecure Header",
            severity=Severity.MEDIUM,
            category="HTTP Security",
            description="Test finding with Authorization: Bearer supersecretvalue12345678",
            source=self._source,
            affected_component="/api/demo",
            evidence="Cookie: session=abcdef1234567890",
            remediation="Set secure headers.",
        )
        # Emit identical duplicate to verify normalizer deduplication.
        return ScannerResult(
            source=self._source,
            findings=[finding, finding],
            logs=["Completed with api_key=sk-1234567890abcdefghijklmnop"],
        )


class SecretRedactionAndSubprocessTests(unittest.TestCase):
    """Verify redaction, env isolation, timeout kill, output caps, and cancel."""

    def test_redact_secrets_masks_all_common_credentials(self) -> None:
        sample = (
            "mongodb+srv://alice:myPass123@cluster.example.net/websentry "
            "Authorization: Bearer abcdef1234567890xyz "
            "Cookie: sid=secretcookie123\n"
            "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signature12345678 "
            "AWS=AKIAIOSFODNN7EXAMPLE "
            "key=sk-1234567890abcdefghijklmnop "
            "password=hunter2password"
        )
        cleaned = redact_secrets(sample)
        for leak in (
            "alice:myPass123",
            "abcdef1234567890xyz",
            "secretcookie123",
            "eyJhbGciOiJIUzI1NiJ9",
            "AKIAIOSFODNN7EXAMPLE",
            "sk-1234567890abcdefghijklmnop",
            "hunter2password",
        ):
            self.assertNotIn(leak, cleaned)
        self.assertEqual(len(truncate_safe("x" * 100, 20)), 20)

    def test_build_sanitized_env_strips_app_secrets(self) -> None:
        with patch.dict(
            os.environ,
            {
                "MONGODB_URI": "mongodb+srv://secret",
                "JWT_SECRET_KEY": "super-secret-jwt",
                "MY_PASSWORD": "hidden",
            },
        ):
            env = build_sanitized_env({"JWT_SECRET_EXTRA": "nope", "SAFE_FLAG": "1"})
        self.assertNotIn("MONGODB_URI", env)
        self.assertNotIn("JWT_SECRET_KEY", env)
        self.assertNotIn("MY_PASSWORD", env)
        self.assertNotIn("JWT_SECRET_EXTRA", env)
        self.assertEqual(env.get("SAFE_FLAG"), "1")

    def test_subprocess_runner_success_timeout_output_cap_and_cancel(self) -> None:
        ok = run_safe_subprocess(
            [sys.executable, "-c", "print('hello-safe')"],
            timeout_seconds=5.0,
        )
        self.assertEqual(ok.returncode, 0)
        self.assertIn("hello-safe", ok.stdout)

        with self.assertRaises(SubprocessTimeoutError):
            run_safe_subprocess(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                timeout_seconds=0.6,
                poll_interval=0.1,
            )

        with self.assertRaises(SubprocessOutputLimitError):
            run_safe_subprocess(
                [sys.executable, "-c", "print('A' * 200000)"],
                timeout_seconds=5.0,
                max_output_bytes=4096,
                poll_interval=0.05,
            )

        cancel_flag = threading.Event()

        def trigger_later() -> None:
            time.sleep(0.25)
            cancel_flag.set()

        threading.Thread(target=trigger_later, daemon=True).start()
        with self.assertRaises(SubprocessCancelledError):
            run_safe_subprocess(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                timeout_seconds=5.0,
                cancel_check=cancel_flag.is_set,
                poll_interval=0.05,
            )


class NormalizerTests(unittest.TestCase):
    """Verify redaction, deterministic fingerprints, and deduplication."""

    def test_normalizer_deduplicates_and_redacts(self) -> None:
        f1 = FindingCreateSchema(
            title="Weak Secret",
            severity=Severity.HIGH,
            category="Secrets",
            description="Found api_key=sk-1234567890abcdefghijklmnop in config",
            source=ScannerSource.CONFIG_ANALYZER,
            affected_component="app.yaml",
            evidence="secret=mySuperSecret123",
            remediation="Use env vars.",
        )
        docs, dropped = normalize_and_deduplicate_findings(
            assessment_id="asm_norm1",
            findings=[f1, f1],
            owner_user_id="usr_1",
        )
        self.assertEqual(len(docs), 1)
        self.assertEqual(dropped, 1)
        self.assertNotIn("sk-1234567890", docs[0]["description"])
        self.assertNotIn("mySuperSecret123", docs[0]["evidence"])
        self.assertEqual(
            len(
                compute_finding_fingerprint(
                    assessment_id="asm_norm1",
                    source="Configuration Audit",
                    title="Weak Secret",
                    affected_component="app.yaml",
                )
            ),
            64,
        )


class OrchestratorAndApiTests(unittest.TestCase):
    """Verify /run, /scanners/status, atomic claim, retries, cancel, and IDOR."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.upload_root = Path(self._tmp.name) / "uploads"
        self.upload_root.mkdir(parents=True, exist_ok=True)
        self.settings = Settings(
            upload_dir=self.upload_root,
            url_dns_resolve_check=False,
            max_concurrent_scans=2,
        )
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
            max_retries=1,
            retry_backoff_seconds=0.0,
        )
        self.current_user = _ALICE
        app.dependency_overrides[get_scanner_orchestrator] = lambda: self.orchestrator
        app.dependency_overrides[get_auth_service] = lambda: AuthService(
            UserRepository(self.db)
        )
        app.dependency_overrides[get_current_user] = lambda: self.current_user
        self.client = TestClient(app)

    def tearDown(self) -> None:
        self.orchestrator.shutdown(wait=True)
        app.dependency_overrides.clear()
        self._tmp.cleanup()

    def _seed_file_assessment(
        self,
        owner_id: str,
        assessment_type: AssessmentType,
        input_type: InputType,
        *,
        authorized: bool = True,
    ) -> dict:
        asm = build_assessment_document(
            user_id=owner_id,
            assessment_type=assessment_type,
            input_type=input_type,
            input_reference="openapi.yaml",
            target_authorized=authorized,
            authorization_confirmed_at="2026-12-22T00:00:00+00:00" if authorized else None,
            input_metadata={"display_name": "openapi.yaml"},
        )
        self.storage.store_upload(
            user_id=owner_id,
            assessment_id=asm["assessment_id"],
            input_type=input_type,
            original_filename="openapi.yaml",
            content_type="application/yaml",
            stream=io.BytesIO(b"openapi: 3.0.3\ninfo:\n  title: T\n  version: '1'\npaths: {}\n"),
        )
        return self.asm_repo.create(asm)

    def test_scanners_status_reports_all_six_honestly(self) -> None:
        self.orchestrator.register_scanner(
            _ConfigurableStubScanner(
                AssessmentType.API_SECURITY,
                ScannerSource.API_ANALYZER,
                InputType.API_SPEC,
                available=True,
            )
        )
        res = self.client.get("/api/scanners/status")
        self.assertEqual(res.status_code, 200)
        items = res.json()["items"]
        self.assertEqual(len(items), 6)
        by_type = {item["assessment_type"]: item for item in items}
        self.assertTrue(by_type["api_security"]["available"])
        self.assertFalse(by_type["dast"]["available"])
        self.assertFalse(by_type["sast"]["available"])

    def test_run_assessment_completes_deduplicates_and_blocks_double_run(self) -> None:
        stub = _ConfigurableStubScanner(
            AssessmentType.API_SECURITY,
            ScannerSource.API_ANALYZER,
            InputType.API_SPEC,
        )
        self.orchestrator.register_scanner(stub)
        asm = self._seed_file_assessment(
            _ALICE["user_id"], AssessmentType.API_SECURITY, InputType.API_SPEC
        )

        # Bob cannot trigger Alice's assessment (404 IDOR defense).
        self.current_user = _BOB
        self.assertEqual(
            self.client.post(f"/api/assessments/{asm['assessment_id']}/run").status_code,
            404,
        )

        # Alice triggers assessment -> 202 Accepted.
        self.current_user = _ALICE
        run_res = self.client.post(f"/api/assessments/{asm['assessment_id']}/run")
        self.assertEqual(run_res.status_code, 202)
        self.assertEqual(run_res.json()["status"], "running")

        # Duplicate /run returns 409 Conflict immediately.
        dup_res = self.client.post(f"/api/assessments/{asm['assessment_id']}/run")
        self.assertEqual(dup_res.status_code, 409)

        self.orchestrator.wait_for_assessment(asm["assessment_id"], timeout=5.0)
        updated = self.asm_repo.get_by_id(asm["assessment_id"])
        self.assertEqual(updated["status"], AssessmentStatus.COMPLETED.value)
        self.assertEqual(updated["findings_count"], 1)  # duplicate dropped!
        self.assertEqual(updated["progress_stage"], "completed")
        self.assertEqual(updated["progress_percent"], 100)
        self.assertIsNotNone(updated["duration_ms"])

        findings, total = self.vuln_repo.list_all(assessment_id=asm["assessment_id"])
        self.assertEqual(total, 1)
        self.assertNotIn("supersecretvalue12345678", findings[0]["description"])
        self.assertNotIn("abcdef1234567890", findings[0]["evidence"])

        logs, _ = self.log_repo.list_for_assessment(asm["assessment_id"])
        events = [entry["event"] for entry in logs]
        self.assertIn("scan_claimed", events)
        self.assertIn("scan_preflight_passed", events)
        self.assertIn("scanner_started", events)
        self.assertIn("scan_completed", events)
        self.assertNotIn("sk-1234567890", " ".join(e["message"] for e in logs))

    def test_unavailable_unauthorized_retry_and_failure_redaction(self) -> None:
        # Unregistered scanner -> 503
        dast_asm = self.asm_repo.create(
            build_assessment_document(
                user_id=_ALICE["user_id"],
                assessment_type=AssessmentType.DAST,
                input_type=InputType.WEBSITE_URL,
                input_reference="https://example.com",
                target_authorized=True,
                authorization_confirmed_at="2026-12-22T00:00:00+00:00",
            )
        )
        self.assertEqual(
            self.client.post(f"/api/assessments/{dast_asm['assessment_id']}/run").status_code,
            503,
        )

        # Unauthorized assessment -> 400
        unauth_asm = self._seed_file_assessment(
            _ALICE["user_id"],
            AssessmentType.API_SECURITY,
            InputType.API_SPEC,
            authorized=False,
        )
        self.assertEqual(
            self.client.post(f"/api/assessments/{unauth_asm['assessment_id']}/run").status_code,
            400,
        )

        # Transient error retries once and succeeds.
        def flaky_exec(_scan_input, call_no: int) -> ScannerResult:
            if call_no == 1:
                raise TransientScannerError("temporary daemon hiccup")
            return ScannerResult(source=ScannerSource.API_ANALYZER, findings=[])

        flaky = _ConfigurableStubScanner(
            AssessmentType.API_SECURITY,
            ScannerSource.API_ANALYZER,
            InputType.API_SPEC,
            execute_fn=flaky_exec,
        )
        self.orchestrator.register_scanner(flaky)
        asm_retry = self._seed_file_assessment(
            _ALICE["user_id"], AssessmentType.API_SECURITY, InputType.API_SPEC
        )
        self.assertEqual(
            self.client.post(f"/api/assessments/{asm_retry['assessment_id']}/run").status_code,
            202,
        )
        self.orchestrator.wait_for_assessment(asm_retry["assessment_id"], timeout=5.0)
        self.assertEqual(flaky.calls, 2)
        self.assertEqual(
            self.asm_repo.get_by_id(asm_retry["assessment_id"])["status"],
            AssessmentStatus.COMPLETED.value,
        )

        # Deterministic failure redacts secrets and does NOT retry.
        def failing_exec(_scan_input, _call_no: int) -> ScannerResult:
            raise RuntimeError("crash with password=TopSecretValue99")

        bad = _ConfigurableStubScanner(
            AssessmentType.API_SECURITY,
            ScannerSource.API_ANALYZER,
            InputType.API_SPEC,
            execute_fn=failing_exec,
        )
        self.orchestrator.register_scanner(bad)
        asm_fail = self._seed_file_assessment(
            _ALICE["user_id"], AssessmentType.API_SECURITY, InputType.API_SPEC
        )
        self.assertEqual(
            self.client.post(f"/api/assessments/{asm_fail['assessment_id']}/run").status_code,
            202,
        )
        self.orchestrator.wait_for_assessment(asm_fail["assessment_id"], timeout=5.0)
        self.assertEqual(bad.calls, 1)
        failed_doc = self.asm_repo.get_by_id(asm_fail["assessment_id"])
        self.assertEqual(failed_doc["status"], AssessmentStatus.FAILED.value)
        self.assertNotIn("TopSecretValue99", failed_doc["error_details"])

    def test_mid_scan_cancellation_discards_findings(self) -> None:
        started = threading.Event()
        release = threading.Event()

        def slow_exec(_scan_input, _call_no: int) -> ScannerResult:
            started.set()
            release.wait(timeout=3.0)
            return ScannerResult(
                source=ScannerSource.API_ANALYZER,
                findings=[
                    FindingCreateSchema(
                        title="Should Be Discarded",
                        severity=Severity.LOW,
                        category="Test",
                        description="Must not persist after cancellation.",
                        source=ScannerSource.API_ANALYZER,
                        affected_component="/demo",
                    )
                ],
            )

        self.orchestrator.register_scanner(
            _ConfigurableStubScanner(
                AssessmentType.API_SECURITY,
                ScannerSource.API_ANALYZER,
                InputType.API_SPEC,
                execute_fn=slow_exec,
            )
        )
        asm = self._seed_file_assessment(
            _ALICE["user_id"], AssessmentType.API_SECURITY, InputType.API_SPEC
        )
        self.assertEqual(
            self.client.post(f"/api/assessments/{asm['assessment_id']}/run").status_code,
            202,
        )
        self.assertTrue(started.wait(timeout=2.0))
        self.asm_repo.update_status(
            asm["assessment_id"], {"status": AssessmentStatus.CANCELLED.value}
        )
        release.set()
        self.orchestrator.wait_for_assessment(asm["assessment_id"], timeout=5.0)
        self.assertEqual(
            self.asm_repo.get_by_id(asm["assessment_id"])["status"],
            AssessmentStatus.CANCELLED.value,
        )
        _, total = self.vuln_repo.list_all(assessment_id=asm["assessment_id"])
        self.assertEqual(total, 0)


if __name__ == "__main__":
    unittest.main()

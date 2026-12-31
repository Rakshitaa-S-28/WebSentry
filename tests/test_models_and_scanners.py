"""Unit tests for domain document builders, enums, and scanner interface contract."""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

from pydantic import ValidationError

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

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
    InputType,
    ReportFormat,
    ScannerSource,
    Severity,
)
from app.models.status_transitions import (  # noqa: E402
    InvalidStatusTransitionError,
    validate_status_transition,
)
from app.scanners.base import (  # noqa: E402
    BaseScanner,
    ScannerInput,
    ScannerRegistry,
    ScannerResult,
)
from app.schemas.finding import FindingCreateSchema  # noqa: E402


class _StubScanner(BaseScanner):
    """Test-only stub proving all 6 modules can share one BaseScanner contract."""

    @property
    def module_name(self) -> str:
        return "Stub API Analyzer"

    @property
    def source(self) -> ScannerSource:
        return ScannerSource.API_ANALYZER

    @property
    def assessment_type(self) -> AssessmentType:
        return AssessmentType.API_SECURITY

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({InputType.API_SPEC})

    def is_available(self) -> bool:
        return False

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        finding = FindingCreateSchema(
            title="Missing authentication scheme",
            severity=Severity.HIGH,
            category="API Security",
            description="Illustrative schema test finding (not a real scan).",
            source=self.source,
            affected_component="/v1/example",
        )
        return ScannerResult(source=self.source, findings=[finding])


class DocumentAndScannerContractTests(unittest.TestCase):
    """Verify exact document fields, severities, transitions, and scanner ABC."""

    def test_required_assessment_and_vulnerability_fields(self) -> None:
        asm = build_assessment_document(
            user_id="usr_test1234",
            assessment_type=AssessmentType.DAST,
            input_type=InputType.WEBSITE_URL,
            input_reference="https://example.com",
        )
        expected_asm_keys = {
            "assessment_id",
            "user_id",
            "assessment_type",
            "input_type",
            "input_reference",
            "status",
            "created_at",
            "started_at",
            "completed_at",
            "findings_count",
            "error_details",
            "target_authorized",
            "authorization_confirmed_at",
            "input_metadata",
            "progress_stage",
            "progress_percent",
            "scanner_name",
            "duration_ms",
        }
        self.assertEqual(set(asm.keys()), expected_asm_keys)
        self.assertTrue(asm["assessment_id"].startswith("asm_"))
        self.assertEqual(asm["status"], AssessmentStatus.QUEUED.value)
        self.assertIsNone(asm["started_at"])
        self.assertIsNone(asm["completed_at"])

        vuln = build_vulnerability_document(
            assessment_id=asm["assessment_id"],
            title="SQL Injection",
            severity=Severity.CRITICAL,
            category="Injection",
            description="Parameterized queries should be used.",
            source=ScannerSource.OWASP_ZAP,
            affected_component="/api/search",
            evidence="example evidence",
            remediation="Use prepared statements.",
        )
        expected_vuln_keys = {
            "finding_id",
            "assessment_id",
            "user_id",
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
        }
        self.assertEqual(set(vuln.keys()), expected_vuln_keys)
        self.assertTrue(vuln["finding_id"].startswith("fnd_"))

    def test_other_collection_builders(self) -> None:
        user = build_user_document(
            email="Student@Example.com",
            password_hash="hashed_value",
            full_name="Test Student",
        )
        self.assertEqual(user["email"], "student@example.com")
        self.assertTrue(user["user_id"].startswith("usr_"))

        log = build_scan_log_document(
            assessment_id="asm_1",
            event="queued",
            message="Assessment queued.",
        )
        self.assertTrue(log["log_id"].startswith("log_"))

        report = build_report_document(
            assessment_id="asm_1",
            user_id=user["user_id"],
            report_format=ReportFormat.PDF,
            storage_reference="reports/asm_1.pdf",
        )
        self.assertTrue(report["report_id"].startswith("rpt_"))
        self.assertEqual(
            set(report["summary_counts"].keys()),
            {"Critical", "High", "Medium", "Low", "Informational"},
        )

    def test_status_transition_state_machine(self) -> None:
        validate_status_transition(AssessmentStatus.QUEUED, AssessmentStatus.RUNNING)
        validate_status_transition(AssessmentStatus.QUEUED, AssessmentStatus.CANCELLED)
        validate_status_transition(AssessmentStatus.RUNNING, AssessmentStatus.COMPLETED)
        validate_status_transition(AssessmentStatus.RUNNING, AssessmentStatus.FAILED)

        for current, target in [
            (AssessmentStatus.QUEUED, AssessmentStatus.COMPLETED),
            (AssessmentStatus.QUEUED, AssessmentStatus.FAILED),
            (AssessmentStatus.COMPLETED, AssessmentStatus.RUNNING),
            (AssessmentStatus.FAILED, AssessmentStatus.QUEUED),
            (AssessmentStatus.CANCELLED, AssessmentStatus.RUNNING),
        ]:
            with self.subTest(current=current, target=target):
                with self.assertRaises(InvalidStatusTransitionError):
                    validate_status_transition(current, target)

    def test_base_scanner_contract_and_registry(self) -> None:
        with self.assertRaises(TypeError):
            BaseScanner()  # type: ignore[abstract]

        registry = ScannerRegistry()
        stub = _StubScanner()
        registry.register(stub)
        self.assertIs(registry.get(AssessmentType.API_SECURITY), stub)
        result = stub.execute(
            ScannerInput(
                assessment_id="asm_1234",
                assessment_type=AssessmentType.API_SECURITY,
                input_type=InputType.API_SPEC,
                input_reference="specs/openapi.yaml",
            )
        )
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].severity, Severity.HIGH)

        with self.assertRaises(ValidationError):
            FindingCreateSchema(
                title="Bad Severity",
                severity="Severe",  # type: ignore[arg-type]
                category="Test",
                description="Should fail enum check.",
                source=ScannerSource.SEMGREP,
                affected_component="app.py",
            )


if __name__ == "__main__":
    unittest.main()

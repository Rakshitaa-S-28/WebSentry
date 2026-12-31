"""Common scanner/analyzer interface contract for all 6 WebSentry modules.

No real security scanners are implemented in Phase 3 — Milestone 1.
In Phase 6, every module will subclass ``BaseScanner`` so the orchestration
service can invoke any engine identically and normalize its output into the
shared ``vulnerabilities`` collection:

- ``scanners/zap_scanner.py``        -> OWASP ZAP (DAST)
- ``scanners/semgrep_scanner.py``    -> Semgrep (SAST)
- ``scanners/osv_scanner.py``        -> OSV-Scanner (SCA)
- ``analyzers/api_analyzer.py``      -> Custom API Security Assessment
- ``analyzers/http_analyzer.py``     -> Custom HTTP Traffic Analysis
- ``analyzers/config_analyzer.py``   -> Custom Configuration Auditing
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.models.enums import AssessmentType, InputType, ScannerSource
from app.schemas.finding import FindingCreateSchema


@dataclass(frozen=True)
class ScannerInput:
    """Validated input package passed from the service layer into a scanner."""

    assessment_id: str
    assessment_type: AssessmentType
    input_type: InputType
    input_reference: str
    timeout_seconds: int = 120
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ScannerResult:
    """Standardized result object returned by every scanner module."""

    source: ScannerSource
    findings: list[FindingCreateSchema] = field(default_factory=list)
    raw_summary: dict[str, Any] = field(default_factory=dict)
    logs: list[str] = field(default_factory=list)


class BaseScanner(ABC):
    """Abstract contract all six future security modules must implement."""

    @property
    @abstractmethod
    def module_name(self) -> str:
        """Human-readable module name (e.g., 'OWASP ZAP')."""

    @property
    @abstractmethod
    def source(self) -> ScannerSource:
        """Canonical ``ScannerSource`` tag attached to emitted findings."""

    @property
    @abstractmethod
    def assessment_type(self) -> AssessmentType:
        """Assessment category handled by this module."""

    @property
    @abstractmethod
    def supported_input_types(self) -> frozenset[InputType]:
        """Input types accepted by this module."""

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the backing CLI tool or service is installed/reachable."""

    @abstractmethod
    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        """Run the security analysis and return normalized findings."""


class ScannerRegistry:
    """Lightweight registry mapping ``AssessmentType`` to scanner instances."""

    def __init__(self) -> None:
        self._scanners: dict[AssessmentType, BaseScanner] = {}

    def register(self, scanner: BaseScanner) -> None:
        self._scanners[scanner.assessment_type] = scanner

    def get(self, assessment_type: AssessmentType) -> BaseScanner | None:
        return self._scanners.get(assessment_type)

    def registered_types(self) -> list[AssessmentType]:
        return list(self._scanners.keys())

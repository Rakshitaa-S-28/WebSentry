"""Tests for Milestone 1 Part C-E: OWASP ZAP DAST Scanner Integration.

Uses ``httpx.MockTransport`` exclusively for deterministic offline testing.
Never scans any public website or unrelated host.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

import httpx

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from app.config.settings import Settings  # noqa: E402
from app.models.enums import (  # noqa: E402
    AssessmentType,
    InputType,
    ScannerSource,
    Severity,
)
from app.scanners.base import ScannerInput  # noqa: E402
from app.scanners.zap_scanner import (  # noqa: E402
    OWASPZAPScanner,
    _build_origin_scope_regex,
    _validate_local_zap_url,
)
from app.services.finding_normalizer import normalize_and_deduplicate_findings  # noqa: E402
from app.services.scanner_orchestrator import default_orchestrator  # noqa: E402
from app.utils.subprocess_runner import (  # noqa: E402
    SubprocessCancelledError,
    SubprocessTimeoutError,
)


def _mock_redirect_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def _safe_dns(_hostname: str) -> list[str]:
    return ["93.184.216.34"]  # TEST/example documentation IP (public range)


def _private_dns(_hostname: str) -> list[str]:
    return ["127.0.0.1"]


class _MockZAPServer:
    """In-memory mock mimicking ZAP's local JSON REST endpoints."""

    def __init__(
        self,
        *,
        alerts: list[dict] | None = None,
        spider_polls: int = 1,
        spider_results: list[str] | None = None,
        pscan_polls: int = 1,
        malformed_path: str | None = None,
        fail_status_path: str | None = None,
    ) -> None:
        self.alerts = alerts if alerts is not None else []
        self.spider_polls = spider_polls
        self.spider_results = (
            spider_results
            if spider_results is not None
            else ["https://example.com/", "https://example.com/about"]
        )
        self.pscan_polls = pscan_polls
        self.malformed_path = malformed_path
        self.fail_status_path = fail_status_path
        self.requests: list[tuple[str, dict[str, str], dict[str, str]]] = []
        self._spider_calls = 0
        self._pscan_calls = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        params = dict(request.url.params)
        headers = dict(request.headers)
        self.requests.append((path, params, headers))

        if path == self.fail_status_path:
            return httpx.Response(500, json={"code": "internal_error"})
        if path == self.malformed_path:
            return httpx.Response(200, text="{not json")

        if path == "/JSON/core/view/version/":
            return httpx.Response(200, json={"version": "2.16.0"})
        if path == "/JSON/context/action/newContext/":
            return httpx.Response(200, json={"contextId": "1"})
        if path in (
            "/JSON/context/action/includeInContext/",
            "/JSON/context/action/excludeFromContext/",
            "/JSON/context/action/removeContext/",
            "/JSON/spider/action/setOptionMaxChildren/",
            "/JSON/spider/action/setOptionMaxDepth/",
            "/JSON/spider/action/stop/",
            "/JSON/ascan/action/stop/",
        ):
            return httpx.Response(200, json={"Result": "OK"})
        if path == "/JSON/spider/action/scan/":
            return httpx.Response(200, json={"scan": "0"})
        if path == "/JSON/spider/view/status/":
            self._spider_calls += 1
            pct = 100 if self._spider_calls >= self.spider_polls else 50
            return httpx.Response(200, json={"status": str(pct)})
        if path == "/JSON/spider/view/results/":
            return httpx.Response(200, json={"results": self.spider_results})
        if path == "/JSON/pscan/view/recordsToScan/":
            self._pscan_calls += 1
            rem = 0 if self._pscan_calls >= self.pscan_polls else 2
            return httpx.Response(200, json={"recordsToScan": str(rem)})
        if path == "/JSON/ascan/action/scan/":
            return httpx.Response(200, json={"scan": "1"})
        if path == "/JSON/ascan/view/status/":
            return httpx.Response(200, json={"status": "100"})
        if path == "/JSON/alert/view/alerts/":
            return httpx.Response(200, json={"alerts": self.alerts})
        return httpx.Response(404, json={"message": "not found"})

    def paths(self) -> list[str]:
        return [r[0] for r in self.requests]


def _make_dast_input(
    url: str = "https://example.com",
    *,
    authorized: bool = True,
    dns_resolver=_safe_dns,
    redirect_handler=None,
    cancel_check=None,
    timeout_seconds: int = 30,
) -> ScannerInput:
    r_handler = redirect_handler or (lambda _req: httpx.Response(200))
    return ScannerInput(
        assessment_id="asm_zap_test1",
        assessment_type=AssessmentType.DAST,
        input_type=InputType.WEBSITE_URL,
        input_reference=url,
        timeout_seconds=timeout_seconds,
        options={
            "target_authorized": authorized,
            "allow_private_targets": False,
            "dns_resolver": dns_resolver,
            "redirect_http_client": _mock_redirect_client(r_handler),
            "cancel_check": cancel_check,
        },
    )


class OWASPZAPScannerTests(unittest.TestCase):
    """Comprehensive offline safety, parsing, scope, and lifecycle tests for ZAP."""

    def test_registration_availability_and_local_api_guard(self) -> None:
        statuses = {
            s["assessment_type"]: s for s in default_orchestrator.list_scanner_statuses()
        }
        self.assertIn("dast", statuses)
        self.assertEqual(statuses["dast"]["source"], ScannerSource.OWASP_ZAP.value)
        self.assertEqual(statuses["dast"]["module_name"], "OWASP ZAP")

        # Unconfigured ZAP reports unavailable cleanly.
        unconf = OWASPZAPScanner(Settings(zap_base_url=""))
        self.assertFalse(unconf.is_available())
        self.assertIsNone(unconf.get_version())

        # Non-loopback ZAP API URL must be rejected so API key never leaves host.
        for bad_zap_url in (
            "https://zap.attacker.example",
            "http://10.0.0.5:8080",
            "http://user:pass@127.0.0.1:8080",
            "ftp://127.0.0.1:8080",
        ):
            with self.subTest(zap_url=bad_zap_url):
                with self.assertRaises(RuntimeError):
                    _validate_local_zap_url(bad_zap_url)

        mock = _MockZAPServer()
        cfg = Settings(zap_base_url="http://127.0.0.1:8080", zap_api_key="local-test-key")
        scanner = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(mock.handler)),
        )
        self.assertTrue(scanner.is_available())
        self.assertEqual(scanner.get_version(), "2.16.0")
        # API key passed via header, never in URL query string.
        self.assertEqual(mock.requests[0][2].get("x-zap-api-key"), "local-test-key")
        self.assertNotIn("apikey", mock.requests[0][1])

    def test_passive_only_alert_parsing_redaction_scope_and_dedup(self) -> None:
        mock = _MockZAPServer(
            alerts=[
                {
                    "alert": "Missing Content-Security-Policy",
                    "risk": "Medium",
                    "confidence": "High",
                    "cweid": "693",
                    "wascid": "15",
                    "url": "https://example.com/login",
                    "method": "GET",
                    "param": "next",
                    "evidence": "Authorization: Bearer TopSecretZapToken12345678",
                    "description": "CSP header was not set.",
                    "solution": "Configure a strict Content-Security-Policy header.",
                    "reference": "https://owasp.org/www-community/controls/Content_Security_Policy",
                },
                {
                    "alert": "SQL Injection Warning",
                    "riskcode": "3",
                    "cweid": "89",
                    "url": "https://example.com/search",
                    "method": "POST",
                },
                {
                    "alert": "Low Risk Cookie Notice",
                    "risk": "Low",
                    "cweid": "-1",
                    "wascid": "0",
                    "url": "https://example.com/",
                },
                {
                    "alert": "Unknown Risk Alert",
                    "risk": "Mystery",
                    "url": "https://example.com/info",
                },
                {
                    "alert": "Out Of Scope Alert Must Be Dropped",
                    "risk": "High",
                    "url": "https://unrelated.other-domain.example/leak",
                },
            ]
        )
        cfg = Settings(
            zap_base_url="http://127.0.0.1:8080",
            zap_api_key="test-key",
            zap_enable_active_scan=False,
        )
        scanner = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(mock.handler)),
        )
        result = scanner.execute(_make_dast_input("https://example.com"))

        # Active scan MUST NOT run by default; context MUST be cleaned up.
        paths = mock.paths()
        self.assertNotIn("/JSON/ascan/action/scan/", paths)
        self.assertIn("/JSON/context/action/newContext/", paths)
        self.assertIn("/JSON/context/action/includeInContext/", paths)
        self.assertIn("/JSON/context/action/excludeFromContext/", paths)
        self.assertIn("/JSON/context/action/removeContext/", paths)

        # Out-of-scope alert dropped -> 4 findings kept.
        self.assertEqual(len(result.findings), 4)
        by_title = {f.title: f for f in result.findings}

        f_csp = by_title["Missing Content-Security-Policy"]
        self.assertEqual(f_csp.severity, Severity.MEDIUM)
        self.assertEqual(f_csp.source, ScannerSource.OWASP_ZAP)
        self.assertIn("CWE-693", f_csp.evidence)
        self.assertIn("WASC-15", f_csp.evidence)
        self.assertIn("Confidence: High", f_csp.evidence)
        self.assertIn("OWASP ZAP 2.16.0", f_csp.evidence)
        self.assertNotIn("TopSecretZapToken12345678", f_csp.evidence)
        self.assertIn("owasp.org", f_csp.evidence)

        self.assertEqual(by_title["SQL Injection Warning"].severity, Severity.HIGH)
        f_low = by_title["Low Risk Cookie Notice"]
        self.assertEqual(f_low.severity, Severity.LOW)
        self.assertNotIn("CWE--1", f_low.evidence)
        self.assertNotIn("WASC-0", f_low.evidence)

        f_unk = by_title["Unknown Risk Alert"]
        self.assertEqual(f_unk.severity, Severity.INFORMATIONAL)
        self.assertIn("Unknown", f_unk.evidence)

        # Deduplication & deterministic fingerprint check.
        docs, dropped = normalize_and_deduplicate_findings(
            assessment_id="asm_zap_test1",
            findings=[f_csp, f_csp],
            owner_user_id="usr_alice",
        )
        self.assertEqual(len(docs), 1)
        self.assertEqual(dropped, 1)

    def test_active_scan_runs_only_when_explicitly_gated(self) -> None:
        mock = _MockZAPServer(alerts=[])
        cfg = Settings(
            zap_base_url="http://127.0.0.1:8080",
            zap_api_key="test-key",
            zap_enable_active_scan=True,
        )
        scanner = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(mock.handler)),
        )
        result = scanner.execute(_make_dast_input("https://example.com"))
        self.assertEqual(result.findings, [])
        self.assertIn("/JSON/ascan/action/scan/", mock.paths())
        self.assertIn("active", result.raw_summary["scan_mode"])

    def test_authorization_ssrf_dns_rebinding_and_redirect_blocks(self) -> None:
        mock = _MockZAPServer()
        cfg = Settings(zap_base_url="http://127.0.0.1:8080", zap_api_key="test-key")
        scanner = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(mock.handler)),
        )

        # Missing explicit authorization
        with self.assertRaisesRegex(ValueError, "authorization"):
            scanner.execute(_make_dast_input("https://example.com", authorized=False))

        # Private / loopback / metadata targets blocked
        for bad_target in (
            "http://127.0.0.1:8000",
            "http://localhost:5000",
            "http://10.0.0.1/",
            "http://169.254.169.254/latest/meta-data",
        ):
            with self.subTest(target=bad_target):
                with self.assertRaises(ValueError):
                    scanner.execute(_make_dast_input(bad_target))

        # DNS rebinding resolves hostname to loopback right before scan
        with self.assertRaises(ValueError):
            scanner.execute(
                _make_dast_input("https://rebind.example", dns_resolver=_private_dns)
            )

        # Redirect to metadata IP blocked
        def redirect_to_meta(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})

        with self.assertRaises(ValueError):
            scanner.execute(
                _make_dast_input("https://example.com", redirect_handler=redirect_to_meta)
            )

        # No ZAP scan call should have been sent for any blocked target.
        self.assertEqual(mock.requests, [])

    def test_malformed_http_error_cancel_timeout_and_scope_regex(self) -> None:
        origin, regex = _build_origin_scope_regex("https://example.com")
        self.assertEqual(origin, "https://example.com")
        self.assertTrue(regex.startswith("^https://example\\.com"))

        cfg = Settings(zap_base_url="http://127.0.0.1:8080", zap_api_key="test-key")

        bad_json = _MockZAPServer(malformed_path="/JSON/alert/view/alerts/")
        scanner_bad = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(bad_json.handler)),
        )
        with self.assertRaisesRegex(RuntimeError, "malformed JSON"):
            scanner_bad.execute(_make_dast_input("https://example.com"))
        self.assertIn("/JSON/context/action/removeContext/", bad_json.paths())

        http_err = _MockZAPServer(fail_status_path="/JSON/spider/action/scan/")
        scanner_err = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(http_err.handler)),
        )
        with self.assertRaisesRegex(RuntimeError, "HTTP 500"):
            scanner_err.execute(_make_dast_input("https://example.com"))
        self.assertIn("/JSON/context/action/removeContext/", http_err.paths())

        cancel_mock = _MockZAPServer(spider_polls=5)
        scanner_cancel = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(cancel_mock.handler)),
        )
        with self.assertRaises(SubprocessCancelledError):
            scanner_cancel.execute(
                _make_dast_input("https://example.com", cancel_check=lambda: True)
            )
        self.assertIn("/JSON/spider/action/stop/", cancel_mock.paths())
        self.assertIn("/JSON/context/action/removeContext/", cancel_mock.paths())

        timeout_mock = _MockZAPServer(spider_polls=99)
        scanner_timeout = OWASPZAPScanner(
            cfg,
            http_client=httpx.Client(transport=httpx.MockTransport(timeout_mock.handler)),
        )
        with self.assertRaises(SubprocessTimeoutError):
            scanner_timeout.execute(
                _make_dast_input("https://example.com", timeout_seconds=0)
            )
        self.assertIn("/JSON/spider/action/stop/", timeout_mock.paths())

    def test_scan_coverage_zero_spider_blocked_inaccessible_tls_and_timeout(self) -> None:
        cfg = Settings(
            zap_base_url="http://127.0.0.1:8080",
            zap_api_key="test-key",
            zap_enable_active_scan=False,
        )

        # Full coverage (HTTP 200, spider found URLs, passive scan completed)
        mock_full = _MockZAPServer(alerts=[], spider_results=["https://example.com/"])
        sc_full = OWASPZAPScanner(
            cfg, http_client=httpx.Client(transport=httpx.MockTransport(mock_full.handler))
        )
        res_full = sc_full.execute(_make_dast_input("https://example.com"))
        cov_full = res_full.raw_summary["scan_coverage"]
        self.assertEqual(cov_full["coverage_status"], "full")
        self.assertEqual(cov_full["http_status"], 200)
        self.assertEqual(cov_full["spider_urls_found"], 1)
        self.assertTrue(cov_full["passive_scan_completed"])

        # Partial coverage when spider finds 0 URLs
        mock_zero = _MockZAPServer(alerts=[], spider_results=[])
        sc_zero = OWASPZAPScanner(
            cfg, http_client=httpx.Client(transport=httpx.MockTransport(mock_zero.handler))
        )
        res_zero = sc_zero.execute(_make_dast_input("https://example.com"))
        cov_zero = res_zero.raw_summary["scan_coverage"]
        self.assertEqual(cov_zero["coverage_status"], "partial")
        self.assertEqual(cov_zero["spider_urls_found"], 0)
        self.assertTrue(any("0 crawlable URLs" in w for w in cov_zero["warnings"]))

        # Blocked (403, 429) and Inaccessible (500)
        for status_code, expected_cov, expected_reach in (
            (403, "target_blocked", "blocked"),
            (429, "target_blocked", "blocked"),
            (500, "target_inaccessible", "inaccessible"),
        ):
            with self.subTest(http_status=status_code):
                mock_st = _MockZAPServer(alerts=[], spider_results=[])
                sc_st = OWASPZAPScanner(
                    cfg, http_client=httpx.Client(transport=httpx.MockTransport(mock_st.handler))
                )
                res_st = sc_st.execute(
                    _make_dast_input(
                        "https://example.com",
                        redirect_handler=lambda _req, code=status_code: httpx.Response(code),
                    )
                )
                cov_st = res_st.raw_summary["scan_coverage"]
                self.assertEqual(cov_st["coverage_status"], expected_cov)
                self.assertEqual(cov_st["reachability"], expected_reach)
                self.assertEqual(cov_st["http_status"], status_code)

        # Preflight TLS failure and timeout errors clearly distinguished without leaking path/query
        def tls_fail(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("SSL: CERTIFICATE_VERIFY_FAILED")

        def timeout_fail(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out")

        mock_unused = _MockZAPServer()
        sc_err = OWASPZAPScanner(
            cfg, http_client=httpx.Client(transport=httpx.MockTransport(mock_unused.handler))
        )
        with self.assertRaisesRegex(RuntimeError, "TLS"):
            sc_err.execute(
                _make_dast_input("https://example.com/private?token=secret", redirect_handler=tls_fail)
            )
        with self.assertRaisesRegex(RuntimeError, "timed out") as ctx:
            sc_err.execute(
                _make_dast_input("https://example.com/private?token=secret", redirect_handler=timeout_fail)
            )
        self.assertNotIn("token=secret", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()

"""OWASP ZAP DAST adapter using ZAP's restricted local JSON REST API (``httpx``).

Safety-first design:
- Passive-scan-first by default: active/intrusive scanning is DISABLED unless
  ``ZAP_ENABLE_ACTIVE_SCAN=true`` is explicitly set for a controlled local lab.
- Enforces explicit ``target_authorized == True`` before touching ZAP.
- Re-runs DNS-aware SSRF validation and manual redirect-chain validation right
  before scan dispatch to defend against DNS rebinding (TOCTOU) and redirects.
- Refuses to send API commands or ``X-ZAP-API-Key`` to any non-loopback
  ``ZAP_BASE_URL`` (ZAP API must stay strictly local to the backend host).
- Isolates every scan inside a temporary ZAP context anchored strictly to the
  authorized target origin, excludes logout/destructive paths, enforces spider
  depth/children/time bounds, and removes the temporary context in ``finally``.
- Never fabricates CWE, WASC, confidence, or remediation metadata.
- Redacts secrets from all evidence, descriptions, URLs, and error messages.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config.settings import Settings, settings as default_settings
from app.models.enums import AssessmentType, InputType, ScannerSource, Severity
from app.scanners.base import BaseScanner, ScannerInput, ScannerResult
from app.schemas.finding import FindingCreateSchema
from app.utils.secret_redaction import truncate_safe
from app.utils.ssrf import (
    SSRFSecurityError,
    classify_url_validation_error,
    safe_url_origin_label,
    validate_redirect_chain_with_info,
    validate_url_with_dns,
)
from app.utils.subprocess_runner import (
    SubprocessCancelledError,
    SubprocessTimeoutError,
)

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_EXCLUDED_PATH_REGEX_SUFFIX = r".*(?:logout|log-out|signout|sign-out|delete|destroy|remove-account).*"
_POLL_INTERVAL_SECONDS = 1.0
_MAX_ALERTS = 500


def _validate_local_zap_url(raw_url: str) -> str:
    """Ensure ZAP's admin/control API URL points strictly to local loopback."""
    url = (raw_url or "").strip().rstrip("/")
    if not url:
        raise RuntimeError("ZAP_BASE_URL is not configured.")
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise RuntimeError("ZAP_BASE_URL must use http:// or https://.")
    if parsed.username is not None or parsed.password is not None:
        raise RuntimeError("ZAP_BASE_URL must not contain embedded credentials.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    is_loopback = host in _LOOPBACK_HOSTS
    if not is_loopback:
        try:
            ip_obj = ipaddress.ip_address(host)
            is_loopback = ip_obj.is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise RuntimeError(
            "ZAP_BASE_URL must point to a local loopback interface (127.0.0.1/localhost/::1)."
        )
    return url


def _build_origin_scope_regex(target_url: str) -> tuple[str, str]:
    """Return ``(origin_base_url, anchored_include_regex)`` for strict scoping."""
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    host_display = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port and port != default_port:
        origin = f"{scheme}://{host_display}:{port}"
        port_part = f":{port}"
    else:
        origin = f"{scheme}://{host_display}"
        port_part = f"(?::{default_port})?"
    regex = rf"^{re.escape(scheme)}://{re.escape(host_display)}{port_part}(?:/.*)?$"
    return origin, regex


def _map_zap_risk(raw_risk: Any, raw_riskcode: Any = None) -> tuple[Severity, str]:
    """Map ZAP risk/riskcode consistently without escalating or inventing scores."""
    risk = str(raw_risk or "").strip().lower()
    code = str(raw_riskcode if raw_riskcode is not None else "").strip()
    if risk == "high" or code == "3":
        return Severity.HIGH, "High"
    if risk == "medium" or code == "2":
        return Severity.MEDIUM, "Medium"
    if risk == "low" or code == "1":
        return Severity.LOW, "Low"
    if risk in {"informational", "info"} or code == "0":
        return Severity.INFORMATIONAL, "Informational"
    return Severity.INFORMATIONAL, "Unknown (unrecognized ZAP risk level)"


def _clean_positive_id(raw_value: Any) -> str | None:
    text = str(raw_value if raw_value is not None else "").strip()
    if not text or text in {"-1", "0"}:
        return None
    if text.isdigit():
        return text
    return None


def _parse_zap_alerts(
    payload: Any,
    target_origin: str,
    zap_version: str | None,
) -> list[FindingCreateSchema]:
    """Normalize ZAP ``/JSON/alert/view/alerts/`` JSON without fabricating metadata."""
    if not isinstance(payload, dict):
        raise RuntimeError("OWASP ZAP returned an invalid non-object JSON response.")
    alerts = payload.get("alerts")
    if alerts is None:
        return []
    if not isinstance(alerts, list):
        raise RuntimeError("OWASP ZAP JSON 'alerts' field must be a list.")

    engine_label = f"OWASP ZAP {zap_version}" if zap_version else "OWASP ZAP"
    findings: list[FindingCreateSchema] = []

    for alert in alerts[:_MAX_ALERTS]:
        if not isinstance(alert, dict):
            continue
        name = str(alert.get("alert") or alert.get("name") or "").strip()
        if not name:
            continue

        severity, risk_label = _map_zap_risk(alert.get("risk"), alert.get("riskcode"))
        confidence = str(alert.get("confidence") or "").strip()
        cwe_id = _clean_positive_id(alert.get("cweid"))
        wasc_id = _clean_positive_id(alert.get("wascid"))
        url = str(alert.get("url") or target_origin).strip()
        method = str(alert.get("method") or "").strip().upper()
        param = str(alert.get("param") or "").strip()
        raw_evidence = str(alert.get("evidence") or "").strip()
        description = str(alert.get("description") or "").strip() or f"ZAP reported alert: {name}."
        solution = str(alert.get("solution") or "").strip()
        reference = str(alert.get("reference") or "").strip()

        # Scope safety: ignore any stray out-of-origin alert if ZAP emitted one.
        alert_origin = ""
        try:
            p = urlsplit(url)
            if p.scheme and p.netloc:
                default_p = 443 if p.scheme.lower() == "https" else 80
                host_d = p.hostname.lower() if p.hostname else ""
                if ":" in host_d and not host_d.startswith("["):
                    host_d = f"[{host_d}]"
                alert_origin = (
                    f"{p.scheme.lower()}://{host_d}:{p.port}"
                    if p.port and p.port != default_p
                    else f"{p.scheme.lower()}://{host_d}"
                )
        except Exception:
            alert_origin = ""
        if alert_origin and alert_origin != target_origin:
            continue

        evidence_lines = [
            f"Scanner: {engine_label}",
            f"Risk: {risk_label}",
            f"URL: {truncate_safe(url, 300)}",
        ]
        if method:
            evidence_lines.append(f"Method: {method}")
        if param:
            evidence_lines.append(f"Parameter: {truncate_safe(param, 120)}")
        if confidence:
            evidence_lines.append(f"Confidence: {confidence}")
        if cwe_id:
            evidence_lines.append(f"CWE-{cwe_id}")
        if wasc_id:
            evidence_lines.append(f"WASC-{wasc_id}")
        if raw_evidence:
            evidence_lines.append(f"Evidence: {truncate_safe(raw_evidence, 500)}")
        if reference:
            evidence_lines.append(f"Reference: {truncate_safe(reference, 400)}")

        component = f"{method} {url}" if method else url
        category = f"CWE-{cwe_id}" if cwe_id else "Dynamic Application Security (DAST)"

        findings.append(
            FindingCreateSchema(
                title=truncate_safe(name, 200),
                severity=severity,
                category=truncate_safe(category, 120),
                description=truncate_safe(description, 4000),
                source=ScannerSource.OWASP_ZAP,
                affected_component=truncate_safe(component, 512),
                evidence=truncate_safe("\n".join(evidence_lines), 4000),
                remediation=truncate_safe(solution, 4000),
            )
        )

    return findings


class OWASPZAPScanner(BaseScanner):
    """Passive-scan-first DAST adapter communicating with a local ZAP daemon."""

    def __init__(
        self,
        app_settings: Settings = default_settings,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._settings = app_settings
        self._injected_client = http_client

    @property
    def module_name(self) -> str:
        return "OWASP ZAP"

    @property
    def source(self) -> ScannerSource:
        return ScannerSource.OWASP_ZAP

    @property
    def assessment_type(self) -> AssessmentType:
        return AssessmentType.DAST

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({InputType.WEBSITE_URL})

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._settings.zap_api_key:
            headers["X-ZAP-API-Key"] = self._settings.zap_api_key
        return headers

    def _build_client(self) -> tuple[httpx.Client, bool]:
        if self._injected_client is not None:
            return self._injected_client, False
        return (
            httpx.Client(
                timeout=10.0,
                follow_redirects=False,
                headers=self._headers(),
            ),
            True,
        )

    def _zap_get(
        self,
        client: httpx.Client,
        base_url: str,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{base_url}{path}"
        try:
            response = client.get(url, params=params or {}, headers=self._headers())
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"Unable to reach local OWASP ZAP API ({type(exc).__name__})."
            ) from exc
        if response.status_code >= 400:
            raise RuntimeError(
                f"OWASP ZAP API returned HTTP {response.status_code} on {path}."
            )
        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError("OWASP ZAP API returned malformed JSON.") from exc
        if not isinstance(data, dict):
            raise RuntimeError("OWASP ZAP API returned an unexpected non-object JSON payload.")
        return data

    def get_version(self) -> str | None:
        try:
            base_url = _validate_local_zap_url(self._settings.zap_base_url)
        except RuntimeError:
            return None
        client, owns = self._build_client()
        try:
            data = self._zap_get(client, base_url, "/JSON/core/view/version/")
            ver = data.get("version")
            return str(ver).strip() if ver else None
        except RuntimeError:
            return None
        finally:
            if owns:
                client.close()

    def is_available(self) -> bool:
        return self.get_version() is not None

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        # 1. Defense-in-depth authorization confirmation check.
        if scan_input.options.get("target_authorized") is not True:
            raise ValueError(
                "Explicit target authorization confirmation is required before running OWASP ZAP."
            )

        # 2. Restrict ZAP API strictly to local loopback.
        base_url = _validate_local_zap_url(self._settings.zap_base_url)

        # 3. Revalidate target URL + DNS + redirect chain right before scanning (TOCTOU guard).
        allow_private = bool(
            scan_input.options.get(
                "allow_private_targets", self._settings.allow_private_scan_targets
            )
        )
        dns_resolver = scan_input.options.get("dns_resolver")
        redirect_client = scan_input.options.get("redirect_http_client")

        try:
            cleaned_url, _resolved_ips = validate_url_with_dns(
                scan_input.input_reference,
                allow_private_targets=allow_private,
                resolve_dns=True,
                dns_resolver=dns_resolver,
            )
            final_url, visited_urls, preflight_info = validate_redirect_chain_with_info(
                cleaned_url,
                allow_private_targets=allow_private,
                max_redirects=3,
                timeout_seconds=5.0,
                http_client=redirect_client,
                dns_resolver=dns_resolver,
            )
        except SSRFSecurityError as exc:
            cat = classify_url_validation_error(exc)
            raise ValueError(f"[{cat}] {exc}") from exc
        except httpx.TimeoutException as exc:
            raise RuntimeError(
                f"Target reachability check timed out before ZAP scan ({safe_url_origin_label(scan_input.input_reference)})."
            ) from exc
        except httpx.ConnectError as exc:
            err_text = str(exc).lower()
            if "ssl" in err_text or "tls" in err_text or "cert" in err_text:
                raise RuntimeError(
                    f"Target TLS handshake or certificate verification failed before ZAP scan ({safe_url_origin_label(scan_input.input_reference)})."
                ) from exc
            raise RuntimeError(
                f"Target connection failed before ZAP scan ({safe_url_origin_label(scan_input.input_reference)})."
            ) from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(
                f"Target reachability check failed before ZAP scan ({type(exc).__name__})."
            ) from exc

        origin, include_regex = _build_origin_scope_regex(final_url)
        exclude_regex = f"{origin}{_EXCLUDED_PATH_REGEX_SUFFIX}"
        context_name = f"websentry_{re.sub(r'[^A-Za-z0-9_]', '_', scan_input.assessment_id)}"

        cancel_opt = scan_input.options.get("cancel_check")
        cancel_fn = cancel_opt if callable(cancel_opt) else None
        start_time = time.monotonic()
        timeout_seconds = float(scan_input.timeout_seconds)

        def check_guard() -> None:
            if cancel_fn is not None and cancel_fn():
                raise SubprocessCancelledError("Assessment was cancelled during ZAP scan.")
            if (time.monotonic() - start_time) >= timeout_seconds:
                raise SubprocessTimeoutError(
                    f"OWASP ZAP scan exceeded timeout limit ({int(timeout_seconds)} seconds)."
                )

        client, owns = self._build_client()
        spider_id: str | None = None
        ascan_id: str | None = None
        context_id: str | None = None
        active_enabled = bool(self._settings.zap_enable_active_scan)

        try:
            # Verify daemon health and capture version.
            ver_data = self._zap_get(client, base_url, "/JSON/core/view/version/")
            zap_version = str(ver_data.get("version", "")).strip() or None

            # Create isolated per-assessment context restricted strictly to target origin.
            ctx_resp = self._zap_get(
                client,
                base_url,
                "/JSON/context/action/newContext/",
                {"contextName": context_name},
            )
            context_id = str(ctx_resp.get("contextId", "")).strip() or None
            self._zap_get(
                client,
                base_url,
                "/JSON/context/action/includeInContext/",
                {"contextName": context_name, "regex": include_regex},
            )
            self._zap_get(
                client,
                base_url,
                "/JSON/context/action/excludeFromContext/",
                {"contextName": context_name, "regex": exclude_regex},
            )

            # Configure bounded spider options (safe crawl).
            self._zap_get(
                client,
                base_url,
                "/JSON/spider/action/setOptionMaxChildren/",
                {"Integer": str(self._settings.zap_max_spider_children)},
            )
            self._zap_get(
                client,
                base_url,
                "/JSON/spider/action/setOptionMaxDepth/",
                {"Integer": str(self._settings.zap_max_spider_depth)},
            )

            spider_resp = self._zap_get(
                client,
                base_url,
                "/JSON/spider/action/scan/",
                {
                    "url": final_url,
                    "maxChildren": str(self._settings.zap_max_spider_children),
                    "recurse": "true",
                    "contextName": context_name,
                    "subtreeOnly": "true",
                },
            )
            spider_id = str(spider_resp.get("scan", "")).strip() or None
            while spider_id is not None:
                check_guard()
                status_resp = self._zap_get(
                    client, base_url, "/JSON/spider/view/status/", {"scanId": spider_id}
                )
                if int(status_resp.get("status", 100)) >= 100:
                    break
                time.sleep(_POLL_INTERVAL_SECONDS)

            spider_urls_found: int | None = None
            if spider_id is not None:
                try:
                    results_resp = self._zap_get(
                        client,
                        base_url,
                        "/JSON/spider/view/results/",
                        {"scanId": spider_id},
                    )
                    raw_results = results_resp.get("results")
                    if isinstance(raw_results, list):
                        spider_urls_found = len(raw_results)
                except RuntimeError:
                    spider_urls_found = None

            # Passive-scan wait (non-intrusive analysis of crawled responses).
            passive_scan_completed = False
            while True:
                check_guard()
                pscan_resp = self._zap_get(
                    client, base_url, "/JSON/pscan/view/recordsToScan/"
                )
                if int(pscan_resp.get("recordsToScan", 0)) <= 0:
                    passive_scan_completed = True
                    break
                time.sleep(_POLL_INTERVAL_SECONDS)

            # Active scanning is DISABLED by default and strictly gated by configuration.
            if active_enabled:
                ascan_resp = self._zap_get(
                    client,
                    base_url,
                    "/JSON/ascan/action/scan/",
                    {
                        "url": final_url,
                        "recurse": "true",
                        "inScopeOnly": "true",
                        "contextId": context_id or "",
                    },
                )
                ascan_id = str(ascan_resp.get("scan", "")).strip() or None
                while ascan_id is not None:
                    check_guard()
                    status_resp = self._zap_get(
                        client,
                        base_url,
                        "/JSON/ascan/view/status/",
                        {"scanId": ascan_id},
                    )
                    if int(status_resp.get("status", 100)) >= 100:
                        break
                    time.sleep(_POLL_INTERVAL_SECONDS)

            alerts_resp = self._zap_get(
                client,
                base_url,
                "/JSON/alert/view/alerts/",
                {"baseurl": origin, "start": "0", "count": str(_MAX_ALERTS)},
            )
            findings = _parse_zap_alerts(alerts_resp, origin, zap_version)

            mode_label = "passive + active (lab-gated)" if active_enabled else "passive-only"
            http_status = preflight_info.get("http_status")
            warnings: list[str] = []

            if isinstance(http_status, int) and http_status in {401, 403, 429}:
                coverage_status = "target_blocked"
                reachability = "blocked"
                warnings.append(
                    f"Target returned HTTP {http_status} during preflight — automated access may be blocked by authentication, rate limiting, or WAF/bot protection."
                )
            elif isinstance(http_status, int) and http_status >= 400:
                coverage_status = "target_inaccessible"
                reachability = "inaccessible"
                warnings.append(
                    f"Target returned HTTP {http_status} during preflight — target may be unavailable or misconfigured."
                )
            elif spider_urls_found == 0:
                coverage_status = "partial"
                reachability = "reachable"
                warnings.append(
                    "OWASP ZAP spider discovered 0 crawlable URLs; coverage is severely limited and 0 findings do not indicate a clean target."
                )
            elif spider_urls_found is None:
                coverage_status = "partial"
                reachability = "reachable"
                warnings.append(
                    "Unable to verify how many URLs the ZAP spider discovered; treat coverage as partial."
                )
            else:
                coverage_status = "full"
                reachability = "reachable"

            if not passive_scan_completed:
                if coverage_status == "full":
                    coverage_status = "partial"
                warnings.append("Passive scan queue did not report completion.")

            if len(findings) >= _MAX_ALERTS:
                if coverage_status == "full":
                    coverage_status = "partial"
                warnings.append(
                    f"Alert results reached the configured safety cap ({_MAX_ALERTS}); additional alerts may exist."
                )

            if not active_enabled:
                warnings.append(
                    "Passive-only scan mode; intrusive/active exploitation checks were disabled."
                )

            scan_coverage: dict[str, Any] = {
                "coverage_status": coverage_status,
                "reachability": reachability,
                "http_status": http_status,
                "preflight_method": preflight_info.get("preflight_method", "HEAD"),
                "redirects_followed": max(0, len(visited_urls) - 1),
                "spider_urls_found": spider_urls_found,
                "passive_scan_completed": passive_scan_completed,
                "scanner_completed": True,
                "scan_mode": mode_label,
                "warnings": warnings,
            }

            result_logs = [
                f"OWASP ZAP completed {mode_label} scan scoped strictly to {origin} (coverage={coverage_status}).",
                (
                    f"Preflight HTTP status: {http_status if http_status is not None else 'unknown'} "
                    f"({preflight_info.get('preflight_method', 'HEAD')}); "
                    f"spider URLs discovered: {spider_urls_found if spider_urls_found is not None else 'unknown'}."
                ),
                f"Generated {len(findings)} raw DAST alert(s) prior to deduplication.",
            ]
            for warn in warnings:
                result_logs.append(f"Coverage warning: {warn}")

            return ScannerResult(
                source=self.source,
                findings=findings,
                raw_summary={
                    "target_origin": origin,
                    "redirects_followed": max(0, len(visited_urls) - 1),
                    "scan_mode": mode_label,
                    "zap_version": zap_version,
                    "findings_emitted": len(findings),
                    "scan_coverage": scan_coverage,
                },
                logs=result_logs,
            )
        finally:
            # Best-effort stop & cleanup of temporary ZAP state.
            if spider_id is not None:
                try:
                    self._zap_get(client, base_url, "/JSON/spider/action/stop/", {"scanId": spider_id})
                except RuntimeError:
                    pass
            if ascan_id is not None:
                try:
                    self._zap_get(client, base_url, "/JSON/ascan/action/stop/", {"scanId": ascan_id})
                except RuntimeError:
                    pass
            if context_id is not None:
                try:
                    self._zap_get(
                        client,
                        base_url,
                        "/JSON/context/action/removeContext/",
                        {"contextName": context_name},
                    )
                except RuntimeError:
                    pass
            if owns:
                client.close()

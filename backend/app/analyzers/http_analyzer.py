"""Pure-Python HTTP Traffic Analyzer for HAR 1.2 JSON and raw HTTP logs.

Inspects supplied HTTP request/response records without making any network
requests or executing content. Redacts all credential, cookie, token, and
secret values before returning evidence.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from app.analyzers._common import (
    check_guard,
    get_cancel_check,
    get_primary_path,
    read_bounded_utf8_file,
    resolve_display_name,
    safe_evidence,
)
from app.models.enums import AssessmentType, InputType, ScannerSource, Severity
from app.scanners.base import BaseScanner, ScannerInput, ScannerResult
from app.schemas.finding import FindingCreateSchema

_MAX_TRAFFIC_BYTES = 10 * 1024 * 1024  # 10 MB
_MAX_ENTRIES = 500

_SENSITIVE_QUERY_RE = re.compile(
    r"(?i)^(password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|token|"
    r"access[_-]?token|refresh[_-]?token|auth|jwt|session[_-]?id)$"
)
_SESSION_COOKIE_RE = re.compile(
    r"(?i)(sess|sid|auth|token|jwt|login|remember|user|connect\.sid|phpsessid|jsessionid)"
)
_VERSION_IN_SERVER_RE = re.compile(r"/\d+\.\d+")
_STACK_TRACE_RE = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"at [A-Za-z0-9_$.]+\([A-Za-z0-9_]+\.java:\d+\)|"
    r"SQLSTATE\[[0-9A-Z]+\]|"
    r"You have an error in your SQL syntax|"
    r"Microsoft OLE DB Provider for SQL Server|"
    r"Fatal error: Uncaught Exception)"
)
_BODY_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("OpenAI-style API Key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Database URI with Credentials", re.compile(r"[a-zA-Z]+://[^/\s:@]+:[^/\s@]+@")),
)
_RAW_REQ_LINE_RE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d\.\d$"
)
_RAW_RESP_LINE_RE = re.compile(r"^HTTP/\d\.\d\s+(\d{3})")


def _headers_list_to_dict(headers: Any) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    if not isinstance(headers, list):
        return result
    for pair in headers:
        if not isinstance(pair, dict):
            continue
        name = str(pair.get("name", "")).strip().lower()
        value = str(pair.get("value", "")).strip()
        if name:
            result.setdefault(name, []).append(value)
    return result


def _parse_har_entries(raw_text: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON syntax in HTTP traffic capture.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("log"), dict):
        raise ValueError("HAR/JSON traffic file must contain a 'log.entries' array.")
    entries = data["log"].get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR/JSON traffic file is missing a valid 'log.entries' array.")

    normalized: list[dict[str, Any]] = []
    for entry in entries[:_MAX_ENTRIES]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        body_text = content.get("text") if isinstance(content.get("text"), str) else ""
        mime_type = str(content.get("mimeType", "")).lower()
        if not mime_type:
            resp_headers = _headers_list_to_dict(resp.get("headers"))
            mime_type = (resp_headers.get("content-type") or [""])[0].lower()
        normalized.append(
            {
                "method": str(req.get("method", "GET")).upper(),
                "url": str(req.get("url", "")).strip(),
                "scheme_explicit": True,
                "request_headers": _headers_list_to_dict(req.get("headers")),
                "status": int(resp.get("status", 0) or 0),
                "response_headers": _headers_list_to_dict(resp.get("headers")),
                "response_body": body_text[:65536],
                "mime_type": mime_type,
            }
        )
    return normalized


def _parse_raw_http_entries(raw_text: str) -> list[dict[str, Any]]:
    """Parse simplified raw HTTP request/response logs (.http, .txt, .log)."""
    lines = raw_text.splitlines()
    entries: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    mode = "none"  # req_headers | resp_headers | resp_body

    def flush() -> None:
        if current is not None:
            current["response_body"] = "\n".join(current.pop("_body_lines", []))[:65536]
            resp_h = current["response_headers"]
            current["mime_type"] = (resp_h.get("content-type") or [""])[0].lower()
            entries.append(current)

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        req_match = _RAW_REQ_LINE_RE.match(line.strip())
        if req_match:
            flush()
            if len(entries) >= _MAX_ENTRIES:
                return entries
            current = {
                "method": req_match.group(1),
                "url": req_match.group(2),
                "scheme_explicit": req_match.group(2).lower().startswith(("http://", "https://")),
                "request_headers": {},
                "status": 0,
                "response_headers": {},
                "_body_lines": [],
            }
            mode = "req_headers"
            continue

        resp_match = _RAW_RESP_LINE_RE.match(line.strip())
        if resp_match:
            if current is None:
                current = {
                    "method": "HTTP",
                    "url": "",
                    "scheme_explicit": False,
                    "request_headers": {},
                    "status": int(resp_match.group(1)),
                    "response_headers": {},
                    "_body_lines": [],
                }
            else:
                current["status"] = int(resp_match.group(1))
            mode = "resp_headers"
            continue

        if current is None:
            continue

        if not line.strip():
            if mode == "resp_headers":
                mode = "resp_body"
            continue

        if mode in {"req_headers", "resp_headers"} and ":" in line:
            name, value = line.split(":", 1)
            target = (
                current["request_headers"]
                if mode == "req_headers"
                else current["response_headers"]
            )
            key = name.strip().lower()
            if key == "host" and mode == "req_headers" and current["url"].startswith("/"):
                current["url"] = f"http://{value.strip()}{current['url']}"
            target.setdefault(key, []).append(value.strip())
        elif mode == "resp_body":
            current["_body_lines"].append(line)

    flush()
    if not entries:
        raise ValueError(
            "No valid HTTP request or response records were found in the uploaded file."
        )
    return entries


def _origin_label(url: str, fallback: str) -> str:
    if not url:
        return fallback
    try:
        parsed = urlsplit(url)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    except Exception:
        pass
    return fallback


class HTTPTrafficAnalyzer(BaseScanner):
    """Static analyzer for uploaded HAR captures and raw HTTP traffic logs."""

    @property
    def module_name(self) -> str:
        return "HTTP Traffic Analyzer"

    @property
    def source(self) -> ScannerSource:
        return ScannerSource.HTTP_ANALYZER

    @property
    def assessment_type(self) -> AssessmentType:
        return AssessmentType.HTTP_ANALYSIS

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({InputType.HTTP_TRAFFIC})

    def is_available(self) -> bool:
        return True

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        start_time = time.monotonic()
        cancel_check = get_cancel_check(scan_input)
        file_path = get_primary_path(scan_input)
        display_name = resolve_display_name(scan_input)
        ext = file_path.suffix.lower()

        raw_text = read_bounded_utf8_file(file_path, max_bytes=_MAX_TRAFFIC_BYTES)
        check_guard(start_time, scan_input.timeout_seconds, cancel_check)

        if ext in {".har", ".json"}:
            entries = _parse_har_entries(raw_text)
        else:
            entries = _parse_raw_http_entries(raw_text)

        if not entries:
            raise ValueError("HTTP traffic record contains zero entries to analyze.")

        findings: list[FindingCreateSchema] = []
        reported_missing_headers: set[tuple[str, str]] = set()

        def emit(
            *,
            title: str,
            severity: Severity,
            category: str,
            description: str,
            component: str,
            evidence: str,
            remediation: str,
        ) -> None:
            findings.append(
                FindingCreateSchema(
                    title=title,
                    severity=severity,
                    category=category,
                    description=description,
                    source=self.source,
                    affected_component=component,
                    evidence=safe_evidence(evidence),
                    remediation=remediation,
                )
            )

        for entry in entries:
            check_guard(start_time, scan_input.timeout_seconds, cancel_check)
            url = entry["url"]
            origin = _origin_label(url, display_name)
            parsed_url = urlsplit(url) if url else None
            path_label = (parsed_url.path if parsed_url and parsed_url.path else "/")
            component = f"{origin}{path_label}"
            req_h: dict[str, list[str]] = entry["request_headers"]
            resp_h: dict[str, list[str]] = entry["response_headers"]
            mime = entry["mime_type"]
            body = entry["response_body"]

            is_http = bool(
                entry.get("scheme_explicit", True)
                and parsed_url
                and parsed_url.scheme.lower() == "http"
            )
            is_https = bool(parsed_url and parsed_url.scheme.lower() == "https")
            has_auth_header = "authorization" in req_h
            has_cookie_header = "cookie" in req_h

            # 1. Plaintext HTTP transport
            if is_http:
                if has_auth_header or has_cookie_header:
                    emit(
                        title="Credentials Sent Over Unencrypted HTTP",
                        severity=Severity.CRITICAL,
                        category="Transport Security",
                        description=(
                            "[Confirmed in traffic record] An Authorization or Cookie header "
                            "was transmitted over plaintext HTTP, exposing credentials to "
                            "interception and session hijacking."
                        ),
                        component=origin,
                        evidence=f"{entry['method']} {origin}{path_label} carried sensitive auth header(s) over http:// (values redacted).",
                        remediation="Enforce HTTPS exclusively, redirect HTTP to HTTPS, and enable HSTS with the Secure cookie attribute.",
                    )
                else:
                    emit(
                        title="Unencrypted HTTP Request Recorded",
                        severity=Severity.MEDIUM,
                        category="Transport Security",
                        description=(
                            "[Confirmed in traffic record] Traffic was sent over plaintext "
                            "HTTP rather than HTTPS."
                        ),
                        component=origin,
                        evidence=f"{entry['method']} {origin}{path_label}",
                        remediation="Serve all endpoints over HTTPS and redirect HTTP requests to HTTPS.",
                    )

            # 2. Sensitive query string parameters (value redacted!)
            if parsed_url and parsed_url.query:
                sensitive_keys = sorted(
                    {
                        key
                        for key, _val in parse_qsl(parsed_url.query, keep_blank_values=False)
                        if _SENSITIVE_QUERY_RE.match(key)
                    }
                )
                if sensitive_keys:
                    emit(
                        title="Sensitive Parameter Exposed in URL Query String",
                        severity=Severity.HIGH,
                        category="Credential Exposure",
                        description=(
                            "[Confirmed in traffic record] One or more credential-like "
                            "parameters appeared in the request URL query string. Query "
                            "parameters are commonly stored in access logs and referrers."
                        ),
                        component=component,
                        evidence=f"Query parameter name(s): {', '.join(sensitive_keys)} (values redacted).",
                        remediation="Send tokens, passwords, and API keys in the request body or Authorization header over HTTPS.",
                    )

            # 3. Missing security response headers (deduped per origin to avoid noise)
            if resp_h:
                is_html = "text/html" in mime
                is_app_resp = is_html or "application/json" in mime
                if is_app_resp and "x-content-type-options" not in resp_h:
                    key = (origin, "x-content-type-options")
                    if key not in reported_missing_headers:
                        reported_missing_headers.add(key)
                        emit(
                            title="Missing X-Content-Type-Options Header",
                            severity=Severity.LOW,
                            category="Security Headers",
                            description=(
                                "[Confirmed in response] The response omitted "
                                "'X-Content-Type-Options: nosniff', allowing some browsers "
                                "to MIME-sniff responses."
                            ),
                            component=origin,
                            evidence=f"Response status {entry['status']} lacked X-Content-Type-Options.",
                            remediation="Add header: X-Content-Type-Options: nosniff.",
                        )

                if is_https and is_app_resp and "strict-transport-security" not in resp_h:
                    key = (origin, "strict-transport-security")
                    if key not in reported_missing_headers:
                        reported_missing_headers.add(key)
                        emit(
                            title="Missing Strict-Transport-Security (HSTS) Header",
                            severity=Severity.MEDIUM,
                            category="Security Headers",
                            description=(
                                "[Confirmed in response] An HTTPS response omitted HSTS, "
                                "leaving browsers vulnerable to SSL-stripping downgrade attacks."
                            ),
                            component=origin,
                            evidence=f"HTTPS response status {entry['status']} lacked Strict-Transport-Security.",
                            remediation="Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                        )

                if is_html:
                    csp = " ".join(resp_h.get("content-security-policy", [])).lower()
                    if not csp:
                        key = (origin, "csp")
                        if key not in reported_missing_headers:
                            reported_missing_headers.add(key)
                            emit(
                                title="Missing Content-Security-Policy (CSP) Header",
                                severity=Severity.MEDIUM,
                                category="Security Headers",
                                description=(
                                    "[Confirmed in response] An HTML response omitted CSP, "
                                    "reducing defense-in-depth against XSS and injection attacks."
                                ),
                                component=origin,
                                evidence=f"HTML response status {entry['status']} lacked Content-Security-Policy.",
                                remediation="Define a strict Content-Security-Policy header restricting script and resource origins.",
                            )
                    if "x-frame-options" not in resp_h and "frame-ancestors" not in csp:
                        key = (origin, "x-frame-options")
                        if key not in reported_missing_headers:
                            reported_missing_headers.add(key)
                            emit(
                                title="Missing Clickjacking Protection Header",
                                severity=Severity.LOW,
                                category="Security Headers",
                                description=(
                                    "[Confirmed in response] An HTML response lacked both "
                                    "'X-Frame-Options' and CSP 'frame-ancestors', increasing "
                                    "risk of clickjacking."
                                ),
                                component=origin,
                                evidence=f"HTML response status {entry['status']} had neither X-Frame-Options nor frame-ancestors.",
                                remediation="Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP 'frame-ancestors'.",
                            )
                    if "referrer-policy" not in resp_h:
                        key = (origin, "referrer-policy")
                        if key not in reported_missing_headers:
                            reported_missing_headers.add(key)
                            emit(
                                title="Missing Referrer-Policy Header",
                                severity=Severity.INFORMATIONAL,
                                category="Security Headers",
                                description=(
                                    "[Confirmed in response] An HTML response omitted "
                                    "'Referrer-Policy'."
                                ),
                                component=origin,
                                evidence=f"HTML response status {entry['status']} lacked Referrer-Policy.",
                                remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                            )

                # 4. Insecure Set-Cookie attributes (cookie VALUE is never logged!)
                for cookie_hdr in resp_h.get("set-cookie", []):
                    parts = [p.strip() for p in cookie_hdr.split(";") if p.strip()]
                    if not parts:
                        continue
                    cookie_name = parts[0].split("=", 1)[0].strip() or "unnamed"
                    attrs = {p.lower().split("=", 1)[0] for p in parts[1:]}
                    samesite_val = ""
                    for p in parts[1:]:
                        if p.lower().startswith("samesite="):
                            samesite_val = p.split("=", 1)[1].strip().lower()
                    is_session_like = bool(_SESSION_COOKIE_RE.search(cookie_name))
                    is_csrf_like = "csrf" in cookie_name.lower() or "xsrf" in cookie_name.lower()

                    missing_flags: list[str] = []
                    if "httponly" not in attrs and is_session_like and not is_csrf_like:
                        missing_flags.append("HttpOnly")
                    if "secure" not in attrs and (is_https or is_session_like):
                        missing_flags.append("Secure")
                    if "samesite" not in attrs and is_session_like:
                        missing_flags.append("SameSite")
                    if samesite_val == "none" and "secure" not in attrs:
                        missing_flags.append("Secure (required for SameSite=None)")

                    if missing_flags:
                        emit(
                            title=f"Insecure Cookie Attributes on '{cookie_name}'",
                            severity=Severity.HIGH if is_session_like else Severity.MEDIUM,
                            category="Cookie Security",
                            description=(
                                f"[Confirmed in response] Cookie '{cookie_name}' is missing "
                                f"security flag(s): {', '.join(missing_flags)}."
                            ),
                            component=origin,
                            evidence=f"Cookie name='{cookie_name}'; missing={', '.join(missing_flags)} (value redacted).",
                            remediation="Set HttpOnly, Secure, and SameSite=Lax (or Strict) on session and sensitive cookies.",
                        )

                # 5. Permissive CORS headers
                acao = (resp_h.get("access-control-allow-origin") or [""])[0].strip()
                acac = (resp_h.get("access-control-allow-credentials") or [""])[0].strip().lower()
                if acao == "*" and acac == "true":
                    emit(
                        title="Wildcard CORS Combined with Credentials",
                        severity=Severity.HIGH,
                        category="CORS Misconfiguration",
                        description=(
                            "[Confirmed in response] The response sends wildcard "
                            "'Access-Control-Allow-Origin: *' together with "
                            "'Access-Control-Allow-Credentials: true'."
                        ),
                        component=origin,
                        evidence="ACAO: *; ACAC: true",
                        remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.",
                    )
                elif acao == "*":
                    emit(
                        title="Permissive Wildcard CORS Origin",
                        severity=Severity.LOW,
                        category="CORS Misconfiguration (Potential)",
                        description=(
                            "[Potential weakness] The response allows requests from any "
                            "origin via 'Access-Control-Allow-Origin: *'. Safe only for "
                            "intentionally public non-sensitive resources."
                        ),
                        component=origin,
                        evidence="Access-Control-Allow-Origin: *",
                        remediation="If the endpoint serves private or authenticated data, replace '*' with an explicit origin allowlist.",
                    )

                # 6. Server / X-Powered-By version disclosure
                for hdr_name in ("server", "x-powered-by"):
                    for val in resp_h.get(hdr_name, []):
                        if hdr_name == "x-powered-by" or _VERSION_IN_SERVER_RE.search(val):
                            emit(
                                title=f"Server Technology Disclosure via '{hdr_name}' Header",
                                severity=Severity.INFORMATIONAL,
                                category="Information Disclosure",
                                description=(
                                    "[Confirmed in response] Response headers expose backend "
                                    "server software or version details, aiding reconnaissance."
                                ),
                                component=origin,
                                evidence=f"{hdr_name}: {val}",
                                remediation=f"Suppress or minimize the '{hdr_name}' header at the web server or proxy layer.",
                            )

            # 7. Response body checks (stack traces & secret leaks, redacted!)
            if body:
                if _STACK_TRACE_RE.search(body):
                    emit(
                        title="Verbose Error or Stack Trace Exposed in Response",
                        severity=Severity.MEDIUM,
                        category="Information Disclosure",
                        description=(
                            "[Confirmed in response] The HTTP response body contains a "
                            "framework stack trace or database error indicator."
                        ),
                        component=component,
                        evidence="Matched stack-trace / database-error signature in response body.",
                        remediation="Disable verbose error output in production and return generic client-safe error responses.",
                    )
                for secret_label, pattern in _BODY_SECRET_PATTERNS:
                    if pattern.search(body):
                        emit(
                            title=f"Potential {secret_label} Exposed in Response Body",
                            severity=Severity.HIGH,
                            category="Secret Exposure",
                            description=(
                                f"[Confirmed pattern match] The response body matched a "
                                f"high-confidence pattern for '{secret_label}'. The actual "
                                "value has been redacted."
                            ),
                            component=component,
                            evidence=f"Pattern matched: {secret_label} (value strictly redacted).",
                            remediation="Revoke and rotate the exposed credential immediately and ensure secrets are never returned in HTTP responses.",
                        )

        return ScannerResult(
            source=self.source,
            findings=findings,
            raw_summary={
                "entries_inspected": len(entries),
                "format": "har_json" if ext in {".har", ".json"} else "raw_http",
                "findings_emitted": len(findings),
            },
            logs=[
                f"Parsed {len(entries)} HTTP traffic record(s) from '{display_name}'.",
                f"Generated {len(findings)} raw HTTP traffic finding(s) prior to deduplication.",
            ],
        )

"""Pure-Python Configuration Security Analyzer.

Supported formats:
- Structured: ``.json``, ``.yaml``, ``.yml``, ``.toml``, ``.ini``, ``.cfg``, ``.xml``
- Sample env files: ``.env.example``, ``.env.sample``
- Web server configs: ``.conf``, ``.nginx``, ``.htaccess``

Unknown configuration keys are strictly ignored to avoid false positives.
XML ``<!DOCTYPE`` / ``<!ENTITY`` declarations are rejected to prevent XXE.
Actual secret values are NEVER persisted in findings, evidence, or logs.
"""

from __future__ import annotations

import configparser
import json
import re
import time
import tomllib
import xml.etree.ElementTree as ET
from typing import Any

import yaml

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

_MAX_CONFIG_BYTES = 2 * 1024 * 1024  # 2 MB
_TRUE_STRINGS = frozenset({"true", "1", "yes", "on", "enabled"})
_FALSE_STRINGS = frozenset({"false", "0", "no", "off", "disabled"})
_PLACEHOLDER_VALUES = frozenset(
    {
        "",
        "changeme",
        "change_me",
        "replace_me",
        "replace-me",
        "your-secret-here",
        "your_secret_here",
        "your-api-key",
        "example",
        "placeholder",
        "none",
        "null",
        "***",
        "xxx",
    }
)

_DEBUG_KEYS = frozenset(
    {"debug", "app_debug", "flask_debug", "fastapi_debug", "django_debug", "dev_mode", "display_errors", "expose_errors"}
)
_SECRET_KEYS = frozenset(
    {
        "secret",
        "secret_key",
        "jwt_secret",
        "jwt_secret_key",
        "api_key",
        "apikey",
        "password",
        "db_password",
        "database_password",
        "private_key",
        "access_token",
        "auth_token",
        "client_secret",
        "mongodb_uri",
        "database_url",
    }
)
_SECURE_COOKIE_FALSE_KEYS = frozenset(
    {
        "session_cookie_secure",
        "cookie_secure",
        "auth_cookie_secure",
        "csrf_cookie_secure",
        "session_cookie_httponly",
        "cookie_httponly",
        "csrf_enabled",
        "wtf_csrf_enabled",
    }
)
_SSL_VERIFY_FALSE_KEYS = frozenset(
    {"ssl_verify", "verify_ssl", "tls_verify", "reject_unauthorized", "verify_tls"}
)
_SSL_SKIP_TRUE_KEYS = frozenset({"insecure_skip_verify", "allow_insecure_tls"})
_CORS_ALLOW_ALL_KEYS = frozenset(
    {"cors_allow_all_origins", "cors_allow_all", "allow_all_origins"}
)
_CORS_ORIGINS_KEYS = frozenset(
    {"cors_origins", "allowed_origins", "access_control_allow_origin", "cors_allowed_origins"}
)
_CORS_CREDS_KEYS = frozenset({"cors_allow_credentials", "allow_credentials"})
_ALLOWED_HOSTS_KEYS = frozenset({"allowed_hosts"})
_TLS_VERSION_KEYS = frozenset({"min_tls_version", "tls_version", "ssl_protocol", "ssl_protocols"})

_DEPRECATED_TLS_RE = re.compile(r"(?i)\b(sslv2|sslv3|tlsv1(?:\.0|\.1)?)\b(?!\.\d)")
_EMBEDDED_URI_CREDS_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@")
_HIGH_CONF_SECRET_RE = re.compile(
    r"(\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_\-]{16,}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)"
)


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(".", "_")


def _flatten_mapping(obj: Any, prefix: str = "") -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            full_key = f"{prefix}.{key_str}" if prefix else key_str
            if isinstance(v, dict):
                pairs.extend(_flatten_mapping(v, full_key))
            else:
                pairs.append((full_key, v))
    return pairs


def _is_true(val: Any) -> bool:
    if isinstance(val, bool):
        return val is True
    return str(val).strip().lower() in _TRUE_STRINGS


def _is_false(val: Any) -> bool:
    if isinstance(val, bool):
        return val is False
    return str(val).strip().lower() in _FALSE_STRINGS


def _is_placeholder(val: str) -> bool:
    cleaned = val.strip().strip('"').strip("'").lower()
    if cleaned in _PLACEHOLDER_VALUES:
        return True
    if cleaned.startswith(("<", "${", "{{", "changeme", "your_", "your-", "example_")):
        return True
    return False


def _parse_env_lines(raw_text: str) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        pairs.append((k.strip(), v.strip().strip('"').strip("'")))
    return pairs


def _parse_structured_config(raw_text: str, ext: str, display_name: str) -> list[tuple[str, Any]]:
    lower_name = display_name.lower()
    if lower_name in {".env.example", ".env.sample"}:
        return _parse_env_lines(raw_text)
    if ext == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON syntax in configuration file.") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON configuration root must be an object.")
        return _flatten_mapping(data)
    if ext in {".yaml", ".yml"}:
        try:
            data = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ValueError("Invalid YAML syntax in configuration file.") from exc
        if not isinstance(data, dict):
            raise ValueError("YAML configuration root must be a mapping.")
        return _flatten_mapping(data)
    if ext == ".toml":
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError("Invalid TOML syntax in configuration file.") from exc
        return _flatten_mapping(data)
    if ext in {".ini", ".cfg"}:
        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(raw_text)
        except configparser.Error as exc:
            raise ValueError("Invalid INI/CFG syntax in configuration file.") from exc
        pairs: list[tuple[str, Any]] = []
        for section in parser.sections():
            for k, v in parser.items(section):
                pairs.append((f"{section}.{k}", v))
        return pairs
    if ext == ".xml":
        lowered = raw_text.lower()
        if "<!doctype" in lowered or "<!entity" in lowered:
            raise ValueError(
                "XML configuration containing DOCTYPE or ENTITY declarations is rejected for XXE safety."
            )
        try:
            root = ET.fromstring(raw_text)
        except ET.ParseError as exc:
            raise ValueError("Invalid XML syntax in configuration file.") from exc
        pairs = []
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            if elem.text and elem.text.strip():
                pairs.append((tag, elem.text.strip()))
            for attr_k, attr_v in elem.attrib.items():
                pairs.append((f"{tag}.{attr_k}", attr_v))
        return pairs
    return []


class ConfigurationAnalyzer(BaseScanner):
    """Static security analyzer for application and web-server config files."""

    @property
    def module_name(self) -> str:
        return "Configuration Analyzer"

    @property
    def source(self) -> ScannerSource:
        return ScannerSource.CONFIG_ANALYZER

    @property
    def assessment_type(self) -> AssessmentType:
        return AssessmentType.CONFIG_AUDIT

    @property
    def supported_input_types(self) -> frozenset[InputType]:
        return frozenset({InputType.CONFIG_FILE})

    def is_available(self) -> bool:
        return True

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        start_time = time.monotonic()
        cancel_check = get_cancel_check(scan_input)
        file_path = get_primary_path(scan_input)
        display_name = resolve_display_name(scan_input)
        ext = file_path.suffix.lower()
        is_sample_env = display_name.lower() in {".env.example", ".env.sample"}

        raw_text = read_bounded_utf8_file(file_path, max_bytes=_MAX_CONFIG_BYTES)
        check_guard(start_time, scan_input.timeout_seconds, cancel_check)

        findings: list[FindingCreateSchema] = []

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

        is_server_conf = ext in {".conf", ".nginx", ".htaccess"} or display_name.lower() == ".htaccess"
        if is_server_conf:
            self._analyze_server_config(raw_text, display_name, emit)
        else:
            pairs = _parse_structured_config(raw_text, ext, display_name)
            self._analyze_key_value_pairs(pairs, display_name, is_sample_env, emit)

        check_guard(start_time, scan_input.timeout_seconds, cancel_check)

        return ScannerResult(
            source=self.source,
            findings=findings,
            raw_summary={
                "format": "server_config" if is_server_conf else (ext.lstrip(".") or "env_sample"),
                "findings_emitted": len(findings),
            },
            logs=[
                f"Analyzed configuration file '{display_name}'.",
                f"Generated {len(findings)} raw configuration finding(s) prior to deduplication.",
            ],
        )

    def _analyze_key_value_pairs(
        self,
        pairs: list[tuple[str, Any]],
        display_name: str,
        is_sample_env: bool,
        emit,
    ) -> None:
        cors_wildcard = False
        cors_credentials = False

        for full_key, raw_val in pairs:
            leaf = _normalize_key(full_key.split(".")[-1])
            val_str = str(raw_val).strip()

            # 1. Debug mode enabled
            if leaf in _DEBUG_KEYS and _is_true(raw_val):
                emit(
                    title=f"Debug Mode Enabled ({full_key})",
                    severity=Severity.LOW if is_sample_env else Severity.HIGH,
                    category="Debug / Error Handling",
                    description=(
                        "[Confirmed in config] Debug or verbose error setting is enabled. "
                        + (
                            "Because this is a sample env file, ensure production overrides it to false."
                            if is_sample_env
                            else "Debug mode exposes stack traces, internals, and sometimes interactive consoles."
                        )
                    ),
                    component=f"{display_name}:{full_key}",
                    evidence=f"{full_key} = {val_str}",
                    remediation=f"Set '{full_key}' to false in production environments.",
                )

            # 2. Allowed hosts wildcard
            elif leaf in _ALLOWED_HOSTS_KEYS:
                if val_str == "*" or (isinstance(raw_val, list) and "*" in [str(x).strip() for x in raw_val]):
                    emit(
                        title=f"Wildcard Allowed Hosts Configured ({full_key})",
                        severity=Severity.MEDIUM,
                        category="Host Header Security",
                        description=(
                            "[Confirmed in config] Wildcard '*' allows arbitrary Host "
                            "headers, increasing risk of Host-header injection and cache poisoning."
                        ),
                        component=f"{display_name}:{full_key}",
                        evidence=f"{full_key} permits '*'",
                        remediation="Restrict allowed hosts to explicit production domain names.",
                    )

            # 3. CORS checks
            elif leaf in _CORS_ALLOW_ALL_KEYS and _is_true(raw_val):
                cors_wildcard = True
            elif leaf in _CORS_ORIGINS_KEYS:
                if val_str == "*" or (isinstance(raw_val, list) and "*" in [str(x).strip() for x in raw_val]):
                    cors_wildcard = True
            elif leaf in _CORS_CREDS_KEYS and _is_true(raw_val):
                cors_credentials = True

            # 4. Insecure cookie / session / CSRF flags
            elif leaf in _SECURE_COOKIE_FALSE_KEYS and _is_false(raw_val):
                emit(
                    title=f"Insecure Session/Cookie Setting ({full_key})",
                    severity=Severity.MEDIUM,
                    category="Session & Cookie Security",
                    description=(
                        f"[Confirmed in config] Security protection '{full_key}' is "
                        "explicitly disabled."
                    ),
                    component=f"{display_name}:{full_key}",
                    evidence=f"{full_key} = {val_str}",
                    remediation=f"Set '{full_key}' to true in production.",
                )

            # 5. TLS / SSL verification disabled
            elif (leaf in _SSL_VERIFY_FALSE_KEYS and _is_false(raw_val)) or (
                leaf in _SSL_SKIP_TRUE_KEYS and _is_true(raw_val)
            ):
                emit(
                    title=f"TLS Certificate Verification Disabled ({full_key})",
                    severity=Severity.HIGH,
                    category="Transport Security",
                    description=(
                        "[Confirmed in config] Disabling TLS verification exposes "
                        "outbound connections to man-in-the-middle attacks."
                    ),
                    component=f"{display_name}:{full_key}",
                    evidence=f"{full_key} = {val_str}",
                    remediation="Re-enable strict TLS certificate verification using trusted CA certificates.",
                )

            # 6. Deprecated TLS protocol versions
            elif leaf in _TLS_VERSION_KEYS and _DEPRECATED_TLS_RE.search(val_str):
                emit(
                    title=f"Deprecated TLS/SSL Protocol Configured ({full_key})",
                    severity=Severity.HIGH,
                    category="Transport Security",
                    description=(
                        "[Confirmed in config] Deprecated protocol (SSLv2/SSLv3/TLS 1.0/TLS 1.1) "
                        "is enabled, exposing connections to known cryptographic weaknesses."
                    ),
                    component=f"{display_name}:{full_key}",
                    evidence=f"{full_key} references deprecated protocol version.",
                    remediation="Enforce TLSv1.2 and TLSv1.3 exclusively.",
                )

            # 7. Hardcoded secret / credential detection (NEVER stores actual secret!)
            elif leaf in _SECRET_KEYS and val_str:
                if _HIGH_CONF_SECRET_RE.search(val_str) or _EMBEDDED_URI_CREDS_RE.match(val_str):
                    emit(
                        title=f"Hardcoded Secret or Credential Detected ({full_key})",
                        severity=Severity.HIGH,
                        category="Secret Exposure",
                        description=(
                            "[Confirmed pattern match] A credential or high-confidence secret "
                            "pattern is embedded directly in the configuration file. The value "
                            "has been redacted and is not stored."
                        ),
                        component=f"{display_name}:{full_key}",
                        evidence=f"Key '{full_key}' contains embedded credential (value strictly redacted).",
                        remediation="Rotate the exposed credential and inject secrets via environment variables or a secrets manager.",
                    )
                elif not is_sample_env and not _is_placeholder(val_str) and len(val_str) >= 6:
                    emit(
                        title=f"Hardcoded Value Assigned to Sensitive Key ({full_key})",
                        severity=Severity.MEDIUM,
                        category="Secret Exposure (Potential)",
                        description=(
                            "[Potential weakness] A non-placeholder value is hardcoded for "
                            "a sensitive configuration key. Verify whether it is a real "
                            "credential; the value itself has been redacted."
                        ),
                        component=f"{display_name}:{full_key}",
                        evidence=f"Key '{full_key}' has a hardcoded value (length={len(val_str)}, value redacted).",
                        remediation="Move secrets out of committed configuration files into runtime environment variables.",
                    )

        if cors_wildcard and cors_credentials:
            emit(
                title="Wildcard CORS Allowed Together with Credentials",
                severity=Severity.HIGH,
                category="CORS Misconfiguration",
                description=(
                    "[Confirmed in config] Configuration allows wildcard CORS origins "
                    "while also enabling credentials."
                ),
                component=display_name,
                evidence="Wildcard origin '*' combined with allow_credentials=true.",
                remediation="Replace wildcard '*' with an explicit allowlist of trusted origins.",
            )
        elif cors_wildcard:
            emit(
                title="Wildcard CORS Origins Configured",
                severity=Severity.LOW,
                category="CORS Misconfiguration (Potential)",
                description=(
                    "[Potential weakness] CORS permits any origin ('*'). Confirm this "
                    "service does not expose authenticated or private data."
                ),
                component=display_name,
                evidence="CORS configured with wildcard origin '*'.",
                remediation="Restrict CORS origins to trusted frontend domains.",
            )

    def _analyze_server_config(self, raw_text: str, display_name: str, emit) -> None:
        # Strip comment lines first to avoid false positives on commented-out examples.
        active_lines = [
            line.strip()
            for line in raw_text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        active_text = "\n".join(active_lines)

        if re.search(r"(?i)\bautoindex\s+on\s*;", active_text) or re.search(
            r"(?i)\boptions\s+(?:[^\n]*\s+)?\+?indexes\b", active_text
        ):
            emit(
                title="Directory Listing Enabled",
                severity=Severity.MEDIUM,
                category="Information Disclosure",
                description=(
                    "[Confirmed in config] Web server directory listing is enabled, "
                    "allowing visitors to browse files without an index page."
                ),
                component=display_name,
                evidence="Directive enables autoindex / Options Indexes.",
                remediation="Disable directory listing ('autoindex off;' or 'Options -Indexes').",
            )

        if re.search(r"(?i)\bserver_tokens\s+on\s*;", active_text) or re.search(
            r"(?i)\bservertokens\s+full\b", active_text
        ) or re.search(r"(?i)\bserversignature\s+on\b", active_text):
            emit(
                title="Verbose Web Server Version Tokens Enabled",
                severity=Severity.LOW,
                category="Information Disclosure",
                description=(
                    "[Confirmed in config] Server configuration exposes detailed version "
                    "information in HTTP headers or error pages."
                ),
                component=display_name,
                evidence="Directive enables server_tokens / ServerTokens Full / ServerSignature On.",
                remediation="Set 'server_tokens off;' (Nginx) or 'ServerTokens Prod' and 'ServerSignature Off' (Apache).",
            )

        ssl_proto_match = re.search(r"(?i)\bssl_protocols\s+([^;\n]+)", active_text)
        if ssl_proto_match and _DEPRECATED_TLS_RE.search(ssl_proto_match.group(1)):
            emit(
                title="Deprecated TLS/SSL Protocols Enabled",
                severity=Severity.HIGH,
                category="Transport Security",
                description=(
                    "[Confirmed in config] Deprecated SSL/TLS protocol versions are "
                    "enabled in web server configuration."
                ),
                component=display_name,
                evidence=f"ssl_protocols includes deprecated protocol.",
                remediation="Set 'ssl_protocols TLSv1.2 TLSv1.3;'.",
            )

        if re.search(r"(?i)add_header\s+access-control-allow-origin\s+[\"']?\*[\"']?", active_text):
            has_creds = bool(
                re.search(
                    r"(?i)add_header\s+access-control-allow-credentials\s+[\"']?true[\"']?",
                    active_text,
                )
            )
            emit(
                title=(
                    "Wildcard CORS with Credentials in Web Server Config"
                    if has_creds
                    else "Wildcard CORS Header in Web Server Config"
                ),
                severity=Severity.HIGH if has_creds else Severity.LOW,
                category="CORS Misconfiguration",
                description=(
                    "[Confirmed in config] Web server configuration emits "
                    "'Access-Control-Allow-Origin: *'."
                ),
                component=display_name,
                evidence="add_header Access-Control-Allow-Origin *",
                remediation="Replace wildcard '*' with an explicit trusted origin allowlist.",
            )

        if re.search(r"(?i)\bserver\s*\{", active_text):
            missing_hdrs: list[str] = []
            for hdr in ("x-content-type-options", "x-frame-options", "strict-transport-security"):
                if hdr not in active_text.lower():
                    missing_hdrs.append(hdr)
            if missing_hdrs:
                emit(
                    title="Recommended Security Headers Missing from Server Block",
                    severity=Severity.LOW,
                    category="Security Headers (Hardening)",
                    description=(
                        "[Potential hardening gap] The Nginx server block does not explicitly "
                        f"configure: {', '.join(missing_hdrs)}. Verify if these headers are "
                        "applied by the upstream application or reverse proxy."
                    ),
                    component=display_name,
                    evidence=f"Not found in server block: {', '.join(missing_hdrs)}",
                    remediation="Add recommended security headers (X-Content-Type-Options, X-Frame-Options, Strict-Transport-Security) to HTTPS server blocks.",
                )

"""Pure-Python API Security Analyzer for OpenAPI 3.x and Swagger 2.0 specs.

Distinguishes clearly between:
- Confirmed specification weaknesses (e.g., plaintext ``http://`` server URLs,
  credentials in query/path parameters, explicit ``security: []`` overrides).
- Potential weaknesses requiring manual review (e.g., sensitive schema fields).
- Missing documentation (e.g., absent ``securitySchemes`` or ``429`` responses),
  explicitly noting that static spec review cannot confirm runtime enforcement.

Zero external network access and zero code execution.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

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

_MAX_SPEC_BYTES = 5 * 1024 * 1024  # 5 MB
_MAX_SCHEMA_DEPTH = 6
_MAX_RATE_LIMIT_WARNINGS = 5
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_MUTATING_METHODS = frozenset({"post", "put", "patch", "delete"})

_PUBLIC_PATH_PREFIXES = (
    "/health",
    "/ready",
    "/live",
    "/status",
    "/ping",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi",
)
_AUTH_PATH_KEYWORDS = ("/login", "/signin", "/register", "/signup", "/token", "/auth", "/oauth")
_DEBUG_SEGMENTS = frozenset(
    {"debug", "internal", "trace", "phpinfo", "actuator", "swagger-ui", "graphiql"}
)
_PRIVILEGED_SEGMENTS = frozenset(
    {"admin", "administrator", "manage", "console", "superuser"}
)
_PATH_VAR_RE = re.compile(r"\{([^{}]+)\}")
_ID_PARAM_RE = re.compile(r"(?i)(?:^id$|id$|uuid$)")
_STRING_CONSTRAINT_KEYS = ("maxLength", "pattern", "format", "enum", "const")
_MAX_SCHEMA_HARDENING_WARNINGS = 20
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)^(password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|token|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|ssn|credit[_-]?card|card[_-]?number|cvv)$"
)
_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)^(password|password_hash|passwd|pwd|secret|client_secret|api[_-]?key|"
    r"private[_-]?key|ssn|credit[_-]?card|card_number|cvv|salt)$"
)


def _is_localhost_host(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except Exception:
        return False
    return host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local")


def _is_public_or_auth_path(path_key: str) -> bool:
    lowered = path_key.lower()
    return lowered.startswith(_PUBLIC_PATH_PREFIXES) or any(
        kw in lowered for kw in _AUTH_PATH_KEYWORDS
    )


def _parse_spec(raw_text: str, ext: str) -> dict[str, Any]:
    if ext == ".json":
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON syntax in OpenAPI/Swagger specification.") from exc
    else:
        try:
            data = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ValueError("Invalid YAML syntax in OpenAPI/Swagger specification.") from exc

    if not isinstance(data, dict):
        raise ValueError("API specification root must be a JSON/YAML object.")
    if "openapi" not in data and "swagger" not in data:
        raise ValueError(
            "Document is missing an 'openapi' (3.x) or 'swagger' (2.0) version field."
        )
    if not isinstance(data.get("paths"), dict):
        raise ValueError("API specification must include a 'paths' object.")
    return data


def _resolve_ref(spec: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        return None
    node: Any = spec
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, dict) else None


def _resolve_local_object(
    spec: dict[str, Any],
    obj: Any,
    *,
    depth: int = 0,
    seen_refs: set[str] | None = None,
) -> dict[str, Any] | None:
    """Resolve local ``#/`` ``$ref`` pointers within bounded depth; ignores remote refs."""
    if depth > _MAX_SCHEMA_DEPTH or not isinstance(obj, dict):
        return None
    ref = obj.get("$ref")
    if not isinstance(ref, str):
        return obj
    if not ref.startswith("#/"):
        return None
    visited = seen_refs if seen_refs is not None else set()
    if ref in visited:
        return None
    visited.add(ref)
    resolved = _resolve_ref(spec, ref)
    if resolved is None:
        return None
    return _resolve_local_object(spec, resolved, depth=depth + 1, seen_refs=visited)


def _extract_security_scheme_names(requirements: Any) -> list[str]:
    if not isinstance(requirements, list):
        return []
    names: set[str] = set()
    for req in requirements:
        if isinstance(req, dict):
            for key in req.keys():
                if isinstance(key, str) and key.strip():
                    names.add(key.strip())
    return sorted(names)


def _has_scoped_security(requirements: Any) -> bool:
    if not isinstance(requirements, list):
        return False
    for req in requirements:
        if not isinstance(req, dict):
            continue
        for scopes in req.values():
            if isinstance(scopes, list) and any(str(s).strip() for s in scopes):
                return True
    return False


def _collect_sensitive_schema_fields(
    spec: dict[str, Any],
    schema: Any,
    *,
    depth: int = 0,
    seen_refs: set[str] | None = None,
) -> list[str]:
    if depth > _MAX_SCHEMA_DEPTH or not isinstance(schema, dict):
        return []
    visited = seen_refs if seen_refs is not None else set()
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in visited:
            return []
        visited.add(ref)
        resolved = _resolve_ref(spec, ref)
        return (
            _collect_sensitive_schema_fields(
                spec, resolved, depth=depth + 1, seen_refs=visited
            )
            if resolved
            else []
        )

    hits: list[str] = []
    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            if isinstance(prop_name, str) and _SENSITIVE_FIELD_RE.match(prop_name):
                hits.append(prop_name)
            hits.extend(
                _collect_sensitive_schema_fields(
                    spec, prop_schema, depth=depth + 1, seen_refs=visited
                )
            )
    items = schema.get("items")
    if isinstance(items, dict):
        hits.extend(
            _collect_sensitive_schema_fields(
                spec, items, depth=depth + 1, seen_refs=visited
            )
        )
    for combiner in ("allOf", "oneOf", "anyOf"):
        members = schema.get(combiner)
        if isinstance(members, list):
            for member in members:
                hits.extend(
                    _collect_sensitive_schema_fields(
                        spec, member, depth=depth + 1, seen_refs=visited
                    )
                )
    return hits


class APISecurityAnalyzer(BaseScanner):
    """Static security analyzer for uploaded OpenAPI/Swagger specifications."""

    @property
    def module_name(self) -> str:
        return "API Security Analyzer"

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
        return True

    def execute(self, scan_input: ScannerInput) -> ScannerResult:
        start_time = time.monotonic()
        cancel_check = get_cancel_check(scan_input)
        file_path = get_primary_path(scan_input)
        display_name = resolve_display_name(scan_input)

        raw_text = read_bounded_utf8_file(file_path, max_bytes=_MAX_SPEC_BYTES)
        check_guard(start_time, scan_input.timeout_seconds, cancel_check)

        spec = _parse_spec(raw_text, file_path.suffix.lower())
        is_oas3 = "openapi" in spec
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

        # 1. Server URL transport checks (Confirmed spec declaration)
        if is_oas3:
            servers = spec.get("servers")
            if isinstance(servers, list):
                for server in servers:
                    if not isinstance(server, dict):
                        continue
                    url = str(server.get("url", "")).strip()
                    if url.lower().startswith("http://"):
                        is_local = _is_localhost_host(url)
                        emit(
                            title=(
                                "Insecure Local HTTP Server Declared"
                                if is_local
                                else "Insecure HTTP Server URL Declared"
                            ),
                            severity=Severity.LOW if is_local else Severity.HIGH,
                            category="Transport Security",
                            description=(
                                "[Confirmed in specification] The API server URL uses "
                                "unencrypted HTTP instead of HTTPS. "
                                + (
                                    "Localhost URLs may be intentional for development, "
                                    "but production deployments must require HTTPS."
                                    if is_local
                                    else "Credentials, tokens, and payloads sent over HTTP "
                                    "can be intercepted or tampered with in transit."
                                )
                            ),
                            component=f"{display_name}:servers",
                            evidence=f"Server URL: {url}",
                            remediation="Use https:// URLs for all non-local API server declarations and enforce TLS with HSTS.",
                        )
        else:
            schemes = spec.get("schemes")
            if isinstance(schemes, list) and any(
                str(s).lower() == "http" for s in schemes
            ):
                emit(
                    title="Plaintext HTTP Scheme Enabled in Swagger Specification",
                    severity=Severity.HIGH,
                    category="Transport Security",
                    description=(
                        "[Confirmed in specification] The Swagger 2.0 'schemes' list "
                        "permits unencrypted 'http' traffic alongside or instead of 'https'."
                    ),
                    component=f"{display_name}:schemes",
                    evidence=f"schemes: {schemes}",
                    remediation="Remove 'http' from 'schemes' and require 'https' exclusively.",
                )

        # 2. Security schemes & global security checks (Missing documentation vs confirmed weakness)
        if is_oas3:
            components = spec.get("components")
            sec_schemes = (
                components.get("securitySchemes")
                if isinstance(components, dict)
                and isinstance(components.get("securitySchemes"), dict)
                else {}
            )
        else:
            sec_schemes = (
                spec.get("securityDefinitions")
                if isinstance(spec.get("securityDefinitions"), dict)
                else {}
            )

        global_security = spec.get("security")
        has_global_security = isinstance(global_security, list) and len(global_security) > 0

        if not sec_schemes:
            emit(
                title="No Security Schemes Documented",
                severity=Severity.MEDIUM,
                category="API Authentication (Documentation)",
                description=(
                    "[Missing documentation] The specification does not define any "
                    "securitySchemes / securityDefinitions. Note: static specification "
                    "analysis cannot confirm whether runtime authentication is missing; "
                    "verify enforcement on the live API."
                ),
                component=f"{display_name}:securitySchemes",
                evidence="components.securitySchemes / securityDefinitions is empty or absent.",
                remediation="Document the API's authentication mechanism (e.g., Bearer JWT, OAuth 2.0, or header API key) and apply it via global or operation-level 'security' rules.",
            )
        elif not has_global_security:
            emit(
                title="Global Security Requirement Not Documented",
                severity=Severity.LOW,
                category="API Authentication (Documentation)",
                description=(
                    "[Missing documentation] Security schemes are defined, but no "
                    "top-level 'security' requirement is declared. Operations without "
                    "explicit 'security' fields appear unprotected in documentation. "
                    "Verify actual runtime enforcement."
                ),
                component=f"{display_name}:security",
                evidence=f"Defined schemes: {', '.join(sorted(sec_schemes.keys()))}; global 'security' omitted.",
                remediation="Declare a top-level 'security' requirement and explicitly override only intentionally public routes.",
            )

        # 3. Inspect individual security scheme definitions
        for scheme_name, scheme in sec_schemes.items():
            if not isinstance(scheme, dict):
                continue
            scheme_type = str(scheme.get("type", "")).lower()
            if scheme_type == "http" and str(scheme.get("scheme", "")).lower() == "basic":
                emit(
                    title=f"HTTP Basic Authentication Scheme ({scheme_name})",
                    severity=Severity.MEDIUM,
                    category="API Authentication",
                    description=(
                        "[Confirmed in specification] The API documents HTTP Basic "
                        "authentication, which sends base64-encoded credentials on every "
                        "request and lacks native token expiry or revocation."
                    ),
                    component=f"{display_name}:securitySchemes/{scheme_name}",
                    evidence=f"type=http, scheme=basic",
                    remediation="Prefer short-lived Bearer tokens (OAuth 2.0 / JWT) over HTTP Basic auth, and always require HTTPS.",
                )
            elif (
                scheme_type in {"apikey", "api_key"}
                and str(scheme.get("in", "")).lower() == "query"
            ):
                emit(
                    title=f"API Key Passed in Query String ({scheme_name})",
                    severity=Severity.MEDIUM,
                    category="Credential Exposure",
                    description=(
                        "[Confirmed in specification] This API key scheme accepts keys "
                        "in URL query parameters, which are frequently recorded in web "
                        "server access logs, proxy logs, and browser history."
                    ),
                    component=f"{display_name}:securitySchemes/{scheme_name}",
                    evidence=f"in=query, name={scheme.get('name', '')}",
                    remediation="Pass API keys via an HTTP request header (e.g., Authorization or X-API-Key) instead of URL query parameters.",
                )

        # 4. Path & operation checks
        paths = spec["paths"]
        rate_limit_warnings = 0
        schema_hardening_warnings = 0
        inherited_global_ops = 0
        global_scheme_names = _extract_security_scheme_names(global_security) if has_global_security else []

        for path_key, path_item in paths.items():
            check_guard(start_time, scan_input.timeout_seconds, cancel_check)
            if not isinstance(path_item, dict):
                continue
            path_str = str(path_key)
            segments = {seg.lower() for seg in path_str.split("/") if seg}
            matched_debug = sorted(segments & _DEBUG_SEGMENTS)
            matched_privileged = sorted(segments & _PRIVILEGED_SEGMENTS)
            path_template_vars = [
                v.strip() for v in _PATH_VAR_RE.findall(path_str) if v.strip()
            ]
            if matched_debug:
                emit(
                    title="Potential Debug or Internal Endpoint Documented",
                    severity=Severity.LOW,
                    category="Attack Surface",
                    description=(
                        "[Potential risk] The API specification documents a path segment "
                        "associated with debug, trace, or internal tooling. Confirm this "
                        "endpoint is disabled or strictly access-controlled in production."
                    ),
                    component=f"{display_name}:{path_key}",
                    evidence=f"Matched path segment(s): {', '.join(matched_debug)}",
                    remediation="Remove debug/internal endpoints from production builds and public OpenAPI specifications.",
                )

            path_params = (
                path_item.get("parameters")
                if isinstance(path_item.get("parameters"), list)
                else []
            )
            for method, operation in path_item.items():
                method_l = str(method).lower()
                if method_l not in _HTTP_METHODS or not isinstance(operation, dict):
                    continue
                op_ref = f"{method_l.upper()} {path_key}"

                # Track effective security requirement respecting OpenAPI global inheritance.
                if "security" in operation and isinstance(operation["security"], list):
                    effective_security = operation["security"]
                elif has_global_security:
                    effective_security = global_security
                    inherited_global_ops += 1
                else:
                    effective_security = []

                # 4a. Explicit security: [] override
                if (
                    "security" in operation
                    and isinstance(operation["security"], list)
                    and len(operation["security"]) == 0
                    and not _is_public_or_auth_path(path_str)
                ):
                    sev = Severity.HIGH if method_l in _MUTATING_METHODS else Severity.MEDIUM
                    emit(
                        title=f"Explicit Empty Security Override on {op_ref}",
                        severity=sev,
                        category="API Authentication",
                        description=(
                            "[Confirmed in specification] This operation explicitly sets "
                            "'security: []', disabling any global authentication requirement "
                            "in the documentation. Confirm whether anonymous access is intended."
                        ),
                        component=f"{display_name}:{op_ref}",
                        evidence="operation.security = []",
                        remediation="Remove 'security: []' unless this endpoint is intentionally public and contains no sensitive data or state-changing actions.",
                    )

                # Resolve parameters from path-item and operation levels (local #/ refs only).
                op_params = (
                    operation.get("parameters")
                    if isinstance(operation.get("parameters"), list)
                    else []
                )
                resolved_params: list[dict[str, Any]] = []
                for raw_param in [*path_params, *op_params]:
                    param = _resolve_local_object(spec, raw_param)
                    if param is not None:
                        resolved_params.append(param)

                declared_path_param_names = {
                    str(p.get("name", "")).strip()
                    for p in resolved_params
                    if str(p.get("in", "")).lower() == "path" and str(p.get("name", "")).strip()
                }

                # 4a-i. Undeclared path-template variables (confirmed spec defect)
                for var_name in dict.fromkeys(path_template_vars):
                    if var_name not in declared_path_param_names:
                        emit(
                            title=f"Undeclared Path Parameter '{{{var_name}}}' on {op_ref}",
                            severity=Severity.LOW,
                            category="OpenAPI Specification Integrity",
                            description=(
                                f"[Confirmed in specification] The path template defines "
                                f"'{{{var_name}}}', but neither the path-item nor the operation "
                                f"declares a matching parameter with in='path'. Incomplete "
                                "parameter definitions can weaken schema validation and code "
                                "generation."
                            ),
                            component=f"{display_name}:{op_ref}",
                            evidence=f"Missing path parameter declaration: {var_name}",
                            remediation=f"Declare '{{{var_name}}}' with in='path', required=true, and a constrained schema at the path-item or operation level.",
                        )

                # 4b. Sensitive parameters & schema hardening in query/path
                for param in resolved_params:
                    p_loc = str(param.get("in", "")).lower()
                    p_name = str(param.get("name", "")).strip()
                    if p_loc in {"query", "path"} and _SENSITIVE_PARAM_RE.match(p_name):
                        emit(
                            title=f"Sensitive Parameter '{p_name}' in {p_loc.title()} on {op_ref}",
                            severity=Severity.HIGH,
                            category="Credential Exposure",
                            description=(
                                f"[Confirmed in specification] Parameter '{p_name}' is accepted "
                                f"in the URL {p_loc}. URLs are commonly logged by proxies, CDNs, "
                                "and browsers, risking credential or PII exposure."
                            ),
                            component=f"{display_name}:{op_ref}",
                            evidence=f"parameter in={p_loc}, name={p_name}",
                            remediation="Move credentials, tokens, and sensitive fields into the HTTPS request body or Authorization header.",
                        )

                    if p_loc in {"query", "path"} and p_name and schema_hardening_warnings < _MAX_SCHEMA_HARDENING_WARNINGS:
                        param_schema = _resolve_local_object(spec, param.get("schema"))
                        if isinstance(param_schema, dict) and str(param_schema.get("type", "")).lower() == "string":
                            default_val = param_schema.get("default")
                            if isinstance(default_val, str) and default_val.strip() == "*":
                                schema_hardening_warnings += 1
                                emit(
                                    title=f"Wildcard Default Value on {p_loc.title()} Parameter '{p_name}' on {op_ref}",
                                    severity=Severity.LOW,
                                    category="Input Validation (Hardening)",
                                    description=(
                                        f"[Schema hardening] {p_loc.title()} parameter '{p_name}' "
                                        "defaults to the wildcard '*'. Overly broad defaults can "
                                        "expand search or query scope if left unrestricted at runtime. "
                                        "This does not prove a runtime injection or denial-of-service "
                                        "vulnerability."
                                    ),
                                    component=f"{display_name}:{op_ref}",
                                    evidence=f"parameter in={p_loc}, name={p_name}, default='*'",
                                    remediation="Avoid wildcard defaults on query/path parameters; require explicit bounded input or enforce server-side pagination and filters.",
                                )
                            has_constraint = any(
                                key in param_schema for key in _STRING_CONSTRAINT_KEYS
                            )
                            if not has_constraint:
                                schema_hardening_warnings += 1
                                emit(
                                    title=f"Unconstrained String {p_loc.title()} Parameter '{p_name}' on {op_ref}",
                                    severity=Severity.INFORMATIONAL,
                                    category="Input Validation (Hardening)",
                                    description=(
                                        f"[Schema hardening] String {p_loc} parameter '{p_name}' "
                                        "does not define maxLength, pattern, format, enum, or const "
                                        "constraints. Missing schema constraints do not prove a runtime "
                                        "injection or denial-of-service vulnerability, but tighter "
                                        "contracts improve input validation hygiene."
                                    ),
                                    component=f"{display_name}:{op_ref}",
                                    evidence=f"parameter in={p_loc}, name={p_name}, type=string (no length/pattern/format/enum)",
                                    remediation="Add appropriate constraints such as maxLength, format (e.g., uuid), pattern, or enum matching legitimate values.",
                                )

                # 4c. Sensitive properties in documented response schemas
                responses = (
                    operation.get("responses")
                    if isinstance(operation.get("responses"), dict)
                    else {}
                )
                response_codes = {str(k) for k in responses.keys()}
                sensitive_resp_fields: set[str] = set()
                for status_code, resp_obj in responses.items():
                    if not isinstance(resp_obj, dict) or not str(status_code).startswith("2"):
                        continue
                    content = resp_obj.get("content")
                    if isinstance(content, dict):
                        for media_obj in content.values():
                            if isinstance(media_obj, dict):
                                sensitive_resp_fields.update(
                                    _collect_sensitive_schema_fields(
                                        spec, media_obj.get("schema")
                                    )
                                )
                    elif "schema" in resp_obj:
                        sensitive_resp_fields.update(
                            _collect_sensitive_schema_fields(spec, resp_obj.get("schema"))
                        )
                if sensitive_resp_fields:
                    sorted_fields = ", ".join(sorted(sensitive_resp_fields))
                    emit(
                        title=f"Sensitive Field Name(s) in Response Schema on {op_ref}",
                        severity=Severity.LOW,
                        category="Excessive Data Exposure (Potential)",
                        description=(
                            "[Potential weakness] A 2xx response schema references property "
                            "names commonly associated with credentials or sensitive data. "
                            "Verify these fields are excluded or masked at runtime."
                        ),
                        component=f"{display_name}:{op_ref}",
                        evidence=f"Response schema fields: {sorted_fields}",
                        remediation="Remove secrets, password hashes, and unnecessary PII from API response DTOs and mark write-only fields accordingly.",
                    )

                # 4d. Missing 429 rate-limit documentation (auth endpoints — existing rule)
                is_auth_path = any(kw in path_str.lower() for kw in _AUTH_PATH_KEYWORDS)
                if (
                    rate_limit_warnings < _MAX_RATE_LIMIT_WARNINGS
                    and method_l in _MUTATING_METHODS
                    and "429" not in response_codes
                    and is_auth_path
                ):
                    rate_limit_warnings += 1
                    emit(
                        title=f"No 429 Rate-Limit Response Documented on {op_ref}",
                        severity=Severity.INFORMATIONAL,
                        category="API Documentation",
                        description=(
                            "[Missing documentation] This authentication-related endpoint "
                            "does not document HTTP 429 (Too Many Requests). Static analysis "
                            "cannot confirm whether rate limiting is enforced at runtime."
                        ),
                        component=f"{display_name}:{op_ref}",
                        evidence="responses object does not include '429'.",
                        remediation="Enforce rate limiting on auth/mutating endpoints and document HTTP 429 responses.",
                    )

                # 4e. Administrative / privileged endpoint manual-review notice
                if matched_privileged and (
                    "403" not in response_codes or not _has_scoped_security(effective_security)
                ):
                    missing_notes: list[str] = []
                    if "403" not in response_codes:
                        missing_notes.append("403 response not documented")
                    if not _has_scoped_security(effective_security):
                        missing_notes.append("no role/scope constraints declared")
                    emit(
                        title=f"Administrative Endpoint Authorization Review on {op_ref}",
                        severity=Severity.INFORMATIONAL,
                        category="Authorization Review (Documentation)",
                        description=(
                            "[Manual review required] This endpoint uses a privileged path "
                            f"segment ({', '.join(matched_privileged)}) and lacks complete "
                            "role/authorization documentation. Static OpenAPI review cannot "
                            "confirm whether runtime authorization is absent or enforced."
                        ),
                        component=f"{display_name}:{op_ref}",
                        evidence=f"Privileged segment(s): {', '.join(matched_privileged)}; {'; '.join(missing_notes)}",
                        remediation="Verify role-based access control (RBAC) is enforced server-side and document 403 Forbidden responses and required scopes.",
                    )

                # 4f. Destructive operation review (DELETE and privileged mutating ops)
                if (method_l == "delete" or (matched_privileged and method_l in _MUTATING_METHODS)) and not is_auth_path:
                    missing_codes = [
                        code for code in ("403", "429") if code not in response_codes
                    ]
                    if missing_codes:
                        emit(
                            title=f"Destructive Operation Missing {'/'.join(missing_codes)} Documentation on {op_ref}",
                            severity=Severity.INFORMATIONAL,
                            category="API Documentation",
                            description=(
                                f"[Missing documentation] This {method_l.upper()} operation "
                                f"does not document HTTP {', '.join(missing_codes)} responses. "
                                "This is a documentation/hardening observation and does not "
                                "confirm missing runtime authorization or rate limiting."
                            ),
                            component=f"{display_name}:{op_ref}",
                            evidence=f"Missing documented response code(s): {', '.join(missing_codes)}",
                            remediation="Confirm authorization and rate-limiting controls are enforced at runtime and document 403/429 responses.",
                        )

                # 4g. Object-level authorization reminder for ID-like path parameters
                id_vars = [
                    v for v in dict.fromkeys(path_template_vars) if _ID_PARAM_RE.search(v)
                ]
                if id_vars:
                    emit(
                        title=f"Object-Level Authorization Verification Reminder on {op_ref}",
                        severity=Severity.INFORMATIONAL,
                        category="Authorization Review (Manual Verification)",
                        description=(
                            "[Manual verification required] This operation accepts an "
                            f"identifier-like path parameter ({', '.join('{' + v + '}' for v in id_vars)}). "
                            "BOLA/IDOR cannot be confirmed through static OpenAPI analysis "
                            "alone — verify at runtime that authenticated callers can only "
                            "access or modify resources they are authorized to own."
                        ),
                        component=f"{display_name}:{op_ref}",
                        evidence=f"Identifier-like path parameter(s): {', '.join(id_vars)}",
                        remediation="Perform authorized multi-user runtime testing to confirm object-level ownership checks on every request.",
                    )

                # 4h. API-key-only authorization depth note on privileged or destructive ops
                if matched_privileged or method_l == "delete":
                    eff_scheme_names = _extract_security_scheme_names(effective_security)
                    if eff_scheme_names and all(
                        isinstance(sec_schemes.get(name), dict)
                        and str(sec_schemes[name].get("type", "")).lower() in {"apikey", "api_key"}
                        for name in eff_scheme_names
                    ):
                        emit(
                            title=f"API-Key-Only Authorization Scope Review on {op_ref}",
                            severity=Severity.INFORMATIONAL,
                            category="Authorization Review (Documentation)",
                            description=(
                                "[Manual review required] This privileged or destructive "
                                f"operation is protected solely by API-key scheme(s) "
                                f"({', '.join(eff_scheme_names)}). API-key authentication is "
                                "not inherently insecure, but API keys alone typically do not "
                                "express per-user roles or fine-grained scopes; verify "
                                "user-level authorization enforcement separately."
                            ),
                            component=f"{display_name}:{op_ref}",
                            evidence=f"Effective security scheme(s): {', '.join(eff_scheme_names)} (type=apiKey only)",
                            remediation="Confirm server-side role/scope authorization for privileged or destructive actions, or document scoped OAuth 2.0 / RBAC controls where applicable.",
                        )

        result_logs = [
            f"Parsed {'OpenAPI' if is_oas3 else 'Swagger'} specification '{display_name}' ({len(paths)} paths inspected).",
        ]
        if has_global_security:
            result_logs.append(
                f"Global security inheritance active: {inherited_global_ops} operation(s) "
                f"inherited top-level security requirement(s) ({', '.join(global_scheme_names)})."
            )
            if not findings:
                result_logs.append(
                    "No static specification weaknesses identified; operations inheriting "
                    "valid global security were not flagged as unauthenticated."
                )
        result_logs.append(
            f"Generated {len(findings)} raw API security finding(s) prior to deduplication."
        )

        return ScannerResult(
            source=self.source,
            findings=findings,
            raw_summary={
                "spec_version": str(spec.get("openapi") or spec.get("swagger")),
                "paths_inspected": len(paths),
                "inherited_global_operations": inherited_global_ops,
                "global_security_schemes": global_scheme_names,
                "findings_emitted": len(findings),
            },
            logs=result_logs,
        )

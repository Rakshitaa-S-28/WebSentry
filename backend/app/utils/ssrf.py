"""DNS-aware and redirect-aware SSRF protection utilities for WebSentry.

Defends against:
- Non-HTTP(S) schemes (`file://`, `gopher://`, `ftp://`, `javascript:`, etc.)
- Embedded URL credentials (`https://user:pass@host`)
- Loopback, private (RFC 1918), link-local, cloud-metadata (`169.254.169.254`),
  CGNAT (`100.64.0.0/10`), multicast, reserved, and IPv6 local ranges
- Hostnames that resolve via DNS to blocked internal IP addresses
- Redirect chains (`301`/`302`/`303`/`307`/`308`) pointing to internal targets

Phase 6 DAST scanners should re-run DNS validation right before connection time
to protect against DNS rebinding (TOCTOU).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx

logger = logging.getLogger(__name__)

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.azure.internal",
        "metadata",
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_CLOUD_METADATA_IP = ipaddress.ip_address("169.254.169.254")
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class SSRFSecurityError(ValueError):
    """Raised when a URL or redirect destination violates SSRF policy."""


def safe_url_origin_label(raw_url: str) -> str:
    """Return strictly ``scheme://hostname[:port]`` with no path, query, or creds."""
    try:
        parsed = urlsplit((raw_url or "").strip())
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").strip().lower()
        if not scheme or not hostname:
            return "<invalid-url>"
        host_disp = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{scheme}://{host_disp}{port_part}"
    except Exception:
        return "<invalid-url>"


def classify_url_validation_error(exc: Exception) -> str:
    """Map validation errors to privacy-safe diagnostic categories."""
    msg = str(exc).lower()
    if "http://" in msg and "https://" in msg and "allowed" in msg:
        return "unsupported_scheme"
    if "embedded credentials" in msg:
        return "embedded_credentials"
    if "redirect" in msg:
        return "redirect_validation_failure"
    if "could not resolve" in msg or "did not resolve" in msg:
        return "dns_resolution_failure"
    if "blocked" in msg:
        return "blocked_address"
    return "other_validation_failure"


def _is_ip_blocked(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if an IP belongs to any non-public or sensitive range."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so they cannot
    # bypass IPv4 blocklists.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    # Unwrap RFC 6052 well-known NAT64 prefix (64:ff9b::/96) and evaluate the
    # embedded IPv4 address strictly — never blindly allow or block the prefix.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _NAT64_WELL_KNOWN_NETWORK:
        ip_obj = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)

    if ip_obj == _CLOUD_METADATA_IP:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _default_dns_resolver(hostname: str) -> list[str]:
    """Resolve hostname to unique IPv4/IPv6 address strings."""
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFSecurityError(f"Could not resolve target hostname '{hostname}'.") from exc
    return sorted({info[4][0] for info in infos if info[4]})


def validate_url_with_dns(
    raw_url: str,
    *,
    allow_private_targets: bool = False,
    resolve_dns: bool = True,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, list[str]]:
    """Validate URL syntax, literal IP ranges, and optionally resolved DNS IPs.

    Returns ``(cleaned_url, resolved_ips)``.
    """
    url = raw_url.strip()
    if not url or _CONTROL_CHAR_RE.search(url):
        raise SSRFSecurityError(
            "Target URL must be non-empty and contain no control characters."
        )
    if len(url) > 2048:
        raise SSRFSecurityError("Target URL exceeds maximum length of 2048 characters.")

    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise SSRFSecurityError("Only http:// and https:// URLs are allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFSecurityError("Target URL must not contain embedded credentials.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFSecurityError("Target URL must include a valid hostname.")

    resolved_ips: list[str] = []

    if not allow_private_targets:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".internal") or hostname.endswith(".local"):
            raise SSRFSecurityError(
                "Private, loopback, local, or metadata hostnames are blocked."
            )

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not allow_private_targets and _is_ip_blocked(literal_ip):
            raise SSRFSecurityError(
                "Private, loopback, link-local, metadata, or reserved IP targets are blocked."
            )
        resolved_ips = [str(literal_ip)]
    elif resolve_dns:
        resolver = dns_resolver or _default_dns_resolver
        ips = resolver(hostname)
        if not ips:
            raise SSRFSecurityError(f"Hostname '{hostname}' did not resolve to any IP address.")
        for ip_str in ips:
            ip_obj = ipaddress.ip_address(ip_str)
            if not allow_private_targets and _is_ip_blocked(ip_obj):
                raise SSRFSecurityError(
                    "Target hostname resolves to a blocked private, loopback, or metadata IP."
                )
        resolved_ips = ips

    return url, resolved_ips


def validate_redirect_chain_with_info(
    start_url: str,
    *,
    allow_private_targets: bool = False,
    max_redirects: int = 3,
    timeout_seconds: float = 5.0,
    http_client: httpx.Client | None = None,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, list[str], dict[str, Any]]:
    """Follow redirects manually, SSRF-validate every hop, and capture safe metadata.

    Falls back from ``HEAD`` to a header-only streaming ``GET`` (reads zero body
    bytes) strictly when the server responds ``405 Method Not Allowed``.
    """
    current_url, _ = validate_url_with_dns(
        start_url,
        allow_private_targets=allow_private_targets,
        resolve_dns=True,
        dns_resolver=dns_resolver,
    )
    visited = [current_url]
    owns_client = http_client is None
    client = http_client or httpx.Client(
        follow_redirects=False,
        timeout=timeout_seconds,
    )
    last_status: int | None = None
    last_method = "HEAD"

    try:
        for _ in range(max_redirects + 1):
            method_used = "HEAD"
            response = client.head(current_url)
            status_code = response.status_code
            location = response.headers.get("location", "").strip()

            if status_code == 405:
                method_used = "GET"
                with client.stream("GET", current_url) as stream_resp:
                    status_code = stream_resp.status_code
                    location = stream_resp.headers.get("location", "").strip()

            last_status = status_code
            last_method = method_used

            if status_code not in _REDIRECT_STATUSES or not location:
                return (
                    current_url,
                    visited,
                    {
                        "http_status": last_status,
                        "preflight_method": last_method,
                        "redirects_followed": max(0, len(visited) - 1),
                    },
                )

            next_url = urljoin(current_url, location)
            if len(visited) > max_redirects:
                raise SSRFSecurityError(
                    f"Redirect limit exceeded ({max_redirects})."
                )
            try:
                next_url, _ = validate_url_with_dns(
                    next_url,
                    allow_private_targets=allow_private_targets,
                    resolve_dns=True,
                    dns_resolver=dns_resolver,
                )
            except SSRFSecurityError as exc:
                raise SSRFSecurityError(f"Redirect target rejected: {exc}") from exc
            visited.append(next_url)
            current_url = next_url

        return (
            current_url,
            visited,
            {
                "http_status": last_status,
                "preflight_method": last_method,
                "redirects_followed": max(0, len(visited) - 1),
            },
        )
    finally:
        if owns_client:
            client.close()


def validate_redirect_chain(
    start_url: str,
    *,
    allow_private_targets: bool = False,
    max_redirects: int = 3,
    timeout_seconds: float = 5.0,
    http_client: httpx.Client | None = None,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> tuple[str, list[str]]:
    """Follow redirects manually (never blindly) and SSRF-validate every hop.

    Returns ``(final_url, visited_urls)``.
    """
    final_url, visited, _info = validate_redirect_chain_with_info(
        start_url,
        allow_private_targets=allow_private_targets,
        max_redirects=max_redirects,
        timeout_seconds=timeout_seconds,
        http_client=http_client,
        dns_resolver=dns_resolver,
    )
    return final_url, visited

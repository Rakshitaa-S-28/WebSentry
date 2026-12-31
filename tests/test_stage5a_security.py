"""Unit tests for Phase 5 Stage 5A security utilities.

Covers DNS-aware SSRF checks, redirect-chain validation, file signature and
structure validation, safe ZIP/TAR.GZ extraction (Zip-Slip, symlink, nested
archive, zip-bomb), and sliding-window rate limiting.
"""

from __future__ import annotations

import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile

import httpx

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.models.enums import InputType  # noqa: E402
from app.utils.archive_safety import (  # noqa: E402
    ArchiveSecurityError,
    safe_extract_archive,
)
from app.utils.file_validation import (  # noqa: E402
    FileValidationError,
    UnsupportedFileTypeError,
    sanitize_display_filename,
    validate_file_signature,
    validate_filename_for_input_type,
    validate_structured_content,
)
from app.utils.rate_limit import (  # noqa: E402
    RateLimitExceededError,
    SlidingWindowRateLimiter,
)
from app.utils.ssrf import (  # noqa: E402
    SSRFSecurityError,
    classify_url_validation_error,
    safe_url_origin_label,
    validate_redirect_chain,
    validate_redirect_chain_with_info,
    validate_url_with_dns,
)


class SSRFTests(unittest.TestCase):
    def test_blocks_literal_private_ipv6_cgnat_and_metadata(self) -> None:
        blocked = [
            "file:///etc/passwd",
            "https://user:pass@example.com",
            "http://localhost:8000",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://app.local/",
            "http://svc.internal/",
        ]
        for bad in blocked:
            with self.subTest(url=bad):
                with self.assertRaises(SSRFSecurityError):
                    validate_url_with_dns(bad, resolve_dns=False)

    def test_blocks_hostname_resolving_to_private_ip(self) -> None:
        with self.assertRaises(SSRFSecurityError):
            validate_url_with_dns(
                "https://evil.example.com",
                dns_resolver=lambda _host: ["93.184.216.34", "127.0.0.1"],
            )

    def test_allows_public_hostname_and_dns(self) -> None:
        url, ips = validate_url_with_dns(
            "https://example.com",
            dns_resolver=lambda _host: ["93.184.216.34"],
        )
        self.assertEqual(url, "https://example.com")
        self.assertEqual(ips, ["93.184.216.34"])

    def test_redirect_chain_blocks_internal_hop(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://public.example/start":
                return httpx.Response(302, headers={"location": "http://169.254.169.254/secret"})
            return httpx.Response(200)

        transport = httpx.MockTransport(handler)
        with httpx.Client(transport=transport, follow_redirects=False) as client:
            with self.assertRaises(SSRFSecurityError):
                validate_redirect_chain(
                    "https://public.example/start",
                    http_client=client,
                    dns_resolver=lambda _host: ["93.184.216.34"],
                )

    def test_redirect_chain_follows_safe_hops(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url) == "https://public.example/old":
                return httpx.Response(301, headers={"location": "/new"})
            return httpx.Response(200)

        transport = httpx.MockTransport(handler)
        with httpx.Client(transport=transport, follow_redirects=False) as client:
            final_url, visited = validate_redirect_chain(
                "https://public.example/old",
                http_client=client,
                dns_resolver=lambda _host: ["93.184.216.34"],
            )
            self.assertEqual(final_url, "https://public.example/new")
            self.assertEqual(len(visited), 2)

    def test_nat64_allows_public_ipv4_and_blocks_internal_mappings(self) -> None:
        url, ips = validate_url_with_dns(
            "https://public-ipv4.example.com",
            dns_resolver=lambda _host: ["64:ff9b::9f29:c026"],  # 159.41.192.38
        )
        self.assertEqual(url, "https://public-ipv4.example.com")
        self.assertEqual(ips, ["64:ff9b::9f29:c026"])

        blocked_nat64 = [
            "64:ff9b::7f00:1",     # 127.0.0.1 loopback
            "64:ff9b::a00:1",      # 10.0.0.1 private
            "64:ff9b::c0a8:1",     # 192.168.0.1 private
            "64:ff9b::a9fe:a9fe",  # 169.254.169.254 metadata/link-local
            "64:ff9b::6440:1",     # 100.64.0.1 CGNAT shared space
        ]
        for bad_ip in blocked_nat64:
            with self.subTest(nat64_ip=bad_ip):
                with self.assertRaises(SSRFSecurityError):
                    validate_url_with_dns(
                        "https://sneaky.example.com",
                        dns_resolver=lambda _host, ip=bad_ip: [ip],
                    )

    def test_redirect_head_405_bounded_get_fallback_and_safe_labels(self) -> None:
        methods_seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            methods_seen.append(request.method)
            if request.method == "HEAD":
                return httpx.Response(405)
            return httpx.Response(200, content=b"large body ignored")

        with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
            final_url, visited, info = validate_redirect_chain_with_info(
                "https://public.example/app?secret=123",
                http_client=client,
                dns_resolver=lambda _host: ["93.184.216.34"],
            )
            self.assertEqual(methods_seen, ["HEAD", "GET"])
            self.assertEqual(final_url, "https://public.example/app?secret=123")
            self.assertEqual(len(visited), 1)
            self.assertEqual(info["http_status"], 200)
            self.assertEqual(info["preflight_method"], "GET")

        self.assertEqual(
            safe_url_origin_label("https://user:pass@Example.COM:8443/private?token=abc"),
            "https://example.com:8443",
        )
        self.assertEqual(
            classify_url_validation_error(SSRFSecurityError("Only http:// and https:// URLs are allowed.")),
            "unsupported_scheme",
        )
        self.assertEqual(
            classify_url_validation_error(SSRFSecurityError("Target URL must not contain embedded credentials.")),
            "embedded_credentials",
        )
        self.assertEqual(
            classify_url_validation_error(SSRFSecurityError("Could not resolve target hostname 'x'.")),
            "dns_resolution_failure",
        )
        self.assertEqual(
            classify_url_validation_error(SSRFSecurityError("Redirect target rejected: blocked.")),
            "redirect_validation_failure",
        )
        self.assertEqual(
            classify_url_validation_error(SSRFSecurityError("Private IP targets are blocked.")),
            "blocked_address",
        )


class FileValidationTests(unittest.TestCase):
    def test_sanitize_display_filename_strips_paths(self) -> None:
        self.assertEqual(sanitize_display_filename("../../evil/app.py"), "app.py")
        self.assertEqual(sanitize_display_filename("C:\\temp\\my api.yaml"), "my_api.yaml")
        with self.assertRaises(FileValidationError):
            sanitize_display_filename("bad\x00name.py")

    def test_blocks_live_env_and_wrong_extensions(self) -> None:
        with self.assertRaises(UnsupportedFileTypeError):
            validate_filename_for_input_type(".env", InputType.CONFIG_FILE)
        with self.assertRaises(UnsupportedFileTypeError):
            validate_filename_for_input_type("malware.exe", InputType.SOURCE_CODE)
        ext, max_bytes = validate_filename_for_input_type(
            ".env.example", InputType.CONFIG_FILE
        )
        self.assertEqual(ext, ".example")
        self.assertEqual(max_bytes, 2 * 1024 * 1024)

    def test_magic_byte_signature_blocks_disguised_executables(self) -> None:
        with self.assertRaises(FileValidationError):
            validate_file_signature(b"MZ\x90\x00fake-python", ".py")
        with self.assertRaises(FileValidationError):
            validate_file_signature(b"\x7fELF\x02\x01\x01", ".yaml")
        with self.assertRaises(FileValidationError):
            validate_file_signature(b"not-a-zip", ".zip")
        validate_file_signature(b"PK\x03\x04valid-zip-header", ".zip")

    def test_openapi_and_har_structured_validation(self) -> None:
        valid_openapi = b"openapi: 3.0.3\ninfo:\n  title: Test\n  version: '1.0'\npaths: {}\n"
        fmt = validate_structured_content(valid_openapi, InputType.API_SPEC, ".yaml")
        self.assertEqual(fmt, "openapi")

        with self.assertRaises(FileValidationError):
            validate_structured_content(b"hello: world\n", InputType.API_SPEC, ".yaml")

        valid_har = b'{"log": {"version": "1.2", "entries": []}}'
        self.assertEqual(
            validate_structured_content(valid_har, InputType.HTTP_TRAFFIC, ".har"),
            "har",
        )
        with self.assertRaises(FileValidationError):
            validate_structured_content(b'{"foo": "bar"}', InputType.HTTP_TRAFFIC, ".har")
        with self.assertRaises(FileValidationError):
            validate_structured_content(b'{"foo": "bar"}', InputType.HTTP_TRAFFIC, ".json")
        self.assertEqual(
            validate_structured_content(valid_har, InputType.HTTP_TRAFFIC, ".json"),
            "http-json",
        )

    def test_upload_allowlist_matches_scanner_support(self) -> None:
        with self.assertRaises(UnsupportedFileTypeError):
            validate_filename_for_input_type("style.css", InputType.SOURCE_CODE)
        for unsupported_dep in ("package.json", "pom.xml", "go.sum", "Gemfile.lock"):
            with self.subTest(filename=unsupported_dep):
                with self.assertRaises(UnsupportedFileTypeError):
                    validate_filename_for_input_type(unsupported_dep, InputType.DEPENDENCY_FILE)
        for supported_dep in ("package-lock.json", "requirements.txt", "go.mod", "Cargo.lock"):
            with self.subTest(filename=supported_dep):
                validate_filename_for_input_type(supported_dep, InputType.DEPENDENCY_FILE)


class ArchiveSafetyTests(unittest.TestCase):
    def test_safe_zip_extracts_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arc = Path(tmp) / "src.zip"
            out = Path(tmp) / "extracted"
            with zipfile.ZipFile(arc, "w") as zf:
                zf.writestr("app/main.py", "print('hello')\n")
            count = safe_extract_archive(arc, out)
            self.assertEqual(count, 1)
            self.assertTrue((out / "app" / "main.py").is_file())

    def test_zip_slip_and_nested_archive_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            slip = Path(tmp) / "slip.zip"
            out = Path(tmp) / "out1"
            with zipfile.ZipFile(slip, "w") as zf:
                zf.writestr("../../escape.py", "boom")
            with self.assertRaises(ArchiveSecurityError):
                safe_extract_archive(slip, out)

            nested = Path(tmp) / "nested.zip"
            out2 = Path(tmp) / "out2"
            with zipfile.ZipFile(nested, "w") as zf:
                zf.writestr("inner.zip", b"PK\x03\x04")
            with self.assertRaises(ArchiveSecurityError):
                safe_extract_archive(nested, out2)

    def test_zip_bomb_file_count_and_ratio_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            many = Path(tmp) / "many.zip"
            with zipfile.ZipFile(many, "w") as zf:
                for i in range(5):
                    zf.writestr(f"f{i}.py", "x = 1\n")
            with self.assertRaises(ArchiveSecurityError):
                safe_extract_archive(many, Path(tmp) / "out_many", max_files=3)

            bomb = Path(tmp) / "bomb.zip"
            with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.txt", b"A" * (2 * 1024 * 1024))
            with self.assertRaises(ArchiveSecurityError):
                safe_extract_archive(
                    bomb, Path(tmp) / "out_bomb", max_compression_ratio=20
                )

    def test_tar_symlink_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arc = Path(tmp) / "sym.tar.gz"
            with tarfile.open(arc, "w:gz") as tf:
                info = tarfile.TarInfo(name="link.py")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            with self.assertRaises(ArchiveSecurityError):
                safe_extract_archive(arc, Path(tmp) / "out_sym")


class RateLimiterTests(unittest.TestCase):
    def test_sliding_window_blocks_after_limit(self) -> None:
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        limiter.check("usr_1")
        limiter.check("usr_1")
        with self.assertRaises(RateLimitExceededError) as ctx:
            limiter.check("usr_1")
        self.assertGreaterEqual(ctx.exception.retry_after_seconds, 1)
        # Different user has an independent bucket.
        limiter.check("usr_2")


if __name__ == "__main__":
    unittest.main()

"""Tests for free-first Render deployment preparation milestone."""

from __future__ import annotations

import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
TESTS_DIR = Path(__file__).resolve().parent
for p in (str(BACKEND_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import app.config.settings as settings_module  # noqa: E402
from app.config.settings import Settings  # noqa: E402
from app.database.repositories import UserRepository  # noqa: E402
from app.main import app  # noqa: E402
from app.routes import auth as auth_route  # noqa: E402
from app.routes.auth import get_auth_service  # noqa: E402
from app.scanners.base import ScannerInput  # noqa: E402
from app.scanners.semgrep_scanner import SemgrepScanner  # noqa: E402
from app.models.enums import AssessmentType, InputType  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402
from app.utils.auth_security import (  # noqa: E402
    AuthConfigurationError,
    validate_cookie_settings,
)
from app.utils.subprocess_runner import SubprocessResult  # noqa: E402
from test_repositories_and_apis import _FakeCollection, _FakeDatabase  # noqa: E402


class DeploymentPrepTests(unittest.TestCase):
    """Covers cookie SameSite/Secure validation, Semgrep memory, Procfile, and SPA config."""

    def _build_auth_client(self, custom_settings: Settings) -> tuple[TestClient, str]:
        fake_db = _FakeDatabase()
        fake_db._cols["users"] = _FakeCollection("email")
        user_repo = UserRepository(fake_db)
        auth_service = AuthService(user_repo, app_settings=custom_settings)
        app.dependency_overrides[get_auth_service] = lambda: auth_service
        client = TestClient(app)
        reg = client.post(
            "/api/auth/register",
            json={
                "email": "deploy.test@example.com",
                "password": "StrongPassword!123",
                "full_name": "Deploy Test",
            },
        )
        self.assertEqual(reg.status_code, 201, reg.text)
        return client, "deploy.test@example.com"

    def tearDown(self) -> None:
        app.dependency_overrides.clear()

    def test_cookie_settings_validation_rules(self) -> None:
        # Local dev default: lax + insecure HTTP allowed.
        dev = Settings(app_env="development", auth_cookie_secure=False, auth_cookie_samesite="lax")
        self.assertEqual(validate_cookie_settings(dev), ("lax", False))

        # Strict + secure allowed.
        strict = Settings(auth_cookie_secure=True, auth_cookie_samesite="strict")
        self.assertEqual(validate_cookie_settings(strict), ("strict", True))

        # Cross-origin Render HTTPS: SameSite=None + Secure=True allowed.
        prod = Settings(app_env="production", auth_cookie_secure=True, auth_cookie_samesite="none")
        self.assertEqual(validate_cookie_settings(prod), ("none", True))

        # Unsafe misconfiguration: SameSite=None without Secure must fail closed.
        unsafe = Settings(app_env="development", auth_cookie_secure=False, auth_cookie_samesite="none")
        with self.assertRaisesRegex(AuthConfigurationError, "AUTH_COOKIE_SECURE=true"):
            validate_cookie_settings(unsafe)

        # Invalid SameSite value must fail closed.
        invalid = Settings(auth_cookie_secure=True, auth_cookie_samesite="bogus")
        with self.assertRaisesRegex(AuthConfigurationError, "Unsupported AUTH_COOKIE_SAMESITE"):
            validate_cookie_settings(invalid)

    def test_login_and_logout_emit_configured_cookie_attributes(self) -> None:
        jwt_secret = "deployment-prep-test-jwt-secret-key-at-least-32-chars"

        # 1. Local dev default (SameSite=Lax, HttpOnly, no crash)
        dev_settings = Settings(
            jwt_secret_key=jwt_secret,
            app_env="development",
            auth_cookie_secure=False,
            auth_cookie_samesite="lax",
        )
        client, email = self._build_auth_client(dev_settings)
        with patch.object(auth_route, "settings", dev_settings):
            resp = client.post(
                "/api/auth/login",
                json={"email": email, "password": "StrongPassword!123"},
            )
            self.assertEqual(resp.status_code, 200, resp.text)
            set_cookie = resp.headers.get("set-cookie", "").lower()
            self.assertIn("httponly", set_cookie)
            self.assertIn("samesite=lax", set_cookie)
            self.assertNotIn("secure", set_cookie)

            # Session cookie works on /api/auth/me with local SameSite=Lax.
            from app.utils.auth_security import decode_access_token as real_decode

            with patch.object(
                auth_route,
                "decode_access_token",
                side_effect=lambda tok: real_decode(tok, app_settings=dev_settings),
            ):
                me = client.get("/api/auth/me")
                self.assertEqual(me.status_code, 200, me.text)

        app.dependency_overrides.clear()

        # 2. Cross-origin Render HTTPS (SameSite=None; Secure; HttpOnly)
        prod_settings = Settings(
            jwt_secret_key=jwt_secret,
            app_env="production",
            auth_cookie_secure=True,
            auth_cookie_samesite="none",
        )
        client_prod, email_prod = self._build_auth_client(prod_settings)
        with patch.object(auth_route, "settings", prod_settings):
            login_resp = client_prod.post(
                "/api/auth/login",
                json={"email": email_prod, "password": "StrongPassword!123"},
            )
            self.assertEqual(login_resp.status_code, 200, login_resp.text)
            sc = login_resp.headers.get("set-cookie", "").lower()
            self.assertIn("httponly", sc)
            self.assertIn("samesite=none", sc)
            self.assertIn("secure", sc)

            logout_resp = client_prod.post("/api/auth/logout")
            self.assertEqual(logout_resp.status_code, 200)
            lsc = logout_resp.headers.get("set-cookie", "").lower()
            self.assertIn("samesite=none", lsc)
            self.assertIn("secure", lsc)

        app.dependency_overrides.clear()

        # 3. SameSite=None without Secure returns 503 and sets NO cookie.
        bad_settings = Settings(
            jwt_secret_key=jwt_secret,
            app_env="development",
            auth_cookie_secure=False,
            auth_cookie_samesite="none",
        )
        client_bad, email_bad = self._build_auth_client(bad_settings)
        with patch.object(auth_route, "settings", bad_settings):
            bad_resp = client_bad.post(
                "/api/auth/login",
                json={"email": email_bad, "password": "StrongPassword!123"},
            )
            self.assertEqual(bad_resp.status_code, 503)
            self.assertIsNone(bad_resp.headers.get("set-cookie"))

    def test_production_env_defaults_secure_cookie_and_semgrep_memory_bounds(self) -> None:
        with patch.dict(
            os.environ,
            {"APP_ENV": "production", "AUTH_COOKIE_SECURE": "", "AUTH_COOKIE_SAMESITE": "NONE", "SEMGREP_MAX_MEMORY_MB": "384"},
            clear=False,
        ):
            reloaded = importlib.reload(settings_module)
            try:
                self.assertTrue(reloaded.settings.auth_cookie_secure)
                self.assertEqual(reloaded.settings.auth_cookie_samesite, "none")
                self.assertEqual(reloaded.settings.semgrep_max_memory_mb, 384)
            finally:
                # Restore original module env values
                os.environ.pop("SEMGREP_MAX_MEMORY_MB", None)
                os.environ.pop("AUTH_COOKIE_SAMESITE", None)
                os.environ["APP_ENV"] = "development"
                importlib.reload(settings_module)

        # Below minimum (256 MB) safely falls back to default 1024 MB.
        with patch.dict(os.environ, {"SEMGREP_MAX_MEMORY_MB": "64"}, clear=False):
            reloaded = importlib.reload(settings_module)
            try:
                self.assertEqual(reloaded.settings.semgrep_max_memory_mb, 1024)
            finally:
                os.environ.pop("SEMGREP_MAX_MEMORY_MB", None)
                importlib.reload(settings_module)

    def test_semgrep_cli_uses_configured_max_memory(self) -> None:
        captured: dict[str, list[str]] = {}

        def fake_run(cmd, **_kwargs):
            captured["cmd"] = list(cmd)
            return SubprocessResult(
                returncode=0,
                stdout='{"version":"1.190.0","results":[],"errors":[]}',
                stderr="",
                duration_ms=10,
            )

        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "app.py"
            py_file.write_text("x = 1\n", encoding="utf-8")
            scanner = SemgrepScanner(Settings(semgrep_max_memory_mb=384))
            with (
                patch.object(scanner, "executable_path", return_value="semgrep"),
                patch("app.scanners.semgrep_scanner.run_safe_subprocess", side_effect=fake_run),
            ):
                scanner.execute(
                    ScannerInput(
                        assessment_id="asm_mem_test",
                        assessment_type=AssessmentType.SAST,
                        input_type=InputType.SOURCE_CODE,
                        input_reference=str(py_file),
                        timeout_seconds=30,
                        options={"primary_path": str(py_file), "display_name": "app.py"},
                    )
                )
        cmd = captured["cmd"]
        idx = cmd.index("--max-memory")
        self.assertEqual(cmd[idx + 1], "384")

    def test_deployment_config_files_present_and_accurate(self) -> None:
        # .env.example uses ZAP_BASE_URL (not ZAP_API_URL) and documents Render vars safely.
        env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("ZAP_BASE_URL=http://127.0.0.1:8080", env_example)
        self.assertNotIn("ZAP_API_URL", env_example)
        for key in (
            "AUTH_COOKIE_SAMESITE=lax",
            "AUTH_COOKIE_SECURE=false",
            "SEMGREP_MAX_MEMORY_MB=1024",
            "OSV_SCANNER_BIN=osv-scanner",
            "VITE_API_BASE_URL=",
            "PORT=8000",
        ):
            self.assertIn(key, env_example)
        # Must not contain real MongoDB Atlas credentials.
        self.assertNotIn("mongodb+srv://websentry_app", env_example)

        # Render Static Site SPA rewrite file.
        redirects = (REPO_ROOT / "frontend" / "public" / "_redirects").read_text(encoding="utf-8").strip()
        self.assertEqual(redirects, "/*    /index.html   200")

        # Single-process Procfile honoring Render's PORT and binding 0.0.0.0.
        procfile = (REPO_ROOT / "backend" / "Procfile").read_text(encoding="utf-8").strip()
        self.assertIn("--host 0.0.0.0", procfile)
        self.assertIn("${PORT:-8000}", procfile)
        self.assertIn("--workers 1", procfile)

        # Frontend API service supports VITE_API_BASE_URL cleanly.
        api_js = (REPO_ROOT / "frontend" / "src" / "services" / "api.js").read_text(encoding="utf-8")
        self.assertIn("import.meta.env.VITE_API_BASE_URL", api_js)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for bcrypt password hashing, JWT validation, and secret redaction."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import sys
import unittest

import jwt

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config.settings import Settings  # noqa: E402
from app.utils.auth_security import (  # noqa: E402
    AuthConfigurationError,
    InvalidCredentialsTokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    validate_jwt_settings,
    verify_password,
)

_TEST_SECRET = "test-only-random-secret-key-with-plenty-of-entropy-0123456789"


class AuthSecurityTests(unittest.TestCase):
    """Verify password hashing, JWT lifecycle, and fail-closed secret guards."""

    def setUp(self) -> None:
        self.cfg = Settings(jwt_secret_key=_TEST_SECRET, jwt_algorithm="HS256")

    def test_settings_repr_hides_jwt_secret(self) -> None:
        rendered = repr(self.cfg)
        self.assertNotIn(_TEST_SECRET, rendered)
        self.assertIn("jwt_configured=True", rendered)

    def test_bcrypt_hash_is_salted_and_verifies(self) -> None:
        plain = "SecurePass123"
        h1 = hash_password(plain)
        h2 = hash_password(plain)
        self.assertNotEqual(h1, plain)
        self.assertNotEqual(h1, h2)
        self.assertTrue(verify_password(plain, h1))
        self.assertFalse(verify_password("WrongPass123", h1))
        self.assertFalse(verify_password("", h1))

    def test_password_over_72_bytes_rejected(self) -> None:
        with self.assertRaises(ValueError):
            hash_password("A1" * 40)

    def test_jwt_roundtrip_and_invalid_tokens(self) -> None:
        token = create_access_token("usr_alice123", app_settings=self.cfg)
        payload = decode_access_token(token, app_settings=self.cfg)
        self.assertEqual(payload["sub"], "usr_alice123")
        self.assertEqual(payload["type"], "access")

        expired = create_access_token(
            "usr_alice123",
            app_settings=self.cfg,
            expires_delta=timedelta(seconds=-10),
        )
        with self.assertRaises(InvalidCredentialsTokenError):
            decode_access_token(expired, app_settings=self.cfg)

        wrong_secret_cfg = Settings(
            jwt_secret_key="different-secret-key-with-enough-length-9876543210"
        )
        with self.assertRaises(InvalidCredentialsTokenError):
            decode_access_token(token, app_settings=wrong_secret_cfg)

        unsigned = jwt.encode(
            {"sub": "usr_admin", "type": "access", "iat": 1, "exp": 9999999999},
            key="",
            algorithm="none",
        )
        with self.assertRaises(InvalidCredentialsTokenError):
            decode_access_token(unsigned, app_settings=self.cfg)

    def test_weak_or_placeholder_secret_fails_closed(self) -> None:
        for bad_secret in ["", "too-short", "change-this-to-a-long-random-secret"]:
            with self.subTest(secret=bad_secret):
                with self.assertRaises(AuthConfigurationError):
                    validate_jwt_settings(Settings(jwt_secret_key=bad_secret))


if __name__ == "__main__":
    unittest.main()

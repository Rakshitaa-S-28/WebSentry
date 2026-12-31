"""Password hashing (bcrypt) and JWT token helpers for WebSentry.

Security design:
- Uses ``pwdlib`` with ``BcryptHasher`` (adaptive salted one-way hashing).
  Plaintext passwords are never stored, logged, or returned.
- Rejects missing, short (< 32 chars), or placeholder ``JWT_SECRET_KEY`` values
  so the server fails closed rather than signing forgeable tokens.
- Whitelists the configured signing algorithm strictly during decoding
  (protects against ``alg: none`` / algorithm-confusion attacks).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from jwt.exceptions import InvalidTokenError
from pwdlib import PasswordHash
from pwdlib.hashers.bcrypt import BcryptHasher

from app.config.settings import Settings, settings as default_settings

_password_hasher = PasswordHash((BcryptHasher(),))

_ALLOWED_ALGORITHMS = frozenset({"HS256", "HS384", "HS512"})
_ALLOWED_COOKIE_SAMESITE = frozenset({"lax", "strict", "none"})
_PLACEHOLDER_SECRETS = frozenset(
    {
        "change-this-to-a-long-random-secret",
        "changeme",
        "secret",
        "your-secret-key",
    }
)
MIN_JWT_SECRET_LENGTH = 32


def validate_cookie_settings(
    app_settings: Settings = default_settings,
) -> tuple[str, bool]:
    """Validate session cookie ``SameSite`` and ``Secure`` compatibility.

    Browsers reject ``SameSite=None`` cookies unless ``Secure`` is also enabled.
    Fails closed via ``AuthConfigurationError`` on unsafe or invalid settings.
    """
    samesite = (app_settings.auth_cookie_samesite or "lax").strip().lower()
    secure = bool(app_settings.auth_cookie_secure)
    if samesite not in _ALLOWED_COOKIE_SAMESITE:
        raise AuthConfigurationError(
            f"Unsupported AUTH_COOKIE_SAMESITE '{samesite}'. "
            "Allowed: lax, strict, none."
        )
    if samesite == "none" and not secure:
        raise AuthConfigurationError(
            "AUTH_COOKIE_SAMESITE='none' requires AUTH_COOKIE_SECURE=true (HTTPS)."
        )
    return samesite, secure


class AuthConfigurationError(RuntimeError):
    """Raised when JWT configuration is missing, weak, or unsafe."""


class InvalidCredentialsTokenError(ValueError):
    """Raised when a JWT access token is expired, malformed, or invalid."""


def hash_password(plain_password: str) -> str:
    """Hash a validated plaintext password using salted bcrypt."""
    if len(plain_password.encode("utf-8")) > 72:
        raise ValueError("Password must not exceed 72 UTF-8 bytes.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash safely."""
    if not plain_password or not password_hash:
        return False
    if len(plain_password.encode("utf-8")) > 72:
        return False
    try:
        return bool(_password_hasher.verify(plain_password, password_hash))
    except Exception:
        return False


def validate_jwt_settings(app_settings: Settings = default_settings) -> tuple[str, str]:
    """Validate secret strength and algorithm allowlist; fail closed if unsafe."""
    secret = app_settings.jwt_secret_key.strip()
    algorithm = app_settings.jwt_algorithm.strip().upper()

    if algorithm not in _ALLOWED_ALGORITHMS:
        raise AuthConfigurationError(
            f"Unsupported JWT algorithm '{algorithm}'. Allowed: {', '.join(sorted(_ALLOWED_ALGORITHMS))}."
        )
    if (
        not secret
        or len(secret) < MIN_JWT_SECRET_LENGTH
        or secret.lower() in _PLACEHOLDER_SECRETS
    ):
        raise AuthConfigurationError(
            "JWT_SECRET_KEY must be set to a strong random secret "
            f"(at least {MIN_JWT_SECRET_LENGTH} characters)."
        )
    return secret, algorithm


def create_access_token(
    subject_user_id: str,
    *,
    app_settings: Settings = default_settings,
    expires_delta: timedelta | None = None,
) -> str:
    """Issue a signed JWT access token bound to ``subject_user_id``."""
    secret, algorithm = validate_jwt_settings(app_settings)
    now = datetime.now(timezone.utc)
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=app_settings.access_token_expire_minutes)
    )
    payload: dict[str, Any] = {
        "sub": subject_user_id,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def decode_access_token(
    token: str,
    *,
    app_settings: Settings = default_settings,
) -> dict[str, Any]:
    """Decode and strictly validate a JWT access token."""
    secret, algorithm = validate_jwt_settings(app_settings)
    if not token:
        raise InvalidCredentialsTokenError("Authentication token is required.")
    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options={"require": ["sub", "exp", "iat", "type"]},
        )
    except InvalidTokenError as exc:
        raise InvalidCredentialsTokenError("Invalid or expired authentication token.") from exc

    if payload.get("type") != "access" or not isinstance(payload.get("sub"), str):
        raise InvalidCredentialsTokenError("Invalid authentication token payload.")
    return payload

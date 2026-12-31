"""Authentication business logic service for WebSentry."""

from __future__ import annotations

from typing import Any

from app.config.settings import Settings, settings as default_settings
from app.models.documents import build_user_document
from app.schemas.auth import UserLoginRequest, UserRegisterRequest
from app.utils.auth_security import (
    create_access_token,
    hash_password,
    verify_password,
)


class InvalidCredentialsError(PermissionError):
    """Raised on bad email or password without revealing which field failed."""


class AuthService:
    """Handles user registration, credential verification, and profile lookups."""

    def __init__(
        self,
        user_repository: Any,
        app_settings: Settings = default_settings,
    ) -> None:
        self._users = user_repository
        self._settings = app_settings

    def register_user(self, payload: UserRegisterRequest) -> dict[str, Any]:
        """Hash password with bcrypt and persist a new active user record."""
        password_hash = hash_password(payload.password)
        document = build_user_document(
            email=str(payload.email),
            password_hash=password_hash,
            full_name=payload.full_name,
            role="user",
        )
        return self._users.create(document)

    def authenticate_user(self, payload: UserLoginRequest) -> tuple[dict[str, Any], str]:
        """Verify credentials and issue a signed JWT access token."""
        user = self._users.get_by_email(str(payload.email))
        if user is None or not user.get("is_active", True):
            raise InvalidCredentialsError("Invalid email or password.")
        if not verify_password(payload.password, user.get("password_hash", "")):
            raise InvalidCredentialsError("Invalid email or password.")

        token = create_access_token(
            user["user_id"],
            app_settings=self._settings,
        )
        return user, token

    def get_active_user(self, user_id: str) -> dict[str, Any] | None:
        """Fetch an active user by ID (returns None if missing or disabled)."""
        user = self._users.get_by_id(user_id)
        if user is None or not user.get("is_active", True):
            return None
        return user

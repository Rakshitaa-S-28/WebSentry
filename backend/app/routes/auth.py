"""Authentication REST routes and reusable ``get_current_user`` dependency.

Supports BOTH:
1. ``HttpOnly; SameSite=Lax`` cookie (recommended for the React SPA — protects
   against JavaScript XSS theft of the session token).
2. ``Authorization: Bearer <token>`` header (convenient for Swagger UI /docs
   and automated API clients).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.config.settings import settings
from app.database.connection import db_manager
from app.database.repositories import UserRepository
from app.schemas.auth import (
    LogoutResponse,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.services.auth_service import AuthService, InvalidCredentialsError
from app.utils.auth_security import (
    InvalidCredentialsTokenError,
    decode_access_token,
    validate_cookie_settings,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def get_auth_service() -> AuthService:
    """Dependency factory binding AuthService to the active MongoDB handle."""
    database = db_manager.get_database()
    return AuthService(UserRepository(database))


def _extract_token(request: Request) -> str | None:
    """Read token from Authorization Bearer header first, then HttpOnly cookie."""
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header:
        parts = auth_header.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
        raise InvalidCredentialsTokenError("Malformed Authorization header.")

    cookie_token = request.cookies.get(settings.auth_cookie_name)
    if cookie_token:
        return cookie_token.strip()
    return None


def _to_user_response(user: dict[str, Any]) -> UserResponse:
    return UserResponse(
        user_id=user["user_id"],
        email=user["email"],
        full_name=user.get("full_name", ""),
        role=user.get("role", "user"),
        is_active=bool(user.get("is_active", True)),
        created_at=user["created_at"],
    )


def get_current_user(
    request: Request,
    service: AuthService = Depends(get_auth_service),
) -> dict[str, Any]:
    """Verify JWT access token and return the authenticated active user dict."""
    try:
        token = _extract_token(request)
        if not token:
            raise InvalidCredentialsTokenError("Authentication required.")
        payload = decode_access_token(token)
    except InvalidCredentialsTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = service.get_active_user(payload["sub"])
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new WebSentry user account",
)
def register(
    payload: UserRegisterRequest,
    service: AuthService = Depends(get_auth_service),
) -> UserResponse:
    """Create a user account with a bcrypt-hashed password."""
    user = service.register_user(payload)
    return _to_user_response(user)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate and issue an access token",
)
def login(
    payload: UserLoginRequest,
    response: Response,
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    """Verify credentials, set HttpOnly session cookie, and return JWT payload."""
    cookie_samesite, cookie_secure = validate_cookie_settings(settings)
    try:
        user, token = service.authenticate_user(payload)
    except InvalidCredentialsError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    max_age_seconds = settings.access_token_expire_minutes * 60
    response.set_cookie(
        key=settings.auth_cookie_name,
        value=token,
        max_age=max_age_seconds,
        httponly=True,
        samesite=cookie_samesite,
        secure=cookie_secure,
        path="/",
    )

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=max_age_seconds,
        user=_to_user_response(user),
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Clear authentication cookie",
)
def logout(response: Response) -> LogoutResponse:
    """Clear the HttpOnly access token cookie."""
    cookie_samesite, cookie_secure = validate_cookie_settings(settings)
    response.delete_cookie(
        key=settings.auth_cookie_name,
        path="/",
        httponly=True,
        samesite=cookie_samesite,
        secure=cookie_secure,
    )
    return LogoutResponse(detail="Logged out successfully.")


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Retrieve the currently authenticated user",
)
def read_current_user(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> UserResponse:
    """Return the authenticated user's safe profile (no password_hash)."""
    return _to_user_response(current_user)

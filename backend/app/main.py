"""Main entrypoint for the WebSentry FastAPI application.

Run locally from `E:\\WebSentry\\backend`:
    python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import ConnectionFailure

from app.config.settings import settings
from app.database.connection import DatabaseUnavailableError, db_manager
from app.database.repositories import DuplicateRecordError
from app.routes.assessments import router as assessments_router
from app.routes.auth import router as auth_router
from app.routes.findings import router as findings_router
from app.routes.health import router as health_router
from app.routes.reports import router as reports_router
from app.routes.scanners import router as scanners_router
from app.services.scanner_orchestrator import default_orchestrator
from app.utils.auth_security import AuthConfigurationError
from app.utils.file_validation import PayloadTooLargeError, UnsupportedFileTypeError
from app.utils.rate_limit import RateLimitExceededError

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Manage startup and shutdown lifecycle cleanly (MongoDB connect/close)."""
    db_manager.connect()
    try:
        yield
    finally:
        default_orchestrator.shutdown(wait=False)
        db_manager.disconnect()


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    application = FastAPI(
        title=f"{settings.app_name} API",
        description=(
            "Multi-Input Intelligent Web Application Security Assessment "
            "and Vulnerability Analysis Platform API."
        ),
        version=settings.app_version,
        lifespan=lifespan,
    )

    # Allow requests from configured React frontend origins.
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.allowed_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        if request.url.path.startswith(
            ("/api/auth", "/api/assessments", "/api/findings", "/api/reports")
        ):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # --- Safe global exception handlers (never leak secrets/tracebacks) ---
    @application.exception_handler(DatabaseUnavailableError)
    async def handle_db_unavailable(
        _request: Request,
        exc: DatabaseUnavailableError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": str(exc)},
        )

    @application.exception_handler(ConnectionFailure)
    async def handle_db_connection_failure(
        _request: Request,
        exc: ConnectionFailure,
    ) -> JSONResponse:
        # Never expose raw MongoDB shard hostnames, URIs, or tracebacks to clients.
        logger.warning("Database connectivity failure: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": (
                    "Database is temporarily unavailable. Please verify MongoDB "
                    "connectivity (and Atlas Network Access IP allowlist) and try again."
                )
            },
        )

    @application.exception_handler(DuplicateRecordError)
    async def handle_duplicate_record(
        _request: Request,
        exc: DuplicateRecordError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc)},
        )

    @application.exception_handler(AuthConfigurationError)
    async def handle_auth_config_error(
        _request: Request,
        _exc: AuthConfigurationError,
    ) -> JSONResponse:
        logger.error("Authentication configuration is missing or invalid.")
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Authentication service is not properly configured."},
        )

    @application.exception_handler(RateLimitExceededError)
    async def handle_rate_limit(
        _request: Request,
        exc: RateLimitExceededError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": str(exc)},
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )

    @application.exception_handler(PayloadTooLargeError)
    async def handle_payload_too_large(
        _request: Request,
        exc: PayloadTooLargeError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": str(exc)},
        )

    @application.exception_handler(UnsupportedFileTypeError)
    async def handle_unsupported_file_type(
        _request: Request,
        exc: UnsupportedFileTypeError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            content={"detail": str(exc)},
        )

    @application.exception_handler(Exception)
    async def handle_unexpected_error(
        _request: Request,
        exc: Exception,
    ) -> JSONResponse:
        logger.exception("Unhandled backend error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal server error occurred."},
        )

    # --- Routers ---
    application.include_router(health_router)
    application.include_router(auth_router)
    application.include_router(assessments_router)
    application.include_router(findings_router)
    application.include_router(reports_router)
    application.include_router(scanners_router)

    @application.get("/", tags=["Root"], summary="API welcome endpoint")
    def read_root() -> dict[str, str]:
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "status": "running",
            "docs": "/docs",
            "health": "/api/health",
            "database_health": "/api/health/db",
        }

    return application


app = create_app()

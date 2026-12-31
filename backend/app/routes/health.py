"""Health-check and database connectivity endpoints."""

from datetime import datetime, timezone

from fastapi import APIRouter

from app.config.settings import settings
from app.database.connection import db_manager
from app.schemas.common import DatabaseStatusResponse, HealthResponse

router = APIRouter(prefix="/api", tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Check backend service health",
)
def health_check() -> HealthResponse:
    """Return service status without exposing sensitive configuration."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        database_configured=db_manager.is_configured,
        database_connected=db_manager.is_connected,
        timestamp=datetime.now(timezone.utc).isoformat(),
    )


@router.get(
    "/health/db",
    response_model=DatabaseStatusResponse,
    summary="Verify MongoDB connectivity",
)
def database_health_check() -> DatabaseStatusResponse:
    """Actively ping MongoDB when configured; never leaks URIs or credentials."""
    return DatabaseStatusResponse(**db_manager.health_status())

"""Shared API response schemas (health, database status, safe error payload)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Response payload for ``GET /api/health``."""

    status: str = Field(..., examples=["ok"])
    service: str
    version: str
    environment: str
    database_configured: bool
    database_connected: bool
    timestamp: str


class DatabaseStatusResponse(BaseModel):
    """Safe, secret-free response payload for ``GET /api/health/db``."""

    configured: bool
    connected: bool
    status: str = Field(
        ...,
        description="One of: connected, not_configured, unavailable.",
    )
    database_name: str
    message: str


class ErrorResponse(BaseModel):
    """Standardized API error payload avoiding stack-trace or secret leaks."""

    detail: str

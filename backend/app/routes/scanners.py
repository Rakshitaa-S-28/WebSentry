"""Protected API routes exposing honest scanner engine availability."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app.routes.auth import get_current_user
from app.schemas.assessment import ScannerStatusItem, ScannerStatusListResponse
from app.services.scanner_orchestrator import ScannerOrchestrator, get_scanner_orchestrator

router = APIRouter(prefix="/api/scanners", tags=["Scanners"])


@router.get(
    "/status",
    response_model=ScannerStatusListResponse,
    summary="Report honest availability status for all six assessment engines",
)
def get_scanners_status(
    _current_user: dict[str, Any] = Depends(get_current_user),
    orchestrator: ScannerOrchestrator = Depends(get_scanner_orchestrator),
) -> ScannerStatusListResponse:
    items = [ScannerStatusItem(**entry) for entry in orchestrator.list_scanner_statuses()]
    return ScannerStatusListResponse(items=items)

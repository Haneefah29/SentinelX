"""System endpoints (health)."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from src.api.services import Services, get_services

router = APIRouter(prefix="/api", tags=["system"])


class HealthResponse(BaseModel):
    """Shape of the /api/health response. FastAPI validates against this."""

    status: str
    service: str
    version: str
    environment: str
    timestamp: datetime


@router.get("/health", response_model=HealthResponse)
def health(services: Services = Depends(get_services)) -> HealthResponse:
    """Report that the backend process is up and responding."""
    settings = services.settings
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc),
    )

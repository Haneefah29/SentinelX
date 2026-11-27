"""SentinelX backend entry point.

Run from the project root with:

    .venv\\Scripts\\python.exe -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000 --reload

`app` below is the FastAPI application object that Uvicorn (the web server)
loads and serves.
"""

from datetime import datetime, timezone

from fastapi import FastAPI
from pydantic import BaseModel

from src.config import get_settings

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="AI-powered web application security assessment agent.",
)


class HealthResponse(BaseModel):
    """Shape of the /api/health response. FastAPI validates against this."""

    status: str
    service: str
    version: str
    environment: str
    timestamp: datetime


@app.get("/api/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    """Report that the backend process is up and responding."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        timestamp=datetime.now(timezone.utc),
    )

"""SentinelX backend entry point.

Run from the project root with:

    .venv\\Scripts\\python.exe -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000 --reload

`create_app()` builds a FastAPI application with its own safety services
(audit log, kill switch, target registry, policy engine). `app` below is the
instance Uvicorn serves; tests call `create_app()` with test settings.
"""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from src.api.routes import assessments, safety, system, targets
from src.api.services import build_services
from src.config import Settings, get_settings
from src.monitoring.audit import AuditError
from src.orchestrator.gate import designate_emergency_reset_authority
from src.security.url_validation import normalise_host


async def audit_unavailable_handler(request: Request, exc: AuditError) -> JSONResponse:
    """Any endpoint whose audit write fails answers 503 with a clear reason.

    The component that hit the failure has already refused the action (and,
    for registration and policy decisions, activated the kill switch); this
    makes sure the operator sees WHY instead of a bare "500 Internal Server Error".
    """
    kill_switch = request.app.state.services.kill_switch
    return JSONResponse(
        status_code=503,
        content={
            "detail": {
                "code": "audit_unavailable",
                "message": f"The audit log could not be written, so the action was refused: {exc}",
                "kill_switch": kill_switch.status(),
            }
        },
    )


def api_allowed_hosts(settings: Settings) -> list[str]:
    """Validated Host-header allowlist for the API itself.

    Each entry must be a plain hostname or IPv4 address. `normalise_host`
    rejects wildcards like "*" or "*.example", so the allowlist can never be
    opened up to "any host" by configuration.
    """
    hosts = [normalise_host(h) for h in settings.api_host_allowlist()]
    if any(":" in h for h in hosts):
        # Starlette strips the port by cutting at the first ':', so IPv6
        # literals can never match; refuse them instead of failing silently.
        raise ValueError("IPv6 addresses are not supported in SENTINELX_API_ALLOWED_HOSTS.")
    if not hosts:
        raise ValueError("SENTINELX_API_ALLOWED_HOSTS must list at least one host.")
    return hosts


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI-powered web application security assessment agent.",
    )
    # Reject requests whose Host header is not an expected local name.
    # A malicious web page using DNS rebinding would send its own domain
    # (e.g. Host: attacker.example) and gets HTTP 400 before any route runs.
    # The Vite dev proxy forwards the browser's Host (127.0.0.1 / localhost),
    # so the frontend keeps working.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=api_allowed_hosts(settings))
    app.add_exception_handler(AuditError, audit_unavailable_handler)
    app.state.services = build_services(settings)
    # The API's kill switch becomes the ONE switch allowed to clear the
    # process-wide emergency-stop latch. First designation wins: a later
    # create_app() in the same process cannot take over (it gets False).
    app.state.emergency_reset_authority = designate_emergency_reset_authority(
        app.state.services.kill_switch, app.state.services.audit
    )
    app.include_router(system.router)
    app.include_router(targets.router)
    app.include_router(safety.router)
    app.include_router(assessments.router)
    return app


app = create_app()

"""Kill switch, safety status and audit trail endpoints."""

from dataclasses import asdict

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from src.api.services import Services, get_services

router = APIRouter(prefix="/api", tags=["safety"])


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


@router.get("/safety/status")
def safety_status(services: Services = Depends(get_services)):
    return {
        "kill_switch": services.kill_switch.status(),
        "limits": asdict(services.limits),
        "operator_allowlist": {
            "hosts": sorted(services.targets.operator_hosts),
            "ports": sorted(services.targets.operator_ports),
        },
    }


@router.post("/safety/kill-switch")
def activate_kill_switch(body: ReasonRequest, services: Services = Depends(get_services)):
    result = services.kill_switch.activate(body.reason, actor="api")
    return {"kill_switch": services.kill_switch.status(), **result}


@router.post("/safety/kill-switch/reset")
def reset_kill_switch(body: ReasonRequest, services: Services = Depends(get_services)):
    services.kill_switch.reset(body.reason, actor="api")
    return {"kill_switch": services.kill_switch.status()}


@router.get("/audit")
def audit_events(
    limit: int = Query(default=50, ge=1, le=500), services: Services = Depends(get_services)
):
    return services.audit.recent(limit)

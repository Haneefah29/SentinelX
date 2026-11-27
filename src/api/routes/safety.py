"""Kill switch, safety status and audit trail endpoints."""

from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from src.api.services import Services, get_services
from src.orchestrator.gate import (
    EmergencyResetError,
    emergency_stop_status,
    is_reset_authority,
    reset_emergency_stop,
)

router = APIRouter(prefix="/api", tags=["safety"])


class ReasonRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


@router.get("/safety/status")
def safety_status(services: Services = Depends(get_services)):
    return {
        "kill_switch": services.kill_switch.status(),
        "process_emergency_stop": {
            **emergency_stop_status(),
            "this_api_is_reset_authority": is_reset_authority(services.kill_switch),
        },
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
    """Audited reset of this API's kill switch AND the process-wide latch.

    409: not the reset authority, or an assessment is still active (nothing
    changed). 503 (via the AuditError handler): an audit write failed; the
    latch stays set and the kill switch stays/becomes active.
    """
    try:
        result = reset_emergency_stop(services.kill_switch, body.reason, actor="api")
    except EmergencyResetError as exc:
        raise HTTPException(status_code=409, detail={"code": exc.code, "message": exc.message})
    return {
        "kill_switch": result["kill_switch"],
        "latch_cleared": result["latch_cleared"],
        "process_emergency_stop": emergency_stop_status(),
    }


@router.get("/audit")
def audit_events(
    limit: int = Query(default=50, ge=1, le=500), services: Services = Depends(get_services)
):
    return services.audit.recent(limit)

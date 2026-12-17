"""Assessment endpoints: start one end-to-end run, watch it, read its report.

Stopping uses the existing emergency stop (POST /api/safety/kill-switch),
which halts the gate, runner and engine and cancels the run's task.
"""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from src.api.services import Services, get_services
from src.orchestrator.assessment import AssessmentStartError

router = APIRouter(prefix="/api/assessments", tags=["assessments"])


class StartRequest(BaseModel):
    target_id: str = Field(min_length=1, max_length=64)
    # "full" (default) runs the whole pipeline; "recon_only" runs ONLY bounded
    # reconnaissance and stops before any model call or verification. An
    # out-of-range value is rejected with HTTP 422 by this Literal.
    mode: Literal["full", "recon_only"] = "full"
    # How the "selecting" stage proposes candidates. "ai" (default, unchanged)
    # uses the Claude selector and needs an API key; "deterministic" uses the
    # credential-free rule-based selector. An out-of-range value is rejected
    # with HTTP 422 by this Literal.
    strategy: Literal["ai", "deterministic"] = "ai"


@router.post("", status_code=202)
async def start_assessment(body: StartRequest, services: Services = Depends(get_services)):
    try:
        return services.assessments.start(body.target_id, mode=body.mode, strategy=body.strategy)
    except AssessmentStartError as exc:
        status = 404 if exc.code == "target_not_found" else 409
        raise HTTPException(status_code=status, detail={"code": exc.code, "message": exc.message})


@router.get("/current")
def current_assessment(services: Services = Depends(get_services)):
    return {"run": services.assessments.current()}


@router.get("/{run_id}")
def get_assessment(run_id: str, services: Services = Depends(get_services)):
    run = services.assessments.snapshot(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Assessment run not found")
    return run


@router.get("/{run_id}/report")
def get_report(run_id: str, services: Services = Depends(get_services)):
    if services.assessments.snapshot(run_id) is None:
        raise HTTPException(status_code=404, detail="Assessment run not found")
    report = services.assessments.report(run_id)
    if report is None:
        raise HTTPException(status_code=409, detail={"code": "not_finished",
                                                     "message": "The assessment is still running."})
    return report

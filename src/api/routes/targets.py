"""Target registration and scope-check endpoints.

None of these endpoints contact the target. `scope-check` is a dry run: it
answers "would the policy allow this?" without sending anything.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from src.api.services import Services, get_services
from src.security.targets import TargetRegistrationError

router = APIRouter(prefix="/api/targets", tags=["targets"])


class TargetRegistrationRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=1, max_length=2048)
    # Required, no default: the user must explicitly state authorisation.
    authorisation_confirmed: bool
    additional_hosts: list[str] = Field(default_factory=list, max_length=5)
    allowed_methods: list[str] | None = Field(default=None, max_length=3)


class ScopeCheckRequest(BaseModel):
    url: str = Field(max_length=4096)
    method: str = Field(default="GET", max_length=10)


@router.post("", status_code=201)
def register_target(body: TargetRegistrationRequest, services: Services = Depends(get_services)):
    try:
        target = services.targets.register(
            name=body.name,
            base_url=body.base_url,
            authorisation_confirmed=body.authorisation_confirmed,
            additional_hosts=body.additional_hosts,
            allowed_methods=body.allowed_methods,
        )
    except TargetRegistrationError as exc:
        raise HTTPException(status_code=400, detail={"code": exc.code, "message": exc.message})
    return target.to_dict()


@router.get("")
def list_targets(services: Services = Depends(get_services)):
    return [t.to_dict() for t in services.targets.all()]


@router.get("/{target_id}")
def get_target(target_id: str, services: Services = Depends(get_services)):
    target = services.targets.get(target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    return target.to_dict()


@router.post("/{target_id}/scope-check")
def scope_check(
    target_id: str, body: ScopeCheckRequest, services: Services = Depends(get_services)
):
    """Dry run of the policy engine. Sends no request to the target."""
    target = services.targets.get(target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    return services.policy.check_scope(target, body.method, body.url).to_dict()

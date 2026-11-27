"""Wires the safety components together.

There is exactly ONE kill switch, audit log and policy engine per running
app. They are created here and stored on `app.state`, and route handlers get
them via `get_services`. Tests build a fresh set each time, so tests never
share state or write to the real audit log.
"""

from dataclasses import dataclass

from fastapi import Request

from src.config import Settings
from src.monitoring.audit import AuditLog
from src.security.kill_switch import KillSwitch
from src.security.limits import RequestLimits
from src.security.policy import PolicyEngine
from src.security.targets import TargetRegistry


@dataclass
class Services:
    settings: Settings
    audit: AuditLog
    kill_switch: KillSwitch
    limits: RequestLimits
    targets: TargetRegistry
    policy: PolicyEngine


def build_services(settings: Settings) -> Services:
    audit = AuditLog(settings.audit_log_path)
    kill_switch = KillSwitch(audit)
    limits = RequestLimits.from_settings(settings)
    targets = TargetRegistry(
        allowed_hosts=settings.target_host_allowlist(),
        allowed_ports=settings.target_port_allowlist(),
        audit=audit,
    )
    policy = PolicyEngine(kill_switch, audit, limits)
    return Services(settings, audit, kill_switch, limits, targets, policy)


def get_services(request: Request) -> Services:
    """FastAPI dependency: `services: Services = Depends(get_services)`."""
    return request.app.state.services

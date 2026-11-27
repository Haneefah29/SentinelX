"""Wires the safety components together.

There is exactly ONE kill switch, audit log, policy engine and network gate
per running app. They are created here and stored on `app.state`, and route
handlers get them via `get_services`. Tests build a fresh set each time, so
tests never share state or write to the real audit log.
"""

from dataclasses import dataclass

from fastapi import Request

from src.config import Settings
from src.monitoring.audit import AuditLog
from src.orchestrator.gate import NetworkGate, NetworkSeams
from src.security.destination import DestinationPolicy
from src.security.kill_switch import KillSwitch
from src.security.limits import RequestLimits
from src.security.policy import PolicyEngine
from src.security.targets import Target, TargetRegistry


@dataclass
class Services:
    settings: Settings
    audit: AuditLog
    kill_switch: KillSwitch
    limits: RequestLimits
    targets: TargetRegistry
    policy: PolicyEngine
    destinations: DestinationPolicy
    gate: NetworkGate

    def open_assessment(self, target: Target):
        """The ONLY way to obtain network access (see orchestrator/gate.py):

            async with services.open_assessment(target) as session:
                result = await session.http.request("GET", url)

        Takes nothing but the target: no networking components, limits or
        options can be supplied by the caller.
        """
        return self.gate.open_assessment(target)


def build_services(settings: Settings, *, network_seams: NetworkSeams | None = None) -> Services:
    """Build the app's services.

    `network_seams` is for TESTS ONLY (fake DNS resolver / spy socket layer).
    The production app (src/api/main.py) never passes it.
    """
    audit = AuditLog(settings.audit_log_path)
    kill_switch = KillSwitch(audit)
    limits = RequestLimits.from_settings(settings)
    targets = TargetRegistry(
        allowed_hosts=settings.target_host_allowlist(),
        allowed_ports=settings.target_port_allowlist(),
        audit=audit,
        kill_switch=kill_switch,
    )
    policy = PolicyEngine(kill_switch, audit, limits, targets)
    # Invalid networks (typos, catch-all 0.0.0.0/0) stop the app at startup.
    destinations = DestinationPolicy(settings.destination_network_allowlist())
    gate = NetworkGate(
        policy=policy,
        kill_switch=kill_switch,
        audit=audit,
        limits=limits,
        targets=targets,
        destinations=destinations,
        seams=network_seams,
    )
    return Services(settings, audit, kill_switch, limits, targets, policy, destinations, gate)


def get_services(request: Request) -> Services:
    """FastAPI dependency: `services: Services = Depends(get_services)`."""
    return request.app.state.services

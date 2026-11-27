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
from src.security.destination import DestinationPolicy
from src.security.kill_switch import KillSwitch
from src.security.limits import RequestLimits
from src.security.policy import PolicyEngine
from src.security.targets import Target, TargetRegistry
from src.tools.http.client import SafeHttpClient


@dataclass
class Services:
    settings: Settings
    audit: AuditLog
    kill_switch: KillSwitch
    limits: RequestLimits
    targets: TargetRegistry
    policy: PolicyEngine
    destinations: DestinationPolicy

    def create_http_client(
        self, target: Target, *, resolver=None, network_backend=None
    ) -> SafeHttpClient:
        """The one sanctioned way to get an HTTP client, wired to the shared
        policy engine, kill switch, audit log, limits and destination policy.

        Only the two test seams are accepted (explicitly, no **kwargs), so no
        other option, such as disabling TLS verification, can be passed through.

        Fails fast for a target that is not registered (the policy engine
        would deny every request anyway; this makes the mistake obvious).
        """
        if not self.targets.is_registered(target):
            raise ValueError("HTTP clients can only be created for registered targets.")
        return SafeHttpClient(
            target,
            self.policy,
            self.kill_switch,
            self.audit,
            self.limits,
            self.destinations,
            resolver=resolver,
            network_backend=network_backend,
        )


def build_services(settings: Settings) -> Services:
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
    return Services(settings, audit, kill_switch, limits, targets, policy, destinations)


def get_services(request: Request) -> Services:
    """FastAPI dependency: `services: Services = Depends(get_services)`."""
    return request.app.state.services

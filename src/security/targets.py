"""Explicit target registration.

A target defines the ONLY place SentinelX may send requests during an
assessment. Registration is deliberately strict:

* The user must confirm they are authorised to test it.
* Every host and the port must be on the operator allowlist (from config).
* Some addresses are blocked no matter what the config says.
* Only safe HTTP methods are available; GET/HEAD by default.

The resulting scope is fixed: scheme + exact host set + one port + a path
prefix + allowed methods. Nothing at runtime can widen it.
"""

import ipaddress
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from src.monitoring.audit import AuditError, AuditLog
from src.security.kill_switch import KillSwitch
from src.security.url_validation import (
    UrlValidationError,
    normalise_host,
    normalise_path_prefix,
    parse_url,
)

# The most any target can ever be granted. PUT/PATCH/DELETE etc. can modify
# or destroy data, so they are never available.
MAX_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
DEFAULT_METHODS = frozenset({"GET", "HEAD"})
MAX_ADDITIONAL_HOSTS = 5


class TargetRegistrationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Target:
    id: str
    name: str
    base_url: str
    scheme: str
    allowed_hosts: frozenset[str]
    port: int
    path_prefix: str
    allowed_methods: frozenset[str]
    registered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "base_url": self.base_url,
            "scheme": self.scheme,
            "allowed_hosts": sorted(self.allowed_hosts),
            "port": self.port,
            "path_prefix": self.path_prefix,
            "allowed_methods": sorted(self.allowed_methods),
            "registered_at": self.registered_at.isoformat(),
        }


def is_always_blocked(host: str) -> bool:
    """Addresses that are never valid targets, whatever the configuration.

    0.0.0.0 / :: ("any address"), link-local (169.254.x.x includes cloud
    metadata services), multicast and reserved ranges.
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # a hostname, not an IP literal
    if ip.is_loopback:
        # Python classes ::1 as "reserved" (it sits inside ::/8), but loopback
        # is exactly what local testing needs; the operator allowlist decides.
        return False
    return ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved


class TargetRegistry:
    def __init__(
        self,
        allowed_hosts: list[str],
        allowed_ports: frozenset[int],
        audit: AuditLog,
        kill_switch: KillSwitch,
    ):
        # Normalise the operator allowlist with the same rules as URLs, so
        # comparisons are exact and a bad config entry fails at startup.
        self._operator_hosts = frozenset(normalise_host(h) for h in allowed_hosts)
        self._operator_ports = allowed_ports
        self._audit = audit
        self._kill_switch = kill_switch
        self._targets: dict[str, Target] = {}
        self._lock = threading.Lock()

    @property
    def operator_hosts(self) -> frozenset[str]:
        return self._operator_hosts

    @property
    def operator_ports(self) -> frozenset[int]:
        return self._operator_ports

    def register(
        self,
        name: str,
        base_url: str,
        authorisation_confirmed: bool,
        additional_hosts: list[str] | None = None,
        allowed_methods: list[str] | None = None,
    ) -> Target:
        request_summary = {
            "name": name,
            "base_url": base_url,
            "additional_hosts": additional_hosts or [],
            "allowed_methods": allowed_methods,
        }
        try:
            target = self._build_target(
                name, base_url, authorisation_confirmed, additional_hosts, allowed_methods
            )
        except TargetRegistrationError as exc:
            self._record_or_halt(
                "target_registration_rejected",
                code=exc.code,
                reason=exc.message,
                request=request_summary,
            )
            raise

        # Audit BEFORE the target becomes usable: if this write fails the
        # target is never stored and never returned, so nothing can use it.
        self._record_or_halt("target_registered", target=target.to_dict())
        with self._lock:
            self._targets[target.id] = target
        return target

    def _record_or_halt(self, event_type: str, **details) -> None:
        """Audit, or stop everything: same rule as the rest of SentinelX."""
        try:
            self._audit.record(event_type, **details)
        except AuditError as exc:
            self._kill_switch.activate(
                f"Audit log unavailable while recording '{event_type}': {exc}",
                actor="system:audit-failure",
            )
            raise

    def is_registered(self, target: Target) -> bool:
        """True only for the exact Target object this registry stored.

        Identity (`is`), not equality: a hand-built Target, or a copy of a
        registered one with a widened scope (e.g. extra methods), is NOT
        registered, even if its id matches.
        """
        with self._lock:
            return self._targets.get(target.id) is target

    def _build_target(self, name, base_url, authorisation_confirmed, additional_hosts, methods):
        if authorisation_confirmed is not True:
            raise TargetRegistrationError(
                "authorisation_not_confirmed",
                "You must confirm you are authorised to test this target.",
            )

        try:
            base = parse_url(base_url)
        except UrlValidationError as exc:
            raise TargetRegistrationError(exc.code, exc.message) from None
        if base.query:
            raise TargetRegistrationError(
                "query_not_allowed", "The base URL must not contain a query string."
            )

        extra = additional_hosts or []
        if len(extra) > MAX_ADDITIONAL_HOSTS:
            raise TargetRegistrationError(
                "too_many_hosts", f"At most {MAX_ADDITIONAL_HOSTS} additional hosts."
            )
        hosts = {base.host}
        for raw_host in extra:
            try:
                hosts.add(normalise_host(raw_host))
            except UrlValidationError as exc:
                raise TargetRegistrationError(exc.code, f"Additional host: {exc.message}") from None

        for host in sorted(hosts):
            if is_always_blocked(host):
                raise TargetRegistrationError(
                    "blocked_address", f"Host '{host}' is a blocked address and can never be a target."
                )
            if host not in self._operator_hosts:
                raise TargetRegistrationError(
                    "host_not_permitted",
                    f"Host '{host}' is not on the operator allowlist (SENTINELX_ALLOWED_TARGET_HOSTS).",
                )

        if base.port not in self._operator_ports:
            raise TargetRegistrationError(
                "port_not_permitted",
                f"Port {base.port} is not on the operator allowlist (SENTINELX_ALLOWED_TARGET_PORTS).",
            )

        if methods is None:
            method_set = DEFAULT_METHODS
        else:
            method_set = frozenset(m.strip().upper() for m in methods)
            if not method_set:
                raise TargetRegistrationError("method_not_permitted", "No HTTP methods given.")
            forbidden = method_set - MAX_ALLOWED_METHODS
            if forbidden:
                raise TargetRegistrationError(
                    "method_not_permitted",
                    f"Methods not permitted: {', '.join(sorted(forbidden))}. "
                    f"Allowed: {', '.join(sorted(MAX_ALLOWED_METHODS))}.",
                )

        return Target(
            id=uuid.uuid4().hex[:12],
            name=name.strip(),
            base_url=str(base),
            scheme=base.scheme,
            allowed_hosts=frozenset(hosts),
            port=base.port,
            path_prefix=normalise_path_prefix(base.path),
            allowed_methods=method_set,
        )

    def get(self, target_id: str) -> Target | None:
        with self._lock:
            return self._targets.get(target_id)

    # Named `all`, not `list`: a method called `list` would shadow the builtin
    # inside this class, and Python 3.14's lazily-evaluated annotations such
    # as `list[str]` would then resolve to the method and break type hints.
    def all(self) -> list[Target]:
        with self._lock:
            return sorted(self._targets.values(), key=lambda t: t.registered_at)

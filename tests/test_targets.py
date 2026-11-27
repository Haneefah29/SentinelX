"""Target registration: allowed and rejected targets."""

import pytest

from src.api.services import build_services
from src.config import Settings
from src.security.targets import TargetRegistrationError


def register(services, base_url, **kwargs):
    kwargs.setdefault("authorisation_confirmed", True)
    return services.targets.register(name="t", base_url=base_url, **kwargs)


def test_register_local_target(services):
    target = register(services, "http://LOCALHOST:3000/")

    assert target.allowed_hosts == {"localhost"}
    assert target.port == 3000
    assert target.scheme == "http"
    assert target.path_prefix == "/"
    assert target.allowed_methods == {"GET", "HEAD"}  # safe default
    assert services.targets.get(target.id) == target


def test_register_with_path_prefix_and_post(services):
    target = register(services, "http://127.0.0.1:3000/rest/", allowed_methods=["get", "post"])

    assert target.path_prefix == "/rest"
    assert target.allowed_methods == {"GET", "POST"}


def test_register_with_additional_allowlisted_host(services):
    target = register(services, "http://localhost:3000/", additional_hosts=["127.0.0.1"])

    assert target.allowed_hosts == {"localhost", "127.0.0.1"}


@pytest.mark.parametrize(
    "base_url, kwargs, code",
    [
        ("http://localhost:3000/", {"authorisation_confirmed": False}, "authorisation_not_confirmed"),
        # Out of scope (not on the operator allowlist)
        ("http://evil.example:3000/", {}, "host_not_permitted"),
        ("http://192.168.1.10:3000/", {}, "host_not_permitted"),
        ("http://8.8.8.8:3000/", {}, "host_not_permitted"),
        # Hostname lookalikes of allowlisted hosts
        ("http://localhost.evil.example:3000/", {}, "host_not_permitted"),
        ("http://127.0.0.1.nip.io:3000/", {}, "host_not_permitted"),
        ("http://evil-localhost:3000/", {}, "host_not_permitted"),
        ("http://localhostt:3000/", {}, "host_not_permitted"),
        ("http://l0calhost:3000/", {}, "host_not_permitted"),
        ("http://127.0.0.2:3000/", {}, "host_not_permitted"),
        ("http://[::1]:3000/", {}, "host_not_permitted"),  # not on default allowlist
        # Disguised versions of allowed hosts are rejected, not "fixed"
        ("http://2130706433:3000/", {}, "ambiguous_ip_format"),
        ("http://localhost:3000@evil.example/", {}, "credentials_in_url"),
        ("http://user:pw@localhost:3000/", {}, "credentials_in_url"),
        # Port not allowlisted — includes SentinelX's own backend/frontend
        ("http://localhost:8000/", {}, "port_not_permitted"),
        ("http://localhost:5173/", {}, "port_not_permitted"),
        ("http://localhost/", {}, "port_not_permitted"),  # implicit port 80
        # Scheme and URL shape
        ("ftp://localhost:3000/", {}, "unsupported_scheme"),
        ("http://localhost:3000/?id=1", {}, "query_not_allowed"),
        # Methods
        ("http://localhost:3000/", {"allowed_methods": ["DELETE"]}, "method_not_permitted"),
        ("http://localhost:3000/", {"allowed_methods": ["GET", "PUT"]}, "method_not_permitted"),
        ("http://localhost:3000/", {"allowed_methods": []}, "method_not_permitted"),
        # Additional hosts get the same checks
        ("http://localhost:3000/", {"additional_hosts": ["evil.example"]}, "host_not_permitted"),
        ("http://localhost:3000/", {"additional_hosts": ["a"] * 6}, "too_many_hosts"),
    ],
)
def test_rejected_registrations(services, base_url, kwargs, code):
    with pytest.raises(TargetRegistrationError) as exc_info:
        register(services, base_url, **kwargs)
    assert exc_info.value.code == code
    assert services.targets.all() == []  # nothing half-registered


@pytest.mark.parametrize("host", ["0.0.0.0", "169.254.169.254", "224.0.0.1"])
def test_always_blocked_even_if_operator_allows(tmp_path, host):
    risky = Settings(
        audit_log_path=str(tmp_path / "a.jsonl"),
        allowed_target_hosts=f"localhost,{host}",
        allowed_target_ports="3000",
    )
    services = build_services(risky)
    with pytest.raises(TargetRegistrationError) as exc_info:
        register(services, f"http://{host}:3000/")
    assert exc_info.value.code == "blocked_address"


def test_ipv6_loopback_allowed_when_operator_allowlists_it(tmp_path):
    services = build_services(
        Settings(
            audit_log_path=str(tmp_path / "a.jsonl"),
            allowed_target_hosts="[::1]",
            allowed_target_ports="3000",
        )
    )
    target = register(services, "http://[::1]:3000/")
    assert target.allowed_hosts == {"::1"}


def test_registration_is_audited(services):
    register(services, "http://localhost:3000/")
    with pytest.raises(TargetRegistrationError):
        register(services, "http://evil.example:3000/")

    events = [e["event_type"] for e in services.audit.recent()]
    assert events == ["target_registered", "target_registration_rejected"]


def test_invalid_operator_allowlist_fails_at_startup(tmp_path):
    bad = Settings(audit_log_path=str(tmp_path / "a.jsonl"), allowed_target_hosts="0x7f.1")
    with pytest.raises(ValueError):
        build_services(bad)

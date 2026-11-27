"""Target registration when the audit log fails, and use of unregistered targets.

Guarantees under test:
1. No target is stored when its registration cannot be audited.
2. No partial registration remains in the registry.
3. The failure is surfaced clearly (503 audit_unavailable) and the kill
   switch is activated.
4. No policy decision or HTTP request can use a Target object that is not
   the exact one stored by an audited registration (hand-built, or a
   registered target copied with a modified scope).
"""

import asyncio
from dataclasses import replace

import pytest

from src.monitoring.audit import AuditError
from src.security.limits import RequestBudget
from src.security.targets import Target, TargetRegistrationError
from src.orchestrator.gate import AssessmentError
from src.tools.http.client import SafeHttpClient
from tests.http_support import SpyBackend

VALID = {"name": "t", "base_url": "http://localhost:3000/", "authorisation_confirmed": True}


def break_audit_for(services, monkeypatch, *event_types):
    real = services.audit.record

    def record(kind, **details):
        if kind in event_types:
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)
    return real


# ------------------------------------------------------------ registry level


def test_unaudited_registration_stores_nothing_and_stops(services, monkeypatch):
    break_audit_for(services, monkeypatch, "target_registered")

    with pytest.raises(AuditError):
        services.targets.register(**VALID)

    assert services.targets.all() == []  # nothing stored, nothing partial
    assert services.kill_switch.is_active
    assert "target_registered" in services.kill_switch.reason


def test_unaudited_rejection_surfaces_as_audit_failure(services, monkeypatch):
    break_audit_for(services, monkeypatch, "target_registration_rejected")

    with pytest.raises(AuditError):  # not silently reported as a plain rejection
        services.targets.register(**{**VALID, "base_url": "http://evil.example:3000/"})

    assert services.targets.all() == []
    assert services.kill_switch.is_active


def test_registration_works_again_after_audit_restored_and_reset(services, monkeypatch):
    real = break_audit_for(services, monkeypatch, "target_registered")
    with pytest.raises(AuditError):
        services.targets.register(**VALID)

    monkeypatch.setattr(services.audit, "record", real)
    services.kill_switch.reset("audit storage fixed")
    target = services.targets.register(**VALID)

    assert services.targets.all() == [target]
    assert services.targets.is_registered(target)


# ------------------------------------------------------------ API level


def test_api_returns_clear_503_and_registers_nothing(client, monkeypatch):
    services = client.app.state.services
    break_audit_for(services, monkeypatch, "target_registered")

    response = client.post("/api/targets", json=VALID)

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail["code"] == "audit_unavailable"
    assert "audit log could not be written" in detail["message"]
    assert detail["kill_switch"]["active"] is True
    assert client.get("/api/targets").json() == []
    assert client.get("/api/safety/status").json()["kill_switch"]["active"] is True


def test_api_invalid_registration_with_broken_audit_is_503(client, monkeypatch):
    services = client.app.state.services
    break_audit_for(services, monkeypatch, "target_registration_rejected")

    response = client.post("/api/targets", json={**VALID, "base_url": "http://evil.example:3000/"})
    assert response.status_code == 503
    assert response.json()["detail"]["code"] == "audit_unavailable"


def test_api_kill_switch_reset_with_broken_audit_is_503(client, monkeypatch):
    services = client.app.state.services
    client.post("/api/safety/kill-switch", json={"reason": "stop"})
    break_audit_for(services, monkeypatch, "kill_switch_reset")

    response = client.post("/api/safety/kill-switch/reset", json={"reason": "resume"})

    assert response.status_code == 503
    assert response.json()["detail"]["kill_switch"]["active"] is True


# ------------------------------------------------------------ unregistered targets


def forged_target(port=3000, methods=("GET", "HEAD")) -> Target:
    """A Target built by hand: it never went through (audited) registration."""
    return Target(
        id="forged000001", name="never registered", base_url=f"http://localhost:{port}/",
        scheme="http", allowed_hosts=frozenset({"localhost"}), port=port,
        path_prefix="/", allowed_methods=frozenset(methods),
    )


def test_policy_refuses_unregistered_target_everywhere(services):
    target, budget = forged_target(), RequestBudget(10)
    url = "http://localhost:3000/"

    decisions = [
        services.policy.check_scope(target, "GET", url),
        services.policy.authorise_request(target, "GET", url, budget),
        services.policy.authorise_redirect(target, url, "/next", 0, budget),
    ]
    assert [d.code for d in decisions] == ["target_not_registered"] * 3
    assert budget.used == 0


def test_modified_copy_of_registered_target_is_refused(services):
    original = services.targets.register(**VALID)
    widened = replace(original, allowed_methods=frozenset({"GET", "HEAD", "POST"}))
    identical_copy = replace(original)  # same fields, different object

    url = "http://localhost:3000/"
    assert services.policy.check_scope(original, "GET", url).allowed
    assert services.policy.check_scope(widened, "POST", url).code == "target_not_registered"
    assert services.policy.check_scope(identical_copy, "GET", url).code == "target_not_registered"


@pytest.mark.parametrize("not_a_target", [None, "localhost", {"id": "x"}])
def test_non_target_objects_are_refused_without_crashing(services, not_a_target):
    decision = services.policy.check_scope(not_a_target, "GET", "http://localhost:3000/")
    assert decision.code == "target_not_registered"


def test_no_assessment_for_unregistered_target(services):
    async def go():
        async with services.open_assessment(forged_target()):
            pass

    with pytest.raises(AssessmentError) as exc_info:
        asyncio.run(go())
    assert exc_info.value.code == "target_not_registered"
    assert services.gate.active_session is None  # no slot left occupied


def test_no_http_client_for_unregistered_target(make_env, local_server):
    """Even with a REAL live token (borrowed from another assessment), a
    client for a forged target cannot be built, so nothing is ever sent."""
    spy = SpyBackend()
    services, real_target = make_env(spy=spy)
    forged = forged_target(port=local_server.port)

    async def go():
        async with services.open_assessment(real_target) as session:
            live_token = session._client._token
            with pytest.raises(PermissionError):
                SafeHttpClient(
                    forged, services.policy, services.kill_switch, services.audit,
                    services.limits, services.destinations,
                    token=live_token, budget=RequestBudget(10), semaphore=asyncio.Semaphore(1),
                )

    asyncio.run(go())
    assert local_server.requests == [] and spy.connects == []


def test_registration_errors_still_work_normally(services):
    """Sanity: with a healthy audit log, rejections are ordinary and nothing stops."""
    with pytest.raises(TargetRegistrationError):
        services.targets.register(**{**VALID, "base_url": "http://evil.example:3000/"})
    assert not services.kill_switch.is_active

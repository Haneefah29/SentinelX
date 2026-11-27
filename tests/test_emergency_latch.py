"""Process-wide emergency-stop latch and its audited reset.

Three independent Services instances live in this one process:
  A: the designated reset authority (stands in for the API's services)
  B: an ordinary instance that runs assessments
  C: a third, untouched instance
plus API-level tests through the real FastAPI app.
All traffic is local (127.0.0.1 test server, fake DNS, loopback-only spy).
"""

import asyncio
import threading
import time

import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.config import Settings
from src.monitoring.audit import AuditError
from src.orchestrator.gate import (
    PROPAGATED_STOP_ACTOR,
    AssessmentError,
    EmergencyResetError,
    active_assessment,
    designate_emergency_reset_authority,
    emergency_stop_status,
    is_reset_authority,
    reset_emergency_stop,
)


@pytest.fixture
def abc(make_env, tmp_path):
    a = make_env(audit_log_path=str(tmp_path / "a.jsonl"))  # first => reset authority
    b = make_env(audit_log_path=str(tmp_path / "b.jsonl"))
    c = make_env(audit_log_path=str(tmp_path / "c.jsonl"))
    # Setup is checked via designation (which reads the stored authority
    # directly), NOT via is_reset_authority(): setup must never depend on the
    # code under test, or a mutant would be "killed" before the security
    # behaviour in the test body is ever exercised.
    assert designate_emergency_reset_authority(a[0].kill_switch, a[0].audit) is True
    assert designate_emergency_reset_authority(b[0].kill_switch, b[0].audit) is False
    assert designate_emergency_reset_authority(c[0].kill_switch, c[0].audit) is False
    return a, b, c


def events(services, event_type):
    return [e for e in services.audit.recent(500) if e["event_type"] == event_type]


async def one_request(services, target, port, path="/ok"):
    async with services.open_assessment(target) as session:
        return await session.http.request("GET", f"http://localhost:{port}{path}"), session


def refused_code(services, target, port):
    with pytest.raises(AssessmentError) as exc_info:
        asyncio.run(one_request(services, target, port))
    return exc_info.value.code


def break_audit(services, monkeypatch, event_type):
    real = services.audit.record

    def record(kind, **details):
        if kind == event_type:
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)
    return real


# ------------------------------------------------------------ stop + latch


def test_stop_on_one_instance_stops_assessment_of_another_and_latches(abc, local_server):
    (a, _), (b, tb), (c, _) = abc

    def press_stop_on_c():
        time.sleep(0.4)
        c.kill_switch.activate("operator stop on C")

    async def go():
        async with b.open_assessment(tb) as session:
            threading.Thread(target=press_stop_on_c).start()
            slow = await session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            return slow, session

    started = time.monotonic()
    slow, session = asyncio.run(go())
    assert slow.outcome == "cancelled" and session.state == "stopped"
    assert time.monotonic() - started < 3
    # Stopped through its OWNING kill switch, audited in B's own log.
    assert events(b, "kill_switch_activated")[-1]["details"]["actor"] == PROPAGATED_STOP_ACTOR
    assert events(b, "assessment_ended")[-1]["details"]["state"] == "stopped"
    # Latch set, and STILL set after the assessment has ended.
    status = emergency_stop_status()
    assert status["latched"] and status["reason"] == "operator stop on C"
    assert active_assessment() is None


def test_third_instance_cannot_open_while_latched(abc, local_server):
    (a, _), (b, tb), (c, tc) = abc
    b.kill_switch.activate("stop on B")
    assert not c.kill_switch.is_active  # C's OWN switch was never touched...

    assert refused_code(c, tc, local_server.port) == "emergency_stop_latched"  # ...still refused
    assert events(c, "assessment_refused")[-1]["details"]["code"] == "emergency_stop_latched"
    assert local_server.requests == []


def test_latch_set_by_any_activation_even_audit_failure(abc, local_server, monkeypatch):
    (a, _), (b, tb), (c, tc) = abc
    break_audit(b, monkeypatch, "policy_decision")  # B's log breaks during a request
    result, _ = asyncio.run(one_request(b, tb, local_server.port))
    assert result.code == "audit_unavailable"
    assert emergency_stop_status()["latched"]
    assert refused_code(c, tc, local_server.port) == "emergency_stop_latched"


# ------------------------------------------------------------ who can reset


def test_unauthorized_kill_switch_cannot_reset_the_process_latch(make_env, tmp_path):
    """Focused boundary test: setup uses no authority helper, so a mutant
    that weakens the authority check must fail HERE, in the body."""
    # 1. The legitimate API kill switch is the designated reset authority.
    api, _ = make_env(audit_log_path=str(tmp_path / "api.jsonl"))
    other, _ = make_env(audit_log_path=str(tmp_path / "other.jsonl"))
    assert designate_emergency_reset_authority(api.kill_switch, api.audit) is True
    assert designate_emergency_reset_authority(other.kill_switch, other.audit) is False

    # 2. Set the process emergency-stop latch (via the authority's own switch).
    api.kill_switch.activate("operator STOP")
    assert emergency_stop_status()["latched"]

    # 3. Attempt the process reset with a DIFFERENT kill switch.
    with pytest.raises(EmergencyResetError) as exc_info:
        reset_emergency_stop(other.kill_switch, "unauthorized reset attempt")

    # 4. Exact refusal code.
    assert exc_info.value.code == "not_reset_authority"
    # 5. The process latch is still set.
    assert emergency_stop_status()["latched"]
    assert emergency_stop_status()["reason"] == "operator STOP"
    # 6. The designated authority's kill switch is still active.
    assert api.kill_switch.is_active
    # ...and nothing was reset or cleared anywhere (no audit trace of it).
    assert events(other, "kill_switch_reset") == []
    assert events(api, "emergency_latch_cleared") == []


def test_non_api_instance_reset_does_not_clear_the_latch(abc, local_server):
    (a, _), (b, _), (c, tc) = abc
    b.kill_switch.activate("stop on B")

    b.kill_switch.reset("B resets its own switch")  # audited, but local only
    assert not b.kill_switch.is_active
    assert emergency_stop_status()["latched"]
    assert refused_code(c, tc, local_server.port) == "emergency_stop_latched"

    with pytest.raises(EmergencyResetError) as exc_info:
        reset_emergency_stop(b.kill_switch, "B tries the process reset")
    assert exc_info.value.code == "not_reset_authority"
    assert emergency_stop_status()["latched"]


def test_authority_reset_clears_latch_only_after_audited_reset(abc, local_server):
    (a, _), (b, _), (c, tc) = abc
    b.kill_switch.activate("stop on B")
    # Nothing was running, so B's stop propagated to no one: A's own switch
    # is inactive, and it is the LATCH (not any switch) that blocks C.
    assert not a.kill_switch.is_active
    assert refused_code(c, tc, local_server.port) == "emergency_stop_latched"

    result = reset_emergency_stop(a.kill_switch, "investigated; resuming")
    assert result["latch_cleared"] is True
    assert not emergency_stop_status()["latched"]
    # Both required records exist, in order, in A's (the API's) log.
    types = [e["event_type"] for e in a.audit.recent(50)]
    assert types[-2:] == ["kill_switch_reset", "emergency_latch_cleared"]
    cleared = events(a, "emergency_latch_cleared")[-1]["details"]
    assert cleared["latched_reason"] == "stop on B" and cleared["reason"] == "investigated; resuming"
    # C can run again.
    ok, session = asyncio.run(one_request(c, tc, local_server.port))
    assert ok.completed and session.state == "completed"


def test_authority_cannot_be_replaced(abc, make_env, tmp_path):
    (a, _), (b, _), _ = abc
    assert designate_emergency_reset_authority(b.kill_switch, b.audit) is False
    late, _ = make_env(audit_log_path=str(tmp_path / "late.jsonl"))
    assert designate_emergency_reset_authority(late.kill_switch, late.audit) is False
    assert is_reset_authority(a.kill_switch) and not is_reset_authority(late.kill_switch)


# ------------------------------------------------------------ reset fails closed


def test_reset_refused_while_an_assessment_is_active(abc, local_server):
    (a, _), (b, tb), _ = abc

    async def go():
        async with b.open_assessment(tb):
            with pytest.raises(EmergencyResetError) as no_latch:
                reset_emergency_stop(a.kill_switch, "too early")
            c_stop = threading.Thread(target=lambda: a.kill_switch.activate("stop"))
            c_stop.start()
            await asyncio.to_thread(c_stop.join)
            # Latch set, session stopped, but the slot is still held:
            with pytest.raises(EmergencyResetError) as latched:
                reset_emergency_stop(a.kill_switch, "still too early")
            return no_latch.value.code, latched.value.code

    codes = asyncio.run(go())
    assert codes == ("assessment_active", "assessment_active")
    assert emergency_stop_status()["latched"]  # unchanged by the refused resets
    assert a.kill_switch.is_active


def test_reset_fails_closed_if_kill_switch_reset_cannot_be_audited(abc, local_server, monkeypatch):
    (a, _), (b, _), (c, tc) = abc
    b.kill_switch.activate("stop on B")
    a.kill_switch.activate("stop on A too")
    break_audit(a, monkeypatch, "kill_switch_reset")

    with pytest.raises(AuditError):
        reset_emergency_stop(a.kill_switch, "resume")
    assert a.kill_switch.is_active and emergency_stop_status()["latched"]
    assert events(a, "emergency_latch_cleared") == []


def test_reset_fails_closed_if_latch_clearance_cannot_be_audited(abc, local_server, monkeypatch):
    (a, _), (b, _), (c, tc) = abc
    b.kill_switch.activate("stop on B")
    break_audit(a, monkeypatch, "emergency_latch_cleared")

    with pytest.raises(AuditError):
        reset_emergency_stop(a.kill_switch, "resume")
    assert emergency_stop_status()["latched"]
    # The API switch was reset in step 1, then RE-activated: state stays consistent.
    assert a.kill_switch.is_active
    assert "emergency_latch_cleared" in a.kill_switch.reason
    monkeypatch.undo()
    # C's own switch is untouched; the still-set latch is what refuses it.
    assert not c.kill_switch.is_active
    assert refused_code(c, tc, local_server.port) == "emergency_stop_latched"


def test_reset_refused_if_a_new_stop_happens_during_it(abc, local_server, monkeypatch):
    (a, _), (b, _), (c, tc) = abc
    b.kill_switch.activate("first stop")
    real = a.audit.record

    def record(kind, **details):
        result = real(kind, **details)
        if kind == "emergency_latch_cleared":
            c.kill_switch.activate("second stop, mid-reset")  # a NEW emergency
        return result

    monkeypatch.setattr(a.audit, "record", record)
    with pytest.raises(EmergencyResetError) as exc_info:
        reset_emergency_stop(a.kill_switch, "resume")
    assert exc_info.value.code == "new_activation_during_reset"
    assert emergency_stop_status()["latched"]  # the newer stop was not erased


# ------------------------------------------------------------ through the real API


@pytest.fixture
def api(tmp_path):
    """The real app, created FIRST in the test, so it is the reset authority."""
    app = create_app(Settings(audit_log_path=str(tmp_path / "api.jsonl")))
    return app, TestClient(app, base_url="http://localhost:8000")


def test_api_reset_and_status_stay_consistent(api, make_env, local_server, tmp_path):
    app, client = api
    other, target = make_env(audit_log_path=str(tmp_path / "other.jsonl"))
    assert is_reset_authority(app.state.services.kill_switch)

    client.post("/api/safety/kill-switch", json={"reason": "operator STOP"})
    status = client.get("/api/safety/status").json()
    assert status["kill_switch"]["active"] is True
    assert status["process_emergency_stop"]["latched"] is True
    assert status["process_emergency_stop"]["this_api_is_reset_authority"] is True
    assert refused_code(other, target, local_server.port) == "emergency_stop_latched"

    response = client.post("/api/safety/kill-switch/reset", json={"reason": "resume"})
    assert response.status_code == 200
    body = response.json()
    assert body["latch_cleared"] is True
    assert body["kill_switch"]["active"] is False and body["process_emergency_stop"]["latched"] is False
    status = client.get("/api/safety/status").json()
    assert status["kill_switch"]["active"] is False
    assert status["process_emergency_stop"]["latched"] is False
    ok, _ = asyncio.run(one_request(other, target, local_server.port))
    assert ok.completed


def test_api_reset_refused_while_assessment_active(api, make_env, local_server, tmp_path):
    app, client = api
    other, target = make_env(audit_log_path=str(tmp_path / "other.jsonl"))

    async def go():
        async with other.open_assessment(target):
            return await asyncio.to_thread(
                client.post, "/api/safety/kill-switch/reset", json={"reason": "now"}
            )

    response = asyncio.run(go())
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "assessment_active"


def test_api_reset_with_broken_audit_is_503_and_latch_stays(api, monkeypatch):
    app, client = api
    services = app.state.services
    client.post("/api/safety/kill-switch", json={"reason": "operator STOP"})
    break_audit(services, monkeypatch, "emergency_latch_cleared")

    response = client.post("/api/safety/kill-switch/reset", json={"reason": "resume"})
    assert response.status_code == 503
    status = client.get("/api/safety/status").json()
    assert status["process_emergency_stop"]["latched"] is True
    assert status["kill_switch"]["active"] is True


def test_second_app_cannot_take_over_the_reset(api, tmp_path):
    app, client = api
    late_app = create_app(Settings(audit_log_path=str(tmp_path / "late.jsonl")))
    late = TestClient(late_app, base_url="http://localhost:8000")
    assert app.state.emergency_reset_authority is True
    assert late_app.state.emergency_reset_authority is False

    client.post("/api/safety/kill-switch", json={"reason": "operator STOP"})
    assert late.get("/api/safety/status").json()["process_emergency_stop"][
        "this_api_is_reset_authority"] is False
    response = late.post("/api/safety/kill-switch/reset", json={"reason": "take over"})
    assert response.status_code == 409
    assert response.json()["detail"]["code"] == "not_reset_authority"
    assert emergency_stop_status()["latched"]
    # The real authority still works.
    assert client.post("/api/safety/kill-switch/reset", json={"reason": "resume"}).status_code == 200
    assert not emergency_stop_status()["latched"]

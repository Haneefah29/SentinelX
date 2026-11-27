"""The assessment slot and emergency stop are PROCESS-wide.

Every test here builds TWO independent Services instances (separate gates,
kill switches, audit logs) in this one Python process, which is exactly the
situation that used to allow two simultaneous assessments.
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
from src.orchestrator import gate as gate_module
from src.orchestrator.gate import (
    PROPAGATED_STOP_ACTOR,
    AssessmentError,
    active_assessment,
    emergency_stop_status,
    reset_emergency_stop,
)


@pytest.fixture
def two_instances(make_env, tmp_path):
    """(services_a, target_a), (services_b, target_b): fully independent."""
    a = make_env(audit_log_path=str(tmp_path / "a.jsonl"))
    b = make_env(audit_log_path=str(tmp_path / "b.jsonl"))
    assert a[0].gate is not b[0].gate and a[0].kill_switch is not b[0].kill_switch
    return a, b


def events(services, event_type):
    return [e for e in services.audit.recent(500) if e["event_type"] == event_type]


async def complete_one(services, target, port):
    """Open an assessment, make one request, return (result, session)."""
    async with services.open_assessment(target) as session:
        return await session.http.request("GET", f"http://localhost:{port}/ok"), session


# ------------------------------------------------------------ one at a time


def test_second_instance_refused_while_first_is_active(two_instances, local_server):
    (a, ta), (b, tb) = two_instances

    async def go():
        async with a.open_assessment(ta) as first:
            with pytest.raises(AssessmentError) as exc_info:
                async with b.open_assessment(tb):
                    pass
            ok = await first.http.request("GET", f"http://localhost:{local_server.port}/ok")
            return exc_info.value.code, first.is_active, ok

    code, still_active, ok = asyncio.run(go())
    assert code == "assessment_active"
    assert still_active and ok.completed
    assert events(b, "assessment_refused")[-1]["details"]["code"] == "assessment_active"
    assert events(b, "assessment_started") == []


def test_combined_concurrency_never_exceeds_the_limit(make_env, local_server, tmp_path):
    a, ta = make_env(audit_log_path=str(tmp_path / "a.jsonl"), max_concurrent_requests=2)
    b, tb = make_env(audit_log_path=str(tmp_path / "b.jsonl"), max_concurrent_requests=2)
    url = f"http://localhost:{local_server.port}/concurrency"

    async def run_batch(services, target):
        async with services.open_assessment(target) as session:
            return await asyncio.gather(*(session.http.request("GET", url) for _ in range(6)))

    async def go():
        # Both instances try to run a batch at the SAME time.
        return await asyncio.gather(run_batch(a, ta), run_batch(b, tb), return_exceptions=True)

    outcome_a, outcome_b = asyncio.run(go())
    assert all(r.completed for r in outcome_a)
    assert isinstance(outcome_b, AssessmentError) and outcome_b.code == "assessment_active"
    assert local_server.max_active <= 2  # server-observed, across both instances


def test_budgets_stay_per_assessment(make_env, local_server, tmp_path):
    a, ta = make_env(audit_log_path=str(tmp_path / "a.jsonl"), max_requests_per_assessment=2)
    b, tb = make_env(audit_log_path=str(tmp_path / "b.jsonl"), max_requests_per_assessment=2)
    url = f"http://localhost:{local_server.port}/ok"

    async def three(services, target):
        async with services.open_assessment(target) as session:
            return [(await session.http.request("GET", url)).code for _ in range(3)]

    expected = ["ok", "ok", "request_budget_exhausted"]
    assert asyncio.run(three(a, ta)) == expected
    assert asyncio.run(three(b, tb)) == expected  # fresh budget, not shared or leaked


# ------------------------------------------------------------ emergency stop


def test_stop_on_another_instance_stops_the_active_assessment(two_instances, local_server):
    (a, ta), (b, tb) = two_instances

    def press_stop_on_b():
        time.sleep(0.4)
        b.kill_switch.activate("operator stop on instance B")

    async def go():
        async with a.open_assessment(ta) as session:
            threading.Thread(target=press_stop_on_b).start()
            slow = await session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            after = await session.http.request("GET", f"http://localhost:{local_server.port}/ok")
            return slow, after, session

    started = time.monotonic()
    slow, after, session = asyncio.run(go())

    assert slow.outcome == "cancelled"  # in-flight request interrupted
    assert time.monotonic() - started < 3
    assert after.code == "assessment_not_active" and after.network_attempts == 0
    assert session.state == "stopped"
    assert len(local_server.requests) == 1
    # Instance A recorded WHY it stopped, in its own audit log.
    activation = events(a, "kill_switch_activated")[-1]["details"]
    assert activation["actor"] == PROPAGATED_STOP_ACTOR
    assert "operator stop on instance B" in activation["reason"]
    assert events(a, "assessment_ended")[-1]["details"]["state"] == "stopped"
    assert active_assessment() is None


def test_api_emergency_stop_reaches_an_assessment_opened_elsewhere(make_env, local_server, tmp_path):
    """The real API endpoint, on its own app/services, stops an assessment
    that was opened through a completely different services instance."""
    api_app = create_app(Settings(audit_log_path=str(tmp_path / "api.jsonl")))
    api = TestClient(api_app, base_url="http://localhost:8000")
    other, target = make_env(audit_log_path=str(tmp_path / "other.jsonl"))
    assert api_app.state.services.gate is not other.gate

    def press_api_stop():
        time.sleep(0.4)
        response = api.post("/api/safety/kill-switch", json={"reason": "operator pressed STOP"})
        assert response.status_code == 200

    async def go():
        async with other.open_assessment(target) as session:
            threading.Thread(target=press_api_stop).start()
            result = await session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            return result, session

    started = time.monotonic()
    result, session = asyncio.run(go())
    assert result.outcome == "cancelled" and session.state == "stopped"
    assert time.monotonic() - started < 3
    assert other.kill_switch.is_active
    assert events(other, "kill_switch_activated")[-1]["details"]["actor"] == PROPAGATED_STOP_ACTOR
    assert active_assessment() is None


def test_stop_with_nothing_running_does_not_touch_other_instances(two_instances):
    (a, _), (b, _) = two_instances
    a.kill_switch.activate("stop while idle")
    assert not b.kill_switch.is_active  # propagation only targets the active assessment


# ------------------------------------------------------------ slot release on every path


def _break(services, monkeypatch, event_type):
    real = services.audit.record

    def record(kind, **details):
        if kind == event_type:
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)


@pytest.mark.parametrize(
    "path",
    ["normal", "exception", "cancellation", "kill_switch", "start_audit_failure",
     "end_audit_failure", "partial_initialisation", "kill_switch_startup_race"],
)
def test_slot_is_free_again_after_every_exit_path(two_instances, local_server, monkeypatch, path):
    (a, ta), (b, tb) = two_instances
    port = local_server.port

    async def body_on_a():
        async with a.open_assessment(ta) as session:
            if path == "exception":
                raise ValueError("boom")
            if path == "kill_switch":
                a.kill_switch.activate("stop")
            if path == "cancellation":
                await session.http.request("GET", f"http://localhost:{port}/slow?s=10")

    async def run_on_a():
        if path == "cancellation":
            task = asyncio.create_task(body_on_a())
            await asyncio.sleep(0.3)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        else:
            await body_on_a()

    if path == "start_audit_failure":
        _break(a, monkeypatch, "assessment_started")
    elif path == "end_audit_failure":
        _break(a, monkeypatch, "assessment_ended")
    elif path == "partial_initialisation":
        real_client = gate_module.SafeHttpClient
        calls = []

        def explode_once(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("client construction failed")
            return real_client(*args, **kwargs)

        monkeypatch.setattr(gate_module, "SafeHttpClient", explode_once)
    elif path == "kill_switch_startup_race":
        real_register = a.kill_switch.register_cancellable

        def racing(description, cancel):
            a.kill_switch.activate("pressed during startup")
            return real_register(description, cancel)

        monkeypatch.setattr(a.kill_switch, "register_cancellable", racing)

    try:
        asyncio.run(run_on_a())
    except (ValueError, AuditError, RuntimeError, AssessmentError):
        pass  # each path's expected error; what matters is the slot below

    assert active_assessment() is None, f"slot still occupied after {path}"
    if emergency_stop_status()["latched"]:
        # Paths that tripped a kill switch also set the process-wide latch;
        # clear it the only allowed way: audited reset via the authority (A),
        # once A's audit log works again.
        monkeypatch.undo()
        reset_emergency_stop(a.kill_switch, "operator resumes after investigation")
        assert not emergency_stop_status()["latched"]
    # The OTHER, healthy instance can now run a full assessment.
    result, session = asyncio.run(complete_one(b, tb, port))
    assert result.completed and session.state == "completed"
    assert active_assessment() is None

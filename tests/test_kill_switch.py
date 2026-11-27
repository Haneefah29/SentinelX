"""Kill switch: blocks new work and cancels pending work."""

import asyncio

import pytest

from src.security.kill_switch import KillSwitchActiveError


def test_activation_cancels_registered_work(services):
    cancelled = []
    services.kill_switch.register_cancellable("job-a", lambda: cancelled.append("a"))
    services.kill_switch.register_cancellable("job-b", lambda: cancelled.append("b"))

    result = services.kill_switch.activate("operator pressed stop")

    assert sorted(cancelled) == ["a", "b"]
    assert sorted(result["cancelled"]) == ["job-a", "job-b"]
    assert services.kill_switch.is_active
    assert services.kill_switch.pending_count == 0


def test_finished_work_is_not_cancelled(services):
    cancelled = []
    unregister = services.kill_switch.register_cancellable("done", lambda: cancelled.append(1))
    unregister()  # work completed normally

    services.kill_switch.activate("stop")
    assert cancelled == []


def test_one_failing_canceller_does_not_stop_the_others(services):
    cancelled = []

    def broken():
        raise RuntimeError("boom")

    services.kill_switch.register_cancellable("broken", broken)
    services.kill_switch.register_cancellable("good", lambda: cancelled.append("good"))

    result = services.kill_switch.activate("stop")

    assert cancelled == ["good"]
    assert result["cancel_failures"][0]["work"] == "broken"


def test_new_work_refused_after_activation(services):
    services.kill_switch.activate("stop")

    with pytest.raises(KillSwitchActiveError):
        services.kill_switch.register_cancellable("late", lambda: None)
    with pytest.raises(KillSwitchActiveError):
        services.kill_switch.raise_if_active()


def test_cancels_a_running_asyncio_task(services):
    """Simulates the pattern Milestone 3 will use for in-flight requests."""

    async def scenario():
        loop = asyncio.get_running_loop()
        task = asyncio.create_task(asyncio.sleep(60))  # stands in for a slow request
        services.kill_switch.register_cancellable(
            "slow request", lambda: loop.call_soon_threadsafe(task.cancel)
        )
        services.kill_switch.activate("stop")
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(asyncio.wait_for(scenario(), timeout=5))


def test_activate_twice_is_safe_and_keeps_first_reason(services):
    services.kill_switch.activate("first")
    result = services.kill_switch.activate("second")

    assert result["already_active"] is True
    assert services.kill_switch.reason == "first"


def test_unaudited_activation_is_exposed_not_hidden(services, monkeypatch):
    from src.monitoring.audit import AuditError

    real = services.audit.record

    def broken(event_type, **details):
        raise AuditError("disk full")

    monkeypatch.setattr(services.audit, "record", broken)
    result = services.kill_switch.activate("stop while audit is down")

    assert services.kill_switch.is_active  # the stop itself never depends on the log
    assert result["audit_recorded"] is False and "disk full" in result["audit_error"]
    status = services.kill_switch.status()
    assert status["unaudited_events"][0]["reason"] == "stop while audit is down"

    # Once the log works again, the reset writes the missed activation into it.
    monkeypatch.setattr(services.audit, "record", real)
    services.kill_switch.reset("audit restored")
    reset_event = services.audit.recent(1)[0]
    assert reset_event["event_type"] == "kill_switch_reset"
    assert reset_event["details"]["previously_unaudited"][0]["reason"] == "stop while audit is down"
    assert services.kill_switch.status()["unaudited_events"] == []


def test_reset_is_explicit_and_audited(services):
    services.kill_switch.activate("stop")
    services.kill_switch.reset("investigated, resuming")

    assert not services.kill_switch.is_active
    events = [e["event_type"] for e in services.audit.recent()]
    assert events == ["kill_switch_activated", "kill_switch_reset"]

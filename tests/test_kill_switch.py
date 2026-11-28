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


# ---------------------------------------------------------------- activation_barrier


def _activate_in_thread(kill_switch, reason="stop from another thread"):
    import threading

    done = threading.Event()

    def run():
        kill_switch.activate(reason)
        done.set()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, done


def test_barrier_reports_whether_the_switch_is_inactive(services):
    with services.kill_switch.activation_barrier() as inactive:
        assert inactive is True
    services.kill_switch.activate("stop")
    with services.kill_switch.activation_barrier() as inactive:
        assert inactive is False


def test_activation_from_another_thread_waits_for_the_barrier(services):
    """Direct activation of the switch cannot interleave with the body."""
    ks = services.kill_switch
    with ks.activation_barrier() as inactive:
        assert inactive
        thread, done = _activate_in_thread(ks)
        assert not done.wait(0.3)  # activate() is blocked on the barrier
        assert not ks.is_active  # still inactive for the whole body
        services.audit.record("work_inside_barrier")
    assert done.wait(5)  # then it proceeds normally
    thread.join(5)
    assert ks.is_active
    events = [e["event_type"] for e in services.audit.recent()]
    assert events.index("work_inside_barrier") < events.index("kill_switch_activated")


def test_barrier_is_not_reentrant_and_does_not_deadlock(services):
    ks = services.kill_switch
    with ks.activation_barrier():
        with pytest.raises(RuntimeError, match="not reentrant"):
            with ks.activation_barrier():
                pass  # pragma: no cover
    # The lock was released: activation works immediately afterwards.
    thread, done = _activate_in_thread(ks)
    assert done.wait(5)


def test_barrier_releases_the_lock_when_the_body_raises(services):
    ks = services.kill_switch
    with pytest.raises(ValueError):
        with ks.activation_barrier():
            raise ValueError("body failed")
    thread, done = _activate_in_thread(ks)
    assert done.wait(5) and ks.is_active


def test_barriers_from_two_threads_are_mutually_exclusive(services):
    import threading

    ks = services.kill_switch
    entered = threading.Event()

    def other():
        with ks.activation_barrier():
            entered.set()

    with ks.activation_barrier():
        thread = threading.Thread(target=other, daemon=True)
        thread.start()
        assert not entered.wait(0.3)
    assert entered.wait(5)
    thread.join(5)


def test_process_wide_latch_can_be_set_while_the_barrier_is_held(make_env, local_server):
    """Documents the NARROWER guarantee: the barrier holds off activation of
    the owning switch only. A stop pressed on ANOTHER services instance sets
    the process-wide latch first; it takes effect for this switch only once
    the propagated activation reaches it (after the barrier is released)."""
    from src.orchestrator.gate import emergency_stop_status

    owner, target = make_env()
    other, _ = make_env()

    async def scenario():
        async with owner.open_assessment(target) as session:
            with owner.kill_switch.activation_barrier() as inactive:
                assert inactive
                thread, done = _activate_in_thread(other.kill_switch, "stop on another instance")
                for _ in range(100):  # wait until the latch is visible
                    if emergency_stop_status()["latched"]:
                        break
                    await asyncio.sleep(0.01)
                assert emergency_stop_status()["latched"]  # latch set INSIDE the barrier
                assert not owner.kill_switch.is_active  # owner not yet reached
                assert not done.is_set()  # propagation is waiting on the barrier
            assert done.wait(5)
            thread.join(5)
            assert owner.kill_switch.is_active  # reached the owner after the barrier
            assert session.state == "stopped"

    asyncio.run(scenario())


def test_reset_is_explicit_and_audited(services):
    services.kill_switch.activate("stop")
    services.kill_switch.reset("investigated, resuming")

    assert not services.kill_switch.is_active
    events = [e["event_type"] for e in services.audit.recent()]
    assert events == ["kill_switch_activated", "kill_switch_reset"]

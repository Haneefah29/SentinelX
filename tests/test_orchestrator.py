"""NetworkGate / assessment sessions (docs/orchestrator-requirements.md, R1).

Covers every acceptance test in the requirements, plus the lifecycle,
cleanup and failure paths: partial initialisation, kill-switch
registration races, audit failures during start and end, exceptions,
cancellation, wrong event loops and token forgery.
"""

import asyncio
import copy
import pickle
import threading

import pytest

from src.monitoring.audit import AuditError
from src.orchestrator import gate as gate_module
from src.orchestrator.gate import AssessmentError
from src.orchestrator.token import AssessmentToken
from src.security.limits import RequestBudget
from src.tools.http.client import SafeHttpClient


def events(services, event_type):
    return [e for e in services.audit.recent(500) if e["event_type"] == event_type]


def run(coro):
    return asyncio.run(coro)


# ============================================================ acceptance tests


def test_requests_in_one_session_share_one_budget(make_env, local_server):
    services, target = make_env(max_requests_per_assessment=3)
    url = f"http://localhost:{local_server.port}/ok"

    async def go():
        async with services.open_assessment(target) as session:
            first = [await session.http.request("GET", url) for _ in range(2)]
            second = [await session.http.request("GET", url) for _ in range(2)]
            return first + second, session.requests_used, session.requests_remaining

    results, used, remaining = run(go())
    assert [r.code for r in results] == ["ok", "ok", "ok", "request_budget_exhausted"]
    assert (used, remaining) == (3, 0)
    assert len(local_server.requests) == 3


def test_each_assessment_gets_a_fresh_budget(make_env, local_server):
    services, target = make_env(max_requests_per_assessment=1)
    url = f"http://localhost:{local_server.port}/ok"

    async def one_assessment():
        async with services.open_assessment(target) as session:
            return [(await session.http.request("GET", url)).code for _ in range(2)]

    assert run(one_assessment()) == ["ok", "request_budget_exhausted"]
    assert run(one_assessment()) == ["ok", "request_budget_exhausted"]


def test_concurrency_never_exceeds_the_global_limit(make_env, local_server):
    services, target = make_env(max_concurrent_requests=2)
    url = f"http://localhost:{local_server.port}/concurrency"

    async def go():
        async with services.open_assessment(target) as session:
            # The client uses the GATE's semaphore, not one of its own.
            assert session._client._semaphore is services.gate._semaphore
            return await asyncio.gather(*(session.http.request("GET", url) for _ in range(8)))

    results = run(go())
    assert all(r.completed for r in results)
    assert local_server.max_active == 2  # server-observed maximum


def test_second_assessment_refused_while_one_is_active(make_env, local_server):
    services, target = make_env()

    async def go():
        async with services.open_assessment(target) as first:
            with pytest.raises(AssessmentError) as exc_info:
                async with services.open_assessment(target):
                    pass
            assert first.is_active  # the first one is unaffected
            ok = await first.http.request("GET", f"http://localhost:{local_server.port}/ok")
            return exc_info.value.code, ok

    code, ok = run(go())
    assert code == "assessment_active" and ok.completed
    assert events(services, "assessment_refused")[-1]["details"]["code"] == "assessment_active"


def test_second_assessment_refused_from_another_thread_and_loop(make_env):
    services, target = make_env()
    outcome = {}

    def other_thread():
        async def attempt():
            async with services.open_assessment(target):
                pass

        try:
            asyncio.run(attempt())
        except AssessmentError as exc:
            outcome["code"] = exc.code

    async def go():
        async with services.open_assessment(target):
            t = threading.Thread(target=other_thread)
            t.start()
            await asyncio.to_thread(t.join)

    run(go())
    assert outcome == {"code": "assessment_active"}


def test_no_requests_after_the_session_closes(make_env, local_server):
    spy_services, target = make_env()
    url = f"http://localhost:{local_server.port}/ok"

    async def go():
        async with spy_services.open_assessment(target) as session:
            raw_client = session._client  # code that (wrongly) kept a reference
        after_session = await session.http.request("GET", url)
        after_client = await raw_client.request("GET", url)
        return session, raw_client, after_session, after_client

    session, raw_client, after_session, after_client = run(go())
    assert after_session.code == "assessment_not_active"
    assert after_client.code == "assessment_closed"
    assert not raw_client._token.is_valid()
    assert local_server.requests == []
    assert session.state == "completed"


# ============================================================ lifecycle & audit


def test_start_and_end_are_audited_with_the_assessment_id(make_env, local_server):
    services, target = make_env()

    async def go():
        async with services.open_assessment(target) as session:
            await session.http.request("GET", f"http://localhost:{local_server.port}/ok")
            return session.assessment_id

    assessment_id = run(go())
    started = events(services, "assessment_started")[-1]["details"]
    ended = events(services, "assessment_ended")[-1]["details"]
    assert started["assessment_id"] == ended["assessment_id"] == assessment_id
    assert started["target_id"] == target.id
    assert ended["state"] == "completed" and ended["requests_used"] == 1
    assert ended["cleanup_problems"] == []
    # Every event in between carries the same id (context_id for decisions).
    decision = events(services, "policy_decision")[-1]["details"]
    response = events(services, "http_response")[-1]["details"]
    assert decision["context_id"] == assessment_id
    assert response["assessment_id"] == assessment_id
    assert services.gate.active_session is None


def test_context_id_never_changes_a_decision(services, local_target):
    url = "http://localhost:3000/ok"
    budget_a, budget_b = RequestBudget(5), RequestBudget(5)
    for method, u in [("GET", url), ("DELETE", url), ("GET", "http://evil.example/")]:
        plain = services.policy.authorise_request(local_target, method, u, budget_a)
        tagged = services.policy.authorise_request(local_target, method, u, budget_b,
                                                   context_id="anything-at-all")
        assert plain == tagged


def test_start_not_audited_means_no_assessment(make_env, local_server, monkeypatch):
    services, target = make_env()
    real = services.audit.record

    def broken(kind, **details):
        if kind == "assessment_started":
            raise AuditError("disk full")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", broken)
    entered = []

    async def go():
        async with services.open_assessment(target):
            entered.append(True)

    with pytest.raises(AuditError):
        run(go())
    assert entered == []  # the body never ran
    assert services.gate.active_session is None  # slot released
    assert services.gate._live_token is None  # no client was ever issued
    assert services.kill_switch.is_active
    assert events(services, "assessment_ended") == []  # nothing to end: it never started


def test_exception_in_body_cleans_up_and_is_reraised(make_env):
    services, target = make_env()

    async def go():
        async with services.open_assessment(target) as session:
            holder["session"] = session
            raise ValueError("orchestrator bug")

    holder = {}
    with pytest.raises(ValueError, match="orchestrator bug"):
        run(go())
    session = holder["session"]
    assert session.state == "failed" and "orchestrator bug" in session.failure_reason
    assert not session._client._token.is_valid()
    assert services.gate.active_session is None
    ended = events(services, "assessment_ended")[-1]["details"]
    assert ended["state"] == "failed" and "orchestrator bug" in ended["reason"]


def test_cancelled_assessment_task_cleans_up(make_env, local_server):
    services, target = make_env(request_timeout_seconds=30)
    holder = {}

    async def body():
        async with services.open_assessment(target) as session:
            holder["session"] = session
            await session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")

    async def go():
        task = asyncio.create_task(body())
        await asyncio.sleep(0.3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run(go())
    assert holder["session"].state == "stopped"
    assert services.gate.active_session is None
    assert events(services, "assessment_ended")[-1]["details"]["state"] == "stopped"
    assert services.kill_switch.pending_count == 0


def test_kill_switch_mid_assessment_stops_it(make_env, local_server):
    services, target = make_env()

    async def go():
        async with services.open_assessment(target) as session:
            services.kill_switch.activate("operator stop")
            after = await session.http.request("GET", f"http://localhost:{local_server.port}/ok")
            return session, after

    session, after = run(go())
    assert session.state == "stopped" and after.code == "assessment_not_active"
    assert events(services, "assessment_ended")[-1]["details"]["state"] == "stopped"
    assert local_server.requests == []


def test_end_not_audited_raises_and_still_releases_everything(make_env, monkeypatch):
    services, target = make_env()
    real = services.audit.record

    def broken(kind, **details):
        if kind == "assessment_ended":
            raise AuditError("disk full")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", broken)
    holder = {}

    async def go():
        async with services.open_assessment(target) as session:
            holder["session"] = session

    with pytest.raises(AuditError):
        run(go())
    session = holder["session"]
    assert session.state == "failed"
    assert not session._client._token.is_valid()
    assert services.gate.active_session is None  # slot released...
    assert services.kill_switch.is_active  # ...but nothing new can start unaudited

    async def next_one():
        async with services.open_assessment(target):
            pass

    with pytest.raises(AssessmentError) as exc_info:
        run(next_one())
    assert exc_info.value.code == "kill_switch_active"


# ============================================================ partial initialisation


def test_client_construction_failure_after_start(make_env, monkeypatch):
    """Failure AFTER `assessment_started`: everything created is cleaned up,
    the slot is released, and the failure is recorded as the end event."""
    services, target = make_env()

    def exploding_client(*args, **kwargs):
        raise RuntimeError("could not build client")

    monkeypatch.setattr(gate_module, "SafeHttpClient", exploding_client)

    async def go():
        async with services.open_assessment(target):
            pytest.fail("body must not run")

    with pytest.raises(RuntimeError, match="could not build client"):
        run(go())
    assert services.gate.active_session is None
    assert services.gate._live_token is None
    ended = events(services, "assessment_ended")[-1]["details"]
    assert ended["state"] == "failed" and "could not build client" in ended["reason"]


def test_kill_switch_activated_during_startup_race(make_env, local_server, monkeypatch):
    """The kill switch fires between claiming the slot and registering."""
    services, target = make_env()
    real_register = services.kill_switch.register_cancellable

    def racing_register(description, cancel):
        services.kill_switch.activate("pressed during startup")
        return real_register(description, cancel)  # now raises KillSwitchActiveError

    monkeypatch.setattr(services.kill_switch, "register_cancellable", racing_register)
    holder = {}
    real_init = gate_module.SafeHttpClient

    def capture(*args, **kwargs):
        holder["client"] = real_init(*args, **kwargs)
        return holder["client"]

    monkeypatch.setattr(gate_module, "SafeHttpClient", capture)

    async def go():
        async with services.open_assessment(target):
            pytest.fail("body must not run")

    with pytest.raises(AssessmentError) as exc_info:
        run(go())
    assert exc_info.value.code == "kill_switch_active"
    assert services.gate.active_session is None
    # The client that was already built is unusable (token revoked, closed).
    late = run(holder["client"].request("GET", f"http://localhost:{local_server.port}/ok"))
    assert late.code == "assessment_closed"
    assert local_server.requests == []
    assert events(services, "assessment_ended")[-1]["details"]["state"] == "stopped"


def test_unregister_failure_does_not_leave_the_slot_occupied(make_env, monkeypatch):
    services, target = make_env()
    real_register = services.kill_switch.register_cancellable

    def register_with_broken_unregister(description, cancel):
        real_unregister = real_register(description, cancel)

        def broken():
            real_unregister()
            raise RuntimeError("unregister exploded")

        return broken

    monkeypatch.setattr(services.kill_switch, "register_cancellable", register_with_broken_unregister)

    async def go():
        async with services.open_assessment(target):
            pass

    run(go())
    assert services.gate.active_session is None
    ended = events(services, "assessment_ended")[-1]["details"]
    assert any("unregister exploded" in p for p in ended["cleanup_problems"])


def test_client_close_failure_does_not_leave_the_slot_occupied(make_env, monkeypatch):
    services, target = make_env()

    async def go():
        async with services.open_assessment(target) as session:
            async def broken_close():
                raise RuntimeError("close exploded")

            monkeypatch.setattr(session._client, "aclose", broken_close)

    run(go())
    assert services.gate.active_session is None
    ended = events(services, "assessment_ended")[-1]["details"]
    assert any("close exploded" in p for p in ended["cleanup_problems"])


# ============================================================ event loops


def test_session_refuses_use_from_another_event_loop(make_env, local_server):
    services, target = make_env()
    url = f"http://localhost:{local_server.port}/ok"

    async def go():
        async with services.open_assessment(target) as session:
            def other_loop():
                via_session = asyncio.run(session.http.request("GET", url))
                via_client = asyncio.run(session._client.request("GET", url))
                return via_session.code, via_client.code

            return await asyncio.to_thread(other_loop)

    assert run(go()) == ("wrong_event_loop", "wrong_event_loop")
    assert local_server.requests == []


# ============================================================ token


def test_token_cannot_be_forged_or_copied(make_env):
    services, target = make_env()

    async def go():
        async with services.open_assessment(target) as session:
            live = session._client._token
            forged = AssessmentToken(services.gate, live.assessment_id, live.target_id, live.loop)
            assert live.is_valid() and not forged.is_valid()
            for duplicate in (copy.copy, copy.deepcopy, pickle.dumps):
                with pytest.raises(TypeError):
                    duplicate(live)
            with pytest.raises(PermissionError):
                SafeHttpClient(
                    target, services.policy, services.kill_switch, services.audit,
                    services.limits, services.destinations,
                    token=forged, budget=RequestBudget(1), semaphore=asyncio.Semaphore(1),
                )
            return live

    live = run(go())
    assert not live.is_valid()  # revoked when the assessment ended


def test_client_cannot_be_built_without_the_gate(make_env):
    services, target = make_env()
    common = (target, services.policy, services.kill_switch, services.audit,
              services.limits, services.destinations)

    with pytest.raises(TypeError):  # no token at all
        SafeHttpClient(*common)
    for bogus in (None, "token", object()):
        with pytest.raises(PermissionError):
            SafeHttpClient(*common, token=bogus, budget=RequestBudget(1),
                           semaphore=asyncio.Semaphore(1))


def test_refused_opening_never_takes_the_slot(make_env, monkeypatch):
    services, target = make_env()

    def broken(kind, **details):
        raise AuditError("disk full")

    services.kill_switch.activate("stop")
    monkeypatch.setattr(services.audit, "record", broken)

    async def go():
        async with services.open_assessment(target):
            pass

    with pytest.raises(AuditError):  # even the refusal cannot be recorded
        run(go())
    assert services.gate.active_session is None


def test_kill_switch_active_check_happens_before_any_work(make_env):
    services, target = make_env()
    services.kill_switch.activate("stop")

    async def go():
        async with services.open_assessment(target):
            pass

    with pytest.raises(AssessmentError):
        run(go())
    assert events(services, "assessment_started") == []  # refused before anything began

"""Sequential run loop: halt handling, caps, no retries, audit and failures.

Most tests use a network-free stand-in for the reflection method (so a run
of 51 verifications costs no requests); budget, real-network and end-to-end
tests use the real method against the 127.0.0.1 test server.
"""

import asyncio
import json
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from src.agent import runner as runner_mod
from src.agent.proposals import ProposalGuard
from src.agent.runner import AgentRunner, MAX_VERIFICATIONS_PER_RUN
from src.monitoring.audit import AuditError
from src.verification import engine as engine_mod
from src.verification import findings as F
from src.verification.engine import VerificationEngine
from src.verification.models import (
    Category,
    Evidence,
    FindingAction,
    VerificationOutcome,
    VerificationResult,
    VerificationStatus,
)
from src.verification.observations import normalise_observation
from tests.http_support import SpyBackend

A = FindingAction
S = VerificationStatus


@pytest.fixture
def env(make_env, local_server):
    services, target = make_env(spy=SpyBackend())
    return build(services, target, local_server)


def build(services, target, local_server):
    engine = VerificationEngine(audit=services.audit, kill_switch=services.kill_switch,
                                registry=services.targets, store=F.FindingStore())
    runner = AgentRunner(engine=engine, audit=services.audit, kill_switch=services.kill_switch)
    return services, target, engine, runner, f"http://localhost:{local_server.port}"


def observe(services, target, session, url, parameter="q"):
    return normalise_observation(
        {"target_id": target.id, "category": "reflected_input", "url": url, "parameter": parameter},
        session=session, registry=services.targets, policy=services.policy)


def execute(services, target, runner, urls, *, before=None, params=None):
    """Open an assessment, build observations, run them; return (report, session)."""
    async def go():
        async with services.open_assessment(target) as session:
            obs = [observe(services, target, session, u, (params or {}).get(i, "q"))
                   for i, u in enumerate(urls)]
            if before:
                obs = before(session, obs) or obs
            return await runner.run(session, obs), session

    return asyncio.run(go())


def events(services, kind):
    return [e["details"] for e in services.audit.recent(500) if e["event_type"] == kind]


def break_audit(services, monkeypatch, *kinds):
    real = services.audit.record

    def record(kind, **details):
        if kind in kinds:
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)


def counting_method(status=S.NOT_REPRODUCED, after=None):
    """Network-free method returning a consistent outcome; counts calls."""
    calls = []

    async def method(obs, *, session, audit, kill_switch):
        calls.append(obs.id)
        n = len(calls)
        evidence = ()
        result = VerificationResult(
            id=f"run{n:05d}{obs.id[:8]}", observation_id=obs.id, assessment_id=obs.assessment_id,
            method="reflected_input", status=status, reason_code="fake", reason="fake",
            attempts=0, evidence_ids=(), started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc))
        if after:
            after(n)
        return VerificationOutcome(result, evidence)

    method.calls = calls
    return method


def use(monkeypatch, method):
    monkeypatch.setitem(engine_mod._METHODS, Category.REFLECTED_INPUT, method)
    return method


# ======================================================================= normal runs


def test_end_to_end_proposals_to_findings(make_env, local_server):
    """Guard -> runner -> engine -> findings, with the real method."""
    services, target = make_env(spy=SpyBackend())
    services, target, engine, runner, base = build(services, target, local_server)
    guard = ProposalGuard(audit=services.audit, kill_switch=services.kill_switch,
                          registry=services.targets, policy=services.policy)
    raw = json.dumps({"proposals": [
        {"category": "reflected_input", "url": f"{base}/reflect", "parameter": "q",
         "rationale": "search box echoes input"},
        {"category": "reflected_input", "url": f"{base}/no-reflect", "parameter": "q"},
        {"category": "reflected_input", "url": f"{base}/reflect", "parameter": "q", "severity": "critical"},
    ]})

    async def go():
        async with services.open_assessment(target) as session:
            proposed = guard.evaluate(raw, session=session)
            return proposed, await runner.run(session, proposed.observations), session

    proposed, report, session = asyncio.run(go())
    assert len(proposed.observations) == 2 and proposed.rejections[0].code == "forbidden_field"
    assert (report.status, report.stop_reason, report.skipped) == ("completed", None, 0)
    assert [o.finding_action for o in report.outcomes] == [A.CREATED, A.NONE]
    (finding,) = engine.store.findings(session.assessment_id)
    assert finding.severity.value == "low"  # from FINDING_RULES, not the model


def test_run_events_are_audited_with_counts_only(env, monkeypatch):
    services, target, engine, runner, base = env
    use(monkeypatch, counting_method())
    report, session = execute(services, target, runner, [f"{base}/a", f"{base}/b"])
    (started,) = events(services, "agent_run_started")
    (finished,) = events(services, "agent_run_finished")
    assert started == {"run_id": report.run_id, "assessment_id": session.assessment_id,
                       "planned": 2, "over_cap": 0}
    assert finished["status"] == "completed" and finished["verified"] == 2
    assert finished["actions"] == {"none": 2} and finished["skipped"] == 0
    assert "://" not in json.dumps([started, finished])


def test_empty_list_or_tuple_is_an_audited_zero_work_run(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method())

    async def go():
        async with services.open_assessment(target) as session:
            return [await runner.run(session, value) for value in ([], ())]

    reports = asyncio.run(go())
    assert all(r.status == "completed" and r.outcomes == () for r in reports)
    assert method.calls == [] and len(events(services, "agent_run_started")) == 2


@pytest.mark.parametrize(
    "make_value",
    [lambda obs: None, lambda obs: "abc", lambda obs: {"x": 1}, lambda obs: iter([obs]),
     lambda obs: {obs}, lambda obs: [obs, "not an observation"], lambda obs: (obs, {"url": "x"})],
    ids=["none", "string", "dict", "generator", "set", "list_with_string", "tuple_with_dict"],
)
def test_invalid_observation_input_is_rejected_explicitly(env, monkeypatch, make_value):
    """Never a silent 'successful zero-work run': TypeError, before any
    audit record or verification."""
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method())

    async def go():
        async with services.open_assessment(target) as session:
            value = make_value(observe(services, target, session, f"{base}/a"))
            with pytest.raises(TypeError, match="list or tuple of Observation"):
                await runner.run(session, value)

    asyncio.run(go())
    assert method.calls == []
    assert events(services, "agent_run_started") == [] and events(services, "agent_run_finished") == []
    assert not services.kill_switch.is_active


def test_cap_of_fifty_runs_fifty_and_reports_the_rest_as_skipped(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method())
    urls = [f"{base}/p{i}" for i in range(MAX_VERIFICATIONS_PER_RUN + 3)]
    report, _ = execute(services, target, runner, urls)
    assert len(method.calls) == MAX_VERIFICATIONS_PER_RUN
    assert (report.status, report.stop_reason, report.skipped) == ("completed", "run_limit_reached", 3)
    assert events(services, "agent_run_started")[-1]["over_cap"] == 3


def test_no_retries_each_observation_runs_once(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method(status=S.VERIFICATION_FAILED))
    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b", f"{base}/c"])
    assert len(method.calls) == 3 == len(set(method.calls))
    assert report.status == "completed"


def test_a_single_invalid_observation_is_skipped_not_fatal(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method())

    def tamper(session, obs):
        return [obs[0], replace(obs[1], assessment_id="other"), obs[2]]

    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b", f"{base}/c"], before=tamper)
    assert [o.finding_action for o in report.outcomes] == [A.NONE, A.REFUSED, A.NONE]
    assert report.outcomes[1].reason_code == "assessment_mismatch"
    assert report.status == "completed" and len(method.calls) == 2


# ======================================================================= halts


def test_kill_switch_mid_run_stops_before_the_next_verification(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method(
        after=lambda n: n == 2 and services.kill_switch.activate("operator stop")))
    report, _ = execute(services, target, runner, [f"{base}/{c}" for c in "abcde"])
    assert len(method.calls) == 2
    assert (report.status, report.stop_reason, report.skipped) == ("stopped", "kill_switch_active", 3)


def test_latch_mid_run_stops(env, monkeypatch):
    services, target, engine, runner, base = env

    def latch(n):
        if n == 1:
            monkeypatch.setattr(runner_mod, "emergency_stop_status", lambda: {"latched": True})

    method = use(monkeypatch, counting_method(after=latch))
    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b"])
    assert len(method.calls) == 1 and report.stop_reason == "emergency_stop_latched"


def test_failed_closed_store_mid_run_stops(env, monkeypatch):
    services, target, engine, runner, base = env

    def fail(n):
        with engine.store.locked() as store:
            store.fail_closed("simulated")

    method = use(monkeypatch, counting_method(after=fail))
    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b"])
    assert len(method.calls) == 1 and report.stop_reason == "store_failed_closed"


def test_budget_exhaustion_stops_before_a_verification_that_cannot_finish(make_env, local_server):
    services, target = make_env(spy=SpyBackend(), max_requests_per_assessment=3)
    services, target, engine, runner, base = build(services, target, local_server)
    report, _ = execute(services, target, runner, [f"{base}/reflect", f"{base}/reflect-encoded"],
                        params={1: "term"})
    assert (report.status, report.stop_reason) == ("stopped", "budget_exhausted")
    assert len(report.outcomes) == 1 and len(local_server.requests) == 2  # 3rd request never sent


def test_stale_session_runs_nothing(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method())

    async def go():
        async with services.open_assessment(target) as old:
            obs = [observe(services, target, old, f"{base}/a")]
        async with services.open_assessment(target):
            return await runner.run(old, obs)

    report = asyncio.run(go())
    assert (report.status, report.stop_reason) == ("stopped", "assessment_not_active")
    assert method.calls == []


def test_audit_unavailable_outcome_stops_the_run(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method(status=S.INCONCLUSIVE))
    break_audit(services, monkeypatch, "finding_created")
    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b"])
    assert report.outcomes[0].finding_action is A.AUDIT_UNAVAILABLE
    assert (report.status, report.stop_reason) == ("stopped", "audit_unavailable")
    assert len(method.calls) == 1


@pytest.mark.parametrize("code", sorted(runner_mod.STOP_REFUSALS))
def test_terminal_refusals_stop_the_run(env, monkeypatch, code):
    services, target, engine, runner, base = env
    calls = []

    async def refuse(observation, *, session):
        from src.verification.models import EngineOutcome
        calls.append(1)
        return EngineOutcome(A.REFUSED, code)

    monkeypatch.setattr(engine, "verify", refuse)
    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b"])
    assert (report.status, report.stop_reason) == ("stopped", code) and len(calls) == 1


# ======================================================================= audit failures / exceptions


def test_start_audit_failure_runs_nothing_and_trips_the_kill_switch(env, monkeypatch):
    services, target, engine, runner, base = env
    method = use(monkeypatch, counting_method())
    break_audit(services, monkeypatch, "agent_run_started")
    report, _ = execute(services, target, runner, [f"{base}/a"])
    assert (report.status, report.stop_reason, report.skipped) == ("failed", "audit_unavailable", 1)
    assert method.calls == [] and services.kill_switch.is_active


def test_finish_audit_failure_keeps_outcomes_and_trips_the_kill_switch(env, monkeypatch):
    services, target, engine, runner, base = env
    use(monkeypatch, counting_method())
    break_audit(services, monkeypatch, "agent_run_finished")
    report, _ = execute(services, target, runner, [f"{base}/a", f"{base}/b"])
    assert (report.status, report.stop_reason) == ("failed", "audit_unavailable")
    assert len(report.outcomes) == 2 and services.kill_switch.is_active


def test_cancellation_is_recorded_and_propagates(env, monkeypatch):
    services, target, engine, runner, base = env

    async def slow(obs, *, session, audit, kill_switch):
        await asyncio.sleep(30)

    use(monkeypatch, slow)

    async def go():
        async with services.open_assessment(target) as session:
            obs = [observe(services, target, session, f"{base}/a")]
            task = asyncio.create_task(runner.run(session, obs))
            await asyncio.sleep(0.2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(go())
    finished = events(services, "agent_run_finished")[-1]
    assert finished["status"] == "cancelled" and finished["stop_reason"] == "CancelledError"


def test_unexpected_error_is_recorded_and_reraised_unchanged(env, monkeypatch):
    services, target, engine, runner, base = env

    async def explode(observation, *, session):
        raise LookupError("engine bug")

    monkeypatch.setattr(engine, "verify", explode)
    with pytest.raises(LookupError, match="engine bug"):
        execute(services, target, runner, [f"{base}/a"])
    assert events(services, "agent_run_finished")[-1]["status"] == "error"

"""Verification engine: dispatch, findings, audit-first transaction,
fail-closed behaviour, kill-switch interaction, limits and boundaries.

Network traffic goes only to the 127.0.0.1 test server (fake DNS + the
loopback-only SpyBackend). "Fake method" tests replace the dispatch entry
with a function that builds a consistent outcome WITHOUT any network use.
"""

import ast
import asyncio
import json
import threading
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.monitoring.audit import AuditError
from src.orchestrator.gate import AssessmentSession, reset_emergency_stop
from src.verification import engine as engine_mod
from src.verification import findings as F
from src.verification import reflection as reflection_module
from src.verification.engine import VerificationEngine
from src.verification.models import (
    Category,
    Evidence,
    FindingAction,
    FindingStatus,
    Severity,
    VerificationOutcome,
    VerificationResult,
    VerificationStatus,
)
from src.verification.observations import normalise_observation
from tests.http_support import SpyBackend

S = VerificationStatus
A = FindingAction
VERIFICATION_DIR = Path(engine_mod.__file__).parent


@pytest.fixture
def env(make_env, local_server):
    spy = SpyBackend()
    services, target = make_env(spy=spy)
    engine = VerificationEngine(audit=services.audit, kill_switch=services.kill_switch,
                                registry=services.targets, store=F.FindingStore())
    return services, target, engine, f"http://localhost:{local_server.port}"


def observe(services, target, session, url, parameter="q", **extra):
    raw = {"target_id": target.id, "category": "reflected_input", "url": url, "parameter": parameter}
    raw.update(extra)
    return normalise_observation(raw, session=session, registry=services.targets, policy=services.policy)


def run(services, target, engine, urls, *, before=None, parameter="q", extra=None):
    """Open one assessment; verify each URL in order; return (outcomes, session)."""
    async def go():
        async with services.open_assessment(target) as session:
            results = []
            for url in urls:
                obs = observe(services, target, session, url, parameter, **(extra or {}))
                if before:
                    before(session, obs)
                results.append(await engine.verify(obs, session=session))
            return results, session

    return asyncio.run(go())


def events(services, kind=None):
    return [e for e in services.audit.recent(500) if kind is None or e["event_type"] == kind]


def break_audit(services, monkeypatch, *kinds):
    real = services.audit.record

    def record(kind, **details):
        if kind in kinds:
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)


# ---- a network-free method that returns a CONSISTENT outcome ----------------
def _evidence(obs, attempt, *, status=200, html=True, unencoded=True):
    return Evidence(
        id=f"{obs.id[:8]}e{attempt}{datetime.now().microsecond:06d}"[:16], assessment_id=obs.assessment_id,
        observation_id=obs.id, attempt=attempt, request_method="GET",
        request_url_display="http://localhost/reflect?q=[REDACTED]", parameter=obs.parameter,
        marker=f"sx{attempt:016x}\"'<>xs{id(obs) % 10**16:016d}", http_outcome="completed", http_code="ok",
        status_code=status, content_type="text/html", html_response=html, body_sha256="0" * 64,
        body_length=1, excerpt="[SENTINELX_MARKER]", reflected=True, reflected_unencoded=unencoded,
        destination_ip="127.0.0.1", captured_at=datetime.now(timezone.utc),
    )


def fake_method(status, *, n_evidence=2, evidence_kw=None, result_kw=None, after=None):
    counter = {"n": 0}

    async def method(obs, *, session, audit, kill_switch):
        counter["n"] += 1
        evidence = tuple(_evidence(obs, i + 1, **(evidence_kw or {})) for i in range(n_evidence))
        result = VerificationResult(
            id=f"fake{counter['n']:04d}{obs.id[:8]}", observation_id=obs.id,
            assessment_id=obs.assessment_id, method="reflected_input", status=status,
            reason_code="fake", reason="fake", attempts=len(evidence),
            evidence_ids=tuple(e.id for e in evidence),
            started_at=datetime.now(timezone.utc), completed_at=datetime.now(timezone.utc),
        )
        if result_kw:
            result = replace(result, **result_kw)
        if after:
            after()
        return VerificationOutcome(result, evidence)

    return method


def use_method(monkeypatch, method):
    monkeypatch.setitem(engine_mod._METHODS, Category.REFLECTED_INPUT, method)


# ============================================================ core behaviour


def test_confirmed_reflection_creates_a_confirmed_low_finding(env, local_server):
    services, target, engine, base = env
    (out,), session = run(services, target, engine, [f"{base}/reflect"])
    assert out.finding_action is A.CREATED and out.stored
    f = out.finding
    assert (f.status, f.severity) == (FindingStatus.CONFIRMED, Severity.LOW)
    assert f.assessment_id == session.assessment_id and f.confirming_verification_id == out.result.id
    assert "not by itself a confirmed cross-site scripting" in f.description
    assert engine.store.findings(session.assessment_id) == (f,)
    assert len(engine.store.results(session.assessment_id)) == 1
    assert len(engine.store.evidence(session.assessment_id)) == 2


def test_finding_created_event_has_exact_fields_and_no_payloads(env, local_server):
    services, target, engine, base = env
    (out,), _ = run(services, target, engine, [f"{base}/reflect"])
    details = events(services, "finding_created")[-1]["details"]
    assert set(details) == {"finding_id", "assessment_id", "status", "verification_id", "observation_id",
                            "evidence_ids", "references_truncated", "dedup_id", "category",
                            "confidence", "severity"}
    assert details["dedup_id"] == out.finding.dedup_key  # kept intact by audit sanitising
    assert details["evidence_ids"] == list(out.result.evidence_ids)
    blob = json.dumps(details)
    assert "://" not in blob and "[SENTINELX_MARKER]" not in blob
    for e in out.evidence:
        assert e.marker[2:18] not in blob


def test_inconclusive_creates_a_potential_finding(env, local_server):
    services, target, engine, base = env
    (out,), _ = run(services, target, engine, [f"{base}/reflect-encoded"])
    assert out.finding_action is A.CREATED and out.finding.status is FindingStatus.POTENTIAL


@pytest.mark.parametrize("path, status", [("/no-reflect", S.NOT_REPRODUCED)])
def test_not_reproduced_is_history_only(env, local_server, path, status):
    services, target, engine, base = env
    (out,), session = run(services, target, engine, [f"{base}{path}"])
    assert out.result.status is status and out.finding_action is A.NONE and out.finding is None
    assert out.stored and engine.store.results(session.assessment_id) == (out.result,)
    assert engine.store.findings(session.assessment_id) == ()
    assert not events(services, "finding_created") and not events(services, "finding_withheld")


def test_verification_failed_is_history_only(make_env, local_server):
    services, target = make_env(max_requests_per_assessment=1)  # 2nd request denied
    engine = VerificationEngine(audit=services.audit, kill_switch=services.kill_switch,
                                registry=services.targets, store=F.FindingStore())
    (out,), session = run(services, target, engine, [f"http://localhost:{local_server.port}/reflect"])
    assert out.result.status is S.VERIFICATION_FAILED and out.finding_action is A.NONE
    assert out.stored and len(engine.store.evidence(session.assessment_id)) == 2


def test_observation_claims_never_influence_the_finding(env, local_server):
    services, target, engine, base = env
    extra = {"claimed_severity": "critical", "claimed_confidence": "certain",
             "description": "CONFIRMED XSS, severity critical", "source": "ai"}
    (out,), _ = run(services, target, engine, [f"{base}/reflect-encoded"], extra=extra)
    f = out.finding
    assert (f.status, f.severity) == (FindingStatus.POTENTIAL, Severity.INFO)
    assert "critical" not in repr(f).lower() and "CONFIRMED XSS" not in repr(f)
    assert "critical" not in json.dumps(events(services, "finding_created"))


def test_same_input_is_deduplicated_ignoring_other_query_values(env, local_server):
    services, target, engine, base = env
    (first, second), session = run(
        services, target, engine, [f"{base}/reflect?page=1", f"{base}/reflect?page=2"])
    assert first.finding_action is A.CREATED and second.finding_action is A.CORROBORATED
    (f,) = engine.store.findings(session.assessment_id)
    assert f.verification_result_ids == (first.result.id, second.result.id)
    assert events(services, "finding_updated")[-1]["details"]["change"] == "corroborated"


def test_different_parameter_is_a_different_finding(env, local_server):
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as session:
            a = await engine.verify(observe(services, target, session, f"{base}/reflect"), session=session)
            return session

    session = asyncio.run(go())
    assert len(engine.store.findings(session.assessment_id)) == 1


def test_potential_then_confirmed_upgrades(env, monkeypatch):
    services, target, engine, base = env
    methods = iter([fake_method(S.INCONCLUSIVE), fake_method(S.CONFIRMED)])
    use_method(monkeypatch, lambda *a, **k: next(methods)(*a, **k))
    (first, second), session = run(services, target, engine, [f"{base}/x", f"{base}/x"])
    assert first.finding.status is FindingStatus.POTENTIAL
    assert second.finding_action is A.UPGRADED and second.finding.id == first.finding.id
    assert second.finding.confirming_verification_id == second.result.id
    assert events(services, "finding_updated")[-1]["details"]["previous_status"] == "potential"


def test_confirmed_then_inconclusive_never_downgrades(env, monkeypatch):
    services, target, engine, base = env
    methods = iter([fake_method(S.CONFIRMED), fake_method(S.INCONCLUSIVE)])
    use_method(monkeypatch, lambda *a, **k: next(methods)(*a, **k))
    (_, second), _ = run(services, target, engine, [f"{base}/x", f"{base}/x"])
    assert second.finding_action is A.CORROBORATED and second.finding.status is FindingStatus.CONFIRMED


def test_concurrent_verifications_of_one_input_give_one_finding(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))

    async def go():
        async with services.open_assessment(target) as session:
            obs = [observe(services, target, session, f"{base}/x") for _ in range(5)]
            outs = await asyncio.gather(*(engine.verify(o, session=session) for o in obs))
            return outs, session

    outs, session = asyncio.run(go())
    assert sorted(o.finding_action.value for o in outs) == ["corroborated"] * 4 + ["created"]
    (f,) = engine.store.findings(session.assessment_id)
    assert len(f.verification_result_ids) == 5


# ============================================================ trust boundaries


def test_confirmed_status_with_missing_evidence_is_withheld(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, n_evidence=1))
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert (out.finding_action, out.reason_code) == (A.WITHHELD, "evidence_inconsistent")
    assert out.stored and engine.store.findings(session.assessment_id) == ()
    assert events(services, "finding_withheld")[-1]["details"]["reason_code"] == "evidence_inconsistent"


@pytest.mark.parametrize("evidence_kw", [dict(status=500), dict(html=False), dict(unencoded=False)],
                         ids=["non_2xx", "not_html", "encoded"])
def test_confirmed_status_with_weak_evidence_is_withheld(env, monkeypatch, evidence_kw):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, evidence_kw=evidence_kw))
    (out,), _ = run(services, target, engine, [f"{base}/x"])
    assert out.finding_action is A.WITHHELD and out.finding is None


def test_strong_evidence_never_upgrades_an_inconclusive_result(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.INCONCLUSIVE))  # evidence looks "confirmed"
    (out,), _ = run(services, target, engine, [f"{base}/x"])
    assert out.finding.status is FindingStatus.POTENTIAL


def test_strong_evidence_never_creates_a_finding_for_not_reproduced(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.NOT_REPRODUCED))
    (out,), _ = run(services, target, engine, [f"{base}/x"])
    assert out.finding_action is A.NONE and out.finding is None


@pytest.mark.parametrize(
    "result_kw",
    [dict(observation_id="someone-else"), dict(assessment_id="other"), dict(method="other"),
     dict(evidence_ids=("a", "b")), dict(reason="r" * 600)],
    ids=["observation", "assessment", "method", "evidence_ids", "oversized_reason"],
)
def test_non_corresponding_outcomes_are_rejected_not_stored(env, monkeypatch, result_kw):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, result_kw=result_kw))
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert out.finding_action is A.WITHHELD and not out.stored and out.result is None
    assert engine.store.results(session.assessment_id) == ()
    assert events(services, "verification_record_rejected")


def test_method_finish_audit_contract_is_honoured(env, local_server, monkeypatch):
    """reflection.py reports its own finish-audit failure as audit_unavailable;
    the engine must then store nothing and fail closed."""
    services, target, engine, base = env
    break_audit(services, monkeypatch, "verification_completed")
    (out,), session = run(services, target, engine, [f"{base}/reflect"])
    assert out.result.reason_code == engine_mod.METHOD_AUDIT_FAILURE_CODE == "audit_unavailable"
    assert out.finding_action is A.AUDIT_UNAVAILABLE and not out.stored
    assert engine.store.results(session.assessment_id) == ()
    assert engine.store.failed_closed and services.kill_switch.is_active


# ============================================================ pre-checks (zero requests)


def _refused(services, local_server, out, code):
    assert (out.finding_action, out.reason_code) == (A.REFUSED, code)
    assert out.result is None and local_server.requests == []
    assert events(services, "verification_refused")[-1]["details"]["reason_code"] == code


def test_stale_session_is_refused(env, local_server):
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as old:
            obs = observe(services, target, old, f"{base}/reflect")
        async with services.open_assessment(target):
            return await engine.verify(obs, session=old)

    _refused(services, local_server, asyncio.run(go()), "assessment_not_active")


def test_forged_session_is_refused(env, local_server):
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as live:
            obs = observe(services, target, live, f"{base}/reflect")
            forged = AssessmentSession(live.assessment_id, target, asyncio.get_running_loop())
            forged._set_state("active")
            return await engine.verify(obs, session=forged)

    _refused(services, local_server, asyncio.run(go()), "assessment_not_active")


@pytest.mark.parametrize(
    "tamper, code",
    [
        (lambda obs, s: ("not an observation", s), "invalid_observation"),
        (lambda obs, s: (obs, object()), "invalid_session"),
        (lambda obs, s: (replace(obs, assessment_id="other"), s), "assessment_mismatch"),
        (lambda obs, s: (replace(obs, target_id="other"), s), "assessment_mismatch"),
        (lambda obs, s: (replace(obs, category="xss"), s), "invalid_observation"),  # not a Category
    ],
    ids=["not_observation", "not_session", "assessment", "target", "category"],
)
def test_invalid_inputs_are_refused(env, local_server, tamper, code):
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as session:
            obs, sess = tamper(observe(services, target, session, f"{base}/reflect"), session)
            return await engine.verify(obs, session=sess)

    _refused(services, local_server, asyncio.run(go()), code)


def test_category_without_a_method_is_refused(env, local_server, monkeypatch):
    services, target, engine, base = env
    monkeypatch.delitem(engine_mod._METHODS, Category.REFLECTED_INPUT)
    (out,), _ = run(services, target, engine, [f"{base}/reflect"])
    _refused(services, local_server, out, "unsupported_category")


def test_unregistered_target_is_refused(env, local_server, monkeypatch):
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")
            monkeypatch.setattr(services.targets, "is_registered", lambda t: False)
            return await engine.verify(obs, session=session)

    _refused(services, local_server, asyncio.run(go()), "target_not_registered")


def test_latched_emergency_stop_is_refused(env, local_server, monkeypatch):
    services, target, engine, base = env
    monkeypatch.setattr(engine_mod, "emergency_stop_status", lambda: {"latched": True})
    (out,), _ = run(services, target, engine, [f"{base}/reflect"])
    _refused(services, local_server, out, "kill_switch_active")


def test_refusal_audit_failure_fails_closed(env, local_server, monkeypatch):
    services, target, engine, base = env
    break_audit(services, monkeypatch, "verification_refused")

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")
            return await engine.verify(replace(obs, assessment_id="other"), session=session)

    out = asyncio.run(go())
    assert out.finding_action is A.AUDIT_UNAVAILABLE and local_server.requests == []
    assert services.kill_switch.is_active and engine.store.failed_closed


# ============================================================ limits (never silent)


def test_retained_assessment_limit_refuses_with_zero_requests(env, local_server):
    services, target, engine, base = env
    with engine.store.locked() as store:
        for i in range(F.MAX_RETAINED_ASSESSMENTS):
            store.reserve(f"older{i}")
    (out,), _ = run(services, target, engine, [f"{base}/reflect"])
    _refused(services, local_server, out, "store_full")


def test_result_limit_refuses_with_zero_requests(env, local_server):
    services, target, engine, base = env

    def fill(session, obs):
        with engine.store.locked() as store:
            for _ in range(F.MAX_RESULTS_PER_ASSESSMENT):
                store.reserve(session.assessment_id)

    (out,), _ = run(services, target, engine, [f"{base}/reflect"], before=fill)
    _refused(services, local_server, out, "result_limit_reached")


def test_finding_limit_withholds_new_findings_but_keeps_history(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))

    def fill(session, obs):
        with engine.store.locked() as store:
            store.reserve(session.assessment_id)
            for i in range(F.MAX_FINDINGS_PER_ASSESSMENT):
                other = replace(obs, parameter=f"p{i}")
                store.commit(F.plan_finding_change(
                    key=F.dedup_key(other), existing=None, existing_omitted={}, observation=other,
                    result=replace(VerificationResult(
                        id=f"r{i}", observation_id=other.id, assessment_id=other.assessment_id,
                        method="reflected_input", status=S.CONFIRMED, reason_code="x", reason="x",
                        attempts=0, evidence_ids=(), started_at=obs.received_at,
                        completed_at=obs.received_at)),
                    method_name="reflected_input",
                    rule=(FindingStatus.CONFIRMED, *engine_mod.FINDING_RULES[
                        (Category.REFLECTED_INPUT, S.CONFIRMED)][1:]),
                    now=obs.received_at))
            store.release(session.assessment_id)

    (out,), session = run(services, target, engine, [f"{base}/x"], before=fill)
    assert (out.finding_action, out.reason_code) == (A.WITHHELD, "finding_limit_reached")
    assert out.stored and len(engine.store.findings(session.assessment_id)) == F.MAX_FINDINGS_PER_ASSESSMENT


# ============================================================ audit-first / fail closed


@pytest.mark.parametrize("broken", ["finding_created", "finding_withheld"])
def test_finding_audit_failure_leaves_findings_unchanged_and_fails_closed(env, monkeypatch, broken):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, n_evidence=2 if broken == "finding_created" else 1))
    break_audit(services, monkeypatch, broken)
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert out.finding_action is A.AUDIT_UNAVAILABLE and out.finding is None
    assert engine.store.findings(session.assessment_id) == ()
    assert out.stored and engine.store.results(session.assessment_id) == (out.result,)  # history kept
    assert engine.store.failed_closed and services.kill_switch.is_active


def test_finding_updated_audit_failure_keeps_the_previous_finding(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))
    calls = {"n": 0}
    real = services.audit.record

    def record(kind, **details):
        if kind == "finding_updated":
            raise AuditError("disk failure")
        return real(kind, **details)

    async def go():
        async with services.open_assessment(target) as session:
            first = await engine.verify(observe(services, target, session, f"{base}/x"), session=session)
            monkeypatch.setattr(services.audit, "record", record)
            second = await engine.verify(observe(services, target, session, f"{base}/x"), session=session)
            return first, second, session

    first, second, session = asyncio.run(go())
    assert second.finding_action is A.AUDIT_UNAVAILABLE
    assert engine.store.findings(session.assessment_id) == (first.finding,)  # unchanged


def test_failed_closed_survives_kill_switch_reset_and_new_assessments(env, local_server, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))
    break_audit(services, monkeypatch, "finding_created")
    run(services, target, engine, [f"{base}/x"])
    assert engine.store.failed_closed
    monkeypatch.undo()  # audit works again; real method restored
    reset_emergency_stop(services.kill_switch, "operator reviewed")  # kill switch + latch cleared
    assert not services.kill_switch.is_active
    (out,), _ = run(services, target, engine, [f"{base}/reflect"])
    assert out.reason_code == "store_failed_closed" and local_server.requests == []
    assert engine.store.failed_closed  # still set: restart is the only recovery


def test_store_failing_closed_during_an_in_flight_verification_withholds(env, monkeypatch):
    """Another call's audit failure sets failed_closed while this one is
    running: its finding must be withheld cleanly (history kept)."""
    services, target, engine, base = env

    def fail_store():
        with engine.store.locked() as store:
            store.fail_closed("another verification's audit failed")

    use_method(monkeypatch, fake_method(S.CONFIRMED, after=fail_store))
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert (out.finding_action, out.reason_code) == (A.WITHHELD, "store_failed_closed")
    assert out.stored and engine.store.findings(session.assessment_id) == ()
    assert not events(services, "finding_created")


# ============================================================ kill switch interaction


def test_kill_switch_activated_during_verification_withholds_the_finding(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, after=lambda: services.kill_switch.activate("stop")))
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert (out.finding_action, out.reason_code) == (A.WITHHELD, "kill_switch_active")
    assert out.stored  # completed result kept as a historical record
    assert engine.store.findings(session.assessment_id) == ()
    assert not events(services, "finding_created")  # never claimed as created


def test_latch_set_before_final_check_withholds_the_finding(env, monkeypatch):
    services, target, engine, base = env

    def set_latch():
        monkeypatch.setattr(engine_mod, "emergency_stop_status", lambda: {"latched": True})

    use_method(monkeypatch, fake_method(S.CONFIRMED, after=set_latch))
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert (out.finding_action, out.reason_code) == (A.WITHHELD, "kill_switch_active")
    assert engine.store.findings(session.assessment_id) == ()
    assert not services.kill_switch.is_active  # only the latch, not this switch


def test_activation_during_the_audit_write_waits_for_the_commit(env, monkeypatch):
    """Direct activation of the owning switch cannot interleave: it waits
    for the transaction, so the finding is committed and logged first."""
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))
    real = services.audit.record
    observed = {}

    def record(kind, **details):
        event = real(kind, **details)
        if kind == "finding_created":
            done = threading.Event()
            thread = threading.Thread(
                target=lambda: (services.kill_switch.activate("stop mid-transaction"), done.set()),
                daemon=True)
            thread.start()
            observed["blocked"] = not done.wait(0.3)
            observed["thread"], observed["done"] = thread, done
        return event

    monkeypatch.setattr(services.audit, "record", record)
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert observed["blocked"]  # activate() waited on the barrier
    assert observed["done"].wait(5) and services.kill_switch.is_active
    assert out.finding_action is A.CREATED
    assert engine.store.findings(session.assessment_id) == (out.finding,)
    kinds = [e["event_type"] for e in services.audit.recent(500)]
    assert kinds.index("finding_created") < kinds.index("kill_switch_activated")


# ============================================================ cancellation / exceptions


def test_cancellation_propagates_and_stores_nothing(env, local_server):
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")

            async def slow(method, url, **kw):
                await asyncio.sleep(30)

            session.http.request = slow
            task = asyncio.create_task(engine.verify(obs, session=session))
            await asyncio.sleep(0.2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return session

    session = asyncio.run(go())
    assert engine.store.results(session.assessment_id) == ()
    assert session.assessment_id not in engine.store.assessment_ids()  # slot released, empty record pruned
    assert not engine.store.failed_closed  # the cancellation itself was audited


def test_unexpected_exception_propagates_and_stores_nothing(env, local_server, monkeypatch):
    services, target, engine, base = env

    def explode(*a, **k):
        raise RuntimeError("unexpected evidence failure")

    monkeypatch.setattr(reflection_module, "capture_evidence", explode)
    with pytest.raises(RuntimeError, match="unexpected evidence failure"):
        run(services, target, engine, [f"{base}/reflect"])
    assert engine.store.assessment_ids() == ()  # reservation released, empty record pruned
    assert not engine.store.failed_closed


# ============================================================ review fixes (regressions)


@pytest.mark.parametrize(
    "change",
    [dict(id="x" * 200), dict(id=""), dict(id=123), dict(url="http://h/" + "a" * 3000),
     dict(url="http://h/é"), dict(parameter="bad name!"), dict(parameter=None),
     dict(parameter_location="query"), dict(source="ai"), dict(received_at="yesterday"),
     dict(method=b"GET"), dict(claimed_severity="c" * 100), dict(description="d" * 600),
     dict(description=["list"])],
    ids=["long_id", "empty_id", "int_id", "long_url", "non_ascii_url", "bad_parameter",
         "none_parameter", "str_location", "str_source", "str_received_at", "bytes_method",
         "long_claim", "long_description", "list_description"],
)
def test_hand_built_observations_are_validated_at_the_engine(env, local_server, change):
    """Bypassing normalise_observation() does not bypass the boundary check."""
    services, target, engine, base = env

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")
            return await engine.verify(replace(obs, **change), session=session)

    out = asyncio.run(go())
    _refused(services, local_server, out, "invalid_observation")
    assert events(services, "verification_refused")[-1]["details"]["observation_id"] is None
    assert engine.store.assessment_ids() == ()


@pytest.mark.parametrize(
    "evidence_kw, result_kw",
    [(dict(status=10**50), None), (dict(status=True), None), (dict(status="200"), None),
     (None, dict(attempts=True)), (None, dict(started_at="now"))],
    ids=["huge_status", "bool_status", "str_status", "bool_attempts", "str_started_at"],
)
def test_wrongly_typed_outcome_fields_are_rejected_not_stored(env, monkeypatch, evidence_kw, result_kw):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, evidence_kw=evidence_kw, result_kw=result_kw))
    (out,), session = run(services, target, engine, [f"{base}/x"])
    assert (out.finding_action, out.reason_code) == (A.WITHHELD, "field_type_invalid")
    assert not out.stored and engine.store.assessment_ids() == ()  # nothing kept, record pruned
    assert not engine.store.failed_closed  # a clean, audited rejection


def test_duplicate_result_and_evidence_ids_are_rejected_without_overwriting(env, monkeypatch):
    services, target, engine, base = env
    first_method = fake_method(S.CONFIRMED)
    captured = {}

    async def repeat(obs, **kw):
        outcome = await first_method(obs, **kw)
        if "first" not in captured:
            captured["first"] = outcome
            return outcome
        # same result id + evidence ids, re-pointed at the new observation
        old = captured["first"]
        evidence = tuple(replace(e, observation_id=obs.id) for e in old.evidence)
        return VerificationOutcome(replace(old.result, observation_id=obs.id), evidence)

    use_method(monkeypatch, repeat)
    (first, second), session = run(services, target, engine, [f"{base}/x", f"{base}/x"])
    assert (second.finding_action, second.reason_code) == (A.WITHHELD, "duplicate_record_id")
    assert not second.stored
    assert engine.store.results(session.assessment_id) == (first.result,)  # original intact
    assert engine.store.evidence(session.assessment_id) == first.evidence
    assert events(services, "verification_record_rejected")[-1]["details"]["reason_code"] == "duplicate_record_id"


def test_duplicate_evidence_id_alone_is_rejected(env, monkeypatch):
    services, target, engine, base = env
    fixed = {}

    async def method(obs, **kw):
        outcome = await fake_method(S.NOT_REPRODUCED)(obs, **kw)
        ev1 = replace(outcome.evidence[0], id=fixed.setdefault("id", outcome.evidence[0].id))
        evidence = (ev1, outcome.evidence[1])
        return VerificationOutcome(replace(outcome.result, id=f"r{obs.id[:12]}",
                                           evidence_ids=tuple(e.id for e in evidence)), evidence)

    use_method(monkeypatch, method)
    (_, second), session = run(services, target, engine, [f"{base}/x", f"{base}/y"])
    assert second.reason_code == "duplicate_record_id"
    assert len(engine.store.results(session.assessment_id)) == 1


@pytest.mark.parametrize("kind", ["cancel", "exception"])
def test_unaudited_abort_in_reflection_fails_the_store_closed(env, local_server, monkeypatch, kind):
    """reflection.py cannot record verification_completed while aborting:
    the SAME exception propagates, tagged; the store fails closed for good."""
    services, target, engine, base = env
    break_audit(services, monkeypatch, "verification_completed")
    if kind == "exception":
        monkeypatch.setattr(reflection_module, "capture_evidence",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")
            if kind == "exception":
                with pytest.raises(RuntimeError, match="boom") as info:
                    await engine.verify(obs, session=session)
                return info.value

            async def slow(method, url, **kw):
                await asyncio.sleep(30)

            session.http.request = slow
            task = asyncio.create_task(engine.verify(obs, session=session))
            await asyncio.sleep(0.2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError) as info:
                await task
            return info.value

    raised = asyncio.run(go())
    assert reflection_module.COMPLETION_UNAUDITED_NOTE in raised.__notes__
    assert engine.store.failed_closed and services.kill_switch.is_active
    assert engine.store.assessment_ids() == ()


def test_reflection_tags_only_unaudited_aborts(env, local_server, monkeypatch):
    services, target, engine, base = env
    monkeypatch.setattr(reflection_module, "capture_evidence",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError) as info:
        run(services, target, engine, [f"{base}/reflect"])
    assert reflection_module.COMPLETION_UNAUDITED_NOTE not in getattr(info.value, "__notes__", ())


@pytest.mark.parametrize("where", ["after_audit_write", "before_audit_write"])
def test_unexpected_error_in_the_transaction_fails_closed_and_stops(env, monkeypatch, where):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))
    if where == "after_audit_write":
        monkeypatch.setattr(engine.store, "commit", lambda change: (_ for _ in ()).throw(RuntimeError("x")))
    else:
        monkeypatch.setattr(engine_mod, "plan_finding_change",
                            lambda **k: (_ for _ in ()).throw(RuntimeError("x")))

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/x")
            with pytest.raises(RuntimeError):
                await engine.verify(obs, session=session)
            return session

    session = asyncio.run(go())
    assert engine.store.failed_closed and services.kill_switch.is_active
    assert engine.store.findings(session.assessment_id) == ()
    failed = events(services, "verification_transaction_failed")[-1]["details"]
    assert failed["error_type"] == "RuntimeError"
    stops = events(services, "kill_switch_activated")
    assert stops and stops[-1]["details"]["actor"] == "system:engine-failure"
    if where == "after_audit_write":
        assert events(services, "finding_created")  # audited, then failed closed + stopped


def test_store_reads_inside_the_transaction_do_not_deadlock(env):
    services, target, engine, base = env
    done = threading.Event()

    def reader():
        with engine.store.locked():
            engine.store.findings("a"), engine.store.results("a")
            engine.store.evidence("a"), engine.store.assessment_ids()
        done.set()

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    assert done.wait(5), "same-thread read inside locked() deadlocked"


def test_same_input_in_two_assessments_gives_two_isolated_findings(env, local_server):
    services, target, engine, base = env
    (a,), s1 = run(services, target, engine, [f"{base}/reflect"])
    (b,), s2 = run(services, target, engine, [f"{base}/reflect"])
    assert s1.assessment_id != s2.assessment_id
    assert a.finding_action is b.finding_action is A.CREATED
    assert a.finding.id != b.finding.id and a.finding.dedup_key != b.finding.dedup_key
    assert engine.store.findings(s1.assessment_id) == (a.finding,)
    assert engine.store.findings(s2.assessment_id) == (b.finding,)
    assert not set(engine.store.results(s1.assessment_id)) & set(engine.store.results(s2.assessment_id))


def test_reservation_released_after_normal_outcome(env, local_server):
    services, target, engine, base = env
    (out,), session = run(services, target, engine, [f"{base}/reflect"])
    assert engine.store._records[session.assessment_id].reserved == 0
    assert out.stored


def test_reservation_released_after_rejected_outcome(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, result_kw=dict(observation_id="other")))

    def keep_record(session, obs):  # an earlier stored result keeps the record alive
        with engine.store.locked() as store:
            store.reserve(session.assessment_id)

    (out,), session = run(services, target, engine, [f"{base}/x"], before=keep_record)
    assert out.reason_code == "outcome_inconsistent"
    assert engine.store._records[session.assessment_id].reserved == 1  # only the manual one


def test_rejected_outcome_in_a_fresh_assessment_leaves_no_record(env, monkeypatch):
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED, result_kw=dict(observation_id="other")))
    run(services, target, engine, [f"{base}/x"])
    assert engine.store.assessment_ids() == ()


def test_latch_set_during_the_audit_write_does_not_withhold(env, monkeypatch):
    """DOCUMENTED LIMITATION: the latch is checked just BEFORE the audit
    write. A latch set during the write (propagation window) does not stop
    that commit; it does refuse the next verification."""
    services, target, engine, base = env
    use_method(monkeypatch, fake_method(S.CONFIRMED))
    real = services.audit.record

    def record(kind, **details):
        event = real(kind, **details)
        if kind == "finding_created":
            monkeypatch.setattr(engine_mod, "emergency_stop_status", lambda: {"latched": True})
        return event

    monkeypatch.setattr(services.audit, "record", record)
    (first, second), session = run(services, target, engine, [f"{base}/x", f"{base}/x"])
    assert first.finding_action is A.CREATED  # committed inside the window
    assert engine.store.findings(session.assessment_id) == (first.finding,)
    assert (second.finding_action, second.reason_code) == (A.REFUSED, "kill_switch_active")


# ============================================================ static boundaries


def _tree(name):
    return ast.parse((VERIFICATION_DIR / name).read_text(encoding="utf-8"))


def test_engine_and_store_never_send_requests():
    for name in ("engine.py", "findings.py"):
        source = (VERIFICATION_DIR / name).read_text(encoding="utf-8")
        assert ".request(" not in source, name
        assert "capture_evidence" not in source and "new_reflection_probe" not in source, name


def test_engine_never_reads_observation_claims():
    """Claims are only TYPE/SIZE-checked at the boundary (observation_problem);
    no other code in the engine or store reads them."""
    claims = {"claimed_severity", "claimed_confidence", "description", "source"}
    for name in ("engine.py", "findings.py"):
        for func in ast.walk(_tree(name)):
            if not isinstance(func, ast.FunctionDef) or func.name == "observation_problem":
                continue
            attrs = {n.attr for n in ast.walk(func) if isinstance(n, ast.Attribute)}
            # `text["description"]` (CATEGORY_TEXT) is a subscript, not an attribute
            assert not attrs & claims, f"{name}:{func.name}"


def test_dispatch_table_matches_the_catalogue():
    assert set(engine_mod._METHODS) == set(engine_mod.METHOD_FOR_CATEGORY) == {
        Category.REFLECTED_INPUT, Category.SQL_ERROR}
    assert engine_mod._METHODS[Category.REFLECTED_INPUT] is reflection_module.verify_reflected_input


def test_barrier_body_calls_no_kill_switch_methods():
    """The barrier is non-reentrant: its body may only READ `.is_active`."""
    for node in ast.walk(_tree("engine.py")):
        if isinstance(node, ast.With) and any(
            isinstance(i.context_expr, ast.Call) and getattr(i.context_expr.func, "attr", "") ==
            "activation_barrier" for i in node.items
        ):
            for inner in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                if isinstance(inner, ast.Attribute) and isinstance(inner.value, ast.Attribute) \
                        and inner.value.attr == "_kill_switch":
                    assert inner.attr == "is_active", inner.attr
                assert not isinstance(inner, ast.Await)
            break
    else:
        pytest.fail("no activation_barrier block found")


def test_failed_closed_state_is_only_set_by_the_store():
    src = VERIFICATION_DIR.parent
    offenders = [p.name for p in src.rglob("*.py") if p.name != "findings.py" and any(
        isinstance(n, ast.Attribute) and n.attr == "_failed_closed"
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))))]
    assert offenders == []
    tree = _tree("findings.py")
    assigns = [n for n in ast.walk(tree)
               if (isinstance(n, ast.Assign) and any(getattr(t, "attr", "") == "_failed_closed" for t in n.targets))
               or (isinstance(n, ast.AnnAssign) and getattr(n.target, "attr", "") == "_failed_closed")]
    assert len(assigns) == 2  # __init__ (None) and fail_closed() (set once)

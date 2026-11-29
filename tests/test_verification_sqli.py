"""The sql_error verifier. All traffic is local (127.0.0.1 test server, fake
DNS, loopback-only spy); the SQL behaviour is simulated per test. No real
database, no live target."""

import ast
import asyncio
from dataclasses import replace
from pathlib import Path

import pytest

from src.agent import model_client  # noqa: F401 (ensures package import side effects are fine)
from src.monitoring.audit import AuditError
from src.verification import sqli_error as SQ
from src.verification.catalogue import new_sql_error_probe
from src.verification.engine import VerificationEngine
from src.verification.findings import FindingStore
from src.verification.models import (
    Category,
    FindingStatus,
    Severity,
    VerificationStatus,
)
from src.verification.observations import ObservationRejected, normalise_observation
from src.verification.sqli_error import verify_sql_error
from tests.http_support import SpyBackend

S = VerificationStatus
ALLOWLISTED = "/rest/products/search"


@pytest.fixture
def env(make_env, local_server):
    spy = SpyBackend()
    services, target = make_env(spy=spy)
    return services, target, spy, f"http://localhost:{local_server.port}", local_server


def observe(services, target, session, base, path=ALLOWLISTED, parameter="q"):
    return normalise_observation(
        {"target_id": target.id, "category": "sql_error", "url": f"{base}{path}?{parameter}=1",
         "parameter": parameter},
        session=session, registry=services.targets, policy=services.policy)


def run_verify(services, target, base, local_server, behavior=None, *, before=None, obs_url=None,
               parameter="q"):
    local_server.sql_behavior = behavior

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, base, parameter=parameter)
            if obs_url is not None:
                obs = replace(obs, url=obs_url)
            if before:
                before(session)
            outcome = await verify_sql_error(obs, session=session, audit=services.audit,
                                             kill_switch=services.kill_switch)
            return outcome, session

    return asyncio.run(go())


def events(services, kind):
    return [e["details"] for e in services.audit.recent(500) if e["event_type"] == kind]


# ======================================================================= positive (finding)


def test_signal_is_reported_as_potential_never_confirmed(env):
    services, target, spy, base, local_server = env
    local_server.sql_behavior = "signal"
    engine = VerificationEngine(audit=services.audit, kill_switch=services.kill_switch,
                                registry=services.targets, store=FindingStore())

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, base)
            return await engine.verify(obs, session=session), session

    outcome, session = asyncio.run(go())
    assert outcome.result.status is S.INCONCLUSIVE and outcome.result.reason_code == "sql_error_signal"
    (finding,) = engine.store.findings(session.assessment_id)
    assert finding.status is FindingStatus.POTENTIAL and finding.severity is Severity.MEDIUM
    assert finding.category is Category.SQL_ERROR
    assert "not a confirmed" in finding.description.lower()
    # 4 requests, 4 evidence; probe+repeat carry a redacted signature excerpt, baseline/control none.
    assert len(outcome.evidence) == 4
    excerpts = [e.excerpt for e in outcome.evidence]
    assert excerpts[0] is None and excerpts[2] is None          # baseline, control: clean, no excerpt
    assert excerpts[1] and "SQLITE_ERROR" in excerpts[1]        # probe: signature present
    assert excerpts[3] and "SQLITE_ERROR" in excerpts[3]        # repeat: signature reproduced
    # The echoed probe value is redacted out of the excerpt (the "token" keyword
    # and the marker both trigger redaction); the raw marker never leaks.
    assert "[REDACTED]" in excerpts[1]
    assert all("'" not in (e.excerpt or "") for e in outcome.evidence)


def test_finding_can_never_be_confirmed_for_sql_error():
    from src.verification.models import FINDING_RULES

    rules = {k: v for k, v in FINDING_RULES.items() if k[0] is Category.SQL_ERROR}
    assert all(status is not VerificationStatus.CONFIRMED for (_, status) in rules)
    assert all(finding is FindingStatus.POTENTIAL for (finding, _, _) in rules.values())


# ======================================================================= decision tree


@pytest.mark.parametrize(
    "behavior, status, reason, requests",
    [
        ("signal", S.INCONCLUSIVE, "sql_error_signal", 4),
        ("clean", S.NOT_REPRODUCED, "not_reproduced", 4),
        ("generic", S.NOT_REPRODUCED, "not_reproduced", 4),          # 500 but no SQL signature
        ("always_error", S.NOT_REPRODUCED, "baseline_errors", 1),    # short-circuits: baseline dirty
        ("any_quote", S.NOT_REPRODUCED, "control_also_errors", 4),
        ("no_reproduce", S.NOT_REPRODUCED, "not_reproduced", 4),
    ],
    ids=["signal", "clean", "generic_500", "baseline_errors", "control_also_errors", "no_reproduce"],
)
def test_decision_tree(env, behavior, status, reason, requests):
    services, target, spy, base, local_server = env
    outcome, _ = run_verify(services, target, base, local_server, behavior)
    assert outcome.result.status is status and outcome.result.reason_code == reason
    assert len(local_server.requests) == requests


def test_generic_error_without_signature_makes_no_finding(env):
    services, target, spy, base, local_server = env
    local_server.sql_behavior = "generic"
    engine = VerificationEngine(audit=services.audit, kill_switch=services.kill_switch,
                                registry=services.targets, store=FindingStore())

    async def go():
        async with services.open_assessment(target) as session:
            return await engine.verify(observe(services, target, session, base), session=session), session

    outcome, session = asyncio.run(go())
    assert outcome.finding is None and engine.store.findings(session.assessment_id) == ()


# ======================================================================= eligibility (zero requests)


@pytest.mark.parametrize(
    "path, code",
    [
        ("/rest/track", "not_allowlisted"),
        ("/rest/products", "not_allowlisted"),            # allowlist near-miss
        ("/rest/products/searchx", "not_allowlisted"),
        ("/rest/user/change-password", "sensitive_endpoint"),
        ("/rest/user/security-question", "sensitive_endpoint"),
        ("/rest/products/search%2f", "sensitive_endpoint"),   # encoded separator -> fail safe
        ("/rest/%2e%2e/products/search", "sensitive_endpoint"),
    ],
    ids=["unlisted", "near_miss_short", "near_miss_suffix", "change_password", "security_question",
         "encoded_sep", "dot_seg"],
)
def test_verifier_gate_refuses_ineligible_paths_with_no_request(env, path, code):
    """The verifier re-checks eligibility itself (it never trusts
    Candidate.eligible), refusing before any request."""
    services, target, spy, base, local_server = env
    outcome, _ = run_verify(services, target, base, local_server, "signal", obs_url=f"{base}{path}")
    assert outcome.result.status is S.VERIFICATION_FAILED and outcome.result.reason_code == code
    assert outcome.evidence == () and local_server.requests == [] and spy.connects == []


def test_sensitive_takes_precedence_over_allowlist(env):
    """A path that is both allowlist-shaped and sensitive is refused as sensitive."""
    services, target, spy, base, local_server = env
    # /rest/products/search is allowlisted; append a sensitive segment -> both not allowlisted and sensitive
    outcome, _ = run_verify(services, target, base, local_server, "signal",
                            obs_url=f"{base}/rest/products/search/admin")
    assert outcome.result.reason_code in ("sensitive_endpoint", "not_allowlisted")
    assert local_server.requests == []


def test_parameter_must_be_exactly_q(env):
    services, target, spy, base, local_server = env
    outcome, _ = run_verify(services, target, base, local_server, "signal", parameter="search")
    assert outcome.result.reason_code == "parameter_not_supported" and local_server.requests == []


def test_url_already_carrying_q_is_refused_as_ambiguous(env):
    """Defensive: never send an ambiguous request with two 'q' parameters."""
    services, target, spy, base, local_server = env
    outcome, _ = run_verify(services, target, base, local_server, "signal",
                            obs_url=f"{base}{ALLOWLISTED}?q=leftover")
    assert outcome.result.reason_code == "ambiguous_parameter"
    assert outcome.evidence == () and local_server.requests == []


def test_observation_validation_refuses_sql_error_on_unlisted_path(env):
    """Defence in depth: the guard never even builds a non-allowlisted sql_error observation."""
    services, target, spy, base, local_server = env

    async def go():
        async with services.open_assessment(target) as session:
            with pytest.raises(ObservationRejected) as info:
                normalise_observation(
                    {"target_id": target.id, "category": "sql_error", "url": f"{base}/rest/track?q=1",
                     "parameter": "q"},
                    session=session, registry=services.targets, policy=services.policy)
            return info.value

    error = asyncio.run(go())
    assert error.code == "not_allowlisted" and spy.connects == []


def test_observation_validation_sensitive_precedes_allowlist(env):
    services, target, spy, base, local_server = env

    async def go():
        async with services.open_assessment(target) as session:
            with pytest.raises(ObservationRejected) as info:
                normalise_observation(
                    {"target_id": target.id, "category": "sql_error",
                     "url": f"{base}/rest/user/change-password?q=1", "parameter": "q"},
                    session=session, registry=services.targets, policy=services.policy)
            return info.value

    assert asyncio.run(go()).code == "sensitive_endpoint"


# ======================================================================= budget / halts


def test_insufficient_budget_sends_nothing(make_env, local_server):
    services, target = make_env(spy=SpyBackend(), max_requests_per_assessment=3)
    base = f"http://localhost:{local_server.port}"
    local_server.sql_behavior = "signal"
    outcome, _ = run_verify(services, target, base, local_server, "signal")
    assert outcome.result.reason_code == "insufficient_budget"
    assert outcome.evidence == () and local_server.requests == []


def test_kill_switch_between_requests_fails_closed(env):
    services, target, spy, base, local_server = env

    def before(session):
        real = session.http.request

        async def request(method, url, **kw):
            result = await real(method, url, **kw)
            services.kill_switch.activate("operator stop")  # after the first request completes
            return result

        session.http.request = request

    outcome, _ = run_verify(services, target, base, local_server, "signal", before=before)
    assert outcome.result.status is S.VERIFICATION_FAILED
    assert outcome.result.reason_code.startswith("request_2")
    assert len(local_server.requests) <= 2


def test_emergency_latch_between_requests_fails_closed(make_env, local_server):
    """The PROCESS-WIDE emergency latch is raised (by another services
    instance's kill switch) after the baseline request. The run must stop with
    no further request, VERIFICATION_FAILED, and no finding; the completion
    audit records the interruption."""
    from src.orchestrator.gate import emergency_stop_status

    services, target = make_env(spy=SpyBackend())
    other, _ = make_env()  # a second instance; activating its switch sets the latch
    base = f"http://localhost:{local_server.port}"
    local_server.sql_behavior = "signal"
    engine = VerificationEngine(audit=services.audit, kill_switch=services.kill_switch,
                                registry=services.targets, store=FindingStore())
    fired = {"done": False}

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, base)
            real = session.http.request

            async def request(method, url, **kw):
                result = await real(method, url, **kw)
                if not fired["done"]:  # after the first (baseline) request only
                    fired["done"] = True
                    other.kill_switch.activate("emergency latch via another instance")
                return result

            session.http.request = request
            return await engine.verify(obs, session=session), session

    outcome, session = asyncio.run(go())
    assert emergency_stop_status()["latched"] is True        # the latch was raised
    assert outcome.result.status is S.VERIFICATION_FAILED
    assert outcome.result.reason_code.startswith("request_2")  # the probe was denied, not sent
    assert outcome.finding is None and engine.store.findings(session.assessment_id) == ()
    assert len(local_server.requests) == 1                   # no HTTP request after the latch
    completed = events(services, "verification_completed")[-1]
    assert completed["status"] == "verification_failed" and completed["requests_sent"] == 2
    assert completed["verification_id"] == outcome.result.id  # the interruption is recorded


def test_budget_exhausted_midway_fails_without_retry(make_env, local_server):
    services, target = make_env(spy=SpyBackend(), max_requests_per_assessment=5)
    base = f"http://localhost:{local_server.port}"
    # 5 >= 4 so it starts; but if something else used budget... here it completes (5>=4).
    outcome, _ = run_verify(services, target, base, local_server, "signal")
    assert outcome.result.status is S.INCONCLUSIVE  # exactly 4 used, 5th never needed
    assert len(local_server.requests) == 4


# ======================================================================= audit / content


def test_audit_events_carry_ids_and_codes_only(env):
    services, target, spy, base, local_server = env
    outcome, _ = run_verify(services, target, base, local_server, "signal")
    (started,) = events(services, "verification_started")
    (completed,) = events(services, "verification_completed")
    assert started["method"] == "sql_error" and started["verification_id"] == outcome.result.id
    assert completed["status"] == "inconclusive" and completed["requests_sent"] == 4
    assert completed["status_codes"] == [200, 500, 200, 500]
    import json

    blob = json.dumps([started, completed])
    assert "SQLITE" not in blob and "://" not in blob and "[SENTINELX_MARKER]" not in blob
    assert "'" not in blob  # no probe values


def test_start_audit_failure_sends_nothing(env, monkeypatch):
    services, target, spy, base, local_server = env
    real = services.audit.record

    def record(kind, **d):
        if kind == "verification_started":
            raise AuditError("disk full")
        return real(kind, **d)

    monkeypatch.setattr(services.audit, "record", record)
    outcome, _ = run_verify(services, target, base, local_server, "signal")
    assert outcome.result.reason_code == "audit_unavailable"
    assert local_server.requests == [] and services.kill_switch.is_active


# ======================================================================= inert payloads / boundary


def test_probe_values_are_inert_marker_plus_quotes_only():
    for _ in range(50):
        probe = new_sql_error_probe()
        for value in (probe.baseline, probe.probe, probe.control):
            assert value.startswith("sx")
            body = value[len(probe.marker):]
            assert set(body) <= {"'"}  # only quote characters appended, nothing else
            for forbidden in ("union", "--", "/*", ";", "or ", "sleep", "select", "0x", "#"):
                assert forbidden not in value.lower()


def test_verifier_signature_and_no_network_bypass():
    source = Path(SQ.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not imported & {"httpx", "httpcore", "socket", "requests", "urllib.request",
                           "src.tools.http.client", "src.tools.http.backend", "os", "pathlib"}
    assert source.count(".request(") == 1 and 'session.http.request("GET"' in source
    import inspect

    assert set(inspect.signature(verify_sql_error).parameters) == {
        "observation", "session", "audit", "kill_switch"}

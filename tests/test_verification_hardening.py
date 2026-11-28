"""Milestone 5 step 2 hardening: lifecycle audit, 2xx status policy,
evidence path allowlist, and live-session identity.

All traffic is local (127.0.0.1 test server, fake DNS, loopback-only spy).
"""

import asyncio
import json

import pytest

from src.monitoring.audit import AuditError
from src.orchestrator.gate import AssessmentSession
from src.verification import reflection as reflection_module
from src.verification.evidence import EVIDENCE_ROUTE_SEGMENTS, display_url, evidence_path_segment
from src.verification.models import VerificationStatus
from src.verification.observations import normalise_observation
from src.verification.reflection import verify_reflected_input
from tests.http_support import SpyBackend

S = VerificationStatus


@pytest.fixture
def env(make_env, local_server):
    spy = SpyBackend()
    services, target = make_env(spy=spy)
    return services, target, spy, f"http://localhost:{local_server.port}"


def observe(services, target, session, url, parameter="q"):
    return normalise_observation(
        {"target_id": target.id, "category": "reflected_input", "url": url, "parameter": parameter},
        session=session, registry=services.targets, policy=services.policy,
    )


def verify_in_session(services, target, url, before=None):
    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, url)
            if before:
                before(session)
            return await verify_reflected_input(
                obs, session=session, audit=services.audit, kill_switch=services.kill_switch)

    return asyncio.run(go())


def events(services, event_type=None):
    found = services.audit.recent(500)
    return [e for e in found if event_type is None or e["event_type"] == event_type]


def break_audit(services, monkeypatch, event_type):
    real = services.audit.record

    def record(kind, **details):
        if kind == event_type:
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)


# ============================================================ 1. lifecycle


def test_started_is_recorded_before_the_first_request(env, local_server):
    services, target, _, base = env
    outcome = verify_in_session(services, target, f"{base}/reflect")
    types = [e["event_type"] for e in events(services)]
    start = types.index("verification_started")
    first_request = next(i for i, e in enumerate(events(services))
                         if e["event_type"] == "policy_decision" and e["details"].get("action") == "request")
    assert start < first_request
    assert types.index("verification_completed") > first_request


def test_both_events_share_the_run_id_and_carry_no_payloads(env, local_server):
    services, target, _, base = env
    outcome = verify_in_session(services, target, f"{base}/reflect")
    started = events(services, "verification_started")[-1]["details"]
    completed = events(services, "verification_completed")[-1]["details"]
    assert started["verification_id"] == completed["verification_id"] == outcome.result.id
    assert set(started) == {"verification_id", "assessment_id", "observation_id", "method", "parameter"}
    assert set(completed) == {"verification_id", "assessment_id", "observation_id", "method", "status",
                              "reason_code", "attempts", "evidence_ids", "status_codes"}
    blob = json.dumps([started, completed])
    for e in outcome.evidence:
        assert e.marker[2:18] not in blob and e.marker[-16:] not in blob  # no markers
    assert "://" not in blob and "[SENTINELX_MARKER]" not in blob  # no URLs, no excerpts


def test_start_audit_failure_sends_zero_requests(env, local_server, monkeypatch):
    services, target, spy, base = env
    break_audit(services, monkeypatch, "verification_started")
    outcome = verify_in_session(services, target, f"{base}/reflect")
    assert outcome.result.status is S.VERIFICATION_FAILED
    assert outcome.result.reason_code == "audit_unavailable"
    assert outcome.evidence == () and outcome.result.attempts == 0
    assert local_server.requests == [] and spy.connects == []
    assert services.kill_switch.is_active
    assert events(services, "verification_completed") == []


def test_completion_audit_failure_is_not_confirmed(env, local_server, monkeypatch):
    services, target, _, base = env
    break_audit(services, monkeypatch, "verification_completed")
    outcome = verify_in_session(services, target, f"{base}/reflect")
    assert outcome.result.status is S.VERIFICATION_FAILED
    assert outcome.result.reason_code == "audit_unavailable"
    assert services.kill_switch.is_active
    assert events(services, "verification_started")  # the start WAS recorded


@pytest.mark.parametrize("outcome_status", [S.CONFIRMED, S.NOT_REPRODUCED, S.INCONCLUSIVE,
                                            S.VERIFICATION_FAILED])
def test_every_normal_outcome_records_completed(env, local_server, outcome_status):
    services, target, _, base = env
    path = {S.CONFIRMED: "/reflect", S.NOT_REPRODUCED: "/no-reflect",
            S.INCONCLUSIVE: "/reflect-encoded", S.VERIFICATION_FAILED: "/reflect"}[outcome_status]
    before = None
    if outcome_status is S.VERIFICATION_FAILED:
        def before(session):
            services.kill_switch.activate("stop before verifying")
    outcome = verify_in_session(services, target, f"{base}{path}", before=before)
    assert outcome.result.status is outcome_status
    done = events(services, "verification_completed")
    assert done and done[-1]["details"]["verification_id"] == outcome.result.id
    assert done[-1]["details"]["status"] == outcome_status.value


def _slow_requests(session):
    async def request(method, url, **kwargs):
        await asyncio.sleep(30)
    session.http.request = request


def test_cancellation_records_failure_and_reraises(env, local_server):
    services, target, _, base = env

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")
            _slow_requests(session)
            task = asyncio.create_task(verify_reflected_input(
                obs, session=session, audit=services.audit, kill_switch=services.kill_switch))
            await asyncio.sleep(0.2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(go())
    done = events(services, "verification_completed")[-1]["details"]
    assert done["status"] == "verification_failed" and done["reason_code"] == "cancelled"
    assert done["verification_id"] == events(services, "verification_started")[-1]["details"]["verification_id"]


def test_cancellation_is_not_masked_by_an_audit_failure(env, local_server, monkeypatch):
    services, target, _, base = env
    break_audit(services, monkeypatch, "verification_completed")

    async def go():
        async with services.open_assessment(target) as session:
            obs = observe(services, target, session, f"{base}/reflect")
            _slow_requests(session)
            task = asyncio.create_task(verify_reflected_input(
                obs, session=session, audit=services.audit, kill_switch=services.kill_switch))
            await asyncio.sleep(0.2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):  # NOT AuditError
                await task

    asyncio.run(go())
    assert services.kill_switch.is_active


def _exploding_capture(*args, **kwargs):
    raise RuntimeError("unexpected evidence failure")


def test_unexpected_exception_records_failure_and_reraises(env, local_server, monkeypatch):
    services, target, _, base = env
    monkeypatch.setattr(reflection_module, "capture_evidence", _exploding_capture)
    with pytest.raises(RuntimeError, match="unexpected evidence failure"):
        verify_in_session(services, target, f"{base}/reflect")
    done = events(services, "verification_completed")[-1]["details"]
    assert done["status"] == "verification_failed" and done["reason_code"] == "unexpected_error"


def test_unexpected_exception_is_not_masked_by_an_audit_failure(env, local_server, monkeypatch):
    services, target, _, base = env
    monkeypatch.setattr(reflection_module, "capture_evidence", _exploding_capture)
    break_audit(services, monkeypatch, "verification_completed")
    with pytest.raises(RuntimeError, match="unexpected evidence failure"):  # original error
        verify_in_session(services, target, f"{base}/reflect")
    assert services.kill_switch.is_active


# ============================================================ 2. status policy


@pytest.mark.parametrize(
    "path, codes",
    [("/reflect-200-then-500", [200, 500]), ("/reflect-500-then-200", [500, 200]),
     ("/reflect-404", [404, 404])],
)
def test_non_2xx_reflection_is_inconclusive(env, local_server, path, codes):
    services, target, _, base = env
    outcome = verify_in_session(services, target, f"{base}{path}")
    assert outcome.result.status is S.INCONCLUSIVE
    assert outcome.result.reason_code == "non_success_status"
    assert [e.status_code for e in outcome.evidence] == codes
    assert events(services, "verification_completed")[-1]["details"]["status_codes"] == codes


def test_any_2xx_can_confirm(env, local_server):
    services, target, _, base = env
    outcome = verify_in_session(services, target, f"{base}/reflect-201")
    assert outcome.result.status is S.CONFIRMED
    assert events(services, "verification_completed")[-1]["details"]["status_codes"] == [201, 201]


@pytest.mark.parametrize("code, ok", [(199, False), (200, True), (204, True), (299, True),
                                       (300, False), (404, False), (500, False), (None, False)])
def test_success_status_boundaries(code, ok):
    assert reflection_module.is_success_status(code) is ok


# ============================================================ 3. evidence path allowlist


@pytest.mark.parametrize(
    "segment, shown",
    [
        ("reset", "reset"), ("users", "users"), ("search", "search"), ("Users", "Users"),
        ("change-password", "change-password"), ("v1", "v1"), ("v99", "v99"),
        ("banana", "[REDACTED]"), ("alice", "[REDACTED]"),          # unknown words / usernames
        ("42", "[REDACTED]"), ("123456", "[REDACTED]"),             # short numeric IDs
        ("9f86d081", "[REDACTED]"), ("s3cr3t", "[REDACTED]"),       # short secret-like
        ("ab12cd34ef56gh", "[REDACTED]"), ("dGVzdA==", "[REDACTED]"),
        ("victim@example.test", "[REDACTED]"), ("john+doe", "[REDACTED]"),  # email / plus
        ("a%2Fb", "[REDACTED]"), ("Search", "[REDACTED]"),          # encoded / case
        ("v123", "[REDACTED]"), ("change-banana", "[REDACTED]"),    # bad version / mixed
        ("app.js", "[REDACTED].js"), ("logo.png", "[REDACTED].png"),  # safe static extensions
        ("report.pdf", "[REDACTED]"), ("dump.sql", "[REDACTED]"),   # data files: no extension
    ],
    ids=lambda v: v if v != "[REDACTED]" else "redacted",
)
def test_evidence_path_segment_policy(segment, shown):
    assert evidence_path_segment(segment) == shown


@pytest.mark.parametrize(
    "segment, shown",
    [
        # Every part is an approved word, but the WHOLE segment is not an
        # allowlist entry: it may be a username, tenant or resource name.
        ("admin-user", "[REDACTED]"), ("user_admin", "[REDACTED]"),
        ("reset.admin.users", "[REDACTED]"), ("help-contact", "[REDACTED]"),
        ("admin-admin-admin", "[REDACTED]"), ("orders_api", "[REDACTED]"),
        ("Users-admin", "[REDACTED]"),
        ("admin.js", "[REDACTED].js"),  # only the approved extension survives
    ],
    ids=lambda v: v if v not in ("[REDACTED]", "[REDACTED].js") else "redacted",
)
def test_combinations_of_approved_words_are_redacted(segment, shown):
    assert evidence_path_segment(segment) == shown


def test_exact_compound_routes_must_be_listed_individually():
    from src.verification import evidence

    assert "change-password" in EVIDENCE_ROUTE_SEGMENTS  # listed as a complete name
    assert evidence_path_segment("change-password") == "change-password"
    assert not hasattr(evidence, "_EVIDENCE_COMPOUND")


@pytest.mark.parametrize("segment", ["v1", "v9", "v10", "v42", "v99"])
def test_ascii_versions_v1_to_v99_are_shown(segment):
    assert evidence_path_segment(segment) == segment


@pytest.mark.parametrize(
    "segment",
    ["v0", "v01", "v100", "V1", "v١", "v１", "v1\n", "v", "v-1", " v1", "vv1"],
    ids=["v0", "v01", "v100", "upper_V1", "arabic_indic_digit", "fullwidth_digit",
         "trailing_newline", "bare_v", "negative", "leading_space", "double_v"],
)
def test_invalid_version_forms_are_redacted(segment):
    assert evidence_path_segment(segment) == "[REDACTED]"


@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://h/reset/banana", "http://h/reset/[REDACTED]"),
        ("http://h/users/alice", "http://h/users/[REDACTED]"),
        ("http://h/api/users/42/orders/123456?x=1",
         "http://h/api/users/[REDACTED]/orders/[REDACTED]?x=[REDACTED]"),
        ("http://h/rest/products/search?q=1#frag", "http://h/rest/products/search?q=[REDACTED]#[REDACTED]"),
    ],
)
def test_display_url_with_the_evidence_allowlist(url, expected):
    assert display_url(url) == expected


def test_evidence_allowlist_is_independent_of_the_audit_allowlist():
    from src.monitoring.audit import AUDIT_PATH_ALLOWLIST

    assert EVIDENCE_ROUTE_SEGMENTS is not AUDIT_PATH_ALLOWLIST
    assert EVIDENCE_ROUTE_SEGMENTS != AUDIT_PATH_ALLOWLIST
    import ast
    from pathlib import Path

    source = (Path(reflection_module.__file__).parent / "evidence.py").read_text(encoding="utf-8")
    names = {n.id for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Name)}
    assert "AUDIT_PATH_ALLOWLIST" not in names


# ============================================================ 4. session identity


def test_stale_session_is_refused_without_requests(env, local_server):
    """A session from a FINISHED assessment cannot be used for verification."""
    services, target, spy, base = env

    async def go():
        async with services.open_assessment(target) as old:
            obs = observe(services, target, old, f"{base}/reflect")
        async with services.open_assessment(target):  # a NEW live assessment
            return await verify_reflected_input(
                obs, session=old, audit=services.audit, kill_switch=services.kill_switch)

    result = asyncio.run(go()).result
    assert result.status is S.VERIFICATION_FAILED and result.reason_code == "assessment_mismatch"
    assert local_server.requests == []


def test_forged_session_with_matching_ids_is_refused(env, local_server):
    """A hand-made AssessmentSession with the right ids is not THE live one."""
    services, target, _, base = env

    async def go():
        async with services.open_assessment(target) as live:
            obs = observe(services, target, live, f"{base}/reflect")
            forged = AssessmentSession(live.assessment_id, target, asyncio.get_running_loop())
            forged._set_state("active")
            forged._client = live._client
            return await verify_reflected_input(
                obs, session=forged, audit=services.audit, kill_switch=services.kill_switch)

    result = asyncio.run(go()).result
    assert result.reason_code == "assessment_mismatch"
    assert local_server.requests == []

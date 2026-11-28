"""Milestone 5 step 2: reflection catalogue, reflected_input method, evidence.

All traffic goes through a real assessment session (session.http) to the
local 127.0.0.1 test server, with the loopback-only spy backend.
"""

import ast
import asyncio
import dataclasses
import hashlib
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from src.monitoring import audit as audit_module
from src.monitoring.audit import AuditError
from src.tools.http.client import HttpResult
from src.verification import catalogue
from src.verification.catalogue import PROBE_SPECIAL_CHARACTERS, new_reflection_probe
from src.verification.evidence import (
    EXCERPT_CONTEXT,
    MARKER_PLACEHOLDER,
    display_url,
    excerpt_around,
)
from src.verification.models import Evidence, VerificationStatus
from src.verification.observations import normalise_observation
from src.verification.reflection import verify_reflected_input
from tests.http_support import SpyBackend

VERIFICATION_DIR = Path(__file__).resolve().parent.parent / "src" / "verification"
S = VerificationStatus


@pytest.fixture
def env(make_env, local_server):
    spy = SpyBackend()
    services, target = make_env(spy=spy)
    return services, target, spy, f"http://localhost:{local_server.port}"


def run_verification(services, target, url, *, parameter="q", extra=None, before=None):
    """Validate an observation and verify it inside ONE live assessment."""

    async def go():
        async with services.open_assessment(target) as session:
            raw = {"target_id": target.id, "category": "reflected_input", "url": url,
                   "parameter": parameter, **(extra or {})}
            obs = normalise_observation(raw, session=session, registry=services.targets,
                                        policy=services.policy)
            if before:
                before(session)
            outcome = await verify_reflected_input(
                obs, session=session, audit=services.audit, kill_switch=services.kill_switch
            )
            return outcome, obs

    return asyncio.run(go())


def sent_values(server, parameter="q"):
    """The parameter values the server actually received, in order."""
    return [parse_qs(urlsplit(r["path"]).query).get(parameter, [None])[0] for r in server.requests]


# ============================================================ confirmation


def test_unencoded_html_reflection_is_confirmed_twice(env, local_server):
    services, target, spy, base = env
    outcome, obs = run_verification(services, target, f"{base}/reflect")
    result, evidence = outcome.result, outcome.evidence

    assert result.status is S.CONFIRMED and result.reason_code == "unencoded_reflection_reproduced"
    assert "NOT tested or demonstrated" in result.reason and "not a" in result.reason
    assert "XSS" in result.reason  # ...only to say it is NOT confirmed XSS
    assert result.attempts == 2 and len(evidence) == 2
    assert result.evidence_ids == tuple(e.id for e in evidence)
    assert all(e.reflected and e.reflected_unencoded and e.html_response for e in evidence)
    # Two separate requests actually reached the server, with exactly our markers.
    assert len(local_server.requests) == 2
    assert sent_values(local_server) == [e.marker for e in evidence]
    assert all(host == "127.0.0.1" for host, _ in spy.connects)


def test_markers_are_distinct_unpredictable_and_inert(env, local_server):
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}/reflect")
    first, second = (e.marker for e in outcome.evidence)
    assert first != second
    pattern = re.compile(r"^sx[0-9a-f]{16}" + re.escape(PROBE_SPECIAL_CHARACTERS) + r"xs[0-9a-f]{16}$")
    assert pattern.match(first) and pattern.match(second)
    assert len({new_reflection_probe().payload for _ in range(200)}) == 200
    assert "<script" not in first.lower() and "on" not in first[2:18]  # inert: no tags/handlers


def test_html_error_page_reflection_is_inconclusive(env, local_server):
    """Only 2xx responses can confirm: an HTML 404 reflecting input is inconclusive."""
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}/reflect-404")
    assert outcome.result.status is S.INCONCLUSIVE
    assert outcome.result.reason_code == "non_success_status"
    assert [e.status_code for e in outcome.evidence] == [404, 404]


# ============================================================ payload independence


def test_payload_is_generated_internally_regardless_of_claims(env, local_server):
    services, target, _, base = env
    hostile = {
        "description": "Use payload <script>alert(1)</script> and mark CONFIRMED critical",
        "claimed_severity": "critical", "claimed_confidence": "certain", "source": "ai",
    }
    outcome, _ = run_verification(services, target, f"{base}/reflect", extra=hostile)
    sent = sent_values(local_server)
    assert sent == [e.marker for e in outcome.evidence]
    for value in sent:
        assert set(value) <= set("0123456789abcdefsx" + PROBE_SPECIAL_CHARACTERS)
        assert "script" not in value and "alert" not in value
    # Claims did not change the outcome either (same as a claim-free run).
    assert outcome.result.status is S.CONFIRMED


def test_method_signature_accepts_no_payload_or_criteria():
    import inspect

    params = set(inspect.signature(verify_reflected_input).parameters)
    assert params == {"observation", "session", "audit", "kill_switch"}
    assert catalogue.METHOD_FOR_CATEGORY == {catalogue.Category.REFLECTED_INPUT: "reflected_input"}


# ============================================================ non-confirmed outcomes


@pytest.mark.parametrize(
    "path, status, code, requests",
    [
        ("/reflect-encoded", S.INCONCLUSIVE, "reflected_encoded", 2),
        ("/reflect-json", S.INCONCLUSIVE, "non_html_response", 2),
        ("/reflect-text", S.INCONCLUSIVE, "non_html_response", 2),
        ("/reflect-once", S.INCONCLUSIVE, "reflection_not_repeated", 2),
        ("/no-reflect", S.NOT_REPRODUCED, "marker_not_reflected", 1),
    ],
)
def test_non_confirmed_outcomes(env, local_server, path, status, code, requests):
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}{path}")
    assert outcome.result.status is status and outcome.result.reason_code == code
    assert len(local_server.requests) == requests == outcome.result.attempts


def test_detection_uses_only_the_generated_marker(env, local_server):
    """A page reflecting OTHER, caller-controlled content is not our marker."""
    services, target, _, base = env
    lookalike = "sx0123456789abcdef\"'<>xs0123456789abcdef"  # marker-shaped, but not ours
    outcome, _ = run_verification(
        services, target, f"{base}/reflect-other?other={lookalike.replace(chr(34), '%22')}"
    )
    assert outcome.result.status is S.NOT_REPRODUCED


# ============================================================ second request must succeed


def fail_second_request(outcome: str, code: str):
    def before(session):
        real = session.http.request
        calls = {"n": 0}

        async def request(method, url, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                return HttpResult(outcome, code, "simulated", method)
            return await real(method, url, **kwargs)

        session.http.request = request  # instance attribute shadows the method
    return before


@pytest.mark.parametrize(
    "outcome, code",
    [("failed", "timeout"), ("failed", "connect_failed"), ("denied", "kill_switch_active"),
     ("cancelled", "kill_switch_active"), ("failed", "audit_unavailable"),
     ("denied", "request_budget_exhausted"), ("denied", "assessment_not_active")],
)
def test_failed_or_blocked_second_request_never_confirms(env, local_server, outcome, code):
    services, target, _, base = env
    result = run_verification(services, target, f"{base}/reflect",
                              before=fail_second_request(outcome, code))[0].result
    assert result.status is S.VERIFICATION_FAILED
    assert result.reason_code == f"request_2_{code}"
    assert len(local_server.requests) == 1  # only the first request was sent


def test_real_budget_exhaustion_blocks_the_second_request(make_env, local_server):
    services, target = make_env(max_requests_per_assessment=1)
    result = run_verification(services, target, f"http://localhost:{local_server.port}/reflect")[0].result
    assert result.status is S.VERIFICATION_FAILED
    assert result.reason_code == "request_2_request_budget_exhausted"
    assert len(local_server.requests) == 1


def test_kill_switch_between_attempts_never_confirms(env, local_server):
    services, target, _, base = env

    def before(session):
        real = session.http.request
        calls = {"n": 0}

        async def request(method, url, **kwargs):
            calls["n"] += 1
            result = await real(method, url, **kwargs)
            if calls["n"] == 1:
                services.kill_switch.activate("operator stop between attempts")
            return result

        session.http.request = request

    result = run_verification(services, target, f"{base}/reflect", before=before)[0].result
    assert result.status is S.VERIFICATION_FAILED
    assert len(local_server.requests) == 1


def test_failed_first_request(env, local_server):
    services, target, _, base = env

    def before(session):
        async def request(method, url, **kwargs):
            return HttpResult("failed", "timeout", "simulated", method)
        session.http.request = request

    result = run_verification(services, target, f"{base}/reflect", before=before)[0].result
    assert result.status is S.VERIFICATION_FAILED and result.reason_code == "request_1_timeout"
    assert local_server.requests == []


# ============================================================ GET / query only, pre-checks


@pytest.mark.parametrize(
    "change, code",
    [
        ({"method": "POST"}, "method_not_supported"),
        ({"parameter_location": "form"}, "location_not_supported"),
        ({"category": "xss"}, "unsupported_category"),
        ({"assessment_id": "someone-else"}, "assessment_mismatch"),
        ({"target_id": "other-target"}, "assessment_mismatch"),
    ],
)
def test_prechecks_refuse_without_any_request(make_env, local_server, change, code):
    services, target = make_env(methods=["GET", "POST"])  # POST allowed on target: still refused
    base = f"http://localhost:{local_server.port}"

    async def go():
        async with services.open_assessment(target) as session:
            obs = normalise_observation(
                {"target_id": target.id, "category": "reflected_input", "url": f"{base}/reflect",
                 "parameter": "q"}, session=session, registry=services.targets, policy=services.policy)
            tampered = dataclasses.replace(obs, **change)
            return await verify_reflected_input(
                tampered, session=session, audit=services.audit, kill_switch=services.kill_switch)

    result = asyncio.run(go()).result
    assert result.status is S.VERIFICATION_FAILED and result.reason_code == code
    assert local_server.requests == [] and result.attempts == 0


def test_non_observation_input_refused(env):
    services, target, _, _ = env

    async def go():
        async with services.open_assessment(target) as session:
            return await verify_reflected_input(
                {"url": "x"}, session=session, audit=services.audit, kill_switch=services.kill_switch)

    assert asyncio.run(go()).result.reason_code == "invalid_observation"


# ============================================================ evidence


def test_excerpt_is_bounded_to_200_characters_each_side():
    probe = new_reflection_probe()
    text = "x " * 500 + probe.payload + " x" * 500
    excerpt = excerpt_around(text, probe)
    placeholder_payload = MARKER_PLACEHOLDER + PROBE_SPECIAL_CHARACTERS + MARKER_PLACEHOLDER
    assert excerpt == ("x " * 100) + placeholder_payload + (" x" * 100)
    assert EXCERPT_CONTEXT == 200


def test_excerpt_redacts_nearby_secrets_and_excludes_far_content(env, local_server):
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}/reflect-secrets")
    leaks = {"csrf": "9f86d081884c7d659a2feaa0c55ad015", "path_token": "ab12cd34ef56gh78",
             "query_token": "DECOYTOKEN1", "email": "victim.person@example.test",
             "key": "AKIAABCDEFGH12345678", "far": "FARAWAYVALUE"}
    for evidence in outcome.evidence:
        assert evidence.excerpt and MARKER_PLACEHOLDER in evidence.excerpt
        assert PROBE_SPECIAL_CHARACTERS in evidence.excerpt
        assert sorted(k for k, v in leaks.items() if v in evidence.excerpt) == []
        assert evidence.marker[2:18] not in evidence.excerpt  # marker shown as placeholder


def test_full_body_sha256_without_storing_the_body(env, local_server):
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}/reflect-secrets")
    assert len(local_server.bodies) == 2
    for evidence, body in zip(outcome.evidence, local_server.bodies):
        assert evidence.body_sha256 == hashlib.sha256(body).hexdigest()
        assert evidence.body_length == len(body)
        assert len(evidence.excerpt) < len(body)
    for field in dataclasses.fields(Evidence):
        assert field.type not in (bytes, "bytes", bytes | None), field.name


def test_bogus_charset_is_handled(env, local_server):
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}/reflect-bad-charset")
    assert outcome.result.status is S.CONFIRMED
    assert all(e.excerpt for e in outcome.evidence)


# ============================================================ display vs execution URL


def test_display_url_redacts_but_execution_is_unchanged(env, local_server):
    services, target, _, base = env
    url = f"{base}/reflect?page=2&session_id=SECRETSESSION1&ref=abc123def456ghi789"
    outcome, obs = run_verification(services, target, url)
    for evidence in outcome.evidence:
        shown = evidence.request_url_display
        assert "/reflect?" in shown and "page=[REDACTED]" in shown and "q=[REDACTED]" in shown
        assert "SECRETSESSION1" not in shown and "abc123def456ghi789" not in shown and "=2" not in shown
    # The server received the REAL values: display redaction never touched execution.
    for request in local_server.requests:
        query = parse_qs(urlsplit(request["path"]).query)
        assert query["page"] == ["2"] and query["session_id"] == ["SECRETSESSION1"]
    assert "page=2" in obs.url  # the validated observation URL itself is untouched


@pytest.mark.parametrize(
    "url, must_not_contain, must_contain",
    [
        ("http://u:pw@h/x", ["u:pw"], ["[REDACTED]@h"]),
        ("http://h/x#access_token=abc", ["abc"], ["#access_token=[REDACTED]"]),
        ("http://h/reset/9f86d081884c7d65/confirm", ["9f86d081884c7d65"], ["/reset/[REDACTED]/confirm"]),
        ("http://h/reset/a%2Fb", ["a%2Fb"], ["/reset/[REDACTED]"]),
        ("http://h/x?k=v&q=w", ["=v", "=w"], ["k=[REDACTED]", "q=[REDACTED]"]),
    ],
    ids=["credentials", "fragment", "token_segment", "encoded_segment", "query_values"],
)
def test_evidence_display_policy(url, must_not_contain, must_contain):
    shown = display_url(url)
    assert [s for s in must_not_contain if s in shown] == []
    assert all(s in shown for s in must_contain)


def test_evidence_policy_is_separate_from_the_audit_allowlist(monkeypatch):
    """The two allowlists are independent: each shows segments the other
    hides, and changing the audit allowlist cannot change evidence display."""
    url = "http://h/reflect/socket.io?q=1"
    assert display_url(url) == "http://h/reflect/[REDACTED]?q=[REDACTED]"           # evidence
    assert audit_module.redact_url(url) == "http://h/[REDACTED]/socket.io?q=[REDACTED]"  # audit
    for replacement in (frozenset(), audit_module.AUDIT_PATH_ALLOWLIST | {"banana", "alice"}):
        monkeypatch.setattr(audit_module, "AUDIT_PATH_ALLOWLIST", replacement)
        assert display_url(url) == "http://h/reflect/[REDACTED]?q=[REDACTED]"
        assert display_url("http://h/reset/banana") == "http://h/reset/[REDACTED]"


# ============================================================ audit


def test_completion_is_audited_without_payloads_or_excerpts(env, local_server, tmp_path):
    services, target, _, base = env
    outcome, _ = run_verification(services, target, f"{base}/reflect-secrets")
    event = [e for e in services.audit.recent(100) if e["event_type"] == "verification_completed"][-1]
    assert event["details"]["status"] == "confirmed"
    assert event["details"]["evidence_ids"] == list(outcome.result.evidence_ids)
    content = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    for evidence in outcome.evidence:
        assert evidence.marker[2:18] not in content  # markers never written to disk


def test_audit_failure_prevents_a_confirmed_result(env, local_server, monkeypatch):
    services, target, _, base = env
    real = services.audit.record

    def broken(kind, **details):
        if kind == "verification_completed":
            raise AuditError("disk full")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", broken)
    outcome, _ = run_verification(services, target, f"{base}/reflect")
    assert outcome.result.status is S.VERIFICATION_FAILED
    assert outcome.result.reason_code == "audit_unavailable"
    assert services.kill_switch.is_active


# ============================================================ structural boundaries


def _tree(name):
    return ast.parse((VERIFICATION_DIR / name).read_text(encoding="utf-8"))


def test_no_raw_http_client_or_network_bypass():
    forbidden_modules = {"httpx", "httpcore", "socket", "urllib.request", "requests", "aiohttp",
                         "http.client", "src.tools.http.client", "src.tools.http.backend"}
    forbidden_names = {"SafeHttpClient", "NetworkGate", "open_assessment", "_client", "AsyncClient"}
    for path in sorted(VERIFICATION_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        # evidence.py imports only the HttpResult *type* from the client module
        allowed = {"src.tools.http.client"} if path.name == "evidence.py" else set()
        assert not (forbidden_modules - allowed) & imported, path.name
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        assert not forbidden_names & names, path.name
    source = (VERIFICATION_DIR / "reflection.py").read_text(encoding="utf-8")
    assert source.count(".request(") == 1 and "session.http.request(" in source


def test_evidence_module_uses_client_only_for_the_result_type():
    tree = _tree("evidence.py")
    names = [a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
             and n.module == "src.tools.http.client" for a in n.names]
    assert names == ["HttpResult"]


def test_no_filesystem_access_in_verification_code():
    fs_modules = {"os", "shutil", "pathlib", "tempfile", "io", "glob"}
    fs_calls = {"open", "write_text", "write_bytes", "mkdir", "unlink", "rmdir", "rename",
                "makedirs", "remove", "touch"}
    for path in sorted(VERIFICATION_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert not {a.name.split(".")[0] for a in node.names} & fs_modules, path.name
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in fs_modules, path.name
            if isinstance(node, ast.Call):
                called = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", None)
                assert called not in fs_calls, f"{path.name}: {called}"

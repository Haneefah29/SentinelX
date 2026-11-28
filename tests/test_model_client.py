"""Claude test selector and the R3 model-call limit. FAKE CLIENTS ONLY:
an autouse fixture makes constructing a real SDK client fail the test."""

import asyncio
import json
from types import SimpleNamespace

import httpx2
import pytest
from pydantic import SecretStr

import anthropic
from src.agent import model_client as M
from src.agent.envelope import SYSTEM_PROMPT, build_envelope
from src.agent.model_client import ClaudeTestSelector
from src.monitoring.audit import AuditError
from src.orchestrator.gate import AssessmentSession
from src.tools.reconnaissance.recon import Candidate

FAKE_KEY = "sk-fake-test-key-NOT-REAL-7b2f"


@pytest.fixture(autouse=True)
def no_real_client(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a real Claude client must never be constructed in tests")

    monkeypatch.setattr(M.anthropic, "AsyncAnthropic", refuse)


def response(text='{"proposals": []}', stop_reason="end_turn"):
    return SimpleNamespace(stop_reason=stop_reason, usage=SimpleNamespace(input_tokens=11, output_tokens=7),
                           content=[SimpleNamespace(type="thinking", thinking=""),
                                    SimpleNamespace(type="text", text=text)])


class FakeClient:
    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.calls = []
        self.messages = self

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        value = self.behaviour() if callable(self.behaviour) else self.behaviour
        if asyncio.iscoroutine(value):
            value = await value
        if isinstance(value, BaseException):
            raise value
        return value


REQUEST = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
ENVELOPE = build_envelope((Candidate("c1", "http://localhost:3000/s?q=1", "/s", ("q",), "link"),),
                          ("reflected_input",))


@pytest.fixture
def env(make_env, local_server):
    services, target = make_env()
    return services, target


def selector(services, client, key=SecretStr(FAKE_KEY)):
    return ClaudeTestSelector(audit=services.audit, kill_switch=services.kill_switch, api_key=key, client=client)


def in_assessment(services, target, body):
    async def go():
        async with services.open_assessment(target) as session:
            return await body(session)

    return asyncio.run(go())


def events(services, kind):
    return [e["details"] for e in services.audit.recent(500) if e["event_type"] == kind]


# ======================================================================= basic call


def test_successful_call_returns_raw_json_and_is_audited_without_content(env):
    services, target = env
    fake = FakeClient(response('{"proposals": [{"candidate_id": "c1"}]}'))

    async def body(session):
        return await selector(services, fake).select(session, ENVELOPE), session

    result, session = in_assessment(services, target, body)
    assert (result.outcome, result.calls_used, result.attempted) == ("ok", 1, True)
    assert json.loads(result.raw_text)["proposals"][0]["candidate_id"] == "c1"
    (started,), (finished,) = events(services, "model_call_started"), events(services, "model_call_finished")
    assert started["model_id"] == "claude-sonnet-5-5" and started["call_number"] == 1
    assert finished["outcome"] == "ok" and finished["usage_input"] == 11
    blob = json.dumps(events(services, "model_call_started") + events(services, "model_call_finished"))
    assert "candidate_id" not in blob and "untrusted_target_data" not in blob


def test_request_shape_fixed_model_schema_and_no_fallback(env):
    services, target = env
    fake = FakeClient(response())
    in_assessment(services, target, lambda s: selector(services, fake).select(s, ENVELOPE))
    (kwargs,) = fake.calls
    assert kwargs["model"] == "claude-sonnet-5-5"
    assert kwargs["system"] == SYSTEM_PROMPT
    assert kwargs["messages"] == [{"role": "user", "content": ENVELOPE.user}]
    assert kwargs["output_config"]["format"] == {"type": "json_schema", "schema": ENVELOPE.schema}
    assert not {"fallbacks", "betas", "thinking", "tools"} & set(kwargs)


def test_real_client_is_built_async_with_no_retries_fixed_url_and_secret_key(env, monkeypatch):
    services, target = env
    captured = {}

    def factory(**kwargs):
        captured.update(kwargs)
        return FakeClient(response())

    monkeypatch.setattr(M.anthropic, "AsyncAnthropic", factory)
    sel = ClaudeTestSelector(audit=services.audit, kill_switch=services.kill_switch,
                             api_key=SecretStr(FAKE_KEY))
    in_assessment(services, target, lambda s: sel.select(s, ENVELOPE))
    assert captured["max_retries"] == 0 and captured["timeout"] == M.TIMEOUT_SECONDS
    assert captured["base_url"] == "https://api.anthropic.com"
    assert captured["api_key"] == FAKE_KEY
    log = (services.settings.audit_log_path and open(services.settings.audit_log_path, encoding="utf-8").read())
    assert FAKE_KEY not in log and FAKE_KEY not in repr(sel.__dict__)


def test_api_key_is_a_secret_in_settings():
    from src.config import Settings

    settings = Settings(ANTHROPIC_API_KEY=FAKE_KEY, _env_file=None)
    assert settings.anthropic_api_key.get_secret_value() == FAKE_KEY
    assert FAKE_KEY not in repr(settings) and FAKE_KEY not in str(settings.model_dump())


# ======================================================================= R3: every outcome counts


def _err(cls):
    def make():
        if cls is anthropic.APITimeoutError:
            return cls(request=REQUEST)
        if cls is anthropic.APIConnectionError:
            return cls(request=REQUEST)
        return RuntimeError("unexpected SDK failure")
    return make


OUTCOMES = [
    (lambda: response('{"proposals": []}'), "ok"),
    (_err(anthropic.APIConnectionError), "api_error"),
    (_err(anthropic.APITimeoutError), "timeout"),
    (_err(RuntimeError), "api_error"),
    (lambda: response("", stop_reason="refusal"), "refusal"),
    (lambda: response('{"proposals": [', stop_reason="max_tokens"), "truncated"),
    (lambda: response("   "), "empty"),
    (lambda: response("not json {"), "malformed"),
    (lambda: response('{"x": "' + "a" * (M.MAX_RESPONSE_BYTES + 10) + '"}'), "oversized"),
]


@pytest.mark.parametrize("behaviour, outcome", OUTCOMES,
                         ids=["ok", "api_error", "timeout", "unexpected", "refusal", "truncated",
                              "empty", "malformed", "oversized"])
def test_every_outcome_consumes_the_single_call(env, behaviour, outcome):
    services, target = env
    fake = FakeClient(behaviour)

    async def body(session):
        sel = selector(services, fake)
        return await sel.select(session, ENVELOPE), await sel.select(session, ENVELOPE)

    first, second = in_assessment(services, target, body)
    assert first.outcome == outcome and first.attempted and first.calls_used == 1
    assert (first.raw_text is not None) == (outcome == "ok")
    assert second.outcome == "model_call_limit_reached" and len(fake.calls) == 1
    assert events(services, "model_call_finished")[-1]["outcome"] == outcome
    assert events(services, "model_call_refused")[-1]["reason_code"] == "model_call_limit_reached"


def test_a_new_selector_cannot_reset_the_counter(env):
    """R3 is owned by the assessment lifecycle, not by the selector object."""
    services, target = env
    fakes = [FakeClient(response()) for _ in range(3)]

    async def body(session):
        results = [await selector(services, f).select(session, ENVELOPE) for f in fakes]
        return results, session

    results, session = in_assessment(services, target, body)
    assert [r.outcome for r in results] == ["ok", "model_call_limit_reached", "model_call_limit_reached"]
    assert [len(f.calls) for f in fakes] == [1, 0, 0]
    assert M.calls_used(session.assessment_id) == 1


def test_only_a_genuinely_new_assessment_resets_the_counter(env):
    services, target = env
    fake = FakeClient(response())
    sel = selector(services, fake)
    first = in_assessment(services, target, lambda s: sel.select(s, ENVELOPE))
    second = in_assessment(services, target, lambda s: sel.select(s, ENVELOPE))
    assert first.outcome == second.outcome == "ok" and len(fake.calls) == 2


def test_forged_or_stale_sessions_cannot_obtain_a_call(env):
    services, target = env
    fake = FakeClient(response())

    async def body(live):
        forged = AssessmentSession(live.assessment_id, target, asyncio.get_running_loop())
        forged._set_state("active")
        return await selector(services, fake).select(forged, ENVELOPE), live

    result, live = in_assessment(services, target, body)
    assert result.outcome == "assessment_not_active" and fake.calls == []
    assert M.calls_used(live.assessment_id) == 0


def test_missing_key_is_not_configured_and_does_not_consume(env):
    services, target = env

    async def body(session):
        results = []
        for key in (None, SecretStr("")):
            sel = ClaudeTestSelector(audit=services.audit, kill_switch=services.kill_switch, api_key=key)
            results.append(await sel.select(session, ENVELOPE))
        return results, session

    results, session = in_assessment(services, target, body)
    assert [r.outcome for r in results] == ["model_not_configured"] * 2
    assert M.calls_used(session.assessment_id) == 0
    assert events(services, "model_call_refused")[-1]["reason_code"] == "model_not_configured"


# ======================================================================= audit failures / cancellation


def break_audit(services, monkeypatch, kind):
    real = services.audit.record

    def record(k, **details):
        if k == kind:
            raise AuditError("simulated disk failure")
        return real(k, **details)

    monkeypatch.setattr(services.audit, "record", record)


def test_start_audit_failure_prevents_the_call_and_fails_closed(env, monkeypatch):
    services, target = env
    fake = FakeClient(response())
    break_audit(services, monkeypatch, "model_call_started")

    async def body(session):
        return await selector(services, fake).select(session, ENVELOPE), session

    result, session = in_assessment(services, target, body)
    assert result.outcome == "audit_unavailable" and fake.calls == []
    assert services.kill_switch.is_active
    assert M.calls_used(session.assessment_id) == 1  # the attempt still consumed the call


def test_finish_audit_failure_discards_the_response_and_fails_closed(env, monkeypatch):
    services, target = env
    fake = FakeClient(response('{"proposals": []}'))
    break_audit(services, monkeypatch, "model_call_finished")
    result = in_assessment(services, target, lambda s: selector(services, fake).select(s, ENVELOPE))
    assert result.outcome == "audit_unavailable" and result.raw_text is None
    assert services.kill_switch.is_active


def test_cancellation_propagates_and_is_recorded(env):
    services, target = env

    async def slow():
        await asyncio.sleep(30)

    fake = FakeClient(lambda: slow())

    async def body(session):
        task = asyncio.create_task(selector(services, fake).select(session, ENVELOPE))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return session

    session = in_assessment(services, target, body)
    assert events(services, "model_call_finished")[-1]["outcome"] == "cancelled"
    assert M.calls_used(session.assessment_id) == 1


def test_select_needs_an_envelope(env):
    services, target = env

    async def body(session):
        with pytest.raises(TypeError):
            await selector(services, FakeClient(response())).select(session, {"user": "x"})

    in_assessment(services, target, body)

"""Claude test selector: the ONLY module that talks to the Claude API.

    selector = ClaudeTestSelector(audit=..., kill_switch=..., api_key=settings.anthropic_api_key)
    outcome = await selector.select(session, envelope)
    outcome.raw_text  # JSON text for selection.py, or None (zero proposals)

R3 -- model-call limit (requirement in docs/orchestrator-requirements.md):
  * MAX_MODEL_CALLS_PER_ASSESSMENT calls per assessment (1 for the demo).
  * The counter lives in a module-level ledger keyed by the assessment id,
    NOT in the selector object: constructing another selector or calling
    again cannot reset it. A genuinely new assessment (a new id, which the
    gate only creates when it opens one) starts at zero; finished assessments
    never resume, so their entries are discarded.
  * The counter is increased BEFORE the attempt, under a lock. Every outcome
    counts: success, API error, timeout, refusal, truncated, malformed,
    oversized and empty responses, even a pre-call audit failure.
  * The SDK client is built with max_retries=0 and a fixed timeout; this
    module never retries.
  * `model_call_started` must be audited before the call; if that write
    fails, no call is made and the kill switch is activated.

Other rules: an asynchronous client (the event loop is never blocked); a
fixed model id; no fallback model; the API key is a SecretStr that is
passed to the SDK and never logged, audited or returned; the base URL is
fixed so an environment variable cannot redirect requests. Audit records
contain outcome codes, token counts and sizes -- never prompt or response
content.
"""

import asyncio
import json
import threading
from dataclasses import dataclass

import anthropic
from pydantic import SecretStr

from src.agent.envelope import Envelope
from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentSession, active_assessment
from src.security.kill_switch import KillSwitch

MODEL = "claude-sonnet-5-5"
MAX_MODEL_CALLS_PER_ASSESSMENT = 1
TIMEOUT_SECONDS = 30.0
MAX_OUTPUT_TOKENS = 4000
MAX_RESPONSE_BYTES = 32 * 1024  # same as the ProposalGuard's raw input limit
EFFORT = "low"
API_BASE_URL = "https://api.anthropic.com"

# outcomes
OK = "ok"
NOT_CONFIGURED = "model_not_configured"
LIMIT_REACHED = "model_call_limit_reached"
NOT_ACTIVE = "assessment_not_active"
AUDIT_UNAVAILABLE = "audit_unavailable"
API_ERROR = "api_error"
TIMEOUT = "timeout"
REFUSAL = "refusal"
TRUNCATED = "truncated"
EMPTY = "empty"
OVERSIZED = "oversized"
MALFORMED = "malformed"


@dataclass(frozen=True)
class ModelCallResult:
    outcome: str
    raw_text: str | None = None  # only for OK
    calls_used: int = 0
    attempted: bool = False  # True whenever the counter was consumed


# ---- the R3 ledger (owned by the assessment lifecycle, not by a selector) ----
_LEDGER_LOCK = threading.Lock()
_LEDGER: dict[str, int] = {}


def _consume_call(assessment_id: str) -> tuple[bool, int]:
    """Atomically take one call for this assessment. (allowed, calls_used)."""
    with _LEDGER_LOCK:
        live = active_assessment()
        for stale in [a for a in _LEDGER if live is None or a != live.assessment_id]:
            del _LEDGER[stale]  # finished assessments never resume
        used = _LEDGER.get(assessment_id, 0)
        if used >= MAX_MODEL_CALLS_PER_ASSESSMENT:
            return False, used
        _LEDGER[assessment_id] = used + 1
        return True, used + 1


def calls_used(assessment_id: str) -> int:
    with _LEDGER_LOCK:
        return _LEDGER.get(assessment_id, 0)


def _build_client(api_key: SecretStr) -> "anthropic.AsyncAnthropic":
    return anthropic.AsyncAnthropic(
        api_key=api_key.get_secret_value(),
        base_url=API_BASE_URL,
        max_retries=0,
        timeout=TIMEOUT_SECONDS,
    )


class ClaudeTestSelector:
    def __init__(self, *, audit: AuditLog, kill_switch: KillSwitch, api_key: SecretStr | None,
                 client=None):
        self._audit = audit
        self._kill_switch = kill_switch
        self._api_key = api_key
        self._sdk_client = client  # tests inject a fake; otherwise built lazily

    @property
    def configured(self) -> bool:
        return self._sdk_client is not None or (
            self._api_key is not None and bool(self._api_key.get_secret_value())
        )

    async def select(self, session: AssessmentSession, envelope: Envelope) -> ModelCallResult:
        if (not isinstance(session, AssessmentSession) or active_assessment() is not session
                or not session.is_active):
            return ModelCallResult(NOT_ACTIVE)
        if not isinstance(envelope, Envelope):
            raise TypeError("select() needs an Envelope from build_envelope()")
        if not self.configured:
            self._record("model_call_refused", assessment_id=session.assessment_id,
                         reason_code=NOT_CONFIGURED)
            return ModelCallResult(NOT_CONFIGURED)

        allowed, used = _consume_call(session.assessment_id)  # counted BEFORE the attempt
        if not allowed:
            self._record("model_call_refused", assessment_id=session.assessment_id,
                         reason_code=LIMIT_REACHED, calls_used=used)
            return ModelCallResult(LIMIT_REACHED, calls_used=used)

        try:
            self._audit.record(
                "model_call_started", assessment_id=session.assessment_id, model_id=MODEL,
                call_number=used, candidates=len(envelope.candidate_ids), flagged=envelope.flagged,
            )
        except AuditError:
            self._halt("model_call_started")
            return ModelCallResult(AUDIT_UNAVAILABLE, calls_used=used, attempted=True)

        stop_reason = None
        usage = (None, None)
        try:
            response = await self._get_client().messages.create(
                model=MODEL,
                max_tokens=MAX_OUTPUT_TOKENS,
                system=envelope.system,
                messages=[{"role": "user", "content": envelope.user}],
                output_config={
                    "effort": EFFORT,
                    "format": {"type": "json_schema", "schema": envelope.schema},
                },
            )
            stop_reason = getattr(response, "stop_reason", None)
            u = getattr(response, "usage", None)
            usage = (getattr(u, "input_tokens", None), getattr(u, "output_tokens", None))
            outcome, text = self._classify(response)
        except asyncio.CancelledError:
            self._finish(session, used, "cancelled", stop_reason, usage, 0)
            raise
        except anthropic.APITimeoutError:
            outcome, text = TIMEOUT, None
        except anthropic.APIError:
            outcome, text = API_ERROR, None
        except Exception:  # an SDK/transport bug must never crash the assessment
            outcome, text = API_ERROR, None

        size = len(text.encode("utf-8")) if text else 0
        if not self._finish(session, used, outcome, stop_reason, usage, size):
            return ModelCallResult(AUDIT_UNAVAILABLE, calls_used=used, attempted=True)
        return ModelCallResult(outcome, text if outcome == OK else None, used, True)

    # ------------------------------------------------------------------
    def _get_client(self):
        if self._sdk_client is None:
            self._sdk_client = _build_client(self._api_key)
        return self._sdk_client

    @staticmethod
    def _classify(response) -> tuple[str, str | None]:
        stop_reason = getattr(response, "stop_reason", None)
        if stop_reason == "refusal":
            return REFUSAL, None
        if stop_reason == "max_tokens":
            return TRUNCATED, None
        blocks = getattr(response, "content", None) or []
        text = "".join(getattr(b, "text", "") or "" for b in blocks if getattr(b, "type", None) == "text")
        if not text.strip():
            return EMPTY, None
        if len(text.encode("utf-8")) > MAX_RESPONSE_BYTES:
            return OVERSIZED, None
        try:
            json.loads(text)
        except ValueError:
            return MALFORMED, None
        return OK, text

    def _finish(self, session, used, outcome, stop_reason, usage, size) -> bool:
        try:
            self._audit.record(
                "model_call_finished", assessment_id=session.assessment_id, model_id=MODEL,
                call_number=used, outcome=outcome, stop_reason=stop_reason,
                usage_input=usage[0], usage_output=usage[1], response_bytes=size,
            )
            return True
        except AuditError:
            self._halt("model_call_finished")
            return False

    def _record(self, event: str, **details) -> None:
        try:
            self._audit.record(event, **details)
        except AuditError:
            self._halt(event)

    def _halt(self, event: str) -> None:
        self._kill_switch.activate(
            f"Audit log unavailable while recording '{event}'.", actor="system:audit-failure"
        )

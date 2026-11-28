"""The `reflected_input` verification method (GET / query parameter only).

What it can establish: that SentinelX's own random marker, followed by the
characters " ' < >, came back UNENCODED in an HTML response, twice, for two
separate requests with two different markers, both answered with a 2xx
status. That is "unencoded input reflection". It is NOT a demonstration of
script execution, so it is never reported as XSS.

Lifecycle (one verification run = one id, shared by both audit events and
the returned VerificationResult):

  verification_started   audited BEFORE any request; if that write fails:
                         kill switch, verification_failed/audit_unavailable,
                         ZERO requests sent
  ... pre-checks, attempt 1, attempt 2 ...
  verification_completed audited for every normal outcome; if that write
                         fails: kill switch, verification_failed/audit_unavailable
  cancellation / unexpected exception: a best-effort verification_completed
                         (verification_failed) is attempted, then the ORIGINAL
                         exception is re-raised (never swallowed or masked)

Neither event ever contains markers, payloads, excerpts or execution URLs.

Decision table (both requests use session.http only; nothing else sends):

  attempt 1 not completed (denied, failed, cancelled, budget...)  -> verification_failed
  attempt 1 completed, prefix not in body                         -> not_reproduced
  attempt 2 not completed                                         -> verification_failed
  both completed, 2xx, HTML, full payload unencoded in BOTH       -> confirmed
  attempt 2 completed, but no reflection                          -> inconclusive (reflection_not_repeated)
  reflected, but a non-2xx status in either response              -> inconclusive (non_success_status)
  reflected, but encoded/altered in either response               -> inconclusive (reflected_encoded)
  reflected unencoded, but not HTML in either response            -> inconclusive (non_html_response)

The observation contributes only WHERE to send (its validated URL and
parameter name). Payloads, expected results and the method come from the
catalogue. Claims (severity, confidence, description, source) are never read.
"""

import asyncio
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import quote, urlencode, urlsplit, urlunsplit

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentSession, active_assessment
from src.security.kill_switch import KillSwitch
from src.verification.catalogue import METHOD_FOR_CATEGORY, new_reflection_probe
from src.verification.evidence import capture_evidence
from src.verification.models import (
    Category,
    Evidence,
    Observation,
    ParameterLocation,
    VerificationOutcome,
    VerificationResult,
    VerificationStatus,
)

METHOD_NAME = METHOD_FOR_CATEGORY[Category.REFLECTED_INPUT]

CONFIRMED_REASON = (
    "A SentinelX-generated marker followed by \" ' < > was returned unencoded in HTML "
    "responses (2xx) to two separate requests using two different markers. This is "
    "unencoded input reflection. Script execution was NOT tested or demonstrated; this "
    "is not a confirmed cross-site scripting (XSS) vulnerability."
)


def build_execution_url(observation_url: str, parameter: str, payload: str) -> str:
    """EXECUTION URL: the validated URL plus one query parameter (percent-
    encoded). Used only for the request; never stored (evidence keeps a
    redacted display copy). The tested parameter was removed during
    validation, so it appears exactly once."""
    parts = urlsplit(observation_url)
    pair = urlencode({parameter: payload}, quote_via=quote)
    query = f"{parts.query}&{pair}" if parts.query else pair
    return urlunsplit(parts._replace(query=query))


def is_success_status(status_code: int | None) -> bool:
    return status_code is not None and 200 <= status_code <= 299


async def verify_reflected_input(
    observation: Observation,
    *,
    session: AssessmentSession,
    audit: AuditLog,
    kill_switch: KillSwitch,
) -> VerificationOutcome:
    run_id = uuid.uuid4().hex[:16]  # the verification run id (= result id)
    started = datetime.now(timezone.utc)
    evidence: list[Evidence] = []
    state = {"completion_recorded": False}
    observation_id = getattr(observation, "id", "unknown")
    assessment_id = getattr(session, "assessment_id", "unknown")
    failed = VerificationStatus.VERIFICATION_FAILED

    def halt(event_type: str, exc: Exception) -> None:
        kill_switch.activate(
            f"Audit log unavailable while recording '{event_type}': {exc}",
            actor="system:audit-failure",
        )

    def make_result(status: VerificationStatus, reason_code: str, reason: str) -> VerificationResult:
        return VerificationResult(
            id=run_id,
            observation_id=observation_id,
            assessment_id=assessment_id,
            method=METHOD_NAME,
            status=status,
            reason_code=reason_code,
            reason=reason,
            attempts=len(evidence),
            evidence_ids=tuple(e.id for e in evidence),
            started_at=started,
            completed_at=datetime.now(timezone.utc),
        )

    def record_completed(result: VerificationResult) -> None:
        # Ids, codes and statuses only: never markers, excerpts or URLs.
        audit.record(
            "verification_completed",
            verification_id=run_id,
            assessment_id=assessment_id,
            observation_id=observation_id,
            method=METHOD_NAME,
            status=result.status.value,
            reason_code=result.reason_code,
            attempts=result.attempts,
            evidence_ids=list(result.evidence_ids),
            status_codes=[e.status_code for e in evidence],
        )

    def finish(status: VerificationStatus, reason_code: str, reason: str) -> VerificationOutcome:
        result = make_result(status, reason_code, reason)
        try:
            record_completed(result)
        except AuditError as exc:
            # Fail closed: an unrecorded verification is never a confirmation.
            halt("verification_completed", exc)
            result = replace(
                result,
                status=failed,
                reason_code="audit_unavailable",
                reason="The verification result could not be audited, so it is not reported.",
            )
        state["completion_recorded"] = True
        return VerificationOutcome(result=result, evidence=tuple(evidence))

    # ---- 1. start event, BEFORE anything else can send ---------------------
    try:
        audit.record(
            "verification_started",
            verification_id=run_id,
            assessment_id=assessment_id,
            observation_id=observation_id,
            method=METHOD_NAME,
            parameter=getattr(observation, "parameter", None),  # the NAME, never a value
        )
    except AuditError as exc:
        halt("verification_started", exc)
        result = make_result(
            failed, "audit_unavailable",
            "The verification could not be audited, so no request was sent.",
        )
        return VerificationOutcome(result=result, evidence=())

    try:
        return await _run(observation, session, evidence, finish)
    except BaseException as exc:
        # Cancellation or an unexpected error: try to close the audit record,
        # but NEVER swallow or replace the original exception. If the record
        # cannot be written, the SAME exception is tagged with a note so the
        # caller (the engine) can fail closed.
        if not state["completion_recorded"]:
            reason_code = "cancelled" if isinstance(exc, asyncio.CancelledError) else "unexpected_error"
            try:
                record_completed(make_result(
                    failed, reason_code, f"Verification ended early ({type(exc).__name__})."
                ))
            except AuditError as audit_exc:
                _tag_unaudited(exc)
                try:
                    halt("verification_completed", audit_exc)
                except Exception:
                    pass
            except Exception:
                _tag_unaudited(exc)
        raise


# Added (as an exception note) to a cancellation/error re-raised by
# verify_reflected_input when its verification_completed record could not
# be written. The exception object itself is unchanged.
COMPLETION_UNAUDITED_NOTE = "sentinelx:verification_completed_unaudited"


def _tag_unaudited(exc: BaseException) -> None:
    try:
        if COMPLETION_UNAUDITED_NOTE not in getattr(exc, "__notes__", ()):
            exc.add_note(COMPLETION_UNAUDITED_NOTE)
    except Exception:  # pragma: no cover - never let tagging mask the original
        pass


async def _run(observation, session, evidence: list, finish) -> VerificationOutcome:
    failed = VerificationStatus.VERIFICATION_FAILED

    # ---- 2. checks before ANY request -------------------------------------
    if not isinstance(observation, Observation):
        return finish(failed, "invalid_observation", "Not a validated observation.")
    if observation.category is not Category.REFLECTED_INPUT:
        return finish(failed, "unsupported_category", "This method only verifies reflected_input.")
    if observation.method != "GET":
        return finish(failed, "method_not_supported", "Only GET verification is supported.")
    if observation.parameter_location is not ParameterLocation.QUERY:
        return finish(failed, "location_not_supported", "Only query parameters are supported.")
    if (
        not isinstance(session, AssessmentSession)
        or active_assessment() is not session  # THE live assessment, not a stale/other one
        or not session.is_active
        or observation.assessment_id != session.assessment_id
        or observation.target_id != session.target.id
    ):
        return finish(failed, "assessment_mismatch", "Observation does not belong to this live assessment.")

    async def attempt(number: int) -> Evidence:
        probe = new_reflection_probe()  # fresh, unpredictable, SentinelX-generated
        url = build_execution_url(observation.url, observation.parameter, probe.payload)
        result = await session.http.request("GET", url, follow_redirects=False)
        record = capture_evidence(
            observation=observation, attempt=number, execution_url=url, probe=probe, result=result
        )
        evidence.append(record)
        return record

    # ---- 3. attempt 1 -------------------------------------------------------
    first = await attempt(1)
    if first.http_outcome != "completed":
        return finish(failed, f"request_1_{first.http_code}", "The first request did not complete.")
    if not first.reflected:
        return finish(
            VerificationStatus.NOT_REPRODUCED, "marker_not_reflected",
            "The generated marker did not appear in the response.",
        )

    # ---- 4. attempt 2 (a DIFFERENT marker; must also succeed) ---------------
    second = await attempt(2)
    if second.marker == first.marker:  # defensive: probes must never repeat
        return finish(failed, "probe_collision", "Two attempts used the same marker.")
    if second.http_outcome != "completed":
        return finish(failed, f"request_2_{second.http_code}", "The second request did not complete.")

    # ---- 5. decision --------------------------------------------------------
    both_success = is_success_status(first.status_code) and is_success_status(second.status_code)
    both_unencoded = first.reflected_unencoded and second.reflected_unencoded
    both_html = first.html_response and second.html_response
    if both_success and both_unencoded and both_html:
        return finish(VerificationStatus.CONFIRMED, "unencoded_reflection_reproduced", CONFIRMED_REASON)
    if not second.reflected:
        return finish(
            VerificationStatus.INCONCLUSIVE, "reflection_not_repeated",
            "The marker was reflected once but not on the second request.",
        )
    if not both_success:
        return finish(
            VerificationStatus.INCONCLUSIVE, "non_success_status",
            "The marker was reflected, but at least one response had a non-2xx status.",
        )
    if not both_unencoded:
        return finish(
            VerificationStatus.INCONCLUSIVE, "reflected_encoded",
            "The marker was reflected, but the special characters were encoded or altered.",
        )
    return finish(
        VerificationStatus.INCONCLUSIVE, "non_html_response",
        "The marker was reflected unencoded, but not in an HTML response.",
    )

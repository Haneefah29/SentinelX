"""The `sql_error` verification method (GET / query parameter `q` only).

What it can establish: that a single quote appended to an inert marker, sent
in the `q` parameter of an ALLOWLISTED read-only endpoint, triggered a
database syntax-error signature that a VALID doubled quote (the control) did
not, reproduced with a second marker while a plain baseline stayed clean.

That is a POTENTIAL error-based SQL injection SIGNAL. It is NOT a
demonstration of data access or a confirmed SQL injection, and is never
reported as confirmed. The method never extracts data, enumerates schemas,
or uses UNION, comments, semicolons/stacked queries, time delays or boolean
blind logic -- it sends only an inert marker plus quote characters.

Requests (GET only, through session.http; at most 4, no retries):
  1 baseline  q=<marker>      (must be clean: no signature)
  2 probe     q=<marker>'     (a single quote -- may break a SQL string)
  3 control   q=<marker>''    (a valid escaped quote -- must stay clean)
  4 repeat    q=<marker2>'    (reproduction with a fresh marker)

Eligibility (fail-closed, BEFORE any request; independent of recon's
Candidate.eligible, which is never consulted): the canonical path must be
is_sensitive==False AND is_allowlisted==True, the parameter must be exactly
the code-defined "q", and the URL must not already carry a `q`.

Lifecycle (one run = one id in both audit events and the result) and the
fail-closed audit / kill-switch behaviour mirror reflected_input.
"""

import asyncio
import re
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentSession, active_assessment
from src.security.endpoint_policy import is_allowlisted, is_sensitive
from src.security.kill_switch import KillSwitch
from src.verification.catalogue import METHOD_FOR_CATEGORY, new_sql_error_probe
from src.verification.evidence import capture_signal_evidence
from src.verification.models import (
    Category,
    Evidence,
    Observation,
    ParameterLocation,
    VerificationOutcome,
    VerificationResult,
    VerificationStatus,
)
from src.verification.reflection import build_execution_url

METHOD_NAME = METHOD_FOR_CATEGORY[Category.SQL_ERROR]
REQUIRED_PARAMETER = "q"  # hard-coded; a model-proposed name other than this is refused
MAX_REQUESTS = 4

SIGNAL_REASON = (
    "A single quote in parameter 'q' triggered a database syntax-error signature that a "
    "valid doubled quote did not, reproduced with two markers while the baseline stayed "
    "clean. This is a POTENTIAL error-based SQL injection signal, not a confirmed "
    "injection: no data access or exploitation was attempted."
)

# Conservative, code-defined database syntax-error signatures. Chosen to match
# SQL-engine PARSE errors (what a stray quote produces), not generic app errors.
_SQL_ERROR_SIGNATURE = re.compile(
    "|".join(
        [
            r"SQLITE_ERROR", r"unrecognized token", r"unterminated quoted string",
            r"SequelizeDatabaseError", r"SequelizeConnectionError",
            r"You have an error in your SQL syntax", r"ER_PARSE_ERROR", r"MySqlException",
            r"PG::\w*Error", r"PSQLException", r"syntax error at or near",
            r"ORA-\d{5}", r"quoted string not properly terminated",
            r"Unclosed quotation mark", r"Microsoft OLE DB", r"ODBC SQL Server",
            r"SQL syntax",
        ]
    ),
    re.IGNORECASE,
)


def has_signal(evidence: Evidence) -> bool:
    """A completed response whose body matched a SQL error signature (the
    excerpt is set only when the signature matched)."""
    return evidence.http_outcome == "completed" and evidence.excerpt is not None


def _url_already_has_q(url: str) -> bool:
    parts = urlsplit(url)
    return any(name == REQUIRED_PARAMETER for name, _ in parse_qsl(parts.query, keep_blank_values=True))


async def verify_sql_error(
    observation: Observation,
    *,
    session: AssessmentSession,
    audit: AuditLog,
    kill_switch: KillSwitch,
) -> VerificationOutcome:
    run_id = uuid.uuid4().hex[:16]
    started = datetime.now(timezone.utc)
    evidence: list[Evidence] = []
    status_codes: list[int | None] = []  # every request sent (even if not stored)
    state = {"completion_recorded": False}
    observation_id = getattr(observation, "id", "unknown")
    assessment_id = getattr(session, "assessment_id", "unknown")
    failed = VerificationStatus.VERIFICATION_FAILED

    def halt(event_type: str, exc: Exception) -> None:
        kill_switch.activate(
            f"Audit log unavailable while recording '{event_type}': {exc}",
            actor="system:audit-failure",
        )

    def make_result(status, reason_code, reason) -> VerificationResult:
        return VerificationResult(
            id=run_id, observation_id=observation_id, assessment_id=assessment_id,
            method=METHOD_NAME, status=status, reason_code=reason_code, reason=reason,
            attempts=len(evidence), evidence_ids=tuple(e.id for e in evidence),
            started_at=started, completed_at=datetime.now(timezone.utc),
        )

    def record_completed(result: VerificationResult) -> None:
        # Ids, codes, statuses only -- never markers, excerpts or URLs.
        audit.record(
            "verification_completed", verification_id=run_id, assessment_id=assessment_id,
            observation_id=observation_id, method=METHOD_NAME, status=result.status.value,
            reason_code=result.reason_code, attempts=result.attempts,
            evidence_ids=list(result.evidence_ids), status_codes=list(status_codes),
            requests_sent=len(status_codes),
        )

    def finish(status, reason_code, reason) -> VerificationOutcome:
        result = make_result(status, reason_code, reason)
        try:
            record_completed(result)
        except AuditError as exc:
            halt("verification_completed", exc)
            result = replace(result, status=failed, reason_code="audit_unavailable",
                             reason="The verification result could not be audited, so it is not reported.")
        state["completion_recorded"] = True
        return VerificationOutcome(result=result, evidence=tuple(evidence))

    # ---- 1. start event, BEFORE anything else can send --------------------
    try:
        audit.record(
            "verification_started", verification_id=run_id, assessment_id=assessment_id,
            observation_id=observation_id, method=METHOD_NAME,
            parameter=getattr(observation, "parameter", None),
        )
    except AuditError as exc:
        halt("verification_started", exc)
        return VerificationOutcome(
            result=make_result(failed, "audit_unavailable",
                               "The verification could not be audited, so no request was sent."),
            evidence=(),
        )

    try:
        return await _run(observation, session, evidence, status_codes, finish)
    except BaseException as exc:
        if not state["completion_recorded"]:
            reason_code = "cancelled" if isinstance(exc, asyncio.CancelledError) else "unexpected_error"
            try:
                record_completed(make_result(failed, reason_code,
                                             f"Verification ended early ({type(exc).__name__})."))
            except AuditError as audit_exc:
                _tag_unaudited(exc)
                try:
                    halt("verification_completed", audit_exc)
                except Exception:
                    pass
            except Exception:
                _tag_unaudited(exc)
        raise


# Shared with reflection's contract: an aborted run whose completion record
# could not be written tags the SAME exception so the engine fails closed.
from src.verification.reflection import COMPLETION_UNAUDITED_NOTE  # noqa: E402


def _tag_unaudited(exc: BaseException) -> None:
    try:
        if COMPLETION_UNAUDITED_NOTE not in getattr(exc, "__notes__", ()):
            exc.add_note(COMPLETION_UNAUDITED_NOTE)
    except Exception:  # pragma: no cover
        pass


async def _run(observation, session, evidence: list, status_codes: list, finish) -> VerificationOutcome:
    failed = VerificationStatus.VERIFICATION_FAILED

    # ---- 2. checks before ANY request (zero requests on failure) ----------
    if not isinstance(observation, Observation):
        return finish(failed, "invalid_observation", "Not a validated observation.")
    if observation.category is not Category.SQL_ERROR:
        return finish(failed, "unsupported_category", "This method only verifies sql_error.")
    if observation.method != "GET":
        return finish(failed, "method_not_supported", "Only GET verification is supported.")
    if observation.parameter_location is not ParameterLocation.QUERY:
        return finish(failed, "location_not_supported", "Only query parameters are supported.")
    if observation.parameter != REQUIRED_PARAMETER:
        return finish(failed, "parameter_not_supported",
                      f"This method tests only the code-defined '{REQUIRED_PARAMETER}' parameter.")
    path = urlsplit(observation.url).path
    if is_sensitive(path):  # sensitive refusal takes precedence over the allowlist
        return finish(failed, "sensitive_endpoint", "Endpoint is sensitive or state-changing.")
    if not is_allowlisted(path):  # independent eligibility gate (Candidate.eligible not trusted)
        return finish(failed, "not_allowlisted", "Endpoint is not on the read-only allowlist.")
    if _url_already_has_q(observation.url):  # never send an ambiguous duplicate 'q'
        return finish(failed, "ambiguous_parameter", "The URL already carries a 'q' parameter.")
    if (
        not isinstance(session, AssessmentSession)
        or active_assessment() is not session
        or not session.is_active
        or observation.assessment_id != session.assessment_id
        or observation.target_id != session.target.id
    ):
        return finish(failed, "assessment_mismatch", "Observation does not belong to this live assessment.")
    if session.requests_remaining < MAX_REQUESTS:
        return finish(failed, "insufficient_budget",
                      f"Fewer than {MAX_REQUESTS} requests remain; sql_error needs all of them.")

    probe = new_sql_error_probe()   # marker for baseline / probe / control
    repeat = new_sql_error_probe()  # a DIFFERENT marker for reproduction

    async def send(number: int, marker: str, value: str) -> Evidence:
        url = build_execution_url(observation.url, REQUIRED_PARAMETER, value)
        result = await session.http.request("GET", url, follow_redirects=False)
        status_codes.append(result.status_code)
        record = capture_signal_evidence(
            observation=observation, attempt=number, execution_url=url, marker=marker,
            result=result, signature=_SQL_ERROR_SIGNATURE,
        )
        evidence.append(record)
        return record

    # ---- 3. four requests -------------------------------------------------
    baseline = await send(1, probe.marker, probe.baseline)
    if baseline.http_outcome != "completed":
        return finish(failed, f"request_1_{baseline.http_code}", "The baseline request did not complete.")
    if has_signal(baseline):
        return finish(VerificationStatus.NOT_REPRODUCED, "baseline_errors",
                      "The endpoint returned a database-error signature for ordinary input.")

    probe_ev = await send(2, probe.marker, probe.probe)
    if probe_ev.http_outcome != "completed":
        return finish(failed, f"request_2_{probe_ev.http_code}", "The probe request did not complete.")

    control = await send(3, probe.marker, probe.control)
    if control.http_outcome != "completed":
        return finish(failed, f"request_3_{control.http_code}", "The control request did not complete.")

    repeat_ev = await send(4, repeat.marker, repeat.probe)
    if repeat_ev.http_outcome != "completed":
        return finish(failed, f"request_4_{repeat_ev.http_code}", "The repeat request did not complete.")

    # ---- 4. decision ------------------------------------------------------
    if not has_signal(probe_ev):
        return finish(VerificationStatus.NOT_REPRODUCED, "not_reproduced",
                      "A single quote did not produce a database-error signature.")
    if has_signal(control):
        return finish(VerificationStatus.NOT_REPRODUCED, "control_also_errors",
                      "A valid doubled quote produced the same signature, so it is not injection-specific.")
    if not has_signal(repeat_ev):
        return finish(VerificationStatus.NOT_REPRODUCED, "not_reproduced",
                      "The database-error signature did not reproduce with a second marker.")
    # baseline clean, probe signalled, control clean, repeat reproduced.
    return finish(VerificationStatus.INCONCLUSIVE, "sql_error_signal", SIGNAL_REASON)

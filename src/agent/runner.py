"""Sequential run loop with deterministic halt handling.

    runner = AgentRunner(engine=engine, audit=services.audit, kill_switch=services.kill_switch)
    report = await runner.run(session, guard_result.observations)

Rules (all in code):
  * input must be a list or tuple of Observation objects; anything else
    raises TypeError before any audit record or work (an empty list/tuple is
    a valid, audited zero-work run);
  * one verification at a time, at most MAX_VERIFICATIONS_PER_RUN per run;
    observations beyond the cap are NOT run and are reported as `skipped`
    (never silently dropped);
  * before EVERY verification, halt conditions are checked: kill switch,
    process-wide emergency-stop latch, the session no longer being THE live
    assessment, a failed-closed findings store, or too little request budget
    left for a full verification;
  * after a verification, an audit failure or a refusal that means "nothing
    more can run" stops the loop for good;
  * NO retries, ever;
  * `agent_run_started` is audited before any work (failure: nothing runs,
    kill switch), `agent_run_finished` after (failure: kill switch, report
    marked failed). Cancellation and unexpected errors get a best-effort
    finish record and are re-raised unchanged.

The runner only READS halt state. It never touches session.http, the HTTP
client, the target registry, or anything that resets a kill switch; all
work goes through VerificationEngine.verify().
"""

import asyncio
import uuid
from collections import Counter
from dataclasses import dataclass

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentSession, active_assessment, emergency_stop_status
from src.security.kill_switch import KillSwitch
from src.verification.engine import VerificationEngine
from src.verification.models import EngineOutcome, FindingAction, Observation

MAX_VERIFICATIONS_PER_RUN = 50
MIN_REQUESTS_PER_VERIFICATION = 2  # the reflection method sends two requests

# Engine refusals after which no further verification can succeed.
STOP_REFUSALS = frozenset(
    {
        "kill_switch_active", "assessment_not_active", "invalid_session",
        "target_not_registered", "store_failed_closed", "store_full", "result_limit_reached",
    }
)

COMPLETED = "completed"  # every observation (up to the cap) was processed
STOPPED = "stopped"  # a halt condition ended the run early
FAILED = "failed"  # the run's own audit records could not be written


@dataclass(frozen=True)
class RunReport:
    run_id: str
    assessment_id: str | None
    status: str
    stop_reason: str | None
    outcomes: tuple[EngineOutcome, ...]
    skipped: int  # observations not run (cap or early stop)

    def count(self, action: FindingAction) -> int:
        return sum(1 for o in self.outcomes if o.finding_action is action)


class AgentRunner:
    def __init__(self, *, engine: VerificationEngine, audit: AuditLog, kill_switch: KillSwitch):
        self._engine = engine
        self._audit = audit
        self._kill_switch = kill_switch

    # ------------------------------------------------------------------
    async def run(self, session: AssessmentSession, observations) -> RunReport:
        """Raises TypeError (before any audit write or work) unless
        `observations` is a list or tuple whose items are all Observation
        objects. An empty list/tuple is a valid, audited zero-work run."""
        if not isinstance(observations, (list, tuple)) or not all(
            isinstance(o, Observation) for o in observations
        ):
            raise TypeError(
                "AgentRunner.run() needs a list or tuple of Observation objects "
                f"(got {type(observations).__name__}); nothing was run"
            )
        run_id = uuid.uuid4().hex[:16]
        assessment_id = session.assessment_id if isinstance(session, AssessmentSession) else None
        items = tuple(observations)
        planned = items[:MAX_VERIFICATIONS_PER_RUN]
        outcomes: list[EngineOutcome] = []

        try:
            self._audit.record(
                "agent_run_started", run_id=run_id, assessment_id=assessment_id,
                planned=len(planned), over_cap=len(items) - len(planned),
            )
        except AuditError:
            self._halt("agent_run_started")
            return RunReport(run_id, assessment_id, FAILED, "audit_unavailable", (), len(items))

        status, reason = COMPLETED, None
        if len(items) > len(planned):
            reason = "run_limit_reached"  # completed the cap; the rest is reported as skipped
        try:
            for observation in planned:
                halt = self._halt_reason(session)
                if halt is not None:
                    status, reason = STOPPED, halt
                    break
                outcome = await self._engine.verify(observation, session=session)
                outcomes.append(outcome)
                stop = self._stop_after(outcome)
                if stop is not None:
                    status, reason = STOPPED, stop
                    break
        except BaseException as exc:
            # Cancellation or an unexpected error: best-effort record, then
            # re-raise the SAME exception.
            self._finish(run_id, assessment_id, "cancelled" if _is_cancel(exc) else "error",
                         type(exc).__name__, outcomes, len(items) - len(outcomes))
            raise

        report = RunReport(run_id, assessment_id, status, reason, tuple(outcomes),
                           len(items) - len(outcomes))
        if not self._finish(run_id, assessment_id, status, reason, outcomes, report.skipped):
            return RunReport(run_id, assessment_id, FAILED, "audit_unavailable",
                             tuple(outcomes), report.skipped)
        return report

    # ------------------------------------------------------------------
    def _halt_reason(self, session) -> str | None:
        if self._kill_switch.is_active:
            return "kill_switch_active"
        if emergency_stop_status()["latched"]:
            return "emergency_stop_latched"
        if (
            not isinstance(session, AssessmentSession)
            or active_assessment() is not session
            or not session.is_active
        ):
            return "assessment_not_active"
        if self._engine.store.failed_closed is not None:
            return "store_failed_closed"
        if session.requests_remaining < MIN_REQUESTS_PER_VERIFICATION:
            return "budget_exhausted"
        return None

    @staticmethod
    def _stop_after(outcome: EngineOutcome) -> str | None:
        if outcome.finding_action is FindingAction.AUDIT_UNAVAILABLE:
            return "audit_unavailable"
        if outcome.finding_action is FindingAction.REFUSED and outcome.reason_code in STOP_REFUSALS:
            return outcome.reason_code
        return None  # e.g. one invalid observation: skip it, keep going (no retry)

    def _finish(self, run_id, assessment_id, status, reason, outcomes, skipped) -> bool:
        counts = Counter(o.finding_action.value for o in outcomes)
        try:
            self._audit.record(
                "agent_run_finished", run_id=run_id, assessment_id=assessment_id,
                status=status, stop_reason=reason, verified=len(outcomes), skipped=skipped,
                actions=dict(sorted(counts.items())),
            )
            return True
        except AuditError:
            self._halt("agent_run_finished")
            return False
        except Exception:  # pragma: no cover - never mask the caller's exception
            return False

    def _halt(self, event: str) -> None:
        try:
            self._kill_switch.activate(
                f"Audit log unavailable while recording '{event}'.", actor="system:audit-failure"
            )
        except Exception:  # pragma: no cover - activation itself must never mask anything
            pass


def _is_cancel(exc: BaseException) -> bool:
    return isinstance(exc, asyncio.CancelledError)

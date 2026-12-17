"""Assessment manager: one user-triggered, end-to-end assessment at a time.

    run = manager.start(target_id)      # from an async API handler
    manager.snapshot(run.run_id)        # stage/status for the UI
    manager.report(run.run_id)          # JSON report once finished

Flow (a background asyncio task on the server's event loop):

  open_assessment(target)        the gate: one assessment, audited, token
    recon       run_recon(session)                     session.http only
    selecting   build_envelope -> ClaudeTestSelector   R3: 1 call, no retries
    validating  map_selection -> ProposalGuard          ids -> recon URLs -> guard
    verifying   AgentRunner.run -> VerificationEngine   halts, no retries
    reporting   build_report (JSON)

Every stage change is audited (fail closed: an audit failure trips the kill
switch and fails the run). The run registers a cancellation callback with
the kill switch, so an emergency stop also cancels an in-flight model call
immediately; the gate, runner and engine stop on their own as well.
Model output only ever reaches the system through map_selection and the
ProposalGuard. At most MAX_RETAINED_RUNS run records are kept in memory
(the audit trail keeps everything).
"""

import asyncio
import threading
import uuid
from collections import OrderedDict
from datetime import datetime, timezone

from src.agent.deterministic_selector import DeterministicTestSelector
from src.agent.envelope import build_envelope
from src.agent.model_client import ClaudeTestSelector
from src.agent.proposals import GuardResult, ProposalGuard
from src.agent.runner import AgentRunner
from src.agent.selection import map_selection
from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentError
from src.reporting.report import build_report
from src.security.kill_switch import KillSwitch, KillSwitchActiveError
from src.security.targets import TargetRegistry
from src.tools.reconnaissance.recon import run_recon
from src.verification.catalogue import METHOD_FOR_CATEGORY
from src.verification.engine import VerificationEngine

MAX_RETAINED_RUNS = 10
STAGES = ("queued", "recon", "selecting", "validating", "verifying", "reporting")
RUNNING, COMPLETED, STOPPED, FAILED = "running", "completed", "stopped", "failed"
CATEGORIES = tuple(c.value for c in METHOD_FOR_CATEGORY)

# Assessment modes. "full" runs the whole pipeline; "recon_only" runs ONLY the
# bounded reconnaissance stage and then stops, structurally skipping model
# selection, mapping, the guard, the verification runner and the engine.
MODE_FULL = "full"
MODE_RECON_ONLY = "recon_only"
MODES = (MODE_FULL, MODE_RECON_ONLY)
REASON_RECON_ONLY = "completed_recon_only"

# Selection strategies for the "selecting" stage. "ai" uses the Claude selector
# (the default, unchanged, requires an API key); "deterministic" uses the
# credential-free rule-based selector (no API key, no model call). Both produce
# a ModelCallResult and continue through the SAME map_selection + ProposalGuard
# path; the strategy only decides WHO proposes candidate ids.
STRATEGY_AI = "ai"
STRATEGY_DETERMINISTIC = "deterministic"
STRATEGIES = (STRATEGY_AI, STRATEGY_DETERMINISTIC)


class AssessmentStartError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class _RunAudit(Exception):
    """Internal: a required audit write failed (kill switch already activated)."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AssessmentManager:
    def __init__(self, *, open_assessment, targets: TargetRegistry, engine: VerificationEngine,
                 guard: ProposalGuard, runner: AgentRunner, selector: ClaudeTestSelector,
                 audit: AuditLog, kill_switch: KillSwitch,
                 deterministic_selector: DeterministicTestSelector | None = None):
        self._open_assessment = open_assessment
        self._targets = targets
        self._engine = engine
        self._guard = guard
        self._runner = runner
        self._selector = selector
        # The credential-free selector for strategy="deterministic". Defaulted
        # here so existing constructions keep working; it needs no dependencies.
        self._det_selector = deterministic_selector or DeterministicTestSelector()
        self._audit = audit
        self._kill_switch = kill_switch
        self._lock = threading.Lock()
        self._runs: "OrderedDict[str, dict]" = OrderedDict()
        self._reports: dict[str, dict] = {}
        self._task: asyncio.Task | None = None

    # ---- public ------------------------------------------------------------
    def start(self, target_id: str, mode: str = MODE_FULL, strategy: str = STRATEGY_AI) -> dict:
        """Start a run (call from inside the running event loop)."""
        if mode not in MODES:  # defence in depth behind the route's Literal schema
            raise AssessmentStartError("invalid_mode", f"Unknown assessment mode '{mode}'.")
        if strategy not in STRATEGIES:  # defence in depth behind the route's Literal schema
            raise AssessmentStartError("invalid_strategy", f"Unknown selection strategy '{strategy}'.")
        target = self._targets.get(target_id) if isinstance(target_id, str) else None
        if target is None:
            raise AssessmentStartError("target_not_found", "Unknown target id.")
        with self._lock:
            if self._task is not None and not self._task.done():
                raise AssessmentStartError("assessment_running", "An assessment is already running.")
            if self._kill_switch.is_active:
                raise AssessmentStartError("kill_switch_active", "The kill switch is active.")
            run_id = uuid.uuid4().hex[:12]
            run = {"run_id": run_id, "target_id": target.id, "assessment_id": None, "stage": "queued",
                   "status": RUNNING, "reason": None, "mode": mode, "strategy": strategy,
                   "started_at": _now(), "finished_at": None, "counts": {}}
            self._runs[run_id] = run
            while len(self._runs) > MAX_RETAINED_RUNS:
                old, _ = self._runs.popitem(last=False)
                self._reports.pop(old, None)
            # `mode` and `strategy` are passed as immutable LOCALS to the task:
            # the run dict's copies are only for snapshot/report and the task
            # never reads them for control flow, so neither can be changed after
            # creation.
            self._task = asyncio.get_running_loop().create_task(self._run(run, target, mode, strategy))
        return dict(run)

    def snapshot(self, run_id: str) -> dict | None:
        with self._lock:
            run = self._runs.get(run_id)
            return None if run is None else {**run, "counts": dict(run["counts"])}

    def current(self) -> dict | None:
        with self._lock:
            if not self._runs:
                return None
            run = next(reversed(self._runs.values()))
            return {**run, "counts": dict(run["counts"])}

    def report(self, run_id: str) -> dict | None:
        with self._lock:
            return self._reports.get(run_id)

    async def wait(self, timeout: float | None = None) -> None:
        """Test/ops helper: wait for the current run's task to finish."""
        task = self._task
        if task is not None:
            await asyncio.wait({task}, timeout=timeout)

    # ---- the run -----------------------------------------------------------
    def _set(self, run: dict, **changes) -> None:
        with self._lock:
            run.update(changes)

    def _record(self, event: str, **details) -> None:
        try:
            self._audit.record(event, **details)
        except AuditError as exc:
            self._kill_switch.activate(f"Audit log unavailable while recording '{event}': {exc}",
                                       actor="system:audit-failure")
            raise _RunAudit(event) from exc

    def _stage(self, run: dict, stage: str) -> None:
        self._record("assessment_stage", run_id=run["run_id"], assessment_id=run["assessment_id"], stage=stage)
        self._set(run, stage=stage)

    async def _run(self, run: dict, target, mode: str, strategy: str) -> None:
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        # verification_ran records whether the VERIFYING STAGE actually executed
        # (not whether it found anything), so the report can distinguish "not
        # performed" from "performed with no findings".
        parts = {"recon": None, "model_outcome": None, "selection": None, "guard_result": None,
                 "run_report": None, "verification_ran": False}
        status, reason = FAILED, "unknown"
        unregister = None
        try:
            unregister = self._kill_switch.register_cancellable(
                f"assessment run {run['run_id']}", lambda: loop.call_soon_threadsafe(task.cancel))
            self._record("assessment_run_started", run_id=run["run_id"], target_id=target.id,
                         mode=mode, strategy=strategy)
            async with self._open_assessment(target) as session:
                self._set(run, assessment_id=session.assessment_id)
                status, reason = await self._flow(run, session, parts, mode, strategy)
        except KillSwitchActiveError:
            status, reason = STOPPED, "kill_switch_active"
        except AssessmentError as exc:
            status, reason = (STOPPED if exc.code in ("kill_switch_active", "emergency_stop_latched")
                              else FAILED), exc.code
        except _RunAudit:
            status, reason = FAILED, "audit_unavailable"
        except asyncio.CancelledError:
            # Top-level background task (nobody awaits it): the cancellation
            # came from the kill switch or server shutdown. Record it as a
            # stop; the gate has already closed the assessment.
            status, reason = STOPPED, "cancelled"
        except AuditError:
            status, reason = FAILED, "audit_unavailable"
        except Exception as exc:  # never leave a run "running" forever
            status, reason = FAILED, f"unexpected_{type(exc).__name__}"
        finally:
            if unregister is not None:
                unregister()
            if self._kill_switch.is_active and status != FAILED:
                status, reason = STOPPED, reason if reason not in (None, "unknown") else "kill_switch_active"
            self._finish(run, target, status, reason, parts)

    async def _flow(self, run: dict, session, parts: dict, mode: str, strategy: str) -> tuple[str, str | None]:
        self._stage(run, "recon")
        recon = parts["recon"] = await run_recon(session)
        self._set(run, counts={**run["counts"], "candidates": len(recon.candidates),
                               "pages": recon.pages_fetched, "scripts": recon.scripts_fetched})

        if mode == MODE_RECON_ONLY:
            # Structurally stop here: model selection, mapping, the guard, the
            # runner and the engine are never reached. The skip is audited FIRST
            # (fail-closed): if this write fails, _record raises _RunAudit and
            # the run ends FAILED/audit_unavailable, never completed_recon_only.
            self._record("assessment_stages_skipped", run_id=run["run_id"],
                         assessment_id=session.assessment_id, mode=mode,
                         skipped=["selecting", "validating", "verifying"])
            return COMPLETED, REASON_RECON_ONLY

        self._stage(run, "selecting")
        if not recon.candidates:
            return COMPLETED, "no_candidates"
        envelope = build_envelope(recon.candidates, CATEGORIES)
        # The strategy only decides WHO proposes candidate ids. The deterministic
        # selector gets the recon candidates (it inspects their eligibility and
        # parameters) and makes no model/API call; the AI selector keeps its
        # unchanged two-argument contract. Either way the result is a
        # ModelCallResult that continues through the identical path below.
        if strategy == STRATEGY_DETERMINISTIC:
            model = parts["model_outcome"] = await self._det_selector.select(
                session, envelope, recon.candidates)
        else:
            model = parts["model_outcome"] = await self._selector.select(session, envelope)
        self._set(run, counts={**run["counts"], "model_calls": model.calls_used})
        if model.outcome == "audit_unavailable":
            return FAILED, "audit_unavailable"
        if model.outcome in ("model_not_configured", "assessment_not_active"):
            return FAILED, model.outcome

        self._stage(run, "validating")
        guard_result = GuardResult(())
        if model.outcome == "ok":
            selection = parts["selection"] = map_selection(model.raw_text, recon.candidates,
                                                           envelope.candidate_ids)
            self._record("selection_mapped", run_id=run["run_id"], assessment_id=session.assessment_id,
                         mapped=selection.mapped, document_code=selection.document_code,
                         rejections=[{"index": i, "code": c} for i, c in selection.rejections])
            if selection.guard_input is not None:
                guard_result = self._guard.evaluate(selection.guard_input, session=session)
                if guard_result.halted:
                    parts["guard_result"] = guard_result
                    return FAILED, "audit_unavailable"
        parts["guard_result"] = guard_result
        self._set(run, counts={**run["counts"], "accepted_proposals": len(guard_result.observations)})

        self._stage(run, "verifying")
        parts["verification_ran"] = True  # the verifying stage executed (regardless of findings)
        report = parts["run_report"] = await self._runner.run(session, list(guard_result.observations))
        self._set(run, counts={**run["counts"], "verifications": len(report.outcomes)})
        if report.status == "failed":
            return FAILED, report.stop_reason
        if report.status == "stopped":
            return STOPPED, report.stop_reason
        return COMPLETED, None if model.outcome == "ok" else f"selection_{model.outcome}"

    def _finish(self, run: dict, target, status: str, reason: str | None, parts: dict) -> None:
        self._set(run, stage="reporting")
        self._set(run, status=status, reason=reason, finished_at=_now())
        try:
            report = build_report(self.snapshot(run["run_id"]) or run, target=target, store=self._engine.store,
                                  recon=parts["recon"], model_outcome=parts["model_outcome"],
                                  selection=parts["selection"], guard_result=parts["guard_result"],
                                  run_report=parts["run_report"], verification_ran=parts["verification_ran"])
        except Exception as exc:  # a reporting bug must not hide the outcome
            report = {"run_id": run["run_id"], "status": status, "reason": reason,
                      "error": f"report_failed_{type(exc).__name__}"}
        with self._lock:
            self._reports[run["run_id"]] = report
        try:
            self._audit.record("assessment_run_finished", run_id=run["run_id"],
                               assessment_id=run["assessment_id"], status=status, reason=reason,
                               mode=run.get("mode"), counts=dict(run["counts"]),
                               confirmed=report.get("summary", {}).get("confirmed"),
                               potential=report.get("summary", {}).get("potential"))
        except AuditError as exc:
            self._kill_switch.activate(f"Audit log unavailable while recording 'assessment_run_finished': {exc}",
                                       actor="system:audit-failure")
            self._set(run, status=FAILED, reason="audit_unavailable")

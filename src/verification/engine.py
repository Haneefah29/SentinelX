"""Verification engine: runs approved verification methods for validated
observations of the LIVE assessment and turns authoritative results into
findings, audit first.

    engine = VerificationEngine(audit=..., kill_switch=..., registry=..., store=FindingStore())
    async with services.open_assessment(target) as session:
        observation = normalise_observation(raw, session=session, ...)
        outcome = await engine.verify(observation, session=session)

Flow of one verify() call:
  A. pre-checks (no request on failure; audited `verification_refused`)
  B. reserve one result slot in the store (refused when full; audited)
  C. dispatch to the ONE code-defined method for the category (the only
     await). The method talks to the target only through session.http and
     audits its own verification_started / verification_completed.
  D. one locked store transaction, no await:
       history (result + evidence) -> decide finding from CURRENT state ->
       [kill-switch activation barrier: re-check -> audit -> commit]
  E. after every lock is released: trip the kill switch if an audit write failed

Trust rules:
  * Finding status/confidence/severity come ONLY from VerificationResult.status
    through FINDING_RULES. Observation claims are never read.
  * Evidence can only BLOCK a confirmed finding (findings.confirmed_evidence_allows);
    it never creates or upgrades one.
  * Correspondence checks (result <-> evidence <-> observation) are separate
    from that veto and decide only whether the records may be stored.

Kill-switch guarantee (narrow, on purpose):
  * Direct activation of THIS engine's kill switch cannot interleave with a
    finding's check -> audit -> commit (KillSwitch.activation_barrier).
  * A process-wide emergency stop pressed elsewhere takes effect here when the
    gate's listener activates this switch; a latch already set before the
    final check withholds the finding. The window between the latch being set
    and this switch being activated is a documented limitation.
"""

from datetime import datetime, timezone

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentSession, active_assessment, emergency_stop_status
from src.security.kill_switch import KillSwitch
from src.security.targets import TargetRegistry
from src.verification.catalogue import METHOD_FOR_CATEGORY
from src.verification.findings import (
    MAX_FINDINGS_PER_ASSESSMENT,
    FindingChange,
    FindingStore,
    confirmed_evidence_allows,
    correspondence_problem,
    dedup_key,
    observation_problem,
    plan_finding_change,
)
from src.verification.models import (
    FINDING_RULES,
    Category,
    EngineOutcome,
    FindingAction,
    FindingStatus,
    Observation,
)
from src.verification.reflection import COMPLETION_UNAUDITED_NOTE, verify_reflected_input
from src.verification.sqli_error import verify_sql_error

# Category -> the ONE method function. Code-defined; nothing in an
# observation can select or add a method.
_METHODS = {
    Category.REFLECTED_INPUT: verify_reflected_input,
    Category.SQL_ERROR: verify_sql_error,
}

# reflection.py's contract: its own finish-audit failure is reported as this
# reason code (and the kill switch has already been activated).
METHOD_AUDIT_FAILURE_CODE = "audit_unavailable"


class VerificationEngine:
    def __init__(
        self,
        *,
        audit: AuditLog,
        kill_switch: KillSwitch,
        registry: TargetRegistry,
        store: FindingStore,
    ):
        self._audit = audit
        self._kill_switch = kill_switch
        self._registry = registry
        self._store = store

    @property
    def store(self) -> FindingStore:
        return self._store

    # ------------------------------------------------------------------ verify
    async def verify(self, observation: Observation, *, session: AssessmentSession) -> EngineOutcome:
        refusal = self._precheck(observation, session)
        if refusal is None:
            with self._store.locked() as store:
                refusal = store.reserve(session.assessment_id)
        if refusal is not None:
            return self._refuse(observation, session, refusal)

        method = _METHODS[observation.category]
        method_name = METHOD_FOR_CATEGORY[observation.category]
        try:
            outcome = await method(
                observation, session=session, audit=self._audit, kill_switch=self._kill_switch
            )
        except BaseException as exc:
            # Cancellation or an unexpected error: release the slot, store
            # nothing, drop an empty assessment record, and re-raise the SAME
            # exception. If the method could not audit its own end (it tags
            # the exception), the store fails closed permanently.
            unaudited = COMPLETION_UNAUDITED_NOTE in getattr(exc, "__notes__", ())
            with self._store.locked() as store:
                store.release(session.assessment_id)
                if unaudited:
                    store.fail_closed("verification_completed could not be audited (method aborted)")
                store.prune_if_empty(session.assessment_id)
            if unaudited:
                self._kill_switch.activate(
                    "Audit log unavailable while recording 'verification_completed' for an "
                    "aborted verification; findings store failed closed.",
                    actor="system:audit-failure",
                )
            raise
        return self._settle(observation, session, method_name, outcome)

    # ------------------------------------------------------------- pre-checks
    def _precheck(self, observation: object, session: object) -> str | None:
        if observation_problem(observation) is not None:  # strict types/sizes
            return "invalid_observation"
        if not isinstance(session, AssessmentSession):
            return "invalid_session"
        if active_assessment() is not session or not session.is_active:
            return "assessment_not_active"
        if (
            observation.assessment_id != session.assessment_id
            or observation.target_id != session.target.id
        ):
            return "assessment_mismatch"
        if not self._registry.is_registered(session.target):
            return "target_not_registered"
        if self._kill_switch.is_active or emergency_stop_status()["latched"]:
            return "kill_switch_active"
        if self._store.failed_closed is not None:
            return "store_failed_closed"
        if observation.category not in _METHODS:
            return "unsupported_category"
        return None

    def _refuse(self, observation: object, session: object, code: str) -> EngineOutcome:
        details = dict(
            assessment_id=getattr(session, "assessment_id", None)
            if isinstance(session, AssessmentSession) else None,
            # Only a boundary-valid observation's (bounded) id is recorded.
            observation_id=observation.id if observation_problem(observation) is None else None,
            reason_code=code,
        )
        failure = None
        with self._store.locked() as store:
            try:
                self._audit.record("verification_refused", **details)
            except AuditError as exc:
                failure = ("verification_refused", exc)
                store.fail_closed(f"verification_refused could not be audited: {exc}")
        if failure:
            self._trip(*failure)
            return EngineOutcome(FindingAction.AUDIT_UNAVAILABLE, code)
        return EngineOutcome(FindingAction.REFUSED, code)

    # --------------------------------------------------------- the transaction
    def _settle(self, observation, session, method_name, outcome) -> EngineOutcome:
        """The locked transaction. ANY unexpected exception inside it (even
        after an audit write) fails the store closed, is best-effort audited,
        triggers an emergency stop after the lock is released, and is then
        re-raised unchanged."""
        failure: tuple[str, Exception] | None = None
        error: BaseException | None = None
        settled: EngineOutcome | None = None
        with self._store.locked() as store:  # L1 -- no await from here on
            store.release(observation.assessment_id)
            try:
                settled, failure = self._settle_locked(store, observation, session, method_name, outcome)
            except BaseException as exc:
                error = exc
                store.fail_closed(f"unexpected {type(exc).__name__} during a verification transaction")
                try:
                    self._audit.record(
                        "verification_transaction_failed",
                        assessment_id=observation.assessment_id,
                        observation_id=observation.id,
                        error_type=type(exc).__name__,
                    )
                except Exception:
                    pass  # already failing closed; the emergency stop follows
            finally:
                store.prune_if_empty(observation.assessment_id)

        if error is not None:
            self._kill_switch.activate(
                f"Unexpected {type(error).__name__} during a verification transaction; "
                "findings store failed closed.",
                actor="system:engine-failure",
            )
            raise error
        if failure:
            self._trip(*failure)  # outside every lock
        return settled

    def _settle_locked(self, store, observation, session, method_name, outcome):
        """Inside L1. Returns (EngineOutcome, failure_or_None)."""
        # 1. history (or not)
        problem = correspondence_problem(observation, method_name, outcome)
        if problem is None and outcome.result.reason_code == METHOD_AUDIT_FAILURE_CODE:
            # The method's own finish write failed (it tripped the switch).
            store.fail_closed("verification_completed could not be audited")
            return EngineOutcome(
                FindingAction.AUDIT_UNAVAILABLE, "verification_audit_unavailable",
                result=outcome.result, evidence=outcome.evidence,
            ), None
        if problem is None and store.has_duplicate_ids(outcome.result, outcome.evidence):
            problem = "duplicate_record_id"  # never overwrite stored history
        if problem is not None:
            failure = self._record(store, "verification_record_rejected", {
                "assessment_id": observation.assessment_id,
                "observation_id": observation.id,
                # Only a fully validated (bounded) id is ever recorded.
                "verification_id": outcome.result.id if problem == "duplicate_record_id" else None,
                "reason_code": problem,
            })
            action = FindingAction.AUDIT_UNAVAILABLE if failure else FindingAction.WITHHELD
            return EngineOutcome(action, problem), failure

        store.add_history(outcome.result, outcome.evidence)
        action, problem, finding, failure = self._decide_and_commit(
            store, observation, session, method_name, outcome
        )
        return EngineOutcome(
            action, problem, result=outcome.result, evidence=outcome.evidence,
            finding=finding, stored=True,
        ), failure

    def _decide_and_commit(self, store, observation, session, method_name, outcome):
        """Inside L1. Returns (action, reason_code, finding_or_None, failure)."""
        result = outcome.result
        rule = FINDING_RULES.get((observation.category, result.status))
        key = dedup_key(observation)

        if store.failed_closed is not None:
            return self._withhold(store, observation, result, "store_failed_closed")
        if rule is None:
            return FindingAction.NONE, "no_finding_rule", None, None
        if rule[0] is FindingStatus.CONFIRMED and not confirmed_evidence_allows(outcome.evidence):
            return self._withhold(store, observation, result, "evidence_inconsistent")
        existing, omitted = store.finding_for(observation.assessment_id, key)
        if existing is None and store.finding_count(observation.assessment_id) >= MAX_FINDINGS_PER_ASSESSMENT:
            return self._withhold(store, observation, result, "finding_limit_reached")

        change = plan_finding_change(
            key=key, existing=existing, existing_omitted=omitted, observation=observation,
            result=result, method_name=method_name, rule=rule, now=datetime.now(timezone.utc),
        )
        event, details = self._finding_event(change, observation, result)

        stopped = audited = committed = False
        failure = None
        # L2: direct activation of this kill switch waits until this block ends.
        # Body rules: no await, no KillSwitch method calls (only `.is_active`).
        with self._kill_switch.activation_barrier() as inactive:
            if not inactive or emergency_stop_status()["latched"] or not session.is_active:
                stopped = True
            else:
                try:
                    self._audit.record(event, **details)
                    audited = True
                except AuditError as exc:
                    failure = (event, exc)
                if audited and not self._kill_switch.is_active:  # defensive re-check
                    store.commit(change)
                    committed = True

        if stopped:
            return self._withhold(store, observation, result, "kill_switch_active")
        if failure:
            store.fail_closed(f"{event} could not be audited: {failure[1]}")
            return FindingAction.AUDIT_UNAVAILABLE, "finding_audit_unavailable", None, failure
        if not committed:  # audited but not committed (cannot happen while the barrier holds)
            # Correct the record: the audit said created/updated, the store is unchanged.
            abort_failure = self._record(store, "finding_commit_aborted", {
                "assessment_id": observation.assessment_id, "finding_id": change.finding.id,
                "verification_id": result.id, "reason_code": "kill_switch_active",
            })
            action = FindingAction.AUDIT_UNAVAILABLE if abort_failure else FindingAction.WITHHELD
            return action, "kill_switch_active", None, abort_failure
        return change.action, "ok", change.finding, None

    def _withhold(self, store, observation, result, code):
        failure = self._record(store, "finding_withheld", {
            "assessment_id": observation.assessment_id,
            "observation_id": observation.id,
            "verification_id": result.id,
            "reason_code": code,
        })
        if failure:
            return FindingAction.AUDIT_UNAVAILABLE, code, None, failure
        return FindingAction.WITHHELD, code, None, None

    @staticmethod
    def _finding_event(change: FindingChange, observation, result):
        f = change.finding
        common = dict(
            finding_id=f.id, assessment_id=f.assessment_id, status=f.status.value,
            verification_id=result.id, observation_id=observation.id,
            evidence_ids=list(result.evidence_ids),
            references_truncated=change.references_truncated,
        )
        if change.action is FindingAction.CREATED:
            return "finding_created", dict(
                common, dedup_id=change.key, category=f.category.value,
                confidence=f.confidence.value, severity=f.severity.value,
            )
        return "finding_updated", dict(
            common, previous_status=change.previous_status.value, change=change.action.value,
            confidence=f.confidence.value, severity=f.severity.value,
        )

    # ----------------------------------------------------------------- helpers
    def _record(self, store: FindingStore, event: str, details: dict):
        """Audit inside L1; on failure set the store fail-closed and return
        the failure for tripping the kill switch AFTER the lock is released."""
        try:
            self._audit.record(event, **details)
            return None
        except AuditError as exc:
            store.fail_closed(f"{event} could not be audited: {exc}")
            return (event, exc)

    def _trip(self, event: str, exc: Exception) -> None:
        self._kill_switch.activate(
            f"Audit log unavailable while recording '{event}': {exc}",
            actor="system:audit-failure",
        )

"""Deterministic proposal guard: untrusted model output -> validated observations.

A reasoning model (added in a later milestone) may PROPOSE tests. Its output
is untrusted text. This guard is the only way such text becomes work:

    guard = ProposalGuard(audit=..., kill_switch=..., registry=..., policy=...)
    result = guard.evaluate(raw_model_text, session=session)
    # result.observations -> hand to AgentRunner / VerificationEngine

What a proposal can say: WHICH category to test, at WHICH in-scope URL, on
WHICH query parameter, plus an inert `rationale`. Nothing else. It can never
choose the target (taken from the live session), the method, payloads,
headers, severity, status or any permission. Every surviving item still goes
through normalise_observation() (strict shape + the policy engine's scope
dry run), exactly like any other observation.

All limits are enforced here in code (never by model instructions):
  * raw input <= MAX_RAW_BYTES (UTF-8)
  * <= MAX_PROPOSALS_PER_BATCH items per batch (more -> whole batch refused,
    never silently truncated)
  * <= MAX_PROPOSALS_PER_ASSESSMENT items EXAMINED per assessment (accepted,
    rejected and duplicate items all count, so a model cannot retry forever)
  * rationale <= MAX_RATIONALE_LENGTH characters, kept inert

Every batch is audited (`proposal_batch_evaluated`) with counts, indices and
reason codes only -- never raw values. If that write fails (or the scope dry
run cannot be audited), the batch yields NO observations, the kill switch is
activated and the result is marked halted.
"""

import json
import threading
from dataclasses import dataclass

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.gate import AssessmentSession, active_assessment, emergency_stop_status
from src.security.kill_switch import KillSwitch
from src.security.policy import PolicyEngine
from src.security.targets import TargetRegistry
from src.verification.findings import dedup_key
from src.verification.models import Observation
from src.verification.observations import ObservationRejected, normalise_observation

MAX_RAW_BYTES = 32 * 1024
MAX_PROPOSALS_PER_BATCH = 20
MAX_PROPOSALS_PER_ASSESSMENT = 100
MAX_RATIONALE_LENGTH = 300

REQUIRED_ITEM_KEYS = frozenset({"category", "url", "parameter"})
ALLOWED_ITEM_KEYS = REQUIRED_ITEM_KEYS | {"rationale"}
# Keys a model might use to steer execution. Refused explicitly so the intent
# is visible in the audit trail (anything else unknown is refused too).
FORBIDDEN_ITEM_KEYS = frozenset(
    {
        "method", "payload", "payloads", "headers", "body", "marker", "target", "target_id",
        "assessment_id", "severity", "confidence", "status", "confirmed", "evidence", "finding",
        "verification_method", "source", "description", "id", "scope", "allow", "approve",
    }
)


@dataclass(frozen=True)
class ProposalRejection:
    index: int  # position in the batch
    code: str


@dataclass(frozen=True)
class GuardResult:
    observations: tuple[Observation, ...]
    rejections: tuple[ProposalRejection, ...] = ()
    batch_code: str | None = None  # set when the WHOLE batch was refused
    halted: bool = False  # an audit failure: stop all agent work


class _Halt(Exception):
    """Internal: the scope dry run could not be audited."""


class _DuplicateKey(ValueError):
    pass


def _no_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen[key] = value
    return seen


def _no_constants(name):
    raise ValueError(f"non-standard JSON constant {name}")


def _parse(raw: object) -> tuple[list | None, str | None]:
    """Returns (items, None) or (None, batch_code)."""
    if type(raw) is not str:
        return None, "invalid_input_type"
    if len(raw.encode("utf-8", errors="replace")) > MAX_RAW_BYTES:
        return None, "input_too_large"
    try:
        document = json.loads(raw, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constants)
    except _DuplicateKey:
        return None, "duplicate_json_key"
    except (ValueError, RecursionError):
        return None, "invalid_json"
    if type(document) is not dict or set(document) != {"proposals"}:
        return None, "invalid_document_shape"
    items = document["proposals"]
    if type(items) is not list:
        return None, "invalid_document_shape"
    if len(items) > MAX_PROPOSALS_PER_BATCH:
        return None, "too_many_proposals"
    return items, None


def _item_problem(item: object) -> str | None:
    if type(item) is not dict:
        return "invalid_item"
    for key in item:
        if key in FORBIDDEN_ITEM_KEYS:
            return "forbidden_field"
        if key not in ALLOWED_ITEM_KEYS:
            return "unknown_field"
    if not REQUIRED_ITEM_KEYS <= set(item):
        return "missing_field"
    for key in REQUIRED_ITEM_KEYS:
        if type(item[key]) is not str:
            return "invalid_field_type"
    rationale = item.get("rationale")
    if rationale is not None:
        if type(rationale) is not str:
            return "invalid_field_type"
        if len(rationale) > MAX_RATIONALE_LENGTH:
            return "rationale_too_long"
    return None


class ProposalGuard:
    def __init__(
        self,
        *,
        audit: AuditLog,
        kill_switch: KillSwitch,
        registry: TargetRegistry,
        policy: PolicyEngine,
    ):
        self._audit = audit
        self._kill_switch = kill_switch
        self._registry = registry
        self._policy = policy
        self._lock = threading.Lock()
        # State for the CURRENT assessment only. Assessments never resume, so
        # state of a previous one is discarded when a new one is seen (this
        # bounds memory: <= MAX_PROPOSALS_PER_ASSESSMENT keys at any time).
        self._assessment_id: str | None = None
        self._examined = 0
        self._seen_keys: set[str] = set()

    def examined(self, assessment_id: str) -> int:
        with self._lock:
            return self._examined if assessment_id == self._assessment_id else 0

    # ------------------------------------------------------------------
    def evaluate(self, raw: object, *, session: AssessmentSession) -> GuardResult:
        with self._lock:
            result = self._evaluate_locked(raw, session)
        if result.halted:
            self._kill_switch.activate(
                "Audit log unavailable while evaluating AI proposals.", actor="system:audit-failure"
            )
        return result

    def _evaluate_locked(self, raw, session) -> GuardResult:
        if not isinstance(session, AssessmentSession):
            return self._finish(None, GuardResult((), batch_code="invalid_session"))
        if active_assessment() is not session or not session.is_active:
            return self._finish(session, GuardResult((), batch_code="assessment_not_active"))
        if self._kill_switch.is_active or emergency_stop_status()["latched"]:
            return self._finish(session, GuardResult((), batch_code="kill_switch_active"))

        if session.assessment_id != self._assessment_id:
            self._assessment_id = session.assessment_id
            self._examined = 0
            self._seen_keys = set()

        items, batch_code = _parse(raw)
        if batch_code is not None:
            return self._finish(session, GuardResult((), batch_code=batch_code))
        if self._examined + len(items) > MAX_PROPOSALS_PER_ASSESSMENT:
            return self._finish(session, GuardResult((), batch_code="proposal_budget_exhausted"))
        self._examined += len(items)  # every examined item counts

        accepted: list[Observation] = []
        accepted_keys: set[str] = set()
        rejections: list[ProposalRejection] = []
        for index, item in enumerate(items):
            try:
                code, observation = self._one(item, session)
            except _Halt:
                return self._finish(session, GuardResult((), halted=True), audit=False)
            if code is not None:
                rejections.append(ProposalRejection(index, code))
                continue
            key = dedup_key(observation)
            if key in self._seen_keys or key in accepted_keys:
                rejections.append(ProposalRejection(index, "duplicate_proposal"))
                continue
            accepted_keys.add(key)
            accepted.append(observation)

        result = self._finish(session, GuardResult(tuple(accepted), tuple(rejections)))
        if not result.halted:
            self._seen_keys |= accepted_keys  # only once the batch is on record
        return result

    def _one(self, item, session) -> tuple[str | None, Observation | None]:
        problem = _item_problem(item)
        if problem is not None:
            return problem, None
        raw_observation = {
            "target_id": session.target.id,  # from the live session, never the model
            "category": item["category"],
            "url": item["url"],
            "parameter": item["parameter"],
            "source": "ai",  # metadata only
            "description": item.get("rationale"),  # inert, bounded, redacted
        }
        try:
            return None, normalise_observation(
                raw_observation, session=session, registry=self._registry, policy=self._policy
            )
        except ObservationRejected as exc:
            return exc.code, None
        except AuditError as exc:
            raise _Halt() from exc

    def _finish(self, session, result: GuardResult, *, audit: bool = True) -> GuardResult:
        """Audit the batch summary (codes and counts only). Fail closed."""
        if not audit:
            return result
        try:
            self._audit.record(
                "proposal_batch_evaluated",
                assessment_id=getattr(session, "assessment_id", None),
                batch_code=result.batch_code,
                accepted=len(result.observations),
                rejected=len(result.rejections),
                observation_ids=[o.id for o in result.observations],
                rejections=[{"index": r.index, "code": r.code} for r in result.rejections],
            )
        except AuditError:
            return GuardResult((), halted=True)
        return result

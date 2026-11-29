"""In-memory findings store and the pure rules around it.

Everything here is deterministic and makes no network requests and no
audit writes: the engine (engine.py) decides WHEN to call these, audits
first, and commits through `FindingStore.locked()`.

Hard guarantees (enforced in code, independent of any memory estimate):
  * object-count limits per assessment (results, evidence, findings) and on
    the number of retained assessments;
  * field-length limits on every stored string (records over a limit are
    REJECTED, never truncated);
  * bounded reference tuples per finding (MAX_REFERENCES_PER_LIST), with
    unique omitted ids counted rather than lost.
When a limit is reached, new work is REFUSED (reported and audited by the
engine); nothing already stored is evicted or silently dropped.
"""

import hashlib
import re
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Iterator
from urllib.parse import urlsplit

from src.verification.evidence import display_url
from src.verification.models import (
    CATEGORY_TEXT,
    AffectedInput,
    Category,
    Confidence,
    Evidence,
    Finding,
    FindingAction,
    FindingStatus,
    Observation,
    ParameterLocation,
    Severity,
    Source,
    VerificationOutcome,
    VerificationResult,
    VerificationStatus,
)

# ---- object-count limits ----------------------------------------------------
MAX_RETAINED_ASSESSMENTS = 10
MAX_FINDINGS_PER_ASSESSMENT = 200
MAX_RESULTS_PER_ASSESSMENT = 500
# Strict, code-enforced cap on evidence records per verification result.
# reflected_input sends 2 requests; sql_error sends up to 4 (baseline, probe,
# control, repeat). 4 is the bounded maximum for any current method -- NOT a
# general relaxation; the engine rejects any result exceeding it.
MAX_EVIDENCE_PER_RESULT = 4
MAX_EVIDENCE_PER_ASSESSMENT = MAX_RESULTS_PER_ASSESSMENT * MAX_EVIDENCE_PER_RESULT  # 500 * 4 = 2000
MAX_REFERENCES_PER_LIST = 20

REFERENCE_LISTS = ("verification_result_ids", "evidence_ids", "observation_ids")

# ---- field-length limits (characters) ---------------------------------------
MAX_ID_LENGTH = 32
MAX_DISPLAY_URL_LENGTH = 2048  # ASCII only
MAX_EXCERPT_LENGTH = 1024
MAX_CONTENT_TYPE_LENGTH = 100
MAX_MARKER_LENGTH = 64
MAX_PARAMETER_LENGTH = 64
MAX_HTTP_OUTCOME_LENGTH = 32
MAX_HTTP_CODE_LENGTH = 64
MAX_IP_LENGTH = 45
MAX_METHOD_LENGTH = 8
MAX_REASON_LENGTH = 512
MAX_REASON_CODE_LENGTH = 64
MAX_OBSERVATION_URL_LENGTH = 2048  # ASCII (canonical URLs are percent-encoded)
MAX_CLAIM_LENGTH = 32  # same bounds as observations.py
MAX_DESCRIPTION_LENGTH = 500
MAX_BODY_LENGTH = 2**31 - 1  # numeric fields are range-checked too
_PARAMETER_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")  # same rule as observations.py

_DEFAULT_PORTS = {"http": 80, "https": 443}


# --------------------------------------------------------------------------
# observation boundary check (callers may build Observation directly)
# --------------------------------------------------------------------------
def observation_problem(observation: object) -> str | None:
    """Strict type/size check of an Observation at the engine boundary.
    Independent of normalise_observation(): a hand-built Observation with
    oversized or wrongly typed fields is refused here."""
    if type(observation) is not Observation:
        return "invalid_observation"
    o = observation
    if not (
        _fits(o.id, MAX_ID_LENGTH, ascii_only=True) and o.id
        and _fits(o.assessment_id, MAX_ID_LENGTH, ascii_only=True) and o.assessment_id
        and _fits(o.target_id, MAX_ID_LENGTH, ascii_only=True) and o.target_id
        and type(o.category) is Category
        and _fits(o.url, MAX_OBSERVATION_URL_LENGTH, ascii_only=True)
        and _fits(o.method, MAX_METHOD_LENGTH, ascii_only=True)
        and type(o.parameter) is str and _PARAMETER_NAME.fullmatch(o.parameter) is not None
        and type(o.parameter_location) is ParameterLocation
        and type(o.source) is Source
        and isinstance(o.received_at, datetime)
        and _fits(o.claimed_severity, MAX_CLAIM_LENGTH, optional=True)
        and _fits(o.claimed_confidence, MAX_CLAIM_LENGTH, optional=True)
        and _fits(o.description, MAX_DESCRIPTION_LENGTH, optional=True)
    ):
        return "invalid_observation"
    return None


def _int_in(value, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high  # bool is excluded on purpose


def _flag(value) -> bool:
    return type(value) is bool


# --------------------------------------------------------------------------
# dedup key
# --------------------------------------------------------------------------
def dedup_key(observation: Observation) -> str:
    """SHA-256 over LENGTH-PREFIXED fields (unambiguous: ("ab","c") and
    ("a","bc") differ). Unrelated query values are ignored on purpose."""
    parts = urlsplit(observation.url)
    scheme = parts.scheme.lower()
    port = parts.port or _DEFAULT_PORTS.get(scheme, 0)
    fields = (
        observation.assessment_id,
        observation.target_id,
        observation.category.value,
        observation.method,
        scheme,
        (parts.hostname or "").lower(),
        str(port),
        parts.path or "/",
        observation.parameter,
        observation.parameter_location.value,
    )
    digest = hashlib.sha256()
    for value in fields:
        encoded = value.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# result/evidence correspondence (any status) -- separate from the veto
# --------------------------------------------------------------------------
def _fits(value, limit: int, *, optional: bool = False, ascii_only: bool = False) -> bool:
    if value is None:
        return optional
    if type(value) is not str or len(value) > limit:
        return False
    return value.isascii() if ascii_only else True


def correspondence_problem(
    observation: Observation, method_name: str, outcome: object
) -> str | None:
    """None if the outcome provably belongs to this observation/method and
    every stored field is within its hard limit; otherwise a reason code.
    Decides nothing about findings."""
    if type(outcome) is not VerificationOutcome:
        return "outcome_inconsistent"
    result, evidence = outcome.result, outcome.evidence
    if type(result) is not VerificationResult or type(evidence) is not tuple:
        return "outcome_inconsistent"
    if not all(type(e) is Evidence for e in evidence):
        return "outcome_inconsistent"
    # strict types/ranges of non-string fields (before any comparison uses them)
    if not (
        isinstance(result.status, VerificationStatus)
        and _int_in(result.attempts, 0, MAX_EVIDENCE_PER_RESULT)
        and type(result.evidence_ids) is tuple
        and all(type(i) is str for i in result.evidence_ids)
        and isinstance(result.started_at, datetime)
        and isinstance(result.completed_at, datetime)
    ):
        return "field_type_invalid"
    for record in evidence:
        if not (
            _int_in(record.attempt, 1, MAX_EVIDENCE_PER_RESULT)
            and (record.status_code is None or _int_in(record.status_code, 100, 599))
            and _int_in(record.body_length, 0, MAX_BODY_LENGTH)
            and _flag(record.html_response)
            and _flag(record.reflected)
            and _flag(record.reflected_unencoded)
            and isinstance(record.captured_at, datetime)
        ):
            return "field_type_invalid"
    if (
        result.observation_id != observation.id
        or result.assessment_id != observation.assessment_id
        or result.method != method_name
        or not isinstance(result.status, VerificationStatus)
        or len(evidence) > MAX_EVIDENCE_PER_RESULT
        or result.attempts != len(evidence)
        or result.evidence_ids != tuple(e.id for e in evidence)
        or len(set(result.evidence_ids)) != len(evidence)
    ):
        return "outcome_inconsistent"
    for number, record in enumerate(evidence, start=1):
        if (
            record.assessment_id != observation.assessment_id
            or record.observation_id != observation.id
            or record.attempt != number
            or record.parameter != observation.parameter
        ):
            return "outcome_inconsistent"
    # hard field limits (reject, never truncate)
    if not (
        _fits(result.id, MAX_ID_LENGTH)
        and _fits(result.reason, MAX_REASON_LENGTH)
        and _fits(result.reason_code, MAX_REASON_CODE_LENGTH)
        and _fits(display_url(observation.url), MAX_DISPLAY_URL_LENGTH, ascii_only=True)
        and _fits(observation.parameter, MAX_PARAMETER_LENGTH)
    ):
        return "field_limit_exceeded"
    for record in evidence:
        if not (
            _fits(record.id, MAX_ID_LENGTH)
            and _fits(record.request_method, MAX_METHOD_LENGTH)
            and _fits(record.request_url_display, MAX_DISPLAY_URL_LENGTH, ascii_only=True)
            and _fits(record.marker, MAX_MARKER_LENGTH)
            and _fits(record.http_outcome, MAX_HTTP_OUTCOME_LENGTH)
            and _fits(record.http_code, MAX_HTTP_CODE_LENGTH)
            and _fits(record.content_type, MAX_CONTENT_TYPE_LENGTH, optional=True)
            and _fits(record.excerpt, MAX_EXCERPT_LENGTH, optional=True)
            and _fits(record.destination_ip, MAX_IP_LENGTH, optional=True)
            and _fits(record.body_sha256, 64, optional=True)
        ):
            return "field_limit_exceeded"
    return None


# --------------------------------------------------------------------------
# confirmed-finding evidence veto -- can only BLOCK, never create/upgrade
# --------------------------------------------------------------------------
def confirmed_evidence_allows(evidence: tuple[Evidence, ...]) -> bool:
    """For a result whose authoritative status is CONFIRMED: True only if
    the evidence is exactly two completed 2xx HTML records with the full
    payload unencoded and distinct markers. Returns a yes/no, never a status."""
    if len(evidence) != 2:
        return False
    for record in evidence:
        if not (
            record.http_outcome == "completed"
            and record.status_code is not None
            and 200 <= record.status_code <= 299
            and record.html_response
            and record.reflected_unencoded
        ):
            return False
    return evidence[0].marker != evidence[1].marker


# --------------------------------------------------------------------------
# pure finding construction / merge
# --------------------------------------------------------------------------
Rule = tuple[FindingStatus, Confidence, Severity]


def _with_references(
    finding: Finding, omitted: dict[str, frozenset], additions: dict[str, tuple[str, ...]]
) -> tuple[dict, dict[str, frozenset], bool]:
    """Add ids per list: skip ids already kept or already counted as omitted;
    keep up to MAX_REFERENCES_PER_LIST; count further UNIQUE ids as omitted.
    Each list is capped independently."""
    changes, new_omitted, truncated = {}, {}, False
    for name in REFERENCE_LISTS:
        kept = list(getattr(finding, name))
        dropped = set(omitted.get(name, frozenset()))
        for value in additions.get(name, ()):
            if value in kept or value in dropped:
                continue
            if len(kept) < MAX_REFERENCES_PER_LIST:
                kept.append(value)
            else:
                dropped.add(value)
                truncated = True
        changes[name] = tuple(kept)
        new_omitted[name] = frozenset(dropped)
    changes["omitted_reference_count"] = sum(len(s) for s in new_omitted.values())
    return changes, new_omitted, truncated


def _additions(observation: Observation, result: VerificationResult) -> dict[str, tuple[str, ...]]:
    return {
        "verification_result_ids": (result.id,),
        "evidence_ids": result.evidence_ids,
        "observation_ids": (observation.id,),
    }


@dataclass(frozen=True)
class FindingChange:
    """A built-but-not-committed finding change (engine audits, then commits)."""

    key: str
    finding: Finding
    omitted: dict[str, frozenset]
    action: FindingAction
    previous_status: FindingStatus | None
    references_truncated: bool


def plan_finding_change(
    *,
    key: str,
    existing: Finding | None,
    existing_omitted: dict[str, frozenset],
    observation: Observation,
    result: VerificationResult,
    method_name: str,
    rule: Rule,
    now: datetime,
) -> FindingChange:
    """Build the new Finding value. Status/confidence/severity come ONLY
    from `rule` (FINDING_RULES[(category, result.status)]). Never downgrades."""
    status, confidence, severity = rule
    if existing is None:
        text = CATEGORY_TEXT[observation.category]
        empty = Finding(
            id=uuid.uuid4().hex[:16],
            dedup_key=key,
            assessment_id=observation.assessment_id,
            target_id=observation.target_id,
            category=observation.category,
            status=status,
            confidence=confidence,
            severity=severity,
            title=text["title"],
            description=text["description"],
            remediation=text["remediation"],
            affected_input=AffectedInput(
                url=display_url(observation.url),
                method=observation.method,
                parameter=observation.parameter,
                location=observation.parameter_location,
            ),
            verification_method=method_name,
            verification_result_ids=(),
            evidence_ids=(),
            observation_ids=(),
            first_seen=now,
            last_updated=now,
            confirming_verification_id=result.id if status is FindingStatus.CONFIRMED else None,
        )
        changes, omitted, truncated = _with_references(empty, {}, _additions(observation, result))
        return FindingChange(key, replace(empty, **changes), omitted, FindingAction.CREATED, None, truncated)

    changes, omitted, truncated = _with_references(
        existing, existing_omitted, _additions(observation, result)
    )
    changes["last_updated"] = now
    action = FindingAction.CORROBORATED
    if existing.status is FindingStatus.POTENTIAL and status is FindingStatus.CONFIRMED:
        action = FindingAction.UPGRADED
        changes.update(status=status, confidence=confidence, severity=severity)
        if existing.confirming_verification_id is None:
            changes["confirming_verification_id"] = result.id
    return FindingChange(key, replace(existing, **changes), omitted, action, existing.status, truncated)


# --------------------------------------------------------------------------
# the store
# --------------------------------------------------------------------------
@dataclass
class _AssessmentRecords:
    results: dict[str, VerificationResult] = field(default_factory=dict)
    evidence: dict[str, Evidence] = field(default_factory=dict)
    findings: dict[str, Finding] = field(default_factory=dict)
    omitted: dict[str, dict[str, frozenset]] = field(default_factory=dict)
    reserved: int = 0  # result slots reserved by in-flight verifications


class FindingStore:
    """Per-assessment, in-memory records. Mutations happen only inside
    `locked()` (one holder at a time, across threads and coroutines).

    `failed_closed` is set when a required audit write fails. It is cleared
    by NOTHING in this process (not a kill-switch reset, not a new
    assessment): recovery is a process restart.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._owner: int | None = None
        self._records: dict[str, _AssessmentRecords] = {}
        self._failed_closed: str | None = None

    # ---- read side (copies) ------------------------------------------------
    @property
    def failed_closed(self) -> str | None:
        return self._failed_closed

    @contextmanager
    def _reading(self) -> Iterator[None]:
        """Take the lock for a read, unless THIS thread already holds it via
        locked() (then reading is safe as is; re-acquiring would deadlock)."""
        if self._owner == threading.get_ident():
            yield
            return
        with self._lock:
            yield

    def findings(self, assessment_id: str) -> tuple[Finding, ...]:
        with self._reading():
            records = self._records.get(assessment_id)
            items = list(records.findings.values()) if records else []
        return tuple(sorted(items, key=lambda f: (f.first_seen, f.id)))

    def results(self, assessment_id: str) -> tuple[VerificationResult, ...]:
        with self._reading():
            records = self._records.get(assessment_id)
            return tuple(records.results.values()) if records else ()

    def evidence(self, assessment_id: str) -> tuple[Evidence, ...]:
        with self._reading():
            records = self._records.get(assessment_id)
            return tuple(records.evidence.values()) if records else ()

    def assessment_ids(self) -> tuple[str, ...]:
        with self._reading():
            return tuple(self._records)

    # ---- the transaction -------------------------------------------------
    @contextmanager
    def locked(self) -> Iterator["FindingStore"]:
        if self._owner == threading.get_ident():
            raise RuntimeError("FindingStore.locked() is not reentrant")
        with self._lock:
            self._owner = threading.get_ident()
            try:
                yield self
            finally:
                self._owner = None

    def _require_lock(self) -> None:
        if self._owner != threading.get_ident():
            raise RuntimeError("FindingStore mutation outside locked()")

    def reserve(self, assessment_id: str) -> str | None:
        """Reserve one result slot (+ its evidence slots) BEFORE any request,
        so a completed verification always has room. Returns a refusal code
        or None."""
        self._require_lock()
        if self._failed_closed is not None:
            return "store_failed_closed"
        records = self._records.get(assessment_id)
        if records is None:
            if len(self._records) >= MAX_RETAINED_ASSESSMENTS:
                return "store_full"
            records = self._records[assessment_id] = _AssessmentRecords()
        if len(records.results) + records.reserved >= MAX_RESULTS_PER_ASSESSMENT:
            return "result_limit_reached"
        # Evidence is bounded by results * MAX_EVIDENCE_PER_RESULT (correspondence check).
        records.reserved += 1
        return None

    def release(self, assessment_id: str) -> None:
        self._require_lock()
        records = self._records.get(assessment_id)
        if records is not None and records.reserved > 0:
            records.reserved -= 1

    def prune_if_empty(self, assessment_id: str) -> None:
        """Drop an assessment record that holds NO history, findings or
        reservations (e.g. its only verification was cancelled or rejected),
        so it does not occupy a retained-assessment slot. Records with any
        retained history are never removed."""
        self._require_lock()
        records = self._records.get(assessment_id)
        if records is not None and not (
            records.results or records.evidence or records.findings or records.reserved
        ):
            del self._records[assessment_id]

    def has_duplicate_ids(self, result: VerificationResult, evidence: tuple[Evidence, ...]) -> bool:
        """True if the result id or any evidence id is already stored for
        this assessment (records are never overwritten)."""
        self._require_lock()
        records = self._records.get(result.assessment_id)
        if records is None:
            return False
        return result.id in records.results or any(e.id in records.evidence for e in evidence)

    def add_history(self, result: VerificationResult, evidence: tuple[Evidence, ...]) -> None:
        """Historical records of an audited, correspondence-checked attempt.
        Capacity was reserved before dispatch; the checks below are the hard
        backstop (raise rather than exceed a limit or overwrite a record)."""
        self._require_lock()
        records = self._records[result.assessment_id]
        if len(records.results) >= MAX_RESULTS_PER_ASSESSMENT:
            raise RuntimeError("result limit exceeded despite reservation")
        if len(records.evidence) + len(evidence) > MAX_EVIDENCE_PER_ASSESSMENT:
            raise RuntimeError("evidence limit exceeded despite reservation")
        if self.has_duplicate_ids(result, evidence):
            raise RuntimeError("duplicate record id: refusing to overwrite stored history")
        records.results[result.id] = result
        for record in evidence:
            records.evidence[record.id] = record

    def finding_for(self, assessment_id: str, key: str) -> tuple[Finding | None, dict[str, frozenset]]:
        self._require_lock()
        records = self._records.get(assessment_id)
        if records is None:
            return None, {}
        return records.findings.get(key), dict(records.omitted.get(key, {}))

    def finding_count(self, assessment_id: str) -> int:
        self._require_lock()
        records = self._records.get(assessment_id)
        return len(records.findings) if records else 0

    def commit(self, change: FindingChange) -> None:
        """Only after the change's audit event was written successfully."""
        self._require_lock()
        if self._failed_closed is not None:
            raise RuntimeError("store is failed closed")
        records = self._records[change.finding.assessment_id]
        if change.key not in records.findings and len(records.findings) >= MAX_FINDINGS_PER_ASSESSMENT:
            raise RuntimeError("finding limit exceeded")
        records.findings[change.key] = change.finding
        records.omitted[change.key] = change.omitted

    def fail_closed(self, reason: str) -> None:
        """Set once; never cleared in this process."""
        self._require_lock()
        if self._failed_closed is None:
            self._failed_closed = reason[:MAX_REASON_LENGTH]

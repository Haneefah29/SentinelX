"""Data models for observations, verification, evidence and findings.

Trust boundary in one sentence: an Observation says WHERE to look and WHAT
KIND of issue is suspected; everything else (payloads, expected results,
the verification method, status, confidence and severity) is decided by
SentinelX's own deterministic code, never by the observation.

All models are frozen dataclasses: once created they cannot be modified.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


# --------------------------------------------------------------------------
# Fixed vocabularies
# --------------------------------------------------------------------------
class Category(StrEnum):
    """What was VERIFIED. Deliberately narrow: reflected_input means the
    marker came back in the response; it does NOT mean script execution
    (XSS) was demonstrated. sql_error means a database syntax error was
    triggered by a single quote (a POTENTIAL injection signal); it does NOT
    mean data access or a confirmed SQL injection was demonstrated."""

    REFLECTED_INPUT = "reflected_input"
    SQL_ERROR = "sql_error"


class ParameterLocation(StrEnum):
    QUERY = "query"  # Milestone 5 is GET/query-only


class Source(StrEnum):
    """Where an observation came from. Metadata only: grants no authority."""

    MANUAL = "manual"
    TEST = "test"
    RECON = "recon"
    AI = "ai"


class VerificationStatus(StrEnum):
    CONFIRMED = "confirmed"  # criteria met, reproduced with two markers
    INCONCLUSIVE = "inconclusive"  # partial evidence only
    NOT_REPRODUCED = "not_reproduced"  # ran cleanly; criteria not met
    VERIFICATION_FAILED = "verification_failed"  # could not run / complete


class FindingStatus(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# Deterministic mapping: (verified category, verification status) -> what a
# finding looks like. Nothing in an observation can change these values.
# Conservative: an unencoded reflection is LOW because execution is NOT
# demonstrated by this method. Statuses missing here produce NO finding.
FINDING_RULES: dict[tuple[Category, VerificationStatus], tuple[FindingStatus, Confidence, Severity]] = {
    (Category.REFLECTED_INPUT, VerificationStatus.CONFIRMED): (
        FindingStatus.CONFIRMED, Confidence.HIGH, Severity.LOW,
    ),
    (Category.REFLECTED_INPUT, VerificationStatus.INCONCLUSIVE): (
        FindingStatus.POTENTIAL, Confidence.MEDIUM, Severity.INFO,
    ),
    # A reproduced database-error signal with a clean control. POTENTIAL only:
    # severity reflects IMPACT IF the injection is real; confidence/status
    # communicate the uncertainty. There is deliberately NO (SQL_ERROR,
    # CONFIRMED) rule, so this method can never produce a confirmed finding.
    (Category.SQL_ERROR, VerificationStatus.INCONCLUSIVE): (
        FindingStatus.POTENTIAL, Confidence.MEDIUM, Severity.MEDIUM,
    ),
}

# Static, accurate text per category. Says exactly what was verified.
CATEGORY_TEXT: dict[Category, dict[str, str]] = {
    Category.REFLECTED_INPUT: {
        "title": "Unencoded input reflection",
        "description": (
            "A unique marker containing HTML special characters (\" ' < >) sent in this "
            "query parameter was returned unencoded in an HTML response, reproduced with "
            "two independent markers. This shows the input is reflected without output "
            "encoding. Script execution was NOT tested or demonstrated, so this is not "
            "by itself a confirmed cross-site scripting (XSS) vulnerability."
        ),
        "remediation": (
            "Apply context-appropriate output encoding to this value wherever it is "
            "written into HTML, and validate the parameter against an allowlist."
        ),
    },
    Category.SQL_ERROR: {
        "title": "Potential error-based SQL injection signal",
        "description": (
            "A single quote sent in this query parameter triggered a database syntax "
            "error that a valid doubled quote did not, reproduced with two independent "
            "probes while a plain baseline request stayed clean. This suggests the value "
            "may be concatenated into a SQL query without parameterisation. Data access "
            "and exploitation were NOT attempted; this is a POTENTIAL signal, not a "
            "confirmed SQL injection, and should be verified manually."
        ),
        "remediation": (
            "Use parameterised queries / prepared statements for this value instead of "
            "string concatenation, and do not expose database error messages to clients."
        ),
    },
}


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Observation:
    """A VALIDATED observation. Create only via
    src.verification.observations.normalise_observation().

    Fields below the marker line are untrusted text kept for the record:
    bounded and redacted, and never read by any verification, severity,
    confidence or status logic.
    """

    id: str
    assessment_id: str
    target_id: str
    category: Category
    url: str  # canonical, in scope, tested parameter removed
    method: str  # always "GET" in Milestone 5
    parameter: str
    parameter_location: ParameterLocation
    source: Source  # metadata only
    received_at: datetime
    # ---- untrusted, inert ----
    claimed_severity: str | None = None
    claimed_confidence: str | None = None
    description: str | None = None


@dataclass(frozen=True)
class Evidence:
    """One request/response captured by a verification method.

    Never contains the full response body (only a SHA-256 of it and a
    bounded, redacted excerpt) and never contains caller-supplied headers.
    `request_url_display` is a REDACTED DISPLAY COPY; it is never used to send
    anything (execution URLs come from the validated observation + probe).
    """

    id: str
    assessment_id: str
    observation_id: str
    attempt: int
    request_method: str
    request_url_display: str  # display copy only: credentials/query/fragment redacted
    parameter: str
    marker: str  # the catalogue payload that was sent (SentinelX-generated, inert)
    http_outcome: str
    http_code: str
    status_code: int | None
    content_type: str | None
    html_response: bool
    body_sha256: str | None  # of the FULL body as received
    body_length: int
    excerpt: str | None  # bounded + redacted, around the marker
    reflected: bool
    reflected_unencoded: bool
    destination_ip: str | None
    captured_at: datetime


@dataclass(frozen=True)
class VerificationResult:
    id: str
    observation_id: str
    assessment_id: str
    method: str  # name of the catalogue method that ran
    status: VerificationStatus
    reason_code: str
    reason: str
    attempts: int
    evidence_ids: tuple[str, ...]
    started_at: datetime
    completed_at: datetime


@dataclass(frozen=True)
class VerificationOutcome:
    """What a verification method returns: its result and the evidence it
    captured (in memory only; associated by observation and assessment id)."""

    result: VerificationResult
    evidence: tuple[Evidence, ...]


@dataclass(frozen=True)
class AffectedInput:
    url: str  # redacted for display; tested parameter not included
    method: str
    parameter: str
    location: ParameterLocation


@dataclass(frozen=True)
class Finding:
    """A finding, scoped to ONE assessment. Status/confidence/severity come
    only from FINDING_RULES applied to an authoritative VerificationResult.

    Each reference tuple keeps at most MAX_REFERENCES_PER_LIST ids (first
    come, first kept); further unique ids are counted in
    `omitted_reference_count`, never silently lost. `confirming_verification_id`
    is the result that first made this finding confirmed (kept even when the
    reference tuples are full; never cleared).
    """

    id: str
    dedup_key: str
    assessment_id: str
    target_id: str
    category: Category
    status: FindingStatus
    confidence: Confidence
    severity: Severity
    title: str
    description: str
    remediation: str
    affected_input: AffectedInput
    verification_method: str
    verification_result_ids: tuple[str, ...]
    evidence_ids: tuple[str, ...]
    observation_ids: tuple[str, ...]
    first_seen: datetime
    last_updated: datetime
    omitted_reference_count: int = 0
    confirming_verification_id: str | None = None


class FindingAction(StrEnum):
    """What the engine did with a verification outcome (finding side)."""

    CREATED = "created"
    UPGRADED = "upgraded"  # potential -> confirmed
    CORROBORATED = "corroborated"  # same or lower status: references added only
    NONE = "none"  # the status has no finding rule (not_reproduced, failed)
    WITHHELD = "withheld"  # a rule applied, but a guard blocked it (see reason_code)
    REFUSED = "refused"  # verification was not run at all (pre-check failed)
    AUDIT_UNAVAILABLE = "audit_unavailable"  # a required audit write failed


@dataclass(frozen=True)
class EngineOutcome:
    """What VerificationEngine.verify() returns.

    `result`/`evidence` are None/() when verification was refused or the
    method's own audit failed. `stored` says whether result + evidence were
    kept as historical records (independent of whether a finding changed).
    """

    finding_action: FindingAction
    reason_code: str
    result: VerificationResult | None = None
    evidence: tuple[Evidence, ...] = ()
    finding: Finding | None = None
    stored: bool = False

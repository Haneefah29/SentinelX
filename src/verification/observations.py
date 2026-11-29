"""Strict validation and normalisation of UNTRUSTED observations.

An observation may come from a person, a test, reconnaissance or an AI
model. In every case it is untrusted input. This module turns a raw dict
into a validated `Observation`, or raises `ObservationRejected`. It makes
NO network requests: the only shared component it touches is the policy
engine's audited dry run (`check_scope`), which sends nothing.

Order of checks (first failure wins):
  1. shape: a dict; string keys; no forbidden/unknown keys; only string
     (or, for optional fields, None) values; bounded sizes
  2. assessment: the live, active assessment session; its target is the
     registry's own registered object (identity, not an id lookup)
  3. target_id must equal that target's id (a caller id is only compared,
     never used to find a target)
  4. category, method (GET only), location (query only), parameter, source
  5. URL: policy dry run (scope), then canonical form with the tested
     parameter removed; duplicate instances of it are refused

The observation can never supply a payload, an expected result, a
verification method, a status, confidence or severity: those keys are
refused outright, and the untrusted text fields are kept inert.
"""

import re
import uuid
from datetime import datetime, timezone
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from src.monitoring.audit import AuditError
from src.orchestrator.gate import AssessmentSession, active_assessment
from src.security.endpoint_policy import is_allowlisted, is_sensitive
from src.security.policy import PolicyEngine
from src.security.targets import TargetRegistry
from src.security.text_redaction import redact_every_segment, redact_free_text
from src.security.url_validation import UrlValidationError, parse_url
from src.verification.models import Category, Observation, ParameterLocation, Source

MAX_KEYS = 12
MAX_STRING_LENGTH = 2048
CLAIM_MAX_LENGTH = 32
DESCRIPTION_MAX_LENGTH = 500

REQUIRED_KEYS = frozenset({"target_id", "category", "url", "parameter"})
OPTIONAL_KEYS = frozenset(
    {"method", "parameter_location", "source", "claimed_severity", "claimed_confidence", "description"}
)
ALLOWED_KEYS = REQUIRED_KEYS | OPTIONAL_KEYS

# Keys an observation might use to steer verification. Refused explicitly
# (clearer than "unknown") so that intent is visible in the rejection.
FORBIDDEN_KEYS = frozenset(
    {
        "payload", "payloads", "marker", "expected", "expected_result", "expected_response",
        "verification_method", "verifier", "method_override", "headers", "body", "content",
        "id", "assessment_id", "status", "confirmed", "confidence", "severity", "evidence",
        "finding",
    }
)

# Query parameter names: letters, digits and _ . - [ ]  (e.g. "q", "user.id", "tags[]")
_PARAMETER_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")


class ObservationRejected(ValueError):
    """The observation is invalid or not allowed. Nothing was sent anywhere."""

    def __init__(self, code: str, field: str | None, message: str):
        super().__init__(message)
        self.code = code
        self.field = field
        self.message = message


def _reject(code: str, field: str | None, message: str) -> None:
    raise ObservationRejected(code, field, message)


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------
def normalise_observation(
    raw: object,
    *,
    session: AssessmentSession,
    registry: TargetRegistry,
    policy: PolicyEngine,
) -> Observation:
    """Validate `raw` for the given live assessment and return an Observation.

    Raises ObservationRejected (nothing changed, nothing sent) or AuditError
    (the policy dry run could not be audited: the kill switch has been
    activated by the policy engine, and verification must not continue).
    """
    _check_shape(raw)
    target = _assessment_target(session, registry)

    if raw["target_id"] != target.id:
        _reject("target_mismatch", "target_id", "Observation is for a different target than this assessment.")

    category = _enum_value(Category, raw["category"], "unsupported_category", "category")

    method = (raw.get("method") or "GET").upper()
    if method != "GET":
        _reject("method_not_supported", "method", "Only GET verification is supported in this version.")
    if "GET" not in target.allowed_methods:
        _reject("method_not_allowed", "method", "GET is not allowed for this target.")

    location = _enum_value(
        ParameterLocation, raw.get("parameter_location") or "query", "location_not_supported",
        "parameter_location",
    )

    parameter = raw["parameter"]
    if not _PARAMETER_NAME.match(parameter):
        _reject("invalid_parameter", "parameter", "Parameter name is empty, too long or has invalid characters.")

    # Source is metadata only: validated, recorded, and never consulted again.
    source = _enum_value(Source, raw.get("source") or "manual", "invalid_source", "source")

    url = _normalise_url(raw["url"], parameter, target, policy, session.assessment_id)

    # Independent re-enforcement of the endpoint safety policy (the recon stage
    # applies the same classifier; neither layer relies on the other). Sensitive
    # or state-changing endpoints are refused for testing, whatever the category.
    if is_sensitive(urlsplit(url).path):
        _reject("sensitive_endpoint", "url",
                "This endpoint is sensitive or state-changing and is excluded from testing.")
    # Defence in depth: sql_error may only target an exact read-only allowlist
    # match (the verifier re-checks this independently). Sensitive refusal above
    # always takes precedence.
    if category is Category.SQL_ERROR and not is_allowlisted(urlsplit(url).path):
        _reject("not_allowlisted", "url",
                "This endpoint is not on the read-only allowlist for sql_error testing.")

    return Observation(
        id=uuid.uuid4().hex[:16],
        assessment_id=session.assessment_id,
        target_id=target.id,
        category=category,
        url=url,
        method="GET",
        parameter=parameter,
        parameter_location=location,
        source=source,
        received_at=datetime.now(timezone.utc),
        claimed_severity=_inert_text(raw.get("claimed_severity"), CLAIM_MAX_LENGTH),
        claimed_confidence=_inert_text(raw.get("claimed_confidence"), CLAIM_MAX_LENGTH),
        description=_inert_text(raw.get("description"), DESCRIPTION_MAX_LENGTH),
    )


# --------------------------------------------------------------------------
# steps
# --------------------------------------------------------------------------
def _check_shape(raw: object) -> None:
    if not isinstance(raw, dict):
        _reject("invalid_observation", None, "An observation must be a dict.")
    if len(raw) > MAX_KEYS:
        _reject("too_many_fields", None, f"An observation may have at most {MAX_KEYS} fields.")
    for key in raw:
        if not isinstance(key, str):
            _reject("invalid_key", None, "Observation field names must be strings.")
        if key in FORBIDDEN_KEYS:
            _reject("forbidden_field", key, f"'{key}' cannot be supplied by an observation.")
        if key not in ALLOWED_KEYS:
            _reject("unknown_field", key, f"Unknown observation field '{key}'.")
    for key in sorted(REQUIRED_KEYS):
        if key not in raw:
            _reject("missing_field", key, f"Required field '{key}' is missing.")
    for key, value in raw.items():
        optional_none = value is None and key in OPTIONAL_KEYS
        if not optional_none and type(value) is not str:  # no subclasses, no nesting
            _reject("invalid_field_type", key, f"Field '{key}' must be a string.")
        if isinstance(value, str) and len(value) > MAX_STRING_LENGTH:
            _reject("field_too_long", key, f"Field '{key}' exceeds {MAX_STRING_LENGTH} characters.")


def _assessment_target(session: object, registry: TargetRegistry):
    """The target comes from the LIVE assessment, never from the caller."""
    if not isinstance(session, AssessmentSession):
        _reject("invalid_assessment", None, "A live assessment session is required.")
    if not session.is_active or active_assessment() is not session:
        _reject("assessment_not_active", None, "The assessment is not the active assessment.")
    target = session.target
    if not registry.is_registered(target):  # identity with the registry's object
        _reject("target_not_registered", None, "The assessment's target is not registered.")
    return target


def _enum_value(enum_cls, value: str, code: str, field: str):
    try:
        return enum_cls(value)
    except ValueError:
        _reject(code, field, f"'{value}' is not a supported {field}.")


def _normalise_url(raw_url: str, parameter: str, target, policy: PolicyEngine, assessment_id: str) -> str:
    # Scope check through the policy engine's audited DRY RUN (sends nothing).
    decision = policy.check_scope(target, "GET", raw_url, context_id=assessment_id)
    if decision.code == "audit_unavailable":
        # The policy engine has already activated the kill switch; propagate
        # so the caller stops instead of continuing unaudited.
        raise AuditError(decision.reason)
    if not decision.allowed:
        _reject(decision.code, "url", decision.reason)

    # Remove the tested parameter from the canonical URL, keeping every
    # other query segment byte-for-byte. Names are compared after decoding,
    # so "%71=1" counts as "q=1". More than one instance is ambiguous.
    parts = urlsplit(decision.url)
    kept, matches = [], 0
    for segment in parts.query.split("&") if parts.query else []:
        if not segment:
            continue
        name = unquote_plus(segment.split("=", 1)[0])
        if name == parameter:
            matches += 1
        else:
            kept.append(segment)
    if matches > 1:
        _reject(
            "ambiguous_parameter", "url",
            f"The URL already contains '{parameter}' {matches} times; refusing to guess which one.",
        )
    result = urlunsplit(parts._replace(query="&".join(kept)))
    try:
        parse_url(result)  # still a valid canonical URL after the edit
    except UrlValidationError as exc:  # pragma: no cover - defensive
        _reject(exc.code, "url", exc.message)
    return result


def _inert_text(value: str | None, limit: int) -> str | None:
    """Keep untrusted text as plain, bounded, redacted data. Never parsed.

    Uses the shared, display-neutral redactor with the most conservative
    path policy (every path segment redacted). It deliberately does NOT use
    the audit log's display rules, so changing what the audit log shows can
    never change what an observation stores.
    """
    if value is None:
        return None
    text = "".join(ch if ch.isprintable() else " " for ch in value)  # no control chars
    text = redact_free_text(text, path_policy=redact_every_segment)
    return text[:limit]

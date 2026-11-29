"""Evidence capture and the evidence/findings DISPLAY policy.

Two kinds of URL exist in verification, and they never mix:
  * EXECUTION URL: built from the validated observation + a catalogue probe
    and sent through session.http. It is never stored.
  * DISPLAY COPY: `display_url()`. Credentials, every query value and the
    fragment are redacted; path segments follow `evidence_path_segment`.

`evidence_path_segment` is this module's own ALLOWLIST policy (it does NOT
use, import or depend on the audit allowlist). Only recognised static route
names and version labels are shown; every unknown, dynamic, numeric,
token-like, encoded or email-like segment is redacted, so a short ID or a
username in the path (/users/alice, /orders/42) never survives.

Evidence never contains the full response body: only its SHA-256, its
length, and a bounded, redacted excerpt around the marker. Nothing here
touches the filesystem.
"""

import hashlib
import re
import uuid
from datetime import datetime, timezone

from src.security.text_redaction import (
    REDACTED,
    redact_markup_excerpt,
    redact_url,
)
from src.tools.http.client import HttpResult
from src.verification.catalogue import ReflectionProbe
from src.verification.models import Evidence, Observation

EXCERPT_CONTEXT = 200  # characters kept on EACH side of the marker
MARKER_PLACEHOLDER = "[SENTINELX_MARKER]"
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_CHARSET = re.compile(r"charset\s*=\s*\"?([A-Za-z0-9._\-]+)", re.IGNORECASE)


# Evidence/findings route allowlist (separate from, and independent of, the
# audit log's allowlist). Exact, case-sensitive matches only.
EVIDENCE_ROUTE_SEGMENTS = frozenset(
    {
        "api", "rest", "graphql", "search", "query", "find", "results",
        "login", "logout", "register", "signup", "signin", "auth", "account", "profile",
        "user", "users", "admin", "reset", "change", "forgot", "password", "verify", "confirm",
        "products", "product", "items", "item", "basket", "cart", "order", "orders",
        "checkout", "track", "feedback", "feedbacks", "review", "reviews", "comment", "comments",
        "complaint", "complaints", "address", "payment", "wallet", "delivery",
        "Users", "Products", "Feedbacks", "Complaints",
        "assets", "static", "public", "images", "img", "css", "js", "fonts", "media",
        "docs", "help", "about", "contact", "redirect", "reflect", "echo",
        # Multi-word routes are listed as COMPLETE exact names; words are
        # never combined automatically.
        "change-password", "reset-password",  # Juice Shop /rest/user/... routes
    }
)
# Extensions shown on an otherwise-redacted static file name. Document/data
# types (pdf, sql, csv, zip, ...) are deliberately absent: their names are data.
EVIDENCE_STATIC_EXTENSIONS = frozenset(
    {"js", "css", "map", "html", "htm", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp",
     "woff", "woff2"}
)
def is_evidence_version(segment: str) -> bool:
    """ASCII "v1".."v99" only: no v0, no leading zero, no non-ASCII digits,
    no trailing newline (fullmatch, unlike `$`, does not allow one)."""
    return re.fullmatch(r"v[1-9][0-9]?", segment, re.ASCII) is not None


def evidence_path_segment(segment: str) -> str:
    """Evidence/findings path policy (display only).

    Shown: an EXACT, case-sensitive entry of EVIDENCE_ROUTE_SEGMENTS, or a
    version label "v1".."v99". Approved words are never combined: a segment
    such as "admin-user" could be a username or tenant name, so it is
    redacted unless that complete string is itself allowlisted.
    A known static extension survives on a redacted name ("[REDACTED].js").
    Everything else -- unknown words, usernames, numbers, short hex or
    secret-like strings, encoded or email-like segments -- is redacted.
    """
    if segment in EVIDENCE_ROUTE_SEGMENTS or is_evidence_version(segment):
        return segment
    name, dot, extension = segment.rpartition(".")
    if dot and name and extension in EVIDENCE_STATIC_EXTENSIONS:
        return f"{REDACTED}.{extension}"
    return REDACTED


def display_url(url: str) -> str:
    """Redacted DISPLAY copy of a URL (never used for execution)."""
    return redact_url(url, path_policy=evidence_path_segment)


def _content_type(result: HttpResult) -> str | None:
    value = (result.headers or {}).get("content-type")
    return value.strip() if isinstance(value, str) else None


def is_html(content_type: str | None) -> bool:
    return bool(content_type) and content_type.split(";", 1)[0].strip().lower() in _HTML_TYPES


def _decode(body: bytes, content_type: str | None) -> str:
    match = _CHARSET.search(content_type or "")
    try:
        return body.decode(match.group(1) if match else "utf-8", errors="replace")
    except LookupError:  # unknown charset name from the (untrusted) response
        return body.decode("utf-8", errors="replace")


def excerpt_around(text: str, probe: ReflectionProbe) -> str | None:
    """Bounded window around the FIRST reflected marker, then redacted.

    The window is cut BEFORE redaction (so at most EXCERPT_CONTEXT chars of
    target content each side are ever considered), the probe's own markers
    are replaced by a placeholder, and the rest goes through the markup
    redactor. Returns None if the probe prefix is not in the text.
    """
    index = text.find(probe.prefix)
    if index < 0:
        return None
    end_of_probe = text.find(probe.suffix, index)
    end = end_of_probe + len(probe.suffix) if end_of_probe >= 0 else index + len(probe.prefix)
    window = text[max(0, index - EXCERPT_CONTEXT): end + EXCERPT_CONTEXT]
    window = window.replace(probe.prefix, MARKER_PLACEHOLDER).replace(probe.suffix, MARKER_PLACEHOLDER)
    return redact_markup_excerpt(window, path_policy=evidence_path_segment)


def capture_evidence(
    *,
    observation: Observation,
    attempt: int,
    execution_url: str,
    probe: ReflectionProbe,
    result: HttpResult,
) -> Evidence:
    """Build one Evidence record from a request/response. In memory only."""
    body = result.content or b""
    content_type = _content_type(result)
    html = is_html(content_type)
    completed = result.completed
    reflected = completed and probe.prefix.encode() in body
    unencoded = completed and probe.payload.encode() in body
    excerpt = excerpt_around(_decode(body, content_type), probe) if reflected else None
    return Evidence(
        id=uuid.uuid4().hex[:16],
        assessment_id=observation.assessment_id,
        observation_id=observation.id,
        attempt=attempt,
        request_method="GET",
        request_url_display=display_url(execution_url),
        parameter=observation.parameter,
        marker=probe.payload,
        http_outcome=result.outcome,
        http_code=result.code,
        status_code=result.status_code,
        content_type=content_type[:100] if content_type else None,
        html_response=html,
        body_sha256=hashlib.sha256(body).hexdigest() if completed else None,
        body_length=len(body),
        excerpt=excerpt,
        reflected=reflected,
        reflected_unencoded=unencoded,
        destination_ip=result.destination_ip,
        captured_at=datetime.now(timezone.utc),
    )


def excerpt_around_match(text: str, match: "re.Match", marker: str) -> str:
    """Bounded window around a regex match (cut BEFORE redaction), with the
    probe's own marker replaced by a placeholder, then markup-redacted."""
    start, end = match.span()
    window = text[max(0, start - EXCERPT_CONTEXT): end + EXCERPT_CONTEXT]
    window = window.replace(marker, MARKER_PLACEHOLDER)
    return redact_markup_excerpt(window, path_policy=evidence_path_segment)


def capture_signal_evidence(
    *,
    observation: Observation,
    attempt: int,
    execution_url: str,
    marker: str,
    result: HttpResult,
    signature: "re.Pattern",
) -> Evidence:
    """Evidence for a NON-reflection method (e.g. sql_error): records the
    request/response and, if `signature` matches the decoded body, a bounded
    redacted excerpt around the FIRST match. Never stores the full body; the
    excerpt is capped at EXCERPT_CONTEXT chars each side so unrelated response
    content cannot be exposed. `reflected*` are always False here."""
    body = result.content or b""
    content_type = _content_type(result)
    completed = result.completed
    decoded = _decode(body, content_type) if completed else ""
    match = signature.search(decoded) if completed else None
    excerpt = excerpt_around_match(decoded, match, marker) if match else None
    return Evidence(
        id=uuid.uuid4().hex[:16],
        assessment_id=observation.assessment_id,
        observation_id=observation.id,
        attempt=attempt,
        request_method="GET",
        request_url_display=display_url(execution_url),
        parameter=observation.parameter,
        marker=marker,
        http_outcome=result.outcome,
        http_code=result.code,
        status_code=result.status_code,
        content_type=content_type[:100] if content_type else None,
        html_response=is_html(content_type),
        body_sha256=hashlib.sha256(body).hexdigest() if completed else None,
        body_length=len(body),
        excerpt=excerpt,
        reflected=False,
        reflected_unencoded=False,
        destination_ip=result.destination_ip,
        captured_at=datetime.now(timezone.utc),
    )

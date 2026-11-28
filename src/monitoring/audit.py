"""Append-only audit trail.

Each event is written as one JSON object per line ("JSON Lines") to a file,
and a copy of recent events is kept in memory for the API/dashboard.

JSON Lines is used because it is simple, human-readable, append-only and
easy to process later (one event per line; a crash can corrupt at most the
last line).

Before anything is written, values are sanitised so that secrets (passwords,
tokens, credentials embedded in URLs, IDs in paths) never reach the log.

Redaction is ALLOWLIST-based, never "redact what looks sensitive by name".
The generic machinery lives in src/security/text_redaction.py; this module
owns only the AUDIT-SPECIFIC choices:

* URL fields (keys containing url/uri/href/location/redirect) go through
  `redact_url`: the whole value is one URL. Kept: scheme, a well-formed
  host[:port], ordinary parameter NAMES and path segments on the explicit
  AUDIT_PATH_ALLOWLIST (exact match). Everything else becomes [REDACTED];
  a value that is not recognisably a URL is redacted whole.
* Free text (everything else) goes through `redact_free_text`, with the
  same audit path policy for URL/path-like words.
* Short SentinelX-generated identifiers (ids, codes, states, timestamps)
  are kept when they are plain identifiers.
"""

import json
import re
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.security import text_redaction
from src.security.text_redaction import REDACTED

MAX_STRING_LENGTH = 1000

# Words that mark a DICT KEY (field name) as sensitive: its whole value is
# redacted. Matched anywhere in the key, so "access_token", "X-Api-Key" and
# "user_password" all count. (URL values no longer depend on this list.)
_SENSITIVE_WORDS = (
    r"pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|authori[sz]ation|auth"
    r"|cookie|session|jwt|signature|credential"
)
_SENSITIVE_KEY = re.compile(_SENSITIVE_WORDS, re.IGNORECASE)

# Field names whose values ARE URLs (requested_url, url, base_url, location,
# redirect_chain items, ...). For these the WHOLE value is one URL, so even a
# malformed URL containing spaces or newlines cannot split a value away
# from its separator and escape redaction.
_URL_FIELD = re.compile(r"url|uri|href|location|redirect", re.IGNORECASE)

# Fields holding SentinelX-generated identifiers and states. Kept verbatim
# only when the value is a plain short identifier; otherwise treated as text.
_STRUCTURED_FIELD = re.compile(
    r"(^|_)(id|ids|code|actor|method|state|status|action|outcome|scheme)$|_at$|^destination_ip$",
    re.IGNORECASE,
)
_PLAIN_IDENTIFIER = re.compile(r"^[A-Za-z0-9_.:\-]{0,64}$")

# --- path segments (AUDIT DISPLAY ONLY) -------------------------------------
# Deterministic allowlist. A path segment is written to the audit log only if
#   * it EXACTLY matches a word below (case-sensitive), or
#   * every part of it, split on - _ ., exactly matches a word below
#     ("change-password", "socket.io"), or
#   * it is an API version label: "v" + 1-2 digits ("v1", "v12").
# An unknown filename keeps only a known extension ("main.js" ->
# "[REDACTED].js"). EVERYTHING else is redacted, including ordinary-looking
# words such as "banana": looking like a word proves nothing.
# This affects only what is written to the audit log; real URLs, scope
# checks, policy decisions and requests never pass through it.
AUDIT_PATH_ALLOWLIST = frozenset(
    {
        # API structure
        "api", "rest", "graphql",
        # auth and account
        "auth", "login", "logout", "register", "signup", "signin", "account", "accounts",
        "profile", "user", "users", "password", "reset", "change", "forgot", "verify",
        "confirm", "token", "session", "oauth", "callback",
        # common resources
        "admin", "search", "products", "product", "reviews", "review", "basket", "cart",
        "order", "orders", "checkout", "track", "feedback", "feedbacks", "complaint",
        "complaints", "address", "addresses", "payment", "payments", "wallet", "items",
        "item", "cards", "delivery",
        # exact capitalised forms used by common REST frameworks (e.g. /api/Users)
        "Users", "Products", "Feedbacks", "Complaints", "Cards",
        # static and infrastructure
        "assets", "static", "public", "images", "img", "css", "js", "fonts", "media",
        "uploads", "download", "downloads", "files", "ftp", "socket", "io", "health",
        "status", "docs", "redirect",
        # SentinelX's own API routes
        "safety", "kill", "switch", "audit", "targets", "scope", "check",
    }
)
AUDIT_PATH_EXTENSIONS = frozenset(
    {"js", "css", "map", "html", "htm", "json", "xml", "txt", "png", "jpg", "jpeg", "gif",
     "svg", "ico", "webp", "woff", "woff2"}
)
_VERSION_LABEL = re.compile(r"^v\d{1,2}$")
_COMPOUND_SPLIT = re.compile(r"[-_.]")


class AuditError(RuntimeError):
    """Raised when an event could not be recorded."""


def _audit_path_segment(segment: str) -> str:
    """The AUDIT path policy: one segment as it may appear in the audit log."""
    if segment in AUDIT_PATH_ALLOWLIST or _VERSION_LABEL.match(segment):
        return segment
    parts = _COMPOUND_SPLIT.split(segment)
    if len(parts) > 1 and all(part in AUDIT_PATH_ALLOWLIST for part in parts):
        return segment  # every component allowlisted ("" parts never match)
    name, dot, extension = segment.rpartition(".")
    if dot and name and extension in AUDIT_PATH_EXTENSIONS:
        return f"{REDACTED}.{extension}"  # keep a known extension, never the name
    return REDACTED


# Audit-display wrappers: the shared machinery with the audit path policy.
def redact_path(path: str) -> str:
    return text_redaction.redact_path(path, path_policy=_audit_path_segment)


def redact_url(value: str) -> str:
    return text_redaction.redact_url(value, path_policy=_audit_path_segment)


def redact_free_text(text: str) -> str:
    return text_redaction.redact_free_text(text, path_policy=_audit_path_segment)


def sanitise(value: Any, key: str | None = None) -> Any:
    """Return a copy of `value` that is safe to write to the audit log."""
    if key is not None and _SENSITIVE_KEY.search(key):
        return REDACTED
    if isinstance(value, dict):
        return {str(k): sanitise(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value) if isinstance(value, (set, frozenset)) else value
        return [sanitise(v, key) for v in items]  # e.g. a redirect_chain of URLs
    if isinstance(value, str):
        if key is not None and _URL_FIELD.search(key):
            value = redact_url(value)
        elif key is not None and _STRUCTURED_FIELD.search(key) and _PLAIN_IDENTIFIER.match(value):
            pass  # a plain SentinelX-generated identifier, code or timestamp
        else:
            value = redact_free_text(value)
        if len(value) > MAX_STRING_LENGTH:
            value = value[:MAX_STRING_LENGTH] + "...[truncated]"
        return value
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return sanitise(str(value))


class AuditLog:
    def __init__(self, path: str | Path | None, keep_recent: int = 500):
        self._path = Path(path) if path else None
        self._recent: deque[dict] = deque(maxlen=keep_recent)
        self._lock = threading.Lock()

    def record(self, event_type: str, **details: Any) -> dict:
        """Write one event. Raises AuditError if it cannot be persisted."""
        event = {
            "id": uuid.uuid4().hex,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "details": sanitise(details),
        }
        line = json.dumps(event, ensure_ascii=True)
        with self._lock:
            if self._path is not None:
                try:
                    self._path.parent.mkdir(parents=True, exist_ok=True)
                    with self._path.open("a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                except OSError as exc:
                    raise AuditError(f"Could not write audit log: {exc}") from exc
            self._recent.append(event)
        return event

    def recent(self, limit: int = 100) -> list[dict]:
        """Most recent events, newest last."""
        with self._lock:
            events = list(self._recent)
        return events[-limit:] if limit > 0 else []

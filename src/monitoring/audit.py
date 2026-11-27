"""Append-only audit trail.

Each event is written as one JSON object per line ("JSON Lines") to a file,
and a copy of recent events is kept in memory for the API/dashboard.

JSON Lines is used because it is simple, human-readable, append-only and
easy to process later (one event per line; a crash can corrupt at most the
last line).

Before anything is written, values are sanitised so that secrets (passwords,
tokens, credentials embedded in URLs) never reach the log.
"""

import json
import re
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_STRING_LENGTH = 1000

# Words that mark a field or query parameter as sensitive. Matched anywhere in
# the name, so "access_token", "X-Api-Key" and "user_password" all count.
# Over-redacting (e.g. "bypass") is an acceptable price for never leaking.
_SENSITIVE_WORDS = (
    r"pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|authori[sz]ation|auth"
    r"|cookie|session|jwt|signature|credential"
)
_SENSITIVE_KEY = re.compile(_SENSITIVE_WORDS, re.IGNORECASE)

# "scheme://anything-without-slash@" -> userinfo section of a URL
_URL_USERINFO = re.compile(r"(://)[^/\s]*@")

# A query/fragment parameter whose NAME contains a sensitive word, e.g.
# "?token=abc", "&api_key=xyz", "#access_token=...". Group 1 keeps the
# separator and name; the value (up to the next &, #, ; or whitespace) is
# replaced.
_SENSITIVE_PARAM = re.compile(
    r"([?&;#][^=&#;\s]*(?:" + _SENSITIVE_WORDS + r")[^=&#;\s]*=)[^&#;\s]*",
    re.IGNORECASE,
)


class AuditError(RuntimeError):
    """Raised when an event could not be recorded."""


def sanitise(value: Any, key: str | None = None) -> Any:
    """Return a copy of `value` that is safe to log."""
    if key is not None and _SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): sanitise(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value) if isinstance(value, (set, frozenset)) else value
        return [sanitise(v) for v in items]
    if isinstance(value, str):
        value = _URL_USERINFO.sub(r"\1[REDACTED]@", value)
        value = _SENSITIVE_PARAM.sub(r"\1[REDACTED]", value)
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

"""Deterministic endpoint safety policy (pure; no network, no I/O).

Decides whether a URL path may be security-tested at all. It is enforced
INDEPENDENTLY at two points -- reconnaissance (which candidates are offered)
and observation validation (which observations may run) -- so neither layer
relies on the other, and neither relies on the AI behaving.

Decision rule (fail-closed; a sensitive signal ALWAYS overrides the allowlist):

  1. is_sensitive(path)  -> SENSITIVE   (mutating OR sensitive read-only OR an
                                         ambiguous/encoded path that cannot be
                                         canonicalised safely) -> never test
  2. exact allowlist     -> ALLOWLISTED (eligible)
  3. otherwise           -> UNLISTED    (NOT considered safe; the exact-allowlist
                                         eligibility gate for new verifiers is
                                         applied where those verifiers run)

"Sensitive" covers more than state change: account and security routes such as
/rest/user/security-question are refused even though they are read-only, because
probing them is not appropriate. Over-refusal (e.g. "address" starts with the
verb "add") is acceptable and intended for a safety control.

Canonicalisation is conservative: each path segment is percent-decoded exactly
once and lowercased; anything that stays encoded, decodes to a separator or a
control/non-ASCII character, or fails to decode makes the whole path refused.
"""

import re
import unicodedata
from enum import Enum
from urllib.parse import unquote

# --- state-changing / mutating signals --------------------------------------
MUTATING_SEGMENTS = frozenset(
    {
        "change-password", "reset-password", "forgot-password",
        "login", "logout", "signin", "signout", "register", "signup",
        "verify", "token", "tokens", "2fa", "otp",
        "delete", "update", "create", "edit",
        "order", "orders", "checkout", "purchase", "transfer", "refund",
        "payment", "payments", "wallet", "basket", "cart", "deluxe-membership",
        "admin",
    }
)
# verb-like prefixes: a segment that IS or STARTS WITH one of these is mutating
MUTATING_VERB_PREFIXES = (
    "change", "reset", "delete", "remove", "update", "set", "add", "create",
    "cancel", "confirm", "approve", "pay", "buy", "edit", "modify", "revoke",
    "grant", "upload",
)

# --- sensitive but read-only signals (amendment: not "safe" just for being GET)
SENSITIVE_SEGMENTS = frozenset(
    {
        "security-question", "security-questions", "whoami",
        "user", "users", "authentication-details",
        "password", "credentials", "card", "cards",
        "address", "addresses", "profile", "account", "accounts",
    }
)

# --- exact, code-defined read-only allowlist (canonical lowercase paths) ------
# Eligibility for the forthcoming verifier; sensitive signals still override it.
READONLY_ALLOWLIST = frozenset(
    {
        "/rest/products/search",
    }
)

# Decoded characters that must never appear inside a single segment: their
# presence means the path was encoded to hide structure -> refuse.
_ENCODED_SEPARATORS = ("%", "/", "\\", ";")

# A '%' that is NOT the start of a well-formed %HH escape. Matched BEFORE
# unquote(), which would otherwise pass "%", "%2" or "%GG" through unchanged.
_MALFORMED_PERCENT = re.compile(r"%(?![0-9A-Fa-f]{2})")


class EndpointClass(Enum):
    SENSITIVE = "sensitive"
    ALLOWLISTED = "allowlisted"
    UNLISTED = "unlisted"


def canonical_segments(path: str) -> list[str] | None:
    """Lowercased, once-decoded path segments, or None if the path is
    ambiguous / encoded / undecodable (which the caller treats as sensitive)."""
    if not isinstance(path, str) or "\\" in path:
        return None
    path = path.split("#", 1)[0].split("?", 1)[0]  # defensive: path only
    segments: list[str] = []
    for raw_segment in path.split("/"):
        if raw_segment == "":
            continue
        if _MALFORMED_PERCENT.search(raw_segment):
            return None  # "%", "%2", "%GG": malformed escape -> fail safe (before decode)
        try:
            decoded = unquote(raw_segment, errors="strict")
        except (UnicodeDecodeError, ValueError):
            return None  # undecodable percent-escape -> fail safe
        if any(bad in decoded for bad in _ENCODED_SEPARATORS):
            return None  # still-encoded '%' (double encoding) or a hidden separator
        if not decoded.isascii():
            return None  # non-ASCII -> fail safe
        if any(unicodedata.category(ch).startswith("C") for ch in decoded):
            return None  # control / format character -> fail safe
        if decoded in (".", ".."):
            return None  # a dot-segment reaching here (e.g. %2e%2e) -> fail safe
        segments.append(decoded.lower())
    return segments


def is_sensitive(path: str) -> bool:
    """True for a mutating or sensitive endpoint, or any path that cannot be
    canonicalised safely. Overrides the allowlist."""
    segments = canonical_segments(path)
    if segments is None:
        return True
    for segment in segments:
        if segment in MUTATING_SEGMENTS or segment in SENSITIVE_SEGMENTS:
            return True
        if segment.startswith(MUTATING_VERB_PREFIXES):
            return True
    return False


def is_allowlisted(path: str) -> bool:
    """True only for an exact match against READONLY_ALLOWLIST."""
    segments = canonical_segments(path)
    if segments is None:
        return False
    return "/" + "/".join(segments) in READONLY_ALLOWLIST


def classify(path: str) -> EndpointClass:
    if is_sensitive(path):  # fail-closed: sensitive always wins
        return EndpointClass.SENSITIVE
    if is_allowlisted(path):
        return EndpointClass.ALLOWLISTED
    return EndpointClass.UNLISTED


def refuse_for_testing(path: str) -> bool:
    """Step 1 enforcement: a sensitive/mutating (or unsafe) path is refused for
    testing everywhere. (The allowlist-eligibility gate is applied per verifier
    where that verifier runs, not here.)"""
    return is_sensitive(path)

"""Shared, display-neutral redaction of text and URL components.

SCOPE: this module only produces SAFE-TO-DISPLAY COPIES of strings (for the
audit log, stored observation text, and later evidence/findings). It never
validates scope, never authorises anything, and its output is never used as
a URL for network execution: real URLs come from the policy engine.

What it redacts, allowlist-style:
  * every query, path-parameter (";x=") and fragment value, including
    percent-encoded separators (%3F, %253F, ...); parameter NAMES survive
    only if they look like ordinary names;
  * URL userinfo ("user:pw@");
  * in free text: "password: x" style phrases, "Bearer x", token-like words
    (long letters+digits, hex, JWT-shaped, long digit runs), URL/path-like
    words, Windows/backslash paths, and the rest of the text after a URL
    that carries a query or fragment.

Path SEGMENTS are not decided here. Every function that touches a path
requires an explicit `path_policy`: a function mapping one segment to its
display form. Each caller owns its policy (the audit log keeps an allowlist
of route words; untrusted observation text redacts every segment).
There is deliberately no default.
"""

import re
from collections.abc import Callable

REDACTED = "[REDACTED]"

PathPolicy = Callable[[str], str]

# "scheme://anything-without-slash@" -> userinfo. For values that ARE URLs,
# whitespace does not end it (malformed URLs are displayed too).
_URL_USERINFO = re.compile(r"(://)[^/\s]*@")
_URL_USERINFO_WHOLE_VALUE = re.compile(r"(://)[^/]*@")

# Separators that start a query (?), fragment (#), next parameter (&) or a
# path parameter (;), including percent-encoded and multiply-encoded forms.
_URL_VALUE_SEPARATOR = re.compile(r"[?#&;]|%(?:25)*(?:3f|23|26|3b)", re.IGNORECASE)

# A parameter NAME is kept only if it looks like an ordinary name.
_SAFE_PARAMETER_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]%+]{1,64}$")

_NON_WHITESPACE_RUN = re.compile(r"\S+")
_PATH_SEGMENT = re.compile(r"[^/]+")

# "scheme://authority rest"; authority stops at the first / \ or separator
_SCHEME_AUTHORITY = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*://)([^/\\?#;&%]*)(.*)$", re.DOTALL)
_SAFE_AUTHORITY = re.compile(
    r"^(?:\[REDACTED\]@)?[A-Za-z0-9.\-]+(?::\d{1,5})?$|^\[[0-9A-Fa-f:.]+\](?::\d{1,5})?$"
)

# Square brackets are NOT stripped: "[REDACTED]" must stay intact on re-runs.
_LEADING_PUNCTUATION = "'\"({<`"
_TRAILING_PUNCTUATION = "'\")}>`,.!:"
_KEYWORD_SECRET = re.compile(
    r"(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|authori[sz]ation"
    r"|cookie|session(?:id)?|jwt|credential)s?\b(\s*[:=]\s*|\s+)(?!\[REDACTED\])(\S+)"
)
_BEARER = re.compile(r"(?i)\bbearer\s+(?!\[REDACTED\])\S+")
_TOKEN_LIKE = (
    re.compile(r"^(?=.*[A-Za-z])(?=.*\d)[A-Za-z0-9_\-+/=]{16,}$"),  # long letters+digits
    re.compile(r"^[A-Fa-f0-9]{16,}$"),  # long hex
    re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}$"),  # JWT-shaped
    re.compile(r"^[A-Za-z0-9+/_=\-]{32,}$"),  # long base64-ish
    re.compile(r"^\+?\d[\d\-().]{5,}\d$"),  # long digit runs: IDs, SSNs, phone numbers
)
_QUERY_OR_FRAGMENT = re.compile(r"[?#]|%(?:25)*(?:3f|23)", re.IGNORECASE)
_QUERY_LIKE = re.compile(r"[?#&;][^=\s]*=")


# --------------------------------------------------------------------------
# path policies provided here (callers may define their own)
# --------------------------------------------------------------------------
def redact_every_segment(segment: str) -> str:
    """Most conservative policy: no path segment is ever displayed."""
    return REDACTED


# --------------------------------------------------------------------------
# URL components
# --------------------------------------------------------------------------
def _redact_piece(piece: str) -> str:
    """One parameter after a separator: keep a safe name, redact the value.

    "name=value" -> "name=[REDACTED]"; anything without "=" (a bare token,
    an SPA route like "/x", or an encoded "name%3Dvalue") is redacted whole.
    """
    if piece == "":
        return ""
    name, equals, _value = piece.partition("=")
    if not equals:
        return REDACTED
    if not _SAFE_PARAMETER_NAME.match(name):
        name = REDACTED
    return f"{name}={REDACTED}"


def _redact_parameters(tail: str) -> str:
    """`tail` starts at the first separator: redact every value in it."""
    separators = list(_URL_VALUE_SEPARATOR.finditer(tail))
    parts = []
    for index, separator in enumerate(separators):
        end = separators[index + 1].start() if index + 1 < len(separators) else len(tail)
        parts.append(separator.group(0))
        parts.append(_redact_piece(tail[separator.end():end]))
    return "".join(parts)


def redact_path(path: str, *, path_policy: PathPolicy) -> str:
    """Keep the "/" structure; each segment is shown as `path_policy` decides."""
    return _PATH_SEGMENT.sub(lambda m: path_policy(m.group(0)), path)


def redact_url(value: str, *, path_policy: PathPolicy) -> str:
    """Display copy of a value that IS a URL (or should be one).

    The entire string is one URL, so whitespace inside a malformed URL
    cannot end redaction. Anything not recognisably an absolute URL, a
    "/path" or a bare "?query" is redacted whole.
    """
    value = _URL_USERINFO_WHOLE_VALUE.sub(r"\1[REDACTED]@", value)
    first = _URL_VALUE_SEPARATOR.search(value)
    head, tail = (value[: first.start()], value[first.start():]) if first else (value, "")
    tail = _redact_parameters(tail)
    if "\\" in head:
        return REDACTED  # backslash paths (e.g. Windows) can hold user names
    match = _SCHEME_AUTHORITY.match(head)
    if match:
        scheme, authority, path = match.groups()
        if not _SAFE_AUTHORITY.match(authority):
            authority = REDACTED
        return scheme + authority + redact_path(path, path_policy=path_policy) + tail
    if head == "" or head.startswith("/"):
        return redact_path(head, path_policy=path_policy) + tail
    return REDACTED  # cannot be sanitised safely: redact the whole value


# --------------------------------------------------------------------------
# free text
# --------------------------------------------------------------------------
def _is_url_or_path_like(core: str) -> bool:
    return (
        "://" in core
        or core.startswith(("/", "\\", "~"))
        or "\\" in core
        or bool(re.match(r"^[A-Za-z]:[\\/]", core))
        or bool(_QUERY_LIKE.search(core))
    )


def _is_token_like(core: str) -> bool:
    return any(pattern.match(core) for pattern in _TOKEN_LIKE)


def is_token_like(text: str) -> bool:
    """Public: does `text` look like a token/ID (long letters+digits, hex,
    JWT-shaped, long base64, long digit run)? Used by path policies."""
    return _is_token_like(text)


def redact_free_text(text: str, *, path_policy: PathPolicy) -> str:
    """Display copy of prose (reasons, error messages, descriptions, ...).

    Word by word: URL/path-like words get `redact_url`; token-like words and
    secret phrases ("password: x", "Bearer x") are redacted. After a URL
    that carries a query or fragment, the REST of the text is redacted,
    because a malformed value may continue past whitespace. Other words,
    including ordinary uses of & ; ? #, are left alone.
    """
    text = _URL_USERINFO.sub(r"\1[REDACTED]@", text)
    text = _BEARER.sub("Bearer [REDACTED]", text)
    text = _KEYWORD_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)

    out: list[str] = []
    position = 0
    for match in _NON_WHITESPACE_RUN.finditer(text):
        out.append(text[position:match.start()])
        position = match.end()
        run = match.group(0)
        stripped_left = run.lstrip(_LEADING_PUNCTUATION)
        core = stripped_left.rstrip(_TRAILING_PUNCTUATION)
        lead = run[: len(run) - len(stripped_left)]
        trail = stripped_left[len(core):]
        if core and _is_url_or_path_like(core):
            out.append(lead + redact_url(core, path_policy=path_policy) + trail)
            if _QUERY_OR_FRAGMENT.search(core) and text[position:].strip():
                out.append(" " + REDACTED)  # the value may continue past whitespace
                position = len(text)
                break
        elif core and _is_token_like(core):
            out.append(lead + REDACTED + trail)
        else:
            out.append(run)
    out.append(text[position:])
    return "".join(out)


# --------------------------------------------------------------------------
# markup excerpts (e.g. evidence around a reflection in an HTML response)
# --------------------------------------------------------------------------
# Inside markup, secrets sit in attributes and are not separated by spaces
# (value="a8f9...", href="/reset/abc123"), and values are delimited by quotes
# and tags rather than whitespace. So instead of the free-text "redact the
# rest after a URL with a query" rule (which would also erase everything
# after a link, including the evidence itself), every quote/tag/whitespace-
# delimited CHUNK is judged on its own.
_MARKUP_CHUNK = re.compile(r"[A-Za-z0-9_\-+/=.%~:@?#&;\\]+")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")


def _redact_markup_chunk(chunk: str, path_policy: PathPolicy) -> str:
    if "://" in chunk or chunk.startswith("/") or "\\" in chunk or _QUERY_LIKE.search(chunk):
        return redact_url(chunk, path_policy=path_policy)
    if _is_token_like(chunk):
        return REDACTED
    return chunk


def redact_markup_excerpt(text: str, *, path_policy: PathPolicy) -> str:
    """Display copy of a markup/HTML excerpt (e.g. evidence around a reflection).

    1. URL userinfo, "Bearer x" and "password: x" style phrases;
    2. e-mail addresses;
    3. every quote/tag/whitespace-delimited chunk that is a URL, a path, a
       backslash path, query-like or token-like is redacted on its own.
    Bracketed placeholders such as "[REDACTED]" are left intact.
    """
    text = _URL_USERINFO.sub(r"\1[REDACTED]@", text)
    text = _BEARER.sub("Bearer [REDACTED]", text)
    text = _KEYWORD_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)
    text = _EMAIL.sub(REDACTED, text)
    return _MARKUP_CHUNK.sub(lambda m: _redact_markup_chunk(m.group(0), path_policy), text)

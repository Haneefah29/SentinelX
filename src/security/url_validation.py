"""Strict URL parsing and normalisation.

Why this matters: the same server can be written many ways in a URL.
`http://127.0.0.1/`, `http://2130706433/`, `http://0x7f.0.0.1/` and
`http://localhost:3000@evil.example/` all *look* different, and some of them
point somewhere other than where they appear to. Attackers (or a misbehaving
AI, or a hostile web page) use these tricks to escape an allowlist.

Our approach is simple: turn every URL into ONE canonical form, and reject
anything ambiguous instead of trying to guess what it meant. Scope checks
then compare canonical values with plain equality.
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048

# Supported schemes and their default ports.
DEFAULT_PORTS = {"http": 80, "https": 443}

# One DNS label: letters, digits, hyphens; not starting/ending with a hyphen.
_HOSTNAME_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Hosts made only of numbers / hex numbers separated by dots, e.g.
# "2130706433", "0x7f.1", "127.1". Browsers and HTTP libraries interpret some
# of these as IP addresses in surprising ways, so we refuse them unless they
# are a normal dotted-quad IPv4 address.
_NUMERIC_LIKE_HOST = re.compile(r"^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+))*$")

# Percent-encoded '.', '/', '\', ';' and NUL in a path can smuggle "../" (or
# "..;") past naive checks. There is no legitimate need for them in our
# scope, so reject. "(25)*" also catches double/triple encoding: "%252e" is
# "%2e" after one decode, which a server that decodes twice turns into ".".
_AMBIGUOUS_PATH_ENCODING = re.compile(r"%(25)*(2e|2f|5c|3b|00)", re.IGNORECASE)

# Every "%" must start a valid escape ("%" + two hex digits). Anything else
# (e.g. "%u002e", "%zz", a lone "%") is malformed and parsed inconsistently
# by different servers.
_INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)


class UrlValidationError(ValueError):
    """Raised when a URL is rejected. `code` is a stable machine-readable reason."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class NormalisedUrl:
    """A URL reduced to canonical, comparable parts."""

    scheme: str  # "http" or "https"
    host: str  # lowercase hostname, or an IP address (IPv6 without brackets)
    port: int  # always explicit, e.g. 80 even if the URL omitted it
    path: str  # always starts with "/", dot-segments already resolved
    query: str  # kept as-is (no leading "?")

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        url = f"{self.scheme}://{host}:{self.port}{self.path}"
        return f"{url}?{self.query}" if self.query else url


def _check_raw_characters(raw: str) -> None:
    for ch in raw:
        # Control characters, spaces, DEL and anything non-ASCII are refused.
        # Non-ASCII refusal also blocks Unicode lookalike hostnames such as a
        # Cyrillic "о" in "lоcalhost". Python's URL parser silently strips
        # some of these (tabs, newlines), so we must check BEFORE parsing.
        if ord(ch) <= 0x20 or ord(ch) >= 0x7F:
            raise UrlValidationError(
                "invalid_characters", "URL contains whitespace, control or non-ASCII characters."
            )
    if "\\" in raw:
        raise UrlValidationError("invalid_characters", "URL contains a backslash.")


def normalise_host(raw_host: str) -> str:
    """Validate a bare hostname or IP address and return its canonical form.

    Used both for URLs and for hosts typed into configuration/registration.
    """
    if not isinstance(raw_host, str) or not raw_host:
        raise UrlValidationError("missing_host", "Host is empty.")
    _check_raw_characters(raw_host)
    host = raw_host.lower()

    # Allow "[::1]" style input.
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]

    # "localhost." (trailing dot) means the same as "localhost" in DNS.
    if host.endswith("."):
        host = host[:-1]
    if not host or "%" in host:
        raise UrlValidationError("invalid_hostname", "Host is empty or contains '%'.")

    # IPv6 literal?
    if ":" in host:
        try:
            ip6 = ipaddress.IPv6Address(host)
        except ValueError:
            raise UrlValidationError("invalid_hostname", "Invalid IPv6 address.") from None
        if ip6.ipv4_mapped is not None:
            raise UrlValidationError(
                "ambiguous_ip_format", "IPv4-mapped IPv6 addresses are not accepted."
            )
        return str(ip6)  # compressed canonical form

    # Normal dotted-quad IPv4? (Python rejects leading zeros like "0177".)
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass

    # Something number-like that is NOT a normal IPv4 address is ambiguous.
    labels = host.split(".")
    if _NUMERIC_LIKE_HOST.match(host) or labels[-1].isdigit():
        raise UrlValidationError(
            "ambiguous_ip_format",
            "Host looks like an IP address in a non-standard form.",
        )

    if len(host) > 253 or not all(_HOSTNAME_LABEL.match(label) for label in labels):
        raise UrlValidationError("invalid_hostname", "Host is not a valid hostname.")
    return host


def _remove_dot_segments(path: str) -> str:
    """Resolve "." and ".." in a path, e.g. "/a/b/../c" -> "/a/c"."""
    output: list[str] = []
    for segment in path.split("/")[1:]:  # path always starts with "/"
        if segment == "..":
            if output:
                output.pop()
        elif segment != ".":
            output.append(segment)
    result = "/" + "/".join(output)
    if path.endswith(("/.", "/..")) and not result.endswith("/"):
        result += "/"
    return result


def _check_path_is_unambiguous(raw_path: str) -> None:
    """Reject paths that servers might interpret differently from us."""
    if _INVALID_PERCENT_ESCAPE.search(raw_path):
        raise UrlValidationError(
            "ambiguous_path_encoding", "Path contains an invalid percent-escape."
        )
    if _AMBIGUOUS_PATH_ENCODING.search(raw_path):
        raise UrlValidationError(
            "ambiguous_path_encoding",
            "Path contains encoded (or double-encoded) '.', '/', '\\', ';' or NUL.",
        )
    # Dot-semicolon segments: "..;", "..;foo", ".;". Some servers (e.g. Java
    # servlet containers) drop everything after ';' in a segment and then
    # treat "..;" as "..", which would climb out of the approved path prefix.
    for segment in raw_path.split("/"):
        if ";" in segment and segment.split(";", 1)[0] in (".", ".."):
            raise UrlValidationError(
                "ambiguous_path_encoding", "Path contains a dot-semicolon segment such as '..;'."
            )


def parse_url(raw: object) -> NormalisedUrl:
    """Parse and canonicalise an absolute http(s) URL, or raise UrlValidationError."""
    if not isinstance(raw, str):
        raise UrlValidationError("not_a_string", "URL must be a string.")
    if not raw:
        raise UrlValidationError("empty", "URL is empty.")
    if len(raw) > MAX_URL_LENGTH:
        raise UrlValidationError("too_long", f"URL exceeds {MAX_URL_LENGTH} characters.")
    _check_raw_characters(raw)

    try:
        parts = urlsplit(raw)
    except ValueError:
        raise UrlValidationError("malformed", "URL could not be parsed.") from None

    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise UrlValidationError(
            "unsupported_scheme", "Only absolute http:// and https:// URLs are allowed."
        )

    # Anything before an "@" is "userinfo" (user:password). It is never
    # needed, and it is the classic trick: http://localhost@evil.example/
    # actually goes to evil.example.
    if "@" in parts.netloc:
        raise UrlValidationError("credentials_in_url", "URLs must not contain credentials ('@').")

    if not parts.hostname:
        raise UrlValidationError("missing_host", "URL has no host.")

    try:
        port = parts.port
    except ValueError:
        raise UrlValidationError("invalid_port", "URL port is not a valid number.") from None
    if port is None:
        port = DEFAULT_PORTS[scheme]
    if not 1 <= port <= 65535:
        raise UrlValidationError("invalid_port", "URL port is out of range.")

    host = normalise_host(parts.hostname)

    raw_path = parts.path or "/"
    _check_path_is_unambiguous(raw_path)
    path = _remove_dot_segments(raw_path)

    # The fragment (#...) is never sent to the server, so it is dropped.
    return NormalisedUrl(scheme=scheme, host=host, port=port, path=path, query=parts.query)


def normalise_path_prefix(prefix: str) -> str:
    """Canonical form of a scope path prefix: "/" or "/a/b" (no trailing slash)."""
    prefix = _remove_dot_segments(prefix if prefix.startswith("/") else "/" + prefix)
    return prefix.rstrip("/") or "/"


def path_within_prefix(path: str, prefix: str) -> bool:
    """True if `path` is `prefix` itself or underneath it.

    Compares whole segments, so prefix "/rest" matches "/rest" and
    "/rest/products" but NOT "/restricted".
    """
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix + "/")

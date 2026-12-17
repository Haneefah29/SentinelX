"""Minimal reconnaissance: find query-parameter inputs on the target.

    result = await run_recon(session)
    result.candidates  # -> Candidate(id="c1", url=..., path=..., parameters=("q",), source="link")

What it does (all requests are GET through `session.http.request`, so each
one is authorised by the policy engine, DNS-pinned, budgeted and audited):

  1. fetch the target's base URL (depth 0);
  2. parse it with the standard-library HTML parser: <a href>, GET <form>
     fields, same-origin <script src>;
  3. fetch up to MAX_PAGES - 1 same-origin pages linked from it (depth 1,
     never deeper) and parse those the same way;
  4. fetch up to MAX_SCRIPTS same-origin scripts and extract a limited set of
     string literals that look like `/rest/...` or `/api/...` paths with a
     query string (single-page apps keep their API paths in scripts).

A candidate is a same-origin, in-path-prefix URL with at least one valid
query-parameter name. At most MAX_CANDIDATES are kept (first found, first
kept); everything dropped is counted in `skipped`, never silently lost.

Target content is DATA: nothing parsed here is ever treated as an
instruction. Page bodies are not stored or returned; only URLs, paths,
parameter names and the source kind leave this module. Recon stops early
(keeping what it found) on a kill switch, an inactive assessment, an audit
failure, an exhausted budget, or when the remaining request budget falls to
the reserve kept for verification.
"""

import re
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from src.orchestrator.gate import AssessmentSession
from src.security.endpoint_policy import is_allowlisted, is_sensitive

MAX_PAGES = 10  # including the base page
MAX_DEPTH = 1
MAX_SCRIPTS = 3
MAX_CANDIDATES = 30
MAX_URL_LENGTH = 2048
MAX_PARAMETERS_PER_CANDIDATE = 10
MAX_SCRIPT_LITERALS = 200  # matches examined per script
BUDGET_RESERVE = 10  # requests always left for verification

SOURCES = ("link", "form", "script")
_HTML_TYPES = ("text/html", "application/xhtml+xml")
_PARAMETER_NAME = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")  # same rule as observations.py
# A quoted (or template-literal-interpolated) "/rest/..." or "/api/..." path
# WITH a query string. The leading slash is optional: single-page-app bundles
# often reference API paths relatively ("rest/products/search?q="), which are
# root-relative in practice.
#
# Boundaries also accept ECMAScript template-literal interpolation, because SPA
# bundles build these URLs as `${host}/rest/products/search?q=${term}`:
#   * the OPENING boundary may be a quote/backtick OR a "}" that closes a
#     "${...}" interpolation immediately before the path;
#   * the CLOSING boundary may be a quote/backtick OR a "$" that opens the next
#     "${...}" interpolation immediately after the literal query text.
# Only the LITERAL text between "?" and that boundary is captured, so an
# interpolated value (the "${term}") is never part of the parameter list; a
# trailing "q=" (empty literal value, 2 characters) is matched by the {1,150}
# quantifier as-is. The "rest|api" prefix and the path/query character classes
# are unchanged, so nothing beyond this interpolation form is newly matched;
# every extracted path is still scope-resolved and re-classified downstream.
_SCRIPT_PATH = re.compile(
    r"""["'`}](/?(?:rest|api)/[A-Za-z0-9_\-./]{1,150}\?[A-Za-z0-9_\-.=&\[\]]{1,150})["'`$]"""
)
_CHARSET = re.compile(r"charset\s*=\s*\"?([A-Za-z0-9._\-]+)", re.IGNORECASE)
# session.http results after which nothing more can be sent
_STOP_CODES = frozenset(
    {"kill_switch_active", "assessment_not_active", "audit_unavailable",
     "request_budget_exhausted", "wrong_event_loop"}
)


@dataclass(frozen=True)
class Candidate:
    id: str  # "c1", "c2", ... in discovery order
    url: str  # absolute, same-origin URL (query values as found)
    path: str
    parameters: tuple[str, ...]
    source: str  # "link" | "form" | "script"
    # True only when the CANONICAL path exactly matches the code-defined
    # read-only allowlist (endpoint_policy.is_allowlisted). Informational in
    # this milestone; the forthcoming verifier will require it. Never implies
    # "safe": a sensitive path is refused before a Candidate is ever built.
    eligible: bool = False


@dataclass(frozen=True)
class ReconResult:
    candidates: tuple[Candidate, ...]
    pages_fetched: int
    scripts_fetched: int
    skipped: dict[str, int] = field(default_factory=dict)
    stop_reason: str | None = None


class _PageParser(HTMLParser):
    """Collects hrefs, GET form actions + field names, and script srcs."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[tuple[str, list[str]]] = []
        self._form: tuple[str, list[str]] | None = None

    def handle_starttag(self, tag, attrs):
        attributes = {k.lower(): (v or "") for k, v in attrs if k}
        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"])
        elif tag == "script" and attributes.get("src"):
            self.scripts.append(attributes["src"])
        elif tag == "form":
            if attributes.get("method", "get").strip().lower() == "get":
                self._form = (attributes.get("action", ""), [])
                self.forms.append(self._form)
            else:
                self._form = None  # POST forms are out of scope (GET-only verification)
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = attributes.get("name")
            if name:
                self._form[1].append(name)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _decode(content: bytes, content_type: str) -> str:
    match = _CHARSET.search(content_type or "")
    try:
        return content.decode(match.group(1) if match else "utf-8", errors="replace")
    except LookupError:
        return content.decode("utf-8", errors="replace")


class _Recon:
    def __init__(self, session: AssessmentSession):
        self.session = session
        self.target = session.target
        self.base = self.target.base_url
        self.candidates: list[Candidate] = []
        self.seen_keys: set[tuple[str, tuple[str, ...]]] = set()
        self.skipped: Counter = Counter()
        self.pages = 0
        self.scripts = 0
        self.stop_reason: str | None = None

    # ---- scope helpers (the policy engine still decides on every request) ----
    def same_origin(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
        except ValueError:
            return False
        return (
            parts.scheme == self.target.scheme
            and (parts.hostname or "").lower() in self.target.allowed_hosts
            and port == self.target.port
            and (parts.path or "/").startswith(self.target.path_prefix or "/")
        )

    def resolve(self, page_url: str, reference: str) -> str | None:
        reference = reference.strip()
        if not reference or len(reference) > MAX_URL_LENGTH:
            self.skipped["invalid_reference"] += 1
            return None
        if reference.startswith("#"):
            self.skipped["fragment_only"] += 1  # client-side route; not sent to the server
            return None
        try:
            absolute = urljoin(page_url, reference)
            parts = urlsplit(absolute)
        except ValueError:
            self.skipped["invalid_reference"] += 1
            return None
        if parts.scheme not in ("http", "https"):
            self.skipped["non_http"] += 1
            return None
        absolute = urlunsplit(parts._replace(fragment=""))
        if not self.same_origin(absolute):
            self.skipped["off_origin"] += 1
            return None
        return absolute

    def add_candidate(self, url: str, source: str) -> None:
        if len(url) > MAX_URL_LENGTH:
            self.skipped["url_too_long"] += 1
            return
        parts = urlsplit(url)
        names = []
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if _PARAMETER_NAME.match(name) and name not in names:
                names.append(name)
        if not names:
            return  # no testable query parameter (not a candidate, not an error)
        if is_sensitive(parts.path):
            # Sensitive / state-changing endpoints are never offered for testing
            # (the model never even sees them). Counted, never silently dropped.
            self.skipped["state_changing"] += 1
            return
        names = names[:MAX_PARAMETERS_PER_CANDIDATE]
        # The candidate keeps the ORIGINAL discovered path/URL on purpose: that
        # is the exact request target seen on the page, and re-encoding or
        # case-folding it could change what would be requested. Safety is NOT
        # tied to this raw value -- is_sensitive() above (and, later,
        # normalise_observation) classify the CANONICAL form, so an encoded or
        # case-varied sensitive path (e.g. "/%61dmin") is still refused and can
        # never reach this point. The dedup key therefore also uses the raw
        # path: at most it keeps two encoding variants as separate candidates,
        # which is harmless (both are re-validated before any test runs).
        key = (parts.path or "/", tuple(sorted(names)))
        if key in self.seen_keys:
            return
        if len(self.candidates) >= MAX_CANDIDATES:
            self.skipped["candidate_limit"] += 1
            return
        self.seen_keys.add(key)
        self.candidates.append(Candidate(
            id=f"c{len(self.candidates) + 1}", url=url, path=parts.path or "/",
            parameters=tuple(names), source=source,
            eligible=is_allowlisted(parts.path),  # exact canonical allowlist match only
        ))

    # ---- fetching ------------------------------------------------------------
    async def fetch(self, url: str):
        """GET through the assessment session; None if skipped or stopped."""
        if self.stop_reason is not None:
            return None
        if self.session.requests_remaining <= BUDGET_RESERVE:
            self.stop_reason = "budget_reserved_for_verification"
            return None
        result = await self.session.http.request("GET", url)
        if result.code in _STOP_CODES:
            self.stop_reason = result.code
            return None
        if not result.completed or not result.status_code or not 200 <= result.status_code <= 299:
            self.skipped["fetch_failed"] += 1
            return None
        return result

    def parse_page(self, page_url: str, result) -> list[str]:
        """Record candidates from one HTML page; return same-origin links."""
        content_type = (result.headers or {}).get("content-type", "")
        if content_type.split(";", 1)[0].strip().lower() not in _HTML_TYPES:
            self.skipped["not_html"] += 1
            return []
        parser = _PageParser()
        try:
            parser.feed(_decode(result.content, content_type))
            parser.close()
        except Exception:  # malformed markup: keep whatever was parsed
            self.skipped["malformed_html"] += 1
        links = []
        for href in parser.links:
            absolute = self.resolve(page_url, href)
            if absolute:
                self.add_candidate(absolute, "link")
                links.append(absolute)
        for action, names in parser.forms:
            absolute = self.resolve(page_url, action or page_url)
            if absolute and names:
                parts = urlsplit(absolute)
                query = "&".join(f"{n}=" for n in names[:MAX_PARAMETERS_PER_CANDIDATE]
                                 if _PARAMETER_NAME.match(n))
                if query:
                    self.add_candidate(urlunsplit(parts._replace(query=query)), "form")
        for src in parser.scripts:
            absolute = self.resolve(page_url, src)
            if absolute and absolute not in self.script_queue:
                self.script_queue.append(absolute)
        return links

    def parse_script(self, script_url: str, result) -> None:
        text = _decode(result.content, (result.headers or {}).get("content-type", ""))
        for count, match in enumerate(_SCRIPT_PATH.finditer(text)):
            if count >= MAX_SCRIPT_LITERALS:
                self.skipped["script_literal_limit"] += 1
                break
            literal = match.group(1)
            if not literal.startswith("/"):
                literal = "/" + literal  # a bare "rest/..." is root-relative
            absolute = self.resolve(script_url, literal)
            if absolute:
                self.add_candidate(absolute, "script")

    async def run(self) -> ReconResult:
        self.script_queue: list[str] = []
        base = await self.fetch(self.base)
        pending: list[str] = []
        if base is not None:
            self.pages += 1
            for link in self.parse_page(self.base, base):  # depth 1 only
                path_only = urlunsplit(urlsplit(link)._replace(query=""))
                if path_only != self.base and path_only not in pending:
                    pending.append(path_only)
        for page_url in pending:
            if self.pages >= MAX_PAGES:
                self.skipped["page_limit"] += 1
                continue
            page = await self.fetch(page_url)
            if page is not None:
                self.pages += 1
                self.parse_page(page_url, page)  # links found here are NOT followed
        for script_url in self.script_queue:
            if self.scripts >= MAX_SCRIPTS:
                self.skipped["script_limit"] += 1
                continue
            script = await self.fetch(script_url)
            if script is not None:
                self.scripts += 1
                self.parse_script(script_url, script)
        return ReconResult(tuple(self.candidates), self.pages, self.scripts,
                           dict(sorted(self.skipped.items())), self.stop_reason)


async def run_recon(session: AssessmentSession) -> ReconResult:
    """Minimal reconnaissance of the session's target (see module docstring)."""
    if not isinstance(session, AssessmentSession):
        raise TypeError("run_recon() needs the live AssessmentSession")
    return await _Recon(session).run()

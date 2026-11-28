"""Audit log redaction: secrets must never reach the audit file.

Rule under test (allowlist, not name matching): EVERY query, path-parameter
and fragment value in an audit record is replaced with [REDACTED], whatever
the parameter is called. Scheme, host, port, path and ordinary parameter
names are kept.

Test hygiene: assertions report only the LABELS of leaked values (see
`leaked`), never the values themselves, so failure output cannot print a
secret.
"""

import ast
import json
from pathlib import Path

import pytest

from src.monitoring.audit import REDACTED, redact_free_text, redact_url, sanitise

# label -> secret-looking value. Only labels ever appear in assertion output.
SECRETS = {
    "token": "S3cretTok",
    "apikey": "AK-12345",
    "password": "hunter2pw",
    "client_secret": "topSecretVal",
    "jwt": "jwtVALUE",
    "session": "sessVAL",
    "sig": "SigValue77",
    "k": "KValue88",
    "ssn": "123-45-6789",
    "encoded_name": "EncNameVal",
    "page_secret": "pg_LIVE_abcdef",
    "state_secret": "st_LIVE_123456",
    "fragment": "FragVal99",
    "bare": "BareTokenXYZ",
    "plain": "plainVal01",
    "user": "userVal02",
    "ok": "okVal",
    # path / free-text secrets
    "path_id": "424242",
    "path_hex": "9f86d081884c7d65",
    "path_uuid": "123e4567-e89b-12d3-a456-426614174000",
    "path_letters_digits": "ab12cd34ef56",
    "path_mixed_case": "aBcDeFgHiJ",
    "path_no_vowel": "xkcdqzrtpl",
    "path_caps": "QWERTYUIOP",
    "path_encoded": "%41%42secret",
    "win_user": "someuser",
    "after_space": "SECRETWORD",
    "jwt_like": "eyJhbGciOiJ.eyJzdWIiOiIx.SflKxwRJ",
    # ordinary-word-looking tokens (lowercase, with vowels)
    "word_fruit_a": "banana",
    "word_plain_b": "sunshine",
    "word_fruit_c": "orange",
    "word_compound": "blue-sky",
    # (single letters can't be checked by substring; see test_segment_rules)
}


def leaked(text: str) -> list[str]:
    """Labels (not values) of any secret found in `text`."""
    return sorted(label for label, value in SECRETS.items() if value in text)


def safe_id(value):
    """Test IDs never contain secret values (pytest prints IDs on failure)."""
    if isinstance(value, str) and any(secret in value for secret in SECRETS.values()):
        return "case"
    return value if isinstance(value, str) and len(value) <= 40 else None


S = SECRETS  # short alias for building URLs


# ------------------------------------------------------------ every value redacted


@pytest.mark.parametrize(
    "raw, expected",
    [
        # sensitive names (worked before, must still work)
        (f"http://h:3000/search?token={S['token']}", "http://h:3000/search?token=[REDACTED]"),
        (f"http://h/search?api_key={S['apikey']}", "http://h/search?api_key=[REDACTED]"),
        # names a name-based filter would miss
        (f"http://h/search?sig={S['sig']}", "http://h/search?sig=[REDACTED]"),
        (f"http://h/search?k={S['k']}", "http://h/search?k=[REDACTED]"),
        (f"http://h/search?ssn={S['ssn']}", "http://h/search?ssn=[REDACTED]"),
        (f"http://h/search?api%5Fkey={S['encoded_name']}", "http://h/search?api%5Fkey=[REDACTED]"),
        # ordinary-looking names holding secret-looking values
        (f"http://h/search?page={S['page_secret']}", "http://h/search?page=[REDACTED]"),
        (f"http://h/callback?state={S['state_secret']}", "http://h/callback?state=[REDACTED]"),
        # previously "harmless" values are now redacted too
        (f"http://h/search?q={S['plain']}&user={S['user']}", "http://h/search?q=[REDACTED]&user=[REDACTED]"),
        # multiple parameters, empty values, bare names
        (f"http://h/search?a={S['k']}&b=&c", "http://h/search?a=[REDACTED]&b=[REDACTED]&[REDACTED]"),
        ("http://h/search?a=&b=", "http://h/search?a=[REDACTED]&b=[REDACTED]"),
        ("http://h/search?&&x=1", "http://h/search?&&x=[REDACTED]"),
        # encoded values (encoded separators inside a value)
        (f"http://h/search?q=x%26token%3D{S['token']}", "http://h/search?q=[REDACTED]%26[REDACTED]"),
        (f"http://h/search?q=caf%C3%A9{S['k']}", "http://h/search?q=[REDACTED]"),
        # fragments
        (f"http://h/search#{S['fragment']}", "http://h/search#[REDACTED]"),
        (f"http://h/callback#access_token={S['jwt']}&state={S['state_secret']}",
         "http://h/callback#access_token=[REDACTED]&state=[REDACTED]"),
        (f"http://h/#/route/{S['fragment']}", "http://h/#[REDACTED]"),
        (f"http://h/search?q=1#{S['fragment']}", "http://h/search?q=[REDACTED]#[REDACTED]"),
        # path parameters
        (f"http://h/search;jsessionid={S['session']}?x=1", "http://h/search;jsessionid=[REDACTED]?x=[REDACTED]"),
    ],
    ids=safe_id,
)
def test_every_query_and_fragment_value_is_redacted(raw, expected):
    cleaned = sanitise(raw)
    assert leaked(cleaned) == []
    assert cleaned == expected


# ------------------------------------------------------------ bypass attempts


@pytest.mark.parametrize(
    "label, raw",
    [
        ("encoded ?", f"http://h/p%3Ftoken%3D{S['token']}"),
        ("encoded ? lowercase", f"http://h/p%3fk={S['k']}"),
        ("double-encoded ?", f"http://h/p%253Fk={S['k']}"),
        ("triple-encoded ?", f"http://h/p%25253Fk={S['k']}"),
        ("encoded #", f"http://h/p%23{S['fragment']}"),
        ("encoded &", f"http://h/p?a=1%26sig={S['sig']}"),
        ("encoded ;", f"http://h/p%3Bjsessionid={S['session']}"),
        ("& without ?", f"http://h/p&token={S['token']}"),
        ("bare value after ?", f"http://h/p?{S['bare']}"),
        ("value without = sign", f"http://h/p?{S['bare']}&x=1"),
        ("secret used as a name", f"http://h/p?{S['bare']}{'x' * 70}=1"),
        ("name with odd characters", f"http://h/p?{S['bare']}!$=1"),
        ("value containing =", f"http://h/p?q=a={S['k']}"),
        ("non-ascii", f"http://h/p?q=ü{S['k']}"),
        ("userinfo", f"http://user:{S['password']}@h/p"),
        ("relative URL", f"/next?state={S['state_secret']}"),
        ("query only", f"?sig={S['sig']}&k={S['k']}"),
        ("embedded in prose", f"failed to fetch http://h/p?ssn={S['ssn']} (timeout)"),
        ("over-long URL", f"http://h/p?q={S['k']}" + "&a=1" * 400),
    ],
    ids=safe_id,
)
def test_bypass_attempts_are_redacted(label, raw):
    assert leaked(sanitise(raw)) == [], label


@pytest.mark.parametrize(
    "label, raw",
    [
        ("space inside URL", f"http://h/p?q=a {S['k']}"),
        ("newline inside URL", f"http://h/p?q=a\n{S['k']}"),
        ("tab inside URL", f"http://h/p?q=a\t{S['sig']}&x=1"),
        ("space in userinfo", f"http://us er:{S['password']}@h/p"),
    ],
    ids=safe_id,
)
@pytest.mark.parametrize("field", ["requested_url", "url", "final_url", "location", "redirect_uri"])
def test_malformed_urls_in_url_fields_are_fully_redacted(label, raw, field):
    """URL fields are redacted as ONE value: whitespace cannot split a secret off."""
    cleaned = sanitise({field: raw})[field]
    assert leaked(cleaned) == [], label


def test_lists_of_urls_are_redacted_as_url_fields():
    chain = [f"http://h/a?k={S['k']}", f"http://h/b?q=x {S['sig']}"]
    assert leaked(json.dumps(sanitise({"redirect_chain": chain}))) == []


def test_structure_and_names_are_kept():
    """Unknown segments are redacted, but the / structure and depth survive."""
    cleaned = sanitise(f"https://example.test:8443/a/b/c?sig={S['sig']}&page=2#x")
    assert cleaned == (
        "https://example.test:8443/[REDACTED]/[REDACTED]/[REDACTED]"
        "?sig=[REDACTED]&page=[REDACTED]#[REDACTED]"
    )


def test_free_text_without_urls_is_untouched():
    for text in ("Host 'evil.example' is not in scope.", "Request exceeded the overall time limit.",
                 "Path '/admin' is outside '/rest'."):
        assert sanitise(text) == text


def test_redaction_happens_before_truncation():
    cleaned = sanitise("word " * 250 + f"http://h/p?k={S['k']}")
    assert leaked(cleaned) == [] and cleaned.endswith("...[truncated]")


@pytest.mark.parametrize("redactor", [redact_url, redact_free_text])
def test_redaction_is_idempotent(redactor):
    once = redactor(f"http://h/reset/{S['path_hex']}?sig={S['sig']}#{S['fragment']}")
    assert redactor(once) == once and REDACTED in once


def test_sensitive_dict_keys_redacted():
    cleaned = sanitise({"password": S["password"], "nested": {"api_key": S["apikey"]}, "ok": "fine"})
    assert cleaned == {"password": REDACTED, "nested": {"api_key": REDACTED}, "ok": "fine"}


# ------------------------------------------------------------ on disk


def test_secret_query_values_never_reach_audit_file(services, local_target, budget, settings):
    base = "http://localhost:3000"
    services.policy.authorise_request(local_target, "GET", f"{base}/a?token={S['token']}&page={S['page_secret']}", budget)
    services.policy.check_scope(local_target, "GET", f"{base}/a?sig={S['sig']}&k={S['k']}&ssn={S['ssn']}")
    services.policy.authorise_redirect(
        local_target, f"{base}/start?state={S['state_secret']}",
        f"/next?api%5Fkey={S['encoded_name']}#{S['fragment']}", 0, budget,
    )
    # Out-of-scope and malformed URLs are logged too; still fully redacted.
    services.policy.authorise_request(local_target, "GET", f"http://evil.example/?q={S['plain']}", budget)
    services.policy.authorise_request(local_target, "GET", f"{base}/a?q=1 {S['bare']}", budget)

    with open(settings.audit_log_path, encoding="utf-8") as fh:
        content = fh.read()
    assert len([json.loads(line) for line in content.splitlines()]) >= 6
    assert leaked(content) == []
    assert "sig=[REDACTED]" in content and "api%5Fkey=[REDACTED]" in content


# ------------------------------------------------------------ path segments


@pytest.mark.parametrize(
    "label",
    ["path_id", "path_hex", "path_uuid", "path_letters_digits", "path_mixed_case",
     "path_no_vowel", "path_caps", "path_encoded", "jwt_like"],
)
@pytest.mark.parametrize("how", ["url_field", "free_text"])
def test_token_like_path_segments_are_redacted(label, how):
    url = f"http://h:3000/reset/{S[label]}/confirm"
    cleaned = sanitise({"url": url})["url"] if how == "url_field" else sanitise(f"see {url} now")
    assert leaked(cleaned) == [], label
    assert "/reset/" in cleaned and "/confirm" in cleaned  # route structure survives


@pytest.mark.parametrize(
    "url",
    ["http://h/rest/products/search", "http://h/api/Users", "http://h/socket.io/",
     "http://h/", "/api/Feedbacks", "/api/safety/kill-switch/reset",
     "/rest/user/change-password", "/api/v1/orders", "/api/v12/items"],
)
def test_allowlisted_routes_are_kept(url):
    assert sanitise({"url": url})["url"] == url


def test_every_allowlisted_word_is_kept_exactly():
    from src.monitoring.audit import AUDIT_PATH_ALLOWLIST

    for word in sorted(AUDIT_PATH_ALLOWLIST):
        assert redact_url(f"http://h/{word}") == f"http://h/{word}", word


def test_letter_only_segments_are_not_assumed_safe():
    for label in ("path_mixed_case", "path_no_vowel", "path_caps", "word_fruit_a",
                  "word_plain_b", "word_fruit_c", "word_compound"):
        assert S[label].replace("-", "").isalpha()
        assert leaked(redact_url(f"http://h/reset/{S[label]}")) == [], label


@pytest.mark.parametrize(
    "label", ["word_fruit_a", "word_plain_b", "word_fruit_c", "word_compound"],
)
@pytest.mark.parametrize("how", ["url_field", "free_text"])
def test_ordinary_word_tokens_are_redacted(label, how):
    """Lowercase words with vowels are NOT safe just because they look like words."""
    url = f"http://h/reset/{S[label]}/confirm"
    cleaned = sanitise({"url": url})["url"] if how == "url_field" else sanitise(f"see {url}")
    assert leaked(cleaned) == [], label
    assert "/reset/[REDACTED]/confirm" in cleaned


@pytest.mark.parametrize(
    "segment, expected",
    [
        ("a", REDACTED), ("x", REDACTED),                      # single letters
        ("Login", REDACTED), ("USERS", REDACTED),              # exact match only (case)
        ("change-plum", REDACTED), ("login_xyz", REDACTED),  # mixed compounds
        ("socket-", REDACTED), ("-login", REDACTED), ("login..logout", REDACTED),
        ("change-password", "change-password"), ("track_order", "track_order"),
        ("v1", "v1"), ("v99", "v99"),                          # version labels
        ("v123", REDACTED), ("version1", REDACTED), ("V1", REDACTED), ("v1a", REDACTED),
        ("main.js", "[REDACTED].js"), ("app.min.css", "[REDACTED].css"),  # extensions
        ("favicon.ico", "[REDACTED].ico"), ("font.woff2", "[REDACTED].woff2"),
        ("report.pdf", REDACTED), ("backup.sql", REDACTED),    # unknown extensions
        (".js", REDACTED), ("js", "js"),                        # no name / allowlisted word
    ],
)
def test_segment_rules(segment, expected):
    assert redact_url(f"http://h/api/{segment}/x") == f"http://h/api/{expected}/{REDACTED}"


def test_filename_never_survives_with_its_extension():
    cleaned = redact_url(f"http://h/files/{S['word_fruit_a']}.js")
    assert leaked(cleaned) == [] and cleaned == "http://h/files/[REDACTED].js"


def _imports(tree) -> set[tuple[str, str]]:
    """(module, name) pairs imported by a module, e.g. ("src.monitoring.audit", "sanitise")."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found |= {(node.module, alias.name) for alias in node.names}
        elif isinstance(node, ast.Import):
            found |= {(alias.name, "*") for alias in node.names}
    return found


def _relative(path: Path) -> str:
    return str(path.relative_to(SRC)).replace("\\", "/")


def test_audit_specific_redaction_is_used_only_by_the_audit_log():
    """The audit allowlist/policy and audit sanitise are audit-display only."""
    audit_only = {"sanitise", "redact_url", "redact_path", "redact_free_text",
                  "AUDIT_PATH_ALLOWLIST", "AUDIT_PATH_EXTENSIONS", "_audit_path_segment"}
    users = {}
    for path in sorted(SRC.rglob("*.py")):
        if _relative(path) == "monitoring/audit.py":
            continue
        used = {name for module, name in _imports(ast.parse(path.read_text(encoding="utf-8")))
                if module == "src.monitoring.audit" and name in audit_only}
        if used:
            users[_relative(path)] = sorted(used)
    assert users == {}


def test_shared_redactors_require_an_explicit_path_policy():
    import inspect

    from src.security import text_redaction

    for func in (text_redaction.redact_path, text_redaction.redact_url,
                 text_redaction.redact_free_text):
        parameter = inspect.signature(func).parameters["path_policy"]
        assert parameter.kind is inspect.Parameter.KEYWORD_ONLY, func.__name__
        assert parameter.default is inspect.Parameter.empty, func.__name__
        with pytest.raises(TypeError):
            func("http://h/x")  # no policy given -> refused, never a silent default


def test_display_redaction_never_reaches_real_urls():
    """The shared redactor is imported ONLY by display code, never by URL
    validation, policy, targets, the gate, the HTTP client or API routes."""
    importers = set()
    for path in sorted(SRC.rglob("*.py")):
        pairs = _imports(ast.parse(path.read_text(encoding="utf-8")))
        if any(m == "src.security.text_redaction" or (m == "src.security" and n == "text_redaction")
               for m, n in pairs):
            importers.add(_relative(path))
    # Display code only: the audit log, inert observation text, and evidence
    # display copies. Never validation, policy, the gate, the client or the API.
    assert importers == {"monitoring/audit.py", "verification/observations.py",
                         "verification/evidence.py"}


@pytest.mark.parametrize(
    "value",
    ["not a url", "evil.example/path", "C:\\Users\\x\\file", "\\\\server\\share\\x", "None"],
)
def test_url_fields_that_cannot_be_parsed_are_redacted_whole(value):
    assert sanitise({"requested_url": value})["requested_url"] == REDACTED


def test_unsafe_authority_is_redacted():
    cleaned = sanitise({"url": f"http://h x{S['after_space']}/p"})["url"]
    assert leaked(cleaned) == [] and cleaned.startswith("http://[REDACTED]")


# ------------------------------------------------------------ free text


@pytest.mark.parametrize(
    "field, text",
    [
        ("reason", f"failed: http://h/p?ssn={S['ssn']} then {S['after_space']} (timeout)"),
        ("error", f"ConnectError: http://h/r?q=a {S['after_space']}"),
        ("error", f"Audit log unavailable: [Errno 13] Permission denied: 'C:\\Users\\{S['win_user']}\\traces'"),
        ("error", f"cannot open /home/{S['win_user']}x9/{S['path_hex']}/audit"),
        ("failure_reason", f"RuntimeError: bad token {S['jwt_like']}"),
        ("reason", f"operator note: password: {S['password']} and Bearer {S['jwt_like']}"),
        ("reason", f"ids {S['path_hex']} {S['path_uuid']} ssn {S['ssn']}"),
        ("latched_reason", f"stop: see http://h/reset/{S['path_letters_digits']}"),
    ],
    ids=safe_id,
)
def test_free_text_fields_do_not_leak(field, text):
    assert leaked(sanitise({field: text})[field]) == []


def test_ordinary_prose_is_left_alone():
    for text in ("R&D team stopped; checking logs? yes", "Host 'evil.example' is not in scope.",
                 "ValueError: orchestrator bug", "stop on instance B", "investigated; resuming"):
        assert sanitise({"reason": text})["reason"] == text


def test_structured_fields_keep_plain_identifiers_only():
    kept = sanitise({"assessment_id": "3f2a9c81d7e6", "code": "host_out_of_scope",
                     "latched_at": "2026-11-28T10:00:00+00:00", "state": "stopped"})
    assert kept == {"assessment_id": "3f2a9c81d7e6", "code": "host_out_of_scope",
                    "latched_at": "2026-11-28T10:00:00+00:00", "state": "stopped"}
    # A non-identifier in an id-named field is treated as text, not trusted.
    sneaky = sanitise({"target_id": f"http://h/x?k={S['k']}"})["target_id"]
    assert leaked(sneaky) == []


def test_operator_reasons_are_redacted_on_disk(services, settings):
    services.kill_switch.activate(
        f"pausing: token {S['token']} found at http://h/reset/{S['path_hex']}?k={S['k']} "
        f"by {S['after_space']}"
    )
    services.kill_switch.reset(f"resumed; password: {S['password']} rotated")
    with open(settings.audit_log_path, encoding="utf-8") as fh:
        content = fh.read()
    assert leaked(content) == []
    assert "pausing" in content and "resumed;" in content  # ordinary words survive


# ------------------------------------------------------------ call-site guard

SRC = Path(__file__).resolve().parent.parent / "src"
_AUDIT_CALLS = {"record", "_record", "_record_or_halt"}
_URLISH = ("url", "uri", "href", "location", "redirect")


def _url_values_under_non_url_keys(tree) -> list[str]:
    """Audit calls passing a URL-ish variable under a key that is NOT a URL field."""
    from src.monitoring.audit import _URL_FIELD

    problems = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
        if name not in _AUDIT_CALLS:
            continue
        for keyword in node.keywords:
            if keyword.arg is None:  # **mapping: checked by the URL-field key names inside it
                continue
            identifiers = {n.id for n in ast.walk(keyword.value) if isinstance(n, ast.Name)}
            identifiers |= {n.attr for n in ast.walk(keyword.value) if isinstance(n, ast.Attribute)}
            if any(u in ident.lower() for ident in identifiers for u in _URLISH):
                if not _URL_FIELD.search(keyword.arg):
                    problems.append(f"{keyword.arg} (line {node.lineno})")
    return problems


def test_every_audited_url_uses_a_url_field_key():
    offenders = {}
    for path in sorted(SRC.rglob("*.py")):
        found = _url_values_under_non_url_keys(ast.parse(path.read_text(encoding="utf-8")))
        if found:
            offenders[str(path.relative_to(SRC))] = found
    assert offenders == {}


def test_call_site_guard_detects_a_violation():
    bad = ast.parse("audit.record('x', note=decision.url, url=decision.url, reason=self.location)")
    assert _url_values_under_non_url_keys(bad) == ["note (line 1)", "reason (line 1)"]

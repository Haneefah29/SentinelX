"""Deterministic endpoint safety policy (pure unit tests, no I/O)."""

import pytest

from src.security import endpoint_policy as P
from src.security.endpoint_policy import (
    EndpointClass,
    canonical_segments,
    classify,
    is_allowlisted,
    is_sensitive,
    refuse_for_testing,
)

SENSITIVE = [
    # state-changing (deny set)
    "/rest/user/change-password", "/api/reset", "/basket/5", "/orders", "/checkout",
    "/api/Users", "/admin", "/payment", "/logout", "/register", "/api/token",
    # verb-prefix heuristic
    "/change-email", "/updateProfile", "/create-item", "/deleteAccount", "/set-password",
    "/add-card", "/revoke-token", "/upload",
    # sensitive but read-only (amendment 1)
    "/rest/user/security-question", "/rest/user/whoami", "/api/Users/1",
    "/authentication-details", "/profile", "/api/Cards",
]

SAFE_UNLISTED = ["/search", "/find", "/results", "/items", "/api/Challenges", "/rest/track",
                 "/catalogue", "/about", "/contact"]


@pytest.mark.parametrize("path", SENSITIVE)
def test_sensitive_paths_are_refused(path):
    assert is_sensitive(path) is True
    assert refuse_for_testing(path) is True
    assert classify(path) is EndpointClass.SENSITIVE


@pytest.mark.parametrize("path", SAFE_UNLISTED)
def test_safe_but_unlisted_paths_are_not_sensitive_and_not_allowlisted(path):
    assert is_sensitive(path) is False
    assert is_allowlisted(path) is False
    assert classify(path) is EndpointClass.UNLISTED  # unlisted != safe-to-verify


def test_case_and_trailing_slash_are_normalised():
    for path in ("/API/USERS", "/api/users/", "/rest/USER/security-question"):
        assert is_sensitive(path) is True


# ---- exact allowlist --------------------------------------------------------


def test_allowlist_requires_an_exact_canonical_match():
    assert is_allowlisted("/rest/products/search") is True
    assert classify("/rest/products/search") is EndpointClass.ALLOWLISTED
    for near in ("/rest/products", "/rest/products/searchx", "/rest/products/search/1",
                 "/products/search", "/rest/product/search"):
        assert is_allowlisted(near) is False


def test_allowlist_is_case_and_slash_insensitive_but_still_exact():
    assert is_allowlisted("/REST/Products/Search") is True
    assert is_allowlisted("/rest/products/search/") is True


def test_allowlist_decodes_percent_encoded_unreserved_characters():
    # Canonicalisation decodes UNRESERVED chars, so these ARE exact matches...
    assert is_allowlisted("/%72est/products/search") is True   # %72 -> r
    assert is_allowlisted("/rest/products/sea%72ch") is True
    assert is_allowlisted("/rest/products/%73earch") is True   # %73 -> s
    # ...but an encoded SEPARATOR or dot-segment fails safe (never eligible).
    assert is_allowlisted("/rest/products/search%2f") is False
    assert is_sensitive("/rest/products/search%2f") is True
    assert is_allowlisted("/rest/%2e%2e/products/search") is False


def test_sensitive_always_overrides_the_allowlist(monkeypatch):
    # A path that is both allowlisted AND sensitive must classify SENSITIVE.
    monkeypatch.setattr(P, "READONLY_ALLOWLIST", frozenset({"/rest/user/change-password"}))
    assert is_allowlisted("/rest/user/change-password") is True
    assert classify("/rest/user/change-password") is EndpointClass.SENSITIVE


# ---- canonicalisation / fail-safe ------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/a%2fb",           # encoded slash
        "/rest/%2e%2e/admin",  # encoded dot-segments
        "/x%252e",          # double-encoded (still has % after one decode)
        "/x%zz",            # invalid percent-escape
        "/a\\b",            # backslash
        "/x%00y",           # encoded NUL (control)
        "/café",       # non-ASCII
        "/a%e9b",           # invalid UTF-8 byte
        "/x%09y",           # encoded tab
    ],
    ids=["enc_slash", "enc_dots", "double_enc", "bad_escape", "backslash", "nul", "non_ascii",
         "bad_utf8", "tab"],
)
def test_ambiguous_or_encoded_paths_fail_safe(path):
    assert canonical_segments(path) is None
    assert is_sensitive(path) is True       # refuse
    assert is_allowlisted(path) is False
    assert classify(path) is EndpointClass.SENSITIVE


@pytest.mark.parametrize(
    "path",
    ["/%", "/%2", "/%G0", "/%GG", "/%2G", "/a%", "/x%2y", "/search%", "/%zz/admin", "/ok%2"],
    ids=["bare", "one_digit", "bad_first", "bad_both", "bad_second", "trailing", "mid", "suffix",
         "early_bad", "two_only"],
)
def test_malformed_percent_escapes_fail_safe(path):
    """Malformed escapes are rejected explicitly BEFORE unquote() (which would
    otherwise pass them through unchanged)."""
    assert canonical_segments(path) is None
    assert is_sensitive(path) is True
    assert classify(path) is EndpointClass.SENSITIVE


def test_valid_single_escape_decodes_once():
    assert canonical_segments("/%61dmin") == ["admin"]   # %61 -> 'a', one decode
    assert is_sensitive("/%61dmin") is True              # canonical 'admin' is sensitive
    assert canonical_segments("/se%61rch") == ["search"]


def test_root_and_empty_paths_are_unlisted_not_sensitive():
    for path in ("/", "", "///"):
        assert canonical_segments(path) == []
        assert is_sensitive(path) is False
        assert classify(path) is EndpointClass.UNLISTED


def test_non_string_input_fails_safe():
    assert canonical_segments(None) is None
    assert is_sensitive(None) is True


def test_query_and_fragment_are_ignored_for_classification():
    assert is_sensitive("/search?q=admin#/reset") is False  # only the path matters
    assert is_sensitive("/admin?q=search") is True


def test_classifier_is_pure_and_idempotent():
    for path in SENSITIVE + SAFE_UNLISTED:
        assert classify(path) == classify(path) == classify(path)

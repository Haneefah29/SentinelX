"""URL parsing/normalisation: what is accepted, what is rejected, and why."""

import pytest

from src.security.url_validation import (
    UrlValidationError,
    normalise_path_prefix,
    parse_url,
    path_within_prefix,
)

# ---------------------------------------------------------------- accepted


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("http://localhost:3000/", "http://localhost:3000/"),
        ("HTTP://LocalHost:3000/a/../b", "http://localhost:3000/b"),
        ("http://localhost.:3000/", "http://localhost:3000/"),  # trailing dot
        ("http://127.0.0.1:3000", "http://127.0.0.1:3000/"),
        ("http://[::1]:3000/x", "http://[::1]:3000/x"),
        ("https://localhost/", "https://localhost:443/"),  # default port made explicit
        ("http://localhost:3000/search?q=apple#frag", "http://localhost:3000/search?q=apple"),
        ("http://localhost:3000/a/./b/../../c", "http://localhost:3000/c"),
        ("http://localhost:3000/../../etc", "http://localhost:3000/etc"),  # can't climb above /
        # Valid percent-encoding and ordinary ';' parameters are still fine
        ("http://localhost:3000/a%20b", "http://localhost:3000/a%20b"),
        ("http://localhost:3000/rest;v=1/x", "http://localhost:3000/rest;v=1/x"),
        ("http://localhost:3000/?q=%252e", "http://localhost:3000/?q=%252e"),  # query is not a path
    ],
)
def test_accepted_urls_are_normalised(raw, expected):
    assert str(parse_url(raw)) == expected


# ---------------------------------------------------------------- rejected


@pytest.mark.parametrize(
    "raw, code",
    [
        # Malformed / wrong type
        (123, "not_a_string"),
        ("", "empty"),
        ("http://localhost/" + "a" * 3000, "too_long"),
        ("http://[::1/", "malformed"),
        # Unsupported schemes
        ("ftp://localhost/", "unsupported_scheme"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("data:text/html,hi", "unsupported_scheme"),
        ("//localhost:3000/", "unsupported_scheme"),  # scheme-relative
        ("/relative/path", "unsupported_scheme"),
        # Credentials and '@' tricks
        ("http://user:pass@localhost:3000/", "credentials_in_url"),
        ("http://admin@localhost:3000/", "credentials_in_url"),
        ("http://localhost:3000@evil.example/", "credentials_in_url"),
        ("http://@localhost/", "credentials_in_url"),
        # Character tricks
        ("http://localhost\\@evil.example/", "invalid_characters"),
        ("http://local host/", "invalid_characters"),
        ("http://localhost:3000/\n", "invalid_characters"),
        ("http://local\thost:3000/", "invalid_characters"),
        ("http://lоcalhost:3000/", "invalid_characters"),  # Cyrillic 'о' lookalike
        ("http://localhost%00.evil.example/", "invalid_hostname"),
        # Alternative IP encodings of 127.0.0.1
        ("http://2130706433/", "ambiguous_ip_format"),
        ("http://0x7f.0.0.1/", "ambiguous_ip_format"),
        ("http://0x7f000001/", "ambiguous_ip_format"),
        ("http://0177.0.0.1/", "ambiguous_ip_format"),
        ("http://127.1/", "ambiguous_ip_format"),
        ("http://[::ffff:127.0.0.1]/", "ambiguous_ip_format"),
        ("http://evil.123/", "ambiguous_ip_format"),
        # Host / port problems
        ("http:///path", "missing_host"),
        ("http://localhost:99999/", "invalid_port"),
        ("http://localhost:abc/", "invalid_port"),
        ("http://localhost:0/", "invalid_port"),
        ("http://-bad-.example/", "invalid_hostname"),
        ("http://exa_mple.com/", "invalid_hostname"),
        # Encoded path traversal
        ("http://localhost:3000/%2e%2e/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest%2F..%2Fadmin", "ambiguous_path_encoding"),
        ("http://localhost:3000/a%5cb", "ambiguous_path_encoding"),
        # Regression (review finding 2): dot-semicolon segments
        ("http://localhost:3000/rest/..;/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest/..;jsessionid=1/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest/.;/x", "ambiguous_path_encoding"),
        ("http://localhost:3000/..;", "ambiguous_path_encoding"),
        # Regression (review finding 2): double / triple encoding
        ("http://localhost:3000/rest/%252e%252e/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest/%252E%252E/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest/%25252e%25252e/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest%252f..%252fadmin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest/..%255cadmin", "ambiguous_path_encoding"),
        # Encoded semicolon variants of "..;"
        ("http://localhost:3000/rest/..%3b/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/rest/..%253b/admin", "ambiguous_path_encoding"),
        # Invalid percent-escapes
        ("http://localhost:3000/rest/%u002e%u002e/admin", "ambiguous_path_encoding"),
        ("http://localhost:3000/a%zz", "ambiguous_path_encoding"),
        ("http://localhost:3000/a%", "ambiguous_path_encoding"),
    ],
)
def test_rejected_urls(raw, code):
    with pytest.raises(UrlValidationError) as exc_info:
        parse_url(raw)
    assert exc_info.value.code == code


# ---------------------------------------------------------------- path scope


@pytest.mark.parametrize(
    "path, prefix, inside",
    [
        ("/anything", "/", True),
        ("/rest", "/rest", True),
        ("/rest/products", "/rest", True),
        ("/restricted", "/rest", False),  # shares letters, not a sub-path
        ("/admin", "/rest", False),
        ("//rest/x", "/rest", False),
    ],
)
def test_path_within_prefix(path, prefix, inside):
    assert path_within_prefix(path, prefix) is inside


def test_path_prefix_normalisation():
    assert normalise_path_prefix("/rest/") == "/rest"
    assert normalise_path_prefix("/") == "/"
    assert normalise_path_prefix("/a/../b/") == "/b"

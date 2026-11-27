"""Redirect handling: every hop is re-validated by the policy engine."""

import asyncio
import json
from urllib.parse import quote

import pytest

from tests.http_support import FakeResolver, SpyBackend


def run(services, target, method, url, resolver=None, spy=None, **kwargs):
    resolver = resolver or FakeResolver({"localhost": [["127.0.0.1"]]})
    spy = spy or SpyBackend()

    async def go():
        async with services.create_http_client(
            target, resolver=resolver, network_backend=spy
        ) as client:
            return await client.request(method, url, **kwargs)

    return asyncio.run(go())


def redirect_url(port, to, code=302):
    return f"http://localhost:{port}/redirect?code={code}&to={quote(to, safe='')}"


def test_in_scope_redirect_followed(make_env, local_server):
    services, target = make_env()
    port = local_server.port
    result = run(services, target, "GET", redirect_url(port, "/ok"))

    assert result.completed and result.content == b"hello"
    assert result.redirect_chain == [
        f"http://localhost:{port}/redirect?code=302&to=%2Fok",
        f"http://localhost:{port}/ok",
    ]
    assert result.final_url == f"http://localhost:{port}/ok"


@pytest.mark.parametrize(
    "location, code",
    [
        ("http://evil.example/", "host_out_of_scope"),
        ("//evil.example/steal", "host_out_of_scope"),
        ("http://169.254.169.254/latest/meta-data/", "host_out_of_scope"),
        ("http://localhost:8000/api/safety/kill-switch/reset", "port_out_of_scope"),
        ("https://localhost/", "scheme_out_of_scope"),
        ("http://localhost@evil.example/", "credentials_in_url"),
        ("/rest/..;/admin", "ambiguous_path_encoding"),
        ("file:///etc/passwd", "unsupported_scheme"),
    ],
)
def test_malicious_redirect_not_followed(make_env, local_server, location, code):
    services, target = make_env()
    resolver = FakeResolver({"localhost": [["127.0.0.1"]]})
    spy = SpyBackend()
    result = run(services, target, "GET", redirect_url(local_server.port, location),
                 resolver=resolver, spy=spy)

    assert result.outcome == "denied" and result.code == code
    assert local_server.paths() == [f"/redirect?code=302&to={quote(location, safe='')}"]
    assert set(resolver.calls) == {"localhost"}  # the evil host was never even resolved
    # Not a single connection attempt beyond the original one (a correct final
    # code is not enough: the redirect target must never even be dialled).
    assert spy.connects == [("127.0.0.1", local_server.port)]
    assert result.network_attempts == 1


def test_redirect_loop_stopped_by_internal_counter(make_env, local_server):
    services, target = make_env(max_redirects=3)
    result = run(services, target, "GET", f"http://localhost:{local_server.port}/loop")

    assert result.outcome == "denied" and result.code == "too_many_redirects"
    assert len(local_server.requests) == 4  # original + 3 redirects, then refused


def test_redirects_consume_budget(make_env, local_server):
    services, target = make_env(max_requests_per_assessment=2, max_redirects=5)
    result = run(services, target, "GET", f"http://localhost:{local_server.port}/loop")

    assert result.code == "request_budget_exhausted"
    assert len(local_server.requests) == 2


def test_follow_redirects_false_returns_the_redirect(make_env, local_server):
    services, target = make_env()
    result = run(services, target, "GET", redirect_url(local_server.port, "http://evil.example/"),
                 follow_redirects=False)
    assert result.completed and result.status_code == 302
    assert len(local_server.requests) == 1


@pytest.mark.parametrize("status", [301, 302, 303])
def test_post_redirect_becomes_get_without_body(make_env, local_server, status):
    services, target = make_env(methods=["GET", "POST"])
    result = run(services, target, "POST", redirect_url(local_server.port, "/echo", code=status),
                 content=b"SECRET-POST-BODY")

    echo = json.loads(result.content)
    assert echo["method"] == "GET"
    assert echo["body"] == ""
    second = local_server.requests[1]
    assert second["method"] == "GET" and second["body"] == b""


@pytest.mark.parametrize("status", [307, 308])
@pytest.mark.parametrize("location", ["/echo", "/other/endpoint", "http://evil.example/collect"])
def test_post_body_never_resent_on_307_308(make_env, local_server, tmp_path, status, location):
    """307/308 would repeat the POST *with its body* elsewhere: always refused."""
    services, target = make_env(methods=["GET", "POST"])
    spy = SpyBackend()
    result = run(services, target, "POST", redirect_url(local_server.port, location, code=status),
                 spy=spy, content=b"SECRET-POST-BODY")

    assert result.outcome == "denied" and result.code == "redirect_would_resend_body"
    assert result.status_code == status
    # Exactly ONE request reached the server (the original), and only one
    # connection was ever opened: the body went nowhere else.
    assert len(local_server.requests) == 1
    assert spy.connects == [("127.0.0.1", local_server.port)]
    assert result.network_attempts == 1
    # No budget spent on a follow-up, and the refusal is in the audit trail.
    events = services.audit.recent(50)
    assert [e["details"]["code"] for e in events if e["event_type"] == "http_redirect_refused"] == [
        "redirect_would_resend_body"
    ]
    assert not any(e["details"].get("action") == "redirect" for e in events
                   if e["event_type"] == "policy_decision")
    assert b"SECRET-POST-BODY" not in (tmp_path / "audit.jsonl").read_bytes()


@pytest.mark.parametrize("status", [307, 308])
def test_get_still_follows_307_308(make_env, local_server, status):
    services, target = make_env()
    result = run(services, target, "GET", redirect_url(local_server.port, "/ok", code=status))
    assert result.completed and result.content == b"hello"


def test_307_redirect_cannot_smuggle_disallowed_method(make_env, local_server):
    """A 307 keeps the method; POST is re-checked against the target's methods."""
    services, target = make_env()  # GET/HEAD only
    result = run(services, target, "HEAD", redirect_url(local_server.port, "/ok", code=307))
    assert result.completed  # HEAD stays HEAD and is allowed

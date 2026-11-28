"""SafeHttpClient: allowed/denied requests, limits, retries and audit.

Every request goes to a real server on 127.0.0.1 (see http_support.py).
`asyncio.run` drives each async scenario, so no extra test plugin is needed.
"""

import asyncio
import json

import pytest

from src.monitoring.audit import AuditError
from src.security.policy import PolicyDecision
from src.tools.http.client import USER_AGENT
from tests.http_support import FakeResolver

LOCALHOST_ONLY = {"localhost": [["127.0.0.1"]]}


def request(services, target, method, url, **kwargs):
    """Run one request in a fresh assessment session and return the HttpResult.

    Fake DNS + the loopback-only spy backend are injected by make_env().
    """

    async def go():
        async with services.open_assessment(target) as session:
            return await session.http.request(method, url, **kwargs)

    return asyncio.run(go())


def events(services, event_type=None):
    found = services.audit.recent(500)
    return [e for e in found if event_type is None or e["event_type"] == event_type]


# ------------------------------------------------------------ allowed request


def test_in_scope_get_completes(make_env, local_server):
    services, target = make_env()
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/ok")

    assert result.completed and result.code == "ok"
    assert result.status_code == 200
    assert result.content == b"hello"
    assert result.destination_ip == "127.0.0.1"  # read from the actual socket
    assert result.network_attempts == 1


def test_only_canonical_url_is_sent(make_env, local_server):
    """The server must see the normalised URL, never the raw caller string."""
    services, target = make_env()
    raw = f"http://LOCALHOST:{local_server.port}/a/./b/../echo?x=1#fragment"
    result = request(services, target, "GET", raw)

    echo = json.loads(result.content)
    assert echo["path"] == "/a/echo?x=1"  # dot-segments resolved, fragment dropped
    assert echo["host"] == f"localhost:{local_server.port}"  # Host = hostname, not IP
    assert result.final_url == f"http://localhost:{local_server.port}/a/echo?x=1"


def test_raw_url_differences_never_reach_the_wire(make_env, local_server):
    """Differences httpx would NOT clean up itself: a trailing-dot hostname.

    The raw URL says "localhost." -- the canonical URL says "localhost". If
    the raw string were ever sent, the resolver would be asked for
    "localhost." and the server would see "Host: localhost.:<port>".
    """
    resolver = FakeResolver(LOCALHOST_ONLY)  # knows "localhost" only
    services, target = make_env(resolver=resolver)

    async def go():
        async with services.open_assessment(target) as session:
            return await session.http.request("GET", f"http://localhost.:{local_server.port}/e")

    result = asyncio.run(go())
    assert result.completed
    assert resolver.calls == ["localhost"]
    assert json.loads(result.content)["host"] == f"localhost:{local_server.port}"


def test_default_headers(make_env, local_server):
    services, target = make_env()
    echo = json.loads(request(services, target, "GET", f"http://localhost:{local_server.port}/e").content)
    assert echo["user_agent"] == USER_AGENT
    assert echo["accept_encoding"] == "identity"


def test_head_request(make_env, local_server):
    services, target = make_env()
    result = request(services, target, "HEAD", f"http://localhost:{local_server.port}/ok")
    assert result.completed and result.status_code == 200 and result.content == b""


# ------------------------------------------------------------ denied requests


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE", "POST", "OPTIONS", "TRACE"])
def test_unsafe_or_not_opted_in_methods_denied(make_env, local_server, method):
    services, target = make_env()  # default methods: GET, HEAD
    result = request(services, target, method, f"http://localhost:{local_server.port}/ok")

    assert result.outcome == "denied" and result.code == "method_not_allowed"
    assert local_server.requests == []  # nothing reached the server


def test_post_allowed_when_opted_in(make_env, local_server):
    services, target = make_env(methods=["GET", "POST"])
    result = request(
        services, target, "POST", f"http://localhost:{local_server.port}/echo", content=b"a=1"
    )
    assert result.completed
    assert json.loads(result.content)["body"] == "a=1"


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH"])
def test_destructive_methods_cannot_even_be_registered(make_env, method):
    from src.security.targets import TargetRegistrationError

    with pytest.raises(TargetRegistrationError):
        make_env(methods=["GET", method])


@pytest.mark.parametrize(
    "url_template, code",
    [
        ("http://evil.example:{port}/", "host_out_of_scope"),
        ("http://localhost.evil.example:{port}/", "host_out_of_scope"),
        ("http://127.0.0.1:{port}/", "host_out_of_scope"),  # not registered for this target
        ("http://localhost:1/", "port_out_of_scope"),
        ("https://localhost:{port}/", "scheme_out_of_scope"),
        ("http://localhost:{port}@evil.example/", "credentials_in_url"),
        ("http://localhost:{port}/rest/..;/admin", "ambiguous_path_encoding"),
        ("file:///etc/passwd", "unsupported_scheme"),
    ],
)
def test_out_of_scope_denied_without_dns_or_network(make_env, local_server, url_template, code):
    resolver = FakeResolver(LOCALHOST_ONLY)
    services, target = make_env(resolver=resolver)

    async def go():
        async with services.open_assessment(target) as session:
            return await session.http.request("GET", url_template.format(port=local_server.port))

    result = asyncio.run(go())
    assert result.outcome == "denied" and result.code == code
    assert resolver.calls == []  # not even a DNS lookup happened
    assert local_server.requests == []


@pytest.mark.parametrize(
    "headers, code",
    [
        ({"Host": "admin.internal"}, "forbidden_header"),
        ({"host": "evil.example"}, "forbidden_header"),
        ({"Transfer-Encoding": "chunked"}, "forbidden_header"),
        ({"Content-Length": "5"}, "forbidden_header"),
        ({"Connection": "upgrade"}, "forbidden_header"),
        ({"Proxy-Authorization": "x"}, "forbidden_header"),
        ({"Accept-Encoding": "gzip"}, "forbidden_header"),
        ({"X-Test": "a\r\nInjected: yes"}, "invalid_header"),
        ({"X-Test": 5}, "invalid_header"),
    ],
)
def test_dangerous_caller_headers_rejected(make_env, local_server, headers, code):
    services, target = make_env()
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/ok", headers=headers)
    assert result.outcome == "denied" and result.code == code
    assert local_server.requests == []


def test_body_rules(make_env, local_server):
    services, target = make_env(methods=["GET", "POST"])
    url = f"http://localhost:{local_server.port}/echo"
    assert request(services, target, "GET", url, content=b"x").code == "body_not_allowed"
    big = b"x" * 1_000_001
    assert request(services, target, "POST", url, content=big).code == "request_body_too_large"
    assert local_server.requests == []


def test_dry_run_decision_is_never_sent(make_env, local_server, monkeypatch):
    """Even if a dry-run 'allowed' decision reached the client, it must refuse."""
    services, target = make_env()
    url = f"http://localhost:{local_server.port}/ok"

    def fake_authorise(target, method, url, budget, **kwargs):
        return PolicyDecision(True, "allowed", "dry", method, url, dry_run=True)

    monkeypatch.setattr(services.policy, "authorise_request", fake_authorise)
    result = request(services, target, "GET", url)

    assert result.outcome == "denied" and result.code == "dry_run_decision"
    assert local_server.requests == []
    assert events(services, "http_request_rejected")[-1]["details"]["code"] == "dry_run_decision"


# ------------------------------------------------------------ response limits


@pytest.mark.parametrize("path", ["/big?n=5000", "/stream?n=5000"])
def test_oversized_response_refused(make_env, local_server, path):
    services, target = make_env(max_response_bytes=4096)
    result = request(services, target, "GET", f"http://localhost:{local_server.port}{path}")

    assert result.outcome == "failed" and result.code == "response_too_large"
    assert result.content == b""


def test_response_at_exact_limit_ok(make_env, local_server):
    services, target = make_env(max_response_bytes=4096)
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/stream?n=4096")
    assert result.completed and len(result.content) == 4096


def test_compressed_response_refused(make_env, local_server):
    services, target = make_env()
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/gzip")
    assert result.code == "unsupported_content_encoding"


def test_invalid_content_length(make_env, local_server):
    services, target = make_env()
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/badlength")
    assert result.outcome == "failed"


# ------------------------------------------------------------ timeouts


def test_slow_server_times_out(make_env, local_server):
    services, target = make_env(request_timeout_seconds=0.5)
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/slow?s=3")

    assert result.outcome == "failed" and result.code == "timeout"
    assert result.elapsed_seconds < 2


def test_slowloris_drip_hits_overall_deadline(make_env, local_server):
    """Each byte arrives within the read timeout, but the total exceeds it."""
    services, target = make_env(request_timeout_seconds=1.0)
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/drip?n=30&d=0.2")

    assert result.code == "timeout"
    assert result.elapsed_seconds < 2.5  # would take ~6s without the overall deadline


# ------------------------------------------------------------ concurrency & budget


def test_concurrency_limit_enforced(make_env, local_server):
    services, target = make_env(max_concurrent_requests=2)

    async def go():
        async with services.open_assessment(target) as session:
            url = f"http://localhost:{local_server.port}/concurrency"
            return await asyncio.gather(*(session.http.request("GET", url) for _ in range(6)))

    results = asyncio.run(go())
    assert all(r.completed for r in results)
    assert local_server.max_active == 2  # never more than 2 at the server at once


def test_budget_exhausted(make_env, local_server):
    services, target = make_env(max_requests_per_assessment=3)

    async def go():
        async with services.open_assessment(target) as session:
            url = f"http://localhost:{local_server.port}/ok"
            results = [await session.http.request("GET", url) for _ in range(4)]
            return results, session.requests_used, session.requests_remaining

    results, used, remaining = asyncio.run(go())
    assert [r.code for r in results] == ["ok", "ok", "ok", "request_budget_exhausted"]
    assert len(local_server.requests) == 3
    assert (used, remaining) == (3, 0)


def test_budget_is_owned_by_client_not_caller(make_env):
    """The request() API offers no way to pass a budget or redirect count."""
    import inspect

    from src.tools.http.client import SafeHttpClient

    params = set(inspect.signature(SafeHttpClient.request).parameters)
    assert params == {"self", "method", "url", "headers", "content", "follow_redirects"}


# ------------------------------------------------------------ retries


def test_connection_refused_retried_once_then_fails(make_env):
    port = make_env.free_port()
    services, _ = make_env(extra_ports=(port,), max_retries=1)
    target = services.targets.register(
        name="closed", base_url=f"http://localhost:{port}/", authorisation_confirmed=True
    )
    result = request(services, target, "GET", f"http://localhost:{port}/")

    assert result.outcome == "failed" and result.code == "connect_failed"
    assert result.network_attempts == 2  # 1 try + 1 retry
    decisions = [e for e in events(services, "policy_decision") if e["details"]["target_id"] == target.id]
    assert len(decisions) == 2  # the retry was re-authorised by the policy engine
    failures = events(services, "http_request_failed")
    assert [f["details"]["will_retry"] for f in failures] == [True, False]


def test_post_never_retried(make_env):
    port = make_env.free_port()
    services, _ = make_env(extra_ports=(port,), max_retries=3)
    target = services.targets.register(
        name="closed", base_url=f"http://localhost:{port}/",
        authorisation_confirmed=True, allowed_methods=["GET", "POST"],
    )
    result = request(services, target, "POST", f"http://localhost:{port}/", content=b"x")
    assert result.code == "connect_failed" and result.network_attempts == 1


def test_retries_respect_zero_setting(make_env):
    port = make_env.free_port()
    services, _ = make_env(extra_ports=(port,), max_retries=0)
    target = services.targets.register(
        name="closed", base_url=f"http://localhost:{port}/", authorisation_confirmed=True
    )
    assert request(services, target, "GET", f"http://localhost:{port}/").network_attempts == 1


# ------------------------------------------------------------ audit


def test_audit_records_decision_and_response(make_env, local_server):
    services, target = make_env()
    request(services, target, "GET", f"http://localhost:{local_server.port}/ok")

    types = [e["event_type"] for e in events(services)]
    assert types[-4:] == ["assessment_started", "policy_decision", "http_response", "assessment_ended"]
    response_event = events(services, "http_response")[-1]["details"]
    assert response_event["status_code"] == 200
    assert response_event["destination_ip"] == "127.0.0.1"
    assert response_event["bytes"] == 5


def test_all_query_and_fragment_values_redacted_in_http_events(make_env, local_server, tmp_path):
    """End to end through the real client: request, decision and response
    events on disk contain parameter NAMES but no query or fragment VALUES."""
    services, target = make_env()
    values = {"token": "SuperSecret1", "sig": "SigVal2", "k": "KVal3", "ssn": "SsnVal4",
              "page": "PageVal5", "frag": "FragVal6", "enc": "EncVal7"}
    url = (f"http://localhost:{local_server.port}/e?token={values['token']}&sig={values['sig']}"
           f"&k={values['k']}&ssn={values['ssn']}&page={values['page']}&api%5Fkey={values['enc']}"
           f"#{values['frag']}")
    result = request(services, target, "GET", url)
    assert result.completed

    content = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    leaked = sorted(label for label, value in values.items() if value in content)
    assert leaked == []  # labels only: never print the values
    assert "sig=[REDACTED]" in content and "page=[REDACTED]" in content


def test_response_discarded_if_it_cannot_be_audited(make_env, local_server, monkeypatch):
    services, target = make_env()
    real_record = services.audit.record

    def flaky_record(event_type, **details):
        if event_type == "http_response":
            raise AuditError("disk full")
        return real_record(event_type, **details)

    monkeypatch.setattr(services.audit, "record", flaky_record)
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/ok")

    assert result.outcome == "failed" and result.code == "audit_unavailable"
    assert result.content == b""  # fail closed: unaudited data is not handed on
    assert result.audit_failure and "disk full" in result.audit_failure
    assert services.kill_switch.is_active  # and everything else stops too


def test_no_assessment_at_all_if_audit_is_broken(make_env, local_server, monkeypatch):
    """Whole log broken: `assessment_started` fails, so no session exists."""
    services, target = make_env()

    def broken(event_type, **details):
        raise AuditError("disk full")

    monkeypatch.setattr(services.audit, "record", broken)
    with pytest.raises(AuditError):
        request(services, target, "GET", f"http://localhost:{local_server.port}/ok")

    assert local_server.requests == []
    assert services.kill_switch.is_active


def test_request_not_sent_if_decision_cannot_be_audited(make_env, local_server, monkeypatch):
    services, target = make_env()
    real = services.audit.record

    def broken_decisions(event_type, **details):
        if event_type == "policy_decision":
            raise AuditError("disk full")
        return real(event_type, **details)

    monkeypatch.setattr(services.audit, "record", broken_decisions)
    result = request(services, target, "GET", f"http://localhost:{local_server.port}/ok")

    assert result.outcome == "failed" and result.code == "audit_unavailable"
    assert result.audit_failure
    assert local_server.requests == []
    assert services.kill_switch.is_active

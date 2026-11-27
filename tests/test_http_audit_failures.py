"""Audit failures are never ignored: every outcome is covered.

Rule under test: if ANY audit write fails, the result is
outcome="failed", code="audit_unavailable", `audit_failure` explains why,
the client refuses all further requests, and the global kill switch is on.
"""

import asyncio
import threading
import time

import pytest

from src.monitoring.audit import AuditError
from tests.http_support import FakeResolver, SpyBackend

RESOLVER = {"localhost": [["127.0.0.1"]]}


def break_audit(services, monkeypatch, *, event_type=None, action=None):
    """Make audit writes fail: all of them, or only one event type/action."""
    real = services.audit.record

    def record(kind, **details):
        if (event_type is None or kind == event_type) and (
            action is None or details.get("action") == action
        ):
            raise AuditError("simulated disk failure")
        return real(kind, **details)

    monkeypatch.setattr(services.audit, "record", record)


def new_client(services, target, spy=None):
    return services.create_http_client(
        target, resolver=FakeResolver(RESOLVER), network_backend=spy or SpyBackend()
    )


def assert_audit_failure(result, services, client=None):
    assert result.outcome == "failed"
    assert result.code == "audit_unavailable"
    assert result.audit_failure and "simulated disk failure" in result.audit_failure
    assert services.kill_switch.is_active
    if client is not None:
        assert client.halted_reason


def one(services, target, method, url, spy=None, **kwargs):
    async def go():
        async with new_client(services, target, spy) as client:
            result = await client.request(method, url, **kwargs)
            return result, client.halted_reason

    return asyncio.run(go())


# ------------------------------------------------------------ each outcome


def test_denied_by_policy(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="policy_decision")
    result, halted = one(services, target, "DELETE", f"http://localhost:{local_server.port}/")
    assert_audit_failure(result, services)
    assert halted and local_server.requests == []


def test_rejected_input(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="http_request_rejected")
    result, halted = one(services, target, "GET", f"http://localhost:{local_server.port}/",
                         headers={"Host": "evil"})
    assert_audit_failure(result, services)
    assert halted and local_server.requests == []


def test_failed_request(make_env, monkeypatch):
    port = make_env.free_port()
    services, _ = make_env(extra_ports=(port,), max_retries=3)
    target = services.targets.register(name="c", base_url=f"http://localhost:{port}/",
                                       authorisation_confirmed=True)
    break_audit(services, monkeypatch, event_type="http_request_failed")
    result, halted = one(services, target, "GET", f"http://localhost:{port}/")
    assert_audit_failure(result, services)
    assert result.network_attempts == 1  # no retry after an unrecordable failure
    assert halted


def test_response(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="http_response")
    result, halted = one(services, target, "GET", f"http://localhost:{local_server.port}/ok")
    assert_audit_failure(result, services)
    assert result.content == b"" and halted


def test_redirect_decision(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="policy_decision", action="redirect")
    result, halted = one(services, target, "GET",
                         f"http://localhost:{local_server.port}/redirect?to=%2Fok")
    assert_audit_failure(result, services)
    assert len(local_server.requests) == 1 and halted  # redirect never followed


def test_refused_body_redirect(make_env, local_server, monkeypatch):
    services, target = make_env(methods=["GET", "POST"])
    break_audit(services, monkeypatch, event_type="http_redirect_refused")
    result, halted = one(services, target, "POST",
                         f"http://localhost:{local_server.port}/redirect?code=307&to=%2Fecho",
                         content=b"x")
    assert_audit_failure(result, services)
    assert len(local_server.requests) == 1 and halted


def test_dry_run_rejection(make_env, local_server, monkeypatch):
    from src.security.policy import PolicyDecision

    services, target = make_env()
    monkeypatch.setattr(services.policy, "authorise_request",
                        lambda t, m, u, b: PolicyDecision(True, "allowed", "dry", m, u, dry_run=True))
    break_audit(services, monkeypatch, event_type="http_request_rejected")
    result, halted = one(services, target, "GET", f"http://localhost:{local_server.port}/ok")
    assert_audit_failure(result, services)
    assert local_server.requests == []


def test_cancellation(make_env, local_server, monkeypatch):
    services, target = make_env(request_timeout_seconds=30)
    break_audit(services, monkeypatch, event_type="http_request_cancelled")

    def stop():
        time.sleep(0.4)
        services.kill_switch.activate("operator stop")

    async def go():
        async with new_client(services, target) as client:
            threading.Thread(target=stop).start()
            return await client.request("GET", f"http://localhost:{local_server.port}/slow?s=10"), \
                client.halted_reason

    result, halted = asyncio.run(go())
    assert_audit_failure(result, services)
    assert halted


# ------------------------------------------------------------ halting


def test_halted_client_refuses_everything_even_after_reset(make_env, local_server, monkeypatch):
    services, target = make_env()
    real_record = services.audit.record
    break_audit(services, monkeypatch, event_type="http_response")

    async def go():
        async with new_client(services, target) as client:
            url = f"http://localhost:{local_server.port}/ok"
            first = await client.request("GET", url)
            # Audit fixed and operator resets the kill switch...
            monkeypatch.setattr(services.audit, "record", real_record)
            services.kill_switch.reset("audit disk replaced")
            # ...but this assessment's client stays halted for good.
            second = await client.request("GET", url)
            return first, second

    first, second = asyncio.run(go())
    assert first.code == "audit_unavailable"
    assert second.code == "audit_unavailable" and second.network_attempts == 0
    assert len(local_server.requests) == 1


def test_audit_failure_stops_other_in_flight_requests(make_env, local_server, monkeypatch):
    """One unrecordable event trips the kill switch, cancelling parallel work."""
    services, target = make_env(max_concurrent_requests=2, request_timeout_seconds=30)
    break_audit(services, monkeypatch, event_type="http_response")

    async def go():
        async with new_client(services, target) as client:
            slow = asyncio.create_task(client.request("GET", f"http://localhost:{local_server.port}/slow?s=10"))
            await asyncio.sleep(0.3)
            fast = await client.request("GET", f"http://localhost:{local_server.port}/ok")
            return fast, await slow

    started = time.monotonic()
    fast, slow = asyncio.run(go())
    assert fast.code == "audit_unavailable"
    assert slow.outcome == "cancelled" or slow.code == "audit_unavailable"
    assert time.monotonic() - started < 3


def test_reset_impossible_while_audit_broken(make_env, monkeypatch):
    services, _ = make_env()
    break_audit(services, monkeypatch)
    services.kill_switch.activate("stop")
    with pytest.raises(AuditError):
        services.kill_switch.reset("try to resume")
    assert services.kill_switch.is_active

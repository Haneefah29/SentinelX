"""Audit failures are never ignored: every outcome is covered.

Rule under test: if ANY audit write fails, the result is
outcome="failed", code="audit_unavailable", `audit_failure` explains why,
the client refuses all further requests, the assessment is marked failed
(it can never resume), and the global kill switch is on.
"""

import asyncio
import threading
import time

import pytest

from src.monitoring.audit import AuditError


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


def halted(session) -> bool:
    """The assessment failed for good AND its client refuses everything."""
    return session.state == "failed" and bool(session._client.halted_reason)


def assert_audit_failure(result, services):
    assert result.outcome == "failed"
    assert result.code == "audit_unavailable"
    assert result.audit_failure and "simulated disk failure" in result.audit_failure
    assert services.kill_switch.is_active


def one(services, target, method, url, **kwargs):
    """One request in a fresh assessment; returns (result, halted?)."""

    async def go():
        async with services.open_assessment(target) as session:
            result = await session.http.request(method, url, **kwargs)
            return result, halted(session)

    return asyncio.run(go())


# ------------------------------------------------------------ each outcome


def test_denied_by_policy(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="policy_decision")
    result, was_halted = one(services, target, "DELETE", f"http://localhost:{local_server.port}/")
    assert_audit_failure(result, services)
    assert was_halted and local_server.requests == []


def test_rejected_input(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="http_request_rejected")
    result, was_halted = one(services, target, "GET", f"http://localhost:{local_server.port}/",
                         headers={"Host": "evil"})
    assert_audit_failure(result, services)
    assert was_halted and local_server.requests == []


def test_failed_request(make_env, monkeypatch):
    port = make_env.free_port()
    services, _ = make_env(extra_ports=(port,), max_retries=3)
    target = services.targets.register(name="c", base_url=f"http://localhost:{port}/",
                                       authorisation_confirmed=True)
    break_audit(services, monkeypatch, event_type="http_request_failed")
    result, was_halted = one(services, target, "GET", f"http://localhost:{port}/")
    assert_audit_failure(result, services)
    assert result.network_attempts == 1  # no retry after an unrecordable failure
    assert was_halted


def test_response(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="http_response")
    result, was_halted = one(services, target, "GET", f"http://localhost:{local_server.port}/ok")
    assert_audit_failure(result, services)
    assert result.content == b"" and was_halted


def test_redirect_decision(make_env, local_server, monkeypatch):
    services, target = make_env()
    break_audit(services, monkeypatch, event_type="policy_decision", action="redirect")
    result, was_halted = one(services, target, "GET",
                         f"http://localhost:{local_server.port}/redirect?to=%2Fok")
    assert_audit_failure(result, services)
    assert len(local_server.requests) == 1 and was_halted  # redirect never followed


def test_refused_body_redirect(make_env, local_server, monkeypatch):
    services, target = make_env(methods=["GET", "POST"])
    break_audit(services, monkeypatch, event_type="http_redirect_refused")
    result, was_halted = one(services, target, "POST",
                         f"http://localhost:{local_server.port}/redirect?code=307&to=%2Fecho",
                         content=b"x")
    assert_audit_failure(result, services)
    assert len(local_server.requests) == 1 and was_halted


def test_dry_run_rejection(make_env, local_server, monkeypatch):
    from src.security.policy import PolicyDecision

    services, target = make_env()
    monkeypatch.setattr(services.policy, "authorise_request",
                        lambda t, m, u, b, **kwargs: PolicyDecision(True, "allowed", "dry", m, u, dry_run=True))
    break_audit(services, monkeypatch, event_type="http_request_rejected")
    result, was_halted = one(services, target, "GET", f"http://localhost:{local_server.port}/ok")
    assert_audit_failure(result, services)
    assert local_server.requests == []


def test_cancellation(make_env, local_server, monkeypatch):
    services, target = make_env(request_timeout_seconds=30)
    break_audit(services, monkeypatch, event_type="http_request_cancelled")

    def stop():
        time.sleep(0.4)
        services.kill_switch.activate("operator stop")

    async def go():
        async with services.open_assessment(target) as session:
            threading.Thread(target=stop).start()
            result = await session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            return result, halted(session)

    result, was_halted = asyncio.run(go())
    assert_audit_failure(result, services)
    assert was_halted  # "stopped" escalated to "failed" by the audit failure


# ------------------------------------------------------------ halting


def test_failed_assessment_refuses_everything_even_after_reset(make_env, local_server, monkeypatch):
    services, target = make_env()
    real_record = services.audit.record
    break_audit(services, monkeypatch, event_type="http_response")

    async def go():
        async with services.open_assessment(target) as session:
            url = f"http://localhost:{local_server.port}/ok"
            first = await session.http.request("GET", url)
            # Audit fixed and operator resets the kill switch...
            monkeypatch.setattr(services.audit, "record", real_record)
            services.kill_switch.reset("audit disk replaced")
            # ...but this assessment stays failed for good, at BOTH layers:
            second = await session.http.request("GET", url)        # session layer
            third = await session._client.request("GET", url)     # client layer
            return first, second, third, session.state

    first, second, third, state = asyncio.run(go())
    assert first.code == "audit_unavailable"
    assert second.code == "assessment_not_active" and second.network_attempts == 0
    assert third.code == "audit_unavailable" and third.network_attempts == 0
    assert state == "failed"
    assert len(local_server.requests) == 1


def test_audit_failure_stops_other_in_flight_requests(make_env, local_server, monkeypatch):
    """One unrecordable event trips the kill switch, cancelling parallel work."""
    services, target = make_env(max_concurrent_requests=2, request_timeout_seconds=30)
    break_audit(services, monkeypatch, event_type="http_response")

    async def go():
        async with services.open_assessment(target) as session:
            slow = asyncio.create_task(
                session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            )
            await asyncio.sleep(0.3)
            fast = await session.http.request("GET", f"http://localhost:{local_server.port}/ok")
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

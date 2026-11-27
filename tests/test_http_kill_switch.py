"""Kill switch vs. assessments and the HTTP client.

Blocks new assessments and requests, interrupts running ones, and a stopped
assessment never resumes (a reset only allows a NEW assessment).
"""

import asyncio
import threading
import time

import pytest

from src.orchestrator.gate import AssessmentError, reset_emergency_stop


def test_no_assessment_after_activation(make_env, local_server):
    services, target = make_env()
    services.kill_switch.activate("operator stop")

    async def go():
        async with services.open_assessment(target) as session:
            await session.http.request("GET", f"http://localhost:{local_server.port}/ok")

    with pytest.raises(AssessmentError) as exc_info:
        asyncio.run(go())
    assert exc_info.value.code == "kill_switch_active"
    assert local_server.requests == []
    refused = [e for e in services.audit.recent(50) if e["event_type"] == "assessment_refused"]
    assert refused[-1]["details"]["code"] == "kill_switch_active"


def test_in_flight_request_interrupted_from_another_thread(make_env, local_server):
    """Like the API's kill-switch endpoint: activation comes from another thread."""
    services, target = make_env(request_timeout_seconds=30)

    def press_stop():
        time.sleep(0.4)
        services.kill_switch.activate("stop during slow request")

    async def go():
        async with services.open_assessment(target) as session:
            threading.Thread(target=press_stop).start()
            result = await session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            return result, session

    started = time.monotonic()
    result, session = asyncio.run(go())

    assert result.outcome == "cancelled" and result.code == "kill_switch_active"
    assert time.monotonic() - started < 3  # did not wait for the 10s response
    assert session.state == "stopped"
    assert services.kill_switch.pending_count == 0  # request AND session unregistered
    assert any(e["event_type"] == "http_request_cancelled" for e in services.audit.recent(100))


def test_queued_requests_are_cancelled_too(make_env, local_server):
    """Requests waiting for a concurrency slot must not start after a stop."""
    services, target = make_env(max_concurrent_requests=1, request_timeout_seconds=30)

    async def go():
        async with services.open_assessment(target) as session:
            url = f"http://localhost:{local_server.port}/slow?s=10"
            tasks = [asyncio.create_task(session.http.request("GET", url)) for _ in range(4)]
            await asyncio.sleep(0.4)
            # 4 requests + the session itself, all registered up front
            assert services.kill_switch.pending_count == 5
            services.kill_switch.activate("stop")
            return await asyncio.gather(*tasks)

    results = asyncio.run(go())
    assert [r.outcome for r in results] == ["cancelled"] * 4
    assert len(local_server.requests) == 1  # only the first ever reached the server


def test_stop_during_body_download(make_env, local_server):
    services, target = make_env(request_timeout_seconds=30, max_response_bytes=10_000)

    async def go():
        async with services.open_assessment(target) as session:
            task = asyncio.create_task(
                session.http.request("GET", f"http://localhost:{local_server.port}/drip?n=100&d=0.05")
            )
            await asyncio.sleep(0.5)
            services.kill_switch.activate("stop")
            return await task

    result = asyncio.run(go())
    assert result.outcome == "cancelled"
    assert result.elapsed_seconds < 2  # full drip would take ~5s


def test_caller_cancellation_propagates(make_env, local_server):
    """Cancelling the CALLER is not swallowed or reported as a kill switch stop."""
    services, target = make_env(request_timeout_seconds=30)

    async def go():
        async with services.open_assessment(target) as session:
            task = asyncio.create_task(
                session.http.request("GET", f"http://localhost:{local_server.port}/slow?s=10")
            )
            await asyncio.sleep(0.3)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return services.kill_switch.pending_count

    assert asyncio.run(go()) == 1  # only the session itself remains registered
    assert services.kill_switch.pending_count == 0  # and it is gone after exit
    assert not services.kill_switch.is_active


def test_stopped_assessment_never_resumes_but_a_new_one_can_start(make_env, local_server):
    services, target = make_env()
    url = f"http://localhost:{local_server.port}/ok"

    async def first():
        async with services.open_assessment(target) as session:
            services.kill_switch.activate("stop")
            blocked = await session.http.request("GET", url)
            services.kill_switch.reset("resume")
            still_blocked = await session.http.request("GET", url)  # same assessment
            return blocked, still_blocked, session

    async def second():
        async with services.open_assessment(target) as session:
            return await session.http.request("GET", url), session

    blocked, still_blocked, old = asyncio.run(first())

    # Activation marks the session "stopped" at once, so even the first
    # request is refused by the session layer, before reaching the client.
    assert blocked.code == "assessment_not_active" and blocked.network_attempts == 0
    assert still_blocked.code == "assessment_not_active"  # stopped is final
    assert old.state == "stopped"

    # The plain kill_switch.reset() inside first() did NOT clear the
    # process-wide latch, so no new assessment can start yet...
    with pytest.raises(AssessmentError) as exc_info:
        asyncio.run(second())
    assert exc_info.value.code == "emergency_stop_latched"

    # ...until the explicit, audited reset through the reset authority.
    reset_emergency_stop(services.kill_switch, "operator resumes")
    fresh, new = asyncio.run(second())
    assert fresh.completed and new.state == "completed"
    assert len(local_server.requests) == 1  # only the new assessment's request

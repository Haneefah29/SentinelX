"""Kill switch vs. the HTTP client: blocks new requests, interrupts running ones."""

import asyncio
import threading
import time

import pytest

from tests.http_support import FakeResolver, SpyBackend

RESOLVER = {"localhost": [["127.0.0.1"]]}


def test_no_request_after_activation(make_env, local_server):
    services, target = make_env()
    services.kill_switch.activate("operator stop")

    async def go():
        async with services.create_http_client(target, resolver=FakeResolver(RESOLVER), network_backend=SpyBackend()) as c:
            return await c.request("GET", f"http://localhost:{local_server.port}/ok")

    result = asyncio.run(go())
    assert result.outcome == "denied" and result.code == "kill_switch_active"
    assert local_server.requests == []


def test_in_flight_request_interrupted_from_another_thread(make_env, local_server):
    """Like the API's kill-switch endpoint: activation comes from another thread."""
    services, target = make_env(request_timeout_seconds=30)

    def press_stop():
        time.sleep(0.4)
        services.kill_switch.activate("stop during slow request")

    async def go():
        async with services.create_http_client(target, resolver=FakeResolver(RESOLVER), network_backend=SpyBackend()) as c:
            threading.Thread(target=press_stop).start()
            return await c.request("GET", f"http://localhost:{local_server.port}/slow?s=10")

    started = time.monotonic()
    result = asyncio.run(go())

    assert result.outcome == "cancelled" and result.code == "kill_switch_active"
    assert time.monotonic() - started < 3  # did not wait for the 10s response
    assert services.kill_switch.pending_count == 0
    assert any(e["event_type"] == "http_request_cancelled" for e in services.audit.recent(100))


def test_queued_requests_are_cancelled_too(make_env, local_server):
    """Requests waiting for a concurrency slot must not start after a stop."""
    services, target = make_env(max_concurrent_requests=1, request_timeout_seconds=30)

    async def go():
        async with services.create_http_client(target, resolver=FakeResolver(RESOLVER), network_backend=SpyBackend()) as c:
            url = f"http://localhost:{local_server.port}/slow?s=10"
            tasks = [asyncio.create_task(c.request("GET", url)) for _ in range(4)]
            await asyncio.sleep(0.4)
            assert services.kill_switch.pending_count == 4  # all registered up front
            services.kill_switch.activate("stop")
            return await asyncio.gather(*tasks)

    results = asyncio.run(go())
    assert [r.outcome for r in results] == ["cancelled"] * 4
    assert len(local_server.requests) == 1  # only the first ever reached the server


def test_stop_during_body_download(make_env, local_server):
    services, target = make_env(request_timeout_seconds=30, max_response_bytes=10_000)

    async def go():
        async with services.create_http_client(target, resolver=FakeResolver(RESOLVER), network_backend=SpyBackend()) as c:
            task = asyncio.create_task(
                c.request("GET", f"http://localhost:{local_server.port}/drip?n=100&d=0.05")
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
        async with services.create_http_client(target, resolver=FakeResolver(RESOLVER), network_backend=SpyBackend()) as c:
            task = asyncio.create_task(c.request("GET", f"http://localhost:{local_server.port}/slow?s=10"))
            await asyncio.sleep(0.3)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            return services.kill_switch.pending_count

    assert asyncio.run(go()) == 0  # registration cleaned up
    assert not services.kill_switch.is_active


def test_reset_allows_requests_again(make_env, local_server):
    services, target = make_env()

    async def go():
        async with services.create_http_client(target, resolver=FakeResolver(RESOLVER), network_backend=SpyBackend()) as c:
            url = f"http://localhost:{local_server.port}/ok"
            services.kill_switch.activate("stop")
            blocked = await c.request("GET", url)
            services.kill_switch.reset("resume")
            allowed = await c.request("GET", url)
            return blocked, allowed

    blocked, allowed = asyncio.run(go())
    assert blocked.code == "kill_switch_active" and allowed.completed

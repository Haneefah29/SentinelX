"""DNS validation and pinning: proves the connection goes to the validated IP.

Key idea: the target host "rebind.test" does not exist in real DNS. If any
layer below our pinning backend tried to resolve it again, the request
would fail. The FakeResolver is the only thing that knows its address, and
the SpyBackend records exactly which address the socket layer was given.
Both are injected through make_env() -> build_services(network_seams=...).
"""

import asyncio
import socket

import pytest

from src.tools.http.backend import PinnedNetworkBackend
from tests.http_support import FakeResolver, SpyBackend


def rebind_env(make_env, local_server, resolver, spy, **overrides):
    services, _ = make_env(resolver=resolver, spy=spy, **overrides)
    target = services.targets.register(
        name="rebind", base_url=f"http://rebind.test:{local_server.port}/",
        authorisation_confirmed=True,
    )
    return services, target


def run_requests(services, target, urls):
    """Send each URL, in order, within ONE assessment session."""

    async def go():
        async with services.open_assessment(target) as session:
            return [await session.http.request("GET", u) for u in urls]

    return asyncio.run(go())


def test_connection_uses_the_validated_ip_not_the_name(make_env, local_server):
    resolver = FakeResolver({"rebind.test": [["127.0.0.1"]]})
    spy = SpyBackend()
    services, target = rebind_env(make_env, local_server, resolver, spy)

    [result] = run_requests(services, target, [f"http://rebind.test:{local_server.port}/e"])

    assert result.completed
    assert spy.connects == [("127.0.0.1", local_server.port)]  # IP literal, never the name
    assert result.destination_ip == "127.0.0.1"
    # The Host header still carries the real hostname (virtual hosting intact).
    assert local_server.requests[0]["host"] == f"rebind.test:{local_server.port}"


def test_dns_rebinding_between_requests_is_blocked(make_env, local_server):
    """First lookup: loopback (allowed). Second lookup: attacker IP (refused)."""
    resolver = FakeResolver({"rebind.test": [["127.0.0.1"], ["203.0.113.7"]]})
    spy = SpyBackend()
    services, target = rebind_env(make_env, local_server, resolver, spy)
    url = f"http://rebind.test:{local_server.port}/e"

    first, second = run_requests(services, target, [url, url])

    assert first.completed
    assert second.outcome == "failed" and second.code == "destination_not_allowed"
    assert resolver.calls == ["rebind.test", "rebind.test"]  # once per connection
    assert spy.connects == [("127.0.0.1", local_server.port)]  # 203.0.113.7 never dialled


def test_mixed_dns_answer_rejected_before_connecting(make_env, local_server):
    resolver = FakeResolver({"rebind.test": [["127.0.0.1", "203.0.113.7"]]})
    spy = SpyBackend()
    services, target = rebind_env(make_env, local_server, resolver, spy)

    [result] = run_requests(services, target, [f"http://rebind.test:{local_server.port}/"])

    assert result.code == "destination_not_allowed"
    assert spy.connects == [] and local_server.requests == []


@pytest.mark.parametrize(
    "answer, code",
    [
        (["169.254.169.254"], "destination_blocked"),
        (["0.0.0.0"], "destination_blocked"),
        (["10.0.0.5"], "destination_not_allowed"),
        (["8.8.8.8"], "destination_not_allowed"),
        ([], "dns_no_addresses"),
        ([socket.gaierror(socket.EAI_NONAME, "no such host")], "dns_resolution_failed"),
    ],
)
def test_bad_resolutions_never_connect(make_env, local_server, answer, code):
    script = answer if answer and isinstance(answer[0], Exception) else [answer]
    resolver = FakeResolver({"rebind.test": script})
    spy = SpyBackend()
    services, target = rebind_env(make_env, local_server, resolver, spy)

    [result] = run_requests(services, target, [f"http://rebind.test:{local_server.port}/"])

    assert result.outcome == "failed" and result.code == code
    assert spy.connects == []
    assert result.network_attempts == 1  # DNS problems are not retried


def test_slow_dns_times_out(make_env, local_server):
    resolver = FakeResolver({"rebind.test": [["127.0.0.1"]]}, delay=5)
    spy = SpyBackend()
    services, target = rebind_env(make_env, local_server, resolver, spy, request_timeout_seconds=0.5)

    [result] = run_requests(services, target, [f"http://rebind.test:{local_server.port}/"])

    assert result.code in ("timeout", "dns_timeout")
    assert result.elapsed_seconds < 2
    assert spy.connects == []


def test_ip_literal_targets_are_checked_too(make_env, local_server):
    resolver = FakeResolver({})
    spy = SpyBackend()
    services, _ = make_env(resolver=resolver, spy=spy)
    target = services.targets.register(
        name="ip", base_url=f"http://127.0.0.1:{local_server.port}/", authorisation_confirmed=True
    )
    [result] = run_requests(services, target, [f"http://127.0.0.1:{local_server.port}/ok"])

    assert result.completed
    assert resolver.calls == []  # IP literals skip DNS but still pass the destination check
    assert spy.connects == [("127.0.0.1", local_server.port)]


def test_destination_networks_are_enforced_for_ip_literals(make_env, local_server):
    spy = SpyBackend()
    services, _ = make_env(allowed_destination_networks="10.0.0.0/8", resolver=FakeResolver({}), spy=spy)
    target = services.targets.register(
        name="ip", base_url=f"http://127.0.0.1:{local_server.port}/", authorisation_confirmed=True
    )
    [result] = run_requests(services, target, [f"http://127.0.0.1:{local_server.port}/"])

    assert result.code == "destination_not_allowed"
    assert spy.connects == []


def test_real_system_resolver_for_localhost(make_env, local_server):
    """Production path (no seams): 'localhost' via the OS hosts file."""
    services, target = make_env(real_network=True)

    [result] = run_requests(services, target, [f"http://localhost:{local_server.port}/ok"])
    assert result.completed and result.destination_ip in ("127.0.0.1", "::1")


# ------------------------------------------------------------ wiring


def test_transport_really_uses_the_pinned_backend(make_env):
    """Guards against httpx internals changing: if `_pool` were no longer the
    pool used for requests, this (and the rebind tests above) would fail."""
    services, target = make_env(real_network=True)  # production wiring

    async def go():
        async with services.open_assessment(target) as session:
            return session._client.transport

    transport = asyncio.run(go())
    assert isinstance(transport.network_backend, PinnedNetworkBackend)


def test_proxy_environment_variables_are_ignored(make_env, local_server, monkeypatch):
    """A proxy would bypass DNS pinning; env proxies must have no effect."""
    dead_proxy = "http://127.0.0.1:9"  # nothing listens on the discard port
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "all_proxy"):
        monkeypatch.setenv(var, dead_proxy)
    spy = SpyBackend()
    services, target = make_env(spy=spy)

    [result] = run_requests(services, target, [f"http://localhost:{local_server.port}/ok"])
    assert result.completed
    assert spy.connects == [("127.0.0.1", local_server.port)]  # direct, not via the proxy


def test_unix_sockets_refused():
    from src.security.destination import DestinationError, DestinationPolicy

    backend = PinnedNetworkBackend(DestinationPolicy(["127.0.0.0/8"]))
    with pytest.raises(DestinationError):
        asyncio.run(backend.connect_unix_socket("/var/run/docker.sock"))

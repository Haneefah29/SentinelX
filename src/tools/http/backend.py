"""DNS-pinning network layer.

How a request normally reaches the network:

    httpx.AsyncClient -> httpx transport -> httpcore connection pool
        -> network_backend.connect_tcp(host="localhost", port=3000)   <- socket opened here

`connect_tcp` is the ONE place a TCP connection is created. We replace the
backend with `PinnedNetworkBackend`, which, inside that single call:

    1. resolves the hostname ONCE (using our resolver),
    2. validates EVERY resulting IP with DestinationPolicy,
    3. connects to the validated IP *literal*, never to the name.

Because the inner backend is handed an IP address, nothing below us performs
a second DNS lookup, so the address that was checked is exactly the address
that is connected to (no time-of-check/time-of-use gap).

The hostname is NOT lost: httpcore takes the TLS SNI name and the HTTP Host
header from the request URL, not from the socket, so virtual hosting and
certificate verification still work against the real hostname.
"""

import asyncio
import ipaddress
import socket
import typing
from collections.abc import Awaitable, Callable

import httpcore
import httpx

from src.security.destination import DestinationError, DestinationPolicy

# A resolver takes (hostname, port) and returns a list of IP address strings.
Resolver = Callable[[str, int], Awaitable[list[str]]]


async def system_resolver(host: str, port: int) -> list[str]:
    """Resolve with the operating system (hosts file, then DNS)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(
        self,
        destination_policy: DestinationPolicy,
        resolver: Resolver = system_resolver,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ):
        self._policy = destination_policy
        self._resolver = resolver
        # The real socket layer. Tests may pass a spy here.
        self._inner = inner or httpcore.AnyIOBackend()

    async def resolve_and_validate(self, host: str, port: int, timeout: float | None) -> list[str]:
        """Resolve `host` once and return only validated IP addresses."""
        if _is_ip_literal(host):
            return self._policy.validate_all(host, [host])
        try:
            if timeout is not None:
                addresses = await asyncio.wait_for(self._resolver(host, port), timeout)
            else:
                addresses = await self._resolver(host, port)
        except (TimeoutError, asyncio.TimeoutError):
            raise DestinationError("dns_timeout", f"Resolving '{host}' timed out.") from None
        except OSError as exc:  # socket.gaierror is an OSError
            raise DestinationError(
                "dns_resolution_failed", f"Could not resolve '{host}': {exc}"
            ) from None
        return self._policy.validate_all(host, list(addresses))

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable | None = None,
    ) -> httpcore.AsyncNetworkStream:
        addresses = await self.resolve_and_validate(host, port, timeout)

        last_error: Exception | None = None
        for ip in addresses:  # every one of these has already been validated
            try:
                return await self._inner.connect_tcp(
                    ip,  # <- the IP literal, never the hostname
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
        assert last_error is not None
        raise last_error

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise DestinationError("unix_socket_refused", "Unix sockets are never used by SentinelX.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """An httpx transport whose connections all go through PinnedNetworkBackend.

    httpx does not (yet) offer a public option to choose the network backend,
    so after the normal setup we replace the private `_pool` with an
    equivalent httpcore pool that uses our backend. httpx/httpcore versions are
    pinned in requirements.txt, and tests assert the replacement is in effect.

    Also enforced here:
    * trust_env=False and no proxy: HTTP(S)_PROXY environment variables can
      never silently route traffic elsewhere.
    * no keep-alive: every request opens a fresh, freshly-validated
      connection, so each audit entry records the address actually used.
    * no httpcore-level retries: retries are decided by our client, through
      the policy engine.
    * TLS certificate AND hostname verification are always on. There is no
      parameter to turn them off, and trust_env=False means environment
      variables (SSL_CERT_FILE etc.) cannot change the trust store either.
    """

    def __init__(self, backend: PinnedNetworkBackend, max_connections: int):
        super().__init__(verify=True, trust_env=False, proxy=None, retries=0)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=True, trust_env=False),
            max_connections=max_connections,
            max_keepalive_connections=0,
            keepalive_expiry=0,
            http1=True,
            http2=False,
            retries=0,
            network_backend=backend,
        )

    @property
    def network_backend(self) -> httpcore.AsyncNetworkBackend:
        return self._pool._network_backend

    @property
    def ssl_context(self):
        """The TLS context actually used for connections (for verification tests)."""
        return self._pool._ssl_context

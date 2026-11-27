"""Test infrastructure for the HTTP client. Everything here is local-only.

* LocalTestServer: a real HTTP server bound to 127.0.0.1 on a random port,
  with routes that misbehave on purpose (slow, huge, dripping, redirecting).
* FakeResolver: a scripted DNS resolver (can "rebind" between calls).
* SpyBackend: wraps the real socket layer and records every address it is
  asked to connect to, so tests can prove WHERE connections went.
"""

import gzip
import ipaddress
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpcore

_CLIENT_GONE = (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


class LocalTestServer:
    def __init__(self):
        self.requests: list[dict] = []
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self))
        self.httpd.daemon_threads = True
        self.httpd.handle_error = lambda request, address: None  # keep test output quiet
        self.port = self.httpd.server_address[1]
        # Short poll interval: shutdown() otherwise waits up to 0.5s per test.
        self._thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()

    def paths(self) -> list[str]:
        with self._lock:
            return [r["path"] for r in self.requests]

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _make_handler(server: LocalTestServer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # one request per connection, close-delimited bodies OK

        def log_message(self, *args):  # silence default stderr logging
            pass

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            with server._lock:
                server.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "host": self.headers.get("Host"),
                        "headers": dict(self.headers),
                        "body": body,
                    }
                )
                server.active += 1
                server.max_active = max(server.max_active, server.active)
            try:
                self._route(body)
            except _CLIENT_GONE:
                pass
            finally:
                with server._lock:
                    server.active -= 1

        do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_PATCH = _handle

        def _send(self, status, body=b"", headers=None, length=True):
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            if length:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _route(self, body):
            parts = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(parts.query).items()}
            path = parts.path

            if path == "/ok":
                return self._send(200, b"hello")
            if path == "/big":
                return self._send(200, b"x" * int(q.get("n", 5000)))
            if path == "/stream":  # no Content-Length: size only known by reading
                self.send_response(200)
                self.end_headers()
                remaining = int(q.get("n", 5000))
                while remaining > 0:
                    self.wfile.write(b"y" * min(512, remaining))
                    self.wfile.flush()
                    remaining -= 512
                return None
            if path == "/slow":
                time.sleep(float(q.get("s", 3)))
                return self._send(200, b"finally")
            if path == "/drip":  # each byte arrives before a read timeout would fire
                self.send_response(200)
                self.end_headers()
                for _ in range(int(q.get("n", 20))):
                    self.wfile.write(b".")
                    self.wfile.flush()
                    time.sleep(float(q.get("d", 0.2)))
                return None
            if path == "/redirect":
                return self._send(int(q.get("code", 302)), headers={"Location": q["to"]})
            if path == "/loop":
                return self._send(302, headers={"Location": "/loop"})
            if path == "/gzip":
                return self._send(200, gzip.compress(b"z" * 100), {"Content-Encoding": "gzip"})
            if path == "/badlength":
                self.send_response(200)
                self.send_header("Content-Length", "abc")
                self.end_headers()
                return None
            if path == "/concurrency":
                time.sleep(0.3)
                return self._send(200, b"done")

            # Default: echo what the server received (proves what was SENT).
            echo = {
                "method": self.command,
                "path": self.path,
                "host": self.headers.get("Host"),
                "user_agent": self.headers.get("User-Agent"),
                "accept_encoding": self.headers.get("Accept-Encoding"),
                "body": body.decode("utf-8", "replace"),
            }
            return self._send(200, json.dumps(echo).encode(), {"Content-Type": "application/json"})

    return Handler


class FakeResolver:
    """Scripted DNS. `answers[host]` is a list of answers, one per call; the
    last answer repeats. An Exception instance in the list is raised."""

    def __init__(self, answers: dict, delay: float = 0.0):
        self.answers = answers
        self.delay = delay
        self.calls: list[str] = []

    async def __call__(self, host: str, port: int) -> list[str]:
        import asyncio

        self.calls.append(host)
        if self.delay:
            await asyncio.sleep(self.delay)
        if host not in self.answers:
            raise socket.gaierror(socket.EAI_NONAME, f"unknown host {host}")
        script = self.answers[host]
        answer = script[min(len([c for c in self.calls if c == host]) - 1, len(script) - 1)]
        if isinstance(answer, Exception):
            raise answer
        return list(answer)


class SpyBackend(httpcore.AsyncNetworkBackend):
    """Real sockets, but records every (host, port) it is asked to connect to.

    It is also a SAFETY NET for the test suite: it only ever opens sockets to
    loopback IP literals. A hostname (which would trigger a real DNS lookup)
    or a non-loopback IP is recorded and refused. So even if the code under
    test were broken, tests could never send traffic off this machine.
    """

    def __init__(self):
        self._real = httpcore.AnyIOBackend()
        self.connects: list[tuple[str, int]] = []

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.connects.append((host, port))
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise httpcore.ConnectError(f"SpyBackend refused hostname {host!r} (no real DNS in tests)")
        if not ip.is_loopback:
            raise httpcore.ConnectError(f"SpyBackend refused non-loopback address {host}")
        return await self._real.connect_tcp(
            host, port, timeout=timeout, local_address=local_address, socket_options=socket_options
        )

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise AssertionError("unix sockets must never be used")

    async def sleep(self, seconds):
        await self._real.sleep(seconds)


def free_port() -> int:
    """A local port with nothing listening on it (for connection-refused tests)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

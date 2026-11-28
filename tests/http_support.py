"""Test infrastructure for the HTTP client. Everything here is local-only.

* LocalTestServer: a real HTTP server bound to 127.0.0.1 on a random port,
  with routes that misbehave on purpose (slow, huge, dripping, redirecting).
* FakeResolver: a scripted DNS resolver (can "rebind" between calls).
* SpyBackend: wraps the real socket layer and records every address it is
  asked to connect to, so tests can prove WHERE connections went.
"""

import gzip
import html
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
        self.bodies: list[bytes] = []  # exact bodies sent by reflection routes
        self.reflect_once_hits = 0
        self.hits: dict[str, int] = {}
        # SQL error simulation on /rest/products/search (set per test).
        self.sql_behavior: str | None = None
        self.sql_quote_hits = 0
        # Per-test static pages: {path: (status, content_type, body_str)}.
        # Checked before the built-in routes; empty by default.
        self.site: dict[str, tuple[int, str, str]] = {}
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

        def _send_recorded(self, status, text, headers):
            """Send a text body and record the exact bytes (for hash checks)."""
            body = text.encode("utf-8")
            with server._lock:
                server.bodies.append(body)
            return self._send(status, body, headers)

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

            if path in server.site:
                status, content_type, text = server.site[path]
                return self._send(status, text.encode("utf-8"), {"Content-Type": content_type})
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

            # ---- reflection routes (Milestone 5). `q` is reflected per route.
            value = q.get("q", "")
            html_type = {"Content-Type": "text/html; charset=utf-8"}
            reflect_pages = {
                "/reflect": lambda v: f"<html><body><p>Results for: {v}</p></body></html>",
                "/reflect-encoded": lambda v: f"<html><body><p>Results for: {html.escape(v, quote=True)}</p></body></html>",
                "/no-reflect": lambda v: "<html><body><p>No results.</p></body></html>",
                "/reflect-other": lambda v: f"<html><body><p>{html.escape(q.get('other', ''))}</p></body></html>",
            }
            if path in reflect_pages:
                return self._send_recorded(200, reflect_pages[path](value), html_type)
            if path == "/reflect-json":
                return self._send_recorded(200, '{"q": "' + value + '"}', {"Content-Type": "application/json"})
            if path == "/reflect-text":
                return self._send_recorded(200, f"you sent {value}", {"Content-Type": "text/plain"})
            if path == "/reflect-bad-charset":
                return self._send_recorded(200, f"<p>{value}</p>", {"Content-Type": "text/html; charset=bogus-xyz"})
            if path == "/reflect-once":
                with server._lock:
                    server.reflect_once_hits += 1
                    first = server.reflect_once_hits == 1
                page = f"<p>{value}</p>" if first else "<p>nothing</p>"
                return self._send_recorded(200, page, html_type)
            if path == "/reflect-404":
                return self._send_recorded(404, f"<p>Not found: {value}</p>", html_type)
            if path in ("/reflect-200-then-500", "/reflect-500-then-200", "/reflect-201"):
                with server._lock:
                    server.hits[path] = server.hits.get(path, 0) + 1
                    hit = server.hits[path]
                status = {"/reflect-200-then-500": 200 if hit == 1 else 500,
                          "/reflect-500-then-200": 500 if hit == 1 else 200,
                          "/reflect-201": 201}[path]
                return self._send_recorded(status, f"<p>Results for: {value}</p>", html_type)
            if path == "/reflect-secrets":
                # Decoys NEAR the reflection (must be redacted in the excerpt)
                # and one value FAR from it (must be outside the excerpt).
                page = (
                    "<html><body>" + "FARAWAYVALUE " + ("filler text " * 40)
                    + '<form><input name="csrf" value="9f86d081884c7d659a2feaa0c55ad015">'
                    + '<a href="/reset/ab12cd34ef56gh78">reset</a> '
                    + '<a href="http://h/x?token=DECOYTOKEN1">x</a> '
                    + "contact: victim.person@example.test "
                    + f"<p>Results for: {value}</p>"
                    + " api key AKIAABCDEFGH12345678 </form>"
                    + ("more filler " * 40) + "</body></html>"
                )
                return self._send_recorded(200, page, html_type)

            # ---- SQL error simulation on the ALLOWLISTED search endpoint.
            # `server.sql_behavior` (set per test) decides how a quote is handled.
            if path == "/rest/products/search":
                behavior = server.sql_behavior
                has_quote = "'" in value
                odd_quote = value.count("'") % 2 == 1
                signature = f'SQLITE_ERROR: unrecognized token: "{value}"'
                clean = "results for your search"
                if behavior == "signal":  # lone quote breaks the query; doubled quote is clean
                    return self._send_recorded(500 if odd_quote else 200,
                                               signature if odd_quote else clean, html_type)
                if behavior == "any_quote":  # control (doubled) ALSO errors -> not injection-specific
                    return self._send_recorded(500 if has_quote else 200,
                                               signature if has_quote else clean, html_type)
                if behavior == "generic":  # a non-SQL server error (no signature)
                    return self._send_recorded(500, "Internal Server Error", html_type)
                if behavior == "always_error":  # even the baseline errors with a signature
                    return self._send_recorded(500, signature, html_type)
                if behavior == "no_reproduce":  # signature only on the FIRST quoted probe
                    if odd_quote:
                        server.sql_quote_hits += 1
                        if server.sql_quote_hits == 1:
                            return self._send_recorded(500, signature, html_type)
                    return self._send_recorded(200, clean, html_type)
                return self._send_recorded(200, clean, html_type)  # "clean"/default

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

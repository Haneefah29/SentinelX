"""TLS certificate verification can never be disabled in production clients.

Static checks prove there is no switch to turn verification off; a live
check against a local HTTPS server with a self-signed certificate proves
verification is actually enforced. The certificate is generated per test
run into a temporary folder (never committed) with the `openssl` CLI.
"""

import asyncio
import inspect
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.api.services import Services
from src.config import Settings
from src.orchestrator.gate import NetworkGate
from src.tools.http.backend import PinnedTransport
from src.tools.http.client import SafeHttpClient

# ------------------------------------------------------------ no off switch


@pytest.mark.parametrize(
    "func",
    [SafeHttpClient.__init__, Services.open_assessment, NetworkGate.open_assessment,
     PinnedTransport.__init__],
)
def test_no_tls_parameter_exists(func):
    params = set(inspect.signature(func).parameters)
    assert not {"verify", "verify_tls", "ssl_context", "cert", "trust_env"} & params
    # no arbitrary pass-through options either
    assert not any(p.kind is inspect.Parameter.VAR_KEYWORD
                   for p in inspect.signature(func).parameters.values())


@pytest.mark.parametrize("func", [Services.open_assessment, NetworkGate.open_assessment])
def test_assessment_entry_point_takes_only_the_target(func):
    """No caller-controlled networking components (resolver, backend, TLS...)."""
    assert list(inspect.signature(func).parameters) == ["self", "target"]


def test_constructor_and_service_reject_verify_arguments(make_env):
    services, target = make_env()
    with pytest.raises(TypeError):
        services.open_assessment(target, verify_tls=False)
    with pytest.raises(TypeError):
        SafeHttpClient(target, services.policy, services.kill_switch, services.audit,
                       services.limits, services.destinations, verify_tls=False)


def test_settings_have_no_tls_switch(tmp_path):
    """Unknown settings are ignored, and none of them reach the TLS context."""
    settings = Settings(audit_log_path=str(tmp_path / "a.jsonl"), verify_tls=False, ssl_verify=False)
    assert not any("verify" in name or "ssl" in name or "tls" in name
                   for name in Settings.model_fields)
    assert not hasattr(settings, "verify_tls")


def _context_of(services, target) -> ssl.SSLContext:
    async def go():
        async with services.open_assessment(target) as session:
            return session._client.transport.ssl_context

    return asyncio.run(go())


def test_production_context_verifies_certificates_and_hostnames(make_env):
    services, target = make_env()
    context = _context_of(services, target)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_environment_variables_cannot_change_trust(make_env, monkeypatch, tmp_path):
    bogus = tmp_path / "not-a-ca.pem"
    bogus.write_text("not a certificate")
    monkeypatch.setenv("SSL_CERT_FILE", str(bogus))
    monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
    services, target = make_env()
    context = _context_of(services, target)  # would raise if the bogus file were loaded
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


# ------------------------------------------------------------ live check


@pytest.fixture
def self_signed_https_server(tmp_path):
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl CLI not available to generate a throwaway test certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost"],
        check=True, capture_output=True,
    )
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.handle_error = lambda *a: None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    yield httpd.server_address[1], received
    httpd.shutdown()
    httpd.server_close()


def test_self_signed_certificate_is_rejected(make_env, self_signed_https_server):
    port, received = self_signed_https_server
    services, _ = make_env(extra_ports=(port,), max_retries=0)
    target = services.targets.register(
        name="tls", base_url=f"https://localhost:{port}/", authorisation_confirmed=True
    )

    async def go():
        async with services.open_assessment(target) as session:
            return await session.http.request("GET", f"https://localhost:{port}/secret")

    result = asyncio.run(go())
    assert result.outcome == "failed" and result.code == "connect_failed"
    assert "CERTIFICATE_VERIFY_FAILED" in result.message
    assert received == []  # no HTTP request was ever sent over the unverified connection

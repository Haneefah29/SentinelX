"""Shared test fixtures.

Every test gets brand-new safety services and its own temporary audit log,
so tests are independent and never write to the real `traces/` folder.
Nothing here makes network requests.
"""

import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.api.services import build_services
from src.config import Settings
from src.security.limits import RequestBudget


@pytest.fixture
def settings(tmp_path):
    return Settings(
        audit_log_path=str(tmp_path / "audit.jsonl"),
        allowed_target_hosts="localhost,127.0.0.1",
        allowed_target_ports="3000",
        max_redirects=3,
    )


@pytest.fixture
def services(settings):
    return build_services(settings)


@pytest.fixture
def client(settings):
    # base_url sets the Host header. TestClient's default ("testserver") is
    # rejected by the Host allowlist, which is exactly what we want.
    return TestClient(create_app(settings), base_url="http://localhost:8000")


@pytest.fixture
def local_target(services):
    """A registered target: http://localhost:3000/ with default methods."""
    return services.targets.register(
        name="Local Juice Shop",
        base_url="http://localhost:3000/",
        authorisation_confirmed=True,
    )


@pytest.fixture
def budget():
    return RequestBudget(max_requests=100)


# ---------------------------------------------------------------- HTTP client


@pytest.fixture
def local_server():
    """A real HTTP server on 127.0.0.1 (random port). Never reachable remotely."""
    from tests.http_support import LocalTestServer

    server = LocalTestServer()
    yield server
    server.close()


@pytest.fixture
def make_env(tmp_path, local_server):
    """Factory: build fresh services + a target pointing at the local server.

    Limits default to small values so tests run fast; override per test,
    e.g. make_env(max_concurrent_requests=1, methods=["GET", "POST"]).
    """
    from tests.http_support import free_port

    def factory(*, methods=None, extra_ports=(), base_path="/", **overrides):
        values = dict(
            audit_log_path=str(tmp_path / "audit.jsonl"),
            allowed_target_hosts="localhost,127.0.0.1,rebind.test",
            allowed_target_ports=",".join(str(p) for p in (local_server.port, *extra_ports)),
            request_timeout_seconds=5,
            max_concurrent_requests=2,
            max_response_bytes=4096,
            max_redirects=3,
            max_retries=1,
            max_requests_per_assessment=50,
        )
        values.update(overrides)
        services = build_services(Settings(**values))
        target = services.targets.register(
            name="local test server",
            base_url=f"http://localhost:{local_server.port}{base_path}",
            authorisation_confirmed=True,
            allowed_methods=methods,
        )
        return services, target

    factory.free_port = free_port
    return factory

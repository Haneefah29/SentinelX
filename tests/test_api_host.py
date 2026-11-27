"""Host-header allowlist: protects the local API against DNS rebinding.

A web page using DNS rebinding makes the browser send requests to
127.0.0.1:8000 while the Host header still carries the attacker's domain.
Those requests must be rejected before any route (e.g. kill-switch reset) runs.
"""

import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.config import Settings


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "localhost:8000",
        "127.0.0.1",
        "127.0.0.1:8000",
        "127.0.0.1:5173",  # what the Vite dev proxy forwards from the browser
        "localhost:5173",
    ],
)
def test_local_host_headers_accepted(client, host):
    response = client.get("/api/health", headers={"host": host})
    assert response.status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "attacker.example",
        "attacker.example:8000",
        "localhost.attacker.example",
        "127.0.0.1.nip.io:8000",
        "evil-localhost:8000",
        "0.0.0.0:8000",
        "192.168.1.10:8000",
        "[::1]:8000",  # not on the documented allowlist
        "",
    ],
)
def test_foreign_host_headers_rejected(client, host):
    response = client.get("/api/health", headers={"host": host})
    assert response.status_code == 400


def test_default_testclient_host_is_rejected(settings):
    """TestClient's default Host 'testserver' is not on the allowlist."""
    plain = TestClient(create_app(settings))
    assert plain.get("/api/health").status_code == 400


def test_rebinding_request_cannot_reset_kill_switch(client):
    client.post("/api/safety/kill-switch", json={"reason": "stop"})

    attack = client.post(
        "/api/safety/kill-switch/reset",
        json={"reason": "rebinding attack"},
        headers={"host": "attacker.example:8000"},
    )

    assert attack.status_code == 400
    assert client.get("/api/safety/status").json()["kill_switch"]["active"] is True


def test_rebinding_request_cannot_register_target(client):
    attack = client.post(
        "/api/targets",
        json={"name": "x", "base_url": "http://localhost:3000/", "authorisation_confirmed": True},
        headers={"host": "attacker.example"},
    )
    assert attack.status_code == 400
    assert client.get("/api/targets").json() == []


@pytest.mark.parametrize("bad", ["*", "*.example.com", "::1", "[::1]", " , "])
def test_unsafe_api_host_config_refused_at_startup(tmp_path, bad):
    settings = Settings(audit_log_path=str(tmp_path / "a.jsonl"), api_allowed_hosts=bad)
    with pytest.raises(ValueError):
        create_app(settings)

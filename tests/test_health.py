"""Tests for the backend health endpoint.

TestClient calls the FastAPI app in-process, so no server needs to be
running and no network traffic leaves the machine.
"""

from fastapi.testclient import TestClient

from src.api.main import app

client = TestClient(app)


def test_health_returns_ok():
    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "SentinelX"
    assert "version" in body
    assert "timestamp" in body


def test_unknown_route_returns_404():
    response = client.get("/api/does-not-exist")

    assert response.status_code == 404

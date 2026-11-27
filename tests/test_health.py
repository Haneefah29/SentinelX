"""Tests for the backend health endpoint.

TestClient calls the FastAPI app in-process, so no server needs to be
running and no network traffic leaves the machine. The `client` fixture
comes from conftest.py.
"""


def test_health_returns_ok(client):
    response = client.get("/api/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "SentinelX"
    assert "version" in body
    assert "timestamp" in body


def test_unknown_route_returns_404(client):
    response = client.get("/api/does-not-exist")

    assert response.status_code == 404


def test_module_level_app_still_importable():
    """The Uvicorn entry point `src.api.main:app` must keep working."""
    from src.api.main import app

    assert app.title == "SentinelX"

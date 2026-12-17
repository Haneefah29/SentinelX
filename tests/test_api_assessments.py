"""Assessment API endpoints (fake Claude client; local test server only)."""

import json
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from src.agent import model_client as M
from src.api.main import create_app
from src.api.services import build_services
from src.config import Settings
from src.orchestrator.gate import NetworkSeams
from tests.http_support import FakeResolver, SpyBackend


@pytest.fixture(autouse=True)
def no_real_client(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a real Claude client must never be constructed in tests")

    monkeypatch.setattr(M.anthropic, "AsyncAnthropic", refuse)


class FakeClaude:
    def __init__(self):
        self.calls = []
        self.messages = self

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(stop_reason="end_turn", usage=SimpleNamespace(input_tokens=1, output_tokens=1),
                               content=[SimpleNamespace(type="text", text='{"proposals": []}')])


@pytest.fixture
def api(tmp_path, local_server):
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"), allowed_target_hosts="localhost",
                        allowed_target_ports=str(local_server.port), _env_file=None)
    app = create_app(settings)
    fake = FakeClaude()
    # Tests replace the services with network seams and a fake model client.
    app.state.services = build_services(
        settings, model_client=fake,
        network_seams=NetworkSeams(resolver=FakeResolver({"localhost": [["127.0.0.1"]]}),
                                   network_backend=SpyBackend()))
    local_server.site = {"/": (200, "text/html", '<a href="/reflect?q=1">x</a>')}
    with TestClient(app, base_url="http://127.0.0.1") as client:
        yield client, fake, local_server


def register(client, local_server):
    response = client.post("/api/targets", json={
        "name": "local", "base_url": f"http://localhost:{local_server.port}/", "authorisation_confirmed": True})
    assert response.status_code == 201
    return response.json()["id"]


def wait_finished(client, run_id, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        run = client.get(f"/api/assessments/{run_id}").json()
        if run["status"] != "running":
            return run
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_full_run_through_the_api(api):
    client, fake, local_server = api
    target_id = register(client, local_server)
    started = client.post("/api/assessments", json={"target_id": target_id})
    assert started.status_code == 202 and started.json()["status"] == "running"
    run = wait_finished(client, started.json()["run_id"])
    assert run["status"] == "completed"
    assert client.get("/api/assessments/current").json()["run"]["run_id"] == run["run_id"]
    report = client.get(f"/api/assessments/{run['run_id']}/report")
    assert report.status_code == 200 and report.json()["ai_selection"]["outcome"] == "ok"
    assert len(fake.calls) == 1


def test_recon_only_via_api_makes_no_model_call(api):
    client, fake, local_server = api
    target_id = register(client, local_server)
    started = client.post("/api/assessments", json={"target_id": target_id, "mode": "recon_only"})
    assert started.status_code == 202 and started.json()["mode"] == "recon_only"
    run = wait_finished(client, started.json()["run_id"])
    assert run["status"] == "completed" and run["reason"] == "completed_recon_only" and run["mode"] == "recon_only"
    report = client.get(f"/api/assessments/{run['run_id']}/report").json()
    assert report["mode"] == "recon_only" and report["verification_performed"] is False
    assert report["findings"] == []
    assert fake.calls == []  # no model call in recon-only


def test_invalid_mode_is_422(api):
    client, _, local_server = api
    target_id = register(client, local_server)
    assert client.post("/api/assessments", json={"target_id": target_id, "mode": "bogus"}).status_code == 422


def test_default_mode_is_full(api):
    client, _, local_server = api
    target_id = register(client, local_server)
    started = client.post("/api/assessments", json={"target_id": target_id})
    assert started.json()["mode"] == "full"
    run = wait_finished(client, started.json()["run_id"])
    assert run["mode"] == "full"
    assert client.get(f"/api/assessments/{run['run_id']}/report").json()["verification_performed"] is True


def test_default_strategy_is_ai(api):
    client, _, local_server = api
    target_id = register(client, local_server)
    started = client.post("/api/assessments", json={"target_id": target_id})
    assert started.json()["strategy"] == "ai"


def test_invalid_strategy_is_422(api):
    client, _, local_server = api
    target_id = register(client, local_server)
    assert client.post("/api/assessments",
                       json={"target_id": target_id, "strategy": "bogus"}).status_code == 422


def test_deterministic_strategy_via_api_makes_no_model_call(api):
    client, fake, local_server = api
    # Link to the allowlisted endpoint so the deterministic selector has an
    # eligible candidate; the server simulates it (no live Juice Shop).
    local_server.site = {"/": (200, "text/html", '<a href="/rest/products/search?q=1">s</a>')}
    local_server.sql_behavior = "clean"
    target_id = register(client, local_server)
    started = client.post("/api/assessments", json={"target_id": target_id, "strategy": "deterministic"})
    assert started.status_code == 202 and started.json()["strategy"] == "deterministic"
    run = wait_finished(client, started.json()["run_id"])
    assert run["status"] == "completed" and run["strategy"] == "deterministic"
    report = client.get(f"/api/assessments/{run['run_id']}/report").json()
    assert report["verification_performed"] is True
    assert fake.calls == []  # deterministic strategy never calls the model


def test_unknown_target_is_404(api):
    client, _, _ = api
    response = client.post("/api/assessments", json={"target_id": "nope"})
    assert response.status_code == 404 and response.json()["detail"]["code"] == "target_not_found"


def test_kill_switch_active_is_409(api):
    client, _, local_server = api
    target_id = register(client, local_server)
    client.post("/api/safety/kill-switch", json={"reason": "stop"})
    response = client.post("/api/assessments", json={"target_id": target_id})
    assert response.status_code == 409 and response.json()["detail"]["code"] == "kill_switch_active"


def test_unknown_run_and_empty_current(api):
    client, _, _ = api
    assert client.get("/api/assessments/current").json() == {"run": None}
    assert client.get("/api/assessments/missing").status_code == 404
    assert client.get("/api/assessments/missing/report").status_code == 404


def test_validation_errors(api):
    client, _, _ = api
    assert client.post("/api/assessments", json={}).status_code == 422
    assert client.post("/api/assessments", json={"target_id": ""}).status_code == 422


def test_api_responses_never_contain_the_key(api, monkeypatch):
    client, _, local_server = api
    target_id = register(client, local_server)
    run = wait_finished(client, client.post("/api/assessments", json={"target_id": target_id}).json()["run_id"])
    blob = json.dumps(client.get(f"/api/assessments/{run['run_id']}/report").json())
    blob += json.dumps(client.get("/api/safety/status").json())
    assert "ANTHROPIC" not in blob and "sk-" not in blob

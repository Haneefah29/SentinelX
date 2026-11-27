"""API-level tests for targets, scope checks, kill switch and audit.

All in-process via TestClient: no server, no network, no target contacted.
"""

LOCAL = {"name": "Juice Shop", "base_url": "http://localhost:3000/", "authorisation_confirmed": True}


def test_register_and_fetch_target(client):
    created = client.post("/api/targets", json=LOCAL)
    assert created.status_code == 201
    target = created.json()
    assert target["allowed_hosts"] == ["localhost"]

    assert client.get(f"/api/targets/{target['id']}").json() == target
    assert client.get("/api/targets").json() == [target]


def test_rejected_registration_returns_reason_code(client):
    response = client.post("/api/targets", json={**LOCAL, "base_url": "http://evil.example:3000/"})

    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "host_not_permitted"


def test_authorisation_field_is_required(client):
    body = {k: v for k, v in LOCAL.items() if k != "authorisation_confirmed"}
    assert client.post("/api/targets", json=body).status_code == 422


def test_unknown_target_404(client):
    assert client.get("/api/targets/nope").status_code == 404
    assert client.post("/api/targets/nope/scope-check", json={"url": "http://x/"}).status_code == 404


def test_scope_check_and_kill_switch_flow(client):
    target_id = client.post("/api/targets", json=LOCAL).json()["id"]
    check = lambda url: client.post(  # noqa: E731
        f"/api/targets/{target_id}/scope-check", json={"url": url}
    ).json()

    assert check("http://localhost:3000/#/search")["allowed"] is True
    assert check("http://localhost.evil.example:3000/")["code"] == "host_out_of_scope"

    stop = client.post("/api/safety/kill-switch", json={"reason": "demo stop"})
    assert stop.status_code == 200
    assert stop.json()["kill_switch"]["active"] is True

    # Even an in-scope URL is now denied.
    assert check("http://localhost:3000/")["code"] == "kill_switch_active"

    client.post("/api/safety/kill-switch/reset", json={"reason": "resume"})
    assert check("http://localhost:3000/")["allowed"] is True


def test_safety_status(client):
    status = client.get("/api/safety/status").json()

    assert status["kill_switch"]["active"] is False
    assert status["limits"]["max_redirects"] == 3
    assert status["operator_allowlist"] == {"hosts": ["127.0.0.1", "localhost"], "ports": [3000]}


def test_audit_endpoint_records_events(client):
    client.post("/api/targets", json=LOCAL)
    client.post("/api/safety/kill-switch", json={"reason": "x"})

    events = client.get("/api/audit").json()
    assert [e["event_type"] for e in events] == ["target_registered", "kill_switch_activated"]


def test_kill_switch_requires_reason(client):
    assert client.post("/api/safety/kill-switch", json={}).status_code == 422

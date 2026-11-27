"""Policy engine: scope enforcement, redirects, budget and fail-closed audit."""

import json
import threading
import typing

import pytest

from src.monitoring.audit import AuditLog
from src.security.kill_switch import KillSwitch
from src.security.limits import RequestBudget
from src.security.policy import PolicyEngine
from src.security.targets import Target

BASE = "http://localhost:3000"

# ------------------------------------------------------------ scope checks


def test_in_scope_request_allowed(services, local_target, budget):
    decision = services.policy.authorise_request(local_target, "GET", f"{BASE}/rest/products", budget)

    assert decision.allowed
    assert decision.url == "http://localhost:3000/rest/products"
    assert budget.used == 1


@pytest.mark.parametrize(
    "method, url, code",
    [
        ("POST", f"{BASE}/login", "method_not_allowed"),  # not opted in
        ("DELETE", f"{BASE}/", "method_not_allowed"),
        ("GET", "http://127.0.0.1:3000/", "host_out_of_scope"),  # not registered
        ("GET", "http://evil.example:3000/", "host_out_of_scope"),
        ("GET", "http://localhost.evil.example:3000/", "host_out_of_scope"),
        ("GET", "http://localhost:3001/", "port_out_of_scope"),
        ("GET", "http://localhost/", "port_out_of_scope"),
        ("GET", "https://localhost:3000/", "scheme_out_of_scope"),
        ("GET", "http://localhost:3000@evil.example/", "credentials_in_url"),
        ("GET", "file:///etc/passwd", "unsupported_scheme"),
        ("GET", "/relative", "unsupported_scheme"),
        ("GET", None, "not_a_string"),
    ],
)
def test_out_of_scope_requests_denied(services, local_target, budget, method, url, code):
    decision = services.policy.authorise_request(local_target, method, url, budget)

    assert not decision.allowed
    assert decision.code == code
    assert budget.used == 0  # denied requests do not consume budget


@pytest.mark.parametrize(
    "path, allowed",
    [
        ("/rest", True),
        ("/rest/products/1", True),
        ("/restricted", False),
        ("/admin", False),
        ("/rest/../admin", False),  # resolved to /admin before checking
        ("/rest/./x/../../ftp", False),
        # Regression (review finding 2): these were ALLOWED before the fix
        ("/rest/..;/admin", False),
        ("/rest/%252e%252e/admin", False),
        ("/rest/..%3b/admin", False),
    ],
)
def test_path_prefix_enforced(services, budget, path, allowed):
    target = services.targets.register(
        name="api only", base_url=f"{BASE}/rest", authorisation_confirmed=True
    )
    decision = services.policy.authorise_request(target, "GET", BASE + path, budget)
    assert decision.allowed is allowed


# ------------------------------------------------------------ redirects


@pytest.mark.parametrize(
    "location, allowed, code",
    [
        ("/login", True, "allowed"),
        ("../profile", True, "allowed"),
        (f"{BASE}/home", True, "allowed"),
        ("http://evil.example/", False, "host_out_of_scope"),
        ("//evil.example/steal", False, "host_out_of_scope"),  # scheme-relative
        ("http://localhost:3000@evil.example/", False, "credentials_in_url"),
        ("http://localhost:8000/api/safety/kill-switch/reset", False, "port_out_of_scope"),
        ("https://localhost:3000/", False, "scheme_out_of_scope"),
        ("http://169.254.169.254/latest/meta-data", False, "host_out_of_scope"),
        ("/\nSet-Cookie: x", False, "invalid_characters"),
        ("\\\\evil.example", False, "invalid_characters"),
        ("", False, "malformed"),
        ("..;/admin", False, "ambiguous_path_encoding"),
        ("/%252e%252e/admin", False, "ambiguous_path_encoding"),
    ],
)
def test_redirect_revalidation(services, local_target, budget, location, allowed, code):
    decision = services.policy.authorise_redirect(
        local_target, f"{BASE}/start/page", location, redirects_followed=0, budget=budget
    )
    assert decision.allowed is allowed
    assert decision.code == code


@pytest.mark.parametrize(
    "current_url",
    [
        "http://[::1",  # raised ValueError before the fix (review finding 4)
        None,
        12345,
        "not a url",
        "/relative/only",
        "http://bob:pw@localhost:3000/",
    ],
)
def test_malformed_current_url_is_an_audited_denial(services, local_target, budget, current_url):
    decision = services.policy.authorise_redirect(local_target, current_url, "/next", 0, budget)

    assert not decision.allowed
    assert decision.code == "malformed_current_url"
    assert budget.used == 0
    last = services.audit.recent(1)[0]
    assert last["event_type"] == "policy_decision"
    assert last["details"]["code"] == "malformed_current_url"


def test_redirect_limit(services, local_target, budget):
    decision = services.policy.authorise_redirect(
        local_target, f"{BASE}/", "/next", redirects_followed=3, budget=budget
    )
    assert not decision.allowed
    assert decision.code == "too_many_redirects"


# ------------------------------------------------------------ budget


def test_request_budget_exhausted(services, local_target):
    budget = RequestBudget(max_requests=2)
    results = [
        services.policy.authorise_request(local_target, "GET", f"{BASE}/", budget).code
        for _ in range(3)
    ]
    assert results == ["allowed", "allowed", "request_budget_exhausted"]


def test_concurrent_decisions_cannot_exceed_budget(services, local_target):
    """Many threads racing for the last requests must never overshoot.

    A Barrier releases all threads at the same moment to maximise contention.
    The expected outcome is exact regardless of scheduling, so the test is
    reproducible: allowed == budget, every other decision is a budget denial.
    """
    threads_count, calls_per_thread, limit = 32, 50, 500
    budget = RequestBudget(max_requests=limit)
    barrier = threading.Barrier(threads_count)
    codes: list[str] = []
    codes_lock = threading.Lock()

    def worker():
        barrier.wait()
        local = [
            services.policy.authorise_request(local_target, "GET", f"{BASE}/", budget).code
            for _ in range(calls_per_thread)
        ]
        with codes_lock:
            codes.extend(local)

    threads = [threading.Thread(target=worker) for _ in range(threads_count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(codes) == threads_count * calls_per_thread
    assert codes.count("allowed") == limit
    assert codes.count("request_budget_exhausted") == len(codes) - limit
    assert budget.used == limit
    assert budget.remaining == 0


def test_concurrent_redirect_and_request_share_one_budget(services, local_target):
    budget = RequestBudget(max_requests=100)
    barrier = threading.Barrier(20)
    allowed = []
    lock = threading.Lock()

    def worker(i):
        barrier.wait()
        for _ in range(20):
            if i % 2:
                d = services.policy.authorise_request(local_target, "GET", f"{BASE}/", budget)
            else:
                d = services.policy.authorise_redirect(local_target, f"{BASE}/", "/x", 0, budget)
            if d.allowed:
                with lock:
                    allowed.append(1)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(allowed) == 100


# ------------------------------------------------------------ public surface


def test_evaluate_is_private(services):
    """Only audited, budget-enforcing methods are public (review finding 3)."""
    public = {name for name in dir(services.policy) if not name.startswith("_")}
    assert public == {"authorise_request", "authorise_redirect", "check_scope", "limits"}


def test_scope_check_is_marked_dry_run_and_uses_no_budget(services, local_target, budget):
    dry = services.policy.check_scope(local_target, "GET", f"{BASE}/")
    real = services.policy.authorise_request(local_target, "GET", f"{BASE}/", budget)

    assert dry.allowed and dry.dry_run is True
    assert real.allowed and real.dry_run is False
    assert budget.used == 1  # only the real request counted


def test_type_hints_resolve():
    """Regression (review finding 5): `list` must not be shadowed."""
    from src.security.targets import TargetRegistry

    hints = typing.get_type_hints(TargetRegistry.register)
    assert hints["additional_hosts"] == list[str] | None
    assert typing.get_type_hints(TargetRegistry.all)["return"] == list[Target]
    typing.get_type_hints(PolicyEngine.authorise_redirect)


# ------------------------------------------------------------ kill switch


def test_kill_switch_blocks_in_scope_actions(services, local_target, budget):
    services.kill_switch.activate("test stop")

    for decision in (
        services.policy.authorise_request(local_target, "GET", f"{BASE}/", budget),
        services.policy.check_scope(local_target, "GET", f"{BASE}/"),
        services.policy.authorise_redirect(local_target, f"{BASE}/", "/x", 0, budget),
    ):
        assert not decision.allowed
        assert decision.code == "kill_switch_active"
    assert budget.used == 0


# ------------------------------------------------------------ audit


def test_decisions_are_audited_with_credentials_redacted(services, local_target, budget, settings):
    services.policy.authorise_request(local_target, "GET", "http://bob:hunter2@localhost:3000/", budget)

    with open(settings.audit_log_path, encoding="utf-8") as fh:
        lines = [json.loads(line) for line in fh]
    decision_event = lines[-1]
    assert decision_event["event_type"] == "policy_decision"
    assert decision_event["details"]["code"] == "credentials_in_url"
    assert "hunter2" not in json.dumps(lines)


def test_fail_closed_when_audit_cannot_be_written(tmp_path, services, local_target, budget):
    # Point the audit log at a DIRECTORY so writing fails.
    broken_audit = AuditLog(tmp_path)
    policy = PolicyEngine(KillSwitch(broken_audit), broken_audit, _limits(), services.targets)

    kill_switch = policy._kill_switch
    decision = policy.authorise_request(local_target, "GET", f"{BASE}/", budget)

    assert not decision.allowed
    assert decision.code == "audit_unavailable"
    # An unrecordable decision also stops everything else.
    assert kill_switch.is_active
    assert "Audit log unavailable" in kill_switch.reason


def _limits():
    from src.config import Settings
    from src.security.limits import RequestLimits

    return RequestLimits.from_settings(Settings())

"""Static boundary of src/agent/: the agent layer proposes and schedules;
it never touches the network, the HTTP client, gate internals, audit
redaction internals, verification internals, the filesystem, or anything
that resets or reconfigures safety controls."""

import ast
from pathlib import Path

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent / "src" / "agent"
AGENT_FILES = sorted(AGENT_DIR.glob("*.py"))

FORBIDDEN_MODULES = {
    "httpx", "httpcore", "socket", "ssl", "requests", "aiohttp", "urllib.request", "http.client",
    "src.tools.http.client", "src.tools.http.backend", "src.orchestrator.token",
    "src.verification.reflection", "src.verification.evidence", "src.verification.catalogue",
    "subprocess", "os", "shutil", "pathlib", "tempfile", "io", "glob", "pickle", "importlib",
}
# Exactly which names the agent may import from sensitive modules.
ALLOWED_FROM = {
    "src.orchestrator.gate": {"AssessmentSession", "active_assessment", "emergency_stop_status"},
    "src.monitoring.audit": {"AuditError", "AuditLog"},
    "src.security.kill_switch": {"KillSwitch"},
    "src.security.policy": {"PolicyEngine"},
    "src.security.targets": {"TargetRegistry"},
    "src.verification.findings": {"dedup_key"},
    "src.verification.observations": {"ObservationRejected", "normalise_observation"},
    "src.verification.engine": {"VerificationEngine"},
    "src.verification.models": {"Observation", "EngineOutcome", "FindingAction"},
    # Milestone 7: the only names the agent may use from reconnaissance.
    "src.tools.reconnaissance.recon": {"Candidate"},
}
# The ONLY src.tools module the agent may import (reconnaissance data type).
ALLOWED_TOOLS_MODULES = {"src.tools.reconnaissance.recon"}
# The ONLY agent module allowed to import the Claude SDK.
SDK_MODULE_OWNER = "model_client.py"
FORBIDDEN_ATTRIBUTES = {
    "http", "_client", "request", "reset", "register", "_set_state", "_records", "_failed_closed",
    "fail_closed", "commit", "add_history", "reserve", "_live_token", "check", "authorise",
    "authorise_redirect",
}
FORBIDDEN_NAMES = {
    "SafeHttpClient", "NetworkGate", "open_assessment", "reset_emergency_stop",
    "designate_emergency_reset_authority", "_reset_process_state_for_tests", "eval", "exec",
    "compile", "open", "__import__", "verify_reflected_input", "capture_evidence",
}


def _tree(path):
    return ast.parse(path.read_text(encoding="utf-8"))


def test_agent_package_exists():
    assert {p.name for p in AGENT_FILES} >= {"__init__.py", "proposals.py", "runner.py",
                                              "envelope.py", "model_client.py", "selection.py"}


def test_model_client_uses_the_fixed_model_and_no_fallback_or_retries():
    from src.agent import model_client

    source = (AGENT_DIR / "model_client.py").read_text(encoding="utf-8")
    assert model_client.MODEL == "claude-sonnet-5-5"
    assert model_client.MAX_MODEL_CALLS_PER_ASSESSMENT == 1
    assert "max_retries=0" in source
    for forbidden in ("fallbacks", "server-side-fallback", "betas", "with_options", "max_retries=1",
                      "max_retries=2"):
        assert forbidden not in source, forbidden


@pytest.mark.parametrize("path", AGENT_FILES, ids=lambda p: p.name)
def test_agent_imports_only_approved_modules_and_names(path):
    for node in ast.walk(_tree(path)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in FORBIDDEN_MODULES, f"{path.name}: import {alias.name}"
                assert not alias.name.startswith("src."), f"{path.name}: use 'from ... import'"
                if alias.name.split(".")[0] == "anthropic":
                    assert path.name == SDK_MODULE_OWNER, f"{path.name}: imports the Claude SDK"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in FORBIDDEN_MODULES, f"{path.name}: from {node.module}"
            assert node.module.split(".")[0] != "anthropic", f"{path.name}: from {node.module}"
            if node.module.startswith("src.tools"):
                assert node.module in ALLOWED_TOOLS_MODULES, f"{path.name}: {node.module}"
            if node.module in ALLOWED_FROM:
                extra = {a.name for a in node.names} - ALLOWED_FROM[node.module]
                assert not extra, f"{path.name}: {node.module} -> {sorted(extra)}"


@pytest.mark.parametrize("path", AGENT_FILES, ids=lambda p: p.name)
def test_agent_never_touches_network_or_safety_internals(path):
    tree = _tree(path)
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not attrs & FORBIDDEN_ATTRIBUTES, f"{path.name}: {sorted(attrs & FORBIDDEN_ATTRIBUTES)}"
    assert not names & FORBIDDEN_NAMES, f"{path.name}: {sorted(names & FORBIDDEN_NAMES)}"
    assert ".request(" not in path.read_text(encoding="utf-8")


def test_only_the_engine_executes_work():
    """The runner's single path to execution is engine.verify()."""
    tree = _tree(AGENT_DIR / "runner.py")
    awaited = [n.value for n in ast.walk(tree) if isinstance(n, ast.Await)]
    calls = [ast.unparse(a.func) for a in awaited if isinstance(a, ast.Call)]
    assert calls == ["self._engine.verify"]


def test_guard_takes_the_target_from_the_session_and_marks_source_ai():
    source = (AGENT_DIR / "proposals.py").read_text(encoding="utf-8")
    assert '"target_id": session.target.id' in source
    assert '"source": "ai"' in source
    tree = _tree(AGENT_DIR / "proposals.py")
    subscripts = {ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Subscript)}
    for key in ("method", "target_id", "payload", "severity", "headers"):
        assert f"item['{key}']" not in subscripts and f'item["{key}"]' not in subscripts


def test_limits_are_code_constants_with_the_approved_values():
    from src.agent import proposals, runner

    assert proposals.MAX_RAW_BYTES == 32 * 1024
    assert proposals.MAX_PROPOSALS_PER_BATCH == 20
    assert proposals.MAX_PROPOSALS_PER_ASSESSMENT == 100
    assert proposals.MAX_RATIONALE_LENGTH == 300
    assert runner.MAX_VERIFICATIONS_PER_RUN == 50


def test_only_the_assessment_manager_and_services_import_the_agent_package():
    """Milestone 7 wiring: exactly these two modules may use the agent layer."""
    src = AGENT_DIR.parent
    allowed = {src / "orchestrator" / "assessment.py", src / "api" / "services.py"}
    offenders = []
    for path in src.rglob("*.py"):
        if AGENT_DIR in path.parents or path in allowed:
            continue
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src.agent"):
                offenders.append(path.name)
    assert offenders == []

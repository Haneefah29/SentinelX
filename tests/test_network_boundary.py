"""Structural guards: scan the source code itself.

Python cannot make a constructor private, so these tests make the
boundaries part of the test suite instead:

* SafeHttpClient is constructed ONLY inside src/orchestrator/gate.py.
* AssessmentToken is constructed, and the gate's private `_live_token` /
  `_has_issued` are touched, ONLY inside src/orchestrator/ (gate + token).
* Network libraries (httpx, httpcore, socket, urllib.request) are imported
  ONLY under src/tools/http/, so nothing can bypass SafeHttpClient.
* The removed pre-gate entry point (create_http_client) stays removed.
"""

import ast
from pathlib import Path

from src.api.services import Services

SRC = Path(__file__).resolve().parent.parent / "src"
GATE = SRC / "orchestrator" / "gate.py"
TOKEN = SRC / "orchestrator" / "token.py"
HTTP_TOOLS = SRC / "tools" / "http"
NETWORK_MODULES = {"httpx", "httpcore", "socket", "urllib.request"}


def source_files():
    files = sorted(SRC.rglob("*.py"))
    assert files, "no source files found: wrong path?"
    return files


def calls_named(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if called == name:
                yield node.lineno


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_safe_http_client_constructed_only_in_the_gate():
    offenders = [
        f"{p.relative_to(SRC)}:{line}"
        for p in source_files() if p != GATE
        for line in calls_named(parse(p), "SafeHttpClient")
    ]
    assert offenders == []
    assert list(calls_named(parse(GATE), "SafeHttpClient")), "gate should construct it"


def test_assessment_token_constructed_only_in_the_gate():
    offenders = [
        f"{p.relative_to(SRC)}:{line}"
        for p in source_files() if p != GATE
        for line in calls_named(parse(p), "AssessmentToken")
    ]
    assert offenders == []


def test_gate_token_internals_touched_only_by_orchestrator():
    offenders = []
    for path in source_files():
        if path in (GATE, TOKEN):
            continue
        for node in ast.walk(parse(path)):
            if isinstance(node, ast.Attribute) and node.attr in ("_live_token", "_has_issued"):
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert offenders == []


def test_network_libraries_imported_only_by_the_http_tool():
    offenders = []
    for path in source_files():
        if HTTP_TOOLS in path.parents:
            continue
        for node in ast.walk(parse(path)):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            for name in names:
                if name in NETWORK_MODULES or name.split(".")[0] in {"httpx", "httpcore", "socket"}:
                    offenders.append(f"{path.relative_to(SRC)}:{node.lineno} imports {name}")
    assert offenders == []


MODEL_CLIENT = SRC / "agent" / "model_client.py"
MODEL_SDK_ROOTS = {"anthropic", "httpx2", "httpcore2", "aiohttp", "requests", "urllib3"}


def test_claude_sdk_imported_only_by_the_model_client():
    """The Claude API is a separate, documented outbound path: it may exist
    in exactly one module, which never sees the target's HTTP client."""
    offenders = []
    for path in source_files():
        for node in ast.walk(parse(path)):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                root = name.split(".")[0]
                if root in MODEL_SDK_ROOTS and not (path == MODEL_CLIENT and root == "anthropic"):
                    offenders.append(f"{path.relative_to(SRC)}:{node.lineno} imports {name}")
    assert offenders == []
    tree = parse(MODEL_CLIENT)
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not attrs & {"http", "_client_http", "request", "open_assessment"}  # never the target path


def test_test_only_reset_is_never_used_by_production_code():
    """The process-slot reset exists for tests only. Nothing under src/ may
    call or reference it (its own definition is a FunctionDef, not a use)."""
    offenders = []
    for path in source_files():
        for node in ast.walk(parse(path)):
            name = node.id if isinstance(node, ast.Name) else (
                node.attr if isinstance(node, ast.Attribute) else None)
            if name == "_reset_process_state_for_tests":
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert offenders == []


def test_process_state_touched_only_by_the_gate():
    private = {"_PROCESS_SLOT", "_PROCESS_LOCK", "_EMERGENCY_LATCH", "_LATCH_ACTIVATIONS",
               "_RESET_AUTHORITY", "_set_latch"}
    offenders = []
    for path in source_files():
        if path == GATE:
            continue
        for node in ast.walk(parse(path)):
            if isinstance(node, (ast.Name, ast.Attribute)):
                name = node.id if isinstance(node, ast.Name) else node.attr
                if name in private:
                    offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert offenders == []


def test_reset_authority_designated_only_by_the_api_app():
    main = SRC / "api" / "main.py"
    offenders = [
        f"{p.relative_to(SRC)}:{line}"
        for p in source_files() if p not in (main, GATE)
        for line in calls_named(parse(p), "designate_emergency_reset_authority")
    ]
    assert offenders == []
    assert list(calls_named(parse(main), "designate_emergency_reset_authority"))


def test_pre_gate_entry_point_is_gone():
    assert not hasattr(Services, "create_http_client")


def test_scanner_actually_finds_violations(tmp_path):
    """Self-check: the AST helpers really detect a forbidden construction."""
    bad = tmp_path / "bad.py"
    bad.write_text("from x import SafeHttpClient\nc = SafeHttpClient(1)\nimport httpx\n")
    tree = parse(bad)
    assert list(calls_named(tree, "SafeHttpClient")) == [2]
    assert any(isinstance(n, ast.Import) and n.names[0].name == "httpx" for n in ast.walk(tree))

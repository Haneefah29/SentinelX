"""Audit log redaction: secrets must never reach the audit file."""

import json

import pytest

from src.monitoring.audit import sanitise

SECRETS = ["S3cretTok", "AK-12345", "hunter2pw", "topSecretVal", "jwtVALUE", "sessVAL"]


@pytest.mark.parametrize(
    "raw, must_keep",
    [
        ("http://localhost:3000/a?token=S3cretTok&q=apple", "q=apple"),
        ("http://localhost:3000/a?api_key=AK-12345", "api_key=[REDACTED]"),
        ("http://localhost:3000/a?API-KEY=AK-12345", "API-KEY=[REDACTED]"),
        ("http://localhost:3000/login?user=bob&password=hunter2pw", "user=bob"),
        ("http://localhost:3000/a?client_secret=topSecretVal#x", "client_secret=[REDACTED]"),
        ("http://localhost:3000/cb#access_token=jwtVALUE&state=ok", "state=ok"),
        # Redaction runs to the next & # ; or whitespace, so "?x=1" is also
        # hidden here: over-redaction is the safe direction for audit logs.
        ("http://localhost:3000/a;jsessionid=sessVAL?x=1", "jsessionid=[REDACTED]"),
        ("http://localhost:3000/a?Authorization=S3cretTok", "Authorization=[REDACTED]"),
    ],
)
def test_sensitive_query_values_redacted(raw, must_keep):
    cleaned = sanitise(raw)
    assert must_keep in cleaned
    for secret in SECRETS:
        assert secret not in cleaned


def test_non_sensitive_query_untouched():
    url = "http://localhost:3000/search?q=apple&page=2"
    assert sanitise(url) == url


def test_sensitive_dict_keys_redacted():
    cleaned = sanitise({"password": "hunter2pw", "nested": {"api_key": "AK-12345"}, "ok": "fine"})
    assert cleaned == {"password": "[REDACTED]", "nested": {"api_key": "[REDACTED]"}, "ok": "fine"}


def test_secret_query_values_never_reach_audit_file(services, local_target, budget, settings):
    base = "http://localhost:3000"
    services.policy.authorise_request(local_target, "GET", f"{base}/a?token=S3cretTok", budget)
    services.policy.check_scope(local_target, "GET", f"{base}/a?api_key=AK-12345&password=hunter2pw")
    services.policy.authorise_redirect(
        local_target, f"{base}/start", "/next?secret=topSecretVal#access_token=jwtVALUE", 0, budget
    )
    # Out-of-scope URLs are logged too; their secrets must also be redacted.
    services.policy.authorise_request(local_target, "GET", "http://evil.example/?token=S3cretTok", budget)

    with open(settings.audit_log_path, encoding="utf-8") as fh:
        content = fh.read()
    events = [json.loads(line) for line in content.splitlines()]

    assert len(events) >= 5  # registration + 4 decisions
    for secret in SECRETS:
        assert secret not in content
    assert "[REDACTED]" in content

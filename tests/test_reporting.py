"""Report builder: values come from SentinelX records, displayed URLs are redacted."""

from datetime import datetime, timezone
from types import SimpleNamespace

from src.agent.model_client import ModelCallResult
from src.agent.proposals import GuardResult, ProposalRejection
from src.agent.selection import SelectionResult
from src.reporting.report import (
    AI_SELECTION_LIMITATION,
    RECON_ONLY_DISCLAIMER,
    RECON_SCOPE_LIMITATION,
    VERIFICATION_LIMITATIONS,
    build_report,
)
from src.tools.reconnaissance.recon import Candidate, ReconResult
from src.verification.findings import FindingStore

TARGET = SimpleNamespace(id="t1", name="Juice Shop (local)", base_url="http://127.0.0.1:3000/",
                         allowed_hosts=frozenset({"127.0.0.1"}), port=3000, path_prefix="/")


def run(status="completed", reason=None, assessment_id=None):
    return {"run_id": "r1", "assessment_id": assessment_id, "status": status, "reason": reason,
            "started_at": "2026-11-28T10:00:00+00:00", "finished_at": "2026-11-28T10:00:12.5+00:00"}


def test_empty_report_shape_and_duration():
    # A bare run: no reconnaissance stop, no model call, no verifying stage.
    report = build_report(run(), target=TARGET, store=FindingStore())
    assert report["duration_seconds"] == 12.5
    assert report["summary"] == {"confirmed": 0, "potential": 0, "verifications": 0}
    assert report["findings"] == []
    # Only the always-true recon-scope limitation; nothing claiming testing,
    # reflected-input verification or an AI model call occurred.
    assert report["limitations"] == [RECON_SCOPE_LIMITATION]
    for claim in VERIFICATION_LIMITATIONS:
        assert claim not in report["limitations"]
    assert AI_SELECTION_LIMITATION not in report["limitations"]
    assert report["target"]["allowed_hosts"] == ["127.0.0.1"]


def test_full_run_with_verification_and_model_call_states_those_limitations():
    report = build_report(
        run(), target=TARGET, store=FindingStore(),
        model_outcome=ModelCallResult("ok", None, 1, True),
        verification_ran=True,
    )
    assert RECON_SCOPE_LIMITATION in report["limitations"]
    for claim in VERIFICATION_LIMITATIONS:
        assert claim in report["limitations"]
    assert AI_SELECTION_LIMITATION in report["limitations"]
    assert RECON_ONLY_DISCLAIMER not in report["limitations"]


def test_model_not_configured_does_not_claim_an_ai_call_or_verification():
    # model_not_configured consumes no call (calls_used == 0) and the verifying
    # stage never ran, so neither the AI nor the verification caveats appear.
    report = build_report(
        run(status="stopped", reason="model_not_configured"), target=TARGET, store=FindingStore(),
        model_outcome=ModelCallResult("model_not_configured", None, 0, False),
        verification_ran=False,
    )
    assert AI_SELECTION_LIMITATION not in report["limitations"]
    for claim in VERIFICATION_LIMITATIONS:
        assert claim not in report["limitations"]
    assert report["verification_performed"] is False
    assert RECON_SCOPE_LIMITATION in report["limitations"]


def test_candidate_urls_are_displayed_redacted():
    # c1 is allowlist-eligible, c2 is not; both carry sensitive query values.
    recon = ReconResult((Candidate("c1", "http://127.0.0.1:3000/rest/products/search?q=SECRETVALUE",
                                   "/rest/products/search", ("q",), "script", True),
                         Candidate("c2", "http://127.0.0.1:3000/users/alice?id=5", "/users/alice",
                                   ("id",), "link", False)),
                        pages_fetched=1, scripts_fetched=1, skipped={"off_origin": 2})
    report = build_report(run(), target=TARGET, store=FindingStore(), recon=recon)
    candidates = report["reconnaissance"]["candidates"]
    urls = [c["url"] for c in candidates]
    assert urls == ["http://127.0.0.1:3000/rest/products/search?q=[REDACTED]",
                    "http://127.0.0.1:3000/users/[REDACTED]?id=[REDACTED]"]
    # The eligibility flag is exposed as a plain boolean for each candidate.
    assert [c["eligible"] for c in candidates] == [True, False]
    # Redaction holds even with the eligibility field present: no raw values.
    assert "SECRETVALUE" not in str(report) and "alice" not in str(report)


def test_selection_and_guard_codes_and_limitations():
    report = build_report(
        run(status="stopped", reason="kill_switch_active"), target=TARGET, store=FindingStore(),
        model_outcome=ModelCallResult("refusal", None, 1, True),
        selection=SelectionResult(None, ((0, "unknown_candidate"),), None, 0),
        guard_result=GuardResult((), (ProposalRejection(1, "forbidden_field"),)),
        recon=ReconResult((), 0, 0, {}, "kill_switch_active"),
    )
    selection = report["ai_selection"]
    assert selection["outcome"] == "refusal" and selection["model_calls_used"] == 1
    assert selection["mapping_rejections"] == [{"index": 0, "code": "unknown_candidate"}]
    assert selection["guard_rejections"] == [{"index": 1, "code": "forbidden_field"}]
    limitations = report["limitations"]
    # A model call was consumed (refusal, calls_used=1), so the AI-selection
    # line appears; verification never ran, so its caveats do not.
    assert AI_SELECTION_LIMITATION in limitations
    for claim in VERIFICATION_LIMITATIONS:
        assert claim not in limitations
    assert any("refusal" in line for line in limitations)
    assert any("Reconnaissance stopped early" in line for line in limitations)
    assert any("did not complete normally" in line for line in limitations)


def test_report_never_contains_model_text():
    report = build_report(run(), target=TARGET, store=FindingStore(),
                          model_outcome=ModelCallResult("ok", '{"proposals": [{"rationale": "MODELTEXT"}]}', 1, True))
    assert "MODELTEXT" not in str(report)


def test_recon_only_report_marks_candidates_not_verified():
    recon = ReconResult((Candidate("c1", "http://127.0.0.1:3000/rest/products/search?q=1",
                                    "/rest/products/search", ("q",), "script"),),
                        pages_fetched=1, scripts_fetched=1, skipped={})
    report = build_report({**run(status="completed", reason="completed_recon_only"), "mode": "recon_only"},
                          target=TARGET, store=FindingStore(), recon=recon, verification_ran=False)
    assert report["mode"] == "recon_only" and report["verification_performed"] is False
    assert report["findings"] == [] and report["summary"]["verifications"] == 0
    limitations = report["limitations"]
    assert limitations[0].startswith("Reconnaissance-only run")
    assert RECON_ONLY_DISCLAIMER in limitations
    # A recon-only run must NOT claim any testing, verification or AI call.
    for claim in VERIFICATION_LIMITATIONS:
        assert claim not in limitations
    assert AI_SELECTION_LIMITATION not in limitations
    assert [c["id"] for c in report["reconnaissance"]["candidates"]] == ["c1"]


def test_verification_performed_flag_tracks_the_stage_not_the_findings():
    # Stage did NOT run (default) -> not performed.
    assert build_report(run(), target=TARGET, store=FindingStore())["verification_performed"] is False
    # Stage ran, zero findings -> performed.
    performed = build_report(run(), target=TARGET, store=FindingStore(), verification_ran=True)
    assert performed["verification_performed"] is True
    assert performed["mode"] == "full"

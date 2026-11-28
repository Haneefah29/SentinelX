"""Build the JSON assessment report shown in the UI.

Everything in the report comes from SentinelX's own records: the target
registration, reconnaissance counts, the model-call outcome code, the
selection/guard reason codes, the run loop's report and the findings store.
Nothing is copied from model output except the guard-validated, inert
proposal count; no raw model text, page bodies, cookies or credentials.

Displayed URLs use the evidence display policy (query values redacted,
unknown path segments redacted). Finding status, confidence and severity
are exactly those the verification engine stored (FINDING_RULES).
"""

from datetime import datetime

from src.verification.evidence import display_url
from src.verification.findings import FindingStore
from src.verification.models import Evidence, Finding, FindingStatus

# Reconnaissance always runs, so this limitation always applies.
RECON_SCOPE_LIMITATION = (
    "Reconnaissance was limited to the start page, one level of links and at most three scripts."
)
# Added only when the verifying stage actually ran (verification_ran).
VERIFICATION_LIMITATIONS = (
    "Only GET query parameters were tested; forms using POST, headers, cookies and JSON bodies were not.",
    "Reflected-input verification shows unencoded reflection only; script execution (XSS) was not tested.",
)
# Added only when an AI model call was actually consumed (calls_used > 0).
AI_SELECTION_LIMITATION = (
    "Test selection used one AI model call; its suggestions were validated by deterministic code."
)
RECON_ONLY_DISCLAIMER = (
    "Reconnaissance-only run: the inputs listed below are DISCOVERED CANDIDATES, not "
    "verified vulnerabilities. No test or verification request was sent; no finding was "
    "produced. An empty findings list here does NOT mean the target is secure."
)


def _evidence(record: Evidence) -> dict:
    return {
        "id": record.id,
        "attempt": record.attempt,
        "request": f"{record.request_method} {record.request_url_display}",
        "status_code": record.status_code,
        "content_type": record.content_type,
        "reflected": record.reflected,
        "reflected_unencoded": record.reflected_unencoded,
        "body_sha256": record.body_sha256,
        "body_length": record.body_length,
        "excerpt": record.excerpt,  # bounded and redacted at capture time
        "captured_at": record.captured_at.isoformat(),
    }


def _finding(finding: Finding, evidence_by_id: dict[str, Evidence]) -> dict:
    return {
        "id": finding.id,
        "category": finding.category.value,
        "title": finding.title,
        "status": finding.status.value,
        "confidence": finding.confidence.value,
        "severity": finding.severity.value,
        "description": finding.description,
        "remediation": finding.remediation,
        "affected_input": {
            "url": finding.affected_input.url,
            "method": finding.affected_input.method,
            "parameter": finding.affected_input.parameter,
            "location": finding.affected_input.location.value,
        },
        "verification_method": finding.verification_method,
        "verification_result_ids": list(finding.verification_result_ids),
        "confirming_verification_id": finding.confirming_verification_id,
        "omitted_reference_count": finding.omitted_reference_count,
        "evidence": [_evidence(evidence_by_id[e]) for e in finding.evidence_ids if e in evidence_by_id],
        "first_seen": finding.first_seen.isoformat(),
        "last_updated": finding.last_updated.isoformat(),
    }


def build_report(run: dict, *, target, store: FindingStore, recon=None, model_outcome=None,
                 selection=None, guard_result=None, run_report=None, verification_ran: bool = False) -> dict:
    """`run` is the manager's run snapshot (ids, status, stage, timestamps).

    `verification_ran` records whether the verifying STAGE actually executed
    (tracked by the manager), not whether it produced findings. Combined with
    the finding counts this gives three honest states: verification not
    performed / performed with no findings / performed with findings.
    """
    mode = run.get("mode", "full")
    assessment_id = run.get("assessment_id")
    findings = store.findings(assessment_id) if assessment_id else ()
    results = store.results(assessment_id) if assessment_id else ()
    evidence = {e.id: e for e in store.evidence(assessment_id)} if assessment_id else {}

    # Limitations describe only the stages that actually ran, so a recon-only
    # run (or a full run that stopped before verifying) never claims testing,
    # verification or an AI call happened when it did not.
    limitations: list[str] = []
    if mode == "recon_only":
        limitations.append(RECON_ONLY_DISCLAIMER)
    limitations.append(RECON_SCOPE_LIMITATION)
    if verification_ran:
        limitations.extend(VERIFICATION_LIMITATIONS)
    if model_outcome is not None and model_outcome.calls_used:
        limitations.append(AI_SELECTION_LIMITATION)
    if model_outcome is not None and model_outcome.outcome != "ok":
        limitations.append(f"AI test selection did not produce proposals ({model_outcome.outcome}).")
    if recon is not None and recon.stop_reason:
        limitations.append(f"Reconnaissance stopped early ({recon.stop_reason}).")
    if run_report is not None and run_report.stop_reason:
        limitations.append(f"Verification stopped early ({run_report.stop_reason}).")
    if run.get("status") != "completed":
        limitations.append(f"The assessment did not complete normally ({run.get('reason')}).")

    started, finished = run.get("started_at"), run.get("finished_at")
    duration = None
    if started and finished:
        duration = round((datetime.fromisoformat(finished) - datetime.fromisoformat(started)).total_seconds(), 3)

    return {
        "run_id": run.get("run_id"),
        "assessment_id": assessment_id,
        "mode": mode,
        "status": run.get("status"),
        "reason": run.get("reason"),
        # Did the verifying stage run at all? False for a recon-only run and for
        # a full run that stopped before verifying (e.g. model_not_configured).
        "verification_performed": bool(verification_ran),
        "started_at": started,
        "finished_at": finished,
        "duration_seconds": duration,
        "target": {
            "id": target.id, "name": target.name, "base_url": target.base_url,
            "allowed_hosts": sorted(target.allowed_hosts), "port": target.port,
            "path_prefix": target.path_prefix,
        },
        "reconnaissance": None if recon is None else {
            "pages_fetched": recon.pages_fetched,
            "scripts_fetched": recon.scripts_fetched,
            "stop_reason": recon.stop_reason,
            "skipped": recon.skipped,
            "candidates": [
                {"id": c.id, "url": display_url(c.url), "parameters": list(c.parameters),
                 "source": c.source, "eligible": bool(c.eligible)}
                for c in recon.candidates
            ],
        },
        "ai_selection": {
            "outcome": None if model_outcome is None else model_outcome.outcome,
            "model_calls_used": None if model_outcome is None else model_outcome.calls_used,
            "mapping_document_code": None if selection is None else selection.document_code,
            "mapping_rejections": [] if selection is None else
            [{"index": i, "code": c} for i, c in selection.rejections],
            "guard_batch_code": None if guard_result is None else guard_result.batch_code,
            "guard_rejections": [] if guard_result is None else
            [{"index": r.index, "code": r.code} for r in guard_result.rejections],
            "accepted_proposals": 0 if guard_result is None else len(guard_result.observations),
        },
        "verification": {
            "run_status": None if run_report is None else run_report.status,
            "stop_reason": None if run_report is None else run_report.stop_reason,
            "skipped": None if run_report is None else run_report.skipped,
            "results": [
                {"id": r.id, "observation_id": r.observation_id, "method": r.method, "status": r.status.value,
                 "reason_code": r.reason_code, "attempts": r.attempts}
                for r in results
            ],
        },
        "findings": [_finding(f, evidence) for f in findings],
        "summary": {
            "confirmed": sum(1 for f in findings if f.status is FindingStatus.CONFIRMED),
            "potential": sum(1 for f in findings if f.status is FindingStatus.POTENTIAL),
            "verifications": len(results),
        },
        "limitations": limitations,
    }

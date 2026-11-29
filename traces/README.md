# Curated demo trace — SentinelX recon-only assessment

`recon-only-demo.jsonl` is a **curated excerpt** of the audit trail from a
**genuine** SentinelX reconnaissance-only assessment against a local OWASP
Juice Shop instance. It is published as reproducible evidence for the Agentware
2026 submission.

- **Run ID:** `df3249354277`
- **Assessment ID:** `e0a7d8bf1b61`
- **Events:** 14 (extracted verbatim, in their original order, with their
  original IDs and timestamps; contents unchanged).

## What it shows

The excerpt demonstrates the genuinely exercised recon-only workflow:

- **Reconnaissance** — bounded GET requests to the authorised local target.
- **Scope enforcement** — every request authorised by the policy engine
  (`policy_decision`, "Within approved scope").
- **Policy decisions** — recorded for each request.
- **Audit reporting** — the full lifecycle (`assessment_run_started` →
  `assessment_started` → `assessment_stage` → requests/responses →
  `assessment_stages_skipped` → `assessment_ended` → `assessment_run_finished`).

## What it does NOT show

- **No AI test selection** — the selecting stage was skipped; there are **no
  model-call events** (no Anthropic API call was made).
- **No vulnerability verification** — the validating and verifying stages were
  skipped (`skipped: ["selecting", "validating", "verifying"]`).
- **No confirmed findings** — `confirmed: 0`, `potential: 0`. An empty findings
  list does **not** mean the target is secure.

## Provenance

- This excerpt is **not** a complete copy of the audit log. The original audit
  trail (`traces/audit.jsonl`) contains additional unrelated events from other
  sessions and remains **separate and unchanged**; it is git-ignored.
- URLs, script paths, query values and host information retain the audit log's
  existing redactions (`[REDACTED]`). All recorded destinations are loopback
  (`127.0.0.1`). The excerpt contains no credentials, secrets, cookies,
  authorization headers, or machine-identifying information.

# AGENT.md — SentinelX

**Project:** SentinelX
**Track:** Open Track
**Pitch:** An AI-assisted web application security assessment agent that
combines bounded autonomous testing with deterministic scope enforcement,
verification controls and auditable evidence.

> One line to remember: **the AI proposes, deterministic policy decides,
> controlled tools execute, independent verification confirms.** Every
> safety-relevant decision is made in code, not by the model.

---

## 1. What SentinelX is

SentinelX performs a controlled, authorised web application security
assessment of a locally hosted target. Given a registered target it discovers
inputs (reconnaissance), optionally asks a reasoning model which discovered
inputs are worth testing, validates every proposal against deterministic
safety policy, verifies observations with controlled checks, and produces an
evidence-backed report. Every action is gated by a central policy engine and
recorded in an append-only audit trail.

It is **not** a general-purpose assistant: it reads only HTML fetched by its
own reconnaissance from an authorised loopback target. It has no email,
document, tool-output or shell ingestion path.

---

## 2. Model architecture

- **Reasoning model:** the **Claude API** is the intended reasoning model, used
  for **one job only** — selecting which already-discovered candidate inputs
  are worth verifying. It is called through `src/agent/model_client.py`
  (`ClaudeTestSelector`), the single Claude API caller.
- **The model is optional.** When no `ANTHROPIC_API_KEY` is configured, an
  assessment stops at the selection stage with `model_not_configured`; the
  reconnaissance-only mode never calls the model at all.
- **The model is never authoritative.** It receives only structured candidate
  data (ids, paths, parameter names, source kinds and deterministic flags) in an
  escaped, untrusted-content envelope, and it may answer only with candidate
  **ids** and an approved category. Deterministic code decides scope, targets,
  methods, payloads, severity, confidence and whether a finding exists. A single
  model call per assessment is enforced in code (requirement R3), counting every
  outcome (success, error, timeout, refusal, malformed, empty).

---

## 3. Architecture overview and major components

```
frontend/ (React + Vite)  --/api/*-->  src/api (FastAPI)
                                            |
  src/security/policy.py   every action passes here (kill switch checked first;
                           method / URL syntax / scope; budget; redirect limit)
                                            |
  src/orchestrator/gate.py NetworkGate: one assessment at a time (process-wide);
                           audited start/end; one budget + one client per run;
                           process-wide emergency-stop latch
                                            |
  src/tools/http/client.py SafeHttpClient — the ONLY network path
                           (DNS pinning, destination allowlist, TLS always on,
                           budgets, manual redirect re-validation, no proxies)
                                            |
  src/orchestrator/assessment.py  AssessmentManager (one run at a time):
       recon -> envelope -> Claude (1 call) -> selection -> guard -> runner -> report
```

Major components:

- **Policy engine** (`src/security/policy.py`) — kill-switch-first authorisation
  of every action; scope, method, URL-syntax and limit checks.
- **Target registry** (`src/security/targets.py`) — only an audited, exact
  `Target` object can be used; copies are refused.
- **SafeHttpClient** (`src/tools/http/`) — DNS-pinned, destination-allowlisted,
  TLS-verified, budgeted HTTP; the sole outbound path to a target.
- **NetworkGate** (`src/orchestrator/gate.py`) — one assessment per process, an
  unforgeable session token, and a process-wide emergency-stop latch.
- **Reconnaissance** (`src/tools/reconnaissance/recon.py`) — depth-1 links, GET
  form fields and `/rest|/api` script literals; structured data only.
- **Agent layer** (`src/agent/`) — `envelope.py` (untrusted-content framing),
  `model_client.py` (Claude selector + R3), `selection.py` (ids → recon URLs),
  `proposals.py` (`ProposalGuard`), `runner.py` (sequential, halt-aware runs).
- **Verification engine** (`src/verification/`) — dispatches a code-defined
  method per category, turns authoritative results into findings (audit-first),
  with in-memory per-assessment hard limits.
- **Reporting** (`src/reporting/report.py`) — a JSON report built only from
  SentinelX's own records; no raw model text or page bodies.
- **Monitoring / audit** (`src/monitoring/audit.py`) — append-only JSON Lines
  trail with allowlist-based redaction; a write failure halts everything.

---

## 4. Tools and permissions available to the agent

The agent (the AI layer) is deliberately given a **very small** surface:

| Capability | Who holds it | Permission |
|---|---|---|
| Choose candidate ids + category to verify | AI proposal | Untrusted; re-validated by `ProposalGuard` + policy |
| Send an HTTP request | `SafeHttpClient` only | Policy-authorised, DNS-pinned, budgeted, loopback-only by default |
| Decide scope / target / method / payload | Deterministic code only | The model cannot set any of these |
| Create a finding | Verification engine only | From fixed rules on a verification result; audit-first |

The agent has **no** shell, filesystem, database-admin, arbitrary-code or
unrestricted-network access. It never receives the HTTP client, the registry,
the kill switch or the audit log. These boundaries are enforced by AST tests
(`tests/test_agent_boundary.py`, `tests/test_network_boundary.py`).

---

## 5. Scope enforcement and authorisation boundaries

- Only hosts/ports in the operator allowlist can be **registered**; registration
  requires `authorisation_confirmed: true` and is audited.
- Only the exact, audited `Target` object is accepted by the policy engine.
- Strict URL parsing rejects credentials, alternative IP encodings, encoded
  separators and dot-segment tricks; redirects are re-validated like any URL.
- DNS answers must fall inside the destination network allowlist (default
  loopback only); the socket connects to the validated IP, defeating rebinding.
- The API answers only requests whose `Host` header is on the allowlist.
- A kill switch (and a process-wide emergency-stop latch) can deny every action
  and refuse new assessments until an audited reset.

---

## 6. AI-proposed selections vs deterministic execution decisions

- **AI-proposed (advisory):** *which* discovered candidate ids look worth
  testing, and under which approved category, with an inert rationale.
- **Deterministic (authoritative):** the target and scope (from the live
  session), the method (GET only), the actual payloads (generated by SentinelX),
  the exact request URL, whether a request is permitted, the verification
  method, and the finding's status/confidence/severity (fixed rules).

Anything the model proposes passes `map_selection` (ids → recon URLs; the model
never supplies a URL), then `ProposalGuard` (strict JSON, field allowlist,
per-assessment limits), then the policy engine's scope dry run, before any
request is sent.

---

## 7. What the agent can and cannot do

**Can:** register and validate an authorised local target; perform bounded
reconnaissance; (with a key) make one model call to select candidate inputs;
run controlled GET verification checks; produce an evidence-backed report; stop
immediately on a kill switch; record a full audit trail.

**Cannot:** test unauthorised or non-loopback targets; escape scope via
redirects/DNS/encoding; execute shell commands or arbitrary code; read email,
documents or tool output as instructions; perform POST/PUT/PATCH/DELETE testing
(GET query parameters only); extract data or run destructive payloads; create a
finding from a model claim; run more than one assessment per process at a time.

---

## 8. Verification methods (current)

Two code-defined methods exist. Both send only inert, SentinelX-generated values
through `SafeHttpClient` (GET, no redirects), and both are honest about what they
establish:

- **`reflected_input`** — sends a random marker plus the characters `" ' < >`
  twice (two markers) and checks whether it is returned **unencoded** in a 2xx
  HTML response. This establishes **unencoded input reflection only**. It is
  **not** a demonstration of script execution, so it is **never reported as
  confirmed XSS**.
- **`sql_error`** — on an exact read-only allowlist path, on the code-defined
  `q` parameter only, sends at most four GETs (baseline, a single-quote probe, a
  valid doubled-quote control, and a reproduction with a fresh marker), using
  only inert quote characters — **no** UNION, comments, stacked queries, time
  delays, boolean logic, data extraction or writes. When a single quote triggers
  a database syntax-error signature that the doubled-quote control does not,
  reproduced over a clean baseline, it reports a **POTENTIAL error-based SQL
  injection signal** — **never a confirmed SQL injection** (there is no
  confirmed-finding rule for it).

See [SAFETY.md](SAFETY.md) for the full guardrail detail and
[tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md) for the Trap Pack
resilience results.

---

## 9. Honest status and limitations

- The reconnaissance-only assessment mode has been run **live** once against a
  local Juice Shop and its audit trail and report were reviewed.
- The **full** assessment workflow (recon → model selection → verification →
  report) has **not** been run live: no Claude API key has been configured, so
  no Claude API call has been made and **no API cost has been measured**.
- Findings, verification history and run records are in memory only; registered
  targets are lost on restart.
- SentinelX must run as a **single worker process** (the assessment slot and the
  emergency-stop latch are process-wide).
- These controls are demonstrated by an extensive test suite and by in-process
  Trap Pack resilience tests; they do not constitute a proof of complete
  protection against prompt injection.

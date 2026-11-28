# SentinelX

**Detect intelligently. Verify securely. Report confidently.**

SentinelX is an AI-powered web application security assessment agent, built for the Agentware 2026 hackathon. It is designed to discover, test, independently verify and report potential vulnerabilities in **explicitly authorised** web applications, with every action gated by deterministic safety policy.

> **Status:** Milestone 6 — agent guardrails. The safety foundation (scope, policy engine, controlled HTTP client, assessment gate, kill switch, audit), a verification engine with an audit-first findings store (Milestone 5), and the deterministic guardrails a future AI layer must pass through (Milestone 6) are built and tested. There is still **no reconnaissance, no AI model integration, no API endpoint that starts an assessment, and no report or findings UI** — those are the next milestone. See [SAFETY.md](SAFETY.md) for the guardrails.

## Architecture (current)

```
frontend/ (React + Vite, :5173)  --/api/*-->  src/api (FastAPI, :8000)
                                                   |
                         src/security/policy.py  <-+  every action must pass here
                           |- kill switch (checked first)
                           |- method / URL syntax / scope (scheme, exact host, port, path)
                           |- request budget, redirect limit
                           '- decision -> src/monitoring/audit.py (fail closed)
                                   |
     src/orchestrator/gate.py  NetworkGate: services.open_assessment(target)
       one assessment at a time; audited start/end; one budget + one client;
       token revoked + slot released on every exit (normal, error, kill switch)
                                   |
                                   v  only approved, non-dry-run decisions
                         src/tools/http/client.py  SafeHttpClient (the ONLY network path)
                           |- kill-switch registration before sending
                           |- sends decision.url only; own redirect counter + budget
                           |- overall deadline, size cap, concurrency, retries
                           '- src/tools/http/backend.py  DNS pinning:
                                resolve once -> validate every IP (security/destination.py)
                                -> connect to that IP literal (Host/SNI keep the hostname)

     src/agent/  (Milestone 6; not yet wired to the API)
       proposals.py  ProposalGuard: untrusted model text -> validated observations
       runner.py     AgentRunner: sequential runs, halt checks, no retries
                                   |  only via engine.verify()
     src/verification/  (Milestone 5)
       engine.py     VerificationEngine: pre-checks, dispatch, audit-first findings
       reflection.py reflected_input method (uses session.http only)
       findings.py   in-memory, per-assessment FindingStore with hard limits
```

The Vite dev server proxies `/api` requests to the backend, so the browser only talks to one origin.

## Safety foundation

- **Operator allowlist** (`.env`): only these hosts/ports can ever be registered. Default: `localhost`, `127.0.0.1`, port `3000`.
- **Target registration** requires `authorisation_confirmed: true`. Methods default to `GET`/`HEAD`; `POST` is opt-in; `PUT`/`PATCH`/`DELETE` are never allowed.
- **Strict URLs:** only http(s); no credentials or `@`; no non-ASCII, whitespace or backslashes; no alternative IP encodings (`2130706433`, `0x7f.1`, `127.1`…); no encoded or double-encoded `.` `/` `\` `;` and no invalid `%` escapes; no dot-semicolon segments (`..;`); `..` resolved before path checks; hosts matched exactly.
- **API Host check:** the backend only answers requests whose `Host` header is `localhost` or `127.0.0.1` (`SENTINELX_API_ALLOWED_HOSTS`), blocking DNS-rebinding attacks from web pages.
- **Dry runs are labelled:** `scope-check` results carry `dry_run: true` and are never permission to send a request.
- **Always blocked:** `0.0.0.0`, `::`, link-local (incl. `169.254.169.254`), multicast, reserved.
- **Redirects** are resolved and re-checked like any other URL, with a redirect limit.
- **Kill switch** denies every decision, cancels registered pending work, refuses new work, and stays on until an audited reset.
- **Controlled HTTP client** (`SafeHttpClient`): every request is authorised by the policy engine and only the canonical approved URL is sent. DNS answers are validated against `SENTINELX_ALLOWED_DESTINATION_NETWORKS` (default loopback only) and the socket connects to the validated IP itself, so DNS rebinding cannot redirect it. Proxies from environment variables are ignored. Each request has an overall deadline, a response-size cap, a concurrency limit, connect-only retries for GET/HEAD (re-authorised each time), and a per-client request budget. Compressed responses are refused. Redirects are followed manually with the client's own counter; 307/308 redirects of a POST are refused so a request body is never re-sent elsewhere. TLS certificate and hostname verification are always on and cannot be disabled by argument, setting or environment variable.
- **Only registered targets can be used:** the policy engine accepts only the exact `Target` object stored by an audited registration; hand-built or modified copies are refused (`target_not_registered`). If a registration cannot be audited, nothing is stored and the API answers `503 audit_unavailable`.
- **Audit failures halt everything:** if any audit write fails, the result is `audit_unavailable`, that client refuses all further requests, and the kill switch is activated. A kill-switch activation that cannot be audited still takes effect, is reported in `/api/safety/status` (`unaudited_events`), and is written into the log by the next (audited) reset.
- **Audit trail** in `traces/audit.jsonl` (JSON Lines). Redaction is allowlist-based: sensitive field names are redacted whole, every query/fragment value and URL credential is redacted, and only allowlisted path segments are kept. If the audit log cannot be written, actions are denied.
- **Verification, not claims:** a finding is created only from a SentinelX verification result through fixed rules; observation/AI claims (severity, confidence, description) are never used. Reflected input is reported as reflection, never as confirmed XSS.
- **Agent guardrails:** model output can only *propose* a category, an in-scope URL and a query parameter; the guard enforces size, batch and per-assessment limits in code, and the run loop stops on any halt and never retries. Details in [SAFETY.md](SAFETY.md).

### Safety API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/targets` | Register a target |
| GET | `/api/targets`, `/api/targets/{id}` | View targets |
| POST | `/api/targets/{id}/scope-check` | Dry-run policy check for a URL (sends nothing) |
| GET | `/api/safety/status` | Kill switch, limits, operator allowlist |
| POST | `/api/safety/kill-switch` | Emergency stop (`{"reason": "..."}`) |
| POST | `/api/safety/kill-switch/reset` | Audited reset of the API kill switch **and** the process-wide emergency-stop latch (`{"reason": "..."}`); 409 if an assessment is still active, 503 if the audit log is unavailable |
| GET | `/api/audit?limit=50` | Recent audit events |

Try them at <http://127.0.0.1:8000/docs>.

## Prerequisites

- Python 3.14 (3.12+ should also work)
- Node.js 24 and npm
- Git

## Setup

From the project root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
cd frontend
npm.cmd install
```

`npm.cmd` is used because PowerShell's execution policy may block `npm.ps1`. There is no need to change the execution policy.

## Running

Use two terminals.

**Backend** (project root):

```powershell
.\.venv\Scripts\python.exe -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000 --reload
```

Check it: <http://127.0.0.1:8000/api/health> — interactive API docs at <http://127.0.0.1:8000/docs>.

> **Run exactly one worker process.** The "one assessment at a time" slot and the process-wide emergency stop live in the Python process. Do not start the backend with `--workers N` (N > 1) or behind another multi-process server; each process would get its own slot.

**Frontend** (`frontend/` folder):

```powershell
npm.cmd run dev
```

Open <http://127.0.0.1:5173>. The status pill in the header shows **Backend online** when the frontend can reach the backend.

Stop either server with `Ctrl+C` in its terminal.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Project layout

```
src/
  config.py                 Settings loaded from environment / .env (with hard caps)
  api/main.py               create_app() and the `app` Uvicorn serves
  api/services.py           Builds the shared safety services
  api/routes/               system (health), targets, safety (kill switch, audit)
  security/url_validation.py  Strict URL parsing / normalisation
  security/targets.py       Target registration and registry
  security/policy.py        Central policy engine (every action passes here)
  security/kill_switch.py   Emergency stop
  security/limits.py        Request limits and per-assessment budget
  security/destination.py   Destination IP policy (post-DNS checks)
  orchestrator/gate.py      NetworkGate, assessment sessions (sole entry point)
  orchestrator/token.py     AssessmentToken (unforgeable proof of a live assessment)
  monitoring/audit.py       Append-only audit log with redaction
  tools/http/client.py      SafeHttpClient: the only permitted network path
  tools/http/backend.py     DNS-pinning network backend and transport
  security/text_redaction.py  Shared redaction machinery (audit and evidence use separate policies)
  verification/             Observations, catalogue, reflection method, evidence, engine, findings store
  agent/                    Proposal guard and sequential run loop (guardrails for the AI layer)
tests/                      pytest suite (local-only: 127.0.0.1 test servers, fake DNS)
  http_support.py           Local test server, fake resolver, loopback-only spy backend
frontend/
  vite.config.js   Dev server + /api proxy
  src/App.jsx      Dashboard shell and backend status check
  src/styles.css   Custom styles
```

## Known limitations

- No reconnaissance, AI model integration, assessment-trigger endpoint, report or findings UI yet. Verification, findings and the agent guardrails exist as tested library code, but nothing in the API runs them.
- Only one verification method exists (`reflected_input`, GET query parameters). There is no SQLi module.
- Findings and verification history are kept in memory only; a findings store that has failed closed recovers only by restarting the process.
- Registered targets are kept in memory and are lost when the backend restarts.
- The DNS-pinning transport replaces a private attribute of httpx's transport (`_pool`); httpx and httpcore are pinned and tests verify the wiring. Upgrading them requires re-running the DNS tests.
- Compressed (gzip/br) responses are refused rather than decoded.
- Only one assessment can run at a time **per Python process** (MVP), across every services instance in that process; SentinelX must therefore run as a single worker process.
- **Process-wide emergency stop:** activating any kill switch in the process (API, operator, audit failure) stops the active assessment, even one opened through another services instance, and sets a latch that makes every gate refuse new assessments. The latch stays set after the assessment ends and is cleared **only** by `POST /api/safety/kill-switch/reset` on the app that owns the reset authority (the first `create_app()` in the process). The reset is refused while an assessment is active, and if any audit write fails the latch stays set. A stopped or failed assessment never resumes.
- Because any audit failure sets the latch, a broken audit log in any services instance halts all assessments in the process until it is fixed and an audited reset succeeds. See [docs/orchestrator-requirements.md](docs/orchestrator-requirements.md) for what the future scheduler/AI layer must still satisfy (R2).
- The construction restriction on `SafeHttpClient` is enforced by a runtime token check plus a source-scanning test; Python cannot make a constructor truly private, so deliberately reaching into private attributes could bypass it.
- The safety API has no authentication; it is intended for local use only.
- Both servers bind to `127.0.0.1` and are intended for local use only.

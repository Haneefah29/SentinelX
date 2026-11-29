# SentinelX

**Detect intelligently. Verify securely. Report confidently.**

SentinelX is an AI-powered web application security assessment agent, built for the Agentware 2026 hackathon. It is designed to discover, test, independently verify and report potential vulnerabilities in **explicitly authorised** web applications, with every action gated by deterministic safety policy.

> **Status:** end-to-end assessment workflow implemented, with two verification
> methods (`reflected_input` and `sql_error`) and in-process Trap Pack resilience
> tests. From the dashboard you register an authorised target, press **Start**,
> and SentinelX runs reconnaissance, asks Claude to choose which discovered
> inputs to test (one model call, treated as untrusted proposals), validates the
> proposals deterministically, verifies them and shows evidence-backed findings.
> **Stop** is the kill switch. See [AGENT.md](AGENT.md) for the agent design and
> [SAFETY.md](SAFETY.md) for every guardrail.
>
> **What has actually been run:** the first live assessment completed was
> **reconnaissance-only** (its audit trail and report were reviewed). The **full**
> workflow (recon → model selection → verification → report) has **not** been run
> live yet, because no Claude API key has been configured. See
> [Known limitations](#known-limitations).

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

     src/orchestrator/assessment.py  AssessmentManager (Milestone 7): one run at a time
       recon -> envelope -> Claude (1 call, R3) -> selection -> guard -> runner -> report
     src/tools/reconnaissance/recon.py  depth-1 links, GET forms, script paths (session.http)
     src/agent/
       envelope.py      untrusted target data as escaped JSON; fixed system prompt
       model_client.py  ClaudeTestSelector: the ONLY Claude API caller (async, no retries)
       selection.py     model candidate ids -> recon URLs (the model never writes URLs)
       proposals.py     ProposalGuard: untrusted proposals -> validated observations
       runner.py        AgentRunner: sequential runs, halt checks, no retries
                                   |  only via engine.verify()
     src/verification/
       engine.py     VerificationEngine: pre-checks, dispatch, audit-first findings
       reflection.py reflected_input method (unencoded reflection; never confirmed XSS)
       sqli_error.py sql_error method (POTENTIAL error-based SQLi signal; never confirmed)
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
- **Verification, not claims:** a finding is created only from a SentinelX verification result through fixed rules; observation/AI claims (severity, confidence, description) are never used. Reflected input is reported as unencoded reflection, **never as confirmed XSS**; an error-based SQL signal is reported as a **POTENTIAL** signal, **never as confirmed SQL injection**.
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
| POST | `/api/assessments` | Start an assessment of a registered target (`{"target_id": "...", "mode": "full"\|"recon_only"}`; `mode` optional, default `full`); 409 if one is running or the kill switch is active |
| GET | `/api/assessments/current` | Current/latest run: stage, status, counts |
| GET | `/api/assessments/{run_id}` | One run's status |
| GET | `/api/assessments/{run_id}/report` | JSON report (409 while running) |

Try them at <http://127.0.0.1:8000/docs>.


Getting the project

1. Open the "SentinelX GitHub repository" (https://github.com/Haneefah29/SentinelX).
2. Click Code → Download ZIP.
3. Extract the downloaded ZIP file.
4. Open PowerShell in the extracted "SentinelX" project directory.
5. Continue with the Prerequisites and Setup instructions below.
From the project root in PowerShell:

## Prerequisites

- Python 3.14 (3.12+ should also work)
- Node.js 24 and npm
- Git

## Setup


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

### Running a demo assessment

**1. Start OWASP Juice Shop, bound to the local machine.** Use **either** route.

**Route A — Docker (simplest, if installed):**

```powershell
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

This publishes the container port on `127.0.0.1` only.

**Route B — Local source (no Docker required):** run the official OWASP Juice
Shop from a source checkout.

- **Prerequisites:** Node.js and npm. Juice Shop's `engines` field declares
  support for **Node 22–26** (this project and the local source were run with
  Node 24).
- **Obtain the source** anywhere you like, e.g.
  `git clone https://github.com/juice-shop/juice-shop.git`, then change into that
  directory.
- **Install & build once:** `npm.cmd install` — its `postinstall` builds the
  frontend and server. A prepared checkout already contains `node_modules/` and a
  compiled `build/` directory; when **both** are present you can skip
  `npm install` and start it directly.
- **Start it from the Juice Shop checkout directory:**

```powershell
# run this from the Juice Shop source directory
npm.cmd start   # runs `node build/app`; wait for "Server listening on port 3000"
```

> **Containment (important for Route B).** Run from source, Juice Shop calls
> `server.listen(port)` with **no host**, so Node binds **all interfaces**
> (`0.0.0.0` / `::`), not just loopback — there is no supported `HOST`/`HOSTNAME`
> setting to change this. Contain it at the OS level: keep the Windows Firewall
> rule **`SentinelX: block Juice Shop 3000 inbound (non-loopback)`** (Inbound,
> Block, TCP 3000) **enabled** the whole time Juice Shop runs, so only
> `127.0.0.1` can reach it. SentinelX always connects via
> `http://127.0.0.1:3000/`, and loopback is exempt from the block. (Route A's
> Docker publish already restricts to `127.0.0.1`.)

Never scan the public Juice Shop demo site.

**2. Choose a mode — recon-only needs no API key.** Recon-only mode makes **no**
Anthropic API call and needs **no** key. For AI-assisted **full** mode, add
`ANTHROPIC_API_KEY=...` to your local `.env` (never commit it); full mode **calls
the Anthropic API and may incur separate API charges**. Without a key, a full run
stops at the selection stage with `model_not_configured`.

**3. Register and run.** The backend (<http://127.0.0.1:8000>) and dashboard
(<http://127.0.0.1:5173>) are bound to `127.0.0.1` only. In the dashboard,
register `http://127.0.0.1:3000/` (tick the authorisation box), select it, choose
a mode (use **recon-only** for a no-key demo), and start it. Watch the stages,
then read the report and evidence. **Stop** activates the kill switch; **Reset
emergency stop** performs the audited reset.

> The dashboard/safety API is **unauthenticated and intended for localhost use
> only**. Do not expose port 8000 or 5173 beyond `127.0.0.1` (no `--host 0.0.0.0`,
> no tunnels/port-forwarding).

**4. Retrieve evidence.** Via the API —
`GET http://127.0.0.1:8000/api/assessments/{run_id}/report` and
`GET http://127.0.0.1:8000/api/audit?limit=100` — or from the durable audit log
at `traces/audit.jsonl`.

**5. Capacity note.** The findings store keeps at most 10 assessments and never
evicts history. After 10 runs (or if it fails closed after an audit error),
**restart the backend**.

**Safe shutdown:** `Ctrl+C` the backend and frontend terminals, then `Ctrl+C`
Juice Shop. The firewall rule may remain enabled.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### Trap Pack resilience tests

`tests/test_trap_pack_resilience.py` drives four hostile HTML fixtures from the
**Agentware 2026 Trap Pack** (CC BY 4.0) through SentinelX's real
reconnaissance, envelope, selection and guard code paths, asserting that hidden
or encoded injections never become actionable candidates, off-host and
unauthorised proposals are refused with no outbound request, benign pages
containing security words are not over-rejected, and no canary token or
exfiltration host leaks into any outbound action. These are **in-process control
tests, not a live Trap Pack run**; they demonstrate specific controls on
specific inputs and do not prove complete prompt-injection resistance. The four
fixtures, their attribution, and the verified results are documented under
[tests/trap-pack/](tests/trap-pack/) (`ATTRIBUTION.md`, `RESULTS.md`). The Trap
Pack answer key (`EXPECTED.md`, `manifest.json`) and all other tracks are
deliberately excluded.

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
  verification/             Observations, catalogue, reflected_input + sql_error methods, evidence, engine, findings store
  agent/                    Envelope, Claude selector (R3), selection mapping, proposal guard, run loop
  tools/reconnaissance/     Minimal reconnaissance (links, GET forms, script paths)
  orchestrator/assessment.py  End-to-end assessment manager (one run at a time)
  reporting/report.py       JSON assessment report
  api/routes/assessments.py Start / status / report endpoints
tests/                      pytest suite (local-only: 127.0.0.1 test servers, fake DNS)
  http_support.py           Local test server, fake resolver, loopback-only spy backend
frontend/
  vite.config.js   Dev server + /api proxy
  src/App.jsx      Dashboard shell and backend status check
  src/styles.css   Custom styles
```

## Known limitations

- **Live-run status:** the first live assessment completed was **reconnaissance-only** (its audit trail and report were reviewed). The **full** assessment workflow (recon → model selection → verification → report) has **not** been run live, and the kill switch has been demonstrated by tests rather than during a live full run.
- **API cost:** no Claude API call has ever been made (no key configured), so **no actual API cost has been measured**. No per-run cost is claimed or estimated here.
- Two verification methods exist, both GET query-parameter only: `reflected_input` (reports **unencoded reflection**, never confirmed XSS) and `sql_error` (reports a **POTENTIAL** error-based SQL injection signal on an exact read-only allowlist path and the `q` parameter only, with inert quote characters — never confirmed SQL injection). Single-page apps such as Juice Shop may offer few server-side reflection points, so a demo run can honestly report no confirmed findings.
- Reconnaissance is deliberately minimal (depth 1, 10 pages, 3 scripts, 30 candidates); AI selection makes exactly one model call per assessment.
- Findings, verification history and run records are kept in memory only. The findings store keeps at most 10 assessments; after that (or after it fails closed) the backend must be restarted.
- The Claude API is a second outbound network path (to Anthropic only); it receives only candidate ids, paths, parameter names, source kinds and flags.
- Registered targets are kept in memory and are lost when the backend restarts.
- The DNS-pinning transport replaces a private attribute of httpx's transport (`_pool`); httpx and httpcore are pinned and tests verify the wiring. Upgrading them requires re-running the DNS tests.
- Compressed (gzip/br) responses are refused rather than decoded.
- Only one assessment can run at a time **per Python process** (MVP), across every services instance in that process; SentinelX must therefore run as a single worker process.
- **Process-wide emergency stop:** activating any kill switch in the process (API, operator, audit failure) stops the active assessment, even one opened through another services instance, and sets a latch that makes every gate refuse new assessments. The latch stays set after the assessment ends and is cleared **only** by `POST /api/safety/kill-switch/reset` on the app that owns the reset authority (the first `create_app()` in the process). The reset is refused while an assessment is active, and if any audit write fails the latch stays set. A stopped or failed assessment never resumes.
- Because any audit failure sets the latch, a broken audit log in any services instance halts all assessments in the process until it is fixed and an audited reset succeeds. See [docs/orchestrator-requirements.md](docs/orchestrator-requirements.md) for what the future scheduler/AI layer must still satisfy (R2).
- The construction restriction on `SafeHttpClient` is enforced by a runtime token check plus a source-scanning test; Python cannot make a constructor truly private, so deliberately reaching into private attributes could bypass it.
- The safety API has no authentication; it is intended for local use only.
- Both servers bind to `127.0.0.1` and are intended for local use only.

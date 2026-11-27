# SentinelX

**Detect intelligently. Verify securely. Report confidently.**

SentinelX is an AI-powered web application security assessment agent, built for the Agentware 2026 hackathon. It is designed to discover, test, independently verify and report potential vulnerabilities in **explicitly authorised** web applications, with every action gated by deterministic safety policy.

> **Status:** Milestone 2 — target scope and safety foundation. Targets can be registered and every proposed action can be checked against policy, but SentinelX does **not** send any requests to targets yet.

## Architecture (current)

```
frontend/ (React + Vite, :5173)  --/api/*-->  src/api (FastAPI, :8000)
                                                   |
                         src/security/policy.py  <-+  every action must pass here
                           |- kill switch (checked first)
                           |- method / URL syntax / scope (scheme, exact host, port, path)
                           |- request budget, redirect limit
                           '- decision -> src/monitoring/audit.py (fail closed)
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
- **Audit trail** in `traces/audit.jsonl` (JSON Lines), with secrets redacted (sensitive field names, URL credentials, and query/fragment parameters such as `token`, `api_key`, `password`, `secret`). If the audit log cannot be written, actions are denied.

### Safety API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/targets` | Register a target |
| GET | `/api/targets`, `/api/targets/{id}` | View targets |
| POST | `/api/targets/{id}/scope-check` | Dry-run policy check for a URL (sends nothing) |
| GET | `/api/safety/status` | Kill switch, limits, operator allowlist |
| POST | `/api/safety/kill-switch` | Emergency stop (`{"reason": "..."}`) |
| POST | `/api/safety/kill-switch/reset` | Re-allow actions (`{"reason": "..."}`) |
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
  monitoring/audit.py       Append-only audit log with redaction
tests/                      pytest suite (no network access)
frontend/
  vite.config.js   Dev server + /api proxy
  src/App.jsx      Dashboard shell and backend status check
  src/styles.css   Custom styles
```

## Known limitations

- No requests are sent to targets yet: no reconnaissance, AI reasoning, testing, verification or reporting.
- Registered targets are kept in memory and are lost when the backend restarts.
- Timeout, concurrency, response-size and retry limits are configured but will be enforced by the HTTP client in Milestone 3. DNS resolution checks (rebinding protection) also arrive with that client.
- The safety API has no authentication; it is intended for local use only.
- Both servers bind to `127.0.0.1` and are intended for local use only.

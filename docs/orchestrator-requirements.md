# Orchestrator requirements (carried forward from Milestone 3)

These are **mandatory requirements** for the milestone that introduces the
agent orchestrator / assessment lifecycle. They close gaps that Milestone 3
identified but deliberately did not build, because the orchestrator does not
exist yet. Each item must ship with regression tests.

## R1. One network gate, one client and one budget per assessment

### The gap (confirmed in Milestone 3)

`SafeHttpClient` creates its own `RequestBudget` and its own concurrency
`asyncio.Semaphore`. `Services.create_http_client()` can be called any number
of times, so code that creates several clients multiplies both limits:

| Clients created | Effective request budget | Effective concurrency |
|---|---|---|
| 1 | `max_requests_per_assessment` | `max_concurrent_requests` |
| N | N x budget | N x concurrency |

Nothing calls the client in Milestone 3, so this cannot happen yet, but the
orchestrator must make it impossible rather than merely unlikely.

### Required design: `NetworkGate` + assessment session (smallest reliable fix)

1. **One gate per process.** `build_services()` creates a single
   `NetworkGate`. It owns a process-wide concurrency semaphore sized
   `max_concurrent_requests`, shared by every client, so total concurrency
   can never exceed the configured limit, however many assessments exist.

2. **One entry point.** Replace `Services.create_http_client()` with:

   ```python
   async with services.open_assessment(target) as session:
       result = await session.http.request("GET", url)
   ```

   `open_assessment`, under a lock:
   - refuses if an assessment is already active (MVP: one at a time);
   - refuses unregistered targets (`TargetRegistry.is_registered`, identity);
   - creates **the** `RequestBudget` and **the** `SafeHttpClient` for this
     assessment, wired to the gate's shared semaphore;
   - audits `assessment_started` (fail closed: no audit, no assessment);
   - on exit: closes the client, releases the slot, audits `assessment_ended`.

3. **The client stops creating its own limits.** `SafeHttpClient` receives the
   budget and semaphore from the session. Its constructor requires a session
   token object that only `NetworkGate` creates, and `request()` refuses once
   the session is closed.

4. **Guard test.** A test asserts that `SafeHttpClient(` is constructed only
   inside the gate module, and that a second concurrent `open_assessment`
   is refused. (Python cannot make a constructor truly private; this catches
   mistakes in our own code. The AI layer never receives the client.)

5. **Halt propagation.** If the session's client halts (audit failure), the
   session is marked failed and the assessment ends; it cannot be resumed.

### Acceptance tests

- Two sequential `request()` calls in one session share one budget.
- Concurrent tasks within one session never exceed the global concurrency
  (server-observed maximum, as in `test_concurrency_limit_enforced`).
- A second `open_assessment` while one is active is refused.
- Requests after the session closes are refused without network activity.
- `SafeHttpClient` constructed outside the gate is caught by the guard test.

## R2. Other obligations the orchestrator inherits

- **Never bypass `SafeHttpClient`.** No other module may import `httpx`,
  `httpcore`, `socket` or `urllib.request` for target traffic (add a test).
- **Never pass decisions around.** The orchestrator passes URLs to the client;
  only the client asks the policy engine for decisions.
- **AI output is a proposal.** Model-proposed URLs, methods and payloads go
  through `SafeHttpClient.request()` like any other input; the model never
  receives the client, the registry, the kill switch or the audit log.
- **Respect halts.** On any `audit_unavailable` or `kill_switch_active`
  result, stop scheduling work and mark the assessment stopped; never retry.
- **POST stays opt-in per target**, and 307/308 redirects of a POST remain
  refused (no automatic body re-send).

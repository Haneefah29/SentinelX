# Orchestrator requirements (carried forward from Milestone 3)

These are **mandatory requirements** for the milestone that introduces the
agent orchestrator / assessment lifecycle. They close gaps that Milestone 3
identified but deliberately did not build, because the orchestrator does not
exist yet. Each item must ship with regression tests.

## Status (Milestone 4; R2 completed in Milestone 6)

| Requirement | Status | Where / tests |
|---|---|---|
| R1.1 One gate per process, shared semaphore | Done | `src/orchestrator/gate.py`; `test_concurrency_never_exceeds_the_global_limit` |
| R1.2 `open_assessment()` sole entry point, one at a time, audited start/end | Done | `test_orchestrator.py` |
| R1.2a One at a time is **process-wide** (across independent Services/gates) | Done | module-level slot in `gate.py`; `test_process_wide_gate.py` |
| R1.2b Emergency stop on any kill switch reaches the active assessment | Done | kill-switch activation listener; `test_api_emergency_stop_reaches_an_assessment_opened_elsewhere` |
| R1.2c Process-wide emergency-stop latch with audited, authority-only reset | Done | `gate.py` (`reset_emergency_stop`); `test_emergency_latch.py` |
| R1.3 Client receives budget + semaphore, needs a live token, refuses after close | Done | `test_no_requests_after_the_session_closes`, `test_token_cannot_be_forged_or_copied` |
| R1.4 Guard test | Done | `test_network_boundary.py` (AST scan) |
| R1.5 Halt propagation | Done | `test_failed_assessment_refuses_everything_even_after_reset` |
| R2 Network imports only in `src/tools/http/` | Done | `test_network_libraries_imported_only_by_the_http_tool` |
| R2 AI output is a proposal | Done (M6) | `src/agent/proposals.py` (`ProposalGuard`): strict JSON, item allowlist, target from the session, `normalise_observation` + policy dry run, code-enforced limits; `test_agent_proposals.py` |
| R2 Respect halts in a scheduler | Done (M6) | `src/agent/runner.py` (`AgentRunner`): halt check before every verification, stop on audit failure / terminal refusal, no retries; `test_agent_runner.py` |
| R2 Never pass decisions / never bypass the client | Done (M6) | `src/agent/` only calls `VerificationEngine.verify()`; AST guard `test_agent_boundary.py` |
| R3 Per-assessment model-call/batch limit counting failed and malformed responses | Done (M7) | `src/agent/model_client.py`: 1 call per assessment, module-level ledger keyed by the live assessment (a new selector cannot reset it), counted before the attempt, every outcome counts, `max_retries=0`, pre-call audit failure blocks the call; `test_model_client.py`. The guard-level gap remains pinned by `test_whole_batch_refusals_do_not_consume_the_item_budget_r3` and is now bounded by this limit |

Design decisions taken in Milestone 4:
- Test seams (fake resolver, spy backend) are injected only through
  `build_services(..., network_seams=...)`; `open_assessment()` takes only
  the target.
- The semaphore is created per session and bound to that session's event
  loop; using the session or its client from another loop is refused.
- A stopped or failed assessment never resumes; a kill-switch reset only
  allows a NEW assessment.
- The assessment slot is module-level (one per Python process), shared by
  every NetworkGate. Activating ANY kill switch in the process activates the
  kill switch of the gate that owns the active assessment, which cancels its
  in-flight work through the normal path. **Scope: one Python process. The
  MVP must run as a single worker** (no `uvicorn --workers N`).
- Any kill-switch activation also sets a process-wide **emergency-stop
  latch**; while set, every gate refuses new assessments
  (`emergency_stop_latched`). Only the designated reset authority (the API
  app's kill switch, first `create_app()` wins, never replaceable) can clear
  it, via `reset_emergency_stop`: refused while an assessment holds the slot;
  requires the audited `kill_switch_reset` AND `emergency_latch_cleared`
  writes to succeed (otherwise the latch stays set and the API switch is
  re-activated); refused if a new activation occurs during the reset. A plain
  `KillSwitch.reset()` never clears the latch.
- Tests start with a clean slot, latch and reset authority, and FAIL if they
  leak the slot (autouse fixture); the test-only reset is unreachable from
  `src/` (boundary test).
- Policy decisions carry an audit-only `context_id` (the assessment id).

## R3. Model-call / batch limit (mandatory for the AI integration milestone)

**Gap (identified in Milestone 6 review, deliberately not built in M6):**
`ProposalGuard`'s 100-proposal limit counts items it *examines*. A batch
refused **whole** (not text, over 32 KB, invalid JSON, duplicate keys, wrong
shape, more than 20 items) contains no examinable items, so it does not
consume that limit. A misbehaving model could therefore keep producing
malformed responses; each one is cheap, refused and audited, but nothing
bounds how many there are. Pinned by
`test_agent_proposals.py::test_whole_batch_refusals_do_not_consume_the_item_budget_r3`.

**Requirement for the layer that calls the model:**

1. A deterministic, code-enforced **per-assessment limit on model calls**
   (equivalently, on batches submitted to the guard).
2. It counts **every** call/response: successful, failed (API error,
   timeout), refused, malformed, oversized and empty responses alike.
3. When reached: no further model calls in that assessment; audited; the
   assessment continues or ends cleanly with what it has (no retries beyond
   the limit).
4. The limit is a code constant (or bounded setting), never a model instruction.
5. Regression tests: a model that returns only malformed output stops after
   exactly the limit; failed API calls count; the limit resets only for a new
   assessment.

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

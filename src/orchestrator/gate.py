"""NetworkGate: the ONLY place an assessment (and its HTTP client) is created.

    async with services.open_assessment(target) as session:
        result = await session.http.request("GET", url)

What the gate guarantees:

* ONE active assessment at a time PER PYTHON PROCESS (MVP), enforced by a
  module-level lock and slot shared by every NetworkGate / Services
  instance in the process. (Separate processes, e.g. several uvicorn
  workers, each have their own slot: SentinelX must run as ONE worker.)
* An emergency stop on ANY kill switch in the process reaches the active
  assessment, even if it was opened through another services instance
  (see `_propagate_emergency_stop`), and sets a process-wide latch: no gate
  opens a new assessment until an audited reset through the designated API
  kill switch (`reset_emergency_stop`).
* ONE request budget and ONE SafeHttpClient per assessment, both created
  here. The client is wired to the gate's concurrency semaphore, so every
  request of the assessment shares one concurrency limit.
* Assessments only start for registered targets, never while the kill
  switch is active, and only after `assessment_started` has been audited
  (fail closed: no audit, no assessment).
* Cleanup ALWAYS runs (normal exit, exception, cancellation, kill switch):
  the token is revoked (the client refuses everything from then on), the
  kill-switch registration is removed, the client is closed, the slot is
  released and `assessment_ended` is audited. Each step is isolated, so
  one failing step cannot skip the others.
* A stopped or failed assessment can never be resumed.

Event loops: an asyncio semaphore belongs to one event loop. The gate
creates the semaphore when a session opens, records that session's loop,
and refuses use of the session (and its client) from any other loop.
"""

import asyncio
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.token import AssessmentToken
from src.security.destination import DestinationPolicy
from src.security.kill_switch import KillSwitch, KillSwitchActiveError
from src.security.limits import RequestBudget, RequestLimits
from src.security.policy import PolicyEngine
from src.security.targets import Target, TargetRegistry
from src.tools.http.backend import Resolver
from src.tools.http.client import HttpResult, SafeHttpClient

# Session states. "starting" and "active" are live; the rest are final.
STARTING, ACTIVE, COMPLETED, STOPPED, FAILED = "starting", "active", "completed", "stopped", "failed"
_FINAL = frozenset({COMPLETED, STOPPED, FAILED})

PROPAGATED_STOP_ACTOR = "system:process-emergency-stop"


# ----------------------------------------------------------------------------
# Process-wide assessment slot.
#
# Module-level, so it is shared by EVERY NetworkGate in this Python process,
# however many Services instances exist. Holds the active session and the
# kill switch of the gate that owns it.
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class _SlotHolder:
    session: "AssessmentSession"
    gate: "NetworkGate"
    kill_switch: KillSwitch


_PROCESS_LOCK = threading.Lock()
_PROCESS_SLOT: _SlotHolder | None = None


def active_assessment() -> "AssessmentSession | None":
    """The process's active assessment, whichever services instance owns it."""
    return _PROCESS_SLOT.session if _PROCESS_SLOT else None


def _release_process_slot(session: "AssessmentSession") -> None:
    global _PROCESS_SLOT
    with _PROCESS_LOCK:
        if _PROCESS_SLOT is not None and _PROCESS_SLOT.session is session:
            _PROCESS_SLOT = None


# ----------------------------------------------------------------------------
# Process-wide emergency-stop latch.
#
# ANY kill-switch activation in the process sets it. While it is set, every
# NetworkGate refuses new assessments, whichever Services instance is used.
# It stays set after the stopped assessment has ended, and is cleared ONLY by
# reset_emergency_stop() on the designated reset authority (the API's kill
# switch), after every required audit write has succeeded.
# ----------------------------------------------------------------------------
@dataclass(frozen=True)
class _Latch:
    reason: str
    actor: str
    latched_at: str


@dataclass(frozen=True)
class _ResetAuthority:
    kill_switch: KillSwitch
    audit: AuditLog


_EMERGENCY_LATCH: _Latch | None = None
_LATCH_ACTIVATIONS = 0  # counts activations, so a reset never erases a newer stop
_RESET_AUTHORITY: _ResetAuthority | None = None


class EmergencyResetError(RuntimeError):
    """The process-wide emergency stop could not be reset. Nothing changed."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _set_latch(reason: str, actor: str) -> None:
    """Record an activation; the FIRST reason is kept while the latch is set."""
    global _EMERGENCY_LATCH, _LATCH_ACTIVATIONS
    with _PROCESS_LOCK:
        _LATCH_ACTIVATIONS += 1
        if _EMERGENCY_LATCH is None:
            _EMERGENCY_LATCH = _Latch(
                reason=reason, actor=actor, latched_at=datetime.now(timezone.utc).isoformat()
            )


def _latched_locked() -> _Latch | None:
    """Caller must hold _PROCESS_LOCK."""
    return _EMERGENCY_LATCH


def _is_reset_authority(kill_switch: KillSwitch) -> bool:
    authority = _RESET_AUTHORITY
    return authority is not None and authority.kill_switch is kill_switch


def _assessment_running() -> bool:
    return _PROCESS_SLOT is not None


def emergency_stop_status() -> dict:
    latch = _EMERGENCY_LATCH
    return {
        "latched": latch is not None,
        "reason": latch.reason if latch else None,
        "actor": latch.actor if latch else None,
        "latched_at": latch.latched_at if latch else None,
        "assessment_active": _assessment_running(),
    }


def is_reset_authority(kill_switch: KillSwitch) -> bool:
    return _is_reset_authority(kill_switch)


def designate_emergency_reset_authority(kill_switch: KillSwitch, audit: AuditLog) -> bool:
    """Make `kill_switch` the ONLY switch that can clear the process latch.

    First designation wins and can never be replaced (repeated create_app()
    calls do not take over). Returns True if `kill_switch` is the authority.
    Only src/api/main.py may call this (enforced by test_network_boundary.py).
    """
    global _RESET_AUTHORITY
    with _PROCESS_LOCK:
        if _RESET_AUTHORITY is None:
            _RESET_AUTHORITY = _ResetAuthority(kill_switch, audit)
        return _RESET_AUTHORITY.kill_switch is kill_switch


def reset_emergency_stop(kill_switch: KillSwitch, reason: str, actor: str = "api") -> dict:
    """Explicit, audited reset of the API-owned kill switch AND the latch.

    Refuses (raising, with nothing changed) unless:
      * `kill_switch` is the designated reset authority;
      * no assessment holds the process slot;
    then, in order, fail closed at each step:
      1. the kill switch's own audited reset (AuditError -> nothing cleared);
      2. the `emergency_latch_cleared` audit event (AuditError -> the kill
         switch is re-activated and the latch stays set);
      3. only now is the latch cleared, unless a NEW activation happened
         during the reset (then the latch stays set and the reset refuses).
    """
    global _EMERGENCY_LATCH
    with _PROCESS_LOCK:
        latch = _EMERGENCY_LATCH
        activations_before = _LATCH_ACTIVATIONS
    authority = _RESET_AUTHORITY
    if not _is_reset_authority(kill_switch):
        raise EmergencyResetError(
            "not_reset_authority",
            "Only the designated API kill switch can reset the process-wide emergency stop.",
        )
    if _assessment_running():
        raise EmergencyResetError(
            "assessment_active", "An assessment is still active; wait for it to end."
        )

    # 1. Audited reset of the API-owned kill switch (raises AuditError).
    kill_switch.reset(reason, actor=actor)

    if latch is not None:
        # 2. The latch clearance must be on record before it happens.
        try:
            authority.audit.record(
                "emergency_latch_cleared",
                reason=reason,
                actor=actor,
                latched_reason=latch.reason,
                latched_actor=latch.actor,
                latched_at=latch.latched_at,
            )
        except AuditError as exc:
            kill_switch.activate(
                f"Audit log unavailable while recording 'emergency_latch_cleared': {exc}",
                actor="system:audit-failure",
            )
            raise
        # 3. Clear, unless something new happened in the meantime.
        with _PROCESS_LOCK:
            if _LATCH_ACTIVATIONS != activations_before or _PROCESS_SLOT is not None:
                raise EmergencyResetError(
                    "new_activation_during_reset",
                    "A new emergency stop or assessment occurred during the reset; latch kept.",
                )
            _EMERGENCY_LATCH = None
    return {"latch_cleared": latch is not None, "kill_switch": kill_switch.status()}


def _propagate_emergency_stop(kill_switch: KillSwitch, reason: str, actor: str) -> None:
    """Kill-switch listener, called on EVERY activation in the process:

    1. sets the process-wide emergency-stop latch;
    2. stops the active assessment by activating the kill switch of the gate
       that owns it. That reuses the normal stop path: in-flight and queued
       requests are cancelled, the session becomes "stopped", and the owning
       instance audits the activation in its own log (PROPAGATED_STOP_ACTOR).
    The slot is read under the lock, but the activation happens AFTER the
    lock is released (activation calls listeners again: no deadlock).
    """
    _set_latch(reason, actor)
    with _PROCESS_LOCK:
        holder = _PROCESS_SLOT
    if holder is None or holder.kill_switch is kill_switch:
        return  # nothing running, or the owner's own switch (already handled)
    holder.kill_switch.activate(
        f"Process-wide emergency stop ({actor}): {reason}", actor=PROPAGATED_STOP_ACTOR
    )


KillSwitch.add_activation_listener(_propagate_emergency_stop)


def _reset_process_state_for_tests() -> None:
    """TEST-ONLY: clear the slot, the latch and the reset authority between
    tests (see tests/conftest.py).

    Production code must never call this; tests/test_network_boundary.py
    fails if anything under src/ references it.
    """
    global _PROCESS_SLOT, _EMERGENCY_LATCH, _LATCH_ACTIVATIONS, _RESET_AUTHORITY
    with _PROCESS_LOCK:
        _PROCESS_SLOT = None
        _EMERGENCY_LATCH = None
        _LATCH_ACTIVATIONS = 0
        _RESET_AUTHORITY = None


class AssessmentError(RuntimeError):
    """An assessment could not be opened (or continued). `code` is stable."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class NetworkSeams:
    """TEST-ONLY networking components (fake DNS resolver, spy socket layer).

    Supplied once, to `build_services(..., network_seams=...)`, by tests.
    The production app never sets them, and `open_assessment()` accepts no
    networking arguments, so callers cannot inject components per assessment.
    (Neither seam can weaken safety anyway: resolver answers are still
    validated by the DestinationPolicy, and a backend only ever receives
    already-validated IP addresses.)
    """

    resolver: Resolver | None = None
    network_backend: object | None = None


class AssessmentSession:
    """One assessment. Created only by NetworkGate.open_assessment()."""

    def __init__(self, assessment_id: str, target: Target, loop: asyncio.AbstractEventLoop):
        self.assessment_id = assessment_id
        self.target = target
        self.loop = loop
        self.started_monotonic = time.monotonic()
        self.failure_reason: str | None = None
        self._state = STARTING
        self._state_lock = threading.Lock()  # kill switch may call from another thread
        self._budget: RequestBudget | None = None
        self._client: SafeHttpClient | None = None
        self.http = SessionHttp(self)

    @property
    def state(self) -> str:
        return self._state

    @property
    def is_active(self) -> bool:
        return self._state == ACTIVE

    @property
    def requests_used(self) -> int:
        return self._budget.used if self._budget else 0

    @property
    def requests_remaining(self) -> int:
        return self._budget.remaining if self._budget else 0

    def _set_state(self, new_state: str, reason: str | None = None) -> None:
        """Move forward only. Final states are final, with one exception:
        "failed" (the most severe outcome, e.g. the end could not be
        audited) overrides "completed" or "stopped". Nothing leaves "failed"."""
        with self._state_lock:
            current = self._state
            if current in _FINAL and not (new_state == FAILED and current != FAILED):
                return
            if new_state == ACTIVE and current != STARTING:
                return
            self._state = new_state
            if reason and new_state in (STOPPED, FAILED):
                self.failure_reason = reason


class SessionHttp:
    """The only HTTP interface orchestrator code receives: just `request()`.

    It refuses once the session is no longer active, refuses use from a
    foreign event loop, and turns halting results into session state:
    `audit_unavailable` -> failed, `kill_switch_active` -> stopped.
    """

    def __init__(self, session: AssessmentSession):
        self._session = session

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | str | None = None,
        follow_redirects: bool = True,
    ) -> HttpResult:
        session = self._session
        method_name = method.upper() if isinstance(method, str) else str(method)

        if not session.is_active or session._client is None:
            return HttpResult(
                "denied", "assessment_not_active",
                f"Assessment {session.assessment_id} is {session.state}; no further requests.",
                method_name,
            )
        if asyncio.get_running_loop() is not session.loop:
            return HttpResult(
                "denied", "wrong_event_loop",
                "This assessment belongs to a different event loop.", method_name,
            )

        result = await session._client.request(
            method, url, headers=headers, content=content, follow_redirects=follow_redirects
        )
        # Respect halts: never keep going after an audit failure or a stop.
        if result.code == "audit_unavailable":
            session._set_state(FAILED, result.audit_failure or result.message)
        elif result.code == "kill_switch_active":
            session._set_state(STOPPED, "Kill switch activated.")
        return result


class NetworkGate:
    def __init__(
        self,
        *,
        policy: PolicyEngine,
        kill_switch: KillSwitch,
        audit: AuditLog,
        limits: RequestLimits,
        targets: TargetRegistry,
        destinations: DestinationPolicy,
        seams: NetworkSeams | None = None,
    ):
        self._policy = policy
        self._kill_switch = kill_switch
        self._audit = audit
        self._limits = limits
        self._targets = targets
        self._destinations = destinations
        self._seams = seams or NetworkSeams()
        # Guards this gate's own token/semaphore. The assessment SLOT is
        # process-wide (_PROCESS_LOCK / _PROCESS_SLOT), not per gate.
        self._lock = threading.Lock()
        self._live_token: AssessmentToken | None = None
        self._semaphore: asyncio.Semaphore | None = None

    @property
    def active_session(self) -> AssessmentSession | None:
        """The active assessment, if THIS gate owns the process-wide slot."""
        holder = _PROCESS_SLOT
        return holder.session if holder is not None and holder.gate is self else None

    def _has_issued(self, token) -> bool:
        """Token validity check (see token.py): identity with the live token."""
        return token is not None and token is self._live_token

    # -- the entry point ------------------------------------------------------
    @asynccontextmanager
    async def open_assessment(self, target: Target):
        loop = asyncio.get_running_loop()
        session = self._claim_slot(target, loop)  # raises AssessmentError if refused

        started_audited = False
        unregister = None
        error: BaseException | None = None
        try:
            # 1. Nothing exists until the start is on record (fail closed).
            self._record_or_halt(
                "assessment_started",
                assessment_id=session.assessment_id,
                target_id=target.id,
                limits=asdict(self._limits),
            )
            started_audited = True

            # 2. The ONE budget, semaphore, token and client of this assessment.
            budget = RequestBudget(self._limits.max_requests_per_assessment)
            semaphore = asyncio.Semaphore(self._limits.max_concurrent_requests)
            token = AssessmentToken(self, session.assessment_id, target.id, loop)
            with self._lock:
                self._semaphore = semaphore
                self._live_token = token
            session._budget = budget
            session._client = SafeHttpClient(
                target,
                self._policy,
                self._kill_switch,
                self._audit,
                self._limits,
                self._destinations,
                token=token,
                budget=budget,
                semaphore=semaphore,
                resolver=self._seams.resolver,
                network_backend=self._seams.network_backend,
            )

            # 3. A kill switch stops the assessment. Raises if it is already
            #    active (it may have been activated after the slot was claimed).
            unregister = self._kill_switch.register_cancellable(
                f"assessment {session.assessment_id}",
                lambda: session._set_state(STOPPED, "Kill switch activated."),
            )

            session._set_state(ACTIVE)
            yield session

        except KillSwitchActiveError as exc:
            error = exc
            session._set_state(STOPPED, "Kill switch was activated while the assessment was starting.")
            raise AssessmentError("kill_switch_active", str(exc)) from exc
        except BaseException as exc:  # includes cancellation of the caller's task
            error = exc
            if isinstance(exc, asyncio.CancelledError):
                session._set_state(STOPPED, "Assessment task was cancelled.")
            else:
                session._set_state(FAILED, f"{type(exc).__name__}: {exc}")
            raise
        finally:
            await self._cleanup(session, unregister, started_audited, error)

    # -- steps --------------------------------------------------------------------
    def _claim_slot(self, target: Target, loop) -> AssessmentSession:
        global _PROCESS_SLOT
        refusal = None
        with _PROCESS_LOCK:  # process-wide: shared by every gate in this process
            latch = _latched_locked()
            if self._kill_switch.is_active:
                refusal = ("kill_switch_active", "The kill switch is active.")
            elif latch is not None:
                refusal = (
                    "emergency_stop_latched",
                    f"A process-wide emergency stop is in effect ({latch.actor}: {latch.reason}); "
                    "an audited reset through the API is required.",
                )
            elif not self._targets.is_registered(target):
                refusal = ("target_not_registered", "Assessments can only use registered targets.")
            elif _PROCESS_SLOT is not None:
                refusal = (
                    "assessment_active",
                    f"Assessment {_PROCESS_SLOT.session.assessment_id} is still active in this "
                    "process (one at a time).",
                )
            else:
                session = AssessmentSession(uuid.uuid4().hex[:12], target, loop)
                _PROCESS_SLOT = _SlotHolder(session, self, self._kill_switch)  # slot reserved
                return session

        # Refusals are recorded too; if even that fails, AuditError propagates
        # (and the kill switch is activated) instead of a silent refusal.
        self._record_or_halt(
            "assessment_refused",
            target_id=getattr(target, "id", None),
            code=refusal[0],
            reason=refusal[1],
        )
        raise AssessmentError(*refusal)

    async def _cleanup(self, session, unregister, started_audited, error) -> None:
        problems: list[str] = []
        cancelled_during_cleanup: BaseException | None = None

        # a. Revoke the token FIRST: from this instant the client refuses
        #    every request, redirect and retry, even if code still holds it.
        #    (One active session at a time, so the live token is this one's.)
        with self._lock:
            self._live_token = None

        # b. Leave the kill switch's list of pending work.
        if unregister is not None:
            try:
                unregister()
            except Exception as exc:
                problems.append(f"kill-switch unregister failed: {exc!r}")

        # c. Close the HTTP client (drops any open connections).
        if session._client is not None:
            try:
                await session._client.aclose()
            except asyncio.CancelledError as exc:
                cancelled_during_cleanup = exc  # finish cleanup, re-raise below
            except Exception as exc:
                problems.append(f"client close failed: {exc!r}")

        # d. Decide the final state.
        if error is None and session.state in (STARTING, ACTIVE):
            session._set_state(COMPLETED)
        elif session.state not in _FINAL:
            session._set_state(FAILED, "Assessment ended without a final state.")

        # e. Record the end (if the start was recorded), THEN release the slot.
        #    If this audit write fails the kill switch is activated BEFORE the
        #    slot is released, so no new assessment can start unaudited.
        end_error: AuditError | None = None
        try:
            if started_audited:
                try:
                    self._audit.record(
                        "assessment_ended",
                        assessment_id=session.assessment_id,
                        target_id=session.target.id,
                        state=session.state,
                        reason=session.failure_reason,
                        requests_used=session.requests_used,
                        duration_seconds=round(time.monotonic() - session.started_monotonic, 3),
                        cleanup_problems=problems,
                    )
                except AuditError as exc:
                    end_error = exc
                    session._set_state(FAILED, f"assessment_ended could not be audited: {exc}")
                    self._kill_switch.activate(
                        f"Audit log unavailable while recording 'assessment_ended': {exc}",
                        actor="system:audit-failure",
                    )
        finally:
            with self._lock:
                self._semaphore = None
                self._live_token = None
            _release_process_slot(session)  # ALWAYS: every exit path ends here

        if end_error is not None:
            raise end_error  # chained to the body's exception, if there was one
        if cancelled_during_cleanup is not None and error is None:
            raise cancelled_during_cleanup

    def _record_or_halt(self, event_type: str, **details) -> None:
        try:
            self._audit.record(event_type, **details)
        except AuditError as exc:
            self._kill_switch.activate(
                f"Audit log unavailable while recording '{event_type}': {exc}",
                actor="system:audit-failure",
            )
            raise

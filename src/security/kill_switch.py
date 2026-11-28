"""Emergency stop.

The kill switch is enforced by code, not by the UI:

1. The PolicyEngine checks it FIRST on every decision, so once it is active
   no new action is ever approved.
2. Work in progress registers a "cancel" callback. Activation calls every
   registered callback so pending work is cancelled where possible.
3. Registering new work while the switch is active raises an error, so work
   cannot sneak in after the stop.
4. It stays active until an explicit, audited reset.
5. Process-wide reach: activating ANY KillSwitch notifies class-level
   activation listeners. The assessment gate registers one, so an emergency
   stop pressed on one services instance also stops the process's active
   assessment even if it was opened through another instance.

Note for later milestones: to cancel an asyncio task from this (possibly
different) thread, register `lambda: loop.call_soon_threadsafe(task.cancel)`.
"""

import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable, Iterator

from src.monitoring.audit import AuditLog


class KillSwitchActiveError(RuntimeError):
    """Raised when work is attempted while the kill switch is active."""


class KillSwitch:
    # Process-wide: called as listener(kill_switch, reason, actor) after ANY
    # instance is activated. Registered once at import by the gate module.
    _activation_listeners: list[Callable[["KillSwitch", str, str], object]] = []

    @classmethod
    def add_activation_listener(cls, listener: Callable[["KillSwitch", str, str], object]) -> None:
        if listener not in cls._activation_listeners:
            cls._activation_listeners.append(listener)

    def __init__(self, audit: AuditLog):
        self._audit = audit
        self._active = threading.Event()
        self._lock = threading.Lock()
        self._cancellers: dict[int, tuple[str, Callable[[], object]]] = {}
        self._next_id = 0
        self.reason: str | None = None
        self.activated_at: datetime | None = None
        # Activations whose audit write failed (see activate()).
        self._unaudited: list[dict] = []
        self._barrier_owner: int | None = None  # thread holding activation_barrier()

    @property
    def is_active(self) -> bool:
        return self._active.is_set()

    def raise_if_active(self) -> None:
        if self.is_active:
            raise KillSwitchActiveError(f"Kill switch is active: {self.reason}")

    def register_cancellable(
        self, description: str, cancel: Callable[[], object]
    ) -> Callable[[], None]:
        """Register pending work. Returns a function to unregister it when done."""
        with self._lock:
            if self.is_active:
                raise KillSwitchActiveError("Kill switch is active; new work is not allowed.")
            handle = self._next_id
            self._next_id += 1
            self._cancellers[handle] = (description, cancel)

        def unregister() -> None:
            with self._lock:
                self._cancellers.pop(handle, None)

        return unregister

    @contextmanager
    def activation_barrier(self) -> Iterator[bool]:
        """Briefly hold off activation of THIS switch for a short critical section.

        Yields True if the switch is inactive; it then stays inactive until
        the block exits. activate() called meanwhile (from any thread) waits
        for the block to finish and then proceeds normally, so the block and
        an activation can never interleave.

        Scope: only activation of this KillSwitch instance is held off. A
        process-wide emergency stop sets the gate's latch first and reaches
        this switch afterwards (through the gate's activation listener), so
        the latch can become set while the barrier is held.

        Rules for the body (it holds this switch's lock):
          * keep it short: no awaits, no network, at most one audit write;
          * never call a method of this switch that takes the same lock
            (activate, reset, register_cancellable, status, pending_count,
            or a nested activation_barrier). A nested barrier raises
            RuntimeError instead of deadlocking.
        """
        if self._barrier_owner == threading.get_ident():
            raise RuntimeError("activation_barrier() is not reentrant")
        with self._lock:
            self._barrier_owner = threading.get_ident()
            try:
                yield not self.is_active
            finally:
                self._barrier_owner = None

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._cancellers)

    def activate(self, reason: str, actor: str = "operator") -> dict:
        """Stop everything. Safe to call more than once."""
        with self._lock:
            already_active = self.is_active
            if not already_active:
                self._active.set()  # from here on, every policy check denies
                self.reason = reason
                self.activated_at = datetime.now(timezone.utc)
            to_cancel = list(self._cancellers.values())
            self._cancellers.clear()

        cancelled, failed = [], []
        # Callbacks run outside the lock so a slow/buggy one cannot deadlock us.
        for description, cancel in to_cancel:
            try:
                cancel()
                cancelled.append(description)
            except Exception as exc:  # keep cancelling the others regardless
                failed.append({"work": description, "error": repr(exc)})

        result = {
            "already_active": already_active,
            "cancelled": cancelled,
            "cancel_failures": failed,
        }
        # The stop has ALREADY taken effect above; a logging failure must
        # never undo or delay it. But the failure is not hidden either: it is
        # returned to the caller, kept in memory, shown by status(), and
        # written into the audit log by the next successful reset.
        try:
            self._audit.record("kill_switch_activated", reason=reason, actor=actor, **result)
            result["audit_recorded"] = True
        except Exception as exc:
            result["audit_recorded"] = False
            result["audit_error"] = repr(exc)
            with self._lock:
                self._unaudited.append(
                    {
                        "event": "kill_switch_activated",
                        "reason": reason,
                        "actor": actor,
                        "at": datetime.now(timezone.utc).isoformat(),
                        "error": repr(exc),
                    }
                )
                del self._unaudited[:-50]  # keep the most recent 50

        # Process-wide reach (e.g. stop the active assessment even if it
        # belongs to another services instance). Runs outside our lock; a
        # failing listener is reported, never silently ignored, and never
        # prevents the stop above (which has already taken effect).
        listener_failures = []
        for listener in list(type(self)._activation_listeners):
            try:
                listener(self, reason, actor)
            except Exception as exc:
                listener_failures.append(repr(exc))
        if listener_failures:
            result["listener_failures"] = listener_failures
        return result

    def reset(self, reason: str, actor: str = "operator") -> None:
        """Deliberately re-allow actions. Always audited first.

        If the audit log is still broken this raises and the switch stays
        active. Activations that could not be audited earlier are written
        into this reset event, so the trail ends up complete.
        """
        with self._lock:
            unaudited = list(self._unaudited)
        self._audit.record(
            "kill_switch_reset", reason=reason, actor=actor, previously_unaudited=unaudited
        )
        with self._lock:
            self._active.clear()
            self.reason = None
            self.activated_at = None
            self._unaudited.clear()

    def status(self) -> dict:
        with self._lock:
            unaudited = list(self._unaudited)
        return {
            "active": self.is_active,
            "reason": self.reason,
            "activated_at": self.activated_at.isoformat() if self.activated_at else None,
            "pending_work": self.pending_count,
            "unaudited_events": unaudited,
        }

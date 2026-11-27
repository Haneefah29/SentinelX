"""Emergency stop.

The kill switch is enforced by code, not by the UI:

1. The PolicyEngine checks it FIRST on every decision, so once it is active
   no new action is ever approved.
2. Work in progress registers a "cancel" callback. Activation calls every
   registered callback so pending work is cancelled where possible.
3. Registering new work while the switch is active raises an error, so work
   cannot sneak in after the stop.
4. It stays active until an explicit, audited reset.

Note for later milestones: to cancel an asyncio task from this (possibly
different) thread, register `lambda: loop.call_soon_threadsafe(task.cancel)`.
"""

import threading
from datetime import datetime, timezone
from typing import Callable

from src.monitoring.audit import AuditLog


class KillSwitchActiveError(RuntimeError):
    """Raised when work is attempted while the kill switch is active."""


class KillSwitch:
    def __init__(self, audit: AuditLog):
        self._audit = audit
        self._active = threading.Event()
        self._lock = threading.Lock()
        self._cancellers: dict[int, tuple[str, Callable[[], object]]] = {}
        self._next_id = 0
        self.reason: str | None = None
        self.activated_at: datetime | None = None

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
        # Auditing is best effort here: a logging failure must never prevent
        # the stop itself, which has already taken effect above.
        try:
            self._audit.record("kill_switch_activated", reason=reason, actor=actor, **result)
        except Exception:
            pass
        return result

    def reset(self, reason: str, actor: str = "operator") -> None:
        """Deliberately re-allow actions. Always audited first."""
        self._audit.record("kill_switch_reset", reason=reason, actor=actor)
        with self._lock:
            self._active.clear()
            self.reason = None
            self.activated_at = None

    def status(self) -> dict:
        return {
            "active": self.is_active,
            "reason": self.reason,
            "activated_at": self.activated_at.isoformat() if self.activated_at else None,
            "pending_work": self.pending_count,
        }

"""Request limits and per-assessment request budgets.

`RequestLimits` is a read-only snapshot of the configured limits. The policy
engine enforces the request budget and redirect limit now; the HTTP client
built in Milestone 3 will enforce timeout, concurrency, response size and
retries using these same values.
"""

import threading
from dataclasses import dataclass

from src.config import Settings


@dataclass(frozen=True)
class RequestLimits:
    max_requests_per_assessment: int
    request_timeout_seconds: float
    max_concurrent_requests: int
    max_response_bytes: int
    max_redirects: int
    max_retries: int

    @classmethod
    def from_settings(cls, settings: Settings) -> "RequestLimits":
        return cls(
            max_requests_per_assessment=settings.max_requests_per_assessment,
            request_timeout_seconds=settings.request_timeout_seconds,
            max_concurrent_requests=settings.max_concurrent_requests,
            max_response_bytes=settings.max_response_bytes,
            max_redirects=settings.max_redirects,
            max_retries=settings.max_retries,
        )


class RequestBudget:
    """Counts requests for one assessment and refuses once the limit is hit.

    Thread-safe: two workers cannot both take the "last" request.
    """

    def __init__(self, max_requests: int):
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1")
        self._max = max_requests
        self._used = 0
        self._lock = threading.Lock()

    def try_consume(self) -> bool:
        with self._lock:
            if self._used >= self._max:
                return False
            self._used += 1
            return True

    @property
    def used(self) -> int:
        return self._used

    @property
    def remaining(self) -> int:
        return self._max - self._used

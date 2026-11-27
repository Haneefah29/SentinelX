"""SafeHttpClient: the ONLY way SentinelX sends HTTP requests.

Request lifecycle (each step is a separate method below):

    request()
      1. _check_request_inputs   caller headers/body sanity (no Host override etc.)
      2. kill switch registration (BEFORE anything is sent; fails if stopped)
      3. _run (as a cancellable task, inside the concurrency semaphore)
           a. policy.authorise_request          scope + budget + audit
           b. _approval_problem                 refuse denials and dry runs
           c. _send_with_retries -> _send_once  send ONLY decision.url,
                                                via the DNS-pinning transport,
                                                within an overall deadline,
                                                reading at most max_response_bytes
           d. audit the response (fail closed)
           e. redirect? -> policy.authorise_redirect with OUR counter, loop to b.
      4. result returned as an HttpResult (never raises for network problems)

Construction is restricted to the NetworkGate (src/orchestrator/gate.py):
the client demands a live AssessmentToken plus the assessment's budget and
concurrency semaphore, all created by the gate. So there is exactly one
budget and one concurrency limit per assessment. Callers of request() never
supply a budget, a redirect count or a policy decision.
"""

import asyncio
import time
from dataclasses import dataclass, field

import httpx

from src.monitoring.audit import AuditError, AuditLog
from src.orchestrator.token import AssessmentToken
from src.security.destination import DestinationError, DestinationPolicy
from src.security.kill_switch import KillSwitch, KillSwitchActiveError
from src.security.limits import RequestBudget, RequestLimits
from src.security.policy import PolicyDecision, PolicyEngine
from src.security.targets import Target
from src.tools.http.backend import PinnedNetworkBackend, PinnedTransport, Resolver, system_resolver

USER_AGENT = "SentinelX/0.1 (authorised security assessment)"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
RETRYABLE_METHODS = frozenset({"GET", "HEAD"})  # never retry POST: it may not be idempotent
MAX_REQUEST_BODY_BYTES = 1_000_000

# Headers a caller may not set. Host/SNI must match the approved URL;
# framing and connection headers are managed by the HTTP library; we always
# ask for uncompressed responses so size limits are meaningful.
FORBIDDEN_REQUEST_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "proxy-authorization",
        "proxy-connection",
        "accept-encoding",
    }
)


@dataclass
class HttpResult:
    """Outcome of one logical request (including any redirects followed).

    outcome: "completed" | "denied" | "failed" | "cancelled"
    code:    "ok" when completed, otherwise a stable machine-readable reason
    audit_failure: set when an audit write failed. Such results always have
                   outcome="failed", code="audit_unavailable", and the client
                   and the global kill switch are halted.
    """

    outcome: str
    code: str
    message: str
    method: str
    final_url: str | None = None
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    redirect_chain: list[str] = field(default_factory=list)
    destination_ip: str | None = None
    network_attempts: int = 0
    elapsed_seconds: float = 0.0
    audit_failure: str | None = None

    @property
    def completed(self) -> bool:
        return self.outcome == "completed"


class _HopFailure(Exception):
    """Internal: one network hop failed. `retryable` only for connect errors."""

    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable


@dataclass
class _Hop:
    status_code: int
    headers: httpx.Headers
    content: bytes
    destination_ip: str | None
    elapsed: float


@dataclass
class _Progress:
    method: str
    started: float
    chain: list[str] = field(default_factory=list)
    attempts: int = 0
    retries_used: int = 0


class SafeHttpClient:
    """Exactly one per assessment, created ONLY by the NetworkGate."""

    def __init__(
        self,
        target: Target,
        policy: PolicyEngine,
        kill_switch: KillSwitch,
        audit: AuditLog,
        limits: RequestLimits,
        destination_policy: DestinationPolicy,
        *,
        token: AssessmentToken,
        budget: RequestBudget,
        semaphore: asyncio.Semaphore,
        resolver: Resolver | None = None,
        network_backend=None,
    ):
        # Only the gate can supply a LIVE token (see orchestrator/token.py),
        # so a client built anywhere else is refused right here.
        if not isinstance(token, AssessmentToken) or not token.is_valid():
            raise PermissionError(
                "SafeHttpClient can only be created by the NetworkGate for a live assessment."
            )
        if token.target_id != getattr(target, "id", None):
            raise PermissionError("Assessment token does not belong to this target.")
        if not isinstance(budget, RequestBudget) or not isinstance(semaphore, asyncio.Semaphore):
            raise TypeError("budget and semaphore must come from the assessment session.")
        # `resolver` and `network_backend` are test seams (set once via
        # build_services, never per assessment). Neither can weaken safety:
        # resolver answers are still validated by the DestinationPolicy, and
        # a custom network_backend only ever receives validated IP literals.
        # There is deliberately NO option to disable TLS verification.
        self._target = target
        self._policy = policy
        self._kill_switch = kill_switch
        self._audit = audit
        self._limits = limits
        self._token = token
        # Owned by the assessment session: one budget and one concurrency
        # limit for the whole assessment.
        self._budget = budget
        self._semaphore = semaphore
        # Set (permanently) once an audit write fails: no further requests.
        self._halted_reason: str | None = None

        backend = PinnedNetworkBackend(
            destination_policy, resolver or system_resolver, inner=network_backend
        )
        self._transport = PinnedTransport(backend, max_connections=limits.max_concurrent_requests)
        self._client = httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,  # WE decide about every redirect
            trust_env=False,  # ignore proxy/cert environment variables
            timeout=httpx.Timeout(limits.request_timeout_seconds),
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
        )

    # -- lifecycle ------------------------------------------------------------
    async def __aenter__(self) -> "SafeHttpClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    @property
    def requests_used(self) -> int:
        return self._budget.used

    @property
    def requests_remaining(self) -> int:
        return self._budget.remaining

    @property
    def transport(self) -> PinnedTransport:
        return self._transport

    @property
    def halted_reason(self) -> str | None:
        """Why this client refuses all further requests (audit failure), if it does."""
        return self._halted_reason

    # -- public entry point ---------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | str | None = None,
        follow_redirects: bool = True,
    ) -> HttpResult:
        started = time.monotonic()
        method = method.upper() if isinstance(method, str) else str(method)

        # The assessment is over (or this client was never legitimately
        # issued): refuse with no audit, policy or network activity at all.
        if not self._token.is_valid():
            return HttpResult(
                "denied", "assessment_closed",
                "The assessment this client belonged to has ended.", method,
                elapsed_seconds=time.monotonic() - started,
            )
        if asyncio.get_running_loop() is not self._token.loop:
            return HttpResult(
                "denied", "wrong_event_loop",
                "This client belongs to a different event loop.", method,
                elapsed_seconds=time.monotonic() - started,
            )

        if self._halted_reason is not None:
            # A previous audit failure stopped this assessment for good. Not
            # even a refusal is written: the audit log is known to be broken.
            return HttpResult(
                "failed", "audit_unavailable",
                f"Client halted after an audit failure: {self._halted_reason}",
                method, audit_failure=self._halted_reason,
                elapsed_seconds=time.monotonic() - started,
            )

        problem = self._check_request_inputs(method, headers, content)
        if problem:
            return self._reject(method, url, *problem, started)

        # Register with the kill switch BEFORE anything can be sent. If the
        # switch is already active this raises and nothing happens. If it is
        # activated later, `cancel` interrupts the task wherever it is
        # (waiting for a slot, resolving DNS, connecting, reading).
        loop = asyncio.get_running_loop()
        state: dict = {"task": None, "stop_requested": False}

        def cancel() -> None:
            state["stop_requested"] = True
            task = state["task"]
            if task is not None:
                loop.call_soon_threadsafe(task.cancel)  # safe from any thread

        try:
            unregister = self._kill_switch.register_cancellable(
                f"HTTP {method} for target {self._target.id}", cancel
            )
        except KillSwitchActiveError:
            return self._reject(
                method, url, "kill_switch_active", "Kill switch is active; request not sent.", started
            )

        task = asyncio.create_task(
            self._run(method, url, dict(headers or {}), content, follow_redirects, started)
        )
        state["task"] = task
        if state["stop_requested"]:  # stop arrived between registering and here
            task.cancel()

        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                # The CALLER is being cancelled: stop our work and propagate.
                task.cancel()
                raise
            return self._cancelled(method, url, started)
        finally:
            unregister()

    # -- steps ----------------------------------------------------------------
    @staticmethod
    def _check_request_inputs(method, headers, content) -> tuple[str, str] | None:
        if headers is not None:
            if not isinstance(headers, dict):
                return ("invalid_header", "Headers must be a dict of strings.")
            for name, value in headers.items():
                if not isinstance(name, str) or not isinstance(value, str):
                    return ("invalid_header", "Header names and values must be strings.")
                if any(ch in name + value for ch in "\r\n\0"):
                    return ("invalid_header", "Header contains CR, LF or NUL characters.")
                if name.strip().lower() in FORBIDDEN_REQUEST_HEADERS:
                    return ("forbidden_header", f"The '{name}' header may not be set by callers.")
        if content is not None:
            if not isinstance(content, (bytes, str)):
                return ("invalid_body", "Request body must be bytes or str.")
            size = len(content.encode() if isinstance(content, str) else content)
            if size > MAX_REQUEST_BODY_BYTES:
                return ("request_body_too_large", f"Request body exceeds {MAX_REQUEST_BODY_BYTES} bytes.")
            if method in ("GET", "HEAD"):
                return ("body_not_allowed", f"{method} requests may not carry a body.")
        return None

    async def _run(self, method, url, headers, content, follow_redirects, started) -> HttpResult:
        progress = _Progress(method=method, started=started)
        async with self._semaphore:  # concurrency limit (waiting is cancellable)
            decision = self._policy.authorise_request(
                self._target, method, url, self._budget, context_id=self._token.assessment_id
            )
            redirects_followed = 0  # OUR counter; callers cannot supply one

            while True:
                if not self._token.is_valid():
                    # The assessment ended while this request was queued or
                    # mid-redirect: nothing more is sent.
                    return self._result(
                        "denied", "assessment_closed",
                        "The assessment ended before this hop was sent.", progress,
                    )
                refusal = self._approval_problem(decision, url, progress)
                if refusal:
                    return refusal
                progress.chain.append(decision.url)

                sent = await self._send_with_retries(decision, headers, content, progress)
                if isinstance(sent, HttpResult):
                    return sent  # failure or denial, already recorded
                # `decision` may have changed if a retry was re-authorised.
                hop, decision = sent

                error = self._record(
                    "http_response",
                    target_id=self._target.id,
                    method=decision.method,
                    url=decision.url,
                    status_code=hop.status_code,
                    bytes=len(hop.content),
                    destination_ip=hop.destination_ip,
                    elapsed_seconds=round(hop.elapsed, 4),
                )
                if error:
                    # Fail closed: data we could not record is not handed on.
                    return self._audit_failure_result(
                        error, "response received", method, started, progress, decision
                    )

                location = hop.headers.get("location")
                if follow_redirects and hop.status_code in REDIRECT_STATUSES and location:
                    if hop.status_code in (307, 308) and decision.method not in RETRYABLE_METHODS:
                        # 307/308 tell the client to repeat the SAME method with
                        # the SAME body at another URL. Doing that automatically
                        # would let a server forward our POST body to a
                        # different endpoint. Refused; there is no override.
                        return self._refuse_body_redirect(hop, location, method, started, progress, decision)
                    next_method = self._redirect_method(decision.method, hop.status_code)
                    if next_method != decision.method:
                        content = None  # method changed to GET/HEAD: drop the body
                    decision = self._policy.authorise_redirect(
                        self._target,
                        decision.url,
                        location,
                        redirects_followed,
                        self._budget,
                        method=next_method,
                        context_id=self._token.assessment_id,
                    )
                    redirects_followed += 1
                    continue

                return self._result(
                    "completed", "ok", "Request completed.", progress,
                    decision=decision, hop=hop,
                )

    def _approval_problem(self, decision: PolicyDecision, url, progress: _Progress) -> HttpResult | None:
        """Only a real, allowed, non-dry-run decision may lead to a request."""
        if decision.code == "audit_unavailable":
            # The policy engine could not record its decision (and has already
            # tripped the kill switch). This client stops for good as well.
            self._halt(decision.reason)
            return self._audit_failure_result(
                decision.reason, "policy decision", progress.method, progress.started, progress, decision
            )
        if decision.dry_run:
            error = self._record(
                "http_request_rejected",
                target_id=self._target.id, code="dry_run_decision", url=url,
            )
            if error:
                return self._audit_failure_result(
                    error, "denied/dry_run_decision", progress.method, progress.started, progress
                )
            return self._result(
                "denied", "dry_run_decision",
                "A dry-run decision is never permission to send a request.", progress,
            )
        if not decision.allowed:
            return self._result("denied", decision.code, decision.reason, progress, decision=decision)
        if not decision.url:
            return self._result("denied", "missing_canonical_url", "Decision has no URL.", progress)
        return None

    async def _send_with_retries(self, decision, headers, content, progress):
        """Returns (hop, decision) on success, or an HttpResult on failure."""
        while True:
            progress.attempts += 1
            try:
                return await self._send_once(decision, headers, content), decision
            except _HopFailure as failure:
                can_retry = (
                    failure.retryable
                    and decision.method in RETRYABLE_METHODS
                    and progress.retries_used < self._limits.max_retries
                )
                error = self._record(
                    "http_request_failed",
                    target_id=self._target.id,
                    method=decision.method,
                    url=decision.url,
                    code=failure.code,
                    error=failure.message,
                    attempt=progress.attempts,
                    will_retry=can_retry,
                )
                if error:  # no retry: an unrecordable failure stops everything
                    return self._audit_failure_result(
                        error, f"failed/{failure.code}", progress.method, progress.started,
                        progress, decision,
                    )
                if not can_retry:
                    return self._result("failed", failure.code, failure.message, progress, decision=decision)
                progress.retries_used += 1
                # A retry is a new request: it must be authorised (and paid for) again.
                if not self._token.is_valid():
                    return self._result(
                        "denied", "assessment_closed",
                        "The assessment ended before the retry was sent.", progress,
                        decision=decision,
                    )
                decision = self._policy.authorise_request(
                    self._target, decision.method, decision.url, self._budget,
                    context_id=self._token.assessment_id,
                )
                refusal = self._approval_problem(decision, decision.url, progress)
                if refusal:
                    return refusal

    async def _send_once(self, decision: PolicyDecision, headers, content) -> _Hop:
        # ONLY the canonical URL from the approved decision is ever sent.
        request = self._client.build_request(
            decision.method, decision.url, headers=headers, content=content
        )
        started = time.monotonic()
        try:
            # Overall deadline for the whole hop (DNS + connect + headers +
            # body). Per-phase timeouts alone would let a server drip one
            # byte just before each read timeout, forever ("slowloris").
            async with asyncio.timeout(self._limits.request_timeout_seconds):
                response = await self._client.send(request, stream=True)
                try:
                    return await self._read_response(response, started)
                finally:
                    await response.aclose()
        except TimeoutError:
            raise _HopFailure("timeout", "Request exceeded the overall time limit.") from None
        except DestinationError as exc:
            raise _HopFailure(exc.code, exc.message) from None
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            raise _HopFailure("connect_failed", f"{type(exc).__name__}: {exc}", retryable=True) from None
        except httpx.TimeoutException as exc:
            raise _HopFailure("timeout", f"{type(exc).__name__}: {exc}") from None
        except httpx.HTTPError as exc:
            raise _HopFailure("http_error", f"{type(exc).__name__}: {exc}") from None

    async def _read_response(self, response: httpx.Response, started: float) -> _Hop:
        max_bytes = self._limits.max_response_bytes

        declared = response.headers.get("content-length")
        if declared is not None:
            try:
                declared_size = int(declared)
            except ValueError:
                raise _HopFailure("invalid_response", "Invalid Content-Length header.") from None
            if declared_size > max_bytes:
                raise _HopFailure(
                    "response_too_large", f"Declared size {declared_size} exceeds {max_bytes} bytes."
                )

        # We asked for "identity". A compressed body could expand enormously
        # when decoded (a "decompression bomb"), so it is refused.
        encoding = response.headers.get("content-encoding", "").strip().lower()
        if encoding not in ("", "identity"):
            raise _HopFailure(
                "unsupported_content_encoding", f"Compressed responses ('{encoding}') are refused."
            )

        # The real socket peer, read from the connection itself (proof of
        # where we actually connected).
        destination_ip = None
        stream = response.extensions.get("network_stream")
        if stream is not None:
            address = stream.get_extra_info("server_addr")
            if address:
                destination_ip = address[0]

        body = bytearray()
        async for chunk in response.aiter_raw():  # raw = exactly what was received
            if self._kill_switch.is_active:  # defence in depth: stop mid-body
                raise _HopFailure("kill_switch_active", "Kill switch activated during download.")
            body.extend(chunk)
            if len(body) > max_bytes:
                raise _HopFailure("response_too_large", f"Response exceeded {max_bytes} bytes.")

        return _Hop(
            status_code=response.status_code,
            headers=response.headers,
            content=bytes(body),
            destination_ip=destination_ip,
            elapsed=time.monotonic() - started,
        )

    @staticmethod
    def _redirect_method(method: str, status: int) -> str:
        """Standard browser behaviour: 303 -> GET; 301/302 turn POST into GET
        (dropping the body). 307/308 keep the method, which the caller only
        allows for GET/HEAD (no body), see `_refuse_body_redirect`."""
        if status == 303:
            return "HEAD" if method == "HEAD" else "GET"
        if status in (301, 302) and method == "POST":
            return "GET"
        return method

    def _refuse_body_redirect(self, hop, location, method, started, progress, decision) -> HttpResult:
        error = self._record(
            "http_redirect_refused",
            target_id=self._target.id,
            method=decision.method,
            url=decision.url,
            status_code=hop.status_code,
            location=location,
            code="redirect_would_resend_body",
        )
        if error:
            return self._audit_failure_result(
                error, "denied/redirect_would_resend_body", method, started, progress, decision
            )
        return self._result(
            "denied", "redirect_would_resend_body",
            f"{hop.status_code} redirect would re-send the {decision.method} request "
            "(and its body) to another URL; refused.",
            progress, decision=decision, hop=hop,
        )

    # -- results and audit ----------------------------------------------------
    def _record(self, event_type: str, **details) -> str | None:
        """Write an audit event. Returns None on success.

        On failure the error is NOT ignored: this client halts permanently,
        the global kill switch is activated (stopping every other in-flight
        or future action), and the error text is returned so the caller can
        turn the result into an explicit audit failure.
        """
        try:
            self._audit.record(event_type, assessment_id=self._token.assessment_id, **details)
            return None
        except AuditError as exc:
            reason = f"Audit log unavailable while recording '{event_type}': {exc}"
            self._halt(reason)
            return reason

    def _halt(self, reason: str) -> None:
        if self._halted_reason is None:
            self._halted_reason = reason
        # Safe to call repeatedly; the stop takes effect even if the kill
        # switch cannot audit its own activation (it reports that instead).
        self._kill_switch.activate(reason, actor="system:audit-failure")

    def _audit_failure_result(
        self, error, original, method, started, progress=None, decision=None
    ) -> HttpResult:
        return HttpResult(
            outcome="failed",
            code="audit_unavailable",
            message=f"Audit write failed while recording '{original}'. "
            f"Assessment halted and kill switch activated. ({error})",
            method=decision.method if decision else method,
            final_url=decision.url if decision else None,
            redirect_chain=list(progress.chain) if progress else [],
            network_attempts=progress.attempts if progress else 0,
            elapsed_seconds=time.monotonic() - started,
            audit_failure=error,
        )

    def _result(self, outcome, code, message, progress, decision=None, hop=None) -> HttpResult:
        return HttpResult(
            outcome=outcome,
            code=code,
            message=message,
            method=decision.method if decision else progress.method,
            final_url=decision.url if decision else None,
            status_code=hop.status_code if hop else None,
            headers=dict(hop.headers) if hop else {},
            content=hop.content if hop else b"",
            redirect_chain=list(progress.chain),
            destination_ip=hop.destination_ip if hop else None,
            network_attempts=progress.attempts,
            elapsed_seconds=time.monotonic() - progress.started,
        )

    def _reject(self, method, url, code, message, started) -> HttpResult:
        error = self._record(
            "http_request_rejected", target_id=self._target.id, method=method, url=url, code=code
        )
        if error:
            return self._audit_failure_result(error, f"denied/{code}", method, started)
        return HttpResult("denied", code, message, method, elapsed_seconds=time.monotonic() - started)

    def _cancelled(self, method, url, started) -> HttpResult:
        error = self._record(
            "http_request_cancelled",
            target_id=self._target.id, method=method, url=url,
            reason=self._kill_switch.reason,
        )
        if error:
            return self._audit_failure_result(error, "cancelled", method, started)
        return HttpResult(
            "cancelled", "kill_switch_active",
            "Request cancelled by the kill switch.", method,
            elapsed_seconds=time.monotonic() - started,
        )

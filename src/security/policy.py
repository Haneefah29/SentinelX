"""Central policy enforcement.

THE rule of SentinelX: every action that would touch a target must first get
an "allowed" PolicyDecision from this engine. AI proposals, scraped page
content and redirects all come through here and are judged by the same
deterministic checks.

Public entry points (all audited):
    authorise_request()   -> real request: scope + budget + audit
    authorise_redirect()  -> following a redirect: redirect limit + scope + budget + audit
    check_scope()         -> DRY RUN only: scope + audit, no budget, dry_run=True

Order of checks inside `_evaluate` (first failure wins):
    1. Kill switch           -> nothing runs once stopped
    2. Registered target     -> the exact Target object the registry stored
                                (its registration was audited); hand-built or
                                modified copies are refused
    3. HTTP method           -> must be allowed for this target
    4. URL syntax            -> must parse cleanly (see url_validation.py)
    5. Scope                 -> scheme, exact host, port, path prefix
Then the budget (for real requests) and the audit log. If the audit write
fails, the action is denied ("fail closed"): we never act without a record.
"""

from dataclasses import asdict, dataclass
from urllib.parse import urljoin

from src.monitoring.audit import AuditError, AuditLog
from src.security.kill_switch import KillSwitch
from src.security.limits import RequestBudget, RequestLimits
from src.security.targets import Target, TargetRegistry
from src.security.url_validation import UrlValidationError, parse_url, path_within_prefix


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    code: str  # "allowed" or a stable rejection reason
    reason: str  # human-readable explanation
    method: str
    url: str | None  # canonical URL if it parsed, else None
    # True for check_scope() results. A dry-run "allowed" consumed no budget
    # and must NEVER be used as permission to send a request.
    dry_run: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _normalise_method(method: object) -> str:
    return method.upper() if isinstance(method, str) else str(method)


class PolicyEngine:
    def __init__(
        self,
        kill_switch: KillSwitch,
        audit: AuditLog,
        limits: RequestLimits,
        registry: TargetRegistry,
    ):
        self._kill_switch = kill_switch
        self._audit = audit
        self.limits = limits
        self._registry = registry

    # -- private evaluation (no budget, no audit) ---------------------------
    # Deliberately private: callers must use one of the audited public
    # methods below, so no decision can skip the budget or the audit log.
    def _evaluate(self, target: Target, method: str, url: object) -> PolicyDecision:
        def deny(code: str, reason: str, canonical: str | None = None) -> PolicyDecision:
            return PolicyDecision(False, code, reason, method, canonical)

        if self._kill_switch.is_active:
            return deny("kill_switch_active", "The kill switch is active; all actions are blocked.")

        # The scope below comes from the Target object itself, so the object
        # must be the one the registry stored after an audited registration.
        if not isinstance(target, Target) or not self._registry.is_registered(target):
            return deny(
                "target_not_registered",
                "Target is not a registered target (or was modified after registration).",
            )

        if method not in target.allowed_methods:
            return deny(
                "method_not_allowed",
                f"{method} is not allowed for this target "
                f"(allowed: {', '.join(sorted(target.allowed_methods))}).",
            )

        try:
            parsed = parse_url(url)
        except UrlValidationError as exc:
            return deny(exc.code, exc.message)
        canonical = str(parsed)

        if parsed.scheme != target.scheme:
            return deny("scheme_out_of_scope", f"Scheme must be {target.scheme}.", canonical)
        if parsed.host not in target.allowed_hosts:
            return deny("host_out_of_scope", f"Host '{parsed.host}' is not in scope.", canonical)
        if parsed.port != target.port:
            return deny("port_out_of_scope", f"Port {parsed.port} is not in scope.", canonical)
        if not path_within_prefix(parsed.path, target.path_prefix):
            return deny(
                "path_out_of_scope",
                f"Path '{parsed.path}' is outside '{target.path_prefix}'.",
                canonical,
            )

        return PolicyDecision(True, "allowed", "Within approved scope.", method, canonical)

    def _apply_budget(self, decision: PolicyDecision, budget: RequestBudget) -> PolicyDecision:
        if decision.allowed and not budget.try_consume():
            return PolicyDecision(
                False,
                "request_budget_exhausted",
                "The request limit for this assessment has been reached.",
                decision.method,
                decision.url,
            )
        return decision

    # -- audited public entry points ---------------------------------------
    # `context_id` (all public methods): an optional label, such as an
    # assessment id, copied into the audit record so events can be grouped
    # later. It is written to the log and NOTHING else: it never takes part in
    # any check below.

    def check_scope(
        self, target: Target, method: str, url: object, *, context_id: str | None = None
    ) -> PolicyDecision:
        """Dry run: evaluate and audit, but send nothing and use no budget.

        The result has dry_run=True and is NOT permission to send a request.
        """
        decision = self._evaluate(target, _normalise_method(method), url)
        decision = PolicyDecision(**{**decision.to_dict(), "dry_run": True})
        return self._audited(decision, target, "scope_check", url, context_id)

    def authorise_request(
        self,
        target: Target,
        method: str,
        url: object,
        budget: RequestBudget,
        *,
        context_id: str | None = None,
    ) -> PolicyDecision:
        """Full gate for a real request. Call immediately before sending."""
        decision = self._evaluate(target, _normalise_method(method), url)
        decision = self._apply_budget(decision, budget)
        return self._audited(decision, target, "request", url, context_id)

    def authorise_redirect(
        self,
        target: Target,
        current_url: object,
        location: object,
        redirects_followed: int,
        budget: RequestBudget,
        method: str = "GET",
        *,
        context_id: str | None = None,
    ) -> PolicyDecision:
        """Decide whether a redirect may be followed.

        `current_url` is the URL that returned the redirect; `location` is
        its Location header. Location comes from the target, i.e. it is
        UNTRUSTED. It is resolved against the current URL and then put
        through the exact same checks as any other request. Every outcome,
        including malformed input, is returned as an audited decision.
        """
        method = _normalise_method(method)

        def deny(code: str, reason: str) -> PolicyDecision:
            decision = PolicyDecision(False, code, reason, method, None)
            return self._audited(decision, target, "redirect", location, context_id)

        if redirects_followed >= self.limits.max_redirects:
            return deny("too_many_redirects", f"Redirect limit ({self.limits.max_redirects}) reached.")

        if not isinstance(location, str) or not location:
            return deny("malformed", "Redirect has no usable Location.")

        # Check the raw header BEFORE joining: urljoin silently strips some
        # characters (tabs/newlines) that we want to reject outright.
        if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch == "\\" for ch in location):
            return deny(
                "invalid_characters",
                "Redirect Location contains whitespace, control, non-ASCII or backslash characters.",
            )

        # The base URL must itself be a valid URL. We join against its
        # canonical form so the result does not depend on how it was written.
        try:
            base = parse_url(current_url)
        except UrlValidationError as exc:
            return deny("malformed_current_url", f"Current URL is invalid: {exc.message}")

        # Turn a relative Location ("/login", "../x", "//other.host/") into an
        # absolute URL, then judge it like any other request.
        try:
            resolved = urljoin(str(base), location)
        except ValueError:
            return deny("malformed", "Redirect Location could not be resolved.")

        decision = self._evaluate(target, method, resolved)
        decision = self._apply_budget(decision, budget)
        return self._audited(decision, target, "redirect", location, context_id)

    def _audited(
        self,
        decision: PolicyDecision,
        target: Target,
        action: str,
        requested_url: object,
        context_id: str | None = None,
    ) -> PolicyDecision:
        details = dict(
            action=action,
            target_id=getattr(target, "id", None),  # tolerate non-Target input
            requested_url=requested_url if isinstance(requested_url, str) else repr(requested_url),
            **decision.to_dict(),
        )
        if context_id is not None:
            details["context_id"] = str(context_id)  # audit record only
        try:
            self._audit.record("policy_decision", **details)
        except AuditError as exc:
            # Without a working audit trail nothing may continue: deny this
            # action AND stop everything else via the kill switch.
            self._kill_switch.activate(
                f"Audit log unavailable: {exc}", actor="system:audit-failure"
            )
            return PolicyDecision(
                False,
                "audit_unavailable",
                f"Action denied because it could not be audited: {exc}",
                decision.method,
                decision.url,
                decision.dry_run,
            )
        return decision

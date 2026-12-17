"""Deterministic, credential-free test selector (M1-a; sql_error only).

The AI selector (`ClaudeTestSelector`) asks Claude which discovered inputs to
verify, which needs an Anthropic API key. This selector makes the SAME KIND of
proposal -- candidate IDS, a parameter name and a category -- using fixed,
documented rules and NO network call and NO API key, so the full assessment
pipeline can proceed past selection without external credentials.

Call contract -- it matches the existing AI selector,
`ClaudeTestSelector.select(session, envelope)` (model_client.py), so it is a
drop-in: `async def select(self, session, envelope, candidates)`. The extra
`candidates` argument is the ONLY addition, because the deterministic rule
needs each candidate's recon eligibility and parameters (the envelope carries
ids but not those). The orchestrator already holds `recon.candidates` at the
call site, so in a later milestone it passes them straight through; the AI
selector's own contract is unchanged. `session` is accepted for parity and is
NOT used here: this selector sends nothing, and session liveness, scope and the
kill switch are enforced DOWNSTREAM by `ProposalGuard` / `normalise_observation`
exactly as for the AI path.

It is a PROPOSER ONLY. In particular it:

  * returns the EXISTING selector result interface, `ModelCallResult`
    (outcome="ok", raw_text=a candidate-id JSON document in the model's shape,
    calls_used=0) -- the orchestrator can consume it exactly like the AI
    selector's result;
  * emits candidate IDS only -- never a URL, method, payload, target or an
    `Observation`. The recon URL is resolved downstream by `map_selection`
    (from reconnaissance, never from here);
  * therefore its output flows through the SAME pipeline as the AI selector's:
    `map_selection` -> `ProposalGuard` -> `normalise_observation` + the policy
    engine's scope dry run. The deterministic policy layer remains the sole
    authority; this module only suggests.

Selection rule (sql_error only, M1-a) -- a candidate is proposed iff ALL hold:

  * its id was OFFERED in the envelope (the same bounded, already-capped set
    the AI selector would see);
  * its id is UNAMBIGUOUS -- a duplicate candidate id is treated as corrupted
    input and the id is excluded entirely (see below), never resolved to an
    arbitrary one of its candidates;
  * it is recon-eligible (`candidate.eligible`) AND its path is an EXACT
    read-only allowlist match AND not sensitive. These are three INDEPENDENT
    checks; none is weakened here, and `normalise_observation` and the
    `sql_error` verifier re-enforce all of them again downstream;
  * it carries the verifier's required query parameter (`q`).

Each accepted candidate yields one proposal naming category "sql_error",
parameter "q" and a fixed, inert rationale. Nothing is fabricated and the
selection is never forced to be non-empty: ZERO eligible candidates is a valid
outcome and returns an empty `{"proposals": []}` document (the pipeline then
verifies nothing and honestly reports no findings).

The batch is capped at `MAX_PROPOSALS_PER_BATCH` (the same cap `map_selection`
and the guard enforce). Proposal order follows the offered-candidate order, so
the result is fully deterministic.
"""

import json
from collections import Counter

from src.agent.envelope import Envelope
from src.agent.model_client import OK, ModelCallResult
from src.agent.proposals import MAX_PROPOSALS_PER_BATCH
from src.security.endpoint_policy import is_allowlisted, is_sensitive
from src.tools.reconnaissance.recon import Candidate

# These mirror the verification layer but are kept as LOCAL string constants so
# this agent-layer module imports no verification internals (the agent boundary
# in tests/test_agent_boundary.py allows only {Observation, EngineOutcome,
# FindingAction} from src.verification.models). map_selection, the ProposalGuard
# and the sql_error verifier re-validate both values downstream, and a drift
# test pins them to the authoritative verification values.
SQL_CATEGORY = "sql_error"  # == verification Category.SQL_ERROR.value
SQL_PARAMETER = "q"  # == verification sqli_error.REQUIRED_PARAMETER

# A fixed, inert rationale (<= MAX_RATIONALE_LENGTH). It is metadata only: the
# guard keeps it redacted and inert and never acts on its content.
RATIONALE = (
    "Deterministic selection: allowlisted read-only endpoint exposing the "
    "supported query parameter; proposed for a bounded sql_error signal check."
)


class DeterministicTestSelector:
    """Credential-free proposer. Supports the `sql_error` category only (M1-a).

    Needs no API key, no audit log and no network. Signature mirrors
    `ClaudeTestSelector.select(session, envelope)` with one extra argument,
    `candidates`, for the recon candidates the deterministic rule inspects.
    """

    async def select(self, session, envelope, candidates) -> ModelCallResult:
        # `session` is accepted only for parity with the AI selector's contract;
        # this method makes no model/network call and does not read it. The
        # downstream guard still enforces the live-assessment, scope and kill-
        # switch checks, so no safety restriction depends on us using it here.
        if not isinstance(envelope, Envelope):
            raise TypeError("select() needs an Envelope from build_envelope()")

        # Only propose a category that is BOTH supported here and offered in
        # the envelope. If sql_error was not offered, there is nothing to do.
        if SQL_CATEGORY not in envelope.categories:
            return ModelCallResult(OK, json.dumps({"proposals": []}), calls_used=0)

        # Candidate ids are SentinelX-generated and unique by construction. A
        # DUPLICATE id is ambiguous/corrupted input: we do NOT pick one of its
        # candidates arbitrarily -- the id is dropped from the lookup entirely
        # (fail closed), so it can never be proposed, while every unambiguous
        # candidate is unaffected.
        valid = [c for c in candidates if isinstance(c, Candidate)]
        id_counts = Counter(c.id for c in valid)
        by_id = {c.id: c for c in valid if id_counts[c.id] == 1}

        proposals: list[dict] = []
        proposed_ids: set[str] = set()
        for candidate_id in envelope.candidate_ids:  # deterministic, bounded order
            if len(proposals) >= MAX_PROPOSALS_PER_BATCH:
                break
            if candidate_id in proposed_ids:  # one proposal per id, defensively
                continue
            candidate = by_id.get(candidate_id)
            if candidate is None or not self._sql_eligible(candidate):
                continue
            proposals.append(
                {
                    "candidate_id": candidate.id,
                    "parameter": SQL_PARAMETER,
                    "category": SQL_CATEGORY,
                    "rationale": RATIONALE,
                }
            )
            proposed_ids.add(candidate_id)
        return ModelCallResult(OK, json.dumps({"proposals": proposals}), calls_used=0)

    @staticmethod
    def _sql_eligible(candidate: Candidate) -> bool:
        """Fail-closed eligibility for sql_error. Three independent checks, none
        weakened; `normalise_observation` and the verifier re-check them."""
        if not getattr(candidate, "eligible", False):
            return False  # recon's own exact-allowlist eligibility flag
        path = candidate.path
        if is_sensitive(path) or not is_allowlisted(path):
            return False  # re-derived here; a sensitive signal always wins
        return SQL_PARAMETER in candidate.parameters

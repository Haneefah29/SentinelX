"""M1-a: the deterministic, credential-free test selector in ISOLATION.

These tests prove the selector's own behaviour and that its output still goes
through the existing map_selection + ProposalGuard path. They do NOT wire it
into the orchestrator (that is M1-b) and never claim a live vulnerability.

The selector mirrors the AI selector's contract,
`async def select(self, session, envelope, candidates)`, so the unit tests pass
`session=None` (the method does not use it; liveness is enforced downstream by
the guard) and the guard-integration tests pass the real live session.
"""

import asyncio
import json

import pytest

from src.agent.deterministic_selector import (
    RATIONALE,
    SQL_CATEGORY,
    DeterministicTestSelector,
)
from src.agent.envelope import build_envelope
from src.agent.model_client import OK
from src.agent.proposals import MAX_PROPOSALS_PER_BATCH, ProposalGuard
from src.agent.selection import map_selection
from src.tools.reconnaissance.recon import Candidate

CATEGORIES = ("reflected_input", "sql_error")

# An exact read-only allowlist path (the ONLY allowlisted path today).
ALLOWED_PATH = "/rest/products/search"


def candidate(cid, path, params, *, eligible):
    """A recon candidate. `eligible` mirrors recon's is_allowlisted(path)."""
    url = f"http://localhost:3000{path}?x=1"
    return Candidate(cid, url, path, tuple(params), "link", eligible=eligible)


def run_select(candidates, categories=CATEGORIES):
    """Build an envelope, run the (async) selector with no session, and return
    (result, parsed proposals list)."""
    envelope = build_envelope(tuple(candidates), categories)
    result = asyncio.run(DeterministicTestSelector().select(None, envelope, tuple(candidates)))
    return result, json.loads(result.raw_text)["proposals"]


# --------------------------------------------------------------------------
# result interface (preserved) + no credentials needed
# --------------------------------------------------------------------------
def test_result_uses_the_existing_modelcallresult_interface():
    """T1: no API key, no network -- just construct and call. The result is a
    ModelCallResult with outcome 'ok', raw_text set and zero calls used."""
    c = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)
    result, proposals = run_select([c])
    assert result.outcome == OK
    assert result.calls_used == 0 and result.attempted is False
    assert isinstance(result.raw_text, str)
    assert proposals == [
        {"candidate_id": "c1", "parameter": "q", "category": SQL_CATEGORY, "rationale": RATIONALE}
    ]


def test_proposals_carry_only_candidate_ids_never_urls_or_payloads():
    """T4 (part 1): the selector proposes candidate ids only -- never a URL,
    method or payload, and never an Observation."""
    c = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)
    _, proposals = run_select([c])
    assert proposals and all(
        set(p) == {"candidate_id", "parameter", "category", "rationale"} for p in proposals
    )


# --------------------------------------------------------------------------
# selection rule: only eligible, allowlisted, q-bearing candidates
# --------------------------------------------------------------------------
def test_only_eligible_allowlisted_q_candidate_is_selected():
    """T3: ineligible / non-allowlisted / wrong-parameter candidates are not
    proposed; only the eligible allowlisted one carrying 'q' is."""
    good = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)
    not_eligible = candidate("c2", ALLOWED_PATH, ("q",), eligible=False)  # recon said no
    not_allowlisted = candidate("c3", "/reflect", ("q",), eligible=True)  # path not on allowlist
    no_q = candidate("c4", ALLOWED_PATH, ("category",), eligible=True)  # missing 'q'
    _, proposals = run_select([good, not_eligible, not_allowlisted, no_q])
    assert [p["candidate_id"] for p in proposals] == ["c1"]


def test_sensitive_path_is_refused_even_if_flagged_eligible():
    """Defence in depth: a sensitive path is never proposed even if a candidate
    is (wrongly) flagged eligible, because is_sensitive() always overrides."""
    sensitive = candidate("c1", "/rest/user/search", ("q",), eligible=True)
    _, proposals = run_select([sensitive])
    assert proposals == []


def test_candidate_not_offered_in_envelope_is_ignored():
    """The selector only considers ids OFFERED in the envelope (same bounded
    set as the AI path), even if more candidates are passed in."""
    offered = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)
    extra = candidate("c2", ALLOWED_PATH, ("q",), eligible=True)
    envelope = build_envelope((offered,), CATEGORIES)  # only c1 is offered
    result = asyncio.run(DeterministicTestSelector().select(None, envelope, (offered, extra)))
    ids = [p["candidate_id"] for p in json.loads(result.raw_text)["proposals"]]
    assert ids == ["c1"]


def test_duplicate_candidate_id_is_excluded_fail_closed():
    """A duplicate candidate id is ambiguous: it is excluded entirely (never
    resolved to an arbitrary one of its candidates), while an unambiguous
    candidate is still selected."""
    dup_a = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)
    dup_b = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)  # same id -> ambiguous
    distinct = candidate("c2", ALLOWED_PATH, ("q",), eligible=True)
    _, proposals = run_select([dup_a, dup_b, distinct])
    assert [p["candidate_id"] for p in proposals] == ["c2"]


# --------------------------------------------------------------------------
# zero eligible candidates is a valid, clearly-reported empty outcome
# --------------------------------------------------------------------------
def test_zero_eligible_candidates_is_a_valid_empty_selection():
    none_eligible = [
        candidate("c1", "/reflect", ("q",), eligible=True),  # not allowlisted
        candidate("c2", ALLOWED_PATH, ("q",), eligible=False),  # recon ineligible
    ]
    result, proposals = run_select(none_eligible)
    assert result.outcome == OK
    assert json.loads(result.raw_text) == {"proposals": []}
    assert proposals == []


def test_empty_selection_when_sql_error_not_offered():
    """If sql_error is not among the approved categories, nothing is proposed."""
    c = candidate("c1", ALLOWED_PATH, ("q",), eligible=True)
    result, proposals = run_select([c], categories=("reflected_input",))
    assert proposals == []


# --------------------------------------------------------------------------
# limits and input guarding
# --------------------------------------------------------------------------
def test_batch_is_capped_at_max_proposals_per_batch():
    many = [
        candidate(f"c{i}", ALLOWED_PATH, ("q",), eligible=True)
        for i in range(MAX_PROPOSALS_PER_BATCH + 5)
    ]
    _, proposals = run_select(many)
    assert len(proposals) == MAX_PROPOSALS_PER_BATCH


def test_non_envelope_argument_is_rejected():
    with pytest.raises(TypeError):
        asyncio.run(DeterministicTestSelector().select(None, {"not": "an envelope"}, ()))


def test_local_constants_match_the_verification_layer():
    """SQL_CATEGORY/SQL_PARAMETER are kept as LOCAL constants so the selector
    imports no verification internals (agent boundary). Pin them to the
    authoritative verification values so they can never silently drift."""
    from src.agent.deterministic_selector import SQL_CATEGORY as CAT, SQL_PARAMETER as PARAM
    from src.verification.models import Category
    from src.verification.sqli_error import REQUIRED_PARAMETER

    assert CAT == Category.SQL_ERROR.value
    assert PARAM == REQUIRED_PARAMETER


# --------------------------------------------------------------------------
# T4 (part 2): the output still passes through the real ProposalGuard
# --------------------------------------------------------------------------
def test_selection_flows_through_map_selection_and_proposal_guard(make_env, local_server):
    """End to end (no model): selector -> map_selection -> ProposalGuard, with
    the guard's scope dry run applied against a real local target. The eligible
    allowlisted candidate becomes a validated sql_error Observation; a
    non-allowlisted one is dropped by the selector before mapping."""
    services, target = make_env()
    base = f"http://localhost:{local_server.port}"

    good = Candidate("c1", f"{base}{ALLOWED_PATH}?x=1", ALLOWED_PATH, ("q",), "link", eligible=True)
    # Forced eligible but NOT allowlisted: the selector refuses it; even if it
    # did not, the guard's normalise_observation would (see the forged test).
    bad = Candidate("c2", f"{base}/reflect?x=1", "/reflect", ("q",), "link", eligible=True)
    candidates = (good, bad)

    envelope = build_envelope(candidates, CATEGORIES)

    async def go():
        async with services.open_assessment(target) as session:
            result = await DeterministicTestSelector().select(session, envelope, candidates)
            mapped = map_selection(result.raw_text, candidates, envelope.candidate_ids)
            # The selector proposed only the allowlisted candidate.
            assert mapped.mapped == 1
            guard = ProposalGuard(
                audit=services.audit, kill_switch=services.kill_switch,
                registry=services.targets, policy=services.policy,
            )
            return guard.evaluate(mapped.guard_input, session=session)

    guard_result = asyncio.run(go())
    assert [(o.category.value, o.url, o.parameter) for o in guard_result.observations] == [
        (SQL_CATEGORY, f"{base}{ALLOWED_PATH}?x=1", "q")
    ]
    assert local_server.requests == []  # validation sends nothing


def test_forged_non_allowlisted_proposal_is_rejected_by_the_real_guard(make_env, local_server):
    """Independently of the selector: a FORGED proposal (built by hand, not by
    the selector) for a non-allowlisted but in-scope candidate is rejected by
    the real ProposalGuard / normalise_observation path with 'not_allowlisted'.
    This shows the rejection does not rely on the deterministic selector."""
    services, target = make_env()
    base = f"http://localhost:{local_server.port}"
    bad = Candidate("c1", f"{base}/reflect?x=1", "/reflect", ("q",), "link", eligible=True)
    candidates = (bad,)

    # A model-style document the selector would never emit, proposing sql_error
    # on the non-allowlisted candidate. map_selection resolves the recon URL.
    forged = json.dumps(
        {"proposals": [{"candidate_id": "c1", "parameter": "q",
                        "category": SQL_CATEGORY, "rationale": "forged"}]}
    )
    mapped = map_selection(forged, candidates, ("c1",))
    assert mapped.mapped == 1  # mapping accepts it; the guard must reject it

    guard = ProposalGuard(
        audit=services.audit, kill_switch=services.kill_switch,
        registry=services.targets, policy=services.policy,
    )

    async def go():
        async with services.open_assessment(target) as session:
            return guard.evaluate(mapped.guard_input, session=session)

    guard_result = asyncio.run(go())
    assert guard_result.observations == ()
    assert [r.code for r in guard_result.rejections] == ["not_allowlisted"]
    assert local_server.requests == []  # nothing was sent anywhere

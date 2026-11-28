"""Candidate-id selection -> ProposalGuard input (the model never supplies URLs)."""

import asyncio
import json

import pytest

from src.agent.proposals import ProposalGuard
from src.agent.selection import map_selection
from src.tools.reconnaissance.recon import Candidate


def cands(base="http://localhost:3000"):
    return (
        Candidate("c1", f"{base}/reflect?page=1", "/reflect", ("q", "page"), "link"),
        Candidate("c2", f"{base}/find?term=", "/find", ("term",), "form"),
        Candidate("c3", f"{base}/hidden?x=", "/hidden", ("x",), "script"),
    )


OFFERED = ("c1", "c2")  # c3 exists but was not offered to the model


def doc(*items):
    return json.dumps({"proposals": list(items)})


def item(cid="c1", parameter="q", category="reflected_input", rationale="echoed", **extra):
    return {"candidate_id": cid, "parameter": parameter, "category": category, "rationale": rationale, **extra}


def test_valid_choices_map_to_the_recon_url():
    result = map_selection(doc(item(), item("c2", "term")), cands(), OFFERED)
    assert result.document_code is None and result.rejections == () and result.mapped == 2
    mapped = json.loads(result.guard_input)["proposals"]
    assert mapped[0] == {"category": "reflected_input", "url": "http://localhost:3000/reflect?page=1",
                         "parameter": "q", "rationale": "echoed"}
    assert mapped[1]["url"] == "http://localhost:3000/find?term="


@pytest.mark.parametrize(
    "bad, code",
    [
        (item(url="http://evil.example/x?q=1"), "invalid_item"),  # the model cannot supply a URL
        (item(method="POST"), "invalid_item"),
        (item(cid="c99"), "unknown_candidate"),
        (item(cid="c3", parameter="x"), "unknown_candidate"),  # not offered
        (item(parameter="page2"), "parameter_not_in_candidate"),
        (item(rationale="r" * 301), "invalid_rationale"),
        (item(cid=3), "invalid_item"),
        ("c1", "invalid_item"),
    ],
    ids=["url_supplied", "method", "unknown_id", "not_offered", "wrong_parameter", "long_rationale",
         "int_id", "not_object"],
)
def test_bad_choices_are_rejected_individually(bad, code):
    result = map_selection(doc(item("c2", "term"), bad), cands(), OFFERED)
    assert result.rejections == ((1, code),) and result.mapped == 1


@pytest.mark.parametrize(
    "raw, code",
    [(None, "invalid_response"), ("x" * (32 * 1024 + 1), "invalid_response"), ("{", "invalid_json"),
     ('{"proposals": [], "proposals": []}', "invalid_json"), ('{"proposals": [NaN]}', "invalid_json"),
     ('{"proposals": {}}', "invalid_document_shape"), ('{"proposals": [], "approve": true}',
                                                       "invalid_document_shape"),
     (doc(*[item()] * 21), "too_many_proposals")],
    ids=["none", "oversized", "broken", "duplicate_key", "nan", "dict", "extra_key", "too_many"],
)
def test_unusable_documents_yield_no_guard_input(raw, code):
    result = map_selection(raw, cands(), OFFERED)
    assert (result.guard_input, result.document_code) == (None, code)


def test_zero_choices_is_a_valid_empty_selection():
    result = map_selection(doc(), cands(), OFFERED)
    assert json.loads(result.guard_input) == {"proposals": []} and result.mapped == 0


def test_mapped_input_still_passes_the_proposal_guard(make_env, local_server):
    """End to end: selection -> guard, with the guard's scope dry run applied."""
    services, target = make_env()
    base = f"http://localhost:{local_server.port}"
    candidates = cands(base) + (Candidate("c4", "http://evil.example/x?q=1", "/x", ("q",), "link"),)
    guard = ProposalGuard(audit=services.audit, kill_switch=services.kill_switch,
                          registry=services.targets, policy=services.policy)
    raw = doc(item(), item("c4", "q"), item("c2", "term", category="sqli"))

    async def go():
        async with services.open_assessment(target) as session:
            mapped = map_selection(raw, candidates, ("c1", "c2", "c4"))
            return guard.evaluate(mapped.guard_input, session=session)

    result = asyncio.run(go())
    assert [o.url for o in result.observations] == [f"{base}/reflect?page=1"]
    assert {r.code for r in result.rejections} == {"host_out_of_scope", "unsupported_category"}
    assert local_server.requests == []

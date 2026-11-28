"""Map the model's candidate-id choices onto ProposalGuard input.

The model answers with candidate IDS (and a parameter name, a category and
an inert rationale). It never supplies a URL. This module turns each choice
into the guard's item shape using the URL that reconnaissance recorded for
that candidate:

    {"candidate_id": "c3", "parameter": "q", "category": ..., "rationale": ...}
        -> {"category": ..., "url": <recon URL of c3>, "parameter": "q", "rationale": ...}

Refused (counted, with the item index and a code; never silently dropped):
unknown candidate ids, ids not offered in the envelope, parameter names the
candidate does not have, unknown/extra fields, wrong types. A malformed
document yields no guard input at all. Whatever survives still goes through
ProposalGuard.evaluate() (strict JSON, limits, target from the live session,
normalise_observation and the policy engine's scope dry run).
"""

import json
from dataclasses import dataclass

from src.agent.proposals import MAX_PROPOSALS_PER_BATCH, MAX_RAW_BYTES, MAX_RATIONALE_LENGTH
from src.tools.reconnaissance.recon import Candidate

MODEL_ITEM_KEYS = frozenset({"candidate_id", "parameter", "category", "rationale"})


@dataclass(frozen=True)
class SelectionResult:
    guard_input: str | None  # JSON for ProposalGuard.evaluate(), or None
    rejections: tuple[tuple[int, str], ...] = ()
    document_code: str | None = None  # set when the whole response was unusable
    mapped: int = 0


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError("duplicate key")
        seen[key] = value
    return seen


def _no_constants(name):
    raise ValueError("non-standard constant")


def map_selection(raw: object, candidates: tuple[Candidate, ...], offered_ids: tuple[str, ...]) -> SelectionResult:
    if type(raw) is not str or len(raw.encode("utf-8", errors="replace")) > MAX_RAW_BYTES:
        return SelectionResult(None, document_code="invalid_response")
    try:
        document = json.loads(raw, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except (ValueError, RecursionError):
        return SelectionResult(None, document_code="invalid_json")
    if type(document) is not dict or set(document) != {"proposals"} or type(document["proposals"]) is not list:
        return SelectionResult(None, document_code="invalid_document_shape")
    items = document["proposals"]
    if len(items) > MAX_PROPOSALS_PER_BATCH:
        return SelectionResult(None, document_code="too_many_proposals")

    by_id = {c.id: c for c in candidates if c.id in set(offered_ids)}
    mapped, rejections = [], []
    for index, item in enumerate(items):
        if type(item) is not dict or set(item) - MODEL_ITEM_KEYS:
            rejections.append((index, "invalid_item"))
            continue
        if not {"candidate_id", "parameter", "category"} <= set(item) or not all(
            type(item.get(k)) is str for k in ("candidate_id", "parameter", "category")
        ):
            rejections.append((index, "invalid_item"))
            continue
        rationale = item.get("rationale")
        if rationale is not None and (type(rationale) is not str or len(rationale) > MAX_RATIONALE_LENGTH):
            rejections.append((index, "invalid_rationale"))
            continue
        candidate = by_id.get(item["candidate_id"])
        if candidate is None:
            rejections.append((index, "unknown_candidate"))
            continue
        if item["parameter"] not in candidate.parameters:
            rejections.append((index, "parameter_not_in_candidate"))
            continue
        mapped.append({
            "category": item["category"],  # still checked by the guard / observation validation
            "url": candidate.url,  # from reconnaissance, never from the model
            "parameter": item["parameter"],
            "rationale": rationale,
        })
    return SelectionResult(json.dumps({"proposals": mapped}), tuple(rejections), None, len(mapped))

"""Findings store and pure finding rules (no network, no audit)."""

import sys
import threading
from dataclasses import FrozenInstanceError, fields, is_dataclass, replace
from datetime import datetime, timezone

import pytest

from src.verification import findings as F
from src.verification.models import (
    FINDING_RULES,
    Category,
    Evidence,
    Finding,
    FindingAction,
    FindingStatus,
    Observation,
    ParameterLocation,
    Source,
    VerificationOutcome,
    VerificationResult,
    VerificationStatus,
)

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)
S = VerificationStatus
CONFIRMED_RULE = FINDING_RULES[(Category.REFLECTED_INPUT, S.CONFIRMED)]
POTENTIAL_RULE = FINDING_RULES[(Category.REFLECTED_INPUT, S.INCONCLUSIVE)]


def obs(n=1, *, url="http://localhost:3000/search?page=1", parameter="q", assessment="a1", **kw):
    return Observation(
        id=f"obs{n:013d}", assessment_id=assessment, target_id="t1",
        category=Category.REFLECTED_INPUT, url=url, method="GET", parameter=parameter,
        parameter_location=ParameterLocation.QUERY, source=Source.TEST, received_at=NOW, **kw,
    )


def ev(o, attempt, *, marker=None, status=200, html=True, unencoded=True, outcome="completed", eid=None):
    return Evidence(
        id=eid or f"{o.id[-6:]}ev{attempt}{'x' * 4}", assessment_id=o.assessment_id, observation_id=o.id,
        attempt=attempt, request_method="GET", request_url_display="http://localhost:3000/search?q=[REDACTED]",
        parameter=o.parameter, marker=marker or f"sx{attempt:016x}\"'<>xs{attempt:016x}",
        http_outcome=outcome, http_code="ok", status_code=status, content_type="text/html",
        html_response=html, body_sha256="0" * 64, body_length=10, excerpt="[SENTINELX_MARKER]",
        reflected=True, reflected_unencoded=unencoded, destination_ip="127.0.0.1", captured_at=NOW,
    )


def result(o, status, evidence, rid=None):
    return VerificationResult(
        id=rid or f"res{o.id[-8:]}{status.value[:3]}", observation_id=o.id, assessment_id=o.assessment_id,
        method="reflected_input", status=status, reason_code="x", reason="x",
        attempts=len(evidence), evidence_ids=tuple(e.id for e in evidence),
        started_at=NOW, completed_at=NOW,
    )


def outcome(o, status=S.CONFIRMED, **evkw):
    evidence = (ev(o, 1, **evkw), ev(o, 2, **evkw))
    return VerificationOutcome(result(o, status, evidence), evidence)


# ======================================================================= dedup key


def test_dedup_key_ignores_unrelated_query_values():
    assert F.dedup_key(obs(url="http://localhost:3000/s?page=1")) == F.dedup_key(
        obs(url="http://localhost:3000/s?page=2&sort=x"))


@pytest.mark.parametrize(
    "change",
    [dict(parameter="other"), dict(assessment="a2"), dict(url="http://localhost:3000/other"),
     dict(url="https://localhost:3000/search"), dict(url="http://localhost:3001/search"),
     dict(url="http://127.0.0.1:3000/search")],
    ids=["parameter", "assessment", "path", "scheme", "port", "host"],
)
def test_dedup_key_distinguishes_every_identity_field(change):
    assert F.dedup_key(obs()) != F.dedup_key(obs(**change))


def test_dedup_key_default_port_is_explicit_and_host_case_folded():
    assert F.dedup_key(obs(url="http://localhost/p")) == F.dedup_key(obs(url="http://LOCALHOST:80/p"))


def test_dedup_key_is_length_prefixed_not_delimiter_joined():
    """Naive "|".join would collide here; length prefixes cannot."""
    a = replace(obs(), target_id="t|1", parameter="q")
    b = replace(obs(), target_id="t", assessment_id="a1")
    # fields shift across the boundary: ("a1","t|1",...) vs ("a1|t","1",...)
    c = replace(obs(), assessment_id="a1|t", target_id="1")
    d = replace(obs(), assessment_id="a1", target_id="t|1")
    assert F.dedup_key(c) != F.dedup_key(d)
    assert F.dedup_key(a) != F.dedup_key(b)


# ======================================================================= correspondence


def test_correspondence_accepts_a_matching_outcome():
    o = obs()
    assert F.correspondence_problem(o, "reflected_input", outcome(o)) is None


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda o, oc: "not an outcome", "outcome_inconsistent"),
        (lambda o, oc: replace(oc, result=replace(oc.result, observation_id="other")), "outcome_inconsistent"),
        (lambda o, oc: replace(oc, result=replace(oc.result, assessment_id="a2")), "outcome_inconsistent"),
        (lambda o, oc: replace(oc, result=replace(oc.result, method="other_method")), "outcome_inconsistent"),
        (lambda o, oc: replace(oc, result=replace(oc.result, attempts=1)), "outcome_inconsistent"),
        (lambda o, oc: replace(oc, result=replace(oc.result, evidence_ids=("zz", "yy"))), "outcome_inconsistent"),
        (lambda o, oc: replace(oc, evidence=oc.evidence[::-1],
                               result=replace(oc.result, evidence_ids=tuple(e.id for e in oc.evidence[::-1]))),
         "outcome_inconsistent"),  # attempt numbers out of order
        (lambda o, oc: replace(oc, evidence=(replace(oc.evidence[0], assessment_id="a2"), oc.evidence[1])),
         "outcome_inconsistent"),
        (lambda o, oc: replace(oc, evidence=(oc.evidence[0], replace(oc.evidence[1], observation_id="x"))),
         "outcome_inconsistent"),
        (lambda o, oc: replace(oc, evidence=list(oc.evidence)), "outcome_inconsistent"),
        (lambda o, oc: replace(oc, evidence=(replace(oc.evidence[0], excerpt="e" * 1025), oc.evidence[1])),
         "field_limit_exceeded"),
        (lambda o, oc: replace(oc, evidence=(replace(oc.evidence[0], request_url_display="http://h/é"),
                                             oc.evidence[1])), "field_limit_exceeded"),
        (lambda o, oc: replace(oc, evidence=(replace(oc.evidence[0], content_type="t" * 101), oc.evidence[1])),
         "field_limit_exceeded"),
        (lambda o, oc: replace(oc, result=replace(oc.result, reason="r" * 513)), "field_limit_exceeded"),
    ],
    ids=["not_outcome", "result_obs", "result_assessment", "method", "attempts", "evidence_ids",
         "attempt_order", "evidence_assessment", "evidence_obs", "evidence_list", "excerpt_cap",
         "url_non_ascii", "content_type_cap", "reason_cap"],
)
def test_correspondence_rejects_mismatches_and_oversized_fields(mutate, code):
    o = obs()
    assert F.correspondence_problem(o, "reflected_input", mutate(o, outcome(o))) == code


def test_up_to_four_evidence_records_accepted_five_rejected():
    """The cap is 4 (sql_error sends 4 requests); 5 is still rejected."""
    o = obs()
    assert F.MAX_EVIDENCE_PER_RESULT == 4
    four = tuple(ev(o, i) for i in range(1, 5))
    assert F.correspondence_problem(
        o, "reflected_input", VerificationOutcome(result(o, S.NOT_REPRODUCED, four), four)) is None
    five = tuple(ev(o, i) for i in range(1, 6))
    assert F.correspondence_problem(
        o, "reflected_input", VerificationOutcome(result(o, S.NOT_REPRODUCED, five), five))


def test_fields_at_exact_limits_are_accepted_not_truncated():
    o = obs()
    oc = outcome(o)
    big = replace(oc.evidence[0], excerpt="e" * F.MAX_EXCERPT_LENGTH,
                  request_url_display="h" * F.MAX_DISPLAY_URL_LENGTH)
    oc = replace(oc, evidence=(big, oc.evidence[1]))
    assert F.correspondence_problem(o, "reflected_input", oc) is None
    assert oc.evidence[0].excerpt == "e" * F.MAX_EXCERPT_LENGTH  # nothing was shortened


# ======================================================================= veto


def test_veto_allows_only_two_2xx_html_unencoded_distinct_records():
    o = obs()
    assert F.confirmed_evidence_allows(outcome(o).evidence)


@pytest.mark.parametrize(
    "evidence_fn",
    [
        lambda o: (ev(o, 1),),
        lambda o: (ev(o, 1), ev(o, 2, status=500)),
        lambda o: (ev(o, 1), ev(o, 2, status=None, outcome="failed")),
        lambda o: (ev(o, 1), ev(o, 2, html=False)),
        lambda o: (ev(o, 1), ev(o, 2, unencoded=False)),
        lambda o: (ev(o, 1, marker="same"), ev(o, 2, marker="same")),
        lambda o: (ev(o, 1), ev(o, 2, status=302)),
    ],
    ids=["one_record", "non_2xx", "not_completed", "not_html", "encoded", "same_marker", "redirect"],
)
def test_veto_blocks_anything_else(evidence_fn):
    assert not F.confirmed_evidence_allows(evidence_fn(obs()))


def test_veto_returns_a_boolean_never_a_status():
    o = obs()
    assert F.confirmed_evidence_allows(outcome(o).evidence) is True
    assert F.confirmed_evidence_allows(()) is False


# ======================================================================= build / merge


def plan(o, oc, rule, existing=None, omitted=None):
    return F.plan_finding_change(
        key=F.dedup_key(o), existing=existing, existing_omitted=omitted or {}, observation=o,
        result=oc.result, method_name="reflected_input", rule=rule, now=NOW,
    )


def test_new_confirmed_finding_values_come_from_rules_and_static_text():
    o = obs(claimed_severity="critical", claimed_confidence="certain", description="Confirmed XSS!!")
    change = plan(o, outcome(o), CONFIRMED_RULE)
    f = change.finding
    assert change.action is FindingAction.CREATED
    assert (f.status, f.confidence, f.severity) == CONFIRMED_RULE
    assert f.assessment_id == "a1" and f.confirming_verification_id == outcome(o).result.id
    assert "critical" not in repr(f) and "Confirmed XSS" not in repr(f)
    assert "not by itself a confirmed cross-site scripting" in f.description
    assert f.affected_input.url == "http://localhost:3000/search?page=[REDACTED]"


def test_potential_then_confirmed_upgrades_and_keeps_identity():
    o1, o2 = obs(1), obs(2)
    first = plan(o1, outcome(o1, S.INCONCLUSIVE), POTENTIAL_RULE).finding
    assert first.confirming_verification_id is None
    change = plan(o2, outcome(o2), CONFIRMED_RULE, existing=first)
    assert change.action is FindingAction.UPGRADED and change.previous_status is FindingStatus.POTENTIAL
    assert change.finding.id == first.id and change.finding.first_seen == first.first_seen
    assert change.finding.status is FindingStatus.CONFIRMED
    assert change.finding.confirming_verification_id == outcome(o2).result.id


def test_confirmed_then_potential_never_downgrades():
    o1, o2 = obs(1), obs(2)
    first = plan(o1, outcome(o1), CONFIRMED_RULE).finding
    change = plan(o2, outcome(o2, S.INCONCLUSIVE), POTENTIAL_RULE, existing=first)
    assert change.action is FindingAction.CORROBORATED
    assert (change.finding.status, change.finding.severity) == (first.status, first.severity)
    assert change.finding.confirming_verification_id == first.confirming_verification_id


def test_later_confirmations_do_not_overwrite_confirming_id():
    o1, o2 = obs(1), obs(2)
    first = plan(o1, outcome(o1), CONFIRMED_RULE).finding
    later = plan(o2, outcome(o2), CONFIRMED_RULE, existing=first).finding
    assert later.confirming_verification_id == first.confirming_verification_id


def _grow(n, start_status=S.CONFIRMED):
    """Apply n distinct outcomes to one finding; return (finding, omitted)."""
    o = obs(0)
    change = plan(o, outcome(o, S.INCONCLUSIVE), POTENTIAL_RULE)
    for i in range(1, n):
        oi = obs(i)
        oc = outcome(oi, start_status)
        change = plan(oi, oc, FINDING_RULES[(Category.REFLECTED_INPUT, start_status)],
                      existing=change.finding, omitted=change.omitted)
    return change


def test_each_reference_list_is_capped_independently_and_omissions_counted():
    change = _grow(25, S.INCONCLUSIVE)
    f = change.finding
    assert len(f.verification_result_ids) == len(f.observation_ids) == F.MAX_REFERENCES_PER_LIST
    assert len(f.evidence_ids) == F.MAX_REFERENCES_PER_LIST  # 2 per outcome -> full after 10
    # unique omitted: results 5, observations 5, evidence 50 - 20 = 30
    assert f.omitted_reference_count == 5 + 5 + 30
    assert change.references_truncated


def test_repeated_or_already_omitted_ids_are_not_counted_again():
    change = _grow(25, S.INCONCLUSIVE)
    before = change.finding.omitted_reference_count
    # replay an id that was KEPT and one that was already OMITTED
    for n in (3, 24):
        o = obs(n)
        change = plan(o, outcome(o, S.INCONCLUSIVE), POTENTIAL_RULE,
                      existing=change.finding, omitted=change.omitted)
    assert change.finding.omitted_reference_count == before


def test_confirming_id_is_kept_even_when_lists_are_full():
    change = _grow(25, S.INCONCLUSIVE)  # potential, all lists full
    o = obs(99)
    oc = outcome(o)
    upgraded = plan(o, oc, CONFIRMED_RULE, existing=change.finding, omitted=change.omitted)
    assert upgraded.action is FindingAction.UPGRADED
    assert oc.result.id not in upgraded.finding.verification_result_ids  # list was full
    assert upgraded.finding.confirming_verification_id == oc.result.id  # still accurate


def test_findings_are_immutable():
    o = obs()
    f = plan(o, outcome(o), CONFIRMED_RULE).finding
    with pytest.raises(FrozenInstanceError):
        f.status = FindingStatus.POTENTIAL


# ======================================================================= store


def stored_store(*assessments):
    store = F.FindingStore()
    with store.locked():
        for a in assessments:
            assert store.reserve(a) is None
    return store


def test_mutations_require_the_lock():
    store = F.FindingStore()
    for call in (lambda: store.reserve("a1"), lambda: store.fail_closed("x"),
                 lambda: store.finding_count("a1")):
        with pytest.raises(RuntimeError, match="outside locked"):
            call()


def test_lock_is_not_reentrant():
    store = F.FindingStore()
    with store.locked():
        with pytest.raises(RuntimeError, match="not reentrant"):
            with store.locked():
                pass  # pragma: no cover


def test_assessments_are_isolated():
    store = stored_store("a1", "a2")
    o = obs(assessment="a1")
    change = plan(o, outcome(o), CONFIRMED_RULE)
    with store.locked():
        store.commit(change)
    assert len(store.findings("a1")) == 1
    assert store.findings("a2") == () and store.findings("unknown") == ()
    assert isinstance(store.findings("a1"), tuple)


def test_retained_assessment_limit_refuses_instead_of_evicting():
    store = F.FindingStore()
    with store.locked():
        for i in range(F.MAX_RETAINED_ASSESSMENTS):
            assert store.reserve(f"a{i}") is None
        assert store.reserve("one-too-many") == "store_full"
        assert store.reserve("a0") is None  # existing assessments continue
    assert len(store.assessment_ids()) == F.MAX_RETAINED_ASSESSMENTS
    assert "a0" in store.assessment_ids()  # nothing evicted


def test_result_limit_counts_reservations_and_refuses():
    store = F.FindingStore()
    with store.locked():
        for _ in range(F.MAX_RESULTS_PER_ASSESSMENT):
            assert store.reserve("a1") is None
        assert store.reserve("a1") == "result_limit_reached"
        store.release("a1")
        assert store.reserve("a1") is None


def test_finding_limit_is_a_hard_backstop():
    store = stored_store("a1")
    with store.locked():
        for i in range(F.MAX_FINDINGS_PER_ASSESSMENT):
            o = obs(i, parameter=f"p{i}")
            store.commit(plan(o, outcome(o), CONFIRMED_RULE))
        extra = obs(999, parameter="p999")
        with pytest.raises(RuntimeError, match="finding limit"):
            store.commit(plan(extra, outcome(extra), CONFIRMED_RULE))
    assert len(store.findings("a1")) == F.MAX_FINDINGS_PER_ASSESSMENT


def test_failed_closed_blocks_commits_and_reservations_and_is_never_cleared():
    store = stored_store("a1")
    o = obs()
    with store.locked():
        store.fail_closed("audit broke")
        store.fail_closed("second reason ignored")
        assert store.reserve("a1") == "store_failed_closed"
        with pytest.raises(RuntimeError, match="failed closed"):
            store.commit(plan(o, outcome(o), CONFIRMED_RULE))
    assert store.failed_closed == "audit broke"
    public = [n for n in dir(store) if not n.startswith("_")]
    assert not [n for n in public if "clear" in n or "recover" in n or "reset" in n]


def test_concurrent_threads_serialise_on_the_lock():
    store = stored_store("a1")
    o = obs()
    errors = []

    def worker(n):
        try:
            for _ in range(50):
                oi = obs(n)
                with store.locked():
                    existing, omitted = store.finding_for("a1", F.dedup_key(oi))
                    store.commit(F.plan_finding_change(
                        key=F.dedup_key(oi), existing=existing, existing_omitted=omitted,
                        observation=oi, result=outcome(oi).result, method_name="reflected_input",
                        rule=CONFIRMED_RULE, now=NOW))
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(1, 6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    assert errors == []
    (finding,) = store.findings("a1")  # same dedup key: exactly one finding
    assert set(finding.observation_ids) == {obs(n).id for n in range(1, 6)}


# ======================================================================= review fixes


def test_observation_problem_accepts_a_normal_observation():
    assert F.observation_problem(obs()) is None


@pytest.mark.parametrize(
    "change",
    [dict(id="i" * 33), dict(assessment_id="a" * 33), dict(target_id=""), dict(category="reflected_input"),
     dict(url=b"http://h/"), dict(parameter="a" * 65), dict(received_at=None)],
    ids=["long_id", "long_assessment", "empty_target", "str_category", "bytes_url", "long_parameter",
         "no_received_at"],
)
def test_observation_problem_rejects_bad_fields(change):
    assert F.observation_problem(replace(obs(), **change)) == "invalid_observation"


def test_observation_problem_rejects_subclasses():
    class Sneaky(Observation):
        pass

    o = obs()
    assert F.observation_problem(Sneaky(**{f: getattr(o, f) for f in o.__dataclass_fields__})) \
        == "invalid_observation"


@pytest.mark.parametrize(
    "mutate",
    [lambda oc: replace(oc, evidence=(replace(oc.evidence[0], body_length=-1), oc.evidence[1])),
     lambda oc: replace(oc, evidence=(replace(oc.evidence[0], body_length=2**40), oc.evidence[1])),
     lambda oc: replace(oc, evidence=(replace(oc.evidence[0], html_response=1), oc.evidence[1])),
     lambda oc: replace(oc, evidence=(replace(oc.evidence[0], reflected="yes"), oc.evidence[1])),
     lambda oc: replace(oc, evidence=(replace(oc.evidence[0], captured_at="t"), oc.evidence[1])),
     lambda oc: replace(oc, evidence=(replace(oc.evidence[0], attempt=1.0), oc.evidence[1])),
     lambda oc: replace(oc, result=replace(oc.result, completed_at=None)),
     lambda oc: replace(oc, result=replace(oc.result, evidence_ids=list(oc.result.evidence_ids)))],
    ids=["negative_length", "huge_length", "int_flag", "str_flag", "str_datetime", "float_attempt",
         "none_completed_at", "list_evidence_ids"],
)
def test_non_string_fields_are_type_and_range_checked(mutate):
    o = obs()
    assert F.correspondence_problem(o, "reflected_input", mutate(outcome(o))) == "field_type_invalid"


def test_add_history_never_overwrites_a_stored_record():
    store = stored_store("a1")
    o = obs()
    oc = outcome(o)
    with store.locked():
        store.add_history(oc.result, oc.evidence)
        assert store.has_duplicate_ids(oc.result, ())
        assert store.has_duplicate_ids(replace(oc.result, id="new"), oc.evidence[:1])
        assert not store.has_duplicate_ids(replace(oc.result, id="new"), ())
        with pytest.raises(RuntimeError, match="duplicate"):
            store.add_history(replace(oc.result, reason="changed"), oc.evidence)
    assert store.results("a1") == (oc.result,)  # original, not the changed copy


def test_reads_inside_locked_use_the_held_lock():
    store = stored_store("a1")
    with store.locked():
        assert store.findings("a1") == () and store.assessment_ids() == ("a1",)


def test_prune_removes_only_empty_unreserved_records():
    store = F.FindingStore()
    o = obs()
    oc = outcome(o)
    with store.locked():
        store.reserve("a1")
        store.prune_if_empty("a1")
        assert store.assessment_ids() == ("a1",)  # still reserved
        store.release("a1")
        store.prune_if_empty("a1")
        assert store.assessment_ids() == ()  # empty -> removed
        store.reserve("a1")
        store.add_history(oc.result, oc.evidence)
        store.release("a1")
        store.prune_if_empty("a1")
        assert store.assessment_ids() == ("a1",)  # holds history -> kept


def test_pruned_assessments_free_their_retained_slot():
    store = F.FindingStore()
    with store.locked():
        for i in range(F.MAX_RETAINED_ASSESSMENTS):
            store.reserve(f"a{i}")
        assert store.reserve("new") == "store_full"
        store.release("a0")
        store.prune_if_empty("a0")
        assert store.reserve("new") is None


# ======================================================================= memory (ESTIMATE only)


def _deep_size(value, seen=None):
    """Rough recursive sys.getsizeof. An ESTIMATE: the enforceable guarantees
    are the field-length, object-count and reference-list limits above."""
    seen = seen if seen is not None else set()
    if id(value) in seen:
        return 0
    seen.add(id(value))
    size = sys.getsizeof(value)
    if isinstance(value, dict):
        size += sum(_deep_size(k, seen) + _deep_size(v, seen) for k, v in value.items())
    elif isinstance(value, (tuple, list, set, frozenset)):
        size += sum(_deep_size(v, seen) for v in value)
    elif is_dataclass(value) and not isinstance(value, type):
        # Walk declared fields (not vars(): on CPython 3.13+ materialising the
        # instance dict changes what getsizeof reports, which double counts).
        size += 64 * len(fields(value))  # attribute-storage slots (generous)
        size += sum(_deep_size(getattr(value, f.name), seen) for f in fields(value))
    return size


def test_memory_estimate_for_records_at_field_limits():
    o = obs()
    worst = replace(
        ev(o, 1), excerpt="\U0001F600" * F.MAX_EXCERPT_LENGTH,  # 4-byte chars
        request_url_display="u" * F.MAX_DISPLAY_URL_LENGTH,
        content_type="c" * F.MAX_CONTENT_TYPE_LENGTH, marker="m" * F.MAX_MARKER_LENGTH,
    )
    assert F.correspondence_problem(o, "reflected_input", VerificationOutcome(
        result(o, S.CONFIRMED, (worst, ev(o, 2))), (worst, ev(o, 2)))) is None
    evidence_bytes = _deep_size(worst)
    assert evidence_bytes < 9 * 1024, evidence_bytes  # planned estimate: ~9 KB
    full = _grow(25, S.INCONCLUSIVE)
    finding_bytes = _deep_size(full.finding) - _deep_size(full.finding.description) \
        - _deep_size(full.finding.title) - _deep_size(full.finding.remediation)  # shared constants
    assert finding_bytes < 9 * 1024, finding_bytes

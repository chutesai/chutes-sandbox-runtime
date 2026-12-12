"""The golden trials and runs and the mutation corpus against the one evaluator ``crosscheck``.

Every golden passes J1-J11 (J10 ``unproven`` where stated), reproduces its stored report and
flags, and holds its asserts. Every mutation, applied as its stored patch to its base view,
fails with its named rule (or, for M-28 and M-32b, J10 ``unproven``) and changes exactly the
rule results it records. The GT-13 chains replay through SL-19 intake, ``validate_record_v3``
(intake and full) and the settlement order; the incremental walk equals the full walk on
the corpus chains. The corpus is ``sandbox_runner_v3/`` (v3 formats, run spec v8);
``test_runner_corpus_v3`` holds its v3 checks and J12's goldens and mutations. Function-based
tests only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_runner_goldens as corpus  # noqa: E402
import sandbox_runner_scenarios as scenarios  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

CORPUS = FIXTURES / "sandbox_runner_v3"
GOLDEN_IDS = list(corpus.GOLDENS)
MUTATION_IDS = [item[0] for item in corpus.MUTATIONS]
_CACHE: dict = {}


def load(kind: str, name: str) -> dict:
    key = (kind, name)
    if key not in _CACHE:
        _CACHE[key] = json.loads((CORPUS / kind / f"{name}.json").read_text("ascii"))
    return _CACHE[key]


def runner_records(view: dict) -> list:
    return [entry["record"] for entry in view["runner"]["records"]]


def test_the_corpus_holds_the_registered_files():
    assert set(GOLDEN_IDS) <= {p.stem for p in (CORPUS / "golden").glob("*.json")}
    assert set(MUTATION_IDS) <= {p.stem for p in (CORPUS / "mutations").glob("*.json")}
    wanted = {f"GT-{n:02d}" for n in range(1, 13)} | {
        "GT-08b",
        "GT-12b",
        "GT-13a",
        "GT-13b",
        "GT-13c",
    }
    wanted |= {f"GR-{n:02d}" for n in range(1, 8)}
    assert set(GOLDEN_IDS) == wanted
    mutations = {f"M-{n:02d}" for n in range(1, 52)} | {"M-32b"}
    assert set(MUTATION_IDS) == mutations


@pytest.mark.parametrize("gid", GOLDEN_IDS)
def test_golden(gid):
    document = load("golden", gid)
    assert document["schema"] == corpus.GOLDEN_SCHEMA and document["id"] == gid
    view = document["view"]
    report, flags = corpus.evaluate(view)
    assert report == document["expected"]["report"]
    assert flags == document["expected"]["flags"]
    assert [rule for rule in report["rules"] if rule["result"] == "fail"] == []
    unproven = [
        rule["trial_id"] for rule in report["rules"] if rule["result"] == "unproven"
    ]
    assert all(
        document["asserts"].get(f"rules.J10.{trial}") == "unproven"
        for trial in unproven
    )
    assert corpus.check_asserts(view, report, flags, document["asserts"]) == []
    assert document["asserts"] == corpus.GOLDENS[gid][2]


@pytest.mark.parametrize("mid", MUTATION_IDS)
def test_mutation(mid):
    document = load("mutations", mid)
    assert document["schema"] == corpus.MUTATION_SCHEMA and document["id"] == mid
    base = load("golden", document["base"])
    view = corpus.apply_patch(base["view"], document["patch"])
    assert view != base["view"]
    report = ss.crosscheck(view)
    expected = document["expected"]
    named = [
        rule
        for rule in report["rules"]
        if rule["id"] == expected["rule"] and rule["result"] == expected["result"]
    ]
    assert named, report["rules"]
    assert named[0]["trial_id"] == expected["trial_id"]
    assert named[0]["first_mismatch"] == expected["first_mismatch"]
    assert corpus._changed(base["expected"]["report"], report) == expected["changed"]
    for rule in expected["also"]:
        assert {"id": rule, "result": "fail"}.items() <= next(
            item for item in expected["changed"] if item["id"] == rule
        ).items()
    assert report["state"] == expected["state"]
    if expected["result"] == "fail":
        assert report["state"] == "fail"
    else:
        assert report["state"] != "pass"  # J10 unproven is never a pass (M-28, M-32b)
    registered = next(item for item in corpus.MUTATIONS if item[0] == mid)
    assert (document["base"], expected["rule"]) == (
        registered[1],
        registered[4]["rule"],
    )


def test_mutations_name_the_brief_rule():
    rules = {mid: want["rule"] for mid, _, _, _, want in corpus.MUTATIONS}
    brief = {
        "M-01": "J2",
        "M-02": "J2",
        "M-03": "J2",
        "M-04": "J2",
        "M-05": "J9",
        "M-06": "J5",
        "M-07": "J2",
        "M-08": "J2",
        "M-09": "J3",
        "M-10": "J2",
        "M-11": "J2",
        "M-12": "J2",
        "M-13": "J2",
        "M-14": "J6",
        "M-15": "J6",
        "M-16": "J8",
        "M-17": "J8",
        "M-18": "J1",
        "M-19": "J1",
        "M-20": "J7",
        "M-21": "J2",
        "M-22": "J2",
        "M-23": "J2",
        "M-24": "J2",
        "M-25": "J2",
        "M-26": "J2",
        "M-27": "J9",
        "M-28": "J10",
        "M-29": "J2",
        "M-30": "J3",
        "M-31": "J1",
        "M-32": "J2",
        "M-32b": "J10",
        "M-33": "J11",
        "M-34": "J8",
        "M-35": "J8",
        "M-36": "J8",
        "M-37": "J8",
        "M-38": "J8",
        "M-39": "J8",
        "M-40": "J11",
        "M-41": "J8",
        "M-42": "J7",
        "M-43": "J8",
        "M-44": "J4",
        "M-45": "J4",
        "M-46": "J8",  # also J1
        "M-47": "J5",  # a differing runtime policy
        "M-48": "J5",  # a storage mode the image does not imply
        "M-49": "J6",  # a missing response body
        "M-50": "J6",  # a missing metadata body, no trial
        "M-51": "J6",  # the body and its reference omitted
    }
    assert rules == brief


@pytest.mark.parametrize("mid", ["M-50", "M-51"])
def test_a_missing_metadata_body_with_no_trial_fails_j6_for_the_run(mid):
    """With no trial, J6 is reported for the run (``trial_id`` null)."""
    expected = load("mutations", mid)["expected"]
    assert expected["trial_id"] is None and expected["state"] == "fail"
    assert expected["changed"] == [{"id": "J6", "result": "fail", "trial_id": None}]


def test_mutation_19_reports_the_runner_chain_incomplete():
    base = load("golden", "GR-01")
    view = corpus.apply_patch(base["view"], load("mutations", "M-19")["patch"])
    flags = ss.evidence_flags(view)
    assert flags["runner_chain_complete"] is False
    assert flags["missing"][-1]["reason"] == "runner_chain_incomplete"


def test_mutation_32_hidden_entirely_is_gt12_and_never_passes():
    """M-32's first form (the allocated TD hidden entirely) is GT-12's own view: J10 is
    ``unproven``, never ``pass``."""
    report = load("golden", "GT-12")["expected"]["report"]
    j10 = [
        rule
        for rule in report["rules"]
        if rule["id"] == "J10" and rule["trial_id"] == "a2"
    ]
    assert [rule["result"] for rule in j10] == ["unproven"]


def test_the_be01_create_class_is_allocation_unverified_not_refused():
    view = load("golden", "GT-12b")["view"]
    outcomes = [
        r
        for r in runner_records(view)
        if r["op"] == "sandbox_call" and r["stage"] == "outcome"
    ]
    first = outcomes[0]["data"]
    assert first["http_status"] == 400 and first["status"] == "outcome_unknown"
    assert first["error"] == {"code": "invalid_request", "disposition": None}
    report = load("golden", "GT-12b")["expected"]["report"]
    assert [item["trial_id"] for item in report["allocation_unverified"]] == ["a1"]
    assert report["allocation_unverified"][0]["request_id"].startswith("create:")


def test_be01a_an_sl08_resend_refused_after_unknown_is_refused_and_passes_j2():
    """The exec's resend after a lost reply is refused ``not_forwarded``;
    the runner outcome follows that answer (``refused`` with its request-scoped code), no TD
    accept exists, and J2 holds."""
    document = load("golden", "GT-08b")
    view = document["view"]
    refused = [
        r
        for r in runner_records(view)
        if r["op"] == "sandbox_call"
        and r["stage"] == "outcome"
        and r["data"]["http_status"] == 429
    ]
    assert len(refused) == 1
    assert refused[0]["data"]["status"] == "refused"
    assert refused[0]["data"]["error"] == {
        "code": "too_many_operations",
        "disposition": "not_forwarded",
    }
    j2 = [r for r in document["expected"]["report"]["rules"] if r["id"] == "J2"]
    assert [r["result"] for r in j2] == ["pass"]


def test_be02_a_failed_result_outside_the_cut_stays_failed():
    view = load("golden", "GR-05")["view"]
    records = runner_records(view)
    assert ss.established_cut(records, "tb") and not ss.established_cut(records, "ta")
    assert view["results"]["ta"]["class"] == "failed"


def test_be02_a_later_cut_result_never_overrides_a_signed_failed_result():
    """M-46: A signs ``failed`` (POST lost), the ``run_deadline`` record names A,
    then A signs a cut result. The cut is not established for A (A stays ``failed``), J1 fails
    for A (two terminal results) and J8 (h) fails sandbox-api's finalization of A as a cut.
    """
    base = load("golden", "GR-05")
    view = corpus.apply_patch(base["view"], load("mutations", "M-46")["patch"])
    records = runner_records(view)
    results = [
        r["data"]["class"]
        for r in records
        if r["op"] == "trial_result" and r["data"]["trial_id"] == "ta"
    ]
    assert results == ["failed", "platform_fault"]
    deadline = next(r for r in records if r["op"] == "run_deadline")
    assert "ta" in deadline["data"]["in_flight"]
    assert ss.established_cut(records, "ta") is False
    assert ss.established_cut(records, "tb") is True
    flags = ss.evidence_flags(view)
    assert flags["trials"]["ta"]["deadline_cut"] is False
    assert flags["trials"]["tb"]["deadline_cut"] is True
    failing = {
        (r["id"], r["trial_id"])
        for r in ss.crosscheck(view)["rules"]
        if r["result"] == "fail"
    }
    assert failing == {("J1", "ta"), ("J8", None)}


# the GT-13 chains replay through intake, validate_record_v3 and the settlement order -----


@pytest.mark.parametrize("gid", ["GT-13a", "GT-13b", "GT-13c"])
def test_gt13_replays_through_intake_validation_and_settlement(gid):
    view = load("golden", gid)["view"]
    session = view["runner"]["session"]
    order = ss.RunnerOrder()
    settled = []
    for record in runner_records(view):
        ss.validate_record_v3(record, session=session, mode="intake")
        ss.validate_record_v3(record, session=session, mode="full")
        if record["observer"] == "runner":
            line = ss.canonical(
                {
                    "op": "append",
                    "kind": record["op"],
                    "stage": record["stage"],
                    "data": record["data"],
                }
            )
            assert len(line) <= ss.MAX_RUNNER_LINE_BYTES
            ss.intake_line(order, line, record["seq"])
        elif record["op"] == "runner_exit":
            pending = order.runner_exit()
            assert pending
        elif ss.is_settlement(record):
            order.settle(record["op"], record["data"]["call_id"])
            settled.append(record["op"])
            broken = {**record, "data": {**record["data"], "settled_by": "runner"}}
            with pytest.raises(ss.SessionError):
                ss.validate_record_v3(broken, session=session, mode="full")
    assert order.unsettled() == []
    assert settled == load("golden", gid)["asserts"]["settled"]
    with pytest.raises(ss.IntakeError) as caught:
        ss.intake_line(order, b'{"op": "handover"}', 10_000)
    assert caught.value.code == "closed"


def test_a_settlement_out_of_accept_order_is_refused():
    view = load("golden", "GT-13b")["view"]
    order = ss.RunnerOrder()
    records = runner_records(view)
    for record in records:
        if record["observer"] == "runner":
            line = ss.canonical(
                {
                    "op": "append",
                    "kind": record["op"],
                    "stage": record["stage"],
                    "data": record["data"],
                }
            )
            ss.intake_line(order, line, record["seq"])
        elif record["op"] == "runner_exit":
            pending = order.runner_exit()
            break
    assert len(pending) == 2
    later_call, later_kind, _ = pending[1]
    with pytest.raises(ss.IntakeError):
        order.settle(later_kind, later_call)


# the incremental walk equals the full walk on the corpus chains -------------------------


@pytest.mark.parametrize("gid", GOLDEN_IDS)
def test_incremental_walk_equals_the_full_walk(gid):
    view = load("golden", gid)["view"]
    runner = view["runner"]
    entries = runner["records"]
    full = ss.check_bundle_v2(runner["session"], runner["session_signature"], entries)
    assert full["state"] == "complete"
    n = len(entries)
    splits = (
        range(n + 1)
        if gid.startswith("GT-13")
        else sorted({0, 1, n // 3, n // 2, n - 1, n})
    )
    for split in splits:
        walk = ss.RunnerChainWalk(runner["session"], runner["session_signature"])
        walk.extend(entries[:split])
        state = json.loads(ss.canonical(walk.state()))
        resumed = ss.RunnerChainWalk(
            runner["session"], runner["session_signature"], state=state
        )
        assert resumed.extend(entries[split:]) == full, split


# the patch helpers --------------------------------------------------------------------------------


def test_patches_round_trip_and_are_type_strict():
    base = {"a": [1, 2, 3, 4], "b": {"x": True, "y/z": 1, "t~": 0}, "c": "s"}
    target = {"a": [1, 9, 4, 5], "b": {"x": 1, "t~": 0, "new": None}, "d": [True]}
    patch = corpus.json_diff(base, target)
    assert corpus._same_json(corpus.apply_patch(base, patch), target)
    assert {"op": "replace", "path": "/b/x", "value": 1} in patch
    assert {"op": "remove", "path": "/b/y~1z"} in patch
    assert corpus.json_diff(base, base) == []
    removed = corpus.json_diff([1, 2, 3, 4, 5], [1, 2, 4, 5])
    assert removed == [{"op": "remove", "path": "/2"}]
    with pytest.raises(KeyError):
        corpus.apply_patch({"a": 1}, [{"op": "replace", "path": "/b", "value": 2}])


def test_no_canary_or_private_key_appears_in_the_corpus():
    for path in sorted(CORPUS.glob("*/*.json")):
        text = path.read_text("ascii")
        assert scenarios.CANARY_CREDENTIAL not in text, path.name
        assert scenarios.CANARY_PROVIDER_KEY not in text, path.name
        assert "PRIVATE KEY" not in text, path.name


# Delete outcomes are {"op": "delete"}; the close-kind view picks the row; no close field is
# compared -------------------------------------------------------------------------------


def _trial_inputs(view: dict, trial_id: str) -> tuple:
    records = runner_records(view)
    calls = {
        r["data"]["call_id"]
        for r in records
        if r["op"] == "sandbox_call"
        and r["stage"] == "accept"
        and r["data"]["trial_id"] == trial_id
    }
    runner_calls = [
        r
        for r in records
        if (r["op"] == "sandbox_call" and r["data"]["call_id"] in calls)
        or (
            r["op"] in ("sandbox_bound", "sandbox_unadmitted")
            and r["data"]["trial_id"] == trial_id
        )
    ]
    tds = {
        sid: [e["record"] for e in entry["records"]]
        for sid, entry in view["sandboxes"].items()
        if entry["row"]["trial_id"] == trial_id
    }
    return runner_calls, tds


@pytest.mark.parametrize("gid", ["GT-01", "GT-02"])
def test_delete_rows_map_by_the_close_kind_view_and_compare_no_close_field(gid):
    view = load("golden", gid)["view"]
    records = runner_records(view)
    deletes = {
        r["data"]["call_id"]: r
        for r in records
        if r["op"] == "sandbox_call"
        and r["stage"] == "accept"
        and r["data"]["op"] == "delete"
    }
    outcomes = [
        r
        for r in records
        if r["op"] == "sandbox_call"
        and r["stage"] == "outcome"
        and r["data"]["call_id"] in deletes
    ]
    assert len(outcomes) == len(deletes) >= 2
    assert ss.outcome_view("delete", {"reason": "deleted"}) == {"op": "delete"}
    for outcome in outcomes:
        assert outcome["data"]["status"] == "completed"
        assert outcome["data"]["result_sha256"] == ss.canonical_sha256({"op": "delete"})
    per_sandbox: dict = {}
    for accept in deletes.values():
        per_sandbox.setdefault(accept["data"]["sandbox_id"], []).append(accept)
    assert all(
        len(items) == 2 for items in per_sandbox.values()
    )  # two DELETEs, one close
    runner_calls, tds = _trial_inputs(view, "t1")
    for sandbox_id in per_sandbox:
        assert ss.close_kind_view(tds[sandbox_id])["close_kind"] == "runner"
        closes = [
            r for r in tds[sandbox_id] if r["op"] == "close" and r["stage"] == "accept"
        ]
        assert len(closes) == 1
    honest = ss.j2_map(
        runner_calls, tds, runner_sandbox_id=view["runner"]["sandbox_id"], trial_id="t1"
    )
    assert honest["mismatches"] == []
    # Every field of every TD close outcome changed: J2 compares none of them.
    altered = {}
    for sandbox_id, chain in tds.items():
        altered[sandbox_id] = [
            (
                {
                    **r,
                    "data": {
                        **r["data"],
                        "records": 1,
                        "unknown_outcomes": 9,
                        "reason": "other",
                        "head_sha256": "0" * 64,
                    },
                }
                if r["op"] == "close" and r["stage"] == "outcome"
                else r
            )
            for r in chain
        ]
    result = ss.j2_map(
        runner_calls,
        altered,
        runner_sandbox_id=view["runner"]["sandbox_id"],
        trial_id="t1",
    )
    assert result["mismatches"] == []

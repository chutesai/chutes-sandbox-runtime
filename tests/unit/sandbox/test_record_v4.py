"""Shared VMs: record v4 and ``check_bundle_v4``.

Record v4 is v3's envelope, kinds and rules with two changes: ``open`` names the boundary (for a
shared container, ``ledger_head``, its ``slot_open`` link, the seq after the session's
``ledger_head_at_start``), and a shared chain carries exactly one ``cotenancy`` event, the record
before its close outcome. A complete shared chain without it is ``schema``; an isolated chain and a
runner chain have none. v4 runner chains are ``RunnerChainWalk``'s. The vectors' verdicts are
re-derived here. Function-based tests only.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

V4 = json.loads((FIXTURES / "sandbox_session_v4.json").read_text("ascii"))
SESSIONS = {item["name"]: item for item in V4["sessions"]}
TRANSCRIPTS = {item["name"]: item for item in V4["transcripts"]}


def vector_chain(name: str) -> tuple:
    item = TRANSCRIPTS[name]
    vector = SESSIONS[item["session"]]
    return vector["session"], vector["signature"], copy.deepcopy(item["records"])


def checked(name: str) -> dict:
    return ss.check_bundle_v4(*vector_chain(name))


# --- the vectors ---------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(TRANSCRIPTS))
def test_each_v4_transcript_has_its_verdict(name):
    item = TRANSCRIPTS[name]
    result = checked(name)
    for key, value in item["expected"].items():
        assert result[key] == value, (name, key, result)
    session = SESSIONS[item["session"]]["session"]
    assert ss.check_any_bundle(
        session, SESSIONS[item["session"]]["signature"], item["records"]
    ) == (result)


def test_the_vectors_cover_every_v4_rule():
    failures = {item["expected"].get("failure") for item in TRANSCRIPTS.values()}
    assert {"schema", "close_grammar", "record_after_close", None} <= failures
    assert {
        "invalid_shared_close_without_cotenancy",
        "invalid_cotenancy_before_the_final_summary",
        "invalid_cotenancy_in_an_isolated_chain",
        "invalid_two_cotenancy_events",
    } <= set(TRANSCRIPTS)


def test_a_complete_shared_chain_reports_its_a_and_b():
    session, _, records = vector_chain("valid_shared_running")
    result = checked("valid_shared_running")
    vector = SESSIONS["shared_console_small_tdx"]
    a = vector["ledger_open"]
    assert records[0]["record"]["data"]["boundary"] == {
        "ledger_head": a,
        "mode": "shared_vm",
    }
    cotenancy = records[-2]["record"]
    assert cotenancy["op"] == "cotenancy"
    assert result["boundary"] == {
        "mode": "shared_vm",
        "ledger_open": a,
        "cotenancy": {
            "seq": cotenancy["seq"],
            "container_stopped": True,
            "ledger_head": cotenancy["data"]["ledger_head"],
        },
    }
    assert result["boundary"]["cotenancy"]["ledger_head"]["seq"] >= a["seq"]
    assert records[-1]["record"]["op"] == "close"
    assert records[-1]["record"]["data"]["records"] == len(records) - 1


def test_an_isolated_chain_reports_no_ledger():
    result = checked("valid_isolated_running")
    assert result["boundary"] == {
        "mode": "isolated",
        "ledger_open": None,
        "cotenancy": None,
    }
    session, _, records = vector_chain("valid_isolated_running")
    assert records[0]["record"]["data"]["boundary"] == {"mode": "isolated"}


def test_a_shared_bootstrap_close_carries_its_cotenancy():
    _, _, records = vector_chain("valid_shared_delete_before_begin")
    assert [entry["record"]["op"] for entry in records] == [
        "open",
        "egress_health",
        "close",
        "egress_summary",
        "egress_health",
        "cotenancy",
        "close",
    ]
    assert checked("valid_shared_delete_before_begin")["state"] == "complete"


def test_the_fallback_cases_are_valid_records():
    unread = checked("valid_shared_head_unread")["boundary"]["cotenancy"]
    assert unread["ledger_head"] is None and unread["container_stopped"] is True
    stopped = checked("valid_shared_stop_not_recorded")["boundary"]["cotenancy"]
    assert stopped["container_stopped"] is False and stopped["ledger_head"] is not None


# --- record-level rules ----------------------------------------------------------------------------


def _record(name: str, seq: int) -> tuple:
    session, _, records = vector_chain(name)
    return session, records[seq]["record"]


def test_validate_record_v4_admits_every_record_of_a_valid_chain():
    for name in ("valid_shared_running", "valid_isolated_running"):
        session, _, records = vector_chain(name)
        for entry in records:
            assert ss.validate_record_v4(entry["record"], session=session, mode="full")
            with pytest.raises(ss.SessionError):
                ss.validate_record_v3(entry["record"], session=session, mode="full")


def test_the_open_boundary_is_the_sessions():
    session, record = _record("valid_shared_running", 0)
    for boundary in (
        {"mode": "isolated"},
        {"mode": "shared_vm"},
        {"ledger_head": record["data"]["boundary"]["ledger_head"], "mode": "isolated"},
        {"ledger_head": None, "mode": "shared_vm"},
        {
            "ledger_head": {"seq": 0, "sha256": "a" * 64},
            "mode": "shared_vm",
        },
    ):
        bad = copy.deepcopy(record)
        bad["data"]["boundary"] = boundary
        with pytest.raises(ss.SessionError):
            ss.validate_record_v4(bad, session=session, mode="full")
    isolated, iso_record = _record("valid_isolated_running", 0)
    bad = copy.deepcopy(iso_record)
    bad["data"]["boundary"] = record["data"]["boundary"]
    with pytest.raises(ss.SessionError, match="isolated"):
        ss.validate_record_v4(bad, session=isolated, mode="full")


@pytest.mark.parametrize(
    "data",
    [
        {"container_stopped": True},
        {"container_stopped": 1, "ledger_head": None},
        {"container_stopped": True, "ledger_head": {"seq": 0, "sha256": "a" * 64}},
        {"container_stopped": True, "ledger_head": {"seq": 3}},
        {"container_stopped": True, "ledger_head": None, "extra": 1},
    ],
)
def test_cotenancy_data_is_closed(data):
    session, _, records = vector_chain("valid_shared_running")
    record = copy.deepcopy(records[-2]["record"])
    record["data"] = data
    with pytest.raises(ss.SessionError):
        ss.validate_record_v4(record, session=session, mode="full")


def test_a_record_v4_of_another_version_or_kind_is_refused():
    session, record = _record("valid_shared_running", 1)
    for schema in (ss.RECORD_SCHEMA_V3, ss.RECORD_SCHEMA, "chutes.sandbox-record.v5"):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v4(
                {**record, "schema": schema}, session=session, mode="full"
            )
    with pytest.raises(ss.SessionError, match="not a record v4 kind"):
        ss.validate_record_v4(
            {**record, "op": "slot_open"}, session=session, mode="full"
        )


@pytest.mark.parametrize("value", [None, [], "x", {"schema": ss.RECORD_SCHEMA_V4}])
def test_a_malformed_record_v4_is_a_session_error(value):
    session = SESSIONS["shared_console_small_tdx"]["session"]
    with pytest.raises(ss.SessionError):
        ss.validate_record_v4(value, session=session, mode="full")
    with pytest.raises(ss.SessionError):
        ss.validate_record_v4(
            TRANSCRIPTS["valid_shared_running"]["records"][0]["record"],
            session={"sandbox_id": session["sandbox_id"]},
            mode="full",
        )


# --- the walk ------------------------------------------------------------------------------------


def _shared(name: str = "shared_console_small_tdx") -> tuple:
    built, _ = v4.all_sessions()
    item = built[name]
    return item, v4.chain(item, item["ledger_open"])


def test_a_cotenancy_head_before_the_open_is_schema_and_at_the_open_is_valid():
    item, t = _shared("shared_console_large_tdx")
    a = item["ledger_open"]
    v4.run_and_close(t, {"seq": a["seq"], "sha256": a["sha256"]})
    assert ss.check_bundle_v4(item["session"], item["signature"], t.entries)[
        "state"
    ] == ("complete")
    assert checked("invalid_cotenancy_head_before_the_open")["failure"] == "schema"


def test_a_process_killed_at_the_close_precedes_the_cotenancy():
    item, t = _shared("shared_console_medium_sev-snp")
    t.open()
    t.health()
    t.begin()
    v4.v3.start(t)
    _, rid, caller = t.close_accept()
    v4.v3.exit_(t, status="killed")
    t.summary()
    t.health()
    t.cotenancy(item["ledger_open"])
    t.close_outcome(rid, caller, "deleted")
    result = ss.check_bundle_v4(item["session"], item["signature"], t.entries)
    assert (result["state"], result["processes"]) == (
        "complete",
        {"started": 1, "exited": 1},
    )


def test_a_tampered_cotenancy_head_breaks_the_signature():
    session, signature, records = vector_chain("valid_shared_running")
    records[-2]["record"]["data"]["ledger_head"]["seq"] += 1
    result = ss.check_bundle_v4(session, signature, records)
    assert (result["state"], result["failure"]) == ("invalid", "signature")


def test_a_v4_chain_is_not_a_v3_chain_and_back():
    session, signature, records = vector_chain("valid_shared_running")
    result = ss.check_bundle_v3(session, signature, records)
    assert (result["state"], result["failure"]) == ("invalid", "schema")
    v3_vectors = json.loads((FIXTURES / "sandbox_session_v3.json").read_text("ascii"))
    item = v3_vectors["sessions"][0]
    result = ss.check_bundle_v4(item["session"], item["signature"], [])
    assert (result["state"], result["failure"], result["boundary"]) == (
        "invalid",
        "schema",
        None,
    )


# --- v4 runner chains -------------------------------------------------------------------------------


def runner_chain(tee: str = "tdx", *, open_boundary=None, cotenancy=False) -> tuple:
    built = v4.runner_session_v4(tee)
    t = v4.TranscriptV4(built["session"], built["transcript_key"])
    if open_boundary is None:
        t.open()
    else:
        data = v4.v1.open_data_v3(tee)
        data["boundary"] = open_boundary
        t.add("open", "outcome", data)
    t.health()
    if cotenancy:
        t.cotenancy(None)
    return built, t.entries


def test_a_v4_runner_chain_is_walked_by_the_runner_walk():
    built, entries = runner_chain()
    session = built["session"]
    assert ss.runner_session(session)
    result = ss.check_bundle_v2(session, built["signature"], entries)
    assert (result["state"], result["records"]) == ("incomplete", 2)
    assert "clock" in result
    assert ss.check_any_bundle(session, built["signature"], entries) == result
    walk = ss.RunnerChainWalk(session, built["signature"])
    walk.extend(entries[:1])
    state = json.loads(json.dumps(walk.state()))
    assert state["schema"] == ss.SESSION_SCHEMA_V4
    resumed = ss.RunnerChainWalk(session, built["signature"], state=state)
    assert resumed.extend(entries[1:]) == result
    with pytest.raises(ss.SessionError):
        ss.RunnerChainWalk(session, built["signature"], state={**state, "schema": None})
    result = ss.check_bundle_v4(session, built["signature"], entries)
    assert (result["state"], result["failure"]) == ("invalid", "schema")


@pytest.mark.parametrize(
    "kwargs",
    [
        {
            "open_boundary": {
                "ledger_head": {"seq": 1, "sha256": "a" * 64},
                "mode": "shared_vm",
            }
        },
        {"open_boundary": {}},
        {"cotenancy": True},
    ],
)
def test_a_v4_runner_chain_is_isolated_and_has_no_cotenancy(kwargs):
    built, entries = runner_chain(**kwargs)
    result = ss.check_bundle_v2(built["session"], built["signature"], entries)
    assert (result["state"], result["failure"]) == ("invalid", "schema")


def test_runner_record_content_accepts_record_v4():
    record = {
        "schema": ss.RECORD_SCHEMA_V4,
        "observer": "runner",
        "op": "nonsense",
        "stage": "event",
        "seq": 3,
    }
    with pytest.raises(ss.SessionError, match="not a runner kind"):
        ss.validate_runner_record(record)
    # Record v5 is a variant run's runner chain; v6 is unknown.
    with pytest.raises(ss.SessionError, match="schema"):
        ss.validate_runner_record({**record, "schema": "chutes.sandbox-record.v6"})

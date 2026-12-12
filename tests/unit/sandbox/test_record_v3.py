"""Record v3 and the v3 walks.

``validate_record_v3`` keeps v1's envelope and per-op rules (v2's per-observer table in a runner
chain), with v3's ``open`` data (the isolation self-check) and ``process_exit``.
``check_bundle_v3`` adds the ``clock`` rule and the process rules (``process_unsettled``) to v1's
grammar; ``RunnerChainWalk`` walks a v3 runner chain with the clock rule and a ``schema`` in its
stored state; ``check_any_bundle`` dispatches v1, v2 and v3. Removing, reordering, inserting or
truncating records never yields ``complete``. Function-based tests only.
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

import generate_sandbox_fixtures as generator  # noqa: E402
import sandbox_runner_corpus as runner_corpus  # noqa: E402
import sandbox_v3_vectors as vectors  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

V3 = json.loads((FIXTURES / "sandbox_session_v3.json").read_text("ascii"))
SESSIONS = {item["name"]: item for item in V3["sessions"]}
TRANSCRIPTS = {item["name"]: item for item in V3["transcripts"]}
CORPUS_V3 = FIXTURES / "sandbox_runner_v3"
V1_RESULT_KEYS = {
    "state",
    "failure",
    "detail",
    "seq",
    "records",
    "head",
    "candidate_started",
    "close_reason",
    "unknown_outcomes",
}


def vector_chain(name: str) -> tuple:
    vector = TRANSCRIPTS[name]
    chosen = SESSIONS[vector["session"]]
    return chosen["session"], chosen["signature"], copy.deepcopy(vector["records"])


def check(name: str, records=None) -> dict:
    session, signature, entries = vector_chain(name)
    return ss.check_bundle_v3(
        session, signature, entries if records is None else records
    )


def fresh(name: str = "console_tdx"):
    """A new transcript writer on a v3 vector session (its keys re-derived from the label)."""
    built = vectors.sandbox_session(*name.split("_"))
    assert built["session"] == SESSIONS[name]["session"]
    return (
        generator.Transcript(built["session"], built["transcript_key"]),
        built["signature"],
    )


def record_of(name: str, op: str, stage: str = "outcome") -> dict:
    return copy.deepcopy(
        next(
            entry["record"]
            for entry in TRANSCRIPTS[name]["records"]
            if entry["record"]["op"] == op and entry["record"]["stage"] == stage
        )
    )


def valid(record: dict, name: str = "console_tdx", mode: str = "full") -> bool:
    try:
        ss.validate_record_v3(record, session=SESSIONS[name]["session"], mode=mode)
    except ss.SessionError:
        return False
    return True


# --- the transcript vectors ----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(TRANSCRIPTS))
def test_a_v3_transcript_gives_its_verdict(name):
    vector = TRANSCRIPTS[name]
    session, signature, entries = vector_chain(name)
    result = ss.check_bundle_v3(session, signature, entries)
    for key, value in vector["expected"].items():
        assert result[key] == value, key
    assert ss.check_any_bundle(session, signature, entries) == result
    assert set(result) == V1_RESULT_KEYS | {"clock", "processes"}
    assert result["state"] != "complete" or result["head"]["seq"] == len(entries) - 1


def test_the_transcript_vectors_cover_the_section_10_8_cases():
    expected = {
        "invalid_clock_mono_end_decreases": "clock",
        "invalid_process_unsettled_at_the_close": "process_unsettled",
        "invalid_process_exit_for_an_unknown_process": "schema",
        "invalid_stop_outcome_before_the_process_exit": "schema",
        "invalid_process_exit_truncated_inconsistent": "schema",
    }
    for name, failure in expected.items():
        assert TRANSCRIPTS[name]["expected"]["failure"] == failure, name
    assert (
        TRANSCRIPTS["valid_process_start_outcome_unknown_has_no_exit"]["expected"][
            "state"
        ]
        == "complete"
    )


def test_the_result_reports_the_clock_and_the_processes():
    session, signature, entries = vector_chain("valid_processes_killed_at_the_close")
    result = ss.check_bundle_v3(session, signature, entries)
    records = [entry["record"] for entry in entries]
    assert result["clock"] == {
        "first_mono_ns": records[0]["mono_end_ns"],
        "last_mono_ns": records[-1]["mono_end_ns"],
        "first_wall": records[0]["wall_time"],
        "last_wall": records[-1]["wall_time"],
    }
    assert result["processes"] == {"started": 2, "exited": 2}
    assert result["state"] == "complete" and result["close_reason"] == "deleted"
    empty = ss.check_bundle_v3(session, signature, [])
    assert empty["state"] == "incomplete"
    assert empty["clock"] == dict.fromkeys(
        ("first_mono_ns", "last_mono_ns", "first_wall", "last_wall")
    )
    assert empty["processes"] == {"started": 0, "exited": 0}


# --- the clock rule -------------------------------------------------------------------------------


def test_a_decreasing_mono_end_fails_clock_at_its_record():
    result = check("invalid_clock_mono_end_decreases")
    assert (result["state"], result["failure"]) == ("invalid", "clock")
    assert (
        result["seq"]
        == len(TRANSCRIPTS["invalid_clock_mono_end_decreases"]["records"]) - 1
    )


def test_record_zero_before_the_anchor_fails_clock_at_seq_zero():
    result = check("invalid_clock_first_record_before_the_anchor")
    assert (result["failure"], result["seq"]) == ("clock", 0)


def test_equal_ends_and_a_stepped_wall_clock_are_in_order():
    assert check("valid_equal_mono_end_is_in_order")["state"] == "complete"
    assert (
        check("valid_wall_time_stepped_back_is_reported_not_ordered")["state"]
        == "complete"
    )


def test_a_record_ending_before_it_starts_is_a_schema_failure():
    t, signature = fresh()
    t.open()
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        mono_start_ns=5_000_000_000,
        mono_end_ns=4_999_999_999,
    )
    result = ss.check_bundle_v3(t.session, signature, t.entries)
    assert (result["failure"], result["seq"]) == ("schema", 1)


def test_the_clock_compares_mono_end_not_mono_start():
    """A long operation's outcome starts before an earlier record ended (its start is the
    accept's time) and still ends after it: in order."""
    t, signature = fresh()
    vectors.boot(t)
    t.exec_accept()
    accept_end = t.entries[-1]["record"]["mono_end_ns"]
    t.health()
    data = {
        "status": "completed",
        "exit_code": 0,
        "signal": None,
        "timed_out": False,
        "output_limit_exceeded": False,
        "stdout": vectors.stream(b"hi\n"),
        "stderr": vectors.stream(b""),
        "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
        "duration_ms": 12,
    }
    t.add(
        "exec",
        "outcome",
        data,
        request_id="exec:e1",
        caller_kind="password",
        mono_start_ns=accept_end - 100,
    )
    vectors.close(t)
    assert ss.check_bundle_v3(t.session, signature, t.entries)["state"] == "complete"


# --- the process rules ----------------------------------------------------------------------------


def test_process_unsettled_names_the_close_outcome():
    result = check("invalid_process_unsettled_at_the_close")
    entries = TRANSCRIPTS["invalid_process_unsettled_at_the_close"]["records"]
    assert result["failure"] == "process_unsettled"
    assert result["seq"] == len(entries) - 1
    assert entries[-1]["record"]["op"] == "close"
    assert "p-1" in result["detail"]


def test_a_process_exit_names_a_started_process_once():
    assert check("invalid_process_exit_for_an_unknown_process")["failure"] == "schema"
    assert check("invalid_second_process_exit")["failure"] == "schema"
    assert check("invalid_process_exit_for_a_failed_start")["failure"] == "schema"
    assert check("invalid_process_exit_before_begin")["failure"] == "schema"
    assert check("invalid_process_id_started_twice")["failure"] == "schema"


def test_a_completed_stop_follows_the_process_exit():
    assert check("invalid_stop_outcome_before_the_process_exit")["failure"] == "schema"
    assert check("valid_process_stopped")["state"] == "complete"
    # A process that ended by itself: its ``exited`` record first, the stop says killed false.
    assert check("valid_process_exited_before_its_stop")["state"] == "complete"
    # A stop of an exec (or of an unknown id) names no started process: no rule applies.
    assert check("valid_stop_of_an_exec_has_no_process_exit")["state"] == "complete"


def test_a_start_that_settled_failed_or_unknown_needs_no_exit():
    for name in (
        "valid_process_start_outcome_unknown_has_no_exit",
        "valid_process_start_failed_has_no_exit",
    ):
        result = check(name)
        assert result["state"] == "complete", name
        assert result["processes"] == {"started": 0, "exited": 0}, name
    assert (
        check("valid_process_start_outcome_unknown_has_no_exit")["unknown_outcomes"]
        == 1
    )


def test_process_exits_come_until_the_final_summary():
    assert check("valid_processes_killed_at_the_close")["state"] == "complete"
    assert check("valid_sigterm_close_with_a_cut_drain")["state"] == "complete"
    assert (
        check("invalid_process_exit_after_the_final_summary")["failure"]
        == "close_grammar"
    )
    assert (
        check("invalid_process_exit_after_the_close_outcome")["failure"]
        == "record_after_close"
    )


def test_a_live_process_without_a_close_is_incomplete():
    result = check("incomplete_live_process_without_close")
    assert result["state"] == "incomplete"
    assert result["processes"] == {"started": 1, "exited": 0}


def test_a_process_exit_carries_the_envelope_state():
    t, signature = fresh()
    vectors.boot(t)
    vectors.start(t)
    t.started = False  # the writer stamps a reset candidate_started
    vectors.exit_(t)
    result = ss.check_bundle_v3(t.session, signature, t.entries)
    assert result["failure"] == "transition_consistent"


# --- validate_record_v3 ----------------------------------------------------------------------------


def test_v3_records_validate_in_both_modes_in_a_sandbox_chain():
    for vector in TRANSCRIPTS.values():
        if vector["expected"]["state"] == "invalid":
            continue
        session = SESSIONS[vector["session"]]["session"]
        for entry in vector["records"]:
            for mode in ("intake", "full"):
                ss.validate_record_v3(entry["record"], session=session, mode=mode)


def test_validate_record_v3_refuses_a_bad_mode_and_another_session():
    record = record_of("valid_minimal_running", "open")
    with pytest.raises(ss.SessionError):
        ss.validate_record_v3(
            record, session=SESSIONS["console_tdx"]["session"], mode="partial"
        )
    assert not valid(record, "console_sev-snp")  # another sandbox
    with pytest.raises(ss.SessionError):
        ss.validate_record_v3(record, session=None, mode="full")


def test_record_versions_do_not_cross():
    record = record_of("valid_minimal_running", "exec", "accept")
    with pytest.raises(ss.SessionError):
        ss.validate_record(record)
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(
            record, session=SESSIONS["console_tdx"]["session"], mode="full"
        )
    record["schema"] = ss.RECORD_SCHEMA
    assert not valid(record)
    record["schema"] = ss.RECORD_SCHEMA_V2
    assert not valid(record)
    record["schema"] = ss.RECORD_SCHEMA_V3
    assert valid(record)


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_open_carries_the_isolation_self_check(tee):
    record = record_of(f"valid_minimal_running{'' if tee == 'tdx' else '_snp'}", "open")
    assert record["data"] == {
        "isolation": generator.ISOLATION_V3[tee],
        "state": "bootstrap",
    }
    session = f"console_{tee}"
    assert valid(record, session)
    for name in ("boot_key", "configfs", "tdx_measurements"):
        for state in ss.ISOLATION_STATES:
            changed = copy.deepcopy(record)
            changed["data"]["isolation"][name] = state
            assert valid(changed, session), (name, state)
        for state in ("visible", None, "", 0):
            changed = copy.deepcopy(record)
            changed["data"]["isolation"][name] = state
            assert not valid(changed, session), (name, state)
    for path in ss.ISOLATION_DEVICE_PATHS:
        for state in ss.ISOLATION_STATES:
            changed = copy.deepcopy(record)
            changed["data"]["isolation"]["devices"][path] = state
            assert valid(changed, session), (path, state)
        changed = copy.deepcopy(record)
        changed["data"]["isolation"]["devices"][path] = "visible"
        assert not valid(changed, session), path
        changed = copy.deepcopy(record)
        del changed["data"]["isolation"]["devices"][path]
        assert not valid(changed, session), path
    for edit in (
        lambda data: data["isolation"]["devices"].update({"/dev/kvm": "absent"}),
        lambda data: data["isolation"].update({"extra": "hidden"}),
        lambda data: data.update({"extra": 1}),
        lambda data: data.pop("isolation"),
        lambda data: data.update({"state": "running"}),
    ):
        changed = copy.deepcopy(record)
        edit(changed["data"])
        assert not valid(changed, session)
    assert ss.ISOLATION_DEVICE_PATHS == (
        "/dev/sev-guest",
        "/dev/tdx_guest",
        "/dev/tpm0",
        "/dev/tpmrm0",
    )


@pytest.mark.parametrize(
    "edit",
    [
        lambda r: r["data"].pop("drained"),
        lambda r: r["data"].update(extra=1),
        lambda r: r["data"].update(status="crashed"),
        lambda r: r["data"].update(drained="yes"),
        lambda r: r["data"].update(exit_code=-1),
        lambda r: r["data"].update(signal=True),
        lambda r: r["data"].update(duration_ms=1.5),
        lambda r: r["data"].update(process_id="p" * 65),
        lambda r: r["data"]["stdout"].update(truncated=True),
        lambda r: r["data"]["stderr"].update(bytes=5),
        lambda r: r.update(request_id=vectors._rid("x")),
        lambda r: r.update(caller_kind="password"),
        lambda r: r.update(observer="egress"),
        lambda r: r.update(stage="accept"),
    ],
)
def test_process_exit_is_a_closed_sandboxd_outcome(edit):
    record = record_of("valid_process_exits_by_itself", "process_exit")
    assert valid(record)
    edit(record)
    assert not valid(record)


def test_process_exit_streams_follow_v1s_truncation_rule():
    record = record_of("valid_process_output_past_the_stored_cap", "process_exit")
    stdout = record["data"]["stdout"]
    assert stdout["truncated"] is True and stdout["total_bytes"] > stdout["bytes"]
    assert valid(record)
    for change in (
        {"truncated": False},
        {"total_bytes": stdout["bytes"]},
        {"bytes": stdout["total_bytes"] + 1},
    ):
        changed = copy.deepcopy(record)
        changed["data"]["stdout"].update(change)
        assert not valid(changed), change


def test_killed_and_exited_both_validate_with_either_drained_value():
    record = record_of("valid_process_exits_by_itself", "process_exit")
    for status in ss.PROCESS_EXIT_STATUSES:
        for drained in (True, False):
            changed = copy.deepcopy(record)
            changed["data"].update(status=status, drained=drained)
            assert valid(changed), (status, drained)
    assert ss.PROCESS_EXIT_STATUSES == ("exited", "killed")
    assert set(ss.PROCESS_EXIT_KEYS) == set(record["data"])


def test_a_runner_chain_has_no_process_exit():
    record = record_of("valid_process_exits_by_itself", "process_exit")
    runner = SESSIONS["runner_tdx"]["session"]
    record["sandbox_id"] = runner["sandbox_id"]
    for mode in ("intake", "full"):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v3(record, session=runner, mode=mode)


# --- gap detection -----------------------------------------------------------------


GAP_CHAIN = "valid_processes_killed_at_the_close"


def test_the_full_chain_is_complete_and_every_proper_prefix_is_incomplete():
    session, signature, entries = vector_chain(GAP_CHAIN)
    assert ss.check_bundle_v3(session, signature, entries)["state"] == "complete"
    for end in range(len(entries)):
        assert ss.check_bundle_v3(session, signature, entries[:end])["state"] == (
            "incomplete"
        ), end


def test_removing_any_record_breaks_the_chain():
    session, signature, entries = vector_chain(GAP_CHAIN)
    for index in range(len(entries) - 1):
        result = ss.check_bundle_v3(
            session, signature, entries[:index] + entries[index + 1 :]
        )
        assert (result["state"], result["failure"]) == ("invalid", "chain_break"), index


def test_reordering_or_inserting_a_record_is_a_chain_break_or_a_fork():
    session, signature, entries = vector_chain(GAP_CHAIN)
    for index in range(len(entries) - 1):
        swapped = list(entries)
        swapped[index], swapped[index + 1] = swapped[index + 1], swapped[index]
        result = ss.check_bundle_v3(session, signature, swapped)
        assert result["failure"] == "chain_break", index
        doubled = entries[: index + 1] + [entries[index]] + entries[index + 1 :]
        result = ss.check_bundle_v3(session, signature, doubled)
        assert result["failure"] == "fork", index


def test_a_forged_record_needs_t():
    session, signature, entries = vector_chain(GAP_CHAIN)
    for index, entry in enumerate(entries):
        if entry["record"]["op"] != "process_exit":
            continue
        forged = copy.deepcopy(entries)
        forged[index]["record"]["data"]["exit_code"] = 0
        forged[index]["record"]["data"]["status"] = "exited"
        result = ss.check_bundle_v3(session, signature, forged)
        assert (result["failure"], result["seq"]) == ("signature", index)


def test_check_bundle_v3_refuses_a_runner_session_and_a_v1_session():
    runner = SESSIONS["runner_tdx"]
    result = ss.check_bundle_v3(runner["session"], runner["signature"], [])
    assert (result["state"], result["failure"]) == ("invalid", "schema")
    v1 = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
    item = v1["sessions"][0]
    result = ss.check_bundle_v3(item["session"], item["signature"], [])
    assert (result["state"], result["failure"]) == ("invalid", "schema")
    session, _, entries = vector_chain("valid_minimal_running")
    result = ss.check_bundle_v3(session, "!!", entries)
    assert (result["failure"], result["seq"]) == ("signature", None)


# --- the v3 runner chain (RunnerChainWalk) ----------------------------------------------------------


def corpus_runner(gid: str) -> dict:
    view = json.loads((CORPUS_V3 / "golden" / f"{gid}.json").read_text("ascii"))["view"]
    return view["runner"]


def runner_chain(label: str = "test/v3-runner", tee: str = "tdx", version: int = 3):
    session, signature, _, key, _ = runner_corpus.make_runner_session(
        sandbox_id=runner_corpus.uuid_from(label), label=label, version=version, tee=tee
    )
    chain = runner_corpus.RunnerChain(session, key)
    chain.open()
    chain.health()
    chain.begin()
    return session, signature, chain


@pytest.mark.parametrize("gid", ["GR-01", "GT-02", "GR-08", "GT-13a"])
def test_a_v3_runner_chain_walks_and_resumes(gid):
    runner = corpus_runner(gid)
    session, signature, entries = (
        runner["session"],
        runner["session_signature"],
        runner["records"],
    )
    assert session["schema"] == ss.SESSION_SCHEMA_V3 and ss.runner_session(session)
    assert entries[0]["record"]["schema"] == ss.RECORD_SCHEMA_V3
    full = ss.check_bundle_v2(session, signature, entries)
    assert full["state"] == "complete" and full["failure"] is None
    assert full["clock"]["first_mono_ns"] == entries[0]["record"]["mono_end_ns"]
    assert full["clock"]["last_mono_ns"] == entries[-1]["record"]["mono_end_ns"]
    assert ss.check_any_bundle(session, signature, entries) == full
    for split in sorted({0, 1, len(entries) // 2, len(entries)}):
        walk = ss.RunnerChainWalk(session, signature)
        walk.extend(entries[:split])
        state = json.loads(ss.canonical(walk.state()))
        assert state["schema"] == ss.SESSION_SCHEMA_V3
        assert "clock" in state["walk"]
        resumed = ss.RunnerChainWalk(session, signature, state=state)
        assert resumed.extend(entries[split:]) == full, split
        stripped = {key: value for key, value in state.items() if key != "schema"}
        with pytest.raises(ss.SessionError):
            ss.RunnerChainWalk(session, signature, state=stripped)


def test_a_v2_runner_walk_keeps_its_state_and_result_format():
    session, signature, chain = runner_chain("test/v2-runner", version=2)
    assert session["schema"] == ss.SESSION_SCHEMA_V2
    runner = {"session": session, "session_signature": signature}
    walk = ss.RunnerChainWalk(session, signature)
    result = walk.extend(chain.entries)
    assert "clock" not in result
    state = walk.state()
    assert set(state) == {"session_sha256", "prev", "result", "walk"}
    assert "clock" not in state["walk"]
    with pytest.raises(ss.SessionError):
        ss.RunnerChainWalk(
            runner["session"],
            runner["session_signature"],
            state={**state, "schema": ss.SESSION_SCHEMA_V3},
        )


def test_a_v3_runner_chain_fails_clock():
    session, signature, chain = runner_chain()
    last = chain.entries[-1]["record"]["mono_end_ns"]
    chain.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        observer="egress",
        mono_start_ns=last - 10,
        mono_end_ns=last - 1,
    )
    result = ss.check_bundle_v2(session, signature, chain.entries)
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "clock",
        4,
    )


def test_a_v3_runner_chain_needs_v3_open_data_and_v3_records():
    session, signature, chain = runner_chain()
    assert (
        ss.check_bundle_v2(session, signature, chain.entries)["state"] == "incomplete"
    )
    entries = copy.deepcopy(chain.entries)
    entries[0]["record"]["data"] = {"state": "bootstrap"}
    entries[0]["signature"] = ss.sign_record(entries[0]["record"], chain.key)
    result = ss.check_bundle_v2(session, signature, entries[:1])
    assert (result["failure"], result["seq"]) == ("schema", 0)
    entries = copy.deepcopy(chain.entries)
    entries[0]["record"]["schema"] = ss.RECORD_SCHEMA_V2
    entries[0]["signature"] = ss.sign_record(entries[0]["record"], chain.key)
    result = ss.check_bundle_v2(session, signature, entries[:1])
    assert (result["failure"], result["seq"]) == ("schema", 0)


def test_runner_record_content_accepts_record_v3():
    runner = corpus_runner("GR-01")
    records = [entry["record"] for entry in runner["records"]]
    content = [record for record in records if record["observer"] == "runner"]
    assert content
    for record in content:
        ss.validate_runner_record(record)
        ss.validate_record_v3(record, session=runner["session"], mode="intake")
        ss.validate_record_v3(record, session=runner["session"], mode="full")
    for schema in (ss.RECORD_SCHEMA, "chutes.sandbox-record.v5"):
        with pytest.raises(ss.SessionError):
            ss.validate_runner_record({**content[0], "schema": schema})


def test_a_v3_runner_session_of_another_role_is_refused_by_the_walk():
    console = SESSIONS["console_tdx"]
    result = ss.check_bundle_v2(console["session"], console["signature"], [])
    assert (result["state"], result["failure"]) == ("invalid", "schema")


def test_check_any_bundle_dispatches_every_version():
    v1 = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
    item = v1["sessions"][0]
    assert ss.check_any_bundle(item["session"], item["signature"], []) == (
        ss.check_bundle(item["session"], item["signature"], [])
    )
    runner = corpus_runner("GR-01")
    result = ss.check_any_bundle(
        runner["session"], runner["session_signature"], runner["records"]
    )
    assert {"runner_exit", "content_failures", "clock"} <= set(result)
    session, signature, entries = vector_chain("valid_minimal_running")
    assert ss.check_any_bundle(session, signature, entries) == ss.check_bundle_v3(
        session, signature, entries
    )
    result = ss.check_any_bundle({"schema": "chutes.sandbox-session.v6"}, "", [])
    assert (result["state"], result["failure"]) == ("invalid", "schema")


# --- failure names: the grammar before the clock ----------------------------------------------------

HEALTH = {"restarts": 0, "dot_failures": 0, "fenced": False}


@pytest.mark.parametrize("kind", ["egress_health", "process_exit"])
def test_a_record_after_the_close_outcome_is_record_after_close_not_clock(kind):
    """A record after the close outcome that also ends before it is named by the grammar."""
    t, signature = fresh()
    vectors.boot(t)
    vectors.close(t)
    assert ss.check_bundle_v3(t.session, signature, t.entries)["state"] == "complete"
    end = t.entries[-1]["record"]["mono_end_ns"]
    times = {"mono_start_ns": end - 10, "mono_end_ns": end - 1}
    if kind == "process_exit":
        vectors.exit_(t, **times)
    else:
        t.add(kind, "outcome", HEALTH, **times)
    result = ss.check_bundle_v3(t.session, signature, t.entries)
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "record_after_close",
        len(t.entries) - 1,
    )


def test_a_seq_0_that_is_not_open_is_schema_not_clock():
    t, signature = fresh()
    anchor = t.session["monotonic_anchor_ns"]
    t.add("egress_health", "outcome", HEALTH, mono_start_ns=0, mono_end_ns=anchor - 1)
    result = ss.check_bundle_v3(t.session, signature, t.entries)
    assert (result["failure"], result["seq"]) == ("schema", 0)
    assert "seq 0 is the open record" in result["detail"]


def corpus_runner_key(runner: dict):
    """The label-derived transcript key of a v3 corpus run's runner TD."""
    session = runner["session"]
    gid = session["run_id"].removeprefix("run-").upper()
    _, _, _, key, _ = runner_corpus.make_runner_session(
        sandbox_id=session["sandbox_id"],
        label=f"{gid}/runner",
        version=3,
        tee=session["tee_type"],
    )
    first = runner["records"][0]
    assert ss.sign_record(first["record"], key) == first["signature"]
    return key


def test_a_v3_runner_record_after_the_close_is_record_after_close_not_clock():
    runner = corpus_runner("GR-01")
    session, signature = runner["session"], runner["session_signature"]
    entries = copy.deepcopy(runner["records"])
    key = corpus_runner_key(runner)
    last = entries[-1]
    record = copy.deepcopy(
        next(e["record"] for e in entries if e["record"]["op"] == "egress_health")
    )
    record.update(
        seq=len(entries),
        prev_sha256=ss.record_link(last["record"], last["signature"]),
        mono_start_ns=last["record"]["mono_end_ns"] - 10,
        mono_end_ns=last["record"]["mono_end_ns"] - 1,
    )
    entries.append({"record": record, "signature": ss.sign_record(record, key)})
    result = ss.check_bundle_v2(session, signature, entries)
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "record_after_close",
        len(entries) - 1,
    )


def test_a_v3_runner_seq_0_that_is_not_open_is_schema_not_clock():
    label = "test/v3-runner-seq0"
    session, signature, _, key, _ = runner_corpus.make_runner_session(
        sandbox_id=runner_corpus.uuid_from(label), label=label, version=3
    )
    chain = runner_corpus.RunnerChain(session, key)
    anchor = session["monotonic_anchor_ns"]
    chain.add(
        "egress_health",
        "outcome",
        HEALTH,
        observer="egress",
        mono_start_ns=0,
        mono_end_ns=anchor - 1,
    )
    result = ss.check_bundle_v2(session, signature, chain.entries)
    assert (result["failure"], result["seq"]) == ("schema", 0)
    assert "seq 0 is the open record" in result["detail"]


# --- the kinds of a sandbox chain ----------------------------------------------------------------


def test_a_sandbox_chain_holds_the_operations_and_event_kinds_v3(monkeypatch):
    """``EVENT_KINDS_V3`` is the validator's event list for a sandbox chain, not a copy of it."""
    assert ss.EVENT_KINDS_V3 == ("open",) + ss.EGRESS_KINDS + ("process_exit",)
    seen = {
        entry["record"]["op"]
        for vector in TRANSCRIPTS.values()
        if vector["expected"]["state"] != "invalid"
        for entry in vector["records"]
    }
    assert {"open", "egress_health", "egress_summary", "process_exit"} <= seen
    assert seen <= set(ss.OPERATIONS) | set(ss.EVENT_KINDS_V3)
    name = "valid_processes_killed_at_the_close"
    owner = TRANSCRIPTS[name]["session"]
    for kind in ("process_exit", "egress_health"):
        record = record_of(name, kind)
        assert valid(record, owner)
        narrowed = tuple(item for item in ss.EVENT_KINDS_V3 if item != kind)
        with monkeypatch.context() as patch:
            patch.setattr(ss, "EVENT_KINDS_V3", narrowed)
            assert not valid(record, owner)
        assert valid(record, owner)
    unknown = dict(record_of(name, "egress_health"), op="egress_unknown")
    with pytest.raises(ss.SessionError, match="not a record v3 kind"):
        ss.validate_record_v3(unknown, session=SESSIONS[owner]["session"], mode="full")


# --- values of the wrong JSON type (an offline verifier reads untrusted exports) -----------------


@pytest.mark.parametrize("names", [[[]], [{}], ["b", 1]])
def test_an_env_names_item_of_the_wrong_type_is_schema(names):
    """v1's accept rule, which record v3 reuses unchanged, sorts ``env_names``: an unhashable
    or mixed-type item is a SessionError and the chain's ``schema`` failure, never a
    TypeError."""
    t, signature = fresh()
    vectors.boot(t)
    vectors.start(t)
    accept = copy.deepcopy(t.entries[-2]["record"])
    assert (accept["op"], accept["stage"]) == ("process_start", "accept")
    accept["data"]["env_names"] = names
    with pytest.raises(ss.SessionError, match="wrong JSON type"):
        ss.validate_record_v3(accept, session=t.session, mode="full")
    t, signature = fresh()
    vectors.boot(t)
    t.add(
        "process_start",
        "accept",
        accept["data"],
        request_id=accept["request_id"],
        caller_kind=accept["caller_kind"],
    )
    result = ss.check_bundle_v3(t.session, signature, t.entries)
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "schema",
        len(t.entries) - 1,
    )
    assert ss.check_any_bundle(t.session, signature, t.entries) == result


def test_a_runner_param_of_the_wrong_type_is_a_content_failure_not_a_crash():
    """A v3 runner record whose ``sandbox_call`` params carry an unhashable ``env_names`` item:
    ``validate_record_v3`` (full) refuses it and the walk lists a content failure for it.
    """
    runner = corpus_runner("GR-01")
    session, signature = runner["session"], runner["session_signature"]
    entries = copy.deepcopy(runner["records"])
    key = corpus_runner_key(runner)
    index = next(
        i
        for i, entry in enumerate(entries)
        if entry["record"]["observer"] == "runner"
        and entry["record"]["stage"] == "accept"
        and "env_names" in (entry["record"]["data"].get("params") or {})
    )
    record = entries[index]["record"]
    record["data"]["params"]["env_names"] = [[]]
    with pytest.raises(ss.SessionError):
        ss.validate_record_v3(record, session=session, mode="full")
    ss.validate_record_v3(record, session=session, mode="intake")
    entries[index]["signature"] = ss.sign_record(record, key)
    result = ss.check_bundle_v2(session, signature, entries[: index + 1])
    assert result["state"] == "incomplete" and result["failure"] is None
    assert [item["seq"] for item in result["content_failures"]] == [index]
    assert "wrong JSON type" in result["content_failures"][0]["detail"]

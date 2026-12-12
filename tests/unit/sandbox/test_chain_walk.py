"""SL-19 intake, the incremental runner-chain walk and ``check_bundle_v2``.

The intake checks and only these, in the legal order; J1 incremental from the stored verified head,
content failures listed per trial; the S1/S2 settlements. Incremental and full walks agree at every
split. Function-based tests.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_runner_corpus as corpus  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

H = hashlib.sha256(b"walk").hexdigest()
SESSION, SIGNATURE, _, T_KEY, _ = corpus.make_runner_session(label="walk/runner")
OTHER_SID = corpus.uuid_from("walk/agent")


# builders ---------------------------------------------------------------------------------


def run_open(chain, **over):
    data = corpus._run_open_data(
        claim={"sent_ns": chain.now - 50_000_000, "received_ns": chain.now - 10_000_000}
    )
    data.update(over)
    return chain.event("run_open", data)


def trial_open(chain, trial_id="trial-1"):
    return chain.event(
        "trial_open",
        {
            "trial_id": trial_id,
            "task_id": "terminal-bench/regex-log",
            "attempt": 1,
            "set_id": "terminal_bench_2",
            "grading_mode": "shared",
        },
    )


def run_call(chain, call_id, route="trial_upsert", trial_id="trial-1", outcome=True):
    chain.accept(
        "run_call",
        {"call_id": call_id, "route": route, "trial_id": trial_id, "body_sha256": H},
    )
    if outcome:
        chain.outcome(
            "run_call", {"call_id": call_id, "status": "completed", "http_status": 200}
        )


def model_accept(chain, call_id, trial_id="trial-1"):
    return chain.accept(
        "model_call",
        {
            "call_id": call_id,
            "purpose": "chat",
            "method": "POST",
            "logical_call_id": f"l-{call_id}",
            "wire_attempt": 1,
            "trial_id": trial_id,
            "attempt": 1,
            "provider": "chutes",
            "url": "https://llm.chutes.ai/v1/chat/completions",
            "request_sha256": H,
            "request_bytes": 100,
            "reserved": {"requests": 1, "tokens": 1000},
        },
    )


def exec_accept(chain, call_id, *, raw_argv=False):
    argv = ["bash", "-c", "echo hi"]
    return chain.accept(
        "sandbox_call",
        {
            "call_id": call_id,
            "trial_id": "trial-1",
            "sandbox_id": OTHER_SID,
            "op": "exec",
            "request_id": f"exec:{call_id}",
            "params": {
                "exec_id": call_id,
                "argv": argv if raw_argv else ss.argv_view(argv),
                "cwd": None,
                "user": None,
                "env_names": [],
                "env_sha256": ss.env_sha256({}),
                "timeout_seconds": 60,
            },
            "body": None,
        },
    )


def run_finish(chain):
    return chain.event(
        "run_finish",
        {"run_id": SESSION["run_id"], "status": "completed", "manifest_sha256": H},
    )


def started(**kwargs):
    chain = corpus.RunnerChain(SESSION, T_KEY)
    chain.start(**kwargs)
    return chain


def honest_s1():
    chain = started()
    chain.relay()
    run_open(chain)
    chain.event(
        "run_limits",
        {
            "max_input_tokens": 262144,
            "max_output_tokens": 16384,
            "source_call_id": None,
        },
    )
    trial_open(chain)
    run_call(chain, "r-1")
    chain.provider_conn()
    model_accept(chain, "m-1")
    chain.outcome(
        "model_call",
        {
            "call_id": "m-1",
            "status": "completed",
            "http_status": 200,
            "response_received": True,
            "response_sha256": H,
            "response_bytes": 2048,
            "withheld": None,
            "delivered": None,
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            "tls_peer_spki_sha256": H,
            "error_code": None,
        },
    )
    exec_accept(chain, "c-1")
    chain.event(
        "trial_result",
        {
            "trial_id": "trial-1",
            "attempt": 1,
            "result_sha256": H,
            "class": "failed",
            "reward_micros": 0,
            "detail_codes": [],
        },
    )
    run_finish(chain)
    run_call(chain, "r-fin", route="finish", trial_id=None)
    chain.close_s1()
    return chain


def honest_s2():
    chain = started()
    run_open(chain)
    trial_open(chain)
    model_accept(chain, "m-1")

    def late(chain):
        exec_accept(chain, "c-late")

    chain.close_s2(before_exit=late)
    return chain


def bootstrap_failure():
    chain = corpus.RunnerChain(SESSION, T_KEY)
    chain.open()
    chain.health()
    chain.begin(status="failed")
    chain.close_bootstrap()
    return chain


def lifetime_s2():
    chain = started()
    run_open(chain)
    chain.close_s2(reason="lifetime_expired")
    return chain


HONEST = {
    "s1": honest_s1,
    "s2": honest_s2,
    "bootstrap_failure": bootstrap_failure,
    "lifetime_s2": lifetime_s2,
}


def check(chain):
    return ss.check_bundle_v2(SESSION, SIGNATURE, chain.entries)


def assert_invalid(chain, failure, seq=None):
    result = check(chain)
    assert result["state"] == "invalid", result
    assert result["failure"] == failure, result
    if seq is not None:
        assert result["seq"] == seq, result
    return result


def assert_incremental_equals_full(session, signature, entries):
    full = ss.check_bundle_v2(session, signature, entries)
    for split in range(len(entries) + 1):
        walk = ss.RunnerChainWalk(session, signature)
        walk.extend(entries[:split])
        stored = json.loads(json.dumps(walk.state()))
        assert ss.canonical(stored)  # the stored state is canonical JSON
        resumed = ss.RunnerChainWalk(session, signature, state=stored)
        assert resumed.extend(entries[split:]) == full, split
    one_by_one = ss.RunnerChainWalk(session, signature)
    for entry in entries:
        state = json.loads(json.dumps(one_by_one.state()))
        one_by_one = ss.RunnerChainWalk(session, signature, state=state)
        one_by_one.extend([entry])
    assert one_by_one.result == full
    return full


# honest chains ----------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(HONEST))
def test_honest_runner_chains_are_complete(name):
    chain = HONEST[name]()
    result = check(chain)
    assert result["state"] == "complete", result
    assert result["content_failures"] == []
    assert result["records"] == len(chain.entries)
    assert result["head"]["sha256"] == chain.prev


def test_the_s1_chain_settles_open_accepts_after_runner_exit():
    chain = honest_s1()
    result = check(chain)
    assert result["close_reason"] == "runner_exited"
    assert result["runner_exit"]["cause"] == "exited"
    settlements = [e["record"] for e in chain.entries if ss.is_settlement(e["record"])]
    assert [r["data"]["call_id"] for r in settlements] == ["c-1"]
    assert settlements[0]["data"]["cause"] == "runner_exit"
    assert result["unknown_outcomes"] == 1


def test_the_s2_chain_allows_runner_records_until_the_exit():
    chain = honest_s2()
    result = check(chain)
    assert result["close_reason"] == "deleted"
    assert result["runner_exit"]["cause"] == "close"
    settled = [
        (
            e["record"]["op"],
            e["record"]["data"]["call_id"],
            e["record"]["data"]["cause"],
        )
        for e in chain.entries
        if ss.is_settlement(e["record"])
    ]
    assert settled == [
        ("model_call", "m-1", "close"),
        ("sandbox_call", "c-late", "close"),
    ]


def test_a_runner_td_that_never_started_has_no_runner_exit():
    result = check(bootstrap_failure())
    assert result["state"] == "complete"
    assert result["runner_exit"] is None
    assert result["close_reason"] == "start_failed"


@pytest.mark.parametrize("name", sorted(HONEST))
def test_incremental_and_full_walks_agree_at_every_split(name):
    chain = HONEST[name]()
    assert_incremental_equals_full(SESSION, SIGNATURE, chain.entries)


def test_an_unclosed_chain_is_incomplete_and_resumes():
    chain = started()
    run_open(chain)
    trial_open(chain)
    walk = ss.RunnerChainWalk(SESSION, SIGNATURE)
    assert walk.extend(chain.entries)["state"] == "incomplete"
    stored = json.loads(json.dumps(walk.state()))
    exec_accept(chain, "c-1")
    chain.close_s1()
    resumed = ss.RunnerChainWalk(SESSION, SIGNATURE, state=stored)
    assert (
        resumed.extend(chain.entries[stored["result"]["records"] :])["state"]
        == "complete"
    )


def test_a_stored_walk_for_another_session_is_refused():
    other, other_signature, _, _, _ = corpus.make_runner_session(label="walk/other")
    stored = ss.RunnerChainWalk(SESSION, SIGNATURE).state()
    with pytest.raises(ss.SessionError):
        ss.RunnerChainWalk(other, other_signature, state=stored)


# content failures fail J1 per trial, not the chain ------------------------------------------------


def test_content_invalid_runner_records_are_listed_with_their_trial():
    chain = started()
    run_open(chain)
    trial_open(chain)
    bad = exec_accept(chain, "c-raw", raw_argv=True)
    chain.outcome("sandbox_call", {"call_id": "c-raw", "status": "completed"})
    chain.close_s1()
    result = check(chain)
    assert result["state"] == "complete"
    failures = result["content_failures"]
    assert [(item["seq"], item["trial_id"]) for item in failures] == [
        (bad["seq"], "trial-1"),
        (bad["seq"] + 1, "trial-1"),
    ]
    assert_incremental_equals_full(SESSION, SIGNATURE, chain.entries)


def test_a_content_failure_naming_no_trial_is_listed_with_none():
    chain = started()
    run_open(chain, agent="claude-code")
    chain.close_s1()
    result = check(chain)
    assert result["content_failures"][0]["trial_id"] is None


# the legal order in the chain --------------------------------------------------------------------


def test_refused_a_runner_record_before_the_begin_outcome():
    chain = corpus.RunnerChain(SESSION, T_KEY)
    chain.open()
    chain.health()
    run_open(chain)
    assert_invalid(chain, "bootstrap_boundary", 2)


def test_refused_run_open_not_first():
    chain = started()
    trial_open(chain)
    assert_invalid(chain, "runner_order")


def test_refused_a_second_run_open():
    chain = started()
    run_open(chain)
    run_open(chain)
    assert_invalid(chain, "runner_order")


def test_refused_an_outcome_without_its_accept():
    chain = started()
    run_open(chain)
    chain.outcome(
        "run_call", {"call_id": "r-1", "status": "completed", "http_status": 200}
    )
    assert_invalid(chain, "runner_order")


def test_refused_a_reused_call_id():
    chain = started()
    run_open(chain)
    run_call(chain, "r-1")
    run_call(chain, "r-1")
    assert_invalid(chain, "runner_order")


def test_refused_more_than_256_open_accepts():
    chain = started()
    run_open(chain)
    for index in range(256):
        run_call(chain, f"r-{index}", outcome=False)
    assert check(chain)["state"] == "incomplete"
    run_call(chain, "r-256", outcome=False)
    assert_invalid(chain, "runner_order")


def test_refused_a_record_after_run_finish_other_than_the_finish_pair():
    chain = started()
    run_open(chain)
    run_finish(chain)
    trial_open(chain)
    assert_invalid(chain, "runner_order")
    chain = started()
    run_open(chain)
    run_finish(chain)
    run_call(chain, "r-fin", route="finish", trial_id=None)
    run_call(chain, "r-fin2", route="finish", trial_id=None)
    assert_invalid(chain, "runner_order")


def test_refused_a_runner_record_after_runner_exit():
    chain = started()
    run_open(chain)
    chain.runner_exit("exited")
    trial_open(chain)
    assert_invalid(chain, "runner_order")


def test_refused_a_second_runner_exit():
    chain = started()
    run_open(chain)
    chain.runner_exit("exited")
    chain.runner_exit("exited")
    assert_invalid(chain, "runner_order")


def test_refused_runner_exit_exited_after_the_close_accept():
    chain = started()
    run_open(chain)
    chain.add(
        "close",
        "accept",
        {"reason": "deleted"},
        observer="sandboxd",
        request_id=f"close:{SESSION['sandbox_id']}",
        caller_kind="service",
    )
    chain.runner_exit("exited")
    assert_invalid(chain, "close_grammar")


def test_refused_runner_exit_close_without_a_close_accept():
    chain = started()
    run_open(chain)
    chain.runner_exit("close")
    assert_invalid(chain, "close_grammar")


def test_refused_runner_exited_without_the_exit():
    chain = started()
    run_open(chain)
    chain.add(
        "close",
        "accept",
        {"reason": "runner_exited"},
        observer="sandboxd",
        request_id=f"self:{SESSION['sandbox_id']}",
    )
    assert_invalid(chain, "close_grammar")


def test_refused_a_requested_close_after_the_runner_exited():
    chain = started()
    run_open(chain)
    chain.runner_exit("exited")
    chain.add(
        "close",
        "accept",
        {"reason": "deleted"},
        observer="sandboxd",
        request_id=f"close:{SESSION['sandbox_id']}",
        caller_kind="service",
    )
    assert_invalid(chain, "close_grammar")


def test_refused_the_close_outcome_with_an_unsettled_accept():
    chain = started()
    run_open(chain)
    exec_accept(chain, "c-1")
    chain.open_calls.clear()  # the writer "forgets" to settle
    chain.close_s1()
    assert_invalid(chain, "unpaired_accept")


def test_refused_the_close_outcome_without_runner_exit():
    chain = started()
    run_open(chain)
    rid = f"close:{SESSION['sandbox_id']}"
    chain.add(
        "close",
        "accept",
        {"reason": "deleted"},
        observer="sandboxd",
        request_id=rid,
        caller_kind="service",
    )
    chain._fence_and_close(rid, "service", "deleted")
    assert_invalid(chain, "runner_order")


def _settlement(chain, kind, call_id, cause):
    chain.add(
        kind,
        "outcome",
        {
            "call_id": call_id,
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": cause,
        },
        observer="sandboxd",
    )


def test_refused_a_settlement_before_runner_exit():
    chain = started()
    run_open(chain)
    exec_accept(chain, "c-1")
    _settlement(chain, "sandbox_call", "c-1", "close")
    assert_invalid(chain, "runner_order")


def test_refused_settlements_out_of_accept_order():
    chain = started()
    run_open(chain)
    exec_accept(chain, "c-1")
    model_accept(chain, "m-1")
    chain.runner_exit("exited")
    _settlement(chain, "model_call", "m-1", "runner_exit")
    assert_invalid(chain, "runner_order")


def test_refused_a_settlement_with_the_wrong_cause():
    chain = started()
    run_open(chain)
    exec_accept(chain, "c-1")
    chain.runner_exit("exited")
    _settlement(chain, "sandbox_call", "c-1", "close")
    assert_invalid(chain, "close_grammar")


def test_refused_a_settlement_after_the_final_summary():
    chain = started()
    run_open(chain)
    exec_accept(chain, "c-1")
    chain.runner_exit("exited")
    rid = f"self:{SESSION['sandbox_id']}"
    chain.add(
        "close",
        "accept",
        {"reason": "runner_exited"},
        observer="sandboxd",
        request_id=rid,
    )
    chain.add(
        "egress_summary",
        "outcome",
        {
            "phase": "agent",
            "accepted": 0,
            "denied_total": 0,
            "denied": [],
            "udp_drops": 0,
            "icmp_drops": 0,
        },
        observer="egress",
    )
    _settlement(chain, "sandbox_call", "c-1", "runner_exit")
    assert_invalid(chain, "close_grammar")


def test_refused_the_close_outcome_miscounting_settlements():
    chain = started()
    run_open(chain)
    exec_accept(chain, "c-1")
    chain.runner_exit("exited")
    rid = f"self:{SESSION['sandbox_id']}"
    chain.add(
        "close",
        "accept",
        {"reason": "runner_exited"},
        observer="sandboxd",
        request_id=rid,
    )
    chain.settle()
    chain.unknown = 0
    chain._fence_and_close(rid, None, "runner_exited")
    assert_invalid(chain, "close_grammar")


def test_refused_a_relay_to_another_destination():
    chain = started()
    chain.conn += 1
    chain.add(
        "egress_accept",
        "accept",
        {"conn_id": 1, "route": "api", "dest": "198.51.100.11:9443", "phase": "agent"},
        observer="egress",
    )
    assert_invalid(chain, "schema")


def test_refused_a_runner_record_signed_by_another_key():
    chain = started()
    record = run_open(chain)
    other = corpus.v1.ed25519_key("walk/not-t")
    chain.entries[-1]["signature"] = ss.sign_record(record, other)
    assert_invalid(chain, "signature", record["seq"])


def test_refused_a_broken_link_and_a_fork():
    chain = started()
    run_open(chain)
    trial_open(chain)
    entries = chain.entries
    broken = entries[:3] + entries[4:]
    assert ss.check_bundle_v2(SESSION, SIGNATURE, broken)["failure"] == "chain_break"
    forked = entries + [entries[-1]]
    assert ss.check_bundle_v2(SESSION, SIGNATURE, forked)["failure"] == "fork"
    for bad in (broken, forked):
        assert_incremental_equals_full(SESSION, SIGNATURE, bad)


def test_refused_a_v1_session_or_a_bad_session_signature():
    v1_session, v1_signature = corpus.v1.make_session(
        corpus.v1.ec_key("boot-ec"),
        corpus.v1.boot_certificate(corpus.v1.ec_key("boot-ec"), "boot-ec"),
        caller_kind="runner",
    )[:2]
    assert ss.check_bundle_v2(v1_session, v1_signature, [])["failure"] == "schema"
    other_signature = corpus.make_runner_session(label="walk/other")[1]
    assert ss.check_bundle_v2(SESSION, other_signature, [])["failure"] == "signature"


def test_refused_a_record_after_the_close_outcome():
    chain = honest_s1()
    chain.health()
    assert_invalid(chain, "record_after_close")


def test_an_invalid_walk_stays_invalid():
    chain = started()
    trial_open(chain)
    walk = ss.RunnerChainWalk(SESSION, SIGNATURE)
    first = walk.extend(chain.entries)
    assert first["state"] == "invalid"
    stored = json.loads(json.dumps(walk.state()))
    resumed = ss.RunnerChainWalk(SESSION, SIGNATURE, state=stored)
    assert resumed.extend(honest_s1().entries[len(chain.entries) :]) == first


# SL-19 intake --------------------------------------------------------------------------------


INTAKE = [
    json.loads(line)
    for line in (FIXTURES / "sandbox_runner_v1/intake_lines.jsonl")
    .read_text("ascii")
    .splitlines()
]
CASES = sorted({step["case"] for step in INTAKE})


@pytest.mark.parametrize("case", CASES)
def test_the_intake_lines_replay_with_their_expected_answers(case):
    order = ss.RunnerOrder()
    for step in (item for item in INTAKE if item["case"] == case):
        if step.get("event") == "runner_exit":
            assert [list(item) for item in order.runner_exit()] == step["expect"]
            continue
        line = (
            step["line"].encode("utf-8")
            if "line" in step
            else base64.b64decode(step["line_b64"])
        )
        before = json.dumps(order.state(), sort_keys=True)
        try:
            ss.intake_line(order, line, step["step"])
        except ss.IntakeError as exc:
            assert exc.code == step["expect"], (case, step["step"], exc)
            assert json.dumps(order.state(), sort_keys=True) == before
        else:
            assert step["expect"] == "ok", (case, step["step"])


def test_the_intake_fixture_covers_the_brief_s_cases():
    assert {
        "legal_run",
        "line_bound",
        "malformed",
        "after_run_finish_only_the_finish_pair",
        "at_most_256_open_accepts",
        "open_accepts_settled_at_exit",
    } <= set(CASES)
    bound = [step for step in INTAKE if step["case"] == "line_bound"]
    assert [len(step["line"].encode()) for step in bound] == [262144, 262145]
    assert [step["expect"] for step in bound] == ["ok", "invalid_record"]


def test_intake_does_not_validate_content():
    order = ss.RunnerOrder()
    ss.intake_line(
        order, b'{"op":"append","kind":"run_open","stage":"event","data":{}}', 0
    )
    line = json.dumps(
        {
            "op": "append",
            "kind": "sandbox_call",
            "stage": "accept",
            "data": {"call_id": "c-1", "params": {"argv": ["raw", "list"]}},
        }
    ).encode()
    assert ss.intake_line(order, line, 1)["kind"] == "sandbox_call"


def test_the_line_bound_excludes_the_newline_and_counts_bytes():
    pad = "é" * 10
    line = json.dumps(
        {"op": "append", "kind": "run_open", "stage": "event", "data": {"p": pad}},
        ensure_ascii=False,
    ).encode("utf-8")
    assert len(line) > len(line.decode("utf-8"))
    ss.parse_runner_line(line)
    with pytest.raises(ss.IntakeError):
        ss.parse_runner_line(b"x" * (ss.MAX_RUNNER_LINE_BYTES + 1))


def test_the_state_of_a_walk_over_an_invalid_session_is_storable():
    """A walk whose session does not validate (or is missing) is invalid from the start; its
    state is still JSON (no session digest) and extending it changes nothing."""
    for session in (None, {**SESSION, "role": "agent"}):
        walk = ss.RunnerChainWalk(session, SIGNATURE)
        state = json.loads(ss.canonical(walk.state()))
        assert state["session_sha256"] is None and state["walk"] is None
        assert state["result"]["state"] == "invalid"
        assert walk.extend([]) == walk.result

"""``transcript_full``, the close reason ``container_exited`` and the five batch
codes in the shared module.

``transcript_full`` (409, not retryable) is sandboxd's refusal, before any record, of an operation
its transcript has no room for: a ``td_unrecorded`` refusal the runner classifies ``refused``, never
a TD outcome's code and never the code of an unknown answer (J2). ``container_exited`` is
sandboxd's self close after a completed begin when the sandbox container's main process ended by
itself: a v4 sandbox chain (isolated or shared) and a gVisor chain verify it, with its own rules
(a self close, a completed begin, the outcome's reason the accept's), and J4 admits it there;
v1-v3 chains, runner chains and the OpenShell variant refuse it, and v1's tables are unchanged.
J4 takes each TD's self-close reasons from its session, so a variant TD's ``gateway_lost`` (a
self close) no longer fails it. Function-based tests only.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
for _root in (
    REPO / "tests" / "fixtures",
    REPO / "src" / "chutes-sandbox-common",
):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import generate_sandbox_fixtures as v1  # noqa: E402
import sandbox_gvisor_vectors as w3  # noqa: E402
import sandbox_v3_vectors as v3  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"
TEES = ss.TEE_TYPES_V3
CE = "container_exited"


@pytest.fixture(autouse=True)
def nv_attest():
    yield


def _envelope(code, disposition, *, records=None, td_status=None, td_error=None):
    return json.dumps(
        {
            "error_code": code,
            "message": code,
            "retryable": False,
            "request_id": "req-1",
            "details": {
                "operation": {
                    "disposition": disposition,
                    "records": records,
                    "td_status": td_status,
                    "td_error_code": td_error,
                }
            },
        }
    ).encode()


# --- transcript_full -------------------------------------------------------------------------


def test_transcript_full_is_a_409_code_sandboxd_sends_one_to_one():
    assert ss.SL02_CODES["transcript_full"] == 409
    assert ss.SL02_FROM_TD["transcript_full"] == "transcript_full"
    # transcript_unavailable keeps its status and mapping.
    assert ss.SL02_CODES["transcript_unavailable"] == 502
    assert ss.SL02_FROM_TD["transcript_unavailable"] == "transcript_unavailable"
    # A refusal before any record: never a TD outcome's error code (v1's closed set), and the
    # dispositions and the no-resource 5xx are unchanged.
    assert "transcript_full" not in ss.OUTCOME_ERROR_CODES
    assert ss.DISPOSITIONS == (
        "not_forwarded",
        "td_unrecorded",
        "td_failed",
        "td_unknown",
        "unverified",
    )
    assert ss.NO_RESOURCE_5XX == ("capacity_unavailable",)


@pytest.mark.parametrize("op", ss.RUNNER_SL08_OPS)
def test_a_full_transcript_refusal_is_refused(op):
    answer = ss.classify_answer(op, 409, _envelope("transcript_full", "td_unrecorded"))
    assert answer["status"] == "refused", answer
    assert answer["http_status"] == 409
    assert answer["error"] == {
        "code": "transcript_full",
        "disposition": "td_unrecorded",
    }
    assert answer["td"] is None and answer["records"] is None and answer["raw"] is None


def test_transcript_full_in_any_other_form_is_not_a_refusal():
    # At transcript_unavailable's status the envelope is malformed, and the reverse.
    for code, status in (("transcript_full", 502), ("transcript_unavailable", 409)):
        answer = ss.classify_answer("exec", status, _envelope(code, "td_unrecorded"))
        assert answer["status"] == "outcome_unknown"
        assert answer["error"] is None and answer["raw"] is not None
    # A td_unrecorded refusal names no records.
    answer = ss.classify_answer(
        "exec",
        409,
        _envelope(
            "transcript_full",
            "td_unrecorded",
            records={"accept_seq": 7, "outcome_seq": None},
        ),
    )
    assert answer["status"] == "outcome_unknown"
    # A TD outcome never carries it: a td_failed form naming it is malformed.
    answer = ss.classify_answer(
        "exec",
        409,
        _envelope(
            "transcript_full",
            "td_failed",
            records={"accept_seq": 7, "outcome_seq": 8},
            td_status="failed",
            td_error="transcript_full",
        ),
    )
    assert answer["status"] == "outcome_unknown" and answer["error"] is None


def _exec_class(answer: dict, *, forwarded: bool) -> dict:
    """One exec class of trial t1 answered ``answer``; ``forwarded``: the TD holds its accept."""
    sid = "11111111-1111-4111-8111-111111111111"

    def rec(seq, op, stage, data):
        return {
            "seq": seq,
            "op": op,
            "stage": stage,
            "data": data,
            "observer": "runner",
        }

    data = ss.accept_data(
        "exec", {"exec_id": "x1", "argv": ["ls"], "timeout_seconds": 60}
    )
    calls = [
        rec(
            1,
            "sandbox_call",
            "accept",
            {
                "call_id": "c1",
                "trial_id": "t1",
                "sandbox_id": None,
                "op": "create",
                "request_id": "create:" + "a" * 32,
                "params": {"run": {"role": "agent"}},
                "body": None,
            },
        ),
        rec(
            2,
            "sandbox_call",
            "outcome",
            {"call_id": "c1", "status": "completed", "sandbox_id": sid},
        ),
        rec(3, "sandbox_bound", "event", {"trial_id": "t1", "sandbox_id": sid}),
        rec(
            4,
            "sandbox_call",
            "accept",
            {
                "call_id": "c2",
                "trial_id": "t1",
                "sandbox_id": sid,
                "op": "exec",
                "request_id": "exec:x1",
                "params": ss.params_view("exec", data),
                "body": None,
            },
        ),
        rec(5, "sandbox_call", "outcome", {"call_id": "c2", **answer}),
    ]
    td = []
    if forwarded:
        td.append(
            {
                "seq": 7,
                "op": "exec",
                "stage": "accept",
                "request_id": "exec:x1",
                "caller_kind": "runner",
                "data": data,
            }
        )
    return ss.j2_map(calls, {sid: td}, runner_sandbox_id="r" * 8, trial_id="t1")


def test_j2_holds_a_full_transcript_refusal_to_the_chain():
    answer = ss.classify_answer(
        "exec", 409, _envelope("transcript_full", "td_unrecorded")
    )
    assert _exec_class(answer, forwarded=False)["mismatches"] == []
    contradicted = _exec_class(answer, forwarded=True)["mismatches"]
    assert [m["reason"] for m in contradicted] == ["a refused class has 1 TD accepts"]


def test_j2_never_takes_transcript_full_as_an_unknown_answers_code():
    """The unknown answers (td_unknown, unverified) carry ``transcript_unavailable`` only: the
    exception in J2 stays that one code, so a td_unknown answer naming ``transcript_full`` is a
    mismatch."""
    unknown = {"accept_seq": 7, "outcome_seq": None}
    honest = ss.classify_answer(
        "exec", 502, _envelope("transcript_unavailable", "td_unknown", records=unknown)
    )
    assert honest["status"] == "outcome_unknown"
    assert _exec_class(honest, forwarded=True)["mismatches"] == []
    full = ss.classify_answer(
        "exec", 409, _envelope("transcript_full", "td_unknown", records=unknown)
    )
    assert full["status"] == "outcome_unknown"
    assert full["error"] == {"code": "transcript_full", "disposition": "td_unknown"}
    assert [m["reason"] for m in _exec_class(full, forwarded=True)["mismatches"]] == [
        "an unknown answer carries a request-scoped code"
    ]


# --- the five batch codes ----------------------------------------------------------------------

BATCH_CODES = {
    "batch_not_found": 404,
    "catalog_changed": 409,
    "confirmation_required": 409,
    "account_limit": 409,
    "batch_conflict": 409,
}


def test_the_five_batch_codes_are_shared_rows():
    assert {code: ss.SL02_CODES[code] for code in BATCH_CODES} == BATCH_CODES
    # The password caller's codes; sandboxd never sends them.
    assert not set(BATCH_CODES) & (set(ss.SL02_FROM_TD) | set(ss.SL02_FROM_TD.values()))
    # Not named by the module: they stay out of the shared table.
    assert "evidence_not_final" not in ss.SL02_CODES
    assert "evidence_building" not in ss.SL02_CODES
    # The tables stay one to one.
    assert set(ss.SL02_FROM_TD.values()) <= set(ss.SL02_CODES)
    assert len(set(ss.SL02_FROM_TD.values())) == len(ss.SL02_FROM_TD)


@pytest.mark.parametrize("code", sorted(BATCH_CODES))
def test_a_batch_code_envelope_is_grammatical(code):
    body = json.dumps(
        {"error_code": code, "message": code, "retryable": False, "request_id": "r-1"}
    ).encode()
    answer = ss.classify_answer("create", BATCH_CODES[code], body)
    assert answer["status"] == "refused"
    assert answer["error"] == {"code": code, "disposition": None}
    answer = ss.classify_answer("create", 500, body)
    assert answer["error"] is None and answer["raw"] is not None


# --- container_exited ------------------------------------------------------------------------


def test_container_exited_extends_v1s_tables_without_changing_them():
    assert ss.CONTAINER_EXITED == CE
    for table in (
        ss.CLOSE_REASONS,
        ss.REQUESTED_CLOSE_REASONS,
        ss.SELF_CLOSE_REASONS,
        ss.BOOTSTRAP_CLOSE_REASONS,
        ss.CLOSE_REASONS_V2,
        ss.OPENSHELL_CLOSE_REASONS,
        ss.MEMBER_CLOSE_REASONS,
    ):
        assert CE not in table
    assert ss.CLOSE_REASONS == (
        "deleted",
        "lifetime_expired",
        "monitor_lost",
        "start_failed",
    )
    assert ss.SELF_CLOSE_REASONS == ("start_failed", "lifetime_expired", "monitor_lost")
    assert ss.BOOTSTRAP_CLOSE_REASONS == ("deleted", "start_failed", "monitor_lost")
    assert ss.CONTAINER_CLOSE_REASONS == ss.CLOSE_REASONS + (CE,)
    assert ss.CONTAINER_SELF_CLOSE_REASONS == ss.SELF_CLOSE_REASONS + (CE,)


def _isolated(tee="tdx", role="console", label="m4/isolated"):
    built = v4.td_session(role, tee, label=f"{label}/{role}/{tee}")
    return None, built, v4.chain(built)


def _shared_runc(tee="tdx", label="m4/runc"):
    m = w3.MemberV2(f"{label}/{tee}", tee, runtime=ss.RUNC_RUNTIME)
    built = w3.runc_session(m, 0, "small", label=f"{label}/{tee}/s")
    return m, built, v4.chain(built, m.open_slot(built))


def _gvisor(tee="tdx", label="m4/gvisor"):
    m = w3.MemberV2(f"{label}/{tee}", tee)
    built = w3.gvisor_session(m, 0, "small", label=f"{label}/{tee}/s")
    return m, built, w3.chain(built, m.open_slot(built))


KINDS = {"isolated": _isolated, "shared-runc": _shared_runc, "gvisor": _gvisor}


def _check(built: dict, t) -> dict:
    session = built["session"]
    entries = copy.deepcopy(t.entries)
    result = ss.check_any_bundle(session, built["signature"], entries)
    if ss.is_gvisor_session(session):
        assert result == ss.check_bundle_v5(session, built["signature"], entries)
    else:
        assert result == ss.check_bundle_v4(session, built["signature"], entries)
    return result


def _head(m):
    return None if m is None else m.head()


def _close(t, m, accept: str, outcome: str, *, self_close: bool = True):
    """The running close with ``accept``'s reason on the accept and ``outcome``'s on the outcome
    (a requested close by the session's owner unless ``self_close``)."""
    _, rid, caller = t.close_accept(
        reason=accept, self_close=self_close, caller=t.session["caller_kind"]
    )
    t.summary()
    t.health()
    if t.session["boundary"]["mode"] == "shared_vm":
        t.cotenancy(_head(m))
    t.close_outcome(rid, caller, outcome)


def _running(t):
    owner = t.session["caller_kind"]
    t.open()
    t.health()
    t.begin()
    t.exec_accept(caller=owner)
    t.exec_outcome(caller=owner)


@pytest.mark.parametrize("tee", TEES)
@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_container_that_ended_by_itself_closes_its_chain_container_exited(kind, tee):
    m, built, t = KINDS[kind](tee)
    v4.run_and_close(t, _head(m), reason=CE, self_close=True)
    result = _check(built, t)
    assert result["state"] == "complete", result
    assert result["close_reason"] == CE
    assert result["unknown_outcomes"] == 0
    assert ss.container_exited_session(built["session"])
    # Every record is one sandboxd's sequencer may sign (it validates each before signing).
    validate = ss.validate_record_v5 if kind == "gvisor" else ss.validate_record_v4
    for entry in t.entries:
        validate(entry["record"], session=built["session"], mode="full")
    # monitor_lost keeps its meaning and verifies as before.
    m, built, t = KINDS[kind](tee, label=f"m4/{kind}/monitor-lost")
    v4.run_and_close(t, _head(m), reason="monitor_lost", self_close=True)
    result = _check(built, t)
    assert (result["state"], result["close_reason"]) == ("complete", "monitor_lost")


@pytest.mark.parametrize("role", ss.ROLES)
def test_every_isolated_role_may_close_container_exited(role):
    m, built, t = _isolated("sev-snp", role, label="m4/roles")
    v4.run_and_close(t, None, reason=CE, self_close=True)
    result = _check(built, t)
    assert (result["state"], result["close_reason"]) == ("complete", CE), result


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_container_exited_is_a_self_close(kind):
    m, built, t = KINDS[kind](label=f"m4/{kind}/requested")
    _running(t)
    _close(t, m, CE, CE, self_close=False)
    result = _check(built, t)
    assert (result["failure"], result["seq"]) == ("close_grammar", 6), result
    assert "container_exited is a self close" in result["detail"]


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_container_exited_needs_a_completed_begin(kind):
    # In bootstrap (sandboxd watches the container only once begin completed).
    m, built, t = KINDS[kind](label=f"m4/{kind}/bootstrap")
    t.open()
    t.health()
    t.close_accept(reason=CE, self_close=True)
    result = _check(built, t)
    assert (result["failure"], result["seq"]) == ("close_grammar", 2), result
    assert "before a completed begin" in result["detail"]
    # After a failed begin (its self close is start_failed).
    m, built, t = KINDS[kind](label=f"m4/{kind}/failed-begin")
    t.open()
    t.health()
    if kind == "gvisor":
        t.begin(status="failed", runtime_probe=None)
    else:
        t.begin(status="failed")
    t.close_accept(reason=CE, self_close=True)
    result = _check(built, t)
    assert (result["failure"], result["seq"]) == ("close_grammar", 4), result
    assert "before a completed begin" in result["detail"]
    # While the begin is in flight.
    m, built, t = KINDS[kind](label=f"m4/{kind}/begin-in-flight")
    t.open()
    t.health()
    t.add(
        "begin",
        "accept",
        {"if_session_sha256": t.digest},
        request_id=f"begin:{t.session['sandbox_id']}",
        caller_kind="service",
    )
    t.close_accept(reason=CE, self_close=True)
    result = _check(built, t)
    assert (result["failure"], result["seq"]) == ("close_grammar", 3), result
    # After a begin that ended outcome_unknown (minor 1: sandboxd watches the container only once
    # begin completed; v1's grammar alone admits the mapped monitor_lost here, so the begin rule is
    # the only guard).
    m, built, t = KINDS[kind](label=f"m4/{kind}/begin-outcome-unknown")
    t.open()
    t.health()
    t.begin(status="outcome_unknown")
    t.close_accept(reason=CE, self_close=True)
    result = _check(built, t)
    assert (result["failure"], result["seq"]) == ("close_grammar", 4), result
    assert "before a completed begin" in result["detail"]


@pytest.mark.parametrize(
    "accept,outcome,self_close",
    [
        (CE, "monitor_lost", True),
        ("monitor_lost", CE, True),
        ("lifetime_expired", CE, True),
        (CE, "lifetime_expired", True),
        ("deleted", CE, False),
    ],
    ids=[
        "hides-the-exit",
        "names-an-exit-never-accepted",
        "lifetime",
        "lifetime-out",
        "requested",
    ],
)
@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_close_outcome_never_swaps_container_exited_for_another_reason(
    kind, accept, outcome, self_close
):
    m, built, t = KINDS[kind](label=f"m4/{kind}/swap/{accept}/{outcome}")
    _running(t)
    _close(t, m, accept, outcome, self_close=self_close)
    result = _check(built, t)
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "close_grammar",
        len(t.entries) - 1,
    ), result
    assert "changes the reason" in result["detail"]


def _walk_to_the_outcome(kind, accept, outcome):
    m, built, t = KINDS[kind](label=f"m4/{kind}/walk/{accept}/{outcome}")
    _running(t)
    _close(t, m, accept, outcome)
    records = [entry["record"] for entry in t.entries]
    walk = ss.sandbox_walk_type(built["session"])(built["session"])
    for record in records[:-1]:
        walk.step(record)
    return built, walk, records[-1]


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_the_stored_accept_stays_raw_and_the_outcome_meets_the_rules(kind):
    built, walk, outcome = _walk_to_the_outcome(kind, CE, CE)
    # A paged walk persists the accept as signed, and the walk gains no field of its own.
    assert walk.close_accept["data"]["reason"] == CE
    assert "CONTAINER_EXITED_CLOSE" not in vars(walk)
    fields = set(vars(ss.sandbox_walk_type(built["session"])(built["session"])))
    assert set(vars(walk)) == fields
    walk.step(outcome)
    assert walk.close_stage == "done"
    assert walk.close_accept["data"]["reason"] == CE
    # A resumed state that no longer meets the rules: the outcome is held to them too.
    built, walk, outcome = _walk_to_the_outcome(kind, CE, CE)
    walk.begin = "failed"
    with pytest.raises(ss.BundleFailure) as caught:
        walk.step(outcome)
    assert caught.value.failure == "close_grammar"
    assert "before a completed begin" in caught.value.detail
    built, walk, outcome = _walk_to_the_outcome(kind, CE, CE)
    with pytest.raises(ss.BundleFailure) as caught:
        walk.step({**outcome, "request_id": f"close:{built['session']['sandbox_id']}"})
    assert caught.value.failure == "close_grammar"
    # The raw pair is compared before v1's form.
    built, walk, outcome = _walk_to_the_outcome(kind, "monitor_lost", CE)
    with pytest.raises(ss.BundleFailure) as caught:
        walk.step(outcome)
    assert "changes the reason" in caught.value.detail


def test_a_v1_chain_refuses_container_exited():
    document = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
    sessions = {item["name"]: item for item in document["sessions"]}
    vector = next(
        item
        for item in document["transcripts"]
        if item["name"] == "valid_lifetime_expired"
    )
    session = sessions[vector["session"]]["session"]
    records = [copy.deepcopy(entry["record"]) for entry in vector["records"]]
    closes = [record for record in records if record["op"] == "close"]
    assert [r["data"]["reason"] for r in closes] == ["lifetime_expired"] * 2
    for record in closes:
        record["data"]["reason"] = CE
        with pytest.raises(ss.SessionError):
            ss.validate_record(record, sandbox_id=session["sandbox_id"])
    walk = ss.sandbox_walk_type(session)(session)
    with pytest.raises(ss.BundleFailure) as caught:
        for record in records:
            walk.step(record)
    assert caught.value.failure == "close_grammar"
    assert "a self close reason" in caught.value.detail
    assert not ss.container_exited_session(session)


def test_a_v3_chain_refuses_container_exited():
    built = v3.sandbox_session("console", "tdx")
    t = v1.Transcript(built["session"], built["transcript_key"])
    v3.boot(t)
    v3.close(t, reason=CE, self_close=True)
    result = ss.check_bundle_v3(built["session"], built["signature"], t.entries)
    assert (result["failure"], result["seq"]) == ("schema", 4), result
    assert result["detail"].endswith(".data.reason"), result
    assert not ss.container_exited_session(built["session"])
    t = v1.Transcript(built["session"], built["transcript_key"])
    v3.boot(t)
    v3.close(t, reason="monitor_lost", self_close=True)
    result = ss.check_bundle_v3(built["session"], built["signature"], t.entries)
    assert (result["state"], result["close_reason"]) == ("complete", "monitor_lost")


def test_a_runner_chain_refuses_container_exited():
    built = v4.runner_session_v4("tdx", label="m4/runner", run_id=v4.RUN_ID)
    assert not ss.container_exited_session(built["session"])
    ch = v4.RunnerChainV4(built["session"], built["transcript_key"])
    ch.start(provider="openrouter")
    ch.close_s2(reason=CE)
    result = ss.check_bundle_v2(built["session"], built["signature"], ch.entries)
    close = next(e["record"] for e in ch.entries if e["record"]["op"] == "close")
    assert (result["failure"], result["seq"]) == ("schema", close["seq"]), result
    assert result["detail"].endswith(".reason"), result
    with pytest.raises(ss.SessionError):
        ss.validate_record_v4(close, session=built["session"], mode="full")
    # The same chain closed by a requested reason is complete.
    ch = v4.RunnerChainV4(built["session"], built["transcript_key"])
    ch.start(provider="openrouter")
    ch.close_s2(reason="deleted")
    result = ss.check_bundle_v2(built["session"], built["signature"], ch.entries)
    assert (result["state"], result["close_reason"]) == ("complete", "deleted"), result


@pytest.mark.parametrize("role", ["console", "agent"])
def test_the_openshell_variant_refuses_container_exited(role):
    built = v5.variant_session(role, label=f"m4/variant/{role}")
    assert not ss.container_exited_session(built["session"])
    t = v5.running(built)
    t.close(reason=CE, self_close=True)
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "schema", result
    # The variant's walk refuses it too (v1's grammar: not a self-close reason).
    walk = ss.sandbox_walk_type(built["session"])(built["session"])
    with pytest.raises(ss.BundleFailure) as caught:
        for entry in t.entries:
            walk.step(entry["record"])
    assert caught.value.failure == "close_grammar"
    assert "a self close reason" in caught.value.detail
    # gateway_lost keeps its rules.
    t = v5.running(built)
    t.close(reason=ss.GATEWAY_LOST, self_close=True)
    result = v5.check(built, v5.entries(t))
    assert (result["state"], result["close_reason"]) == ("complete", ss.GATEWAY_LOST)


def test_container_exited_sessions():
    assert ss.container_exited_session(
        v4.td_session("agent", "tdx", label="m4/s/a")["session"]
    )
    m, gvisor, _ = _gvisor(label="m4/s/g")
    assert ss.container_exited_session(gvisor["session"])
    runner = v4.runner_session_v4("tdx", label="m4/s/r", run_id=v4.RUN_ID)
    assert not ss.container_exited_session(runner["session"])
    assert not ss.container_exited_session(v5.variant_session("console")["session"])
    assert not ss.container_exited_session(
        v3.sandbox_session("agent", "tdx")["session"]
    )
    assert not ss.container_exited_session(None)
    assert not ss.container_exited_session({"schema": ss.SESSION_SCHEMA_V5})


def _j4_rows(reason: str, label: str) -> list:
    spec = v4.run_spec(agent=v4.MODEL, boundary={"mode": "isolated"})
    rv = v4.RunView(label, spec)
    built = v4.td_session("agent", "tdx", label=f"{label}/agent")
    t = v4.chain(built)
    v4.run_and_close(t, None, reason=reason, self_close=True)
    rv.add(built, t)
    # J4 counts over the TD's verified prefix: the close records are in it.
    prefix = ss._td_prefix(built["session"], t.entries)
    assert len(prefix) == len(t.entries)
    assert [r["data"]["reason"] for r in prefix if r["op"] == "close"] == [
        reason,
        reason,
    ]
    report = ss.crosscheck(rv.view())
    return [
        (row["result"], row["trial_id"]) for row in report["rules"] if row["id"] == "J4"
    ]


def test_j4_admits_container_exited_as_a_trial_tds_self_close():
    assert _j4_rows(CE, "m4/j4/exited") == [("pass", v4.TRIAL_ID)]
    assert _j4_rows("monitor_lost", "m4/j4/monitor-lost") == [("pass", v4.TRIAL_ID)]
    # A requested reason as a self close still fails J4.
    assert _j4_rows("deleted", "m4/j4/deleted") == [("fail", v4.TRIAL_ID)]


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_a_container_exited_close_at_seq_0_is_the_open_rule(kind):
    m, built, t = KINDS[kind](label=f"m4/{kind}/seq0")
    t.close_accept(reason=CE, self_close=True)
    result = _check(built, t)
    assert (result["failure"], result["seq"]) == ("schema", 0), result
    assert "seq 0 is the open record" in result["detail"]


# --- J4 and a variant TD's gateway_lost (self close) ------------------------------------------


def _variant_j4(monkeypatch, reason: str) -> tuple:
    """A variant run (run spec v4) whose agent TD's chain closes itself ``reason``: the chain's
    verdict and the run's J4 rows (the variant tests' run view, with this chain)."""
    from . import test_openshell_hosted_relay as hosted

    agent = v5.variant_session("agent")
    t = v5.running(agent)
    t.credentials()
    t.close(reason=reason, self_close=True)
    chain = ss.check_bundle_v5(agent["session"], agent["signature"], v5.entries(t))
    monkeypatch.setattr(v5, "hosted_chain", lambda built=None: t)
    spec = hosted.spec_v4()
    report = ss.crosscheck(hosted.view(spec, hosted.runner_for(spec), agent))
    rows = [(r["result"], r["trial_id"]) for r in report["rules"] if r["id"] == "J4"]
    return chain, rows


def test_j4_admits_a_variant_tds_gateway_lost_self_close(monkeypatch):
    chain, rows = _variant_j4(monkeypatch, ss.GATEWAY_LOST)
    assert (chain["state"], chain["close_reason"]) == (
        "complete",
        ss.GATEWAY_LOST,
    ), chain
    assert rows == [("pass", v4.TRIAL_ID)]
    chain, rows = _variant_j4(monkeypatch, "monitor_lost")
    assert (chain["state"], rows) == ("complete", [("pass", v4.TRIAL_ID)])
    # A requested reason as a self close still fails J4 (and the chain's grammar).
    chain, rows = _variant_j4(monkeypatch, "deleted")
    assert chain["failure"] == "close_grammar", chain
    assert rows == [("fail", v4.TRIAL_ID)]


def test_self_close_reasons_follow_the_session():
    from . import test_openshell_hosted_relay as hosted

    variant = ss.SELF_CLOSE_REASONS + (ss.GATEWAY_LOST,)
    sessions = {
        "v4 agent": (
            v4.td_session("agent", "tdx", label="m4/r/a"),
            ss.CONTAINER_SELF_CLOSE_REASONS,
        ),
        "gvisor": (_gvisor(label="m4/r/g")[1], ss.CONTAINER_SELF_CLOSE_REASONS),
        "variant console": (v5.variant_session("console"), variant),
        "variant agent": (v5.variant_session("agent"), variant),
        "variant runner": (hosted.runner_v5(), ss.SELF_CLOSE_REASONS),
        "v4 runner": (
            v4.runner_session_v4("tdx", label="m4/r/r", run_id=v4.RUN_ID),
            ss.SELF_CLOSE_REASONS,
        ),
        "v3 agent": (v3.sandbox_session("agent", "tdx"), ss.SELF_CLOSE_REASONS),
    }
    for name, (built, reasons) in sessions.items():
        assert ss.self_close_reasons(built["session"]) == reasons, name
    assert ss.self_close_reasons(None) == ss.SELF_CLOSE_REASONS
    assert ss.GATEWAY_LOST not in ss.SELF_CLOSE_REASONS

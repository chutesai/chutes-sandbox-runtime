"""The content functions of the runner join and the evaluator's entry points
over hand-made views. The golden trials and the mutation corpus run in ``test_runner_corpus.py``.
Function-based tests only.
"""

from __future__ import annotations

import base64
import copy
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

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

H = hashlib.sha256(b"join").hexdigest()


def envelope(
    code,
    disposition=None,
    *,
    records=None,
    td_status=None,
    td_error=None,
    operation=True,
    **over,
):
    body = {
        "error_code": code,
        "message": code,
        "retryable": False,
        "request_id": "req-1",
    }
    if operation:
        body["details"] = {
            "operation": {
                "disposition": disposition,
                "records": records,
                "td_status": td_status,
                "td_error_code": td_error,
            }
        }
    body.update(over)
    return json.dumps(body).encode()


RECORDS = {"accept_seq": 7, "outcome_seq": 8}


# accept_data, params_view, create_view, outcome_view, close_kind_view ---------------------------


def test_params_view_puts_argv_and_exclude_in_digest_form():
    argv = ["bash", "-c", "printf %s " + "QUJD" * 16384]
    data = ss.accept_data(
        "exec", {"exec_id": "e1", "argv": argv, "timeout_seconds": 60}
    )
    view = ss.params_view("exec", data)
    encoded = ss.canonical(argv)
    assert view["argv"] == {
        "argv_sha256": hashlib.sha256(encoded).hexdigest(),
        "argv_bytes": len(encoded),
        "argv_count": 3,
    }
    assert data["argv"] == argv  # the TD accept keeps the argv itself
    tar = ss.accept_data(
        "tar_get", {"path": "/logs//agent/", "exclude": ["*.pyc", ".git"]}
    )
    assert tar["path"] == "/logs/agent"
    assert ss.params_view("tar_get", tar)["exclude"] == ss.exclude_view(
        ["*.pyc", ".git"]
    )
    assert ss.params_view("stat", {"path": "/a"}) == {"path": "/a"}


def test_one_flipped_argv_byte_changes_the_params_view():
    argv = ["bash", "-c", "x" * 70_000]
    flipped = ["bash", "-c", "x" * 35_000 + "y" + "x" * 34_999]
    assert ss.argv_view(argv) != ss.argv_view(flipped)
    assert ss.argv_view(argv)["argv_bytes"] == ss.argv_view(flipped)["argv_bytes"]


def test_accept_data_normalises_paths_and_defaults_the_file_mode():
    assert ss.accept_data("file_put", {"path": "/app/./x/../y"}) == {
        "path": "/app/y",
        "mode": 0o644,
    }
    for bad in ("relative", "/a\0b", "/" + "a" * 4096):
        with pytest.raises(ss.SessionError):
            ss.accept_data("file_get", {"path": bad})
    with pytest.raises(ss.SessionError):
        ss.accept_data("delete", {})


def test_create_view_records_the_binding_the_default_lifetime_and_the_plan_digest():
    plan = {
        "schema": "chutes.sandbox-egress-plan.v1",
        "setup": None,
        "agent": {"allow": []},
        "grading": None,
    }
    body = {
        "build_ref": H,
        "run": {"run_id": "r", "trial_id": "t", "role": "agent"},
        "egress": plan,
        "env": {"SECRET": "canary-value-not-recorded"},
    }
    view = ss.create_view(body)
    assert view["image"] == {"build_ref": H}
    assert view["lifetime_seconds"] == 7200
    assert view["plan_sha256"] == ss.canonical_sha256(plan)
    assert view["process"]["env_names"] == ["SECRET"]
    assert "canary-value-not-recorded" not in json.dumps(view)
    image = ss.create_view(
        {
            **body,
            "build_ref": None,
            "image": "repo@sha256:" + H,
            "lifetime_seconds": 600,
        }
    )
    assert (
        image["image"] == {"image": "repo@sha256:" + H}
        and image["lifetime_seconds"] == 600
    )
    for bad in (
        {**body, "build_ref": "not-hex"},
        {**body, "run": {"run_id": "r"}},
        {**body, "egress": None},
        {k: v for k, v in body.items() if k != "build_ref"},
    ):
        with pytest.raises(ss.SessionError):
            ss.create_view(bad)


def test_outcome_view_keeps_only_the_fields_a_caller_relies_on():
    stream = {"sha256": H, "bytes": 3, "total_bytes": 3, "truncated": False}
    exec_outcome = {
        "status": "completed",
        "exit_code": 0,
        "signal": None,
        "timed_out": False,
        "output_limit_exceeded": False,
        "stdout": stream,
        "stderr": stream,
        "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
        "duration_ms": 41,
    }
    view = ss.outcome_view("exec", exec_outcome)
    assert (
        "status" not in view and "duration_ms" not in view and "work_events" not in view
    )
    slower = {**exec_outcome, "duration_ms": 9000, "status": "failed"}
    assert ss.outcome_digest("exec", slower) == ss.outcome_digest("exec", exec_outcome)
    assert ss.outcome_view("delete", {"anything": 1}) == {"op": "delete"}
    assert ss.outcome_view("create", {"sandbox_id": "s"}) == {
        "op": "create",
        "sandbox_id": "s",
    }
    with pytest.raises(ss.SessionError):
        ss.outcome_view("begin", {})


def test_the_shared_runtime_policies_are_the_start_fixtures_and_the_agents():
    """J5's static policies equal SL-07's: the start fixtures' and the agent's. The
    agent sends runtime policy v2; v1's policies stay for reading v1 sessions.
    """
    from chutes_sandbox import payload

    start = json.loads((FIXTURES / "sandbox_start_v1.json").read_text())
    assert ss.RUNTIME_POLICIES == start["runtime_policies"]
    assert {
        mode: ss.canonical_sha256(policy)
        for mode, policy in ss.RUNTIME_POLICIES.items()
    } == start["runtime_policy_sha256"]
    start_v3 = json.loads((FIXTURES / "sandbox_start_v3.json").read_text())
    assert (
        ss.RUNTIME_POLICIES_V2
        == start_v3["runtime_policies"]
        == payload.RUNTIME_POLICIES
    )
    assert {
        mode: ss.canonical_sha256(policy)
        for mode, policy in ss.RUNTIME_POLICIES_V2.items()
    } == start_v3["runtime_policy_sha256"]


def _build_record(size):
    return {
        "schema": "chutes.sandbox-build-record.v1",
        "image": {"uncompressed_bytes": size},
    }


def _build_identity(record):
    return {"kind": "build", "build_record_sha256": ss.canonical_sha256(record)}


def _runtime(mode, schema):
    policy = ss.RUNTIME_POLICY_SETS[schema][mode]
    return {
        "runtime_policy_sha256": ss.canonical_sha256(policy),
        "storage_mode": mode,
        "tmpfs_bytes": policy["storage"]["tmpfs_bytes"],
    }


@pytest.mark.parametrize("schema", [None, ss.RUNTIME_SCHEMA, ss.RUNTIME_SCHEMA_V2])
def test_expected_runtime_follows_sl07s_storage_rule(schema):
    """Tmpfs when the image's uncompressed size is at most 4 GiB (a build record's
    ``image.uncompressed_bytes``, bound by its sha256; 4 x an import's ``compressed_bytes``),
    else scratch; None when the size cannot be read from a bound record. ``schema`` selects
    the static policies: runtime policy v2 by default (v3 sessions), v1 for v1 sessions.
    """
    kwargs = {} if schema is None else {"schema": schema}
    wanted = ss.RUNTIME_SCHEMA_V2 if schema is None else schema
    limit = 4 * 1024**3
    for size, mode in ((1, "tmpfs"), (limit, "tmpfs"), (limit + 1, "scratch")):
        record = _build_record(size)
        identity = _build_identity(record)
        builds = {identity["build_record_sha256"]: record}
        assert ss.expected_runtime(identity, builds, {}, **kwargs) == _runtime(
            mode, wanted
        ), size
    for compressed, mode in ((limit // 4, "tmpfs"), (limit // 4 + 1, "scratch")):
        identity = {"kind": "import", "import_id": "i-1"}
        rows = {"i-1": {"compressed_bytes": compressed}}
        assert ss.expected_runtime(identity, {}, rows, **kwargs) == _runtime(
            mode, wanted
        ), compressed
    record = _build_record(1)
    identity = _build_identity(record)
    altered = _build_record(limit + 1)  # not the record the identity names
    assert (
        ss.expected_runtime(
            identity, {identity["build_record_sha256"]: altered}, {}, **kwargs
        )
        is None
    )
    assert ss.expected_runtime(identity, {}, {}, **kwargs) is None
    for size in (None, 0, True, "1"):
        record = _build_record(size)
        identity = _build_identity(record)
        builds = {identity["build_record_sha256"]: record}
        assert ss.expected_runtime(identity, builds, {}, **kwargs) is None, size
    unhashable = {"kind": "build", "build_record_sha256": "a" * 64}
    builds = {"a" * 64: _build_record(1.5)}  # no canonical form, so never bound
    assert ss.expected_runtime(unhashable, builds, {}, **kwargs) is None
    imported = {"kind": "import", "import_id": "i-1"}
    assert ss.expected_runtime(imported, {}, {}, **kwargs) is None
    assert (
        ss.expected_runtime(imported, {}, {"i-1": {"compressed_bytes": True}}, **kwargs)
        is None
    )


def test_expected_runtime_refuses_an_unknown_policy_schema():
    record = _build_record(1)
    identity = _build_identity(record)
    builds = {identity["build_record_sha256"]: record}
    for schema in ("chutes.sandbox-runtime.v3", None, ["x"]):
        with pytest.raises(ss.SessionError):
            ss.expected_runtime(identity, builds, {}, schema=schema)


def test_close_kind_view():
    def close(rid, caller, reason="deleted"):
        return {
            "op": "close",
            "stage": "accept",
            "request_id": rid,
            "caller_kind": caller,
            "data": {"reason": reason},
        }

    assert ss.close_kind_view([]) is None
    assert ss.close_kind_view([close("close:s", "runner")]) == {
        "close_kind": "runner",
        "reason": "deleted",
    }
    assert ss.close_kind_view([close("close:s", "service")])["close_kind"] == "service"
    assert ss.close_kind_view([close("self:s", None, "lifetime_expired")]) == {
        "close_kind": "self",
        "reason": "lifetime_expired",
    }


# classify_answer -----------------------------------------------------------------


def test_success_answers_are_completed_with_their_named_records():
    body = json.dumps({"records": RECORDS}).encode()
    answer = ss.classify_answer("exec", 200, body)
    assert answer["status"] == "completed" and answer["records"] == RECORDS
    assert sorted(answer) == sorted(ss.ANSWER_KEYS)
    assert ss.classify_answer("exec", 200, b"{}")["records"] is None
    assert ss.classify_answer("create", 201, b"{}")["records"] is None


def test_a_lost_reply_is_outcome_unknown():
    assert ss.classify_answer("tar_put", None, None)["status"] == "outcome_unknown"


@pytest.mark.parametrize(
    "disposition,kw,status",
    [
        ("not_forwarded", {}, "refused"),
        ("td_unrecorded", {}, "refused"),
        (
            "td_failed",
            {"records": RECORDS, "td_status": "failed", "td_error": "file_not_found"},
            "failed",
        ),
        (
            "td_unknown",
            {"records": RECORDS, "td_status": "outcome_unknown"},
            "outcome_unknown",
        ),
        (
            "td_unknown",
            {"records": {"accept_seq": 7, "outcome_seq": None}},
            "outcome_unknown",
        ),
        ("unverified", {}, "outcome_unknown"),
    ],
)
def test_each_disposition_classifies(disposition, kw, status):
    code = "file_not_found" if disposition == "td_failed" else "transcript_unavailable"
    answer = ss.classify_answer(
        "file_get", ss.SL02_CODES[code], envelope(code, disposition, **kw)
    )
    assert answer["status"] == status
    assert answer["error"] == {"code": code, "disposition": disposition}
    assert answer["raw"] is None


@pytest.mark.parametrize(
    "disposition,kw",
    [
        ("not_forwarded", {"records": RECORDS}),
        (
            "td_failed",
            {"records": None, "td_status": "failed", "td_error": "file_not_found"},
        ),
        ("td_failed", {"records": RECORDS, "td_status": "completed"}),
        ("td_unknown", {"records": None}),
        ("td_unknown", {"records": {"accept_seq": 7, "outcome_seq": 8}}),
        ("unverified", {"records": RECORDS}),
    ],
)
def test_an_envelope_contradicting_its_disposition_is_outcome_unknown(disposition, kw):
    answer = ss.classify_answer(
        "file_get", 404, envelope("file_not_found", disposition, **kw)
    )
    assert answer["status"] == "outcome_unknown"
    assert answer["error"]["disposition"] == disposition and answer["raw"] is None


@pytest.mark.parametrize(
    "status,body",
    [
        (502, b"<html>502 Bad Gateway</html>"),
        (404, envelope("transcript_unavailable", "unverified")),  # code/status mismatch
        (404, envelope("file_not_found", "invented")),
        (404, envelope("not_a_code", "unverified")),
        (
            404,
            envelope(
                "file_not_found",
                "td_unknown",
                records={"accept_seq": "7", "outcome_seq": None},
            ),
        ),
        (
            404,
            envelope(
                "file_not_found",
                "td_unknown",
                records={"accept_seq": -1, "outcome_seq": None},
            ),
        ),
        (404, envelope("file_not_found", "unverified", extra=1)),
        (404, envelope("file_not_found", "unverified", td_status="running")),
        (404, envelope("file_not_found", "unverified", operation=False)),
        (404, b'{"error_code": "file_not_found", "error_code": "file_not_found"}'),
        (502, envelope("transcript_unavailable", "unverified", message="x" * 70_000)),
    ],
)
def test_malformed_envelopes_record_raw_only(status, body):
    answer = ss.classify_answer("file_get", status, body)
    assert answer["status"] == "outcome_unknown"
    assert (
        answer["error"] is None and answer["td"] is None and answer["records"] is None
    )
    assert answer["raw"] == {
        "sha256": hashlib.sha256(body).hexdigest(),
        "bytes": len(body),
    }


def test_create_and_delete_follow_bd08():
    assert ss.classify_answer("create", 201, b"{}")["status"] == "completed"
    refused = ss.classify_answer(
        "create", 400, envelope("invalid_request", operation=False)
    )
    assert refused["status"] == "refused" and refused["error"] == {
        "code": "invalid_request",
        "disposition": None,
    }
    capacity = ss.classify_answer(
        "create", 503, envelope("capacity_unavailable", operation=False)
    )
    assert capacity["status"] == "refused"
    internal = ss.classify_answer(
        "create", 500, envelope("internal_error", operation=False)
    )
    assert internal["status"] == "outcome_unknown"
    gone = ss.classify_answer(
        "delete", 409, envelope("sandbox_not_running", operation=False)
    )
    assert gone["status"] == "refused"
    assert ss.classify_answer("delete", 200, b"{}")["status"] == "completed"
    assert (
        ss.classify_answer("create", 502, b"bad gateway")["status"] == "outcome_unknown"
    )


def test_be01_after_unknown_turns_a_refusal_into_outcome_unknown():
    """GT-12b: an internal resend after a timed-out attempt is refused 400; the class may have
    allocated, so the answer is ``outcome_unknown`` (sticky ``after_unknown``)."""
    body = envelope("invalid_request", operation=False)
    assert ss.classify_answer("create", 400, body)["status"] == "refused"
    assert (
        ss.classify_answer("create", 400, body, after_unknown=True)["status"]
        == "outcome_unknown"
    )
    capacity = envelope("capacity_unavailable", operation=False)
    assert (
        ss.classify_answer("create", 503, capacity, after_unknown=True)["status"]
        == "outcome_unknown"
    )
    failed = envelope(
        "file_not_found",
        "td_failed",
        records=RECORDS,
        td_status="failed",
        td_error="file_not_found",
    )
    assert (
        ss.classify_answer("file_get", 404, failed, after_unknown=True)["status"]
        == "failed"
    )
    ok = ss.classify_answer("create", 201, b"{}", after_unknown=True)
    assert ok["status"] == "completed"


@pytest.mark.parametrize("op", ss.RUNNER_SL08_OPS)
def test_be01a_an_sl08_call_after_unknown_follows_its_final_answer(op):
    """The sticky conversion applies to create classes only. An SL-08 call whose
    resend sandbox-api refused before forwarding is ``refused`` with its request-scoped code, so J2
    checks it against the sandbox's own chain (a TD accept for it fails J2)."""
    refused = envelope("too_many_operations", "not_forwarded")
    answer = ss.classify_answer(op, 429, refused, after_unknown=True)
    assert answer == ss.classify_answer(op, 429, refused)
    assert answer["status"] == "refused"
    assert answer["error"] == {
        "code": "too_many_operations",
        "disposition": "not_forwarded",
    }
    lost = ss.classify_answer(op, None, None, after_unknown=True)
    assert lost["status"] == "outcome_unknown"


def test_be01a_a_delete_after_unknown_follows_its_final_answer():
    gone = envelope("sandbox_not_running", operation=False)
    answer = ss.classify_answer("delete", 409, gone, after_unknown=True)
    assert answer == ss.classify_answer("delete", 409, gone)
    assert answer["status"] == "refused"


def _sl08_resend(*, forwarded: bool) -> dict:
    """One exec class whose first HTTP attempt lost its reply and whose resend sandbox-api answered
    ``not_forwarded`` (after_unknown); ``forwarded``: sandbox-api had sent the first attempt to the
    TD.
    """
    sid = "11111111-1111-4111-8111-111111111111"

    def rec(seq, op, stage, data, observer="runner"):
        return {
            "seq": seq,
            "op": op,
            "stage": stage,
            "data": data,
            "observer": observer,
        }

    data = ss.accept_data(
        "exec", {"exec_id": "x1", "argv": ["ls"], "timeout_seconds": 60}
    )
    answer = ss.classify_answer(
        "exec",
        429,
        envelope("too_many_operations", "not_forwarded"),
        after_unknown=True,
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


def test_be01a_j2_passes_an_honest_refused_resend_and_fails_a_contradicted_one():
    """J2 checks sandbox-api's ``not_forwarded`` against the sandbox's chain: with no TD
    accept for the request id it holds; a TD accept sandbox-api had forwarded contradicts it."""
    assert _sl08_resend(forwarded=False)["mismatches"] == []
    contradicted = _sl08_resend(forwarded=True)["mismatches"]
    assert [m["reason"] for m in contradicted] == ["a refused class has 1 TD accepts"]


def test_classify_refuses_a_non_runner_op_and_a_bad_status():
    with pytest.raises(ss.SessionError):
        ss.classify_answer("begin", 200, b"{}")
    with pytest.raises(ss.SessionError):
        ss.classify_answer("exec", 99, b"{}")
    with pytest.raises(ss.SessionError):
        ss.classify_answer("exec", True, b"{}")


def test_sl02_tables():
    assert set(ss.SL02_FROM_TD.values()) <= set(ss.SL02_CODES)
    for td_code, code in ss.SL02_FROM_TD.items():
        expected = {
            "request_id_reused": "idempotency_key_reused",
            "role_refused": "forbidden",
        }
        assert code == expected.get(td_code, td_code)
    assert len(set(ss.SL02_FROM_TD.values())) == len(ss.SL02_FROM_TD)
    assert ss.SL02_CODES["model_budget_unavailable"] == 503
    assert ss.SL02_CODES["bundle_secret_hit"] == 500
    assert ss.NO_RESOURCE_5XX == ("capacity_unavailable",)


# established_cut, model_calls_aggregate, model_call_charges, parse_context_length --------


def runner(op, data, seq, stage="event"):
    return {"observer": "runner", "op": op, "stage": stage, "seq": seq, "data": data}


def deadline(seq, in_flight):
    return runner("run_deadline", {"in_flight": in_flight}, seq)


def result(seq, trial, cls, codes):
    return runner(
        "trial_result", {"trial_id": trial, "class": cls, "detail_codes": codes}, seq
    )


def test_established_cut_claim_path_api_path_and_be02():
    cut = result(5, "ta", "platform_fault", ["run_deadline"])
    assert ss.established_cut([deadline(4, ["ta"]), cut], "ta")
    assert not ss.established_cut([cut], "ta")  # no record
    assert not ss.established_cut([deadline(4, ["tb"]), cut], "ta")  # not in flight
    assert ss.established_cut([deadline(4, ["ta"])], "ta")  # API path, no result
    # A signed failed result (posted before the cut or lost) is never overwritten
    failed = result(3, "ta", "failed", [])
    assert not ss.established_cut([failed, deadline(4, ["ta"])], "ta")
    assert not ss.established_cut(
        [deadline(4, ["ta"]), result(5, "ta", "failed", [])], "ta"
    )
    # a cut claim before the record does not establish the cut by the claim path
    early = result(3, "ta", "platform_fault", ["run_deadline"])
    assert ss.established_cut(
        [early, deadline(4, ["ta"])], "ta"
    )  # API path: only cut results
    assert not ss.established_cut([early, failed, deadline(4, ["ta"])], "ta")
    # A cut result after the record never overrides a signed non-cut result, and a
    # second terminal result (cut or not) establishes nothing
    late = result(5, "ta", "platform_fault", ["run_deadline"])
    assert not ss.established_cut([failed, deadline(4, ["ta"]), late], "ta")
    assert not ss.established_cut(
        [
            deadline(4, ["ta"]),
            late,
            result(6, "ta", "platform_fault", ["run_deadline"]),
        ],
        "ta",
    )
    assert not ss.established_cut([deadline(4, ["ta"]), late, failed], "ta")


def chat(seq, call_id, logical, trial="t1", purpose="chat"):
    return runner(
        "model_call",
        {
            "call_id": call_id,
            "logical_call_id": logical,
            "purpose": purpose,
            "trial_id": trial,
            "reserved": {"requests": 1, "tokens": 1000},
        },
        seq,
        "accept",
    )


def answer(seq, call_id, status, usage=None, observer="runner"):
    record = runner(
        "model_call",
        {"call_id": call_id, "status": status, "usage": usage},
        seq,
        "outcome",
    )
    record["observer"] = observer
    return record


def test_model_calls_aggregate_counts_logical_calls():
    usage = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}
    records = [
        runner("run_open", {"provider": "chutes", "model": "m"}, 0),
        chat(1, "c1", "l1"),
        answer(2, "c1", "failed"),
        chat(3, "c2", "l1"),
        answer(4, "c2", "completed", usage),
        chat(5, "c3", "l2"),
        answer(6, "c3", "outcome_unknown"),
        chat(7, "c4", "l3"),
        chat(8, "c5", "l4", trial="t2"),
        answer(9, "c5", "completed", usage),
        chat(10, "m1", "models", trial=None, purpose="models"),
    ]
    assert ss.model_calls_aggregate(records, "t1") == {
        "provider": "chutes",
        "model": "m",
        "calls": 3,
        "failed_calls": 2,
        "prompt_tokens": 100,
        "completion_tokens": 20,
    }
    oracle = ss.model_calls_aggregate(
        [runner("run_open", {"provider": None, "model": None}, 0)], "t1"
    )
    assert oracle == {
        "provider": "none",
        "model": "",
        "calls": 0,
        "failed_calls": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }


def test_model_call_charges_keep_the_reservation_of_unsettled_attempts():
    usage = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}
    records = [
        chat(1, "c1", "l1"),
        answer(2, "c1", "completed", usage),
        chat(3, "c2", "l2"),
        answer(4, "c2", "outcome_unknown", observer="sandboxd"),
        chat(5, "c3", "l3"),
    ]
    assert ss.model_call_charges(records, "t1", stored={}) == {
        "requests": 3,
        "tokens": 120 + 1000 + 1000,
    }


BODY = hashlib.sha256(b"a 429 body").hexdigest()


def refusal(seq, call_id, http_status, **over):
    """A runner ``failed`` outcome with a received response (``BODY``, 10 bytes)."""
    data = {
        "call_id": call_id,
        "status": "failed",
        "http_status": http_status,
        "response_received": True,
        "response_sha256": BODY,
        "response_bytes": 10,
        "withheld": None,
        "usage": None,
    }
    data.update(over)
    return runner("model_call", data, seq, "outcome")


def _charge(outcome, *, stored=None, purpose="chat"):
    records = [chat(1, "c1", "l1", purpose=purpose)]
    if outcome is not None:
        records.append(outcome)
    return ss.model_call_charges(
        records, None, stored={BODY: 10} if stored is None else stored
    )


@pytest.mark.parametrize(
    "outcome, stored, tokens",
    [
        # completed with a usable usage.total_tokens: that value
        (answer(2, "c1", "completed", {"total_tokens": 120}), None, 120),
        (answer(2, "c1", "completed", {"total_tokens": 0}), None, 0),
        # completed with usage null, absent or unusable: the reservation
        (answer(2, "c1", "completed", None), None, 1000),
        (answer(2, "c1", "completed", {"prompt_tokens": 5}), None, 1000),
        (answer(2, "c1", "completed", {"total_tokens": -1}), None, 1000),
        (answer(2, "c1", "completed", {"total_tokens": True}), None, 1000),
        (answer(2, "c1", "completed", {"total_tokens": "120"}), None, 1000),
        (answer(2, "c1", "completed", {"total_tokens": 1.5}), None, 1000),
        # a known 429/503/529 refusal with its response stored: 0 tokens (529 is Chutes' "overloaded")
        (refusal(2, "c1", 429), None, 0),
        (refusal(2, "c1", 503), None, 0),
        (refusal(2, "c1", 529), None, 0),
        # ... not stored, stored with another size, withheld or not received: any other failed
        (refusal(2, "c1", 429), {}, 1000),
        (refusal(2, "c1", 503), {BODY: 11}, 1000),
        (refusal(2, "c1", 529), {}, 1000),
        (refusal(2, "c1", 529, withheld="body_too_large"), None, 1000),
        (refusal(2, "c1", 429, withheld="secret_in_body"), None, 1000),
        (
            refusal(
                2,
                "c1",
                503,
                response_received=False,
                response_sha256=None,
                response_bytes=None,
            ),
            None,
            1000,
        ),
        # any other failed status: the reservation (a gateway 502 or 504 may have been
        # processed)
        (refusal(2, "c1", 500), None, 1000),
        (refusal(2, "c1", 400), None, 1000),
        (refusal(2, "c1", 502), None, 1000),
        (refusal(2, "c1", 504), None, 1000),
        # outcome_unknown, a sandboxd settlement, and no outcome: the reservation
        (answer(2, "c1", "outcome_unknown"), None, 1000),
        (answer(2, "c1", "outcome_unknown", observer="sandboxd"), None, 1000),
        (None, None, 1000),
    ],
)
def test_model_call_charges_follow_the_settlement_table(outcome, stored, tokens):
    """The per-attempt settlement table: every chat wire attempt is one request."""
    assert _charge(outcome, stored=stored) == {"requests": 1, "tokens": tokens}


def test_the_known_refusals_are_429_503_and_529():
    """The runner gate settles exactly these to 0 tokens (``gate.py`` reads this tuple), so
    The sandbox-api's settlement and the runner's agree on Chutes' 529 "overloaded" too."""
    assert ss.KNOWN_REFUSAL_STATUSES == (429, 503, 529)
    assert set(ss.KNOWN_REFUSAL_STATUSES) < set(ss.AGENT_TIMEOUT_RESENT_STATUSES)


def test_model_call_charges_charge_metadata_lookups_nothing():
    lookup = answer(2, "c1", "completed", None)
    assert _charge(lookup, purpose="models") == {"requests": 0, "tokens": 0}
    failed = _charge(refusal(2, "c1", 500), purpose="models")
    assert failed == {"requests": 0, "tokens": 0}


def test_model_call_charges_settle_gt01s_known_429_at_zero_tokens():
    """GT-01's failed 429 wire attempt with its response stored charges one request and no
    tokens; its completed attempt charges its usage."""
    view = golden("GT-01")["view"]
    records = [entry["record"] for entry in view["runner"]["records"]]
    stored = view["blobs"]
    usage = [
        r["data"]["usage"]["total_tokens"]
        for r in records
        if r["op"] == "model_call"
        and r["stage"] == "outcome"
        and r["data"]["status"] == "completed"
        and r["data"]["usage"] is not None
    ]
    assert ss.model_call_charges(records, "t1", stored=stored) == {
        "requests": 2,
        "tokens": sum(usage),
    }
    assert ss.model_call_charges(records, "t1", stored={}) == {
        "requests": 2,
        "tokens": sum(usage) + 20000,
    }


def test_parse_context_length():
    body = json.dumps(
        {
            "data": [
                {"id": "a", "context_length": 1},
                {"id": "m", "context_length": 262144},
            ]
        }
    )
    assert ss.parse_context_length(body.encode(), "m") == 262144
    assert ss.parse_context_length(body.encode(), "missing") is None
    for bad in (
        b"not json",
        b"[]",
        b'{"data": {}}',
        json.dumps({"data": [{"id": "m", "context_length": True}]}).encode(),
        json.dumps({"data": [{"id": "m", "context_length": 0}]}).encode(),
        json.dumps({"data": [{"id": "m", "context_length": "262144"}]}).encode(),
    ):
        assert ss.parse_context_length(bad, "m") is None
    big = json.dumps(
        {"data": [{"id": "pad", "x": "y" * 70_000}, {"id": "m", "context_length": 5}]}
    )
    assert ss.parse_context_length(big.encode(), "m") == 5


# the evaluator's entry points --------------------------------------------------------------------


def golden(name, corpus="sandbox_runner_v3"):
    return json.loads((FIXTURES / corpus / "golden" / f"{name}.json").read_text())


# A run spec v8 report (v2's shape) states every rule but J13 and J14, rules of v3's shape and
# later, and J15 and J16 (v5's shape).
@pytest.mark.parametrize(
    "corpus,rules",
    [
        (
            "sandbox_runner_v3",
            [rule for rule in ss.RULES if rule not in ("J13", "J14", "J15", "J16")],
        ),
    ],
)
def test_crosscheck_flags_and_check_run_bundle_agree(corpus, rules):
    document = golden("GR-01", corpus)
    view = document["view"]
    bundle = ss.check_run_bundle(view)
    assert bundle["crosscheck"] == ss.crosscheck(view) == document["expected"]["report"]
    assert bundle["flags"] == ss.evidence_flags(view) == document["expected"]["flags"]
    assert bundle["runner"]["state"] == "complete"
    assert set(bundle["sandboxes"]) == set(view["sandboxes"])
    assert all(item["state"] == "complete" for item in bundle["sandboxes"].values())
    assert (
        sorted(
            {rule["id"] for rule in bundle["crosscheck"]["rules"]}, key=ss.RULES.index
        )
        == rules
    )
    assert all(
        rule["result"] in ss.RULE_RESULTS for rule in bundle["crosscheck"]["rules"]
    )


def _flags_and_j6(result):
    report, flags = result["crosscheck"], result["flags"]
    j6 = [r["result"] for r in report["rules"] if r["id"] == "J6"]
    return report["state"], flags["trials"]["t1"]["execution_evidence_complete"], j6


def _completed_response(view):
    return next(
        e["record"]["data"]["response_sha256"]
        for e in view["runner"]["records"]
        if e["record"]["op"] == "model_call"
        and e["record"]["stage"] == "outcome"
        and e["record"]["data"]["status"] == "completed"
    )


def test_check_run_bundle_verifies_the_body_bytes():
    """A bundle is checked on its actual bytes. Without them, or with other bytes
    under an unchanged reference, J6 fails and the evidence is incomplete; ``crosscheck``
    reads the producer's verified availability (``blobs``) instead."""
    view = golden("GT-03")["view"]
    assert _flags_and_j6(ss.check_run_bundle(view)) == ("pass", True, ["pass"])
    assert ss.verified_blobs(view["bodies"]) == view["blobs"]
    no_bytes = {**view, "bodies": {}}
    assert _flags_and_j6(ss.check_run_bundle(no_bytes)) == ("fail", False, ["fail"])
    # J6 passes on the view's stated availability; J8 alone fails, as it reads the models
    # response's bytes for the run's context window.
    stated = ss.crosscheck(no_bytes)["rules"]
    assert [r["result"] for r in stated if r["id"] == "J6"] == ["pass"]
    assert [(r["id"], r["result"]) for r in stated if r["result"] == "fail"] == [("J8", "fail")]
    digest = _completed_response(view)
    other = {**view["bodies"], digest: base64.b64encode(b"other bytes").decode()}
    changed = {**view, "bodies": other}
    assert any(r["sha256"] == digest for r in view["body_refs"])
    assert _flags_and_j6(ss.check_run_bundle(changed)) == ("fail", False, ["fail"])
    padded = {**view["bodies"], digest: view["bodies"][digest] + "!"}
    assert _flags_and_j6(ss.check_run_bundle({**view, "bodies": padded}))[2] == ["fail"]


def test_j6_requires_the_verified_blob_of_every_body_it_names():
    """A reference without its available blob (absent, or another size) fails J6."""
    view = golden("GT-03")["view"]
    digest = _completed_response(view)
    blobs = dict(view["blobs"])
    del blobs[digest]
    report = ss.crosscheck({**view, "blobs": blobs})
    assert [
        (r["id"], r["result"]) for r in report["rules"] if r["result"] == "fail"
    ] == [("J6", "fail")]
    resized = {**view["blobs"], digest: view["blobs"][digest] + 1}
    assert ss.crosscheck({**view, "blobs": resized})["state"] == "fail"
    assert ss.crosscheck({**view, "blobs": {}})["state"] == "fail"


def test_missing_collateral_leaves_the_evidence_incomplete():
    """A sandbox TD without its collateral leaves its trial's and the run's evidence
    incomplete; the runner TD's leaves the run's incomplete. Each is listed in ``missing``
    as ``collateral_not_captured``. No rule fails."""
    view = golden("GT-01")["view"]
    flags = ss.evidence_flags(view)
    assert flags["execution_evidence_complete"] is True and flags["missing"] == []
    (sandbox_id,) = view["sandboxes"]
    sandboxes = {sandbox_id: {**view["sandboxes"][sandbox_id], "collateral": None}}
    no_td = {**view, "sandboxes": sandboxes}
    flags = ss.evidence_flags(no_td)
    assert flags["trials"]["t1"]["execution_evidence_complete"] is False
    assert flags["execution_evidence_complete"] is False
    assert flags["missing"] == [
        {
            "what": "collateral",
            "sandbox_id": sandbox_id,
            "call_id": None,
            "request_id": None,
            "trial_id": "t1",
            "reason": "collateral_not_captured",
        }
    ]
    report = ss.crosscheck(no_td)
    assert report["state"] == "incomplete"
    assert all(rule["result"] != "fail" for rule in report["rules"])
    no_runner = {**view, "runner": {**view["runner"], "collateral": None}}
    flags = ss.evidence_flags(no_runner)
    assert flags["trials"]["t1"]["execution_evidence_complete"] is True
    assert flags["execution_evidence_complete"] is False
    assert [(m["sandbox_id"], m["reason"]) for m in flags["missing"]] == [
        (view["runner"]["sandbox_id"], "collateral_not_captured")
    ]
    malformed = {**view["runner"], "collateral": {"documents_sha256": "x"}}
    assert (
        ss.evidence_flags({**view, "runner": malformed})["execution_evidence_complete"]
        is False
    )


def test_every_body_reference_needs_its_blob_for_completeness():
    """A referenced body no J6 check names (a scoring input) still needs its blob."""
    view = golden("GR-01")["view"]
    digest = hashlib.sha256(b"scoring input").hexdigest()
    ref = {"kind": "scoring_input", "sha256": digest, "bytes": 13}
    referenced = {**view, "body_refs": view["body_refs"] + [ref]}
    assert ss.evidence_flags(referenced)["execution_evidence_complete"] is False
    stored = {**referenced, "blobs": {**view["blobs"], digest: 13}}
    assert ss.evidence_flags(stored)["execution_evidence_complete"] is True


def _models_call(view):
    """The run's own ``models`` lookup: its accept and outcome records."""
    records = [e["record"] for e in view["runner"]["records"]]
    accept = next(
        r for r in records if r["op"] == "model_call" and r["stage"] == "accept"
    )
    outcome = next(
        r
        for r in records
        if r["op"] == "model_call"
        and r["stage"] == "outcome"
        and r["data"]["call_id"] == accept["data"]["call_id"]
    )
    assert accept["data"]["purpose"] == "models" and accept["data"]["trial_id"] is None
    return accept, outcome


def _j6(report):
    return [
        (r["result"], r["trial_id"], r["first_mismatch"])
        for r in report["rules"]
        if r["id"] == "J6"
    ]


@pytest.mark.parametrize("omit_reference", [False, True])
@pytest.mark.parametrize("kind", ["model_request", "model_response"])
def test_a_run_with_no_trial_needs_its_model_bodies(kind, omit_reference):
    """GR-06 is cancelled after its ``models`` lookup, before any trial. J6 is
    evaluated for the run (``trial_id`` null), and the run's completeness derives the bodies
    from the verified ``model_call`` records: a missing body fails J6 and leaves the evidence
    incomplete, whether or not its reference is still supplied."""
    view = golden("GR-06")["view"]
    bundle = ss.check_run_bundle(view)
    assert bundle["runner"]["state"] == "complete"
    assert bundle["runner"]["content_failures"] == []
    assert bundle["crosscheck"]["state"] == "pass"
    assert _j6(bundle["crosscheck"]) == [("pass", None, None)]
    assert bundle["flags"]["trials"] == {}
    assert bundle["flags"]["execution_evidence_complete"] is True
    accept, outcome = _models_call(view)
    record = accept if kind == "model_request" else outcome
    digest = record["data"]["request_sha256" if record is accept else "response_sha256"]
    at = {
        "sandbox_id": view["runner"]["sandbox_id"],
        "seq": record["seq"],
        "call_id": accept["data"]["call_id"],
    }
    refs = [
        r
        for r in view["body_refs"]
        if not (omit_reference and (r["kind"], r["sha256"]) == (kind, digest))
    ]
    assert len(refs) == len(view["body_refs"]) - omit_reference
    gone = {
        **view,
        "body_refs": refs,
        "bodies": {k: v for k, v in view["bodies"].items() if k != digest},
        "blobs": {k: v for k, v in view["blobs"].items() if k != digest},
    }
    # J8 re-reads the models response for run_limits, so it fails too without those bytes.
    failing = ["J6"] if kind == "model_request" else ["J6", "J8"]
    bundle = ss.check_run_bundle(gone)
    for report, flags in (
        (ss.crosscheck(gone), ss.evidence_flags(gone)),
        (bundle["crosscheck"], bundle["flags"]),
    ):
        assert report["state"] == "fail"
        assert _j6(report) == [("fail", None, at)]
        assert [r["id"] for r in report["rules"] if r["result"] == "fail"] == failing
        assert flags["execution_evidence_complete"] is False


def test_a_withheld_metadata_response_is_missing_with_no_trial():
    """GR-07's ``models`` response is withheld, the run writes a null input
    limit and finishes ``model_context_unknown`` without a trial. J6 holds for the run, the
    run's evidence is incomplete and ``missing`` lists the response with ``trial_id`` null.
    """
    view = golden("GR-07")["view"]
    accept, outcome = _models_call(view)
    assert outcome["data"]["withheld"] == "secret_in_body"
    assert view["manifest"]["stopped"] == "model_context_unknown"
    assert view["manifest"]["limits"]["max_input_tokens"] is None
    bundle = ss.check_run_bundle(view)
    assert bundle["runner"]["state"] == "complete"
    assert bundle["runner"]["content_failures"] == []
    report, flags = bundle["crosscheck"], bundle["flags"]
    assert report == ss.crosscheck(view) and flags == ss.evidence_flags(view)
    assert report["state"] == "incomplete"
    assert [r for r in report["rules"] if r["result"] == "fail"] == []
    assert _j6(report) == [("pass", None, None)]
    assert flags["trials"] == {}
    assert flags["execution_evidence_complete"] is False
    assert flags["missing"] == [
        {
            "what": "model_response",
            "sandbox_id": view["runner"]["sandbox_id"],
            "call_id": accept["data"]["call_id"],
            "request_id": None,
            "trial_id": None,
            "reason": "response_withheld",
        }
    ]


def test_crosscheck_is_pure():
    view = golden("GT-01")["view"]
    before = copy.deepcopy(view)
    ss.crosscheck(view)
    assert view == before


def test_crosscheck_refuses_a_view_of_another_schema():
    view = golden("GR-01")["view"]
    with pytest.raises(ss.SessionError):
        ss.crosscheck({**view, "schema": "chutes.sandbox-crosscheck-view.v0"})
    with pytest.raises(ss.SessionError):
        ss.crosscheck([])


def test_an_unadmitted_runner_fails_j1_for_every_trial():
    view = golden("GR-02")["view"]
    report = ss.crosscheck({**view, "runner": {**view["runner"], "admitted": False}})
    assert report["state"] == "fail"
    assert {
        r["trial_id"]
        for r in report["rules"]
        if r["id"] == "J1" and r["result"] == "fail"
    } == {"ta", "tb"}


def test_a_runner_chain_still_open_is_pending():
    view = golden("GR-01")["view"]
    records = view["runner"]["records"]
    cut = next(i for i, e in enumerate(records) if e["record"]["op"] == "run_finish")
    partial = {
        **view,
        "runner": {**view["runner"], "records": records[:cut]},
        "manifest": None,
    }
    report = ss.crosscheck(partial)
    assert report["state"] == "pending"
    assert all(rule["result"] != "fail" for rule in report["rules"])
    flags = ss.evidence_flags(partial)
    assert flags["runner_chain_complete"] is False
    assert flags["missing"][-1]["reason"] == "runner_chain_incomplete"


def test_a_withheld_response_leaves_the_trial_incomplete_and_fails_j6_only_for_completed():
    from sandbox_runner_scenarios import Scenario

    def build(cls):
        sc = Scenario("withheld")
        sc.start()
        t = sc.trial("t1")
        t.open()
        agent = t.create("agent")
        t.bind(agent)
        call_id = t.chat(({"status": "open"},))[0]
        sc.runner.outcome(
            "model_call",
            {
                "call_id": call_id,
                "status": "completed",
                "http_status": 200,
                "response_received": True,
                "response_sha256": H,
                "response_bytes": 10,
                "withheld": "body_too_large",
                "delivered": None,
                "usage": {
                    "prompt_tokens": 1,
                    "completion_tokens": 1,
                    "total_tokens": 2,
                },
                "tls_peer_spki_sha256": H,
                "error_code": None,
            },
        )
        t.delete(agent)
        t.result(cls, 0 if cls == "failed" else 1_000_000)
        sc.finish()
        return sc.view()

    failed = build("failed")
    report, flags = ss.crosscheck(failed), ss.evidence_flags(failed)
    assert report["state"] == "incomplete"
    assert flags["trials"]["t1"]["execution_evidence_complete"] is False
    assert flags["missing"][0]["reason"] == "response_withheld"
    completed = ss.crosscheck(build("completed"))
    assert {
        (r["id"], r["result"]) for r in completed["rules"] if r["result"] == "fail"
    } == {("J6", "fail")}


def _retry_after(first_attempt):
    from sandbox_runner_scenarios import Scenario

    sc = Scenario("j10")
    sc.start()
    first = sc.trial("a1", attempt=1)
    first.open()
    first_attempt(first)
    first.result("platform_fault", None)
    second = sc.trial("a2", attempt=2)
    second.open()
    agent = second.create("agent")
    second.bind(agent)
    second.exec(agent, ["bash", "/tests/test.sh"], b"PASS\n")
    second.delete(agent)
    second.result("completed", 1_000_000)
    sc.finish()
    report = ss.crosscheck(sc.view())
    return {r["trial_id"]: r for r in report["rules"] if r["id"] == "J10"}, report


def test_j10_fails_when_attempt_1_started_the_candidate():
    def started(trial):
        agent = trial.create("agent")
        trial.bind(agent)
        trial.exec(agent, ["bash", "-c", "ls"], b"x\n")
        trial.delete(agent)

    rules, report = _retry_after(started)
    assert rules["a2"]["result"] == "fail" and rules["a1"]["result"] == "not_applicable"
    assert rules["a2"]["first_mismatch"]["seq"] is not None
    assert report["state"] == "fail"


def test_j10_fails_when_attempt_1_made_a_chat_call():
    def chatted(trial):
        trial.chat()

    rules, _ = _retry_after(chatted)
    assert rules["a2"]["result"] == "fail"
    assert rules["a2"]["first_mismatch"]["call_id"] is not None


def test_j10_passes_after_a_refused_create():
    def refused(trial):
        trial.create("agent", answers=("capacity",), start="unallocated")

    rules, report = _retry_after(refused)
    assert rules["a2"]["result"] == "pass"
    assert report["state"] == "pass"

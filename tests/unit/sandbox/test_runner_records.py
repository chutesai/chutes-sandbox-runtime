"""Record v2 and the runner record kinds.

``validate_record_v2(record, session=..., mode="intake")`` checks the envelope, schema v2, the kind
and stage enums, the observer and the ``call_id`` form only; ``mode="full"`` adds
``validate_runner_record`` for runner records and v1's per-op rules plus the v2 deltas for sandboxd-
and egress-observed records. v1's ``validate_record`` is unchanged. Function-based tests only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"
V2 = json.loads((FIXTURES / "sandbox_session_v2_runner.json").read_text("ascii"))
SESSION = {item["name"]: item for item in V2["sessions"]}["runner_model_run"]["session"]
SID = SESSION["sandbox_id"]
OTHER = "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918"
H = hashlib.sha256(b"x").hexdigest()
H2 = hashlib.sha256(b"y").hexdigest()


def record(
    kind, stage, data, *, observer="runner", request_id=None, caller_kind=None, **over
):
    value = {
        "schema": ss.RECORD_SCHEMA_V2,
        "sandbox_id": SID,
        "session_sha256": ss.session_sha256(SESSION),
        "seq": 7,
        "prev_sha256": H,
        "op": kind,
        "stage": stage,
        "request_id": request_id,
        "caller_kind": caller_kind,
        "egress_phase": "agent",
        "egress_revision": 1,
        "candidate_started": True,
        "observer": observer,
        "mono_start_ns": 5_000_000_000,
        "mono_end_ns": 5_000_000_500,
        "wall_time": "2026-10-08T12:00:07.000000Z",
        "data": data,
    }
    value.update(over)
    return value


def create_params(role="agent"):
    return {
        "image": {"build_ref": H},
        "run": {"run_id": "run-7f3e", "trial_id": "trial-1", "role": role},
        "lifetime_seconds": 7200,
        "process": ss.process_summary(None, "/work", {"LANG": "C.UTF-8"}),
        "plan_sha256": H2,
    }


VALID = {
    "run_open": (
        "event",
        {
            "run_id": "run-7f3e",
            "run_spec_sha256": H,
            "runner_version": {"version": "0.4.0", "commit": "a" * 40},
            "harness": "harbor",
            "agent": "terminus-2",
            "provider": "chutes",
            "model": "moonshotai/Kimi-K2.6-TEE",
            "claim": {"sent_ns": 1_000, "received_ns": 2_000},
        },
    ),
    "run_limits": (
        "event",
        {
            "max_input_tokens": 262144,
            "max_output_tokens": 16384,
            "source_call_id": "m-1",
        },
    ),
    "trial_open": (
        "event",
        {
            "trial_id": "trial-1",
            "task_id": "terminal-bench/regex-log",
            "attempt": 1,
            "set_id": "terminal_bench_2",
            "grading_mode": "shared",
        },
    ),
    "sandbox_call/accept": (
        "accept",
        {
            "call_id": "c-1",
            "trial_id": "trial-1",
            "sandbox_id": OTHER,
            "op": "exec",
            "request_id": "exec:e1",
            "params": {
                "exec_id": "e1",
                "argv": None,
                "cwd": None,
                "user": None,
                "env_names": [],
                "env_sha256": ss.env_sha256({}),
                "timeout_seconds": 60,
            },
            "body": None,
        },
    ),
    "sandbox_call/outcome": (
        "outcome",
        {
            "call_id": "c-1",
            "status": "completed",
            "http_status": 200,
            "error": None,
            "td": None,
            "sandbox_id": None,
            "records": None,
            "result_sha256": H,
            "raw": None,
        },
    ),
    "sandbox_bound": (
        "event",
        {
            "trial_id": "trial-1",
            "sandbox_id": OTHER,
            "role": "agent",
            "caller_kind": "runner",
            "session_sha256": H,
            "image": {
                "kind": "build",
                "repository": "sandbox/tasks/terminal-bench/regex-log",
                "manifest_digest": "sha256:" + H,
                "build_record_sha256": H2,
            },
            "plan_sha256": H2,
        },
    ),
    "sandbox_unadmitted": (
        "event",
        {
            "trial_id": "trial-1",
            "sandbox_id": OTHER,
            "reason": "not_running",
            "observed_state": "failed",
            "error_code": "image_pull_failed",
        },
    ),
    "model_call/accept": (
        "accept",
        {
            "call_id": "m-2",
            "purpose": "chat",
            "method": "POST",
            "logical_call_id": "l-1",
            "wire_attempt": 1,
            "trial_id": "trial-1",
            "attempt": 1,
            "provider": "chutes",
            "url": "https://llm.chutes.ai/v1/chat/completions",
            "request_sha256": H,
            "request_bytes": 812,
            "reserved": {"requests": 1, "tokens": 20000},
        },
    ),
    "model_call/outcome": (
        "outcome",
        {
            "call_id": "m-2",
            "status": "completed",
            "http_status": 200,
            "response_received": True,
            "response_sha256": H2,
            "response_bytes": 1024,
            "withheld": None,
            "delivered": None,
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 20,
                "total_tokens": 120,
            },
            "tls_peer_spki_sha256": H,
            "error_code": None,
        },
    ),
    "trial_latch": (
        "event",
        {
            "trial_id": "trial-1",
            "reason": "budget",
            "logical_call_id": "l-1",
            "sandbox_id": None,
        },
    ),
    "run_call/accept": (
        "accept",
        {"call_id": "r-1", "route": "result", "trial_id": "trial-1", "body_sha256": H},
    ),
    "run_call/outcome": (
        "outcome",
        {"call_id": "r-1", "status": "completed", "http_status": 200},
    ),
    "trial_result": (
        "event",
        {
            "trial_id": "trial-1",
            "attempt": 1,
            "result_sha256": H,
            "class": "platform_fault",
            "reward_micros": None,
            "detail_codes": ["run_deadline"],
        },
    ),
    "run_deadline": (
        "event",
        {
            "source": "api_signal",
            "elapsed_seconds": 3610,
            "cut_ns": 3_611_000_000_000,
            "signal_received_ns": 3_610_500_000_000,
            "in_flight": ["trial-1", "trial-2"],
        },
    ),
    "run_finish": (
        "event",
        {"run_id": "run-7f3e", "status": "failed", "manifest_sha256": H},
    ),
}
VALID["sandbox_call/accept"][1]["params"]["argv"] = ss.argv_view(
    ["bash", "-c", "echo hi"]
)


def valid(name):
    stage, data = VALID[name]
    return record(name.split("/")[0], stage, copy.deepcopy(data))


@pytest.mark.parametrize("name", sorted(VALID))
def test_each_runner_kind_has_a_valid_record(name):
    value = valid(name)
    assert ss.validate_runner_record(value) is value
    for mode in ("intake", "full"):
        assert ss.validate_record_v2(value, session=SESSION, mode=mode) is value


def test_the_runner_kind_table_is_the_frozen_d0_list():
    assert ss.RUNNER_KINDS == (
        "run_open",
        "run_limits",
        "trial_open",
        "sandbox_call",
        "sandbox_bound",
        "sandbox_unadmitted",
        "model_call",
        "trial_latch",
        "run_call",
        "trial_result",
        "run_deadline",
        "run_finish",
    )
    covered = {name.split("/")[0] for name in VALID}
    assert covered == set(ss.RUNNER_KINDS)
    for (kind, stage), keys in ss.RUNNER_DATA_KEYS.items():
        assert stage in ss.RUNNER_KIND_STAGES[kind]
        name = kind if ss.RUNNER_KIND_STAGES[kind] == ("event",) else f"{kind}/{stage}"
        assert sorted(VALID[name][1]) == sorted(keys), name


@pytest.mark.parametrize("name", sorted(VALID))
def test_every_runner_kind_refuses_an_unknown_and_a_missing_key(name):
    extra = valid(name)
    extra["data"]["extra"] = None
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(extra)
    missing = valid(name)
    missing["data"].pop(sorted(missing["data"])[0])
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(missing)


def _bad(name, **changes):
    value = valid(name)
    for key, item in changes.items():
        value["data"][key] = item
    return value


INVALID = [
    (
        "raw_argv_list",
        _bad(
            "sandbox_call/accept",
            params={
                **VALID["sandbox_call/accept"][1]["params"],
                "argv": ["bash", "-c", "echo hi"],
            },
        ),
    ),
    (
        "argv_view_missing_count",
        _bad(
            "sandbox_call/accept",
            params={
                **VALID["sandbox_call/accept"][1]["params"],
                "argv": {"argv_sha256": H, "argv_bytes": 3},
            },
        ),
    ),
    (
        "exec_request_id_names_another_exec",
        _bad("sandbox_call/accept", request_id="exec:e2"),
    ),
    ("exec_with_a_body", _bad("sandbox_call/accept", body={"sha256": H, "bytes": 1})),
    ("unknown_op", _bad("sandbox_call/accept", op="format_disk")),
    (
        "outcome_completed_without_digest",
        _bad("sandbox_call/outcome", result_sha256=None),
    ),
    (
        "outcome_failed_without_records",
        _bad(
            "sandbox_call/outcome",
            status="failed",
            result_sha256=None,
            error={"code": "file_not_found", "disposition": "td_failed"},
            td={"status": "failed", "error_code": "file_not_found"},
        ),
    ),
    (
        "outcome_refused_with_records",
        _bad(
            "sandbox_call/outcome",
            status="refused",
            result_sha256=None,
            error={"code": "forbidden", "disposition": "not_forwarded"},
            records={"accept_seq": 3, "outcome_seq": None},
        ),
    ),
    (
        "outcome_unknown_disposition",
        _bad(
            "sandbox_call/outcome",
            status="outcome_unknown",
            result_sha256=None,
            error={"code": "transcript_unavailable", "disposition": "maybe"},
        ),
    ),
    (
        "outcome_raw_with_error",
        _bad(
            "sandbox_call/outcome",
            status="outcome_unknown",
            result_sha256=None,
            error={"code": "transcript_unavailable", "disposition": "unverified"},
            raw={"sha256": H, "bytes": 9},
        ),
    ),
    ("run_deadline_unknown_source", _bad("run_deadline", source="watchdog")),
    ("run_deadline_negative_elapsed", _bad("run_deadline", elapsed_seconds=-1)),
    ("run_deadline_in_flight_not_a_list", _bad("run_deadline", in_flight="trial-1")),
    (
        "run_deadline_runner_clock_with_signal",
        _bad("run_deadline", source="runner_clock"),
    ),
    (
        "trial_result_detail_codes_not_a_list",
        _bad("trial_result", detail_codes="run_deadline"),
    ),
    ("trial_result_unknown_class", _bad("trial_result", **{"class": "skipped"})),
    (
        "model_call_models_with_a_trial",
        _bad("model_call/accept", purpose="models", method="GET"),
    ),
    (
        "model_call_http_url",
        _bad("model_call/accept", url="http://llm.chutes.ai/v1/chat/completions"),
    ),
    (
        "model_call_outcome_received_without_size",
        _bad("model_call/outcome", response_bytes=None),
    ),
    (
        "model_call_outcome_not_received_with_usage",
        _bad(
            "model_call/outcome",
            response_received=False,
            http_status=None,
            response_sha256=None,
            response_bytes=None,
            status="outcome_unknown",
            error_code="timeout",
        ),
    ),
    ("run_open_without_claim", _bad("run_open", claim={"sent_ns": 1})),
    ("run_open_unknown_agent", _bad("run_open", agent="claude-code")),
    (
        "sandbox_bound_unknown_identity_kind",
        _bad(
            "sandbox_bound",
            image={
                "kind": "pull",
                "repository": "sandbox/x",
                "manifest_digest": "sha256:" + H,
            },
        ),
    ),
    ("sandbox_unadmitted_unknown_reason", _bad("sandbox_unadmitted", reason="bored")),
    ("run_call_finish_with_a_trial", _bad("run_call/accept", route="finish")),
    ("trial_latch_unknown_reason", _bad("trial_latch", reason="tired")),
]


@pytest.mark.parametrize("name,value", INVALID, ids=[name for name, _ in INVALID])
def test_invalid_runner_records_are_refused_by_full_but_pass_intake(name, value):
    """``mode="intake"`` passes content-invalid runner records that ``mode="full"`` refuses
    (sandboxd's intake checks no content)."""
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(value)
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(value, session=SESSION, mode="full")
    assert ss.validate_record_v2(value, session=SESSION, mode="intake") is value


def test_a_float_anywhere_is_refused_even_at_intake():
    """A record that has no canonical JSON cannot be signed; intake refuses it."""
    value = _bad("run_deadline", elapsed_seconds=3610.5)
    with pytest.raises(ss.SessionError, match="integers only"):
        ss.validate_record_v2(value, session=SESSION, mode="intake")
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(value, session=SESSION, mode="full")


def test_create_and_delete_accepts():
    create = valid("sandbox_call/accept")
    create["data"].update(
        {
            "sandbox_id": None,
            "op": "create",
            "request_id": "create:" + "0" * 32,
            "params": create_params(),
        }
    )
    ss.validate_runner_record(create)
    bad = copy.deepcopy(create)
    bad["data"]["request_id"] = "create:" + "0" * 31
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(bad)
    bad = copy.deepcopy(create)
    bad["data"]["params"]["process"]["env"] = {"SECRET": "value"}
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(bad)
    delete = valid("sandbox_call/accept")
    delete["data"].update(
        {
            "op": "delete",
            "request_id": f"close:{OTHER}",
            "params": {"reason": "deleted"},
        }
    )
    ss.validate_runner_record(delete)
    delete["data"]["request_id"] = f"close:{SID}"
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(delete)


def test_upload_and_tar_get_accepts_use_digest_forms():
    upload = valid("sandbox_call/accept")
    upload["data"].update(
        {
            "op": "file_put",
            "request_id": "key:" + H,
            "params": {"path": "/work/verify.py", "mode": 420},
            "body": {"sha256": H2, "bytes": 1234},
        }
    )
    ss.validate_runner_record(upload)
    upload["data"]["body"] = None
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(upload)
    tar_get = valid("sandbox_call/accept")
    tar_get["data"].update(
        {
            "op": "tar_get",
            "request_id": "key:" + H,
            "params": {"path": "/logs", "exclude": ss.exclude_view(["*.tmp"])},
        }
    )
    ss.validate_runner_record(tar_get)
    tar_get["data"]["params"]["exclude"] = ["*.tmp"]
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(tar_get)
    op_uuid = valid("sandbox_call/accept")
    op_uuid["data"].update(
        {
            "op": "stat",
            "request_id": "op:0b5e1a2c-3d4e-4f60-8a7b-9c0d1e2f3a4b",
            "params": {"path": "/work"},
        }
    )
    with pytest.raises(ss.SessionError, match="key:<64 hex>"):
        ss.validate_runner_record(op_uuid)


def test_a_paste_exec_accept_fits_under_one_kib():
    """The Terminus-2 paste exec of a full 65,536-character chunk in digest form."""
    chunk = "QUJD" * 16384
    argv = [
        "bash",
        "-c",
        f"printf %s {chunk} | base64 -d > /tmp/.harbor-tmux-paste-{'a' * 32}",
    ]
    value = valid("sandbox_call/accept")
    value["data"]["params"]["argv"] = ss.argv_view(argv)
    ss.validate_runner_record(value)
    assert len(ss.canonical(value)) < 1024
    assert value["data"]["params"]["argv"]["argv_count"] == 3


@pytest.mark.parametrize(
    "change",
    [
        {"schema": ss.RECORD_SCHEMA},
        {"sandbox_id": OTHER},
        {"observer": "agent"},
        {"stage": "accept"},
        {"op": "run_close"},
        {"request_id": "key:" + H},
        {"caller_kind": "runner"},
        {"mono_end_ns": 1},
        {"wall_time": "yesterday"},
        {"data": []},
    ],
    ids=lambda change: next(iter(change)),
)
def test_intake_refuses_envelope_errors(change):
    value = valid("trial_open")
    value.update(change)
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(value, session=SESSION, mode="intake")


def test_intake_checks_the_call_id_form_on_accepts_and_outcomes():
    value = valid("run_call/accept")
    value["data"]["call_id"] = "c" * 65
    with pytest.raises(ss.SessionError, match="call_id"):
        ss.validate_record_v2(value, session=SESSION, mode="intake")
    value["data"]["call_id"] = 7
    with pytest.raises(ss.SessionError, match="call_id"):
        ss.validate_record_v2(value, session=SESSION, mode="intake")
    value["data"]["call_id"] = "c" * 64
    ss.validate_record_v2(value, session=SESSION, mode="intake")


def test_the_mode_is_intake_or_full():
    with pytest.raises(ss.SessionError, match="mode"):
        ss.validate_record_v2(valid("trial_open"), session=SESSION, mode="partial")


def test_v1_validate_record_refuses_v2_records():
    with pytest.raises(ss.SessionError):
        ss.validate_record(valid("trial_open"))


# --- sandboxd- and egress-observed records of a v2 chain ---------------------------


def begin_accept(**data):
    value = {
        "if_session_sha256": ss.session_sha256(SESSION),
        "release_sha256": H,
        "provider": "chutes",
        "key_generation": 1,
    }
    value.update(data)
    return record(
        "begin",
        "accept",
        value,
        observer="sandboxd",
        request_id=f"begin:{SID}",
        caller_kind="service",
        egress_phase="bootstrap",
        egress_revision=0,
        candidate_started=False,
    )


def test_the_v2_begin_accept_carries_the_release_digest_and_no_key():
    ss.validate_record_v2(begin_accept(), session=SESSION, mode="full")
    ss.validate_record_v2(
        begin_accept(provider=None, key_generation=None), session=SESSION, mode="full"
    )
    for bad in (
        begin_accept(release_sha256=None),
        begin_accept(provider="unknown-provider"),
        begin_accept(key_generation=0),
        begin_accept(provider_key="sk-canary"),
    ):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v2(bad, session=SESSION, mode="full")
    v1_shape = begin_accept()
    v1_shape["data"] = {"if_session_sha256": v1_shape["data"]["if_session_sha256"]}
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(v1_shape, session=SESSION, mode="full")


def close_accept(reason, *, self_close):
    return record(
        "close",
        "accept",
        {"reason": reason},
        observer="sandboxd",
        request_id=f"{'self' if self_close else 'close'}:{SID}",
        caller_kind=None if self_close else "service",
    )


def test_runner_exited_is_a_v2_self_close_reason_only():
    ss.validate_record_v2(
        close_accept("runner_exited", self_close=True), session=SESSION, mode="full"
    )
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(
            close_accept("runner_exited", self_close=False),
            session=SESSION,
            mode="full",
        )
    ss.validate_record_v2(
        close_accept("deleted", self_close=False), session=SESSION, mode="full"
    )
    outcome = close_accept("runner_exited", self_close=True)
    outcome["stage"] = "outcome"
    outcome["data"] = {
        "status": "completed",
        "records": 9,
        "head_sha256": H,
        "unknown_outcomes": 0,
        "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
        "egress": {"accepted": 1, "denied_total": 0, "udp_drops": 0, "icmp_drops": 0},
        "reason": "runner_exited",
    }
    ss.validate_record_v2(outcome, session=SESSION, mode="full")
    v1_record = dict(outcome, schema=ss.RECORD_SCHEMA)
    with pytest.raises(ss.SessionError):
        ss.validate_record(v1_record)


def test_runner_exit_record():
    value = record(
        "runner_exit",
        "event",
        {"exit_code": 0, "oom_kill": False, "cause": "exited"},
        observer="sandboxd",
    )
    ss.validate_record_v2(value, session=SESSION, mode="full")
    killed = copy.deepcopy(value)
    killed["data"] = {"exit_code": None, "oom_kill": True, "cause": "close"}
    ss.validate_record_v2(killed, session=SESSION, mode="full")
    for bad in (
        {"exit_code": 0, "oom_kill": False, "cause": "crashed"},
        {"exit_code": 0, "cause": "close"},
    ):
        broken = copy.deepcopy(value)
        broken["data"] = bad
        with pytest.raises(ss.SessionError):
            ss.validate_record_v2(broken, session=SESSION, mode="full")
    runner_observed = copy.deepcopy(value)
    runner_observed["observer"] = "runner"
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(runner_observed, session=SESSION, mode="intake")


@pytest.mark.parametrize("kind", ss.RUNNER_CALL_KINDS)
@pytest.mark.parametrize("cause", ss.SETTLEMENT_CAUSES)
def test_the_be03_settlement_form_for_each_call_kind(kind, cause):
    value = record(
        kind,
        "outcome",
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": cause,
        },
        observer="sandboxd",
    )
    assert ss.is_settlement(value)
    for mode in ("intake", "full"):
        ss.validate_record_v2(value, session=SESSION, mode=mode)
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(value)


@pytest.mark.parametrize(
    "data",
    [
        {
            "call_id": "c-9",
            "status": "completed",
            "settled_by": "sandboxd",
            "cause": "close",
        },
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "runner",
            "cause": "close",
        },
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": "power",
        },
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": "close",
            "http_status": 504,
        },
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": "close",
            "usage": None,
        },
        {
            "call_id": "c-9",
            "status": "completed",
            "settled_by": "sandboxd",
            "cause": "close",
            "http_status": 200,
        },
        {"call_id": "c-9", "status": "outcome_unknown", "settled_by": "sandboxd"},
        {"call_id": "c-9", "status": "outcome_unknown", "cause": "close"},
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": "close",
            "sandbox_id": "11111111-1111-4111-8111-111111111111",
        },
    ],
)
@pytest.mark.parametrize("kind", ss.RUNNER_CALL_KINDS)
@pytest.mark.parametrize("mode", ["intake", "full"])
def test_the_settlement_form_is_closed(data, kind, mode):
    """sandboxd's settlement form is checked in both modes (the intake is
    content-blind for runner-observed records only)."""
    value = record(kind, "outcome", data, observer="sandboxd")
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(value, session=SESSION, mode=mode)


def test_only_sandboxd_settles_and_never_with_an_accept():
    accept = record("sandbox_call", "accept", {"call_id": "c-9"}, observer="sandboxd")
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(accept, session=SESSION, mode="intake")
    by_egress = record(
        "run_call",
        "outcome",
        {
            "call_id": "c-9",
            "status": "outcome_unknown",
            "settled_by": "sandboxd",
            "cause": "close",
        },
        observer="egress",
    )
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(by_egress, session=SESSION, mode="intake")


def relay(dest, **data):
    value = {"conn_id": 3, "route": "api", "dest": dest, "phase": "agent"}
    value.update(data)
    return record("egress_accept", "accept", value, observer="egress")


def test_relay_records_name_exactly_the_session_endpoint():
    ss.validate_record_v2(relay("198.51.100.10:9443"), session=SESSION, mode="full")
    for bad in (
        relay("198.51.100.11:9443"),
        relay("198.51.100.10:443"),
        relay("198.51.100.10:9443", route="provider"),
        relay("198.51.100.10:9443", phase="closed"),
    ):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v2(bad, session=SESSION, mode="full")
    with pytest.raises(ss.SessionError):
        ss.validate_record(dict(relay("198.51.100.10:9443"), schema=ss.RECORD_SCHEMA))


def test_be14_full_mode_refuses_malformed_platform_records():
    """In role runner the sequencer validates sandboxd and egress records with
    ``mode="full"``: a malformed one is refused there, though intake would pass it."""
    malformed = record(
        "egress_health",
        "outcome",
        {"restarts": -1, "dot_failures": 0, "fenced": False},
        observer="egress",
    )
    assert ss.validate_record_v2(malformed, session=SESSION, mode="intake") is malformed
    with pytest.raises(ss.SessionError):
        ss.validate_record_v2(malformed, session=SESSION, mode="full")
    broker = record(
        "egress_accept",
        "accept",
        {
            "conn_id": 4,
            "phase": "agent",
            "name": "llm.chutes.ai",
            "port": 443,
            "rule_index": 0,
            "authority": "llm.chutes.ai",
            "dialled_address": "203.0.113.7",
        },
        observer="egress",
    )
    ss.validate_record_v2(broker, session=SESSION, mode="full")


def test_a_runner_td_serves_no_data_operation_records():
    exec_accept = record(
        "exec",
        "accept",
        {
            "exec_id": "e1",
            "argv": ["id"],
            "cwd": None,
            "user": None,
            "env_names": [],
            "env_sha256": ss.env_sha256({}),
            "timeout_seconds": 5,
        },
        observer="sandboxd",
        request_id="exec:e1",
        caller_kind="service",
    )
    with pytest.raises(ss.SessionError, match="not a sandboxd kind"):
        ss.validate_record_v2(exec_accept, session=SESSION, mode="intake")

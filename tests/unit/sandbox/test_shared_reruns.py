"""J2 over a variant chain's ``exec`` (``via``), in-run re-runs (run spec v5's
``trial_rerun_rule``, the class table, the caps and J10's form under it) and the record attempts.

Every item and model reply here is synthetic.
"""

from __future__ import annotations

import copy
import hashlib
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

import sandbox_gvisor_vectors as w3  # noqa: E402
import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

H = "ab" * 32
ITEM = "item-0001"
RUN_MODEL = "example/run-model"
LATCHED = "the model gate latched: "
UNAVAILABLE = "model_attestation_unavailable; no listed instance is attested with an unused nonce"


@pytest.fixture(autouse=True)
def nv_attest():
    yield


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- names ------------------------------------------------------------------------------------


def test_the_rerun_names():
    assert ss.TRIAL_RERUN_RULE == "in_run_provider_v1"
    assert ss.TRIAL_RERUN_RULES == ("in_run_provider_v1",)
    assert (ss.TRIAL_PROVIDER_RERUNS, ss.TRIAL_LATENCY_RERUNS) == (3, 1)
    assert ss.MAX_TRIAL_ATTEMPT == 5
    assert ss.TRIAL_ATTEMPTS == (1, 2, 3, 4, 5)
    assert ss.TRIAL_RERUN_BACKOFF_SECONDS == (60, 300, 900)
    assert ss.TRIAL_RERUN_KINDS == ("provider", "provider_latency")
    assert ss.TRIAL_NOT_SCORED_CAUSES == (
        "model_unavailable",
        "provider_overloaded",
        "provider_error",
        "billing",
        "attestation_failed",
        "platform_fault",
    )
    assert ss.TRIAL_PROVIDER_CAUSES == ss.TRIAL_NOT_SCORED_CAUSES[:3]
    assert ss.RUN_SPEC_V5_REFUSALS[-1] == "trial_rerun_mismatch"
    assert [ss.trial_rerun_backoff(n) for n in (0, 1, 2, 3, 9)] == [60, 300, 900, 900, 900]


# --- J2: a variant exec's ``via`` ---------------------------------------------------------------


EXEC_REQUEST = {
    "argv": ["sh", "-c", "id && pwd"],
    "cwd": "/sandbox",
    "env": {"HOME": "/tmp/home"},
    "exec_id": "e-1",
    "timeout_seconds": 60,
}


def _exec_accept(schema, **extra):
    data = {**ss.accept_data("exec", EXEC_REQUEST), **extra}
    return {
        "schema": schema,
        "op": "exec",
        "stage": "accept",
        "request_id": "exec:e-1",
        "caller_kind": "runner",
        "data": data,
    }


def _exec_class():
    return {
        "op": "exec",
        "request_id": "exec:e-1",
        "params": ss.params_view("exec", ss.accept_data("exec", EXEC_REQUEST)),
    }


@pytest.mark.parametrize("via", ["openshell", "grader"])
def test_j2_compares_a_variant_exec_without_its_via(via):
    record = _exec_accept(ss.RECORD_SCHEMA_V5, via=via)
    assert ss._request_equal(record, _exec_class())


def test_j2_still_holds_every_other_field_of_a_variant_exec():
    record = _exec_accept(ss.RECORD_SCHEMA_V5, via="openshell")
    record["data"]["cwd"] = "/elsewhere"
    assert not ss._request_equal(record, _exec_class())


@pytest.mark.parametrize("schema", [ss.RECORD_SCHEMA_V4, ss.RECORD_SCHEMA_V3, None])
def test_j2_refuses_a_via_on_a_standard_exec(schema):
    record = _exec_accept(schema, via="openshell")
    if schema is None:
        record.pop("schema")
    assert not ss._request_equal(record, _exec_class())
    record["data"].pop("via")
    assert ss._request_equal(record, _exec_class())


@pytest.mark.parametrize("via", [None, "openshell", "grader", "runtime"])
def test_a_gvisor_chains_record_v5_exec_takes_no_via(via):
    # J2 drops ``via`` from every record v5 exec, so the chain rules hold it: a variant chain's by
    # ``_exec_v5_ok``, a gVisor chain's (record v5 too) by the exec accept's exact keys
    # (``_accept_data_ok``), which refuse a ``via``.
    label = f"wave6/gvisor-via/{via}"
    m = w3.MemberV2(label, "tdx")
    built = w3.gvisor_session(m, 0, "small", label=f"{label}/s")
    t = w3.chain(built, m.open_slot(built))
    owner = built["session"]["caller_kind"]
    t.open()
    t.health()
    t.begin()
    prev = t.prev
    accept = t.exec_accept(caller=owner)
    assert accept["schema"] == ss.RECORD_SCHEMA_V5
    if via is not None:
        # The same accept with a ``via``, signed in its place.
        t.entries.pop()
        t.prev = prev
        t.add(
            "exec",
            "accept",
            {**accept["data"], "via": via},
            request_id=accept["request_id"],
            caller_kind=owner,
        )
    t.exec_outcome(caller=owner)
    v4.close_path(t, m.head())
    result = w3.check(built, w3.entries(t))
    if via is None:
        assert result["state"] == "complete", result
    else:
        assert result["failure"] == "schema", result
        assert "keys" in result["detail"] and "via" in result["detail"], result


def test_j2_drops_via_only_from_an_exec():
    request = {"path": "/sandbox/a"}
    record = {
        "schema": ss.RECORD_SCHEMA_V5,
        "op": "file_get",
        "stage": "accept",
        "request_id": "key:" + "a" * 64,
        "caller_kind": "runner",
        "data": {**ss.accept_data("file_get", request), "via": "openshell"},
    }
    cls = {
        "op": "file_get",
        "request_id": record["request_id"],
        "params": ss.params_view("file_get", ss.accept_data("file_get", request)),
    }
    assert not ss._request_equal(record, cls)


# --- run spec v5's trial_rerun_rule -------------------------------------------------------------


def harbor_spec(**over) -> dict:
    spec = v4.run_spec(
        agent="terminus-2", boundary={"mode": "isolated"}, grading_mode="shared"
    )
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V6
    spec["set"]["qa"] = None
    spec["qa"] = None
    spec["parallel_trials"] = 4
    spec.update(over)
    return spec


def qa_spec(rule=ss.TRIAL_RERUN_RULE) -> dict:
    spec = harbor_spec()
    spec["set"].update(
        {
            "set_id": "gpqa",
            "harness": "qa",
            "grading_mode": "qa_runner",
            "qa": {
                "config_id": "diamond",
                "method": "mcq_letter",
                "pack_sha256": H,
                "index_sha256": H,
                "keys_sha256": H,
                "scan_sha256": H,
                "replies_visible": "none",
                "call_deadline_seconds": 1800,
            },
        }
    )
    spec["agent"] = "direct"
    spec["tasks"] = [{"task_id": ITEM, "order": 0, "attempts_allowed": 1}]
    spec["egress"] = {"allow": [], "plans": {"agent": None, "grader": None}}
    spec["model"] = {
        "provider": "openrouter",
        "model": RUN_MODEL,
        "max_turns": None,
        "max_output_tokens": 8192,
        "max_input_tokens": None,
    }
    spec["parallel_trials"] = 1
    spec["limits"]["max_sandbox_members"] = 0
    spec["qa"] = {
        "samples": 1,
        "sampling": {},
        "judge": None,
        "parallel_calls": 16,
        "calls_per_minute": 4,
    }
    if rule is not None:
        spec["trial_rerun_rule"] = rule
    return spec


def test_run_spec_v5_takes_the_in_run_rule_or_none():
    assert ss.run_spec_v5_refusal(qa_spec()) is None
    assert ss.run_spec_v5_refusal(qa_spec(rule=None)) is None
    assert ss.run_spec_v5_refusal(harbor_spec(trial_rerun_rule=ss.TRIAL_RERUN_RULE)) is None
    for bad in ("in_run_provider_v2", "", None, ["in_run_provider_v1"]):
        spec = qa_spec()
        spec["trial_rerun_rule"] = bad
        assert ss.run_spec_v5_refusal(spec) == "trial_rerun_mismatch"
    assert ss.trial_rerun_rule(qa_spec()) == ss.TRIAL_RERUN_RULE
    assert ss.trial_rerun_rule(qa_spec(rule=None)) is None
    v9 = dict(qa_spec(), schema=ss.RUN_SPEC_SCHEMA_V9)
    assert ss.trial_rerun_rule(v9) is None


# --- the record attempts ------------------------------------------------------------------------


def _runner_record(kind, stage, data):
    return {
        "schema": ss.RECORD_SCHEMA_V4,
        "sandbox_id": corpus.uuid_from("wave6/runner"),
        "session_sha256": H,
        "seq": 3,
        "prev_sha256": H,
        "observer": "runner",
        "op": kind,
        "stage": stage,
        "request_id": None,
        "caller_kind": None,
        "egress_phase": "agent",
        "egress_revision": 1,
        "candidate_started": True,
        "mono_start_ns": 1,
        "mono_end_ns": 2,
        "wall_time": "2026-12-06T00:00:00.000000Z",
        "data": data,
    }


@pytest.mark.parametrize("attempt", [1, 2, 3, 4, 5])
def test_a_trial_record_takes_attempts_1_to_5(attempt):
    opened = _runner_record(
        "trial_open",
        "event",
        {
            "trial_id": "trial-1",
            "task_id": ITEM,
            "attempt": attempt,
            "set_id": "gpqa",
            "grading_mode": "qa_runner",
        },
    )
    ss.validate_runner_record(opened)


@pytest.mark.parametrize("attempt", [0, 6, None])
def test_a_trial_record_refuses_another_attempt(attempt):
    opened = _runner_record(
        "trial_open",
        "event",
        {
            "trial_id": "trial-1",
            "task_id": ITEM,
            "attempt": attempt,
            "set_id": "gpqa",
            "grading_mode": "qa_runner",
        },
    )
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(opened)


# --- the class table ------------------------------------------------------------------------------


def claim(attempt, message=None, *, klass="failed", verdict=None, harness="qa", extra=()):
    detail = (
        [{"source": "runner", "code": "model_provider_error", "message": message}]
        if message is not None
        else []
    )
    return {
        "schema": "chutes.sandbox-trial-result.v2",
        "trial_id": f"trial-a{attempt}",
        "task_id": ITEM,
        "attempt": attempt,
        "harness": {"name": harness, "version": "1"},
        "class": klass,
        "reward_micros": None if klass != "completed" else 0,
        "verdict": verdict,
        "detail": detail + list(extra),
        "sandboxes": [],
    }


@pytest.mark.parametrize(
    "result, kind",
    [
        (claim(1, UNAVAILABLE), "provider"),
        (claim(1, "upstream 529 after 9"), "provider"),
        (claim(1, "upstream 503 after 4"), "provider"),
        (claim(1, LATCHED + "instance failure: no reply by the call's deadline"), "provider"),
        (claim(1, klass="platform_fault"), "provider"),
        (
            claim(
                1,
                extra=[
                    {"source": "runner", "code": "harness_error", "message": "attempt_deadline"}
                ],
            ),
            "provider",
        ),
        (
            claim(1, extra=[{"source": "api", "code": "runner_lost", "message": "x"}]),
            "provider",
        ),
        (claim(1, LATCHED + "billing_refused; upstream 402 after 1"), None),
        (claim(1, "model_attestation_failed; upstream 400"), None),
        (claim(1, klass="completed", verdict={"kind": "qa_grade"}), None),
        (claim(1, "upstream 400"), None),
        (
            claim(
                1,
                klass="platform_fault",
                extra=[{"source": "runner", "code": "run_deadline", "message": "x"}],
            ),
            None,
        ),
    ],
)
def test_the_kind_of_each_class(result, kind):
    assert ss.trial_rerun_kind(result, [])[0] == kind


def test_the_not_scored_causes_name_each_form():
    assert ss.trial_not_scored_cause(claim(1, UNAVAILABLE)) == "model_unavailable"
    assert ss.trial_not_scored_cause(claim(1, "upstream 429 after 3")) == "provider_overloaded"
    assert ss.trial_not_scored_cause(claim(1, "upstream 502 after 3")) == "provider_error"
    assert (
        ss.trial_not_scored_cause(claim(1, LATCHED + "credential_expired; x")) == "billing"
    )
    assert ss.trial_not_scored_cause(claim(1, "upstream 400")) is None
    assert ss.trial_not_scored_cause(claim(1, klass="cancelled")) is None
    # A Harbor trial's message needs the prefix; with it, the bare latch is a provider error.
    assert ss.trial_not_scored_cause(claim(1, "upstream 529 after 9", harness="harbor")) is None
    assert (
        ss.trial_not_scored_cause(claim(1, "the model gate latched", harness="harbor"))
        == "provider_error"
    )


def test_three_provider_reruns_then_none():
    spec = qa_spec()
    results = [claim(n, UNAVAILABLE) for n in (1, 2, 3)]
    assert ss.trial_rerun_decision(spec, results, None)[:2] == (True, "provider")
    results.append(claim(4, UNAVAILABLE))
    allowed, kind, why = ss.trial_rerun_decision(spec, results, None)
    assert (allowed, kind) == (False, None)
    assert "beyond the task's 3 provider re-runs" in why


def test_no_rerun_without_the_rule_or_beyond_the_last_attempt():
    results = [claim(1, UNAVAILABLE)]
    assert ss.trial_rerun_decision(qa_spec(rule=None), results, None)[0] is False
    assert ss.trial_rerun_decision(harbor_spec(), results, None)[0] is False
    assert ss.trial_rerun_decision(qa_spec(), [], None)[0] is False
    five = [claim(n, UNAVAILABLE) for n in range(1, 6)]
    assert "is the last" in ss.trial_rerun_decision(qa_spec(), five, None)[2]


def test_the_results_are_attempts_in_order():
    spec = qa_spec()
    out_of_order = [claim(2, UNAVAILABLE), claim(1, UNAVAILABLE)]
    assert ss.trial_rerun_decision(spec, out_of_order, None)[0] is False
    gap = [claim(1, UNAVAILABLE), claim(3, UNAVAILABLE)]
    assert ss.trial_rerun_decision(spec, gap, None)[0] is False


def test_an_unjustified_attempt_is_refused():
    spec = qa_spec()
    graded = claim(1, klass="completed", verdict={"kind": "qa_grade"})
    assert ss.trial_rerun_decision(spec, [graded], None)[0] is False
    # An earlier unjustified attempt refuses every later one.
    assert ss.trial_rerun_decision(spec, [graded, claim(2, UNAVAILABLE)], None)[0] is False


def test_the_final_attempt():
    spec = qa_spec()
    assert ss.trial_final_attempt(spec, {1: "failed", 2: "completed"}) == 2
    assert ss.trial_final_attempt(spec, {1: "failed", 2: "failed", 3: "failed"}) == 3
    assert ss.trial_final_attempt(qa_spec(rule=None), {1: "failed", 2: "completed"}) == 1
    assert ss.trial_final_attempt(qa_spec(rule=None), {1: "platform_fault", 2: "failed"}) == 2
    assert ss.trial_final_attempt(spec, {}) is None


# --- provider latency (a Harbor trial with a verdict) --------------------------------------------

T = "33333333-3333-4333-8333-333333333333"
A = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


def _latency(*, in_flight=None, open_wait=None, open_status=404, e2ee=False, message=None):
    """A Harbor trial's claim with a verdict and its runner records: the agent phase 0-1800 s, a
    call in flight ``in_flight`` s at the cut, or a call answered ``open_status`` ``open_wait`` s
    before the cut and not sent again."""
    records = []

    def rec(op, stage, data, at):
        ns = 5_000_000_000 + int(at * 1_000_000_000)
        records.append(
            {
                "seq": len(records) + 1,
                "observer": "runner",
                "op": op,
                "stage": stage,
                "data": data,
                "mono_start_ns": ns,
                "mono_end_ns": ns,
            }
        )

    def advance(at, frm, to):
        rec(
            "sandbox_call",
            "accept",
            {
                "call_id": f"s{len(records)}",
                "trial_id": T,
                "sandbox_id": A,
                "op": "egress_advance",
                "params": {"from": frm, "to": to},
            },
            at,
        )

    def accept(at, call, e2ee_on=False):
        data = {
            "call_id": call,
            "purpose": "chat",
            "logical_call_id": call,
            "wire_attempt": 1,
            "trial_id": T,
        }
        if e2ee_on:
            data["e2ee"] = {"instance_id": "inst-1"}
        rec("model_call", "accept", data, at)

    advance(0.0, "setup", "agent")
    if open_wait is not None:
        accept(1800.0 - open_wait - 1.0, "O", e2ee)
        rec(
            "model_call",
            "outcome",
            {"call_id": "O", "status": "failed", "http_status": open_status},
            1800.0 - open_wait,
        )
    if in_flight is not None:
        accept(1800.0 - in_flight, "F")
    advance(1800.0, "agent", "grading")
    if in_flight is not None:
        rec("model_call", "outcome", {"call_id": "F", "status": "outcome_unknown"}, 1805.0)
    result = {
        "trial_id": T,
        "attempt": 1,
        "harness": {"name": "harbor", "version": "0.25.0"},
        "class": "failed",
        "verdict": {"kind": "harbor_reward_file"},
        "reward_micros": 0,
        "sandboxes": [{"sandbox_id": A, "role": "agent"}],
        "detail": [
            {
                "source": "runner",
                "code": "model_provider_error",
                "message": message or "the model gate latched",
            }
        ],
    }
    return result, records


def test_a_call_in_flight_300_s_at_the_cut_is_latency():
    result, records = _latency(in_flight=455.0)
    assert ss.trial_rerun_kind(result, records)[0] == "provider_latency"
    result, records = _latency(in_flight=200.0)
    assert ss.trial_rerun_kind(result, records)[0] is None
    # No records read: never latency.
    assert ss.trial_rerun_kind(result, None)[0] is None


def test_an_open_wait_counts_only_while_the_gate_held_the_call():
    seal = LATCHED + (
        "model_attestation_unavailable; upstream 404: the instance is gone after 2; "
        "the trial ended while the call waited 100 s for an instance"
    )
    # A bare latch: the call stopped waiting when the gate latched.
    assert ss.trial_rerun_kind(*_latency(open_wait=500.0))[0] is None
    # A plaintext 404 under a seal-time latch: the plaintext path never resends on it.
    assert ss.trial_rerun_kind(*_latency(open_wait=500.0, message=seal))[0] is None
    # An encrypted 404 under a seal-time latch: held to the cut.
    assert (
        ss.trial_rerun_kind(*_latency(open_wait=500.0, e2ee=True, message=seal))[0]
        == "provider_latency"
    )


def test_one_latency_rerun_then_none():
    spec = harbor_spec(trial_rerun_rule=ss.TRIAL_RERUN_RULE)
    result, records = _latency(in_flight=455.0)
    assert ss.trial_rerun_decision(spec, [result], records)[:2] == (True, "provider_latency")
    second = dict(result, attempt=2)
    allowed, _kind, why = ss.trial_rerun_decision(spec, [result, second], records)
    assert allowed is False and "1 provider_latency re-runs" in why


# --- J10 under the rule: a QA run's runner chain ------------------------------------------------


class Run:
    """A run spec v5 QA run's runner chain (v4 runner session) with one item, its attempts each
    a trial of its own, and the view the cross-check reads. ``plan``: the runner session's egress
    plan instead of the OpenRouter runner plan (the session signed again)."""

    def __init__(self, name, spec, plan=None):
        self.spec = spec
        self.runner = v4.runner_session_v4(
            "tdx",
            label=f"wave6/{name}/runner",
            run_id=v4.RUN_ID,
            run_spec_sha256=ss.canonical_sha256(spec),
            provider="openrouter",
        )
        if plan is not None:
            self.runner = v4.replanned(self.runner, plan)
        self.ch = v4.RunnerChainV4(self.runner["session"], self.runner["transcript_key"])
        self.claims: dict = {}
        self.refs: dict = {}
        self.calls = 0
        self.ch.start(provider="openrouter")
        self.ch.at(2_200_000_000)
        self.ch.event(
            "run_open",
            corpus._run_open_data(
                run_id=v4.RUN_ID,
                run_spec_sha256=ss.canonical_sha256(spec),
                harness="qa",
                agent="direct",
                provider="openrouter",
                model=RUN_MODEL,
            ),
        )

    @staticmethod
    def trial(attempt):
        return f"run-0b5e.item-0001.a{attempt}"

    def open(self, attempt, trial_id=None):
        self.ch.event(
            "trial_open",
            {
                "trial_id": trial_id or self.trial(attempt),
                "task_id": ITEM,
                "attempt": attempt,
                "set_id": "gpqa",
                "grading_mode": "qa_runner",
            },
        )

    def failed_call(self, attempt, status=529):
        self.calls += 1
        call_id = f"c{self.calls:04d}"
        request = json.dumps({"model": RUN_MODEL, "messages": []}).encode()
        self.refs[("model_request", sha(request))] = len(request)
        host = ss.PROVIDER_HOSTS["openrouter"]
        self.ch.accept(
            "model_call",
            {
                "call_id": call_id,
                "purpose": "chat",
                "method": "POST",
                "logical_call_id": call_id,
                "wire_attempt": 1,
                "trial_id": self.trial(attempt),
                "attempt": attempt,
                "provider": "openrouter",
                "url": f"https://{host}/v1/chat/completions",
                "request_sha256": sha(request),
                "request_bytes": len(request),
                "reserved": {"requests": 1, "tokens": 9000},
            },
        )
        self.ch.provider_conn(host)
        self.ch.outcome(
            "model_call",
            {
                "call_id": call_id,
                "status": "failed",
                "http_status": status,
                "response_received": False,
                "response_sha256": None,
                "response_bytes": None,
                "withheld": None,
                "delivered": None,
                "usage": None,
                "tls_peer_spki_sha256": None,
                "error_code": None,
            },
        )

    def result(self, attempt, message=None, *, klass="failed", mutate=None, trial_id=None):
        detail = (
            [
                {
                    "source": "runner",
                    "code": "model_provider_error",
                    "sandbox_id": None,
                    "seq": None,
                    "message": message,
                }
            ]
            if message is not None
            else []
        )
        trial_id = trial_id or self.trial(attempt)
        document = {
            "schema": "chutes.sandbox-trial-result.v2",
            "run_id": v4.RUN_ID,
            "trial_id": trial_id,
            "task_id": ITEM,
            "set_id": "gpqa",
            "attempt": attempt,
            "harness": {"name": "qa", "version": "1"},
            "class": klass,
            "reward_micros": 0 if klass == "completed" else None,
            "verdict": None,
            "detail": detail,
            "model_calls": ss.model_calls_aggregate(
                [e["record"] for e in self.ch.entries], trial_id
            ),
            "sandboxes": [],
            "artifacts": None,
        }
        self.ch.event(
            "trial_result",
            {
                "trial_id": trial_id,
                "attempt": attempt,
                "result_sha256": ss.canonical_sha256(document),
                "class": klass,
                "reward_micros": document["reward_micros"],
                "detail_codes": [d["code"] for d in detail],
            },
        )
        if mutate is not None:
            mutate(document)
        self.claims[trial_id] = document

    def view(self):
        session = self.runner["session"]
        return {
            "schema": ss.VIEW_SCHEMA,
            "run_id": v4.RUN_ID,
            "spec": self.spec,
            "manifest": None,
            "claims": self.claims,
            "results": {},
            "runner": {
                "sandbox_id": session["sandbox_id"],
                "admitted": True,
                "session": session,
                "session_signature": self.runner["signature"],
                "records": self.ch.entries,
                "collateral": None,
            },
            "sandboxes": {},
            "members": {},
            "tds_without_transcript": [],
            "body_refs": [
                {"kind": kind, "sha256": digest, "bytes": size}
                for (kind, digest), size in sorted(self.refs.items())
            ],
            "blobs": {digest: size for (_, digest), size in self.refs.items()},
            "bodies": {},
            "builds": {},
            "imports": {},
        }


def j10(view, attempt, trial_id=None):
    rows = [
        row
        for row in ss.crosscheck(view)["rules"]
        if row["id"] == "J10" and row["trial_id"] == (trial_id or Run.trial(attempt))
    ]
    assert len(rows) == 1, rows
    return rows[0]["result"]


def j8(view):
    (row,) = [row for row in ss.crosscheck(view)["rules"] if row["id"] == "J8"]
    return row["result"]


def _provider_run(name, n, spec=None):
    run = Run(name, spec or qa_spec())
    for attempt in range(1, n + 1):
        run.open(attempt)
        run.failed_call(attempt)
        run.result(attempt, "upstream 529 after 9")
    return run


def test_j10_passes_provider_reruns_after_chat_calls_under_the_rule():
    run = _provider_run("three", 3)
    run.open(4)
    run.result(4, klass="completed")
    view = run.view()
    assert [j10(view, n) for n in (1, 2, 3, 4)] == ["not_applicable", "pass", "pass", "pass"]


def test_j10_fails_a_fourth_provider_rerun():
    run = _provider_run("four", 4)
    run.open(5)
    run.result(5, klass="completed")
    view = run.view()
    assert j10(view, 4) == "pass"
    assert j10(view, 5) == "fail"


def test_without_the_rule_an_attempt_2_after_a_chat_call_fails_j10():
    run = _provider_run("old", 1, spec=qa_spec(rule=None))
    run.open(2)
    run.result(2, klass="completed")
    assert j10(run.view(), 2) == "fail"


def test_without_the_rule_an_attempt_3_fails_j10():
    run = Run("old3", qa_spec(rule=None))
    for attempt in (1, 2):
        run.open(attempt)
        run.result(attempt, klass="platform_fault")
    run.open(3)
    run.result(3, klass="completed")
    view = run.view()
    assert j10(view, 2) == "pass"
    assert j10(view, 3) == "fail"


@pytest.mark.parametrize(
    "message, klass",
    [
        (LATCHED + "billing_refused; upstream 402 after 1", "failed"),
        ("model_attestation_failed; upstream 400", "failed"),
        ("upstream 400", "failed"),
        (None, "completed"),
    ],
)
def test_j10_fails_an_attempt_the_class_table_does_not_justify(message, klass):
    run = Run("unjustified", qa_spec())
    run.open(1)
    run.result(1, message, klass=klass)
    run.open(2)
    run.result(2, klass="completed")
    assert j10(run.view(), 2) == "fail"


def test_j10_fails_an_attempt_opened_before_the_earlier_result():
    run = Run("order", qa_spec())
    run.open(1)
    run.open(2)
    run.result(1, UNAVAILABLE)
    run.result(2, klass="completed")
    assert j10(run.view(), 2) == "fail"


def test_j10_fails_an_earlier_claim_not_bound_to_its_result():
    run = Run("unbound", qa_spec())
    run.open(1)
    run.result(1, UNAVAILABLE, mutate=lambda d: d.update(task_id="item-0002"))
    run.open(2)
    run.result(2, klass="completed")
    assert j10(run.view(), 2) == "fail"


def test_j10_fails_a_missing_earlier_attempt():
    run = Run("gap", qa_spec())
    run.open(1)
    run.result(1, UNAVAILABLE)
    run.open(3)
    run.result(3, klass="completed")
    assert j10(run.view(), 3) == "fail"


@pytest.mark.parametrize("attempt", [1, 2, 4])
def test_j10_fails_a_second_trial_of_one_task_and_attempt_under_the_rule(attempt):
    # Under the rule a task has one trial per attempt, attempt 1 included: one justified cause
    # never covers two re-runs, and the attempt cap cannot be passed by repeating an attempt.
    run = _provider_run(f"twice-{attempt}", attempt - 1)
    twin = Run.trial(attempt) + "-twin"
    run.open(attempt)
    run.failed_call(attempt)
    run.result(attempt, "upstream 529 after 9")
    run.open(attempt, trial_id=twin)
    run.result(attempt, klass="completed", trial_id=twin)
    view = run.view()
    assert j10(view, attempt) == ("not_applicable" if attempt == 1 else "pass")
    assert j10(view, attempt, twin) == "fail"
    # It fails at the later trial's trial_open.
    rows = {
        row["trial_id"]: row
        for row in ss.crosscheck(view)["rules"]
        if row["id"] == "J10"
    }
    (twin_open,) = [
        e["record"]["seq"]
        for e in run.ch.entries
        if e["record"]["op"] == "trial_open" and e["record"]["data"]["trial_id"] == twin
    ]
    assert rows[twin]["first_mismatch"]["seq"] == twin_open


def test_j10_passes_only_the_first_opened_of_several_twins():
    # Three attempt-2 trials after one justified attempt 1: the first opened passes (whichever
    # id sorts first), the others fail.
    run = _provider_run("thrice", 1)
    ids = [Run.trial(2) + suffix for suffix in ("-z", "-a", "-m")]
    for trial_id in ids:
        run.open(2, trial_id=trial_id)
    for trial_id in ids:
        run.result(2, klass="completed", trial_id=trial_id)
    view = run.view()
    assert [j10(view, 2, trial_id) for trial_id in ids] == ["pass", "fail", "fail"]


def test_j10_compares_only_trials_whose_task_and_attempt_are_known():
    # Two trials the view knows only from the API's results (no trial_open, no claim: a runner lost
    # with lanes in flight) are no one's duplicates: their J10 stays not_applicable and no row of
    # theirs fails (the run reads as an incomplete runner chain, not a rule failure). A claim-only
    # twin of a known trial still fails.
    run = Run("unknown", qa_spec())
    run.open(1)
    run.result(1, klass="completed")
    view = run.view()
    lost = [Run.trial(1).replace("item-0001", f"item-000{n}") for n in (2, 3)]
    view["results"] = {
        trial_id: {"source": "api", "class": "failed", "detail_codes": []} for trial_id in lost
    }
    report = ss.crosscheck(view)
    assert [j10(view, 1, trial_id) for trial_id in lost] == ["not_applicable"] * 2
    assert [
        (r["id"], r["trial_id"])
        for r in report["rules"]
        if r["result"] == "fail" and (r["id"] == "J10" or r["trial_id"] in lost)
    ] == []
    twin = Run.trial(1) + "-claim"
    view["claims"] = {**view["claims"], twin: {**view["claims"][Run.trial(1)], "trial_id": twin}}
    assert j10(view, 1, twin) == "fail"
    assert j10(view, 1) == "not_applicable"


def test_j10_passes_a_platform_fault_rerun_and_the_report_has_no_unproven_retry():
    run = Run("platform", qa_spec())
    run.open(1)
    run.result(1, klass="platform_fault")
    run.open(2)
    run.result(2, klass="completed")
    report = ss.crosscheck(run.view())
    assert j10(run.view(), 2) == "pass"
    assert report["unproven_retries"] == []


def test_a_spec_copy_with_the_rule_removed_changes_its_digest():
    # The rule is in the signed spec: a runner cannot claim it for a spec that does not sign it.
    with_rule, without = qa_spec(), qa_spec(rule=None)
    assert ss.canonical_sha256(with_rule) != ss.canonical_sha256(without)
    assert copy.deepcopy(with_rule)["trial_rerun_rule"] == ss.TRIAL_RERUN_RULE


# --- A QA run whose judge is on the other provider ----------------------------------------------


def judged_spec(model_provider="openrouter", judge_provider="chutes", billing=None) -> dict:
    spec = qa_spec()
    spec["set"]["qa"]["method"] = "hle_judge"
    spec["model"]["provider"] = model_provider
    spec["qa"]["judge"] = {
        "provider": judge_provider,
        "model": "example/judge-model",
        "settings": {"temperature_micros": 0},
        "template_sha256": H,
    }
    if billing is not None:
        spec["billing"] = {"provider": billing, "account": "c1:" + "ab" * 32}
    return spec


@pytest.mark.parametrize("model, judge", [("openrouter", "chutes"), ("chutes", "openrouter")])
def test_a_dual_provider_run_takes_both_providers_hosts(model, judge):
    spec = judged_spec(model, judge)
    assert ss.dual_provider_run(spec)
    assert ss.run_providers(spec) == (model, judge)
    plan = ss.runner_plan_for_spec(spec)
    hosts = [rule["host"] for rule in plan["agent"]["allow"]]
    assert hosts == sorted({*ss.RUNNER_PLAN_HOSTS["chutes"], *ss.RUNNER_PLAN_HOSTS["openrouter"]})
    assert all(rule["ports"] == [443] for rule in plan["agent"]["allow"])
    ss._runner_plan_ok(plan, "plan")
    assert ss.runner_plan_refusal(plan, spec) is None
    # One provider's plan is not this run's.
    for provider in ss.PROVIDERS:
        assert ss.runner_plan_refusal(ss.runner_plan(provider), spec) == "runner_plan_mismatch"


@pytest.mark.parametrize(
    "spec",
    [
        judged_spec("chutes", "chutes"),
        judged_spec("openrouter", "openrouter"),
        harbor_spec(),
        qa_spec(),
    ],
    ids=["chutes-judge-on-chutes", "openrouter-judge-on-openrouter", "harbor", "code-graded-qa"],
)
def test_a_dual_plan_on_a_single_provider_run_is_refused(spec):
    assert not ss.dual_provider_run(spec)
    dual = ss.runner_plan("chutes", "openrouter")
    assert ss.runner_plan_refusal(dual, spec) == "runner_plan_mismatch"
    single = ss.runner_plan(spec["model"]["provider"])
    assert ss.runner_plan_for_spec(spec) == single
    assert ss.runner_plan_refusal(single, spec) is None


@pytest.mark.parametrize(
    "spec, plan, result",
    [
        (qa_spec(), None, "pass"),
        (qa_spec(), ss.runner_plan("chutes", "openrouter"), "fail"),
        (qa_spec(), ss.runner_plan("chutes"), "fail"),
        (judged_spec("openrouter", "chutes"), ss.runner_plan("openrouter", "chutes"), "pass"),
        (judged_spec("openrouter", "chutes"), None, "fail"),
        (judged_spec("openrouter", "openrouter"), None, "pass"),
        (judged_spec("openrouter", "openrouter"), ss.runner_plan("chutes", "openrouter"), "fail"),
    ],
    ids=[
        "single-plan-single-run",
        "dual-plan-single-run",
        "other-provider-plan",
        "dual-plan-dual-run",
        "single-plan-dual-run",
        "single-plan-same-provider-judge",
        "dual-plan-same-provider-judge",
    ],
)
def test_j8_holds_the_runner_sessions_plan_to_its_spec(spec, plan, result):
    # The offline cross-check refuses a runner session whose egress plan is not its run's.
    assert spec["model"]["provider"] == "openrouter"
    assert j8(Run("plan", spec, plan=plan).view()) == result


def test_an_oracle_run_keeps_the_empty_plan():
    spec = qa_spec()
    spec["agent"], spec["model"], spec["budget"] = "oracle", None, None
    assert ss.run_providers(spec) == ()
    assert ss.runner_plan_for_spec(spec) == ss.runner_plan(None)
    assert ss.runner_plan_refusal(ss.runner_plan(None), spec) is None
    assert ss.runner_plan_refusal(ss.runner_plan("chutes"), spec) == "runner_plan_mismatch"
    assert ss.runner_plan_refusal({"not": "a plan"}, spec) == "runner_plan_mismatch"


def test_the_runner_plans_are_closed():
    plans = ss.runner_plans()
    assert len(plans) == 4 and plans[-1] == ss.runner_plan(None)
    assert ss.runner_plan("openrouter", "chutes") == ss.runner_plan("chutes", "openrouter")
    for plan in plans:
        ss._runner_plan_ok(plan, "plan")


@pytest.mark.parametrize(
    "spec, accepted",
    [
        (judged_spec("openrouter", "chutes", billing="chutes"), True),
        (judged_spec("chutes", "openrouter", billing="chutes"), True),
        (judged_spec("chutes", "chutes", billing="chutes"), True),
        (judged_spec("openrouter", "openrouter", billing="chutes"), False),
        (judged_spec("openrouter", "chutes", billing="openrouter"), False),
    ],
    ids=[
        "openrouter-model-chutes-judge",
        "chutes-model-openrouter-judge",
        "chutes-both",
        "no-chutes-call",
        "billing-openrouter",
    ],
)
def test_billing_names_a_chutes_provider_the_run_calls(spec, accepted):
    assert ss.billing_ok(spec["billing"], spec) is accepted
    assert ss.run_spec_v5_refusal(spec) == (None if accepted else "billing_mismatch")


def test_billing_on_an_openrouter_run_without_a_judge_is_refused():
    spec = qa_spec()
    spec["billing"] = {"provider": "chutes", "account": "c1:" + "ab" * 32}
    assert not ss.billing_ok(spec["billing"], spec)
    assert ss.run_spec_v5_refusal(spec) == "billing_mismatch"


# --- The platform's own failures ----------------------------------------------------------------


@pytest.mark.parametrize(
    "message, harness",
    [
        ("model gate: the call's deadline passed", "qa"),
        (LATCHED + "model gate: the call's deadline passed", "harbor"),
        (LATCHED + "accept not appended (append_failed)", "harbor"),
        (LATCHED + "outcome not appended (transcript_full)", "harbor"),
        ("accept not appended (append_failed)", "qa"),
    ],
)
def test_a_record_not_appended_or_a_turn_past_the_deadline_is_a_platform_fault(message, harness):
    result = claim(1, message, harness=harness)
    assert ss.trial_not_scored_cause(result) == "platform_fault"
    assert ss.trial_rerun_kind(result, [])[0] == "provider"
    assert ss.TRIAL_DEADLINE_PASSED == "model gate: the call's deadline passed"


def test_other_texts_near_the_platform_forms_stay_scored():
    for message in (
        LATCHED + "accept not appended",
        LATCHED + "model gate: the call's deadline passed early",
        "the call's deadline passed",
    ):
        assert ss.trial_not_scored_cause(claim(1, message, harness="harbor")) is None

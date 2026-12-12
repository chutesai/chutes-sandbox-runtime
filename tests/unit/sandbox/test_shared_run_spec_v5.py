"""Run spec v5, the QA harness's names and records (``qa_grade``, the ``judge``
purpose, ``model_role``, the request digests, ``answer_key_in_prompt``), J15, the separate
verifier's artifact binding J16, AutomationBench's agent, rule 3a's not-sent resend and the judge's
charge.

Every pack item, key and prompt here is synthetic (no dataset content).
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
for _root in (
    REPO / "tests" / "fixtures",
    REPO / "src" / "chutes-sandbox-common",
):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

H = "ab" * 32
RUN_MODEL = "example/run-model"
JUDGE_MODEL = "moonshotai/Kimi-K3-TEE"
ITEM = "item-0001"
KEY_HMAC = hashlib.sha256(b"synthetic key digest").hexdigest()
SCAN = ["synthetic answer string"]


@pytest.fixture(autouse=True)
def nv_attest():
    yield


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- names ------------------------------------------------------------------------------------


def test_the_run_spec_v5_names():
    assert ss.HARNESSES == ("harbor", "qa")
    assert ss.HARNESSES_V3 == ("harbor",)
    assert ss.RUN_AGENTS == ("terminus-2", "oracle", "direct", "automationbench-api")
    assert ss.RUN_AGENTS_V3 == ("terminus-2", "oracle")
    assert ss.GRADING_MODES == (
        "shared",
        "patch_transfer",
        "separate_verifier",
        "qa_runner",
    )
    assert ss.GRADING_MODES_V3 == ("shared", "patch_transfer")
    assert ss.MODEL_CALL_PURPOSES[-1] == "judge" == ss.JUDGE_PURPOSE
    assert ss.MODEL_CALL_METHODS["judge"] == "POST"
    assert ss.MODEL_RESPONSE_KINDS["judge"] == "model_response"
    assert "judge" not in ss.ATTESTATION_PURPOSES
    assert ss.MODEL_ROLES == ("run", "judge")
    assert ss.LATCH_REASONS[-1] == "answer_key_in_prompt"
    assert ss.RULES[-2:] == ("J15", "J16") == ss.V5_RULES
    assert ss.RULE_TEXTS["J16"] == (
        "artifacts graded in a separate grader TD from the task's verifier image"
    )
    assert ss.RUN_SPEC_SCHEMA_V5 == "chutes.sandbox-run-spec.v5"
    assert ss.RUN_SESSION_SCHEMAS[ss.RUN_SPEC_SCHEMA_V5] == ss.SESSION_SCHEMA_V4
    assert ss.AGENT_TIMEOUT_NOT_SENT == "request_not_sent"
    # v2's runner kinds stay the frozen list; a v4 runner chain adds qa_grade; v5 keeps its own.
    assert "qa_grade" not in ss.RUNNER_KIND_STAGES
    assert ss.RUNNER_KIND_STAGES_V4 == {**ss.RUNNER_KIND_STAGES, "qa_grade": ("event",)}
    assert "qa_grade" not in ss.RUNNER_KIND_STAGES_V5
    assert ss.RUN_AGENTS_V5 == ("claude-code", "codex")


def test_run_boundary_refusal_keeps_a_shared_vm_for_patch_transfer():
    shared = v4.shared_boundary(opt_in=True)
    assert (
        ss.run_boundary_refusal(
            shared, agent="terminus-2", grading_mode="patch_transfer"
        )
        is None
    )
    for mode in ("shared", "separate_verifier", "qa_runner"):
        assert (
            ss.run_boundary_refusal(shared, agent="terminus-2", grading_mode=mode)
            == "nothing_to_share"
        )
        assert (
            ss.run_boundary_refusal(
                {"mode": "isolated"}, agent="direct", grading_mode=mode
            )
            is None
        )


# --- the request digests and the scan -----------------------------------------------------------


def test_request_digests_split_the_messages_from_the_envelope():
    messages = [{"role": "user", "content": "synthetic question"}]
    body = {
        "model": RUN_MODEL,
        "messages": messages,
        "temperature": 0.7,
        "stream": False,
    }
    raw = json.dumps(body).encode()
    digests = ss.request_digests(raw)
    assert digests["messages_sha256"] == ss.canonical_sha256(messages)
    envelope = {"model": RUN_MODEL, "temperature": 0.7, "stream": False}
    assert digests["envelope_sha256"] == sha(
        json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    )
    # The same request in another key order and spacing has the same digests.
    again = json.dumps(dict(reversed(list(body.items()))), indent=2).encode()
    assert ss.request_digests(again) == digests
    for bad in (
        b"[]",
        b"{}",
        b'{"messages": "x"}',
        b"not json",
        b'{"a":1,"a":2,"messages":[]}',
    ):
        assert ss.request_digests(bad) is None


def test_the_scan_normal_form_and_hits():
    assert ss.qa_normal_form("  Ｈello\t\nWORLD  ") == "hello world"
    assert ss.qa_normal_form("Straße") == "strasse"
    messages = [{"role": "user", "content": "Is it a   SYNTHETIC\nanswer string?"}]
    assert ss.qa_scan_hits(messages, ["synthetic answer string", "other"]) == [0]
    assert ss.qa_scan_hits(messages, ["other", ""]) == []
    # The role names are strings of the messages too; object keys are not.
    assert ss.qa_scan_hits([{"content": "x", "role": "user"}], ["content"]) == []


# --- record validation ------------------------------------------------------------------------


def _runner_record(kind, stage, data, schema=ss.RECORD_SCHEMA_V4):
    return {
        "schema": schema,
        "sandbox_id": corpus.uuid_from("wave5/runner"),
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
        "wall_time": "2026-12-03T00:00:00.000000Z",
        "data": data,
    }


def grade_data(**over):
    data = {
        "trial_id": "trial-qa-1",
        "item_id": ITEM,
        "sample": 0,
        "messages_sha256": H,
        "chat_call_id": "c0001",
        "response_sha256": H,
        "method": "hle_judge",
        "score_micros": 1_000_000,
        "metrics": {"confidence": 90},
        "judge_call_ids": ["c0002"],
        "key_hmac": KEY_HMAC,
        "reply_visible": "none",
    }
    data.update(over)
    return data


def call_data(purpose="chat", **over):
    data = {
        "call_id": "c0001",
        "purpose": purpose,
        "method": ss.MODEL_CALL_METHODS[purpose],
        "logical_call_id": "c0001",
        "wire_attempt": 1,
        "trial_id": "trial-qa-1" if purpose in ss.CHAT_PURPOSES else None,
        "attempt": 1 if purpose in ss.CHAT_PURPOSES else None,
        "provider": "chutes",
        "url": "https://llm.chutes.ai/v1/chat/completions",
        "request_sha256": H,
        "request_bytes": 10,
        "reserved": (
            {"requests": 1, "tokens": 100}
            if purpose in ss.CHAT_PURPOSES
            else {"requests": 0, "tokens": 0}
        ),
    }
    data.update(over)
    return data


def refused(record, needle=""):
    with pytest.raises(ss.SessionError) as info:
        ss.validate_runner_record(record)
    assert needle in str(info.value), str(info.value)


def test_a_qa_grade_validates_in_a_v4_runner_chain_only():
    record = _runner_record("qa_grade", "event", grade_data())
    assert ss.validate_runner_record(record) is record
    for schema in (ss.RECORD_SCHEMA_V2, ss.RECORD_SCHEMA_V3, ss.RECORD_SCHEMA_V5):
        refused(
            _runner_record("qa_grade", "event", grade_data(), schema),
            "not a runner kind",
        )


@pytest.mark.parametrize(
    "over,needle",
    [
        ({"sample": 10}, "sample"),
        ({"sample": -1}, "sample"),
        ({"item_id": ""}, "item_id"),
        ({"method": "exact_match"}, "method"),
        ({"score_micros": 0.5}, "score_micros"),
        ({"metrics": {"Bad": 1}}, "metrics"),
        ({"metrics": {"raw": "1"}}, "metrics"),
        ({"judge_call_ids": ["c1", "c1"]}, "judge_call_ids"),
        ({"method": "mcq_letter", "judge_call_ids": ["c0002"]}, "judged method only"),
        ({"key_hmac": "x"}, "key_hmac"),
        ({"reply_visible": "staff"}, "reply_visible"),
        ({"chat_call_id": ""}, "chat_call_id"),
    ],
)
def test_a_malformed_qa_grade_is_refused(over, needle):
    refused(_runner_record("qa_grade", "event", grade_data(**over)), needle)


def test_a_qa_grade_takes_exactly_its_keys():
    data = grade_data()
    data["answer"] = "x"
    refused(_runner_record("qa_grade", "event", data))
    data = grade_data()
    del data["metrics"]
    refused(_runner_record("qa_grade", "event", data))
    # A judged method's empty reply is scored without a judge call.
    ss.validate_runner_record(
        _runner_record("qa_grade", "event", grade_data(judge_call_ids=[]))
    )
    ss.validate_runner_record(
        _runner_record(
            "qa_grade",
            "event",
            grade_data(method="mcq_letter", judge_call_ids=[], metrics={}),
        )
    )


def test_the_judge_purpose_and_the_run_spec_v5_accept_keys():
    ok = _runner_record("model_call", "accept", call_data("judge"))
    assert ss.validate_runner_record(ok) is ok
    digests = {"messages_sha256": H, "envelope_sha256": H}
    ss.validate_runner_record(
        _runner_record("model_call", "accept", call_data("chat", **digests))
    )
    ss.validate_runner_record(
        _runner_record("model_call", "accept", call_data("judge", **digests))
    )
    ss.validate_runner_record(
        _runner_record(
            "model_call",
            "accept",
            call_data(
                "models", model_role="judge", url="https://llm.chutes.ai/v1/models"
            ),
        )
    )
    refused(
        _runner_record("model_call", "accept", call_data("chat", model_role="run")),
        "model_role",
    )
    refused(
        _runner_record("model_call", "accept", call_data("models", model_role="x")),
        "model_role",
    )
    refused(
        _runner_record("model_call", "accept", call_data("chat", messages_sha256=H)),
        "together",
    )
    refused(
        _runner_record("model_call", "accept", call_data("models", **digests)),
        "together",
    )
    refused(
        _runner_record(
            "model_call",
            "accept",
            call_data("chat", messages_sha256="x", envelope_sha256=H),
        ),
        "messages_sha256",
    )
    refused(
        _runner_record("model_call", "accept", call_data("chat", model_role=None)),
        "absent",
    )
    refused(
        _runner_record("model_call", "accept", call_data("judge", method="GET")),
        "method",
    )
    refused(
        _runner_record("model_call", "accept", call_data("judge", trial_id=None)),
        "trial_id",
    )
    # A variant run's chain (record v5) keeps its earlier purposes and keys.
    refused(
        _runner_record("model_call", "accept", call_data("judge"), ss.RECORD_SCHEMA_V5),
        "v4 runner chain",
    )
    refused(
        _runner_record(
            "model_call", "accept", call_data("chat", **digests), ss.RECORD_SCHEMA_V5
        )
    )


def test_a_judge_call_to_a_chutes_tee_judge_takes_the_chat_e2ee_form():
    e2ee = {
        "chute_id": "chute-1",
        "instance_id": "inst-1",
        "e2e_pubkey_sha256": H,
        "evidence_call_id": "c0000",
        "nonce": "invocation-nonce-0001",
        "ciphertext_sha256": H,
        "ciphertext_bytes": 2048,
        "e2e_path": ss.E2EE_PATH,
    }
    url = ss.E2EE_INVOKE_URL
    for purpose in ("chat", "judge"):
        record = _runner_record(
            "model_call", "accept", call_data(purpose, url=url, e2ee=e2ee)
        )
        assert ss.validate_runner_record(record) is record
        refused(
            _runner_record(
                "model_call",
                "accept",
                call_data(purpose, url=url, e2ee={**e2ee, "nonce": "ab"}),
            ),
            "invocation nonce",
        )
        refused(
            _runner_record(
                "model_call",
                "accept",
                call_data(purpose, url=url, e2ee={**e2ee, "e2e_path": None}),
            ),
            "e2e_path",
        )


def test_the_answer_key_latch_is_a_latch_reason():
    data = {
        "trial_id": "trial-qa-1",
        "reason": "answer_key_in_prompt",
        "logical_call_id": None,
        "sandbox_id": None,
    }
    ss.validate_runner_record(_runner_record("trial_latch", "event", data))
    for kind, stage, value in (
        ("run_open", "event", {"harness": "qa", "agent": "direct"}),
        ("run_open", "event", {"agent": "automationbench-api"}),
    ):
        record = corpus._run_open_data(**value)
        ss.validate_runner_record(_runner_record(kind, stage, record))
    for mode in ("separate_verifier", "qa_runner"):
        data = {
            "trial_id": "t1",
            "task_id": "x",
            "attempt": 1,
            "set_id": "s",
            "grading_mode": mode,
        }
        ss.validate_runner_record(_runner_record("trial_open", "event", data))


def test_intake_takes_qa_grade_for_a_v4_runner_session_only():
    v4_runner = v4.runner_session_v4("tdx", label="wave5/intake/runner")["session"]
    table = ss.runner_kind_stages(v4_runner)
    assert table is ss.RUNNER_KIND_STAGES_V4
    line = json.dumps(
        {"op": "append", "kind": "qa_grade", "stage": "event", "data": grade_data()}
    ).encode()
    assert ss.parse_runner_line(line, kinds=table)["kind"] == "qa_grade"
    with pytest.raises(ss.IntakeError):
        ss.parse_runner_line(line)  # v2's table
    v3_runner = {**v4_runner, "schema": ss.SESSION_SCHEMA_V3}
    assert ss.runner_kind_stages(v3_runner) is ss.RUNNER_KIND_STAGES


# --- run spec v5 ------------------------------------------------------------------------------


def harbor_spec(**over) -> dict:
    """A run spec v6 (v5's shape) for a Harbor model run (run spec v3's fields plus v5's)."""
    spec = v4.run_spec(
        agent="terminus-2", boundary={"mode": "isolated"}, grading_mode="shared"
    )
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V6
    spec["set"]["qa"] = None
    spec["qa"] = None
    spec["parallel_trials"] = 12
    for name, value in over.items():
        spec[name] = value
    return spec


def qa_spec(method="hle_judge", agent="direct", judge_provider="chutes") -> dict:
    spec = harbor_spec()
    spec["set"].update(
        {
            "set_id": "hle-text",
            "harness": "qa",
            "grading_mode": "qa_runner",
            "qa": {
                "config_id": "hle-text",
                "method": method,
                "pack_sha256": H,
                "index_sha256": ss.canonical_sha256(index_doc()),
                "keys_sha256": H,
                "scan_sha256": ss.canonical_sha256(scan_doc()),
                "replies_visible": "none",
                "call_deadline_seconds": 1800,
            },
        }
    )
    spec["agent"] = agent
    spec["tasks"] = [{"task_id": ITEM, "order": 0, "attempts_allowed": 1}]
    spec["egress"] = {"allow": [], "plans": {"agent": None, "grader": None}}
    spec["model"] = (
        None
        if agent == "oracle"
        else {
            "provider": "openrouter",
            "model": RUN_MODEL,
            "max_turns": None,
            "max_output_tokens": 8192,
            "max_input_tokens": None,
        }
    )
    spec["parallel_trials"] = 1
    spec["limits"]["max_sandbox_members"] = 0
    judged = method in ss.QA_JUDGED_METHODS
    spec["qa"] = {
        "samples": 1,
        "sampling": {},
        "judge": (
            {
                "provider": judge_provider,
                "model": JUDGE_MODEL,
                "settings": {"temperature_micros": 0, "seed": 0, "max_tokens": 8192},
                "template_sha256": H,
            }
            if judged and agent == "direct"
            else None
        ),
        "parallel_calls": 16,
        "calls_per_minute": 4,
    }
    return spec


def test_run_spec_v5_refusal_passes_coherent_specs():
    assert ss.run_spec_v5_refusal(harbor_spec()) is None
    assert ss.run_spec_v5_refusal(harbor_spec(agent="automationbench-api")) is None
    sv = harbor_spec()
    sv["set"]["grading_mode"] = "separate_verifier"
    assert ss.run_spec_v5_refusal(sv) is None
    assert ss.run_spec_v5_refusal(qa_spec()) is None
    assert ss.run_spec_v5_refusal(qa_spec("mcq_letter")) is None
    assert ss.run_spec_v5_refusal(qa_spec(agent="oracle")) is None
    agents = harbor_spec(agent="automationbench-api")
    agents["set"]["agents"] = ["automationbench-api"]
    assert ss.run_spec_v5_refusal(agents) is None
    oracle = harbor_spec(agent="oracle", model=None)
    oracle["set"]["agents"] = ["automationbench-api"]
    assert ss.run_spec_v5_refusal(oracle) is None  # an oracle run is exempt


def _mutated(spec, path, value):
    spec = copy.deepcopy(spec)
    *head, last = path
    target = spec
    for name in head:
        target = target[name]
    if value is KeyError:
        del target[last]
    else:
        target[last] = value
    return spec


@pytest.mark.parametrize(
    "base,path,value,reason",
    [
        ("harbor", ("schema",), ss.RUN_SPEC_SCHEMA_V9, "harness_mode_mismatch"),
        ("harbor", ("set", "harness"), "qa", "harness_mode_mismatch"),
        ("harbor", ("set", "grading_mode"), "qa_runner", "harness_mode_mismatch"),
        ("qa", ("set", "grading_mode"), "shared", "harness_mode_mismatch"),
        ("harbor_sv", ("set", "harness"), "qa", "harness_mode_mismatch"),
        ("harbor", ("set", "harness"), "unlisted", "harness_mode_mismatch"),
        ("harbor", ("agent",), "direct", "agent_not_for_harness"),
        ("harbor", ("agent",), "claude-code", "agent_not_for_harness"),
        ("qa", ("agent",), "terminus-2", "agent_not_for_harness"),
        ("qa", ("agent",), "automationbench-api", "agent_not_for_harness"),
        ("harbor", ("agent",), "unlisted", "agent_not_for_harness"),
        ("harbor", ("set", "agents"), ["automationbench-api"], "agent_not_allowed"),
        ("harbor", ("set", "agents"), [], "agent_not_allowed"),
        (
            "harbor",
            ("set", "agents"),
            ["terminus-2", "terminus-2"],
            "agent_not_allowed",
        ),
        ("harbor", ("set", "agents"), ["Terminus"], "agent_not_allowed"),
        ("harbor", ("limits", "max_sandbox_members"), 0, "members_not_for_harness"),
        ("qa", ("limits", "max_sandbox_members"), 1, "members_not_for_harness"),
        ("harbor", ("qa",), {"samples": 1}, "qa_block_mismatch"),
        ("harbor", ("set", "qa"), {"method": "hle_judge"}, "qa_block_mismatch"),
        ("qa", ("qa",), None, "qa_block_mismatch"),
        ("qa", ("set", "qa", "method"), "exact_match", "qa_block_mismatch"),
        ("qa", ("qa", "judge"), None, "qa_block_mismatch"),
        ("qa_code", ("qa", "judge"), {"provider": "chutes"}, "qa_block_mismatch"),
        ("harbor", ("parallel_trials",), 21, "parallel_trials_out_of_range"),
        ("harbor", ("parallel_trials",), 0, "parallel_trials_out_of_range"),
        ("qa", ("parallel_trials",), 2, "parallel_trials_out_of_range"),
    ],
)
def test_run_spec_v5_refusal_names_the_first_incoherence(base, path, value, reason):
    spec = {
        "harbor": harbor_spec(),
        "qa": qa_spec(),
        "qa_code": qa_spec("mcq_letter"),
        "harbor_sv": _mutated(
            harbor_spec(), ("set", "grading_mode"), "separate_verifier"
        ),
    }[base]
    assert ss.run_spec_v5_refusal(_mutated(spec, path, value)) == reason
    assert ss.run_spec_v5_refusal(harbor_spec(parallel_trials=20)) is None


def rule(view, rule_id, trial_id=None):
    rows = [
        r
        for r in ss.crosscheck(view)["rules"]
        if r["id"] == rule_id and (trial_id is None or r["trial_id"] == trial_id)
    ]
    assert len(rows) <= 1, rows
    return rows[0] if rows else None


def _isolated_view(spec, name):
    rv = v4.RunView(name, spec)
    rv.isolated("agent")
    return rv


def test_j12_and_j14_hold_a_v5_run_to_v4_sessions_and_its_refusal():
    rv = _isolated_view(harbor_spec(), "j14-v5-ok")
    view = rv.view()
    assert rule(view, "J12")["result"] == "pass"
    assert rule(view, "J14")["result"] == "pass"
    # J15 and J16 have rows, not applicable to a shared-grading Harbor trial.
    assert rule(view, "J15", v4.TRIAL_ID)["result"] == "not_applicable"
    assert rule(view, "J16", v4.TRIAL_ID)["result"] == "not_applicable"
    bad = _isolated_view(harbor_spec(parallel_trials=21), "j14-v5-bad").view()
    assert rule(bad, "J14")["result"] == "fail"
    # Run spec v3 still signs only its two grading modes.
    v3spec = v4.run_spec(
        agent="terminus-2", boundary={"mode": "isolated"}, grading_mode="shared"
    )
    v3spec["set"]["grading_mode"] = "separate_verifier"
    v3view = _isolated_view(v3spec, "j14-v3-sv").view()
    assert rule(v3view, "J14")["result"] == "fail"
    assert rule(v3view, "J15") is None and rule(v3view, "J16") is None


# --- J15: a QA run ----------------------------------------------------------------------------


MESSAGES = [{"role": "user", "content": "Synthetic question one?"}]


def index_doc(prompt=None, key_hmac=KEY_HMAC):
    return {
        "schema": "chutes.qa-index.v1",
        "items": [
            {
                "item_id": ITEM,
                "prompt_sha256": prompt or ss.canonical_sha256(MESSAGES),
                "key_hmac": key_hmac,
                "tags": {},
            }
        ],
    }


def scan_doc():
    return {"schema": "chutes.qa-scan.v1", "strings": list(SCAN)}


class QARun:
    """A run spec v5 QA run's runner chain (v4 runner session) with one item: its chat call,
    its judge call, its ``qa_grade``, its result, and the view J15 reads."""

    TRIAL = "run-0b5e.item-0001.a1"

    def __init__(
        self,
        name,
        *,
        method="hle_judge",
        agent="direct",
        judge_provider="chutes",
        spec=None,
        gate=False,
    ):
        self.gate = gate  # requests in the runner gate's byte form
        self.spec = spec or qa_spec(method, agent, judge_provider)
        self.runner = v4.runner_session_v4(
            "tdx",
            label=f"wave5/{name}/runner",
            run_id=v4.RUN_ID,
            run_spec_sha256=ss.canonical_sha256(self.spec),
            provider=None if agent == "oracle" else "openrouter",
        )
        # The runner carries its run's plan (J8), the dual-provider plan when the
        # judge is on Chutes.
        self.runner = v4.replanned(self.runner, ss.runner_plan_for_spec(self.spec))
        self.ch = v4.RunnerChainV4(
            self.runner["session"], self.runner["transcript_key"]
        )
        self.refs: dict = {}
        self.bodies: dict = {}
        self.calls = 0
        self.claims: dict = {}
        self.qa = {"index": index_doc(), "scan": scan_doc()}
        model = self.spec["model"]
        self.ch.start(provider=None if model is None else model["provider"])
        self.ch.at(2_200_000_000)  # after the claim's receipt (J8)
        self.ch.event(
            "run_open",
            corpus._run_open_data(
                run_id=v4.RUN_ID,
                run_spec_sha256=ss.canonical_sha256(self.spec),
                harness=self.spec["set"]["harness"],
                agent=self.spec["agent"],
                provider=None if model is None else model["provider"],
                model=None if model is None else model["model"],
            ),
        )
        self.ch.event(
            "trial_open",
            {
                "trial_id": self.TRIAL,
                "task_id": ITEM,
                "attempt": 1,
                "set_id": self.spec["set"]["set_id"],
                "grading_mode": self.spec["set"]["grading_mode"],
            },
        )

    def ref(self, kind, data: bytes):
        self.refs[(kind, sha(data))] = len(data)
        self.bodies[sha(data)] = base64.b64encode(data).decode("ascii")

    def call(
        self,
        purpose,
        body: dict,
        reply: dict,
        *,
        provider=None,
        digests=True,
        request_override: bytes | None = None,
        **over,
    ):
        self.calls += 1
        call_id = f"c{self.calls:04d}"
        request = request_override or (
            gate_bytes(body) if self.gate else json.dumps(body, sort_keys=True).encode()
        )
        response = json.dumps(reply).encode()
        self.ref("model_request", request)
        self.ref("model_response", response)
        provider = provider or (
            self.spec["model"]["provider"]
            if purpose == "chat"
            else self.spec["qa"]["judge"]["provider"]
        )
        host = ss.PROVIDER_HOSTS[provider]
        data = {
            "call_id": call_id,
            "purpose": purpose,
            "method": "POST",
            "logical_call_id": call_id,
            "wire_attempt": 1,
            "trial_id": self.TRIAL,
            "attempt": 1,
            "provider": provider,
            "url": f"https://{host}/v1/chat/completions",
            "request_sha256": sha(request),
            "request_bytes": len(request),
            "reserved": {"requests": 1, "tokens": 9000},
        }
        if digests:
            data.update(ss.request_digests(json.dumps(body).encode()))
        data.update(over)
        self.ch.accept("model_call", data)
        self.ch.provider_conn(host)
        self.ch.outcome(
            "model_call",
            {
                "call_id": call_id,
                "status": "completed",
                "http_status": 200,
                "response_received": True,
                "response_sha256": sha(response),
                "response_bytes": len(response),
                "withheld": None,
                "delivered": None,
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 5,
                    "total_tokens": 15,
                },
                "tls_peer_spki_sha256": None,
                "error_code": None,
            },
        )
        return call_id, sha(response)

    def chat(self, messages=None, extra=None, **kw):
        # qa_run.request_body through the gate: the spec's sampling (none here), stream false,
        # and max_tokens, which the gate sets by rule (the spec model's cap at most).
        body = {
            "model": RUN_MODEL,
            "messages": messages or MESSAGES,
            "stream": False,
            "max_tokens": 8192,
            **(extra or {}),
        }
        return self.call(
            "chat", body, {"choices": [{"message": {"content": "reply"}}]}, **kw
        )

    def judge(self, **kw):
        body = {
            "model": JUDGE_MODEL,
            "messages": [{"role": "user", "content": "judge it"}],
            "temperature": 0,
            "stream": False,
        }
        return self.call(
            "judge", body, {"choices": [{"message": {"content": "{}"}}]}, **kw
        )

    def grade(self, chat_id, response, judge_ids=(), **over):
        data = grade_data(
            trial_id=self.TRIAL,
            messages_sha256=ss.canonical_sha256(MESSAGES),
            chat_call_id=chat_id,
            response_sha256=response,
            method=self.spec["set"]["qa"]["method"],
            judge_call_ids=list(judge_ids),
            metrics={"confidence": 80} if judge_ids else {},
        )
        data.update(over)
        return self.ch.event("qa_grade", data)

    def honest(self):
        chat_id, response = self.chat()
        judge_ids = []
        if self.spec["qa"]["judge"] is not None:
            judge_ids = [self.judge()[0]]
        grade = self.grade(chat_id, response, judge_ids)
        self.result([grade["seq"]], [1_000_000])
        return self

    def result(self, seqs, scores, *, reward=None, kind="qa_grade"):
        claim = {
            "schema": "chutes.sandbox-trial-result.v2",
            "class": "completed",
            "reward_micros": (ss._mean_micros(scores) if reward is None else reward),
            "detail": [],
            "model_calls": ss.model_calls_aggregate(
                [e["record"] for e in self.ch.entries], self.TRIAL
            ),
            "verdict": {
                "kind": kind,
                "binding": {
                    "sandbox_id": self.runner["session"]["sandbox_id"],
                    "seqs": seqs,
                },
                "parser": "chutes_sandboxes.qa.graders:grade_hle@1",
            },
            "artifacts": None,
        }
        self.claims[self.TRIAL] = claim
        self.ch.event(
            "trial_result",
            {
                "trial_id": self.TRIAL,
                "attempt": 1,
                "result_sha256": ss.canonical_sha256(claim),
                "class": "completed",
                "reward_micros": claim["reward_micros"],
                "detail_codes": [],
            },
        )

    def view(self, *, qa=True):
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
            "bodies": dict(self.bodies),
            "builds": {},
            "imports": {},
            **({"qa": self.qa} if qa else {}),
        }


def j15(view):
    return rule(view, "J15", QARun.TRIAL)


def test_an_honest_qa_run_passes_every_rule_it_states():
    run = QARun("honest").honest()
    view = run.view()
    report = ss.crosscheck(view)
    failed = [r for r in report["rules"] if r["result"] == "fail"]
    assert failed == [], failed
    assert j15(view)["result"] == "pass"
    assert rule(view, "J16", QARun.TRIAL)["result"] == "not_applicable"
    assert (
        rule(view, "J12")["result"] == "pass" and rule(view, "J14")["result"] == "pass"
    )
    code = QARun("honest-code", method="mcq_letter").honest()
    assert j15(code.view())["result"] == "pass"


def test_j15_is_unproven_without_the_pack_view_or_a_body():
    run = QARun("unproven").honest()
    assert j15(run.view(qa=False))["result"] == "unproven"
    view = run.view()
    view["bodies"] = {}
    assert j15(view)["result"] == "unproven"
    flags = ss.evidence_flags(run.view(qa=False))
    assert flags["trials"][QARun.TRIAL]["execution_evidence_complete"] is False
    # A pack document that is not the spec's is not read (unproven, not a run failure).
    view = run.view()
    view["qa"] = {"index": index_doc(prompt=H), "scan": scan_doc()}
    assert j15(view)["result"] == "unproven"


def _failing(build):
    run = build()
    view = run.view()
    assert j15(view)["result"] == "fail", j15(view)


def test_j15_fails_a_chat_call_without_its_digests():
    def build():
        run = QARun("no-digests")
        chat_id, response = run.chat(digests=False)
        judge_id, _ = run.judge()
        run.grade(chat_id, response, [judge_id])
        return run

    _failing(build)


def test_j15_fails_a_request_whose_bytes_are_not_its_digests():
    def build():
        run = QARun("tampered")
        # The envelope is the spec's; only the messages differ from the recorded digests.
        other = {
            "model": RUN_MODEL,
            "messages": [{"role": "user", "content": "else"}],
            "stream": False,
            "max_tokens": 8192,
        }
        chat_id, response = run.chat(request_override=json.dumps(other).encode())
        judge_id, _ = run.judge()
        run.grade(chat_id, response, [judge_id])
        return run

    _failing(build)


def test_j15_fails_messages_outside_the_signed_index():
    def build():
        run = QARun("off-index")
        messages = [{"role": "user", "content": "Another synthetic question?"}]
        chat_id, response = run.chat(messages=messages)
        return run

    _failing(build)


def test_j15_fails_a_request_holding_a_scan_string():
    def build():
        run = QARun("scan-hit")
        run.qa["index"] = index_doc(
            prompt=ss.canonical_sha256(
                [{"role": "user", "content": "The SYNTHETIC answer string"}]
            )
        )
        run.spec["set"]["qa"]["index_sha256"] = ss.canonical_sha256(run.qa["index"])
        # The runner's spec digest moves with the spec: re-open on the new one.
        return _rebuilt(
            run, [{"role": "user", "content": "The SYNTHETIC answer string"}]
        )

    _failing(build)


def _rebuilt(run, messages):
    fresh = QARun.__new__(QARun)
    spec, qa = run.spec, run.qa
    QARun.__init__(fresh, "rebuilt")
    fresh.spec = spec
    fresh.qa = qa
    fresh.runner = v4.runner_session_v4(
        "tdx",
        label="wave5/rebuilt/runner",
        run_id=v4.RUN_ID,
        run_spec_sha256=ss.canonical_sha256(spec),
        provider="openrouter",
    )
    fresh.ch = v4.RunnerChainV4(fresh.runner["session"], fresh.runner["transcript_key"])
    fresh.refs, fresh.bodies, fresh.calls, fresh.claims = {}, {}, 0, {}
    fresh.ch.start(provider="openrouter")
    fresh.ch.at(2_200_000_000)
    fresh.ch.event(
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
    fresh.ch.event(
        "trial_open",
        {
            "trial_id": QARun.TRIAL,
            "task_id": ITEM,
            "attempt": 1,
            "set_id": "hle-text",
            "grading_mode": "qa_runner",
        },
    )
    fresh.chat(messages=messages)
    return fresh


def test_the_same_request_without_a_scan_string_passes_the_scan():
    run = QARun("scan-clean")
    run.qa["index"] = index_doc(
        prompt=ss.canonical_sha256(
            [{"role": "user", "content": "A synthetic question"}]
        )
    )
    run.spec["set"]["qa"]["index_sha256"] = ss.canonical_sha256(run.qa["index"])
    fresh = _rebuilt(run, [{"role": "user", "content": "A synthetic question"}])
    assert j15(fresh.view())["result"] == "pass"


def test_j15_fails_a_chat_call_after_the_answer_key_latch():
    def build():
        run = QARun("after-latch")
        run.ch.event(
            "trial_latch",
            {
                "trial_id": QARun.TRIAL,
                "reason": "answer_key_in_prompt",
                "logical_call_id": None,
                "sandbox_id": None,
            },
        )
        run.chat()
        return run

    _failing(build)


def test_j15_fails_a_judge_call_before_the_chat_calls_are_final():
    def build():
        run = QARun("judge-first")
        judge_id, _ = run.judge()
        chat_id, response = run.chat()
        run.grade(chat_id, response, [judge_id])
        return run

    _failing(build)


def test_j15_fails_a_judge_on_another_provider_or_model():
    def build():
        run = QARun("judge-provider")
        chat_id, response = run.chat()
        judge_id, _ = run.judge(provider="openrouter")
        run.grade(chat_id, response, [judge_id])
        return run

    _failing(build)

    def build_model():
        run = QARun("judge-model")
        chat_id, response = run.chat()
        body = {
            "model": RUN_MODEL,
            "messages": [{"role": "user", "content": "judge"}],
            "stream": False,
        }
        judge_id, _ = run.call("judge", body, {"choices": []})
        run.grade(chat_id, response, [judge_id])
        return run

    _failing(build_model)


@pytest.mark.parametrize(
    "over",
    [
        {"response_sha256": H},
        {"messages_sha256": H},
        {"key_hmac": H},
        {"item_id": "item-0002"},
        {"method": "healthbench_rubric"},
        {"reply_visible": "public"},
        {"chat_call_id": "c0099"},
    ],
)
def test_j15_fails_a_grade_not_bound_to_its_reply_and_key(over):
    run = QARun("grade-" + "-".join(over))
    chat_id, response = run.chat()
    judge_id, _ = run.judge()
    run.grade(chat_id, response, [judge_id], **over)
    assert j15(run.view())["result"] == "fail"


def test_j15_fails_a_grade_naming_a_judge_call_it_did_not_make():
    run = QARun("grade-judge")
    chat_id, response = run.chat()
    run.judge()
    run.grade(chat_id, response, ["c0042"])
    assert j15(run.view())["result"] == "fail"


def test_j15_holds_a_completed_claim_to_its_grades():
    run = QARun("claim-reward")
    chat_id, response = run.chat()
    judge_id, _ = run.judge()
    grade = run.grade(chat_id, response, [judge_id])
    run.result([grade["seq"]], [1_000_000], reward=0)
    assert j15(run.view())["result"] == "fail"
    run = QARun("claim-seqs")
    chat_id, response = run.chat()
    judge_id, _ = run.judge()
    grade = run.grade(chat_id, response, [judge_id])
    run.result([grade["seq"] + 1], [1_000_000])
    assert j15(run.view())["result"] == "fail"
    run = QARun("claim-kind")
    chat_id, response = run.chat()
    judge_id, _ = run.judge()
    grade = run.grade(chat_id, response, [judge_id])
    run.result([grade["seq"]], [1_000_000], kind="harbor_reward_file")
    assert j15(run.view())["result"] == "fail"
    run = QARun("claim-two")
    chat_id, response = run.chat()
    judge_id, _ = run.judge()
    first = run.grade(chat_id, response, [judge_id])
    second = run.grade(chat_id, response, [judge_id])
    run.result([first["seq"], second["seq"]], [1_000_000, 1_000_000])
    assert j15(run.view())["result"] == "fail"  # a sample graded twice


def test_j15_fails_a_qa_grade_in_a_run_of_another_harness():
    spec = harbor_spec()
    spec["model"]["provider"] = "openrouter"
    run = QARun("j15-harbor", spec=spec)
    assert j15(run.view())["result"] == "not_applicable"
    run.ch.event("qa_grade", grade_data(trial_id=QARun.TRIAL))
    assert j15(run.view())["result"] == "fail"


def test_an_oracle_qa_run_makes_no_model_call():
    run = QARun("oracle", agent="oracle")
    run.ch.event(
        "qa_grade",
        grade_data(
            trial_id=QARun.TRIAL,
            messages_sha256=ss.canonical_sha256(MESSAGES),
            judge_call_ids=[],
            metrics={},
        ),
    )
    assert j15(run.view())["result"] == "pass"
    run = QARun("oracle-chat", agent="oracle")
    run.call(
        "chat", {"model": RUN_MODEL, "messages": MESSAGES}, {}, provider="openrouter"
    )
    assert j15(run.view())["result"] == "fail"


# --- J6, J13 and the charges for a judge -------------------------------------------------------


def test_j6_reads_a_judge_calls_host_by_the_judges_provider():
    run = QARun("j6-judge").honest()
    assert rule(run.view(), "J6", QARun.TRIAL)["result"] == "pass"
    run = QARun("j6-judge-host")
    chat_id, response = run.chat()
    judge_id, _ = run.judge(url="https://openrouter.ai/v1/chat/completions")
    run.grade(chat_id, response, [judge_id])
    assert rule(run.view(), "J6", QARun.TRIAL)["result"] == "fail"
    assert ss.call_provider({"purpose": "judge"}, run.spec) == "chutes"
    assert (
        ss.call_provider({"purpose": "models", "model_role": "judge"}, run.spec)
        == "chutes"
    )
    assert ss.call_provider({"purpose": "chat"}, run.spec) == "openrouter"


def test_j13_has_no_findings_from_the_judges_calls():
    run = QARun("j13").honest()
    view = run.view()
    # An OpenRouter run model needs no attestation; the Chutes judge's calls are not J13's.
    assert rule(view, "J13", QARun.TRIAL)["result"] == "not_applicable"
    detail = ss.model_attestation_detail(view)
    assert detail["findings"] == []


def test_a_chutes_judges_attempts_are_charged_like_chat():
    records = [
        {
            "observer": "runner",
            "op": "model_call",
            "stage": "accept",
            "data": call_data(
                "chat", call_id="a", reserved={"requests": 1, "tokens": 100}
            ),
        },
        {
            "observer": "runner",
            "op": "model_call",
            "stage": "accept",
            "data": call_data(
                "judge", call_id="b", reserved={"requests": 1, "tokens": 50}
            ),
        },
        {
            "observer": "runner",
            "op": "model_call",
            "stage": "accept",
            "data": call_data(
                "judge",
                call_id="c",
                provider="openrouter",
                reserved={"requests": 1, "tokens": 70},
            ),
        },
        {
            "observer": "runner",
            "op": "model_call",
            "stage": "accept",
            "data": call_data("models", call_id="d"),
        },
    ]
    assert ss.model_call_charges(records, stored={}) == {"requests": 2, "tokens": 150}
    assert ss.model_call_charges(records[:1], stored={}) == {
        "requests": 1,
        "tokens": 100,
    }


# --- rule 3a: a request that could not be sent, then sent again --------------------------------


def _cut_records(*, not_sent_followed=True, code="request_not_sent", cut_unknown=True):
    agent = corpus.uuid_from("wave5/3a/agent")
    trial = "trial-3a"
    records = []

    def add(op, stage, data):
        records.append(
            {
                "seq": len(records),
                "observer": "runner",
                "op": op,
                "stage": stage,
                "data": data,
            }
        )

    def accept(call_id, logical, attempt):
        add(
            "model_call",
            "accept",
            {
                "call_id": call_id,
                "purpose": "chat",
                "trial_id": trial,
                "logical_call_id": logical,
                "wire_attempt": attempt,
            },
        )

    def outcome(call_id, status, **over):
        add("model_call", "outcome", {"call_id": call_id, "status": status, **over})

    accept("m1", "L1", 1)
    outcome("m1", "outcome_unknown", error_code=code)
    if not_sent_followed:
        accept("m2", "L1", 2)
        outcome("m2", "completed")
    accept("m3", "L2", 1)
    add(
        "sandbox_call",
        "accept",
        {
            "call_id": "s1",
            "trial_id": trial,
            "op": "egress_advance",
            "sandbox_id": agent,
            "params": {"from": "agent", "to": "grading"},
        },
    )
    outcome("m3", "outcome_unknown" if cut_unknown else "completed")
    return records, trial, agent


def test_rule_3a_counts_a_not_sent_attempt_followed_by_its_resend():
    records, trial, agent = _cut_records()
    cut = ss.agent_timeout_cut(records, trial, agent, "runner-sid")
    assert cut is not None and cut["code"] == "agent_timeout" and "L2" in cut["message"]


@pytest.mark.parametrize(
    "kw",
    [{"not_sent_followed": False}, {"code": "transport_error"}, {"cut_unknown": False}],
)
def test_rule_3a_without_the_resend_keeps_the_claim(kw):
    records, trial, agent = _cut_records(**kw)
    assert ss.agent_timeout_cut(records, trial, agent, "runner-sid") is None


# --- J16: the separate verifier's artifact binding ---------------------------------------------


ARCHIVE = b"synthetic artifact archive"
ARTIFACT = {"sha256": sha(ARCHIVE), "bytes": len(ARCHIVE)}


def _td_op(t, op, n, accept, outcome):
    rid = f"op:{corpus.uuid_from(f'{op}/{n}')}"
    t.add(op, "accept", accept, request_id=rid, caller_kind="runner")
    if outcome is not None:
        t.add(op, "outcome", outcome, request_id=rid, caller_kind="runner")


def _tar(path, archive=ARTIFACT, *, get=True, status="completed"):
    if status != "completed":
        return {"status": status}
    data = {
        "status": "completed",
        "path": path,
        "archive": dict(archive),
        "member_manifest_sha256": H,
        "members": 1,
    }
    if get:
        data["exclude"] = []
    return data


def _finish(t):
    v4.close_path(t, None)


class SVRun:
    """A run spec v5 separate-verifier trial: an agent TD (its exec, then its artifact
    download) and a grader TD (the upload, the test exec, the reward read)."""

    def __init__(self, name):
        spec = harbor_spec()
        spec["set"]["grading_mode"] = "separate_verifier"
        self.rv = v4.RunView(name, spec)
        self.name = name
        self.agent = v4.td_session("agent", "tdx", label=f"wave5/{name}/agent")
        self.grader = v4.td_session("grader", "tdx", label=f"wave5/{name}/grader")
        self.claim = None
        self.reward_seq = None

    def agent_td(self, *, exec_after=False, download=ARTIFACT, path="/logs/artifacts"):
        t = v4.chain(self.agent)
        t.open()
        t.health()
        t.begin()
        t.exec_accept("e1", caller="runner")
        t.exec_outcome("e1", caller="runner")
        if download is not None:
            _td_op(t, "tar_get", 1, {"path": path, "exclude": []}, _tar(path, download))
        if exec_after:
            t.exec_accept("e2", caller="runner")
            t.exec_outcome("e2", caller="runner")
        _finish(t)
        self.rv.add(self.agent, t)
        return t

    def grader_td(
        self,
        *,
        upload=ARTIFACT,
        path="/logs/artifacts",
        status="completed",
        test_exec=True,
        outcome=True,
    ):
        t = v4.chain(self.grader)
        t.open()
        t.health()
        t.begin()
        if upload is not None:
            _td_op(
                t,
                "tar_put",
                1,
                {"path": path},
                _tar(path, upload, get=False, status=status) if outcome else None,
            )
        self.reward_seq = None
        if test_exec:
            t.exec_accept("t1", caller="runner")
            t.exec_outcome("t1", caller="runner")
            rid = f"op:{corpus.uuid_from('file_get/reward')}"
            reward = b"1\n"
            t.add(
                "file_get",
                "accept",
                {"path": "/logs/verifier/reward.txt"},
                request_id=rid,
                caller_kind="runner",
            )
            self.reward_seq = t.add(
                "file_get",
                "outcome",
                {
                    "status": "completed",
                    "path": "/logs/verifier/reward.txt",
                    "size": len(reward),
                    "sha256": sha(reward),
                },
                request_id=rid,
                caller_kind="runner",
            )["seq"]
        _finish(t)
        self.rv.add(self.grader, t)
        return t

    def claim_for(
        self,
        transfers,
        *,
        completed=True,
        verdict_sandbox=None,
        verdict_seq=None,
        verdict=True,
    ):
        self.claim = {
            "schema": "chutes.sandbox-trial-result.v2",
            "class": "completed" if completed else "failed",
            "artifacts": transfers,
            "verdict": (
                None
                if not verdict
                else {
                    "kind": "harbor_reward_file",
                    "binding": {
                        "sandbox_id": verdict_sandbox
                        or self.grader["session"]["sandbox_id"],
                        "seq": self.reward_seq if verdict_seq is None else verdict_seq,
                        "op": "file_get",
                        "path": "/logs/verifier/reward.txt",
                        "stream": None,
                        "sha256": sha(b"1\n"),
                        "bytes": 2,
                    },
                    "parser": "harbor.verifier:reward_file@0.25.0",
                }
            ),
        }

    def view(self):
        view = self.rv.view()
        if self.claim is not None:
            view["claims"] = {v4.TRIAL_ID: self.claim}
        return view

    def transfers(self):
        agent = self.rv.sandboxes[self.agent["session"]["sandbox_id"]]["records"]
        grader = self.rv.sandboxes[self.grader["session"]["sandbox_id"]]["records"]
        return ss.artifact_binding(
            [e["record"] for e in agent], [e["record"] for e in grader]
        )["transfers"]


def j16(view):
    return rule(view, "J16", v4.TRIAL_ID)


def test_an_honest_separate_verifier_trial_is_bound():
    run = SVRun("sv-honest")
    run.agent_td()
    run.grader_td()
    transfers = run.transfers()
    assert transfers == [
        {
            "path": "/logs/artifacts",
            "agent_download_seq": transfers[0]["agent_download_seq"],
            "grader_upload_seq": transfers[0]["grader_upload_seq"],
            **ARTIFACT,
        }
    ]
    assert j16(run.view())["result"] == "pass"  # no claim yet
    run.claim_for(transfers)
    view = run.view()
    assert j16(view)["result"] == "pass"
    assert rule(view, "J15", v4.TRIAL_ID)["result"] == "not_applicable"
    assert rule(view, "J14")["result"] == "pass"


def test_j16_fails_bytes_the_agent_td_did_not_produce():
    run = SVRun("sv-foreign")
    run.agent_td()
    run.grader_td(upload={"sha256": H, "bytes": len(ARCHIVE)})
    assert j16(run.view())["result"] == "fail"
    run = SVRun("sv-path")
    run.agent_td()
    run.grader_td(path="/tests")
    assert j16(run.view())["result"] == "fail"


def test_j16_fails_a_download_before_the_agents_last_exec():
    run = SVRun("sv-early")
    run.agent_td(exec_after=True)
    run.grader_td()
    assert j16(run.view())["result"] == "fail"


def test_j16_fails_an_upload_with_no_decided_outcome_or_no_test_exec_after_it():
    # A scored claim fails on them; an unscored one (no claim yet, or a failed claim
    # without a verdict) is consistent with them.
    run = SVRun("sv-unknown")
    run.agent_td()
    run.grader_td(status="outcome_unknown")
    assert j16(run.view())["result"] == "pass"
    run.claim_for([])
    assert j16(run.view())["result"] == "fail"
    run.claim_for([], completed=False, verdict=False)
    assert j16(run.view())["result"] == "pass"
    run = SVRun("sv-no-exec")
    run.agent_td()
    run.grader_td(test_exec=False)
    assert j16(run.view())["result"] == "pass"
    run.claim_for(run.transfers(), verdict_seq=10**6)
    assert j16(run.view())["result"] == "fail"
    # A failed upload may have written part of an archive: a scored trial fails.
    run = SVRun("sv-failed-upload")
    run.agent_td()
    t = v4.chain(run.grader)
    t.open()
    t.health()
    t.begin()
    _td_op(
        t,
        "tar_put",
        1,
        {"path": "/logs/artifacts"},
        {"status": "failed", "error_code": "file_not_found"},
    )
    _finish(t)
    run.rv.add(run.grader, t)
    run.claim_for([])
    assert j16(run.view())["result"] == "fail"
    run.claim_for([], completed=False, verdict=False)
    assert j16(run.view())["result"] == "pass"


def test_j16_holds_the_claim_to_the_transfers_and_the_grader():
    run = SVRun("sv-claim")
    run.agent_td()
    run.grader_td()
    transfers = run.transfers()
    for listed in (
        [],
        [{**transfers[0], "sha256": H}],
        [{**transfers[0], "agent_download_seq": 0}],
        [{**transfers[0], "agent_download_seq": [0]}],
        None,
    ):
        run.claim_for(listed)
        assert j16(run.view())["result"] == "fail", listed
    run.claim_for(transfers, verdict_sandbox=run.agent["session"]["sandbox_id"])
    assert j16(run.view())["result"] == "fail"
    run.claim_for(transfers, verdict_seq=transfers[0]["grader_upload_seq"] - 1)
    assert j16(run.view())["result"] == "fail"


def test_j16_without_a_grader_passes_only_an_unscored_trial():
    run = SVRun("sv-no-grader")
    run.agent_td()
    run.claim_for([], completed=False, verdict=False)
    assert j16(run.view())["result"] == "pass"
    run.claim_for([], completed=True)
    assert j16(run.view())["result"] == "fail"
    run.claim_for(
        [], completed=False
    )  # a failed claim with a verdict is scored
    assert j16(run.view())["result"] == "fail"
    # Nor does an unscored trial list a transfer without a grader.
    listed = {
        "path": "/logs/artifacts",
        "agent_download_seq": 5,
        "grader_upload_seq": 6,
        **ARTIFACT,
    }
    run.claim_for([listed], completed=False, verdict=False)
    assert j16(run.view())["result"] == "fail"


def test_j16_is_unproven_without_a_bound_tds_transcript():
    run = SVRun("sv-without")
    run.agent_td()
    run.grader_td()
    view = run.view()
    grader = run.grader["session"]["sandbox_id"]
    view["tds_without_transcript"] = [grader]
    view["sandboxes"][grader] = {
        **view["sandboxes"][grader],
        "session": None,
        "session_signature": None,
        "records": [],
    }
    assert j16(view)["result"] == "unproven"


def test_artifact_binding_reports_its_first_failure():
    out = ss.artifact_binding([], [])
    assert out["result"] == "pass" and out["downloads"] == [] and out["transfers"] == []


# --- artifacts, sampling and the grader image -------------------------------------------------


def _agent_chain(run, steps):
    """The agent TD with ``steps`` after its begin: ("exec", n), ("stat", path),
    ("get", path, archive) or ("put", path, archive)."""
    t = v4.chain(run.agent)
    t.open()
    t.health()
    t.begin()
    for n, step in enumerate(steps):
        if step[0] == "exec":
            t.exec_accept(f"e{n}", caller="runner")
            t.exec_outcome(f"e{n}", caller="runner")
        elif step[0] == "stat":
            _td_op(
                t,
                "stat",
                f"a{n}",
                {"path": step[1]},
                {
                    "status": "completed",
                    "path": step[1],
                    "exists": True,
                    "is_file": False,
                    "is_dir": True,
                    "size": None,
                    "mode": None,
                },
            )
        elif step[0] == "get":
            _td_op(
                t,
                "tar_get",
                f"a{n}",
                {"path": step[1], "exclude": []},
                _tar(step[1], step[2]),
            )
        else:
            _td_op(
                t,
                "tar_put",
                f"a{n}",
                {"path": step[1]},
                _tar(step[1], step[2], get=False),
            )
    _finish(t)
    run.rv.add(run.agent, t)


def _grader_chain(run, uploads, *, failed_first=False):
    t = v4.chain(run.grader)
    t.open()
    t.health()
    t.begin()
    if failed_first:
        _td_op(
            t,
            "tar_put",
            "g-bad",
            {"path": "/logs/artifacts"},
            {"status": "failed", "error_code": "file_not_found"},
        )
    for n, (path, archive) in enumerate(uploads):
        _td_op(t, "tar_put", f"g{n}", {"path": path}, _tar(path, archive, get=False))
    t.exec_accept("t1", caller="runner")
    t.exec_outcome("t1", caller="runner")
    rid = f"op:{corpus.uuid_from('file_get/reward')}"
    reward = b"1\n"
    t.add(
        "file_get",
        "accept",
        {"path": "/logs/verifier/reward.txt"},
        request_id=rid,
        caller_kind="runner",
    )
    run.reward_seq = t.add(
        "file_get",
        "outcome",
        {
            "status": "completed",
            "path": "/logs/verifier/reward.txt",
            "size": len(reward),
            "sha256": sha(reward),
        },
        request_id=rid,
        caller_kind="runner",
    )["seq"]
    _finish(t)
    run.rv.add(run.grader, t)


OTHER = {"sha256": sha(b"collect output"), "bytes": 14}


def _scored(run):
    run.claim_for(run.transfers())
    return j16(run.view())["result"]


def test_bytes_put_into_the_agent_td_after_its_last_exec_are_no_artifact():
    run = SVRun("r1-b1")
    _agent_chain(
        run,
        [
            ("exec",),
            ("exec",),
            ("put", "/logs/artifacts", ARTIFACT),
            ("get", "/logs/artifacts", ARTIFACT),
        ],
    )
    _grader_chain(run, [("/logs/artifacts", ARTIFACT)])
    assert j16(run.view())["result"] == "fail"
    # Harbor's honest order: /logs/agent is put back before the collect hooks and downloads.
    run = SVRun("r1-b1-honest")
    _agent_chain(
        run,
        [
            ("exec",),
            ("get", "/logs/agent", OTHER),
            ("put", "/logs/agent", OTHER),
            ("exec",),
            ("get", "/logs/artifacts", ARTIFACT),
        ],
    )
    _grader_chain(run, [("/logs/artifacts", ARTIFACT)])
    assert _scored(run) == "pass"


def test_a_scored_trial_delivers_every_artifact_download():
    run = SVRun("r1-b2-none")
    _agent_chain(run, [("exec",), ("get", "/logs/artifacts", ARTIFACT)])
    _grader_chain(run, [])
    assert _scored(run) == "fail"  # the collect output never reached the grader
    run = SVRun("r1-b2-partial")
    _agent_chain(
        run,
        [
            ("exec",),
            ("stat", "/logs/artifacts"),
            ("get", "/logs/artifacts", ARTIFACT),
            ("stat", "/app/out"),
            ("get", "/app/out", OTHER),
        ],
    )
    _grader_chain(run, [("/logs/artifacts", ARTIFACT)])
    assert _scored(run) == "fail"
    # Unscored, the same trial is bound (nothing graded on missing input).
    run.claim_for(run.transfers(), completed=False, verdict=False)
    assert j16(run.view())["result"] == "pass"


def test_two_artifacts_bind_with_stat_probes_not_exec_probes():
    run = SVRun("r1-m1-stat")
    _agent_chain(
        run,
        [
            ("exec",),
            ("stat", "/logs/artifacts"),
            ("get", "/logs/artifacts", ARTIFACT),
            ("stat", "/app/out"),
            ("get", "/app/out", OTHER),
        ],
    )
    _grader_chain(run, [("/logs/artifacts", ARTIFACT), ("/app/out", OTHER)])
    assert _scored(run) == "pass"
    # Harbor's `test -d` exec before each download leaves the first one before the last exec.
    run = SVRun("r1-m1-exec")
    _agent_chain(
        run,
        [
            ("exec",),
            ("exec",),
            ("get", "/logs/artifacts", ARTIFACT),
            ("exec",),
            ("get", "/app/out", OTHER),
        ],
    )
    _grader_chain(run, [("/logs/artifacts", ARTIFACT), ("/app/out", OTHER)])
    assert j16(run.view())["result"] == "fail"


def test_a_failed_upload_before_a_good_one_fails():
    run = SVRun("r1-m2")
    _agent_chain(run, [("exec",), ("get", "/logs/artifacts", ARTIFACT)])
    _grader_chain(run, [("/logs/artifacts", ARTIFACT)], failed_first=True)
    assert _scored(run) == "fail"


def test_the_rules_failure_codes():
    assert ss.RULE_FAILURE_CODES == {"J15": "qa_unbound", "J16": "artifacts_unbound"}
    assert ss.ARTIFACT_LAST_CHANGE_OPS == ("exec", "process_start")


def test_the_request_outside_its_messages_is_the_specs():
    for name, extra in (
        ("key-elsewhere", {"metadata": {"hint": "synthetic answer string"}}),
        ("unsigned-sampling", {"temperature": 1.7}),
        ("tools", {"tools": []}),
    ):
        run = QARun("r1-b3-" + name)
        chat_id, response = run.chat(extra=extra)
        judge_id, _ = run.judge()
        run.grade(chat_id, response, [judge_id])
        assert j15(run.view())["result"] == "fail", name
    run = QARun("r1-b3-cap")
    chat_id, response = run.chat(extra={"max_tokens": 8193})
    judge_id, _ = run.judge()
    run.grade(chat_id, response, [judge_id])
    assert j15(run.view())["result"] == "fail"
    spec = qa_spec()
    spec["qa"]["sampling"] = {
        "temperature_micros": 500000,
        "reasoning_effort": "high",
        "max_tokens": 100,
    }
    good = {
        "model": RUN_MODEL,
        "messages": MESSAGES,
        "stream": False,
        "max_tokens": 100,
        "temperature": 0.5,
        "reasoning_effort": "high",
    }
    assert ss.qa_envelope_ok(good, spec)
    assert not ss.qa_envelope_ok({**good, "max_tokens": 101}, spec)
    assert not ss.qa_envelope_ok({**good, "temperature": 0.6}, spec)
    assert not ss.qa_envelope_ok({**good, "temperature": "0.5"}, spec)
    assert not ss.qa_envelope_ok({**good, "stream": True}, spec)


@pytest.mark.parametrize(
    "sampling,ok",
    [
        ({}, True),
        ({"temperature_micros": 500000, "seed": 7, "reasoning_effort": "low"}, True),
        ({"stop": ["x"]}, False),
        ({"logit_bias": {"1": 2}}, False),
        ({"temperature_micros": "0.5"}, False),
        ({"temperature_micros": True}, False),
        ({"temperature": 0.5}, False),  # a float is refused
        ({"temperature_micros": 500000.0}, False),
        ({"temperature_micros": 2_000_001}, False),
        ({"top_p_micros": -1}, False),
        ({"top_k": 1.0}, False),
        ({"reasoning_effort": "extreme"}, False),
        (None, False),
    ],
)
def test_run_spec_v5_sampling_is_check_samplings_form(sampling, ok):
    spec = qa_spec()
    spec["qa"]["sampling"] = sampling
    assert ss.qa_sampling_ok(sampling) is ok
    assert (ss.run_spec_v5_refusal(spec) is None) is ok
    if not ok:
        assert ss.run_spec_v5_refusal(spec) == "qa_block_mismatch"


@pytest.mark.parametrize("mode", ["patch_transfer", "separate_verifier"])
def test_a_grader_image_for_the_two_grader_modes(mode):
    spec = harbor_spec()
    spec["set"]["grading_mode"] = mode
    assert ss.run_spec_v5_refusal(spec) is None
    spec["tasks"][0]["images"]["grader"] = None
    assert ss.run_spec_v5_refusal(spec) == "grader_image_missing"
    shared = harbor_spec()
    shared["tasks"][0]["images"]["grader"] = None
    assert ss.run_spec_v5_refusal(shared) is None


@pytest.mark.parametrize(
    "schema", [ss.RECORD_SCHEMA_V2, ss.RECORD_SCHEMA_V3, ss.RECORD_SCHEMA_V5]
)
def test_runner_chains_but_v4_keep_the_values_before_run_spec_v5(schema):
    for mode in ("separate_verifier", "qa_runner"):
        data = {
            "trial_id": "t1",
            "task_id": "x",
            "attempt": 1,
            "set_id": "s",
            "grading_mode": mode,
        }
        refused(_runner_record("trial_open", "event", data, schema), "grading_mode")
        ss.validate_runner_record(_runner_record("trial_open", "event", data))  # v4
    agent = "claude-code" if schema == ss.RECORD_SCHEMA_V5 else "terminus-2"
    refused(
        _runner_record(
            "run_open",
            "event",
            corpus._run_open_data(harness="qa", agent=agent),
            schema,
        ),
        "harness",
    )
    latch = {
        "trial_id": "t1",
        "reason": "answer_key_in_prompt",
        "logical_call_id": None,
        "sandbox_id": None,
    }
    refused(_runner_record("trial_latch", "event", latch, schema), "reason")
    ss.validate_runner_record(_runner_record("trial_latch", "event", latch))
    if schema != ss.RECORD_SCHEMA_V5:
        for new in ("direct", "automationbench-api"):
            refused(
                _runner_record(
                    "run_open", "event", corpus._run_open_data(agent=new), schema
                ),
                "agent",
            )
        refused(
            _runner_record("model_call", "accept", call_data("judge"), schema),
            "v4 runner",
        )
        refused(
            _runner_record(
                "model_call",
                "accept",
                call_data("chat", messages_sha256=H, envelope_sha256=H),
                schema,
            ),
            "v4 runner",
        )
        refused(
            _runner_record(
                "model_call",
                "accept",
                call_data(
                    "models", model_role="judge", url="https://llm.chutes.ai/v1/models"
                ),
                schema,
            ),
            "v4 runner",
        )
        # The values they had stay accepted.
        ss.validate_runner_record(
            _runner_record("run_open", "event", corpus._run_open_data(), schema)
        )
    for name in ("HARNESSES", "RUN_AGENTS", "LATCH_REASONS"):
        assert getattr(ss, name)[: len(getattr(ss, name + "_V3"))] == getattr(
            ss, name + "_V3"
        )


# --- run spec v5's optional billing -------------------------------------------------------------


BILLING = {"provider": "chutes", "account": "5f0c6a8e-2d1b-4c3a-9e7f-0a1b2c3d4e5f"}


def test_billing_is_optional_and_closed():
    spec = harbor_spec()
    assert "billing" not in spec and ss.run_spec_v5_refusal(spec) is None
    assert ss.run_spec_v5_refusal(harbor_spec(billing=dict(BILLING))) is None
    assert ss.BILLING_KEYS == ("provider", "account") and ss.BILLING_PROVIDERS == (
        "chutes",
    )
    for bad in (
        None,
        {},
        {"provider": "chutes"},
        {**BILLING, "token": "x"},
        {**BILLING, "provider": "openrouter"},
        {**BILLING, "account": ""},
        {**BILLING, "account": "a b"},
        {**BILLING, "account": "x" * 129},
        {**BILLING, "account": "é"},
        {**BILLING, "account": 7},
        [BILLING],
    ):
        assert (
            ss.run_spec_v5_refusal(harbor_spec(billing=bad)) == "billing_mismatch"
        ), bad


def test_billing_names_the_run_models_provider():
    openrouter = harbor_spec(billing=dict(BILLING))
    openrouter["model"]["provider"] = "openrouter"
    assert ss.run_spec_v5_refusal(openrouter) == "billing_mismatch"
    openrouter.pop("billing")
    assert (
        ss.run_spec_v5_refusal(openrouter) is None
    )  # an OpenRouter run has no billing
    oracle = harbor_spec(agent="oracle", model=None, billing=dict(BILLING))
    assert ss.run_spec_v5_refusal(oracle) == "billing_mismatch"
    oracle.pop("billing")
    assert ss.run_spec_v5_refusal(oracle) is None


def test_a_token_shaped_billing_account_is_still_only_a_string():
    # The module checks the form; that the account is an id and never a credential is the
    # producer's check.
    tokenish = {**BILLING, "account": "cpk_" + "a1" * 30}
    assert ss.billing_ok(tokenish, harbor_spec())


def test_j14_holds_a_v5_run_to_its_billing():
    good = _isolated_view(harbor_spec(billing=dict(BILLING)), "billing-ok").view()
    assert rule(good, "J14")["result"] == "pass"
    bad = _isolated_view(
        harbor_spec(billing={**BILLING, "account": "a b"}), "billing-bad"
    ).view()
    assert rule(bad, "J14")["result"] == "fail"


# --- late uploads, failed claims and sampling ----------------------------------------------------


LOGS = {"sha256": sha(b"agent logs"), "bytes": 10}


def _grader_steps(run, steps):
    """The grader TD with ``steps`` after its begin: ("exec",), ("put", path, archive[, status])
    or ("reward",) (the verdict's file_get)."""
    t = v4.chain(run.grader)
    t.open()
    t.health()
    t.begin()
    for n, step in enumerate(steps):
        if step[0] == "exec":
            t.exec_accept(f"t{n}", caller="runner")
            t.exec_outcome(f"t{n}", caller="runner")
        elif step[0] == "put":
            status = step[3] if len(step) > 3 else "completed"
            outcome = (
                _tar(step[1], step[2], get=False)
                if status == "completed"
                else {"status": "failed", "error_code": "file_not_found"}
            )
            _td_op(t, "tar_put", f"g{n}", {"path": step[1]}, outcome)
        else:
            rid = f"op:{corpus.uuid_from('file_get/reward')}"
            reward = b"1\n"
            t.add(
                "file_get",
                "accept",
                {"path": "/logs/verifier/reward.txt"},
                request_id=rid,
                caller_kind="runner",
            )
            run.reward_seq = t.add(
                "file_get",
                "outcome",
                {
                    "status": "completed",
                    "path": "/logs/verifier/reward.txt",
                    "size": len(reward),
                    "sha256": sha(reward),
                },
                request_id=rid,
                caller_kind="runner",
            )["seq"]
    _finish(t)
    run.rv.add(run.grader, t)


def test_honest_harbor_order_without_collect_hook_and_stat_probes():
    # Harbor 0.25 single-step without [[verifier.collect]]: the agent; its logs downloaded; the
    # adapter's upload-back (`mkdir -p` exec, tar_put /logs/agent); the artifact download.
    run = SVRun("r2-nocollect")
    _agent_chain(
        run,
        [
            ("exec",),
            ("get", "/logs/agent", LOGS),
            ("exec",),
            ("put", "/logs/agent", LOGS),
            ("stat", "/logs/artifacts"),
            ("get", "/logs/artifacts", ARTIFACT),
        ],
    )
    _grader_steps(
        run,
        [
            ("exec",),
            ("exec",),
            ("put", "/logs/artifacts", ARTIFACT),
            ("exec",),
            ("reward",),
        ],
    )
    agent = run.rv.sandboxes[run.agent["session"]["sandbox_id"]]["records"]
    grader = run.rv.sandboxes[run.grader["session"]["sandbox_id"]]["records"]
    binding = ss.artifact_binding(
        [e["record"] for e in agent], [e["record"] for e in grader]
    )
    assert binding["result"] == "pass"
    assert [put["path"] for put in binding["late_puts"]] == ["/logs/agent"]  # recorded
    run.claim_for(binding["transfers"])
    assert j16(run.view())["result"] == "pass"


@pytest.mark.parametrize(
    "path", ["/logs/artifacts", "/logs", "/logs/artifacts/x.txt", "/"]
)
def test_a_late_put_where_an_artifact_is_read_fails(path):
    run = SVRun("r2-late-put" + path.replace("/", "-"))
    _agent_chain(
        run,
        [("exec",), ("put", path, OTHER), ("get", "/logs/artifacts", ARTIFACT)],
    )
    _grader_steps(run, [("put", "/logs/artifacts", ARTIFACT), ("exec",), ("reward",)])
    assert j16(run.view())["result"] == "fail"  # no claim needed: a contradiction
    run.claim_for([], completed=False, verdict=False)
    assert j16(run.view())["result"] == "fail"


def test_paths_overlap_is_component_wise():
    assert ss._paths_overlap("/logs/agent", "/logs/agent/")
    assert ss._paths_overlap("/logs", "/logs/artifacts/a")
    assert not ss._paths_overlap("/logs/agent", "/logs/artifacts")
    assert not ss._paths_overlap("/logs/art", "/logs/artifacts")
    assert not ss._paths_overlap(None, "/logs")


def test_failed_claim_with_a_verdict_escapes_the_scored_checks():
    # Rule 3a's candidate (a `failed` claim with a verdict) is scored: the collect output that
    # never reached the grader fails J16 as for `completed`.
    run = SVRun("r2-3a")
    _agent_chain(
        run,
        [
            ("exec",),
            ("exec",),
            ("get", "/logs/artifacts", ARTIFACT),
            ("get", "/out/model.patch", OTHER),
        ],
    )
    _grader_steps(
        run, [("exec",), ("put", "/logs/artifacts", ARTIFACT), ("exec",), ("reward",)]
    )
    run.claim_for(run.transfers(), completed=False)
    assert run.claim["verdict"] is not None
    assert j16(run.view())["result"] == "fail"
    run.claim_for(run.transfers(), completed=True)
    assert j16(run.view())["result"] == "fail"
    run.claim_for(run.transfers(), completed=False, verdict=False)
    assert (
        j16(run.view())["result"] == "pass"
    )  # unscored: nothing graded on missing input


def test_failed_claim_with_failed_grader_upload():
    run = SVRun("r2-failed-claim")
    _agent_chain(run, [("exec",), ("exec",), ("get", "/logs/artifacts", ARTIFACT)])
    _grader_steps(run, [("exec",), ("put", "/logs/artifacts", ARTIFACT, "failed")])
    run.claim_for([], completed=False, verdict=False)
    view = run.view()
    assert j16(view)["result"] == "pass"
    assert "J16" not in {
        r["id"] for r in ss.crosscheck(view)["rules"] if r["result"] == "fail"
    }


def test_an_unscored_claim_still_fails_a_positive_contradiction():
    run = SVRun("r2-unscored-foreign")
    _agent_chain(run, [("exec",), ("get", "/logs/artifacts", ARTIFACT)])
    _grader_steps(run, [("put", "/logs/artifacts", OTHER), ("exec",)])
    run.claim_for([], completed=False, verdict=False)
    assert j16(run.view())["result"] == "fail"  # bytes no artifact download names
    run = SVRun("r2-unscored-listing")
    _agent_chain(run, [("exec",), ("get", "/logs/artifacts", ARTIFACT)])
    _grader_steps(run, [("put", "/logs/artifacts", ARTIFACT, "failed")])
    run.claim_for(
        [
            {
                "path": "/logs/artifacts",
                "agent_download_seq": 5,
                "grader_upload_seq": 6,
                **ARTIFACT,
            }
        ],
        completed=False,
        verdict=False,
    )
    assert (
        j16(run.view())["result"] == "fail"
    )  # a listing that differs from the transfers


def test_float_sampling_spec_is_refused():
    spec = qa_spec()
    spec["qa"]["sampling"] = {"temperature": 0.7, "top_p": 0.95}
    assert ss.run_spec_v5_refusal(spec) == "qa_block_mismatch"
    spec["qa"]["sampling"] = {}
    spec["qa"]["judge"]["settings"] = {"temperature": 0.3}
    assert (
        ss.run_spec_v5_refusal(spec) == "qa_block_mismatch"
    )  # the judge's settings too


def _micros_run(name, request_extra):
    spec = qa_spec()
    spec["qa"]["sampling"] = {"temperature_micros": 700000, "top_p_micros": 950000}
    spec["set"]["qa"]["index_sha256"] = ss.canonical_sha256(index_doc())
    run = QARun(name, spec=spec)
    chat_id, response = run.chat(extra=request_extra)
    judge_id, _ = run.judge()
    run.grade(chat_id, response, [judge_id])
    return run


def test_micros_sampling_is_admitted_hashed_and_sent_as_numbers():
    spec = qa_spec()
    spec["qa"]["sampling"] = {"temperature_micros": 700000, "top_p_micros": 950000}
    assert ss.run_spec_v5_refusal(spec) is None
    assert len(ss.canonical_sha256(spec)) == 64  # no float: the spec hashes
    run = _micros_run("r2-micros", {"temperature": 0.7, "top_p": 0.95})
    assert j15(run.view())["result"] == "pass"


def test_a_request_one_micro_off_fails_j15():
    run = _micros_run("r2-micros-off", {"temperature": 0.700001, "top_p": 0.95})
    assert j15(run.view())["result"] == "fail"
    run = _micros_run("r2-micros-missing", {"temperature": 0.7})
    assert j15(run.view())["result"] == "fail"


# --- a QA export's bodies withheld by rule ---------------------------------------------------


def gate_bytes(body):
    """The runner gate's request bytes: the body's key order, compact, ASCII, no NaN."""
    return json.dumps(body, separators=(",", ":"), allow_nan=False).encode()


def _model_calls(view):
    records = [entry["record"] for entry in view["runner"]["records"]]
    outcomes = {
        r["data"]["call_id"]: r["data"]
        for r in records
        if r["op"] == "model_call" and r["stage"] == "outcome"
    }
    return [
        (r["data"], outcomes.get(r["data"]["call_id"]))
        for r in records
        if r["op"] == "model_call" and r["stage"] == "accept"
    ]


def withhold(view, *, replies=True):
    """``view`` as a QA export carries it: every chat and judge request (with its envelope),
    every judge reply and, with ``replies``, every chat reply left out of ``bodies`` and
    ``blobs`` and listed in ``qa_withheld``."""
    view = copy.deepcopy(view)
    entries = []
    for data, outcome in _model_calls(view):
        raw = base64.b64decode(view["bodies"][data["request_sha256"]])
        entries.append(
            ss.qa_withheld_entry(
                "model_request",
                data["call_id"],
                data["request_sha256"],
                data["request_bytes"],
                raw,
            )
        )
        if data["purpose"] == "judge" or replies:
            entries.append(
                ss.qa_withheld_entry(
                    ss.MODEL_RESPONSE_KINDS[data["purpose"]],
                    data["call_id"],
                    outcome["response_sha256"],
                    outcome["response_bytes"],
                )
            )
    for entry in entries:
        view["bodies"].pop(entry["sha256"], None)
        view["blobs"].pop(entry["sha256"], None)
    view["qa_withheld"] = entries
    return view


def checked(view):
    """``check_run_bundle`` over ``view`` (availability from the bytes it carries): its state,
    ``{rule: result}`` for the one trial and the run, the trial's completeness and the report's
    ``withheld_by_rule``."""
    out = ss.check_run_bundle(view)
    report = out["crosscheck"]
    rows = {
        r["id"]: r["result"]
        for r in report["rules"]
        if r["trial_id"] in (QARun.TRIAL, None)
    }
    trial = out["flags"]["trials"][QARun.TRIAL]
    return (
        report["state"],
        rows,
        trial["execution_evidence_complete"],
        report.get("withheld_by_rule"),
    )


def _j6(view):
    return checked(view)[1]["J6"]


def _entry(view, kind, purpose="chat"):
    calls = {data["call_id"]: data["purpose"] for data, _ in _model_calls(view)}
    return next(
        i
        for i, entry in enumerate(view["qa_withheld"])
        if entry["kind"] == kind and calls[entry["call_id"]] == purpose
    )


def test_an_honest_qa_export_with_the_rules_bodies_withheld_passes():
    """The probe: the offline check over an honest QA run's export."""
    view = QARun("w51-honest").honest().view()
    state, rows, complete, count = checked(view)
    assert (rows["J6"], rows["J15"], complete, count) == ("pass", "pass", True, 0)
    # The probe's cut: the bodies left out and not listed fail J6 (missing).
    bare = withhold(view)
    del bare["qa_withheld"]
    cut_state, cut, cut_complete, _ = checked(bare)
    assert (cut_state, cut["J6"], cut_complete) == ("fail", "fail", False)
    # Listed by rule they are accounted for: J15's messages and scan checks are withheld.
    cut_state, cut, cut_complete, count = checked(withhold(view))
    assert (cut_state, cut["J6"], cut["J15"]) == (state, "pass", "withheld")
    assert (cut_complete, count) == (True, 4)
    assert {k: v for k, v in cut.items() if k != "J15"} == {
        k: v for k, v in rows.items() if k != "J15"
    }
    # replies_visible "none": the run model's reply may be carried as well.
    _, cut, cut_complete, count = checked(withhold(view, replies=False))
    assert (cut["J6"], cut["J15"], cut_complete, count) == (
        "pass",
        "withheld",
        True,
        3,
    )
    # The run's own flag (a closed chain, a manifest, the runner's collateral) counts them too;
    # only the flag is read here.
    run = QARun("w51-run-flag").honest()
    run.ch.close_s1()
    full = run.view()
    full["manifest"] = {"schema": "synthetic"}
    full["runner"]["collateral"] = {"documents_sha256": H}
    for cut_view, complete in ((full, True), (withhold(full), True)):
        flags = ss.check_run_bundle(cut_view)["flags"]
        assert flags["execution_evidence_complete"] is complete
    bare = withhold(full)
    del bare["qa_withheld"]
    assert ss.check_run_bundle(bare)["flags"]["execution_evidence_complete"] is False


def test_one_extra_withheld_body_fails():
    spec = qa_spec()
    spec["set"]["qa"]["replies_visible"] = "public"
    public = QARun("w51-public", spec=spec).honest().view()
    assert _j6(withhold(public, replies=False)) == "pass"
    assert _j6(withhold(public)) == "fail"  # a public reply is never withheld
    cut = withhold(QARun("w51-extra").honest().view())
    i = _entry(cut, "model_response")
    judge_call = cut["qa_withheld"][_entry(cut, "model_request", "judge")]["call_id"]
    for over in (
        {"call_id": judge_call},
        {"kind": "model_delivered"},
        {"bytes": cut["qa_withheld"][i]["bytes"] + 1},
        {"envelope": {}},
        {"reason": "qa_exposure"},
    ):
        bad = copy.deepcopy(cut)
        bad["qa_withheld"][i] = {**cut["qa_withheld"][i], **over}
        assert _j6(bad) == "fail", over


def test_a_withheld_request_without_its_envelope_fails():
    cut = withhold(QARun("w51-envelope").honest().view())
    i = _entry(cut, "model_request")
    entry = cut["qa_withheld"][i]
    for over in (
        {"envelope": None, "key_order": None},
        {"key_order": None},
        {"key_order": [n for n in entry["key_order"] if n != "messages"]},
        {"key_order": entry["key_order"] + ["model"]},
    ):
        bad = copy.deepcopy(cut)
        bad["qa_withheld"][i] = {**entry, **over}
        assert _j6(bad) == "fail", over
    bad = copy.deepcopy(cut)
    del bad["qa_withheld"][i]
    assert _j6(bad) == "fail"


def test_an_envelope_whose_sha256_differs_fails():
    cut = withhold(QARun("w51-digest").honest().view())
    i = _entry(cut, "model_request")
    entry = cut["qa_withheld"][i]
    for envelope in (
        {**entry["envelope"], "max_tokens": 4096},
        {**entry["envelope"], "temperature": 0.5},
        {**entry["envelope"], "messages": MESSAGES},
    ):
        order = list(dict.fromkeys(entry["key_order"] + list(envelope)))
        bad = copy.deepcopy(cut)
        bad["qa_withheld"][i] = {**entry, "envelope": envelope, "key_order": order}
        assert _j6(bad) == "fail", envelope


def test_a_withheld_body_in_a_non_qa_run_fails():
    spec = qa_spec()
    spec["set"]["harness"] = "harbor"  # the same records under another harness
    view = QARun("w51-not-qa", spec=spec).honest().view()
    assert _j6(view) == "pass"
    cut = withhold(view)
    assert _j6(cut) == "fail"
    assert "withheld_by_rule" not in ss.check_run_bundle(cut)["crosscheck"]


def test_a_withheld_requests_envelope_is_checked_as_its_request():
    run = QARun("w51-sampling")
    # The spec signs no sampling.
    chat_id, response = run.chat(extra={"temperature": 0.5})
    judge_id = run.judge()[0]
    grade = run.grade(chat_id, response, [judge_id])
    run.result([grade["seq"]], [1_000_000])
    view = run.view()
    assert checked(view)[1]["J15"] == "fail"
    _, rows, _, _ = checked(withhold(view))
    assert (rows["J6"], rows["J15"]) == ("pass", "fail")


def test_the_users_pack_rebuilds_a_withheld_request():
    view = QARun("w51-rebuild", gate=True).honest().view()
    cut = withhold(view, replies=False)
    chat = cut["qa_withheld"][_entry(cut, "model_request")]
    judge = cut["qa_withheld"][_entry(cut, "model_request", "judge")]
    raw = ss.qa_rebuild_request(chat, MESSAGES)
    assert raw is not None and sha(raw) == chat["sha256"]
    other = [{"role": "user", "content": "Synthetic question two?"}]
    assert ss.qa_rebuild_request(chat, other) is None
    assert (
        ss.qa_rebuild_request(
            {**chat, "key_order": sorted(chat["key_order"])}, MESSAGES
        )
        is None
    )
    assert ss.qa_rebuild_request({**chat, "kind": "model_response"}, MESSAGES) is None
    judged = ss.qa_rebuild_request(judge, [{"role": "user", "content": "judge it"}])
    # The verifier adds the rebuilt requests and checks again: J15 completes.
    for entry, data in ((chat, raw), (judge, judged)):
        cut["bodies"][entry["sha256"]] = base64.b64encode(data).decode("ascii")
    _, rows, complete, count = checked(cut)
    assert (rows["J6"], rows["J15"], complete, count) == ("pass", "pass", True, 1)


def test_the_withheld_entry_form():
    view = QARun("w51-form", gate=True).honest().view()
    (data, _), *_ = _model_calls(view)
    raw = base64.b64decode(view["bodies"][data["request_sha256"]])
    entry = ss.qa_withheld_entry(
        "model_request", data["call_id"], sha(raw), len(raw), raw
    )
    assert tuple(entry) == ss.QA_WITHHELD_KEYS
    assert entry["key_order"] == ["model", "messages", "stream", "max_tokens"]
    assert entry["envelope"] == {
        "model": RUN_MODEL,
        "stream": False,
        "max_tokens": 8192,
    }
    assert ss._json_sha256(entry["envelope"]) == data["envelope_sha256"]
    reply = ss.qa_withheld_entry("model_response", "c0001", H, 10)
    assert (reply["envelope"], reply["key_order"]) == (None, None)
    for bad in (b"[]", b'{"model": "m"}', b'{"messages": [], "messages": []}', b"\xff"):
        with pytest.raises(ss.SessionError):
            ss.qa_withheld_entry("model_request", "c0001", sha(bad), len(bad), bad)


def test_j13_reports_a_withheld_decrypted_reply(monkeypatch):
    """J13's I8 re-reads a Chutes TEE chat call's decrypted reply: when a QA export withholds
    it by rule the call is ``withheld``, not ``unproven``; an unproven or failing check still
    wins."""
    from . import e2ee_material as m

    m.pinned_test_anchor(monkeypatch)
    view = m.E2eeRun("w51-j13", chats=1).view()
    ((data, outcome),) = [
        pair for pair in _model_calls(view) if pair[0]["purpose"] == "chat"
    ]
    key = ("model_response", outcome["response_sha256"])
    del view["bodies"][outcome["response_sha256"]]
    assert ss._Check(view).attestation.scope(m.v4.TRIAL_ID)[0] == "unproven"
    check = ss._Check(view)
    check.qa_withheld = {key: {"bytes": outcome["response_bytes"]}}
    result, at = check.attestation.scope(m.v4.TRIAL_ID)
    assert result == "withheld" and at["call_id"] == data["call_id"]
    check = ss._Check(view)
    check.qa_withheld = {key: {"bytes": outcome["response_bytes"] + 1}}
    assert check.attestation.scope(m.v4.TRIAL_ID)[0] == "unproven"

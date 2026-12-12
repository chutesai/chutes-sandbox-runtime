"""Egress plan v2 with the hosted agent's model relay, the shared policy compiler's
hosted plan and ``hosted-policy-v1``, the decision label and fence lookups, the shared compiler
vectors, the seven SL-02 rows, the variant run's runner (session v5 role ``runner``, record v5 with
``relay_call``, ``model_call.via`` and the installed agent CLIs), run spec v4 in J12 and J14, J5
over a variant agent TD and J6 over the relay's bodies. Every v1-v4 behaviour these touch is shown
unchanged. Function-based tests only.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_gvisor_vectors as w3  # noqa: E402
import sandbox_runner_corpus as corpus  # noqa: E402
import sandbox_v3_vectors as v3  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import openshell_policy as op  # noqa: E402
from chutes_sandbox_common import sandbox_egress_plan as plans  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

PLATFORM = plans.platform_endpoints_document(
    ["sandbox-api.example", "internal", "telemetry.data.nvidia.com"], ["10.96.0.0/20"]
)
RELAY = {"address": "10.84.0.7", "name": op.RELAY_NAME, "port": 18443}
ALLOW = [
    {"host": "pypi.org"},
    {"host": "*.pythonhosted.org", "ports": [443]},
    {"host": "api.github.com", "ports": [8443, 443]},
]
VECTORS = json.loads((FIXTURES / "sandbox_openshell_compiler_v1.json").read_text())
EGRESS_V1 = json.loads((FIXTURES / "sandbox_egress_plan_v1.json").read_text())
H = "a" * 64
H2 = "b" * 64
REQUEST, RESPONSE, DELIVERED, RELAYED = ("1" * 64, "2" * 64, "3" * 64, "4" * 64)


def plan_v2(**agent) -> dict:
    return {
        "schema": plans.PLAN_SCHEMA_V2,
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443]}], "relay": dict(RELAY)}
        | agent,
        "grading": {"allow": []},
    }


def refused_plan(plan, reason, path):
    with pytest.raises(plans.EgressPlanError) as caught:
        plans.validate_plan(plan, PLATFORM, allow_v2=True)
    assert (caught.value.reason, caught.value.path) == (reason, path), caught.value


# --- egress plan v2 ------------------------------------------------------------------------


def test_a_plan_v2_is_accepted_only_when_the_caller_says_so():
    plan = plan_v2()
    assert plans.validate_plan(plan, PLATFORM, allow_v2=True) == plan
    with pytest.raises(plans.EgressPlanError) as caught:
        plans.validate_plan(plan, PLATFORM)
    assert (caught.value.reason, caught.value.path) == ("unknown_field", "schema")
    v1 = {**plan, "schema": plans.PLAN_SCHEMA}
    with pytest.raises(plans.EgressPlanError) as caught:
        plans.validate_plan(v1, PLATFORM, allow_v2=True)
    assert (caught.value.reason, caught.value.path) == ("unknown_field", "agent.relay")


@pytest.mark.parametrize("allow_v2", [False, True])
def test_every_v1_vector_keeps_its_verdict(allow_v2):
    platform = EGRESS_V1["platform_endpoints"]
    for vector in EGRESS_V1["valid"]:
        assert plans.validate_plan(vector["plan"], platform, allow_v2=allow_v2) == (
            vector["plan"]
        )
        assert plans.relay_of(vector["plan"]) is None
    for vector in EGRESS_V1["invalid"]:
        with pytest.raises(plans.EgressPlanError) as caught:
            plans.validate_plan(vector["plan"], platform, allow_v2=allow_v2)
        assert (caught.value.reason, caught.value.path) == (
            vector["reason"],
            vector["path"],
        )


@pytest.mark.parametrize(
    "plan,reason,path",
    [
        ({**plan_v2(), "agent": {"allow": []}}, "unknown_field", "agent.relay"),
        (plan_v2(relay=None), "unknown_field", "agent.relay"),
        (plan_v2(relay={**RELAY, "sni": "x"}), "unknown_field", "agent.relay.sni"),
        (
            plan_v2(relay={"name": RELAY["name"], "port": 1}),
            "unknown_field",
            "agent.relay.address",
        ),
        (
            plan_v2(relay={**RELAY, "name": "Relay.Example.Com"}),
            "not_hostname",
            "agent.relay.name",
        ),
        (
            plan_v2(relay={**RELAY, "name": "10.0.0.1"}),
            "not_hostname",
            "agent.relay.name",
        ),
        (
            plan_v2(relay={**RELAY, "address": "8.8.8.8"}),
            "unknown_field",
            "agent.relay.address",
        ),
        (
            plan_v2(relay={**RELAY, "address": "198.18.0.9"}),
            "unknown_field",
            "agent.relay.address",
        ),
        (
            plan_v2(relay={**RELAY, "address": "10.084.0.7"}),
            "unknown_field",
            "agent.relay.address",
        ),
        (
            plan_v2(relay={**RELAY, "address": "fd00::1"}),
            "unknown_field",
            "agent.relay.address",
        ),
        (plan_v2(relay={**RELAY, "port": 0}), "port", "agent.relay.port"),
        (plan_v2(relay={**RELAY, "port": True}), "port", "agent.relay.port"),
        (plan_v2(relay={**RELAY, "port": "443"}), "port", "agent.relay.port"),
        (plan_v2(relay={**RELAY, "port": 443.0}), "port", "agent.relay.port"),
        (
            plan_v2(
                allow=[{"host": "relay.example.com"}],
                relay={**RELAY, "name": "relay.example.com"},
            ),
            "too_many_rules",
            "agent.allow[0].host",
        ),
        (
            plan_v2(
                allow=[{"host": "*.example.com"}],
                relay={**RELAY, "name": "relay.example.com"},
            ),
            "too_many_rules",
            "agent.allow[0].host",
        ),
        (plan_v2(allow=[{"host": "*"}]), "too_many_rules", "agent.allow[0].host"),
        (
            {
                **plan_v2(),
                "grading": {"allow": [{"host": "pypi.org"}], "relay": dict(RELAY)},
            },
            "unknown_field",
            "grading.relay",
        ),
    ],
)
def test_the_relay_is_refused_unless_it_is_well_formed_and_alone(plan, reason, path):
    refused_plan(plan, reason, path)


def test_the_resolver_admits_the_relay_name_in_the_agent_phase_only():
    plan = plan_v2()
    name = RELAY["name"]
    assert plans.is_platform_name(name, PLATFORM)  # under the measured ``internal``
    assert plans.dns_decision(plan, "agent", name, PLATFORM) is None
    assert plans.dns_decision(plan, "agent", name.upper() + ".", PLATFORM) is None
    for phase in ("bootstrap", "setup", "grading", "closed"):
        assert plans.dns_decision(plan, phase, name, PLATFORM) == "platform_endpoint"
    v1 = {**plan, "schema": plans.PLAN_SCHEMA}
    assert plans.dns_decision(v1, "agent", name, PLATFORM) == "platform_endpoint"
    assert plans.dns_decision(plan, "agent", "other.chutes.internal", PLATFORM) == (
        "platform_endpoint"
    )
    assert plans.dns_decision(plan, "agent", "pypi.org", PLATFORM) is None
    assert plans.dns_decision(plan, "agent", "example.org", PLATFORM) == "not_allowed"


def test_the_broker_routes_the_relay_through_relay_route_only():
    plan = plan_v2()
    name, port = RELAY["name"], RELAY["port"]
    assert plans.relay_route(plan, "agent", name, port) == {
        "address": RELAY["address"],
        "port": port,
    }
    assert plans.relay_route(plan, "agent", name.upper(), port) is not None
    assert plans.relay_route(plan, "agent", name, 443) is None
    assert plans.relay_route(plan, "grading", name, port) is None
    assert plans.relay_route(plan, "agent", "pypi.org", 443) is None
    assert (
        plans.relay_route({**plan, "schema": plans.PLAN_SCHEMA}, "agent", name, port)
        is None
    )
    # ``match`` never admits the relay: it is not a rule.
    assert plans.match(plan, "agent", name, port, PLATFORM) == (None, "not_allowed")
    assert plans.match(plan, "agent", "pypi.org", 443, PLATFORM) == (0, None)


# --- the shared compiler: hosted plans, hosted-policy-v1 and the lookups ---------------------


@pytest.mark.parametrize("agent", op.INSTALLED_AGENTS)
def test_a_hosted_agent_sandbox_gets_plan_v2_without_the_relay_rule(agent):
    compiled, plan = op.hosted_fence(
        agent, ALLOW, [{"host": "pypi.org"}], RELAY, PLATFORM
    )
    assert plan == {
        "schema": plans.PLAN_SCHEMA_V2,
        "setup": None,
        "agent": {
            "allow": [
                {"host": "*.pythonhosted.org", "ports": [443]},
                {"host": "api.github.com", "ports": [443, 8443]},
                {"host": "pypi.org", "ports": [443]},
            ],
            "relay": dict(RELAY),
        },
        "grading": {"allow": [{"host": "pypi.org"}]},
    }
    assert plans.validate_plan(plan, PLATFORM, allow_v2=True) == plan
    assert compiled.providers_document == [
        {
            "name": "run-relay",
            "profile_sha256": op.run_relay_profile_sha256(agent, RELAY["port"]),
        }
    ]
    assert compiled.identity == ("1000", "1000")
    assert compiled.landlock == "hard_requirement"
    # The relay's endpoint is a provider entry, enforced, never a policy entry or audit.
    assert compiled.provider_entries == [
        {
            "rule": "_provider_run-relay",
            "host": RELAY["name"],
            "ports": [RELAY["port"]],
            "enforcement": "enforce",
        }
    ]
    assert compiled.audit_endpoints == []
    assert all(entry["rule"] == "task" for entry in compiled.policy_entries)
    spec_plan = {
        "agent": {"allow": ALLOW},
        "grading": {"allow": [{"host": "pypi.org"}]},
    }
    assert ss.variant_agent_plan(spec_plan, RELAY) == plan


def test_the_hosted_plan_refuses_a_relay_profile_that_is_not_the_relay():
    text = op.hosted_policy("codex", ALLOW)
    for profile in (
        op.relay_profile("codex", 8443),
        op.relay_profile("codex", RELAY["port"], "other.sandbox.chutes.internal"),
        {
            **op.relay_profile("codex", RELAY["port"]),
            "endpoints": op.relay_profile("codex", RELAY["port"])["endpoints"] * 2,
        },
    ):
        compiled = op.compile_policy(
            text, [{"name": "run-relay", "profile": profile}], hosted=True
        )
        with pytest.raises(op.PolicyInvalid) as caught:
            op.derive_fence(compiled, PLATFORM, relay=RELAY, grading=[])
        assert caught.value.reason == "schema"
        assert caught.value.path.startswith("/providers/0/profile/endpoints")
    direct = op.compile_policy(text)
    with pytest.raises(op.PolicyInvalid, match="run-relay only"):
        op.derive_fence(direct, PLATFORM, relay=RELAY, grading=[])
    with pytest.raises(ValueError, match="grading rules"):
        op.derive_fence(direct, PLATFORM, grading=[])
    with pytest.raises(op.PolicyInvalid, match="reserved"):
        op.compile_policy(
            text, [{"name": "run-relay", "profile": op.relay_profile("codex", 8443)}]
        )


@pytest.mark.parametrize(
    "relay",
    [
        {**RELAY, "address": "8.8.8.8"},
        {**RELAY, "port": 70000},
        {**RELAY, "name": "x"},
        {"name": RELAY["name"], "port": 1},
        "relay",
    ],
)
def test_a_malformed_relay_is_a_value_error_not_a_policy_refusal(relay):
    with pytest.raises(ValueError, match="plan v2 relay"):
        op.check_relay(relay)


def test_grading_rules_lie_within_the_derived_agent_phase():
    with pytest.raises(op.PolicyInvalid, match="grading_not_contained"):
        op.hosted_fence("codex", ALLOW, [{"host": "example.org"}], RELAY, PLATFORM)


def test_hosted_policy_v1_is_canonical_json_and_pins_its_digests():
    text = op.hosted_policy("claude-code", ALLOW)
    assert json.dumps(json.loads(text), sort_keys=True, separators=(",", ":")) == text
    assert op.hosted_policy("codex", []) == op.hosted_policy("claude-code", [])
    assert "network_policies" not in json.loads(op.hosted_policy("codex", []))
    hosted = VECTORS["hosted"]
    assert hosted["relay_name"] == op.RELAY_NAME
    for agent in op.INSTALLED_AGENTS:
        assert op.policy_template_sha256(agent) == hosted["templates"][agent]
        for port, digest in hosted["profiles"][agent].items():
            assert op.run_relay_profile_sha256(agent, int(port)) == digest
    with pytest.raises(ValueError, match="installed agent"):
        op.hosted_policy("terminus-2", [])
    with pytest.raises(ValueError, match="relay port"):
        op.relay_profile("codex", 0)


def test_a_hosted_agent_sandbox_takes_no_revision():
    compiled, plan = op.hosted_fence("codex", ALLOW, [], RELAY, PLATFORM)
    with pytest.raises(op.PolicyInvalid, match="set by its run"):
        op.check_revision(
            compiled, op.hosted_policy("codex", ALLOW[:1]), plan, PLATFORM
        )


def test_the_decision_label_prefers_the_named_rule_and_never_overclaims():
    for case in VECTORS["decisions"]:
        assert (
            op.decision_enforcement(
                case["entries"], case["rule"], case["host"], case["port"]
            )
            == case["expected"]
        ), case["name"]


def test_the_fence_admits_its_rules_and_the_relay():
    _, plan = op.hosted_fence("codex", ALLOW, [], RELAY, PLATFORM)
    assert op.fence_admits(plan, RELAY["name"], RELAY["port"])
    assert op.fence_admits(plan, RELAY["name"].upper() + ".", None)
    assert not op.fence_admits(plan, RELAY["name"], 443)
    assert op.fence_admits(plan, "files.pythonhosted.org", 443)
    assert not op.fence_admits(plan, "pythonhosted.org", 443)
    assert op.fence_admits(plan, "api.github.com", 8443)
    assert not op.fence_admits(plan, "api.github.com", 22)
    assert not op.fence_admits(plan, "example.org", None)
    assert not op.fence_admits(plan, None, 443)


def test_audit_endpoints_are_the_policys_own():
    """``openshell_ready.base.audit_endpoints`` is the base policy's audit endpoints; an audit
    endpoint of a provider profile is a provider entry, shown apart.
    """
    profile = copy.deepcopy(v5.ECHO_PROFILE)
    del profile["endpoints"][0]["enforcement"]
    text = json.dumps(
        {
            "version": 1,
            "process": {"run_as_user": "1000", "run_as_group": "1000"},
            "network_policies": {
                "npm": {
                    "endpoints": [
                        {"host": "registry.npmjs.org", "port": 443, "protocol": "rest"}
                    ]
                }
            },
        }
    )
    compiled = op.compile_policy(text, [{"name": "echo", "profile": profile}])
    assert [entry["rule"] for entry in compiled.audit_endpoints] == ["npm"]
    assert [entry["rule"] for entry in compiled.provider_entries] == ["_provider_echo"]
    assert {entry["rule"] for entry in compiled.endpoints} == {"npm", "_provider_echo"}
    assert compiled.provider_entries[0]["enforcement"] == "audit"


# --- the shared vectors --------------------------------------------------------------------


def test_the_shared_vectors_are_what_the_module_computes():
    """``generate_openshell_compiler_vectors.py --check``: every result in the fixture (the
    API's, the client's and these cases) is the module's for its inputs."""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(FIXTURES / "generate_openshell_compiler_vectors.py"),
            "--check",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert {case["name"].split("/")[0] for case in VECTORS["cases"]} >= {
        "api",
        "client",
    }
    assert any("refused" not in case["expected"] for case in VECTORS["cases"])
    assert any(
        case["expected"].get("plan", {}).get("schema") == plans.PLAN_SCHEMA_V2
        for case in VECTORS["cases"]
    )


# --- SL-02 -----------------------------------------------------------------------------------

OPENSHELL_CODES = {
    "openshell_policy_invalid": 400,
    "openshell_outside_fence": 400,
    "variant_isolated_only": 400,
    "variant_not_offered": 400,
    "credential_release_refused": 400,
    "openshell_revision_conflict": 409,
    "openshell_unavailable": 503,
}


@pytest.mark.parametrize("code,status", sorted(OPENSHELL_CODES.items()))
def test_the_variant_codes_are_sl02_rows(code, status):
    assert ss.SL02_CODES[code] == status
    body = json.dumps(
        {"error_code": code, "message": "m", "retryable": False, "request_id": "r"}
    ).encode()
    answer = ss.classify_answer("create", status, body)
    assert answer["error"] == {"code": code, "disposition": None}
    assert answer["status"] == ("outcome_unknown" if status >= 500 else "refused")
    wrong = 418
    assert ss.classify_answer("create", wrong, body)["error"] is None


# --- the variant run's runner: session v5 role runner, record v5 -------------------------------


def runner_v5(tee: str = "tdx", **changes) -> dict:
    built = v4.runner_session_v4(tee, label=f"wave2/runner/{tee}", run_id=v3.RUN_ID)
    session = copy.deepcopy(built["session"])
    session.update(
        {
            "schema": ss.SESSION_SCHEMA_V5,
            "sandbox_variant": ss.OPENSHELL_VARIANT,
            "openshell": None,
            "oci_runtime": None,
        }
    )
    # The runner session names its relay root.
    session = w3.with_relay_root(
        session, w3.relay_root(session, label=f"wave2/runner/{tee}/relay-root")[1]
    )
    session.update(changes)
    return {
        **built,
        "session": session,
        "signature": ss.sign_session(session, built["boot_key"], deterministic=True),
    }


class RunnerChainV5(v4.RunnerChainV4):
    def add(self, op_, stage, data, **kw):
        kw.setdefault("schema", ss.RECORD_SCHEMA_V5)
        return super().add(op_, stage, data, **kw)


def relay_accept(call_id="rc-1", trial_id=v3.TRIAL_ID, **changes) -> dict:
    data = {
        "call_id": call_id,
        "trial_id": trial_id,
        "method": "POST",
        "path": "/v1/messages",
        "protocol": "anthropic-messages",
        "stream": True,
        "requested_model": "moonshotai/Kimi-K2.6-TEE",
        "relay_request_sha256": RELAYED,
        "relay_request_bytes": 812,
        "ignored": ["x-client-feature"],
        "dropped_tools": [],
    }
    data.update(changes)
    return data


def relay_outcome(call_id="rc-1", **changes) -> dict:
    data = {
        "call_id": call_id,
        "status": "delivered",
        "http_status": 200,
        "error_type": None,
        "logical_call_id": "l-1",
        "model_delivered_sha256": DELIVERED,
        "model_delivered_bytes": 2048,
    }
    data.update(changes)
    return data


def chat_accept(call_id="m-1", **changes) -> dict:
    data = {
        "call_id": call_id,
        "purpose": "chat",
        "method": "POST",
        "logical_call_id": "l-1",
        "wire_attempt": 1,
        "trial_id": v3.TRIAL_ID,
        "attempt": 1,
        "provider": "openrouter",
        "url": "https://openrouter.ai/api/v1/chat/completions",
        "request_sha256": REQUEST,
        "request_bytes": 700,
        "reserved": {"requests": 1, "tokens": 20000},
        "via": "relay",
    }
    data.update(changes)
    return data


def chat_outcome(call_id="m-1") -> dict:
    return {
        "call_id": call_id,
        "status": "completed",
        "http_status": 200,
        "response_received": True,
        "response_sha256": RESPONSE,
        "response_bytes": 1024,
        "withheld": None,
        "delivered": {"sha256": DELIVERED, "bytes": 2048},
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
        "tls_peer_spki_sha256": H,
        "error_code": None,
    }


def run_open(spec_sha=corpus.RUNNER_SPEC_SHA256, agent="codex") -> dict:
    return corpus._run_open_data(
        run_id=v3.RUN_ID,
        run_spec_sha256=spec_sha,
        agent=agent,
        provider="openrouter",
        model="vendor/model",
    )


def trial_open() -> dict:
    return {
        "trial_id": v3.TRIAL_ID,
        "task_id": "regex-log",
        "attempt": 1,
        "set_id": "terminal_bench_2",
        "grading_mode": "shared",
    }


def relay_chain(built: dict, writer=RunnerChainV5, *, agent="codex", spec_sha=None):
    ch = writer(built["session"], built["transcript_key"])
    ch.start(provider="openrouter")
    ch.event(
        "run_open", run_open(spec_sha or built["session"]["run_spec_sha256"], agent)
    )
    ch.event("trial_open", trial_open())
    ch.accept("relay_call", relay_accept())
    ch.accept("model_call", chat_accept())
    ch.outcome("model_call", chat_outcome())
    ch.outcome("relay_call", relay_outcome())
    ch.accept("relay_call", relay_accept("rc-2", None, stream=False))
    ch.outcome(
        "relay_call",
        relay_outcome(
            "rc-2",
            status="refused",
            http_status=401,
            error_type="authentication_error",
            logical_call_id=None,
            model_delivered_sha256=None,
            model_delivered_bytes=None,
        ),
    )
    ch.accept(
        "relay_call",
        relay_accept("rc-3", path="/v1/responses", protocol="openai-responses"),
    )
    return ch


def test_a_variant_runs_runner_session_is_v4s_runner_session_with_the_variant():
    built = runner_v5()
    assert ss.validate_session_v5(built["session"]) is built["session"]
    assert ss.validate_any_session(built["session"]) is built["session"]
    assert ss.runner_session(built["session"])
    assert not ss.is_openshell_session(built["session"])
    assert ss.session_version(built["session"]) == 5
    assert ss.runner_kind_stages(built["session"]) is ss.RUNNER_KIND_STAGES_V5
    v4_runner = v4.runner_session_v4("tdx", label="wave2/runner/tdx", run_id=v3.RUN_ID)
    # A standard (v4) runner's intake also takes QA's qa_grade event.
    assert ss.runner_kind_stages(v4_runner["session"]) is ss.RUNNER_KIND_STAGES_V4


@pytest.mark.parametrize(
    "changes,match",
    [
        ({"openshell": {}}, "openshell is null"),
        ({"sandbox_variant": "standard"}, "sandbox_variant is openshell"),
        ({"run_spec_sha256": None}, "run_spec_sha256"),
        ({"egress": None}, "egress"),
    ],
)
def test_a_variant_runner_session_breaking_one_rule_is_refused(changes, match):
    with pytest.raises(ss.SessionError, match=match):
        ss.validate_session_v5(runner_v5(**changes)["session"])


def test_a_variant_runner_is_on_a_variant_tee():
    with pytest.raises(ss.SessionError, match="variant release"):
        ss.validate_session_v5(runner_v5("sev-snp")["session"])


def test_a_variant_runners_chain_carries_the_relay_calls():
    built = runner_v5()
    ch = relay_chain(built)
    ch.close_s1()
    result = ss.check_bundle_v2(built["session"], built["signature"], ch.entries)
    assert result["state"] == "complete", result
    assert result["content_failures"] == []
    assert result["unknown_outcomes"] == 1  # rc-3, settled at the runner's exit
    assert (
        ss.check_any_bundle(built["session"], built["signature"], ch.entries) == result
    )
    records = [entry["record"] for entry in ch.entries]
    assert ss.relay_call_requests(records, v3.TRIAL_ID) == [
        ("POST", "/v1/messages"),
        ("POST", "/v1/responses"),
    ]
    accept, outcome = ss.relay_calls(records, v3.TRIAL_ID)[0]
    assert ss.relay_call_bodies(accept, outcome) == [
        ("relay_request", RELAYED, 812),
        ("model_delivered", DELIVERED, 2048),
    ]
    settled = ss.relay_calls(records, v3.TRIAL_ID)[1][1]
    assert settled["observer"] == "sandboxd" and ss.is_settlement(settled)
    assert ss.relay_call_bodies(*ss.relay_calls(records, None)[0]) == [
        ("relay_request", RELAYED, 812)
    ]


def test_a_v4_runner_chain_is_unchanged_and_refuses_the_relay():
    built = v4.runner_session_v4("tdx", label="wave2/runner/tdx", run_id=v3.RUN_ID)
    ch = v4.RunnerChainV4(built["session"], built["transcript_key"])
    ch.start(provider="openrouter")
    ch.event("run_open", run_open(built["session"]["run_spec_sha256"], "terminus-2"))
    ch.accept("relay_call", relay_accept())
    result = ss.check_bundle_v2(built["session"], built["signature"], ch.entries)
    assert result["state"] == "invalid" and result["failure"] == "schema"
    assert "not a runner kind" in result["detail"]
    # The variant's content in a v4 chain fails its content check (J1), as before the variant.
    ch = v4.RunnerChainV4(built["session"], built["transcript_key"])
    ch.start(provider="openrouter")
    ch.event("run_open", run_open(built["session"]["run_spec_sha256"], "codex"))
    ch.accept("model_call", chat_accept())
    ch.close_s1()
    result = ss.check_bundle_v2(built["session"], built["signature"], ch.entries)
    assert result["state"] == "complete"
    assert [failure["seq"] for failure in result["content_failures"]] == [4, 5]


def test_a_variant_runners_chain_refuses_the_standard_agents():
    built = runner_v5()
    ch = RunnerChainV5(built["session"], built["transcript_key"])
    ch.start(provider="openrouter")
    ch.event("run_open", run_open(built["session"]["run_spec_sha256"], "terminus-2"))
    ch.close_s1()
    result = ss.check_bundle_v2(built["session"], built["signature"], ch.entries)
    assert [failure["seq"] for failure in result["content_failures"]] == [4]


def test_intake_admits_relay_call_only_with_the_v5_table():
    line = json.dumps(
        {
            "op": "append",
            "kind": "relay_call",
            "stage": "accept",
            "data": relay_accept(),
        }
    ).encode()
    with pytest.raises(ss.IntakeError, match="not a runner kind"):
        ss.parse_runner_line(line)
    assert (
        ss.parse_runner_line(line, kinds=ss.RUNNER_KIND_STAGES_V5)["kind"]
        == "relay_call"
    )
    order = ss.RunnerOrder()
    opening = json.dumps(
        {"op": "append", "kind": "run_open", "stage": "event", "data": run_open()}
    ).encode()
    ss.intake_line(order, opening, 3, kinds=ss.RUNNER_KIND_STAGES_V5)
    ss.intake_line(order, line, 4, kinds=ss.RUNNER_KIND_STAGES_V5)
    assert order.unsettled() == [("rc-1", "relay_call", 4)]
    with pytest.raises(ss.IntakeError):
        ss.intake_line(ss.RunnerOrder(), line, 0)


def _content(kind, stage, data):
    return {
        "schema": ss.RECORD_SCHEMA_V5,
        "observer": "runner",
        "op": kind,
        "stage": stage,
        "request_id": None,
        "caller_kind": None,
        "seq": 7,
        "data": data,
    }


@pytest.mark.parametrize(
    "kind,stage,data",
    [
        ("relay_call", "accept", relay_accept(path="/v1/messages?beta=true")),
        ("relay_call", "accept", relay_accept(protocol="openai-chat")),
        ("relay_call", "accept", relay_accept(method="GET")),
        ("relay_call", "accept", relay_accept(relay_request_sha256="A" * 64)),
        ("relay_call", "accept", relay_accept(ignored=["x", "x"])),
        ("relay_call", "accept", relay_accept(stream="yes")),
        ("relay_call", "accept", {**relay_accept(), "relay_call_id": "rc-1"}),
        ("relay_call", "outcome", relay_outcome(model_delivered_sha256=None)),
        (
            "relay_call",
            "outcome",
            relay_outcome(model_delivered_sha256=None, model_delivered_bytes=None),
        ),
        ("relay_call", "accept", relay_accept(path="/v1/other", protocol=None)),
        ("relay_call", "accept", relay_accept(path="/v1/models", protocol=None)),
        ("relay_call", "outcome", relay_outcome(model_delivered_bytes=None)),
        ("relay_call", "outcome", relay_outcome(error_type="api_error")),
        ("relay_call", "outcome", relay_outcome(logical_call_id=None)),
        ("relay_call", "outcome", relay_outcome(status="refused")),
        ("relay_call", "outcome", relay_outcome(status="failed", error_type=None)),
        ("relay_call", "outcome", relay_outcome(http_status=99)),
        ("model_call", "accept", chat_accept(via="loopback")),
        (
            "model_call",
            "accept",
            {
                **chat_accept(),
                "purpose": "models",
                "method": "GET",
                "trial_id": None,
                "attempt": None,
                "reserved": {"requests": 0, "tokens": 0},
            },
        ),
    ],
)
def test_relay_content_breaking_one_rule_is_refused(kind, stage, data):
    with pytest.raises(ss.SessionError):
        ss.validate_runner_record(_content(kind, stage, data))


def test_relay_content_in_a_v4_record_is_refused():
    for kind, stage, data in (
        ("relay_call", "accept", relay_accept()),
        ("model_call", "accept", chat_accept()),
        ("run_open", "event", run_open()),
    ):
        record = {**_content(kind, stage, data), "schema": ss.RECORD_SCHEMA_V4}
        with pytest.raises(ss.SessionError):
            ss.validate_runner_record(record)
    for kind, stage, data in (
        ("relay_call", "accept", relay_accept()),
        ("relay_call", "outcome", relay_outcome()),
        ("model_call", "accept", chat_accept()),
        ("run_open", "event", run_open()),
    ):
        ss.validate_runner_record(_content(kind, stage, data))


# --- run spec v4: J12, J14, J5, J6 ---------------------------------------------------------


def spec_v4(**changes) -> dict:
    spec = v4.run_spec(
        agent="codex", boundary={"mode": "isolated"}, grading_mode="shared"
    )
    spec["schema"] = ss.RUN_SPEC_SCHEMA_V7
    spec["sandbox_variant"] = ss.OPENSHELL_VARIANT
    spec["openshell"] = {
        "policy_template_sha256": op.policy_template_sha256("codex"),
        "run_relay_profile_sha256": op.run_relay_profile_sha256("codex", RELAY["port"]),
    }
    spec["model"] = {
        "provider": "openrouter",
        "model": "vendor/model",
        "max_turns": None,
        "max_output_tokens": 16384,
        "max_input_tokens": None,
    }
    spec["egress"]["plans"] = {
        "agent": {
            "schema": plans.PLAN_SCHEMA,
            "setup": None,
            "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
            "grading": {"allow": []},
        },
        "grader": None,
    }
    spec.update(changes)
    return spec


def view(spec: dict, runner: dict, agent: dict | None = None, *, bodies=()) -> dict:
    ch = relay_chain(runner, spec_sha=ss.canonical_sha256(spec))
    ch.close_s1()
    sandboxes = {}
    if agent is not None:
        t = v5.hosted_chain(agent)
        sandboxes[agent["session"]["sandbox_id"]] = {
            "row": {"role": "agent", "run_id": v3.RUN_ID, "trial_id": v3.TRIAL_ID},
            "session": agent["session"],
            "session_signature": agent["signature"],
            "records": v5.entries(t),
            "collateral": None,
        }
    return {
        "schema": ss.VIEW_SCHEMA,
        "run_id": v3.RUN_ID,
        "spec": spec,
        "manifest": None,
        "claims": {},
        "results": {},
        "runner": {
            "sandbox_id": runner["session"]["sandbox_id"],
            "admitted": True,
            "session": runner["session"],
            "session_signature": runner["signature"],
            "records": ch.entries,
            "collateral": None,
        },
        "sandboxes": sandboxes,
        "members": {},
        "tds_without_transcript": [],
        "body_refs": [
            {"kind": kind, "sha256": sha, "bytes": size} for kind, sha, size in bodies
        ],
        "blobs": {sha: size for _, sha, size in bodies},
        "bodies": {},
        "builds": {},
        "imports": {},
    }


def rows(report: dict, rule: str) -> list:
    return [
        (row["result"], row["trial_id"]) for row in report["rules"] if row["id"] == rule
    ]


def runner_for(spec: dict) -> dict:
    return runner_v5(run_spec_sha256=ss.canonical_sha256(spec))


def test_run_spec_v4_holds_its_tds_to_session_v5_in_j12_and_j14():
    spec = spec_v4()
    agent = v5.variant_session("agent")
    assert agent["session"]["run_id"] == v3.RUN_ID
    report = ss.crosscheck(view(spec, runner_for(spec), agent))
    assert rows(report, "J12") == [("pass", None)]
    assert rows(report, "J14") == [("pass", None)]
    assert ss.RUN_SESSION_SCHEMAS[ss.RUN_SPEC_SCHEMA_V4] == ss.SESSION_SCHEMA_V5
    assert ss.RUN_SESSION_SCHEMAS[ss.RUN_SPEC_SCHEMA_V3] == ss.SESSION_SCHEMA_V4
    assert ss.RUN_SESSION_SCHEMAS[ss.RUN_SPEC_SCHEMA_V2] == ss.SESSION_SCHEMA_V3


@pytest.mark.parametrize(
    "changes",
    [
        {"boundary": v4.shared_boundary()},
        {"sandbox_variant": "standard"},
        {"agent": "terminus-2"},
        {"tee_type": "sev-snp"},
    ],
)
def test_run_spec_v4_breaking_one_rule_fails_j14(changes):
    spec = spec_v4(**changes)
    report = ss.crosscheck(view(spec, runner_for(spec)))
    assert rows(report, "J14") == [("fail", None)]


def test_a_variant_run_is_isolated_even_with_an_admissible_shared_boundary():
    """The boundary rules (``run_boundary_refusal``) admit a trial-scope shared boundary with the opt-in for a model run
    graded by patch transfer; run spec v4 still fails J14 (``variant_isolated_only``).
    """
    spec = spec_v4(boundary=v4.shared_boundary("trial", "small", True))
    spec["set"] = {**spec["set"], "grading_mode": "patch_transfer"}
    assert (
        ss.run_boundary_refusal(
            spec["boundary"], agent="codex", grading_mode="patch_transfer"
        )
        is None
    )
    report = ss.crosscheck(view(spec, runner_for(spec)))
    assert rows(report, "J14") == [("fail", None)]


def test_a_variant_runs_tds_are_agent_tds():
    """A v5 console TD named by the run (its row) fails J14: a variant trial's only sandbox is
    its agent TD."""
    spec = spec_v4()
    console = v5.variant_session("console")
    built = view(spec, runner_for(spec))
    t = v5.direct_chain(console)
    built["sandboxes"][console["session"]["sandbox_id"]] = {
        "row": {"role": "console", "run_id": v3.RUN_ID, "trial_id": v3.TRIAL_ID},
        "session": console["session"],
        "session_signature": console["signature"],
        "records": v5.entries(t),
        "collateral": None,
    }
    report = ss.crosscheck(built)
    assert rows(report, "J14") == [("fail", None)]
    assert rows(report, "J12") == [("pass", None)]


def test_a_v4_td_in_a_variant_run_fails_j12_and_j14():
    spec = spec_v4()
    runner = v4.runner_session_v4(
        "tdx",
        label="wave2/runner/v4",
        run_id=v3.RUN_ID,
        run_spec_sha256=ss.canonical_sha256(spec),
    )
    ch_view = view(spec, runner_for(spec))
    ch = v4.RunnerChainV4(runner["session"], runner["transcript_key"])
    ch.start(provider="openrouter")
    ch.event("run_open", run_open(ss.canonical_sha256(spec), "terminus-2"))
    ch.close_s1()
    ch_view["runner"].update(
        {
            "sandbox_id": runner["session"]["sandbox_id"],
            "session": runner["session"],
            "session_signature": runner["signature"],
            "records": ch.entries,
        }
    )
    report = ss.crosscheck(ch_view)
    assert rows(report, "J12")[0][0] == "fail"
    assert rows(report, "J14")[0][0] == "fail"


def test_v5_tds_under_run_spec_v3_fail_j12_as_any_other_version():
    spec = spec_v4()
    spec_v3 = {
        key: value
        for key, value in spec.items()
        if key not in ("sandbox_variant", "openshell")
    }
    spec_v3["schema"] = ss.RUN_SPEC_SCHEMA_V9
    report = ss.crosscheck(view(spec_v3, runner_for(spec_v3)))
    assert rows(report, "J12") == [("fail", None)]


def test_j6_requires_every_relay_body():
    spec = spec_v4()
    runner = runner_for(spec)
    model = [
        ("model_request", REQUEST, 700),
        ("model_response", RESPONSE, 1024),
        ("model_delivered", DELIVERED, 2048),
    ]
    relay = [("relay_request", RELAYED, 812)]
    report = ss.crosscheck(view(spec, runner, bodies=model + relay))
    assert rows(report, "J6") == [("pass", v3.TRIAL_ID)]
    report = ss.crosscheck(view(spec, runner, bodies=model))
    assert rows(report, "J6") == [("fail", v3.TRIAL_ID)]
    flags = ss.evidence_flags(view(spec, runner, bodies=model))
    assert flags["execution_evidence_complete"] is False


def test_j5_holds_a_variant_agent_td_to_the_spec_and_the_runner():
    spec = spec_v4()
    runner = runner_for(spec)
    session = copy.deepcopy(v5.variant_session("agent")["session"])
    shell = session["openshell"]
    # The relay names the runner session's relay root.
    shell["relay"]["issuer_spki_sha256"] = runner["session"]["keys"][
        "relay_root_spki_sha256"
    ]
    shell["providers"] = [
        {
            "name": "run-relay",
            "profile_sha256": spec["openshell"]["run_relay_profile_sha256"],
        }
    ]
    relay = {key: shell["relay"][key] for key in ("address", "name", "port")}
    session["egress"]["plan"] = ss.variant_agent_plan(
        spec["egress"]["plans"]["agent"], relay
    )
    check = ss._Check(view(spec, runner))
    create = {"plan_sha256": ss.canonical_sha256(spec["egress"]["plans"]["agent"])}
    plan = spec["egress"]["plans"]["agent"]
    assert check._variant_agent_ok(session, plan, create)
    broken = [
        ({"plan_sha256": H}, session),
        (create, {**session, "role": "console"}),
        (
            create,
            {
                **session,
                "openshell": {
                    **shell,
                    "relay": {**shell["relay"], "issuer_spki_sha256": H},
                },
            },
        ),
        # The runner's boot key is no longer what the relay names.
        (
            create,
            {
                **session,
                "openshell": {
                    **shell,
                    "relay": {
                        **shell["relay"],
                        "issuer_spki_sha256": runner["session"]["keys"][
                            "issuer_spki_sha256"
                        ],
                    },
                },
            },
        ),
        (
            create,
            {
                **session,
                "openshell": {
                    **shell,
                    "providers": [{"name": "run-relay", "profile_sha256": H}],
                },
            },
        ),
        (
            create,
            {
                **session,
                "egress": {
                    **session["egress"],
                    "plan": ss.variant_agent_plan(
                        {**plan, "agent": {"allow": [{"host": "example.org"}]}}, relay
                    ),
                },
            },
        ),
    ]
    for created, mutated in broken:
        assert not check._variant_agent_ok(mutated, plan, created)
    assert not check._variant_agent_ok(session, None, create)
    standard = ss._Check(view(spec_v4(schema=ss.RUN_SPEC_SCHEMA_V9), runner))
    assert not standard._variant_agent_ok(session, plan, create)

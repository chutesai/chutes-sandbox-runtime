"""The SL-12 shared module (validator, containment, transitions, matcher) against its
published vectors. Self-contained for the bare 3.12/3.13 runs (see the session module test).
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
for _root in (REPO / "src" / "chutes-sandbox-common",):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

from chutes_sandbox_common import sandbox_egress_plan as plans  # noqa: E402

MODULE = (
    REPO
    / "src"
    / "chutes-sandbox-common"
    / "chutes_sandbox_common"
    / "sandbox_egress_plan.py"
)
VECTORS = json.loads(
    (REPO / "tests" / "fixtures" / "sandbox_egress_plan_v1.json").read_text()
)
PLATFORM = VECTORS["platform_endpoints"]


def test_runs_on_a_supported_interpreter():
    assert sys.version_info[:2] in ((3, 12), (3, 13))


def test_module_is_standard_library_only():
    tree = ast.parse(MODULE.read_text("utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= {
        "__future__",
        "hashlib",
        "ipaddress",
        "json",
        "re",
        "typing",
    }, imported


def test_platform_endpoints_document_is_the_fixture_set():
    assert plans.validate_platform_endpoints(PLATFORM) == PLATFORM
    assert PLATFORM["names"] == ["93-184-216-34.sslip.example", "internal", "sandbox-api"]
    assert PLATFORM["cidrs"] == ["10.16.0.0/20", "93.184.216.34/32"]
    assert plans.canonical(PLATFORM)
    assert plans.address_is_platform("10.16.0.10", PLATFORM)
    for broken in (
        {**PLATFORM, "cidrs": ["10.16.0.1/20"]},
        {**PLATFORM, "names": ["sandbox-api", "internal"]},
        {**PLATFORM, "extra": 1},
        {**PLATFORM, "schema": "x"},
    ):
        with pytest.raises(ValueError):
            plans.validate_platform_endpoints(broken)


@pytest.mark.parametrize("vector", VECTORS["valid"], ids=lambda vector: vector["name"])
def test_valid_plans(vector):
    assert plans.validate_plan(vector["plan"], PLATFORM) == vector["plan"]
    assert plans.plan_sha256(vector["plan"]) == vector["plan_sha256"]
    assert plans.plan_is_public(vector["plan"]) is vector["public_egress"]
    assert plans.first_phase(vector["plan"]) == vector["first_phase"]


@pytest.mark.parametrize(
    "vector", VECTORS["invalid"], ids=lambda vector: vector["name"]
)
def test_refused_plans(vector):
    with pytest.raises(plans.EgressPlanError) as caught:
        plans.validate_plan(vector["plan"], PLATFORM)
    assert caught.value.reason == vector["reason"]
    assert caught.value.path == vector["path"]
    assert caught.value.reason in VECTORS["refusal_reasons"]


def test_refusal_reasons_follow_b6_and_b4():
    assert "public_unsupported" not in plans.REFUSAL_REASONS
    assert "grading_not_contained" in plans.REFUSAL_REASONS
    assert VECTORS["refusal_reasons"] == list(plans.REFUSAL_REASONS)
    reasons = {vector["reason"] for vector in VECTORS["invalid"]}
    assert reasons == set(plans.REFUSAL_REASONS)
    by_name = {vector["name"]: vector for vector in VECTORS["invalid"]}
    assert by_name["set_hosts_refused"]["reason"] == "unknown_field"
    assert by_name["ip_literal"]["reason"] == "not_hostname"
    assert by_name["mirror_fqdn_platform"]["reason"] == "platform_endpoint"
    assert by_name["grading_wider_than_agent"] == {
        **by_name["grading_wider_than_agent"],
        "reason": "grading_not_contained",
        "path": "grading.allow[1]",
    }


def test_b6_grading_cases():
    names = {vector["name"] for vector in VECTORS["valid"]}
    assert {
        "grading_equals_agent_harbor_shared",
        "grading_empty_patch_transfer",
        "star_agent_contains_any_grading",
    } <= names


def test_plan_digest_is_over_the_plan_as_received():
    explicit = {
        "schema": plans.PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
        "grading": None,
    }
    defaulted = {
        "schema": plans.PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org"}]},
        "grading": None,
    }
    assert plans.plan_sha256(explicit) != plans.plan_sha256(defaulted)
    assert plans.match(explicit, "agent", "pypi.org", 443, PLATFORM) == plans.match(
        defaulted, "agent", "pypi.org", 443, PLATFORM
    )


def test_none_shorthand():
    assert plans.expand_shorthand("none") == VECTORS["shorthand_none"]
    assert plans.validate_plan(plans.expand_shorthand("none"), PLATFORM)
    with pytest.raises(plans.EgressPlanError):
        plans.validate_plan("none", PLATFORM)


@pytest.mark.parametrize(
    "vector", VECTORS["containment"], ids=lambda vector: vector["name"]
)
def test_containment(vector):
    assert plans.rules_within(vector["inner"], vector["outer"]) is vector["within"]
    assert (
        plans.first_uncontained(vector["inner"], vector["outer"])
        == vector["first_uncontained"]
    )


@pytest.mark.parametrize("vector", VECTORS["dns"], ids=lambda vector: vector["name"])
def test_dns_decisions(vector):
    decision = plans.dns_decision(
        vector["plan"], vector["phase"], vector["query"], PLATFORM
    )
    assert decision == vector["decision"]


def test_platform_endpoint_is_checked_first_under_every_plan():
    public = next(
        item["plan"] for item in VECTORS["valid"] if item["name"] == "public_star"
    )
    for name in (
        "metadata.google.internal",
        "sandbox-api",
        "93-184-216-34.sslip.example",
        "sandbox-api.zone-a.c.example-project.internal",
    ):
        assert (
            plans.dns_decision(public, "agent", name, PLATFORM) == "platform_endpoint"
        )
        assert plans.match(public, "agent", name, 443, PLATFORM) == (
            None,
            "platform_endpoint",
        )
    assert VECTORS["dns_reason_order"] == ["platform_endpoint", "not_allowed", "limit"]


@pytest.mark.parametrize("vector", VECTORS["match"], ids=lambda vector: vector["name"])
def test_broker_match(vector):
    assert plans.match(
        vector["plan"],
        vector["phase"],
        vector["name_queried"],
        vector["port"],
        PLATFORM,
    ) == (vector["rule_index"], vector["reason"])


@pytest.mark.parametrize(
    "vector", VECTORS["transitions"], ids=lambda v: f"{v['from']}-{v['to']}"
)
def test_transitions(vector):
    assert (
        plans.allowed_advance(vector["plan"], vector["from"], vector["to"])
        is vector["allowed"]
    )


@pytest.mark.parametrize(
    "vector", VECTORS["addresses"], ids=lambda vector: vector["address"]
)
def test_resolved_address_classification(vector):
    assert plans.address_is_public(vector["address"], PLATFORM) is vector["public"]


def test_public_egress_label_per_phase():
    plan = {
        "schema": plans.PLAN_SCHEMA,
        "setup": {"allow": [{"host": "*"}]},
        "agent": {"allow": [{"host": "*"}]},
        "grading": {"allow": [{"host": "pypi.org"}]},
    }
    assert plans.phase_is_public(plan, "setup")
    assert not plans.phase_is_public(plan, "grading")
    assert not plans.phase_is_public(plan, "bootstrap")
    assert plans.plan_is_public(plan)


def test_wildcard_containing_a_platform_name_still_never_matches_it():
    plan = {
        "schema": plans.PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": [{"host": "*.sslip.io"}]},
        "grading": None,
    }
    plans.validate_plan(plan, PLATFORM)
    assert plans.dns_decision(plan, "agent", "93-184-216-34.sslip.example", PLATFORM) == (
        "platform_endpoint"
    )
    assert plans.dns_decision(plan, "agent", "1-2-3-4.sslip.io", PLATFORM) is None


def test_floats_are_refused():
    plan = {
        "schema": plans.PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443.0]}]},
        "grading": None,
    }
    with pytest.raises(plans.EgressPlanError) as caught:
        plans.validate_plan(plan, PLATFORM)
    assert caught.value.reason == "port"

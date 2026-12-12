"""Session v3 for every role and both TEEs.

``validate_session_v3`` is one closed, TEE-agnostic schema: ``platform`` is a shape of the
session's TEE with that TEE's TSC protection, ``runtime`` names a static runtime policy v2 and
``resources`` equal that policy's, ``egress.policy_sha256`` is recomputed, and the runner-only keys
are null for every other role. Each rule refuses its own (re-signed) mutation. Version dispatch,
the key release for a v3 runner session, J12 over run spec v2 and the SL-02 additions are here
too; v1 and v2 vectors keep their verdicts. Function-based tests only.
"""

from __future__ import annotations

import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_runner_corpus as runner_corpus  # noqa: E402
import sandbox_runner_goldens as goldens  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

V3 = json.loads((FIXTURES / "sandbox_session_v3.json").read_text("ascii"))
START_V3 = json.loads((FIXTURES / "sandbox_start_v3.json").read_text("ascii"))
V2 = json.loads((FIXTURES / "sandbox_session_v2_runner.json").read_text("ascii"))
V1 = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
SESSIONS = {item["name"]: item for item in V3["sessions"]}
INVALID = {item["name"]: item for item in V3["invalid_sessions"]}
CORPUS_V3 = FIXTURES / "sandbox_runner_v3"
GIB = 1024**3


def session(name: str) -> dict:
    return copy.deepcopy(SESSIONS[name]["session"])


def refused(value) -> bool:
    try:
        ss.validate_session_v3(value)
    except ss.SessionError:
        return True
    return False


def resign(value: dict, *, policy: bool = True) -> dict:
    """``value`` with its egress policy digest recomputed (the mutation is then the only
    defect)."""
    if policy:
        value["egress"]["policy_sha256"] = ss.egress_policy_sha256(value)
    return value


# --- the schema ------------------------------------------------------------------------------


def test_the_v3_key_set_is_v1s_without_image_sha256_plus_three():
    assert len(ss.SESSION_KEYS_V3) == len(set(ss.SESSION_KEYS_V3)) == 30
    assert set(ss.SESSION_KEYS_V3) == (set(ss.SESSION_KEYS) - {"image_sha256"}) | {
        "platform",
        "resources",
        "run_spec_sha256",
    }
    assert set(ss.SESSION_EGRESS_KEYS_V3) == set(ss.SESSION_EGRESS_KEYS) | {
        "api_endpoint",
        "policy_sha256",
    }
    assert set(ss.SESSION_KEY_KEYS_V3) == set(ss.SESSION_KEY_KEYS) | {
        "key_release_x25519"
    }
    assert V3["constants"]["session_keys_v3"] == list(ss.SESSION_KEYS_V3)
    assert ss.SESSION_SCHEMA_V3 == "chutes.sandbox-session.v3"
    assert ss.RECORD_SCHEMA_V3 == "chutes.sandbox-record.v3"
    assert ss.ROLES_V3 == ("console", "agent", "grader", "runner")


def test_the_shape_and_tsc_tables_are_the_specs():
    assert ss.SHAPES_V3 == {
        ("tdx", "c3-standard-4"): 4,
        ("sev-snp", "n2d-standard-4"): 4,
    }
    assert ss.TSC_PROTECTION_V3 == {"tdx": "tdx-module", "sev-snp": "none"}
    assert ss.TEE_TYPES_V3 == ("tdx", "sev-snp")
    assert ss.PLATFORM_KEYS == (
        "clocksource",
        "machine_type",
        "mem_total_bytes",
        "tsc_protection",
        "vcpus",
    )


def test_every_role_and_tee_has_a_signed_vector():
    assert set(SESSIONS) == {
        f"{role}_{tee}" for role in ss.ROLES_V3 for tee in ss.TEE_TYPES_V3
    }


@pytest.mark.parametrize("name", sorted(SESSIONS))
def test_a_v3_vector_validates_and_its_signature_verifies(name):
    vector = SESSIONS[name]
    value = vector["session"]
    assert ss.validate_session_v3(value) is value
    assert ss.validate_any_session(value) is value
    assert ss.session_version(value) == 3
    assert ss.runner_session(value) is (value["role"] == ss.RUNNER_ROLE)
    assert not ss.session_is_v2(value)
    assert (value["role"], value["tee_type"]) == (vector["role"], vector["tee_type"])
    assert ss.verify_session_signature(
        value, vector["signature"], value["keys"]["issuer_cert_pem"]
    )
    assert ss.session_sha256(value) == vector["session_sha256"]
    assert ss.quote_nonce(value, vector["signature"]) == vector["n_hex"]
    assert value["start_request_sha256"] == ss.canonical_sha256(vector["start_payload"])
    assert value["egress"]["policy_sha256"] == vector["egress_policy_sha256"]
    assert len(ss.canonical(value)) <= ss.MAX_SESSION_BYTES_V3
    platform = value["platform"]
    assert ss.SHAPES_V3[(value["tee_type"], platform["machine_type"])] == 4
    assert platform["tsc_protection"] == ss.TSC_PROTECTION_V3[value["tee_type"]]
    if vector["serving_cert_pem"] is not None:
        ss.verify_serving_leaf(
            vector["serving_cert_pem"],
            value["keys"]["issuer_cert_pem"],
            sandbox_id=value["sandbox_id"],
            start_request_sha256=value["start_request_sha256"],
            now=datetime(2026, 10, 8, 12, tzinfo=timezone.utc),
        )


@pytest.mark.parametrize("name", sorted(SESSIONS))
def test_the_v1_and_v2_validators_refuse_a_v3_session(name):
    with pytest.raises(ss.SessionError):
        ss.validate_session(SESSIONS[name]["session"])
    with pytest.raises(ss.SessionError):
        ss.validate_session_v2(SESSIONS[name]["session"])


@pytest.mark.parametrize("name", sorted(INVALID))
def test_each_rule_refuses_its_mutation(name):
    vector = INVALID[name]
    value = vector["session"]
    base = SESSIONS[vector["base"]]["session"]
    assert ss.canonical(value) != ss.canonical(base)  # type-strict (False is not 0)
    # Re-signed by the base session's boot key: the schema rule is the only defect.
    assert ss.verify_session_signature(
        value, vector["signature"], base["keys"]["issuer_cert_pem"]
    )
    with pytest.raises(ss.SessionError):
        ss.validate_session_v3(value)
    with pytest.raises(ss.SessionError):
        ss.validate_any_session(value)
    result = ss.check_any_bundle(value, vector["signature"], [])
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "schema",
        None,
    )


def test_the_section_10_8_mutations_are_each_refused():
    """Wrong shape for the TEE; ``tsc_protection``; ``resources`` not the policy; ``policy_sha256``;
    runner-only keys non-null on a console; ``run_spec_sha256`` missing on a runner."""
    for name in (
        "tdx_on_an_n2d_shape",
        "snp_on_a_c3_shape",
        "tdx_without_tsc_protection",
        "snp_claiming_tsc_protection",
        "resources_cpu_quota",
        "resources_memory",
        "resources_pids",
        "resources_tmpfs_bytes",
        "resources_output",
        "policy_sha256_wrong",
        "policy_sha256_stale_after_a_dns_change",
        "console_with_run_spec_sha256",
        "console_with_api_endpoint",
        "agent_with_key_release",
        "runner_without_run_spec_sha256",
    ):
        assert refused(INVALID[name]["session"]), name


@pytest.mark.parametrize("name", sorted(SESSIONS))
def test_a_closed_object_refuses_an_extra_key_everywhere(name):
    base = SESSIONS[name]["session"]
    for path in (
        "",
        "platform",
        "resources",
        "resources.cpu",
        "resources.storage",
        "task_image",
        "process",
        "runtime",
        "posture",
        "egress",
        "keys",
    ):
        value = copy.deepcopy(base)
        target = value
        for part in path.split(".") if path else ():
            target = target[part]
        target["extra"] = None
        assert refused(resign(value)), path


def test_the_shape_follows_the_tee_in_both_directions():
    for name, other in (("console_tdx", "sev-snp"), ("console_sev-snp", "tdx")):
        value = session(name)
        value["tee_type"] = other
        assert refused(resign(value)), name  # the shape and TSC are the other TEE's
        value["platform"] = copy.deepcopy(
            SESSIONS[f"console_{other}"]["session"]["platform"]
        )
        assert not refused(resign(value)), name  # a shape of the new TEE is accepted


def test_mem_total_bound_is_inclusive():
    value = session("console_tdx")
    value["platform"]["mem_total_bytes"] = 10737418240 + 4 * GIB
    assert not refused(value)
    value["platform"]["mem_total_bytes"] -= 1
    assert refused(value)


@pytest.mark.parametrize(
    "clocksource,ok",
    [
        ("tsc", True),
        ("kvm-clock", True),
        ("x" * 32, True),
        ("hyperv clock", True),
        ("", False),
        ("x" * 33, False),
        ("tsc\n", False),
        ("tsc\x00", False),
        (None, False),
        (1, False),
    ],
)
def test_clocksource_is_informative_but_bounded(clocksource, ok):
    value = session("console_sev-snp")
    value["platform"]["clocksource"] = clocksource
    assert refused(value) is not ok


@pytest.mark.parametrize("field", ["vcpus", "mem_total_bytes"])
def test_platform_integers_are_type_strict(field):
    value = session("console_tdx")
    value["platform"][field] = float(value["platform"][field])
    assert refused(value)
    value["platform"][field] = True
    assert refused(value)


def test_runtime_names_exactly_a_static_policy_v2():
    for name in ("console_tdx", "agent_tdx"):
        mode = SESSIONS[name]["session"]["runtime"]["storage_mode"]
        policy = ss.RUNTIME_POLICIES_V2[mode]
        assert SESSIONS[name]["session"]["runtime"] == {
            "runtime_policy_sha256": ss.canonical_sha256(policy),
            "storage_mode": mode,
            "tmpfs_bytes": policy["storage"]["tmpfs_bytes"],
        }
    value = session("console_tdx")
    value["runtime"]["storage_mode"] = "ram"
    assert refused(value)
    value = session("runner_tdx")
    value["runtime"] = copy.deepcopy(SESSIONS["agent_tdx"]["session"]["runtime"])
    value["resources"] = copy.deepcopy(SESSIONS["agent_tdx"]["session"]["resources"])
    assert refused(value)  # the runner is tmpfs only


# --- runtime policy v2, resources and the egress policy digest -------------------------------------


def test_runtime_policy_v2_is_v1s_without_its_shape():
    for mode, policy in ss.RUNTIME_POLICIES.items():
        v2 = {key: value for key, value in policy.items() if key != "shape"}
        v2["schema"] = ss.RUNTIME_SCHEMA_V2
        assert ss.RUNTIME_POLICIES_V2[mode] == v2
    assert ss.RUNTIME_SCHEMA_V2 == "chutes.sandbox-runtime.v2"
    assert set(ss.RUNTIME_POLICIES_V2) == set(ss.STORAGE_MODES)
    for document in (V3, START_V3):
        assert document["runtime_policies"] == ss.RUNTIME_POLICIES_V2
        assert document["runtime_policy_sha256"] == {
            mode: ss.canonical_sha256(policy)
            for mode, policy in ss.RUNTIME_POLICIES_V2.items()
        }
    assert ss.RUNTIME_POLICY_SETS == {
        ss.RUNTIME_SCHEMA: ss.RUNTIME_POLICIES,
        ss.RUNTIME_SCHEMA_V2: ss.RUNTIME_POLICIES_V2,
    }


def test_resources_from_policy_is_the_specs_block():
    assert ss.resources_from_policy(
        ss.RUNTIME_POLICIES_V2["tmpfs"], scratch_total_bytes=None
    ) == {
        "control_reserve": {"cpus": "0", "memory_bytes": 4294967296},
        "cpu": {"cpuset": "1-3", "period_us": 100000, "quota_millis": 3000},
        "limits": {
            "exec_timeout_max_seconds": 86400,
            "upload_body_max_bytes": 67108864,
            "upload_expanded_max_bytes": 268435456,
            "upload_members_max": 65536,
        },
        "memory": {"max_bytes": 10737418240, "swap_max_bytes": 0},
        "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
        "pids_max": 4096,
        "storage": {
            "mode": "tmpfs",
            "scratch_total_bytes": None,
            "tmpfs_bytes": 8589934592,
        },
    }
    scratch = ss.resources_from_policy(
        ss.RUNTIME_POLICIES_V2["scratch"], scratch_total_bytes=5
    )
    assert scratch["storage"] == {
        "mode": "scratch",
        "scratch_total_bytes": 5,
        "tmpfs_bytes": 0,
    }
    assert V3["resources"]["tmpfs"] == ss.resources_from_policy(
        ss.RUNTIME_POLICIES_V2["tmpfs"], scratch_total_bytes=None
    )
    assert sorted(V3["resources"]["tmpfs"]) == sorted(ss.RESOURCE_KEYS)


@pytest.mark.parametrize(
    "mode,total",
    [
        ("tmpfs", 1),
        ("tmpfs", 0),
        ("scratch", None),
        ("scratch", 0),
        ("scratch", True),
        ("scratch", 1.0),
        ("scratch", "1"),
    ],
)
def test_resources_from_policy_refuses_a_scratch_total_against_the_mode(mode, total):
    with pytest.raises(ss.SessionError):
        ss.resources_from_policy(
            ss.RUNTIME_POLICIES_V2[mode], scratch_total_bytes=total
        )


def test_resources_follow_the_policy_they_are_built_from():
    policy = copy.deepcopy(ss.RUNTIME_POLICIES_V2["tmpfs"])
    policy["app"] = {"cpu_millis": 2000, "memory_bytes": 5 * GIB, "pids_max": 64}
    block = ss.resources_from_policy(policy, scratch_total_bytes=None)
    assert block["cpu"]["quota_millis"] == 2000
    assert block["memory"] == {"max_bytes": 5 * GIB, "swap_max_bytes": 0}
    assert block["pids_max"] == 64


@pytest.mark.parametrize("name", ["console_tdx", "runner_sev-snp", "agent_tdx"])
def test_egress_policy_sha256_is_the_canonical_digest_of_the_documented_object(name):
    value = SESSIONS[name]["session"]
    egress = value["egress"]
    document = {
        "api_endpoint": egress["api_endpoint"],
        "ca_bundle_sha256": egress["ca_bundle_sha256"],
        "dns_upstreams": egress["dns_upstreams"],
        "mechanism": "netns-broker-v1",
        "plan_sha256": egress["plan_sha256"],
        "platform_endpoints_sha256": egress["platform_endpoints_sha256"],
        "service_sha256": value["egress_service_sha256"],
    }
    assert ss.egress_policy_sha256(value) == ss.canonical_sha256(document)
    assert egress["policy_sha256"] == ss.canonical_sha256(document)
    assert (egress["api_endpoint"] is None) is (value["role"] != ss.RUNNER_ROLE)


@pytest.mark.parametrize(
    "path,item",
    [
        ("egress.api_endpoint", {"address": "198.51.100.11", "port": 9443}),
        ("egress.ca_bundle_sha256", "1" * 64),
        ("egress.platform_endpoints_sha256", "2" * 64),
        ("egress_service_sha256", "3" * 64),
    ],
)
def test_every_input_of_the_policy_digest_moves_it(path, item):
    value = session("runner_tdx")
    before = ss.egress_policy_sha256(value)
    target = value
    parts = path.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = item
    assert ss.egress_policy_sha256(value) != before
    assert refused(value)  # stale digest
    assert not refused(resign(value))


# --- version dispatch -------------------------------------------------------------------------------


def test_session_version_and_runner_session_dispatch_on_the_signed_schema():
    v1 = V1["sessions"][0]["session"]
    v2 = V2["sessions"][0]["session"]
    assert ss.session_version(v1) == 1
    assert ss.session_version(v2) == 2
    assert ss.session_version(SESSIONS["console_tdx"]["session"]) == 3
    for bad in (
        {"schema": "chutes.sandbox-session.v6"},
        {"schema": ["chutes.sandbox-session.v3"]},
        {},
        None,
        [],
    ):
        with pytest.raises(ss.SessionError):
            ss.session_version(bad)
    assert not ss.runner_session(v1)
    assert ss.runner_session(v2)
    assert ss.runner_session(SESSIONS["runner_tdx"]["session"])
    for role in ("console", "agent", "grader"):
        assert not ss.runner_session(SESSIONS[f"{role}_sev-snp"]["session"])
    assert not ss.runner_session(None)
    assert not ss.runner_session({"schema": ss.SESSION_SCHEMA_V3})
    assert ss.session_is_v2(v2) and not ss.session_is_v2(
        SESSIONS["runner_tdx"]["session"]
    )


def test_validate_any_session_dispatches_v1_v2_and_v3():
    for vector in V1["sessions"]:
        assert ss.validate_any_session(vector["session"]) is vector["session"]
    for vector in V2["sessions"]:
        assert ss.validate_any_session(vector["session"]) is vector["session"]
    for vector in V3["sessions"]:
        assert ss.validate_any_session(vector["session"]) is vector["session"]
    with pytest.raises(ss.SessionError, match="not v1, v2, v3 or v4"):
        ss.validate_any_session({"schema": "chutes.sandbox-session.v6"})


# --- v1 and v2 keep their verdicts ---------------------------------------------------------------


@pytest.mark.parametrize("vector", V1["transcripts"], ids=lambda vector: vector["name"])
def test_v1_transcripts_keep_their_verdicts_through_check_any_bundle(vector):
    named = {item["name"]: item for item in V1["sessions"]}
    chosen = named[vector["session"]]
    for check in (ss.check_bundle, ss.check_any_bundle):
        result = check(chosen["session"], chosen["signature"], vector["records"])
        for key, value in vector["expected"].items():
            assert result[key] == value, (check.__name__, key)


@pytest.mark.parametrize(
    "vector", V1["invalid_sessions"], ids=lambda vector: vector["name"]
)
def test_v1_invalid_sessions_keep_their_failures(vector):
    result = ss.check_any_bundle(vector["session"], vector["signature"], [])
    assert result["state"] == "invalid" and result["failure"] == vector["failure"]


@pytest.mark.parametrize(
    "vector", V2["invalid_v2_sessions"], ids=lambda vector: vector["name"]
)
def test_v2_invalid_sessions_stay_refused(vector):
    with pytest.raises(ss.SessionError):
        ss.validate_any_session(vector["session"])


def v2_runner_chain(label: str = "test/v2-runner"):
    """A v2 runner session and its opened chain (``RunnerChain``)."""
    session, signature, _, key, _ = runner_corpus.make_runner_session(
        sandbox_id=runner_corpus.uuid_from(label), label=label
    )
    chain = runner_corpus.RunnerChain(session, key)
    chain.open()
    chain.health()
    chain.begin()
    return session, signature, chain


def test_a_v2_runner_chain_keeps_its_verdict_through_check_any_bundle():
    """A v2 runner chain reads as ``check_bundle_v2`` reads it (v1 TD chains: the transcript
    vectors above)."""
    session, signature, chain = v2_runner_chain()
    assert session["schema"] == ss.SESSION_SCHEMA_V2
    result = ss.check_any_bundle(session, signature, chain.entries)
    assert result == ss.check_bundle_v2(session, signature, chain.entries)


# --- the key release to a v3 runner session ------------------------------------------------------


def test_a_release_seals_to_and_opens_in_a_v3_runner_session():
    label = "test/v3-release"
    session_v3, _, _, _, recipient = runner_corpus.make_runner_session(
        sandbox_id=runner_corpus.uuid_from(label), label=label, version=3, tee="sev-snp"
    )
    assert ss.validate_session_v3(session_v3)["role"] == ss.RUNNER_ROLE
    sealed = ss.seal_release(
        session_v3,
        credential="canary-v3-credential",
        provider="chutes",
        provider_key="canary-v3-provider-key",
        key_generation=1,
    )
    assert sealed["header"]["session_sha256"] == ss.session_sha256(session_v3)
    opened = ss.open_release(sealed, session=session_v3, recipient=recipient)
    assert opened == {
        "credential": "canary-v3-credential",
        "provider": "chutes",
        "provider_key": "canary-v3-provider-key",
    }
    broken = copy.deepcopy(session_v3)
    broken["platform"]["vcpus"] = 8
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(sealed, session=broken, recipient=recipient)
    assert caught.value.reason == "session"
    with pytest.raises(ss.SessionError):
        ss.seal_release(
            broken,
            credential="canary-v3-credential",
            provider=None,
            provider_key=None,
            key_generation=None,
        )


def test_a_release_is_refused_to_a_v3_sandbox_session():
    console = SESSIONS["console_tdx"]["session"]
    with pytest.raises(ss.SessionError):
        ss.seal_release(
            console,
            credential="canary-v3-credential",
            provider=None,
            provider_key=None,
            key_generation=None,
        )
    label = "test/v3-release"
    runner, _, _, _, recipient = runner_corpus.make_runner_session(
        sandbox_id=runner_corpus.uuid_from(label), label=label, version=3
    )
    sealed = ss.seal_release(
        runner,
        credential="canary-v3-credential",
        provider=None,
        provider_key=None,
        key_generation=None,
    )
    with pytest.raises(ss.ReleaseError) as caught:
        ss.open_release(sealed, session=console, recipient=recipient)
    assert caught.value.reason == "role"


# --- values of the wrong JSON type (an offline verifier reads untrusted exports) -----------------


def put(value: dict, path: tuple, item) -> dict:
    value = copy.deepcopy(value)
    target = value
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = item
    return value


@pytest.mark.parametrize(
    "name,path,item",
    [
        ("agent_tdx", ("posture", "capabilities"), [["CHOWN"]]),
        ("agent_sev-snp", ("posture", "capabilities"), ["CHOWN", 1]),
        ("console_tdx", ("process", "requested", "env_names"), [{"a": 1}]),
        ("grader_sev-snp", ("process", "effective", "env_names"), ["PATH", 1]),
        (
            "runner_tdx",
            ("egress", "plan", "agent", "allow", 0, "host"),
            ["llm.chutes.ai"],
        ),
    ],
)
def test_an_unhashable_or_mixed_item_is_a_session_error_and_schema(name, path, item):
    """The sorted-and-distinct rules (v3's own and the v1/v2 ones it reuses) meet an item they
    cannot hash or order: ``validate_session_v3`` raises SessionError and a bundle check names
    ``schema`` (it runs before the signature), never a TypeError."""
    value = put(session(name), path, item)
    assert refused(value)
    for check in (ss.check_any_bundle, ss.check_bundle_v3, ss.check_bundle_v2):
        result = check(value, SESSIONS[name]["signature"], [])
        assert (result["state"], result["failure"]) == ("invalid", "schema"), check
    with pytest.raises(ss.SessionError):
        ss.validate_any_session(value)


def list_paths(value, prefix: tuple = ()):
    """The path of every list in ``value``."""
    if isinstance(value, dict):
        items = list(value.items())
    elif isinstance(value, list):
        yield prefix
        items = list(enumerate(value))
    else:
        return
    for key, item in items:
        yield from list_paths(item, prefix + (key,))


def test_every_list_of_a_v3_session_with_wrong_items_is_a_session_error():
    checked = 0
    for name in SESSIONS:
        for path in list_paths(SESSIONS[name]["session"]):
            for items in ([[]], [{}], ["b", 1], [None, "a"]):
                refused(put(session(name), path, items))  # SessionError or valid only
                checked += 1
    assert checked >= 8 * 4 * 4


# --- J12 over run spec v2 -------------------------------------------------------------------------


def golden(corpus: Path, gid: str) -> dict:
    return json.loads((corpus / "golden" / f"{gid}.json").read_text("ascii"))


def mutated(mid: str) -> dict:
    document = json.loads((CORPUS_V3 / "mutations" / f"{mid}.json").read_text("ascii"))
    return goldens.apply_patch(
        golden(CORPUS_V3, document["base"])["view"], document["patch"]
    )


def j12(view: dict) -> dict:
    report = ss.crosscheck(view)
    (rule,) = [item for item in report["rules"] if item["id"] == "J12"]
    return rule


def test_j12_is_a_run_rule():
    assert ss.RULES[11:14] == ("J12", "J13", "J14") and "J12" in ss.RUN_RULES
    assert ss.RUN_RULES == ("J8", "J11", "J12", "J14")
    assert ss.TEE_REQUESTS == ("tdx", "sev-snp", "any")


@pytest.mark.parametrize(
    "gid,requested,tee",
    [("GR-01", "any", "tdx"), ("GR-08", "any", "sev-snp"), ("GR-09", "tdx", "tdx")],
)
def test_j12_passes_when_every_td_is_the_specs_tee(gid, requested, tee):
    view = golden(CORPUS_V3, gid)["view"]
    assert view["spec"]["schema"] == ss.RUN_SPEC_SCHEMA_V8
    assert (view["spec"]["tee_requested"], view["spec"]["tee_type"]) == (requested, tee)
    tds = [view["runner"]["session"]] + [
        entry["session"] for entry in view["sandboxes"].values()
    ]
    assert {item["tee_type"] for item in tds} == {tee}
    assert j12(view) == {
        "id": "J12",
        "result": "pass",
        "trial_id": None,
        "first_mismatch": None,
    }


def test_j12_fails_a_run_resolved_to_a_tee_it_did_not_ask_for():
    """M-53: requested ``tdx``, resolved ``sev-snp`` (every TD is SEV-SNP): J12 fails from the
    signed spec alone."""
    view = mutated("M-53")
    assert (view["spec"]["tee_requested"], view["spec"]["tee_type"]) == (
        "tdx",
        "sev-snp",
    )
    rule = j12(view)
    assert rule["result"] == "fail"
    assert rule["first_mismatch"] == {
        "sandbox_id": view["runner"]["sandbox_id"],
        "seq": None,
        "call_id": None,
    }


def test_j12_fails_a_td_of_another_tee_and_a_v1_td():
    view = mutated("M-52")
    rule = j12(view)
    assert rule["result"] == "fail"
    agent = view["sandboxes"][rule["first_mismatch"]["sandbox_id"]]["session"]
    assert agent["tee_type"] == "sev-snp" and view["spec"]["tee_type"] == "tdx"
    view = mutated("M-54")
    rule = j12(view)
    assert rule["result"] == "fail"
    agent = view["sandboxes"][rule["first_mismatch"]["sandbox_id"]]["session"]
    assert agent["schema"] == ss.SESSION_SCHEMA


@pytest.mark.parametrize(
    "requested,tee,result",
    [
        ("tdx", "tdx", "pass"),
        ("any", "tdx", "pass"),
        ("sev-snp", "tdx", "fail"),
        ("tdx", "sev-snp", "fail"),
        ("any", "any", "fail"),
        ("TDX", "tdx", "fail"),
        (None, "tdx", "fail"),
        ("tdx", None, "fail"),
        (["tdx"], "tdx", "fail"),
    ],
)
def test_j12_reads_the_requested_and_the_resolved_tee_of_the_spec(
    requested, tee, result
):
    view = golden(CORPUS_V3, "GR-01")["view"]
    view["spec"]["tee_requested"] = requested
    view["spec"]["tee_type"] = tee
    assert j12(view)["result"] == result


def test_j12_any_allows_either_tee():
    for gid, tee in (("GR-01", "tdx"), ("GR-08", "sev-snp")):
        view = golden(CORPUS_V3, gid)["view"]
        assert view["spec"]["tee_requested"] == "any"
        assert j12(view)["result"] == "pass"
        view["spec"]["tee_type"] = "sev-snp" if tee == "tdx" else "tdx"
        assert j12(view)["result"] == "fail"  # every TD is the other TEE's


def j12_rows(view: dict) -> list:
    return [item for item in ss.crosscheck(view)["rules"] if item["id"] == "J12"]


def test_j12_has_no_row_for_a_v1_spec_or_no_spec():
    """J12 is a rule of run spec v2's shape and later: a run spec v1 (its id alone here: a v1
    spec verifies as stored, through its digest) and a view without a spec get no J12 row, not
    even ``not_applicable``."""
    view = golden(CORPUS_V3, "GR-01")["view"]
    assert j12_rows(view) != []
    view["spec"] = {"schema": ss.RUN_SPEC_SCHEMA}
    assert j12_rows(view) == []
    assert {rule["id"] for rule in ss.crosscheck(view)["rules"]} == set(ss.RULES) - {
        "J12",
        "J13",
        "J14",
        "J15",
        "J16",
    }
    view["spec"] = None
    assert j12_rows(view) == []


def test_j12_fails_a_spec_that_is_not_an_object():
    view = golden(CORPUS_V3, "GR-01")["view"]
    view["spec"] = []
    assert [rule["result"] for rule in j12_rows(view)] == ["fail"]


def test_j12_fails_an_unknown_spec_schema_and_a_v2_runner_td():
    view = golden(CORPUS_V3, "GR-01")["view"]
    view["spec"]["schema"] = "chutes.sandbox-run-spec.v10"
    assert j12(view)["result"] == "fail"
    v2_view = golden(CORPUS_V3, "GR-01")["view"]  # its runner TD with a v2 session
    session, signature, _, _, _ = runner_corpus.make_runner_session(
        sandbox_id=v2_view["runner"]["sandbox_id"],
        run_id=v2_view["spec"]["run_id"],
        run_spec_sha256=ss.canonical_sha256(v2_view["spec"]),
        label="test/v2-runner-in-v8",
    )
    v2_view["runner"].update(session=session, session_signature=signature)
    rule = j12(v2_view)
    assert rule["result"] == "fail"
    assert rule["first_mismatch"]["sandbox_id"] == v2_view["runner"]["sandbox_id"]


def test_j12_skips_a_td_whose_session_is_not_verified():
    """A TD with no verified session is J1's or J5's, never J12's."""
    view = golden(CORPUS_V3, "GR-01")["view"]
    for entry in view["sandboxes"].values():
        entry["session_signature"] = entry["session_signature"][::-1]
    assert j12(view)["result"] == "pass"
    view["runner"]["session_signature"] = "!!"
    assert j12(view)["result"] == "pass"


# --- SL-02 and the grading modes ---------------------------------------------------------------------


def test_sl02_codes_hold_rate_limited_tee_not_offered_and_catalog_unsigned():
    assert ss.SL02_CODES["rate_limited"] == 429
    assert ss.SL02_CODES["tee_not_offered"] == 400
    assert ss.SL02_CODES["catalog_unsigned"] == 503
    assert ss.NO_RESOURCE_5XX == ("capacity_unavailable",)


@pytest.mark.parametrize(
    "code,status,expected",
    [
        ("rate_limited", 429, "refused"),
        ("tee_not_offered", 400, "refused"),
        ("catalog_unsigned", 503, "outcome_unknown"),
        ("rate_limited", 503, "outcome_unknown"),  # the code's status is 429: malformed
    ],
)
def test_classify_answer_knows_the_new_codes(code, status, expected):
    body = json.dumps(
        {"error_code": code, "message": code, "retryable": True, "request_id": "r-1"}
    ).encode()
    answer = ss.classify_answer("create", status, body)
    assert answer["status"] == expected
    if status == ss.SL02_CODES[code]:
        assert answer["error"] == {"code": code, "disposition": None}
    else:
        assert answer["error"] is None and answer["raw"] is not None


def test_grading_modes_are_unchanged():
    # Run spec v3 and v4 sign these two; run spec v5 appends its two after them.
    assert ss.GRADING_MODES_V3 == ("shared", "patch_transfer")
    assert ss.GRADING_MODES[:2] == ss.GRADING_MODES_V3

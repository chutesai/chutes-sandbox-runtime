"""The OpenShell variant's closed
``chutes.sandbox-session.v5`` schema and its dispatch.

A v5 session is an isolated TDX console or agent session with ``sandbox_variant: "openshell"``,
the ``openshell`` block, the two read-backs in ``posture`` and a required key-release key. Every
rule is shown refusing a session that breaks only it (re-signed, so the rule is the only defect),
and every stored v1-v4 session vector is shown to keep its verdict. Function-based tests only.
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

import generate_sandbox_fixtures as v1  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

DIRECT = v5.variant_session("console")
HOSTED = v5.variant_session("agent")
BUILT = {"console": DIRECT, "agent": HOSTED}


def _set(document: dict, path: str, value) -> dict:
    out = copy.deepcopy(document)
    node = out
    parts = path.split(".")
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = parts[-1]
    if value is _DELETE:
        del node[last]
    elif isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value
    return out


_DELETE = object()


def _refused(role: str, session: dict, match: str | None = None) -> None:
    with pytest.raises(ss.SessionError, match=match):
        ss.validate_session_v5(session)
    built = v5.resigned(BUILT[role], session)
    result = ss.check_bundle_v5(built["session"], built["signature"], [])
    assert result["state"] == "invalid" and result["failure"] == "schema", result


# --- the valid sessions and their dispatch ------------------------------------------------------


@pytest.mark.parametrize("role", ["console", "agent"])
def test_a_variant_session_is_valid_and_dispatched_as_v5(role):
    session = BUILT[role]["session"]
    assert ss.validate_session_v5(session) is session
    assert ss.validate_any_session(session) is session
    assert ss.session_version(session) == 5
    assert ss.boundary_mode(session) == "isolated"
    assert ss.runner_session(session) is False
    assert ss.is_openshell_session(session) is True
    assert ss.verify_session_signature(
        session, BUILT[role]["signature"], session["keys"]["issuer_cert_pem"]
    )
    assert len(ss.canonical(session)) <= ss.MAX_SESSION_BYTES_V3
    assert set(session) == set(ss.SESSION_KEYS_V5)
    # The gVisor runtime amends v5 in place: every v5 session names its OCI runtime, the variant's
    # null.
    assert ss.SESSION_KEYS_V5 == ss.SESSION_KEYS_V4 + (
        "sandbox_variant",
        "openshell",
        "oci_runtime",
    )
    assert session["oci_runtime"] is None
    assert ss.is_gvisor_session(session) is False


def test_an_empty_chain_of_a_variant_session_is_incomplete():
    for built in (DIRECT, HOSTED):
        result = v5.check(built, [])
        assert result["state"] == "incomplete", result
        assert result["boundary"] == {
            "mode": "isolated",
            "ledger_open": None,
            "cotenancy": None,
        }
        assert result["openshell"]["ready_seq"] is None


def test_the_v4_validator_refuses_a_v5_session_and_the_reverse():
    session = DIRECT["session"]
    with pytest.raises(ss.SessionError):
        ss.validate_session_v4(session)
    with pytest.raises(ss.SessionError):
        ss.validate_session_v4({**session, "schema": ss.SESSION_SCHEMA_V4})
    stripped = {
        key: value
        for key, value in session.items()
        if key not in ("sandbox_variant", "openshell")
    }
    with pytest.raises(ss.SessionError):
        ss.validate_session_v5({**stripped, "schema": ss.SESSION_SCHEMA_V5})


def test_an_unknown_schema_still_names_the_known_versions():
    with pytest.raises(ss.SessionError, match="not v1, v2, v3 or v4"):
        ss.validate_any_session({"schema": "chutes.sandbox-session.v6"})
    with pytest.raises(ss.SessionError, match="variant's v5"):
        ss.session_version({"schema": "chutes.sandbox-session.v6"})


@pytest.mark.parametrize(
    "name,schema",
    [
        ("sandbox_session_v1.json", ss.SESSION_SCHEMA),
        ("sandbox_session_v2_runner.json", ss.SESSION_SCHEMA_V2),
        ("sandbox_session_v3.json", ss.SESSION_SCHEMA_V3),
        ("sandbox_session_v4.json", ss.SESSION_SCHEMA_V4),
    ],
)
def test_every_stored_v1_to_v4_session_keeps_its_verdict(name, schema):
    document = json.loads((FIXTURES / name).read_text("ascii"))
    sessions = [item["session"] for item in document["sessions"]]
    assert sessions
    for session in sessions:
        assert session["schema"] == schema
        assert ss.validate_any_session(session) is session
        assert ss.session_version(session) == int(schema[-1])
        assert ss.is_openshell_session(session) is False
        with pytest.raises(ss.SessionError):
            ss.validate_session_v5(session)
        with pytest.raises(ss.SessionError):
            ss.validate_session_v5({**session, "schema": ss.SESSION_SCHEMA_V5})
    for item in document["sessions"]:
        result = ss.check_any_bundle(item["session"], item["signature"], [])
        assert result["state"] != "invalid", (item["name"], result)
    invalid = document.get("invalid_sessions") or document.get("invalid_v2_sessions")
    for item in invalid:
        result = ss.check_any_bundle(item["session"], item["signature"], [])
        assert result["state"] == "invalid", (item["name"], result)
        assert result["failure"] == item.get("failure", result["failure"])


# --- the variant's own fields --------------------------------------------------------------------


@pytest.mark.parametrize(
    "role,path,value",
    [
        ("console", "sandbox_variant", "standard"),
        ("console", "sandbox_variant", None),
        ("console", "openshell", None),
        ("console", "keys.key_release_x25519", None),
        ("console", "keys.key_release_x25519", "A" * 64),
        ("console", "openshell.version", "0.1"),
        ("console", "openshell.version", "v0.1.9"),
        ("console", "openshell.version", 9),
        ("console", "openshell.placement", "sandboxd-driver-v1"),
        ("console", "openshell.rego_sha256", "a" * 64),
        ("console", "openshell.podman_conf_sha256", None),
        ("console", "openshell.hooks_sha256", "x"),
        ("console", "openshell.gateway_config_sha256", None),
        ("console", "openshell.base_policy_sha256", "A" * 64),
        ("console", "openshell.compiled_policy_sha256", None),
        ("console", "openshell.release.tarballs", {}),
        ("console", "openshell.release.checksum_files", {"../x": "a" * 64}),
        ("console", "openshell.release.signatures", {}),
        ("console", "openshell.binaries.cli", "a" * 64),
        ("console", "openshell.binaries.gateway", _DELETE),
        ("console", "openshell.binaries.sandbox", "b" * 63),
        ("console", "openshell.images.runtime", "a" * 64),
        ("console", "openshell.images.supervisor", _DELETE),
        ("console", "openshell.gateway_policy.version", 0),
        ("console", "openshell.gateway_policy.policy_hash", None),
        ("console", "openshell.gateway_policy.supervisor_policy_hash", "x"),
        ("console", "openshell.fence.derivation", "openshell-endpoints-v2"),
        ("console", "openshell.fence.plan_sha256", "a" * 64),
        ("console", "openshell.telemetry.enabled", True),
        ("console", "openshell.telemetry.enabled", 0),
        ("console", "openshell.telemetry.checked", False),
        ("console", "openshell.telemetry.setting", "OPENSHELL_TELEMETRY_ENABLED=0"),
        ("console", "openshell.telemetry.denied_names", []),
        ("console", "openshell.telemetry.denied_names", ["example.com"]),
        (
            "console",
            "openshell.telemetry.denied_names",
            ["telemetry.data.nvidia.com", "events.telemetry.data.nvidia.com"],
        ),
        ("console", "openshell.telemetry.denied_names", ["*.nvidia.com"]),
        ("console", "openshell.workload.uid", 0),
        ("console", "openshell.workload.gid", 0),
        ("console", "openshell.workload.uid", True),
        ("console", "openshell.workload.network", "egress"),
        ("console", "openshell.workload.capabilities", ["CAP_CHOWN"]),
        ("console", "openshell.workload.landlock", "off"),
        ("console", "openshell.workload.seccomp_sha256", None),
        ("console", "openshell.supervisor.uid", 1001),
        ("console", "openshell.supervisor.network", "none"),
        ("console", "openshell.supervisor.capabilities", ["CAP_NET_ADMIN"]),
        ("console", "openshell.supervisor.resources.pids_max", 0),
        ("console", "openshell.supervisor.resources.swap_bytes", 1),
        ("console", "openshell.providers.0.name", "Echo"),
        ("console", "openshell.providers.0.name", "-echo"),
        ("console", "openshell.providers.0.profile_sha256", "x"),
        ("console", "openshell.providers.0.extra", 1),
        ("console", "openshell.advisor", "on"),
        ("console", "openshell.otlp", {"sink": "collector"}),
        ("console", "openshell.otlp.endpoint", "http://127.0.0.1:4318"),
        ("console", "openshell.relay", {**v5.RELAY, "issuer_spki_sha256": "a" * 64}),
        ("console", "openshell.extra", None),
        ("agent", "openshell.relay", None),
        ("agent", "openshell.relay.address", "34.120.0.1"),
        ("agent", "openshell.relay.address", "203.0.113.7"),
        ("agent", "openshell.relay.address", "198.18.0.5"),
        ("agent", "openshell.relay.address", "100.64.0.1"),
        ("agent", "openshell.relay.address", "127.0.0.1"),
        ("agent", "openshell.relay.address", "169.254.169.254"),
        ("agent", "openshell.relay.address", "10.128.0.007"),
        ("agent", "openshell.relay.address", 176160775),
        ("agent", "openshell.relay.port", 0),
        ("agent", "openshell.relay.port", 65536),
        ("agent", "openshell.relay.name", "relay"),
        ("agent", "openshell.relay.issuer_spki_sha256", None),
        ("agent", "openshell.providers", []),
    ],
)
def test_each_openshell_rule_refuses(role, path, value):
    _refused(role, _set(BUILT[role]["session"], path, value))


def test_providers_are_sorted_distinct_and_at_most_eight():
    session = DIRECT["session"]
    providers = session["openshell"]["providers"]
    _refused("console", _set(session, "openshell.providers", providers[::-1]))
    _refused("console", _set(session, "openshell.providers", [providers[0]] * 2))
    many = [
        {"name": f"p{index}", "profile_sha256": v5.digest(f"p{index}")}
        for index in range(9)
    ]
    _refused("console", _set(session, "openshell.providers", many))
    assert ss.validate_session_v5(_set(session, "openshell.providers", many[:8]))
    assert ss.validate_session_v5(_set(session, "openshell.providers", []))


def test_run_relay_is_reserved_for_hosted_agents():
    session = DIRECT["session"]
    relay = {"name": ss.OPENSHELL_RELAY_PROVIDER, "profile_sha256": v5.digest("relay")}
    _refused(
        "console",
        _set(
            session, "openshell.providers", [*session["openshell"]["providers"], relay]
        ),
        match="reserved",
    )
    hosted = HOSTED["session"]
    _refused(
        "agent",
        _set(hosted, "openshell.providers", session["openshell"]["providers"]),
        match="exactly run-relay",
    )


def test_a_variant_session_is_console_or_agent():
    _refused(
        "agent", _set(HOSTED["session"], "role", "grader"), match="console or agent"
    )


def test_a_variant_shaped_session_with_role_runner_is_refused():
    """A v5 runner session is a variant run's runner (v4's runner session with
    ``openshell`` null); a variant sandbox's session relabelled ``runner`` is refused.
    """
    _refused(
        "agent",
        _set(HOSTED["session"], "role", ss.RUNNER_ROLE),
        match="openshell is null",
    )
    assert not ss.runner_session(_set(HOSTED["session"], "role", "agent"))
    assert ss.is_openshell_session(HOSTED["session"])
    assert not ss.is_openshell_session(_set(HOSTED["session"], "role", ss.RUNNER_ROLE))


def test_the_variant_is_tdx_only_in_the_first_cut():
    session = _set(DIRECT["session"], "tee_type", "sev-snp")
    session["platform"] = dict(v1.PLATFORMS_V3["sev-snp"])
    with pytest.raises(ss.SessionError, match="variant release"):
        ss.validate_session_v5(session)


def test_the_variant_is_isolated_only():
    session = _set(DIRECT["session"], "boundary.mode", "shared_vm")
    with pytest.raises(ss.SessionError):
        ss.validate_session_v5(session)


# --- the plan ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "role,path,value",
    [
        ("console", "egress.plan.schema", ss.EGRESS_PLAN_SCHEMA_V2),
        ("console", "egress.plan.grading", {"allow": []}),
        ("console", "egress.plan.setup", {"allow": []}),
        ("console", "egress.plan.agent.relay", dict(v5.RELAY)),
        ("agent", "egress.plan.schema", ss.EGRESS_PLAN_SCHEMA_V1),
        ("agent", "egress.plan.grading", None),
        ("agent", "egress.plan.setup", {"allow": []}),
        ("agent", "egress.plan.agent.relay", _DELETE),
        ("agent", "egress.plan.agent.relay.port", 8444),
        ("agent", "egress.plan.agent.relay.address", "10.128.0.8"),
        ("agent", "egress.plan.agent.relay.name", "other.sandbox.chutes.internal"),
    ],
)
def test_the_plan_is_the_variants(role, path, value):
    session = v5.finish(_set(BUILT[role]["session"], path, value))
    _refused(role, session)


def test_the_fence_is_the_sessions_plan():
    session = copy.deepcopy(DIRECT["session"])
    session["openshell"]["fence"]["plan_sha256"] = v5.digest("other plan")
    _refused("console", session, match="fence.plan_sha256")


# --- the posture ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path,value",
    [
        ("posture.version", ss.POSTURE_VERSION),
        ("posture.maintenance_access", True),
        ("posture.seccomp_sha256", v1.SECCOMP_SHA256),
        ("posture.workload.capabilities", ["CAP_SETUID"]),
        ("posture.supervisor.capabilities", ["CAP_NET_RAW"]),
        ("posture.workload.no_new_privileges", False),
        ("posture.supervisor.no_new_privileges", False),
        ("posture.workload.privileged", True),
        ("posture.supervisor.privileged", True),
        ("posture.workload.devices", ["/dev/fuse"]),
        ("posture.supervisor.devices", ["/dev/kvm"]),
        ("posture.workload.seccomp_oci_sha256", v5.digest("unconfined")),
        ("posture.supervisor.seccomp_oci_sha256", v5.digest("unconfined")),
        ("posture.workload.user", "0:0"),
        ("posture.workload.user", "1000:1001"),
        ("posture.supervisor.user", "0:0"),
        ("posture.workload.user", "root"),
        ("posture.workload.network_mode", "host"),
        ("posture.workload.network_mode", "ns:/run/netns/sbx-1"),
        ("posture.supervisor.network_mode", "none"),
        ("posture.workload.memory_bytes", 4294967296),
        ("posture.workload.memory_swap_bytes", 0),
        ("posture.workload.nano_cpus", 2000000000),
        ("posture.workload.cpuset", ""),
        ("posture.workload.cpuset", "0-3"),
        ("posture.workload.pids_limit", 2048),
        ("posture.workload.uid_map", ""),
        ("posture.supervisor.image_id", v5.image_id("other")),
        ("posture.supervisor.memory_bytes", 1),
        ("posture.supervisor.nano_cpus", 1),
        ("posture.supervisor.pids_limit", 1),
        ("posture.workload.cpuset", "1-a"),
        ("posture.workload.image_id", "c95486"),
        ("posture.workload.readback_sha256", None),
        ("posture.workload.container", ""),
        ("posture.workload.extra", 1),
        ("posture.supervisor.apparmor", None),
    ],
)
def test_each_posture_rule_refuses(path, value):
    for role in ("console", "agent"):
        session = _set(BUILT[role]["session"], path, value)
        _refused(role, session)


def test_the_posture_has_no_standard_fields():
    for name in ss.POSTURE_KEYS:
        if name in ("version", "maintenance_access"):
            continue
        session = _set(DIRECT["session"], f"posture.{name}", "x")
        _refused("console", session)


def test_a_malformed_variant_session_is_a_session_error():
    for value in (None, [], "x", {"schema": ss.SESSION_SCHEMA_V5}):
        with pytest.raises(ss.SessionError):
            ss.validate_session_v5(value)
    session = _set(DIRECT["session"], "openshell.providers", [["echo"]])
    with pytest.raises(ss.SessionError):
        ss.validate_session_v5(session)
    session = _set(DIRECT["session"], "openshell.telemetry.denied_names", [[1]])
    with pytest.raises(ss.SessionError):
        ss.validate_session_v5(session)

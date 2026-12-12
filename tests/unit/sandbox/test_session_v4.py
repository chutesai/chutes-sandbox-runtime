"""Shared VMs: session v4 for every role, slot class and TEE, the shapes table, the slot classes
and their identifiers.

``validate_session_v4`` is v3's closed schema plus ``boundary``: the platform is a ``SHAPES_V4``
shape whose class is the boundary mode (the runner is always isolated); an isolated session keeps
v3's runtime policy v2 and resources with ``storage.quota_bytes`` null; a shared session names its
member, slot and trust domain, with the class's runtime policy v3 and resources, the slot's CPU
group, uid map, port and project id, and a trust domain id recomputed from its own run and trial.
Each rule refuses its own (re-signed) mutation. v1, v2 and v3 keep their verdicts. Function-based
tests only.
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

from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

V4 = json.loads((FIXTURES / "sandbox_session_v4.json").read_text("ascii"))
V3 = json.loads((FIXTURES / "sandbox_session_v3.json").read_text("ascii"))
V2 = json.loads((FIXTURES / "sandbox_session_v2_runner.json").read_text("ascii"))
V1 = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
SESSIONS = {item["name"]: item for item in V4["sessions"]}
INVALID = {item["name"]: item for item in V4["invalid_sessions"]}
GIB = 1024**3
NOW = datetime(2026, 10, 8, 12, tzinfo=timezone.utc)


def session(name: str) -> dict:
    return copy.deepcopy(SESSIONS[name]["session"])


def refused(value) -> bool:
    try:
        ss.validate_session_v4(value)
    except ss.SessionError:
        return True
    return False


def resign_policy(value: dict) -> dict:
    value["egress"]["policy_sha256"] = ss.egress_policy_sha256(value)
    return value


# --- the tables ------------------------------------------------------------------------------------


def test_the_v4_key_set_is_v3s_plus_boundary():
    assert ss.SESSION_SCHEMA_V4 == "chutes.sandbox-session.v4"
    assert ss.RECORD_SCHEMA_V4 == "chutes.sandbox-record.v4"
    assert ss.RUNTIME_SCHEMA_V3 == "chutes.sandbox-runtime.v3"
    assert len(ss.SESSION_KEYS_V4) == len(set(ss.SESSION_KEYS_V4)) == 31
    assert ss.SESSION_KEYS_V4 == ss.SESSION_KEYS_V3 + ("boundary",)
    assert ss.BOUNDARY_KEYS == ("member", "mode", "slot", "trust_domain")
    assert ss.BOUNDARY_MODES == ("isolated", "shared_vm")
    assert "shared" not in ss.BOUNDARY_MODES  # the grading mode keeps its name
    assert ss.GRADING_MODES[:2] == ("shared", "patch_transfer") == ss.GRADING_MODES_V3
    assert ss.TRUST_DOMAIN_KINDS == ("direct", "run", "trial")
    assert ss.ISOLATED_BOUNDARY == {
        "member": None,
        "mode": "isolated",
        "slot": None,
        "trust_domain": None,
    }
    assert V4["constants"]["session_keys_v4"] == list(ss.SESSION_KEYS_V4)


def test_shapes_v4_keeps_the_v3_rows_and_adds_the_shared_rows():
    assert {key: row["vcpus"] for key, row in ss.SHAPES_V4.items()} == {
        **ss.SHAPES_V3,
        ("tdx", "c3-standard-8"): 8,
        ("sev-snp", "n2d-standard-32"): 32,
    }
    for key in ss.SHAPES_V3:
        row = ss.SHAPES_V4[key]
        assert row == {
            "class": "isolated",
            "topology": None,
            "vcpus": 4,
            "control_cpus": "0",
            "app_cpus": "1-3",
            "slots_max": 1,
            "classes": (),
            "reserved_memory_bytes": 4 * GIB,
            "image_store_quota_bytes": None,
            "scratch_min_bytes": None,
            "slot_inode_limits": None,
        }
    tdx = ss.SHAPES_V4[("tdx", "c3-standard-8")]
    snp = ss.SHAPES_V4[("sev-snp", "n2d-standard-32")]
    assert (tdx["class"], tdx["topology"], tdx["control_cpus"], tdx["app_cpus"]) == (
        "shared_vm",
        "pd1",
        "0",
        "1-7",
    )
    assert (snp["class"], snp["topology"], snp["control_cpus"], snp["app_cpus"]) == (
        "shared_vm",
        "pd1",
        "0-1",
        "2-31",
    )
    # The spec's figures, byte for byte.
    assert (tdx["slots_max"], tdx["reserved_memory_bytes"]) == (28, 8992587776)
    assert (snp["slots_max"], snp["reserved_memory_bytes"]) == (120, 24427626496)
    assert (tdx["image_store_quota_bytes"], tdx["scratch_min_bytes"]) == (
        34359738368,
        94489280512,
    )
    assert (snp["image_store_quota_bytes"], snp["scratch_min_bytes"]) == (
        68719476736,
        326417514496,
    )
    assert tdx["classes"] == snp["classes"] == ("small", "medium", "large")
    # Each class's inode limit, its quota over 16 KiB per inode
    assert (
        tdx["slot_inode_limits"]
        == snp["slot_inode_limits"]
        == {
            "small": 131072,
            "medium": 524288,
            "large": 1572864,
        }
    )


@pytest.mark.parametrize("key", sorted(ss.SHAPES_V4))
def test_every_shape_row_follows_the_formulas(key):
    """reserved = 4 GiB + slots_max x 160 MiB; slots_max = 4 x app CPUs on a shared shape;
    scratch_min = slots_max x 2 GiB + the image store."""
    row = ss.SHAPES_V4[key]
    app = ss.cpuset_cpus(row["app_cpus"])
    control = ss.cpuset_cpus(row["control_cpus"])
    assert app | control == set(range(row["vcpus"])) and not app & control
    if row["class"] == "isolated":
        assert row["reserved_memory_bytes"] == ss.CONTROL_RESERVE_V3["memory_bytes"]
        assert ss.cpuset_text(app) == ss.APP_CPUSET_V3
    else:
        assert (
            row["reserved_memory_bytes"]
            == 4 * GIB + row["slots_max"] * ss.SLOT_OVERHEAD_BYTES
        )
        assert row["slots_max"] == ss.SMALL_SLOTS_PER_CPU * len(app)
        assert (
            row["scratch_min_bytes"]
            == row["slots_max"] * 2 * GIB + row["image_store_quota_bytes"]
        )
        assert ss.slot_port(row["slots_max"] - 1) <= 8219


def test_the_slot_overhead_is_split_into_control_and_egress():
    assert ss.SLOT_CONTROL_BYTES == 96 * 1024**2
    assert ss.SLOT_EGRESS_BYTES == 64 * 1024**2
    assert ss.SLOT_OVERHEAD_BYTES == 160 * 1024**2 == 167772160


def test_runtime_policy_v3_is_the_specs_three_static_classes():
    assert ss.SLOT_CLASSES == ("small", "medium", "large")
    assert ss.RUNTIME_POLICIES_V3["small"] == {
        "app": {"cpu_millis": 250, "memory_bytes": GIB, "pids_max": 1024},
        "class": "small",
        "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
        "schema": "chutes.sandbox-runtime.v3",
        "storage": {"mode": "scratch", "quota_bytes": 2 * GIB, "tmpfs_bytes": 0},
    }
    table = {
        name: (
            policy["app"]["cpu_millis"],
            policy["app"]["memory_bytes"],
            policy["app"]["pids_max"],
            policy["storage"]["quota_bytes"],
        )
        for name, policy in ss.RUNTIME_POLICIES_V3.items()
    }
    assert table == {
        "small": (250, GIB, 1024, 2 * GIB),
        "medium": (1000, 4 * GIB, 2048, 8 * GIB),
        "large": (3000, 10 * GIB, 4096, 24 * GIB),
    }
    assert ss.SLOT_CLASS_CPUS == {"small": 1, "medium": 1, "large": 3}
    assert ss.SLOT_CLASS_EXCLUSIVE == {"small": False, "medium": True, "large": True}
    assert V4["runtime_policies"] == ss.RUNTIME_POLICIES_V3
    for name, digest in V4["runtime_policy_sha256"].items():
        assert ss.slot_runtime(name) == {
            "runtime_policy_sha256": digest,
            "storage_mode": "scratch",
            "tmpfs_bytes": 0,
        }
    assert (
        ss.RUNTIME_SCHEMA_V3 not in ss.RUNTIME_POLICY_SETS
    )  # never chosen by image size


@pytest.mark.parametrize("index", [0, 1, 27, 119])
def test_a_slots_identifiers_follow_from_its_index(index):
    assert ss.slot_port(index) == 8100 + index
    assert ss.slot_uid_base(index) == 1000000 + 65536 * index
    assert ss.slot_project_quota_id(index) == 1000 + index
    assert ss.slot_id_map(index) == f"0:{1000000 + 65536 * index}:65536"
    assert ss.slot_block(index, "small") == {
        "class": "small",
        "index": index,
        "port": 8100 + index,
        "project_quota_id": 1000 + index,
        "uid_base": 1000000 + 65536 * index,
    }


def test_slot_uid_ranges_never_overlap_the_isolated_maps():
    ranges = [
        (ss.slot_uid_base(index), ss.slot_uid_base(index) + 65536)
        for index in range(120)
    ]
    assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
    assert ranges[0][0] >= 300000 + 65536  # above the sandbox (200000) and runner maps


@pytest.mark.parametrize(
    "text,cpus",
    [
        ("0", {0}),
        ("1-3", {1, 2, 3}),
        ("2,4", {2, 4}),
        ("0-1,4-5,9", {0, 1, 4, 5, 9}),
        ("2-31", set(range(2, 32))),
    ],
)
def test_cpusets_are_read_in_the_kernels_canonical_form(text, cpus):
    assert ss.cpuset_cpus(text) == cpus
    assert ss.cpuset_text(cpus) == text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "1,2",
        "3-1",
        "1-1",
        "01",
        "1,1",
        "2,1",
        "1-3,4",
        " 1",
        "1-",
        "a",
        None,
        1,
        ["1"],
    ],
)
def test_a_cpuset_not_in_canonical_form_is_refused(text):
    with pytest.raises(ss.SessionError):
        ss.cpuset_cpus(text)


@pytest.mark.parametrize("tee", ss.TEE_TYPES_V3)
def test_slot_resources_are_the_vectors_and_refuse_a_foreign_group(tee):
    machine = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}[tee]
    for name, expected in V4["slot_resources"][tee].items():
        resources = ss.slot_resources(
            tee,
            machine,
            name,
            cpuset=expected["cpu"]["cpuset"],
            scratch_total_bytes=expected["storage"]["scratch_total_bytes"],
        )
        assert resources == expected
        assert resources["control_reserve"] == {
            "cpus": ss.SHAPES_V4[(tee, machine)]["control_cpus"],
            "memory_bytes": ss.SHAPES_V4[(tee, machine)]["reserved_memory_bytes"],
        }
    for cpuset in ("0", "1-2", "40"):
        with pytest.raises(ss.SessionError):
            ss.slot_resources(
                tee, machine, "medium", cpuset=cpuset, scratch_total_bytes=1
            )
    with pytest.raises(ss.SessionError):
        ss.slot_resources(
            tee, "c3-standard-4", "small", cpuset="1", scratch_total_bytes=1
        )


# --- trust domain ids --------------------------------------------------------------------------------


def test_trust_domain_ids_are_the_tagged_sha256_of_kind_and_parts():
    import hashlib

    uuid = "2db10165-9481-4ced-bddd-e3b3475c764c"
    assert (
        ss.trust_domain_id("direct", uuid)
        == hashlib.sha256(
            b"chutes-sandbox-trust-domain-v1\0direct\0" + uuid.encode()
        ).hexdigest()
    )
    assert (
        ss.trust_domain_id("run", "run-1")
        == hashlib.sha256(b"chutes-sandbox-trust-domain-v1\0run\0run-1").hexdigest()
    )
    assert (
        ss.trust_domain_id("trial", "run-1", "t-1")
        == hashlib.sha256(
            b"chutes-sandbox-trust-domain-v1\0trial\0run-1\0t-1"
        ).hexdigest()
    )
    # A trial of a run and a run named like a trial never collide.
    assert ss.trust_domain_id("run", "run-1") != ss.trust_domain_id(
        "trial", "run-1", "t-1"
    )


# --- the vectors ---------------------------------------------------------------------------------------


def test_every_role_class_and_tee_has_a_signed_vector():
    isolated = {
        f"isolated_{role}_{tee}" for role in ss.ROLES_V3 for tee in ss.TEE_TYPES_V3
    }
    shared = {
        f"shared_{role}_{name}_{tee}"
        for role in ss.ROLES
        for name in ss.SLOT_CLASSES
        for tee in ss.TEE_TYPES_V3
    }
    assert set(SESSIONS) == isolated | shared


@pytest.mark.parametrize("name", sorted(SESSIONS))
def test_a_v4_vector_validates_and_its_signature_verifies(name):
    vector = SESSIONS[name]
    value = vector["session"]
    assert ss.validate_session_v4(value) is value
    assert ss.validate_any_session(value) is value
    assert ss.session_version(value) == 4
    assert ss.boundary_mode(value) == vector["mode"]
    assert ss.runner_session(value) is (value["role"] == ss.RUNNER_ROLE)
    assert ss.verify_session_signature(
        value, vector["signature"], value["keys"]["issuer_cert_pem"]
    )
    assert ss.session_sha256(value) == vector["session_sha256"]
    assert value["start_request_sha256"] == ss.canonical_sha256(vector["start_payload"])
    assert vector["start_payload"]["boundary"]["mode"] == vector["mode"]
    machine = value["platform"]["machine_type"]
    row = ss.SHAPES_V4[(value["tee_type"], machine)]
    assert value["boundary"]["mode"] == row["class"]
    assert len(ss.canonical(value)) <= ss.MAX_SESSION_BYTES_V3
    if vector["serving_cert_pem"] is not None:
        ss.verify_serving_leaf(
            vector["serving_cert_pem"],
            value["keys"]["issuer_cert_pem"],
            sandbox_id=value["sandbox_id"],
            start_request_sha256=value["start_request_sha256"],
            now=NOW,
        )


@pytest.mark.parametrize(
    "name", sorted(name for name in SESSIONS if name.startswith("shared_"))
)
def test_a_shared_vector_is_bound_to_its_slot(name):
    vector = SESSIONS[name]
    value = vector["session"]
    boundary = value["boundary"]
    slot = boundary["slot"]
    assert vector["slot_class"] == slot["class"]
    assert slot == ss.slot_block(slot["index"], slot["class"])
    assert (
        value["posture"]["uid_map"]
        == value["posture"]["gid_map"]
        == ss.slot_id_map(slot["index"])
    )
    assert value["runtime"] == ss.slot_runtime(slot["class"])
    assert value["resources"]["storage"]["quota_bytes"] == (
        ss.RUNTIME_POLICIES_V3[slot["class"]]["storage"]["quota_bytes"]
    )
    kind = {"console": "direct", "agent": "trial", "grader": "run"}[value["role"]]
    assert boundary["trust_domain"]["kind"] == kind
    if kind != "direct":
        parts = (
            (value["run_id"],)
            if kind == "run"
            else (value["run_id"], value["trial_id"])
        )
        assert boundary["trust_domain"]["id"] == ss.trust_domain_id(kind, *parts)
    # The open record names the slot_open after the session's head at start.
    assert vector["ledger_open"]["seq"] == (
        boundary["member"]["ledger_head_at_start"]["seq"] + 1
    )
    payload = vector["start_payload"]["boundary"]
    assert payload == {
        "member_id": boundary["member"]["member_id"],
        "mode": "shared_vm",
        "slot": {"class": slot["class"], "index": slot["index"]},
        "trust_domain": boundary["trust_domain"],
    }
    assert vector["start_payload"]["runtime"] == ss.RUNTIME_POLICIES_V3[slot["class"]]


@pytest.mark.parametrize(
    "name", sorted(name for name in SESSIONS if name.startswith("isolated_"))
)
def test_an_isolated_vector_keeps_v3s_runtime_and_resources(name):
    value = SESSIONS[name]["session"]
    assert value["boundary"] == ss.ISOLATED_BOUNDARY
    assert value["resources"]["storage"]["quota_bytes"] is None
    resources = copy.deepcopy(value["resources"])
    del resources["storage"]["quota_bytes"]
    mode = value["runtime"]["storage_mode"]
    assert resources == ss.resources_from_policy(
        ss.RUNTIME_POLICIES_V2[mode],
        scratch_total_bytes=resources["storage"]["scratch_total_bytes"],
    )


def test_every_invalid_session_names_its_rule_and_its_signature_verifies():
    assert len(INVALID) >= 40
    for name, vector in INVALID.items():
        base = SESSIONS[vector["base"]]["session"]
        assert refused(vector["session"]), name
        assert vector["session"] != base, name
        assert ss.verify_session_signature(
            vector["session"], vector["signature"], base["keys"]["issuer_cert_pem"]
        ), name


# The session mutations, each refused by its own rule.
@pytest.mark.parametrize(
    "name,message",
    [
        ("isolated_on_a_shared_shape", "class of the session's shape"),
        ("isolated_on_the_snp_shared_shape", "class of the session's shape"),
        ("shared_on_an_isolated_shape", "class of the session's shape"),
        ("runner_in_shared_vm", "isolated for the runner"),
        ("slot_port_not_the_indexs", "follow from its index"),
        ("slot_uid_base_not_the_indexs", "follow from its index"),
        ("slot_project_quota_id_not_the_indexs", "follow from its index"),
        ("slot_index_at_slots_max", "below the shape's slots_max"),
        ("slot_index_at_slots_max_snp", "below the shape's slots_max"),
        ("cpuset_on_the_control_cpu", "inside the shape's app CPUs"),
        ("cpuset_on_an_snp_control_cpu", "inside the shape's app CPUs"),
        ("cpuset_past_the_vcpus", "inside the shape's app CPUs"),
        ("agent_trust_domain_of_another_trial", "over the session's own run"),
        ("agent_of_another_trial_in_the_domain", "over the session's own run"),
        ("grader_trust_domain_of_another_run", "over the session's own run"),
        ("agent_with_a_direct_domain", "its run or its trial"),
        ("console_with_a_trial_domain", "a console's trust domain is direct"),
        ("resources_memory_not_the_classs", "equal the slot class's"),
        ("resources_cpu_quota_not_the_classs", "equal the slot class's"),
        ("resources_quota_not_the_classs", "equal the slot class's"),
        ("resources_control_reserve_of_an_isolated_shape", "equal the slot class's"),
        ("runtime_of_another_class", "runtime policy v3"),
        ("posture_uid_map_not_the_slots", "uid_map and gid_map are the slot's"),
        ("mem_total_below_reserved_and_class", "reserved memory and the slot class"),
        ("isolated_boundary_names_a_domain", "names no member, slot or trust domain"),
        ("boundary_mode_shared", "isolated or shared_vm"),
    ],
)
def test_each_rule_refuses_its_mutation(name, message):
    with pytest.raises(ss.SessionError, match=message):
        ss.validate_session_v4(INVALID[name]["session"])


def test_a_runner_is_never_shared_whatever_else_it_names():
    value = session("isolated_runner_tdx")
    value["platform"].update(
        SESSIONS["shared_console_small_tdx"]["session"]["platform"]
    )
    value["boundary"] = copy.deepcopy(
        SESSIONS["shared_console_small_tdx"]["session"]["boundary"]
    )
    with pytest.raises(ss.SessionError, match="isolated for the runner"):
        ss.validate_session_v4(resign_policy(value))


def test_mutating_a_valid_vector_back_validates():
    """The mutations are not vacuous: undoing one restores a valid session."""
    value = session("shared_agent_medium_tdx")
    value["boundary"]["slot"]["port"] += 1
    assert refused(value)
    value["boundary"]["slot"]["port"] -= 1
    assert not refused(value)


@pytest.mark.parametrize(
    "path",
    [
        ("boundary",),
        ("boundary", "slot"),
        ("boundary", "member"),
        ("boundary", "member", "ledger_head_at_start"),
        ("boundary", "trust_domain"),
        ("resources", "storage"),
    ],
)
def test_the_v4_blocks_are_closed(path):
    value = session("shared_console_small_tdx")
    target = value
    for name in path:
        target = target[name]
    target["extra"] = None
    assert refused(value)


@pytest.mark.parametrize(
    "value",
    [None, [], "x", 1, {"schema": ss.SESSION_SCHEMA_V4}, {"boundary": []}],
)
def test_a_malformed_v4_document_is_a_session_error(value):
    assert refused(value)


def test_wrong_json_types_anywhere_are_session_errors():
    base = SESSIONS["shared_grader_large_sev-snp"]["session"]

    def paths(value, prefix=()):
        if isinstance(value, dict):
            for key, item in value.items():
                yield prefix + (key,)
                yield from paths(item, prefix + (key,))

    checked = 0
    for path in paths(base):
        for item in ([], {}, 1.5, True, None, "x", -1):
            value = copy.deepcopy(base)
            target = value
            for name in path[:-1]:
                target = target[name]
            target[path[-1]] = item
            try:
                ss.validate_session_v4(value)
            except ss.SessionError:
                pass
            checked += 1
    assert checked > 7 * 100


# --- version dispatch and v1-v3 unchanged ------------------------------------------------------------


def test_v4_dispatch_and_the_earlier_validators_refuse_a_v4_session():
    value = SESSIONS["shared_console_small_tdx"]["session"]
    for validate in (
        ss.validate_session,
        ss.validate_session_v2,
        ss.validate_session_v3,
    ):
        with pytest.raises(ss.SessionError):
            validate(value)
    assert ss.session_version(value) == 4
    assert ss.boundary_mode(value) == "shared_vm"
    with pytest.raises(ss.SessionError, match="not v1, v2, v3 or v4"):
        ss.validate_any_session({"schema": "chutes.sandbox-session.v6"})
    with pytest.raises(ss.SessionError):
        ss.boundary_mode({"schema": "chutes.sandbox-session.v6"})
    with pytest.raises(ss.SessionError):
        ss.boundary_mode({"schema": ss.SESSION_SCHEMA_V4, "boundary": {"mode": "x"}})


@pytest.mark.parametrize(
    "vectors,version", [(V1["sessions"], 1), (V2["sessions"], 2), (V3["sessions"], 3)]
)
def test_v1_v2_and_v3_vectors_still_verify_and_read_isolated(vectors, version):
    for vector in vectors:
        value = vector["session"]
        assert ss.validate_any_session(value) is value
        assert ss.session_version(value) == version
        assert ss.boundary_mode(value) == "isolated"
        assert ss.verify_session_signature(
            value, vector["signature"], value["keys"]["issuer_cert_pem"]
        )
        with pytest.raises(ss.SessionError):
            ss.validate_session_v4(value)


def test_v3_transcripts_keep_their_verdicts():
    sessions = {item["name"]: item for item in V3["sessions"]}
    for item in V3["transcripts"]:
        vector = sessions[item["session"]]
        result = ss.check_any_bundle(
            vector["session"], vector["signature"], item["records"]
        )
        for key, value in item["expected"].items():
            assert result[key] == value, (item["name"], key)
        assert "boundary" not in result


def test_a_v4_runner_session_seals_and_opens_a_key_release():
    import sandbox_v4_vectors as v4

    built = v4.runner_session_v4("sev-snp")
    value = built["session"]
    assert value == SESSIONS["isolated_runner_sev-snp"]["session"]
    release = ss.seal_release(
        value,
        credential="cpk_fixture",
        provider="chutes",
        provider_key="sk-fixture",
        key_generation=1,
    )
    plaintext = ss.open_release(release, session=value, recipient=built["release_key"])
    assert plaintext["credential"] == "cpk_fixture"


# --- SL-02 -----------------------------------------------------------------------------------------


def test_sl02_codes_hold_the_six_boundary_and_trust_domain_codes():
    assert {
        code: ss.SL02_CODES[code]
        for code in (
            "boundary_not_offered",
            "boundary_refused",
            "trust_domain_not_found",
            "trust_domain_closed",
            "trust_domain_exists",
            "trust_domain_full",
        )
    } == {
        "boundary_not_offered": 400,
        "boundary_refused": 400,
        "trust_domain_not_found": 404,
        "trust_domain_closed": 409,
        "trust_domain_exists": 409,
        "trust_domain_full": 429,
    }
    # Client-side faults never become SL-02 codes.
    for code in ("boundary_mismatch", "miner_scope_required", "share_job_needs_oracle"):
        assert code not in ss.SL02_CODES


@pytest.mark.parametrize(
    "code,status,expected",
    [
        ("trust_domain_full", 429, "refused"),
        ("boundary_refused", 400, "refused"),
        ("trust_domain_not_found", 404, "refused"),
        ("trust_domain_full", 503, "outcome_unknown"),
    ],
)
def test_classify_answer_knows_the_boundary_codes(code, status, expected):
    body = json.dumps(
        {"error_code": code, "message": code, "retryable": True, "request_id": "r-1"}
    ).encode()
    answer = ss.classify_answer("create", status, body)
    assert answer["status"] == expected

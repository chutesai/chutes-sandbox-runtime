"""The gVisor runtime's shared items and
OpenShell's in one version step.

The vectors: the measured runtime file and the provenance block; a gVisor sandbox's session v5 on
both TEEs and every class, with one tamper negative per rule (each re-signed, so the rule is the
only defect); its record v5 chain with the begin probe; a gVisor member's session v2 and record
v2 ledger, its co-tenants and their runtimes, with tamper negatives; OpenShell's ``gateway_lost``
close, the gap rules and the record caps; the relay handover's leaf; and the re-check that every
v1-v4 document and every member v1 ledger of the published fixtures verifies as before.
Function-based tests only.
"""

from __future__ import annotations

import copy
import json
import sys
from datetime import timedelta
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
import sandbox_v4_vectors as v4  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import openshell_policy as op  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures"
TEES = ss.TEE_TYPES_V3


@pytest.fixture(autouse=True)
def nv_attest():
    yield


# --- the runtime file, the provenance block, pins and the claim -------------------------------


def test_the_runtime_file_is_checked_and_canonical():
    document = ss.check_oci_runtime_file(w3.RUNTIME_FILE)
    assert document == w3.RUNTIME_DOCUMENT
    assert ss.validate_oci_runtime_file(w3.RUNTIME_DOCUMENT) is w3.RUNTIME_DOCUMENT
    pretty = json.dumps(w3.RUNTIME_DOCUMENT, indent=1).encode()
    with pytest.raises(ss.SessionError, match="canonical JSON"):
        ss.check_oci_runtime_file(pretty)
    duplicated = w3.RUNTIME_FILE.replace(b'{"binaries"', b'{"masks":"x","binaries"', 1)
    with pytest.raises(ss.SessionError, match="not JSON"):
        ss.check_oci_runtime_file(duplicated)
    with pytest.raises(ss.SessionError, match="at most"):
        ss.check_oci_runtime_file(b" " * (ss.MAX_OCI_RUNTIME_FILE_BYTES + 1))


def _binaries(**changes):
    out = dict(w3.RUNTIME_DOCUMENT["binaries"])
    for name, value in changes.items():
        name = name.replace("__", "/")
        if value is None:
            out.pop(name)
        else:
            out[name] = value
    return out


RUNTIME_FILE_REFUSALS = [
    ("schema", {"schema": "chutes.sandbox-oci-runtime.v2"}, "schema"),
    ("name", {"name": "runc"}, "name is gvisor"),
    ("release", {"release": "20261116"}, "release tag"),
    ("runtime_path", {"runtime_path": "/usr/bin/runsc"}, "runtime_path"),
    ("flags order", {"flags": list(reversed(ss.GVISOR_FLAGS))}, "flags"),
    (
        "flags without oci-seccomp",
        {"flags": [f for f in ss.GVISOR_FLAGS if f != "--oci-seccomp"]},
        "flags",
    ),
    (
        "netstack",
        {"flags": ["--platform=systrap", "--oci-seccomp", "--overlay2=none"]},
        "flags",
    ),
    ("host_pids", {"host_pids": {"base": 64, "per_process": 2}}, "host_pids"),
    ("masks", {"masks": "mask-v1"}, "masks"),
    (
        "fd-parking installed",
        {"binaries": _binaries(**{"gvisor-bin__runsc-fd-parking": "0" * 64})},
        "never installed",
    ),
    (
        "no sentry",
        {"binaries": _binaries(**{"gvisor-bin__gvisor_sentry": None})},
        "gvisor_sentry",
    ),
    (
        "a binary elsewhere",
        {"binaries": _binaries(**{"bin__runsc": "0" * 64})},
        "sidecar",
    ),
    (
        "seccomp profile path",
        {
            "seccomp_profile": {
                "path": "/etc/chutes-agent/workload-seccomp.json",
                "sha256": w3.PROFILE_SHA256,
            }
        },
        "seccomp_profile.path",
    ),
    (
        "files helper path",
        {"files_helper": {"path": "/usr/bin/busybox", "sha256": "0" * 64}},
        "files_helper.path",
    ),
    (
        "wrapper outside /usr/local",
        {"exec_wrapper": {"path": "/tmp/runsc-exec", "sha256": "0" * 64}},
        "exec_wrapper.path",
    ),
    (
        "wrapper is runsc",
        {"exec_wrapper": {"path": ss.GVISOR_RUNSC_PATH, "sha256": "0" * 64}},
        "exec_wrapper.path",
    ),
    (
        "wrapper not normalized",
        {"exec_wrapper": {"path": "/usr/local/../tmp/x", "sha256": "0" * 64}},
        "exec_wrapper.path",
    ),
    (
        "wrapper beside the pinned path",
        {
            "exec_wrapper": {
                "path": "/usr/local/libexec/chutes-sandbox/runsc-exec2",
                "sha256": "0" * 64,
            }
        },
        "exec_wrapper.path",
    ),
    (
        "wrapper sha256",
        {"exec_wrapper": {"path": ss.GVISOR_EXEC_WRAPPER_PATH, "sha256": "x"}},
        "exec_wrapper.sha256",
    ),
    ("tarball sha512", {"tarball": {"sha256": "0" * 64, "sha512": "0" * 64}}, "sha512"),
    ("extra key", {"debug": True}, "keys"),
]


@pytest.mark.parametrize(
    "changes,match",
    [(changes, match) for _, changes, match in RUNTIME_FILE_REFUSALS],
    ids=[name for name, _, _ in RUNTIME_FILE_REFUSALS],
)
def test_every_runtime_file_rule_refuses_its_change(changes, match):
    with pytest.raises(ss.SessionError, match=match):
        ss.check_oci_runtime_file(w3.runtime_file(**changes))


def test_the_host_pids_limit_is_p0s_constants():
    assert (ss.GVISOR_HOST_PIDS_BASE, ss.GVISOR_HOST_PIDS_PER_PROCESS) == (64, 3)
    limits = {
        name: ss.gvisor_host_pids(policy["app"]["pids_max"])
        for name, policy in ss.RUNTIME_POLICIES_V3.items()
    }
    assert limits == {"small": 3136, "medium": 6208, "large": 12352}
    # 33-39 idle host tasks and about 2.0 per workload task fit under the limit.
    for policy in ss.RUNTIME_POLICIES_V3.values():
        assert 39 + 2 * policy["app"]["pids_max"] < ss.gvisor_host_pids(
            policy["app"]["pids_max"]
        )
    with pytest.raises(ss.SessionError):
        ss.gvisor_host_pids(0)


def test_the_masks_digest_is_sorted_and_sysfs_only():
    expected = ss.canonical_sha256(sorted(w3.MASKS))
    assert ss.gvisor_masks_sha256(reversed(w3.MASKS)) == expected
    assert ss.gvisor_masks_sha256(list(w3.MASKS) + [w3.MASKS[0]]) == expected
    for bad in ([], ["/proc/bus/pci"], ["/sys/../etc"], ["sys/block"]):
        with pytest.raises(ss.SessionError):
            ss.gvisor_masks_sha256(bad)


def test_the_provenance_block_is_the_runtime_files():
    entry = ss.gvisor_provenance_entry(w3.RUNTIME_FILE)
    assert entry["config_sha256"] == ss.sha256_hex(w3.RUNTIME_FILE)
    assert entry["exec_wrapper_sha256"] == w3.RUNTIME_DOCUMENT["exec_wrapper"]["sha256"]
    block = {"gvisor": entry}
    assert ss.check_sandbox_oci_runtimes(block) == block
    assert (
        ss.check_sandbox_oci_runtimes(block, runtime_files={"gvisor": w3.RUNTIME_FILE})
        == block
    )
    assert ss.check_sandbox_oci_runtimes(None) == {}
    assert ss.oci_runtimes_offered(block) == ["gvisor", "runc"]
    assert ss.oci_runtimes_offered(None) == ["runc"]
    other = w3.runtime_file(release="release-20261123.0")
    with pytest.raises(ss.SessionError, match="not the image's runtime file"):
        ss.check_sandbox_oci_runtimes(block, runtime_files={"gvisor": other})
    with pytest.raises(ss.SessionError, match="exactly the image's runtime files"):
        ss.check_sandbox_oci_runtimes(block, runtime_files={})
    with pytest.raises(ss.SessionError, match="gvisor only"):
        ss.check_sandbox_oci_runtimes({"gvisor": entry, "runc": entry})
    bad = {
        **entry,
        "binaries": {**entry["binaries"], "gvisor-bin/runsc-fd-parking": "0" * 64},
    }
    with pytest.raises(ss.SessionError, match="never installed"):
        ss.check_sandbox_oci_runtimes({"gvisor": bad})
    with pytest.raises(ss.SessionError, match="keys"):
        ss.check_sandbox_oci_runtimes({"gvisor": {**entry, "extra": 1}})


def test_a_pin_names_gvisor_only_with_the_signed_block():
    block = {"gvisor": ss.gvisor_provenance_entry(w3.RUNTIME_FILE)}
    assert ss.check_pin_oci_runtimes(["gvisor", "runc"], block, shared=True) == [
        "gvisor",
        "runc",
    ]
    assert ss.check_pin_oci_runtimes(["runc"], block, shared=True) == ["runc"]
    assert ss.check_pin_oci_runtimes(None, block, shared=True) == ["runc"]
    assert ss.check_pin_oci_runtimes(None, None, shared=False) == ["runc"]
    with pytest.raises(ss.SessionError, match="does not carry"):
        ss.check_pin_oci_runtimes(["gvisor", "runc"], None, shared=True)
    with pytest.raises(ss.SessionError, match="isolated pin"):
        ss.check_pin_oci_runtimes(["runc"], block, shared=False)
    for bad in (
        ["runc", "gvisor"],
        ["gvisor"],
        ["crun", "runc"],
        "runc",
        ["runc", "runc"],
    ):
        with pytest.raises(ss.SessionError):
            ss.check_pin_oci_runtimes(bad, block, shared=True)


def test_the_claims_runtime_is_optional_and_canonical():
    claim = {"member_id": "x"}
    assert ss.claim_oci_runtime(claim) == "runc"
    assert ss.claim_oci_runtime({**claim, "oci_runtime": "gvisor"}) == "gvisor"
    for bad in ("runc", "crun", None, ["gvisor"]):
        with pytest.raises(ss.SessionError):
            ss.claim_oci_runtime({**claim, "oci_runtime": bad})


def test_the_codes():
    assert ss.SL02_CODES["runtime_not_offered"] == 400
    assert ss.SL07_FAILURE_CODES[-1] == ss.RUNTIME_REFUSED == "runtime_refused"
    start_v4 = json.loads((FIXTURES / "sandbox_start_v4.json").read_text("ascii"))
    assert list(ss.SL07_FAILURE_CODES[:-1]) == start_v4["failure_codes"]
    assert ss.OCI_RUNTIMES == ("gvisor", "runc")
    assert ss.GVISOR_FLAGS == (
        "--platform=systrap",
        "--network=host",
        "--oci-seccomp",
        "--overlay2=none",
    )


# --- session v5 of a gVisor sandbox ---------------------------------------------------------


def _member_session(tee="tdx", label="w3/sessions"):
    m = w3.MemberV2(f"{label}/{tee}", tee)
    built = w3.gvisor_session(m, 0, "small", label=f"{label}/{tee}/s0")
    return m, built


@pytest.mark.parametrize("tee", TEES)
@pytest.mark.parametrize("slot_class", ss.SLOT_CLASSES)
def test_a_gvisor_session_is_valid_on_both_tees_and_every_class(tee, slot_class):
    m = w3.MemberV2(f"w3/valid/{tee}/{slot_class}", tee)
    built = w3.gvisor_session(m, 0, slot_class, label=f"w3/valid/{tee}/{slot_class}/s")
    session = built["session"]
    assert ss.validate_session_v5(session) is session
    assert ss.validate_any_session(session) is session
    assert ss.session_version(session) == 5
    assert ss.boundary_mode(session) == "shared_vm"
    assert ss.is_gvisor_session(session) is True
    assert ss.is_openshell_session(session) is False
    assert ss.runner_session(session) is False
    assert ss.shared_member_id(session) == m.member_id
    assert ss.sandbox_walk_type(session) is ss._WalkV5Gvisor
    assert session["oci_runtime"]["host_pids_max"] == ss.gvisor_host_pids(
        ss.RUNTIME_POLICIES_V3[slot_class]["app"]["pids_max"]
    )
    with pytest.raises(ss.SessionError):
        ss.validate_session_v4(session)


def _tamper(session, path, value):
    out = copy.deepcopy(session)
    target = out
    for name in path[:-1]:
        target = target[name]
    if value is _DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return out


_DELETE = object()
SESSION_REFUSALS = [
    ("openshell not null", ("openshell",), {}, "openshell is null"),
    ("agent", ("role",), "agent", "role console"),
    (
        "runc posture version",
        ("posture", "version"),
        ss.POSTURE_VERSION,
        "posture.version",
    ),
    (
        "variant posture version",
        ("posture", "version"),
        ss.OPENSHELL_POSTURE_VERSION,
        "posture.version",
    ),
    (
        "seccomp profile",
        ("posture", "seccomp_sha256"),
        v1.SECCOMP_SHA256,
        "gVisor profile",
    ),
    ("host pids", ("oci_runtime", "host_pids_max"), 1024, "host_pids_max"),
    ("name", ("oci_runtime", "name"), "runc", "name is gvisor"),
    ("platform", ("oci_runtime", "platform"), "ptrace", "platform"),
    ("netstack", ("oci_runtime", "network"), "sandbox", "network"),
    ("overlay", ("oci_runtime", "overlay"), "root:self", "overlay"),
    ("no oci seccomp", ("oci_runtime", "oci_seccomp"), False, "oci_seccomp"),
    ("masks", ("oci_runtime", "masks"), "mask-v1", "masks"),
    ("files", ("oci_runtime", "files"), "podman-cp", "files"),
    ("release", ("oci_runtime", "release"), "latest", "release"),
    ("config digest", ("oci_runtime", "config_sha256"), "x", "config_sha256"),
    ("extra runtime key", ("oci_runtime", "debug"), True, "keys"),
    ("missing runtime key", ("oci_runtime", "files"), _DELETE, "keys"),
    ("no runtime", ("oci_runtime",), None, "oci_runtime"),
    (
        "key release key",
        ("keys", "key_release_x25519"),
        "ab" * 32,
        "key_release_x25519",
    ),
    ("pids", ("resources", "pids_max"), 999, "resources"),
    ("missing variant", ("sandbox_variant",), _DELETE, "keys"),
    ("other variant", ("sandbox_variant",), "gvisor", "sandbox_variant"),
]


@pytest.mark.parametrize(
    "path,value,match",
    [(path, value, match) for _, path, value, match in SESSION_REFUSALS],
    ids=[name for name, *_ in SESSION_REFUSALS],
)
def test_every_gvisor_session_rule_refuses_its_tamper(path, value, match):
    _, built = _member_session()
    session = _tamper(built["session"], path, value)
    with pytest.raises(ss.SessionError, match=match):
        ss.validate_session_v5(session)
    tampered = w3.resigned(built, session)
    assert w3.check(tampered, [])["failure"] == "schema"


def test_an_isolated_gvisor_session_is_refused():
    built = v4.td_session("console", "tdx", label="w3/isolated")
    session = copy.deepcopy(built["session"])
    session.update(
        schema=ss.SESSION_SCHEMA_V5,
        sandbox_variant=ss.STANDARD_VARIANT,
        openshell=None,
        oci_runtime=ss.gvisor_session_block(
            w3.RUNTIME_FILE, pids_max=1024, masks=w3.MASKS
        ),
    )
    session["posture"].update(
        version=ss.GVISOR_POSTURE_VERSION, seccomp_sha256=w3.PROFILE_SHA256
    )
    with pytest.raises(ss.SessionError, match="shared_vm"):
        ss.validate_session_v5(session)


def test_the_variant_and_its_runner_name_no_runtime():
    direct = v5.variant_session("console")
    session = copy.deepcopy(direct["session"])
    assert ss.validate_session_v5(session) is not None
    session["oci_runtime"] = copy.deepcopy(
        _member_session()[1]["session"]["oci_runtime"]
    )
    with pytest.raises(ss.SessionError, match="null for the OpenShell variant"):
        ss.validate_session_v5(session)
    runner = w3.variant_runner(label="w3/runner")["session"]
    assert ss.validate_session_v5(runner) is runner
    with pytest.raises(ss.SessionError, match="oci_runtime is null"):
        ss.validate_session_v5({**runner, "oci_runtime": {"name": "gvisor"}})
    without = {k: v for k, v in runner.items() if k != "oci_runtime"}
    with pytest.raises(ss.SessionError, match="keys"):
        ss.validate_session_v5(without)


# --- record v5 of a gVisor chain ------------------------------------------------------------


def _running_chain(label="w3/chain", **begin):
    m = w3.MemberV2(label, "tdx")
    built = w3.gvisor_session(m, 0, "small", label=f"{label}/s")
    t = w3.chain(built, m.open_slot(built))
    return m, built, t


def test_a_gvisor_chain_is_complete_with_its_probe_and_cotenancy():
    m, built, t = _running_chain()
    v4.run_and_close(t, m.head())
    result = w3.check(built, w3.entries(t))
    assert result["state"] == "complete", result
    assert result["close_reason"] == "deleted"
    assert result["openshell"] is None
    assert result["oci_runtime"] == {
        "name": "gvisor",
        "release": w3.RELEASE,
        "config_sha256": ss.sha256_hex(w3.RUNTIME_FILE),
        "runtime_probe": w3.PASSING_PROBE,
    }
    assert result["boundary"]["mode"] == "shared_vm"
    assert result["boundary"]["cotenancy"]["ledger_head"] == m.head()
    assert (
        ss.check_any_bundle(built["session"], built["signature"], t.entries) == result
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"sentry__seccomp": 0},
        {"sentry__no_new_privs": 0},
        {"sentry__uid": "other"},
        {"sentry__cgroup": "outside"},
        {"sentry__netns": "other"},
        {"inside__seccomp": 1},
        {"inside__unshare": "allowed"},
        {"inside__unshare": "error"},
        {"inside__masks_empty": False},
        {"inside__proc_masks_absent": False},
    ],
    ids=lambda changes: next(iter(changes)),
)
def test_a_completed_begin_with_a_failing_probe_is_refused(changes):
    m, built, t = _running_chain(f"w3/probe/{next(iter(changes))}")
    t.open()
    t.health()
    t.begin(runtime_probe=w3.probe(**changes))
    result = w3.check(built, w3.entries(t))
    assert result["failure"] == "schema", result
    assert "runtime probe does not pass" in result["detail"]


@pytest.mark.parametrize(
    "changes",
    [
        {"sentry__seccomp": "2"},
        {"sentry__no_new_privs": True},
        {"inside__masks_empty": 1},
        {"inside__unshare": "EPERM"},
    ],
    ids=lambda changes: f"{next(iter(changes))}={next(iter(changes.values()))!r}",
)
def test_a_probe_value_outside_its_closed_set_is_a_schema_failure(changes):
    m, built, t = _running_chain("w3/probe-type")
    t.open()
    t.health()
    t.begin(status="failed", runtime_probe=w3.probe(**changes))
    result = w3.check(built, w3.entries(t))
    assert result["failure"] == "schema", result
    assert "runtime_probe" in result["detail"]


def test_the_begin_probe_is_required_and_closed():
    m, built, t = _running_chain("w3/probe-missing")
    t.open()
    t.health()
    t.begin(with_probe=False)
    result = w3.check(built, w3.entries(t))
    assert (result["failure"], result["seq"]) == ("schema", 3)
    m, built, t = _running_chain("w3/probe-extra")
    t.open()
    t.health()
    t.begin(runtime_probe={**w3.PASSING_PROBE, "extra": {}})
    assert w3.check(built, w3.entries(t))["failure"] == "schema"
    m, built, t = _running_chain("w3/probe-null")
    t.open()
    t.health()
    t.begin(runtime_probe=None)
    assert w3.check(built, w3.entries(t))["failure"] == "schema"


def test_a_failed_begin_may_carry_a_null_or_failing_probe_and_closes_start_failed():
    for label, value in (
        ("null", None),
        ("failing", w3.probe(inside__unshare="allowed")),
    ):
        m, built, t = _running_chain(f"w3/failed-begin/{label}")
        t.open()
        t.health()
        t.begin(status="failed", runtime_probe=value)
        _, rid, caller = t.close_accept(reason="start_failed", self_close=True)
        t.summary("bootstrap")
        t.health()
        t.cotenancy(m.head())
        t.close_outcome(rid, caller, "start_failed")
        result = w3.check(built, w3.entries(t))
        assert result["state"] == "complete", (label, result)
        assert result["oci_runtime"]["runtime_probe"] == value


def test_a_gvisor_chain_has_no_variant_kind_and_no_record_v4():
    m, built, t = _running_chain("w3/no-variant")
    t.open()
    t.health()
    t.begin()
    t.add(
        "openshell_log_gap",
        "outcome",
        {"count": 1, "detail": None, "kind": "restarted", "source": "supervisor"},
    )
    result = w3.check(built, w3.entries(t))
    assert result["failure"] == "schema" and "gVisor record v5 kind" in result["detail"]
    m, built, t = _running_chain("w3/record-v4")
    t.add(
        "open",
        "outcome",
        {
            **v1.open_data_v3("tdx"),
            "boundary": {"ledger_head": t.ledger_open, "mode": "shared_vm"},
        },
        schema=ss.RECORD_SCHEMA_V4,
    )
    assert w3.check(built, w3.entries(t))["failure"] == "schema"


def test_a_gvisor_chain_closes_with_its_cotenancy():
    m, built, t = _running_chain("w3/no-cotenancy")
    t.open()
    t.health()
    t.begin()
    _, rid, caller = t.close_accept(caller="password")
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    result = w3.check(built, w3.entries(t))
    assert result["failure"] == "schema" and "cotenancy" in result["detail"]


def test_a_tampered_gvisor_record_breaks_the_signature():
    m, built, t = _running_chain("w3/tamper-record")
    v4.run_and_close(t, m.head())
    records = w3.entries(t)
    records[3]["record"]["data"]["runtime_probe"]["inside"]["unshare"] = "allowed"
    assert w3.check(built, records)["failure"] == "signature"


# --- member session v2 and member record v2 -------------------------------------------------


def _ledger(m):
    return ss.check_member_ledger(m.session, m.signature, m.entries)


@pytest.mark.parametrize("tee", TEES)
def test_a_gvisor_member_ledger_is_sealed_with_its_runtime(tee):
    m, k, t, others = w3.gvisor_member_with_sandboxes(tee, label=f"w3/ledger/{tee}")
    assert ss.validate_member_session_v2(m.session) is m.session
    assert ss.validate_any_member_session(m.session) is m.session
    ledger = _ledger(m)
    assert ledger["state"] == "sealed", ledger
    assert ledger["oci_runtime"] == {
        "config_sha256": ss.sha256_hex(w3.RUNTIME_FILE),
        "name": "gvisor",
        "release": w3.RELEASE,
    }
    assert [slot["oci_runtime"] for slot in ledger["slots"]] == ["gvisor"] * 4
    assert [entry["oci_runtime"] for entry in ledger["prepared"]] == ["gvisor"]
    assert ledger["prepared"][0]["state"] == "taken"
    result = w3.check(k, w3.entries(t))
    assert result["state"] == "complete", result


def test_cotenants_of_names_each_cotenants_runtime_from_its_slot_open():
    m, k, t, others = w3.gvisor_member_with_sandboxes(label="w3/cotenants")
    ledger = _ledger(m)
    records = [entry["record"] for entry in t.entries]
    answer = ss.cotenants_of(ledger, k["session"], records)
    assert answer["complete"] is True, answer
    assert answer["oci_runtime"] == ledger["oci_runtime"]
    assert [
        (c["sandbox_id"], c["relation"], c["oci_runtime"]) for c in answer["cotenants"]
    ] == [
        (others["a"]["session"]["sandbox_id"], "before", "gvisor"),
        (others["b"]["session"]["sandbox_id"], "during", "gvisor"),
    ]


def test_a_runc_session_never_binds_to_a_gvisor_member_nor_the_reverse():
    m, k, t, others = w3.gvisor_member_with_sandboxes(label="w3/mixed")
    ledger = _ledger(m)
    records = [entry["record"] for entry in t.entries]
    runc = copy.deepcopy(k["session"])
    runc.update(schema=ss.SESSION_SCHEMA_V4)
    for name in ("sandbox_variant", "openshell", "oci_runtime"):
        del runc[name]
    runc["posture"]["version"] = ss.POSTURE_VERSION
    with pytest.raises(ss.SessionError, match="runc session names a gVisor member"):
        ss.cotenants_of(ledger, runc, records)
    for name, value in (("release", "release-20261123.0"), ("config_sha256", "0" * 64)):
        other = copy.deepcopy(k["session"])
        other["oci_runtime"][name] = value
        with pytest.raises(ss.SessionError, match="not its member's"):
            ss.cotenants_of(ledger, other, records)
    # The TD's own slot_open names the member's runtime (a ledger result not
    # check_member_ledger's would otherwise pass it).
    forged = copy.deepcopy(ledger)
    own = next(
        slot
        for slot in forged["slots"]
        if slot["sandbox_id"] == k["session"]["sandbox_id"]
    )
    own["oci_runtime"] = "runc"
    with pytest.raises(ss.SessionError, match="slot_open's oci_runtime"):
        ss.cotenants_of(forged, k["session"], records)
    # A gVisor session on a runc member (member session v1).
    runc_member = v4.Member("w3/runc-member", "tdx", "direct")
    gvisor_on_runc = w3.gvisor_session(
        runc_member, 0, "small", label="w3/runc-member/s"
    )
    ledger_open = runc_member.open_slot(gvisor_on_runc)
    chain = w3.chain(gvisor_on_runc, ledger_open)
    v4.run_and_close(chain, runc_member.head())
    with pytest.raises(ss.SessionError, match="not its member's"):
        ss.cotenants_of(
            _ledger(runc_member),
            gvisor_on_runc["session"],
            [entry["record"] for entry in chain.entries],
        )


def _member_record_tamper(m, index, mutate):
    records = copy.deepcopy(m.entries)
    record = records[index]["record"]
    mutate(record)
    records[index]["signature"] = ss.sign_member_record(record, m.ledger_key)
    return records


def test_every_member_record_v2_rule_refuses_its_tamper():
    m, *_ = w3.gvisor_member_with_sandboxes(label="w3/ledger-tamper")
    kinds = [entry["record"]["kind"] for entry in m.entries]
    open_index = kinds.index("slot_open")
    prepare_index = kinds.index("slot_prepare")
    cases = [
        (0, lambda r: r["data"]["oci_runtime"].update(config_sha256="0" * 64)),
        (0, lambda r: r["data"]["oci_runtime"].update(name="runc")),
        (0, lambda r: r["data"].pop("oci_runtime")),
        (open_index, lambda r: r["data"].update(oci_runtime="runc")),
        (open_index, lambda r: r["data"].pop("oci_runtime")),
        (prepare_index, lambda r: r["data"].update(oci_runtime="runc")),
        (prepare_index, lambda r: r["data"].pop("oci_runtime")),
        (open_index, lambda r: r.update(schema=ss.MEMBER_RECORD_SCHEMA_V1)),
        (len(kinds) - 1, lambda r: r["data"].update(oci_runtime="gvisor")),
    ]
    for index, mutate in cases:
        records = _member_record_tamper(m, index, mutate)
        result = ss.check_member_ledger(m.session, m.signature, records)
        assert (result["state"], result["failure"], result["seq"]) == (
            "invalid",
            "schema",
            index,
        ), (index, result)
    records = copy.deepcopy(m.entries)
    records[open_index]["record"]["mono_ns"] += 1
    result = ss.check_member_ledger(m.session, m.signature, records)
    assert (result["failure"], result["seq"]) == ("signature", open_index)


def test_every_member_session_v2_rule_refuses_its_tamper():
    m, *_ = w3.gvisor_member_with_sandboxes(label="w3/session-tamper")
    cases = [
        (("oci_runtime", "name"), "runc", "runc member names no release"),
        (("oci_runtime", "name"), "crun", "gvisor or runc"),
        (("oci_runtime", "release"), "latest", "release"),
        (("oci_runtime", "config_sha256"), "x", "config_sha256"),
        (("oci_runtime", "extra"), 1, "keys"),
        (("oci_runtime",), None, "oci_runtime"),
        (("schema",), ss.MEMBER_SESSION_SCHEMA_V1, "keys"),
    ]
    for path, value, match in cases:
        session = _tamper(m.session, path, value)
        with pytest.raises(ss.SessionError, match=match):
            ss.validate_any_member_session(session)
        signature = ss.sign_member_session(session, m.boot_key, deterministic=True)
        assert ss.check_member_ledger(session, signature, [])["failure"] == "schema"
    run_member = w3.MemberV2("w3/run-domain", "tdx")
    session = copy.deepcopy(run_member.session)
    session["trust_domain"] = v4.domain_ref("run")
    with pytest.raises(ss.SessionError, match="direct for a gVisor member"):
        ss.validate_member_session_v2(session)
    assert (
        ss.check_member_ledger(
            m.session,
            ss.sign_member_session(
                m.session, v1.ec_key("w3/other-boot"), deterministic=True
            ),
            m.entries,
        )["failure"]
        == "signature"
    )


def test_a_v1_ledger_refuses_v2_records_and_keeps_v1s_result():
    m = v4.Member("w3/v1-ledger", "tdx", "direct")
    built = v4.td_session(
        "console", "tdx", label="w3/v1-ledger/s", member=m, slot=0, slot_class="small"
    )
    m.open_slot(built)
    ledger = _ledger(m)
    assert ledger["state"] == "open"
    assert "oci_runtime" not in ledger
    assert "oci_runtime" not in ledger["slots"][0]
    records = copy.deepcopy(m.entries)
    records[1]["record"]["schema"] = ss.MEMBER_RECORD_SCHEMA_V2
    records[1]["record"]["data"]["oci_runtime"] = "gvisor"
    records[1]["signature"] = ss.sign_member_record(records[1]["record"], m.ledger_key)
    assert (
        ss.check_member_ledger(m.session, m.signature, records)["failure"] == "schema"
    )


# --- OpenShell's shared items -----------------------------------------------------------------


def _variant(role="console"):
    return v5.variant_session(role, label=f"w3/variant/{role}")


def test_a_lost_gateway_closes_a_variant_sandbox_gateway_lost():
    built = _variant()
    t = v5.running(built)
    t.decision()
    t.gap(kind="restarted", source="gateway")
    t.close(reason=ss.GATEWAY_LOST, self_close=True)
    result = v5.check(built, v5.entries(t))
    assert result["state"] == "complete", result
    assert result["close_reason"] == "gateway_lost"
    assert ss.GATEWAY_LOST not in ss.CLOSE_REASONS
    assert ss.OPENSHELL_CLOSE_REASONS == ss.CLOSE_REASONS + ("gateway_lost",)


def test_gateway_lost_is_a_self_close_after_a_serving_gateway():
    built = _variant()
    t = v5.running(built)
    t.close(reason=ss.GATEWAY_LOST)  # requested by the owner
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "close_grammar", result
    t = v5.TranscriptV5(built)
    t.open()
    t.health()
    _, rid, caller = t.close_accept(reason=ss.GATEWAY_LOST, self_close=True)
    result = v5.check(built, v5.entries(t))
    assert (result["failure"], result["seq"]) == ("close_grammar", 2), result
    assert "before the begin outcome" in result["detail"]
    t = v5.TranscriptV5(built)
    t.open()
    t.health()
    t.begin()
    t.close_accept(reason=ss.GATEWAY_LOST, self_close=True)
    result = v5.check(built, v5.entries(t))
    assert (
        result["failure"] == "close_grammar" and "openshell_ready" in result["detail"]
    )


def test_gateway_lost_is_refused_in_every_other_chain():
    built = v4.td_session("console", "tdx", label="w3/v4-gateway-lost")
    t = v4.chain(built)
    v4.run_and_close(t, None, reason=ss.GATEWAY_LOST, self_close=True)
    result = ss.check_bundle_v4(built["session"], built["signature"], t.entries)
    assert result["failure"] == "schema", result
    m, gvisor, t = _running_chain("w3/gvisor-gateway-lost")
    v4.run_and_close(t, m.head(), reason=ss.GATEWAY_LOST, self_close=True)
    assert w3.check(gvisor, w3.entries(t))["failure"] == "schema"


@pytest.mark.parametrize(
    "changes,match",
    [
        ({"kind": "restarted", "source": "otlp"}, "supervisor or the gateway"),
        ({"kind": "counted_only", "source": "otlp"}, "supervisor or the gateway"),
        ({"kind": "unmatched_broker", "source": "gateway"}, "supervisor for unmatched"),
        ({"kind": "unmatched_broker", "detail": "api.github.com:443"}, "count only"),
        ({"kind": "dropped"}, "kind"),
    ],
    ids=[
        "restarted-otlp",
        "counted-only-otlp",
        "unmatched-gateway",
        "unmatched-detail",
        "unknown",
    ],
)
def test_the_gap_kinds_name_their_sources(changes, match):
    built = _variant()
    t = v5.running(built)
    t.gap(**changes)
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "schema" and match in result["detail"], result


def test_unmatched_broker_and_restart_gaps_are_recorded():
    built = _variant()
    t = v5.running(built)
    t.gap(kind="unmatched_broker", source="supervisor", count=3)
    t.gap(kind="restarted", source="supervisor")
    t.close()
    result = v5.check(built, v5.entries(t))
    assert result["state"] == "complete", result
    assert result["openshell"]["log_gaps"] == 2


def _close_with_summary(t, **summary):
    _, rid, caller = t.close_accept(caller=t.owner)
    t.add("openshell_decision_summary", "outcome", t.summary_data(**summary))
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")


def test_decisions_counted_only_are_admitted_with_their_gap():
    built = _variant()
    t = v5.running(built)
    t.decision()
    counted = [dict(t.decided[0]) for _ in range(3)]
    t.gap(kind="counted_only", source="supervisor", count=3)
    _close_with_summary(t, beyond_cap=3, extra=counted)
    result = v5.check(built, v5.entries(t))
    assert result["state"] == "complete", result
    t = v5.running(built)
    t.decision()
    _close_with_summary(t, beyond_cap=3, extra=counted)
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "schema" and "cap not reached" in result["detail"]
    t = v5.running(built)
    t.decision()
    t.gap(kind="counted_only", source="gateway", count=5)
    _close_with_summary(t, beyond_cap=3, extra=counted)
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "schema" and "counted_only" in result["detail"]


def test_gap_records_are_bounded():
    built = _variant()
    t = v5.running(built)
    for _ in range(ss.LOG_GAP_CAP):
        t.gap(kind="parse_error", source="supervisor")
    t.close()
    assert v5.check(built, v5.entries(t))["state"] == "complete"
    t = v5.running(built)
    for _ in range(ss.LOG_GAP_CAP + 1):
        t.gap(kind="parse_error", source="supervisor")
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "schema" and f"{ss.LOG_GAP_CAP} gap" in result["detail"]


def _relay_allow(t):
    t.decision(
        host=v5.RELAY["name"],
        port=v5.RELAY["port"],
        relay=True,
        binary="/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        policy="_provider_run_relay",
    )


def test_relay_allow_records_are_bounded():
    built = _variant("agent")
    t = v5.running(built)
    for _ in range(ss.RELAY_DECISION_CAP):
        _relay_allow(t)
    head = len(t.entries)
    _relay_allow(t)
    result = v5.check(built, v5.entries(t))
    assert (result["failure"], result["seq"]) == ("schema", head), result
    assert f"{ss.RELAY_DECISION_CAP} relay allow" in result["detail"]
    t = v5.running(built)
    _relay_allow(t)
    _, rid, caller = t.close_accept(caller=t.owner)
    data = t.summary_data()
    data["relay_recorded"] = ss.RELAY_DECISION_CAP + 1
    data["counts"][0]["count"] = ss.RELAY_DECISION_CAP + 1
    t.add("openshell_decision_summary", "outcome", data)
    result = v5.check(built, v5.entries(t))
    assert result["failure"] == "schema" and "relay cap" in result["detail"]


# --- the relay root and the relay handover ------------------------------------------------------


def x509_client_auth():
    from cryptography.x509.oid import ExtendedKeyUsageOID

    return ExtendedKeyUsageOID.CLIENT_AUTH


RUNNER_31 = w3.variant_runner(label="w3/31/runner")


def _root_bounds(session):
    start, end = ss._relay_root_bounds(session)
    return start, end


def _chain(runner=RUNNER_31, leaf=None, root=None):
    leaf = leaf or w3.relay_leaf(runner["relay_root_key"], runner["relay_root"])
    return w3.chain_pem(leaf, root or runner["relay_root"])


def _leaf_check(chain, runner=RUNNER_31, **changes):
    arguments = {
        "session": runner["session"],
        "name": w3.RELAY_NAME,
        "now": w3.RELAY_NOW,
        **changes,
    }
    return ss.check_relay_leaf(chain, **arguments)


def test_a_variant_runner_session_names_its_relay_root():
    session = RUNNER_31["session"]
    assert ss.validate_session_v5(session) is session
    assert ss.RELAY_ROOT_NAME == op.RELAY_NAME
    root = ss.check_relay_root(session["keys"]["relay_root_cert_pem"], session=session)
    assert ss.spki_sha256(root) == session["keys"]["relay_root_spki_sha256"]
    assert root.public_bytes(serialization.Encoding.DER) == RUNNER_31[
        "relay_root"
    ].public_bytes(serialization.Encoding.DER)
    result = ss.check_any_bundle(session, RUNNER_31["signature"], [])
    assert result["failure"] != "schema", result
    for name in ss.RELAY_ROOT_KEYS:
        missing = copy.deepcopy(session)
        del missing["keys"][name]
        with pytest.raises(ss.SessionError, match="keys"):
            ss.validate_session_v5(missing)
    # No other session carries the root: a v4 runner session, a variant console or agent
    # session, a gVisor session.
    pem, spki = (session["keys"][name] for name in ss.RELAY_ROOT_KEYS)
    v4_runner = v4.runner_session_v4("tdx", label="w3/31/v4-runner", run_id=v4.RUN_ID)
    others = [
        (ss.validate_session_v4, v4_runner["session"]),
        (ss.validate_session_v5, v5.variant_session("console")["session"]),
        (ss.validate_session_v5, v5.variant_session("agent")["session"]),
        (ss.validate_session_v5, _member_session()[1]["session"]),
    ]
    for validate, other in others:
        changed = copy.deepcopy(other)
        changed["keys"].update(relay_root_cert_pem=pem, relay_root_spki_sha256=spki)
        with pytest.raises(ss.SessionError, match="keys"):
            validate(changed)


ROOT_REFUSALS = [
    ("not a CA", {"ca": False}, "CA with path length 0"),
    ("path length 1", {"path_length": 1}, "CA with path length 0"),
    ("no path length", {"path_length": None}, "CA with path length 0"),
    ("no name constraint", {"permitted": w3._NO_NAME_CONSTRAINT}, "exactly basic"),
    (
        "a wider name constraint",
        {"permitted": ("sandbox.chutes.internal",)},
        "constrained",
    ),
    (
        "another name too",
        {"permitted": (w3.RELAY_NAME, "api.chutes.ai")},
        "constrained",
    ),
    (
        "a non-critical name constraint",
        {"name_constraint_critical": False},
        "constrained",
    ),
    (
        "an excluded subtree",
        {"excluded": [x509.DNSName("x." + w3.RELAY_NAME)]},
        "constrained",
    ),
    ("key usage beyond keyCertSign", {"cert_sign_only": False}, "keyCertSign only"),
    ("no subject key identifier", {"subject_key_identifier": False}, "exactly basic"),
    ("not self-signed", {"signer": v1.ec_key("w3/31/other-signer")}, "self-signature"),
    (
        "named by another issuer",
        {"issuer": w3.relay_issuer("w3/31/named-by")[1]},
        "is self-signed",
    ),
    (
        "a non-critical basicConstraints",
        {"basic_constraints_critical": False},
        "critical",
    ),
    (
        "another key's subject key identifier",
        {
            "subject_key_identifier": x509.SubjectKeyIdentifier.from_public_key(
                v1.ec_key("w3/31/other-ski").public_key()
            )
        },
        "subjectKeyIdentifier is its key's",
    ),
    (
        "a subject alternative name",
        {
            "extra": [
                (x509.SubjectAlternativeName([x509.DNSName(w3.RELAY_NAME)]), False)
            ]
        },
        "exactly basic",
    ),
]


def _bad_root(**changes):
    session = RUNNER_31["session"]
    key, root = w3.relay_root(session, label="w3/31/bad-root", **changes)
    return w3.with_relay_root(session, root), root


@pytest.mark.parametrize(
    "changes,match",
    [(changes, match) for _, changes, match in ROOT_REFUSALS],
    ids=[name for name, *_ in ROOT_REFUSALS],
)
def test_every_relay_root_rule_refuses_its_change(changes, match):
    session, root = _bad_root(**changes)
    with pytest.raises(ss.SessionError, match=match):
        ss.check_relay_root(v1.pem(root), session=session)
    with pytest.raises(ss.SessionError, match=match):
        ss.validate_session_v5(session)
    signature = ss.sign_session(session, RUNNER_31["boot_key"], deterministic=True)
    assert ss.check_any_bundle(session, signature, [])["failure"] == "schema"


def test_the_relay_root_is_p256_and_within_the_runner_session():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    session = RUNNER_31["session"]
    start, end = _root_bounds(session)
    for key in (
        ec.generate_private_key(ec.SECP384R1()),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
    ):
        changed, root = _bad_root(key=key)
        with pytest.raises(ss.SessionError, match="P-256"):
            ss.validate_session_v5(changed)
    for changes in (
        {"not_before": start - timedelta(seconds=1)},
        {"not_after": end + timedelta(seconds=1)},
    ):
        changed, root = _bad_root(**changes)
        with pytest.raises(ss.SessionError, match="within the runner session"):
            ss.validate_session_v5(changed)
    # Exactly the session's lifetime, and a shorter one, are accepted.
    for changes in ({}, {"not_after": end - timedelta(hours=1)}):
        changed, root = _bad_root(**changes)
        assert ss.validate_session_v5(changed) is changed


def test_the_root_is_the_one_the_session_names():
    session = RUNNER_31["session"]
    _, other = w3.relay_root(session, label="w3/31/other-root")
    with pytest.raises(ss.SessionError, match="not the one the runner session names"):
        ss.check_relay_root(v1.pem(other), session=session)
    boot_pem = session["keys"]["issuer_cert_pem"]
    with pytest.raises(ss.SessionError, match="not the one the runner session names"):
        ss.check_relay_root(boot_pem, session=session)
    two = v1.pem(RUNNER_31["relay_root"]) + v1.pem(other)
    with pytest.raises(ss.SessionError, match="one certificate"):
        ss.check_relay_root(two, session=session)
    wrong_spki = copy.deepcopy(session)
    wrong_spki["keys"]["relay_root_spki_sha256"] = ss.spki_sha256(other)
    with pytest.raises(ss.SessionError, match="SPKI"):
        ss.validate_session_v5(wrong_spki)
    v4_runner = v4.runner_session_v4("tdx", label="w3/31/v4-runner", run_id=v4.RUN_ID)
    with pytest.raises(ss.SessionError, match="names a relay root"):
        ss.check_relay_root(
            v1.pem(RUNNER_31["relay_root"]), session=v4_runner["session"]
        )


def test_the_relay_leaf_is_the_roots_for_the_relay_name_only():
    root_key, root = RUNNER_31["relay_root_key"], RUNNER_31["relay_root"]
    leaf = _leaf_check(_chain())
    assert leaf.subject.rfc4514_string() == f"CN={w3.RELAY_NAME}"
    boot_key, boot = RUNNER_31["boot_key"], w3.relay_issuer("w3/31/runner")[1]
    other_key, other_root = w3.relay_root(RUNNER_31["session"], label="w3/31/other")
    sub_key, sub = w3.relay_root(
        RUNNER_31["session"],
        label="w3/31/sub",
        signer=root_key,
        issuer=root,
        common_name="sub-CA",
    )
    from cryptography.hazmat.primitives.asymmetric import ec

    refusals = [
        # The earlier boot-signed leaf (its chain ends in the boot certificate).
        (w3.chain_pem(w3.relay_leaf(boot_key, boot), boot), "not the one the runner"),
        (
            _chain(leaf=w3.relay_leaf(other_key, other_root)),
            "not signed by the relay root",
        ),
        (
            _chain(leaf=w3.relay_leaf(other_key, other_root), root=other_root),
            "not the one",
        ),
        (w3.chain_pem(w3.relay_leaf(root_key, root)), "leaf and the relay root"),
        (
            w3.chain_pem(w3.relay_leaf(sub_key, sub), sub, root),
            "leaf and the relay root",
        ),
        (
            _chain(leaf=w3.relay_leaf(root_key, root, names=(w3.RELAY_NAME, "x.y"))),
            "else",
        ),
        (_chain(leaf=w3.relay_leaf(root_key, root, names=("llm.chutes.ai",))), "else"),
        (_chain(leaf=w3.relay_leaf(root_key, root, ca=True)), "not a CA"),
        (
            _chain(leaf=w3.relay_leaf(root_key, root, usage=(x509_client_auth(),))),
            "server auth",
        ),
        (
            _chain(
                leaf=w3.relay_leaf(
                    root_key, root, key=ec.generate_private_key(ec.SECP384R1())
                )
            ),
            "P-256",
        ),
        (
            _chain(leaf=w3.relay_leaf(root_key, root, authority_key_identifier=False)),
            "lacks a required extension",
        ),
        (
            _chain(
                leaf=w3.relay_leaf(
                    root_key,
                    root,
                    authority_key_identifier=(
                        x509.AuthorityKeyIdentifier.from_issuer_public_key(
                            other_key.public_key()
                        )
                    ),
                )
            ),
            "authorityKeyIdentifier is the relay root's",
        ),
        (
            _chain(
                leaf=w3.relay_leaf(
                    root_key, root, extra_oid=ss.SANDBOX_SERVING_LEAF_OID
                )
            ),
            "another leaf",
        ),
        (
            _chain(
                leaf=w3.relay_leaf(
                    root_key,
                    root,
                    not_after=root.not_valid_after_utc + timedelta(seconds=1),
                )
            ),
            "within the relay root",
        ),
        (
            _chain(
                leaf=w3.relay_leaf(
                    root_key,
                    root,
                    not_before=root.not_valid_before_utc - timedelta(seconds=1),
                )
            ),
            "within the relay root",
        ),
        ("not pem", "does not parse"),
    ]
    for chain, match in refusals:
        with pytest.raises(ss.SessionError, match=match):
            _leaf_check(chain)
    with pytest.raises(ss.SessionError, match="names the relay"):
        _leaf_check(
            _chain(leaf=w3.relay_leaf(root_key, root, names=("llm.chutes.ai",))),
            name="llm.chutes.ai",
        )
    with pytest.raises(ss.SessionError, match="valid now"):
        _leaf_check(_chain(), now=root.not_valid_after_utc + timedelta(seconds=1))


def test_the_relay_handover_form():
    relay = {
        "address": "10.128.0.7",
        "chain_pem": _chain(),
        "key_pem": "-----BEGIN-----",
    }
    assert ss.check_relay_handover(relay) is relay
    assert ss.RELAY_HANDOVER_KEYS == ("address", "chain_pem", "key_pem")
    for changes, match in (
        ({"address": "198.18.0.7"}, "RFC 1918"),
        ({"address": "10.128.000.7"}, "IPv4"),
        ({"address": "8.8.8.8"}, "RFC 1918"),
        ({"key_pem": ""}, "key_pem"),
        ({"chain_pem": "x" * (ss.MAX_RELAY_CHAIN_PEM + 1)}, "chain_pem"),
        ({"extra": 1}, "keys"),
    ):
        with pytest.raises(ss.SessionError, match=match):
            ss.check_relay_handover({**relay, **changes})


def _binding(**changes):
    session = RUNNER_31["session"]
    arguments = {
        "relay": {
            "address": "10.128.0.7",
            "issuer_spki_sha256": session["keys"]["relay_root_spki_sha256"],
            "name": w3.RELAY_NAME,
            "port": 18443,
        },
        "relay_ca_bundle_pem": session["keys"]["relay_root_cert_pem"],
        "relay_runner_session": {
            "session": session,
            "signature": RUNNER_31["signature"],
        },
        "run_id": v4.RUN_ID,
    }
    arguments.update(changes)
    return ss.check_relay_binding(
        arguments["relay"],
        arguments["relay_ca_bundle_pem"],
        arguments["relay_runner_session"],
        run_id=arguments["run_id"],
    )


def test_an_agent_td_checks_its_relay_binding():
    session = RUNNER_31["session"]
    root = _binding()
    assert ss.spki_sha256(root) == session["keys"]["relay_root_spki_sha256"]
    assert ss.RELAY_RUNNER_SESSION_KEYS == ("session", "signature")
    relay = {
        "address": "10.128.0.7",
        "issuer_spki_sha256": session["keys"]["relay_root_spki_sha256"],
        "name": w3.RELAY_NAME,
        "port": 18443,
    }
    _, other_root = w3.relay_root(session, label="w3/31/other")
    resigned_other = w3.with_relay_root(session, other_root)
    other_runner = w3.variant_runner(label="w3/31/other-runner")
    agent = v5.variant_session("agent")
    refusals = [
        (
            {
                "relay": {
                    **relay,
                    "issuer_spki_sha256": session["keys"]["issuer_spki_sha256"],
                }
            },
            "not the runner session's relay root",
        ),
        ({"relay": {**relay, "name": "relay.chutes.internal"}}, "name the relay root"),
        ({"relay": {k: v for k, v in relay.items() if k != "port"}}, "keys"),
        ({"relay_ca_bundle_pem": session["keys"]["issuer_cert_pem"]}, "not the one"),
        ({"relay_ca_bundle_pem": v1.pem(other_root)}, "not the one"),
        (
            {
                "relay_runner_session": {
                    "session": resigned_other,
                    "signature": RUNNER_31["signature"],
                }
            },
            "does not verify",
        ),
        (
            {
                "relay_runner_session": {
                    "session": session,
                    "signature": other_runner["signature"],
                }
            },
            "does not verify",
        ),
        ({"run_id": "run-other"}, "agent's own run"),
        (
            {
                "relay_runner_session": {
                    "session": agent["session"],
                    "signature": agent["signature"],
                }
            },
            "is a variant run's runner session",
        ),
        ({"relay_runner_session": {"session": session}}, "keys"),
    ]
    for changes, match in refusals:
        with pytest.raises(ss.SessionError, match=match):
            _binding(**changes)
    # A runner session whose issuer SPKI is not its issuer certificate's, re-signed by its boot
    # key (only that rule refuses it).
    mismatched = copy.deepcopy(session)
    mismatched["keys"]["issuer_spki_sha256"] = other_runner["session"]["keys"][
        "issuer_spki_sha256"
    ]
    signature = ss.sign_session(mismatched, RUNNER_31["boot_key"], deterministic=True)
    with pytest.raises(ss.SessionError, match="not its issuer certificate's"):
        _binding(relay_runner_session={"session": mismatched, "signature": signature})


def _tls_probe(chain_pem, key_pem, ca_pem, server_name, *, strict=False):
    """A TLS handshake over a socket pair: the server presents ``chain_pem``; the client is
    Python's ``ssl`` with default verification and ``ca_pem`` its only CA (``strict``: with
    ``VERIFY_X509_STRICT`` as well, Python 3.13's default). Returns None when it connects, else
    the client's error."""
    import socket
    import ssl
    import tempfile
    import threading

    with tempfile.TemporaryDirectory() as directory:
        chain_file = Path(directory) / "chain.pem"
        key_file = Path(directory) / "key.pem"
        chain_file.write_text(chain_pem)
        key_file.write_text(key_pem)
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(chain_file, key_file)
        client_context = ssl.create_default_context(cadata=ca_pem)
        if strict:
            client_context.verify_flags |= ssl.VERIFY_X509_STRICT
        left, right = socket.socketpair()
        errors: list = []

        def serve():
            try:
                with server_context.wrap_socket(left, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError) as exc:
                errors.append(exc)

        thread = threading.Thread(target=serve)
        thread.start()
        try:
            with client_context.wrap_socket(right, server_hostname=server_name) as tls:
                tls.send(b"x")
            return None
        except ssl.SSLError as exc:
            return str(exc)
        finally:
            right.close()
            thread.join(timeout=10)


def _key_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def test_a_standard_tls_client_trusts_the_root_signed_leaf_only():
    """Python's ``ssl`` (OpenSSL), default verification, the relay root its only CA, the relay
    name as server name: the root-signed leaf connects; a boot-signed leaf (the boot certificate
    as the CA), a leaf for another name under the root, and a leaf under a sub-CA of the root
    (path length 0) are refused. The real relay leaf needs a current validity, so the probe's
    runner session is issued now."""
    from datetime import datetime, timezone

    built = v4.runner_session_v4("tdx", label="w3/31/tls", run_id=v4.RUN_ID)
    session = copy.deepcopy(built["session"])
    session.update(
        schema=ss.SESSION_SCHEMA_V5,
        sandbox_variant=ss.OPENSHELL_VARIANT,
        openshell=None,
        oci_runtime=None,
        issued_at=ss.wall_time(datetime.now(timezone.utc)),
        lifetime_max_seconds=3600,
    )
    root_key, root = w3.relay_root(session, label="w3/31/tls/root")
    session = w3.with_relay_root(session, root)
    assert ss.validate_session_v5(session) is session
    root_pem = v1.pem(root)
    leaf_key = v1.ec_key("w3/31/tls/leaf")
    leaf = w3.relay_leaf(root_key, root, key=leaf_key)
    chain = w3.chain_pem(leaf, root)
    assert ss.check_relay_leaf(chain, session=session, name=w3.RELAY_NAME) is not None
    assert _tls_probe(chain, _key_pem(leaf_key), root_pem, w3.RELAY_NAME) is None
    assert (
        _tls_probe(chain, _key_pem(leaf_key), root_pem, w3.RELAY_NAME, strict=True)
        is None
    )
    # The earlier form: a leaf the boot key signed, the boot certificate the client's CA.
    boot_key = v1.ec_key("w3/31/tls/boot")
    boot = v1.boot_certificate(boot_key, "w3/31/tls/boot")
    boot_leaf = w3.relay_leaf(
        boot_key,
        boot,
        key=leaf_key,
        not_before=root.not_valid_before_utc,
        not_after=root.not_valid_after_utc,
    )
    error = _tls_probe(
        w3.chain_pem(boot_leaf, boot), _key_pem(leaf_key), v1.pem(boot), w3.RELAY_NAME
    )
    assert error is not None and "certificate verify failed" in error, error
    # A leaf for another name under the root: the name constraint holds.
    other = w3.relay_leaf(root_key, root, key=leaf_key, names=("llm.chutes.ai",))
    error = _tls_probe(
        w3.chain_pem(other, root), _key_pem(leaf_key), root_pem, "llm.chutes.ai"
    )
    assert error is not None and "certificate verify failed" in error, error
    # A sub-CA under the root: path length 0 holds.
    sub_key, sub = w3.relay_root(
        session,
        label="w3/31/tls/sub",
        signer=root_key,
        issuer=root,
        common_name="sub-CA",
    )
    sub_leaf = w3.relay_leaf(sub_key, sub, key=leaf_key)
    error = _tls_probe(
        w3.chain_pem(sub_leaf, sub, root), _key_pem(leaf_key), root_pem, w3.RELAY_NAME
    )
    assert error is not None and "certificate verify failed" in error, error
    # The root-signed leaf for the wrong server name.
    error = _tls_probe(chain, _key_pem(leaf_key), root_pem, "llm.chutes.ai")
    assert error is not None, error


# --- additions -----------------------------------------------------------------------------------


def test_the_exec_wrapper_is_pinned_to_one_path_and_bound_by_its_digest():
    assert ss.GVISOR_EXEC_WRAPPER_PATH == "/usr/local/libexec/chutes-sandbox/runsc-exec"
    document = ss.check_oci_runtime_file(w3.RUNTIME_FILE)
    assert document["exec_wrapper"]["path"] == ss.GVISOR_EXEC_WRAPPER_PATH
    entry = ss.gvisor_provenance_entry(w3.RUNTIME_FILE)
    other = w3.runtime_file(
        exec_wrapper={"path": ss.GVISOR_EXEC_WRAPPER_PATH, "sha256": "1" * 64}
    )
    # Another wrapper is another runtime file: another config digest, refused against the
    # signed entry of the first.
    assert ss.sha256_hex(other) != entry["config_sha256"]
    with pytest.raises(ss.SessionError, match="not the image's runtime file"):
        ss.check_sandbox_oci_runtimes(
            {"gvisor": entry}, runtime_files={"gvisor": other}
        )


R2S7_KEYS = (
    "storage_conf_sha256",
    "hook_json_sha256",
    "hook_config_sha256",
    "hook_program_sha256",
)


@pytest.mark.parametrize("role", ("console", "agent"))
def test_a_variant_session_names_every_exported_file_by_its_digest(role):
    built = v5.variant_session(role, label=f"w3/r2s7/{role}")
    shell = built["session"]["openshell"]
    assert set(R2S7_KEYS) <= set(shell) and set(shell) == set(ss.OPENSHELL_SESSION_KEYS)
    assert ss.validate_session_v5(built["session"]) is built["session"]
    # The variant's direct and hosted chains verify with them.
    chain = v5.direct_chain(built) if role == "console" else v5.hosted_chain(built)
    assert v5.check(built, v5.entries(chain))["state"] == "complete"


@pytest.mark.parametrize("name", R2S7_KEYS)
@pytest.mark.parametrize("value", (_DELETE, None, "x", "A" * 64))
def test_every_r2s7_digest_refuses_its_tamper(name, value):
    built = v5.variant_session("console", label="w3/r2s7/tamper")
    session = _tamper(built["session"], ("openshell", name), value)
    match = "keys" if value is _DELETE else name
    with pytest.raises(ss.SessionError, match=match):
        ss.validate_session_v5(session)
    assert v5.check(v5.resigned(built, session), [])["failure"] == "schema"


GIB = 1073741824
SHARED_KEYS = (("tdx", "c3-standard-8"), ("sev-snp", "n2d-standard-32"))
# The egress record's MemTotal as read on each shared shape.
EGRESS_MEM_TOTAL = {"tdx": 32627183616, "sev-snp": 134036484096}


def test_the_final_egress_cap_and_member_v2s_shapes():
    """Member v2 carries 256 MiB per slot's egress service; 240 MiB per slot's control
    reserve; the refitted rows (TDX 17 slots, reserve 13136560128; SEV-SNP 81, reserve 46422556672);
    member v1 keeps 96 MiB control, 64 MiB egress and SHAPES_V4. Every number is the module's own
    formula."""
    assert ss.SLOT_EGRESS_BYTES == 67108864
    assert ss.SLOT_OVERHEAD_BYTES == 167772160
    assert ss.SLOT_EGRESS_BYTES_V2 == 268435456
    assert ss.SLOT_CONTROL_BYTES == 100663296
    assert ss.SLOT_CONTROL_BYTES_V2 == 251658240
    assert ss.SLOT_OVERHEAD_BYTES_V2 == 520093696
    assert (
        ss.SLOT_OVERHEAD_BYTES_V2 == ss.SLOT_CONTROL_BYTES_V2 + ss.SLOT_EGRESS_BYTES_V2
    )
    expected = {
        ("tdx", "c3-standard-8"): (28, 8992587776, 17, 13136560128, 4563402752),
        ("sev-snp", "n2d-standard-32"): (
            120,
            24427626496,
            81,
            46422556672,
            21743271936,
        ),
    }
    assert (
        set(ss.SHAPES_MEMBER_V2)
        == set(expected)
        == {key for key, row in ss.SHAPES_V4.items() if row["class"] == "shared_vm"}
    )
    base = ss.CONTROL_RESERVE_V3["memory_bytes"]
    for key, (s1, r1, s2, r2, egress2) in expected.items():
        v1_row, v2_row = ss.SHAPES_V4[key], ss.SHAPES_MEMBER_V2[key]
        assert (v1_row["slots_max"], v1_row["reserved_memory_bytes"]) == (s1, r1)
        assert (v2_row["slots_max"], v2_row["reserved_memory_bytes"]) == (s2, r2)
        assert r1 == base + s1 * ss.SLOT_OVERHEAD_BYTES
        assert r2 == base + s2 * ss.SLOT_OVERHEAD_BYTES_V2
        others = ("slots_max", "reserved_memory_bytes")
        assert {k: v for k, v in v2_row.items() if k not in others} == {
            k: v for k, v in v1_row.items() if k not in others
        }
        assert ss.member_shape_row(*key) is v1_row
        assert ss.member_shape_row(*key, member_version=2) is v2_row
        assert ss.shape_reserved_memory_bytes(*key) == r1
        assert ss.shape_reserved_memory_bytes(*key, member_version=2) == r2
        v1_shape = ss.member_shape(*key, scratch_total_bytes=1)
        v2_shape = ss.member_shape(*key, scratch_total_bytes=1, member_version=2)
        assert (v1_shape["slots_max"], v1_shape["egress_memory_bytes"]) == (
            s1,
            s1 * 67108864,
        )
        assert (v2_shape["slots_max"], v2_shape["egress_memory_bytes"]) == (s2, egress2)
        assert egress2 == s2 * ss.SLOT_EGRESS_BYTES_V2
        assert v1_shape["control_memory_bytes"] == base + s1 * ss.SLOT_CONTROL_BYTES
        assert v2_shape["control_memory_bytes"] == base + s2 * ss.SLOT_CONTROL_BYTES_V2
        assert v2_shape["control_memory_bytes"] + v2_shape["egress_memory_bytes"] == r2
    for key in (("tdx", "c3-standard-4"), ("sev-snp", "n2d-standard-4")):
        assert ss.member_shape_row(*key, member_version=2) is ss.SHAPES_V4[key]
        assert ss.shape_reserved_memory_bytes(*key, member_version=2) == 4 * GIB
    assert ss.slot_egress_bytes(1) == ss.SLOT_EGRESS_BYTES
    assert ss.slot_egress_bytes(2) == ss.SLOT_EGRESS_BYTES_V2
    assert ss.slot_control_bytes(1) == ss.SLOT_CONTROL_BYTES
    assert ss.slot_control_bytes(2) == ss.SLOT_CONTROL_BYTES_V2
    for bad in (0, 3):
        with pytest.raises(ss.SessionError):
            ss.slot_egress_bytes(bad)
        with pytest.raises(ss.SessionError):
            ss.slot_control_bytes(bad)
        with pytest.raises(ss.SessionError):
            ss.member_shape_row("tdx", "c3-standard-8", member_version=bad)


def test_member_v2s_slots_max_is_the_refit_at_the_shapes_memtotal():
    """The refit (the egress record's): the largest S whose own reserve leaves S small slots of
    1 GiB at the shape's MemTotal as read, within four small slots per app CPU."""
    for key in SHARED_KEYS:
        row = ss.SHAPES_MEMBER_V2[key]
        mem_total = EGRESS_MEM_TOTAL[key[0]]

        def fits(slots):
            reserve = ss.CONTROL_RESERVE_V3["memory_bytes"] + (
                slots * ss.SLOT_OVERHEAD_BYTES_V2
            )
            return (mem_total - reserve) // GIB >= slots

        assert fits(row["slots_max"]) and not fits(row["slots_max"] + 1), key
        assert row["slots_max"] <= ss.SMALL_SLOTS_PER_CPU * len(
            ss.cpuset_cpus(row["app_cpus"])
        )


def test_member_v2s_slot_index_bounds_follow_its_slots_max():
    """Ports, uid ranges and project ids follow from the slot index, which is below member v2's
    slots_max; the inode ceiling is per app CPU and the refitted slots_max still reaches it.
    """
    bounds = {"tdx": (8116, 2114111, 1016), "sev-snp": (8180, 6308415, 1080)}
    for key in SHARED_KEYS:
        tee = key[0]
        v1_row, v2_row = ss.SHAPES_V4[key], ss.SHAPES_MEMBER_V2[key]
        last = v2_row["slots_max"] - 1
        assert (
            ss.slot_port(last),
            ss.slot_uid_base(last) + ss.SLOT_UID_COUNT - 1,
            ss.slot_project_quota_id(last),
        ) == bounds[tee]
        app_cpus = len(ss.cpuset_cpus(v2_row["app_cpus"]))
        ceiling = app_cpus * v2_row["slot_inode_limits"]["medium"]
        assert (
            ss.slot_inodes_ceiling(v2_row) == ss.slot_inodes_ceiling(v1_row) == ceiling
        )
        assert app_cpus <= v2_row["slots_max"]  # a medium slot on every app CPU
        assert ceiling * ss.SCRATCH_BYTES_PER_INODE == (
            v2_row["scratch_min_bytes"] - v2_row["image_store_quota_bytes"]
        )


def _small_open(m, index, cpu):
    offset = min(ss.cpuset_cpus(m.row["app_cpus"])) - 1
    data = {
        "class": "small",
        "control_cpus_effective": v4.control_cpus_effective(m.row),
        "cpuset": str(cpu + offset),
        "image_manifest_digest": v1.MANIFEST_DIGEST,
        "inode_limit": ss.slot_inode_limit(m.row, "small"),
        "port": ss.slot_port(index),
        "project_quota_id": ss.slot_project_quota_id(index),
        "role": "console",
        "run_id": None,
        "trial_id": None,
        "sandbox_id": v4.corpus.uuid_from(f"{m.label}/small/{index}"),
        "session_sha256": w3.digest(f"{m.label}/session/{index}"),
        "slot": index,
        "start_request_sha256": w3.digest(f"{m.label}/start/{index}"),
        "trust_domain_id": m.domain["id"],
        "uid_base": ss.slot_uid_base(index),
    }
    runtime = m.session.get("oci_runtime")
    if runtime is not None:
        data["oci_runtime"] = runtime["name"]
    return data


@pytest.mark.parametrize("runtime", ss.OCI_RUNTIMES)
@pytest.mark.parametrize("tee", TEES)
def test_a_member_v2_opens_slots_below_its_slots_max_only(tee, runtime):
    m = w3.MemberV2(f"w3/index/{tee}/{runtime}", tee, runtime=runtime)
    last = m.row["slots_max"] - 1
    m.append("slot_open", _small_open(m, last, 1))
    assert _ledger(m)["state"] == "open"
    m.append("slot_open", _small_open(m, last + 1, 1))
    result = _ledger(m)
    assert (result["failure"], result["seq"]) == ("schema", 2), result
    assert "below the shape's slots_max" in result["detail"]
    # The same index is a member v1's slot.
    v1_member = v4.Member(f"w3/index/{tee}/v1", tee, "direct")
    v1_member.append("slot_open", _small_open(v1_member, last + 1, 1))
    assert _ledger(v1_member)["state"] == "open"


@pytest.mark.parametrize("runtime", ss.OCI_RUNTIMES)
def test_a_member_v2s_ledger_admits_its_slots_and_no_more(runtime):
    m = w3.MemberV2(f"w3/capacity/{runtime}", "tdx", runtime=runtime)
    count = ss.admitted_small_slots(m.session)
    assert (
        count == 17
    )  # slots_max: the fixture's MemTotal less the reserve holds 18 GiB
    for index in range(count):
        m.append("slot_open", _small_open(m, index, 1 + index // 4))
    assert _ledger(m)["state"] == "open"
    # Where the memory binds first: MemTotal for the reserve, the largest class and 0.5 GiB.
    mem_total = (
        ss.shape_reserved_memory_bytes("tdx", "c3-standard-8", member_version=2)
        + ss.RUNTIME_POLICIES_V3["large"]["app"]["memory_bytes"]
        + GIB // 2
    )
    tight = w3.MemberV2(
        f"w3/capacity/tight/{runtime}", "tdx", runtime=runtime, mem_total=mem_total
    )
    count = ss.admitted_small_slots(tight.session)
    assert count == 10
    for index in range(count):
        tight.append("slot_open", _small_open(tight, index, 1 + index // 4))
    assert _ledger(tight)["state"] == "open"
    tight.append("slot_open", _small_open(tight, count, 1 + count // 4))
    result = _ledger(tight)
    assert (result["failure"], result["seq"]) == ("capacity", count + 1), result
    assert "memory" in result["detail"]


def test_the_admitted_small_slots_follow_the_member_version():
    """The slot table at the shapes' MemTotal as read: TDX 22 -> 17 and SEV-SNP 102 -> 81 small
    slots on both runtimes (19 and 89 at the earlier control reserve); and at the
    fixture members' MemTotal."""
    for tee, mem_total, v1_count, v2_count in (
        ("tdx", EGRESS_MEM_TOTAL["tdx"], 22, 17),
        ("sev-snp", EGRESS_MEM_TOTAL["sev-snp"], 102, 81),
        ("tdx", v4.PLATFORMS_V4["tdx"]["mem_total_bytes"], 22, 17),
        ("sev-snp", v4.PLATFORMS_V4["sev-snp"]["mem_total_bytes"], 102, 81),
    ):
        members = [(v4.Member(f"w3/slots/v1/{tee}", tee, "direct"), v1_count)]
        for runtime in ss.OCI_RUNTIMES:
            label = f"w3/slots/{runtime}/{tee}"
            members.append((w3.MemberV2(label, tee, runtime=runtime), v2_count))
        for member, count in members:
            session = copy.deepcopy(member.session)
            session["platform"]["mem_total_bytes"] = mem_total
            assert ss.admitted_small_slots(session) == count, (tee, count)


def test_a_member_v2_and_its_sessions_carry_member_v2s_reserves():
    m, built = _member_session()
    assert m.session["shape"]["egress_memory_bytes"] == 17 * ss.SLOT_EGRESS_BYTES_V2
    assert m.session["shape"]["slots_max"] == 17
    reserve = built["session"]["resources"]["control_reserve"]["memory_bytes"]
    assert reserve == ss.shape_reserved_memory_bytes(
        "tdx", "c3-standard-8", member_version=2
    )
    # A member v2 with member v1's shape, and a gVisor session with member v1's reserve, are
    # refused.
    session = copy.deepcopy(m.session)
    session["shape"] = ss.member_shape(
        "tdx", m.machine, scratch_total_bytes=session["shape"]["scratch_total_bytes"]
    )
    with pytest.raises(ss.SessionError, match="shape"):
        ss.validate_member_session_v2(session)
    tampered = copy.deepcopy(built["session"])
    tampered["resources"]["control_reserve"]["memory_bytes"] = ss.SHAPES_V4[
        ("tdx", "c3-standard-8")
    ]["reserved_memory_bytes"]
    with pytest.raises(ss.SessionError, match="resources"):
        ss.validate_session_v5(tampered)
    # A member v1 with member v2's shape is refused: member v1 keeps 64 MiB and SHAPES_V4.
    runc = v4.Member("w3/v1-keeps-64", "tdx", "direct")
    session = copy.deepcopy(runc.session)
    session["shape"] = copy.deepcopy(m.session["shape"])
    with pytest.raises(ss.SessionError, match="shape"):
        ss.validate_member_session_v1(session)
    # A member v2 whose MemTotal does not cover member v2's reserve and the largest class.
    session = copy.deepcopy(m.session)
    session["platform"]["mem_total_bytes"] = (
        ss.shape_reserved_memory_bytes("tdx", "c3-standard-8", member_version=2)
        + ss.RUNTIME_POLICIES_V3["large"]["app"]["memory_bytes"]
        - 1
    )
    with pytest.raises(ss.SessionError, match="covers the reserved memory"):
        ss.validate_member_session_v2(session)


@pytest.mark.parametrize("slot_class", ss.SLOT_CLASSES)
def test_a_gvisor_sessions_mem_total_covers_member_v2s_reserve_and_its_class(
    slot_class,
):
    m = w3.MemberV2(f"w3/session-memory/{slot_class}", "tdx")
    built = w3.gvisor_session(m, 0, slot_class, label=f"w3/session-memory/{slot_class}")
    app = ss.RUNTIME_POLICIES_V3[slot_class]["app"]["memory_bytes"]
    v1_need = ss.SHAPES_V4[("tdx", m.machine)]["reserved_memory_bytes"] + app
    v2_need = ss.shape_reserved_memory_bytes("tdx", m.machine, member_version=2) + app
    assert v1_need < v2_need
    session = copy.deepcopy(built["session"])
    session["platform"]["mem_total_bytes"] = v2_need
    assert ss.validate_session_v5(session) is session
    # Enough for member v1's reserve and the class, one byte short of member v2's.
    session["platform"]["mem_total_bytes"] = v2_need - 1
    with pytest.raises(ss.SessionError, match="covers the shape's reserved memory"):
        ss.validate_session_v5(session)
    assert w3.check(w3.resigned(built, session), [])["failure"] == "schema"


# --- runc members on member session v2 -----------------------------------------------------

RUNC_DOMAINS = (("direct", "console"), ("run", "agent"), ("trial", "grader"))


@pytest.mark.parametrize("kind,role", RUNC_DOMAINS)
@pytest.mark.parametrize("tee", TEES)
def test_a_runc_member_v2_ledger_is_sealed_with_its_runtime(tee, kind, role):
    label = f"w3/runc-ledger/{tee}/{kind}"
    m, k, t, others = w3.runc_member_with_sandboxes(tee, label, kind=kind, role=role)
    assert ss.validate_member_session_v2(m.session) is m.session
    assert ss.validate_any_member_session(m.session) is m.session
    assert m.session["oci_runtime"] == {
        "config_sha256": None,
        "name": "runc",
        "release": None,
    }
    assert (
        m.session["shape"]["slots_max"]
        == ss.SHAPES_MEMBER_V2[(tee, m.machine)]["slots_max"]
    )
    ledger = _ledger(m)
    assert ledger["state"] == "sealed", ledger
    assert ledger["oci_runtime"] == ss.runc_member_block()
    assert m.entries[0]["record"]["data"]["oci_runtime"] == {
        "config_sha256": None,
        "name": "runc",
    }
    assert [slot["oci_runtime"] for slot in ledger["slots"]] == ["runc"] * 4
    assert [entry["oci_runtime"] for entry in ledger["prepared"]] == ["runc"]
    assert ledger["prepared"][0]["state"] == "taken"
    # K is a v4 session (runc sandbox sessions stay v4) with member v2's reserve.
    session = k["session"]
    assert session["schema"] == ss.SESSION_SCHEMA_V4
    assert ss.validate_session_v4(session) is session
    assert ss.session_member_version(session) == 2
    assert session["resources"]["control_reserve"]["memory_bytes"] == (
        ss.shape_reserved_memory_bytes(tee, m.machine, member_version=2)
    )
    result = ss.check_bundle_v4(session, k["signature"], t.entries)
    assert result["state"] == "complete", result
    answer = ss.cotenants_of(ledger, session, [entry["record"] for entry in t.entries])
    assert answer["complete"] is True, answer
    assert answer["oci_runtime"] == ss.runc_member_block()
    assert [
        (c["sandbox_id"], c["relation"], c["oci_runtime"]) for c in answer["cotenants"]
    ] == [
        (others["a"]["session"]["sandbox_id"], "before", "runc"),
        (others["b"]["session"]["sandbox_id"], "during", "runc"),
    ]


def test_every_runc_member_v2_rule_refuses_its_tamper():
    m, *_ = w3.runc_member_with_sandboxes(label="w3/runc-session-tamper")
    cases = [
        (("oci_runtime", "release"), w3.RELEASE, "no release and no runtime file"),
        (("oci_runtime", "config_sha256"), "0" * 64, "no release and no runtime file"),
        (("oci_runtime", "name"), "crun", "gvisor or runc"),
        (("oci_runtime", "name"), "gvisor", "release"),
        (("oci_runtime", "extra"), 1, "keys"),
        (("shape", "slots_max"), 28, "shape"),
    ]
    for path, value, match in cases:
        session = _tamper(m.session, path, value)
        with pytest.raises(ss.SessionError, match=match):
            ss.validate_any_member_session(session)
        signature = ss.sign_member_session(session, m.boot_key, deterministic=True)
        assert ss.check_member_ledger(session, signature, [])["failure"] == "schema"
    session = copy.deepcopy(m.session)
    session["shape"] = ss.member_shape(
        "tdx", m.machine, scratch_total_bytes=session["shape"]["scratch_total_bytes"]
    )
    with pytest.raises(ss.SessionError, match="shape"):
        ss.validate_member_session_v2(session)
    kinds = [entry["record"]["kind"] for entry in m.entries]
    open_index = kinds.index("slot_open")
    prepare_index = kinds.index("slot_prepare")
    for index, mutate in (
        (0, lambda r: r["data"]["oci_runtime"].update(config_sha256="0" * 64)),
        (0, lambda r: r["data"]["oci_runtime"].update(name="gvisor")),
        (open_index, lambda r: r["data"].update(oci_runtime="gvisor")),
        (open_index, lambda r: r["data"].pop("oci_runtime")),
        (prepare_index, lambda r: r["data"].update(oci_runtime="gvisor")),
        (open_index, lambda r: r.update(schema=ss.MEMBER_RECORD_SCHEMA_V1)),
    ):
        records = _member_record_tamper(m, index, mutate)
        result = ss.check_member_ledger(m.session, m.signature, records)
        assert (result["state"], result["failure"], result["seq"]) == (
            "invalid",
            "schema",
            index,
        ), (index, result)


def test_runc_sessions_bind_to_runc_members_of_their_own_version():
    m, k, t, others = w3.runc_member_with_sandboxes(label="w3/runc-binding")
    ledger = _ledger(m)
    records = [entry["record"] for entry in t.entries]
    assert ss.cotenants_of(ledger, k["session"], records)["complete"] is True
    # The same sandbox with member v1's reserve: a valid v4 session, not its member's version.
    v1_form = copy.deepcopy(k["session"])
    v1_form["resources"] = ss.slot_resources(
        "tdx",
        m.machine,
        "medium",
        cpuset=v1_form["resources"]["cpu"]["cpuset"],
        scratch_total_bytes=v1_form["resources"]["storage"]["scratch_total_bytes"],
    )
    assert ss.validate_session_v4(v1_form) is v1_form
    assert ss.session_member_version(v1_form) == 1
    with pytest.raises(ss.SessionError, match="not its member session version's"):
        ss.cotenants_of(ledger, v1_form, records)
    # A v4 session with member v2's reserve on a member v1 is refused the same way.
    v1_member = v4.Member("w3/runc-binding/v1", "tdx", "direct")
    v2_form = w3.runc_session(v1_member, 0, "small", label="w3/runc-binding/v1/s")
    ledger_open = v1_member.open_slot(v2_form)
    chain = v4.chain(v2_form, ledger_open)
    v4.run_and_close(chain, v1_member.head())
    with pytest.raises(ss.SessionError, match="not its member session version's"):
        ss.cotenants_of(
            _ledger(v1_member),
            v2_form["session"],
            [entry["record"] for entry in chain.entries],
        )
    # A gVisor session on a runc member v2.
    gvisor_member = w3.MemberV2("w3/runc-binding/host", "tdx", runtime="runc")
    gvisor = w3.gvisor_session(gvisor_member, 0, "small", label="w3/runc-binding/g")
    ledger_open = gvisor_member.open_slot(gvisor, oci_runtime="runc")
    chain = w3.chain(gvisor, ledger_open)
    v4.run_and_close(chain, gvisor_member.head())
    with pytest.raises(ss.SessionError, match="not its member's"):
        ss.cotenants_of(
            _ledger(gvisor_member),
            gvisor["session"],
            [entry["record"] for entry in chain.entries],
        )
    # The TD's own slot_open names the member's runtime.
    forged = copy.deepcopy(ledger)
    own = next(
        slot
        for slot in forged["slots"]
        if slot["sandbox_id"] == k["session"]["sandbox_id"]
    )
    own["oci_runtime"] = "gvisor"
    with pytest.raises(ss.SessionError, match="slot_open's oci_runtime"):
        ss.cotenants_of(forged, k["session"], records)


def test_a_runc_session_on_a_member_v2_takes_member_v2s_slot_rules():
    m = w3.MemberV2("w3/runc-rules", "tdx", runtime="runc")
    built = w3.runc_session(m, 0, "small", label="w3/runc-rules/s")
    session = built["session"]
    assert ss.validate_session_v4(session) is session
    last = m.row["slots_max"]  # 17: a member v1's slot index, not a member v2's
    for path, value, match in (
        (
            ("boundary", "slot"),
            ss.slot_block(last, "small"),
            "below the shape's slots_max",
        ),
        (("boundary", "member", "cotenants_at_start"), last, "cotenants_at_start"),
    ):
        tampered = _tamper(session, path, value)
        tampered["posture"]["uid_map"] = tampered["posture"]["gid_map"] = (
            ss.slot_id_map(tampered["boundary"]["slot"]["index"])
        )
        with pytest.raises(ss.SessionError, match=match):
            ss.validate_session_v4(tampered)
        # With member v1's reserve the same slot is a member v1's.
        tampered["resources"]["control_reserve"]["memory_bytes"] = ss.SHAPES_V4[
            ("tdx", m.machine)
        ]["reserved_memory_bytes"]
        assert ss.validate_session_v4(tampered) is tampered
    # MemTotal covers member v2's reserve and the class, not only member v1's.
    app = ss.RUNTIME_POLICIES_V3["small"]["app"]["memory_bytes"]
    need = ss.shape_reserved_memory_bytes("tdx", m.machine, member_version=2) + app
    tampered = copy.deepcopy(session)
    tampered["platform"]["mem_total_bytes"] = need
    assert ss.validate_session_v4(tampered) is tampered
    tampered["platform"]["mem_total_bytes"] = need - 1
    with pytest.raises(ss.SessionError, match="covers the shape's reserved memory"):
        ss.validate_session_v4(tampered)
    result = ss.check_bundle_v4(tampered, w3.resigned(built, tampered)["signature"], [])
    assert result["failure"] == "schema"


# --- gVisor fixes ------------------------------------------------------------------------------


def _self_close(t, accept_reason, outcome_reason, *, decision_summary=True):
    _, rid, caller = t.close_accept(reason=accept_reason, self_close=True)
    if decision_summary:
        t.decision_summary()
    t.summary()
    t.health()
    t.close_outcome(rid, caller, outcome_reason)


@pytest.mark.parametrize(
    "accept,outcome",
    [(ss.GATEWAY_LOST, "monitor_lost"), ("monitor_lost", ss.GATEWAY_LOST)],
    ids=["A-hides-a-lost-gateway", "B-names-a-gateway-never-lost"],
)
def test_f1_a_close_outcome_never_swaps_gateway_lost_and_monitor_lost(accept, outcome):
    built = _variant()
    t = v5.running(built)
    t.decision()
    _self_close(t, accept, outcome)
    result = v5.check(built, v5.entries(t))
    assert (result["state"], result["failure"], result["seq"]) == (
        "invalid",
        "close_grammar",
        len(t.entries) - 1,
    ), result
    assert "changes the reason" in result["detail"]
    for reason in (accept, outcome):
        t = v5.running(built)
        t.decision()
        _self_close(t, reason, reason)
        result = v5.check(built, v5.entries(t))
        assert (result["state"], result["close_reason"]) == ("complete", reason)


def test_f1_a_bootstrap_close_never_becomes_gateway_lost():
    built = _variant()
    t = v5.TranscriptV5(built)
    t.open()
    t.health()
    _self_close(t, "monitor_lost", ss.GATEWAY_LOST, decision_summary=False)
    result = v5.check(built, v5.entries(t))
    assert (result["failure"], result["seq"]) == ("close_grammar", 5), result
    assert "changes the reason" in result["detail"]
    t = v5.TranscriptV5(built)
    t.open()
    t.health()
    _self_close(t, ss.GATEWAY_LOST, ss.GATEWAY_LOST, decision_summary=False)
    result = v5.check(built, v5.entries(t))
    assert (result["failure"], result["seq"]) == ("close_grammar", 2), result
    assert "before the begin outcome" in result["detail"]
    t = v5.TranscriptV5(built)
    t.open()
    t.health()
    _self_close(t, "monitor_lost", "monitor_lost", decision_summary=False)
    assert v5.check(built, v5.entries(t))["state"] == "complete"


def _walk_to_the_outcome(built, accept, outcome):
    t = v5.running(built)
    t.decision()
    _self_close(t, accept, outcome)
    records = [entry["record"] for entry in t.entries]
    walk = ss.sandbox_walk_type(built["session"])(built["session"])
    for record in records[:-1]:
        walk.step(record)
    return walk, records[-1]


def test_f1_the_stored_accept_stays_raw_and_the_outcome_meets_the_rules():
    built = _variant()
    walk, outcome = _walk_to_the_outcome(built, ss.GATEWAY_LOST, ss.GATEWAY_LOST)
    # A paged walk persists the accept as signed.
    assert walk.close_accept["data"]["reason"] == ss.GATEWAY_LOST
    walk.step(outcome)
    assert walk.close_stage == "done"
    assert walk.close_accept["data"]["reason"] == ss.GATEWAY_LOST
    # The outcome is held to gateway_lost's own rules (a state that no longer meets them, as a
    # resumed walk could carry): after a completed begin, a self close.
    walk, outcome = _walk_to_the_outcome(built, ss.GATEWAY_LOST, ss.GATEWAY_LOST)
    walk.begin = "failed"
    with pytest.raises(ss.BundleFailure) as caught:
        walk.step(outcome)
    assert caught.value.failure == "close_grammar"
    assert "before the begin outcome" in caught.value.detail
    walk, outcome = _walk_to_the_outcome(built, ss.GATEWAY_LOST, ss.GATEWAY_LOST)
    with pytest.raises(ss.BundleFailure) as caught:
        walk.step({**outcome, "request_id": f"close:{built['session']['sandbox_id']}"})
    assert caught.value.failure == "close_grammar"
    assert "self close" in caught.value.detail
    # The raw pair is compared before v1's form: a monitor_lost accept never meets a
    # gateway_lost outcome.
    walk, outcome = _walk_to_the_outcome(built, "monitor_lost", ss.GATEWAY_LOST)
    with pytest.raises(ss.BundleFailure) as caught:
        walk.step(outcome)
    assert "changes the reason" in caught.value.detail


def test_f2_no_shape_has_equal_member_v1_and_v2_reserves():
    """A v4 session names its member version by the reserve it signs, so no member v2 reserve may
    equal a member v1 reserve of its TEE.
    """
    for (tee, machine), row in ss.SHAPES_V4.items():
        v2_row = ss.member_shape_row(tee, machine, member_version=2)
        if row["class"] != "shared_vm":
            assert v2_row is row and (tee, machine) not in ss.SHAPES_MEMBER_V2
            continue
        assert v2_row is ss.SHAPES_MEMBER_V2[(tee, machine)]
        same_tee = {
            other["reserved_memory_bytes"]
            for (other_tee, _), other in ss.SHAPES_V4.items()
            if other_tee == tee
        }
        assert v2_row["reserved_memory_bytes"] not in same_tee, (tee, machine)
        assert v2_row["reserved_memory_bytes"] != row["reserved_memory_bytes"]
    ss.member_reserves_distinct(ss.SHAPES_V4, ss.SHAPES_MEMBER_V2)
    for key, row in ss.SHAPES_MEMBER_V2.items():
        for reserve in {r["reserved_memory_bytes"] for r in ss.SHAPES_V4.values()}:
            if not any(
                other["reserved_memory_bytes"] == reserve
                for (tee, _), other in ss.SHAPES_V4.items()
                if tee == key[0]
            ):
                continue
            colliding = {key: {**row, "reserved_memory_bytes": reserve}}
            with pytest.raises(AssertionError, match="ambiguous"):
                ss.member_reserves_distinct(ss.SHAPES_V4, colliding)
    # Each shared shape's sessions name their version: member v1's reserve 1, member v2's 2.
    for tee in TEES:
        v1_member = v4.Member(f"w3/f2/{tee}/v1", tee, "direct")
        v1_session = v4.td_session(
            "console",
            tee,
            label=f"w3/f2/{tee}/v1/s",
            member=v1_member,
            slot=0,
            slot_class="small",
        )["session"]
        v2_member = w3.MemberV2(f"w3/f2/{tee}/v2", tee, runtime="runc")
        v2_session = w3.runc_session(v2_member, 0, "small", label=f"w3/f2/{tee}/v2/s")
        assert ss.session_member_version(v1_session) == 1
        assert ss.session_member_version(v2_session["session"]) == 2
    isolated = v4.td_session("console", "tdx", label="w3/f2/isolated")["session"]
    assert ss.session_member_version(isolated) == 1


def test_f2_the_module_refuses_to_import_with_a_shared_reserve():
    source = Path(ss.__file__).read_text("utf-8")
    old = '("tdx", "c3-standard-8"): (17, 13136560128)'
    assert source.count(old) == 1
    namespace: dict = {"__name__": "sandbox_session_collision"}
    code = compile(
        source.replace(old, '("tdx", "c3-standard-8"): (17, 8992587776)'),
        "sandbox_session_collision",
        "exec",
    )
    with pytest.raises(AssertionError, match="tdx c3-standard-8"):
        exec(
            code, namespace
        )  # noqa: S102 - the module's own source, one table value changed


def test_f3_session_lifetime_end():
    runner = {
        "issued_at": ss.wall_time(v1.ISSUED_AT),
        "lifetime_max_seconds": 86400,
    }
    assert ss.session_lifetime_end(runner) == v1.ISSUED_AT + timedelta(seconds=86400)
    for bad in (
        {},
        {**runner, "issued_at": "yesterday"},
        {**runner, "lifetime_max_seconds": 0},
    ):
        with pytest.raises(ss.SessionError):
            ss.session_lifetime_end(bad)


FD_PARKING_NAMES = [
    "gvisor-bin/fd-parking",
    "gvisor-bin/runsc-fd-parking.bak",
    "gvisor-bin/RUNSC-FD-PARKING",
    "runsc-fd-parking",
    "gvisor-bin/runsc-fd-parking",
]
OTHER_BINARIES = [
    ("a .bak copy", {"gvisor-bin/gvisor_sentry.bak": "0" * 64}, ()),
    ("a name in another case", {"gvisor-bin/GVISOR_SENTRY": "0" * 64}, ()),
    ("the containerd shim", {"containerd-shim-runsc-v1": "0" * 64}, ()),
    ("a sidecar missing", {}, ("gvisor-bin/runsc-netgofer",)),
    ("runsc missing", {}, ("runsc",)),
    (
        "a sidecar renamed",
        {"gvisor-bin/netgofer": "0" * 64},
        ("gvisor-bin/runsc-netgofer",),
    ),
]


def _with_binaries(added, removed=()):
    binaries = {
        name: value
        for name, value in w3.RUNTIME_DOCUMENT["binaries"].items()
        if name not in removed
    }
    binaries.update(added)
    document = copy.deepcopy(w3.RUNTIME_DOCUMENT)
    document["binaries"] = binaries
    entry = ss.gvisor_provenance_entry(w3.RUNTIME_FILE)
    entry["binaries"] = dict(binaries)
    return document, {"gvisor": entry}


@pytest.mark.parametrize("name", FD_PARKING_NAMES)
def test_f4_fd_parking_is_refused_under_any_name(name):
    document, block = _with_binaries({name: "0" * 64})
    with pytest.raises(ss.SessionError, match="never installed"):
        ss.validate_oci_runtime_file(document)
    with pytest.raises(ss.SessionError, match="never installed"):
        ss.check_sandbox_oci_runtimes(block)


@pytest.mark.parametrize(
    "added,removed",
    [(added, removed) for _, added, removed in OTHER_BINARIES],
    ids=[name for name, *_ in OTHER_BINARIES],
)
def test_f4_the_binaries_are_exactly_the_pinned_releases(added, removed):
    assert ss.GVISOR_BINARIES == tuple(sorted(w3.RUNTIME_DOCUMENT["binaries"]))
    document, block = _with_binaries(added, removed)
    with pytest.raises(ss.SessionError, match="exactly the pinned release"):
        ss.validate_oci_runtime_file(document)
    with pytest.raises(ss.SessionError, match="exactly the pinned release"):
        ss.check_sandbox_oci_runtimes(block)


def test_f5_a_sessions_runtime_is_bound_to_the_signed_provenance():
    block = {"gvisor": ss.gvisor_provenance_entry(w3.RUNTIME_FILE)}
    _, built = _member_session()
    session = built["session"]
    assert ss.check_session_oci_runtime(session, block) == "gvisor"
    for name, value in (
        ("release", "release-20261117.0"),
        ("config_sha256", "0" * 64),
        ("binaries_sha256", "0" * 64),
        ("seccomp_oci_sha256", "0" * 64),
        ("seccomp_profile_sha256", "0" * 64),
    ):
        tampered = _tamper(session, ("oci_runtime", name), value)
        with pytest.raises(ss.SessionError, match=f"oci_runtime.{name} is not the"):
            ss.check_session_oci_runtime(tampered, block)
    other = {
        "gvisor": ss.gvisor_provenance_entry(
            w3.runtime_file(release="release-20261117.0")
        )
    }
    with pytest.raises(ss.SessionError, match="not the image's provenance's"):
        ss.check_session_oci_runtime(session, other)
    for empty in (None, {}):
        with pytest.raises(ss.SessionError, match="carries no gvisor entry"):
            ss.check_session_oci_runtime(session, empty)
    with pytest.raises(ss.SessionError):
        ss.check_session_oci_runtime(session, {"gvisor": {"release": RELEASE_BAD}})
    runc = v4.td_session("console", "tdx", label="w3/f5/runc")["session"]
    variant = v5.variant_session("console", label="w3/f5/variant")["session"]
    for plain in (runc, variant):
        assert ss.check_session_oci_runtime(plain, block) == "runc"
        assert ss.check_session_oci_runtime(plain, None) == "runc"
    with pytest.raises(ss.SessionError, match="null for a runc session"):
        ss.check_session_oci_runtime({**runc, "oci_runtime": {"name": "gvisor"}}, None)


RELEASE_BAD = "latest"


def test_f5_a_members_runtime_is_bound_to_the_signed_provenance():
    block = {"gvisor": ss.gvisor_provenance_entry(w3.RUNTIME_FILE)}
    gvisor = w3.MemberV2("w3/f5/gvisor", "tdx")
    assert ss.check_member_oci_runtime(gvisor.session, block) == "gvisor"
    with pytest.raises(ss.SessionError, match="carries no gvisor entry"):
        ss.check_member_oci_runtime(gvisor.session, None)
    other = {
        "gvisor": ss.gvisor_provenance_entry(
            w3.runtime_file(release="release-20261117.0")
        )
    }
    with pytest.raises(ss.SessionError, match="not the image's provenance's"):
        ss.check_member_oci_runtime(gvisor.session, other)
    for name, value in (("release", "release-20261117.0"), ("config_sha256", "0" * 64)):
        tampered = _tamper(gvisor.session, ("oci_runtime", name), value)
        with pytest.raises(ss.SessionError, match=f"oci_runtime.{name} is not the"):
            ss.check_member_oci_runtime(tampered, block)
    runc = w3.MemberV2("w3/f5/runc", "tdx", runtime="runc")
    assert ss.check_member_oci_runtime(runc.session, block) == "runc"
    assert ss.check_member_oci_runtime(runc.session, None) == "runc"
    tampered = _tamper(runc.session, ("oci_runtime", "release"), w3.RELEASE)
    with pytest.raises(ss.SessionError, match="no release and no runtime file"):
        ss.check_member_oci_runtime(tampered, block)
    v1_member = v4.Member("w3/f5/v1", "tdx", "direct")
    assert ss.check_member_oci_runtime(v1_member.session, block) == "runc"
    assert ss.check_member_oci_runtime(v1_member.session, None) == "runc"


def test_f6_beyond_cap_is_the_counted_only_total_below_the_cap():
    built = _variant()
    one = [None]

    def chain(gaps, beyond, *, capped=False):
        t = v5.running(built)
        t.decision()
        one[0] = dict(t.decided[0])
        if capped:
            t.gap(kind="capped", source="supervisor", detail="the 32 MiB capture cap")
        for count in gaps:
            t.gap(kind="counted_only", source="supervisor", count=count)
        _, rid, caller = t.close_accept(caller=t.owner)
        data = t.summary_data(beyond_cap=beyond, extra=[one[0]] * beyond)
        if capped:
            for item in data["ocsf_files"]:
                item["truncated"] = item["source"] == "supervisor"
                if item["truncated"]:
                    item["bytes"] = ss.CAPTURE_EXPORT_MAX_BYTES - 4096
        t.add("openshell_decision_summary", "outcome", data)
        t.summary()
        t.health()
        t.close_outcome(rid, caller, "deleted")
        return v5.check(built, v5.entries(t))

    assert chain([3], 3)["state"] == "complete"
    assert chain([2, 1], 3)["state"] == "complete"
    for gaps, beyond in (([3], 4), ([2, 1], 5), ([1], 2)):
        result = chain(gaps, beyond)
        assert result["failure"] == "schema", result
        assert "more decisions beyond the cap than counted_only" in result["detail"]
    result = chain([3], 2)
    assert result["failure"] == "schema" and "fewer decisions" in result["detail"]
    # A capped capture file counts later lines only: then counted_only bounds it from below.
    assert chain([3], 5, capped=True)["state"] == "complete"
    result = chain([3], 2, capped=True)
    assert result["failure"] == "schema" and "fewer decisions" in result["detail"]


def test_f9_hooks_sha256_lists_the_three_hook_digests():
    from chutes_sandbox.openshell import configs

    built = v5.variant_session("console", label="w3/f9")
    session = built["session"]
    shell = session["openshell"]
    keys = ("hook_json_sha256", "hook_config_sha256", "hook_program_sha256")
    assert shell["hooks_sha256"] == ss.openshell_hooks_sha256(*(shell[k] for k in keys))
    listing = json.loads(ss.openshell_hooks_list(*(shell[k] for k in keys)))
    assert listing == [
        {"name": "chutes-openshell-masks.json", "sha256": shell["hook_json_sha256"]},
        {"name": "hook-config.json", "sha256": shell["hook_config_sha256"]},
        {"name": "hook.py", "sha256": shell["hook_program_sha256"]},
    ]
    # The producer's list (the image's ``configs.hooks_sha256`` over the files) is the same.
    files = {
        "chutes-openshell-masks.json": b"json",
        "hook-config.json": b"config",
        "hook.py": b"program",
    }
    assert configs.hooks_sha256(files) == ss.openshell_hooks_sha256(
        ss.sha256_hex(b"json"), ss.sha256_hex(b"config"), ss.sha256_hex(b"program")
    )
    for name in keys + ("hooks_sha256",):
        tampered = _tamper(session, ("openshell", name), "0" * 64)
        with pytest.raises(ss.SessionError, match="hooks_sha256 lists"):
            ss.validate_session_v5(tampered)
        assert v5.check(v5.resigned(built, tampered), [])["failure"] == "schema"
    swapped = copy.deepcopy(session)
    swapped["openshell"]["hook_json_sha256"] = shell["hook_config_sha256"]
    swapped["openshell"]["hook_config_sha256"] = shell["hook_json_sha256"]
    with pytest.raises(ss.SessionError, match="hooks_sha256 lists"):
        ss.validate_session_v5(swapped)


# A capped capture file reached its cap ----------------------------------

NEAR_CAP = ss.CAPTURE_EXPORT_MAX_BYTES - ss.CAPTURE_LINE_MAX_BYTES + 1


def test_the_capture_line_bound_is_sandboxds():
    """A stored line is at most sandboxd's pending line plus one read (and its LF), and the
    capture file's cap is the export's: a genuine cap lands within that of 32 MiB."""
    from chutes_sandbox.openshell import capture

    assert (
        ss.CAPTURE_LINE_MAX_BYTES == capture.MAX_PENDING_LINE + capture.READ_CHUNK + 1
    )
    assert ss.CAPTURE_LINE_MAX_BYTES == 2 * 1024**2 + 1
    assert capture.CaptureFile.cap == ss.CAPTURE_EXPORT_MAX_BYTES


def _capped_summary(
    *, size, truncated=True, gap=True, counted_only=0, beyond=50, source="gateway"
):
    built = _variant()
    t = v5.running(built)
    t.decision()
    if gap:
        t.gap(kind="capped", source=source, detail="the 32 MiB capture cap")
    if counted_only:
        t.gap(kind="counted_only", source="supervisor", count=counted_only)
    _, rid, caller = t.close_accept(caller=t.owner)
    data = t.summary_data(beyond_cap=beyond, extra=[dict(t.decided[0])] * beyond)
    for item in data["ocsf_files"]:
        if item["source"] == source:
            item["truncated"], item["bytes"] = truncated, size
    summary_seq = len(t.entries)
    t.add("openshell_decision_summary", "outcome", data)
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    return v5.check(built, v5.entries(t)), summary_seq


def test_counts_beyond_a_capped_capture_are_refused():
    """One ``capped`` gap and a 4 KiB capture file marked truncated no longer admit counts
    beyond the cap (with or without a ``counted_only`` gap)."""
    for counted_only in (0, 1):
        result, seq = _capped_summary(size=4096, counted_only=counted_only)
        assert (result["state"], result["failure"], result["seq"]) == (
            "invalid",
            "schema",
            seq,
        ), result
        assert "truncated capture file holds more" in result["detail"]
    # Without the capped gap, or with the small file unmarked, it is refused as before.
    result, _ = _capped_summary(size=4096, gap=False, truncated=False)
    assert result["failure"] == "schema" and "cap not reached" in result["detail"]
    result, _ = _capped_summary(size=4096, truncated=False)
    assert result["failure"] == "schema" and "not truncated" in result["detail"]


@pytest.mark.parametrize("source", ss.OCSF_SOURCES)
def test_a_genuine_cap_passes_and_its_bounds_hold(source):
    cap = ss.CAPTURE_EXPORT_MAX_BYTES
    for size in (NEAR_CAP, NEAR_CAP + 1, cap - 1, cap):
        result, _ = _capped_summary(size=size, source=source)
        assert result["state"] == "complete", (size, result)
    for size, match in (
        (NEAR_CAP - 1, "truncated capture file holds more"),
        (0, "truncated capture file holds more"),
        (cap + 1, "bytes is capped"),
    ):
        result, seq = _capped_summary(size=size, source=source)
        assert (result["failure"], result["seq"]) == ("schema", seq), (size, result)
        assert match in result["detail"]
    # A capture file not truncated may hold any size up to the cap.
    for size in (0, NEAR_CAP - 1, cap):
        result, _ = _capped_summary(size=size, truncated=False, gap=False, beyond=0)
        assert result["state"] == "complete", (size, result)


# --- a member v2's control reserve --------------------------------------------------

OLD_V2 = {  # the earlier member v2 rows (96 MiB control), now refused
    ("tdx", "c3-standard-8"): (19, 11307843584),
    ("sev-snp", "n2d-standard-32"): (89, 37144756224),
}


def test_member_v2s_control_reserve_and_its_shapes():
    """240 MiB per slot's control reserve on a member v2: the control slice is 4 GiB plus
    slots_max x 240 MiB (TDX 8573157376, SEV-SNP 24679284736), the egress slice slots_max x
    256 MiB, their sum the row's reserve; member v1's control slice keeps 96 MiB a slot.
    """
    base = ss.CONTROL_RESERVE_V3["memory_bytes"]
    expected = {
        ("tdx", "c3-standard-8"): (17, 8573157376, 4563402752, 7113539584),
        ("sev-snp", "n2d-standard-32"): (81, 24679284736, 21743271936, 16374562816),
    }
    for key, (slots, control, egress, v1_control) in expected.items():
        v2_shape = ss.member_shape(*key, scratch_total_bytes=1, member_version=2)
        v1_shape = ss.member_shape(*key, scratch_total_bytes=1)
        assert v2_shape["slots_max"] == slots
        assert v2_shape["control_memory_bytes"] == control == base + slots * 251658240
        assert v2_shape["egress_memory_bytes"] == egress
        assert control + egress == ss.SHAPES_MEMBER_V2[key]["reserved_memory_bytes"]
        assert v1_shape["control_memory_bytes"] == v1_control
        assert v1_shape["slots_max"] == ss.SHAPES_V4[key]["slots_max"]
    # The guard still holds: no member v2 reserve is a member v1 reserve of its TEE.
    ss.member_reserves_distinct(ss.SHAPES_V4, ss.SHAPES_MEMBER_V2)


@pytest.mark.parametrize("tee", TEES)
def test_a_member_v2_claiming_the_earlier_slots_is_refused(tee):
    m = w3.MemberV2(f"w3/32/{tee}", tee, runtime="runc")
    machine = m.machine
    old_slots, old_reserve = OLD_V2[(tee, machine)]
    # A member v2 whose shape claims the earlier slots (19 or 89) and their slices.
    old_shape = dict(m.session["shape"])
    old_shape.update(
        slots_max=old_slots,
        control_memory_bytes=ss.CONTROL_RESERVE_V3["memory_bytes"]
        + old_slots * ss.SLOT_CONTROL_BYTES,
        egress_memory_bytes=old_slots * ss.SLOT_EGRESS_BYTES_V2,
    )
    session = {**copy.deepcopy(m.session), "shape": old_shape}
    with pytest.raises(ss.SessionError, match="shape"):
        ss.validate_member_session_v2(session)
    signature = ss.sign_member_session(session, m.boot_key, deterministic=True)
    assert ss.check_member_ledger(session, signature, [])["failure"] == "schema"
    # Slot indexes past the new slots_max, up to the earlier one, are refused in a member v2 ledger.
    for index in (m.row["slots_max"], old_slots - 1):
        changed = w3.MemberV2(f"w3/32/{tee}/{index}", tee, runtime="runc")
        changed.append("slot_open", _small_open(changed, index, 1))
        result = _ledger(changed)
        assert (result["failure"], result["seq"]) == ("schema", 1), result
        assert "below the shape's slots_max" in result["detail"]
    # A runc v4 session and a gVisor session signing the earlier member v2 reserve are refused.
    runc = w3.runc_session(m, 0, "small", label=f"w3/32/{tee}/runc")["session"]
    gvisor = w3.gvisor_session(
        w3.MemberV2(f"w3/32/{tee}/gvisor", tee), 0, "small", label=f"w3/32/{tee}/g"
    )["session"]
    # (A runc session with that reserve reads as a member v1's and fails v1's resources; a gVisor
    # session is a member v2's and fails v2's.)
    for validate, session, version in (
        (ss.validate_session_v4, runc, 1),
        (ss.validate_session_v5, gvisor, 2),
    ):
        assert validate(session) is session
        changed = copy.deepcopy(session)
        changed["resources"]["control_reserve"]["memory_bytes"] = old_reserve
        assert ss.session_member_version(changed) == version
        with pytest.raises(ss.SessionError, match="resources"):
            validate(changed)


def test_member_v1_is_unchanged():
    """Member v1's rows, control and egress caps, shape and slot counts are unchanged."""
    assert ss.SLOT_CONTROL_BYTES == 100663296 and ss.SLOT_EGRESS_BYTES == 67108864
    for key, (slots, reserve) in {
        ("tdx", "c3-standard-8"): (28, 8992587776),
        ("sev-snp", "n2d-standard-32"): (120, 24427626496),
    }.items():
        row = ss.SHAPES_V4[key]
        assert (row["slots_max"], row["reserved_memory_bytes"]) == (slots, reserve)
        assert ss.member_shape_row(*key) is row
    member = v4.Member("w3/32/v1", "tdx", "direct")
    assert ss.validate_member_session_v1(member.session) is member.session
    assert member.session["shape"] == ss.member_shape(
        "tdx", member.machine, scratch_total_bytes=v4.SCRATCH_TOTAL_V4["tdx"]
    )
    assert ss.admitted_small_slots(member.session) == 22


# --- every v1-v4 document and member v1 ledger verifies as before --------------------------


def test_every_published_v1_to_v4_vector_keeps_its_verdict():
    """The published vectors' expected verdicts, with the module: v1 and v3 transcripts,
    v4 sessions and transcripts, member v1 sessions, the ledger corpus and the co-tenancy cases.
    A v1 ledger's and co-tenant set's results keep v1's keys (no runtime)."""
    session_v1 = json.loads((FIXTURES / "sandbox_session_v1.json").read_text("ascii"))
    sessions_v1 = {item["name"]: item for item in session_v1["sessions"]}
    for vector in session_v1["transcripts"]:
        item = sessions_v1[vector["session"]]
        result = ss.check_bundle(item["session"], item["signature"], vector["records"])
        for key, value in vector["expected"].items():
            assert result[key] == value, (vector["name"], key, result)
    session_v3 = json.loads((FIXTURES / "sandbox_session_v3.json").read_text("ascii"))
    sessions_v3 = {item["name"]: item for item in session_v3["sessions"]}
    for vector in session_v3["transcripts"]:
        item = sessions_v3[vector["session"]]
        result = ss.check_any_bundle(
            item["session"], item["signature"], vector["records"]
        )
        for key, value in vector["expected"].items():
            assert result[key] == value, (vector["name"], key, result)
    assert session_v3["transcripts"]
    session_v4 = json.loads((FIXTURES / "sandbox_session_v4.json").read_text("ascii"))
    sessions_v4 = {item["name"]: item for item in session_v4["sessions"]}
    for item in session_v4["sessions"]:
        assert ss.validate_any_session(item["session"]) is not None
    checked = 0
    for vector in session_v4["transcripts"]:
        item = sessions_v4[vector["session"]]
        result = ss.check_any_bundle(
            item["session"], item["signature"], vector["records"]
        )
        for key, value in vector["expected"].items():
            assert result[key] == value, (vector["name"], key, result)
        assert "oci_runtime" not in result
        checked += 1
    assert checked > 0
    member_v1 = json.loads((FIXTURES / "sandbox_member_v1.json").read_text("ascii"))
    ledger_members = member_v1["ledger_members"]
    ledgers = 0
    for vector in member_v1["ledgers"]:
        member = ledger_members[vector["member"]]
        result = ss.check_member_ledger(
            member["session"], member["signature"], vector["records"]
        )
        for key, value in vector["expected"].items():
            if key in ("slots", "prepared"):
                assert len(result[key]) == len(value), (vector["name"], key)
                for got, want in zip(result[key], value):
                    assert {field: got[field] for field in want} == want, vector["name"]
            else:
                assert result[key] == value, (vector["name"], key, result)
        assert "oci_runtime" not in result
        assert all("oci_runtime" not in slot for slot in result["slots"])
        assert all("oci_runtime" not in entry for entry in result["prepared"])
        ledgers += 1
    assert ledgers == len(member_v1["ledgers"]) > 0
    cases = 0
    for case in member_v1["cotenancy"]:
        member = case["member"]
        ledger = ss.check_member_ledger(
            member["session"], member["signature"], member["records"]
        )
        records = [entry["record"] for entry in case["records"]]
        expected = case["expected"]
        if "error" in expected:
            with pytest.raises(ss.SessionError) as refused:
                ss.cotenants_of(ledger, case["session"], records)
            assert str(refused.value) == expected["error"], case["name"]
        else:
            answer = ss.cotenants_of(ledger, case["session"], records)
            assert answer == expected, case["name"]
            assert "oci_runtime" not in answer
        cases += 1
    assert cases == len(member_v1["cotenancy"]) > 0
    for vector in member_v1["invalid_member_sessions"]:
        with pytest.raises(ss.SessionError):
            ss.validate_any_member_session(vector["session"])

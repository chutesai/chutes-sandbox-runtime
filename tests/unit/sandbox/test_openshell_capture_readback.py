"""The decision-log capture and the posture read-back of both containers."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from chutes_sandbox.errors import ReadbackMismatch
from chutes_sandbox.openshell import capture, readback
from chutes_sandbox_common import sandbox_session as ss

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))
import sandbox_v5_vectors as v5  # noqa: E402

ENDPOINTS = [
    {
        "enforcement": "enforce",
        "host": "api.github.com",
        "ports": [443],
        "rule": "github_ro",
    },
    {
        "enforcement": "audit",
        "host": "registry.npmjs.org",
        "ports": [443],
        "rule": "npm_audit",
    },
    {"enforcement": "l4", "host": "*.example.org", "ports": [22], "rule": "ssh"},
]


def _connect(
    time: int,
    binary="/usr/bin/curl",
    host="api.github.com",
    correlation=None,
    **changes,
) -> dict:
    event = {
        "class_uid": 4001,
        "activity_id": 1,
        "time": time,
        "action_id": 1,
        "disposition_id": 1,
        "message": f"CONNECT_L7 allowed {host}:443",
        "dst_endpoint": {"domain": host, "port": 443},
        "firewall_rule": {"name": "github_ro", "type": "opa"},
        "actor": {"process": {"name": binary, "pid": 7}},
    }
    if correlation:
        event["metadata"] = {"correlation_uid": correlation}
    event.update(changes)
    return event


def _l7(
    time: int, word: str, host="registry.npmjs.org", correlation=None, denied=False
) -> dict:
    return {
        "class_uid": 4002,
        "activity_id": 99 if denied else 1,
        "time": time,
        "action_id": 2 if denied else 1,
        "disposition_id": 2 if denied else 1,
        "message": f"L7_REQUEST {word} PUT {host}:443/-/user/x reason=PUT /-/user/x not permitted by policy",
        "firewall_rule": {"name": "npm_audit", "type": "l7"},
        "http_request": {
            "http_method": "PUT",
            "url": {"hostname": host, "path": "/-/user/x", "port": 443},
        },
        "metadata": {"correlation_uid": correlation} if correlation else {},
    }


def _k8s(stream: str, tag: str, text: bytes) -> bytes:
    return (
        b"2026-11-18T03:54:13.515123456+00:00 "
        + stream.encode()
        + b" "
        + tag.encode()
        + b" "
        + text
        + b"\n"
    )


def _stderr(event: dict) -> bytes:
    return v5.stderr_line(event)


# --- the tail ----------------------------------------------------------------------------------


def test_the_k8s_file_tail_keeps_stderr_joins_partials_and_reports_truncation(tmp_path):
    log = tmp_path / "ctr.log"
    tail = capture.LogTail("supervisor", lambda: log, k8s_file=True)
    assert tail.poll() == ([], [])  # no file yet: nothing, no gap
    line = _stderr(_connect(1))
    log.write_bytes(
        _k8s("stdout", "F", b"ignored")
        + _k8s("stderr", "P", line[:20])
        + _k8s("stderr", "F", line[20:])
        + _k8s("stderr", "F", b"plain text line")
        + b"2026-11-18T03:54:13Z stderr F half"
    )
    lines, gaps = tail.poll()
    assert lines == [line, b"plain text line"] and gaps == []
    with open(log, "ab") as handle:
        handle.write(b" written\n")
    assert tail.poll() == ([b"half written"], [])
    log.write_bytes(
        _k8s("stderr", "F", b"after truncation")
    )  # Podman truncates in place
    lines, gaps = tail.poll()
    assert lines == [b"after truncation"] and [gap.kind for gap in gaps] == [
        "truncated"
    ]
    with open(log, "ab") as handle:
        handle.write(b"no prefix at all\n")
    lines, gaps = tail.poll()
    assert lines == [] and [gap.kind for gap in gaps] == ["parse_error"]


def test_a_new_inode_is_a_truncation_and_a_plain_tail_keeps_every_line(tmp_path):
    log = tmp_path / "gateway.jsonl"
    log.write_bytes(b'{"class_uid": 3002}\n')
    tail = capture.LogTail("gateway", lambda: log, k8s_file=False)
    assert tail.poll()[0] == [b'{"class_uid": 3002}']
    log.unlink()
    log.write_bytes(b'{"class_uid": 3003}\n{"class_uid": 3004}\n')
    lines, gaps = tail.poll()
    assert lines == [b'{"class_uid": 3003}', b'{"class_uid": 3004}']
    assert [gap.kind for gap in gaps] == ["truncated"]


def test_the_capture_file_is_capped_for_the_export(tmp_path):
    file = capture.CaptureFile(tmp_path / "supervisor-stderr.log", "supervisor", cap=10)
    assert file.append(b"12345") is True
    assert file.append(b"123456") is False and file.truncated
    entry = file.entry()
    assert entry == {
        "bytes": 6,
        "name": "supervisor-stderr.log",
        "sha256": file.digest.hexdigest(),
        "source": "supervisor",
        "truncated": True,
    }
    file.close()
    assert (tmp_path / "supervisor-stderr.log").read_bytes() == b"12345\n"


# --- decisions ---------------------------------------------------------------------------------


def _capture(tmp_path, session=None, revisions=None):
    session = session or v5.variant_session("console")["session"]
    revisions = revisions or capture.Revisions(ENDPOINTS, 1000)
    recorder = capture.Recorder(session, revisions)
    supervisor = tmp_path / "ctr.log"
    gateway = tmp_path / "gw.jsonl"
    loads = []
    cap = capture.Capture(
        tmp_path / "capture",
        recorder,
        supervisor_log=lambda: supervisor,
        gateway_log=lambda: gateway,
        on_load=loads.append,
    )
    return session, recorder, cap, supervisor, gateway, loads


def test_decisions_are_completed_labelled_and_valid_records(tmp_path):
    session, recorder, cap, supervisor, gateway, loads = _capture(tmp_path)
    supervisor.write_bytes(
        b"".join(
            _k8s("stderr", "F", _stderr(event))
            for event in (
                _connect(2000, correlation=None),
                _connect(
                    2001,
                    binary="/usr/bin/python3.12",
                    correlation="c-1",
                    host="registry.npmjs.org",
                ),
                _l7(2002, "audit", correlation="c-1"),
                _l7(2003, "deny", denied=True),
                {
                    "class_uid": 5019,
                    "time": 2004,
                    "message": "Policy reloaded successfully [policy_hash:"
                    + "a" * 64
                    + "]",
                },
                {
                    "class_uid": 4001,
                    "activity_id": 5,
                    "time": 2005,
                    "action_id": 2,
                    "message": "Policy DNS refused denied.example.com",
                    "dst_endpoint": {"domain": "denied.example.com"},
                    "status_detail": "policy_dns_ineligible",
                },
                {
                    "class_uid": 4001,
                    "activity_id": 1,
                    "time": 2006,
                    "action_id": 2,
                    "message": "L7 tunnel closed before inspection because policy changed:"
                    " policy generation is stale [captured_generation:1 current_generation:2]",
                    "dst_endpoint": {"domain": "api.github.com", "port": 443},
                },
            )
        )
        + _k8s("stderr", "F", b"2026-11-18T03:54:13Z OCSF-JSON {not json")
    )
    out = cap.poll()
    kinds = [kind for kind, _ in out]
    assert kinds == ["openshell_decision"] * 6 + ["openshell_log_gap"]
    decisions = [data for kind, data in out if kind == "openshell_decision"]
    for data in decisions:
        ss._openshell_decision_ok(data, session, "decision")
    allow, connect, audit, deny, dns, cut = decisions
    assert (allow["decision"], allow["enforcement"], allow["binary_source"]) == (
        "allow",
        "enforce",
        "event",
    )
    assert ss.openshell_enforced_allow(allow)
    # The audit would-deny is "Allowed" in the disposition: the message word labels it.
    assert (audit["decision"], audit["enforcement"]) == ("audit", "audit")
    assert ss.openshell_audit_labelled(audit) and not ss.openshell_enforced_allow(audit)
    assert (audit["binary"], audit["binary_source"]) == (
        "/usr/bin/python3.12",
        "correlated",
    )
    assert deny["decision"] == "deny" and deny["binary_source"] == "unknown"
    assert (dns["protocol"], dns["enforcement"], dns["port"]) == ("dns", None, None)
    assert cut["decision"] == "cut"
    assert loads == [{"policy_hash": "a" * 64, "time_ms": 2004, "version": None}]
    assert out[-1][1]["kind"] == "parse_error"
    summary = recorder.summary(cap.entries(), [])
    ss._openshell_summary_ok(summary, "summary")
    assert summary["recorded"] == 6 and summary["beyond_cap"] == 0
    cap.close()
    assert (tmp_path / "capture" / "supervisor-stderr.log").read_bytes().count(
        b"\n"
    ) == 8


def test_decisions_past_a_capture_files_cap_are_counted_only(tmp_path, monkeypatch):
    """A capped capture file's later lines are counted only: once a source's capture
    file reaches its export cap, its decisions (a relay allow too) are counted in the summary
    and never recorded, so every recorded decision is backed by a line of the exported file
    (the client's check); policy loads past the cap are still read; one ``capped`` gap."""
    built = v5.variant_session("agent")
    session = built["session"]
    relay = v5.RELAY["name"]
    _, recorder, cap, supervisor, gateway, loads = _capture(tmp_path, session=session)
    first = _stderr(_connect(2000, host="pypi.org"))
    cap.files["supervisor"].cap = len(first) + 1  # room for exactly the first line
    later = [
        _stderr(_l7(2001, "deny", host="pypi.org", denied=True)),
        _stderr(_connect(2002, host=relay)),  # a relay allow, outside the 1,000
        b"a plain stderr line",
        _stderr(
            {
                "class_uid": 5019,
                "time": 2003,
                "message": "Policy reloaded successfully [policy_hash:"
                + "a" * 64
                + "]",
            }
        ),
        _stderr(_connect(2004, host="pypi.org")),
    ]
    out = cap.lines("supervisor", [first, *later])
    assert [kind for kind, _ in out] == ["openshell_decision", "openshell_log_gap"]
    assert out[1][1] == {
        "count": 1,
        "detail": "the 32 MiB capture cap",
        "kind": "capped",
        "source": "supervisor",
    }
    assert loads == [{"policy_hash": "a" * 64, "time_ms": 2003, "version": None}]
    # More lines later: still counted only, and no second gap.
    assert cap.lines("supervisor", [_stderr(_connect(2005, host=relay))]) == []
    assert (recorder.recorded, recorder.relay_recorded, recorder.beyond_cap) == (
        1,
        0,
        4,
    )
    cap.close()
    stored = (tmp_path / "capture" / "supervisor-stderr.log").read_bytes()
    backed = {ss.sha256_hex(line) for line in stored.split(b"\n") if line}
    recorded = [data for kind, data in out if kind == "openshell_decision"]
    assert all(data["source_line_sha256"] in backed for data in recorded)
    summary = recorder.summary(cap.entries(), [])
    # The module's capture rules at this test's cap (a truncated file holds more than the cap
    # less one stored line).
    monkeypatch.setattr(ss, "CAPTURE_EXPORT_MAX_BYTES", cap.files["supervisor"].cap)
    ss._openshell_summary_ok(summary, "summary")
    assert summary["beyond_cap"] == 4 and summary["recorded"] == 1
    assert sum(entry["count"] for entry in summary["counts"]) == 5
    assert {(e["host"], e["decision"]): e["count"] for e in summary["counts"]} == {
        ("pypi.org", "allow"): 2,
        ("pypi.org", "deny"): 1,
        (relay, "allow"): 2,
    }
    supervisor_file = next(
        e for e in summary["ocsf_files"] if e["source"] == "supervisor"
    )
    assert supervisor_file["truncated"] is True


def test_the_cap_keeps_denials_past_900_and_relay_allows_outside_it(tmp_path):
    built = v5.variant_session("agent")
    session = built["session"]
    recorder = capture.Recorder(session, capture.Revisions([], 0))
    relay = v5.RELAY["name"]
    allow = {
        "binary": "/usr/bin/curl", "binary_source": "event", "host": "pypi.org", "port": 443,
        "protocol": "tcp", "method": None, "path": None, "engine": "opa", "decision": "allow",
        "policy": "p", "reason": None, "ocsf_time_ms": 1, "correlation_uid": None,
        "source_line_sha256": "0" * 64,
    }  # fmt: skip
    taken = [recorder.take(allow) for _ in range(ss.DECISION_CAP_ANY)]
    assert all(item is not None for item in taken)
    assert recorder.take(allow) is None  # past 900, an allow is counted only
    assert recorder.take({**allow, "decision": "deny"}) is not None
    for _ in range(200):
        recorder.take({**allow, "host": relay, "port": v5.RELAY["port"]})
    assert recorder.relay_recorded == 200
    while recorder.recorded < ss.DECISION_CAP:
        assert recorder.take({**allow, "decision": "deny"}) is not None
    assert recorder.take({**allow, "decision": "deny"}) is None
    summary = recorder.summary(
        [
            {
                "bytes": 0,
                "name": "gateway-ocsf.jsonl",
                "sha256": "0" * 64,
                "source": "gateway",
                "truncated": False,
            },
            {
                "bytes": 0,
                "name": "supervisor-stderr.log",
                "sha256": "0" * 64,
                "source": "supervisor",
                "truncated": False,
            },
        ],
        [],
    )
    ss._openshell_summary_ok(summary, "summary")
    assert summary["recorded"] == ss.DECISION_CAP and summary["beyond_cap"] == 2


def test_revisions_attribute_by_the_supervisors_own_load_time():
    revisions = capture.Revisions(ENDPOINTS, 100)
    assert revisions.at(50)[:2] == (0, False)
    revisions.accept(1, 200)
    assert revisions.at(250)[:2] == (0, True)  # accepted, before its load: the window
    revisions.complete(1, 300, [])
    assert revisions.at(299)[:2] == (0, False)
    assert revisions.at(300)[:2] == (1, False)
    with pytest.raises(ValueError):
        revisions.complete(3, 400, [])
    with pytest.raises(ValueError):
        revisions.complete(2, 250, [])


def test_enforcement_is_the_shared_rule_the_named_rules_then_the_weakest():
    """The decision label is the shared module's ``decision_enforcement``: the named rule's matching
    endpoints when any, else every matching one, the weakest label.
    """
    from chutes_sandbox_common import openshell_policy as op

    assert capture.enforcement_of(ENDPOINTS, "github_ro", "api.github.com", 443) == (
        "enforce"
    )
    assert capture.enforcement_of(ENDPOINTS, None, "git.example.org", 22) == "l4"
    assert capture.enforcement_of(ENDPOINTS, "ssh", "example.org", 22) is None
    assert capture.enforcement_of(ENDPOINTS, "github_ro", "api.github.com", 80) is None
    both = ENDPOINTS + [{**ENDPOINTS[0], "enforcement": "audit", "rule": "x"}]
    # The decision names its rule: that rule's label, never another rule's.
    assert capture.enforcement_of(both, "github_ro", "api.github.com", 443) == "enforce"
    assert capture.enforcement_of(both, "x", "api.github.com", 443) == "audit"
    # No rule (or a rule matching none of them): the weakest, never overclaimed.
    assert capture.enforcement_of(both, None, "api.github.com", 443) == "audit"
    assert capture.enforcement_of(both, "other", "api.github.com", 443) == "audit"
    for rule, host, port in (
        ("github_ro", "api.github.com", 443),
        ("x", "api.github.com", 443),
        (None, "API.GitHub.com", 443),
        ("ssh", "a.example.org", None),
    ):
        assert capture.enforcement_of(both, rule, host, port) == (
            op.decision_enforcement(both, rule, host, port)
        )


def test_the_recorder_labels_a_decision_by_its_named_rule():
    session = v5.variant_session("console")["session"]
    both = ENDPOINTS + [{**ENDPOINTS[0], "enforcement": "audit", "rule": "x"}]
    recorder = capture.Recorder(session, capture.Revisions(both, 0))
    fields = {
        "binary": "/usr/bin/curl",
        "binary_source": "event",
        "correlation_uid": None,
        "decision": "allow",
        "engine": "opa",
        "host": "api.github.com",
        "method": None,
        "ocsf_time_ms": 10,
        "path": None,
        "pid": 7,
        "policy": "github_ro",
        "port": 443,
        "protocol": "tcp",
        "reason": None,
        "source_line_sha256": "0" * 64,
    }
    assert recorder.complete(fields)["enforcement"] == "enforce"
    assert recorder.complete({**fields, "policy": "x"})["enforcement"] == "audit"
    assert recorder.complete({**fields, "policy": None})["enforcement"] == "audit"


def test_summary_counts_fold_past_their_bound_with_exact_totals():
    recorder = capture.Recorder(
        v5.variant_session("console")["session"], capture.Revisions([], 0)
    )
    for index in range(ss.MAX_SUMMARY_COUNTS + 50):
        recorder.counts[
            (f"/bin/b{index}", "h.example.com", None, "allow", "enforce")
        ] = 1
    recorder.recorded = 1000
    recorder.beyond_cap = ss.MAX_SUMMARY_COUNTS + 50 - 1000
    counts = recorder.summary_counts()
    assert len(counts) <= ss.MAX_SUMMARY_COUNTS
    assert sum(entry["count"] for entry in counts) == ss.MAX_SUMMARY_COUNTS + 50


def test_policy_load_events_give_the_hash_and_version():
    assert capture.policy_load(
        {
            "class_uid": 5019,
            "time": 9,
            "message": "Acknowledged initial policy revision as loaded [version:2]",
            "unmapped": {"policy_hash": "b" * 64, "version": 2},
        }
    ) == {"policy_hash": "b" * 64, "time_ms": 9, "version": 2}
    assert capture.policy_load({"class_uid": 4001, "time": 9}) is None
    assert capture.policy_load({"class_uid": 5019, "message": "loaded"}) is None


# --- OpenShell v0.1.10's events ---------------------------------------------------------------------


def test_a_v0_1_10_connect_allow_with_its_process_instance_maps_as_before():
    """v0.1.10 names the process behind a connection (its pid, ``created_time`` and the
    parent's pid) and the engine's label as ``firewall_rule.type`` (``opa`` in a stable build):
    the decision is the same."""
    instance = {
        "process": {
            "created_time": 1794974053000,
            "name": "/usr/bin/curl",
            "parent_process": {"name": "/bin/sh", "pid": 4200},
            "pid": 4242,
        }
    }
    before = ss.openshell_line_decision(
        "supervisor", _stderr(_connect(5, "/usr/bin/curl"))
    )
    after = ss.openshell_line_decision(
        "supervisor", _stderr(_connect(5, "/usr/bin/curl", actor=instance))
    )
    assert before is not None and after is not None
    del before["source_line_sha256"], after["source_line_sha256"]
    assert after == before
    assert after["binary"] == "/usr/bin/curl" and after["engine"] == "opa"


@pytest.mark.parametrize(
    "event",
    [
        # l7/relay.rs build_upstream_http_failure_event: an allowed GET whose upstream failed
        # before a response (the client gets a 502).
        {
            "action_id": 1,
            "activity_id": 3,
            "class_uid": 4002,
            "disposition_id": 1,
            "dst_endpoint": {"domain": "api.github.com", "port": 443},
            "http_request": {"http_method": "GET"},
            "http_response": {"code": 502},
            "message": "HTTP upstream connection closed or failed",
            "status_detail": "upstream_http_transport_failure",
            "time": 7,
            "unmapped": {"request_id": "r-1"},
        },
        # l7/relay.rs emit_idle_upstream_close.
        {
            "action_id": 1,
            "activity_id": 2,
            "class_uid": 4001,
            "disposition_id": 1,
            "dst_endpoint": {"domain": "api.github.com", "port": 443},
            "message": "HTTP upstream sent unsolicited data while idle",
            "time": 7,
        },
        # policy_dns/egress.rs: the IPv6 egress decision and the NAT64 prefixes at start.
        {
            "class_uid": 5019,
            "message": "Policy DNS IPv6 egress disabled (requested auto, route state "
            "no_default_route)",
            "time": 7,
            "unmapped": {"ipv6_egress": False, "requested_mode": "auto"},
        },
        {
            "class_uid": 5019,
            "message": "NAT64 prefixes for SSRF classification: 0 configured, 0 discovered",
            "time": 7,
            "unmapped": {"nat64_discovery_error": "refused"},
        },
        # policy_dns/runtime.rs: the ready event now names the IPv6 egress decision.
        {
            "class_uid": 5019,
            "message": "Policy DNS connected to isolation boundary (IPv6 egress disabled)",
            "time": 7,
            "unmapped": {"ipv6_egress": False},
        },
    ],
)
def test_v0_1_10_events_that_are_no_decision_and_no_policy_load(event):
    assert ss.openshell_line_decision("supervisor", _stderr(event)) is None
    assert capture.policy_load(event) is None


# --- the read-back -----------------------------------------------------------------------------

EGRESS, HOST_NET, HOST_USER, OWN_NET = 4026532387, 4026531840, 4026531837, 4026532999
SECCOMP = {
    "defaultAction": "SCMP_ACT_ERRNO",
    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}],
}


def _expected(**changes) -> readback.Expected:
    values = dict(
        task_manifest_digest="sha256:" + "1" * 64,
        supervisor_image_id="sha256:" + "2" * 64,
        uid=1000,
        gid=1000,
        masks=["/sys/bus/pci", "/sys/kernel/config"],
        tmpfs_masks=["/sys/devices/pci0000:00"],
        workload_limits={
            "memory_bytes": 10737418240,
            "nano_cpus": 3_000_000_000,
            "cpuset": "1-3",
            "pids_limit": 4096,
        },
        supervisor_limits={
            "memory_bytes": 536870912,
            "nano_cpus": 500_000_000,
            "pids_limit": 512,
        },
        egress_netns_inode=EGRESS,
        host_netns_inode=HOST_NET,
        host_userns_inode=HOST_USER,
        seccomp_oci_sha256=readback.canonical_sha256(SECCOMP),
        runtime_binary_sha256=RUNTIME_SHA256,
        relay_ca_sha256=None,
        volume_root=VOLUMES,
        image_working_dir="",
    )
    values.update(changes)
    return readback.Expected(**values)


# The mounts as a debug build read them back: the bind sources by sha256 through ``FILES`` (a
# stand-in for ``bind_file_sha256``), the volumes in the service's store.
VOLUMES = Path("/run/chutes-sandbox/k/openshell-store/volumes")
RUNTIME_SOURCE = (
    "/run/chutes-sandbox/k/openshell/gateway/state/openshell/openshell-sandbox"
)
RELAY_CA_SOURCE = "/run/chutes-sandbox/k/openshell/gateway/relay-ca.pem"
RUNTIME_SHA256 = "6" * 64
RELAY_CA_SHA256 = "7" * 64
FILES = {RUNTIME_SOURCE: RUNTIME_SHA256, RELAY_CA_SOURCE: RELAY_CA_SHA256}


def _volume(name: str, destination: str, rw: bool) -> dict:
    return {
        "Type": "volume",
        "Name": name,
        "Source": str(VOLUMES / name / "_data"),
        "Destination": destination,
        "RW": rw,
    }


def _mounts(side: str, relay: bool = False) -> list:
    if side == "workload":
        return [
            {
                "Type": "bind",
                "Source": RUNTIME_SOURCE,
                "Destination": "/opt/openshell/bin/openshell-sandbox",
                "RW": False,
            },
            _volume("openshell-sandbox-x-channel", "/.openshell/channel", True),
            _volume("openshell-sandbox-x-control", "/.openshell/channel/control", True),
            _volume("openshell-sandbox-x-workspace", "/sandbox", True),
        ]
    mounts = [
        _volume("openshell-sandbox-x-channel", "/.openshell/channel", False),
        _volume("openshell-sandbox-x-control", "/.openshell/channel/control", True),
    ]
    if relay:
        mounts.append(
            {
                "Type": "bind",
                "Source": RELAY_CA_SOURCE,
                "Destination": "/etc/openshell/tls/additional/ca-bundle.pem",
                "RW": False,
            }
        )
    return mounts


def _side(side: str, **changes):
    workload = side == "workload"
    document = {
        "Id": f"{side}-id",
        "Name": f"openshell-{side}",
        "Image": ("3" if workload else "2") * 64,
        "ImageDigest": "sha256:" + "1" * 64 if workload else "sha256:" + "9" * 64,
        "EffectiveCaps": [],
        "AppArmorProfile": "containers-default-0.66.0",
        "HostConfig": {
            "NetworkMode": "none" if workload else "host",
            "Privileged": False,
            "Devices": [],
        },
        "Config": {"Env": ["PATH=/usr/bin"]},
        "Mounts": _mounts(side),
        "State": {"Pid": 4242},
    }
    bundle = {
        "process": {
            "user": {"uid": 1000, "gid": 1000},
            "noNewPrivileges": True,
            "capabilities": {"bounding": []},
        },
        "linux": {
            "seccomp": SECCOMP,
            "maskedPaths": ["/proc/kcore", "/sys/bus/pci", "/sys/kernel/config"],
            "readonlyPaths": ["/proc/sys"],
        },
        "mounts": [
            {
                "destination": "/sys/devices/pci0000:00",
                "type": "tmpfs",
                "options": ["ro"],
            }
        ],
    }
    proc = readback.ProcInfo(
        status={
            **{field: "0000000000000000" for field in readback.CAPABILITY_FIELDS},
            "NoNewPrivs": "1",
            "Seccomp": "2",
        },
        uid_map="0:200000:65536" if workload else "0:0:4294967295",
        gid_map="0:200000:65536" if workload else "0:0:4294967295",
        netns=OWN_NET if workload else EGRESS,
        userns=12345 if workload else HOST_USER,
        cgroup=f"/libpod_parent/libpod-{side}",
        environ=["PATH=/usr/bin"],
    )
    limits = (
        {
            "memory_bytes": 10737418240,
            "memory_swap_bytes": 10737418240,
            "nano_cpus": 3_000_000_000,
            "cpuset": "1-3",
            "pids_limit": 4096,
        }
        if workload
        else {
            "memory_bytes": 536870912,
            "memory_swap_bytes": 536870912,
            "nano_cpus": 500_000_000,
            "cpuset": "",
            "pids_limit": 512,
        }
    )
    for key, value in changes.items():
        target, _, name = key.partition("__")
        {"document": document, "bundle": bundle, "limits": limits}.get(target, {})[
            name
        ] = value
        if target == "proc":
            setattr(proc, name, value)
    return document, bundle, proc, limits


def _problems(side: str, expected=None, **changes) -> list:
    document, bundle, proc, limits = _side(side, **changes)
    fields = readback.projection(document["Name"], document, bundle, proc, limits)
    return readback.check_side(
        side,
        fields,
        document,
        bundle,
        proc,
        expected or _expected(),
        file_sha256=lambda path: FILES.get(str(path)),
    )


def test_the_variant_posture_reads_back_clean_and_into_valid_readbacks():
    for side in ("workload", "supervisor"):
        assert _problems(side) == []
        document, bundle, proc, limits = _side(side)
        fields = readback.finish(
            readback.projection(document["Name"], document, bundle, proc, limits)
        )
        ss._v5_readback_ok(fields, side)
        assert fields["readback_sha256"] == readback.canonical_sha256(
            {k: v for k, v in fields.items() if k != "readback_sha256"}
        )


@pytest.mark.parametrize(
    "side, change, word",
    [
        ("workload", {"document__EffectiveCaps": ["CAP_CHOWN"]}, "capabilities"),
        (
            "workload",
            {
                "proc__status": {
                    **{f: "0000000000000000" for f in readback.CAPABILITY_FIELDS},
                    "CapBnd": "00000000000005fb",
                    "NoNewPrivs": "1",
                    "Seccomp": "2",
                }
            },
            "capabilities",
        ),
        (
            "workload",
            {
                "proc__status": {
                    **{f: "0000000000000000" for f in readback.CAPABILITY_FIELDS},
                    "NoNewPrivs": "0",
                    "Seccomp": "2",
                }
            },
            "no_new_privileges",
        ),
        (
            "supervisor",
            {
                "proc__status": {
                    **{f: "0000000000000000" for f in readback.CAPABILITY_FIELDS},
                    "NoNewPrivs": "1",
                    "Seccomp": "0",
                }
            },
            "seccomp mode",
        ),
        (
            "workload",
            {
                "bundle__linux": {
                    "seccomp": {"defaultAction": "SCMP_ACT_ALLOW"},
                    "maskedPaths": ["/sys/bus/pci", "/sys/kernel/config"],
                }
            },
            "seccomp filter",
        ),
        (
            "workload",
            {
                "document__HostConfig": {
                    "NetworkMode": "host",
                    "Privileged": False,
                    "Devices": [],
                }
            },
            "network",
        ),
        ("workload", {"proc__netns": EGRESS}, "shares the egress"),
        ("workload", {"proc__netns": HOST_NET}, "shares the egress"),
        ("workload", {"proc__uid_map": "0:0:4294967295"}, "id maps"),
        (
            "workload",
            {"bundle__linux": {"seccomp": SECCOMP, "maskedPaths": ["/proc/kcore"]}},
            "masks missing",
        ),
        ("workload", {"bundle__mounts": []}, "tmpfs masks"),
        ("workload", {"limits__cpuset": ""}, "cpuset"),
        ("workload", {"limits__memory_swap_bytes": 0}, "swap"),
        ("workload", {"limits__pids_limit": 2048}, "pids_limit"),
        ("workload", {"document__ImageDigest": "sha256:" + "8" * 64}, "image"),
        ("workload", {"document__AppArmorProfile": "unconfined"}, "AppArmor"),
        (
            "workload",
            {"document__Config": {"Env": ["OPENSHELL_TELEMETRY_ENABLED=true"]}},
            "OPENSHELL_TELEMETRY_ENABLED",
        ),
        (
            "supervisor",
            {"proc__environ": ["OPENSHELL_TELEMETRY_ENABLED=true"]},
            "OPENSHELL_TELEMETRY_ENABLED",
        ),
        ("supervisor", {"proc__netns": OWN_NET}, "not in the egress netns"),
        ("supervisor", {"proc__userns": 77}, "user namespace"),
        ("supervisor", {"document__Image": "4" * 64}, "image"),
        ("supervisor", {"limits__nano_cpus": 2_000_000_000}, "nano_cpus"),
        (
            "supervisor",
            {
                "bundle__process": {
                    "user": {"uid": 0, "gid": 0},
                    "noNewPrivileges": True,
                }
            },
            "user",
        ),
        (
            "workload",
            {
                "document__HostConfig": {
                    "NetworkMode": "none",
                    "Privileged": True,
                    "Devices": [],
                }
            },
            "privileged",
        ),
    ],
)
def test_every_difference_from_the_variant_posture_refuses(side, change, word):
    problems = _problems(side, **change)
    assert any(word in problem for problem in problems), problems


PODMAN_SOCKET = "/run/chutes-sandbox/k/openshell/podman.sock"
GATEWAY_STATE = "/run/chutes-sandbox/k/openshell/gateway"


def _bind(source: str, destination: str, rw: bool = False) -> dict:
    return {"Type": "bind", "Source": source, "Destination": destination, "RW": rw}


def _with(side: str, change) -> list:
    mounts = [dict(mount) for mount in _mounts(side)]
    change(mounts)
    return mounts


@pytest.mark.parametrize("side", ["workload", "supervisor"])
@pytest.mark.parametrize(
    "change",
    [
        # Another bind of anything into either container: the per-sandbox Podman
        # socket, the gateway's state directory (its credential store), even read-only.
        lambda m: m.append(_bind(PODMAN_SOCKET, "/run/podman/podman.sock")),
        lambda m: m.append(_bind(GATEWAY_STATE, "/var/lib/openshell", True)),
        lambda m: m.append(_bind(GATEWAY_STATE, "/var/lib/openshell", False)),
        # A volume beyond the placement's, or a tmpfs.
        lambda m: m.append(_volume("another", "/data", True)),
        lambda m: m.append(
            {"Type": "tmpfs", "Source": "", "Destination": "/x", "RW": True}
        ),
        # A missing mount, or one twice.
        lambda m: m.pop(),
        lambda m: m.append(dict(m[0])),
        # A destination or a read-only flag changed.
        lambda m: m[0].update(Destination=m[0]["Destination"] + "x"),
        lambda m: m[0].update(RW=not m[0]["RW"]),
        lambda m: m[0].update(RW="false"),
        # A volume made a bind of the same destination, or from another store.
        lambda m: m[-1].update(Type="bind", Source=GATEWAY_STATE),
        lambda m: m[-1].update(Source="/var/lib/containers/storage/volumes/v/_data"),
        lambda m: m[-1].update(Name="../x"),
        lambda m: m[-1].update(Name=None),
    ],
)
def test_any_mount_outside_the_placements_set_refuses(side, change):
    problems = _problems(side, document__Mounts=_with(side, change))
    assert any(
        "mount" in problem or "volume" in problem for problem in problems
    ), problems


def test_a_mount_that_is_not_an_object_refuses():
    document = {"Mounts": _mounts("workload") + ["bind"]}
    problems = readback.mount_problems(
        "workload", document, _expected(), lambda path: FILES.get(str(path))
    )
    assert problems and "not an object" in problems[0]
    assert (
        readback.mount_problems(
            "workload",
            {"Mounts": _mounts("workload")},
            _expected(),
            lambda path: FILES.get(str(path)),
        )
        == []
    )


def test_a_bind_whose_source_is_not_the_pinned_file_refuses():
    # The workload's runtime binary from anywhere else (or not a regular file, unreadable).
    def swap(mounts):
        mounts[0]["Source"] = PODMAN_SOCKET

    problems = _problems("workload", document__Mounts=_with("workload", swap))
    assert any("not the pinned file" in problem for problem in problems), problems
    problems = _problems("workload", expected=_expected(runtime_binary_sha256="0" * 64))
    assert any("not the pinned file" in problem for problem in problems), problems


def test_the_relay_ca_bind_is_a_hosted_agents_only_and_its_bundle():
    hosted = _expected(relay_ca_sha256=RELAY_CA_SHA256)
    # A hosted agent's supervisor has the relay CA bundle read-only, and needs it.
    assert (
        _problems(
            "supervisor", expected=hosted, document__Mounts=_mounts("supervisor", True)
        )
        == []
    )
    assert _problems("supervisor", expected=hosted) != []
    # A direct sandbox's supervisor has none.
    assert _problems("supervisor", document__Mounts=_mounts("supervisor", True)) != []
    # Its source is the bundle sandboxd wrote, by sha256.
    other = _expected(relay_ca_sha256="8" * 64)
    problems = _problems(
        "supervisor", expected=other, document__Mounts=_mounts("supervisor", True)
    )
    assert any("not the pinned file" in problem for problem in problems), problems


# The workspace: OpenShell's rule on the task image's WorkingDir --------------------------------

SUPERVISOR_ARGS = [
    "/openshell-supervisor",
    "--workdir",
    "/app",
    "--backend-descriptor-file=/.openshell/supervisor/runtime-descriptor.json",
    "--auth-bundle-file=/.openshell/supervisor/auth.json",
    "--health-socket-path=/run/openshell/supervisor-health.sock",
]


def _workdir_mounts() -> list:
    """A WorkingDir image's workload mounts: the runtime binary and the two channel volumes,
    no workspace volume."""
    return [m for m in _mounts("workload") if m["Destination"] != "/sandbox"]


def _workdir_side(side: str, *, args=None, working_dir="/", mounts=None, **changes):
    """``_problems`` of a side of a sandbox whose image's WorkingDir is ``/app``: the
    workload as the driver makes it (cwd ``/``, no workspace volume), the supervisor with the
    workspace as its ``--workdir``."""
    if side == "workload":
        changes.setdefault(
            "document__Config", {"Env": ["PATH=/usr/bin"], "WorkingDir": working_dir}
        )
        changes.setdefault(
            "document__Mounts", _workdir_mounts() if mounts is None else mounts
        )
    else:
        changes.setdefault(
            "bundle__process",
            {
                "user": {"uid": 1000, "gid": 1000},
                "noNewPrivileges": True,
                "capabilities": {"bounding": []},
                "args": SUPERVISOR_ARGS if args is None else args,
            },
        )
    return _problems(side, expected=_expected(image_working_dir="/app"), **changes)


def test_a_working_dir_images_three_workload_mounts_are_accepted():
    """An image whose WorkingDir is its own directory: the workload has the runtime binary
    read-only and the channel and control volumes read-write, and no workspace volume."""
    expected = _expected(image_working_dir="/app")
    assert set(readback.expected_mounts("workload", expected)) == {
        ("bind", "/opt/openshell/bin/openshell-sandbox", False),
        ("volume", "/.openshell/channel", True),
        ("volume", "/.openshell/channel/control", True),
    }
    assert (
        readback.mount_problems(
            "workload",
            {"Mounts": _workdir_mounts()},
            expected,
            lambda path: FILES.get(str(path)),
        )
        == []
    )
    assert _workdir_side("workload") == []
    assert _workdir_side("supervisor") == []
    # The supervisor's mounts do not depend on the workspace.
    assert readback.expected_mounts("supervisor", expected) == readback.expected_mounts(
        "supervisor", _expected()
    )


@pytest.mark.parametrize(
    "extra",
    [
        # The managed workspace volume the driver makes for no WorkingDir.
        _volume("openshell-sandbox-x-workspace", "/sandbox", True),
        _volume("openshell-sandbox-x-workspace", "/sandbox", False),
        # A volume over the image's WorkingDir, or anywhere else.
        _volume("openshell-sandbox-x-workspace", "/app", True),
        _volume("another", "/app/data", True),
        _volume("another", "/data", True),
        _bind(RUNTIME_SOURCE, "/app", False),
    ],
)
def test_a_working_dir_image_refuses_a_stray_workspace_or_any_extra_volume(extra):
    problems = _workdir_side("workload", mounts=_workdir_mounts() + [extra])
    assert any("mounts" in problem for problem in problems), problems


@pytest.mark.parametrize("working_dir", ["", "/", "/sandbox", "/sandbox/"])
def test_the_managed_workspace_is_unchanged(working_dir):
    """An image with no WorkingDir, ``/`` or ``/sandbox``: the workspace volume at /sandbox
    is expected as before, and the WorkingDir checks of an image's own workspace do not
    apply."""
    expected = _expected(image_working_dir=working_dir)
    assert readback.expected_mounts("workload", expected) == readback.expected_mounts(
        "workload", _expected()
    )
    assert ("volume", "/sandbox", True) in readback.expected_mounts("workload", expected)
    assert _problems("workload", expected=expected) == []
    assert _problems("supervisor", expected=expected) == []
    # Without its volume the workload refuses.
    problems = _problems(
        "workload", expected=expected, document__Mounts=_workdir_mounts()
    )
    assert any("mounts" in problem for problem in problems), problems
    # The managed case reads neither the workload's working directory nor the supervisor's
    # arguments.
    assert (
        _problems(
            "workload",
            expected=expected,
            document__Config={"Env": ["PATH=/usr/bin"], "WorkingDir": "/elsewhere"},
        )
        == []
    )


@pytest.mark.parametrize(
    "working_dir",
    [
        "/app",  # the image's own WorkingDir, not the driver's
        "/sandbox",
        "",
        None,
    ],
)
def test_a_working_dir_images_workload_runs_in_the_drivers_directory(working_dir):
    """The driver starts the workload in ``/`` (its spec's ``work_dir``) and hands the
    workspace to the supervisor; any other working directory refuses."""
    problems = _workdir_side("workload", working_dir=working_dir)
    assert any("working directory" in problem for problem in problems), problems


@pytest.mark.parametrize(
    "args",
    [
        [a for a in SUPERVISOR_ARGS if a not in ("--workdir", "/app")],
        [a.replace("/app", "/sandbox") for a in SUPERVISOR_ARGS],
        [a.replace("/app", "/app/sub") for a in SUPERVISOR_ARGS],
        SUPERVISOR_ARGS + ["--workdir", "/app"],
        [SUPERVISOR_ARGS[0], "--workdir=/app", *SUPERVISOR_ARGS[3:]],
        SUPERVISOR_ARGS + ["-w", "/tmp"],
        SUPERVISOR_ARGS[:2],
        ["--workdir", "/app"],
        None,
    ],
)
def test_a_working_dir_images_supervisor_must_name_it_as_the_workspace(args):
    """The supervisor's one ``--workdir`` is the image's WorkingDir (the driver's
    ``--workdir <workspace root>``); a missing, other, repeated or respelled one refuses."""
    changes = {}
    if args is None:
        changes["bundle__process"] = {
            "user": {"uid": 1000, "gid": 1000},
            "noNewPrivileges": True,
        }
    problems = _workdir_side("supervisor", args=args, **changes)
    assert any("workspace" in problem for problem in problems), problems


def test_the_workspace_root_is_the_normalized_working_dir():
    assert readback.workspace_root("") == "/sandbox"
    assert readback.workspace_root("/") == "/sandbox"
    assert readback.workspace_root("/app") == "/app"
    assert readback.workspace_root("/app/") == "/app"
    assert readback.workspace_root("/workspace/project") == "/workspace/project"


@pytest.mark.parametrize(
    "working_dir",
    ["app", "//", "/app//x", "/./app", "/app/..", "/app/.", " /app", "/app ",
     "/a\tb", "/a\x7fb", None, 7],
)  # fmt: skip
def test_a_working_dir_the_driver_refuses_is_refused(working_dir):
    with pytest.raises(ReadbackMismatch):
        readback.workspace_root(working_dir)
    with pytest.raises(ReadbackMismatch):
        readback.expected_mounts("workload", _expected(image_working_dir=working_dir))


def test_the_managed_workspace_values_are_openshells():
    """The values for which OpenShell v0.1.10 (commit 152c59d3) gives the workload its
    workspace volume: ``resolve_oci_workspace_root`` maps an empty WorkingDir and ``/`` to
    ``DEFAULT_WORKSPACE_ROOT``, ``/sandbox`` (crates/openshell-core/src/driver_mounts.rs:32
    and :108-111), and the Podman driver makes the volume only for that root
    (crates/openshell-driver-podman/src/container.rs:289-299, ``uses_managed_workspace`` and
    ``managed_workspace_volume``). The driver's own test lists the same values, ``/sandbox/``
    among them, and no volume for ``/workspace/project`` (container.rs:2292-2306)."""
    assert readback.WORKSPACE_DESTINATION == "/sandbox"
    for working_dir in ("", "/", "/sandbox", "/sandbox/"):
        assert readback.managed_workspace(working_dir), working_dir
    for working_dir in ("/workspace/project", "/app", "/sandbox2", "/sandbox/app", "/srv"):
        assert not readback.managed_workspace(working_dir), working_dir


def test_a_bind_source_is_hashed_only_as_a_regular_file(tmp_path):
    binary = tmp_path / "openshell-sandbox"
    binary.write_bytes(b"the runtime binary")
    assert readback.bind_file_sha256(binary) == ss.sha256_hex(b"the runtime binary")
    link = tmp_path / "link"
    link.symlink_to(binary)
    assert readback.bind_file_sha256(link) == ss.sha256_hex(b"the runtime binary")
    assert readback.bind_file_sha256(tmp_path) is None
    assert readback.bind_file_sha256(tmp_path / "absent") is None
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert readback.bind_file_sha256(fifo) is None  # never blocks on a pipe


def test_the_cgroup_limits_are_read_as_the_kernel_enforces_them(tmp_path):
    base = tmp_path / "libpod_parent" / "libpod-x"
    base.mkdir(parents=True)
    for name, value in {
        "memory.max": "1024",
        "memory.swap.max": "0",
        "cpu.max": "300000 100000",
        "cpuset.cpus": "1-3",
        "pids.max": "4096",
    }.items():
        (base / name).write_text(value + "\n")
    assert readback.read_limits("/libpod_parent/libpod-x", tmp_path) == {
        "cpuset": "1-3",
        "memory_bytes": 1024,
        "memory_swap_bytes": 1024,
        "nano_cpus": 3_000_000_000,
        "pids_limit": 4096,
    }
    (base / "memory.max").write_text("max\n")
    assert (
        readback.read_limits("/libpod_parent/libpod-x", tmp_path)["memory_bytes"] == 0
    )
    with pytest.raises(ReadbackMismatch):
        readback.read_limits("relative", tmp_path)


def test_proc_reading_and_capability_names(tmp_path):
    assert readback.capability_names("00000000000005fb")[:3] == [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
    ]
    assert readback.capability_names("0000000000000000") == []
    assert readback.id_map("         0     200000      65536\n") == "0:200000:65536"
    pid = tmp_path / "77"
    (pid / "ns").mkdir(parents=True)
    (pid / "status").write_text(
        "Name:\tx\nNoNewPrivs:\t1\nSeccomp:\t2\nCapBnd:\t0000000000000000\n"
    )
    (pid / "cgroup").write_text("0::/libpod_parent/libpod-x\n")
    (pid / "environ").write_bytes(b"A=1\0B=2\0")
    (pid / "uid_map").write_text("0 200000 65536\n")
    (pid / "gid_map").write_text("0 200000 65536\n")
    (pid / "ns" / "net").write_text("")
    (pid / "ns" / "user").write_text("")
    info = readback.read_proc(77, tmp_path)
    assert (info.cgroup, info.environ, info.uid_map) == (
        "/libpod_parent/libpod-x",
        ["A=1", "B=2"],
        "0:200000:65536",
    )
    assert info.netns == os.stat(pid / "ns" / "net").st_ino
    with pytest.raises(ReadbackMismatch):
        readback.read_proc(78, tmp_path)


class FakeService:
    """The sandbox's Podman service as the read-back asks it."""

    def __init__(self, rows, documents):
        self.rows, self.documents, self.calls = rows, documents, []

    async def run(self, *arguments, timeout=None):
        self.calls.append(arguments)

        class Result:
            rc = 0
            stderr = b""

        result = Result()
        if arguments[0] == "ps":
            result.stdout = json.dumps(self.rows).encode()
        elif arguments[:2] == ("container", "inspect"):
            result.stdout = json.dumps([self.documents[arguments[2]]]).encode()
        return result


def test_the_driver_containers_are_found_by_their_labels():
    rows = [
        {"Id": "w", "Labels": {readback.ROLE_LABEL: "sandbox"}},
        {"Id": "s", "Labels": {readback.ROLE_LABEL: "supervisor"}},
    ]
    assert asyncio.run(readback.containers(FakeService(rows, {}), "uuid")) == {
        "workload": "w",
        "supervisor": "s",
    }
    for bad in (
        rows[:1],
        rows + [{"Id": "x", "Labels": {readback.ROLE_LABEL: "sandbox"}}],
        rows + [{"Id": "y", "Labels": {}}],
    ):
        with pytest.raises(ReadbackMismatch):
            asyncio.run(readback.containers(FakeService(bad, {}), "uuid"))

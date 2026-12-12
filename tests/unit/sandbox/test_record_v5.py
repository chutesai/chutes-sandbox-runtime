"""The OpenShell variant's record v5, ``check_bundle_v5``'s order rules and the
OCSF decision mapping with its audit labels.

Each chain is written record by record by ``sandbox_v5_vectors.TranscriptV5`` and signed, so a
defect is the one the test names. Function-based tests only.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
FIXTURES = REPO / "tests" / "fixtures"
for _root in (REPO / "src" / "chutes-sandbox-common", FIXTURES):
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))

import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

DIRECT = v5.variant_session("console")
HOSTED = v5.variant_session("agent")
RELAY_HOST = {"host": v5.RELAY["name"], "port": v5.RELAY["port"], "relay": True}


def verdict(t: v5.TranscriptV5) -> dict:
    return v5.check(t.built, v5.entries(t))


def assert_invalid(t: v5.TranscriptV5, failure: str, match: str | None = None) -> dict:
    result = verdict(t)
    assert result["state"] == "invalid", result
    assert result["failure"] == failure, result
    assert result["openshell"] is None
    if match is not None:
        assert match in result["detail"], result
    return result


# --- complete chains -----------------------------------------------------------------------------


def test_a_direct_chain_is_complete_and_reports_the_variant():
    t = v5.direct_chain(DIRECT)
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["close_reason"] == "deleted"
    shell = result["openshell"]
    assert shell["ready_seq"] == 4
    assert shell["revision"] == 1
    assert [item["revision"] for item in shell["revisions"]] == [1]
    assert shell["decisions"] == {
        "recorded": 4,
        "relay_recorded": 0,
        "audit_labelled": 1,
        "enforced_allows": 2,
        "denials": 1,
        "cuts": 0,
    }
    assert shell["log_gaps"] == 1
    assert shell["credentials"][0]["installed"] == ["echo", "github"]
    assert shell["grade_handoff"] is None
    assert ss.check_any_bundle(DIRECT["session"], DIRECT["signature"], t.entries) == (
        result
    )


def test_a_hosted_chain_hands_off_to_the_grader():
    t = v5.hosted_chain(HOSTED)
    result = verdict(t)
    assert result["state"] == "complete", result
    shell = result["openshell"]
    assert shell["decisions"]["relay_recorded"] == 2
    assert shell["decisions"]["recorded"] == 1
    assert shell["grade_handoff"]["status"] == "completed"
    ops = [entry["record"]["op"] for entry in t.entries]
    handoff = ops.index("grade_handoff")
    assert ops[handoff : handoff + 4] == [
        "grade_handoff",
        "grade_handoff",
        "openshell_decision_summary",
        "egress_summary",
    ]
    assert ops[handoff - 1] == "egress_advance" and ops[handoff + 4] == "egress_advance"


def test_every_record_is_v5_and_refused_as_v4():
    for t in (v5.direct_chain(DIRECT), v5.hosted_chain(HOSTED)):
        for entry in t.entries:
            record = entry["record"]
            assert ss.validate_record_v5(record, session=t.session, mode="full")
            assert ss.validate_record_v5(record, session=t.session, mode="intake")
            with pytest.raises(ss.SessionError):
                ss.validate_record_v4(record, session=t.session, mode="full")


def test_each_prefix_of_a_complete_chain_is_incomplete_or_complete():
    t = v5.direct_chain(DIRECT)
    records = v5.entries(t)
    for end in range(1, len(records)):
        result = v5.check(DIRECT, records[:end])
        assert result["state"] == "incomplete", (end, result)
    t = v5.hosted_chain(HOSTED)
    records = v5.entries(t)
    for end in range(1, len(records)):
        assert v5.check(HOSTED, records[:end])["state"] == "incomplete", end


def test_a_bootstrap_close_has_no_variant_records():
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.health()
    _, rid, caller = t.close_accept(reason="deleted", caller="password")
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["openshell"]["ready_seq"] is None


# --- openshell_ready -----------------------------------------------------------------------------


def test_a_completed_begin_without_openshell_ready_is_refused():
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.health()
    t.begin()
    t.close(summary=False)
    assert_invalid(t, "schema", "records openshell_ready")


def test_openshell_ready_comes_once_before_any_operation():
    t = v5.running(DIRECT)
    t.ready()
    assert_invalid(t, "schema", "a second openshell_ready")
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.health()
    t.begin()
    t.exec_accept()
    assert_invalid(t, "schema", "before openshell_ready")
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.health()
    t.begin()
    t.decision()
    assert_invalid(t, "schema", "before openshell_ready")
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.ready()
    assert_invalid(t, "bootstrap_boundary")


def test_openshell_ready_is_not_after_the_close_accept():
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.health()
    t.begin()
    t.close_accept(reason="deleted", caller="password")
    t.ready()
    assert_invalid(t, "schema", "after the close accept")


@pytest.mark.parametrize(
    "change",
    [
        {"probe": {"landlock_abi": 8, "qualified": False, "stages": []}},
        {"probe": {"landlock_abi": 0, "qualified": True, "stages": []}},
        {"telemetry": {"checked": True, "enabled": True}},
        {"telemetry": {"checked": False, "enabled": False}},
        {"posture": {"supervisor": "a" * 64, "workload": "b" * 64}},
        {"ocsf_sources": [{"path_kind": "k8s-file-stderr", "source": "supervisor"}]},
        {
            "ocsf_sources": [
                {"path_kind": "k8s-file-stderr", "source": "supervisor"},
                {"path_kind": "gateway-ocsf-file", "source": "gateway"},
            ]
        },
    ],
)
def test_openshell_ready_states_the_sessions_facts(change):
    t = v5.TranscriptV5(DIRECT)
    t.open()
    t.health()
    t.begin()
    t.ready(**change)
    assert_invalid(t, "schema")


def test_openshell_ready_base_is_the_sessions():
    t = v5.TranscriptV5(DIRECT)
    data = t.ready_data()
    for name in ("policy_sha256", "compiled_sha256", "gateway_policy_hash"):
        bad = copy.deepcopy(data)
        bad["base"][name] = v5.digest("other")
        record = {**_any_record(t), "op": "openshell_ready", "data": bad}
        with pytest.raises(ss.SessionError, match=name):
            ss.validate_record_v5(record, session=t.session, mode="full")
    bad = copy.deepcopy(data)
    bad["base"]["audit_endpoints"] = [{**v5.AUDIT_ENDPOINT, "enforcement": "enforce"}]
    with pytest.raises(ss.SessionError, match="audit endpoint"):
        ss.validate_record_v5(
            {**_any_record(t), "op": "openshell_ready", "data": bad},
            session=t.session,
            mode="full",
        )


def _any_record(t: v5.TranscriptV5) -> dict:
    return {
        "schema": ss.RECORD_SCHEMA_V5,
        "sandbox_id": t.session["sandbox_id"],
        "session_sha256": ss.session_sha256(t.session),
        "seq": 5,
        "prev_sha256": "0" * 64,
        "op": "openshell_log_gap",
        "stage": "outcome",
        "request_id": None,
        "caller_kind": None,
        "egress_phase": "agent",
        "egress_revision": 1,
        "candidate_started": True,
        "observer": "sandboxd",
        "mono_start_ns": 1,
        "mono_end_ns": 2,
        "wall_time": "2026-11-18T00:00:00.000000Z",
        "data": {"count": 1, "detail": None, "kind": "restarted", "source": "gateway"},
    }


# --- policy revisions ----------------------------------------------------------------------------


def test_a_failed_revision_leaves_its_number_to_the_next_accept():
    t = v5.running(DIRECT)
    rid = t.policy_accept(1, label="first")
    t.policy_outcome(rid, "failed")
    rid = t.policy_accept(1, label="again")
    t.policy_outcome(rid, version=3)
    rid = t.policy_accept(2, label="second")
    t.policy_outcome(rid, version=5, loaded=t.ocsf_time + 2000)
    t.close()
    result = verdict(t)
    assert result["state"] == "complete", result
    assert [item["revision"] for item in result["openshell"]["revisions"]] == [1, 2]


@pytest.mark.parametrize("revision", [0, 2, 3])
def test_a_revision_is_the_next_one(revision):
    t = v5.running(DIRECT)
    t.policy_accept(revision)
    assert_invalid(t, "schema")


def test_one_revision_is_in_flight_at_a_time():
    t = v5.running(DIRECT)
    t.policy_accept(1, label="a")
    t.policy_accept(2, label="b")
    assert_invalid(t, "schema", "in flight")


def test_the_gateway_version_and_the_load_time_never_go_back():
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.policy_outcome(rid, version=2)
    assert_invalid(t, "schema", "did not advance")
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.policy_outcome(rid, version=3, loaded=5000)
    rid = t.policy_accept(2)
    t.policy_outcome(rid, version=4, loaded=4999)
    assert_invalid(t, "schema", "loaded before")


def test_an_unknown_revision_outcome_is_only_at_close():
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.policy_outcome(rid, "outcome_unknown")
    assert_invalid(t, "schema", "only when the sandbox closes")
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    _, close_rid, caller = t.close_accept(reason="deleted", caller="password")
    t.policy_outcome(rid, "outcome_unknown")
    t.decision_summary()
    t.summary()
    t.health()
    t.close_outcome(close_rid, caller, "deleted")
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["unknown_outcomes"] == 1


def test_a_revision_left_open_at_close_is_unpaired():
    t = v5.running(DIRECT)
    t.policy_accept(1)
    t.close()
    assert_invalid(t, "unpaired_accept")


def test_a_hosted_agent_sandbox_takes_no_revision():
    t = v5.running(HOSTED)
    t.policy_accept(1)
    assert_invalid(t, "schema", "fixed for the trial")


@pytest.mark.parametrize(
    "change",
    [
        {"within_fence": False},
        {"requester": {"caller_kind": "service", "owner": "user-fixture"}},
        {"requester": {"caller_kind": "password", "owner": ""}},
        {"audit_endpoints": [{**v5.AUDIT_ENDPOINT, "enforcement": "enforce"}]},
        {"added": [{**v5.AUDIT_ENDPOINT, "ports": [443, 443]}]},
        {"added": [{**v5.AUDIT_ENDPOINT, "host": "example"}]},
        {"added": [{**v5.AUDIT_ENDPOINT, "host": "a.*.example.com"}]},
        {"added": [{**v5.AUDIT_ENDPOINT, "enforcement": "block"}]},
        {"added": [v5.AUDIT_ENDPOINT, v5.AUDIT_ENDPOINT]},
        {"note_sha256": "x"},
    ],
)
def test_a_revision_accept_is_closed(change):
    t = v5.running(DIRECT)
    t.policy_accept(1, **change)
    assert_invalid(t, "schema")


def test_wildcard_endpoints_are_accepted():
    t = v5.running(DIRECT)
    endpoints = [
        {
            "enforcement": "enforce",
            "host": "**.example.org",
            "ports": [443],
            "rule": "a",
        },
        {"enforcement": "l4", "host": "*.example.org", "ports": [22, 443], "rule": "b"},
    ]
    rid = t.policy_accept(1, added=endpoints)
    t.policy_outcome(rid)
    t.close()
    assert verdict(t)["state"] == "complete"


# --- decisions -----------------------------------------------------------------------------------


def test_a_decision_names_the_revision_loaded_at_its_time():
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.policy_outcome(rid, loaded=t.ocsf_time + 1000)
    t.decision(revision=1)  # 10 ms later, before the load
    t.close()
    assert_invalid(t, "schema", "names revision 1, not 0")
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.policy_outcome(rid, loaded=t.ocsf_time - 1000)
    t.decision(revision=0)  # after the load
    t.close()
    assert_invalid(t, "schema", "names revision 0, not 1")


def test_a_decision_in_a_revision_window_may_name_the_predecessor():
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.decision(revision=0, revision_window=True)
    t.policy_outcome(rid, loaded=t.ocsf_time)
    t.decision(revision=0, revision_window=True, ocsf_time_ms=t.ocsf_time)
    t.close()
    assert verdict(t)["state"] == "complete"


def test_a_decision_under_a_revision_the_chain_has_not_accepted_is_refused():
    t = v5.running(DIRECT)
    t.decision(revision=1)
    assert_invalid(t, "schema", "a revision the chain has not accepted")


def test_a_decision_under_the_revision_in_flight_is_pending_in_a_running_chain():
    t = v5.running(DIRECT)
    t.policy_accept(1)
    t.decision(revision=1)
    assert verdict(t)["state"] == "incomplete"


def test_a_decision_under_a_failed_revision_is_refused():
    t = v5.running(DIRECT)
    rid = t.policy_accept(1)
    t.decision(revision=1)
    t.policy_outcome(rid, "failed")
    t.close()
    assert_invalid(t, "schema", "never loaded")


def test_no_decision_or_gap_follows_the_summary():
    for late in ("decision", "gap"):
        t = v5.running(DIRECT)
        _, rid, caller = t.close_accept(reason="deleted", caller="password")
        t.decision_summary()
        getattr(t, late)()
        assert_invalid(t, "close_grammar", "after the decision summary")


def test_the_decision_cap_keeps_denials_past_900():
    t = v5.running(DIRECT)
    for _ in range(900):
        t.decision()
    for _ in range(100):
        t.decision(decision="deny", enforcement=None, engine=None, policy=None)
    t.close()
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["openshell"]["decisions"]["recorded"] == 1000
    t = v5.running(DIRECT)
    for _ in range(900):
        t.decision()
    t.decision()
    assert_invalid(t, "schema", "past 900")
    t = v5.running(DIRECT)
    for _ in range(1000):
        t.decision(decision="audit", enforcement="audit")
    t.decision(decision="deny", enforcement=None)
    assert_invalid(t, "schema", "more than 1000")


def test_relay_allows_are_outside_the_cap():
    t = v5.running(HOSTED)
    t.credentials()
    for _ in range(1000):
        t.decision(decision="deny", enforcement=None, host="pypi.org")
    for _ in range(50):
        t.decision(**RELAY_HOST)
    t.grading_advance()
    t.close(summary=False)
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["openshell"]["decisions"]["relay_recorded"] == 50
    t = v5.running(HOSTED)
    for _ in range(1000):
        t.decision(decision="deny", enforcement=None, host="pypi.org")
    t.decision(**{**RELAY_HOST, "decision": "deny", "enforcement": None})
    assert_invalid(t, "schema", "more than 1000")


def test_the_relay_flag_is_the_hosted_agents_relay_host():
    for built, change in (
        (DIRECT, {"relay": True}),
        (DIRECT, {**RELAY_HOST}),
        (HOSTED, {**RELAY_HOST, "relay": False}),
        (HOSTED, {"relay": True}),
    ):
        t = v5.running(built)
        t.decision(**change)
        assert_invalid(t, "schema", "relay")


@pytest.mark.parametrize(
    "change",
    [
        {"binary": None},
        {"binary_source": "unknown"},
        {"binary_sha256": "x"},
        {"binary": None, "binary_source": "unknown", "binary_sha256": "a" * 64},
        {"protocol": "http"},
        {"method": "GET"},
        {"protocol": "dns", "port": 443, "decision": "deny"},
        {"protocol": "dns", "port": None, "decision": "allow"},
        {"protocol": "rest", "decision": "cut"},
        {"decision": "block"},
        {"enforcement": "monitor"},
        {"port": 0},
        {"port": 65536},
        {"revision": -1},
        {"revision_window": None},
        {"ocsf_time_ms": None},
        {"source_line_sha256": None},
        {"reason": "x" * 513},
        {"host": "x" * 254},
        {"extra": 1},
    ],
)
def test_a_decision_is_closed(change):
    t = v5.running(DIRECT)
    t.decision(**change)
    assert_invalid(t, "schema")


# --- the summary ---------------------------------------------------------------------------------


def test_a_direct_summary_follows_the_close_accept():
    t = v5.running(DIRECT)
    t.decision_summary()
    assert_invalid(t, "close_grammar", "follows a completed grade handoff")
    t = v5.running(DIRECT)
    t.close(summary=False)
    assert_invalid(t, "close_grammar", "without the decision summary")
    t = v5.running(DIRECT)
    _, rid, caller = t.close_accept(reason="deleted", caller="password")
    t.summary()
    t.decision_summary()
    assert_invalid(t, "close_grammar")


def test_a_second_summary_is_refused():
    t = v5.running(DIRECT)
    t.close_accept(reason="deleted", caller="password")
    t.decision_summary()
    t.decision_summary()
    assert_invalid(t, "close_grammar")


@pytest.mark.parametrize(
    "change",
    [
        {"recorded": 3},
        {"relay_recorded": 1},
        {"beyond_cap": 1},
        {"counts": []},
        {"ocsf_files": []},
    ],
)
def test_the_summary_covers_the_chain(change):
    t = v5.running(DIRECT)
    t.decision()
    t.decision(decision="deny", enforcement=None)
    t.close_accept(reason="deleted", caller="password")
    data = t.summary_data()
    data.update(change)
    t.add("openshell_decision_summary", "outcome", data)
    assert_invalid(t, "schema")


def test_counts_beyond_the_cap_are_allowed_once_900_are_recorded():
    t = v5.running(DIRECT)
    for _ in range(950):
        t.decision(decision="deny", enforcement=None)
    _, rid, caller = t.close_accept(reason="deleted", caller="password")
    extra = [dict(t.decided[0]) for _ in range(30)]
    t.add(
        "openshell_decision_summary",
        "outcome",
        t.summary_data(beyond_cap=30, extra=extra),
    )
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    result = verdict(t)
    assert result["state"] == "complete", result


def _capped_chain(*, gap_source="supervisor", truncated=("supervisor",), beyond=2):
    """A direct chain whose supervisor capture file reached its export cap after one
    decision: the later decisions are counted only, below 900 records."""
    t = v5.running(DIRECT)
    t.decision()
    if gap_source is not None:
        t.gap(kind="capped", source=gap_source, detail="the 32 MiB capture cap")
    _, rid, caller = t.close_accept(reason="deleted", caller="password")
    extra = [dict(t.decided[0], decision="deny", enforcement=None)] * beyond
    data = t.summary_data(beyond_cap=beyond, extra=extra)
    for item in data["ocsf_files"]:
        item["truncated"] = item["source"] in truncated
        if item["truncated"]:
            # A file at its cap, within one stored line of it.
            item["bytes"] = ss.CAPTURE_EXPORT_MAX_BYTES - 4096
    t.add("openshell_decision_summary", "outcome", data)
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    return t


def test_counts_beyond_the_cap_before_900_need_a_capped_capture_file():
    """A capture file at its export cap (``capped``) leaves later lines counted
    only, so the summary may count decisions beyond the cap before 900 are recorded, and only
    then: a decision source's ``capped`` gap in the chain and that file truncated."""
    result = verdict(_capped_chain())
    assert result["state"] == "complete", result
    assert result["openshell"]["decisions"]["recorded"] == 1
    gateway = verdict(_capped_chain(gap_source="gateway", truncated=("gateway",)))
    assert gateway["state"] == "complete", gateway
    # No capped gap, or only the OTLP sink's (no decision source): refused as before.
    assert_invalid(_capped_chain(gap_source=None), "schema", "cap not reached")
    assert_invalid(_capped_chain(gap_source="otlp"), "schema", "cap not reached")
    # Another kind of gap does not admit counts beyond the cap.
    t = v5.running(DIRECT)
    t.decision()
    t.gap(kind="truncated", source="supervisor")
    t.close_accept(reason="deleted", caller="password")
    data = t.summary_data(beyond_cap=1, extra=[dict(t.decided[0])])
    t.add("openshell_decision_summary", "outcome", data)
    assert_invalid(t, "schema", "cap not reached")


def test_a_capped_capture_file_is_truncated_in_the_summary():
    assert_invalid(_capped_chain(truncated=()), "schema", "not truncated")
    assert_invalid(
        _capped_chain(gap_source="gateway", truncated=("supervisor",)),
        "schema",
        "not truncated",
    )
    # Even with nothing counted beyond the cap.
    assert_invalid(_capped_chain(truncated=(), beyond=0), "schema", "not truncated")
    assert verdict(_capped_chain(beyond=0))["state"] == "complete"


@pytest.mark.parametrize(
    "path,value",
    [
        ("ocsf_files.0.name", "supervisor-stderr.log"),
        ("ocsf_files.1.bytes", 32 * 1024**2 + 1),
        ("otlp_files.0.bytes", 32 * 1024**2 + 1),
        ("otlp_files.0.name", "../x"),
        ("counts.0.count", 0),
        ("recorded", 1001),
    ],
)
def test_the_summary_is_closed(path, value):
    t = v5.running(DIRECT)
    t.decision()
    t.close_accept(reason="deleted", caller="password")
    data = t.summary_data()
    node = data
    parts = path.split(".")
    for part in parts[:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    key = parts[-1]
    if isinstance(node, list):
        node[int(key)] = value
    else:
        node[key] = value
    t.add("openshell_decision_summary", "outcome", data)
    assert_invalid(t, "schema")


def test_unsorted_summary_counts_are_refused():
    t = v5.running(DIRECT)
    t.decision()
    t.decision(decision="deny", enforcement=None)
    t.close_accept(reason="deleted", caller="password")
    data = t.summary_data()
    data["counts"] = data["counts"][::-1]
    t.add("openshell_decision_summary", "outcome", data)
    assert_invalid(t, "schema", "sorted")


# --- credentials ---------------------------------------------------------------------------------


def test_a_failed_release_names_its_refusal():
    t = v5.running(DIRECT)
    t.credentials(status="failed")
    t.close()
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["openshell"]["credentials"][0]["status"] == "failed"
    for change in (
        {"refusal": "bogus"},
        {"refusal": None},
        {"error_code": "invalid_request", "refusal": "decrypt"},
    ):
        t = v5.running(DIRECT)
        t.credentials(status="failed", **change)
        assert_invalid(t, "schema")


@pytest.mark.parametrize(
    "change",
    [
        {"installed": ["echo"]},
        {"installed": []},
        {"installed": ["echo", "github", "other"]},
        {"error_code": "credential_release_refused"},
    ],
)
def test_a_completed_release_installs_the_accepts_providers(change):
    t = v5.running(DIRECT)
    t.credentials(**change)
    assert_invalid(t, "schema")


def test_a_release_names_the_sessions_key_and_providers():
    t = v5.running(DIRECT)
    rid = v5.key_id("cred")
    t.add(
        "openshell_credentials",
        "accept",
        {
            "envelope_sha256": v5.digest("e"),
            "providers": ["echo"],
            "recipient_x25519": "a" * 64,
            "replace": False,
        },
        request_id=rid,
        caller_kind="password",
    )
    assert_invalid(t, "schema", "key-release key")
    t = v5.running(DIRECT)
    t.credentials(providers=["other"])
    assert_invalid(t, "schema", "the session's")
    t = v5.running(HOSTED)
    t.credentials(providers=["echo"])
    assert_invalid(t, "schema")


def test_a_release_is_the_owners():
    t = v5.running(DIRECT)
    rid = v5.key_id("svc")
    t.add(
        "openshell_credentials",
        "accept",
        {
            "envelope_sha256": v5.digest("e"),
            "providers": ["echo"],
            "recipient_x25519": DIRECT["session"]["keys"]["key_release_x25519"],
            "replace": False,
        },
        request_id=rid,
        caller_kind="service",
    )
    assert_invalid(t, "caller_kind")
    t = v5.running(DIRECT)
    t.add(
        "openshell_credentials",
        "accept",
        {
            "envelope_sha256": v5.digest("e"),
            "providers": ["echo"],
            "recipient_x25519": DIRECT["session"]["keys"]["key_release_x25519"],
            "replace": False,
        },
        request_id="credentials:1",
        caller_kind="password",
    )
    assert_invalid(t, "schema", "request_id")


# --- the grade handoff ---------------------------------------------------------------------------


def test_a_failed_handoff_refuses_the_advance():
    t = v5.running(HOSTED)
    t.grading_advance("failed")
    t.close()
    result = verdict(t)
    assert result["state"] == "complete", result
    assert result["openshell"]["grade_handoff"]["status"] == "failed"


def test_an_advance_to_grading_needs_a_completed_handoff_and_the_summary():
    t = v5.running(HOSTED)
    t.grading_advance(None, outcome="completed")
    assert_invalid(t, "schema", "without a completed handoff")
    t = v5.running(HOSTED)
    t.grading_advance(None)
    t.close()
    assert verdict(t)["state"] == "complete"
    t = v5.running(HOSTED)
    t.grading_advance(summary=False)
    assert_invalid(t, "close_grammar", "before the advance")


def test_a_completed_advance_after_a_failed_handoff_is_refused():
    t = v5.running(HOSTED)
    rid = t.grading_advance("failed", settle=False)
    old = t.phase
    t.summary(old, accepted=0)
    t.phase, t.revision = "grading", t.revision + 1
    t.add(
        "egress_advance",
        "outcome",
        {
            "status": "completed",
            "from": old,
            "to": "grading",
            "revision": t.revision,
            "candidate_started_before": True,
            "candidate_started_after": True,
            "cut_connections": [],
        },
        request_id=rid,
        caller_kind="runner",
    )
    assert_invalid(t, "schema", "without a completed handoff")


def test_a_handoff_is_inside_its_advance():
    t = v5.running(HOSTED)
    rid = v5.key_id("advance-grading")
    t.add(
        "grade_handoff",
        "accept",
        {"workload_container": HOSTED["session"]["posture"]["workload"]["container"]},
        request_id=rid,
        caller_kind="runner",
    )
    assert_invalid(t, "schema", "inside its advance")


def test_the_advance_does_not_settle_before_its_handoff():
    t = v5.running(HOSTED)
    rid = v5.key_id("advance-grading")
    t.add(
        "egress_advance",
        "accept",
        {"from": "agent", "to": "grading", "if_revision": t.revision},
        request_id=rid,
        caller_kind="runner",
    )
    t.add(
        "grade_handoff",
        "accept",
        {"workload_container": HOSTED["session"]["posture"]["workload"]["container"]},
        request_id=rid,
        caller_kind="runner",
    )
    t.add(
        "egress_advance",
        "outcome",
        {"status": "failed", "error_code": "egress_transition_refused"},
        request_id=rid,
        caller_kind="runner",
    )
    assert_invalid(t, "schema", "before its grade handoff")


def test_a_direct_sandbox_has_no_handoff():
    t = v5.running(DIRECT)
    t.add(
        "grade_handoff",
        "accept",
        {"workload_container": DIRECT["session"]["posture"]["workload"]["container"]},
        request_id=v5.key_id("x"),
        caller_kind="password",
    )
    assert_invalid(t, "schema", "only a hosted agent sandbox")


@pytest.mark.parametrize(
    "change",
    [
        {"stopped": ["supervisor", "workload"]},
        {"stopped": ["gateway", "podman", "supervisor", "workload"]},
        {"diff_sha256": None},
        {"image_id": None},
        {"error_code": "grade_handoff_failed"},
        {"status": "outcome_unknown"},
    ],
)
def test_a_completed_handoff_states_what_it_stopped_and_made(change):
    t = v5.running(HOSTED)
    rid = v5.key_id("advance-grading")
    t.add(
        "egress_advance",
        "accept",
        {"from": "agent", "to": "grading", "if_revision": t.revision},
        request_id=rid,
        caller_kind="runner",
    )
    t.add(
        "grade_handoff",
        "accept",
        {"workload_container": HOSTED["session"]["posture"]["workload"]["container"]},
        request_id=rid,
        caller_kind="runner",
    )
    data = t.handoff_data("completed")
    data.update(change)
    t.add("grade_handoff", "outcome", data, request_id=rid, caller_kind="runner")
    assert_invalid(t, "schema")


@pytest.mark.parametrize(
    "change",
    [
        {"user": "1000:1000"},
        {"capabilities": []},
        {"no_new_privileges": False},
        {"privileged": True},
        {"devices": ["/dev/kvm"]},
        {"uid_map": ""},
    ],
)
def test_the_grader_runs_the_standard_root_posture(change):
    t = v5.running(HOSTED)
    rid = v5.key_id("advance-grading")
    t.add(
        "egress_advance",
        "accept",
        {"from": "agent", "to": "grading", "if_revision": t.revision},
        request_id=rid,
        caller_kind="runner",
    )
    t.add(
        "grade_handoff",
        "accept",
        {"workload_container": HOSTED["session"]["posture"]["workload"]["container"]},
        request_id=rid,
        caller_kind="runner",
    )
    data = t.handoff_data("completed")
    data["grader_posture"] = v5.grader_readback(HOSTED["session"], **change)
    t.add("grade_handoff", "outcome", data, request_id=rid, caller_kind="runner")
    assert_invalid(t, "schema")


def test_no_credential_release_after_the_handoff():
    t = v5.running(HOSTED)
    t.grading_advance()
    t.credentials()
    assert_invalid(t, "schema", "after the grade handoff")


# --- exec ----------------------------------------------------------------------------------------


def test_exec_goes_via_openshell_until_the_handoff_and_via_the_grader_after():
    t = v5.running(DIRECT)
    t.exec_accept(exec_id="e2", via="grader")
    assert_invalid(t, "schema", "via openshell")
    t = v5.running(HOSTED)
    t.grading_advance()
    t.exec_accept(exec_id="g1", via="openshell")
    assert_invalid(t, "schema", "via grader")
    t = v5.running(HOSTED)
    t.grading_advance()
    t.via = "grader"
    t.exec_accept(exec_id="g1")
    t.exec_outcome(exec_id="g1", runtime_pid=77)
    assert_invalid(t, "schema", "no OpenShell runtime process")


def test_an_exec_through_openshell_takes_no_user_and_names_its_runtime_pid():
    t = v5.running(DIRECT)
    record = copy.deepcopy(t.entries[5]["record"])
    assert record["op"] == "exec" and record["stage"] == "accept"
    for data in (
        {**record["data"], "user": "root"},
        {k: v for k, v in record["data"].items() if k != "via"},
        {**record["data"], "via": "runtime"},
    ):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v5(
                {**record, "data": data}, session=t.session, mode="full"
            )
    outcome = copy.deepcopy(t.entries[6]["record"])
    for data in (
        {k: v for k, v in outcome["data"].items() if k != "runtime_pid"},
        {**outcome["data"], "runtime_pid": 0},
    ):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v5(
                {**outcome, "data": data}, session=t.session, mode="full"
            )
    assert ss.validate_record_v5(
        {**outcome, "data": {**outcome["data"], "runtime_pid": None}},
        session=t.session,
        mode="full",
    )


# --- other kinds and versions --------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "dropped"},
        {"source": "agent"},
        {"count": 0},
        {"detail": "x" * 513},
    ],
)
def test_a_log_gap_is_closed(change):
    t = v5.running(DIRECT)
    t.gap(**change)
    assert_invalid(t, "schema")


def test_a_variant_chain_has_no_cotenancy_and_no_record_v4():
    t = v5.running(DIRECT)
    t.add("cotenancy", "outcome", {"container_stopped": True, "ledger_head": None})
    assert_invalid(t, "schema", "not a record v5 kind")
    t = v5.running(DIRECT)
    t.add(
        "egress_health",
        "outcome",
        {"restarts": 0, "dot_failures": 0, "fenced": False},
        schema=ss.RECORD_SCHEMA_V4,
    )
    assert_invalid(t, "schema")


def test_variant_events_carry_no_request_and_are_sandboxds():
    t = v5.TranscriptV5(DIRECT)
    record = _any_record(t)
    for change in (
        {"request_id": v5.key_id("x")},
        {"caller_kind": "password"},
        {"observer": "egress"},
        {"stage": "accept"},
    ):
        with pytest.raises(ss.SessionError):
            ss.validate_record_v5({**record, **change}, session=t.session, mode="full")
    other = v5.v4.td_session("console", "tdx", label="session-v5/standard")["session"]
    record = {
        **record,
        "sandbox_id": other["sandbox_id"],
        "session_sha256": ss.session_sha256(other),
    }
    with pytest.raises(ss.SessionError, match="variant session"):
        ss.validate_record_v5(record, session=other, mode="full")


@pytest.mark.parametrize("value", [None, [], "x", {"schema": ss.RECORD_SCHEMA_V5}])
def test_a_malformed_record_v5_is_a_session_error(value):
    with pytest.raises(ss.SessionError):
        ss.validate_record_v5(value, session=DIRECT["session"], mode="full")


def test_a_tampered_record_breaks_the_signature():
    t = v5.direct_chain(DIRECT)
    records = v5.entries(t)
    index = next(
        i for i, e in enumerate(records) if e["record"]["op"] == "openshell_decision"
    )
    records[index]["record"]["data"]["decision"] = "deny"
    result = v5.check(DIRECT, records)
    assert result["state"] == "invalid" and result["failure"] == "signature"


# --- the OCSF mapping and the audit labels -------------------------------------------------------


def _event(**fields) -> dict:
    base = {
        "class_uid": 4001,
        "activity_id": 1,
        "time": 1794974091159,
        "severity_id": 1,
        "metadata": {"version": "1.8.0"},
    }
    base.update(fields)
    return base


CONNECT_ALLOW = _event(
    action_id=1,
    disposition_id=1,
    actor={"process": {"cmd_line": "/dev/null", "name": "/usr/bin/curl", "pid": 0}},
    dst_endpoint={"domain": "api.github.com", "port": 443},
    firewall_rule={"name": "github_ro", "type": "opa"},
    message="CONNECT_L7 allowed api.github.com:443",
)
TRANSPARENT_DENY = _event(
    action_id=2,
    disposition_id=2,
    actor={"process": {"cmd_line": "python3 -c secret", "name": "/usr/bin/python3"}},
    dst_endpoint={"domain": "api.github.com", "ip": "198.18.0.2", "port": 443},
    message="Transparent TCP denied before relay: binary '/usr/bin/python3' not allowed "
    "(ancestors: [], cmdline: [python3 -c secret])",
    status_detail="transparent_tcp_policy_denied",
)
SSRF_DENY = _event(
    action_id=2,
    disposition_id=2,
    dst_endpoint={"ip": "169.254.169.254", "port": 80},
    message="Transparent TCP denied before relay: endpoint 169.254.169.254:80 is not allowed",
    status_detail="transparent_tcp_policy_denied",
)
LAYER7 = {
    "class_uid": 4002,
    "activity_id": 99,
    "time": 1794974091525,
    "dst_endpoint": {"domain": "api.github.com", "port": 443},
    "firewall_rule": {"name": "github_ro", "type": "l7"},
    "metadata": {"correlation_uid": "2684b9dc-22b4-49df-8265-201e90780519"},
}
L7_DENY = {
    **LAYER7,
    "action_id": 2,
    "disposition_id": 2,
    "http_request": {
        "http_method": "POST",
        "url": {"hostname": "api.github.com", "path": "/markdown", "port": 443},
    },
    "message": "L7_REQUEST deny POST api.github.com:443/markdown "
    "reason=POST /markdown not permitted by policy",
}
L7_AUDIT = {
    **LAYER7,
    "action_id": 1,
    "disposition_id": 1,
    "firewall_rule": {"name": "npm_audit", "type": "l7"},
    "http_request": {
        "http_method": "PUT",
        "url": {"hostname": "registry.npmjs.org", "path": "/-/user/x", "port": 443},
    },
    "message": "L7_REQUEST audit PUT registry.npmjs.org:443/-/user/x "
    "reason=PUT /-/user/x not permitted by policy",
}
CREDENTIAL_DENY = {
    **LAYER7,
    "activity_id": 3,
    "action_id": 2,
    "disposition_id": 2,
    "firewall_rule": {"name": "github_ro", "type": "credential-binding"},
    "http_request": {"http_method": "GET"},
    "message": "Credential use denied: credential is not authorized for api.github.com:443",
    "status_detail": "credential_endpoint_mismatch",
}
DNS_DENY = _event(
    activity_id=5,
    action_id=2,
    disposition_id=2,
    dst_endpoint={"domain": "denied.example.com"},
    message="Policy DNS refused a name that is not eligible in the active policy",
    status_detail="policy_dns_ineligible",
)
CUT = _event(
    action_id=2,
    disposition_id=2,
    dst_endpoint={"domain": "echo.example.org", "port": 443},
    message="L7 tunnel closed before inspection because policy changed: policy generation "
    "is stale [captured_generation:1 current_generation:2]",
)


@pytest.mark.parametrize(
    "event,expected",
    [
        (
            CONNECT_ALLOW,
            {
                "binary": "/usr/bin/curl",
                "binary_source": "event",
                "decision": "allow",
                "engine": "opa",
                "host": "api.github.com",
                "method": None,
                "policy": "github_ro",
                "port": 443,
                "protocol": "tcp",
                "reason": None,
            },
        ),
        (
            TRANSPARENT_DENY,
            {
                "binary": "/usr/bin/python3",
                "decision": "deny",
                "engine": None,
                "policy": None,
                "reason": "transparent_tcp_policy_denied",
            },
        ),
        (
            SSRF_DENY,
            {"host": "169.254.169.254", "port": 80, "decision": "deny"},
        ),
        (
            L7_DENY,
            {
                "binary": None,
                "binary_source": "unknown",
                "decision": "deny",
                "method": "POST",
                "path": "/markdown",
                "protocol": "rest",
                "reason": "POST /markdown not permitted by policy",
                "correlation_uid": "2684b9dc-22b4-49df-8265-201e90780519",
            },
        ),
        (
            L7_AUDIT,
            {
                "decision": "audit",
                "host": "registry.npmjs.org",
                "method": "PUT",
                "policy": "npm_audit",
            },
        ),
        (
            CREDENTIAL_DENY,
            {
                "decision": "deny",
                "engine": "credential-binding",
                "method": "GET",
                "path": None,
                "reason": "credential_endpoint_mismatch",
            },
        ),
        (
            DNS_DENY,
            {
                "binary": None,
                "decision": "deny",
                "engine": "policy-dns",
                "host": "denied.example.com",
                "port": None,
                "protocol": "dns",
                "reason": "policy_dns_ineligible",
            },
        ),
        (
            CUT,
            {
                "decision": "cut",
                "protocol": "tcp",
                "reason": "captured_generation:1 current_generation:2",
            },
        ),
    ],
)
def test_each_ocsf_decision_maps_as_evidence_md_says(event, expected):
    fields = ss.openshell_decision_fields(event)
    assert fields is not None
    for name, value in expected.items():
        assert fields[name] == value, (name, fields)
    assert fields["ocsf_time_ms"] == event["time"]
    assert "secret" not in json.dumps(fields)


def test_an_audit_would_deny_is_never_an_allow():
    fields = ss.openshell_decision_fields(L7_AUDIT)
    assert fields["decision"] == "audit"
    assert L7_AUDIT["action_id"] == 1 and L7_AUDIT["disposition_id"] == 1
    for prefix in (
        "L7_REQUEST_TRANSFORMED",
        "GRAPHQL_L7_REQUEST",
        "JSONRPC_L7_REQUEST",
    ):
        message = (
            f"{prefix} audit PUT x"
            if prefix == "L7_REQUEST_TRANSFORMED"
            else f"{prefix} method=x decision=audit"
        )
        fields = ss.openshell_decision_fields({**L7_AUDIT, "message": message})
        assert fields["decision"] == "audit", prefix
        assert fields["protocol"] != "rest"
    # A deny word wins over an allowed disposition.
    fields = ss.openshell_decision_fields(
        {**L7_AUDIT, "message": "L7_REQUEST deny PUT x reason=r"}
    )
    assert fields["decision"] == "deny"


@pytest.mark.parametrize(
    "event",
    [
        {"class_uid": 5019, "activity_id": 1, "time": 1, "message": "Policy reloaded"},
        {"class_uid": 0, "activity_id": 99, "time": 1, "message": "ssh relay open"},
        {"class_uid": 4007, "activity_id": 1, "time": 1, "action_id": 1},
        _event(message="supervisor session established (session_id=x)"),
        {**CONNECT_ALLOW, "action_id": None},
        {**LAYER7, "action_id": 1, "message": "L7_RESPONSE allow GET x"},
        {**CREDENTIAL_DENY, "message": "something else"},
        {"class_uid": 2004, "activity_id": 1, "time": 1, "action_id": 2},
        "not an event",
    ],
)
def test_events_that_are_no_decision_map_to_none(event):
    assert ss.openshell_decision_fields(event) is None


def test_a_decision_without_an_integer_time_is_a_parse_error():
    with pytest.raises(ss.SessionError, match="integer time"):
        ss.openshell_decision_fields({**CONNECT_ALLOW, "time": "now"})


def test_capture_lines_are_read_as_stored():
    line = v5.stderr_line(L7_DENY)
    event = ss.openshell_capture_event("supervisor", line)
    assert event == json.loads(json.dumps(L7_DENY))
    decision = ss.openshell_line_decision("supervisor", line)
    assert decision["source_line_sha256"] == hashlib.sha256(line).hexdigest()
    gateway = json.dumps(L7_DENY).encode()
    assert ss.openshell_capture_event("gateway", gateway) == event
    assert ss.openshell_line_decision("gateway", gateway)["decision"] == "deny"
    plain = b"2026-11-18T03:54:13.481Z WARN proxy: Denied staged transparent connection"
    assert ss.openshell_capture_event("supervisor", plain) is None
    assert ss.openshell_line_decision("supervisor", plain) is None
    nested = b"2026-11-18T03:54:13.481Z WARN x" + ss.OCSF_JSON_MARK + b"{}"
    assert ss.openshell_capture_event("supervisor", nested) is None
    five = v5.stderr_line({"class_uid": 5019, "activity_id": 1, "time": 1})
    assert ss.openshell_line_decision("supervisor", five) is None


@pytest.mark.parametrize(
    "source,line",
    [
        ("supervisor", b"2026-11-18T03:54:13.515Z OCSF-JSON {not json"),
        ("supervisor", b"2026-11-18T03:54:13.515Z OCSF-JSON []"),
        ("supervisor", b'2026-11-18T03:54:13.515Z OCSF-JSON {"class_uid": "4001"}'),
        (
            "supervisor",
            b'2026-11-18T03:54:13.515Z OCSF-JSON {"class_uid":1,"class_uid":2}',
        ),
        ("gateway", b"\xff"),
        ("gateway", b"plain text"),
    ],
)
def test_a_marked_line_that_is_no_event_is_a_parse_error(source, line):
    with pytest.raises(ss.SessionError):
        ss.openshell_capture_event(source, line)


def test_capture_sources_and_lines_are_checked():
    with pytest.raises(ss.SessionError):
        ss.openshell_capture_event("otlp", b"{}")
    with pytest.raises(ss.SessionError):
        ss.openshell_capture_event("gateway", b'{"class_uid": 1}\n')


def test_mapped_strings_fit_the_records():
    event = {
        **L7_DENY,
        "message": "L7_REQUEST deny POST x reason=" + "r" * 2000,
        "http_request": {
            "http_method": "POST",
            "url": {
                "hostname": "api.github.com",
                "path": "/" + "p" * 9000,
                "port": 443,
            },
        },
    }
    fields = ss.openshell_decision_fields(event)
    for name, cap in ss.DECISION_STRING_CAPS.items():
        assert fields[name] is None or len(fields[name]) <= cap
    t = v5.running(DIRECT)
    data = {
        **{k: fields[k] for k in fields if k != "correlation_uid"},
        "binary_sha256": None,
        "enforcement": "enforce",
        "relay": False,
        "revision": 0,
        "revision_window": False,
        "source_line_sha256": v5.digest("line"),
    }
    t.decision(**data)
    assert verdict(t)["state"] == "incomplete"


def test_the_audit_label_is_the_decision_or_the_endpoints():
    assert ss.openshell_audit_labelled({"decision": "audit", "enforcement": "enforce"})
    assert ss.openshell_audit_labelled({"decision": "allow", "enforcement": "audit"})
    assert ss.openshell_audit_labelled({"decision": "deny", "enforcement": "audit"})
    assert not ss.openshell_audit_labelled(
        {"decision": "allow", "enforcement": "enforce"}
    )
    assert ss.openshell_enforced_allow({"decision": "allow", "enforcement": "enforce"})
    for decision in (
        {"decision": "allow", "enforcement": "audit"},
        {"decision": "allow", "enforcement": "l4"},
        {"decision": "allow", "enforcement": None},
        {"decision": "audit", "enforcement": "enforce"},
    ):
        assert not ss.openshell_enforced_allow(decision)

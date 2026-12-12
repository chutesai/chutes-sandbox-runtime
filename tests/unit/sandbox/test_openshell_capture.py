"""OpenShell's capture items in sandboxd (``chutes_sandbox.openshell.capture``):

* the capture line bound: no stored line passes ``ss.CAPTURE_LINE_MAX_BYTES``; an over-bound line is
  a ``parse_error`` gap, never stored, mapped or counted; a joined k8s-file line is bounded while it
  accumulates; the plain path skips a dropped line's tail; a genuine cap at the real 32 MiB passes
  the shared module's summary rule end to end;
* the record budget: relay allows past ``RELAY_DECISION_CAP`` and decisions the store refused
  are counted only and reported by ``counted_only`` gaps (the summary's equality holds), and at most
  ``LOG_GAP_CAP`` gap records reach a chain (``GapBudget``);
* the ``unmatched_broker`` count (``BrokerMatch``).

Every chain is checked with the shared ``check_bundle_v5``. Function-based tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from chutes_sandbox.openshell import capture
from chutes_sandbox_common import sandbox_session as ss

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.append(str(FIXTURES))  # after the stdlib
import sandbox_v5_vectors as v5  # noqa: E402

BOUND = ss.CAPTURE_LINE_MAX_BYTES - 1  # the longest stored line without its LF
ENDPOINTS = [
    {
        "enforcement": "enforce",
        "host": "api.github.com",
        "ports": [443],
        "rule": "github_ro",
    }
]


def _k8s(tag: str, text: bytes, stream: str = "stderr") -> bytes:
    prefix = b"2026-11-22T10:00:00.000000000+00:00 "
    return prefix + stream.encode() + b" " + tag.encode() + b" " + text + b"\n"


def _connect(time: int, host: str = "api.github.com", port: int = 443) -> dict:
    return {
        "class_uid": 4001,
        "activity_id": 1,
        "time": time,
        "action_id": 1,
        "disposition_id": 1,
        "message": f"CONNECT allowed {host}:{port}",
        "dst_endpoint": {"domain": host, "port": port},
        "firewall_rule": {"name": "github_ro", "type": "opa"},
        "actor": {"process": {"name": "/usr/bin/curl", "pid": 7}},
    }


def _drain(tail: capture.LogTail, path: Path) -> tuple:
    """Poll until the whole file is read (a poll reads at most 1 MiB)."""
    lines, gaps = [], []
    while True:
        more, found = tail.poll()
        lines += more
        gaps += found
        if not more and not found and tail.offset == path.stat().st_size:
            return lines, gaps


# --- the joined line is bounded while it accumulates -------------------------------------------


def test_a_joined_line_over_the_bound_is_a_parse_error_and_never_held_whole(tmp_path):
    log = tmp_path / "ctr.log"
    piece = 256 * 1024
    pieces = BOUND // piece + 2  # the joined line passes the bound
    with open(log, "wb") as handle:
        for index in range(pieces):
            handle.write(_k8s("P", bytes([97 + index % 26]) * piece))
        handle.write(_k8s("F", b"END"))
        handle.write(_k8s("F", b"the next line"))
    tail = capture.LogTail("supervisor", lambda: log, k8s_file=True)
    lines, gaps, held = [], [], 0
    while True:
        more, found = tail.poll()
        held = max(held, len(tail.partial))
        if not more and not found and tail.offset == log.stat().st_size:
            break
        lines += more
        gaps += found
    assert lines == [b"the next line"]
    assert [(gap.kind, gap.source) for gap in gaps] == [("parse_error", "supervisor")]
    assert "joined stderr line over" in gaps[0].detail
    assert held <= BOUND and not tail.dropping and tail.partial == b""


def test_a_joined_line_at_the_bound_is_kept(tmp_path):
    log = tmp_path / "ctr.log"
    piece = 512 * 1024
    whole = b"x" * BOUND
    with open(log, "wb") as handle:
        for start in range(0, len(whole) - piece, piece):
            handle.write(_k8s("P", whole[start : start + piece]))
        rest = len(whole) - (len(whole) - 1) // piece * piece
        handle.write(_k8s("F", whole[-rest:]))
    lines, gaps = _drain(capture.LogTail("supervisor", lambda: log, k8s_file=True), log)
    assert gaps == [] and lines == [whole]
    assert len(lines[0]) + 1 == ss.CAPTURE_LINE_MAX_BYTES


# --- the plain path skips a dropped line's tail ------------------------------------------------


@pytest.mark.parametrize("k8s_file", [False, True], ids=["plain", "k8s-raw"])
def test_a_dropped_raw_line_is_skipped_to_its_newline(tmp_path, k8s_file):
    log = tmp_path / "source.log"
    long_line = b'{"class_uid": 4001, "x": "' + b"y" * (3 * 1024 * 1024) + b'"}'
    after = b'{"class_uid": 3002}'
    if k8s_file:
        log.write_bytes(_k8s("F", long_line) + _k8s("F", after))
    else:
        log.write_bytes(long_line + b"\n" + after + b"\n")
    tail = capture.LogTail("gateway", lambda: log, k8s_file=k8s_file)
    lines, gaps = _drain(tail, log)
    # One parse_error for the dropped line; its tail is never a line (nor a prefix-less one).
    assert [gap.kind for gap in gaps] == ["parse_error"]
    assert gaps[0].detail == "a line over 1 MiB"
    assert lines == [after] and not tail.skipping


@pytest.mark.parametrize("chunk", [1024 * 1024, 4 * 1024 * 1024, 300 * 1024])
@pytest.mark.parametrize("length", [1024 * 1024 + 1, 1536 * 1024, 2 * 1024 * 1024 - 2])
def test_every_raw_line_over_1_mib_is_dropped_whatever_the_reads(
    tmp_path, monkeypatch, chunk, length
):
    """A raw gateway line between 1 MiB and the 2 MiB store bound was stored or dropped by where the
    1 MiB reads fell. Every raw line over ``MAX_PENDING_LINE`` is dropped (one ``parse_error``), so
    the same input gives the same lines whatever the read size.
    """
    monkeypatch.setattr(capture, "READ_CHUNK", chunk)
    log = tmp_path / "gateway.jsonl"
    before = b'{"class_uid": 3002, "n": 1}'
    long_line = b'{"class_uid": 4001, "x": "' + b"y" * (length - 28) + b'"}'
    after = b'{"class_uid": 3002, "n": 2}'
    log.write_bytes(before + b"\n" + long_line + b"\n" + after + b"\n")
    tail = capture.LogTail("gateway", lambda: log, k8s_file=False)
    lines, gaps = _drain(tail, log)
    assert len(long_line) > capture.MAX_PENDING_LINE
    assert [gap.kind for gap in gaps] == ["parse_error"]
    assert gaps[0].detail == "a line over 1 MiB"
    assert lines == [before, after] and not tail.skipping


# --- the one store point -------------------------------------------------------------------------


def _capture(tmp_path, session=None):
    session = session or v5.variant_session("console")["session"]
    recorder = capture.Recorder(session, capture.Revisions(ENDPOINTS, 1000))
    cap = capture.Capture(
        tmp_path / "capture",
        recorder,
        supervisor_log=lambda: tmp_path / "ctr.log",
        gateway_log=lambda: tmp_path / "gateway.jsonl",
    )
    return session, recorder, cap


@pytest.mark.parametrize("source", ss.OCSF_SOURCES)
def test_the_store_point_refuses_a_line_over_the_bound_for_either_source(
    tmp_path, source
):
    _session, recorder, cap = _capture(tmp_path)
    marked = v5.stderr_line(_connect(2000))
    over = marked + b" " * (BOUND + 1 - len(marked))
    out = cap.lines(source, [over])
    assert out == [
        (
            "openshell_log_gap",
            {
                "count": 1,
                "detail": f"a line over {BOUND} bytes, not stored",
                "kind": "parse_error",
                "source": source,
            },
        )
    ]
    # Never stored, never mapped, never counted.
    assert cap.files[source].written == 0 and recorder.counts == {}
    assert recorder.beyond_cap == 0 and recorder.recorded == 0
    at_bound = marked + b" " * (BOUND - len(marked))
    cap.lines(source, [at_bound])
    assert cap.files[source].written == ss.CAPTURE_LINE_MAX_BYTES
    cap.close()


# --- a genuine cap at the real 32 MiB, end to end ----------------------------------------------


def test_a_genuine_32_mib_cap_after_an_over_bound_line_passes_the_summary_rule(
    tmp_path,
):
    """The supervisor's k8s-file log: a joined line over the bound (a ``parse_error``, never
    stored), decisions, then plain lines up to the real 32 MiB cap (one ``capped`` gap, later
    decisions counted only). The capture file holds more than the cap less one stored line, and
    the chain with the capture's own records and summary is ``complete``."""
    built = v5.variant_session("console", label="phase3/a2-e")
    session, recorder, cap = _capture(tmp_path, built["session"])
    log = tmp_path / "ctr.log"
    piece = 512 * 1024
    filler = b"x" * (piece - 1)
    with open(log, "wb") as handle:
        for _ in range(BOUND // piece + 1):
            handle.write(_k8s("P", b"o" * piece))
        handle.write(_k8s("F", b"verflow"))
        for index in range(3):
            handle.write(_k8s("F", v5.stderr_line(_connect(2000 + index))))
        # Plain stderr lines (2 MiB less one byte each, joined from 4 pieces) past the cap.
        for _ in range(ss.CAPTURE_EXPORT_MAX_BYTES // (4 * piece) + 2):
            for _ in range(3):
                handle.write(_k8s("P", b"x" * piece))
            handle.write(_k8s("F", filler))
        for index in range(4):
            handle.write(_k8s("F", v5.stderr_line(_connect(3000 + index))))
    out = []
    while True:
        polled = cap.poll()
        out += polled
        if not polled and cap.tails["supervisor"].offset == log.stat().st_size:
            break
    gaps = [data for op, data in out if op == "openshell_log_gap"]
    assert [(gap["kind"], gap["source"]) for gap in gaps] == [
        ("parse_error", "supervisor"),
        ("capped", "supervisor"),
    ]
    entry = cap.files["supervisor"].entry()
    assert entry["truncated"] is True
    assert entry["bytes"] > ss.CAPTURE_EXPORT_MAX_BYTES - ss.CAPTURE_LINE_MAX_BYTES
    assert entry["bytes"] <= ss.CAPTURE_EXPORT_MAX_BYTES
    stored = (tmp_path / "capture" / "supervisor-stderr.log").read_bytes()
    assert b"overflow" not in stored and b"o" * 1024 not in stored
    assert max(len(line) for line in stored.split(b"\n")) <= BOUND
    summary = recorder.summary(cap.entries(), [])
    cap.close()
    assert summary["recorded"] == 3 and summary["beyond_cap"] == 4
    ss._openshell_summary_ok(summary, "summary")
    t = v5.running(built)
    for op, data in out:
        t.add(op, "outcome", data)
    _, rid, caller = t.close_accept(caller=t.owner)
    t.add("openshell_decision_summary", "outcome", summary)
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    result = v5.check(built, v5.entries(t))
    assert result["state"] == "complete", result


# --- the record budget -------------------------------------------------------------------------


def _relay_allow(session) -> dict:
    return {
        "binary": "/usr/bin/agent-cli", "binary_source": "event", "host": v5.RELAY["name"],
        "port": v5.RELAY["port"], "protocol": "tcp", "method": None, "path": None,
        "engine": "opa", "decision": "allow", "policy": "_provider_run_relay", "reason": None,
        "ocsf_time_ms": 1794974053700, "correlation_uid": None, "source_line_sha256": "1" * 64,
    }  # fmt: skip


def test_relay_allows_past_their_cap_are_counted_only_with_a_counted_only_gap():
    built = v5.variant_session("agent", label="phase3/relay-cap")
    recorder = capture.Recorder(built["session"], capture.Revisions([], 0))
    allow = _relay_allow(built["session"])
    taken = [recorder.take(allow) for _ in range(ss.RELAY_DECISION_CAP)]
    assert all(item is not None for item in taken)
    assert recorder.take(allow) is None and recorder.take(allow, "gateway") is None
    assert recorder.relay_recorded == ss.RELAY_DECISION_CAP
    assert recorder.beyond_cap == 2
    gaps = recorder.counted_only_gaps()
    assert [(gap["source"], gap["kind"], gap["count"]) for gap in gaps] == [
        ("gateway", "counted_only", 1),
        ("supervisor", "counted_only", 1),
    ]
    for gap in gaps:
        ss._openshell_log_gap_ok(gap, "gap")
    assert recorder.counted_only_gaps() == []  # reported once


def test_a_decision_the_store_refused_is_counted_only_and_f6_holds_end_to_end():
    """Two decisions recorded, one refused by the store (``unrecord``): the chain's ``counted_only``
    gap equals ``beyond_cap`` below 900 recorded and no capped file.
    """
    built = v5.variant_session("console", label="phase3/unrecord")
    recorder = capture.Recorder(built["session"], capture.Revisions(ENDPOINTS, 1000))
    t = v5.running(built)
    fields = ss.openshell_decision_fields(_connect(1794974053700))
    for index in range(3):
        data = recorder.take(
            {**fields, "source_line_sha256": ss.sha256_hex(str(index).encode())}
        )
        if index == 1:
            recorder.unrecord(data, "supervisor")  # the store refused its record
            continue
        t.add("openshell_decision", "outcome", data)
    assert (recorder.recorded, recorder.beyond_cap) == (2, 1)
    for gap in recorder.counted_only_gaps():
        t.add("openshell_log_gap", "outcome", gap)
    entries = [
        {"bytes": 0, "name": ss.OCSF_CAPTURE_NAMES[source], "sha256": "0" * 64,
         "source": source, "truncated": False}
        for source in ss.OCSF_SOURCES
    ]  # fmt: skip
    summary = recorder.summary(entries, [])
    _, rid, caller = t.close_accept(caller=t.owner)
    t.add("openshell_decision_summary", "outcome", summary)
    t.summary()
    t.health()
    t.close_outcome(rid, caller, "deleted")
    assert v5.check(built, v5.entries(t))["state"] == "complete"
    # Without its counted_only gap the same chain is refused.
    t2 = v5.running(built)
    for record in [e["record"] for e in t.entries][len(t2.entries) :]:
        if record["op"] != "openshell_log_gap":
            if record["op"] == "close" and record["stage"] == "accept":
                _, rid2, caller2 = t2.close_accept(caller=t2.owner)
            elif record["op"] == "openshell_decision_summary":
                t2.add(record["op"], "outcome", record["data"])
            elif record["op"] == "openshell_decision":
                t2.add(record["op"], "outcome", record["data"])
    t2.summary()
    t2.health()
    t2.close_outcome(rid2, caller2, "deleted")
    refused = v5.check(built, v5.entries(t2))
    assert refused["failure"] == "schema" and "beyond a cap" in refused["detail"]


def test_the_gap_budget_keeps_a_chain_within_log_gap_cap_and_hides_nothing():
    budget = capture.GapBudget()
    assert len(capture.GAP_PAIRS) == 17
    assert budget.individual == ss.LOG_GAP_CAP - len(capture.GAP_PAIRS)
    built = v5.variant_session("console", label="phase3/gap-budget")
    t = v5.running(built)
    total = 0
    for index in range(300):
        gap = capture.Gap("supervisor", "parse_error", 1, f"line {index}").data()
        total += 1
        if budget.admits():
            t.add("openshell_log_gap", "outcome", gap)
            budget.recorded_one()
        else:
            budget.defer(gap)
    budget.defer(capture.Gap("supervisor", "unmatched_broker", 5).data())
    budget.defer(capture.Gap("otlp", "capped", 2, "2 OTLP request bodies").data())
    flushed = budget.flush()
    assert [(gap["source"], gap["kind"]) for gap in flushed] == [
        ("supervisor", "unmatched_broker"),
        ("supervisor", "parse_error"),
        ("otlp", "capped"),
    ]
    assert flushed[1]["count"] == 300 - budget.individual
    assert flushed[1]["detail"].startswith(f"{300 - budget.individual} gap records")
    assert flushed[0] == {
        "count": 5, "detail": None, "kind": "unmatched_broker", "source": "supervisor"
    }  # fmt: skip
    assert (
        flushed[2]["detail"] == "2 OTLP request bodies"
    )  # one deferral keeps its detail
    for gap in flushed:
        t.add("openshell_log_gap", "outcome", gap)
    gaps = [
        e["record"]["data"]
        for e in t.entries
        if e["record"]["op"] == "openshell_log_gap"
    ]
    assert len(gaps) <= ss.LOG_GAP_CAP
    assert sum(g["count"] for g in gaps if g["kind"] == "parse_error") == total
    t.close()
    assert v5.check(built, v5.entries(t))["state"] == "complete"


# --- unmatched broker admissions -----------------------------------------------------------------


def test_broker_admissions_match_open_events_within_five_seconds():
    match = capture.BrokerMatch()
    match.accept("PyPI.org.", 443, 10_000)
    match.open("pypi.org", 443, 14_000)  # after, within the window: matched
    match.open("files.pythonhosted.org", 443, 20_000)
    match.accept("files.pythonhosted.org", 443, 23_000)  # an Open before it: matched
    match.accept("pypi.org", 443, 30_000)
    match.open("pypi.org", 443, 36_000)  # 6 s later: not this admission's
    match.accept("pypi.org", 8443, 40_000)  # another port, never opened
    match.expire(
        30_000 + capture.BrokerMatch.WINDOW_MS + capture.BrokerMatch.LAG_MS + 1
    )
    assert match.take_unmatched() == 1  # the 30 s admission
    assert match.finish() == 1  # the 8443 one, at the end
    # One Open event matches one admission at most.
    match.accept("a.example", 443, 0)
    match.accept("a.example", 443, 1)
    match.open("a.example", 443, 2)
    assert match.finish() == 1


def test_supervisor_open_events_reach_the_broker_match_from_the_capture(tmp_path):
    _session, _recorder, cap = _capture(tmp_path)
    cap.broker.accept("api.github.com", 443, 2000)
    cap.broker.accept("api.github.com", 443, 9000)
    cap.lines("supervisor", [v5.stderr_line(_connect(2500))])
    cap.lines("gateway", [json.dumps(_connect(9100)).encode()])  # not the supervisor's
    assert cap.broker.finish() == 1
    cap.close()

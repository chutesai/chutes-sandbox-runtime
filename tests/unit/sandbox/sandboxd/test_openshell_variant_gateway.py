"""OpenShell in sandboxd's variant (``chutes_sandboxd.variant``, ``app``):

* the gateway watch: a lost gateway fails the sandbox (the self close ``gateway_lost``,
  after a completed begin and ``openshell_ready``; sandboxd never restarts it); a new gateway main
  process or a supervisor container OpenShell restarted is a ``restarted`` gap; a broker admission
  with no supervisor Open event is counted ``unmatched_broker``;
* the record budget: decisions and gaps go below the store's reserve line; a refused
  decision is counted only with a ``counted_only`` gap, refused or excess gaps are aggregated, and
  both are flushed before the summary on the reserve.

Chains are checked with the shared ``check_bundle_v5``. Function-based tests."""

from __future__ import annotations

import asyncio

import pytest
from chutes_sandbox.openshell import capture as capture_module
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import variant as variant_module
from chutes_sandboxd.sequencer import TranscriptUnavailable

from .harness import records
from .test_openshell_variant import VariantHarness, _real_variant, ops, v5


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


def _k8s(text: bytes) -> bytes:
    return b"2026-11-22T10:00:00.000000000+00:00 stderr F " + text + b"\n"


def _supervisor_log(real):
    path = capture_module.k8s_log_path(real.paths.root, real.state["ids"]["supervisor"])
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


class Appender:
    """sandboxd's ``append_variant_event`` as the variant drives it: ``refuse(op, data)`` makes
    an append fail as the store's line does (``TranscriptUnavailable``)."""

    def __init__(self, refuse=lambda op, data, terminal: False):
        self.refuse = refuse
        self.appended: list = []

    async def __call__(self, op, data, *, terminal=True):
        if self.refuse(op, data, terminal):
            raise TranscriptUnavailable("the store is at its reserve line")
        self.appended.append((op, dict(data), terminal))
        return {"seq": len(self.appended)}


# --- the record budget --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_refused_decision_is_counted_only_and_reported_before_the_summary(
    tmp_path, monkeypatch
):
    built, real = _real_variant(tmp_path, monkeypatch)
    real.ready_recorded = True
    log = _supervisor_log(real)
    log.write_bytes(
        b"".join(_k8s(v5.stderr_line(_connect(1794974053700 + i))) for i in range(3))
    )
    seen: list = []

    def refuse(op, data, terminal):
        if op == "openshell_decision":
            seen.append(data["ocsf_time_ms"])
            return len(seen) == 2  # the second decision's record is refused
        return False

    append = Appender(refuse)
    await real.poll(append)
    decisions = [item for item in append.appended if item[0] == "openshell_decision"]
    assert len(decisions) == 2 and all(item[2] is False for item in decisions)
    summary = await real.finish_capture(append)
    gaps = [item for item in append.appended if item[0] == "openshell_log_gap"]
    assert [(g[1]["kind"], g[1]["source"], g[1]["count"], g[2]) for g in gaps] == [
        ("counted_only", "supervisor", 1, True)  # flushed on the reserve
    ]
    assert (summary["recorded"], summary["beyond_cap"]) == (2, 1)
    assert sum(entry["count"] for entry in summary["counts"]) == 3
    ss._openshell_summary_ok(summary, "summary")


@pytest.mark.asyncio
async def test_refused_and_excess_gaps_are_aggregated_and_flushed_before_the_summary(
    tmp_path, monkeypatch
):
    built, real = _real_variant(tmp_path, monkeypatch)
    real.ready_recorded = True
    real.budget = capture_module.GapBudget(cap=len(capture_module.GAP_PAIRS) + 2)
    log = _supervisor_log(real)
    log.write_bytes(b"no prefix one\nno prefix two\nno prefix three\nno prefix four\n")
    refused = []

    def refuse(op, data, terminal):
        if op == "openshell_log_gap" and not terminal and not refused:
            refused.append(data)
            return True
        return False

    append = Appender(refuse)
    await real.poll(append)
    own = [item for item in append.appended if item[0] == "openshell_log_gap"]
    assert len(own) == 2 and all(item[2] is False for item in own)  # the budget's share
    await real.finish_capture(append)
    flushed = [item for item in append.appended if item[2] is True]
    assert [(g[1]["kind"], g[1]["source"], g[1]["count"]) for g in flushed] == [
        ("parse_error", "supervisor", 2)  # the refused one and the one past the share
    ]
    assert (
        sum(gap["count"] for gap in real.gaps) == 4
    )  # every gap reported, none hidden


# --- the gateway watch --------------------------------------------------------------------------


def _states(real, *answers):
    """The gateway unit's ``systemctl show`` answers, in turn."""
    calls: list = []

    async def systemctl(*arguments):
        calls.append(arguments)
        index = min(len(calls), len(answers)) - 1
        return answers[index]

    real.systemctl = systemctl
    return calls


def _supervisor(monkeypatch, *documents):
    seen: list = []

    async def inspect(service, container_id):
        seen.append(container_id)
        document = documents[min(len(seen), len(documents)) - 1]
        if isinstance(document, BaseException):
            raise document
        return document

    monkeypatch.setattr(variant_module.readback_module, "inspect", inspect)
    return seen


ACTIVE = "ActiveState=active\nMainPID=4100\n"


@pytest.mark.asyncio
async def test_a_lost_gateway_fails_the_sandbox_once(tmp_path, monkeypatch):
    built, real = _real_variant(tmp_path, monkeypatch)
    real.ready_recorded = True
    calls = _states(real, ACTIVE, "ActiveState=failed\nMainPID=0\n")
    _supervisor(monkeypatch, {"RestartCount": 0, "State": {"StartedAt": "t0"}})
    lost: list = []
    append = Appender()
    assert await real.watch_once(append, lambda: lost.append(1)) is False
    assert await real.watch_once(append, lambda: lost.append(1)) is True
    assert lost == [1] and real.gateway_lost
    assert calls[-1] == (
        "show", "-p", "ActiveState", "-p", "MainPID", real.layout.gateway_unit
    )  # fmt: skip
    # The watch is done: no second failure, nothing restarted.
    assert not real._watching()
    assert append.appended == []


@pytest.mark.asyncio
async def test_the_watch_loop_calls_the_failure_and_ends(tmp_path, monkeypatch):
    built, real = _real_variant(tmp_path, monkeypatch)
    real.ready_recorded = True
    real.watch_seconds = 0
    _states(real, ACTIVE, ACTIVE, "ActiveState=inactive\nMainPID=0\n")
    _supervisor(monkeypatch, {"RestartCount": 0, "State": {"StartedAt": "t0"}})
    lost: list = []

    async def no_sleep(seconds):
        await asyncio.sleep(0)

    real.sleep = no_sleep
    await asyncio.wait_for(real._watch_loop(Appender(), lambda: lost.append(1)), 5)
    assert lost == [1]


@pytest.mark.asyncio
async def test_the_watch_stops_at_the_grade_handoff_and_the_summary(
    tmp_path, monkeypatch
):
    """The handoff stops the gateway itself: once its accept is recorded, an inactive gateway
    fails nothing (also when it went down while the watch read its state)."""
    built, real = _real_variant(tmp_path, monkeypatch)
    real.ready_recorded = True

    async def stopped_meanwhile(*arguments):
        real.handoff_recorded = True  # the advance recorded the handoff while we read
        return "ActiveState=inactive\nMainPID=0\n"

    real.systemctl = stopped_meanwhile
    lost: list = []
    assert await real.watch_once(Appender(), lambda: lost.append(1)) is False
    assert lost == [] and not real.gateway_lost
    built, real = _real_variant(tmp_path / "b", monkeypatch)
    real.summarized = True
    assert not real._watching()


@pytest.mark.asyncio
async def test_restarts_of_the_gateway_and_the_supervisor_are_gaps(
    tmp_path, monkeypatch
):
    built, real = _real_variant(tmp_path, monkeypatch)
    real.ready_recorded = True
    _states(real, ACTIVE, ACTIVE, "ActiveState=active\nMainPID=4200\n")
    _supervisor(
        monkeypatch,
        {"RestartCount": 0, "State": {"StartedAt": "t0"}},
        {"RestartCount": 2, "State": {"StartedAt": "t1"}},
        RuntimeError("the service does not answer"),  # left to the next look
    )
    append = Appender()
    for _ in range(3):
        assert await real.watch_once(append, lambda: None) is False
    gaps = [item[1] for item in append.appended]
    assert gaps == [
        {
            "count": 2,
            "detail": "OpenShell restarted the supervisor container",
            "kind": "restarted",
            "source": "supervisor",
        },
        {
            "count": 1,
            "detail": "the gateway's main process changed",
            "kind": "restarted",
            "source": "gateway",
        },
    ]
    for gap in gaps:
        ss._openshell_log_gap_ok(gap, "gap")


@pytest.mark.asyncio
async def test_broker_admissions_without_open_events_are_an_unmatched_broker_gap(
    tmp_path, monkeypatch
):
    built, real = _real_variant(tmp_path, monkeypatch)
    now = [1794974053000]
    real.clock_ms = lambda: now[0]
    accept = {"op": "egress_accept", "data": {"name": "api.github.com", "port": 443}}
    real.broker_accept(accept)  # before openshell_ready: not the capture's
    real.ready_recorded = True
    real.broker_accept(accept)
    real.broker_accept({"op": "egress_accept", "data": {"route": "api", "dest": "x"}})
    real.broker_accept(accept)
    log = _supervisor_log(real)
    log.write_bytes(_k8s(v5.stderr_line(_connect(now[0] + 1500))))
    append = Appender()
    await real.poll(append)
    await real.finish_capture(append)
    gaps = [item[1] for item in append.appended if item[0] == "openshell_log_gap"]
    assert gaps == [
        {"count": 1, "detail": None, "kind": "unmatched_broker", "source": "supervisor"}
    ]
    real.handoff_recorded = True
    real.broker_accept(accept)  # after the handoff (the grader's own): not counted
    assert not real.capture.broker.accepts


# --- the app: the self close gateway_lost, the broker hook --------------------------------------


@pytest.mark.asyncio
async def test_a_lost_gateway_self_closes_gateway_lost_and_the_chain_verifies(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()
    for _ in range(5):
        await asyncio.sleep(0)
    assert h.variant.on_gateway_lost is not None
    h.variant.on_gateway_lost()
    for _ in range(200):
        if h.daemon.sequencer.closed:
            break
        await asyncio.sleep(0.01)
    assert h.daemon.sequencer.closed
    closes = [r for r in records(h) if r["op"] == "close"]
    assert [(r["stage"], r["data"]["reason"], r["request_id"]) for r in closes] == [
        ("accept", ss.GATEWAY_LOST, f"self:{h.sandbox_id}"),
        ("outcome", ss.GATEWAY_LOST, f"self:{h.sandbox_id}"),
    ]
    assert ("openshell_decision_summary", "outcome") in ops(h)
    result = h.check()
    assert result["state"] == "complete", result
    # A second report after the close changes nothing.
    count = len(records(h))
    h.variant.on_gateway_lost()
    await asyncio.sleep(0)
    assert len(records(h)) == count


@pytest.mark.asyncio
async def test_a_recorded_broker_admission_reaches_the_variant(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()
    data = {
        "conn_id": 7,
        "phase": h.daemon.sequencer.phase,
        "name": "api.github.com",
        "port": 443,
        "rule_index": 0,
        "authority": "api.github.com",
        "dialled_address": "140.82.112.5",
    }
    record = await h.daemon.append_egress("egress_accept", data, terminal=False)
    assert record is not None
    assert ("broker_accept", "api.github.com") in h.variant.calls

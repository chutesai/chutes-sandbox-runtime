"""The close and its grammar, with the fallback close (every transcript checked)."""

from __future__ import annotations

import asyncio

import pytest
from chutes_sandboxd import close as closing
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.egress_link import EgressLink

from .harness import Harness, records

pytestmark = pytest.mark.asyncio


def _close_body(h: Harness, caller="password", reason="deleted") -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": caller,
        "reason": reason,
    }


async def _until(predicate, rounds=200):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


async def test_delete_before_begin_is_the_bootstrap_suffix(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    result = await h.daemon.close(_close_body(h, caller="service"))
    assert h.ops() == [
        ("open", "outcome"),
        ("close", "accept"),
        ("egress_summary", "outcome"),
        ("egress_health", "outcome"),
        ("close", "outcome"),
    ]
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["close_reason"] == "deleted"
    assert result == {"close_seq": 4, "head_sha256": bundle["head"]["sha256"]}
    assert records(h)[1]["caller_kind"] == "service"


async def test_a_failed_begin_closes_itself_start_failed(tmp_path):
    h = Harness(tmp_path)
    h.fail_start = True
    await h.daemon.open()
    with pytest.raises(ApiError):
        await h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "service",
                "if_session_sha256": h.daemon.session_sha256,
            }
        )
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert bundle["close_reason"] == "start_failed"
    assert records(h)[2]["data"]["status"] == "failed"
    assert records(h)[3]["request_id"] == f"self:{h.sandbox_id}"
    assert records(h)[3]["caller_kind"] is None
    # A requested close after the TD's own close answers that close's outcome, recording nothing
    # (409 before)
    count = len(records(h))
    result = await h.daemon.close(_close_body(h))
    assert result == {"close_seq": count - 1, "head_sha256": bundle["head"]["sha256"]}
    assert len(records(h)) == count


async def test_a_running_close_settles_an_exec_after_its_accept(tmp_path, monkeypatch):
    monkeypatch.setattr(closing, "SETTLE_BOUND_SECONDS", 5)
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("long"))
    await _until(lambda: h.processes)
    task = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: ("close", "accept") in h.ops())
    h.processes[-1].finish(0)
    await task
    ops = h.ops()
    assert ops.index(("close", "accept")) < ops.index(("exec", "outcome"))
    assert ops[-3:] == [
        ("egress_summary", "outcome"),
        ("egress_health", "outcome"),
        ("close", "outcome"),
    ]
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["unknown_outcomes"] == 0


async def test_close_racing_a_mutating_exec_gives_outcome_unknown_after_the_bound(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(closing, "SETTLE_BOUND_SECONDS", 0.01)
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("long"))
    await _until(lambda: h.processes)
    await h.daemon.close(_close_body(h))
    outcome = [r for r in records(h) if r["op"] == "exec" and r["stage"] == "outcome"]
    assert outcome and outcome[0]["data"] == {"status": "outcome_unknown"}
    assert h.killed, "the exec tree is killed"
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["unknown_outcomes"] == 1


async def test_operations_after_close_are_refused_and_close_is_idempotent(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    first = await h.daemon.close(_close_body(h))
    assert await h.daemon.close(_close_body(h)) == first
    with pytest.raises(ApiError) as caught:
        await h.daemon.close(_close_body(h, reason="lifetime_expired"))
    assert caught.value.code == "sandbox_not_running"
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("late"))
    assert caught.value.code == "sandbox_not_running"
    assert h.daemon.view()["state"] == "closed"
    assert h.daemon.sequencer.records(0)["head"]["seq"] == first["close_seq"]


async def test_sigterm_with_a_long_exec_is_monitor_lost_within_the_bound(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("long"))
    await _until(lambda: h.processes)
    loop = asyncio.get_running_loop()
    started = loop.time()
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    assert loop.time() - started < 5
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["close_reason"] == "monitor_lost"
    assert bundle["unknown_outcomes"] == 1
    assert h.link.calls[-1] == ("fence", "agent", True)
    assert records(h)[-1]["request_id"] == f"self:{h.sandbox_id}"


async def test_sigterm_in_bootstrap(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    await closing.sigterm(h.daemon)
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["close_reason"] == "monitor_lost"


async def test_sigterm_during_begin_settles_it_outcome_unknown(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    gate = asyncio.Event()

    async def slow_first(phase, revision, bound):
        await gate.wait()

    h.link.enter_first_phase = slow_first
    begin = asyncio.ensure_future(
        h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "service",
                "if_session_sha256": h.daemon.session_sha256,
            }
        )
    )
    await _until(lambda: ("begin", "accept") in h.ops())
    await closing.sigterm(h.daemon)
    with pytest.raises(ApiError):
        await begin
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert (
        bundle["close_reason"] == "monitor_lost"
        and bundle["candidate_started"] is False
    )
    assert records(h)[2]["data"] == {"status": "outcome_unknown"}


async def test_a_close_requested_during_begin_waits_for_the_begin_outcome(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    gate = asyncio.Event()

    async def slow_first(phase, revision, bound):
        await gate.wait()

    h.link.enter_first_phase = slow_first
    begin = asyncio.ensure_future(
        h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "service",
                "if_session_sha256": h.daemon.session_sha256,
            }
        )
    )
    await _until(lambda: ("begin", "accept") in h.ops())
    close = asyncio.ensure_future(h.daemon.close(_close_body(h, caller="service")))
    for _ in range(20):
        await asyncio.sleep(0)
    assert ("close", "accept") not in h.ops()
    gate.set()
    await begin
    await close
    ops = h.ops()
    assert ops.index(("begin", "outcome")) < ops.index(("close", "accept"))
    assert h.check()["state"] == "complete"


async def test_a_dead_egress_link_at_close_writes_the_fallback_records(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    accept = await h.daemon.append_egress(
        "egress_accept",
        {
            "conn_id": 7,
            "phase": "agent",
            "name": "pypi.org",
            "port": 443,
            "rule_index": 0,
            "authority": "pypi.org",
            "dialled_address": "151.101.0.223",
        },
        terminal=False,
    )
    link = EgressLink(h.daemon, tmp_path / "egress.sock", stop_units=_stopper(h))
    link.connections = 1
    link.open_conns = {7: accept["seq"]}
    link._link_lost()  # the egress service died with connection 7 open
    h.daemon.link = link
    await h.daemon.close(_close_body(h, caller="service"))
    ops = h.ops()
    assert ops[-4:] == [
        ("egress_end", "outcome"),
        ("egress_summary", "outcome"),
        ("egress_health", "outcome"),
        ("close", "outcome"),
    ]
    lost = records(h)[-4]
    assert lost["observer"] == "sandboxd" and lost["data"] == {
        "conn_id": 7,
        "bytes_up": None,
        "bytes_down": None,
        "outcome": "lost",
    }
    summary, health, close = records(h)[-3:]
    assert summary["observer"] == "sandboxd" and summary["data"]["denied_total"] is None
    assert summary["data"]["denied"] is None
    assert health["data"] == {"restarts": 0, "dot_failures": None, "fenced": True}
    assert close["data"]["egress"]["denied_total"] is None
    assert h.stopped == ["egress"]
    assert h.check()["state"] == "complete"


async def test_a_silent_egress_service_falls_back_after_the_fence_bound(
    tmp_path, monkeypatch
):
    import chutes_sandboxd.egress_link as egress_link

    monkeypatch.setattr(egress_link, "SIGTERM_FENCE_BOUND_SECONDS", 0.05)
    monkeypatch.setattr(egress_link, "FENCE_BOUND_SECONDS", 0.05)
    h = Harness(tmp_path, link=None)
    link = EgressLink(h.daemon, tmp_path / "egress.sock", stop_units=_stopper(h))
    h.daemon.link = link
    reader_writer = []

    class Writer:
        def write(self, data):
            reader_writer.append(data)

        async def drain(self):
            return None

    link.writer = Writer()  # connected, but never answers
    await h.daemon.open()
    await h.daemon.close(_close_body(h, caller="service"))
    assert any(b'"type":"fence"' in data for data in reader_writer)
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert records(h)[-3]["observer"] == "sandboxd"


def _stopper(h: Harness, verified: bool = True):
    """The fallback's unit stop: True when both units were verified inactive."""
    h.stopped = []

    async def stop(grace=None):
        h.stopped.append("egress")
        return verified

    return stop


async def test_a_fence_whose_socket_write_fails_still_closes_completely(tmp_path):
    h = Harness(tmp_path, link=None)
    link = EgressLink(h.daemon, tmp_path / "egress.sock", stop_units=_stopper(h))
    h.daemon.link = link

    class Broken:
        def write(self, data):
            return None

        async def drain(self):
            raise ConnectionResetError("the egress service went away")

    link.writer = Broken()
    await h.daemon.open()
    await h.daemon.close(_close_body(h, caller="service"))
    assert h.check()["state"] == "complete"
    assert h.stopped == ["egress"]


# A failed begin is closed self start_failed whoever asked -----------


def _begin_body(h: Harness) -> dict:
    return {
        "request_id": f"begin:{h.sandbox_id}",
        "caller_kind": "service",
        "if_session_sha256": h.daemon.session_sha256,
    }


async def test_a_delete_while_a_begin_fails_is_the_self_close_start_failed(tmp_path):
    from chutes_sandboxd.egress_link import LinkDown

    h = Harness(tmp_path)
    await h.daemon.open()
    gate = asyncio.Event()

    async def failing_first(phase, revision, bound):
        await gate.wait()
        raise LinkDown("synthetic: the egress service never applied its first phase")

    h.link.enter_first_phase = failing_first
    begin = asyncio.ensure_future(h.daemon.begin(_begin_body(h)))
    await _until(lambda: ("begin", "accept") in h.ops())
    close = asyncio.ensure_future(h.daemon.close(_close_body(h, caller="service")))
    for _ in range(20):
        await asyncio.sleep(0)
    gate.set()
    with pytest.raises(ApiError) as caught:
        await begin
    assert caught.value.code == "sandbox_not_running"
    # The DELETE became the TD's own close start_failed; it answers that close's outcome once it is
    # signed (409 before)
    answered = await close
    bundle = h.check()
    assert answered == {
        "close_seq": len(records(h)) - 1,
        "head_sha256": bundle["head"]["sha256"],
    }
    assert bundle["state"] == "complete", bundle
    assert bundle["close_reason"] == "start_failed"
    accept = next(r for r in records(h) if r["op"] == "close")
    assert accept["request_id"] == f"self:{h.sandbox_id}"
    assert accept["caller_kind"] is None
    assert [r["op"] for r in records(h)].count("close") == 2
    # the requester's replay and any other close see the TD's own close: its outcome, nothing
    # recorded
    assert await h.daemon.close(_close_body(h, caller="service")) == answered
    assert await h.daemon.close(_close_body(h, caller="password")) == answered
    assert [r["op"] for r in records(h)].count("close") == 2


async def test_sigterm_between_a_failed_begin_and_its_self_close(tmp_path, monkeypatch):
    """SIGTERM lands after the failed begin outcome but before begin() starts its own self
    close: the close is still self start_failed, never monitor_lost."""
    h = Harness(tmp_path)
    h.fail_start = True
    await h.daemon.open()
    original = closing.self_close

    async def sigterm_first(daemon, reason, **kwargs):
        monkeypatch.setattr(closing, "self_close", original)  # SIGTERM fires once, here
        await closing.sigterm(daemon)
        return await original(daemon, reason, **kwargs)

    monkeypatch.setattr(closing, "self_close", sigterm_first)
    with pytest.raises(ApiError):
        await h.daemon.begin(_begin_body(h))
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert bundle["close_reason"] == "start_failed"
    assert records(h)[2]["data"]["status"] == "failed"
    assert records(h)[3]["request_id"] == f"self:{h.sandbox_id}"


# The counter read fits the SIGTERM close bound ---------


async def test_a_slow_counter_read_never_delays_the_sigterm_close(
    tmp_path, monkeypatch
):
    """A silent egress service and an nft counter read slower than the SIGTERM budget: the
    close is signed within the budget, with the counters unknown (null), never 0."""
    import chutes_sandboxd.egress_link as egress_link

    monkeypatch.setattr(egress_link, "SIGTERM_FENCE_BOUND_SECONDS", 0.1)
    monkeypatch.setattr(egress_link, "SIGTERM_EGRESS_SECONDS", 0.5)
    h = Harness(tmp_path, link=None)

    async def slow_counters():
        await asyncio.sleep(3)
        return {"udp_drops": 1, "icmp_drops": 1}

    link = EgressLink(
        h.daemon,
        tmp_path / "egress.sock",
        stop_units=_stopper(h),
        counters=slow_counters,
    )
    h.daemon.link = link

    class Silent:
        def write(self, data):
            return None

        async def drain(self):
            return None

    link.writer = Silent()  # connected, but never answers the fence
    await h.daemon.open()
    loop = asyncio.get_running_loop()
    started = loop.time()
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    elapsed = loop.time() - started
    assert elapsed < 1.0, elapsed
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["observer"] == "sandboxd"
    assert summary["data"]["udp_drops"] is None
    assert summary["data"]["icmp_drops"] is None
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["close_reason"] == "monitor_lost"


async def test_the_fallback_still_stops_the_units_once_the_sigterm_deadline_is_spent(
    tmp_path, monkeypatch
):
    """The SIGTERM deadline bounds the fallback but never skips its unit stop."""
    import chutes_sandboxd.egress_link as egress_link

    monkeypatch.setattr(egress_link, "SIGTERM_EGRESS_SECONDS", 0.0)
    h = Harness(tmp_path, link=None)
    link = EgressLink(h.daemon, tmp_path / "egress.sock", stop_units=_stopper(h))
    h.daemon.link = link
    link._link_lost()  # the egress service is gone
    await h.daemon.open()
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    assert h.stopped == ["egress"]
    health = [r for r in records(h) if r["op"] == "egress_health"][-1]
    assert health["data"]["fenced"] is True
    assert h.check()["state"] == "complete", h.check()

"""Background processes captured by sandboxd.

``POST /processes`` runs ``podman exec`` attached; sandboxd stores both streams (64 MiB each,
counting past the cap without killing), copies every byte to a ``log_path`` copier, and gives every
started process exactly one ``process_exit``: when it ends by itself, at a stop (before the stop
outcome) and at the close (before the final summary). A start that settles ``failed`` or
``outcome_unknown`` leaves no tree and gets no ``process_exit``. Every transcript (record v4 since
the shared-VM producer) is checked with ``check_bundle_v4``, and each scenario's process records
follow the v3 transcript vectors (record v4 keeps v3's process rules). Function-based tests over
the fake podman of ``harness.py``.
"""

from __future__ import annotations

import asyncio
import json
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import operations as ops
from chutes_sandboxd.__main__ import sigterm_close
from chutes_sandboxd.app import MAX_LIVE_PROCESSES, ApiError, build_app
from chutes_sandboxd.sequencer import Sequencer, TranscriptUnavailable
from chutes_sandboxd.store import STORED_STREAM_BYTES

from .harness import FIXTURES, GEN, Harness, RunnerHarness, records

pytestmark = pytest.mark.asyncio

VECTORS = {
    item["name"]: item
    for item in json.loads((FIXTURES / "sandbox_session_v3.json").read_text())[
        "transcripts"
    ]
}
# The records a scenario's process story is made of (the egress service's own health records,
# which the vectors carry and the fake link does not write, are left out).
STORY = ("process_start", "process_stop", "process_exit", "close", "egress_summary")
MIB = 1024 * 1024


async def _until(predicate, rounds=4000):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


def _stop_query(h, label: str) -> dict:
    return {"request_id": f"op:{GEN_UUID(label)}", "caller_kind": "password"}


def GEN_UUID(label: str) -> str:  # noqa: N802 - a uuid4 per label
    import hashlib
    import uuid

    raw = bytearray(hashlib.sha256(label.encode()).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def _close_body(h, reason="deleted") -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": "password",
        "reason": reason,
    }


async def _start(h, label="a", script=None, **extra) -> tuple[str, object]:
    """Start a background process (by default one that runs until killed); return its id and
    its fake helper."""
    h.exec_scripts.append(script if script is not None else {"hang": True})
    started = await h.daemon.start_process(
        h.process_body(rid=f"op:{GEN_UUID('start/' + label)}", **extra)
    )
    return started["process_id"], h.processes[-1]


def _exits(h) -> list[dict]:
    return [r for r in records(h) if r["op"] == "process_exit"]


def _story(entries) -> list[tuple]:
    return [
        (r["op"], r["stage"], r["observer"])
        for r in (e["record"] if "record" in e else e for e in entries)
        if r["op"] in STORY
    ]


def _assert_like_the_vector(h, name: str) -> None:
    vector = VECTORS[name]
    assert vector["expected"]["state"] == "complete", vector["expected"]
    assert _story(h.daemon.sequencer.entries) == _story(vector["records"]), name


def _complete(h) -> dict:
    result = h.check()
    assert result["state"] == "complete", result
    return result


def _short_attribution(h, monkeypatch) -> None:
    """The attribution window in three looks (no waiting), as a loaded podman exec sees it."""
    real_attribute = h.proctree.attribute

    async def short(before, **kwargs):
        return await real_attribute(before, **{**kwargs, "attempts": 3, "step": 0})

    monkeypatch.setattr(h.proctree, "attribute", short)


def _fail_exit_appends(h, monkeypatch, times: int = 1) -> list[dict]:
    """The next ``times`` ``process_exit`` appends raise ``TranscriptUnavailable``; returns
    the data each refused append carried."""
    sequencer = h.daemon.sequencer
    real_append = sequencer.append_locked
    refused: list[dict] = []

    def append(op, stage, data, **kwargs):
        if op == "process_exit" and len(refused) < times:
            refused.append(data)
            raise TranscriptUnavailable("refused for the test")
        return real_append(op, stage, data, **kwargs)

    monkeypatch.setattr(sequencer, "append_locked", append)
    return refused


# one process_exit per started process ---------------------------------------------------------


async def test_a_process_that_exits_by_itself_gets_its_exit_with_its_stored_streams(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(
        h,
        script={"hang": True, "stdout": [b"Serving HTTP\n"], "stderr": [b"warn\n"]},
    )
    assert not _exits(h)
    helper.finish(3)
    await _until(lambda: bool(_exits(h)))
    (record,) = _exits(h)
    data = record["data"]
    assert (data["status"], data["exit_code"], data["signal"]) == ("exited", 3, None)
    assert data["drained"] is True and data["process_id"] == process_id
    assert data["stdout"] == {
        "sha256": __import__("hashlib").sha256(b"Serving HTTP\n").hexdigest(),
        "bytes": 13,
        "total_bytes": 13,
        "truncated": False,
    }
    assert h.store.get_output(data["stdout"]["sha256"]) == b"Serving HTTP\n"
    assert h.store.get_output(data["stderr"]["sha256"]) == b"warn\n"
    # its root is forgotten, as an exec's is: a later root reusing the pid is attributed
    assert helper.pid_root not in h.proctree.known_roots
    assert helper.pid_root not in h.proctree.identities
    assert (record["observer"], record["request_id"], record["caller_kind"]) == (
        "sandboxd",
        None,
        None,
    )
    assert h.killed == []
    await h.daemon.close(_close_body(h))
    result = _complete(h)
    assert result["processes"] == {"started": 1, "exited": 1}
    _assert_like_the_vector(h, "valid_process_exits_by_itself")


async def test_a_stop_records_the_killed_exit_before_its_outcome(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h, script={"hang": True, "stdout": [b"up\n"]})
    stopped = await h.daemon.stop_process(process_id, _stop_query(h, "stop"))
    assert stopped["killed"] is True and helper.killed
    ops_ = [(r["op"], r["stage"]) for r in records(h)][-3:]
    assert ops_ == [
        ("process_stop", "accept"),
        ("process_exit", "outcome"),
        ("process_stop", "outcome"),
    ]
    data = _exits(h)[0]["data"]
    assert (data["status"], data["exit_code"], data["signal"], data["drained"]) == (
        "killed",
        None,
        9,
        True,
    )
    assert h.store.get_output(data["stdout"]["sha256"]) == b"up\n"
    assert stopped["records"]["outcome_seq"] == _exits(h)[0]["seq"] + 1
    # a replay answers from the stored stop; a later stop kills nothing and records no exit
    again = await h.daemon.stop_process(process_id, _stop_query(h, "stop"))
    assert again == stopped
    other = await h.daemon.stop_process(process_id, _stop_query(h, "stop-2"))
    assert other["killed"] is False and len(_exits(h)) == 1
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_a_process_that_exited_before_its_stop_is_not_killed(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h)
    helper.finish(0)
    await _until(lambda: bool(_exits(h)))
    stopped = await h.daemon.stop_process(process_id, _stop_query(h, "stop"))
    assert stopped["killed"] is False
    assert [r["data"]["status"] for r in _exits(h)] == ["exited"]
    await h.daemon.close(_close_body(h))
    _complete(h)
    _assert_like_the_vector(h, "valid_process_exited_before_its_stop")


async def test_a_stop_racing_the_exit_waits_for_it_and_kills_nothing(
    tmp_path, monkeypatch
):
    """The process ends while its exit drains (its supervisor records ``exited``); a stop then
    waits for that record and says ``killed: false``."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h)
    gate = asyncio.Event()
    real_drain = h.operations.drain

    async def slow_drain(procs, bound):
        await gate.wait()
        return await real_drain(procs, bound)

    monkeypatch.setattr(h.operations, "drain", slow_drain)
    helper.finish(0)
    await _until(lambda: h.operations.processes[process_id].finishing is not None)
    stop = asyncio.ensure_future(
        h.daemon.stop_process(process_id, _stop_query(h, "stop"))
    )
    await _until(lambda: records(h)[-1]["op"] == "process_stop")
    gate.set()
    stopped = await stop
    assert stopped["killed"] is False and h.killed == []
    seqs = [(r["op"], r["stage"]) for r in records(h)][-3:]
    assert seqs == [
        ("process_stop", "accept"),
        ("process_exit", "outcome"),
        ("process_stop", "outcome"),
    ]
    assert _exits(h)[0]["data"]["status"] == "exited"
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_the_close_kills_every_live_process_before_the_final_summary(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    first, one = await _start(h, "a")
    second, two = await _start(h, "b")
    await h.daemon.close(_close_body(h))
    assert one.killed and two.killed
    tail = [(r["op"], r["stage"]) for r in records(h)][-6:]
    assert tail == [
        ("close", "accept"),
        ("process_exit", "outcome"),
        ("process_exit", "outcome"),
        ("egress_summary", "outcome"),
        ("egress_health", "outcome"),
        ("close", "outcome"),
    ]
    assert [r["data"]["process_id"] for r in _exits(h)] == [first, second]
    assert {r["data"]["status"] for r in _exits(h)} == {"killed"}
    assert _complete(h)["processes"] == {"started": 2, "exited": 2}
    _assert_like_the_vector(h, "valid_processes_killed_at_the_close")


async def test_a_lifetime_close_kills_the_live_processes_too(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    await _start(h)
    h.clock.advance(h.session["lifetime_max_seconds"])
    await _until(lambda: h.daemon.sequencer.closed)
    assert [r["data"]["status"] for r in _exits(h)] == ["killed"]
    assert _complete(h)["close_reason"] == "lifetime_expired"


async def test_an_exited_process_at_the_close_gets_no_second_exit(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    _process_id, helper = await _start(h)
    helper.finish(0)
    await _until(lambda: bool(_exits(h)))
    await h.daemon.close(_close_body(h))
    assert len(_exits(h)) == 1 and h.killed == []
    _complete(h)


async def test_an_exit_whose_append_failed_stays_live_and_the_close_records_it(
    tmp_path, monkeypatch
):
    """The first ``process_exit`` append fails. The process is not taken as exited (its view says
    running, with no exit), and the close appends that same exit, so the chain is complete."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h)
    refused = _fail_exit_appends(h, monkeypatch)
    helper.finish(4)
    proc = h.operations.processes[process_id]
    await _until(lambda: bool(refused) and proc.finishing is None)
    view = h.daemon.process_view(process_id)
    assert (view["state"], view["exit"], view["records"]["exit_seq"]) == (
        "running",
        None,
        None,
    )
    await h.daemon.close(_close_body(h))
    (record,) = _exits(h)
    assert record["data"] == refused[0]  # the same data, appended once
    assert (record["data"]["status"], record["data"]["exit_code"]) == ("exited", 4)
    assert h.killed == []  # it had ended: the close kills nothing for it
    assert _complete(h)["processes"] == {"started": 1, "exited": 1}
    view = h.daemon.process_view(process_id)
    assert (view["state"], view["records"]["exit_seq"]) == ("exited", record["seq"])


async def test_a_stop_whose_exit_append_failed_is_retried_by_the_next_stop(
    tmp_path, monkeypatch
):
    """The first stop kills the tree but its ``process_exit`` cannot be appended (the stop is
    503 ``transcript_unavailable``); the next stop appends that exit before its outcome and
    says ``killed: false`` (the first stop killed it)."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h)
    _fail_exit_appends(h, monkeypatch)
    with pytest.raises(ApiError) as caught:
        await h.daemon.stop_process(process_id, _stop_query(h, "stop-1"))
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    assert helper.killed and not _exits(h)
    stopped = await h.daemon.stop_process(process_id, _stop_query(h, "stop-2"))
    assert stopped["killed"] is False
    (record,) = _exits(h)
    assert record["data"]["status"] == "killed"
    assert [(r["op"], r["stage"]) for r in records(h)][-3:] == [
        ("process_stop", "accept"),
        ("process_exit", "outcome"),
        ("process_stop", "outcome"),
    ]
    await h.daemon.close(_close_body(h))
    _complete(h)


# the stored cap and the log copy -------------------------------------------------------------


async def test_output_past_the_cap_is_counted_and_the_process_keeps_running(tmp_path):
    """64 MiB stored per stream; past it every byte is still read, counted and copied to the
    log_path copier, and the process is never killed for it (an exec is)."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h, log_path="/srv/server.log")
    chunk = b"x" * MIB
    total = STORED_STREAM_BYTES + 3 * MIB + 7
    for _ in range(STORED_STREAM_BYTES // MIB + 3):
        helper.stdout.feed(chunk)
    helper.stdout.feed(b"y" * 7)
    copier = h.log_copiers[0]
    await _until(lambda: len(copier.stdin.data) == total, rounds=20000)
    proc = h.operations.processes[process_id]
    assert proc.stdout.total == total and proc.stdout.capped
    assert helper.returncode is None and h.killed == []  # still running
    view = h.daemon.process_view(process_id)
    assert view["state"] == "running" and view["exit"] is None
    helper.finish(0)
    await _until(lambda: bool(_exits(h)))
    stdout = _exits(h)[0]["data"]["stdout"]
    assert stdout["bytes"] == STORED_STREAM_BYTES
    assert stdout["total_bytes"] == total and stdout["truncated"] is True
    assert h.store.get_output(stdout["sha256"]) == b"x" * STORED_STREAM_BYTES
    assert (
        bytes(copier.stdin.data) == chunk * (STORED_STREAM_BYTES // MIB + 3) + b"y" * 7
    )
    assert copier.stdin.closed  # its input ends with the process
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_the_log_copier_runs_as_the_processes_user_and_gets_every_byte(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    _pid, helper = await _start(
        h,
        script={"hang": True, "stdout": [b"out\n"], "stderr": [b"err\n"]},
        log_path="/tmp/../tmp/app.log",
        user="app",
    )
    copier = h.log_copiers[0]
    assert copier.argv[-5:] == [
        "sbx-" + h.sandbox_id,
        "sh",
        "-c",
        'exec cat >>"$0"',
        "/tmp/app.log",
    ]
    assert "--user=app" in copier.argv and "--interactive" in copier.argv
    await _until(lambda: len(copier.stdin.data) == 8)
    assert sorted([bytes(copier.stdin.data[:4]), bytes(copier.stdin.data[4:])]) == [
        b"err\n",
        b"out\n",
    ]
    helper.finish(0)
    await _until(lambda: bool(_exits(h)))
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_a_log_copier_that_ends_stops_the_copy_not_the_capture(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    _pid, helper = await _start(h, log_path="/tmp/app.log")
    copier = h.log_copiers[0]
    copier.finish(1)  # e.g. the file could not be opened
    helper.stdout.feed(b"kept\n")
    helper.finish(0)
    await _until(lambda: bool(_exits(h)))
    stdout = _exits(h)[0]["data"]["stdout"]
    assert h.store.get_output(stdout["sha256"]) == b"kept\n"
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_a_stalled_log_copier_is_killed_and_the_capture_goes_on(tmp_path):
    """The workload made ``log_path`` a FIFO nobody reads (or stopped its cat). The copier gets
    ``LOG_COPY_STALL_SECONDS`` to take a chunk, then it is killed and the copy ends; sandboxd keeps
    reading both pipes, and the process's own exit is recorded."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h, log_path="/srv/fifo")
    copier = h.log_copiers[0]
    copier.stdin.stalled = True
    proc = h.operations.processes[process_id]
    helper.stdout.feed(b"first\n")
    await _until(lambda: len(copier.stdin.data) == 6)
    helper.stdout.feed(b"second\n")
    for _ in range(50):
        await asyncio.sleep(0)
    assert proc.stdout.total == 6  # the pump waits for the copier, within its bound
    h.exec_clock.advance(ops.LOG_COPY_STALL_SECONDS)
    await _until(lambda: proc.stdout.total == 13)
    assert copier.killed and copier.pid_root in h.killed and proc.log is None
    helper.finish(0)
    await _until(lambda: bool(_exits(h)))
    data = _exits(h)[0]["data"]
    assert (data["status"], data["exit_code"], data["drained"]) == ("exited", 0, True)
    assert h.store.get_output(data["stdout"]["sha256"]) == b"first\nsecond\n"
    assert bytes(copier.stdin.data) == b"first\n"
    assert h.daemon.process_view(process_id)["state"] == "exited"
    await h.daemon.close(_close_body(h))
    _complete(h)


# the drain bounds ----------------------------------------------------------------------------


async def test_a_drain_cut_at_the_bound_records_drained_false(tmp_path):
    """The tree is killed but a descendant keeps the pipes open: the stop drains for 2 s, then
    records ``drained: false`` before its outcome."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h, script={"hang": True, "linger": True})
    stop = asyncio.ensure_future(
        h.daemon.stop_process(process_id, _stop_query(h, "stop"))
    )
    await _until(lambda: helper.killed)
    for _ in range(50):
        await asyncio.sleep(0)
    assert not stop.done()
    h.exec_clock.advance(ops.PROCESS_DRAIN_SECONDS - 0.5)
    for _ in range(50):
        await asyncio.sleep(0)
    assert not stop.done()
    h.exec_clock.advance(0.5)
    stopped = await asyncio.wait_for(stop, 5)
    assert stopped["killed"] is True
    data = _exits(h)[0]["data"]
    assert (data["status"], data["drained"]) == ("killed", False)
    assert [(r["op"], r["stage"]) for r in records(h)][-2:] == [
        ("process_exit", "outcome"),
        ("process_stop", "outcome"),
    ]
    await h.daemon.close(_close_body(h))
    _complete(h)


@pytest.mark.parametrize(
    "kill_rc, reap_after, exit_code",
    [(3, 0.01, 3), (-9, 0, None)],
    ids=["its-own-status", "sigkill"],
)
async def test_a_helper_the_drain_killed_is_reaped_before_its_exit_is_read(
    tmp_path, kill_rc, reap_after, exit_code
):
    """The process already ended (its root is gone) but its helper has not returned: a descendant
    holds the pipes. The stop's drain is cut at its bound and the helper is killed; sandboxd awaits
    it before it reads the status. A helper that had ended with its own status records it;
    sandboxd's SIGKILL of the helper is never recorded as the process's signal (both null: the
    status was never reported)."""
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(
        h,
        script={
            "hang": True,
            "linger": True,
            "reap_after": reap_after,
            "kill_rc": kill_rc,
        },
    )
    h.roots.discard(helper.pid_root)
    helper.pid_root = None  # its tree is gone; only the helper remains
    stop = asyncio.ensure_future(
        h.daemon.stop_process(process_id, _stop_query(h, "stop"))
    )
    await _until(lambda: bool(h.exec_clock.waiters))
    h.exec_clock.advance(ops.PROCESS_DRAIN_SECONDS)
    stopped = await asyncio.wait_for(stop, 5)
    assert stopped["killed"] is False and helper.killed
    data = _exits(h)[0]["data"]
    assert (data["status"], data["exit_code"], data["signal"], data["drained"]) == (
        "exited",
        exit_code,
        None,
        False,
    )
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_the_close_drains_its_processes_together_within_one_bound(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    await _start(h, "a", script={"hang": True, "linger": True})
    await _start(h, "b", script={"hang": True, "linger": True})
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: all(p.killed for p in h.processes))
    for _ in range(50):
        await asyncio.sleep(0)
    h.exec_clock.advance(ops.PROCESS_DRAIN_SECONDS)
    await asyncio.wait_for(close, 5)
    assert [r["data"]["drained"] for r in _exits(h)] == [False, False]
    _complete(h)


async def test_the_sigterm_close_is_signed_within_5_s_with_a_process_writing(tmp_path):
    """SIGTERM while a process writes continuously and its pipes never close: the kills and
    the 0.5 s drain fit in the 5 s SIGTERM close, and the cut drain says ``drained: false``.
    """
    h = Harness(tmp_path)
    h.operations.sleep = asyncio.sleep  # the drain bound in real time
    await h.begin()
    _pid, helper = await _start(h, script={"hang": True, "linger": True})
    writing = True

    async def writer():
        while writing:
            helper.stdout.feed(b"z" * 65536)
            await asyncio.sleep(0.001)

    feeder = asyncio.ensure_future(writer())
    try:
        started = time.monotonic()
        await sigterm_close(h.daemon, close_seconds=5, exit_seconds=9)
        elapsed = time.monotonic() - started
    finally:
        writing = False
        await feeder
    assert h.daemon.sequencer.closed and elapsed < 5, elapsed
    assert elapsed >= ops.PROCESS_DRAIN_SIGTERM_SECONDS - 0.05, elapsed
    data = _exits(h)[0]["data"]
    assert (data["status"], data["drained"]) == ("killed", False)
    assert data["stdout"]["total_bytes"] > 0
    assert _complete(h)["close_reason"] == "monitor_lost"
    _assert_like_the_vector(h, "valid_sigterm_close_with_a_cut_drain")


async def test_a_sigterm_during_a_requested_close_cuts_its_drain(tmp_path):
    h = Harness(tmp_path)
    h.operations.sleep = asyncio.sleep
    await h.begin()
    await _start(h, script={"hang": True, "linger": True})
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: h.processes[-1].killed)
    started = time.monotonic()
    await sigterm_close(h.daemon, close_seconds=5, exit_seconds=9)
    await close
    assert time.monotonic() - started < ops.PROCESS_DRAIN_SECONDS
    assert _exits(h)[0]["data"]["drained"] is False
    _complete(h)


# starts that do not complete ------------------------------------------------------------------


async def test_an_unidentified_process_is_outcome_unknown_with_no_tree_and_no_exit(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    real_attribute = h.proctree.attribute

    async def short(before, **kwargs):
        return await real_attribute(before, **{**kwargs, "attempts": 3, "step": 0})

    monkeypatch.setattr(h.proctree, "attribute", short)
    h.exec_scripts.append({"hang": True, "unseen": True})
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body())
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    helper = h.processes[-1]
    assert helper.killed  # its helper is stopped: nothing was identified to kill
    outcome = [r for r in records(h) if r["op"] == "process_start"][-1]
    assert outcome["data"] == {"status": "outcome_unknown"}
    assert not h.operations.processes and not h.operations.starting
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)
    _assert_like_the_vector(h, "valid_process_start_outcome_unknown_has_no_exit")


async def test_a_late_root_of_an_unidentified_process_is_killed_by_the_sweep(
    tmp_path, monkeypatch
):
    """The process's root appears just after the attribution window. The start is
    ``outcome_unknown``, its helper is killed, and the one look under the process-tree lock kills
    the late root too (any tree sandboxd started for it is killed).
    """
    h = Harness(tmp_path)
    await h.begin()

    async def missed(before, **kwargs):
        return None  # its root was not seen within the window; it is there just after

    monkeypatch.setattr(h.proctree, "attribute", missed)
    h.exec_scripts.append({"hang": True, "orphan": True})
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body())
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    helper = h.processes[-1]
    assert helper.killed and helper.pid_root in h.killed
    assert helper.pid_root not in h.roots  # the process itself, not only its helper
    assert [r["data"] for r in records(h) if r["op"] == "process_start"][-1] == {
        "status": "outcome_unknown"
    }
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)


async def test_the_sweep_kills_its_own_late_root_while_an_execs_root_is_unseen(
    tmp_path, monkeypatch
):
    """A refused start's sweep looks for its own call's root by its token, so a running exec whose
    root was not seen no longer stops it (before, the sweep then killed nothing: a late root could
    have been the exec's) and that exec's root is never taken. Once that exec has ended, a refused
    start sweeps the same way; a root that is not its own is never killed.
    """
    h = Harness(tmp_path)
    await h.begin()

    async def missed(before, **kwargs):
        return None

    monkeypatch.setattr(h.proctree, "attribute", missed)
    h.exec_scripts.append({"hang": True})
    status, _view = await h.daemon.exec(h.exec_body("e-1"))
    assert status == 202
    await _until(lambda: bool(h.processes))  # spawned under the process-tree lock
    exec_helper = h.processes[-1]
    h.exec_scripts.append({"hang": True, "orphan": True})
    with pytest.raises(ApiError):
        await h.daemon.start_process(h.process_body(rid=f"op:{GEN_UUID('start/1')}"))
    first = h.processes[-1]
    assert first.killed  # its own helper is still killed
    assert exec_helper.pid_root not in h.killed and not exec_helper.killed
    assert first.pid_root in h.killed  # its own late root, by its token
    exec_helper.finish(0)
    await _until(lambda: h.daemon.execs["e-1"].task.done())
    h.exec_scripts.append({"hang": True, "orphan": True})
    with pytest.raises(ApiError):
        await h.daemon.start_process(h.process_body(rid=f"op:{GEN_UUID('start/2')}"))
    second = h.processes[-1]
    # the exec has ended: the sweep kills its own start's late root, and only it
    assert second.pid_root in h.killed
    assert h.killed.count(first.pid_root) == 1 and exec_helper.pid_root not in h.killed
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)


async def test_a_log_copier_not_identified_refuses_the_start_before_the_process(
    tmp_path, monkeypatch
):
    """podman exec is slower than the attribution window, so the copier's cat
    would appear only in the process's own window, and be taken for its root. The copier is
    still running, its root unseen: the start is refused ``outcome_unknown`` before the
    process is spawned, the copier is killed and no ``process_exit`` is recorded."""
    h = Harness(tmp_path)
    await h.begin()
    _short_attribution(h, monkeypatch)
    h.late_log_root = True
    h.exec_scripts.append({"hang": True})
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body(log_path="/srv/server.log"))
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    (copier,) = h.log_copiers
    assert copier.killed
    assert h.processes == []  # the process itself was never spawned
    assert [r["data"] for r in records(h) if r["op"] == "process_start"][-1] == {
        "status": "outcome_unknown"
    }
    assert not h.operations.processes and not h.operations.starting
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)


async def test_a_log_copier_seen_only_after_its_window_is_killed_by_the_sweep(
    tmp_path, monkeypatch
):
    """The copier's root is there just after its attribution window: the refused start's sweep
    kills it (its tree, not only its podman helper)."""
    h = Harness(tmp_path)
    await h.begin()
    real_attribute = h.proctree.attribute
    calls = []

    async def attribute(before, **kwargs):
        calls.append(before)
        if len(calls) == 1:
            return None  # the copier's root, not seen in time
        return await real_attribute(before, **kwargs)

    monkeypatch.setattr(h.proctree, "attribute", attribute)
    h.orphan_log_copiers = True
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body(log_path="/tmp/x.log"))
    assert caught.value.code == "transcript_unavailable"
    (copier,) = h.log_copiers
    assert copier.killed and copier.pid_root in h.killed
    assert copier.pid_root not in h.roots  # its cat, not only its podman helper
    assert h.processes == [] and len(calls) == 1
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)


async def test_a_log_copier_that_cannot_start_fails_the_start_before_the_process(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    h.log_copier_rc = 127  # no sh in the image
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body(log_path="/tmp/x.log"))
    assert (caught.value.status, caught.value.code) == (400, "invalid_request")
    assert h.processes == []  # the process itself never started
    outcome = [r for r in records(h) if r["op"] == "process_start"][-1]
    assert outcome["data"] == {"status": "failed", "error_code": "invalid_request"}
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)
    _assert_like_the_vector(h, "valid_process_start_failed_has_no_exit")


async def test_a_helper_that_cannot_spawn_fails_the_start(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    await h.begin()
    real_spawn = h.podman._spawner

    async def spawn(*argv, **kwargs):
        if "exec" in argv:
            raise OSError(11, "Resource temporarily unavailable")
        return await real_spawn(*argv, **kwargs)

    monkeypatch.setattr(h.podman, "_spawner", spawn)
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body())
    assert caught.value.code == "invalid_request"
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)


async def test_a_start_whose_outcome_is_not_recorded_has_its_tree_killed(
    tmp_path, monkeypatch
):
    """The completed outcome cannot be appended (it is settled ``outcome_unknown``): the
    process it started is killed and never gets a ``process_exit``."""
    h = Harness(tmp_path)
    await h.begin()
    sequencer = h.daemon.sequencer
    real_append = sequencer.append_locked
    refused = []

    def append(op, stage, data, **kwargs):
        if (
            op == "process_start"
            and stage == "outcome"
            and data.get("status") == "completed"
        ):
            refused.append(data)
            raise TranscriptUnavailable("refused for the test")
        return real_append(op, stage, data, **kwargs)

    monkeypatch.setattr(sequencer, "append_locked", append)
    h.exec_scripts.append({"hang": True})
    with pytest.raises(ApiError):
        await h.daemon.start_process(h.process_body())
    assert refused and h.processes[-1].killed and h.killed
    assert not h.operations.processes
    await h.daemon.close(_close_body(h))
    assert not _exits(h)
    _complete(h)


async def test_a_sigterm_during_a_start_leaves_no_tree_and_no_exit(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    gate = asyncio.Event()
    real_attribute = h.proctree.attribute

    async def held(before, **kwargs):
        await gate.wait()
        return await real_attribute(before, **kwargs)

    monkeypatch.setattr(h.proctree, "attribute", held)
    h.exec_scripts.append({"hang": True})
    start = asyncio.ensure_future(h.daemon.start_process(h.process_body()))
    await _until(lambda: bool(h.processes))
    await sigterm_close(h.daemon, close_seconds=5, exit_seconds=9)
    with pytest.raises(ApiError):
        await start
    assert h.processes[-1].killed
    assert [r["data"] for r in records(h) if r["op"] == "process_start"][-1] == {
        "status": "outcome_unknown"
    }
    assert not _exits(h)
    _complete(h)


async def test_a_process_seen_ending_before_attribution_completes_and_exits(tmp_path):
    """It ran and ended (or podman refused it: its stderr says so) before its tree was seen:
    a completed start with its exit at once, the exit code podman's."""
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append(
        {"rc": 127, "stderr": [b"Error: executable file not found\n"]}
    )
    started = await h.daemon.start_process(h.process_body(argv=["nosuch"]))
    await _until(lambda: bool(_exits(h)))
    data = _exits(h)[0]["data"]
    assert data["process_id"] == started["process_id"]
    assert (data["status"], data["exit_code"]) == ("exited", 127)
    assert b"executable file not found" in h.store.get_output(data["stderr"]["sha256"])
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_a_helper_killed_by_a_signal_records_the_signal_and_kills_the_tree(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    _pid, helper = await _start(h)
    root = helper.pid_root
    helper.finish(-9)  # the podman helper was OOM-killed; its process may outlive it
    h.roots.add(root)
    await _until(lambda: bool(_exits(h)))
    data = _exits(h)[0]["data"]
    assert (data["status"], data["exit_code"], data["signal"]) == ("exited", None, 9)
    assert root in h.killed
    await h.daemon.close(_close_body(h))
    _complete(h)


# the live-process bound ----------------------------------------------------------------------


async def test_at_most_max_live_processes_run_at_once(tmp_path):
    """Each live process holds its helpers, pipes and stored chunks; one start past
    ``MAX_LIVE_PROCESSES`` is 429 ``too_many_operations`` before any record, and there is room again
    once a ``process_exit`` is recorded."""
    h = Harness(tmp_path)
    await h.begin()
    helpers = []
    for index in range(MAX_LIVE_PROCESSES):
        _pid, helper = await _start(h, f"p{index}")
        helpers.append(helper)
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body(rid=f"op:{GEN_UUID('over')}"))
    assert (caught.value.status, caught.value.code) == (429, "too_many_operations")
    assert len(records(h)) == count  # before any record
    helpers[0].finish(0)
    await _until(lambda: len(_exits(h)) == 1)
    await _start(h, "after")
    await h.daemon.close(_close_body(h))
    assert _complete(h)["processes"] == {
        "started": MAX_LIVE_PROCESSES + 1,
        "exited": MAX_LIVE_PROCESSES + 1,
    }


async def test_starts_in_flight_count_toward_the_live_process_bound(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    for index in range(MAX_LIVE_PROCESSES - 1):
        await _start(h, f"p{index}")
    gate = asyncio.Event()
    real_attribute = h.proctree.attribute

    async def held(before, **kwargs):
        await gate.wait()
        return await real_attribute(before, **kwargs)

    monkeypatch.setattr(h.proctree, "attribute", held)
    h.exec_scripts.append({"hang": True})
    last = asyncio.ensure_future(
        h.daemon.start_process(h.process_body(rid=f"op:{GEN_UUID('last')}"))
    )
    await _until(lambda: len(h.processes) == MAX_LIVE_PROCESSES)
    over = asyncio.ensure_future(
        h.daemon.start_process(h.process_body(rid=f"op:{GEN_UUID('over')}"))
    )
    # refused at once, never queued behind the held start
    await asyncio.wait({over}, timeout=5)
    assert over.done()
    with pytest.raises(ApiError) as caught:
        over.result()
    assert caught.value.code == "too_many_operations"
    gate.set()
    assert (await last)["process_id"]
    await h.daemon.close(_close_body(h))
    _complete(h)


# GET /processes/{process_id} -----------------------------------------------------------------


async def test_the_process_route_reads_its_state_exit_and_records(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    process_id, helper = await _start(h, script={"hang": True, "stdout": [b"hi\n"]})
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        count = len(records(h))
        response = await client.get(f"/processes/{process_id}")
        assert response.status == 200
        view = await response.json()
        start_seq = [r for r in records(h) if r["op"] == "process_start"][-1]["seq"]
        assert view == {
            "process_id": process_id,
            "state": "running",
            "exit": None,
            "records": {"start_seq": start_seq, "exit_seq": None},
        }
        helper.finish(0)
        await _until(lambda: bool(_exits(h)))
        view = await (await client.get(f"/processes/{process_id}")).json()
        exit_record = _exits(h)[0]
        assert view["state"] == "exited" and view["exit"] == exit_record["data"]
        assert view["records"] == {
            "start_seq": start_seq,
            "exit_seq": exit_record["seq"],
        }
        digest = view["exit"]["stdout"]["sha256"]
        body = await (await client.get(f"/outputs/{digest}")).read()
        assert body == b"hi\n"
        assert (
            len(records(h)) == count + 1
        )  # reads write nothing; only the exit was added
        h.exec_scripts.append({"hang": True})
        await h.daemon.exec(h.exec_body("e-1"))
        for missing in ("p-unknown", "e-1"):
            response = await client.get(f"/processes/{missing}")
            assert response.status == 404
            assert (await response.json())["error_code"] == "process_not_found"
    finally:
        await client.close()


async def test_a_runner_td_refuses_the_process_route(tmp_path):
    h = RunnerHarness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        response = await client.get("/processes/p-1")
        assert response.status == 409
        assert (await response.json())["error_code"] == "role_refused"
    finally:
        await client.close()


# record v3, the isolation self-check in open, v3 only ---------------------------------------


async def test_every_record_is_v4_and_open_carries_the_isolation_self_check(tmp_path):
    """The producer writes record v4 only; an isolated ``open`` names its boundary beside the
    isolation self-check, and an isolated chain has no ``cotenancy``.
    """
    h = Harness(tmp_path)
    await h.begin()
    await _start(h)
    await h.daemon.close(_close_body(h))
    assert {r["schema"] for r in records(h)} == {ss.RECORD_SCHEMA_V4}
    assert records(h)[0]["data"] == {
        "boundary": {"mode": "isolated"},
        "isolation": GEN.ISOLATION_V3["tdx"],
        "state": "bootstrap",
    }
    for record in records(h):
        ss.validate_record_v4(record, session=h.session, mode="full")
    assert "cotenancy" not in {r["op"] for r in records(h)}
    _complete(h)


async def test_an_sev_snp_sandbox_signs_its_own_isolation(tmp_path):
    from .harness import session_material

    h = Harness(tmp_path, material=session_material(tee="sev-snp"))
    await h.begin()
    assert records(h)[0]["data"]["isolation"]["devices"]["/dev/sev-guest"] == "hidden"
    assert records(h)[0]["data"]["isolation"]["devices"]["/dev/tdx_guest"] == "absent"
    await h.daemon.close(_close_body(h))
    _complete(h)


async def test_the_sequencer_serves_session_v4_only(tmp_path):
    """The producer is v4: a v1 or a v3 session is refused."""
    from chutes_sandboxd.store import Store

    boot_key = GEN.rsa_key("boot-rsa")
    session, _signature, _payload, _leaf, key = GEN.make_session(
        boot_key, GEN.boot_certificate(boot_key, "boot-rsa")
    )
    assert session["schema"] == ss.SESSION_SCHEMA
    with pytest.raises(ValueError, match="v4"):
        Sequencer(session, key, Store(tmp_path / "s"))
    v3 = GEN.session_v3(session, runtime=GEN.RUNTIME_TMPFS_V2, tee="tdx")
    ss.validate_session_v3(v3)
    with pytest.raises(ValueError, match="v4"):
        Sequencer(v3, key, Store(tmp_path / "s3"))


async def test_serve_signs_the_self_checks_dict_into_open(tmp_path, monkeypatch):
    """``__main__.serve`` hands ``self_check()``'s dict to the daemon it signs ``open`` with."""
    from chutes_sandboxd import __main__ as sandboxd_main

    isolation = GEN.ISOLATION_V3["sev-snp"]
    seen = {}

    class Stop(Exception):
        pass

    class Launch:
        sandbox_id = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
        session = {
            "sandbox_id": sandbox_id,
            "role": "console",
            "schema": ss.SESSION_SCHEMA_V4,
        }
        session_signature = ""
        serving_cert_pem = b""
        transcript_key = None
        storage_mode = "tmpfs"
        release_key = None
        ledger_open = None
        image_store = None
        oci_runtime = None

    def daemon(**kwargs):
        seen.update(kwargs)
        raise Stop

    monkeypatch.setattr(sandboxd_main, "self_check", lambda: isolation)
    monkeypatch.setattr(sandboxd_main, "load_launch", lambda *args: Launch())
    monkeypatch.setattr(sandboxd_main, "Sandboxd", daemon)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(tmp_path / "runtime"))
    with pytest.raises(Stop):
        await sandboxd_main.serve(Launch.sandbox_id)
    assert seen["isolation"] is isolation

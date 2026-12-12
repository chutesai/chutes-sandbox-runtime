"""A gVisor slot's exec attribution and tree kill over a fake runsc.

The fake keeps a container's sandbox processes (``UID PID PPID PGID``) and its exec sessions'
internal PID records under a ``userdata`` directory, as the measured exec wrapper makes runsc write
them (``<userdata>/<exec session>/exec_pid.internal``), answers ``runsc ps`` with the table and
``runsc kill --pid=<p> <id> KILL`` by ending that process (its children re-parented to PID 1,
keeping their process group), and records every call. Function-based tests.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import oci_runtime
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import OperationFailed
from chutes_sandboxd.podman import Podman
from chutes_sandboxd.proctree import (
    GvisorProcTree,
    PsRow,
    PsUnreadable,
    RunscProcSource,
    RunscRunner,
    parse_ps_table,
)

from .harness import FIXTURES, Harness, tar_of

SANDBOX_ID = "3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b"
CONTAINER_ID = "297e857e8dfce2778c4c89dceba426f8d5c8abd5825b74b47d25ace008618d39"
HEADER = "UID       PID       PPID      PGID      C         TTY       STIME     TIME      CMD"


class FakeRunsc:
    """A gVisor container's processes and exec records, and the runsc calls on them."""

    def __init__(self, userdata):
        self.userdata = userdata
        self.userdata.mkdir(parents=True, exist_ok=True)
        self.rows: dict[int, list] = {1: [0, 1, 0, 1, "sleep"]}
        self.calls: list[tuple] = []
        self.before_ps = None
        self.after_ps = None
        self.ps_rc = 0
        self.fail_kill: set[int] = set()

    def process(self, pid, ppid, pgid=None, *, cmd="sh", uid=0):
        self.rows[pid] = [uid, pid, ppid, pid if pgid is None else pgid, cmd]

    def exec_record(self, session, pid):
        directory = self.userdata / session
        directory.mkdir(exist_ok=True)
        (directory / oci_runtime.INTERNAL_PID_FILE).write_text(f"{pid}\n")

    def end_exec(self, session):
        shutil.rmtree(self.userdata / session, ignore_errors=True)

    def table(self) -> str:
        lines = [HEADER]
        for uid, pid, ppid, pgid, cmd in sorted(self.rows.values(), key=lambda r: r[1]):
            lines.append(f"{uid} {pid} {ppid} {pgid} 0 ? 17:44 0s {cmd}")
        return "\n".join(lines) + "\n"

    def run(self, *arguments):
        self.calls.append(arguments)
        if arguments[0] == "ps":
            assert arguments == ("ps", CONTAINER_ID)
            if self.before_ps is not None:
                hook, self.before_ps = self.before_ps, None
                hook()
            out = self.table()
            if self.after_ps is not None:
                hook, self.after_ps = self.after_ps, None
                hook()
            return (self.ps_rc, out if self.ps_rc == 0 else "", "")
        assert arguments[0] == "kill" and arguments[2:] == (CONTAINER_ID, "KILL")
        pid = int(arguments[1].split("=", 1)[1])
        if pid in self.fail_kill or pid not in self.rows:
            return (128, "", f"error: kill {pid}: no such process\n")
        del self.rows[pid]
        for row in self.rows.values():
            if row[2] == pid:
                row[2] = 1  # re-parented to init, its process group kept
        return (0, "", "")

    def run_many(self, calls, bound=None):
        return [self.run(*call) for call in calls]

    async def run_async(self, *arguments):
        return self.run(*arguments)

    async def run_many_async(self, calls, bound=None):
        return self.run_many(calls, bound)

    def kills(self) -> list[int]:
        return [int(call[1].split("=")[1]) for call in self.calls if call[0] == "kill"]


class FakePodman:
    def __init__(self, root):
        self.paths = type("Paths", (), {"root": root})()


def world(tmp_path):
    userdata = tmp_path / "store" / "overlay-containers" / CONTAINER_ID / "userdata"
    runsc = FakeRunsc(userdata)
    source = RunscProcSource(FakePodman(tmp_path / "store"), runner=runsc)
    source.bind(CONTAINER_ID)
    assert source.userdata == userdata
    tree = GvisorProcTree(SANDBOX_ID, source=source, cgroup_root=tmp_path / "cgroup")
    return runsc, tree


# runsc ps's table -----------------------------------------------------------------------------


def test_runsc_ps_is_read_by_its_numeric_columns_only():
    text = (
        f"{HEADER}\n"
        "0 1 0 1 0 ? 17:44 0s sleep\n"
        "1000 3 0 3 0 ? 17:44 1s python3 -m http.server 8000\n"
        "65534 9 1 3 0 pts/0 17:45 0s sleep\n"
    )
    assert parse_ps_table(text) == [
        PsRow(0, 1, 0, 1),
        PsRow(1000, 3, 0, 3),
        PsRow(65534, 9, 1, 3),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[1,3,4]\n",  # --format=json prints the PIDs only at this release
        "UID PID PPID C TTY STIME TIME CMD\n0 1 0 0 ? 17:44 0s sleep\n",  # no PGID
        f"{HEADER}\n0 x 0 1 0 ? 17:44 0s sleep\n",
        f"{HEADER}\n0 1\n",
        f"{HEADER}\n0 -1 0 1 0 ? 17:44 0s sleep\n",
    ],
)
def test_a_table_this_source_cannot_read_is_refused(text):
    with pytest.raises(PsUnreadable):
        parse_ps_table(text)


# attribution ----------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_exec_root_is_its_exec_sessions_internal_pid_record(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.exec_record("a" * 64, 3)  # an exec already running
    before = tree.exec_roots()
    assert before == {3}
    runsc.process(6, 0)
    runsc.exec_record("b" * 64, 6)
    assert await tree.attribute(before) == 6
    assert tree.identities[6] == "b" * 64 and 6 in tree.known_roots
    # the listing is never read to attribute
    assert runsc.calls == []


@pytest.mark.asyncio
async def test_the_main_process_and_an_unbound_source_are_never_roots(tmp_path):
    runsc, tree = world(tmp_path)
    assert tree.exec_roots() == set()  # PID 1 has no record
    unbound = GvisorProcTree(
        SANDBOX_ID,
        source=RunscProcSource(FakePodman(tmp_path / "store"), runner=runsc),
        cgroup_root=tmp_path / "cgroup",
    )
    runsc.exec_record("a" * 64, 3)
    assert unbound.exec_roots() == set()
    assert unbound.descendants(3) == []

    async def no_sleep(seconds):
        return None

    unbound._sleep = no_sleep
    assert await unbound.attribute(set(), attempts=3, step=0) is None
    assert runsc.calls == []


@pytest.mark.asyncio
async def test_an_exec_that_ends_before_its_record_is_seen_is_not_attributed(tmp_path):
    runsc, tree = world(tmp_path)

    async def no_sleep(seconds):
        return None

    tree._sleep = no_sleep
    assert await tree.attribute(set(), finished=lambda: True) is None


# the tree kill ----------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_tree_kill_signals_descendants_first_and_the_root_last(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.process(4, 3, 3)
    runsc.process(5, 4, 3)
    runsc.process(6, 0)  # another exec, with its own child
    runsc.process(7, 6, 6)
    runsc.exec_record("b" * 64, 6)
    before = tree.exec_roots()
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(before)
    assert root == 3
    assert tree.kill_tree(root) == [5, 4, 3]
    assert runsc.kills() == [5, 4, 3]
    assert sorted(runsc.rows) == [
        1,
        6,
        7,
    ]  # the main process and the other exec live on
    # the root is forgotten: a second kill signals nothing
    assert tree.kill_tree(root) == [] and runsc.kills() == [5, 4, 3]


@pytest.mark.asyncio
async def test_a_background_child_is_kept_by_its_process_group(tmp_path):
    """A child whose parent exited is re-parented to PID 1 and keeps its process group, the exec
    root's PID; it and its own children die with the root's tree."""
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.process(8, 1, 3, cmd="sleep")  # re-parented, still in group 3
    runsc.process(9, 8, 3)
    runsc.process(10, 1, 10)  # another group's orphan: not the root's
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    assert tree.descendants(root) == [8, 9]
    assert tree.kill_tree(root) == [9, 8, 3]
    assert sorted(runsc.rows) == [1, 10]


@pytest.mark.asyncio
async def test_a_root_that_dies_with_its_children_counts_as_signalled(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.process(4, 3, 3)
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    runsc.fail_kill.add(3)  # the shell ended when its child died: "no such process"
    assert tree.kill_tree(root) == [4, 3]


@pytest.mark.asyncio
async def test_a_root_alone_that_answers_no_such_process_was_not_signalled(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    runsc.fail_kill.add(3)  # it exited by itself between the listing and the kill
    assert tree.kill_tree(root) == []


@pytest.mark.asyncio
async def test_a_root_gone_before_the_kill_is_never_signalled(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.process(4, 3, 3)
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    # the exec ended: podman removed its session directory with the record
    runsc.end_exec("a" * 64)
    assert tree.kill_tree(root) == []
    assert runsc.calls == []  # neither listed nor signalled by number


@pytest.mark.asyncio
async def test_a_root_missing_from_the_listing_is_never_signalled(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.exec_record("a" * 64, 3)  # the record is still there, the process is not
    root = await tree.attribute(set())
    assert tree.kill_tree(root) == []
    assert runsc.kills() == []


@pytest.mark.asyncio
async def test_a_reused_pid_is_refused(tmp_path):
    """The attributed root's exec ended and a new exec session got the same PID (a wrap of the
    sandbox's PID space): its record is another session's, so nothing is signalled."""
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    runsc.end_exec("a" * 64)
    runsc.exec_record("c" * 64, 3)
    runsc.process(4, 3, 3)
    assert tree.kill_tree(root) == []
    assert runsc.kills() == []


@pytest.mark.asyncio
async def test_identity_is_checked_again_before_the_first_signal(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.process(4, 3, 3)
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    runsc.after_ps = lambda: runsc.end_exec("a" * 64)  # it ends while its tree is read
    assert tree.kill_tree(root) == []
    assert runsc.kills() == []


@pytest.mark.asyncio
async def test_an_unreadable_listing_signals_nothing(tmp_path):
    runsc, tree = world(tmp_path)
    runsc.process(3, 0)
    runsc.exec_record("a" * 64, 3)
    root = await tree.attribute(set())
    runsc.ps_rc = 1
    assert tree.kill_tree(root) == []
    assert runsc.kills() == []
    assert tree.kill_tree(None) == [] and tree.kill_tree(12345) == []


def test_exec_pid_records_read_only_whole_records(tmp_path):
    # podman's exec session directories are named by 64 lowercase hex digits
    s1, s2, s3, s4 = (format(n, "064x") for n in (1, 2, 3, 4))
    userdata = tmp_path / "userdata"
    (userdata / s1).mkdir(parents=True)
    (userdata / s1 / oci_runtime.INTERNAL_PID_FILE).write_text("3\n")
    (userdata / s2).mkdir()  # runsc has not written it yet
    (userdata / s3).mkdir()
    (userdata / s3 / oci_runtime.INTERNAL_PID_FILE).write_text("")
    (userdata / s4).mkdir()
    (userdata / s4 / oci_runtime.INTERNAL_PID_FILE).write_text("x7")
    (userdata / "config.json").write_text("{}")
    assert oci_runtime.exec_pid_records(userdata) == {s1: 3}
    assert oci_runtime.exec_pid_records(tmp_path / "gone") == {}


# runsc from the helpers leaf ------------------------------------------------------------------


def _runtime(tmp_path):
    import sys

    if str(FIXTURES) not in sys.path:
        sys.path.append(str(FIXTURES))  # after the stdlib
    import sandbox_gvisor_vectors as W3

    path = tmp_path / "oci-runtime-gvisor.json"
    path.write_bytes(W3.RUNTIME_FILE)
    oci_runtime.forget_loaded()
    return oci_runtime.load_runtime(path)


class FakePopen:
    started: list = []

    def __init__(self, argv, **kwargs):
        self.argv = argv
        self.kwargs = kwargs
        self.returncode = None
        FakePopen.started.append(self)

    def communicate(self, timeout=None):
        if self.argv[-1] == "hang":
            if timeout is not None and timeout < 1:
                raise subprocess.TimeoutExpired(self.argv, timeout)
            self.returncode = -signal.SIGKILL
            return b"", b""
        self.returncode = 0
        return b"out", b""

    def kill(self):
        self.returncode = -signal.SIGKILL


def test_runsc_runs_from_the_helpers_leaf_with_podmans_root_and_the_measured_flags(
    tmp_path,
):
    runtime = _runtime(tmp_path)
    podman = Podman(
        SANDBOX_ID, "scratch", cgroup_root=tmp_path / "cgroup", runtime=runtime
    )
    FakePopen.started = []
    runner = RunscRunner(podman, popen=FakePopen)
    assert runner.run("ps", CONTAINER_ID) == (0, "out", "")
    (call,) = FakePopen.started
    assert call.argv == [
        ss.GVISOR_RUNSC_PATH,
        f"--root={oci_runtime.RUNSC_ROOT}",
        *ss.GVISOR_FLAGS,
        "ps",
        CONTAINER_ID,
    ]
    assert call.kwargs["env"] == {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
    }
    assert call.kwargs["start_new_session"] is True
    assert callable(call.kwargs["preexec_fn"])
    # a runc slot runs no runsc
    runc = Podman(SANDBOX_ID, "scratch", cgroup_root=tmp_path / "cgroup")
    assert RunscRunner(runc, popen=FakePopen).run("ps", CONTAINER_ID)[0] == -1


def test_runsc_kills_run_bounded_and_a_call_past_the_bound_is_not_started(tmp_path):
    runtime = _runtime(tmp_path)
    podman = Podman(
        SANDBOX_ID, "scratch", cgroup_root=tmp_path / "cgroup", runtime=runtime
    )
    FakePopen.started = []
    now = [0.0]

    def monotonic():
        now[0] += 1.0
        return now[0]

    runner = RunscRunner(podman, popen=FakePopen, concurrency=2, monotonic=monotonic)
    calls = [("kill", f"--pid={pid}", CONTAINER_ID, "KILL") for pid in range(10)]
    results = runner.run_many(calls, bound=4.5)
    started = [result for result in results if result is not None]
    assert 0 < len(started) < len(calls) and results[-1] is None
    assert len(FakePopen.started) == len(started)
    # a call that outlives its bound is killed and answers a failure
    runner = RunscRunner(podman, popen=FakePopen, call_seconds=0.1)
    assert runner.run("hang")[0] == -signal.SIGKILL


# with sandboxd's operations ---------------------------------------------------------------------


def _gvisor_harness(tmp_path):
    """The sandboxd harness with its tree swapped for a ``GvisorProcTree`` whose fake runsc
    lists each exec helper's process and writes its record, and kills it by ``runsc kill``.
    """
    h = Harness(tmp_path)
    runsc, tree = world(tmp_path)
    tree._sleep = asyncio.sleep
    sessions: dict[int, str] = {}
    original_new_root = h.new_root

    def new_root(process):
        pid = original_new_root(process)
        runsc.process(pid, 0)
        session = format(pid, "064x")
        sessions[pid] = session
        runsc.exec_record(session, pid)
        # The runsc-exec wrapper records the exec's token beside conmon's pid file
        token = h.exec_token(getattr(process, "argv", None) or [])
        if token is not None:
            (runsc.userdata / session / oci_runtime.EXEC_TOKEN_FILE).write_text(token)
        return pid

    original_run = runsc.run

    def run(*arguments):
        result = original_run(*arguments)
        if arguments[0] == "kill" and result[0] == 0:
            pid = int(arguments[1].split("=")[1])
            for process in h.processes:
                if process.pid_root == pid:
                    process.kill()
            runsc.end_exec(sessions.get(pid, ""))
        return result

    runsc.run = run
    h.new_root = new_root
    h.operations.proctree = tree
    return h, runsc


async def _until(predicate, rounds=200):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


@pytest.mark.asyncio
async def test_a_timed_out_exec_is_killed_through_runsc_and_reports_killed(tmp_path):
    h, runsc = _gvisor_harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("t", timeout_seconds=5))
    await _until(lambda: h.processes)
    root = h.processes[-1].pid_root
    runsc.process(root + 500, root, root)  # a child of the exec
    for _ in range(10):
        await asyncio.sleep(0)
    h.exec_clock.advance(5)
    _status, view = await h.daemon.exec_view(h.daemon.execs["t"], 5)
    assert view["status"] == "timed_out" and view["signal"] == 9
    assert runsc.kills() == [root + 500, root]


@pytest.mark.asyncio
async def test_a_cancelled_exec_is_killed_through_runsc(tmp_path):
    h, runsc = _gvisor_harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("c", timeout_seconds=60))
    await _until(lambda: h.processes)
    root = h.processes[-1].pid_root
    for _ in range(10):
        await asyncio.sleep(0)
    state = h.daemon.execs["c"].exec_state
    await h.operations.cancel_exec(state)
    await asyncio.wait_for(state.done.wait(), 5)
    assert state.killed is True
    assert state.outcome["status"] == "cancelled"
    assert runsc.kills() == [root]


@pytest.mark.asyncio
async def test_a_cancelled_exec_whose_shell_exits_before_its_root_kill_is_cancelled(
    tmp_path,
):
    """Measured on TDX: the cancel kills the exec's child first; its shell exits by
    itself (status 0, "Killed" on stderr) before the root's ``runsc kill`` answers "no such
    process". The outcome waits for the cancel's kill: ``cancelled``, signal 9, never
    ``completed`` with exit 0."""
    h, runsc = _gvisor_harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("c3", timeout_seconds=60))
    await _until(lambda: h.processes)
    shell = h.processes[-1]
    root = shell.pid_root
    runsc.process(root + 500, root, root)  # the shell's child (a sleep)
    for _ in range(10):
        await asyncio.sleep(0)
    original_run = runsc.run

    def run(*arguments):
        result = original_run(*arguments)
        if arguments[0] == "kill" and int(arguments[1].split("=")[1]) == root + 500:
            # the shell sees its child die, prints Killed and exits 0 by itself
            shell.stderr.feed(b"Killed\n")
            shell.finish(0)
            runsc.rows.pop(root, None)
        return result

    async def run_many_async(calls, bound=None):
        results = [run(*call) for call in calls]
        # runsc's processes take their time: the exec's helper is reaped meanwhile
        for _ in range(50):
            await asyncio.sleep(0)
        return results

    async def run_async(*arguments):
        for _ in range(50):
            await asyncio.sleep(0)
        return run(*arguments)

    runsc.run_many_async = run_many_async
    runsc.run_async = run_async
    state = h.daemon.execs["c3"].exec_state
    await h.operations.cancel_exec(state)
    await asyncio.wait_for(state.done.wait(), 5)
    assert runsc.kills() == [root + 500, root]
    assert state.killed is True
    assert state.outcome["status"] == "cancelled"
    assert state.outcome["signal"] == 9 and state.outcome["exit_code"] is None


# the kill off the event loop ---------------------------------------------------------------------

# One process (no child holding its pipes once it is killed: a killed shell's sleep kept them open
# past the test's loop).
SLOW_RUNSC = """import sys, time
time.sleep({delay})
if sys.argv[1] == "ps":
    print("{header}")
    print("0 1 0 1 0 ? 17:44 0s sleep")
    print("0 7 0 7 0 ? 17:44 0s sh")
    print("0 9 7 7 0 ? 17:44 0s sh")
"""


class SlowPodman:
    """A podman whose ``runsc`` is a real script that takes ``delay`` seconds per call (a slow
    runsc), run from a helpers leaf that is a plain file here."""

    def __init__(self, tmp_path, delay):
        self.paths = type("Paths", (), {"root": tmp_path / "store"})()
        self.cgroup = tmp_path / "cgroup-slot"
        (self.cgroup / "helpers").mkdir(parents=True)
        (self.cgroup / "helpers" / "cgroup.procs").write_text("")
        self.script = tmp_path / "slow-runsc.py"
        self.script.write_text(SLOW_RUNSC.format(delay=delay, header=HEADER))

    def runsc(self, *arguments):
        return [sys.executable, "-I", "-B", str(self.script), *arguments]


def _slow_tree(tmp_path, delay):
    podman = SlowPodman(tmp_path, delay)
    source = RunscProcSource(podman, runner=RunscRunner(podman))
    source.bind(CONTAINER_ID)
    session = format(7, "064x")
    (source.userdata / session).mkdir(parents=True)
    (source.userdata / session / oci_runtime.INTERNAL_PID_FILE).write_text("7\n")
    tree = GvisorProcTree(SANDBOX_ID, source=source, cgroup_root=tmp_path / "cgroup")
    tree.remember(7)
    return tree


async def _ticks_during(work) -> tuple:
    """The result of ``work`` and how often a 10 ms ticker ran on the loop meanwhile."""
    ticks = 0
    stop = asyncio.Event()

    async def ticker():
        nonlocal ticks
        while not stop.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    task = asyncio.ensure_future(ticker())
    await asyncio.sleep(0)
    try:
        result = await work()
    finally:
        stop.set()
        await task
    return result, ticks


@pytest.mark.asyncio
async def test_a_slow_gvisor_tree_kill_leaves_the_event_loop_serving(tmp_path):
    """Each runsc call takes 0.3 s (a real child process): the listing, the child's kill and
    the root's kill take about 0.9 s, during which the loop keeps running other work; the same
    kill run synchronously on the loop starves it."""
    tree = _slow_tree(tmp_path, 0.3)
    assert tree.kill_blocks is True
    began = time.monotonic()
    signalled, ticks = await _ticks_during(lambda: tree.kill_tree_async(7))
    took = time.monotonic() - began
    assert signalled == [9, 7]
    assert took >= 0.8
    assert ticks >= 30, ticks  # the loop ran a 10 ms ticker throughout the kill

    blocking = _slow_tree(tmp_path / "sync", 0.3)

    async def on_the_loop():
        return blocking.kill_tree(7)

    signalled, ticks = await _ticks_during(on_the_loop)
    assert signalled == [9, 7]
    assert ticks <= 1, ticks  # the synchronous kill held the loop the whole time


@pytest.mark.asyncio
async def test_a_gvisor_tree_kill_past_its_bound_counts_nothing_and_logs(
    tmp_path, monkeypatch, caplog
):
    from chutes_sandboxd import proctree

    monkeypatch.setattr(proctree, "KILL_TREE_SECONDS", 0.2)
    tree = _slow_tree(tmp_path, 5)
    began = time.monotonic()
    with caplog.at_level("WARNING", logger="chutes_sandboxd"):
        assert await tree.kill_tree_async(7) == []
    assert time.monotonic() - began < 3
    assert "its tree kill passed 0.2s" in caplog.text
    assert 7 not in tree.identities  # the root is never signalled by number afterwards


@pytest.mark.asyncio
async def test_sandboxds_operations_kill_a_gvisor_tree_only_off_the_loop(tmp_path):
    """Every tree kill of sandboxd's operations goes through ``kill_tree_async``; a gVisor
    tree's synchronous ``kill_tree`` is never called on the loop (a discard's kill runs in a
    task of its own)."""
    h, runsc = _gvisor_harness(tmp_path)
    calls = []
    tree = h.operations.proctree
    original = tree.kill_tree

    def no_sync_kill(root):
        calls.append(root)
        return original(root)

    tree.kill_tree = no_sync_kill
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("c", timeout_seconds=60))
    await _until(lambda: h.processes)
    root = h.processes[-1].pid_root
    for _ in range(10):
        await asyncio.sleep(0)
    state = h.daemon.execs["c"].exec_state
    await h.operations.cancel_exec(state)
    await asyncio.wait_for(state.done.wait(), 5)
    assert state.killed is True and runsc.kills() == [root]
    h.operations._kill_tree_soon(None)
    assert calls == []


# sandboxd's own execs never take an exec's root ----------------------------------


def _race_harness(tmp_path):
    """The gVisor files harness (``exec_tar``: the copiers are ``podman exec``) with its tree
    swapped for a ``GvisorProcTree`` whose fake runsc lists every exec's process (API execs and
    copiers alike) and writes its record. A copier's tar read blocks until ``gate`` is set, so it
    keeps running; ``on_exec_spawn`` runs once, inside the next API exec's attribution window.
    """
    import threading

    from .test_gvisor_files import GvisorFilesHarness

    class RaceHarness(GvisorFilesHarness):
        def __init__(self, tmp_path):
            super().__init__(tmp_path)
            self.gate = threading.Event()
            self.on_exec_spawn = None

        def popen(self, argv, **kwargs):
            copier = super().popen(argv, **kwargs)
            read, gate = copier.stdout.read, self.gate

            def blocking_read(size=-1):
                gate.wait(10)
                return read(size)

            copier.stdout.read = blocking_read
            return copier

        async def spawn(self, *argv, **kwargs):
            rest = self.subcommand(list(argv))
            if (
                rest[:1] == ["exec"]
                and EXEC_HELPER not in rest
                and self.on_exec_spawn is not None
            ):
                hook, self.on_exec_spawn = self.on_exec_spawn, None
                await hook()
            return await super().spawn(*argv, **kwargs)

    h = RaceHarness(tmp_path)
    runsc, tree = world(tmp_path)
    tree._sleep = asyncio.sleep
    sessions: dict[int, str] = {}
    original_new_root = h.new_root

    def new_root(process):
        pid = original_new_root(process)
        runsc.process(pid, 0)
        session = format(pid, "064x")
        sessions[pid] = session
        runsc.exec_record(session, pid)
        # The runsc-exec wrapper records the exec's token beside conmon's pid file
        token = h.exec_token(getattr(process, "argv", None) or [])
        if token is not None:
            (runsc.userdata / session / oci_runtime.EXEC_TOKEN_FILE).write_text(token)
        return pid

    original_run = runsc.run

    def run(*arguments):
        result = original_run(*arguments)
        if arguments[0] == "kill" and result[0] == 0:
            pid = int(arguments[1].split("=")[1])
            for process in h.processes:
                if getattr(process, "pid_root", None) == pid:
                    process.kill()
            runsc.end_exec(sessions.get(pid, ""))
        return result

    runsc.run = run
    h.new_root = new_root
    h.operations.proctree = tree
    return h, runsc, tree


EXEC_HELPER = ss.GVISOR_FILES_HELPER_DESTINATION


async def _within(predicate, seconds=10.0):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("the condition never held")
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_a_copier_started_during_an_execs_attribution_never_takes_its_root(
    tmp_path,
):
    """The race: a GET /files started while an API exec is being attributed. Its
    copier is an exec too; formerly it started outside the process tree's lock, its
    record appeared in the exec's attribution window, ``attribute`` took ``min(new)`` (the
    copier), and the exec's timeout signalled the copier and left the exec running. Now the
    copier waits for the lock, starts after the exec's root is attributed, and is registered:
    the timeout kills the exec's own root and leaves the copier alone."""
    h, runsc, tree = _race_harness(tmp_path)
    await h.begin()
    h.paths["/big"] = ("tar", tar_of([("big", "file", b"x" * 4096, 0o644)]))
    copier_task = None

    async def start_a_copier():
        nonlocal copier_task
        copier_task = asyncio.ensure_future(h.daemon.file_get(h.query("/big")))
        for _ in range(50):  # until its record appears, or long enough for one to
            if h.internal_seen:
                break
            await asyncio.sleep(0.01)

    h.on_exec_spawn = start_a_copier
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("t", timeout_seconds=5))
    await _within(lambda: h.daemon.execs["t"].exec_state.root is not None)
    state = h.daemon.execs["t"].exec_state
    exec_root = state.root
    await _within(lambda: h.internal_seen)
    (copier_root,) = h.internal_seen
    assert exec_root != copier_root
    assert copier_root in tree.internal_roots and copier_root in tree.known_roots
    for _ in range(10):
        await asyncio.sleep(0)
    h.exec_clock.advance(5)
    _status, view = await h.daemon.exec_view(h.daemon.execs["t"], 5)
    assert view["status"] == "timed_out" and view["signal"] == 9
    assert runsc.kills() == [exec_root]
    assert copier_root in runsc.rows  # the copier was never signalled
    h.gate.set()
    await asyncio.wait_for(copier_task, 10)
    assert copier_root not in tree.internal_roots  # forgotten once it ended


@pytest.mark.asyncio
async def test_a_late_root_sweep_never_kills_a_running_copier(tmp_path):
    """A registered copier root is a known root, so a refused start's late-root sweep (and any
    exec's attribution) skips it while it runs."""
    h, runsc, tree = _race_harness(tmp_path)
    await h.begin()
    h.paths["/big"] = ("tar", tar_of([("big", "file", b"x" * 4096, 0o644)]))
    task = asyncio.ensure_future(h.daemon.file_get(h.query("/big")))
    await _within(lambda: h.internal_seen)
    (copier_root,) = h.internal_seen
    before = set()
    late = tree.exec_roots() - before - tree.known_roots
    assert copier_root not in late
    assert await tree.attribute(tree.exec_roots(), attempts=2) is None
    h.gate.set()
    await asyncio.wait_for(task, 10)
    assert runsc.kills() == []


@pytest.mark.asyncio
async def test_no_copier_starts_while_an_execs_root_is_unseen(tmp_path):
    """The case: an API exec's root is still unseen after its window
    (runsc slow to write its record), and its record appears inside a copier's window, first.
    Before the fix the copier took it as its own root (``min(new)``), registered it and later
    forgot it, leaving its own record unregistered. Now no copier starts while an exec's root is
    unseen (the file operation fails ``transcript_unavailable``); once that exec has ended, one
    does, and takes its own root."""
    h, runsc, tree = _race_harness(tmp_path)
    await h.begin()
    h.paths["/f"] = ("tar", tar_of([("f", "file", b"x", 0o644)]))
    late_pid, late_session = 500, format(500, "064x")
    planted = []
    popen = h.popen

    def popen_after_a_late_record(argv, **kwargs):
        # the slow exec's record appears in this copier's window, before the copier's own
        if not planted:
            runsc.process(late_pid, 0)
            runsc.exec_record(late_session, late_pid)
            planted.append(late_pid)
        return popen(argv, **kwargs)

    h.popen = popen_after_a_late_record
    h.podman._popen = popen_after_a_late_record
    h.exec_scripts.append({"hang": True, "unseen": True})
    await h.daemon.exec(h.exec_body("slow", timeout_seconds=30))
    await _within(lambda: h.operations._unseen_execs == 1)
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/f"))
    assert caught.value.code == "transcript_unavailable"
    assert h.reads == [] and h.internal_seen == []  # no copier was started
    with pytest.raises(OperationFailed, match="an exec's root is still unseen"):
        await h.operations._start_internal(lambda: None)
    assert late_pid not in tree.internal_roots and late_pid not in tree.known_roots
    # the slow exec ends (its timeout kills its helper): copiers start again
    h.exec_clock.advance(30)
    await _within(lambda: h.operations._unseen_execs == 0)
    runsc.end_exec(late_session)
    h.gate.set()
    response, data, _seq = await h.daemon.file_get(h.query("/f"))
    assert data == b"x"
    (copier_root,) = h.internal_seen
    assert copier_root != late_pid and late_pid not in tree.internal_roots


# Close kills run together, and a cancelled runsc never outlives its kill ------


@pytest.mark.asyncio
async def test_a_cancelled_runsc_call_kills_and_reaps_its_child(tmp_path):
    started = []

    async def create(*argv, **kwargs):
        process = await asyncio.create_subprocess_exec(*argv, **kwargs)
        started.append(process)
        return process

    podman = SlowPodman(tmp_path, 30)
    runner = RunscRunner(podman, create=create)
    task = asyncio.ensure_future(runner.run_async("ps", CONTAINER_ID))
    await _until(lambda: started, rounds=100000)
    await asyncio.sleep(0.2)
    began = time.monotonic()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    (process,) = started
    assert process.returncode is not None  # killed and reaped, not left running
    assert time.monotonic() - began < 5
    with pytest.raises(ProcessLookupError):
        os.kill(process.pid, 0)


@pytest.mark.asyncio
async def test_a_close_kills_gvisor_trees_together_within_one_bound(monkeypatch):
    from chutes_sandboxd import operations as operations_module

    ops = operations_module.Operations.__new__(operations_module.Operations)
    ops.proctree = type("Tree", (), {"kill_blocks": True})()
    killed = []

    async def slow_kill(proc):
        await asyncio.sleep(0.4)
        killed.append(proc)

    ops.kill = slow_kill
    began = time.monotonic()
    await ops.kill_all(["a", "b", "c"])
    assert sorted(killed) == ["a", "b", "c"]
    assert time.monotonic() - began < 1.0  # together, not 1.2 s one after another

    cancelled = []

    async def hanging_kill(proc):
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.append(proc)
            raise

    ops.kill = hanging_kill
    monkeypatch.setattr(operations_module, "CLOSE_KILL_SECONDS", 0.3)
    began = time.monotonic()
    await ops.kill_all(["x", "y"])
    assert time.monotonic() - began < 2
    assert sorted(cancelled) == ["x", "y"]


def test_one_tree_kills_inner_bounds_end_before_its_own():
    from chutes_sandboxd import proctree as proctree_module

    inner = (
        2 * proctree_module.RUNSC_CALL_SECONDS
        + proctree_module.RUNSC_KILL_BOUND_SECONDS
        + 3 * proctree_module.RUNSC_REAP_SECONDS
    )
    assert proctree_module.KILL_TREE_SECONDS > inner

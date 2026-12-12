"""The runc cancel leak. Function-based tests.

While ``runc exec`` sets an exec up, its stages ``runc:[0:PARENT]``, ``runc:[1:CHILD]`` and
``runc:[2:INIT]`` are each a container process whose parent (``runc``) is outside the container:
three new roots at once, the first two gone within milliseconds. Attribution took the lowest, so a
cancel found its root gone, signalled nothing (``outcome_unknown``, ``killed: false``) and the
exec's tree ran on (measured on TDX: 2 of 5, and 6 and 7 of 40 on a debug VM). A root now counts
only once it is settled (its parent is not the runtime), and an exec whose root was not seen in its
window gets more looks when it is killed.

A runc exec's root is now the pid runc's own pid file names for the exec's token (the
runtime wrapper's record), so the same scenarios run through ``Operations`` with the token records
written as the wrapper and runc write them: the record when conmon runs the wrapper (before the
stages), the pid file once runc has started the exec's process. The earlier two-unseen-execs residual
no longer occurs: each cancel finds its own exec's root.
"""

from __future__ import annotations

import asyncio
import signal
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_sandboxd.operations import ExecState, Operations
from chutes_sandboxd.proctree import RUNTIME_COMMS, GvisorProcTree, ProcTree
from chutes_sandboxd.store import Store

SANDBOX_ID = "6a1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5c"


# runc's setup stages are never an exec's root -------------------------------------------


class World:
    """An emulated /proc (``stat`` and ``comm`` per pid) and the sandbox's cgroups: the container's
    leaf, ``helpers`` and ``pull``. Each pid has a generation; a handle (pidfd) reaches only its own
    generation."""

    def __init__(self, tmp_path):
        self.proc = tmp_path / "proc"
        self.cgroup = tmp_path / "cgroup"
        self.slot = self.cgroup / "chutes-sandboxes" / SANDBOX_ID
        self.container = self.slot / "libpod-c0ffee"
        self.container.mkdir(parents=True)
        for leaf in ("pull", "helpers", "conmon"):
            (self.slot / leaf).mkdir()
        # podman's store (its exec sessions hold the token records) and the slot's ``helpers`` leaf
        # (each exec's conmon, whose argv names its token)
        self.store_root = tmp_path / "podman-root"
        # podman names containers and exec sessions by 64 lowercase hex digits
        self.userdata = (
            self.store_root / "overlay-containers" / ("c0ffee" * 11)[:64] / "userdata"
        )
        self.userdata.mkdir(parents=True)
        self.helpers: set[int] = set()
        self.members: set[int] = set()
        self.generation: dict[int, int] = {}
        self.alive: set[int] = set()
        self.delivered: list[int] = []
        self.stopped: list[int] = []
        self.on_signal = None

    def process(self, pid, ppid, comm, *, start=None, inside=True, argv=None):
        if pid not in self.alive:
            self.generation[pid] = self.generation.get(pid, 0) + 1
        self.alive.add(pid)
        directory = self.proc / str(pid)
        directory.mkdir(parents=True, exist_ok=True)
        rest = " ".join(["0"] * 17)
        (directory / "stat").write_text(
            f"{pid} ({comm[:15]}) S {ppid} {rest} {start or pid * 10} 0 0\n"
        )
        (directory / "comm").write_text(comm + "\n")
        (directory / "cmdline").write_bytes(
            b"".join(arg.encode() + b"\0" for arg in (argv or [comm]))
        )
        if inside:
            self.members.add(pid)
        else:
            self.helpers.add(pid)
        self._write()

    def exit(self, pid):
        self.alive.discard(pid)
        self.members.discard(pid)
        self.helpers.discard(pid)
        for name in ("stat", "comm", "cmdline"):
            (self.proc / str(pid) / name).unlink(missing_ok=True)
        self._write()

    def _write(self):
        (self.container / "cgroup.procs").write_text(
            "".join(f"{pid}\n" for pid in sorted(self.members))
        )
        (self.slot / "helpers" / "cgroup.procs").write_text(
            "".join(f"{pid}\n" for pid in sorted(self.helpers))
        )

    # The runtime wrapper's token record and runc's own pid file, in an exec session
    def record(self, base: int, token: str) -> None:
        session = self.userdata / format(base, "064x")
        session.mkdir(exist_ok=True)
        (session / "exec_pid.token").write_text(token)

    def pid_file(self, base: int, pid: int) -> None:
        (self.userdata / format(base, "064x") / "exec_pid").write_text(str(pid))

    def open_handle(self, pid):
        if pid not in self.alive:
            raise ProcessLookupError(3, "No such process")
        return (pid, self.generation[pid])

    def signal_handle(self, handle, sig):
        pid, generation = handle
        if pid not in self.alive or self.generation.get(pid) != generation:
            raise ProcessLookupError(3, "No such process")
        if sig == signal.SIGSTOP:  # The tree is stopped before it is killed
            self.stopped.append(pid)
            return
        assert sig == signal.SIGKILL
        self.delivered.append(pid)
        self.exit(pid)
        if self.on_signal is not None:
            self.on_signal(pid)

    def tree(self, sleep) -> ProcTree:
        return ProcTree(
            SANDBOX_ID,
            cgroup_root=self.cgroup,
            proc_root=self.proc,
            open_handle=self.open_handle,
            signal_handle=self.signal_handle,
            close_handle=lambda handle: None,
            sleep=sleep,
        )


# The host side of one exec: podman exec's conmon (14) runs runc exec (15), outside the container
# (another exec's: ``base - 6`` and ``base - 5``).
CONMON, RUNC = 14, 15


def _host(base: int) -> tuple[int, int]:
    return base - 6, base - 5


def _runc_stages(world: World, base: int, token: str | None = None) -> None:
    """``runc exec`` setting an exec up: its three stages at once, each a child of runc
    (CLONE_PARENT). With ``token``: conmon's argv names it, and the wrapper recorded it in the
    session.
    """
    conmon, runc = _host(base)
    argv = (
        ["/usr/bin/conmon", "--runtime-arg", f"--chutes-exec={token}"]
        if token
        else None
    )
    world.process(conmon, 1, "conmon", inside=False, argv=argv)
    if token is not None:
        world.record(base, token)
    world.process(runc, conmon, "runc", inside=False)
    world.process(base, runc, "runc:[0:PARENT]")
    world.process(base + 1, runc, "runc:[1:CHILD]")
    world.process(base + 2, runc, "runc:[2:INIT]")


def _runc_done(world: World, base: int) -> None:
    """The stages 0 and 1 have exited, stage 2 exec'd the shell (``sh -c 'sleep 300 & sleep 301;
    wait'``), runc wrote its pid file and has exited: the shell's parent is the session's conmon (a
    subreaper).
    """
    conmon, runc = _host(base)
    world.exit(base)
    world.exit(base + 1)
    world.process(base + 2, conmon, "sh")
    world.process(base + 3, base + 2, "sleep")
    world.process(base + 4, base + 2, "sleep")
    if (world.userdata / format(base, "064x")).is_dir():
        world.pid_file(base, base + 2)
    world.exit(runc)


def test_runcs_setup_stages_are_not_settled_roots_and_the_exec_process_is(tmp_path):
    world = World(tmp_path)
    world.process(10, 9, "sleep")  # the container's main process
    tree = world.tree(asyncio.sleep)
    tree.main_pid = 10
    before = tree.exec_roots()
    _runc_stages(world, 20)
    assert tree.exec_roots() - before == {
        20,
        21,
        22,
    }  # every stage is a root by the cgroup and parent rule
    assert tree.new_roots(before) == set()  # none is settled while runc is their parent
    world.exit(20)
    world.exit(21)
    world.process(22, RUNC, "sh")  # exec'd, runc still running
    assert tree.new_roots(before) == set()
    world.exit(RUNC)
    world.process(22, CONMON, "sh")
    assert tree.new_roots(before) == {22}
    assert "runc" in RUNTIME_COMMS


def test_a_root_whose_parent_has_exited_is_settled_and_an_exited_root_is_not(tmp_path):
    world = World(tmp_path)
    tree = world.tree(asyncio.sleep)
    world.process(
        30, 99, "sh"
    )  # its parent's /proc entry is gone (runc exited between the reads)
    assert tree.settled(30)
    world.exit(30)
    assert not tree.settled(30)


def test_a_gvisor_root_is_always_settled(tmp_path):
    class Source:
        def records(self):
            return {"session": 7}

        def untokened_records(self):  # the snapshot's own records
            return {"session": 7}

    tree = GvisorProcTree(
        SANDBOX_ID, source=Source(), cgroup_root=tmp_path, proc_root=tmp_path / "none"
    )
    assert tree.settled(7) and tree.new_roots(set()) == {7}


@pytest.mark.asyncio
async def test_attribution_waits_out_runcs_stages_and_takes_the_exec_process(tmp_path):
    """Measured on TDX: the old attribution took ``min`` of the three stages
    (``runc:[0:PARENT]``, gone a few ms later); now it waits until runc has exited and takes the
    shell, whose tree a kill reaches."""
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    polls = []

    async def sleep(_seconds):
        polls.append(1)
        if len(polls) == 2:
            _runc_done(world, 20)

    tree = world.tree(sleep)
    tree.main_pid = 10
    before = tree.exec_roots()
    _runc_stages(world, 20)
    root = await tree.attribute(before)
    assert root == 22 and len(polls) == 2
    assert tree.kill_tree(root) == [24, 23, 22]


class Helper:
    """An attached ``podman exec`` (the exec's helper): it ends when the exec's shell is killed, or
    when it is killed."""

    def __init__(self):
        self.stdout, self.stderr = asyncio.StreamReader(), asyncio.StreamReader()
        self.returncode = None
        self.done = asyncio.Event()
        self.killed = False

    def end(self, rc):
        if self.returncode is None:
            self.returncode = rc
            self.stdout.feed_eof()
            self.stderr.feed_eof()
            self.done.set()

    def kill(self):
        self.killed = True
        self.end(-9)

    async def wait(self):
        await self.done.wait()
        return self.returncode


class Spawner:
    """``Podman.spawn`` for an exec: the helper, and runc's stages in the container (the world's next
    pids). Each exec's token (``exec_token``) is recorded as the wrapper records it, in a
    session of podman's store (``paths.root``)."""

    runtime = None

    def __init__(self, world: World, bases: list[int]):
        self.world, self.bases, self.helpers = world, list(bases), []
        self.tokens: list[str | None] = []
        self.paths = SimpleNamespace(root=Path(world.store_root))

    async def spawn(
        self, *arguments, passthrough=(), child="helpers", exec_token=None, **_kwargs
    ):
        helper = Helper()
        self.helpers.append(helper)
        self.tokens.append(exec_token)
        _runc_stages(self.world, self.bases.pop(0), exec_token)
        return helper


def _operations(world: World, tree: ProcTree, spawner: Spawner, tmp_path) -> Operations:
    return Operations(
        SANDBOX_ID,
        spawner,
        Store(tmp_path / "store"),
        tree,
        work_events=lambda: {"oom_kill": 0, "pids_max": 0},
        storage_full=lambda: False,
    )


SLEEPER = {"argv": ["sh", "-c", "sleep 300 & sleep 301; wait"], "timeout_seconds": 600}


@pytest.mark.asyncio
async def test_a_cancel_after_runcs_stages_kills_the_exec_tree_and_is_cancelled(
    tmp_path,
):
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    polls = []

    async def sleep(_seconds):
        polls.append(1)
        if len(polls) == 1:
            _runc_done(world, 20)

    tree = world.tree(sleep)
    tree.main_pid = 10
    spawner = Spawner(world, [20])
    ops = _operations(world, tree, spawner, tmp_path)
    world.on_signal = lambda pid: spawner.helpers[0].end(0) if pid == 22 else None
    state = ExecState(exec_id="c1", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, SLEEPER))
    for _ in range(50):
        await asyncio.sleep(0)
        if state.root is not None:
            break
    assert state.root == 22
    assert (
        spawner.tokens == [state.token] and len(state.token) == 32
    )  # bound by token
    await ops.cancel_exec(state)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome["status"] == "cancelled" and outcome["signal"] == 9
    assert state.killed is True
    assert world.delivered == [24, 23, 22]
    assert not (world.alive & {22, 23, 24})


@pytest.mark.asyncio
async def test_an_unseen_execs_root_is_found_and_killed_at_its_cancel(tmp_path):
    """runc still runs past the attribution window (a slow TDX member): the exec is unseen; by its
    cancel its shell has settled, and the cancel's late look takes it (the one new settled root, no
    other exec unseen) and kills its tree."""
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _seconds: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(world, [20])
    ops = _operations(world, tree, spawner, tmp_path)
    world.on_signal = lambda pid: spawner.helpers[0].end(0) if pid == 22 else None
    state = ExecState(exec_id="u1", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, SLEEPER))
    for _ in range(500):
        await asyncio.sleep(0)
        if state.unseen:
            break
    assert (
        state.unseen and state.root is None and state.before is None
    )  # no snapshot, the root comes by its token
    _runc_done(world, 20)
    await ops.cancel_exec(state)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome["status"] == "cancelled" and state.root == 22
    assert world.delivered == [24, 23, 22] and not spawner.helpers[0].killed
    assert state.before is None  # not kept for the sandbox's life


@pytest.mark.asyncio
async def test_a_root_that_settles_after_the_helper_was_killed_is_still_killed(
    tmp_path,
):
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _seconds: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(world, [20])
    ops = _operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="u2", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, SLEEPER))
    for _ in range(500):
        await asyncio.sleep(0)
        if state.unseen:
            break
    assert state.unseen
    await ops.cancel_exec(state)  # nothing settled yet: the helper is killed
    assert spawner.helpers[0].killed and not state.killed
    asyncio.get_running_loop().call_later(
        0.1, _runc_done, world, 20
    )  # conmon had started runc: it appears after
    outcome = await asyncio.wait_for(task, 10)
    assert (
        outcome["status"] == "cancelled"
        and state.killed
        and world.delivered == [24, 23, 22]
    )


@pytest.mark.asyncio
async def test_two_unseen_execs_each_cancel_kills_its_own_exec_tree(tmp_path):
    """Two execs unseen at once. Formerly a new settled root could be either's, so none was
    attributed and the cancel reported ``outcome_unknown`` with the tree left running (the accepted
    two-unseen-execs residual). Each exec's root is now the pid runc wrote for its own token: the
    first cancel kills exactly the first exec's tree and nothing of the second's, and the second's
    cancel then kills its own.
    """
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _seconds: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(world, [20, 40])
    ops = _operations(world, tree, spawner, tmp_path)
    first = ExecState(exec_id="a", accept_seq=1, started=0.0)
    second = ExecState(exec_id="b", accept_seq=2, started=0.0)
    tasks = [
        asyncio.ensure_future(ops.run_exec(first, SLEEPER)),
        asyncio.ensure_future(ops.run_exec(second, SLEEPER)),
    ]
    for _ in range(2000):
        await asyncio.sleep(0)
        if first.unseen and second.unseen:
            break
    assert ops._unseen_execs == 2
    world.on_signal = lambda pid: (
        spawner.helpers[0].end(0)
        if pid == 22
        else spawner.helpers[1].end(0) if pid == 42 else None
    )
    _runc_done(
        world, 20
    )  # the first exec's shell runs; the second's stages still run under runc
    await ops.cancel_exec(first)
    outcome = await asyncio.wait_for(tasks[0], 10)
    assert outcome["status"] == "cancelled" and first.root == 22 and first.killed
    assert world.delivered == [24, 23, 22] and not spawner.helpers[0].killed
    assert {40, 41, 42} <= world.alive  # nothing of the second exec's
    _runc_done(world, 40)
    await ops.cancel_exec(second)
    outcome = await asyncio.wait_for(tasks[1], 10)
    assert outcome["status"] == "cancelled" and second.root == 42
    assert world.delivered == [24, 23, 22, 44, 43, 42]
    assert not (world.alive & {22, 23, 24, 42, 43, 44})


@pytest.mark.asyncio
async def test_a_refused_starts_sweep_never_takes_a_runc_stage(tmp_path):
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(asyncio.sleep)
    tree.main_pid = 10
    before = tree.exec_roots()
    _runc_stages(world, 20)
    assert tree.new_roots(before) == set()

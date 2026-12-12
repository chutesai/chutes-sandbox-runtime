"""The exec process tree over an emulated /proc and cgroupfs: a saved root is signalled only while
it is still the attributed container process, and only through a handle bound to the process it was
opened for. The emulation gives each pid a generation (a new process on a reused pid is a new
generation): a bare-pid kill reaches whatever holds the pid, a handle only its own generation. Only
the pidfd-helper test signals a real process (its own child)."""

from __future__ import annotations

import inspect
import os
import signal
import subprocess

import pytest
from chutes_sandboxd import proctree as proctree_module
from chutes_sandboxd.proctree import ProcTree

SANDBOX_ID = "3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b"


class World:
    def __init__(self, tmp_path):
        self.proc = tmp_path / "proc"
        self.cgroup = tmp_path / "cgroup"
        self.container = self.cgroup / "chutes-sandboxes" / SANDBOX_ID / "ctr"
        self.container.mkdir(parents=True)
        for leaf in ("pull", "helpers"):
            (self.cgroup / "chutes-sandboxes" / SANDBOX_ID / leaf).mkdir()
        self.members: set[int] = set()
        self.calls: list[tuple[int, int]] = []  # (pid, signal) delivered
        self.delivered: list[tuple[int, int, int]] = []  # (pid, generation, signal)
        self.generation: dict[int, int] = {}
        self.alive: set[int] = set()
        self.before_signal = None  # runs once, just before the first signal

    def process(self, pid, ppid, start, *, inside=True):
        self.generation[pid] = self.generation.get(pid, 0) + 1
        self.alive.add(pid)
        directory = self.proc / str(pid)
        directory.mkdir(parents=True, exist_ok=True)
        rest = " ".join(["0"] * 17)
        (directory / "stat").write_text(f"{pid} (sh) S {ppid} {rest} {start} 0 0\n")
        if inside:
            self.members.add(pid)
        else:
            self.members.discard(pid)
        self._write()

    def exit(self, pid):
        self.alive.discard(pid)
        self.members.discard(pid)
        (self.proc / str(pid) / "stat").unlink()
        self._write()

    def _write(self):
        (self.container / "cgroup.procs").write_text(
            "".join(f"{pid}\n" for pid in sorted(self.members))
        )

    def _deliver(self, pid, generation, sig):
        if self.before_signal is not None:
            hook, self.before_signal = self.before_signal, None
            hook()
            if generation is None:  # a bare pid reaches whoever holds it now
                generation = self.generation.get(pid)
        if pid not in self.alive or self.generation.get(pid) != generation:
            raise ProcessLookupError(3, "No such process")
        self.delivered.append((pid, generation, sig))
        self.calls.append((pid, sig))

    def kill(self, pid, sig):  # a bare-pid kill (the prior ProcTree's os.kill)
        self._deliver(pid, self.generation.get(pid), sig)

    def open_handle(self, pid):  # pidfd_open: binds the process holding the pid now
        if pid not in self.alive:
            raise ProcessLookupError(3, "No such process")
        return (pid, self.generation[pid])

    def signal_handle(self, handle, sig):  # pidfd_send_signal: that process or ESRCH
        self._deliver(handle[0], handle[1], sig)

    def tree(self, cls=ProcTree) -> ProcTree:
        parameters = inspect.signature(ProcTree.__init__).parameters
        kwargs = {"cgroup_root": self.cgroup, "proc_root": self.proc}
        if "open_handle" in parameters:
            kwargs.update(
                open_handle=self.open_handle,
                signal_handle=self.signal_handle,
                close_handle=lambda handle: None,
            )
        else:
            kwargs["kill"] = self.kill
        return cls(SANDBOX_ID, **kwargs)


@pytest.mark.asyncio
async def test_an_attributed_tree_is_killed_inside_the_container_only(tmp_path):
    world = World(tmp_path)
    world.process(10, 1, 100)  # the container's main process
    tree = world.tree()
    tree.main_pid = 10
    before = tree.exec_roots()
    world.process(20, 5, 200)  # an exec root (its parent, conmon, is outside)
    world.process(21, 20, 210)
    world.process(22, 21, 220)
    root = await tree.attribute(before)
    assert root == 20
    world.process(23, 22, 230, inside=False)  # a child outside the container cgroup
    killed = tree.kill_tree(root)
    assert killed == [22, 21, 20]
    # The tree is stopped (the root first) before it is killed
    assert world.calls == [
        *((pid, signal.SIGSTOP) for pid in (20, 21, 22)),
        *((pid, signal.SIGKILL) for pid in (22, 21, 20)),
    ]


@pytest.mark.asyncio
async def test_an_exited_root_whose_pid_names_a_host_process_is_not_signalled(
    tmp_path,
):
    world = World(tmp_path)
    tree = world.tree()
    before = tree.exec_roots()
    world.process(30, 5, 300)
    root = await tree.attribute(before)
    world.exit(30)
    world.process(30, 1, 999, inside=False)  # the pid now names a host process
    assert tree.kill_tree(root) == []
    assert world.calls == []
    # an unknown number is never signalled either
    assert tree.kill_tree(12345) == []
    assert world.calls == []


@pytest.mark.asyncio
async def test_a_root_pid_reused_inside_the_container_is_not_signalled(tmp_path):
    world = World(tmp_path)
    tree = world.tree()
    before = tree.exec_roots()
    world.process(40, 5, 400)
    root = await tree.attribute(before)
    world.exit(40)
    world.process(40, 5, 401)  # another exec's process got the same pid
    world.process(41, 40, 410)
    assert tree.kill_tree(root) == []
    assert world.calls == []


@pytest.mark.asyncio
async def test_a_child_forked_while_the_tree_is_read_is_stopped_and_killed_too(
    tmp_path,
):
    """The root forks a child while its tree is being read (a cancel right at an exec's start met
    its shell as it forked: before, the child was missed and, once the root died, reparented to the
    container's init, it ran on). The root is stopped first, so the next round finds the child,
    stops it, and the kill takes it."""
    world = World(tmp_path)

    class Forking(ProcTree):
        def descendants(self, root):
            found = super().descendants(root)
            if not getattr(self, "forked", False):
                self.forked = True
                world.process(23, 20, 230)  # forked just after this listing
            return found

    tree = world.tree(Forking)
    world.process(10, 1, 100)
    tree.main_pid = 10
    before = tree.exec_roots()
    world.process(20, 5, 200)
    world.process(21, 20, 210)
    world.process(22, 21, 220)
    root = await tree.attribute(before)
    killed = tree.kill_tree(root)
    assert sorted(killed) == [20, 21, 22, 23] and killed[-1] == 20
    stops = [pid for pid, sig in world.calls if sig == signal.SIGSTOP]
    kills = [pid for pid, sig in world.calls if sig == signal.SIGKILL]
    assert stops[0] == 20 and sorted(stops) == [20, 21, 22, 23]
    assert world.calls.index((23, signal.SIGSTOP)) < world.calls.index(
        (22, signal.SIGKILL)
    )
    assert kills == killed


def test_a_tree_that_cannot_be_stopped_is_never_killed_by_number(tmp_path):
    """The root exits after its check, before its stop: nothing is stopped or killed (the pidfd
    reaches no other process)."""
    world = World(tmp_path)
    tree = world.tree()
    world.process(80, 5, 800)
    world.process(81, 80, 810)
    tree.remember(80)

    def gone():
        world.exit(80)
        world.process(80, 1, 999, inside=False)

    world.before_signal = gone
    assert tree.kill_tree(80) == [] and world.delivered == []


def _stops_and_kills(world):
    stops = [pid for pid, sig in world.calls if sig == signal.SIGSTOP]
    kills = [pid for pid, sig in world.calls if sig == signal.SIGKILL]
    return stops, kills


@pytest.mark.asyncio
async def test_a_listed_pid_taken_by_a_host_process_before_its_hold_is_never_stopped(
    tmp_path,
):
    """A descendant listed, then gone, its pid taken by a host process before its pidfd is opened:
    the membership check with it held keeps the host process out of the stop and the kill."""
    world = World(tmp_path)

    class Taken(ProcTree):
        def descendants(self, root):
            found = super().descendants(root)
            if not getattr(self, "taken", False):
                self.taken = True
                world.exit(21)
                world.process(21, 1, 999, inside=False)  # a host process at the pid
            return found

    tree = world.tree(Taken)
    world.process(10, 1, 100)
    tree.main_pid = 10
    before = tree.exec_roots()
    world.process(20, 5, 200)
    world.process(21, 20, 210)
    root = await tree.attribute(before)
    assert tree.kill_tree(root) == [20]
    host = (21, world.generation[21])
    assert not [item for item in world.delivered if item[:2] == host], world.delivered


@pytest.mark.asyncio
async def test_a_held_process_no_longer_a_descendant_at_the_kill_is_still_killed(
    tmp_path,
):
    """Every process is held and stopped; before the kill's listing, another container process kills
    the middle one and its stopped child is reparented to the init. It is no longer a descendant of
    the root, and it is still killed, never left stopped.
    """
    world = World(tmp_path)

    class Reparented(ProcTree):
        calls = 0

        def descendants(self, root):
            Reparented.calls += 1
            if Reparented.calls == 3:  # the kill's own listing, after two stop rounds
                world.exit(21)
                # the same process 22 (its pidfd still reaches it), reparented to the init
                rest = " ".join(["0"] * 17)
                (world.proc / "22" / "stat").write_text(
                    f"22 (sh) T 10 {rest} 220 0 0\n"
                )
            return super().descendants(root)

    tree = world.tree(Reparented)
    world.process(10, 1, 100)
    tree.main_pid = 10
    before = tree.exec_roots()
    world.process(20, 5, 200)
    world.process(21, 20, 210)
    world.process(22, 21, 220)
    root = await tree.attribute(before)
    killed = tree.kill_tree(root)
    stops, kills = _stops_and_kills(world)
    assert sorted(stops) == [20, 21, 22]
    assert 22 in killed and killed[-1] == 20 and kills == killed
    assert Reparented.calls == 3


@pytest.mark.asyncio
async def test_whatever_raises_after_the_stop_every_held_process_is_killed(tmp_path):
    """A listing raises once the root and a child are stopped: kill_tree raises, and every held
    process has been SIGKILLed first, so none is left stopped."""
    world = World(tmp_path)

    class Failing(ProcTree):
        reads = 0

        def container_pids(self):
            Failing.reads += 1
            if (
                Failing.reads == 5
            ):  # the second round's listing, after the first round's stops
                raise OSError(24, "Too many open files")
            return super().container_pids()

    tree = world.tree(Failing)
    world.process(10, 1, 100)
    tree.main_pid = 10
    before = tree.exec_roots()
    world.process(20, 5, 200)
    world.process(21, 20, 210)
    root = await tree.attribute(before)
    world.process(22, 21, 220)  # forked after the first round's listing
    Failing.reads = 0
    tree.remember(root)
    with pytest.raises(OSError):
        tree.kill_tree(root)
    stops, kills = _stops_and_kills(world)
    assert stops and set(stops) <= set(kills), world.calls


def test_an_open_error_other_than_esrch_is_an_error_and_kills_what_is_held(tmp_path):
    """A descendant's pidfd open fails with EMFILE (not ESRCH): it is not taken for "exited";
    kill_tree raises, and the stopped root is SIGKILLed before it does."""
    world = World(tmp_path)
    tree = world.tree()
    world.process(10, 1, 100)
    tree.main_pid = 10
    world.process(20, 5, 200)
    world.process(21, 20, 210)
    tree.remember(20)
    real_open = tree._open

    def open_handle(pid):
        if pid == 21:
            raise OSError(24, "Too many open files")
        return real_open(pid)

    tree._open = open_handle
    with pytest.raises(OSError) as caught:
        tree.kill_tree(20)
    assert caught.value.errno == 24
    assert world.calls == [(20, signal.SIGSTOP), (20, signal.SIGKILL)]
    # an exited descendant (ESRCH) is still just skipped
    world2 = World(tmp_path / "b")
    tree2 = world2.tree()
    world2.process(10, 1, 100)
    tree2.main_pid = 10
    world2.process(20, 5, 200)
    world2.process(21, 20, 210)
    tree2.remember(20)
    real_open2 = tree2._open

    def gone(pid):
        if pid == 21:
            raise ProcessLookupError(3, "No such process")
        return real_open2(pid)

    tree2._open = gone
    assert tree2.kill_tree(20) == [20]


def test_start_time_reads_field_22(tmp_path):
    world = World(tmp_path)
    world.process(50, 7, 12345)
    tree = world.tree()
    assert tree.parent_of(50) == 7 and tree.start_time(50) == 12345
    assert tree.start_time(51) is None


@pytest.mark.asyncio
async def test_an_attribution_timeout_leaves_nothing_to_signal(tmp_path):
    world = World(tmp_path)
    tree = world.tree()

    async def no_sleep(seconds):
        return None

    tree._sleep = no_sleep
    before = tree.exec_roots()
    root = await tree.attribute(before, attempts=3, step=0)
    assert root is None
    assert tree.kill_tree(root) == [] and world.calls == []


# No bare-pid signal between the check and the signal -------------


@pytest.mark.asyncio
async def test_a_root_reused_by_a_host_process_while_its_tree_is_read_is_not_signalled(
    tmp_path,
):
    world = World(tmp_path)

    class Racing(ProcTree):
        def descendants(self, root):
            found = super().descendants(root)
            if not getattr(self, "raced", False):
                self.raced = True
                world.exit(30)  # the root exits while its tree is read ...
                world.process(
                    30, 1, 999, inside=False
                )  # ... and a host process takes it
            return found

    tree = world.tree(Racing)
    before = tree.exec_roots()
    world.process(30, 5, 300)
    world.process(31, 30, 310)
    root = await tree.attribute(before)
    assert root == 30
    tree.kill_tree(root)
    host = (30, world.generation[30])
    assert not [item for item in world.delivered if item[:2] == host], world.delivered


@pytest.mark.asyncio
async def test_a_pid_reused_after_its_check_is_not_reached(tmp_path):
    world = World(tmp_path)
    tree = world.tree()
    before = tree.exec_roots()
    world.process(60, 5, 600)
    root = await tree.attribute(before)

    def reuse():
        world.exit(60)
        world.process(60, 1, 999, inside=False)

    world.before_signal = reuse  # between the identity check and the signal
    assert tree.kill_tree(root) == []
    assert world.delivered == []


@pytest.mark.asyncio
async def test_a_root_whose_start_time_was_never_read_is_never_signalled(tmp_path):
    world = World(tmp_path)
    tree = world.tree()
    world.process(70, 5, 700)
    stat = world.proc / "70" / "stat"
    saved = stat.read_text()
    stat.unlink()
    tree.remember(70)  # attributed while its stat was unreadable: no identity
    stat.write_text(saved)
    assert tree.kill_tree(70) == []
    assert world.delivered == []


def test_the_pidfd_helpers_signal_their_process_and_refuse_it_once_gone():
    """The production helpers (the raw syscalls where the Python build has no wrappers) on a
    real child of this test."""
    child = subprocess.Popen(["sleep", "30"])
    try:
        handle = proctree_module.pidfd_open(child.pid)
        try:
            proctree_module.pidfd_send_signal(handle, signal.SIGKILL)
            assert child.wait(timeout=10) == -signal.SIGKILL
            # the handle names the exited process: it is never reached again (ESRCH)
            with pytest.raises(ProcessLookupError):
                proctree_module.pidfd_send_signal(handle, signal.SIGKILL)
        finally:
            os.close(handle)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def test_the_raw_syscall_path_is_used_without_the_stdlib_wrappers(monkeypatch):
    monkeypatch.delattr(os, "pidfd_open", raising=False)
    monkeypatch.delattr(signal, "pidfd_send_signal", raising=False)
    child = subprocess.Popen(["sleep", "30"])
    try:
        handle = proctree_module.pidfd_open(child.pid)
        try:
            proctree_module.pidfd_send_signal(handle, signal.SIGKILL)
            assert child.wait(timeout=10) == -signal.SIGKILL
        finally:
            os.close(handle)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


# A whole cgroup killed by one write, from outside it -------------------------------------------


def _cgroup(tmp_path, populated=1, pids=None):
    cgroup = tmp_path / "chutes-sandboxes" / SANDBOX_ID
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.kill").write_text("")
    (cgroup / "cgroup.events").write_text(f"populated {populated}\nfrozen 0\n")
    if pids is not None:
        (cgroup / "pids.current").write_text(f"{pids}\n")
    return cgroup


def test_kill_cgroup_writes_one_to_cgroup_kill_and_never_makes_the_file(tmp_path):
    cgroup = _cgroup(tmp_path)
    assert proctree_module.kill_cgroup(cgroup) is True
    assert (cgroup / "cgroup.kill").read_text() == "1"
    # no such interface file (a kernel without it), no such cgroup: nothing is created
    bare = tmp_path / "bare"
    bare.mkdir()
    assert proctree_module.kill_cgroup(bare) is False
    assert proctree_module.kill_cgroup(tmp_path / "gone") is False
    assert list(bare.iterdir()) == [] and not (tmp_path / "gone").exists()


def test_a_cgroup_is_empty_only_with_no_process_and_no_task_still_charged(tmp_path):
    cgroup = _cgroup(tmp_path, populated=1, pids=7)
    assert proctree_module.cgroup_empty(cgroup) is False
    (cgroup / "cgroup.events").write_text("populated 0\nfrozen 0\n")
    # killed but unreaped: still counted against pids.max
    assert proctree_module.cgroup_empty(cgroup) is False
    (cgroup / "pids.current").write_text("0\n")
    assert proctree_module.cgroup_empty(cgroup) is True
    (cgroup / "pids.current").unlink()  # the pids controller does not count there
    assert proctree_module.cgroup_empty(cgroup) is True
    (cgroup / "cgroup.events").write_text("frozen 0\n")
    assert proctree_module.cgroup_empty(cgroup) is False
    (cgroup / "cgroup.events").unlink()  # it exists but cannot be read as empty
    assert proctree_module.cgroup_empty(cgroup) is False
    assert proctree_module.cgroup_empty(tmp_path / "gone") is True


def test_the_container_cgroups_are_every_child_but_the_wrappers_leaves(tmp_path):
    world = World(tmp_path)
    parent = world.cgroup / "chutes-sandboxes" / SANDBOX_ID
    (parent / "conmon").mkdir()
    (parent / "pids.max").write_text("2048\n")
    assert proctree_module.container_cgroups(parent) == [
        parent / "conmon",
        parent / "ctr",
    ]
    assert proctree_module.container_cgroups(tmp_path / "gone") == []


@pytest.mark.asyncio
async def test_kill_and_drain_waits_until_the_killed_cgroup_is_empty(tmp_path):
    cgroup = _cgroup(tmp_path, populated=1, pids=2048)
    polls = []

    async def kernel(seconds):
        # the processes die a moment after the write, and are reaped a moment later
        polls.append((cgroup / "cgroup.kill").read_text())
        if len(polls) == 2:
            (cgroup / "cgroup.events").write_text("populated 0\nfrozen 0\n")
        if len(polls) == 3:
            (cgroup / "pids.current").write_text("0\n")

    assert (
        await proctree_module.kill_and_drain([cgroup], 5.0, poll=0.01, sleep=kernel)
        is True
    )
    assert polls == ["1", "1", "1"]


@pytest.mark.asyncio
async def test_kill_and_drain_is_bounded_and_says_what_it_did_not_empty(tmp_path):
    import time

    cgroup = _cgroup(tmp_path, populated=1, pids=2048)
    started = time.monotonic()
    assert await proctree_module.kill_and_drain([cgroup], 0.1, poll=0.01) is False
    assert time.monotonic() - started < 2.0
    assert (cgroup / "cgroup.kill").read_text() == "1"
    # a cgroup that cannot be killed is not waited for, and the answer says so
    bare = tmp_path / "bare"
    bare.mkdir()
    started = time.monotonic()
    assert await proctree_module.kill_and_drain([bare], 5.0) is False
    assert time.monotonic() - started < 1.0
    assert await proctree_module.kill_and_drain([], 5.0) is True

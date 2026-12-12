"""A runc call still pending when its late look's 10 s bound ends is ended.

Before, an exec whose runtime call was still pending ``LATE_ROOT_PENDING_SECONDS`` after its podman
helper was killed stayed a truthful ``outcome_unknown`` and its processes (its conmon, runc, whatever
runc started) ran on until the close. Now the processes of the slot's leaves that name its token and
every process of the slot descending from them are stopped, then SIGKILLed (``ProcTree.kill_token_call``);
the exec counts as killed only when runc's pid file, read while they were stopped, named one of them as
the exec's own process. The emulated /proc and cgroups are ``test_runc_exec_identity``'s. Function-based
tests.
"""

from __future__ import annotations

import asyncio
import errno
import signal
import time

import pytest
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.operations import ExecState

from . import test_runc_exec_identity as identity

TOKEN, OTHER = identity.TOKEN, identity.OTHER


def _pid_file(world: identity.World, base: int, pid: int) -> None:
    (
        world.store_root
        / "overlay-containers"
        / identity.CID
        / "userdata"
        / identity._sid(f"s{base}")
        / "exec_pid"
    ).write_text(str(pid))


def _world(tmp_path) -> identity.World:
    world = identity.World(tmp_path)
    world.process(10, 9, "sleep")  # the container's init
    return world


# the process tree ---------------------------------------------------------------------------------


def test_ending_a_pending_call_stops_then_kills_its_processes_deepest_first(tmp_path):
    """The call's conmon (14) names the token; runc (15) and its three stages (20-22) descend from
    it. Each is stopped first (conmon first), then SIGKILLed deepest first, conmon last; no pid file,
    so no exec process is identified."""
    world = _world(tmp_path)
    world.stages(20, TOKEN)
    tree = world.tree()
    tree.main_pid = 10
    signalled, root = tree.kill_token_call(TOKEN, world.store_root)
    assert root is None
    assert world.stopped[0] == 14 and sorted(world.stopped) == [14, 15, 20, 21, 22]
    assert world.delivered == [20, 21, 22, 15, 14] == signalled
    assert not tree.token_pending(TOKEN) and 10 in world.alive


def test_ending_a_pending_call_signals_only_its_own_processes(tmp_path):
    """Another exec's call (its own token), the container's init and its children, a container
    process whose argv names the token (not the runtime's: not in a leaf), and a host process outside
    the slot whose parent is the call's conmon are never stopped or killed."""
    world = _world(tmp_path)
    world.stages(20, TOKEN)
    world.stages(40, OTHER)
    world.process(11, 10, "child")
    world.process(60, 10, "x", argv=["x", f"--chutes-exec={TOKEN}"])
    world.process(70, 14, "sshd", inside=False)
    world.helpers.discard(70)  # a host process: not in the slot's cgroup at all
    world._write()
    tree = world.tree()
    tree.main_pid = 10
    signalled, root = tree.kill_token_call(TOKEN, world.store_root)
    assert sorted(signalled) == [14, 15, 20, 21, 22] and root is None
    assert {10, 11, 60, 70, 34, 35, 40, 41, 42} <= world.alive
    assert not set(world.stopped) & {10, 11, 60, 70, 34, 35, 40, 41, 42}
    assert tree.token_pending(OTHER)


def test_a_pid_that_no_longer_names_the_token_once_held_is_never_signalled(tmp_path):
    """The token's process is listed, then its number names another process by the time its pidfd
    is open (re-read after the open): it is released, never stopped or killed."""
    world = _world(tmp_path)
    world.conmon(20, TOKEN)
    tree = world.tree()
    real = world.open_handle

    def reused(pid):
        handle = real(pid)
        if pid == 14:
            (world.proc / "14" / "cmdline").write_bytes(b"other\0")
        return handle

    tree._open = reused
    assert tree.kill_token_call(TOKEN, world.store_root) == ([], None)
    assert world.stopped == [] and world.delivered == [] and 14 in world.alive


def test_a_child_forked_while_the_call_is_stopped_is_stopped_and_killed(tmp_path):
    """runc forks a stage between two rounds (as a stop ends a round): the next round stops it too,
    and it is killed with the rest."""
    world = _world(tmp_path)
    world.stages(20, TOKEN)
    tree = world.tree()
    forked = []
    real = tree.slot_pids

    def slot_pids():
        if 20 in world.stopped and not forked:
            forked.append(23)
            world.process(23, 22, "sh")
        return real()

    tree.slot_pids = slot_pids
    signalled, _ = tree.kill_token_call(TOKEN, world.store_root)
    assert 23 in world.stopped and signalled[0] == 23 and signalled[-1] == 14


def test_an_error_after_the_first_stop_still_kills_every_held_process(tmp_path):
    """A pidfd open that fails with anything but ESRCH (EMFILE) raises, and the processes already
    stopped are SIGKILLed before the handles are released: nothing is left stopped."""
    world = _world(tmp_path)
    world.stages(20, TOKEN)
    tree = world.tree()
    real = world.open_handle

    def failing(pid):
        if pid == 15:
            raise OSError(errno.EMFILE, "Too many open files")
        return real(pid)

    tree._open = failing
    with pytest.raises(OSError):
        tree.kill_token_call(TOKEN, world.store_root)
    assert world.stopped == [14] and world.delivered == [14]


def test_the_exec_process_runcs_pid_file_names_while_stopped_is_identified(tmp_path):
    """runc wrote its pid file as the call was being stopped (after the last look): the file is read
    while every process of the call is stopped, and the exec process it names (an exec root of the
    container, held) is returned with the processes killed."""
    world = _world(tmp_path)
    world.stages(20, TOKEN)
    tree = world.tree()
    tree.main_pid = 10
    real = world.signal_handle

    def signal_handle(pid, sig):
        real(pid, sig)
        if sig == signal.SIGSTOP and pid == 14:
            _pid_file(world, 20, 22)

    tree._signal = signal_handle
    signalled, root = tree.kill_token_call(TOKEN, world.store_root)
    assert root == 22 and 22 in signalled and 22 not in world.alive


def test_a_pid_file_naming_no_held_process_identifies_nothing(tmp_path):
    """runc's pid file names a process the call's kill did not hold (the container's init, or a
    process of another exec): nothing is identified, and it is not signalled."""
    world = _world(tmp_path)
    world.stages(20, TOKEN)
    world.stages(40, OTHER)
    world.done(40)
    _pid_file(world, 20, 42)  # the other exec's shell, never this call's
    tree = world.tree()
    tree.main_pid = 10
    # the look above would refuse 42 too (another session names it); here the deadline's kill
    signalled, root = tree.kill_token_call(TOKEN, world.store_root)
    assert root is None and 42 in world.alive and 42 not in signalled


# operations ---------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_cancel_whose_call_stays_pending_ends_it_and_stays_outcome_unknown(
    tmp_path, monkeypatch
):
    """The exec's runc stays in its setup stages (never writes its pid file) after the cancel killed
    its podman helper: at the deadline the call is ended (conmon, runc, the stages killed, nothing of
    it left), and the outcome stays ``outcome_unknown``: no process of the exec was identified.
    """
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 0.3)
    world = _world(tmp_path)
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = identity.Spawner(world, [20])  # the world's stages: runc stuck, no pid file
    ops = identity._operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="pending", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, identity.SLEEPER))
    await identity._unseen(state)
    started = time.monotonic()
    await ops.cancel_exec(state)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome == {"status": "outcome_unknown"} and not state.killed
    assert 0.3 <= time.monotonic() - started < 3
    assert world.delivered == [20, 21, 22, 15, 14]
    assert not tree.token_pending(spawner.tokens[0]) and ops.ended_roots == {}
    assert 10 in world.alive


@pytest.mark.asyncio
async def test_a_cancel_whose_ended_call_named_its_process_is_cancelled(
    tmp_path, monkeypatch
):
    """runc writes its pid file only as the deadline's kill stops it: the exec's process is
    identified and killed with the call, so the cancel is ``cancelled`` with that root.
    """
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 0.3)
    world = _world(tmp_path)
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    real = world.signal_handle

    def signal_handle(pid, sig):
        real(pid, sig)
        if sig == signal.SIGSTOP and pid == 14:
            _pid_file(world, 20, 22)

    tree._signal = signal_handle
    spawner = identity.Spawner(world, [20])
    ops = identity._operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="named", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, identity.SLEEPER))
    await identity._unseen(state)
    await ops.cancel_exec(state)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome["status"] == "cancelled" and outcome["signal"] == 9
    assert state.root == 22 and state.killed and ops.ended_roots == {}
    assert world.delivered == [20, 21, 22, 15, 14]


@pytest.mark.asyncio
async def test_a_timed_out_execs_pending_call_is_ended_too(tmp_path, monkeypatch):
    """A timeout that killed the helper of an exec whose call stays pending: the call is ended at
    the deadline as a cancel's is; the outcome is ``timed_out``."""
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 0.3)
    world = _world(tmp_path)
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = identity.Spawner(world, [20])
    ops = identity._operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="slow", accept_seq=1, started=0.0)
    outcome = await asyncio.wait_for(
        ops.run_exec(state, {**identity.SLEEPER, "timeout_seconds": 0.05}), 10
    )
    assert outcome["status"] == "timed_out" and spawner.helpers[0].killed
    assert world.delivered == [20, 21, 22, 15, 14]
    assert not tree.token_pending(spawner.tokens[0])


@pytest.mark.asyncio
async def test_a_refused_starts_pending_call_is_ended_at_the_sweeps_deadline(
    tmp_path, monkeypatch
):
    """A refused process start whose call stays pending: its sweep ends the call at the deadline
    (conmon only here: the wrapper never ran), and the start stays ``outcome_unknown``.
    """
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 0.3)
    world = _world(tmp_path)
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = identity.Spawner(
        world, [20], on_spawn=lambda base, token: world.conmon(base, token)
    )
    ops = identity._operations(world, tree, spawner, tmp_path)
    data, proc = await asyncio.wait_for(
        ops.start_process({"argv": ["sleep", "300"]}), 10
    )
    assert data == {"status": "outcome_unknown"} and proc is None
    assert world.delivered == [14] and not tree.token_pending(spawner.tokens[0])


@pytest.mark.asyncio
async def test_a_call_that_ends_before_the_deadline_is_never_killed(
    tmp_path, monkeypatch
):
    """The guard: a call whose conmon ends by itself before the deadline (nothing started) is not
    killed; the look ends at once with no root."""
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 5)
    world = _world(tmp_path)
    world.conmon(20, TOKEN)
    tree = world.tree()
    ops = identity._operations(world, tree, identity.Spawner(world, []), tmp_path)
    asyncio.get_running_loop().call_later(0.1, world.exit, 14)
    started = time.monotonic()
    assert await asyncio.wait_for(ops._late_token_root(TOKEN, pending=True), 5) is None
    assert time.monotonic() - started < 2 and world.delivered == []

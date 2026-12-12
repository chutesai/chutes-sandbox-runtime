"""A runc exec's identity from runc's own pid file through the runtime wrapper, as gVisor's comes
from runsc's internal pid file.

Each runc ``podman exec`` sandboxd starts carries a token of its own (podman's global
``--runtime-flag=chutes-exec=<token>``); the wrapper records the token beside conmon's pid file
(``<userdata>/<exec session>/exec_pid.token``) and runc writes the exec's process id to ``exec_pid``.
sandboxd takes the exec's root from the session whose record names its token: never a root inferred
from the process tree, never another exec's. The tests here cover the record reader, podman's argv,
the process tree's token attribution and pending check, and ``Operations`` (the late look by token
after a helper's kill, a timeout, a refused start's sweep); ``test_runc_cancel.py`` runs the
earlier cancel scenarios through the token path. Function-based tests.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import signal
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_sandboxd import oci_runtime
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.operations import BackgroundProcess, ExecState, Operations
from chutes_sandboxd.podman import Podman, ServicePodman, StorePodman
from chutes_sandboxd.proctree import GvisorProcTree, ProcTree
from chutes_sandboxd.store import Store

SANDBOX_ID = "6a1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5c"
TOKEN = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


def _sid(name: str) -> str:
    """podman's form of a container or exec session id: 64 lowercase hex digits."""
    return hashlib.sha256(name.encode()).hexdigest()


CID = _sid("c0ffee")


def _userdata(root: Path, container: str = "c0ffee") -> Path:
    return root / "overlay-containers" / _sid(container) / "userdata"


def _session(root: Path, name: str, token: str | None, pid=None, container="c0ffee"):
    session = _userdata(root, container) / _sid(name)
    session.mkdir(parents=True, exist_ok=True)
    if token is not None:
        (session / "exec_pid.token").write_text(token)
    if pid is not None:
        (session / "exec_pid").write_text(str(pid))
    return session


# the token and its record -------------------------------------------------------------------------


def test_a_new_token_is_32_lowercase_hex_digits_and_new_each_time():
    tokens = {oci_runtime.new_exec_token() for _ in range(64)}
    assert len(tokens) == 64
    assert all(re.fullmatch(r"[0-9a-f]{32}", token) for token in tokens)


@pytest.mark.parametrize(
    "token", ["", "0123", TOKEN.upper(), TOKEN + "0", TOKEN[:-1] + "g", None, 7]
)
def test_the_token_flag_refuses_a_token_out_of_form(token):
    with pytest.raises(ValueError):
        oci_runtime.exec_token_flag(token)


def test_the_token_flag_is_podmans_runtime_flag_the_wrapper_reads():
    assert oci_runtime.exec_token_flag(TOKEN) == f"--runtime-flag=chutes-exec={TOKEN}"
    assert (
        oci_runtime.RUNC_EXEC_WRAPPER_PATH
        == "/usr/local/libexec/chutes-sandbox/runc-exec"
    )
    assert oci_runtime.EXEC_TOKEN_FILE == "exec_pid.token"


def test_the_record_names_the_session_and_runcs_pid_file_its_root(tmp_path):
    _session(tmp_path, "s-other", OTHER, pid=77)
    _session(tmp_path, "s-mine", TOKEN, pid=42, container="c1")
    _session(tmp_path, "s-none", None, pid=55)
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN).name == _sid("s-mine")
    assert oci_runtime.runc_exec_pid(tmp_path, TOKEN) == 42
    assert oci_runtime.runc_exec_pid(tmp_path, OTHER) == 77


def test_no_pid_before_runc_writes_it_and_none_for_a_pid_file_out_of_form(tmp_path):
    session = _session(tmp_path, "s", TOKEN)
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN) == session
    assert (
        oci_runtime.runc_exec_pid(tmp_path, TOKEN) is None
    )  # the wrapper ran, runc has not run
    for text in ("", "0", "-4", "4x", "12345678901", "  "):
        (session / "exec_pid").write_text(text)
        assert oci_runtime.runc_exec_pid(tmp_path, TOKEN) is None, text
    (session / "exec_pid").write_text("4242\n")
    assert oci_runtime.runc_exec_pid(tmp_path, TOKEN) == 4242


def test_a_record_that_is_not_exactly_the_token_never_matches(tmp_path):
    for name, text in (
        ("prefix", TOKEN[:16]),
        ("longer", TOKEN + "0"),
        ("newline", TOKEN + "\n"),
        ("other", OTHER),
    ):
        _session(tmp_path, name, None, pid=9)
        (_userdata(tmp_path) / _sid(name) / "exec_pid.token").write_text(text)
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN) is None
    assert oci_runtime.runc_exec_session(tmp_path, "not a token") is None
    assert oci_runtime.runc_exec_session(tmp_path / "absent", TOKEN) is None


def test_a_record_reached_through_a_symlink_is_never_read(tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text(TOKEN)
    session = _session(tmp_path, "s", None, pid=9)
    os.symlink(target, session / "exec_pid.token")
    linked = _userdata(tmp_path) / _sid("linked")
    os.symlink(session, linked)
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN) is None


# podman's argv ----------------------------------------------------------------------------------------


def _podman(tmp_path, runtime=None) -> Podman:
    return Podman(
        SANDBOX_ID,
        "tmpfs",
        run_root=tmp_path / "run",
        cgroup_root=tmp_path / "cgroup",
        runtime=runtime,
    )


def test_a_runc_exec_carries_its_token_as_a_global_flag_before_exec(tmp_path):
    podman = _podman(tmp_path)
    plain = podman.argv("exec", "sbx-x", passthrough=["true"])
    bound = podman.argv("exec", "sbx-x", passthrough=["true"], exec_token=TOKEN)
    at = plain.index("exec")
    assert bound == [*plain[:at], f"--runtime-flag=chutes-exec={TOKEN}", *plain[at:]]


def test_the_token_goes_on_a_runc_exec_only_and_never_through_an_argument(tmp_path):
    podman = _podman(tmp_path)
    with pytest.raises(ValueError):
        podman.argv("inspect", "sbx-x", exec_token=TOKEN)
    with pytest.raises(ValueError):
        podman.argv("exec", "sbx-x", exec_token="bad")
    with pytest.raises(ValueError):
        podman.argv(f"--runtime-flag=chutes-exec={TOKEN}", "exec", "sbx-x")
    # A gVisor slot's exec carries its token too, after the runtime's flags
    flags = ["--runtime=runsc", "--runtime-flag=platform=systrap"]
    gvisor = _podman(tmp_path, runtime=SimpleNamespace(podman_flags=lambda: flags))
    argv = gvisor.argv("exec", "sbx-x", exec_token=TOKEN)
    at = argv.index("exec")
    assert argv[at - 3 : at] == [*flags, f"--runtime-flag=chutes-exec={TOKEN}"]
    with pytest.raises(ValueError):
        gvisor.argv("inspect", "sbx-x", exec_token=TOKEN)


# the process tree -------------------------------------------------------------------------------------


class World:
    """An emulated /proc and the slot's cgroups (the container's leaf and ``helpers``) and podman's
    store, as in test_runc_cancel."""

    def __init__(self, tmp_path):
        self.proc = tmp_path / "proc"
        self.slot = tmp_path / "cgroup" / "chutes-sandboxes" / SANDBOX_ID
        self.container = self.slot / "libpod-c0ffee"
        self.container.mkdir(parents=True)
        for leaf in ("pull", "helpers"):
            (self.slot / leaf).mkdir()
        self.store_root = tmp_path / "podman-root"
        self.members: set[int] = set()
        self.helpers: set[int] = set()
        self.alive: set[int] = set()
        self.delivered: list[int] = []
        self.stopped: list[int] = []
        self.on_signal = None
        self._write()

    def process(self, pid, ppid, comm, *, inside=True, argv=None):
        self.alive.add(pid)
        directory = self.proc / str(pid)
        directory.mkdir(parents=True, exist_ok=True)
        rest = " ".join(["0"] * 17)
        (directory / "stat").write_text(
            f"{pid} ({comm}) S {ppid} {rest} {pid * 10} 0 0\n"
        )
        (directory / "comm").write_text(comm + "\n")
        (directory / "cmdline").write_bytes(
            b"".join(arg.encode() + b"\0" for arg in (argv or [comm]))
        )
        (self.members if inside else self.helpers).add(pid)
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

    def open_handle(self, pid):
        if pid not in self.alive:
            raise ProcessLookupError(3, "No such process")
        return pid

    def signal_handle(self, pid, sig):
        if pid not in self.alive:
            raise ProcessLookupError(3, "No such process")
        if sig == signal.SIGSTOP:  # the tree is stopped before it is killed
            self.stopped.append(pid)
            return
        assert sig == signal.SIGKILL
        self.delivered.append(pid)
        self.exit(pid)
        if self.on_signal is not None:
            self.on_signal(pid)

    def tree(self, sleep=asyncio.sleep) -> ProcTree:
        return ProcTree(
            SANDBOX_ID,
            cgroup_root=self.proc.parent / "cgroup",
            proc_root=self.proc,
            open_handle=self.open_handle,
            signal_handle=self.signal_handle,
            close_handle=lambda handle: None,
            sleep=sleep,
        )

    # one runc exec: conmon (base - 6) names the token; the wrapper's record; runc (base - 5) and its
    # three setup stages; then runc's pid file once the exec's shell runs, with two children
    def conmon(self, base, token):
        self.process(
            base - 6,
            1,
            "conmon",
            inside=False,
            argv=["conmon", "--runtime-arg", f"--chutes-exec={token}"],
        )

    def stages(self, base, token):
        self.conmon(base, token)
        _session(self.store_root, f"s{base}", token)
        self.process(base - 5, base - 6, "runc", inside=False)
        for at, stage in enumerate(
            ("runc:[0:PARENT]", "runc:[1:CHILD]", "runc:[2:INIT]")
        ):
            self.process(base + at, base - 5, stage)

    def done(self, base):
        self.exit(base)
        self.exit(base + 1)
        self.process(base + 2, base - 6, "sh")
        self.process(base + 3, base + 2, "sleep")
        self.process(base + 4, base + 2, "sleep")
        (
            self.store_root
            / "overlay-containers"
            / CID
            / "userdata"
            / _sid(f"s{base}")
            / "exec_pid"
        ).write_text(str(base + 2))
        self.exit(base - 5)


@pytest.mark.asyncio
async def test_attribution_by_token_takes_runcs_pid_never_a_setup_stage(tmp_path):
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    polls = []

    async def sleep(_seconds):
        polls.append(1)
        if len(polls) == 3:
            world.done(20)

    tree = world.tree(sleep)
    tree.main_pid = 10
    world.stages(20, TOKEN)
    assert tree.take_token_root(TOKEN, world.store_root) is None  # no pid file yet
    root = await tree.attribute(None, token=TOKEN, store_root=world.store_root)
    assert root == 22 and len(polls) == 3 and 22 in tree.known_roots
    assert tree.kill_tree(root) == [24, 23, 22]


def test_a_pid_file_naming_no_exec_root_of_the_container_is_never_taken(tmp_path):
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    world.process(30, 1, "sshd", inside=False)  # a host process
    world.process(31, 10, "child")  # the main process's child (its parent is inside)
    tree = world.tree()
    tree.main_pid = 10
    for pid in (10, 30, 31, 99):
        _session(world.store_root, "s", TOKEN, pid=pid)
        assert tree.take_token_root(TOKEN, world.store_root) is None, pid
    _session(world.store_root, "t", OTHER, pid=32)
    world.process(32, 1, "sh")
    assert tree.take_token_root(OTHER, world.store_root) == 32
    assert tree.take_token_root(OTHER, world.store_root) is None  # held already


def test_pending_while_a_process_of_the_slots_leaves_names_the_token(tmp_path):
    world = World(tmp_path)
    tree = world.tree()
    assert not tree.token_pending(TOKEN)
    world.conmon(20, TOKEN)
    assert tree.token_pending(TOKEN) and not tree.token_pending(OTHER)
    world.exit(14)
    # a podman child that is not conmon carries podman's form of the flag
    world.process(
        50,
        1,
        "podman",
        inside=False,
        argv=["podman", f"--runtime-flag=chutes-exec={TOKEN}", "exec"],
    )
    assert tree.token_pending(TOKEN)
    world.exit(50)
    # a container process naming it is not the runtime's
    world.process(60, 1, "x", argv=["x", f"--chutes-exec={TOKEN}"])
    assert not tree.token_pending(TOKEN)


def test_runc_and_gvisor_trees_are_bound_by_token(tmp_path):
    """runc's execs are bound by token, and gVisor's too (its runsc-exec records the token)."""
    assert ProcTree.exec_tokens is True
    assert GvisorProcTree.exec_tokens is True


# operations -------------------------------------------------------------------------------------------


class Helper:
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
    """``Podman.spawn``: a helper per call, and per call ``on_spawn(base, token)`` (the world's
    stages, or nothing yet)."""

    runtime = None

    def __init__(self, world: World, bases, on_spawn=None):
        self.world, self.bases = world, list(bases)
        self.helpers: list[Helper] = []
        self.tokens: list[str | None] = []
        self.paths = SimpleNamespace(root=world.store_root)
        self.on_spawn = on_spawn or (lambda base, token: world.stages(base, token))

    async def spawn(
        self, *arguments, passthrough=(), child="helpers", exec_token=None, **_kw
    ):
        helper = Helper()
        self.helpers.append(helper)
        self.tokens.append(exec_token)
        self.on_spawn(self.bases.pop(0), exec_token)
        return helper


def _operations(world, tree, spawner, tmp_path) -> Operations:
    return Operations(
        SANDBOX_ID,
        spawner,
        Store(tmp_path / "store"),
        tree,
        work_events=lambda: {"oom_kill": 0, "pids_max": 0},
        storage_full=lambda: False,
    )


SLEEPER = {"argv": ["sh", "-c", "sleep 300 & sleep 301; wait"], "timeout_seconds": 600}


async def _unseen(state, rounds=2000):
    for _ in range(rounds):
        await asyncio.sleep(0)
        if state.unseen:
            return
    raise AssertionError("never unseen")


@pytest.mark.asyncio
async def test_a_cancel_whose_runtime_call_is_still_pending_kills_the_tree_once_it_appears(
    tmp_path,
):
    """podman exec was killed before conmon ran the wrapper (a slow member): the exec's conmon still
    names its token, so the late look waits for it, past the former one-second look, and kills its tree.
    """
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(
        world, [20], on_spawn=lambda base, token: world.conmon(base, token)
    )
    ops = _operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="p1", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, SLEEPER))
    await _unseen(state)
    await ops.cancel_exec(state)
    assert spawner.helpers[0].killed and not state.killed
    loop = asyncio.get_running_loop()
    loop.call_later(1.3, world.stages, 20, spawner.tokens[0])
    loop.call_later(1.5, world.done, 20)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome["status"] == "cancelled" and state.root == 22 and state.killed
    assert world.delivered == [24, 23, 22]


@pytest.mark.asyncio
async def test_a_cancel_whose_runtime_call_never_ran_is_outcome_unknown_at_once(
    tmp_path,
):
    """podman exec was killed before it started conmon: nothing names the token and no record
    exists, so nothing will start; the outcome is ``outcome_unknown`` without the pending wait.
    """
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(world, [20], on_spawn=lambda base, token: None)
    ops = _operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="p2", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(ops.run_exec(state, SLEEPER))
    await _unseen(state)
    loop = asyncio.get_running_loop()
    started = loop.time()
    await ops.cancel_exec(state)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome == {"status": "outcome_unknown"} and world.delivered == []
    assert loop.time() - started < 1


@pytest.mark.asyncio
async def test_a_timed_out_unseen_execs_late_root_is_killed(tmp_path):
    """An exec bound by token whose root appears only after its timeout killed its helper is looked
    for and killed too (formerly it was looked for again only after a cancel)."""
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(
        world, [20], on_spawn=lambda base, token: world.conmon(base, token)
    )
    ops = _operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="t1", accept_seq=1, started=0.0)
    task = asyncio.ensure_future(
        ops.run_exec(state, {**SLEEPER, "timeout_seconds": 0.05})
    )
    await _unseen(state)
    loop = asyncio.get_running_loop()
    loop.call_later(0.3, world.stages, 20, spawner.tokens[0])
    loop.call_later(0.4, world.done, 20)
    outcome = await asyncio.wait_for(task, 10)
    assert outcome["status"] == "timed_out" and outcome["signal"] == 9
    assert spawner.helpers[0].killed and state.root == 22 and state.killed
    assert world.delivered == [24, 23, 22]


@pytest.mark.asyncio
async def test_a_refused_starts_sweep_kills_its_own_late_root_and_no_unseen_execs(
    tmp_path,
):
    """A process start refused for a root not seen in its window, while an exec's root is unseen
    too: the sweep looks for its own token's root only (formerly nothing was swept then)."""
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(
        world, [20, 40], on_spawn=lambda base, token: world.conmon(base, token)
    )
    ops = _operations(world, tree, spawner, tmp_path)
    state = ExecState(exec_id="e", accept_seq=1, started=0.0)
    exec_task = asyncio.ensure_future(ops.run_exec(state, SLEEPER))
    await _unseen(state)

    def appear():
        world.stages(40, spawner.tokens[1])
        world.stages(20, spawner.tokens[0])
        world.done(40)
        world.done(20)

    start = asyncio.ensure_future(
        ops.start_process({"argv": ["sleep", "300"]}, reserved=lambda _i: False)
    )
    for _ in range(4000):
        await asyncio.sleep(0)
        if spawner.helpers[1:] and spawner.helpers[1].killed:
            break
    assert spawner.helpers[1].killed  # its helper killed: its root was not seen
    appear()
    data, proc = await asyncio.wait_for(start, 10)
    assert data == {"status": "outcome_unknown"} and proc is None
    assert world.delivered == [44, 43, 42]  # its own tree, none of the exec's
    assert {22, 23, 24} <= world.alive and state.root is None
    spawner.helpers[0].end(0)
    await asyncio.wait_for(exec_task, 10)


def test_operations_bind_every_podman_exec_but_the_variants(tmp_path):
    """A runc slot's and a gVisor slot's execs are bound by token; the OpenShell variant's gateway
    execs (no host-side root) are not."""
    world = World(tmp_path)
    tree = world.tree()
    spawner = Spawner(world, [])
    ops = _operations(world, tree, spawner, tmp_path)
    assert ops.exec_tokens
    ops.exec_spawn = lambda request: None  # the OpenShell variant's gateway execs
    assert not ops.exec_tokens
    ops.exec_spawn = None
    spawner.runtime = object()  # a gVisor slot's podman
    gvisor = _operations(
        world,
        GvisorProcTree(
            SANDBOX_ID, source=SimpleNamespace(records=dict), cgroup_root=tmp_path
        ),
        spawner,
        tmp_path,
    )
    assert gvisor.exec_tokens
    gvisor.exec_spawn = lambda request: None
    assert not gvisor.exec_tokens


def test_a_background_process_keeps_its_tokens():
    fields = BackgroundProcess.__dataclass_fields__
    assert "token" in fields and "log_token" in fields
    assert "token" in ExecState.__dataclass_fields__


# more exec-identity cases ------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_variants_service_and_store_podman_run_with_no_exec_token(tmp_path):
    """``Podman.spawn`` passes ``exec_token`` on every call; the OpenShell variant's service client
    (``ServicePodman``, its read-back and supervisor watch) and its store podman (``StorePodman``)
    run as before, and a service client refuses a token."""
    spawned = []

    class Done:
        returncode = 0

        async def communicate(self, data=None):
            return b"[]", b""

        async def wait(self):
            return 0

    async def spawner(*argv, **_kwargs):
        spawned.append(argv)
        return Done()

    paths = {"run_root": tmp_path / "run", "scratch_root": tmp_path / "scratch"}
    service = ServicePodman(
        SANDBOX_ID,
        "tmpfs",
        tmp_path / "service.sock",
        spawner=spawner,
        cgroup_root=tmp_path / "cgroup",
        **paths,
    )
    result = await service.run("ps", "--all", "--format=json", timeout=5)
    assert result.rc == 0 and result.stdout == b"[]"
    assert spawned[-1][1] == f"--url=unix://{tmp_path / 'service.sock'}"
    assert spawned[-1][2:] == ("ps", "--all", "--format=json")
    store = StorePodman(
        SANDBOX_ID,
        "tmpfs",
        tmp_path / "storage.conf",
        spawner=spawner,
        cgroup_root=tmp_path / "cgroup",
        **paths,
    )
    assert (await store.run("image", "ls", timeout=5)).rc == 0
    assert spawned[-1][-2:] == ("image", "ls")
    # the line 3 merge: the store's own argv (its overlay options) through spawn's exec_token=None
    assert any(arg.startswith("--storage-opt=") for arg in spawned[-1])
    assert not any("--runtime-flag" in arg for call in spawned for arg in call)
    with pytest.raises(ValueError):
        service.argv("exec", "sbx-x", exec_token=TOKEN)
    with pytest.raises(ValueError):
        store.argv("exec", "sbx-x", exec_token=TOKEN)


def _rescuer(fifos, seconds):
    """After ``seconds``, open each FIFO for writing again and again (a reader blocked on one is
    then released); returns the FIFOs it had to open (none when nothing ever blocked on them).
    """
    rescued: list[str] = []
    stop = threading.Event()

    def run():
        if stop.wait(seconds):
            return
        while not stop.is_set():
            for fifo in fifos:
                try:
                    fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    continue
                rescued.append(str(fifo))
                os.close(fd)
            time.sleep(0.02)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return rescued, stop, thread


def test_a_fifo_or_link_named_like_a_record_never_blocks_or_misleads_the_scan(tmp_path):
    """The workload can make files in its /dev/shm, podman's ``userdata/shm``. A FIFO named like a
    record there (or anywhere a record is read) never blocks the scan, which runs on sandboxd's
    event loop, nor does a directory or a link. Before, the scan opened every directory's
    ``exec_pid.token`` with a blocking open: the FIFO held it until a writer came.
    """
    userdata = _userdata(tmp_path)
    for name in ("shm", "artifacts", "secrets"):
        (userdata / name).mkdir(parents=True, exist_ok=True)
    fifos = [userdata / "shm" / "exec_pid.token", userdata / "shm" / "exec_pid"]
    for fifo in fifos:
        os.mkfifo(fifo)
    (userdata / "artifacts" / "exec_pid.token").mkdir()
    os.symlink(tmp_path / "elsewhere", userdata / "secrets" / "exec_pid.token")
    # in podman's session directories: a FIFO record, a FIFO pid file, a FIFO gVisor record
    plain = _session(tmp_path, "fifo-record", None)
    os.mkfifo(plain / "exec_pid.token")
    os.mkfifo(plain / "exec_pid.internal")
    mine = _session(tmp_path, "fifo-pid", TOKEN)
    os.mkfifo(mine / "exec_pid")
    fifos += [plain / "exec_pid.token", plain / "exec_pid.internal", mine / "exec_pid"]
    rescued, stop, thread = _rescuer(fifos, 2.0)
    started = time.monotonic()
    try:
        assert oci_runtime.runc_exec_session(tmp_path, OTHER) is None
        assert oci_runtime.runc_exec_session(tmp_path, TOKEN) == mine
        assert oci_runtime.runc_exec_pid(tmp_path, TOKEN) is None
        assert oci_runtime.exec_pid_records(userdata) == {}
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        thread.join()
    assert rescued == [] and elapsed < 2.0, (rescued, elapsed)


def test_a_record_outside_podmans_session_directories_is_never_read(tmp_path):
    """Only directories named as podman names containers and exec sessions (64 lowercase hex digits)
    are read, so a regular record the workload writes in its /dev/shm (or anywhere else) is never
    taken; a record larger than a record is not read either."""
    userdata = _userdata(tmp_path)
    shm = userdata / "shm"
    shm.mkdir(parents=True)
    (shm / "exec_pid.token").write_text(TOKEN)
    (shm / "exec_pid").write_text("42")
    (shm / "exec_pid.internal").write_text("7")
    named = userdata / _sid("upper").upper()
    named.mkdir()
    (named / "exec_pid.token").write_text(TOKEN)
    (named / "exec_pid").write_text("43")
    other = tmp_path / "overlay-containers" / "not-a-container" / "userdata" / _sid("s")
    other.mkdir(parents=True)
    (other / "exec_pid.token").write_text(TOKEN)
    (other / "exec_pid").write_text("44")
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN) is None
    assert oci_runtime.exec_pid_records(userdata) == {}
    big = _session(tmp_path, "big", None)
    (big / "exec_pid.token").write_text(TOKEN + " " * 64)
    (big / "exec_pid.internal").write_text("7" + " " * 80)
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN) is None
    assert oci_runtime.exec_pid_records(userdata) == {}
    assert oci_runtime.read_record(big / "exec_pid.token") is None
    good = _session(tmp_path, "good", TOKEN, pid=45)
    assert oci_runtime.runc_exec_session(tmp_path, TOKEN) == good
    assert oci_runtime.runc_exec_pid(tmp_path, TOKEN) == 45


@pytest.mark.asyncio
async def test_a_late_look_whose_runtime_call_stays_pending_ends_at_its_deadline(
    tmp_path, monkeypatch
):
    """A token whose runtime call stays pending (its conmon never runs the wrapper) is looked for
    until ``LATE_ROOT_PENDING_SECONDS``, then not at all. The call still pending then is
    ended, its conmon killed (it was left running).
    """
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 0.2)
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree()
    tree.main_pid = 10
    world.conmon(20, TOKEN)
    ops = _operations(world, tree, Spawner(world, []), tmp_path)
    started = time.monotonic()
    root = await asyncio.wait_for(ops._late_token_root(TOKEN, pending=True), 5)
    assert root is None and 0.2 <= time.monotonic() - started < 2
    assert not tree.token_pending(TOKEN) and world.delivered == [14]


@pytest.mark.asyncio
async def test_the_late_look_takes_a_pid_file_written_as_its_conmon_ends(
    tmp_path, monkeypatch
):
    """runc writes its pid file and the exec's conmon is gone between two looks; the look after "no
    longer pending" still takes the root."""
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree()
    tree.main_pid = 10
    world.stages(20, TOKEN)
    real = tree.token_pending

    def pending(token):
        world.done(20)  # runc wrote the pid file and exited
        world.exit(14)  # and the exec's conmon has gone, in the same turn
        return real(token)

    monkeypatch.setattr(tree, "token_pending", pending)
    ops = _operations(world, tree, Spawner(world, []), tmp_path)
    assert await asyncio.wait_for(ops._late_token_root(TOKEN, pending=True), 5) == 22


@pytest.mark.asyncio
async def test_a_refused_starts_sweep_runs_outside_the_lock_within_one_deadline(
    tmp_path, monkeypatch
):
    """A refused runc start's token sweep runs after the process-tree lock is released, within one
    ``LATE_ROOT_PENDING_SECONDS``."""
    monkeypatch.setattr(operations_module, "LATE_ROOT_PENDING_SECONDS", 0.3)
    world = World(tmp_path)
    world.process(10, 9, "sleep")
    tree = world.tree(lambda _s: asyncio.sleep(0))
    tree.main_pid = 10
    spawner = Spawner(
        world, [20], on_spawn=lambda base, token: world.conmon(base, token)
    )
    ops = _operations(world, tree, spawner, tmp_path)
    held = []
    real = ops._late_token_root

    async def watched(token, **kwargs):
        held.append(tree.lock.locked())
        return await real(token, **kwargs)

    monkeypatch.setattr(ops, "_late_token_root", watched)
    started = time.monotonic()
    data, proc = await asyncio.wait_for(
        ops.start_process({"argv": ["sleep", "300"]}), 10
    )
    assert data == {"status": "outcome_unknown"} and proc is None
    assert held == [False]  # swept with the lock free
    assert time.monotonic() - started < 0.3 + 2.0

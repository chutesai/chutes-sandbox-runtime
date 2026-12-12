"""A sandboxd under test: a real Sandboxd over a fake podman, process tree and egress link.

The session is a v4 session (v3's, with the isolated ``boundary``) built with the fixture
generator's deterministic keys, so every transcript a test produces can be checked with the shared
``check_bundle_v4`` (``check``). ``RunnerHarness`` is a runner TD (session v4 with role ``runner``):
a real ``RunnerLink`` over a fake container whose main process (the runner) exits when the test says
so, or when podman stops or kills it. A background process (``POST /processes``) is an
``ExecProcess`` like an exec's helper; its ``log_path`` copier is a ``LogCopier``.
"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import sys
import tarfile
from pathlib import Path
from typing import Any

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.app import Sandboxd
from chutes_sandboxd.oci_runtime import EXEC_TOKEN_FLAG
from chutes_sandboxd.operations import Operations
from chutes_sandboxd.podman import Podman
from chutes_sandboxd.proctree import ProcTree
from chutes_sandboxd.runner_link import RunnerLink
from chutes_sandboxd.store import Store

REPO = Path(__file__).resolve().parents[4]
FIXTURES = REPO / "tests" / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import sandbox_runner_corpus as CORPUS  # noqa: E402
import sandbox_runner_scenarios  # noqa: E402

# Re-exported for the runner tests.
SCENARIOS = sandbox_runner_scenarios

# podman's global flag that carries a runc exec's token (``Podman.argv``'s ``exec_token``).
EXEC_TOKEN_PREFIX = f"--runtime-flag={EXEC_TOKEN_FLAG}="


def _generator():
    spec = importlib.util.spec_from_file_location(
        "_p2_generator_for_sandboxd",
        REPO / "tests/fixtures/generate_sandbox_fixtures.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _generator()
_SESSIONS: dict = {}


def as_v4(session: dict) -> dict:
    """An isolated v4 session from a v3 one: the schema, the isolated ``boundary`` and
    ``resources.storage.quota_bytes`` null; validated."""
    session = json.loads(json.dumps(session))
    session["schema"] = ss.SESSION_SCHEMA_V4
    session["boundary"] = dict(ss.ISOLATED_BOUNDARY)
    session["resources"]["storage"]["quota_bytes"] = None
    ss.validate_session_v4(session)
    return session


# The isolation self-check sandboxd signs into ``open``, per TEE (the v3 vectors').
ISOLATION = GEN.ISOLATION_V3


def session_material(
    plan_name: str = "graded",
    caller_kind: str = "password",
    role: str | None = None,
    tee: str = "tdx",
):
    """The generator's session as v4 (``session_v3``, tmpfs, a ``tee`` member, then ``as_v4``),
    re-signed; ``role`` re-labels a run-owned one (``grader``)."""
    key = (plan_name, caller_kind, role, tee)
    if key not in _SESSIONS:
        boot_key = GEN.rsa_key("boot-rsa")
        boot_cert = GEN.boot_certificate(boot_key, "boot-rsa")
        plan = {
            "graded": GEN.graded_plan,
            "setup": GEN.setup_plan,
            "agent": GEN.agent_plan,
        }[plan_name]()
        session, _signature, payload, leaf, transcript_key = GEN.make_session(
            boot_key, boot_cert, plan=plan, caller_kind=caller_kind
        )
        if role is not None:
            session = dict(session, role=role)
            payload = dict(payload, role=role)
        session = as_v4(GEN.session_v3(session, runtime=GEN.RUNTIME_TMPFS_V2, tee=tee))
        signature = ss.sign_session(session, boot_key)
        _SESSIONS[key] = (session, signature, payload, leaf, transcript_key, boot_cert)
    return _SESSIONS[key]


class Clock:
    def __init__(self):
        self.now = 0.0
        self.waiters: list = []

    async def sleep(self, seconds: float) -> None:
        future = asyncio.get_running_loop().create_future()
        self.waiters.append((self.now + seconds, future))
        try:
            await future
        finally:
            self.waiters = [(d, f) for d, f in self.waiters if f is not future]

    def advance(self, seconds: float) -> None:
        self.now += seconds
        for deadline, future in list(self.waiters):
            if deadline <= self.now and not future.done():
                future.set_result(None)


class Stream:
    def __init__(self):
        self.queue: asyncio.Queue = asyncio.Queue()

    def feed(self, data: bytes) -> None:
        self.queue.put_nowait(data)

    def eof(self) -> None:
        self.queue.put_nowait(b"")

    async def read(self, n: int = -1) -> bytes:
        return await self.queue.get()


class ExecProcess:
    """An attached ``podman exec`` (an exec's or a background process's helper). Script keys:
    ``stdout``/``stderr`` chunks fed at once, ``rc``, ``hang`` (runs until killed or
    ``finish``), ``linger`` (a kill ends it but its pipes stay open: a descendant holds them),
    ``unseen`` (its process never appears in the container's tree), ``kill_rc`` (the status a
    kill reaps, 137 by default; asyncio reports a SIGKILL as -9), ``reap_after`` (a kill's status
    is reaped that many seconds later, 0 for the next loop iteration, as asyncio's child watcher
    reaps it) and ``orphan``
    (a kill of the helper leaves its process in the container: SIGKILL of the podman client
    never reaches the exec'd process)."""

    def __init__(self, harness, argv, script):
        self.argv = argv
        self.harness = harness
        self.stdout = Stream()
        self.stderr = Stream()
        self.returncode = None
        self._done = asyncio.Event()
        self.linger = bool(script.get("linger"))
        self.kill_rc = script.get("kill_rc", 137)
        self.reap_after = script.get("reap_after")
        self.orphan = bool(script.get("orphan"))
        self.pid_root = None if script.get("unseen") else harness.new_root(self)
        if self.pid_root is None:
            harness.processes.append(self)
        self.killed = False
        for chunk in script.get("stdout", []):
            self.stdout.feed(chunk)
        for chunk in script.get("stderr", []):
            self.stderr.feed(chunk)
        if not script.get("hang"):
            self.finish(script.get("rc", 0))

    def finish(self, rc: int, *, close_pipes: bool = True) -> None:
        if self.returncode is None:
            self.returncode = rc
            if close_pipes:
                self.stdout.eof()
                self.stderr.eof()
            self._done.set()
            if not (self.killed and self.orphan):
                self.harness.roots.discard(self.pid_root)

    def close_pipes(self) -> None:
        self.stdout.eof()
        self.stderr.eof()

    def kill(self) -> None:
        self.killed = True
        if self.reap_after is not None:
            asyncio.get_running_loop().call_later(
                self.reap_after,
                lambda: self.finish(self.kill_rc, close_pipes=not self.linger),
            )
            return
        self.finish(self.kill_rc, close_pipes=not self.linger)

    async def wait(self) -> int:
        await self._done.wait()
        return self.returncode

    async def communicate(self, input=None):
        await self._done.wait()
        return b"", b""


class LogStdin:
    """The log copier's stdin: what sandboxd writes is the file inside the container. While
    ``stalled`` (a FIFO nobody reads, a stopped cat) a drain waits until the copier ends.
    """

    def __init__(self, owner):
        self.owner = owner
        self.data = bytearray()
        self.closed = False
        self.stalled = False

    def write(self, data: bytes) -> None:
        if self.closed or self.owner.returncode is not None:
            raise BrokenPipeError("the copier ended")
        self.data += data

    async def drain(self) -> None:
        if self.stalled:
            await self.owner.wait()
        if self.owner.returncode is not None:
            raise ConnectionResetError("the copier ended")
        await asyncio.sleep(0)

    def close(self) -> None:
        self.closed = True
        self.owner.finish(0)


class LogCopier:
    """``podman exec --interactive sbx-<id> sh -c 'exec cat >>"$0"' <log_path>``: what its stdin
    receives (``stdin.data``) is the file inside the container; it ends at its end of input
    (``rc`` given: it ends at once, as a copier without ``sh`` would). With the harness's
    ``late_log_root`` its ``cat`` appears in the container only when the next exec helper
    spawns (podman exec slower than the attribution window); with ``orphan_log_copiers`` a kill
    of its helper leaves its ``cat`` in the container (only a tree kill ends it)."""

    def __init__(self, harness, argv, rc=None):
        self.argv = argv
        self.harness = harness
        self.path = argv[-1]
        self.returncode = None
        self.killed = False
        self._done = asyncio.Event()
        self.stdin = LogStdin(self)
        self.orphan = harness.orphan_log_copiers
        harness._next_pid += 1
        if harness.late_log_root:
            harness.pending_roots.append(harness._next_pid)
        else:
            harness.roots.add(harness._next_pid)
        self.pid_root = harness._next_pid
        harness.log_copiers.append(self)
        if rc is not None:
            self.finish(rc)

    def finish(self, rc: int) -> None:
        if self.returncode is None:
            self.returncode = rc
            self._done.set()
            if not (self.killed and self.orphan):
                self.harness.roots.discard(self.pid_root)

    def kill(self) -> None:
        self.killed = True
        self.finish(137)

    async def wait(self) -> int:
        await self._done.wait()
        return self.returncode


class SimpleProcess:
    def __init__(self, rc=0, stdout=b"", stderr=b""):
        self.returncode = None
        self._result = (rc, stdout, stderr)

    async def communicate(self, input=None):
        self.returncode = self._result[0]
        return self._result[1], self._result[2]

    async def wait(self):
        self.returncode = self._result[0]
        return self.returncode

    def kill(self):
        pass


class FedStdin:
    """A fed process's stdin (``feed_stdin``): what sandboxd writes, and each write's size. The
    process answers once it is closed."""

    def __init__(self, owner):
        self.owner = owner
        self.data = bytearray()
        self.writes: list[int] = []
        self.closed = False

    def write(self, data) -> None:
        if self.closed:
            raise BrokenPipeError("stdin is closed")
        self.writes.append(len(data))
        self.data += data

    async def drain(self) -> None:
        await asyncio.sleep(0)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.owner.settle(bytes(self.data))


class _Answer:
    def __init__(self, owner, index: int):
        self.owner, self.index = owner, index

    async def read(self, n: int = -1) -> bytes:
        await self.owner.answered.wait()
        return self.owner.result[self.index]


class FedProcess:
    """A process sandboxd feeds: on its stdin (``feed_stdin``), answering once stdin is closed,
    or through ``communicate`` (its ``input``, or the descriptor ``stdin_fd`` podman reads).
    ``answer(input)`` gives its ``(rc, stdout, stderr)``; a kill before it answers is 137.
    """

    def __init__(self, stdin_fd=None):
        self.returncode = None
        self.result: tuple[int, bytes, bytes] | None = None
        self.answered = asyncio.Event()
        self.stdin_fd = stdin_fd
        self.stdin = FedStdin(self)
        self.stdout = _Answer(self, 1)
        self.stderr = _Answer(self, 2)

    def answer(self, input) -> tuple[int, bytes, bytes]:
        return (0, b"", b"")

    def settle(self, input, result=None) -> None:
        if self.result is None:
            self.result = result if result is not None else self.answer(input)
            self.answered.set()

    async def communicate(self, input=None):
        if input is None and isinstance(self.stdin_fd, int) and self.stdin_fd >= 0:
            input = read_fd(self.stdin_fd)  # podman reads its stdin descriptor
        self.settle(input)
        self.returncode = self.result[0]
        return self.result[1], self.result[2]

    async def wait(self) -> int:
        await self.answered.wait()
        self.returncode = self.result[0]
        return self.returncode

    def kill(self) -> None:
        self.settle(None, (137, b"", b""))


class CountingReader(io.BytesIO):
    def __init__(self, data: bytes, owner):
        super().__init__(data)
        self.owner = owner

    def read(self, size=-1):
        if self.owner.killed:
            return b""
        data = super().read(size)
        self.owner.bytes_read += len(data)
        return data


class Copier:
    """A blocking ``podman cp <ctr>:<path> -`` whose stdout is a prepared tar."""

    def __init__(self, data: bytes, rc: int, stderr: bytes):
        self.killed = False
        self.bytes_read = 0
        self.stdout = CountingReader(data, self)
        self.stderr = io.BytesIO(stderr)
        self.returncode = None if data else rc

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


def read_fd(fd: int) -> bytes:
    """Everything from ``fd``'s current offset on, without moving it."""
    chunks, offset = [], os.lseek(fd, 0, os.SEEK_CUR)
    while chunk := os.pread(fd, 1 << 20, offset):
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


# podman 5.7.0's `podman cp - <ctr>:<dir>` data path (its podman-cp-model.go): hostCopy writes stdin
# into an io.Pipe in 32 KiB writes; containerCopy reads the pipe through a 32 KiB bufio reader with
# Go's archive/tar until the second end-of-archive block, then closes it. A pipe read takes the rest
# of the current write (never more than the 32 KiB a read asks for), so the reader consumes whole
# writes, up to the one that holds the archive's end. A later write, such as tarfile's record
# padding, then fails, after every member was extracted.
PODMAN_CP_WRITE = 32 * 1024
PODMAN_CP_CLOSED_PIPE = b"Error: io: read/write on closed pipe\n"


def go_tar_end(data: bytes) -> int:
    """Where Go's ``archive/tar`` stops reading a plain tar: after the second zero block that
    follows the last member, or at EOF (the forms these tests write)."""
    block, at = tarfile.BLOCKSIZE, 0
    while at + block <= len(data):
        header = data[at : at + block]
        if header == bytes(block):
            return min(len(data), at + 2 * block)
        size = int(header[124:136].strip(b"\0 ") or b"0", 8)
        if header[156:157] in (b"1", b"2", b"3", b"4", b"5", b"6"):
            size = 0  # Go's header-only types carry no data
        at += block + size + -size % block
    return len(data)


def podman_cp_model(data: bytes) -> tuple[int, bytes, bytes]:
    """``podman cp -``'s (rc, stdout, stderr) for ``data`` on its stdin, by the model above."""
    consumed = -(-go_tar_end(data) // PODMAN_CP_WRITE) * PODMAN_CP_WRITE
    if consumed < len(data):
        return 125, b"", PODMAN_CP_CLOSED_PIPE
    return 0, b"", b""


def tar_of(entries: list[tuple[str, str, bytes, int]]) -> bytes:
    """entries: (name, kind, data, mode) with kind file/dir/symlink:<target>."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if kind == "file":
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind.startswith("symlink:"):
                info.type = tarfile.SYMTYPE
                info.linkname = kind.split(":", 1)[1]
                tar.addfile(info)
    return buffer.getvalue()


class FakeLink:
    def __init__(self):
        self.daemon = None
        self.connected = True
        self.fenced_for_life = False
        self.calls: list = []
        self.windows = 0

    def open_window(self):
        self.windows += 1

    async def enter_first_phase(self, phase, revision, bound):
        self.calls.append(("first", phase, revision))

    async def advance(self, old, to, revision, bound):
        self.calls.append(("advance", old, to, revision))
        await self.daemon.append_egress(
            "egress_summary",
            {
                "phase": old,
                "accepted": 0,
                "denied_total": 0,
                "denied": [],
                "udp_drops": 0,
                "icmp_drops": 0,
            },
        )
        return []

    async def fence(self, phase, *, sigterm):
        self.calls.append(("fence", phase, sigterm))
        await self.daemon.append_egress(
            "egress_summary",
            {
                "phase": phase,
                "accepted": 0,
                "denied_total": 0,
                "denied": [],
                "udp_drops": 0,
                "icmp_drops": 0,
            },
        )
        await self.daemon.append_egress(
            "egress_health",
            {"restarts": 0, "dot_failures": 0, "fenced": True},
            terminal=True,
        )


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        plan="graded",
        caller_kind="password",
        store=None,
        link=None,
        role=None,
        material=None,
        daemon_kwargs=None,
    ):
        """``daemon_kwargs``: a shared slot's (``ledger_open``, ``stop_container``,
        ``member_head``, ``close_report``)."""
        (
            self.session,
            self.signature,
            self.payload,
            self.leaf,
            self.transcript_key,
            self.boot_cert,
        ) = material or session_material(plan, caller_kind, role)
        self.sandbox_id = self.session["sandbox_id"]
        self.clock = Clock()
        self.exec_clock = Clock()
        self.spawned: list[list[str]] = []
        self.popened: list[list[str]] = []
        self.exec_scripts: list[dict] = []
        self.processes: list[ExecProcess] = []
        self.files: dict[str, bytes] = {}
        self.uploads: list[tuple[list[str], bytes]] = []
        # the fed processes (podman cp -, a gVisor slot's extract), with their stdin's writes
        self.fed: list = []
        # podman cp -'s result for its stdin (podman_cp_model, or a test's own); None: rc 0
        self.podman_cp = None
        self.copiers: list[Copier] = []
        self.fail_start = False
        self.roots: set[int] = set()
        self._next_pid = 1000
        self.killed: list[int] = []
        # POST /processes (attached execs) and their log_path copiers.
        self.log_copiers: list = []
        self.log_copier_rc: int | None = None
        self.late_log_root = False
        self.orphan_log_copiers = False
        self.pending_roots: list[int] = []
        # Each runc call's exec token (podman's --runtime-flag=chutes-exec=<token>) and the root
        # runc's pid file names for it (the helper's own root, as the wrapper and runc record it)
        self.tokens: dict[str, Any] = {}
        self.store = store or Store(tmp_path / "store")
        self.podman = Podman(
            self.sandbox_id,
            "tmpfs",
            run_root=tmp_path / "run",
            cgroup_root=tmp_path / "cgroup",
            spawner=self.spawn,
            popen=self.popen,
        )
        for child in ("pull", "helpers"):
            (tmp_path / "cgroup/chutes-sandboxes" / self.sandbox_id / child).mkdir(
                parents=True, exist_ok=True
            )
        harness = self

        class Tree(ProcTree):
            def exec_roots(self):
                return set(harness.roots)

            def settled(self, root):
                # the fake roots are each an exec's own process (never a runtime's setup stage)
                return True

            def token_pid(self, token, store_root):
                # The pid runc wrote for the helper bound to ``token`` (its fake root)
                process = harness.tokens.get(token)
                return None if process is None else process.pid_root

            def kill_tree(self, root):
                if root is None:
                    return []
                alive = root in harness.roots
                harness.killed.append(root)
                harness.roots.discard(root)
                for process in [*harness.processes, *harness.log_copiers]:
                    if process.pid_root == root:
                        process.kill()
                self.known_roots.discard(root)
                # a root that already ended is never signalled (the real tree's identity check)
                return [root] if alive else []

        self.proctree = Tree(
            self.sandbox_id, cgroup_root=tmp_path / "cgroup", sleep=asyncio.sleep
        )
        self.operations = Operations(
            self.sandbox_id,
            self.podman,
            self.store,
            self.proctree,
            work_events=lambda: {"oom_kill": 0, "pids_max": 0},
            storage_full=lambda: False,
            sleep=self.exec_clock.sleep,
        )
        self.link = link if link is not None else FakeLink()
        self.daemon = Sandboxd(
            session=self.session,
            session_signature=self.signature,
            serving_cert_pem="serving",
            transcript_key=self.transcript_key,
            store=self.store,
            podman=self.podman,
            operations=self.operations,
            link=self.link,
            sleep=self.clock.sleep,
            isolation=GEN.ISOLATION_V3[self.session["tee_type"]],
            **(daemon_kwargs or {}),
        )
        if hasattr(self.link, "daemon"):
            self.link.daemon = self.daemon

    # fakes ------------------------------------------------------------------------------------

    def _bind_token(self, argv, process) -> None:
        token = self.exec_token(argv)
        if token is not None:
            self.tokens[token] = process

    def new_root(self, process) -> int:
        # a late copier's cat appears now, in this helper's attribution window
        self.roots.update(self.pending_roots)
        self.pending_roots.clear()
        self._next_pid += 1
        self.roots.add(self._next_pid)
        self.processes.append(process)
        return self._next_pid

    def subcommand(self, argv) -> list[str]:
        rest = argv[6:]
        # A runc exec's token flag, before the subcommand
        if rest[:1] and rest[0].startswith(EXEC_TOKEN_PREFIX):
            rest = rest[1:]
        return rest

    @staticmethod
    def exec_token(argv) -> str | None:
        """The exec token a runc ``podman exec`` carries, or None."""
        for argument in argv:
            if argument.startswith(EXEC_TOKEN_PREFIX):
                return argument[len(EXEC_TOKEN_PREFIX) :]
        return None

    async def spawn(
        self,
        *argv,
        stdin=None,
        stdout=None,
        stderr=None,
        env=None,
        preexec_fn=None,
        start_new_session=False,
    ):
        argv = list(argv)
        self.spawned.append(argv)
        rest = self.subcommand(argv)
        if rest[:1] == ["exec"]:
            if "--interactive" in rest:
                copier = LogCopier(self, argv, rc=self.log_copier_rc)
                self._bind_token(argv, copier)
                return copier
            script = (
                self.exec_scripts.pop(0) if self.exec_scripts else {"stdout": [b"ok\n"]}
            )
            process = ExecProcess(self, argv, script)
            self._bind_token(argv, process)
            return process
        if rest[:1] == ["start"]:
            return SimpleProcess(rc=1 if self.fail_start else 0)
        if rest[:1] in (["stop"], ["kill"]) and hasattr(self, "container"):
            self.container.signalled(rest[0])
        if rest[:2] == ["cp", "-"]:
            harness = self

            class Upload(FedProcess):
                def answer(self, input):
                    harness.uploads.append((argv, input))
                    if harness.podman_cp is not None:
                        return harness.podman_cp(input)
                    return (0, b"", b"")

            upload = Upload(stdin)
            harness.fed.append(upload)
            return upload
        return SimpleProcess()

    def popen(
        self,
        argv,
        stdin=None,
        stdout=None,
        stderr=None,
        env=None,
        preexec_fn=None,
        start_new_session=False,
    ):
        self.popened.append(list(argv))
        container, source = argv[-2].split(":", 1)
        data = self.files.get(source, b"")
        # podman 5.7's error for a missing container path (operations.MISSING_PATH_FORMAT)
        missing = (
            f'Error: "{source}" could not be found on container {container}: '
            "no such file or directory"
        )
        copier = Copier(
            data,
            125 if not data else 0,
            b"" if data else missing.encode(),
        )
        self.copiers.append(copier)
        return copier

    # helpers ----------------------------------------------------------------------------------

    def body(self, **fields) -> dict:
        return fields

    async def begin(self, caller="service") -> dict:
        if not self.daemon.sequencer.entries:
            await self.daemon.open()
        return await self.daemon.begin(
            {
                "request_id": f"begin:{self.sandbox_id}",
                "caller_kind": caller,
                "if_session_sha256": self.daemon.session_sha256,
            }
        )

    def exec_body(self, exec_id="e1", argv=None, caller="password", **extra) -> dict:
        body = {
            "request_id": f"exec:{exec_id}",
            "caller_kind": caller,
            "exec_id": exec_id,
            "argv": argv or ["bash", "-c", "echo ok"],
            "timeout_seconds": 60,
            "wait_seconds": 0,
        }
        body.update(extra)
        return body

    def query(self, path, caller="password", rid=None, **extra) -> dict:
        query = {
            "path": path,
            "caller_kind": caller,
            "request_id": rid or "key:" + format(len(self.daemon.entries) + 1, "064x"),
        }
        query.update(extra)
        return query

    def check(self) -> dict:
        return ss.check_any_bundle(
            self.session, self.signature, self.daemon.sequencer.entries
        )

    def process_body(self, argv=None, caller="password", rid=None, **extra) -> dict:
        body = {
            "request_id": rid or "key:" + format(len(self.daemon.entries) + 1, "064x"),
            "caller_kind": caller,
            "argv": argv or ["python3", "-m", "http.server"],
        }
        body.update(extra)
        return body

    def ops(self) -> list[tuple[str, str]]:
        return [
            (e["record"]["op"], e["record"]["stage"])
            for e in self.daemon.sequencer.entries
        ]


def records(harness: Harness) -> list[dict]:
    return [entry["record"] for entry in harness.daemon.sequencer.entries]


# --- a runner TD ------------------------------------------------------------------

RUNNER_CREDENTIAL = "canary-harness-credential-5e6f7a8b"
RUNNER_PROVIDER_KEY = "canary-harness-provider-key-9c0d1e2f"
RUNNER_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\nfixture stack CA\n-----END CERTIFICATE-----\n"
)


class FakeContainer:
    """The runner container's main process: ``wait()`` returns ``(exit_code, oom_kill)`` once it
    ends: when the test calls ``exit``, or when podman stops or kills it (unless ``hold``).
    """

    def __init__(self):
        self.future: asyncio.Future | None = None
        self.signals: list[str] = []
        self.hold = False

    def _future(self) -> asyncio.Future:
        if self.future is None:
            self.future = asyncio.get_running_loop().create_future()
        return self.future

    async def wait(self) -> tuple:
        return await self._future()

    def exit(self, code: int | None = 0, oom: bool = False) -> None:
        future = self._future()
        if not future.done():
            future.set_result((code, oom))

    def signalled(self, how: str) -> None:
        self.signals.append(how)
        if not self.hold:
            self.exit(143 if how == "stop" else 137)


def runner_material(
    label: str = "harness/runner", provider: str | None = "chutes", tee: str = "tdx"
):
    """``(session, signature, transcript_key, release_key)`` of a v4 runner TD (the corpus's v3
    runner session with the isolated boundary, re-signed by its boot key)."""
    session, _signature, _payload, transcript_key, release_key = (
        CORPUS.make_runner_session(label=label, provider=provider, version=3, tee=tee)
    )
    session = as_v4(session)
    signature = ss.sign_session(session, GEN.ec_key(f"{label}/boot"))
    return session, signature, transcript_key, release_key


def runner_handover_material() -> dict:
    return {
        "api": {"url": "https://198.51.100.10:9443", "ca_pem": RUNNER_CA_PEM},
        "platform_endpoints": GEN.platform_endpoints(),
    }


class RunnerHarness(Harness):
    def __init__(
        self,
        tmp_path: Path,
        *,
        material=None,
        link=None,
        store=None,
        provider: str | None = "chutes",
        label: str = "harness/runner",
    ):
        session, signature, transcript_key, release_key = material or runner_material(
            label, provider
        )
        self.release_key = release_key
        super().__init__(
            tmp_path,
            material=(session, signature, None, None, transcript_key, None),
            link=link,
            store=store,
        )
        self.provider = provider
        self.container = FakeContainer()
        self.runner = RunnerLink(
            self.daemon,
            tmp_path / "run" / self.sandbox_id / "runner",
            release_key=release_key,
            material=runner_handover_material(),
            wait_exit=self.container.wait,
            peer_ok=lambda writer: True,
        )
        self.daemon.runner = self.runner

    def release(self, **changes) -> dict:
        provider = changes.pop("provider", self.provider)
        return ss.seal_release(
            changes.pop("session", self.session),
            credential=RUNNER_CREDENTIAL,
            provider=provider,
            provider_key=RUNNER_PROVIDER_KEY if provider else None,
            key_generation=1 if provider else None,
            ephemeral=CORPUS.x25519_key(changes.pop("ephemeral", "harness/ephemeral")),
        )

    def begin_body(self, release=None, caller="service") -> dict:
        return {
            "request_id": f"begin:{self.sandbox_id}",
            "caller_kind": caller,
            "if_session_sha256": self.daemon.session_sha256,
            "release": release if release is not None else self.release(),
        }

    async def begin(self, caller="service", release=None) -> dict:
        if not self.daemon.sequencer.entries:
            await self.daemon.open()
        return await self.daemon.begin(self.begin_body(release, caller))

    async def line(self, request: Any) -> dict:
        """One SL-19 request (a document, or raw bytes) through the link's intake."""
        raw = request if isinstance(request, bytes) else ss.canonical(request)
        return await self.runner.handle_line(raw)

    async def append(self, kind: str, stage: str, data: dict) -> dict:
        return await self.line(
            {"op": "append", "kind": kind, "stage": stage, "data": data}
        )

    def check_v2(self) -> dict:
        """The runner chain's walk (``check_bundle_v2`` walks a v4 runner chain too)."""
        return ss.check_bundle_v2(
            self.session, self.signature, self.daemon.sequencer.entries
        )


def dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def shared_slot_harness(directory: Path, store=None, spool=None) -> Harness:
    """A shared slot's sandboxd over the harness's podman: a session v4 of a slot of the fixture
    member (``boundary.mode: "shared_vm"``, as ``test_shared_slot`` builds it), so its JSON bodies
    are a shared slot's, with ``store`` and its upload ``spool`` (``store.open_store``'s)."""
    if str(FIXTURES) not in sys.path:
        sys.path.insert(0, str(FIXTURES))
    import sandbox_v4_vectors as V4

    member = V4.Member("memory/slot/member", "tdx", "direct")
    built = V4.td_session(
        "console",
        "tdx",
        label="memory/slot/a",
        member=member,
        slot=0,
        slot_class="small",
    )
    ledger_open = member.open_slot(built)

    async def stop_container(_bound: float) -> bool:
        return True

    async def member_head():
        return member.head()

    material = (
        built["session"],
        built["signature"],
        built["payload"],
        built["leaf"],
        built["transcript_key"],
        member.boot_cert,
    )
    return Harness(
        directory,
        store=store,
        material=material,
        daemon_kwargs={
            "upload_spool": spool,
            "ledger_open": ledger_open,
            "stop_container": stop_container,
            "member_head": member_head,
            "close_report": lambda _entry: None,
        },
    )

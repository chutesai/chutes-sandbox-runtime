"""A pre-started sandboxd (``chutes-sandboxd-warm@<token>``) accepts exactly one handoff, from the
agent's cgroup only, and refuses a second; then it starts exactly as a cold sandboxd and answers the
agent once it serves.

Real AF_UNIX sockets in the test's temporary tree; the peer check reads the real
``SO_PEERCRED`` of the test process against a fake ``/proc`` (its pid's cgroup is the agent's,
or another unit's) with the test's own uid as root's. Function-based tests.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import __main__ as sandboxd_main
from chutes_sandboxd import capabilities
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd import handoff as handoff_module
from chutes_sandboxd.config import CREDENTIAL_NAMES, LaunchError
from chutes_sandboxd.handoff import (
    HANDOFF_SCHEMA,
    HandoffError,
    HandoffServer,
    decode_bundle,
    encode_bundle,
)

from ..warm_material import client_certificate_pem, warm_files

TOKEN = "slot-3-0"
AGENT = "0::/chutes.slice/chutes-control.slice/chutes-agent.service\n"
OTHER = "0::/chutes.slice/chutes-control.slice/chutes-sandboxd@x.service\n"
ISOLATION = {
    "boot_key": "hidden",
    "configfs": "hidden",
    "devices": {path: "absent" for path in ss.ISOLATION_DEVICE_PATHS},
    "tdx_measurements": "absent",
}


@pytest.fixture(autouse=True)
def _main_keeps_the_test_process_capabilities(monkeypatch):
    """``main`` drops CAP_SYS_RESOURCE from its own process (the slot quota's rule);
    here that process is pytest's, so the drop is skipped (``test_capabilities`` covers it, and
    ``main``'s refusal)."""
    from chutes_sandboxd import __main__ as sandboxd_main

    monkeypatch.setattr(sandboxd_main, "drop_sys_resource", lambda: {})


@functools.cache
def _oom_floor_refusal() -> str:
    """Empty when this process may set sandboxd's ``oom_score_adj`` floor, else the kernel's
    refusal. A child of this process makes the write (it inherits the capabilities and the
    ``oom_score_adj_min`` the kernel checks): this process's own score stays as is."""
    write = (
        "import os; fd = os.open('/proc/self/oom_score_adj', os.O_WRONLY); "
        f"os.write(fd, b'{capabilities.OOM_FLOOR}')"
    )
    child = subprocess.run(
        [sys.executable, "-I", "-c", write], capture_output=True, text=True, timeout=60
    )
    if child.returncode == 0:
        return ""
    return (child.stderr.strip().splitlines() or [f"exit {child.returncode}"])[-1]


def _requires_the_oom_floor() -> None:
    """``main`` sets the floor on this process before it serves (``set_oom_floor``), which needs
    CAP_SYS_RESOURCE: skipped without it, a failure under CHUTES_REQUIRE_TOOLING."""
    refusal = _oom_floor_refusal()
    if refusal:
        reason = (
            f"main sets sandboxd's oom_score_adj floor ({capabilities.OOM_FLOOR}), which needs "
            f"CAP_SYS_RESOURCE: this process may not ({refusal})"
        )
        if os.environ.get("CHUTES_REQUIRE_TOOLING"):
            pytest.fail(f"{reason} (CHUTES_REQUIRE_TOOLING is set)")
        pytest.skip(reason)


def _files() -> dict:
    return {name: f"{name} bytes\n".encode() for name in CREDENTIAL_NAMES}


def _proc(tmp_path: Path, cgroup: str) -> Path:
    proc = tmp_path / "proc"
    (proc / str(os.getpid())).mkdir(parents=True, exist_ok=True)
    (proc / str(os.getpid()) / "cgroup").write_text(cgroup)
    return proc


def _server(tmp_path: Path, proc: Path, **kwargs) -> HandoffServer:
    return HandoffServer(
        TOKEN,
        CREDENTIAL_NAMES,
        run_root=tmp_path / "r",
        proc_root=proc,
        root_uid=os.getuid(),
        **kwargs,
    )


async def _send(path: Path, data: bytes) -> dict:
    """The agent's side: one bundle, then the answer up to the end of the stream; ``{}`` when
    the socket closed unanswered (a refused peer's bundle is never read: a reset)."""
    reader, writer = await asyncio.open_unix_connection(str(path))
    try:
        writer.write(data)
        await writer.drain()
        writer.write_eof()
        raw = await asyncio.wait_for(reader.read(), 10)
    except (ConnectionResetError, BrokenPipeError):
        raw = b""
    finally:
        writer.close()
    return json.loads(raw) if raw else {}


# the bundle -------------------------------------------------------------------------------------------


def test_a_bundle_carries_the_seven_files_for_its_token():
    files = _files()
    raw = encode_bundle(TOKEN, files)
    document = json.loads(raw)
    assert raw == ss.canonical(document)
    assert document["schema"] == HANDOFF_SCHEMA
    assert document["object_key"] == TOKEN
    assert sorted(document["credentials"]) == sorted(CREDENTIAL_NAMES)
    assert decode_bundle(raw, TOKEN, CREDENTIAL_NAMES) == files
    with pytest.raises(ValueError, match="not a slot token"):
        encode_bundle("6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d", files)


@pytest.mark.parametrize(
    ("change", "match"),
    [
        (lambda d: dict(d, schema="chutes.sandbox-warm-handoff.v0"), "is not"),
        (lambda d: dict(d, object_key="slot-4-0"), "not slot-3-0"),
        (lambda d: dict(d, extra=1), "keys"),
        (
            lambda d: dict(
                d, credentials=dict(d["credentials"], **{"release.key": ""})
            ),
            "exactly",
        ),
        (
            lambda d: dict(
                d,
                credentials={
                    k: v for k, v in d["credentials"].items() if k != "issuer.crt"
                },
            ),
            "exactly",
        ),
        (
            lambda d: dict(
                d, credentials=dict(d["credentials"], **{"session.sig": "*!"})
            ),
            "base64",
        ),
        (
            lambda d: dict(d, credentials=dict(d["credentials"], **{"session.sig": 1})),
            "base64",
        ),
    ],
)
def test_a_bundle_that_is_not_exactly_the_tokens_seven_files_is_refused(change, match):
    document = change(json.loads(encode_bundle(TOKEN, _files())))
    with pytest.raises(ValueError, match=match):
        decode_bundle(json.dumps(document).encode(), TOKEN, CREDENTIAL_NAMES)
    with pytest.raises(ValueError, match="JSON"):
        decode_bundle(b"\xff not json", TOKEN, CREDENTIAL_NAMES)
    with pytest.raises(ValueError, match="exceeds"):
        decode_bundle(
            b" " * (handoff_module.MAX_BUNDLE_BYTES + 1), TOKEN, CREDENTIAL_NAMES
        )


# exactly one handoff ----------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_pre_started_sandboxd_takes_exactly_one_handoff_and_refuses_a_second(
    tmp_path,
):
    server = _server(tmp_path, _proc(tmp_path, AGENT))
    await server.start()
    assert server.path == tmp_path / "r" / "slots" / "3" / "handoff.sock"
    assert oct(server.path.stat().st_mode & 0o777) == "0o600"
    assert oct(server.path.parent.stat().st_mode & 0o777) == "0o700"
    first = asyncio.ensure_future(_send(server.path, encode_bundle(TOKEN, _files())))
    assert await asyncio.wait_for(server.receive(), 10) == _files()
    # a second bundle, even a well-formed one, while the first is being started
    second = await _send(server.path, encode_bundle(TOKEN, _files()))
    assert second == {"reason": "already_handed_off", "status": "refused"}
    assert server.refused == 1
    assert not first.done()  # the agent waits until sandboxd serves
    await server.answer(True)
    assert await first == {"status": "ok"}
    # the socket is gone: nothing more is taken
    assert not os.path.lexists(server.path)
    with pytest.raises((FileNotFoundError, ConnectionRefusedError)):
        await _send(server.path, encode_bundle(TOKEN, _files()))


@pytest.mark.asyncio
async def test_a_handoff_from_another_cgroup_is_refused_and_takes_nothing(tmp_path):
    proc = _proc(tmp_path, OTHER)
    server = _server(tmp_path, proc)
    await server.start()
    refused = await _send(server.path, encode_bundle(TOKEN, _files()))
    assert refused == {}  # closed unanswered
    assert not server.taken
    receiving = asyncio.ensure_future(server.receive())
    await asyncio.sleep(0.05)
    assert not receiving.done()
    # the same process in the agent's cgroup now: the one handoff is still there to take
    (proc / str(os.getpid()) / "cgroup").write_text(AGENT)
    taken = asyncio.ensure_future(_send(server.path, encode_bundle(TOKEN, _files())))
    assert await asyncio.wait_for(receiving, 10) == _files()
    await server.answer(True)
    assert await taken == {"status": "ok"}


@pytest.mark.asyncio
async def test_a_handoff_from_another_uid_is_refused(tmp_path):
    server = HandoffServer(
        TOKEN,
        CREDENTIAL_NAMES,
        run_root=tmp_path / "r",
        proc_root=_proc(tmp_path, AGENT),
        root_uid=os.getuid() + 1,  # the test's uid is not "root" here
    )
    await server.start()
    assert await _send(server.path, encode_bundle(TOKEN, _files())) == {}
    assert not server.taken
    await server.close()


@pytest.mark.asyncio
async def test_a_malformed_first_bundle_is_the_one_handoff_and_it_fails(tmp_path):
    server = _server(tmp_path, _proc(tmp_path, AGENT))
    await server.start()
    sent = asyncio.ensure_future(_send(server.path, b'{"schema": "nope"}'))
    with pytest.raises(HandoffError, match="keys"):
        await asyncio.wait_for(server.receive(), 10)
    await server.answer(False, "the handoff failed")
    assert await sent == {"message": "the handoff failed", "status": "failed"}
    assert not os.path.lexists(server.path)


@pytest.mark.asyncio
async def test_a_bundle_that_never_ends_fails_the_handoff_in_bounded_time(tmp_path):
    server = _server(tmp_path, _proc(tmp_path, AGENT), read_seconds=0.2)
    await server.start()
    reader, writer = await asyncio.open_unix_connection(str(server.path))
    writer.write(b'{"partial":')
    await writer.drain()
    with pytest.raises(HandoffError, match="TimeoutError"):
        await asyncio.wait_for(server.receive(), 5)
    await server.answer(False, "no bundle")
    assert json.loads(await asyncio.wait_for(reader.read(), 5))["status"] == "failed"
    writer.close()


@pytest.mark.asyncio
async def test_the_socket_is_refused_when_one_is_already_there(tmp_path):
    first = _server(tmp_path, _proc(tmp_path, AGENT))
    await first.start()
    with pytest.raises(HandoffError, match="already exists"):
        await _server(tmp_path, _proc(tmp_path, AGENT)).start()
    await first.close()
    os.chmod(first.path.parent, 0o755)
    with pytest.raises(HandoffError, match="private directory"):
        await _server(tmp_path, _proc(tmp_path, AGENT)).start()


# serve --warm -----------------------------------------------------------------------------------------


class FakeDaemon:
    seen: dict = {}

    def __init__(self, **kwargs):
        FakeDaemon.seen = dict(kwargs)
        self.runner = None
        self.link = None
        self.close_entry = None
        # a prepared slot is a shared slot's (its connections' buffers are held)
        self.shared = True

    async def open(self):
        FakeDaemon.seen["opened"] = True


class FakeLink:
    seen: dict = {}
    # Whether the slot's egress service links (``wait_linked``), and a gate a test holds the link
    # behind
    linked = True
    gate: asyncio.Event | None = None

    def __init__(self, daemon, path, **kwargs):
        FakeLink.seen = {"path": path, **kwargs}

    async def serve(self, group_gid=None):
        FakeLink.seen["served"] = True

    async def wait_linked(self, bound):
        FakeLink.seen["waited"] = bound
        if FakeLink.gate is not None:
            await FakeLink.gate.wait()
        return FakeLink.linked


class FakeListening:
    """The link socket a warm sandboxd binds while it waits (``bind_link_socket``)."""

    bound: list = []

    def __init__(self, path, group_gid):
        FakeListening.bound.append((path, group_gid))
        self.closed = False

    def close(self):
        self.closed = True


class FakeSite:
    started: list = []

    def __init__(self, runner, host, port, ssl_context=None):
        self.address = (host, port)

    async def start(self):
        FakeSite.started.append(self.address)


@pytest.fixture
def warm_serve(tmp_path, monkeypatch):
    """``serve(token, warm=True)`` with its daemon, link, TLS and site faked; the handoff, the
    launch checks and the object keys are real."""
    notified: list = []
    client = tmp_path / "client.crt"
    client.write_bytes(client_certificate_pem())
    monkeypatch.setattr(sandboxd_main, "RUN_ROOT", tmp_path / "r")
    monkeypatch.setattr(sandboxd_main, "self_check", lambda: dict(ISOLATION))
    monkeypatch.setattr(
        sandboxd_main,
        "load_warm_launch",
        functools.partial(sandboxd_config.load_warm_launch, client_cert=client),
    )
    monkeypatch.setattr(handoff_module, "agent_peer", lambda pid, uid, **kw: True)
    monkeypatch.setattr(sandboxd_main, "Sandboxd", FakeDaemon)
    monkeypatch.setattr(sandboxd_main, "EgressLink", FakeLink)
    monkeypatch.setattr(
        sandboxd_main,
        "bind_link_socket",
        lambda path, group_gid=None: FakeListening(path, group_gid),
    )
    FakeListening.bound = []
    FakeLink.linked, FakeLink.gate = True, None
    monkeypatch.setattr(
        sandboxd_main,
        "grp",
        SimpleNamespace(getgrnam=lambda name: SimpleNamespace(gr_gid=0)),
    )
    monkeypatch.setattr(sandboxd_main, "server_context", lambda *args: None)
    monkeypatch.setattr(sandboxd_main.web, "TCPSite", FakeSite)
    monkeypatch.setattr(sandboxd_main, "sd_notify", notified.append)
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(tmp_path / "runtime"))
    # A shared slot's store directory, which the agent makes and tags first
    monkeypatch.setattr(sandboxd_main, "SCRATCH_ROOT", tmp_path / "scratch")
    (tmp_path / "scratch" / "slot-3-0").mkdir(parents=True)
    FakeSite.started = []
    return SimpleNamespace(
        path=tmp_path / "r" / "slots" / "3" / "handoff.sock", notified=notified
    )


async def _waiting(env) -> None:
    for _ in range(200):
        if env.notified:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("the warm sandboxd never signalled READY=1")


@pytest.mark.asyncio
async def test_a_warm_sandboxd_waits_then_starts_from_its_bundle_keyed_by_its_token(
    warm_serve,
):
    files, session = warm_files(TOKEN)
    task = asyncio.ensure_future(sandboxd_main.serve(TOKEN, warm=True))
    await _waiting(warm_serve)
    assert warm_serve.notified == ["READY=1"]  # the waiting state
    answer = await _send(warm_serve.path, encode_bundle(TOKEN, files))
    assert answer == {"status": "ok"}
    sandbox_id = session["sandbox_id"]
    seen = FakeDaemon.seen
    assert seen["opened"] and seen["session"] == session
    assert seen["isolation"] == ISOLATION
    podman = seen["podman"]
    assert podman.key == TOKEN and podman.container == f"sbx-{sandbox_id}"
    assert podman.paths.root == Path("/var/lib/containers/sbx") / TOKEN
    assert seen["operations"].container == f"sbx-{sandbox_id}"
    assert seen["operations"].proctree.parent_cgroup == (
        Path("/sys/fs/cgroup/chutes-sandboxes") / TOKEN
    )
    assert (
        FakeLink.seen["path"]
        == warm_serve.path.parents[2] / TOKEN / "egress" / "egress.sock"
    )
    assert FakeLink.seen["object_key"] == TOKEN and FakeLink.seen["served"]
    # The link socket was bound while it waited, served after open, and the answer came once the
    # slot's egress service linked
    assert FakeListening.bound == [(FakeLink.seen["path"], 0)]
    assert isinstance(FakeLink.seen["listening"], FakeListening)
    assert FakeLink.seen["waited"] == sandboxd_main.EGRESS_LINK_SECONDS
    assert FakeSite.started == [("10.80.0.23", 8103)]
    assert warm_serve.notified == ["READY=1"]  # the answer, not a second READY=1
    assert not os.path.lexists(warm_serve.path)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_a_warm_sandboxd_answers_a_refused_launch_and_exits_78(warm_serve):
    files, _session = warm_files(TOKEN, config={"object_key": "slot-3-1"})
    task = asyncio.ensure_future(sandboxd_main.serve(TOKEN, warm=True))
    await _waiting(warm_serve)
    answer = await _send(warm_serve.path, encode_bundle(TOKEN, files))
    assert answer["status"] == "failed" and "object key" in answer["message"]
    with pytest.raises(LaunchError, match="object key"):
        await task
    assert FakeSite.started == []


@pytest.mark.asyncio
async def test_a_warm_sandboxd_stopped_before_its_handoff_exits_with_nothing_recorded(
    warm_serve,
):
    FakeDaemon.seen = {}
    task = asyncio.ensure_future(sandboxd_main.serve(TOKEN, warm=True))
    await _waiting(warm_serve)
    os.kill(os.getpid(), signal.SIGTERM)  # the agent discards the prepared slot
    assert await asyncio.wait_for(task, 10) == 0
    assert FakeDaemon.seen == {}  # no daemon, so no open record
    assert not os.path.lexists(warm_serve.path)


@pytest.mark.asyncio
async def test_a_warm_sandboxd_answers_its_handoff_only_once_its_egress_service_linked(
    warm_serve,
):
    """The slot's egress service started with the slot and waits on the link socket; the handoff is
    answered once sandboxd serves and that link is up, what the service's READY=1 is to a cold
    start; a link that never comes fails the start (exit 78)."""
    files, _session = warm_files(TOKEN)
    FakeLink.gate = asyncio.Event()
    task = asyncio.ensure_future(sandboxd_main.serve(TOKEN, warm=True))
    await _waiting(warm_serve)
    answering = asyncio.ensure_future(
        _send(warm_serve.path, encode_bundle(TOKEN, files))
    )
    for _ in range(100):
        if FakeSite.started:
            break
        await asyncio.sleep(0.01)
    assert FakeSite.started and not answering.done()  # serving, the link not up yet
    FakeLink.gate.set()
    assert await asyncio.wait_for(answering, 5) == {"status": "ok"}
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_a_warm_sandboxd_whose_egress_service_never_links_refuses_its_start(
    warm_serve,
):
    files, _session = warm_files(TOKEN)
    FakeLink.linked = False
    task = asyncio.ensure_future(sandboxd_main.serve(TOKEN, warm=True))
    await _waiting(warm_serve)
    answer = await _send(warm_serve.path, encode_bundle(TOKEN, files))
    assert answer["status"] == "failed" and "did not link" in answer["message"]
    with pytest.raises(LaunchError, match="did not link"):
        await task


@pytest.mark.parametrize("problem", ["stale socket", "directory not private"])
def test_a_handoff_socket_that_cannot_be_made_refuses_the_start_with_exit_78(
    warm_serve, problem, caplog
):
    """``serve --warm`` cannot listen on its handoff socket: sandboxd refused to start (exit 78,
    a LaunchError), as for any refused launch input, not a traceback."""
    _requires_the_oom_floor()
    directory = warm_serve.path.parent
    directory.mkdir(parents=True, mode=0o700)
    if problem == "stale socket":
        warm_serve.path.write_bytes(b"")
    else:
        os.chmod(directory, 0o755)
    assert sandboxd_main.main(["--warm", TOKEN]) == 78
    assert "sandboxd refused to start: the handoff socket is not ready" in caplog.text
    assert warm_serve.notified == []  # never in the waiting state


def test_the_warm_template_takes_only_a_slot_token_and_the_cold_one_only_an_id(
    monkeypatch,
):
    started = []
    monkeypatch.setattr(
        sandboxd_main, "serve", lambda key, warm=False: started.append((key, warm))
    )
    monkeypatch.setattr(sandboxd_main.asyncio, "run", lambda value: 0)
    sandbox_id = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
    assert sandboxd_main.main(["--warm", sandbox_id]) == 2
    assert sandboxd_main.main([TOKEN]) == 2
    assert sandboxd_main.main(["--warm"]) == 2
    assert sandboxd_main.main(["--warm", TOKEN, "x"]) == 2
    assert started == []
    _requires_the_oom_floor()  # the usage checks above come before the floor
    assert sandboxd_main.main(["--warm", TOKEN]) == 0
    assert sandboxd_main.main([sandbox_id]) == 0
    assert started == [(TOKEN, True), (sandbox_id, False)]


def test_the_bundle_is_base64_of_each_file():
    raw = json.loads(encode_bundle(TOKEN, {"session.json": b"\x00\xff"}))
    assert raw["credentials"] == {
        "session.json": base64.b64encode(b"\x00\xff").decode()
    }

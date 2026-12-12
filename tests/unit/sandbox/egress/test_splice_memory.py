"""What the broker holds for a connection stays bounded, whatever the transfer's size or speed, and
the service gives back the heap its start freed.

Real loopback sockets through the production path (the relay's admission, ``Broker.splice`` and
its own dial, ``open_upstream``): a fast upstream and a sandbox-side reader that reads, stalls
and reads again. The kernel's own queues are read with ``FIONREAD``/``TIOCOUTQ``.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import platform
import resource
import socket
import struct
import subprocess
import sys
import termios
import threading
import tracemalloc
from pathlib import Path
from types import SimpleNamespace

import pytest
from chutes_sandbox_egress import __main__ as egress_main
from chutes_sandbox_egress import broker as broker_module
from chutes_sandbox_egress.broker import Broker
from chutes_sandbox_egress.policy import Policy
from chutes_sandbox_egress.relay import Relay

REPO = Path(__file__).resolve().parents[4]
PLATFORM = json.loads(
    (REPO / "tests/fixtures/sandbox_egress_plan_v1.json").read_text()
)["platform_endpoints"]
PLAN = {
    "schema": "chutes.sandbox-egress-plan.v1",
    "setup": None,
    "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
    "grading": None,
}
MiB = 1 << 20
# The bound's DoT term (recorded): 16 lookups' measured peak, rounded up (3.5 MiB with
# answering resolvers, 2.0 with hung ones).
DOT_TERM_MIB = 4


class StubLink:
    def __init__(self, gate: asyncio.Event | None = None):
        self.api_endpoint = None
        self.gate = gate
        self.ended = []

    async def admit(self, conn):
        if self.gate is not None:
            await self.gate.wait()
        return {"result": "ok", "seq": 10}

    async def end(self, conn_id, up, down, outcome):
        self.ended.append((conn_id, up, down, outcome))
        return 20

    async def health(self):
        return 1


def _policy() -> Policy:
    policy = Policy(PLATFORM)
    policy.load_plan(PLAN)
    policy.apply("agent", 1)
    return policy


def _kernel_size(option: int, value: int) -> int:
    """What the kernel keeps for ``setsockopt(option, value)`` (doubled, capped at the
    rmem_max / wmem_max of the machine running the test)."""
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, option, value)
        return probe.getsockopt(socket.SOL_SOCKET, option)


def _sysctl(name: str) -> str:
    """``/proc/sys/<name>`` as the host has it (for a skip's reason), or ``unreadable``."""
    try:
        return Path("/proc/sys", name).read_text().strip()
    except OSError:
        return "unreadable"


def _queued(sock, request: int) -> int:
    return struct.unpack("i", fcntl.ioctl(sock.fileno(), request, b"\0" * 4))[0]


def _upstream(listener: socket.socket, total: int, hold: threading.Event | None = None):
    """Accept connections; for each, read the request, then send ``total`` bytes as fast as
    the socket takes them (or, with ``hold``, keep it open and silent until ``hold`` is set).
    """
    block = memoryview(bytearray(MiB))

    def serve(conn):
        try:
            conn.recv(65536)
            if hold is not None:
                hold.wait(30)
                return
            sent = 0
            while sent < total:
                conn.sendall(block)
                sent += len(block)
        except OSError:
            pass
        finally:
            conn.close()

    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(conn,), daemon=True).start()


async def _relay_stack(link, upstream_port):
    link.api_endpoint = {"address": "127.0.0.1", "port": upstream_port}

    async def resolve(name):
        raise AssertionError("the relay never resolves a name")

    broker = Broker(_policy(), link, resolve)  # its own dial: open_upstream
    relay = Relay(broker, original_dst=lambda sock: ("127.0.0.1", upstream_port))
    server = await asyncio.start_server(
        relay.handle, "127.0.0.1", 0, limit=broker_module.STREAM_LIMIT
    )
    return broker, server, server.sockets[0].getsockname()[1]


async def _until(predicate, seconds=10.0):
    for _ in range(int(seconds / 0.005)):
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("condition not reached")


class Sandbox(threading.Thread):
    """The sandbox side of one connection: a blocking socket with a small window of its own (so
    a stall backs up into the broker at once) that reads only up to the byte count it is told.
    """

    def __init__(self, port: int):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        self.sock.settimeout(60)
        self.sock.connect(("127.0.0.1", port))
        self.sock.sendall(b"\x16\x03\x01hello")
        self.got = 0
        self.target = 0
        self.eof = False
        self.wake = threading.Condition()

    def read_to(self, target: float) -> None:
        with self.wake:
            self.target = target
            self.wake.notify()

    def run(self):
        buf = bytearray(65536)
        try:
            while True:
                with self.wake:
                    self.wake.wait_for(lambda: self.got < self.target)
                    want = int(min(len(buf), self.target - self.got))
                n = self.sock.recv_into(buf, want)
                if not n:
                    break
                self.got += n
        except OSError:
            pass
        finally:
            self.eof = True
            self.sock.close()


def _sockets(conn):
    return conn.upstream.get_extra_info("socket"), conn.client.get_extra_info("socket")


def _held(conn) -> int:
    """The bytes the broker holds for ``conn``: the upstream receive queue, the client send
    queue and both transports' write buffers (the download's path)."""
    up, client = _sockets(conn)
    return (
        _queued(up, termios.FIONREAD)
        + _queued(client, termios.TIOCOUTQ)
        + conn.upstream.transport.get_write_buffer_size()
        + conn.client.transport.get_write_buffer_size()
    )


def _limits(conn) -> tuple[int, int]:
    up, client = _sockets(conn)
    return (
        up.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
        client.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
    )


def _receive_window_scale(sock) -> int:
    """TCP_INFO's tcpi_rcv_wscale: the high nibble of byte 6 (tcpi_snd_wscale is the low)."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return info[6] >> 4


def _default_limits():
    return (
        _kernel_size(socket.SO_RCVBUF, broker_module.UPSTREAM_BUFFER),
        _kernel_size(socket.SO_SNDBUF, broker_module.CLIENT_SEND_BUFFER),
    )


def _active_limits():
    return (
        _kernel_size(socket.SO_RCVBUF, broker_module.ACTIVE_UPSTREAM_RECV_BUFFER),
        _kernel_size(socket.SO_SNDBUF, broker_module.ACTIVE_CLIENT_SEND_BUFFER),
    )


# The kernel admits one segment past a full buffer (64 KiB on loopback), and each transport's
# write buffer holds at most the chunk last given to it.
SEGMENT = 65536


def _fast_upstream(total: int):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    threading.Thread(target=_upstream, args=(listener, total), daemon=True).start()
    return listener


@pytest.mark.asyncio
async def test_a_fast_download_to_a_stalled_reader_holds_at_most_the_default(
    monkeypatch,
):
    """The stalled-reader kill: a fast download whose reader stalls. Before the fix the kernel grew
    the upstream socket's receive buffer and the client socket's send buffer (to about 10 MB on
    loopback here, 33 MiB on the guest network) and the broker held all of it. With no grant
    to give, the connection holds at most the default."""
    monkeypatch.setattr(broker_module, "ACTIVE_GRANTS", 0)
    total, fast_part = 64 * MiB, 24 * MiB
    listener = _fast_upstream(total)
    link = StubLink()
    broker, server, port = await _relay_stack(link, listener.getsockname()[1])
    tracemalloc.start()
    try:
        heap_start = tracemalloc.get_traced_memory()[0]
        sandbox = Sandbox(port)
        sandbox.start()
        sandbox.read_to(fast_part)
        await _until(lambda: sandbox.got >= fast_part)
        held_max, limits = 0, None
        for _ in range(100):  # 0.5 s of the stall
            for conn in list(broker.conns.values()):
                if conn.upstream is not None and _held(conn) >= held_max:
                    held_max, limits = _held(conn), _limits(conn)
            await asyncio.sleep(0.005)
        heap_peak = tracemalloc.get_traced_memory()[1] - heap_start
        sandbox.read_to(float("inf"))
        await _until(lambda: sandbox.eof, 60)
        await _until(lambda: link.ended)
    finally:
        tracemalloc.stop()
        server.close()
        listener.close()

    up_buffer, client_buffer = _default_limits()
    bound = up_buffer + client_buffer + SEGMENT + 2 * broker_module.READ_SIZE
    assert 0 < held_max <= bound, (held_max, bound, limits)
    assert limits == (up_buffer, client_buffer)  # fixed, never grown by the kernel
    # The broker's Python heap: each direction's StreamReader (twice its limit, plus one read)
    # and one read in its writer, with room for the event loop's own.
    stream = 2 * broker_module.STREAM_LIMIT + 2 * broker_module.READ_SIZE
    assert heap_peak <= 2 * stream + MiB
    assert sandbox.got == total
    assert link.ended[0][2:] == (total, "closed")


@pytest.mark.asyncio
async def test_an_active_connection_is_raised_lowered_when_quiet_and_released_once_drained(
    monkeypatch,
):
    """A connection that moves data gets an active connection's buffers. Quiet for
    IDLE_SECONDS, it is lowered to the default, but keeps its grant while its sockets hold more
    than the default; the grant returns once they have drained."""
    # The upstream receive queue holds at most its buffer plus one segment (``within_buffers``):
    # a lowered connection holds more than the default only where the kernel gives the active
    # buffer more room than the default's.
    up_default, up_active = _default_limits()[0], _active_limits()[0]
    if up_active <= up_default:
        pytest.skip(
            f"this host gives an active upstream receive buffer of {up_active} bytes, no more than "
            f"the default's {up_default} (SO_RCVBUF capped by net.core.rmem_max "
            f"{_sysctl('net/core/rmem_max')}): a lowered connection cannot hold more than the default"
        )
    monkeypatch.setattr(broker_module, "TUNE_SECONDS", 0.05)
    monkeypatch.setattr(broker_module, "IDLE_SECONDS", 0.3)
    total = 64 * MiB
    listener = _fast_upstream(total)
    link = StubLink()
    broker, server, port = await _relay_stack(link, listener.getsockname()[1])
    grants = broker_module.ACTIVE_GRANTS
    sandbox = Sandbox(port)
    sandbox.start()
    try:
        sandbox.read_to(8 * MiB)  # busy: earns a grant at the next tune
        await _until(
            lambda: broker.conns and all(c.raised for c in broker.conns.values())
        )
        (conn,) = broker.conns.values()
        assert conn.granted and broker.grants == grants - 1
        assert _limits(conn) == _active_limits()
        await _until(lambda: sandbox.got >= 8 * MiB)

        # The reader stalls: the queues fill to the active buffers, then it goes quiet.
        held_max = 0
        while conn.raised:
            held_max = max(held_max, _held(conn))
            await asyncio.sleep(0.005)
        up_active, client_active = _active_limits()
        assert held_max <= up_active + client_active + SEGMENT + 2 * MiB
        assert _limits(conn) == _default_limits()  # lowered...
        up, client = _sockets(conn)
        # ...still holding the active amount, so the grant stays counted
        assert not broker_module.within_buffers(up, conn.read_size)
        assert conn.granted and broker.grants == grants - 1

        # Drain it without earning the grant again.
        monkeypatch.setattr(broker_module, "GRANT_RATE", 1 << 40)
        for _ in range(64):
            if not conn.granted:
                break
            sandbox.read_to(sandbox.got + MiB)
            await asyncio.sleep(0.1)
        assert not conn.granted and broker.grants == grants
        assert broker_module.within_buffers(up, conn.read_size)
        assert broker_module.within_buffers(client, conn.read_size)
        sandbox.read_to(float("inf"))
        await _until(lambda: sandbox.eof, 60)
        await _until(lambda: link.ended)
        assert sandbox.got == total and broker.grants == grants
    finally:
        sandbox.read_to(float("inf"))
        server.close()
        listener.close()


@pytest.mark.asyncio
async def test_grants_go_to_busy_connections_only_and_never_exceed_the_pool(
    monkeypatch,
):
    """More busy connections than grants: the grants go to as many of them as there are, the
    others and an idle keep-alive keep the default, and every grant comes back."""
    monkeypatch.setattr(broker_module, "TUNE_SECONDS", 0.05)
    grants = broker_module.ACTIVE_GRANTS
    hold = threading.Event()
    paced = socket.socket()
    paced.bind(("127.0.0.1", 0))
    paced.listen(64)

    def serve_paced():  # the first grants + 2: about 4 MiB/s each for 2 s; later ones: silent
        accepted = 0

        def serve(conn, silent):
            try:
                conn.recv(65536)
                if silent:
                    hold.wait(30)
                    return
                for _ in range(128):
                    conn.sendall(b"\0" * 65536)
                    hold.wait(0.015)
            except OSError:
                pass
            finally:
                conn.close()

        while True:
            try:
                conn, _ = paced.accept()
            except OSError:
                return
            accepted += 1
            silent = accepted > grants + 2
            threading.Thread(target=serve, args=(conn, silent), daemon=True).start()

    threading.Thread(target=serve_paced, daemon=True).start()

    link = StubLink()
    broker, server, port = await _relay_stack(link, paced.getsockname()[1])
    sandboxes = []
    try:
        for _ in range(grants + 2):
            sandbox = Sandbox(port)
            sandbox.start()
            sandbox.read_to(float("inf"))
            sandboxes.append(sandbox)
        await _until(lambda: len(broker.conns) == grants + 2)
        keepalive = Sandbox(port)  # a keep-alive: open, no data either way
        keepalive.start()
        await _until(lambda: len(broker.conns) == grants + 3)
        await _until(lambda: sum(c.granted for c in broker.conns.values()) == grants)
        await asyncio.sleep(0.3)  # several tunes later: still no more than the pool
        conns = list(broker.conns.values())
        assert sum(c.granted for c in conns) == grants and broker.grants == 0
        assert [_limits(c) for c in conns if c.granted] == [_active_limits()] * grants
        assert [_limits(c) for c in conns if not c.granted] == [_default_limits()] * 3
        idle = broker.conns[max(broker.conns)]
        assert not idle.granted and not idle.raised
        # The keep-alive was dialled with room for an active window (its window scale, fixed
        # at the connect; dialled at the default it could not pass 1 MiB), then lowered, its
        # window clamp with its buffer; a raised connection's clamp follows its raised buffer.
        active = _kernel_size(
            socket.SO_RCVBUF, broker_module.ACTIVE_UPSTREAM_RECV_BUFFER
        )
        up, _ = _sockets(idle)
        assert 65535 << _receive_window_scale(up) >= active // 2
        clamp = up.getsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP)
        assert clamp == _default_limits()[0]
        for conn in conns:
            if conn.granted:
                up, _ = _sockets(conn)
                clamp = up.getsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP)
                assert clamp >= active // 2, clamp
        await _until(lambda: all(s.eof for s in sandboxes), 30)
        hold.set()  # the keep-alive's upstream closes too
        await _until(lambda: not broker.conns, 10)
        assert broker.grants == grants
    finally:
        hold.set()
        server.close()
        paced.close()


@pytest.mark.asyncio
async def test_a_client_socket_is_small_from_accept_and_full_once_it_holds_a_full_lane(
    monkeypatch,
):
    """Every accepted socket starts with the small lane's buffers; once counted (``enter``), the
    first FULL_LANES connections get the full lane's, the others keep the small ones while they
    peek and wait for admission: 256 of them could otherwise queue the kernel's 128 KiB each.
    """
    monkeypatch.setattr(broker_module, "FULL_LANES", 1)
    gate = asyncio.Event()
    link = StubLink(gate=gate)
    policy = _policy()
    kind, address = policy.dns("pypi.org", 1)
    assert kind == "a"

    async def resolve(name):
        return ["151.101.0.223"]

    async def connect(host, port, buffer):
        raise OSError("no upstream in this test")

    broker = Broker(
        policy, link, resolve, original_dst=lambda sock: (address, 443), connect=connect
    )
    accepted = []

    async def handle(reader, writer):
        accepted.append(writer)
        await broker.handle(reader, writer)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    clients = []
    try:
        for count in (1, 2):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"GET / HTTP/1.1\r\nHost: pypi.org\r\n\r\n")
            await writer.drain()
            clients.append(writer)
            await _until(lambda: broker.active == count)
        full, small = (w.get_extra_info("socket") for w in accepted)
        assert full.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == _kernel_size(
            socket.SO_RCVBUF, broker_module.CLIENT_RECV_BUFFER
        )
        assert full.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF) == _kernel_size(
            socket.SO_SNDBUF, broker_module.CLIENT_SEND_BUFFER
        )
        assert accepted[0].transport.max_size == broker_module.READ_SIZE
        assert (
            small.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
            small.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
        ) == _small_client()
        assert accepted[1].transport.max_size == broker_module.SMALL_READ_SIZE
        assert [broker.lanes[w].full for w in accepted] == [True, False]
    finally:
        gate.set()
        for writer in clients:
            writer.close()
        server.close()


def test_asyncio_still_reads_through_max_size():
    """The bound on what one read puts in a StreamReader relies on the selector transport's
    ``max_size`` (``set_read_size``): a Python whose transport lost it must fail here.
    """
    from asyncio import selector_events

    assert isinstance(selector_events._SelectorSocketTransport.max_size, int)
    assert "self.max_size" in Path(selector_events.__file__).read_text("utf-8")


def _small_limits():
    """A small lane's (upstream receive, client send) buffers, as ``_limits`` reads them."""
    return (
        _kernel_size(socket.SO_RCVBUF, broker_module.SMALL_UPSTREAM_RECV_BUFFER),
        _kernel_size(socket.SO_SNDBUF, broker_module.SMALL_BUFFER),
    )


def _small_client():
    """A small lane's client socket buffers, (receive, send)."""
    return (
        _kernel_size(socket.SO_RCVBUF, broker_module.SMALL_BUFFER),
        _kernel_size(socket.SO_SNDBUF, broker_module.SMALL_BUFFER),
    )


@pytest.fixture
def descriptors_for_the_connection_limit():
    """Each relayed connection takes four descriptors in this process (the sandbox's socket, the
    relay's, the broker's upstream dial and the upstream's accept; the service itself holds two).
    The soft RLIMIT_NOFILE is raised to what MAX_CONNECTIONS + 1 of them need, within the hard
    limit, and restored after; a hard limit below that skips."""
    needed = (
        len(os.listdir("/proc/self/fd")) + 4 * (broker_module.MAX_CONNECTIONS + 1) + 64
    )
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < needed:
        pytest.skip(
            f"RLIMIT_NOFILE's hard limit {hard} is below the {needed} descriptors "
            f"{broker_module.MAX_CONNECTIONS + 1} relayed connections take with both ends here"
        )
    if soft != resource.RLIM_INFINITY and soft < needed:
        resource.setrlimit(resource.RLIMIT_NOFILE, (needed, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@pytest.mark.asyncio
async def test_no_refusal_below_the_limit_and_the_first_full_lanes_get_the_default(
    descriptors_for_the_connection_limit,
):
    """Option C: every connection up to MAX_CONNECTIONS is admitted; the first FULL_LANES open
    at a time get the default, the others the small lane; only the one past the limit is
    refused."""
    hold = asyncio.Event()

    async def silent(reader, writer):
        await reader.read(65536)
        await hold.wait()
        writer.close()

    upstream = await asyncio.start_server(silent, "127.0.0.1", 0)
    link = StubLink()
    broker, server, port = await _relay_stack(
        link, upstream.sockets[0].getsockname()[1]
    )
    limit, full_lanes = broker_module.MAX_CONNECTIONS, broker_module.FULL_LANES
    clients = []
    try:
        for _ in range(limit):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(b"\x16\x03\x01hello")
            clients.append(writer)
        await _until(
            lambda: len(broker.conns) == limit
            and all(c.upstream for c in broker.conns.values()),
            60,
        )
        assert broker.active == limit and broker.policy.summary()["denied_total"] == 0
        conns = [broker.conns[conn_id] for conn_id in sorted(broker.conns)]
        assert [c.lane.full for c in conns] == [True] * full_lanes + [False] * (
            limit - full_lanes
        )
        assert broker.full_free == 0
        assert {_limits(c) for c in conns[:full_lanes]} == {_default_limits()}
        assert {_limits(c) for c in conns[full_lanes:]} == {_small_limits()}

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"\x16\x03\x01hello")
        try:
            refused = await asyncio.wait_for(reader.read(1), 5)
        except ConnectionError:
            refused = b""
        writer.close()
        assert refused == b""
        assert [d["reason"] for d in broker.policy.summary()["denied"]] == ["limit"]
    finally:
        hold.set()
        for writer in clients:
            writer.close()
        server.close()
        upstream.close()
    await _until(lambda: broker.active == 0, 30)
    assert broker.full_free == full_lanes and not broker.lanes


@pytest.mark.asyncio
async def test_a_freed_full_lane_goes_to_the_most_active_small_lane(monkeypatch):
    """With one full lane: the first connection holds it, idle; of two small lanes, one busy
    and one quiet, the busy one takes the lane when the first ends, the quiet one never.
    """
    monkeypatch.setattr(broker_module, "FULL_LANES", 1)
    monkeypatch.setattr(broker_module, "ACTIVE_GRANTS", 0)  # lanes only
    monkeypatch.setattr(broker_module, "TUNE_SECONDS", 0.05)
    # Loopback's round trip is microseconds, where nothing is window-bound: take 50 ms.
    monkeypatch.setattr(broker_module, "round_trip_seconds", lambda sock: 0.05)
    release_first, stop = threading.Event(), threading.Event()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)

    def serve():  # the 1st: silent until released; the 2nd: about 3 MiB/s; the 3rd: silent
        order = 0

        def one(conn, which):
            try:
                conn.recv(65536)
                if which == 2:
                    while not stop.is_set():
                        conn.sendall(b"\0" * 65536)
                        stop.wait(0.02)
                else:
                    (release_first if which == 1 else stop).wait(30)
            except OSError:
                pass
            finally:
                conn.close()

        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            order += 1
            threading.Thread(target=one, args=(conn, order), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    link = StubLink()
    broker, server, port = await _relay_stack(link, listener.getsockname()[1])
    sandboxes = []
    try:
        for _ in range(3):
            sandbox = Sandbox(port)
            sandbox.start()
            sandbox.read_to(float("inf"))
            sandboxes.append(sandbox)
            count = len(sandboxes)
            await _until(
                lambda: len(broker.conns) == count
                and all(c.upstream for c in broker.conns.values())
            )
        first, busy, quiet = (broker.conns[i] for i in sorted(broker.conns))
        assert (first.lane.full, busy.lane.full, quiet.lane.full) == (
            True,
            False,
            False,
        )
        assert _limits(busy) == _small_limits() and broker.full_free == 0
        await asyncio.sleep(0.3)  # the busy one is busy: no lane frees, nothing moves
        assert not busy.lane.full

        release_first.set()  # the first ends (nothing queued for it): its lane frees
        await _until(lambda: busy.lane.full, 5)
        assert broker.full_free == 0 and not quiet.lane.full
        assert _limits(busy) == _default_limits()
        assert _limits(quiet) == _small_limits()
    finally:
        stop.set()
        release_first.set()
        server.close()
        listener.close()
    await _until(lambda: broker.active == 0, 10)
    assert broker.full_free == 1


@pytest.mark.asyncio
async def test_an_ended_connection_keeps_its_lane_until_its_peer_has_the_bytes():
    """The upstream sends 200 KiB and closes while the sandbox reads nothing: the connection
    keeps its place in the limit and its lane while the kernel still holds bytes for the
    sandbox (closed, they would sit in an orphaned socket nothing counts); once the sandbox has
    read them, both free."""
    total = 200 * 1024
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():  # exactly ``total`` bytes, then close
        conn, _ = listener.accept()
        with conn:
            conn.recv(65536)
            conn.sendall(b"\0" * total)

    threading.Thread(target=serve, daemon=True).start()
    link = StubLink()
    broker, server, port = await _relay_stack(link, listener.getsockname()[1])
    sandbox = Sandbox(port)
    sandbox.start()
    try:

        def handed_over() -> (
            bool
        ):  # all bytes handed to the kernel, or the end recorded
            return bool(link.ended) or any(
                conn.bytes_down == total for conn in broker.conns.values()
            )

        await _until(handed_over)
        await asyncio.sleep(0.3)  # the upstream has closed; the bytes are still queued
        assert broker.active == 1 and len(broker.conns) == 1  # still counted
        (conn,) = broker.conns.values()
        assert broker_module.queued_to_send(conn.client.get_extra_info("socket")) > 0
        assert broker.full_free == broker_module.FULL_LANES - 1
        assert not link.ended

        sandbox.read_to(float("inf"))
        await _until(lambda: sandbox.eof)
        await _until(lambda: broker.active == 0)
        assert broker.full_free == broker_module.FULL_LANES and not broker.lanes
        assert sandbox.got == total and link.ended[0][2:] == (total, "closed")
    finally:
        sandbox.read_to(float("inf"))
        server.close()
        listener.close()


class Ordered:
    """An upstream that serves its n-th connection with ``behaviours[n]`` (a callable taking the
    socket and a stop event; the last one serves every later connection)."""

    def __init__(self, *behaviours):
        self.behaviours = behaviours
        self.stop = threading.Event()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        accepted = 0
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            behaviour = self.behaviours[min(accepted, len(self.behaviours) - 1)]
            accepted += 1
            threading.Thread(
                target=self._one, args=(conn, behaviour), daemon=True
            ).start()

    def _one(self, conn, behaviour):
        try:
            conn.recv(65536)
            behaviour(conn, self.stop)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.stop.set()
        self.listener.close()


def silent(conn, stop):
    stop.wait(30)


def paced(rate_block, period):
    def behaviour(conn, stop):
        while not stop.is_set():
            conn.sendall(b"\0" * rate_block)
            stop.wait(period)

    return behaviour


async def _open_sandboxes(broker, port, count):
    """``count`` more reading sandboxes, each spliced before the next is opened."""
    sandboxes, before = [], len(broker.conns)
    for _ in range(count):
        sandbox = Sandbox(port)
        sandbox.start()
        sandbox.read_to(float("inf"))
        sandboxes.append(sandbox)
        opened = before + len(sandboxes)
        await _until(
            lambda: len(broker.conns) == opened
            and all(c.upstream for c in broker.conns.values())
        )
    return sandboxes


@pytest.mark.asyncio
async def test_a_quiet_full_lane_is_demoted_for_a_small_lane_that_keeps_its_window_full(
    monkeypatch,
):
    """One full lane, held by a keep-alive. A small lane that only trickles makes no one wait; one
    that keeps its window full (at a 50 ms round trip) does: the quiet full lane is demoted to the
    small sizes, its lane handed over once drained, and the busy one gets the full lane's buffers."""
    monkeypatch.setattr(broker_module, "FULL_LANES", 1)
    monkeypatch.setattr(broker_module, "ACTIVE_GRANTS", 0)  # lanes only
    monkeypatch.setattr(broker_module, "TUNE_SECONDS", 0.05)
    monkeypatch.setattr(broker_module, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(broker_module, "round_trip_seconds", lambda sock: 0.05)
    upstream = Ordered(silent, paced(1024, 0.1), paced(65536, 0.02))
    link = StubLink()
    broker, server, port = await _relay_stack(link, upstream.port)
    try:
        await _open_sandboxes(broker, port, 2)  # the keep-alive, then the trickle
        keepalive, trickle = (broker.conns[i] for i in sorted(broker.conns))
        assert keepalive.lane.full and not trickle.lane.full
        await asyncio.sleep(
            0.8
        )  # the keep-alive is long quiet; the trickle is not window-full
        assert keepalive.lane.full and not keepalive.demoting
        assert broker.full_free == 0 and _limits(trickle) == _small_limits()

        await _open_sandboxes(broker, port, 1)  # a download that keeps its window full
        busy = broker.conns[max(broker.conns)]
        await _until(lambda: busy.lane.full, 5)
        assert not keepalive.lane.full and not keepalive.demoting
        assert _limits(keepalive) == _small_limits()
        assert _limits(busy) == _default_limits()
        assert not trickle.lane.full and broker.full_free == 0
    finally:
        upstream.close()
        server.close()
    await _until(lambda: broker.active == 0, 10)
    assert broker.full_free == 1 and not broker.lanes


@pytest.mark.asyncio
async def test_a_drain_that_times_out_is_reset_recorded_error_and_frees_its_lane(
    monkeypatch,
):
    """A peer that never takes what the kernel holds for it: after FLUSH_SECONDS the connection
    is reset, its lane and place free, and its end is recorded ``error`` (not ``closed``, and not
    ``cut``, which the grammar keeps for an advance's, a close's or a fence's cut)."""
    monkeypatch.setattr(broker_module, "FLUSH_SECONDS", 0.5)
    total = 200 * 1024

    def send_and_close(conn, stop):
        conn.sendall(b"\0" * total)

    upstream = Ordered(send_and_close)
    link = StubLink()
    broker, server, port = await _relay_stack(link, upstream.port)
    sandbox = Sandbox(port)  # reads nothing
    sandbox.start()
    try:
        await _until(lambda: broker.active == 1)
        await _until(lambda: link.ended, 5)
        assert link.ended[0][3] == "error"
        await _until(lambda: broker.active == 0)
        assert broker.full_free == broker_module.FULL_LANES and not broker.lanes
        sandbox.read_to(float("inf"))
        await _until(lambda: sandbox.eof, 5)
        assert sandbox.got < total  # reset: the tail was dropped
    finally:
        sandbox.read_to(float("inf"))
        upstream.close()
        server.close()


@pytest.mark.asyncio
async def test_a_reset_during_the_drain_frees_the_lane_at_once():
    """The sandbox resets while the broker drains bytes to it. The kernel still reports them queued
    (TIOCOUTQ) on the closed socket; the drain leaves on the closed state, well before
    FLUSH_SECONDS."""
    total = 200 * 1024

    def send_and_close(conn, stop):
        conn.sendall(b"\0" * total)

    upstream = Ordered(send_and_close)
    link = StubLink()
    broker, server, port = await _relay_stack(link, upstream.port)
    sandbox = Sandbox(port)  # reads nothing
    sandbox.start()
    try:
        await _until(
            lambda: link.ended
            or any(c.bytes_down == total for c in broker.conns.values())
        )
        await asyncio.sleep(0.2)
        assert broker.active == 1  # draining
        sandbox.sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
        )
        sandbox.sock.shutdown(socket.SHUT_RDWR)  # the sandbox resets
        sandbox.read_to(float("inf"))
        await _until(lambda: broker.active == 0, 3)
        assert broker.full_free == broker_module.FULL_LANES and not broker.lanes
    finally:
        sandbox.read_to(float("inf"))
        upstream.close()
        server.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("full_lanes", [64, 0], ids=["full_lane", "small_lane"])
async def test_random_payloads_both_ways_arrive_intact(monkeypatch, full_lanes):
    """A seeded pseudo-random stream each way at once, compared by hash."""
    import hashlib
    import random

    monkeypatch.setattr(broker_module, "FULL_LANES", full_lanes)
    down_size, up_size = 6 * MiB + 12345, 2 * MiB + 6789
    down = random.Random(1).randbytes(down_size)
    up = random.Random(2).randbytes(up_size)
    hello = b"\x16\x03\x01hello"
    seen_up = []
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def upstream():  # hashes all it receives (the peeked hello first) while it sends ``down``
        conn, _ = listener.accept()
        with conn:
            sender = threading.Thread(target=conn.sendall, args=(down,), daemon=True)
            sender.start()
            digest, got = hashlib.sha256(), 0
            while got < len(hello) + up_size:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                digest.update(chunk)
                got += len(chunk)
            sender.join(30)
            seen_up.append((got, digest.hexdigest()))

    threading.Thread(target=upstream, daemon=True).start()
    link = StubLink()
    broker, server, port = await _relay_stack(link, listener.getsockname()[1])
    received = []

    def sandbox():
        sock = socket.create_connection(("127.0.0.1", port), timeout=60)
        sock.sendall(hello)
        sender = threading.Thread(target=sock.sendall, args=(up,), daemon=True)
        sender.start()
        digest, got = hashlib.sha256(), 0
        while got < down_size:
            chunk = sock.recv(65536)
            if not chunk:
                break
            digest.update(chunk)
            got += len(chunk)
        sender.join(30)
        received.append((got, digest.hexdigest()))
        sock.close()

    worker = threading.Thread(target=sandbox, daemon=True)
    worker.start()
    try:
        await _until(lambda: not worker.is_alive() and seen_up, 60)
    finally:
        listener.close()
        server.close()
    assert received == [(down_size, hashlib.sha256(down).hexdigest())]
    assert seen_up == [(len(hello) + up_size, hashlib.sha256(hello + up).hexdigest())]


def _dot_certificate(directory: Path) -> tuple[Path, Path]:
    """A throwaway self-signed certificate for ``dot.test`` (the test's own resolver)."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dot.test")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("dot.test")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "dot.crt", directory / "dot.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.mark.asyncio
async def test_dot_lookups_run_at_most_the_limit_and_release_once_idle(tmp_path):
    """64 lookups at once through the real TLS path to two resolvers that answer after the hedge (so
    every lookup asks both): no more than ``limit`` lookups run at a time (each with its two
    attempts), every lookup is answered, Python's heap peak stays within the limit's TLS buffers,
    and ``release`` (the service's ``malloc_trim``) runs once they have drained."""
    import ssl

    from chutes_sandbox_egress import dns, dot

    cert, key = _dot_certificate(tmp_path)
    server_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_context.load_cert_chain(cert, key)

    async def answer(reader, writer):
        try:
            size = struct.unpack("!H", await reader.readexactly(2))[0]
            query = dns.parse_query(await reader.readexactly(size))
            await asyncio.sleep(0.6)  # past the hedge
            reply = dns.answer_a(query, "151.101.0.223")
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            writer.close()

    servers = [
        await asyncio.start_server(answer, "127.0.0.1", 0, ssl=server_context)
        for _ in range(2)
    ]
    upstreams = [
        {
            "address": "127.0.0.1",
            "port": s.sockets[0].getsockname()[1],
            "server_name": "dot.test",
        }
        for s in servers
    ]
    released = []
    limit = 16
    lookups = dot.Lookups(
        limit, release=lambda: released.append(1), idle_seconds=0.2, release_seconds=60
    )
    context = dot.client_context(cert)
    tracemalloc.start()
    try:
        start = tracemalloc.get_traced_memory()[0]
        results = await asyncio.gather(
            *(
                lookups.resolve(f"h{i}.example.com", upstreams, context)
                for i in range(64)
            )
        )
        peak = tracemalloc.get_traced_memory()[1] - start
    finally:
        tracemalloc.stop()
        for server in servers:
            server.close()
    assert results == [["151.101.0.223"]] * 64
    assert lookups.peak == limit and lookups.running == 0
    assert released == []
    await asyncio.sleep(0.4)
    assert released == [1]
    # Each attempt holds asyncio's 256 KiB TLS buffer here (this test does not lower it), as does
    # the in-process server's side: two attempts per lookup, both sides, and room for the rest.
    assert peak <= 2 * 2 * limit * 256 * 1024 + 4 * MiB, peak


@pytest.mark.asyncio
async def test_a_lookup_waiting_for_a_slot_fails_at_its_deadline(monkeypatch):
    """A lookup's deadline counts its wait for a slot, so lookups held behind stalled ones end
    instead of holding their connections' places."""
    from chutes_sandbox_egress import dot

    async def stalled(name, upstreams, context, **kwargs):
        await asyncio.sleep(3600)

    monkeypatch.setattr(dot, "resolve", stalled)
    lookups = dot.Lookups(1, deadline=0.3)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    outcomes = await asyncio.gather(
        *(lookups.resolve(f"h{i}", [], None) for i in range(3)),
        return_exceptions=True,
    )
    assert all(isinstance(o, asyncio.TimeoutError) for o in outcomes)
    assert loop.time() - t0 < 1.0 and lookups.running == 0


def test_asyncio_tls_still_reads_through_sslproto_max_size(monkeypatch):
    """The TLS read buffer's bound relies on ``SSLProtocol.max_size`` (``dot.bound_tls_buffers``),
    which sizes each connection's buffer and its reads: a Python whose TLS protocol no longer does
    must fail here."""
    import inspect
    from asyncio import sslproto

    from chutes_sandbox_egress import dot

    assert isinstance(sslproto.SSLProtocol.max_size, int)
    source = inspect.getsource(sslproto.SSLProtocol)
    assert "self._ssl_buffer = bytearray(self.max_size)" in source
    assert "self._sslobj.read(self.max_size)" in source
    monkeypatch.setattr(sslproto.SSLProtocol, "max_size", sslproto.SSLProtocol.max_size)
    dot.bound_tls_buffers()
    assert sslproto.SSLProtocol.max_size == dot.TLS_READ_SIZE == 16 << 10


@pytest.mark.asyncio
async def test_a_timed_out_dot_attempt_leaves_no_cycle_holding_its_tls_connection(
    tmp_path, monkeypatch
):
    """The ``TimeoutError`` of ``asyncio.wait_for`` keeps the task it timed out in its traceback;
    stored as an attempt's outcome, it closed a cycle that held the attempt's TLS connection (its
    SSL object and buffers) until the cyclic collector ran, which under hung resolvers kept about a
    hundred connections at a time. With the collector off, lookups that fail at the attempts'
    timeouts, and lookups cut at their own deadline, leave no client TLS protocol for it to find."""
    import gc
    import ssl
    from asyncio import sslproto

    from chutes_sandbox_egress import dot

    monkeypatch.setattr(dot, "TIMEOUT_SECONDS", 0.3)
    cert, key = _dot_certificate(tmp_path)
    server_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    server_context.load_cert_chain(cert, key)

    async def hung(reader, writer):  # reads the query, never answers
        try:
            await reader.read()
        except (ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()

    servers = [
        await asyncio.start_server(hung, "127.0.0.1", 0, ssl=server_context)
        for _ in range(2)
    ]
    upstreams = [
        {
            "address": "127.0.0.1",
            "port": s.sockets[0].getsockname()[1],
            "server_name": "dot.test",
        }
        for s in servers
    ]
    # 4 at a time, 0.55 s each: the first 4 fail at their attempts' timeouts (about 0.35 s), the
    # next 4 are cut by the deadline inside their attempts.
    lookups = dot.Lookups(4, deadline=0.55)
    context = dot.client_context(cert)
    enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        outcomes = await asyncio.gather(
            *(
                lookups.resolve(
                    f"h{i}.example.com", upstreams, context, hedge_seconds=0.05
                )
                for i in range(8)
            ),
            return_exceptions=True,
        )
        await asyncio.sleep(0.2)  # the aborted transports' connection_lost
        gc.set_debug(gc.DEBUG_SAVEALL)
        gc.collect()
        held = sum(
            1
            for o in gc.garbage
            if isinstance(o, sslproto.SSLProtocol) and not o._server_side
        )
    finally:
        gc.set_debug(0)
        gc.garbage.clear()
        if enabled:
            gc.enable()
        for server in servers:
            server.close()
    kinds = sorted(type(o).__name__ for o in outcomes)
    assert kinds == ["DotError"] * 4 + ["TimeoutError"] * 4, outcomes
    assert held == 0


PROBE = Path(__file__).with_name("dot_hang_probe.py")


def _probe(*args: str, timeout: float) -> dict:
    """The hung-resolver probe (``dot_hang_probe.py``) in its own process, its resolvers in
    another: this process's memory and collector do not touch what it measures."""
    out = subprocess.run(
        [sys.executable, "-I", "-B", str(PROBE), str(REPO), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return json.loads(out.stdout.splitlines()[-1])


def test_dot_with_the_first_resolver_hung_lookups_still_take_about_the_hedge():
    """Resolver 1 completes the handshake, reads the query and never answers; resolver 2 answers at
    once. 64 lookups at once all finish within one attempt timeout (with the earlier attempt limit
    every one took 20 s): each moves to resolver 2 at the hedge and frees its slot as soon as that
    answers."""
    from chutes_sandbox_egress import dot

    result = _probe("first-hung", "--lookups", "64", timeout=120)
    assert result["design"] == "Lookups"
    assert result["answered"] == 64
    assert result["total_seconds"] < dot.TIMEOUT_SECONDS, result
    assert result["limiter_peak"] == dot.MAX_LOOKUPS
    assert result["resolver_connections_peak"] <= 2 * dot.MAX_LOOKUPS


def test_dot_with_both_resolvers_hung_memory_stays_bounded_over_75_seconds():
    """Both resolvers hung after the handshake; 256 lookups kept running at once for 75 s, every one
    failing. At most MAX_LOOKUPS run at a time (two TLS connections each), each ends at its
    deadline, and the probe's own memory, read every second without forcing a collection, stays
    within the bound's DoT term (``DOT_TERM_MIB``) and flat. Before the cycle fix
    (``dot._timed_out``) it grew to 10-11 MiB, still rising at 75 s.
    """
    from chutes_sandbox_egress import dot

    result = _probe("both-hung", "--lookups", "256", "--seconds", "75", timeout=200)
    assert result["design"] == "Lookups"
    assert result["limiter_peak"] == dot.MAX_LOOKUPS
    assert result["resolver_connections_peak"] <= 2 * dot.MAX_LOOKUPS
    # Every lookup ends by its deadline: 256 at a time, about one round per deadline.
    assert result["lookups_finished"] >= 256 * int(75 / dot.LOOKUP_SECONDS - 1)
    assert result["peak_growth_mib"] <= DOT_TERM_MIB, result
    assert result["last_third_peak_mib"] <= result["first_third_peak_mib"] + 1, result


@pytest.mark.asyncio
async def test_the_tcp_resolver_serves_at_most_its_connection_limit():
    """One connection past the limit is closed unanswered; a freed place is served again."""
    from chutes_sandbox_egress import resolver
    from chutes_sandbox_egress.dns import build_query

    policy = _policy()
    connections = resolver.TcpConnections(limit=2)
    server = await asyncio.start_server(
        lambda r, w: resolver.tcp_resolver(policy, r, w, connections), "127.0.0.1", 0
    )
    port = server.sockets[0].getsockname()[1]
    query = build_query("pypi.org", ident=7)
    framed = struct.pack("!H", len(query)) + query

    async def ask(reader, writer):
        writer.write(framed)
        await writer.drain()
        size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 5))[0]
        return await asyncio.wait_for(reader.readexactly(size), 5)

    try:
        first = await asyncio.open_connection("127.0.0.1", port)
        second = await asyncio.open_connection("127.0.0.1", port)
        assert await ask(*first) and await ask(*second)
        assert connections.open == 2
        third = await asyncio.open_connection("127.0.0.1", port)
        assert await asyncio.wait_for(third[0].read(), 5) == b""  # closed unanswered
        third[1].close()
        first[1].close()
        await _until(lambda: connections.open == 1)
        fourth = await asyncio.open_connection("127.0.0.1", port)
        assert await ask(*fourth)
        second[1].close()
        fourth[1].close()
        await _until(lambda: connections.open == 0)
    finally:
        server.close()


@pytest.mark.asyncio
async def test_a_lane_promoted_under_splice_without_enter_comes_back(monkeypatch):
    """``splice`` called without ``enter`` (no production caller does) makes its own small lane; if
    that lane is promoted, the full lane comes back when it ends.
    """
    monkeypatch.setattr(broker_module, "FULL_LANES", 1)
    monkeypatch.setattr(broker_module, "ACTIVE_GRANTS", 0)
    monkeypatch.setattr(broker_module, "TUNE_SECONDS", 0.05)
    monkeypatch.setattr(broker_module, "round_trip_seconds", lambda sock: 0.05)
    upstream = Ordered(paced(65536, 0.02))
    link = StubLink()

    async def resolve(name):
        raise AssertionError("not resolved here")

    broker = Broker(_policy(), link, resolve)
    writers = []

    async def splice_only(reader, writer):  # no enter(), no leave()
        writers.append(writer)
        await broker.splice(
            broker.next_conn_id(), reader, writer, "127.0.0.1", upstream.port
        )

    server = await asyncio.start_server(splice_only, "127.0.0.1", 0)
    sandbox = Sandbox(server.sockets[0].getsockname()[1])
    sandbox.start()
    sandbox.read_to(float("inf"))
    try:
        await _until(
            lambda: broker.conns and next(iter(broker.conns.values())).lane.full
        )
        assert broker.full_free == 0 and writers[0] not in broker.lanes
    finally:
        upstream.close()  # the upstream ends: the connection ends
        await _until(lambda: not broker.conns, 10)
        server.close()
    assert broker.full_free == 1 and not broker.lanes


@pytest.mark.asyncio
async def test_a_stalled_full_lane_does_not_keep_a_quiet_one_from_a_waiting_small_lane(
    monkeypatch,
):
    """Two full lanes: A, whose reader stalled with full queues (quiet the longest), and B, an idle
    keep-alive; and C, a small lane keeping its window full. B, whose queues fit the small sizes, is
    demoted and its lane handed to C; A is not picked first, and a demotion that does not drain
    would not count against the lanes wanted anyway."""
    monkeypatch.setattr(broker_module, "FULL_LANES", 2)
    monkeypatch.setattr(broker_module, "ACTIVE_GRANTS", 0)  # lanes only
    monkeypatch.setattr(broker_module, "TUNE_SECONDS", 0.05)
    monkeypatch.setattr(broker_module, "IDLE_SECONDS", 0.3)
    monkeypatch.setattr(broker_module, "round_trip_seconds", lambda sock: 0.05)

    def flood(conn, stop):
        block = b"\0" * MiB
        while not stop.is_set():
            conn.sendall(block)

    upstream = Ordered(flood, silent, paced(65536, 0.02))
    link = StubLink()
    broker, server, port = await _relay_stack(link, upstream.port)
    stalled = Sandbox(port)
    stalled.start()
    stalled.read_to(MiB)  # A reads 1 MiB, then stalls with its queues full
    try:
        await _until(lambda: stalled.got >= MiB and broker.conns)
        (a,) = broker.conns.values()
        await asyncio.sleep(0.2)
        await _open_sandboxes(broker, port, 1)  # B: the keep-alive, quiet from now
        b = broker.conns[max(broker.conns)]
        assert a.lane.full and b.lane.full and broker.full_free == 0
        assert not broker._fits_small(a) and broker._fits_small(b)
        await asyncio.sleep(0.4)  # both quiet; A the longest
        # C: a small lane that keeps its window full
        await _open_sandboxes(broker, port, 1)
        c = broker.conns[max(broker.conns)]
        assert not c.lane.full
        await _until(lambda: c.lane.full, 5)
        assert not b.lane.full and not b.demoting
        assert a.lane.full and not a.demoting  # never picked: B's lane was enough
        assert _limits(c) == _default_limits() and broker.full_free == 0
    finally:
        stalled.read_to(float("inf"))
        upstream.close()
        server.close()


@pytest.mark.asyncio
async def test_a_stalled_small_lane_queues_at_most_one_chunk_past_its_send_buffer(
    monkeypatch,
):
    """The bound: a small lane's sandbox reads freely (its window opens
    wide), then stalls under a fast download. Sampled every millisecond, the broker's client send
    queue never holds more than its buffer plus one chunk and its segment, as the bound and the
    drained check count it (and the upstream receive queue no more than its buffer plus one
    received segment). Without ``RecordSocket`` the kernel appended past the buffer: 99.5 KiB
    over a 24 KiB buffer on 6.18."""
    monkeypatch.setattr(broker_module, "FULL_LANES", 0)  # a small lane
    monkeypatch.setattr(broker_module, "ACTIVE_GRANTS", 0)  # that stays small
    # An upstream that outlasts the test: a fast host's small lane moved 250 MB in the free read.
    listener = _fast_upstream(1 << 40)
    link = StubLink()
    broker, server, port = await _relay_stack(link, listener.getsockname()[1])
    # The sandbox's receive buffer is set before the connect (the window scale is fixed then). The
    # kernel doubles it, to at least 416 KiB at the default net.core.rmem_max: a window wide enough
    # for the broker's sends to reach the kernel's 64 KiB segment-size goal (at most half the
    # peer's widest window), and bounded, so the stall fills it on any kernel. Autotuned, it grows
    # as far as tcp_rmem allows: a 1 s stall left a CI runner's send queue empty throughout, and
    # without RecordSocket a 6.8 kernel's send queue stayed within the bound.
    sandbox = socket.socket()
    sandbox.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 << 10)
    sandbox.connect(("127.0.0.1", port))
    sandbox.sendall(b"\x16\x03\x01hello")
    sandbox.setblocking(False)
    reading = threading.Event()
    reading.set()

    def read():
        while reading.is_set():
            try:
                if not sandbox.recv(1 << 20):
                    return
            except BlockingIOError:
                pass
            except OSError:
                return

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    excess, received = [], []
    try:
        await _until(
            lambda: broker.conns and all(c.upstream for c in broker.conns.values())
        )
        (conn,) = broker.conns.values()
        assert not conn.lane.full and conn.read_size == broker_module.SMALL_READ_SIZE
        client = conn.client.get_extra_info("socket")
        up = conn.upstream.get_extra_info("socket")

        async def sample():
            info = struct.unpack("9I", client.getsockopt(socket.SOL_SOCKET, 55, 36))
            excess.append(info[5] - info[3])
            info = struct.unpack("9I", up.getsockopt(socket.SOL_SOCKET, 55, 36))
            received.append(info[0] - info[1])
            await asyncio.sleep(0.001)

        # The sandbox reads freely for at least 0.5 s and until the lane has moved more than a MiB
        # (a slow host takes longer), then stalls until the send queue is past its buffer and for
        # 1 s more; sampled throughout.
        loop = asyncio.get_running_loop()
        start = loop.time()
        while loop.time() < start + 0.5 or conn.bytes_down <= MiB:
            # it moves data before the stall
            assert loop.time() < start + 30, conn.bytes_down
            await sample()
        reading.clear()  # the reader stalls; the queues fill
        stalled, stall = loop.time(), len(excess)
        while max(excess[stall:], default=0) <= 0:
            assert loop.time() < stalled + 30, "the stall never filled the send queue"
            await sample()
        end = loop.time() + 1.0
        while loop.time() < end:
            await sample()
        assert conn.bytes_down > MiB  # it moved data before the stall
        assert max(excess[stall:]) > 0  # and the stall filled the send queue
        assert max(excess) <= broker_module.SMALL_READ_SIZE + broker_module.SKB_OVERHEAD
        # and the upstream receive queue at most its buffer plus one segment, as counted
        assert max(received) <= broker_module.SEGMENT, max(received)
    finally:
        reading.clear()
        reader.join(5)
        sandbox.close()
        server.close()
        listener.close()


@pytest.mark.asyncio
async def test_asyncio_tcp_transports_still_send_through_their_socket():
    """``RecordSocket`` relies on asyncio's selector transport sending through its socket's
    ``send`` or ``sendmsg``, directly and once its buffer drains: a Python whose transport no
    longer does must fail here."""
    from asyncio import selector_events

    calls = []

    class Counting(broker_module.RecordSocket):
        __slots__ = ()

        def send(self, *args, **kwargs):
            calls.append("send")
            return super().send(*args, **kwargs)

        def sendmsg(self, *args, **kwargs):
            calls.append("sendmsg")
            return super().sendmsg(*args, **kwargs)

    accepted = asyncio.get_running_loop().create_future()

    async def keep(reader, writer):
        accepted.set_result((reader, writer))

    server = await asyncio.start_server(keep, "127.0.0.1", 0)
    try:
        _, writer = await asyncio.open_connection(
            "127.0.0.1", server.sockets[0].getsockname()[1]
        )
        peer_reader, peer_writer = await accepted
        transport = writer.transport
        assert isinstance(transport, selector_events._SelectorSocketTransport)
        broker_module.end_each_send(transport)
        assert type(transport._sock) is broker_module.RecordSocket
        transport._sock.__class__ = Counting
        writer.write(b"x" * 1000)  # taken at once: the direct send
        assert calls == ["send"]
        writer.write(
            b"y" * (16 * MiB)
        )  # more than the kernel takes: the rest is buffered
        assert transport.get_write_buffer_size() > 0
        direct = len(calls)
        got = 0
        while got < 1000 + 16 * MiB:
            got += len(await peer_reader.read(1 << 20))
        await writer.drain()
        assert len(calls) > direct  # the buffered rest went through the socket as well
        writer.close()
        peer_writer.close()
    finally:
        server.close()


def test_a_record_socket_ends_each_send(monkeypatch):
    """Every send of a ``RecordSocket`` reaches the kernel with ``MSG_EOR``, the caller's flags
    kept."""
    seen = []
    monkeypatch.setattr(
        socket.socket, "send", lambda self, data, flags=0: seen.append(flags) or 1
    )
    monkeypatch.setattr(
        socket.socket,
        "sendmsg",
        lambda self, buffers, ancdata=(), flags=0, *address: seen.append(flags) or 1,
    )
    sock = broker_module.RecordSocket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.send(b"x")
        sock.send(b"x", socket.MSG_DONTWAIT)
        sock.sendmsg([b"x"])
    finally:
        sock.close()
    eor, dontwait = socket.MSG_EOR, socket.MSG_DONTWAIT
    assert seen == [eor, eor | dontwait, eor]


def test_a_send_queue_counts_drained_within_one_read_not_one_segment():
    """A lane or grant is handed back once its send queues are within their buffers plus one write
    (the lane's read size and its skb), as the bound counts them, not one 64 KiB segment: a probe
    saw a demoted lane handed over with 67,362 bytes queued on a 24 KiB send buffer. The receive
    side keeps one segment."""

    class Socket:
        def __init__(self, rmem_alloc, rcvbuf, wmem_queued, sndbuf):
            self.info = struct.pack(
                "9I", rmem_alloc, rcvbuf, 0, sndbuf, 0, wmem_queued, 0, 0, 0
            )

        def getsockopt(self, level, option, size):
            assert (level, option, size) == (
                socket.SOL_SOCKET,
                broker_module.SO_MEMINFO,
                36,
            )
            return self.info

    read = broker_module.SMALL_READ_SIZE
    small = 2 * broker_module.SMALL_BUFFER
    slack = read + broker_module.SKB_OVERHEAD
    within = broker_module.within_buffers
    assert within(Socket(0, small, small + slack, small), read)
    assert not within(Socket(0, small, small + slack + 1, small), read)
    assert not within(Socket(0, small, 67362, small), read)  # the measured handover
    assert within(Socket(small + broker_module.SEGMENT, small, 0, small), read)
    assert not within(Socket(small + broker_module.SEGMENT + 1, small, 0, small), read)
    # explicit limits (a full lane's queues measured against a small lane's sizes)
    assert within(Socket(0, 1 << 20, small, 1 << 20), read, receive=small, send=small)
    assert not within(Socket(0, 1 << 20, 1 << 19, 1 << 20), read, send=small)


def test_release_heap_trims_once_and_tolerates_a_libc_without_it():
    class Trim:  # a ctypes function: callable, takes argtypes
        def __init__(self):
            self.calls = []

        def __call__(self, pad):
            self.calls.append(pad)

    trim = Trim()
    loaded = []

    def load(name):
        loaded.append(name)
        return SimpleNamespace(malloc_trim=trim)

    assert egress_main.release_heap(load=load) is True
    assert loaded == [None] and trim.calls == [0]  # the process's own C library

    def missing(name):
        return object()  # no malloc_trim

    def unloadable(name):
        raise OSError("no C library")

    assert egress_main.release_heap(load=missing) is False
    assert egress_main.release_heap(load=unloadable) is False


@pytest.mark.skipif(
    sys.platform != "linux" or platform.libc_ver()[0] != "glibc",
    reason="malloc_trim is glibc's",
)
def test_release_heap_returns_the_heap_compiling_the_shared_module_left():
    """Each start compiles ``sandbox_session`` from source (the image carries sources only: the
    dm-verity role removes all bytecode before the root is sealed); the
    compiler's freed memory stays in the process until ``release_heap`` returns it."""
    roots = [
        str(REPO / "src" / name)
        for name in (
            "chutes-sandbox-common",
            "chutes-sandboxd",
            "chutes-sandbox-egress",
        )
    ]
    script = f"""
import sys
sys.path[:0] = {roots!r}
from pathlib import Path
from chutes_sandbox_egress.__main__ import release_heap
import chutes_sandbox_common.sandbox_session as ss

def anon():
    for line in open("/proc/self/status"):
        if line.startswith("RssAnon:"):
            return int(line.split()[1]) * 1024

source = Path(ss.__file__).read_text("utf-8")
compile(source, ss.__file__, "exec")  # what a start without bytecode does
before = anon()
assert release_heap()
print(before, anon())
"""
    out = subprocess.run(
        [sys.executable, "-I", "-B", "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    ).stdout.split()
    before, after = int(out[0]), int(out[1])
    assert before - after >= 8 * MiB, (before, after)

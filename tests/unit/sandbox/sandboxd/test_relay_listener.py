"""The inbound path of a variant run's model relay.

The runner's network namespace holds only ``lo`` (``chutes_sandbox.network``), so the relay cannot
listen there for the agent TDs. sandboxd (the TD's network namespace) makes ONE listening TCP
socket on the TD's VPC address and the relay port 18443 at the variant handover
(``runner_link.open_relay_listener``) and passes it to the runner with that reply only
(``SCM_RIGHTS``, one descriptor on the reply's first byte, ``send_with_rights``): the runner
accepts on it, so every connection carries the agent TD's own address. A standard runner's
handover is the same bytes as before with no ancillary data; a second handover gets no second
socket; the listener ends at ``runner_exit``. The measured relay ingress (the sandbox-node role's
``sandbox_relay_ingress_from``, tests/unit/sandbox/test_relay_ingress.py) accepts the port from
the member network on the TDX sandbox site image only.

Each test runs sandboxd's real SL-19 server on a unix socket and a client reading with
``recvmsg``; the relay listener is bound on loopback (a test host has no member address).
Function-based tests."""

from __future__ import annotations

import array
import asyncio
import json
import os
import socket
import tempfile
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import runner_link
from chutes_sandboxd.runner_link import RunnerLink

from .harness import RunnerHarness, runner_handover_material
from .test_relay_handover_producer import ADDRESS, _v5_material, relay_handover

STANDARD_KEYS = {
    "session",
    "session_sha256",
    "run_spec_sha256",
    "api",
    "platform_endpoints",
    "credential",
    "provider",
    "provider_key",
}


class Opener:
    """The relay listener's opener for a test: the address and port asked for are recorded and
    the socket is bound on loopback instead (``open_relay_listener`` itself)."""

    def __init__(self, fail: bool = False):
        self.asked: list[tuple[str, int]] = []
        self.fail = fail
        self.made: list[socket.socket] = []

    def __call__(self, address: str, port: int) -> socket.socket:
        self.asked.append((address, port))
        if self.fail:
            raise OSError(99, "Cannot assign requested address")
        sock = runner_link.open_relay_listener(
            "127.0.0.1", 0, mark=None
        )  # no CAP_NET_ADMIN
        self.made.append(sock)
        return sock


def _short(h) -> None:
    directory = Path(tempfile.mkdtemp(prefix="r", dir=os.environ.get("TMPDIR")))
    h.runner.socket_path = directory / "sandboxd.sock"


async def _variant(
    tmp_path, opener: Opener, label: str = "relay/d1", guard: str | None = None
):
    """A variant run's runner's sandboxd serving SL-19; ``guard``: what its TD's relay guard
    reads back as (None: the measured guard)."""
    material, (_boot_key, _boot_cert, root_key) = _v5_material(label)
    relay = json.loads(relay_handover(material[0], ADDRESS, root_key))
    h = RunnerHarness(tmp_path, material=material, label=label)
    reads: list[str | None] = []

    async def relay_guard():
        reads.append(guard)
        return guard

    h.runner = RunnerLink(
        h.daemon,
        tmp_path / "run" / h.sandbox_id / "runner",
        release_key=h.release_key,
        material=runner_handover_material(),
        wait_exit=h.container.wait,
        peer_ok=lambda writer: True,
        relay=relay,
        open_listener=opener,
        relay_guard=relay_guard,
    )
    h.guard_reads = reads
    h.daemon.runner = h.runner
    await h.begin()
    _short(h)
    await h.runner.serve()
    return h, relay


def _fds(ancillary) -> list[int]:
    fds: list[int] = []
    for level, kind, payload in ancillary:
        assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
        fds.extend(array.array("i", payload[: len(payload) - len(payload) % 4]))
    return fds


def _exchange(path: Path, lines: list[bytes]) -> list[tuple[bytes, list[int]]]:
    """A runner-side client (blocking, run in a thread): each line, then its reply read with
    ``recvmsg`` to its newline, with the descriptors that came with it."""
    out = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(10)
        client.connect(str(path))
        for line in lines:
            client.sendall(line + b"\n")
            data, fds = b"", []
            while not data.endswith(b"\n"):
                chunk, ancillary, flags, _ = client.recvmsg(
                    65536, socket.CMSG_SPACE(4 * array.array("i").itemsize)
                )
                assert not flags & socket.MSG_CTRUNC
                fds += _fds(ancillary)
                if not chunk:
                    break
                data += chunk
            out.append((data, fds))
    return out


async def _stop(h) -> None:
    h.runner.server.close()
    await h.runner.server.wait_closed()
    h.runner.close_listener()


def _connect_from(source: str, address: tuple[str, int]) -> socket.socket:
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(5)
    client.bind((source, 0))
    client.connect(address)
    return client


# --- the listener -------------------------------------------------------------------------------


def test_the_relay_listener_is_one_tcp_listener_on_the_given_address_and_the_relay_port():
    assert runner_link.RELAY_PORT == 18443
    listener = runner_link.open_relay_listener("127.0.0.1", 0, mark=None)
    try:
        assert (listener.family, listener.type) == (socket.AF_INET, socket.SOCK_STREAM)
        assert listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
        assert listener.getsockname()[0] == "127.0.0.1"
        assert (
            not listener.get_inheritable()
        )  # close-on-exec: no child of sandboxd gets it
        port = listener.getsockname()[1]
        # Bound to one address, never a wildcard: the attestation front's 127.0.0.1:18443 and
        # the relay's <VPC address>:18443 are two sockets (here 127.0.0.1 and 127.0.0.2).
        other = runner_link.open_relay_listener("127.0.0.2", port, mark=None)
        assert other.getsockname() == ("127.0.0.2", port)
        other.close()
        with pytest.raises(OSError):  # the same address and port twice is refused
            runner_link.open_relay_listener("127.0.0.1", port, mark=None)
    finally:
        listener.close()
    import inspect

    defaults = inspect.signature(runner_link.open_relay_listener).parameters
    assert defaults["port"].default == 18443
    assert defaults["mark"].default == runner_link.RELAY_MARK  # set where sandboxd runs


# --- the variant handover passes it, once -------------------------------------------------------


@pytest.mark.asyncio
async def test_the_variant_handover_passes_one_listener_with_scm_rights(tmp_path):
    opener = Opener()
    h, relay = await _variant(tmp_path, opener)
    try:
        (data, fds), (again, again_fds) = await asyncio.to_thread(
            _exchange,
            h.runner.socket_path,
            [b'{"op":"handover"}', b'{"op":"handover"}'],
        )
        reply = json.loads(data)
        # The reply's bytes are the canonical JSON line, as for every reply; the descriptor is
        # ancillary data only.
        assert data == ss.canonical(reply) + b"\n"
        assert set(reply) == STANDARD_KEYS | {"relay"} and reply["relay"] == relay
        # One listener, asked for on the address the relay names and the relay port.
        assert opener.asked == [(ADDRESS, runner_link.RELAY_PORT)]
        (fd,) = fds
        passed = socket.socket(fileno=fd)
        try:
            assert passed.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
            assert passed.getsockname() == opener.made[0].getsockname()
            # A connection accepted on the passed socket carries its client's real address.
            client = _connect_from("127.0.0.3", passed.getsockname())
            passed.settimeout(5)
            conn, peer = passed.accept()
            assert peer[0] == "127.0.0.3" and conn.getpeername()[0] == "127.0.0.3"
            conn.close()
            client.close()
        finally:
            passed.close()
        # A second handover gets no second socket.
        assert json.loads(again)["error_code"] == "handover_taken" and again_fds == []
        assert len(opener.asked) == 1
        assert not h.runner.holds_plaintext and h.runner._relay is None
    finally:
        await _stop(h)


@pytest.mark.asyncio
async def test_a_standard_runners_handover_is_the_same_line_with_no_descriptor(
    tmp_path,
):
    """A non-variant runner's handover: the canonical JSON line of its eight keys, no ancillary
    data, no listener made (byte for byte the reply before the relay listener)."""
    opener = Opener()
    h = RunnerHarness(tmp_path)
    h.runner._open_listener = opener
    await h.begin()
    expected = {
        "session": h.session,
        "session_sha256": h.daemon.session_sha256,
        "run_spec_sha256": h.session["run_spec_sha256"],
        "api": dict(h.runner.material["api"]),
        "platform_endpoints": h.runner.material["platform_endpoints"],
        "credential": h.runner._plaintext["credential"],
        "provider": h.runner._plaintext["provider"],
        "provider_key": h.runner._plaintext["provider_key"],
    }
    _short(h)
    await h.runner.serve()
    try:
        ((data, fds),) = await asyncio.to_thread(
            _exchange, h.runner.socket_path, [b'{"op":"handover"}']
        )
    finally:
        await _stop(h)
    assert data == ss.canonical(expected) + b"\n" and fds == []
    assert opener.asked == [] and not h.runner.listening


@pytest.mark.asyncio
async def test_an_append_reply_of_a_variant_runner_carries_no_descriptor(tmp_path):
    opener = Opener()
    h, _relay = await _variant(tmp_path, opener, label="relay/d1-append")
    try:
        ((data, fds),) = await asyncio.to_thread(
            _exchange, h.runner.socket_path, [b'{"op":"append"}']
        )
        assert "error_code" in json.loads(data) and fds == []
        assert opener.asked == [] and not h.runner.listening
    finally:
        await _stop(h)


@pytest.mark.asyncio
async def test_a_listener_that_cannot_open_refuses_the_handover_closed(tmp_path):
    opener = Opener(fail=True)
    h, _relay = await _variant(tmp_path, opener, label="relay/d1-fail")
    try:
        ((data, fds),) = await asyncio.to_thread(
            _exchange, h.runner.socket_path, [b'{"op":"handover"}']
        )
        reply = json.loads(data)
        assert reply["error_code"] == "closed" and "relay listener" in reply["message"]
        assert fds == [] and not h.runner.handed_over and not h.runner.listening
        assert "credential" not in data.decode()
    finally:
        await _stop(h)


@pytest.mark.asyncio
async def test_no_listener_is_made_unless_the_tds_relay_guard_reads_back(tmp_path):
    """The listener is a socket of the TD's network namespace, so sandboxd makes none unless
    the TD's ingress policy drops every flow started from the relay port (``serve`` reads the
    guard once): otherwise the variant handover is ``closed`` and no socket is made."""
    opener = Opener()
    problem = "table inet chutes_sandbox_relay is not loaded"
    h, _relay = await _variant(
        tmp_path, opener, label="relay/d1-unguarded", guard=problem
    )
    try:
        ((data, fds),) = await asyncio.to_thread(
            _exchange, h.runner.socket_path, [b'{"op":"handover"}']
        )
        reply = json.loads(data)
        assert reply["error_code"] == "closed" and problem in reply["message"]
        assert fds == [] and opener.asked == [] and h.guard_reads == [problem]
        assert not h.runner.listening and not h.runner.handed_over
    finally:
        await _stop(h)
    # A standard runner never reads it (it has no relay).
    plain = RunnerHarness(tmp_path / "standard")
    called = []

    async def guard():
        called.append(1)
        return None

    plain.runner._relay_guard = guard
    _short(plain)
    await plain.runner.serve()
    await _stop(plain)
    assert called == []


# --- its end ------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_listener_ends_at_the_runners_exit_for_every_holder(tmp_path):
    """``runner_exit`` shuts the listener down, which stops it for the runner's copy too, and
    closes sandboxd's; nothing listens on its address afterwards."""
    opener = Opener()
    h, _relay = await _variant(tmp_path, opener, label="relay/d1-exit")
    try:
        ((_data, fds),) = await asyncio.to_thread(
            _exchange, h.runner.socket_path, [b'{"op":"handover"}']
        )
        (fd,) = fds
        held = socket.socket(fileno=fd)  # the runner's copy, still open
        address = held.getsockname()
        _connect_from("127.0.0.4", address).close()  # it listens
        assert h.runner.listening
        await h.runner.record_exit("exited")
        assert not h.runner.listening and opener.made[0].fileno() == -1
        assert held.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 0
        with pytest.raises(ConnectionRefusedError):
            _connect_from("127.0.0.4", address)
        held.close()
        h.runner.close_listener()  # idempotent
    finally:
        await _stop(h)


# --- the write path -----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_descriptor_rides_the_first_byte_after_buffered_bytes_and_a_short_send():
    """``send_with_rights`` flushes what the transport holds first, passes the descriptor on the
    first byte of its data and sends what one ``sendmsg`` does not take through the transport:
    the peer reads every byte in order and the descriptor with the data's first byte."""
    ours, theirs = socket.socketpair()
    ours.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    theirs.setblocking(False)
    _reader, writer = await asyncio.open_connection(sock=ours)
    before, data = b"A" * 300_000, b"B" * 700_000 + b"\n"
    passed = runner_link.open_relay_listener("127.0.0.1", 0, mark=None)
    loop = asyncio.get_running_loop()
    got = bytearray()
    first_fd_at: list[int] = []
    fds: list[int] = []

    async def read_all() -> None:
        while len(got) < len(before) + len(data):
            try:
                chunk, ancillary, flags, _ = theirs.recvmsg(
                    65536, socket.CMSG_SPACE(4 * array.array("i").itemsize)
                )
            except BlockingIOError:
                await asyncio.sleep(0.001)
                continue
            assert not flags & socket.MSG_CTRUNC
            received = _fds(ancillary)
            if received:
                first_fd_at.append(len(got))
                fds.extend(received)
            got.extend(chunk)
            if received:
                # The call that brought the descriptor brought the data's first byte.
                assert len(got) > len(before) >= first_fd_at[0]

    reading = loop.create_task(read_all())
    try:
        writer.write(
            before
        )  # more than the socket takes at once: the transport buffers it
        await runner_link.send_with_rights(writer, data, passed.fileno())
        await asyncio.wait_for(reading, 30)
    finally:
        writer.close()
        theirs.close()
        passed.close()
    assert bytes(got) == before + data
    assert len(fds) == 1 and len(first_fd_at) == 1
    received = socket.socket(fileno=fds[0])
    assert received.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1
    received.close()

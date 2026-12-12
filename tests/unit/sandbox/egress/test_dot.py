"""The broker's DoT lookup (``dot.resolve``) asks the pinned resolvers in their order and asks the
next one as well when the ones asked so far have not answered within the hedge, so a stalled first
resolver no longer holds a lookup for its whole 5 s timeout.

The first tests run the real client (``client_context``, ``_ask``) against DoT servers on loopback
with a CA made per test; the others replace ``_ask`` to fix the order of outcomes."""

from __future__ import annotations

import asyncio
import ipaddress
import struct
import time
from datetime import datetime, timedelta, timezone

import pytest
from chutes_sandbox_egress import dns, dot
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

pytestmark = pytest.mark.asyncio

NAME = "203-0-113-25.sslip.io"


def _certificate(subject, issuer, public_key, signing_key, *, ca, san=None):
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if san is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        ).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    return builder.sign(signing_key, hashes.SHA256())


@pytest.fixture
def pki(tmp_path):
    """A CA (the client's trust anchor) and one server certificate per resolver name."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _certificate("w8 test ca", "w8 test ca", ca_key.public_key(), ca_key, ca=True)
    (tmp_path / "ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))

    def server(name):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = _certificate(
            name, "w8 test ca", key.public_key(), ca_key, ca=False, san=name
        )
        chain = tmp_path / f"{name}.crt"
        chain.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path = tmp_path / f"{name}.server-key"
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        context = dot.ssl.SSLContext(dot.ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain, key_path)
        return context

    return tmp_path / "ca.crt", server


def _answer(query: bytes, address: str) -> bytes:
    """The resolver's answer to ``query``: its id and question, one A record."""
    ident = struct.unpack_from("!H", query, 0)[0]
    record = struct.pack("!HHHIH", 0xC00C, dns.TYPE_A, dns.CLASS_IN, 60, 4)
    return (
        struct.pack("!6H", ident, 0x8180, 1, 1, 0, 0)
        + query[12:]
        + record
        + ipaddress.IPv4Address(address).packed
    )


class DotServer:
    """One DoT resolver on loopback: ``answer`` (every query, with ``address``), ``stall`` (the
    TLS handshake completes and the query is read, but nothing is answered) or ``silent`` (a TCP
    listener that never speaks TLS). It counts connections and notes when each one closed.
    """

    def __init__(self, mode, context, address="203.0.113.25"):
        self.mode = mode
        self.context = context
        self.address = address
        self.connections = 0
        self.queries = 0
        self.closed = 0
        self.server = None

    async def start(self, server_name):
        ssl_context = None if self.mode == "silent" else self.context(server_name)
        self.server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0, ssl=ssl_context
        )
        port = self.server.sockets[0].getsockname()[1]
        return {"address": "127.0.0.1", "port": port, "server_name": server_name}

    async def _handle(self, reader, writer):
        self.connections += 1
        try:
            if self.mode != "silent":
                size = struct.unpack("!H", await reader.readexactly(2))[0]
                query = await reader.readexactly(size)
                self.queries += 1
                if self.mode == "answer":
                    reply = _answer(query, self.address)
                    writer.write(struct.pack("!H", len(reply)) + reply)
                    await writer.drain()
            await reader.read()  # until the client closes
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self.closed += 1
            writer.close()

    async def stop(self):
        self.server.close()


async def _servers(pki, *modes):
    ca_path, context = pki
    servers = [DotServer(mode, context) for mode in modes]
    upstreams = [
        await server.start(f"dot{index}.w8.test")
        for index, server in enumerate(servers)
    ]
    return servers, upstreams, dot.client_context(ca_path)


async def _until(predicate, seconds=2.0):
    deadline = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < deadline
        await asyncio.sleep(0.01)


@pytest.mark.parametrize("stall", ["stall", "silent"])
async def test_a_first_resolver_that_stalls_is_overtaken_after_the_hedge(pki, stall):
    """The stall step: before the hedge the lookup waited out the first resolver's 5 s, then asked
    the second. Now the second is asked after the hedge and its answer is taken; the overtaken
    attempt is cancelled and its connection closed (``stall``: after the query; ``silent``: in
    the TLS handshake)."""
    servers, upstreams, context = await _servers(pki, stall, "answer")
    started = time.monotonic()
    addresses = await dot.resolve(NAME, upstreams, context, hedge_seconds=0.2)
    elapsed = time.monotonic() - started
    assert addresses == ["203.0.113.25"]
    assert 0.2 <= elapsed < 2.0 < dot.TIMEOUT_SECONDS
    assert [s.connections for s in servers] == [1, 1]
    assert servers[1].queries == 1
    await _until(lambda: servers[0].closed == 1)
    for server in servers:
        await server.stop()


async def test_a_first_resolver_that_answers_within_the_hedge_is_the_only_one_asked(
    pki,
):
    servers, upstreams, context = await _servers(pki, "answer", "answer")
    for _ in range(3):
        assert await dot.resolve(NAME, upstreams, context, hedge_seconds=1.0) == [
            "203.0.113.25"
        ]
    assert [s.connections for s in servers] == [3, 0]
    for server in servers:
        await server.stop()


async def test_the_default_hedge_is_well_inside_the_timeout(pki):
    servers, upstreams, context = await _servers(pki, "stall", "answer")
    assert 0 < dot.HEDGE_SECONDS < dot.TIMEOUT_SECONDS
    started = time.monotonic()
    assert await dot.resolve(NAME, upstreams, context) == ["203.0.113.25"]
    assert time.monotonic() - started < dot.HEDGE_SECONDS + 1.5
    for server in servers:
        await server.stop()


async def test_a_stalled_first_resolver_no_longer_holds_a_lookup_for_its_timeout(pki):
    """The start-time probe and the broker's lookups with their defaults: the first resolver
    stalls after the query, as the stalled resolver did; the lookup ends well inside the 5 s it took
    before.
    """
    ca_path, _ = pki
    servers, upstreams, _context = await _servers(pki, "stall", "answer")
    started = time.monotonic()
    await dot.probe(upstreams, ca_path)
    assert time.monotonic() - started < 2.0
    assert servers[1].queries == 1
    for server in servers:
        await server.stop()


async def test_a_resolver_outside_the_pinned_trust_anchor_is_never_taken(
    pki, tmp_path, monkeypatch
):
    """The hedge changes when the next resolver is asked, not which answers count: a second
    resolver whose certificate the measured CA bundle does not sign fails, and so does the
    lookup."""
    ca_path, context = pki
    monkeypatch.setattr(dot, "TIMEOUT_SECONDS", 1.0)  # the stalled resolver's own bound
    stalled = DotServer("stall", context)
    other_ca = ec.generate_private_key(ec.SECP256R1())
    rogue_key = ec.generate_private_key(ec.SECP256R1())
    rogue = _certificate(
        "dot1.w8.test",
        "other",
        rogue_key.public_key(),
        other_ca,
        ca=False,
        san="dot1.w8.test",
    )
    (tmp_path / "rogue.crt").write_bytes(rogue.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "rogue.server-key").write_bytes(
        rogue_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    def rogue_context(_name):
        server_context = dot.ssl.SSLContext(dot.ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(
            tmp_path / "rogue.crt", tmp_path / "rogue.server-key"
        )
        return server_context

    impostor = DotServer("answer", rogue_context)
    upstreams = [
        await stalled.start("dot0.w8.test"),
        await impostor.start("dot1.w8.test"),
    ]
    started = time.monotonic()
    with pytest.raises(dot.DotError) as caught:
        await dot.resolve(
            NAME, upstreams, dot.client_context(ca_path), hedge_seconds=0.1
        )
    assert impostor.queries == 0
    assert str(caught.value) == (
        "127.0.0.1: TimeoutError; 127.0.0.1: SSLCertVerificationError"
    )
    # the stalled first resolver keeps its own bound (TIMEOUT_SECONDS for its answer)
    assert time.monotonic() - started >= 0.9
    await stalled.stop()
    await impostor.stop()


# --- the order of outcomes, with ``_ask`` replaced --------------------------------------------


class Script:
    """``_ask`` replaced: each upstream's behaviour by its address, and what happened to it."""

    def __init__(self, **behaviour):
        self.behaviour = behaviour
        self.started: list[str] = []
        self.cancelled: list[str] = []
        self.release = asyncio.Event()

    async def ask(self, upstream, name, context):
        address = upstream["address"]
        self.started.append(address)
        kind, value = self.behaviour[address]
        try:
            if kind == "after":
                await asyncio.sleep(value[0])
                return value[1]
            if kind == "fail":
                raise value
            if kind == "on_release":
                await self.release.wait()
                return value
            await asyncio.Event().wait()  # "stall": until cancelled
        except asyncio.CancelledError:
            self.cancelled.append(address)
            raise


UPSTREAMS = [
    {"address": "a", "port": 853, "server_name": "a.test"},
    {"address": "b", "port": 853, "server_name": "b.test"},
    {"address": "c", "port": 853, "server_name": "c.test"},
]


async def _resolve(monkeypatch, script, upstreams=UPSTREAMS, hedge=10.0):
    monkeypatch.setattr(dot, "_ask", script.ask)
    return await dot.resolve(NAME, upstreams, None, hedge_seconds=hedge)


async def test_a_failure_asks_the_next_resolver_at_once(monkeypatch):
    script = Script(a=("fail", ConnectionRefusedError()), b=("after", (0, ["1.1.1.1"])))
    started = time.monotonic()
    assert await _resolve(monkeypatch, script, UPSTREAMS[:2]) == ["1.1.1.1"]
    assert time.monotonic() - started < 1.0  # not the 10 s hedge
    assert script.started == ["a", "b"]


async def test_an_answer_without_an_a_record_asks_the_next_resolver_at_once(
    monkeypatch,
):
    script = Script(a=("after", (0, [])), b=("after", (0, ["1.1.1.1"])))
    started = time.monotonic()
    assert await _resolve(monkeypatch, script, UPSTREAMS[:2]) == ["1.1.1.1"]
    assert time.monotonic() - started < 1.0


async def test_a_failure_while_an_earlier_resolver_stalls_asks_the_next_at_once(
    monkeypatch,
):
    script = Script(
        a=("stall", None),
        b=("fail", asyncio.TimeoutError()),
        c=("after", (0, ["8.8.8.8"])),
    )
    monkeypatch.setattr(dot, "_ask", script.ask)
    started = time.monotonic()
    task = asyncio.ensure_future(dot.resolve(NAME, UPSTREAMS, None, hedge_seconds=0.5))
    assert await task == ["8.8.8.8"]
    # a stalls; b is asked at the hedge and fails; c is asked at once, not a hedge later
    assert 0.5 <= time.monotonic() - started < 0.9
    assert script.started == ["a", "b", "c"]
    assert script.cancelled == ["a"]


async def test_every_resolver_failing_is_a_dot_error_naming_each_in_their_order(
    monkeypatch,
):
    script = Script(
        a=("after", (0.3, [])),
        b=("fail", ssl_error()),
    )
    with pytest.raises(dot.DotError) as caught:
        await _resolve(monkeypatch, script, UPSTREAMS[:2], hedge=0.1)
    # b failed first; the message keeps the resolvers' order
    assert str(caught.value) == "a: no A record; b: SSLError"


def ssl_error():
    return dot.ssl.SSLError("handshake")


async def test_no_resolver_is_a_dot_error(monkeypatch):
    with pytest.raises(dot.DotError, match="no resolver"):
        await _resolve(monkeypatch, Script(), [])


async def test_the_overtaken_attempt_is_cancelled_once_an_answer_is_taken(monkeypatch):
    script = Script(a=("stall", None), b=("after", (0, ["8.8.8.8"])), c=("stall", None))
    assert await _resolve(monkeypatch, script, hedge=0.05) == ["8.8.8.8"]
    assert script.started == ["a", "b"]  # c is never asked
    assert script.cancelled == ["a"]


async def test_the_earlier_resolvers_answer_wins_when_two_arrive_together(monkeypatch):
    script = Script(a=("on_release", ["1.1.1.1"]), b=("on_release", ["8.8.8.8"]))
    monkeypatch.setattr(dot, "_ask", script.ask)
    task = asyncio.ensure_future(
        dot.resolve(NAME, UPSTREAMS[:2], None, hedge_seconds=0.05)
    )
    await _until(lambda: script.started == ["a", "b"])
    script.release.set()
    assert await task == ["1.1.1.1"]


async def test_a_single_resolver_is_waited_for_past_the_hedge(monkeypatch):
    script = Script(a=("after", (0.3, ["1.1.1.1"])))
    assert await _resolve(monkeypatch, script, UPSTREAMS[:1], hedge=0.05) == ["1.1.1.1"]


async def test_once_every_resolver_is_asked_the_first_answer_is_waited_for(monkeypatch):
    script = Script(a=("after", (0.4, ["1.1.1.1"])), b=("after", (0.4, ["8.8.8.8"])))
    assert await _resolve(monkeypatch, script, UPSTREAMS[:2], hedge=0.05) == ["1.1.1.1"]
    assert script.started == ["a", "b"]


async def test_cancelling_the_lookup_cancels_every_attempt(monkeypatch):
    script = Script(a=("stall", None), b=("stall", None))
    monkeypatch.setattr(dot, "_ask", script.ask)
    task = asyncio.ensure_future(
        dot.resolve(NAME, UPSTREAMS[:2], None, hedge_seconds=0.05)
    )
    await _until(lambda: script.started == ["a", "b"])
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert sorted(script.cancelled) == ["a", "b"]


async def test_an_unexpected_error_still_propagates_and_cancels_the_rest(monkeypatch):
    script = Script(a=("stall", None), b=("fail", RuntimeError("bug")))
    with pytest.raises(RuntimeError, match="bug"):
        await _resolve(monkeypatch, script, UPSTREAMS[:2], hedge=0.05)
    assert script.cancelled == ["a"]

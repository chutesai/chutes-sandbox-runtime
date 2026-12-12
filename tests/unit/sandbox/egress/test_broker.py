"""The broker: each denial reason, and no upstream connect before sandboxd's acknowledgement;
asyncio over real loopback sockets with an injected SO_ORIGINAL_DST source."""

from __future__ import annotations

import asyncio
import json
import ssl
from pathlib import Path

import pytest
from chutes_sandbox_egress.broker import Broker
from chutes_sandbox_egress.policy import Policy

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

pytestmark = pytest.mark.asyncio


def client_hello(server_name: str) -> bytes:
    """A real ClientHello from the ssl module (MemoryBIO), carrying ``server_name``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


class StubLink:
    def __init__(self, result="ok", gate: asyncio.Event | None = None):
        self.result = result
        self.gate = gate
        self.admitted = []
        self.ended = []
        self.events = []

    async def admit(self, conn):
        self.events.append("admit")
        if self.gate is not None:
            await self.gate.wait()
        self.admitted.append(conn)
        self.events.append("ack")
        return {"result": self.result, "seq": 10}

    async def end(self, conn_id, up, down, outcome):
        self.ended.append((conn_id, up, down, outcome))
        return 20

    async def health(self):
        return 1


async def _run(broker: Broker, payload: bytes, *, wait=0.5):
    server = await asyncio.start_server(broker.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    if payload:
        writer.write(payload)
        await writer.drain()
    try:
        data = await asyncio.wait_for(reader.read(1024), wait)
    except (asyncio.TimeoutError, ConnectionError):
        data = b""
    writer.close()
    server.close()
    return data


def _setup(link, *, resolve=None, dst_port=443, dst=None, connect=None, **kwargs):
    policy = Policy(PLATFORM)
    policy.load_plan(PLAN)
    policy.apply("agent", 1)
    kind, address = policy.dns("pypi.org", 1)
    assert kind == "a"

    async def default_resolve(name):
        return ["151.101.0.223"]

    connects = []

    async def default_connect(host, port, buffer):
        connects.append((host, port))
        raise OSError("no upstream in this test")

    broker = Broker(
        policy,
        link,
        resolve or default_resolve,
        original_dst=lambda sock: dst or (address, dst_port),
        connect=connect or default_connect,
        peek_seconds=0.2,
        **kwargs,
    )
    return broker, policy, connects


def _denials(policy):
    return [(d["reason"], d["dest"], d["port"]) for d in policy.summary()["denied"]]


async def test_a_destination_that_is_not_a_bound_synthetic_address_is_ip_destination():
    link = StubLink()
    broker, policy, connects = _setup(link, dst=("93.184.216.34", 443))
    await _run(broker, client_hello("pypi.org"))
    assert _denials(policy) == [("ip_destination", "93.184.216.34", 443)]
    assert link.admitted == [] and connects == []


async def test_no_authority_is_authority_required():
    link = StubLink()
    broker, policy, _ = _setup(link)
    await _run(broker, b"SSH-2.0-OpenSSH_9.6\r\n")
    await _run(broker, b"")  # a server-speaks-first client waits out the peek
    assert _denials(policy) == [("authority_required", "pypi.org", 443)]
    assert policy.summary()["denied"][0]["count"] == 2


async def test_an_sni_that_differs_from_the_binding_is_authority_mismatch():
    link = StubLink()
    broker, policy, _ = _setup(link)
    await _run(broker, client_hello("evil.org"))
    assert _denials(policy) == [("authority_mismatch", "pypi.org", 443)]


async def test_an_http_host_that_differs_is_authority_mismatch():
    link = StubLink()
    broker, policy, _ = _setup(link)
    await _run(broker, b"GET / HTTP/1.1\r\nHost: evil.org\r\n\r\n")
    assert _denials(policy) == [("authority_mismatch", "pypi.org", 443)]


async def test_an_unlisted_port_is_not_allowed_with_the_port():
    link = StubLink()
    broker, policy, _ = _setup(link, dst_port=80)
    await _run(broker, b"GET / HTTP/1.1\r\nHost: pypi.org\r\n\r\n")
    assert _denials(policy) == [("not_allowed", "pypi.org", 80)]


async def test_a_non_public_resolved_address_is_refused():
    async def private(name):
        return ["151.101.0.223", "10.96.0.10"]

    link = StubLink()
    broker, policy, _ = _setup(link, resolve=private)
    await _run(broker, client_hello("pypi.org"))
    assert _denials(policy) == [("non_public_address", "pypi.org", 443)]
    assert link.admitted == []


async def test_the_connection_bound_is_limit():
    link = StubLink()
    broker, policy, _ = _setup(link, max_connections=0)
    await _run(broker, client_hello("pypi.org"))
    assert _denials(policy) == [("limit", "pypi.org", 443)]


async def test_a_dot_failure_is_counted_in_health_not_as_a_denial():
    from chutes_sandbox_egress.dot import DotError

    async def failing(name):
        raise DotError("no resolver")

    link = StubLink()
    broker, policy, _ = _setup(link, resolve=failing)
    await _run(broker, client_hello("pypi.org"))
    assert policy.dot_failures == 1 and policy.denied_total == 0


async def test_no_upstream_connect_before_the_acknowledgement():
    gate = asyncio.Event()
    link = StubLink(gate=gate)
    broker, policy, connects = _setup(link)
    task = asyncio.ensure_future(_run(broker, client_hello("pypi.org"), wait=1))
    for _ in range(50):
        await asyncio.sleep(0.01)
        if link.events:
            break
    assert link.events == ["admit"] and connects == []
    gate.set()
    await task
    assert link.events == ["admit", "ack"] and connects == [("151.101.0.223", 443)]
    assert link.ended[0][3] == "error"
    assert link.admitted[0]["authority"] == "pypi.org"
    assert link.admitted[0]["dialled_address"] == "151.101.0.223"


async def test_a_denied_admission_from_sandboxd_closes_the_connection():
    link = StubLink(result="deny")
    broker, policy, connects = _setup(link)
    await _run(broker, client_hello("pypi.org"))
    assert connects == [] and _denials(policy) == [("not_allowed", "pypi.org", 443)]


async def test_a_connect_or_absolute_target_naming_another_host_is_refused():
    """The request target of a CONNECT or absolute-form request must name the bound host, as its
    Host header does."""
    from chutes_sandbox_egress import peek

    for head in (
        b"CONNECT evil.org:443 HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
        b"GET http://evil.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
        b"GET https://user@evil.org:8443/x HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
    ):
        with pytest.raises(peek.PeekError):
            peek.authority(head)
        link = StubLink()
        broker, policy, _ = _setup(link)
        await _run(broker, head)
        assert _denials(policy) == [("authority_required", "pypi.org", 443)]
        assert link.admitted == []
    for head in (
        b"CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n",
        b"GET http://PyPI.org/simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
        b"GET /simple/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n",
    ):
        assert peek.authority(head) == ("host", "pypi.org")


async def test_a_failed_upstream_dial_closes_the_client_before_freeing_its_slot():
    """A refused dial ends ``error`` and the client socket is closed, so failed dials never
    accumulate open sockets beyond the limit."""
    link = StubLink()
    broker, policy, connects = _setup(link, max_connections=1)
    accepted = []

    async def handle(reader, writer):
        accepted.append(writer)
        await broker.handle(reader, writer)

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    clients = []
    try:
        for _ in range(3):
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            clients.append(writer)
            writer.write(client_hello("pypi.org"))
            await writer.drain()
            try:
                data = await asyncio.wait_for(reader.read(1024), 2)
            except ConnectionError:
                data = b""
            assert data == b""  # EOF or RST, never a socket left open
        assert len(connects) == 3 and [end[3] for end in link.ended] == ["error"] * 3
        assert broker.active == 0
        assert len(accepted) == 3 and all(w.is_closing() for w in accepted)
        assert ("limit", "pypi.org", 443) not in _denials(policy)
    finally:
        for writer in clients:
            writer.close()
        server.close()


async def test_a_refused_connection_is_reset_once_its_report_is_in_the_kernel_or_at_the_loss():
    """A refused connection waits for its report to be in the kernel and is then
    reset; when the link is lost first (``flushed`` False) it is reset at once, as every
    connection is at a link loss. A connection to port 0 is reset with no report at all.
    """

    class Reporter:
        def __init__(self):
            self.reports = []
            self.release = asyncio.Event()
            self.outcome = True

        def report_denial(self, revision, reason, dest, port):
            self.reports.append((reason, dest, port))
            return True

        def backlog(self):
            return 0 if self.release.is_set() else 1

        async def flushed(self):
            await self.release.wait()
            return self.outcome

    for outcome in (True, False):
        link = StubLink()
        broker, policy, _ = _setup(link, dst=("93.184.216.34", 443))
        policy.reporter = reporter = Reporter()
        reporter.outcome = outcome
        server = await asyncio.start_server(broker.handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        read = asyncio.ensure_future(reader.read(1024))
        await asyncio.sleep(0.1)
        assert reporter.reports == [("ip_destination", "93.184.216.34", 443)]
        assert not read.done()  # held until the report is in the kernel
        reporter.release.set()
        try:
            assert await asyncio.wait_for(read, 2) == b""
        except ConnectionResetError:
            pass  # reset
        writer.close()
        server.close()

    link = StubLink()
    broker, policy, _ = _setup(link, dst=("93.184.216.34", 0))
    policy.reporter = reporter = Reporter()
    await _run(broker, b"")
    assert reporter.reports == [] and _denials(policy) == []

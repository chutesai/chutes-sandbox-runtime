"""The API relay. In role ``runner`` only, the egress service relays ``127.0.0.1:15002`` to exactly
the session's ``egress.api_endpoint``, each connection recorded ``egress_accept {conn_id, route:
"api", dest, phase}`` before any byte; any other destination is denied and counted; a console TD has
no relay socket; the broker's refusals are unchanged. asyncio over real loopback sockets with an
injected SO_ORIGINAL_DST source; the end-to-end cases run sandboxd's EgressLink against the egress
service's link, broker and relay over a real Unix socket and check every transcript with
``check_bundle_v2``.
"""

from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_egress import __main__ as egress_main
from chutes_sandbox_egress.broker import Broker
from chutes_sandbox_egress.link import SandboxdLink, api_endpoint_of
from chutes_sandbox_egress.policy import Policy
from chutes_sandbox_egress.relay import Relay
from chutes_sandboxd.egress_link import EgressLink

from ..sandboxd.harness import Harness, RunnerHarness, records
from .test_broker import StubLink, client_hello

REPO = Path(__file__).resolve().parents[4]
PLATFORM = json.loads(
    (REPO / "tests/fixtures/sandbox_egress_plan_v1.json").read_text()
)["platform_endpoints"]
RUNNER_PLAN = {
    "schema": "chutes.sandbox-egress-plan.v1",
    "setup": None,
    "agent": {"allow": [{"host": "llm.chutes.ai", "ports": [443]}]},
    "grading": None,
}
ENDPOINT = {"address": "198.51.100.10", "port": 9443}

pytestmark = pytest.mark.asyncio


async def _until(predicate, timeout=3.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the condition never held")


async def _echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(b"echo:" + data)
            await writer.drain()
    except ConnectionError:
        pass


def _denials(policy):
    return [
        (d["reason"], d["dest"], d["port"], d["count"])
        for d in policy.summary()["denied"]
    ]


async def _refused(reader) -> bool:
    try:
        return await asyncio.wait_for(reader.read(5), 3) == b""
    except ConnectionResetError:
        return True


class Unit:
    """The relay over a stub sandboxd link, an echo upstream and an injected destination."""

    async def start(self, link, *, dst=(ENDPOINT["address"], ENDPOINT["port"])):
        self.link = link
        self.link.api_endpoint = dict(ENDPOINT)  # what a runner TD's init names
        self.policy = Policy(PLATFORM)
        self.policy.load_plan(RUNNER_PLAN)
        self.policy.apply("agent", 1)
        self.connects: list = []
        self.upstream = await asyncio.start_server(_echo, "127.0.0.1", 0)
        port = self.upstream.sockets[0].getsockname()[1]

        async def connect(host, dial_port, buffer):
            self.connects.append((host, dial_port, list(link.events)))
            return await asyncio.open_connection("127.0.0.1", port)

        async def resolve(name):
            raise AssertionError("the relay never resolves a name")

        self.broker = Broker(self.policy, link, resolve, connect=connect)
        self.dst = dst
        self.relay = Relay(self.broker, original_dst=lambda sock: self.dst)
        self.server = await asyncio.start_server(self.relay.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def open(self):
        return await asyncio.open_connection("127.0.0.1", self.port)

    async def stop(self):
        self.server.close()
        self.upstream.close()


def _stub(**kwargs) -> StubLink:
    link = StubLink(**kwargs)
    link.api_endpoint = None
    return link


# the relay itself -----------------------------------------------------------------------------


async def test_the_endpoint_connects_only_after_sandboxd_acknowledges_the_accept():
    gate = asyncio.Event()
    unit = await Unit().start(_stub(gate=gate))
    reader, writer = await unit.open()
    writer.write(b"\x16\x03\x01hello")  # bytes only: TLS is end to end
    await writer.drain()
    await _until(lambda: unit.link.events == ["admit"])
    await asyncio.sleep(0.05)
    assert unit.connects == []  # nothing is dialled before the acknowledgement
    gate.set()
    reply = await asyncio.wait_for(reader.read(5), 3)
    assert reply == b"echo:"
    assert unit.link.admitted == [
        {
            "conn_id": 1,
            "route": "api",
            "dest": "198.51.100.10:9443",
            "phase": "agent",
            "revision": 1,
        }
    ]
    assert unit.connects == [("198.51.100.10", 9443, ["admit", "ack"])]
    writer.close()
    await _until(lambda: unit.link.ended)
    conn_id, up, down, outcome = unit.link.ended[0]
    assert (conn_id, outcome) == (1, "closed") and up == 8 and down > 0
    summary = unit.policy.summary()
    assert summary["accepted"] == 1 and summary["denied_total"] == 0
    await unit.stop()


@pytest.mark.parametrize(
    "dst",
    [
        ("198.51.100.11", 9443),  # another address, the endpoint's port
        ("198.51.100.10", 9444),  # the endpoint's address, another port
        ("198.51.100.20", 5002),  # another address, a mirror's port
        ("127.0.0.1", 15002),  # the relay socket itself, not DNAT'd
    ],
)
async def test_any_other_destination_is_denied_and_counted(dst):
    unit = await Unit().start(_stub(), dst=dst)
    reader, writer = await unit.open()
    writer.write(b"x")
    assert await _refused(reader)
    assert unit.link.admitted == [] and unit.connects == []
    assert _denials(unit.policy) == [("ip_destination", dst[0], dst[1], 1)]
    assert unit.policy.summary()["accepted"] == 0
    writer.close()
    await unit.stop()


async def test_a_relay_without_an_endpoint_denies_every_connection():
    """A socket passed to a service whose init named no endpoint (any role but runner)."""
    unit = await Unit().start(_stub())
    unit.link.api_endpoint = None
    reader, writer = await unit.open()
    assert await _refused(reader)
    assert unit.link.admitted == [] and unit.connects == []
    assert _denials(unit.policy) == [("ip_destination", "198.51.100.10", 9443, 1)]
    writer.close()
    await unit.stop()


async def test_a_fenced_relay_admits_nothing():
    unit = await Unit().start(_stub())
    unit.policy.fence()
    reader, writer = await unit.open()
    assert await _refused(reader)
    assert unit.link.admitted == [] and unit.connects == []
    assert _denials(unit.policy) == [("not_allowed", "198.51.100.10", 9443, 1)]
    writer.close()
    await unit.stop()


async def test_a_sandboxd_denial_is_counted_and_nothing_is_dialled():
    unit = await Unit().start(_stub(result="deny"))
    reader, writer = await unit.open()
    assert await _refused(reader)
    assert len(unit.link.admitted) == 1 and unit.connects == []
    assert _denials(unit.policy) == [("not_allowed", "198.51.100.10", 9443, 1)]
    writer.close()
    await unit.stop()


async def test_relay_and_broker_share_connection_ids_and_the_bound():
    unit = await Unit().start(_stub())
    assert unit.broker.next_conn_id() == 1
    reader, writer = await unit.open()
    writer.write(b"x")
    assert await asyncio.wait_for(reader.read(5), 3) == b"echo:"
    assert unit.link.admitted[0]["conn_id"] == 2
    assert unit.broker.active == 1 and list(unit.broker.conns) == [2]
    cuts = await unit.broker.cut_all()
    assert cuts == [{"conn_id": 2, "seq": 20}]
    unit.broker.max_connections = 0
    reader2, writer2 = await unit.open()
    assert await _refused(reader2)
    assert ("limit", "198.51.100.10", 9443, 1) in _denials(unit.policy)
    writer.close()
    writer2.close()
    await unit.stop()


async def test_the_broker_still_refuses_the_api_endpoint_and_platform_names():
    """No exception in the broker: the endpoint is reached only through the relay's DNAT."""
    link = _stub()
    policy = Policy(PLATFORM)
    policy.load_plan(RUNNER_PLAN)
    policy.apply("agent", 1)

    async def resolve(name):
        return ["203.0.113.7"]

    broker = Broker(
        policy, link, resolve, original_dst=lambda sock: ("198.51.100.10", 9443)
    )
    server = await asyncio.start_server(broker.handle, "127.0.0.1", 0)
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", server.sockets[0].getsockname()[1]
    )
    writer.write(client_hello("llm.chutes.ai"))
    assert await _refused(reader)
    assert link.admitted == []
    assert ("ip_destination", "198.51.100.10", 9443, 1) in _denials(policy)
    name = PLATFORM["names"][0]
    assert policy.dns(name, 1) == ("refused", "platform_endpoint")
    writer.close()
    server.close()


# the passed sockets: a relay socket only in a runner TD ------------------------------------------


class FakeSocket:
    def __init__(self, address, kind=socket.SOCK_STREAM):
        self.address = address
        self.type = kind

    def getsockname(self):
        return self.address


def _console_sockets():
    return [
        FakeSocket(("127.0.0.53", 53), socket.SOCK_DGRAM),
        FakeSocket(("127.0.0.53", 53)),
        FakeSocket(("127.0.0.1", 15001)),
    ]


async def test_a_console_td_passes_no_relay_socket_and_gets_no_relay():
    roles = egress_main.classify(_console_sockets())
    assert set(roles) == {"dns_udp", "dns_tcp", "broker"}


async def test_a_runner_td_passes_the_relay_socket_as_the_fourth():
    relay = FakeSocket(("127.0.0.1", 15002))
    roles = egress_main.classify(_console_sockets() + [relay])
    assert roles["relay"] is relay


@pytest.mark.parametrize(
    "sockets",
    [
        _console_sockets()[:2],  # no broker
        _console_sockets() + [FakeSocket(("127.0.0.1", 15003))],  # an unknown socket
        _console_sockets() + [FakeSocket(("127.0.0.1", 15002), socket.SOCK_DGRAM)],
        _console_sockets() + [FakeSocket(("127.0.0.1", 15001))],  # the broker twice
    ],
)
async def test_any_other_socket_set_refuses_the_start(sockets):
    with pytest.raises(RuntimeError):
        egress_main.classify(sockets)


async def test_the_init_names_an_endpoint_only_when_valid():
    assert api_endpoint_of({"type": "init"}) is None
    assert api_endpoint_of({"api_endpoint": dict(ENDPOINT)}) == ENDPOINT
    assert api_endpoint_of({"api_endpoint": {"address": "x", "port": 1}}) is None
    assert api_endpoint_of({"api_endpoint": {"address": "1.2.3.4", "port": 0}}) is None


# end to end: sandboxd's EgressLink, the egress service's link, broker and relay ----------------


class Stack:
    async def start(self, tmp_path, harness):
        self.h = harness
        socket_path = tmp_path / "egress" / "egress.sock"

        async def stop_units(grace=None):
            return True

        self.sandboxd_link = EgressLink(
            self.h.daemon, socket_path, peer_ok=lambda w: True, stop_units=stop_units
        )
        self.h.daemon.link = self.sandboxd_link
        await self.sandboxd_link.serve()
        await self.h.daemon.open()
        self.policy = Policy(PLATFORM)
        self.egress = SandboxdLink(socket_path, self.policy)
        self.events: list[str] = []
        self.upstream = await asyncio.start_server(_echo, "127.0.0.1", 0)
        port = self.upstream.sockets[0].getsockname()[1]

        async def connect(host, dial_port, buffer):
            self.events.append(f"connect:{host}:{dial_port}:{len(records(self.h))}")
            return await asyncio.open_connection("127.0.0.1", port)

        async def resolve(name):
            return ["203.0.113.7"]

        self.broker = Broker(self.policy, self.egress, resolve, connect=connect)
        self.destination = (ENDPOINT["address"], ENDPOINT["port"])
        self.relay = Relay(self.broker, original_dst=lambda sock: self.destination)
        self.server = await asyncio.start_server(self.relay.handle, "127.0.0.1", 0)
        await self.egress.start()
        await _until(lambda: self.policy.plan is not None)
        return self

    async def open(self):
        port = self.server.sockets[0].getsockname()[1]
        return await asyncio.open_connection("127.0.0.1", port)

    async def stop(self):
        self.server.close()
        self.upstream.close()


async def test_a_runner_td_records_each_relay_connection_before_any_byte(tmp_path):
    h = RunnerHarness(tmp_path, link=None)
    stack = await Stack().start(tmp_path, h)
    assert stack.egress.api_endpoint == h.session["egress"]["api_endpoint"]
    await h.begin()
    await _until(lambda: stack.policy.phase == "agent")
    reader, writer = await stack.open()
    writer.write(b"\x16\x03\x01claim")
    assert await asyncio.wait_for(reader.read(5), 3) == b"echo:"
    accept = next(r for r in records(h) if r["op"] == "egress_accept")
    assert accept["observer"] == "egress"
    assert accept["data"] == {
        "conn_id": 1,
        "route": "api",
        "dest": "198.51.100.10:9443",
        "phase": "agent",
    }
    assert stack.events == [f"connect:198.51.100.10:9443:{accept['seq'] + 1}"]
    writer.close()
    await _until(lambda: any(r["op"] == "egress_end" for r in records(h)))
    end = next(r for r in records(h) if r["op"] == "egress_end")
    assert end["data"]["conn_id"] == 1 and end["data"]["outcome"] == "closed"
    # Another destination reaching the relay is denied and lands in the signed summary.
    stack.destination = ("198.51.100.11", 9443)
    reader2, writer2 = await stack.open()
    assert await _refused(reader2)
    writer2.close()
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "service",
            "reason": "deleted",
        }
    )
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["observer"] == "egress"
    assert summary["data"]["accepted"] == 1 and summary["data"]["denied"] == [
        {"reason": "ip_destination", "dest": "198.51.100.11", "port": 9443, "count": 1}
    ]
    assert len([r for r in records(h) if r["op"] == "egress_accept"]) == 1
    result = h.check_v2()
    assert result["state"] == "complete", result
    await stack.stop()


async def test_sandboxd_records_a_relay_admission_only_to_its_own_endpoint(tmp_path):
    h = RunnerHarness(tmp_path, link=None)
    stack = await Stack().start(tmp_path, h)
    await h.begin()
    await _until(lambda: stack.policy.phase == "agent")
    before = len(records(h))
    for dest in ("198.51.100.11:9443", "198.51.100.10:9444"):
        reply = await stack.egress.admit(
            {
                "conn_id": 9,
                "route": "api",
                "dest": dest,
                "phase": "agent",
                "revision": 1,
            }
        )
        assert reply["result"] == "deny"
    reply = await stack.egress.admit(
        {
            "conn_id": 9,
            "route": "other",
            "dest": "198.51.100.10:9443",
            "phase": "agent",
            "revision": 1,
        }
    )
    assert reply["result"] == "deny"
    assert len(records(h)) == before
    await stack.stop()


async def test_a_sandbox_role_has_no_endpoint_and_records_no_relay_admission(tmp_path):
    h = Harness(tmp_path, link=None, plan="graded")
    stack = await Stack().start(tmp_path, h)
    assert stack.egress.api_endpoint is None
    await h.begin()
    await _until(lambda: stack.policy.phase != "bootstrap")
    before = len(records(h))
    reply = await stack.egress.admit(
        {
            "conn_id": 9,
            "route": "api",
            "dest": "198.51.100.10:9443",
            "phase": stack.policy.phase,
            "revision": 1,
        }
    )
    assert reply["result"] == "deny"
    # The relay, were its socket ever passed, denies every connection: no endpoint.
    reader, writer = await stack.open()
    assert await _refused(reader)
    writer.close()
    assert len(records(h)) == before
    assert not any("route" in r["data"] for r in records(h))
    await stack.stop()


async def test_a_relay_record_to_another_endpoint_never_validates(tmp_path):
    """The sequencer validates egress records in full: sandboxd cannot sign a relay
    record naming another destination even if its own check were bypassed."""
    h = RunnerHarness(tmp_path)
    await h.begin()
    before = len(records(h))
    from chutes_sandboxd.sequencer import TranscriptUnavailable

    with pytest.raises(TranscriptUnavailable):
        async with h.daemon.sequencer.lock:
            h.daemon.sequencer.append_locked(
                "egress_accept",
                "accept",
                {
                    "conn_id": 1,
                    "route": "api",
                    "dest": "198.51.100.10:9444",
                    "phase": "agent",
                },
                observer="egress",
            )
    assert len(records(h)) == before
    assert ss.api_endpoint_dest(h.session["egress"]["api_endpoint"]) == (
        "198.51.100.10:9443"
    )

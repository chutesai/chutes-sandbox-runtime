"""The resolver: DNS allowed, refused (counted per reason), the 4096-name bound, AAAA and other
types, the reason order; over real UDP and TCP loopback sockets."""

from __future__ import annotations

import asyncio
import json
import socket
import struct
from pathlib import Path

import pytest
from chutes_sandbox_egress import dns
from chutes_sandbox_egress import policy as policy_module
from chutes_sandbox_egress import resolver
from chutes_sandbox_egress.policy import Policy

REPO = Path(__file__).resolve().parents[4]
VECTORS = json.loads((REPO / "tests/fixtures/sandbox_egress_plan_v1.json").read_text())
PLATFORM = VECTORS["platform_endpoints"]
PLAN = {
    "schema": "chutes.sandbox-egress-plan.v1",
    "setup": None,
    "agent": {
        "allow": [{"host": "pypi.org", "ports": [443]}, {"host": "*.example.com"}]
    },
    "grading": None,
}
PUBLIC = {**PLAN, "agent": {"allow": [{"host": "*", "ports": [80, 443]}]}}


def _policy(plan=PLAN, phase="agent") -> Policy:
    policy = Policy(PLATFORM)
    assert policy.load_plan(plan)
    policy.apply(phase, 1)
    return policy


def _ask(policy, name, qtype=dns.TYPE_A):
    reply = resolver.respond(policy, dns.build_query(name, qtype, ident=7))
    flags = struct.unpack_from("!H", reply, 2)[0]
    return flags & 0xF, reply


def test_an_allowed_name_gets_a_synthetic_address_kept_for_life():
    policy = _policy()
    rcode, reply = _ask(policy, "pypi.org")
    assert rcode == dns.RCODE_NOERROR
    (address,) = dns.parse_a_answers(reply, 7)
    assert address.startswith("198.18.") or address.startswith("198.19.")
    assert dns.parse_a_answers(_ask(policy, "PyPI.org")[1], 7) == [
        address
    ]  # case echoed
    assert policy.name_for(address) == "pypi.org"
    assert policy.denied_total == 0


@pytest.mark.parametrize("qtype", [dns.TYPE_AAAA, 65, 15, 16])
def test_other_types_for_an_allowed_name_are_empty_and_not_counted(qtype):
    policy = _policy()
    rcode, reply = _ask(policy, "pypi.org", qtype)
    assert rcode == dns.RCODE_NOERROR
    assert struct.unpack_from("!H", reply, 6)[0] == 0
    assert policy.denied_total == 0


def test_a_refused_name_is_refused_for_every_type_and_counted_once_per_query():
    policy = _policy()
    for qtype in (dns.TYPE_A, dns.TYPE_AAAA, 65):
        assert _ask(policy, "evil.org", qtype)[0] == dns.RCODE_REFUSED
    summary = policy.summary()
    assert summary["denied_total"] == 3
    assert summary["denied"] == [
        {"reason": "not_allowed", "dest": "evil.org", "port": None, "count": 3}
    ]


@pytest.mark.parametrize(
    "name",
    [
        "metadata.google.internal",
        "sandbox-api",
        "93-184-216-34.sslip.example",
        "sandbox-api.zone-a.c.example-project.internal",
    ],
)
def test_platform_names_are_refused_first_even_under_star(name):
    policy = _policy(PUBLIC)
    assert _ask(policy, name)[0] == dns.RCODE_REFUSED
    assert policy.summary()["denied"][0]["reason"] == "platform_endpoint"
    assert policy.summary()["denied"][0]["port"] is None


def test_star_reaches_any_public_name():
    policy = _policy(PUBLIC)
    assert _ask(policy, "random-host.example.net")[0] == dns.RCODE_NOERROR


def test_bootstrap_and_closed_refuse_everything():
    for phase in ("bootstrap", "closed"):
        policy = _policy(phase=phase)
        assert _ask(policy, "pypi.org")[0] == dns.RCODE_REFUSED
        assert policy.summary()["denied"][0]["reason"] == "not_allowed"


def test_the_4096_name_bound_refuses_with_limit(monkeypatch):
    monkeypatch.setattr(policy_module, "NAME_TABLE_MAX", 3)
    policy = _policy(PUBLIC)
    for index in range(3):
        assert _ask(policy, f"h{index}.example.org")[0] == dns.RCODE_NOERROR
    assert _ask(policy, "h3.example.org")[0] == dns.RCODE_REFUSED
    assert _ask(policy, "h0.example.org")[0] == dns.RCODE_NOERROR  # bound names stay
    assert policy.summary()["denied"] == [
        {"reason": "limit", "dest": "h3.example.org", "port": None, "count": 1}
    ]
    assert policy_module.SYNTHETIC_RANGE.with_prefixlen == "198.18.0.0/15"


def test_the_summary_keeps_the_first_256_distinct_denials():
    policy = _policy()
    for index in range(300):
        _ask(policy, f"d{index}.evil.org")
    summary = policy.summary()
    assert len(summary["denied"]) == 256 and summary["denied_total"] == 300


def test_malformed_queries_get_formerr_or_nothing():
    policy = _policy()
    assert resolver.respond(policy, b"\x00") is None
    reply = resolver.respond(policy, b"\x00\x07\x01\x00\x00\x02" + b"\x00" * 6)
    assert (
        reply is not None
        and struct.unpack_from("!H", reply, 2)[0] & 0xF == dns.RCODE_FORMERR
    )
    assert policy.denied_total == 0


@pytest.mark.asyncio
async def test_udp_and_tcp_round_trips_on_loopback():
    policy = _policy()
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: resolver.UdpResolver(policy), local_addr=("127.0.0.1", 0)
    )
    udp_port = transport.get_extra_info("sockname")[1]
    server = await asyncio.start_server(
        lambda r, w: resolver.tcp_resolver(policy, r, w), "127.0.0.1", 0
    )
    tcp_port = server.sockets[0].getsockname()[1]
    try:
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.setblocking(False)
        await loop.sock_sendto(
            client, dns.build_query("pypi.org", ident=9), ("127.0.0.1", udp_port)
        )
        reply = await asyncio.wait_for(loop.sock_recv(client, 4096), 2)
        assert dns.parse_a_answers(reply, 9)
        client.close()
        reader, writer = await asyncio.open_connection("127.0.0.1", tcp_port)
        query = dns.build_query("evil.org", ident=11)
        writer.write(struct.pack("!H", len(query)) + query)
        await writer.drain()
        size = struct.unpack("!H", await reader.readexactly(2))[0]
        reply = await reader.readexactly(size)
        assert struct.unpack_from("!H", reply, 2)[0] & 0xF == dns.RCODE_REFUSED
        writer.close()
    finally:
        transport.close()
        server.close()

"""The OpenShell variant's model relay in the egress service (egress plan
v2): sandboxd's ``init`` says when the session's plan is v2; the resolver binds the
relay name in the agent phase only, before the platform check; the broker asks ``relay_route``
before ``match`` and sends a TLS connection whose SNI is the relay name to exactly the relay's VPC
address and port, with no DoT and no public-address check. Unit level over the broker's loopback
harness, and end to end with sandboxd's link and a hosted agent's session v5.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_egress.broker import Broker
from chutes_sandbox_egress.link import SandboxdLink
from chutes_sandbox_egress.policy import Policy
from chutes_sandboxd.egress_link import EgressLink, hosted_variant_session

from ..sandboxd.harness import records
from ..sandboxd.test_openshell_variant import VariantHarness
from .test_broker import StubLink, _denials, _run, client_hello

REPO = Path(__file__).resolve().parents[4]
FIXTURES = REPO / "tests" / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))
import sandbox_v5_vectors as v5  # noqa: E402

PLATFORM = json.loads((FIXTURES / "sandbox_egress_plan_v1.json").read_text())[
    "platform_endpoints"
]
RELAY = dict(
    v5.RELAY
)  # model-relay.sandbox.chutes.internal, under the measured "internal"
PLAN_V2 = v5.hosted_plan()

pytestmark = pytest.mark.asyncio


def _policy(phase="agent", plan=PLAN_V2, allow_v2=True) -> Policy:
    policy = Policy(PLATFORM)
    policy.load_plan(plan, allow_v2=allow_v2)
    policy.apply(phase, 1)
    return policy


async def test_a_plan_v2_loads_only_when_sandboxd_says_so():
    assert Policy(PLATFORM).load_plan(PLAN_V2) is False
    policy = Policy(PLATFORM)
    assert policy.load_plan(PLAN_V2, allow_v2=True) is True
    assert policy.plan == PLAN_V2
    # A v1 plan loads either way, with its meaning unchanged.
    v1 = {
        **PLAN_V2,
        "schema": plans.PLAN_SCHEMA,
        "agent": {"allow": PLAN_V2["agent"]["allow"]},
    }
    assert Policy(PLATFORM).load_plan(v1, allow_v2=True) is True


async def test_the_resolver_binds_the_relay_name_in_the_agent_phase_only():
    policy = _policy()
    kind, address = policy.dns(RELAY["name"], 1)
    assert kind == "a" and policy.name_for(address) == RELAY["name"]
    assert policy.dns(RELAY["name"].upper() + ".", 1) == ("a", address)
    assert policy.dns(RELAY["name"], 28) == ("empty", None)
    # Any other name under the platform suffix stays a platform endpoint.
    assert policy.dns("other.sandbox.chutes.internal", 1) == (
        "refused",
        "platform_endpoint",
    )
    for phase in ("grading", "setup"):
        assert _policy(phase).dns(RELAY["name"], 1) == ("refused", "platform_endpoint")
    fenced = _policy()
    fenced.fence()
    assert fenced.dns(RELAY["name"], 1)[0] == "refused"
    # Without the v2 flag the plan never loads: the service stays fenced for life.
    unflagged = _policy(allow_v2=False)
    assert unflagged.plan is None
    assert unflagged.dns(RELAY["name"], 1) == ("refused", "platform_endpoint")
    assert unflagged.dns("pypi.org", 1) == ("refused", "not_allowed")


def _broker(policy, link, *, port, connects, resolved):
    async def resolve(name):
        resolved.append(name)
        return ["151.101.0.223"]

    async def connect(host, dial_port, buffer):
        connects.append((host, dial_port))
        raise OSError("no upstream in this test")

    kind, address = policy.dns(RELAY["name"], 1)
    assert kind == "a"
    return Broker(
        policy,
        link,
        resolve,
        original_dst=lambda sock: (address, port),
        connect=connect,
        peek_seconds=0.2,
    )


async def test_the_broker_sends_the_relay_to_its_address_without_dot():
    policy = _policy()
    link = StubLink()
    connects, resolved = [], []
    broker = _broker(
        policy, link, port=RELAY["port"], connects=connects, resolved=resolved
    )
    await _run(broker, client_hello(RELAY["name"]))
    assert link.admitted == [
        {
            "conn_id": 1,
            "phase": "agent",
            "revision": 1,
            "name": RELAY["name"],
            "port": RELAY["port"],
            "rule_index": len(PLAN_V2["agent"]["allow"]),
            "authority": RELAY["name"],
            "dialled_address": RELAY["address"],
        }
    ]
    assert connects == [(RELAY["address"], RELAY["port"])]
    assert resolved == []  # no DoT, no public-address check: the runner's VPC address
    assert _denials(policy) == []


@pytest.mark.parametrize(
    "payload, port, reason",
    [
        # SNI only: an HTTP Host naming the relay is not TLS to the relay.
        (b"GET / HTTP/1.1\r\nHost: model-relay.sandbox.chutes.internal\r\n\r\n", None, "authority_required"),
        # another port of the relay name is not the relay (``match`` never admits the name)
        (None, 443, "not_allowed"),
    ],
)  # fmt: skip
async def test_anything_but_tls_to_the_relay_port_is_refused(payload, port, reason):
    policy = _policy()
    link = StubLink()
    connects, resolved = [], []
    port = port or RELAY["port"]
    broker = _broker(policy, link, port=port, connects=connects, resolved=resolved)
    await _run(broker, payload or client_hello(RELAY["name"]))
    assert _denials(policy) == [(reason, RELAY["name"], port)]
    assert link.admitted == [] and connects == [] and resolved == []


async def test_after_the_agent_phase_the_relay_is_refused():
    policy = _policy()
    link = StubLink()
    connects, resolved = [], []
    broker = _broker(
        policy, link, port=RELAY["port"], connects=connects, resolved=resolved
    )
    policy.apply("grading", 2)  # the name stays bound; the route does not
    await _run(broker, client_hello(RELAY["name"]))
    assert _denials(policy) == [("platform_endpoint", RELAY["name"], RELAY["port"])]
    assert link.admitted == [] and connects == []


# --- end to end: sandboxd's init, the admission record, the chain --------------------------------


async def _until(predicate, timeout=3.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the condition never held")


async def _stack(tmp_path, role):
    h = VariantHarness(tmp_path, role=role)
    socket_path = tmp_path / "egress" / "egress.sock"

    async def stop_units(grace=None):
        return True

    link = EgressLink(
        h.daemon, socket_path, peer_ok=lambda w: True, stop_units=stop_units
    )
    h.daemon.link = link
    await link.serve()
    await h.daemon.open()
    policy = Policy(PLATFORM)
    loads: list = []
    load_plan = policy.load_plan

    def recording(plan, **flags):
        loads.append(flags)
        return load_plan(plan, **flags)

    policy.load_plan = recording
    egress = SandboxdLink(socket_path, policy)
    policy.reporter = egress
    await egress.start()
    policy.loads = loads
    return h, policy, egress


async def test_sandboxd_tells_the_service_a_hosted_agents_plan_is_v2(tmp_path):
    assert hosted_variant_session(v5.variant_session("agent")["session"])
    assert not hosted_variant_session(v5.variant_session("console")["session"])
    h, policy, egress = await _stack(tmp_path, "agent")
    await _until(lambda: policy.plan is not None)
    assert policy.plan == h.session["egress"]["plan"] == PLAN_V2
    assert policy.loads == [{"allow_v2": True}]
    upstream = await asyncio.start_server(_echo, "127.0.0.1", 0)
    upstream_port = upstream.sockets[0].getsockname()[1]
    dialled = []

    async def connect(host, port, buffer):
        dialled.append((host, port))
        return await asyncio.open_connection("127.0.0.1", upstream_port)

    async def resolve(name):
        raise AssertionError("the relay is never resolved over DoT")

    destination = {}
    broker = Broker(
        policy,
        egress,
        resolve,
        original_dst=lambda sock: destination["value"],
        connect=connect,
        peek_seconds=1,
    )
    server = await asyncio.start_server(broker.handle, "127.0.0.1", 0)
    try:
        await h.begin()
        await _until(lambda: policy.phase == "agent")
        kind, address = policy.dns(RELAY["name"], 1)
        assert kind == "a"
        destination["value"] = (address, RELAY["port"])
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", server.sockets[0].getsockname()[1]
        )
        writer.write(client_hello(RELAY["name"]))
        await writer.drain()
        assert await asyncio.wait_for(reader.read(5), 3) == b"echo:"
        assert dialled == [(RELAY["address"], RELAY["port"])]
        accept = next(r for r in records(h) if r["op"] == "egress_accept")["data"]
        assert accept["name"] == RELAY["name"]
        assert accept["dialled_address"] == RELAY["address"]
        assert accept["rule_index"] == len(PLAN_V2["agent"]["allow"])
        ss.validate_record_v5(
            next(r for r in records(h) if r["op"] == "egress_accept"),
            session=h.session,
            mode="full",
        )
        writer.close()
        await h.daemon.close(
            {
                "request_id": f"close:{h.sandbox_id}",
                "caller_kind": "runner",
                "reason": "deleted",
            }
        )
        bundle = h.check()
        assert bundle["state"] == "complete", bundle
    finally:
        server.close()
        upstream.close()


async def test_a_direct_variant_sandbox_never_loads_a_plan_v2(tmp_path):
    h, policy, egress = await _stack(tmp_path, "console")
    await _until(lambda: policy.plan is not None)
    assert policy.plan["schema"] == plans.PLAN_SCHEMA
    assert policy.loads == [{"allow_v2": False}]  # sandboxd's init names no v2
    assert policy.dns(RELAY["name"], 1) == ("refused", "platform_endpoint")


async def _echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(b"echo:" + data)
            await writer.drain()
    except ConnectionError:
        pass

"""End to end: sandboxd's EgressLink and the egress service's link and broker
over a real Unix socket and loopback TCP; every transcript is checked with check_bundle.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_egress.broker import Broker
from chutes_sandbox_egress.link import LinkLost, SandboxdLink
from chutes_sandbox_egress.policy import Policy
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.egress_link import EgressLink, peer_is_the_egress_service

from ..sandboxd.harness import Harness, records
from .test_broker import client_hello

REPO = Path(__file__).resolve().parents[4]
PLATFORM = json.loads(
    (REPO / "tests/fixtures/sandbox_egress_plan_v1.json").read_text()
)["platform_endpoints"]


async def _until(predicate, timeout=3.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("the condition never held")


class Stack:
    """sandboxd + the egress service + an echo upstream."""

    async def start(self, tmp_path, plan="graded"):
        self.h = Harness(tmp_path, link=None, plan=plan)
        self.events: list[str] = []
        socket_path = tmp_path / "egress" / "egress.sock"
        self.sandboxd_link = EgressLink(
            self.h.daemon,
            socket_path,
            peer_ok=lambda w: True,
            stop_units=self._stop_units,
        )
        self.h.daemon.link = self.sandboxd_link
        await self.sandboxd_link.serve()
        await self.h.daemon.open()
        self.policy = Policy(PLATFORM)
        self.egress = SandboxdLink(socket_path, self.policy)
        self.policy.reporter = self.egress  # as the service's serve() wires it
        self.upstream = await asyncio.start_server(self._echo, "127.0.0.1", 0)
        upstream_port = self.upstream.sockets[0].getsockname()[1]
        self.destination = None

        async def resolve(name):
            return ["151.101.0.223"]

        async def connect(host, port, buffer):
            self.events.append(f"connect:{len(records(self.h))}")
            return await asyncio.open_connection("127.0.0.1", upstream_port)

        self.broker = Broker(
            self.policy,
            self.egress,
            resolve,
            original_dst=lambda sock: self.destination,
            connect=connect,
            peek_seconds=1,
        )
        self.server = await asyncio.start_server(self.broker.handle, "127.0.0.1", 0)
        self.broker_port = self.server.sockets[0].getsockname()[1]
        await self.egress.start()
        await _until(lambda: self.policy.plan is not None)
        return self

    async def _stop_units(self, grace=None):
        self.events.append("stop_units")
        return True

    async def _echo(self, reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(b"echo:" + data)
                await writer.drain()
        except ConnectionError:
            pass

    async def connect_client(self, name="pypi.org", port=443):
        kind, address = self.policy.dns(name, 1)
        assert kind == "a", (kind, address)
        self.destination = (address, port)
        reader, writer = await asyncio.open_connection("127.0.0.1", self.broker_port)
        writer.write(client_hello(name))
        await writer.drain()
        return reader, writer

    async def stop(self):
        self.server.close()
        self.upstream.close()


@pytest.mark.asyncio
async def test_a_connection_is_recorded_before_any_byte_and_cut_by_an_advance(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    assert h.ops() == [("open", "outcome"), ("egress_health", "outcome")]
    assert records(h)[1]["observer"] == "egress"
    await h.begin()
    reader, writer = await stack.connect_client()
    reply = await asyncio.wait_for(reader.read(5), 3)
    assert reply == b"echo:"
    accept_seq = next(r["seq"] for r in records(h) if r["op"] == "egress_accept")
    assert (
        stack.events[0] == f"connect:{accept_seq + 1}"
    )  # the accept precedes the dial
    accept = records(h)[accept_seq]["data"]
    assert accept["name"] == "pypi.org" and accept["authority"] == "pypi.org"
    assert accept["dialled_address"] == "151.101.0.223" and accept["port"] == 443
    response = await h.daemon.advance(
        {
            "request_id": "key:" + "c" * 64,
            "caller_kind": "password",
            "to": "grading",
            "if_revision": 1,
        }
    )
    assert response["phase"] == "grading"
    assert response["cut_connections"] == [
        {
            "conn_id": accept["conn_id"],
            "seq": next(r["seq"] for r in records(h) if r["op"] == "egress_end"),
        }
    ]
    window = [r["op"] for r in records(h)[accept_seq + 1 :]]
    assert window == [
        "egress_advance",
        "egress_end",
        "egress_summary",
        "egress_advance",
    ]
    end = next(r for r in records(h) if r["op"] == "egress_end")
    assert end["data"]["outcome"] == "cut" and end["data"]["bytes_up"] > 0
    summary = next(r for r in records(h) if r["op"] == "egress_summary")
    assert summary["data"]["phase"] == "agent" and summary["data"]["accepted"] == 1
    writer.close()
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    final = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert final["data"]["phase"] == "grading" and final["observer"] == "egress"
    await stack.stop()


@pytest.mark.asyncio
async def test_dns_refusals_reach_the_signed_summary_with_a_null_port(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    for name in ("evil.org", "metadata.google.internal", "sandbox-api"):
        assert stack.policy.dns(name, 1)[0] == "refused"
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]["data"]
    assert {(d["reason"], d["dest"], d["port"]) for d in summary["denied"]} == {
        ("not_allowed", "evil.org", None),
        ("platform_endpoint", "metadata.google.internal", None),
        ("platform_endpoint", "sandbox-api", None),
    }
    assert h.check()["state"] == "complete"
    await stack.stop()


@pytest.mark.asyncio
async def test_admissions_inside_an_advance_window_are_retried(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    stack.sandboxd_link.open_window()
    reply = await stack.egress.admit(
        {
            "conn_id": 99,
            "phase": "agent",
            "name": "pypi.org",
            "port": 443,
            "rule_index": 0,
            "authority": "pypi.org",
            "dialled_address": "151.101.0.223",
        }
    )
    assert reply["result"] == "retry"
    assert not any(r["op"] == "egress_accept" for r in records(h))
    stack.sandboxd_link.window = None
    await stack.stop()


@pytest.mark.asyncio
async def test_a_forged_early_applied_is_refused_and_falls_back(tmp_path, monkeypatch):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    reader, writer = await stack.connect_client()
    await asyncio.wait_for(reader.read(5), 3)

    async def forged(message):
        # answer at once, listing a cut that was never recorded
        await stack.egress._send(
            {
                "type": "applied",
                "revision": message["revision"],
                "cut": [{"conn_id": 1, "seq": 1}],
            }
        )

    monkeypatch.setattr(stack.egress, "_apply", forged)
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(
            {
                "request_id": "key:" + "d" * 64,
                "caller_kind": "password",
                "to": "grading",
                "if_revision": 1,
            }
        )
    # The failed transition is not recorded as completed: the phase stays.
    assert caught.value.code == "egress_transition_refused"
    outcome = [r for r in records(h) if r["op"] == "egress_advance"][-1]
    assert outcome["data"] == {
        "status": "failed",
        "error_code": "egress_transition_refused",
    }
    assert h.daemon.sequencer.phase == "agent" and h.daemon.sequencer.revision == 1
    lost = [r for r in records(h) if r["op"] == "egress_end"]
    assert (
        lost
        and lost[0]["data"]["outcome"] == "lost"
        and lost[0]["observer"] == "sandboxd"
    )
    assert "stop_units" in stack.events
    assert stack.sandboxd_link.fenced_for_life
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    assert h.check()["state"] == "complete", h.check()
    writer.close()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_reconnect_stays_fenced_and_is_recorded(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    second = SandboxdLink(stack.sandboxd_link.socket_path, Policy(PLATFORM))
    reader, writer = await asyncio.open_unix_connection(
        str(stack.sandboxd_link.socket_path)
    )
    await _until(
        lambda: any(
            r["op"] == "egress_health" and r["observer"] == "sandboxd"
            for r in records(h)
        )
    )
    health = [r for r in records(h) if r["op"] == "egress_health"][-1]
    assert health["data"] == {"restarts": 1, "dot_failures": None, "fenced": True}
    assert stack.sandboxd_link.fenced_for_life
    assert await reader.read() == b""
    writer.close()
    assert second.lost.is_set() is False
    await stack.stop()


@pytest.mark.asyncio
async def test_a_killed_broker_fences_only_its_own_slot(tmp_path):
    """Two slots of one VM, each with its own sandboxd and egress service. One slot's broker is
    killed (its instance over its own MemoryMax is OOM-killed inside its own cgroup; here its link
    drops): that slot is fenced for the rest of its life, and the co-tenant's broker keeps serving.
    The kernel's kill itself is a live check.
    """
    one = await Stack().start(tmp_path / "one")
    two = await Stack().start(tmp_path / "two")
    for stack in (one, two):
        await stack.h.begin()
    one.egress.writer.transport.abort()  # the broker process is gone
    await _until(lambda: one.sandboxd_link.fenced_for_life)
    await _until(one.egress.lost.is_set)
    assert one.policy.fenced
    reader, writer = await two.connect_client()
    writer.write(b"still-serving")
    await writer.drain()
    assert b"echo:" in await asyncio.wait_for(reader.read(64), 3)
    assert not two.sandboxd_link.fenced_for_life and not two.policy.fenced
    writer.close()
    # a restarted broker of the killed slot stays fenced, and sandboxd records it so
    second = SandboxdLink(one.sandboxd_link.socket_path, Policy(PLATFORM))
    with pytest.raises(LinkLost):
        await second.start()
    assert one.sandboxd_link.fenced_for_life
    assert not any(
        r["op"] == "egress_health" and r["observer"] == "sandboxd"
        for r in records(two.h)
    )
    for stack in (one, two):
        await stack.stop()


def test_the_peer_check_refuses_a_wrong_cgroup_and_a_wrong_uid(tmp_path):
    sandbox_id = "3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b"
    proc = tmp_path / "proc"
    (proc / "100").mkdir(parents=True)
    (proc / "100" / "cgroup").write_text(
        f"0::/system.slice/system-chutes\\x2dsandbox\\x2degress.slice/"
        f"chutes-sandbox-egress@{sandbox_id}.service\n"
    )
    (proc / "200").mkdir()
    (proc / "200" / "cgroup").write_text("0::/system.slice/chutes-agent.service\n")
    assert peer_is_the_egress_service(100, 61200, sandbox_id, proc_root=proc)
    assert not peer_is_the_egress_service(200, 61200, sandbox_id, proc_root=proc)
    assert not peer_is_the_egress_service(100, 0, sandbox_id, proc_root=proc)
    assert not peer_is_the_egress_service(100, 1000, sandbox_id, proc_root=proc)
    assert not peer_is_the_egress_service(
        100, 61200, "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918", proc_root=proc
    )


@pytest.mark.asyncio
async def test_egress_record_schemas_are_the_sl09_kinds(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    reader, writer = await stack.connect_client()
    await asyncio.wait_for(reader.read(5), 3)
    writer.close()
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    for record in records(h):
        ss.validate_record_v4(record, session=h.session, mode="full")
    kinds = {r["op"] for r in records(h) if r["op"].startswith("egress_")}
    assert kinds == {"egress_accept", "egress_end", "egress_summary", "egress_health"}
    assert h.check()["state"] == "complete"
    await stack.stop()


@pytest.mark.asyncio
async def test_the_egress_service_is_ready_only_once_sandboxd_accepts_its_link(
    tmp_path,
):
    """READY=1 follows ``link.start()``, which completes only once sandboxd has accepted the peer
    and acknowledged its first health; a refused peer makes it raise.
    """
    from chutes_sandbox_egress.link import LinkLost

    h = Harness(tmp_path, link=None)
    socket_path = tmp_path / "egress" / "egress.sock"
    refusing = EgressLink(h.daemon, socket_path, peer_ok=lambda w: False)
    h.daemon.link = refusing
    await refusing.serve()
    await h.daemon.open()
    egress = SandboxdLink(socket_path, Policy(PLATFORM))
    with pytest.raises((LinkLost, ConnectionError)):
        await asyncio.wait_for(egress.start(), 5)
    assert not refusing.connected
    refusing.server.close()

    accepted = await Stack().start(tmp_path / "ok")
    assert accepted.sandboxd_link.connected
    assert ("egress_health", "outcome") in accepted.h.ops()
    await accepted.stop()


@pytest.mark.asyncio
async def test_an_egress_service_started_before_its_sandboxd_links_once_the_socket_appears(
    tmp_path,
):
    """A warm start begins its egress service at its take, before the slot's sandboxd serves. The
    service's first connect waits for sandboxd's link socket, and the link then comes up as a cold
    start's: accepted, its first health recorded after ``open``.
    """
    h = Harness(tmp_path, link=None)
    socket_path = tmp_path / "egress" / "egress.sock"
    egress = SandboxdLink(socket_path, Policy(PLATFORM))
    starting = asyncio.ensure_future(egress.start())
    await asyncio.sleep(0.05)
    assert not starting.done() and not socket_path.exists()
    sandboxd_link = EgressLink(h.daemon, socket_path, peer_ok=lambda w: True)
    h.daemon.link = sandboxd_link
    await h.daemon.open()
    await sandboxd_link.serve()
    await asyncio.wait_for(starting, 5)
    assert sandboxd_link.connected
    assert h.ops() == [("open", "outcome"), ("egress_health", "outcome")]
    sandboxd_link.server.close()


@pytest.mark.asyncio
async def test_an_egress_service_whose_sandboxd_never_serves_gives_up_after_its_wait(
    tmp_path,
):
    """The wait is bounded (below the unit's TimeoutStartSec): no socket, and the start fails
    as it did at once before; only the connect is retried."""
    egress = SandboxdLink(tmp_path / "egress" / "egress.sock", Policy(PLATFORM))
    loop = asyncio.get_running_loop()
    began = loop.time()
    with pytest.raises(FileNotFoundError):
        await egress.start(wait_seconds=0.1, retry_seconds=0.01)
    assert 0.05 <= loop.time() - began < 2
    from chutes_sandbox_egress import link as link_module

    assert link_module.LINK_WAIT_SECONDS < 30  # the unit's TimeoutStartSec


@pytest.mark.asyncio
async def test_a_prepared_slots_service_waits_on_the_bound_socket_and_links_once_served(
    tmp_path,
):
    """A prepared slot's sandboxd binds its link socket while it waits; the slot's egress service
    connects then, writes its hello and first health (its READY=1) and waits, fenced, with no
    timeout; once sandboxd serves the bound socket after its ``open`` it accepts that link with the
    same peer check, records the first health, and ``wait_linked`` (what the handoff's answer waits
    for) returns True."""
    from chutes_sandboxd.egress_link import bind_link_socket

    h = Harness(tmp_path, link=None)
    socket_path = tmp_path / "egress" / "egress.sock"
    listening = bind_link_socket(socket_path)
    assert oct(socket_path.stat().st_mode & 0o777) == "0o660"
    policy = Policy(PLATFORM)
    egress = SandboxdLink(socket_path, policy)
    ready = asyncio.Event()
    starting = asyncio.ensure_future(
        egress.start(first_ack_seconds=None, connected=ready.set)
    )
    await asyncio.wait_for(ready.wait(), 5)
    await asyncio.sleep(0.05)
    assert not starting.done() and policy.plan is None  # fenced: no init yet
    sandboxd_link = EgressLink(
        h.daemon, socket_path, peer_ok=lambda w: True, listening=listening
    )
    h.daemon.link = sandboxd_link
    await h.daemon.open()
    await sandboxd_link.serve()
    assert await sandboxd_link.wait_linked(5)
    await asyncio.wait_for(starting, 5)
    await _until(lambda: policy.plan is not None)
    assert h.ops() == [("open", "outcome"), ("egress_health", "outcome")]
    sandboxd_link.server.close()


@pytest.mark.asyncio
async def test_wait_linked_is_false_when_no_service_links(tmp_path):
    h = Harness(tmp_path, link=None)
    sandboxd_link = EgressLink(
        h.daemon, tmp_path / "egress" / "egress.sock", peer_ok=lambda w: True
    )
    h.daemon.link = sandboxd_link
    await h.daemon.open()
    await sandboxd_link.serve()
    assert await sandboxd_link.wait_linked(0.1) is False
    sandboxd_link.server.close()


def test_sd_notify_reaches_the_notify_socket(tmp_path):
    import socket

    from chutes_sandbox_egress.__main__ import sd_notify

    path = tmp_path / "notify"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
        server.bind(str(path))
        sd_notify("READY=1", environ={"NOTIFY_SOCKET": str(path)})
        assert server.recv(64) == b"READY=1"
    sd_notify("READY=1", environ={})  # no socket: nothing to do


# The real link under races ---------


def _close_body(h) -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": "password",
        "reason": "deleted",
    }


@pytest.mark.asyncio
async def test_sigterm_during_begin_over_the_real_link_closes_completely(tmp_path):
    """The egress service applied the first phase but its reply is late: SIGTERM settles the begin
    outcome_unknown, and the service's final summary (naming its own phase) is refused, so the
    close's summary is sandboxd's bootstrap one."""
    from chutes_sandboxd import close as closing

    stack = await Stack().start(tmp_path)
    original = stack.egress._send

    async def delayed(message):
        if message.get("type") == "applied":
            await asyncio.sleep(1.0)
        await original(message)

    stack.egress._send = delayed
    begin = asyncio.ensure_future(stack.h.begin())
    await _until(lambda: stack.policy.phase != "bootstrap")
    await asyncio.wait_for(closing.sigterm(stack.h.daemon), 5)
    await asyncio.gather(begin, return_exceptions=True)
    bundle = stack.h.check()
    assert bundle["state"] == "complete", bundle
    assert bundle["close_reason"] == "monitor_lost"
    summary = [r for r in records(stack.h) if r["op"] == "egress_summary"][-1]
    assert summary["data"]["phase"] == "bootstrap"
    await stack.stop()


@pytest.mark.asyncio
async def test_a_summary_for_another_phase_is_never_recorded(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    reply = await stack.egress.summary(
        {"phase": "grading", "accepted": 0, "denied_total": 0, "denied": []}
    )
    assert reply == -1
    assert not any(r["op"] == "egress_summary" for r in records(h))
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_an_unverified_stop_never_completes_a_transition_or_claims_a_fence(
    tmp_path, monkeypatch
):
    """The link fails during an advance and the unit stop cannot be verified: the advance is settled
    failed (the phase stays), and the close's health says fenced: false."""
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    reader, writer = await stack.connect_client()
    await asyncio.wait_for(reader.read(5), 3)

    async def premature(message):
        await stack.egress._send(
            {"type": "applied", "revision": message["revision"], "cut": []}
        )

    async def failed_stop(grace=None):
        stack.events.append("stop_units")
        return False

    monkeypatch.setattr(stack.egress, "_apply", premature)
    monkeypatch.setattr(stack.sandboxd_link, "_stop_units", failed_stop)
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(
            {
                "request_id": "key:" + "5" * 64,
                "caller_kind": "password",
                "to": "grading",
                "if_revision": 1,
            }
        )
    assert caught.value.code == "egress_transition_refused"
    assert h.daemon.sequencer.phase == "agent"
    assert stack.sandboxd_link.cut_verified is False
    assert stack.sandboxd_link.fenced is False
    writer.close()
    await h.daemon.close(_close_body(h))
    health = [r for r in records(h) if r["op"] == "egress_health"][-1]
    assert health["data"]["fenced"] is False and health["observer"] == "sandboxd"
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_sigterm_hastens_a_running_close_whose_fence_waits(tmp_path):
    """A requested close is fencing with a silent egress service (the 10 s bound); SIGTERM makes it
    fall back at once, within the SIGTERM budget."""
    from chutes_sandboxd import close as closing

    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()

    async def silent():
        await asyncio.Event().wait()

    stack.egress._fence = silent
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: h.daemon.close_accepted)
    loop = asyncio.get_running_loop()
    started = loop.time()
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    await asyncio.wait_for(close, 5)
    assert loop.time() - started < 5
    assert h.check()["state"] == "complete", h.check()
    assert "stop_units" in stack.events
    await stack.stop()


class _Result:
    def __init__(self, stdout="", rc=0):
        self.stdout, self.rc = stdout, rc


@pytest.mark.asyncio
async def test_stop_units_verified_kills_past_the_grace_and_checks():
    from chutes_sandboxd.egress_link import stop_units_verified

    units = ("svc", "sock")

    def fake(states_after_kill, raise_on=None):
        calls, killed, now = [], {"done": False}, {"t": 0.0}

        async def run(argv, timeout):
            calls.append(list(argv))
            assert 0 < timeout <= 5
            if raise_on and argv[1] == raise_on:
                raise OSError("synthetic")
            if argv[1] == "kill":
                killed["done"] = True
            if argv[1] == "is-active":
                now["t"] += 0.05
                state = states_after_kill if killed["done"] else "active"
                return _Result(state + "\n")
            return _Result()

        async def sleep(seconds):
            now["t"] += seconds

        return calls, run, sleep, (lambda: now["t"])

    calls, run, sleep, clock = fake("inactive")
    assert await stop_units_verified(
        run, units, grace=1.0, sleep=sleep, monotonic=clock
    )
    assert ["systemctl", "kill", "--signal=SIGKILL", "svc"] in calls
    assert clock() <= 1.0 + 1.0 + 0.2
    calls, run, sleep, clock = fake("active")
    assert not await stop_units_verified(
        run, units, grace=1.0, sleep=sleep, monotonic=clock
    )
    assert clock() <= 1.0 + 1.0 + 0.2
    calls, run, sleep, clock = fake("inactive", raise_on="is-active")
    assert not await stop_units_verified(
        run, units, grace=0.2, sleep=sleep, monotonic=clock
    )

    async def stops(argv, timeout):
        return _Result("inactive\n")

    assert await stop_units_verified(stops, units, grace=1.0)


@pytest.mark.asyncio
async def test_sigterm_close_waits_past_five_seconds_up_to_the_exit_bound():
    from chutes_sandboxd import __main__ as sandboxd_main

    class Daemon:
        close_entry = None

    done = []

    async def slow_close(daemon):
        await asyncio.sleep(0.2)
        done.append(True)

    original = sandboxd_main.closing.sigterm
    sandboxd_main.closing.sigterm = slow_close
    try:
        await sandboxd_main.sigterm_close(Daemon(), close_seconds=0.05, exit_seconds=2)
    finally:
        sandboxd_main.closing.sigterm = original
    assert done == [True]


# The broker under races ------------------------------------------


async def _refused(reader) -> bool:
    """The broker refuses with an RST (or EOF): no byte ever comes back."""
    try:
        return await asyncio.wait_for(reader.read(5), 3) == b""
    except ConnectionResetError:
        return True


@pytest.mark.asyncio
async def test_a_lookup_crossing_a_transition_is_decided_again(tmp_path):
    """A connection passes the setup allowlist and waits for DoT; setup advances to agent,
    which refuses the name; the broker decides again and nothing reaches the destination.
    """
    stack = await Stack().start(tmp_path, plan="setup")
    h = stack.h
    await h.begin()
    assert h.daemon.phase == "setup"
    entered, release = asyncio.Event(), asyncio.Event()

    async def resolve(name):
        entered.set()
        await release.wait()
        return ["151.101.0.223"]

    stack.broker.resolve = resolve
    reader, writer = await stack.connect_client("files.pythonhosted.org")
    await entered.wait()
    await h.daemon.advance(
        {
            "request_id": "key:" + "a" * 64,
            "caller_kind": "password",
            "to": "agent",
            "if_revision": 1,
        }
    )
    assert stack.policy.phase == "agent"
    release.set()
    assert await _refused(reader)
    assert not any(r["op"] == "egress_accept" for r in records(h))
    assert not any(event.startswith("connect:") for event in stack.events)
    writer.close()
    await h.daemon.close(_close_body(h))
    denied = [r for r in records(h) if r["op"] == "egress_summary"][-1]["data"]
    assert ("not_allowed", "files.pythonhosted.org", 443) in {
        (d["reason"], d["dest"], d["port"]) for d in denied["denied"]
    }
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_stale_admission_is_retried_never_accepted(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    reply = await stack.egress.admit(
        {
            "conn_id": 77,
            "phase": "agent",
            "revision": 0,  # a decision made before begin's revision
            "name": "pypi.org",
            "port": 443,
            "rule_index": 0,
            "authority": "pypi.org",
            "dialled_address": "151.101.0.223",
        }
    )
    assert reply["result"] == "retry"
    assert not any(r["op"] == "egress_accept" for r in records(h))
    await stack.stop()


@pytest.mark.asyncio
async def test_the_connection_limit_counts_connections_still_waiting(tmp_path):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    stack.broker.max_connections = 1
    entered = []
    release = asyncio.Event()

    async def resolve(name):
        entered.append(name)
        await release.wait()
        return ["151.101.0.223"]

    stack.broker.resolve = resolve
    first_reader, first_writer = await stack.connect_client()
    await _until(lambda: entered)
    second_reader, second_writer = await stack.connect_client()
    assert await _refused(second_reader)  # refused: limit
    release.set()
    assert await asyncio.wait_for(first_reader.read(5), 3) == b"echo:"
    assert len(entered) == 1 and stack.broker.active <= 1
    first_writer.close()
    second_writer.close()
    await h.daemon.close(_close_body(h))
    denied = [r for r in records(h) if r["op"] == "egress_summary"][-1]["data"]
    assert ("limit", "pypi.org", 443) in {
        (d["reason"], d["dest"], d["port"]) for d in denied["denied"]
    }
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


# A summary delayed past its window ---------------------------------------------------------


def _advance_body(key: str = "8") -> dict:
    return {
        "request_id": "key:" + key * 64,
        "caller_kind": "password",
        "to": "grading",
        "if_revision": 1,
    }


@pytest.mark.asyncio
async def test_a_summary_delayed_past_its_window_is_never_appended(
    tmp_path, monkeypatch
):
    """The outgoing summary's handler waits on the counter read; meanwhile the advance times out,
    the fallback writes the summary and the failed outcome settles the window. When the counter read
    returns, the old handler must not append its summary."""
    from chutes_sandboxd import app as sandboxd_app

    monkeypatch.setattr(sandboxd_app, "FENCE_BOUND_SECONDS", 0.3)
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    release = asyncio.Event()
    calls = []

    async def counters():
        calls.append(len(calls))
        if len(calls) == 1:  # the egress service's outgoing summary: a slow nft read
            await release.wait()
        return {"udp_drops": 0, "icmp_drops": 0}

    stack.sandboxd_link._counters = counters
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(_advance_body())
    assert caught.value.code == "egress_transition_refused"
    assert "stop_units" in stack.events
    release.set()
    await _until(lambda: len(calls) >= 2)
    for _ in range(50):
        await asyncio.sleep(0.002)
    ops = h.ops()
    outcome = ops.index(("egress_advance", "outcome"))
    assert ("egress_summary", "outcome") not in ops[outcome:]
    assert [op for op in ops[: outcome + 1] if op[0] == "egress_summary"] == [
        ("egress_summary", "outcome")
    ]
    assert h.check()["failure"] is None, h.check()  # still open, and valid
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_malformed_applied_reply_runs_the_fallback(tmp_path, monkeypatch):
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()

    async def malformed(message):
        await stack.egress._send(
            {
                "type": "applied",
                "revision": message["revision"],
                "cut": [{"conn_id": "not-a-number", "seq": 1}],
            }
        )

    monkeypatch.setattr(stack.egress, "_apply", malformed)
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(_advance_body("9"))
    assert caught.value.code == "egress_transition_refused"
    assert "stop_units" in stack.events
    assert h.daemon.sequencer.phase == "agent"
    outcome = [
        r for r in records(h) if r["op"] == "egress_advance" and r["stage"] == "outcome"
    ][-1]
    assert outcome["data"]["error_code"] == "egress_transition_refused"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


async def _drain(reader) -> bytes:
    data = b""
    while True:
        try:
            chunk = await asyncio.wait_for(reader.read(65536), 0.3)
        except asyncio.TimeoutError:
            return data
        except ConnectionError:
            return data
        if not chunk:
            return data
        data += chunk


@pytest.mark.asyncio
async def test_a_fallback_drops_the_link_so_a_surviving_service_fences(
    tmp_path, monkeypatch
):
    """An advance falls back with a silent egress service whose unit stop cannot be verified.
    sandboxd closes the link, so the surviving service sees the drop, fences itself and cuts the
    connection it relayed (recorded lost), and a new connection is refused at once rather than left
    waiting on a link nobody answers."""
    from chutes_sandboxd import app as sandboxd_app

    monkeypatch.setattr(sandboxd_app, "FENCE_BOUND_SECONDS", 0.3)
    stack = await Stack().start(tmp_path)
    h = stack.h

    async def unverified(grace=None):
        stack.events.append("stop_units")
        return False

    stack.sandboxd_link._stop_units = unverified
    await h.begin()
    reader, writer = await stack.connect_client()
    assert await asyncio.wait_for(reader.read(5), 3) == b"echo:"
    await _drain(reader)

    async def silent(message):
        await asyncio.Event().wait()

    monkeypatch.setattr(stack.egress, "_apply", silent)
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(_advance_body("a"))
    assert caught.value.code == "egress_transition_refused"
    assert stack.sandboxd_link.fenced is False  # the stop was not verified
    await _until(stack.egress.lost.is_set)
    assert stack.policy.fenced
    lost = [
        r["data"]
        for r in records(h)
        if r["op"] == "egress_end" and r["data"]["outcome"] == "lost"
    ]
    assert len(lost) == 1
    # the connection admitted before the advance relays nothing more
    try:
        writer.write(b"after-fallback")
        await writer.drain()
    except ConnectionError:
        pass
    assert b"echo:after-fallback" not in await _drain(reader)
    # the fenced resolver answers nothing (a refusal it can no longer report to sandboxd
    # would be a denial no record holds), and a new connection to the address resolved
    # before is closed at once, not held open for the service's request timeout
    assert stack.policy.dns("pypi.org", 1) == ("drop", None)
    loop = asyncio.get_running_loop()
    started = loop.time()
    new_reader, new_writer = await asyncio.open_connection(
        "127.0.0.1", stack.broker_port
    )
    new_writer.write(client_hello("pypi.org"))
    await new_writer.drain()
    assert await _drain(new_reader) == b""
    assert loop.time() - started < 5
    for each in (writer, new_writer):
        each.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_sigterm_cuts_a_counter_read_already_running_in_a_close(
    tmp_path, monkeypatch
):
    """A requested close's fallback is reading the counters under its ordinary bound when SIGTERM
    arrives; the read is cut at the SIGTERM deadline, the counters are null, and the close is signed
    by then (bounds scaled).
    """
    from chutes_sandboxd import close as closing
    from chutes_sandboxd import egress_link

    monkeypatch.setattr(egress_link, "FENCE_BOUND_SECONDS", 0.2)
    monkeypatch.setattr(egress_link, "COUNTER_BOUND_SECONDS", 60.0)
    monkeypatch.setattr(egress_link, "SIGTERM_EGRESS_SECONDS", 0.8)
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    entered = asyncio.Event()

    async def blocked_counters():
        entered.set()
        await asyncio.Event().wait()

    async def silent():
        await asyncio.Event().wait()

    stack.sandboxd_link._counters = blocked_counters
    stack.egress._fence = silent
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await asyncio.wait_for(entered.wait(), 5)  # the fallback's read has started
    loop = asyncio.get_running_loop()
    started = loop.time()
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    assert close.done() and loop.time() - started < 0.8 + 0.5
    await close
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["observer"] == "sandboxd"
    assert (summary["data"]["udp_drops"], summary["data"]["icmp_drops"]) == (None, None)
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


# The denial record survives its egress service --------------------------


async def _probe_denials(stack, destination=("192.0.2.10", 8001)) -> None:
    """One DNS refusal and one broker refusal (a connect to an address that no
    name binds), as the live probes made."""
    assert stack.policy.dns("evil.org", 1) == ("refused", "not_allowed")
    stack.destination = destination
    reader, writer = await asyncio.open_connection("127.0.0.1", stack.broker_port)
    try:
        relayed = await asyncio.wait_for(reader.read(), 3)
    except ConnectionResetError:
        relayed = b""
    assert relayed == b""  # reset, nothing relayed
    writer.close()


def _denied(summary: dict) -> set:
    return {(d["reason"], d["dest"], d["port"], d["count"]) for d in summary["denied"]}


@pytest.mark.asyncio
async def test_denials_survive_their_egress_service_and_its_refused_restart(tmp_path):
    """The egress service dies (OOM-killed at its MemoryMax; here its link drops with
    its acks unread), systemd restarts it and sandboxd refuses the new instance. The summary
    sandboxd writes at the close names the denials the dead instance made, which before the fence
    report was ``denied: null``: each was reported to sandboxd before it took effect."""
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    await _probe_denials(stack)
    await _probe_denials(stack)
    # the process is gone at once: reports sandboxd has not read yet are still in its socket
    stack.egress.writer.transport.abort()
    await _until(lambda: stack.sandboxd_link.fenced_for_life)
    restarted = SandboxdLink(stack.sandboxd_link.socket_path, Policy(PLATFORM))
    with pytest.raises(LinkLost):
        await restarted.start()
    await h.daemon.close(_close_body(h))
    summary, health = [
        r for r in records(h) if r["op"] in ("egress_summary", "egress_health")
    ][-2:]
    assert summary["observer"] == "sandboxd" and summary["data"]["phase"] == "agent"
    assert summary["data"]["denied_total"] == 4
    assert _denied(summary["data"]) == {
        ("not_allowed", "evil.org", None, 2),
        ("ip_destination", "192.0.2.10", 8001, 2),
    }
    assert health["data"]["restarts"] == 1
    close = records(h)[-1]
    assert close["data"]["egress"]["denied_total"] == 4
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_summarized_phase_is_never_counted_again(tmp_path):
    """No double count: the agent phase's denials are in the egress service's own summary at
    the advance; it then dies in the grading phase, and sandboxd's summary of grading names
    only grading's denials."""
    stack = await Stack().start(tmp_path, plan="graded")
    h = stack.h
    await h.begin()
    await _probe_denials(stack)
    await h.daemon.advance(
        {
            "request_id": "key:" + "e" * 64,
            "caller_kind": "password",
            "to": "grading",
            "if_revision": 1,
        }
    )
    agent = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert agent["observer"] == "egress" and agent["data"]["denied_total"] == 2
    assert stack.policy.dns("other.example", 1) == ("refused", "not_allowed")
    await _until(lambda: stack.sandboxd_link.tally.total(2) == 1)
    assert stack.sandboxd_link.tally.total(1) == 0
    stack.egress.writer.transport.abort()
    await _until(lambda: stack.sandboxd_link.fenced_for_life)
    await h.daemon.close(_close_body(h))
    grading = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert grading["observer"] == "sandboxd" and grading["data"]["phase"] == "grading"
    assert grading["data"]["denied_total"] == 1
    assert _denied(grading["data"]) == {("not_allowed", "other.example", None, 1)}
    totals = records(h)[-1]["data"]["egress"]
    assert totals["denied_total"] == 3
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_silent_service_falls_back_with_every_report_it_made(
    tmp_path, monkeypatch
):
    """The fence finds the service alive but silent: the fallback half-closes the link, stops
    the units and reads the link to its end, so the reports already sent are in its summary.
    """
    import chutes_sandboxd.egress_link as egress_link

    monkeypatch.setattr(egress_link, "FENCE_BOUND_SECONDS", 0.2)
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    await _probe_denials(stack)
    process = stack.egress.writer.transport

    async def silent():
        await asyncio.Event().wait()

    monkeypatch.setattr(stack.egress, "_fence", silent)

    async def stop_units(grace=None):
        stack.events.append("stop_units")
        process.abort()  # systemd's stop ends the process
        return True

    stack.sandboxd_link._stop_units = stop_units
    await h.daemon.close(_close_body(h))
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["observer"] == "sandboxd" and summary["data"]["denied_total"] == 2
    assert "stop_units" in stack.events
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_malformed_report_leaves_the_counts_unknown(tmp_path):
    """A report sandboxd cannot read is a link failure: the reports are no longer known to be
    complete, and the fallback's counts are null, as before the fence report."""
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    await _probe_denials(stack)
    await stack.egress._send({"type": "denied", "revision": 1, "reason": "made_up"})
    await _until(lambda: stack.sandboxd_link.fenced_for_life)
    await h.daemon.close(_close_body(h))
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["data"]["denied_total"] is None and summary["data"]["denied"] is None
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_denial_takes_effect_only_once_its_report_is_in_the_kernel(tmp_path):
    """Report before effect: while a report waits in the service's buffer the DNS refusal is
    held back; a denial that cannot be reported (the link lost) is neither counted nor
    answered."""
    from chutes_sandbox_egress.resolver import UdpResolver

    class Reporter:
        def __init__(self):
            self.reports, self.pending = [], 1
            self.flushed_event = asyncio.Event()
            self.up = True

        def report_denial(self, revision, reason, dest, port):
            self.reports.append((revision, reason, dest, port))
            return self.up

        def backlog(self):
            return self.pending

        async def flushed(self):
            await self.flushed_event.wait()
            return self.up

    sent = []
    policy = Policy(PLATFORM)
    reporter = Reporter()
    policy.reporter = reporter
    resolver = UdpResolver(policy)
    resolver.connection_made(
        type("T", (), {"sendto": lambda self, data, addr: sent.append(data)})()
    )
    from chutes_sandbox_egress.dns import build_query

    resolver.datagram_received(build_query("evil.org"), ("127.0.0.1", 5353))
    await asyncio.sleep(0)
    assert reporter.reports == [(0, "not_allowed", "evil.org", None)]
    assert policy.denied_total == 1 and sent == []
    reporter.pending = 0
    reporter.flushed_event.set()
    await _until(lambda: sent)
    reporter.up = False
    resolver.datagram_received(build_query("evil.org", ident=2), ("127.0.0.1", 5353))
    await asyncio.sleep(0)
    assert policy.denied_total == 1 and len(sent) == 1
    assert policy.dns("evil.org", 1) == ("drop", None)


def test_the_tally_aggregates_as_the_policy_does_and_merges_uncovered_revisions():
    from chutes_sandboxd.egress_link import DenialTally

    tally = DenialTally()
    for index in range(300):
        tally.add(2, ("not_allowed", f"n{index}.example", None))
    tally.add(2, ("not_allowed", "n0.example", None))
    tally.add(1, ("ip_destination", "10.0.0.1", 22))
    tally.add(3, ("limit", "n0.example", 443))
    tally.summarized(1)
    total, denied = tally.take()
    assert total == 302 and len(denied) == ss.MAX_SUMMARY_DENIED
    assert denied[0] == {
        "reason": "not_allowed",
        "dest": "n0.example",
        "port": None,
        "count": 2,
    }
    assert sum(item["count"] for item in denied) <= total
    assert tally.take() == (0, [])
    # a sandbox's phases bound its revisions: reports under more are a link failure
    from chutes_sandboxd.egress_link import MAX_TALLY_REVISIONS

    for revision in range(MAX_TALLY_REVISIONS):
        tally.add(revision, ("not_allowed", "x.example", None))
    with pytest.raises(ValueError):
        tally.add(MAX_TALLY_REVISIONS, ("not_allowed", "x.example", None))
    tally.add(0, ("not_allowed", "x.example", None))  # a known revision still counts


@pytest.mark.asyncio
async def test_a_bootstrap_fallback_keeps_its_summary_without_counts(tmp_path):
    """A close before ``begin`` whose egress service died: a bootstrap summary never carries
    counts (the chain's bootstrap boundary), so the reported denial leaves it unknown, and the
    chain is complete."""
    stack = await Stack().start(tmp_path)
    h = stack.h
    assert stack.policy.dns("evil.org", 1) == ("refused", "not_allowed")
    await _until(lambda: stack.sandboxd_link.tally.total(0) == 1)
    stack.egress.writer.transport.abort()
    await _until(lambda: stack.sandboxd_link.fenced_for_life)
    await h.daemon.close(_close_body(h))
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["data"]["phase"] == "bootstrap"
    assert summary["data"]["denied_total"] is None and summary["data"]["denied"] is None
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


# A report the workload shapes never breaks the link ------------------------


def _root_query(ident: int = 7) -> bytes:
    """``dig . NS``: a standard query whose name is the root, the empty name."""
    import struct

    return (
        struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0)
        + b"\x00"
        + struct.pack("!2H", 2, 1)
    )


async def _relays(stack) -> bool:
    """An allowed connection is admitted and relayed (the slot's egress still works)."""
    reader, writer = await stack.connect_client()
    try:
        data = await asyncio.wait_for(reader.read(5), 3)
    finally:
        writer.close()
    return data == b"echo:"


@pytest.mark.asyncio
async def test_a_root_name_query_is_counted_and_keeps_the_link(tmp_path):
    """A container's ``dig . NS`` is a denial whose ``dest`` is the empty name. sandboxd took its
    report as malformed and dropped the link for the sandbox's life (its allowed connections then
    hung, and its denial counts became null). The report takes the summary's own rule, which allows
    the empty name: the link stays up, the slot's egress keeps working, and the denial is counted,
    in the service's own summary and in sandboxd's after the service dies."""
    from chutes_sandbox_egress.resolver import respond

    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    reply = respond(stack.policy, _root_query())
    assert reply is not None and reply[3] & 0x0F == 5  # REFUSED, answered
    await _until(lambda: stack.sandboxd_link.tally.total(1) == 1)
    assert stack.sandboxd_link.connected and not stack.sandboxd_link.fenced_for_life
    assert await _relays(stack)
    await h.daemon.advance(
        {
            "request_id": "key:" + "f" * 64,
            "caller_kind": "password",
            "to": "grading",
            "if_revision": 1,
        }
    )
    agent = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert agent["observer"] == "egress"
    assert ("not_allowed", "", None, 1) in _denied(agent["data"])
    # the same name in the next phase, then the service dies: sandboxd's summary has it
    assert respond(stack.policy, _root_query(8)) is not None
    await _until(lambda: stack.sandboxd_link.tally.total(2) == 1)
    stack.egress.writer.transport.abort()
    await _until(lambda: stack.sandboxd_link.fenced_for_life)
    await h.daemon.close(_close_body(h))
    grading = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert grading["observer"] == "sandboxd" and grading["data"]["phase"] == "grading"
    assert grading["data"]["denied_total"] == 1
    assert _denied(grading["data"]) == {("not_allowed", "", None, 1)}
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


@pytest.mark.asyncio
async def test_a_connection_to_port_0_is_reset_uncounted_and_keeps_the_link(tmp_path):
    """A TCP connect to port 0 reached the broker with its original port 0, which no record can name
    (a denial's port is at least 1, or null); sandboxd took the report as malformed and the slot
    lost its egress for good. The service counts a denial only by the summary's rule, so it resets
    such a connection without a denial or a report: the link stays up, later connections relay, and
    the close's counts are known."""
    stack = await Stack().start(tmp_path)
    h = stack.h
    await h.begin()
    # a DNS refusal, then the connect to port 0: reset, nothing relayed
    await _probe_denials(stack, destination=("192.0.2.10", 0))
    await _probe_denials(stack)  # the ordinary denials still count
    await _until(lambda: stack.sandboxd_link.tally.total(1) == 3)
    assert stack.sandboxd_link.connected and not stack.sandboxd_link.fenced_for_life
    assert await _relays(stack)
    await h.daemon.close(_close_body(h))
    summary = [r for r in records(h) if r["op"] == "egress_summary"][-1]
    assert summary["observer"] == "egress" and summary["data"]["denied_total"] == 3
    assert _denied(summary["data"]) == {
        ("not_allowed", "evil.org", None, 2),
        ("ip_destination", "192.0.2.10", 8001, 1),
    }
    assert h.check()["state"] == "complete", h.check()
    await stack.stop()


def _summary_takes(reason, dest, port) -> bool:
    """Whether a signed ``egress_summary`` listing the denial validates (the record's rule)."""
    data = {
        "phase": "agent",
        "accepted": 0,
        "denied_total": 1,
        "denied": [{"reason": reason, "dest": dest, "port": port, "count": 1}],
        "udp_drops": 0,
        "icmp_drops": 0,
    }
    try:
        ss._event_data_ok("egress_summary", data, "summary")
    except ss.SessionError:
        return False
    return True


def _report_taken(revision, reason, dest, port) -> bool:
    """Whether sandboxd takes the ``denied`` report (else a link failure)."""
    from chutes_sandboxd.egress_link import _report

    report = {"type": "denied", "revision": revision}
    report.update(reason=reason, dest=dest, port=port)
    try:
        _report(report)
    except ValueError:
        return False
    return True


def test_a_report_takes_exactly_the_summarys_rule_for_a_denial():
    """One rule (``ss.check_denial``) for a denial: sandboxd takes a report exactly when the
    signed summary's rule takes its entry, and the policy counts and reports only those (its
    ``dest`` cut to 253 characters first), so no denial the service counts is refused by
    sandboxd."""
    cases = {
        ("not_allowed", "", None): True,  # a query for the root name
        ("not_allowed", "x" * 253, None): True,
        ("not_allowed", "x" * 254, None): False,
        ("ip_destination", "192.0.2.10", 0): False,  # no record names port 0
        ("ip_destination", "192.0.2.10", 1): True,
        ("ip_destination", "192.0.2.10", 65535): True,
        ("made_up", "evil.org", None): False,
        ("not_allowed", None, None): False,
    }
    for key, expected in cases.items():
        assert ss.denial_ok(*key) is expected, key
        assert _summary_takes(*key) is expected, key
        assert _report_taken(1, *key) is expected, key

    class Reporter:
        def __init__(self):
            self.reports = []

        def report_denial(self, revision, reason, dest, port):
            assert _report_taken(revision, reason, dest, port)
            self.reports.append((reason, dest, port))
            return True

    policy = Policy(PLATFORM)
    policy.reporter = reporter = Reporter()
    assert policy.deny("not_allowed", "", None)
    assert policy.deny("not_allowed", "y" * 300, None)  # cut to 253, then reported
    assert not policy.deny("ip_destination", "192.0.2.10", 0)
    assert policy.deny("ip_destination", "192.0.2.10", 65535)
    assert reporter.reports == [
        ("not_allowed", "", None),
        ("not_allowed", "y" * 253, None),
        ("ip_destination", "192.0.2.10", 65535),
    ]
    assert policy.denied_total == 3

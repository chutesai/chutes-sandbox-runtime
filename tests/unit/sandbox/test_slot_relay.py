"""memberd's ``POST /slots/start`` relays a warm start to the agent's local socket and the agent's
answer back, both byte for byte; memberd parses neither. The agent's socket takes memberd only. A
start redelivered after a lost answer gets the agent's recorded ack.

memberd's app is its real one, the ``build_app``, which mounts the route with ``add_routes``
(``warm_stub.memberd_app``: its middleware and ``client_max_size=1024``), served by aiohttp's test
server; the agent's socket is a real AF_UNIX socket. Function-based tests.
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox import slot_relay, warm
from chutes_sandbox.slot_relay import (
    MAX_START_BYTES,
    AgentStartSocket,
    json_start_handler,
    relay_start,
)
from chutes_sandbox_common import sandbox_session as ss

from .warm_stub import WarmStartStub, memberd_app, slot_payload, warm_member

MEMBERD = "0::/chutes.slice/chutes-control.slice/chutes-sandbox-member.service\n"
AGENT = "0::/chutes.slice/chutes-control.slice/chutes-agent.service\n"


async def _error(response) -> str:
    """memberd's own error: the body, ``{"error_code", "message"}``; returns the code."""
    body = json.loads(await response.read())
    assert set(body) == {"error_code", "message"}, body
    assert isinstance(body["message"], str) and body["message"]
    assert response.content_type == "application/json"
    return body["error_code"]


class Recorder:
    """The agent's handler: records each body and answers ``answer(body)``."""

    def __init__(self, answer=lambda body: b'{"status":"ok"}'):
        self.bodies: list[bytes] = []
        self.answer = answer

    async def __call__(self, body: bytes) -> bytes:
        self.bodies.append(body)
        return self.answer(body)


async def _relay(tmp_path, handler, **socket_kwargs):
    path = tmp_path / "a" / "start.sock"
    agent = AgentStartSocket(
        handler,
        path=path,
        peer_ok=socket_kwargs.pop("peer_ok", lambda w: True),
        **socket_kwargs,
    )
    await agent.start()
    client = TestClient(TestServer(memberd_app(socket_path=path, timeout=5)))
    await client.start_server()
    return agent, client, path


BODIES = [
    # canonical, as sandbox-api sends it
    ss.canonical({"sandbox_id": "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d", "x": [1, 2]}),
    # not canonical: spacing, key order, escapes and non-ASCII text stay as they are
    b'{ "b" : 1,\n "a" : "\\u00e9\xc3\xa9" }\n',
    # not JSON at all (memberd parses nothing)
    b"\x00\xff\x01 not json",
    # large: a long environment
    json.dumps({"env": {f"V{i}": "v" * 200 for i in range(2000)}}).encode(),
    b"",
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body", BODIES, ids=["canonical", "spaced", "binary", "large", "empty"]
)
async def test_the_relay_passes_payloads_byte_for_byte(tmp_path, body):
    answers = {
        True: b'{"detail":"{\\"session_sha256\\":\\"aa\\"}","status":"ok"}',
        False: b"\x01\x02 agent bytes \xff",
    }
    recorder = Recorder(lambda received: answers[received == body])
    agent, client, _path = await _relay(tmp_path, recorder)
    try:
        response = await client.post("/slots/start", data=body)
        assert response.status == 200
        assert await response.read() == answers[True]
        assert recorder.bodies == [body]
    finally:
        await client.close()
        await agent.close()


@pytest.mark.asyncio
async def test_concurrent_starts_each_get_their_own_answer(tmp_path):
    agent, client, _path = await _relay(
        tmp_path, Recorder(lambda body: b"answer:" + body)
    )
    try:
        bodies = [f'{{"n":{n}}}'.encode() for n in range(20)]
        responses = await asyncio.gather(
            *(client.post("/slots/start", data=body) for body in bodies)
        )
        answers = [await response.read() for response in responses]
        assert answers == [b"answer:" + body for body in bodies]
    finally:
        await client.close()
        await agent.close()


@pytest.mark.asyncio
async def test_an_oversized_start_is_refused_before_the_agent(tmp_path):
    recorder = Recorder()
    agent, client, _path = await _relay(tmp_path, recorder)
    try:
        response = await client.post("/slots/start", data=b" " * (MAX_START_BYTES + 1))
        assert response.status == 413
        assert await _error(response) == "body_too_large"
        assert recorder.bodies == []
    finally:
        await client.close()
        await agent.close()


@pytest.mark.asyncio
async def test_the_route_on_memberds_app_takes_a_start_up_to_its_own_bound(tmp_path):
    """The app bounds request bodies at 1024 bytes (``client_max_size``); the route reads its
    body as a stream, so its bound is ``MAX_START_BYTES``, not the app's."""
    recorder = Recorder()
    agent, client, _path = await _relay(tmp_path, recorder)
    try:
        assert client.server.app._client_max_size == 1024
        body = b"x" * MAX_START_BYTES
        response = await client.post("/slots/start", data=body)
        assert response.status == 200
        assert recorder.bodies == [body]
    finally:
        await client.close()
        await agent.close()


@pytest.mark.asyncio
async def test_a_start_redelivered_after_a_lost_answer_gets_the_recorded_ack(
    tmp_path, monkeypatch
):
    """The redelivery case: memberd gives up (504) after the agent took the prepared slot,
    created the container and was handing off. sandbox-api resends the same bytes; the agent answers
    them from its record (the ``MemberStarter.start`` replay, which the stand-in follows), byte for
    byte the same each time, and never starts the sandbox twice."""
    td, store, slots = await warm_member(tmp_path)
    payload = slot_payload(3)
    for index in (3, 4):
        await slots.prepare(
            index=index, slot_class="small", cpuset="1", images=[payload["image"]]
        )
    stub = WarmStartStub(td, store, slots)
    prepared_creates = len(td.podman_calls)  # each prepared slot's own container (W5B)
    handing_off = asyncio.Event()
    release = asyncio.Event()
    real_hand_off = warm.hand_off

    async def slow_hand_off(*args, **kwargs):
        handing_off.set()
        await release.wait()
        return await real_hand_off(*args, **kwargs)

    monkeypatch.setattr(warm, "hand_off", slow_hand_off)
    path = tmp_path / "a" / "start.sock"
    agent = AgentStartSocket(
        json_start_handler(stub.start), path=path, peer_ok=lambda writer: True
    )
    await agent.start()
    client = TestClient(TestServer(memberd_app(socket_path=path, timeout=1.0)))
    await client.start_server()
    body = ss.canonical(payload)
    try:
        lost = await client.post("/slots/start", data=body)
        assert lost.status == 504 and await _error(lost) == "agent_timeout"
        assert handing_off.is_set()  # the slot was taken and its container created
        # the redelivery waits for the agent's lock while the first delivery finishes
        redelivered = asyncio.ensure_future(client.post("/slots/start", data=body))
        await asyncio.sleep(0.05)
        release.set()
        response = await redelivered
        assert response.status == 200
        answer = await response.read()
        ack = json.loads(answer)
        assert ack["status"] == "ok", ack
        assert json.loads(ack["detail"])["start_request_sha256"] == (
            ss.canonical_sha256(payload)
        )
        again = await client.post("/slots/start", data=body)
        assert again.status == 200 and await again.read() == answer
        # one start: one slot taken, one container, one handoff
        assert stub.started == 1
        assert [slot.index for slot in slots.ready()] == [4]
        assert slots.by_sandbox_id(payload["sandbox_id"]).index == 3
        assert sorted(td.launched) == ["slot-3-0"]
        creates = [
            call
            for call in td.podman_calls[prepared_creates:]
            if [item for item in call[1:] if not item.startswith("--")][:1]
            == ["create"]
        ]
        assert len(creates) == 1
        # another start of the same sandbox id is not this one
        other = await client.post(
            "/slots/start", data=ss.canonical({**payload, "extra": 1})
        )
        refused = json.loads(await other.read())
        assert refused["status"] == "failed"
        assert json.loads(refused["detail"])["code"] == "already_started"
        assert stub.started == 1
    finally:
        release.set()
        await client.close()
        await agent.close()


@pytest.mark.asyncio
async def test_an_absent_agent_socket_is_agent_unavailable(tmp_path):
    client = TestClient(TestServer(memberd_app(socket_path=tmp_path / "none.sock")))
    await client.start_server()
    try:
        response = await client.post("/slots/start", data=b"{}")
        assert response.status == 503
        assert await _error(response) == "agent_unavailable"
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_an_agent_that_closes_without_an_answer_or_never_answers(tmp_path):
    async def silent(body: bytes) -> bytes:
        return b""

    agent, client, path = await _relay(tmp_path, silent)
    try:
        response = await client.post("/slots/start", data=b"{}")
        assert response.status == 502
        assert await _error(response) == "agent_no_answer"
    finally:
        await client.close()
        await agent.close()

    async def stuck(body: bytes) -> bytes:
        await asyncio.Event().wait()

    agent = AgentStartSocket(stuck, path=path, peer_ok=lambda w: True)
    await agent.start()
    try:
        with pytest.raises(slot_relay.RelayError) as caught:
            await relay_start(b"{}", socket_path=path, timeout=0.2)
        assert (caught.value.code, caught.value.status) == ("agent_timeout", 504)
    finally:
        await agent.close()


def _proc(tmp_path, cgroup: str):
    proc = tmp_path / "proc"
    (proc / str(os.getpid())).mkdir(parents=True, exist_ok=True)
    (proc / str(os.getpid()) / "cgroup").write_text(cgroup)
    return proc


@pytest.mark.asyncio
async def test_the_agents_socket_takes_memberd_only(tmp_path):
    """The real SO_PEERCRED of the test process, its cgroup in a fake /proc (memberd's, then the
    agent's own), the test's uid as root's."""
    recorder = Recorder()
    proc = _proc(tmp_path, MEMBERD)
    path = tmp_path / "a" / "start.sock"
    agent = AgentStartSocket(recorder, path=path, proc_root=proc, root_uid=os.getuid())
    await agent.start()
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert oct(path.parent.stat().st_mode & 0o777) == "0o700"
    try:
        assert await relay_start(b'{"a":1}', socket_path=path, timeout=5) == (
            b'{"status":"ok"}'
        )
        (proc / str(os.getpid()) / "cgroup").write_text(AGENT)
        with pytest.raises(slot_relay.RelayError) as caught:
            await relay_start(b'{"a":2}', socket_path=path, timeout=5)
        assert caught.value.code == "agent_no_answer"
        assert recorder.bodies == [b'{"a":1}'] and agent.refused == 1
    finally:
        await agent.close()
    assert not path.exists()


@pytest.mark.asyncio
async def test_a_handler_that_raises_leaves_the_start_unanswered(tmp_path):
    async def broken(body: bytes) -> bytes:
        raise RuntimeError("boom")

    agent, client, _path = await _relay(tmp_path, broken)
    try:
        response = await client.post("/slots/start", data=b"{}")
        assert response.status == 502
        assert await _error(response) == "agent_no_answer"
    finally:
        await client.close()
        await agent.close()


def test_the_agents_socket_is_outside_the_agents_hidden_directory():
    """memberd's unit hides /run/chutes-agent as sandboxd's does, so the agent's socket is
    under /run/chutes-sandbox (the host's own path for it, too)."""
    from chutes_sandbox.host import Host

    assert slot_relay.AGENT_START_SOCKET == Host().paths.agent_socket
    assert str(slot_relay.AGENT_START_SOCKET).startswith("/run/chutes-sandbox/")
    assert not str(slot_relay.AGENT_START_SOCKET).startswith("/run/chutes-agent")


@pytest.mark.asyncio
async def test_the_agents_handler_starts_the_payload_and_answers_canonical_json():
    started = []

    async def start(payload):
        started.append(payload)
        return {"status": "ok", "detail": '{"x":1}'}

    handle = json_start_handler(start)
    assert await handle(b'{ "sandbox_id": "s" }') == ss.canonical(
        {"detail": '{"x":1}', "status": "ok"}
    )
    assert started == [{"sandbox_id": "s"}]
    refused = json.loads(await handle(b"\xff not json"))
    assert refused["status"] == "failed"
    assert json.loads(refused["detail"])["code"] == "body_invalid"
    assert len(started) == 1

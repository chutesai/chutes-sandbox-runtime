"""The shared member's prepared slots on the ``MemberStarter``, and
the warm start through memberd's relay.

On ``warm_member_fakes.WarmMemberTD`` (the fake shared TD; memberd's real ledger behind its real
local socket; each warm sandboxd's handoff checked by sandboxd's own ``load_warm_launch``):

* ``prepare_slots`` prepares slots under their tokens, has memberd append ``slot_prepare`` for
  each (signed, with its time), and holds each one's index and capacity;
* a start memberd relays (``POST /slots/start`` on memberd's real app, to the agent's start
  socket the claim serves) takes the prepared slot of its index: only the steps that need the
  start run, its ``slot_open`` takes the ``slot_prepare`` in the ledger, and its session and
  chain bind to the ledger as a cold slot's;
* discards (``slot_discard``), releases by token, refusals (another domain, another member,
  another class, before the claim, on an isolated shape), capacity, failures before and after
  ``slot_open``, and ``release_member``.

Every ledger is walked with ``check_member_ledger``. Function-based tests.
"""

from __future__ import annotations

import asyncio
import errno
import json

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox import container, dispatch, launch, storage
from chutes_sandbox.member import MemberStarter
from chutes_sandbox_common import sandbox_session as ss

from .fakes import START_V4
from .member_fakes import claims, shared_payload
from .warm_member_fakes import (
    WarmMemberTD,
    claimed,
    detail,
    member,
    memberd_app,
    prepare_payload,
    settle,
    slot_payload,
    warm_unit,
)

BASE = "shared_console_small_tdx"
SANDBOX_A = "1d7a52f0-4a41-4b8e-9f43-5f3a8b2c0a11"
SANDBOX_B = "2e8b63a1-5b52-4c9f-8a54-6a4b9c3d1b22"
SANDBOX_C = "3f9c74b2-6c63-4da0-9b65-7b5cad4e2c33"


def _image() -> dict:
    return shared_payload(BASE)["image"]


def _records(td: WarmMemberTD) -> list[dict]:
    return [entry["record"] for entry in td.ledger.entries]


def _kinds(td: WarmMemberTD) -> list[str]:
    return [record["kind"] for record in _records(td)]


async def _prepare(td, starter, prepare, *, discard=None, images=None):
    images = [_image()] if images is None else images
    for image in images:
        td.offer_image(image)
    return await starter.prepare_slots(
        prepare_payload(starter, prepare, images=images, discard=discard)
    )


async def _relay_client(td):
    client = TestClient(TestServer(memberd_app(td)))
    await client.start_server()
    return client


async def _relayed_start(client, payload) -> dict:
    response = await client.post("/slots/start", data=ss.canonical(payload))
    assert response.status == 200, await response.text()
    return json.loads(await response.read())


async def _done(td, starter, client=None):
    if client is not None:
        await client.close()
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


# --- prepare_slots ------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_prepare_slots_prepares_each_slot_under_its_token_and_records_it(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    ack = await _prepare(td, starter, [(0, "small"), (4, "medium")])
    assert ack["status"] == "ok", ack
    body = detail(ack)
    assert sorted(body) == START_V4["commands"]["prepare_slots"]["ok_detail_keys"]
    assert body["member_id"] == starter.claim_payload["member_id"]
    assert body["failed"] == [] and body["discarded"] == []
    prepared = {item["index"]: item for item in body["prepared"]}
    assert sorted(prepared) == [0, 4]
    assert prepared[0]["token"] == "slot-0-0" and prepared[4]["token"] == "slot-4-0"
    assert prepared[0]["class"] == "small" and prepared[4]["class"] == "medium"
    for item in prepared.values():
        assert sorted(item) == START_V4["commands"]["prepare_slots"]["prepared_keys"]
        assert item["images"] == [_image()["manifest_digest"]]
    # The ledger: member_open, then one signed slot_prepare per slot, with its time.
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_prepare"]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert [entry["token"] for entry in walked["prepared"]] == ["slot-0-0", "slot-4-0"]
    for entry, record in zip(walked["prepared"], _records(td)[1:]):
        assert entry["state"] == "ready" and entry["sandbox_id"] is None
        assert entry["prepared_at"] == record["wall_time"]
        assert entry["prepare_seq"] == record["seq"]
        item = prepared[entry["slot"]]
        assert item["prepare"] == {
            "seq": record["seq"],
            "sha256": walked["links"][record["seq"]],
        }
        assert (
            record["data"]["trust_domain_id"]
            == starter.claim_payload["trust_domain"]["id"]
        )
        assert record["data"]["cpuset"] == item["cpuset"]
    # Each slot's objects are made under its token, and its warm sandboxd waits.
    for token in ("slot-0-0", "slot-4-0"):
        assert (td.paths.cgroup_root / "chutes-sandboxes" / token).is_dir()
        assert f"sbx-{token}" in td.netns
        assert td.units[warm_unit(token)] == "active"
        assert td.units[launch.EGRESS_SOCKET.format(token)] == "active"
        assert (
            td.paths.run_root / "slots" / token.split("-")[1] / "handoff.sock"
        ).exists()
    # The table holds both indices.
    held = {entry.slot.index: entry.state for entry in starter.table.held()}
    assert held == {0: "prepared", 4: "prepared"}
    assert td.handoffs == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_prepare_slots_refuses_another_domain_or_member_and_changes_nothing(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    before = len(td.ledger.entries)
    other_domain = prepare_payload(
        starter,
        [(0, "small")],
        images=[_image()],
        trust_domain={"id": "e" * 64, "kind": "direct"},
    )
    ack = await starter.prepare_slots(other_domain)
    assert detail(ack)["code"] == "domain_mismatch"
    other_member = prepare_payload(
        starter,
        [(0, "small")],
        images=[_image()],
        member_id="4a0d85c3-7d74-4eb1-8c76-8c6dbe5f3d44",
    )
    assert detail(await starter.prepare_slots(other_member))["code"] == "body_invalid"
    unknown_class = prepare_payload(starter, [(0, "huge")], images=[_image()])
    assert detail(await starter.prepare_slots(unknown_class))["code"] == "class_refused"
    past = prepare_payload(starter, [(28, "small")], images=[_image()])
    assert detail(await starter.prepare_slots(past))["code"] == "body_invalid"
    unordered = prepare_payload(
        starter, [(3, "small"), (1, "small")], images=[_image()]
    )
    assert detail(await starter.prepare_slots(unordered))["code"] == "body_invalid"
    bad_token = prepare_payload(starter, [], images=[_image()], discard=["slot-01-0"])
    assert detail(await starter.prepare_slots(bad_token))["code"] == "body_invalid"
    assert len(td.ledger.entries) == before
    assert starter.table.held() == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_prepare_slots_needs_a_claimed_member_and_a_shared_shape(tmp_path):
    td = WarmMemberTD(tmp_path)
    starter = member(td)
    ack = await starter.prepare_slots({"discard": [], "images": [], "prepare": []})
    assert detail(ack)["code"] == "member_not_claimed"
    # The isolated shape's dispatch answers class_refused and changes nothing.
    from .fakes import FakeTD

    iso = FakeTD(tmp_path / "iso")
    runner = type(
        "Runner",
        (),
        {
            "server_id": START_V4["registrations"]["tdx"]["isolated"]["server_id"],
            "config": type(
                "C",
                (),
                {"provision_sentinel_path": "/nonexistent", "owner_ssh_user": "u"},
            )(),
        },
    )()
    handler = dispatch.build_sandbox_handler(runner, host=iso.host)
    refused = await handler("prepare_slots", {})
    assert detail(refused)["code"] == "class_refused"
    await td.stop_memberd()


# --- the warm start through the relay -----------------------------------------------------------


@pytest.mark.asyncio
async def test_a_relayed_start_takes_the_prepared_slot_and_runs_only_what_needs_the_start(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    ack = await _prepare(td, starter, [(2, "small")])
    (prepared,) = detail(ack)["prepared"]
    client = await _relay_client(td)
    calls, podman_calls = len(td.calls), len(td.podman_calls)
    payload = slot_payload(BASE, 2, "small", SANDBOX_A)
    answer = await _relayed_start(client, payload)
    assert answer["status"] == "ok", answer
    started = td.calls[calls:]
    # None of the preparation runs on the warm path: no namespace, no limit, no mount, no unit
    # start (the egress service started with the slot), no pull.
    assert ["systemctl", "start", launch.EGRESS_SERVICE.format("slot-2-0")] in td.calls[
        :calls
    ]
    for call in started:
        line = " ".join(call)
        for prefix in (
            "ip netns add",
            "systemctl set-property",
            "mount",
            "systemctl start",
        ):
            assert not line.startswith(prefix), line
    podman_words = [
        [item for item in call[1:] if not item.startswith("--")][:1]
        for call in td.podman_calls[podman_calls:]
    ]
    # The slot's prepared container (created and read back with the slot) is renamed for the
    # sandbox; no create, no read-back, no pull, no image inspect
    assert podman_words == [["rename"]]
    assert td.renamed == [("sbx-slot-2-0", container.container_name(SANDBOX_A))]
    assert _records(td)[1]["data"]["container_image"] == _image()["manifest_digest"]
    # The container is the sandbox's, in the slot's objects.
    created = td.created_by_name[container.container_name(SANDBOX_A)]
    assert "--cgroup-parent=/chutes-sandboxes/slot-2-0" in created
    assert "--network=ns:/run/netns/sbx-slot-2-0" in created
    assert f"--cpuset-cpus={prepared['cpuset']}" in created
    # The slot's sandboxd took one handoff and checked it as a cold sandboxd would.
    assert td.handoffs == ["slot-2-0"]
    started_launch = td.launches[SANDBOX_A]
    assert (
        started_launch.object_key == "slot-2-0" and started_launch.listen_port == 8102
    )
    session = started_launch.session
    ss.validate_session_v4(session)
    assert session["boundary"]["slot"] == ss.slot_block(2, "small")
    assert session["resources"]["cpu"]["cpuset"] == prepared["cpuset"]
    assert detail(answer) == {
        "session_sha256": ss.session_sha256(session),
        "start_request_sha256": ss.canonical_sha256(payload),
    }
    # The ledger: the slot_open of index 2 takes its slot_prepare, chained on the session's head.
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_open"]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    (entry,) = walked["prepared"]
    assert entry["state"] == "taken" and entry["sandbox_id"] == SANDBOX_A
    (opened,) = walked["slots"]
    assert entry["open_seq"] == opened["open_seq"] == 2
    assert started_launch.ledger_open == {"seq": 2, "sha256": walked["links"][2]}
    assert session["boundary"]["member"]["ledger_head_at_start"] == {
        "seq": 1,
        "sha256": walked["links"][1],
    }
    bound = ss.cotenants_of(
        walked,
        session,
        [
            {
                "op": "open",
                "data": {"boundary": {"ledger_head": started_launch.ledger_open}},
            }
        ],
    )
    assert bound["cotenants"] == [] and bound["cotenants_at_start"] == 0
    # A redelivery of the same bytes gets the recorded ack and takes nothing more.
    again = await _relayed_start(client, payload)
    assert again == answer and td.handoffs == ["slot-2-0"]
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_start_in_another_domain_never_takes_a_prepared_slot(tmp_path):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(1, "small")])
    client = await _relay_client(td)
    payload = slot_payload(BASE, 1, "small", SANDBOX_A)
    payload["boundary"]["trust_domain"] = {"id": "e" * 64, "kind": "direct"}
    answer = await _relayed_start(client, payload)
    assert detail(answer)["code"] == "domain_mismatch"
    # A start of another class at the prepared index is refused as the index is held.
    other_class = slot_payload(BASE, 1, "medium", SANDBOX_B)
    answer = await _relayed_start(client, other_class)
    assert (detail(answer)["code"], detail(answer)["reason"]) == (
        "slot_unavailable",
        "slot_live",
    )
    assert _kinds(td) == ["member_open", "slot_prepare"]
    assert td.ledger_check()["prepared"][0]["state"] == "ready"
    assert [e.state for e in starter.table.held()] == ["prepared"]
    assert td.handoffs == []
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_relayed_start_meets_every_check_of_the_command_handler(tmp_path):
    """The relayed start is the dispatch handler's start_sandbox: a restarted agent refuses
    it as it refuses a command-channel start."""
    td, starter = await claimed(tmp_path)
    runner = type(
        "Runner",
        (),
        {
            "server_id": START_V4["registrations"]["tdx"]["shared_vm"]["server_id"],
            "config": type(
                "C",
                (),
                {"provision_sentinel_path": "/nonexistent", "owner_ssh_user": "u"},
            )(),
        },
    )()
    handler = dispatch.build_sandbox_handler(runner, host=td.host, member=starter)
    assert starter.relay_start is not None
    # The member state file exists after the claim: a handler built now is a restarted agent's.
    assert handler.restarted
    client = await _relay_client(td)
    answer = await _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A))
    assert detail(answer)["code"] == "already_claimed"
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_warm_slot_released_is_torn_down_by_its_token_and_its_index_reprepared(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small")])
    client = await _relay_client(td)
    assert (await _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)))[
        "status"
    ] == "ok"
    ack = await starter.release_slot({"sandbox_id": SANDBOX_A})
    assert ack["status"] == "ok", ack
    released = detail(ack)
    assert released["status"] == "released" and released["slot"] == 0
    # Every object of the token is gone; the close head sandboxd reported is in slot_close.
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / "slot-0-0").exists()
    assert "sbx-slot-0-0" not in td.netns
    assert td.units[warm_unit("slot-0-0")] == "inactive"
    assert not (td.paths.run_root / "slot-0-0").exists()
    close = _records(td)[-1]
    assert close["kind"] == "slot_close" and close["data"]["status"] == "released"
    assert close["data"]["close"] is not None and SANDBOX_A in td.close_reports
    assert starter.table.held() == []
    assert starter.image_store.holds() == set()
    # The index is prepared again under its next generation.
    ack = await _prepare(td, starter, [(0, "small")])
    assert [item["token"] for item in detail(ack)["prepared"]] == ["slot-0-1"]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert [(e["token"], e["state"]) for e in walked["prepared"]] == [
        ("slot-0-0", "taken"),
        ("slot-0-1", "ready"),
    ]
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_discard_tears_down_ready_slots_and_reports_the_others_not_ready(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small"), (1, "small")])
    client = await _relay_client(td)
    assert (await _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)))[
        "status"
    ] == "ok"
    ack = await _prepare(td, starter, [], discard=["slot-0-0", "slot-1-0", "slot-9-0"])
    body = detail(ack)
    assert body["prepared"] == [] and body["failed"] == []
    by_token = {item["token"]: item for item in body["discarded"]}
    assert by_token["slot-1-0"]["status"] == "discarded"
    assert by_token["slot-1-0"]["discard"]["seq"] == len(td.ledger.entries) - 1
    # A taken slot and an unknown token are not ready: nothing happens to them.
    assert by_token["slot-0-0"] == {
        "discard": None,
        "index": None,
        "status": "not_ready",
        "token": "slot-0-0",
    }
    assert by_token["slot-9-0"]["status"] == "not_ready"
    assert _kinds(td)[-1] == "slot_discard"
    assert td.units[warm_unit("slot-1-0")] == "inactive"
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / "slot-1-0").exists()
    assert {e.slot.index: e.state for e in starter.table.held()} == {0: "live"}
    walked = td.ledger_check()
    assert [(e["token"], e["state"]) for e in walked["prepared"]] == [
        ("slot-0-0", "taken"),
        ("slot-1-0", "discarded"),
    ]
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_prepared_slot_holds_its_capacity(tmp_path):
    """c3-standard-8 on a member v2 (every claim): app memory 18.9 GiB, MemTotal less
    member v2's reserved memory. Four prepared medium slots hold 16 GiB of it,
    and a fifth is refused: a cold medium start does not fit, nor another preparation; two small
    slots fit beside them and a third does not.
    """
    td, starter = await claimed(tmp_path)
    ack = await _prepare(td, starter, [(index, "medium") for index in range(5)])
    assert [item["index"] for item in detail(ack)["prepared"]] == [0, 1, 2, 3]
    (failed,) = detail(ack)["failed"]
    assert (failed["index"], failed["reason"]) == (4, "memory_unavailable")
    payload = slot_payload(BASE, 10, "medium", SANDBOX_A)
    td.offer_image(payload["image"])
    refused = await starter.start(payload)
    assert (detail(refused)["code"], detail(refused)["reason"]) == (
        "slot_unavailable",
        "memory_unavailable",
    )
    ack = await _prepare(td, starter, [(11, "medium")])
    (failed,) = detail(ack)["failed"]
    assert failed == {
        "code": "slot_unavailable",
        "held": False,
        "index": 11,
        "reason": "memory_unavailable",
    }
    # Member v2's reserve leaves 2.9 GiB beside them: two small slots fit, a third does not.
    ack = await _prepare(td, starter, [(12, "small"), (13, "small"), (14, "small")])
    assert [item["index"] for item in detail(ack)["prepared"]] == [0, 1, 2, 3, 12, 13]
    (failed,) = detail(ack)["failed"]
    assert (failed["index"], failed["reason"]) == (14, "memory_unavailable")
    assert td.ledger_check()["state"] == "open"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_warm_start_failing_before_its_slot_open_discards_the_slot(
    tmp_path, monkeypatch
):
    """A start whose container differs from the prepared one (here its environment): the
    prepared container is removed and its own is created, and that create fails before
    ``slot_open``."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])

    async def failing_create(*args, **kwargs):
        from chutes_sandbox.errors import SessionFailed

        raise SessionFailed("podman create failed (test)")

    monkeypatch.setattr(container, "create_container", failing_create)
    payload = slot_payload(BASE, 3, "small", SANDBOX_A)
    payload["process"]["env"] = {"LANG": "C.UTF-8"}
    ack = await starter.start(payload)
    assert detail(ack)["code"] == "session_failed"
    assert "sbx-slot-3-0" in td.removed_containers
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_discard"]
    discard = _records(td)[-1]["data"]
    assert discard["token"] == "slot-3-0" and discard["status"] == "discarded"
    assert starter.table.held() == []
    assert td.ledger_check()["prepared"][0]["state"] == "discarded"
    assert td.units[warm_unit("slot-3-0")] == "inactive"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_warm_start_failing_after_its_slot_open_closes_the_slot(tmp_path):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    td.refuse_handoff.add("slot-3-0")
    ack = await starter.start(slot_payload(BASE, 3, "small", SANDBOX_A))
    assert detail(ack)["code"] == "session_failed"
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_open", "slot_close"]
    close = _records(td)[-1]["data"]
    assert close["status"] == "released" and close["sandbox_id"] == SANDBOX_A
    walked = td.ledger_check()
    assert walked["state"] == "open"
    assert walked["prepared"][0]["state"] == "taken"
    assert starter.table.held() == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_failed_prepared_teardown_quarantines_the_index(tmp_path):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(5, "small")])
    td.fail("ip netns delete sbx-slot-5-0")
    ack = await _prepare(td, starter, [], discard=["slot-5-0"])
    (item,) = detail(ack)["discarded"]
    assert item["status"] == "teardown_failed"
    record = _records(td)[-1]
    assert (
        record["kind"] == "slot_discard"
        and record["data"]["status"] == "teardown_failed"
    )
    assert record["data"]["teardown"]["netns"] == "failed"
    assert [e.state for e in starter.table.held()] == ["quarantined"]
    again = await _prepare(td, starter, [(5, "small")])
    assert detail(again)["failed"][0]["reason"] == "slot_quarantined"
    walked = td.ledger_check()
    assert walked["state"] == "open"
    assert walked["prepared"][0]["state"] == "teardown_failed"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_release_member_stops_prepared_slots_and_seals_them_in_the_ledger(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small"), (1, "small")])
    client = await _relay_client(td)
    assert (await _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)))[
        "status"
    ] == "ok"
    ack = await starter.release_member({})
    assert ack["status"] == "ok", ack
    assert td.units[warm_unit("slot-1-0")] == "inactive"
    walked = td.ledger_check()
    assert walked["state"] == "sealed"
    assert [(e["token"], e["state"]) for e in walked["prepared"]] == [
        ("slot-0-0", "taken"),
        ("slot-1-0", "closed"),
    ]
    # The relayed start socket is closed with the release: memberd answers agent_unavailable.
    response = await client.post(
        "/slots/start", data=ss.canonical(slot_payload(BASE, 2, "small", SANDBOX_B))
    )
    assert response.status == 503
    assert (await response.json())["error_code"] == "agent_unavailable"
    after = await starter.prepare_slots(
        prepare_payload(starter, [(2, "small")], images=[_image()])
    )
    assert detail(after)["code"] == "member_not_claimed"
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_refused_slot_prepare_tears_the_slot_down_and_frees_the_index(tmp_path):
    td, starter = await claimed(tmp_path)
    # memberd refuses a record its walk refuses: here, the ledger is sealed first.
    td.ledger.close("sigterm")
    ack = await _prepare(td, starter, [(0, "small")])
    assert ack["status"] == "ok"
    (failed,) = detail(ack)["failed"]
    assert failed["code"] == "session_failed" and failed["held"] is False
    assert starter.table.held() == []
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / "slot-0-0").exists()
    await _done(td, starter)


@pytest.mark.asyncio
async def test_concurrent_prepare_and_starts_keep_the_ledger_valid(tmp_path):
    """A prepare_slots command and warm and cold starts interleave step by step under the
    member's lock; every slot_open chains on its session's head and the walk stays open.
    """
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small"), (1, "small")])
    client = await _relay_client(td)
    cold = slot_payload(BASE, 6, "small", SANDBOX_C)
    td.offer_image(cold["image"])
    results = await asyncio.gather(
        _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)),
        _prepare(td, starter, [(2, "small"), (3, "small")]),
        _relayed_start(client, slot_payload(BASE, 1, "small", SANDBOX_B)),
        starter.start(cold),
    )
    assert results[0]["status"] == results[2]["status"] == results[3]["status"] == "ok"
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    states = {e["token"]: e["state"] for e in walked["prepared"]}
    assert states == {
        "slot-0-0": "taken",
        "slot-1-0": "taken",
        "slot-2-0": "ready",
        "slot-3-0": "ready",
    }
    assert sorted(s["sandbox_id"] for s in walked["slots"]) == sorted(
        [SANDBOX_A, SANDBOX_B, SANDBOX_C]
    )
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_the_member_serves_its_relay_socket_from_the_claim(tmp_path):
    td = WarmMemberTD(tmp_path)
    starter = member(td)
    assert not td.host.paths.agent_socket.exists()
    ack = await starter.claim(claims()["direct_tdx"])
    assert ack["status"] == "ok"
    assert td.host.paths.agent_socket.exists()
    assert oct(td.host.paths.agent_socket.parent.stat().st_mode & 0o777) == "0o700"
    await _done(td, starter)
    assert not td.host.paths.agent_socket.exists()


# A deadline never leaves a half-made entry; a start never waits ---------


def _hold_append(starter, kind: str, index: int):
    """Hold memberd's answer to the ``kind`` append of slot ``index``: ``(entered, gate)``."""
    original = starter.link.append
    entered, gate = asyncio.Event(), asyncio.Event()

    async def held(record_kind, data, *, expect_head):
        if record_kind == kind and data["slot"] == index:
            entered.set()
            await gate.wait()
        return await original(record_kind, data, expect_head=expect_head)

    starter.link.append = held
    return entered, gate


def _quarantined_refusal(ack) -> tuple:
    body = detail(ack)
    return body["code"], body["reason"]


@pytest.mark.asyncio
async def test_a_deadline_while_slot_prepare_is_in_flight_quarantines_the_index(
    tmp_path,
):
    """The command's deadline lands while ``slot_prepare``'s append is in flight. The slot is torn
    down and its index quarantined (memberd may still append the record): never left marked prepared
    without its link, so every later ``prepare_slots`` acks ok, a discard of its token is
    ``teardown_failed`` with its index (formerly ``not_ready``, which freed the index in
    sandbox-api's copy) and a start at the index is refused."""
    td, starter = await claimed(tmp_path)
    starter.start_deadline = 50.0
    entered, gate = _hold_append(starter, "slot_prepare", 0)
    task = asyncio.ensure_future(_prepare(td, starter, [(0, "small")]))
    await asyncio.wait_for(entered.wait(), 5)
    starter.test_clock.advance(60)
    first = await asyncio.wait_for(task, 5)
    assert detail(first)["code"] == "start_deadline"
    entry = starter.table.by_index[0]
    assert entry.state == "quarantined" and entry.held
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / "slot-0-0").exists()
    assert td.units[warm_unit("slot-0-0")] == "inactive"
    gate.set()
    second = await _prepare(td, starter, [(1, "small")])
    assert second["status"] == "ok", second
    assert [item["token"] for item in detail(second)["prepared"]] == ["slot-1-0"]
    third = await _prepare(td, starter, [(0, "small")], discard=["slot-0-0"])
    assert third["status"] == "ok", third
    body = detail(third)
    assert body["discarded"] == [
        # The agent holds the index quarantined: the token answers so, not ``not_ready``,
        # so sandbox-api keeps the index held too.
        {"discard": None, "index": 0, "status": "teardown_failed", "token": "slot-0-0"}
    ]
    assert body["failed"] == [
        {
            "code": "slot_unavailable",
            "held": True,
            "index": 0,
            "reason": "slot_quarantined",
        }
    ]
    assert [item["token"] for item in body["prepared"]] == ["slot-1-0"]
    refused = await starter.start(slot_payload(BASE, 0, "small", SANDBOX_A))
    assert _quarantined_refusal(refused) == ("slot_unavailable", "slot_quarantined")
    assert td.ledger_check()["state"] == "open"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_deadline_between_a_discards_teardown_and_its_record_quarantines_the_index(
    tmp_path,
):
    """The deadline lands after a discard tore the slot down and before its ``slot_discard`` went
    out. The index is quarantined (the ledger still holds the prepared slot), never left marked
    prepared over a discarded slot: a later discard of the token is ``teardown_failed`` with its
    index (formerly ``not_ready``), a start at the index is refused, and the
    member's other prepared slot is still taken by its start."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small"), (1, "small")])
    starter.start_deadline = 50.0
    original = starter.warm.discard
    torn, gate = asyncio.Event(), asyncio.Event()

    async def discard(slot):
        result = await original(slot)
        torn.set()
        await gate.wait()
        return result

    starter.warm.discard = discard
    task = asyncio.ensure_future(_prepare(td, starter, [], discard=["slot-0-0"]))
    await asyncio.wait_for(torn.wait(), 5)
    starter.test_clock.advance(60)
    first = await asyncio.wait_for(task, 5)
    assert detail(first)["code"] == "start_deadline"
    assert starter.table.by_index[0].state == "quarantined"
    starter.warm.discard = original
    gate.set()
    again = await _prepare(td, starter, [(0, "small")], discard=["slot-0-0"])
    assert again["status"] == "ok", again
    body = detail(again)
    # The agent holds the index quarantined: the token answers so, not ``not_ready``.
    assert body["discarded"] == [
        {"discard": None, "index": 0, "status": "teardown_failed", "token": "slot-0-0"}
    ]
    assert body["failed"] == [
        {
            "code": "slot_unavailable",
            "held": True,
            "index": 0,
            "reason": "slot_quarantined",
        }
    ]
    assert [item["token"] for item in body["prepared"]] == ["slot-1-0"]
    refused = await starter.start(slot_payload(BASE, 0, "small", SANDBOX_A))
    assert _quarantined_refusal(refused) == ("slot_unavailable", "slot_quarantined")
    taken = await starter.start(slot_payload(BASE, 1, "small", SANDBOX_B))
    assert taken["status"] == "ok", taken
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert {e["token"]: e["state"] for e in walked["prepared"]} == {
        "slot-0-0": "ready",
        "slot-1-0": "taken",
    }
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_warm_start_never_waits_for_a_slot_preparation(tmp_path):
    """A make-up ``prepare_slots`` whose slot's sandboxd is still starting (up to its READY=1, here
    held until the test lets it go) does not hold the member's lock: a warm start relayed meanwhile
    takes its prepared slot and is answered, and a start at the index being prepared is refused
    (held, never taken half-made)."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small")])
    client = await _relay_client(td)
    original_run = td.host.runner
    preparing, release = asyncio.Event(), asyncio.Event()

    async def run(argv, timeout=None, input=None):
        if list(argv[:3]) == ["systemctl", "start", warm_unit("slot-1-0")]:
            preparing.set()
            await release.wait()
        return await original_run(argv, timeout, input)

    td.host.runner = run
    make_up = asyncio.ensure_future(_prepare(td, starter, [(1, "small")]))
    await asyncio.wait_for(preparing.wait(), 5)
    assert starter.table.by_index[1].state == "preparing"
    answer = await asyncio.wait_for(
        _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)), 5
    )
    assert answer["status"] == "ok", answer
    refused = await asyncio.wait_for(
        _relayed_start(client, slot_payload(BASE, 1, "small", SANDBOX_B)), 5
    )
    assert (detail(refused)["code"], detail(refused)["reason"]) == (
        "slot_unavailable",
        "slot_live",
    )
    assert not make_up.done()
    release.set()
    ack = await asyncio.wait_for(make_up, 5)
    assert [item["token"] for item in detail(ack)["prepared"]] == ["slot-1-0"]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert {e["token"]: e["state"] for e in walked["prepared"]} == {
        "slot-0-0": "taken",
        "slot-1-0": "ready",
    }
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_warm_start_never_waits_for_a_slot_discard(tmp_path):
    """A discard's teardown (here its namespace's removal, held) does not hold the member's lock: a
    warm start of another prepared slot is answered meanwhile, and the discarded slot's index is
    held until its ``slot_discard``."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small"), (1, "small")])
    client = await _relay_client(td)
    original_run = td.host.runner
    tearing, release = asyncio.Event(), asyncio.Event()

    async def run(argv, timeout=None, input=None):
        if list(argv[:4]) == ["ip", "netns", "delete", "sbx-slot-1-0"]:
            tearing.set()
            await release.wait()
        return await original_run(argv, timeout, input)

    td.host.runner = run
    discard = asyncio.ensure_future(_prepare(td, starter, [], discard=["slot-1-0"]))
    await asyncio.wait_for(tearing.wait(), 5)
    assert starter.table.by_index[1].state == "discarding"
    answer = await asyncio.wait_for(
        _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)), 5
    )
    assert answer["status"] == "ok", answer
    refused = await starter.start(slot_payload(BASE, 1, "small", SANDBOX_B))
    assert detail(refused)["reason"] == "slot_live"
    release.set()
    ack = await asyncio.wait_for(discard, 5)
    assert [item["status"] for item in detail(ack)["discarded"]] == ["discarded"]
    assert 1 not in starter.table.by_index
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert {e["token"]: e["state"] for e in walked["prepared"]} == {
        "slot-0-0": "taken",
        "slot-1-0": "discarded",
    }
    await _done(td, starter, client)


def test_the_member_starter_takes_a_relay_peer_check():
    import inspect

    assert "relay_peer_ok" in inspect.signature(MemberStarter).parameters


def test_the_contract_vectors_name_the_agents_prepare_slots_and_the_relay():
    """``sandbox_start_v4.json`` (the contract chutes-api copies) states the agent's
    ``prepare_slots`` and memberd's relay as this code has them."""
    from chutes_sandbox import payload as payloads
    from chutes_sandbox import slot_relay

    command = START_V4["commands"]["prepare_slots"]
    assert command["payload_keys"] == sorted(payloads.PREPARE_KEYS)
    assert command["prepare_max"] == payloads.PREPARED_SLOTS_MAX
    assert command["images_max"] == ss.PREPARED_IMAGES_MAX
    relay = START_V4["relay"]
    assert relay["route"] == slot_relay.ROUTE
    assert relay["max_body_bytes"] == slot_relay.MAX_START_BYTES
    assert set(relay["errors"]) == set(slot_relay.RELAY_MESSAGES)
    assert relay["port"] == launch.MEMBER_PORT


@pytest.mark.asyncio
@pytest.mark.parametrize("fill", ["inodes", "blocks"])
async def test_a_warm_slot_its_workload_filled_to_its_limit_is_released(
    tmp_path, monkeypatch, fill
):
    """A taken prepared slot's teardown removes
    its container with a podman that keeps ``CAP_SYS_RESOURCE``, as the cold slot's does, so a
    slot its workload filled to its inode or block limit is released, not quarantined.
    """
    real = ss.slot_inode_limit
    monkeypatch.setattr(
        ss,
        "slot_inode_limit",
        lambda row, slot_class: 64 if slot_class == "small" else real(row, slot_class),
    )
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(0, "small")])
    client = await _relay_client(td)
    assert (await _relayed_start(client, slot_payload(BASE, 0, "small", SANDBOX_A)))[
        "status"
    ] == "ok"
    project = ss.slot_project_quota_id(0)
    upper = td.paths.scratch_root / "slot-0-0" / "overlay" / "w" / "diff"
    with pytest.raises(OSError) as raised:
        if fill == "inodes":
            for count in range(100000):
                td.quota.touch(upper / f"f{count}")
        else:
            used = td.quota.usage(storage.SCRATCH_DEVICE, project).used_bytes
            td.quota.write(upper / "big", td.quota.limits[project] - used)
            td.quota.write(upper / "big", 4096)
    assert raised.value.errno == errno.EDQUOT
    ack = await starter.release_slot({"sandbox_id": SANDBOX_A})
    assert ack["status"] == "ok", ack
    assert detail(ack)["status"] == "released", ack
    close = _records(td)[-1]
    assert close["kind"] == "slot_close" and close["data"]["status"] == "released"
    assert set(close["data"]["teardown"].values()) == {"removed"}
    assert td.state_db_failures == []
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0
    assert starter.table.held() == []
    await _done(td, starter, client)


@pytest.mark.asyncio
async def test_a_deadline_during_an_abandoned_slots_teardown_quarantines_the_index(
    tmp_path,
):
    """memberd refuses a slot_prepare, and the command's deadline cuts the abandoned slot's
    teardown. The entry was left ``discarding`` for good (later commands answered ``slot_live``) and
    its waiting sandboxd stayed active through the member's release. The index is now quarantined,
    and the release stops the waiting sandboxd."""
    from chutes_sandboxd.member_link import AppendRefused

    td, starter = await claimed(tmp_path)
    starter.start_deadline = 50.0
    original_append = starter.link.append

    async def refuse(kind, data, *, expect_head):
        if kind == "slot_prepare":
            raise AppendRefused("refused (test)")
        return await original_append(kind, data, expect_head=expect_head)

    starter.link.append = refuse
    original = starter.warm.discard
    torn, gate = asyncio.Event(), asyncio.Event()

    async def discard(slot):
        torn.set()
        await gate.wait()
        return await original(slot)

    starter.warm.discard = discard
    task = asyncio.ensure_future(_prepare(td, starter, [(0, "small")]))
    await asyncio.wait_for(torn.wait(), 5)
    starter.test_clock.advance(60)
    assert detail(await asyncio.wait_for(task, 5))["code"] == "start_deadline"
    assert starter.table.by_index[0].state == "quarantined"
    starter.warm.discard = original
    starter.link.append = original_append
    gate.set()
    again = detail(await _prepare(td, starter, [(0, "small")]))
    assert [(item["index"], item["reason"]) for item in again["failed"]] == [
        (0, "slot_quarantined")
    ]
    refused = detail(await starter.start(slot_payload(BASE, 0, "small", SANDBOX_A)))
    assert refused["code"] == "slot_unavailable"
    assert refused["reason"] == "slot_quarantined"
    assert td.units[warm_unit("slot-0-0")] == "active"
    assert (await starter.release_member({}))["status"] == "ok"
    assert td.units[warm_unit("slot-0-0")] == "inactive"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_warm_start_of_an_image_with_more_files_than_its_class_names_the_cause(
    tmp_path, monkeypatch
):
    """A warm start whose image's copy reaches the slot's inode limit at its create fails
    ``slot_unavailable`` with reason ``image_too_many_files`` (the cause named for the caller), the
    prepared slot is discarded as any warm start that failed before its ``slot_open``, and its store
    is removed with its project empty."""
    real = ss.slot_inode_limit
    monkeypatch.setattr(
        ss,
        "slot_inode_limit",
        lambda row, slot_class: 64 if slot_class == "small" else real(row, slot_class),
    )
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    payload = slot_payload(BASE, 3, "small", SANDBOX_A)
    payload["image"] = {**payload["image"], "manifest_digest": "sha256:" + "d" * 64}
    td.offer_image(payload["image"], files=100)
    ack = detail(await starter.start(payload))
    assert (ack["code"], ack["reason"]) == (
        "slot_unavailable",
        "image_too_many_files",
    ), ack
    assert "64 files" in ack["message"]
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_discard"]
    assert _records(td)[-1]["data"]["status"] == "discarded"
    assert starter.table.held() == []
    project = ss.slot_project_quota_id(3)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_warm_copy_refused_at_its_quota_names_the_cause_past_a_long_path_and_warnings(
    tmp_path, monkeypatch
):
    """The warm start's create reads EDQUOT from podman's whole stderr too, so a deep path and
    warning lines before podman's error still name the cause.
    """
    real = ss.slot_inode_limit
    monkeypatch.setattr(
        ss,
        "slot_inode_limit",
        lambda row, slot_class: 64 if slot_class == "small" else real(row, slot_class),
    )
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    td.copy_dir = (
        "app/node_modules/.pnpm/@typescript-eslint+typescript-estree@6.21.0_typescript@5.4.5/"
        "node_modules/@typescript-eslint/typescript-estree/dist/create-program/"
        "getWatchProgramsForProjects/" + "d" * 40
    )
    td.create_warnings = [
        'time="2026-11-03T18:00:00Z" level=warning msg="The cgroupv2 manager is set to '
        'systemd but there is no systemd user session available"'
    ] * 2
    payload = slot_payload(BASE, 3, "small", SANDBOX_A)
    payload["image"] = {**payload["image"], "manifest_digest": "sha256:" + "d" * 64}
    td.offer_image(payload["image"], files=100)
    ack = detail(await starter.start(payload))
    assert (ack["code"], ack["reason"]) == (
        "slot_unavailable",
        "image_too_many_files",
    ), ack
    assert "64 files" in ack["message"] and "disk quota exceeded" in ack["message"]
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_discard"]
    project = ss.slot_project_quota_id(3)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0
    await _done(td, starter)


# --- the member's lower-layer mode on the warm path ------------------------


@pytest.mark.parametrize("copies", [False, True])
@pytest.mark.asyncio
async def test_a_big_warm_image_is_prepared_only_on_an_idmapped_shared_member(
    tmp_path, copies
):
    """A warm image larger than the small class's quota: an idmapped_shared member prepares a
    small slot holding it and a warm start of it runs; a per_slot_copy member refuses the slot
    (the size rule at the agent: ``image_exceeds_slot_class``) and appends nothing for it."""
    td, starter = await claimed(tmp_path, copies=copies)
    big = {**_image(), "manifest_digest": "sha256:" + "b" * 64}
    td.offer_image(big, size=3 * 1024**3)
    ack = await starter.prepare_slots(
        prepare_payload(starter, [(3, "small")], images=[big])
    )
    body = detail(ack)
    if copies:
        assert _records(td)[0]["data"]["lower_layers"] == "per_slot_copy"
        assert [(item["index"], item["reason"]) for item in body["failed"]] == [
            (3, "image_exceeds_slot_class")
        ]
        assert body["prepared"] == [] and _kinds(td) == ["member_open"]
    else:
        assert _records(td)[0]["data"]["lower_layers"] == "idmapped_shared"
        assert body["failed"] == [], body
        assert [item["images"] for item in body["prepared"]] == [
            [big["manifest_digest"]]
        ]
        payload = slot_payload(BASE, 3, "small", SANDBOX_A)
        payload["image"] = big
        started = await starter.start(payload)
        assert started["status"] == "ok", started
        assert _kinds(td) == ["member_open", "slot_prepare", "slot_open"]
    await _done(td, starter)


# --- the prepared container, and the egress service at the take -----------------


def _podman_words(td, since: int) -> list:
    return [
        [item for item in call[1:] if not item.startswith("--")][:1]
        for call in td.podman_calls[since:]
    ]


@pytest.mark.asyncio
async def test_a_prepared_slot_holds_its_first_images_container_and_records_it(
    tmp_path,
):
    """Warm step 4b: the slot's container of its first warm image, with the image's default
    process, is created (never started) and read back with the slot, named by its token; its
    image is ``slot_prepare``'s ``container_image``, which the walk keeps."""
    td, starter = await claimed(tmp_path)
    second = {**_image(), "manifest_digest": "sha256:" + "e" * 64}
    calls = len(td.podman_calls)
    ack = await _prepare(td, starter, [(2, "small")], images=[_image(), second])
    assert ack["status"] == "ok", ack
    words = _podman_words(td, calls)
    assert words.count(["create"]) == 1 and ["container"] in words
    assert ["start"] not in words
    created = td.created_by_name["sbx-slot-2-0"]
    assert (
        f"{_image()['mirror']}/{_image()['repository']}@{_image()['manifest_digest']}"
        in (created)
    )
    record = _records(td)[-1]
    assert record["kind"] == "slot_prepare"
    assert record["data"]["container_image"] == _image()["manifest_digest"]
    # And its image reference, as created
    assert record["data"]["container_reference"] == (
        f"{_image()['mirror']}/{_image()['repository']}@{_image()['manifest_digest']}"
    )
    assert record["data"]["images"] == sorted(
        [_image()["manifest_digest"], second["manifest_digest"]]
    )
    (entry,) = td.ledger_check()["prepared"]
    assert entry["container_image"] == _image()["manifest_digest"]
    # Under the per-slot-copy fallback the container's copy is held to the slot's quota from
    # its preparation on, as a start's own would be.
    project = ss.slot_project_quota_id(2)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_bytes >= 64 * 1024**2
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_start_of_the_digest_under_another_repository_gets_a_container_of_its_own(
    tmp_path,
):
    """The take compares the whole ``podman create``, the image reference included, so a start of
    the prepared container's digest under another repository of the mirror, with the default
    process, replaces the prepared container; the ``slot_prepare`` it took names the reference it
    was created with, which differs from the session's (client 0.4.3 reads the two)."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(2, "small")])
    payload = slot_payload(BASE, 2, "small", SANDBOX_A)
    payload["image"] = {
        **payload["image"],
        "repository": payload["image"]["repository"] + "-copy",
    }
    td.offer_image(payload["image"])
    calls = len(td.podman_calls)
    ack = await starter.start(payload)
    assert ack["status"] == "ok", ack
    assert ["rm"] in _podman_words(td, calls) and td.renamed == []
    assert td.removed_containers == ["sbx-slot-2-0"]
    (prepared,) = td.ledger_check()["prepared"]
    session = td.launches[SANDBOX_A].session
    image = session["task_image"]
    assert prepared["state"] == "taken" and prepared["sandbox_id"] == SANDBOX_A
    assert prepared["container_image"] == image["manifest_digest"]
    assert prepared["container_reference"] != (
        f"{image['mirror']}/{image['repository']}@{image['manifest_digest']}"
    )
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_start_with_its_own_process_replaces_the_prepared_container(tmp_path):
    """A start whose ``podman create`` differs from the prepared container's (here its
    environment) removes the prepared container first, then creates and reads back its own
    ``sbx-<sandbox id>``; its session reads its own process back."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(2, "small")])
    payload = slot_payload(BASE, 2, "small", SANDBOX_A)
    payload["process"]["env"] = {"LANG": "C.UTF-8"}
    calls = len(td.podman_calls)
    ack = await starter.start(payload)
    assert ack["status"] == "ok", ack
    assert _podman_words(td, calls) == [["rm"], ["create"], ["container"]]
    assert td.removed_containers == ["sbx-slot-2-0"] and td.renamed == []
    created = td.created_by_name[container.container_name(SANDBOX_A)]
    assert "--env=LANG=C.UTF-8" in created
    assert "--cgroup-parent=/chutes-sandboxes/slot-2-0" in created
    session = td.launches[SANDBOX_A].session
    assert session["process"]["requested"]["env_names"] == ["LANG"]
    assert "LANG" in session["process"]["effective"]["env_names"]
    # one copy in the slot's quota: the prepared one went before the start's was made
    project = ss.slot_project_quota_id(2)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_bytes < 2 * 64 * 1024**2
    assert td.ledger_check()["state"] == "open"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_prepared_slot_whose_container_cannot_be_made_is_prepared_without_one(
    tmp_path,
):
    """Step 4b is best effort: a create refused ahead leaves the slot prepared with
    ``container_image`` null and nothing of the container behind; the start then creates its
    own as before."""
    td, starter = await claimed(tmp_path)
    td.fail("podman create", rc=125, stderr="Error: a create refused (test)")
    ack = await _prepare(td, starter, [(2, "small")])
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    assert _records(td)[-1]["data"]["container_image"] is None
    assert "sbx-slot-2-0" not in td.created_by_name
    td.failures.clear()
    calls = len(td.podman_calls)
    started = await starter.start(slot_payload(BASE, 2, "small", SANDBOX_A))
    assert started["status"] == "ok", started
    assert _podman_words(td, calls) == [["create"], ["container"]]
    assert td.renamed == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_failed_rename_fails_the_start_after_its_slot_open_and_closes_the_slot(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    # The fake matches a failure as a substring of the podman line, and this test's own tmp_path
    # ("test_a_failed_rename_...") is in every line's --root: name the rename's own words, so the
    # teardown's rm is not failed too (it was, which made this test fail on main).
    td.fail("podman rename sbx-slot-3-0", rc=125, stderr="Error: rename refused (test)")
    ack = await starter.start(slot_payload(BASE, 3, "small", SANDBOX_A))
    assert detail(ack)["code"] == "session_failed"
    assert "rename" in detail(ack)["message"]
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_open", "slot_close"]
    close = _records(td)[-1]["data"]
    assert close["status"] == "released"
    # the teardown removed every name a container of the slot may have
    assert "sbx-slot-3-0" in td.removed_containers
    assert td.created_by_name == {}
    assert starter.table.held() == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_warm_start_that_fails_before_its_slot_open_removes_the_prepared_container(
    tmp_path,
):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    # The namespace read-back reads the links with their addresses
    td.fail(
        "nsenter --net=/run/netns/sbx-slot-3-0 -- ip -j addr show",
        rc=1,
        stderr="namespace gone (test)",
    )
    ack = await starter.start(slot_payload(BASE, 3, "small", SANDBOX_A))
    assert detail(ack)["code"] in ("session_failed", "namespace_failed"), ack
    assert _kinds(td) == ["member_open", "slot_prepare", "slot_discard"]
    assert td.created_by_name == {}
    assert starter.table.held() == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_discarded_prepared_slot_removes_its_container(tmp_path):
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    assert "sbx-slot-3-0" in td.created_by_name
    ack = await _prepare(td, starter, [], discard=["slot-3-0"])
    assert [item["status"] for item in detail(ack)["discarded"]] == ["discarded"]
    assert _records(td)[-1]["data"]["teardown"]["container"] == "removed"
    assert td.created_by_name == {} and td.removed_containers == ["sbx-slot-3-0"]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_the_egress_service_starts_with_the_slot_and_the_start_runs_no_unit(
    tmp_path,
):
    """The slot's egress service starts with the slot, after its waiting sandboxd (which binds
    the link socket it then waits on); the warm start runs no unit start, its sandboxd's
    handoff answer standing for the link (``chutes_sandboxd``'s ``wait_linked``)."""
    td, starter = await claimed(tmp_path)
    await _prepare(td, starter, [(3, "small")])
    starts = [call[2] for call in td.calls if call[:2] == ["systemctl", "start"]]
    sandboxd = warm_unit("slot-3-0")
    egress = launch.EGRESS_SERVICE.format("slot-3-0")
    assert starts.index(sandboxd) < starts.index(egress)
    assert td.units[egress] == "active"
    calls = len(td.calls)
    assert (await starter.start(slot_payload(BASE, 3, "small", SANDBOX_A)))[
        "status"
    ] == "ok"
    assert not any(call[:2] == ["systemctl", "start"] for call in td.calls[calls:])
    # its release stops it with the slot's other units
    await starter.release_slot({"sandbox_id": SANDBOX_A})
    assert td.units[egress] == "inactive"
    await _done(td, starter)

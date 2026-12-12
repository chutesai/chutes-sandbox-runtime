"""Starts and releases of different slots of a shared member run side
by side, while memberd's records still go out one at a time over the head each was built on.

On ``warm_member_fakes.WarmMemberTD`` (the fake shared TD; memberd's real ledger behind its real
local socket; each warm sandboxd's handoff checked by sandboxd's own ``load_warm_launch``):

* a start of one slot, held in its handoff or its container's create, never holds up a start or a
  release of another slot; five warm starts are in their handoffs at once;
* a redelivery of a start still in flight waits for it and answers its ack; another start of the
  same sandbox id is refused at once;
* ``release_member`` waits for the starts in flight, and a start that comes while it waits is
  refused after it;
* every ``slot_open`` of concurrent starts chains on its session's ``ledger_head_at_start`` with
  its ``cotenants_at_start`` (``cotenants_of``), and a ``slot_open`` whose answer was lost, or that
  a deadline cut off, is resolved from the head before another record goes in.

Every ledger is walked with ``check_member_ledger``. Function-based tests.
"""

from __future__ import annotations

import asyncio

import pytest
from chutes_sandbox import network, warm
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.member_link import MemberLinkError

from .warm_member_fakes import claimed, detail, prepare_payload, settle, slot_payload

BASE = "shared_console_small_tdx"
WAIT = 5


def _uuid(index: int) -> str:
    return f"{index:08x}-0000-4000-8000-{index:012x}"


def _kinds(td) -> list[str]:
    return [entry["record"]["kind"] for entry in td.ledger.entries]


async def _prepared(tmp_path, indices, **kwargs):
    td, starter = await claimed(tmp_path, **kwargs)
    image = slot_payload(BASE, 0, "small", _uuid(1))["image"]
    td.offer_image(image)
    ack = await starter.prepare_slots(
        prepare_payload(
            starter, [(index, "small") for index in indices], images=[image]
        )
    )
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    return td, starter


async def _done(td, starter):
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


def _hold_handoffs(monkeypatch, tokens):
    """Each handoff of a slot in ``tokens`` waits at its gate: ``{token: (entered, gate)}``."""
    real = warm.hand_off
    gates = {token: (asyncio.Event(), asyncio.Event()) for token in tokens}

    async def held(host, slot, credentials, **kwargs):
        if slot.token in gates:
            entered, gate = gates[slot.token]
            entered.set()
            await gate.wait()
        return await real(host, slot, credentials, **kwargs)

    monkeypatch.setattr(warm, "hand_off", held)
    return gates


def _bound(td, starter, sandbox_id: str) -> dict:
    """``cotenants_of`` over the walked ledger for one started sandbox: its ``slot_open``
    chains on its session's head with its ``cotenants_at_start``."""
    launch = td.launches[sandbox_id]
    return ss.cotenants_of(
        td.ledger_check(),
        launch.session,
        [{"op": "open", "data": {"boundary": {"ledger_head": launch.ledger_open}}}],
    )


@pytest.mark.asyncio
async def test_a_start_held_in_its_handoff_never_holds_up_another_slots_start(
    tmp_path, monkeypatch
):
    td, starter = await _prepared(tmp_path, [0, 1])
    gates = _hold_handoffs(monkeypatch, {"slot-0-0"})
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(gates["slot-0-0"][0].wait(), WAIT)
    # The member's lock is free while slot 0's start waits for its sandboxd.
    second = await asyncio.wait_for(
        starter.start(slot_payload(BASE, 1, "small", _uuid(2))), WAIT
    )
    assert second["status"] == "ok", second
    assert not first.done()
    gates["slot-0-0"][1].set()
    assert (await asyncio.wait_for(first, WAIT))["status"] == "ok"
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    # slot 0's slot_open went out first (its session was built and appended before its
    # handoff), slot 1's chained on it
    opens = [s["sandbox_id"] for s in walked["slots"]]
    assert opens == [_uuid(1), _uuid(2)]
    assert _bound(td, starter, _uuid(2))["cotenants_at_start"] == 1
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_cold_start_held_in_its_create_never_holds_up_a_warm_start(tmp_path):
    td, starter = await _prepared(tmp_path, [0])
    cold = slot_payload(BASE, 5, "small", _uuid(9))
    td.offer_image(cold["image"])
    original = td.host.podman_spawner
    entered, gate = asyncio.Event(), asyncio.Event()

    async def spawn(*argv, **kwargs):
        if "create" in argv and f"--name=sbx-{_uuid(9)}" in argv:
            entered.set()
            await gate.wait()
        return await original(*argv, **kwargs)

    td.host.podman_spawner = spawn
    held = asyncio.ensure_future(starter.start(cold))
    await asyncio.wait_for(entered.wait(), WAIT)
    warm_ack = await asyncio.wait_for(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1))), WAIT
    )
    assert warm_ack["status"] == "ok", warm_ack
    gate.set()
    assert (await asyncio.wait_for(held, WAIT))["status"] == "ok"
    assert td.ledger_check()["state"] == "open"
    # the cold start opened after the warm one, which it never waited for
    assert [s["sandbox_id"] for s in td.ledger_check()["slots"]] == [_uuid(1), _uuid(9)]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_five_warm_starts_are_in_their_handoffs_at_once(tmp_path, monkeypatch):
    """The live burst: each handoff waits until all five have reached theirs, which happens only
    when the five starts run side by side."""
    td, starter = await _prepared(tmp_path, range(5))
    real = warm.hand_off
    arrived, everyone = [], asyncio.Event()

    async def barrier(host, slot, credentials, **kwargs):
        arrived.append(slot.token)
        if len(arrived) == 5:
            everyone.set()
        await everyone.wait()
        return await real(host, slot, credentials, **kwargs)

    monkeypatch.setattr(warm, "hand_off", barrier)
    acks = await asyncio.wait_for(
        asyncio.gather(
            *(
                starter.start(slot_payload(BASE, index, "small", _uuid(index + 1)))
                for index in range(5)
            )
        ),
        WAIT,
    )
    assert [ack["status"] for ack in acks] == ["ok"] * 5
    assert sorted(arrived) == [f"slot-{index}-0" for index in range(5)]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert {e["state"] for e in walked["prepared"]} == {"taken"}
    # each slot_open chains on its own session's head, and counts the slots live there
    counts = sorted(
        _bound(td, starter, _uuid(index + 1))["cotenants_at_start"]
        for index in range(5)
    )
    assert counts == [0, 1, 2, 3, 4]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_redelivered_start_in_flight_waits_for_it_and_answers_its_ack(
    tmp_path, monkeypatch
):
    td, starter = await _prepared(tmp_path, [0])
    gates = _hold_handoffs(monkeypatch, {"slot-0-0"})
    payload = slot_payload(BASE, 0, "small", _uuid(1))
    first = asyncio.ensure_future(starter.start(payload))
    await asyncio.wait_for(gates["slot-0-0"][0].wait(), WAIT)
    again = asyncio.ensure_future(starter.start(payload))
    # another start of the same sandbox id is refused at once, without waiting
    other = dict(payload, sandbox_id=_uuid(1))
    other["boundary"] = {
        **payload["boundary"],
        "slot": {"class": "small", "index": 1},
    }
    refused = await asyncio.wait_for(starter.start(other), WAIT)
    assert detail(refused)["code"] == "already_started"
    await asyncio.sleep(0.05)
    assert (
        not again.done()
    )  # it waits for the first delivery, not answering already_started
    gates["slot-0-0"][1].set()
    ack = await asyncio.wait_for(first, WAIT)
    assert ack["status"] == "ok"
    assert await asyncio.wait_for(again, WAIT) == ack
    assert td.handoffs == ["slot-0-0"]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_release_member_waits_for_starts_in_flight_and_refuses_later_ones(
    tmp_path, monkeypatch
):
    td, starter = await _prepared(tmp_path, [0, 1])
    gates = _hold_handoffs(monkeypatch, {"slot-0-0"})
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(gates["slot-0-0"][0].wait(), WAIT)
    release = asyncio.ensure_future(starter.release_member({}))
    await asyncio.sleep(0.05)
    assert not release.done()  # the start in flight ends first
    late = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 1, "small", _uuid(2)))
    )
    await asyncio.sleep(0.05)
    assert not late.done()  # no start begins while the release waits
    gates["slot-0-0"][1].set()
    assert (await asyncio.wait_for(first, WAIT))["status"] == "ok"
    released = await asyncio.wait_for(release, WAIT)
    assert released["status"] == "ok", released
    refused = await asyncio.wait_for(late, WAIT)
    assert detail(refused)["code"] == "member_not_claimed"
    assert _kinds(td) == [
        "member_open",
        "slot_prepare",
        "slot_prepare",
        "slot_open",
        "member_close",
    ]
    walked = td.ledger_check()
    assert walked["state"] == "sealed", walked
    assert {e["token"]: e["state"] for e in walked["prepared"]} == {
        "slot-0-0": "taken",
        "slot-1-0": "closed",
    }
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_release_of_one_slot_runs_beside_a_start_of_another(
    tmp_path, monkeypatch
):
    td, starter = await _prepared(tmp_path, [0, 1])
    assert (await starter.start(slot_payload(BASE, 0, "small", _uuid(1))))[
        "status"
    ] == "ok"
    gates = _hold_handoffs(monkeypatch, {"slot-1-0"})
    held = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 1, "small", _uuid(2)))
    )
    await asyncio.wait_for(gates["slot-1-0"][0].wait(), WAIT)
    released = await asyncio.wait_for(
        starter.release_slot({"sandbox_id": _uuid(1)}), WAIT
    )
    assert released["status"] == "ok", released
    assert detail(released)["status"] == "released"
    assert not held.done()
    gates["slot-1-0"][1].set()
    assert (await asyncio.wait_for(held, WAIT))["status"] == "ok"
    assert _kinds(td)[-3:] == ["slot_open", "slot_open", "slot_close"]
    assert td.ledger_check()["state"] == "open"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_lost_slot_open_answer_is_resolved_before_another_record_goes_in(
    tmp_path,
):
    """memberd appended slot 0's ``slot_open`` but its answer was lost, while slot 1's start
    waited for the member's lock. The head is read before slot 1's ``slot_open`` goes in, so the
    lost record is slot 0's: its start fails, its slot closes (``slot_close``) and its index is
    free again; slot 1's start opens after it."""
    td, starter = await _prepared(tmp_path, [0, 1])
    original = starter.link.append
    lost = asyncio.Event()

    async def append(kind, data, *, expect_head):
        link = await original(kind, data, expect_head=expect_head)
        if kind == "slot_open" and data["slot"] == 0 and not lost.is_set():
            lost.set()
            for _ in range(20):  # let slot 1's start reach the member's lock meanwhile
                await asyncio.sleep(0)
            raise MemberLinkError("the answer was lost (test)")
        return link

    starter.link.append = append
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(lost.wait(), WAIT)
    second = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 1, "small", _uuid(2)))
    )
    failed = await asyncio.wait_for(first, WAIT)
    assert detail(failed)["code"] == "session_failed"
    assert (await asyncio.wait_for(second, WAIT))["status"] == "ok"
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    slots = {s["sandbox_id"]: s for s in walked["slots"]}
    assert slots[_uuid(1)]["status"] == "released"  # closed, not quarantined
    assert slots[_uuid(2)]["open_seq"] > slots[_uuid(1)]["open_seq"]
    assert 0 not in starter.table.by_index
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_deadline_cutting_a_slot_open_off_is_resolved_before_another_record(
    tmp_path,
):
    """The start's deadline cuts slot 0's ``slot_open`` off before memberd took it. The head is
    read before the member's lock is released: it shows no such record, so the index stays held
    (quarantined: the append may still land), and slot 1's start then opens over the head.
    """
    td, starter = await _prepared(tmp_path, [0, 1])
    starter.start_deadline = 50.0
    original = starter.link.append
    entered, gate = asyncio.Event(), asyncio.Event()

    async def append(kind, data, *, expect_head):
        if kind == "slot_open" and data["slot"] == 0:
            entered.set()
            await gate.wait()
        return await original(kind, data, expect_head=expect_head)

    starter.link.append = append
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(entered.wait(), WAIT)
    second = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 1, "small", _uuid(2)))
    )
    starter.test_clock.advance(60)
    cut = await asyncio.wait_for(first, WAIT)
    assert detail(cut)["code"] == "start_deadline"
    assert starter.table.by_index[0].state == "quarantined"
    assert (await asyncio.wait_for(second, WAIT))["status"] == "ok"
    gate.set()
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert [s["sandbox_id"] for s in walked["slots"]] == [_uuid(2)]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_warm_and_cold_starts_at_once_each_chain_on_their_sessions_head(tmp_path):
    td, starter = await _prepared(tmp_path, [0, 1, 2])
    colds = [
        slot_payload(BASE, index, "small", _uuid(index + 1)) for index in (5, 6, 7)
    ]
    for payload in colds:
        td.offer_image(payload["image"])
    warms = [
        slot_payload(BASE, index, "small", _uuid(index + 1)) for index in (0, 1, 2)
    ]
    acks = await asyncio.wait_for(
        asyncio.gather(*(starter.start(payload) for payload in [*warms, *colds])), WAIT
    )
    assert [ack["status"] for ack in acks] == ["ok"] * 6
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    counts = []
    for payload in [*warms, *colds]:
        bound = _bound(td, starter, payload["sandbox_id"])
        counts.append(bound["cotenants_at_start"])
    assert sorted(counts) == list(range(6))
    await _done(td, starter)


# --- a preparation beside starts (``chutes_sandbox.warm``, "Yielding to starts") ---------------


def _hold_commands(td, prefix: str):
    """Each host command starting with ``prefix`` waits at the gate: (entered, gate, lines)."""
    original = td.host.runner
    entered, gate, lines = asyncio.Event(), asyncio.Event(), []

    async def run(argv, timeout=None, input=None):
        line = " ".join(argv)
        if line.startswith(prefix):
            lines.append(line)
            entered.set()
            await gate.wait()
        return await original(argv, timeout, input)

    td.host.runner = run
    return entered, gate, lines


def _control_commands(td, start: int, token: str) -> list[str]:
    """The preparation steps' host commands (namespace and units) of ``token`` since ``start``."""
    return [
        " ".join(call)
        for call in td.calls[start:]
        if token in " ".join(call)
        and (call[:1] == ["ip"] or call[:2] in (["systemctl", "start"], ["nft", "-f"]))
    ]


@pytest.mark.asyncio
async def test_a_preparations_control_steps_wait_for_the_starts_in_flight(
    tmp_path, monkeypatch
):
    td, starter = await _prepared(tmp_path, [0])
    image = slot_payload(BASE, 0, "small", _uuid(1))["image"]
    gates = _hold_handoffs(monkeypatch, {"slot-0-0"})
    start = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(gates["slot-0-0"][0].wait(), WAIT)
    calls = len(td.calls)
    make_up = asyncio.ensure_future(
        starter.prepare_slots(prepare_payload(starter, [(5, "small")], images=[image]))
    )
    await asyncio.sleep(0.2)
    # the make-up holds its index and waits before its namespace while slot 0's start is in flight
    assert starter.table.by_index[5].state == "preparing"
    assert _control_commands(td, calls, "slot-5-0") == []
    gates["slot-0-0"][1].set()
    assert (await asyncio.wait_for(start, WAIT))["status"] == "ok"
    ack = await asyncio.wait_for(make_up, WAIT)
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    assert any(
        line.startswith("ip netns add")
        for line in _control_commands(td, calls, "slot-5-0")
    )
    assert td.ledger_check()["state"] == "open"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_preparation_waits_for_a_start_no_longer_than_its_bound(
    tmp_path, monkeypatch
):
    from chutes_sandbox import member as member_module

    monkeypatch.setattr(member_module, "PREPARE_YIELD_SECONDS", 0.05)
    td, starter = await _prepared(tmp_path, [0])
    image = slot_payload(BASE, 0, "small", _uuid(1))["image"]
    gates = _hold_handoffs(monkeypatch, {"slot-0-0"})
    start = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(gates["slot-0-0"][0].wait(), WAIT)
    # each of its four control-CPU steps waits 0.05 s for the start, then goes on
    ack = await asyncio.wait_for(
        starter.prepare_slots(prepare_payload(starter, [(5, "small")], images=[image])),
        WAIT,
    )
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    assert not start.done()
    gates["slot-0-0"][1].set()
    assert (await asyncio.wait_for(start, WAIT))["status"] == "ok"
    await _done(td, starter)


@pytest.mark.asyncio
async def test_preparations_take_their_control_steps_one_at_a_time_and_the_container_beside(
    tmp_path,
):
    """Two slots of one command: while one slot's sandboxd unit starts, the other slot takes no
    control-CPU step, and the first slot's container is created and read back meanwhile.
    """
    td, starter = await claimed(tmp_path)
    image = slot_payload(BASE, 0, "small", _uuid(1))["image"]
    td.offer_image(image)
    entered, gate, lines = _hold_commands(td, "systemctl start chutes-sandboxd-warm@")
    make_up = asyncio.ensure_future(
        starter.prepare_slots(
            prepare_payload(starter, [(5, "small"), (6, "small")], images=[image])
        )
    )
    await asyncio.wait_for(entered.wait(), WAIT)
    held = lines[0].split("@", 1)[1].split(".", 1)[0]
    other = "slot-6-0" if held == "slot-5-0" else "slot-5-0"
    calls = len(td.calls)
    # the held slot's container, made beside its units
    for _ in range(100):
        if f"sbx-{held}" in td.created_by_name:
            break
        await asyncio.sleep(0.01)
    assert f"sbx-{held}" in td.created_by_name
    await asyncio.sleep(0.1)
    assert _control_commands(td, calls, other) == []
    assert lines == [f"systemctl start chutes-sandboxd-warm@{held}.service"]
    gate.set()
    ack = await asyncio.wait_for(make_up, WAIT)
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    assert sorted(item["token"] for item in detail(ack)["prepared"]) == [
        "slot-5-0",
        "slot-6-0",
    ]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert {entry["container_image"] for entry in walked["prepared"]} == {
        image["manifest_digest"]
    }
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_unit_failing_beside_the_container_tears_down_the_container_made(
    tmp_path,
):
    """The unit fails while the container is being created: the container's create ends, then
    the slot is torn down with it (``podman rm``), and the index is free."""
    td, starter = await claimed(tmp_path)
    image = slot_payload(BASE, 0, "small", _uuid(1))["image"]
    td.offer_image(image)
    td.fail("systemctl start chutes-sandboxd-warm@slot-5-0.service")
    original = td.host.podman_spawner
    entered, gate = asyncio.Event(), asyncio.Event()

    async def spawn(*argv, **kwargs):
        if "create" in argv and "--name=sbx-slot-5-0" in argv:
            entered.set()
            await gate.wait()
        return await original(*argv, **kwargs)

    td.host.podman_spawner = spawn
    make_up = asyncio.ensure_future(
        starter.prepare_slots(prepare_payload(starter, [(5, "small")], images=[image]))
    )
    await asyncio.wait_for(entered.wait(), WAIT)
    await asyncio.sleep(0.1)
    # the unit started (and failed) while the create was held; the teardown waits for the create
    assert [
        "systemctl",
        "start",
        "chutes-sandboxd-warm@slot-5-0.service",
    ] in td.calls
    assert not make_up.done()
    assert "sbx-slot-5-0" not in td.removed_containers
    gate.set()
    ack = await asyncio.wait_for(make_up, WAIT)
    assert ack["status"] == "ok", ack
    assert [item["index"] for item in detail(ack)["failed"]] == [5]
    assert detail(ack)["prepared"] == []
    assert "sbx-slot-5-0" in td.removed_containers
    assert 5 not in starter.table.by_index
    await _done(td, starter)


# --- more concurrency cases -----------------------------------------------------------


def _hold_cold_create(td, sandbox_id: str):
    """The cold start of ``sandbox_id`` waits at the gate in its ``podman create``, before its
    ``slot_open``: (entered, gate)."""
    original = td.host.podman_spawner
    entered, gate = asyncio.Event(), asyncio.Event()

    async def spawn(*argv, **kwargs):
        if "create" in argv and f"--name=sbx-{sandbox_id}" in argv:
            entered.set()
            await gate.wait()
        return await original(*argv, **kwargs)

    td.host.podman_spawner = spawn
    return entered, gate


@pytest.mark.asyncio
async def test_a_release_beside_its_own_start_before_slot_open_waits_and_closes_the_slot(
    tmp_path,
):
    """Finding 1: sandbox-api releases a sandbox fenced while its start is before its
    ``slot_open`` (here, in its container's create). The release waits for the start, then
    releases the slot it opened (``slot_close``), never answering that no slot runs it while the
    start goes on to open one."""
    td, starter = await claimed(tmp_path)
    cold = slot_payload(BASE, 5, "small", _uuid(9))
    td.offer_image(cold["image"])
    entered, gate = _hold_cold_create(td, _uuid(9))
    start = asyncio.ensure_future(starter.start(cold))
    await asyncio.wait_for(entered.wait(), WAIT)
    release = asyncio.ensure_future(starter.release_slot({"sandbox_id": _uuid(9)}))
    resent = asyncio.ensure_future(starter.release_slot({"sandbox_id": _uuid(9)}))
    await asyncio.sleep(0.1)
    assert not release.done() and not resent.done()  # it waits for the start
    gate.set()
    assert (await asyncio.wait_for(start, WAIT))["status"] == "ok"
    released = await asyncio.wait_for(release, WAIT)
    assert released["status"] == "ok", released
    assert detail(released)["status"] == "released"
    assert await asyncio.wait_for(resent, WAIT) == released
    assert _kinds(td) == ["member_open", "slot_open", "slot_close"]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert [(s["sandbox_id"], s["status"]) for s in walked["slots"]] == [
        (_uuid(9), "released")
    ]
    assert starter.table.held() == []
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_release_beside_its_own_start_that_opens_nothing_answers_once_it_failed(
    tmp_path,
):
    """Finding 1: the start the release waits for fails before its ``slot_open``: the release
    answers ``body_invalid`` (no slot runs that sandbox) only after the start's ack, and the
    ledger holds nothing of the sandbox."""
    td, starter = await claimed(tmp_path)
    cold = slot_payload(BASE, 5, "small", _uuid(9))
    td.offer_image(cold["image"])
    entered, gate = _hold_cold_create(td, _uuid(9))
    start = asyncio.ensure_future(starter.start(cold))
    await asyncio.wait_for(entered.wait(), WAIT)
    # its namespace's read-back, after the create, fails
    # The namespace read-back reads the links with their addresses
    td.fail(
        f"nsenter --net=/run/netns/{network.netns_name(_uuid(9))} -- ip -j addr show",
        rc=1,
        stderr="namespace gone (test)",
    )
    release = asyncio.ensure_future(starter.release_slot({"sandbox_id": _uuid(9)}))
    await asyncio.sleep(0.1)
    assert not release.done()
    gate.set()
    failed = await asyncio.wait_for(start, WAIT)
    assert failed["status"] != "ok", failed
    released = await asyncio.wait_for(release, WAIT)
    assert detail(released)["code"] == "body_invalid", released
    assert _kinds(td) == ["member_open"]
    assert starter.table.held() == []
    await _done(td, starter)


def _lose_beside_a_start(td, starter, kind: str) -> asyncio.Event:
    """The first ``kind`` append never reaches memberd and its answer is lost. Before it fails,
    other tasks run until memberd appended another record or 0.5 s passed: with the member's lock
    held around the append, no other record can go in meanwhile. Returns the event set when that
    append is entered."""
    original = starter.link.append
    lost = asyncio.Event()

    async def append(record_kind, data, *, expect_head):
        if record_kind == kind and not lost.is_set():
            lost.set()
            before = len(td.ledger.entries)
            for _ in range(50):
                if len(td.ledger.entries) > before:
                    break
                await asyncio.sleep(0.01)
            raise MemberLinkError(f"the {kind} was lost (test)")
        return await original(record_kind, data, expect_head=expect_head)

    starter.link.append = append
    return lost


@pytest.mark.asyncio
async def test_a_lost_slot_close_of_a_release_is_never_resolved_as_a_starts_slot_open(
    tmp_path,
):
    """Finding 2: slot 0's release appends its ``slot_close`` under the member's lock. Its
    append never reached memberd and its answer was lost while a cold start of slot 5 ran: the
    start's ``slot_open`` waits for the lock, so the head read that resolves the lost answer
    shows no record past it, and the release fails with the slot still held. Without the lock,
    the start's ``slot_open`` would be taken for slot 0's ``slot_close``."""
    td, starter = await _prepared(tmp_path, [0])
    assert (await starter.start(slot_payload(BASE, 0, "small", _uuid(1))))[
        "status"
    ] == "ok"
    cold = slot_payload(BASE, 5, "small", _uuid(9))
    td.offer_image(cold["image"])
    lost = _lose_beside_a_start(td, starter, "slot_close")
    release = asyncio.ensure_future(starter.release_slot({"sandbox_id": _uuid(1)}))
    await asyncio.wait_for(lost.wait(), WAIT)
    start = asyncio.ensure_future(starter.start(cold))
    released = await asyncio.wait_for(release, WAIT)
    assert (await asyncio.wait_for(start, WAIT))["status"] == "ok"
    assert released["status"] != "ok", released
    entry = starter.table.by_sandbox[_uuid(1)]
    assert entry.slot_close is None
    assert "slot_close" not in _kinds(td)
    assert starter.table.by_index[0] is entry and entry.held
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert sorted(s["sandbox_id"] for s in walked["slots"]) == [_uuid(1), _uuid(9)]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_lost_slot_discard_of_a_failed_warm_start_is_never_resolved_as_a_slot_open(
    tmp_path,
):
    """Finding 2: slot 0's warm start fails before its ``slot_open``, so its prepared slot ends
    with ``slot_discard``, appended under the member's lock. That append is lost while a cold
    start of slot 5 runs; the index stays held (quarantined), and the start's ``slot_open`` is not
    taken for the ``slot_discard``."""
    td, starter = await _prepared(tmp_path, [0])
    # The namespace read-back reads the links with their addresses
    td.fail(
        "nsenter --net=/run/netns/sbx-slot-0-0 -- ip -j addr show",
        rc=1,
        stderr="namespace gone (test)",
    )
    cold = slot_payload(BASE, 5, "small", _uuid(9))
    td.offer_image(cold["image"])
    lost = _lose_beside_a_start(td, starter, "slot_discard")
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(lost.wait(), WAIT)
    start = asyncio.ensure_future(starter.start(cold))
    failed = await asyncio.wait_for(first, WAIT)
    assert failed["status"] != "ok", failed
    assert (await asyncio.wait_for(start, WAIT))["status"] == "ok"
    entry = starter.table.by_index[0]
    assert entry.discard_link is None
    assert entry.state == "quarantined"
    assert "slot_discard" not in _kinds(td)
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert [(e["token"], e["state"]) for e in walked["prepared"]] == [
        ("slot-0-0", "ready")
    ]
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_lost_slot_close_of_a_failed_start_is_never_resolved_as_a_slot_open(
    tmp_path,
):
    """Finding 2: slot 0's warm start fails after its ``slot_open`` (its rename refused), so its
    teardown appends ``slot_close`` under the member's lock. That append is lost while a cold
    start of slot 5 runs; the slot stays held, and the start's ``slot_open`` is not taken for the
    ``slot_close``."""
    td, starter = await _prepared(tmp_path, [0])
    td.fail("podman rename", rc=125, stderr="Error: rename refused (test)")
    cold = slot_payload(BASE, 5, "small", _uuid(9))
    td.offer_image(cold["image"])
    lost = _lose_beside_a_start(td, starter, "slot_close")
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(lost.wait(), WAIT)
    start = asyncio.ensure_future(starter.start(cold))
    failed = await asyncio.wait_for(first, WAIT)
    assert failed["status"] != "ok", failed
    assert (await asyncio.wait_for(start, WAIT))["status"] == "ok"
    entry = starter.table.by_sandbox[_uuid(1)]
    assert entry.slot_close is None
    assert entry.held
    assert "slot_close" not in _kinds(td)
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert sorted(s["sandbox_id"] for s in walked["slots"]) == [_uuid(1), _uuid(9)]
    await _done(td, starter)


# The session is signed under the member's lock again: the earlier signing outside the lock is
# reverted, and SessionSigner's per-start discard is kept. ----------------------------------------


def _watch_signing(monkeypatch, starter):
    """Each session signing, each ``SessionSigner`` made and each ``slot_open`` append, with
    whether the member's lock was held at that moment; at each append, whether every signer
    made so far has dropped its boot key."""
    from chutes_sandbox import member
    from chutes_sandbox import start as start_module

    seen: list[tuple[str, bool]] = []
    signers: list = []
    real_sign, real_signer = member.sign_sandbox_session, start_module.session_signer

    def sign(*args, **kwargs):
        seen.append(("sign", starter.lock.locked()))
        return real_sign(*args, **kwargs)

    def signer(*args, **kwargs):
        seen.append(("signer", starter.lock.locked()))
        signers.append(real_signer(*args, **kwargs))
        return signers[-1]

    monkeypatch.setattr(member, "sign_sandbox_session", sign)
    monkeypatch.setattr(start_module, "session_signer", signer)
    original = starter.link.append
    dropped_at_append: list[bool] = []

    async def append(kind, data, *, expect_head):
        if kind == "slot_open":
            seen.append(("slot_open", starter.lock.locked()))
            dropped_at_append.append(all(s.boot_key is None for s in signers))
        return await original(kind, data, expect_head=expect_head)

    starter.link.append = append
    return seen, signers, dropped_at_append


@pytest.mark.asyncio
async def test_a_slots_session_is_signed_under_the_lock_with_its_slot_open(
    tmp_path, monkeypatch
):
    """The session is built and signed under the member's lock, with the ``slot_open`` it goes
    in with: the boot material is made, the session signed and the ``slot_open`` appended, each
    with the lock held, and the signer's boot key is dropped before the append. Cold and warm
    starts alike."""
    td, starter = await _prepared(tmp_path, [0])
    seen, signers, dropped = _watch_signing(monkeypatch, starter)
    cold = slot_payload(BASE, 5, "small", _uuid(6))
    td.offer_image(cold["image"])
    for payload in (slot_payload(BASE, 0, "small", _uuid(1)), cold):
        assert (await starter.start(payload))["status"] == "ok"
    assert (
        seen
        == [
            ("sign", True),
            ("signer", True),
            ("slot_open", True),
        ]
        * 2
    )
    assert len(signers) == 2 and all(s.boot_key is None for s in signers)
    assert dropped == [True, True]
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert _bound(td, starter, _uuid(6))["cotenants_at_start"] == 1
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_start_between_its_view_and_its_slot_open_holds_off_another_slots_slot_open(
    tmp_path, monkeypatch
):
    """With the signing under the lock, no record goes in between a start's view read and its
    ``slot_open``: slot 1's start, sent while slot 0's is held after reading memberd's view,
    reaches its ``slot_open`` only after slot 0's went in, and chains on it. memberd refuses no
    head (no session is signed twice), each start's session names the head its ``slot_open``
    went in over, and each start makes one signer."""
    from chutes_sandbox import start as start_module
    from chutes_sandboxd.member_link import StaleHead

    td, starter = await _prepared(tmp_path, [0, 1])
    made, heads = [], []
    real_signer = start_module.session_signer

    def signer(host, payload, *args, **kwargs):
        made.append(payload["sandbox_id"])
        return real_signer(host, payload, *args, **kwargs)

    monkeypatch.setattr(start_module, "session_signer", signer)
    original = starter.link.append
    stale: list = []

    async def append(kind, data, *, expect_head):
        if kind == "slot_open":
            heads.append((data["sandbox_id"], expect_head))
        try:
            return await original(kind, data, expect_head=expect_head)
        except StaleHead as exc:
            stale.append(exc)
            raise

    starter.link.append = append
    real_view = starter._view
    entered, gate = asyncio.Event(), asyncio.Event()

    async def view():
        got = await real_view()
        if not entered.is_set():
            entered.set()
            await gate.wait()  # slot 0's start holds here, after its view, with the lock held
        return got

    starter._view = view
    first = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    )
    await asyncio.wait_for(entered.wait(), WAIT)
    assert starter.lock.locked()
    second = asyncio.ensure_future(
        starter.start(slot_payload(BASE, 1, "small", _uuid(2)))
    )
    for _ in range(50):
        await asyncio.sleep(0)
    assert not second.done() and heads == []  # slot 1 waits for the lock
    gate.set()
    acks = await asyncio.wait_for(asyncio.gather(first, second), WAIT)
    assert [ack["status"] for ack in acks] == ["ok", "ok"], acks
    assert stale == []
    assert [sandbox_id for sandbox_id, _ in heads] == [_uuid(1), _uuid(2)]
    assert heads[0][1]["seq"] + 1 == heads[1][1]["seq"]
    assert made == [_uuid(1), _uuid(2)]  # one signer per start, never one per attempt
    walked = td.ledger_check()
    assert walked["state"] == "open", walked
    assert [s["sandbox_id"] for s in walked["slots"]] == [_uuid(1), _uuid(2)]
    for sandbox_id, head in heads:
        session = td.launches[sandbox_id].session
        assert session["boundary"]["member"]["ledger_head_at_start"] == head
    assert _bound(td, starter, _uuid(2))["cotenants_at_start"] == 1
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_starts_boot_key_is_dropped_once_each_session_is_signed(
    tmp_path, monkeypatch
):
    """The per-start discard, kept: every ``SessionSigner`` a shared start makes has
    dropped its boot key once its session is signed, whether the ``slot_open`` went in or every
    attempt met a moved head (one signer per attempt then, each dropped)."""
    from chutes_sandbox import member
    from chutes_sandbox import start as start_module
    from chutes_sandboxd.member_link import StaleHead

    td, starter = await _prepared(tmp_path, [0, 1])
    made = []
    real = start_module.session_signer

    def signer(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(start_module, "session_signer", signer)
    ack = await starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    assert ack["status"] == "ok", ack
    assert len(made) == 1 and made[0].boot_key is None
    original = starter.link.append

    async def moved(kind, data, *, expect_head):
        if kind == "slot_open":
            assert all(s.boot_key is None for s in made)
            raise StaleHead({"head": expect_head, "live": [], "state": "open"})
        return await original(kind, data, expect_head=expect_head)

    starter.link.append = moved
    ack = await starter.start(slot_payload(BASE, 1, "small", _uuid(2)))
    assert detail(ack)["code"] == "session_failed", ack
    assert len(made) == 1 + member.APPEND_ATTEMPTS
    assert all(s.boot_key is None for s in made)
    starter.link.append = original
    await _done(td, starter)


@pytest.mark.asyncio
async def test_a_head_that_keeps_moving_fails_the_start_after_its_attempts(tmp_path):
    from chutes_sandbox import member
    from chutes_sandboxd.member_link import StaleHead

    td, starter = await _prepared(tmp_path, [0])
    attempts = []

    async def append(kind, data, *, expect_head):
        if kind == "slot_open":
            attempts.append(expect_head)
            raise StaleHead({"head": expect_head, "live": [], "state": "open"})
        raise AssertionError(kind)

    original = starter.link.append

    async def routed(kind, data, *, expect_head):
        if kind == "slot_open":
            return await append(kind, data, expect_head=expect_head)
        return await original(kind, data, expect_head=expect_head)

    starter.link.append = routed
    ack = await starter.start(slot_payload(BASE, 0, "small", _uuid(1)))
    assert detail(ack)["code"] == "session_failed"
    assert f"{member.APPEND_ATTEMPTS} slot_open attempts" in detail(ack)["message"]
    assert len(attempts) == member.APPEND_ATTEMPTS == 3
    walked = td.ledger_check()
    assert walked["state"] == "open" and walked["slots"] == [], walked
    await _done(td, starter)

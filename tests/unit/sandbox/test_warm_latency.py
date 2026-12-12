"""The warm start's latency on the member's side, on fakes.

The target, p50 under 1 s and p95 under 2 s from ``POST /v1/sandboxes`` to ``running``, is
measured live; it is not a guarantee. These tests measure what the member contributes, on
the real ``MemberStarter`` (``warm_member_fakes.WarmMemberTD``: memberd's real ledger and app,
each warm sandboxd's handoff checked by sandboxd's own ``load_warm_launch``; every host command
and podman call is a fake that returns at once):

* **The critical path.** Every slow step of a start (the cgroup, the store and its quota, the
  namespace and its table, the image fill, the egress socket, the egress memory limit, the
  sandboxd unit's start and its credentials on disk) runs when the slot is prepared
  (``prepare_slots``), never when a start arrives. That includes the
  slot's container (created and read back) and its egress service: a warm start runs one podman
  call (the prepared container's rename), the slot's read-backs, the session and its
  ``slot_open`` and the handoff, and starts no unit. The commands of a cold and a warm start are
  counted and printed.
* **The relay, the handoff and the agent's code are fast.** Warm starts end to end over real
  sockets (memberd's ``POST /slots/start``, the agent's start socket, ``MemberStarter.start``'s
  warm branch, the handoff to the slot's sandboxd with the real launch checks, its answer and
  the ack back) stay far below the target: p50 under 0.25 s and p95 under 0.5 s on the test
  host, sequential and five at once. The figures are printed for the record.

The member's own step times (podman in the slot's cgroup, the control CPUs) are not in these fakes;
``test_warm_latency_model.py`` runs the same starts on a cost model of them.

What the fakes cannot show (the record, states it): the real cost of ``podman create`` (under the
per-slot-copy fallback it makes the container's chowned copy of its image), the slot's sandboxd
start after its handoff, the egress service start and the DoT probe; and sandbox-api's own path,
which chutes-api's harness measures on its fakes.

Function-based tests.
"""

from __future__ import annotations

import asyncio
import json
import statistics
import time

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox_common import sandbox_session as ss

from .member_fakes import shared_payload
from .warm_member_fakes import (
    claimed,
    detail,
    memberd_app,
    prepare_payload,
    settle,
    slot_payload,
)

pytestmark = pytest.mark.asyncio
BASE = "shared_console_small_tdx"
# c3-standard-8 on a member v2 (every claim): its refitted slots_max
# is 17, and its app memory takes seventeen small slots.
SMALL_SLOTS = 17
P50_BOUND_SECONDS = 0.25
P95_BOUND_SECONDS = 0.5
WARM_P50_TARGET = 1.0
WARM_P95_TARGET = 2.0
# A make-up slot's sandboxd start in the burst beside a make-up (longer than the p95 bound).
MAKE_UP_UNIT_SECONDS = 0.6
# Commands of a start that a prepared slot has already run (never on the warm path).
PREPARATION = (
    "ip netns add",
    "systemctl set-property",
    "mount",
    "systemctl start chutes-sandbox-egress@slot-",  # the socket unit (a .socket suffix)
    "systemctl start chutes-sandboxd-warm@",
    "systemctl start chutes-sandboxd@",
)


def _uuid(index: int) -> str:
    return f"{index:08x}-0000-4000-8000-{index:012x}"


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))]


async def _prepared_member(tmp_path, count: int):
    td, starter = await claimed(tmp_path)
    image = shared_payload(BASE)["image"]
    td.offer_image(image)
    indices = list(range(count))
    for chunk in range(0, count, 8):
        ack = await starter.prepare_slots(
            prepare_payload(
                starter,
                [(index, "small") for index in indices[chunk : chunk + 8]],
                images=[image],
            )
        )
        assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    return td, starter


async def _post(client, payload) -> float:
    started = time.perf_counter()
    response = await client.post("/slots/start", data=ss.canonical(payload))
    answer = json.loads(await response.read())
    elapsed = time.perf_counter() - started
    assert response.status == 200 and answer["status"] == "ok", answer
    return elapsed


def _report(capsys, label: str, durations: list[float]) -> tuple[float, float]:
    p50 = statistics.median(durations)
    p95 = _percentile(durations, 0.95)
    with capsys.disabled():
        print(
            f"\nK10 {label}, relay to ack on fakes, {len(durations)} starts: "
            f"p50 {p50 * 1000:.1f} ms, p95 {p95 * 1000:.1f} ms, "
            f"max {max(durations) * 1000:.1f} ms"
        )
    return p50, p95


async def test_warm_starts_through_the_member_stay_far_below_the_target(
    tmp_path, capsys
):
    td, starter = await _prepared_member(tmp_path, SMALL_SLOTS)
    client = TestClient(TestServer(memberd_app(td)))
    await client.start_server()
    durations = []
    try:
        for index in range(SMALL_SLOTS):
            durations.append(
                await _post(
                    client, slot_payload(BASE, index, "small", _uuid(index + 1))
                )
            )
    finally:
        await client.close()
    assert sorted(td.handoffs) == sorted(f"slot-{i}-0" for i in range(SMALL_SLOTS))
    assert starter.table.prepared() == []
    walked = td.ledger_check()
    assert walked["state"] == "open"
    assert {entry["state"] for entry in walked["prepared"]} == {"taken"}
    p50, p95 = _report(capsys, "warm start, sequential", durations)
    assert p50 < P50_BOUND_SECONDS and p95 < P95_BOUND_SECONDS, (p50, p95)
    assert p50 < WARM_P50_TARGET and p95 < WARM_P95_TARGET
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


async def test_five_warm_starts_at_once_stay_far_below_the_target(tmp_path, capsys):
    """The live burst: five creates at once. The starts run side by side, each
    holding the member's lock only for its ``slot_open`` append."""
    td, starter = await _prepared_member(tmp_path, 5)
    client = TestClient(TestServer(memberd_app(td)))
    await client.start_server()
    try:
        durations = await asyncio.gather(
            *(
                _post(client, slot_payload(BASE, index, "small", _uuid(index + 1)))
                for index in range(5)
            )
        )
    finally:
        await client.close()
    p50, p95 = _report(capsys, "warm start, five at once", list(durations))
    assert p50 < P50_BOUND_SECONDS and p95 < P95_BOUND_SECONDS, (p50, p95)
    assert td.ledger_check()["state"] == "open"
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


async def test_five_warm_starts_at_once_beside_a_slow_make_up_stay_below_the_bounds(
    tmp_path, capsys
):
    """The live burst with the make-up in the measured window. Five warm starts at once while a
    ``prepare_slots`` prepares three more slots whose sandboxd each takes ``MAKE_UP_UNIT_SECONDS``
    (real time) to reach READY=1, longer than the p95 bound: the preparations run outside the
    member's lock, so no start waits for one."""
    td, starter = await _prepared_member(tmp_path, 5)
    image = shared_payload(BASE)["image"]
    original_run = td.host.runner
    started = asyncio.Event()

    async def run(argv, timeout=None, input=None):
        if list(argv[:2]) == ["systemctl", "start"] and str(argv[2]).startswith(
            "chutes-sandboxd-warm@slot-"
        ):
            started.set()
            await asyncio.sleep(MAKE_UP_UNIT_SECONDS)
        return await original_run(argv, timeout, input)

    td.host.runner = run
    client = TestClient(TestServer(memberd_app(td)))
    await client.start_server()
    make_up = asyncio.ensure_future(
        starter.prepare_slots(
            prepare_payload(
                starter, [(5, "small"), (6, "small"), (7, "small")], images=[image]
            )
        )
    )
    try:
        await asyncio.wait_for(started.wait(), 5)
        durations = await asyncio.gather(
            *(
                _post(client, slot_payload(BASE, index, "small", _uuid(index + 1)))
                for index in range(5)
            )
        )
        assert not make_up.done()
        ack = await asyncio.wait_for(make_up, 10 * MAKE_UP_UNIT_SECONDS + 5)
    finally:
        await client.close()
    assert detail(ack)["failed"] == [], ack
    p50, p95 = _report(
        capsys, "warm start, five at once beside a make-up", list(durations)
    )
    assert p50 < P50_BOUND_SECONDS and p95 < P95_BOUND_SECONDS, (p50, p95)
    walked = td.ledger_check()
    assert walked["state"] == "open"
    assert (
        sorted(e["state"] for e in walked["prepared"]) == ["ready"] * 3 + ["taken"] * 5
    )
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


async def test_a_warm_start_runs_none_of_the_preparation_and_fewer_commands_than_a_cold_one(
    tmp_path, capsys
):
    td, starter = await _prepared_member(tmp_path, 1)
    # A cold start of the same class and image on index 8.
    cold = slot_payload(BASE, 8, "small", _uuid(90))
    calls, podman_calls = len(td.calls), len(td.podman_calls)
    assert (await starter.start(cold))["status"] == "ok"
    cold_calls = td.calls[calls:]
    cold_podman = td.podman_calls[podman_calls:]
    # The warm start of index 0.
    calls, podman_calls = len(td.calls), len(td.podman_calls)
    assert (await starter.start(slot_payload(BASE, 0, "small", _uuid(91))))[
        "status"
    ] == "ok"
    warm_calls = td.calls[calls:]
    warm_podman = td.podman_calls[podman_calls:]
    for call in warm_calls:
        line = " ".join(call)
        assert not any(
            line.startswith(prefix)
            for prefix in PREPARATION
            if not (prefix.endswith("slot-") and line.endswith(".service"))
        ), line
    # The egress service started with the slot; the warm start runs no unit
    assert not any(call[:2] == ["systemctl", "start"] for call in warm_calls)

    def words(podman):
        return [[i for i in call[1:] if not i.startswith("--")][:1] for call in podman]

    # The prepared container is renamed, not created and read back
    assert words(warm_podman) == [["rename"]]
    assert len(warm_calls) < len(cold_calls)
    with capsys.disabled():
        print(
            f"\nK10 commands per start: cold {len(cold_calls)} host commands and "
            f"{len(cold_podman)} podman calls; warm {len(warm_calls)} host commands and "
            f"{len(warm_podman)} podman calls"
        )
        print("  warm host commands: " + "; ".join(" ".join(c[:4]) for c in warm_calls))
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


async def test_a_start_with_no_prepared_slot_starts_cold_on_its_index(tmp_path):
    """No prepared slot at the index: the start is a cold one (the cold path), never refused for
    want of a prepared slot."""
    td, starter = await claimed(tmp_path)
    payload = slot_payload(BASE, 5, "small", _uuid(7))
    td.offer_image(payload["image"])
    ack = await starter.start(payload)
    assert ack["status"] == "ok", ack
    assert td.handoffs == []
    assert [r["record"]["kind"] for r in td.ledger.entries] == [
        "member_open",
        "slot_open",
    ]
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()

"""The member's warm start on the cost model of measured real step times, the live method on fakes.

``latency_model.CostModel`` gives each host command, podman call, handoff, egress start and memberd
append the time it takes on the member (a measured run's signed records), and each OpenSSL check of
the boot key a ``slot_open``'s signing runs its time under the member's lock (the measured bursts;
the claim's load checks the key, and no start's again). Starts are sent through memberd's relay as
the live check sends them: back to back, each once the previous one is running (the agent's ack,
then ``MODEL_REST_SECONDS`` for sandbox-api's admission, ``begin``, the answer and the next create's
placement), and in bursts of five, each burst once five prepared slots are ready. The domain's
make-up runs as sandbox-api sends it: one ``prepare_slots`` for the missing slots once no take of
the domain is in delivery (``warm._plan``'s deferral), beside the starts that follow. The figures
are the member's relay-to-ack only; sandbox-api's path, ``begin`` and the answer are chutes-api's
harness's (``test_sandbox_warm_slots_postgres``).

Each test runs on the model's virtual clock (``latency_model.run``, its docstring's "The
clock"): the figures are the model's, the same on every run and on any test host, and the fakes'
own Python is not in them. Function-based tests.
"""

from __future__ import annotations

import asyncio
import json
import statistics

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox_common import sandbox_session as ss

from . import latency_model
from .member_fakes import shared_payload
from .warm_member_fakes import (
    claimed,
    detail,
    memberd_app,
    prepare_payload,
    settle,
    slot_payload,
)

MODEL_READY = 5
MODEL_REST_SECONDS = 0.5
# The member's share of the budget on the model (relay to ack): sandbox-api's own path, begin
# and the answer take the rest (the record's "Budget"). Back to back a start shares the control
# CPUs with one make-up step at most; in a burst the five starts' own control-CPU work queues.
# Back to back, the p50 bound is below the p95 bound, so each binds.
MODEL_P50_BOUND_SECONDS = {"tdx": 0.25, "sev-snp": 0.25}
MODEL_P95_BOUND_SECONDS = {
    "back_to_back": {"tdx": 0.30, "sev-snp": 0.30},
    "bursts": {"tdx": 0.80, "sev-snp": 0.60},
}
# Small slots on c3-standard-8 fit member v2's slots_max 17 (every claim):
# 12 live and 5 ready fit.
MODEL_BACK_TO_BACK = {"tdx": 12, "sev-snp": 20}
MODEL_BURSTS = 4
# The gaps after an ack at which the next start arrives (the sweep), and its starts per gap.
MODEL_GAPS_SECONDS = tuple(round(0.05 * step, 2) for step in range(1, 21))
MODEL_GAP_STARTS = 4
MODEL_STEP_SLACK_SECONDS = 0.05


def _uuid(index: int) -> str:
    return f"{index:08x}-0000-4000-8000-{index:012x}"


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))]


def _summary(values: list[float]) -> dict:
    return {
        "n": len(values),
        "p50": round(statistics.median(values), 3),
        "p95": round(_percentile(values, 0.95), 3),
        "max": round(max(values), 3),
    }


async def _post(client, payload) -> float:
    """One relayed start, relay to ack, on the loop's (the model's) clock."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    response = await client.post("/slots/start", data=ss.canonical(payload))
    answer = json.loads(await response.read())
    elapsed = loop.time() - started
    assert response.status == 200 and answer["status"] == "ok", answer
    return elapsed


async def _model_member(tmp_path, monkeypatch, tee: str):
    td, starter = await claimed(tmp_path, tee=tee)
    image = shared_payload(f"shared_console_small_{tee}")["image"]
    td.offer_image(image)
    ack = await starter.prepare_slots(
        prepare_payload(
            starter, [(index, "small") for index in range(MODEL_READY)], images=[image]
        )
    )
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    model = latency_model.install(td, starter, tee, monkeypatch)
    # the slots prepared before the model: their egress services already started if the code
    # starts them with the slot
    for call in td.calls:
        if (
            call[:2] == ["systemctl", "start"]
            and call[2].startswith("chutes-sandbox-egress@slot-")
            and call[2].endswith(".service")
        ):
            model.egress_started.add(call[2][len("chutes-sandbox-egress@") : -8])
    return td, starter, model, image


class _MakeUp:
    """sandbox-api's make-up of the domain's prepared slots (the module docstring)."""

    def __init__(self, starter, image):
        self.starter = starter
        self.image = image
        self.in_delivery = 0
        self.task: asyncio.Task | None = None
        self.prepared = 0

    def delivering(self) -> None:
        self.in_delivery += 1

    def delivered(self) -> None:
        self.in_delivery -= 1
        self._kick()

    def _held(self) -> int:
        return sum(
            1
            for entry in self.starter.table.by_index.values()
            if entry.state in ("prepared", "preparing")
        )

    def _kick(self) -> None:
        if self.in_delivery or (self.task is not None and not self.task.done()):
            return
        missing = MODEL_READY - self._held()
        if missing <= 0:
            return
        # sandbox-api's make-up takes the lowest free indices below the member's slots_max (a
        # released slot's index is free again)
        table = self.starter.table
        free = [i for i in range(table.row["slots_max"]) if i not in table.by_index]
        indices = free[:missing]
        if not indices:
            return
        self.task = asyncio.ensure_future(self._run(indices))

    async def _run(self, indices) -> None:
        ack = await self.starter.prepare_slots(
            prepare_payload(
                self.starter,
                [(index, "small") for index in indices],
                images=[self.image],
            )
        )
        assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
        self.prepared += len(indices)
        self._kick()

    async def settle(self) -> None:
        while self.task is not None and not self.task.done():
            await self.task


def _ready_index(starter) -> int:
    ready = starter.table.prepared()
    assert ready, "no prepared slot is ready (the make-up fell behind)"
    return ready[0].slot.index


async def _until_ready(starter, count: int) -> None:
    while len(starter.table.prepared()) < count:
        await asyncio.sleep(0.01)


async def _run_back_to_back(
    tmp_path, monkeypatch, tee: str, *, count: int, rest: float
) -> tuple[latency_model.CostModel, list[float]]:
    """``count`` starts back to back, each ``rest`` after the previous one's ack, with the
    make-up of each take running from its delivery on."""
    td, starter, model, image = await _model_member(tmp_path, monkeypatch, tee)
    base = f"shared_console_small_{tee}"
    client = TestClient(TestServer(memberd_app(td)))
    await client.start_server()
    make_up = _MakeUp(starter, image)
    durations = []
    try:
        for number in range(1, count + 1):
            payload = slot_payload(base, _ready_index(starter), "small", _uuid(number))
            make_up.delivering()
            try:
                durations.append(await _post(client, payload))
            finally:
                make_up.delivered()
            await asyncio.sleep(rest)
        await make_up.settle()
    finally:
        await client.close()
    assert td.ledger_check()["state"] == "open"
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()
    return model, durations


async def _back_to_back(tmp_path, capsys, monkeypatch, tee: str) -> None:
    model, durations = await _run_back_to_back(
        tmp_path,
        monkeypatch,
        tee,
        count=MODEL_BACK_TO_BACK[tee],
        rest=MODEL_REST_SECONDS,
    )
    summary = _summary(durations)
    with capsys.disabled():
        print(
            f"\nK10 model, {model.profile.name}, back to back with the make-up running, "
            f"relay to ack: {json.dumps(summary)}; boot key checks per slot_open commit: "
            f"{sorted(set(model.commit_checks))}"
        )
    _no_boot_key_check_after_the_claim(model, len(durations))
    assert summary["p50"] < MODEL_P50_BOUND_SECONDS[tee], summary
    assert summary["p95"] < MODEL_P95_BOUND_SECONDS["back_to_back"][tee], summary


def _no_boot_key_check_after_the_claim(model, starts: int) -> None:
    """The claim's load checked the boot key; no start's signing checks it again (each still loads
    it, and drops it once signed)."""
    assert len(model.commit_checks) >= starts, model.commit_checks
    assert set(model.commit_checks) == {0}, model.commit_checks


async def _gaps(tmp_path, capsys, tee: str) -> None:
    profile = latency_model.PROFILES[tee]
    worst: dict[str, float] = {}
    for step, rest in enumerate(MODEL_GAPS_SECONDS):
        member = tmp_path / f"gap-{step}"
        member.mkdir()
        # a member of its own, and the model installed on it alone
        with pytest.MonkeyPatch.context() as patch:
            _model, durations = await _run_back_to_back(
                member, patch, tee, count=MODEL_GAP_STARTS, rest=rest
            )
        worst[f"{rest:.2f}"] = round(max(durations), 3)
    alone = min(worst.values())
    with capsys.disabled():
        print(
            f"\nK10 model, {profile.name}, back to back at each gap after the ack (seconds): "
            f"slowest relay to ack {json.dumps(worst)}"
        )
    # a start beside the make-up shares the control CPUs with one preparation step at most
    largest_step = max(profile.sandboxd_unit_start, profile.egress_start)
    assert max(worst.values()) <= alone + largest_step + MODEL_STEP_SLACK_SECONDS, worst


async def _bursts_of_five(tmp_path, capsys, monkeypatch, tee: str) -> None:
    td, starter, model, image = await _model_member(tmp_path, monkeypatch, tee)
    base = f"shared_console_small_{tee}"
    client = TestClient(TestServer(memberd_app(td)))
    await client.start_server()
    make_up = _MakeUp(starter, image)
    durations: list[float] = []
    number = 0
    try:
        for _burst in range(MODEL_BURSTS):
            await make_up.settle()
            await _until_ready(starter, MODEL_READY)
            indices = [entry.slot.index for entry in starter.table.prepared()][:5]
            payloads = []
            for index in indices:
                number += 1
                payloads.append(slot_payload(base, index, "small", _uuid(number)))

            async def one(payload):
                make_up.delivering()
                try:
                    return await _post(client, payload)
                finally:
                    make_up.delivered()

            durations += await asyncio.gather(*(one(payload) for payload in payloads))
            await asyncio.sleep(MODEL_REST_SECONDS)
            # off the measured window: the burst's slots are released for the next one
            for payload in payloads:
                released = await starter.release_slot(
                    {"sandbox_id": payload["sandbox_id"]}
                )
                assert released["status"] == "ok", released
        await make_up.settle()
    finally:
        await client.close()
    summary = _summary(durations)
    with capsys.disabled():
        print(
            f"\nK10 model, {model.profile.name}, bursts of five with the make-up running, "
            f"relay to ack: {json.dumps(summary)}; boot key checks per slot_open commit: "
            f"{sorted(set(model.commit_checks))}"
        )
    _no_boot_key_check_after_the_claim(model, len(durations))
    assert td.ledger_check()["state"] == "open"
    assert summary["p95"] < MODEL_P95_BOUND_SECONDS["bursts"][tee], summary
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_the_model_back_to_back_with_the_make_up_running(
    tmp_path, capsys, monkeypatch, tee
):
    latency_model.run(_back_to_back(tmp_path, capsys, monkeypatch, tee))


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_the_model_bursts_of_five_with_the_make_up_running(
    tmp_path, capsys, monkeypatch, tee
):
    latency_model.run(_bursts_of_five(tmp_path, capsys, monkeypatch, tee))


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_model_a_start_at_any_point_of_a_make_up_waits_for_one_step_at_most(
    tmp_path, capsys, tee
):
    """Back to back at gaps from 0.05 s to 1 s after each ack, so the next start arrives at
    every point of the make-up the previous take set off: its control-CPU steps go one at a
    time, each after the starts in flight, so no start waits for more than the one step in
    progress."""
    latency_model.run(_gaps(tmp_path, capsys, tee))


def test_each_back_to_back_bound_is_below_the_one_over_it():
    """A p50 bound at or over its p95 bound could never fail on its own."""
    for tee in ("tdx", "sev-snp"):
        assert (
            MODEL_P50_BOUND_SECONDS[tee] < MODEL_P95_BOUND_SECONDS["back_to_back"][tee]
        ), tee


def test_the_model_clock_moves_only_while_every_task_waits_for_a_timer():
    """``VirtualTimeLoop``: sleeps take their time on the loop's clock at once; a socket's
    answer and a task's own work take none."""

    async def main() -> dict:
        loop = asyncio.get_running_loop()
        began = loop.time()
        await asyncio.sleep(30)
        slept = loop.time() - began
        # two sleeps side by side end together
        began = loop.time()
        await asyncio.gather(asyncio.sleep(2), asyncio.sleep(3))
        side_by_side = loop.time() - began
        # a local socket's answer does not move the clock, with a timer pending meanwhile
        pending = asyncio.ensure_future(asyncio.sleep(100))

        async def answer(reader, writer):
            writer.write(b"pong\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(answer, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        began = loop.time()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        line = await reader.readline()
        answered = loop.time() - began
        writer.close()
        server.close()
        await server.wait_closed()
        assert not pending.done()
        pending.cancel()
        return {
            "slept": slept,
            "side_by_side": side_by_side,
            "answered": answered,
            "line": line,
        }

    result = latency_model.run(main())
    assert result["slept"] == pytest.approx(30, abs=1e-6)
    assert result["side_by_side"] == pytest.approx(3, abs=1e-6)
    assert result["answered"] == 0 and result["line"] == b"pong\n"

"""The start's DoT probe, retried with backoff inside its budget (``start.dot_probe_plan``): the
budget is min(90 s, the start's ack time less the cleanup bound and 5 s), each attempt runs under
``asyncio.wait_for``, a healthy start probes once, and the failure names the attempt count and the
last error. Function-based tests on a fake clock (the attempts' own bounds are real seconds)."""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace

import pytest
from chutes_sandbox import start
from chutes_sandbox.errors import DnsUnavailable
from chutes_sandbox.start import dot_probe_plan, probe_until

from .fakes import FakeTD, payload
from .test_start import Clock, _detail, _settle, _starter

pytestmark = pytest.mark.asyncio

PLAN = {
    "setup": {"allow": [{"host": "pypi.org", "port": 443}]},
    "agent": {},
    "grading": {},
}
MEASURED = SimpleNamespace(
    dns_upstreams=[{"address": "192.0.2.1", "port": 853, "server_name": "dns.example"}],
    ca_bundle_path="/etc/chutes-sandbox/ca.pem",
)
# What the API keeps of the failed ack's message (chutes-api ``start.TD_MESSAGE_MAX``).
TD_MESSAGE_MAX = 500


class AutoClock:
    """A fake clock whose ``sleep`` returns at once, advancing the time and recording the sleep."""

    def __init__(self, now: float = 1000.0):
        self.now = now
        self.sleeps: list = []
        # (time the sleep started, its seconds), to check none ends past the budget
        self.spans: list = []

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.spans.append((self.now, seconds))
        self.now += seconds

    def monotonic(self) -> float:
        return self.now


class Probe:
    """A probe that fails (``OSError``) on its first ``failures`` calls, each attempt taking
    ``seconds`` of the fake clock; then answers."""

    def __init__(
        self, clock: AutoClock, failures: int, seconds: float = 0.0, error=None
    ):
        self.clock, self.failures, self.seconds = clock, failures, seconds
        self.error = error or OSError(
            "192.0.2.1: TimeoutError; 198.51.100.1: TimeoutError"
        )
        self.calls: list = []

    async def __call__(self, upstreams, ca_bundle):
        self.calls.append(self.clock.now)
        self.clock.now += self.seconds
        if len(self.calls) <= self.failures:
            raise self.error


async def _run(probe, clock, until=None, plan=PLAN):
    await dot_probe_plan(
        probe, plan, MEASURED, sleep=clock.sleep, monotonic=clock.monotonic, until=until
    )


async def test_the_schedule_and_its_bounds_are_the_ruled_ones():
    assert start.PROBE_BUDGET_SECONDS == 90
    assert start.PROBE_SLEEPS_SECONDS == (1, 2, 4, 8, 16)
    assert start.PROBE_ACK_MARGIN_SECONDS == 5
    # ack_by - 65 s with the 60 s cleanup bound
    assert probe_until(900.0) == 835.0
    assert probe_until(900.0, cleanup_bound=3) == 892.0


async def test_a_plan_without_an_allow_rule_probes_nothing():
    clock = AutoClock()
    probe = Probe(clock, failures=0)
    await _run(probe, clock, plan={"setup": {"allow": []}, "agent": None})
    assert probe.calls == [] and clock.sleeps == []


async def test_a_healthy_start_probes_once_without_a_sleep(caplog):
    clock = AutoClock()
    probe = Probe(clock, failures=0, seconds=0.2)
    with caplog.at_level(logging.WARNING, logger="chutes_sandbox.start"):
        await _run(probe, clock, until=clock.now + 800)
    assert len(probe.calls) == 1 and clock.sleeps == []
    assert "attempt" not in caplog.text


@pytest.mark.parametrize("k", [2, 3, 5])
async def test_a_probe_answering_at_attempt_k_returns_after_k_minus_one_sleeps(
    k, caplog
):
    clock = AutoClock()
    probe = Probe(clock, failures=k - 1, seconds=5.5)
    with caplog.at_level(logging.WARNING, logger="chutes_sandbox.start"):
        await _run(probe, clock, until=clock.now + 800)
    assert len(probe.calls) == k
    assert clock.sleeps == [1, 2, 4, 8, 16][: k - 1]
    assert f"answered at attempt {k} after" in caplog.text


async def test_dropped_syns_fail_after_seven_attempts_within_the_budget():
    """The dropped-SYN case: each attempt fails in about 5.5 s (both resolvers' 5 s connects and the
    0.5 s hedge); the sleeps are 1, 2, 4, 8, 16 and 16 s and the attempts start at about 0, 6.5,
    14, 23.5, 37, 58.5 and 80 s."""
    clock = AutoClock()
    start_time = clock.now
    probe = Probe(clock, failures=100, seconds=5.5)
    with pytest.raises(DnsUnavailable) as raised:
        await _run(probe, clock, until=clock.now + 800)
    assert clock.sleeps == [1, 2, 4, 8, 16, 16]
    assert [round(t - start_time, 1) for t in probe.calls] == [
        0.0, 6.5, 14.0, 23.5, 37.0, 58.5, 80.0,
    ]  # fmt: skip
    assert clock.now - start_time <= start.PROBE_BUDGET_SECONDS
    message = str(raised.value)
    assert message.startswith(
        "no pinned DoT resolver answered in 7 attempts over 86 s: "
    )
    assert message.endswith(
        "OSError: 192.0.2.1: TimeoutError; 198.51.100.1: TimeoutError"
    )
    assert raised.value.code == "dns_unavailable_at_start"


async def test_failures_at_once_keep_sleeping_16_s_until_the_budget_ends():
    clock = AutoClock()
    start_time = clock.now
    probe = Probe(clock, failures=100)
    with pytest.raises(DnsUnavailable) as raised:
        await _run(probe, clock)
    assert clock.sleeps == [1, 2, 4, 8, 16, 16, 16, 16]
    assert [t - start_time for t in probe.calls] == [0, 1, 3, 7, 15, 31, 47, 63, 79]
    assert "in 9 attempts over 79 s" in str(raised.value)
    for began, seconds in clock.spans:
        assert began + seconds < start_time + start.PROBE_BUDGET_SECONDS


@pytest.mark.parametrize("left", [40.0, 20.0, 9.0])
async def test_the_budget_shrinks_near_the_ack_and_no_sleep_passes_it(left):
    """``until`` closer than 90 s bounds the retries: no sleep ends, and no later attempt
    starts, at or past it."""
    clock = AutoClock()
    start_time = clock.now
    until = start_time + left
    probe = Probe(clock, failures=100, seconds=5.5)
    with pytest.raises(DnsUnavailable):
        await _run(probe, clock, until=until)
    for began, seconds in clock.spans:
        assert began + seconds < until
    assert all(t < until for t in probe.calls)
    expected = {40.0: [1, 2, 4, 8], 20.0: [1, 2], 9.0: [1]}[left]
    assert clock.sleeps == expected


async def test_a_late_start_still_gets_its_one_first_attempt():
    """A start that reaches the probe past ``until`` probes once (as before the retries): it is
    not failed unasked, and it does not retry."""
    clock = AutoClock()
    probe = Probe(clock, failures=0)
    await _run(probe, clock, until=clock.now - 5)
    assert len(probe.calls) == 1
    failing = Probe(clock, failures=100, seconds=3)
    with pytest.raises(DnsUnavailable) as raised:
        await _run(failing, clock, until=clock.now - 5)
    assert len(failing.calls) == 1 and clock.sleeps == []
    assert "in 1 attempt over 3 s" in str(raised.value)


async def test_a_hanging_attempt_is_cut_by_wait_for_and_counted():
    """Each attempt runs under ``asyncio.wait_for`` with what is left of the budget (here a
    real 0.1 s for the second one): the hanging attempt is cancelled and its timeout is the last
    error."""
    clock = AutoClock()
    cancelled = []

    async def probe(upstreams, ca_bundle):
        if not cancelled and len(clock.sleeps) == 0:
            cancelled.append(False)
            raise OSError("192.0.2.1: ConnectionRefusedError")
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    until = clock.now + 1.1
    with pytest.raises(DnsUnavailable) as raised:
        await asyncio.wait_for(_run(probe, clock, until=until), 5)
    assert cancelled == [False, True]
    assert clock.sleeps == [1]
    assert str(raised.value).endswith("in 2 attempts over 1 s: TimeoutError")


async def test_the_failure_text_fits_the_apis_kept_message():
    """The message is printable ASCII and at most 500 characters (chutes-api keeps the ack's
    message for this code as ``error.details.td_message``), however long the last error is.
    """
    clock = AutoClock()
    probe = Probe(clock, failures=100, seconds=5.5, error=OSError("x" * 2000))
    with pytest.raises(DnsUnavailable) as raised:
        await _run(probe, clock)
    message = str(raised.value)
    assert len(message) <= TD_MESSAGE_MAX
    assert all(" " <= char <= "~" for char in message)
    assert message.startswith("no pinned DoT resolver answered in 7 attempts")


async def test_an_isolated_start_retries_on_its_clock_and_acks_the_attempts(tmp_path):
    """The isolated starter passes its clock and ``probe_until`` of its ack time: a probe that
    fails twice and then answers acks ok; one that never answers acks
    ``dns_unavailable_at_start`` naming the attempts, inside the start's 900 s."""
    td = FakeTD(tmp_path)
    clock = Clock()
    calls = []

    async def flaky(upstreams, ca_bundle):
        calls.append(clock.now)
        if len(calls) <= 2:
            raise OSError("192.0.2.1: TimeoutError")

    starter = _starter(td, clock, dot_probe=flaky)
    task = asyncio.ensure_future(starter.start(payload()))
    ack = await _drive(task, clock)
    assert ack["status"] == "ok", ack
    assert len(calls) == 3 and calls[1] - calls[0] == 1 and calls[2] - calls[1] == 2

    td = FakeTD(tmp_path / "second")
    clock = Clock()
    attempts = []

    async def dead(upstreams, ca_bundle):
        attempts.append(clock.now)
        raise OSError("192.0.2.1: TimeoutError")

    starter = _starter(td, clock, dot_probe=dead)
    task = asyncio.ensure_future(starter.start(payload()))
    ack = await _drive(task, clock)
    detail = _detail(ack)
    assert detail["code"] == "dns_unavailable_at_start"
    assert detail["message"].startswith("no pinned DoT resolver answered in 9 attempts")
    assert len(attempts) == 9
    assert attempts[-1] - attempts[0] < start.PROBE_BUDGET_SECONDS
    assert len(detail["message"]) <= TD_MESSAGE_MAX
    assert starter.state.read()["state"] == "failed"
    await _settle(starter, clock)


async def test_a_member_start_retries_on_the_members_clock(tmp_path):
    """A shared slot's start (``MemberStarter._probe``): the probe takes the member's clock and
    ``probe_until`` of the start's ack time; it answers at its third attempt and the slot acks
    ok, and a probe that never answers fails the start ``dns_unavailable_at_start`` with the
    attempts named."""
    from . import test_member as tm
    from .member_fakes import shared_payload

    clock = tm.Clock()
    calls = []

    async def flaky(upstreams, ca_bundle):
        calls.append(clock.now)
        if len(calls) <= 2:
            raise OSError("192.0.2.1: TimeoutError")

    td, starter = await tm._claimed(
        tmp_path, kind="trial", clock=clock, dot_probe=flaky
    )
    request = shared_payload("shared_agent_medium_tdx")
    td.offer_image(request["image"])
    ack = await _drive(asyncio.ensure_future(starter.start(request)), clock)
    assert ack["status"] == "ok", ack
    assert len(calls) == 3 and calls[1] - calls[0] == 1 and calls[2] - calls[1] == 2

    clock = tm.Clock()
    dead_calls = []

    async def dead(upstreams, ca_bundle):
        dead_calls.append(clock.now)
        raise OSError("192.0.2.1: TimeoutError")

    td, starter = await tm._claimed(
        tmp_path / "dead", kind="trial", clock=clock, dot_probe=dead
    )
    request = shared_payload("shared_agent_medium_tdx")
    td.offer_image(request["image"])
    ack = await _drive(asyncio.ensure_future(starter.start(request)), clock)
    detail = _detail(ack)
    assert detail["code"] == "dns_unavailable_at_start", ack
    assert detail["message"].startswith("no pinned DoT resolver answered in 9 attempts")
    assert len(dead_calls) == 9


async def _drive(task, clock, step: float = 1.0, limit: int = 400):
    """Run the start, advancing the fake clock a second at a time while it waits."""
    for _ in range(limit):
        for _ in range(30):
            await asyncio.sleep(0)
        if task.done():
            return await task
        clock.advance(step)
    raise AssertionError("the start did not finish")

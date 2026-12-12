"""sandboxd's requested close waits for its own running close instead of answering 409.

Measured: sandbox-api's retirement sent ``POST /close`` while the TD closed itself and got
409, which the API answers by syncing until the TD's outcome is stored. A requested close that
arrives during (or after) the TD's own close now waits for it, bounded at
``close.SELF_CLOSE_WAIT_SECONDS``, and answers as a completed close does, with that close's
``{close_seq, head_sha256}``; it records nothing (one close per transcript). Past the bound it is 409
``sandbox_not_running`` as before. A requested close's replay answers as before, and another requested
close body while one runs is 409. Function-based tests.
"""

from __future__ import annotations

import asyncio

import pytest
from chutes_sandboxd import close as closing
from chutes_sandboxd.app import ApiError

from .harness import Harness, records

pytestmark = pytest.mark.asyncio


def _close_body(h: Harness, caller="service", reason="deleted") -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": caller,
        "reason": reason,
    }


async def _until(predicate, rounds=400):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


def _held_fence(h: Harness) -> asyncio.Event:
    """Hold the close at its egress fence (after its accept) until the returned event is set."""
    gate = asyncio.Event()
    fence = h.link.fence

    async def held(phase, *, sigterm):
        await gate.wait()
        return await fence(phase, sigterm=sigterm)

    h.link.fence = held
    return gate


def _closes(h: Harness) -> list[tuple[str, str]]:
    return [(r["stage"], r["request_id"]) for r in records(h) if r["op"] == "close"]


@pytest.mark.parametrize("reason", ["lifetime_expired", "monitor_lost"])
async def test_a_requested_close_during_the_tds_own_close_waits_and_answers_its_outcome(
    tmp_path, reason
):
    h = Harness(tmp_path)
    await h.begin()
    gate = _held_fence(h)
    own = asyncio.ensure_future(closing.self_close(h.daemon, reason))
    await _until(lambda: ("close", "accept") in h.ops())
    requested = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    for _ in range(50):
        await asyncio.sleep(0)
    assert not requested.done()  # waiting for the TD's close, not 409
    gate.set()
    answer = await asyncio.wait_for(requested, 5)
    own_answer = await asyncio.wait_for(own, 5)
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["close_reason"] == reason
    assert (
        answer
        == own_answer
        == {
            "close_seq": len(records(h)) - 1,
            "head_sha256": bundle["head"]["sha256"],
        }
    )
    # one close: the TD's accept and outcome, nothing for the requested close
    self_id = f"self:{h.sandbox_id}"
    assert _closes(h) == [("accept", self_id), ("outcome", self_id)]
    # after it ended, a requested close answers the same at once, recording nothing
    count = len(records(h))
    assert await h.daemon.close(_close_body(h, caller="password")) == answer
    assert len(records(h)) == count


async def test_a_requested_close_waits_at_most_the_bound_then_answers_409(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(closing, "SELF_CLOSE_WAIT_SECONDS", 0.05)
    h = Harness(tmp_path)
    await h.begin()
    gate = _held_fence(h)
    own = asyncio.ensure_future(closing.self_close(h.daemon, "lifetime_expired"))
    await _until(lambda: ("close", "accept") in h.ops())
    loop = asyncio.get_running_loop()
    started = loop.time()
    with pytest.raises(ApiError) as caught:
        await asyncio.wait_for(h.daemon.close(_close_body(h)), 5)
    assert (caught.value.status, caught.value.code) == (409, "sandbox_not_running")
    assert 0.04 <= loop.time() - started < 2
    assert not own.done()  # the TD's own close goes on, its one accept
    assert _closes(h) == [("accept", f"self:{h.sandbox_id}")]
    gate.set()
    await asyncio.wait_for(own, 5)
    assert h.check()["state"] == "complete"


async def test_a_replayed_requested_close_answers_as_before_and_another_body_is_409(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    gate = _held_fence(h)
    first = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: ("close", "accept") in h.ops())
    replay = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    # another body while the requested close runs: 409 at once (no wait for a requested close)
    with pytest.raises(ApiError) as caught:
        await asyncio.wait_for(
            h.daemon.close(_close_body(h, reason="lifetime_expired")), 1
        )
    assert caught.value.code == "sandbox_not_running"
    assert not replay.done()
    gate.set()
    answer = await asyncio.wait_for(first, 5)
    assert await asyncio.wait_for(replay, 5) == answer
    close_id = f"close:{h.sandbox_id}"
    assert _closes(h) == [("accept", close_id), ("outcome", close_id)]
    with pytest.raises(ApiError) as caught:
        await h.daemon.close(_close_body(h, caller="password"))
    assert caught.value.code == "sandbox_not_running"


async def test_a_sigterm_during_the_wait_hastens_the_tds_close_and_the_wait_answers(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    gate = _held_fence(h)
    own = asyncio.ensure_future(closing.self_close(h.daemon, "lifetime_expired"))
    await _until(lambda: ("close", "accept") in h.ops())
    requested = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    for _ in range(20):
        await asyncio.sleep(0)
    sigterm = asyncio.ensure_future(closing.sigterm(h.daemon))
    for _ in range(20):
        await asyncio.sleep(0)
    gate.set()
    await asyncio.wait_for(sigterm, 5)
    answer = await asyncio.wait_for(requested, 5)
    assert answer == await own
    assert h.check()["close_reason"] == "lifetime_expired"


# more close cases ------------------------------------------------------------------------------------

# chutes-api api/sandbox/lifecycle.py CLOSE_WAIT_SECONDS (e9344ed6): its call to POST /close
API_CLOSE_WAIT_SECONDS = 110


def test_the_wait_bound_is_inside_sandbox_apis_close_call():
    """The requested close's wait ends, with its answer, inside sandbox-api's call (a 10 s margin),
    and covers the close's begin/advance and in-flight bounds."""
    assert closing.SELF_CLOSE_WAIT_SECONDS + 10 <= API_CLOSE_WAIT_SECONDS
    assert (
        closing.SELF_CLOSE_WAIT_SECONDS
        >= closing.BEGIN_BOUND_SECONDS + closing.SETTLE_BOUND_SECONDS
    )


async def test_at_the_bound_an_outcome_already_recorded_is_the_answer(
    tmp_path, monkeypatch
):
    """The TD's close has appended its outcome but still runs (its podman kill held); a requested
    close at the bound answers that outcome, never 409."""
    monkeypatch.setattr(closing, "SELF_CLOSE_WAIT_SECONDS", 0.05)
    h = Harness(tmp_path)
    await h.begin()
    gate = asyncio.Event()
    real_run = h.daemon.podman.run

    async def run(*arguments, **kwargs):
        if arguments[:1] == ("kill",):
            await gate.wait()
        return await real_run(*arguments, **kwargs)

    monkeypatch.setattr(h.daemon.podman, "run", run)
    own = asyncio.ensure_future(closing.self_close(h.daemon, "lifetime_expired"))
    await _until(lambda: ("close", "outcome") in h.ops())
    for _ in range(20):
        await asyncio.sleep(0)
    assert not own.done()  # held at its podman kill, after the outcome
    answer = await asyncio.wait_for(h.daemon.close(_close_body(h)), 5)
    assert answer == {
        "close_seq": len(records(h)) - 1,
        "head_sha256": h.daemon.sequencer.prev,
    }
    gate.set()
    assert await asyncio.wait_for(own, 5) == answer

"""Advance and close races, request-id scope, outcome settlement and the egress health budget (every
transcript checked with the shared check_bundle)."""

from __future__ import annotations

import asyncio

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandboxd import app as sandboxd_app
from chutes_sandboxd import close as closing
from chutes_sandboxd.app import ApiError, build_app
from chutes_sandboxd.sequencer import TranscriptUnavailable
from chutes_sandboxd.store import Store

from .harness import Harness, records, tar_of

pytestmark = pytest.mark.asyncio


def _close_body(h: Harness, caller="password") -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": caller,
        "reason": "deleted",
    }


def _advance(key: str, to="grading", revision=1) -> dict:
    return {
        "request_id": "key:" + key * 64,
        "caller_kind": "password",
        "to": to,
        "if_revision": revision,
    }


async def _until(predicate, rounds=500):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0.001)
    raise AssertionError("the condition never held")


def _gated_advance(h: Harness):
    """Hold the link's advance until ``release`` is set."""
    original = h.link.advance
    entered, release = asyncio.Event(), asyncio.Event()

    async def advance(*args):
        entered.set()
        await release.wait()
        return await original(*args)

    h.link.advance = advance
    return entered, release


# concurrent advances -------------------------------------------------------------------------


async def test_a_second_concurrent_advance_is_refused_before_any_record(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    entered, release = _gated_advance(h)
    first = asyncio.ensure_future(h.daemon.advance(_advance("1")))
    await entered.wait()
    for body in (_advance("2"), _advance("3", to="closed")):
        with pytest.raises(ApiError) as caught:
            await h.daemon.advance(body)
        assert (caught.value.status, caught.value.code) == (
            409,
            "egress_revision_conflict",
        )
    accepts = [
        r for r in records(h) if r["op"] == "egress_advance" and r["stage"] == "accept"
    ]
    assert len(accepts) == 1 and h.link.windows == 1
    release.set()
    assert (await first)["revision"] == 2
    # the same request replays; once settled, a fresh advance on the new revision works
    assert (await h.daemon.advance(_advance("1")))["revision"] == 2
    await h.daemon.advance(_advance("4", to="closed", revision=2))
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


async def test_two_advances_racing_from_the_same_revision_record_one(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    results = await asyncio.gather(
        h.daemon.advance(_advance("a")),
        h.daemon.advance(_advance("b", to="closed")),
        return_exceptions=True,
    )
    refused = [r for r in results if isinstance(r, ApiError)]
    assert len(refused) == 1 and refused[0].code == "egress_revision_conflict"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# a close during an advance -------------------------------------------------------------------


async def test_a_close_requested_during_an_advance_waits_for_its_outcome(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    entered, release = _gated_advance(h)
    transition = asyncio.ensure_future(h.daemon.advance(_advance("3")))
    await entered.wait()
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    for _ in range(20):
        await asyncio.sleep(0)
    assert ("close", "accept") not in h.ops()
    with pytest.raises(ApiError) as caught:  # no new advance once a close is requested
        await h.daemon.advance(_advance("4", to="closed", revision=1))
    assert caught.value.code == "sandbox_not_running"
    release.set()
    await asyncio.gather(transition, close)
    ops = h.ops()
    assert ops.index(("egress_advance", "outcome")) < ops.index(("close", "accept"))
    bundle = h.check()
    assert bundle["state"] == "complete", bundle


async def test_sigterm_during_an_advance_settles_it_and_closes_completely(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    entered, _release = _gated_advance(h)
    transition = asyncio.ensure_future(h.daemon.advance(_advance("5")))
    await entered.wait()
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    with pytest.raises(ApiError):
        await transition
    outcome = [r for r in records(h) if r["op"] == "egress_advance"][-1]
    assert outcome["data"] == {"status": "outcome_unknown"}
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert bundle["close_reason"] == "monitor_lost"


async def test_sigterm_while_a_requested_close_waits_for_an_advance(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    entered, _release = _gated_advance(h)
    transition = asyncio.ensure_future(h.daemon.advance(_advance("6")))
    await entered.wait()
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    for _ in range(20):
        await asyncio.sleep(0)
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    await asyncio.wait_for(close, 5)  # the requested close itself completes
    await asyncio.gather(transition, return_exceptions=True)
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert bundle["close_reason"] == "deleted"


# ---------------------------------------------------------------------------------------------


async def test_a_request_id_reused_on_another_operation_is_409(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/data"] = tar_of([("data", "file", b"bytes", 0o644)])
    rid = "key:" + "e" * 64
    await h.daemon.stat(h.query("/data", rid=rid))
    before = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/data", rid=rid))
    assert (caught.value.status, caught.value.code) == (409, "request_id_reused")
    assert len(records(h)) == before
    # the same operation still replays its stored result
    again = await h.daemon.stat(h.query("/data", rid=rid))
    assert again["exists"] is True and len(records(h)) == before
    put = {"path": "/x", "caller_kind": "password", "request_id": "key:" + "f" * 64}
    await h.daemon.file_put(put, b"body")
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(put, tar_of([("a", "file", b"a", 0o644)]))
    assert caught.value.code in ("request_id_reused", "invalid_request")
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


# a signalled exec helper ---------------------------------------------------------------------


async def test_a_signalled_exec_helper_still_pairs_its_outcome(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"rc": -9, "stdout": [b"partial"]})
    await h.daemon.exec(h.exec_body("signal"))
    await asyncio.gather(h.daemon.execs["signal"].task, return_exceptions=True)
    outcome = [r for r in records(h) if r["op"] == "exec"][-1]["data"]
    assert outcome["status"] == "completed"
    assert outcome["exit_code"] is None and outcome["signal"] == 9
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


async def test_an_outcome_that_cannot_be_recorded_is_settled_outcome_unknown(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()

    async def malformed(state, request):
        return {"status": "completed", "exit_code": -1}  # not an SL-09 outcome

    monkeypatch.setattr(h.operations, "run_exec", malformed)
    await h.daemon.exec(h.exec_body("bad"))
    await asyncio.gather(h.daemon.execs["bad"].task, return_exceptions=True)
    outcome = [r for r in records(h) if r["op"] == "exec"][-1]
    assert outcome["stage"] == "outcome"
    assert outcome["data"] == {"status": "outcome_unknown"}
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


async def test_close_settles_an_accept_whose_task_ended_without_an_outcome(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    real = h.daemon.sequencer.append_locked
    failing = {"on": True}

    def append_locked(op, stage, data, **kwargs):
        if failing["on"] and op == "exec" and stage == "outcome":
            raise TranscriptUnavailable("synthetic: no outcome can be appended")
        return real(op, stage, data, **kwargs)

    monkeypatch.setattr(h.daemon.sequencer, "append_locked", append_locked)
    await h.daemon.exec(h.exec_body("lost"))
    await asyncio.gather(h.daemon.execs["lost"].task, return_exceptions=True)
    assert [r["stage"] for r in records(h) if r["op"] == "exec"] == ["accept"]
    failing["on"] = False
    await h.daemon.close(_close_body(h))
    bundle = h.check()
    assert bundle["state"] == "complete", bundle
    assert bundle["unknown_outcomes"] == 1


# the close reserve ---------------------------------------------------------------------------


async def test_ordinary_egress_health_cannot_spend_the_close_reserve(tmp_path):
    # The reserve holds the close's terminal records at their memory cost.
    store = Store(tmp_path / "store", limit=200_000, reserve=40_000)
    h = Harness(tmp_path, store=store)
    await h.begin()
    store.charge(
        store.line - store.used, terminal=False
    )  # earlier work reached the line
    appended = 0
    for count in range(1, 200):
        try:
            await h.daemon.append_egress(
                "egress_health",
                {"restarts": 0, "dot_failures": count, "fenced": False},
            )
            appended += 1
        except TranscriptUnavailable:
            pass
    assert appended == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# An oversized body ----------------------------------------------------------------


async def test_an_oversized_body_is_413_with_no_record(tmp_path, monkeypatch):
    monkeypatch.setattr(sandboxd_app, "MAX_BODY_BYTES", 1024)
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        before = len(records(h))
        for method, path, body in (
            ("PUT", "/files", b"a" * 1025),
            ("PUT", "/tar", b"a" * 1025),
        ):
            response = await client.request(
                method, path, params=h.query("/tmp/x"), data=body
            )
            assert response.status == 413
            assert (await response.json())["error_code"] == "payload_too_large"
        assert len(records(h)) == before
    finally:
        await client.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


# Nothing new is accepted once a close is requested --------------------------------


async def test_a_close_waiting_for_an_advance_accepts_no_new_operation(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    entered, release = _gated_advance(h)
    transition = asyncio.ensure_future(h.daemon.advance(_advance("5")))
    await entered.wait()
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    for _ in range(20):
        await asyncio.sleep(0)
    assert ("close", "accept") not in h.ops()
    before = len(records(h))
    attempts = (
        lambda: h.daemon.exec(h.exec_body("late")),
        lambda: h.daemon.file_put(h.query("/tmp/late"), b"x"),
        lambda: h.daemon.start_process(
            {
                "request_id": "key:" + "6" * 64,
                "caller_kind": "password",
                "argv": ["sleep", "1"],
            }
        ),
        lambda: h.daemon.stat(h.query("/tmp")),
    )
    for attempt in attempts:
        with pytest.raises(ApiError) as caught:
            await attempt()
        assert (caught.value.status, caught.value.code) == (409, "sandbox_not_running")
    assert len(records(h)) == before  # no accept was written
    release.set()
    await asyncio.gather(transition, close)
    assert not any(
        r["op"] in ("exec", "file_put", "process_start", "stat") for r in records(h)
    )
    bundle = h.check()
    assert bundle["state"] == "complete", bundle

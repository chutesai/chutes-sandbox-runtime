"""sandboxd sends ``transcript_full`` and ``container_exited``.

* ``transcript_full`` (409, not retryable): sandboxd's two records-line refusals, before any record:
  ``_gate``'s reserve line (the store at its line) and an accept whose append would cross the
  records' line (``TranscriptFull``, the sequencer's ``StoreFull``). Before, both answered 503
  ``transcript_unavailable``. Every other ``transcript_unavailable`` refusal is unchanged (a closed
  transcript, a malformed record).
* ``container_exited``: the self close of a sandbox whose container's main process ended by itself
  after a completed begin (``_watch_container``), in a v4 sandbox chain (runc, isolated or shared)
  and a gVisor chain (record v5), where the module admits it; ``monitor_lost`` before. The close
  outcome still carries the slot's ``work_events`` (``oom_kill``), the chain verifies with that
  close reason, and a shared slot's ``cotenancy`` and close report (the member ledger's
  ``slot_close`` names only the close's link) are as before.

Function-based tests.
"""

from __future__ import annotations

import asyncio
import sys

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import sequencer as sequencer_module
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.store import Store

from .harness import FIXTURES, Harness, records

if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import sandbox_gvisor_vectors as W3  # noqa: E402
import sandbox_v4_vectors as V4  # noqa: E402

MAIN_PID = 4321
COUNTERS = {"oom_kill": 1, "pids_max": 0, "enospc": 0}


# transcript_full ----------------------------------------------------------------------------------


def test_transcript_full_is_the_shared_modules_409_sent_one_to_one():
    assert ss.SL02_CODES["transcript_full"] == 409
    assert ss.SL02_FROM_TD["transcript_full"] == "transcript_full"


@pytest.mark.asyncio
async def test_an_operation_at_the_reserve_line_is_refused_transcript_full_before_any_record(
    tmp_path,
):
    store = Store(tmp_path / "small", limit=400_000, reserve=100_000)
    h = Harness(tmp_path, store=store)
    await h.begin()
    count, spawned = len(records(h)), len(h.spawned)
    store.used = store.line - 1000  # within 64 KiB of the line: the gate refuses
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("x"))
    assert (caught.value.status, caught.value.code) == (409, "transcript_full")
    assert len(records(h)) == count and len(h.spawned) == spawned
    # the close is still recorded (it may use the reserve)
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    assert h.check()["state"] == "complete"


@pytest.mark.asyncio
async def test_an_accept_that_would_cross_the_line_is_refused_transcript_full(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    # the gate passes; the accept's own charge crosses the records' line (StoreFull)
    monkeypatch.setattr(h.daemon.store, "at_line", lambda more=0: False)
    h.daemon.store.used = h.daemon.store.line - 10
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("y"))
    assert (caught.value.status, caught.value.code) == (409, "transcript_full")
    assert len(records(h)) == count


@pytest.mark.asyncio
async def test_other_unrecorded_refusals_stay_transcript_unavailable(
    tmp_path, monkeypatch
):
    """A closed transcript or a record that does not validate is not a full transcript."""
    h = Harness(tmp_path)
    await h.begin()
    real = h.daemon.sequencer.append_locked

    def malformed(*args, **kwargs):
        raise sequencer_module.TranscriptUnavailable("the record does not validate")

    monkeypatch.setattr(h.daemon.sequencer, "append_locked", malformed)
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("z"))
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    monkeypatch.setattr(h.daemon.sequencer, "append_locked", real)
    assert issubclass(
        sequencer_module.TranscriptFull, sequencer_module.TranscriptUnavailable
    )


@pytest.mark.asyncio
async def test_the_sequencer_names_a_store_full_append_transcript_full(tmp_path):
    opened = Harness(tmp_path / "a")
    await opened.daemon.open()
    data = records(opened)[0]["data"]  # a valid open outcome of the same session
    h = Harness(tmp_path / "b")
    h.daemon.store.used = h.daemon.store.line
    with pytest.raises(sequencer_module.TranscriptFull):
        h.daemon.sequencer.append_locked("open", "outcome", data)
    h.daemon.store.used = 0
    h.daemon.sequencer.closed = True
    with pytest.raises(sequencer_module.TranscriptUnavailable) as caught:
        h.daemon.sequencer.append_locked("open", "outcome", data)
    assert not isinstance(caught.value, sequencer_module.TranscriptFull)


@pytest.mark.asyncio
async def test_a_record_the_schema_refuses_stays_transcript_unavailable(tmp_path):
    """Through the real ``append_locked``, a record the module's validator refuses
    (``SessionError``) is ``TranscriptUnavailable``, never ``TranscriptFull``, even with the store
    near its line (only the line's own ``StoreFull`` is a full transcript)."""
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    h.daemon.store.used = h.daemon.store.line - 10
    with pytest.raises(sequencer_module.TranscriptUnavailable) as caught:
        h.daemon.sequencer.append_locked(
            "exec",
            "accept",
            {"exec_id": "bad"},
            request_id="exec:bad",
            caller_kind="password",
        )
    assert not isinstance(caught.value, sequencer_module.TranscriptFull)
    assert "would cross" not in str(caught.value)
    assert len(records(h)) == count


# container_exited ---------------------------------------------------------------------------------


class Exit:
    """``container_exit_wait``: resolves when the test ends the container's main process."""

    def __init__(self):
        self.waited: list[int] = []
        self.ended = asyncio.Event()

    async def __call__(self, pid: int) -> bool:
        self.waited.append(pid)
        await self.ended.wait()
        return True


async def _settled(predicate, rounds=400):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


def _watch(exit_wait) -> dict:
    async def main_pid():
        return MAIN_PID

    return {
        "container_main_pid": main_pid,
        "container_exit_wait": exit_wait,
        "work_event_totals": lambda: dict(COUNTERS),
    }


async def _exit_after_begin(h: Harness, exit_wait: Exit) -> None:
    await h.begin()
    await _settled(lambda: exit_wait.waited)
    assert h.daemon.close_entry is None
    exit_wait.ended.set()
    await _settled(lambda: h.daemon.sequencer.closed)


def _close_records(h: Harness):
    closes = [r for r in records(h) if r["op"] == "close"]
    assert [r["stage"] for r in closes] == ["accept", "outcome"]
    return closes


@pytest.mark.asyncio
async def test_an_isolated_runc_sandbox_whose_container_ends_closes_container_exited(
    tmp_path,
):
    exit_wait = Exit()
    h = Harness(tmp_path, daemon_kwargs=_watch(exit_wait))
    assert ss.container_exited_session(h.session)
    await _exit_after_begin(h, exit_wait)
    accept, outcome = _close_records(h)
    assert (
        accept["request_id"] == f"self:{h.sandbox_id}" and accept["caller_kind"] is None
    )
    assert accept["data"] == {"reason": ss.CONTAINER_EXITED}
    assert outcome["data"]["reason"] == ss.CONTAINER_EXITED
    assert outcome["data"]["status"] == "completed"
    # the slot's counters reach the close outcome (the API fails the sandbox with oom_kill)
    assert outcome["data"]["work_events"] == {"oom_kill": 1, "pids_max": 0, "enospc": 0}
    assert h.daemon.container_exit["pid"] == MAIN_PID
    bundle = h.check()
    assert (
        bundle["state"] == "complete" and bundle["close_reason"] == ss.CONTAINER_EXITED
    )
    with pytest.raises(ApiError) as refused:
        await h.daemon.exec(h.exec_body("after"))
    assert refused.value.code == "sandbox_not_running"


class SharedRunc:
    """A shared runc slot (the fixture member, a v4 shared session) and its hooks."""

    def __init__(self, label="m4b/shared"):
        self.member = V4.Member(f"{label}/member", "tdx", "direct")
        self.built = V4.td_session(
            "console",
            "tdx",
            label=f"{label}/a",
            member=self.member,
            slot=0,
            slot_class="small",
        )
        self.ledger_open = self.member.open_slot(self.built)
        self.events: list = []
        self.reports: list = []

    def material(self):
        built = self.built
        return (
            built["session"],
            built["signature"],
            built["payload"],
            built["leaf"],
            built["transcript_key"],
            self.member.boot_cert,
        )

    async def stop_container(self, bound):
        self.events.append("kill")
        return True

    async def member_head(self):
        self.events.append("head")
        return self.member.head()

    def close_report(self, entry) -> None:
        self.reports.append(entry)

    def kwargs(self) -> dict:
        return {
            "ledger_open": self.ledger_open,
            "stop_container": self.stop_container,
            "member_head": self.member_head,
            "close_report": self.close_report,
        }


@pytest.mark.asyncio
async def test_a_shared_runc_slot_closes_container_exited_with_its_cotenancy_and_report(
    tmp_path,
):
    slot = SharedRunc()
    exit_wait = Exit()
    h = Harness(
        tmp_path,
        material=slot.material(),
        daemon_kwargs={**slot.kwargs(), **_watch(exit_wait)},
    )
    await _exit_after_begin(h, exit_wait)
    accept, outcome = _close_records(h)
    assert accept["data"] == {"reason": ss.CONTAINER_EXITED}
    assert outcome["data"]["reason"] == ss.CONTAINER_EXITED
    assert outcome["data"]["work_events"]["oom_kill"] == 1
    cotenancy = [r for r in records(h) if r["op"] == "cotenancy"]
    assert len(cotenancy) == 1 and cotenancy[0]["data"]["container_stopped"] is True
    assert slot.events == ["kill", "head"]
    # the close report memberd's slot_close reads names the close outcome's link, not a reason
    (report,) = slot.reports
    assert report["record"] == outcome
    bundle = ss.check_bundle_v4(h.session, h.signature, h.daemon.sequencer.entries)
    assert (
        bundle["state"] == "complete" and bundle["close_reason"] == ss.CONTAINER_EXITED
    )


class GvisorSlot:
    """A gVisor sandbox in slot 0 of the fixture member v2 (``test_gvisor_probe``'s)."""

    def __init__(self, label="m4b/gvisor"):
        self.member = W3.MemberV2(f"{label}/member", "tdx")
        self.built = W3.gvisor_session(self.member, 0, "small", label=f"{label}/a")
        self.ledger_open = self.member.open_slot(self.built)
        self.reports: list = []

    async def runtime_probe(self):
        return dict(W3.PASSING_PROBE)

    async def stop_container(self, bound):
        return True

    async def member_head(self):
        return self.member.head()

    def material(self):
        built = self.built
        return (
            built["session"],
            built["signature"],
            built["payload"],
            built["leaf"],
            built["transcript_key"],
            self.member.boot_cert,
        )

    def kwargs(self):
        return {
            "ledger_open": self.ledger_open,
            "stop_container": self.stop_container,
            "member_head": self.member_head,
            "close_report": self.reports.append,
            "runtime_probe": self.runtime_probe,
        }


@pytest.mark.asyncio
async def test_a_gvisor_sandbox_whose_sentry_dies_closes_container_exited(tmp_path):
    slot = GvisorSlot()
    exit_wait = Exit()
    h = Harness(
        tmp_path,
        material=slot.material(),
        daemon_kwargs={**slot.kwargs(), **_watch(exit_wait)},
    )
    assert ss.container_exited_session(h.session) and ss.is_gvisor_session(h.session)
    await _exit_after_begin(h, exit_wait)
    accept, outcome = _close_records(h)
    assert accept["schema"] == ss.RECORD_SCHEMA_V5
    assert accept["data"] == {"reason": ss.CONTAINER_EXITED}
    assert outcome["data"]["reason"] == ss.CONTAINER_EXITED
    assert outcome["data"]["work_events"]["oom_kill"] == 1
    result = ss.check_bundle_v5(h.session, h.signature, h.daemon.sequencer.entries)
    assert (
        result["state"] == "complete" and result["close_reason"] == ss.CONTAINER_EXITED
    )


@pytest.mark.asyncio
async def test_a_session_the_module_would_not_let_close_container_exited_keeps_monitor_lost(
    tmp_path, monkeypatch
):
    """None is given the watch today (a runner's link and the variant's gateway watch close for
    themselves); should one be, its close stays recordable."""
    exit_wait = Exit()
    h = Harness(tmp_path, daemon_kwargs=_watch(exit_wait))
    monkeypatch.setattr(ss, "container_exited_session", lambda session: False)
    await _exit_after_begin(h, exit_wait)
    accept, outcome = _close_records(h)
    assert accept["data"] == {"reason": "monitor_lost"}
    assert outcome["data"]["reason"] == "monitor_lost"
    assert h.check()["state"] == "complete"


@pytest.mark.asyncio
async def test_a_sigterm_after_begin_still_closes_monitor_lost(tmp_path):
    """monitor_lost keeps its other uses: SIGTERM (the agent's restart) after begin."""
    from chutes_sandboxd import close as closing

    exit_wait = Exit()
    h = Harness(tmp_path, daemon_kwargs=_watch(exit_wait))
    await h.begin()
    await _settled(lambda: exit_wait.waited)
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    accept, outcome = _close_records(h)
    assert accept["data"] == {"reason": "monitor_lost"}
    exit_wait.ended.set()  # the container ends after the close: no second close
    for _ in range(50):
        await asyncio.sleep(0)
    assert len([r for r in records(h) if r["op"] == "close"]) == 2
    assert h.check()["close_reason"] == "monitor_lost"

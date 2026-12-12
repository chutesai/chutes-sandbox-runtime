"""The close grammar: one close per transcript, an accept and its matching outcome.

* Requested (``POST /close``): ``request_id: close:<sandbox_id>``, the caller's kind and reason.
* TD-originated: ``request_id: self:<sandbox_id>``, ``caller_kind: null``, for the bootstrap
  deadline and a failed ``begin`` (``start_failed``), the lifetime (``lifetime_expired``) and
  SIGTERM (``monitor_lost``).

A close requested (or a SIGTERM) while a ``begin`` runs that then fails is the self close
``start_failed``.

**A requested close during the TD's own close**: a ``POST /close`` that arrives while sandboxd's own
close runs (a self-close: ``start_failed``, ``lifetime_expired``, ``monitor_lost``, the OpenShell
variant's ``gateway_lost``, a runner's ``runner_exited``; or a requested close a failed begin turned
into ``start_failed``) or after it ended waits for that close, at most
``SELF_CLOSE_WAIT_SECONDS``, and answers as a completed close does, with that close's outcome
(``{close_seq, head_sha256}``). It records nothing: the transcript keeps its one close. A close that
does not end within the bound (or ended without an outcome) is answered 409
``sandbox_not_running``, and sandbox-api then syncs until the TD's outcome is stored. A requested
close sent again with the same body (its replay) answers with that close's result; another requested
close (other body) while one runs is 409.

Order: the close accept (never between the ``begin`` accept and its outcome, nor inside an
egress advance's window: a close waits for the begin or advance outcome, bounded at 30 s, or
settles it ``outcome_unknown`` at once on SIGTERM; a new advance is refused once a close is
requested); the outcomes of in-flight operations (or ``outcome_unknown`` after 30 s, at once on
SIGTERM; an accept whose task ended without an outcome is settled ``outcome_unknown`` too);
every live background process's ``process_exit`` (all trees killed at once, the
pipes drained together for at most 2 s in all, 0.5 s on SIGTERM, a cut drain ``drained: false``,
then helpers still running killed and awaited for at most 0.5 s; an exit being recorded already
is awaited, one whose append failed is appended); the egress fence (``egress_end {cut}`` per open
connection, the final ``egress_summary``, then ``egress_health``) or the fallback; then
the close outcome
``{records, head_sha256, unknown_outcomes, work_events, egress, reason}``; then ``podman kill``,
best effort. On SIGTERM the close is signed within 5 s (the unit's ``TimeoutStopSec`` is 10 s): a
SIGTERM during a running close cancels its in-flight work and shortens its process drains and its
fence (``hasten``).

A shared slot moves the kill earlier, so that no slot opened while its
container still ran can fall outside its co-tenant set: after the egress fence (the final
``egress_summary``, then ``egress_health``) sandboxd kills the container's cgroup
(``cgroup.kill``, its own write), runs ``podman kill --signal=KILL
sbx-<id>`` and waits for the container's exit, bounded at 2 s (0.5 s on SIGTERM); only then does
it read memberd's head ``b`` (bounded at 0.5 s); then it appends the event ``cotenancy
{container_stopped, ledger_head}`` and the close outcome. An exit not seen within the bound is
``container_stopped: false``, and a head that could not be read (or is not at or after the slot's
``slot_open``) is ``ledger_head: null``; a reader then takes ``b`` from the slot's ``slot_close``.
The kill after the outcome stays, as a no-op. Once the outcome is signed,
sandboxd reports it (``close_report``) for the agent's ``slot_close``.

A runner TD adds its runner's exit: S1, the runner exits by
itself: ``runner_exit {cause: "exited"}`` before the self-close accept ``runner_exited``; S2, a
requested close, the lifetime or SIGTERM while the runner lives: after the close accept the
container is stopped (SIGTERM, 10 s, kill; at once on SIGTERM) and ``runner_exit {cause:
"close"}`` recorded. Either way every runner accept still open is then settled by sandboxd in
accept-seq order, before the fence and the close outcome, and the release's plaintext is gone.
The TD is never powered off; ``unknown_outcomes`` counts sandboxd's outcomes and settlements,
never a runner-observed outcome.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss

logger = logging.getLogger("chutes_sandboxd")

SETTLE_BOUND_SECONDS = 30
BEGIN_BOUND_SECONDS = 30
# A requested close waits at most this long for the TD's own close. A close takes at most
# 96 s (sandbox-api's lifecycle.CLOSE_WAIT_SECONDS comment: the begin or advance 30, the in-flight
# operations 30, the process drains 2.5, the fence or its fallback 13.5, podman kill 10, ...), so
# the answer comes within sandbox-api's 110 s call.
SELF_CLOSE_WAIT_SECONDS = 96
# A shared slot's container stop before it reads b, and the head read.
CONTAINER_STOP_SECONDS = 2.0
SIGTERM_CONTAINER_STOP_SECONDS = 0.5
HEAD_READ_SECONDS = 0.5


@dataclass
class CloseEntry:
    request_id: str
    digest: str
    reason: str
    task: asyncio.Task | None = None
    response: dict | None = None


def _digest(body: Mapping[str, Any]) -> str:
    from .app import body_digest

    return body_digest(body)


def _own_close(daemon, entry: CloseEntry) -> bool:
    """Whether ``entry`` is the TD's own close (a self-close, or a requested close a failed begin
    turned into ``start_failed``)."""
    return entry.request_id == f"self:{daemon.sandbox_id}"


async def requested_close(daemon, body: Mapping[str, Any]) -> dict:
    from .app import ApiError

    digest = _digest(body)
    existing = daemon.close_entry
    if existing is not None:
        if existing.request_id == body["request_id"] and existing.digest == digest:
            response = await asyncio.shield(existing.task)
            if existing.request_id == body["request_id"]:
                return response
        if _own_close(daemon, existing):
            return await _await_own_close(existing)
        raise ApiError(409, "sandbox_not_running", "the sandbox is closing or closed")
    if daemon.begin_state == "failed":
        raise ApiError(
            409, "sandbox_not_running", "a failed begin closes the sandbox itself"
        )
    return await _start(
        daemon, body["request_id"], body["caller_kind"], body["reason"], digest
    )


async def _await_own_close(entry: CloseEntry) -> dict:
    """A requested close during (or after) the TD's own close: that close's outcome
    (``{close_seq, head_sha256}``) once its task has ended, waited for at most
    ``SELF_CLOSE_WAIT_SECONDS``; nothing is recorded. At the bound, an outcome already recorded
    (``entry.response`` is set right after the close outcome's append, before the close's
    ``podman kill`` and a variant's teardown) is the answer. 409
    ``sandbox_not_running`` when no outcome is recorded by then, or the close ended without one
    (sandbox-api then syncs until the TD's outcome is stored)."""
    from .app import ApiError

    task = entry.task
    if task is not None and not task.done():
        await asyncio.wait({task}, timeout=SELF_CLOSE_WAIT_SECONDS)
    if entry.response is not None:
        return dict(entry.response)
    if task is None or not task.done():
        logger.warning(
            "a requested close waited %ss for the TD's own close (%s): answered 409",
            SELF_CLOSE_WAIT_SECONDS,
            entry.reason,
        )
        raise ApiError(409, "sandbox_not_running", "the sandbox is closing itself")
    if not task.cancelled():
        task.exception()  # retrieved: the close's own caller reports it
    raise ApiError(409, "sandbox_not_running", "the sandbox closed itself")


async def self_close(daemon, reason: str, *, sigterm: bool = False) -> dict | None:
    existing = daemon.close_entry
    if existing is not None:
        try:
            return await asyncio.shield(existing.task)
        except Exception:  # noqa: BLE001 - the first close owns its outcome
            return None
    return await _start(
        daemon, f"self:{daemon.sandbox_id}", None, reason, "", sigterm=sigterm
    )


async def sigterm(daemon) -> None:
    """SIGTERM (an agent restart): close ``monitor_lost`` at once, or hurry a running
    close (its in-flight work is cancelled and its fence shortened)."""
    deadline = getattr(daemon.link, "sigterm_deadline", None)
    if deadline is not None:
        deadline()  # one absolute deadline from here
    existing = daemon.close_entry
    runner = getattr(daemon, "runner", None)
    if runner is not None:
        runner.hasten()  # a runner stop in progress kills at once (the 5 s bound)
    # A background process's drain in progress ends within 0.5 s (the 5 s bound).
    daemon.operations.hasten()
    if existing is not None and existing.task is not None and not existing.task.done():
        hasten = getattr(daemon.link, "hasten", None)
        if hasten is not None:
            hasten()
        _cancel_in_flight(daemon)
        await asyncio.wait({existing.task})
        return
    if existing is not None:
        return
    await self_close(daemon, "monitor_lost", sigterm=True)


async def _start(
    daemon, request_id, caller_kind, reason, digest, *, sigterm=False
) -> dict:
    entry = CloseEntry(request_id=request_id, digest=digest, reason=reason)
    daemon.close_entry = entry
    entry.task = asyncio.ensure_future(_close(daemon, entry, caller_kind, sigterm))
    response = await asyncio.shield(entry.task)
    if entry.request_id != request_id:
        # A failed begin turned this close into the TD's own start_failed close; the
        # requester sees what any other POST /close would after a self-close: that close's
        # outcome (it has ended here).
        return await _await_own_close(entry)
    return response


def _cancel_in_flight(daemon) -> list[asyncio.Task]:
    pending = [task for task in list(daemon.op_tasks) if not task.done()]
    for task in pending:
        task.cancel()
    return pending


async def _settle_first(task, sigterm: bool) -> None:
    """Let a running ``begin`` or egress advance reach its outcome before the close accept:
    bounded at 30 s, at once (``outcome_unknown``) on SIGTERM. Its cancellation by a later
    SIGTERM never cancels the close itself."""
    if task is None or task.done():
        return
    if sigterm:
        task.cancel()
    else:
        _done, pending = await asyncio.wait({task}, timeout=BEGIN_BOUND_SECONDS)
        if pending:
            task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def _close(daemon, entry: CloseEntry, caller_kind, sigterm: bool) -> dict:
    sequencer = daemon.sequencer
    runner = getattr(daemon, "runner", None)
    if runner is not None:
        runner.closing()
    begin = daemon.begin_entry or next(
        (item for item in daemon.entries.values() if item.op == "begin"), None
    )
    await _settle_first(begin.task if begin is not None else None, sigterm)
    if begin is not None and (begin.response or {}).get("status") == "failed":
        # A failed begin is followed by the self close start_failed, whoever asked for
        # this close (a DELETE or SIGTERM racing the failing begin).
        entry.request_id = f"self:{daemon.sandbox_id}"
        entry.digest = ""
        entry.reason = "start_failed"
        caller_kind = None
    # An advance in flight finishes (or is settled) before the close accept, so its outgoing
    # summary is never taken for the final one.
    advancing = getattr(daemon, "advancing", None)
    await _settle_first(advancing.task if advancing is not None else None, sigterm)
    if runner is not None and entry.reason == "runner_exited":
        await runner.record_exit("exited")  # S1: the exit precedes the self-close
    async with sequencer.lock:
        sequencer.append_locked(
            "close",
            "accept",
            {"reason": entry.reason},
            request_id=entry.request_id,
            caller_kind=caller_kind,
            terminal=True,
        )
        daemon.close_accepted = True
    if runner is not None:
        cause = "runner_exit" if runner.exit_recorded else "close"
        if runner.runner_lives:  # S2: stop the runner, then record its exit
            await runner.stop(sigterm=sigterm or runner.hastened)
            await runner.record_exit("close")
            runner.cancel_watch()
        await runner.settle(cause)
    for timer in daemon._timers:
        if timer is not asyncio.current_task():
            timer.cancel()
    pending = [task for task in list(daemon.op_tasks) if not task.done()]
    if pending:
        if not sigterm:
            _done, still = await asyncio.wait(pending, timeout=SETTLE_BOUND_SECONDS)
            pending = list(still)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    await daemon.settle_unpaired()
    # Before the fence: no process_exit may follow the final summary.
    await daemon.finish_live_processes(sigterm=sigterm)
    variant = getattr(daemon, "variant", None)
    if variant is not None and variant.ready_recorded and not variant.summarized:
        # The OpenShell variant: the pair stopped, the last captures
        # read, then the decision summary, before the egress fence.
        await variant.stop_pair()
        try:
            summary = await variant.finish_capture(daemon.append_variant_event)
            await daemon.append_variant_event("openshell_decision_summary", summary)
        except Exception:  # noqa: BLE001 - the close always reaches its outcome
            logger.exception("the OpenShell decision summary could not be recorded")
    phase = sequencer.phase
    if daemon.link is not None:
        try:
            await daemon.link.fence(phase, sigterm=sigterm)
        except Exception:  # noqa: BLE001 - the close always reaches its outcome
            await daemon.link.fallback(phase, final=True)
    else:
        await daemon.append_egress(
            "egress_summary",
            {
                "phase": phase,
                "accepted": 0,
                "denied_total": None,
                "denied": None,
                "udp_drops": None,
                "icmp_drops": None,
            },
            observer="sandboxd",
        )
        await daemon.append_egress(
            "egress_health",
            {"restarts": 0, "dot_failures": None, "fenced": True},
            observer="sandboxd",
            terminal=True,
        )
    if daemon.shared:
        await _cotenancy(daemon, sigterm=sigterm)
    async with sequencer.lock:
        data = {
            "status": "completed",
            "records": len(sequencer.entries),
            "head_sha256": sequencer.prev,
            "unknown_outcomes": _unknown_outcomes(sequencer.entries),
            "work_events": _work_events(daemon),
            "egress": _egress_totals(sequencer.entries),
            "reason": entry.reason,
        }
        record = sequencer.append_locked(
            "close",
            "outcome",
            data,
            request_id=entry.request_id,
            caller_kind=caller_kind,
            terminal=True,
        )
        daemon.state = "closed"
    entry.response = {"close_seq": record["seq"], "head_sha256": sequencer.prev}
    if daemon.close_report is not None:
        try:
            daemon.close_report(sequencer.entries[-1])
        except (
            Exception
        ):  # noqa: BLE001 - the agent's slot_close then names no close head
            logger.exception("the close report could not be written")
    try:
        await daemon.podman.run(
            "kill", "--signal=KILL", f"sbx-{daemon.sandbox_id}", timeout=10
        )
    except Exception:  # noqa: BLE001 - best effort, after the record
        pass
    if variant is not None:
        await variant.teardown()  # the gateway and the Podman service, best effort
    return entry.response


async def _cotenancy(daemon, *, sigterm: bool) -> None:
    """A shared slot's ``cotenancy`` event: the container killed and its exit confirmed (or not),
    then memberd's head ``b`` read (or null), in that order."""
    bound = SIGTERM_CONTAINER_STOP_SECONDS if sigterm else CONTAINER_STOP_SECONDS
    stopped = False
    if daemon.stop_container is not None:
        try:
            stopped = (
                await asyncio.wait_for(daemon.stop_container(bound), bound + 0.25)
            ) is True
        except Exception:  # noqa: BLE001 - recorded as container_stopped: false
            logger.exception("the container's exit could not be verified")
            stopped = False
    head = None
    if daemon.member_head is not None:
        try:
            head = await asyncio.wait_for(daemon.member_head(), HEAD_READ_SECONDS)
        except Exception:  # noqa: BLE001 - an unread head is recorded as null
            head = None
    head = _usable_head(head, daemon.ledger_open)
    async with daemon.sequencer.lock:
        daemon.sequencer.append_locked(
            "cotenancy",
            "outcome",
            {"container_stopped": stopped, "ledger_head": head},
            terminal=True,
        )


def _usable_head(head: Any, ledger_open: Mapping[str, Any] | None) -> dict | None:
    """memberd's head as ``cotenancy`` names it: ``{seq, sha256}`` at or after the slot's
    ``slot_open`` link, else None."""
    if (
        not isinstance(head, Mapping)
        or set(head) != {"seq", "sha256"}
        or type(head["seq"]) is not int
        or not ss.is_hex64(head["sha256"])
        or ledger_open is None
        or head["seq"] < ledger_open["seq"]
    ):
        return None
    return {"seq": head["seq"], "sha256": head["sha256"]}


def _unknown_outcomes(entries) -> int:
    # Only sandboxd's own outcomes count (with a runner TD's settlements); a runner's
    # record of its own call's outcome is the runner's statement (none exist in v1 chains).
    return sum(
        1
        for item in entries
        if item["record"]["stage"] == "outcome"
        and item["record"]["observer"] != "runner"
        and item["record"]["op"]
        not in ("egress_end", "egress_summary", "egress_health", "open")
        and item["record"]["data"].get("status") == "outcome_unknown"
    )


def _work_events(daemon) -> dict:
    totals = daemon.work_event_totals()
    return {
        key: int(totals.get(key, 0) or 0) for key in ("oom_kill", "pids_max", "enospc")
    }


def _egress_totals(entries) -> dict:
    totals: dict[str, Any] = {
        "accepted": 0,
        "denied_total": 0,
        "udp_drops": 0,
        "icmp_drops": 0,
    }
    for item in entries:
        record = item["record"]
        if record["op"] != "egress_summary":
            continue
        for key in totals:
            value = record["data"].get(key)
            if value is None or totals[key] is None:
                totals[key] = None
            else:
                totals[key] += value
    return totals

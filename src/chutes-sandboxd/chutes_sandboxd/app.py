"""sandboxd (SL-08): the per-sandbox HTTPS service.

Every operation (reads included) gets its accept record before any effect and exactly one
outcome. Evidence reads write nothing. Before the ``begin`` outcome only evidence reads,
``POST /begin`` and ``POST /close`` are served; once a close is requested (before its accept,
which may wait for an in-flight begin or advance) every new request gets 409
``sandbox_not_running``. A 17th in-flight operation gets 429 ``too_many_operations`` and an
operation at the store's reserve line 409 ``transcript_full`` (not
retryable, a full transcript's room is never freed; also an accept that would cross the line),
both before any record; ``close`` is exempt. Every operation runs in its own task, so a client that disconnects never
leaves an accept without its outcome.

The session is v4: every record is ``chutes.sandbox-record.v4`` and
``open`` carries the isolation self-check and the boundary: ``{"mode": "isolated"}``, or for a
shared slot ``{"mode": "shared_vm", "ledger_head": <its slot_open link>}`` (``sandboxd.json``'s
``ledger_open``). A shared slot's close kills its container and confirms the exit before it reads
memberd's head and appends ``cotenancy`` (``close.py``). A background process (``POST /processes``) is captured by
sandboxd (``operations``): once its start outcome is recorded ``completed`` it is started, and it
gets exactly one ``process_exit`` (sandboxd, ``outcome``, no request): when it ends by itself
(``exited``, its pipes drained), at a ``DELETE /processes/{id}`` (its tree killed and its pipes
drained for at most 2 s, then ``process_exit``, then the stop outcome) or at the close (every live
tree killed after the in-flight outcomes, before the egress fence). A ``process_exit`` that
could not be appended is not taken as recorded: the process stays live, and a later stop or the
close records it. A start that settles ``failed`` or ``outcome_unknown`` gets none. At most
``MAX_LIVE_PROCESSES`` started processes without their ``process_exit`` (starts in flight
included) exist at once; one more start gets 429 ``too_many_operations`` before any record.
``GET /processes/{id}`` reads its state, its exit data and the seqs of both records; no record
is written for it.

Role ``runner`` (session v3 with role ``runner``, SL-08): only ``GET /session``,
``/state``, ``/records``, ``/egress``, ``POST /begin {request_id, caller_kind, if_session_sha256,
release}`` and ``POST /close`` are served; every other endpoint answers 409 ``role_refused`` before
any record (and before its body is read). ``begin`` opens the sealed release once (a resent
``begin`` is answered from its stored entry and never opens it again) and records
``release_sha256``, ``provider`` and ``key_generation``; the runner link (``runner_link.py``) then
serves SL-19. Every other role keeps its closed ``begin`` key set, so a ``release`` field is 400.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import errno
import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from aiohttp import web
from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandbox_common import sandbox_session as ss

from . import close as closing
from .egress_link import FENCE_BOUND_SECONDS, EgressLink, LinkDown
from .operations import (
    PROCESS_DRAIN_SECONDS,
    PROCESS_DRAIN_SIGTERM_SECONDS,
    TAR_KEPT_MAX_BYTES,
    BackgroundProcess,
    CheckedUpload,
    CopierRefused,
    ExecState,
    InvalidRequest,
    LimitExceeded,
    OperationFailed,
    Operations,
    UploadTooLarge,
    UploadUnchecked,
    container_ids,
    normalise_path,
)
from .podman import Podman
from .sequencer import Sequencer, TranscriptFull, TranscriptUnavailable
from .spool import SpooledBody, body_sha256
from .store import INLINE_STREAM_BYTES, READ_CAP_BYTES, Store
from .tls import peer_allowed

logger = logging.getLogger("chutes_sandboxd")

MAX_IN_FLIGHT = 16
# Background processes live at once (started without their process_exit, starts in flight
# included): each holds its podman helpers, pipes and stored chunks for its whole life.
MAX_LIVE_PROCESSES = 32
MAX_BODY_BYTES = 64 * 1024**2
# JSON request bodies. Each route reads at most
# ``JSON_BODY_BYTES`` (execve takes no argv string over 128 KiB; chutes-api forwards an exec body
# of at most 1.5 MiB), but ``POST /openshell/policy`` ``POLICY_BODY_BYTES`` (the API publishes
# policy revisions up to 4 MiB; the OpenShell variant runs on isolated sandboxes only, so a shared
# slot refuses its routes before reading) and ``POST /close`` ``CLOSE_BODY_BYTES``. Each body is
# held (``BodyHold``) from before its first byte is read until the operation it starts has ended,
# at what reading, parsing and keeping it can cost (``json_cost``), within the sandbox's JSON
# budget (``SHARED_JSON_MEMORY_BYTES``, or ``JSON_MEMORY_BYTES`` for an isolated sandbox: a
# maximal policy at its widest): a body past what is left is 429 ``too_many_operations``, one
# past the whole budget 413 ``payload_too_large``, both before any record. A close is never
# refused for the budget: its body is small and read one at a time. A shared slot's ``GET /tar``
# holds ``operations.TAR_KEPT_MAX_BYTES`` of the same budget while it runs (the member names it
# keeps).
JSON_BODY_BYTES = 2 * 1024**2
POLICY_BODY_BYTES = 4608 * 1024
CLOSE_BODY_BYTES = 64 * 1024
SHARED_JSON_MEMORY_BYTES = 16 * 1024**2
JSON_MEMORY_BYTES = 64 * 1024**2
# An isolated sandbox's GET /tar operations running at once, each keeping at most about 52 MiB of
# member names in sandboxd's margin (``memory.MEMORY_MARGIN_BYTES``): at most 104 MiB of its 256 MiB.
ISOLATED_TAR_GETS_MAX = 2
# What a parsed JSON value costs at most beside its characters: a list, a dict and its entry, a
# number or a string's object; and what a body costs beside its bytes and values: the request's
# own objects and the parse's (``json_cost``).
JSON_OBJECT_BYTES = 128
JSON_BODY_BASE_BYTES = 16 * 1024
# A put into a shared slot's container:
# podman's copy runs without CAP_SYS_RESOURCE, so the kernel holds it to the slot's quota, and
# sandboxd checks the slot project's room first as the early refusal (``Sandboxd._reserve_put``).
# A put needs its bytes, a block and an inode for each file (``PUT_FILE_BYTES``), and room for
# its directories, its tar's headers and podman's own state write (``PUT_OVERHEAD_BYTES``,
# ``PUT_OVERHEAD_INODES``).
PUT_FILE_BYTES = 4096
PUT_OVERHEAD_BYTES = 256 * 1024
PUT_OVERHEAD_INODES = 16
# The routes a runner TD serves (SL-08, role runner); every other route is 409 role_refused.
RUNNER_ROUTES = frozenset(
    {
        ("GET", "/session"),
        ("GET", "/state"),
        ("GET", "/records"),
        ("GET", "/egress"),
        ("POST", "/begin"),
        ("POST", "/close"),
    }
)
DEFAULT_WAIT_SECONDS = 25
MAX_WAIT_SECONDS = 30
BEGIN_CLOSE_BOUND_SECONDS = 30
# DELETE /processes/{exec_id} waits at most this long for the exec's cancelled outcome.
CANCEL_SETTLE_SECONDS = 10


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(message or code)
        self.status = status
        self.code = code
        self.message = message or code


def _bad(message: str) -> ApiError:
    return ApiError(400, "invalid_request", message)


def _credentials_error(outcome: Mapping[str, Any]) -> ApiError:
    """A credential release that did not complete: refused (400 ``credential_release_refused``,
    its reason) or installed but not in effect within the route's deadline (503
    ``openshell_unavailable``, as the policy route answers it)."""
    code = outcome.get("error_code") or "credential_release_refused"
    if code == "openshell_unavailable":
        return ApiError(
            503, code, "the providers are not in effect for the workload's processes"
        )
    error = ApiError(400, code, "the envelope was refused")
    error.details = {"reason": outcome.get("refusal")}
    return error


@dataclass
class Entry:
    """An operation's idempotency entry and its running task."""

    op: str
    digest: str
    request_id: str = ""
    caller_kind: str | None = None
    task: asyncio.Task | None = None
    accept_seq: int | None = None
    outcome_seq: int | None = None
    response: Any = None
    exec_state: ExecState | None = None
    extra: dict = field(default_factory=dict)


def body_digest(value: Any) -> str:
    return hashlib.sha256(ss.canonical(value)).hexdigest()


class Sandboxd:
    def __init__(
        self,
        *,
        session: Mapping[str, Any],
        session_signature: str,
        serving_cert_pem: str,
        transcript_key,
        store: Store,
        podman: Podman,
        operations: Operations,
        link: EgressLink | None = None,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        work_event_totals: Callable[[], dict] | None = None,
        storage_full: Callable[[], bool] = lambda: False,
        container_main_pid: Callable[[], Awaitable[int | None]] | None = None,
        isolation: Mapping[str, Any],
        ledger_open: Mapping[str, Any] | None = None,
        stop_container: Callable[[float], Awaitable[bool]] | None = None,
        member_head: Callable[[], Awaitable[Mapping[str, Any] | None]] | None = None,
        close_report: Callable[[Mapping[str, Any]], None] | None = None,
        variant=None,
        runtime_probe: Callable[[], Awaitable[dict]] | None = None,
        upload_spool: str | None = None,
        put_room: Callable[[], tuple[int, int]] | None = None,
        container_exit_wait: Callable[[int], Awaitable[bool]] | None = None,
        protect_main: Callable[[int | None], Awaitable[Any]] | None = None,
    ):
        """A shared slot (session ``boundary.mode: "shared_vm"``) also takes ``ledger_open`` (its
        ``slot_open`` link), ``stop_container(bound)`` (``podman kill --signal=KILL`` and the
        exit confirmed within ``bound`` seconds: whether it was), ``member_head()`` (memberd's
        head ``b``, or None) and ``close_report(entry)`` (the close outcome's ``{record,
        signature}`` for the agent's ``slot_close``). A gVisor slot (``ss.is_gvisor_session``)
        takes ``runtime_probe()``, its begin probe (``gvisor_probe.runtime_probe``),
        given exactly for a gVisor session. ``upload_spool``: a shared slot's directory on its own
        disk, where upload bodies are spooled as they arrive (``spool``).
        ``put_room()``: a shared slot's project's room, ``(bytes, inodes)`` (``store.slot_room``),
        checked before every put into the container (``_reserve_put``).
        ``container_exit_wait(pid)``: returns once the container's main process ``pid``
        has ended (True), or at once with False for a pid that is not the container's
        (``proctree.wait_main_exit``); with it a sandbox whose container ends by itself after
        begin closes itself ``container_exited`` (``_watch_container``). ``protect_main(pid)``: a
        runc workload container's init (the shell and its idle sleep) set to
        ``proctree.INIT_OOM_SCORE_ADJ`` and read back
        (``proctree.protect_main``), awaited in begin once the container started, so begin fails
        closed without it; given only with ``container_main_pid``, never for a runner, a gVisor
        slot or the OpenShell variant."""
        self.session = session
        self.upload_spool = upload_spool
        self.put_room = put_room
        # The puts in flight: what each needs of the slot's room, until its copy has ended.
        self._put_reserved = [0, 0]
        # The OpenShell variant (session v5, ``chutes_sandboxd.variant``): given exactly for a v5
        # session.
        if ss.is_openshell_session(session) != (variant is not None):
            raise ValueError("the variant is given exactly for a session v5")
        self.variant = variant
        # A gVisor slot's begin probe; its runtime_probe goes into the begin outcome.
        if ss.is_gvisor_session(session) != (runtime_probe is not None):
            raise ValueError("the begin probe is given exactly for a gVisor session")
        self.runtime_probe = runtime_probe
        self.shared = ss.boundary_mode(session) == "shared_vm"
        if self.shared != (ledger_open is not None):
            raise ValueError("ledger_open is given exactly for a shared slot's session")
        # A shared slot's GET /tar keeps fewer names (``operations.TAR_KEPT_MAX_BYTES``); an
        # isolated sandbox runs at most ``ISOLATED_TAR_GETS_MAX`` at once.
        operations.tar_kept_shared = self.shared
        # The container's id maps as the signed session records them: a runc slot's GET /tar
        # lists owners as the container sees them (``operations.container_ids``).
        operations.id_maps = container_ids(session)
        self.tar_gets_running = 0
        # JSON request bodies: the budget and what the bodies in hand hold.
        self.json_budget = (
            SHARED_JSON_MEMORY_BYTES if self.shared else JSON_MEMORY_BYTES
        )
        self.json_held = 0
        self._close_body = asyncio.Lock()
        self.ledger_open = dict(ledger_open) if ledger_open is not None else None
        self.stop_container = stop_container
        self.member_head = member_head
        self.close_report = close_report
        # The start self-check's result (config.self_check), signed into ``open``.
        self.isolation = dict(isolation)
        self.session_signature = session_signature
        self.session_sha256 = ss.session_sha256(session)
        self.serving_cert_pem = serving_cert_pem
        self.sandbox_id = session["sandbox_id"]
        self.owner_kind = session["caller_kind"]
        self.plan = session["egress"]["plan"]
        # Role runner (validated at launch); its SL-19 link is set by the caller.
        self.runner_role = ss.runner_session(session)
        self.runner = None
        self._begin_lock = asyncio.Lock()
        self.store = store
        self.podman = podman
        self.operations = operations
        if put_room is not None:
            operations.room = put_room
        self.sequencer = Sequencer(session, transcript_key, store)
        self.link = link
        self.sleep = sleep
        self.work_event_totals = work_event_totals or (
            lambda: {"oom_kill": 0, "pids_max": 0, "enospc": 0}
        )
        self.storage_full = storage_full
        self.container_main_pid = container_main_pid
        self.container_exit_wait = container_exit_wait
        if protect_main is not None and (
            container_main_pid is None
            or variant is not None
            or ss.runner_session(session)
            or ss.is_gvisor_session(session)
        ):
            raise ValueError(
                "protect_main is a runc workload container's, with its main pid read"
            )
        self.protect_main = protect_main
        # Set when the container's main process ended by itself (``_watch_container``):
        # the pid and the slot's cgroup event counters then.
        self.container_exit: dict | None = None
        self.entries: dict[str, Entry] = {}
        self.execs: dict[str, Entry] = {}
        self.in_flight = 0
        self.op_tasks: set[asyncio.Task] = set()
        self.begin_entry: Entry | None = None
        self.begin_state = (
            "none"  # none | running | completed | failed | outcome_unknown
        )
        self.close_accepted = False
        self.close_entry: Entry | None = None
        # The one egress advance in flight (its accept appended, its outcome not): a second is
        # refused in the accept's locked section, and a close waits for it.
        self.advancing: Entry | None = None
        self.state = "bootstrap"
        self._timers: list[asyncio.Task] = []
        self.started_at = time.monotonic()
        # One PUT /tar upload at a time, from its check (the helper in the sandbox's helpers
        # cgroup) through its podman cp, so at most one expanded archive exists, charged to the
        # sandbox and never held by sandboxd. At most MAX_IN_FLIGHT requests receive or hold an
        # upload body: PUT /tar and PUT /files requests while their body arrives, PUT /tar
        # uploads holding or waiting for the slot, PUT /files uploads until their operation
        # ends, and PUT /tar or PUT /files replays waiting for their running upload.
        self._upload_slot = asyncio.Semaphore(1)
        self._uploads = 0
        # process_start operations accepted and not settled (MAX_LIVE_PROCESSES).
        self._process_starts = 0

    # state ------------------------------------------------------------------------------------

    @property
    def phase(self) -> str:
        return self.sequencer.phase

    def view(self) -> dict:
        return {
            "state": "closed" if self.sequencer.closed else self.state,
            "phase": self.sequencer.phase,
            "revision": self.sequencer.revision,
            "candidate_started": self.sequencer.candidate_started,
            "head": self.sequencer.head,
        }

    def open_boundary(self) -> dict:
        """``open``'s boundary: isolated, or a shared slot's mode and its ``slot_open`` link."""
        if not self.shared:
            return {"mode": "isolated"}
        return {"ledger_head": dict(self.ledger_open), "mode": "shared_vm"}

    async def open(self) -> None:
        """seq 0 (v4's ``open``: the isolation self-check and the boundary) and the bootstrap
        deadline."""
        await self.sequencer.append(
            "open",
            "outcome",
            {
                "boundary": self.open_boundary(),
                "isolation": self.isolation,
                "state": "bootstrap",
            },
        )
        self._timers.append(asyncio.ensure_future(self._bootstrap_deadline()))

    async def _bootstrap_deadline(self) -> None:
        await self.sleep(self.session["bootstrap_deadline_seconds"])
        if self.begin_state == "none" and not self.close_accepted:
            await closing.self_close(self, "start_failed")

    async def _lifetime(self) -> None:
        await self.sleep(self.session["lifetime_max_seconds"])
        if not self.close_accepted:
            await closing.self_close(self, "lifetime_expired")

    async def _watch_container(self) -> None:
        """The container's main process (a gVisor slot's Sentry, a runc
        container's init) ending by itself after begin (an OOM kill in the slot's cgroup, a
        crash) leaves no process to exec in: podman refuses every later exec ("container state
        improper"). The sandbox then closes itself ``container_exited`` (the close reason
        ``ss.CONTAINER_EXITED``, in a v4 sandbox chain or a gVisor chain; ``monitor_lost`` keeps
        its other uses: SIGTERM, the variant's lost stack),
        so its transcript ends with the TD's close and sandbox-api fails it with the reason. The
        close's outcome carries the slot's ``work_events`` (``oom_kill`` counted since begin).
        Not for a runner (its link watches its container, ``runner_exited``) nor the
        OpenShell variant (its gateway watch, ``gateway_lost``): neither is given
        ``container_exit_wait``. A session the module would not let close ``container_exited``
        (none is given the watch) keeps ``monitor_lost``, so the close is always recordable.
        """
        proctree = self.operations.proctree
        await proctree.main_pid_ready()
        pid = proctree.main_pid
        if pid is None or self.container_exit_wait is None:
            if pid is None:
                logger.warning("the container's main pid is unknown: its exit is not watched")
            return
        if not await self.container_exit_wait(pid):
            logger.warning("the container's main pid %s is not the container's: not watched", pid)
            return
        if self.close_accepted or self.close_entry is not None:
            return
        try:
            counters = self.work_event_totals()
        except Exception:  # noqa: BLE001 - the counters are a detail of the log line
            counters = None
        self.container_exit = {"pid": pid, "work_events": counters}
        reason = (
            ss.CONTAINER_EXITED
            if ss.container_exited_session(self.session)
            else "monitor_lost"
        )
        logger.error(
            "the container's main process %s ended by itself (slot counters %s): the sandbox "
            "closes itself %s",
            pid,
            counters,
            reason,
        )
        await closing.self_close(self, reason)

    async def append_egress(
        self,
        op: str,
        data: Mapping[str, Any],
        *,
        observer: str = "egress",
        terminal: bool | None = None,
        gate: Callable[[], bool] | None = None,
    ):
        """Append one egress record. Ends and summaries settle accepted work and may use the
        store's reserve; an admission or an ordinary health record is charged below the
        line unless ``terminal=True`` is passed (the close's final health)."""
        stage = "accept" if op == "egress_accept" else "outcome"
        if terminal is None:
            terminal = op not in ("egress_accept", "egress_health")
        async with self.sequencer.lock:
            if gate is not None and not gate():
                return None
            record = self.sequencer.append_locked(
                op, stage, data, observer=observer, terminal=terminal
            )
        if op == "egress_accept" and self.variant is not None:
            # An admission the variant's capture expects an Open event for
            # (``unmatched_broker``).
            self.variant.broker_accept(record)
        return record

    # request checks ---------------------------------------------------------------------------

    def check_role(self, op: str) -> None:
        """A runner TD serves no data operation (SL-08): 409 before any other check."""
        if self.runner_role and op not in ("begin", "close"):
            raise ApiError(409, "role_refused", "a runner TD serves no data endpoint")

    def check_caller(self, op: str, caller_kind: Any, *, to: Any = None) -> None:
        self.check_role(op)
        if caller_kind not in ss.CALLER_KINDS:
            raise _bad("caller_kind is password, runner or service")
        if not ss.caller_kind_allowed(op, caller_kind, self.owner_kind, to=to):
            raise _bad(f"caller_kind {caller_kind} may not {op} this sandbox")

    def check_request_id(
        self, op: str, request_id: Any, *, exec_id: str | None = None
    ) -> None:
        self.check_role(op)
        if not isinstance(request_id, str) or request_id.startswith("self:"):
            raise _bad("request_id")
        if op == "close":
            if request_id != f"close:{self.sandbox_id}":
                raise _bad("POST /close takes close:<sandbox_id>")
            return
        if not ss.request_id_valid(op, request_id, self.sandbox_id, exec_id=exec_id):
            raise _bad(f"request_id is not valid for {op}")

    def _replay(
        self, request_id: str, digest: str, op: str, *, exec_reuse: bool = False
    ) -> Entry | None:
        """The stored entry for a replay of the same operation and body; a request_id used
        for another operation or body is 409."""
        entry = self.entries.get(request_id)
        if entry is None:
            return None
        if entry.op != op or entry.digest != digest:
            raise ApiError(
                409,
                "exec_id_reused" if exec_reuse else "request_id_reused",
                "the request_id was used with another body",
            )
        return entry

    def _gate(self, op: str) -> None:
        self.check_role(op)
        # From the close request on, not only its accept: a close that waits for an in-flight
        # begin or advance accepts no new operation meanwhile.
        if self.close_accepted or self.close_entry is not None or self.sequencer.closed:
            raise ApiError(
                409, "sandbox_not_running", "the sandbox is closing or closed"
            )
        if self.state != "running" and op != "begin":
            raise ApiError(409, "sandbox_not_running", "the sandbox has not begun")
        if self.store.at_line(65536):
            # A full transcript has a code of its own, 409 and never retryable (its room is
            # never freed)
            raise ApiError(
                409,
                "transcript_full",
                "the transcript is full: the store is at its reserve line",
            )
        if self.in_flight >= MAX_IN_FLIGHT:
            raise ApiError(429, "too_many_operations", "16 operations are in flight")

    # the operation core -----------------------------------------------------------------------

    async def operate(
        self,
        op: str,
        request_id: str,
        caller_kind: str,
        digest: str,
        accept_data: Mapping[str, Any],
        work: Callable[[Entry], Awaitable[dict]],
        *,
        exec_reuse: bool = False,
        precheck: Callable[[], Mapping[str, Any] | None] | None = None,
        on_accept: Callable[[Entry], None] | None = None,
        on_done: Callable[[], None] | None = None,
        on_outcome: Callable[[Entry, dict | None, dict | None], None] | None = None,
    ) -> Entry:
        """Idempotency, gating, accept, work in its own task, exactly one outcome.
        ``precheck`` runs in the accept's locked section before the accept and may refuse (it
        may return the accept data to record); ``on_accept`` runs in the same section, only
        once the accept is appended; ``on_done`` runs once that operation's task has ended;
        ``on_outcome(entry, data, record)`` runs exactly once, in the outcome's locked section
        with the recorded data and record, or with ``(None, None)`` when the task ended without
        recording an outcome (``settle_unpaired`` records it later).
        """
        existing = self._replay(request_id, digest, op, exec_reuse=exec_reuse)
        if existing is not None:
            if existing.task is not None and op != "exec":
                await asyncio.shield(existing.task)
            return existing
        self._gate(op)
        entry = Entry(
            op=op, digest=digest, request_id=request_id, caller_kind=caller_kind
        )
        try:
            async with self.sequencer.lock:
                self._gate(op)
                if precheck is not None:
                    accept_data = precheck() or accept_data
                record = self.sequencer.append_locked(
                    op,
                    "accept",
                    accept_data,
                    request_id=request_id,
                    caller_kind=caller_kind,
                )
                if on_accept is not None:
                    on_accept(entry)
        except TranscriptFull as exc:
            # The accept would cross the records' line (transcript_full)
            raise ApiError(
                409, "transcript_full", f"the transcript is full: {exc}"
            ) from exc
        except TranscriptUnavailable as exc:
            raise ApiError(503, "transcript_unavailable", str(exc)) from exc
        entry.accept_seq = record["seq"]
        self.entries[request_id] = entry
        self.in_flight += 1
        entry.task = asyncio.ensure_future(
            self._run(op, request_id, caller_kind, entry, work, on_outcome)
        )
        self.op_tasks.add(entry.task)
        entry.task.add_done_callback(self.op_tasks.discard)
        hold = BODY_HOLD.get()
        if hold is not None and not hold.kept:
            # The operation keeps its request's body (its argv and env) until it ends.
            hold.kept = True
            entry.task.add_done_callback(lambda _task: hold.release())
        if on_done is not None:
            entry.task.add_done_callback(lambda _task: on_done())
        if op != "exec":
            await asyncio.shield(entry.task)
        return entry

    async def _run(
        self, op, request_id, caller_kind, entry: Entry, work, on_outcome=None
    ) -> None:
        # Only the error code is kept, never the exception: its traceback holds the work's
        # frames (an upload's body and expanded archive) for the entry's lifetime.
        reported = on_outcome is None
        try:
            try:
                data = await work(entry)
            except OperationFailed as exc:
                data = {"status": "failed", "error_code": exc.code}
                if isinstance(exc, LimitExceeded):
                    # The bound's own words (no request data) for the caller's error.
                    entry.extra["limit"] = str(exc)
                elif isinstance(exc, CopierRefused):
                    # The variant copier's reason, for the caller's error details only.
                    entry.extra["reason"] = exc.details["reason"]
            except asyncio.CancelledError:
                data = {"status": "outcome_unknown"}
            except Exception:  # noqa: BLE001 - an operation always gets its outcome
                logger.exception("operation %s failed", op)
                if op == "exec":
                    data = {"status": "outcome_unknown"}
                else:
                    data = {"status": "failed", "error_code": "transcript_unavailable"}
            if op == "begin" and data.get("status") == "failed":
                data = {
                    "status": "failed",
                    "phase": None,
                    "candidate_started": False,
                    "error_code": data["error_code"],
                }
            if (
                op == "begin"
                and self.runtime_probe is not None
                and data.get("status") in ("completed", "failed")
            ):
                # A gVisor chain's completed or failed begin names its probe (null when
                # the probe never ran: podman start failed first).
                data = {**data, "runtime_probe": entry.extra.get("runtime_probe")}
            transition = (
                entry.extra.get("transition")
                if data.get("status") == "completed"
                else None
            )
            async with self.sequencer.lock:
                try:
                    record = self.sequencer.append_locked(
                        op,
                        "outcome",
                        data,
                        request_id=request_id,
                        caller_kind=caller_kind,
                        terminal=True,
                        transition=transition,
                    )
                except TranscriptUnavailable:
                    # The outcome data cannot be recorded (a schema refusal or the hard
                    # limit): the accept still gets its outcome, outcome_unknown.
                    logger.exception("the %s outcome could not be recorded", op)
                    data = {"status": "outcome_unknown"}
                    record = self._settle_locked(entry)
                if (
                    record is not None
                    and op == "begin"
                    and data.get("status") == "completed"
                ):
                    self.state = "running"
                    if self.variant is not None:
                        self._variant_ready_locked()
                if op == "begin" and self.runner is not None:
                    # With the begin outcome's record: the runner's lines are served (or
                    # answered closed) and a started runner is watched.
                    self.runner.begun(
                        data.get("status") if record is not None else None
                    )
                if self.advancing is entry:
                    self.advancing = None
                if not reported:
                    reported = True
                    on_outcome(entry, data if record is not None else None, record)
            entry.outcome_seq = record["seq"] if record is not None else None
            entry.response = data
        finally:
            if not reported:
                on_outcome(entry, None, None)
            if self.advancing is entry:
                self.advancing = None
            self.in_flight -= 1
            if entry.exec_state is not None:
                entry.exec_state.outcome = entry.response
                entry.exec_state.outcome_seq = entry.outcome_seq
                entry.exec_state.done.set()

    def _variant_ready_locked(self) -> None:
        """``openshell_ready`` right after the begin outcome (the caller holds the lock), then
        the capture starts."""
        try:
            self.sequencer.append_locked(
                "openshell_ready", "outcome", self.variant.ready_data(), terminal=True
            )
        except TranscriptUnavailable:
            logger.exception("openshell_ready could not be recorded")
            return
        self.variant.ready_recorded = True
        task = asyncio.ensure_future(
            self.variant.start_capture(
                self.append_variant_event, on_gateway_lost=self._variant_gateway_lost
            )
        )
        self._timers.append(task)

    def _variant_gateway_lost(self) -> None:
        """The variant's gateway is gone,
        so the sandbox fails: the self close ``gateway_lost`` (the API answers
        ``openshell_unavailable``, reason ``gateway_lost``); sandboxd never restarts it.
        """
        if self.close_accepted or self.close_entry is not None:
            return
        self._timers.append(
            asyncio.ensure_future(closing.self_close(self, ss.GATEWAY_LOST))
        )

    async def append_variant_event(
        self, op: str, data: Mapping[str, Any], *, terminal: bool = True
    ):
        """A variant event (a decision, a log gap or the summary), unless the transcript is
        closed or the summary was recorded. Decisions and gaps come with ``terminal=False``
        (their own budget below the store's reserve line; a refusal raises
        ``TranscriptUnavailable`` and the variant counts the decision only); the summary and the
        gaps flushed right before it use the reserve."""
        async with self.sequencer.lock:
            if self.sequencer.closed:
                return None
            return self.sequencer.append_locked(op, "outcome", data, terminal=terminal)

    def _settle_locked(self, entry: Entry) -> dict | None:
        """Append ``outcome_unknown`` for an accepted operation (the caller holds the lock)."""
        try:
            return self.sequencer.append_locked(
                entry.op,
                "outcome",
                {"status": "outcome_unknown"},
                request_id=entry.request_id,
                caller_kind=entry.caller_kind,
                terminal=True,
            )
        except TranscriptUnavailable:
            logger.exception("the %s accept could not be settled", entry.op)
            return None

    async def settle_unpaired(self) -> int:
        """Before a close: every accepted operation whose task ended without its outcome
        record gets ``outcome_unknown``. Returns how many were settled."""
        settled = 0
        async with self.sequencer.lock:
            for entry in list(self.entries.values()):
                if (
                    entry.accept_seq is None
                    or entry.outcome_seq is not None
                    or (entry.task is not None and not entry.task.done())
                ):
                    continue
                record = self._settle_locked(entry)
                if record is not None:
                    entry.outcome_seq = record["seq"]
                    entry.response = entry.response or {"status": "outcome_unknown"}
                    settled += 1
        return settled

    # begin ------------------------------------------------------------------------------------

    async def begin(self, body: Mapping[str, Any]) -> dict:
        if not self.runner_role:
            return await self._begin(body)
        # A runner TD's begins are serialized, so a resend racing the first is answered from
        # the first's stored entry and the release is opened once.
        async with self._begin_lock:
            return await self._begin(body)

    async def _begin(self, body: Mapping[str, Any]) -> dict:
        keys = {"request_id", "caller_kind", "if_session_sha256"}
        if self.runner_role:
            if set(body) != keys | {"release"}:
                raise _bad(
                    "a runner TD's begin takes "
                    "{request_id, caller_kind, if_session_sha256, release}"
                )
        elif set(body) != keys:
            raise _bad("begin takes {request_id, caller_kind, if_session_sha256}")
        self.check_request_id("begin", body["request_id"])
        self.check_caller("begin", body["caller_kind"])
        if body["if_session_sha256"] != self.session_sha256:
            raise _bad("if_session_sha256 is not this session's digest")
        digest = body_digest(body)
        existing = self.entries.get(body["request_id"])
        if existing is None and self.begin_state != "none":
            raise ApiError(409, "sandbox_not_running", "begin was already taken")
        first = plans.first_phase(self.plan)

        async def work(entry: Entry) -> dict:
            self.begin_state = "running"
            if self.variant is not None:
                # The OpenShell pair runs since the start (its inert command); begin checks it
                # still serves as read back.
                try:
                    await self.variant.begin()
                except Exception as exc:  # noqa: BLE001 - begin fails closed
                    raise OperationFailed("sandbox_not_running", str(exc)) from exc
            else:
                result = await self.podman.run(
                    "start", f"sbx-{self.sandbox_id}", timeout=120
                )
                if result.rc != 0:
                    raise OperationFailed("sandbox_not_running", "podman start failed")
            if self.runtime_probe is not None:
                # The posture is proved before the sandbox runs; a probe that does not
                # pass fails begin (v1's closed code; the probe names the cause) and the
                # sandbox self-closes start_failed before any API exec.
                # The probe's exec runs under the process tree's lock, so no
                # exec's attribution can take its root.
                async with self.operations.proctree.lock:
                    probe = await self.runtime_probe()
                entry.extra["runtime_probe"] = probe
                if not ss.runtime_probe_passes(probe):
                    raise OperationFailed(
                        "sandbox_not_running", "the begin probe does not pass"
                    )
            if self.container_main_pid is not None:
                # Read beside the outcome (a podman inspect in the slot's
                # cgroup); every exec waits for it before its snapshot (ProcTree.main_pid_ready).
                proctree = self.operations.proctree
                proctree.read_main_pid(self.container_main_pid)
                if self.protect_main is not None:
                    # A runc workload container's init is out of the OOM killer's reach
                    # before the sandbox runs; begin fails closed without it.
                    await proctree.main_pid_ready()
                    try:
                        await self.protect_main(proctree.main_pid)
                    except Exception as exc:  # noqa: BLE001 - begin fails closed
                        raise OperationFailed(
                            "sandbox_not_running",
                            f"the container's init is not protected from the OOM killer: {exc}",
                        ) from exc
            if self.link is None or not self.link.connected:
                raise OperationFailed(
                    "sandbox_not_running", "the egress service is not linked"
                )
            try:
                await self.link.enter_first_phase(first, 1, FENCE_BOUND_SECONDS)
            except LinkDown as exc:
                raise OperationFailed("sandbox_not_running", str(exc)) from exc
            entry.extra["transition"] = {
                "phase": first,
                "revision": 1,
                "candidate_started": first == "agent",
            }
            return {
                "status": "completed",
                "phase": first,
                "candidate_started": first == "agent",
                "error_code": None,
            }

        accept = {"if_session_sha256": body["if_session_sha256"]}
        runner = self.runner
        precheck = on_accept = None
        # This call's own release: opened in its precheck, before a recorded accept names it.
        opened_here = False
        if self.runner_role:
            if runner is None:
                raise ApiError(409, "sandbox_not_running", "the runner link is not up")

            def open_release() -> dict:
                # In the accept's locked section: open the release against this TD's own
                # session; a refused envelope is 400 before any record.
                nonlocal opened_here
                try:
                    fields = runner.open_release(body["release"])
                except ss.ReleaseError as exc:
                    raise _bad(f"the release is refused ({exc.reason})") from None
                except RuntimeError as exc:
                    raise ApiError(409, "sandbox_not_running", str(exc)) from None
                opened_here = True
                return {**accept, **fields}

            def release_accepted(entry: Entry) -> None:
                nonlocal opened_here
                opened_here = False
                runner.release_accepted()

            precheck, on_accept = open_release, release_accepted

        try:
            entry = await self.operate(
                "begin",
                body["request_id"],
                body["caller_kind"],
                digest,
                accept,
                work,
                precheck=precheck,
                on_accept=on_accept,
            )
        except BaseException:
            if opened_here:
                runner.release_not_accepted()  # its accept was never recorded
            raise
        self.begin_entry = entry
        status = entry.response.get("status")
        if status == "failed" and self.begin_state != "failed":
            self.begin_state = "failed"
            # A failed begin is followed at once by the self close start_failed.
            await closing.self_close(self, "start_failed")
        elif status == "completed" and self.begin_state != "completed":
            self.begin_state = "completed"
            self._timers.append(asyncio.ensure_future(self._lifetime()))
            if (
                self.container_exit_wait is not None
                and not self.runner_role
                and self.variant is None
            ):
                self._timers.append(asyncio.ensure_future(self._watch_container()))
        elif status == "outcome_unknown":
            self.begin_state = "outcome_unknown"
        response = {
            "phase": self.sequencer.phase,
            "revision": self.sequencer.revision,
            "candidate_started": self.sequencer.candidate_started,
            "records": {
                "accept_seq": entry.accept_seq,
                "outcome_seq": entry.outcome_seq,
            },
        }
        if status != "completed":
            raise ApiError(409, "sandbox_not_running", "begin failed")
        return response

    # exec -------------------------------------------------------------------------------------

    def _exec_request(self, body: Mapping[str, Any]) -> dict:
        allowed = {
            "request_id",
            "caller_kind",
            "exec_id",
            "argv",
            "cwd",
            "env",
            "user",
            "timeout_seconds",
            "wait_seconds",
        }
        if not set(body) <= allowed or not {
            "request_id",
            "caller_kind",
            "exec_id",
            "argv",
            "timeout_seconds",
        } <= set(body):
            raise _bad("exec body keys")
        argv = body["argv"]
        if not (
            isinstance(argv, list)
            and 1 <= len(argv) <= 4096
            and all(isinstance(item, str) and "\0" not in item for item in argv)
        ):
            raise _bad("argv is 1..4096 strings")
        timeout = body["timeout_seconds"]
        if type(timeout) is not int or not 1 <= timeout <= 86400:
            raise _bad("timeout_seconds is 1..86400")
        env = body.get("env") or {}
        if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and "\0" not in v
            for k, v in env.items()
        ):
            raise _bad("env is an object of strings")
        for key in ("cwd", "user"):
            if body.get(key) is not None and not isinstance(body[key], str):
                raise _bad(f"{key} is a string")
        if body.get("cwd") is not None:
            normalise_path(body["cwd"])
        wait = body.get("wait_seconds", DEFAULT_WAIT_SECONDS)
        if type(wait) is not int or not 0 <= wait <= MAX_WAIT_SECONDS:
            raise _bad("wait_seconds is 0..30")
        return {
            key: body[key]
            for key in body
            if key not in ("request_id", "caller_kind", "wait_seconds")
        }

    async def exec(
        self, body: Mapping[str, Any], *, inline: bool = True
    ) -> tuple[int, dict]:
        """``(status, view)``; ``inline`` as in ``exec_view``."""
        if not isinstance(body.get("exec_id"), str):
            raise _bad("exec_id")
        self.check_request_id("exec", body.get("request_id"), exec_id=body["exec_id"])
        self.check_caller("exec", body.get("caller_kind"))
        request = self._exec_request(body)
        digest = body_digest({k: v for k, v in body.items() if k != "wait_seconds"})
        state = ExecState(
            exec_id=request["exec_id"], accept_seq=-1, started=time.monotonic()
        )
        accept = ss.exec_accept_data(request)
        if self.variant is not None:
            accept = {**accept, **self._variant_call(self.variant.check_exec, request)}

        async def work(entry: Entry) -> dict:
            data = await self.operations.run_exec(state, request)
            if self.variant is not None and data.get("status") != "outcome_unknown":
                # The runtime's process id is not reported by the gateway's exec.
                data = {**data, "runtime_pid": None}
            return data

        existing = self.entries.get(body["request_id"])
        if existing is None:
            exec_id = request["exec_id"]

            def precheck() -> None:
                # One id namespace for DELETE /processes/{id}: an exec id never names a
                # background process (checked again with the accept).
                if self.operations.names_process(exec_id):
                    raise ApiError(
                        409, "exec_id_reused", "the exec_id names a background process"
                    )

            precheck()
            entry = await self.operate(
                "exec",
                body["request_id"],
                body["caller_kind"],
                digest,
                accept,
                work,
                exec_reuse=True,
                precheck=precheck,
            )
            state.accept_seq = entry.accept_seq
            entry.exec_state = state
            self.execs[request["exec_id"]] = entry
        else:
            entry = self._replay(body["request_id"], digest, "exec", exec_reuse=True)
        return await self.exec_view(
            entry, body.get("wait_seconds", DEFAULT_WAIT_SECONDS), inline=inline
        )

    async def exec_view(
        self, entry: Entry, wait_seconds: int, *, inline: bool = True
    ) -> tuple[int, dict]:
        """``(status, view)``. A completed exec's view ends with its inline streams
        (``<stream>_b64``), read back from the store by digest; with ``inline`` False they are
        ``InlineStream`` markers, which ``send_view`` encodes from the store as it sends them
        (no view holds a stream in memory)."""
        state = entry.exec_state
        if entry.task is not None and not entry.task.done() and wait_seconds > 0:
            try:
                await asyncio.wait_for(asyncio.shield(entry.task), wait_seconds)
            except asyncio.TimeoutError:
                pass
        if entry.task is not None and not entry.task.done():
            return 202, {
                "exec_id": state.exec_id,
                "state": "running",
                "records": {"accept_seq": entry.accept_seq},
            }
        outcome = dict(entry.response or {"status": "outcome_unknown"})
        view = {
            "exec_id": state.exec_id,
            "state": "completed",
            **outcome,
            "records": {
                "accept_seq": entry.accept_seq,
                "outcome_seq": entry.outcome_seq,
            },
        }
        # Inline streams are read back from the store by digest (no retained copy).
        for stream in ("stdout", "stderr"):
            digest = (outcome.get(stream) or {}).get("sha256")
            view[f"{stream}_b64"] = (
                base64.b64encode(
                    self.store.read_prefix(digest, INLINE_STREAM_BYTES)
                ).decode()
                if inline
                else InlineStream(digest)
            )
        return 200, view

    # processes --------------------------------------------------------------------------------

    async def start_process(self, body: Mapping[str, Any]) -> dict:
        allowed = {
            "request_id",
            "caller_kind",
            "argv",
            "cwd",
            "env",
            "user",
            "log_path",
        }
        if not set(body) <= allowed or "argv" not in body:
            raise _bad("processes body keys")
        self.check_request_id("process_start", body.get("request_id"))
        if self.variant is not None:
            self._variant_call(self.variant.check_process)
        self.check_caller("process_start", body.get("caller_kind"))
        argv = body["argv"]
        if not (
            isinstance(argv, list)
            and 1 <= len(argv) <= 4096
            and all(isinstance(item, str) for item in argv)
        ):
            raise _bad("argv")
        env = body.get("env") or {}
        request = {k: body[k] for k in body if k not in ("request_id", "caller_kind")}
        accept = {
            "argv": list(argv),
            "cwd": body.get("cwd"),
            "user": body.get("user"),
            "env_names": sorted(env),
            "env_sha256": ss.env_sha256(env),
            "log_path": body.get("log_path"),
        }
        started: dict[str, BackgroundProcess] = {}

        async def work(entry: Entry) -> dict:
            data, proc = await self.operations.start_process(
                request, reserved=self.execs.__contains__
            )
            if proc is not None:
                started["process"] = proc
            return data

        def precheck() -> None:
            # In the accept's locked section: a start that would exceed MAX_LIVE_PROCESSES is
            # 429 before any record.
            if self.live_processes() + self._process_starts >= MAX_LIVE_PROCESSES:
                raise ApiError(
                    429,
                    "too_many_operations",
                    f"{MAX_LIVE_PROCESSES} background processes are live",
                )

        def on_accept(entry: Entry) -> None:
            self._process_starts += 1

        def on_outcome(entry: Entry, data: dict | None, record: dict | None) -> None:
            # In the outcome's locked section: the process is started exactly when its
            # completed outcome is recorded, so no process_exit can precede that outcome.
            self._process_starts -= 1
            proc = started.pop("process", None)
            if proc is None:
                return
            if record is not None and (data or {}).get("status") == "completed":
                self.operations.register(proc, start_seq=record["seq"])
                proc.supervisor = asyncio.ensure_future(self._supervise(proc))
            else:
                self.operations.discard(proc)

        entry = await self.operate(
            "process_start",
            body["request_id"],
            body["caller_kind"],
            body_digest(body),
            accept,
            work,
            precheck=precheck,
            on_accept=on_accept,
            on_outcome=on_outcome,
        )
        return self._result(
            entry, {"process_id": (entry.response or {}).get("process_id")}
        )

    async def _supervise(self, proc: BackgroundProcess) -> None:
        """A started process ends by itself: its pipes are drained and its ``process_exit``
        (``exited``) recorded, unless a stop or the close records it first."""
        try:
            await proc.helper.wait()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - left to the stop and the close
            logger.exception("process %s: its helper is unobservable", proc.process_id)
            return
        if proc.helper.returncode is not None and proc.helper.returncode < 0:
            await self.operations.reap(proc)
        await self.finish_processes([proc], kill=False, bound=PROCESS_DRAIN_SECONDS)

    async def finish_processes(
        self, procs: list[BackgroundProcess], *, kill: bool, bound: float
    ) -> None:
        """Record each process's one ``process_exit``: those no stop, close or exit is already
        recording are killed (``kill``) together, drained together for at most ``bound``
        seconds and recorded; those being recorded are awaited. The recording survives the
        caller's cancellation. A process whose exit data is already taken (its append failed)
        is neither killed nor drained again: that data is appended."""
        mine = [proc for proc in procs if proc.finishing is None]
        if mine:
            task = asyncio.ensure_future(self._finish(mine, kill, bound))
            for proc in mine:
                proc.finishing = task
        waits = {proc.finishing for proc in procs if proc.finishing is not None}
        if waits:
            await asyncio.shield(asyncio.gather(*waits, return_exceptions=True))

    async def _finish(
        self, procs: list[BackgroundProcess], kill: bool, bound: float
    ) -> None:
        fresh = [proc for proc in procs if proc.unrecorded_exit is None]
        if kill:
            # A gVisor slot's tree kills run together, within one bound.
            await self.operations.kill_all(fresh)
        drained = await self.operations.drain(fresh, bound) if fresh else {}
        async with self.sequencer.lock:
            for proc in procs:
                try:
                    if proc.unrecorded_exit is None:
                        proc.unrecorded_exit = self.operations.exit_data(
                            proc, drained[proc.process_id]
                        )
                    record = self.sequencer.append_locked(
                        "process_exit", "outcome", proc.unrecorded_exit, terminal=True
                    )
                except (TranscriptUnavailable, OSError):
                    logger.exception(
                        "the process_exit of %s could not be recorded", proc.process_id
                    )
                    # Not recorded: the process stays live (GET /processes says running),
                    # and a later stop or the close appends it.
                    proc.finishing = None
                    continue
                proc.exit, proc.exit_seq = proc.unrecorded_exit, record["seq"]

    async def finish_live_processes(self, *, sigterm: bool) -> None:
        """The close (after the in-flight outcomes, before the egress fence): every started
        process without its ``process_exit`` has its tree killed, all at once, and the pipes
        drained together for at most ``PROCESS_DRAIN_SECONDS`` in all
        (``PROCESS_DRAIN_SIGTERM_SECONDS`` on SIGTERM, which also cuts drains already running);
        an exit whose earlier append failed is appended again.
        """
        if sigterm:
            self.operations.hasten()
        live = [
            proc for proc in self.operations.processes.values() if proc.exit is None
        ]
        await self.finish_processes(
            live,
            kill=True,
            bound=PROCESS_DRAIN_SIGTERM_SECONDS if sigterm else PROCESS_DRAIN_SECONDS,
        )

    def live_processes(self) -> int:
        """Started processes whose ``process_exit`` is not recorded yet."""
        return sum(
            1 for proc in self.operations.processes.values() if proc.exit is None
        )

    def process_view(self, process_id: str) -> dict:
        """``GET /processes/{process_id}``: a started background process (an evidence read);
        ``exited`` exactly when its ``process_exit`` is recorded."""
        proc = self.operations.processes.get(process_id)
        if proc is None:
            raise ApiError(404, "process_not_found", "no such process")
        return {
            "process_id": process_id,
            "state": "running" if proc.exit is None else "exited",
            "exit": proc.exit,
            "records": {"start_seq": proc.start_seq, "exit_seq": proc.exit_seq},
        }

    async def stop_process(self, process_id: str, query: Mapping[str, str]) -> dict:
        request_id, caller = query.get("request_id"), query.get("caller_kind")
        self.check_request_id("process_stop", request_id)
        self.check_caller("process_stop", caller)
        digest = body_digest({"process_id": process_id, **dict(query)})
        if self._replay(request_id, digest, "process_stop") is None:
            if (
                process_id not in self.operations.processes
                and process_id not in self.execs
            ):
                raise ApiError(404, "process_not_found", "no such process")
        # SL-01: DELETE /processes/{process_id|exec_id}.
        proc = self.operations.processes.get(process_id)
        exec_entry = self.execs.get(process_id) if proc is None else None

        async def work(entry: Entry) -> dict:
            if exec_entry is None:
                # The tree is killed and drained, and its process_exit recorded, before this
                # outcome; a process whose exit is already (or being) recorded, because it
                # ended by itself or an earlier stop killed it, is not killed by this stop (nor
                # one an earlier stop killed whose process_exit append failed).
                own = proc.finishing is None and not proc.killed
                await self.finish_processes(
                    [proc], kill=True, bound=PROCESS_DRAIN_SECONDS
                )
                if proc.exit_seq is None:
                    raise OperationFailed(
                        "transcript_unavailable", "the process_exit was not recorded"
                    )
                return {
                    "status": "completed",
                    "process_id": process_id,
                    "killed": own and proc.killed,
                }
            task = exec_entry.task
            if task is None or task.done():
                return {
                    "status": "completed",
                    "process_id": process_id,
                    "killed": False,
                }
            state = exec_entry.exec_state
            await self.operations.cancel_exec(state)
            await asyncio.wait({task}, timeout=CANCEL_SETTLE_SECONDS)
            # killed only when the exec's own process was signalled
            return {
                "status": "completed",
                "process_id": process_id,
                "killed": bool(state.killed),
            }

        entry = await self.operate(
            "process_stop", request_id, caller, digest, {"process_id": process_id}, work
        )
        return self._result(
            entry,
            {"process_id": process_id, "killed": (entry.response or {}).get("killed")},
        )

    # files and tar ----------------------------------------------------------------------------

    def _result(self, entry: Entry, fields: Mapping[str, Any]) -> dict:
        response = entry.response or {}
        if response.get("status") == "failed":
            code = response["error_code"]
            status = {
                "file_not_found": 404,
                "process_not_found": 404,
                "payload_too_large": 413,
                "transcript_unavailable": 503,
                "invalid_request": 400,
            }.get(code, 409)
            error = ApiError(status, code, entry.extra.get("limit") or code)
            if code == "invalid_request" and entry.extra.get("reason"):
                error.details = {"reason": entry.extra["reason"]}
            raise error
        if response.get("status") == "outcome_unknown":
            raise ApiError(503, "transcript_unavailable", "the outcome is unknown")
        return {
            **fields,
            "records": {
                "accept_seq": entry.accept_seq,
                "outcome_seq": entry.outcome_seq,
            },
        }

    def _reserve_put(self, size: int, files: int) -> tuple[int, int] | None:
        """Before a put into a shared slot's container,
        ``size`` bytes in ``files`` files must fit the slot project's room (``put_room``) less
        what the puts in flight hold; it is held until the put's copy has ended
        (``_release_put``). 413 ``payload_too_large`` otherwise, before any record. It is the
        early refusal: the copy itself runs without CAP_SYS_RESOURCE
        (``podman.PUT_BOUNDING_DROP``), so the kernel holds it to the slot's quota whatever the
        workload writes meanwhile, and a copy that meets the quota fails ``payload_too_large``.
        None when the sandbox has no such room to check (isolated)."""
        if self.put_room is None:
            return None
        need = (
            size + files * PUT_FILE_BYTES + PUT_OVERHEAD_BYTES,
            files + PUT_OVERHEAD_INODES,
        )
        try:
            room = self.put_room()
        except OSError as exc:
            raise ApiError(
                503, "transcript_unavailable", f"the slot's disk is unreadable: {exc}"
            ) from exc
        if any(
            left - held < needed
            for left, held, needed in zip(room, self._put_reserved, need)
        ):
            raise ApiError(
                413, "payload_too_large", "the slot's disk cannot hold the upload"
            )
        self._put_reserved = [
            held + more for held, more in zip(self._put_reserved, need)
        ]
        return need

    def _release_put(self, need: tuple[int, int] | None) -> None:
        if need is not None:
            self._put_reserved = [
                held - less for held, less in zip(self._put_reserved, need)
            ]

    def _count_upload(self) -> None:
        """Count a request that holds an upload body: at most MAX_IN_FLIGHT do, and one more
        is refused at once, which releases its body."""
        if self._uploads >= MAX_IN_FLIGHT:
            raise ApiError(429, "too_many_operations", "16 uploads are in flight")
        self._uploads += 1

    async def receive_upload(self, request: web.Request) -> bytes:
        """A ``PUT /tar`` or ``PUT /files`` body, counted toward the uploads bound before its
        first byte is read and while it arrives: a 17th request gets 429 with its body unread.
        Once read, the count passes to
        ``tar_put`` or ``file_put``, which count the body again before their first await (or
        answer at once, releasing it), so the body is never held uncounted."""
        self._count_upload()
        try:
            return await read_upload_body(request, self.upload_spool)
        finally:
            self._uploads -= 1

    async def _await_upload(self, entry: Entry) -> None:
        """A ``PUT /tar`` or ``PUT /files`` replay: a settled upload answers from its stored
        entry at once; a replay of a running one holds its body while it waits, so it counts
        toward the uploads bound like a new upload."""
        if entry.task is None or entry.task.done():
            return
        self._count_upload()
        try:
            await asyncio.shield(entry.task)
        finally:
            self._uploads -= 1

    def _query_op(self, op: str, query: Mapping[str, str]):
        request_id, caller = query.get("request_id"), query.get("caller_kind")
        self.check_request_id(op, request_id)
        self.check_caller(op, caller)
        path = normalise_path(query.get("path"))
        if self.variant is not None:
            self._variant_call(self.variant.check_path, path)
        return request_id, caller, path

    def _variant_call(self, function, *arguments):
        """A variant check: its refusal is the API error it names, before any record."""
        from .variant import VariantRefused

        try:
            return function(*arguments)
        except VariantRefused as exc:
            error = ApiError(exc.status, exc.code, str(exc))
            error.details = exc.details
            raise error from None

    async def file_put(self, query: Mapping[str, str], body: bytes) -> dict:
        request_id, caller, path = self._query_op("file_put", query)
        try:
            mode = int(query.get("mode", "644"), 8)
        except ValueError as exc:
            raise _bad("mode is octal") from exc
        if not 0 <= mode <= 0o7777:
            raise _bad("mode")
        digest = body_digest(
            {
                "query": dict(sorted(query.items())),
                "body": body_sha256(body),
            }
        )

        async def work(entry: Entry) -> dict:
            return await self.operations.file_put(path, mode, body)

        entry = self._replay(request_id, digest, "file_put")
        if entry is None:
            # A new upload holds its body until its operation ends, so it counts toward the
            # uploads bound until then; it is also one of the in-flight operations.
            self._gate("file_put")
            self._count_upload()
            try:
                room = self._reserve_put(len(body), 1)
            except BaseException:
                self._uploads -= 1
                raise
            handed = False

            def on_accept(entry: Entry) -> None:
                nonlocal handed
                handed = True

            def release() -> None:
                self._uploads -= 1
                self._release_put(room)

            try:
                entry = await self.operate(
                    "file_put",
                    request_id,
                    caller,
                    digest,
                    {"path": path, "mode": mode},
                    work,
                    on_accept=on_accept,
                    on_done=release,
                )
            finally:
                if not handed:
                    release()
        else:
            await self._await_upload(entry)
        response = entry.response or {}
        return self._result(
            entry,
            {
                "path": path,
                "size": response.get("size"),
                "sha256": response.get("sha256"),
            },
        )

    async def file_get(
        self, query: Mapping[str, str], *, read_body: bool = True
    ) -> tuple[dict, bytes | None, int]:
        """``(response, body, outcome seq)``; with ``read_body`` False the body is not read
        back (None): ``GET /files`` streams it from the store (``stream_stored``)."""
        request_id, caller, path = self._query_op("file_get", query)

        async def work(entry: Entry) -> dict:
            # the body is in the store, served from there (no retained copy)
            return await self.operations.file_get(path)

        entry = await self.operate(
            "file_get",
            request_id,
            caller,
            body_digest(dict(sorted(query.items()))),
            {"path": path},
            work,
        )
        self._result(entry, {})
        body = self._stored(entry.response) if read_body else None
        return entry.response, body, entry.outcome_seq

    def _stored(self, response: Mapping[str, Any] | None) -> bytes:
        if not response:
            return b""
        digest = response.get("sha256") or (response.get("archive") or {}).get("sha256")
        return self.store.get_output(digest) or b"" if digest else b""

    async def stat(self, query: Mapping[str, str]) -> dict:
        request_id, caller, path = self._query_op("stat", query)

        async def work(entry: Entry) -> dict:
            return await self.operations.stat(path)

        entry = await self.operate(
            "stat",
            request_id,
            caller,
            body_digest(dict(sorted(query.items()))),
            {"path": path},
            work,
        )
        response = entry.response or {}
        return self._result(
            entry,
            {
                key: response.get(key)
                for key in ("exists", "is_file", "is_dir", "size", "mode")
            },
        )

    async def tar_put(self, query: Mapping[str, str], body: bytes) -> dict:
        request_id, caller, path = self._query_op("tar_put", query)
        digest = body_digest(
            {
                "query": dict(sorted(query.items())),
                "body": body_sha256(body),
            }
        )
        # A replay is answered by its stored entry, and an upload the gate refuses is refused,
        # before any helper starts: neither expands anything in the sandbox's budget.
        # operate() checks both again under the lock.
        entry = self._replay(request_id, digest, "tar_put")
        if entry is None:
            self._gate("tar_put")
            self._count_upload()
            try:
                await self._upload_slot.acquire()
            except BaseException:
                self._uploads -= 1
                raise
            entry = await self._tar_put_in_slot(request_id, caller, path, digest, body)
        # a replay waits for its stored upload (a new upload's task has already ended)
        await self._await_upload(entry)
        response = entry.response or {}
        return self._result(
            entry,
            {
                key: response.get(key)
                for key in ("path", "archive", "member_manifest_sha256", "members")
            },
        )

    async def _tar_put_in_slot(
        self, request_id: str, caller: str, path: str, digest: str, body: bytes
    ) -> Entry:
        """The upload once it holds the slot: its check (the helper) and its operation. An
        upload accepted while this one waited (the same request) returns its stored entry, and
        one the gate now refuses (a close meanwhile) is refused, both before any helper starts.
        """
        held = [True]
        checked: list[CheckedUpload] = []
        room: list = []

        def release() -> None:
            # the memfd (the expanded archive) is closed with the slot, once the copy has ended
            if held[0]:
                held[0] = False
                for upload in checked:
                    upload.close()
                for need in room:
                    self._release_put(need)
                self._uploads -= 1
                self._upload_slot.release()

        def after_check(done: asyncio.Future) -> None:
            if not done.cancelled() and done.exception() is None:
                checked.append(done.result())
            release()

        # True once the slot passes to the operation's task (released when that task ends).
        handed = False
        try:
            existing = self._replay(request_id, digest, "tar_put")
            if existing is not None:
                return existing
            self._gate("tar_put")
            validation = asyncio.ensure_future(self.operations.check_upload(body))
            try:
                upload = await asyncio.shield(validation)
            except asyncio.CancelledError:
                handed = True  # the helper still runs: the slot is released after it
                validation.add_done_callback(after_check)
                raise
            except UploadTooLarge as exc:
                raise ApiError(413, "payload_too_large", str(exc)) from exc
            except InvalidRequest as exc:
                raise _bad(str(exc)) from exc
            except UploadUnchecked as exc:
                raise ApiError(503, "transcript_unavailable", str(exc)) from exc
            checked.append(upload)
            # What the archive's members expand to must fit the slot's room
            room.append(
                self._reserve_put(max(upload.end, upload.expanded), upload.members)
            )

            async def work(entry: Entry) -> dict:
                return await self.operations.tar_put(path, body, upload)

            def on_accept(entry: Entry) -> None:
                nonlocal handed
                handed = True

            return await self.operate(
                "tar_put",
                request_id,
                caller,
                digest,
                {"path": path},
                work,
                on_accept=on_accept,
                on_done=release,
            )
        finally:
            if not handed:
                release()

    async def tar_get(
        self, query: Mapping[str, str], exclude: list[str], *, read_body: bool = True
    ) -> tuple[dict, bytes | None, int]:
        """As ``file_get``: ``GET /tar`` streams the archive from the store. In a shared slot the
        names it keeps while it runs (at most ``operations.TAR_KEPT_MAX_BYTES``) are held in the
        slot's JSON budget, as a body is (``BodyHold``), from before its accept until its
        operation has ended: past what is left, 429 ``too_many_operations`` before any record.
        An isolated sandbox's (at most ``operations.TAR_NAMES_MAX_BYTES`` of names) are within
        its memory margin."""
        request_id, caller, path = self._query_op("tar_get", query)

        async def work(entry: Entry) -> dict:
            # the body is in the store, served from there (no retained copy)
            return await self.operations.tar_get(path, exclude)

        digest = body_digest({"query": dict(sorted(query.items())), "exclude": exclude})
        # A shared slot's own hold of its JSON budget; an isolated sandbox's place among its
        # ``ISOLATED_TAR_GETS_MAX`` (its kept names are within its margin). Either is given back
        # when its operation's task has ended (``on_done``), or here when no operation was
        # accepted (a refusal, or a replay of a settled one).
        hold = BodyHold(self)
        if self.shared:
            hold.grow(TAR_KEPT_MAX_BYTES)
        elif self.tar_gets_running >= ISOLATED_TAR_GETS_MAX:
            raise ApiError(
                429,
                "too_many_operations",
                f"{ISOLATED_TAR_GETS_MAX} GET /tar operations are running",
            )
        else:
            self.tar_gets_running += 1
        released: list = []

        def release() -> None:
            if released:
                return
            released.append(True)
            hold.release()
            if not self.shared:
                self.tar_gets_running -= 1

        accepted: list = []
        try:
            entry = await self.operate(
                "tar_get",
                request_id,
                caller,
                digest,
                {"path": path, "exclude": list(exclude)},
                work,
                on_accept=accepted.append,
                on_done=release,
            )
        finally:
            if not accepted:
                release()
        self._result(entry, {})
        body = self._stored(entry.response) if read_body else None
        return entry.response, body, entry.outcome_seq

    # egress advance ---------------------------------------------------------------------------

    def _advance_check(self, body: Mapping[str, Any]) -> None:
        """The advance preconditions, also re-run in the accept's locked section."""
        if self.close_entry is not None:
            raise ApiError(409, "sandbox_not_running", "the sandbox is closing")
        if self.advancing is not None:
            raise ApiError(
                409, "egress_revision_conflict", "another advance is in flight"
            )
        if body["if_revision"] != self.sequencer.revision:
            raise ApiError(409, "egress_revision_conflict", "if_revision is stale")
        if not plans.allowed_advance(self.plan, self.sequencer.phase, body["to"]):
            raise ApiError(
                409, "egress_transition_refused", "the plan has no such step"
            )
        variant = self.variant
        if (
            variant is not None
            and variant.agent
            and body["to"] == "grading"
            and variant.handoff_recorded
            and not variant.handed_off
        ):
            # A chain holds at most one grade handoff: once one failed (the pair and
            # the gateway already stopped), a later advance to grading is refused before any
            # record. After a completed one, the advance skips it (``_grade_handoff``).
            raise ApiError(
                409, "egress_transition_refused", "the grade handoff already failed"
            )

    async def advance(self, body: Mapping[str, Any]) -> dict:
        if set(body) != {"request_id", "caller_kind", "to", "if_revision"}:
            raise _bad("advance takes {request_id, caller_kind, to, if_revision}")
        self.check_request_id("egress_advance", body["request_id"])
        self.check_caller("egress_advance", body["caller_kind"], to=body["to"])
        digest = body_digest(body)
        if self._replay(body["request_id"], digest, "egress_advance") is None:
            self._gate("egress_advance")
            self._advance_check(body)
        to = body["to"]
        reserved: dict[str, Any] = {}

        def precheck() -> dict:
            # The phase and revision are read under the lock, with the accept.
            self._advance_check(body)
            reserved["old"] = self.sequencer.phase
            reserved["revision"] = self.sequencer.revision + 1
            return {
                "from": reserved["old"],
                "to": to,
                "if_revision": body["if_revision"],
            }

        def on_accept(entry: Entry) -> None:
            self.advancing = entry
            if self.link is not None:
                self.link.open_window()

        async def work(entry: Entry) -> dict:
            old, revision = reserved["old"], reserved["revision"]
            before = self.sequencer.candidate_started
            if self.link is None:
                raise OperationFailed("egress_transition_refused", "no egress link")
            if self.variant is not None and self.variant.agent and to == "grading":
                # The grade handoff, recorded inside this advance, gates it.
                await self._grade_handoff(entry)
            try:
                cuts = await self.link.advance(old, to, revision, FENCE_BOUND_SECONDS)
            except LinkDown as exc:
                # The egress service failed the transition: the fallback has stopped it and
                # written its records; the phase does not change and the candidate does not
                # start.
                raise OperationFailed("egress_transition_refused", str(exc)) from exc
            after = before or to == "agent"
            entry.extra["transition"] = {
                "phase": to,
                "revision": revision,
                "candidate_started": after,
            }
            return {
                "status": "completed",
                "from": old,
                "to": to,
                "revision": revision,
                "candidate_started_before": before,
                "candidate_started_after": after,
                "cut_connections": cuts,
            }

        entry = await self.operate(
            "egress_advance",
            body["request_id"],
            body["caller_kind"],
            digest,
            {
                "from": self.sequencer.phase,
                "to": to,
                "if_revision": body["if_revision"],
            },
            work,
            precheck=precheck,
            on_accept=on_accept,
        )
        response = entry.response or {}
        return self._result(
            entry,
            {
                "phase": response.get("to"),
                "revision": response.get("revision"),
                "candidate_started": response.get("candidate_started_after"),
                "cut_connections": response.get("cut_connections"),
            },
        )

    async def _grade_handoff(self, entry: Entry) -> None:
        variant = self.variant
        if variant.handed_off:
            # An earlier advance to grading completed the handoff and then failed itself (its
            # egress transition): no second handoff record and no second capture finish; only
            # a summary that one could not record is recorded now.
            if not variant.summarized:
                summary = await variant.finish_capture(self.append_variant_event)
                await self.append_variant_event("openshell_decision_summary", summary)
            return
        async with self.sequencer.lock:
            if variant.handoff_recorded:
                raise OperationFailed(
                    "egress_transition_refused", "the grade handoff already failed"
                )
            self.sequencer.append_locked(
                "grade_handoff",
                "accept",
                {"workload_container": variant.workload_container},
                request_id=entry.request_id,
                caller_kind=entry.caller_kind,
            )
            variant.handoff_recorded = True
        storage = self.session["runtime"]["storage_mode"]
        runtime = ss.RUNTIME_POLICIES_V2[storage]
        if (
            ss.canonical_sha256(runtime)
            != self.session["runtime"]["runtime_policy_sha256"]
        ):
            outcome = {
                "diff_entries": None,
                "diff_sha256": None,
                "error_code": "grade_handoff_failed",
                "grader_posture": None,
                "image_id": None,
                "status": "failed",
                "stopped": [],
                "workspace_sha256": None,
            }
        else:
            outcome = await variant.handoff(runtime, self.operations)
        async with self.sequencer.lock:
            self.sequencer.append_locked(
                "grade_handoff",
                "outcome",
                outcome,
                request_id=entry.request_id,
                caller_kind=entry.caller_kind,
                terminal=True,
            )
        if outcome["status"] != "completed":
            raise OperationFailed("egress_transition_refused", "grade_handoff_failed")
        summary = await variant.finish_capture(self.append_variant_event)
        await self.append_variant_event("openshell_decision_summary", summary)

    # OpenShell (session v5) ---------------------------------------------------------------------

    def _require_variant(self):
        if self.variant is None:
            error = ApiError(400, "invalid_request", "not an OpenShell sandbox")
            error.details = {"reason": "not_openshell"}
            raise error
        return self.variant

    async def openshell_policy(self, body: Mapping[str, Any]) -> dict:
        variant = self._require_variant()
        self.check_request_id("openshell_policy", body.get("request_id"))
        self.check_caller("openshell_policy", body.get("caller_kind"))
        digest = body_digest(body)
        existing = self._replay(body["request_id"], digest, "openshell_policy")
        if existing is None:
            self._gate("openshell_policy")
            request = self._variant_call(variant.check_policy, body)
        holder: dict = {}

        def precheck() -> dict:
            # In the accept's locked section (one revision in flight): the request
            # was checked and compiled before the lock, so a revision accepted since then, or
            # one accepted and not settled, refuses here before any record.
            if variant.policy_in_flight or body["if_revision"] != variant.revision:
                error = ApiError(
                    409,
                    "openshell_revision_conflict",
                    "a stale or concurrent revision",
                )
                error.details = {"current": variant.revision}
                raise error
            holder["accepted_ms"] = variant.clock_ms()
            return variant.policy_accept(request, body["caller_kind"])

        def on_accept(entry: Entry) -> None:
            # The same locked section, once the accept is appended: in flight until its
            # outcome is recorded (``on_outcome``), which is what the chain counts.
            variant.policy_in_flight = True

        def on_outcome(entry: Entry, data, record) -> None:
            # Settled only by a recorded outcome: an accept left without one (the close settles
            # it outcome_unknown) keeps every later revision refused.
            if record is not None:
                variant.policy_in_flight = False

        async def work(entry: Entry) -> dict:
            try:
                return await variant.apply_policy(request, holder["accepted_ms"])
            except TimeoutError:
                # The policy in force is unknown at 300 s: the sandbox fails (no decision is
                # recorded under an unknown revision). The revision stays in flight, so the close
                # settles it outcome_unknown after its accept (only at the close).
                # SELF_CLOSE_REASONS has no openshell_unavailable: monitor_lost is the close's.
                self._timers.append(
                    asyncio.ensure_future(closing.self_close(self, "monitor_lost"))
                )
                await asyncio.Event().wait()
                raise  # unreachable: the close cancels this task

        if existing is None:
            task = asyncio.ensure_future(
                self.operate(
                    "openshell_policy",
                    body["request_id"],
                    body["caller_kind"],
                    digest,
                    {},
                    work,
                    precheck=precheck,
                    on_accept=on_accept,
                    on_outcome=on_outcome,
                )
            )
            try:
                entry = await asyncio.wait_for(asyncio.shield(task), 30)
            except asyncio.TimeoutError:
                error = ApiError(
                    503,
                    "openshell_unavailable",
                    "the revision did not load within 30 s",
                )
                error.details = {"reason": "load_timeout"}
                raise error from None
        else:
            entry = existing
            if entry.task is not None:
                await asyncio.shield(entry.task)
        response = entry.response or {}
        if response.get("status") != "completed":
            code = response.get("error_code") or "openshell_unavailable"
            error = ApiError(
                503 if code == "openshell_unavailable" else 400,
                code,
                "the revision did not load",
            )
            raise error
        accepted = self.sequencer.entries[entry.accept_seq]["record"]["data"]
        return {
            "added": accepted["added"],
            "audit_endpoints": accepted["audit_endpoints"],
            "compiled_sha256": accepted["compiled_sha256"],
            "connections_closed": response["connections_closed"],
            "gateway": {
                "policy_hash": response["gateway_policy_hash"],
                "status": "loaded",
                "version": response["gateway_version"],
            },
            "policy_sha256": accepted["policy_sha256"],
            "records": {
                "accept_seq": entry.accept_seq,
                "outcome_seq": entry.outcome_seq,
            },
            "removed": accepted["removed"],
            "revision": accepted["revision"],
            "within_fence": True,
        }

    async def openshell_credentials(
        self, query: Mapping[str, str], body: bytes
    ) -> dict:
        variant = self._require_variant()
        request_id, caller = query.get("request_id"), query.get("caller_kind")
        self.check_request_id("openshell_credentials", request_id)
        self.check_caller("openshell_credentials", caller)
        checked = self._variant_call(variant.check_envelope, body)
        if checked[0] == "resend":
            # An envelope already opened is answered from its stored outcome, never opened or
            # installed again, and records nothing.
            stored = checked[2]
            if stored.get("status") != "completed":
                raise _credentials_error(stored)
            return {
                "envelope_sha256": checked[1],
                "providers": [
                    {"name": name, "status": "installed"}
                    for name in stored["installed"]
                ],
                "resend": True,
            }
        envelope, envelope_sha256, accept = checked
        digest = body_digest(
            {"query": dict(sorted(query.items())), "body": envelope_sha256}
        )

        async def work(entry: Entry) -> dict:
            return await variant.open_envelope(envelope, envelope_sha256)

        entry = await self.operate(
            "openshell_credentials", request_id, caller, digest, accept, work
        )
        response = entry.response or {}
        if response.get("status") != "completed":
            raise _credentials_error(response)
        return {
            "envelope_sha256": envelope_sha256,
            "providers": [
                {"name": name, "status": "installed"} for name in response["installed"]
            ],
            "records": {
                "accept_seq": entry.accept_seq,
                "outcome_seq": entry.outcome_seq,
            },
        }

    def openshell_view(self) -> dict:
        return self._require_variant().view()

    # close ------------------------------------------------------------------------------------

    async def close(self, body: Mapping[str, Any]) -> dict:
        if set(body) != {"request_id", "caller_kind", "reason"}:
            raise _bad("close takes {request_id, caller_kind, reason}")
        self.check_request_id("close", body["request_id"])
        self.check_caller("close", body["caller_kind"])
        if body["reason"] not in ss.REQUESTED_CLOSE_REASONS:
            raise _bad("reason is deleted or lifetime_expired")
        return await closing.requested_close(self, body)


# --- HTTP ------------------------------------------------------------------------------------


def _error(exc: ApiError) -> web.Response:
    body = {"error_code": exc.code, "message": exc.message}
    details = getattr(exc, "details", None)
    if details:
        body["details"] = details
    return web.json_response(body, status=exc.status)


UPLOAD_READ_CHUNK = 1 << 20


class BodyHold:
    """A JSON request body's share of its sandbox's JSON budget: taken before the body's
    first byte is read, grown to the body's ``json_cost`` once it is read and before it is
    parsed, and given back when the operation the request starts has ended (``operate``), or
    when the request is answered if it starts none (the ``guard`` middleware)."""

    def __init__(self, daemon: "Sandboxd", *, exempt: bool = False):
        self.daemon = daemon
        self.exempt = exempt
        self.bytes = 0
        self.kept = False

    def grow(self, cost: int) -> None:
        more = cost - self.bytes
        if more <= 0:
            return
        if not self.exempt and self.daemon.json_held + more > self.daemon.json_budget:
            if cost > self.daemon.json_budget:
                raise ApiError(
                    413, "payload_too_large", "the body would pass the JSON budget"
                )
            raise ApiError(
                429,
                "too_many_operations",
                "the JSON bodies in hand are at their budget",
            )
        self.daemon.json_held += more
        self.bytes = cost

    def release(self) -> None:
        self.daemon.json_held -= self.bytes
        self.bytes = 0


# The request's body hold, set by ``read_json_body`` in the request's task (the ``guard``
# middleware resets it for each request).
BODY_HOLD: contextvars.ContextVar[BodyHold | None] = contextvars.ContextVar(
    "sandboxd_body_hold", default=None
)
# A JSON string (possessive: matching keeps no backtracking state), and the bytes ``json_cost``
# counts values by.
_JSON_STRING = re.compile(rb'"[^"\\]*+(?:\\.[^"\\]*+)*+"', re.S)
_JSON_STRUCTURAL = (b"[", b"{", b",", b":")
_UTF8_WIDE = re.compile(rb"[\xf0-\xff]")
_UTF8_UCS2 = re.compile(rb"[\xc4-\xef]")


def json_cost(raw: bytes | bytearray, room: int | None = None) -> int:
    """The most that reading and parsing ``raw`` holds at once, and that its parsed value keeps:
    its bytes; its decoded text and its strings, each character as wide as the widest
    ``raw`` can give (1, 2 or 4 bytes; a string with escapes is built in a growing buffer, so
    twice that and once more); and ``JSON_OBJECT_BYTES`` for each value (each string, and each
    ``[``, ``{``, ``,`` and ``:`` outside a string bounds the containers and values), and
    ``JSON_BODY_BASE_BYTES`` besides. Measured with tracemalloc (``test_json_bodies``): a long
    ASCII string costs three times its bytes, a body of small containers (``[[],[],...]``) some
    25 times, all within this.

    Counting the strings' own ``[{,:`` out takes a pass over the strings, done only when the
    quick bound (every one counted) passes ``room`` (the whole JSON budget: whether the body can
    ever fit); past ``room`` a bound is returned as soon as one is known (the caller refuses the
    body, 413)."""
    size = len(raw)
    if b"\x00" in raw[:4]:
        text = parsed = 4  # UTF-16 or UTF-32, which json.loads reads too
    else:
        text = 4 if _UTF8_WIDE.search(raw) else 2 if _UTF8_UCS2.search(raw) else 1
        parsed = 4 if b"\\u" in raw else text
    backslashes = raw.count(b"\\")
    strings_factor = 2 * parsed + 1 if backslashes else parsed
    base = size + text * size + strings_factor * size
    structural = sum(raw.count(token) for token in _JSON_STRUCTURAL)
    quotes = raw.count(b'"')
    base += JSON_BODY_BASE_BYTES
    cost = base + JSON_OBJECT_BYTES * (structural + quotes // 2 + 1)
    if room is None or cost <= room:
        return cost
    # Every string is at least one value: fewer than this many cannot be.
    floor = base + JSON_OBJECT_BYTES * (max(0, quotes - backslashes) // 2 + 1)
    if floor > room:
        return floor
    strings = inside = 0
    for match in _JSON_STRING.finditer(raw):
        start, end = match.span()
        strings += 1
        inside += sum(raw.count(token, start, end) for token in _JSON_STRUCTURAL)
    return base + JSON_OBJECT_BYTES * (structural - inside + strings + 1)


async def read_json_body(
    request: web.Request,
    daemon: "Sandboxd",
    limit: int,
    *,
    exempt: bool = False,
) -> bytearray:
    """A JSON route's body, at most ``limit`` bytes: 413 by ``Content-Length`` before
    reading and past ``limit`` while reading, read into one local buffer (never cached on the
    request), and held in the daemon's JSON budget (``BodyHold``, the request's ``BODY_HOLD``)
    from before its first byte at its size (``limit`` when it has no length) and once read at its
    ``json_cost``."""
    declared = request.content_length
    if declared is not None and declared > limit:
        raise ApiError(413, "payload_too_large", f"the body is over {limit} bytes")
    hold = BODY_HOLD.get()
    if hold is None:
        hold = BodyHold(daemon, exempt=exempt)
        BODY_HOLD.set(hold)
    hold.grow(limit if declared is None else declared)
    body = bytearray(declared or 0)
    size = 0
    while chunk := await request.content.read(UPLOAD_READ_CHUNK):
        end = size + len(chunk)
        if end > limit:
            raise ApiError(413, "payload_too_large", f"the body is over {limit} bytes")
        body[size:end] = chunk
        size = end
    del body[size:]
    hold.grow(json_cost(body, None if exempt else daemon.json_budget))
    return body


async def read_upload_body(
    request: web.Request, spool: str | None = None
) -> bytearray | SpooledBody:
    """An upload body, read from the request's stream into a local buffer and never cached on
    the request: aiohttp's ``request.read()`` keeps the body on the request, which an
    idle keep-alive connection holds after the response, outside the uploads bound. At most
    ``MAX_BODY_BYTES``: exactly 64 MiB is accepted, one byte more is 413.

    The buffer is the one copy of the body sandboxd holds: sized once from
    ``Content-Length`` when there is one (a chunked body grows it), filled in place and returned
    as it is, never copied into ``bytes``. With ``spool`` (a shared slot's directory on its own
    disk) the body is written there as it arrives instead (``SpooledBody``); a slot
    whose disk cannot take it answers 413 ``payload_too_large``."""
    limit = MAX_BODY_BYTES
    declared = request.content_length
    if declared is not None and declared > limit:
        raise ApiError(413, "payload_too_large", "the body is over 64 MiB")
    if spool is not None:
        return await _spool_upload_body(request, spool, limit)
    body = bytearray(declared or 0)
    size = 0
    while chunk := await request.content.read(UPLOAD_READ_CHUNK):
        end = size + len(chunk)
        if end > limit:
            raise ApiError(413, "payload_too_large", "the body is over 64 MiB")
        body[size:end] = chunk
        size = end
    del body[size:]
    return body


async def _spool_upload_body(
    request: web.Request, spool: str, limit: int
) -> SpooledBody:
    try:
        body = SpooledBody(spool)
    except OSError as exc:
        raise ApiError(
            503, "transcript_unavailable", f"the upload cannot be spooled: {exc}"
        ) from exc
    try:
        while chunk := await request.content.read(UPLOAD_READ_CHUNK):
            if body.size + len(chunk) > limit:
                raise ApiError(413, "payload_too_large", "the body is over 64 MiB")
            try:
                body.append(chunk)
            except OSError as exc:
                if exc.errno not in (errno.ENOSPC, errno.EDQUOT):
                    raise
                raise ApiError(
                    413, "payload_too_large", "the slot's disk cannot hold the body"
                ) from exc
    except BaseException:
        body.close()
        raise
    return body


# A stored body is sent from its file at most this much at a time, and an inline
# stream is base64-encoded this much (whole 3-byte groups) at a time.
RESPONSE_WRITE_BYTES = 256 * 1024
INLINE_ENCODE_BYTES = 3 * 64 * 1024


@dataclass(frozen=True)
class InlineStream:
    """A view's ``<stream>_b64`` before it is read: the stored output's first
    ``INLINE_STREAM_BYTES``, base64-encoded by ``send_view`` as it sends them."""

    digest: str | None


async def send_view(
    request: web.Request, store: Store, view: Mapping[str, Any], status: int
) -> web.StreamResponse:
    """An exec view as JSON, the bytes ``web.json_response`` sends for it once its inline streams
    are encoded; those (the view's last fields) are encoded from their stored files
    ``INLINE_ENCODE_BYTES`` at a time as they are sent, each write drained before the next.
    A view without them is sent as it is."""
    inline = [
        (key, value) for key, value in view.items() if isinstance(value, InlineStream)
    ]
    if not inline:
        return web.json_response(view, status=status)
    rest = {
        key: value for key, value in view.items() if not isinstance(value, InlineStream)
    }
    if not rest or list(view)[len(rest) :] != [key for key, _value in inline]:
        raise ValueError("a view's inline streams are its last fields")
    opened = []
    try:
        fields = []
        for key, value in inline:
            path = store.path_of(value.digest) if value.digest else None
            handle = open(path, "rb") if path is not None else None
            if handle is not None:
                opened.append(handle)
            size = (
                min(INLINE_STREAM_BYTES, os.fstat(handle.fileno()).st_size)
                if handle is not None
                else 0
            )
            fields.append((", " + json.dumps(key) + ': "').encode())
            fields.append((handle, size))
        head = json.dumps(rest)[:-1].encode()
        length = len(head) + 1
        for item in fields:
            length += len(item) if isinstance(item, bytes) else 4 * -(-item[1] // 3) + 1
        response = web.StreamResponse(status=status)
        response.content_type = "application/json"
        response.charset = "utf-8"
        response.content_length = length
        await response.prepare(request)
        if request.method != "HEAD":
            await response.write(head)
            for item in fields:
                if isinstance(item, bytes):
                    await response.write(item)
                    continue
                handle, left = item
                while left > 0:
                    chunk = handle.read(min(left, INLINE_ENCODE_BYTES))
                    if not chunk:
                        raise OSError("a stored stream is shorter than it was")
                    left -= len(chunk)
                    await response.write(base64.b64encode(chunk))
                await response.write(b'"')
            await response.write(b"}")
    finally:
        for handle in opened:
            handle.close()
    await response.write_eof()
    return response


async def stream_stored(
    request: web.Request, store: Store, digest: str, headers: Mapping[str, str]
) -> web.StreamResponse:
    """A stored output as a response body, sent from its file in the store
    ``RESPONSE_WRITE_BYTES`` at a time, each write drained before the next read: no
    response holds a body in memory. The file is opened before the response starts,
    so it is the stored output whatever happens to the name meanwhile."""
    path = store.path_of(digest)
    if path is None:
        raise ApiError(404, "output_not_found", "no such output")
    with open(path, "rb") as handle:
        response = web.StreamResponse(headers=dict(headers))
        response.content_type = "application/octet-stream"
        response.content_length = os.fstat(handle.fileno()).st_size
        await response.prepare(request)
        if request.method != "HEAD":
            while chunk := handle.read(RESPONSE_WRITE_BYTES):
                await response.write(chunk)
    await response.write_eof()
    return response


def build_app(
    daemon: Sandboxd, *, client_spki_sha256: str | None = None
) -> web.Application:
    @web.middleware
    async def guard(request: web.Request, handler):
        if client_spki_sha256 is not None:
            if not peer_allowed(
                request.transport.get_extra_info("ssl_object"), client_spki_sha256
            ):
                request.transport.close()
                raise web.HTTPForbidden()
        resource = request.match_info.route.resource
        if (
            daemon.runner_role
            and resource is not None
            and (request.method, resource.canonical) not in RUNNER_ROUTES
            and not (
                request.method == "HEAD"
                and ("GET", resource.canonical) in RUNNER_ROUTES
            )
        ):
            # SL-08 role runner: before the handler, so before any record or body read.
            return _error(
                ApiError(409, "role_refused", "a runner TD serves no data endpoint")
            )
        # This request's JSON body hold (none until its body is read), given back when it
        # is answered unless the operation it started keeps it.
        token = BODY_HOLD.set(None)
        try:
            return await handler(request)
        except ApiError as exc:
            return _error(exc)
        except web.HTTPRequestEntityTooLarge:
            return _error(ApiError(413, "payload_too_large", "the body is over 64 MiB"))
        except (ValueError, KeyError, TypeError) as exc:
            return _error(_bad(str(exc)))
        finally:
            hold = BODY_HOLD.get()
            BODY_HOLD.reset(token)
            if hold is not None and not hold.kept:
                hold.release()

    # The guest's aiohttp refuses a body of client_max_size bytes or more: + 1 so that exactly
    # 64 MiB is accepted (SL-02 "over 64 MiB"); one byte more is 413 here, in
    # json_body and in read_upload_body, whichever aiohttp version compares.
    app = web.Application(middlewares=[guard], client_max_size=MAX_BODY_BYTES + 1)

    async def json_body(
        request: web.Request, limit: int = JSON_BODY_BYTES, *, exempt: bool = False
    ) -> dict:
        # Read with its route's exact cap (whatever aiohttp's client_max_size comparison)
        # and held in the JSON budget; parsed from the one buffer.
        raw = await read_json_body(request, daemon, limit, exempt=exempt)
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise _bad("the body is not JSON") from exc
        finally:
            del raw
        if not isinstance(body, dict):
            raise _bad("the body is an object")
        return body

    async def get_session(request):
        return web.json_response(
            {
                "session": daemon.session,
                "signature": daemon.session_signature,
                "issuer_cert_pem": daemon.session["keys"]["issuer_cert_pem"],
                "serving_cert_pem": daemon.serving_cert_pem,
            }
        )

    async def get_state(request):
        return web.json_response(daemon.view())

    async def post_begin(request):
        return web.json_response(await daemon.begin(await json_body(request)))

    async def post_exec(request):
        status, view = await daemon.exec(await json_body(request), inline=False)
        return await send_view(request, daemon.store, view, status)

    async def get_exec(request):
        entry = daemon.execs.get(request.match_info["exec_id"])
        if entry is None:
            raise ApiError(404, "output_not_found", "no such exec")
        wait = int(request.query.get("wait_seconds", "0"))
        if not 0 <= wait <= MAX_WAIT_SECONDS:
            raise _bad("wait_seconds is 0..30")
        status, view = await daemon.exec_view(entry, wait, inline=False)
        return await send_view(request, daemon.store, view, status)

    async def post_processes(request):
        return web.json_response(await daemon.start_process(await json_body(request)))

    async def get_process(request):
        return web.json_response(daemon.process_view(request.match_info["process_id"]))

    async def delete_process(request):
        return web.json_response(
            await daemon.stop_process(
                request.match_info["process_id"], dict(request.query)
            )
        )

    async def put_files(request):
        body = await daemon.receive_upload(request)
        return web.json_response(await daemon.file_put(dict(request.query), body))

    async def _stored_body(
        request: web.Request, response: Mapping[str, Any], seq: int
    ) -> web.StreamResponse:
        digest = response.get("sha256") or response["archive"]["sha256"]
        return await stream_stored(
            request,
            daemon.store,
            digest,
            {
                "X-Sandbox-Record-Seq": str(seq),
                "X-Sandbox-Content-Sha256": digest,
            },
        )

    async def get_files(request):
        response, _body, seq = await daemon.file_get(
            dict(request.query), read_body=False
        )
        return await _stored_body(request, response, seq)

    async def get_stat(request):
        return web.json_response(await daemon.stat(dict(request.query)))

    async def put_tar(request):
        body = await daemon.receive_upload(request)
        return web.json_response(await daemon.tar_put(dict(request.query), body))

    async def get_tar(request):
        query = {k: v for k, v in request.query.items() if k != "exclude"}
        exclude = request.query.getall("exclude", [])
        response, _body, seq = await daemon.tar_get(query, exclude, read_body=False)
        return await _stored_body(request, response, seq)

    async def post_advance(request):
        return web.json_response(await daemon.advance(await json_body(request)))

    async def get_egress(request):
        return web.json_response(
            {
                "plan_sha256": daemon.session["egress"]["plan_sha256"],
                "phase": daemon.sequencer.phase,
                "revision": daemon.sequencer.revision,
                "candidate_started": daemon.sequencer.candidate_started,
                "fenced": daemon.link is None
                or bool(getattr(daemon.link, "fenced", daemon.link.fenced_for_life)),
            }
        )

    async def get_records(request):
        try:
            start = int(request.query.get("from_seq", "0"))
            limit = int(request.query.get("limit", "1000"))
        except ValueError as exc:
            raise _bad("from_seq and limit are integers") from exc
        if start < 0 or not 1 <= limit <= 1000:
            raise _bad("from_seq >= 0 and 1 <= limit <= 1000")
        return web.json_response(daemon.sequencer.records(start, limit))

    async def get_output(request):
        digest = request.match_info["sha256"]
        if ss.is_hex64(digest) and daemon.store.path_of(digest) is not None:
            return await stream_stored(request, daemon.store, digest, {})
        data = None
        if daemon.variant is not None and ss.is_hex64(digest):
            # The OpenShell variant's TD-held export blobs (capture files, read-back
            # projections, the configuration files),
            # read by sandbox-api's final sync.
            data = await asyncio.get_running_loop().run_in_executor(
                None, daemon.variant.held_blob, digest
            )
        if data is None:
            raise ApiError(404, "output_not_found", "no such output")
        return web.Response(body=data, content_type="application/octet-stream")

    async def post_close(request):
        # Never refused for the JSON budget: a close's body is small, read one at a time.
        async with daemon._close_body:
            body = await json_body(request, CLOSE_BODY_BYTES, exempt=True)
        return web.json_response(await daemon.close(body))

    async def post_openshell_policy(request):
        # Only the OpenShell variant (isolated sandboxes only) serves its routes: any other
        # sandbox, every shared slot among them, refuses before the body is read.
        daemon._require_variant()
        return web.json_response(
            await daemon.openshell_policy(await json_body(request, POLICY_BODY_BYTES))
        )

    async def put_openshell_credentials(request):
        # An envelope is at most 96 KiB; its bytes are never logged. Read and
        # held as a JSON body is.
        daemon._require_variant()
        body = bytes(await read_json_body(request, daemon, JSON_BODY_BYTES))
        return web.json_response(
            await daemon.openshell_credentials(dict(request.query), body)
        )

    async def get_openshell(request):
        return web.json_response(daemon.openshell_view())

    app.router.add_get("/session", get_session)
    app.router.add_get("/state", get_state)
    app.router.add_post("/begin", post_begin)
    app.router.add_post("/exec", post_exec)
    app.router.add_get("/exec/{exec_id}", get_exec)
    app.router.add_post("/processes", post_processes)
    app.router.add_get("/processes/{process_id}", get_process)
    app.router.add_delete("/processes/{process_id}", delete_process)
    app.router.add_put("/files", put_files)
    app.router.add_get("/files", get_files)
    app.router.add_get("/stat", get_stat)
    app.router.add_put("/tar", put_tar)
    app.router.add_get("/tar", get_tar)
    app.router.add_post("/egress/advance", post_advance)
    app.router.add_get("/egress", get_egress)
    app.router.add_get("/records", get_records)
    app.router.add_get("/outputs/{sha256}", get_output)
    app.router.add_post("/close", post_close)
    app.router.add_post("/openshell/policy", post_openshell_policy)
    app.router.add_put("/openshell/credentials", put_openshell_credentials)
    app.router.add_get("/openshell", get_openshell)
    return app


def read_limit_ok(size: int) -> bool:
    return size <= READ_CAP_BYTES

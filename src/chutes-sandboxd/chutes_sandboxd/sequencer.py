"""The one sequencer: every record of a sandbox is appended here, in order, signed
with T over the ``sandbox-record`` domain and chained by ``prev_sha256``.

An append that cannot be made means the operation does not run (503 ``transcript_unavailable``;
an accept that would cross the records' line, ``TranscriptFull``, 409 ``transcript_full``).
The envelope (``egress_phase``, ``egress_revision``, ``candidate_started``) is the sequencer's
state at append time; a transition (the ``begin`` outcome, an advance outcome) updates that state
in the same locked section as its record, so no other record can interleave with it.

Every record is ``chutes.sandbox-record.v4``, for every role, or for the
OpenShell variant's session v5 ``chutes.sandbox-record.v5`` (``validate_record_v5``):
the sequencer serves only a session v4 or v5 and validates each record with ``validate_record_v4`` before charging
and signing it (v3's envelope and rules, an ``open`` naming the boundary and, in a shared slot's
chain, the ``cotenancy`` event). A runner TD's runner-observed records (SL-19 appends)
are validated with ``mode="intake"`` (no content); every other
record, a runner TD's sandboxd- and egress-observed ones included, with
``mode="full"``. ``mono_end_ns`` is read under the append lock, so the records' ends never
decrease (v3's ``clock`` rule).

A record is charged to the store at its memory cost (the store's limit bounds
sandboxd's memory): its canonical bytes and signature, plus ``RECORD_KEPT_BYTES`` for what the
record itself and a light operation's state keep in memory beyond them, plus, on the accept of
an operation that keeps more for the sandbox's life, ``OPERATION_KEPT_BYTES``. The constants
cover each kind of operation's measured cost with a fifth for the allocator
(``test_sandboxd_memory``: what it keeps, in a process of its own, is at most 1/1.2 of what it is
charged).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss

from .store import Store, StoreFull

# Measured (tracemalloc, real processes behind the fake podman): a file operation or a
# stat keeps about 4.1 KiB with its two records, a tar_get a little more, an exec 6.2 KiB, a
# background process's start, exit and objects 14.6 KiB with its three records; their records'
# canonical bytes and signatures are about 0.75-0.9 KiB each. Each kind is then charged at least
# 1.3 times what it keeps.
RECORD_KEPT_BYTES = 2304
OPERATION_KEPT_BYTES = {"exec": 3072, "process_start": 12288, "tar_get": 1024}


def record_charge(op: str, stage: str, encoded_bytes: int) -> int:
    """What a record of ``encoded_bytes`` canonical bytes costs the store."""
    charge = encoded_bytes + 88 + RECORD_KEPT_BYTES
    if stage == "accept":
        charge += OPERATION_KEPT_BYTES.get(op, 0)
    return charge


class TranscriptUnavailable(RuntimeError):
    """An append is impossible (the store is at its line, or the record is malformed)."""


class TranscriptFull(TranscriptUnavailable):
    """``transcript_full``: the append is impossible because the
    record would cross the store's records' line (``StoreFull``), not because the transcript is
    closed or the record malformed. Transcript room is never freed."""


@dataclass
class Clock:
    monotonic_ns: Callable[[], int] = time.monotonic_ns
    wall: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


class Sequencer:
    def __init__(
        self,
        session: Mapping[str, Any],
        transcript_key,
        store: Store,
        *,
        clock: Clock | None = None,
    ):
        self.session = session
        self.session_sha256 = ss.session_sha256(session)
        self.sandbox_id = session["sandbox_id"]
        self.version = ss.session_version(session)
        if self.version not in (4, 5):
            raise ValueError("sandboxd sequences session v4 (or the variant's v5) only")
        self.key = transcript_key
        self.store = store
        self.clock = clock or Clock()
        self.lock = asyncio.Lock()
        self.entries: list[dict] = []
        self.prev = ss.ZERO_SHA256
        self.phase = "bootstrap"
        self.revision = 0
        self.candidate_started = False
        self.closed = False
        self.appended = asyncio.Condition(self.lock)

    @property
    def head(self) -> dict | None:
        if not self.entries:
            return None
        return {"seq": len(self.entries) - 1, "sha256": self.prev}

    async def append(
        self, op: str, stage: str, data: Mapping[str, Any], **kwargs
    ) -> dict:
        async with self.lock:
            return self.append_locked(op, stage, data, **kwargs)

    def append_locked(
        self,
        op: str,
        stage: str,
        data: Mapping[str, Any],
        *,
        request_id: str | None = None,
        caller_kind: str | None = None,
        observer: str = "sandboxd",
        terminal: bool = False,
        mono_start_ns: int | None = None,
        transition: Mapping[str, Any] | None = None,
    ) -> dict:
        """Append one record (the caller holds ``self.lock``); returns the record."""
        if self.closed:
            raise TranscriptUnavailable("the transcript is closed")
        state = (self.phase, self.revision, self.candidate_started)
        if transition:
            self.phase = transition.get("phase", self.phase)
            self.revision = transition.get("revision", self.revision)
            self.candidate_started = self.candidate_started or bool(
                transition.get("candidate_started", False)
            )
        now = self.clock.monotonic_ns()
        record = {
            "schema": ss.RECORD_SCHEMA_V5 if self.version == 5 else ss.RECORD_SCHEMA_V4,
            "sandbox_id": self.sandbox_id,
            "session_sha256": self.session_sha256,
            "seq": len(self.entries),
            "prev_sha256": self.prev,
            "op": op,
            "stage": stage,
            "request_id": request_id,
            "caller_kind": caller_kind,
            "egress_phase": self.phase,
            "egress_revision": self.revision,
            "candidate_started": self.candidate_started,
            "observer": observer,
            "mono_start_ns": mono_start_ns if mono_start_ns is not None else now,
            "mono_end_ns": now,
            "wall_time": ss.wall_time(self.clock.wall()),
            "data": dict(data),
        }
        try:
            validate = (
                ss.validate_record_v5 if self.version == 5 else ss.validate_record_v4
            )
            validate(
                record,
                session=self.session,
                mode="intake" if observer == "runner" else "full",
            )
            encoded = ss.canonical(record)
            self.store.charge(record_charge(op, stage, len(encoded)), terminal=terminal)
        except (ss.SessionError, StoreFull) as exc:
            if transition:
                self.phase, self.revision, self.candidate_started = state
            if isinstance(exc, StoreFull):
                raise TranscriptFull(str(exc)) from exc
            raise TranscriptUnavailable(str(exc)) from exc
        signature = ss.sign_record(record, self.key)
        self.entries.append({"record": record, "signature": signature})
        self.prev = ss.record_link(record, signature)
        if op == "close" and stage == "outcome":
            self.closed = True
        self.appended.notify_all()
        return record

    def records(self, from_seq: int = 0, limit: int = 1000) -> dict:
        limit = max(1, min(limit, 1000))
        return {
            "records": self.entries[from_seq : from_seq + limit],
            "head": self.head,
        }

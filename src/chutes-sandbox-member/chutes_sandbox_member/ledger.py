"""memberd's one sequencer: the member ledger.

Every record is ``chutes.sandbox-member-record.v1``, or ``.v2`` under a member session v2 (what
the agent's claims sign; ``member_open``, ``slot_open`` and ``slot_prepare`` then name the
member's runtime, which the agent puts in the data and the v2 rules hold to the member
session's), signed by L over the
``sandbox-member-record`` domain and chained as a transcript is (``prev_sha256`` the link of the
record before it, 32 zero bytes at seq 0). ``member_open`` is seq 0, appended by memberd itself at
its start; ``slot_prepare``, ``slot_open``, ``slot_close``, ``slot_discard`` and ``member_close``
are appended at the agent's request with ``expect_head`` (``append``): the record is appended only
when the ledger's head is still that head, so a ``slot_open`` chains on the
``ledger_head_at_start`` the slot's session names. ``slot_prepare`` and ``slot_discard``
record a prepared slot made ahead of any start and the teardown of one no
start took; the walk counts a prepared slot's capacity from its ``slot_prepare`` on.
memberd's own ``member_close`` (``reason: "sigterm"``, when the VM shuts down before the agent
released it) goes through the same compare against its current head.

Before it signs a record, memberd checks it as a verifier will: ``validate_any_member_record``,
then the walk rules of ``check_member_ledger`` (the trust domain, the slot states, the shape's
capacity with quarantined slots still counted, ``member_close`` last). A record the rules refuse
is never signed and the ledger is unchanged (the walk refuses before it records anything; the
only rule it checks after, ``clock``, cannot fail because memberd stamps ``mono_ns`` itself, never
below the session's anchor or the previous record). So the ledger memberd serves always walks
``open`` or ``sealed``.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from cryptography.hazmat.primitives.asymmetric import ed25519

# A boot's ledger is bounded (each record is about 1 KiB; a member reuses its slots).
MAX_RECORDS = 65536
AGENT_KINDS = (
    "slot_prepare",
    "slot_open",
    "slot_close",
    "slot_discard",
    "member_close",
)


class LedgerError(RuntimeError):
    """An append that is not made: the ledger is unchanged."""


class StaleHead(LedgerError):
    """The ledger's head is not the append's ``expect_head``."""


class Sealed(LedgerError):
    """``member_close`` sealed the ledger."""


class Refused(LedgerError):
    """The record does not meet the member ledger's rules (or the ledger is full)."""


class Ledger:
    """One shared VM's member ledger, from ``member_open`` on."""

    def __init__(
        self,
        member_session: Mapping[str, Any],
        session_signature: str,
        ledger_key: ed25519.Ed25519PrivateKey,
        *,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        wall: Callable[[], str] = ss.wall_time,
        max_records: int = MAX_RECORDS,
    ):
        ss.validate_any_member_session(member_session)
        if (
            ss.transcript_public_hex(ledger_key)
            != member_session["keys"]["ledger_ed25519"]
        ):
            raise ValueError("L is not the ledger key the member session names")
        self.session = member_session
        # The member session's version picks the records' schema (v1 or v2).
        self.record_schema = (
            ss.MEMBER_RECORD_SCHEMA_V2
            if ss.member_session_version(member_session) == 2
            else ss.MEMBER_RECORD_SCHEMA_V1
        )
        self.session_signature = session_signature
        self.member_id = member_session["member_id"]
        self.digest = ss.session_sha256(member_session)
        self._key = ledger_key
        self._monotonic_ns = monotonic_ns
        self._wall = wall
        self._max = max_records
        # The verifier's own walk (sandbox_session's member ledger rules), stepped before each
        # signature: memberd never signs a record a verifier would refuse.
        self._walk = ss._LedgerWalk(member_session)
        self.entries: list[dict] = []
        self.prev = ss.ZERO_SHA256
        self._last_mono = member_session["monotonic_anchor_ns"]

    # views ------------------------------------------------------------------------------------

    @property
    def head(self) -> dict | None:
        if not self.entries:
            return None
        return {"seq": len(self.entries) - 1, "sha256": self.prev}

    @property
    def sealed(self) -> bool:
        return self._walk.close is not None

    @property
    def live(self) -> int:
        """Slots opened and not closed at the head (a session's ``cotenants_at_start``)."""
        return len(self._walk.live)

    def view(self) -> dict:
        return {
            "head": self.head,
            "live": self.live,
            "state": "sealed" if self.sealed else "open",
        }

    def records(self, from_seq: int = 0, limit: int = 1000) -> dict:
        limit = max(1, min(limit, 1000))
        return {
            "records": self.entries[from_seq : from_seq + limit],
            "head": self.head,
        }

    # appends ----------------------------------------------------------------------------------

    def open(self, data: Mapping[str, Any]) -> dict:
        """``member_open`` (seq 0), at memberd's start."""
        if self.entries:
            raise Refused("member_open is seq 0 only")
        return self._append("member_open", data)

    def append(
        self,
        kind: str,
        data: Mapping[str, Any],
        *,
        expect_head: Mapping[str, Any] | None,
    ) -> dict:
        """The agent's compare-and-append of one ``slot_prepare``, ``slot_open``,
        ``slot_close``, ``slot_discard`` or ``member_close``: Sealed, StaleHead (the head is not
        ``expect_head``) or Refused, else the link after the record, ``{seq, sha256}``.
        """
        if kind not in AGENT_KINDS:
            raise Refused(f"the agent appends no {kind!r}")
        if self.sealed:
            raise Sealed("the member ledger is sealed")
        if expect_head is None or dict(expect_head) != self.head:
            raise StaleHead(f"the head is {self.head}, not {expect_head}")
        return self._append(kind, data)

    def close(self, reason: str, *, egress_slice_oom: dict | None = None) -> dict:
        """memberd's own ``member_close`` at its current head (``sigterm``), with the egress
        slice's OOM counters as read (``slices.egress_slice_oom``; null when unread)."""
        head = self.head
        return self.append(
            "member_close",
            {
                "egress_slice_oom": egress_slice_oom,
                "head_sha256": self.prev,
                "reason": reason,
                "records": len(self.entries),
            },
            expect_head=head,
        )

    def _append(self, kind: str, data: Mapping[str, Any]) -> dict:
        if len(self.entries) >= self._max:
            raise Refused("the member ledger is full")
        seq = len(self.entries)
        mono = max(self._monotonic_ns(), self._last_mono)
        record = {
            "schema": self.record_schema,
            "member_id": self.member_id,
            "member_session_sha256": self.digest,
            "seq": seq,
            "prev_sha256": self.prev,
            "kind": kind,
            "mono_ns": mono,
            "wall_time": self._wall(),
            "data": dict(data),
        }
        try:
            ss.validate_any_member_record(record, member_session=self.session)
        except ss.SessionError as exc:
            raise Refused(str(exc)) from exc
        try:
            self._walk.step(record)
        except ss.BundleFailure as exc:
            raise Refused(f"{exc.failure}: {exc.detail}") from exc
        signature = ss.sign_member_record(record, self._key)
        self.entries.append({"record": record, "signature": signature})
        self.prev = ss.record_link(record, signature)
        self._last_mono = mono
        return {"seq": seq, "sha256": self.prev}

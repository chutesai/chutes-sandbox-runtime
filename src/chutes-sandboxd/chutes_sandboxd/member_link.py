"""The client side of memberd's local socket, used by the agent and by a
shared slot's sandboxd.

memberd (``chutes_sandbox_member``, ``chutes-sandbox-member.service``) serves a root-only socket,
``/run/chutes-sandbox/member/ledger.sock`` (0600): one JSON line per connection, one JSON line in
answer.

* ``{"op": "head"}``: ``{"status": "ok", "head": {seq, sha256}, "live": n, "state": "open" |
  "sealed"}``, the member ledger's last link, the number of slots live there (opened and not
  closed) and whether ``member_close`` sealed it. The agent and every ``chutes-sandboxd@`` (or
  ``chutes-sandboxd-warm@``) unit may ask.
* ``{"op": "append", "kind", "data", "expect_head": {seq, sha256}}``: the agent's compare-and-
  append. memberd appends the record (``slot_prepare``, ``slot_open``, ``slot_close``,
  ``slot_discard`` or ``member_close``) only
  when its head is still ``expect_head``; it answers ``{"status": "ok", "link": {seq, sha256},
  ...}`` with the link after the new record, ``{"status": "stale", ...}`` with the current head
  when the head has moved, ``{"status": "sealed"}`` after ``member_close``, or ``{"status":
  "refused", "reason"}`` for a record the member ledger's rules refuse. Only the agent may
  append.

So a ``slot_open`` always chains on the ``ledger_head_at_start`` its session names: the agent
reads the head, builds and signs the session over it, and appends with that head as
``expect_head``; if another record got in between, memberd refuses and the agent starts over
from the new head. A slot's sandboxd reads ``b``, the head its ``cotenancy`` event names, only
after its container's exit is confirmed (``chutes_sandboxd.close``).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss

MEMBER_RUN_DIR = Path("/run/chutes-sandbox/member")
MEMBER_SOCKET = MEMBER_RUN_DIR / "ledger.sock"
MAX_LINE = 1 << 20
REQUEST_TIMEOUT_SECONDS = 10.0
# sandboxd's read of b after its container stopped.
HEAD_READ_SECONDS = 0.5
APPEND_KINDS = (
    "slot_prepare",
    "slot_open",
    "slot_close",
    "slot_discard",
    "member_close",
)


class MemberLinkError(RuntimeError):
    """memberd could not be reached or answered with something else than its protocol."""


class StaleHead(MemberLinkError):
    """memberd's head is not the append's ``expect_head``: it carries the current view."""

    def __init__(self, view: Mapping[str, Any]):
        super().__init__(f"the member ledger's head moved to {view.get('head')}")
        self.view = dict(view)


class LedgerSealed(MemberLinkError):
    """``member_close`` sealed the ledger: nothing is appended any more."""


class AppendRefused(MemberLinkError):
    """memberd refused the record (the member ledger's rules)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _head_ok(value: Any) -> dict:
    if (
        not isinstance(value, dict)
        or set(value) != {"seq", "sha256"}
        or type(value["seq"]) is not int
        or value["seq"] < 0
        or not ss.is_hex64(value["sha256"])
    ):
        raise MemberLinkError(f"memberd named no ledger head: {value!r}")
    return {"seq": value["seq"], "sha256": value["sha256"]}


def view_ok(answer: Mapping[str, Any]) -> dict:
    """The ``{head, live, state}`` of an answer, checked."""
    live, state = answer.get("live"), answer.get("state")
    if type(live) is not int or live < 0 or state not in ("open", "sealed"):
        raise MemberLinkError(f"memberd's view is malformed: {dict(answer)!r}")
    return {"head": _head_ok(answer.get("head")), "live": live, "state": state}


async def request(
    path: Path, message: Mapping[str, Any], timeout: float = REQUEST_TIMEOUT_SECONDS
) -> dict:
    """One request over memberd's socket: write one canonical JSON line, read one line back.
    MemberLinkError for an unreachable socket, a timeout or an answer that is not an object.
    """

    async def exchange() -> bytes:
        reader, writer = await asyncio.open_unix_connection(str(path), limit=MAX_LINE)
        try:
            writer.write(ss.canonical(dict(message)) + b"\n")
            await writer.drain()
            return await reader.readline()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ConnectionError):
                pass

    try:
        line = await asyncio.wait_for(exchange(), timeout)
    except (OSError, ConnectionError, asyncio.TimeoutError, ValueError) as exc:
        raise MemberLinkError(f"memberd's socket did not answer: {exc!r}") from exc
    try:
        answer = json.loads(line)
    except ValueError as exc:
        raise MemberLinkError("memberd's answer is not JSON") from exc
    if not isinstance(answer, dict):
        raise MemberLinkError("memberd's answer is not an object")
    return answer


class MemberLink:
    """The agent's client: ``head`` and the compare-and-``append``."""

    def __init__(
        self, path: Path = MEMBER_SOCKET, *, timeout: float = REQUEST_TIMEOUT_SECONDS
    ):
        self.path = path
        self.timeout = timeout

    async def head(self) -> dict:
        """``{head: {seq, sha256}, live, state}`` now."""
        answer = await request(self.path, {"op": "head"}, self.timeout)
        if answer.get("status") != "ok":
            raise MemberLinkError(f"memberd refused head: {answer!r}")
        return view_ok(answer)

    async def append(
        self, kind: str, data: Mapping[str, Any], *, expect_head: Mapping[str, Any]
    ) -> dict:
        """Append one record when the head is still ``expect_head``; returns the link after it,
        ``{seq, sha256}``. StaleHead (with the current view), LedgerSealed or AppendRefused.
        """
        if kind not in APPEND_KINDS:
            raise ValueError(f"the agent appends no {kind!r}")
        answer = await request(
            self.path,
            {
                "op": "append",
                "kind": kind,
                "data": dict(data),
                "expect_head": _head_ok(dict(expect_head)),
            },
            self.timeout,
        )
        status = answer.get("status")
        if status == "ok":
            return _head_ok(answer.get("link"))
        if status == "stale":
            raise StaleHead(view_ok(answer))
        if status == "sealed":
            raise LedgerSealed("the member ledger is sealed")
        if status == "refused":
            raise AppendRefused(str(answer.get("reason"))[:300])
        raise MemberLinkError(f"memberd answered {answer!r}")


async def read_head(
    path: Path = MEMBER_SOCKET, timeout: float = HEAD_READ_SECONDS
) -> dict | None:
    """sandboxd's read of the ledger head ``b``: ``{seq, sha256}``, or None when memberd does not
    answer in ``timeout`` seconds or answers with anything else (the ``cotenancy`` event then
    names ``ledger_head: null``)."""
    try:
        answer = await request(path, {"op": "head"}, timeout)
        if answer.get("status") != "ok":
            return None
        return view_ok(answer)["head"]
    except MemberLinkError:
        return None

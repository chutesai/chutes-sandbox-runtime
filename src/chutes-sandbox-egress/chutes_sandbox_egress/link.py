"""The egress service's side of the link to sandboxd.

JSON lines over ``/run/chutes-sandbox/<id>/egress/egress.sock``. The service sends ``hello`` and
its ``health``, then every ``admit``/``end``/``summary``/``health`` as a request answered by an
``ack`` carrying the record's seq. sandboxd sends ``init`` (the plan), ``apply`` (a phase, with
or without the outgoing phase's summary) and ``fence``. On ``apply`` the service swaps the policy,
cuts every open connection (``egress_end {cut}`` each, waiting for each seq), submits the outgoing
phase's ``egress_summary`` and replies ``applied {revision, cut}``. On ``fence`` it cuts
everything, submits the final summary and health, and replies ``fenced``. When the link drops the
service fences itself for good and cuts every connection without records (sandboxd writes the
fallback records).

A runner TD's ``init`` (session v2) also names the session's ``api_endpoint {address, port}``,
the one destination the API relay may reach; every other ``init`` names none, and
a relay without an endpoint denies every connection.

Every denial is reported first, ``denied {revision, reason, dest, port}`` (no
answer), with the policy revision it is counted under; the transport's write buffer is kept
empty (``set_write_buffer_limits(high=0)``), so ``flushed`` returns once a report is in the
kernel, and the denial takes effect only then (``Policy``): a DNS refusal is answered only
then, and a refused connection reset then, or at once when the link is lost first, as every
connection is at a link loss (``Broker._deny``). sandboxd keeps the reports per
revision and drops a revision's once it records this service's summary of it: each summary
names its ``revision``. If this service dies, or is stopped, before its summary, sandboxd's own
summary carries what was reported. A report that cannot be written (the link is lost) is
refused, and its denial is neither counted nor made.

A prepared slot's service starts with the slot, before any start: it connects
to the link socket its slot's waiting sandboxd bound (``chutes_sandboxd.egress_link.bind_link_socket``)
and waits there, fenced, until that sandboxd takes its handoff and accepts the link. ``start`` with
``first_ack_seconds=None`` waits that long for its first health's answer, and ``connected`` is
called once the connection and its ``hello`` and ``health`` are written (the unit's READY=1 for a
prepared slot). ``start`` also connects again every ``LINK_RETRY_SECONDS`` while the socket is
absent or nothing listens on it, for at most ``LINK_WAIT_SECONDS`` (below the unit's
``TimeoutStartSec=30``). Only the connect is retried: a link sandboxd accepted and then closed (a
refused peer, a second link) is lost. A cold start begins the service after its
sandboxd serves, so its first connect succeeds and its first health is answered at once.
"""

from __future__ import annotations

import asyncio
import itertools
import json
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss

from .policy import Policy

REQUEST_TIMEOUT_SECONDS = 30
MAX_LINE = 1 << 20
# How long, and how often, the first connect waits for sandboxd's link socket (the docstring).
LINK_WAIT_SECONDS = 25.0
LINK_RETRY_SECONDS = 0.005


class LinkLost(RuntimeError):
    pass


def api_endpoint_of(init: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The relay endpoint an ``init`` names: ``{address, port}``, or None (none, or malformed)."""
    if "api_endpoint" not in init:
        return None
    try:
        return dict(ss.api_endpoint_ok(init["api_endpoint"]))
    except ss.SessionError:
        return None


class SandboxdLink:
    def __init__(self, path: Path, policy: Policy, *, connect=None):
        self.path = path
        self.policy = policy
        self._connect = connect or (
            lambda: asyncio.open_unix_connection(str(path), limit=MAX_LINE)
        )
        self.broker = None
        self.reader = None
        self.writer = None
        self._ids = itertools.count(1)
        self._waiting: dict[int, asyncio.Future] = {}
        self._tasks: set[asyncio.Task] = set()
        self.lost = asyncio.Event()
        # The API relay's one destination, from a runner TD's init; None everywhere else.
        self.api_endpoint: Mapping[str, Any] | None = None

    async def start(
        self,
        *,
        wait_seconds: float = LINK_WAIT_SECONDS,
        retry_seconds: float = LINK_RETRY_SECONDS,
        first_ack_seconds: float | None = REQUEST_TIMEOUT_SECONDS,
        connected=None,
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait_seconds
        while True:
            try:
                self.reader, self.writer = await self._connect()
                break
            except (FileNotFoundError, ConnectionRefusedError):
                # sandboxd does not serve the link yet (a warm start's service, the docstring)
                if loop.time() + retry_seconds > deadline:
                    raise
                await asyncio.sleep(retry_seconds)
        # No report waits in this process's buffer (``flushed``).
        self.writer.transport.set_write_buffer_limits(high=0)
        self._tasks.add(asyncio.ensure_future(self._read()))
        await self._send({"type": "hello"})
        await self.health(timeout=first_ack_seconds, written=connected)

    def _first_health(self) -> dict:
        return {
            "type": "health",
            "restarts": 0,
            "dot_failures": self.policy.dot_failures,
            "fenced": self.policy.fenced,
        }

    async def _send(self, message: Mapping[str, Any]) -> None:
        if self.writer is None:
            raise LinkLost("the link is closed")
        self.writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        await self.writer.drain()

    def report_denial(
        self, revision: int, reason: str, dest: str, port: int | None
    ) -> bool:
        """``denied`` to sandboxd, written now: False when the link is lost (or not up)."""
        writer = self.writer
        if self.lost.is_set() or writer is None or writer.transport.is_closing():
            # a transport already lost drops what is written to it
            return False
        message = {
            "type": "denied",
            "revision": revision,
            "reason": reason,
            "dest": dest,
            "port": port,
        }
        try:
            writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        except (ConnectionError, RuntimeError):
            return False
        return True

    def backlog(self) -> int:
        """Bytes written to the link that the kernel has not taken."""
        writer = self.writer
        if writer is None:
            return 0
        return writer.transport.get_write_buffer_size()

    async def flushed(self) -> bool:
        """Until every report is in the kernel: True, or False when the link is lost first."""
        writer = self.writer
        if writer is None or self.lost.is_set() or writer.transport.is_closing():
            return False
        if writer.transport.get_write_buffer_size():
            try:
                await writer.drain()
            except (ConnectionError, RuntimeError):
                return False
        return (
            not self.lost.is_set()
            and not writer.transport.is_closing()
            and not writer.transport.get_write_buffer_size()
        )

    async def request(
        self,
        message: Mapping[str, Any],
        *,
        timeout: float | None = REQUEST_TIMEOUT_SECONDS,
        written=None,
    ) -> dict:
        """One request and its ``ack``; ``timeout`` None waits for it as long as the link lives
        (a prepared slot's first health, the module docstring); ``written`` is called once the
        request is in the kernel."""
        if self.lost.is_set():
            raise LinkLost("the link is lost")
        ident = next(self._ids)
        future = asyncio.get_running_loop().create_future()
        self._waiting[ident] = future
        try:
            await self._send({**message, "id": ident})
            if written is not None:
                written()
            return await asyncio.wait_for(future, timeout)
        finally:
            self._waiting.pop(ident, None)

    async def admit(self, conn: Mapping[str, Any]) -> dict:
        return await self.request({"type": "admit", **conn})

    async def end(
        self, conn_id: int, bytes_up: int, bytes_down: int, outcome: str
    ) -> int:
        reply = await self.request(
            {
                "type": "end",
                "conn_id": conn_id,
                "bytes_up": bytes_up,
                "bytes_down": bytes_down,
                "outcome": outcome,
            }
        )
        return int(reply.get("seq", -1))  # -1: sandboxd refused to record it

    async def summary(self, summary: Mapping[str, Any]) -> int:
        reply = await self.request({"type": "summary", **summary})
        return int(reply.get("seq", -1))  # -1: sandboxd refused to record it

    async def health(
        self, *, timeout: float | None = REQUEST_TIMEOUT_SECONDS, written=None
    ) -> int:
        reply = await self.request(
            self._first_health(), timeout=timeout, written=written
        )
        return int(reply.get("seq", -1))

    async def _read(self) -> None:
        try:
            while True:
                line = await self.reader.readline()
                if not line:
                    break
                message = json.loads(line)
                kind = message.get("type")
                if kind == "ack":
                    future = self._waiting.get(message.get("id"))
                    if future is not None and not future.done():
                        future.set_result(message)
                elif kind == "init":
                    self.policy.load_plan(
                        message.get("plan"), allow_v2=message.get("allow_v2") is True
                    )
                    self.api_endpoint = api_endpoint_of(message)
                elif kind == "apply":
                    self._spawn(self._apply(message))
                elif kind == "fence":
                    self._spawn(self._fence())
        except (ConnectionError, ValueError, asyncio.LimitOverrunError):
            pass
        finally:
            self._on_lost()

    def _spawn(self, coroutine) -> None:
        task = asyncio.ensure_future(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _on_lost(self) -> None:
        self.lost.set()
        self.policy.fenced = True
        self.writer = None
        for future in self._waiting.values():
            if not future.done():
                future.set_exception(LinkLost("the link is lost"))
        if self.broker is not None:
            self._spawn(self.broker.cut_all(record=False))

    async def _apply(self, message: Mapping[str, Any]) -> None:
        outgoing = {**self.policy.summary(), "revision": self.policy.revision}
        self.policy.reset_counters()
        self.policy.apply(message["to"], int(message["revision"]))
        cuts = await self.broker.cut_all() if self.broker is not None else []
        if message.get("summary"):
            await self.summary(outgoing)
        await self._send(
            {"type": "applied", "revision": int(message["revision"]), "cut": cuts}
        )

    async def _fence(self) -> None:
        self.policy.fenced = True
        cuts = await self.broker.cut_all() if self.broker is not None else []
        await self.summary({**self.policy.summary(), "revision": self.policy.revision})
        await self.health()
        await self._send({"type": "fenced", "cut": cuts})

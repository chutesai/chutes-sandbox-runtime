"""sandboxd's side of the egress link.

The egress service connects to ``/run/chutes-sandbox/<id>/egress/egress.sock`` (directory
``root:chutes-sbx-egress 0750``, socket 0660). sandboxd accepts a peer only when its
``SO_PEERCRED`` pid's cgroup is ``chutes-sandbox-egress@<id>.service`` and its uid is a systemd
dynamic user (never root), and only one connection per sandbox life: a reconnect leaves all
traffic fenced for the rest of the sandbox's life and is recorded (``egress_health`` with
``restarts`` and ``fenced``).

``<id>`` in the socket's path and in the peer's unit is the sandbox's
object key (``chutes_sandboxd.objects``): its sandbox id, or a prepared slot's token, under which
the agent started that slot's egress units before the sandbox id was known.

A prepared slot's sandboxd binds its link socket while it waits for its handoff
(``bind_link_socket``), so the slot's egress service, which the agent starts with the slot, connects
then and waits; sandboxd accepts that connection (the same peer check, the same one link per
sandbox life) only once it serves (``serve`` over the bound socket, after its ``open``), and it
answers the agent's handoff only once the link is up (``wait_linked``: the service's first health
recorded), what the service's READY=1 is to a cold start.

Messages are JSON lines. From the egress service: ``hello``, ``health``, ``admit`` (answered
``ok`` with the ``egress_accept`` seq, ``retry`` inside an advance window, or ``deny``),
``end``, ``summary``, ``applied`` and ``fenced``. From sandboxd: ``init``, ``apply`` and
``fence``. Every egress record is appended by sandboxd's sequencer before it is acknowledged.
When the link is down or silent past the fence bound, sandboxd stops the egress units and writes
the fallback records itself (``observer: "sandboxd"``; unknown counters are ``null``).

sandboxd appends only records its grammar allows: a ``summary`` only for the outgoing phase of
an open advance window or for sandboxd's own phase during the close fence, and a ``cut`` only
inside a window or after the close accept. Anything else is refused (not recorded); the fence
then falls back, so an egress service that took a phase sandboxd never recorded (an advance or
``begin`` settled ``outcome_unknown``) can never put that phase into the transcript.
The fallback stops the units with SIGKILL past its bound and checks that both are inactive; the
health it writes says ``fenced: true`` only when that stop is verified, and a transition whose
link failed is never recorded as completed. Ordinary ``health`` records are charged below the
store's reserve line, never to the reserve.

Every summary and cut is bound to the transition or fence generation it was checked in: the
generation changes when a window opens or closes, a fence starts or the fallback runs, and the
append re-checks it atomically, so a handler still waiting (on the counter read) when the
fallback settles its window can never append afterwards. On SIGTERM one absolute deadline bounds
the rest of the egress part of the close, the counter read included, also a read already running
when SIGTERM arrives; counters not read in time are unknown (``null``), so the close is still
signed within 5 s. A malformed ``applied`` reply is a link failure: the fallback runs. The
fallback first closes the link, so an egress service whose stop cannot be verified still sees the
drop, fences itself and cuts every connection it relays.

The egress service reports each denial before it takes effect (``denied
{revision, reason, dest, port}``, no answer), and sandboxd keeps them per slot in a tally per
policy revision (``DenialTally``), aggregated as the service's own counters are. A summary the
service sends names its revision, and once it is recorded the tally drops that revision (and any
earlier one). When the fallback writes the summary instead (the service died, was restarted
and refused, or went silent), the summary carries the tally of every revision no recorded
summary covered: the denials survive the service, with no gap (each was reported before the
container saw it) and no double count (a revision is in at most one summary). The fallback
half-closes the link (the service sees the drop and fences itself, while its reports already
written still arrive), stops the units, then reads the link to its end, bounded: the tally is
used only when the read reached a clean end of a link that was up (an unreadable rest, or none,
leaves the counts unknown, ``null``, and so does the bootstrap phase, whose summary
carries no counts). A report is held to the summary's rule for a denial (``ss.check_denial``),
which the service also counts by, so a value the workload shapes (an empty ``dest`` for the root
name, a connection to port 0, which the service resets uncounted) never breaks the link; a
report outside that rule is malformed, a link failure.

A runner TD (session v2): ``init`` also names the session's ``egress.api_endpoint``,
and an ``admit`` from the API relay (``route: "api"``) is recorded ``egress_accept {conn_id,
route, dest, phase}`` under the same phase, revision and reserve-line rules, only when its
``dest`` is that endpoint. Any relay admission in another role, or to another destination, is
denied with no record.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import struct
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss

from .objects import EGRESS_SERVICE, is_object_key

logger = logging.getLogger("chutes_sandboxd")

EGRESS_GROUP = "chutes-sbx-egress"
# systemd's DynamicUser= range (systemd.exec(5)).
DYNAMIC_UID_RANGE = range(61184, 65520)
MAX_LINE = 1 << 20
FENCE_BOUND_SECONDS = 10.0
SIGTERM_FENCE_BOUND_SECONDS = 2.0
# The fallback's unit stop: a graceful stop for this long, then SIGKILL and a
# verification for at most KILL_VERIFY_SECONDS more; on SIGTERM the graceful part is shorter,
# so the whole SIGTERM close fits its 5 s (fence 2 s + stop 1 s + verify 1 s).
STOP_GRACE_SECONDS = 2.0
SIGTERM_STOP_GRACE_SECONDS = 1.0
KILL_VERIFY_SECONDS = 1.0
# The netns counter read (nft) is bounded too; on SIGTERM by the deadline below.
COUNTER_BOUND_SECONDS = 10.0
# From SIGTERM, everything left of the close's egress part (the fence, the fallback's stop and
# the counter read) ends within this many seconds, so the close outcome is signed within the
# 5 s SIGTERM bound (sandboxd's __main__.SIGTERM_CLOSE_SECONDS).
SIGTERM_EGRESS_SECONDS = 4.5
# The fallback always has systemd stop the egress units, even once that deadline is spent: the
# stop gets at least this long (so the close still ends within 5 s of SIGTERM).
MIN_STOP_SECONDS = 0.5
# After the units' stop, the fallback reads the rest of the link (the service's last
# reports) for at most this long, within the SIGTERM deadline.
REPORT_DRAIN_SECONDS = 0.5
# A sandbox's phases bound its policy revisions; reports under more are a link failure.
MAX_TALLY_REVISIONS = 16


def hosted_variant_session(session: Mapping[str, Any]) -> bool:
    """A hosted agent sandbox of the OpenShell variant (session v5, role ``agent``), whose
    signed plan is ``chutes.sandbox-egress-plan.v2`` (the model relay)."""
    return ss.is_openshell_session(session) and session.get("role") == "agent"


class LinkDown(RuntimeError):
    pass


def bind_link_socket(
    socket_path: Path, *, group_gid: int | None = None
) -> socket.socket:
    """The link socket bound and listening (its directory ``root:chutes-sbx-egress 0750``, the
    socket 0660, as ``EgressLink.serve`` makes them), before sandboxd serves it: a prepared slot's
    waiting sandboxd. A stale socket of the key is replaced. OSError.
    """
    directory = socket_path.parent
    directory.mkdir(mode=0o750, parents=True, exist_ok=True)
    if group_gid is not None:
        os.chown(directory, 0, group_gid)
    os.chmod(directory, 0o750)
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass
    listening = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listening.bind(str(socket_path))
        if group_gid is not None:
            os.chown(socket_path, 0, group_gid)
        os.chmod(socket_path, 0o660)
        listening.listen(16)
        listening.setblocking(False)
    except BaseException:
        listening.close()
        raise
    return listening


def _report(message: Mapping[str, Any]) -> tuple[int, tuple]:
    """A ``denied`` report's revision and ``(reason, dest, port)``; ValueError when malformed
    (a link failure). The denial is held to the summary's own rule (``ss.check_denial``), the
    rule the egress service counts and reports by (``Policy.deny``), so every report it can
    send is taken, an empty ``dest`` (a query for the root name) included, and a report that
    breaks the rule can only come from a broken service."""
    revision = message.get("revision")
    reason, dest, port = message.get("reason"), message.get("dest"), message.get("port")
    try:
        if type(revision) is not int or revision < 0:
            raise ss.SessionError("denied.revision is an integer >= 0")
        ss.check_denial(reason, dest, port, "denied")
    except ss.SessionError as exc:
        raise ValueError(f"a malformed denial report: {exc}") from None
    return revision, (reason, dest, port)


class ResetIsEnd(asyncio.StreamReader):
    """The link's reader: a reset is the link's end, as an EOF is. A Unix socket is reset only
    when its peer closes with data of ours unread, and the kernel delivers everything the peer
    sent before it reports the reset, so every report is already in this reader's buffer (a
    plain StreamReader would raise on its next read and drop that buffer)."""

    def set_exception(self, exc: BaseException) -> None:
        if isinstance(exc, ConnectionResetError):
            self.feed_eof()
            return
        super().set_exception(exc)


class DenialTally:
    """The denials an egress service reported, per policy revision: as its ``Policy`` counts
    them, the total and the first ``ss.MAX_SUMMARY_DENIED`` distinct ``(reason, dest, port)``
    with their counts."""

    def __init__(self):
        self._revisions: dict[int, list] = {}

    def add(self, revision: int, key: tuple) -> None:
        """One report; ValueError (a link failure) for a revision past ``MAX_TALLY_REVISIONS``
        uncovered ones, which no sandbox's phases reach."""
        if (
            revision not in self._revisions
            and len(self._revisions) >= MAX_TALLY_REVISIONS
        ):
            raise ValueError(
                f"denial reports under more than {MAX_TALLY_REVISIONS} revisions"
            )
        total, denied = self._revisions.setdefault(revision, [0, {}])
        self._revisions[revision][0] = total + 1
        if key in denied:
            denied[key] += 1
        elif len(denied) < ss.MAX_SUMMARY_DENIED:
            denied[key] = 1

    def total(self, revision: int) -> int:
        """The denials reported under ``revision`` and not covered."""
        return self._revisions.get(revision, [0, {}])[0]

    def summarized(self, revision: int) -> None:
        """A summary of ``revision`` is recorded: it and every earlier revision are covered."""
        for item in [item for item in self._revisions if item <= revision]:
            del self._revisions[item]

    def take(self) -> tuple[int, list]:
        """``(denied_total, denied)`` of every revision not covered, merged in revision and
        report order (at most ``ss.MAX_SUMMARY_DENIED`` distinct entries, the rest in the
        total); the tally is then empty."""
        total, merged = 0, {}
        for revision in sorted(self._revisions):
            count, denied = self._revisions[revision]
            total += count
            for key, value in denied.items():
                if key in merged:
                    merged[key] += value
                elif len(merged) < ss.MAX_SUMMARY_DENIED:
                    merged[key] = value
        self._revisions.clear()
        return total, [
            {"reason": reason, "dest": dest, "port": port, "count": count}
            for (reason, dest, port), count in merged.items()
        ]


async def stop_units_verified(
    run: Callable[[Sequence[str], float], Awaitable[Any]],
    units: Sequence[str],
    *,
    grace: float,
    kill_verify: float = KILL_VERIFY_SECONDS,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    step: float = 0.1,
) -> bool:
    """Stop ``units`` (``systemctl stop --no-block``), SIGKILL whatever is still active after
    ``grace`` seconds, and return True only when every unit then reads ``inactive`` or
    ``failed`` within ``kill_verify`` more seconds. ``run(argv, timeout)`` returns an object
    with ``rc`` and ``stdout`` and may raise (a failed command counts as not verified).
    """

    async def call(argv, deadline):
        timeout = max(0.05, min(5.0, deadline - monotonic()))
        try:
            return await run(argv, timeout)
        except Exception:  # noqa: BLE001 - unanswered: not verified
            return None

    async def all_stopped(deadline) -> bool:
        while True:
            states = []
            for unit in units:
                result = await call(["systemctl", "is-active", unit], deadline)
                states.append(
                    (result.stdout.strip() if result is not None else "unknown")
                    or "unknown"
                )
            if all(state in ("inactive", "failed") for state in states):
                return True
            if monotonic() >= deadline:
                return False
            await sleep(min(step, max(0.0, deadline - monotonic())))

    graceful = monotonic() + grace
    await call(["systemctl", "stop", "--no-block", *units], graceful)
    if await all_stopped(graceful):
        return True
    verify = monotonic() + kill_verify
    for unit in units:
        await call(["systemctl", "kill", "--signal=SIGKILL", unit], verify)
    await call(["systemctl", "stop", "--no-block", *units], verify)
    return await all_stopped(verify)


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def cgroup_of(pid: int, proc_root: Path = Path("/proc")) -> str:
    try:
        return (proc_root / str(pid) / "cgroup").read_text()
    except OSError:
        return ""


def peer_is_the_egress_service(
    pid: int, uid: int, key: str, *, proc_root: Path = Path("/proc")
) -> bool:
    """The peer runs in ``chutes-sandbox-egress@<key>.service`` as a dynamic (non-root) user.
    ``key`` is the sandbox's object key (``chutes_sandboxd.objects``): its sandbox id, or a
    prepared slot's token, whose egress units the agent started under that token."""
    if uid == 0 or uid not in DYNAMIC_UID_RANGE or not is_object_key(key):
        return False
    unit = EGRESS_SERVICE.format(key)
    for line in cgroup_of(pid, proc_root).splitlines():
        path = line.split(":", 2)[-1]
        if path.rstrip("/").split("/")[-1] == unit:
            return True
    return False


class EgressLink:
    def __init__(
        self,
        daemon,
        socket_path: Path,
        *,
        peer_ok: Callable[[Any], bool] | None = None,
        counters: Callable[[], Awaitable[Mapping[str, Any]]] | None = None,
        stop_units: Callable[[], Awaitable[None]] | None = None,
        object_key: str | None = None,
        listening: socket.socket | None = None,
    ):
        self.daemon = daemon
        self.socket_path = socket_path
        # A prepared slot's link socket, bound while its sandboxd waited (``bind_link_socket``).
        self.listening = listening
        # The key the egress units run under: a prepared slot's token, else the sandbox id.
        self.object_key = object_key
        self._peer_ok = peer_ok
        self._counters = counters
        self._stop_units = stop_units
        self.writer: asyncio.StreamWriter | None = None
        self.connections = 0
        self.fenced_for_life = False
        self.open_conns: dict[int, int] = {}
        self.lost: set[int] = set()
        self.accepted_in_phase = 0
        self.window: dict | None = None
        self._pending: dict[str, asyncio.Future] = {}
        self._snapshot = {"udp_drops": 0, "icmp_drops": 0}
        self.server: asyncio.AbstractServer | None = None
        self.summary_sent = False
        self.health_sent = False
        # A health recorded after the summary of the current fence/transition.
        self.health_after_summary = False
        self._fence_phase: str | None = None
        self._sigterm = False
        # None until a fallback ran; then whether its unit stop was verified.
        self.cut_verified: bool | None = None
        # The transition/fence generation a summary or cut was checked in.
        self._epoch = 0
        # The absolute SIGTERM deadline (time.monotonic), once SIGTERM arrived, and its
        # signal to a counter read already waiting.
        self._deadline: float | None = None
        self._deadline_set = asyncio.Event()
        # From SIGTERM, how long the egress part of the close may take. A shared slot's is
        # shorter: its close then kills the container and reads memberd's head within the same
        # 5 s (chutes_sandboxd.__main__).
        self.sigterm_egress_seconds = SIGTERM_EGRESS_SECONDS
        # The reported denials, and whether the link's reading reached a clean end.
        self.tally = DenialTally()
        self._reader_done = asyncio.Event()
        self._reports_complete = False
        # Set by the fallback once it has read the link: later messages are ignored.
        self._input_closed = False
        self._transport: asyncio.BaseTransport | None = None
        # Set once the service's first health is recorded and acknowledged.
        self.first_health = asyncio.Event()

    # server -----------------------------------------------------------------------------------

    async def serve(self, *, group_gid: int | None = None) -> None:
        loop = asyncio.get_running_loop()

        def protocol() -> asyncio.StreamReaderProtocol:
            reader = ResetIsEnd(limit=MAX_LINE, loop=loop)
            return asyncio.StreamReaderProtocol(reader, self._client, loop=loop)

        if self.listening is not None:
            # a prepared slot's socket: the service's connection waits in its backlog
            self.server = await loop.create_unix_server(protocol, sock=self.listening)
            return
        directory = self.socket_path.parent
        directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        if group_gid is not None:
            os.chown(directory, 0, group_gid)
        os.chmod(directory, 0o750)
        self.server = await loop.create_unix_server(
            protocol, path=str(self.socket_path)
        )
        if group_gid is not None:
            os.chown(self.socket_path, 0, group_gid)
        os.chmod(self.socket_path, 0o660)

    async def wait_linked(self, bound: float) -> bool:
        """Until the service's first health is recorded (the link up, as its READY=1 says to a
        cold start): True, or False when the link was lost first or ``bound`` seconds passed.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + bound
        while not self.first_health.is_set():
            if self.fenced_for_life or loop.time() >= deadline:
                return False
            try:
                await asyncio.wait_for(
                    self.first_health.wait(), min(0.05, deadline - loop.time())
                )
            except asyncio.TimeoutError:
                continue
        return not self.fenced_for_life

    def peer_ok(self, writer: asyncio.StreamWriter) -> bool:
        if self._peer_ok is not None:
            return self._peer_ok(writer)
        sock = writer.get_extra_info("socket")
        try:
            pid, uid, _gid = peer_credentials(sock)
        except OSError:
            return False
        return peer_is_the_egress_service(
            pid, uid, self.object_key or self.daemon.sandbox_id
        )

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if not self.peer_ok(writer):
            writer.close()
            return
        self.connections += 1
        if self.connections > 1 or self.fenced_for_life:
            self.fenced_for_life = True
            await self._ordinary_health(
                {
                    "restarts": self.connections - 1,
                    "dot_failures": None,
                    "fenced": True,
                },
                observer="sandboxd",
            )
            writer.close()
            return
        self.writer = writer
        self._transport = writer.transport
        init = {
            "type": "init",
            "sandbox_id": self.daemon.sandbox_id,
            "plan": self.daemon.session["egress"]["plan"],
            "phase": "bootstrap",
            "revision": 0,
        }
        if self.daemon.runner_role:
            init["api_endpoint"] = dict(self.daemon.session["egress"]["api_endpoint"])
        if hosted_variant_session(self.daemon.session):
            # A hosted agent sandbox of the OpenShell variant: its plan is v2 (the model relay),
            # which the service accepts only when told so.
            init["allow_v2"] = True
        clean = False
        try:
            await self.send(init)
            while True:
                line = await reader.readline()
                if not line.endswith(b"\n"):
                    # The end of the link. A last line cut short is a report the service died
                    # writing: its denial never took effect (the service waits for each report
                    # to be in the kernel first), so it is not counted.
                    clean = True
                    break
                message = json.loads(line)
                if not isinstance(message, dict):
                    raise ValueError("a link message is an object")
                await self._handle(message)
        except (ConnectionError, asyncio.LimitOverrunError, ValueError, LinkDown):
            pass
        finally:
            self._reports_complete = clean
            self._reader_done.set()
            self._link_lost()

    def _link_lost(self) -> None:
        self.writer = None
        self.fenced_for_life = True
        self.lost.update(self.open_conns)
        for future in self._pending.values():
            if not future.done():
                future.set_exception(LinkDown("the egress link is down"))

    @property
    def connected(self) -> bool:
        return self.writer is not None

    async def send(self, message: Mapping[str, Any]) -> None:
        if self.writer is None:
            raise LinkDown("the egress link is down")
        self.writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        await self.writer.drain()

    # messages ---------------------------------------------------------------------------------

    async def _reply(self, message: Mapping[str, Any], **fields) -> None:
        try:
            await self.send({"type": "ack", "id": message.get("id"), **fields})
        except LinkDown:
            pass  # the fallback took the link: nobody is left to answer

    async def _ordinary_health(
        self, data: Mapping[str, Any], *, observer: str = "egress"
    ) -> dict | None:
        """A health record outside a fence: charged below the reserve line; none at the
        line, so health changes can never spend the close reserve."""
        from .sequencer import TranscriptUnavailable

        if self.daemon.close_accepted or self.daemon.store.at_line(4096):
            # After the close accept only the close sequence's own records follow.
            return None
        try:
            return await self.daemon.append_egress(
                "egress_health", data, observer=observer, terminal=False
            )
        except TranscriptUnavailable:
            return None

    def _expected_summary_phase(self) -> str | None:
        """The one phase a summary from the egress service may name now, else None."""
        if self.summary_sent:
            return None
        if self._fence_phase is not None:
            return self._fence_phase
        if self.window is not None and not self.daemon.close_accepted:
            return self.window.get("from")
        return None

    async def _handle(self, message: Mapping[str, Any]) -> None:
        if self._input_closed:
            return
        kind = message.get("type")
        if kind == "denied":
            revision, key = _report(message)
            self.tally.add(revision, key)
            return
        if kind == "health":
            data = {
                "restarts": int(message["restarts"]),
                "dot_failures": int(message["dot_failures"]),
                "fenced": bool(message["fenced"]),
            }
            if self._fence_phase is not None:
                # The fence's health follows its accepted final summary, never precedes it.
                record = (
                    await self.daemon.append_egress(
                        "egress_health",
                        data,
                        terminal=True,
                        gate=lambda: not self._input_closed
                        and self.summary_sent
                        and not self.health_after_summary,
                    )
                    if self.summary_sent and not self.health_after_summary
                    else None
                )
            else:
                record = await self._ordinary_health(data)
            if record is None:
                await self._reply(message, error="limit")
                return
            self.health_sent = True
            if self.summary_sent:
                self.health_after_summary = True
            await self._reply(message, seq=record["seq"])
            self.first_health.set()
        elif kind == "admit":
            await self._admit(message)
        elif kind == "end":
            conn_id = int(message["conn_id"])
            if conn_id not in self.open_conns:
                await self._reply(message, error="unknown_connection")
                return
            epoch = self._epoch

            def in_grammar() -> bool:
                # Outside the grammar (a cut no transition or close recorded, a cut checked in
                # another generation, or an end after the final summary): not recorded; the
                # fence falls back to "lost". Re-checked with the append.
                if conn_id not in self.open_conns:
                    return False
                if message["outcome"] == "cut" and (
                    epoch != self._epoch
                    or (self.window is None and not self.daemon.close_accepted)
                ):
                    return False
                return not (self._fence_phase is not None and self.summary_sent)

            if not in_grammar():
                await self._reply(message, error="out_of_grammar")
                return
            record = await self.daemon.append_egress(
                "egress_end",
                {
                    "conn_id": conn_id,
                    "bytes_up": int(message["bytes_up"]),
                    "bytes_down": int(message["bytes_down"]),
                    "outcome": message["outcome"],
                },
                gate=in_grammar,
            )
            if record is None:
                await self._reply(message, error="out_of_grammar")
                return
            self.open_conns.pop(conn_id, None)
            if self.window is not None and message["outcome"] == "cut":
                self.window["cuts"][conn_id] = record["seq"]
            await self._reply(message, seq=record["seq"])
        elif kind == "summary":
            expected = self._expected_summary_phase()
            revision = message.get("revision")
            if (
                expected is None
                or message.get("phase") != expected
                or type(revision) is not int
            ):
                logger.warning(
                    "refused an egress summary for phase %r (expected %r)",
                    message.get("phase"),
                    expected,
                )
                await self._reply(message, error="unexpected_summary")
                return
            record = await self._append_summary(
                message["phase"],
                accepted=int(message["accepted"]),
                denied_total=int(message["denied_total"]),
                denied=list(message["denied"]),
                observer="egress",
                epoch=self._epoch,
            )
            if record is None:  # its window or fence was settled meanwhile
                await self._reply(message, error="unexpected_summary")
                return
            self.tally.summarized(revision)
            await self._reply(message, seq=record["seq"])
        elif kind in ("applied", "fenced"):
            future = self._pending.get(kind)
            if future is not None and not future.done():
                future.set_result(message)
        elif kind == "hello":
            pass

    def _relay_dest_ok(self, message: Mapping[str, Any]) -> bool:
        """An API relay admission: role runner, route api, to the session's endpoint only."""
        daemon = self.daemon
        return (
            daemon.runner_role
            and message.get("route") == "api"
            and message.get("dest")
            == ss.api_endpoint_dest(daemon.session["egress"]["api_endpoint"])
        )

    async def _admit(self, message: Mapping[str, Any]) -> None:
        daemon = self.daemon
        relay = "route" in message
        if relay and not self._relay_dest_ok(message):
            await self._reply(message, result="deny", reason="not_allowed")
            return
        if (
            self.fenced_for_life
            or daemon.close_accepted
            or daemon.phase in ("bootstrap", "closed")
        ):
            await self._reply(message, result="deny", reason="fenced")
            return
        if (
            self.window is not None
            or message.get("phase") != daemon.phase
            or message.get("revision", daemon.sequencer.revision)
            != daemon.sequencer.revision
        ):
            # A stale decision (another phase or revision) is retried against the current
            # policy by the broker.
            await self._reply(message, result="retry")
            return
        if daemon.store.at_line(4096):
            await self._reply(message, result="deny", reason="limit")
            return
        conn_id = int(message["conn_id"])
        if relay:
            data = {
                "conn_id": conn_id,
                "route": "api",
                "dest": message["dest"],
                "phase": message["phase"],
            }
        else:
            data = {
                "conn_id": conn_id,
                "phase": message["phase"],
                "name": message["name"],
                "port": int(message["port"]),
                "rule_index": int(message["rule_index"]),
                "authority": message["authority"],
                "dialled_address": message["dialled_address"],
            }
        record = await daemon.append_egress(
            "egress_accept",
            data,
            terminal=False,
            gate=lambda: self.window is None
            and not daemon.close_accepted
            and daemon.phase == message.get("phase")
            and message.get("revision", daemon.sequencer.revision)
            == daemon.sequencer.revision,
        )
        if record is None:
            await self._reply(message, result="retry")
            return
        self.open_conns[conn_id] = record["seq"]
        self.accepted_in_phase += 1
        await self._reply(message, result="ok", seq=record["seq"])

    def _within(self, bound: float) -> float:
        """``bound``, cut to what is left of the SIGTERM deadline once there is one."""
        if self._deadline is None:
            return bound
        return max(0.0, min(bound, self._deadline - time.monotonic()))

    def sigterm_deadline(self) -> None:
        """SIGTERM: start the one absolute deadline for the rest of the close's egress part."""
        self._sigterm = True
        if self._deadline is None:
            self._deadline = time.monotonic() + self.sigterm_egress_seconds
            self._deadline_set.set()

    async def _counter_delta(self) -> tuple[dict, dict]:
        """The counters' change since the last summary, and the new snapshot to keep once that
        summary is recorded. A counter unread (an error, or past its bound) is unknown.
        """
        if self._counters is None:
            return {"udp_drops": 0, "icmp_drops": 0}, {}
        unknown = {"udp_drops": None, "icmp_drops": None}
        if self._within(COUNTER_BOUND_SECONDS) <= 0:
            return unknown, {}
        try:
            current = await self._read_counters()
        except Exception:  # noqa: BLE001 - an unreadable counter is unknown, never 0
            return unknown, {}
        delta, snapshot = {}, {}
        for key in ("udp_drops", "icmp_drops"):
            value = current.get(key)
            if value is None:
                delta[key] = None
            else:
                delta[key] = max(0, value - (self._snapshot.get(key) or 0))
                snapshot[key] = value
        return delta, snapshot

    async def _read_counters(self) -> Mapping[str, Any]:
        """The counter read, bounded at COUNTER_BOUND_SECONDS and by the SIGTERM deadline, also
        when SIGTERM arrives while the read runs: the read is then re-bounded to what is left
        of the deadline (and cancelled past it), never kept at its original bound.
        """
        end = time.monotonic() + COUNTER_BOUND_SECONDS
        read = asyncio.ensure_future(self._counters())
        try:
            while not read.done():
                limit = end if self._deadline is None else min(end, self._deadline)
                remaining = limit - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("the counter read passed its bound")
                waiting = {read}
                if self._deadline is None:
                    waiting.add(asyncio.ensure_future(self._deadline_set.wait()))
                try:
                    await asyncio.wait(
                        waiting, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
                    )
                finally:
                    for task in waiting - {read}:
                        task.cancel()
            return read.result()
        finally:
            if not read.done():
                read.cancel()

    async def _append_summary(
        self, phase, *, accepted, denied_total, denied, observer, epoch=None
    ):
        """Append one summary, or None when one exists already or ``epoch`` (the generation
        the summary was checked in) has passed while the counters were read."""
        counts, snapshot = await self._counter_delta()

        def current() -> bool:
            return (
                not self.summary_sent
                and (epoch is None or epoch == self._epoch)
                and (observer == "sandboxd" or not self._input_closed)
            )

        record = await self.daemon.append_egress(
            "egress_summary",
            {
                "phase": phase,
                "accepted": accepted,
                "denied_total": denied_total,
                "denied": denied,
                "udp_drops": counts["udp_drops"],
                "icmp_drops": counts["icmp_drops"],
            },
            observer=observer,
            gate=current,
        )
        if record is None:
            return None
        self._snapshot.update(snapshot)
        self.summary_sent = True
        self.health_after_summary = False
        return record

    # transitions ------------------------------------------------------------------------------

    async def _await(self, kind: str, message: Mapping[str, Any], bound: float) -> dict:
        future = asyncio.get_running_loop().create_future()
        self._pending[kind] = future
        try:
            await self.send(message)
            return await asyncio.wait_for(future, bound)
        except asyncio.TimeoutError as exc:
            raise LinkDown(f"no {kind} within {bound} s") from exc
        except (OSError, ConnectionError, ValueError) as exc:
            raise LinkDown(f"the egress link failed: {exc}") from exc
        finally:
            self._pending.pop(kind, None)

    async def enter_first_phase(self, phase: str, revision: int, bound: float) -> None:
        """At ``begin``: the egress service takes its first phase (no summary for bootstrap)."""
        reply = await self._await(
            "applied",
            {"type": "apply", "to": phase, "revision": revision, "summary": False},
            bound,
        )
        if reply.get("revision") != revision or reply.get("cut"):
            raise LinkDown("the egress service applied another first phase")
        self.accepted_in_phase = 0
        # The service drops its bootstrap counters without a summary (bootstrap has none).
        self.tally.summarized(revision - 1)

    def open_window(self) -> None:
        """Called in the sequencer section that appends accept A: from here admissions are
        answered ``retry`` until outcome O."""
        self._epoch += 1
        self.window = {
            "from": self.daemon.phase,
            "cuts": {},
            "open_at_accept": set(self.open_conns) | set(self.lost),
        }

    async def advance(
        self, old: str, to: str, revision: int, bound: float
    ) -> list[dict]:
        """Between accept A and outcome O: swap the policy, cut every open connection, the
        outgoing phase's summary; returns ``cut_connections``. When the link fails, the
        fallback runs and ``LinkDown`` is raised: the transition is not completed.
        """
        if self.window is None:
            self.open_window()
        self.window["from"] = old
        failure: LinkDown | None = None
        try:
            if not self.connected:
                raise LinkDown("the egress link is down")
            reply = await self._await(
                "applied",
                {"type": "apply", "to": to, "revision": revision, "summary": True},
                bound,
            )
            try:
                listed = {
                    (int(item["conn_id"]), int(item["seq"]))
                    for item in reply.get("cut", [])
                }
            except (AttributeError, KeyError, TypeError, ValueError) as exc:
                raise LinkDown(f"a malformed applied reply: {exc!r}") from exc
            if (
                listed != set(self.window["cuts"].items())
                or self.open_conns.keys() & self.window["open_at_accept"]
            ):
                raise LinkDown(
                    "the egress service's cut list does not match its records"
                )
            if not self.summary_sent:
                raise LinkDown("no summary for the outgoing phase")
        except LinkDown as exc:
            failure = exc
            await self.fallback(old)
        finally:
            cuts = [
                {"conn_id": c, "seq": s} for c, s in sorted(self.window["cuts"].items())
            ]
            self.window = None
            # The window is settled: no late summary or cut lands in it.
            self._epoch += 1
            self.summary_sent = False
            self.health_after_summary = False
            self.accepted_in_phase = 0
        if failure is not None:
            raise failure
        return cuts

    def hasten(self) -> None:
        """SIGTERM while a fence or transition waits on the egress service: stop waiting now
        (the fallback runs with the SIGTERM stop bound) so the close fits its 5 s."""
        self.sigterm_deadline()
        for future in self._pending.values():
            if not future.done():
                future.set_exception(LinkDown("SIGTERM"))

    async def fence(self, phase: str, *, sigterm: bool) -> None:
        """At close: cut everything, the final summary and health, then ``fenced``; else the
        fallback records. ``phase`` is sandboxd's own (the sequencer's): a summary naming
        another phase is refused, and the fence falls back."""
        if sigterm:
            self.sigterm_deadline()
        bound = self._within(
            SIGTERM_FENCE_BOUND_SECONDS if self._sigterm else FENCE_BOUND_SECONDS
        )
        self._epoch += 1
        self.summary_sent = False
        self.health_sent = False
        self.health_after_summary = False
        self._fence_phase = phase
        try:
            if not self.connected:
                raise LinkDown("the egress link is down")
            await self._await("fenced", {"type": "fence"}, bound)
            if (
                self.open_conns
                or not self.summary_sent
                or not self.health_after_summary
            ):
                raise LinkDown("the egress service fenced without its records")
        except LinkDown:
            await self.fallback(phase, final=True)

    async def _stop(self) -> bool:
        if self._stop_units is None:
            return False
        grace = SIGTERM_STOP_GRACE_SECONDS if self._sigterm else STOP_GRACE_SECONDS
        budget = max(MIN_STOP_SECONDS, self._within(grace + KILL_VERIFY_SECONDS + 0.5))
        try:
            return await asyncio.wait_for(self._stop_units(grace), budget) is True
        except Exception:  # noqa: BLE001 - an unverified stop is reported as such
            logger.exception("the egress units could not be stopped")
            return False

    def _drop_link(self) -> None:
        """Half-close the link: the egress service sees the drop even if it survives the unit
        stop, fences itself for good and cuts what it relays, while the reports it already
        wrote still arrive. Nothing more is sent to it."""
        writer, self.writer = self.writer, None
        if writer is not None:
            try:
                writer.transport.write_eof()
            except (OSError, RuntimeError, AttributeError, NotImplementedError):
                writer.transport.abort()

    def _abort_link(self) -> None:
        """Close the link's transport for good (the fallback's end)."""
        transport, self._transport = self._transport, None
        if transport is not None:
            transport.abort()

    async def _reports_read(self) -> bool:
        """Whether every report the egress service wrote is in the tally: its link was up and
        its reading reached a clean end, within ``REPORT_DRAIN_SECONDS`` (and the SIGTERM
        deadline) of the units' stop."""
        if self.connections < 1:
            return False
        if not self._reader_done.is_set():
            bound = self._within(REPORT_DRAIN_SECONDS)
            if bound > 0:
                try:
                    await asyncio.wait_for(self._reader_done.wait(), bound)
                except asyncio.TimeoutError:
                    pass
        return self._reader_done.is_set() and self._reports_complete

    async def fallback(self, phase: str, *, final: bool = False) -> None:
        """Stop the egress units (verified, SIGKILL past the bound), end every
        accepted connection as ``lost``, write the summary with unknown counters and, at close,
        the health; ``fenced`` is true only when the stop was verified."""
        self.fenced_for_life = True
        self._epoch += 1  # a handler still waiting can no longer append
        self._drop_link()
        self.cut_verified = await self._stop()
        reported = await self._reports_read()
        self._input_closed = True
        self._abort_link()
        for conn_id in sorted(set(self.open_conns) | self.lost):
            record = await self.daemon.append_egress(
                "egress_end",
                {
                    "conn_id": conn_id,
                    "bytes_up": None,
                    "bytes_down": None,
                    "outcome": "lost",
                },
                observer="sandboxd",
            )
            if self.window is not None and conn_id in self.window["open_at_accept"]:
                self.window["cuts"][conn_id] = record["seq"]
            self.open_conns.pop(conn_id, None)
        self.lost.clear()
        if not self.summary_sent:
            # The reports, when every one is read; bootstrap's summary never carries counts
            # (the chain's bootstrap boundary), so it stays unknown.
            known = reported and phase != "bootstrap"
            denied_total, denied = self.tally.take() if known else (None, None)
            await self._append_summary(
                phase,
                accepted=self.accepted_in_phase,
                denied_total=denied_total,
                denied=denied,
                observer="sandboxd",
            )
        if final and not self.health_after_summary:
            await self.daemon.append_egress(
                "egress_health",
                {
                    "restarts": max(0, self.connections - 1),
                    "dot_failures": None,
                    "fenced": bool(self.cut_verified),
                },
                observer="sandboxd",
                terminal=True,
            )
            self.health_sent = True
            self.health_after_summary = True

    @property
    def fenced(self) -> bool:
        """What ``GET /egress`` reports: fenced for life, and any fallback stop verified."""
        return self.fenced_for_life and self.cut_verified is not False

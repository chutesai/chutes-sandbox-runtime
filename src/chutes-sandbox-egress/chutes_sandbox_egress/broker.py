"""The broker on ``127.0.0.1:15001``: every TCP connection the sandbox opens to a
non-loopback address arrives here (the namespace table's DNAT).

``SO_ORIGINAL_DST`` gives the destination; one that is not a bound synthetic address is denied
``ip_destination``. The ClientHello SNI or HTTP/1.x ``Host`` (at most 16 KiB within 10 s) must
equal the bound name (``authority_mismatch``, ``authority_required``); the name must match the
current phase and the port be listed (``not_allowed``, ``platform_endpoint``). The name is
resolved only over DoT to the pinned resolvers, and every resolved address must be public and
outside the platform CIDRs (``non_public_address``). The broker submits ``egress_accept`` and
waits for sandboxd's acknowledgement before any byte goes to the destination, then splices and
ends with ``egress_end``. At most 256 concurrent connections (``limit``), counted from accept:
a connection holds its slot while it peeks, resolves and waits for admission, not only once
spliced, and its client socket is closed before the slot is freed on
every path, a failed upstream dial included.

Every admission is bound to the phase and revision its rule decision was made under: if the
policy changes while the name resolves, the decision is made again under the new policy, and
the admission carries the decision's phase and revision, which sandboxd refuses when stale.

A plan v2's model relay (the OpenShell variant's hosted agent sandbox) is
asked of ``relay_route`` before ``match``: in the agent phase, for the relay name on the relay's
port only, the connection must be TLS whose SNI is the relay name, and it goes to exactly the
relay's VPC address and port, with no DoT and no public-address check. Its ``egress_accept``
names that address and, as ``rule_index``, the place after the agent phase's rules. Anything
else for the relay name is ``match``'s, which never admits it.

Every socket the broker holds has fixed buffers. The kernel otherwise grows a
TCP socket's buffers up to ``tcp_rmem[2]`` (32 MiB on the guest kernel) and ``tcp_wmem[2]``
(4 MiB) and charges every queued byte to this service's cgroup. When the sandbox reads slower than
the upstream sends, the splice stops reading the upstream (``drain``), so the queues fill: one
download held about 33 MiB of socket memory, which with the service's own memory exceeded the
unit's 64 MiB ``MemoryMax``, and the kernel killed the service and cut the sandbox's network.

So every connection has fixed buffers from its accept (the client socket) and its connect (the
upstream socket), in one of two lanes: the first
``FULL_LANES`` connections open at a time get the default, which keeps one connection's
throughput at 20 MiB/s at a 10 ms round trip and 5 MiB/s at 50 ms; the others, up to the
connection limit, get a small lane (``SMALL_BUFFER``). A small lane that keeps its window full
(``window_full``: it moves at least half of what its window allows per round trip, at any round
trip) takes a full lane that frees; while one waits, a full lane that has been quiet for
``IDLE_SECONDS`` is demoted to the small sizes, and its lane is handed over once its sockets hold
no more than the small lane allows (``tune``). Up to ``ACTIVE_GRANTS`` connections at a time get wider buffers
while they move data: a connection moving at least ``GRANT_RATE`` is raised, and one that has
moved less than ``IDLE_RATE`` for ``IDLE_SECONDS`` is lowered back to its lane. Its grant returns
to the pool only once its sockets hold no more than its lane allows. A connection that ends
half-closes and keeps its lane and its place in the limit until the kernel has delivered what it
still holds for the peer (``_flush``): closed earlier, those bytes would stay charged to this
service in an orphaned socket that nothing counts. Each send ends its own segment
(``RecordSocket``), so the kernel queues at most one chunk past a send buffer. So the most the
broker can hold is the full lanes, the small lanes and the grants, whatever the transfers' sizes
or speeds.

What the broker records follows from that: a connection's ``egress_end`` comes once both
directions have ended and the peers have taken what the kernel held for them, up to
``FLUSH_SECONDS`` (120 s) after its last byte. A drain the peer does not finish within that is
reset and recorded ``error``: ``cut`` is the record of an advance's, a close's or a fence's cut,
the only places the record's grammar allows it. A connection still draining at an advance, a close
or a fence is cut and reset like any open connection, and recorded ``cut``.
"""

from __future__ import annotations

import asyncio
import fcntl
import socket
import struct
import termios
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from chutes_sandbox_common import sandbox_egress_plan as plans

from .dot import DotError
from .link import LinkLost, SandboxdLink
from .peek import MAX_PEEK, PeekError, authority
from .policy import Policy

SO_ORIGINAL_DST = 80
PEEK_SECONDS = 10
CONNECT_SECONDS = 10
MAX_CONNECTIONS = 256
CHUNK = 65536
RETRY_SECONDS = 0.05
RETRIES = 200  # an advance window is bounded at 10 s (the fence bound)
# Socket buffers (the module docstring). Each is what SO_RCVBUF or SO_SNDBUF is
# set to: the kernel doubles it for its own bookkeeping, and that doubled value bounds what the
# socket queues (net.core.rmem_max / wmem_max cap the value; 4 MiB on the guest kernel).
STREAM_LIMIT = 1 << 13  # a StreamReader stops reading its socket above twice this
# The default, every connection's. The kernel advertises a receive window of the doubled buffer
# times the payload share of its memory, which it takes as one half until it has measured the
# link: 256 KiB gives a window of at least 256 KiB, 25 MiB/s at a 10 ms round trip and 5 MiB/s at
# 50 ms; the same send buffer keeps as much unacknowledged. The client socket is loopback in the
# sandbox's namespace, whose segments are 64 KiB: its send buffer holds several, because a
# receiver delays its acknowledgement of a lone segment by up to 40 ms.
UPSTREAM_BUFFER = 1 << 18
CLIENT_SEND_BUFFER = 1 << 17
CLIENT_RECV_BUFFER = 1 << 16
READ_SIZE = (
    1 << 15
)  # what a default connection reads at a time, from a socket or a stream
# An active connection's (``tune``): a window of 2 MiB or more (about 3 MiB once the kernel has
# measured a 1500-byte link): 200 MiB/s and up at 10 ms, 40 MiB/s and up at 50 ms.
ACTIVE_UPSTREAM_RECV_BUFFER = 1 << 21
ACTIVE_UPSTREAM_SEND_BUFFER = 1 << 20
ACTIVE_CLIENT_SEND_BUFFER = 1 << 18
ACTIVE_READ_SIZE = 1 << 16
ACTIVE_GRANTS = 4
# The lanes. The first FULL_LANES connections open at a time get the default above;
# the others a small lane, sized so the bound (192 small lanes, the full lanes, the grants, the
# DoT attempts, the TCP resolver and the idle service) stays at least 5% under the slot's 256 MiB:
# 12 KiB both ways on both sockets, except the upstream receive buffer, 24 KiB.
# An upstream socket is dialled at the active size (the window scale) and lowered after the
# connect, and its first flight is the kernel's initial window, 10 segments: lowered to 12 KiB, it
# dropped some of them at a 50 ms round trip, which cut the sender's congestion threshold for the
# rest of the connection; at 24 KiB, none. 8 KiB reads keep three segments in the client socket's
# 24 KiB send buffer (no lone segment waiting for its ACK). A small lane gives about 1.5 MiB/s at
# 10 ms; one that keeps its window full moves to a full lane (``tune``).
FULL_LANES = 64
SMALL_BUFFER = 12 << 10
SMALL_UPSTREAM_RECV_BUFFER = 24 << 10
SMALL_READ_SIZE = 8 << 10
# A small lane is waiting for a full lane when it moves at least this share of what its window
# allows per round trip (``window_full``): window-bound at any round trip, not merely busy.
WINDOW_FULL_SHARE = 0.5
# A connection that ends waits for its peer to take what the kernel still holds for it, at most
# FLUSH_SECONDS (then it is reset, as the kernel would drop an orphan the peer never reads).
FLUSH_SECONDS = 120.0
FLUSH_POLL_SECONDS = 0.05
TUNE_SECONDS = 0.25
GRANT_RATE = 1 << 20  # bytes a second, over one tune interval, that earn a grant
IDLE_RATE = 1 << 14  # bytes a second below which an interval is quiet
IDLE_SECONDS = 2.0
# The kernel admits one segment (up to 64 KiB) past a full receive buffer.
SEGMENT = 1 << 16
SKB_OVERHEAD = 2 << 10  # what one queued write costs the kernel beyond its bytes
TCP_CLOSE = 7  # TCP_INFO tcpi_state
# Linux: [rmem_alloc, rcvbuf, wmem_alloc, sndbuf, fwd_alloc, wmem_queued, ...]
SO_MEMINFO = 55


def original_destination(sock: socket.socket) -> tuple[str, int]:
    raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    port = struct.unpack("!H", raw[2:4])[0]
    return socket.inet_ntoa(raw[4:8]), port


def set_buffers(sock: Any, receive: int, send: int) -> None:
    """Fix ``sock``'s receive and send buffers (the kernel doubles each and no longer grows them;
    lowering one never drops what the socket holds). A fake transport has no socket."""
    if sock is None:
        return
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, receive)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, send)


def within_buffers(
    sock: Any, read_size: int, *, receive: int | None = None, send: int | None = None
) -> bool:
    """Whether ``sock`` holds no more than its buffers allow now (or ``receive`` and ``send``, as
    the kernel counts them, when given), give or take what the kernel admits past a full buffer:
    one segment received, one write of at most ``read_size`` sent (``SO_MEMINFO``: the receive
    queue's memory against SO_RCVBUF's, the send queue's against SO_SNDBUF's)."""
    if sock is None:
        return True
    info = struct.unpack("9I", sock.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, 36))
    receive = info[1] if receive is None else receive
    send = info[3] if send is None else send
    return info[0] <= receive + SEGMENT and info[5] <= send + read_size + SKB_OVERHEAD


def round_trip_seconds(sock: Any) -> float | None:
    """The kernel's smoothed round trip for ``sock`` (TCP_INFO ``tcpi_rtt``), or None."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    rtt = struct.unpack_from("I", info, 68)[0]
    return rtt / 1e6 if rtt else None


def socket_closed(sock: Any) -> bool:
    """Whether ``sock`` is gone: TCP_CLOSE (after a reset, the kernel still reports what was
    queued in TIOCOUTQ) or a pending socket error."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    return (
        info[0] == TCP_CLOSE or sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0
    )


def queued_to_send(sock: Any) -> int:
    """The bytes ``sock``'s kernel still holds for its peer, sent or not (TIOCOUTQ)."""
    raw = fcntl.ioctl(sock.fileno(), termios.TIOCOUTQ, b"\0" * 4)
    return struct.unpack("i", raw)[0]


class RecordSocket(socket.socket):
    """A TCP socket each of whose sends ends the kernel's last queued segment (``MSG_EOR``).

    The kernel checks a send queue against SO_SNDBUF only when a send needs a new segment; a
    send that fits the last unsent one is appended to it unchecked, up to the segment size goal
    (64 KiB), and again each time part of it goes out. With asyncio's sends of one chunk at a
    time, a 24 KiB small-lane send queue stalled behind a peer that had opened a wide window held
    99.5 KiB past its buffer (Linux 6.18), against the one chunk the bound counts. Each send
    ending its segment, the next one needs a new segment and is checked, so a
    send queue holds at most its buffer plus one chunk (``within_buffers``)."""

    __slots__ = ()

    def send(self, data, flags=0):
        return super().send(data, flags | socket.MSG_EOR)

    def sendmsg(self, buffers, ancdata=(), flags=0, address=None):
        if address is None:
            return super().sendmsg(buffers, ancdata, flags | socket.MSG_EOR)
        return super().sendmsg(buffers, ancdata, flags | socket.MSG_EOR, address)


def end_each_send(transport: Any) -> None:
    """Make the TCP socket asyncio's selector ``transport`` sends through a ``RecordSocket``
    (the same socket; only its sends change). A fake transport has none."""
    sock = getattr(transport, "_sock", None)
    if type(sock) is socket.socket and sock.family in (
        socket.AF_INET,
        socket.AF_INET6,
    ):
        sock.__class__ = RecordSocket


def set_read_size(transport: Any, size: int) -> None:
    """asyncio's selector transport reads up to ``max_size`` bytes (256 KiB) per call into its
    StreamReader: bound it with the connection's buffers."""
    if hasattr(transport, "max_size"):
        transport.max_size = size


def set_window(sock: Any, share: int = 1) -> None:
    """Let ``sock``'s receive window follow the buffer just set (TCP_WINDOW_CLAMP): its receive
    buffer, divided by ``share``. The kernel recomputes the clamp from the buffer of the moment
    (from Linux 6.7, whenever the payload share it measures changes), so a clamp taken while the
    buffer was smaller would hold a raised buffer's window to the smaller one's. A small lane is
    clamped at half its buffer (``share`` 2), what it holds at the kernel's least payload share,
    so that it does not advertise more than it can queue: a drop there lowers the sender's
    congestion threshold, from which a promoted or granted connection climbs back slowly at long
    round trips."""
    if sock is None:
        return
    receive = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, receive // share)


async def open_upstream(address: str, port: int, buffer: int):
    """Dial ``address:port`` with the socket's buffers at ``buffer``, the most this connection
    may be given, before the connect: the window's scale is fixed when the connection is
    established (tcp(7)), and a buffer raised afterwards could not widen the window beyond it.
    The splice lowers the buffers to the default before any byte moves."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        set_buffers(sock, buffer, buffer)
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, (address, port))
        return await asyncio.open_connection(sock=sock, limit=STREAM_LIMIT)
    except BaseException:
        sock.close()
        raise


def _abort(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    sock = writer.get_extra_info("socket")
    try:
        if sock is not None:
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
    except OSError:
        pass
    writer.transport.abort()


@dataclass
class Lane:
    full: bool  # a full lane (the default), else a small one


@dataclass
class Conn:
    conn_id: int
    client: asyncio.StreamWriter
    upstream: asyncio.StreamWriter | None = None
    bytes_up: int = 0
    bytes_down: int = 0
    cut: bool = False
    ended: bool = False
    tasks: list = field(default_factory=list)
    lane: Lane = field(default_factory=lambda: Lane(False))
    # Holds a grant: raised, or lowered with more than its lane allows still held.
    granted: bool = False
    raised: bool = False  # its buffers are an active connection's
    read_size: int = READ_SIZE
    demoting: bool = (
        False  # a quiet full lane at the small sizes, its lane not handed over
    )
    drain_reset: bool = False  # reset after FLUSH_SECONDS: recorded error
    moved: int = 0  # bytes moved at the last tune
    busy_at: float = 0.0  # when it last moved at least IDLE_RATE


class Broker:
    def __init__(
        self,
        policy: Policy,
        link: SandboxdLink,
        resolve: Callable[[str], Awaitable[list[str]]],
        *,
        original_dst: Callable[[Any], tuple[str, int]] = original_destination,
        connect=open_upstream,
        peek_seconds: float = PEEK_SECONDS,
        max_connections: int = MAX_CONNECTIONS,
    ):
        self.policy = policy
        self.link = link
        self.resolve = resolve
        self.original_dst = original_dst
        self.connect = connect  # (address, port, buffer) -> (reader, writer)
        self.peek_seconds = peek_seconds
        self.max_connections = max_connections
        self.conns: dict[int, Conn] = {}
        self.active = 0  # connections being handled, from accept to their end
        self.grants = ACTIVE_GRANTS  # grants not held by an open connection
        self.full_free = FULL_LANES  # full lanes not held by an open connection
        self.lanes: dict[Any, Lane] = {}  # by client writer, from enter to leave
        self._tuner: asyncio.Future | None = None
        self._next = 1
        link.broker = self

    def accepted(self, writer: asyncio.StreamWriter) -> bool:
        """Bound a new client socket's buffers before anything is read from it (the broker's
        and the relay's): False, with the connection reset, if the socket refuses."""
        try:
            set_buffers(writer.get_extra_info("socket"), SMALL_BUFFER, SMALL_BUFFER)
            set_window(writer.get_extra_info("socket"), share=2)
        except OSError:
            _abort(writer)
            return False
        set_read_size(writer.transport, SMALL_READ_SIZE)
        return True

    def enter(self, writer: asyncio.StreamWriter) -> Lane:
        """Count a connection against the limit and give it a lane: a full one while fewer than
        FULL_LANES are held, else a small one (the broker's and the relay's)."""
        self.active += 1
        lane = Lane(self.full_free > 0)
        self.lanes[writer] = lane
        if lane.full:
            self.full_free -= 1
            sock = writer.get_extra_info("socket")
            try:
                set_buffers(sock, CLIENT_RECV_BUFFER, CLIENT_SEND_BUFFER)
                set_window(sock)
            except OSError:
                pass  # the socket is closing: nothing more will queue on it
            set_read_size(writer.transport, READ_SIZE)
        return lane

    def leave(self, writer: asyncio.StreamWriter) -> None:
        """The connection's end, after its sockets are closed: its lane and its place free."""
        lane = self.lanes.pop(writer, None)
        if lane is not None and lane.full:
            self.full_free += 1
        self.active -= 1

    async def _peek(self, reader: asyncio.StreamReader) -> tuple[bytes, tuple | None]:
        """``(data, (kind, name))`` with ``kind`` ``sni`` or ``host``, or ``(data, None)``."""
        data = b""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.peek_seconds
        while len(data) < MAX_PEEK:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return data, None
            try:
                chunk = await asyncio.wait_for(
                    reader.read(MAX_PEEK - len(data)), remaining
                )
            except asyncio.TimeoutError:
                return data, None
            if not chunk:
                return data, None
            data += chunk
            try:
                found = authority(data)
            except PeekError:
                return data, None
            if found is not None:
                return data, found
        return data, None

    async def _deny(self, writer, reason: str, dest: str, port: int | None) -> None:
        """Count the denial (reported to sandboxd first) and reset the connection: once
        the report is in the kernel, or, when the link is lost first (``flushed`` False), at
        once, as every connection is reset once the link is lost (the service is then fenced
        for good and exits). Such a report reaches sandboxd's tally only if it was already in
        the kernel; sandboxd's summary has counts only when it read the link to a clean end,
        which comes only once this process has exited. A denial that is not counted (it
        cannot be reported, or names port 0) is reset all the same.
        """
        if self.policy.deny(reason, dest, port):
            await self.policy.flushed()
        _abort(writer)

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            destination, port = self.original_dst(writer.get_extra_info("socket"))
        except (OSError, struct.error, TypeError):
            _abort(writer)
            return
        if not self.accepted(writer):
            return
        name = self.policy.name_for(destination)
        if name is None:
            await self._deny(writer, "ip_destination", destination, port)
            return
        if self.active >= self.max_connections:
            await self._deny(writer, "limit", name, port)
            return
        self.enter(writer)
        try:
            await self._handle(reader, writer, name, port)
        finally:
            # Every terminal path (a failed dial included) closes the client before its slot
            # is freed, so the bound counts every open socket.
            if not writer.is_closing():
                _abort(writer)
            self.leave(writer)

    async def _handle(self, reader, writer, name: str, port: int) -> None:
        data, peeked = await self._peek(reader)
        if peeked is None:
            await self._deny(writer, "authority_required", name, port)
            return
        kind, found = peeked
        if found != name:
            await self._deny(writer, "authority_mismatch", name, port)
            return
        dial_port = port
        index: int | None
        for _attempt in range(RETRIES):
            if self.policy.fenced or self.policy.plan is None:
                await self._deny(writer, "not_allowed", name, port)
                return
            phase, revision = self.policy.phase, self.policy.revision
            route = plans.relay_route(self.policy.plan, phase, name, port)
            if route is not None:
                # A plan v2's model relay: TLS whose SNI is the relay name,
                # to exactly the relay's VPC address and port; no DoT and no public-address
                # check (the runner TD's address is private by design). Its admission names
                # the place after the agent phase's rules (the relay is not one of them).
                if kind != "sni":
                    await self._deny(writer, "authority_required", name, port)
                    return
                index = len(plans.phase_rules(self.policy.plan, phase))
                addresses = [route["address"]]
                dial_port = route["port"]
            else:
                index, reason = plans.match(
                    self.policy.plan, phase, name, port, self.policy.platform
                )
                if reason is not None:
                    await self._deny(writer, reason, name, port)
                    return
                try:
                    addresses = await self.resolve(name)
                except (DotError, OSError, asyncio.TimeoutError):
                    self.policy.dot_failures += 1
                    try:
                        await self.link.health()
                    except LinkLost:
                        pass
                    _abort(writer)
                    return
                if (self.policy.phase, self.policy.revision) != (phase, revision):
                    continue  # the policy changed while resolving: decide again
                if not addresses or not all(
                    plans.address_is_public(address, self.policy.platform)
                    for address in addresses
                ):
                    await self._deny(writer, "non_public_address", name, port)
                    return
            conn_id = self.next_conn_id()
            try:
                reply = await self.link.admit(
                    {
                        "conn_id": conn_id,
                        "phase": phase,
                        "revision": revision,
                        "name": name,
                        "port": port,
                        "rule_index": index,
                        "authority": found,
                        "dialled_address": addresses[0],
                    }
                )
            except LinkLost:
                _abort(writer)
                return
            result = reply.get("result")
            if result == "ok":
                break
            if result == "retry":
                await asyncio.sleep(RETRY_SECONDS)
                continue
            await self._deny(
                writer,
                "limit" if reply.get("reason") == "limit" else "not_allowed",
                name,
                port,
            )
            return
        else:
            await self._deny(writer, "not_allowed", name, port)
            return
        await self.splice(conn_id, reader, writer, addresses[0], dial_port, data)

    def next_conn_id(self) -> int:
        """The next connection id; the API relay (``relay.py``) draws from the same sequence."""
        conn_id = self._next
        self._next += 1
        return conn_id

    async def splice(self, conn_id, reader, writer, address, port, data=b"") -> None:
        """After sandboxd acknowledged the ``egress_accept``: dial ``address:port``, send the
        peeked ``data``, splice both ways and end with ``egress_end``. A grant the connection
        holds goes back to the pool however it ends (its sockets are then closed)."""
        self.policy.accepted += 1
        conn = Conn(conn_id, writer)
        entered = writer in self.lanes
        if entered:  # enter() gave the lane; leave() hands it back
            conn.lane = self.lanes[writer]
        self.conns[conn_id] = conn
        try:
            await self._splice(conn, reader, writer, address, port, data)
        finally:
            if conn.granted:
                conn.granted = False
                self.grants += 1
            if (
                not entered and conn.lane.full
            ):  # a lane splice made: its own to hand back
                conn.lane.full = False
                self.full_free += 1

    async def _splice(self, conn, reader, writer, address, port, data) -> None:
        try:
            upstream_reader, upstream = await asyncio.wait_for(
                self.connect(address, port, ACTIVE_UPSTREAM_RECV_BUFFER),
                CONNECT_SECONDS,
            )
        except (OSError, asyncio.TimeoutError):
            await self._end(conn, "error")
            return
        conn.upstream = upstream
        if conn.cut:
            _abort(upstream)
            return
        try:
            self._resize(conn, active=False)  # the default, before any byte moves
        except OSError:
            _abort(upstream)
            await self._end(conn, "error")
            return
        # A writer holds at most the chunk it was given: drain() waits until the kernel took
        # all of it, so the splice reads no more while the other side is slow; and the kernel
        # takes at most one chunk past a send queue's buffer (``RecordSocket``).
        writer.transport.set_write_buffer_limits(high=0)
        upstream.transport.set_write_buffer_limits(high=0)
        end_each_send(writer.transport)
        end_each_send(upstream.transport)
        upstream.write(data)
        conn.bytes_up += len(data)
        conn.busy_at = asyncio.get_running_loop().time()  # quiet only from here
        if self._tuner is None or self._tuner.done():
            self._tuner = asyncio.ensure_future(self.tune())
        up = asyncio.ensure_future(self._pipe(reader, upstream, conn, "up"))
        down = asyncio.ensure_future(self._pipe(upstream_reader, writer, conn, "down"))
        conn.tasks = [up, down]
        await asyncio.gather(up, down, return_exceptions=True)
        await self._end(conn, "error" if conn.drain_reset else "closed")

    async def _pipe(self, reader, writer, conn: Conn, direction: str) -> None:
        try:
            while not conn.cut:
                chunk = await reader.read(conn.read_size)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
                if direction == "up":
                    conn.bytes_up += len(chunk)
                else:
                    conn.bytes_down += len(chunk)
        except (ConnectionError, OSError):
            pass
        finally:
            if not conn.cut:
                await self._flush(writer, conn)
                try:
                    writer.close()
                except Exception:  # noqa: BLE001 - closing a dead transport
                    pass

    async def _flush(self, writer, conn: Conn) -> None:
        """Half-close ``writer`` and wait until its peer has taken what the kernel still holds
        for it, the peer is gone, the connection is cut, or FLUSH_SECONDS pass (then reset it).
        Until then those bytes are this service's: the connection keeps its lane and its place
        in the limit (the module docstring)."""
        sock = writer.get_extra_info("socket")
        if sock is None or writer.is_closing():
            return
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            return
        loop = asyncio.get_running_loop()
        deadline = loop.time() + FLUSH_SECONDS
        while not conn.cut and not writer.is_closing():
            try:
                if queued_to_send(sock) == 0 or socket_closed(sock):
                    return
            except (OSError, ValueError):
                return
            if loop.time() >= deadline:
                conn.drain_reset = True
                _abort(writer)
                return
            await asyncio.sleep(FLUSH_POLL_SECONDS)

    def _resize(self, conn: Conn, *, active: bool) -> None:
        """Give ``conn`` an active connection's buffers, or its lane's."""
        up = conn.upstream.get_extra_info("socket")
        client = conn.client.get_extra_info("socket")
        if active:
            set_buffers(up, ACTIVE_UPSTREAM_RECV_BUFFER, ACTIVE_UPSTREAM_SEND_BUFFER)
            set_buffers(client, CLIENT_RECV_BUFFER, ACTIVE_CLIENT_SEND_BUFFER)
            conn.read_size = ACTIVE_READ_SIZE
        elif conn.lane.full and not conn.demoting:
            set_buffers(up, UPSTREAM_BUFFER, UPSTREAM_BUFFER)
            set_buffers(client, CLIENT_RECV_BUFFER, CLIENT_SEND_BUFFER)
            conn.read_size = READ_SIZE
        else:
            set_buffers(up, SMALL_UPSTREAM_RECV_BUFFER, SMALL_BUFFER)
            set_buffers(client, SMALL_BUFFER, SMALL_BUFFER)
            conn.read_size = SMALL_READ_SIZE
        share = 1 if active or (conn.lane.full and not conn.demoting) else 2
        set_window(up, share)
        set_window(client, share)
        set_read_size(conn.upstream.transport, conn.read_size)
        set_read_size(conn.client.transport, conn.read_size)
        conn.raised = active

    def window_full(self, conn: Conn, delta: int) -> bool:
        """Whether ``conn`` moved, over the last interval, at least WINDOW_FULL_SHARE of what its
        window allows: its window taken as half its upstream receive buffer (the kernel's
        initial payload share), per its round trip (``round_trip_seconds``)."""
        up = conn.upstream.get_extra_info("socket")
        rtt = round_trip_seconds(up)
        if not rtt:
            return False
        window = up.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) // 2
        return delta >= WINDOW_FULL_SHARE * window * TUNE_SECONDS / rtt

    async def tune(self) -> None:
        """While connections are open, every ``TUNE_SECONDS``: lower an active connection that
        has been quiet for ``IDLE_SECONDS``, and take back its grant once its sockets hold no
        more than its lane allows; finish or cancel demotions (a demoted lane is handed over once
        its sockets are within the small sizes, or kept if it is busy again); grant the free
        grants to the connections that moved the most, at least ``GRANT_RATE``; give free full
        lanes to the small lanes that keep their windows full, the busiest first; and while any
        of those still waits, demote as many full lanes quiet for ``IDLE_SECONDS``."""
        loop = asyncio.get_running_loop()
        while self.conns:
            await asyncio.sleep(TUNE_SECONDS)
            now = loop.time()
            candidates = []
            waiting = []
            for conn in list(self.conns.values()):
                if conn.upstream is None or conn.cut or conn.ended:
                    continue
                moved = conn.bytes_up + conn.bytes_down
                delta, conn.moved = moved - conn.moved, moved
                if delta >= IDLE_RATE * TUNE_SECONDS:
                    conn.busy_at = now
                quiet = now - conn.busy_at >= IDLE_SECONDS
                up = conn.upstream.get_extra_info("socket")
                client = conn.client.get_extra_info("socket")
                try:
                    if conn.raised and quiet:
                        self._resize(conn, active=False)
                    size = conn.read_size
                    if conn.granted and not conn.raised:
                        if delta >= GRANT_RATE * TUNE_SECONDS:
                            # busy again: keeps its grant
                            self._resize(conn, active=True)
                        elif within_buffers(up, size) and within_buffers(client, size):
                            conn.granted = False
                            self.grants += 1
                    if conn.demoting:
                        if not quiet:  # busy again: keeps its full lane
                            conn.demoting = False
                            if not conn.raised:
                                self._resize(conn, active=False)
                        elif within_buffers(up, size) and within_buffers(client, size):
                            conn.demoting = False
                            conn.lane.full = False
                            self.full_free += 1
                    if not conn.lane.full and self.window_full(conn, delta):
                        waiting.append((delta, conn.conn_id, conn))
                except OSError:
                    continue  # its sockets are closing; splice and leave hand back
                if not conn.granted and delta >= GRANT_RATE * TUNE_SECONDS:
                    candidates.append((delta, conn.conn_id, conn))
            for _delta, _conn_id, conn in sorted(candidates, reverse=True):
                if self.grants == 0:
                    break
                try:
                    self._resize(conn, active=True)
                except OSError:
                    continue
                conn.granted = True
                self.grants -= 1
            waiting.sort(reverse=True)
            while waiting and self.full_free > 0:
                _delta, _conn_id, conn = waiting.pop(0)
                if conn.lane.full or conn.cut or conn.ended:
                    continue
                conn.lane.full = True
                self.full_free -= 1
                if not conn.raised:
                    try:
                        self._resize(conn, active=False)  # its new lane's buffers
                    except OSError:
                        continue  # closing: leave() hands the lane back
            if waiting:
                self._demote(len(waiting), now)

    def _demote(self, wanted: int, now: float) -> None:
        """Start demoting ``wanted`` full lanes quiet for IDLE_SECONDS: those whose queues already
        fit the small sizes first (handed over at the next tune), then the longest quiet. A
        demotion still draining is not counted: drained ones were handed over earlier in this
        tune, and one that stays full (a stalled reader) must not keep the others from a waiting
        small lane."""
        quiet = [
            c
            for c in self.conns.values()
            if c.lane.full
            and not (c.demoting or c.granted or c.cut or c.ended)
            and c.upstream is not None
            and now - c.busy_at >= IDLE_SECONDS
        ]
        quiet.sort(key=lambda c: (not self._fits_small(c), c.busy_at, c.conn_id))
        for conn in quiet[: max(0, wanted)]:
            conn.demoting = True
            try:
                # the small sizes; the lane frees once drained
                self._resize(conn, active=False)
            except OSError:
                conn.demoting = False

    @staticmethod
    def _fits_small(conn: Conn) -> bool:
        """Whether ``conn``'s queues already fit a small lane's buffers (as the kernel counts
        them: twice each), so a demotion would hand its lane over at once."""
        try:
            return within_buffers(
                conn.upstream.get_extra_info("socket"),
                SMALL_READ_SIZE,
                receive=2 * SMALL_UPSTREAM_RECV_BUFFER,
                send=2 * SMALL_BUFFER,
            ) and within_buffers(
                conn.client.get_extra_info("socket"),
                SMALL_READ_SIZE,
                receive=2 * SMALL_BUFFER,
                send=2 * SMALL_BUFFER,
            )
        except OSError:
            return False

    async def _end(self, conn: Conn, outcome: str) -> int | None:
        if conn.ended:
            return None
        conn.ended = True
        self.conns.pop(conn.conn_id, None)
        try:
            return await self.link.end(
                conn.conn_id, conn.bytes_up, conn.bytes_down, outcome
            )
        except LinkLost:
            return None

    async def cut_all(self, *, record: bool = True) -> list[dict]:
        """Cut every open connection (RST) and record ``egress_end {cut}`` for each."""
        cuts = []
        for conn in list(self.conns.values()):
            conn.cut = True
            for task in conn.tasks:
                task.cancel()
            _abort(conn.client)
            _abort(conn.upstream)
            if record:
                seq = await self._end(conn, "cut")
                if seq is not None and seq >= 0:
                    cuts.append({"conn_id": conn.conn_id, "seq": seq})
            else:
                conn.ended = True
                self.conns.pop(conn.conn_id, None)
        return cuts

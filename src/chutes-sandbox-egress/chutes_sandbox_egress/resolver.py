"""The TD resolver on ``127.0.0.53:53`` (UDP and TCP) in the sandbox's namespace.

An A query for an allowed, non-platform name gets its synthetic address; AAAA and other types
for an allowed name get an empty NOERROR; any other name gets REFUSED, is never sent upstream,
and is counted. Nothing is forwarded upstream from here: the broker resolves over DoT only when
it admits a connection.

A REFUSED answer is sent only once its denial's report to sandboxd is in the
kernel (``Policy.flushed``); a denial that could not be reported (the link is lost) gets no
answer.

The TCP resolver serves at most ``MAX_TCP_CONNECTIONS``
connections at a time (``TcpConnections``; one past them is closed unanswered), each with fixed
socket buffers (``TCP_BUFFER``) and reads of at most ``TCP_READ_SIZE``, so what it can hold is part of
the egress service's bound.
"""

from __future__ import annotations

import asyncio
import socket
import struct

from .dns import DnsError, answer_a, answer_empty, answer_refused, formerr, parse_query
from .policy import Policy

TCP_IDLE_SECONDS = 10
MAX_TCP_QUERIES = 64
MAX_TCP_CONNECTIONS = 16
TCP_BUFFER = (
    1 << 14
)  # SO_RCVBUF and SO_SNDBUF of each connection (doubled by the kernel)
TCP_READ_SIZE = (
    1 << 14
)  # a read's most, into the StreamReader (also its server's limit)


class TcpConnections:
    """The TCP resolver's open connections, at most ``limit`` (the module docstring)."""

    def __init__(self, limit: int = MAX_TCP_CONNECTIONS):
        self.limit = limit
        self.open = 0


def respond(policy: Policy, message: bytes) -> bytes | None:
    try:
        query = parse_query(message)
    except DnsError:
        return formerr(message)
    kind, value = policy.dns(query.name, query.qtype)
    if kind == "a":
        return answer_a(query, value)
    if kind == "empty":
        return answer_empty(query)
    if kind == "drop":
        return None
    return answer_refused(query)


class UdpResolver(asyncio.DatagramProtocol):
    def __init__(self, policy: Policy):
        self.policy = policy
        self.transport = None
        self._waiting: set[asyncio.Task] = set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        reply = respond(self.policy, data)
        if reply is None or self.transport is None:
            return
        if self.policy.backlog():
            # a denial's report is still on its way to the kernel: answer once it is there
            task = asyncio.ensure_future(self._send_flushed(reply, addr))
            self._waiting.add(task)
            task.add_done_callback(self._waiting.discard)
        else:
            self.transport.sendto(reply, addr)

    async def _send_flushed(self, reply: bytes, addr) -> None:
        if await self.policy.flushed() and self.transport is not None:
            self.transport.sendto(reply, addr)


async def tcp_resolver(
    policy: Policy,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    connections: TcpConnections | None = None,
) -> None:
    if connections is not None:
        if connections.open >= connections.limit:
            writer.close()
            return
        connections.open += 1
    sock = writer.get_extra_info("socket")
    try:
        if sock is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, TCP_BUFFER)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, TCP_BUFFER)
        if hasattr(writer.transport, "max_size"):
            writer.transport.max_size = TCP_READ_SIZE
    except OSError:
        pass  # closing: the reads below end at once
    try:
        for _ in range(MAX_TCP_QUERIES):
            header = await asyncio.wait_for(reader.readexactly(2), TCP_IDLE_SECONDS)
            (length,) = struct.unpack("!H", header)
            message = await asyncio.wait_for(
                reader.readexactly(length), TCP_IDLE_SECONDS
            )
            reply = respond(policy, message)
            if reply is None or not await policy.flushed():
                break
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()
        if connections is not None:
            connections.open -= 1

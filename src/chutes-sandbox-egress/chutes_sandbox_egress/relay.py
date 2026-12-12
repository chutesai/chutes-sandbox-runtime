"""The API relay on ``127.0.0.1:15002``, in role ``runner`` only.

A runner TD's namespace table DNATs exactly the session's ``egress.api_endpoint`` to this socket
(the agent's runner table); every other destination still reaches the broker, whose
platform-endpoint and non-public refusals are unchanged. The relay listens only when the socket
unit passed its socket (the runner's relay socket unit; no other role starts it) and denies every
connection unless sandboxd's ``init`` named the endpoint (a v2 session).

For each connection the destination (``SO_ORIGINAL_DST``) must be that endpoint, else the
connection is denied ``ip_destination`` (counted in the phase's ``egress_summary``) and nothing is
dialled. The relay submits ``egress_accept {conn_id, route: "api", dest: "<address>:<port>",
phase}`` and waits for sandboxd's acknowledgement before any byte moves; then it dials exactly the
endpoint, splices bytes (TLS runs end to end between the runner and the API; the relay sees only
bytes) and ends with ``egress_end``. Connection ids, the 256-connection bound, the accepted count,
the lanes and bounded socket buffers and the cuts at an advance, a fence or a lost link are the
broker's.
"""

from __future__ import annotations

import asyncio
import struct
from typing import Any, Callable

from .broker import RETRIES, RETRY_SECONDS, Broker, _abort, original_destination
from .link import LinkLost

ROUTE = "api"


class Relay:
    def __init__(
        self,
        broker: Broker,
        *,
        original_dst: Callable[[Any], tuple[str, int]] = original_destination,
    ):
        self.broker = broker
        self.policy = broker.policy
        self.link = broker.link
        self.original_dst = original_dst

    def endpoint(self) -> tuple[str, int] | None:
        named = self.link.api_endpoint
        if named is None:
            return None
        return named["address"], named["port"]

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            destination, port = self.original_dst(writer.get_extra_info("socket"))
        except (OSError, struct.error, TypeError):
            _abort(writer)
            return
        if not self.broker.accepted(writer):
            return
        if (destination, port) != self.endpoint():
            await self.broker._deny(writer, "ip_destination", destination, port)
            return
        if self.broker.active >= self.broker.max_connections:
            await self.broker._deny(writer, "limit", destination, port)
            return
        self.broker.enter(writer)
        try:
            await self._relay(reader, writer, destination, port)
        finally:
            if not writer.is_closing():
                _abort(writer)
            self.broker.leave(writer)

    async def _relay(self, reader, writer, address: str, port: int) -> None:
        dest = f"{address}:{port}"
        for _attempt in range(RETRIES):
            if self.policy.fenced or self.policy.plan is None:
                await self.broker._deny(writer, "not_allowed", address, port)
                return
            conn_id = self.broker.next_conn_id()
            try:
                reply = await self.link.admit(
                    {
                        "conn_id": conn_id,
                        "route": ROUTE,
                        "dest": dest,
                        "phase": self.policy.phase,
                        "revision": self.policy.revision,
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
            await self.broker._deny(
                writer,
                "limit" if reply.get("reason") == "limit" else "not_allowed",
                address,
                port,
            )
            return
        else:
            await self.broker._deny(writer, "not_allowed", address, port)
            return
        await self.broker.splice(conn_id, reader, writer, address, port)

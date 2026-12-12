"""sandboxd's OTLP/HTTP sink (``otlp.sink: "sandboxd-loopback-v1"``).

OpenShell's OTLP export (the gateway's and the supervisor's spans, and the agent trace relay that
answers the workload at ``192.0.0.8:4318``) goes to ``127.0.0.1:4318`` inside the sandbox's egress
netns. The listening socket is made there by a thread of sandboxd that enters the netns for the
``socket``/``bind``/``listen`` only (``bind_in_netns``), as the egress service's sockets are bound
there by its socket unit; the netns's ``sbx_egress`` table leaves ``127.0.0.0/8`` alone, so the
gateway and the supervisor reach it without the broker. It is not a plan rule and not a
platform endpoint.

Each request body (any path) is written to its own capture file, at most 32 MiB in all (later
bodies are counted only: ``capped``), and answered 200 with an empty body (an empty
``Export*ServiceResponse``). Delivery is best effort and OTLP is never a decision source; the
files' digests go into ``openshell_decision_summary.otlp_files``.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import threading
from pathlib import Path

from chutes_sandbox_common import sandbox_session as ss

CLONE_NEWNET = 0x40000000
MAX_REQUEST_BYTES = 8 * 1024**2
MAX_HEADER_BYTES = 16 * 1024
HEADER_TIMEOUT = 10


def bind_in_netns(netns: Path, host: str, port: int) -> socket.socket:
    """A listening TCP socket bound inside ``netns``: made by a short-lived thread that joins
    the namespace (``setns`` changes only the calling thread's), so sandboxd itself never
    leaves the TD's root netns."""
    result: dict = {}

    def work() -> None:
        try:
            fd = os.open(netns, os.O_RDONLY | os.O_CLOEXEC)
            try:
                os.setns(fd, CLONE_NEWNET)
            finally:
                os.close(fd)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
            sock.listen(64)
            sock.setblocking(False)
            result["socket"] = sock
        except BaseException as exc:  # noqa: BLE001 - reported to the caller
            result["error"] = exc

    thread = threading.Thread(target=work, name="otlp-bind", daemon=True)
    thread.start()
    thread.join()
    if "error" in result:
        raise OSError(f"the OTLP sink cannot bind in {netns}: {result['error']}")
    return result["socket"]


class OtlpSink:
    """The sink of one sandbox (its files under ``directory``)."""

    def __init__(self, directory: Path, cap: int = ss.OTLP_CAPTURE_MAX_BYTES):
        self.directory = Path(directory)
        self.cap = cap
        self.bytes = 0
        self.files: list = []
        self.capped = 0
        self.server: asyncio.base_events.Server | None = None

    def store(self, body: bytes) -> None:
        if self.bytes + len(body) > self.cap or len(self.files) >= ss.MAX_OTLP_FILES:
            self.capped += 1
            return
        name = f"otlp-{len(self.files):06d}.bin"
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        (self.directory / name).write_bytes(body)
        self.bytes += len(body)
        self.files.append(
            {
                "bytes": len(body),
                "name": name,
                "sha256": hashlib.sha256(body).hexdigest(),
                "truncated": False,
            }
        )

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT)
            if len(head) > MAX_HEADER_BYTES:
                raise ValueError("headers too large")
            length = 0
            for line in head.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"content-length":
                    length = int(value.strip())
            if not 0 <= length <= MAX_REQUEST_BYTES:
                raise ValueError("body too large")
            body = await asyncio.wait_for(reader.readexactly(length), HEADER_TIMEOUT)
            self.store(body)
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ValueError, OSError):
            self.capped += 0  # a malformed request is dropped; OTLP is best effort
        finally:
            writer.close()

    async def start(self, sock: socket.socket) -> None:
        self.server = await asyncio.start_server(self.handle, sock=sock)

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    def entries(self) -> list:
        return sorted(self.files, key=lambda entry: entry["name"])

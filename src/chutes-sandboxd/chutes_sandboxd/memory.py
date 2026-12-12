"""sandboxd's memory bound: its units' ``MemoryMax``, from the code's constants.

sandboxd's memory cgroup is charged for what sandboxd holds (its podman and helpers run in the
sandbox's cgroup, not here). Each part is bounded by a constant of the code:

* **The store**: at most ``STORE_LIMIT_BYTES`` (1 GiB) charged (``store.Store``), and every byte it
  charges is at least a byte of sandboxd's memory. An output is a file in the
  unit's ``RuntimeDirectory`` (tmpfs), whose pages are charged to this cgroup one byte per byte,
  since every output is written into the store as it arrives (``store.OutputFile``) and none is
  held in memory. A record is held in memory with what its operation keeps for the sandbox's life
  (its entry for replays, an exec's state, a background process's objects), and is charged at that
  cost (``sequencer.record_charge``; ``test_sandboxd_memory`` measures each kind of operation in a
  process of its own and requires what it keeps, with a fifth for the allocator, to be at most its
  charge). So the store holds at most ``STORE_LIMIT_BYTES``.
* **Upload bodies**: at most ``MAX_IN_FLIGHT`` requests hold one (``Sandboxd._count_upload``),
  each in one buffer of at most ``MAX_BODY_BYTES`` (``app.read_upload_body``), received
  ``UPLOAD_READ_CHUNK`` at a time and fed to its copier or helper ``FEED_WRITE_BYTES`` at a time
  (``podman.feed_stdin``): ``UPLOAD_HELD_BYTES`` each.
* **JSON request bodies**: at most ``app.JSON_BODY_BYTES`` each (an
  OpenShell policy revision ``app.POLICY_BODY_BYTES``), held in the sandbox's JSON budget,
  ``app.JSON_MEMORY_BYTES`` (a maximal policy at its widest, fourteen times its size), from
  before it is read until the operation it starts has ended, at what reading, parsing and keeping
  it costs (``app.json_cost``, ``app.BodyHold``); past the budget a body is refused before it is
  read or parsed.
* **The process**: the interpreter, its modules and the app with no operation, measured
  (``SANDBOXD_BASELINE_BYTES``).
* **The margin** (``MEMORY_MARGIN_BYTES``): what is in hand one write or read at a time, never a
  whole body (a stored body's response write, ``app.RESPONSE_WRITE_BYTES``; an inline stream's
  encode, ``app.INLINE_ENCODE_BYTES``; a read's copy into the store,
  ``operations.READ_COPY_BYTES``; an exec's stream chunk; a ``tar_get``'s gzip state; aiohttp's
  per-connection buffers), and the allocator's slack. A ``GET /tar``'s kept member names and
  manifest lines are within it too: at most ``operations.TAR_NAMES_MAX_BYTES`` (16 MiB) of names
  beside the reader's 65,536 members, measured at about 310 bytes a member and 2 bytes a name
  byte, so at most about 52 MiB (65,536 members of 256-byte names), and at most
  ``app.ISOLATED_TAR_GETS_MAX`` (2) run at once: at most about 104 MiB of the 256 MiB.

Past the bound the kernel ends this sandboxd alone (its sandbox fails closed), never the member.

A shared slot's sandboxd has a budget of its own, ``SHARED_MEMORY_MAX_BYTES``, which the agent sets as its unit's ``MemoryMax`` at
the slot's start (``chutes_sandbox.launch.set_sandboxd_memory``) and which is a member v2's
per-slot control reserve (``SLOT_CONTROL_BYTES_V2``, ``slot_control_bytes(2)``):
its outputs are on the slot's disk and its uploads are spooled there (``store.Store.shared``,
``spool``), so it holds the process (idle about 54 MiB once
``release_import_memory`` has run), its records (charged at their memory cost, at most
``SHARED_RECORDS_LIMIT_BYTES``; the outputs it keeps in memory while the slot's disk is full are
charged at their memory cost within that same budget, at most
``store.SHARED_MEMORY_OUTPUTS_LIMIT_BYTES`` of it, ``store.memory_output_cost``),
each upload's read and feed write in hand, its JSON request
bodies (at most ``app.JSON_BODY_BYTES`` each, within ``app.SHARED_JSON_MEMORY_BYTES``, which a
``GET /tar``'s kept names share: ``operations.TAR_KEPT_MAX_BYTES``, 4 MiB at their real cost,
about 6,600 members of 40-byte names)
and a margin. Its connections' kernel buffers are charged to its unit too: each
connection is held to ``SHARED_SOCKET_BUFFER_BYTES`` each way (``limit_socket_buffers``; the
kernel doubles it, and ``net.core.[rw]mem_max`` holds it to at most 208 KiB before), and at most
``SHARED_CONNECTIONS_MAX`` connections are served at once (``cap_connections``):
at most 32 x 2 x 512 KiB = 32 MiB, measured at 12 MiB under the real 240M scope's mixed
load. That term comes out of the margin and the records' charge (a record's memory is about two
thirds of what it is charged: some 40 MiB at their line).
"""

from __future__ import annotations

import asyncio
import ctypes
import socket
from typing import Any, Iterable

from .app import (
    JSON_MEMORY_BYTES,
    MAX_BODY_BYTES,
    MAX_IN_FLIGHT,
    SHARED_JSON_MEMORY_BYTES,
    UPLOAD_READ_CHUNK,
)
from .podman import FEED_WRITE_BYTES
from .store import SHARED_RECORDS_LIMIT_BYTES, STORE_LIMIT_BYTES

MIB = 1024**2

UPLOAD_HELD_BYTES = MAX_BODY_BYTES + UPLOAD_READ_CHUNK + FEED_WRITE_BYTES
# The process with no operation: the VmRSS of a sandboxd with its modules imported, its app
# serving and its sandbox begun, 82 MiB (Python 3.12.4 and the guest lock's aiohttp and
# cryptography, the test harness's modules included); with room.
SANDBOXD_BASELINE_BYTES = 128 * MIB
MEMORY_MARGIN_BYTES = 256 * MIB

STORE_MEMORY_BYTES = STORE_LIMIT_BYTES
UPLOADS_MEMORY_BYTES = MAX_IN_FLIGHT * UPLOAD_HELD_BYTES
MEMORY_MAX_BYTES = (
    STORE_MEMORY_BYTES
    + UPLOADS_MEMORY_BYTES
    + JSON_MEMORY_BYTES
    + SANDBOXD_BASELINE_BYTES
    + MEMORY_MARGIN_BYTES
)


def memory_max_setting() -> str:
    """The units' ``MemoryMax=`` value: ``MEMORY_MAX_BYTES`` in MiB, rounded up."""
    return f"{-(-MEMORY_MAX_BYTES // MIB)}M"


# A shared slot's sandboxd. The process: measured idle at 54.3 MiB once the
# imports' freed memory is returned (release_import_memory; 81.4 MiB without), with room.
SHARED_BASELINE_BYTES = 64 * MIB
SHARED_UPLOADS_MEMORY_BYTES = MAX_IN_FLIGHT * (UPLOAD_READ_CHUNK + FEED_WRITE_BYTES)
SHARED_MARGIN_BYTES = 12 * MIB
SHARED_MEMORY_MAX_BYTES = (
    SHARED_BASELINE_BYTES
    + SHARED_RECORDS_LIMIT_BYTES
    + SHARED_UPLOADS_MEMORY_BYTES
    + SHARED_JSON_MEMORY_BYTES
    + SHARED_MARGIN_BYTES
)


# A shared slot's connections (measured in a real 240M scope): each one's
# receive and send buffers, which the kernel doubles and charges to the unit, at this size rather
# than TCP's autotuned 6 and 4 MiB.
SHARED_SOCKET_BUFFER_BYTES = 256 * 1024


def limit_socket_buffers(sockets: Iterable[socket.socket]) -> None:
    """Hold the listening ``sockets``' receive and send buffers to
    ``SHARED_SOCKET_BUFFER_BYTES``; every connection they accept inherits them."""
    for sock in sockets:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SHARED_SOCKET_BUFFER_BYTES)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SHARED_SOCKET_BUFFER_BYTES)


# A shared slot's connections served at once. sandbox-api, its one
# client, holds at most 8 per sandbox (one SandboxdConnection: its control and operations pools,
# ``PinnedClient``'s 4 each; chutes-api ``api/sandbox/transport.py``), and a start's attestation a
# few more for its checks.
SHARED_CONNECTIONS_MAX = 32


class _CappedProtocol(asyncio.Protocol):
    """One connection: served by aiohttp's handler while fewer than the cap's limit are, else
    closed at once, before any request byte is read."""

    def __init__(self, cap: "ConnectionCap"):
        self._cap = cap
        self._handler = None

    def connection_made(self, transport) -> None:
        if self._cap.open >= self._cap.limit:
            self._cap.refused += 1
            transport.abort()
            return
        self._cap.open += 1
        self._handler = self._cap.server()
        self._handler.connection_made(transport)

    def connection_lost(self, exc) -> None:
        if self._handler is not None:
            self._cap.open -= 1
            self._handler.connection_lost(exc)

    def data_received(self, data: bytes) -> None:
        if self._handler is not None:
            self._handler.data_received(data)

    def eof_received(self) -> Any:
        if self._handler is not None:
            return self._handler.eof_received()
        return None

    def pause_writing(self) -> None:
        if self._handler is not None:
            self._handler.pause_writing()

    def resume_writing(self) -> None:
        if self._handler is not None:
            self._handler.resume_writing()


class ConnectionCap:
    """aiohttp's protocol factory (``AppRunner.server``) with at most ``limit`` connections
    served at once (``_CappedProtocol``); the server's other attributes are its own."""

    def __init__(self, server, limit: int):
        self.server = server
        self.limit = limit
        self.open = 0
        self.refused = 0

    def __call__(self) -> _CappedProtocol:
        return _CappedProtocol(self)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.server, name)


def cap_connections(runner, limit: int = SHARED_CONNECTIONS_MAX) -> ConnectionCap:
    """Cap a set-up ``web.AppRunner``'s connections: every site started after this takes the
    capped factory (``TCPSite.start`` creates its server with ``runner.server``)."""
    if runner.server is None:
        raise ValueError("the runner is set up first")
    cap = ConnectionCap(runner.server, limit)
    runner._server = cap
    return cap


def release_import_memory() -> None:
    """Return to the system the memory glibc still holds after sandboxd's imports, once, before
    it serves: compiling the shared module at each start (the image ships sources
    only) leaves about 27 MiB of an idle sandboxd's 81 MiB freed but held. Without glibc's
    ``malloc_trim`` nothing is done."""
    try:
        ctypes.CDLL("libc.so.6").malloc_trim(0)
    except (OSError, AttributeError):
        pass

"""DNS over TLS to the pinned resolvers (DoH is not built).

The resolvers (``/etc/chutes-sandbox/dns-upstreams.json``: address, port 853, server name) and
their trust anchors (``ca-bundle.pem``) are measured. A name is resolved only after the broker
has decided to admit it; a name the TD resolver refused is never sent upstream. The response is
parsed by ``dns.parse_a_answers`` (bounded). ``probe`` is the agent's start-time check
(``dns_unavailable_at_start``).

The resolvers are asked in their order, but a resolver that has neither answered nor failed
within ``HEDGE_SECONDS`` does not hold the lookup for its whole ``TIMEOUT_SECONDS``: the next
resolver is asked as well, and the first answer with A records is taken. Without the hedge, a
first resolver that stalled held each lookup for 5 s before the second was asked (in one
measurement, 1,651 of 4,000 fetches took 5.03-5.33 s). The hedge changes neither the names asked,
the resolvers, their trust anchors nor the broker's checks of the answer.

Each attempt holds a TLS connection while it
runs, and a lookup not answered within the hedge holds two. The service's lookups run through one
``Lookups``: at most ``MAX_LOOKUPS`` at a time (a lookup's own attempts run together, so the hedge
still moves past a stalled resolver at once; counting attempts instead queued every lookup behind
the stalled ones), each within ``LOOKUP_SECONDS`` counting its wait for a slot. Its ``release``
callback runs once none has run for ``IDLE_SECONDS``, and at most every ``RELEASE_SECONDS`` while
lookups keep ending (the service returns the freed heap to the kernel; glibc keeps it otherwise).
An attempt that ends, answered or not, aborts its connection and leaves nothing of it referenced:
a timeout is raised again without asyncio's traceback (``_timed_out``), which would otherwise
keep the connection in a reference cycle until the cyclic collector ran. The process's TLS read
buffer is ``TLS_READ_SIZE`` instead of asyncio's 256 KiB (``bound_tls_buffers``): an answer is at
most 64 KiB.
"""

from __future__ import annotations

import asyncio
import secrets
import ssl
import struct
from asyncio import sslproto
from pathlib import Path
from typing import Any, Mapping, Sequence

from .dns import build_query, parse_a_answers

TIMEOUT_SECONDS = 5
# How long the resolvers asked so far may go without an outcome before the next one is asked too.
HEDGE_SECONDS = 0.5
MAX_RESPONSE = 65535
# An attempt's failures that move the lookup to the next resolver.
_ATTEMPT_ERRORS = (
    OSError,
    asyncio.TimeoutError,
    asyncio.IncompleteReadError,
    ValueError,
)


MAX_LOOKUPS = 16
LOOKUP_SECONDS = 6.0  # a lookup's overall deadline, its wait for a slot included
IDLE_SECONDS = 1.0
RELEASE_SECONDS = 10.0
TLS_READ_SIZE = 16 << 10


class DotError(RuntimeError):
    pass


def bound_tls_buffers(size: int = TLS_READ_SIZE) -> None:
    """asyncio's TLS protocol allocates ``SSLProtocol.max_size`` bytes (256 KiB) for each
    connection, and reads at most that much at a time: this process's TLS connections are its DoT
    attempts, so it lowers that for the process (the module docstring)."""
    sslproto.SSLProtocol.max_size = size


class Lookups:
    """The DoT lookups that share this object (the module docstring): at most ``limit`` at a time,
    each failing with ``asyncio.TimeoutError`` once ``deadline`` seconds pass from its call, its wait
    for a slot included; ``peak`` is the most run at once. ``release`` is called once
    ``idle_seconds`` pass with none running, and when a lookup ends at least ``release_seconds``
    after the last call."""

    def __init__(
        self,
        limit: int = MAX_LOOKUPS,
        *,
        deadline: float = LOOKUP_SECONDS,
        release=None,
        idle_seconds: float = IDLE_SECONDS,
        release_seconds: float = RELEASE_SECONDS,
    ):
        self.limit = limit
        self.deadline = deadline
        self.running = 0
        self.peak = 0
        self.release = release
        self.idle_seconds = idle_seconds
        self.release_seconds = release_seconds
        self.released = 0  # how often ``release`` was called
        self._released_at: float | None = None
        self._slots: asyncio.Semaphore | None = None
        self._idle_handle: asyncio.TimerHandle | None = None

    async def resolve(
        self,
        name: str,
        upstreams: Sequence[Mapping[str, Any]],
        context: ssl.SSLContext,
        **kwargs: Any,
    ) -> list[str]:
        try:
            return await asyncio.wait_for(
                self._run(name, upstreams, context, **kwargs), self.deadline
            )
        except asyncio.TimeoutError:
            pass  # raised again below, outside this block (``_timed_out``)
        raise _timed_out(self.deadline)

    async def _run(self, name, upstreams, context, **kwargs) -> list[str]:
        if self._slots is None:
            self._slots = asyncio.Semaphore(self.limit)
        async with self._slots:
            self.running += 1
            self.peak = max(self.peak, self.running)
            if self._idle_handle is not None:
                self._idle_handle.cancel()
                self._idle_handle = None
            try:
                return await resolve(name, upstreams, context, **kwargs)
            finally:
                self.running -= 1
                if self.release is not None:
                    loop = asyncio.get_running_loop()
                    if self._released_at is None:
                        self._released_at = loop.time()
                    elif loop.time() - self._released_at >= self.release_seconds:
                        self._release()
                    if self.running == 0:
                        self._idle_handle = loop.call_later(
                            self.idle_seconds, self._quiet
                        )

    def _quiet(self) -> None:
        self._idle_handle = None
        if self.running == 0:
            self._release()

    def _release(self) -> None:
        self._released_at = asyncio.get_running_loop().time()
        self.released += 1
        self.release()


def client_context(ca_bundle: Path) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(ca_bundle))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


async def _ask(
    upstream: Mapping[str, Any], name: str, context: ssl.SSLContext
) -> list[str]:
    ident = secrets.randbelow(65536)
    query = build_query(name, ident=ident)
    reader = writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                upstream["address"],
                upstream["port"],
                ssl=context,
                server_hostname=upstream["server_name"],
            ),
            TIMEOUT_SECONDS,
        )
        writer.write(struct.pack("!H", len(query)) + query)
        await writer.drain()
        size = struct.unpack(
            "!H", await asyncio.wait_for(reader.readexactly(2), TIMEOUT_SECONDS)
        )[0]
        if size > MAX_RESPONSE:
            raise DotError("response too large")
        response = await asyncio.wait_for(reader.readexactly(size), TIMEOUT_SECONDS)
        return parse_a_answers(response, ident)
    except asyncio.TimeoutError:
        pass  # raised again below, outside this block (``_timed_out``)
    finally:
        # Abort (no TLS shutdown) and keep nothing of the connection in this frame.
        if writer is not None:
            writer.transport.abort()
        reader = writer = None
    raise _timed_out(TIMEOUT_SECONDS)


def _timed_out(seconds: float) -> asyncio.TimeoutError:
    """A timeout without asyncio's: the ``TimeoutError`` that ``asyncio.wait_for`` raises keeps,
    in its traceback, the timeout object and through it the task it timed out. Stored as that
    task's outcome, it closes a reference cycle (task, exception, traceback, timeout, task) that
    holds the attempt's frames, its StreamReader and so its TLS connection until the cyclic
    collector runs (in one measurement, 118 transports waited so after 15 s of hung resolvers).
    Raised outside the ``except`` block, this one carries no context and nothing of the attempt.
    """
    return asyncio.TimeoutError(f"no answer within {seconds} s")


async def resolve(
    name: str,
    upstreams: Sequence[Mapping[str, Any]],
    context: ssl.SSLContext,
    *,
    hedge_seconds: float = HEDGE_SECONDS,
):
    """The A records of ``name`` from the first pinned resolver that answers with any.

    The resolvers are asked in their order. The next one is asked at once when an attempt fails
    or answers without an A record, and also when ``hedge_seconds`` pass without either; an
    attempt that is overtaken keeps running within its own ``TIMEOUT_SECONDS`` bounds. The first
    answer with A records is returned (the earlier resolver's when two arrive together) and every
    other attempt is cancelled, as all are when the lookup itself is cancelled. ``DotError`` names
    each resolver's failure, in the resolvers' order, when none answered with an A record. A
    finished attempt is dropped at once (its outcome noted), so nothing of it is kept while the
    lookup goes on.
    """
    running: dict[asyncio.Task, int] = {}
    errors: dict[int, str] = {}
    asked = 0

    def ask_next() -> None:
        nonlocal asked
        task = asyncio.ensure_future(_ask(upstreams[asked], name, context))
        running[task] = asked
        asked += 1

    try:
        while running or asked < len(upstreams):
            if not running:
                ask_next()
            done, _ = await asyncio.wait(
                set(running),
                timeout=hedge_seconds if asked < len(upstreams) else None,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:  # no outcome within the hedge: ask the next resolver as well
                ask_next()
                continue
            failed = False
            answer = None
            for task in sorted(done, key=running.__getitem__):
                index = running.pop(task)
                try:
                    addresses = task.result()
                except _ATTEMPT_ERRORS as exc:
                    errors[index] = (
                        f"{upstreams[index]['address']}: {type(exc).__name__}"
                    )
                    failed = True
                    continue
                if addresses:
                    answer = addresses
                    break
                errors[index] = f"{upstreams[index]['address']}: no A record"
                failed = True
            done = task = None  # drop the finished attempts (the docstring)
            if answer is not None:
                return answer
            if failed and running and asked < len(upstreams):
                ask_next()  # an attempt ended without an answer: the next one at once
    finally:
        for task in running:
            task.cancel()
        if running:
            await asyncio.gather(*running, return_exceptions=True)
    raise DotError(
        "; ".join(errors[index] for index in sorted(errors)) or "no resolver"
    )


async def probe(upstreams: Sequence[Mapping[str, Any]], ca_bundle: Path) -> None:
    """One DoT lookup (the first resolver's own server name) through the pinned resolvers."""
    await resolve(
        upstreams[0]["server_name"], upstreams, client_context(Path(ca_bundle))
    )

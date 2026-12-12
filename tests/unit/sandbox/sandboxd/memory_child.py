"""A sandboxd in a process of its own, for ``test_sandboxd_memory``'s parallel upload test, so that
the memory measured is sandboxd's alone.

It is the harness's sandboxd (a real ``Sandboxd`` over the fake podman) serving its app on
127.0.0.1. Its store is filled with real outputs to ``below_line`` bytes under its reserve line.
Its ``podman cp -`` is a real ``cat`` reading the fed tar into /dev/null, and the copiers start
only once ``uploads`` of them wait, so every upload's body is held at once.

Usage: ``python -I -B memory_child.py uploads <directory> <uploads> <below_line>``. It prints
one JSON line (the port), resets its peak RSS (``/proc/self/clear_refs``), and on a line on stdin
prints its report: the RSS before the uploads, the peak during them (``VmHWM``), the store's
charge, its line and its outputs' bytes, and how many copiers waited.

``python -I -B memory_child.py kept <directory> <kind> <count>`` measures what ``count``
operations of ``kind`` keep (``test_what_each_operation_keeps…``) in a process of its own, and
prints one JSON line with the bytes kept, the bytes charged and their ratio.

``python -I -B memory_child.py shared <directory> <uploads>`` drives a shared slot's sandboxd to its
bounds (``shared``): one JSON line (the port) once its records and outputs are near their budgets,
then, on a line on stdin (the parent's uploads done), its report.

``python -I -B memory_child.py fill <directory>`` runs small operations (``file_put`` of one
byte and ``stat``, eight at a time) until the store refuses one, and prints one JSON line: the
RSS before, the peak during the fill (``VmHWM``), the store's charge before and after, its line,
its outputs' bytes, the operations run and the refusal's code.
"""

from __future__ import annotations

import asyncio
import gc
import json
import os
import sys
import tracemalloc
import weakref
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
for _root in (
    REPO / "src" / "chutes-sandbox",
    REPO / "src" / "chutes-sandbox-common",
    REPO / "src" / "chutes-sandboxd",
    REPO / "src" / "chutes-sandbox-egress",
    REPO / "src" / "chutes-sandbox-member",
    HERE,
):
    sys.path.insert(0, str(_root))

from aiohttp import web  # noqa: E402
from chutes_sandboxd.app import ApiError, build_app  # noqa: E402
from chutes_sandboxd.memory import (  # noqa: E402
    cap_connections,
    limit_socket_buffers,
    release_import_memory,
)
from chutes_sandboxd.store import open_store  # noqa: E402
from harness import Harness, records, shared_slot_harness, tar_of  # noqa: E402

FILL_PIECE_BYTES = 32 * 1024**2


def status(field: str) -> int:
    with open("/proc/self/status") as handle:
        for line in handle:
            if line.startswith(field + ":"):
                return int(line.split()[1]) * 1024
    raise RuntimeError(f"no {field} in /proc/self/status")


async def measure_kept(directory: Path, kind: str, count: int) -> None:
    """tracemalloc's growth over ``count`` operations of ``kind``, once they have settled,
    per byte the store charged for them; real processes stand behind the fake podman's execs
    (an asyncio subprocess is what sandboxd keeps). Settled: every process the fake started has
    been reaped and its transport has lost its connection (under load the event loop closes
    an exited process's pipes some iterations later; those objects are in flight, not kept).
    """
    h = Harness(directory)
    await h.begin()
    fake_spawn = h.podman._spawner
    transports: list[weakref.ref] = []

    async def spawn(*argv, stdin=None, stdout=None, stderr=None, **kwargs):
        rest = h.subcommand(list(argv))
        if rest[:1] != ["exec"] or "--interactive" in rest:
            return await fake_spawn(
                *argv, stdin=stdin, stdout=stdout, stderr=stderr, **kwargs
            )
        process = await asyncio.create_subprocess_exec(
            "/bin/echo", "ok", stdin=stdin, stdout=stdout, stderr=stderr
        )
        transports.append(weakref.ref(process._transport))
        h._next_pid += 1
        root = h._next_pid
        h.roots.add(root)
        asyncio.ensure_future(process.wait()).add_done_callback(
            lambda _done: h.roots.discard(root)
        )
        return process

    h.podman._spawner = spawn

    async def one(index: int) -> None:
        if kind == "exec":
            _status, view = await h.daemon.exec(
                h.exec_body(
                    f"e{index}", argv=["sh", "-c", f"echo {index}"], wait_seconds=30
                )
            )
            assert view["state"] == "completed", view
        elif kind == "stat":
            await h.daemon.stat(h.query("/f"))
        elif kind == "file_put":
            await h.daemon.file_put(h.query(f"/w/f{index}"), bytearray(b"%d" % index))
        elif kind == "file_get":
            h.files["/f"] = tar_of([("f", "file", b"%d" % index, 0o644)])
            await h.daemon.file_get(h.query("/f"))
        elif kind == "tar_get":
            h.files["/f"] = tar_of([("f", "file", b"%d" % index, 0o644)])
            await h.daemon.tar_get(h.query("/f"), [])
        elif kind == "process":
            appended = len(records(h))
            await h.daemon.start_process(
                h.process_body(
                    argv=["sh", "-c", f"echo {index}"],
                    rid="key:" + format(0x10000 + index, "064x"),
                )
            )
            for _ in range(2000):  # its start outcome and its exit
                if len(records(h)) >= appended + 3:
                    break
                await asyncio.sleep(0.005)
            assert len(records(h)) >= appended + 3

    h.files["/f"] = tar_of([("f", "file", b"x", 0o644)])
    for index in range(20):  # warm: first-use allocations and the maps' early growth
        await one(index)

    async def settle() -> None:
        for held in (h.copiers, h.uploads, h.fed, h.spawned, h.popened, h.processes):
            held.clear()
        for _ in range(600):
            gc.collect()
            live = [ref() for ref in transports]
            if all(t is None or t._protocol is None for t in live):
                break
            await asyncio.sleep(0.05)
        else:
            raise AssertionError("the fake's processes never settled")
        del live
        transports.clear()
        await asyncio.sleep(0)
        gc.collect()

    await settle()
    used = h.store.used
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        for index in range(20, 20 + count):
            await one(index)
        await settle()
        kept = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    charged = h.store.used - used
    print(
        json.dumps(
            {"kind": kind, "kept": kept, "charged": charged, "factor": kept / charged}
        )
    )


async def small_operations(h, *, until=lambda: False) -> tuple[int, str | None]:
    """One-byte ``file_put`` and ``stat``, eight at a time, until one is refused or ``until()``
    holds: ``(operations run, the refusal's code or None)``."""
    h.files["/f"] = tar_of([("f", "file", b"x", 0o644)])
    counter = iter(range(1 << 40))
    refused: list[str] = []
    done: list[int] = []

    async def worker() -> None:
        while not refused and not until():
            index = next(counter)
            rid = "key:" + format(0x100000 + index, "064x")
            try:
                if index % 2:
                    await h.daemon.stat(h.query("/f", rid=rid))
                else:
                    await h.daemon.file_put(
                        h.query(f"/w/{index}", rid=rid), bytearray(b"x")
                    )
            except ApiError as exc:
                refused.append(exc.code)
                return
            done.append(1)
            if index % 1000 == 0:  # the harness's own lists, not sandboxd's
                forget_the_harness(h)

    await asyncio.gather(*(worker() for _ in range(8)))
    forget_the_harness(h)
    return len(done), refused[0] if refused else None


def forget_the_harness(h) -> None:
    for held in (h.copiers, h.uploads, h.fed, h.spawned, h.popened):
        held.clear()


def copier_barrier(h, uploads: int) -> list[int]:
    """``podman cp -`` becomes a real ``cat`` into /dev/null, started only once ``uploads`` of
    them wait (every body held at once); returns the list of those that waited."""
    waiting: list[int] = []
    released = asyncio.Event()
    fake_spawn = h.podman._spawner

    async def spawn(*argv, stdin=None, stdout=None, stderr=None, **kwargs):
        if h.subcommand(list(argv))[:2] != ["cp", "-"]:
            return await fake_spawn(
                *argv, stdin=stdin, stdout=stdout, stderr=stderr, **kwargs
            )
        waiting.append(1)
        if len(waiting) >= uploads:
            released.set()
        await asyncio.wait_for(released.wait(), 300)
        return await asyncio.create_subprocess_exec(
            "/bin/sh",
            "-c",
            "exec cat >/dev/null",
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )

    h.podman._spawner = spawn
    h.podman._unbarred = fake_spawn
    return waiting


def reset_peak() -> None:
    with open("/proc/self/clear_refs", "w") as handle:
        handle.write("5")  # the peak RSS (VmHWM) restarts from here


async def fill(directory: Path) -> None:
    h = Harness(directory)
    await h.begin()
    gc.collect()
    rss_before, used_before = status("VmRSS"), h.store.used
    reset_peak()
    operations, refused = await small_operations(h)
    gc.collect()
    report = {
        "rss_before": rss_before,
        "peak": status("VmHWM"),
        "rss_after": status("VmRSS"),
        "used_before": used_before,
        "used": h.store.used,
        "line": h.store.line,
        "outputs_bytes": sum(p.stat().st_size for p in h.store.outputs.iterdir()),
        "operations": operations,
        "refused": refused,
        "records": len(h.daemon.sequencer.entries),
    }
    print(json.dumps(report), flush=True)


async def shared(directory: Path, uploads: int) -> None:
    """A shared slot's sandboxd driven to its bounds: a shared slot's session
    (``shared_slot_harness``) and its store as ``open_store`` makes a shared slot's (records in
    ``<directory>/runtime``, outputs and the upload spool in ``<directory>/slot/sandboxd-store``),
    the imports' freed memory returned, then its records to within 1 MiB of their line, its outputs
    to within 8 MiB of their budget, ``uploads`` parallel bodies spooled (the parent sends them
    after the ready line), and small operations again until the records' budget refuses one. The
    parent may send JSON bodies with the uploads."""
    (directory / "slot").mkdir(mode=0o700)
    store, spool = open_store(directory / "runtime", directory / "slot")
    h = shared_slot_harness(directory, store, spool)
    assert h.daemon.shared
    await h.begin()
    runner = web.AppRunner(build_app(h.daemon))
    await runner.setup()
    cap_connections(runner)  # as serve does for a shared slot
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    limit_socket_buffers(site._server.sockets)  # as serve does for a shared slot
    port = site._server.sockets[0].getsockname()[1]
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
    )
    gc.collect()
    release_import_memory()
    rss_before = status("VmRSS")
    reset_peak()
    first, _refused = await small_operations(
        h, until=lambda: store.at_line(1024 * 1024)
    )
    index = 0
    while store.outputs_limit - store.outputs_used > 8 * 1024 * 1024:
        size = min(
            FILL_PIECE_BYTES, store.outputs_limit - store.outputs_used - 8 * 1024 * 1024
        )
        store.put_output(bytes([index % 251 + 1]) * size, terminal=False)
        index += 1
    waiting = copier_barrier(h, uploads)  # the uploads' copiers only
    print(json.dumps({"port": port}), flush=True)
    await reader.readline()
    h.podman._spawner = h.podman._unbarred
    spooled = os.listdir(spool)
    second, refused = await small_operations(h)
    gc.collect()
    report = {
        "rss_before": rss_before,
        "peak": status("VmHWM"),
        "used": store.used,
        "limit": store.limit,
        "line": store.line,
        "outputs_used": store.outputs_used,
        "outputs_limit": store.outputs_limit,
        "outputs_dir": os.fspath(store.outputs),
        "spool": spool,
        "spool_entries": spooled,
        "waited": len(waiting),
        "operations": first + second,
        "refused": refused,
        "json_held": h.daemon.json_held,
    }
    print(json.dumps(report), flush=True)
    await runner.cleanup()


async def uploads_main(directory: Path, uploads: int, below_line: int) -> None:
    h = Harness(directory)
    await h.begin()
    index = 0
    while h.store.line - h.store.used > below_line:
        size = min(FILL_PIECE_BYTES, h.store.line - h.store.used - below_line)
        h.store.put_output(bytes([index % 251 + 1]) * size, terminal=False)
        index += 1
    outputs = sum(path.stat().st_size for path in h.store.outputs.iterdir())
    waiting = copier_barrier(h, uploads)
    runner = web.AppRunner(build_app(h.daemon))
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
    )
    gc.collect()
    rss_before = status("VmRSS")
    reset_peak()
    print(json.dumps({"port": port}), flush=True)
    await reader.readline()
    report = {
        "rss_before": rss_before,
        "peak": status("VmHWM"),
        "rss_after": status("VmRSS"),
        "store_used": h.store.used,
        "line": h.store.line,
        "outputs_bytes": outputs,
        "waited": len(waiting),
    }
    print(json.dumps(report), flush=True)
    await runner.cleanup()


if __name__ == "__main__":
    if sys.argv[1] == "uploads":
        asyncio.run(uploads_main(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])))
    elif sys.argv[1] == "kept":
        asyncio.run(measure_kept(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4])))
    elif sys.argv[1] == "fill":
        asyncio.run(fill(Path(sys.argv[2])))
    elif sys.argv[1] == "shared":
        asyncio.run(shared(Path(sys.argv[2]), int(sys.argv[3])))
    else:
        raise SystemExit(f"unknown mode {sys.argv[1]!r}")

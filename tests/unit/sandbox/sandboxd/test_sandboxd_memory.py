"""sandboxd's memory is bounded by the code's constants (``chutes_sandboxd.memory``).

* ``PUT /files`` streams its tar: the body is held once (the request's buffer) and fed in bounded
  writes, never copied into a tar buffer.
* Outputs go into the store as they arrive, and bodies and inline streams are sent from it, so no
  read or response holds a body.
* What each operation keeps for the sandbox's life, with a fifth for the allocator, is at most what
  the store charges for its records (records at their memory cost).
* Sixteen parallel 64 MiB uploads into a near-full store, and a transcript filled with small
  operations to its line, each measured in a sandboxd of its own (``memory_child.py``), stay
  within the computed bound.
"""

from __future__ import annotations

import asyncio
import base64
import errno
import gc
import hashlib
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tracemalloc
from pathlib import Path

import pytest
from aiohttp import (  # bound at import (tests/fixtures/http.py patches it later)
    ClientSession,
    TCPConnector,
    web,
)
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandboxd import memory
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.app import (
    JSON_MEMORY_BYTES,
    MAX_BODY_BYTES,
    MAX_IN_FLIGHT,
    SHARED_JSON_MEMORY_BYTES,
    UPLOAD_READ_CHUNK,
    ApiError,
    build_app,
    read_upload_body,
)
from chutes_sandboxd.operations import EXEC_TAR_PUT_SCRIPT, file_put_stream
from chutes_sandboxd.podman import FEED_WRITE_BYTES
from chutes_sandboxd.spool import SpooledBody, body_sha256
from chutes_sandboxd.store import (
    SANDBOXD_STORE_DIRECTORY,
    SHARED_OUTPUTS_LIMIT_BYTES,
    SHARED_RECORDS_LIMIT_BYTES,
    SHARED_RECORDS_RESERVE_BYTES,
    STORE_LIMIT_BYTES,
    TERMINAL_RESERVE_BYTES,
    Store,
    StoreFull,
    open_store,
)

from .harness import (
    FedProcess,
    FedStdin,
    Harness,
    records,
    shared_slot_harness,
    tar_of,
)

MIB = 1024**2
CHILD = Path(__file__).resolve().parent / "memory_child.py"


# the computed bound -------------------------------------------------------------------------


def test_the_bound_is_the_store_the_uploads_the_process_and_a_margin():
    assert (
        memory.UPLOAD_HELD_BYTES
        == MAX_BODY_BYTES + UPLOAD_READ_CHUNK + FEED_WRITE_BYTES
    )
    assert memory.MEMORY_MAX_BYTES == (
        STORE_LIMIT_BYTES
        + MAX_IN_FLIGHT * memory.UPLOAD_HELD_BYTES
        + JSON_MEMORY_BYTES
        + memory.SANDBOXD_BASELINE_BYTES
        + memory.MEMORY_MARGIN_BYTES
    )
    # 1 GiB + 16 x (64 MiB + 1 MiB + 256 KiB) + 64 MiB (JSON bodies) + 128 MiB + 256 MiB
    assert memory.memory_max_setting() == "2516M"


# PUT /files streams its tar -----------------------------------------------------------------


def _tarfile_archive(name: str, mode: int, body: bytes) -> bytes:
    """What file_put formerly fed (tarfile's PAX archive, cut at its end blocks)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo(name)
        info.size = len(body)
        info.mode = mode & 0o7777
        info.mtime = 0
        tar.addfile(info, io.BytesIO(body))
    return buffer.getvalue()[: tar.offset]


@pytest.mark.parametrize("size", [0, 1, 511, 512, 513, 10240, 65537])
@pytest.mark.parametrize("name", ["a.txt", "dir é.bin", "n" * 120])
def test_the_streamed_tar_is_tarfiles_archive_and_the_body_itself(size, name):
    body = bytearray(os.urandom(size))
    pieces = file_put_stream(name, 0o100755, body)
    assert pieces[1] is body  # never copied
    assert b"".join(pieces) == _tarfile_archive(name, 0o100755, bytes(body))


class _Sink(FedProcess):
    """A fed copier that keeps nothing of what it is fed (only each write's size)."""

    def __init__(self):
        super().__init__()
        self.stdin = _CountingStdin(self)


class _CountingStdin(FedStdin):
    def __init__(self, owner):
        super().__init__(owner)
        self.total = 0

    def write(self, data) -> None:
        if self.closed:
            raise BrokenPipeError("stdin is closed")
        self.writes.append(len(data))
        self.total += len(data)

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            self.owner.settle(b"")


def _gvisor_harness(tmp_path):
    from .test_gvisor_files import GvisorFilesHarness

    return GvisorFilesHarness(tmp_path)


@pytest.mark.asyncio
@pytest.mark.parametrize("runtime", ["runc", "gvisor"])
async def test_file_put_feeds_its_body_in_bounded_writes_and_copies_none_of_it(
    tmp_path, runtime
):
    """The fed tar is the body's archive, written at most FEED_WRITE_BYTES at a time; while a 32 MiB
    body is put, sandboxd allocates well under one body (formerly the BytesIO tar, its
    getvalue() and the slice were about three more)."""
    h = Harness(tmp_path) if runtime == "runc" else _gvisor_harness(tmp_path)
    await h.begin()
    body = bytearray(b"\x5a" * (32 * MIB))
    sinks: list[_Sink] = []
    fake_spawn = h.podman._spawner

    async def spawn(*argv, stdin=None, **kwargs):
        rest = h.subcommand(list(argv))
        # runc's podman cp, or a gVisor slot's put script
        if rest[:2] == ["cp", "-"] or (
            rest[:1] == ["exec"] and ("-x" in rest or EXEC_TAR_PUT_SCRIPT in rest)
        ):
            sink = _Sink()
            sink.pid_root = h.new_root(sink)
            if runtime == "gvisor":
                h.internal_seen.append(sink.pid_root)
            sinks.append(sink)
            return sink
        return await fake_spawn(*argv, stdin=stdin, **kwargs)

    h.podman._spawner = spawn
    gc.collect()
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        response = await h.daemon.file_put(h.query("/work/big.bin"), body)
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert response["size"] == len(body)
    (sink,) = sinks
    expected = len(_tarfile_archive("big.bin", 0o644, b""))  # header and end blocks
    assert sink.stdin.total == len(body) + expected
    assert max(sink.stdin.writes) <= FEED_WRITE_BYTES
    assert peak < 2 * MIB, peak


@pytest.mark.asyncio
async def test_the_fed_tar_reaches_podman_whole(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    body = bytearray(os.urandom(3 * FEED_WRITE_BYTES + 7))
    await h.daemon.file_put(h.query("/work/x.bin", mode="600"), body)
    fed, (upload,) = h.uploads[-1][1], h.fed
    assert fed == _tarfile_archive("x.bin", 0o600, bytes(body))
    assert upload.stdin.closed and max(upload.stdin.writes) <= FEED_WRITE_BYTES


class _Request:
    """The part of an aiohttp request read_upload_body reads."""

    def __init__(self, chunks, content_length):
        self.content_length = content_length
        self.content = self
        self._chunks = list(chunks)

    async def read(self, n=-1):
        return self._chunks.pop(0) if self._chunks else b""


@pytest.mark.asyncio
@pytest.mark.parametrize("declared", [True, False])
async def test_an_upload_body_is_one_buffer_never_copied(declared):
    chunks = [os.urandom(UPLOAD_READ_CHUNK), os.urandom(1000), os.urandom(5)]
    whole = b"".join(chunks)
    body = await read_upload_body(_Request(chunks, len(whole) if declared else None))
    assert isinstance(body, bytearray) and body == whole
    big = [b"\x01" * UPLOAD_READ_CHUNK] * 16
    gc.collect()
    tracemalloc.start()
    try:
        body = await read_upload_body(
            _Request(big, 16 * UPLOAD_READ_CHUNK if declared else None)
        )
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(body) == 16 * UPLOAD_READ_CHUNK
    # one buffer (formerly the bytearray and its bytes() copy, twice this)
    assert peak < 16 * UPLOAD_READ_CHUNK * 1.25, peak


# reads go into the store, and bodies come out of it ----------------------------------------


def _partials(h) -> list[str]:
    return [p.name for p in h.store.outputs.iterdir() if p.name.startswith(".")]


@pytest.mark.asyncio
async def test_a_read_writes_into_the_store_as_it_arrives(tmp_path):
    """file_get and tar_get of 16 MiB hold a write's worth at a time (formerly the file's
bytes, tarfile's join and the gzip BytesIO with its getvalue(), each a whole body).
    """
    h = Harness(tmp_path)
    await h.begin()
    data = os.urandom(16 * MIB)
    h.files["/big"] = tar_of([("big", "file", data, 0o644)])
    h.files["/tree"] = tar_of(
        [("tree", "dir", b"", 0o755), ("tree/f", "file", data, 0o644)]
    )
    gc.collect()
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        response, body, _seq = await h.daemon.file_get(h.query("/big"), read_body=False)
        _now, file_peak = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        archive, _none, _seq = await h.daemon.tar_get(
            h.query("/tree"), [], read_body=False
        )
        _now, tar_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert body is None and response["size"] == len(data)
    assert h.store.get_output(response["sha256"]) == data
    assert hashlib.sha256(
        h.store.get_output(archive["archive"]["sha256"])
    ).hexdigest() == (archive["archive"]["sha256"])
    assert file_peak < 4 * MIB, file_peak
    assert tar_peak < 4 * MIB, tar_peak
    assert _partials(h) == []


@pytest.mark.asyncio
async def test_a_read_that_fails_midway_leaves_nothing_and_returns_its_charge(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    data = os.urandom(2 * MIB)
    h.files["/tree"] = tar_of(
        [("tree", "dir", b"", 0o755), ("tree/f", "file", data, 0o644)]
    )
    monkeypatch.setattr(operations_module, "READ_CAP_BYTES", MIB)
    used = h.store.used
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/tree"), [])
    assert caught.value.code == "payload_too_large"
    monkeypatch.undo()
    charged_records = h.store.used - used
    assert 0 < charged_records < 8192  # its two records, no part of the archive
    assert _partials(h) == []
    # the store's line reached midway: transcript_unavailable, nothing left
    h.store.used = h.store.line - MIB
    used = h.store.used
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/tree"), [])
    assert caught.value.code == "transcript_unavailable"
    assert h.store.used - used < 8192 and _partials(h) == []


@pytest.mark.asyncio
async def test_an_output_already_stored_is_stored_once(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/a"] = tar_of([("a", "file", b"same bytes", 0o644)])
    first, _body, _seq = await h.daemon.file_get(h.query("/a"))
    used = h.store.used
    second, _body, _seq = await h.daemon.file_get(h.query("/a"))
    assert first["sha256"] == second["sha256"]
    assert h.store.used - used < 8192  # its records only
    assert sorted(p.name for p in h.store.outputs.iterdir()).count(first["sha256"]) == 1


def test_a_stream_fed_after_its_finish_stores_nothing(tmp_path):
    from chutes_sandboxd.store import EMPTY_SHA256, Store

    store = Store(tmp_path / "store")
    writer = store.writer()
    assert writer.feed(b"kept") is True
    summary = writer.finish()
    used = store.used
    assert writer.feed(b"late") is False
    assert store.used == used == summary["bytes"] == 4
    assert writer.finish() == summary  # finishing again names the same output
    # the store's own empty output and this one
    assert sorted(p.name for p in store.outputs.iterdir()) == sorted(
        [summary["sha256"], EMPTY_SHA256]
    )


def _http(h):
    return TestClient(TestServer(build_app(h.daemon)))


@pytest.mark.asyncio
async def test_bodies_and_inline_streams_are_sent_from_the_store(tmp_path):
    """GET /files, GET /tar and GET /outputs send the stored bytes; an exec's view is the JSON
    json_response sent for it, byte for byte, its inline streams encoded as they are sent.
    """
    h = Harness(tmp_path)
    await h.begin()
    data = os.urandom(3 * MIB + 1)
    h.files["/big"] = tar_of([("big", "file", data, 0o644)])
    out, err = os.urandom(2 * MIB + 2), os.urandom(5)
    h.exec_scripts.append({"stdout": [out[:MIB], out[MIB:]], "stderr": [err]})
    client = _http(h)
    await client.start_server()
    try:
        response = await client.get("/files", params=h.query("/big"))
        assert response.status == 200
        assert await response.read() == data
        digest = hashlib.sha256(data).hexdigest()
        assert response.headers["X-Sandbox-Content-Sha256"] == digest
        assert response.headers["Content-Length"] == str(len(data))
        assert response.headers["Content-Type"] == "application/octet-stream"
        assert int(response.headers["X-Sandbox-Record-Seq"]) == len(records(h)) - 1
        response = await client.get("/tar", params=h.query("/big"))
        archive = await response.read()
        assert (
            hashlib.sha256(archive).hexdigest()
            == response.headers["X-Sandbox-Content-Sha256"]
        )
        response = await client.get(f"/outputs/{digest}")
        assert await response.read() == data
        response = await client.post(
            "/exec", json=h.exec_body("v", wait_seconds=30), headers={}
        )
        sent = await response.read()
        status, view = await h.daemon.exec_view(h.daemon.execs["v"], 0)
        assert (response.status, status) == (200, 200)
        assert sent == json.dumps(view).encode()
        assert response.headers["Content-Type"] == "application/json; charset=utf-8"
        assert json.loads(sent)["stdout_b64"] and view["stdout_b64"]
        response = await client.get("/exec/v")
        assert await response.read() == sent
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_a_response_holds_no_body(tmp_path):
    """GET /files of a 16 MiB file and GET /exec of an exec with 16 MiB of stdout, their bodies read
    by the client in 64 KiB pieces and dropped: the server side allocates a few writes' worth
    (formerly the file was read back whole, and the view's base64 strings, its json.dumps
    and its encoding were each a body)."""
    h = Harness(tmp_path)
    await h.begin()
    data = os.urandom(16 * MIB)
    h.files["/big"] = tar_of([("big", "file", data, 0o644)])
    h.exec_scripts.append(
        {"stdout": [data[i : i + MIB] for i in range(0, len(data), MIB)]}
    )
    client = _http(h)
    await client.start_server()

    async def drain(response) -> int:
        size = 0
        while piece := await response.content.read(64 * 1024):
            size += len(piece)
        return size

    try:
        await h.daemon.file_get(h.query("/big"))  # stored before the measured reads
        await h.daemon.exec(h.exec_body("big", wait_seconds=30))
        gc.collect()
        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            response = await client.get("/files", params=h.query("/big"))
            assert await drain(response) == len(data)
            _now, file_peak = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            response = await client.get("/exec/big")
            assert await drain(response) > 4 * len(data) // 3
            _now, view_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    finally:
        await client.close()
    assert file_peak < 4 * MIB, file_peak
    assert view_peak < 4 * MIB, view_peak


# what each operation keeps ------------------------------------------------------------------


async def _kept_per_charged_byte(tmp_path, kind: str, count: int) -> float:
    """``memory_child.py kept``: in a process of its own (nothing another test left behind,
    such as a large interned-string table whose growth would land in the window), tracemalloc's
    growth over ``count`` settled operations of ``kind`` per byte the store charged for them.
    """
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-B",
        str(CHILD),
        "kept",
        str(tmp_path),
        kind,
        str(count),
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        out, _err = await asyncio.wait_for(child.communicate(), 600)
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
    assert child.returncode == 0, out
    return json.loads(out.splitlines()[-1])["factor"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "count"),
    [
        ("exec", 200),
        ("stat", 200),
        ("file_put", 200),
        ("file_get", 200),
        ("tar_get", 200),
        ("process", 60),
    ],
)
async def test_what_each_operation_keeps_is_at_most_its_charge(tmp_path, kind, count):
    """A record is charged at its memory cost (``sequencer.record_charge``), so what a
    record and its operation keep, with a fifth more for the allocator's slack, is at most what
    the store charges for them."""
    factor = await _kept_per_charged_byte(tmp_path, kind, count)
    print(f"{kind}: {factor:.2f} bytes kept per byte charged")
    assert factor * 1.2 <= 1, factor


# sixteen parallel 64 MiB uploads into a near-full store -------------------------------------


@pytest.mark.asyncio
async def test_sixteen_parallel_64_mib_uploads_into_a_near_full_store_stay_within_the_bound(
    tmp_path,
):
    """The upload bound's test, in a sandboxd of its own (``memory_child.py``): its store filled
    with real outputs to 4 MiB under its line, then MAX_IN_FLIGHT uploads of MAX_BODY_BYTES at once,
    every body held until all have arrived. The uploads' peak (VmHWM over the RSS before) is within
    MAX_IN_FLIGHT x UPLOAD_HELD_BYTES (formerly a body was about four copies), and the
    process at its peak plus the store's outputs (pages of the unit's tmpfs, charged to the same
    cgroup) is within the bound the constants give for this store: the process, the store's charge
    (its outputs and its records at their memory cost), the uploads and the margin."""
    below_line = 4 * MIB
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-B",
        str(CHILD),
        "uploads",
        str(tmp_path),
        str(MAX_IN_FLIGHT),
        str(below_line),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        ready = json.loads(await asyncio.wait_for(child.stdout.readline(), 600))
        url = f"http://127.0.0.1:{ready['port']}/files"
        body = b"\x5a" * MAX_BODY_BYTES
        async with ClientSession() as session:

            async def put(index: int):
                query = {
                    "path": f"/work/upload-{index}.bin",
                    "caller_kind": "password",
                    "request_id": "key:" + format(0x5000 + index, "064x"),
                }
                async with session.put(url, params=query, data=body) as response:
                    return response.status, await response.json()

            results = await asyncio.wait_for(
                asyncio.gather(*(put(index) for index in range(MAX_IN_FLIGHT))), 600
            )
        child.stdin.write(b"report\n")
        await child.stdin.drain()
        report = json.loads(await asyncio.wait_for(child.stdout.readline(), 120))
    finally:
        if child.returncode is None:
            child.kill()
        await child.wait()
        shutil.rmtree(tmp_path / "store", ignore_errors=True)
    print(json.dumps(report))
    assert [status for status, _payload in results] == [200] * MAX_IN_FLIGHT, results
    assert all(payload["size"] == MAX_BODY_BYTES for _status, payload in results)
    assert report["waited"] == MAX_IN_FLIGHT  # every body was held at once
    assert report["line"] - report["store_used"] <= below_line  # near full
    uploads_peak = report["peak"] - report["rss_before"]
    assert uploads_peak <= memory.UPLOADS_MEMORY_BYTES, uploads_peak
    bound = (
        memory.SANDBOXD_BASELINE_BYTES
        + report["store_used"]
        + memory.UPLOADS_MEMORY_BYTES
        + memory.MEMORY_MARGIN_BYTES
    )
    assert report["peak"] + report["outputs_bytes"] <= bound
    assert bound <= memory.MEMORY_MAX_BYTES


# a transcript filled with small operations --------------------------------------------------


@pytest.mark.asyncio
async def test_a_transcript_of_small_operations_reaches_its_line_within_the_bound(
    tmp_path,
):
    """The memory-cost test, in a sandboxd of its own (``memory_child.py fill``): small operations
    (``file_put`` of one byte and ``stat``, eight at a time) until the store refuses one at its
    reserve line, ``transcript_full``. Every record and what its operation keeps is in memory (no
    output reaches the tmpfs), so the process's growth over the fill (``VmHWM`` over the RSS before)
    is at most what the store charged meanwhile, and its peak is within ``MemoryMax``. With records
    charged at their canonical bytes + 88 (the earlier charge) the same fill keeps about 2.7 times
    its charge."""
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-B",
        str(CHILD),
        "fill",
        str(tmp_path),
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        out, _err = await asyncio.wait_for(child.communicate(), 1800)
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()
    assert child.returncode == 0, out
    report = json.loads(out.splitlines()[-1])
    print(json.dumps(report))
    assert report["refused"] == "transcript_full"  # The records' line
    assert (
        report["line"] - report["used"] < 65536 + 16384
    )  # refused at the reserve line
    assert report["outputs_bytes"] == 0
    growth = report["peak"] - report["rss_before"]
    charged = report["used"] - report["used_before"]
    assert growth <= charged, (growth, charged)
    assert report["peak"] <= memory.MEMORY_MAX_BYTES


# a shared slot's sandboxd ------------------------------------------------------


def test_a_shared_slots_budget_is_its_process_records_uploads_in_hand_and_a_margin():
    assert memory.SHARED_MEMORY_MAX_BYTES == (
        memory.SHARED_BASELINE_BYTES
        + SHARED_RECORDS_LIMIT_BYTES
        + MAX_IN_FLIGHT * (UPLOAD_READ_CHUNK + FEED_WRITE_BYTES)
        + SHARED_JSON_MEMORY_BYTES
        + memory.SHARED_MARGIN_BYTES
    )
    # 64 MiB + 128 MiB + 16 x (1 MiB + 256 KiB) + 16 MiB (JSON bodies) + 12 MiB: member v2's control
    # reserve
    assert memory.SHARED_MEMORY_MAX_BYTES == 240 * MIB
    from chutes_sandbox_common import sandbox_session as ss

    assert memory.SHARED_MEMORY_MAX_BYTES == ss.slot_control_bytes(2)


def test_sandboxd_returns_its_imports_freed_memory_once_before_it_serves():
    import inspect

    from chutes_sandboxd import __main__ as sandboxd_main

    memory.release_import_memory()  # glibc's malloc_trim, or nothing
    source = inspect.getsource(sandboxd_main._serve)
    assert source.count("release_import_memory()") == 1
    assert source.index("release_import_memory()") < source.index("await site.start()")


def test_a_shared_slots_connections_keep_small_kernel_buffers():
    """A shared slot's connections'
    kernel buffers are charged to its unit, so its listening socket holds them to
    SHARED_SOCKET_BUFFER_BYTES each way (at most; net.core.[rw]mem_max may hold them lower), and
    every connection it accepts inherits them; serve does it for a shared slot only."""
    import inspect
    import socket

    from chutes_sandboxd import __main__ as sandboxd_main

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    memory.limit_socket_buffers([listener])
    client = socket.create_connection(listener.getsockname())
    accepted, _address = listener.accept()
    try:
        for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            held = listener.getsockopt(socket.SOL_SOCKET, option)
            assert accepted.getsockopt(socket.SOL_SOCKET, option) == held
            # the kernel doubles what is set
            assert held <= 2 * memory.SHARED_SOCKET_BUFFER_BYTES
    finally:
        for each in (client, accepted, listener):
            each.close()
    source = inspect.getsource(sandboxd_main._serve)
    start = source.index("await site.start()")
    assert source.index("if daemon.shared:", start) < source.index(
        "limit_socket_buffers(", start
    )


@pytest.mark.asyncio
async def test_a_shared_slot_serves_at_most_its_connections_cap():
    """A shared slot's sandboxd serves at most SHARED_CONNECTIONS_MAX connections at once (their
    kernel buffers are charged to its unit); one more is closed at once, before any byte is read,
    and served again once one ends. serve caps a shared slot's runner only, before its site starts."""
    import inspect

    from chutes_sandboxd import __main__ as sandboxd_main

    assert memory.SHARED_CONNECTIONS_MAX == 32

    async def ok(request):
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_get("/", ok)
    runner = web.AppRunner(app)
    await runner.setup()
    cap = memory.cap_connections(runner, 2)
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    request = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    try:
        first = await asyncio.open_connection("127.0.0.1", port)
        second = await asyncio.open_connection("127.0.0.1", port)
        for _ in range(100):
            if cap.open == 2:
                break
            await asyncio.sleep(0.01)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        assert await asyncio.wait_for(reader.read(1), 5) == b""  # closed at once
        writer.close()
        assert (cap.open, cap.refused) == (2, 1)
        first[1].write(request)
        answer = await asyncio.wait_for(first[0].read(), 5)
        assert answer.startswith(b"HTTP/1.1 200") and answer.endswith(b"ok")
        first[1].close()
        for _ in range(100):
            if cap.open < 2:
                break
            await asyncio.sleep(0.01)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(request)
        assert (await asyncio.wait_for(reader.read(), 5)).startswith(b"HTTP/1.1 200")
        writer.close()
        second[1].close()
    finally:
        await runner.cleanup()
    source = inspect.getsource(sandboxd_main._serve)
    shared = source.index("if daemon.shared:\n        # At most SHARED_CONNECTIONS_MAX")
    assert (
        source.index("await runner.setup()")
        < shared
        < source.index("cap_connections(runner)")
        < source.index("await site.start()")
    )


def test_a_shared_slot_keeps_its_outputs_and_uploads_on_its_own_disk(tmp_path):
    slot = tmp_path / "slot"
    slot.mkdir(mode=0o700)
    store, spool = open_store(tmp_path / "run", slot)
    base = slot / SANDBOXD_STORE_DIRECTORY
    assert store.root == tmp_path / "run" / "store"
    assert store.outputs == base / "outputs" and spool == str(base / "uploads")
    assert (store.limit, store.reserve, store.outputs_limit) == (
        SHARED_RECORDS_LIMIT_BYTES,
        SHARED_RECORDS_RESERVE_BYTES,
        SHARED_OUTPUTS_LIMIT_BYTES,
    )
    for directory in (base, store.outputs, Path(spool)):
        assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
    isolated, none = open_store(tmp_path / "iso", None)
    assert none is None and isolated.outputs_limit is None
    assert isolated.outputs == tmp_path / "iso" / "store" / "outputs"
    assert (isolated.limit, isolated.reserve) == (
        STORE_LIMIT_BYTES,
        TERMINAL_RESERVE_BYTES,
    )


def test_a_shared_slots_outputs_and_records_have_budgets_of_their_own(tmp_path):
    store = Store(
        tmp_path / "s",
        limit=100_000,
        reserve=10_000,
        outputs=tmp_path / "o",
        outputs_limit=50_000,
    )
    first = store.put_output(b"a" * 40_000, terminal=False)
    assert (store.outputs_used, store.used) == (40_000, 0)
    assert store.outputs_full(20_000) and not store.at_line(20_000)
    with pytest.raises(StoreFull):
        store.put_output(b"b" * 20_000, terminal=False)
    assert store.outputs_used == 40_000
    assert [name for name in os.listdir(store.outputs) if name.startswith(".")] == []
    again = store.output(50_000)  # an output already stored returns its charge
    again.write(b"a" * 5_000)
    assert store.outputs_used == 45_000
    store.put_output(b"a" * 5_000, terminal=False)
    assert again.finish() == hashlib.sha256(b"a" * 5_000).hexdigest()
    assert store.outputs_used == 45_000 and store.get_output(first) == b"a" * 40_000
    store.charge(90_000, terminal=False)  # the records, to their own line
    with pytest.raises(StoreFull):
        store.charge(1, terminal=False)
    assert store.outputs_used == 45_000


@pytest.mark.asyncio
async def test_a_shared_slots_full_outputs_refuse_reads_and_stop_streams_not_operations(
    tmp_path,
):
    store = Store(tmp_path / "s", outputs=tmp_path / "o", outputs_limit=1024)
    h = Harness(tmp_path, store=store)
    await h.begin()
    h.files["/big"] = tar_of([("big", "file", b"z" * 4096, 0o644)])
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/big"))
    assert caught.value.code == "transcript_unavailable"
    h.exec_scripts.append({"stdout": [b"y" * 4096]})
    _status, view = await h.daemon.exec(h.exec_body("e", wait_seconds=30))
    assert view["output_limit_exceeded"] is True  # stopped at the outputs' budget
    h.files["/small"] = tar_of([("small", "file", b"ok", 0o644)])
    _response, data, _seq = await h.daemon.file_get(h.query("/small"))
    assert data == b"ok" and store.outputs_used <= 1024


@pytest.mark.asyncio
@pytest.mark.parametrize("declared", [True, False])
async def test_a_shared_slots_upload_is_spooled_to_its_disk_as_it_arrives(
    tmp_path, declared
):
    chunks = [os.urandom(UPLOAD_READ_CHUNK), os.urandom(1000), os.urandom(7)]
    whole = b"".join(chunks)
    body = await read_upload_body(
        _Request(chunks, len(whole) if declared else None), str(tmp_path)
    )
    assert isinstance(body, SpooledBody) and len(body) == len(whole)
    assert body.sha256 == hashlib.sha256(whole).hexdigest() == body_sha256(body)
    assert b"".join(body.chunks(4096)) == whole
    assert max(len(chunk) for chunk in body.chunks(4096)) == 4096
    assert os.listdir(tmp_path) == []  # an unnamed file: nothing is left behind
    fd = body.fd
    del body
    gc.collect()
    with pytest.raises(OSError):
        os.fstat(fd)  # closed with its last reference
    big = [b"\x01" * UPLOAD_READ_CHUNK] * 16
    gc.collect()
    tracemalloc.start()
    try:
        body = await read_upload_body(
            _Request(big, 16 * UPLOAD_READ_CHUNK), str(tmp_path)
        )
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(body) == 16 * UPLOAD_READ_CHUNK
    assert peak < 2 * MIB, peak  # the read in hand, never the body
    body.close()


@pytest.mark.asyncio
async def test_a_spooled_upload_over_its_cap_or_past_the_slots_quota_is_413(
    tmp_path, monkeypatch
):
    import errno

    import chutes_sandboxd.app as sandboxd_app

    monkeypatch.setattr(sandboxd_app, "MAX_BODY_BYTES", 1024)
    with pytest.raises(ApiError) as caught:
        await read_upload_body(_Request([b"x" * 1025], None), str(tmp_path))
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    monkeypatch.undo()

    def full(fd, data, offset):
        raise OSError(errno.EDQUOT, "Disk quota exceeded")

    monkeypatch.setattr(os, "pwrite", full)
    with pytest.raises(ApiError) as caught:
        await read_upload_body(_Request([b"x" * 10], 10), str(tmp_path))
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    monkeypatch.undo()
    assert os.listdir(tmp_path) == []


@pytest.mark.asyncio
async def test_a_shared_slots_spooled_uploads_reach_the_copier_and_the_helper_whole(
    tmp_path,
):
    spool = tmp_path / "spool"
    spool.mkdir()
    h = Harness(tmp_path, daemon_kwargs={"upload_spool": str(spool)})
    await h.begin()
    seen = []
    receive = h.daemon.receive_upload

    async def spy(request):
        body = await receive(request)
        seen.append(type(body))
        return body

    h.daemon.receive_upload = spy
    client = _http(h)
    await client.start_server()
    try:
        data = os.urandom(3 * FEED_WRITE_BYTES + 5)
        response = await client.put(
            "/files", params=h.query("/work/s.bin", mode="600"), data=data
        )
        assert response.status == 200, await response.text()
        assert (await response.json())["sha256"] == hashlib.sha256(data).hexdigest()
        assert h.uploads[-1][1] == _tarfile_archive("s.bin", 0o600, data)
        archive = tar_of([("t.txt", "file", b"tarred", 0o644)])
        response = await client.put("/tar", params=h.query("/work"), data=archive)
        assert response.status == 200, await response.text()
        assert (await response.json())["members"] == 1
    finally:
        await client.close()
    assert seen == [SpooledBody, SpooledBody]
    gc.collect()
    assert os.listdir(spool) == []


@pytest.mark.asyncio
async def test_a_shared_slot_at_its_bounds_stays_within_its_memory_max(tmp_path):
    """The shared-slot budget, in a sandboxd of its own (``memory_child.py shared``): a shared
    slot's store (records on the unit's tmpfs, outputs and spooled uploads on the slot's disk), the
    imports' freed memory returned, its records filled to within 1 MiB of their line, its outputs to
    within 8 MiB of their budget, then MAX_IN_FLIGHT parallel 64 MiB uploads, every body spooled and
    held until all have arrived, then small operations until the records' budget refuses one. With
    the uploads: a 64 MiB argv (413 by its length) and MAX_IN_FLIGHT parallel execs of
    1.9 MiB argvs and of 2 MiB of ``[[],...]``, each read and parsed within the JSON budget or
    refused (413 or 429) before it is. The process's peak RSS is within the shared budget, the
    slot's MemoryMax."""
    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-B",
        str(CHILD),
        "shared",
        str(tmp_path),
        str(MAX_IN_FLIGHT),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        ready = json.loads(await asyncio.wait_for(child.stdout.readline(), 900))
        url = f"http://127.0.0.1:{ready['port']}/files"
        body = b"\x5a" * MAX_BODY_BYTES
        # pooled as sandbox-api's clients are (8 a sandbox), here 24: within the slot's cap of
        # 32 with room for the server to see a closed connection end
        connector = TCPConnector(limit=24)
        async with ClientSession(connector=connector) as session:

            async def put(index: int):
                query = {
                    "path": f"/work/upload-{index}.bin",
                    "caller_kind": "password",
                    "request_id": "key:" + format(0x5000 + index, "064x"),
                }
                async with session.put(url, params=query, data=body) as response:
                    return response.status, await response.json()

            exec_url = f"http://127.0.0.1:{ready['port']}/exec"
            json_headers = {"Content-Type": "application/json"}

            async def post(payload: bytes):
                async with session.post(
                    exec_url, data=payload, headers=json_headers
                ) as response:
                    return response.status, (await response.json()).get("error_code")

            large_argv = json.dumps(
                {"argv": ["x" * (64 * MIB - 200)], "request_id": "r"}
            ).encode()
            lists = b"[" + b",".join([b"[]"] * (2 * MIB // 3 - 1)) + b"]"
            argvs = [
                json.dumps(
                    {
                        "request_id": f"exec:j{index}",
                        "caller_kind": "password",
                        "exec_id": f"j{index}",
                        "argv": ["sh", "x" * (19 * MIB // 10)],
                        "timeout_seconds": 60,
                        "wait_seconds": 0,
                    }
                ).encode()
                for index in range(MAX_IN_FLIGHT)
            ]
            results, posted = await asyncio.wait_for(
                asyncio.gather(
                    asyncio.gather(*(put(index) for index in range(MAX_IN_FLIGHT))),
                    asyncio.gather(
                        post(large_argv), post(lists), *(post(each) for each in argvs)
                    ),
                ),
                900,
            )
            del large_argv, lists, argvs
        child.stdin.write(b"uploads done\n")
        await child.stdin.drain()
        report = json.loads(await asyncio.wait_for(child.stdout.readline(), 900))
    finally:
        if child.returncode is None:
            child.kill()
        await child.wait()
        shutil.rmtree(tmp_path / "slot", ignore_errors=True)
    print(json.dumps(report))
    assert [status for status, _payload in results] == [200] * MAX_IN_FLIGHT, results
    assert all(payload["size"] == MAX_BODY_BYTES for _status, payload in results)
    assert report["waited"] == MAX_IN_FLIGHT  # every body was spooled and held at once
    assert report["spool_entries"] == []  # unnamed files, freed with their bodies
    assert report["outputs_dir"].startswith(str(tmp_path / "slot"))
    assert report["outputs_limit"] - report["outputs_used"] <= 8 * MIB
    assert report["refused"] == "transcript_full"  # The records' line
    assert report["line"] - report["used"] < 65536 + 16384
    assert report["limit"] == SHARED_RECORDS_LIMIT_BYTES
    assert report["peak"] <= memory.SHARED_MEMORY_MAX_BYTES, report["peak"]
    # The 64 MiB body and the many small values refused whole; each 1.9 MiB argv read
    # and refused (the JSON budget, the uploads in flight or the records' line), nothing held
    assert posted[:2] == [(413, "payload_too_large")] * 2, posted
    assert {code for _status, code in posted[2:]} <= {
        "too_many_operations",
        "transcript_full",  # The records' line (transcript_unavailable before)
    }, posted
    assert report["json_held"] == 0


# A full disk or quota never leaves bytes outside an output's hash --------------------------


class _QuotaOs:
    """The store module's ``os`` with a quota: ``allow`` more bytes are written (the last write
    short), then every write fails with ``error`` (EDQUOT by default)."""

    def __init__(self, allow: int, error: int = errno.EDQUOT):
        self.allow, self.error = allow, error

    def __getattr__(self, name):
        return getattr(os, name)

    def write(self, fd, data):
        if self.allow <= 0:
            raise OSError(self.error, os.strerror(self.error))
        n = min(len(data), self.allow)
        self.allow -= n
        return os.write(fd, bytes(memoryview(data)[:n]))


def _shared_store(tmp_path) -> Store:
    return Store(
        tmp_path / "records",
        limit=SHARED_RECORDS_LIMIT_BYTES,
        reserve=SHARED_RECORDS_RESERVE_BYTES,
        outputs=tmp_path / "outputs",
        outputs_limit=SHARED_OUTPUTS_LIMIT_BYTES,
    )


@pytest.mark.parametrize("error", [errno.EDQUOT, errno.ENOSPC, errno.EIO])
def test_a_write_that_fails_part_way_is_undone_and_stops_the_stream(
    tmp_path, monkeypatch, error
):
    """The probe: a short write and then EDQUOT (or ENOSPC, or any other error). The
    file is truncated back, the charge returned, the stream stops (``store_full``) and what was
    stored stays whole: its file is exactly the bytes its sha256 names."""
    from chutes_sandboxd import store as store_module

    store = _shared_store(tmp_path)
    writer = store.writer()
    assert writer.feed(b"A" * 1000) is True
    monkeypatch.setattr(store_module, "os", _QuotaOs(100, error))
    assert writer.feed(b"B" * 1000) is False and writer.store_full
    assert writer.feed(b"C") is False  # stopped as at the line
    fresh = store_module.OutputFile(store, 10)
    with pytest.raises(StoreFull if error != errno.EIO else OSError) as caught:
        fresh.write(b"x" * 5)  # nothing left: refused, and nothing of it charged
    assert error == errno.EIO or isinstance(caught.value.__cause__, OSError)
    assert fresh.size == 0 and os.fstat(fresh._fd).st_size == 0
    fresh.discard()
    monkeypatch.undo()
    summary = writer.finish()
    assert summary["sha256"] == hashlib.sha256(b"A" * 1000).hexdigest()
    assert (summary["bytes"], summary["total_bytes"], summary["truncated"]) == (
        1000,
        2001,
        True,
    )
    with open(store.path_of(summary["sha256"]), "rb") as handle:
        assert handle.read() == b"A" * 1000
    assert store.outputs_used == 1000
    assert [name for name in os.listdir(store.outputs) if name.startswith(".")] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [errno.EDQUOT, errno.EIO])
async def test_an_exec_whose_output_meets_a_full_quota_ends_at_once(
    tmp_path, monkeypatch, error
):
    """An exec's pump never dies on a write error (formerly it did, and the exec ran to its
    timeout): the stream stops as at the line, the exec ends ``output_limit_exceeded``, and its
    stored stdout is the file its digest names."""
    from chutes_sandboxd import store as store_module

    store = _shared_store(tmp_path)
    h = Harness(tmp_path, store=store)
    await h.begin()
    h.exec_scripts.append({"stdout": [b"a" * 1000, b"b" * 1000], "hang": True})
    monkeypatch.setattr(store_module, "os", _QuotaOs(1100, error))
    _status, view = await asyncio.wait_for(
        h.daemon.exec(h.exec_body("q", wait_seconds=30, timeout_seconds=3600)), 20
    )
    monkeypatch.undo()
    assert view["state"] == "completed" and view["output_limit_exceeded"] is True
    stdout = view["stdout"]
    assert stdout["bytes"] == 1000 and stdout["truncated"] is True
    with open(store.path_of(stdout["sha256"]), "rb") as handle:
        assert hashlib.sha256(handle.read()).hexdigest() == stdout["sha256"]
    assert base64.b64decode(view["stdout_b64"]) == b"a" * 1000


@pytest.mark.asyncio
async def test_a_background_processs_pump_survives_a_full_quota(tmp_path, monkeypatch):
    """A background process's pump reads its pipe to the end (every byte counted) when its store
    write fails: it never raises, and the process's exit names a digest whose file matches.
    """
    from chutes_sandboxd import store as store_module
    from chutes_sandboxd.operations import BackgroundProcess

    from .harness import Stream

    store = _shared_store(tmp_path)
    h = Harness(tmp_path, store=store)
    proc = BackgroundProcess(
        process_id="p-1", stdout=store.writer(), stderr=store.writer(), started=0.0
    )
    stream = Stream()
    for chunk in (b"a" * 1000, b"b" * 1000, b"c" * 10):
        stream.feed(chunk)
    stream.eof()
    monkeypatch.setattr(store_module, "os", _QuotaOs(1100))
    await h.operations._pump(proc, stream, proc.stdout)
    monkeypatch.undo()
    summary = proc.stdout.finish()
    assert (summary["bytes"], summary["total_bytes"]) == (1000, 2010)
    with open(store.path_of(summary["sha256"]), "rb") as handle:
        assert handle.read() == b"a" * 1000


@pytest.mark.asyncio
async def test_a_read_that_meets_a_full_quota_is_transcript_unavailable(
    tmp_path, monkeypatch
):
    from chutes_sandboxd import store as store_module

    store = _shared_store(tmp_path)
    h = Harness(tmp_path, store=store)
    await h.begin()
    data = os.urandom(3 * MIB)
    h.files["/f"] = tar_of([("f", "file", data, 0o644)])
    h.files["/d"] = tar_of([("d", "dir", b"", 0o755), ("d/x", "file", data, 0o644)])
    used = store.outputs_used
    monkeypatch.setattr(store_module, "os", _QuotaOs(MIB + 7))
    for read in (
        lambda: h.daemon.file_get(h.query("/f")),
        lambda: h.daemon.tar_get(h.query("/d"), []),
    ):
        with pytest.raises(ApiError) as caught:
            await read()
        assert caught.value.code == "transcript_unavailable"
        store_module.os.allow = MIB + 7
    monkeypatch.undo()
    assert store.outputs_used == used
    assert [name for name in os.listdir(store.outputs) if name.startswith(".")] == []


def test_with_no_inode_left_an_empty_stream_is_stored_and_a_write_refused(
    tmp_path, monkeypatch
):
    """An inode quota met at a file's creation: an empty stream needs no file (the store's empty
    output, stored at the start), and a write is refused as at the line (``StoreFull``).
    """
    from chutes_sandboxd import store as store_module

    store = _shared_store(tmp_path)

    def no_inode(*_args, **_kwargs):
        raise OSError(errno.EDQUOT, os.strerror(errno.EDQUOT))

    monkeypatch.setattr(store_module.tempfile, "mkstemp", no_inode)
    empty, full = store.writer(), store.writer()
    assert full.feed(b"x") is False and full.store_full
    assert empty.finish()["sha256"] == store_module.EMPTY_SHA256
    summary = full.finish()
    assert (summary["sha256"], summary["bytes"], summary["total_bytes"]) == (
        store_module.EMPTY_SHA256,
        0,
        1,
    )
    with open(store.path_of(store_module.EMPTY_SHA256), "rb") as handle:
        assert handle.read() == b""
    assert store.outputs_used == 0


# a GET /tar's kept names --------------------------------------------------------------------


def _many_members(count: int, name_bytes: int) -> bytes:
    """A tree of ``count`` empty files whose names are about ``name_bytes`` long."""
    stem = "n" * max(1, name_bytes - 12)
    return tar_of(
        [("tree", "dir", b"", 0o755)]
        + [(f"tree/{stem}-{index:06d}", "file", b"", 0o644) for index in range(count)]
    )


def test_the_kept_manifest_hash_is_the_manifest_hash():
    """``GET /tar`` hashes its manifest from the kept lines: the same digest as the whole
    manifest's, equal paths kept in their order."""
    from chutes_sandbox_common import sandbox_session as ss
    from chutes_sandboxd.upload import manifest_sha256

    entries = [
        {"path": "./b", "type": "file", "mode": 0o644, "size": 3, "sha256": "a" * 64},
        {"path": "./a", "type": "symlink", "mode": 0o777, "size": 0, "linkname": "x"},
        {"path": "./a", "type": "dir", "mode": 0o755, "size": 0},
        {
            "path": "./é",
            "type": "hardlink",
            "mode": 0o644,
            "size": 0,
            "linkname": "./b",
        },
    ]
    lines = [(entry["path"], ss.canonical(entry)) for entry in entries]
    assert operations_module.kept_manifest_sha256(lines) == manifest_sha256(entries)
    assert operations_module.kept_manifest_sha256([]) == manifest_sha256([])


def _named_members(lengths: list[int]) -> bytes:
    """A tree whose files are named, as ``GET /tar`` keeps them ("./<name>"), with exactly the
    given lengths (each unique by its leading index), beside the tree itself (".")."""
    return tar_of(
        [("tree", "dir", b"", 0o755)]
        + [
            (f"tree/{index:07d}" + "n" * (length - 9), "file", b"", 0o644)
            for index, length in enumerate(lengths)
        ]
    )


def _shared_count(lengths: list[int]) -> int:
    """What a shared slot counts for ``_named_members(lengths)``: each kept name at
    ``TAR_KEPT_MEMBER_BYTES`` plus ``TAR_KEPT_FACTOR`` times its bytes, "." included."""
    return sum(
        operations_module.TAR_KEPT_MEMBER_BYTES + operations_module.TAR_KEPT_FACTOR * n
        for n in [1, *lengths]
    )


# A shared slot's tree at its bound exactly: 7,567 names of 14 bytes and 3 of 15.
SHARED_AT_BOUND = [14] * 7567 + [15] * 3
# An isolated sandbox's tree at its 16 MiB of names exactly: "." and 8,191 names of 2,048 bytes
# and one of 2,047.
ISOLATED_AT_BOUND = [2048] * 8191 + [2047]


@pytest.mark.asyncio
async def test_a_shared_slots_tar_get_takes_its_bound_and_refuses_one_name_byte_more(
    tmp_path,
):
    """A shared slot counts each kept name at its memory cost: a tree counted at
    ``TAR_KEPT_MAX_BYTES`` exactly is served; one name byte more is refused
    ``payload_too_large``, the message naming the bound, its outcome recorded, no output left
    and its hold of the JSON budget given back."""
    assert _shared_count(SHARED_AT_BOUND) == operations_module.TAR_KEPT_MAX_BYTES
    h = shared_slot_harness(tmp_path)
    await h.begin()
    assert h.daemon.operations.tar_kept_shared is True
    h.files["/tree"] = _named_members(SHARED_AT_BOUND)
    response, _body, _seq = await h.daemon.tar_get(
        h.query("/tree"), [], read_body=False
    )
    assert response["status"] == "completed"
    assert response["members"] == len(SHARED_AT_BOUND) + 1
    over = [*SHARED_AT_BOUND[:-1], SHARED_AT_BOUND[-1] + 1]
    h.files["/over"] = _named_members(over)
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/over"), [])
    assert caught.value.code == "payload_too_large"
    assert caught.value.message == (
        f"the archive's member names pass {operations_module.TAR_KEPT_MAX_BYTES} bytes"
        " as a shared slot counts them"
    )
    assert ("tar_get", "outcome") in h.ops()
    assert _partials(h) == []
    assert h.daemon.json_held == 0
    failed = [
        entry["record"]["data"]
        for entry in h.daemon.sequencer.entries
        if entry["record"]["op"] == "tar_get" and entry["record"]["stage"] == "outcome"
    ][-1]
    assert failed == {"status": "failed", "error_code": "payload_too_large"}


@pytest.mark.asyncio
async def test_an_isolated_tar_get_takes_65536_members_of_64_byte_names(tmp_path):
    """An isolated sandbox's bound is the reader's 65,536 members and 16 MiB of names: a tree
    of 65,536 members whose names are 64 bytes is served."""
    h = Harness(tmp_path)
    await h.begin()
    assert h.daemon.operations.tar_kept_shared is False
    h.files["/tree"] = _named_members([64] * (operations_module.TAR_MAX_MEMBERS - 1))
    response, _body, _seq = await h.daemon.tar_get(
        h.query("/tree"), [], read_body=False
    )
    assert response["status"] == "completed"
    assert response["members"] == operations_module.TAR_MAX_MEMBERS


@pytest.mark.asyncio
async def test_an_isolated_tar_get_takes_16_mib_of_names_and_refuses_one_byte_more(
    tmp_path,
):
    """An isolated sandbox counts the names' bytes: 16 MiB of names exactly is served, one
    byte more is refused ``payload_too_large``, the message naming the 16 MiB."""
    assert 1 + sum(ISOLATED_AT_BOUND) == operations_module.TAR_NAMES_MAX_BYTES
    h = Harness(tmp_path)
    await h.begin()
    h.files["/tree"] = _named_members(ISOLATED_AT_BOUND)
    response, _body, _seq = await h.daemon.tar_get(
        h.query("/tree"), [], read_body=False
    )
    assert response["status"] == "completed"
    over = [*ISOLATED_AT_BOUND[:-1], ISOLATED_AT_BOUND[-1] + 1]
    h.files["/over"] = _named_members(over)
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/over"), [])
    assert caught.value.code == "payload_too_large"
    assert caught.value.message == (
        f"the archive's member names pass {operations_module.TAR_NAMES_MAX_BYTES} bytes"
    )
    assert _partials(h) == []


@pytest.mark.asyncio
async def test_a_tar_get_holds_its_kept_names_in_a_shared_slots_json_budget_only(
    tmp_path, monkeypatch
):
    """While it runs, a shared slot's ``GET /tar`` holds ``TAR_KEPT_MAX_BYTES`` of the slot's
    JSON budget, and with less than that left it is 429 ``too_many_operations`` before any
    record; an isolated sandbox's holds none (its names are within its margin)."""
    for h, expected in (
        (
            shared_slot_harness(tmp_path / "shared"),
            operations_module.TAR_KEPT_MAX_BYTES,
        ),
        (Harness(tmp_path / "isolated"), 0),
    ):
        await h.begin()
        h.files["/tree"] = _many_members(3, 20)
        held = []
        sync = h.daemon.operations.tar_get_sync

        def observed(*arguments, _sync=sync, _h=h, **options):
            held.append(_h.daemon.json_held)
            return _sync(*arguments, **options)

        monkeypatch.setattr(h.daemon.operations, "tar_get_sync", observed)
        response, _body, _seq = await h.daemon.tar_get(
            h.query("/tree"), [], read_body=False
        )
        assert response["status"] == "completed"
        assert held == [expected]
        assert h.daemon.json_held == 0
    h = shared_slot_harness(tmp_path / "full")
    await h.begin()
    h.files["/tree"] = _many_members(3, 20)
    before = list(h.ops())
    h.daemon.json_held = h.daemon.json_budget - operations_module.TAR_KEPT_MAX_BYTES + 1
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/tree"), [])
    assert caught.value.status == 429 and caught.value.code == "too_many_operations"
    assert h.ops() == before


@pytest.mark.asyncio
async def test_an_isolated_sandbox_runs_at_most_two_tar_gets_at_once(tmp_path):
    """An isolated sandbox's kept names are within its margin for at most
    ``ISOLATED_TAR_GETS_MAX`` GET /tar operations at once: another is 429
    ``too_many_operations`` before any record, and each running one gives its place back when
    its operation ends."""
    from chutes_sandboxd.app import ISOLATED_TAR_GETS_MAX

    h = Harness(tmp_path)
    await h.begin()
    h.files["/tree"] = _many_members(3, 20)
    before = list(h.ops())
    h.daemon.tar_gets_running = ISOLATED_TAR_GETS_MAX
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/tree"), [])
    assert caught.value.status == 429 and caught.value.code == "too_many_operations"
    assert h.ops() == before
    h.daemon.tar_gets_running = ISOLATED_TAR_GETS_MAX - 1
    response, _body, _seq = await h.daemon.tar_get(
        h.query("/tree"), [], read_body=False
    )
    assert response["status"] == "completed"
    assert h.daemon.tar_gets_running == ISOLATED_TAR_GETS_MAX - 1
    h.files["/over"] = _named_members(
        [*ISOLATED_AT_BOUND[:-1], ISOLATED_AT_BOUND[-1] + 1]
    )
    with pytest.raises(ApiError):
        await h.daemon.tar_get(h.query("/over"), [])
    assert h.daemon.tar_gets_running == ISOLATED_TAR_GETS_MAX - 1


@pytest.mark.asyncio
async def test_a_tar_gets_memory_grows_no_more_than_its_kept_names_count(tmp_path):
    """The memory a ``GET /tar`` holds past its archive's write is within what a shared slot
    counts for its members (tarfile's member lists emptied, the manifest hashed from its kept
    lines): that count is an upper bound of the real cost.
    """
    h = Harness(tmp_path)
    await h.begin()
    count, name_bytes = 3000, 90
    h.files["/tree"] = _many_members(count, name_bytes)
    gc.collect()
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        base, _peak = tracemalloc.get_traced_memory()
        response, _body, _seq = await h.daemon.tar_get(
            h.query("/tree"), [], read_body=False
        )
        _now, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert response["status"] == "completed" and response["members"] == count + 1
    # What the operation counts: each file "./<stem>-<index>" and the tree itself ".".
    name = 2 + (name_bytes - 12) + 7
    counted = count * (
        operations_module.TAR_KEPT_MEMBER_BYTES
        + operations_module.TAR_KEPT_FACTOR * name
    ) + (operations_module.TAR_KEPT_MEMBER_BYTES + operations_module.TAR_KEPT_FACTOR)
    # Beside the kept names: the gzip state, a copy's chunk and the fake copier's stream.
    assert peak - base < counted + MIB, (peak - base, counted)

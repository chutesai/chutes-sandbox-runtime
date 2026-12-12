"""command output at a full disk, a product rule like Docker's. Function-based tests.

A shared slot's output write that meets the slot's full quota or disk is undone on the disk and the
output moves into memory (a tmpfs file of the store's ``memory_outputs``), charged at its memory
cost within the records' budget and capped (``SHARED_MEMORY_OUTPUTS_LIMIT_BYTES``); it is recorded
and served like any other output. Only an output past the cap (or the records' line) is refused as
at the line (formerly every exec that printed at a full slot ended signal 9
``output_limit_exceeded`` with nothing stored).
"""

from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import os
from pathlib import Path

import pytest
from chutes_sandboxd import memory
from chutes_sandboxd import store as store_module
from chutes_sandboxd.store import (
    MEMORY_OUTPUT_FILE_BYTES,
    MEMORY_OUTPUT_PAGE_BYTES,
    MEMORY_OUTPUTS_DIRECTORY,
    SHARED_MEMORY_OUTPUTS_LIMIT_BYTES,
    SHARED_OUTPUTS_LIMIT_BYTES,
    SHARED_RECORDS_LIMIT_BYTES,
    SHARED_RECORDS_RESERVE_BYTES,
    Store,
    memory_output_cost,
    open_store,
)

from .harness import Harness, tar_of

MIB = 1024**2


# Command output at a full disk ----------------------------------------------------------


class DiskQuotaOs:
    """The store module's ``os`` with a full disk: writes to a file in ``disk`` (the slot's outputs
    directory) take at most ``allow`` more bytes (the last one short) and then fail with ``error``;
    every other write (the memory's tmpfs) is untouched."""

    def __init__(self, disk: Path, allow: int = 0, error: int = errno.EDQUOT):
        self.disk, self.allow, self.error = os.fspath(disk), allow, error

    def __getattr__(self, name):
        return getattr(os, name)

    def write(self, fd, data):
        if not os.readlink(f"/proc/self/fd/{fd}").startswith(self.disk + os.sep):
            return os.write(fd, data)
        if self.allow <= 0:
            raise OSError(self.error, os.strerror(self.error))
        n = min(len(data), self.allow)
        self.allow -= n
        return os.write(fd, bytes(memoryview(data)[:n]))


def _shared(tmp_path, **overrides) -> Store:
    """A shared slot's store as ``Store.shared`` makes it (records in ``run``, outputs on ``disk``,
    memory outputs in ``run/memory-outputs``), with ``overrides`` of its budgets."""
    kwargs = dict(
        limit=SHARED_RECORDS_LIMIT_BYTES,
        reserve=SHARED_RECORDS_RESERVE_BYTES,
        outputs=tmp_path / "disk",
        outputs_limit=SHARED_OUTPUTS_LIMIT_BYTES,
        memory_outputs=tmp_path / "run" / MEMORY_OUTPUTS_DIRECTORY,
        memory_outputs_limit=SHARED_MEMORY_OUTPUTS_LIMIT_BYTES,
    )
    kwargs.update(overrides)
    return Store(tmp_path / "run", **kwargs)


def _partials(store: Store) -> list[str]:
    names = os.listdir(store.outputs) + os.listdir(store.memory_outputs)
    return sorted(name for name in names if name.startswith("."))


def test_a_shared_slots_store_keeps_outputs_in_memory_on_its_tmpfs_and_an_isolated_one_does_not(
    tmp_path,
):
    slot = tmp_path / "slot"
    slot.mkdir()
    shared, _spool = open_store(tmp_path / "run", slot)
    assert (
        shared.memory_outputs == tmp_path / "run" / "store" / MEMORY_OUTPUTS_DIRECTORY
    )
    assert shared.memory_outputs_limit == SHARED_MEMORY_OUTPUTS_LIMIT_BYTES == 32 * MIB
    assert oct(os.stat(shared.memory_outputs).st_mode & 0o777) == "0o700"
    # off the slot's disk (its quota): in the unit's RuntimeDirectory, beside the records
    assert not str(shared.memory_outputs).startswith(str(slot))
    isolated, _none = open_store(tmp_path / "iso", None)
    assert isolated.memory_outputs is None and isolated.memory_outputs_limit == 0


def test_the_memory_cost_is_whole_pages_and_a_files_kernel_objects():
    assert memory_output_cost(0) == MEMORY_OUTPUT_FILE_BYTES
    assert memory_output_cost(1) == MEMORY_OUTPUT_PAGE_BYTES + MEMORY_OUTPUT_FILE_BYTES
    assert memory_output_cost(4096) == 4096 + MEMORY_OUTPUT_FILE_BYTES
    assert memory_output_cost(4097) == 8192 + MEMORY_OUTPUT_FILE_BYTES
    # measured (kernels 6.8 and 7.0): at most 1,729 bytes past the pages per file
    assert MEMORY_OUTPUT_FILE_BYTES >= 2 * 1729


def test_the_shared_slots_memory_bound_is_unchanged_with_outputs_kept_in_memory():
    """The shared slot's 240 MiB holds: outputs kept in memory are charged within the records' 128
    MiB (the same line), so the budget's terms are unchanged; their cap leaves the records most of
    their line."""
    from chutes_sandbox_common import sandbox_session as ss

    assert memory.SHARED_MEMORY_MAX_BYTES == 240 * MIB == ss.slot_control_bytes(2)
    assert SHARED_RECORDS_LIMIT_BYTES == 128 * MIB
    line = SHARED_RECORDS_LIMIT_BYTES - SHARED_RECORDS_RESERVE_BYTES
    assert SHARED_MEMORY_OUTPUTS_LIMIT_BYTES <= line // 3


@pytest.mark.parametrize("error", [errno.EDQUOT, errno.ENOSPC])
def test_an_output_at_a_full_quota_is_kept_in_memory_whole(
    tmp_path, monkeypatch, error
):
    store = _shared(tmp_path)
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs, 0, error))
    writer = store.writer()
    data = [os.urandom(5000), os.urandom(70000), b"tail\n"]
    assert all(writer.feed(chunk) for chunk in data)
    monkeypatch.undo()
    summary = writer.finish()
    whole = b"".join(data)
    assert summary == {
        "sha256": hashlib.sha256(whole).hexdigest(),
        "bytes": len(whole),
        "total_bytes": len(whole),
        "truncated": False,
    }
    assert store.in_memory(summary["sha256"])
    assert store.path_of(summary["sha256"]) == os.path.join(
        store.memory_outputs, summary["sha256"]
    )
    assert store.get_output(summary["sha256"]) == whole
    assert store.read_prefix(summary["sha256"], 10) == whole[:10]
    # charged at its memory cost, within the records' budget; nothing on the disk
    assert store.memory_outputs_used == store.used == memory_output_cost(len(whole))
    assert store.outputs_used == 0
    assert os.listdir(store.outputs) == [store_module.EMPTY_SHA256]
    assert _partials(store) == []


def test_an_output_the_disk_refuses_part_way_moves_into_memory_with_what_it_had(
    tmp_path, monkeypatch
):
    store = _shared(tmp_path)
    writer = store.writer()
    first = os.urandom(300_000)
    assert writer.feed(first)
    assert store.outputs_used == len(first)
    monkeypatch.setattr(
        store_module, "os", DiskQuotaOs(store.outputs, 1000)
    )  # a short write, then EDQUOT
    second = os.urandom(200_000)
    assert writer.feed(second) and not writer.store_full
    assert writer.output.in_memory
    third = os.urandom(10)
    assert writer.feed(third)
    monkeypatch.undo()
    summary = writer.finish()
    whole = first + second + third
    assert summary["sha256"] == hashlib.sha256(whole).hexdigest() and summary[
        "bytes"
    ] == len(whole)
    assert store.get_output(summary["sha256"]) == whole
    # the disk part removed and its charge returned (the slot gets its room back)
    assert store.outputs_used == 0 and os.listdir(store.outputs) == [
        store_module.EMPTY_SHA256
    ]
    assert store.memory_outputs_used == memory_output_cost(len(whole))
    assert _partials(store) == []


def test_outputs_kept_in_memory_stop_at_their_cap_as_at_the_line(tmp_path, monkeypatch):
    store = _shared(
        tmp_path, memory_outputs_limit=2 * (4096 + MEMORY_OUTPUT_FILE_BYTES) + 4096
    )
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs))
    small = store.writer()
    assert small.feed(b"a" * 4096)  # in memory: one page and a file
    big = store.writer()
    assert big.feed(b"b" * 4096)
    assert (
        big.feed(b"c" * 5000) is False and big.store_full
    )  # past the cap: stops, what was stored stays whole
    assert big.feed(b"d") is False
    monkeypatch.undo()
    first, second = small.finish(), big.finish()
    assert store.get_output(first["sha256"]) == b"a" * 4096
    assert (
        second["bytes"] == 4096
        and second["total_bytes"] == 4096 + 5000 + 1
        and second["truncated"]
    )
    assert store.get_output(second["sha256"]) == b"b" * 4096
    assert (
        store.memory_outputs_used
        == 2 * (4096 + MEMORY_OUTPUT_FILE_BYTES)
        <= store.memory_outputs_limit
    )
    assert _partials(store) == []


def test_outputs_kept_in_memory_share_the_records_line_and_return_their_charge(
    tmp_path, monkeypatch
):
    store = _shared(tmp_path)
    store.charge(
        store.line - memory_output_cost(4096), terminal=False
    )  # records up to one small output of the line
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs))
    fits = store.writer()
    assert fits.feed(b"x" * 4096)
    over = store.writer()
    assert (
        over.feed(b"y") is False and over.store_full
    )  # the records' line: refused, nothing charged
    assert store.used == store.line
    # an output already stored returns its memory charge; a discarded one too
    again = store.writer()
    assert (
        again.feed(b"x" * 4096) is False
    )  # at the line: refused before a duplicate could be checked
    monkeypatch.undo()
    digest = fits.finish()["sha256"]
    assert over.finish()["bytes"] == 0 and again.finish()["bytes"] == 0
    store.uncharge(store.line - memory_output_cost(4096))
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs))
    dup = store.output(10_000)
    dup.write(b"x" * 4096)
    assert dup.in_memory and store.memory_outputs_used == 2 * memory_output_cost(4096)
    assert dup.finish() == digest
    assert store.memory_outputs_used == memory_output_cost(4096)
    gone = store.output(10_000)
    gone.write(b"z" * 100)
    gone.discard()
    monkeypatch.undo()
    assert store.memory_outputs_used == store.used == memory_output_cost(4096)
    assert _partials(store) == []


def test_an_isolated_store_has_no_memory_path_and_a_full_disk_stops_its_stream(
    tmp_path, monkeypatch
):
    store = Store(tmp_path / "iso")
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs))
    writer = store.writer()
    assert writer.feed(b"x") is False and writer.store_full
    monkeypatch.undo()
    assert writer.finish()["bytes"] == 0


def test_a_full_memory_tmpfs_is_refused_as_at_the_line_and_undone(
    tmp_path, monkeypatch
):
    store = _shared(tmp_path)

    class BothFull(DiskQuotaOs):
        def write(self, fd, data):
            if os.readlink(f"/proc/self/fd/{fd}").startswith(
                os.fspath(store.memory_outputs) + os.sep
            ):
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
            return super().write(fd, data)

    monkeypatch.setattr(store_module, "os", BothFull(store.outputs))
    writer = store.writer()
    assert writer.feed(b"x" * 100) is False and writer.store_full
    monkeypatch.undo()
    assert store.memory_outputs_used == store.used == 0 and store.outputs_used == 0
    assert writer.finish()["bytes"] == 0
    assert _partials(store) == []


@pytest.mark.asyncio
async def test_an_exec_at_a_full_quota_returns_its_output_and_is_not_limited(
    tmp_path, monkeypatch
):
    """At a full slot every exec that printed ended signal 9 ``output_limit_exceeded`` with nothing
    stored. Now ``ls``/``df``/``echo``'s output comes back, recorded and served from memory."""
    store = _shared(tmp_path)
    h = Harness(tmp_path, store=store)
    await h.begin()
    lines = [
        b"Filesystem Size Used Avail Use% Mounted on\n",
        b"overlay 2.0G 2.0G 0 100% /\n",
    ]
    h.exec_scripts.append({"stdout": lines, "stderr": [b"df: warning\n"], "rc": 0})
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs))
    _status, view = await asyncio.wait_for(
        h.daemon.exec(h.exec_body("df", argv=["df", "-h", "/"], wait_seconds=30)), 20
    )
    monkeypatch.undo()
    assert (
        view["state"] == "completed"
        and view["exit_code"] == 0
        and view["signal"] is None
    )
    assert view["output_limit_exceeded"] is False
    assert base64.b64decode(view["stdout_b64"]) == b"".join(lines)
    assert base64.b64decode(view["stderr_b64"]) == b"df: warning\n"
    assert view["stdout"]["sha256"] == hashlib.sha256(b"".join(lines)).hexdigest()
    assert store.in_memory(view["stdout"]["sha256"]) and store.in_memory(
        view["stderr"]["sha256"]
    )


@pytest.mark.asyncio
async def test_an_exec_whose_output_passes_the_memory_cap_at_a_full_quota_ends_limited(
    tmp_path, monkeypatch
):
    store = _shared(tmp_path, memory_outputs_limit=memory_output_cost(8192))
    h = Harness(tmp_path, store=store)
    await h.begin()
    h.exec_scripts.append({"stdout": [b"a" * 8192, b"b" * 8192], "hang": True})
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs))
    _status, view = await asyncio.wait_for(
        h.daemon.exec(h.exec_body("q", wait_seconds=30, timeout_seconds=3600)), 20
    )
    monkeypatch.undo()
    assert (
        view["state"] == "completed"
        and view["output_limit_exceeded"] is True
        and view["signal"] == 9
    )
    assert view["stdout"]["bytes"] == 8192 and view["stdout"]["truncated"] is True
    assert base64.b64decode(view["stdout_b64"]) == b"a" * 8192


@pytest.mark.asyncio
async def test_a_file_read_at_a_full_quota_is_served_from_memory(tmp_path, monkeypatch):
    store = _shared(tmp_path)
    h = Harness(tmp_path, store=store)
    await h.begin()
    data = os.urandom(3 * MIB)
    h.files["/f"] = tar_of([("f", "file", data, 0o644)])
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs, MIB + 7))
    _response, body, _seq = await h.daemon.file_get(h.query("/f"))
    monkeypatch.undo()
    assert body == data
    digest = hashlib.sha256(data).hexdigest()
    assert store.in_memory(digest) and store.outputs_used == 0
    assert _partials(store) == []


@pytest.mark.asyncio
async def test_a_background_process_at_a_full_quota_keeps_its_output(
    tmp_path, monkeypatch
):
    from chutes_sandboxd.operations import BackgroundProcess

    from .harness import Stream

    store = _shared(tmp_path)
    h = Harness(tmp_path, store=store)
    proc = BackgroundProcess(
        process_id="p-1", stdout=store.writer(), stderr=store.writer(), started=0.0
    )
    stream = Stream()
    for chunk in (b"a" * 1000, b"b" * 1000, b"c" * 10):
        stream.feed(chunk)
    stream.eof()
    monkeypatch.setattr(store_module, "os", DiskQuotaOs(store.outputs, 1100))
    await h.operations._pump(proc, stream, proc.stdout)
    monkeypatch.undo()
    summary = proc.stdout.finish()
    assert (summary["bytes"], summary["total_bytes"], summary["truncated"]) == (
        2010,
        2010,
        False,
    )
    assert store.get_output(summary["sha256"]) == b"a" * 1000 + b"b" * 1000 + b"c" * 10

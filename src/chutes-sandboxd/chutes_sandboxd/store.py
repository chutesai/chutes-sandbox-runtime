"""sandboxd's record and output store.

It lives in the unit's ``RuntimeDirectory`` (tmpfs) and is bounded at 1 GiB in total with a
32 MiB terminal reserve. Only terminal writes may use the reserve: outcomes of already accepted
operations, egress end/summary/health records and the close records. Before the reserve line a
new operation is refused with no record (409 ``transcript_full``), an egress admission is
denied ``limit``, an exec whose next stored chunk would cross the line is killed with
``output_limit_exceeded``, and a ``file_get``/``tar_get`` that would cross it ends with
``error_code: transcript_unavailable``. Outputs are stored once per sha256.

Output bytes live only in the store's files: an exec's inline streams, ``GET /files`` and
``GET /tar`` bodies and their replays are read back from the file by digest, so no copy outside the
store's accounting is retained. An output is written into the store as it arrives (``OutputFile``:
an exec's or a background process's stream, a ``file_get``'s file, a ``tar_get``'s archive), each
write charged before it is written, so sandboxd holds none of it in memory beyond the write in hand:
what the store's files hold on the tmpfs, charged to sandboxd's memory, is at most what the store
has charged. Charges come from the event loop and from the reads' worker threads, under one lock.

A shared slot's store (``Store.shared``) keeps two budgets: its records, charged at their memory
cost, at most ``SHARED_RECORDS_LIMIT_BYTES`` with a terminal reserve of
``SHARED_RECORDS_RESERVE_BYTES``; and its outputs, files on the slot's own disk (a directory of the
slot's store on the encrypted scratch, within the slot's project quota: sandboxd holds no
``CAP_SYS_RESOURCE``, ``capabilities``), at most ``SHARED_OUTPUTS_LIMIT_BYTES``. An output over its
budget is refused as an isolated sandbox's is at the line. Its outputs' pages are page cache,
reclaimable, so sandboxd's memory holds its records, its outputs kept in memory (below) and the
writes in hand only.

**A full disk**: command output still comes back when the sandbox's disk is full, as under Docker. A
shared slot's output write that meets the slot's full quota or disk (``ENOSPC``, ``EDQUOT``) is
undone on the disk (the file never holds a byte its sha256 does not cover) and the output moves into
memory: a file of the store's own directory in the unit's ``RuntimeDirectory`` (tmpfs,
``memory_outputs``), whose pages are charged to sandboxd's cgroup. What it had on the disk is copied
there and its disk file removed (its charge returned), then it is written on in memory. Each output
kept in memory is charged at its memory cost (``memory_output_cost``: its pages and a file's kernel
objects) within the records' budget (the same line, so records and outputs kept in memory together
never pass ``SHARED_RECORDS_LIMIT_BYTES`` and the slot's sandboxd stays within its ``MemoryMax``),
and all of them together are capped at ``SHARED_MEMORY_OUTPUTS_LIMIT_BYTES``. Only an output that
would pass that cap (or the records' line) is refused as at the line (``StoreFull``: an exec ends
``output_limit_exceeded``, a read ``transcript_unavailable``), keeping whole what was stored. An
output kept in memory is recorded and served like any other (``path_of``), by its sha256. An
isolated sandbox's outputs are on the unit's tmpfs already and are not on the workload's disk, so
its store has no such path.
"""

from __future__ import annotations

import errno
import hashlib
import os
import tempfile
import threading
from pathlib import Path

STORE_LIMIT_BYTES = 1024**3
TERMINAL_RESERVE_BYTES = 32 * 1024**2
STORED_STREAM_BYTES = 64 * 1024**2
INLINE_STREAM_BYTES = 16 * 1024**2
READ_CAP_BYTES = 64 * 1024**2
# A shared slot's store.
SHARED_RECORDS_LIMIT_BYTES = 128 * 1024**2
SHARED_RECORDS_RESERVE_BYTES = 8 * 1024**2
SHARED_OUTPUTS_LIMIT_BYTES = 512 * 1024**2
# A shared slot's outputs kept in memory when its disk is full, at most this much
# charged in all (within the records' budget), at their memory cost: a tmpfs file's pages and its
# kernel objects (inode, dentry and name; ``MEMORY_OUTPUT_FILE_BYTES``, measured with room).
SHARED_MEMORY_OUTPUTS_LIMIT_BYTES = 32 * 1024**2
MEMORY_OUTPUT_PAGE_BYTES = 4096
MEMORY_OUTPUT_FILE_BYTES = 4096
# An output moving into memory copies what it had on the disk this much at a time.
MEMORY_OUTPUT_COPY_BYTES = 256 * 1024
# The tmpfs directory (in the store's ``root``) of a shared slot's outputs kept in memory.
MEMORY_OUTPUTS_DIRECTORY = "memory-outputs"


def memory_output_cost(size: int) -> int:
    """What an output of ``size`` bytes kept in memory costs: its tmpfs pages, rounded up to whole
    pages, and its file's kernel objects."""
    pages = -(-size // MEMORY_OUTPUT_PAGE_BYTES)
    return pages * MEMORY_OUTPUT_PAGE_BYTES + MEMORY_OUTPUT_FILE_BYTES


class StoreFull(RuntimeError):
    """A write would cross the reserve line (or the hard limit for terminal writes)."""


class OutputCapped(RuntimeError):
    """A write would take an output past its own cap."""


# The errors of a full disk or quota: an output write that meets one is refused as at the line.
DISK_FULL_ERRNOS = (errno.ENOSPC, errno.EDQUOT)
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class Store:
    def __init__(
        self,
        root: Path,
        *,
        limit: int = STORE_LIMIT_BYTES,
        reserve: int = TERMINAL_RESERVE_BYTES,
        outputs: Path | None = None,
        outputs_limit: int | None = None,
        memory_outputs: Path | None = None,
        memory_outputs_limit: int = 0,
    ):
        """``limit`` and ``reserve``: the records' budget, and the outputs' too unless
        ``outputs_limit`` gives the outputs (in ``outputs``, by default ``<root>/outputs``) a
        budget of their own (a shared slot's store, ``Store.shared``). ``memory_outputs``: the
        tmpfs directory where outputs the outputs' full disk refuses are kept,
        at most ``memory_outputs_limit`` of them charged within the records' budget; None keeps
        none (an isolated sandbox's outputs are on its tmpfs already)."""
        self.root = root
        self.outputs = outputs if outputs is not None else root / "outputs"
        self.outputs.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Output files are named as strings, never as pathlib paths: a path's parts are interned
        # for the process's life, and every output has a name of its own.
        self._outputs = os.fspath(self.outputs)
        self.limit = limit
        self.reserve = reserve
        self.used = 0
        self.outputs_limit = outputs_limit
        self.outputs_used = 0
        self.memory_outputs = memory_outputs
        self._memory_outputs: str | None = None
        if memory_outputs is not None:
            memory_outputs.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._memory_outputs = os.fspath(memory_outputs)
        self.memory_outputs_limit = memory_outputs_limit if memory_outputs else 0
        self.memory_outputs_used = 0
        self._known: dict[str, int] = {}
        # The outputs kept in memory, by sha256 (their files are in ``memory_outputs``).
        self._in_memory: set[str] = set()
        self._lock = threading.Lock()
        # The empty output is stored at the start: an empty stream then
        # never needs a file of its own, so it is stored even on a full disk or quota.
        with open(os.path.join(self._outputs, EMPTY_SHA256), "wb"):
            pass
        self._known[EMPTY_SHA256] = 0

    @classmethod
    def shared(cls, root: Path, outputs: Path) -> "Store":
        """A shared slot's store: its records in ``root`` (the unit's tmpfs) within
        ``SHARED_RECORDS_LIMIT_BYTES``, its outputs in ``outputs`` (on the slot's disk) within
        ``SHARED_OUTPUTS_LIMIT_BYTES``, and those its full disk refuses kept in memory
        (``<root>/memory-outputs``) within ``SHARED_MEMORY_OUTPUTS_LIMIT_BYTES``
        of the records' budget."""
        return cls(
            root,
            limit=SHARED_RECORDS_LIMIT_BYTES,
            reserve=SHARED_RECORDS_RESERVE_BYTES,
            outputs=outputs,
            outputs_limit=SHARED_OUTPUTS_LIMIT_BYTES,
            memory_outputs=root / MEMORY_OUTPUTS_DIRECTORY,
            memory_outputs_limit=SHARED_MEMORY_OUTPUTS_LIMIT_BYTES,
        )

    @property
    def line(self) -> int:
        return self.limit - self.reserve

    def outputs_full(self, more: int = 0) -> bool:
        """True when ``more`` bytes of output would not fit: past the reserve line of an
        isolated sandbox's one budget, past the outputs' own budget in a shared slot's store.
        """
        if self.outputs_limit is None:
            return self.at_line(more)
        return self.outputs_used + more > self.outputs_limit

    def charge_output(self, size: int, *, terminal: bool = False) -> None:
        if self.outputs_limit is None:
            self.charge(size, terminal=terminal)
            return
        with self._lock:
            if self.outputs_used + size > self.outputs_limit:
                raise StoreFull(f"{size} bytes would pass the outputs' budget")
            self.outputs_used += size

    def uncharge_output(self, size: int) -> None:
        if self.outputs_limit is None:
            self.uncharge(size)
            return
        with self._lock:
            self.outputs_used -= size

    def charge_memory_output(self, cost: int, *, terminal: bool = False) -> None:
        """Charge ``cost`` of an output kept in memory: to the records' budget
        (never past its line, or its limit for a terminal one) and to the outputs kept in
        memory's cap. ``StoreFull`` when either has no room, nothing charged."""
        bound = self.limit if terminal else self.line
        with self._lock:
            if self.memory_outputs_used + cost > self.memory_outputs_limit:
                raise StoreFull(
                    f"{cost} bytes would pass the outputs kept in memory's "
                    f"{self.memory_outputs_limit} bytes"
                )
            if self.used + cost > bound:
                raise StoreFull(f"{cost} bytes would cross the records' line")
            self.memory_outputs_used += cost
            self.used += cost

    def uncharge_memory_output(self, cost: int) -> None:
        with self._lock:
            self.memory_outputs_used -= cost
            self.used -= cost

    def at_line(self, more: int = 0) -> bool:
        """True when ``more`` bytes would cross the reserve line."""
        return self.used + more > self.line

    def charge(self, size: int, *, terminal: bool) -> None:
        bound = self.limit if terminal else self.line
        with self._lock:
            if self.used + size > bound:
                raise StoreFull(
                    f"{size} bytes would cross the store's "
                    f"{'limit' if terminal else 'line'}"
                )
            self.used += size

    def uncharge(self, size: int) -> None:
        with self._lock:
            self.used -= size

    def put_output(self, data: bytes, *, terminal: bool = True) -> str:
        digest = hashlib.sha256(data).hexdigest()
        if digest in self._known:
            return digest
        output = OutputFile(self, len(data), terminal=terminal)
        try:
            output.write(data)
        except BaseException:
            output.discard()
            raise
        return output.finish()

    def output(self, cap: int) -> "OutputFile":
        return OutputFile(self, cap)

    def writer(self, cap: int | None = None) -> "OutputWriter":
        return OutputWriter(self, STORED_STREAM_BYTES if cap is None else cap)

    def get_output(self, digest: str) -> bytes | None:
        path = self.path_of(digest)
        if path is None:
            return None
        with open(path, "rb") as handle:
            return handle.read()

    def read_prefix(self, digest: str | None, size: int) -> bytes:
        """At most ``size`` bytes from the start of a stored output (empty when unknown)."""
        path = self.path_of(digest) if digest else None
        if path is None:
            return b""
        with open(path, "rb") as handle:
            return handle.read(size)

    def path_of(self, digest: str) -> str | None:
        """A stored output's file: on the outputs' disk, or in memory."""
        if digest not in self._known:
            return None
        if digest in self._in_memory:
            return os.path.join(self._memory_outputs, digest)
        return os.path.join(self._outputs, digest)

    def in_memory(self, digest: str) -> bool:
        """Whether a stored output is kept in memory (its disk was full when it was written)."""
        return digest in self._in_memory

    def size_of(self, digest: str) -> int | None:
        return self._known.get(digest)


# A shared slot's own directory in its store on the encrypted scratch: its outputs and
# its spooled uploads, under the slot's project quota, removed with the slot's store.
SANDBOXD_STORE_DIRECTORY = "sandboxd-store"


def slot_room(slot_root: Path) -> tuple[int, int]:
    """A shared slot's room, ``(bytes, inodes)``: what its project quota has left. The slot's
    store is tagged with its project and the inherit flag, so ext4's ``statfs`` of it reports
    the project's limits and use (``ext4_statfs_project``), never more than the filesystem
    has. Raises OSError."""
    view = os.statvfs(slot_root)
    return view.f_bavail * view.f_frsize, view.f_favail


def open_store(runtime_dir: Path, slot_root: Path | None) -> tuple[Store, str | None]:
    """The sandbox's store and its upload spool directory. An isolated sandbox's store is in the
    unit's ``RuntimeDirectory`` (tmpfs) and it spools nothing (None). A shared slot's
    (``slot_root``: its podman store on the encrypted scratch, tagged with the slot's project by
    the agent before sandboxd starts) keeps its records there too, and its outputs and spooled
    uploads in ``<slot_root>/sandboxd-store``, made here so it inherits the slot's project.
    """
    if slot_root is None:
        return Store(runtime_dir / "store"), None
    base = slot_root / SANDBOXD_STORE_DIRECTORY
    base.mkdir(mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    spool = base / "uploads"
    spool.mkdir(mode=0o700, exist_ok=True)
    return Store.shared(runtime_dir / "store", base / "outputs"), os.fspath(spool)


class OutputFile:
    """One output written into the store as it arrives: each write is charged
    first (never past the reserve line, or the limit for a terminal one, nor past ``cap``:
    ``StoreFull``, ``OutputCapped``) and then written to a file of its own in ``outputs``, and
    hashed. ``finish`` names the file by its sha256 (an output already stored returns its charge
    and is removed: stored once); ``discard`` removes it and returns its charge. Its file is
    created at its first write; an empty output is the store's empty file, stored at the start.
    A shared slot's output whose disk is full moves into memory and is written on there (the
    module docstring; ``in_memory``).
    """

    def __init__(self, store: Store, cap: int, *, terminal: bool = False):
        self.store = store
        self.cap = cap
        self.terminal = terminal
        self.size = 0
        self.hash = hashlib.sha256()
        self._fd: int | None = None
        self._path: str | None = None
        self._done = False
        self.digest: str | None = None
        # Kept in memory (its file in the store's ``memory_outputs``), charged ``_memory_cost``.
        self.in_memory = False
        self._memory_cost = 0

    @property
    def closed(self) -> bool:
        """Finished or discarded: it takes no more writes."""
        return self._done

    def _open(self) -> None:
        self._fd, self._path = tempfile.mkstemp(
            prefix=".partial-", dir=self.store._outputs
        )

    def write(self, data) -> int:
        """Charge, write and hash ``data``, all or nothing: a write that
        fails part-way (a short write then ``ENOSPC``/``EDQUOT``, or any other error) truncates
        the file back to the bytes already hashed and returns the charge, so the file always
        holds exactly what its sha256 covers. A full disk or quota moves the output into memory
        when the store keeps outputs there and it fits, else it is
        ``StoreFull``."""
        size = len(data)
        if self._done:
            raise ValueError("the output is finished")
        if self.size + size > self.cap:
            raise OutputCapped(f"the output would pass its {self.cap} bytes")
        if self.in_memory:
            return self._write_memory(data)
        self.store.charge_output(size, terminal=self.terminal)
        try:
            if self._fd is None:
                self._open()
            _write_all(self._fd, data)
        except BaseException as exc:
            self.store.uncharge_output(size)
            if self._fd is not None:
                try:
                    os.ftruncate(self._fd, self.size)
                    os.lseek(self._fd, self.size, os.SEEK_SET)
                except OSError:
                    self.discard()  # it cannot be put back: never kept
            if isinstance(exc, OSError) and exc.errno in DISK_FULL_ERRNOS:
                if self.store.memory_outputs is not None and not self._done:
                    try:
                        self._to_memory(data)
                    except StoreFull as full:
                        raise StoreFull(
                            f"the outputs' disk is full ({exc}) and {full}"
                        ) from exc
                    return size
                raise StoreFull(f"the outputs' disk is full: {exc}") from exc
            raise
        self.hash.update(data)
        self.size += size
        return size

    def _to_memory(self, data) -> None:
        """The outputs' disk refused ``data`` (the file is back at the bytes already hashed):
        the output moves into memory, whole, or not at all (``StoreFull``). Its memory cost is
        charged first; its bytes on the disk are copied into a file in ``memory_outputs`` and
        ``data`` written after them; then the disk file is removed and its charge returned.
        """
        total = self.size + len(data)
        cost = memory_output_cost(total)
        self.store.charge_memory_output(cost, terminal=self.terminal)
        fd = path = None
        try:
            fd, path = tempfile.mkstemp(
                prefix=".partial-", dir=self.store._memory_outputs
            )
            copied = 0
            while copied < self.size:
                chunk = os.pread(
                    self._fd,
                    min(MEMORY_OUTPUT_COPY_BYTES, self.size - copied),
                    copied,
                )
                if not chunk:
                    raise OSError(errno.EIO, "the output's file is shorter than it was")
                _write_all(fd, chunk)
                copied += len(chunk)
            _write_all(fd, data)
        except BaseException as exc:
            if fd is not None:
                os.close(fd)
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
            self.store.uncharge_memory_output(cost)
            if isinstance(exc, OSError):
                # the memory's own tmpfs is full (or the copy failed): refused as at the line
                raise StoreFull(f"the output was not kept in memory: {exc}") from exc
            raise
        if self._fd is not None:
            os.close(self._fd)
            try:
                os.unlink(self._path)
            except FileNotFoundError:
                pass
            if self.size:
                self.store.uncharge_output(self.size)
        self._fd, self._path = fd, path
        self.in_memory = True
        self._memory_cost = cost
        self.hash.update(data)
        self.size = total

    def _write_memory(self, data) -> int:
        """A write to an output kept in memory: its added memory cost charged first, then the
        write, all or nothing."""
        size = len(data)
        cost = memory_output_cost(self.size + size)
        more = cost - self._memory_cost
        if more:
            self.store.charge_memory_output(more, terminal=self.terminal)
        try:
            _write_all(self._fd, data)
        except BaseException as exc:
            if more:
                self.store.uncharge_memory_output(more)
            try:
                os.ftruncate(self._fd, self.size)
                os.lseek(self._fd, self.size, os.SEEK_SET)
            except OSError:
                self.discard()
            if isinstance(exc, OSError) and exc.errno in DISK_FULL_ERRNOS:
                raise StoreFull(f"the outputs kept in memory are full: {exc}") from exc
            raise
        self._memory_cost = cost
        self.hash.update(data)
        self.size += size
        return size

    def finish(self) -> str:
        """Store the output under its sha256; returns it (again, once finished)."""
        if self.digest is not None:
            return self.digest
        if self._done:
            raise ValueError("the output was discarded")
        if self._fd is None:
            # nothing written: the empty output, stored at the start (no file to make)
            self._done, self.digest = True, EMPTY_SHA256
            return self.digest
        os.close(self._fd)
        self._fd, self._done = None, True
        digest = self.hash.hexdigest()
        directory = (
            self.store._memory_outputs if self.in_memory else self.store._outputs
        )
        with self.store._lock:
            stored = digest not in self.store._known
            if stored:
                os.replace(self._path, os.path.join(directory, digest))
                self.store._known[digest] = self.size
                if self.in_memory:
                    self.store._in_memory.add(digest)
            elif self.in_memory:
                # already stored once: the copy in memory goes, with its charge
                self.store.memory_outputs_used -= self._memory_cost
                self.store.used -= self._memory_cost
            elif self.store.outputs_limit is None:
                self.store.used -= self.size  # already stored once
            else:
                self.store.outputs_used -= self.size
        if not stored:
            os.unlink(self._path)
        self._path = None
        self.digest = digest
        return digest

    def discard(self) -> None:
        """Remove an unfinished output and return its charge (nothing once finished)."""
        if self._done:
            return
        self._done = True
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._path is not None:
            try:
                os.unlink(self._path)
            except FileNotFoundError:
                pass
            self._path = None
        if self.in_memory:
            self.store.uncharge_memory_output(self._memory_cost)
            self._memory_cost = 0
        elif self.size:
            self.store.uncharge_output(self.size)


def _write_all(fd: int, data) -> None:
    """Write all of ``data`` to ``fd`` (a short write goes on; an error is raised)."""
    view = memoryview(data).cast("B")
    while view:
        view = view[os.write(fd, view) :]


class OutputWriter:
    """A stream stored up to ``cap`` bytes, charged and written into the store as it grows
    (``OutputFile``; never past the reserve line)."""

    def __init__(self, store: Store, cap: int):
        self.store = store
        self.cap = cap
        self.output = OutputFile(store, cap)
        self.stored = 0
        self.total = 0
        self.capped = False
        self.store_full = False

    def feed(self, chunk: bytes) -> bool:
        """Store what fits; return False once the stream must stop (cap or store line)."""
        if self.output.closed:
            return False  # finished (or discarded): a late chunk is not the stream's
        self.total += len(chunk)
        if self.capped or self.store_full:
            return False
        room = self.cap - self.stored
        piece = chunk[:room]
        if piece:
            try:
                self.output.write(piece)
            except (StoreFull, OSError):
                # A full disk or quota (StoreFull) or any other write
                # error stops the stream as at the line; what was stored stays whole and hashed.
                self.store_full = True
                return False
            self.stored += len(piece)
        if len(chunk) > room:
            self.capped = True
            return False
        return True

    def finish(self) -> dict:
        # The bytes live only in the store's file (read back by digest).
        if self.output.closed and self.output.digest is None:
            # a write that could not be put back discarded the output: nothing of it is
            # kept, and the stream is reported as stored empty
            self.stored = 0
            self.output = OutputFile(self.store, self.cap)
        digest = self.output.finish()
        return {
            "sha256": digest,
            "bytes": self.stored,
            "total_bytes": self.total,
            "truncated": self.total > self.stored,
        }

"""Workload trees and the two copiers the OpenShell variant's file tests drive.

``workload_tree`` lays out a workload container's tree: ``/.openshell`` with its channel and control
directories (each holding ``CANARY``), ``/sandbox``, rootfs-like files and links, and beside the root
an ``outside`` directory holding ``OUTSIDE`` (a TD file the copier must never reach).

The copier under test is sandboxd's (``chutes_sandboxd.rootcopy``) on a root held as the variant
holds it (``variant.RootCopier``, adopted on the tree with this process's pidfd). On the older code,
which has no copier of its own, the same tests drive ``FollowingPodman``: a model of ``podman cp``'s
path for a running container, which resolves ``<ctr>:<path>`` inside the container's root and follows
every link there (``openat2`` with ``RESOLVE_IN_ROOT`` in the test root), reads trees whole and
extracts an archive's members through the links on their paths. Behind it, the old request-time
walk (``variant.reaches_reserved``) is the only check. ``HEAD`` says which code is under test.

Ids: as root the workload map is the variant's (``0:200000:65536``, owner 1000:1000, so puts are
owned by 201000:201000); unprivileged the map is the test user's own id (``0:<uid>:1``, owner 0:0),
so a put's chown is allowed.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import os
import posixpath
import stat
import tarfile
from pathlib import Path

import pytest
from chutes_sandboxd import container_fs
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd import variant as variant_module
from chutes_sandboxd.operations import OperationFailed, Operations
from chutes_sandboxd.podman import Podman, Result
from chutes_sandboxd.proctree import ProcTree
from chutes_sandboxd.store import Store

try:  # the copier is new; the older code has none
    from chutes_sandboxd import rootcopy
except ImportError:  # pragma: no cover - the older code
    rootcopy = None

HEAD = rootcopy is not None and hasattr(variant_module, "RootCopier")
SANDBOX_ID = "copier-test"
CONTAINER = "workload"
CANARY = b"canary-reserved-7f3a9c1e5d20"
OUTSIDE = b"canary-outside-2b8d4e6f9a31"
ROOT = os.geteuid() == 0
RENAME_EXCHANGE = 2


def require(condition: bool, reason: str) -> None:
    """Skip with ``reason`` when ``condition`` is false; under CHUTES_REQUIRE_TOOLING a missing
    privilege or kernel feature fails instead."""
    if condition:
        return
    if os.environ.get("CHUTES_REQUIRE_TOOLING"):
        pytest.fail(
            f"{reason} (CHUTES_REQUIRE_TOOLING is set: a missing privilege fails)"
        )
    pytest.skip(reason)


def require_root(what: str) -> None:
    require(ROOT, f"{what} needs root (euid {os.geteuid()})")


def id_maps() -> tuple[str, str, tuple[int, int]]:
    """(uid map, gid map, workload owner) for this process (module docstring)."""
    if ROOT:
        return "0:200000:65536", "0:200000:65536", (1000, 1000)
    return f"0:{os.getuid()}:1", f"0:{os.getgid()}:1", (0, 0)


def put_owner() -> tuple[int, int]:
    """The host ids a put's new entries take here."""
    uid_map, gid_map, owner = id_maps()
    return (
        int(uid_map.split(":")[1]) + owner[0],
        int(gid_map.split(":")[1]) + owner[1],
    )


def workload_tree(base: Path) -> Path:
    """The tree (module docstring); returns its root (``base/root``)."""
    root = base / "root"
    outside = base / "outside"
    (root / ".openshell" / "channel" / "control").mkdir(parents=True)
    (root / ".openshell" / "bin").mkdir()
    for path in (
        ".openshell/channel/control/canary",
        ".openshell/channel/sock",
        ".openshell/bin/supervisor",
    ):
        (root / path).write_bytes(CANARY)
    (root / "sandbox" / "work").mkdir(parents=True)
    (root / "sandbox" / "work" / "file.txt").write_bytes(b"sandbox file\n")
    (root / "etc").mkdir()
    (root / "etc" / "hostname").write_bytes(b"workload\n")
    (root / "usr" / "bin").mkdir(parents=True)
    (root / "usr" / "bin" / "ls").write_bytes(b"#!ls\n")
    os.symlink("usr/bin", root / "bin")
    (root / "tmp").mkdir()
    (root / "var" / "log").mkdir(parents=True)
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "secret").write_bytes(OUTSIDE)
    return root


def snapshot(directory: Path) -> list:
    """Every entry under ``directory`` (not following links): path, type, inode, size, mtime,
    sha256 of a file's bytes or a link's text."""
    entries = []
    for top, dirs, files in os.walk(directory):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(top, name)
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode):
                digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
            elif stat.S_ISLNK(info.st_mode):
                digest = hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
            else:
                digest = None
            entries.append(
                (
                    os.path.relpath(path, directory),
                    stat.S_IFMT(info.st_mode),
                    info.st_ino,
                    info.st_size,
                    info.st_mtime_ns,
                    digest,
                )
            )
    return entries


def protected(root: Path) -> tuple:
    """What no operation may change: the reserved tree and the outside directory."""
    return snapshot(root / ".openshell"), snapshot(root.parent / "outside")


def leaks(data: bytes) -> bool:
    return CANARY in data or OUTSIDE in data


def renameat2_exchange(directory: int, first: str, second: str) -> None:
    """``renameat2(RENAME_EXCHANGE)`` of two names in ``directory`` (a descriptor)."""
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.renameat2(
        ctypes.c_int(directory),
        os.fsencode(first),
        ctypes.c_int(directory),
        os.fsencode(second),
        ctypes.c_uint(RENAME_EXCHANGE),
    )
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def exchange_supported(directory: Path) -> bool:
    """Whether ``directory``'s file system exchanges a directory with a link."""
    probe = directory / ".exchange-probe"
    probe.mkdir()
    (probe / "a").mkdir()
    os.symlink("x", probe / "b")
    fd = os.open(probe, os.O_PATH | os.O_DIRECTORY)
    try:
        renameat2_exchange(fd, "a", "b")
        return os.path.islink(probe / "a") and os.path.isdir(probe / "b")
    except (OSError, AttributeError):
        return False
    finally:
        os.close(fd)
        for name in ("a", "b"):
            path = probe / name
            os.unlink(path) if os.path.islink(path) else os.rmdir(path)
        probe.rmdir()


# the copier under test -------------------------------------------------------------------------


def held_copier(root: Path):
    """``variant.RootCopier`` holding ``root`` (this process's pidfd as the workload's)."""
    uid_map, gid_map, owner = id_maps()
    copier = variant_module.RootCopier(owner)
    copier.adopt(
        os.pidfd_open(os.getpid()),
        os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC),
        uid_map,
        gid_map,
    )
    return copier


def run_inprocess(copier, op: str, path: str, *, data: bytes = b"") -> tuple:
    """``rootcopy`` in this process on ``copier``'s lease: ``(rc, stdout, stderr)``. ``data``: a
    put-file's one-member stream, or a put-tar's archive (through a memfd as sandboxd gives it).
    """
    lease = copier.lease()
    memfd = None
    try:
        if op == "put-tar":
            memfd = os.memfd_create("rootcopy-test", os.MFD_CLOEXEC)
            os.write(memfd, data)
        argv = lease.argv(op, path, input_fd=memfd)
        out, err = io.BytesIO(), io.StringIO()
        rc = rootcopy.main(argv[6:], stdin=io.BytesIO(data), stdout=out, stderr=err)
        return rc, out.getvalue(), err.getvalue()
    finally:
        lease.close()
        if memfd is not None:
            os.close(memfd)


def put_stream(name: str, mode: int, body: bytes) -> bytes:
    """``PUT /files``' one-member stream, as sandboxd feeds it."""
    return b"".join(
        bytes(piece) for piece in operations_module.file_put_stream(name, mode, body)
    )


# podman cp's running path, as a model (the older code) ------------------------------------------


def _in_root(root: int, path: str) -> int | None:
    """``path`` resolved inside the root as the container sees it (links followed in it)."""
    relative = path.lstrip("/") or "."
    try:
        return container_fs.openat2(
            root, relative, os.O_PATH | os.O_CLOEXEC, container_fs.RESOLVE_IN_ROOT
        )
    except (FileNotFoundError, NotADirectoryError):
        return None


def _tar_add(tar, fd: int, name: str, info) -> None:
    member = tarfile.TarInfo(name)
    member.mode = info.st_mode & 0o7777
    member.mtime = int(info.st_mtime)
    if stat.S_ISDIR(info.st_mode):
        member.type = tarfile.DIRTYPE
        tar.addfile(member)
    elif stat.S_ISLNK(info.st_mode):
        member.type = tarfile.SYMTYPE
        member.linkname = os.readlink(b"", dir_fd=fd).decode("utf-8", "surrogateescape")
        tar.addfile(member)
    elif stat.S_ISREG(info.st_mode):
        member.size = info.st_size
        data = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
        try:
            with os.fdopen(data, "rb", closefd=False) as handle:
                tar.addfile(member, handle)
        finally:
            os.close(data)


def _model_children(fd: int) -> list:
    listing = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_DIRECTORY)
    try:
        return sorted(os.listdir(listing), reverse=True)
    finally:
        os.close(listing)


def model_read(root: int, path: str) -> tuple[int, bytes, bytes]:
    """``podman cp <ctr>:<path> -`` on a running container: ``(rc, tar, stderr)``. The archive's
    top member is named by the path's base name (``root`` for ``/``), as the runc reader expects.
    """
    fd = _in_root(root, path)
    if fd is None:
        message = operations_module.missing_path_message(path, CONTAINER)
        return 125, b"", (message + "\n").encode()
    buffer = io.BytesIO()
    stack: list = []
    try:
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
            name = posixpath.basename(path) or "root"
            info = os.fstat(fd)
            _tar_add(tar, fd, name, info)
            if stat.S_ISDIR(info.st_mode):
                stack.append((fd, name, _model_children(fd)))
            else:
                os.close(fd)
            while stack:
                current, name, children = stack[-1]
                if not children:
                    os.close(current)
                    stack.pop()
                    continue
                child = children.pop()
                child_fd = os.open(
                    child, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current
                )
                info = os.fstat(child_fd)
                _tar_add(tar, child_fd, f"{name}/{child}", info)
                if stat.S_ISDIR(info.st_mode):
                    stack.append(
                        (child_fd, f"{name}/{child}", _model_children(child_fd))
                    )
                else:
                    os.close(child_fd)
    finally:
        for current, *_rest in stack:
            os.close(current)
    return 0, buffer.getvalue(), b""


def _model_parent(root: int, directory: str) -> int:
    """``directory`` inside the root, made where missing, every link followed in the root."""
    parts = [part for part in directory.split("/") if part]
    current = "/"
    for part in parts:
        current = posixpath.join(current, part)
        fd = _in_root(root, current)
        if fd is None:
            parent = _in_root(root, posixpath.dirname(current))
            os.mkdir(part, 0o755, dir_fd=parent)
            os.close(parent)
        else:
            os.close(fd)
    fd = _in_root(root, current)
    assert fd is not None
    return fd


def model_put(root: int, directory: str, archive: bytes) -> tuple[int, bytes]:
    """``podman cp - <ctr>:<directory>``: each member extracted through the links on its path, a
    non-directory at its name replaced. ``(rc, stderr)``."""
    destination = _in_root(root, directory)
    if destination is None:
        return 125, b"Error: the destination is not a directory\n"
    is_directory = stat.S_ISDIR(os.fstat(destination).st_mode)
    os.close(destination)
    if not is_directory:
        return 125, b"Error: the destination is not a directory\n"
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for member in tar:
            target = posixpath.normpath(posixpath.join(directory, member.name))
            parent = _model_parent(root, posixpath.dirname(target))
            name = posixpath.basename(target)
            try:
                if member.isdir():
                    existing = _in_root(root, target)
                    if existing is None:
                        os.mkdir(name, member.mode & 0o7777, dir_fd=parent)
                    else:
                        os.close(existing)
                    continue
                try:
                    if not stat.S_ISDIR(os.lstat(name, dir_fd=parent).st_mode):
                        os.unlink(name, dir_fd=parent)
                except FileNotFoundError:
                    pass
                if member.issym():
                    os.symlink(member.linkname, name, dir_fd=parent)
                elif member.islnk():
                    source = _in_root(root, posixpath.join(directory, member.linkname))
                    os.link(f"/proc/self/fd/{source}", name, dst_dir_fd=parent)
                    os.close(source)
                else:
                    fd = os.open(
                        name,
                        os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                        0o600,
                        dir_fd=parent,
                    )
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(tar.extractfile(member).read())
            finally:
                os.close(parent)
    return 0, b""


def model_check(root: int, path: str) -> None:
    """The older code's request-time check: the lexical prefix and its walk."""
    if (
        path == "/.openshell"
        or path.startswith("/.openshell/")
        or variant_module.reaches_reserved(root, path)
    ):
        raise variant_module.VariantRefused(
            400, "invalid_request", "a reserved path", {"reason": "reserved_path"}
        )


class _ModelCopier:
    """``podman cp <ctr>:<path> -``'s blocking process, its tar prepared."""

    def __init__(self, rc: int, data: bytes, stderr: bytes):
        self.stdout = io.BytesIO(data)
        self.stderr = io.BytesIO(stderr)
        self.returncode = rc

    def poll(self):
        return self.returncode

    def kill(self):
        pass

    def wait(self, timeout=None):
        return self.returncode


class FollowingPodman(Podman):
    """The model above behind podman's interface (``popen`` for reads, ``run`` for puts)."""

    def __init__(self, tmp_path: Path, root: Path, **kwargs):
        super().__init__(
            SANDBOX_ID,
            "tmpfs",
            run_root=tmp_path / "run",
            cgroup_root=tmp_path / "cgroup",
            **kwargs,
        )
        self.root_fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)

    def popen(self, *arguments, passthrough=(), child="helpers", stdin=None):
        assert arguments[0] == "cp" and arguments[2] == "-", arguments
        path = arguments[1].split(":", 1)[1]
        return _ModelCopier(*model_read(self.root_fd, path))

    async def run(self, *arguments, feed=None, stdin_fd=None, **options):
        if arguments[:2] != ("cp", "-"):
            return await super().run(
                *arguments, feed=feed, stdin_fd=stdin_fd, **options
            )
        directory = arguments[2].split(":", 1)[1]
        if feed is not None:
            archive = b"".join(bytes(piece) for piece in feed)
        else:
            os.lseek(stdin_fd, 0, os.SEEK_SET)
            archive = b""
            while chunk := os.read(stdin_fd, 1 << 20):
                archive += chunk
        rc, stderr = model_put(self.root_fd, directory, archive)
        return Result(rc, b"", stderr)


# the workload, as a test drives it -------------------------------------------------------------


class Workload:
    """A workload tree under ``tmp_path`` and the operations serving it as the variant (module
    docstring): ``request`` runs the request-time check, then the operation."""

    def __init__(self, tmp_path: Path, *, oom_path: Path | None = None):
        self.tmp_path = tmp_path
        self.root = workload_tree(tmp_path / "w")
        self.dropped: list = []
        for child in ("pull", "helpers"):
            (tmp_path / "cgroup" / "chutes-sandboxes" / SANDBOX_ID / child).mkdir(
                parents=True, exist_ok=True
            )
        options = {} if ROOT else {"capability_dropper": self.dropped.append}
        if HEAD:
            self.podman = Podman(
                SANDBOX_ID,
                "tmpfs",
                run_root=tmp_path / "run",
                cgroup_root=tmp_path / "cgroup",
                **options,
            )
        else:
            self.podman = FollowingPodman(tmp_path, self.root, **options)
        if oom_path is None:
            oom_path = tmp_path / "oom_score_adj"
            oom_path.write_text("0\n")
        self.podman.oom_path = str(oom_path)
        self.store = Store(tmp_path / "store")
        self.ops = Operations(
            SANDBOX_ID,
            self.podman,
            self.store,
            ProcTree(SANDBOX_ID, cgroup_root=tmp_path / "cgroup", sleep=asyncio.sleep),
            work_events=lambda: {"oom_kill": 0, "pids_max": 0},
            storage_full=lambda: False,
        )
        if HEAD:
            self.copier = held_copier(self.root)
            self.ops.retarget(self.podman, CONTAINER, copier=self.copier)
        else:
            self.copier = None
            self.ops.retarget(self.podman, CONTAINER)

    def close(self) -> None:
        if self.copier is not None:
            self.copier.close()
        if isinstance(self.podman, FollowingPodman):
            os.close(self.podman.root_fd)

    def check(self, path: str) -> None:
        path = operations_module.normalise_path(path)
        if HEAD:
            if path == "/.openshell" or path.startswith("/.openshell/"):
                raise variant_module.VariantRefused(
                    400,
                    "invalid_request",
                    "a reserved path",
                    {"reason": "reserved_path"},
                )
            self.copier.check(path)
        else:
            model_check(self.podman.root_fd, path)

    async def request(self, op: str, path: str, *arguments):
        """``op`` (``stat``, ``file_get``, ``tar_get``, ``file_put``, ``tar_put``) as sandboxd runs
        it: the check, then the operation. ``tar_put``'s argument is the archive (checked by the
        upload helper first)."""
        self.check(path)
        if op == "tar_put":
            (body,) = arguments
            checked = await self.ops.check_upload(body)
            try:
                return await self.ops.tar_put(path, body, checked)
            finally:
                checked.close()
        if op == "file_put":
            mode, body = arguments
            return await self.ops.file_put(path, mode, body)
        if op == "tar_get":
            return await self.ops.tar_get(path, list(arguments[0]) if arguments else [])
        return await getattr(self.ops, op)(path)

    def output(self, result) -> bytes:
        """The bytes the operation served, a ``GET /tar`` archive decompressed (the store keeps
        it gzip'd, where no canary appears as written)."""
        digest = result.get("sha256") or (result.get("archive") or {}).get("sha256")
        data = self.store.get_output(digest) or b""
        if data[:2] == b"\x1f\x8b":
            data = gzip.decompress(data)
        return data


def members(data: bytes) -> list:
    """(name, type, size, uid, gid, linkname) of a gzip or plain tar's members."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        return [
            (m.name, m.type, m.size, m.uid, m.gid, m.linkname) for m in tar.getmembers()
        ]


def archive(entries) -> bytes:
    """A plain PAX tar of ``(name, kind, data, mode)``: kind file, dir, symlink:<target> or
    hardlink:<target>."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, kind, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.mode = mode
            if kind == "file":
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind.startswith("symlink:"):
                info.type = tarfile.SYMTYPE
                info.linkname = kind.split(":", 1)[1]
                tar.addfile(info)
            elif kind.startswith("hardlink:"):
                info.type = tarfile.LNKTYPE
                info.linkname = kind.split(":", 1)[1]
                tar.addfile(info)
    return buffer.getvalue()


def refusal(caught) -> str | None:
    """The reason a request was refused (``VariantRefused``'s details or ``CopierRefused``'s)."""
    details = getattr(caught, "details", None) or {}
    return details.get("reason")


__all__ = ["CANARY", "HEAD", "OUTSIDE", "OperationFailed", "Workload"]

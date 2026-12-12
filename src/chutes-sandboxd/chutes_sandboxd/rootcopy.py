"""The OpenShell variant's file copier: the five file operations on the workload container's tree.

sandboxd holds the workload's root directory from ``begin`` (``variant.RootCopier``) and starts this
module for each file operation through ``Podman.spawn_helper``/``popen_helper``, which joins the
sandbox's ``helpers`` cgroup before exec (what a copy instantiates, a put's tmpfs pages included, is
charged to the sandbox's ``memory.max``), drops ``CAP_SYS_RESOURCE`` from its bounding set (the
slot's quota holds every write) and sets ``oom_score_adj`` -1000, as podman's processes are::

    python -I -B -c BOOT <module roots> <op> <root fd> <root dev:ino> <reserved fd>
        <reserved dev:ino,...> <uid map> <gid map> <owner uid:gid> <path> [<input fd>]

The root and the reserved directory (``/.openshell``) come as inherited descriptors, with the
identities sandboxd read at ``begin``; a descriptor that is not what it names refuses the run.

**Resolution** (``resolve``). A path is taken one component at a time from a stack of ``O_PATH``
directory descriptors that starts at the held root: ``..`` pops it, never below the root; any other
component is opened with ``openat2(top, name, O_PATH | O_NOFOLLOW | O_CLOEXEC, RESOLVE_BENEATH |
RESOLVE_NO_SYMLINKS)``, so the kernel follows no link and never leaves ``top`` (a mount on the name,
such as the ``/sandbox`` volume, is entered). Each opened component is checked: its device and inode
equal to the reserved directory's or to one of the channel mount roots' refuses the path
(``reserved_path``), and a file system other than the workload's (``WORKLOAD_FILE_SYSTEMS``:
overlayfs, tmpfs, ext4) refuses it (``not_workload_files``). A symbolic link is followed where the
container would follow it (an intermediate component, or the last with ``follow_last``): its text is
read from its own descriptor (``readlinkat(fd, "")``), an absolute target starts again at the root,
and more than ``MAX_LINKS`` links refuse the path (``link_loop``). A non-directory in the middle is
not found, as the kernel answers. The operation then uses the final descriptor: no name is looked up
twice, so a component swapped after its step changes nothing.

**Reads** (``one``: ``GET /stat``, ``GET /files``; ``tree``: ``GET /tar``) speak the marker protocol
of a gVisor slot's busybox reader (``operations.EXEC_TAR_GET_SCRIPT``): a missing path is
``CHUTES-MISSING`` as the last stderr line and exit 2; a directory in ``one`` mode is ``CHUTES-DIR
<raw mode in hex>`` and exit 3; a refusal is ``CHUTES-REFUSED <reason>`` and exit 4. Otherwise a
PAX tar goes to stdout, its names rooted at the requested name as ``tar -c -C <parent> -- <name>``
writes them (``.`` for ``/``), the final link followed. A regular file is reopened for reading
through ``/proc/self/fd/<n>`` (not a name lookup) and exactly its ``st_size`` bytes are written; a
short read fails the run. A tree is walked without following any link: a link is stored as a link
member, a file already written under another name (``st_nlink`` > 1) as a hard link to its first
name, a socket left out; ``/.openshell`` (by its path and by identity) and any directory with a
reserved identity are left out with their contents; a directory on another file system (``/proc``,
``/sys``) is listed empty and any other entry there left out. Members list in-container owners
(the host id less the map's base, or 65534 outside the map). At most ``TREE_MAX_MEMBERS`` + 1
members are written: sandboxd's reader refuses past the cap. Names listed and still unwritten count
toward that cap too, so the walk never holds more than ``TREE_MAX_MEMBERS`` + 2 names (each at most
255 bytes) whatever the tree's depth and width. A walk that stops at that budget (a listing with names
left over, or one member more than the cap) ends with ``CHUTES-LIMIT entries`` as the last stderr
line and exit 5, and sandboxd refuses the read (``payload_too_large``, the bound named): a tree is
never served short.

**Puts** (``put-file``: ``PUT /files``, its one-member tar on stdin; ``put-tar``: ``PUT /tar``, the
checked plain tar on the descriptor ``<input fd>``). The destination directory is resolved with its
last link followed and must be a directory (else the put fails as not found). Every member's path
is walked from it one component at a time without following any link: an existing link on the way
refuses the put (``link_in_path``), a missing directory is made with ``mkdirat`` and opened again
the same way (a link swapped in there refuses too), and every component is checked against the
reserved identities, so no member reaches ``/.openshell``. A file is written into an anonymous
``O_TMPFILE`` inode in its directory, owned by the workload's mapped ids (``fchown``), its mode
(``fchmod``) and modification time set, then linked straight onto its name when the name is free
(``linkat``); a file it replaces is replaced by linking under a temporary name
(``PUT_TEMPORARY_PREFIX`` and 32 random hex) and renaming that onto the name. A run that fails or is
killed before the link leaves nothing; one that fails between a replacement's link and rename removes
the temporary name when it is still that inode, and one killed there leaves the whole new file under
the temporary name. A sparse member is written expanded. A directory the put makes takes the
member's mode and the mapped ids; one found at the name instead (an existing directory, or one moved
there before the copier opened it again: anything but the root-owned, empty 0700 directory
``mkdirat`` made) keeps its owner and mode. A ``.`` directory member (an empty directory's
``GET /tar`` is that one member) gives the destination its mode through the destination's own
descriptor; its owner is kept. A symbolic link member is made under a temporary name
with ``symlinkat``, opened again without following it and required to be that link (root's, with the
member's text), given the mapped ids and its modification time through that descriptor
(``fchownat``/``utimensat`` with ``AT_EMPTY_PATH``), and renamed onto its name; a hard link member
links a regular file resolved beneath the destination without following links, straight onto a free
name or through a temporary one. A directory is never replaced by a non-directory, nor the reverse.
Members before a failure stay. A disk error prints the kernel's text (``Disk quota exceeded``, ``No
space left on device``), which ``operations._copy_failed`` maps to ``payload_too_large``; other
failures exit 1.
"""

from __future__ import annotations

import ctypes
import os
import posixpath
import secrets
import stat
import sys
import tarfile
from typing import BinaryIO, Collection, Sequence, TextIO

from .container_fs import RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, openat2

# The kernel's own bound on the links one lookup follows.
MAX_LINKS = 40
RESERVED_PATH = b"/.openshell"
MISSING = "CHUTES-MISSING"
MISSING_RC = 2
DIRECTORY = "CHUTES-DIR"
DIRECTORY_RC = 3
REFUSED = "CHUTES-REFUSED"
REFUSED_RC = 4
LIMIT = "CHUTES-LIMIT"
LIMIT_RC = 5
FAILED_RC = 1
REFUSALS = ("reserved_path", "link_in_path", "link_loop", "not_workload_files")
OPS = ("one", "tree", "put-file", "put-tar")
READ_OPS = ("one", "tree")
# statfs(2) f_type of the file systems a workload's tree is made of: its overlay root, tmpfs (the
# store in tmpfs mode, /dev, /dev/shm, podman's binds from /run) and ext4 (the encrypted scratch).
OVERLAYFS_SUPER_MAGIC = 0x794C7630
TMPFS_MAGIC = 0x01021994
EXT4_SUPER_MAGIC = 0xEF53
WORKLOAD_FILE_SYSTEMS = (OVERLAYFS_SUPER_MAGIC, TMPFS_MAGIC, EXT4_SUPER_MAGIC)
# An owner outside the map lists as the overflow id, as the kernel shows it inside.
OVERFLOW_ID = 65534
# sandboxd's reader takes at most this many members (``operations.TAR_MAX_MEMBERS``).
TREE_MAX_MEMBERS = 65536
PUT_TEMPORARY_PREFIX = ".chutes-put-"
CHUNK = 1 << 20
LOOKUP_FLAGS = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
LOOKUP_RESOLVE = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS
# The helper's entry point: its module roots go first on an isolated interpreter's path.
BOOT = (
    "import sys; sys.path[:0] = sys.argv[1].split(':'); "
    "from chutes_sandboxd.rootcopy import main; sys.exit(main(sys.argv[2:]))"
)
_NOT_FOUND = (2, 20, 36)  # ENOENT, ENOTDIR, ENAMETOOLONG


class Refused(Exception):
    """A path or member the copier refuses: ``reason`` is one of ``REFUSALS``."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Missing(Exception):
    """A path that does not resolve (as the kernel would answer ENOENT or ENOTDIR)."""


class PutFailed(Exception):
    """A put that cannot be made as asked (exit 1; sandboxd answers ``file_not_found``)."""


def _step(kind: str, detail) -> None:
    """Called before each lookup, tree entry, archive member and data chunk, and around a put's
    by-name steps (``made``, ``symlinked``, ``link``, ``linked``, ``rename``): a test's hook.
    """


# file systems ---------------------------------------------------------------------------------

_LIBC = None
AT_EMPTY_PATH = 0x1000
AT_SYMLINK_NOFOLLOW = 0x100


def _libc():
    global _LIBC
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None, use_errno=True)
    return _LIBC


class _Timespec(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


def _checked_call(result: int) -> None:
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def chown_link(fd: int, uid: int, gid: int) -> None:
    """``fchownat(fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)``: the link ``fd`` (``O_PATH``)
    itself, by its descriptor."""
    flags = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW
    _checked_call(
        _libc().fchownat(ctypes.c_int(fd), b"", uid, gid, ctypes.c_int(flags))
    )


def stamp_link(fd: int, nanoseconds: int) -> None:
    """``utimensat(fd, "", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)``: the link ``fd`` (``O_PATH``)
    itself, access and modification time both."""
    seconds, rest = divmod(nanoseconds, 1_000_000_000)
    times = (_Timespec * 2)(_Timespec(seconds, rest), _Timespec(seconds, rest))
    flags = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW
    _checked_call(_libc().utimensat(ctypes.c_int(fd), b"", times, ctypes.c_int(flags)))


def file_system_type(fd: int) -> int:
    """``fstatfs(fd)``'s ``f_type`` (an ``O_PATH`` descriptor is accepted)."""
    buffer = ctypes.create_string_buffer(256)
    if _libc().fstatfs(ctypes.c_int(fd), buffer) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return ctypes.c_long.from_buffer(buffer).value & 0xFFFFFFFF


def workload_files(fd: int) -> bool:
    return file_system_type(fd) in WORKLOAD_FILE_SYSTEMS


# resolution -----------------------------------------------------------------------------------


def identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def components(path: bytes) -> list[bytes]:
    return [part for part in path.split(b"/") if part not in (b"", b".")]


def open_child(parent: int, name: bytes) -> int:
    """One component beneath ``parent``, never following a link (a link's own descriptor)."""
    _step("lookup", name)
    return openat2(parent, name, LOOKUP_FLAGS, LOOKUP_RESOLVE)


def _checked(fd: int, reserved: Collection[tuple[int, int]]) -> os.stat_result:
    """``fd``'s status once it is neither reserved nor on another file system (``fd`` closed and
    the refusal raised otherwise; left open on success)."""
    try:
        info = os.fstat(fd)
        if identity(info) in reserved:
            raise Refused("reserved_path")
        if not workload_files(fd):
            raise Refused("not_workload_files")
    except BaseException:
        os.close(fd)
        raise
    return info


def _check_only(fd: int, reserved: Collection[tuple[int, int]]) -> os.stat_result:
    """``_checked`` on a duplicate of ``fd``, which stays open whatever the outcome."""
    duplicate = os.dup(fd)
    info = _checked(duplicate, reserved)
    os.close(duplicate)
    return info


def resolve(
    root: int,
    path: str | bytes,
    reserved: Collection[tuple[int, int]],
    *,
    follow_last: bool,
) -> int:
    """A new ``O_PATH`` descriptor of what ``path`` (absolute) names in the tree whose root is the
    descriptor ``root``, resolved as the module docstring says. Raises ``Missing`` and
    ``Refused``; any other failure is an ``OSError``."""
    pending = components(os.fsencode(path))
    stack = [os.dup(root)]
    links = 0
    final: int | None = None
    try:
        _check_only(stack[0], reserved)
        while pending:
            part = pending.pop(0)
            if part == b"..":
                if len(stack) > 1:
                    os.close(stack.pop())
                continue
            last = not pending
            try:
                fd = open_child(stack[-1], part)
            except OSError as exc:
                if exc.errno in _NOT_FOUND:
                    raise Missing(part) from None
                raise
            info = _checked(fd, reserved)
            if stat.S_ISLNK(info.st_mode) and (follow_last or not last):
                links += 1
                try:
                    if links > MAX_LINKS:
                        raise Refused("link_loop")
                    target = os.readlink(b"", dir_fd=fd)
                finally:
                    os.close(fd)
                if target.startswith(b"/"):
                    while len(stack) > 1:
                        os.close(stack.pop())
                pending[:0] = [p for p in target.split(b"/") if p not in (b"", b".")]
                continue
            if last:
                final = fd
                break
            if not stat.S_ISDIR(info.st_mode):
                os.close(fd)
                raise Missing(part)
            stack.append(fd)
        if final is None:
            final = os.dup(stack[-1])
        return final
    finally:
        for fd in stack:
            os.close(fd)


def reopen(fd: int, flags: int) -> int:
    """The inode ``fd`` (``O_PATH``) refers to, opened with ``flags``: through this process's own
    ``/proc/self/fd`` entry, not a lookup in the tree."""
    return os.open(f"/proc/self/fd/{fd}", flags | os.O_CLOEXEC)


# id maps ------------------------------------------------------------------------------------------


class IdMap:
    """``inside:outside:count`` (one range, as ``/proc/<pid>/uid_map`` holds it for the workload)."""

    def __init__(self, text: str):
        inside, outside, count = (int(value) for value in text.split(":"))
        if inside < 0 or outside < 0 or count <= 0:
            raise ValueError(f"an id map {text!r}")
        self.inside, self.outside, self.count = inside, outside, count

    def host(self, inside_id: int) -> int:
        if not self.inside <= inside_id < self.inside + self.count:
            raise ValueError(f"id {inside_id} is outside the map")
        return self.outside + inside_id - self.inside

    def inside_id(self, host_id: int) -> int:
        if self.outside <= host_id < self.outside + self.count:
            return self.inside + host_id - self.outside
        return OVERFLOW_ID


# reads ------------------------------------------------------------------------------------------


class _Exact:
    """Exactly ``size`` bytes of a regular file opened for reading (a short read raises)."""

    def __init__(self, fd: int, size: int):
        self.fd, self.left = fd, size

    def read(self, size: int = -1) -> bytes:
        want = self.left if size is None or size < 0 else min(size, self.left)
        pieces, got = [], 0
        while got < want:
            _step("data", want - got)
            data = os.read(self.fd, min(want - got, CHUNK))
            if not data:
                raise OSError(5, "the file shrank while it was read")
            pieces.append(data)
            got += len(data)
        self.left -= got
        return b"".join(pieces)


class _TreeFull(Exception):
    """The walk reached its budget (more members, or more names, than sandboxd's reader takes):
    it ends, and the read is refused."""


class Reader:
    """A read's tar stream (``one`` or ``tree``)."""

    def __init__(
        self,
        out: BinaryIO,
        reserved: Collection[tuple[int, int]],
        uid_map: IdMap,
        gid_map: IdMap,
    ):
        self.reserved = reserved
        self.uid_map, self.gid_map = uid_map, gid_map
        self.tar = tarfile.open(
            fileobj=out,
            mode="w|",
            format=tarfile.PAX_FORMAT,
            encoding="utf-8",
            errors="surrogateescape",
        )
        self.members = 0
        # Names listed and still waiting in their listing (they count toward the cap).
        self.pending = 0
        self.first_names: dict[tuple[int, int], str] = {}

    def close(self) -> None:
        self.tar.close()

    def _info(self, name: bytes, info: os.stat_result) -> tarfile.TarInfo:
        member = tarfile.TarInfo(os.fsdecode(name))
        member.mode = info.st_mode & 0o7777
        member.mtime = int(info.st_mtime)
        member.uid = self.uid_map.inside_id(info.st_uid)
        member.gid = self.gid_map.inside_id(info.st_gid)
        member.uname = member.gname = ""
        return member

    def _count(self) -> None:
        self.members += 1
        if self.members > TREE_MAX_MEMBERS + 1:
            raise _TreeFull()

    def entry(self, fd: int, name: bytes, info: os.stat_result) -> None:
        """One non-directory member (``fd``: its ``O_PATH`` descriptor)."""
        member = self._info(name, info)
        mode = info.st_mode
        if stat.S_ISSOCK(mode):
            return
        self._count()
        if stat.S_ISREG(mode):
            key = identity(info)
            if info.st_nlink > 1 and key in self.first_names:
                member.type = tarfile.LNKTYPE
                member.linkname = self.first_names[key]
                self.tar.addfile(member)
                return
            if info.st_nlink > 1 and len(self.first_names) <= TREE_MAX_MEMBERS:
                self.first_names[key] = member.name
            member.size = info.st_size
            data = reopen(fd, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
            try:
                self.tar.addfile(member, _Exact(data, info.st_size))
            finally:
                os.close(data)
            return
        if stat.S_ISLNK(mode):
            member.type = tarfile.SYMTYPE
            member.linkname = os.fsdecode(os.readlink(b"", dir_fd=fd))
        elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
            member.type = tarfile.CHRTYPE if stat.S_ISCHR(mode) else tarfile.BLKTYPE
            member.devmajor = os.major(info.st_rdev)
            member.devminor = os.minor(info.st_rdev)
        elif stat.S_ISFIFO(mode):
            member.type = tarfile.FIFOTYPE
        else:
            return
        self.tar.addfile(member)

    def directory(self, name: bytes, info: os.stat_result) -> None:
        member = self._info(name, info)
        member.type = tarfile.DIRTYPE
        self._count()
        self.tar.addfile(member)

    def tree(self, top: int, name: bytes, logical: bytes) -> None:
        """The directory ``top`` (``O_PATH``, its own status checked) and everything below it,
        never following a link; ``logical``: its path in the container, for ``/.openshell``.
        """
        self.directory(name, os.fstat(top))
        stack = [(os.dup(top), name, logical, self._children(top))]
        try:
            while stack:
                fd, base, path, children = stack[-1]
                if not children:
                    os.close(fd)
                    stack.pop()
                    continue
                child = children.pop()
                self.pending -= 1
                _step("entry", child)
                child_name = base + b"/" + child
                child_path = path.rstrip(b"/") + b"/" + child
                if child_path == RESERVED_PATH:
                    continue
                try:
                    child_fd = open_child(fd, child)
                except FileNotFoundError:
                    continue  # gone since the listing
                try:
                    info = os.fstat(child_fd)
                    if identity(info) in self.reserved:
                        continue
                    ours = workload_files(child_fd)
                    if stat.S_ISDIR(info.st_mode):
                        self.directory(child_name, info)
                        if ours:
                            stack.append(
                                (
                                    os.dup(child_fd),
                                    child_name,
                                    child_path,
                                    self._children(child_fd),
                                )
                            )
                    elif ours:
                        self.entry(child_fd, child_name, info)
                finally:
                    os.close(child_fd)
        finally:
            for fd, *_rest in stack:
                os.close(fd)

    def _children(self, fd: int) -> list[bytes]:
        """The directory's names, sorted last first (taken from the end), at most as many as
        the member cap still admits beside the members written and the names already listed
        (``pending``). A listing with names left over at that budget ends the walk
        (``_TreeFull``): the tree is refused, never served short.
        """
        listing = reopen(fd, os.O_RDONLY | os.O_DIRECTORY)
        try:
            names = []
            budget = TREE_MAX_MEMBERS + 2 - self.members - self.pending
            with os.scandir(listing) as entries:
                for entry in entries:
                    if len(names) >= budget:
                        raise _TreeFull()
                    names.append(os.fsencode(entry.name))
        finally:
            os.close(listing)
        self.pending += len(names)
        return sorted(names, reverse=True)


def read(
    op: str,
    root: int,
    reserved: Collection[tuple[int, int]],
    uid_map: IdMap,
    gid_map: IdMap,
    path: bytes,
    out: BinaryIO,
    err: TextIO,
) -> int:
    """A ``one`` or ``tree`` read of ``path``; the exit status."""
    try:
        fd = resolve(root, path, reserved, follow_last=True)
    except Missing:
        print(MISSING, file=err)
        return MISSING_RC
    try:
        info = os.fstat(fd)
        if op == "one" and stat.S_ISDIR(info.st_mode):
            print(f"{DIRECTORY} {info.st_mode:x}", file=err)
            return DIRECTORY_RC
        name = b"." if path == b"/" else posixpath.basename(path)
        reader = Reader(out, reserved, uid_map, gid_map)
        try:
            if stat.S_ISDIR(info.st_mode):
                reader.tree(fd, name, path)
            else:
                reader.entry(fd, name, info)
        except _TreeFull:
            print(f"{LIMIT} entries", file=err)
            return LIMIT_RC
        reader.close()
    finally:
        os.close(fd)
    return 0


# puts -------------------------------------------------------------------------------------------


class Writer:
    """A put's members beneath the destination directory ``destination`` (``O_PATH``)."""

    def __init__(
        self,
        destination: int,
        reserved: Collection[tuple[int, int]],
        owner: tuple[int, int],
    ):
        self.destination = destination
        self.reserved = reserved
        self.uid, self.gid = owner

    def _give(self, fd: int, mode: int) -> None:
        """The mapped owner, then ``mode`` (a chown clears set-id bits), on an open inode."""
        os.fchown(fd, self.uid, self.gid)
        os.fchmod(fd, mode & 0o7777)

    def destination_mode(self, mode: int) -> None:
        """A ``.`` member's ``mode`` on the destination directory itself, through its own
        descriptor (opened again from the held ``O_PATH`` one; never a path)."""
        opened = reopen(self.destination, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fchmod(opened, mode & 0o7777)
        finally:
            os.close(opened)

    def _directory(self, parent: int, name: bytes, mode: int | None) -> int:
        """``name`` in ``parent`` as a directory, made when missing (``mode``, or 0o755 for a
        member's implicit parent) and given the mapped owner; its ``O_PATH`` descriptor. An
        existing link refuses the put; an existing non-directory fails it."""
        made = False
        try:
            fd = open_child(parent, name)
        except FileNotFoundError:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
                made = True
            except FileExistsError:
                pass
            _step("made", name)
            fd = open_child(parent, name)
        info = _checked(fd, self.reserved)
        if stat.S_ISLNK(info.st_mode):
            os.close(fd)
            raise Refused("link_in_path")
        if not stat.S_ISDIR(info.st_mode):
            os.close(fd)
            raise PutFailed(
                f"{os.fsdecode(name)!r} is not a directory: a non-directory is not replaced"
            )
        if made:
            try:
                opened = reopen(fd, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    if self._as_made(opened, info):
                        self._give(opened, 0o755 if mode is None else mode)
                finally:
                    os.close(opened)
            except BaseException:
                os.close(fd)
                raise
        return fd

    @staticmethod
    def _as_made(opened: int, info: os.stat_result) -> bool:
        """Whether the directory opened again at the name is the one ``mkdirat`` made: this
        process's (host root's), 0700 and empty, which no workload process can make. Another
        (moved there meanwhile) is treated as existing: no owner or mode is given."""
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return False
        with os.scandir(opened) as entries:
            return next(iter(entries), None) is None

    def parent(self, parts: Sequence[bytes]) -> int:
        """The directory a member's path ``parts`` (its last part excluded) names, walked and made
        from the destination one component at a time; a new ``O_PATH`` descriptor."""
        current = os.dup(self.destination)
        try:
            for part in parts:
                fd = self._directory(current, part, None)
                os.close(current)
                current = fd
        except BaseException:
            os.close(current)
            raise
        return current

    def _existing(self, parent: int, name: bytes) -> os.stat_result | None:
        """What ``name`` in ``parent`` is now (checked), or None."""
        try:
            fd = open_child(parent, name)
        except FileNotFoundError:
            return None
        info = _checked(fd, self.reserved)
        os.close(fd)
        return info

    def _replaceable(self, parent: int, name: bytes) -> None:
        """A non-directory may take ``name``'s place: not a directory, not reserved."""
        info = self._existing(parent, name)
        if info is not None and stat.S_ISDIR(info.st_mode):
            raise PutFailed(
                f"{os.fsdecode(name)!r} is a directory: it is not replaced by a non-directory"
            )

    @staticmethod
    def _temporary() -> bytes:
        return (PUT_TEMPORARY_PREFIX + secrets.token_hex(16)).encode("ascii")

    def _place(self, parent: int, temporary: bytes, name: bytes, made) -> None:
        """Rename ``temporary`` onto ``name``; on failure the temporary name is removed while it
        is still the inode ``made`` (its identity)."""
        try:
            self._replaceable(parent, name)
            os.rename(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        except BaseException:
            self._place_failed(parent, temporary, made)
            raise

    def file(
        self, parent: int, name: bytes, data, size: int, mode: int, mtime: float
    ) -> None:
        """A regular file of ``size`` bytes read from ``data`` (O_TMPFILE, link, rename)."""
        self._replaceable(parent, name)
        fd = os.open(
            ".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC, 0o600, dir_fd=parent
        )
        try:
            left = size
            while left:
                _step("data", left)
                chunk = data.read(min(left, CHUNK))
                if not chunk:
                    raise PutFailed("the member's data ended early")
                view = memoryview(chunk)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                left -= len(chunk)
            self._give(fd, mode)
            stamp = int(mtime * 1_000_000_000)
            os.utime(fd, ns=(stamp, stamp))
            self._link(fd, parent, name, identity(os.fstat(fd)))
        finally:
            os.close(fd)

    def _link(self, fd: int, parent: int, name: bytes, made) -> None:
        """The inode ``fd`` (its identity ``made``) named ``name`` in ``parent``: linked straight
        onto the name when it is free, else linked under a temporary name and renamed onto it.
        """
        if self._existing(parent, name) is None:
            _step("link", name)
            try:
                os.link(f"/proc/self/fd/{fd}", name, dst_dir_fd=parent)
                _step("linked", name)
                return
            except FileExistsError:
                pass  # made meanwhile: replaced as any existing name
        self._replaceable(parent, name)
        temporary = self._temporary()
        _step("link", temporary)
        os.link(f"/proc/self/fd/{fd}", temporary, dst_dir_fd=parent)
        _step("rename", temporary)
        self._place(parent, temporary, name, made)

    def symlink(self, parent: int, name: bytes, target: bytes, mtime: float) -> None:
        """A symbolic link member: made under a temporary name, opened again without following
        it and required to be the link just made (this process's, with ``target``), given the
        mapped ids and its time through that descriptor, then renamed onto ``name``."""
        self._replaceable(parent, name)
        temporary = self._temporary()
        os.symlink(target, temporary, dir_fd=parent)
        _step("symlinked", temporary)
        try:
            fd = open_child(parent, temporary)
        except FileNotFoundError:
            raise PutFailed("the link member's temporary name was removed") from None
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISLNK(info.st_mode)
                or info.st_uid != os.geteuid()
                or os.readlink(b"", dir_fd=fd) != target
            ):
                raise PutFailed("the link member's temporary name was replaced")
            made = identity(info)
            try:
                chown_link(fd, self.uid, self.gid)
                stamp_link(fd, int(mtime * 1_000_000_000))
            except BaseException:
                self._place_failed(parent, temporary, made)
                raise
        finally:
            os.close(fd)
        self._place(parent, temporary, name, made)

    @staticmethod
    def _place_failed(parent: int, temporary: bytes, made) -> None:
        """The temporary name removed while it is still the inode ``made``."""
        try:
            now = os.stat(temporary, dir_fd=parent, follow_symlinks=False)
            if identity(now) == made:
                os.unlink(temporary, dir_fd=parent)
        except OSError:
            pass

    def hard_link(self, parent: int, name: bytes, source: bytes) -> None:
        """``name`` as another name of the regular file ``source`` (beneath the destination)."""
        parts = components(source)
        if not parts or b".." in parts:
            raise PutFailed("a hard link's source leaves the destination")
        fd = os.dup(self.destination)
        try:
            for index, part in enumerate(parts):
                try:
                    child = open_child(fd, part)
                except (FileNotFoundError, NotADirectoryError):
                    raise PutFailed("a hard link's source does not exist") from None
                os.close(fd)
                fd = child
                if index < len(parts) - 1:
                    info = _check_only(fd, self.reserved)
                    if stat.S_ISLNK(info.st_mode):
                        raise Refused("link_in_path")
        except BaseException:
            os.close(fd)
            raise
        try:
            info = _check_only(fd, self.reserved)
            if stat.S_ISLNK(info.st_mode):
                raise Refused("link_in_path")
            if not stat.S_ISREG(info.st_mode):
                raise PutFailed("a hard link's source is not a regular file")
            self._replaceable(parent, name)
            self._link(fd, parent, name, identity(info))
        finally:
            os.close(fd)


def _member_parts(name: str) -> list[bytes]:
    raw = os.fsencode(name)
    parts = components(raw)
    if raw.startswith(b"/") or b".." in parts or b"\0" in raw:
        raise PutFailed(f"member {name!r} leaves the destination")
    return parts


def put_file(writer: Writer, path: bytes, stream: BinaryIO) -> None:
    """``PUT /files``: the one regular member of ``stream``, named as ``path``'s last part."""
    name = posixpath.basename(path)
    tar = tarfile.open(
        fileobj=stream, mode="r|", encoding="utf-8", errors="surrogateescape"
    )
    member = tar.next()
    if member is None or not member.isreg() or os.fsencode(member.name) != name:
        raise PutFailed("the upload is not one regular file of that name")
    _step("member", member.name)
    writer.file(
        writer.destination,
        name,
        tar.extractfile(member),
        member.size,
        member.mode,
        member.mtime,
    )


def put_tar(writer: Writer, archive: BinaryIO) -> None:
    """``PUT /tar``: every member of the checked plain tar, in order."""
    tar = tarfile.open(
        fileobj=archive, mode="r:", encoding="utf-8", errors="surrogateescape"
    )
    while True:
        member = tar.next()
        if member is None:
            return
        tar.members.clear()
        _step("member", member.name)
        parts = _member_parts(member.name)
        if not parts:
            if member.isdir():
                # the ``.`` directory: the destination takes its mode (its owner is kept)
                writer.destination_mode(member.mode)
                continue
            raise PutFailed("a non-directory member names the destination itself")
        if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
            raise PutFailed(f"member {member.name!r} is not a file, directory or link")
        parent = writer.parent(parts[:-1])
        try:
            name = parts[-1]
            if member.isdir():
                os.close(writer._directory(parent, name, member.mode))
            elif member.issym():
                writer.symlink(parent, name, os.fsencode(member.linkname), member.mtime)
            elif member.islnk():
                writer.hard_link(parent, name, os.fsencode(member.linkname))
            else:
                writer.file(
                    parent,
                    name,
                    tar.extractfile(member),
                    member.size,
                    member.mode,
                    member.mtime,
                )
        finally:
            os.close(parent)


def put(
    op: str,
    root: int,
    reserved: Collection[tuple[int, int]],
    owner: tuple[int, int],
    path: bytes,
    stream: BinaryIO,
) -> None:
    """``put-file`` or ``put-tar`` into the directory ``path`` names (``put-file``: its
    parent)."""
    directory = posixpath.dirname(path) if op == "put-file" else path
    try:
        destination = resolve(root, directory or b"/", reserved, follow_last=True)
    except Missing:
        raise PutFailed("the destination directory does not exist") from None
    try:
        if not stat.S_ISDIR(os.fstat(destination).st_mode):
            raise PutFailed("the destination is not a directory")
        writer = Writer(destination, reserved, owner)
        if op == "put-file":
            put_file(writer, path, stream)
        else:
            put_tar(writer, stream)
    finally:
        os.close(destination)


# the helper ---------------------------------------------------------------------------------------


def _pair(text: str) -> tuple[int, int]:
    first, second = text.split(":")
    return int(first), int(second)


def helper_command(
    roots: Sequence[str],
    op: str,
    root_fd: int,
    root_identity: tuple[int, int],
    reserved_fd: int,
    reserved: Sequence[tuple[int, int]],
    uid_map: str,
    gid_map: str,
    owner: tuple[int, int],
    path: str,
    input_fd: int | None = None,
) -> list[str]:
    """The helper's argv (an isolated interpreter: no environment, user site or cwd)."""
    if op not in OPS or (input_fd is not None) != (op == "put-tar"):
        raise ValueError(f"no copier op {op!r} with that input")
    argv = [
        sys.executable,
        "-I",
        "-B",
        "-c",
        BOOT,
        ":".join(roots),
        op,
        str(root_fd),
        "%d:%d" % root_identity,
        str(reserved_fd),
        ",".join("%d:%d" % item for item in reserved),
        uid_map,
        gid_map,
        "%d:%d" % owner,
        path,
    ]
    if input_fd is not None:
        argv.append(str(input_fd))
    return argv


def main(
    argv: Sequence[str],
    *,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    err = stderr or sys.stderr
    try:
        op, root_text, root_id, reserved_text, ids_text = argv[:5]
        uid_text, gid_text, owner_text, path_text = argv[5:9]
        rest = list(argv[9:])
        if op not in OPS or len(rest) != (1 if op == "put-tar" else 0):
            raise ValueError("unknown op or arguments")
        root, reserved_fd = int(root_text), int(reserved_text)
        reserved = frozenset(_pair(item) for item in ids_text.split(","))
        uid_map, gid_map = IdMap(uid_text), IdMap(gid_text)
        owner = _pair(owner_text)
        path = os.fsencode(path_text)
        if not path.startswith(b"/"):
            raise ValueError("the path is not absolute")
        root_info, reserved_info = os.fstat(root), os.fstat(reserved_fd)
        if (
            identity(root_info) != _pair(root_id)
            or not stat.S_ISDIR(root_info.st_mode)
            or identity(reserved_info) not in reserved
        ):
            raise ValueError("the held descriptors are not the sandbox's")
    except (ValueError, OSError) as exc:
        print(f"rootcopy: {exc}", file=err)
        return FAILED_RC
    try:
        if op in READ_OPS:
            out = stdout or sys.stdout.buffer
            status = read(op, root, reserved, uid_map, gid_map, path, out, err)
            out.flush()
            return status
        host_owner = (uid_map.host(owner[0]), gid_map.host(owner[1]))
        if op == "put-file":
            stream = stdin or sys.stdin.buffer
        else:
            stream = os.fdopen(int(rest[0]), "rb", closefd=False)
            stream.seek(0)
        put(op, root, reserved, host_owner, path, stream)
        return 0
    except Refused as exc:
        print(f"{REFUSED} {exc.reason}", file=err)
        return REFUSED_RC
    except Missing:
        print("rootcopy: no such file or directory", file=err)
        return FAILED_RC
    except (PutFailed, ValueError, tarfile.TarError) as exc:
        print(f"rootcopy: {exc}", file=err)
        return FAILED_RC
    except OSError as exc:
        print(f"rootcopy: {exc.strerror or exc}", file=err)
        return FAILED_RC

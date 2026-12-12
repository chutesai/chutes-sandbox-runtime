"""A runc slot's refused put leaves no file behind.

``PUT /files`` into a runc slot is ``podman cp -``, whose copier (buildah's, in the container's mount
namespace, as host root) creates the member's file as host uid 0 with mode 0600, writes its data,
and only then sets the member's owner (the container's root, the slot's mapped uid). A copy that
meets the slot's quota part way (``payload_too_large``, the kernel holds the copy to the quota) or
is killed returns with that partial file in place, unreadable by the container's root (its owner is
not mapped in the container).

``remove_copier_leftover`` removes it from the host side, inside the container's own view: from the
container's main process's root (``/proc/<pid>/root``, opened only while a pidfd holds that process
and it is in the slot's container cgroup, and never when that root is the TD's own ``/``), the put's
directory is resolved with ``openat2`` and ``RESOLVE_IN_ROOT`` (no symlink or ``..`` leaves the
container's root; magic links refused), and the name in it is unlinked only when it is a regular
file owned by host uid 0. No workload process can
make such a file: the container's ids map to the slot's range, where host uid 0 is unmapped; the
copier's file is the one file of that owner the put can leave. A completed copy has its member's
owner, so this never removes a put that landed.

``apply_directory_mode`` serves a runc slot's ``PUT /tar`` of an empty directory's archive (its only
member the ``.`` directory), which has nothing to copy: the destination directory, resolved from the
same held root in the same way, takes the member's mode through its own descriptor (``fchmod``).
"""

from __future__ import annotations

import ctypes
import os
import stat
from pathlib import Path

from .proctree import in_container_cgroup

SYS_OPENAT2 = 437
RESOLVE_NO_MAGICLINKS = 0x02
RESOLVE_NO_SYMLINKS = 0x04
RESOLVE_BENEATH = 0x08
RESOLVE_IN_ROOT = 0x10
HOST_ROOT_UID = 0
# The TD's own root directory: a main process whose root is this is never the container's.
TD_ROOT = Path("/")


class _OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


def openat2(dirfd: int, path: str, flags: int, resolve: int) -> int:
    """``openat2(2)``: a new descriptor for ``path`` resolved from ``dirfd`` under ``resolve``."""
    how = _OpenHow(flags, 0, resolve)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    fd = libc.syscall(
        ctypes.c_long(SYS_OPENAT2),
        ctypes.c_int(dirfd),
        ctypes.c_char_p(os.fsencode(path)),
        ctypes.byref(how),
        ctypes.c_size_t(ctypes.sizeof(how)),
    )
    if fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), path)
    return int(fd)


def remove_leftover_in_root(root: int, directory: str, name: str) -> str:
    """In the tree whose root is the descriptor ``root``: unlink ``directory``/``name`` when it is
    a regular file owned by host uid 0. ``removed``, ``absent`` (no such file or directory),
    ``kept`` (another owner or type: a completed copy, or not the copier's) or ``unreachable``
    (the directory does not resolve inside the root)."""
    if not name or "/" in name or name in (".", ".."):
        return "kept"
    relative = directory.lstrip("/") or "."
    try:
        parent = openat2(
            root,
            relative,
            os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC,
            RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
        )
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unreachable"
    try:
        try:
            found = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return "absent"
        if not stat.S_ISREG(found.st_mode) or found.st_uid != HOST_ROOT_UID:
            return "kept"
        try:
            os.unlink(name, dir_fd=parent)
        except FileNotFoundError:
            return "absent"
        return "removed"
    finally:
        os.close(parent)


def apply_mode_in_root(root: int, directory: str, mode: int) -> str:
    """In the tree whose root is the descriptor ``root``: ``directory`` given ``mode & 0o7777``
    through its own descriptor. ``applied``, ``absent`` (no such directory: missing, or not a
    directory), ``unreachable`` (it does not resolve inside the root) or ``refused`` (the mode
    could not be set: a read-only mount)."""
    relative = directory.lstrip("/") or "."
    try:
        fd = openat2(
            root,
            relative,
            os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
            RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
        )
    except (FileNotFoundError, NotADirectoryError):
        return "absent"
    except OSError:
        return "unreachable"
    try:
        os.fchmod(fd, mode & 0o7777)
    except OSError:
        return "refused"
    finally:
        os.close(fd)
    return "applied"


def apply_directory_mode(
    main_pid: int | None,
    cgroup: str,
    directory: str,
    mode: int,
    *,
    proc_root: Path = Path("/proc"),
    pidfd_open=os.pidfd_open,
    pidfd_alive=None,
) -> str:
    """The module docstring: ``mode`` on the directory ``directory`` in the container whose main
    process is ``main_pid`` (its cgroup under ``cgroup``), as ``apply_mode_in_root`` answers;
    ``unreachable`` when the process is unknown, gone, or not the container's."""
    return _in_container_root(
        main_pid,
        cgroup,
        lambda root: apply_mode_in_root(root, directory, mode),
        proc_root=proc_root,
        pidfd_open=pidfd_open,
        pidfd_alive=pidfd_alive,
    )


def remove_copier_leftover(
    main_pid: int | None,
    cgroup: str,
    directory: str,
    name: str,
    *,
    proc_root: Path = Path("/proc"),
    pidfd_open=os.pidfd_open,
    pidfd_alive=None,
) -> str:
    """The module docstring: the copier's leftover ``directory``/``name`` in the container whose
    main process is ``main_pid`` (its cgroup under ``cgroup``). ``unreachable`` when the process is
    unknown, gone, or not the container's."""
    return _in_container_root(
        main_pid,
        cgroup,
        lambda root: remove_leftover_in_root(root, directory, name),
        proc_root=proc_root,
        pidfd_open=pidfd_open,
        pidfd_alive=pidfd_alive,
    )


def _in_container_root(
    main_pid: int | None,
    cgroup: str,
    act,
    *,
    proc_root: Path,
    pidfd_open,
    pidfd_alive,
) -> str:
    """``act(root)`` on the root directory of the container whose main process is ``main_pid``,
    opened only while a pidfd holds that process and it is in the container's cgroup under
    ``cgroup``; ``unreachable`` when the process is unknown, gone, or not the container's, or
    when its root is the TD's own ``/`` (a TD process in a leaf of the slot's cgroup other than
    ``pull`` and ``helpers``, such as podman's ``conmon``)."""
    if main_pid is None:
        return "unreachable"
    try:
        handle = pidfd_open(main_pid)
    except OSError:
        return "unreachable"
    try:
        if not in_container_cgroup(main_pid, cgroup, proc_root):
            return "unreachable"
        try:
            root = os.open(
                proc_root / str(main_pid) / "root",
                os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC,
            )
        except OSError:
            return "unreachable"
        try:
            # still the process the pidfd holds (its root was not opened for a reused pid)
            alive = pidfd_alive or _pidfd_alive
            if not alive(handle):
                return "unreachable"
            # never the TD's own root (a TD process in another leaf of the slot's cgroup)
            info, td = os.fstat(root), os.stat(TD_ROOT)
            if (info.st_dev, info.st_ino) == (td.st_dev, td.st_ino):
                return "unreachable"
            return act(root)
        finally:
            os.close(root)
    finally:
        os.close(handle)


def _pidfd_alive(handle: int) -> bool:
    import signal

    try:
        signal.pidfd_send_signal(handle, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return False
    return True

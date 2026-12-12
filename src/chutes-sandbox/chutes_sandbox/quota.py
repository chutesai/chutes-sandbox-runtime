"""ext4 project quotas on the encrypted scratch, by system call.

A shared member's scratch is made with ``-O project,quota -E quotatype=prjquota`` and mounted
``prjquota`` (``chutes-scratch-setup``), so the kernel enforces project quotas from the mount on.
The agent tags a directory with a project id and the inherit flag (``FS_IOC_FSSETXATTR``; every
file and directory made under it takes the id), sets the project's hard block limit and, for a
slot's store, its hard inode limit (``quotactl(Q_SETQUOTA, PRJQUOTA)``) and
reads them back (``FS_IOC_FSGETXATTR``, ``Q_GETQUOTA``). No ``quota`` or ``chattr`` program is
needed on the image: these are the calls those tools make (``quota -P`` reads the same
``Q_GETQUOTA``).

A process with ``CAP_SYS_RESOURCE`` is not held to a hard limit (``ignore_hardlimit`` in
``fs/quota/dquot.c``). Writes through overlayfs run with the mounter's credentials with that
capability lowered (``ovl_fill_super``), so a container's writes are charged and limited;
podman's own direct writes into a store (``podman pull``'s layer extraction, ``podman create``'s
chowned copy of an image in a slot's store under the per-slot-copy fallback) are limited only
when podman runs without it (``chutes_sandboxd.podman.Podman``'s ``bounding_drop``): the member
image store's podman and a shared slot's ``podman create`` run so (``Host.member_store_podman``,
``Host.slot_copy_podman``). Every other
podman of a slot keeps it (``Host.podman``, and sandboxd's): its ``rm``, ``container exists`` and
``inspect`` write podman's state DB and c/storage's JSON in the slot's store through new files,
which a workload that filled its slot's limits would otherwise refuse them.

The same rule holds for the inode limit (``dquot_add_inodes`` checks ``ignore_hardlimit`` as
``dquot_add_space`` does): a container's file creation through overlayfs runs without
``CAP_SYS_RESOURCE`` and is refused EDQUOT at its slot's inode limit, on a member of either
lower-layer mode, and so is a per-slot copy of an image with more files than the slot's class
allows on a ``per_slot_copy`` member (its ``podman create`` fails, the start ``slot_unavailable``
with reason ``image_too_many_files``: ``member.copy_refusal``).

Tests replace the ``ioctl`` and ``quotactl`` callables; the kernel behaviour itself (ENOSPC or
EDQUOT at the limit, one project's fill leaving another's room) is a live check.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

# struct fsxattr (include/uapi/linux/fs.h): fsx_xflags, fsx_extsize, fsx_nextents, fsx_projid,
# fsx_cowextsize, fsx_pad[8]: 28 bytes.
FSXATTR = struct.Struct("=IIIII8s")
FS_IOC_FSGETXATTR = 0x801C581F  # _IOR('X', 31, struct fsxattr)
FS_IOC_FSSETXATTR = 0x401C5820  # _IOW('X', 32, struct fsxattr)
FS_XFLAG_PROJINHERIT = 0x00000200
# quotactl(2): QCMD(cmd, type) = (cmd << 8) | type; struct if_dqblk is eight __u64 and a __u32,
# 72 bytes with its tail padding. Block limits are in 1024-byte units (QIF_DQBLKSIZE), curspace
# in bytes.
Q_GETQUOTA = 0x800007
Q_SETQUOTA = 0x800008
PRJQUOTA = 2
IF_DQBLK = struct.Struct("=QQQQQQQQI4x")
QIF_BLIMITS = 1
QIF_ILIMITS = 4
QIF_LIMITS = QIF_BLIMITS | QIF_ILIMITS
QIF_DQBLKSIZE = 1024
# ext4 project ids are 32-bit; 0 is the untagged default.
PROJECT_ID_MAX = 0xFFFFFFFF


def qcmd(command: int, quota_type: int) -> int:
    return (command << 8) | (quota_type & 0x00FF)


@dataclass(frozen=True)
class QuotaUsage:
    """One project's quota as the kernel reports it."""

    hard_bytes: int  # 0: no block limit
    used_bytes: int
    used_inodes: int
    hard_inodes: int = 0  # 0: no inode limit


def _libc_quotactl(command: int, special: bytes, quota_id: int, address: int) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    function = libc.quotactl
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p)
    function.restype = ctypes.c_int
    result = function(command, special, quota_id, address)
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def _project_id_ok(project_id: int) -> None:
    if type(project_id) is not int or not 0 < project_id <= PROJECT_ID_MAX:
        raise ValueError(f"project id {project_id!r} is not 1..{PROJECT_ID_MAX}")


class Ext4ProjectQuota:
    """ext4 project quotas through ``FS_IOC_FS[GS]ETXATTR`` and ``quotactl(2)``."""

    def __init__(
        self,
        *,
        ioctl: Callable = fcntl.ioctl,
        quotactl: Callable[[int, bytes, int, int], int] = _libc_quotactl,
    ):
        self._ioctl = ioctl
        self._quotactl = quotactl

    # directories ----------------------------------------------------------------------------

    def _getxattr(self, fd: int) -> list:
        buffer = bytearray(FSXATTR.size)
        self._ioctl(fd, FS_IOC_FSGETXATTR, buffer, True)
        return list(FSXATTR.unpack(bytes(buffer)))

    def set_project(self, path: Path, project_id: int) -> None:
        """Give the directory ``path`` the project id and the inherit flag (its later files and
        subdirectories take the id). Raises OSError."""
        _project_id_ok(project_id)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fields = self._getxattr(fd)
            fields[0] |= FS_XFLAG_PROJINHERIT
            fields[3] = project_id
            self._ioctl(fd, FS_IOC_FSSETXATTR, FSXATTR.pack(*fields))
        finally:
            os.close(fd)

    def project_of(self, path: Path) -> tuple[int, bool]:
        """``(project id, inherit flag)`` of the directory ``path``. Raises OSError."""
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fields = self._getxattr(fd)
        finally:
            os.close(fd)
        return fields[3], bool(fields[0] & FS_XFLAG_PROJINHERIT)

    # limits ---------------------------------------------------------------------------------

    def set_limit(
        self, device: str, project_id: int, hard_bytes: int, hard_inodes: int = 0
    ) -> None:
        """The project's hard block limit (bytes, a multiple of 1024; 0 removes the limit) and
        hard inode limit (``hard_inodes``; 0, the default, sets none), no soft limits. Raises
        OSError or ValueError."""
        _project_id_ok(project_id)
        if type(hard_bytes) is not int or hard_bytes < 0 or hard_bytes % QIF_DQBLKSIZE:
            raise ValueError(f"a block limit of {hard_bytes!r} bytes")
        if type(hard_inodes) is not int or hard_inodes < 0:
            raise ValueError(f"an inode limit of {hard_inodes!r}")
        block = ctypes.create_string_buffer(
            IF_DQBLK.pack(
                hard_bytes // QIF_DQBLKSIZE, 0, 0, hard_inodes, 0, 0, 0, 0, QIF_LIMITS
            ),
            IF_DQBLK.size,
        )
        self._quotactl(
            qcmd(Q_SETQUOTA, PRJQUOTA),
            os.fsencode(device),
            project_id,
            ctypes.addressof(block),
        )

    def usage(self, device: str, project_id: int) -> QuotaUsage:
        """The project's limit and use (``Q_GETQUOTA``). Raises OSError."""
        _project_id_ok(project_id)
        block = ctypes.create_string_buffer(IF_DQBLK.size)
        self._quotactl(
            qcmd(Q_GETQUOTA, PRJQUOTA),
            os.fsencode(device),
            project_id,
            ctypes.addressof(block),
        )
        hard, _soft, space, ihard, _isoft, inodes, _btime, _itime, _valid = (
            IF_DQBLK.unpack(block.raw)
        )
        return QuotaUsage(
            hard_bytes=hard * QIF_DQBLKSIZE,
            used_bytes=space,
            used_inodes=inodes,
            hard_inodes=ihard,
        )


def quota_exhausted(error: BaseException | str) -> bool:
    """Whether an error (an OSError, or a tool's message) is the quota or the filesystem being
    full: EDQUOT or ENOSPC."""
    if isinstance(error, OSError):
        return error.errno in (errno.EDQUOT, errno.ENOSPC)
    text = str(error).lower()
    return "quota exceeded" in text or "no space left on device" in text

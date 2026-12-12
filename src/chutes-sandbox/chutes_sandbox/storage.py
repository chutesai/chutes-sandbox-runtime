"""The sandbox's podman store, by the storage mode the API chose (SL-07).

``tmpfs``: a tmpfs of ``tmpfs_bytes`` (mode 0700) at ``/run/chutes-sandbox/<id>/storage`` holds
podman's root, runroot and tmpdir, so the image and the writable layer live in TD memory.
``scratch``: the root is ``/var/lib/containers/sbx/<id>`` on the encrypted scratch volume the base
image mounts at ``/var/lib/containers`` (``/dev/mapper/chutes-scratch``, a fresh filesystem each
boot: ``sbx`` is created here, root 0700, once that mount is confirmed); runroot and tmpdir stay
on ``/run``. The mount is read back before the ack. No ``--rootfs``, ``verified_lower``,
composefs or fs-verity.

Each image pull stages its blobs in a per-spawn ``TMPDIR`` on the
sandbox's own store filesystem: ``<tmpfs mount>/staging`` in tmpfs mode,
``/var/lib/containers/sbx/<id>.staging`` (on the encrypted scratch) in scratch mode. It is made
fresh, 0700, read back before the pull as on the store's mount (else the start fails
``readback_mismatch``) and removed after the pull.

Every other podman process of the sandbox runs with ``TMPDIR`` in the sandbox's own
objects too (``chutes_sandboxd.podman.Podman.tmpdir``), never podman's default (an image-wide
``image_copy_tmp_dir`` may name a directory every slot shares). ``prepare_temp`` makes the two
directories with the store: ``<root>/tmp`` (0700; in tmpfs mode on the sandbox's tmpfs, in scratch
mode on the encrypted scratch, under a shared slot's project), which goes with the store, and
``/run/chutes-sandbox/<id>/start-tmp`` (0711, ``podman start``'s alone: the mount point podman
makes there must be reachable by the container's own root user), which goes with the sandbox's
runtime directory. Neither is ever reused: a directory left from before fails the preparation.

Session v3's ``resources.storage.scratch_total_bytes`` is the scratch
filesystem's size, ``statvfs("/var/lib/containers")`` ``f_blocks * f_frsize``, read in scratch
mode only (``scratch_total_bytes``).

On a shared member the scratch is the member's data disk
(``chutes-scratch-setup``). Before a claim the agent checks that it is at least the shape's
``scratch_min_bytes`` (``check_scratch_min``). Each slot's store is scratch mode only, at
``/var/lib/containers/sbx/<id>`` as above, tagged with ext4 project id ``1000 + index`` (inherited
by everything podman writes under it) and held to a hard block limit of its class's
``quota_bytes`` (``prepare_slot_storage``); the tag and the limit are read back
(``readback_slot_storage``, ``Q_GETQUOTA`` as ``quota -P`` reads it). ``release_slot_storage``
removes the store and requires the project to be empty again; a store it cannot empty is a
failed teardown (the index is quarantined, its limit kept). The member image store's project is
999 (``chutes_sandbox.image_store``). A slot writing past its quota gets EDQUOT or ENOSPC while a
co-tenant keeps writing (a live check).

The project quota also holds the slot to a hard inode limit, its class's
``slot_inode_limits`` value of the shape (``inode_limit``: a slot's block limit over the
scratch's 16 KiB per inode), set beside the block limit and read back with it; the member image
store's project gets its quota's share the same way. Before a claim the agent checks that the
scratch has inodes for every slot at its limit and for the image store's share
(``check_scratch_inodes``). One container creating files until its limit (measured: 6.5 million in
3 minutes) then gets EDQUOT on its own files and leaves the scratch's other inodes to its
co-tenants and to its own teardown.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any, Iterable, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import StoragePaths, storage_paths

from .errors import ReadbackMismatch, StorageFailed
from .host import Host, HostCommandError, mount_of

SCRATCH_DEVICE = "/dev/mapper/chutes-scratch"
# The ext4 project ids on the scratch. A slot's is 1000 + its index; the
# member image store's is 999.
SLOT_PROJECT_ID_BASE = 1000
IMAGE_STORE_PROJECT_ID = 999
_SIZE = re.compile(r"(?:^|,)size=(\d+)([kmg]?)(?:,|$)")
_UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}


def tmpfs_size(super_options: str) -> int | None:
    match = _SIZE.search(super_options)
    if not match:
        return None
    return int(match.group(1)) * _UNITS[match.group(2)]


async def prepare_storage(
    host: Host, sandbox_id: str, runtime: Mapping[str, Any]
) -> dict:
    storage = runtime["storage"]
    mode = storage["mode"]
    paths = storage_paths(
        sandbox_id,
        mode,
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    sandbox_dir = host.paths.sandbox_dir(sandbox_id)
    try:
        # Traverse-only for others: the egress service (a dynamic user in the
        # chutes-sbx-egress group) reaches its link socket under egress/; creds/ and storage/
        # stay root 0700.
        sandbox_dir.mkdir(mode=0o711, parents=True, exist_ok=True)
        os.chmod(sandbox_dir, 0o711)
        if mode == "tmpfs":
            paths.mountpoint.mkdir(mode=0o700, exist_ok=False)
            await host.check(
                [
                    "mount",
                    "-t",
                    "tmpfs",
                    "-o",
                    f"size={storage['tmpfs_bytes']},mode=0700,nosuid,nodev",
                    "tmpfs",
                    str(paths.mountpoint),
                ],
                "mount the sandbox tmpfs",
            )
        else:
            # chutes-scratch.service makes a fresh filesystem at /var/lib/containers on every
            # boot, so the sandbox parent (``sbx``) is created here, root 0700, and only once
            # the scratch mount is confirmed to be the encrypted device.
            parent = paths.root.parent
            mount = mount_of(parent.parent, host.paths.mountinfo)
            if mount is None or mount.source != SCRATCH_DEVICE:
                raise ReadbackMismatch(
                    f"{parent.parent} is not on {SCRATCH_DEVICE}: {mount}"
                )
            parent.mkdir(mode=0o700, parents=False, exist_ok=True)
            os.chmod(parent, 0o700)
            paths.root.mkdir(mode=0o700, parents=False, exist_ok=False)
        for directory in (paths.root, paths.runroot, paths.tmpdir):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        prepare_temp(paths)
    except (OSError, HostCommandError) as exc:
        raise StorageFailed(f"storage setup failed: {exc}") from exc
    return readback_storage(host, sandbox_id, runtime)


def readback_storage(host: Host, sandbox_id: str, runtime: Mapping[str, Any]) -> dict:
    storage = runtime["storage"]
    mode = storage["mode"]
    paths = storage_paths(
        sandbox_id,
        mode,
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    if mode == "tmpfs":
        mount = mount_of(paths.mountpoint, host.paths.mountinfo)
        if (
            mount is None
            or mount.mount_point != str(paths.mountpoint)
            or mount.fstype != "tmpfs"
            or tmpfs_size(mount.super_options) != storage["tmpfs_bytes"]
        ):
            raise ReadbackMismatch(f"the sandbox tmpfs reads back as {mount}")
    else:
        mount = mount_of(paths.root, host.paths.mountinfo)
        if mount is None or mount.source != SCRATCH_DEVICE:
            raise ReadbackMismatch(
                f"the scratch root is not on {SCRATCH_DEVICE}: {mount}"
            )
    return {
        "storage_mode": mode,
        "tmpfs_bytes": storage["tmpfs_bytes"],
        "root": str(paths.root),
        "mount_point": mount.mount_point,
        "fstype": mount.fstype,
    }


def scratch_total_bytes(host: Host) -> int:
    """The encrypted scratch filesystem's size (``f_blocks * f_frsize`` of the mount at
    ``/var/lib/containers``, the parent of the scratch root); ReadbackMismatch when it is not
    that mount or cannot be read."""
    mount_point = host.paths.scratch_root.parent
    mount = mount_of(mount_point, host.paths.mountinfo)
    if mount is None or mount.source != SCRATCH_DEVICE:
        raise ReadbackMismatch(f"{mount_point} is not on {SCRATCH_DEVICE}: {mount}")
    try:
        info = host.statvfs(mount_point)
    except OSError as exc:
        raise ReadbackMismatch(f"the scratch filesystem is unreadable: {exc}") from exc
    total = info.f_blocks * info.f_frsize
    if total < 1:
        raise ReadbackMismatch("the scratch filesystem reads back as empty")
    return total


# The mode of each podman ``TMPDIR`` directory ``prepare_temp`` makes.
TEMP_MODE = 0o700
# podman start's: searchable, never listable, by the container's own root user.
START_TEMP_MODE = 0o711


def prepare_temp(paths: StoragePaths) -> None:
    """Make the store's podman ``TMPDIR`` directories and read them back:
    ``paths.temp`` (root-only, inside the store) and, for a store containers start in,
    ``paths.start_tmp`` (0711). Each is fresh, never one left from before, a directory of this
    process's user with exactly its mode. Raises OSError (the caller's StorageFailed) or
    ReadbackMismatch."""
    wanted = [(paths.temp, TEMP_MODE)]
    if paths.start_tmp is not None:
        wanted.append((paths.start_tmp, START_TEMP_MODE))
    for directory, mode in wanted:
        directory.mkdir(mode=mode, exist_ok=False)
        os.chmod(directory, mode)
        info = os.lstat(directory)
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) != mode
            or info.st_uid != os.geteuid()
        ):
            raise ReadbackMismatch(
                f"the podman TMPDIR {directory} is not this user's directory of mode "
                f"{mode:04o}"
            )


def prepare_staging(paths: StoragePaths, mountinfo: Path) -> Path:
    """Make the pull's staging directory and read it back: a fresh directory, 0700, owned by
    this process's user, on the sandbox store's own mount (the tmpfs mount, or the encrypted
    scratch the root lies on). Raises StorageFailed or ReadbackMismatch (nothing is left).
    """
    staging = paths.staging
    try:
        staging.mkdir(mode=0o700, exist_ok=False)
        os.chmod(staging, 0o700)
        info = os.lstat(staging)
    except OSError as exc:
        raise StorageFailed(f"the pull's staging directory failed: {exc}") from exc
    mount = mount_of(staging, mountinfo)
    if paths.mode == "tmpfs":
        on_store = (
            mount is not None
            and mount.mount_point == str(paths.mountpoint)
            and mount.fstype == "tmpfs"
        )
    else:
        store = mount_of(paths.root, mountinfo)
        on_store = (
            mount is not None
            and mount.source == SCRATCH_DEVICE
            and store is not None
            and mount.mount_point == store.mount_point
        )
    private = (
        stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o700
        and info.st_uid == os.geteuid()
    )
    if not (on_store and private):
        remove_staging(paths)
        raise ReadbackMismatch(
            f"the pull's staging directory {staging} is not a private directory on the "
            f"sandbox store: {mount}"
        )
    return staging


def remove_staging(paths: StoragePaths) -> bool:
    """Remove the staging directory; True when it is gone."""
    shutil.rmtree(paths.staging, ignore_errors=True)
    return not os.path.lexists(paths.staging)


async def remove_storage(host: Host, sandbox_id: str, mode: str) -> None:
    paths = storage_paths(
        sandbox_id,
        mode,
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    if mode == "tmpfs" and paths.mountpoint is not None:
        await host.run(["umount", "--lazy", str(paths.mountpoint)], 30)
    else:
        await host.run(["rm", "-rf", "--one-file-system", "--", str(paths.root)], 120)
    # ``podman start``'s TMPDIR lies outside the store, in the sandbox's /run directory.
    if paths.start_tmp is not None:
        shutil.rmtree(paths.start_tmp, ignore_errors=True)


def storage_full(path: Path) -> bool:
    """The storage-full check for ``work_events.enospc``: no free block left for writers."""
    try:
        stat = os.statvfs(path)
    except OSError:
        return False
    return stat.f_bavail == 0


# The shared member's scratch and per-slot project quotas ----------------------------------------


def slot_project_id(index: int) -> int:
    """A shared slot's ext4 project id: ``1000 + index``."""
    if type(index) is not int or index < 0:
        raise ValueError(f"slot index {index!r} is not a non-negative integer")
    return SLOT_PROJECT_ID_BASE + index


def check_scratch_min(host: Host, scratch_min_bytes: int) -> int:
    """Before a claim: the scratch filesystem (``scratch_total_bytes``, the encrypted scratch at
    ``/var/lib/containers``) is at least the shape's ``scratch_min_bytes``; returns its size.
    StorageFailed when it is smaller (a shared shape whose data disk is missing or too small),
    ReadbackMismatch when it is not the encrypted scratch."""
    if type(scratch_min_bytes) is not int or scratch_min_bytes < 1:
        raise ValueError(f"scratch_min_bytes {scratch_min_bytes!r}")
    total = scratch_total_bytes(host)
    if total < scratch_min_bytes:
        raise StorageFailed(
            f"the scratch filesystem holds {total} bytes, below the shape's "
            f"scratch_min_bytes {scratch_min_bytes}"
        )
    return total


def image_store_inode_limit(image_store_quota_bytes: int) -> int:
    """The member image store's hard inode limit: its block limit over the scratch's bytes per
    inode (``ss.SCRATCH_BYTES_PER_INODE``), as a slot's limit is its class's quota's share.
    """
    return image_store_quota_bytes // ss.SCRATCH_BYTES_PER_INODE


def check_scratch_inodes(host: Host, row: Mapping[str, Any]) -> int:
    """Before a claim: the scratch filesystem (the encrypted scratch at
    ``/var/lib/containers``) has inodes for every slot of the shape ``row`` at its inode limit
    (``ss.slot_inodes_ceiling``) and for the member image store's (``image_store_inode_limit``);
    returns its inode count (``f_files``). StorageFailed when it has fewer, ReadbackMismatch when
    it is not the encrypted scratch or cannot be read."""
    mount_point = host.paths.scratch_root.parent
    mount = mount_of(mount_point, host.paths.mountinfo)
    if mount is None or mount.source != SCRATCH_DEVICE:
        raise ReadbackMismatch(f"{mount_point} is not on {SCRATCH_DEVICE}: {mount}")
    try:
        inodes = host.statvfs(mount_point).f_files
    except OSError as exc:
        raise ReadbackMismatch(f"the scratch filesystem is unreadable: {exc}") from exc
    needed = ss.slot_inodes_ceiling(row) + image_store_inode_limit(
        row["image_store_quota_bytes"]
    )
    if type(inodes) is not int or inodes < needed:
        raise StorageFailed(
            f"the scratch filesystem has {inodes} inodes, below the {needed} the shape's slots "
            "at their inode limits and the image store need"
        )
    return inodes


def quota_capacity_fits(
    scratch_total: int,
    image_store_quota_bytes: int,
    live_quota_bytes: Iterable[int],
    quota_bytes: int,
) -> bool:
    """No oversubscription of the scratch: the live slots' quotas, the new
    slot's and the image store's sum to at most the scratch filesystem's size.
    ``live_quota_bytes`` also counts every quarantined index (a ``"failed"``
    ``release_slot_storage``): it keeps its data and its limit until it is cleared."""
    return (
        sum(live_quota_bytes) + quota_bytes + image_store_quota_bytes <= scratch_total
    )


def _slot_inode_limit(inode_limit: Any) -> int:
    if type(inode_limit) is not int or inode_limit <= 0:
        raise StorageFailed("a shared slot's store takes a positive inode limit")
    return inode_limit


def _slot_quota_bytes(runtime: Mapping[str, Any]) -> int:
    storage = runtime["storage"]
    quota = storage.get("quota_bytes")
    if (
        storage.get("mode") != "scratch"
        or storage.get("tmpfs_bytes") != 0
        or type(quota) is not int
        or quota <= 0
        or quota % 1024
    ):
        raise StorageFailed(
            "a shared slot's storage is scratch with tmpfs_bytes 0 and a quota_bytes"
        )
    return quota


async def prepare_slot_storage(
    host: Host,
    sandbox_id: str,
    index: int,
    runtime: Mapping[str, Any],
    *,
    inode_limit: int,
) -> dict:
    """A shared slot's store: ``/var/lib/containers/sbx/<id>`` (0700) on the encrypted scratch,
    tagged with project ``1000 + index`` and held to the class's ``quota_bytes`` and to
    ``inode_limit`` inodes (the shape's ``slot_inode_limits`` value of the class), runroot and
    tmpdir on /run; read back. The project must be empty before (a reused index starts clean).
    StorageFailed or ReadbackMismatch."""
    quota = _slot_quota_bytes(runtime)
    inodes = _slot_inode_limit(inode_limit)
    project = slot_project_id(index)
    paths = storage_paths(
        sandbox_id,
        "scratch",
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    sandbox_dir = host.paths.sandbox_dir(sandbox_id)
    try:
        sandbox_dir.mkdir(mode=0o711, parents=True, exist_ok=True)
        os.chmod(sandbox_dir, 0o711)
        parent = paths.root.parent
        mount = mount_of(parent.parent, host.paths.mountinfo)
        if mount is None or mount.source != SCRATCH_DEVICE:
            raise ReadbackMismatch(
                f"{parent.parent} is not on {SCRATCH_DEVICE}: {mount}"
            )
        before = host.quota.usage(SCRATCH_DEVICE, project)
        if before.used_bytes or before.used_inodes:
            raise StorageFailed(
                f"project {project} still holds {before.used_bytes} bytes in "
                f"{before.used_inodes} inodes"
            )
        parent.mkdir(mode=0o700, parents=False, exist_ok=True)
        os.chmod(parent, 0o700)
        paths.root.mkdir(mode=0o700, parents=False, exist_ok=False)
        host.quota.set_project(paths.root, project)
        host.quota.set_limit(SCRATCH_DEVICE, project, quota, inodes)
        for directory in (paths.runroot, paths.tmpdir):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        # After the tag: the store's temp inherits the slot's project.
        prepare_temp(paths)
    except OSError as exc:
        raise StorageFailed(f"slot storage setup failed: {exc}") from exc
    return readback_slot_storage(
        host, sandbox_id, index, runtime, inode_limit=inode_limit
    )


# A gVisor slot's disk-backed /tmp (gVisor's default /tmp is the Sentry's own tmpfs,
# charged to the slot's memory): a directory in the slot's store, so its blocks and inodes are the
# slot's project's. Not ``<root>/tmp``, which is podman's own temp (``StoragePaths.temp``).
SLOT_TMP_DIRECTORY = "workload-tmp"
SLOT_TMP_MODE = 0o1777


def slot_tmp_dir(host: Host, key: str) -> Path:
    """A gVisor slot's ``/tmp`` source: ``/var/lib/containers/sbx/<key>/workload-tmp``."""
    paths = storage_paths(
        key,
        "scratch",
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    return paths.root / SLOT_TMP_DIRECTORY


def prepare_slot_tmp(host: Host, key: str) -> Path:
    """Make a gVisor slot's ``/tmp`` directory (``slot_tmp_dir``) after its store is tagged, so
    it inherits the slot's project: root's, mode 1777 (sticky, world-writable: a ``/tmp``), as
    measured; it goes with the store (``release_slot_storage``). StorageFailed."""
    path = slot_tmp_dir(host, key)
    try:
        path.mkdir(mode=SLOT_TMP_MODE, parents=False, exist_ok=False)
        os.chmod(path, SLOT_TMP_MODE)
        info = os.lstat(path)
    except OSError as exc:
        raise StorageFailed(
            f"the slot's /tmp directory could not be made: {exc}"
        ) from exc
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != SLOT_TMP_MODE:
        raise ReadbackMismatch(f"{path} is not a mode-1777 directory")
    return path


def readback_slot_storage(
    host: Host,
    sandbox_id: str,
    index: int,
    runtime: Mapping[str, Any],
    *,
    inode_limit: int,
) -> dict:
    """The slot store read back: on the encrypted scratch, tagged ``1000 + index`` with the
    inherit flag, and the project's hard limits equal to the class's ``quota_bytes`` and to
    ``inode_limit`` (``Q_GETQUOTA``). Returns the read-back with the project's current use;
    ReadbackMismatch.
    """
    quota = _slot_quota_bytes(runtime)
    inodes = _slot_inode_limit(inode_limit)
    project = slot_project_id(index)
    paths = storage_paths(
        sandbox_id,
        "scratch",
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    mount = mount_of(paths.root, host.paths.mountinfo)
    if mount is None or mount.source != SCRATCH_DEVICE:
        raise ReadbackMismatch(f"the slot store is not on {SCRATCH_DEVICE}: {mount}")
    try:
        tag = host.quota.project_of(paths.root)
        usage = host.quota.usage(SCRATCH_DEVICE, project)
    except OSError as exc:
        raise ReadbackMismatch(f"the slot store's quota is unreadable: {exc}") from exc
    if tag != (project, True):
        raise ReadbackMismatch(
            f"the slot store is tagged {tag}, not project {project} with inherit"
        )
    if usage.hard_bytes != quota:
        raise ReadbackMismatch(
            f"project {project}'s hard limit reads back as {usage.hard_bytes}, not {quota}"
        )
    if usage.hard_inodes != inodes:
        raise ReadbackMismatch(
            f"project {project}'s inode limit reads back as {usage.hard_inodes}, not {inodes}"
        )
    return {
        "storage_mode": "scratch",
        "tmpfs_bytes": 0,
        "root": str(paths.root),
        "mount_point": mount.mount_point,
        "fstype": mount.fstype,
        "project_quota_id": project,
        "quota_bytes": usage.hard_bytes,
        "inode_limit": usage.hard_inodes,
        "used_bytes": usage.used_bytes,
        "used_inodes": usage.used_inodes,
    }


async def release_slot_storage(host: Host, sandbox_id: str, index: int) -> str:
    """Remove a slot's store (and any staging directory, and ``podman start``'s TMPDIR on /run;
    the store's own ``temp`` goes with the store) and require its project to be empty:
    ``"removed"``, or ``"failed"`` when the removal or the empty check fails (the slot's
    ``slot_close`` teardown value; the index is then quarantined and keeps its limit). Never
    raises."""
    project = slot_project_id(index)
    paths = storage_paths(
        sandbox_id,
        "scratch",
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
    )
    try:
        for path in (paths.root, paths.staging, paths.start_tmp):
            result = await host.run(
                ["rm", "-rf", "--one-file-system", "--", str(path)], 120
            )
            if result.rc != 0 or os.path.lexists(path):
                return "failed"
        usage = host.quota.usage(SCRATCH_DEVICE, project)
    except (OSError, asyncio.TimeoutError):
        return "failed"
    if usage.used_bytes or usage.used_inodes:
        return "failed"
    return "removed"

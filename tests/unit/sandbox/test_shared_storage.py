"""The shared member's scratch and per-slot project quotas.

The ext4 calls are checked byte for byte against fakes of ``ioctl`` and ``quotactl``; the kernel's
enforcement (EDQUOT or ENOSPC at a slot's limit while a co-tenant keeps writing) runs on the fake
quota here and is a live check. Function-based tests.
"""

from __future__ import annotations

import ctypes
import errno
from pathlib import Path

import pytest
from chutes_sandbox import quota, storage
from chutes_sandbox.errors import ReadbackMismatch, StorageFailed
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import podman as podman_module
from chutes_sandboxd.podman import (
    CAP_SYS_RESOURCE,
    global_flags,
    member_store_paths,
    member_store_view,
    storage_paths,
)

from .fakes import FakeTD, payload
from .storage_fakes import GIB, SharedTD, slot_cgroup

SANDBOX_ID = payload()["sandbox_id"]
OTHER_ID = "9b2f4c1e-5d6a-4f7b-8c9d-0e1f2a3b4c5d"
SMALL = 2147483648
MEDIUM = 8589934592
LARGE = 25769803776
# SHAPES_V4: scratch_min_bytes and image_store_quota_bytes per shared row.
TDX_SCRATCH_MIN = 94489280512
TDX_IMAGE_STORE = 34359738368
SNP_SCRATCH_MIN = 326417514496
SNP_IMAGE_STORE = 68719476736


def runtime(quota_bytes: int = SMALL) -> dict:
    return {
        "storage": {"mode": "scratch", "quota_bytes": quota_bytes, "tmpfs_bytes": 0}
    }


def inodes(quota_bytes: int = SMALL) -> int:
    """A class's inode limit (SHAPES_V4 ``slot_inode_limits``): its quota's share of the
    scratch's inodes at 16 KiB per inode."""
    return quota_bytes // ss.SCRATCH_BYTES_PER_INODE


def _ioc(direction: int, kind: str, number: int, size: int) -> int:
    return (direction << 30) | (size << 16) | (ord(kind) << 8) | number


# the ext4 calls -----------------------------------------------------------------------------------


def test_the_request_numbers_and_structures_are_the_kernels():
    assert quota.FSXATTR.size == 28
    assert quota.IF_DQBLK.size == 72
    assert quota.FS_IOC_FSGETXATTR == _ioc(2, "X", 31, 28)
    assert quota.FS_IOC_FSSETXATTR == _ioc(1, "X", 32, 28)
    assert quota.qcmd(quota.Q_SETQUOTA, quota.PRJQUOTA) == 0x80000802
    assert quota.qcmd(quota.Q_GETQUOTA, quota.PRJQUOTA) == 0x80000702


def test_a_project_tag_sets_the_id_and_the_inherit_flag(tmp_path):
    calls = []
    state = {"fields": [0x1, 0, 0, 0, 0, bytes(8)]}

    def ioctl(fd, request, argument, mutate=False):
        calls.append(request)
        if request == quota.FS_IOC_FSGETXATTR:
            argument[:] = quota.FSXATTR.pack(*state["fields"])
            return 0
        assert request == quota.FS_IOC_FSSETXATTR and not mutate
        state["fields"] = list(quota.FSXATTR.unpack(argument))
        return 0

    project = quota.Ext4ProjectQuota(ioctl=ioctl)
    project.set_project(tmp_path, 1004)
    # the existing flag is kept; PROJINHERIT is added; the id is the slot's
    assert state["fields"][0] == 0x1 | quota.FS_XFLAG_PROJINHERIT
    assert state["fields"][3] == 1004
    assert calls == [quota.FS_IOC_FSGETXATTR, quota.FS_IOC_FSSETXATTR]
    assert project.project_of(tmp_path) == (1004, True)
    with pytest.raises(ValueError):
        project.set_project(tmp_path, 0)


def test_the_block_limit_is_set_in_kib_with_no_soft_or_inode_limit():
    seen = {}

    def quotactl(command, special, quota_id, address):
        seen.update(
            command=command,
            special=special,
            id=quota_id,
            block=quota.IF_DQBLK.unpack(ctypes.string_at(address, quota.IF_DQBLK.size)),
        )
        return 0

    quota.Ext4ProjectQuota(quotactl=quotactl).set_limit(
        storage.SCRATCH_DEVICE, 1003, SMALL
    )
    assert seen["command"] == 0x80000802
    assert seen["special"] == b"/dev/mapper/chutes-scratch"
    assert seen["id"] == 1003
    hard, soft, _space, ihard, isoft, _inodes, _bt, _it, valid = seen["block"]
    assert (hard, soft, ihard, isoft) == (SMALL // 1024, 0, 0, 0)
    assert valid == quota.QIF_BLIMITS | quota.QIF_ILIMITS
    for bad in (-1024, 1000, "2G"):
        with pytest.raises(ValueError):
            quota.Ext4ProjectQuota(quotactl=quotactl).set_limit(
                storage.SCRATCH_DEVICE, 1003, bad
            )


def test_the_inode_limit_is_set_beside_the_block_limit_with_no_soft_limit():
    """A slot's project takes a hard inode limit in the same Q_SETQUOTA."""
    seen = {}

    def quotactl(command, special, quota_id, address):
        seen["block"] = quota.IF_DQBLK.unpack(
            ctypes.string_at(address, quota.IF_DQBLK.size)
        )
        return 0

    project = quota.Ext4ProjectQuota(quotactl=quotactl)
    project.set_limit(storage.SCRATCH_DEVICE, 1003, SMALL, 131072)
    hard, soft, _space, ihard, isoft, _inodes, _bt, _it, valid = seen["block"]
    assert (hard, soft, ihard, isoft) == (SMALL // 1024, 0, 131072, 0)
    assert valid == quota.QIF_BLIMITS | quota.QIF_ILIMITS
    for bad in (-1, 1.5, "131072", None, True):
        with pytest.raises(ValueError):
            project.set_limit(storage.SCRATCH_DEVICE, 1003, SMALL, bad)


def test_usage_reads_q_getquota():
    def quotactl(command, special, quota_id, address):
        assert command == 0x80000702 and quota_id == 999
        block = quota.IF_DQBLK.pack(MEDIUM // 1024, 0, 12345, 524288, 0, 67, 0, 0, 15)
        ctypes.memmove(address, block, len(block))
        return 0

    usage = quota.Ext4ProjectQuota(quotactl=quotactl).usage(storage.SCRATCH_DEVICE, 999)
    assert usage == quota.QuotaUsage(
        hard_bytes=MEDIUM, used_bytes=12345, used_inodes=67, hard_inodes=524288
    )


def test_quota_exhaustion_is_edquot_or_enospc():
    assert quota.quota_exhausted(OSError(errno.EDQUOT, "Disk quota exceeded"))
    assert quota.quota_exhausted(OSError(errno.ENOSPC, "No space left on device"))
    assert not quota.quota_exhausted(OSError(errno.EIO, "Input/output error"))
    assert quota.quota_exhausted("write /x: disk quota exceeded")
    assert not quota.quota_exhausted("manifest unknown")


# the scratch ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "minimum,total",
    [(TDX_SCRATCH_MIN, 95 * GIB), (SNP_SCRATCH_MIN, 330 * GIB)],
)
def test_a_claim_needs_the_shapes_scratch_min_bytes(tmp_path, minimum, total):
    td = SharedTD(tmp_path, scratch_total=total)
    assert storage.check_scratch_min(td.host, minimum) == total
    td.scratch_total = minimum
    assert storage.check_scratch_min(td.host, minimum) == minimum
    # the in-image partition (31 GiB) of a shared shape whose data disk is missing
    td.scratch_total = 31 * GIB
    with pytest.raises(StorageFailed):
        storage.check_scratch_min(td.host, minimum)


def test_the_scratch_check_is_on_the_encrypted_scratch_only(tmp_path):
    td = SharedTD(tmp_path)
    td.mounts = [line for line in td.mounts if "chutes-scratch" not in line]
    td._write_mounts()
    with pytest.raises(ReadbackMismatch):
        storage.check_scratch_min(td.host, TDX_SCRATCH_MIN)


def test_scratch_min_bytes_is_every_slot_small_plus_the_image_store():
    """scratch_min_bytes = slots_max x 2 GiB + image_store_quota_bytes; the quota rule
    accepts exactly that many small slots beside the store, and refuses one more byte.
    """
    for slots_max, store, minimum in (
        (28, TDX_IMAGE_STORE, TDX_SCRATCH_MIN),
        (120, SNP_IMAGE_STORE, SNP_SCRATCH_MIN),
    ):
        assert slots_max * SMALL + store == minimum
        live = [SMALL] * (slots_max - 1)
        assert storage.quota_capacity_fits(minimum, store, live, SMALL)
        assert not storage.quota_capacity_fits(minimum - 1, store, live, SMALL)
        assert not storage.quota_capacity_fits(minimum, store, [*live, SMALL], SMALL)


# per-slot project quotas -----------------------------------------------------------------------------


def test_slot_project_ids():
    assert storage.slot_project_id(0) == 1000
    assert storage.slot_project_id(119) == 1119
    assert storage.IMAGE_STORE_PROJECT_ID == 999
    for bad in (-1, 1.0, True, "3"):
        with pytest.raises(ValueError):
            storage.slot_project_id(bad)


@pytest.mark.asyncio
async def test_each_slot_store_takes_its_own_project_and_class_quota(tmp_path):
    td = SharedTD(tmp_path)
    first = await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(SMALL), inode_limit=inodes(SMALL)
    )
    second = await storage.prepare_slot_storage(
        td.host, OTHER_ID, 4, runtime(MEDIUM), inode_limit=inodes(MEDIUM)
    )
    root = td.paths.scratch_root
    assert td.quota.project_of(root / SANDBOX_ID) == (1000, True)
    assert td.quota.project_of(root / OTHER_ID) == (1004, True)
    assert td.quota.limits == {1000: SMALL, 1004: MEDIUM}
    assert td.quota.inode_limits == {1000: 131072, 1004: 524288}
    assert first["inode_limit"] == 131072 and second["inode_limit"] == 524288
    assert first["project_quota_id"] == 1000 and first["quota_bytes"] == SMALL
    assert second["project_quota_id"] == 1004 and second["quota_bytes"] == MEDIUM
    assert first["storage_mode"] == "scratch" and first["tmpfs_bytes"] == 0
    assert first["root"] == str(root / SANDBOX_ID)
    assert oct((root / SANDBOX_ID).stat().st_mode & 0o777) == "0o700"
    assert oct(root.stat().st_mode & 0o777) == "0o700"
    assert (td.paths.run_root / SANDBOX_ID / "runroot").is_dir()
    assert not [call for call in td.calls if call[0] == "mount"]


@pytest.mark.asyncio
async def test_a_slot_writing_past_its_quota_is_refused_while_a_co_tenant_keeps_writing(
    tmp_path,
):
    """The fake enforces each tagged project's hard limit the way ext4
    does once the agent has tagged and limited the slot stores."""
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(SMALL), inode_limit=inodes(SMALL)
    )
    await storage.prepare_slot_storage(
        td.host, OTHER_ID, 1, runtime(SMALL), inode_limit=inodes(SMALL)
    )
    full = td.paths.scratch_root / SANDBOX_ID / "overlay" / "c" / "diff" / "fill"
    neighbour = td.paths.scratch_root / OTHER_ID / "overlay" / "c" / "diff" / "data"
    td.quota.write(full, SMALL - 4096)
    with pytest.raises(OSError) as raised:
        td.quota.write(full, 8192)
    assert raised.value.errno == errno.EDQUOT
    for _ in range(4):
        td.quota.write(neighbour, 256 * 1024**2)
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1001).used_bytes == GIB
    readback = storage.readback_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(SMALL), inode_limit=inodes(SMALL)
    )
    assert readback["used_bytes"] == SMALL - 4096


@pytest.mark.asyncio
async def test_a_reused_index_must_start_empty(tmp_path):
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 3, runtime(), inode_limit=inodes()
    )
    td.quota.write(td.paths.scratch_root / SANDBOX_ID / "left", 4096)
    with pytest.raises(StorageFailed):
        await storage.prepare_slot_storage(
            td.host, OTHER_ID, 3, runtime(), inode_limit=inodes()
        )
    assert not (td.paths.scratch_root / OTHER_ID).exists()


@pytest.mark.asyncio
async def test_the_slot_store_reads_back_its_tag_and_limit(tmp_path):
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 2, runtime(MEDIUM), inode_limit=inodes(MEDIUM)
    )
    # a class whose quota is not the one set
    with pytest.raises(ReadbackMismatch):
        storage.readback_slot_storage(
            td.host, SANDBOX_ID, 2, runtime(SMALL), inode_limit=inodes(SMALL)
        )
    # another index's project
    with pytest.raises(ReadbackMismatch):
        storage.readback_slot_storage(
            td.host, SANDBOX_ID, 3, runtime(MEDIUM), inode_limit=inodes(MEDIUM)
        )
    # the tag lost
    td.quota.tags.pop(td.paths.scratch_root / SANDBOX_ID)
    with pytest.raises(ReadbackMismatch):
        storage.readback_slot_storage(
            td.host, SANDBOX_ID, 2, runtime(MEDIUM), inode_limit=inodes(MEDIUM)
        )


@pytest.mark.asyncio
async def test_the_slot_store_reads_back_its_inode_limit(tmp_path):
    """The inode limit is read back beside the block limit; another value, or none (the
    limit lost), is a mismatch, and a store set up without one is refused."""
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 2, runtime(), inode_limit=inodes()
    )
    readback = storage.readback_slot_storage(
        td.host, SANDBOX_ID, 2, runtime(), inode_limit=inodes()
    )
    # its store and the store's podman TMPDIR, both of the slot's project
    assert readback["inode_limit"] == 131072 and readback["used_inodes"] == 2
    with pytest.raises(ReadbackMismatch):
        storage.readback_slot_storage(
            td.host, SANDBOX_ID, 2, runtime(), inode_limit=inodes() + 1
        )
    td.quota.inode_limits[1002] = 0
    with pytest.raises(ReadbackMismatch):
        storage.readback_slot_storage(
            td.host, SANDBOX_ID, 2, runtime(), inode_limit=inodes()
        )
    for bad in (0, -1, None, 1.0):
        with pytest.raises(StorageFailed):
            await storage.prepare_slot_storage(
                td.host, OTHER_ID, 3, runtime(), inode_limit=bad
            )
    assert not (td.paths.scratch_root / OTHER_ID).exists()


def _fill(td: SharedTD, directory: Path, limit: int = 10_000) -> OSError:
    """Create empty files in ``directory`` until the filesystem refuses one."""
    for count in range(limit):
        try:
            td.quota.touch(directory / f"f{count}")
        except OSError as exc:
            return exc
    raise AssertionError("nothing refused the fill")


@pytest.mark.asyncio
async def test_a_slot_at_its_inode_limit_gets_edquot_and_a_co_tenant_still_creates_files(
    tmp_path,
):
    """One container's 6.5 million empty files left its co-tenant ENOSPC and failed its own
    teardown). A scratch of 160 inodes and two slots limited to 64 each (the fake stands in for
    ext4, which holds every project to its hard inode limit): the filling slot gets EDQUOT at its
    own limit, its co-tenant then creates its files, and the filler's store is removed with its
    project empty."""
    td = SharedTD(tmp_path)
    td.quota.inodes_total = 160
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(), inode_limit=64
    )
    await storage.prepare_slot_storage(td.host, OTHER_ID, 1, runtime(), inode_limit=64)
    upper = td.paths.scratch_root / SANDBOX_ID / "overlay" / "c" / "diff"
    td.quota.touch(upper / "first")  # its layer's directories, then files until refused
    refused = _fill(td, upper / "tmp")
    assert refused.errno == errno.EDQUOT
    assert quota.quota_exhausted(refused)
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1000).used_inodes == 64
    neighbour = td.paths.scratch_root / OTHER_ID / "overlay" / "c" / "diff"
    for count in range(40):
        td.quota.touch(neighbour / f"own{count}")
    # its store, the store's podman TMPDIR, its layer's three directories and its 40 files
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1001).used_inodes == 45
    assert td.quota.inodes_used() < td.quota.inodes_total
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 0) == "removed"
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1000).used_inodes == 0


@pytest.mark.asyncio
async def test_without_an_inode_limit_one_slot_takes_every_inode(tmp_path):
    """The defect the inode limit closes, on the same fake: a slot whose project holds blocks only
    (as before) fills the scratch's inodes, and its co-tenant's file creation then fails ENOSPC.
    """
    td = SharedTD(tmp_path)
    td.quota.inodes_total = 160
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(), inode_limit=64
    )
    await storage.prepare_slot_storage(td.host, OTHER_ID, 1, runtime(), inode_limit=64)
    td.quota.set_limit(storage.SCRATCH_DEVICE, 1000, SMALL)  # blocks only
    refused = _fill(td, td.paths.scratch_root / SANDBOX_ID / "fill")
    assert refused.errno == errno.ENOSPC
    with pytest.raises(OSError) as raised:
        td.quota.touch(td.paths.scratch_root / OTHER_ID / "mine")
    assert raised.value.errno == errno.ENOSPC


def test_the_inode_limits_are_each_class_quotas_share_of_the_scratch():
    """SHAPES_V4's ``slot_inode_limits``: each class's quota over 16 KiB per inode, the same on
    both shared shapes; a CPU carries at most 524288 slot inodes whatever its classes; the
    shapes' isolated rows have none."""
    for (tee, machine), row in ss.SHAPES_V4.items():
        if row["class"] == "isolated":
            assert row["slot_inode_limits"] is None
            with pytest.raises(ss.SessionError):
                ss.slot_inode_limit(row, "small")
            continue
        for name, policy in ss.RUNTIME_POLICIES_V3.items():
            quota_bytes = policy["storage"]["quota_bytes"]
            assert ss.slot_inode_limit(row, name) == quota_bytes // 16384
        limits = row["slot_inode_limits"]
        assert 4 * limits["small"] == limits["medium"] == limits["large"] // 3 == 524288
        assert ss.slot_inodes_ceiling(row) == row["slots_max"] * limits["small"]
        with pytest.raises(ss.SessionError):
            ss.slot_inode_limit(row, "huge")


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_a_claim_needs_inodes_for_every_slot_at_its_limit_and_the_image_store(
    tmp_path, tee
):
    """``check_scratch_inodes``: slots_max x the small limit plus the image store's share. The
    TDX scratch a live check read (statvfs: 6,504,448 inodes on the 100 GB data disk) has room; one
    inode fewer than needed refuses the claim, as does a scratch that is not the encrypted one.
    """
    row = ss.SHAPES_V4[
        (tee, {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}[tee])
    ]
    needed = ss.slot_inodes_ceiling(row) + row["image_store_quota_bytes"] // 16384
    assert needed == {"tdx": 5767168, "sev-snp": 19922944}[tee]
    td = SharedTD(tmp_path)
    td.scratch_inodes = 6504448 if tee == "tdx" else 360 * GIB // 16384
    assert storage.check_scratch_inodes(td.host, row) == td.scratch_inodes
    td.scratch_inodes = needed
    assert storage.check_scratch_inodes(td.host, row) == needed
    td.scratch_inodes = needed - 1
    with pytest.raises(StorageFailed):
        storage.check_scratch_inodes(td.host, row)
    td.mounts = [line for line in td.mounts if "chutes-scratch" not in line]
    td._write_mounts()
    with pytest.raises(ReadbackMismatch):
        storage.check_scratch_inodes(td.host, row)


@pytest.mark.parametrize(
    "storage_block",
    [
        {"mode": "tmpfs", "quota_bytes": SMALL, "tmpfs_bytes": SMALL},
        {"mode": "scratch", "tmpfs_bytes": 0},
        {"mode": "scratch", "quota_bytes": 0, "tmpfs_bytes": 0},
        {"mode": "scratch", "quota_bytes": SMALL + 1, "tmpfs_bytes": 0},
    ],
)
@pytest.mark.asyncio
async def test_a_slot_store_is_scratch_with_a_quota(tmp_path, storage_block):
    td = SharedTD(tmp_path)
    with pytest.raises(StorageFailed):
        await storage.prepare_slot_storage(
            td.host, SANDBOX_ID, 0, {"storage": storage_block}, inode_limit=inodes()
        )


@pytest.mark.asyncio
async def test_a_slot_store_off_the_encrypted_scratch_is_refused(tmp_path):
    td = SharedTD(tmp_path)
    td.mounts = [line for line in td.mounts if "chutes-scratch" not in line]
    td._write_mounts()
    with pytest.raises(ReadbackMismatch):
        await storage.prepare_slot_storage(
            td.host, SANDBOX_ID, 0, runtime(), inode_limit=inodes()
        )
    assert td.quota.limits == {}


@pytest.mark.asyncio
async def test_release_removes_the_store_and_requires_an_empty_project(tmp_path):
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 5, runtime(), inode_limit=inodes()
    )
    td.quota.write(td.paths.scratch_root / SANDBOX_ID / "overlay" / "x", GIB)
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 5) == "removed"
    assert not (td.paths.scratch_root / SANDBOX_ID).exists()
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1005).used_bytes == 0
    # the index is reusable
    await storage.prepare_slot_storage(
        td.host, OTHER_ID, 5, runtime(), inode_limit=inodes()
    )


@pytest.mark.asyncio
async def test_a_failed_release_leaves_the_index_quarantined_with_its_limit(tmp_path):
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 6, runtime(), inode_limit=inodes()
    )
    root = td.paths.scratch_root / SANDBOX_ID
    td.quota.write(root / "busy", GIB)
    td.rm_fails.add(str(root))
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 6) == "failed"
    assert td.quota.limits[1006] == SMALL
    with pytest.raises(StorageFailed):
        await storage.prepare_slot_storage(
            td.host, OTHER_ID, 6, runtime(), inode_limit=inodes()
        )


@pytest.mark.asyncio
async def test_a_release_whose_project_is_not_empty_failed(tmp_path):
    """Data of the slot's project outside its store (a file moved out, or blocks a live process
    still holds) leaves the project non-empty: a failed teardown."""
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 7, runtime(), inode_limit=inodes()
    )
    elsewhere = td.paths.scratch_root / "held"
    elsewhere.mkdir()
    td.quota.set_project(elsewhere, 1007)
    td.quota.write(elsewhere / "open-but-deleted", 4096)
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 7) == "failed"


# A slot's podman TMPDIR is its own, charged to it, and gone with it ----------------------------------


@pytest.mark.asyncio
async def test_a_slots_podman_tmpdir_is_charged_to_the_slot_and_emptied_for_the_next(
    tmp_path,
):
    """A slot's upload spool (``podman cp -``) lands in the slot's own store, under the slot's
    project, never in a directory every slot shares. What a killed copy left there goes with
    the store, and the index's next sandbox starts with an empty one."""
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 3, runtime(), inode_limit=inodes()
    )
    paths = storage_paths(
        SANDBOX_ID,
        "scratch",
        run_root=td.paths.run_root,
        scratch_root=td.paths.scratch_root,
    )
    podman = td.host.podman(SANDBOX_ID, "scratch")
    temp = Path(podman.environment(("cp", "-", "c:/"))["TMPDIR"])
    assert temp == paths.temp == td.paths.scratch_root / SANDBOX_ID / "tmp"
    assert temp.stat().st_mode & 0o777 == 0o700
    assert td.quota.project_at(temp) == 1003
    assert paths.start_tmp.stat().st_mode & 0o777 == 0o711
    td.quota.write(temp / "stdin-killed" / "spool", 4096)
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1003).used_bytes == 4096
    (paths.start_tmp / "intermediate-mountpoint-0.0").mkdir()
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 3) == "removed"
    assert not temp.exists() and not paths.start_tmp.exists()
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1003).used_inodes == 0
    # the same sandbox key and index again: fresh, empty directories
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 3, runtime(), inode_limit=inodes()
    )
    assert list(temp.iterdir()) == [] and list(paths.start_tmp.iterdir()) == []


@pytest.mark.asyncio
async def test_a_start_tmpdir_that_cannot_be_removed_fails_the_release(tmp_path):
    td = SharedTD(tmp_path)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 3, runtime(), inode_limit=inodes()
    )
    start_tmp = td.paths.run_root / SANDBOX_ID / "start-tmp"
    td.rm_fails.add(str(start_tmp))
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 3) == "failed"


def test_the_member_image_stores_podman_tmpdir_is_inside_the_store():
    paths = member_store_paths()
    assert paths.temp == Path("/var/lib/containers/member-images/root/tmp")
    assert paths.start_tmp is None  # no container starts in it
    podman = podman_module.Podman("x", "scratch", paths=paths)
    for arguments in (("images", "--all"), ("rmi", "x"), ("start", "c")):
        assert podman.environment(arguments)["TMPDIR"] == str(paths.temp)
    assert podman.environment(("pull", "x"), staging=True)["TMPDIR"] == str(
        paths.staging
    )


# podman: the view, the flags and the bounding set ----------------------------------------------------


def test_a_shared_slots_podman_attaches_the_read_only_view_on_every_call(tmp_path):
    view = member_store_view(tmp_path / "run")
    paths = storage_paths(
        SANDBOX_ID,
        "scratch",
        run_root=tmp_path / "run",
        scratch_root=tmp_path / "sbx",
        image_store=view,
    )
    flags = global_flags(paths)
    isolated = global_flags(
        storage_paths(
            SANDBOX_ID,
            "scratch",
            run_root=tmp_path / "run",
            scratch_root=tmp_path / "sbx",
        )
    )
    assert flags[:5] == isolated and len(isolated) == 5
    assert flags[5:] == [
        "--storage-opt=overlay.mountopt=nodev",
        f"--storage-opt=overlay.additionalimagestore={view}",
    ]
    # the member store's own root (writable) is never a slot's
    store = member_store_paths(run_root=tmp_path / "run", scratch_root=tmp_path / "sbx")
    assert all(str(store.root) not in flag for flag in flags)
    assert view == tmp_path / "run" / "member-images" / "view"
    assert store.root == tmp_path / "member-images" / "root"
    assert store.staging == tmp_path / "member-images" / "staging"
    with pytest.raises(ValueError):
        storage_paths(SANDBOX_ID, "tmpfs", image_store=view)


@pytest.mark.asyncio
async def test_slot_create_and_store_podman_drop_and_the_slots_other_podman_keeps_it(
    tmp_path,
):
    """The slot's create podman (``Host.slot_copy_podman``) and the member image store's run without
    ``CAP_SYS_RESOURCE``, so the kernel holds their own writes to their projects' limits. The slot's
    other podman (``Host.podman``: its ``rm``, ``container exists`` and read-back ``inspect``) keeps
    it, as sandboxd's does, with the same storage flags as the create; an isolated sandbox's podman
    drops nothing (below).
    """
    td = SharedTD(tmp_path)
    slot_cgroup(td, SANDBOX_ID)
    view = member_store_view(td.paths.run_root)
    creator = td.host.slot_copy_podman(SANDBOX_ID, image_store=view)
    await creator.run("info", "--format", "json")
    assert td.dropped == [(CAP_SYS_RESOURCE,)]
    store = td.host.member_store_podman(SANDBOX_ID)
    await store.run("info", "--format", "json")
    assert td.dropped == [(CAP_SYS_RESOURCE,)] * 2
    slot = td.host.podman(SANDBOX_ID, "scratch", image_store=view)
    await slot.run("info", "--format", "json")
    assert slot._drop == () and td.dropped == [(CAP_SYS_RESOURCE,)] * 2
    create_call, store_call, slot_call = td.podman_calls
    assert f"--storage-opt=overlay.additionalimagestore={view}" in create_call
    assert slot_call == create_call
    assert creator.argv("rm") == slot.argv("rm")
    assert f"--root={td.store.root}" in store_call
    assert not any(item.startswith("--storage-opt") for item in store_call)
    procs = td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / "helpers"
    assert (procs / "cgroup.procs").read_text()  # each joined the slot's helpers leaf


def test_drop_bounding_capabilities_passes_unsigned_longs_and_reads_back(monkeypatch):
    calls = []

    def prctl(still_there):
        def function(option, argument, *rest):
            calls.append((option, argument, rest))
            assert isinstance(option, ctypes.c_int)
            assert isinstance(argument, ctypes.c_ulong)
            assert all(isinstance(item, ctypes.c_ulong) for item in rest)
            if option.value == podman_module.PR_CAPBSET_READ:
                return 1 if still_there else 0
            return 0

        return function

    monkeypatch.setattr(podman_module, "_PRCTL", prctl(False))
    podman_module.drop_bounding_capabilities((CAP_SYS_RESOURCE,))
    assert [(option.value, argument.value) for option, argument, _ in calls] == [
        (podman_module.PR_CAPBSET_DROP, 24),
        (podman_module.PR_CAPBSET_READ, 24),
    ]
    monkeypatch.setattr(podman_module, "_PRCTL", prctl(True))
    with pytest.raises(OSError):
        podman_module.drop_bounding_capabilities((CAP_SYS_RESOURCE,))


def test_prctl_is_resolved_in_the_parent_before_any_child_runs(monkeypatch, tmp_path):
    """A child between fork and exec never loads or looks up a symbol: the default dropper's
    prctl is resolved when the child's setup is built."""
    loads = []

    class Libc:
        def __init__(self, *args, **kwargs):
            loads.append(args)
            self.prctl = lambda *args: 0

    monkeypatch.setattr(podman_module, "_PRCTL", None)
    monkeypatch.setattr(podman_module.ctypes, "CDLL", Libc)
    join = podman_module._join_cgroup(tmp_path / "cgroup.procs", (CAP_SYS_RESOURCE,))
    assert loads == [(None,)]
    join()
    assert loads == [(None,)]
    podman_module._join_cgroup(tmp_path / "cgroup.procs")
    assert loads == [(None,)]


def test_an_isolated_sandboxs_podman_is_unchanged(tmp_path):
    td = FakeTD(tmp_path)
    podman = td.host.podman(SANDBOX_ID, "scratch")
    assert podman.paths.image_store is None
    assert podman._drop == ()  # it keeps its capabilities
    assert podman.argv("ps")[1:] == [
        f"--root={td.paths.scratch_root / SANDBOX_ID}",
        f"--runroot={td.paths.run_root / SANDBOX_ID / 'runroot'}",
        f"--tmpdir={td.paths.run_root / SANDBOX_ID / 'tmp'}",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
        "ps",
    ]
    assert Path(podman.cgroup).name == SANDBOX_ID


# A slot's own podman is held to its limits ----------------------------------------


def _copy_image(td: SharedTD, name: str, files: int) -> str:
    """An image of ``files`` files in the member image store (the fake's listing)."""
    from .storage_fakes import reference

    ref = reference(name)
    td.store_images[ref] = (4096, files)
    return ref


@pytest.mark.asyncio
async def test_a_slots_per_slot_copy_is_held_to_its_inode_limit(tmp_path):
    """Under the per-slot-copy fallback ``podman create`` makes a
    chowned copy of the image in the slot's store. The agent's slot podman kept
    ``CAP_SYS_RESOURCE``, so the kernel let the copy pass the slot's inode limit
    (``ignore_hardlimit``): an image of more files than the class's limit started with its
    project over the limit (EDQUOT on every file its workload made), and such copies could take
    the scratch's inodes past what the claim checked (a co-tenant then ENOSPC).
    The slot's podman now runs without it: the copy fails EDQUOT at the slot's limit (the start
    ``session_failed``), and the co-tenant still creates its files. A scratch of 160 inodes and
    two slots limited to 64 each, an image of 120 files."""
    td = SharedTD(tmp_path)
    td.quota.inodes_total = 160
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(), inode_limit=64
    )
    await storage.prepare_slot_storage(td.host, OTHER_ID, 1, runtime(), inode_limit=64)
    slot_cgroup(td, SANDBOX_ID)
    ref = _copy_image(td, "c", 120)
    view = member_store_view(td.paths.run_root)
    slot = td.host.slot_copy_podman(SANDBOX_ID, image_store=view)
    created = await slot.run("create", f"--name=sbx-{SANDBOX_ID}", ref)
    assert created.rc == 125 and b"disk quota exceeded" in created.stderr, created
    assert td.dropped == [(CAP_SYS_RESOURCE,)]
    assert td.quota.usage(storage.SCRATCH_DEVICE, 1000).used_inodes <= 64
    neighbour = td.paths.scratch_root / OTHER_ID / "overlay" / "c" / "diff"
    for count in range(40):
        td.quota.touch(neighbour / f"own{count}")
    assert td.quota.inodes_used() < td.quota.inodes_total
    assert await storage.release_slot_storage(td.host, SANDBOX_ID, 0) == "removed"
    # an image that fits is copied as before
    fits = _copy_image(td, "d", 20)
    await storage.prepare_slot_storage(
        td.host, SANDBOX_ID, 0, runtime(), inode_limit=64
    )
    assert (await slot.run("create", f"--name=sbx-{SANDBOX_ID}", fits)).rc == 0
    assert 20 < td.quota.usage(storage.SCRATCH_DEVICE, 1000).used_inodes <= 64

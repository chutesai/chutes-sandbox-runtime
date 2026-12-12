"""podman's writes into a shared slot's container keep CAP_SYS_RESOURCE, so before every put
sandboxd checks the slot project's room, less what the puts in flight hold, and refuses 413 before
any record when the body would not fit."""

from __future__ import annotations

import errno

import pytest
from chutes_sandboxd.app import (
    PUT_FILE_BYTES,
    PUT_OVERHEAD_BYTES,
    PUT_OVERHEAD_INODES,
    ApiError,
)
from chutes_sandboxd.podman import CAP_SYS_RESOURCE, PUT_BOUNDING_DROP, Podman

from .harness import Harness, records, tar_of

MIB = 1024**2


class Room:
    """A slot project's room, ``(bytes, inodes)``, as ``store.slot_room`` reads it."""

    def __init__(self, free: int, inodes: int = 10_000, error: int | None = None):
        self.free, self.inodes, self.error = free, inodes, error
        self.reads = 0

    def __call__(self) -> tuple[int, int]:
        self.reads += 1
        if self.error:
            raise OSError(self.error, "unreadable")
        return self.free, self.inodes


def _harness(tmp_path, room: Room | None) -> Harness:
    return Harness(tmp_path, daemon_kwargs={"put_room": room})


def _need(size: int, files: int = 1) -> int:
    return size + files * PUT_FILE_BYTES + PUT_OVERHEAD_BYTES


@pytest.mark.asyncio
async def test_a_file_put_that_would_not_fit_the_slots_room_is_413_unrecorded(
    tmp_path,
):
    room = Room(_need(MIB) - 1)
    h = _harness(tmp_path, room)
    await h.begin()
    before = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_put(h.query("/work/big.bin"), bytearray(MIB))
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    assert len(records(h)) == before and h.uploads == []
    assert h.daemon._uploads == 0 and h.daemon._put_reserved == [0, 0]
    # exactly what it needs fits, and its hold is given back once its copy has ended
    room.free = _need(MIB)
    response = await h.daemon.file_put(h.query("/work/big.bin"), bytearray(MIB))
    assert response["size"] == MIB
    assert h.daemon._put_reserved == [0, 0] and room.reads == 2


@pytest.mark.asyncio
async def test_puts_in_flight_hold_their_room_so_repeated_uploads_cannot_overshoot(
    tmp_path,
):
    """Each put holds what it needs until its copy has ended: a second put that fits the
    room but not the room less the first's hold is refused, and fits once the first ends.
    """
    room = Room(_need(MIB) + _need(MIB) // 2)
    h = _harness(tmp_path, room)
    first = h.daemon._reserve_put(MIB, 1)
    assert h.daemon._put_reserved == [_need(MIB), 1 + PUT_OVERHEAD_INODES]
    with pytest.raises(ApiError) as caught:
        h.daemon._reserve_put(MIB, 1)
    assert caught.value.status == 413
    h.daemon._release_put(first)
    second = h.daemon._reserve_put(MIB, 1)
    h.daemon._release_put(second)
    assert h.daemon._put_reserved == [0, 0]


@pytest.mark.asyncio
async def test_a_tar_put_is_held_to_what_its_members_expand_to_and_their_inodes(
    tmp_path,
):
    data = b"z" * (3 * MIB)
    archive = tar_of([("d", "dir", b"", 0o755), ("d/x", "file", data, 0o644)])
    # the archive's members need more than 3 MiB and two files: less is refused
    room = Room(_need(3 * MIB, 2) - 1)
    h = _harness(tmp_path, room)
    await h.begin()
    before = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), archive)
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    assert len(records(h)) == before and h.uploads == []
    assert h.daemon._uploads == 0 and h.daemon._put_reserved == [0, 0]
    # too few inodes refuse it the same way (its plain tar, headers and end blocks
    # included, is at most the archive's length)
    room.free, room.inodes = _need(len(archive), 2), 2 + PUT_OVERHEAD_INODES - 1
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), archive)
    assert caught.value.status == 413
    # with room it is copied, and the upload slot and the hold are free again
    room.inodes = 2 + PUT_OVERHEAD_INODES
    response = await h.daemon.tar_put(h.query("/work"), archive)
    assert response["members"] == 2
    assert h.daemon._put_reserved == [0, 0] and not h.daemon._upload_slot.locked()


@pytest.mark.asyncio
async def test_the_upload_helper_reports_what_the_members_expand_to(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    checked = await h.operations.check_upload(
        tar_of(
            [
                ("d", "dir", b"", 0o755),
                ("d/a", "file", b"a" * 1000, 0o644),
                ("d/b", "file", b"b" * 24, 0o644),
            ]
        )
    )
    try:
        assert (checked.members, checked.expanded) == (3, 1024)
    finally:
        checked.close()


@pytest.mark.asyncio
async def test_an_isolated_sandbox_checks_no_room_and_an_unreadable_room_is_503(
    tmp_path,
):
    h = _harness(tmp_path, None)
    await h.begin()
    assert h.daemon._reserve_put(64 * MIB, 1) is None
    shared = _harness(tmp_path / "shared", Room(0, error=errno.EIO))
    await shared.begin()
    with pytest.raises(ApiError) as caught:
        await shared.daemon.file_put(shared.query("/work/x"), bytearray(b"x"))
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    assert shared.daemon._uploads == 0


# The put's copy runs without CAP_SYS_RESOURCE --------------------------


@pytest.mark.asyncio
async def test_a_puts_copy_runs_without_cap_sys_resource_and_podmans_others_keep_it(
    tmp_path,
):
    """The kernel holds a put's copy (runc ``podman cp`` of PUT /files and PUT /tar) to the
    slot's quota; exec, inspect, kill and the close keep INT4's exemption (no extra drop).
    """
    h = Harness(tmp_path)
    await h.begin()
    spawned = []
    spawn = h.podman.spawn

    async def recording(*arguments, bounding_drop=(), **kwargs):
        spawned.append((arguments[0], tuple(bounding_drop)))
        return await spawn(*arguments, bounding_drop=bounding_drop, **kwargs)

    h.podman.spawn = recording
    await h.daemon.file_put(h.query("/work/a.txt"), bytearray(b"a"))
    await h.daemon.tar_put(h.query("/work"), tar_of([("b", "file", b"b", 0o644)]))
    _status, view = await h.daemon.exec(h.exec_body("e1", wait_seconds=30))
    assert view["state"] == "completed"
    assert ("cp", PUT_BOUNDING_DROP) in spawned
    assert [drop for command, drop in spawned if command == "cp"] == [
        PUT_BOUNDING_DROP
    ] * 2
    assert all(drop == () for command, drop in spawned if command != "cp")
    assert PUT_BOUNDING_DROP == (CAP_SYS_RESOURCE,)


@pytest.mark.asyncio
async def test_the_put_drop_reaches_the_copys_child_before_exec(tmp_path):
    """``bounding_drop`` is the child's own (``_join_cgroup`` in its preexec, after it joins
    the sandbox's cgroup), besides the store's; a spawn without it drops nothing."""
    dropped = []

    async def spawner(*argv, preexec_fn=None, **kwargs):
        preexec_fn()
        return argv

    podman = Podman(
        "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d",
        "tmpfs",
        run_root=tmp_path / "run",
        cgroup_root=tmp_path / "cgroup",
        spawner=spawner,
        capability_dropper=lambda caps: dropped.append(tuple(caps)),
    )
    (podman.cgroup / "helpers").mkdir(parents=True)
    await podman.spawn("cp", "-", "sbx-x:/w", bounding_drop=PUT_BOUNDING_DROP)
    await podman.spawn("exec", "sbx-x", "true")
    assert dropped == [PUT_BOUNDING_DROP]
    procs = (podman.cgroup / "helpers" / "cgroup.procs").read_text()
    assert procs  # the child joined the leaf first


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stderr", "room_after", "expected"),
    [
        (b"Error: copying: write /work/x: disk quota exceeded\n", None, 413),
        (b"Error: write /work/x: no space left on device\n", None, 413),
        (b"Error: database or disk is full\n", None, 413),
        # podman's state DB at a full slot (EDQUOT on its WAL is SQLite's I/O error)
        (b"Error: disk I/O error\n", 0, 413),
        (b"Error: disk I/O error\n", 64 * MIB, 404),
        (b"Error: no such container\n", 0, 404),
    ],
)
async def test_a_copy_the_slots_disk_refused_is_payload_too_large_unhashed(
    tmp_path, stderr, room_after, expected
):
    """A copy that fails on the slot's full quota answers 413 ``payload_too_large``: its outcome
    records only the code (no size, no sha256); any other failure stays ``file_not_found``.
    """
    room = Room(64 * MIB)
    h = _harness(tmp_path, room)
    await h.begin()
    h.podman_cp = lambda _data: (125, b"", stderr)
    calls = []

    def room_then(*_args):
        calls.append(1)
        free = 64 * MIB if len(calls) == 1 or room_after is None else room_after
        return free, 10_000

    h.daemon.put_room = h.operations.room = room_then
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_put(h.query("/work/x.bin"), bytearray(b"x" * 1000))
    assert caught.value.status == expected
    outcome = records(h)[-1]
    assert (outcome["op"], outcome["stage"]) == ("file_put", "outcome")
    assert outcome["data"]["status"] == "failed"
    assert outcome["data"]["error_code"] == (
        "payload_too_large" if expected == 413 else "file_not_found"
    )
    assert "sha256" not in outcome["data"] and "size" not in outcome["data"]
    assert h.daemon._put_reserved == [0, 0]

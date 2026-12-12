"""The member image store, its eviction, the member's lower-layer mode (detected at the claim from
podman's ``Supports shifting``), the image size rule's agent side in each mode and the
idmapped-lower gate.

``SharedTD``'s podman fills the store by size against the store's quota and, with ``copies``,
copies the image into a slot's store at create (``per_slot_copy``); the real behaviour is the
live gate's (``tools/measure_shared_storage.py``). Function-based
tests.
"""

from __future__ import annotations

import asyncio
import json
import logging

import pytest
from chutes_sandbox import image_store, storage
from chutes_sandbox.errors import (
    DigestMismatch,
    ImagePullFailed,
    ReadbackMismatch,
    SlotUnavailable,
    StorageFailed,
)
from chutes_sandbox.image_store import (
    FAIL_CLOSED_LOWER_LAYERS,
    IDMAPPED_SHARED,
    LOWER_LAYER_MODES,
    PER_SLOT_COPY,
    WRITABLE_RESERVE_BYTES,
    MemberImageStore,
    check_slot_image,
    decide_lower_layers,
    lower_layers_mode,
    slot_image_fits,
)
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import CAP_SYS_RESOURCE, member_store_view

from .fakes import START
from .storage_fakes import GIB, SharedTD, image, image_id, reference, slot_cgroup

MIRROR = START["mirror"]
SLOT_A = "5a817f17-d662-4a18-ad2c-9b8fd86d4a6d"
SLOT_B = "857f79e3-7fc3-469a-8ad2-f6775b458849"
SLOT_C = "0c9a3e57-2f6b-4b1d-9a8e-6f7d5c4b3a21"
SMALL = 2147483648
MEDIUM = 8589934592
LARGE = 25769803776
# SHAPES_V4's slot_inode_limits of the small class
SMALL_INODES = 131072


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self) -> int:
        self.now += 1
        return self.now


async def _store(td: SharedTD, quota=10 * GIB, lower="per_slot_copy", clock=None):
    store = MemberImageStore(
        td.host,
        quota_bytes=quota,
        mirror=MIRROR,
        lower_layers=lower,
        clock=clock or Clock(),
    )
    await store.prepare()
    for sandbox_id in (SLOT_A, SLOT_B, SLOT_C):
        slot_cgroup(td, sandbox_id)
    return store


async def _acquire(store, name, holder, quota=LARGE):
    return await store.acquire(
        image(name), holder, sandbox_id=SLOT_A, slot_quota_bytes=quota
    )


# the store at claim --------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_prepare_tags_and_limits_the_store_and_mounts_a_read_only_view(tmp_path):
    td = SharedTD(tmp_path)
    store = await _store(td, quota=34359738368)
    directory = td.paths.scratch_root.parent / "member-images"
    view = member_store_view(td.paths.run_root)
    assert td.quota.project_of(directory) == (999, True)
    assert td.quota.limits == {999: 34359738368}
    # Its quota's share of the scratch's inodes too (32 GiB over 16 KiB per inode)
    assert td.quota.inode_limits == {999: 2097152}
    assert store.readback()["inode_limit"] == 2097152
    assert oct(directory.stat().st_mode & 0o777) == "0o700"
    assert [call for call in td.calls if call[0] == "mount"] == [
        ["mount", "--bind", str(directory / "root"), str(view)],
        ["mount", "-o", "remount,bind,ro,nosuid,nodev", str(view)],
    ]
    readback = store.readback()
    assert readback["project_quota_id"] == 999
    assert readback["quota_bytes"] == 34359738368
    assert readback["view"] == str(view)
    assert readback["lower_layers"] == "per_slot_copy"
    assert readback["images"] == []


@pytest.mark.asyncio
async def test_a_view_that_is_not_read_only_is_refused(tmp_path):
    td = SharedTD(tmp_path)
    td.fail("mount -o remount,bind")
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR)
    with pytest.raises(StorageFailed):
        await store.prepare()
    td = SharedTD(tmp_path / "second")
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR)
    await store.prepare()
    td.mounts = [
        line.replace(" ro,nosuid,nodev - ", " rw,nosuid,nodev - ") for line in td.mounts
    ]
    td._write_mounts()
    with pytest.raises(ReadbackMismatch):
        store.readback()


@pytest.mark.asyncio
async def test_a_store_project_that_is_not_empty_is_refused(tmp_path):
    td = SharedTD(tmp_path)
    leftover = td.paths.scratch_root.parent / "elsewhere"
    leftover.mkdir()
    td.quota.set_project(leftover, 999)
    td.quota.write(leftover / "x", 4096)
    with pytest.raises(StorageFailed):
        await MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR).prepare()


@pytest.mark.asyncio
async def test_acquire_needs_a_prepared_store_and_the_measured_mirror(tmp_path):
    td = SharedTD(tmp_path)
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR)
    with pytest.raises(StorageFailed):
        await _acquire(store, "a", SLOT_A)
    await store.prepare()
    from chutes_sandbox.errors import BodyInvalid

    with pytest.raises(BodyInvalid):
        await store.acquire(
            {**image("a"), "repository": "library/python"},
            SLOT_A,
            sandbox_id=SLOT_A,
            slot_quota_bytes=LARGE,
        )
    assert td.podman_calls == []


# fills -------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_fill_pulls_by_digest_into_the_store_without_cap_sys_resource(tmp_path):
    td = SharedTD(tmp_path)
    td.offer("a", 3 * GIB)
    store = await _store(td)
    readback = await _acquire(store, "a", SLOT_A)
    assert readback["reference"] == reference("a")
    assert readback["size_bytes"] == 3 * GIB
    assert readback["image_id"] == image_id(reference("a"))
    info, sweep, pull, inspect = td.podman_calls
    assert info[-3:] == ["info", "--format", "json"]
    # the reclaim sweep lists the store before the fill (nothing untracked: nothing removed)
    assert sweep[-4:] == ["images", "--all", "--format", "json"]
    assert pull[1:7] == [
        f"--root={td.store.root}",
        f"--runroot={td.store.runroot}",
        f"--tmpdir={td.store.tmpdir}",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
        "pull",
    ]
    assert pull[-1] == reference("a")
    assert inspect[-3:] == ["image", "inspect", reference("a")]
    # every store podman ran without CAP_SYS_RESOURCE, in the slot's cgroup
    assert td.dropped == [(CAP_SYS_RESOURCE,)] * 4
    # the fill is charged to the store's project, and its staging directory is gone
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes == 3 * GIB
    assert not td.store.staging.exists()
    assert store.readback()["images"] == [reference("a")]
    assert store.holds() == {reference("a")}


@pytest.mark.asyncio
async def test_a_second_slot_takes_the_stored_image_without_a_pull(tmp_path):
    td = SharedTD(tmp_path)
    td.offer("a", GIB)
    store = await _store(td)
    first = await _acquire(store, "a", SLOT_A)
    calls = len(td.podman_calls)
    second = await _acquire(store, "a", SLOT_B)
    assert second == first
    assert len(td.podman_calls) == calls
    assert store.release(SLOT_A) == [reference("a")]
    assert store.holds() == {reference("a")}
    assert store.release(SLOT_B) == [reference("a")]
    assert store.holds() == set()


@pytest.mark.asyncio
async def test_a_pull_failure_that_is_not_room_evicts_nothing(tmp_path):
    td = SharedTD(tmp_path)
    td.offer("a", GIB)
    td.offer("b", GIB)
    td.pull_errors[reference("b")] = "Error: reading manifest: manifest unknown"
    store = await _store(td)
    await _acquire(store, "a", SLOT_A)
    store.release(SLOT_A)
    with pytest.raises(ImagePullFailed):
        await _acquire(store, "b", SLOT_B)
    assert td.evicted == []
    assert store.holds() == set()


# eviction ----------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_store_evicts_its_least_recently_used_unheld_image_to_make_room(
    tmp_path, caplog
):
    td = SharedTD(tmp_path)
    for name in ("a", "b", "c"):
        td.offer(name, 4 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)
    await _acquire(store, "b", SLOT_B)
    store.release(SLOT_A)
    store.release(SLOT_B)
    # "a" is used again after "b": "b" is the least recently used
    await _acquire(store, "a", SLOT_A)
    store.release(SLOT_A)
    caplog.set_level(logging.INFO, logger="chutes_sandbox.image_store")
    await _acquire(store, "c", SLOT_C)
    assert td.evicted == [reference("b")]
    assert sorted(store.readback()["images"]) == [reference("a"), reference("c")]
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes == 8 * GIB
    messages = [record.getMessage() for record in caplog.records]
    assert any("evicted " + reference("b") in message for message in messages)
    assert any("filled " + reference("c") in message for message in messages)


@pytest.mark.asyncio
async def test_the_store_never_evicts_an_image_a_live_or_prepared_slot_holds(tmp_path):
    td = SharedTD(tmp_path)
    for name, size in (("a", 3 * GIB), ("b", 3 * GIB), ("c", 3 * GIB), ("d", 5 * GIB)):
        td.offer(name, size)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)  # live slot
    await _acquire(store, "b", "slot-3-0")  # a prepared slot's token
    await _acquire(store, "c", SLOT_C)
    store.release(SLOT_C)
    # "c" is the only unheld image: it goes, "a" and "b" stay
    with pytest.raises(SlotUnavailable) as raised:
        await _acquire(store, "d", SLOT_B)
    assert td.evicted == [reference("c")]
    assert raised.value.code == "slot_unavailable"
    assert raised.value.reason == "image_store_full"
    assert store.holds() == {reference("a"), reference("b")}
    assert reference("d") not in store.readback()["images"]


@pytest.mark.asyncio
async def test_the_store_refuses_image_store_full_when_nothing_can_be_evicted(tmp_path):
    td = SharedTD(tmp_path)
    td.offer("a", 6 * GIB)
    td.offer("b", 6 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)
    with pytest.raises(SlotUnavailable) as raised:
        await _acquire(store, "b", SLOT_B)
    assert raised.value.reason == "image_store_full"
    assert td.evicted == []
    # the refused slot holds nothing; the store never grew past its quota
    assert store.release(SLOT_B) == []
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes == 6 * GIB
    # once "a" is released it can make room
    store.release(SLOT_A)
    await _acquire(store, "b", SLOT_B)
    assert td.evicted == [reference("a")]


def _hold_podman(td: SharedTD, verb: str, target: str):
    """Hold the fake podman's ``verb`` of ``target`` until ``release`` is set:
    ``(entered, release)``."""
    original = td.host.podman_spawner
    entered, release = asyncio.Event(), asyncio.Event()

    async def spawner(*argv, **kwargs):
        words = [item for item in argv[1:] if not item.startswith("--")]
        if words[:2] == [verb, target]:
            entered.set()
            await release.wait()
        return await original(*argv, **kwargs)

    td.host.podman_spawner = spawner
    return entered, release


@pytest.mark.asyncio
async def test_a_held_image_is_taken_while_another_images_fill_is_under_way(tmp_path):
    """A warm start's image the store holds is taken at once while a prepared slot's fill of another
    image is under way; only fills and evictions wait for each other."""
    td = SharedTD(tmp_path)
    td.offer("a", GIB)
    td.offer("b", GIB)
    store = await _store(td)
    await _acquire(store, "a", SLOT_A)
    pulling, release = _hold_podman(td, "pull", reference("b"))
    fill = asyncio.ensure_future(_acquire(store, "b", "slot-3-0"))
    await asyncio.wait_for(pulling.wait(), 5)
    taken = await asyncio.wait_for(_acquire(store, "a", SLOT_B), 5)
    assert taken["manifest_digest"] == image("a")["manifest_digest"]
    assert not fill.done()
    release.set()
    await asyncio.wait_for(fill, 5)
    assert store.holds() == {reference("a"), reference("b")}


@pytest.mark.asyncio
async def test_an_image_being_evicted_is_not_taken_until_its_eviction_ends(tmp_path):
    """The fast path never takes an image a fill is evicting: an acquire of it waits for that
    fill, then fills it again (evicting the next least recently used image)."""
    td = SharedTD(tmp_path)
    for name in ("a", "b", "c"):
        td.offer(name, 4 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)
    store.release(SLOT_A)
    await _acquire(store, "b", SLOT_B)
    store.release(SLOT_B)
    removing, release = _hold_podman(td, "rmi", reference("a"))
    fill = asyncio.ensure_future(_acquire(store, "c", SLOT_C))
    await asyncio.wait_for(removing.wait(), 5)
    again = asyncio.ensure_future(_acquire(store, "a", "slot-3-0"))
    for _ in range(10):
        await asyncio.sleep(0)
    assert not again.done()
    release.set()
    await asyncio.wait_for(fill, 5)
    await asyncio.wait_for(again, 5)
    assert td.evicted == [reference("a"), reference("b")]
    assert store.holds() == {reference("a"), reference("c")}


@pytest.mark.asyncio
async def test_an_image_counts_as_used_until_its_last_holder_releases_it(tmp_path):
    td = SharedTD(tmp_path)
    for name in ("a", "b", "c"):
        td.offer(name, 4 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)  # a long-lived slot
    await _acquire(store, "b", SLOT_B)  # a brief one, acquired after "a"
    store.release(SLOT_B)
    store.release(SLOT_A)  # "a" was in use until now: "b" is the least recently used
    await _acquire(store, "c", SLOT_C)
    assert td.evicted == [reference("b")]
    assert sorted(store.readback()["images"]) == [reference("a"), reference("c")]


@pytest.mark.asyncio
async def test_an_image_podman_cannot_remove_is_skipped_for_the_next_lru_image(
    tmp_path, caplog
):
    td = SharedTD(tmp_path)
    for name in ("a", "b", "c", "d"):
        td.offer(name, 4 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)
    store.release(SLOT_A)
    await _acquire(store, "b", SLOT_B)
    store.release(SLOT_B)
    td.rmi_fails.add(reference("a"))  # the least recently used image, and busy
    caplog.set_level(logging.INFO, logger="chutes_sandbox.image_store")
    await _acquire(store, "c", SLOT_C)
    assert td.evicted == [reference("b")]
    assert sorted(store.readback()["images"]) == [reference("a"), reference("c")]
    messages = [record.getMessage() for record in caplog.records]
    assert any("could not evict " + reference("a") in message for message in messages)
    # when no unheld image can be removed, the fill is image_store_full
    store.release(SLOT_C)
    td.rmi_fails.add(reference("c"))
    with pytest.raises(SlotUnavailable) as raised:
        await _acquire(store, "d", SLOT_B)
    assert raised.value.reason == "image_store_full"
    assert td.evicted == [reference("b")]
    assert sorted(store.readback()["images"]) == [reference("a"), reference("c")]


@pytest.mark.asyncio
async def test_the_full_refusal_logs_the_projects_use_beside_the_tracked_images(
    tmp_path, caplog
):
    td = SharedTD(tmp_path)
    td.offer("a", 3 * GIB)
    td.offer("b", 4 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)
    # layers no image owns (podman lists no image for them, so no sweep can see them)
    td.quota.write(td.store.root / "overlay" / "orphan" / "diff" / "x", 5 * GIB)
    caplog.set_level(logging.INFO, logger="chutes_sandbox.image_store")
    with pytest.raises(SlotUnavailable) as raised:
        await _acquire(store, "b", SLOT_B)
    assert raised.value.reason == "image_store_full"
    messages = [record.getMessage() for record in caplog.records]
    assert any(
        f"project 999 uses {8 * GIB} bytes, its tracked images {3 * GIB} bytes"
        in message
        for message in messages
    ), messages


def test_slot_unavailable_carries_a_closed_reason():
    error = SlotUnavailable("image_store_full")
    assert error.code == "slot_unavailable" and error.reason == "image_store_full"
    with pytest.raises(AssertionError):
        SlotUnavailable("no_cpus_left")


# tracked content only ----------------------------------------------------------------------------


def _after(calls, index, word):
    return any(word in call for call in calls[index + 1 :])


@pytest.mark.parametrize(
    "refusal,error",
    [
        ({"Architecture": "arm64"}, DigestMismatch),
        ({"Digest": "sha256:" + "0" * 64}, DigestMismatch),
        ("inspect", ImagePullFailed),
        ({"Size": None}, ImagePullFailed),
        ({"Id": None}, ImagePullFailed),
    ],
)
@pytest.mark.asyncio
async def test_an_image_pulled_and_then_refused_is_removed_at_once(
    tmp_path, refusal, error
):
    td = SharedTD(tmp_path)
    td.offer("a", 6 * GIB)
    td.offer("b", 6 * GIB)
    if refusal == "inspect":
        td.inspect_fails.add(reference("a"))
    else:
        td.image_overrides[reference("a")] = refusal
    store = await _store(td, quota=10 * GIB)
    with pytest.raises(error):
        await _acquire(store, "a", SLOT_A)
    # removed by podman rmi, the removal checked by listing the store again
    calls = td.podman_calls
    (index,) = [
        i for i, call in enumerate(calls) if call[-2:] == ["rmi", reference("a")]
    ]
    assert _after(calls, index, "images")
    assert td.evicted == [reference("a")] and td.store_images == {}
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes == 0
    assert store.readback()["images"] == [] and store.holds() == set()
    # the next new image has the room (a probe gave image_store_full here)
    await _acquire(store, "b", SLOT_B)
    assert store.readback()["images"] == [reference("b")]


@pytest.mark.asyncio
async def test_a_staging_failure_after_the_pull_removes_the_pulled_image(
    tmp_path, monkeypatch
):
    from chutes_sandbox import pull

    td = SharedTD(tmp_path)
    td.offer("a", GIB)
    store = await _store(td)
    real = pull.remove_staging
    monkeypatch.setattr(pull, "remove_staging", lambda paths: real(paths) and False)
    with pytest.raises(StorageFailed):
        await _acquire(store, "a", SLOT_A)
    assert td.store_images == {} and store.readback()["images"] == []


@pytest.mark.asyncio
async def test_a_refused_image_that_cannot_be_removed_fails_storage_failed(
    tmp_path, caplog
):
    td = SharedTD(tmp_path)
    td.offer("a", GIB)
    td.image_overrides[reference("a")] = {"Architecture": "arm64"}
    td.rmi_fails.add(reference("a"))
    store = await _store(td)
    caplog.set_level(logging.INFO, logger="chutes_sandbox.image_store")
    with pytest.raises(StorageFailed) as raised:
        await _acquire(store, "a", SLOT_A)
    assert isinstance(raised.value.__cause__, DigestMismatch)
    # tried by reference, then by id in the sweep, and the listing still shows it
    targets = [call[-1] for call in td.podman_calls if "rmi" in call]
    assert targets == [reference("a"), image_id(reference("a"))]
    assert any(
        "untracked images" in record.getMessage() and record.levelname == "ERROR"
        for record in caplog.records
    )
    # the next fill's sweep tries again; once podman can remove it, it is reclaimed
    td.rmi_fails.clear()
    td.image_overrides.clear()
    td.offer("b", GIB)
    await _acquire(store, "b", SLOT_B)
    assert td.evicted == [reference("a")]
    assert store.readback()["images"] == [reference("b")]


@pytest.mark.asyncio
async def test_each_fill_first_reclaims_images_the_store_does_not_track(
    tmp_path, caplog
):
    td = SharedTD(tmp_path)
    td.offer("a", 3 * GIB)
    td.offer("b", 6 * GIB)
    store = await _store(td, quota=10 * GIB)
    await _acquire(store, "a", SLOT_A)
    store.release(SLOT_A)  # tracked and unheld: the sweep leaves it
    leftover = td.plant("c", 6 * GIB)  # a pull killed after it committed "c"
    caplog.set_level(logging.INFO, logger="chutes_sandbox.image_store")
    await _acquire(store, "b", SLOT_B)
    assert td.evicted == [leftover]
    assert sorted(store.readback()["images"]) == [reference("a"), reference("b")]
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes == 9 * GIB
    messages = [record.getMessage() for record in caplog.records]
    assert any("reclaimed untracked images" in message for message in messages)
    # the sweep ran before the pull, and removed the leftover by its id
    calls = td.podman_calls
    (index,) = [i for i, call in enumerate(calls) if "rmi" in call]
    assert calls[index][-1] == image_id(leftover)
    assert _after(calls, index, "pull")


@pytest.mark.asyncio
async def test_a_leftover_the_sweep_cannot_remove_fails_the_fill_before_any_pull(
    tmp_path,
):
    td = SharedTD(tmp_path)
    td.offer("a", GIB)
    store = await _store(td)
    td.rmi_fails.add(td.plant("c", 6 * GIB))
    with pytest.raises(StorageFailed):
        await _acquire(store, "a", SLOT_A)
    assert not [call for call in td.podman_calls if "pull" in call]
    assert store.holds() == set()


# the per-slot-copy fallback and idmapped lowers ---------------------------------------------


def test_the_size_rule_follows_the_members_mode_and_its_writable_rule_always_holds():
    """The image's size counts only under the per-slot copy; 512 MiB of writable space within the
    class's quota is the image size rule in both modes; an unknown mode is refused.
    """
    assert LOWER_LAYER_MODES == ss.LOWER_LAYER_MODES == (IDMAPPED_SHARED, PER_SLOT_COPY)
    assert (IDMAPPED_SHARED, PER_SLOT_COPY) == ("idmapped_shared", "per_slot_copy")
    assert FAIL_CLOSED_LOWER_LAYERS == PER_SLOT_COPY
    assert WRITABLE_RESERVE_BYTES == 512 * 1024**2
    assert slot_image_fits(SMALL - WRITABLE_RESERVE_BYTES, SMALL, PER_SLOT_COPY)
    assert not slot_image_fits(SMALL - WRITABLE_RESERVE_BYTES + 1, SMALL, PER_SLOT_COPY)
    with pytest.raises(SlotUnavailable) as raised:
        check_slot_image(SMALL, SMALL, PER_SLOT_COPY)
    assert raised.value.reason == "image_exceeds_slot_class"
    assert "per_slot_copy" in str(raised.value)
    # idmapped_shared: any image size fits, the writable rule alone applies
    check_slot_image(100 * SMALL, SMALL, IDMAPPED_SHARED)
    assert slot_image_fits(100 * LARGE, SMALL, IDMAPPED_SHARED)
    assert slot_image_fits(0, WRITABLE_RESERVE_BYTES, IDMAPPED_SHARED)
    assert not slot_image_fits(0, WRITABLE_RESERVE_BYTES - 1, IDMAPPED_SHARED)
    with pytest.raises(SlotUnavailable) as raised:
        check_slot_image(0, WRITABLE_RESERVE_BYTES - 1024, IDMAPPED_SHARED)
    assert raised.value.reason == "image_exceeds_slot_class"
    for mode in ("shared", "idmapped", None):
        with pytest.raises(ValueError):
            check_slot_image(1, SMALL, mode)


def test_only_a_podman_that_shifts_makes_a_member_idmapped_shared():
    assert lower_layers_mode("true") == IDMAPPED_SHARED
    assert lower_layers_mode("True") == IDMAPPED_SHARED
    for answer in ("false", "", "yes", "1", None, True):
        assert lower_layers_mode(answer) == PER_SLOT_COPY


@pytest.mark.parametrize(
    "shifting,mode", [("true", IDMAPPED_SHARED), ("false", PER_SLOT_COPY)]
)
@pytest.mark.asyncio
async def test_the_claim_detects_the_mode_in_a_cgroup_of_its_own(
    tmp_path, shifting, mode
):
    """``detect_lower_layers``: podman info on the store, in a probe cgroup made for it and
    removed after, without CAP_SYS_RESOURCE; the store applies the mode from then on."""
    td = SharedTD(tmp_path, copies=mode == PER_SLOT_COPY, supports_shifting=shifting)
    td.offer("a", 3 * GIB)
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR)
    assert store.lower_layers == PER_SLOT_COPY  # fail closed until detected
    await store.prepare()
    dropped = len(td.dropped)
    assert await store.detect_lower_layers() == mode
    assert store.lower_layers == mode
    assert store.readback()["lower_layers"] == mode
    assert store.readback()["supports_shifting"] == shifting
    info = [call for call in td.podman_calls if "info" in call]
    assert len(info) == 1
    assert f"--root={td.store.root}" in info[0]
    assert (CAP_SYS_RESOURCE,) in td.dropped[dropped:]
    probe = (
        td.paths.cgroup_root / "chutes-sandboxes" / image_store.LOWER_LAYERS_PROBE_KEY
    )
    assert not probe.exists()
    # the first fill reads podman info no more, and the size rule follows the detected mode
    slot_cgroup(td, SLOT_A)
    if mode == IDMAPPED_SHARED:
        await _acquire(store, "a", SLOT_A, quota=SMALL)
        assert store.holds() == {reference("a")}
    else:
        with pytest.raises(SlotUnavailable) as raised:
            await _acquire(store, "a", SLOT_A, quota=SMALL)
        assert raised.value.reason == "image_exceeds_slot_class"
    assert len([call for call in td.podman_calls if "info" in call]) == 1


@pytest.mark.asyncio
async def test_an_unknown_shifting_answer_fails_closed_and_a_broken_info_fails_the_claim(
    tmp_path,
):
    td = SharedTD(tmp_path, supports_shifting=None)
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR)
    with pytest.raises(StorageFailed):
        await store.detect_lower_layers()  # before prepare
    await store.prepare()
    assert await store.detect_lower_layers() == PER_SLOT_COPY
    assert store.supports_shifting == ""
    for case, failure in (
        ("rc", "podman info"),
        ("not json", "graph status"),
        ("no graph status", "graph status"),
    ):
        td2 = SharedTD(tmp_path / case.replace(" ", "-"))
        td2.info_override = case
        store2 = MemberImageStore(td2.host, quota_bytes=10 * GIB, mirror=MIRROR)
        await store2.prepare()
        with pytest.raises(StorageFailed, match=failure):
            await store2.detect_lower_layers()
        probe = (
            td2.paths.cgroup_root
            / "chutes-sandboxes"
            / image_store.LOWER_LAYERS_PROBE_KEY
        )
        assert not probe.exists()
        assert store2.lower_layers == PER_SLOT_COPY


@pytest.mark.asyncio
async def test_the_claims_probe_removes_only_the_cgroups_it_made(tmp_path):
    """A probe cgroup left by an earlier attempt fails the claim (StorageFailed) and stays; the
    probe removes only what it made. A probe that made the sandboxes' base too removes it with the
    rest."""
    td = SharedTD(tmp_path)
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=MIRROR)
    await store.prepare()
    base = td.paths.cgroup_root / "chutes-sandboxes"
    probe = base / image_store.LOWER_LAYERS_PROBE_KEY
    probe.mkdir(parents=True)
    with pytest.raises(StorageFailed, match="probe's cgroup"):
        await store.detect_lower_layers()
    assert probe.is_dir() and base.is_dir()
    assert store.lower_layers == PER_SLOT_COPY
    probe.rmdir()
    base.rmdir()
    assert await store.detect_lower_layers() == IDMAPPED_SHARED
    assert not base.exists()


def _info(
    shifting="true", version="5.7.0", kernel="7.0.0-30-generic", **extra
) -> bytes:
    status = {"Backing Filesystem": "extfs"}
    if shifting is not None:
        status["Supports shifting"] = shifting
    document = {"store": {"graphStatus": status}, **extra}
    if version is not None:
        document["version"] = {"Version": version, "APIVersion": version}
    if kernel is not None:
        document["host"] = {"kernel": kernel}
    return json.dumps(document).encode()


def test_podman_info_facts_are_the_claims_reading_with_the_version_and_kernel():
    """One parse for the claim and the build (``podman_info_facts``)."""
    assert image_store.podman_info_facts(_info()) == {
        "supports_shifting": "true",
        "podman_version": "5.7.0",
        "kernel_release": "7.0.0-30-generic",
    }
    assert image_store.podman_info_facts(_info("TRUE"))["supports_shifting"] == "true"
    assert image_store.podman_info_facts(_info(None))["supports_shifting"] == ""
    facts = image_store.podman_info_facts(_info(version=None, kernel=None))
    assert facts["podman_version"] is None and facts["kernel_release"] is None
    for broken in (
        b"store: overlay",
        b"{}",
        json.dumps({"store": {"graphStatus": []}}),
    ):
        with pytest.raises(ValueError, match="graph status"):
            image_store.podman_info_facts(broken)


@pytest.mark.parametrize(
    "shifting,mode",
    [("true", IDMAPPED_SHARED), ("false", PER_SLOT_COPY), ("", PER_SLOT_COPY)],
)
def test_the_build_record_takes_the_mode_the_claim_would(shifting, mode):
    record = image_store.build_record(
        image_store.podman_info_facts(_info(shifting if shifting else None))
    )
    assert record == {
        "schema": image_store.BUILD_RECORD_SCHEMA,
        "mode": mode,
        "supports_shifting": shifting,
        "podman_version": "5.7.0",
        "kernel_release": "7.0.0-30-generic",
    }
    assert record["mode"] == lower_layers_mode(shifting)
    assert image_store.provenance_block(record) == {
        "mode": mode,
        "podman_version": "5.7.0",
        "supports_shifting": shifting,
    }


def test_a_build_record_out_of_form_is_refused():
    good = image_store.build_record(image_store.podman_info_facts(_info()))
    cases = {
        "extra key": {**good, "graph_driver": "overlay"},
        "missing key": {k: v for k, v in good.items() if k != "kernel_release"},
        "schema": {**good, "schema": "chutes.sandbox-lower-layers.v1"},
        "mode against the answer": {**good, "mode": PER_SLOT_COPY},
        "copy claimed shared": {**good, "supports_shifting": "false"},
        "answer case": {**good, "supports_shifting": "True"},
        "answer type": {**good, "supports_shifting": True},
        "no version": {**good, "podman_version": None},
        "version form": {**good, "podman_version": "5.7.0 (dev)"},
        "kernel form": {**good, "kernel_release": ""},
        "unknown mode": {**good, "mode": "idmapped"},
    }
    for case, record in cases.items():
        with pytest.raises(ValueError):
            image_store.check_build_record(record)
        with pytest.raises(ValueError):
            image_store.provenance_block(record)
    with pytest.raises(ValueError):
        image_store.build_record(image_store.podman_info_facts(_info(version=None)))
    with pytest.raises(ValueError):
        image_store.build_record(image_store.podman_info_facts(_info(kernel=None)))


@pytest.mark.asyncio
async def test_with_the_fallback_forced_the_copy_is_charged_to_the_slots_quota(
    tmp_path,
):
    td = SharedTD(tmp_path, copies=True)
    td.offer("a", GIB)
    td.offer("b", 2 * GIB)
    store = await _store(td, lower="per_slot_copy")
    # an image that does not fit a small slot with 512 MiB writable is refused before create
    with pytest.raises(SlotUnavailable) as raised:
        await store.acquire(
            image("b"), SLOT_B, sandbox_id=SLOT_B, slot_quota_bytes=SMALL
        )
    assert raised.value.reason == "image_exceeds_slot_class"
    assert store.holds() == set()
    # one that fits runs, its copy charged to the slot's own project
    readback = await store.acquire(
        image("a"), SLOT_A, sandbox_id=SLOT_A, slot_quota_bytes=SMALL
    )
    runtime = {"storage": {"mode": "scratch", "quota_bytes": SMALL, "tmpfs_bytes": 0}}
    await storage.prepare_slot_storage(
        td.host, SLOT_A, 0, runtime, inode_limit=SMALL_INODES
    )
    before = td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes
    slot = td.host.podman(
        SLOT_A, "scratch", image_store=member_store_view(td.paths.run_root)
    )
    result = await slot.run(
        "create",
        "--name=sbx-a",
        "--uidmap=0:1000000:65536",
        readback["reference"],
        "true",
    )
    assert result.rc == 0
    used = storage.readback_slot_storage(
        td.host, SLOT_A, 0, runtime, inode_limit=SMALL_INODES
    )["used_bytes"]
    assert GIB <= used < GIB + WRITABLE_RESERVE_BYTES
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes == before


@pytest.mark.asyncio
async def test_with_idmapped_lowers_two_slots_run_one_image_with_no_per_slot_copy(
    tmp_path,
):
    td = SharedTD(tmp_path, copies=False, supports_shifting="true")
    td.offer("a", 3 * GIB)
    store = await _store(td, lower=IDMAPPED_SHARED)
    view = member_store_view(td.paths.run_root)
    # no size refusal: a 3 GiB image runs in 2 GiB slots, since nothing is copied
    for index, slot_id in enumerate((SLOT_A, SLOT_B)):
        readback = await store.acquire(
            image("a"), slot_id, sandbox_id=slot_id, slot_quota_bytes=SMALL
        )
        runtime = {
            "storage": {"mode": "scratch", "quota_bytes": SMALL, "tmpfs_bytes": 0}
        }
        await storage.prepare_slot_storage(
            td.host, slot_id, index, runtime, inode_limit=SMALL_INODES
        )
        base = 1000000 + 65536 * index
        result = await td.host.podman(slot_id, "scratch", image_store=view).run(
            "create",
            f"--name=sbx-{index}",
            f"--uidmap=0:{base}:65536",
            readback["reference"],
            "true",
        )
        assert result.rc == 0
        used = storage.readback_slot_storage(
            td.host, slot_id, index, runtime, inode_limit=SMALL_INODES
        )
        assert used["used_bytes"] < 64 * 1024**2
    assert td.store_images == {reference("a"): (3 * GIB, 1)}
    assert store.readback()["supports_shifting"] == "true"
    # the store was filled once
    assert [call for call in td.podman_calls if "pull" in call] and len(
        [call for call in td.podman_calls if "pull" in call]
    ) == 1


@pytest.mark.asyncio
async def test_an_undetected_idmapped_store_refuses_a_podman_that_cannot_shift(
    tmp_path,
):
    td = SharedTD(tmp_path, copies=True, supports_shifting="false")
    td.offer("a", GIB)
    store = await _store(td, lower=IDMAPPED_SHARED)
    with pytest.raises(ReadbackMismatch):
        await _acquire(store, "a", SLOT_A)
    assert td.store_images == {}
    # the fallback records what podman reported and goes on
    td2 = SharedTD(tmp_path / "fallback", copies=True, supports_shifting="false")
    td2.offer("a", GIB)
    store2 = await _store(td2, lower="per_slot_copy")
    await _acquire(store2, "a", SLOT_A)
    assert store2.readback()["supports_shifting"] == "false"


# the gate -----------------------------------------------------------------------------------------


def _measurement(
    shifting="true",
    store_inodes=4000,
    inodes=(3, 3),
    bases=(1000000, 1065536),
    runs=((0, "0:0"), (0, "0:0")),
):
    return {
        "schema": image_store.MEASUREMENT_SCHEMA,
        "supports_shifting": shifting,
        "store_inodes": store_inodes,
        "slots": [
            {
                "index": index,
                "uid_base": base,
                "inodes": count,
                "run_rc": run_rc,
                "owner": owner,
            }
            for index, (base, count, (run_rc, owner)) in enumerate(
                zip(bases, inodes, runs)
            )
        ],
    }


def test_the_gate_decides_idmapped_or_per_slot_copy_and_never_guesses():
    assert decide_lower_layers(_measurement()) == "idmapped_shared"
    assert decide_lower_layers(_measurement(inodes=(4001, 4001))) == "per_slot_copy"
    assert (
        decide_lower_layers(_measurement(shifting="false", inodes=(4001, 4001)))
        == "per_slot_copy"
    )
    # shifting reported but a copy made anyway: the copy decides
    assert decide_lower_layers(_measurement(inodes=(3990, 3990))) == "per_slot_copy"
    for bad in (
        _measurement(shifting="false"),  # no shifting and no copy: inconsistent
        _measurement(inodes=(3, 3000)),  # one slot copied, the other not
        _measurement(store_inodes=10),  # too small an image to tell
        _measurement(bases=(1000000, 1000000)),  # one uid map
        {**_measurement(), "slots": _measurement()["slots"][:1]},
        {**_measurement(), "schema": "other"},
    ):
        with pytest.raises(ValueError):
            decide_lower_layers(bad)


def test_the_gate_records_idmapped_only_when_both_containers_ran_with_the_map():
    """No copy and shifting are not enough: each slot's container ran from the shared lowers
    and saw the probe file as root's."""
    unmapped = (0, "65534:65534")
    for runs in (
        ((0, "0:0"), (1, "")),  # the second container did not run
        ((None, ""), (0, "0:0")),  # the run did not finish
        (unmapped, unmapped),  # ran, but the files are not mapped
        ((False, "0:0"), (0, "0:0")),  # not an exit status
    ):
        with pytest.raises(ValueError, match="runs"):
            decide_lower_layers(_measurement(runs=runs))
    no_runs = _measurement()
    for slot in no_runs["slots"]:
        del slot["run_rc"], slot["owner"]
    with pytest.raises(ValueError):
        decide_lower_layers(no_runs)
    # a copy is the fallback whatever the run gave: nothing is shared to prove
    copied = _measurement(inodes=(4001, 4001), runs=((1, ""), (1, "")))
    assert decide_lower_layers(copied) == "per_slot_copy"


def test_the_measurement_record_carries_its_decision_or_why_not():
    record = image_store.lower_layers_measurement(
        supports_shifting="true",
        store_inodes=4000,
        store_bytes=GIB,
        image={"reference": reference("a")},
        slots=_measurement()["slots"],
        graph_options={"overlay.mountopt": "nodev"},
        environment={"kernel": "7.0.0-30-generic", "podman": "5.7.0"},
    )
    assert record["schema"] == "chutes.sandbox-lower-layers.v1"
    assert record["decision"] == "idmapped_shared" and record["inconclusive"] is None
    record = image_store.lower_layers_measurement(
        supports_shifting="true",
        store_inodes=10,
        store_bytes=GIB,
        image={},
        slots=[],
        graph_options={},
        environment={},
    )
    assert record["decision"] is None and "inodes" in record["inconclusive"]


@pytest.mark.parametrize(
    "copies,shifting,decision",
    [(True, "false", "per_slot_copy"), (False, "true", "idmapped_shared")],
)
@pytest.mark.asyncio
async def test_the_measurement_tool_records_the_gate_on_a_member(
    tmp_path, copies, shifting, decision
):
    """The live gate's driver on the fake member: the data-disk size, the lower-layer decision
    from two slots with different uid maps, and the storage options of an isolated store kept
    by a shared slot."""
    import measure_shared_storage as tool

    td = SharedTD(
        tmp_path, copies=copies, supports_shifting=shifting, scratch_total=100 * GIB
    )
    td.offer("a", GIB, files=1200)
    ids = iter([SLOT_A, SLOT_B, SLOT_C])
    record = await tool.measure(
        td.host,
        image=image("a"),
        mirror=MIRROR,
        scratch_min_bytes=94489280512,
        store_quota_bytes=34359738368,
        new_id=lambda: next(ids),
    )
    assert record["schema"] == "chutes.sandbox-shared-storage-measurement.v1"
    assert record["scratch"]["fits"] is True
    assert record["scratch"]["total_bytes"] == 100 * GIB
    lower = record["lower_layers"]
    assert lower["decision"] == decision, lower
    assert [slot["uid_base"] for slot in lower["slots"]] == [1000000, 1065536]
    assert lower["environment"]["podman"] == "5.7.0"
    assert record["graph_options"]["isolated_options_kept"] is True
    assert record["passed"] is True
    creates = [call for call in td.podman_calls if "create" in call]
    assert [item for item in creates[0] if item.startswith("--uidmap")] == [
        "--uidmap=0:1000000:65536"
    ]
    assert [item for item in creates[1] if item.startswith("--uidmap")] == [
        "--uidmap=0:1065536:65536"
    ]
    for create in creates:
        assert "--network=none" in create
        assert create[-4:] == ["stat", "-c", "%u:%g", "/etc/passwd"]
    # each container ran, and its exit status and probe owner are in its slot's entry
    assert td.started == ["k9-measure-0", "k9-measure-1"]
    for slot in lower["slots"]:
        assert slot["run_rc"] == 0 and slot["owner"] == "0:0"
        assert slot["probe_path"] == "/etc/passwd"
    json.dumps(record)  # the record is JSON


@pytest.mark.parametrize("start_rc,owner", [(1, ""), (0, "65534:65534")])
@pytest.mark.asyncio
async def test_the_measurement_tool_gives_no_idmapped_decision_without_a_mapped_run(
    tmp_path, start_rc, owner
):
    """Shifting and no copy, but a container that cannot start or sees unmapped files: the
    measurement is inconclusive and does not pass."""
    import measure_shared_storage as tool

    td = SharedTD(tmp_path, copies=False, supports_shifting="true")
    td.start_rc, td.run_owner = start_rc, owner
    td.offer("a", GIB, files=1200)
    ids = iter([SLOT_A, SLOT_B, SLOT_C])
    record = await tool.measure(
        td.host,
        image=image("a"),
        mirror=MIRROR,
        scratch_min_bytes=94489280512,
        store_quota_bytes=34359738368,
        new_id=lambda: next(ids),
    )
    lower = record["lower_layers"]
    assert lower["decision"] is None and "runs" in lower["inconclusive"]
    assert [slot["run_rc"] for slot in lower["slots"]] == [start_rc, start_rc]
    assert record["passed"] is False


@pytest.mark.asyncio
async def test_the_measurement_fails_a_small_data_disk_or_dropped_storage_options(
    tmp_path,
):
    import measure_shared_storage as tool

    td = SharedTD(tmp_path, scratch_total=80 * GIB)
    td.offer("a", GIB, files=1200)
    ids = iter([SLOT_A, SLOT_B, SLOT_C])
    record = await tool.measure(
        td.host,
        image=image("a"),
        mirror=MIRROR,
        scratch_min_bytes=94489280512,
        store_quota_bytes=34359738368,
        new_id=lambda: next(ids),
    )
    assert record["scratch"]["fits"] is False and record["passed"] is False
    assert tool.options_kept(
        {"overlay.mountopt": "nodev"}, {"overlay.mountopt": "nodev", "x": 1}
    )
    assert not tool.options_kept(
        {"overlay.mountopt": "nodev,metacopy=on"}, {"overlay.mountopt": "nodev"}
    )


# The store's inode limit ------------------------------------------------------


@pytest.mark.asyncio
async def test_the_stores_inode_limit_is_read_back(tmp_path):
    td = SharedTD(tmp_path)
    store = await _store(td, quota=1024**3)
    assert store.readback()["inode_limit"] == 65536
    td.quota.inode_limits[999] = 0
    with pytest.raises(ReadbackMismatch):
        store.readback()


@pytest.mark.asyncio
async def test_an_image_of_more_files_than_the_stores_inodes_is_image_store_full(
    tmp_path,
):
    """The store runs out of inodes as it runs out of bytes: a pull that would take more files
    than the store's inode limit (its quota over 16 KiB per inode) is refused EDQUOT, the store
    evicts what it can, and with nothing to evict the start fails image_store_full. The
    scratch's other inodes stay its slots'."""
    td = SharedTD(tmp_path)
    td.offer(
        "a", 4096, files=80
    )  # 80 files in 4 KiB: within the bytes, past the inodes
    store = await _store(td, quota=1024**2)  # 64 inodes
    with pytest.raises(SlotUnavailable) as raised:
        await _acquire(store, "a", SLOT_A)
    assert raised.value.reason == "image_store_full"
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_inodes <= 64
    assert store.holds() == set()

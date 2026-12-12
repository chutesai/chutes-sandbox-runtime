"""Prepared slots under slot tokens, the agent's side (``chutes_sandbox.warm``) on the
shared-member fake: preparation (cgroup, store and quota, namespace, images held in the member image
store, the egress instance's memory limit, the egress socket and the warm sandboxd), take, the
handoff, the egress start, and teardown. Function-based tests.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from chutes_sandbox import launch, warm
from chutes_sandbox.errors import ReadbackMismatch, SessionFailed, SlotUnavailable
from chutes_sandbox.image_store import MemberImageStore
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.config import CREDENTIAL_NAMES
from chutes_sandboxd.handoff import HandoffServer

from .fakes import START
from .storage_fakes import GIB, SharedTD, image, reference

# The shared TDX shape the prepared slots are of (each class's inode limit).
TDX_SHARED = ss.SHAPES_V4[("tdx", "c3-standard-8")]

SANDBOX_ID = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
MEDIUM_QUOTA = ss.RUNTIME_POLICIES_V3["medium"]["storage"]["quota_bytes"]


async def _member(tmp_path, **kwargs):
    td = SharedTD(tmp_path, **kwargs)
    # A short runtime root: the handoff socket's path stays within AF_UNIX's 108 bytes.
    td.paths.run_root = tmp_path / "r"
    td.paths.run_root.mkdir()
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=START["mirror"])
    await store.prepare()
    td.offer("a", GIB)
    td.offer("b", GIB)
    return td, store, warm.WarmSlots(td.host, row=TDX_SHARED, image_store=store)


def _files() -> dict:
    return {name: f"{name}\n".encode() for name in CREDENTIAL_NAMES}


# preparation -----------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_member_v2_prepared_slot_sets_its_sandboxds_share_before_it_starts(
    tmp_path,
):
    """A prepared slot of a member v2 sets its warm sandboxd unit's MemoryMax, the slot's share of
    chutes-control.slice (SLOT_CONTROL_BYTES), before the unit starts, and reads it back; its
    teardown removes the drop-in, as the egress instance's."""
    td = SharedTD(tmp_path)
    td.paths.run_root = tmp_path / "r"
    td.paths.run_root.mkdir()
    store = MemberImageStore(td.host, quota_bytes=10 * GIB, mirror=START["mirror"])
    await store.prepare()
    td.offer("a", GIB)
    slots = warm.WarmSlots(
        td.host,
        row=ss.SHAPES_MEMBER_V2[("tdx", "c3-standard-8")],
        image_store=store,
        member_version=2,
    )
    slot = await slots.prepare(
        index=3, slot_class="medium", cpuset="2", images=[image("a")]
    )
    unit = f"chutes-sandboxd-warm@{slot.token}.service"
    share = launch.sandboxd_slot_memory_bytes(2)
    assert td.properties[unit] == {"MemoryMax": str(share)}
    calls = [" ".join(call) for call in td.calls]
    set_at = calls.index(f"systemctl set-property --runtime {unit} MemoryMax={share}")
    assert calls.index(f"systemctl show -pMemoryMax {unit}") > set_at
    assert set_at < calls.index(f"systemctl start {unit}")
    # Once it has started, its sandboxd's own sets lack CAP_SYS_RESOURCE (read back from its main
    # process)
    assert calls.index(f"systemctl start {unit}") < calls.index(
        f"systemctl show -pMainPID {unit}"
    )
    drop_in = launch.runtime_property_dir(td.host, unit)
    drop_in.mkdir(parents=True, exist_ok=True)
    await slots.discard(slot)
    assert not drop_in.exists()


@pytest.mark.asyncio
async def test_a_prepared_slot_makes_its_objects_under_its_token(tmp_path):
    td, store, slots = await _member(tmp_path)
    slot = await slots.prepare(
        index=3, slot_class="medium", cpuset="2", images=[image("a")]
    )
    token = "slot-3-0"
    assert slot.token == token and slot.state == "ready" and slot.port == 8103
    # 1. the cgroup, by the token, with the class's controls and the slot's CPU group
    cgroup = td.paths.cgroup_root / "chutes-sandboxes" / token
    assert (cgroup / "cpuset.cpus").read_text() == "2"
    assert (cgroup / "cpu.max").read_text() == "100000 100000"
    assert (cgroup / "memory.max").read_text() == "4294967296"
    assert (cgroup / "pids.max").read_text() == "2048"
    assert (cgroup / "pull").is_dir() and (cgroup / "helpers").is_dir()
    # 2. the store, by the token, under project 1003 and the class's quota
    root = td.paths.scratch_root / token
    assert td.quota.project_of(root) == (1003, True)
    assert td.quota.limits[1003] == MEDIUM_QUOTA
    # 3. the namespace sbx-<token> and its table
    assert f"sbx-{token}" in td.netns
    assert str(td.paths.etc_sandbox / "sbx_egress.nft") in td.loaded_tables
    # 4. the image, held by the token in the member image store
    assert store.holds() == {reference("a")}
    assert slot.images == (reference("a"),)
    # 5. the egress instance's own limit, then the egress socket and the warm sandboxd
    egress = f"chutes-sandbox-egress@{token}.service"
    assert td.properties[egress] == {"MemoryMax": str(ss.SLOT_EGRESS_BYTES)}
    starts = [call[2] for call in td.calls if call[:2] == ["systemctl", "start"]]
    assert starts == [
        f"chutes-sandbox-egress@{token}.socket",
        f"chutes-sandboxd-warm@{token}.service",
        # The egress service, after the sandboxd that binds its link socket
        f"chutes-sandbox-egress@{token}.service",
    ]
    order = [" ".join(call[:3]) for call in td.calls if call[0] == "systemctl"]
    assert order.index("systemctl set-property --runtime") < order.index(
        f"systemctl start chutes-sandbox-egress@{token}.socket"
    )
    # 4b: the container of its first image with the image's default process, created (never started)
    # in the slot's objects under the token's name and read back
    assert slot.container is not None
    assert slot.container.manifest_digest == image("a")["manifest_digest"]
    created = td.created_by_name[f"sbx-{token}"]
    assert f"--cgroup-parent=/chutes-sandboxes/{token}" in created
    assert f"--network=ns:/run/netns/sbx-{token}" in created
    assert "--cpuset-cpus=2" in created
    assert not any(
        item.startswith(("--user=", "--workdir=", "--env=")) for item in created
    )
    assert tuple(created[created.index("create") :]) == slot.container.arguments
    assert td.started == []  # created, never started
    # nothing of any sandbox: no credentials, no session
    assert not (td.paths.run_root / token / "creds").exists()


@pytest.mark.asyncio
async def test_an_index_takes_its_next_generation_and_is_never_prepared_twice(tmp_path):
    td, _store, slots = await _member(tmp_path)
    first = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    with pytest.raises(ValueError, match="slot 3 is in use"):
        await slots.prepare(index=3, slot_class="small", cpuset="1")
    await slots.discard(first)
    second = await slots.prepare(index=3, slot_class="small", cpuset="1")
    assert (first.token, second.token) == ("slot-3-0", "slot-3-1")
    assert first.state == "discarded" and second.state == "ready"
    other = await slots.prepare(index=4, slot_class="large", cpuset="3-5")
    assert other.token == "slot-4-0"
    with pytest.raises(ValueError, match="unknown slot class"):
        await slots.prepare(index=5, slot_class="huge", cpuset="6")


@pytest.mark.asyncio
async def test_a_failed_preparation_is_torn_down_and_frees_its_index(
    tmp_path, monkeypatch
):
    td, store, slots = await _member(tmp_path)
    torn = []
    real_teardown = warm.teardown

    async def teardown(host, slot, image_store=None):
        torn.append(slot)
        return await real_teardown(host, slot, image_store)

    monkeypatch.setattr(warm, "teardown", teardown)
    td.fail("systemctl start chutes-sandboxd-warm@slot-3-0.service")
    with pytest.raises(SessionFailed, match="did not start"):
        await slots.prepare(
            index=3, slot_class="medium", cpuset="2", images=[image("a")]
        )
    (slot,) = torn
    assert slot.state == "discarded"
    assert slot.teardown == dict.fromkeys(warm.TEARDOWN_KEYS, "removed")
    assert slots.slots == {}  # forgotten: it holds nothing
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / "slot-3-0").exists()
    assert not (td.paths.scratch_root / "slot-3-0").exists()
    assert "sbx-slot-3-0" not in td.netns
    assert store.holds() == set()  # the image is no longer held, so it may be evicted
    td.failures.clear()
    again = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    assert again.token == "slot-3-1" and again.state == "ready"


@pytest.mark.asyncio
async def test_a_preparation_whose_image_cannot_fit_fails_slot_unavailable(tmp_path):
    td, store, slots = await _member(tmp_path)
    td.offer("c", 20 * GIB)  # larger than the 10 GiB store
    with pytest.raises(SlotUnavailable):
        await slots.prepare(
            index=3, slot_class="large", cpuset="3-5", images=[image("c")]
        )
    assert slots.live() == []


@pytest.mark.asyncio
async def test_an_egress_limit_that_does_not_read_back_fails_the_preparation(tmp_path):
    td, _store, slots = await _member(tmp_path)
    original = td.run

    async def run(argv, timeout=None, input=None):
        if argv[:2] == ["systemctl", "show"]:
            td.calls.append(list(argv))
            from chutes_sandbox.host import CommandResult

            return CommandResult(0, "MemoryMax=infinity\n", "")
        return await original(argv, timeout, input)

    td.host.runner = run
    with pytest.raises(ReadbackMismatch, match="MemoryMax reads back 'infinity'"):
        await slots.prepare(index=3, slot_class="medium", cpuset="2")
    assert slots.slots == {} and slots.live() == []


@pytest.mark.asyncio
async def test_the_egress_limit_is_set_and_read_back_with_k8s_commands(tmp_path):
    """The commands of the ``launch.set_egress_memory`` (``launch.set_properties``), so the
    merged fakes and either function serve a prepared slot alike."""
    td, _store, slots = await _member(tmp_path)
    await slots.prepare(index=3, slot_class="medium", cpuset="2")
    unit = "chutes-sandbox-egress@slot-3-0.service"
    limit = ["systemctl", "set-property", "--runtime", unit]
    calls = [
        call for call in td.calls if call[:2] in (limit[:2], ["systemctl", "show"])
    ]
    assert calls == [
        [*limit, f"MemoryMax={ss.SLOT_EGRESS_BYTES}"],
        ["systemctl", "show", "-pMemoryMax", unit],
    ]


# take ------------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_take_gives_a_ready_slot_of_the_class_preferring_one_holding_the_image(
    tmp_path,
):
    td, _store, slots = await _member(tmp_path)
    await slots.prepare(index=1, slot_class="medium", cpuset="1")
    await slots.prepare(index=2, slot_class="medium", cpuset="2", images=[image("b")])
    await slots.prepare(index=3, slot_class="small", cpuset="3")
    assert slots.take("large", SANDBOX_ID) is None
    taken = slots.take("medium", SANDBOX_ID, image_reference=reference("b"))
    assert (taken.index, taken.state, taken.sandbox_id) == (2, "taken", SANDBOX_ID)
    lowest = slots.take("medium", "0c9a3e57-2f6b-4b1d-9a8e-6f7d5c4b3a21")
    assert lowest.index == 1
    assert slots.take("medium", SANDBOX_ID) is None
    assert [slot.index for slot in slots.ready()] == [3]
    assert sorted(slot.index for slot in slots.live()) == [1, 2, 3]


@pytest.mark.asyncio
async def test_a_start_naming_a_slot_index_takes_only_that_prepared_slot(tmp_path):
    td, _store, slots = await _member(tmp_path)
    await slots.prepare(index=1, slot_class="medium", cpuset="1")
    await slots.prepare(index=2, slot_class="small", cpuset="2")
    assert slots.take("medium", SANDBOX_ID, index=2) is None  # another class
    assert slots.take("medium", SANDBOX_ID, index=5) is None  # not prepared
    assert slots.take("small", SANDBOX_ID, index=2).token == "slot-2-0"
    assert slots.take("small", SANDBOX_ID, index=2) is None  # taken once
    assert [slot.index for slot in slots.ready()] == [1]


@pytest.mark.asyncio
async def test_a_sandbox_never_takes_a_second_prepared_slot(tmp_path):
    td, _store, slots = await _member(tmp_path)
    await slots.prepare(index=1, slot_class="medium", cpuset="1")
    await slots.prepare(index=2, slot_class="medium", cpuset="2")
    first = slots.take("medium", SANDBOX_ID)
    assert slots.take("medium", SANDBOX_ID) is None
    assert slots.take("medium", SANDBOX_ID, index=2) is None
    assert slots.by_sandbox_id(SANDBOX_ID) is first
    assert [slot.index for slot in slots.ready()] == [2]


# the handoff and the egress start --------------------------------------------------------------------


async def _waiting_sandboxd(td, token, *, answer=True):
    server = HandoffServer(
        token, CREDENTIAL_NAMES, run_root=td.paths.run_root, peer_ok=lambda writer: True
    )
    await server.start()

    async def sandboxd():
        files = await server.receive()
        await server.answer(answer, "" if answer else "launch inputs disagree: x")
        return files

    return asyncio.ensure_future(sandboxd())


@pytest.mark.asyncio
async def test_the_handoff_sends_the_seven_files_and_waits_for_the_answer(tmp_path):
    td, _store, slots = await _member(tmp_path)
    slot = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    # the slot's egress service started with the slot, before any handoff
    assert td.units[f"chutes-sandbox-egress@{slot.token}.service"] == "active"
    sandboxd = await _waiting_sandboxd(td, slot.token)
    with pytest.raises(SessionFailed, match="not a taken prepared slot"):
        await warm.hand_off(td.host, slot, _files())
    slots.take("medium", SANDBOX_ID)
    starts = sum(1 for call in td.calls if call[:2] == ["systemctl", "start"])
    await warm.hand_off(td.host, slot, _files())
    assert await sandboxd == _files()
    # the handoff starts no unit
    assert sum(1 for call in td.calls if call[:2] == ["systemctl", "start"]) == starts
    # the warm start staged nothing on disk
    assert not (td.paths.run_root / slot.token / "creds").exists()


@pytest.mark.asyncio
async def test_a_refused_or_missing_handoff_fails_the_start(tmp_path):
    td, _store, slots = await _member(tmp_path)
    slot = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    slots.take("medium", SANDBOX_ID)
    with pytest.raises(SessionFailed, match="not waiting for its handoff"):
        await warm.hand_off(td.host, slot, _files())  # its sandboxd is not listening
    sandboxd = await _waiting_sandboxd(td, slot.token, answer=False)
    with pytest.raises(
        SessionFailed, match="refused its handoff.*launch inputs disagree"
    ):
        await warm.hand_off(td.host, slot, _files())
    await sandboxd


@pytest.mark.asyncio
async def test_a_handoff_that_is_never_answered_fails_in_bounded_time(tmp_path):
    td, _store, slots = await _member(tmp_path)
    slot = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    slots.take("medium", SANDBOX_ID)
    server = HandoffServer(
        slot.token, CREDENTIAL_NAMES, run_root=td.paths.run_root, peer_ok=lambda w: True
    )
    await server.start()
    with pytest.raises(SessionFailed, match="did not answer its handoff"):
        await warm.hand_off(td.host, slot, _files(), answer_seconds=0.2)
    await server.close()


# teardown --------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_discard_removes_every_object_of_a_slot_no_start_took(tmp_path):
    td, store, slots = await _member(tmp_path)
    slot = await slots.prepare(
        index=3, slot_class="medium", cpuset="2", images=[image("a")]
    )
    token = slot.token
    (td.paths.scratch_root / token / "layer").write_bytes(b"x" * 4096)
    result = await slots.discard(slot)
    assert result == dict.fromkeys(warm.TEARDOWN_KEYS, "removed")
    assert slot.state == "discarded" and slots.live() == []
    for unit in (
        f"chutes-sandboxd-warm@{token}.service",
        f"chutes-sandbox-egress@{token}.service",
        f"chutes-sandbox-egress@{token}.socket",
    ):
        assert td.units.get(unit, "inactive") == "inactive", unit
    assert f"sbx-{token}" not in td.netns
    assert not (td.paths.scratch_root / token).exists()
    assert td.quota.usage("/dev/mapper/chutes-scratch", 1003).used_bytes == 0
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / token).exists()
    assert not td.host.paths.slot_dir(3).exists()
    assert store.holds() == set()
    with pytest.raises(ValueError, match="not ready"):
        await slots.discard(slot)


@pytest.mark.asyncio
async def test_a_slots_teardown_removes_its_egress_memory_drop_in(tmp_path):
    """As a cold slot's teardown (``launch.remove_egress_memory``): the egress instance's runtime
    ``MemoryMax`` drop-in goes with the slot, discarded or taken, so none build up on /run over a
    member's life."""
    td, _store, slots = await _member(tmp_path)

    def dropin(slot) -> Path:
        return launch.runtime_property_dir(
            td.host, f"chutes-sandbox-egress@{slot.token}.service"
        )

    untaken = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    taken = await slots.prepare(index=4, slot_class="medium", cpuset="3")
    assert dropin(untaken).is_dir() and dropin(taken).is_dir()
    await slots.discard(untaken)
    assert not dropin(untaken).exists() and dropin(taken).is_dir()
    slots.take("medium", SANDBOX_ID, index=4)
    await slots.teardown(taken)
    assert not dropin(taken).exists()


@pytest.mark.asyncio
async def test_a_failed_store_teardown_quarantines_the_index_and_keeps_its_images(
    tmp_path,
):
    td, store, slots = await _member(tmp_path)
    slot = await slots.prepare(
        index=3, slot_class="medium", cpuset="2", images=[image("a")]
    )
    td.rm_fails.add(str(td.paths.scratch_root / slot.token))
    result = await slots.discard(slot)
    assert result["storage"] == "failed"
    assert slot.state == "failed"
    assert store.holds() == {reference("a")}  # its overlay may still use the image
    assert [held.index for held in slots.live()] == [3]
    with pytest.raises(ValueError, match="slot 3 is in use"):
        await slots.prepare(index=3, slot_class="medium", cpuset="2")


@pytest.mark.asyncio
async def test_a_taken_slots_teardown_removes_its_container_by_its_sandbox_id(tmp_path):
    td, _store, slots = await _member(tmp_path)
    slot = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    slots.take("medium", SANDBOX_ID)
    assert slots.by_sandbox_id(SANDBOX_ID) is slot
    with pytest.raises(ValueError, match="not ready"):
        await slots.discard(slot)  # a taken slot is torn down, not discarded
    result = await slots.teardown(slot)
    assert result == dict.fromkeys(warm.TEARDOWN_KEYS, "removed")
    removals = [call for call in td.podman_calls if "rm" in call]
    # both names a container of the slot may have, missing ones ignored
    assert removals and removals[-1][-2:] == [f"sbx-{slot.token}", f"sbx-{SANDBOX_ID}"]
    assert "--ignore" in removals[-1]
    assert f"--root={td.paths.scratch_root / slot.token}" in removals[-1]
    # released and forgotten: its index is free for the next generation (its slot_close is
    # release_slot's)
    assert slot.state == "released" and slots.live() == []
    assert slots.slots == {} and slots.by_sandbox_id(SANDBOX_ID) is None
    with pytest.raises(ValueError, match="not a taken slot"):
        await slots.teardown(slot)
    assert (
        await slots.prepare(index=3, slot_class="small", cpuset="1")
    ).token == "slot-3-1"


@pytest.mark.asyncio
async def test_a_container_that_cannot_be_removed_quarantines_the_taken_slot(tmp_path):
    td, _store, slots = await _member(tmp_path)
    slot = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    slots.take("medium", SANDBOX_ID)
    td.fail("podman rm --force --ignore --time=0", stderr="device busy")
    result = await slots.teardown(slot)
    assert result["container"] == "failed"
    assert slot.state == "failed" and [held.index for held in slots.live()] == [3]
    # kept: the quarantined index stays held, and release_slot still finds its sandbox's slot
    assert slots.slots == {slot.token: slot}
    assert slots.by_sandbox_id(SANDBOX_ID) is slot


@pytest.mark.asyncio
async def test_a_taken_slot_held_at_its_process_limit_is_killed_by_its_cgroup(tmp_path):
    """A prepared slot (its objects by its token): the slot's cgroup is killed by
    the agent's own write and empty before the teardown's ``podman rm`` starts, which could
    not start threads in a cgroup its container holds at ``pids.max``."""
    from .fakes import FakeProcess, FakeSlotCgroup

    td, _store, slots = await _member(tmp_path)
    slot = await slots.prepare(index=3, slot_class="medium", cpuset="2")
    slots.take("medium", SANDBOX_ID)
    cgroup = FakeSlotCgroup(td.paths.cgroup_root / "chutes-sandboxes" / slot.token)
    spawn = td.host.podman_spawner
    seen = []

    async def limited(*argv, **kwargs):
        seen.append((list(cgroup.killed), set(cgroup.alive)))
        if cgroup.at_limit:
            return FakeProcess(
                rc=2, stderr=b"runtime: failed to create new OS thread (errno=11)"
            )
        return await spawn(*argv, **kwargs)

    td.host.podman_spawner = limited
    kernel = asyncio.ensure_future(cgroup.kernel())
    try:
        result = await slots.teardown(slot)
    finally:
        kernel.cancel()
    assert result == dict.fromkeys(warm.TEARDOWN_KEYS, "removed")
    assert seen == [([cgroup.parent], set())]
    assert slot.state == "released"


@pytest.mark.asyncio
async def test_the_registry_forgets_finished_slots_however_many_sandboxes_ran(tmp_path):
    """A member that serves many short warm sandboxes keeps only the slots
    that still hold capacity, so take, prepare and live stay O(slots), not O(history).
    """
    td, _store, slots = await _member(tmp_path)
    ids = [f"6a1b2c3d-4e5f-4a6b-8c7d-{n:012x}" for n in range(40)]
    for n, sandbox_id in enumerate(ids):
        slot = await slots.prepare(index=3, slot_class="small", cpuset="1")
        assert slot.token == f"slot-3-{n}"
        if n % 2:
            await slots.discard(slot)
        else:
            assert slots.take("small", sandbox_id) is slot
            await slots.teardown(slot)
        assert slots.slots == {}
    assert all(slots.by_sandbox_id(sandbox_id) is None for sandbox_id in ids)
    kept = await slots.prepare(index=4, slot_class="small", cpuset="1")
    assert slots.slots == {kept.token: kept} and slots.live() == [kept]


# sandboxd.json ---------------------------------------------------------------------------------------


def test_a_prepared_slots_sandboxd_json_names_its_token_and_port():
    """A prepared slot's sandboxd.json is a shared slot's (``ledger_open`` and ``image_store``)
    plus its token as ``object_key``; a cold one names no object key, and an object key without the
    shared slot's keys is refused."""
    link = {"seq": 4, "sha256": "ab" * 32}
    view = Path("/run/chutes-sandbox/member-images/view")
    config = json.loads(
        launch.launch_config(
            SANDBOX_ID,
            "10.80.0.23",
            "scratch",
            listen_port=8103,
            ledger_open=link,
            image_store=view,
            object_key="slot-3-0",
        )
    )
    assert config == {
        "image_store": str(view),
        "ledger_open": link,
        "listen_host": "10.80.0.23",
        "listen_port": 8103,
        "object_key": "slot-3-0",
        "sandbox_id": SANDBOX_ID,
        "storage_mode": "scratch",
    }
    cold = json.loads(launch.launch_config(SANDBOX_ID, "10.80.0.23", "tmpfs"))
    assert "object_key" not in cold and cold["listen_port"] == 8002
    with pytest.raises(SessionFailed, match="prepared slot"):
        launch.launch_config(
            SANDBOX_ID, "10.80.0.23", "scratch", listen_port=8103, object_key="slot-3-0"
        )


@pytest.mark.asyncio
async def test_a_prepared_slot_whose_sandboxd_holds_cap_sys_resource_is_torn_down(
    tmp_path,
):
    """A prepared slot's sandboxd that still holds the capability fails the preparation
    (readback_mismatch), which tears the slot down."""
    td, store, _slots = await _member(tmp_path)
    slots = warm.WarmSlots(
        td.host,
        row=ss.SHAPES_MEMBER_V2[("tdx", "c3-standard-8")],
        image_store=store,
        member_version=2,
    )
    td.sandboxd_caps = 0x000001FFFFFFFFFF
    with pytest.raises(ReadbackMismatch, match="CAP_SYS_RESOURCE"):
        await slots.prepare(
            index=3, slot_class="medium", cpuset="2", images=[image("a")]
        )
    assert td.units.get("chutes-sandboxd-warm@slot-3-0.service") != "active"

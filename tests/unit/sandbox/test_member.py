"""The shared member's controller on a fake shared TD.

``claim_member``, ``start_sandbox``, ``release_slot`` and ``release_member`` run on
``member_fakes.MemberTD``: memberd is the real ledger behind its real local socket, launched by
memberd's own launch check over what the agent staged; each slot's sandboxd launch is checked by
sandboxd's own ``load_launch``. Every ledger is walked with ``check_member_ledger``. Function-based
tests.
"""

from __future__ import annotations

import asyncio
import errno
import json

import pytest
from chutes_sandbox import launch, member, resources, storage
from chutes_sandbox.errors import SlotUnavailable
from chutes_sandbox.member import MemberStarter, SlotTable
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.member_link import MemberLink, MemberLinkError, StaleHead
from chutes_sandboxd.podman import member_store_view

from .fakes import START_V4
from .member_fakes import MemberTD, claims, shared_payload

pytestmark = pytest.mark.asyncio
GIB = 1024**3


class Clock:
    def __init__(self):
        self.now = 0.0
        self.waiters: list = []

    async def sleep(self, seconds: float) -> None:
        future = asyncio.get_running_loop().create_future()
        self.waiters.append((self.now + seconds, future))
        try:
            await future
        finally:
            self.waiters = [(d, f) for d, f in self.waiters if f is not future]

    def advance(self, seconds: float) -> None:
        self.now += seconds
        for deadline, future in list(self.waiters):
            if deadline <= self.now and not future.done():
                future.set_result(None)

    def monotonic(self) -> float:
        return self.now


def _member(td: MemberTD, clock: Clock | None = None, **kwargs) -> MemberStarter:
    async def probe(upstreams, ca_bundle):
        return None

    clock = clock or Clock()
    return MemberStarter(
        server_id=START_V4["registrations"][td.tee]["shared_vm"]["server_id"],
        provision_sentinel_path=str(td.root / "run/chutes-provision/provisioned"),
        owner_ssh_user="chutes",
        host=td.host,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        link=kwargs.pop("link", None) or MemberLink(td.member_socket),
        dot_probe=kwargs.pop("dot_probe", probe),
        provisioned_boot_reason=kwargs.pop(
            "provisioned_boot_reason", lambda path, user: None
        ),
        **kwargs,
    )


def _detail(ack: dict) -> dict:
    return json.loads(ack["detail"])


def _poweroffs(td) -> int:
    return sum(
        1 for call in td.calls if call == ["systemctl", "--no-block", "poweroff"]
    )


async def _settle(starter, clock: Clock) -> None:
    for _ in range(40):
        await asyncio.sleep(0)
        clock.advance(1)
    await asyncio.wait_for(starter.drain(), 5)


def _slot_payload(base: str, index: int, slot_class: str, label: str) -> dict:
    """A shared vector moved to slot ``index`` of class ``slot_class``, its own sandbox id."""
    from .fakes import START_V4 as vectors

    payload = shared_payload(base)
    payload["sandbox_id"] = _uuid(label)
    payload["boundary"]["slot"] = {"class": slot_class, "index": index}
    payload["runtime"] = json.loads(json.dumps(vectors["runtime_policies"][slot_class]))
    return payload


def _uuid(label: str) -> str:
    import hashlib

    digest = bytearray(hashlib.sha256(label.encode()).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    text = digest.hex()
    return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"


async def _claimed(
    tmp_path, *, tee="tdx", kind="direct", clock=None, copies=True, **kwargs
):
    td = MemberTD(tmp_path, tee=tee, copies=copies)
    starter = _member(td, clock, **kwargs)
    ack = await starter.claim(claims()[f"{kind}_{tee}"])
    assert ack["status"] == "ok", ack
    return td, starter


async def _start(td, starter, payload) -> dict:
    td.offer_image(payload["image"])
    return await starter.start(payload)


def _records(td: MemberTD) -> list[dict]:
    return [entry["record"] for entry in td.ledger.entries]


# claim then three starts -------------------------------------------------------------------------


async def test_a_claim_then_three_starts_chain_each_slot_open_on_its_session(tmp_path):
    """Three v4 sessions, a ledger of member_open and three slot_open records each chained on its
    session's ledger_head_at_start, the right cotenants_at_start, and each slot's sandboxd.json
    naming its own slot_open link as ledger_open."""
    td, starter = await _claimed(tmp_path)
    claim = claims()["direct_tdx"]
    payloads = [
        _slot_payload("shared_console_small_tdx", 0, "small", "three/0"),
        _slot_payload("shared_console_small_tdx", 1, "medium", "three/1"),
        _slot_payload("shared_console_small_tdx", 5, "large", "three/5"),
    ]
    acks = [await _start(td, starter, payload) for payload in payloads]
    assert [ack["status"] for ack in acks] == ["ok"] * 3, acks
    checked = td.ledger_check()
    assert checked["state"] == "open", checked
    assert [record["kind"] for record in _records(td)] == [
        "member_open",
        "slot_open",
        "slot_open",
        "slot_open",
    ]
    member_session = td.ledger.session
    for position, (payload, ack) in enumerate(zip(payloads, acks)):
        sandbox_id = payload["sandbox_id"]
        session = td.launches[sandbox_id].session
        ss.validate_session_v4(session)
        assert _detail(ack) == {
            "session_sha256": ss.session_sha256(session),
            "start_request_sha256": ss.canonical_sha256(payload),
        }
        boundary = session["boundary"]
        assert boundary["mode"] == "shared_vm"
        assert boundary["trust_domain"] == claim["trust_domain"]
        assert boundary["slot"] == ss.slot_block(
            payload["boundary"]["slot"]["index"], payload["boundary"]["slot"]["class"]
        )
        start = boundary["member"]["ledger_head_at_start"]
        assert boundary["member"] == {
            "cotenants_at_start": position,
            "ledger_head_at_start": start,
            "member_id": claim["member_id"],
            "member_session_sha256": ss.session_sha256(member_session),
        }
        (opened,) = [s for s in checked["slots"] if s["sandbox_id"] == sandbox_id]
        assert opened["open_seq"] == start["seq"] + 1
        assert checked["links"][start["seq"]] == start["sha256"]
        assert opened["session_sha256"] == ss.session_sha256(session)
        assert opened["start_request_sha256"] == ss.canonical_sha256(payload)
        assert opened["cpuset"] == session["resources"]["cpu"]["cpuset"]
        link = {
            "seq": opened["open_seq"],
            "sha256": checked["links"][opened["open_seq"]],
        }
        assert td.launches[sandbox_id].ledger_open == link
        assert td.launches[sandbox_id].listen_port == 8100 + opened["slot"]
        assert td.launches[sandbox_id].image_store == td.view_path
        # The TD is bound to its VM's ledger as a verifier checks it.
        bound = ss.cotenants_of(
            checked,
            session,
            [{"op": "open", "data": {"boundary": {"ledger_head": link}}}],
        )
        assert bound["cotenants_at_start"] == position
        assert [c["sandbox_id"] for c in bound["cotenants"]] == [
            p["sandbox_id"] for p in payloads if p is not payload
        ]
    # The member session is the claim's and validates; memberd's launch checked its leaf. Every
    # claim signs member session v2, a runc claim the runc block.
    ss.validate_member_session_v2(member_session)
    assert member_session["oci_runtime"] == ss.runc_member_block()
    assert checked["oci_runtime"] == ss.runc_member_block()
    assert {slot["oci_runtime"] for slot in checked["slots"]} == {"runc"}
    assert _records(td)[0]["data"]["oci_runtime"] == {
        "config_sha256": None,
        "name": "runc",
    }
    assert member_session["claim_request_sha256"] == ss.canonical_sha256(claim)
    assert member_session["trust_domain"] == claim["trust_domain"]
    assert member_session["memberd_version"] == "memberd-v1"
    assert _records(td)[0]["data"]["isolation"]["ksm"] == "off"
    assert _poweroffs(td) == 0


async def test_the_claim_acks_the_claim_and_the_member_session(tmp_path):
    td = MemberTD(tmp_path)
    starter = _member(td)
    claim = claims()["direct_tdx"]
    ack = await starter.claim(claim)
    assert ack["status"] == "ok", ack
    keys = START_V4["commands"]["claim_member"]["ok_detail_keys"]
    assert sorted(_detail(ack)) == keys
    assert _detail(ack) == {
        "claim_request_sha256": ss.canonical_sha256(claim),
        "member_session_sha256": ss.session_sha256(td.ledger.session),
    }
    state = starter.state.read()
    assert state["state"] == "claimed" and state["member_id"] == claim["member_id"]
    # the credentials were staged for memberd and removed once it was ready
    assert not launch.member_creds_dir(td.host).exists()
    assert td.units[launch.MEMBER_UNIT] == "active"
    # a redelivery gets the recorded ack; another claim gets already_claimed
    assert await starter.claim(json.loads(json.dumps(claim))) == ack
    other = await starter.claim(claims()["trial_tdx"])
    assert _detail(other)["code"] == "already_claimed"
    assert td.memberd_starts == 1


async def test_the_claim_sizes_and_reads_back_the_slices_and_each_slot_its_egress(
    tmp_path,
):
    """chutes-control.slice MemoryMin = 4 GiB + slots_max x the member version's control reserve,
    chutes-sandbox-egress.slice MemoryMax = slots_max x the member version's egress cap, both on the
    control CPUs; each slot's egress instance its own MemoryMax, set before its units start. The
    slice's limit is the sum of the instances' (one broker's OOM stays its own). Every claim is a
    member v2: member v2's row (its refitted slots_max, 17 on TDX),
    SLOT_CONTROL_BYTES_V2 and SLOT_EGRESS_BYTES_V2. The control slice is capped at
    its MemoryMin (MemoryMax the same, read back), and each slot's sandboxd unit gets MemoryMax its
    share, slot_control_bytes(2), before it starts, read back (one sandboxd's OOM stays its own).
    """
    td, starter = await _claimed(tmp_path)
    row = ss.SHAPES_MEMBER_V2[("tdx", "c3-standard-8")]
    assert row["slots_max"] == 17
    control = 4 * GIB + row["slots_max"] * ss.SLOT_CONTROL_BYTES_V2
    egress = row["slots_max"] * ss.SLOT_EGRESS_BYTES_V2
    assert td.properties["chutes-control.slice"] == {
        "MemoryMin": str(control),
        "MemoryMax": str(control),
        "AllowedCPUs": "0",
    }
    assert td.properties["chutes-sandbox-egress.slice"] == {
        "MemoryMax": str(egress),
        "AllowedCPUs": "0",
    }
    assert egress == row["slots_max"] * ss.slot_egress_bytes(2)
    assert control == td.ledger.session["shape"]["control_memory_bytes"]
    assert egress == td.ledger.session["shape"]["egress_memory_bytes"]
    shows = [call for call in td.calls if call[:2] == ["systemctl", "show"]]
    assert {call[-1] for call in shows} == {
        "chutes-control.slice",
        "chutes-sandbox-egress.slice",
    }
    payload = _slot_payload("shared_console_small_tdx", 3, "small", "egress/3")
    ack = await _start(td, starter, payload)
    assert ack["status"] == "ok", ack
    unit = f"chutes-sandbox-egress@{payload['sandbox_id']}.service"
    assert td.properties[unit] == {"MemoryMax": str(ss.SLOT_EGRESS_BYTES_V2)}
    calls = [" ".join(call) for call in td.calls]
    set_at = calls.index(
        f"systemctl set-property --runtime {unit} MemoryMax={ss.SLOT_EGRESS_BYTES_V2}"
    )
    assert set_at < calls.index(
        f"systemctl start chutes-sandbox-egress@{payload['sandbox_id']}.socket"
    )
    assert set_at < calls.index(f"systemctl start {unit}")
    sandboxd = f"chutes-sandboxd@{payload['sandbox_id']}.service"
    share = launch.sandboxd_slot_memory_bytes(2)
    assert share == ss.slot_control_bytes(2) == ss.SLOT_CONTROL_BYTES_V2
    assert td.properties[sandboxd] == {"MemoryMax": str(share)}
    set_at = calls.index(
        f"systemctl set-property --runtime {sandboxd} MemoryMax={share}"
    )
    assert set_at < calls.index(f"systemctl start {sandboxd}")
    assert f"systemctl show -pMemoryMax {sandboxd}" in calls  # read back
    # the slots' sandboxds together are within the slice's reservation over its 4 GiB base
    assert row["slots_max"] * share + 4 * GIB <= control


async def test_a_member_v1_slot_sets_no_sandboxd_memory():
    """The shared-slot budget sets a sandboxd's share on a member v2 only: a member v1's 96 MiB
    never held a sandboxd, so its units keep their own limit."""
    assert launch.sandboxd_slot_memory_bytes(1) is None
    assert launch.sandboxd_slot_memory_bytes(2) == ss.SLOT_CONTROL_BYTES_V2


async def test_the_member_v1_slice_cap_is_unreachable():
    """Every claim is a member v2, so the control slice is capped only at a member v2's reservation;
    a member v1 (whose sandboxds keep their units' own limit) is refused rather than capped at 96
    MiB a slot."""
    from chutes_sandbox import member

    assert member.MEMBER_VERSION == 2
    row = ss.member_shape_row("tdx", "c3-standard-8", member_version=1)
    with pytest.raises(ValueError, match="member v2"):
        launch.slice_settings(row, member_version=1)


async def test_a_member_v2_slots_share_is_sandboxds_computed_shared_budget():
    """The share the agent sets on a member v2 slot's sandboxd (the module's
    control reserve, ss.slot_control_bytes(2)) is exactly the budget sandboxd computes from its
    own constants (process, records, uploads in hand, margin: 240 MiB), so the reservation, the
    unit's limit and what sandboxd can hold are one number."""
    from chutes_sandboxd import memory

    assert launch.sandboxd_slot_memory_bytes(2) == memory.SHARED_MEMORY_MAX_BYTES
    assert memory.SHARED_MEMORY_MAX_BYTES == ss.SLOT_CONTROL_BYTES_V2 == 240 * 1024**2
    for tee, machine, slots in (
        ("tdx", "c3-standard-8", 17),
        ("sev-snp", "n2d-standard-32", 81),
    ):
        row = ss.member_shape_row(tee, machine, member_version=2)
        settings = launch.slice_settings(row, member_version=2)["chutes-control.slice"]
        assert row["slots_max"] == slots
        assert settings["MemoryMin"] == settings["MemoryMax"]
        assert settings["MemoryMin"] == 4 * GIB + slots * memory.SHARED_MEMORY_MAX_BYTES


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
async def test_both_shared_shapes_claim_and_start(tmp_path, tee):
    td, starter = await _claimed(tmp_path, tee=tee, kind="trial")
    payload = shared_payload(f"shared_agent_medium_{tee}")
    ack = await _start(td, starter, payload)
    assert ack["status"] == "ok", ack
    session = td.launches[payload["sandbox_id"]].session
    # Member v2's row: its reserved memory names the member version.
    row = ss.member_shape_row(tee, td.machine, member_version=2)
    assert ss.session_member_version(session) == 2
    assert session["platform"]["machine_type"] == td.machine
    assert session["resources"]["control_reserve"] == {
        "cpus": row["control_cpus"],
        "memory_bytes": row["reserved_memory_bytes"],
    }
    assert td.properties["chutes-control.slice"]["AllowedCPUs"] == row["control_cpus"]
    assert session["boundary"]["trust_domain"]["kind"] == "trial"


async def test_a_slots_posture_reads_back_with_its_own_uid_map_cpuset_and_quota(
    tmp_path,
):
    td, starter = await _claimed(tmp_path)
    small = _slot_payload("shared_console_small_tdx", 2, "small", "posture/2")
    large = _slot_payload("shared_console_small_tdx", 7, "large", "posture/7")
    for payload in (small, large):
        assert (await _start(td, starter, payload))["status"] == "ok"
    for payload, index, slot_class, cpus in (
        (small, 2, "small", "1"),
        (large, 7, "large", "2-4"),
    ):
        sid = payload["sandbox_id"]
        session = td.launches[sid].session
        id_map = f"0:{1000000 + 65536 * index}:65536"
        assert session["posture"]["uid_map"] == session["posture"]["gid_map"] == id_map
        policy = ss.RUNTIME_POLICIES_V3[slot_class]
        assert session["resources"]["cpu"] == {
            "cpuset": cpus,
            "period_us": 100000,
            "quota_millis": policy["app"]["cpu_millis"],
        }
        assert session["resources"]["storage"]["quota_bytes"] == (
            policy["storage"]["quota_bytes"]
        )
        assert td.quota.limits[1000 + index] == policy["storage"]["quota_bytes"]
        assert td.quota.tags[td.paths.scratch_root / sid] == 1000 + index
        argv = td.created_by_name[f"sbx-{sid}"]
        assert f"--uidmap={id_map}" in argv and f"--gidmap={id_map}" in argv
        assert f"--cpuset-cpus={cpus}" in argv
        assert f"--cpus={policy['app']['cpu_millis'] / 1000:g}" in argv
        cgroup = td.paths.cgroup_root / "chutes-sandboxes" / sid
        assert (cgroup / "cpuset.cpus").read_text() == cpus
        assert (cgroup / "io.weight").read_text() == "default 100"
        assert (cgroup / "memory.max").read_text() == str(policy["app"]["memory_bytes"])
        # No throttle below memory.max (the earlier 7/8 memory.high is gone)
        assert (cgroup / "memory.high").read_text() == "max"
        assert any(
            option.startswith("--storage-opt=overlay.additionalimagestore=")
            for option in argv
        )
    assert td.launches[small["sandbox_id"]].listen_port == 8102


# refusals ------------------------------------------------------------------------------------------


def _vector(name: str) -> dict:
    return next(v for v in START_V4["payloads"]["invalid"] if v["name"] == name)


@pytest.mark.parametrize(
    "name",
    [
        v["name"]
        for v in START_V4["payloads"]["invalid"]
        if v["shape_class"] == "shared_vm"
    ],
)
async def test_every_refusal_of_a_shared_start_appends_nothing(tmp_path, name):
    """``class_refused`` (an isolated start, claimed or not; a runner; a class the shape does not
    offer), ``member_not_claimed``, ``domain_mismatch`` and ``body_invalid``: the failed ack, no
    slot effect, nothing appended to the ledger and no power-off."""
    vector = _vector(name)
    td = MemberTD(tmp_path)
    clock = Clock()
    starter = _member(td, clock)
    if vector["member"]:
        assert (await starter.claim(claims()[vector["member"]]))["status"] == "ok"
    before = len(td.ledger.entries) if td.ledger else 0
    calls = len(td.calls)
    ack = await starter.start(vector["payload"])
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == vector["code"], ack
    assert (len(td.ledger.entries) if td.ledger else 0) == before
    assert not (td.paths.cgroup_root / "chutes-sandboxes").exists()
    assert td.calls[calls:] == [] and not td.created_by_name
    await _settle(starter, clock)
    assert _poweroffs(td) == 0


async def test_an_isolated_start_on_a_shared_member_is_class_refused_claimed_or_not(
    tmp_path,
):
    td = MemberTD(tmp_path)
    starter = _member(td)
    isolated = _vector("isolated_on_an_unclaimed_shared_member")["payload"]
    assert _detail(await starter.start(isolated))["code"] == "class_refused"
    assert td.ledger is None  # nothing claimed, nothing started
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    assert _detail(await starter.start(isolated))["code"] == "class_refused"
    assert [record["kind"] for record in _records(td)] == ["member_open"]


async def test_a_slot_index_live_or_quarantined_and_a_class_that_does_not_fit_are_refused(
    tmp_path,
):
    """``slot_unavailable`` with its reason: a live index, a quarantined one, and a class whose
    memory or CPU group is not free. A member v2's TDX app memory is 18.9 GiB (MemTotal less
    member v2's reserved memory): a large slot and a medium hold 14 GiB of it, so
    another large does not fit (on the earlier 20.6 GiB two large slots did)."""
    td, starter = await _claimed(tmp_path)
    first = _slot_payload("shared_console_small_tdx", 0, "large", "fit/0")
    assert (await _start(td, starter, first))["status"] == "ok"
    again = _slot_payload("shared_console_small_tdx", 0, "small", "fit/0b")
    detail = _detail(await _start(td, starter, again))
    assert (detail["code"], detail["reason"]) == ("slot_unavailable", "slot_live")
    second = _slot_payload("shared_console_small_tdx", 1, "medium", "fit/1")
    assert (await _start(td, starter, second))["status"] == "ok"
    large = _slot_payload("shared_console_small_tdx", 2, "large", "fit/2")
    detail = _detail(await _start(td, starter, large))
    assert (detail["code"], detail["reason"]) == (
        "slot_unavailable",
        "memory_unavailable",
    )
    # quarantine slot 0: its teardown cannot empty its store
    td.rm_fails.add(str(td.paths.scratch_root / first["sandbox_id"]))
    released = await starter.release_slot({"sandbox_id": first["sandbox_id"]})
    assert _detail(released)["status"] == "teardown_failed"
    reuse = _slot_payload("shared_console_small_tdx", 0, "small", "fit/0c")
    detail = _detail(await _start(td, starter, reuse))
    assert (detail["code"], detail["reason"]) == (
        "slot_unavailable",
        "slot_quarantined",
    )
    # the quarantined large keeps its CPU group and memory: another large still does not fit
    third = _slot_payload("shared_console_small_tdx", 3, "large", "fit/3")
    detail = _detail(await _start(td, starter, third))
    assert detail["code"] == "slot_unavailable"
    assert detail["reason"] in ("memory_unavailable", "cpu_unavailable")
    assert td.ledger_check()["state"] == "open"
    assert [r["kind"] for r in _records(td)] == [
        "member_open",
        "slot_open",
        "slot_open",
        "slot_close",
    ]


async def test_small_slots_pack_four_to_a_cpu_and_exclusive_ones_take_free_cpus(
    tmp_path,
):
    """Four small slots share one CPU (the fullest group first), a fifth takes the next; a medium
    takes a CPU no slot holds and a large three in a row. On SEV-SNP (app CPUs 2-31): a member v2's
    TDX app memory (18.9 GiB) no longer holds five small slots, a medium and a
    large together."""
    td, starter = await _claimed(tmp_path, tee="sev-snp")
    plan = [("small", 0), ("small", 1), ("small", 2), ("small", 3), ("small", 4)]
    plan += [("medium", 5), ("large", 6)]
    payloads = [
        _slot_payload(
            "shared_console_small_sev-snp", index, slot_class, f"pack/{index}"
        )
        for slot_class, index in plan
    ]
    for payload in payloads:
        assert (await _start(td, starter, payload))["status"] == "ok"
    cpus = [
        td.launches[p["sandbox_id"]].session["resources"]["cpu"]["cpuset"]
        for p in payloads
    ]
    assert cpus == ["2", "2", "2", "2", "3", "4", "5-7"]
    assert td.ledger_check()["state"] == "open"


async def test_a_class_without_a_free_cpu_group_is_refused(tmp_path):
    """SEV-SNP's 30 app CPUs hold ten large slots: on a member v1's row (100 GiB of its 102 GiB of
    app memory) an eleventh slot, even a small one whose memory fits, finds no CPU:
    ``cpu_unavailable``, no exclusive CPU shared (the slot table's own rule, driven directly). On a
    member v2 (every claim) member v2's reserved memory leaves
    81.6 GiB: memory binds first, so a member's starts reach ``memory_unavailable`` after eight
    large slots, with CPUs to spare.
    """
    from .member_fakes import MEM_TOTAL, SCRATCH_TOTAL

    key = ("sev-snp", "n2d-standard-32")
    table = SlotTable(
        ss.SHAPES_V4[key],
        mem_total_bytes=MEM_TOTAL["sev-snp"],
        scratch_total_bytes=SCRATCH_TOTAL["sev-snp"],
    )
    entries = [
        table.reserve(index, "large", f"large-{index}", "") for index in range(10)
    ]
    assert [entry.slot.cpuset for entry in entries] == [
        f"{2 + 3 * n}-{4 + 3 * n}" for n in range(10)
    ]
    with pytest.raises(SlotUnavailable) as refused:
        table.reserve(10, "small", "small-10", "")
    assert refused.value.reason == "cpu_unavailable"
    # A member v2's starts: eight large slots fit, the ninth is refused on memory.
    td, starter = await _claimed(tmp_path, tee="sev-snp")
    larges = [
        _slot_payload("shared_console_small_sev-snp", index, "large", f"full/{index}")
        for index in range(9)
    ]
    for payload in larges[:8]:
        assert (await _start(td, starter, payload))["status"] == "ok"
    groups = [
        td.launches[p["sandbox_id"]].session["resources"]["cpu"]["cpuset"]
        for p in larges[:8]
    ]
    assert groups == [f"{2 + 3 * n}-{4 + 3 * n}" for n in range(8)]
    detail = _detail(await _start(td, starter, larges[8]))
    assert (detail["code"], detail["reason"]) == (
        "slot_unavailable",
        "memory_unavailable",
    )
    assert td.ledger_check()["state"] == "open"


async def test_the_slot_table_refuses_a_quota_that_does_not_fit_the_scratch():
    """No oversubscription of the scratch: the held slots' quotas plus the image store's must fit; a
    quarantined slot's quota stays counted."""
    row = ss.SHAPES_V4[("sev-snp", "n2d-standard-32")]
    store = row["image_store_quota_bytes"]
    large = ss.RUNTIME_POLICIES_V3["large"]["storage"]["quota_bytes"]
    table = SlotTable(
        row,
        mem_total_bytes=10**12,
        scratch_total_bytes=store + 2 * large,
    )
    first = table.reserve(0, "large", _uuid("q/0"), "0" * 64)
    table.reserve(1, "large", _uuid("q/1"), "0" * 64)
    with pytest.raises(SlotUnavailable) as raised:
        table.reserve(2, "large", _uuid("q/2"), "0" * 64)
    assert raised.value.reason == "disk_unavailable"
    table.quarantine(first)
    with pytest.raises(SlotUnavailable) as raised:
        table.reserve(3, "small", _uuid("q/3"), "0" * 64)
    assert raised.value.reason == "disk_unavailable"
    table.free(first)
    table.reserve(3, "small", _uuid("q/3"), "0" * 64)


async def test_an_image_the_slot_class_cannot_hold_is_refused_with_its_reason(tmp_path):
    """On a per_slot_copy member (``MemberTD``'s default: its podman makes copies and does not
    shift): an image whose unpacked size plus 512 MiB is over the class's quota is
    slot_unavailable image_exceeds_slot_class, before any effect on the ledger."""
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 4, "small", "image/4")
    td.offer_image(payload["image"], size=2 * GIB)
    detail = _detail(await starter.start(payload))
    assert (detail["code"], detail["reason"]) == (
        "slot_unavailable",
        "image_exceeds_slot_class",
    )
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    assert not (
        td.paths.cgroup_root / "chutes-sandboxes" / payload["sandbox_id"]
    ).exists()
    # the index is free again for an image that fits
    payload = _slot_payload("shared_console_small_tdx", 4, "small", "image/4b")
    payload["image"] = {**payload["image"], "manifest_digest": "sha256:" + "f" * 64}
    assert (await _start(td, starter, payload))["status"] == "ok"


# compare-and-append ---------------------------------------------------------------------------------


async def test_two_concurrent_starts_each_chain_on_their_own_head(tmp_path):
    """Two starts sent together are serialized under the agent's lock; each slot_open chains on its
    own session's ledger_head_at_start and each sandboxd.json names its own slot_open link."""
    td, starter = await _claimed(tmp_path)
    one = _slot_payload("shared_console_small_tdx", 0, "small", "pair/0")
    two = _slot_payload("shared_console_small_tdx", 1, "medium", "pair/1")
    for payload in (one, two):
        td.offer_image(payload["image"])
    acks = await asyncio.gather(starter.start(one), starter.start(two))
    assert [ack["status"] for ack in acks] == ["ok", "ok"], acks
    checked = td.ledger_check()
    heads = []
    for payload in (one, two):
        session = td.launches[payload["sandbox_id"]].session
        start = session["boundary"]["member"]["ledger_head_at_start"]
        (opened,) = [
            s for s in checked["slots"] if s["sandbox_id"] == payload["sandbox_id"]
        ]
        assert opened["open_seq"] == start["seq"] + 1
        assert checked["links"][start["seq"]] == start["sha256"]
        assert td.launches[payload["sandbox_id"]].ledger_open == {
            "seq": opened["open_seq"],
            "sha256": checked["links"][opened["open_seq"]],
        }
        heads.append(start["seq"])
    assert sorted(heads) == [0, 1]


class RacedLink(MemberLink):
    """A link whose first slot_open meets a ledger another appender moved first."""

    def __init__(self, path, td: MemberTD, foreign: dict):
        super().__init__(path)
        self.td = td
        self.foreign = foreign
        self.stale: list = []

    async def append(self, kind, data, *, expect_head):
        if kind == "slot_open" and self.foreign is not None:
            ledger = self.td.ledger
            ledger.append("slot_open", self.foreign, expect_head=ledger.head)
            self.foreign = None
        try:
            return await super().append(kind, data, expect_head=expect_head)
        except StaleHead as exc:
            self.stale.append(exc.view)
            raise


async def test_a_stale_expect_head_is_refused_and_the_start_rebuilds_on_the_new_head(
    tmp_path,
):
    """memberd refuses an append whose expect_head has moved; the agent reads the new head,
    rebuilds and re-signs the session over it (cotenants_at_start counting the slot that got in
    first) and appends again, still under its lock."""
    td = MemberTD(tmp_path)
    claim = claims()["direct_tdx"]
    foreign = {
        "class": "small",
        "control_cpus_effective": {"control_slice": "0", "egress_slice": "0"},
        "cpuset": "7",
        "image_manifest_digest": "sha256:" + "e" * 64,
        "inode_limit": 131072,
        "port": 8109,
        "project_quota_id": 1009,
        "role": "console",
        "run_id": None,
        "sandbox_id": _uuid("raced/foreign"),
        "session_sha256": "1" * 64,
        "slot": 9,
        "start_request_sha256": "2" * 64,
        "trial_id": None,
        "trust_domain_id": claim["trust_domain"]["id"],
        "uid_base": 1000000 + 65536 * 9,
        # member record v2 (every claim): the member's runtime
        "oci_runtime": "runc",
    }
    link = RacedLink(td.member_socket, td, foreign)
    starter = _member(td, link=link)
    assert (await starter.claim(claim))["status"] == "ok"
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "raced/0")
    ack = await _start(td, starter, payload)
    assert ack["status"] == "ok", ack
    assert len(link.stale) == 1 and link.stale[0]["head"]["seq"] == 1
    session = td.launches[payload["sandbox_id"]].session
    member_block = session["boundary"]["member"]
    assert member_block["ledger_head_at_start"] == link.stale[0]["head"]
    assert member_block["cotenants_at_start"] == 1
    checked = td.ledger_check()
    assert checked["state"] == "open"
    opened = checked["slots"][-1]
    assert opened["sandbox_id"] == payload["sandbox_id"] and opened["open_seq"] == 2
    assert _detail(ack)["session_sha256"] == ss.session_sha256(session)


# release_slot ------------------------------------------------------------------------------------


async def test_release_slot_tears_down_and_records_slot_close_with_the_close_head(
    tmp_path,
):
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 3, "medium", "release/3")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    ack = await starter.release_slot({"sandbox_id": sid})
    assert ack["status"] == "ok", ack
    detail = _detail(ack)
    assert sorted(detail) == START_V4["commands"]["release_slot"]["ok_detail_keys"]
    assert detail["status"] == "released" and detail["slot"] == 3
    close = _records(td)[-1]
    assert close["kind"] == "slot_close"
    assert close["data"]["status"] == "released"
    assert close["data"]["teardown"] == {
        name: "removed" for name in ss.SLOT_TEARDOWN_KEYS
    }
    assert sid in td.close_reports
    assert close["data"]["close"] is not None and close["data"]["close"]["seq"] == 9
    assert detail["slot_close"] == {"seq": close["seq"], "sha256": td.ledger.prev}
    # everything of the slot is gone
    assert not (td.paths.scratch_root / sid).exists()
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / sid).exists()
    assert not (td.paths.netns_dir / f"sbx-{sid}").exists()
    assert not td.paths.sandbox_dir(sid).exists()
    for unit in member._slot_units(sid):
        assert td.units[unit] == "inactive"
    # a resent release is the recorded ack; the index opens again
    assert await starter.release_slot({"sandbox_id": sid}) == ack
    again = _slot_payload("shared_console_small_tdx", 3, "medium", "release/3b")
    assert (await _start(td, starter, again))["status"] == "ok"
    checked = td.ledger_check()
    assert checked["state"] == "open"
    assert [s["slot"] for s in checked["slots"]] == [3, 3]
    # the released slot let go of its image; the new one holds it
    (image,) = starter.image_store._images.values()
    assert image.holders == {again["sandbox_id"]}


async def test_a_slots_teardown_removes_its_egress_memory_drop_in(tmp_path):
    """set-property --runtime keeps each slot's egress MemoryMax as a drop-in under
    /run/systemd/system.control; the slot's teardown removes it (released or failed start), so
    none build up over the member's life. The slices' drop-ins stay for the member's life.
    """
    td, starter = await _claimed(tmp_path)
    control = td.paths.systemd_run.parent / "system.control"
    payload = _slot_payload("shared_console_small_tdx", 1, "small", "dropin/1")
    assert (await _start(td, starter, payload))["status"] == "ok"
    unit = f"chutes-sandbox-egress@{payload['sandbox_id']}.service"
    assert launch.runtime_property_dir(td.host, unit) == control / f"{unit}.d"
    assert (control / f"{unit}.d" / "50-MemoryMax.conf").is_file()
    released = await starter.release_slot({"sandbox_id": payload["sandbox_id"]})
    assert _detail(released)["status"] == "released"
    assert not (control / f"{unit}.d").exists()
    failed = _slot_payload("shared_console_small_tdx", 2, "small", "dropin/2")
    td.fail(f"systemctl start chutes-sandbox-egress@{failed['sandbox_id']}.socket")
    assert _detail(await _start(td, starter, failed))["code"] == "session_failed"
    assert not (
        control / f"chutes-sandbox-egress@{failed['sandbox_id']}.service.d"
    ).exists()
    for slice_unit in (launch.CONTROL_SLICE, launch.EGRESS_SLICE):
        assert (control / f"{slice_unit}.d").is_dir()


async def test_a_failed_umount_quarantines_the_index_and_keeps_its_capacity(tmp_path):
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 6, "large", "quarantine/6")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    td.rm_fails.add(str(td.paths.scratch_root / sid))
    ack = await starter.release_slot({"sandbox_id": sid})
    detail = _detail(ack)
    assert detail["status"] == "teardown_failed"
    close = _records(td)[-1]["data"]
    assert close["teardown"]["storage"] == "failed"
    assert close["status"] == "teardown_failed"
    entry = starter.table.by_sandbox[sid]
    assert entry.state == "quarantined"
    assert entry in starter.table.held()
    # its images stay held by the quarantined slot
    assert any(sid in image.holders for image in starter.image_store._images.values())
    # the index never opens again in this boot
    retry = _slot_payload("shared_console_small_tdx", 6, "small", "quarantine/6b")
    assert _detail(await _start(td, starter, retry))["reason"] == "slot_quarantined"
    assert td.ledger_check()["state"] == "open"


async def test_release_slot_answers_its_refusals(tmp_path):
    td = MemberTD(tmp_path)
    starter = _member(td)
    sid = _uuid("refused/release")
    assert _detail(await starter.release_slot({"sandbox_id": sid}))["code"] == (
        "member_not_claimed"
    )
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    for body in ({}, {"sandbox_id": "x"}, {"sandbox_id": sid, "more": 1}):
        assert _detail(await starter.release_slot(body))["code"] == "body_invalid"
    assert _detail(await starter.release_slot({"sandbox_id": sid}))["code"] == (
        "body_invalid"
    )


# A slot held at its process limit is killed through its cgroup -----------------------------------


def _held_at_its_process_limit(td, sandbox_id):
    """The slot's cgroup held at ``pids.max`` by its container (``FakeSlotCgroup``): until its
    processes are gone, a podman started in it cannot create its threads and exits (the Go
    runtime's rc 2). Returns the cgroup and the list of the slot's podman calls, each with
    what the cgroup looked like when it started."""
    from .fakes import FakeProcess, FakeSlotCgroup

    slot = FakeSlotCgroup(td.paths.cgroup_root / "chutes-sandboxes" / sandbox_id)
    spawn = td.host.podman_spawner
    root = f"--root={td.paths.scratch_root / sandbox_id}"
    calls = []

    async def limited(*argv, **kwargs):
        if root not in argv:
            return await spawn(*argv, **kwargs)
        command = next(item for item in argv[1:] if not item.startswith("--"))
        calls.append((command, list(slot.killed), set(slot.alive)))
        if slot.at_limit:
            return FakeProcess(
                rc=2, stderr=b"runtime: failed to create new OS thread (errno=11)"
            )
        return await spawn(*argv, **kwargs)

    td.host.podman_spawner = limited
    return slot, calls


async def test_a_slot_held_at_its_process_limit_is_killed_by_its_cgroup_and_released(
    tmp_path,
):
    """A detached fork bomb keeps the slot at ``pids.max``: ``podman rm`` (a new process in the
    slot's cgroup) cannot start, the removal failed, and the index was quarantined with its
    container still running. The agent, outside the cgroup, first writes ``cgroup.kill`` on the
    slot's cgroup and waits until it is empty; then the removal runs and the slot is released.
    """
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "pids/2")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    slot, calls = _held_at_its_process_limit(td, sid)
    kernel = asyncio.ensure_future(slot.kernel())
    try:
        ack = await starter.release_slot({"sandbox_id": sid})
    finally:
        kernel.cancel()
    assert _detail(ack)["status"] == "released", ack
    close = _records(td)[-1]["data"]
    assert close["teardown"] == {name: "removed" for name in ss.SLOT_TEARDOWN_KEYS}
    # the whole of the slot's cgroup was killed (the container, conmon, any helper) and held
    # no process before the first podman of the teardown started
    assert calls and calls[0] == ("rm", [slot.parent], set())
    assert starter.table.by_sandbox[sid].state == "released"
    again = _slot_payload("shared_console_small_tdx", 2, "small", "pids/2b")
    assert (await _start(td, starter, again))["status"] == "ok"


async def test_a_slot_whose_cgroup_does_not_empty_is_still_quarantined(
    tmp_path, monkeypatch
):
    """Nothing plays the kernel: the slot's processes survive the kill. The wait is bounded, the
    removal is tried and fails as before, and the index is quarantined as before."""
    from chutes_sandbox import container

    monkeypatch.setattr(container, "SLOT_DRAIN_SECONDS", 0.1)
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "pids/stuck")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    slot, calls = _held_at_its_process_limit(td, sid)
    ack = await asyncio.wait_for(starter.release_slot({"sandbox_id": sid}), 30)
    assert _detail(ack)["status"] == "teardown_failed"
    assert _records(td)[-1]["data"]["teardown"]["container"] == "failed"
    assert [command for command, _killed, _alive in calls] == ["rm", "container"]
    assert starter.table.by_sandbox[sid].state == "quarantined"
    retry = _slot_payload("shared_console_small_tdx", 2, "small", "pids/stuck/b")
    assert _detail(await _start(td, starter, retry))["reason"] == "slot_quarantined"


# failures after the slot_open ----------------------------------------------------------------------


async def test_a_start_that_fails_after_its_slot_open_closes_the_slot_and_keeps_the_member(
    tmp_path,
):
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "late/2")
    td.fail(f"systemctl start chutes-sandbox-egress@{payload['sandbox_id']}.socket")
    ack = await _start(td, starter, payload)
    assert _detail(ack)["code"] == "session_failed", ack
    kinds = [record["kind"] for record in _records(td)]
    assert kinds == ["member_open", "slot_open", "slot_close"]
    assert _records(td)[-1]["data"]["status"] == "released"
    assert td.ledger_check()["state"] == "open"
    assert not starter.poweroff_requested
    # the same sandbox id is not started twice; another slot on the index is
    assert _detail(await _start(td, starter, payload))["code"] == "session_failed"
    td.failures.clear()
    other = _slot_payload("shared_console_small_tdx", 2, "small", "late/2b")
    assert (await _start(td, starter, other))["status"] == "ok"
    # release_slot of the failed one is answered from the slot_close already appended
    released = await starter.release_slot({"sandbox_id": payload["sandbox_id"]})
    assert _detail(released)["status"] == "released"
    assert [r["kind"] for r in _records(td)].count("slot_close") == 1


class UnansweredLink(MemberLink):
    """A link whose first append of ``kind`` (``slot_open`` unless given) gets no definitive
    answer: memberd appends it and the reply is lost (``appended``), or it never reaches memberd;
    ``hang`` keeps the append waiting (the start deadline cancels it)."""

    def __init__(
        self, path, *, appended: bool, hang: bool = False, kind: str = "slot_open"
    ):
        super().__init__(path)
        self.appended = appended
        self.hang = hang
        self.kind = kind
        self.armed = True
        self.waiting = asyncio.Event()

    async def append(self, kind, data, *, expect_head):
        if kind != self.kind or not self.armed:
            return await super().append(kind, data, expect_head=expect_head)
        self.armed = False
        if self.appended:
            await super().append(kind, data, expect_head=expect_head)
        if self.hang:
            self.waiting.set()
            await asyncio.Event().wait()
        raise MemberLinkError("memberd's socket did not answer: TimeoutError()")


async def test_a_slot_open_whose_reply_is_lost_is_closed_not_freed(tmp_path):
    """memberd appended the slot_open, but its answer was lost: the agent reads the head, finds
    its slot_open there and closes the slot (slot_close), so the ledger and the slot table agree
    and the index opens again."""
    td = MemberTD(tmp_path)
    link = UnansweredLink(td.member_socket, appended=True)
    starter = _member(td, link=link)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    payload = _slot_payload("shared_console_small_tdx", 4, "small", "lost/4")
    ack = await _start(td, starter, payload)
    assert _detail(ack)["code"] == "session_failed", ack
    records = _records(td)
    assert [record["kind"] for record in records] == [
        "member_open",
        "slot_open",
        "slot_close",
    ]
    assert records[-1]["data"]["slot"] == 4
    assert records[-1]["data"]["status"] == "released"
    checked = td.ledger_check()
    assert checked["state"] == "open"
    entry = starter.table.by_sandbox[payload["sandbox_id"]]
    assert entry.state == "released" and entry.open_pending is None
    assert 4 not in starter.table.by_index
    again = _slot_payload("shared_console_small_tdx", 4, "small", "lost/4b")
    assert (await _start(td, starter, again))["status"] == "ok"
    assert td.ledger_check()["state"] == "open"
    assert not starter.poweroff_requested


async def test_a_slot_open_memberd_never_appended_quarantines_its_index(tmp_path):
    """No answer and the head has not moved: the append may still land, so the index is
    quarantined (its capacity held), never freed; the member keeps serving other indices.
    """
    td = MemberTD(tmp_path)
    link = UnansweredLink(td.member_socket, appended=False)
    starter = _member(td, link=link)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    payload = _slot_payload("shared_console_small_tdx", 5, "medium", "unanswered/5")
    ack = await _start(td, starter, payload)
    assert _detail(ack)["code"] == "session_failed", ack
    assert [record["kind"] for record in _records(td)] == ["member_open"]
    entry = starter.table.by_sandbox[payload["sandbox_id"]]
    assert entry.state == "quarantined" and entry in starter.table.held()
    retry = _slot_payload("shared_console_small_tdx", 5, "small", "unanswered/5b")
    assert _detail(await _start(td, starter, retry))["reason"] == "slot_quarantined"
    other = _slot_payload("shared_console_small_tdx", 6, "small", "unanswered/6")
    assert (await _start(td, starter, other))["status"] == "ok"
    assert td.ledger_check()["state"] == "open"


async def test_a_start_deadline_during_the_slot_open_closes_what_memberd_appended(
    tmp_path,
):
    """The start deadline cancels a slot_open append memberd already made: the failed start
    finds it at the head and appends its slot_close."""
    td = MemberTD(tmp_path)
    clock = Clock()
    link = UnansweredLink(td.member_socket, appended=True, hang=True)
    starter = _member(td, clock, link=link)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "deadline/2")
    td.offer_image(payload["image"])
    task = asyncio.ensure_future(starter.start(payload))
    await asyncio.wait_for(link.waiting.wait(), 10)
    clock.advance(starter.start_deadline + 1)
    ack = await asyncio.wait_for(task, 10)
    assert _detail(ack)["code"] == "start_deadline", ack
    records = _records(td)
    assert [record["kind"] for record in records] == [
        "member_open",
        "slot_open",
        "slot_close",
    ]
    assert td.ledger_check()["state"] == "open"
    assert starter.table.by_sandbox[payload["sandbox_id"]].state == "released"


async def test_a_slot_close_whose_reply_is_lost_is_resolved_from_the_head(tmp_path):
    """memberd appended the release's slot_close, but its answer was lost: as for a slot_open,
    the agent reads the head, finds its slot_close there and takes it as the slot's. The release
    acks it, a resent release gets the same ack, and the index opens again."""
    td = MemberTD(tmp_path)
    link = UnansweredLink(td.member_socket, appended=True, kind="slot_close")
    starter = _member(td, link=link)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    payload = _slot_payload("shared_console_small_tdx", 3, "medium", "close-lost/3")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    ack = await starter.release_slot({"sandbox_id": sid})
    assert ack["status"] == "ok", ack
    assert not link.armed  # the slot_close's answer was lost
    records = _records(td)
    assert [record["kind"] for record in records] == [
        "member_open",
        "slot_open",
        "slot_close",
    ]
    detail = _detail(ack)
    assert detail["status"] == "released" and detail["slot"] == 3
    assert detail["slot_close"] == {"seq": records[-1]["seq"], "sha256": td.ledger.prev}
    entry = starter.table.by_sandbox[sid]
    assert entry.state == "released" and entry.close_pending is None
    assert entry.slot_close == detail["slot_close"]
    assert 3 not in starter.table.by_index
    assert await starter.release_slot({"sandbox_id": sid}) == ack
    again = _slot_payload("shared_console_small_tdx", 3, "medium", "close-lost/3b")
    assert (await _start(td, starter, again))["status"] == "ok"
    checked = td.ledger_check()
    assert checked["state"] == "open"
    assert [(s["slot"], s["status"]) for s in checked["slots"]] == [
        (3, "released"),
        (3, "live"),
    ]
    assert [r["kind"] for r in _records(td)].count("slot_close") == 1


async def test_a_slot_close_memberd_never_appended_keeps_the_slot_until_a_resend(
    tmp_path,
):
    """No answer and the head has not moved: the release fails and the slot stays held (the
    ledger never closes less than the table holds); a resent release appends its slot_close
    once."""
    td = MemberTD(tmp_path)
    link = UnansweredLink(td.member_socket, appended=False, kind="slot_close")
    starter = _member(td, link=link)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    payload = _slot_payload(
        "shared_console_small_tdx", 4, "small", "close-unanswered/4"
    )
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    failed = await starter.release_slot({"sandbox_id": sid})
    assert _detail(failed)["code"] == "session_failed", failed
    assert [record["kind"] for record in _records(td)] == ["member_open", "slot_open"]
    entry = starter.table.by_sandbox[sid]
    assert entry in starter.table.held() and entry.slot_close is None
    retry = _slot_payload("shared_console_small_tdx", 4, "small", "close-unanswered/4b")
    assert _detail(await _start(td, starter, retry))["reason"] == "slot_live"
    released = await starter.release_slot({"sandbox_id": sid})
    assert _detail(released)["status"] == "released", released
    assert [r["kind"] for r in _records(td)].count("slot_close") == 1
    assert 4 not in starter.table.by_index
    assert td.ledger_check()["state"] == "open"


async def test_a_failed_starts_slot_close_whose_reply_is_lost_frees_its_index(tmp_path):
    """A start that fails after its slot_open closes the slot; when that slot_close's answer is
    lost, the head shows it landed, so the index is freed (not quarantined) and the start's
    release_slot is answered from it."""
    td = MemberTD(tmp_path)
    link = UnansweredLink(td.member_socket, appended=True, kind="slot_close")
    starter = _member(td, link=link)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "close-late/2")
    td.fail(f"systemctl start chutes-sandbox-egress@{payload['sandbox_id']}.socket")
    ack = await _start(td, starter, payload)
    assert _detail(ack)["code"] == "session_failed", ack
    assert not link.armed
    assert [record["kind"] for record in _records(td)] == [
        "member_open",
        "slot_open",
        "slot_close",
    ]
    entry = starter.table.by_sandbox[payload["sandbox_id"]]
    assert entry.state == "released" and 2 not in starter.table.by_index
    td.failures.clear()
    other = _slot_payload("shared_console_small_tdx", 2, "small", "close-late/2b")
    assert (await _start(td, starter, other))["status"] == "ok"
    released = await starter.release_slot({"sandbox_id": payload["sandbox_id"]})
    assert _detail(released)["slot_close"] == entry.slot_close
    assert [r["kind"] for r in _records(td)].count("slot_close") == 1
    assert td.ledger_check()["state"] == "open"


async def test_a_redelivered_start_is_its_ack_and_another_payload_is_already_started(
    tmp_path,
):
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "redeliver/0")
    first = await _start(td, starter, payload)
    assert first["status"] == "ok"
    assert await starter.start(json.loads(json.dumps(payload))) == first
    changed = {**payload, "lifetime_max_seconds": 60}
    assert _detail(await starter.start(changed))["code"] == "already_started"
    assert [r["kind"] for r in _records(td)] == ["member_open", "slot_open"]


# release_member, the lifetime, a failed claim ------------------------------------------------------


async def test_release_member_stops_every_slot_seals_the_ledger_and_powers_off(
    tmp_path,
):
    clock = Clock()
    td, starter = await _claimed(tmp_path, clock=clock)
    payloads = [
        _slot_payload("shared_console_small_tdx", index, "small", f"rm/{index}")
        for index in (0, 1)
    ]
    for payload in payloads:
        assert (await _start(td, starter, payload))["status"] == "ok"
    ack = await starter.release_member({})
    assert ack["status"] == "ok", ack
    detail = _detail(ack)
    assert sorted(detail) == START_V4["commands"]["release_member"]["ok_detail_keys"]
    last = _records(td)[-1]
    assert last["kind"] == "member_close" and last["data"]["reason"] == "released"
    assert td.ledger_check()["state"] == "sealed"
    for payload in payloads:
        assert payload["sandbox_id"] in td.close_reports
    assert await starter.release_member({}) == ack
    late = _slot_payload("shared_console_small_tdx", 4, "small", "rm/late")
    assert _detail(await _start(td, starter, late))["code"] == "member_not_claimed"
    assert _detail(await starter.release_member({"x": 1}))["code"] == "body_invalid"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_the_claims_lifetime_releases_the_member(tmp_path):
    clock = Clock()
    td, starter = await _claimed(tmp_path, clock=clock)
    assert (
        await _start(
            td, starter, _slot_payload("shared_console_small_tdx", 0, "small", "life")
        )
    )["status"] == "ok"
    clock.advance(86400)
    for _ in range(50):
        await asyncio.sleep(0)
        if td.ledger.sealed:
            break
    last = _records(td)[-1]
    assert last["kind"] == "member_close" and last["data"]["reason"] == "lifetime"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("ksm", "readback_mismatch"),
        ("scratch", "storage_failed"),
        ("inodes", "storage_failed"),
        ("slice_group", "readback_mismatch"),
        ("slice", "readback_mismatch"),
        ("provisioned", "provisioned_boot"),
        ("claim", "body_invalid"),
        # The member's dirty page limits cannot be set
        ("dirty", "resources_failed"),
    ],
)
async def test_a_failed_claim_acks_its_code_and_powers_off(tmp_path, change, code):
    td = MemberTD(tmp_path)
    clock = Clock()
    kwargs = {}
    claim = claims()["direct_tdx"]
    if change == "ksm":
        (td.paths.sys_root / "kernel/mm/ksm/run").write_text("1\n")
    elif change == "scratch":
        td.scratch_total = (
            ss.SHAPES_V4[("tdx", "c3-standard-8")]["scratch_min_bytes"] - 1
        )
    elif change == "inodes":
        # The scratch cannot hold every slot at its inode limit and the image store's
        td.scratch_inodes = 28 * 131072 + 2097152 - 1
    elif change == "slice_group":
        # the egress slice elsewhere than its name's path: the ledger would read other files
        td.slice_groups["chutes-sandbox-egress.slice"] = "/chutes-sandbox-egress.slice"
    elif change == "slice":
        real = td.run

        async def run(argv, timeout=None, input=None):
            if list(argv[:2]) == ["systemctl", "show"]:
                from chutes_sandbox.host import CommandResult

                return CommandResult(0, "MemoryMin=4294967296\nAllowedCPUs=0-7\n", "")
            return await real(argv, timeout, input)

        td.host.runner = run
    elif change == "provisioned":
        kwargs["provisioned_boot_reason"] = lambda path, user: "sentinel present"
    elif change == "dirty":
        (td.paths.sysctl_vm / "dirty_bytes").unlink()
        (td.paths.sysctl_vm / "dirty_bytes").mkdir()
    else:
        claim = {**claim, "lifetime_max_seconds": 86401}
    starter = _member(td, clock, **kwargs)
    ack = await starter.claim(claim)
    assert _detail(ack)["code"] == code, ack
    assert starter.state.read()["state"] == "failed"
    assert td.memberd_starts == 0
    assert _detail(await starter.claim(claims()["trial_tdx"]))["code"] == (
        "already_claimed"
    )
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_the_member_never_powers_off_for_one_slots_refusal(tmp_path):
    clock = Clock()
    td, starter = await _claimed(tmp_path, clock=clock)
    refused = _vector("another_trust_domain")["payload"]
    assert _detail(await starter.start(refused))["code"] == "domain_mismatch"
    await _settle(starter, clock)
    assert _poweroffs(td) == 0


async def test_a_slots_memory_high_is_max_for_every_class():
    """memory.max is a slot's only memory bound; the earlier 7/8 memory.high is gone.
    """
    for slot_class in ("small", "medium", "large"):
        controls = resources.slot_controls(resources.Slot(0, slot_class, "1"))
        assert controls["memory.high"] == "max"
        assert controls["memory.max"] == str(
            ss.RUNTIME_POLICIES_V3[slot_class]["app"]["memory_bytes"]
        )


async def test_a_slot_whose_memory_high_reads_back_otherwise_is_refused(tmp_path):
    """A slot cgroup with a throttle below memory.max reads back as a mismatch."""
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 3, "small", "m34-high")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sid = payload["sandbox_id"]
    cgroup = td.paths.cgroup_root / "chutes-sandboxes" / sid
    slot = resources.Slot(3, "small", (cgroup / "cpuset.cpus").read_text())
    resources.readback_cgroups(td.host, sid, slot.runtime, slot=slot)
    (cgroup / "memory.high").write_text("939524096")
    with pytest.raises(resources.ReadbackMismatch, match="memory.high"):
        resources.readback_cgroups(td.host, sid, slot.runtime, slot=slot)


async def test_the_claim_sets_the_members_dirty_limits_and_reads_them_back(
    tmp_path,
):
    td, starter = await _claimed(tmp_path)
    vm = td.paths.sysctl_vm
    assert (vm / "dirty_bytes").read_text() == str(resources.MEMBER_DIRTY_BYTES)
    assert (vm / "dirty_background_bytes").read_text() == str(
        resources.MEMBER_DIRTY_BACKGROUND_BYTES
    )
    assert resources.MEMBER_DIRTY_BACKGROUND_BYTES < resources.MEMBER_DIRTY_BYTES
    assert dict(resources.DIRTY_SYSCTLS) == {
        "dirty_bytes": resources.MEMBER_DIRTY_BYTES,
        "dirty_background_bytes": resources.MEMBER_DIRTY_BACKGROUND_BYTES,
    }


async def test_dirty_limits_that_read_back_otherwise_are_a_mismatch(
    tmp_path, monkeypatch
):
    td = MemberTD(tmp_path)
    real = resources._write

    def write(path, value):
        real(path, "0" if path.name == "dirty_background_bytes" else value)

    monkeypatch.setattr(resources, "_write", write)
    with pytest.raises(resources.ReadbackMismatch, match="dirty_background_bytes"):
        resources.apply_dirty_limits(td.host)
    monkeypatch.setattr(resources, "_write", real)
    assert resources.apply_dirty_limits(td.host) == dict(resources.DIRTY_SYSCTLS)


async def test_resources_slot_controls_are_the_class_on_its_group():
    slot = resources.Slot(4, "small", "3")
    assert resources.slot_controls(slot) == {
        "memory.max": "1073741824",
        "memory.swap.max": "0",
        "cpu.max": "25000 100000",
        "cpuset.cpus": "3",
        "pids.max": "1024",
        "io.weight": "default 100",
        # No throttle below memory.max
        "memory.high": "max",
    }
    assert resources.container_resource_args(slot.runtime, slot.cpuset)[:2] == [
        "--cpus=0.25",
        "--cpuset-cpus=3",
    ]
    assert (slot.port, slot.uid_base, slot.project_quota_id) == (
        8104,
        1000000 + 4 * 65536,
        1004,
    )


# the dispatcher on both classes, and an agent restart -------------------------------------------


class Runner:
    def __init__(self, server_id):
        self.server_id = server_id
        self.config = type(
            "Config",
            (),
            {"provision_sentinel_path": "/nonexistent", "owner_ssh_user": "chutes"},
        )()


async def test_the_isolated_shape_refuses_claim_member_and_its_start_stays_single_use(
    tmp_path,
):
    from chutes_sandbox.dispatch import build_sandbox_handler
    from chutes_sandbox.start import SandboxStarter

    from .fakes import FakeTD, payload

    td = FakeTD(tmp_path)
    clock = Clock()

    async def probe(upstreams, ca_bundle):
        return None

    starter = SandboxStarter(
        server_id=START_V4["registrations"]["tdx"]["isolated"]["server_id"],
        provision_sentinel_path="/nonexistent",
        owner_ssh_user="chutes",
        host=td.host,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        dot_probe=probe,
        provisioned_boot_reason=lambda path, user: None,
    )
    handler = build_sandbox_handler(Runner("x"), starter=starter)
    assert handler.member is None
    for command, data in (
        ("claim_member", claims()["direct_tdx"]),
        ("release_slot", {"sandbox_id": payload()["sandbox_id"]}),
        ("release_member", {}),
    ):
        ack = await handler(command, data)
        assert _detail(ack)["code"] == "class_refused", (command, ack)
    assert not td.paths.member_state_file.exists() and not td.paths.state_file.exists()
    assert td.calls == []
    first = await handler("start_sandbox", payload())
    assert first["status"] == "ok", first
    assert await handler("start_sandbox", payload()) == first
    other = await handler("start_sandbox", payload(lifetime_max_seconds=60))
    assert _detail(other)["code"] == "already_started"
    assert _detail(await handler("claim_member", claims()["direct_tdx"]))["code"] == (
        "class_refused"
    )


async def test_the_shared_shape_routes_every_member_command_to_the_member(tmp_path):
    from chutes_sandbox.dispatch import build_sandbox_handler
    from chutes_sandbox.start import SandboxStarter

    td = MemberTD(tmp_path)
    member = _member(td)
    starter = SandboxStarter(
        server_id="x",
        provision_sentinel_path="/nonexistent",
        owner_ssh_user="chutes",
        host=td.host,
    )
    handler = build_sandbox_handler(Runner("x"), starter=starter, member=member)
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "route/0")
    assert _detail(await handler("start_sandbox", payload))["code"] == (
        "member_not_claimed"
    )
    assert (await handler("claim_member", claims()["direct_tdx"]))["status"] == "ok"
    td.offer_image(payload["image"])
    assert (await handler("start_sandbox", payload))["status"] == "ok"
    released = await handler("release_slot", {"sandbox_id": payload["sandbox_id"]})
    assert _detail(released)["status"] == "released"
    assert (await handler("release_member", {}))["status"] == "ok"
    assert (await handler("deploy_chute", {}))["status"] == "rejected"
    assert (await handler("nonsense", {}))["status"] == "unknown_command"
    assert not td.paths.state_file.exists()


async def test_an_agent_restart_after_a_claim_refuses_seals_the_ledger_and_powers_off(
    tmp_path,
):
    """A restarted agent that finds member-state.json refuses every command, stops every sandboxd
    (each signs its close), seals the ledger agent_restart, stops memberd and powers off."""
    from chutes_sandbox.dispatch import build_sandbox_handler
    from chutes_sandbox.start import SandboxStarter

    td, first = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "restart/0")
    assert (await _start(td, first, payload))["status"] == "ok"
    # the agent restarts in the same boot: a new handler over the same TD
    starter = SandboxStarter(
        server_id="x",
        provision_sentinel_path="/nonexistent",
        owner_ssh_user="chutes",
        host=td.host,
    )
    member = _member(td)
    handler = build_sandbox_handler(Runner("x"), starter=starter, member=member)
    assert handler.restarted
    await asyncio.wait_for(
        asyncio.gather(*list(starter._background), return_exceptions=True), 5
    )
    for command in ("claim_member", "start_sandbox", "release_slot", "release_member"):
        ack = await handler(command, {})
        assert _detail(ack)["code"] == "already_claimed", (command, ack)
    assert ["systemctl", "stop", "chutes-sandboxd@*.service"] in td.calls
    assert payload["sandbox_id"] in td.close_reports
    last = td.ledger.entries[-1]["record"]
    assert last["kind"] == "member_close"
    assert last["data"]["reason"] == "agent_restart"
    assert last["data"]["egress_slice_oom"] == {
        "local_oom": 0,
        "oom": 0,
        "oom_kill": 0,
    }
    assert td.ledger_check()["state"] == "sealed"
    assert td.units[launch.MEMBER_UNIT] == "inactive"
    assert _poweroffs(td) == 1


async def test_an_unexpected_error_in_a_starts_checks_acks_session_failed(
    tmp_path, monkeypatch
):
    td, starter = await _claimed(tmp_path)

    def broken(*args, **kwargs):
        raise RuntimeError("a checker bug")

    monkeypatch.setattr(member, "validate_payload", broken)
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "bug/0")
    detail = _detail(await _start(td, starter, payload))
    assert detail["code"] == "session_failed" and "a checker bug" in detail["message"]
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    assert not starter.poweroff_requested


async def test_a_release_whose_seal_fails_still_acks_and_powers_off(
    tmp_path, monkeypatch
):
    clock = Clock()
    td, starter = await _claimed(tmp_path, clock=clock)

    async def broken(kind, data):
        raise RuntimeError("memberd's answer was garbled")

    monkeypatch.setattr(starter, "_append", broken)
    ack = await starter.release_member({})
    assert _detail(ack)["code"] == "session_failed"
    assert await starter.release_member({}) == ack
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


# The slot's inode limit and the slices the ledger reports ------------------


async def test_each_slot_open_signs_its_inode_limit_and_the_control_cpus_it_read(
    tmp_path,
):
    """Each slot's store is held to its class's inode limit beside its
    quota, and its ``slot_open`` names that limit as read back and the effective CPUs of the
    control and egress slices, which the claim started (so the egress slice's cgroup exists
    before any slot's egress service) and pinned to the control CPUs."""
    td, starter = await _claimed(tmp_path)
    calls = [" ".join(call) for call in td.calls]
    for unit in ("chutes-control.slice", "chutes-sandbox-egress.slice"):
        assert calls.index(f"systemctl start {unit}") < calls.index(
            next(
                c
                for c in calls
                if c.startswith(f"systemctl set-property --runtime {unit}")
            )
        )
    payloads = [
        _slot_payload("shared_console_small_tdx", 0, "small", "inodes/0"),
        _slot_payload("shared_console_small_tdx", 1, "medium", "inodes/1"),
        _slot_payload("shared_console_small_tdx", 5, "large", "inodes/5"),
    ]
    for payload in payloads:
        assert (await _start(td, starter, payload))["status"] == "ok"
    opens = [r["data"] for r in _records(td) if r["kind"] == "slot_open"]
    assert [d["inode_limit"] for d in opens] == [131072, 524288, 1572864]
    assert td.quota.inode_limits == {
        ss.slot_project_quota_id(0): 131072,
        ss.slot_project_quota_id(1): 524288,
        ss.slot_project_quota_id(5): 1572864,
        999: ss.SHAPES_V4[("tdx", "c3-standard-8")]["image_store_quota_bytes"] // 16384,
    }
    for data in opens:
        assert data["control_cpus_effective"] == {
            "control_slice": "0",
            "egress_slice": "0",
        }
    assert td.ledger_check()["state"] == "open"


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
async def test_a_slot_does_not_open_while_a_control_slice_runs_on_app_cpus(
    tmp_path, tee
):
    """The control CPU rule: when a slice's effective CPUs reach past the shape's control CPUs (step
    1's unpinned egress slice) the start fails readback_mismatch, nothing is appended, and the index
    is free again once the rule holds; an unreadable slice refuses the same way."""
    td, starter = await _claimed(tmp_path, tee=tee, kind="trial")
    row = ss.SHAPES_V4[(tee, td.machine)]
    effective = td.slice_dir(launch.EGRESS_SLICE) / "cpuset.cpus.effective"
    effective.write_text(f"0-{row['vcpus'] - 1}\n")
    base = f"shared_grader_small_{tee}"
    group = {"tdx": "1", "sev-snp": "2"}[tee]
    payload = _slot_payload(base, 0, "small", f"pinned/{tee}")
    ack = await _start(td, starter, payload)
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert "egress_slice" in _detail(ack)["message"]
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    effective.unlink()
    retry = _slot_payload(base, 0, "small", f"pinned/{tee}/2")
    assert _detail(await _start(td, starter, retry))["code"] == "readback_mismatch"
    effective.write_text(row["control_cpus"] + "\n")
    again = _slot_payload(base, 0, "small", f"pinned/{tee}/3")
    assert (await _start(td, starter, again))["status"] == "ok"
    opened = _records(td)[-1]["data"]
    assert opened["slot"] == 0 and opened["cpuset"] == group
    assert opened["control_cpus_effective"]["egress_slice"] == row["control_cpus"]


async def test_slot_close_and_member_close_carry_the_egress_slice_oom_counters(
    tmp_path,
):
    """A live check could not read the egress slice's memory.events without root: each slot_close and
    the member_close now sign them (the slice's own and with its brokers), null when unread.
    """
    clock = Clock()
    td, starter = await _claimed(tmp_path, clock=clock)
    first, second = (
        _slot_payload("shared_console_small_tdx", index, "small", f"oom/{index}")
        for index in (0, 1)
    )
    for payload in (first, second):
        assert (await _start(td, starter, payload))["status"] == "ok"
    td.slice_oom(oom=1, oom_kill=1)  # one slot's broker killed at its own MemoryMax
    assert (await starter.release_slot({"sandbox_id": first["sandbox_id"]}))[
        "status"
    ] == "ok"
    assert _records(td)[-1]["data"]["egress_slice_oom"] == {
        "local_oom": 0,
        "oom": 1,
        "oom_kill": 1,
    }
    events = td.slice_dir(launch.EGRESS_SLICE) / "memory.events"
    events.unlink()
    assert (await starter.release_slot({"sandbox_id": second["sandbox_id"]}))[
        "status"
    ] == "ok"
    assert _records(td)[-1]["data"]["egress_slice_oom"] is None
    td.slice_oom(oom=2, oom_kill=1)
    assert (await starter.release_member({}))["status"] == "ok"
    last = _records(td)[-1]
    assert last["kind"] == "member_close"
    assert last["data"]["egress_slice_oom"]["oom"] == 2
    assert td.ledger_check()["state"] == "sealed"
    await _settle(starter, clock)


# the image's file count against the slot's inode limit ---------------------------------------------


async def test_an_image_with_more_files_than_its_slot_class_fails_at_its_copy(
    tmp_path, monkeypatch
):
    """Under the per-slot-copy fallback the image's files count
    against the slot's inode limit, and the size rule checks bytes only. The agent's slot podman
    kept ``CAP_SYS_RESOURCE``, so ``podman create`` copied an image of more files than the class's
    limit past it and the start succeeded with the slot's project over its limit. The slot's podman
    now runs without it: the copy is refused at the limit, the start fails with nothing appended
    (``slot_unavailable``, reason ``image_too_many_files``, so the failure
    names the cause), the slot's store is removed, and the index takes a fitting image next. The
    small class's limit is 64 here (131,072 on the shapes)."""
    real = ss.slot_inode_limit

    def limit(row, slot_class):
        return 64 if slot_class == "small" else real(row, slot_class)

    td, starter = await _claimed(tmp_path)
    monkeypatch.setattr(ss, "slot_inode_limit", limit)
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "files/2")
    td.offer_image(payload["image"], files=100)
    ack = await starter.start(payload)
    detail = _detail(ack)
    # The start's failure names the cause (it was session_failed).
    assert (detail["code"], detail["reason"]) == (
        "slot_unavailable",
        "image_too_many_files",
    ), ack
    assert "disk quota exceeded" in detail["message"], detail
    assert "small slot class's quota (64 files" in detail["message"], detail
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    project = ss.slot_project_quota_id(2)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0
    monkeypatch.undo()
    retry = _slot_payload("shared_console_small_tdx", 2, "small", "files/2b")
    retry["image"] = {**retry["image"], "manifest_digest": "sha256:" + "e" * 64}
    assert (await _start(td, starter, retry))["status"] == "ok"
    assert _records(td)[-1]["data"]["inode_limit"] == 131072
    assert td.ledger_check()["state"] == "open"


# A deep path and podman's warning lines before its error.
DEEP_COPY_DIR = (
    "app/node_modules/.pnpm/@typescript-eslint+typescript-estree@6.21.0_typescript@5.4.5/"
    "node_modules/@typescript-eslint/typescript-estree/dist/create-program/"
    "getWatchProgramsForProjects/" + "d" * 40
)
PODMAN_WARNINGS = [
    'time="2026-11-03T18:00:00Z" level=warning msg="The cgroupv2 manager is set to systemd '
    'but there is no systemd user session available"'
] * 2


async def test_a_copy_refused_at_its_quota_names_the_cause_past_a_long_path_and_warnings(
    tmp_path, monkeypatch
):
    """The cause was read from the create's message cut to 300 characters. podman's real refusal
    (libpod setupStorage over c/storage's ID-map chown) names the failing file's absolute path
    before "disk quota exceeded", so a deep ``node_modules`` path, or podman's warning lines before
    its error, hid it and the start answered ``session_failed``. The fake now answers podman's
    message; the start names the cause.
    """
    real = ss.slot_inode_limit
    monkeypatch.setattr(
        ss,
        "slot_inode_limit",
        lambda row, slot_class: 64 if slot_class == "small" else real(row, slot_class),
    )
    td, starter = await _claimed(tmp_path)
    td.copy_dir = DEEP_COPY_DIR
    td.create_warnings = PODMAN_WARNINGS
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "files/deep")
    td.offer_image(payload["image"], files=100)
    ack = await starter.start(payload)
    detail = _detail(ack)
    assert (detail["code"], detail["reason"]) == (
        "slot_unavailable",
        "image_too_many_files",
    ), ack
    assert "small slot class's quota (64 files" in detail["message"], detail
    assert "disk quota exceeded" in detail["message"], detail
    assert "level=warning" not in detail["message"], detail
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    project = ss.slot_project_quota_id(2)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0


async def test_the_egress_slice_oom_counters_are_the_three_that_carry_information(
    tmp_path,
):
    """``memory.events.local``'s ``oom_kill`` counts kills of the slice's own processes, and a slice
    holds none (each broker runs in its service below it), so it always read 0. ``egress_slice_oom``
    carries ``oom`` and ``oom_kill`` of the slice with its brokers and ``local_oom``, the slice's
    own limit reached; the walk refuses a record that still names a local ``oom_kill``."""
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "three/0")
    assert (await _start(td, starter, payload))["status"] == "ok"
    td.slice_oom(oom=3, oom_kill=2, local_oom=1)
    assert (await starter.release_slot({"sandbox_id": payload["sandbox_id"]}))[
        "status"
    ] == "ok"
    counters = _records(td)[-1]["data"]["egress_slice_oom"]
    assert counters == {"local_oom": 1, "oom": 3, "oom_kill": 2}
    assert ss.EGRESS_SLICE_OOM_KEYS == ("local_oom", "oom", "oom_kill")
    with pytest.raises(ss.SessionError):
        ss._egress_slice_oom_ok({**counters, "local_oom_kill": 0}, "egress_slice_oom")
    with pytest.raises(ss.SessionError):
        ss._egress_slice_oom_ok({**counters, "local_oom": 4}, "egress_slice_oom")


# Only the create runs without CAP_SYS_RESOURCE ---------------------------------


def _small_inode_limit(monkeypatch, limit: int = 64) -> None:
    real = ss.slot_inode_limit
    monkeypatch.setattr(
        ss,
        "slot_inode_limit",
        lambda row, slot_class: (
            limit if slot_class == "small" else real(row, slot_class)
        ),
    )


def _fill_slot(td: MemberTD, key: str, index: int, fill: str) -> None:
    """The workload fills its slot's store to its inode or block limit through overlayfs, which
    holds it to the project's limits (``held``), until EDQUOT."""
    project = ss.slot_project_quota_id(index)
    upper = td.paths.scratch_root / key / "overlay" / "w" / "diff"
    with pytest.raises(OSError) as raised:
        if fill == "inodes":
            for count in range(100000):
                td.quota.touch(upper / f"f{count}")
        else:
            used = td.quota.usage(storage.SCRATCH_DEVICE, project).used_bytes
            td.quota.write(upper / "big", td.quota.limits[project] - used)
            td.quota.write(upper / "big", 4096)
    assert raised.value.errno == errno.EDQUOT


@pytest.mark.parametrize("fill", ["inodes", "blocks"])
async def test_a_slot_its_workload_filled_to_its_inode_or_block_limit_is_released(
    tmp_path, monkeypatch, fill
):
    """podman's ``rm`` and ``container exists`` write its state in the slot's store (the state DB's
    journal, a new file: ``storage_fakes``' state write), so with the slot's every podman run
    without ``CAP_SYS_RESOURCE`` the teardown of a slot its workload had filled to its inode or
    block limit failed EDQUOT, and the index was quarantined for the boot. Only the create runs
    without it now: such a slot is released, its store removed, and its index opens again. The probe
    shows the fake refuses a podman without the capability there."""
    _small_inode_limit(monkeypatch)
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 1, "small", f"full/{fill}")
    assert (await _start(td, starter, payload))["status"] == "ok"
    sandbox_id = payload["sandbox_id"]
    _fill_slot(td, sandbox_id, 1, fill)
    view = member_store_view(td.paths.run_root)
    probe = await td.host.slot_copy_podman(sandbox_id, image_store=view).run(
        "container", "exists", f"sbx-{sandbox_id}"
    )
    assert probe.rc == 125 and b"unable to open database file" in probe.stderr
    assert td.state_db_failures == [("container exists", errno.EDQUOT, True)]
    ack = await starter.release_slot({"sandbox_id": sandbox_id})
    assert ack["status"] == "ok", ack
    assert _detail(ack)["status"] == "released", ack
    close = _records(td)[-1]["data"]
    assert close["status"] == "released"
    assert set(close["teardown"].values()) == {"removed"}, close["teardown"]
    assert starter.table.by_sandbox[sandbox_id].state == "released"
    assert td.state_db_failures == [("container exists", errno.EDQUOT, True)]
    project = ss.slot_project_quota_id(1)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0
    again = _slot_payload("shared_console_small_tdx", 1, "small", f"full/{fill}/b")
    again["image"] = {**again["image"], "manifest_digest": "sha256:" + "e" * 64}
    assert (await _start(td, starter, again))["status"] == "ok"
    assert td.ledger_check()["state"] == "open"


async def test_only_a_slots_create_runs_without_cap_sys_resource(tmp_path):
    """The slot's create podman drops ``CAP_SYS_RESOURCE``; its read-back ``inspect`` and its
    teardown's ``rm`` and ``container exists`` keep it, as sandboxd's podman does."""
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 0, "small", "caps/0")
    td.dropped.clear()
    calls = len(td.podman_calls)
    assert (await _start(td, starter, payload))["status"] == "ok"
    started = td.podman_calls[calls:]
    creates = [argv for argv in started if "create" in argv]
    assert len(creates) == 1
    # one store fill (pull, inspect: the store's own podman) and the create dropped it
    store_root = f"--root={td.store.root}"
    slot_drops = len(td.dropped) - sum(1 for argv in started if store_root in argv)
    assert slot_drops == 1, (td.dropped, started)
    td.dropped.clear()
    ack = await starter.release_slot({"sandbox_id": payload["sandbox_id"]})
    assert _detail(ack)["status"] == "released"
    assert td.dropped == []


# The member's lower-layer mode ---------------------------------------------


@pytest.mark.parametrize(
    "copies,shifting,mode",
    [
        (False, "true", "idmapped_shared"),
        (True, "false", "per_slot_copy"),
        # fail closed: podman names no shifting support, or an answer that is not "true"
        (True, None, "per_slot_copy"),
        (True, "yes", "per_slot_copy"),
    ],
)
async def test_the_claim_signs_the_detected_lower_layer_mode_in_member_open(
    tmp_path, copies, shifting, mode
):
    """The claim reads podman's ``Supports shifting`` for the member image store (in a probe
    cgroup it removes), the store applies the mode, and memberd signs it in member_open; the
    walk reports it."""
    td = MemberTD(tmp_path, copies=copies, supports_shifting=shifting)
    starter = _member(td)
    assert (await starter.claim(claims()["direct_tdx"]))["status"] == "ok"
    (opened,) = _records(td)
    assert opened["kind"] == "member_open"
    assert opened["data"]["lower_layers"] == mode
    assert td.member_launch.lower_layers == mode
    assert td.ledger_check()["lower_layers"] == mode
    assert starter.image_store.lower_layers == mode
    info = [argv for argv in td.podman_calls if "info" in argv]
    assert len(info) == 1 and f"--root={td.store.root}" in info[0]
    assert not (td.paths.cgroup_root / "chutes-sandboxes").exists()
    # the staged memberd.json held the mode and is gone
    assert not launch.member_creds_dir(td.host).exists()


async def test_a_claim_whose_podman_info_fails_is_refused_and_powers_off(tmp_path):
    td = MemberTD(tmp_path)
    td.info_override = "rc"
    clock = Clock()
    starter = _member(td, clock)
    ack = await starter.claim(claims()["direct_tdx"])
    assert _detail(ack)["code"] == "storage_failed", ack
    assert td.ledger is None  # memberd never started: nothing signed
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


def _many_files(monkeypatch) -> None:
    """The small class's inode limit 64 (131,072 on the shapes), as the INT4 tests use."""
    real = ss.slot_inode_limit
    monkeypatch.setattr(
        ss,
        "slot_inode_limit",
        lambda row, slot_class: 64 if slot_class == "small" else real(row, slot_class),
    )


async def test_a_big_image_runs_in_a_small_slot_of_an_idmapped_shared_member(
    tmp_path, monkeypatch
):
    """On fakes: with shared lowers an image larger than the small class's quota and
    with more files than its inode limit starts in a small slot (no size or copy refusal), and
    the slot's project holds only the slot's own writes."""
    _many_files(monkeypatch)
    td, starter = await _claimed(tmp_path, copies=False)
    assert starter.image_store.lower_layers == "idmapped_shared"
    payload = _slot_payload("shared_console_small_tdx", 2, "small", "big/2")
    td.offer_image(payload["image"], size=3 * GIB, files=200)
    ack = await starter.start(payload)
    assert ack["status"] == "ok", ack
    assert [r["kind"] for r in _records(td)] == ["member_open", "slot_open"]
    assert _records(td)[-1]["data"]["inode_limit"] == 64
    usage = td.quota.usage(storage.SCRATCH_DEVICE, ss.slot_project_quota_id(2))
    assert usage.used_inodes < 64 and usage.used_bytes < 64 * 1024**2
    # the image is in the member image store once, charged to its project
    assert td.quota.usage(storage.SCRATCH_DEVICE, 999).used_bytes >= 3 * GIB
    assert td.ledger_check()["state"] == "open"


@pytest.mark.parametrize(
    "size,files,reason",
    [
        (3 * GIB, 1, "image_exceeds_slot_class"),
        (64 * 1024**2, 200, "image_too_many_files"),
    ],
)
async def test_the_same_image_is_refused_on_a_per_slot_copy_member(
    tmp_path, monkeypatch, size, files, reason
):
    """The images the idmapped_shared member runs are refused on a member that signed
    per_slot_copy: the size rule at the agent for the size, the copy's quota for the files; nothing
    is appended."""
    _many_files(monkeypatch)
    td, starter = await _claimed(tmp_path, copies=True)
    assert _records(td)[0]["data"]["lower_layers"] == "per_slot_copy"
    payload = _slot_payload("shared_console_small_tdx", 2, "small", f"big/{reason}")
    td.offer_image(payload["image"], size=size, files=files)
    detail = _detail(await starter.start(payload))
    assert (detail["code"], detail["reason"]) == ("slot_unavailable", reason), detail
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    usage = td.quota.usage(storage.SCRATCH_DEVICE, ss.slot_project_quota_id(2))
    assert usage.used_inodes == 0


@pytest.mark.parametrize("copies", [False, True])
@pytest.mark.parametrize("fill", ["inodes", "blocks"])
async def test_a_slots_own_writes_stay_under_its_limits_in_either_mode(
    tmp_path, monkeypatch, copies, fill
):
    """Whether the lowers are shared or copied, the workload's own files
    and blocks are held to its slot's inode and block limits (EDQUOT), its co-tenant keeps
    writing, and the slot is released at its teardown."""
    _small_inode_limit(monkeypatch)
    td, starter = await _claimed(tmp_path, copies=copies)
    full = _slot_payload("shared_console_small_tdx", 1, "small", f"own/{fill}/1")
    other = _slot_payload("shared_console_small_tdx", 3, "small", f"own/{fill}/3")
    other["image"] = {**other["image"], "manifest_digest": "sha256:" + "e" * 64}
    for payload in (full, other):
        assert (await _start(td, starter, payload))["status"] == "ok"
    _fill_slot(td, full["sandbox_id"], 1, fill)
    upper = td.paths.scratch_root / other["sandbox_id"] / "overlay" / "w" / "diff"
    for count in range(8):
        td.quota.touch(upper / f"own{count}")
    td.quota.write(upper / "data", 1024**2)
    ack = await starter.release_slot({"sandbox_id": full["sandbox_id"]})
    assert _detail(ack)["status"] == "released", ack
    project = ss.slot_project_quota_id(1)
    assert td.quota.usage(storage.SCRATCH_DEVICE, project).used_inodes == 0
    assert td.ledger_check()["state"] == "open"


async def test_an_edquot_create_on_an_idmapped_shared_member_is_not_the_images_files():
    """``copy_refusal`` names ``image_too_many_files`` only for a per_slot_copy member: with
    shared lowers the create copies nothing, so its EDQUOT stays the create's failure.
    """
    from chutes_sandbox.errors import SessionFailed
    from chutes_sandbox.resources import Slot

    failure = SessionFailed("podman create failed: lchown /x: disk quota exceeded")
    failure.quota_exceeded = True
    slot = Slot(2, "small", "1")
    assert member.copy_refusal(failure, slot, 64, "idmapped_shared") is failure
    refused = member.copy_refusal(failure, slot, 64, "per_slot_copy")
    assert isinstance(refused, SlotUnavailable)
    assert refused.reason == "image_too_many_files"


async def test_a_member_v2_slots_sandboxd_capabilities_are_read_back(tmp_path):
    """Once a slot's sandboxd unit has started, the
    agent reads its main process's own sets back beside its MemoryMax: no CAP_SYS_RESOURCE (it
    drops it itself; the bounding set keeps it for podman). A sandboxd that still holds it fails
    the start readback_mismatch, and its slot is closed."""
    td, starter = await _claimed(tmp_path)
    payload = _slot_payload("shared_console_small_tdx", 3, "small", "caps/ok")
    ack = await _start(td, starter, payload)
    assert ack["status"] == "ok", ack
    sandboxd = f"chutes-sandboxd@{payload['sandbox_id']}.service"
    calls = [" ".join(call) for call in td.calls]
    assert calls.index(f"systemctl start {sandboxd}") < calls.index(
        f"systemctl show -pMainPID {sandboxd}"
    )
    shown = await launch.readback_sandboxd_capabilities(
        starter.host, payload["sandbox_id"], member_version=2
    )
    assert shown["CapEff"] == "000001fffeffffff"
    assert shown["CapBnd"] == "000001ffffffffff"
    assert (
        await launch.readback_sandboxd_capabilities(
            starter.host, payload["sandbox_id"], member_version=1
        )
        == {}
    )
    before = len(_records(td))
    td.sandboxd_caps = 0x000001FFFFFFFFFF
    held = _slot_payload("shared_console_small_tdx", 4, "small", "caps/held")
    ack = await _start(td, starter, held)
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert "CAP_SYS_RESOURCE" in _detail(ack)["message"]
    assert [r["kind"] for r in _records(td)][before:] == ["slot_open", "slot_close"]
    assert td.units[f"chutes-sandboxd@{held['sandbox_id']}.service"] != "active"

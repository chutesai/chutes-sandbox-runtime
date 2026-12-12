"""Member v2: a gVisor member claimed, its slots started cold and from prepared
slots, memberd's member record v2, and the refusals, on ``warm_member_fakes.WarmMemberTD``
(memberd's real ledger behind its real socket, each sandboxd's launch checked by sandboxd's own
``load_launch``/``load_warm_launch``). Function-based tests.
"""

from __future__ import annotations

import json
import os

import pytest
from chutes_sandbox import storage
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import oci_runtime

from .gvisor_fakes import gvisor_claim, gvisor_payload, install_runtime
from .member_fakes import claims
from .warm_member_fakes import (
    WarmMemberTD,
    claimed,
    detail,
    member,
    prepare_payload,
    settle,
    slot_payload,
)

pytestmark = pytest.mark.asyncio
BASE = "shared_console_small_tdx"
SANDBOX_A = "1d7a52f0-4a41-4b8e-9f43-5f3a8b2c0a11"
SANDBOX_B = "2e8b63a1-5b52-4c9f-8a54-6a4b9c3d1b22"


def _records(td) -> list[dict]:
    return [entry["record"] for entry in td.ledger.entries]


async def _done(td, starter):
    await td.stop_waiting()
    await settle(starter)
    await td.stop_memberd()
    oci_runtime.forget_loaded()


async def _start(td, starter, payload) -> dict:
    td.offer_image(payload["image"])
    return await starter.start(payload)


def _slot_calls(td, key: str) -> list[list[str]]:
    """The podman calls of the slot whose store is ``key``'s."""
    return [call for call in td.podman_calls if any(key in a for a in call[1:4])]


# claim -------------------------------------------------------------------------------------


async def test_a_gvisor_claim_signs_member_session_v2_with_its_runtime(tmp_path):
    td, starter = await claimed(tmp_path, gvisor=True)
    runtime = oci_runtime.load_runtime(td.paths.oci_runtime_gvisor)
    session = td.ledger.session
    ss.validate_member_session_v2(session)
    assert session["schema"] == ss.MEMBER_SESSION_SCHEMA_V2
    assert session["oci_runtime"] == {
        "config_sha256": runtime.config_sha256,
        "name": "gvisor",
        "release": "release-20261116.0",
    }
    assert session["shape"] == ss.member_shape(
        "tdx",
        "c3-standard-8",
        scratch_total_bytes=session["shape"]["scratch_total_bytes"],
        member_version=2,
    )
    (opened,) = _records(td)
    assert opened["schema"] == ss.MEMBER_RECORD_SCHEMA_V2
    assert opened["data"]["oci_runtime"] == {
        "config_sha256": runtime.config_sha256,
        "name": "gvisor",
    }
    # the member binds to the image's signed provenance
    block = {"gvisor": ss.gvisor_provenance_entry(runtime.raw)}
    assert ss.check_member_oci_runtime(session, block) == "gvisor"
    checked = td.ledger_check()
    assert checked["state"] == "open" and checked["oci_runtime"]["name"] == "gvisor"
    assert starter.member["oci_runtime"] == "gvisor"
    assert starter.member["member_version"] == 2
    await _done(td, starter)


async def test_a_runc_claim_signs_member_session_v2_with_the_runc_block(
    tmp_path,
):
    td, starter = await claimed(tmp_path, kind="trial")
    session = td.ledger.session
    assert session["schema"] == ss.MEMBER_SESSION_SCHEMA_V2
    assert session["oci_runtime"] == ss.runc_member_block()
    assert ss.check_member_oci_runtime(session, None) == "runc"
    assert _records(td)[0]["data"]["oci_runtime"] == {
        "config_sha256": None,
        "name": "runc",
    }
    await _done(td, starter)


@pytest.mark.parametrize("name", ["trial_tdx", "trial_sev-snp"])
async def test_a_gvisor_claim_on_a_hosted_domain_is_refused(tmp_path, name):
    tee = name.split("_", 1)[1]
    td = WarmMemberTD(tmp_path, tee=tee)
    install_runtime(td)
    starter = member(td)
    ack = await starter.claim(gvisor_claim(claims()[name]))
    assert detail(ack)["code"] == "runtime_refused"
    assert td.memberd_starts == 0
    assert not any(c[:2] == ["systemctl", "set-property"] for c in td.calls)
    await settle(starter)
    oci_runtime.forget_loaded()


async def test_a_gvisor_claim_on_an_image_without_the_runtime_is_refused(tmp_path):
    td = WarmMemberTD(tmp_path)
    oci_runtime.forget_loaded()
    starter = member(td)
    ack = await starter.claim(gvisor_claim(claims()["direct_tdx"]))
    assert detail(ack)["code"] == "runtime_refused"
    assert "no gVisor runtime" in detail(ack)["message"]
    assert td.memberd_starts == 0
    await settle(starter)


async def test_a_gvisor_claim_whose_runtime_file_does_not_check_is_refused(tmp_path):
    td = WarmMemberTD(tmp_path)
    install_runtime(td)
    raw = json.loads(td.paths.oci_runtime_gvisor.read_bytes())
    raw["flags"] = raw["flags"][:-1]
    td._write(td.paths.oci_runtime_gvisor, ss.canonical(raw))
    oci_runtime.forget_loaded()
    starter = member(td)
    ack = await starter.claim(gvisor_claim(claims()["direct_tdx"]))
    assert detail(ack)["code"] == "runtime_refused"
    await settle(starter)
    oci_runtime.forget_loaded()


async def test_a_claim_naming_runc_explicitly_is_refused_body_invalid(tmp_path):
    td = WarmMemberTD(tmp_path)
    starter = member(td)
    claim = {**claims()["direct_tdx"], "oci_runtime": "runc"}
    ack = await starter.claim(claim)
    assert detail(ack)["code"] == "body_invalid"
    await settle(starter)


@pytest.mark.parametrize("gvisor", [False, True])
@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("core_pattern", "|/usr/share/apport/apport -p%p -s%s -c%c\n"),
        ("core_pattern", None),
        ("suid_dumpable", "2\n"),
    ],
)
async def test_a_claim_on_a_td_whose_core_dumps_leave_the_kernel_is_refused(
    tmp_path, name, value, gvisor
):
    """The claim calls the core-dump check, before any effect: with ``kernel.core_pattern`` anything
    but ``|/bin/false`` (or unreadable) or ``fs.suid_dumpable`` anything but 0, the claim is
    ``readback_mismatch``, memberd never starts and nothing is appended, for a runc and a gVisor
    member alike."""
    td = WarmMemberTD(tmp_path)
    claim = claims()["direct_tdx"]
    if gvisor:
        install_runtime(td)
        claim = gvisor_claim(claim)
    path = getattr(td.paths, name)
    if value is None:
        path.unlink()
    else:
        path.write_text(value)
    starter = member(td)
    ack = await starter.claim(claim)
    assert ack["status"] == "failed", ack
    assert detail(ack)["code"] == "readback_mismatch", ack
    sysctl = "kernel.core_pattern" if name == "core_pattern" else "fs.suid_dumpable"
    assert sysctl in detail(ack)["message"]
    assert td.memberd_starts == 0
    assert td.ledger is None  # no member ledger was ever opened
    await settle(starter)
    oci_runtime.forget_loaded()


# start -------------------------------------------------------------------------------------


async def test_a_gvisor_slot_starts_with_session_v5_and_every_podman_call_on_runsc(
    tmp_path,
):
    td, starter = await claimed(tmp_path, gvisor=True)
    runtime = oci_runtime.load_runtime(td.paths.oci_runtime_gvisor)
    payload = gvisor_payload(slot_payload(BASE, 2, "small", SANDBOX_A))
    ack = await _start(td, starter, payload)
    assert ack["status"] == "ok", ack
    session = td.launches[SANDBOX_A].session
    ss.validate_session_v5(session)
    assert ss.is_gvisor_session(session)
    assert session["posture"]["version"] == ss.GVISOR_POSTURE_VERSION
    block = session["oci_runtime"]
    assert block["config_sha256"] == runtime.config_sha256
    assert block["host_pids_max"] == ss.gvisor_host_pids(1024) == 3136
    assert session["resources"]["pids_max"] == 1024
    assert ss.session_member_version(session) == 2
    provenance = {"gvisor": ss.gvisor_provenance_entry(runtime.raw)}
    assert ss.check_session_oci_runtime(session, provenance) == "gvisor"
    # sandboxd's own launch loaded the runtime file the session names
    assert td.launches[SANDBOX_A].oci_runtime is runtime
    # every podman call of the slot carries the runtime's flags; the create its four deltas
    calls = _slot_calls(td, SANDBOX_A)
    assert calls and all("--runtime=runsc" in call for call in calls)
    created = td.created_by_name[f"sbx-{SANDBOX_A}"]
    assert f"--pids-limit={ss.gvisor_host_pids(1024)}" in created
    assert f"--security-opt=seccomp={ss.GVISOR_SECCOMP_PROFILE_PATH}" in created
    assert not any(a.startswith("--security-opt=mask=") for a in created)
    tmp = storage.slot_tmp_dir(td.host, SANDBOX_A)
    assert f"--mount=type=bind,source={tmp},destination=/tmp" in created
    assert oct(os.stat(tmp).st_mode & 0o7777) == oct(0o1777)
    cgroup = td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_A
    assert (cgroup / "pids.max").read_text() == str(ss.gvisor_host_pids(1024))
    # the egress instance takes member v2's cap
    unit = f"chutes-sandbox-egress@{SANDBOX_A}.service"
    assert td.properties[unit] == {"MemoryMax": str(ss.SLOT_EGRESS_BYTES_V2)}
    # memberd's slot_open names the runtime; the ledger walks and names every slot's
    opened = _records(td)[-1]
    assert opened["kind"] == "slot_open" and opened["data"]["oci_runtime"] == "gvisor"
    checked = td.ledger_check()
    assert checked["state"] == "open"
    assert [slot["oci_runtime"] for slot in checked["slots"]] == ["gvisor"]
    # a second slot: each names the other as a gVisor co-tenant from its signed slot_open
    second = gvisor_payload(slot_payload(BASE, 3, "small", SANDBOX_B))
    assert (await _start(td, starter, second))["status"] == "ok"
    checked = td.ledger_check()
    session_b = td.launches[SANDBOX_B].session
    link = {"seq": 2, "sha256": checked["links"][2]}
    bound = ss.cotenants_of(
        checked,
        session_b,
        [{"op": "open", "data": {"boundary": {"ledger_head": link}}}],
    )
    assert bound["oci_runtime"]["name"] == "gvisor"
    assert [c["oci_runtime"] for c in bound["cotenants"]] == ["gvisor"]
    await _done(td, starter)


async def test_a_runc_start_on_a_gvisor_member_is_refused_and_nothing_appended(
    tmp_path,
):
    td, starter = await claimed(tmp_path, gvisor=True)
    payload = slot_payload(BASE, 2, "small", SANDBOX_A)
    ack = await _start(td, starter, payload)
    assert detail(ack)["code"] == "runtime_refused"
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    assert starter.table.held() == []
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_A).exists()
    await _done(td, starter)


async def test_a_gvisor_start_on_a_runc_member_is_refused(tmp_path):
    td, starter = await claimed(tmp_path)
    payload = gvisor_payload(slot_payload(BASE, 2, "small", SANDBOX_A))
    ack = await _start(td, starter, payload)
    assert detail(ack)["code"] == "runtime_refused"
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    await _done(td, starter)


@pytest.mark.parametrize("gvisor", [False, True])
@pytest.mark.parametrize("value", ["runc", "kata", "GVISOR", None, ["gvisor"]])
async def test_a_start_naming_runc_explicitly_or_another_value_is_body_invalid(
    tmp_path, value, gvisor
):
    """The one gVisor form is a top-level ``oci_runtime: "gvisor"`` and a runc payload has no key;
    any other value is refused, on either member, with nothing appended."""
    td, starter = await claimed(tmp_path, gvisor=gvisor)
    payload = {**slot_payload(BASE, 2, "small", SANDBOX_A), "oci_runtime": value}
    ack = await _start(td, starter, payload)
    assert detail(ack)["code"] == "body_invalid"
    assert [r["kind"] for r in _records(td)] == ["member_open"]
    await _done(td, starter)


async def test_a_member_v2_refuses_a_slot_index_past_its_refitted_slots_max(tmp_path):
    td, starter = await claimed(tmp_path)
    assert ss.SHAPES_MEMBER_V2[("tdx", "c3-standard-8")]["slots_max"] == 17  # refitted
    ack = await _start(td, starter, slot_payload(BASE, 17, "small", SANDBOX_A))
    assert detail(ack)["code"] == "body_invalid"
    assert "slots_max 17" in detail(ack)["message"]
    await _done(td, starter)


async def test_a_gvisor_slots_teardown_removes_its_container_through_runsc(tmp_path):
    td, starter = await claimed(tmp_path, gvisor=True)
    payload = gvisor_payload(slot_payload(BASE, 2, "small", SANDBOX_A))
    assert (await _start(td, starter, payload))["status"] == "ok"
    released = await starter.release_slot({"sandbox_id": SANDBOX_A})
    assert released["status"] == "ok", released
    removals = [
        call
        for call in td.podman_calls
        if [a for a in call[1:] if not a.startswith("--")][:1] == ["rm"]
        and any(SANDBOX_A in a for a in call)
    ]
    assert removals and all("--runtime=runsc" in call for call in removals)
    assert _records(td)[-1]["data"]["status"] == "released"
    await _done(td, starter)


# prepared slots ----------------------------------------------------------------------


async def test_a_gvisor_members_prepared_slot_is_a_gvisor_slot(tmp_path):
    td, starter = await claimed(tmp_path, gvisor=True)
    image = slot_payload(BASE, 3, "small", SANDBOX_A)["image"]
    td.offer_image(image)
    ack = await starter.prepare_slots(
        prepare_payload(starter, [(3, "small")], images=[image])
    )
    assert ack["status"] == "ok" and detail(ack)["failed"] == [], ack
    prepared = _records(td)[-1]
    assert prepared["kind"] == "slot_prepare"
    assert prepared["data"]["oci_runtime"] == "gvisor"
    token = prepared["data"]["token"]
    ahead = td.created_by_name[f"sbx-{token}"]
    assert "--runtime=runsc" in ahead
    assert f"--pids-limit={ss.gvisor_host_pids(1024)}" in ahead
    assert storage.slot_tmp_dir(td.host, token).is_dir()
    unit = f"chutes-sandbox-egress@{token}.service"
    assert td.properties[unit] == {"MemoryMax": str(ss.SLOT_EGRESS_BYTES_V2)}
    # its warm start: session v5, sandboxd's warm launch loads the runtime file
    payload = gvisor_payload(slot_payload(BASE, 3, "small", SANDBOX_A))
    started = await _start(td, starter, payload)
    assert started["status"] == "ok", started
    session = td.launches[SANDBOX_A].session
    assert ss.is_gvisor_session(session)
    assert td.launches[SANDBOX_A].object_key == token
    assert td.launches[SANDBOX_A].oci_runtime is not None
    checked = td.ledger_check()
    assert checked["state"] == "open"
    assert [p["oci_runtime"] for p in checked["prepared"]] == ["gvisor"]
    await _done(td, starter)

"""start_sandbox on a fake TD (podman, systemd, cgroupfs, nft are fakes). Payloads are start payload
v3 (the v4 start vectors: the v3 vectors, runtime policy v2, with the isolated boundary);
every start on an isolated shape signs session v4.
"""

from __future__ import annotations

import asyncio
import json

import pytest
from chutes_sandbox.start import SandboxStarter, failed_ack, request_digest
from chutes_sandbox_common import sandbox_session as ss

from .fakes import START, START_V3, START_V4, FakeTD, payload, v3_payload

pytestmark = pytest.mark.asyncio


class Clock:
    """A fake sleep: ``sleep(seconds)`` waits until the test advances past its deadline."""

    def __init__(self):
        self.now = 0.0
        self.waiters: list = []

    async def sleep(self, seconds: float) -> None:
        future = asyncio.get_running_loop().create_future()
        self.waiters.append((self.now + seconds, future))
        await future

    def advance(self, seconds: float) -> None:
        self.now += seconds
        for deadline, future in list(self.waiters):
            if deadline <= self.now and not future.done():
                future.set_result(None)
                self.waiters.remove((deadline, future))

    def monotonic(self) -> float:
        return self.now


def _starter(td: FakeTD, clock: Clock | None = None, **kwargs) -> SandboxStarter:
    async def probe(upstreams, ca_bundle):
        td.probed = (upstreams, ca_bundle)

    clock = clock or Clock()
    return SandboxStarter(
        server_id=START["registration"]["server_id"],
        provision_sentinel_path=str(td.root / "run/chutes-provision/provisioned"),
        owner_ssh_user="chutes",
        host=td.host,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        dot_probe=kwargs.pop("dot_probe", probe),
        provisioned_boot_reason=kwargs.pop(
            "provisioned_boot_reason", lambda path, user: None
        ),
        **kwargs,
    )


def _detail(ack: dict) -> dict:
    return json.loads(ack["detail"])


def _poweroffs(td: FakeTD) -> int:
    return sum(
        1 for call in td.calls if call == ["systemctl", "--no-block", "poweroff"]
    )


async def _settle(starter: SandboxStarter, clock: Clock) -> None:
    for _ in range(50):
        await asyncio.sleep(0)
        clock.advance(1)
    await asyncio.wait_for(starter.drain(), 5)


async def test_happy_path_acks_ok_and_records_bootstrap(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    request = payload()
    ack = await starter.start(request)
    assert ack["status"] == "ok", ack
    detail = _detail(ack)
    assert set(detail) == {"start_request_sha256", "session_sha256"}
    assert detail["start_request_sha256"] == ss.canonical_sha256(request)
    state = starter.state.read()
    assert state["state"] == "bootstrap" and state["ack"] == ack
    assert state["sandbox_id"] == request["sandbox_id"]
    # the credentials were staged and removed after READY
    assert not td.paths.creds_dir(request["sandbox_id"]).exists()
    assert td.units[f"chutes-sandboxd@{request['sandbox_id']}.service"] == "active"
    assert td.units[f"chutes-sandbox-egress@{request['sandbox_id']}.socket"] == "active"
    assert (
        td.units[f"chutes-sandbox-egress@{request['sandbox_id']}.service"] == "active"
    )
    assert td.probed[0][0]["server_name"] == "cloudflare-dns.com"
    assert _poweroffs(td) == 0
    assert starter._keys is None
    order = [call[:3] for call in td.calls if call[0] == "systemctl"]
    assert order[0] == [
        "systemctl",
        "start",
        f"chutes-sandboxd@{request['sandbox_id']}.service",
    ]


async def test_a_scratch_mode_start_acks_ok_on_a_fresh_scratch(tmp_path):
    """A scratch-mode start on a boot's fresh scratch filesystem, on SEV-SNP."""
    td = FakeTD(tmp_path, tee="sev-snp")
    starter = _starter(td)
    request = v3_payload("run_owned_scratch_agent_snp")
    assert request["runtime"]["storage"]["mode"] == "scratch"
    assert not td.paths.scratch_root.exists()
    ack = await starter.start(request)
    assert ack["status"] == "ok", ack
    assert (td.paths.scratch_root / request["sandbox_id"]).is_dir()
    assert starter.state.read()["state"] == "bootstrap"


async def test_redelivery_after_ok_is_byte_identical_without_side_effect(tmp_path):
    td = FakeTD(tmp_path)
    starter = _starter(td)
    request = payload()
    first = await starter.start(request)
    calls, podman = len(td.calls), len(td.podman_calls)
    second = await starter.start(json.loads(json.dumps(request)))
    assert second == first
    assert json.dumps(second, sort_keys=True) == json.dumps(first, sort_keys=True)
    assert (len(td.calls), len(td.podman_calls)) == (calls, podman)


async def test_a_different_payload_gets_already_started_and_one_poweroff(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    assert (await starter.start(payload()))["status"] == "ok"
    other = await starter.start(payload(service_nonce="e" * 64))
    assert other["status"] == "failed"
    assert _detail(other)["code"] == "already_started"
    again = await starter.start(payload(service_nonce="d" * 64))
    assert _detail(again)["code"] == "already_started"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1
    sandbox_id = payload()["sandbox_id"]
    assert [
        "systemctl",
        "stop",
        "--no-block",
        f"chutes-sandboxd@{sandbox_id}.service",
    ] in td.calls


def _as_v3(payload):
    """A v1 or v2 start vector moved onto the v3 registration and runtime policy v2, as start
    payload v3 (the isolated boundary added), its own defect kept: the registered v1
    measurement becomes the TDX v3 one and a static v1 runtime its v2 policy (a vector that
    mutates either keeps its mutation)."""
    if not isinstance(payload, dict):
        return payload
    value = json.loads(json.dumps(payload))
    if value.get("measurement_name") == START["registration"]["measurement_name"]:
        value["measurement_name"] = START_V3["registrations"]["tdx"]["measurement_name"]
    for mode, policy in START["runtime_policies"].items():
        if value.get("runtime") == policy:
            value["runtime"] = ss.RUNTIME_POLICIES_V2[mode]
    return _with_boundary(value)


def _with_boundary(payload):
    """A v3 start vector as start payload v3 (the isolated boundary added), its defect kept."""
    if not isinstance(payload, dict):
        return payload
    return {"boundary": {"mode": "isolated"}, **json.loads(json.dumps(payload))}


INVALID_VECTORS = [
    {**vector, "payload": _as_v3(vector["payload"]), "name": "v1-" + vector["name"]}
    for vector in START["payloads"]["invalid"]
] + [
    {
        **vector,
        "payload": _with_boundary(vector["payload"]),
        "name": "v3-" + vector["name"],
    }
    for vector in START_V3["payloads"]["invalid"]
]


@pytest.mark.parametrize("vector", INVALID_VECTORS, ids=lambda vector: vector["name"])
async def test_each_closed_schema_violation_is_body_invalid(tmp_path, vector):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    ack = await starter.start(vector["payload"])
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == vector["code"] == "body_invalid"
    assert td.podman_calls == []
    assert starter.state.read()["state"] == "failed"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_failed_redelivery_is_served_from_the_state_file(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    bad = payload(server_id="gcp-1")
    first = await starter.start(bad)
    second = await starter.start(json.loads(json.dumps(bad)))
    assert first == second
    assert _detail(first)["code"] == "body_invalid"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_a_provisioned_boot_is_refused(tmp_path):
    td = FakeTD(tmp_path)
    starter = _starter(
        td, provisioned_boot_reason=lambda path, user: "sentinel present"
    )
    ack = await starter.start(payload())
    assert _detail(ack)["code"] == "provisioned_boot"
    assert td.podman_calls == []


STEP_FAILURES = [
    ("cpus", "resources_failed"),
    ("memory", "resources_failed"),
    ("mount -t tmpfs", "storage_failed"),
    ("podman pull", "image_pull_failed"),
    ("digest", "digest_mismatch"),
    ("platform", "digest_mismatch"),
    ("ip netns add", "namespace_failed"),
    ("nft", "readback_mismatch"),
    ("podman create", "session_failed"),
    ("inspect_user", "readback_mismatch"),
    ("systemctl start chutes-sandboxd", "session_failed"),
    ("systemctl start chutes-sandbox-egress", "session_failed"),
    ("dot", "dns_unavailable_at_start"),
]


@pytest.mark.parametrize(
    ("step", "code"), STEP_FAILURES, ids=[s for s, _ in STEP_FAILURES]
)
async def test_each_step_failing_cleans_up_and_powers_off_once(tmp_path, step, code):
    td = FakeTD(tmp_path)
    clock = Clock()
    kwargs = {}
    if step == "cpus":
        td.cpus = 3
    elif step == "memory":
        # 1 kB below the 10 GiB app plus the 4 GiB reserve
        td.paths.meminfo.write_text(f"MemTotal: {14 * 1024 * 1024 - 1} kB\n")
    elif step == "digest":
        td.pull_digest = "sha256:" + "0" * 64
    elif step == "platform":
        td.pull_platform = ("linux", "arm64")
    elif step == "nft":
        td.ruleset = {"nftables": [{"table": {"family": "inet", "name": "other"}}]}
    elif step == "inspect_user":
        td.inspect_overrides["Config.User"] = "root"
    elif step == "dot":

        async def failing(upstreams, ca_bundle):
            raise OSError("no resolver")

        kwargs["dot_probe"] = failing
    else:
        td.fail(step)
    starter = _starter(td, clock, **kwargs)
    request = payload()
    if step == "dot":
        # The probe is retried with backoff on the starter's clock (``dot_probe_plan``): the
        # clock is advanced while it sleeps, until the probe's budget ends.
        task = asyncio.ensure_future(starter.start(request))
        for _ in range(200):
            for _ in range(30):
                await asyncio.sleep(0)
            if task.done():
                break
            clock.advance(1)
        ack = await asyncio.wait_for(task, 5)
    else:
        ack = await starter.start(request)
    assert ack["status"] == "failed", ack
    assert _detail(ack)["code"] == code, ack
    sandbox_id = request["sandbox_id"]
    assert not td.paths.creds_dir(sandbox_id).exists()
    assert starter._keys is None
    state = starter.state.read()
    assert state["state"] == "failed" and state["failure"] == {"code": code}
    if step not in ("cpus", "memory"):
        cgroup = td.paths.cgroup_root / "chutes-sandboxes" / sandbox_id
        assert not cgroup.exists()
    assert f"sbx-{sandbox_id}" not in td.netns
    assert _poweroffs(td) == 0  # not before the 10 s grace
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_a_cleanup_step_that_raises_still_records_acks_and_retires(tmp_path):
    """A cleanup step raising (run_command re-raises its timeout) skips neither the later steps, the
    failure record, the closed-code ack nor the power-off.
    """
    td = FakeTD(tmp_path)
    clock = Clock()
    td.ruleset = {"nftables": [{"table": {"family": "inet", "name": "other"}}]}
    original = td.host.runner

    async def runner(argv, timeout=None, input=None):
        if list(argv[:3]) == ["ip", "netns", "delete"]:
            raise asyncio.TimeoutError("synthetic namespace cleanup timeout")
        return await original(argv, timeout, input)

    td.host.runner = runner
    starter = _starter(td, clock)
    request = payload()
    ack = await starter.start(request)
    assert _detail(ack)["code"] == "readback_mismatch", ack
    state = starter.state.read()
    assert state["state"] == "failed" and state["ack"] == ack
    sandbox_id = request["sandbox_id"]
    # the steps after the raising one still ran
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / sandbox_id).exists()
    assert any(call[:2] == ["umount", "--lazy"] for call in td.calls)
    assert starter.poweroff_requested
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_a_hanging_cleanup_is_bounded_and_still_retires(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    td.ruleset = {"nftables": [{"table": {"family": "inet", "name": "other"}}]}
    td.hangs.add("ip netns delete")
    starter = _starter(td, clock, cleanup_bound=0.05)
    ack = await asyncio.wait_for(starter.start(payload()), 5)
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert starter.state.read()["state"] == "failed"
    assert starter.poweroff_requested
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_the_poweroff_waits_out_the_grace(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    ack = await starter.start(payload(server_id="gcp-1"))
    assert ack["status"] == "failed"
    await asyncio.sleep(0)
    clock.advance(9)
    await asyncio.sleep(0)
    assert _poweroffs(td) == 0
    clock.advance(1)
    await asyncio.wait_for(starter.drain(), 5)
    assert _poweroffs(td) == 1


async def test_two_different_payloads_at_once(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    first, second = await asyncio.gather(
        starter.start(payload()), starter.start(payload(service_nonce="c" * 64))
    )
    statuses = sorted([first["status"], second["status"]])
    assert statuses == ["failed", "ok"]
    failed = first if first["status"] == "failed" else second
    assert _detail(failed)["code"] == "already_started"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_one_payload_under_two_command_ids_at_once(tmp_path):
    td = FakeTD(tmp_path)
    starter = _starter(td)
    request = payload()
    first, second = await asyncio.gather(
        starter.start(request), starter.start(json.loads(json.dumps(request)))
    )
    assert first == second and first["status"] == "ok"
    creates = [call for call in td.podman_calls if "create" in call]
    assert len(creates) == 1


async def test_a_start_finishing_at_899_seconds_acks_ok(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    gate = asyncio.Event()

    async def slow_probe(upstreams, ca_bundle):
        await gate.wait()

    starter = _starter(td, clock, dot_probe=slow_probe)
    task = asyncio.ensure_future(starter.start(payload()))
    for _ in range(30):
        await asyncio.sleep(0)
    clock.advance(899)
    await asyncio.sleep(0)
    gate.set()
    ack = await asyncio.wait_for(task, 5)
    assert ack["status"] == "ok"
    assert _poweroffs(td) == 0


async def test_a_start_still_running_at_900_seconds_is_killed(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    td.hangs.add("pull")
    starter = _starter(td, clock)
    task = asyncio.ensure_future(starter.start(payload()))
    for _ in range(30):
        await asyncio.sleep(0)
    clock.advance(900)
    ack = await asyncio.wait_for(task, 5)
    assert _detail(ack)["code"] == "start_deadline"
    sandbox_id = payload()["sandbox_id"]
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / sandbox_id).exists()
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_request_digest_is_stable_for_a_non_canonical_payload():
    assert request_digest({"a": 1.5}) == request_digest({"a": 1.5})
    assert request_digest(payload()) == ss.canonical_sha256(payload())


async def test_ack_shapes_follow_the_start_fixture():
    acks = START["acks"]
    assert set(json.loads(acks["ok"]["detail"])) == set(acks["ok_detail_keys"])
    shaped = failed_ack("image_pull_failed", "podman pull failed")
    assert shaped == acks["failed"]
    assert START["limits"]["start_deadline_seconds"] == 900
    from chutes_sandbox.errors import FAILURE_CODES
    from chutes_sandbox.start import (
        FAILURE_POWEROFF_DELAY_SECONDS,
        START_DEADLINE_SECONDS,
    )

    assert START_DEADLINE_SECONDS == 900
    assert (
        FAILURE_POWEROFF_DELAY_SECONDS
        == START["limits"]["failure_poweroff_delay_seconds"]
    )
    # The closed list is the v4 start contract's, step 1's twelve first.
    from chutes_sandbox.errors import SLOT_UNAVAILABLE_REASONS

    # The module's SL-07 codes, the v4 contract's seventeen first, then
    # runtime_refused; the frozen v4 fixture is unchanged.
    assert FAILURE_CODES == ss.SL07_FAILURE_CODES
    assert list(FAILURE_CODES[: len(START_V4["failure_codes"])]) == (
        START_V4["failure_codes"]
    )
    assert FAILURE_CODES[len(START_V4["failure_codes"]) :] == ("runtime_refused",)
    assert list(FAILURE_CODES[: len(START["failure_codes"])]) == START["failure_codes"]
    assert list(SLOT_UNAVAILABLE_REASONS) == START_V4["slot_unavailable_reasons"]
    assert sorted(_detail(shaped)) == START_V4["failed_detail_keys"]
    reasoned = failed_ack("slot_unavailable", "slot 3 is live", "slot_live")
    assert sorted(_detail(reasoned)) == START_V4["slot_unavailable_detail_keys"]
    assert _detail(reasoned)["reason"] == "slot_live"


def _shape(tee: str, shape_class: str) -> dict:
    """The ``platform-shapes.json`` row of ``tee``'s shape of ``shape_class``."""
    return next(
        row
        for row in START_V4["platform_shapes"][tee]
        if ss.SHAPES_V4[(tee, row["machine_type"])]["class"] == shape_class
    )


def _claims() -> dict:
    return {item["name"]: item["claim"] for item in START_V4["claims"]["valid"]}


def _validate(vector: dict, measured) -> dict:
    from chutes_sandbox.payload import validate_payload

    tee, shape_class = vector["tee"], vector["shape_class"]
    registration = START_V4["registrations"][tee][shape_class]
    claim = _claims().get(vector["member"]) if vector["member"] else None
    return validate_payload(
        vector["payload"],
        server_id=registration["server_id"],
        registration=registration,
        mirror=measured.mirror,
        platform=measured.platform,
        client_spki_sha256=measured.client_spki_sha256,
        shape=_shape(tee, shape_class),
        member=(
            None
            if claim is None
            else {
                "member_id": claim["member_id"],
                "trust_domain": claim["trust_domain"],
            }
        ),
    )


async def test_valid_fixture_payloads_validate(tmp_path):
    """Every valid start payload v3 of the v4 start vectors, isolated and shared, on its TD's
    shape (and a shared one against its claim)."""
    from chutes_sandbox.measured import load_measured

    td = FakeTD(tmp_path)
    measured = load_measured(td.paths.etc_sandbox, td.paths.certs_d)
    assert START_V3["runtime_policies"] == ss.RUNTIME_POLICIES_V2
    assert START_V4["runtime_policies"] == ss.RUNTIME_POLICIES_V3
    names = set()
    for vector in START_V4["payloads"]["valid"]:
        _validate(vector, measured)
        assert ss.canonical_sha256(vector["payload"]) == vector["start_request_sha256"]
        names.add((vector["shape_class"], vector["payload"]["role"]))
    assert names == {
        ("isolated", "console"),
        ("isolated", "agent"),
        ("isolated", "runner"),
        ("shared_vm", "console"),
        ("shared_vm", "agent"),
        ("shared_vm", "grader"),
    }
    assert {item["name"] for item in START_V3["payloads"]["valid"]} == {
        item["name"]
        for item in START_V4["payloads"]["valid"]
        if item["shape_class"] == "isolated"
    }


@pytest.mark.parametrize(
    "vector", START_V4["payloads"]["invalid"], ids=lambda vector: vector["name"]
)
async def test_each_invalid_start_payload_v3_answers_its_code(tmp_path, vector):
    """The closed boundary is ``body_invalid``, a boundary that is not the shape's class (claimed or
    not), a runner on a shared shape and a class the shape does not offer are ``class_refused``,
    another domain is ``domain_mismatch``; the payload checks come before the claim
    (``member_not_claimed`` is the member's, ``test_member.py``)."""
    from chutes_sandbox.errors import StartError
    from chutes_sandbox.measured import load_measured

    td = FakeTD(tmp_path)
    measured = load_measured(td.paths.etc_sandbox, td.paths.certs_d)
    if vector["code"] == "member_not_claimed":
        _validate(vector, measured)  # a valid shared payload: the member refuses it
        return
    with pytest.raises(StartError) as raised:
        _validate(vector, measured)
    assert raised.value.code == vector["code"], raised.value


@pytest.mark.parametrize(
    "vector",
    [v for v in START_V4["payloads"]["invalid"] if v["shape_class"] == "isolated"],
    ids=lambda vector: vector["name"],
)
async def test_an_isolated_start_refuses_a_payload_v3_it_cannot_take(tmp_path, vector):
    """On the isolated shape, a start without the isolated boundary fails with its code
    (``class_refused`` for a ``shared_vm`` start) and powers off: the start stays single use.
    """
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    ack = await starter.start(vector["payload"])
    assert _detail(ack)["code"] == vector["code"], ack
    assert td.podman_calls == []
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


@pytest.mark.parametrize("value", ["1\n", "", None])
async def test_a_td_allowing_unprivileged_user_namespaces_is_refused(tmp_path, value):
    """Without the role's kernel.unprivileged_userns_clone=0 in force (another value, an empty read,
    a kernel without the key) no container is created."""
    td = FakeTD(tmp_path)
    clock = Clock()
    if value is None:
        td.paths.userns_clone.unlink()
    else:
        td.paths.userns_clone.write_text(value)
    starter = _starter(td, clock)
    ack = await starter.start(payload())
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert "unprivileged_userns_clone" in _detail(ack)["message"]
    assert not [call for call in td.podman_calls if "create" in call]
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("core_pattern", "|/usr/share/apport/apport -p%p -s%s -c%c\n"),
        ("core_pattern", "core\n"),
        ("core_pattern", None),
        ("suid_dumpable", "2\n"),
        ("suid_dumpable", None),
    ],
)
async def test_an_isolated_start_on_a_td_whose_core_dumps_leave_the_kernel_is_refused(
    tmp_path, name, value
):
    """The isolated start calls the core-dump check; with ``kernel.core_pattern`` anything but
    ``|/bin/false`` (apport's pipe, a file, unreadable) or ``fs.suid_dumpable`` anything but 0 no
    container is created."""
    td = FakeTD(tmp_path)
    clock = Clock()
    path = getattr(td.paths, name)
    if value is None:
        path.unlink()
    else:
        path.write_text(value)
    starter = _starter(td, clock)
    ack = await starter.start(payload())
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == "readback_mismatch", ack
    sysctl = "kernel.core_pattern" if name == "core_pattern" else "fs.suid_dumpable"
    assert sysctl in _detail(ack)["message"]
    assert not [call for call in td.podman_calls if "create" in call]
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


# The failed ack leaves by the start deadline -----------


async def test_a_failure_just_before_the_deadline_acks_by_the_deadline(tmp_path):
    """A start fails at 899 s and its cleanup hangs: the failed ack leaves at 900 s, not after
    the 60 s cleanup bound (sandbox-api's extra 60 s is delivery margin); the power-off still waits
    for the bounded cleanup and comes once."""
    td = FakeTD(tmp_path)
    clock = Clock()
    gate = asyncio.Event()

    async def failing_probe(upstreams, ca_bundle):
        await gate.wait()
        raise OSError("no resolver answered")

    td.hangs.add("ip netns delete")
    starter = _starter(td, clock, dot_probe=failing_probe, cleanup_bound=3)
    task = asyncio.ensure_future(starter.start(payload()))
    for _ in range(30):
        await asyncio.sleep(0)
    clock.advance(899)
    gate.set()
    for _ in range(30):
        await asyncio.sleep(0)
    assert not task.done()  # the cleanup may use the second that is left ...
    clock.advance(1)
    ack = await asyncio.wait_for(task, 1.0)  # ... but not the 3 s cleanup bound
    assert _detail(ack)["code"] == "dns_unavailable_at_start"
    assert starter.state.read()["state"] == "failed"
    assert _poweroffs(td) == 0
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_the_deadline_ack_never_waits_for_a_hanging_cleanup(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    td.hangs.add("pull")
    td.hangs.add("umount")
    starter = _starter(td, clock, cleanup_bound=3)
    task = asyncio.ensure_future(starter.start(payload()))
    for _ in range(30):
        await asyncio.sleep(0)
    clock.advance(900)
    ack = await asyncio.wait_for(task, 1.0)
    assert _detail(ack)["code"] == "start_deadline"
    assert starter.state.read()["state"] == "failed"
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


# Role runner (payload v2) -----------------------------------------------------------

START_V2 = json.loads(
    (
        __import__("pathlib").Path(__file__).resolve().parents[3]
        / "tests/fixtures/sandbox_start_v2_runner.json"
    ).read_text()
)
RUNNER_V3 = [
    vector
    for vector in START_V4["payloads"]["valid"]
    if vector["payload"]["role"] == ss.RUNNER_ROLE
]


def _runner_payload() -> dict:
    return v3_payload("runner_model_run_tdx")


@pytest.mark.parametrize("vector", RUNNER_V3, ids=lambda vector: vector["name"])
async def test_each_runner_payload_v2_starts_with_a_v4_session(tmp_path, vector):
    td = FakeTD(tmp_path, tee=vector["tee"])
    starter = _starter(td)
    request = json.loads(json.dumps(vector["payload"]))
    assert ss.canonical_sha256(request) == vector["start_request_sha256"]
    ack = await starter.start(request)
    assert ack["status"] == "ok", ack
    assert starter.state.read()["state"] == "bootstrap"
    assert starter._keys is None and starter._release is None
    assert "--read-only" in td.created and "--cap-add" not in " ".join(td.created)
    assert not td.paths.creds_dir(request["sandbox_id"]).exists()


@pytest.mark.parametrize(
    "vector", START_V2["payloads"]["invalid"], ids=lambda vector: vector["name"]
)
async def test_each_invalid_payload_v2_is_body_invalid(tmp_path, vector):
    """Includes a v2 payload with a non-empty ``process`` and v1 payloads carrying
    ``run_spec_sha256``, moved onto the v3 registration and policy.
    """
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    ack = await starter.start(_as_v3(vector["payload"]))
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == vector["code"] == "body_invalid"
    assert td.podman_calls == []
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_a_runner_payload_with_a_process_is_body_invalid(tmp_path):
    td = FakeTD(tmp_path)
    request = _runner_payload()
    request["process"] = {"user": "root", "workdir": None, "env": {}}
    ack = await _starter(td).start(request)
    assert _detail(ack)["code"] == "body_invalid"
    assert td.podman_calls == []


async def test_a_v1_payload_with_run_spec_sha256_is_body_invalid(tmp_path):
    td = FakeTD(tmp_path)
    ack = await _starter(td).start(payload(run_spec_sha256="7" * 64))
    assert _detail(ack)["code"] == "body_invalid"
    assert td.podman_calls == []


async def test_a_runner_start_that_fails_after_the_dropin_removes_it(tmp_path):
    td = FakeTD(tmp_path)
    clock = Clock()
    starter = _starter(td, clock)
    request = _runner_payload()
    td.fail(f"systemctl start chutes-sandboxd@{request['sandbox_id']}.service")
    ack = await starter.start(request)
    assert _detail(ack)["code"] == "session_failed"
    from chutes_sandbox import launch

    assert ["systemctl", "daemon-reload"] in td.calls
    assert not launch.runner_dropin_dir(td.host, request["sandbox_id"]).exists()
    assert not td.paths.creds_dir(request["sandbox_id"]).exists()
    assert starter._release is None
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


async def test_a_runner_start_whose_table_reads_back_as_v1_fails(tmp_path):
    """The runner namespace must read back with the relay rule (``readback_mismatch``)."""
    from chutes_sandbox.network import EXPECTED_RULESET

    td = FakeTD(tmp_path)
    td.ruleset = {
        "nftables": [{"metainfo": {"version": "1.1.3"}}]
        + json.loads(json.dumps(EXPECTED_RULESET))
    }
    request = _runner_payload()
    ack = await _starter(td).start(request)
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == "readback_mismatch"
    assert "sbx_egress table" in _detail(ack)["message"]


# Session v3, the measured shape against the TD, the read-back resources ---------


async def _start_capturing(td: FakeTD, request: dict, monkeypatch, clock=None):
    """Start on ``td``; return the ack, the session staged for sandboxd (or None) and the
    starter."""
    from chutes_sandbox import launch

    staged: list = []
    real_stage = launch.stage_credentials

    def stage(creds_dir, files, role="console", *, keyed=False, relay=False):
        # A standard start never stages the variant's key-release key, nor a relay handover.
        assert keyed is False and relay is False
        staged.append(dict(files))
        return real_stage(creds_dir, files, role, keyed=keyed, relay=relay)

    monkeypatch.setattr(launch, "stage_credentials", stage)
    starter = _starter(td, clock)
    ack = await starter.start(request)
    return ack, (json.loads(staged[0]["session.json"]) if staged else None), starter


def _cgroup(td: FakeTD, sandbox_id: str, name: str) -> str:
    path = td.paths.cgroup_root / "chutes-sandboxes" / sandbox_id / name
    return path.read_text().strip()


async def test_a_start_signs_session_v4_with_the_resources_it_read_back(
    tmp_path, monkeypatch
):
    td = FakeTD(tmp_path)
    request = payload()
    ack, session, _starter_ = await _start_capturing(td, request, monkeypatch)
    assert ack["status"] == "ok", ack
    ss.validate_session_v4(session)
    assert _detail(ack)["session_sha256"] == ss.session_sha256(session)
    assert session["schema"] == ss.SESSION_SCHEMA_V4
    assert session["boundary"] == ss.ISOLATED_BOUNDARY
    assert (session["provider"], session["tee_type"]) == ("gcp", "tdx")
    sid = request["sandbox_id"]
    quota, period = (int(part) for part in _cgroup(td, sid, "cpu.max").split())
    resources = session["resources"]
    assert resources["cpu"] == {
        "cpuset": _cgroup(td, sid, "cpuset.cpus"),
        "period_us": period,
        "quota_millis": quota * 1000 // period,
    }
    assert resources["memory"] == {
        "max_bytes": int(_cgroup(td, sid, "memory.max")),
        "swap_max_bytes": int(_cgroup(td, sid, "memory.swap.max")),
    }
    assert resources["pids_max"] == int(_cgroup(td, sid, "pids.max"))
    assert resources["storage"] == {
        "mode": "tmpfs",
        "quota_bytes": None,
        "scratch_total_bytes": None,
        "tmpfs_bytes": request["runtime"]["storage"]["tmpfs_bytes"],
    }
    assert resources == ss.resources_v4(request["runtime"], scratch_total_bytes=None)
    assert session["platform"] == {
        "clocksource": "tsc",
        "machine_type": "c3-standard-4",
        "mem_total_bytes": 16 * 1024**3,
        "tsc_protection": "tdx-module",
        "vcpus": 4,
    }


async def test_a_sev_snp_scratch_start_signs_its_shape_and_scratch_size(
    tmp_path, monkeypatch
):
    from .fakes import SCRATCH_TOTAL_BYTES

    td = FakeTD(tmp_path, tee="sev-snp")
    request = v3_payload("run_owned_scratch_agent_snp")
    ack, session, _starter_ = await _start_capturing(td, request, monkeypatch)
    assert ack["status"] == "ok", ack
    ss.validate_session_v4(session)
    assert session["tee_type"] == "sev-snp"
    assert session["platform"] == {
        "clocksource": "kvm-clock",
        "machine_type": "n2d-standard-4",
        "mem_total_bytes": 16 * 1024**3,
        "tsc_protection": "none",
        "vcpus": 4,
    }
    assert session["resources"]["storage"] == {
        "mode": "scratch",
        "quota_bytes": None,
        "scratch_total_bytes": SCRATCH_TOTAL_BYTES,
        "tmpfs_bytes": 0,
    }


async def test_a_cgroup_that_reads_back_another_value_is_readback_mismatch(
    tmp_path, monkeypatch
):
    """The kernel keeps another pids.max than the one written: the start fails before any
    session is signed."""
    from chutes_sandbox import resources

    td = FakeTD(tmp_path)
    real_write = resources._write

    def write(path, value):
        real_write(path, "2048" if path.name == "pids.max" else value)

    monkeypatch.setattr(resources, "_write", write)
    ack, session, _starter_ = await _start_capturing(td, payload(), monkeypatch)
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert session is None


@pytest.mark.parametrize(("devices", "shape"), [("tdx", "sev-snp"), ("sev-snp", "tdx")])
async def test_the_shape_must_be_the_tee_of_the_device_nodes_whatever_chutes_tee_type(
    tmp_path, monkeypatch, devices, shape
):
    """platform-shapes.json names one TEE, the device nodes show the other, and
    CHUTES_TEE_TYPE (honoured first by chutes-guest-services' detect_tee_type) names the file's: refused.
    """
    td = FakeTD(tmp_path, tee=devices)
    (td.paths.etc_sandbox / "platform-shapes.json").write_bytes(
        ss.canonical(START_V4["platform_shapes"][shape])
    )
    monkeypatch.setenv("CHUTES_TEE_TYPE", shape)
    clock = Clock()
    request = payload() if devices == "tdx" else v3_payload("console_tmpfs_snp")
    ack, session, starter = await _start_capturing(td, request, monkeypatch, clock)
    assert ack["status"] == "failed"
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert f"names {shape}" in _detail(ack)["message"]
    assert session is None and td.podman_calls == []
    assert not (td.paths.cgroup_root / "chutes-sandboxes").exists()
    await _settle(starter, clock)
    assert _poweroffs(td) == 1


@pytest.mark.parametrize("nodes", [(), ("tdx_guest", "sev-guest")])
async def test_no_tee_device_node_or_both_is_readback_mismatch(tmp_path, nodes):
    td = FakeTD(tmp_path)
    (td.paths.dev_root / "tdx_guest").unlink()
    for node in nodes:
        (td.paths.dev_root / node).write_bytes(b"")
    ack = await _starter(td).start(payload())
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert td.podman_calls == []


async def test_a_td_without_platform_shapes_is_refused(tmp_path):
    td = FakeTD(tmp_path)
    (td.paths.etc_sandbox / "platform-shapes.json").unlink()
    ack = await _starter(td).start(payload())
    assert _detail(ack)["code"] == "session_failed", ack
    assert "unreadable" in _detail(ack)["message"]
    assert td.podman_calls == []


C3_4 = {
    "machine_type": "c3-standard-4",
    "provider": "gcp",
    "tee_type": "tdx",
    "vcpus": 4,
}
C3_8 = {
    "machine_type": "c3-standard-8",
    "provider": "gcp",
    "tee_type": "tdx",
    "vcpus": 8,
}
N2D_4 = {
    "machine_type": "n2d-standard-4",
    "provider": "gcp",
    "tee_type": "sev-snp",
    "vcpus": 4,
}


@pytest.mark.parametrize(
    "shapes",
    [
        [{**C3_4, "machine_type": "c3-standard-22", "vcpus": 22}],
        [{**C3_4, "machine_type": "n2d-standard-4"}],
        [{**C3_4, "provider": "aws"}],
        [{**C3_4, "vcpus": 2}],
        [{"machine_type": "c3-standard-4", "provider": "gcp", "tee_type": "tdx"}],
        [],
        C3_4,
        [C3_4, N2D_4],
        [C3_8, C3_4],
        [C3_4, C3_4],
    ],
    ids=[
        "no_shape_of_shapes_v4",
        "another_tees_machine",
        "another_provider",
        "other_vcpus",
        "no_vcpus",
        "no_row",
        "not_a_list",
        "two_tees",
        "not_ascending",
        "a_row_twice",
    ],
)
async def test_platform_shapes_that_are_not_the_images_shape_table_are_refused(
    tmp_path, shapes
):
    td = FakeTD(tmp_path)
    (td.paths.etc_sandbox / "platform-shapes.json").write_bytes(ss.canonical(shapes))
    ack = await _starter(td).start(payload())
    assert _detail(ack)["code"] == "session_failed", ack
    assert "platform-shapes.json" in _detail(ack)["message"]
    assert td.podman_calls == []


async def test_a_td_whose_cpu_count_no_row_names_is_refused(tmp_path):
    td = FakeTD(tmp_path)
    td.cpus = 6
    ack = await _starter(td).start(payload())
    assert _detail(ack)["code"] == "resources_failed", ack
    assert "names 0 shapes" in _detail(ack)["message"]
    assert td.podman_calls == []


async def test_the_shape_is_chosen_by_cpu_count_and_two_rows_for_it_are_refused(
    tmp_path, monkeypatch
):
    """The image lists its TEE's shapes; the agent takes the row for its CPU count (here the
    isolated one of two), and refuses when two rows name that count.
    """
    from chutes_sandbox import measured

    td = FakeTD(tmp_path)
    loaded = measured.load_measured(td.paths.etc_sandbox, td.paths.certs_d)
    assert [row["vcpus"] for row in loaded.shapes] == [4, 8]
    assert loaded.shape_for(4) == C3_4 and loaded.shape_for(8) == C3_8
    assert measured.shape_class(C3_4) == "isolated"
    assert measured.shape_class(C3_8) == "shared_vm"
    twin = {**C3_8, "machine_type": "c3-highcpu-8"}
    monkeypatch.setitem(
        ss.SHAPES_V4,
        ("tdx", "c3-highcpu-8"),
        {**ss.SHAPES_V4[("tdx", "c3-standard-8")]},
    )
    (td.paths.etc_sandbox / "platform-shapes.json").write_bytes(
        ss.canonical([C3_4, twin, C3_8])
    )
    loaded = measured.load_measured(td.paths.etc_sandbox, td.paths.certs_d)
    with pytest.raises(measured.ResourcesFailed, match="names 2 shapes"):
        loaded.shape_for(8)
    assert loaded.shape_for(4) == C3_4


async def test_an_isolated_starter_refuses_a_shared_shape(tmp_path):
    """The dispatcher gives a shared shape's starts to the member; the single-use starter itself
    refuses one too (``class_refused``)."""
    td = FakeTD(tmp_path)
    td.cpus = 8
    ack = await _starter(td).start(payload())
    assert _detail(ack)["code"] == "class_refused", ack
    assert td.podman_calls == []


async def test_an_unreadable_clocksource_fails_the_start(tmp_path):
    td = FakeTD(tmp_path)
    (
        td.paths.sys_root
        / "devices/system/clocksource/clocksource0/current_clocksource"
    ).unlink()
    ack = await _starter(td).start(payload())
    assert _detail(ack)["code"] == "readback_mismatch", ack
    assert "clocksource" in _detail(ack)["message"]


async def test_the_tee_device_nodes_are_the_guest_services_providers():
    from chutes_sandbox.measured import TEE_DEVICE_NODES

    from chutes_guest_services.providers import base

    assert TEE_DEVICE_NODES == {
        "sev-snp": base.DEV_SEV_GUEST,
        "tdx": base.DEV_TDX_GUEST,
    }
    assert set(TEE_DEVICE_NODES.values()) < set(ss.ISOLATION_DEVICE_PATHS)


async def test_an_isolated_start_drops_the_boot_key_once_its_session_is_signed(
    tmp_path, monkeypatch
):
    """An isolated start's signing makes its own ``SessionSigner`` and drops the boot key once
    the session is signed, as the earlier ``del boot_key`` did; a signing that fails drops it too."""
    from chutes_sandbox import keys
    from chutes_sandbox import start as start_module

    made = []
    real = start_module.session_signer

    def signer(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(start_module, "session_signer", signer)
    td = FakeTD(tmp_path)
    ack = await _starter(td).start(payload())
    assert ack["status"] == "ok", ack
    assert len(made) == 1
    assert made[0].boot_key is None

    def broken(*args, **kwargs):
        raise RuntimeError("the session cannot be built")

    monkeypatch.setattr(start_module, "build_session", broken)
    with pytest.raises(RuntimeError, match="cannot be built"):
        start_module.sign_sandbox_session(
            td.host, payload(), {}, keys.generate(), boundary={}
        )
    assert len(made) == 2 and made[1].boot_key is None


async def test_a_relay_root_key_the_root_cannot_take_fails_the_signing(tmp_path):
    """A relay root key that is not P-256 fails the signing before any session is built."""
    from cryptography.hazmat.primitives.asymmetric import ec

    from chutes_sandbox import keys
    from chutes_sandbox import start as start_module

    td = FakeTD(tmp_path)
    with pytest.raises(
        start_module.SessionFailed,
        match="^the relay root cannot be built: the relay root is a P-256 key$",
    ):
        start_module.sign_sandbox_session(
            td.host,
            payload(),
            {},
            keys.generate(),
            boundary={},
            relay_root_key=ec.generate_private_key(ec.SECP384R1()),
        )

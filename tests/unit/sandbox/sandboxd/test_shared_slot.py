"""A shared slot's sandboxd.

The session is a v4 shared session of the fixture member (``sandbox_v4_vectors``), whose ledger
opens the slot; sandboxd's ``open`` names that ``slot_open`` link, and its close kills the
container and confirms the exit before it reads memberd's head ``b`` and appends ``cotenancy``,
then the close outcome. Every chain is walked with ``check_bundle_v4`` and every co-tenant set
computed with ``cotenants_of`` over the member's ledger. Function-based tests.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import close as closing
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd.egress_link import SIGTERM_EGRESS_SECONDS, EgressLink

from .harness import FIXTURES, GEN, Harness, records

if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import sandbox_v4_vectors as V4  # noqa: E402

pytestmark = pytest.mark.asyncio


class Slot:
    """The fixture member with the slot under test opened in its ledger, and the hooks a shared
    slot's sandboxd takes (``events`` records their order)."""

    def __init__(self, label: str = "k8/slot", *, stopped=True, head=True):
        self.member = V4.Member(f"{label}/member", "tdx", "direct")
        self.built = V4.td_session(
            "console",
            "tdx",
            label=f"{label}/a",
            member=self.member,
            slot=0,
            slot_class="small",
        )
        self.ledger_open = self.member.open_slot(self.built)
        self.events: list = []
        self.stopped = stopped
        self.head_ok = head
        self.reports: list = []
        self.bounds: list = []
        self.before_kill = None

    def material(self):
        built = self.built
        return (
            built["session"],
            built["signature"],
            built["payload"],
            built["leaf"],
            built["transcript_key"],
            self.member.boot_cert,
        )

    async def stop_container(self, bound: float) -> bool:
        if self.before_kill is not None:
            self.before_kill()
        self.events.append("kill")
        self.bounds.append(bound)
        return self.stopped

    async def member_head(self):
        self.events.append("head")
        return self.member.head() if self.head_ok else None

    def close_report(self, entry) -> None:
        self.events.append("report")
        self.reports.append(entry)

    def kwargs(self) -> dict:
        return {
            "ledger_open": self.ledger_open,
            "stop_container": self.stop_container,
            "member_head": self.member_head,
            "close_report": self.close_report,
        }

    def other(self, name: str, index: int) -> dict:
        built = V4.td_session(
            "console",
            "tdx",
            label=f"{name}",
            member=self.member,
            slot=index,
            slot_class="small",
        )
        self.member.open_slot(built)
        return built


def _harness(tmp_path, slot: Slot) -> Harness:
    return Harness(tmp_path, material=slot.material(), daemon_kwargs=slot.kwargs())


def _close_body(h: Harness) -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": "password",
        "reason": "deleted",
    }


def _ledger(slot: Slot) -> dict:
    return ss.check_member_ledger(
        slot.member.session, slot.member.signature, slot.member.entries
    )


async def test_open_names_the_slot_open_link_and_never_reads_the_head(tmp_path):
    slot = Slot()
    h = _harness(tmp_path, slot)
    await h.begin()
    (opened,) = [r for r in records(h) if r["op"] == "open"]
    assert opened["schema"] == ss.RECORD_SCHEMA_V4
    assert opened["data"]["boundary"] == {
        "ledger_head": slot.ledger_open,
        "mode": "shared_vm",
    }
    ss.validate_record_v4(opened, session=h.session, mode="full")
    assert slot.events == []  # sandboxd never reads memberd's head for open


async def test_the_close_kills_and_confirms_the_exit_before_it_reads_b(tmp_path):
    """The order is the egress fence, the kill with its exit confirmed, then the head ``b``, then
    ``cotenancy`` and the close outcome. A slot opened before the kill is in the co-tenant set; one
    opened after the close is not."""
    slot = Slot()
    h = _harness(tmp_path, slot)
    await h.begin()
    before = slot.other("k8/slot/before", 1)
    at_kill = []
    slot.before_kill = lambda: at_kill.append(list(h.ops()))
    await h.daemon.close(_close_body(h))
    after = slot.other("k8/slot/after", 2)
    assert slot.events == ["kill", "head", "report"]
    assert slot.bounds == [closing.CONTAINER_STOP_SECONDS]
    # the kill came after the fence: the final summary and health were already recorded
    assert at_kill[0][-2:] == [
        ("egress_summary", "outcome"),
        ("egress_health", "outcome"),
    ]
    ops = h.ops()
    assert ops[-2:] == [("cotenancy", "outcome"), ("close", "outcome")]
    cotenancy = records(h)[-2]
    assert cotenancy["data"] == {
        "container_stopped": True,
        "ledger_head": {"seq": 2, "sha256": _link(slot, 2)},
    }
    result = h.check()
    assert result["state"] == "complete", result
    assert result["boundary"]["cotenancy"]["ledger_head"]["seq"] == 2
    ledger = _ledger(slot)
    plain = records(h)
    cotenants = ss.cotenants_of(ledger, h.session, plain)
    assert cotenants["complete"] is True and cotenants["b_source"] == "cotenancy"
    names = [c["sandbox_id"] for c in cotenants["cotenants"]]
    assert names == [before["session"]["sandbox_id"]]
    assert after["session"]["sandbox_id"] not in names


def _link(slot: Slot, seq: int) -> str:
    return _ledger(slot)["links"][seq]


async def test_an_unconfirmed_exit_and_an_unread_head_are_recorded_as_such(tmp_path):
    slot = Slot("k8/unverified", stopped=False, head=False)
    h = _harness(tmp_path, slot)
    await h.begin()
    await h.daemon.close(_close_body(h))
    assert records(h)[-2]["data"] == {"container_stopped": False, "ledger_head": None}
    assert h.check()["state"] == "complete"
    slot.member.close_slot(slot.built)
    cotenants = ss.cotenants_of(_ledger(slot), h.session, records(h))
    assert cotenants["b_source"] == "slot_close"
    assert cotenants["incomplete"] == ["stop_not_recorded"]


async def test_a_head_before_the_slot_open_or_malformed_is_recorded_null(tmp_path):
    assert closing._usable_head({"seq": 0, "sha256": "0" * 64}, {"seq": 1}) is None
    assert closing._usable_head({"seq": 3, "sha256": "X" * 64}, {"seq": 1}) is None
    assert closing._usable_head({"seq": 3}, {"seq": 1}) is None
    assert closing._usable_head(None, {"seq": 1}) is None
    assert closing._usable_head({"seq": 1, "sha256": "a" * 64}, {"seq": 1}) == {
        "seq": 1,
        "sha256": "a" * 64,
    }

    class Bad(Slot):
        async def member_head(self):
            self.events.append("head")
            return {"seq": 0, "sha256": "0" * 64}

    slot = Bad("k8/bad-head")
    h = _harness(tmp_path, slot)
    await h.begin()
    await h.daemon.close(_close_body(h))
    assert records(h)[-2]["data"]["ledger_head"] is None
    assert h.check()["state"] == "complete"


async def test_a_hook_that_raises_or_hangs_never_stops_the_close(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(closing, "HEAD_READ_SECONDS", 0.05)
    monkeypatch.setattr(closing, "CONTAINER_STOP_SECONDS", 0.05)

    class Hanging(Slot):
        async def stop_container(self, bound):
            raise RuntimeError("podman is gone")

        async def member_head(self):
            await asyncio.sleep(3600)

    slot = Hanging("k8/hang")
    h = _harness(tmp_path, slot)
    await h.begin()
    started = time.monotonic()
    await asyncio.wait_for(h.daemon.close(_close_body(h)), 5)
    assert time.monotonic() - started < 2
    assert records(h)[-2]["data"] == {"container_stopped": False, "ledger_head": None}
    assert h.check()["state"] == "complete"
    assert "the container's exit could not be verified" in caplog.text


async def test_a_sigterm_close_bounds_the_stop_at_half_a_second(tmp_path):
    slot = Slot("k8/sigterm")
    h = _harness(tmp_path, slot)
    await h.begin()
    await closing.sigterm(h.daemon)
    assert slot.bounds == [closing.SIGTERM_CONTAINER_STOP_SECONDS] == [0.5]
    assert records(h)[-1]["data"]["reason"] == "monitor_lost"
    assert h.check()["state"] == "complete"


async def test_a_bootstrap_close_of_a_shared_slot_has_its_cotenancy(tmp_path):
    slot = Slot("k8/bootstrap")
    h = _harness(tmp_path, slot)
    await h.daemon.open()
    await h.daemon.close(_close_body(h))
    assert [op for op, _stage in h.ops()][-2:] == ["cotenancy", "close"]
    assert h.check()["state"] == "complete"


async def test_the_close_report_is_the_signed_close_outcome(tmp_path):
    """What the agent reads for ``slot_close.close`` (``member.read_close_report``)."""
    from chutes_sandbox.member import read_close_report
    from chutes_sandboxd.__main__ import write_close_report

    slot = Slot("k8/report")
    h = _harness(tmp_path, slot)
    await h.begin()
    response = await h.daemon.close(_close_body(h))
    (entry,) = slot.reports
    assert entry["record"]["op"] == "close" and entry["record"]["stage"] == "outcome"
    path = tmp_path / "close.json"
    write_close_report(path, entry)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert read_close_report(path, h.session) == {
        "seq": response["close_seq"],
        "sha256": response["head_sha256"],
    }
    other = V4.td_session(
        "console", "tdx", label="k8/report/other", member=slot.member, slot=3,
        slot_class="small",
    )  # fmt: skip
    assert read_close_report(path, other["session"]) is None
    tampered = json.loads(path.read_text())
    tampered["record"]["seq"] += 1
    path.write_text(json.dumps(tampered))
    assert read_close_report(path, h.session) is None
    assert read_close_report(tmp_path / "absent.json", h.session) is None


async def test_an_isolated_chain_has_no_cotenancy_and_reads_no_head(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    await h.daemon.close(_close_body(h))
    assert "cotenancy" not in {op for op, _stage in h.ops()}
    assert records(h)[0]["data"]["boundary"] == {"mode": "isolated"}


async def test_ledger_open_belongs_to_a_shared_session_only(tmp_path):
    slot = Slot("k8/ledger-open")
    with pytest.raises(ValueError, match="ledger_open"):
        Harness(tmp_path / "a", material=slot.material())
    with pytest.raises(ValueError, match="ledger_open"):
        Harness(tmp_path / "b", daemon_kwargs={"ledger_open": slot.ledger_open})


async def test_the_shared_sigterm_egress_deadline_leaves_room_for_the_stop_and_the_head(
    tmp_path,
):
    from chutes_sandboxd import __main__ as sandboxd_main

    assert (
        SIGTERM_EGRESS_SECONDS
        - sandboxd_main.SHARED_SIGTERM_RESERVE_SECONDS
        + closing.SIGTERM_CONTAINER_STOP_SECONDS
        + closing.HEAD_READ_SECONDS
        == SIGTERM_EGRESS_SECONDS
    )
    h = Harness(tmp_path)
    link = EgressLink(h.daemon, tmp_path / "e.sock")
    link.sigterm_egress_seconds = 3.5
    link.sigterm_deadline()
    assert 3.4 < link._deadline - time.monotonic() <= 3.5


async def test_kill_and_confirm_polls_until_the_container_is_not_running(tmp_path):
    from chutes_sandboxd.__main__ import kill_and_confirm
    from chutes_sandboxd.podman import Result

    class Podman:
        cgroup = tmp_path / "cgroup" / "chutes-sandboxes" / "x"  # no such cgroup here

        def __init__(self, states):
            self.states = list(states)
            self.calls = []

        async def run(self, *arguments, timeout=None):
            self.calls.append(arguments)
            if arguments[0] == "kill":
                return Result(0, b"", b"")
            state = self.states.pop(0) if self.states else "true"
            return Result(0, f"{state}\n".encode(), b"")

    podman = Podman(["true", "true", "false"])
    assert await kill_and_confirm(podman, "x", 2.0, poll=0.01) is True
    assert podman.calls[0] == ("kill", "--signal=KILL", "sbx-x")
    assert podman.calls[1] == (
        "container",
        "inspect",
        "--format",
        "{{.State.Running}}",
        "sbx-x",
    )
    stuck = Podman([])
    started = time.monotonic()
    assert await kill_and_confirm(stuck, "x", 0.2, poll=0.02) is False
    assert time.monotonic() - started < 1.0


class _LimitedPodman:
    """podman for a slot whose cgroup is a ``FakeSlotCgroup``: while the container's processes
    hold the slot at its ``pids.max``, a podman started in the slot's cgroup cannot create its
    threads and exits (the Go runtime's rc 2); afterwards conmon, if it lives, has recorded the
    container's exit."""

    def __init__(self, slot):
        self.slot = slot
        self.cgroup = slot.parent
        self.calls = []

    async def run(self, *arguments, timeout=None):
        from chutes_sandboxd.podman import Result

        self.calls.append((arguments[0], self.slot.at_limit))
        if self.slot.at_limit:
            return Result(2, b"", b"runtime: failed to create new OS thread (errno=11)")
        if arguments[0] == "kill":
            return Result(125, b"", b"Error: can only kill running containers")
        recorded = self.slot.helpers in self.slot.alive  # conmon wrote the exit file
        return Result(0, b"false\n" if recorded else b"true\n", b"")


async def test_kill_and_confirm_kills_a_slot_held_at_its_process_limit(tmp_path):
    """A detached fork bomb keeps the slot at ``pids.max``, so ``podman kill`` and
    ``podman container inspect`` cannot start inside it. sandboxd kills the container's own
    cgroup first, by a write of its own, and only then runs them; conmon (in ``helpers``) is
    left to record the exit podman reads back."""
    from chutes_sandboxd.__main__ import kill_and_confirm

    from ..fakes import FakeSlotCgroup

    slot = FakeSlotCgroup(tmp_path / "cgroup" / "chutes-sandboxes" / "x")
    (slot.parent / "conmon").mkdir()  # podman's own, empty
    (slot.parent / "conmon" / "cgroup.kill").write_text("")
    (slot.parent / "conmon" / "cgroup.events").write_text("populated 0\nfrozen 0\n")
    kernel = asyncio.ensure_future(slot.kernel())
    podman = _LimitedPodman(slot)
    try:
        assert await kill_and_confirm(podman, "x", 2.0, poll=0.01) is True
    finally:
        kernel.cancel()
    # the container's cgroup alone: neither the slot's parent nor a wrapper leaf (conmon)
    assert slot.killed == [slot.container]
    assert slot.alive == {slot.helpers}
    # no podman was started while the slot was at its limit
    assert podman.calls[0] == ("kill", False)
    assert all(not limited for _command, limited in podman.calls)


async def test_kill_and_confirm_is_unconfirmed_when_the_cgroup_does_not_empty(tmp_path):
    """Nothing plays the kernel: the container's processes stay. The wait for them is taken from
    the same bound, and the exit is unverified (``container_stopped: false``)."""
    from chutes_sandboxd.__main__ import kill_and_confirm

    from ..fakes import FakeSlotCgroup

    slot = FakeSlotCgroup(tmp_path / "cgroup" / "chutes-sandboxes" / "x")
    podman = _LimitedPodman(slot)
    started = time.monotonic()
    assert await kill_and_confirm(podman, "x", 0.3, poll=0.02) is False
    assert time.monotonic() - started < 2.0
    assert (slot.container / "cgroup.kill").read_text() == "1"
    assert (slot.parent / "cgroup.kill").read_text() == ""


# load_launch for a shared slot ---------------------------------------------------------------------


def _write_launch(directory, slot: Slot, view, **changes):
    from chutes_sandbox.keys import private_pem
    from cryptography.hazmat.primitives import serialization

    built = slot.built
    session = built["session"]
    config = {
        "image_store": str(view),
        "ledger_open": dict(slot.ledger_open),
        "listen_host": "10.80.0.23",
        "listen_port": session["boundary"]["slot"]["port"],
        "sandbox_id": session["sandbox_id"],
        "storage_mode": "scratch",
    }
    config.update(changes)
    config = {key: value for key, value in config.items() if value is not ...}
    files = {
        "transcript.key": private_pem(built["transcript_key"]),
        "serving.key": private_pem(GEN.ec_key("k8/slot/a/serving")),
        "serving.crt": built["leaf"].public_bytes(serialization.Encoding.PEM),
        "issuer.crt": slot.member.boot_cert.public_bytes(serialization.Encoding.PEM),
        "session.json": ss.canonical(session),
        "session.sig": built["signature"].encode(),
        "sandboxd.json": json.dumps(config).encode(),
    }
    directory.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (directory / name).write_bytes(data)
    client = directory.parent / "client.crt"
    client.write_bytes(
        GEN.client_certificate(GEN.ec_key("sandbox-api-client")).public_bytes(
            serialization.Encoding.PEM
        )
    )
    return session, client


async def test_a_shared_launch_takes_ledger_open_and_the_image_store_view(tmp_path):
    slot = Slot()
    view = tmp_path / "view"
    session, client = _write_launch(tmp_path / "c", slot, view)
    launch = sandboxd_config.load_launch(
        session["sandbox_id"], tmp_path / "c", client, image_store_view=view
    )
    assert launch.ledger_open == slot.ledger_open
    assert launch.image_store == view
    assert launch.listen_port == 8100


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"ledger_open": ...}, "sandboxd.json is not"),
        ({"image_store": ...}, "sandboxd.json is not"),
        ({"ledger_open": {"seq": 7, "sha256": "a" * 64}}, "ledger_head_at_start"),
        ({"ledger_open": {"seq": 2, "sha256": "A" * 64}}, "ledger_head_at_start"),
        ({"image_store": "/elsewhere"}, "image store"),
        ({"listen_port": 8002}, "slot port"),
        ({"storage_mode": "tmpfs"}, "storage mode"),
        ({"extra": 1}, "sandboxd.json is not"),
    ],
)
async def test_a_shared_launch_refuses_another_slot_config(tmp_path, changes, message):
    slot = Slot()
    view = tmp_path / "view"
    session, client = _write_launch(tmp_path / "c", slot, view, **changes)
    with pytest.raises(sandboxd_config.LaunchError, match=message):
        sandboxd_config.load_launch(
            session["sandbox_id"], tmp_path / "c", client, image_store_view=view
        )


async def test_an_isolated_launch_refuses_ledger_open(tmp_path):
    from .test_runner_link import _write_launch as write_runner_launch

    session, _release, client = write_runner_launch(tmp_path / "c", "launch/runner")
    config = json.loads((tmp_path / "c" / "sandboxd.json").read_text())
    config["ledger_open"] = {"seq": 1, "sha256": "a" * 64}
    (tmp_path / "c" / "sandboxd.json").write_text(json.dumps(config))
    with pytest.raises(sandboxd_config.LaunchError, match="shared slot's only"):
        sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "c", client)
    assert os.path.exists(tmp_path / "c" / "release.key")


@pytest.mark.parametrize("shared", [True, False], ids=["shared", "isolated"])
async def test_serve_wires_a_shared_slots_hooks_and_view_only_for_a_shared_session(
    tmp_path, monkeypatch, shared
):
    """``__main__.serve``: a shared slot's podman attaches the member image store's view, and
    its daemon takes ``ledger_open``, the container stop, memberd's head read and the close
    report; an isolated sandbox's takes none of them."""
    from chutes_sandbox.member import CLOSE_REPORT
    from chutes_sandboxd import __main__ as sandboxd_main

    assert sandboxd_main.CLOSE_REPORT == CLOSE_REPORT
    slot = Slot()
    seen: dict = {}
    podmans: list = []

    class Stop(Exception):
        pass

    class Launch:
        sandbox_id = slot.built["session"]["sandbox_id"]
        session = {
            "sandbox_id": sandbox_id,
            "role": "console",
            "schema": ss.SESSION_SCHEMA_V4,
        }
        session_signature = ""
        serving_cert_pem = b""
        transcript_key = None
        storage_mode = "scratch"
        release_key = None
        ledger_open = dict(slot.ledger_open) if shared else None
        image_store = tmp_path / "view" if shared else None
        # A runc slot's launch names no gVisor runtime.
        oci_runtime = None

    class Podman:
        def __init__(self, key, mode, **kwargs):
            podmans.append(kwargs)

        async def spawn_helper(self, argv, **kwargs):
            raise AssertionError("no helper runs while serving is wired")

    def daemon(**kwargs):
        seen.update(kwargs)
        raise Stop

    monkeypatch.setattr(sandboxd_main, "self_check", lambda: GEN.ISOLATION_V3["tdx"])
    monkeypatch.setattr(sandboxd_main, "load_launch", lambda *args: Launch())
    monkeypatch.setattr(sandboxd_main, "Sandboxd", daemon)
    monkeypatch.setattr(sandboxd_main, "Podman", Podman)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(tmp_path / "runtime"))
    # A shared slot's store directory, which the agent makes and tags first
    monkeypatch.setattr(sandboxd_main, "SCRATCH_ROOT", tmp_path / "scratch")
    (tmp_path / "scratch" / Launch.sandbox_id).mkdir(parents=True)
    with pytest.raises(Stop):
        await sandboxd_main.serve(Launch.sandbox_id)
    # The podman is keyed by the object key and names the container by the sandbox id
    assert podmans == [
        {
            "sandbox_id": Launch.sandbox_id,
            "image_store": Launch.image_store,
            "runtime": None,
        }
    ]
    assert seen["ledger_open"] == Launch.ledger_open
    for hook in ("stop_container", "member_head", "close_report"):
        assert (seen[hook] is not None) is shared, hook
    # A runc workload container's init is protected in begin, shared or isolated
    assert seen["protect_main"].func is sandboxd_main.protect_main
    # A shared slot's outputs and spooled uploads are on its own disk
    if shared:
        base = tmp_path / "scratch" / Launch.sandbox_id / "sandboxd-store"
        assert seen["upload_spool"] == str(base / "uploads")
        assert seen["store"].outputs == base / "outputs"
        assert seen["store"].outputs_limit == 512 * 1024**2
        assert seen["store"].limit == 128 * 1024**2
    else:
        assert seen["upload_spool"] is None and seen["store"].outputs_limit is None
        assert seen["store"].limit == 1024**3
    if shared:
        from chutes_sandboxd import member_link

        assert seen["member_head"] is member_link.read_head

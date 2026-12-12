"""A gVisor slot's begin probe (record v5's ``runtime_probe``), and sandboxd's begin and
chain with it.

The probe runs over an emulated host ``/proc`` (the Sentry's status, cgroup and command line, the
container's other runsc processes) and a fake podman (the container's read-back and the inside
probe's output); every failing value is refused by the shared module's walk. sandboxd's chain for a
gVisor session (session v5, the standard variant) is record v5 and walks ``check_bundle_v5``
complete. The inside probe's script also runs under a real ``sh`` with a shim for the busybox.
Function-based tests.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import gvisor_probe
from chutes_sandboxd.app import ApiError, Sandboxd
from chutes_sandboxd.podman import Result

from .harness import FIXTURES, GEN, Harness, records

if str(FIXTURES) not in sys.path:
    sys.path.append(str(FIXTURES))  # after the stdlib

import sandbox_gvisor_vectors as W3  # noqa: E402

CONTAINER_ID = "297e857e8dfce2778c4c89dceba426f8d5c8abd5825b74b47d25ace008618d39"
SENTRY = 4242
GOFER = 4240
SLOT_NETNS = 7001


def _built(label="f2/probe"):
    member = W3.MemberV2(f"{label}/member", "tdx")
    built = W3.gvisor_session(member, 0, "small", label=f"{label}/a")
    return member, built


MEMBER, BUILT = _built()
SESSION = BUILT["session"]
KEY = SESSION["sandbox_id"]
UID_BASE = SESSION["boundary"]["slot"]["uid_base"]


class Proc:
    """An emulated host /proc with the Sentry and the gofer of the container."""

    def __init__(self, root):
        self.root = root
        self.process(SENTRY, f"/chutes-sandboxes/{KEY}/libpod-{CONTAINER_ID}")
        self.process(
            GOFER,
            f"/chutes-sandboxes/{KEY}/libpod-{CONTAINER_ID}",
            argv=("runsc-gofer", "--root=/var/run/runsc", "gofer", CONTAINER_ID),
        )
        # a process that names the container but is not gVisor's (conmon) and another slot's
        self.process(
            4000, "/chutes-sandboxes/other/x", argv=("conmon", "-c", CONTAINER_ID)
        )

    def process(
        self,
        pid,
        cgroup,
        *,
        seccomp="2",
        nnp="1",
        uid=UID_BASE,
        argv=("/usr/local/bin/gvisor-bin/gvisor_sentry", "boot", CONTAINER_ID),
    ):
        directory = self.root / str(pid)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "status").write_text(
            f"Name:\tgvisor_sentry\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            f"NoNewPrivs:\t{nnp}\nSeccomp:\t{seccomp}\nSeccomp_filters:\t1\n"
        )
        (directory / "cgroup").write_text(f"0::{cgroup}\n")
        (directory / "cmdline").write_bytes(
            b"\0".join(a.encode() for a in argv) + b"\0"
        )


INSIDE_PASS = "seccomp=2\nunshare=refused\nmasks_empty=1\nproc_masks_absent=1\n"


class FakePodman:
    def __init__(self, tmp_path, *, inside=INSIDE_PASS, masks=W3.MASKS, inspect_rc=0):
        self.calls: list = []
        self.inside = inside
        self.inspect_rc = inspect_rc
        self.config_path = tmp_path / "config.json"
        mounts = [
            {"destination": "/proc", "type": "proc", "source": "proc", "options": []},
            *(
                {
                    "destination": path,
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": ["ro", "notmpcopyup"],
                }
                for path in masks
            ),
            # a read-write tmpfs under /sys is not a mask
            {"destination": "/sys/fs/x", "type": "tmpfs", "options": ["rw"]},
        ]
        self.config_path.write_text(json.dumps({"mounts": mounts}))

    async def run(self, *arguments, passthrough=(), timeout=None, **kwargs):
        self.calls.append((list(arguments), list(passthrough)))
        if arguments[:2] == ("container", "inspect"):
            document = {
                "Id": CONTAINER_ID,
                "State": {"Pid": SENTRY},
                "OCIConfigPath": str(self.config_path),
            }
            out = json.dumps([document]).encode() if self.inspect_rc == 0 else b""
            return Result(self.inspect_rc, out, b"")
        if arguments[0] == "exec":
            if isinstance(self.inside, Exception):
                raise self.inside
            return Result(0, self.inside.encode(), b"")
        raise AssertionError(arguments)


async def _probe(
    tmp_path, podman=None, proc=None, *, netns=SLOT_NETNS, session=SESSION
):
    proc = proc or Proc(tmp_path / "proc")
    podman = podman or FakePodman(tmp_path)
    bound = []
    probe = await gvisor_probe.runtime_probe(
        podman,
        session,
        KEY,
        bind=bound.append,
        proc_root=proc.root,
        netns_inode=lambda key, netns_dir: SLOT_NETNS if key == KEY else None,
        process_netns_inode=lambda pid, proc_root: netns if pid == SENTRY else None,
    )
    return probe, podman, bound


@pytest.mark.asyncio
async def test_a_passing_probe_holds_every_passing_value_and_binds_the_container(
    tmp_path,
):
    probe, podman, bound = await _probe(tmp_path)
    assert probe == W3.PASSING_PROBE
    assert ss.runtime_probe_passes(probe)
    assert bound == [CONTAINER_ID]
    inspect, inside = podman.calls
    assert inspect[0] == ["container", "inspect", f"sbx-{KEY}"]
    assert inside[0] == ["exec", "--user=65534:65534", f"sbx-{KEY}"]
    # The bound helper with no environment, then its shell
    assert inside[1][:7] == [
        ss.GVISOR_FILES_HELPER_DESTINATION,
        "env",
        "-i",
        ss.GVISOR_FILES_HELPER_DESTINATION,
        "sh",
        "-c",
        gvisor_probe.PROBE_SCRIPT,
    ]
    assert inside[1][7] == "probe" and inside[1][8:] == sorted(W3.MASKS)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("change", "failing"),
    [
        (dict(seccomp="0"), ("sentry", "seccomp", 0)),
        (dict(seccomp="1"), ("sentry", "seccomp", 1)),
        (dict(seccomp="x"), ("sentry", "seccomp", 0)),
        (dict(nnp="0"), ("sentry", "no_new_privs", 0)),
        (dict(uid=0), ("sentry", "uid", "other")),
        (dict(uid=UID_BASE + 1), ("sentry", "uid", "other")),
        (
            dict(cgroup="/chutes-sandboxes/another/libpod"),
            ("sentry", "cgroup", "outside"),
        ),
        (dict(cgroup=f"/chutes-sandboxes/{KEY}"), ("sentry", "cgroup", "outside")),
    ],
)
async def test_each_sentry_value_that_does_not_hold_fails(tmp_path, change, failing):
    proc = Proc(tmp_path / "proc")
    cgroup = change.pop("cgroup", f"/chutes-sandboxes/{KEY}/libpod-{CONTAINER_ID}")
    proc.process(SENTRY, cgroup, **change)
    probe, _podman, _bound = await _probe(tmp_path, proc=proc)
    part, name, value = failing
    assert probe[part][name] == value
    assert not ss.runtime_probe_passes(probe)


@pytest.mark.asyncio
async def test_a_runsc_process_outside_the_slot_fails_the_cgroup(tmp_path):
    proc = Proc(tmp_path / "proc")
    proc.process(
        GOFER,
        "/system.slice/x",
        argv=("runsc-gofer", "gofer", CONTAINER_ID),
    )
    probe, _podman, _bound = await _probe(tmp_path, proc=proc)
    assert probe["sentry"]["cgroup"] == "outside"
    assert gvisor_probe.runsc_processes(proc.root, CONTAINER_ID) == [GOFER, SENTRY]


@pytest.mark.asyncio
async def test_a_sentry_in_another_netns_fails(tmp_path):
    probe, _podman, _bound = await _probe(tmp_path, netns=9999)
    assert probe["sentry"]["netns"] == "other"
    probe, _podman, _bound = await _probe(tmp_path, netns=None)
    assert probe["sentry"]["netns"] == "other"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("inside", "failing"),
    [
        (INSIDE_PASS.replace("seccomp=2", "seccomp=0"), ("seccomp", 0)),
        (INSIDE_PASS.replace("seccomp=2", "seccomp="), ("seccomp", 0)),
        (
            INSIDE_PASS.replace("unshare=refused", "unshare=allowed"),
            ("unshare", "allowed"),
        ),
        (INSIDE_PASS.replace("unshare=refused", "unshare=weird"), ("unshare", "error")),
        (INSIDE_PASS.replace("masks_empty=1", "masks_empty=0"), ("masks_empty", False)),
        (
            INSIDE_PASS.replace("proc_masks_absent=1", "proc_masks_absent=0"),
            ("proc_masks_absent", False),
        ),
        ("", ("seccomp", 0)),
    ],
)
async def test_each_inside_value_that_does_not_hold_fails(tmp_path, inside, failing):
    probe, _podman, _bound = await _probe(tmp_path, FakePodman(tmp_path, inside=inside))
    name, value = failing
    assert probe["inside"][name] == value
    assert not ss.runtime_probe_passes(probe)


@pytest.mark.asyncio
async def test_masks_other_than_the_sessions_fail_even_when_empty(tmp_path):
    podman = FakePodman(tmp_path, masks=W3.MASKS[:-1])
    probe, podman, _bound = await _probe(tmp_path, podman)
    assert probe["inside"]["masks_empty"] is False
    podman = FakePodman(tmp_path)
    podman.config_path.write_text("not json")
    probe, podman, _bound = await _probe(tmp_path, podman)
    assert probe["inside"]["masks_empty"] is False


@pytest.mark.asyncio
async def test_an_unread_container_or_inside_probe_fails_every_value_it_owns(tmp_path):
    probe, podman, bound = await _probe(tmp_path, FakePodman(tmp_path, inspect_rc=125))
    assert probe == gvisor_probe.failing_probe() and bound == []
    assert len(podman.calls) == 1  # nothing runs inside an unread container
    probe, _podman, _bound = await _probe(
        tmp_path, FakePodman(tmp_path, inside=OSError("podman exec failed"))
    )
    assert probe["inside"] == gvisor_probe.failing_probe()["inside"]
    assert probe["sentry"] == W3.PASSING_PROBE["sentry"]


def test_the_proc_masks_are_the_runc_postures():
    pytest.importorskip("chutes_agent.workload_masks")
    from chutes_agent import workload_masks

    assert sorted(gvisor_probe.PROC_MASKS) == sorted(workload_masks._PROC_MASKS)


def test_every_failing_value_is_one_the_module_refuses():
    failing = gvisor_probe.failing_probe()
    ss._runtime_probe_ok(failing, "runtime_probe")  # closed values
    assert not ss.runtime_probe_passes(failing)


# the inside script, run --------------------------------------------------------------------------


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
@pytest.mark.parametrize("unshare", ["refused", "allowed", "error"])
def test_the_inside_script_reports_what_it_finds(tmp_path, unshare):
    shim = tmp_path / "busybox"
    shim.write_text(
        "#!/bin/sh\n"
        'applet="$1"; shift\n'
        'if [ "$applet" = unshare ]; then\n'
        f"  case {unshare} in\n"
        "    refused) echo 'unshare: unshare(0x10000000): Operation not permitted' >&2;"
        " exit 1 ;;\n"
        "    allowed) exit 0 ;;\n"
        "    *) echo 'unshare: exec true: No such file' >&2; exit 127 ;;\n"
        "  esac\n"
        "fi\n"
        'exec "$applet" "$@"\n'
    )
    shim.chmod(0o755)
    empty, full = tmp_path / "empty", tmp_path / "full"
    empty.mkdir()
    (full / "dev").mkdir(parents=True)
    absent = tmp_path / "absent"
    script = gvisor_probe.PROBE_SCRIPT.replace(
        ss.GVISOR_FILES_HELPER_DESTINATION, str(shim)
    )
    for path in gvisor_probe.PROC_MASKS:
        script = script.replace(path, str(tmp_path / "proc-absent" / path.strip("/")))

    def run(*masks):
        done = subprocess.run(
            ["sh", "-c", script, "probe", *map(str, masks)],
            capture_output=True,
            timeout=30,
        )
        assert done.returncode == 0, done.stderr
        return gvisor_probe.parse_inside(done.stdout.decode())

    with open("/proc/self/status") as handle:
        own = [line.split()[1] for line in handle if line.startswith("Seccomp:")]
    found = run(empty)
    assert found["seccomp"] == (int(own[0]) if own else 0)
    assert found["unshare"] == unshare
    assert found["masks_empty"] is True and found["proc_masks_absent"] is True
    assert run(empty, full)["masks_empty"] is False
    assert run(absent)["masks_empty"] is False
    (tmp_path / "proc-absent" / "proc" / "partitions").parent.mkdir(parents=True)
    (tmp_path / "proc-absent" / "proc" / "partitions").write_text("")
    assert run(empty)["proc_masks_absent"] is False


# sandboxd's begin and chain -------------------------------------------------------------------


class GvisorSlot:
    """A gVisor sandbox in slot 0 of the fixture member v2, and a shared slot's hooks."""

    def __init__(self, label="f2/begin"):
        self.member, self.built = _built(label)
        self.ledger_open = self.member.open_slot(self.built)
        self.probes: list = []
        self.probe = W3.PASSING_PROBE

    async def runtime_probe(self):
        self.probes.append(1)
        return json.loads(json.dumps(self.probe))

    async def stop_container(self, bound):
        return True

    async def member_head(self):
        return self.member.head()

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

    def kwargs(self):
        return {
            "ledger_open": self.ledger_open,
            "stop_container": self.stop_container,
            "member_head": self.member_head,
            "close_report": lambda entry: None,
            "runtime_probe": self.runtime_probe,
        }


def _harness(tmp_path, slot) -> Harness:
    return Harness(tmp_path, material=slot.material(), daemon_kwargs=slot.kwargs())


def _close(h):
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": "password",
        "reason": "deleted",
    }


def _check(h):
    return ss.check_bundle_v5(h.session, h.signature, h.daemon.sequencer.entries)


@pytest.mark.asyncio
async def test_a_gvisor_chain_records_its_passing_probe_and_walks_complete(tmp_path):
    slot = GvisorSlot()
    h = _harness(tmp_path, slot)
    await h.begin()
    assert slot.probes == [1]
    begin = [r for r in records(h) if r["op"] == "begin" and r["stage"] == "outcome"]
    assert begin[0]["schema"] == ss.RECORD_SCHEMA_V5
    assert begin[0]["data"]["status"] == "completed"
    assert begin[0]["data"]["runtime_probe"] == W3.PASSING_PROBE
    await h.daemon.exec(h.exec_body("e1", wait_seconds=5))
    await h.daemon.close(_close(h))
    result = _check(h)
    assert result["state"] == "complete", result
    assert result["openshell"] is None
    assert result["oci_runtime"] == {
        "name": "gvisor",
        "release": W3.RELEASE,
        "config_sha256": SESSION["oci_runtime"]["config_sha256"],
        "runtime_probe": W3.PASSING_PROBE,
    }
    assert {r["schema"] for r in records(h)} == {ss.RECORD_SCHEMA_V5}


@pytest.mark.asyncio
async def test_a_probe_that_does_not_pass_fails_begin_and_closes_before_any_exec(
    tmp_path,
):
    slot = GvisorSlot("f2/begin-fail")
    slot.probe = W3.probe(inside__unshare="allowed")
    h = _harness(tmp_path, slot)
    with pytest.raises(ApiError) as caught:
        await h.begin()
    assert caught.value.code == "sandbox_not_running"
    begin = [r for r in records(h) if r["op"] == "begin" and r["stage"] == "outcome"]
    assert begin[0]["data"] == {
        "status": "failed",
        "phase": None,
        "candidate_started": False,
        "error_code": "sandbox_not_running",
        "runtime_probe": slot.probe,
    }
    # the self close start_failed follows at once; no exec is accepted
    closes = [r for r in records(h) if r["op"] == "close"]
    assert closes and closes[0]["data"]["reason"] == "start_failed"
    with pytest.raises(ApiError):
        await h.daemon.exec(h.exec_body("e1"))
    assert not [r for r in records(h) if r["op"] == "exec"]
    assert _check(h)["state"] == "complete"


@pytest.mark.asyncio
async def test_a_begin_whose_container_did_not_start_records_no_probe(tmp_path):
    slot = GvisorSlot("f2/begin-nostart")
    h = _harness(tmp_path, slot)
    h.fail_start = True
    with pytest.raises(ApiError):
        await h.begin()
    assert slot.probes == []
    begin = [r for r in records(h) if r["op"] == "begin" and r["stage"] == "outcome"]
    assert begin[0]["data"]["runtime_probe"] is None
    assert _check(h)["state"] == "complete"


def test_the_begin_probe_is_given_exactly_for_a_gvisor_session(tmp_path):
    slot = GvisorSlot("f2/begin-args")
    kwargs = slot.kwargs()
    del kwargs["runtime_probe"]
    with pytest.raises(ValueError, match="begin probe"):
        _harness_without(tmp_path / "a", slot, kwargs)
    runc = Harness(tmp_path / "b")
    with pytest.raises(ValueError, match="begin probe"):
        Sandboxd(
            session=runc.session,
            session_signature=runc.signature,
            serving_cert_pem="serving",
            transcript_key=runc.transcript_key,
            store=runc.store,
            podman=runc.podman,
            operations=runc.operations,
            isolation=GEN.ISOLATION_V3["tdx"],
            runtime_probe=slot.runtime_probe,
        )


def _harness_without(tmp_path, slot, kwargs):
    return Harness(tmp_path, material=slot.material(), daemon_kwargs=kwargs)

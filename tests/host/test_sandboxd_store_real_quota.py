"""A shared slot's sandboxd against REAL ext4 project quotas.

An ext4 filesystem made as a shared member's scratch is (``-O quota,project -E
quotatype=prjquota``, mounted ``prjquota``) on a loop device, with two slots' directories tagged
with projects and hard limits by the agent's own calls (``chutes_sandbox.quota.Ext4ProjectQuota``).
Each slot holds a state DB made while it had room (podman's is SQLite in WAL mode; a test host
without podman has SQLite stand in), then the workload's files (written without
``CAP_SYS_RESOURCE``, as a container's are) fill slot A to within 300 KiB of its limit and slot B
to half of it. Then, in a process of its own running as root as sandboxd's unit does, sandboxd's
own drop (``chutes_sandboxd.capabilities.drop_sys_resource``) and:

* its outputs (a store in slot A, one stream in 256 KiB writes) stop at the slot's limit: the
  stream is ``store_full`` (an exec ends ``output_limit_exceeded``) and the stored output's file is
  exactly the bytes its sha256 names, no partial file left;
* its spool (``SpooledBody`` in slot A) stops at the limit with EDQUOT (an upload's 413);
* a podman-style state write by a process it execs (root, which takes the bounding set again)
  still succeeds at the full slot: podman's exemption;
* the pre-put check (``Sandboxd._reserve_put`` over ``store.slot_room``) refuses in slot A a put
  that does not fit and, in slot B, accepts 1 MiB and refuses what passes its room;
* no project passes its limit by more than the state write, and the filesystem never holds more
  than the sum of the quotas.

Skipped unless ``CHUTES_TEST_PROJECT_QUOTA=1``, and FAILED (not skipped) on a missing
prerequisite once it is set (root; ``losetup``, ``mkfs.ext4``, ``mount``, ``umount``,
``setpriv``; a kernel with loop devices and ext4 project quotas).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "src" / "chutes-sandbox") not in sys.path:
    sys.path.insert(0, str(REPO / "src" / "chutes-sandbox"))

from chutes_sandbox.quota import Ext4ProjectQuota  # noqa: E402

VARIABLE = "CHUTES_TEST_PROJECT_QUOTA"
TOOLS = ("losetup", "mkfs.ext4", "mount", "umount", "setpriv")
PROJECTS = {"a": 1000, "b": 1001}
LIMIT = 4 * 1024**2
ROOM = 300 * 1024
STREAM = 1024 * 1024
# the state write's slack past a full slot (SQLite's WAL and shared-memory files)
STATE_SLACK = 256 * 1024
DROP = ["setpriv", "--bounding-set=-sys_resource", "--inh-caps=-sys_resource", "--"]
# podman's state DB stands in: open it in WAL mode and write one row
STATE_WRITE = (
    "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); "
    "c.execute('pragma journal_mode=wal'); c.execute('create table if not exists t(x)'); "
    "c.execute('insert into t values (1)'); c.commit(); c.close(); print('ok')"
)

# sandboxd in a process of its own, as root: its drop, then its writes in slot A and B.
CHILD = r"""
import errno, hashlib, json, os, subprocess, sys, types
from pathlib import Path
repo, slot_a, slot_b, records, state_write = sys.argv[1:6]
sys.path[:0] = [repo + "/src/chutes-sandboxd", repo + "/src/chutes-sandbox-common"]
from chutes_sandboxd.capabilities import drop_sys_resource
sets = drop_sys_resource()
from chutes_sandboxd.app import ApiError, Sandboxd
from chutes_sandboxd.spool import SpooledBody
from chutes_sandboxd.store import STORED_STREAM_BYTES, Store, slot_room

out = {"caps": {k: format(v, "016x") for k, v in sets.items()}}
store = Store(Path(records), limit=128 * 1024**2, reserve=8 * 1024**2,
              outputs=Path(slot_a) / "outputs", outputs_limit=512 * 1024**2)
writer = store.writer(STORED_STREAM_BYTES)
fed = [writer.feed(bytes([65 + i % 26]) * 262144) for i in range(int(sys.argv[6]) // 262144)]
summary = writer.finish()
with open(store.path_of(summary["sha256"]), "rb") as handle:
    data = handle.read()
out["outputs"] = {
    "summary": summary, "fed": fed, "store_full": writer.store_full,
    "file_bytes": len(data), "file_sha256": hashlib.sha256(data).hexdigest(),
    "partials": sorted(n for n in os.listdir(Path(slot_a) / "outputs") if n.startswith(".")),
}
spool = SpooledBody(str(Path(slot_a) / "spool"))
try:
    for _ in range(16):
        spool.append(b"s" * 262144)
    out["spool"] = {"bytes": spool.size, "error": None}
except OSError as exc:
    out["spool"] = {"bytes": spool.size, "error": errno.errorcode.get(exc.errno)}
finally:
    spool.close()
r = subprocess.run([sys.executable, "-c", state_write, str(Path(slot_a) / "db.sql")],
                   capture_output=True, text=True)
out["state_write"] = [r.returncode, r.stdout.strip() or r.stderr.strip()[-120:]]

def check(slot, size):
    daemon = types.SimpleNamespace(put_room=lambda: slot_room(Path(slot)), _put_reserved=[0, 0])
    try:
        Sandboxd._reserve_put(daemon, size, 1)
        return "fits"
    except ApiError as exc:
        return exc.status

out["room_a"] = list(slot_room(Path(slot_a)))
out["room_b"] = list(slot_room(Path(slot_b)))
out["put_a_4k"] = check(slot_a, 4096)
out["put_b_1m"] = check(slot_b, 1024 * 1024)
out["put_b_3m"] = check(slot_b, 3 * 1024 * 1024)
print(json.dumps(out))
"""


def _run(argv, **kwargs):
    return subprocess.run(
        argv, capture_output=True, text=True, check=True, **kwargs
    ).stdout


def _used(mount: Path) -> int:
    view = os.statvfs(mount)
    return (view.f_blocks - view.f_bfree) * view.f_frsize


@pytest.fixture
def scratch(tmp_path):
    if os.environ.get(VARIABLE) != "1":
        pytest.skip(f"set {VARIABLE}=1 (root, loop devices, ext4 project quotas)")
    problems = [] if os.geteuid() == 0 else ["not running as root"]
    problems += [
        f"{tool} is not on PATH" for tool in TOOLS if shutil.which(tool) is None
    ]
    if problems:
        pytest.fail(f"{VARIABLE}=1 but " + "; ".join(problems))
    backing = tmp_path / "scratch.img"
    with open(backing, "wb") as handle:
        handle.truncate(64 * 1024**2)
    _run(
        [
            "mkfs.ext4",
            "-q",
            "-O",
            "quota,project",
            "-E",
            "quotatype=prjquota",
            str(backing),
        ]
    )
    loop = _run(["losetup", "--find", "--show", str(backing)]).strip()
    mount = tmp_path / "mnt"
    mount.mkdir()
    mounted = False
    try:
        _run(["mount", "-o", "prjquota", loop, str(mount)])
        mounted = True
        baseline = _used(mount)
        quota = Ext4ProjectQuota()
        slots = {}
        for name, project in PROJECTS.items():
            slot = mount / name
            slot.mkdir(mode=0o700)
            quota.set_project(slot, project)
            quota.set_limit(loop, project, LIMIT, 1000)
            (slot / "outputs").mkdir(mode=0o700)
            (slot / "spool").mkdir(mode=0o700)
            # its state DB, made while the slot had room (as podman's is at the slot's start)
            assert (
                _run([sys.executable, "-c", STATE_WRITE, str(slot / "db.sql")]).strip()
                == "ok"
            )
            slots[name] = slot
        yield loop, mount, slots, quota, baseline
    finally:
        if mounted:
            subprocess.run(["umount", str(mount)], capture_output=True, timeout=120)
        subprocess.run(["losetup", "-d", loop], capture_output=True, timeout=120)


def _fill(slot: Path, loop: str, quota: Ext4ProjectQuota, project: int, room: int):
    """The workload's files, written without CAP_SYS_RESOURCE (as a container's are), to
    within ``room`` bytes of the project's limit."""
    used = quota.usage(loop, project).used_bytes
    _run(
        [
            *DROP,
            "dd",
            "if=/dev/zero",
            f"of={slot / 'workload.bin'}",
            "bs=4096",
            f"count={(LIMIT - used - room) // 4096}",
            "conv=fsync",
        ]
    )
    left = LIMIT - quota.usage(loop, project).used_bytes
    assert 0 < left <= room + 8192, left


def test_a_capability_less_sandboxd_stops_at_its_slots_quota(tmp_path, scratch):
    loop, mount, slots, quota, baseline = scratch
    _fill(slots["a"], loop, quota, PROJECTS["a"], ROOM)
    _fill(slots["b"], loop, quota, PROJECTS["b"], LIMIT // 2)
    report = json.loads(
        _run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                CHILD,
                str(REPO),
                str(slots["a"]),
                str(slots["b"]),
                str(tmp_path / "records"),
                STATE_WRITE,
                str(STREAM),
            ]
        )
    )
    # sandboxd's own sets lack the capability; its bounding set keeps it for podman
    caps = {name: int(value, 16) for name, value in report["caps"].items()}
    assert not any((caps[name] >> 24) & 1 for name in ("CapEff", "CapPrm", "CapInh"))
    assert (caps["CapBnd"] >> 24) & 1
    # outputs: stopped at the limit, what was stored whole
    outputs = report["outputs"]
    summary = outputs["summary"]
    assert outputs["store_full"] is True and False in outputs["fed"]
    assert summary["truncated"] is True and summary["total_bytes"] == STREAM
    assert 0 < outputs["file_bytes"] == summary["bytes"] < STREAM
    assert outputs["file_sha256"] == summary["sha256"]
    assert outputs["partials"] == []
    # spool: EDQUOT at the limit (an upload's 413)
    assert report["spool"]["error"] == "EDQUOT"
    assert report["spool"]["bytes"] < ROOM
    # podman's state write still succeeds at the full slot (INT4's exemption)
    assert report["state_write"] == [0, "ok"]
    # the pre-put check: nothing fits the full slot; slot B takes 1 MiB, not 3 MiB
    assert report["room_a"][0] < 64 * 1024
    assert report["put_a_4k"] == 413
    assert report["put_b_1m"] == "fits" and report["put_b_3m"] == 413
    room_b = report["room_b"][0]
    used_b = quota.usage(loop, PROJECTS["b"]).used_bytes
    assert abs(room_b - (LIMIT - used_b)) <= 4096
    # no project past its limit but by the state write; the scratch within the quotas' sum
    for name, project in PROJECTS.items():
        assert quota.usage(loop, project).used_bytes <= LIMIT + STATE_SLACK, name
    assert _used(mount) - baseline <= len(PROJECTS) * (LIMIT + STATE_SLACK)

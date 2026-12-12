"""Command output still comes back when a shared slot's disk is full, against a REAL ext4 project
quota (formerly, at a full slot every exec that printed ended signal 9 ``output_limit_exceeded``
with nothing stored).

An ext4 filesystem made as a shared member's scratch is (``-O quota,project -E quotatype=prjquota``,
mounted ``prjquota``) on a loop device; a slot's store (``scratch_root/<key>``) tagged with a
project and a 16 MiB limit by the agent's own calls, and sandboxd's directory in it made at the
slot's start (``store.open_store``). The workload (without ``CAP_SYS_RESOURCE``, as a container's
writes are) then fills the project to its last block. In a process of its own, as root, sandboxd's
own drop (``capabilities.drop_sys_resource``) and its real store (``open_store``: outputs on the
slot's disk, outputs kept in memory in the unit's runtime directory), then real commands run through
``Operations.run_exec`` (a podman stand-in that runs the argv on the host, so the real pipes feed
the real ``OutputWriter``):

* ``ls``, ``df`` and ``echo`` at the full quota: each ``completed``, exit 0, not
  ``output_limit_exceeded``, its output stored whole (sha256 and bytes) and kept in memory;
* the put race at the full slot: eight 16 MiB puts refused 413 by sandboxd's pre-put check, then
  the leftover check (the race directory listed, each put's name looked for) reports at the full
  quota and finds no leftover;
* an output past the memory cap (33 MiB) still ends ``output_limit_exceeded``, what was stored
  whole;
* the project never passes its limit, and nothing of sandboxd's is on the slot's disk past what it
  had before the fill.

Skipped unless ``CHUTES_TEST_PROJECT_QUOTA=1``, and FAILED (not skipped) on a missing prerequisite
once it is set (root; ``losetup``, ``mkfs.ext4``, ``mount``, ``umount``, ``setpriv``, ``df``; a
kernel with loop devices and ext4 project quotas).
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
for _root in ("chutes-sandbox", "chutes-sandboxd", "chutes-sandbox-common"):
    if str(REPO / "src" / _root) not in sys.path:
        sys.path.insert(0, str(REPO / "src" / _root))

from chutes_sandbox.quota import Ext4ProjectQuota  # noqa: E402
from chutes_sandboxd.store import open_store  # noqa: E402

VARIABLE = "CHUTES_TEST_PROJECT_QUOTA"
TOOLS = ("losetup", "mkfs.ext4", "mount", "umount", "setpriv", "df")
MIB = 1024**2
LIMIT = 16 * MIB
PROJECT = 1000
KEY = "7b2c3d4e-5f6a-4b7c-8d9e-0f1a2b3c4d5e"
DROP = ["setpriv", "--bounding-set=-sys_resource", "--inh-caps=-sys_resource", "--"]

# sandboxd in a process of its own, as root: its drop, its store, then real commands through run_exec at the full quota.
CHILD = r"""
import asyncio, hashlib, json, os, sys, types, uuid
from pathlib import Path
repo, runtime, slot, container = sys.argv[1:5]
sys.path[:0] = [repo + "/src/chutes-sandboxd", repo + "/src/chutes-sandbox-common"]
from chutes_sandboxd.capabilities import drop_sys_resource
sets = drop_sys_resource()
from chutes_sandboxd.app import ApiError, Sandboxd
from chutes_sandboxd.operations import ExecState, Operations
from chutes_sandboxd.proctree import ProcTree
from chutes_sandboxd.store import open_store, slot_room

store, _spool = open_store(Path(runtime), Path(slot))
# The store whose exec sessions would hold runc's token records (none here: the exec is a
# host process, never attributed, as with the cgroup that does not exist)
NO_STORE = Path(runtime) / "no-store"


class HostPodman:
    # podman exec's stand-in: the exec's argv runs on the host (its real stdout and stderr pipes)
    runtime = None
    paths = types.SimpleNamespace(root=NO_STORE)

    async def spawn(self, *arguments, passthrough=(), child="helpers", **_kwargs):
        return await asyncio.create_subprocess_exec(*passthrough, stdin=asyncio.subprocess.DEVNULL,
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)


ops = Operations("sbx", HostPodman(), store, ProcTree("none", cgroup_root=Path(runtime) / "no-cgroup"),
                 work_events=lambda: {"oom_kill": 0, "pids_max": 0}, storage_full=lambda: True)


async def run(argv):
    state = ExecState(exec_id=uuid.uuid4().hex, accept_seq=0, started=0.0)
    outcome = await ops.run_exec(state, {"argv": argv, "timeout_seconds": 120})
    out = {k: outcome.get(k) for k in ("status", "exit_code", "signal", "output_limit_exceeded")}
    for stream in ("stdout", "stderr"):
        meta = outcome[stream]
        data = store.get_output(meta["sha256"]) or b""
        whole = hashlib.sha256(data).hexdigest() == meta["sha256"] and len(data) == meta["bytes"]
        out[stream] = {**meta, "whole": whole, "in_memory": store.in_memory(meta["sha256"]),
                       "text": data[:2000].decode("utf-8", "replace")}
    return out


def put_refused(size):
    daemon = types.SimpleNamespace(put_room=lambda: slot_room(Path(slot)), _put_reserved=[0, 0])
    try:
        Sandboxd._reserve_put(daemon, size, 1)
        return "fits"
    except ApiError as exc:
        return exc.status


async def main():
    report = {"caps": {k: format(v, "016x") for k, v in sets.items()}, "room": list(slot_room(Path(slot)))}
    race = os.path.join(container, "m3-race")
    report["ls"] = await run(["ls", "-la", container])
    report["df"] = await run(["df", "-h", slot])
    report["echo"] = await run(["echo", "hello at a full disk"])
    report["puts"] = [put_refused(16 * 1024 * 1024) for _ in range(8)]
    check = ("cd \"$0\" || exit 3; echo listing; ls -la; n=0; for i in 1 2 3 4 5 6 7 8; do "
             "if [ -e put-$i.bin ] || ls .chutes-put-* >/dev/null 2>&1; then echo LEFTOVER put-$i.bin; "
             "n=$((n+1)); fi; done; echo leftovers=$n")
    report["racecheck"] = await run(["sh", "-c", check, race])
    report["big"] = await run(["sh", "-c", "head -c 34603008 /dev/zero"])
    report["memory_outputs_used"] = store.memory_outputs_used
    report["records_used"] = store.used
    report["outputs_used"] = store.outputs_used
    report["memory_dir"] = str(store.memory_outputs)
    report["partials"] = sorted(
        n for d in (store.outputs, store.memory_outputs) for n in os.listdir(d) if n.startswith("."))
    print(json.dumps(report))


asyncio.run(main())
"""


def _run(argv, **kwargs):
    return subprocess.run(
        argv, capture_output=True, text=True, check=True, **kwargs
    ).stdout


@pytest.fixture
def slot(tmp_path):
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
        handle.truncate(64 * MIB)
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
        store = mount / KEY
        store.mkdir(mode=0o700)
        quota = Ext4ProjectQuota()
        quota.set_project(store, PROJECT)
        quota.set_limit(loop, PROJECT, LIMIT, 0)
        container = store / "container"
        container.mkdir(mode=0o777)
        (container / "m3-race").mkdir(mode=0o777)
        yield loop, mount, store, container, quota
    finally:
        if mounted:
            subprocess.run(["umount", str(mount)], capture_output=True, timeout=120)
        subprocess.run(["losetup", "-d", loop], capture_output=True, timeout=120)


def test_ls_df_and_echo_return_their_output_at_a_full_quota_and_r41s_check_reports(
    tmp_path, slot
):
    loop, mount, store, container, quota = slot
    runtime = tmp_path / "run"
    runtime.mkdir()
    # sandboxd's directory in the slot's store, made at the slot's start while it had room
    open_store(runtime, store)
    # the workload fills its project to the last block (without the capability: the kernel holds it)
    subprocess.run(
        [
            *DROP,
            "dd",
            "if=/dev/zero",
            f"of={container / 'm3-race' / 'fill.bin'}",
            "bs=1M",
            "count=64",
        ],
        capture_output=True,
    )
    # then its last blocks, appended to the same file (no new directory entry needs a block of its own)
    fill = container / "m3-race" / "fill.bin"
    subprocess.run(
        [
            *DROP,
            "sh",
            "-c",
            f"while dd if=/dev/zero of={fill} bs=4k count=1 oflag=append conv=notrunc 2>/dev/null; do :; done",
        ],
        capture_output=True,
    )
    subprocess.run([*DROP, "sh", "-c", f"touch {container}/t0"], capture_output=True)
    full = quota.usage(loop, PROJECT).used_bytes
    assert LIMIT - 8192 <= full <= LIMIT, full
    probe = subprocess.run(
        [*DROP, "dd", "if=/dev/zero", f"of={container}/probe", "bs=4k", "count=1"],
        capture_output=True,
        text=True,
    )
    assert (
        probe.returncode != 0 and "quota" in probe.stderr.lower()
    )  # EDQUOT: the slot is full

    report = json.loads(
        _run(
            [
                sys.executable,
                "-I",
                "-B",
                "-c",
                CHILD,
                str(REPO),
                str(runtime),
                str(store),
                str(container),
            ]
        )
    )
    caps = {name: int(value, 16) for name, value in report["caps"].items()}
    assert not any((caps[name] >> 24) & 1 for name in ("CapEff", "CapPrm", "CapInh"))
    assert report["room"][0] < 64 * 1024
    for name in ("ls", "df", "echo"):
        out = report[name]
        assert (
            out["status"],
            out["exit_code"],
            out["signal"],
            out["output_limit_exceeded"],
        ) == ("completed", 0, None, False), (name, out)
        assert (
            out["stdout"]["bytes"] > 0
            and out["stdout"]["truncated"] is False
            and out["stdout"]["whole"]
        ), (name, out)
        assert out["stdout"]["in_memory"], name
    assert (
        "m3-race" in report["ls"]["stdout"]["text"]
        and " t0\n" in report["ls"]["stdout"]["text"]
    )
    assert "100%" in report["df"]["stdout"]["text"], report["df"]["stdout"]["text"]
    assert report["echo"]["stdout"]["text"] == "hello at a full disk\n"
    # The put race at the full slot: every put refused 413 before any copy, and the leftover check reports, finding none
    assert report["puts"] == [413] * 8
    check = report["racecheck"]
    assert (check["status"], check["exit_code"], check["output_limit_exceeded"]) == (
        "completed",
        0,
        False,
    ), check
    assert (
        check["stdout"]["text"].startswith("listing\n")
        and "fill.bin" in check["stdout"]["text"]
    )
    assert "LEFTOVER" not in check["stdout"]["text"] and check["stdout"][
        "text"
    ].endswith("leftovers=0\n")
    # past the memory cap: limited as at the line, what was stored whole
    big = report["big"]
    assert (
        big["output_limit_exceeded"] is True
        and big["signal"] == 9
        and big["stdout"]["truncated"] is True
    ), big
    assert big["stdout"]["whole"]
    # the memory charge within the records' budget and its cap; nothing on the disk; no partial file
    assert (
        0 < report["memory_outputs_used"] <= 32 * MIB
        and report["records_used"] >= report["memory_outputs_used"]
    )
    assert report["outputs_used"] == 0 and report["partials"] == []
    assert not report["memory_dir"].startswith(str(mount))
    assert quota.usage(loop, PROJECT).used_bytes <= LIMIT

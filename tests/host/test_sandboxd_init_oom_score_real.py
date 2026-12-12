"""On a real kernel: sandboxd sets a runc workload container's init to oom_score_adj -1000.

runc writes the container's 0 to its init with CAP_SYS_RESOURCE, which also makes the init's
``oom_score_adj_min`` 0; sandboxd runs without CAP_SYS_RESOURCE (``capabilities.drop_sys_resource``), so
it cannot lower the init below 0 itself. ``proctree.protect_main`` runs util-linux's ``choom`` as one of
its helpers (a root process takes the bounding set again at exec) and reads the score back.

Here, as root: a shell with one ``sleep`` child stands in for the init and its idle sleep (the
init is a shell that forks the sleep) in a cgroup laid out as a slot's
(``/chutes-sandboxes/<key>/libpod-<id>``), started in it with its score written 0 with the
capability (runc's write, which the sleep inherits). In a fresh interpreter that dropped the
capability as sandboxd does: its own write of -1000 is refused, ``protect_main`` through a choom
helper sets the init and its child and reads -1000 back for both, a process outside the container's
cgroup is refused unchanged, and a process started afterwards (as an exec is) still reads 0.

Skipped unless ``CHUTES_TEST_INIT_OOM_SCORE=1``, and FAILED (not skipped) on a missing prerequisite once
it is set (root; a writable cgroup v2 hierarchy; ``/usr/bin/choom``).
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
VARIABLE = "CHUTES_TEST_INIT_OOM_SCORE"
CGROUP_ROOT = Path("/sys/fs/cgroup")

CHILD = r"""
import asyncio, json, os, sys
repo, pid, outsider, slot = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
sys.path[:0] = [repo + "/src/chutes-sandboxd", repo + "/src/chutes-sandbox-common"]
from chutes_sandboxd.capabilities import drop_sys_resource
from chutes_sandboxd import proctree
drop_sys_resource()
out = {}
try:
    with open(f"/proc/{pid}/oom_score_adj", "w") as handle:
        handle.write("-1000")
    out["own_write"] = "allowed"
except PermissionError:
    out["own_write"] = "refused"

async def spawn_helper(argv):
    return await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        start_new_session=True)

out["protected"] = asyncio.run(proctree.protect_main(pid, slot, spawn_helper))
try:
    asyncio.run(proctree.protect_main(outsider, slot, spawn_helper))
    out["outsider"] = "changed"
except proctree.ProtectError as exc:
    out["outsider"] = str(exc)
print(json.dumps(out))
"""


def _require() -> None:
    if os.environ.get(VARIABLE) != "1":
        pytest.skip(
            f"set {VARIABLE}=1 (root, a writable cgroup v2 hierarchy, /usr/bin/choom)"
        )
    missing = []
    if os.geteuid() != 0:
        missing.append("root")
    if not (CGROUP_ROOT / "cgroup.controllers").exists():
        missing.append("cgroup v2")
    if shutil.which("choom") != "/usr/bin/choom":
        missing.append("/usr/bin/choom")
    if missing:
        pytest.fail(f"{VARIABLE}=1 but missing: {', '.join(missing)}")


def _score(pid: int) -> int:
    return int(Path(f"/proc/{pid}/oom_score_adj").read_text())


def _parent(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return int(stat[stat.rfind(")") + 2 :].split()[1])


def test_a_choom_helper_puts_a_runc_like_init_out_of_the_oom_killers_reach():
    _require()
    key = f"m34-{uuid.uuid4().hex[:12]}"
    base = CGROUP_ROOT / "chutes-sandboxes"
    created_base = not base.exists()
    slot = base / key
    container = slot / "libpod-test"
    container.mkdir(parents=True)
    init = outsider = later = None
    try:
        # the init and its idle sleep: started in the container's cgroup, the score written 0 with the
        # capability (runc's write) before the init runs, so its child inherits it
        def enter():
            (container / "cgroup.procs").write_text(str(os.getpid()))
            Path("/proc/self/oom_score_adj").write_text("0")

        init = subprocess.Popen(
            ["sh", "-c", "sleep 300; true"],
            stdin=subprocess.DEVNULL,
            preexec_fn=enter,
            start_new_session=True,
        )
        outsider = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL)
        done = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                CHILD,
                str(REPO),
                str(init.pid),
                str(outsider.pid),
                f"/chutes-sandboxes/{key}",
            ],
            capture_output=True,
            timeout=120,
        )
        assert done.returncode == 0, done.stderr.decode()
        result = json.loads(done.stdout.decode().strip().splitlines()[-1])
        assert result["own_write"] == "refused"  # sandboxd alone cannot
        assert result["protected"] == -1000
        assert _score(init.pid) == -1000
        (child,) = [
            int(p.name)
            for p in Path("/proc").iterdir()
            if p.name.isdigit() and _parent(int(p.name)) == init.pid
        ]
        assert Path(f"/proc/{child}/comm").read_text().strip() == "sleep"
        assert _score(child) == -1000  # The init's idle child too
        assert "not one of the container's" in result["outsider"]
        assert _score(outsider.pid) == 0
        # a process the container starts afterwards (an exec) keeps the default score
        later = subprocess.Popen(["sleep", "300"], stdin=subprocess.DEVNULL)
        (container / "cgroup.procs").write_text(str(later.pid))
        assert _score(later.pid) == 0
    finally:
        if init is not None:
            os.killpg(init.pid, signal.SIGKILL)  # the init and its sleep
            init.wait()
        for process in (outsider, later):
            if process is not None:
                process.kill()
                process.wait()
        for directory in (container, slot) + ((base,) if created_base else ()):
            try:
                directory.rmdir()
            except OSError:
                pass

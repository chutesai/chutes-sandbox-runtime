"""A Docker-like OOM victim. sandboxd's podman processes, and the conmon each starts, run at
oom_score_adj -1000; sandboxd sets the floor while it still holds CAP_SYS_RESOURCE and raises its
own score back to 0 after the drop (``capabilities``); each podman child writes the score before
exec (``podman._join_cgroup``). Function-based tests: real child processes read their own
``/proc/self/oom_score_adj``; the kernel's floor rule runs in a fresh interpreter (root only: the
drop needs it).
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import textwrap

import pytest
from chutes_sandboxd import capabilities
from chutes_sandboxd.podman import HELPER_OOM_SCORE_ADJ, Podman, _join_cgroup

KEY = "3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b"
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="the floor needs CAP_SYS_RESOURCE")


def _own_score() -> int:
    return int(open("/proc/self/oom_score_adj").read())


def _procs(tmp_path):
    procs = tmp_path / "cgroup.procs"
    procs.write_text("")
    return procs


def test_the_helper_score_is_minus_1000():
    assert HELPER_OOM_SCORE_ADJ == -1000


def test_a_podman_child_writes_its_score_before_exec(tmp_path):
    # raising is allowed without any capability: the write itself is what is tested
    wanted = max(_own_score(), 0) + 300
    child = subprocess.run(
        ["sh", "-c", "cat /proc/self/oom_score_adj"],
        preexec_fn=_join_cgroup(_procs(tmp_path), oom_score_adj=wanted),
        capture_output=True,
        check=True,
    )
    assert int(child.stdout) == wanted
    # without a score the child keeps the parent's
    child = subprocess.run(
        ["sh", "-c", "cat /proc/self/oom_score_adj"],
        preexec_fn=_join_cgroup(_procs(tmp_path)),
        capture_output=True,
        check=True,
    )
    assert int(child.stdout) == _own_score()


def test_a_score_that_cannot_be_written_fails_the_spawn(tmp_path):
    with pytest.raises(subprocess.SubprocessError):
        subprocess.run(
            ["true"],
            preexec_fn=_join_cgroup(
                _procs(tmp_path), oom_score_adj=0, oom_path=str(tmp_path / "absent" / "x")
            ),
            check=True,
        )


@pytest.mark.asyncio
async def test_every_podman_process_of_a_scored_store_runs_at_its_score(tmp_path):
    script = tmp_path / "podman"
    script.write_text("#!/bin/sh\ncat /proc/self/oom_score_adj\n")
    script.chmod(0o755)
    helpers = tmp_path / "cgroup" / "chutes-sandboxes" / KEY / "helpers"
    helpers.mkdir(parents=True)
    (helpers / "cgroup.procs").write_text("")
    podman = Podman(
        KEY, "tmpfs", run_root=tmp_path / "run", cgroup_root=tmp_path / "cgroup", binary=str(script)
    )
    assert podman.oom_score_adj is None
    process = await podman.spawn("exec", "sbx-x", "true")
    out, _ = await process.communicate()
    assert int(out) == _own_score()
    wanted = max(_own_score(), 0) + 200
    podman.oom_score_adj = wanted
    for start in (
        lambda: podman.spawn("exec", "sbx-x", "true"),
        lambda: podman.spawn("cp", "-", "sbx-x:/work", stdin=asyncio.subprocess.PIPE),
    ):
        process = await start()
        out, _ = await process.communicate()
        assert int(out) == wanted
    blocking = podman.popen("cp", "sbx-x:/work", "-")
    out, _ = blocking.communicate(timeout=10)
    assert int(out) == wanted


def test_the_floor_and_release_write_minus_1000_then_0(tmp_path):
    path = tmp_path / "oom_score_adj"
    path.write_text("0")
    writes = []
    original = capabilities._write_oom_score

    def record(value, target):
        # procfs replaces the value on every write; a regular file needs the truncation
        writes.append(value)
        target.write_text(str(value))

    capabilities._write_oom_score = record
    try:
        capabilities.set_oom_floor(path=path)
        assert capabilities.release_oom_score(path=path) == 0
    finally:
        capabilities._write_oom_score = original
    assert writes == [-1000, 0, -1000, 0]
    path.write_text("5")
    capabilities._write_oom_score = lambda value, target: None
    try:
        with pytest.raises(capabilities.CapabilityError):
            capabilities.release_oom_score(path=path)  # reads back 5, not 0
    finally:
        capabilities._write_oom_score = original
    with pytest.raises(capabilities.CapabilityError):
        capabilities.set_oom_floor(path=tmp_path / "absent" / "oom_score_adj")


FLOOR_CHILD = textwrap.dedent(
    """
    import json, os, subprocess, sys
    from pathlib import Path
    from chutes_sandboxd import capabilities
    from chutes_sandboxd.podman import HELPER_OOM_SCORE_ADJ, _join_cgroup
    procs = Path(sys.argv[1])
    with_floor = sys.argv[2] == "floor"
    if with_floor:
        capabilities.set_oom_floor()
    capabilities.drop_sys_resource()
    if with_floor:
        capabilities.release_oom_score()
    own = int(open("/proc/self/oom_score_adj").read())
    try:
        child = subprocess.run(
            ["sh", "-c", "cat /proc/self/oom_score_adj"],
            preexec_fn=_join_cgroup(procs, oom_score_adj=HELPER_OOM_SCORE_ADJ),
            capture_output=True, check=True,
        )
        helper = int(child.stdout)
    except subprocess.SubprocessError as exc:
        helper = type(exc).__name__
    print(json.dumps({"own": own, "helper": helper}))
    """
)


@needs_root
@pytest.mark.parametrize("floor", ["floor", "none"])
def test_with_the_floor_a_helper_takes_minus_1000_without_the_capability(tmp_path, floor):
    """The kernel's rule, as sandboxd meets it: after the drop a process may lower its score only
    down to its ``oom_score_adj_min``; sandboxd set it to -1000 before the drop. Without the floor
    the helper's write is refused (the spawn fails, never a helper at the inherited score)."""
    import json

    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    done = subprocess.run(
        [sys.executable, "-c", FLOOR_CHILD, str(_procs(tmp_path)), floor],
        capture_output=True,
        env=env,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout.decode().strip().splitlines()[-1])
    if floor == "floor":
        assert result == {"own": 0, "helper": -1000}
    else:
        assert result["helper"] != -1000

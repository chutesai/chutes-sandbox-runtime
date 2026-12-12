"""On real podman, conmon and runc: a sandbox whose container's main process ends by
itself after begin closes itself ``container_exited``, with the slot's real
``oom_kill`` in the close outcome.

Here, as root: a runc container from a local busybox root runs, as every runc workload container does, the
measured busybox as Harbor's ``sh -c`` (``container.RUNC_INIT_BIND``, its entrypoint
and ``RUNC_INIT_COMMAND``) with the idle sleep its child in a slot-shaped cgroup (``/chutes-sandboxes/<key>``,
``--cgroupns=private``), its container cgroup under a 64 MiB ``memory.max``; the init and its sleep at -1000,
as begin's ``protect_main`` sets them. A
child interpreter runs sandboxd (the unit tests' harness: its session v4, store, sequencer and fake egress
link) with the real wiring ``__main__`` gives a runc workload sandbox: ``container_main_pid`` (the container's
``.State.Pid``), ``container_exit_wait`` (``proctree.wait_main_exit`` on that pid, a pidfd) and
``work_event_totals`` (the slot cgroup's ``memory.events`` since start,
``chutes_sandbox.resources.work_event_counters``). After begin, a memory hog in the container is OOM-killed
(the slot's ``oom_kill`` 1), then the init's idle sleep is killed, so the shell exits with it (137) and the
container ends by itself (as an OOM kill of a gVisor Sentry ends that sandbox). sandboxd's self close is
``container_exited`` on the shell's pid, its outcome names ``oom_kill`` 1, and the chain verifies ``complete``
with that close reason.

Skipped unless ``CHUTES_TEST_CONTAINER_EXITED=1``, and FAILED (not skipped) on a missing prerequisite once it
is set (root; a writable cgroup v2 hierarchy with the memory controller; podman, conmon, runc,
/usr/bin/busybox, the measured busybox at ``container.RUNC_INIT_PATH``).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path

import pytest
from chutes_sandbox import container as sandbox_container
from chutes_sandboxd import proctree

REPO = Path(__file__).resolve().parents[2]
VARIABLE = "CHUTES_TEST_CONTAINER_EXITED"
CGROUP_ROOT = Path("/sys/fs/cgroup")

CHILD = r"""
import asyncio, json, os, signal, sys
from pathlib import Path
repo, key, main_pid = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.path[:0] = [repo + "/src/chutes-sandboxd", repo + "/src/chutes-sandbox-common", repo + "/src/chutes-sandbox",
                repo + "/tests/unit/sandbox/sandboxd"]
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox.resources import work_event_counters
from chutes_sandboxd import proctree
import harness as H

CGROUP_ROOT = Path("/sys/fs/cgroup")
baseline = work_event_counters(CGROUP_ROOT, key)


def totals():
    now = work_event_counters(CGROUP_ROOT, key)
    return {"oom_kill": max(0, now["oom_kill"] - baseline["oom_kill"]),
            "pids_max": max(0, now["pids_max"] - baseline["pids_max"]), "enospc": 0}


async def main():
    async def container_main_pid():
        return main_pid

    async def exit_wait(pid):
        return await proctree.wait_main_exit(pid, f"/chutes-sandboxes/{key}")

    h = H.Harness(Path(sys.argv[4]), daemon_kwargs={
        "container_main_pid": container_main_pid, "container_exit_wait": exit_wait, "work_event_totals": totals})
    await h.begin()
    print("BEGUN", flush=True)
    # the test's parent OOM-kills a hog in the slot and then kills the init; wait for the TD's close
    for _ in range(600):
        if h.daemon.sequencer.closed:
            break
        await asyncio.sleep(0.05)
    closes = [e["record"] for e in h.daemon.sequencer.entries if e["record"]["op"] == "close"]
    bundle = h.check()
    closes = [{"stage": r["stage"], "request_id": r["request_id"], "data": r["data"]} for r in closes]
    print(json.dumps({"closes": closes,
                      "state": bundle["state"], "close_reason": bundle["close_reason"],
                      "container_exit": h.daemon.container_exit}), flush=True)


asyncio.run(main())
"""


def _require() -> None:
    if os.environ.get(VARIABLE) != "1":
        pytest.skip(
            f"set {VARIABLE}=1 (root, cgroup v2 with memory, podman, conmon, runc, busybox)"
        )
    missing = []
    if os.geteuid() != 0:
        missing.append("root")
    controllers = CGROUP_ROOT / "cgroup.controllers"
    if not controllers.exists() or "memory" not in controllers.read_text().split():
        missing.append("cgroup v2 with memory")
    for tool in ("podman", "conmon", "runc"):
        if shutil.which(tool) is None:
            missing.append(tool)
    for path in ("/usr/bin/busybox", sandbox_container.RUNC_INIT_PATH):
        if not os.access(path, os.X_OK):
            missing.append(path)
    if missing:
        pytest.fail(f"{VARIABLE}=1 but missing: {', '.join(missing)}")


def _rootfs(path: Path) -> None:
    with tarfile.open(path, "w") as tar:
        for directory in ("bin", "tmp", "proc", "sys", "dev", "etc"):
            info = tarfile.TarInfo(directory)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(info)
        tar.add("/usr/bin/busybox", arcname="bin/busybox")
        for name in ("sh", "sleep", "head", "tail", "true"):
            info = tarfile.TarInfo(f"bin/{name}")
            info.type, info.linkname = tarfile.SYMTYPE, "busybox"
            tar.addfile(info)


def test_a_container_that_ends_by_itself_closes_the_sandbox_container_exited(
    tmp_path,
):
    _require()
    key = f"m4ce-{uuid.uuid4().hex[:10]}"
    base = CGROUP_ROOT / "chutes-sandboxes"
    created_base = not base.exists()
    slot = base / key
    for leaf in ("helpers", "pull"):
        (slot / leaf).mkdir(parents=True)
    if created_base or "memory" not in (base / "cgroup.subtree_control").read_text():
        (base / "cgroup.subtree_control").write_text("+memory +pids")
    (slot / "cgroup.subtree_control").write_text("+memory +pids")
    store, runroot = tmp_path / "store", tmp_path / "run"
    runroot.mkdir()
    store.mkdir()
    subprocess.run(
        ["mount", "-t", "tmpfs", "-o", "size=512m,mode=0700", "tmpfs", str(store)],
        check=True,
        timeout=30,
    )
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "TMPDIR": str(runroot),
    }
    podman = [
        "podman",
        "--root",
        str(store),
        "--runroot",
        str(runroot),
        "--cgroup-manager=cgroupfs",
        "--events-backend=file",
    ]

    def run(*argv, check=True, timeout=120):
        def join():
            (slot / "helpers" / "cgroup.procs").write_text(str(os.getpid()))

        return subprocess.run(
            [*podman, *argv],
            env=env,
            capture_output=True,
            timeout=timeout,
            check=check,
            preexec_fn=join,
        )

    child = None
    try:
        _rootfs(tmp_path / "rootfs.tar")
        run("import", str(tmp_path / "rootfs.tar"), "localhost/m4ce:test")
        run(
            "run",
            "-d",
            "--name",
            f"sbx-{key}",
            f"--cgroup-parent=/chutes-sandboxes/{key}",
            "--cgroupns=private",
            "--network=none",
            "--oom-score-adj=0",
            sandbox_container.RUNC_INIT_BIND,
            f"--entrypoint={sandbox_container.RUNC_INIT_DESTINATION}",
            "localhost/m4ce:test",
            *sandbox_container.RUNC_INIT_COMMAND,
        )
        pid = int(
            run("container", "inspect", "--format", "{{.State.Pid}}", f"sbx-{key}")
            .stdout.decode()
            .strip()
        )
        # the container's own cgroup (libpod-<id>) under 64 MiB, so a hog in it meets the OOM killer
        line = next(
            ln
            for ln in Path(f"/proc/{pid}/cgroup").read_text().splitlines()
            if ln.startswith("0::")
        )
        container = CGROUP_ROOT / line[3:].lstrip("/")
        assert container.parent == slot, container
        (container / "memory.max").write_text(str(64 * 1024 * 1024))
        if (container / "memory.swap.max").exists():
            (container / "memory.swap.max").write_text("0")
        (tmp_path / "sbx").mkdir()
        # the shell and its idle sleep out of the OOM killer's reach, as begin's protect_main sets them
        assert Path(f"/proc/{pid}/comm").read_text().strip() == "sh"
        for _ in range(200):
            idle = proctree.init_children(pid, f"/chutes-sandboxes/{key}")
            if idle:
                break
            time.sleep(0.01)
        (idle,) = idle
        assert Path(f"/proc/{idle}/comm").read_text().strip() == "sleep"
        for process in (pid, idle):
            Path(f"/proc/{process}/oom_score_adj").write_text("-1000")
        child = subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-c",
                CHILD,
                str(REPO),
                key,
                str(pid),
                str(tmp_path / "sbx"),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert child.stdout.readline().decode().strip() == "BEGUN"
        # a hog in the slot is OOM-killed (the slot's oom_kill 1); the sandbox runs on
        hog = run(
            "exec",
            f"sbx-{key}",
            "sh",
            "-c",
            "head -c 200m /dev/zero | tail",
            check=False,
            timeout=120,
        )
        assert hog.returncode != 0
        events = (slot / "memory.events").read_text()
        assert any(
            line.split() == ["oom_kill", "1"] for line in events.splitlines()
        ), events
        # then the container's main process ends by itself: its idle sleep killed, the shell exits with it
        assert Path(f"/proc/{pid}").exists() and Path(f"/proc/{idle}").exists()
        os.kill(idle, 9)
        out, err = child.communicate(timeout=120)
        assert child.returncode == 0, err.decode()[-3000:]
        result = json.loads(out.decode().strip().splitlines()[-1])
        print(json.dumps(result, indent=1))
        accept, outcome = result["closes"]
        assert accept["stage"] == "accept" and outcome["stage"] == "outcome"
        assert accept["request_id"].startswith("self:")
        assert accept["data"] == {"reason": "container_exited"}
        assert outcome["data"]["reason"] == "container_exited"
        assert outcome["data"]["work_events"]["oom_kill"] == 1
        assert (
            result["state"] == "complete"
            and result["close_reason"] == "container_exited"
        )
        assert result["container_exit"]["pid"] == pid
        status = run(
            "container",
            "inspect",
            "--format",
            "{{.State.Status}} {{.State.ExitCode}}",
            f"sbx-{key}",
        )
        # the sleep's status, as under Harbor's sh -c: 128 + SIGKILL
        assert status.stdout.decode().split() == ["exited", "137"]
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait()
        run("rm", "-f", "-t", "0", f"sbx-{key}", check=False)
        run("rmi", "-f", "localhost/m4ce:test", check=False)
        subprocess.run(["umount", "-l", str(store)], timeout=30)
        for directory in sorted(slot.glob("**/"), key=lambda p: -len(p.parts)):
            try:
                directory.rmdir()
            except OSError:
                pass
        for directory in (slot,) + ((base,) if created_base else ()):
            try:
                directory.rmdir()
            except OSError:
                pass

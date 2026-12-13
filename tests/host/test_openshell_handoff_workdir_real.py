"""On real podman: the grade handoff of a sandbox whose task image's WorkingDir is its
workspace carries the agent's changes and removals under that directory to the grader.

Here, as root, with podman's vfs driver (no mount privileges; its commit writes a removal as an
OCI whiteout, as overlay's does) in two stores of a temporary directory: the task image
(``WORKDIR /app``) is imported into sandboxd's store, where the pull puts it, and loaded into the
variant service's store; the workload is created from it there and the agent's work is done in
its filesystem: one file under /app changed, one added, one removed. ``handoff.run_handoff`` then
runs on both stores with the real podman: the WorkingDir from the image's config, the diff, the
commit, ``save``, ``load`` into sandboxd's store and the grader's create. The grader's posture
and init are the unit tests' (``tests/unit/sandbox/test_openshell_handoff.py``): here its create
keeps the handoff's name, user, working directory, labels and workspace mounts, without the TD's
seccomp profile, network namespace, cgroup, resources and init, and the grader is not started.
Its filesystem, exported, has the changed and the added file as the agent left them and not the
removed one, and its working directory is /app; no volume was exported, created or imported.

Skipped unless ``CHUTES_TEST_HANDOFF_WORKDIR=1``, and FAILED (not skipped) on a missing
prerequisite once it is set (root; podman).
"""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
for _root in ("chutes-sandbox", "chutes-sandboxd", "chutes-sandbox-common"):
    if str(REPO / "src" / _root) not in sys.path:
        sys.path.insert(0, str(REPO / "src" / _root))
FIXTURES = REPO / "tests" / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))

import sandbox_v5_vectors as v5  # noqa: E402
from chutes_sandbox import container as standard  # noqa: E402
from chutes_sandbox.openshell import handoff  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402

VARIABLE = "CHUTES_TEST_HANDOFF_WORKDIR"
KEY = "5c2d3e4f-0000-4000-8000-0000000000bb"
TASK = "localhost/task:workdir"
TASK_FILES = {
    "app/keep.txt": b"kept\n",
    "app/change.txt": b"before\n",
    "app/remove.txt": b"removed by the agent\n",
}
# The flags of the grader's create the plain create keeps (the module docstring).
KEPT_FLAGS = ("--name=", "--user=", "--workdir=", "--label=", "--mount=type=volume")


class Result:
    def __init__(self, rc: int, stdout: bytes, stderr: bytes):
        self.rc, self.stdout, self.stderr = rc, stdout, stderr


class RealPodman:
    """``podman`` on one store of the temporary directory (vfs, cgroupfs, file events) with
    the handoff's ``run``. With ``grader``, the grader's create is the plain create of the
    module docstring and its start does nothing."""

    def __init__(
        self, base: Path, runroot: Path, name: str, log: list, *, grader: bool = False
    ):
        for path in (base / "root", base / "tmp", runroot):
            path.mkdir(parents=True, exist_ok=True)
        self.argv = [
            "podman",
            f"--root={base / 'root'}",
            # podman takes a runroot of at most 50 characters
            f"--runroot={runroot}",
            f"--tmpdir={base / 'tmp'}",
            "--storage-driver=vfs",
            "--cgroup-manager=cgroupfs",
            "--events-backend=file",
        ]
        self.environment = {**os.environ, "TMPDIR": str(base / "tmp")}
        self.name, self.log, self.grader = name, log, grader
        self.created: list | None = None

    def raw(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [*self.argv, *arguments],
            capture_output=True,
            timeout=300,
            env=self.environment,
        )

    def ok(self, *arguments: str) -> bytes:
        done = self.raw(*arguments)
        assert done.returncode == 0, (arguments, done.stderr.decode(errors="replace"))
        return done.stdout

    async def run(self, *arguments: str, timeout=None) -> Result:
        self.log.append((self.name, arguments))
        if self.grader and arguments[0] == "start":
            return Result(0, b"", b"")
        if self.grader and arguments[0] == "create":
            self.created = list(arguments)
            flags = [a for a in arguments[1:] if a.startswith(KEPT_FLAGS)]
            image = next(a for a in arguments[1:] if not a.startswith("--"))
            arguments = ("create", *flags, "--network=none", image, "/bin/true")
        done = await asyncio.to_thread(self.raw, *arguments)
        return Result(done.returncode, done.stdout, done.stderr)


def _require() -> None:
    if os.environ.get(VARIABLE) != "1":
        pytest.skip(f"set {VARIABLE}=1 (root, podman)")
    missing = [] if os.geteuid() == 0 else ["root"]
    if shutil.which("podman") is None:
        missing.append("podman")
    if missing:
        pytest.fail(f"{VARIABLE}=1 but missing: {', '.join(missing)}")


def _rootfs(path: Path) -> None:
    """The task image's files: /app owned by the agent's user (1000), as the image's build
    leaves its WorkingDir."""
    with tarfile.open(path, "w") as archive:
        for directory in ("app", "tmp"):
            info = tarfile.TarInfo(directory)
            info.type, info.mode = tarfile.DIRTYPE, 0o1777 if directory == "tmp" else 0o755
            info.uid = info.gid = 0 if directory == "tmp" else 1000
            archive.addfile(info)
        for name, data in TASK_FILES.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid = len(data), 0o644, 1000, 1000
            archive.addfile(info, io.BytesIO(data))


def _files_under_app(path: Path) -> dict:
    with tarfile.open(path) as archive:
        return {
            member.name.removeprefix("./"): archive.extractfile(member).read()
            for member in archive.getmembers()
            if member.isfile() and member.name.removeprefix("./").startswith("app/")
        }


def test_real_podman_a_working_dir_images_handoff_carries_the_agents_changes_and_removals(
    tmp_path, monkeypatch, caplog
):
    _require()
    log: list = []
    runroots = Path(tempfile.mkdtemp(prefix="hw-", dir="/tmp"))
    own = RealPodman(tmp_path / "own", runroots / "own", "own", log, grader=True)
    store = RealPodman(tmp_path / "store", runroots / "store", "store", log)
    try:
        # The task image as the pull leaves it in sandboxd's store, and the same image in the
        # service's store (where the driver's additional image store names it).
        _rootfs(tmp_path / "rootfs.tar")
        own.ok("import", "--change=WORKDIR=/app", str(tmp_path / "rootfs.tar"), TASK)
        task_id = own.ok("image", "inspect", "--format={{.Id}}", TASK).strip()
        own.ok("save", "--format=oci-archive", f"--output={tmp_path / 'task.tar'}", TASK)
        store.ok("load", f"--input={tmp_path / 'task.tar'}")
        assert store.ok("image", "inspect", "--format={{.Id}}", TASK).strip() == task_id
        # The workload, and the agent's work in its filesystem.
        store.ok("create", "--name=workload", "--network=none", TASK, "/bin/true")
        rootfs = Path(store.ok("mount", "workload").decode().strip())
        (rootfs / "app" / "change.txt").write_bytes(b"after\n")
        (rootfs / "app" / "new.txt").write_bytes(b"new\n")
        (rootfs / "app" / "remove.txt").unlink()
        store.ok("umount", "workload")
        diff = sorted(store.ok("diff", "workload").decode().split("\n"))
        assert {"C /app/change.txt", "A /app/new.txt", "D /app/remove.txt"} <= set(diff)

        built = v5.variant_session("agent")
        sandbox_id = built["session"]["sandbox_id"]

        async def nothing(*_arguments) -> None:
            return None

        async def read_back() -> dict:
            return v5.grader_readback(
                built["session"], network_mode=f"ns:/run/netns/sbx-{KEY}"
            )

        # The grader is a plain container here (the module docstring).
        monkeypatch.setattr(handoff, "grader_problems", lambda *_a, **_k: [])
        context = handoff.HandoffContext(
            key=KEY,
            sandbox_id=sandbox_id,
            stop_pair=nothing,
            stop_unit=nothing,
            store=store,
            own=own,
            workload_container="workload",
            scratch=tmp_path / "handoff",
            runtime=ss.RUNTIME_POLICIES_V2["tmpfs"],
            masks=[],
            read_back=read_back,
            protect_init=nothing,
        )
        with caplog.at_level("WARNING", logger="chutes_sandbox.openshell.handoff"):
            outcome = asyncio.run(handoff.run_handoff(context))
        assert outcome["status"] == "completed", (outcome, caplog.text)
        ss._grade_handoff_ok(
            {"stage": "outcome", "data": outcome}, built["session"], "grade_handoff"
        )
        assert outcome["diff_entries"] == len([line for line in diff if line])
        assert ("own", ("image", "inspect", task_id.decode())) in log
        assert not any(arguments[0] == "volume" for _name, arguments in log)
        assert own.created is not None and "--workdir=/app" in own.created
        assert not any(a.startswith("--mount=type=volume") for a in own.created)

        # The grader's filesystem and working directory.
        grader = standard.container_name(sandbox_id)
        (document,) = json.loads(own.ok("container", "inspect", grader))
        assert document["Config"]["WorkingDir"] == "/app"
        own.ok("export", f"--output={tmp_path / 'grader.tar'}", grader)
        assert _files_under_app(tmp_path / "grader.tar") == {
            "app/keep.txt": b"kept\n",
            "app/change.txt": b"after\n",
            "app/new.txt": b"new\n",
        }
    finally:
        for podman in (own, store):
            podman.raw("rm", "--all", "--force")
            podman.raw("rmi", "--all", "--force")
        for path in (tmp_path / "own", tmp_path / "store", runroots):
            shutil.rmtree(path, ignore_errors=True)

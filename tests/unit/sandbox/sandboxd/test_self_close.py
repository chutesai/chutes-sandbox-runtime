"""sandboxd's fixes for a re-check's findings. Function-based tests.

* A container that ends by itself after begin (measured: a gVisor Sentry the slot's OOM
  killer took; every later exec "container state improper") closes the sandbox itself
  ``container_exited`` (``monitor_lost`` on earlier images) (``Sandboxd._watch_container``),
  so sandbox-api fails it with a reason; the wait is a pidfd on the container's main process
  (``proctree.wait_main_exit``), never a process in the slot.
* A refused put leaves no file behind: a runc slot's failed ``podman cp`` has the partial file its
  copier left (host uid 0) removed inside the container's own root (``container_fs``); a gVisor
  slot's put is extracted under a temporary name and renamed once whole (``EXEC_TAR_PUT_SCRIPT``).
"""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import subprocess
import sys
import tarfile

import pytest
from chutes_sandboxd import container_fs, proctree
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import (
    EXEC_TAR_HELPER,
    EXEC_TAR_PUT_SCRIPT,
    PUT_TEMPORARY_PREFIX,
)

from .harness import Harness, records

MAIN_PID = 4321


# the container watch -----------------------------------------------------------------------------


class Exit:
    """``container_exit_wait``: resolves when the test ends the container's main process."""

    def __init__(self, answer: bool = True):
        self.answer = answer
        self.waited: list[int] = []
        self.ended = asyncio.Event()

    async def __call__(self, pid: int) -> bool:
        self.waited.append(pid)
        if not self.answer:
            return False
        await self.ended.wait()
        return True


def _watched(tmp_path, exit_wait, **kwargs) -> Harness:
    async def main_pid():
        return MAIN_PID

    return Harness(
        tmp_path,
        daemon_kwargs={
            "container_main_pid": main_pid,
            "container_exit_wait": exit_wait,
            **kwargs,
        },
    )


async def _settled(predicate, rounds=400):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


@pytest.mark.asyncio
async def test_a_container_that_ends_by_itself_after_begin_closes_the_sandbox_container_exited(
    tmp_path,
):
    exit_wait = Exit()
    h = _watched(tmp_path, exit_wait)
    await h.begin()
    await _settled(lambda: exit_wait.waited)
    assert exit_wait.waited == [MAIN_PID]
    assert h.daemon.close_entry is None  # alive: nothing closes
    exit_wait.ended.set()
    await _settled(lambda: h.daemon.sequencer.closed)
    accept = next(
        r for r in records(h) if r["op"] == "close" and r["stage"] == "accept"
    )
    assert accept["request_id"] == f"self:{h.sandbox_id}"
    assert accept["data"] == {"reason": "container_exited"}
    outcome = records(h)[-1]
    assert (outcome["op"], outcome["stage"]) == ("close", "outcome")
    assert outcome["data"]["status"] == "completed"
    assert h.daemon.container_exit["pid"] == MAIN_PID
    # the chain verifies (container_exited: a self close after a completed begin)
    bundle = h.check()
    assert (
        bundle["state"] == "complete" and bundle["close_reason"] == "container_exited"
    )
    # every later operation is refused before any record
    with pytest.raises(ApiError) as refused:
        await h.daemon.exec(h.exec_body("after"))
    assert refused.value.code == "sandbox_not_running"


@pytest.mark.asyncio
async def test_a_pid_that_is_not_the_containers_is_never_watched(tmp_path):
    exit_wait = Exit(answer=False)
    h = _watched(tmp_path, exit_wait)
    await h.begin()
    await _settled(lambda: exit_wait.waited)
    for _ in range(50):
        await asyncio.sleep(0)
    assert h.daemon.close_entry is None and not h.daemon.sequencer.closed


@pytest.mark.asyncio
async def test_a_requested_close_ends_the_watch_and_is_never_taken_for_a_death(tmp_path):
    exit_wait = Exit()
    h = _watched(tmp_path, exit_wait)
    await h.begin()
    await _settled(lambda: exit_wait.waited)
    await h.daemon.close(
        {"request_id": f"close:{h.sandbox_id}", "caller_kind": "password", "reason": "deleted"}
    )
    exit_wait.ended.set()  # the close's own kill ends the container
    for _ in range(50):
        await asyncio.sleep(0)
    closes = [r for r in records(h) if r["op"] == "close" and r["stage"] == "accept"]
    assert [c["data"]["reason"] for c in closes] == ["deleted"]
    assert h.daemon.container_exit is None


@pytest.mark.asyncio
async def test_no_watch_without_its_wait_or_before_begin(tmp_path):
    exit_wait = Exit()
    h = _watched(tmp_path, exit_wait)
    await h.daemon.open()
    for _ in range(50):
        await asyncio.sleep(0)
    assert exit_wait.waited == []  # not before begin
    plain = Harness(tmp_path / "plain")
    await plain.begin()
    assert plain.daemon.container_exit_wait is None


def _proc(tmp_path, pid: int, cgroup_line: str):
    root = tmp_path / "proc"
    (root / str(pid)).mkdir(parents=True, exist_ok=True)
    (root / str(pid) / "cgroup").write_text(cgroup_line + "\n")
    return root


def test_the_containers_own_cgroup_is_under_the_slot_and_outside_its_leaves(tmp_path):
    slot = "/chutes-sandboxes/k1"
    for line, own in (
        ("0::/chutes-sandboxes/k1/libpod-abc", True),
        ("0::/chutes-sandboxes/k1/libpod-abc/init", True),
        ("0::/chutes-sandboxes/k1/helpers", False),
        ("0::/chutes-sandboxes/k1/pull", False),
        ("0::/chutes-sandboxes/k10/libpod-abc", False),
        ("0::/system.slice/sshd.service", False),
        ("0::/chutes-sandboxes/k1", False),
    ):
        root = _proc(tmp_path / line.replace("/", "_"), 7, line)
        assert proctree.in_container_cgroup(7, slot, root) is own, line


@pytest.mark.asyncio
async def test_the_exit_wait_is_a_pidfd_that_turns_readable_when_the_process_ends(tmp_path):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        root = _proc(tmp_path, child.pid, "0::/chutes-sandboxes/k1/libpod-abc")
        wait = asyncio.ensure_future(
            proctree.wait_main_exit(child.pid, "/chutes-sandboxes/k1", proc_root=root)
        )
        await asyncio.sleep(0.2)
        assert not wait.done()
        child.kill()
        assert await asyncio.wait_for(wait, 10) is True
    finally:
        child.kill()
        child.wait()
    # not the container's: answered at once, never waited on
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        root = _proc(tmp_path / "o", other.pid, "0::/system.slice/x.service")
        assert (
            await asyncio.wait_for(
                proctree.wait_main_exit(other.pid, "/chutes-sandboxes/k1", proc_root=root), 5
            )
            is False
        )
    finally:
        other.kill()
        other.wait()
    # already gone: ended
    gone = subprocess.Popen([sys.executable, "-c", "pass"])
    gone.wait()
    assert await proctree.wait_main_exit(gone.pid, "/chutes-sandboxes/k1") is True


# a runc slot's refused put ------------------------------------------------------------------------


def _root(tmp_path):
    root = tmp_path / "ctr"
    (root / "work" / "sub").mkdir(parents=True)
    return root, os.open(root, os.O_PATH | os.O_DIRECTORY)


needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="chown to another owner needs root")


def test_the_copiers_partial_file_is_removed_and_only_that(tmp_path):
    root, fd = _root(tmp_path)
    try:
        partial = root / "work" / "put.bin"
        partial.write_bytes(b"part")  # owned by this uid
        if os.geteuid() == 0:  # host uid 0: the copier's owner
            assert container_fs.remove_leftover_in_root(fd, "/work", "put.bin") == "removed"
            assert not partial.exists()
        else:  # another owner than host uid 0: not the copier's, so kept
            assert container_fs.remove_leftover_in_root(fd, "/work", "put.bin") == "kept"
            assert partial.read_bytes() == b"part"
            partial.unlink()
        assert container_fs.remove_leftover_in_root(fd, "/work", "put.bin") == "absent"
        assert container_fs.remove_leftover_in_root(fd, "/nope", "put.bin") == "absent"
        # a directory or a name with a slash is never removed
        assert container_fs.remove_leftover_in_root(fd, "/work", "sub") in ("kept",)
        assert container_fs.remove_leftover_in_root(fd, "/work", "sub/x") == "kept"
        assert container_fs.remove_leftover_in_root(fd, "/work", "..") == "kept"
    finally:
        os.close(fd)


@needs_root
def test_a_file_of_any_other_owner_is_kept(tmp_path):
    root, fd = _root(tmp_path)
    try:
        landed = root / "work" / "put.bin"
        landed.write_bytes(b"whole")
        os.chown(landed, 1000000, 1000000)  # a completed copy: the member's (mapped) owner
        assert container_fs.remove_leftover_in_root(fd, "/work", "put.bin") == "kept"
        assert landed.read_bytes() == b"whole"
    finally:
        os.close(fd)


@needs_root
def test_the_directory_resolves_inside_the_containers_root_only(tmp_path):
    root, fd = _root(tmp_path)
    outside = tmp_path / "host"
    outside.mkdir()
    (outside / "put.bin").write_bytes(b"host file")
    # a symlink and .. that would leave the root resolve inside it (RESOLVE_IN_ROOT)
    (root / "escape").symlink_to(outside)
    (root / "work" / "put.bin").write_bytes(b"in the container")
    try:
        assert container_fs.remove_leftover_in_root(fd, "/escape", "put.bin") in (
            "absent",
            "unreachable",
        )
        assert container_fs.remove_leftover_in_root(fd, "/../../host", "put.bin") == "absent"
        assert (outside / "put.bin").read_bytes() == b"host file"
        assert container_fs.remove_leftover_in_root(fd, "/work/sub/..", "put.bin") == "removed"
    finally:
        os.close(fd)


def test_an_unknown_or_foreign_main_process_reaches_nothing(tmp_path):
    assert container_fs.remove_copier_leftover(None, "/chutes-sandboxes/k", "/w", "f") == (
        "unreachable"
    )
    root = _proc(tmp_path, os.getpid(), "0::/system.slice/x.service")
    assert (
        container_fs.remove_copier_leftover(
            os.getpid(), "/chutes-sandboxes/k", "/w", "f", proc_root=root
        )
        == "unreachable"
    )


@pytest.mark.asyncio
async def test_a_runc_put_the_kernel_refused_removes_its_partial_file(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.proctree.main_pid = MAIN_PID
    calls = []

    def remove(main_pid, cgroup, directory, name):
        calls.append((main_pid, cgroup, directory, name))
        return "removed"

    h.operations.remove_leftover = remove
    h.podman_cp = lambda _input: (
        125,
        b"",
        b"Error: copier: put: error copying contents to \"/work/put.bin\": disk quota exceeded\n",
    )
    with pytest.raises(ApiError) as refused:
        await h.daemon.file_put(h.query("/work/put.bin", mode="644"), b"x" * 4096)
    assert refused.value.status == 413
    assert records(h)[-1]["data"] == {"status": "failed", "error_code": "payload_too_large"}
    assert calls == [(MAIN_PID, f"/chutes-sandboxes/{h.sandbox_id}", "/work", "put.bin")]
    # a put that landed removes nothing
    h.podman_cp = None
    await h.daemon.file_put(h.query("/work/ok.bin", mode="644"), b"y")
    assert len(calls) == 1


# a gVisor slot's put --------------------------------------------------------------------------------

needs_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("sh", "tar", "mv", "rm")),
    reason="needs sh and coreutils' tar, mv and rm",
)


def _shim(tmp_path):
    shim = tmp_path / "busybox"
    shim.write_text('#!/bin/sh\napplet="$1"; shift; exec "$applet" "$@"\n')
    shim.chmod(0o755)
    return shim


def _member(name: str, body: bytes, mode=0o640) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo(name)
        info.size, info.mode = len(body), mode
        tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _put(tmp_path, directory, temporary, name, stream, fail_tar=False):
    shim = _shim(tmp_path)
    if fail_tar:  # tar writes part of the member, then fails as the slot's quota would
        shim.write_text(
            '#!/bin/sh\napplet="$1"; shift\n'
            'if [ "$applet" = tar ]; then head -c 3 > "$TEMPORARY"; '
            'echo "tar: write error: Disk quota exceeded" >&2; exit 1; fi\n'
            'exec "$applet" "$@"\n'
        )
    script = EXEC_TAR_PUT_SCRIPT.replace(EXEC_TAR_HELPER, str(shim))
    assert EXEC_TAR_HELPER not in script
    return subprocess.run(
        ["sh", "-c", script, str(directory), temporary, name],
        input=stream,
        capture_output=True,
        timeout=30,
        env={**os.environ, "TEMPORARY": temporary},
        cwd=str(tmp_path),
    )


@needs_tools
def test_the_put_script_renames_a_whole_member_onto_the_path(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "x.sh").write_bytes(b"old")
    temporary = PUT_TEMPORARY_PREFIX + "0" * 32
    done = _put(tmp_path, work, temporary, "x.sh", _member(temporary, b"new body", 0o755))
    assert done.returncode == 0, done.stderr
    assert (work / "x.sh").read_bytes() == b"new body"
    assert (work / "x.sh").stat().st_mode & 0o777 == 0o755
    assert sorted(os.listdir(work)) == ["x.sh"]


@needs_tools
def test_a_failed_put_script_leaves_no_file_and_keeps_the_earlier_one(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "kept.txt").write_bytes(b"earlier")
    temporary = PUT_TEMPORARY_PREFIX + "1" * 32
    done = _put(
        tmp_path,
        work,
        temporary,
        "kept.txt",
        _member(temporary, b"x" * 4096),
        fail_tar=True,
    )
    assert done.returncode != 0
    assert b"Disk quota exceeded" in done.stderr
    assert sorted(os.listdir(work)) == ["kept.txt"]
    assert (work / "kept.txt").read_bytes() == b"earlier"
    # a missing directory fails before anything is written
    done = _put(tmp_path, tmp_path / "nope", temporary, "a", _member(temporary, b"a"))
    assert done.returncode != 0

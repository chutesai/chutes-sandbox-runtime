"""The OpenShell variant copier's resolver (``rootcopy.resolve``): every path of the workload's tree is
taken one component at a time beneath held descriptors, links followed as the container follows them
and never by the kernel, the reserved directory and the channel mount roots refused by identity at
every step, other file systems refused. Function-based tests; the mount cases run in a private
mount namespace as root."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxd import rootcopy

from .copier_fixtures import CANARY, held_copier, require_root, workload_tree


def _tree(tmp_path: Path) -> Path:
    """The workload tree plus the links a workload could make."""
    root = workload_tree(tmp_path)
    tmp = root / "tmp"
    (tmp / "real").mkdir()
    os.symlink("/.openshell/channel", tmp / "absolute")
    os.symlink("../.openshell", tmp / "relative")
    os.symlink("../../../../../../.openshell", tmp / "above")
    os.symlink("/tmp/hop", tmp / "chain")
    os.symlink("/tmp/absolute", tmp / "hop")
    os.symlink("loop", tmp / "loop")
    os.symlink("/tmp/real", tmp / "elsewhere")
    os.symlink("/tmp/real/../../.openshell/channel", tmp / "dotdot")
    os.symlink("/sandbox/work", tmp / "to-sandbox")
    os.symlink("../sandbox/work", tmp / "to-sandbox-rel")
    os.symlink("/nowhere/at/all", tmp / "dangling")
    os.symlink(str(tmp_path / "outside"), tmp / "host-path")
    os.symlink("../../outside", tmp / "host-relative")
    os.symlink("/proc/self/root/etc", tmp / "magic")
    os.symlink("real/", tmp / "slash")
    os.symlink("./real/.", tmp / "dots")
    (root / "proc" / "self").mkdir(parents=True)
    os.symlink(
        "/", root / "proc" / "self" / "root"
    )  # a plain stand-in of the magic link
    name = b"caf\xe9-\xff"
    os.mkdir(os.path.join(os.fsencode(tmp), name))
    (tmp / "real" / "f").write_bytes(b"f")
    return root


def _chain(root: Path, length: int) -> str:
    """``length`` links in a row ending at /tmp/real; the path of the first."""
    for index in range(length):
        target = f"/tmp/c{index + 1}" if index + 1 < length else "/tmp/real"
        os.symlink(target, root / "tmp" / f"c{index}")
    return "/tmp/c0/f"


def _resolve(copier, path, follow_last=True):
    fd = rootcopy.resolve(copier.root, path, copier.reserved, follow_last=follow_last)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def _outcome(copier, path, follow_last=True):
    try:
        info = _resolve(copier, path, follow_last)
    except rootcopy.Missing:
        return "missing"
    except rootcopy.Refused as exc:
        return exc.reason
    return info


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/.openshell", "reserved_path"),
        ("/.openshell/channel/control/canary", "reserved_path"),
        ("/tmp/absolute", "reserved_path"),
        ("/tmp/absolute/control", "reserved_path"),
        ("/tmp/relative/channel", "reserved_path"),
        ("/tmp/above/channel", "reserved_path"),
        ("/tmp/chain/x", "reserved_path"),
        ("/tmp/dotdot/x", "reserved_path"),
        ("/tmp/loop/x", "link_loop"),
        ("/tmp/loop", "link_loop"),
        ("/tmp/dangling", "missing"),
        ("/tmp/missing/x", "missing"),
        ("/usr/bin/ls/x", "missing"),
        ("/tmp/host-path/secret", "missing"),
        ("/tmp/host-relative/secret", "missing"),
        ("/tmp/magic/hostname", "found"),
    ],
)
def test_a_path_resolves_inside_the_tree_and_refuses_the_reserved_tree(
    tmp_path, path, expected
):
    """Links toward ``/.openshell``, however chained or climbing, meet its identity; a loop is
    ``link_loop``; links to TD paths (absolute or above the root) re-root inside the tree and find
    nothing there; a magic link's text is only a string (here: the tree's own /etc)."""
    copier = held_copier(_tree(tmp_path))
    try:
        outcome = _outcome(copier, path)
        if expected == "found":
            assert isinstance(outcome, os.stat_result)
        else:
            assert outcome == expected
    finally:
        copier.close()


def test_links_resolve_as_the_container_follows_them(tmp_path):
    """A link into /sandbox (absolute or relative) reaches the /sandbox directory; ``..`` beyond
    the root is clamped; a trailing ``/`` or ``.`` in a target is taken as the container does; the
    last link is followed only with ``follow_last``; ``/`` is the root itself."""
    root = _tree(tmp_path)
    copier = held_copier(root)
    try:
        work = os.stat(root / "sandbox" / "work")
        for path in (
            "/tmp/to-sandbox",
            "/tmp/to-sandbox-rel",
            "/../../../sandbox/work",
        ):
            info = _resolve(copier, path)
            assert (info.st_dev, info.st_ino) == (work.st_dev, work.st_ino), path
        real = os.stat(root / "tmp" / "real")
        for path in ("/tmp/slash", "/tmp/dots", "/tmp/elsewhere", "/tmp/real/../real"):
            info = _resolve(copier, path)
            assert (info.st_dev, info.st_ino) == (real.st_dev, real.st_ino), path
        link = _resolve(copier, "/tmp/to-sandbox", follow_last=False)
        assert (link.st_dev, link.st_ino) == (
            os.lstat(root / "tmp" / "to-sandbox").st_dev,
            os.lstat(root / "tmp" / "to-sandbox").st_ino,
        )
        top = _resolve(copier, "/")
        assert (top.st_dev, top.st_ino) == (os.stat(root).st_dev, os.stat(root).st_ino)
        assert _outcome(copier, "/bin/ls").st_size == len(b"#!ls\n")
        name = os.fsdecode(b"/tmp/caf\xe9-\xff")
        assert isinstance(_outcome(copier, name), os.stat_result)
        # the last link, when not followed, is never looked through
        assert isinstance(
            _outcome(copier, "/tmp/absolute", follow_last=False), os.stat_result
        )
    finally:
        copier.close()


def test_forty_links_are_followed_and_the_forty_first_refuses(tmp_path):
    root = _tree(tmp_path)
    copier = held_copier(root)
    try:
        assert isinstance(_outcome(copier, _chain(root, 40)), os.stat_result)
        for name in os.listdir(root / "tmp"):
            if name.startswith("c") and name[1:].isdigit():
                os.unlink(root / "tmp" / name)
        assert _outcome(copier, _chain(root, 41)) == "link_loop"
    finally:
        copier.close()


def test_a_renamed_reserved_directory_is_still_refused_by_its_identity(tmp_path):
    """The workload renames ``/.openshell`` and links its old name elsewhere: the held identity
    still refuses every path into it (its channel mount roots too), and the new ``/.openshell``
    name passes the copier (the lexical check is the request's)."""
    root = _tree(tmp_path)
    copier = held_copier(root)
    try:
        os.rename(root / ".openshell", root / "moved")
        (root / ".openshell").mkdir()
        for path in ("/moved", "/moved/channel/control/canary", "/moved/bin"):
            assert _outcome(copier, path) == "reserved_path", path
        os.symlink("/moved/channel", root / "tmp" / "via-moved")
        assert _outcome(copier, "/tmp/via-moved/sock") == "reserved_path"
        assert isinstance(_outcome(copier, "/.openshell"), os.stat_result)
    finally:
        copier.close()


def test_every_component_is_checked_not_only_the_last(tmp_path):
    """A path that passes through the reserved directory and climbs back out is refused at the
    reserved step, not judged by where it ends."""
    root = _tree(tmp_path)
    copier = held_copier(root)
    try:
        assert _outcome(copier, "/tmp/relative/../etc/hostname") == "reserved_path"
        assert _outcome(copier, "/.openshell/../etc/hostname") == "reserved_path"
    finally:
        copier.close()


def test_every_lookup_is_one_component_beneath_a_held_descriptor(tmp_path, monkeypatch):
    """Each kernel lookup of the resolver is ``openat2`` of a single component with ``O_PATH |
    O_NOFOLLOW`` and ``RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS``; links are read from their own
    descriptors (``readlinkat(fd, "")``), never looked up again by name."""
    copier = held_copier(_tree(tmp_path))
    calls = []
    real = rootcopy.openat2

    def spy(dirfd, path, flags, resolve):
        calls.append((path, flags, resolve))
        return real(dirfd, path, flags, resolve)

    monkeypatch.setattr(rootcopy, "openat2", spy)
    reads = []
    real_readlink = os.readlink

    def readlink(path, *, dir_fd=None):
        reads.append(path)
        return real_readlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(rootcopy.os, "readlink", readlink)
    try:
        for path in (
            "/tmp/chain/x",
            "/tmp/to-sandbox/file.txt",
            "/bin/ls",
            "/tmp/loop",
        ):
            _outcome(copier, path)
    finally:
        copier.close()
    assert calls and reads
    for path, flags, resolve in calls:
        assert b"/" not in os.fsencode(path) and path not in (b".", b"..", "", b"")
        assert flags & os.O_PATH and flags & os.O_NOFOLLOW, (path, flags)
        assert resolve & rootcopy.RESOLVE_BENEATH, (path, resolve)
        assert resolve & rootcopy.RESOLVE_NO_SYMLINKS, (path, resolve)
    assert set(reads) == {b""}


def test_paths_on_other_file_systems_are_refused(tmp_path):
    """Resolved in the TD's own root, ``/proc`` and ``/sys`` are not the workload's files: refused
    ``not_workload_files`` (a root reader of the container's /sys would read TD attributes).
    """
    root = os.open("/", os.O_PATH | os.O_DIRECTORY)
    try:
        for path in (
            "/proc/self/status",
            "/proc/self/root/etc/hostname",
            "/sys/kernel",
        ):
            with pytest.raises(rootcopy.Refused) as caught:
                os.close(rootcopy.resolve(root, path, (), follow_last=True))
            assert caught.value.reason == "not_workload_files", path
    finally:
        os.close(root)


# in a private mount namespace (root): mounts inside the workload's tree --------------------------

_MOUNTED = r"""
import json, os, subprocess, sys
root = sys.argv[1]
os.unshare(os.CLONE_NEWNS)
subprocess.run(["mount", "--make-rprivate", "/"], check=True)
os.makedirs(root + "/proc", exist_ok=True)
subprocess.run(["mount", "-t", "proc", "proc", root + "/proc"], check=True)
os.makedirs(root + "/dev/shm", exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", root + "/dev/shm"], check=True)
with open(root + "/dev/shm/in-tmpfs", "w") as handle:
    handle.write("tmpfs file")
os.symlink("/proc/self/root/etc", root + "/tmp/magic-real")
os.symlink("/dev/shm", root + "/tmp/to-shm")
from chutes_sandboxd import rootcopy
fd = os.open(root, os.O_PATH | os.O_DIRECTORY)
ids = [os.stat(root + p) for p in ("/.openshell", "/.openshell/channel", "/.openshell/channel/control")]
reserved = [(s.st_dev, s.st_ino) for s in ids]
out = {}
for path in ("/tmp/magic-real/hostname", "/proc/1/root/etc", "/proc/self/status", "/tmp/to-shm/in-tmpfs", "/dev/shm/in-tmpfs"):
    try:
        os.close(rootcopy.resolve(fd, path, reserved, follow_last=True))
        out[path] = "found"
    except rootcopy.Missing:
        out[path] = "missing"
    except rootcopy.Refused as exc:
        out[path] = exc.reason
print(json.dumps(out))
"""


def test_mounts_in_the_tree_are_crossed_and_procfs_is_refused(tmp_path):
    """With the real procfs mounted at the tree's /proc, the magic link ``/proc/self/root`` is never
    entered (``/proc`` is not the workload's files); a tmpfs mount (the workload's /dev/shm) is
    entered, through a link too."""
    require_root("mounting procfs and tmpfs in a private mount namespace")
    root = workload_tree(tmp_path)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    result = subprocess.run(
        [sys.executable, "-c", _MOUNTED, str(root)],
        capture_output=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    seen = json.loads(result.stdout)
    assert seen == {
        "/tmp/magic-real/hostname": "not_workload_files",
        "/proc/1/root/etc": "not_workload_files",
        "/proc/self/status": "not_workload_files",
        "/tmp/to-shm/in-tmpfs": "found",
        "/dev/shm/in-tmpfs": "found",
    }
    assert (
        root / ".openshell" / "channel" / "control" / "canary"
    ).read_bytes() == CANARY

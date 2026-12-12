"""The OpenShell variant copier's reads through sandboxd's readers: the gVisor reader's markers (missing,
directory) plus the copier's refusal, names rooted as ``tar -c -C <parent> -- <name>`` writes them
(``.`` for ``/``), hard links, links stored and never followed, ``/.openshell`` left out of every tree,
other file systems listed empty, in-container owners, and the isolated ``GET /tar`` bounds with the
copier's archives. Each read runs the real helper (``python -I -B -c rootcopy.BOOT``) on a held
root. On the older code the same reads run ``FollowingPodman``. Function-based tests."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile

import pytest
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import OperationFailed, exec_tar_outcome

from .copier_fixtures import (
    CANARY,
    HEAD,
    OUTSIDE,
    ROOT,
    Workload,
    held_copier,
    leaks,
    members,
    put_owner,
    refusal,
    require_root,
    workload_tree,
)
from .harness import Harness


@pytest.fixture
def workload(tmp_path):
    item = Workload(tmp_path)
    yield item
    item.close()


@pytest.mark.asyncio
async def test_a_missing_path_and_a_directory_read_as_the_markers_say(workload):
    root = workload.root
    os.symlink("/nowhere", root / "tmp" / "dangling")
    for path in ("/nope", "/tmp/nope/deeper", "/tmp/dangling", "/etc/hostname/x"):
        answer = await workload.request("stat", path)
        assert answer["exists"] is False and answer["is_file"] is False, path
        for op in ("file_get", "tar_get"):
            with pytest.raises(OperationFailed) as caught:
                await workload.request(op, path)
            assert caught.value.code == "file_not_found", (op, path)
    answer = await workload.request("stat", "/sandbox/work")
    assert answer["is_dir"] is True and answer["exists"] is True
    assert answer["mode"] == os.stat(root / "sandbox" / "work").st_mode & 0o7777
    with pytest.raises(OperationFailed) as caught:
        await workload.request("file_get", "/sandbox/work")
    assert caught.value.code == "file_not_found"
    answer = await workload.request("stat", "/etc/hostname")
    assert answer == {
        "status": "completed",
        "path": "/etc/hostname",
        "exists": True,
        "is_file": True,
        "is_dir": False,
        "size": len(b"workload\n"),
        "mode": os.stat(root / "etc" / "hostname").st_mode & 0o7777,
    }
    answer = await workload.request("file_get", "/etc/hostname")
    assert workload.output(answer) == b"workload\n"


@pytest.mark.asyncio
async def test_a_link_swapped_in_after_the_check_is_refused_at_copy_time(workload):
    """A link made after the request's check (the operation runs without it here) toward the
    reserved tree: the copier refuses it, ``invalid_request`` with the reason, no byte of it read.
    """
    os.symlink("/.openshell/channel/control", workload.root / "tmp" / "late")
    for op in ("stat", "file_get", "tar_get"):
        with pytest.raises(OperationFailed) as caught:
            if op == "tar_get":
                await workload.ops.tar_get("/tmp/late", [])
            else:
                await getattr(workload.ops, op)("/tmp/late/canary")
        assert caught.value.code == "invalid_request", op
        assert refusal(caught.value) == "reserved_path", op


@pytest.mark.asyncio
async def test_a_tree_is_rooted_at_its_name_and_its_links_are_stored(workload):
    """``GET /tar`` of /sandbox through a link: the archive is rooted at ``.`` (the reader's
    re-rooting of ``tar -c -C <parent> -- <name>``), a symbolic link is a link member and never
    followed (its target's canary is not read), a second name of a file is a hard link to the
    first, and owners are the in-container ids."""
    root = workload.root
    os.symlink("/sandbox", root / "tmp" / "to-sandbox")
    work = root / "sandbox" / "work"
    os.symlink("/.openshell/channel/control", work / "evil")
    os.symlink("../../../w/outside", work / "out")
    os.link(work / "file.txt", work / "again.txt")
    (work / "deep" / "er").mkdir(parents=True)
    (work / "deep" / "er" / "z").write_bytes(b"zz")
    answer = await workload.request("tar_get", "/tmp/to-sandbox")
    data = workload.output(answer)
    assert not leaks(data)
    listed = {name: rest for name, *rest in members(data)}
    assert sorted(listed) == [
        ".",
        "./work",
        "./work/again.txt",
        "./work/deep",
        "./work/deep/er",
        "./work/deep/er/z",
        "./work/evil",
        "./work/file.txt",
        "./work/out",
    ]
    assert listed["./work/evil"][0] == tarfile.SYMTYPE
    assert listed["./work/evil"][-1] == "/.openshell/channel/control"
    # the second name of the file is a hard link to the first (in name order)
    assert listed["./work/file.txt"][0] == tarfile.LNKTYPE
    assert listed["./work/file.txt"][-1] == "./work/again.txt"
    assert answer["members"] == 9
    if HEAD:
        # in-container owners: this process's files are outside the variant's map as root
        # (65534) and the map's 0 unprivileged; a file of the mapped workload user is 1000 inside
        if ROOT:
            os.chown(work / "deep" / "er" / "z", *put_owner())
        answer = await workload.request("tar_get", "/sandbox/work")
        owners = {
            name: (rest[2], rest[3]) for name, *rest in members(workload.output(answer))
        }
        expected = (65534, 65534) if ROOT else (0, 0)
        assert owners["./file.txt"] == expected
        assert owners["./deep/er/z"] == ((1000, 1000) if ROOT else (0, 0))


@pytest.mark.asyncio
async def test_a_tree_of_the_root_leaves_the_reserved_tree_out(workload):
    """``GET /tar /`` (and of any directory above ``/.openshell``) lists the workload's files rooted
    at ``.`` and leaves ``/.openshell`` out with its contents: no member under it, no byte of it.
    The older code archived the whole running container, the reserved tree included."""
    answer = await workload.request("tar_get", "/")
    data = workload.output(answer)  # the archive decompressed
    assert CANARY not in data
    names = [name for name, *_ in members(data)]
    assert "./etc/hostname" in names and "./sandbox/work/file.txt" in names
    assert not [name for name in names if name.split("/")[1:2] == [".openshell"]]
    answer = await workload.request("tar_get", "/", [".openshell"])
    assert CANARY not in workload.output(answer)


@pytest.mark.asyncio
async def test_the_copier_reads_as_podman_cp_does_for_an_ordinary_tree(
    workload, tmp_path
):
    """For a tree of ordinary files, directories and links the copier's ``stat``, ``file_get`` and
    ``tar_get`` answer the fields podman cp's running path gives (its model,
    ``FollowingPodman``): the same sizes, modes, bytes and member manifest."""
    from .copier_fixtures import _ModelCopier, model_read

    root = workload.root
    tree = root / "sandbox" / "tree"
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "data.bin").write_bytes(os.urandom(70000))
    (tree / "a" / "x.txt").write_bytes(b"x" * 1000)
    os.chmod(tree / "a" / "x.txt", 0o640)
    os.symlink("b/data.bin", tree / "a" / "link")
    ours = await workload.request("tar_get", "/sandbox/tree")
    stat_ours = await workload.request("stat", "/sandbox/tree/a/x.txt")
    get_ours = await workload.request("file_get", "/sandbox/tree/a/b/data.bin")
    model_fd = os.open(root, os.O_PATH | os.O_DIRECTORY)
    ops = workload.ops
    try:
        theirs = ops.tar_get_sync(
            "/sandbox/tree",
            [],
            process=_ModelCopier(*model_read(model_fd, "/sandbox/tree")),
        )
    finally:
        os.close(model_fd)
    assert ours["member_manifest_sha256"] == theirs["member_manifest_sha256"]
    assert ours["members"] == theirs["members"] == 6
    assert stat_ours["size"] == 1000 and stat_ours["mode"] == 0o640
    assert workload.output(get_ours) == (tree / "a" / "b" / "data.bin").read_bytes()


@pytest.mark.asyncio
async def test_a_file_shorter_than_its_size_fails_the_read_not_the_tree(workload):
    """A read whose bytes are not all there is a failure, never a short archive taken as whole
    (here: a file truncated between its header and its data, in the copier's own process).
    """
    if not HEAD:
        pytest.skip("the copier's own short read")
    from chutes_sandboxd import rootcopy

    from .copier_fixtures import run_inprocess

    target = workload.root / "sandbox" / "big.bin"
    target.write_bytes(b"b" * (3 << 20))
    original = rootcopy._step

    def shrink(kind, detail):
        if kind == "data" and target.stat().st_size:
            os.truncate(target, 1024)

    rootcopy._step = shrink
    try:
        rc, out, err = run_inprocess(workload.copier, "one", "/sandbox/big.bin")
    finally:
        rootcopy._step = original
    assert rc == rootcopy.FAILED_RC and "shrank" in err


def test_the_markers_are_read_only_from_the_copier_and_only_its_reasons():
    """``exec_tar_outcome`` takes exit 4 and ``CHUTES-REFUSED <reason>`` only for the copier
    (``refusals``), and only with one of its reasons; a gVisor reader's exit 4 stays unknown.
    """

    class Ended:
        def __init__(self, rc, stderr):
            self.returncode = rc
            self.stderr = io.BytesIO(stderr)

        def wait(self, timeout=None):
            return self.returncode

    assert exec_tar_outcome(
        Ended(4, b"CHUTES-REFUSED reserved_path\n"), refusals=True
    ) == (
        "refused",
        "reserved_path",
    )
    assert exec_tar_outcome(Ended(4, b"CHUTES-REFUSED link_loop\n")) == (
        "unknown",
        None,
    )
    assert exec_tar_outcome(Ended(4, b"CHUTES-REFUSED other\n"), refusals=True) == (
        "unknown",
        None,
    )
    assert exec_tar_outcome(Ended(1, b"CHUTES-REFUSED link_loop\n"), refusals=True) == (
        "unknown",
        None,
    )
    assert exec_tar_outcome(Ended(2, b"CHUTES-MISSING\n"), refusals=True) == (
        "missing",
        None,
    )


# other file systems in a tree (root, a private mount namespace) ----------------------------------

_LISTED = r"""
import io, json, os, subprocess, sys, tarfile
root, out = sys.argv[1], sys.argv[2]
os.unshare(os.CLONE_NEWNS)
subprocess.run(["mount", "--make-rprivate", "/"], check=True)
for name, kind in (("proc", "proc"), ("sys", "sysfs")):
    os.makedirs(root + "/" + name, exist_ok=True)
    subprocess.run(["mount", "-t", kind, kind, root + "/" + name], check=True)
os.makedirs(root + "/dev/shm", exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "tmpfs", root + "/dev/shm"], check=True)
open(root + "/dev/shm/kept", "w").write("kept")
from chutes_sandboxd import rootcopy, variant
from chutes_sandboxd.operations import _module_roots
uid = "0:200000:65536"
copier = variant.RootCopier((1000, 1000))
copier.adopt(os.pidfd_open(os.getpid()), os.open(root, os.O_PATH | os.O_DIRECTORY), uid, uid)
lease = copier.lease()
argv = lease.argv("tree", "/")
result = subprocess.run(argv, capture_output=True, pass_fds=lease.pass_fds, env={"PATH": "/usr/bin:/bin"})
names = [m.name for m in tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r|")]
open(out, "w").write(json.dumps({"rc": result.returncode, "names": names, "leak": b"Name:" in result.stdout}))
"""


def test_mount_points_of_other_file_systems_are_listed_empty(tmp_path):
    """With procfs and sysfs mounted in the workload's tree, ``GET /tar /`` lists ``/proc`` and
    ``/sys`` as empty directories (no TD attribute read) and walks a tmpfs (/dev/shm).
    """
    require_root("mounting procfs, sysfs and tmpfs in a private mount namespace")
    if not HEAD:
        pytest.fail("the older code archives the container's mounted /proc and /sys")
    root = workload_tree(tmp_path)
    out = tmp_path / "listed.json"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    result = subprocess.run(
        [sys.executable, "-c", _LISTED, str(root), str(out)],
        capture_output=True,
        env=env,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    seen = json.loads(out.read_text())
    assert seen["rc"] == 0 and seen["leak"] is False
    names = seen["names"]
    assert "./proc" in names and "./sys" in names and "./dev/shm/kept" in names
    assert not [name for name in names if name.startswith(("./proc/", "./sys/"))]
    assert not [name for name in names if name.startswith("./.openshell")]


# the isolated GET /tar bounds, with the copier's archives ---------------------------------------


def _copier_harness(tmp_path, root):
    """An isolated sandbox's sandboxd whose operations read through the copier on ``root``."""
    from chutes_sandboxd.podman import Podman

    h = Harness(tmp_path / "h")
    if not HEAD:
        from .copier_fixtures import FollowingPodman

        h.operations.retarget(FollowingPodman(tmp_path / "h", root), "workload")
        return h, None
    options = {} if ROOT else {"capability_dropper": lambda drop: None}
    podman = Podman(
        h.sandbox_id,
        "tmpfs",
        run_root=tmp_path / "h" / "run",
        cgroup_root=tmp_path / "h" / "cgroup",
        **options,
    )
    oom = tmp_path / "oom_score_adj"
    oom.write_text("0\n")
    podman.oom_path = str(oom)
    copier = held_copier(root)
    h.operations.retarget(podman, "workload", copier=copier)
    return h, copier


def _named_tree(directory, lengths):
    """Files in ``directory`` whose kept names ("./<name>" under the tree) have the given lengths."""
    directory.mkdir(parents=True)
    for index, length in enumerate(lengths):
        name = f"{index:07d}" + "n" * (length - 9)
        (directory / name).write_bytes(b"")


@pytest.mark.asyncio
async def test_an_isolated_copier_tree_takes_65536_members_of_64_byte_names(tmp_path):
    root = workload_tree(tmp_path / "w")
    _named_tree(
        root / "sandbox" / "tree", [64] * (operations_module.TAR_MAX_MEMBERS - 1)
    )
    h, copier = _copier_harness(tmp_path, root)
    try:
        await h.begin()
        response, _body, _seq = await h.daemon.tar_get(
            h.query("/sandbox/tree"), [], read_body=False
        )
        assert response["status"] == "completed"
        assert response["members"] == operations_module.TAR_MAX_MEMBERS
        (root / "sandbox" / "tree" / ("x" * 60)).write_bytes(b"")
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_get(h.query("/sandbox/tree"), [])
        assert caught.value.code == "payload_too_large"
        assert caught.value.message == (
            f"the archive holds more than {operations_module.TAR_MAX_MEMBERS} members"
        )
    finally:
        if copier is not None:
            copier.close()


def _deep_tree(top, total: int):
    """A tree under ``top`` whose kept names ("." and "./d1", "./d1/d2", ... and the files'
    paths) add up to exactly ``total`` bytes: seven directories of 250-byte names, then files of
    up to 250-byte names in the deepest. Returns the deepest directory and its file names.
    """
    deepest = top
    kept = 1  # "."
    path = "."
    for level in range(7):
        name = f"{level}" + "d" * 249
        deepest = deepest / name
        path = f"{path}/{name}"
        kept += len(path)
    os.makedirs(deepest)
    prefix = len(path) + 1
    left = total - kept
    # each file adds prefix + 6..250 bytes: as many 250-byte names as needed, then the excess
    # cut from the first few (at least one name shorter than 250, for the one byte more)
    count = -(-left // (prefix + 250))
    deficit = count * (prefix + 250) - left
    if not deficit:
        count += 1
        deficit = prefix + 250
    sizes = [250] * count
    index = 0
    while deficit:
        cut = min(244, deficit)
        sizes[index] -= cut
        deficit -= cut
        index += 1
    assert count * prefix + sum(sizes) == left
    names = [f"{number:06d}" + "f" * (size - 6) for number, size in enumerate(sizes)]
    directory = os.open(deepest, os.O_PATH | os.O_DIRECTORY)
    try:
        for name in names:
            os.close(os.open(name, os.O_CREAT | os.O_WRONLY, 0o644, dir_fd=directory))
    finally:
        os.close(directory)
    return deepest, names


@pytest.mark.asyncio
async def test_an_isolated_copier_tree_takes_16_mib_of_names_and_refuses_one_byte_more(
    tmp_path,
):
    root = workload_tree(tmp_path / "w")
    deepest, names = _deep_tree(
        root / "sandbox" / "tree", operations_module.TAR_NAMES_MAX_BYTES
    )
    h, copier = _copier_harness(tmp_path, root)
    try:
        await h.begin()
        response, _body, _seq = await h.daemon.tar_get(
            h.query("/sandbox/tree"), [], read_body=False
        )
        assert response["status"] == "completed"
        assert response["members"] == 8 + len(names)
        short = next(name for name in names if len(name) < 250)
        os.rename(deepest / short, deepest / (short + "y"))
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_get(h.query("/sandbox/tree"), [])
        assert caught.value.code == "payload_too_large"
        assert caught.value.message == (
            f"the archive's member names pass {operations_module.TAR_NAMES_MAX_BYTES} bytes"
        )
    finally:
        if copier is not None:
            copier.close()


@pytest.mark.asyncio
async def test_a_third_isolated_copier_tar_get_is_429(tmp_path):
    from chutes_sandboxd.app import ISOLATED_TAR_GETS_MAX

    root = workload_tree(tmp_path / "w")
    h, copier = _copier_harness(tmp_path, root)
    try:
        await h.begin()
        before = list(h.ops())
        h.daemon.tar_gets_running = ISOLATED_TAR_GETS_MAX
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_get(h.query("/sandbox"), [])
        assert caught.value.status == 429 and caught.value.code == "too_many_operations"
        assert h.ops() == before
        h.daemon.tar_gets_running = ISOLATED_TAR_GETS_MAX - 1
        response, _body, _seq = await h.daemon.tar_get(
            h.query("/sandbox"), [], read_body=False
        )
        assert response["status"] == "completed"
        assert h.daemon.tar_gets_running == ISOLATED_TAR_GETS_MAX - 1
    finally:
        if copier is not None:
            copier.close()


# the read bound and the walk's names ------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_slow_copier_read_is_stopped_at_its_bound(workload, monkeypatch):
    """A variant read that does not end within ``copier_read_seconds`` (here a copier that never
    writes) is stopped there: its copier killed and reaped, the read ``payload_too_large`` with
    the bound's own words, the gate released, so a waiting grade handoff is never held longer.
    """
    if not HEAD:
        pytest.fail("the older code's reads have no bound of their own")
    import subprocess
    import time

    started = []

    def popen_helper(argv, **options):
        process = subprocess.Popen(
            ["sleep", "60"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        started.append(process)
        return process

    monkeypatch.setattr(workload.podman, "popen_helper", popen_helper)
    workload.ops.copier_read_seconds = 0.5
    for op in ("stat", "file_get", "tar_get"):
        began = time.monotonic()
        with pytest.raises(OperationFailed) as caught:
            await workload.request(op, "/etc/hostname")
        assert caught.value.code == "payload_too_large", op
        assert str(caught.value) == "the read passed its 0.5 s bound", op
        assert time.monotonic() - began < 10, op
        assert started[-1].returncode is not None, op  # killed and reaped
        assert workload.copier.running == 0 and workload.copier.idle.is_set()


def test_listed_names_count_toward_the_member_cap(tmp_path, monkeypatch):
    """The walk never holds more names, written or listed and waiting, than the member cap
    admits (``TREE_MAX_MEMBERS`` + 2), whatever the tree's shape, and a walk that reaches that
    budget is refused (``CHUTES-LIMIT entries``), never served short. The names held are measured
    here, not read from the walk's own counter: each listing's names until each is taken.
    """
    if not HEAD:
        pytest.fail("the older code has no walk of its own")
    from chutes_sandboxd import rootcopy

    from .copier_fixtures import run_inprocess

    root = workload_tree(tmp_path)
    # a wide directory whose first entry is another wide directory: listed in full one after
    # the other, they would hold 180 names at once
    tree = root / "sandbox" / "tree"
    (tree / "a").mkdir(parents=True)
    for index in range(90):
        (tree / "a" / f"f{index:02d}").write_bytes(b"")
        (tree / f"z{index:02d}").write_bytes(b"")
    monkeypatch.setattr(rootcopy, "TREE_MAX_MEMBERS", 100)
    listed = [0]  # names listed and still waiting
    peaks = []
    original = rootcopy.Reader._children

    class Taken(list):
        def pop(self, *arguments):
            listed[0] -= 1
            return super().pop(*arguments)

    def children(self, fd):
        names = Taken(original(self, fd))
        listed[0] += len(names)
        peaks.append(self.members + listed[0])
        return names

    monkeypatch.setattr(rootcopy.Reader, "_children", children)
    copier = held_copier(root)
    try:
        rc, out, err = run_inprocess(copier, "tree", "/sandbox/tree")
    finally:
        copier.close()
    assert peaks and max(peaks) <= 102, peaks
    assert rc == rootcopy.LIMIT_RC
    assert err.strip().splitlines()[-1] == "CHUTES-LIMIT entries"


@pytest.mark.asyncio
async def test_a_tree_past_its_budget_in_entries_is_refused_not_served_short(workload):
    """A directory of a few files and more than 65,536 entries that are not members (sockets):
    the walk stops at its budget and the read is refused ``payload_too_large`` naming the
    bound, never served without some of its files. The older code served it short."""
    import stat as stat_module

    data = workload.root / "sandbox" / "data"
    data.mkdir()
    for name in ("a.txt", "b.txt", "c.txt"):
        (data / name).write_bytes(b"file")
    directory = os.open(data, os.O_PATH | os.O_DIRECTORY)
    try:
        for index in range(operations_module.TAR_MAX_MEMBERS + 4):
            os.mknod(f"s{index:05d}", 0o600 | stat_module.S_IFSOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with pytest.raises(OperationFailed) as caught:
        await workload.request("tar_get", "/sandbox/data")
    assert caught.value.code == "payload_too_large"
    assert str(caught.value) == (
        f"the tree holds more than {operations_module.TAR_MAX_MEMBERS} entries"
    )

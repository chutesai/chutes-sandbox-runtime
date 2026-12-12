"""An empty directory's archive round trips: ``GET /tar`` of an empty directory gives an archive whose
only member is the ``.`` directory, and ``PUT /tar`` of exactly those bytes into an existing directory
completes with the member's mode applied, with no copier in a runc or gVisor slot (``podman cp``
refuses such an archive) and through the variant's own copier. A missing destination is
``file_not_found``; an archive with other members still goes to the copier. The last section holds
the cases of the content operator's spec not covered above: the round trip into another directory
with equal records (the spec's modes 0755 and 0700), an archive of no member, the variant onto a
file, and the repro against real podman (root and podman only). Function-based tests.
"""

from __future__ import annotations

import functools
import hashlib
import io
import os
import shutil
import subprocess
import tarfile

import pytest
from chutes_sandboxd import container_fs, proctree, upload
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import (
    EXEC_TAR_HELPER,
    CheckedUpload,
    OperationFailed,
)
from chutes_sandboxd.podman import Result

from .copier_fixtures import (
    Workload,
    archive,
    held_copier,
    put_owner,
    require_root,
    run_inprocess,
    workload_tree,
)
from .harness import FedProcess, Harness, records, tar_of
from .test_gvisor_files import HELPER, GvisorFilesHarness

MAIN_PID = 4321
# what podman cp answers for an archive whose only member is ``.`` (the round trip's failure)
PODMAN_CP_DOT_ONLY = (125, b"", b"Error: copier: put: no such file or directory\n")
# The member manifest of the empty /logs/artifacts archive the failing uploads carried (members 1)
OBSERVED_MANIFEST = "389fc13f728f4e1483e6deae0fa5f3d04abdc967dd905a0a15bb788d2aff2f7f"
# Directory names a caller may give: spaces, a leading "-", command substitutions, a newline, globs
HOSTILE_NAMES = (
    "a b",
    "-n",
    "$(touch injected)",
    "`touch injected`",
    "; touch injected",
    "x\ny",
    "*",
    "[ab]",
)


def _mode_script() -> str:
    script = getattr(operations_module, "EXEC_TAR_MODE_SCRIPT", None)
    assert script is not None, "no empty-directory mode script"
    return script


def _dot_only_mode(checked):
    rule = getattr(operations_module, "dot_only_mode", None)
    assert rule is not None, "no empty-directory rule"
    return rule(checked)


def _container(tmp_path, pid: int, cgroup: str):
    """A container root (``/work/empty``, 0700) and a /proc whose ``pid`` has that root and lives
    in ``cgroup``'s container leaf."""
    root = tmp_path / "ctr"
    (root / "work" / "empty").mkdir(parents=True)
    os.chmod(root / "work" / "empty", 0o700)
    proc = tmp_path / "proc"
    (proc / str(pid)).mkdir(parents=True)
    (proc / str(pid) / "cgroup").write_text(f"0::{cgroup}/libpod-abc\n")
    os.symlink(root, proc / str(pid) / "root")
    return root, proc


async def _empty_directory_archive(h, path: str) -> tuple[dict, bytes]:
    response, data, _seq = await h.daemon.tar_get(h.query(path), [])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        (member,) = tar.getmembers()
    assert member.name == "." and member.isdir()
    return response, data


def _put_answer(response: dict, data: bytes, get: dict) -> None:
    """The put's answer: the received archive and its manifest, the same as the read's."""
    assert response["archive"] == {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
    assert response["members"] == 1
    assert response["member_manifest_sha256"] == get["member_manifest_sha256"]


# the rule -----------------------------------------------------------------------------------------


def _checked(entries: list[dict]) -> CheckedUpload:
    return CheckedUpload(None, len(entries), upload.manifest_sha256(entries), 0)


def test_only_an_archive_of_the_dot_directory_alone_is_an_empty_directorys():
    dot = {"path": ".", "type": "dir", "mode": 0o2750, "size": 0}
    assert _dot_only_mode(_checked([dot])) == 0o2750
    assert _dot_only_mode(_checked([dict(dot, mode=0)])) == 0
    assert _dot_only_mode(_checked([dict(dot, mode=0o7777)])) == 0o7777
    # another directory, a file named ".", the dot with another member, or a sized dot: copied
    assert _dot_only_mode(_checked([dict(dot, path="./sub")])) is None
    assert _dot_only_mode(_checked([dict(dot, type="file", sha256="0" * 64)])) is None
    other = {
        "path": "./a",
        "type": "file",
        "mode": 0o644,
        "size": 0,
        "sha256": "0" * 64,
    }
    assert _dot_only_mode(_checked([dot, other])) is None
    assert _dot_only_mode(_checked([dict(dot, size=512)])) is None
    lying = CheckedUpload(None, 2, upload.manifest_sha256([dot]), 0)
    assert _dot_only_mode(lying) is None
    assert _dot_only_mode(CheckedUpload(None, 1, OBSERVED_MANIFEST, 0)) == 0o777


# a runc slot --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_runc_round_trip_of_an_empty_directory_sets_its_mode_with_no_copier(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = lambda _input: PODMAN_CP_DOT_ONLY
    cgroup = f"/chutes-sandboxes/{h.sandbox_id}"
    root, proc = _container(tmp_path, os.getpid(), cgroup)
    h.proctree.main_pid = os.getpid()
    calls = []

    def apply(main_pid, slot, directory, mode):
        calls.append((main_pid, slot, directory, mode))
        return container_fs.apply_directory_mode(
            main_pid, slot, directory, mode, proc_root=proc
        )

    h.operations.apply_mode = apply
    h.files["/work/empty"] = tar_of([("empty", "dir", b"", 0o1750)])
    get, data = await _empty_directory_archive(h, "/work/empty")
    response = await h.daemon.tar_put(h.query("/work/empty"), data)
    _put_answer(response, data, get)
    assert records(h)[-1]["data"]["status"] == "completed"
    assert os.stat(root / "work" / "empty").st_mode & 0o7777 == 0o1750
    assert calls == [(os.getpid(), cgroup, "/work/empty", 0o1750)]
    assert not h.uploads  # podman cp never ran


@pytest.mark.asyncio
async def test_an_empty_artifacts_directory_goes_from_one_sandbox_into_another(
    tmp_path,
):
    """The trials' failing upload: one sandbox's ``GET /tar /logs/artifacts`` of an empty
    directory (members 1, manifest ``OBSERVED_MANIFEST``: the ``.`` directory at 0777) put into
    another's ``/logs/artifacts``, which ``mkdir -p`` had just made (0755)."""
    source = Harness(tmp_path / "source")
    await source.begin()
    source.files["/logs/artifacts"] = tar_of([("artifacts", "dir", b"", 0o777)])
    get, data = await _empty_directory_archive(source, "/logs/artifacts")
    assert get["members"] == 1 and get["member_manifest_sha256"] == OBSERVED_MANIFEST
    h = Harness(tmp_path / "grader")
    await h.begin()
    h.podman_cp = lambda _input: PODMAN_CP_DOT_ONLY
    cgroup = f"/chutes-sandboxes/{h.sandbox_id}"
    root, proc = _container(tmp_path, os.getpid(), cgroup)
    (root / "logs" / "artifacts").mkdir(parents=True)
    os.chmod(root / "logs" / "artifacts", 0o755)
    h.proctree.main_pid = os.getpid()
    h.operations.apply_mode = functools.partial(
        container_fs.apply_directory_mode, proc_root=proc
    )
    response = await h.daemon.tar_put(h.query("/logs/artifacts"), data)
    _put_answer(response, data, get)
    assert os.stat(root / "logs" / "artifacts").st_mode & 0o7777 == 0o777
    assert not h.uploads


@pytest.mark.asyncio
async def test_a_runc_empty_directory_put_into_a_missing_directory_is_file_not_found(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = lambda _input: PODMAN_CP_DOT_ONLY
    cgroup = f"/chutes-sandboxes/{h.sandbox_id}"
    root, proc = _container(tmp_path, os.getpid(), cgroup)
    (root / "work" / "file").write_bytes(b"not a directory")
    h.proctree.main_pid = os.getpid()
    h.operations.apply_mode = functools.partial(
        container_fs.apply_directory_mode, proc_root=proc
    )
    data = tar_of([("./", "dir", b"", 0o755)])
    for path in ("/work/missing", "/work/file"):
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_put(h.query(path), data)
        assert caught.value.status == 404
        assert records(h)[-1]["data"] == {
            "status": "failed",
            "error_code": "file_not_found",
        }
    assert not (root / "work" / "missing").exists()
    assert (root / "work" / "file").read_bytes() == b"not a directory"
    assert not h.uploads  # podman cp never ran


@pytest.mark.asyncio
async def test_after_the_grade_handoff_the_graders_main_process_comes_from_its_inspect(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    assert h.proctree.main_pid is None  # none was read beside begin (the variant's)
    calls, inspected = [], []
    h.operations.apply_mode = lambda *arguments: calls.append(arguments) or "applied"
    real_run = h.podman.run

    async def run(*arguments, **options):
        if arguments[:2] == ("container", "inspect"):
            inspected.append(arguments)
            return Result(0, f"{MAIN_PID}\n".encode(), b"")
        return await real_run(*arguments, **options)

    h.podman.run = run
    data = tar_of([("./", "dir", b"", 0o750)])
    await h.daemon.tar_put(h.query("/work"), data)
    assert inspected == [
        ("container", "inspect", "--format", "{{.State.Pid}}", f"sbx-{h.sandbox_id}")
    ]
    assert calls == [(MAIN_PID, f"/chutes-sandboxes/{h.sandbox_id}", "/work", 0o750)]
    assert not h.uploads


@pytest.mark.asyncio
async def test_a_runc_archive_with_the_dot_and_other_members_still_goes_to_podman_cp(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    h.proctree.main_pid = MAIN_PID
    calls = []
    h.operations.apply_mode = lambda *arguments: calls.append(arguments) or "applied"
    data = tar_of([("./", "dir", b"", 0o750), ("./a.txt", "file", b"a", 0o644)])
    response = await h.daemon.tar_put(h.query("/work"), data)
    assert response["members"] == 2
    argv, uploaded = h.uploads[-1]
    assert argv[6:] == ["cp", "-", f"sbx-{h.sandbox_id}:/work"]
    assert data.startswith(uploaded)
    # a directory other than ".", alone, is copied too
    await h.daemon.tar_put(h.query("/work"), tar_of([("sub", "dir", b"", 0o750)]))
    assert len(h.uploads) == 2 and calls == []


def test_the_mode_is_set_inside_the_containers_root_only(tmp_path):
    cgroup = "/chutes-sandboxes/k1"
    root, proc = _container(tmp_path, os.getpid(), cgroup)
    outside = tmp_path / "host"
    outside.mkdir(mode=0o755)
    os.chmod(outside, 0o755)
    (root / "escape").symlink_to(outside)
    (root / "work" / "to-empty").symlink_to("/work/empty")
    apply = functools.partial(container_fs.apply_directory_mode, proc_root=proc)
    pid = os.getpid()
    # a link in the container resolves in the container's root (never the host's)
    assert apply(pid, cgroup, "/work/to-empty", 0o1711) == "applied"
    assert os.stat(root / "work" / "empty").st_mode & 0o7777 == 0o1711
    assert apply(pid, cgroup, "/escape", 0o700) == "absent"
    assert apply(pid, cgroup, "/../../host", 0o700) == "absent"
    assert os.stat(outside).st_mode & 0o7777 == 0o755
    # an unknown process, or one not in the container's cgroup, reaches nothing
    assert apply(None, cgroup, "/work/empty", 0o700) == "unreachable"
    assert apply(pid, "/chutes-sandboxes/k2", "/work/empty", 0o700) == "unreachable"
    assert os.stat(root / "work" / "empty").st_mode & 0o7777 == 0o1711


def test_a_td_process_in_another_leaf_of_the_slot_reaches_nothing(tmp_path):
    """A process whose root is the TD's own ``/``, in a leaf of the slot's cgroup that the cgroup
    check admits (podman's ``conmon``), is not the container: nothing is chmod'ed or removed.
    """
    cgroup = "/chutes-sandboxes/k1"
    pid = os.getpid()
    proc = tmp_path / "proc"
    (proc / str(pid)).mkdir(parents=True)
    (proc / str(pid) / "cgroup").write_text(f"0::{cgroup}/conmon\n")
    os.symlink("/", proc / str(pid) / "root")
    assert proctree.in_container_cgroup(pid, cgroup, proc)  # the leaf passes that check
    td = tmp_path / "td"
    (td / "dir").mkdir(parents=True)
    os.chmod(td / "dir", 0o755)
    # this process's file: host uid 0's when run as root, the copier's leftover owner
    (td / "put.bin").write_bytes(b"a TD file")
    assert (
        container_fs.apply_directory_mode(
            pid, cgroup, str(td / "dir"), 0o777, proc_root=proc
        )
        == "unreachable"
    )
    assert os.stat(td / "dir").st_mode & 0o7777 == 0o755
    assert (
        container_fs.remove_copier_leftover(
            pid, cgroup, str(td), "put.bin", proc_root=proc
        )
        == "unreachable"
    )
    assert (td / "put.bin").read_bytes() == b"a TD file"


# a gVisor slot ------------------------------------------------------------------------------------


class ModeHarness(GvisorFilesHarness):
    """The gVisor harness whose mode exec (``EXEC_TAR_MODE_SCRIPT``) answers ``mode_result``."""

    def __init__(self, tmp_path, **kwargs):
        super().__init__(tmp_path, **kwargs)
        self.modes: list = []
        self.mode_result = (0, b"", b"")

    async def spawn(self, *argv, stdin=None, **kwargs):
        rest = self.subcommand(list(argv))
        script = getattr(operations_module, "EXEC_TAR_MODE_SCRIPT", None)
        if script is not None and rest[:1] == ["exec"] and script in rest:
            self.spawned.append(list(argv))
            self.modes.append(rest)
            harness = self

            class Mode(FedProcess):
                def answer(self, input):
                    return harness.mode_result

            process = Mode(stdin)
            process.pid_root = self.new_root(process)
            return process
        return await super().spawn(*argv, stdin=stdin, **kwargs)


@pytest.mark.asyncio
async def test_a_gvisor_hostile_path_reaches_the_mode_script_as_one_argument(tmp_path):
    h = ModeHarness(tmp_path)
    await h.begin()
    path = "/work/" + "/".join(HOSTILE_NAMES)
    await h.daemon.tar_put(h.query(path), tar_of([("./", "dir", b"", 0o2750)]))
    (rest,) = h.modes
    assert rest == [
        "exec",
        "--user=0:0",
        f"sbx-{h.sandbox_id}",
        *HELPER,
        "sh",
        "-c",
        _mode_script(),
        path,
        "2750",
    ]
    assert not h.extracts


@pytest.mark.asyncio
async def test_a_failed_mode_change_is_file_not_found_whatever_its_message(tmp_path):
    """busybox's ``cd`` error quotes the caller's path; one that reads like a full disk is still
    ``file_not_found`` (a mode change writes nothing)."""
    h = ModeHarness(tmp_path)
    await h.begin()
    path = "/work/No space left on device"
    h.mode_result = (1, b"", f"sh: cd: can't cd to {path}: No such file\n".encode())
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query(path), tar_of([("./", "dir", b"", 0o755)]))
    assert caught.value.status == 404
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }
    assert len(h.modes) == 1 and not h.extracts


@pytest.mark.asyncio
async def test_a_gvisor_round_trip_of_an_empty_directory_runs_no_extract(tmp_path):
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    h.paths["/work/empty"] = ("tar", tar_of([("empty", "dir", b"", 0o1750)]))
    get, data = await _empty_directory_archive(h, "/work/empty")
    response = await h.daemon.tar_put(h.query("/work/empty"), data)
    _put_answer(response, data, get)
    assert not h.extracts and not h.uploads
    (rest,) = [
        h.subcommand(argv) for argv in h.spawned if _mode_script() in h.subcommand(argv)
    ]
    assert rest == [
        "exec",
        "--user=0:0",
        f"sbx-{h.sandbox_id}",
        *HELPER,
        "sh",
        "-c",
        _mode_script(),
        "/work/empty",
        "1750",
    ]


@pytest.mark.asyncio
async def test_a_gvisor_empty_directory_put_into_a_missing_directory_is_file_not_found(
    tmp_path,
):
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"rc": 1, "stderr": [b"sh: cd: can't cd to /nope\n"]})
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/nope"), tar_of([("./", "dir", b"", 0o755)]))
    assert caught.value.status == 404
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }
    assert not h.extracts


@pytest.mark.asyncio
async def test_a_gvisor_archive_with_the_dot_and_other_members_is_extracted(tmp_path):
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    data = tar_of([("./", "dir", b"", 0o750), ("./a.txt", "file", b"a", 0o644)])
    await h.daemon.tar_put(h.query("/work"), data)
    rest, fed = h.extracts[-1]
    assert rest[4:] == [*HELPER, "tar", "-x", "-o", "-f", "-", "-C", "/work"]
    assert data.startswith(fed)
    assert not any("chmod" in part for argv in h.spawned for part in h.subcommand(argv))


needs_tools = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("sh", "chmod")),
    reason="needs sh and coreutils' chmod",
)


@needs_tools
def test_the_mode_script_sets_the_directorys_mode_and_fails_a_missing_one(tmp_path):
    shim = tmp_path / "busybox"
    shim.write_text('#!/bin/sh\napplet="$1"; shift; exec "$applet" "$@"\n')
    shim.chmod(0o755)
    script = _mode_script().replace(EXEC_TAR_HELPER, str(shim))
    assert EXEC_TAR_HELPER not in script
    empty = tmp_path / "work" / "empty"
    empty.mkdir(parents=True)
    os.chmod(empty, 0o700)
    (tmp_path / "work" / "file").write_bytes(b"x")

    def run(directory, mode):
        return subprocess.run(
            ["sh", "-c", script, str(directory), mode],
            capture_output=True,
            timeout=30,
            cwd=str(tmp_path),
        )

    done = run(empty, "1750")
    assert done.returncode == 0, done.stderr
    assert os.stat(empty).st_mode & 0o7777 == 0o1750
    assert os.listdir(empty) == []
    for missing in (tmp_path / "work" / "nope", tmp_path / "work" / "file"):
        assert run(missing, "700").returncode != 0


@needs_tools
def test_the_mode_script_takes_a_hostile_path_as_one_directory(tmp_path):
    """Each hostile name is one directory that takes the mode: nothing is split, expanded, globbed
    or run, and no sibling changes."""
    shim = tmp_path / "shim" / "busybox"
    shim.parent.mkdir()
    shim.write_text('#!/bin/sh\napplet="$1"; shift; exec "$applet" "$@"\n')
    shim.chmod(0o755)
    script = _mode_script().replace(EXEC_TAR_HELPER, str(shim))
    work = tmp_path / "work"
    for name in ("a", "b", "s", *HOSTILE_NAMES):
        (work / name).mkdir(parents=True)
        os.chmod(work / name, 0o700)
    before = sorted(os.listdir(work))

    def run(directory, mode):
        return subprocess.run(
            ["sh", "-c", script, str(directory), mode],
            capture_output=True,
            timeout=30,
            cwd=str(work),
        )

    for name in HOSTILE_NAMES:
        done = run(work / name, "1750")
        assert done.returncode == 0, (name, done.stderr)
        assert os.stat(work / name).st_mode & 0o7777 == 0o1750, name
    # a leading "-" relative to the working directory is a name, not an option
    done = run("-n", "1751")
    assert done.returncode == 0, done.stderr
    assert os.stat(work / "-n").st_mode & 0o7777 == 0o1751
    for name in ("a", "b", "s"):
        assert os.stat(work / name).st_mode & 0o7777 == 0o700, name
    assert sorted(os.listdir(work)) == before
    assert not list(tmp_path.rglob("injected"))


# the OpenShell variant ----------------------------------------------------------------------------


@pytest.fixture
def workload(tmp_path):
    item = Workload(tmp_path)
    yield item
    item.close()


@pytest.mark.asyncio
async def test_a_variant_round_trip_of_an_empty_directory_sets_its_mode(workload):
    empty = workload.root / "sandbox" / "empty"
    empty.mkdir()
    os.chmod(empty, 0o1750)
    get = await workload.request("tar_get", "/sandbox/empty")
    data = workload.store.get_output(get["archive"]["sha256"])
    assert [member[0] for member in _members(data)] == ["."]
    os.chmod(empty, 0o700)
    response = await workload.request("tar_put", "/sandbox/empty", data)
    assert response["status"] == "completed"
    _put_answer(response, data, get)
    assert os.stat(empty).st_mode & 0o7777 == 0o1750
    assert os.listdir(empty) == []
    with pytest.raises(OperationFailed) as caught:
        await workload.request("tar_put", "/sandbox/missing", data)
    assert caught.value.code == "file_not_found"
    assert not (workload.root / "sandbox" / "missing").exists()


@pytest.mark.asyncio
async def test_a_variant_dot_member_beside_others_gives_the_destination_its_mode(
    workload,
):
    work = workload.root / "sandbox" / "work"
    os.chmod(work, 0o700)
    data = archive([("./", "dir", b"", 0o1751), ("./a.txt", "file", b"a", 0o644)])
    response = await workload.request("tar_put", "/sandbox/work", data)
    assert response["members"] == 2
    assert (work / "a.txt").read_bytes() == b"a"
    assert os.stat(work).st_mode & 0o7777 == 0o1751


def test_the_copier_gives_the_destination_the_dot_members_mode_and_keeps_its_owner(
    tmp_path,
):
    require_root("a destination owned by the workload's mapped user")
    root = workload_tree(tmp_path / "w")
    empty = root / "sandbox" / "empty"
    empty.mkdir()
    owner = put_owner()
    os.chown(empty, *owner)
    os.chmod(empty, 0o700)
    copier = held_copier(root)
    try:
        rc, _out, err = run_inprocess(
            copier,
            "put-tar",
            "/sandbox/empty",
            data=archive([("./", "dir", b"", 0o2750)]),
        )
    finally:
        copier.close()
    assert rc == 0, err
    info = os.stat(empty)
    assert info.st_mode & 0o7777 == 0o2750
    assert (info.st_uid, info.st_gid) == owner
    assert os.listdir(empty) == []


def _members(data: bytes) -> list:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        return [(member.name, member.type) for member in tar.getmembers()]


# the content spec's cases -------------------------------------------------------------------------


def _same_records(h, get_seq: int, put: dict, data: bytes) -> None:
    """The ``GET /tar`` outcome and the ``PUT /tar`` outcome carry the same archive sha256 and bytes,
    manifest and members (what J16 compares), the upload check's own manifest among them.
    """
    get_record = records(h)[get_seq]["data"]
    put_record = records(h)[put["records"]["outcome_seq"]]["data"]
    assert put_record["status"] == "completed"
    keys = ("archive", "member_manifest_sha256", "members")
    put_fields = {key: put_record[key] for key in keys}
    assert put_fields == {key: get_record[key] for key in keys}
    assert put_record["archive"] == {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
    memfd = operations_module.memfd_create("chutes-test-upload")
    with os.fdopen(memfd, "r+b") as target:
        entries, _end = upload.expand_and_check(data, target)
    assert put_record["member_manifest_sha256"] == upload.manifest_sha256(entries)
    assert put_record["members"] == len(entries) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", [0o755, 0o700], ids=["0755", "0700"])
async def test_a_runc_round_trip_into_another_directory_records_the_same_archive(
    tmp_path, mode
):
    """``GET /tar`` of the empty /d1 (as ``tar_get_sync`` writes it: PAX, gzip mtime 0, ``.``), then
    ``PUT /tar`` of exactly those bytes into the existing empty /d2: completed, /d2 takes the
    archived mode and stays empty, the two records carry the same archive, and podman cp never
    runs."""
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = lambda _input: PODMAN_CP_DOT_ONLY
    cgroup = f"/chutes-sandboxes/{h.sandbox_id}"
    root, proc = _container(tmp_path, os.getpid(), cgroup)
    (root / "d2").mkdir()
    os.chmod(root / "d2", 0o711)
    h.proctree.main_pid = os.getpid()
    apply = getattr(container_fs, "apply_directory_mode", None)
    if apply is not None:
        h.operations.apply_mode = functools.partial(apply, proc_root=proc)
    h.files["/d1"] = tar_of([("d1", "dir", b"", mode)])
    _get, data, get_seq = await h.daemon.tar_get(h.query("/d1"), [])
    put = await h.daemon.tar_put(h.query("/d2"), data)
    assert not h.uploads
    assert os.stat(root / "d2").st_mode & 0o7777 == mode
    assert os.listdir(root / "d2") == []
    _same_records(h, get_seq, put, data)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", [0o755, 0o700], ids=["0755", "0700"])
async def test_a_gvisor_round_trip_into_another_directory_records_the_same_archive(
    tmp_path, mode
):
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    h.paths["/d1"] = ("tar", tar_of([("d1", "dir", b"", mode)]))
    _get, data, get_seq = await h.daemon.tar_get(h.query("/d1"), [])
    put = await h.daemon.tar_put(h.query("/d2"), data)
    assert not h.extracts
    (rest,) = [
        h.subcommand(argv) for argv in h.spawned if _mode_script() in h.subcommand(argv)
    ]
    assert rest[-2:] == ["/d2", format(mode, "o")]
    _same_records(h, get_seq, put, data)


# An archive of no member: its two end blocks, or one zero block (the upload check accepts both).
NO_MEMBER = (bytes(2 * tarfile.BLOCKSIZE), bytes(tarfile.BLOCKSIZE))


@pytest.mark.asyncio
@pytest.mark.parametrize("body", NO_MEMBER, ids=["two-end-blocks", "one-zero-block"])
async def test_a_runc_archive_of_no_member_still_goes_to_podman_cp(tmp_path, body):
    """Unchanged by the empty-directory rule: podman cp gets it, its refusal is ``file_not_found``,
    and no mode is set."""
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = lambda _input: PODMAN_CP_DOT_ONLY
    calls = []
    h.operations.apply_mode = lambda *arguments: calls.append(arguments) or "applied"
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), body)
    assert caught.value.status == 404
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }
    ((argv, uploaded),) = h.uploads
    assert argv[6:] == ["cp", "-", f"sbx-{h.sandbox_id}:/work"]
    assert uploaded == body and calls == []


@pytest.mark.asyncio
async def test_a_gvisor_archive_of_no_member_is_still_extracted(tmp_path):
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    await h.daemon.tar_put(h.query("/work"), NO_MEMBER[0])
    ((rest, fed),) = h.extracts
    assert rest[4:] == [*HELPER, "tar", "-x", "-o", "-f", "-", "-C", "/work"]
    assert fed == NO_MEMBER[0]
    assert not any("chmod" in part for argv in h.spawned for part in h.subcommand(argv))


@pytest.mark.asyncio
async def test_a_variant_empty_directory_put_onto_a_file_is_file_not_found(workload):
    target = workload.root / "sandbox" / "work" / "file.txt"
    before = target.read_bytes(), os.stat(target).st_mode
    with pytest.raises(OperationFailed) as caught:
        await workload.request(
            "tar_put", "/sandbox/work/file.txt", archive([("./", "dir", b"", 0o700)])
        )
    assert caught.value.code == "file_not_found"
    assert (target.read_bytes(), os.stat(target).st_mode) == before


# The real-podman repro runs only as root, with podman and a local image (no pull) named by
# SANDBOXD_TEST_PODMAN_IMAGE that has ``sleep`` and ``mkdir`` (busybox, say); every podman call is
# bounded.
PODMAN_IMAGE = os.environ.get("SANDBOXD_TEST_PODMAN_IMAGE", "")
PODMAN_SECONDS = 120
REAL_PODMAN = os.geteuid() == 0 and shutil.which("podman") and PODMAN_IMAGE


def _podman(*arguments: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["podman", *arguments],
        input=data,
        capture_output=True,
        timeout=PODMAN_SECONDS,
    )


def _dot_only_owned_by(owner: int) -> bytes:
    """The ``.``-only archive, uncompressed (PAX, mode 0755), its one member owned by ``owner``."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo(".")
        info.type, info.mode = tarfile.DIRTYPE, 0o755
        info.uid = info.gid = owner
        tar.addfile(info)
    return buffer.getvalue()


@pytest.mark.skipif(
    not REAL_PODMAN,
    reason=(
        "not run: needs root, podman and a local image named by SANDBOXD_TEST_PODMAN_IMAGE "
        "(never pulled)"
    ),
)
def test_real_podman_cp_refuses_the_dot_only_archive_a_runc_get_wrote_before():
    """The spec's repro against real podman. A container with the isolated sandbox's id map
    (``0:200000:65536``) and two empty directories. The ``.``-only archive as a runc slot's
    ``GET /tar`` wrote it before its owners were listed as the container sees them (owner host
    200000, which the container's map does not hold): ``podman cp -`` into /d exits non-zero with
    podman's "cannot be mapped to a host ID", the failure sandboxd answered ``file_not_found``. The
    same archive owned by 0:0 (what the upload helper now writes) into /c exits 0: the owner is the
    cause, not the ``.`` member."""
    import uuid

    if _podman("image", "exists", PODMAN_IMAGE).returncode != 0:
        pytest.skip(
            f"not run: the image {PODMAN_IMAGE!r} is not present locally (never pulled)"
        )
    name = f"sbx-test-{uuid.uuid4().hex[:8]}"
    started = _podman(
        "run",
        "-d",
        "--pull=never",
        "--name",
        name,
        "--uidmap=0:200000:65536",
        "--gidmap=0:200000:65536",
        PODMAN_IMAGE,
        "sleep",
        str(PODMAN_SECONDS),
    )
    assert started.returncode == 0, started.stderr
    try:
        made = _podman("exec", name, "mkdir", "-p", "/d", "/c")
        assert made.returncode == 0, made.stderr
        refused = _podman("cp", "-", f"{name}:/d", data=_dot_only_owned_by(200000))
        assert refused.returncode != 0
        assert b"cannot be mapped to a host ID" in refused.stderr, refused.stderr
        control = _podman("cp", "-", f"{name}:/c", data=_dot_only_owned_by(0))
        assert control.returncode == 0, control.stderr
    finally:
        try:
            _podman("rm", "-f", "-t", "0", name)
        except subprocess.TimeoutExpired:
            pass

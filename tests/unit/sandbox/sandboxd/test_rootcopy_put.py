"""The OpenShell variant copier's puts: a file is written into an anonymous ``O_TMPFILE`` inode owned by
the workload's mapped ids, then linked and renamed into place (a refused or killed put leaves
nothing), archive members are walked without following links (an existing link on a member's path
refuses the put, ``link_in_path``) and never reach ``/.openshell``, a directory is never replaced by a
file or the reverse, and every put runs without ``CAP_SYS_RESOURCE``. Puts run the real helper; on
the older code the same puts run ``FollowingPodman``. Function-based tests."""

from __future__ import annotations

import asyncio
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import time

import pytest
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.operations import OperationFailed
from chutes_sandboxd.podman import HELPER_OOM_SCORE_ADJ, PUT_BOUNDING_DROP

from .copier_fixtures import (
    CANARY,
    HEAD,
    ROOT,
    Workload,
    archive,
    protected,
    put_owner,
    put_stream,
    refusal,
    require_root,
    run_inprocess,
    workload_tree,
)


@pytest.fixture
def workload(tmp_path):
    item = Workload(tmp_path)
    yield item
    item.close()


def _leftovers(directory) -> list:
    return sorted(
        name
        for name in os.listdir(directory)
        if name.startswith(operations_module.PUT_TEMPORARY_PREFIX)
    )


@pytest.mark.asyncio
async def test_a_file_put_lands_whole_with_its_mode_owner_and_time(workload):
    root = workload.root
    answer = await workload.request(
        "file_put", "/sandbox/work/new.bin", 0o640, b"n" * 5000
    )
    assert answer["status"] == "completed" and answer["size"] == 5000
    info = os.lstat(root / "sandbox" / "work" / "new.bin")
    assert (info.st_mode & 0o7777, info.st_mtime) == (0o640, 0)
    assert (root / "sandbox" / "work" / "new.bin").read_bytes() == b"n" * 5000
    if HEAD:
        assert (info.st_uid, info.st_gid) == put_owner()
    # a second put replaces the file (a new inode renamed over it)
    before = info.st_ino
    await workload.request("file_put", "/sandbox/work/new.bin", 0o600, b"second")
    info = os.lstat(root / "sandbox" / "work" / "new.bin")
    assert (root / "sandbox" / "work" / "new.bin").read_bytes() == b"second"
    assert info.st_mode & 0o7777 == 0o600
    if HEAD:
        assert info.st_ino != before
    assert _leftovers(root / "sandbox" / "work") == []


@pytest.mark.asyncio
async def test_a_file_put_through_a_link_lands_in_the_container_view(workload):
    """The destination directory resolves as the container sees it (a link into /sandbox)."""
    root = workload.root
    os.symlink("/sandbox/work", root / "tmp" / "to-work")
    await workload.request("file_put", "/tmp/to-work/via.txt", 0o644, b"via")
    assert (root / "sandbox" / "work" / "via.txt").read_bytes() == b"via"
    assert os.path.islink(root / "tmp" / "to-work")


@pytest.mark.asyncio
async def test_a_file_put_refuses_a_directory_and_a_missing_destination(workload):
    root = workload.root
    (root / "sandbox" / "work" / "dir").mkdir()
    (root / "sandbox" / "work" / "dir" / "keep").write_bytes(b"keep")
    with pytest.raises(OperationFailed) as caught:
        await workload.request("file_put", "/sandbox/work/dir", 0o644, b"x")
    assert caught.value.code == "file_not_found"
    assert (root / "sandbox" / "work" / "dir" / "keep").read_bytes() == b"keep"
    with pytest.raises(OperationFailed) as caught:
        await workload.request("file_put", "/sandbox/missing/x.txt", 0o644, b"x")
    assert caught.value.code == "file_not_found"
    assert not (root / "sandbox" / "missing").exists()
    assert _leftovers(root / "sandbox" / "work") == []


@pytest.mark.asyncio
async def test_a_tar_put_makes_directories_files_and_links_without_following_any(
    workload,
):
    root = workload.root
    os.chmod(root / "sandbox" / "work", 0o755)
    work_before = os.stat(root / "sandbox" / "work")
    body = archive(
        [
            ("./", "dir", b"", 0o700),
            ("work", "dir", b"", 0o700),
            ("pkg", "dir", b"", 0o750),
            ("pkg/sub/inner.txt", "file", b"inner", 0o600),
            ("pkg/top.txt", "file", b"top", 0o644),
            ("pkg/link", "symlink:sub/inner.txt", b"", 0o777),
            ("pkg/up", "symlink:../work", b"", 0o777),
            ("pkg/again.txt", "hardlink:pkg/top.txt", b"", 0o644),
        ]
    )
    answer = await workload.request("tar_put", "/sandbox", body)
    assert answer["status"] == "completed" and answer["members"] == 8
    pkg = root / "sandbox" / "pkg"
    assert (pkg / "sub" / "inner.txt").read_bytes() == b"inner"
    assert os.readlink(pkg / "link") == "sub/inner.txt"
    assert os.readlink(pkg / "up") == "../work"
    assert os.stat(pkg / "top.txt").st_ino == os.stat(pkg / "again.txt").st_ino
    assert os.stat(pkg).st_mode & 0o7777 == 0o750
    if HEAD:
        owner = put_owner()
        for path in (pkg, pkg / "sub", pkg / "top.txt", pkg / "sub" / "inner.txt"):
            info = os.lstat(path)
            assert (info.st_uid, info.st_gid) == owner, path
        info = os.lstat(pkg / "link")
        assert (info.st_uid, info.st_gid) == owner
    # an existing directory keeps its owner and mode
    work = os.stat(root / "sandbox" / "work")
    assert (work.st_mode, work.st_uid, work.st_gid) == (
        work_before.st_mode,
        work_before.st_uid,
        work_before.st_gid,
    )
    assert _leftovers(pkg) == []


@pytest.mark.asyncio
async def test_an_existing_link_on_a_member_path_refuses_the_put(workload):
    """A member whose path passes through a link already in the tree (even one pointing inside
    the tree) is refused ``link_in_path``: archive member paths are never followed."""
    root = workload.root
    os.symlink("/sandbox/work", root / "sandbox" / "linked")
    os.symlink("work", root / "sandbox" / "relative")
    os.symlink("/.openshell/channel/control", root / "sandbox" / "evil")
    os.symlink("../.openshell/channel/control", root / "sandbox" / "evil-relative")
    before = protected(root)
    for name in (
        "linked/x.txt",
        "relative/x.txt",
        "evil/x.txt",
        "evil-relative/x.txt",
        "evil",
    ):
        body = archive([(name, "file", b"through", 0o644)])
        if name == "evil":
            body = archive([("evil", "dir", b"", 0o755)])
        with pytest.raises(OperationFailed) as caught:
            await workload.request("tar_put", "/sandbox", body)
        assert caught.value.code == "invalid_request", name
        assert refusal(caught.value) == "link_in_path", name
    assert not (root / "sandbox" / "work" / "x.txt").exists()
    assert protected(root) == before


@pytest.mark.asyncio
async def test_a_tar_put_to_the_root_refuses_a_member_under_the_reserved_tree(workload):
    """``PUT /tar /`` with a member under ``.openshell/`` is refused ``reserved_path`` and writes
    nothing there; the members before it stay. The older code wrote it into the channel.
    """
    root = workload.root
    before = protected(root)
    body = archive(
        [
            ("first.txt", "file", b"first", 0o644),
            (".openshell/channel/control/planted", "file", b"planted", 0o644),
        ]
    )
    with pytest.raises(OperationFailed) as caught:
        await workload.request("tar_put", "/", body)
    assert caught.value.code == "invalid_request"
    assert refusal(caught.value) == "reserved_path"
    assert protected(root) == before
    assert (root / "first.txt").read_bytes() == b"first"
    body = archive([("./.openshell/bin/supervisor", "file", b"replaced", 0o755)])
    with pytest.raises(OperationFailed):
        await workload.request("tar_put", "/", body)
    assert protected(root) == before


@pytest.mark.asyncio
async def test_a_sparse_member_is_written_expanded(workload):
    """An old GNU sparse member is written as its expanded bytes (holes as zeros)."""
    data = b"x" * 512
    info = tarfile.TarInfo("sparse.bin")
    info.type = tarfile.GNUTYPE_SPARSE
    block = bytearray(info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape"))
    block[124:136] = b"%011o\0" % 512
    block[386 : 386 + 24] = b"%011o\0" % 4096 + b"%011o\0" % 512
    block[483:495] = b"%011o\0" % 8192
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    body = bytes(block) + data + bytes(1024)
    await workload.request("tar_put", "/sandbox", body)
    written = (workload.root / "sandbox" / "sparse.bin").read_bytes()
    assert written == bytes(4096) + data + bytes(8192 - 4096 - 512)


def test_a_put_never_shows_a_partial_file_while_it_writes(tmp_path):
    """While the copier writes a file's data the directory holds no new name: the data goes into
    an anonymous inode, linked only once whole."""
    if not HEAD:
        pytest.fail("the older code's copier writes under the file's name")
    from chutes_sandboxd import rootcopy

    workload = Workload(tmp_path)
    try:
        work = workload.root / "sandbox" / "work"
        before = sorted(os.listdir(work))
        seen = []
        original = rootcopy._step

        def watch(kind, detail):
            if kind == "data":
                seen.append(sorted(os.listdir(work)))

        rootcopy._step = watch
        try:
            body = os.urandom(3 * rootcopy.CHUNK + 5)
            rc, _out, err = run_inprocess(
                workload.copier,
                "put-file",
                "/sandbox/work/big.bin",
                data=put_stream("big.bin", 0o644, body),
            )
        finally:
            rootcopy._step = original
        assert rc == 0, err
        assert len(seen) >= 3 and all(names == before for names in seen)
        assert (work / "big.bin").read_bytes() == body
    finally:
        workload.close()


def _anonymous(pid: int) -> bool:
    """Whether the process holds an unnamed (``O_TMPFILE``) file open."""
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            if "(deleted)" in os.readlink(f"/proc/{pid}/fd/{fd}"):
                return True
        except OSError:
            continue
    return False


def test_a_killed_put_leaves_no_file(tmp_path):
    """A helper killed (SIGKILL) part way through a file's data leaves no name in the directory,
    neither the file's nor a temporary one."""
    workload = Workload(tmp_path)
    try:
        if not HEAD:
            pytest.fail("the older code's copier leaves its partial file")
        work = workload.root / "sandbox" / "work"
        before = sorted(os.listdir(work))
        lease = workload.copier.lease()
        try:
            argv = lease.argv("put-file", "/sandbox/work/killed.bin")
            process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                pass_fds=lease.pass_fds,
                env={"PATH": "/usr/bin:/bin"},
            )
            stream = put_stream("killed.bin", 0o644, b"k" * (8 << 20))
            process.stdin.write(stream[: 4 << 20])
            process.stdin.flush()
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not _anonymous(process.pid):
                time.sleep(0.01)
            # the helper has read past the header and holds the file's data unnamed
            assert _anonymous(process.pid)
            process.send_signal(signal.SIGKILL)
            process.wait(timeout=10)
        finally:
            lease.close()
        assert sorted(os.listdir(work)) == before
    finally:
        workload.close()


# the slot's disk and the capability (root) -----------------------------------------------------

_FULL = r"""
import json, os, subprocess, sys
root, out = sys.argv[1], sys.argv[2]
os.unshare(os.CLONE_NEWNS)
subprocess.run(["mount", "--make-rprivate", "/"], check=True)
os.makedirs(root + "/small", exist_ok=True)
subprocess.run(["mount", "-t", "tmpfs", "-o", "size=256k", "tmpfs", root + "/small"], check=True)
from chutes_sandboxd import variant
from chutes_sandboxd.operations import file_put_stream, _copy_failed
from chutes_sandboxd.podman import Result
uid = "0:200000:65536"
copier = variant.RootCopier((1000, 1000))
copier.adopt(os.pidfd_open(os.getpid()), os.open(root, os.O_PATH | os.O_DIRECTORY), uid, uid)
lease = copier.lease()
argv = lease.argv("put-file", "/small/big.bin")
stream = b"".join(bytes(p) for p in file_put_stream("big.bin", 0o644, b"z" * (1 << 20)))
result = subprocess.run(argv, input=stream, capture_output=True, pass_fds=lease.pass_fds, env={"PATH": "/usr/bin:/bin"})
code = _copy_failed("file_put", Result(result.returncode, result.stdout, result.stderr)).code
json.dump({"rc": result.returncode, "stderr": result.stderr.decode(), "code": code, "left": os.listdir(root + "/small")}, open(out, "w"))
"""


def test_a_put_past_the_disk_is_payload_too_large_and_leaves_nothing(tmp_path):
    """On a 256 KiB tmpfs a 1 MiB put fails with the kernel's text, which sandboxd maps to
    ``payload_too_large``; nothing is left in the directory."""
    require_root("mounting a small tmpfs in a private mount namespace")
    if not HEAD:
        pytest.fail("the older code's copier is podman cp")
    root = workload_tree(tmp_path)
    out = tmp_path / "full.json"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    result = subprocess.run(
        [sys.executable, "-c", _FULL, str(root), str(out)],
        capture_output=True,
        env=env,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    seen = json.loads(out.read_text())
    assert seen["rc"] == 1 and "No space left on device" in seen["stderr"]
    assert seen["code"] == "payload_too_large"
    assert seen["left"] == []


@pytest.mark.asyncio
async def test_every_copier_runs_without_the_capability_and_as_an_oom_floor(
    workload, monkeypatch
):
    """Each of the five operations starts its copier with a bounding set of the copier's five
    capabilities only (``copier_bounding_drop``: ``CAP_SYS_RESOURCE`` among the dropped, so the
    slot's quota holds every write), no new privileges, and at oom_score_adj -1000.
    """
    if not HEAD:
        pytest.fail("the older code runs podman cp")
    from chutes_sandboxd.podman import (
        CAP_SYS_RESOURCE,
        COPIER_CAPABILITIES,
        copier_bounding_drop,
    )

    seen = []
    spawn, popen = workload.podman.spawn_helper, workload.podman.popen_helper

    async def spawn_helper(argv, **options):
        seen.append(
            (
                "spawn",
                argv[6],
                options.get("bounding_drop"),
                options.get("oom_score_adj"),
                options.get("no_new_privs"),
            )
        )
        return await spawn(argv, **options)

    def popen_helper(argv, **options):
        seen.append(
            (
                "popen",
                argv[6],
                options.get("bounding_drop"),
                options.get("oom_score_adj"),
                options.get("no_new_privs"),
            )
        )
        return popen(argv, **options)

    monkeypatch.setattr(workload.podman, "spawn_helper", spawn_helper)
    monkeypatch.setattr(workload.podman, "popen_helper", popen_helper)
    await workload.request("stat", "/etc/hostname")
    await workload.request("file_get", "/etc/hostname")
    await workload.request("tar_get", "/etc")
    await workload.request("file_put", "/tmp/a.txt", 0o644, b"a")
    await workload.request("tar_put", "/tmp", archive([("b.txt", "file", b"b", 0o644)]))
    copiers = [
        item for item in seen if item[1] in ("one", "tree", "put-file", "put-tar")
    ]
    assert [item[1] for item in copiers] == [
        "one",
        "one",
        "tree",
        "put-file",
        "put-tar",
    ]
    drop = copier_bounding_drop()
    assert {(item[2], item[3], item[4]) for item in copiers} == {
        (drop, HELPER_OOM_SCORE_ADJ, True)
    }
    assert set(PUT_BOUNDING_DROP) <= set(drop) and CAP_SYS_RESOURCE in drop
    assert not set(COPIER_CAPABILITIES) & set(drop)


_CAPS = r"""
import asyncio, json, os, sys
root, out = sys.argv[1], sys.argv[2]
from chutes_sandboxd import variant
from chutes_sandboxd.operations import file_put_stream
from pathlib import Path
from chutes_sandboxd.podman import HELPER_OOM_SCORE_ADJ, Podman, copier_bounding_drop
cgroup = Path(root).parent / "cgroup"
(cgroup / "chutes-sandboxes" / "caps" / "helpers").mkdir(parents=True, exist_ok=True)
podman = Podman("caps", "tmpfs", run_root=Path(root).parent / "run", cgroup_root=cgroup)
uid = "0:200000:65536"
copier = variant.RootCopier((1000, 1000))
copier.adopt(os.pidfd_open(os.getpid()), os.open(root, os.O_PATH | os.O_DIRECTORY), uid, uid)

async def main():
    lease = copier.lease()
    process = await podman.spawn_helper(lease.argv("put-file", "/tmp/c.bin"), pass_fds=lease.pass_fds,
                                        bounding_drop=copier_bounding_drop(), oom_score_adj=HELPER_OOM_SCORE_ADJ,
                                        no_new_privs=True)
    await asyncio.sleep(0.5)
    status = open(f"/proc/{process.pid}/status").read()
    score = open(f"/proc/{process.pid}/oom_score_adj").read().strip()
    fields = dict(line.split(":\t", 1) for line in status.splitlines() if line.startswith(("Cap", "NoNewPrivs")))
    process.stdin.write(b"".join(bytes(p) for p in file_put_stream("c.bin", 0o644, b"c")))
    process.stdin.close()
    await process.wait()
    json.dump({"caps": {k: v.strip() for k, v in fields.items()}, "score": score, "rc": process.returncode}, open(out, "w"))

asyncio.run(main())
"""


def test_the_running_copier_lacks_the_capability_in_its_bounding_set(tmp_path):
    """The copier's own ``/proc/<pid>/status`` while it runs: its bounding and effective sets
    hold exactly ``CAP_CHOWN``, ``CAP_DAC_OVERRIDE``, ``CAP_DAC_READ_SEARCH``, ``CAP_FOWNER`` and
    ``CAP_FSETID`` (no ``CAP_SYS_RESOURCE``), no new privileges, oom_score_adj -1000; the put
    still lands."""
    require_root("reading a root helper's dropped bounding set")
    if not HEAD:
        pytest.fail("the older code runs podman cp")
    root = workload_tree(tmp_path)
    out = tmp_path / "caps.json"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    result = subprocess.run(
        [sys.executable, "-c", _CAPS, str(root), str(out)],
        capture_output=True,
        env=env,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    seen = json.loads(out.read_text())
    five = 0b11111  # CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID
    assert int(seen["caps"]["CapBnd"], 16) == five
    assert int(seen["caps"]["CapEff"], 16) == five
    assert int(seen["caps"]["CapPrm"], 16) == five
    assert seen["caps"]["NoNewPrivs"].strip() == "1"
    assert seen["score"] == "-1000" and seen["rc"] == 0
    assert (root / "tmp" / "c.bin").read_bytes() == b"c"
    assert (
        root / ".openshell" / "channel" / "control" / "canary"
    ).read_bytes() == CANARY


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["tar-member", "link-after-check"])
async def test_sandboxd_answers_a_copy_time_refusal_with_its_reason(
    tmp_path, monkeypatch, case
):
    """Through sandboxd's routes, a refusal the copier makes while it copies: ``PUT /tar /`` with
    a member under ``.openshell/`` (the request's path passes its check), and a link to the
    reserved tree the workload makes right after the request's check. Each answers 400
    ``invalid_request`` with ``details.reason`` (the HTTP body carries it); the recorded outcome
    keeps its schema, ``{status, error_code}``, the reason held only in the operation's entry; the
    reserved tree is untouched."""
    from chutes_sandboxd.app import ApiError, _error

    from .harness import Harness

    workload = Workload(tmp_path / "w")
    try:
        h = Harness(tmp_path / "h")
        if HEAD:
            h.operations.retarget(workload.podman, "workload", copier=workload.copier)
        else:
            h.operations.retarget(workload.podman, "workload")
        await h.begin()
        before = protected(workload.root)
        original = h.daemon._query_op

        def query_op(op, query):
            request_id, caller, path = original(op, query)
            workload.check(path)  # the variant's request-time check: it passes
            if case == "link-after-check":
                os.symlink(
                    "/.openshell/channel/control", workload.root / "tmp" / "late"
                )
            return request_id, caller, path

        monkeypatch.setattr(h.daemon, "_query_op", query_op)
        if case == "tar-member":
            op = "tar_put"
            body = archive(
                [(".openshell/channel/control/planted", "file", b"p", 0o644)]
            )
            call = h.daemon.tar_put(h.query("/"), body)
        else:
            op = "file_get"
            call = h.daemon.file_get(h.query("/tmp/late/canary"))
        with pytest.raises(ApiError) as caught:
            await call
        assert (caught.value.status, caught.value.code) == (400, "invalid_request")
        assert getattr(caught.value, "details", None) == {"reason": "reserved_path"}
        answer = json.loads(_error(caught.value).body)
        assert answer["error_code"] == "invalid_request"
        assert answer.get("details") == {"reason": "reserved_path"}
        outcome = [
            entry["record"]["data"]
            for entry in h.daemon.sequencer.entries
            if entry["record"]["op"] == op and entry["record"]["stage"] == "outcome"
        ][-1]
        assert outcome == {"status": "failed", "error_code": "invalid_request"}
        held = [
            entry.extra
            for entry in h.daemon.entries.values()
            if "reason" in entry.extra
        ]
        assert held == [{"reason": "reserved_path"}]
        assert protected(workload.root) == before
        h.check()  # the chain, the refusal's outcome included, verifies
    finally:
        workload.close()


# hard-link members ------------------------------------------------------------------------------


def _names_of(root, inode: int) -> list:
    """Every name of ``inode`` in the tree (not following links)."""
    found = []
    for top, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(top, name)
            if os.lstat(path).st_ino == inode:
                found.append(os.path.relpath(path, root))
    return sorted(found)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "source", [".openshell/bin/supervisor", "./.openshell/bin/supervisor"]
)
async def test_a_hard_link_member_never_names_a_file_of_the_reserved_tree(
    workload, source
):
    """``PUT /tar /`` with a hard-link member whose source passes through ``.openshell/`` is
    refused ``reserved_path``: the reserved file gets no second name in the workload's tree. The
    older code linked it."""
    root = workload.root
    supervisor = root / ".openshell" / "bin" / "supervisor"
    before = protected(root)
    body = archive([("tmp/hl", "hardlink:" + source, b"", 0o644)])
    with pytest.raises(OperationFailed) as caught:
        await workload.request("tar_put", "/", body)
    assert caught.value.code == "invalid_request"
    assert refusal(caught.value) == "reserved_path"
    assert os.stat(supervisor).st_nlink == 1
    assert _names_of(root, os.stat(supervisor).st_ino) == [".openshell/bin/supervisor"]
    assert not (root / "tmp" / "hl").exists()
    assert protected(root) == before


@pytest.mark.asyncio
async def test_a_hard_link_members_source_through_a_link_is_refused(workload):
    """A hard-link member's source path through an existing link of the tree is refused
    ``link_in_path`` (never followed), even when the link points inside the tree."""
    root = workload.root
    os.symlink("/etc", root / "tmp" / "lnk")
    os.symlink("../.openshell/bin", root / "tmp" / "evil")
    before = protected(root)
    for source in ("tmp/lnk/hostname", "tmp/evil/supervisor"):
        body = archive([("tmp/hl", "hardlink:" + source, b"", 0o644)])
        with pytest.raises(OperationFailed) as caught:
            await workload.request("tar_put", "/", body)
        assert caught.value.code == "invalid_request", source
        assert refusal(caught.value) == "link_in_path", source
        assert not (root / "tmp" / "hl").exists(), source
    assert os.stat(root / "etc" / "hostname").st_nlink == 1
    assert protected(root) == before


_PROC_HARD_LINK = r"""
import io, json, os, subprocess, sys, tarfile
root, out = sys.argv[1], sys.argv[2]
os.unshare(os.CLONE_NEWNS)
subprocess.run(["mount", "--make-rprivate", "/"], check=True)
os.makedirs(root + "/proc", exist_ok=True)
subprocess.run(["mount", "-t", "proc", "proc", root + "/proc"], check=True)
from chutes_sandboxd import rootcopy, variant
uid = "0:200000:65536"
copier = variant.RootCopier((1000, 1000))
copier.adopt(os.pidfd_open(os.getpid()), os.open(root, os.O_PATH | os.O_DIRECTORY), uid, uid)
buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
    info = tarfile.TarInfo("tmp/hl")
    info.type = tarfile.LNKTYPE
    info.linkname = "proc/self/status"
    tar.addfile(info)
memfd = os.memfd_create("t")
os.write(memfd, buffer.getvalue())
lease = copier.lease()
argv = lease.argv("put-tar", "/", input_fd=memfd)
err = io.StringIO()
rc = rootcopy.main(argv[6:], stdout=io.BytesIO(), stderr=err)
json.dump({"rc": rc, "stderr": err.getvalue(), "made": os.path.exists(root + "/tmp/hl")}, open(out, "w"))
"""


def test_a_hard_link_members_source_on_another_file_system_is_refused(tmp_path):
    """With procfs mounted at the tree's /proc, a hard-link member whose source is under it is
    refused ``not_workload_files`` (its source walk checks every component's file system).
    """
    require_root("mounting procfs in a private mount namespace")
    if not HEAD:
        pytest.fail("the older code links through podman cp")
    root = workload_tree(tmp_path)
    out = tmp_path / "proc-link.json"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    result = subprocess.run(
        [sys.executable, "-c", _PROC_HARD_LINK, str(root), str(out)],
        capture_output=True,
        env=env,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    seen = json.loads(out.read_text())
    assert seen["rc"] == 4 and "CHUTES-REFUSED not_workload_files" in seen["stderr"]
    assert seen["made"] is False


# names the workload moves in the middle of a put ----------------------------------------------


def test_a_link_members_temporary_name_replaced_meanwhile_is_not_given_away(tmp_path):
    """A file the workload moves onto a link member's temporary name right after the copier
    made it is neither given the workload's ids nor renamed onto the member: the copier opens
    the temporary again without following it and requires its own link there."""
    if not HEAD:
        pytest.fail("the older code has no copier of its own")
    from chutes_sandboxd import rootcopy

    workload = Workload(tmp_path)
    try:
        root = workload.root
        foreign = root / "tmp" / "foreign"
        foreign.write_bytes(b"not the workload's")
        os.chmod(foreign, 0o600)
        before = os.lstat(foreign)
        original = rootcopy._step

        def move_in(kind, detail):
            if kind == "symlinked":
                os.rename(foreign, root / "tmp" / os.fsdecode(detail))

        rootcopy._step = move_in
        try:
            body = archive([("tmp/link", "symlink:../etc/hostname", b"", 0o777)])
            rc, _out, err = run_inprocess(workload.copier, "put-tar", "/", data=body)
        finally:
            rootcopy._step = original
        assert rc == 1 and "replaced" in err
        assert not os.path.lexists(root / "tmp" / "link")
        moved = [
            name
            for name in os.listdir(root / "tmp")
            if name.startswith(operations_module.PUT_TEMPORARY_PREFIX)
        ]
        assert len(moved) == 1
        after = os.lstat(root / "tmp" / moved[0])
        assert (after.st_ino, after.st_uid, after.st_gid, after.st_mode) == (
            before.st_ino,
            before.st_uid,
            before.st_gid,
            before.st_mode,
        )
    finally:
        workload.close()


@pytest.mark.parametrize("shape", ["open", "not-empty", "workload-owned"])
def test_a_directory_moved_onto_a_just_made_name_keeps_its_owner_and_mode(
    tmp_path, shape
):
    """A directory the workload moves onto a name the copier has just made (before it opens it
    again) is taken as an existing one: no owner and no mode are given to it, whether it is
    open (0755), not empty, or empty and 0700 but the workload's own (root only)."""
    if not HEAD:
        pytest.fail("the older code has no copier of its own")
    from chutes_sandboxd import rootcopy

    workload = Workload(tmp_path)
    try:
        root = workload.root
        other = root / "tmp" / "other"
        other.mkdir()
        if shape == "open":
            os.chmod(other, 0o755)
        elif shape == "not-empty":
            os.chmod(other, 0o700)
            (other / "inside").write_bytes(b"")
        else:
            require_root("giving the moved directory the workload's ids")
            os.chmod(other, 0o700)
            os.chown(other, *put_owner())
        before = os.lstat(other)
        original = rootcopy._step

        def move_in(kind, detail):
            if kind == "made" and detail == b"made":
                os.rename(other, root / "tmp" / "made")

        rootcopy._step = move_in
        try:
            body = archive([("tmp/made", "dir", b"", 0o777)])
            rc, _out, err = run_inprocess(workload.copier, "put-tar", "/", data=body)
        finally:
            rootcopy._step = original
        assert rc == 0, err
        after = os.lstat(root / "tmp" / "made")
        assert (after.st_ino, after.st_uid, after.st_gid, after.st_mode) == (
            before.st_ino,
            before.st_uid,
            before.st_gid,
            before.st_mode,
        )
    finally:
        workload.close()


# a kill between a put's steps -------------------------------------------------------------------

_KILLED_AT = r"""
import io, os, signal, sys
event, name = sys.argv[1], os.fsencode(sys.argv[2])
from chutes_sandboxd import rootcopy

def hook(kind, detail):
    if kind == event and (detail == name or detail.startswith(b".chutes-put-")):
        os.kill(os.getpid(), signal.SIGKILL)

rootcopy._step = hook
sys.exit(rootcopy.main(sys.argv[3:]))
"""


@pytest.mark.parametrize(
    ("event", "existing", "left"),
    [
        ("link", False, "nothing"),
        ("linked", False, "whole"),
        ("link", True, "old"),
        ("rename", True, "old+temporary"),
    ],
)
def test_a_put_killed_between_its_steps_leaves_no_partial_file(
    tmp_path, event, existing, left
):
    """A copier killed at each step after its data is written: before the link nothing is
    named; a new name is linked straight to the whole file, so a kill after it leaves that file;
    a put that replaces a file and is killed between its link and its rename leaves the old file
    and the whole new one under its temporary name. Never a partial file."""
    if not HEAD:
        pytest.fail("the older code's copier writes under the file's name")
    workload = Workload(tmp_path)
    try:
        work = workload.root / "sandbox" / "work"
        if existing:
            (work / "k.bin").write_bytes(b"old")
        body = os.urandom(300_000)
        lease = workload.copier.lease()
        try:
            argv = lease.argv("put-file", "/sandbox/work/k.bin")
            env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": os.pathsep.join(sys.path)}
            result = subprocess.run(
                [sys.executable, "-c", _KILLED_AT, event, "k.bin", *argv[6:]],
                input=put_stream("k.bin", 0o644, body),
                capture_output=True,
                pass_fds=lease.pass_fds,
                env=env,
                timeout=60,
            )
        finally:
            lease.close()
        assert result.returncode == -signal.SIGKILL, result.stderr.decode()[-500:]
        temporaries = [
            name
            for name in os.listdir(work)
            if name.startswith(operations_module.PUT_TEMPORARY_PREFIX)
        ]
        named = (work / "k.bin").read_bytes() if (work / "k.bin").exists() else None
        if left == "nothing":
            assert named is None and temporaries == []
        elif left == "whole":
            assert named == body and temporaries == []
        elif left == "old":
            assert named == b"old" and temporaries == []
        else:
            assert named == b"old" and len(temporaries) == 1
            assert (work / temporaries[0]).read_bytes() == body
    finally:
        workload.close()


# the overlay rootfs (root) ----------------------------------------------------------------------

_OVERLAY = r"""
import io, json, os, subprocess, sys, tarfile
root, base, out = sys.argv[1], sys.argv[2], sys.argv[3]
os.unshare(os.CLONE_NEWNS)
subprocess.run(["mount", "--make-rprivate", "/"], check=True)
for name in ("lower", "upper", "work"):
    os.makedirs(os.path.join(base, name), exist_ok=True)
open(os.path.join(base, "lower", "image.txt"), "w").write("from the image")
target = root + "/var/ovl"
os.makedirs(target, exist_ok=True)
options = f"lowerdir={base}/lower,upperdir={base}/upper,workdir={base}/work"
subprocess.run(["mount", "-t", "overlay", "overlay", "-o", options, target], check=True)
from chutes_sandboxd import rootcopy, variant
from chutes_sandboxd.operations import file_put_stream
uid = "0:200000:65536"
copier = variant.RootCopier((1000, 1000))
copier.adopt(os.pidfd_open(os.getpid()), os.open(root, os.O_PATH | os.O_DIRECTORY), uid, uid)
results = {"release": os.uname().release}
lease = copier.lease()
stream = b"".join(bytes(p) for p in file_put_stream("new.txt", 0o640, b"put onto overlay"))
err = io.StringIO()
results["file_rc"] = rootcopy.main(lease.argv("put-file", "/var/ovl/new.txt")[6:], stdin=io.BytesIO(stream), stdout=io.BytesIO(), stderr=err)
results["file_err"] = err.getvalue()
buffer = io.BytesIO()
with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
    for name, data in (("d/a.txt", b"a"), ("image.txt", b"replaced")):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
memfd = os.memfd_create("t")
os.write(memfd, buffer.getvalue())
err = io.StringIO()
results["tar_rc"] = rootcopy.main(lease.argv("put-tar", "/var/ovl", input_fd=memfd)[6:], stdout=io.BytesIO(), stderr=err)
results["tar_err"] = err.getvalue()
def read(path):
    try:
        st = os.stat(target + path)
        return [open(target + path, "rb").read().decode(), st.st_uid, st.st_mode & 0o7777]
    except OSError as exc:
        return str(exc)
results["new"] = read("/new.txt")
results["a"] = read("/d/a.txt")
results["image"] = read("/image.txt")
results["left"] = sorted(n for n in os.listdir(target) if n.startswith(".chutes-put-"))
json.dump(results, open(out, "w"))
"""


def test_puts_onto_an_overlay_rootfs_land_whole(tmp_path):
    """The workload's rootfs is overlayfs: a file put and an archive put onto an overlay mount
    land whole with the workload's ids (the copier's O_TMPFILE inode in an overlay directory).
    A kernel that refuses O_TMPFILE on overlayfs (both puts EOPNOTSUPP) is named in the skip;
    on the guest kernel the puts land."""
    require_root("mounting an overlay in a private mount namespace")
    if not HEAD:
        pytest.fail("the older code's copier is podman cp")
    root = workload_tree(tmp_path / "w")
    out = tmp_path / "overlay.json"
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "PYTHONPATH": os.pathsep.join(sys.path),
    }
    result = subprocess.run(
        [sys.executable, "-c", _OVERLAY, str(root), str(tmp_path / "ovl"), str(out)],
        capture_output=True,
        env=env,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr.decode()[-2000:]
    seen = json.loads(out.read_text())
    refused = "Operation not supported"
    if refused in seen["file_err"] and refused in seen["tar_err"]:
        # A kernel feature, not tooling: never a failure under CHUTES_REQUIRE_TOOLING.
        pytest.skip(
            f"kernel {seen['release']} refuses O_TMPFILE on overlayfs (EOPNOTSUPP)"
        )
    assert seen["file_rc"] == 0 and seen["tar_rc"] == 0, seen
    assert seen["new"] == ["put onto overlay", 201000, 0o640]
    assert seen["a"][:2] == ["a", 201000]
    assert seen["image"][0] == "replaced"
    assert seen["left"] == []

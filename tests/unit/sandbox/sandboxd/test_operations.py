"""The operations through podman (fake podman; the real-podman cases need root)."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import tarfile

import pytest
from chutes_sandboxd import store as store_module
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import memfd_create
from chutes_sandboxd.upload import InvalidRequest, expand_and_check

from .harness import PODMAN_CP_CLOSED_PIPE, Harness, podman_cp_model, records, tar_of


def check_upload_members(archive: bytes, **bounds):
    """The upload helper's expansion and check, in process, against a memfd as ``upload.main`` uses
    (a real descriptor): the plain tar and the manifest."""
    with os.fdopen(memfd_create("chutes-test-upload"), "r+b") as target:
        entries, _end = expand_and_check(archive, target, **bounds)
        target.seek(0)
        return target.read(), entries


async def _until(predicate, rounds=200):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


def _tail(argv):
    return argv[argv.index(next(a for a in argv if a.startswith("sbx-"))) + 1 :]


@pytest.mark.asyncio
async def test_exec_argv_with_quotes_and_newlines_is_passed_unchanged(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    argv = ["bash", "-c", "printf '%s\\n' \"$X\" 'a b'\necho \"two\"", "--privileged"]
    await h.daemon.exec(
        h.exec_body(
            "q",
            argv=argv,
            user="1000",
            cwd="/work",
            env={"X": "1\n2", "A": "z"},
            wait_seconds=5,
        )
    )
    spawned = next(call for call in h.spawned if h.subcommand(call)[:1] == ["exec"])
    # A runc exec carries its own token as podman's global runtime flag, before exec
    assert re.fullmatch(r"--runtime-flag=chutes-exec=[0-9a-f]{32}", spawned[6])
    assert spawned[7:] == [
        "exec",
        "--user=1000",
        "--workdir=/work",
        "--env=A=z",
        "--env=X=1\n2",
        f"sbx-{h.sandbox_id}",
        *argv,
    ]
    accept = records(h)[3]
    assert accept["data"]["argv"] == argv
    assert accept["data"]["env_names"] == ["A", "X"]


@pytest.mark.asyncio
async def test_exec_records_and_digests_cover_the_served_bytes(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    out, err = b"stdout bytes\x00\xff", b"stderr\n"
    h.exec_scripts.append({"stdout": [out[:5], out[5:]], "stderr": [err], "rc": 0})
    status, view = await h.daemon.exec(h.exec_body("d", wait_seconds=5))
    outcome = records(h)[view["records"]["outcome_seq"]]["data"]
    assert outcome["stdout"] == {
        "sha256": hashlib.sha256(out).hexdigest(),
        "bytes": len(out),
        "total_bytes": len(out),
        "truncated": False,
    }
    assert h.daemon.store.get_output(outcome["stdout"]["sha256"]) == out
    assert h.daemon.store.get_output(outcome["stderr"]["sha256"]) == err
    assert outcome["work_events"] == {"oom_kill": 0, "pids_max": 0, "enospc": 0}


@pytest.mark.asyncio
async def test_the_output_cap_kills_the_exec(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "STORED_STREAM_BYTES", 10)
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"stdout": [b"0123456789abcdef"], "hang": True})
    status, view = await h.daemon.exec(h.exec_body("cap", wait_seconds=5))
    assert status == 200
    assert view["output_limit_exceeded"] is True and view["signal"] == 9
    assert view["stdout"]["bytes"] == 10 and view["stdout"]["total_bytes"] == 16
    assert view["stdout"]["truncated"] is True
    assert h.killed and h.processes[-1].killed


@pytest.mark.asyncio
async def test_the_timeout_kills_the_exec_tree(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("t", timeout_seconds=5))
    await _until(lambda: h.processes)
    for _ in range(10):
        await asyncio.sleep(0)
    h.exec_clock.advance(5)
    status, view = await h.daemon.exec_view(h.daemon.execs["t"], 5)
    assert view["status"] == "timed_out" and view["timed_out"] is True
    assert h.killed == [h.processes[-1].pid_root]


@pytest.mark.parametrize(
    "entries",
    [
        [("../escape", "file", b"x", 0o644)],
        [("/etc/passwd", "file", b"x", 0o644)],
        [("a/../../b", "file", b"x", 0o644)],
        [("link", "symlink:/etc/passwd", b"", 0o777)],
        [("d/link", "symlink:../../etc", b"", 0o777)],
    ],
)
def test_upload_traversal_absolute_and_escaping_links_are_refused(entries):
    with pytest.raises(InvalidRequest):
        check_upload_members(tar_of(entries))


def test_upload_devices_and_fifos_are_refused():
    for kind in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo("dev")
            info.type = kind
            tar.addfile(info)
        with pytest.raises(InvalidRequest):
            check_upload_members(buffer.getvalue())


def test_a_safe_upload_and_gzip_are_accepted():
    archive = tar_of(
        [
            ("dir", "dir", b"", 0o755),
            ("dir/a", "file", b"a", 0o644),
            ("dir/l", "symlink:a", b"", 0o777),
        ]
    )
    plain, entries = check_upload_members(gzip.compress(archive))
    assert plain == archive
    assert [entry["path"] for entry in entries] == ["./dir", "./dir/a", "./dir/l"]


@pytest.mark.asyncio
async def test_tar_put_records_the_received_archive_and_refusals_write_nothing(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    body = gzip.compress(tar_of([("a.txt", "file", b"hi", 0o644)]))
    response = await h.daemon.tar_put(h.query("/work"), body)
    assert response["archive"] == {
        "sha256": hashlib.sha256(body).hexdigest(),
        "bytes": len(body),
    }
    assert response["archive"]["sha256"] != response["member_manifest_sha256"]
    argv, uploaded = h.uploads[-1]
    assert argv[6:] == ["cp", "-", f"sbx-{h.sandbox_id}:/work"]
    plain = gzip.decompress(body)
    # the plain tar up to its two end blocks; tarfile's record padding stays out
    assert uploaded == plain[:2048] and plain[2048:] == bytes(len(plain) - 2048)
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(
            h.query("/work"), tar_of([("../x", "file", b"x", 0o644)])
        )
    assert caught.value.status == 400 and len(records(h)) == count


@pytest.mark.asyncio
async def test_tar_get_serves_exactly_the_recorded_archive(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/work"] = tar_of(
        [
            ("work", "dir", b"", 0o755),
            ("work/a.txt", "file", b"alpha", 0o644),
            ("work/.git", "dir", b"", 0o755),
            ("work/.git/HEAD", "file", b"ref", 0o644),
            ("work/sub", "dir", b"", 0o755),
            ("work/sub/b.pyc", "file", b"b", 0o644),
        ]
    )
    response, data, seq = await h.daemon.tar_get(h.query("/work"), [".git", "*.pyc"])
    assert response["archive"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert response["archive"]["bytes"] == len(data)
    assert response["archive"]["sha256"] != response["member_manifest_sha256"]
    assert records(h)[seq]["data"]["archive"] == response["archive"]
    assert data[4:8] == b"\x00\x00\x00\x00"  # gzip header mtime 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        names = tar.getnames()
    assert names == [".", "./a.txt", "./sub"]
    assert response["members"] == 3
    assert h.daemon.store.get_output(response["archive"]["sha256"]) == data


@pytest.mark.asyncio
async def test_an_over_cap_tar_get_is_payload_too_large(tmp_path, monkeypatch):
    import chutes_sandboxd.operations as operations

    monkeypatch.setattr(operations, "READ_CAP_BYTES", 2048)
    h = Harness(tmp_path)
    await h.begin()
    h.files["/w"] = tar_of(
        [("w", "dir", b"", 0o755), ("w/r", "file", os.urandom(64 * 1024), 0o644)]
    )
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/w"), [])
    assert caught.value.status == 413
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "payload_too_large",
    }


@pytest.mark.asyncio
async def test_stat_reads_only_the_first_header_of_a_large_tree(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    entries = [("big", "dir", b"", 0o755)] + [
        (f"big/f{index}", "file", b"x" * 4096, 0o644) for index in range(200)
    ]
    h.files["/big"] = tar_of(entries)
    stat = await h.daemon.stat(h.query("/big"))
    assert stat["is_dir"] and stat["exists"]
    copier = h.copiers[-1]
    assert copier.killed
    assert copier.bytes_read <= 4 * 512


@pytest.mark.asyncio
async def test_file_put_streams_a_one_member_tar(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    response = await h.daemon.file_put(
        h.query("/work/x.sh", mode="755"), b"#!/bin/sh\n"
    )
    assert response["sha256"] == hashlib.sha256(b"#!/bin/sh\n").hexdigest()
    argv, uploaded = h.uploads[-1]
    assert argv[6:] == ["cp", "-", f"sbx-{h.sandbox_id}:/work"]
    with tarfile.open(fileobj=io.BytesIO(uploaded)) as tar:
        (member,) = tar.getmembers()
        assert member.name == "x.sh" and member.mode == 0o755
        assert tar.extractfile(member).read() == b"#!/bin/sh\n"


# Body sizes whose tarfile-padded one-member tar podman cp fails after a complete
# extraction (30,000, 31,000 and 62,000 B live).
L07_SIZES = (29_252, 30_000, 31_000, 62_000)


def _one_member_end(size: int) -> int:
    """A one-member tar's end: its header, its data padded to a block, the two end blocks."""
    return 512 + size + -size % 512 + 1024


def _content(size: int) -> bytes:
    return (b"0123456789abcdef" * (size // 16 + 1))[:size]


@pytest.mark.asyncio
@pytest.mark.parametrize("size", L07_SIZES)
async def test_file_put_ends_its_tar_at_the_end_of_archive_blocks(tmp_path, size):
    h = Harness(tmp_path)
    h.podman_cp = podman_cp_model
    await h.begin()
    body = _content(size)
    response = await h.daemon.file_put(h.query("/work/patch.diff", mode="644"), body)
    assert response["sha256"] == hashlib.sha256(body).hexdigest()
    assert records(h)[-1]["data"]["status"] == "completed"
    _argv, uploaded = h.uploads[-1]
    assert len(uploaded) == _one_member_end(size)
    assert uploaded[-1024:] == bytes(1024)
    with tarfile.open(fileobj=io.BytesIO(uploaded)) as tar:
        (member,) = tar.getmembers()
        assert member.name == "patch.diff" and tar.extractfile(member).read() == body


@pytest.mark.asyncio
@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize("size", L07_SIZES)
async def test_tar_put_gives_podman_the_archive_up_to_its_end_blocks(
    tmp_path, size, compressed
):
    """A client's tarfile-padded tar (defence in depth): podman reads the helper's plain tar
    only up to the end the helper found, so the padding never reaches it."""
    h = Harness(tmp_path)
    h.podman_cp = podman_cp_model
    await h.begin()
    plain = tar_of([("patch.diff", "file", _content(size), 0o644)])
    assert podman_cp_model(plain)[0] == 125  # as sent, podman fails on this layout
    body = gzip.compress(plain) if compressed else plain
    response = await h.daemon.tar_put(h.query("/work"), body)
    assert response["archive"] == {
        "sha256": hashlib.sha256(body).hexdigest(),
        "bytes": len(body),
    }
    assert response["members"] == 1
    _argv, uploaded = h.uploads[-1]
    end = _one_member_end(size)
    assert uploaded == plain[:end] and plain[end:] == bytes(len(plain) - end)


@pytest.mark.asyncio
@pytest.mark.parametrize("trailer", [b"", bytes(512), bytes(1024)])
async def test_tar_put_keeps_an_archive_that_ends_at_its_last_block(tmp_path, trailer):
    """An archive ending at EOF, a zero block or the two end blocks reaches podman whole."""
    h = Harness(tmp_path)
    h.podman_cp = podman_cp_model
    await h.begin()
    members = tar_of([("patch.diff", "file", _content(30_000), 0o644)])
    plain = members[: _one_member_end(30_000) - 1024] + trailer
    response = await h.daemon.tar_put(h.query("/work"), plain)
    assert response["members"] == 1
    assert h.uploads[-1][1] == plain


@pytest.mark.asyncio
@pytest.mark.parametrize("end", [None, -1, "0", 1])
async def test_an_upload_answer_without_a_valid_end_refuses_the_upload(
    tmp_path, monkeypatch, end
):
    """The helper's end must be a whole offset within the memfd it wrote (here: nothing)."""
    import sys

    from chutes_sandboxd import upload

    answer = {"result": "ok", "members": 1, "member_manifest_sha256": "a" * 64}
    if end is not None:
        answer["end"] = end
    helper = [sys.executable, "-I", "-c", f"print({json.dumps(json.dumps(answer))})"]
    monkeypatch.setattr(upload, "helper_command", lambda *args: helper)
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), tar_of([("a", "file", b"a", 0o644)]))
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    assert len(records(h)) == count and h.uploads == []


@pytest.mark.asyncio
async def test_a_failed_podman_cp_logs_its_stderr_bounded_to_200_bytes(
    tmp_path, caplog
):
    """podman's exit status and the last line of its stderr (its error line; at most that
    line's last 200 B) are logged; the outcome still records only the code."""
    h = Harness(tmp_path)
    await h.begin()
    warning = b'level=warning msg="' + b"w" * 300 + b'"\n'
    stderr = warning + PODMAN_CP_CLOSED_PIPE
    h.podman_cp = lambda _data: (125, b"", stderr)
    body = b"canary-file-body-5d1c"
    caplog.set_level(logging.WARNING, logger="chutes_sandboxd")
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_put(h.query("/work/x.txt"), body)
    assert caught.value.status == 404
    failed = {"status": "failed", "error_code": "file_not_found"}
    assert records(h)[-1]["data"] == failed
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), tar_of([("x", "file", body, 0o644)]))
    assert caught.value.status == 404 and records(h)[-1]["data"] == failed
    logged = [r.getMessage() for r in caplog.records if r.name == "chutes_sandboxd"]
    assert len(logged) == 2
    tail = PODMAN_CP_CLOSED_PIPE.decode().strip()
    for op, message in zip(("file_put", "tar_put"), logged):
        assert message == f"{op}: podman cp exited 125: {tail!r}"
        assert "canary-file-body" not in message


@pytest.mark.asyncio
async def test_processes_run_attached_with_a_log_copier_and_delete_kills_the_tree(
    tmp_path,
):
    """No --detach and no shell wrapper; with log_path a copier (``podman exec --interactive ... sh
    -c 'exec cat >>"$0"' <log_path>``) gets the bytes.
    """
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True, "stdout": [b"serving\n"]})
    started = await h.daemon.start_process(
        {
            "request_id": "op:0b5e1a2c-3d4e-4f60-8a7b-9c0d1e2f3a4b",
            "caller_kind": "password",
            "argv": ["python3", "-m", "http.server", "80"],
            "log_path": "/tmp/server.log",
        }
    )
    assert not any("--detach" in call for call in h.spawned)
    copier = next(call for call in h.spawned if "--interactive" in call)
    assert _tail(copier) == ["sh", "-c", 'exec cat >>"$0"', "/tmp/server.log"]
    main = next(
        call
        for call in h.spawned
        if call[-4:] == ["python3", "-m", "http.server", "80"]
    )
    assert _tail(main) == ["python3", "-m", "http.server", "80"]
    process_id = started["process_id"]
    stopped = await h.daemon.stop_process(
        process_id,
        {
            "request_id": "op:1b5e1a2c-3d4e-4f60-8a7b-9c0d1e2f3a4b",
            "caller_kind": "password",
        },
    )
    (process,) = h.processes
    assert stopped["killed"] is True and h.killed[0] == process.pid_root
    assert bytes(h.log_copiers[0].stdin.data) == b"serving\n"
    with pytest.raises(ApiError) as caught:
        await h.daemon.stop_process(
            "p-unknown",
            {
                "request_id": "op:2b5e1a2c-3d4e-4f60-8a7b-9c0d1e2f3a4b",
                "caller_kind": "password",
            },
        )
    assert caught.value.status == 404


def test_the_store_bound_and_reserve(tmp_path):
    store = store_module.Store(tmp_path, limit=1000, reserve=100)
    store.charge(800, terminal=False)
    with pytest.raises(store_module.StoreFull):
        store.charge(200, terminal=False)
    store.charge(200, terminal=True)
    with pytest.raises(store_module.StoreFull):
        store.charge(1, terminal=True)
    assert store_module.STORE_LIMIT_BYTES == 1024**3
    assert store_module.TERMINAL_RESERVE_BYTES == 32 * 1024**2


# --- real podman (root only) -----------------------------------------------------------------

REAL = os.geteuid() == 0 and shutil.which("podman")
real_only = pytest.mark.skipif(
    not REAL, reason="not run: needs root and podman (a scratch container)"
)


@real_only
def test_real_a_planted_symlink_upload_stays_inside_the_container_root(tmp_path):
    import subprocess
    import uuid

    name = f"sbx-test-{uuid.uuid4().hex[:8]}"
    subprocess.run(
        [
            "podman",
            "run",
            "-d",
            "--name",
            name,
            "docker.io/library/busybox",
            "sleep",
            "60",
        ],
        check=True,
    )
    try:
        subprocess.run(["podman", "exec", name, "ln", "-s", "/etc", "/x"], check=True)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo("passwd")
            info.size = 3
            tar.addfile(info, io.BytesIO(b"pwn"))
        subprocess.run(
            ["podman", "cp", "-", f"{name}:/x"], input=buffer.getvalue(), check=True
        )
        host = open("/etc/passwd", "rb").read()
        assert b"pwn" != host[:3]
    finally:
        subprocess.run(["podman", "rm", "-f", name], check=False)


@pytest.mark.asyncio
async def test_begin_answers_beside_the_main_pid_read_and_an_exec_waits_for_it(
    tmp_path,
):
    """Begin's outcome no longer waits for the main process's pid (a podman inspect in the slot's
    cgroup); the read runs beside it, and an exec waits for it before it takes its snapshot, so the
    main process is known to every exec's attribution as before.
    """
    read, released = asyncio.Event(), asyncio.Event()

    async def main_pid():
        read.set()
        await released.wait()
        return 4242

    h = Harness(tmp_path, daemon_kwargs={"container_main_pid": main_pid})
    await asyncio.wait_for(h.begin(), 5)
    assert read.is_set() and h.proctree.main_pid is None
    assert ("begin", "outcome") in h.ops()
    running = asyncio.ensure_future(h.daemon.exec(h.exec_body("m", wait_seconds=5)))
    await asyncio.sleep(0.05)
    assert not running.done() and not any(
        "exec" in call for call in h.spawned
    )  # the exec waits for the pid before its snapshot
    released.set()
    status, _view = await asyncio.wait_for(running, 5)
    assert status == 200 and h.proctree.main_pid == 4242


@pytest.mark.asyncio
async def test_the_main_pid_reads_time_and_each_wait_for_it_are_logged(
    tmp_path, caplog
):
    """The main pid's read moved outside begin's outcome, so an exec or process that comes just
    after ``running`` may wait for part of it. sandboxd's journal names the read's time and each
    exec's and process's wait, for the live latency check to read."""
    caplog.set_level(logging.INFO, logger="chutes_sandboxd")
    read, released = asyncio.Event(), asyncio.Event()

    async def main_pid():
        read.set()
        await released.wait()
        return 4242

    h = Harness(tmp_path, daemon_kwargs={"container_main_pid": main_pid})
    await asyncio.wait_for(h.begin(), 5)
    assert read.is_set()
    running = asyncio.ensure_future(h.daemon.exec(h.exec_body("m", wait_seconds=5)))
    process = asyncio.ensure_future(h.daemon.start_process(h.process_body()))
    await asyncio.sleep(0.05)
    assert not running.done() and not process.done()
    released.set()
    status, _view = await asyncio.wait_for(running, 5)
    assert status == 200
    started = await asyncio.wait_for(process, 5)
    messages = [record.getMessage() for record in caplog.records]
    assert any(
        message.startswith("the main process's pid read (beside begin's outcome) took ")
        for message in messages
    ), messages
    waits = [
        message for message in messages if "for the main process's pid read" in message
    ]
    assert len(waits) == 2, messages
    exec_wait = next(
        message for message in waits if message.startswith("exec m waited ")
    )
    assert float(exec_wait.split(" waited ", 1)[1].split(" ", 1)[0]) >= 0.04
    process_id = started["process_id"]
    assert any(message.startswith(f"process {process_id} waited ") for message in waits)
    # a later exec, after the read, waits for nothing and logs no wait
    caplog.clear()
    status, _view = await asyncio.wait_for(
        h.daemon.exec(h.exec_body("n", wait_seconds=5)), 5
    )
    assert status == 200
    assert not [
        record
        for record in caplog.records
        if "for the main process's pid read" in record.getMessage()
    ]

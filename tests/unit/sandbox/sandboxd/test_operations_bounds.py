"""The operations: exec cancellation by exec_id, no retained output copies,
bounded upload expansion, copier failures, hard links (every transcript checked)."""

from __future__ import annotations

import asyncio
import gzip
import io
import os
import tarfile

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandboxd import operations as ops
from chutes_sandboxd import upload
from chutes_sandboxd.app import MAX_IN_FLIGHT, ApiError, build_app
from chutes_sandboxd.podman import PODMAN_ENV

from . import test_upload_archives as archives
from .harness import Copier, Harness, records, tar_of


def _close_body(h: Harness) -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": "password",
        "reason": "deleted",
    }


def _stop_query(key: str) -> dict:
    return {"request_id": "key:" + key * 64, "caller_kind": "password"}


async def _until(predicate, rounds=500):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0.001)
    raise AssertionError("the condition never held")


# ---------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_delete_processes_with_an_exec_id_cancels_the_exec(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True, "stdout": [b"partial"]})
    await h.daemon.exec(h.exec_body("long"))
    await _until(lambda: bool(h.processes))
    result = await h.daemon.stop_process("long", _stop_query("4"))
    assert result["process_id"] == "long" and result["killed"] is True
    assert h.killed  # the exec's tree was killed
    ops_seen = [(r["op"], r["stage"]) for r in records(h)]
    stop_accept = ops_seen.index(("process_stop", "accept"))
    exec_outcome = [r for r in records(h) if r["op"] == "exec"][-1]
    assert exec_outcome["stage"] == "outcome"
    assert exec_outcome["data"]["status"] == "cancelled"
    assert exec_outcome["data"]["signal"] == 9
    assert exec_outcome["seq"] > stop_accept  # the stop is recorded before its effect
    status, view = await h.daemon.exec_view(h.daemon.execs["long"], 0)
    assert status == 200 and view["status"] == "cancelled"
    # an idempotent replay returns the stored result, with no new record
    count = len(records(h))
    again = await h.daemon.stop_process("long", _stop_query("4"))
    assert again == result and len(records(h)) == count
    # a fresh stop of the settled exec is recorded and kills nothing
    late = await h.daemon.stop_process("long", _stop_query("5"))
    assert late["killed"] is False
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_delete_processes_with_an_unknown_id_is_404_with_no_record(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.stop_process("nope", _stop_query("6"))
    assert (caught.value.status, caught.value.code) == (404, "process_not_found")
    assert len(records(h)) == count


# ---------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_identical_outputs_keep_no_copy_outside_the_store(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    content = b"x" * (1024 * 1024)
    h.files["/large"] = tar_of([("large", "file", content, 0o644)])
    for _ in range(8):
        _response, body, _seq = await h.daemon.file_get(h.query("/large"))
        assert body == content  # served from the store
    for index in range(8):
        h.exec_scripts.append({"stdout": [content]})
        await h.daemon.exec(h.exec_body(f"same{index}"))
    await asyncio.gather(*h.daemon.op_tasks, return_exceptions=True)
    for entry in h.daemon.entries.values():
        assert not hasattr(entry, "data")
        state = entry.exec_state
        if state is not None:
            assert not hasattr(state, "stdout") and not hasattr(state, "stderr")
    for exec_entry in h.daemon.execs.values():
        status, view = await h.daemon.exec_view(exec_entry, 0)
        assert status == 200
        assert view["stdout_b64"]  # inline bytes come back from the store file
    # the store charged the identical content once per kind of output
    assert h.store.used < 4 * len(content)
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


# ---------------------------------------------------------------------------------------------


def _check_upload(archive: bytes, **bounds):
    """The upload helper's expansion and check, in process: the plain tar and the manifest. The
    target is a memfd, as ``upload.main`` uses: tarfile seeks a real descriptor differently from an
    ``io.BytesIO`` (OSError, not ValueError, at a negative position)."""
    with os.fdopen(ops.memfd_create("chutes-test-upload"), "r+b") as target:
        entries, _end = upload.expand_and_check(archive, target, **bounds)
        target.seek(0)
        return target.read(), entries


def _bomb(size: int) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("large")
        info.size = size
        tar.addfile(info, io.BytesIO(b"\0" * size))
    return gzip.compress(buffer.getvalue())


def test_a_gzip_upload_is_expanded_only_up_to_its_cap():
    compressed = _bomb(4 * 1024 * 1024)
    assert len(compressed) < 10_000
    with pytest.raises(ops.UploadTooLarge):
        _check_upload(compressed, expanded_cap=1024 * 1024)
    plain, entries = _check_upload(compressed, expanded_cap=8 * 1024**2)
    assert entries[0]["size"] == 4 * 1024 * 1024 and len(plain) >= 4 * 1024 * 1024


def test_an_upload_with_too_many_members_is_refused():
    members = [(f"f{index}", "file", b"", 0o644) for index in range(20)]
    with pytest.raises(ops.UploadTooLarge):
        _check_upload(tar_of(members), max_members=10)
    _check_upload(tar_of(members), max_members=20)


@pytest.mark.asyncio
async def test_an_oversized_expansion_is_413_before_any_record(tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "UPLOAD_EXPANDED_MAX_BYTES", 1024 * 1024)
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/srv"), _bomb(2 * 1024 * 1024))
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    assert len(records(h)) == count and h.uploads == []
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


# ---------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_failed_copier_is_never_recorded_as_absence(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    # an OOM-killed copier: no tar, a signal, no podman message
    h.podman._popen = lambda argv, **kwargs: Copier(b"", -9, b"")
    for read in (h.daemon.stat, h.daemon.file_get):
        with pytest.raises(ApiError) as caught:
            await read(h.query("/srv/file"))
        assert (caught.value.status, caught.value.code) == (
            503,
            "transcript_unavailable",
        )
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/srv"), [])
    assert caught.value.code == "transcript_unavailable"
    outcomes = [
        r["data"]
        for r in records(h)
        if r["op"] in ("stat", "file_get", "tar_get") and r["stage"] == "outcome"
    ]
    assert (
        outcomes == [{"status": "failed", "error_code": "transcript_unavailable"}] * 3
    )
    # podman reporting the missing path is still absence (podman 5.7's exact wording)
    h.podman._popen = lambda argv, **kwargs: Copier(
        b"",
        125,
        f'Error: "/srv/x" could not be found on container sbx-{h.sandbox_id}: '
        "no such file or directory".encode(),
    )
    missing = await h.daemon.stat(h.query("/srv/x"))
    assert missing["exists"] is False
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/srv/x"))
    assert caught.value.code == "file_not_found"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


# ---------------------------------------------------------------------------------------------


def _with_hardlink() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        directory = tarfile.TarInfo("dir")
        directory.type = tarfile.DIRTYPE
        tar.addfile(directory)
        first = tarfile.TarInfo("dir/a")
        first.size = 3
        tar.addfile(first, io.BytesIO(b"abc"))
        link = tarfile.TarInfo("dir/b")
        link.type = tarfile.LNKTYPE
        link.linkname = "dir/a"
        tar.addfile(link)
        nested = tarfile.TarInfo("dir/sub/c")
        nested.type = tarfile.LNKTYPE
        nested.linkname = "dir/a"
        tar.addfile(nested)
    return buffer.getvalue()


@pytest.mark.asyncio
async def test_tar_get_reroots_hard_link_targets(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/dir"] = _with_hardlink()
    _response, body, _seq = await h.daemon.tar_get(h.query("/dir"), [])
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        assert tar.getmember("./b").linkname == "./a"
        assert tar.extractfile("./b").read() == b"abc"
        assert tar.extractfile("./sub/c").read() == b"abc"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


@pytest.mark.asyncio
async def test_a_hard_link_to_an_excluded_target_is_excluded_with_it(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/dir"] = _with_hardlink()
    response, body, _seq = await h.daemon.tar_get(h.query("/dir"), ["a"])
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as tar:
        names = tar.getnames()
    assert "./a" not in names and "./b" not in names and "./sub/c" not in names
    assert response["members"] == len(names)
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete"


# A cancel kills an identified tree or reports it unknown --


def _hide_new_roots(h: Harness):
    """The next exec's root stays invisible to attribution until ``reveal`` is set (podman's
    conmon starts it after the helper; the helper's own lifetime is independent)."""
    hidden, reveal = {h._next_pid + 1}, asyncio.Event()
    visible = h.proctree.exec_roots

    def exec_roots():
        roots = visible()
        return roots if reveal.is_set() else roots - hidden

    h.proctree.exec_roots = exec_roots
    return hidden, reveal


def _exec_outcome(h: Harness, exec_id: str) -> dict:
    return [
        r
        for r in records(h)
        if r["op"] == "exec"
        and r["stage"] == "outcome"
        and r["request_id"] == f"exec:{exec_id}"
    ][-1]["data"]


@pytest.mark.asyncio
async def test_a_cancel_during_attribution_kills_the_tree_once_it_is_attributed(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    hidden, reveal = _hide_new_roots(h)
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("starting"))
    await _until(lambda: bool(h.processes))
    stop = asyncio.ensure_future(h.daemon.stop_process("starting", _stop_query("7")))
    for _ in range(20):
        await asyncio.sleep(0)
    assert not h.processes[0].killed  # the helper is not killed while attributing
    reveal.set()
    result = await asyncio.wait_for(stop, 5)
    (root,) = hidden
    assert root in h.killed and result["killed"] is True
    assert _exec_outcome(h, "starting")["status"] == "cancelled"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_a_cancel_without_an_identified_process_is_never_reported_killed(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()

    async def quick(seconds):
        await asyncio.sleep(0)

    h.proctree._sleep = quick  # the 2 s attribution window passes at once
    _hide_new_roots(h)  # the root is never seen
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("unseen"))
    entry = h.daemon.execs["unseen"]
    await _until(lambda: not entry.exec_state.attributing and bool(h.processes))
    assert entry.exec_state.root is None
    result = await asyncio.wait_for(
        h.daemon.stop_process("unseen", _stop_query("8")), 5
    )
    assert result["killed"] is False
    assert h.killed == []
    assert _exec_outcome(h, "unseen") == {"status": "outcome_unknown"}
    await h.daemon.close(_close_body(h))
    bundle = h.check()
    assert bundle["state"] == "complete", bundle


# One id namespace for DELETE /processes/{id} -------------------------


def _process_body(key: str) -> dict:
    return {
        "request_id": "key:" + key * 64,
        "caller_kind": "password",
        "argv": ["sleep", "100"],
    }


@pytest.mark.asyncio
async def test_an_exec_id_naming_a_background_process_is_refused(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    started = await h.daemon.start_process(_process_body("a"))
    process_id = started["process_id"]
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body(process_id))
    assert (caught.value.status, caught.value.code) == (409, "exec_id_reused")
    assert len(records(h)) == count  # no accept
    stopped = await h.daemon.stop_process(process_id, _stop_query("b"))
    assert stopped["killed"] is True
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_a_process_id_never_equals_an_exec_id(tmp_path, monkeypatch):
    import uuid

    h = Harness(tmp_path)
    await h.begin()
    taken = "p-0123456789abcdef"
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body(taken))
    await _until(lambda: bool(h.processes))
    draws = iter(
        [uuid.UUID("0123456789abcdef" + "0" * 16), uuid.UUID("fedcba98" + "0" * 24)]
    )
    monkeypatch.setattr(ops.uuid, "uuid4", lambda: next(draws))
    started = await h.daemon.start_process(_process_body("c"))
    assert started["process_id"] == "p-fedcba9800000000"
    # DELETE of the exec id reaches the exec, not a process
    result = await h.daemon.stop_process(taken, _stop_query("d"))
    assert result["killed"] is True
    assert _exec_outcome(h, taken)["status"] == "cancelled"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# One expanded upload resident at a time -------


def _gated_copies(h: Harness, monkeypatch):
    """Hold every ``podman cp -`` of PUT /tar until ``gate`` is set; count the copies in progress
    and record each copier's stdin (the upload's memfd)."""
    gate, state = asyncio.Event(), {"active": 0, "peak": 0, "inputs": []}
    original = h.podman.run

    async def run(*args, **kwargs):
        if args[:2] == ("cp", "-") and kwargs.get("timeout") == 600:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
            state["inputs"].append(kwargs.get("stdin_fd"))
            try:
                await gate.wait()
                return await original(*args, **kwargs)
            finally:
                state["active"] -= 1
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.podman, "run", run)
    return gate, state


def _upload_query(h: Harness, number: int) -> dict:
    return h.query("/tmp", rid="key:" + format(0x500 + number, "064x"))


@pytest.mark.asyncio
async def test_concurrent_tar_uploads_keep_one_expanded_archive_at_a_time(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_copies(h, monkeypatch)
    body = gzip.compress(tar_of([("big.bin", "file", b"\0" * 200_000, 0o644)]))
    uploads = [
        asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, n), body))
        for n in range(4)
    ]
    await _until(lambda: state["active"] == 1)
    for _ in range(50):
        await asyncio.sleep(0.002)
    assert state["peak"] == 1  # the others wait before their validation and accept
    assert [r["op"] for r in records(h)].count("tar_put") == 1  # one accept so far
    gate.set()
    results = await asyncio.wait_for(asyncio.gather(*uploads), 10)
    assert state["peak"] == 1 and len(state["inputs"]) == 4
    assert all(result["members"] == 1 for result in results)
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_uploads_waiting_for_the_slot_are_bounded(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_copies(h, monkeypatch)
    body = tar_of([("a.txt", "file", b"a", 0o644)])
    uploads = [
        asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, n), body))
        for n in range(16)
    ]
    await _until(lambda: state["active"] == 1)
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(_upload_query(h, 16), body)
    assert (caught.value.status, caught.value.code) == (429, "too_many_operations")
    assert len(records(h)) == count
    gate.set()
    await asyncio.wait_for(asyncio.gather(*uploads), 10)
    # the slot and the count are released: a later upload is taken at once
    await asyncio.wait_for(h.daemon.tar_put(_upload_query(h, 17), body), 5)
    assert h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_a_refused_upload_releases_the_slot(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(_upload_query(h, 30), b"not a tar at all")
    assert caught.value.code == "invalid_request"
    assert h.daemon._uploads == 0
    body = tar_of([("a.txt", "file", b"a", 0o644)])
    await asyncio.wait_for(h.daemon.tar_put(_upload_query(h, 31), body), 5)
    # a replay of an accepted upload releases the slot too
    await asyncio.wait_for(h.daemon.tar_put(_upload_query(h, 31), body), 5)
    assert h.daemon._uploads == 0


# Only podman's error for the requested path is absence ---------------


def test_go_quote_matches_strconv_quote():
    assert ops.go_quote("/srv/a b") == '"/srv/a b"'
    assert ops.go_quote('/a"b\\c') == '"/a\\"b\\\\c"'
    assert ops.go_quote("/x\ty\n") == '"/x\\ty\\n"'
    assert ops.go_quote("/del\x7f/esc\x1b") == '"/del\\x7f/esc\\x1b"'
    assert ops.go_quote("/nbsp\u00a0") == '"/nbsp\\u00a0"'
    assert ops.go_quote("/caf\u00e9/\U0001f600") == '"/caf\u00e9/\U0001f600"'


@pytest.mark.asyncio
async def test_a_copier_error_for_anything_but_the_requested_path_is_not_absence(
    tmp_path,
):
    h = Harness(tmp_path)
    await h.begin()
    container = f"sbx-{h.sandbox_id}"
    exact = ops.missing_path_message("/srv/f", container)
    not_absence = [
        # a host-side storage ENOENT wrapped in podman's message for an existing path
        f'Error: "/srv/f" could not be found on container {container}: mount '
        "/var/lib/containers/storage/overlay/l/ABC: no such file or directory",
        # the error names another path or another container
        ops.missing_path_message("/srv/g", container),
        ops.missing_path_message("/srv/f", "sbx-other"),
        # a bare ENOENT with no path (the earlier substring rule took this as absence)
        "Error: no such file or directory",
        # podman's own message followed by another error line
        exact + "\nError: storage is corrupt",
    ]
    number = 0
    for stderr in not_absence:
        h.podman._popen = lambda argv, stderr=stderr, **kwargs: Copier(
            b"", 125, stderr.encode()
        )
        for read in (h.daemon.stat, h.daemon.file_get):
            number += 1
            with pytest.raises(ApiError) as caught:
                await read(
                    h.query("/srv/f", rid="key:" + format(0x900 + number, "064x"))
                )
            assert caught.value.code == "transcript_unavailable", stderr
    # a warning before podman's exact error still counts as absence
    h.podman._popen = lambda argv, **kwargs: Copier(
        b"", 125, ("WARN[0000] some warning\n" + exact + "\n").encode()
    )
    assert (await h.daemon.stat(h.query("/srv/f")))["exists"] is False
    # a wildcard path: podman answers "not found" without looking, so it is never absence
    star = ops.missing_path_message("/srv/f*", container)
    h.podman._popen = lambda argv, **kwargs: Copier(b"", 125, star.encode())
    with pytest.raises(ApiError) as caught:
        await h.daemon.stat(h.query("/srv/f*"))
    assert caught.value.code == "transcript_unavailable"
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# A finished upload keeps no archive alive -------------


def _large_bytes_reachable(root, marker: bytes, floor: int) -> int:
    """How many bytes objects of at least ``floor`` bytes whose first block names ``marker`` are
    reachable from ``root`` (module namespaces and classes are not walked)."""
    import gc
    import sys
    import types

    module_dicts = {
        id(vars(module)) for module in list(sys.modules.values()) if module is not None
    }
    seen, found, stack = set(), set(), [root]
    while stack:
        item = stack.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, (bytes, bytearray)):
            if len(item) >= floor and marker in item[:512]:
                found.add(id(item))
            continue
        if isinstance(item, (type, types.ModuleType)) or id(item) in module_dicts:
            continue
        stack.extend(gc.get_referents(item))
    return len(found)


@pytest.mark.asyncio
async def test_failed_uploads_keep_no_expanded_archive_alive(tmp_path, monkeypatch):
    """Sequential uploads whose copy fails: once each has its outcome and its slot is free,
    nothing reachable from sandboxd still holds its body or expanded archive (the stored
    exception's traceback held both)."""
    import gc

    from chutes_sandboxd.podman import Result

    h = Harness(tmp_path)
    await h.begin()
    original = h.podman.run

    async def failing_copy(*args, **kwargs):
        if args[:2] == ("cp", "-") and kwargs.get("timeout") == 600:
            return Result(125, b"", b"Error: no such directory /missing")
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.podman, "run", failing_copy)
    for number in range(6):
        member = f"retained-{number}.bin"
        body = gzip.compress(
            tar_of([(member, "file", b"%d" % number * 200_000, 0o644)])
        )
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_put(_upload_query(h, 0x40 + number), body)
        assert caught.value.code == "file_not_found"
        del body
    await asyncio.sleep(0)
    gc.collect()
    assert h.daemon._uploads == 0 and h.daemon.in_flight == 0
    assert _large_bytes_reachable(h.daemon, b"retained-", 100_000) == 0
    assert all(
        not isinstance(value, BaseException)
        for entry in h.daemon.entries.values()
        for value in entry.extra.values()
    )
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# A damaged deflate stream is 400, never 500 ----------------------------


def _corrupt_deflate() -> bytes:
    body = bytearray(
        gzip.compress(tar_of([("a.txt", "file", b"hello " * 2000, 0o644)]), mtime=0)
    )
    body[10] ^= 0x02  # the first deflate block's type bits: zlib "invalid block type"
    return bytes(body)


def test_a_damaged_deflate_stream_is_invalid_request():
    import zlib

    with pytest.raises(zlib.error):
        gzip.decompress(_corrupt_deflate())  # the stdlib raises zlib.error, not OSError
    with pytest.raises(ops.InvalidRequest):
        _check_upload(_corrupt_deflate())


@pytest.mark.asyncio
async def test_a_damaged_gzip_upload_is_400_with_no_record(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(_upload_query(h, 0x60), _corrupt_deflate())
    assert (caught.value.status, caught.value.code) == (400, "invalid_request")
    assert len(records(h)) == count and h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# The expansion runs in the helpers cgroup, never in sandboxd ---


def _upload_memfds() -> int:
    """sandboxd's open upload memfds (``memfd:chutes-sandbox-upload``)."""
    count = 0
    for entry in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{entry}")
        except OSError:
            continue
        count += target.startswith("/memfd:chutes-sandbox-upload")
    return count


@pytest.mark.asyncio
async def test_sandboxd_never_holds_the_expanded_archive(tmp_path, monkeypatch):
    """While the copy runs, sandboxd holds the compressed body only: the plain tar is in the
    helper-written memfd (podman cp's stdin), which is closed with the slot."""
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_copies(h, monkeypatch)
    content = b"expanded-only-in-the-helper" * 20_000
    body = gzip.compress(tar_of([("retained-x.bin", "file", content, 0o644)]))
    before = _upload_memfds()
    upload_task = asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, 0x70), body))
    await _until(lambda: state["active"] == 1, rounds=5000)
    assert _large_bytes_reachable(h.daemon, b"retained-", 100_000) == 0
    (fd,) = state["inputs"]
    assert isinstance(fd, int) and os.readlink(f"/proc/self/fd/{fd}").startswith(
        "/memfd:chutes-sandbox-upload"
    )
    assert _upload_memfds() == before + 1
    gate.set()
    result = await asyncio.wait_for(upload_task, 10)
    assert result["members"] == 1
    _argv, uploaded = h.uploads[-1]
    # podman read the plain tar from the memfd, up to its end blocks
    plain, end = gzip.decompress(body), 512 + len(content) + -len(content) % 512 + 1024
    assert uploaded == plain[:end] and plain[end:] == bytes(len(plain) - end)
    assert _upload_memfds() == before and h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_the_upload_helper_joins_the_helpers_cgroup(tmp_path, monkeypatch):
    h = Harness(tmp_path)
    await h.begin()
    spawned = []
    original = h.podman._helper_spawner

    async def spawner(*argv, **kwargs):
        spawned.append((argv, kwargs))
        return await original(*argv, **kwargs)

    monkeypatch.setattr(h.podman, "_helper_spawner", spawner)
    procs = tmp_path / "cgroup/chutes-sandboxes" / h.sandbox_id / "helpers/cgroup.procs"
    body = tar_of([("a.txt", "file", b"a", 0o644)])
    result = await h.daemon.tar_put(_upload_query(h, 0x71), body)
    assert result["members"] == 1
    ((argv, kwargs),) = spawned
    assert argv[1:5] == ("-I", "-B", "-c", upload.BOOT)
    assert kwargs["env"] == {"PATH": PODMAN_ENV["PATH"], "LANG": "C.UTF-8"}
    assert kwargs["start_new_session"] and len(kwargs["pass_fds"]) == 1
    # the child wrote its own pid into the sandbox's helpers leaf before exec
    assert procs.read_text().strip().isdigit()
    with pytest.raises(ValueError):
        await h.podman.spawn_helper(["/usr/bin/podman", "cp"])
    with pytest.raises(ValueError):
        await h.podman.spawn_helper(argv, child="control")
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_a_helper_that_ends_without_its_answer_refuses_the_upload(
    tmp_path, monkeypatch
):
    """An upload helper killed inside the sandbox's budget (here: by itself) leaves 503 with no
    record; the slot and the memfd are released."""
    import sys

    h = Harness(tmp_path)
    await h.begin()
    killed = [
        sys.executable,
        "-I",
        "-c",
        "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
    ]
    monkeypatch.setattr(upload, "helper_command", lambda *args: killed)
    count, before = len(records(h)), _upload_memfds()
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(
            _upload_query(h, 0x72), tar_of([("a", "file", b"a", 0o644)])
        )
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    assert len(records(h)) == count and h.uploads == []
    assert h.daemon._uploads == 0 and _upload_memfds() == before

    async def no_process(*argv, **kwargs):  # the sandbox's pids.max, for example
        raise BlockingIOError(11, "Resource temporarily unavailable")

    monkeypatch.setattr(h.podman, "_helper_spawner", no_process)
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(
            _upload_query(h, 0x73), tar_of([("a", "file", b"a", 0o644)])
        )
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    assert len(records(h)) == count and h.uploads == []
    assert h.daemon._uploads == 0 and _upload_memfds() == before
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


def test_memfd_create_without_the_stdlib_wrapper(monkeypatch):
    import fcntl

    monkeypatch.delattr(os, "memfd_create", raising=False)
    fd = ops.memfd_create("chutes-sandbox-upload")
    try:
        assert os.readlink(f"/proc/self/fd/{fd}").startswith(
            "/memfd:chutes-sandbox-upload"
        )
        assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
        os.write(fd, b"plain")
        assert os.pread(fd, 5, 0) == b"plain"
    finally:
        os.close(fd)


# A cancel queued behind the process-tree lock never starts the exec ----


@pytest.mark.asyncio
@pytest.mark.parametrize("released_before_the_stop_answers", [True, False])
async def test_an_exec_cancelled_while_it_waits_for_the_lock_never_starts(
    tmp_path, monkeypatch, released_before_the_stop_answers
):
    """The exec is accepted while another start holds proctree.lock; DELETE arrives then. The
    exec is never spawned, it settles cancelled with signal null, and the stop says killed:
    false, whether the lock frees before the stop answers or only after its 10 s bound.
    """
    from chutes_sandboxd import app as app_module

    monkeypatch.setattr(app_module, "CANCEL_SETTLE_SECONDS", 0.5)
    h = Harness(tmp_path)
    await h.begin()
    await h.proctree.lock.acquire()  # a detached start or another exec being attributed
    h.exec_scripts.append({"hang": True})
    await h.daemon.exec(h.exec_body("queued"))
    for _ in range(20):
        await asyncio.sleep(0)
    assert not h.processes
    stop = asyncio.ensure_future(h.daemon.stop_process("queued", _stop_query("e")))
    if released_before_the_stop_answers:
        await _until(lambda: h.daemon.execs["queued"].exec_state.cancelled)
        h.proctree.lock.release()
        result = await asyncio.wait_for(stop, 5)
    else:
        result = await asyncio.wait_for(stop, 5)
        h.proctree.lock.release()
    await asyncio.wait_for(h.daemon.execs["queued"].task, 5)
    assert result["killed"] is False
    assert not h.processes and h.killed == []  # never spawned, nothing signalled
    outcome = _exec_outcome(h, "queued")
    assert (outcome["status"], outcome["exit_code"], outcome["signal"]) == (
        "cancelled",
        None,
        None,
    )
    stop_outcome = [
        r for r in records(h) if r["op"] == "process_stop" and r["stage"] == "outcome"
    ][-1]
    assert stop_outcome["data"]["killed"] is False
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# A malformed tar header is 400 invalid_request, never 503 --------------

# PAX records tarfile refuses with ValueError, not TarError (CPython 3.12 to 3.14).
MALFORMED_PAX = (
    {"GNU.sparse.map": "abc"},
    {"GNU.sparse.size": "abc"},
    {
        "GNU.sparse.major": "1",
        "GNU.sparse.minor": "0",
        "GNU.sparse.name": "a.txt",
        "GNU.sparse.realsize": "x",
    },
)


def _malformed_pax(headers: dict) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        info = tarfile.TarInfo("a.txt")
        info.size = 1
        info.pax_headers = headers
        tar.addfile(info, io.BytesIO(b"a"))
    return buffer.getvalue()


@pytest.mark.parametrize("headers", MALFORMED_PAX)
def test_a_malformed_pax_header_is_invalid_request(headers):
    for body in (_malformed_pax(headers), gzip.compress(_malformed_pax(headers))):
        with pytest.raises(ops.InvalidRequest):
            _check_upload(body)


@pytest.mark.asyncio
async def test_a_malformed_tar_header_is_400_through_the_helper_and_the_app(tmp_path):
    """The real helper process behind sandboxd's HTTP app: 400 invalid_request with no record
    and no copy (the helper used to end with tarfile's ValueError, giving 503)."""
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        count, before = len(records(h)), _upload_memfds()
        for number, headers in enumerate(MALFORMED_PAX):
            response = await client.put(
                "/tar",
                params=_upload_query(h, 0x80 + number),
                data=_malformed_pax(headers),
            )
            assert response.status == 400, headers
            assert (await response.json())["error_code"] == "invalid_request"
        assert len(records(h)) == count and h.uploads == []
        assert h.daemon._uploads == 0 and _upload_memfds() == before
    finally:
        await client.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# No helper for a replay or a refused upload ----------------


def _spied_helpers(h: Harness, monkeypatch, *, fail: bool = False) -> list:
    """Record every upload helper sandboxd starts; with ``fail``, none can start (the sandbox's
    pids.max, for example)."""
    spawned: list = []
    original = h.podman._helper_spawner

    async def spawner(*argv, **kwargs):
        spawned.append(argv)
        if fail:
            raise BlockingIOError(11, "Resource temporarily unavailable")
        return await original(*argv, **kwargs)

    monkeypatch.setattr(h.podman, "_helper_spawner", spawner)
    return spawned


@pytest.mark.asyncio
async def test_a_tar_replay_is_answered_by_its_stored_result_without_a_helper(
    tmp_path, monkeypatch
):
    h = Harness(tmp_path)
    await h.begin()
    body = gzip.compress(tar_of([("a.txt", "file", b"replayed", 0o644)]))
    query = _upload_query(h, 0x90)
    original = await h.daemon.tar_put(query, body)
    count = len(records(h))
    # no helper could start now; a replay needs none
    spawned = _spied_helpers(h, monkeypatch, fail=True)
    assert await h.daemon.tar_put(dict(query), body) == original
    # the same request_id with another body is refused before any helper too
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(dict(query), gzip.compress(tar_of([])))
    assert (caught.value.status, caught.value.code) == (409, "request_id_reused")
    assert spawned == [] and len(records(h)) == count and len(h.uploads) == 1
    assert h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_an_upload_the_gate_refuses_starts_no_helper(tmp_path, monkeypatch):
    """Bootstrap, 16 operations in flight, the store at its reserve line, and a closed sandbox:
    each upload is refused with no record and no helper (nothing expanded in the sandbox).
    """
    h = Harness(tmp_path)
    spawned = _spied_helpers(h, monkeypatch)
    body = gzip.compress(tar_of([("big.bin", "file", b"\0" * 400_000, 0o644)]))
    before = _upload_memfds()

    async def refused(number: int) -> tuple[int, str]:
        count = len(records(h))
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_put(_upload_query(h, 0xA0 + number), body)
        assert len(records(h)) == count and h.daemon._uploads == 0
        return caught.value.status, caught.value.code

    await h.daemon.open()
    assert await refused(0) == (409, "sandbox_not_running")
    await h.begin()
    for number in range(16):
        h.exec_scripts.append({"hang": True})
        await h.daemon.exec(h.exec_body(f"busy{number}"))
    assert h.daemon.in_flight == 16
    assert await refused(1) == (429, "too_many_operations")
    await _until(lambda: len(h.processes) == 16)
    for process in h.processes:
        process.finish(0)
    await _until(lambda: h.daemon.in_flight == 0)
    at_line = h.daemon.store.at_line
    monkeypatch.setattr(h.daemon.store, "at_line", lambda size: True)
    assert await refused(2) == (409, "transcript_full")  # The reserve line
    monkeypatch.setattr(h.daemon.store, "at_line", at_line)
    await h.daemon.close(_close_body(h))
    assert await refused(3) == (409, "sandbox_not_running")
    assert spawned == [] and h.uploads == [] and _upload_memfds() == before
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_the_same_upload_queued_behind_its_original_gets_the_stored_result(
    tmp_path, monkeypatch
):
    """The same request arrives while its original is still being checked (not accepted so far),
    so it waits for the slot; once it holds the slot it finds the stored entry and answers with
    it, starting no second helper and writing no record."""
    h = Harness(tmp_path)
    await h.begin()
    spawned = _spied_helpers(h, monkeypatch)
    started, proceed = asyncio.Event(), asyncio.Event()
    real = h.daemon.operations.check_upload

    async def slow_check(archive):
        started.set()
        await proceed.wait()
        return await real(archive)

    monkeypatch.setattr(h.daemon.operations, "check_upload", slow_check)
    body = gzip.compress(tar_of([("a.bin", "file", b"\0" * 50_000, 0o644)]))
    first = asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, 0xB0), body))
    await _until(started.is_set)
    same = asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, 0xB0), body))
    await _until(lambda: h.daemon._uploads == 2)
    # the first is not accepted yet
    assert not [r for r in records(h) if r["op"] == "tar_put"]
    proceed.set()
    original = await asyncio.wait_for(first, 10)
    assert await asyncio.wait_for(same, 10) == original
    assert len(spawned) == 1 and len(h.uploads) == 1
    # one accept and one outcome
    assert [r["op"] for r in records(h)].count("tar_put") == 2
    assert h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_uploads_queued_when_a_close_arrives_start_no_helper(
    tmp_path, monkeypatch
):
    """While one accepted upload copies, three more wait for the slot and a close is requested:
    each waiting upload is refused (409) once it holds the slot, before its helper starts.
    """
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_copies(h, monkeypatch)
    spawned = _spied_helpers(h, monkeypatch)
    before = _upload_memfds()
    body = gzip.compress(tar_of([("a.bin", "file", b"\0" * 50_000, 0o644)]))
    first = asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, 0xC0), body))
    await _until(lambda: state["active"] == 1, rounds=5000)
    others = [
        asyncio.ensure_future(h.daemon.tar_put(_upload_query(h, 0xC1 + n), body))
        for n in range(3)
    ]
    await _until(lambda: h.daemon._uploads == 4)
    close = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    for _ in range(20):
        await asyncio.sleep(0)
    gate.set()
    assert (await asyncio.wait_for(first, 10))["members"] == 1
    for upload_task in others:
        with pytest.raises(ApiError) as caught:
            await asyncio.wait_for(upload_task, 10)
        assert (caught.value.status, caught.value.code) == (409, "sandbox_not_running")
    await asyncio.wait_for(close, 10)
    assert len(spawned) == 1 and len(state["inputs"]) == 1
    assert h.daemon._uploads == 0 and _upload_memfds() == before
    assert h.check()["state"] == "complete", h.check()


# Any archive the helper cannot read or parse is 400 invalid_request, never a helper without its
# answer; a sparse member counts its realsize toward the expanded cap
# -------------------------------------------------------------


def _number(value: int) -> bytes:
    """A 12-byte tar number field: octal, or base-256 when negative or past 8**11."""
    if 0 <= value < 8**11:
        return b"%011o\0" % value
    if value >= 0:
        return bytes([0o200]) + value.to_bytes(11, "big")
    return bytes([0o377]) + (256**11 + value).to_bytes(11, "big")


def _header(name: str, kind: bytes, size: int, runs=(), realsize: int = 0) -> bytes:
    """One GNU header block with a valid checksum and ``size`` written as given; an old GNU
    sparse member ('S') also gets its ``(offset, numbytes)`` runs and ``realsize``."""
    info = tarfile.TarInfo(name)
    info.type = kind
    block = bytearray(info.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape"))
    block[124:136] = _number(size)
    if kind == tarfile.GNUTYPE_SPARSE:
        for index, (offset, numbytes) in enumerate(runs):
            at = 386 + 24 * index
            block[at : at + 12] = _number(offset)
            block[at + 12 : at + 24] = _number(numbytes)
        block[483:495] = _number(realsize)
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def _sparse(runs, realsize: int) -> bytes:
    """A sparse member ``s.bin`` with 512 stored bytes, without the archive's end blocks."""
    return _header("s.bin", tarfile.GNUTYPE_SPARSE, 512, runs, realsize) + b"x" * 512


def _regular(name: str, data: bytes) -> bytes:
    """A regular member, without the archive's end blocks."""
    return _header(name, tarfile.REGTYPE, len(data)) + data + b"\0" * (-len(data) % 512)


def _chained(kind: bytes, count: int) -> bytes:
    """``count`` chained extension headers (GNU long name 'L' or PAX 'x'), then a member."""
    data, form = {
        tarfile.GNUTYPE_LONGNAME: (b"a.txt\0", tarfile.GNU_FORMAT),
        tarfile.XHDTYPE: (b"10 a=bcde\n", tarfile.USTAR_FORMAT),
    }[kind]
    info = tarfile.TarInfo("././@LongLink")
    info.type = kind
    info.size = len(data)
    return (info.tobuf(form) + data.ljust(512, b"\0")) * count + tar_of(
        [("a.txt", "file", b"a", 0o644)]
    )


def _long_name_of(size: int) -> bytes:
    """A GNU long-name header declaring ``size`` bytes, in a tiny archive."""
    return _header("././@LongLink", tarfile.GNUTYPE_LONGNAME, size) + (
        b"a\0".ljust(512, b"\0") + tar_of([("a.txt", "file", b"a", 0o644)])
    )


END = b"\0" * 1024
# One body per class of archive the helper cannot read or parse (what each raised in the helper
# at 5eee4d2d on CPython 3.12.4, the test interpreter; 3.13.15 is the guest's).
UNREADABLE = {
    # OSError EINVAL: the second run's memfd position is negative
    "sparse-negative-numbytes": _sparse([(0, -1024), (0, 10)], 10) + END,
    # accepted: tarfile reads a hole there; refused before extraction
    "sparse-negative-offset": _sparse([(-4096, 10)], 10) + END,
    "sparse-negative-realsize": _sparse([(0, 10)], -10) + END,
    # OSError EINVAL: the next header's position is negative (3.13.15: TarError)
    "negative-member-size": _header("a.bin", tarfile.REGTYPE, -1024) + END * 2,
    # TarError, OverflowError: a member declaring 2**63 bytes the archive does not hold is
    # unreadable, not too large (400 at 5eee4d2d too; a flagged probe)
    "truncated-member-of-2-63-bytes": _header("a.bin", tarfile.REGTYPE, 2**63) + END,
    # RecursionError: about 500 chained extension headers, on 3.12 to 3.14
    "500-gnu-long-names": _chained(tarfile.GNUTYPE_LONGNAME, 500),
    "500-pax-headers": _chained(tarfile.XHDTYPE, 500),
    # MemoryError and OverflowError: tarfile asks the memfd for the declared bytes at once
    # (3.12.4 and 3.14.4; 3.13.15 refuses it itself)
    "long-name-of-1-tib": _long_name_of(2**40),
    "long-name-of-2-70-bytes": _long_name_of(2**70),
}


@pytest.mark.parametrize("label", sorted(UNREADABLE))
def test_an_archive_the_helper_cannot_read_is_invalid_request(label):
    body = UNREADABLE[label]
    for archive in (body, gzip.compress(body)):
        with pytest.raises(ops.InvalidRequest):
            _check_upload(archive)


def test_one_extension_header_and_sparse_members_are_still_accepted():
    """The refusals above take nothing well formed: a member with one extension header (a GNU long
    name, or a PAX header with an accepted record), and a sparse member with a valid map (its
    manifest size is its realsize). A member has at most one extension header: two or
    ten chained headers, accepted at 8223ebdb, are refused."""
    _plain, entries = _check_upload(_chained(tarfile.GNUTYPE_LONGNAME, 1))
    assert [entry["path"] for entry in entries] == ["./a.txt"]
    pax = archives.pax_member([("path", "a.txt")], "ignored", b"a") + END
    assert [entry["path"] for entry in _check_upload(pax)[1]] == ["./a.txt"]
    for kind in (tarfile.GNUTYPE_LONGNAME, tarfile.XHDTYPE):
        for count in (2, 10):
            with pytest.raises(ops.InvalidRequest):
                _check_upload(_chained(kind, count))
    _plain, entries = _check_upload(_sparse([(0, 10), (100, 10)], 200) + END)
    assert (entries[0]["type"], entries[0]["size"]) == ("file", 200)


def test_a_sparse_members_realsize_counts_toward_the_expanded_cap():
    """A sparse member expands to its realsize. At 5eee4d2d a 4 GiB realsize in a tiny body was
    accepted, after the helper hashed 4 GiB of zeros."""
    huge = _sparse([(0, 10)], 4 << 30) + END
    assert len(gzip.compress(huge)) < 200
    for archive in (huge, gzip.compress(huge)):
        with pytest.raises(ops.UploadTooLarge):
            _check_upload(archive)
    cap = 1024 * 1024
    _check_upload(_sparse([(0, 10)], cap) + END, expanded_cap=cap)
    with pytest.raises(ops.UploadTooLarge):
        _check_upload(_sparse([(0, 10)], cap + 1) + END, expanded_cap=cap)
    # the members together: a regular file and a sparse member whose sizes pass the cap
    together = _regular("r.bin", b"r" * (cap // 2)) + _sparse([(0, 10)], cap // 2 + 1)
    with pytest.raises(ops.UploadTooLarge):
        _check_upload(together + END, expanded_cap=cap)
    _check_upload(together + END, expanded_cap=cap + 1)


@pytest.mark.asyncio
@pytest.mark.parametrize("label", sorted(UNREADABLE) + ["sparse-realsize-4-gib"])
async def test_an_unreadable_archive_is_refused_through_the_helper_and_the_app(
    tmp_path, label
):
    """The real helper process behind sandboxd's HTTP app, plain and gzipped: 400
    invalid_request (413 payload_too_large for a sparse realsize past the expanded cap), with
    no record, no copy and no memfd left. At 5eee4d2d the helper ended without its answer (503)
    or the archive was accepted."""
    if label == "sparse-realsize-4-gib":
        body, expected = _sparse([(0, 10)], 4 << 30) + END, (413, "payload_too_large")
    else:
        body, expected = UNREADABLE[label], (400, "invalid_request")
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        count, before = len(records(h)), _upload_memfds()
        for number, archive in enumerate((body, gzip.compress(body))):
            response = await client.put(
                "/tar", params=_upload_query(h, 0x90 + number), data=archive
            )
            answer = await response.json()
            assert (response.status, answer["error_code"]) == expected, answer
        assert len(records(h)) == count and h.uploads == []
        assert h.daemon._uploads == 0 and _upload_memfds() == before
    finally:
        await client.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# A replay waiting on a running upload holds its body, so it counts toward the 16-upload bound; a
# replay of a settled upload never waits -------------------


def _gated_file_copies(h: Harness, monkeypatch):
    """Hold every ``podman cp -`` of PUT /files until ``gate`` is set."""
    gate, state = asyncio.Event(), {"active": 0}
    original = h.podman.run

    async def run(*args, **kwargs):
        if args[:2] == ("cp", "-") and kwargs.get("timeout") == 300:
            state["active"] += 1
            try:
                await gate.wait()
                return await original(*args, **kwargs)
            finally:
                state["active"] -= 1
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.podman, "run", run)
    return gate, state


async def _replays(put, query: dict, body: bytes, count: int):
    """``count`` concurrent identical requests: those still waiting, once the ones refused at
    once (each 429 ``too_many_operations``) are in."""
    tasks = [asyncio.ensure_future(put(dict(query), body)) for _ in range(count)]
    for _ in range(50):
        await asyncio.sleep(0)
    for task in tasks:
        if task.done():
            error = task.exception()
            assert isinstance(error, ApiError), error
            assert (error.status, error.code) == (429, "too_many_operations")
    return [task for task in tasks if not task.done()]


@pytest.mark.asyncio
async def test_tar_replays_during_a_held_copy_count_toward_the_upload_bound(
    tmp_path, monkeypatch
):
    """Identical replays of an accepted PUT /tar whose copy is held count toward the 16-upload
    bound with the upload itself: 15 wait and 9 get 429 at once, as at bd55eb87 (at 5eee4d2d
    all 24 waited). The waiting ones get the stored result, with no second helper, copy or
    record. Once it has settled, a replay answers from its stored entry at once, even with the
    bound full."""
    h = Harness(tmp_path)
    await h.begin()
    spawned = _spied_helpers(h, monkeypatch)
    gate, state = _gated_copies(h, monkeypatch)
    body = gzip.compress(tar_of([("a.bin", "file", b"a" * 10_000, 0o644)]))
    query = _upload_query(h, 0xC0)
    first = asyncio.ensure_future(h.daemon.tar_put(dict(query), body))
    await _until(lambda: state["active"] == 1, rounds=5000)
    count = len(records(h))
    waiting = await _replays(h.daemon.tar_put, query, body, 24)
    assert len(waiting) == 15 and h.daemon._uploads == 16
    gate.set()
    original = await asyncio.wait_for(first, 10)
    assert await asyncio.gather(*waiting) == [original] * 15
    assert len(spawned) == 1 and len(h.uploads) == 1 and len(records(h)) == count + 1
    assert h.daemon._uploads == 0
    # the bound full again: another upload's copy held, with 15 replays of it waiting
    gate.clear()
    other_query = _upload_query(h, 0xC1)
    other = asyncio.ensure_future(h.daemon.tar_put(dict(other_query), body))
    await _until(lambda: state["active"] == 1, rounds=5000)
    held = await _replays(h.daemon.tar_put, other_query, body, 15)
    assert len(held) == 15 and h.daemon._uploads == 16
    assert await asyncio.wait_for(h.daemon.tar_put(dict(query), body), 1) == original
    gate.set()
    await asyncio.wait_for(asyncio.gather(other, *held), 10)
    assert h.daemon._uploads == 0 and len(spawned) == 2
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_file_replays_during_a_held_copy_count_toward_the_upload_bound(
    tmp_path, monkeypatch
):
    """PUT /files alike: identical replays of an accepted PUT /files whose copy is held count toward
    the 16-upload bound with the upload itself: 15 wait and 9 get 429 at once (at 5a1ca2a7 the new
    upload was outside the bound and 16 waited; at 5eee4d2d all 24 did). The waiting ones get the
    stored result with no second copy or record; a replay of the settled upload answers at once with
    the bound full."""
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_file_copies(h, monkeypatch)
    body = b"f" * 10_000
    query = h.query("/tmp/f.bin", rid="key:" + format(0xC10, "064x"))
    first = asyncio.ensure_future(h.daemon.file_put(dict(query), body))
    await _until(lambda: state["active"] == 1)
    count = len(records(h))
    waiting = await _replays(h.daemon.file_put, query, body, 24)
    assert len(waiting) == 15 and h.daemon._uploads == 16
    gate.set()
    original = await asyncio.wait_for(first, 10)
    assert await asyncio.gather(*waiting) == [original] * 15
    assert len(h.uploads) == 1 and len(records(h)) == count + 1
    assert h.daemon._uploads == 0
    gate.clear()
    other_query = h.query("/tmp/g.bin", rid="key:" + format(0xC11, "064x"))
    other = asyncio.ensure_future(h.daemon.file_put(dict(other_query), body))
    await _until(lambda: state["active"] == 1)
    held = await _replays(h.daemon.file_put, other_query, body, 15)
    assert len(held) == 15 and h.daemon._uploads == 16
    assert await asyncio.wait_for(h.daemon.file_put(dict(query), body), 1) == original
    gate.set()
    await asyncio.wait_for(asyncio.gather(other, *held), 10)
    assert h.daemon._uploads == 0 and len(h.uploads) == 2
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# Every request holding an upload body counts toward one bound: a new PUT /tar, a new PUT /files and
# a replay of either waiting on its running upload ------------------


def _new_file_put(h: Harness, number: int, body: bytes):
    query = h.query(f"/tmp/n{number}.bin", rid="key:" + format(0xD00 + number, "064x"))
    return query, asyncio.ensure_future(h.daemon.file_put(dict(query), body))


@pytest.mark.asyncio
async def test_new_file_uploads_and_waiting_replays_share_one_body_bound(
    tmp_path, monkeypatch
):
    """Ten new PUT /files uploads whose copies are held, then ten replays of one of them: six
    replays wait and four get 429 at once, so 16 requests hold a body. A new PUT /files or PUT
    /tar is then refused (429) though only ten operations are in flight, while an operation
    holding no upload body still runs (the 16-operation bound is separate). At 5a1ca2a7 the new
    uploads were outside the bound: all ten replays waited, and the new uploads were taken.
    """
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_file_copies(h, monkeypatch)
    spawned = _spied_helpers(h, monkeypatch)
    body = b"n" * 10_000
    originals = [_new_file_put(h, number, body) for number in range(10)]
    await _until(lambda: state["active"] == 10)
    assert h.daemon._uploads == 10 and h.daemon.in_flight == 10
    count = len(records(h))
    waiting = await _replays(h.daemon.file_put, originals[0][0], body, 10)
    assert len(waiting) == 6 and h.daemon._uploads == 16
    holders = [task for _query, task in originals] + waiting
    assert sum(not task.done() for task in holders) == 16
    for number in (10, 11):
        _query, refused = _new_file_put(h, number, body)
        with pytest.raises(ApiError) as caught:
            await asyncio.wait_for(refused, 1)
        assert (caught.value.status, caught.value.code) == (429, "too_many_operations")
    tar_body = gzip.compress(tar_of([("a.txt", "file", b"a", 0o644)]))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(_upload_query(h, 0xD0), tar_body)
    assert (caught.value.status, caught.value.code) == (429, "too_many_operations")
    assert spawned == [] and len(records(h)) == count and h.daemon.in_flight == 10
    # an operation holding no upload body is bounded by the in-flight operations only
    h.exec_scripts.append({"stdout": [b"ok"]})
    await h.daemon.exec(h.exec_body("free"))
    await _until(lambda: h.daemon.execs["free"].task.done())
    gate.set()
    results = await asyncio.wait_for(
        asyncio.gather(*(task for _query, task in originals)), 10
    )
    assert await asyncio.wait_for(asyncio.gather(*waiting), 10) == [results[0]] * 6
    assert h.daemon._uploads == 0 and len(h.uploads) == 10
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_sixteen_new_file_uploads_leave_no_room_for_replays(
    tmp_path, monkeypatch
):
    """The flagged probe: 16 new PUT /files uploads with held copies and 16 replays of one of
    them held 32 bodies at 5a1ca2a7. Now every replay gets 429 at once.
    """
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_file_copies(h, monkeypatch)
    body = b"x"
    originals = [_new_file_put(h, number, body) for number in range(16)]
    await _until(lambda: state["active"] == 16)
    assert await _replays(h.daemon.file_put, originals[0][0], body, 16) == []
    assert h.daemon._uploads == 16
    assert sum(not task.done() for _query, task in originals) == 16
    gate.set()
    await asyncio.wait_for(asyncio.gather(*(task for _query, task in originals)), 10)
    assert h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


@pytest.mark.asyncio
async def test_a_new_file_upload_counts_until_its_operation_ends(tmp_path, monkeypatch):
    """A caller that goes away while its PUT /files copy runs leaves the body with the running
    operation, so the upload still counts until that operation ends; a new upload refused by the
    gate never counts."""
    h = Harness(tmp_path)
    await h.begin()
    gate, state = _gated_file_copies(h, monkeypatch)
    _query, upload_task = _new_file_put(h, 0, b"c")
    await _until(lambda: state["active"] == 1)
    upload_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await upload_task
    assert h.daemon._uploads == 1 and h.daemon.in_flight == 1
    gate.set()
    await _until(lambda: h.daemon.in_flight == 0)
    assert h.daemon._uploads == 0
    await h.daemon.close(_close_body(h))
    _query, refused = _new_file_put(h, 1, b"c")
    with pytest.raises(ApiError) as caught:
        await refused
    assert (caught.value.status, caught.value.code) == (409, "sandbox_not_running")
    assert h.daemon._uploads == 0
    assert h.check()["state"] == "complete", h.check()


# upload archives through the real helper behind the HTTP app ------------------------------------


def _sparse_and_header_bodies() -> dict:
    bodies = {
        f"truncated-extension-{label}": (body, (400, "invalid_request"))
        for label, body in archives.TRUNCATED_EXTENSIONS.items()
    }
    bodies.update(
        {
            f"second-{label}": (body, (400, "invalid_request"))
            for label, body in archives.SECOND_POSITION.items()
        }
    )
    over = archives.sparse(
        "1.0", "s.bin", archives.runs_of(archives.CAP), 2 * archives.CAP
    )
    bodies["sparse-runs-past-the-cap"] = (over + END, (413, "payload_too_large"))
    return bodies


SPARSE_AND_HEADER_BODIES = _sparse_and_header_bodies()


@pytest.mark.asyncio
@pytest.mark.parametrize("label", sorted(SPARSE_AND_HEADER_BODIES))
async def test_sparse_and_header_refusals_through_the_helper_and_the_app(tmp_path, label):
    """The real helper process behind sandboxd's HTTP app, plain and gzipped: a truncated sparse
    extension block (503 at 5a1ca2a7, the helper ending with IndexError), a bad header or map
    after the first member (accepted at 5a1ca2a7 on 3.13.15, the guest's) and a sparse map past
    the cap (accepted) are refused with no record, no copy and no memfd left."""
    body, expected = SPARSE_AND_HEADER_BODIES[label]
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        count, before = len(records(h)), _upload_memfds()
        for number, archive in enumerate((body, gzip.compress(body))):
            response = await client.put(
                "/tar", params=_upload_query(h, 0xE0 + number), data=archive
            )
            answer = await response.json()
            assert (response.status, answer["error_code"]) == expected, answer
        assert len(records(h)) == count and h.uploads == []
        assert h.daemon._uploads == 0 and _upload_memfds() == before
    finally:
        await client.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# PAX and sparse headers through the real helper behind the HTTP app -----------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("label", sorted(archives.DIFFERENTIAL_BODIES))
async def test_differential_refusals_through_the_helper_and_the_app(tmp_path, label):
    """The real helper process behind sandboxd's HTTP app, plain and gzipped: an archive that
    tarfile and Go's archive/tar would read differently, or outside the accepted forms, is 400
    invalid_request with no record, no copy and no memfd left. At 8223ebdb several were
    accepted and handed to podman cp: GNU.sparse.name on a plain member '../escape.txt' (the
    minimal case), a global path header, chained headers, and on the guest's 3.13.15
    the members tarfile dropped after reading them."""
    body = archives.DIFFERENTIAL_BODIES[label]
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        count, before = len(records(h)), _upload_memfds()
        for number, archive in enumerate((body, gzip.compress(body))):
            response = await client.put(
                "/tar", params=_upload_query(h, 0xF0 + number), data=archive
            )
            answer = await response.json()
            assert (response.status, answer["error_code"]) == (400, "invalid_request")
        assert len(records(h)) == count and h.uploads == []
        assert h.daemon._uploads == 0 and _upload_memfds() == before
    finally:
        await client.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()


# A request counts toward the upload-body bound from before its body is read, while the body arrives
# ------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["/files", "/tar"])
async def test_requests_still_receiving_an_upload_body_count_toward_the_bound(
    tmp_path, route
):
    """16 requests whose bodies are still arriving hold the bound; a 17th gets 429
    too_many_operations at once, with its body unread (it answers while its client still
    holds the rest of the body) and no record. Once the 16 bodies arrive they complete, and the
    bound is free again. At 8223ebdb the handlers read the whole body before counting it, so
    the 16 receiving requests counted none (the earlier probes)."""
    h = Harness(tmp_path)
    await h.begin()
    server = TestServer(build_app(h.daemon))
    await server.start_server()
    release = asyncio.Event()

    async def slow_body():
        yield b"\0" * (64 * 1024)  # part of the body arrives, then the client stalls
        await release.wait()
        yield b"\0" * (64 * 1024)

    def query(number: int) -> dict:
        path = f"/tmp/r{number}.bin" if route == "/files" else "/tmp"
        return h.query(path, rid="key:" + format(0xE100 + number, "064x"))

    try:
        # the real client session (tests/fixtures/http.py patches aiohttp.ClientSession)
        async with aiohttp.client.ClientSession(
            connector=aiohttp.TCPConnector(limit=0)
        ) as session:
            receiving = [
                asyncio.ensure_future(
                    session.put(
                        server.make_url(route), params=query(number), data=slow_body()
                    )
                )
                for number in range(MAX_IN_FLIGHT)
            ]
            await _until(lambda: h.daemon._uploads == MAX_IN_FLIGHT, rounds=5000)
            count = len(records(h))
            late = await asyncio.wait_for(
                session.put(server.make_url(route), params=query(99), data=slow_body()),
                10,
            )
            answer = await late.json()
            late.release()
            assert (late.status, answer["error_code"]) == (429, "too_many_operations")
            assert not release.is_set() and not any(task.done() for task in receiving)
            assert h.daemon._uploads == MAX_IN_FLIGHT and len(records(h)) == count
            release.set()
            responses = await asyncio.wait_for(asyncio.gather(*receiving), 30)
            assert [response.status for response in responses] == [200] * MAX_IN_FLIGHT
            for response in responses:
                response.release()
        assert h.daemon._uploads == 0
    finally:
        release.set()
        await server.close()
    await h.daemon.close(_close_body(h))
    assert h.check()["state"] == "complete", h.check()

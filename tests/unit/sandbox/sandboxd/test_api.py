"""sandboxd's API core on a fake podman (every transcript is checked)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd.app import ApiError, build_app
from chutes_sandboxd.store import Store

from .harness import Harness, records, tar_of


async def _settle(harness: Harness, rounds: int = 20) -> None:
    for _ in range(rounds):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_open_then_begin_enters_the_first_phase_and_marks_the_candidate(tmp_path):
    h = Harness(tmp_path)
    response = await h.begin()
    assert response["phase"] == "agent" and response["candidate_started"] is True
    assert response["revision"] == 1
    assert h.ops() == [("open", "outcome"), ("begin", "accept"), ("begin", "outcome")]
    outcome = records(h)[-1]
    assert outcome["egress_phase"] == "agent" and outcome["candidate_started"] is True
    assert outcome["data"] == {
        "status": "completed",
        "phase": "agent",
        "candidate_started": True,
        "error_code": None,
    }
    assert h.link.calls == [("first", "agent", 1)]
    assert any(argv[6:7] == ["start"] for argv in h.spawned)
    assert h.check()["state"] == "incomplete"


@pytest.mark.asyncio
async def test_a_setup_plan_begins_in_setup_without_a_candidate(tmp_path):
    h = Harness(tmp_path, plan="setup")
    response = await h.begin()
    assert response["phase"] == "setup" and response["candidate_started"] is False


@pytest.mark.asyncio
async def test_before_the_begin_outcome_only_reads_begin_and_close_are_served(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body())
    assert caught.value.code == "sandbox_not_running"
    with pytest.raises(ApiError):
        await h.daemon.stat(h.query("/etc/hosts"))
    assert h.ops() == [("open", "outcome")]
    assert h.daemon.view()["state"] == "bootstrap"


@pytest.mark.asyncio
async def test_a_second_begin_is_refused(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    replay = await h.daemon.begin(
        {
            "request_id": f"begin:{h.sandbox_id}",
            "caller_kind": "service",
            "if_session_sha256": h.daemon.session_sha256,
        }
    )
    assert replay["records"]["outcome_seq"] == 2
    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "password",
                "if_session_sha256": h.daemon.session_sha256,
            }
        )
    assert caught.value.code == "request_id_reused"


@pytest.mark.asyncio
async def test_begin_with_another_session_digest_is_400(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "service",
                "if_session_sha256": "0" * 64,
            }
        )
    assert caught.value.status == 400 and caught.value.code == "invalid_request"


@pytest.mark.asyncio
async def test_stat_and_file_get_are_each_recorded(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/work/a.txt"] = tar_of([("a.txt", "file", b"hello\xff", 0o644)])
    stat = await h.daemon.stat(h.query("/work/a.txt"))
    assert (
        stat["exists"]
        and stat["is_file"]
        and stat["size"] == 6
        and stat["mode"] == 0o644
    )
    response, data, seq = await h.daemon.file_get(h.query("/work/a.txt"))
    assert data == b"hello\xff"
    assert response["sha256"] == hashlib.sha256(data).hexdigest()
    assert h.ops()[-4:] == [
        ("stat", "accept"),
        ("stat", "outcome"),
        ("file_get", "accept"),
        ("file_get", "outcome"),
    ]
    assert records(h)[seq]["data"]["sha256"] == response["sha256"]
    assert h.daemon.store.get_output(response["sha256"]) == data


@pytest.mark.asyncio
async def test_a_missing_path_is_a_completed_stat_with_exists_false(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    stat = await h.daemon.stat(h.query("/nope"))
    assert stat["exists"] is False and stat["size"] is None and stat["mode"] is None
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/nope"))
    assert caught.value.status == 404 and caught.value.code == "file_not_found"
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }


@pytest.mark.asyncio
async def test_file_get_of_a_directory_is_file_not_found(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/work"] = tar_of(
        [("work", "dir", b"", 0o755), ("work/a", "file", b"x", 0o644)]
    )
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/work"))
    assert caught.value.code == "file_not_found"
    assert h.copiers[-1].killed


@pytest.mark.asyncio
async def test_an_over_cap_file_get_is_413_with_an_outcome_and_no_bytes(
    tmp_path, monkeypatch
):
    import chutes_sandboxd.operations as operations

    monkeypatch.setattr(operations, "READ_CAP_BYTES", 1024)
    h = Harness(tmp_path)
    await h.begin()
    h.files["/big"] = tar_of([("big", "file", b"x" * 4096, 0o644)])
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/big"))
    assert caught.value.status == 413 and caught.value.code == "payload_too_large"
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "payload_too_large",
    }
    assert h.copiers[-1].bytes_read < 4096


@pytest.mark.asyncio
async def test_idempotency_same_body_stored_result_different_body_409(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.files["/a"] = tar_of([("a", "file", b"1", 0o600)])
    query = h.query("/a", rid="key:" + "a" * 64)
    first = await h.daemon.stat(query)
    count = len(records(h))
    again = await h.daemon.stat(dict(query))
    assert again == first and len(records(h)) == count
    with pytest.raises(ApiError) as caught:
        await h.daemon.stat({**query, "path": "/b"})
    assert caught.value.status == 409 and caught.value.code == "request_id_reused"


@pytest.mark.parametrize(
    "rid",
    [
        "exec:e1",
        "begin:3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b",
        "close:3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b",
        "key:" + "A" * 64,
        "self:3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b",
        "rid:x",
    ],
)
@pytest.mark.asyncio
async def test_request_id_prefixes_on_the_wrong_endpoint_are_400(tmp_path, rid):
    h = Harness(tmp_path)
    await h.begin()
    with pytest.raises(ApiError) as caught:
        await h.daemon.stat(h.query("/a", rid=rid))
    assert caught.value.status == 400
    assert h.ops()[-1] == ("begin", "outcome")


@pytest.mark.asyncio
async def test_begin_or_close_naming_another_sandbox_and_a_client_self_id(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    other = "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918"
    with pytest.raises(ApiError):
        await h.daemon.begin(
            {
                "request_id": f"begin:{other}",
                "caller_kind": "service",
                "if_session_sha256": h.daemon.session_sha256,
            }
        )
    for rid in (f"close:{other}", f"self:{h.sandbox_id}"):
        with pytest.raises(ApiError) as caught:
            await h.daemon.close(
                {"request_id": rid, "caller_kind": "password", "reason": "deleted"}
            )
        assert caught.value.status == 400
    assert h.ops() == [("open", "outcome")]


@pytest.mark.asyncio
async def test_an_exec_must_carry_its_own_exec_id(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    body = h.exec_body("e1")
    body["request_id"] = "exec:e2"
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(body)
    assert caught.value.status == 400


@pytest.mark.asyncio
async def test_one_exec_id_reused_with_another_body_is_exec_id_reused(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    await h.daemon.exec(h.exec_body("e1"))
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("e1", argv=["true"]))
    assert caught.value.code == "exec_id_reused"


@pytest.mark.parametrize(
    ("owner", "caller", "op", "allowed"),
    [
        ("password", "runner", "stat", False),
        ("password", "service", "stat", False),
        ("password", "password", "stat", True),
        ("runner", "password", "stat", False),
        ("runner", "runner", "stat", True),
    ],
)
@pytest.mark.asyncio
async def test_caller_kind_conflicts_and_the_service_scope(
    tmp_path, owner, caller, op, allowed
):
    h = Harness(tmp_path, caller_kind=owner)
    await h.begin()
    h.files["/a"] = tar_of([("a", "file", b"1", 0o600)])
    if allowed:
        await h.daemon.stat(h.query("/a", caller=caller))
    else:
        with pytest.raises(ApiError) as caught:
            await h.daemon.stat(h.query("/a", caller=caller))
        assert caught.value.status == 400


@pytest.mark.asyncio
async def test_service_may_begin_close_and_advance_to_closed_only(tmp_path):
    h = Harness(tmp_path, caller_kind="runner")
    await h.begin(caller="service")
    with pytest.raises(ApiError):
        await h.daemon.advance(
            {
                "request_id": "key:" + "1" * 64,
                "caller_kind": "service",
                "to": "grading",
                "if_revision": 1,
            }
        )
    response = await h.daemon.advance(
        {
            "request_id": "key:" + "2" * 64,
            "caller_kind": "service",
            "to": "closed",
            "if_revision": 1,
        }
    )
    assert response["phase"] == "closed"
    closed = await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "service",
            "reason": "deleted",
        }
    )
    assert h.check()["state"] == "complete"
    assert closed["close_seq"] == len(records(h)) - 1


@pytest.mark.asyncio
async def test_the_17th_operation_gets_429_and_no_record(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    for index in range(16):
        h.exec_scripts.append({"hang": True})
        await h.daemon.exec(h.exec_body(f"e{index}"))
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("e16"))
    assert caught.value.status == 429 and caught.value.code == "too_many_operations"
    assert len(records(h)) == count


@pytest.mark.asyncio
async def test_close_is_exempt_from_the_cap(tmp_path, monkeypatch):
    import chutes_sandboxd.close as close

    monkeypatch.setattr(close, "SETTLE_BOUND_SECONDS", 0.01)
    h = Harness(tmp_path)
    await h.begin()
    for index in range(16):
        h.exec_scripts.append({"hang": True})
        await h.daemon.exec(h.exec_body(f"e{index}"))
    result = await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    assert result["close_seq"] == len(records(h)) - 1
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["unknown_outcomes"] == 16


@pytest.mark.asyncio
async def test_base64_streams_round_trip_non_utf8_output(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    raw = bytes(range(256)) + b"\n\xff\xfe"
    h.exec_scripts.append({"stdout": [raw], "stderr": [b"\x80err"], "rc": 3})
    status, view = await h.daemon.exec(h.exec_body("bin", wait_seconds=5))
    assert status == 200
    assert base64.b64decode(view["stdout_b64"]) == raw
    assert base64.b64decode(view["stderr_b64"]) == b"\x80err"
    assert view["stdout"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert view["exit_code"] == 3
    assert view["records"]["outcome_seq"] == view["records"]["accept_seq"] + 1


@pytest.mark.asyncio
async def test_a_202_carries_the_accept_seq_and_polling_completes(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.exec_scripts.append({"hang": True})
    status, view = await h.daemon.exec(h.exec_body("slow"))
    assert status == 202 and view == {
        "exec_id": "slow",
        "state": "running",
        "records": {"accept_seq": 3},
    }
    accept = records(h)[3]
    assert accept["data"]["argv"] == ["bash", "-c", "echo ok"]
    assert accept["data"]["cwd"] is None and accept["data"]["user"] is None
    await _settle(h)
    h.processes[-1].finish(0)
    status, view = await h.daemon.exec_view(h.daemon.execs["slow"], 5)
    assert status == 200 and view["status"] == "completed"


@pytest.mark.asyncio
async def test_an_append_failure_means_nothing_runs(tmp_path):
    store = Store(tmp_path / "small", limit=200_000, reserve=100_000)
    h = Harness(tmp_path, store=store)
    await h.begin()
    store.used = store.line - 10
    spawned = len(h.spawned)
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("x"))
    # The records' line is a full transcript, 409 transcript_full
    assert caught.value.status == 409 and caught.value.code == "transcript_full"
    assert len(h.spawned) == spawned


@pytest.mark.asyncio
async def test_the_store_reserve_keeps_close_possible(tmp_path, monkeypatch):
    import chutes_sandboxd.close as close

    monkeypatch.setattr(close, "SETTLE_BOUND_SECONDS", 0.01)
    store = Store(tmp_path / "small", limit=400_000, reserve=100_000)
    h = Harness(tmp_path, store=store)
    await h.begin()
    for index in range(16):
        h.exec_scripts.append({"hang": True})
        await h.daemon.exec(h.exec_body(f"e{index}"))
    store.used = store.line
    with pytest.raises(ApiError) as caught:
        await h.daemon.stat(h.query("/a"))
    assert caught.value.code == "transcript_full"  # The records' line
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    bundle = h.check()
    assert bundle["state"] == "complete", bundle


@pytest.mark.asyncio
async def test_the_bootstrap_deadline_closes_start_failed(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    await _settle(h)
    h.clock.advance(h.session["bootstrap_deadline_seconds"] - 1)
    await _settle(h)
    assert h.ops() == [("open", "outcome")]
    h.clock.advance(1)
    for _ in range(50):
        await asyncio.sleep(0)
        if h.daemon.sequencer.closed:
            break
    bundle = h.check()
    assert bundle["state"] == "complete" and bundle["close_reason"] == "start_failed"
    assert records(h)[1]["request_id"] == f"self:{h.sandbox_id}"


@pytest.mark.asyncio
async def test_the_lifetime_closes_lifetime_expired(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    await _settle(h)
    h.clock.advance(h.session["lifetime_max_seconds"])
    for _ in range(50):
        await asyncio.sleep(0)
        if h.daemon.sequencer.closed:
            break
    bundle = h.check()
    assert (
        bundle["state"] == "complete" and bundle["close_reason"] == "lifetime_expired"
    )


def test_the_self_check_refuses_a_readable_boot_key_or_visible_tsm(tmp_path):
    key = tmp_path / "server.key"
    tsm = tmp_path / "tsm"
    root = tmp_path / "root"  # no TEE device nodes (test_self_check.py covers them)
    sandboxd_config.self_check(key, tsm, root=root)
    key.write_text("secret")
    with pytest.raises(sandboxd_config.LaunchError):
        sandboxd_config.self_check(key, tsm, root=root)
    key.unlink()
    # configfs-tsm as the kernel shows it: the report entry is the interface.
    (tsm / "report").mkdir(parents=True)
    with pytest.raises(sandboxd_config.LaunchError):
        sandboxd_config.self_check(key, tsm, root=root)
    (tsm / "report").rmdir()
    (tsm / "other").mkdir()
    with pytest.raises(sandboxd_config.LaunchError):
        sandboxd_config.self_check(key, tsm, root=root)


def test_the_self_check_passes_under_its_own_inaccessible_paths(tmp_path):
    """systemd's InaccessiblePaths= masks a directory with an empty mode-000 directory; the path
    still exists."""
    certs = tmp_path / "certs"
    tsm = tmp_path / "tsm"
    root = tmp_path / "root"
    for masked in (certs, tsm):
        masked.mkdir()
        masked.chmod(0)
    try:
        assert os.path.lexists(tsm)
        sandboxd_config.self_check(certs / "server.key", tsm, root=root)
        assert sandboxd_config.tsm_visible(tsm) is False
    finally:
        for masked in (certs, tsm):
            masked.chmod(0o700)
    # root sees the masked directory as empty (DAC override): still not visible
    assert sandboxd_config.tsm_visible(tsm) is False
    sandboxd_config.self_check(certs / "server.key", tsm, root=root)


@pytest.mark.asyncio
async def test_a_refused_advance_opens_no_egress_window(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    for index in range(16):
        h.exec_scripts.append({"hang": True})
        await h.daemon.exec(h.exec_body(f"e{index}"))
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(
            {
                "request_id": "key:" + "9" * 64,
                "caller_kind": "password",
                "to": "grading",
                "if_revision": 1,
            }
        )
    assert caught.value.status == 429
    assert h.link.windows == 0


# the 64 MiB cap, exactly, and no cached upload body ----------


def _http(h):
    # aiohttp.test_utils is imported at module import: tests/fixtures/http.py patches
    # aiohttp.ClientSession during each test, and a first import then would bind the mock.
    return TestClient(TestServer(build_app(h.daemon)))


@pytest.mark.asyncio
async def test_exactly_64_mib_is_accepted_and_one_byte_more_is_413(tmp_path):
    from chutes_sandboxd.app import JSON_BODY_BYTES, MAX_BODY_BYTES

    assert MAX_BODY_BYTES == 64 * 1024**2
    h = Harness(tmp_path)
    await h.begin()
    client = _http(h)
    await client.start_server()
    try:
        exact = b"\x5a" * MAX_BODY_BYTES
        response = await client.put(
            "/files", params=h.query("/tmp/exact.bin"), data=exact
        )
        assert response.status == 200, await response.text()
        assert (await response.json())["size"] == MAX_BODY_BYTES
        before = len(records(h))
        response = await client.put(
            "/files", params=h.query("/tmp/over.bin"), data=exact + b"\x5a"
        )
        assert response.status == 413
        assert (await response.json())["error_code"] == "payload_too_large"
        # A JSON route: its own cap, 2 MiB, is read (and is not a JSON object: 400); one more byte
        # is 413.
        response = await client.post(
            "/exec",
            data=b" " * JSON_BODY_BYTES,
            headers={"Content-Type": "application/json"},
        )
        assert (response.status, (await response.json())["error_code"]) == (
            400,
            "invalid_request",
        )
        response = await client.post(
            "/exec",
            data=b" " * (JSON_BODY_BYTES + 1),
            headers={"Content-Type": "application/json"},
        )
        assert (response.status, (await response.json())["error_code"]) == (
            413,
            "payload_too_large",
        )
        assert len(records(h)) == before
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_a_chunked_upload_over_64_mib_is_413_with_no_record(
    tmp_path, monkeypatch
):
    import chutes_sandboxd.app as sandboxd_app

    monkeypatch.setattr(sandboxd_app, "MAX_BODY_BYTES", 1024)
    h = Harness(tmp_path)
    await h.begin()
    client = _http(h)
    await client.start_server()

    async def chunks(total):
        for _ in range(total // 256):
            yield b"c" * 256

    try:
        before = len(records(h))
        response = await client.put(
            "/files", params=h.query("/tmp/c.bin"), data=chunks(1280)
        )
        assert response.status == 413
        assert len(records(h)) == before and h.daemon._uploads == 0
        response = await client.put(
            "/files", params=h.query("/tmp/c.bin"), data=chunks(1024)
        )
        assert response.status == 200
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("route", ["/files", "/tar"])
async def test_an_upload_body_is_not_kept_on_the_request_after_its_response(
    tmp_path, route
):
    """The body is read into a local buffer, so the request an idle keep-alive connection still
    references holds no cached copy."""
    h = Harness(tmp_path)
    await h.begin()
    seen = []
    receive = h.daemon.receive_upload

    async def spy(request):
        seen.append(request)
        return await receive(request)

    h.daemon.receive_upload = spy
    client = _http(h)
    await client.start_server()
    try:
        body = (
            b"b" * 300_000
            if route == "/files"
            else tar_of([("a.txt", "file", b"b" * 300_000, 0o644)])
        )
        path = "/tmp/n5.bin" if route == "/files" else "/tmp"
        response = await client.put(route, params=h.query(path), data=body)
        assert response.status == 200, await response.text()
        await response.read()  # the connection stays open and idle in the client's pool
        (request,) = seen
        assert getattr(request, "_read_bytes", None) is None
        assert request.content.at_eof()
    finally:
        await client.close()

"""sandboxd's runner mode and SL-19.

A runner TD's sandboxd (session v4, role ``runner``, always isolated) opens the sealed release once,
serves the handover once, takes the runner's records through SL-19's intake only (envelope, size,
kinds, pairing, order), signs them in its one chain as ``chutes.sandbox-record.v4``, refuses every
data endpoint with 409 ``role_refused`` before any record, records ``runner_exit`` and settles open
runner accepts on S1 and S2, never powers the TD off and keeps serving its evidence reads. Every
runner transcript a test makes is checked with ``check_bundle_v2`` (which walks v4 runner chains);
every golden runner chain of the v3 corpus (the ``sandbox_runner_v3``) is replayed through it over
the same session as v4 (``as_v4``): each record is the golden one in record v4 (its schema, its
session's digest, the isolated boundary in ``open`` and the release sealed to that session).
Function-based tests.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import tempfile
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import close as closing
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd import runner_link
from chutes_sandboxd.app import ApiError, build_app
from chutes_sandboxd.sequencer import TranscriptUnavailable

from .harness import (
    CORPUS,
    FIXTURES,
    GEN,
    RUNNER_CREDENTIAL,
    RUNNER_PROVIDER_KEY,
    SCENARIOS,
    FakeLink,
    Harness,
    RunnerHarness,
    as_v4,
    records,
)

H = hashlib.sha256(b"runner link").hexdigest()
GOLDEN = FIXTURES / "sandbox_runner_v3" / "golden"
INTAKE = FIXTURES / "sandbox_runner_v1" / "intake_lines.jsonl"


async def _until(predicate, rounds=2000):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


def _closed(h) -> bool:
    return h.daemon.sequencer.closed


def _run_open(**over) -> dict:
    return CORPUS._run_open_data(**over)


def _model_accept(call_id: str) -> dict:
    return {
        "call_id": call_id,
        "purpose": "chat",
        "method": "POST",
        "logical_call_id": f"l-{call_id}",
        "wire_attempt": 1,
        "trial_id": "trial-1",
        "attempt": 1,
        "provider": "chutes",
        "url": "https://llm.chutes.ai/v1/chat/completions",
        "request_sha256": H,
        "request_bytes": 100,
        "reserved": {"requests": 1, "tokens": 1000},
    }


def _close_body(h, caller="service", reason="deleted") -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": caller,
        "reason": reason,
    }


async def _started(tmp_path, **kwargs) -> RunnerHarness:
    h = RunnerHarness(tmp_path, **kwargs)
    await h.begin()
    return h


def _dump(h) -> bytes:
    return b"".join(ss.canonical(entry) for entry in h.daemon.sequencer.entries)


# begin with the release -------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_begin_opens_the_release_and_records_only_its_digest(tmp_path):
    h = RunnerHarness(tmp_path)
    release = h.release()
    response = await h.begin(release=release)
    assert response["phase"] == "agent" and response["candidate_started"] is True
    assert h.ops() == [("open", "outcome"), ("begin", "accept"), ("begin", "outcome")]
    accept = records(h)[1]
    assert accept["data"] == {
        "if_session_sha256": h.daemon.session_sha256,
        "release_sha256": ss.release_sha256(release),
        "provider": "chutes",
        "key_generation": 1,
    }
    assert {r["schema"] for r in records(h)} == {ss.RECORD_SCHEMA_V4}
    dump = _dump(h)
    for secret in (RUNNER_CREDENTIAL, RUNNER_PROVIDER_KEY, release["ciphertext"]):
        assert secret.encode() not in dump
    assert h.runner.holds_plaintext
    assert h.check_v2()["state"] == "incomplete" and h.check_v2()["failure"] is None


@pytest.mark.asyncio
async def test_an_oracle_runner_begin_names_no_provider(tmp_path):
    h = RunnerHarness(tmp_path, provider=None, label="harness/oracle")
    await h.begin()
    assert records(h)[1]["data"]["provider"] is None
    assert records(h)[1]["data"]["key_generation"] is None
    reply = await h.line({"op": "handover"})
    assert reply["credential"] == RUNNER_CREDENTIAL
    assert reply["provider"] is None and reply["provider_key"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["no_release", "extra_key"])
async def test_a_runner_begin_without_exactly_its_keys_is_400_before_any_record(
    tmp_path, change
):
    h = RunnerHarness(tmp_path)
    await h.daemon.open()
    body = h.begin_body()
    if change == "no_release":
        del body["release"]
    else:
        body["extra"] = 1
    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(body)
    assert (caught.value.status, caught.value.code) == (400, "invalid_request")
    assert h.ops() == [("open", "outcome")]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case, reason",
    [
        ("another_session", "sandbox"),
        ("tampered_header", "run"),
        ("garbage_ciphertext", "malformed"),
        ("wrong_ciphertext", "decrypt"),
    ],
)
async def test_a_refused_release_is_400_before_any_record_and_a_good_one_then_opens(
    tmp_path, case, reason
):
    h = RunnerHarness(tmp_path)
    await h.daemon.open()
    release = h.release()
    if case == "another_session":
        other, *_rest = CORPUS.make_runner_session(
            sandbox_id=CORPUS.uuid_from("harness/other-runner"),
            label="harness/other-runner",
        )
        release = h.release(session=other)
    elif case == "tampered_header":
        release["header"] = dict(release["header"], run_id="run-other")
    elif case == "garbage_ciphertext":
        release["ciphertext"] = "not base64!"
    else:
        raw = bytearray(base64.b64decode(release["ciphertext"]))
        raw[0] ^= 1
        release["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(h.begin_body(release))
    assert (caught.value.status, caught.value.code) == (400, "invalid_request")
    assert f"({reason})" in caught.value.message
    assert h.ops() == [("open", "outcome")]
    assert not h.runner.holds_plaintext and not h.runner.opened
    await h.daemon.begin(h.begin_body())
    assert h.ops()[-2:] == [("begin", "accept"), ("begin", "outcome")]


@pytest.mark.asyncio
async def test_a_resent_begin_opens_the_release_once(tmp_path, monkeypatch):
    """The sandbox-api resends an identical begin after a lost reply; the release is opened once."""
    opened = []
    original = ss.open_release

    def counting(*args, **kwargs):
        opened.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(ss, "open_release", counting)
    h = RunnerHarness(tmp_path)
    await h.daemon.open()
    body = h.begin_body()
    first = await h.daemon.begin(body)
    second = await h.daemon.begin(dict(body))
    assert first == second and len(opened) == 1
    assert [op for op in h.ops() if op[0] == "begin"] == [
        ("begin", "accept"),
        ("begin", "outcome"),
    ]
    # A resend with another release is a changed request: 409, and the held plaintext stays.
    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(h.begin_body(h.release(ephemeral="harness/other")))
    assert caught.value.code == "request_id_reused"
    assert h.runner.holds_plaintext and len(opened) == 1


@pytest.mark.asyncio
async def test_concurrent_identical_begins_open_the_release_once(tmp_path, monkeypatch):
    opened = []
    original = ss.open_release

    def counting(*args, **kwargs):
        opened.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(ss, "open_release", counting)
    h = RunnerHarness(tmp_path)
    await h.daemon.open()
    body = h.begin_body()
    first, second = await asyncio.gather(h.daemon.begin(body), h.daemon.begin(body))
    assert first == second and len(opened) == 1
    assert [op for op in h.ops() if op[0] == "begin"] == [
        ("begin", "accept"),
        ("begin", "outcome"),
    ]
    assert h.check_v2()["failure"] is None


@pytest.mark.asyncio
async def test_a_begin_in_a_sandbox_role_refuses_a_release(tmp_path):
    h = Harness(tmp_path)
    await h.daemon.open()
    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "service",
                "if_session_sha256": h.daemon.session_sha256,
                "release": {"header": {}, "ciphertext": ""},
            }
        )
    assert (caught.value.status, caught.value.code) == (400, "invalid_request")
    assert h.ops() == [("open", "outcome")]
    assert h.daemon.runner is None and not h.daemon.runner_role


# the handover -------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_handover_is_served_once_and_writes_no_record(tmp_path):
    h = await _started(tmp_path)
    before = len(records(h))
    reply = await h.line({"op": "handover"})
    assert set(reply) == {
        "session",
        "session_sha256",
        "run_spec_sha256",
        "api",
        "platform_endpoints",
        "credential",
        "provider",
        "provider_key",
    }
    assert reply["session"] == h.session
    assert reply["session_sha256"] == h.daemon.session_sha256
    assert reply["run_spec_sha256"] == h.session["run_spec_sha256"]
    assert reply["api"] == {
        "url": "https://198.51.100.10:9443",
        "ca_pem": h.runner.material["api"]["ca_pem"],
    }
    assert reply["credential"] == RUNNER_CREDENTIAL
    assert (reply["provider"], reply["provider_key"]) == ("chutes", RUNNER_PROVIDER_KEY)
    again = await h.line({"op": "handover"})
    assert again["error_code"] == "handover_taken"
    assert len(records(h)) == before


def _short_socket(h) -> None:
    directory = Path(tempfile.mkdtemp(prefix="r", dir=os.environ.get("TMPDIR")))
    h.runner.socket_path = directory / "sandboxd.sock"


@pytest.mark.asyncio
async def test_the_handover_plaintext_is_dropped_once_the_reply_is_written(tmp_path):
    h = await _started(tmp_path)
    _short_socket(h)
    await h.runner.serve()
    try:
        assert os.stat(h.runner.socket_path).st_mode & 0o777 == 0o666
        reader, writer = await asyncio.open_unix_connection(str(h.runner.socket_path))
        writer.write(b'{"op":"handover"}\n')
        await writer.drain()
        reply = json.loads(await reader.readline())
        assert reply["credential"] == RUNNER_CREDENTIAL
        await _until(lambda: not h.runner.holds_plaintext)
        writer.write(b'{"op":"handover"}\n')
        await writer.drain()
        assert json.loads(await reader.readline())["error_code"] == "handover_taken"
        writer.close()
    finally:
        h.runner.server.close()
        await h.runner.server.wait_closed()


@pytest.mark.asyncio
async def test_a_peer_that_is_not_the_runner_is_closed_unanswered(tmp_path):
    h = await _started(tmp_path)
    h.runner._peer_ok = lambda writer: False
    _short_socket(h)
    await h.runner.serve()
    try:
        reader, writer = await asyncio.open_unix_connection(str(h.runner.socket_path))
        writer.write(b'{"op":"handover"}\n')
        try:
            await writer.drain()
            unanswered = await reader.read()
        except ConnectionResetError:  # closed with the line unread
            unanswered = b""
        assert unanswered == b""
        assert h.runner.holds_plaintext and not h.runner.handed_over
    finally:
        h.runner.server.close()
        await h.runner.server.wait_closed()


@pytest.mark.asyncio
async def test_lines_wait_for_the_begin_outcome(tmp_path):
    h = RunnerHarness(tmp_path)
    await h.daemon.open()
    pending = asyncio.ensure_future(h.line({"op": "handover"}))
    await asyncio.sleep(0)
    assert not pending.done()
    await h.begin()
    reply = await pending
    assert reply["credential"] == RUNNER_CREDENTIAL


@pytest.mark.asyncio
async def test_after_a_failed_begin_every_line_is_closed_and_the_plaintext_dropped(
    tmp_path,
):
    h = RunnerHarness(tmp_path)
    h.fail_start = True
    await h.daemon.open()
    pending = asyncio.ensure_future(h.line({"op": "handover"}))
    with pytest.raises(ApiError):
        await h.daemon.begin(h.begin_body())
    assert (await pending)["error_code"] == "closed"
    assert not h.runner.holds_plaintext
    assert (await h.append("run_open", "event", _run_open()))["error_code"] == "closed"
    result = h.check_v2()
    assert result["state"] == "complete" and result["close_reason"] == "start_failed"
    assert result["runner_exit"] is None


@pytest.mark.asyncio
async def test_a_close_before_begin_answers_waiting_lines_closed(tmp_path):
    h = RunnerHarness(tmp_path)
    await h.daemon.open()
    pending = asyncio.ensure_future(h.line({"op": "handover"}))
    await h.daemon.close(_close_body(h))
    assert (await pending)["error_code"] == "closed"
    assert h.check_v2()["state"] == "complete"


# intake: the corpus lines, the line bound, the paste exec -----------------------------------------


def _intake_cases() -> dict:
    cases: dict = {}
    for raw in INTAKE.read_text("utf-8").splitlines():
        step = json.loads(raw)
        cases.setdefault(step["case"], []).append(step)
    return cases


INTAKE_CASES = _intake_cases()


def _open_runner_accepts(h) -> list:
    closed = {
        r["data"]["call_id"]
        for r in records(h)
        if r["stage"] == "outcome" and r["observer"] == "runner"
    }
    return [
        (r["data"]["call_id"], r["op"])
        for r in records(h)
        if r["observer"] == "runner"
        and r["stage"] == "accept"
        and r["data"]["call_id"] not in closed
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("case", sorted(INTAKE_CASES))
async def test_the_intake_lines_replay_through_sandboxd(tmp_path, case):
    """Every line of ``intake_lines.jsonl`` against a runner TD's sandboxd: accepted lines get
    the next seq and the chain's head; refused ones get their code before any record."""
    h = await _started(tmp_path)
    exited = False
    for step in INTAKE_CASES[case]:
        if step.get("event") == "runner_exit":
            expected = [(call_id, kind) for call_id, kind, _seq in step["expect"]]
            assert _open_runner_accepts(h) == expected
            h.container.exit(0)
            await _until(lambda: _closed(h))
            settled = [
                (r["data"]["call_id"], r["op"])
                for r in records(h)
                if ss.is_settlement(r)
            ]
            assert settled == expected
            exited = True
            continue
        line = (
            step["line"].encode("utf-8")
            if "line" in step
            else base64.b64decode(step["line_b64"])
        )
        before = len(records(h))
        reply = await h.line(line)
        if step["expect"] == "ok":
            if json.loads(line).get("op") == "handover":
                assert reply["credential"] == RUNNER_CREDENTIAL
                assert len(records(h)) == before
            else:
                appended = records(h)[-1]
                assert reply == {
                    "seq": before,
                    "chain_sha256": h.daemon.sequencer.prev,
                    "mono_start_ns": appended["mono_start_ns"],
                    "mono_end_ns": appended["mono_end_ns"],
                    "wall_time": appended["wall_time"],
                }
                assert appended["observer"] == "runner"
        else:
            assert reply.get("error_code") == step["expect"], (step, reply)
            assert len(records(h)) == before, step
    if not exited:
        await h.daemon.close(_close_body(h))
    result = h.check_v2()
    assert result["state"] == "complete", result


@pytest.mark.asyncio
async def test_an_append_reply_carries_the_records_signed_timing(tmp_path):
    """An accepted append's reply is ``APPEND_REPLY_KEYS``: the record's seq, the chain's head, and
    the ``mono_start_ns``, ``mono_end_ns`` and ``wall_time`` the sequencer signed in that record
    (the runner keeps them with its copy, so its in-run latency re-runs read the values J10 reads;
    no other field of the record leaves sandboxd in the reply). ``mono_start_ns`` is when the line
    was received, at or before ``mono_end_ns``."""
    h = await _started(tmp_path)
    handover, run_open = [step for step in INTAKE_CASES["legal_run"] if "line" in step][
        :2
    ]
    assert json.loads(run_open["line"])["kind"] == "run_open"
    await h.line(handover["line"].encode("utf-8"))
    before = len(records(h))
    reply = await h.line(run_open["line"].encode("utf-8"))
    assert tuple(reply) == runner_link.APPEND_REPLY_KEYS
    appended = records(h)[-1]
    assert reply["seq"] == before == appended["seq"]
    assert reply["chain_sha256"] == h.daemon.sequencer.prev
    for name in ("mono_start_ns", "mono_end_ns", "wall_time"):
        assert reply[name] == appended[name]
    assert reply["mono_start_ns"] <= reply["mono_end_ns"]
    assert runner_link.append_reply(appended, "0" * 64) == {
        **reply,
        "chain_sha256": "0" * 64,
    }


def test_the_intake_fixture_names_every_refusal_sandboxd_answers():
    expects = {
        step["expect"]
        for steps in INTAKE_CASES.values()
        for step in steps
        if isinstance(step["expect"], str)
    }
    assert {"ok", "invalid_record", "closed"} <= expects


@pytest.mark.asyncio
async def test_a_line_of_exactly_256_kib_is_accepted_and_one_byte_more_refused(
    tmp_path,
):
    h = await _started(tmp_path)
    exact = CORPUS._padded_run_open(ss.MAX_RUNNER_LINE_BYTES).encode()
    over = CORPUS._padded_run_open(ss.MAX_RUNNER_LINE_BYTES + 1).encode()
    assert (len(exact), len(over)) == (262144, 262145)
    before = len(records(h))
    refused = await h.line(over)
    assert refused["error_code"] == "invalid_record" and len(records(h)) == before
    accepted = await h.line(exact)
    assert accepted["seq"] == before


@pytest.mark.asyncio
async def test_the_socket_reader_bounds_a_line_without_buffering_past_it():
    reader = asyncio.StreamReader()
    exact = b"a" * runner_link.MAX_LINE
    reader.feed_data(exact + b"\n" + b"b" * (runner_link.MAX_LINE + 1) + b"\n{}\n")
    reader.feed_eof()
    lines = [line async for line in runner_link.read_lines(reader)]
    assert lines == [exact, None, b"{}"]


@pytest.mark.asyncio
async def test_a_line_over_the_bound_on_the_socket_is_invalid_record(tmp_path):
    h = await _started(tmp_path)
    _short_socket(h)
    await h.runner.serve()
    try:
        reader, writer = await asyncio.open_unix_connection(
            str(h.runner.socket_path), limit=1 << 20
        )
        before = len(records(h))
        over = CORPUS._padded_run_open(ss.MAX_RUNNER_LINE_BYTES + 1).encode()
        writer.write(over + b"\n")
        await writer.drain()
        assert json.loads(await reader.readline())["error_code"] == "invalid_record"
        assert len(records(h)) == before
        exact = CORPUS._padded_run_open(ss.MAX_RUNNER_LINE_BYTES).encode()
        writer.write(exact + b"\n")
        await writer.drain()
        assert json.loads(await reader.readline())["seq"] == before
        writer.close()
    finally:
        h.runner.server.close()
        await h.runner.server.wait_closed()


@pytest.mark.asyncio
async def test_the_terminus_paste_exec_golden_vector_fits_under_1_kib(tmp_path):
    golden = json.loads((GOLDEN / "GT-05.json").read_text("utf-8"))
    accepts = [
        e["record"]
        for e in golden["view"]["runner"]["records"]
        if e["record"]["observer"] == "runner"
        and e["record"]["op"] == "sandbox_call"
        and e["record"]["stage"] == "accept"
        and e["record"]["data"]["op"] == "exec"
        and e["record"]["data"]["params"]["argv"]["argv_bytes"] > 65536
    ]
    assert accepts, "GT-05 holds the paste exec"
    line = ss.canonical(
        {
            "op": "append",
            "kind": "sandbox_call",
            "stage": "accept",
            "data": accepts[0]["data"],
        }
    )
    assert len(line) < 1024
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    reply = await h.line(line)
    assert reply["seq"] == len(records(h)) - 1


@pytest.mark.asyncio
async def test_intake_does_not_validate_content_but_the_chain_lists_it(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    raw = await h.append(
        "sandbox_call",
        "accept",
        {"call_id": "c-raw", "params": {"argv": ["bash", "-c", "x"]}},
    )
    assert "seq" in raw
    await h.daemon.close(_close_body(h))
    result = h.check_v2()
    assert result["state"] == "complete"
    assert raw["seq"] in [f["seq"] for f in result["content_failures"]]


@pytest.mark.asyncio
async def test_the_store_reserve_line_refuses_an_append_with_no_record(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    h.store.used = h.store.line - 10
    before = len(records(h))
    reply = await h.append("model_call", "accept", _model_accept("m-1"))
    assert reply["error_code"] == "transcript_unavailable"
    assert len(records(h)) == before
    # The refusal left the legal order unchanged: the call id is still free.
    h.store.used = 0
    assert "seq" in await h.append("model_call", "accept", _model_accept("m-1"))


# finishing: S1, S2, SIGTERM ---------------------------------------------------------------------


def _tail(h, n):
    return [(r["op"], r["stage"], r["observer"]) for r in records(h)[-n:]]


def _no_poweroff(h) -> None:
    assert not any("poweroff" in " ".join(argv) for argv in h.spawned)


@pytest.mark.asyncio
async def test_s1_the_runner_exits_then_the_td_closes_itself_runner_exited(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    accept = await h.append("model_call", "accept", _model_accept("m-1"))
    assert h.runner.holds_plaintext  # never handed over
    h.container.exit(3, oom=True)
    await _until(lambda: _closed(h))
    assert not h.runner.holds_plaintext  # dropped at runner_exit
    assert _tail(h, 6) == [
        ("runner_exit", "event", "sandboxd"),
        ("close", "accept", "sandboxd"),
        ("model_call", "outcome", "sandboxd"),
        ("egress_summary", "outcome", "egress"),
        ("egress_health", "outcome", "egress"),
        ("close", "outcome", "sandboxd"),
    ]
    exit_record, close_accept, settlement = records(h)[-6:-3]
    assert exit_record["data"] == {"exit_code": 3, "oom_kill": True, "cause": "exited"}
    assert close_accept["request_id"] == f"self:{h.sandbox_id}"
    assert close_accept["caller_kind"] is None
    assert close_accept["data"] == {"reason": "runner_exited"}
    assert settlement["data"] == {
        "call_id": "m-1",
        "status": "outcome_unknown",
        "settled_by": "sandboxd",
        "cause": "runner_exit",
    }
    assert accept["seq"] < settlement["seq"]
    result = h.check_v2()
    assert result["state"] == "complete", result
    assert result["close_reason"] == "runner_exited" and result["unknown_outcomes"] == 1
    assert records(h)[-1]["data"]["unknown_outcomes"] == 1
    _no_poweroff(h)
    assert (await h.append("trial_open", "event", {}))["error_code"] == "closed"
    # A requested close after the TD's own close answers that close's outcome, recording nothing
    # (409 before)
    count = len(records(h))
    assert await h.daemon.close(_close_body(h)) == {
        "close_seq": count - 1,
        "head_sha256": h.daemon.sequencer.prev,
    }
    assert len(records(h)) == count


@pytest.mark.asyncio
async def test_a_runner_outcome_unknown_is_not_counted_by_the_close(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    await h.append("model_call", "accept", _model_accept("m-1"))
    await h.append(
        "model_call",
        "outcome",
        {"call_id": "m-1", "status": "outcome_unknown"},
    )
    h.container.exit(0)
    await _until(lambda: _closed(h))
    assert records(h)[-1]["data"]["unknown_outcomes"] == 0
    assert h.check_v2()["state"] == "complete"


@pytest.mark.asyncio
async def test_s2_a_requested_close_stops_the_runner_then_records_its_exit(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    await h.append("model_call", "accept", _model_accept("m-1"))
    h.container.hold = True
    task = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: h.container.signals == ["stop"])
    # Until its exit the runner may still append.
    late = await h.append("model_call", "accept", _model_accept("m-2"))
    assert "seq" in late
    h.container.exit(143)
    await task
    stop = [argv for argv in h.spawned if "stop" in argv]
    assert stop and "--time=10" in stop[0]
    assert _tail(h, 8) == [
        ("close", "accept", "sandboxd"),
        ("model_call", "accept", "runner"),
        ("runner_exit", "event", "sandboxd"),
        ("model_call", "outcome", "sandboxd"),
        ("model_call", "outcome", "sandboxd"),
        ("egress_summary", "outcome", "egress"),
        ("egress_health", "outcome", "egress"),
        ("close", "outcome", "sandboxd"),
    ]
    exit_record = records(h)[-6]
    assert exit_record["data"] == {
        "exit_code": None,
        "oom_kill": False,
        "cause": "close",
    }
    settlements = [r for r in records(h) if ss.is_settlement(r)]
    assert [r["data"]["call_id"] for r in settlements] == ["m-1", "m-2"]
    assert {r["data"]["cause"] for r in settlements} == {"close"}
    result = h.check_v2()
    assert result["state"] == "complete" and result["close_reason"] == "deleted"
    assert result["runner_exit"]["cause"] == "close"
    _no_poweroff(h)


@pytest.mark.asyncio
async def test_s2_the_lifetime_stops_the_runner_and_closes_lifetime_expired(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    lifetime = h.session["lifetime_max_seconds"]
    await _until(lambda: any(deadline == lifetime for deadline, _f in h.clock.waiters))
    h.clock.advance(h.session["lifetime_max_seconds"])
    await _until(lambda: _closed(h))
    assert h.container.signals[:1] == ["stop"]
    result = h.check_v2()
    assert (
        result["state"] == "complete" and result["close_reason"] == "lifetime_expired"
    )
    assert result["runner_exit"]["cause"] == "close"


@pytest.mark.asyncio
async def test_sigterm_kills_the_runner_at_once_and_closes_monitor_lost(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    assert h.container.signals[:1] == ["kill"]
    result = h.check_v2()
    assert result["state"] == "complete" and result["close_reason"] == "monitor_lost"
    assert result["runner_exit"]["cause"] == "close"


@pytest.mark.asyncio
async def test_sigterm_during_a_requested_close_cuts_the_runner_stop_short(tmp_path):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    h.container.hold = True  # podman stop does not end the runner
    task = asyncio.ensure_future(h.daemon.close(_close_body(h)))
    await _until(lambda: h.container.signals == ["stop"])
    h.container.hold = False  # the SIGKILL does
    await asyncio.wait_for(closing.sigterm(h.daemon), 5)
    await asyncio.wait_for(task, 5)
    assert h.container.signals[:2] == ["stop", "kill"]
    result = h.check_v2()
    assert result["state"] == "complete" and result["close_reason"] == "deleted"


@pytest.mark.asyncio
async def test_a_runner_whose_exit_is_never_seen_is_killed_and_its_exit_recorded(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(runner_link, "STOP_WAIT_SECONDS", 0.05)
    monkeypatch.setattr(runner_link, "SIGTERM_STOP_SECONDS", 0.05)
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    h.container.hold = True
    h.container.exit = lambda *a, **k: None  # the exit is never observed
    await h.daemon.close(_close_body(h))
    assert h.container.signals[:2] == ["stop", "kill"]
    result = h.check_v2()
    assert result["state"] == "complete" and result["runner_exit"]["cause"] == "close"


# evidence after the close; data endpoints refused (SL-08 role runner) ------------------------------

DATA_ROUTES = [
    ("POST", "/exec", None),
    ("GET", "/exec/e1", None),
    ("POST", "/processes", None),
    ("DELETE", "/processes/p1", None),
    ("PUT", "/files", b"x" * 1024),
    ("GET", "/files", None),
    ("GET", "/stat", None),
    ("PUT", "/tar", b"x" * 1024),
    ("GET", "/tar", None),
    ("POST", "/egress/advance", None),
    ("GET", "/outputs/" + "a" * 64, None),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("finish", ["s1", "s2"])
async def test_evidence_reads_answer_after_the_close_and_data_endpoints_never(
    tmp_path, finish
):
    h = await _started(tmp_path)
    await h.append("run_open", "event", _run_open())
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        for method, path, body in DATA_ROUTES:
            before = len(records(h))
            response = await client.request(method, path, data=body)
            assert response.status == 409, (method, path)
            assert (await response.json())["error_code"] == "role_refused"
            assert len(records(h)) == before
        if finish == "s1":
            h.container.exit(0)
            await _until(lambda: _closed(h))
        else:
            response = await client.post("/close", json=_close_body(h))
            assert response.status == 200
        for path in ("/session", "/state", "/records", "/egress"):
            response = await client.get(path)
            assert response.status == 200, path
        state = await (await client.get("/state")).json()
        assert state["state"] == "closed"
        served = await (await client.get("/records")).json()
        assert len(served["records"]) == len(records(h))
        for method, path, body in DATA_ROUTES:
            response = await client.request(method, path, data=body)
            assert (await response.json())["error_code"] == "role_refused"
    finally:
        await client.close()
    _no_poweroff(h)
    assert h.check_v2()["state"] == "complete"


@pytest.mark.asyncio
async def test_data_operations_are_role_refused_in_the_daemon_too(tmp_path):
    h = await _started(tmp_path)
    before = len(records(h))
    for call in (
        h.daemon.exec(h.exec_body(caller="service")),
        h.daemon.stat(h.query("/etc/hosts", caller="service")),
        h.daemon.advance(
            {
                "request_id": "key:" + "c" * 64,
                "caller_kind": "service",
                "to": "closed",
                "if_revision": 1,
            }
        ),
    ):
        with pytest.raises(ApiError) as caught:
            await call
        assert (caught.value.status, caught.value.code) == (409, "role_refused")
    assert len(records(h)) == before


@pytest.mark.asyncio
async def test_sandbox_roles_still_serve_their_data_endpoints(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        response = await client.get("/outputs/" + "a" * 64)
        assert (await response.json())["error_code"] == "output_not_found"
        response = await client.post("/exec", json=h.exec_body())
        assert response.status in (200, 202)
    finally:
        await client.close()
    assert {r["schema"] for r in records(h)} == {ss.RECORD_SCHEMA_V4}


# the sequencer validates sandboxd and egress records in full ---------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op, stage, observer, data",
    [
        (
            "runner_exit",
            "event",
            "sandboxd",
            {"exit_code": 0, "oom_kill": False, "cause": "crash"},
        ),
        ("runner_exit", "event", "sandboxd", {"exit_code": 0, "cause": "exited"}),
        (
            "model_call",
            "outcome",
            "sandboxd",
            {
                "call_id": "m-1",
                "status": "outcome_unknown",
                "settled_by": "sandboxd",
                "cause": "close",
                "http_status": 500,
            },
        ),
        (
            "egress_accept",
            "accept",
            "egress",
            {
                "conn_id": 9,
                "route": "api",
                "dest": "198.51.100.11:9443",
                "phase": "agent",
            },
        ),
        (
            "egress_end",
            "outcome",
            "egress",
            {"conn_id": 1, "bytes_up": -1, "bytes_down": 0, "outcome": "closed"},
        ),
    ],
)
async def test_the_sequencer_refuses_a_malformed_sandboxd_or_egress_record(
    tmp_path, op, stage, observer, data
):
    h = await _started(tmp_path)
    before = len(records(h))
    with pytest.raises(TranscriptUnavailable):
        async with h.daemon.sequencer.lock:
            h.daemon.sequencer.append_locked(op, stage, data, observer=observer)
    assert len(records(h)) == before


@pytest.mark.asyncio
async def test_the_sequencer_takes_runner_records_with_intake_validation_only(tmp_path):
    h = await _started(tmp_path)
    async with h.daemon.sequencer.lock:
        record = h.daemon.sequencer.append_locked(
            "trial_result", "event", {"no": "content check"}, observer="runner"
        )
        with pytest.raises(TranscriptUnavailable):  # the envelope still is checked
            h.daemon.sequencer.append_locked(
                "trial_result", "accept", {}, observer="runner"
            )
    assert record["schema"] == ss.RECORD_SCHEMA_V4 and record["request_id"] is None


# launch inputs (config.py) ---------------------------------------------------------------------------


def _write_launch(directory: Path, label: str, *, release_key=None):
    from chutes_sandbox.serving_leaf import build_serving_leaf
    from cryptography.hazmat.primitives import serialization

    session, _signature, _payload, transcript_key, release = CORPUS.make_runner_session(
        label=label, version=3
    )
    boot_key = GEN.ec_key(f"{label}/boot")
    boot_cert = GEN.boot_certificate(boot_key, f"{label}/boot")
    session = as_v4(session)
    signature = ss.sign_session(session, boot_key)
    serving_key = GEN.ec_key(f"{label}/serving")
    leaf = build_serving_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=serving_key.public_key(),
        sandbox_id=session["sandbox_id"],
        start_request_sha256=session["start_request_sha256"],
        deterministic=True,
    )

    def private(key) -> bytes:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    files = {
        "transcript.key": private(transcript_key),
        "serving.key": private(serving_key),
        "serving.crt": leaf.public_bytes(serialization.Encoding.PEM),
        "issuer.crt": boot_cert.public_bytes(serialization.Encoding.PEM),
        "session.json": ss.canonical(session),
        "session.sig": signature.encode(),
        "sandboxd.json": json.dumps(
            {
                "sandbox_id": session["sandbox_id"],
                "listen_host": "10.0.0.2",
                "listen_port": 8002,
                "storage_mode": session["runtime"]["storage_mode"],
            }
        ).encode(),
    }
    if release_key is not False:
        files["release.key"] = private(release_key or release)
    directory.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (directory / name).write_bytes(data)
    client = directory.parent / "client.crt"
    client.write_bytes(
        GEN.client_certificate(GEN.ec_key("sandbox-api-client")).public_bytes(
            serialization.Encoding.PEM
        )
    )
    return session, release, client


def test_a_runner_launch_loads_r_and_checks_it_against_the_session(tmp_path):
    session, release, client = _write_launch(tmp_path / "c", "launch/runner")
    launch = sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "c", client)
    assert ss.x25519_public_hex(launch.release_key) == ss.x25519_public_hex(release)
    assert launch.session == session


def test_a_runner_launch_refuses_another_r_or_none(tmp_path):
    session, _release, client = _write_launch(
        tmp_path / "c", "launch/runner", release_key=CORPUS.x25519_key("someone else")
    )
    with pytest.raises(sandboxd_config.LaunchError, match="key-release key"):
        sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "c", client)
    session, _release, client = _write_launch(
        tmp_path / "d", "launch/runner", release_key=False
    )
    with pytest.raises(sandboxd_config.LaunchError, match="release.key"):
        sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "d", client)


def test_a_sandbox_role_launch_holding_r_is_refused(tmp_path):
    sandbox_id = GEN.SANDBOX_ID
    directory = tmp_path / "c"
    directory.mkdir()
    (directory / "release.key").write_bytes(b"R")
    for name in sandboxd_config.CREDENTIAL_NAMES:
        (directory / name).write_bytes(b"")
    session, *_rest = __import__(
        "harness", globals(), locals(), [], 1
    ).session_material()
    (directory / "session.json").write_bytes(ss.canonical(session))
    (directory / "sandboxd.json").write_bytes(b"{}")
    for name in ("transcript.key", "serving.key"):
        (directory / name).write_bytes(_pem_key())
    for name in ("serving.crt", "issuer.crt"):
        (directory / name).write_bytes(_pem_cert())
    (directory / "session.sig").write_bytes(b"sig")
    client = tmp_path / "client.crt"
    client.write_bytes(_pem_cert())
    with pytest.raises(sandboxd_config.LaunchError, match="no key-release key"):
        sandboxd_config.load_launch(sandbox_id, directory, client)


def _pem_key() -> bytes:
    from cryptography.hazmat.primitives import serialization

    return GEN.ec_key("pem filler").private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _pem_cert() -> bytes:
    from cryptography.hazmat.primitives import serialization

    return GEN.client_certificate(GEN.ec_key("pem filler")).public_bytes(
        serialization.Encoding.PEM
    )


def test_the_handover_material_must_be_the_one_the_session_names(tmp_path):
    session, *_rest = CORPUS.make_runner_session(label="material/runner")
    etc, certs = tmp_path / "etc", tmp_path / "certs.d"
    ca_dir = certs / session["task_image"]["mirror"]
    ca_dir.mkdir(parents=True)
    etc.mkdir()
    (etc / "platform-endpoints.json").write_bytes(
        ss.canonical(GEN.platform_endpoints())
    )
    (ca_dir / "ca.crt").write_bytes(b"another CA")
    with pytest.raises(ValueError, match="stack CA"):
        runner_link.handover_material(session, etc_sandbox=etc, certs_d=certs)
    pem = b"-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n"
    (ca_dir / "ca.crt").write_bytes(pem)
    named = dict(
        session["task_image"], mirror_ca_sha256=hashlib.sha256(pem).hexdigest()
    )
    material = runner_link.handover_material(
        dict(session, task_image=named), etc_sandbox=etc, certs_d=certs
    )
    assert material["api"] == {
        "url": "https://198.51.100.10:9443",
        "ca_pem": pem.decode(),
    }
    assert material["platform_endpoints"] == GEN.platform_endpoints()
    (etc / "platform-endpoints.json").write_bytes(b'{"cidrs": [], "names": []}')
    with pytest.raises(ValueError, match="platform endpoints"):
        runner_link.handover_material(
            dict(session, task_image=named), etc_sandbox=etc, certs_d=certs
        )


# the SL-19 peer check ------------------------------------------------------------------------------


def test_the_peer_must_be_a_runner_container_process(tmp_path):
    sid = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"

    def proc(pid, path):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "cgroup").write_text(f"0::{path}\n")

    proc(1, f"/chutes-sandboxes/{sid}/libpod-abc/container")
    proc(2, f"/chutes-sandboxes/{sid}/helpers")
    proc(3, f"/chutes-sandboxes/{sid}/pull")
    proc(4, "/chutes-sandboxes/another/libpod-abc")
    proc(5, "/system.slice/chutes-sandboxd@x.service")
    ok = runner_link.peer_is_the_runner
    assert ok(1, 301000, sid, proc_root=tmp_path)
    assert not ok(1, 0, sid, proc_root=tmp_path)  # a host uid (root)
    assert not ok(1, 200500, sid, proc_root=tmp_path)  # a sandbox container's range
    for pid in (2, 3, 4, 5, 99):
        assert not ok(pid, 301000, sid, proc_root=tmp_path)


def test_the_peer_uid_range_is_the_runner_containers():
    from chutes_sandbox import container

    assert runner_link.RUNNER_UID_RANGE == container.RUNNER_UID_RANGE


# every golden runner chain through sandboxd ------------------------------------------


class ReplayLink(FakeLink):
    """The fence appends the golden chain's own final summary and health."""

    def __init__(self):
        super().__init__()
        self.fence_records: list = []

    async def fence(self, phase, *, sigterm):
        self.calls.append(("fence", phase, sigterm))
        for record in self.fence_records:
            await self.daemon.append_egress(
                record["op"], record["data"], observer=record["observer"], terminal=True
            )


STAMPS = ("mono_start_ns", "mono_end_ns", "wall_time", "prev_sha256")


def _content(record: dict) -> dict:
    """A record without what depends on its time stamps: the stamps, the link and the close
    outcome's head (the corpus writer stamps mono_end = mono_start + 500 ns; the sequencer
    reads its clock once per append)."""
    content = {key: value for key, value in record.items() if key not in STAMPS}
    if record["op"] == "close" and record["stage"] == "outcome":
        content["data"] = {
            key: value for key, value in record["data"].items() if key != "head_sha256"
        }
    return content


def _golden_ids() -> list:
    return sorted(path.stem for path in GOLDEN.glob("*.json"))


def _golden_as_v4(record: dict, session_sha256: str, release_sha256: str) -> dict:
    """A golden v3 runner record as the v4 producer writes it over the same session as v4: the
    record schema, the session's digest (in the envelope and the begin accept), the isolated
    boundary in ``open`` and the release sealed to that session. Nothing else changes.
    """
    record = json.loads(json.dumps(record))
    record["schema"] = ss.RECORD_SCHEMA_V4
    record["session_sha256"] = session_sha256
    if record["op"] == "open":
        record["data"] = {"boundary": {"mode": "isolated"}, **record["data"]}
    if record["op"] == "begin" and record["stage"] == "accept":
        record["data"]["if_session_sha256"] = session_sha256
        record["data"]["release_sha256"] = release_sha256
    return record


def test_the_replay_covers_every_golden_of_the_corpus():
    assert len(_golden_ids()) == 26
    assert {
        "GR-08",  # an SEV-SNP runner TD (J12: a run that asked for any)
        "GR-09",
        "GT-13a",
        "GT-13b",
        "GT-13c",
        "GR-05",
        "GR-06",
        "GR-07",
        "GT-12b",
        "GT-08b",
    } <= set(_golden_ids())


@pytest.mark.asyncio
@pytest.mark.parametrize("gid", _golden_ids())
async def test_every_golden_runner_chain_replays_through_sandboxd(tmp_path, gid):
    view = json.loads((GOLDEN / f"{gid}.json").read_text("utf-8"))["view"]["runner"]
    label = f"{gid}/runner"
    session = as_v4(view["session"])
    signature = ss.sign_session(session, GEN.ec_key(f"{label}/boot"))
    transcript_key = GEN.ed25519_key(f"{label}/transcript")
    release_key = CORPUS.x25519_key(f"{label}/release")
    assert (
        ss.transcript_public_hex(transcript_key)
        == session["keys"]["transcript_ed25519"]
    )
    begin = next(
        r
        for r in view["records"]
        if r["record"]["op"] == "begin" and r["record"]["stage"] == "accept"
    )["record"]
    provider = begin["data"]["provider"]

    def seal(sealed_to):
        return ss.seal_release(
            sealed_to,
            credential=SCENARIOS.CANARY_CREDENTIAL,
            provider=provider,
            provider_key=SCENARIOS.CANARY_PROVIDER_KEY if provider else None,
            key_generation=1 if provider else None,
            ephemeral=CORPUS.x25519_key(f"{gid}/ephemeral"),
        )

    # The golden release was sealed to the v3 session; the replay's is sealed to the v4 one.
    assert ss.release_sha256(seal(view["session"])) == begin["data"]["release_sha256"]
    release = seal(session)
    golden = [
        _golden_as_v4(
            entry["record"], ss.session_sha256(session), ss.release_sha256(release)
        )
        for entry in view["records"]
    ]
    link = ReplayLink()
    h = RunnerHarness(
        tmp_path,
        material=(session, signature, transcript_key, release_key),
        link=link,
        provider=provider,
    )
    index = 0
    while index < len(golden):
        record = golden[index]
        if record["op"] == "open":
            await h.daemon.open()
            index += 1
        elif record["op"] == "begin":
            await h.daemon.begin(h.begin_body(release))
            index += 2
        elif record["observer"] == "runner":
            reply = await h.append(record["op"], record["stage"], record["data"])
            appended = records(h)[-1]
            assert reply == {
                "seq": record["seq"],
                "chain_sha256": h.daemon.sequencer.prev,
                "mono_start_ns": appended["mono_start_ns"],
                "mono_end_ns": appended["mono_end_ns"],
                "wall_time": appended["wall_time"],
            }, (gid, record["seq"], reply)
            index += 1
        elif record["op"] in ("runner_exit", "close"):
            link.fence_records = [
                r
                for r in golden[index:]
                if r["op"] in ("egress_summary", "egress_health")
            ]
            if record["op"] == "runner_exit":  # S1
                h.container.exit(
                    record["data"]["exit_code"], record["data"]["oom_kill"]
                )
                await _until(lambda: _closed(h))
            else:  # S2: sandbox-api's requested close
                await h.daemon.close(
                    {
                        "request_id": record["request_id"],
                        "caller_kind": record["caller_kind"],
                        "reason": record["data"]["reason"],
                    }
                )
            break
        else:  # the egress service's records before the close
            await h.daemon.append_egress(
                record["op"], record["data"], observer=record["observer"]
            )
            index += 1
    mine = records(h)
    assert [r["seq"] for r in mine] == [r["seq"] for r in golden]
    for ours, theirs in zip(mine, golden):
        assert _content(ours) == _content(theirs), (gid, theirs["seq"])
    result = h.check_v2()
    assert result["state"] == "complete", result
    assert result["content_failures"] == []

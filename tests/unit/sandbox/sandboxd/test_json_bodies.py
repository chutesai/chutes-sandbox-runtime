"""JSON request bodies are capped (2 MiB; an OpenShell policy revision 4.5 MiB, on the variant's
isolated sandboxd only), read with a bounded reader and held in the sandbox's JSON budget at what
reading, parsing and keeping them costs, from before their first byte until the operation they start
has ended."""

from __future__ import annotations

import gc
import json
import tracemalloc

import pytest
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandboxd.app import (
    CLOSE_BODY_BYTES,
    JSON_BODY_BASE_BYTES,
    JSON_BODY_BYTES,
    JSON_MEMORY_BYTES,
    JSON_OBJECT_BYTES,
    POLICY_BODY_BYTES,
    SHARED_JSON_MEMORY_BYTES,
    ApiError,
    build_app,
    json_cost,
    read_json_body,
)

from .harness import Harness, records, shared_slot_harness

MIB = 1024**2
JSON = {"Content-Type": "application/json"}


def _close_body(h) -> dict:
    return {
        "request_id": f"close:{h.sandbox_id}",
        "caller_kind": "password",
        "reason": "deleted",
    }


def _exec_body(h, exec_id: str, argv_bytes: int) -> bytes:
    body = h.exec_body(exec_id, argv=["sh", "x" * argv_bytes], wait_seconds=0)
    return json.dumps(body).encode()


def test_the_caps_and_budgets():
    assert (JSON_BODY_BYTES, POLICY_BODY_BYTES, CLOSE_BODY_BYTES) == (
        2 * MIB,
        4608 * 1024,
        64 * 1024,
    )
    assert (SHARED_JSON_MEMORY_BYTES, JSON_MEMORY_BYTES) == (16 * MIB, 64 * MIB)
    # two maximal bodies of plain text on a shared slot
    assert 2 * json_cost(b'"' + b"x" * (JSON_BODY_BYTES - 2) + b'"') <= (
        SHARED_JSON_MEMORY_BYTES
    )
    # a maximal policy at its widest (a four-byte character and an escape) on an isolated one
    widest = b'"\xf0\\n' + b"x" * (POLICY_BODY_BYTES - 5) + b'"'
    assert len(widest) == POLICY_BODY_BYTES
    assert json_cost(widest) + JSON_OBJECT_BYTES * 16 <= JSON_MEMORY_BYTES


class _Unread:
    """A request whose body must not be read."""

    def __init__(self, length):
        self.content_length = length
        self.content = self

    async def read(self, _n):
        raise AssertionError("the body was read")


@pytest.mark.asyncio
async def test_a_shared_slot_refuses_the_reviewers_64_mib_argv_by_its_length_unread(
    tmp_path,
):
    """The probe (a 64 MiB argv to POST /exec, which OOM-killed a shared slot's
    sandboxd in a real 240M scope): 413 by its Content-Length before a byte is read, with no
    record and nothing held."""
    h = shared_slot_harness(tmp_path)
    await h.begin()
    assert h.daemon.shared and h.daemon.json_budget == SHARED_JSON_MEMORY_BYTES
    with pytest.raises(ApiError) as caught:
        await read_json_body(_Unread(64 * MIB), h.daemon, JSON_BODY_BYTES)
    assert (caught.value.status, caught.value.code) == (413, "payload_too_large")
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        before = len(records(h))
        payload = json.dumps(
            {"argv": ["x" * (64 * MIB - 200)], "request_id": "r"}
        ).encode()
        response = await client.post("/exec", data=payload, headers=JSON)
        assert (response.status, (await response.json())["error_code"]) == (
            413,
            "payload_too_large",
        )
        assert len(records(h)) == before and h.daemon.json_held == 0
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_exactly_2_mib_is_read_on_a_shared_slot_and_one_byte_more_is_413(
    tmp_path,
):
    h = shared_slot_harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()

    async def chunks(total):
        for _ in range(total // 4096):
            yield b" " * 4096

    try:
        for data, expected in (
            (b" " * JSON_BODY_BYTES, (400, "invalid_request")),  # read: not JSON
            (b" " * (JSON_BODY_BYTES + 1), (413, "payload_too_large")),
            (chunks(JSON_BODY_BYTES + 4096), (413, "payload_too_large")),
            (chunks(JSON_BODY_BYTES), (400, "invalid_request")),
            (b"[" * 100000 + b"]" * 100000, (400, "invalid_request")),  # too deep
        ):
            response = await client.post("/exec", data=data, headers=JSON)
            assert (
                response.status,
                (await response.json())["error_code"],
            ) == expected
            assert h.daemon.json_held == 0
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_a_body_is_held_until_its_operation_ends_and_a_close_is_never_refused(
    tmp_path,
):
    """Two running execs with 1.9 MiB argvs hold their bodies' cost after their responses (each
    keeps its request until it ends); a third gets 429 before any record; the close (its own
    small bound, never refused for the budget) ends them and every hold is given back.
    """
    h = shared_slot_harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        bodies = [_exec_body(h, f"e{index}", 19 * MIB // 10) for index in range(3)]
        costs = [json_cost(body) for body in bodies]
        for index in range(2):
            h.exec_scripts.append({"hang": True})
            response = await client.post("/exec", data=bodies[index], headers=JSON)
            assert response.status == 202, await response.text()
            assert (await response.json())["state"] == "running"
        assert h.daemon.json_held == costs[0] + costs[1]
        before = len(records(h))
        response = await client.post("/exec", data=bodies[2], headers=JSON)
        assert (response.status, (await response.json())["error_code"]) == (
            429,
            "too_many_operations",
        )
        assert len(records(h)) == before
        assert h.daemon.json_held == costs[0] + costs[1]
        # a small one still fits
        h.exec_scripts.append({})
        response = await client.post(
            "/exec", data=_exec_body(h, "small", 10), headers=JSON
        )
        assert response.status in (200, 202), await response.text()
        response = await client.post(
            "/close", data=json.dumps(_close_body(h)).encode(), headers=JSON
        )
        assert response.status == 200, await response.text()
        response = await client.post(
            "/close",
            data=b" " * (CLOSE_BODY_BYTES + 1),
            headers=JSON,
        )
        assert response.status == 413
    finally:
        await client.close()
    assert h.daemon.json_held == 0


@pytest.mark.asyncio
async def test_a_body_of_many_small_values_is_refused_whole(tmp_path):
    """``[[],[],...]`` of 2 MiB parses to some 25 times its bytes: its cost passes the whole
    budget, so it is 413 before it is parsed."""
    h = shared_slot_harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        body = b"[" + b",".join([b"[]"] * (JSON_BODY_BYTES // 3 - 1)) + b"]"
        assert len(body) <= JSON_BODY_BYTES
        assert json_cost(body) > SHARED_JSON_MEMORY_BYTES
        response = await client.post("/exec", data=body, headers=JSON)
        assert (response.status, (await response.json())["error_code"]) == (
            413,
            "payload_too_large",
        )
        assert h.daemon.json_held == 0
    finally:
        await client.close()


def test_the_strings_own_brackets_and_commas_are_not_values():
    """A body whose strings are full of ``[{,:`` is not charged for them: past the quick bound
    (every one counted) the strings are passed over and the body costs its three copies.
    """
    body = json.dumps({"argv": [",:[{" * 32768] * 15}).encode()
    quick = json_cost(body)
    exact = json_cost(body, room=SHARED_JSON_MEMORY_BYTES)
    assert quick > SHARED_JSON_MEMORY_BYTES
    assert exact <= 3 * len(body) + JSON_BODY_BASE_BYTES + JSON_OBJECT_BYTES * 64
    # an escape anywhere: strings are built in a growing buffer
    escaped = json.dumps({"argv": ["\n" + "x" * 1000]}).encode()
    assert json_cost(escaped) >= 5 * len(escaped)


def _bodies(size: int) -> dict[str, bytes]:
    def fill(unit: bytes) -> bytes:
        return b"[" + b",".join([unit] * ((size - 2) // (len(unit) + 1))) + b"]"

    return {
        "ascii string": json.dumps({"argv": ["x" * size]}).encode(),
        "wide string": json.dumps(
            {"a": "\U0001f600" + "x" * size}, ensure_ascii=False
        ).encode(),
        "escaped wide string": json.dumps({"a": "x" * size + "\U0001f600"}).encode(),
        "two-byte string": json.dumps(
            {"a": "一" * (size // 3)}, ensure_ascii=False
        ).encode(),
        "escapes": json.dumps(["é" * (size // 6)]).encode(),
        "lists": fill(b"[]"),
        "dicts": fill(b"{}"),
        "numbers": fill(b"0"),
        "floats": fill(b"1.5e300"),
        "strings": fill(b'""'),
        "short strings": fill(b'"ab"'),
        "constants": fill(b"null"),
        "nested": fill(b"[[[[0]]]]"),
        "keys": b"{" + b",".join(b'"k%d":0' % i for i in range(size // 12)) + b"}",
        "dicts of keys": fill(b'{"a":1,"b":[]}'),
        "utf-16": json.dumps({"a": "x" * (size // 2)}).encode("utf-16-le"),
    }


@pytest.mark.parametrize("name", sorted(_bodies(64)))
def test_json_cost_is_at_least_what_reading_and_parsing_take(name):
    """Measured with tracemalloc (every allocation): the body's buffer, its decoding and its
    parse peak within ``json_cost``, and what the parsed value keeps too."""
    body = _bodies(512 * 1024)[name]
    gc.collect()
    tracemalloc.start()
    try:
        raw = bytearray(body)
        cost = json_cost(raw)
        value = json.loads(raw)
        del raw
        kept, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    del value
    assert peak <= cost, (name, peak, cost)
    assert kept <= cost


@pytest.mark.asyncio
async def test_an_isolated_sandbox_reads_2_mib_and_one_byte_more_is_413(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    assert not h.daemon.shared and h.daemon.json_budget == JSON_MEMORY_BYTES
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        for size, expected in (
            (JSON_BODY_BYTES, (400, "invalid_request")),
            (JSON_BODY_BYTES + 1, (413, "payload_too_large")),
        ):
            response = await client.post("/exec", data=b" " * size, headers=JSON)
            assert (
                response.status,
                (await response.json())["error_code"],
            ) == expected
        assert h.daemon.json_held == 0
    finally:
        await client.close()


def _policy(size: int) -> bytes:
    """A policy revision's body of ``size`` bytes: its YAML one JSON string with escapes, and
    whitespace after it."""
    head = {
        "request_id": "key:" + "a" * 64,
        "caller_kind": "password",
        "if_revision": 0,
        "policy": "",
    }
    room = size - len(json.dumps(head).encode())
    line = "network: [api.example.org]\n"  # 30 bytes as JSON
    yaml = "rules:\n" + line * ((room - 8) // 30)
    body = json.dumps({**head, "policy": yaml}).encode()
    assert len(body) <= size
    return body + b" " * (size - len(body))


@pytest.mark.asyncio
async def test_a_4_mib_policy_is_read_by_the_variant_and_one_past_4_5_mib_never_read(
    tmp_path,
):
    """OpenShell policy revisions (published up to 4 MiB):
    ``POST /openshell/policy`` reads up to 4.5 MiB on the variant's (isolated) sandboxd, held in
    its budget; past that it is 413 before a byte is read; a shared slot (and any sandbox without
    the variant) refuses the route before reading."""
    from .test_openshell_variant import VariantHarness

    h = VariantHarness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        response = await client.post(
            "/openshell/policy", data=_policy(4 * MIB), headers=JSON
        )
        assert response.status == 200, await response.text()
        assert (await response.json())["revision"] == 1
        assert h.daemon.json_held == 0
        with pytest.raises(ApiError) as caught:
            await read_json_body(
                _Unread(POLICY_BODY_BYTES + 1), h.daemon, POLICY_BODY_BYTES
            )
        assert caught.value.code == "payload_too_large"
        response = await client.post(
            "/openshell/policy", data=b" " * (POLICY_BODY_BYTES + 1), headers=JSON
        )
        assert response.status == 413
        # every other route keeps 2 MiB on the variant's sandboxd
        response = await client.post(
            "/exec", data=b" " * (JSON_BODY_BYTES + 1), headers=JSON
        )
        assert response.status == 413
    finally:
        await client.close()
    shared = shared_slot_harness(tmp_path / "shared")
    await shared.begin()
    client = TestClient(TestServer(build_app(shared.daemon)))
    await client.start_server()
    try:
        for method, path in (
            ("POST", "/openshell/policy"),
            ("PUT", "/openshell/credentials"),
        ):
            response = await client.request(
                method,
                path,
                params={"request_id": "r", "caller_kind": "password"},
                data=_policy(4 * MIB),
                headers=JSON,
            )
            payload = await response.json()
            assert (response.status, payload["details"]) == (
                400,
                {"reason": "not_openshell"},
            )
        assert shared.daemon.json_held == 0
    finally:
        await client.close()

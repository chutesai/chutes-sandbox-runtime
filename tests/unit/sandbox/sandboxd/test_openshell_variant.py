"""sandboxd's OpenShell variant (session v5): begin and ``openshell_ready``, exec through the
gateway, the reserved paths and refused processes, live policy revisions, sealed credentials,
the grade handoff inside the advance to grading, and the decision summary at the close; every
chain checked with the shared ``check_bundle_v5``. ``FakeVariant`` stands in for
``chutes_sandboxd.variant.Variant`` (its own parts are tested below with a real layout)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

# At module import: tests/fixtures/http.py patches aiohttp.ClientSession during each test, and a
# first import then would bind the mock (as sandboxd/test_api.py notes).
from aiohttp.test_utils import TestClient, TestServer
from chutes_sandbox_common import openshell_policy as op
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.app import ApiError, build_app
from chutes_sandboxd.variant import VariantRefused

from .harness import ExecProcess, Harness, records

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))
import sandbox_v5_vectors as v5  # noqa: E402

KEY_A = "key:" + "a" * 64
KEY_B = "key:" + "b" * 64


class FakeVariant:
    """The Variant interface sandboxd's app and close drive."""

    def __init__(self, built, harness):
        self.session = built["session"]
        self.agent = self.session["role"] == "agent"
        self.harness = harness
        self.workload_container = self.session["posture"]["workload"]["container"]
        self.handoff_recorded = False
        self.handed_off = False
        self.ready_recorded = False
        self.summarized = False
        self.revision = 0
        self.policy_in_flight = False
        self.calls: list = []
        self.decisions: list = []
        self.transcript = v5.TranscriptV5(built)
        self.outcomes: dict = {}

    def clock_ms(self) -> int:
        return 1794974053600

    async def begin(self):
        self.calls.append("begin")

    def ready_data(self):
        return self.transcript.ready_data()

    async def start_capture(self, append, on_gateway_lost=None):
        self.calls.append("capture")
        self.on_gateway_lost = on_gateway_lost
        data = {
            "binary": "/usr/bin/curl", "binary_sha256": None, "binary_source": "event",
            "decision": "allow", "enforcement": "enforce", "engine": "opa",
            "host": "api.github.com", "method": None, "ocsf_time_ms": 1794974053610,
            "path": None, "policy": "github_ro", "port": 443, "protocol": "tcp",
            "reason": None, "relay": False, "revision": 0, "revision_window": False,
            "source_line_sha256": "1" * 64,
        }  # fmt: skip
        if self.agent:
            data.update(host="pypi.org", policy="task")
        self.decisions.append(data)
        await append("openshell_decision", data)

    def broker_accept(self, record):
        self.calls.append(("broker_accept", record["data"].get("name")))

    def check_exec(self, request):
        if self.handed_off:
            return {"via": "grader"}
        if request.get("user") is not None:
            raise VariantRefused(
                400, "invalid_request", "identity", {"reason": "identity_from_policy"}
            )
        return {"via": "openshell"}

    def check_path(self, path):
        if path.startswith("/.openshell"):
            raise VariantRefused(
                400, "invalid_request", "reserved", {"reason": "reserved_path"}
            )

    def check_process(self):
        if not self.handed_off:
            raise VariantRefused(
                400, "invalid_request", "not offered", {"reason": "not_offered"}
            )

    def check_policy(self, body):
        if self.policy_in_flight or body["if_revision"] != self.revision:
            raise VariantRefused(
                409, "openshell_revision_conflict", "stale", {"current": self.revision}
            )
        if "example.com" in body["policy"]:
            raise VariantRefused(
                400, "openshell_outside_fence", "outside", {"reason": "outside"}
            )
        return body

    def policy_accept(self, request, caller_kind):
        return {
            "added": [], "audit_endpoints": [], "compiled_sha256": "2" * 64, "note_sha256": None,
            "policy_sha256": "3" * 64, "removed": [], "requester": {"caller_kind": caller_kind, "owner": caller_kind},
            "revision": self.revision + 1, "within_fence": True,
        }  # fmt: skip

    async def apply_policy(self, request, accepted_ms):
        self.revision += 1
        return {
            "connections_closed": None, "error_code": None, "gateway_policy_hash": "4" * 64,
            "gateway_version": 3, "loaded_at_ms": 1794974059000, "status": "completed",
            "supervisor_policy_hash": "5" * 64,
        }  # fmt: skip

    def check_envelope(self, body):
        digest = ss.sha256_hex(body)
        if digest in self.outcomes:
            return "resend", digest, self.outcomes[digest]
        names = [item["name"] for item in self.session["openshell"]["providers"]]
        accept = {
            "envelope_sha256": digest,
            "providers": names,
            "recipient_x25519": self.session["keys"]["key_release_x25519"],
            "replace": False,
        }
        return {"header": {}}, digest, accept

    async def open_envelope(self, envelope, digest):
        names = [item["name"] for item in self.session["openshell"]["providers"]]
        outcome = {
            "error_code": None,
            "installed": names,
            "refusal": None,
            "status": "completed",
        }
        self.outcomes[digest] = outcome
        return outcome

    async def handoff(self, runtime, operations):
        self.calls.append("handoff")
        self.handed_off = True
        return self.transcript.handoff_data("completed")

    async def finish_capture(self, append):
        self.summarized = True
        self.transcript.decided = list(self.decisions)
        data = self.transcript.summary_data()
        data["otlp_files"] = []
        return data

    async def stop_pair(self):
        self.calls.append("stop_pair")

    async def teardown(self):
        self.calls.append("teardown")

    def view(self):
        return {"version": "0.1.10"}

    held = {ss.sha256_hex(b"gateway toml bytes"): b"gateway toml bytes"}

    def held_blob(self, digest):
        self.calls.append(("held_blob", digest))
        return self.held.get(digest)


class VariantHarness(Harness):
    def __init__(self, tmp_path, role="console"):
        built = v5.variant_session(role)
        material = (
            built["session"],
            built["signature"],
            None,
            None,
            built["transcript_key"],
            None,
        )
        self.built = built
        # Harness builds the daemon itself: the fake variant is given to it.
        self.variant = FakeVariant(built, self)
        Harness.__init__(
            self,
            tmp_path,
            material=material,
            caller_kind=built["session"]["caller_kind"],
            daemon_kwargs={"variant": self.variant},
        )
        harness = self

        async def exec_spawn(request):
            script = (
                harness.exec_scripts.pop(0)
                if harness.exec_scripts
                else {"stdout": [b"ok\n"]}
            )
            argv = ["openshell", "sandbox", "exec", "--", *request["argv"]]
            harness.spawned.append(argv)
            return ExecProcess(harness, argv, script)

        self.operations.exec_spawn = exec_spawn

    def check(self):
        return ss.check_bundle_v5(
            self.session, self.signature, self.daemon.sequencer.entries
        )


def ops(harness) -> list:
    return [(record["op"], record["stage"]) for record in records(harness)]


async def _settle():
    for _ in range(5):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_begin_records_openshell_ready_then_the_capture_runs(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()
    await _settle()
    assert ops(h)[-3:] == [
        ("begin", "outcome"),
        ("openshell_ready", "outcome"),
        ("openshell_decision", "outcome"),
    ]
    assert h.variant.calls[:2] == ["begin", "capture"]
    assert not any(
        argv[:1] == ["start"] for argv in h.spawned
    )  # no podman start: the pair runs


@pytest.mark.asyncio
async def test_exec_goes_through_the_gateway_and_refuses_a_user(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()
    status, view = await h.daemon.exec(h.exec_body("e1", wait_seconds=5))
    assert (
        status == 200 and view["status"] == "completed" and view["runtime_pid"] is None
    )
    accept = records(h)[view["records"]["accept_seq"]]
    assert accept["data"]["via"] == "openshell" and accept["data"]["user"] is None
    assert h.spawned[-1][:3] == ["openshell", "sandbox", "exec"]
    with pytest.raises(ApiError) as caught:
        await h.daemon.exec(h.exec_body("e2", user="root"))
    assert caught.value.code == "invalid_request" and caught.value.details == {
        "reason": "identity_from_policy"
    }


@pytest.mark.asyncio
async def test_reserved_paths_and_background_processes_are_refused_before_any_record(
    tmp_path,
):
    h = VariantHarness(tmp_path)
    await h.begin()
    before = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.file_get(h.query("/.openshell/channel"))
    assert caught.value.details == {"reason": "reserved_path"}
    with pytest.raises(ApiError) as caught:
        await h.daemon.start_process(h.process_body())
    assert caught.value.details == {"reason": "not_offered"}
    assert len(records(h)) == before


@pytest.mark.asyncio
async def test_a_policy_revision_is_recorded_and_a_stale_one_refused(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()
    body = {
        "request_id": KEY_A,
        "caller_kind": "password",
        "policy": "version: 1",
        "if_revision": 0,
    }
    response = await h.daemon.openshell_policy(body)
    assert response["revision"] == 1 and response["gateway"] == {
        "policy_hash": "4" * 64,
        "status": "loaded",
        "version": 3,
    }
    assert ops(h)[-2:] == [
        ("openshell_policy", "accept"),
        ("openshell_policy", "outcome"),
    ]
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy({**body, "request_id": KEY_B})
    assert (
        caught.value.code == "openshell_revision_conflict"
        and caught.value.details == {"current": 1}
    )
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy(
            {**body, "request_id": KEY_B, "if_revision": 1, "policy": "example.com"}
        )
    assert caught.value.code == "openshell_outside_fence"


class SlowVariant(FakeVariant):
    """A revision that takes a while to load, as the real one does (the route's task yields)."""

    async def apply_policy(self, request, accepted_ms):
        assert self.policy_in_flight  # the route set it at the accept
        await asyncio.sleep(0.05)
        data = await FakeVariant.apply_policy(self, request, accepted_ms)
        # Each loaded revision advances the gateway's version and load time.
        return {
            **data,
            "gateway_version": 2 + self.revision,
            "loaded_at_ms": 1794974059000 + self.revision,
        }


@pytest.mark.asyncio
async def test_two_concurrent_revisions_accept_one_and_refuse_the_other(tmp_path):
    """Both requests pass the checks before the lock (neither is in flight yet); the accept's
    locked section admits one, and the other is refused before any record, so the chain has one
    revision in flight at a time."""
    h = VariantHarness(tmp_path)
    h.variant.__class__ = SlowVariant
    await h.begin()
    await _settle()
    body = {"caller_kind": "password", "policy": "version: 1", "if_revision": 0}
    results = await asyncio.gather(
        h.daemon.openshell_policy({**body, "request_id": KEY_A}),
        h.daemon.openshell_policy({**body, "request_id": KEY_B}),
        return_exceptions=True,
    )
    accepted = [result for result in results if isinstance(result, dict)]
    refused = [result for result in results if isinstance(result, ApiError)]
    assert len(accepted) == 1 and accepted[0]["revision"] == 1, results
    assert len(refused) == 1 and refused[0].code == "openshell_revision_conflict"
    assert refused[0].status == 409
    assert [
        record["data"]["revision"]
        for record in records(h)
        if record["op"] == "openshell_policy" and record["stage"] == "accept"
    ] == [1]
    assert h.variant.policy_in_flight is False  # settled by the recorded outcome
    # The next revision goes through.
    response = await h.daemon.openshell_policy(
        {**body, "request_id": "key:" + "c" * 64, "if_revision": 1}
    )
    assert response["revision"] == 2
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    result = h.check()
    assert result["openshell"] is not None, result
    assert result["openshell"]["revision"] == 2


@pytest.mark.asyncio
async def test_a_revision_current_since_its_check_is_refused_in_the_locked_section(
    tmp_path,
):
    """``if_revision`` is checked again under the lock: a revision that completed
    between this request's check and its accept makes it stale."""
    h = VariantHarness(tmp_path)
    await h.begin()
    checked = h.variant.check_policy

    def check_then_another_completes(body):
        request = checked(body)
        h.variant.revision += 1  # another revision completed meanwhile
        return request

    h.variant.check_policy = check_then_another_completes
    before = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy(
            {
                "request_id": KEY_A,
                "caller_kind": "password",
                "policy": "version: 1",
                "if_revision": 0,
            }
        )
    assert caught.value.code == "openshell_revision_conflict"
    assert caught.value.details == {"current": 1}
    assert len(records(h)) == before and h.variant.policy_in_flight is False


@pytest.mark.asyncio
async def test_a_revision_accepted_and_unsettled_keeps_the_next_refused(tmp_path):
    """In flight from the accept to its recorded outcome, also while the route has
    answered 503 and the revision is still loading."""
    h = VariantHarness(tmp_path)
    await h.begin()
    release = asyncio.Event()

    async def loading(request, accepted_ms):
        await release.wait()
        return await FakeVariant.apply_policy(h.variant, request, accepted_ms)

    h.variant.apply_policy = loading
    body = {"caller_kind": "password", "policy": "version: 1", "if_revision": 0}
    first = asyncio.ensure_future(
        h.daemon.openshell_policy({**body, "request_id": KEY_A})
    )
    await _settle()
    assert h.variant.policy_in_flight is True
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy({**body, "request_id": KEY_B})
    assert caught.value.code == "openshell_revision_conflict"
    release.set()
    assert (await first)["revision"] == 1
    assert h.variant.policy_in_flight is False


@pytest.mark.asyncio
async def test_a_revision_whose_outcome_could_not_be_recorded_stays_in_flight(
    tmp_path,
):
    """The chain has the accept and no outcome (the close settles it outcome_unknown),
    so the revision is still in flight there: every later revision is refused."""
    from chutes_sandboxd.sequencer import TranscriptUnavailable

    h = VariantHarness(tmp_path)
    await h.begin()
    append = h.daemon.sequencer.append_locked

    def no_policy_outcome(op, stage, data, **kwargs):
        if op == "openshell_policy" and stage == "outcome":
            raise TranscriptUnavailable("synthetic: the outcome cannot be recorded")
        return append(op, stage, data, **kwargs)

    h.daemon.sequencer.append_locked = no_policy_outcome
    body = {"caller_kind": "password", "policy": "version: 1", "if_revision": 0}
    with pytest.raises(ApiError):
        await h.daemon.openshell_policy({**body, "request_id": KEY_A})
    assert ops(h)[-1] == ("openshell_policy", "accept")
    assert h.variant.policy_in_flight is True
    h.daemon.sequencer.append_locked = append
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy(
            {**body, "request_id": KEY_B, "if_revision": h.variant.revision}
        )
    assert caught.value.code == "openshell_revision_conflict"
    assert ops(h)[-1] == ("openshell_policy", "accept")


@pytest.mark.asyncio
async def test_a_failed_revision_for_an_unavailable_gateway_answers_503(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()

    async def unavailable(request, accepted_ms):
        return {
            "connections_closed": None, "error_code": "openshell_unavailable",
            "gateway_policy_hash": None, "gateway_version": None, "loaded_at_ms": None,
            "status": "failed", "supervisor_policy_hash": None,
        }  # fmt: skip

    h.variant.apply_policy = unavailable
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy(
            {
                "request_id": KEY_A,
                "caller_kind": "password",
                "policy": "version: 1",
                "if_revision": 0,
            }
        )
    assert (caught.value.status, caught.value.code) == (503, "openshell_unavailable")
    assert h.variant.policy_in_flight is False


@pytest.mark.asyncio
async def test_credentials_are_recorded_once_and_a_resend_answered_from_the_outcome(
    tmp_path,
):
    h = VariantHarness(tmp_path)
    await h.begin()
    query = {"request_id": KEY_A, "caller_kind": "password"}
    first = await h.daemon.openshell_credentials(query, b'{"envelope":1}')
    assert [item["status"] for item in first["providers"]] == ["installed", "installed"]
    count = len(records(h))
    again = await h.daemon.openshell_credentials(
        {**query, "request_id": KEY_B}, b'{"envelope":1}'
    )
    assert again["resend"] is True and len(records(h)) == count


@pytest.mark.asyncio
async def test_the_direct_chain_closes_with_the_summary_before_the_fence_and_verifies(
    tmp_path,
):
    h = VariantHarness(tmp_path)
    await h.begin()
    await _settle()
    await h.daemon.exec(h.exec_body("e1", wait_seconds=5))
    await h.daemon.openshell_policy(
        {
            "request_id": KEY_A,
            "caller_kind": "password",
            "policy": "version: 1",
            "if_revision": 0,
        }
    )
    await h.daemon.openshell_credentials(
        {"request_id": KEY_B, "caller_kind": "password"}, b"{}"
    )
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "password",
            "reason": "deleted",
        }
    )
    sequence = ops(h)
    summary = sequence.index(("openshell_decision_summary", "outcome"))
    assert sequence[summary - 1] == ("close", "accept")
    assert sequence[summary + 1] == ("egress_summary", "outcome")
    assert h.variant.calls[-2:] == ["stop_pair", "teardown"]
    result = h.check()
    assert result["openshell"]["summary_seq"] == summary
    assert result["openshell"]["revision"] == 1


@pytest.mark.asyncio
async def test_the_hosted_advance_to_grading_hands_off_inside_itself_and_verifies(
    tmp_path,
):
    h = VariantHarness(tmp_path, role="agent")
    await h.begin(caller="runner")
    await _settle()
    await h.daemon.advance(
        {
            "request_id": KEY_A,
            "caller_kind": "runner",
            "to": "grading",
            "if_revision": 1,
        }
    )
    sequence = ops(h)
    start = sequence.index(("egress_advance", "accept"))
    assert sequence[start : start + 6] == [
        ("egress_advance", "accept"),
        ("grade_handoff", "accept"),
        ("grade_handoff", "outcome"),
        ("openshell_decision_summary", "outcome"),
        ("egress_summary", "outcome"),
        ("egress_advance", "outcome"),
    ]
    status, view = await h.daemon.exec(
        h.exec_body("g1", caller="runner", wait_seconds=5)
    )
    assert records(h)[view["records"]["accept_seq"]]["data"]["via"] == "grader"
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "runner",
            "reason": "deleted",
        }
    )
    assert ops(h).count(("openshell_decision_summary", "outcome")) == 1
    h.check()


def _grading(request_id=KEY_A) -> dict:
    return {
        "request_id": request_id,
        "caller_kind": "runner",
        "to": "grading",
        "if_revision": 1,
    }


def _grade_handoffs(h) -> int:
    return sum(
        1
        for record in records(h)
        if record["op"] == "grade_handoff" and record["stage"] == "accept"
    )


@pytest.mark.asyncio
async def test_a_failed_handoff_refuses_a_second_advance_to_grading_before_any_record(
    tmp_path,
):
    """A chain holds at most one grade handoff; after a failed one the pair and the
    gateway are stopped, and another advance to grading is refused before any record."""
    h = VariantHarness(tmp_path, role="agent")

    async def failing(runtime, operations):
        h.variant.calls.append("handoff")
        return h.variant.transcript.handoff_data("failed")

    h.variant.handoff = failing
    await h.begin(caller="runner")
    await _settle()
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(_grading())
    assert caught.value.code == "egress_transition_refused"
    before = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.advance(_grading(KEY_B))
    assert caught.value.status == 409
    assert caught.value.code == "egress_transition_refused"
    assert len(records(h)) == before
    assert _grade_handoffs(h) == 1 and h.variant.calls.count("handoff") == 1
    await h.daemon.close(
        {
            "request_id": f"close:{h.sandbox_id}",
            "caller_kind": "runner",
            "reason": "deleted",
        }
    )
    h.check()


@pytest.mark.asyncio
async def test_an_advance_after_a_completed_handoff_records_no_second_one(tmp_path):
    """The handoff completed (and the summary), then the advance's own egress
    transition failed; a later advance to grading neither hands off again nor finishes the
    capture again."""
    from chutes_sandboxd.egress_link import LinkDown

    h = VariantHarness(tmp_path, role="agent")
    await h.begin(caller="runner")
    await _settle()
    link_advance = h.daemon.link.advance

    async def down_once(*arguments):
        h.daemon.link.advance = link_advance
        raise LinkDown("synthetic: the transition failed once")

    h.daemon.link.advance = down_once
    with pytest.raises(ApiError):
        await h.daemon.advance(_grading())
    assert _grade_handoffs(h) == 1 and h.variant.handed_off
    summaries = ops(h).count(("openshell_decision_summary", "outcome"))
    assert summaries == 1
    finished = []
    h.variant.finish_capture = lambda append: finished.append(1)
    response = await h.daemon.advance(_grading(KEY_B))
    assert response["phase"] == "grading"
    assert _grade_handoffs(h) == 1 and h.variant.calls.count("handoff") == 1
    assert ops(h).count(("openshell_decision_summary", "outcome")) == 1
    assert finished == []


@pytest.mark.asyncio
async def test_a_policy_route_on_a_standard_sandbox_is_not_openshell(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_policy(
            {
                "request_id": KEY_A,
                "caller_kind": "password",
                "policy": "",
                "if_revision": 0,
            }
        )
    assert caught.value.details == {"reason": "not_openshell"}


@pytest.mark.asyncio
async def test_outputs_serve_the_variants_td_held_blobs_after_the_store(tmp_path):
    """sandbox-api's final sync reads the TD-held export blobs at ``GET /outputs/<sha256>``
    (its ``store_td_blobs``): the store's outputs first, then the variant's, else 404.
    """
    h = VariantHarness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        held = ss.sha256_hex(b"gateway toml bytes")
        response = await client.get(f"/outputs/{held}")
        assert response.status == 200 and await response.read() == b"gateway toml bytes"
        assert ("held_blob", held) in h.variant.calls
        stored = h.daemon.store.put_output(b"an exec's stdout")
        h.variant.calls.clear()
        response = await client.get(f"/outputs/{stored}")
        assert await response.read() == b"an exec's stdout"
        assert h.variant.calls == []  # the store answered first
        response = await client.get("/outputs/" + "c" * 64)
        assert response.status == 404
        assert (await response.json())["error_code"] == "output_not_found"
        response = await client.get("/outputs/not-a-digest")
        assert response.status == 404 and h.variant.calls == [("held_blob", "c" * 64)]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_a_standard_sandbox_serves_only_its_store(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    client = TestClient(TestServer(build_app(h.daemon)))
    await client.start_server()
    try:
        response = await client.get("/outputs/" + ss.sha256_hex(b"gateway toml bytes"))
        assert response.status == 404
    finally:
        await client.close()


@pytest.mark.parametrize(
    "change, message",
    [
        ({"revision": 1}, "policy takes"),
        ({"policy_sha256": "3" * 64}, "policy takes"),
        ({"if_revision": None}, "policy takes"),  # removed below
        ({"if_revision": "0"}, "if_revision"),
        ({"if_revision": -1}, "if_revision"),
        ({"if_revision": True}, "if_revision"),
        ({"note": "x" * 257}, "note"),
        ({"note": 7}, "note"),
        ({"policy": 7}, "policy is a string"),
    ],
)
def test_the_policy_route_takes_the_contracts_body_only(
    tmp_path, monkeypatch, change, message
):
    """``{policy, if_revision, note}`` (with sandboxd's ``request_id`` and ``caller_kind``);
    anything else is 400 ``invalid_request`` before any record."""
    built, real = _real_variant(tmp_path, monkeypatch)
    body = {
        "request_id": KEY_A,
        "caller_kind": "password",
        "policy": POLICY,
        "if_revision": 0,
        "note": None,
    }
    real.check_policy(body)  # the contract's body
    real.check_policy({key: value for key, value in body.items() if key != "note"})
    candidate = {**body, **change}
    if change == {"if_revision": None}:
        candidate.pop("if_revision")
    with pytest.raises(VariantRefused, match=message) as caught:
        real.check_policy(candidate)
    assert caught.value.status == 400 and caught.value.code == "invalid_request"


def test_the_real_variant_refuses_a_header_in_credentials_order(tmp_path, monkeypatch):
    """The credential release's order before any record: malformed, sandbox, session_sha256,
    recipient, providers (the helper repeats all of them and opens the envelope)."""
    built, real = _real_variant(tmp_path, monkeypatch)
    session = built["session"]
    profiles = v5.DIRECT_PROFILES
    values = {
        "echo": {
            key: f"dummy-{key.lower()}" for key in op.profile_env_vars(profiles["echo"])
        }
    }
    envelope = ss.seal_credential_release(
        session, values=values, profiles={"echo": profiles["echo"]}
    )

    def body(**header):
        changed = json.loads(json.dumps(envelope))
        changed["header"].update(header)
        return ss.canonical(changed)

    other_sandbox = "0f5b5c2a-0000-4000-8000-0000000000ff"
    for header, reason in (
        ({"sandbox_id": other_sandbox}, "sandbox"),
        ({"sandbox_id": other_sandbox, "recipient_x25519": "e" * 64}, "sandbox"),
        ({"session_sha256": "0" * 64}, "session_sha256"),
        ({"session_sha256": "0" * 64, "recipient_x25519": "e" * 64}, "session_sha256"),
        ({"recipient_x25519": "e" * 64}, "recipient"),
        (
            {"recipient_x25519": "e" * 64, "providers": [{"name": "echo", "profile_sha256": "0" * 64}]},
            "recipient",
        ),
        ({"providers": [{"name": "echo", "profile_sha256": "0" * 64}]}, "providers"),
        (
            {"providers": [{"name": "nope", "profile_sha256": ss.openshell_profile_sha256(profiles["echo"])}]},
            "providers",
        ),
        ({"providers": []}, "malformed"),
        ({"replace": "no"}, "malformed"),
    ):  # fmt: skip
        with pytest.raises(VariantRefused) as caught:
            real.check_envelope(body(**header))
        assert caught.value.details == {"reason": reason}, header
    # Not canonical bytes: malformed.
    with pytest.raises(VariantRefused) as caught:
        real.check_envelope(ss.canonical(envelope) + b" ")
    assert caught.value.details == {"reason": "malformed"}


def test_the_real_variant_serves_exactly_its_td_held_export_blobs(
    tmp_path, monkeypatch
):
    """The configuration files, the hook's files and its list, the posture read-back projections,
    the relay CA bundle and the capture files, by sha256; never the gateway's database, its TLS
    material or the CLI's client files."""
    from chutes_sandbox.openshell import hook
    from chutes_sandboxd import variant as variant_module

    built, real = _real_variant(tmp_path, monkeypatch)
    real.hook_program = Path(hook.__file__)
    lay = real.layout
    served = {
        lay.gateway_toml: b"[openshell]\nversion = 2\n",
        lay.containers_conf: b"[containers]\n",
        lay.storage_conf: b"[storage]\n",
        lay.hook_json: b'{"version":"1.0.0"}',
        lay.hook_config: b'{"masks":[]}',
        lay.relay_ca: b"-----BEGIN CERTIFICATE-----\n",
        lay.capture_dir / ss.OCSF_CAPTURE_NAMES["gateway"]: b'{"class_uid":4001}\n',
        lay.capture_dir / ss.OCSF_CAPTURE_NAMES["supervisor"]: b"a stderr line\n",
        lay.otlp_dir / "otlp-000000.bin": b"\x0a\x01otlp",
    }
    never = {
        lay.gateway_db: b"SQLite format 3\0 credential store",
        lay.gateway_tls / "server" / "tls.key": b"test key material (not a real key)",
        lay.cli_home / "client.crt": b"client file",
        lay.policy_dir / "envelope.json": b'{"ciphertext":"x"}',
    }
    for path, data in {**served, **never}.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for data in served.values():
        assert real.held_blob(ss.sha256_hex(data)) == data
    program = Path(hook.__file__).read_bytes()
    assert real.held_blob(ss.sha256_hex(program)) == program
    for data in never.values():
        assert real.held_blob(ss.sha256_hex(data)) is None
    # The posture projections: their sha256 is the session's readback_sha256.
    posture = built["session"]["posture"]
    for side in ("workload", "supervisor"):
        projection = {
            key: value
            for key, value in posture[side].items()
            if key != "readback_sha256"
        }
        data = ss.canonical(projection)
        assert real.held_blob(ss.sha256_hex(data)) == data
    real.grader_posture = v5.grader_readback(built["session"])
    grader = {k: v for k, v in real.grader_posture.items() if k != "readback_sha256"}
    assert real.held_blob(ss.sha256_hex(ss.canonical(grader))) == ss.canonical(grader)
    # The hook files' list is the one ``configs.hooks_sha256`` names.
    from chutes_sandbox.openshell import configs

    listing = configs.hooks_sha256(
        {
            lay.hook_json.name: served[lay.hook_json],
            lay.hook_config.name: served[lay.hook_config],
            Path(hook.__file__).name: program,
        }
    )
    listed = real.held_blob(listing)
    assert listed is not None and ss.sha256_hex(listed) == listing
    # A file past the capture cap is never read whole.
    monkeypatch.setattr(variant_module, "HELD_BLOB_MAX_BYTES", 4)
    assert real.held_blob(ss.sha256_hex(served[lay.storage_conf])) is None
    assert real.held_blob("0" * 64) is None


def test_a_v5_session_needs_the_variant_and_a_v4_one_refuses_it(tmp_path):
    built = v5.variant_session("console")
    material = (
        built["session"],
        built["signature"],
        None,
        None,
        built["transcript_key"],
        None,
    )
    with pytest.raises(ValueError):
        Harness(tmp_path, material=material, caller_kind="password")
    with pytest.raises(ValueError):
        Harness(tmp_path / "v4", daemon_kwargs={"variant": object()})


# --- the real Variant's own parts (a layout on a temporary /run) --------------------------------

POLICY = """version: 1
process: {run_as_user: "1000", run_as_group: "1000"}
network_policies:
  github_ro:
    endpoints:
      - {host: api.github.com, port: 443, protocol: rest, enforcement: enforce, access: read-only}
    binaries: [{path: /usr/bin/curl}]
  npm_audit:
    endpoints:
      - {host: registry.npmjs.org, port: 443, protocol: rest, enforcement: audit, access: read-only}
    binaries: [{path: /usr/bin/curl}]
  echo:
    endpoints:
      - {host: echo.example.org, port: 443, protocol: rest, enforcement: enforce, access: read-write}
    binaries: [{path: /usr/bin/curl}]
"""


def _real_variant(tmp_path, monkeypatch):
    from chutes_sandbox.openshell import agent as openshell_agent
    from chutes_sandbox.openshell.layout import Layout
    from chutes_sandboxd import variant as variant_module

    built = v5.variant_session("console")
    session = json.loads(json.dumps(built["session"]))
    providers = [
        {"name": name, "profile": profile}
        for name, profile in sorted(v5.DIRECT_PROFILES.items())
    ]
    compiled = op.compile_policy(POLICY, providers)
    session["openshell"]["compiled_policy_sha256"] = compiled.compiled_sha256
    session["openshell"]["base_policy_sha256"] = compiled.received_sha256
    built = v5.resigned(built, session)
    lay = Layout(session["sandbox_id"], tmp_path / "run")
    lay.policy_dir.mkdir(parents=True)
    (lay.policy_dir / "base.json").write_bytes(compiled.compiled_bytes)
    for provider in compiled.providers:
        (lay.policy_dir / f"profile-{provider.name}.json").write_bytes(
            ss.canonical(dict(provider.profile))
        )
    state = type("S", (), {})()
    state.layout, state.base_load, state.mask_args, state.probe = (
        lay,
        {"time_ms": 1794974053000, "policy_hash": "a" * 64, "version": 2},
        [],
        {"landlock_abi": 8, "qualified": True, "stages": ["capabilities_zero"]},
    )
    state.ids = {"workload": "w", "supervisor": "s", "openshell_sandbox": "o"}
    openshell_agent.write_state(state)
    platform = {
        "schema": "chutes.sandbox-platform-endpoints.v1",
        "names": ["sandbox-api.example", "internal", "telemetry.data.nvidia.com"],
        "cidrs": ["10.96.0.0/20"],
    }
    monkeypatch.setattr(variant_module.Variant, "_platform", lambda self: platform)

    async def spawn(argv, pass_fds=()):
        raise AssertionError("no process in these tests")

    async def systemctl(*arguments):
        return ""

    from chutes_sandboxd.podman import Podman

    own = Podman(
        session["sandbox_id"],
        "tmpfs",
        run_root=tmp_path / "run",
        cgroup_root=tmp_path / "cgroup",
    )
    real = variant_module.Variant(
        session=session,
        key=session["sandbox_id"],
        storage_mode="tmpfs",
        own_podman=own,
        release_key=built["release_key"],
        spawn_helper=spawn,
        systemctl=systemctl,
        run_root=tmp_path / "run",
        cgroup_root=tmp_path / "cgroup",
    )
    return built, real


def test_the_real_variant_recompiles_its_base_and_states_ready(tmp_path, monkeypatch):
    built, real = _real_variant(tmp_path, monkeypatch)
    ready = real.ready_data()
    assert ready["base"]["audit_endpoints"] == [
        {
            "enforcement": "audit",
            "host": "registry.npmjs.org",
            "ports": [443],
            "rule": "npm_audit",
        }
    ]
    ss._openshell_ready_ok(ready, built["session"], "ready")
    assert real.view()["providers"] == [
        {
            "name": item["name"],
            "profile_sha256": item["profile_sha256"],
            "sealed": False,
        }
        for item in built["session"]["openshell"]["providers"]
    ]


def test_the_real_variants_close_removes_its_image_store_after_the_units_stop(
    tmp_path, monkeypatch
):
    """The sandbox's OpenShell image store, which the agent loaded at the start, goes at the close
    once the gateway and Podman service stop."""
    built, real = _real_variant(tmp_path, monkeypatch)
    lay = real.layout
    (lay.image_store / "overlay" / "layer").mkdir(parents=True)
    (lay.image_store / "overlay" / "layer" / "diff").write_bytes(b"x")
    seen = []

    async def systemctl(*arguments):
        seen.append((arguments, lay.image_dir.exists()))
        return ""

    real.systemctl = systemctl
    asyncio.run(real.teardown())
    assert seen == [
        (("stop", lay.gateway_unit), True),
        (("stop", lay.podman_unit), True),
    ]
    assert not lay.image_dir.exists()
    # The rest of the sandbox's /run is not the teardown's.
    assert lay.policy_dir.is_dir()


def test_the_real_variants_exec_closes_the_helpers_stdin(tmp_path, monkeypatch):
    """An exec carries no stdin; the gateway CLI's helper gets EOF at once (an agent CLI's ``exec``
    read an open pipe to its timeout), as the standard exec's podman has /dev/null.
    """
    built, real = _real_variant(tmp_path, monkeypatch)
    spawned = []

    class Stdin:
        closed = False

        def close(self):
            self.closed = True

    class Process:
        def __init__(self):
            self.stdin = Stdin()

    async def spawn(argv, pass_fds=()):
        spawned.append(list(argv))
        return Process()

    real.spawn_helper = spawn
    process = asyncio.run(
        real.exec_spawn({"argv": ["agent-cli", "exec", "hi"], "timeout_seconds": 60})
    )
    assert process.stdin.closed is True
    (argv,) = spawned
    assert argv[-3:] == ["agent-cli", "exec", "hi"] and "--no-tty" in argv


def test_the_variants_store_names_the_services_additional_image_stores(
    tmp_path, monkeypatch
):
    """With ``--root``/``--runroot`` on the command line podman does not apply the service's
    ``storage.conf`` ``additionalimagestores``, so the stopped workload's image (in the sandbox's
    own store) was not known to the handoff's inspect. The direct store names both stores, those the
    agent rendered into its ``storage.conf``, and restates nodev."""
    from chutes_sandbox.openshell import configs
    from chutes_sandboxd.podman import IMAGE_STORE_OPTION, SHARED_STORAGE_OPTIONS

    built, real = _real_variant(tmp_path, monkeypatch)
    argv = real.store.argv("container", "inspect", "w")
    stores = [real.layout.image_store, real.own.paths.root]
    assert argv[1:4] == [
        f"--storage-opt={SHARED_STORAGE_OPTIONS[0]}",
        *(f"--storage-opt={IMAGE_STORE_OPTION}={path}" for path in stores),
    ]
    assert argv[argv.index("--storage-driver=overlay") + 2 :][-3:] == [
        "container",
        "inspect",
        "w",
    ]
    assert f"--root={real.paths.root}" in argv
    assert real.store.environment(["diff"])["CONTAINERS_STORAGE_CONF"] == str(
        real.layout.storage_conf
    )
    # The same two stores, in the same order, as the agent's storage.conf for this sandbox.
    rendered = configs.storage_conf(
        graphroot=real.paths.root, runroot=real.paths.runroot, image_stores=stores
    ).decode()
    assert (
        "additionalimagestores = [" + ", ".join(f'"{path}"' for path in stores) + "]"
        in rendered
    )


def test_the_real_variant_checks_revisions_against_the_session_fence(
    tmp_path, monkeypatch
):
    built, real = _real_variant(tmp_path, monkeypatch)
    narrowed = POLICY.replace(
        "  echo:\n    endpoints:\n      - {host: echo.example.org, port: 443, protocol: rest,"
        " enforcement: enforce, access: read-write}\n    binaries: [{path: /usr/bin/curl}]\n",
        "",
    )
    request = real.check_policy(
        {
            "request_id": KEY_A,
            "caller_kind": "password",
            "policy": narrowed,
            "if_revision": 0,
        }
    )
    accept = real.policy_accept(request, "password")
    assert accept["revision"] == 1 and accept["removed"][0]["rule"] == "echo"
    with pytest.raises(VariantRefused) as caught:
        real.check_policy(
            {
                "request_id": KEY_A,
                "caller_kind": "password",
                "policy": POLICY
                + "  x:\n    endpoints: [{host: example.com, port: 443}]\n",
                "if_revision": 0,
            }
        )
    assert caught.value.code == "openshell_outside_fence"
    with pytest.raises(VariantRefused) as caught:
        real.check_policy(
            {
                "request_id": KEY_A,
                "caller_kind": "password",
                "policy": POLICY,
                "if_revision": 3,
            }
        )
    assert caught.value.code == "openshell_revision_conflict"


class FakeCli:
    """The gateway CLI as ``apply_policy`` drives it: ``script`` lists, per call of
    ``revisions``, the rows or an exception; ``set_policy`` answers ``set_result``."""

    def __init__(self, real, rows, set_result, on_set=None):
        self.real, self.rows, self.set_result, self.on_set = (
            real,
            rows,
            set_result,
            on_set,
        )
        self.calls: list = []

    async def revisions(self):
        self.calls.append("revisions")
        step = self.rows.pop(0) if len(self.rows) > 1 else self.rows[0]
        if isinstance(step, BaseException):
            raise step
        return step

    async def set_policy(self, path, *, timeout):
        self.calls.append("set")
        if self.on_set is not None:
            self.on_set()
        if isinstance(self.set_result, BaseException):
            raise self.set_result
        return self.set_result


class CliResult:
    def __init__(self, rc=0, stderr=b""):
        self.rc, self.stdout, self.stderr = rc, b"", stderr


BASE_ROWS = [{"version": 2, "hash": "a" * 64, "status": "loaded"}]
LOADED_ROWS = BASE_ROWS + [{"version": 3, "hash": "b" * 64, "status": "loaded"}]


def _revision_request(real):
    narrowed = POLICY.replace(
        "  echo:\n    endpoints:\n      - {host: echo.example.org, port: 443, protocol: rest,"
        " enforcement: enforce, access: read-write}\n    binaries: [{path: /usr/bin/curl}]\n",
        "",
    )
    return real.check_policy(
        {
            "request_id": KEY_A,
            "caller_kind": "password",
            "policy": narrowed,
            "if_revision": 0,
        }
    )


def _fast(real, monkeypatch, bound=2):
    from chutes_sandboxd import variant as variant_module

    async def no_sleep(seconds):
        await asyncio.sleep(0)

    monkeypatch.setattr(variant_module, "LOAD_BOUND_SECONDS", bound)
    real.sleep = no_sleep


@pytest.mark.asyncio
async def test_a_revision_never_given_to_the_gateway_fails_and_settles(
    tmp_path, monkeypatch
):
    from chutes_sandbox.openshell.gateway import GatewayError

    built, real = _real_variant(tmp_path, monkeypatch)
    _fast(real, monkeypatch)
    real.cli = FakeCli(real, [GatewayError("policy list exited 1")], CliResult())
    outcome = await real.apply_policy(_revision_request(real), 1794974053500)
    assert outcome["status"] == "failed"
    assert outcome["error_code"] == "openshell_unavailable"
    assert real.cli.calls == ["revisions"]  # nothing given to the gateway
    assert real.revisions.in_flight is None and real.revision == 0


@pytest.mark.asyncio
async def test_a_refused_revision_fails_and_settles(tmp_path, monkeypatch):
    built, real = _real_variant(tmp_path, monkeypatch)
    _fast(real, monkeypatch)
    real.cli = FakeCli(real, [BASE_ROWS], CliResult(rc=1, stderr=b"policy rejected"))
    outcome = await real.apply_policy(_revision_request(real), 1794974053500)
    assert outcome["error_code"] == "openshell_policy_invalid"
    assert real.revisions.in_flight is None


@pytest.mark.asyncio
async def test_a_revision_is_written_for_the_clis_group_to_read(tmp_path, monkeypatch):
    """The CLI that reads ``--policy`` runs as the CLI's user, so the revision file is
    root's, 0640, with the group the start gave the policy directory."""
    import os
    import stat

    built, real = _real_variant(tmp_path, monkeypatch)
    _fast(real, monkeypatch)
    seen = []

    def on_set():
        path = real.layout.policy_dir / "revision-1.json"
        info = os.stat(path)
        seen.append((stat.S_IMODE(info.st_mode), info.st_gid, path.read_bytes()))

    request = _revision_request(real)
    real.cli = FakeCli(
        real, [BASE_ROWS], CliResult(rc=1, stderr=b"policy rejected"), on_set=on_set
    )
    await real.apply_policy(request, 1794974053500)
    assert seen == [
        (
            0o640,
            os.stat(real.layout.policy_dir).st_gid,
            request.revision.compiled.compiled_bytes,
        )
    ]


@pytest.mark.parametrize(
    "set_result",
    [
        TimeoutError(),  # the CLI hung past its own bound
        "gateway_error",  # the CLI's call itself failed
        CliResult(rc=1, stderr=b"error: timeout waiting for the supervisor"),
    ],
)
@pytest.mark.asyncio
async def test_a_revision_whose_cli_gave_no_answer_is_still_awaited(
    tmp_path, monkeypatch, set_result
):
    """Once the CLI ran, the revision may load: an error, a hang or an unreadable list
    is polled again (never ``failed``, never an immediate self-close), and the version that
    then loads completes it."""
    from chutes_sandbox.openshell.gateway import GatewayError

    if set_result == "gateway_error":
        set_result = GatewayError("policy set exited -1")
    built, real = _real_variant(tmp_path, monkeypatch)
    _fast(real, monkeypatch, bound=30)

    def supervisor_loads():
        real.loads.append(
            {"time_ms": 1794974055000, "policy_hash": "c" * 64, "version": 3}
        )

    real.cli = FakeCli(
        real,
        [BASE_ROWS, GatewayError("policy list exited 1"), BASE_ROWS, LOADED_ROWS],
        set_result,
        on_set=supervisor_loads,
    )
    outcome = await real.apply_policy(_revision_request(real), 1794974053500)
    assert outcome["status"] == "completed", outcome
    assert outcome["gateway_version"] == 3 and outcome["loaded_at_ms"] == 1794974055000
    assert real.revision == 1 and real.revisions.in_flight is None


@pytest.mark.asyncio
async def test_a_revision_whose_state_stays_unknown_reaches_the_300_s_rule(
    tmp_path, monkeypatch
):
    """Never loaded and never refused within the bound: TimeoutError (the route fails
    the sandbox; the revision stays in flight for the close's outcome_unknown)."""
    from chutes_sandbox.openshell.gateway import GatewayError

    built, real = _real_variant(tmp_path, monkeypatch)
    _fast(real, monkeypatch, bound=0)
    real.cli = FakeCli(
        real, [BASE_ROWS, GatewayError("policy list exited 1")], TimeoutError()
    )
    with pytest.raises(TimeoutError):
        await real.apply_policy(_revision_request(real), 1794974053500)
    assert real.revisions.in_flight is not None and real.revision == 0


@pytest.mark.asyncio
async def test_otlp_bodies_past_the_cap_are_a_gap_before_the_summary(
    tmp_path, monkeypatch
):
    """The sink's capped bodies are never hidden."""
    built, real = _real_variant(tmp_path, monkeypatch)
    real.otlp.capped = 3
    appended = []

    async def append(op_name, data, *, terminal=True):
        appended.append((op_name, dict(data)))
        return {"seq": len(appended)}

    summary = await real.finish_capture(append)
    gaps = [data for op_name, data in appended if op_name == "openshell_log_gap"]
    assert gaps == [
        {
            "count": 3,
            "detail": "3 OTLP request bodies past the capture cap",
            "kind": "capped",
            "source": "otlp",
        }
    ]
    ss._openshell_log_gap_ok(gaps[0], "gap")
    assert summary["otlp_files"] == [] and real.view()["log_gaps"] == [
        {"count": 3, "kind": "capped", "source": "otlp"}
    ]


def test_the_real_variant_checks_an_envelopes_header_before_any_record(
    tmp_path, monkeypatch
):
    built, real = _real_variant(tmp_path, monkeypatch)
    session = built["session"]
    profiles = v5.DIRECT_PROFILES
    values = {
        name: {
            key: f"dummy-{key.lower()}" for key in op.profile_env_vars(profiles[name])
        }
        for name in ("echo",)
    }
    envelope = ss.seal_credential_release(
        session, values=values, profiles={"echo": profiles["echo"]}
    )
    body = ss.canonical(envelope)
    checked = real.check_envelope(body)
    assert checked[2]["providers"] == ["echo"] and checked[2][
        "envelope_sha256"
    ] == ss.sha256_hex(body)
    with pytest.raises(VariantRefused) as caught:
        real.check_envelope(b"not json")
    assert caught.value.details == {"reason": "malformed"}
    with pytest.raises(VariantRefused) as caught:
        real.check_envelope(b"x" * (ss.MAX_CREDENTIAL_ENVELOPE + 1))
    assert caught.value.code == "payload_too_large"


@pytest.mark.asyncio
async def test_a_release_not_in_effect_is_unavailable_recorded_and_resent_so(tmp_path):
    """Providers installed but not in effect within the route's deadline: the
    outcome fails ``openshell_unavailable`` (its providers named as installed), the route
    answers 503, the chain verifies, and a resend answers the same without a record."""
    h = VariantHarness(tmp_path)
    await h.begin()
    names = [item["name"] for item in h.session["openshell"]["providers"]]

    async def open_envelope(envelope, digest):
        outcome = {
            "error_code": "openshell_unavailable",
            "installed": names,
            "refusal": None,
            "status": "failed",
        }
        h.variant.outcomes[digest] = outcome
        return outcome

    h.variant.open_envelope = open_envelope
    query = {"request_id": KEY_A, "caller_kind": "password"}
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_credentials(query, b'{"envelope":2}')
    assert (caught.value.status, caught.value.code) == (503, "openshell_unavailable")
    (outcome,) = [
        record["data"]
        for record in records(h)
        if record["op"] == "openshell_credentials" and record["stage"] == "outcome"
    ]
    assert outcome["error_code"] == "openshell_unavailable"
    assert outcome["installed"] == names and outcome["refusal"] is None
    count = len(records(h))
    with pytest.raises(ApiError) as again:
        await h.daemon.openshell_credentials(
            {**query, "request_id": KEY_B}, b'{"envelope":2}'
        )
    assert (again.value.status, again.value.code) == (503, "openshell_unavailable")
    assert len(records(h)) == count


def _helper_installing(real, names):
    """sandboxd's helper spawner, answering as the credential helper does once it installed
    ``names`` (no value reaches sandboxd)."""
    spawned = []

    class Process:
        returncode = 0

        async def communicate(self, data):
            spawned.append(json.loads(data))
            answer = {"result": "ok", "installed": list(names)}
            return (json.dumps(answer) + "\n").encode(), b""

    async def spawn_helper(argv, pass_fds=()):
        return Process()

    real.own.spawn_helper = spawn_helper
    return spawned


@pytest.mark.parametrize(
    "in_effect, expected",
    [
        ("ready", "completed"),
        ("not_ready", "openshell_unavailable"),
        ("timeout", "openshell_unavailable"),
    ],
)
def test_the_real_variant_completes_a_release_only_once_its_providers_are_in_effect(
    tmp_path, monkeypatch, in_effect, expected
):
    """After the helper installed and attached the providers, each is held to
    OpenShell's readiness report (``provider_in_effect``) within what is left of the route's
    ``HELPER_SECONDS``, before the outcome reads ``completed``."""
    built, real = _real_variant(tmp_path, monkeypatch)
    _helper_installing(real, ["echo", "github"])
    waits = []

    async def provider_in_effect(name, timeout_seconds):
        waits.append((name, timeout_seconds))
        if in_effect == "timeout":
            raise asyncio.TimeoutError()
        return in_effect

    real.cli.provider_in_effect = provider_in_effect
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "d" * 64))
    if expected == "completed":
        assert outcome == {
            "error_code": None,
            "installed": ["echo", "github"],
            "refusal": None,
            "status": "completed",
        }
        assert [name for name, _ in waits] == ["echo", "github"]
    else:
        assert outcome == {
            "error_code": "openshell_unavailable",
            "installed": ["echo", "github"],
            "refusal": None,
            "status": "failed",
        }
        assert [name for name, _ in waits] == ["echo"]
    # Installed in the gateway either way (a later envelope for them replaces).
    assert real.installed == {"echo", "github"}
    from chutes_sandbox.openshell import gateway as gateway_module
    from chutes_sandboxd import variant as variant_module

    # At most PROVIDER_READY_SECONDS (40) for the readiness wait, the CLI's own --timeout ending its
    # margin before that: the 503 fits chutes-api's 60 s forward.
    bound = (
        variant_module.PROVIDER_READY_SECONDS
        - gateway_module.PROVIDER_STATUS_MARGIN_SECONDS
    )
    assert bound == 35
    assert all(0 < seconds <= bound for _, seconds in waits)


def test_a_superseded_status_is_asked_again_and_a_good_release_completes(
    tmp_path, monkeypatch
):
    """A policy revision or another release during the wait supersedes the status's observed state
    (terminal for that status, the CLI exits 1); while time is left the status is asked again on the
    new state, so the release completes."""
    built, real = _real_variant(tmp_path, monkeypatch)
    _helper_installing(real, ["echo"])
    answers = ["superseded", "superseded", "ready"]
    waits = []

    async def provider_in_effect(name, timeout_seconds):
        waits.append((name, timeout_seconds))
        return answers.pop(0)

    async def no_sleep(seconds):
        return None

    real.cli.provider_in_effect = provider_in_effect
    real.sleep = no_sleep
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "f" * 64))
    assert outcome["status"] == "completed" and [n for n, _ in waits] == ["echo"] * 3

    # Superseded until the bound: the release is unavailable, no wait past it.
    _helper_installing(real, ["echo"])
    from chutes_sandboxd import variant as variant_module

    monkeypatch.setattr(variant_module, "PROVIDER_READY_SECONDS", 7)

    async def always_superseded(name, timeout_seconds):
        waits.append((name, timeout_seconds))
        return "superseded"

    async def short_sleep(seconds):
        await asyncio.sleep(0.05)

    real.cli.provider_in_effect = always_superseded
    real.sleep = short_sleep
    waits.clear()
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "0" * 64))
    assert outcome["error_code"] == "openshell_unavailable"
    assert waits and all(seconds <= 2 for _, seconds in waits)


def test_the_readiness_wait_counts_in_the_routes_deadline(tmp_path, monkeypatch):
    """No time left of the route's deadline: no wait is started and the release is
    ``openshell_unavailable``."""
    from chutes_sandbox.openshell import credentials as credentials_module

    built, real = _real_variant(tmp_path, monkeypatch)
    _helper_installing(real, ["echo"])
    monkeypatch.setattr(credentials_module, "HELPER_SECONDS", 3)
    waits = []

    async def provider_in_effect(name, timeout_seconds):
        waits.append(name)
        return "ready"

    real.cli.provider_in_effect = provider_in_effect
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "e" * 64))
    assert outcome["error_code"] == "openshell_unavailable" and waits == []


@pytest.mark.asyncio
async def test_a_resent_refused_envelope_is_refused_again_without_a_record(tmp_path):
    h = VariantHarness(tmp_path)
    await h.begin()
    body = b'{"refused":1}'
    h.variant.outcomes[ss.sha256_hex(body)] = {
        "error_code": "credential_release_refused",
        "installed": [],
        "refusal": "decrypt",
        "status": "failed",
    }
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.openshell_credentials(
            {"request_id": KEY_A, "caller_kind": "password"}, body
        )
    assert caught.value.code == "credential_release_refused"
    assert caught.value.details == {"reason": "decrypt"}
    assert len(records(h)) == count


def test_the_real_variants_handoff_protects_the_graders_init(tmp_path, monkeypatch):
    """The grade handoff gives the grader's init (the standard workload's: the shell and its
    idle sleep) the standard workload's OOM protection (``proctree.protect_main`` at
    ``INIT_OOM_SCORE_ADJ``, read back) on the grader's main pid, the sandbox's cgroup and the
    variant's helper spawner; a grader without a main pid is refused by ``protect_main``.
    """
    from chutes_sandboxd import proctree
    from chutes_sandboxd import variant as variant_module

    built, real = _real_variant(tmp_path, monkeypatch)
    session, key = real.session, real.key
    protect_grader_init_itself = variant_module.protect_grader_init
    seen = {}

    async def run_handoff(context):
        seen["context"] = context
        await context.protect_init()
        return {"status": "failed", "grader_posture": None}

    async def protect_grader_init(own, session_, key_, spawn_helper):
        seen["protect"] = (own, session_["sandbox_id"], key_, spawn_helper)

    async def stop_watch():
        return None

    monkeypatch.setattr(variant_module.handoff_module, "run_handoff", run_handoff)
    monkeypatch.setattr(variant_module, "protect_grader_init", protect_grader_init)
    real.stop_watch = stop_watch
    asyncio.run(real.handoff({}, operations=None))
    assert seen["protect"] == (real.own, session["sandbox_id"], key, real.spawn_helper)

    class Own:
        def __init__(self, pid):
            self.pid = pid

        async def run(self, *arguments, timeout=None):
            assert arguments[:3] == (
                "container",
                "inspect",
                f"sbx-{session['sandbox_id']}",
            )
            document = [{"State": {"Pid": self.pid}}]
            return type("R", (), {"rc": 0, "stdout": json.dumps(document).encode()})()

    calls = []

    async def protect(pid, cgroup, spawn_helper):
        calls.append((pid, cgroup, spawn_helper))
        if pid is None:
            raise proctree.ProtectError("the container's main pid is unknown")
        return proctree.INIT_OOM_SCORE_ADJ

    spawn = object()
    value = asyncio.run(
        protect_grader_init_itself(Own(4242), session, key, spawn, protect=protect)
    )
    assert value == proctree.INIT_OOM_SCORE_ADJ
    assert calls == [(4242, f"/chutes-sandboxes/{key}", spawn)]
    with pytest.raises(proctree.ProtectError):
        asyncio.run(
            protect_grader_init_itself(Own(0), session, key, spawn, protect=protect)
        )
    assert calls[-1] == (None, f"/chutes-sandboxes/{key}", spawn)
    # By default it is sandboxd's own protect_main (the standard workload's begin's).
    import inspect

    default = inspect.signature(protect_grader_init_itself).parameters["protect"]
    assert default.default is proctree.protect_main


def _helper_answering(real, answers):
    """sandboxd's helper spawner answering each run with the next of ``answers``; the requests
    it read (no value reaches sandboxd)."""
    spawned = []

    class Process:
        returncode = 0

        def __init__(self, answer):
            self.answer = answer

        async def communicate(self, data):
            spawned.append(json.loads(data))
            return (json.dumps(self.answer) + "\n").encode(), b""

    async def spawn_helper(argv, pass_fds=()):
        return Process(answers.pop(0))

    real.own.spawn_helper = spawn_helper
    return spawned


def test_an_install_refusal_records_what_the_helper_installed_before_it(
    tmp_path, monkeypatch
):
    """The helper's ``install`` refusal names the providers it installed and
    attached before the failure; sandboxd records them in the outcome (``installed``, which the
    shared module admits on a failed release) and in its own record of what the gateway holds,
    so the next release's request names them (its replace updates them). Names that are not
    the session's, or not names, are dropped; any other refusal installed nothing."""
    built, real = _real_variant(tmp_path, monkeypatch)
    spawned = _helper_answering(
        real,
        [
            {
                "result": "refused",
                "reason": "install",
                "installed": ["echo", "intruder", 3],
            },
            {"result": "refused", "reason": "decrypt", "installed": ["github"]},
            {"result": "ok", "installed": ["echo", "github"]},
        ],
    )

    async def provider_in_effect(name, timeout_seconds):
        return "ready"

    real.cli.provider_in_effect = provider_in_effect
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "a" * 64))
    assert outcome == {
        "error_code": "credential_release_refused",
        "installed": ["echo"],
        "refusal": "install",
        "status": "failed",
    }
    ss._openshell_credentials_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "credentials"
    )
    assert real.installed == {"echo"}
    outcome = asyncio.run(real.open_envelope({"header": {"replace": True}}, "b" * 64))
    assert outcome["refusal"] == "decrypt" and outcome["installed"] == []
    assert real.installed == {"echo"}
    outcome = asyncio.run(real.open_envelope({"header": {"replace": True}}, "c" * 64))
    assert outcome["status"] == "completed"
    assert [request["installed"] for request in spawned] == [[], ["echo"], ["echo"]]
    assert real.installed == {"echo", "github"}


def test_a_provider_left_unattached_is_recorded_apart_and_named_to_the_next_release(
    tmp_path, monkeypatch
):
    """A provider the gateway took but whose attach failed (the answer's ``unattached``) is not
    installed (the outcome does not name it: it is not in effect) but is recorded apart and
    named to the next release's helper, whose update and required attach then install it.
    """
    built, real = _real_variant(tmp_path, monkeypatch)
    spawned = _helper_answering(
        real,
        [
            {
                "result": "refused",
                "reason": "install",
                "installed": ["echo"],
                "unattached": ["github", "intruder"],
            },
            {"result": "ok", "installed": ["github"]},
        ],
    )

    async def provider_in_effect(name, timeout_seconds):
        return "ready"

    real.cli.provider_in_effect = provider_in_effect
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "a" * 64))
    assert outcome["installed"] == ["echo"] and outcome["refusal"] == "install"
    ss._openshell_credentials_ok(
        {"stage": "outcome", "data": outcome}, built["session"], "credentials"
    )
    assert real.installed == {"echo"} and real.unattached == {"github"}
    outcome = asyncio.run(real.open_envelope({"header": {"replace": False}}, "b" * 64))
    assert outcome["status"] == "completed" and outcome["installed"] == ["github"]
    assert [(r["installed"], r["unattached"]) for r in spawned] == [
        ([], []),
        (["echo"], ["github"]),
    ]
    assert real.installed == {"echo", "github"} and real.unattached == set()


# the workload's root, held from the begin ------------------------------------------------------


def _workload_tree(root: Path) -> Path:
    """A workload container's tree: ``/.openshell`` with its channel and control directories,
    ordinary directories, a merged-usr ``/bin`` link and the links a workload could plant toward
    ``/.openshell``.
    """
    import os

    (root / ".openshell" / "channel" / "control").mkdir(parents=True)
    (root / ".openshell" / "channel" / "control" / "canary").write_bytes(b"reserved")
    (root / "tmp" / "real").mkdir(parents=True)
    (root / "tmp" / "real" / "file").write_bytes(b"real file")
    (root / "usr" / "bin").mkdir(parents=True)
    (root / "usr" / "bin" / "ls").write_bytes(b"")
    os.symlink("usr/bin", root / "bin")
    os.symlink("/.openshell/channel", root / "tmp" / "absolute")
    os.symlink("../.openshell", root / "tmp" / "relative")
    os.symlink("../../../../../../.openshell", root / "tmp" / "above")
    os.symlink("/tmp/hop", root / "tmp" / "chain")
    os.symlink("/tmp/absolute", root / "tmp" / "hop")
    os.symlink("loop", root / "tmp" / "loop")
    os.symlink("/tmp/real", root / "tmp" / "elsewhere")
    os.symlink("/tmp/real/../../.openshell/channel", root / "tmp" / "dotdot")
    return root


class _Workload:
    """A running process standing in for the workload's main process, and a ``/proc`` for it
    whose ``root`` is the test tree: its cgroup the workload container's own leaf under the
    session's ``cgroup_parent`` (podman's ``libpod-<id>``; the fakes' workload id is ``w``), the
    workload's id maps."""

    def __init__(self, tmp_path, session, *, uid_map="0 200000 65536", cgroup=None):
        import subprocess

        self.process = subprocess.Popen(["sleep", "300"])
        self.root = _workload_tree(tmp_path / "root")
        self.proc = tmp_path / "proc"
        base = self.proc / str(self.process.pid)
        base.mkdir(parents=True)
        import os

        os.symlink(self.root, base / "root")
        parent = session["posture"]["workload"]["cgroup_parent"]
        (base / "cgroup").write_text(
            f"0::{cgroup if cgroup is not None else parent + '/libpod-w'}\n"
        )
        for name in ("uid_map", "gid_map"):
            (base / name).write_text(f"         {uid_map}\n")

    @property
    def pid(self) -> int:
        return self.process.pid

    def end(self) -> None:
        self.process.kill()
        self.process.wait()


def _begin_held(real, monkeypatch, workload) -> None:
    """``real.begin()`` against ``workload`` (the gateway and the read-back faked)."""
    from chutes_sandboxd import variant as variant_module

    class Cli:
        async def sandbox(self):
            return {"phase": "Ready", "id": "o"}

        async def stop(self):
            return None

        async def delete(self):
            return None

    async def containers(service, sandbox_id):
        return {"workload": "w", "supervisor": "s"}

    async def inspect(service, container):
        return {"Id": container, "State": {"Pid": workload.pid}}

    real.cli = Cli()
    real.copier.proc_root = workload.proc
    monkeypatch.setattr(variant_module.readback_module, "containers", containers)
    monkeypatch.setattr(variant_module.readback_module, "inspect", inspect)
    asyncio.run(real.begin())


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("/", None),
        ("/bin/ls", None),
        ("/tmp/real", None),
        ("/tmp/elsewhere/new-file", None),
        ("/tmp/missing/x", None),
        ("/usr/bin/ls/x", None),
        ("/.openshell", "reserved_path"),
        ("/.openshell/channel/sock", "reserved_path"),
        ("/tmp/absolute", "reserved_path"),
        ("/tmp/absolute/control", "reserved_path"),
        ("/tmp/relative/channel", "reserved_path"),
        ("/tmp/above/channel", "reserved_path"),
        ("/tmp/chain/x", "reserved_path"),
        ("/tmp/dotdot/x", "reserved_path"),
        ("/tmp/loop/x", "link_loop"),
    ],
)
def test_a_path_is_checked_in_the_held_root(tmp_path, monkeypatch, path, reason):
    """``check_path`` refuses a path reaching ``/.openshell`` by its text or through any link the
    workload planted (resolved in the root held from the begin, the container's way: an absolute
    target from its root, ``..`` never above it), a link loop as ``link_loop``; ordinary links (a
    merged-usr ``/bin``) and paths still to be made pass."""
    built, real = _real_variant(tmp_path, monkeypatch)
    workload = _Workload(tmp_path, built["session"])
    try:
        _begin_held(real, monkeypatch, workload)
        if reason is None:
            real.check_path(path)
        else:
            with pytest.raises(VariantRefused) as caught:
                real.check_path(path)
            assert (caught.value.status, caught.value.code) == (400, "invalid_request")
            assert caught.value.details == {"reason": reason}
    finally:
        real.copier.close()
        workload.end()


@pytest.mark.asyncio
async def test_the_begin_holds_the_workload_root_once(tmp_path, monkeypatch):
    """The begin holds the workload's main process (a pidfd), its root and ``/.openshell`` with the
    identities of the channel's mount roots; then neither the request's check nor a file operation
    opens ``/proc/<pid>/root`` again."""
    import os

    from chutes_sandboxd.operations import Operations
    from chutes_sandboxd.podman import Podman
    from chutes_sandboxd.proctree import ProcTree
    from chutes_sandboxd.store import Store

    built, real = _real_variant(tmp_path, monkeypatch)
    workload = _Workload(tmp_path, built["session"])
    try:
        await asyncio.to_thread(_begin_held, real, monkeypatch, workload)
        copier = real.copier
        assert real.workload_pid == workload.pid and copier.held
        root = os.stat(workload.root)
        assert copier.root_identity == (root.st_dev, root.st_ino)
        expected = [
            os.stat(workload.root / path)
            for path in (
                ".openshell",
                ".openshell/channel",
                ".openshell/channel/control",
            )
        ]
        assert list(copier.reserved) == [(i.st_dev, i.st_ino) for i in expected]
        assert (copier.uid_map, copier.gid_map) == ("0:200000:65536",) * 2
        opened = []
        real_open = os.open

        def spy(path, *arguments, **options):
            opened.append(str(path))
            return real_open(path, *arguments, **options)

        monkeypatch.setattr(os, "open", spy)
        for path in ("/tmp/real/file", "/bin/ls", "/tmp/missing"):
            real.check_path(path)
        operations = Operations(
            "s",
            Podman("s", "tmpfs", run_root=tmp_path / "r", cgroup_root=tmp_path / "c"),
            Store(tmp_path / "store"),
            ProcTree("s", cgroup_root=tmp_path / "c", sleep=asyncio.sleep),
            work_events=lambda: {},
            storage_full=lambda: False,
        )
        leases = []
        real_lease = copier.lease

        def lease():
            leases.append(1)
            return real_lease()

        monkeypatch.setattr(copier, "lease", lease)
        real.attach(operations)
        assert operations.copier is copier
        async with copier.gate() as held:
            assert held is not None and held.argv("one", "/x")[6:8] == [
                "one",
                str(held.root),
            ]
        assert leases == [1]
        assert not [path for path in opened if str(workload.proc) in path], opened
    finally:
        real.copier.close()
        workload.end()


@pytest.mark.parametrize(
    "problem", ["cgroup", "sibling", "uid_map", "td_root", "no_reserved", "ended"]
)
def test_a_begin_that_cannot_hold_the_root_fails(tmp_path, monkeypatch, problem):
    """The begin fails (the sandbox never reaches ``openshell_ready``) when the main process is not
    in the workload container's own cgroup (another tree, or a sibling's leaf such as the
    supervisor's), its id maps are not the workload's, its root is the TD's own, ``/.openshell``
    is not a directory there, or the process ended."""
    import shutil

    built, real = _real_variant(tmp_path, monkeypatch)
    options = {}
    if problem == "cgroup":
        options["cgroup"] = "/chutes-control.slice/other"
    if problem == "sibling":
        parent = built["session"]["posture"]["workload"]["cgroup_parent"]
        options["cgroup"] = parent + "/libpod-s"
    if problem == "uid_map":
        options["uid_map"] = "0 0 4294967295"
    workload = _Workload(tmp_path, built["session"], **options)
    if problem == "td_root":
        real.copier.td_root = workload.root
    if problem == "no_reserved":
        shutil.rmtree(workload.root / ".openshell")
        (workload.root / ".openshell").symlink_to("/tmp")
    if problem == "ended":
        workload.end()
    try:
        with pytest.raises((RuntimeError, OSError)):
            _begin_held(real, monkeypatch, workload)
        assert not real.copier.held
    finally:
        real.copier.close()
        if problem != "ended":
            workload.end()


@pytest.mark.asyncio
async def test_file_operations_on_an_ended_workload_answer_503(tmp_path, monkeypatch):
    """Once the workload's main process has ended, the request's check and the operation itself
    answer 503 ``transcript_unavailable``, "the workload container is not running" (the held root
    is never used for a process that is gone); before the begin likewise."""
    from chutes_sandboxd.operations import OperationFailed

    built, real = _real_variant(tmp_path, monkeypatch)
    with pytest.raises(VariantRefused) as caught:
        real.check_path("/tmp/real/file")
    assert (caught.value.status, caught.value.code) == (503, "transcript_unavailable")
    workload = _Workload(tmp_path, built["session"])
    try:
        await asyncio.to_thread(_begin_held, real, monkeypatch, workload)
        real.check_path("/tmp/real/file")
        workload.end()
        with pytest.raises(VariantRefused) as caught:
            real.check_path("/tmp/real/file")
        assert (caught.value.status, caught.value.code) == (
            503,
            "transcript_unavailable",
        )
        assert str(caught.value) == "the workload container is not running"
        with pytest.raises(OperationFailed) as failed:
            async with real.copier.gate():
                pass
        assert failed.value.code == "transcript_unavailable"
    finally:
        real.copier.close()


# the grade handoff holds the sandbox's file lock --------------------------------------------


@pytest.mark.asyncio
async def test_the_grade_handoff_holds_the_sandboxs_file_lock(tmp_path, monkeypatch):
    """The handoff waits while the sandbox's file lock is held, and holds it for its whole run
    (released after, whatever its outcome)."""
    from chutes_sandboxd import variant as variant_module

    built, real = _real_variant(tmp_path, monkeypatch)
    events = []
    release = asyncio.Event()

    async def run_handoff(context):
        events.append(("handoff", real._file_lock.locked()))
        await release.wait()
        return {"status": "failed", "error_code": "grade_handoff_failed"}

    monkeypatch.setattr(variant_module.handoff_module, "run_handoff", run_handoff)
    await real._file_lock.acquire()
    handoff = asyncio.ensure_future(real.handoff({}, operations=None))
    for _ in range(50):
        await asyncio.sleep(0)
    assert events == []
    real._file_lock.release()
    for _ in range(50):
        await asyncio.sleep(0)
    assert events == [("handoff", True)]
    release.set()
    assert (await handoff)["status"] == "failed"
    assert not real._file_lock.locked()


@pytest.mark.asyncio
async def test_the_handoff_waits_for_file_operations_then_serves_the_grader(
    tmp_path, monkeypatch
):
    """With the copier live: the handoff waits until no file operation runs, closes the held
    descriptors before it runs; an operation that arrives during it waits, then reads the grader
    through ``podman cp``; teardown closes the descriptors too. Nothing is ever paused.
    """
    import io
    import os

    from chutes_sandboxd import variant as variant_module
    from chutes_sandboxd.operations import Operations
    from chutes_sandboxd.podman import Podman
    from chutes_sandboxd.proctree import ProcTree
    from chutes_sandboxd.store import Store

    from .harness import Copier, tar_of

    built, real = _real_variant(tmp_path, monkeypatch)
    workload = _Workload(tmp_path, built["session"])
    service_calls = []

    async def service_run(*arguments, **options):
        service_calls.append(arguments)
        raise AssertionError(f"no service call in a file operation: {arguments}")

    try:
        await asyncio.to_thread(_begin_held, real, monkeypatch, workload)
        monkeypatch.setattr(real.service, "run", service_run)
        monkeypatch.setattr(real.store, "run", service_run)
        held = (real.copier.root, real.copier.reserved_fd, real.copier.pidfd)
        events = []
        go_on = asyncio.Event()

        async def run_handoff(context):
            events.append(("handoff runs", real.copier.root, real.copier.running))
            for fd in held:
                with pytest.raises(OSError):
                    os.fstat(fd)
            await go_on.wait()
            return {"status": "completed", "grader_posture": None}

        monkeypatch.setattr(variant_module.handoff_module, "run_handoff", run_handoff)
        popened = []

        def grader_popen(argv, **options):
            popened.append(list(argv))
            return Copier(tar_of([("file", "file", b"grader file", 0o644)]), 0, b"")

        real.own._popen = grader_popen
        operations = Operations(
            "s",
            Podman("s", "tmpfs", run_root=tmp_path / "r", cgroup_root=tmp_path / "c"),
            Store(tmp_path / "store"),
            ProcTree("s", cgroup_root=tmp_path / "c", sleep=asyncio.sleep),
            work_events=lambda: {},
            storage_full=lambda: False,
        )
        real.attach(operations)
        release = asyncio.Event()
        in_flight = asyncio.Event()

        async def a_running_operation():
            async with real.copier.gate() as lease:
                assert lease is not None
                in_flight.set()
                await release.wait()
                events.append(("operation ends", real.copier.root is not None))

        first = asyncio.ensure_future(a_running_operation())
        await in_flight.wait()
        handoff = asyncio.ensure_future(real.handoff({}, operations))
        for _ in range(20):
            await asyncio.sleep(0)
        assert events == []  # the handoff waits for the running operation
        late = asyncio.ensure_future(operations.stat("/file"))
        for _ in range(20):
            await asyncio.sleep(0)
        release.set()
        await first
        for _ in range(500):
            if len(events) == 2:
                break
            await asyncio.sleep(0)
        assert events == [("operation ends", True), ("handoff runs", None, 0)]
        assert not late.done()  # the late operation waits for the handoff's end
        go_on.set()
        assert (await handoff)["status"] == "completed"
        answer = await late
        assert answer["exists"] is True and answer["size"] == len(b"grader file")
        assert popened and popened[-1][-2:] == [
            f"sbx-{real.session['sandbox_id']}:/file",
            "-",
        ]
        assert operations.copier is None and real.handed_off
        real.check_path("/tmp/absolute")  # the grader has no reserved tree
        assert not [
            call for call in service_calls if call[:1] in (("pause",), ("unpause",))
        ]
        assert service_calls == []
        await real.teardown()
        assert not real.copier.held
    finally:
        real.copier.close()
        workload.end()


def test_teardown_closes_the_held_descriptors(tmp_path, monkeypatch):
    import os

    built, real = _real_variant(tmp_path, monkeypatch)
    workload = _Workload(tmp_path, built["session"])
    try:
        _begin_held(real, monkeypatch, workload)
        held = (real.copier.root, real.copier.reserved_fd, real.copier.pidfd)
        asyncio.run(real.teardown())
        assert not real.copier.held
        for fd in held:
            with pytest.raises(OSError):
                os.fstat(fd)
    finally:
        workload.end()


# the gate after a handoff that did not complete, and a cancelled read ---------------------------


@pytest.mark.asyncio
async def test_a_handoff_cancelled_before_it_released_the_root_reopens_the_gate(
    tmp_path, monkeypatch
):
    """A grade handoff cancelled while it waits for a running file operation never closed the held
    root: the gate opens again and file operations go on as before."""
    built, real = _real_variant(tmp_path, monkeypatch)
    workload = _Workload(tmp_path, built["session"])
    try:
        await asyncio.to_thread(_begin_held, real, monkeypatch, workload)
        copier = real.copier
        release = asyncio.Event()

        async def running():
            async with copier.gate() as lease:
                assert lease is not None
                await release.wait()

        first = asyncio.ensure_future(running())
        for _ in range(10):
            await asyncio.sleep(0)
        handoff = asyncio.ensure_future(real.handoff({}, operations=None))
        for _ in range(10):
            await asyncio.sleep(0)
        assert copier.handoff == "running"
        handoff.cancel()
        with pytest.raises(asyncio.CancelledError):
            await handoff
        assert copier.handoff is None and copier.held
        release.set()
        await first
        async with copier.gate() as lease:
            assert lease is not None
        real.check_path("/tmp/real/file")
    finally:
        real.copier.close()
        workload.end()


@pytest.mark.asyncio
async def test_after_a_failed_handoff_file_operations_name_the_handoff(
    tmp_path, monkeypatch
):
    """A grade handoff that ran (the held root released) but did not complete leaves the
    operations on the workload: each file operation answers 503 naming the handoff."""
    from chutes_sandboxd import variant as variant_module
    from chutes_sandboxd.operations import OperationFailed, Operations
    from chutes_sandboxd.podman import Podman
    from chutes_sandboxd.proctree import ProcTree
    from chutes_sandboxd.store import Store

    built, real = _real_variant(tmp_path, monkeypatch)
    workload = _Workload(tmp_path, built["session"])
    try:
        await asyncio.to_thread(_begin_held, real, monkeypatch, workload)

        async def run_handoff(context):
            return {"status": "failed", "error_code": "grade_handoff_failed"}

        monkeypatch.setattr(variant_module.handoff_module, "run_handoff", run_handoff)
        operations = Operations(
            "s",
            Podman("s", "tmpfs", run_root=tmp_path / "r", cgroup_root=tmp_path / "c"),
            Store(tmp_path / "store"),
            ProcTree("s", cgroup_root=tmp_path / "c", sleep=asyncio.sleep),
            work_events=lambda: {},
            storage_full=lambda: False,
        )
        real.attach(operations)
        assert (await real.handoff({}, operations))["status"] == "failed"
        assert real.copier.handoff == "done" and not real.copier.held
        with pytest.raises(OperationFailed) as caught:
            await operations.stat("/tmp/real/file")
        assert caught.value.code == "transcript_unavailable"
        assert "grade handoff" in str(caught.value)
    finally:
        real.copier.close()
        workload.end()


@pytest.mark.asyncio
async def test_a_cancelled_read_releases_its_lease_only_once_its_copier_ended(
    tmp_path, monkeypatch
):
    """A variant read cancelled (twice, while its copier is being stopped) leaves the gate only
    once its copier has been killed and reaped, so a grade handoff never starts beside it.
    """
    import subprocess

    from .copier_fixtures import Workload

    workload = Workload(tmp_path / "w")
    try:
        started = []

        def popen_helper(argv, **options):
            process = subprocess.Popen(
                ["sleep", "60"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            started.append(process)
            return process

        monkeypatch.setattr(workload.podman, "popen_helper", popen_helper)
        stopping = []
        original_stop = workload.ops._stop

        def slow_stop(process):
            stopping.append(1)
            import time

            time.sleep(0.3)
            original_stop(process)

        monkeypatch.setattr(workload.ops, "_stop", slow_stop)
        task = asyncio.ensure_future(workload.ops.stat("/etc/hostname"))
        while not started:
            await asyncio.sleep(0.01)
        task.cancel()
        while not stopping:
            await asyncio.sleep(0.01)
        task.cancel()  # a second cancel while the copier is being stopped
        with pytest.raises(asyncio.CancelledError):
            await task
        assert started[0].returncode is not None  # killed and reaped first
        assert workload.copier.running == 0
    finally:
        workload.close()

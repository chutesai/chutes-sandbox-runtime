"""A variant run's runner TD in sandboxd: its session is v5 with role ``runner`` (``sandbox_variant:
"openshell"``, ``openshell: null``); sandboxd launches it as a runner TD (its key-release key R
checked as a runner's), signs record v5, and its SL-19 intake takes the session's runner kinds
(``ss.runner_kind_stages``): the model relay's ``relay_call`` for this session, never for a v4
runner. The chain is checked with the shared ``check_bundle_v2``, which walks v5 runner chains.
Function-based tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import config as sandboxd_config

from .harness import CORPUS, GEN, RunnerHarness, as_v4, records, runner_material

H = "d" * 64


def _v5(session: dict) -> dict:
    import sandbox_gvisor_vectors as w3

    session = dict(session)
    session.update(
        {
            "schema": ss.SESSION_SCHEMA_V5,
            "sandbox_variant": ss.OPENSHELL_VARIANT,
            "openshell": None,
            "oci_runtime": None,
        }
    )
    # A variant runner session names its relay root.
    return w3.with_relay_root(
        session, w3.relay_root(session, label="harness/runner-v5/relay-root")[1]
    )


def runner_v5_material(label: str = "harness/runner-v5"):
    session, _signature, transcript_key, release_key = runner_material(label)
    session = _v5(session)
    ss.validate_session_v5(session)
    signature = ss.sign_session(session, GEN.ec_key(f"{label}/boot"))
    return session, signature, transcript_key, release_key


def _relay_accept(call_id: str = "rc-1", trial_id: str | None = "trial-1") -> dict:
    return {
        "call_id": call_id,
        "trial_id": trial_id,
        "method": "POST",
        "path": "/v1/messages",
        "protocol": "anthropic-messages",
        "stream": True,
        "requested_model": "vendor/model",
        "relay_request_sha256": H,
        "relay_request_bytes": 812,
        "ignored": [],
        "dropped_tools": [],
    }


def _relay_outcome(call_id: str = "rc-1") -> dict:
    return {
        "call_id": call_id,
        "status": "refused",
        "http_status": 401,
        "error_type": "authentication_error",
        "logical_call_id": None,
        "model_delivered_sha256": None,
        "model_delivered_bytes": None,
    }


async def _until(predicate, rounds=2000):
    for _ in range(rounds):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("the condition never held")


@pytest.mark.asyncio
async def test_a_variant_runners_intake_takes_the_relay_calls_and_signs_record_v5(
    tmp_path,
):
    h = RunnerHarness(tmp_path, material=runner_v5_material())
    assert h.runner.kinds is ss.RUNNER_KIND_STAGES_V5
    await h.begin()
    run_open = CORPUS._run_open_data(agent="codex")
    assert "seq" in await h.append("run_open", "event", run_open)
    accepted = await h.append("relay_call", "accept", _relay_accept())
    assert "seq" in accepted, accepted
    assert "seq" in await h.append("relay_call", "outcome", _relay_outcome())
    open_call = await h.append("relay_call", "accept", _relay_accept("rc-2", None))
    assert "seq" in open_call, open_call
    assert {record["schema"] for record in records(h)} == {ss.RECORD_SCHEMA_V5}
    # The runner exits with rc-2 open: sandboxd settles it, as every runner call kind.
    h.container.exit(0)
    await _until(lambda: h.daemon.sequencer.closed)
    settled = [
        record
        for record in records(h)
        if record["op"] == "relay_call" and record["observer"] == "sandboxd"
    ]
    assert [record["data"]["call_id"] for record in settled] == ["rc-2"]
    assert settled[0]["data"]["status"] == "outcome_unknown"
    result = ss.check_bundle_v2(h.session, h.signature, h.daemon.sequencer.entries)
    assert result["state"] == "complete", result
    assert result["unknown_outcomes"] == 1
    chain = [entry["record"] for entry in h.daemon.sequencer.entries]
    assert ss.relay_call_requests(chain, "trial-1") == [("POST", "/v1/messages")]


@pytest.mark.asyncio
async def test_a_standard_runner_still_refuses_a_relay_call_at_intake(tmp_path):
    h = RunnerHarness(tmp_path)
    # A standard (v4) runner's table is v2's plus qa_grade, never relay_call.
    assert h.runner.kinds is ss.RUNNER_KIND_STAGES_V4
    assert "relay_call" not in h.runner.kinds
    await h.begin()
    await h.append("run_open", "event", CORPUS._run_open_data())
    before = len(records(h))
    refused = await h.append("relay_call", "accept", _relay_accept())
    assert refused["error_code"] == "invalid_record"
    assert len(records(h)) == before


def _write_launch(directory: Path, label: str, *, v5: bool) -> tuple:
    from chutes_sandbox.serving_leaf import build_serving_leaf
    from cryptography.hazmat.primitives import serialization

    session, _signature, _payload, transcript_key, release = CORPUS.make_runner_session(
        label=label, version=3
    )
    boot_key = GEN.ec_key(f"{label}/boot")
    boot_cert = GEN.boot_certificate(boot_key, f"{label}/boot")
    session = as_v4(session)
    root_key = None
    if v5:
        import sandbox_gvisor_vectors as w3

        # Issued now: its relay root and leaf (OpenShell) are valid now and
        # end with it; the root named before the session is signed.
        session = dict(session, issued_at=ss.wall_time())
        session.update(
            schema=ss.SESSION_SCHEMA_V5,
            sandbox_variant=ss.OPENSHELL_VARIANT,
            openshell=None,
            oci_runtime=None,
        )
        root_key, root = w3.relay_root(session, label=f"{label}/relay-root")
        session = w3.with_relay_root(session, root)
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
        "release.key": private(release),
    }
    if v5:
        # A variant run's runner's relay handover (its TLS key made in TD memory), as the
        # agent makes it (``chutes_sandbox.start.relay_handover``).
        files["relay.json"] = _relay_json(session, root_key)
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


def _relay_json(session: dict, root_key) -> bytes:
    """The relay handover as the agent makes it (``chutes_sandbox.start.relay_handover``): one
    leaf the relay root's key signs, then the root."""
    from chutes_sandbox.start import relay_handover

    return relay_handover(session, "10.80.0.23", root_key)


def test_a_variant_runners_launch_validates_session_v5_and_loads_r(tmp_path):
    session, release, client = _write_launch(
        tmp_path / "c", "launch/runner-v5", v5=True
    )
    launch = sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "c", client)
    assert launch.session == session and ss.runner_session(launch.session)
    assert ss.x25519_public_hex(launch.release_key) == ss.x25519_public_hex(release)
    # OpenShell: its relay handover, checked at launch.
    assert sorted(launch.relay) == list(ss.RELAY_HANDOVER_KEYS)


def test_a_v5_runner_session_breaking_v5_is_refused_at_launch(tmp_path):
    session, _release, client = _write_launch(
        tmp_path / "c", "launch/runner-v5b", v5=True
    )
    broken = dict(session, openshell={})
    (tmp_path / "c" / "session.json").write_bytes(ss.canonical(broken))
    with pytest.raises(sandboxd_config.LaunchError, match="SL-09 v5"):
        sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "c", client)

"""In the console, agent and grader roles there is no R, the session's
runner-only keys (``key_release_x25519``, ``api_endpoint``, ``run_spec_sha256``, ``argv``) are null,
and there is no runner socket, no relay and no release drop-in, and sandboxd refuses ``release`` at
``begin``; role ``runner`` has each of them. One test function per role and per gated item, each
over a real start on the fake TD (``fakes.FakeTD``) or a real sandboxd (``sandboxd/harness.py``).
"""

from __future__ import annotations

import json

import pytest
from chutes_sandbox import keys, launch
from chutes_sandbox.start import SandboxStarter
from chutes_sandbox_common import sandbox_session as ss

from .fakes import FIXTURES, START, START_V3, FakeTD, v3_payload
from .sandboxd.harness import Harness

pytestmark = pytest.mark.asyncio

START_V2 = json.loads((FIXTURES / "sandbox_start_v2_runner.json").read_text())


def _payload(role: str) -> dict:
    """A TDX start payload v3 of ``role``: the runner's vector, or v1's console or run-owned vector
    moved onto the v3 registration and runtime policy v2, with the isolated boundary."""
    if role == "runner":
        return v3_payload("runner_model_run_tdx")
    source = next(
        item["payload"]
        for item in START["payloads"]["valid"]
        if item["payload"]["role"] == ("console" if role == "console" else "agent")
    )
    payload = json.loads(json.dumps(source))
    payload["role"] = role
    payload["measurement_name"] = START_V3["registrations"]["tdx"]["measurement_name"]
    payload["runtime"] = ss.RUNTIME_POLICIES_V2[payload["runtime"]["storage"]["mode"]]
    payload["boundary"] = {"mode": "isolated"}
    return payload


async def _start(tmp_path, monkeypatch, role: str) -> dict:
    """Start a sandbox of ``role`` on a fake TD; return what the gating tests look at."""
    td = FakeTD(tmp_path)
    staged: list = []
    releases: list = []
    real_stage = launch.stage_credentials

    def stage(creds_dir, files, role="console", *, keyed=False, relay=False):
        # A standard start never stages the variant's key-release key, nor a relay handover
        # (a variant run's runner's only).
        assert keyed is False and relay is False
        staged.append(dict(files))
        return real_stage(creds_dir, files, role, keyed=keyed, relay=relay)

    def release_factory():
        releases.append(True)
        return keys.generate_release()

    async def probe(upstreams, ca_bundle):
        return None

    monkeypatch.setattr(launch, "stage_credentials", stage)
    starter = SandboxStarter(
        server_id=START["registration"]["server_id"],
        provision_sentinel_path=str(td.root / "run/chutes-provision/provisioned"),
        owner_ssh_user="chutes",
        host=td.host,
        dot_probe=probe,
        provisioned_boot_reason=lambda path, user: None,
        release_factory=release_factory,
    )
    request = _payload(role)
    ack = await starter.start(request)
    assert ack["status"] == "ok", ack
    (files,) = staged
    session = json.loads(files["session.json"])
    sandbox_id = request["sandbox_id"]
    return {
        "td": td,
        "sandbox_id": sandbox_id,
        "files": files,
        "session": session,
        "releases": releases,
        "socket_dir": td.paths.run_root / sandbox_id / "runner",
        "dropin": launch.runner_dropin_dir(td.host, sandbox_id),
        "started": [call[2] for call in td.calls if call[:2] == ["systemctl", "start"]],
    }


# the gated items -----------------------------------------------------------------------------


async def _no_release_key(tmp_path, monkeypatch, role):
    seen = await _start(tmp_path, monkeypatch, role)
    assert seen["releases"] == []
    assert set(seen["files"]) == set(launch.CREDENTIALS)
    assert "release.key" not in seen["files"]


async def _no_key_release_x25519(tmp_path, monkeypatch, role):
    seen = await _start(tmp_path, monkeypatch, role)
    assert seen["session"]["schema"] == ss.SESSION_SCHEMA_V4
    assert seen["session"]["keys"]["key_release_x25519"] is None
    ss.validate_session_v4(seen["session"])


async def _no_api_endpoint(tmp_path, monkeypatch, role):
    seen = await _start(tmp_path, monkeypatch, role)
    assert seen["session"]["egress"]["api_endpoint"] is None
    assert seen["session"]["run_spec_sha256"] is None
    assert seen["session"]["process"]["argv"] is None


async def _no_runner_socket(tmp_path, monkeypatch, role):
    seen = await _start(tmp_path, monkeypatch, role)
    assert not seen["socket_dir"].exists()
    created = seen["td"].created
    assert not any("/run/chutes-runner" in argument for argument in created)
    assert "--read-only" not in created
    assert seen["session"]["posture"]["version"] == ss.POSTURE_VERSION
    assert "runner_socket" not in seen["session"]["posture"]


async def _no_relay(tmp_path, monkeypatch, role):
    seen = await _start(tmp_path, monkeypatch, role)
    sandbox_id = seen["sandbox_id"]
    assert launch.RELAY_SOCKET.format(sandbox_id) not in seen["started"]
    assert seen["started"] == [
        f"chutes-sandboxd@{sandbox_id}.service",
        f"chutes-sandbox-egress@{sandbox_id}.socket",
        f"chutes-sandbox-egress@{sandbox_id}.service",
    ]
    tables = seen["td"].loaded_tables
    assert tables and all(path.endswith("/sbx_egress.nft") for path in tables)


async def _no_release_dropin(tmp_path, monkeypatch, role):
    seen = await _start(tmp_path, monkeypatch, role)
    assert not seen["dropin"].exists()
    assert ["systemctl", "daemon-reload"] not in [call[:2] for call in seen["td"].calls]


async def _begin_refuses_release(tmp_path, role):
    h = Harness(
        tmp_path,
        caller_kind="password" if role == "console" else "runner",
        role="grader" if role == "grader" else None,
    )
    assert h.session["role"] == role
    await h.daemon.open()
    from chutes_sandboxd.app import ApiError

    with pytest.raises(ApiError) as caught:
        await h.daemon.begin(
            {
                "request_id": f"begin:{h.sandbox_id}",
                "caller_kind": "service",
                "if_session_sha256": h.daemon.session_sha256,
                "release": {"envelope": "x"},
            }
        )
    assert caught.value.status == 400 and caught.value.code == "invalid_request"
    assert h.ops() == [("open", "outcome")]


# console -------------------------------------------------------------------------------------


async def test_console_has_no_release_key(tmp_path, monkeypatch):
    await _no_release_key(tmp_path, monkeypatch, "console")


async def test_console_session_has_no_key_release_x25519(tmp_path, monkeypatch):
    await _no_key_release_x25519(tmp_path, monkeypatch, "console")


async def test_console_session_has_no_api_endpoint(tmp_path, monkeypatch):
    await _no_api_endpoint(tmp_path, monkeypatch, "console")


async def test_console_has_no_runner_socket(tmp_path, monkeypatch):
    await _no_runner_socket(tmp_path, monkeypatch, "console")


async def test_console_has_no_relay(tmp_path, monkeypatch):
    await _no_relay(tmp_path, monkeypatch, "console")


async def test_console_has_no_release_dropin(tmp_path, monkeypatch):
    await _no_release_dropin(tmp_path, monkeypatch, "console")


async def test_console_begin_refuses_release(tmp_path):
    await _begin_refuses_release(tmp_path, "console")


# agent ---------------------------------------------------------------------------------------


async def test_agent_has_no_release_key(tmp_path, monkeypatch):
    await _no_release_key(tmp_path, monkeypatch, "agent")


async def test_agent_session_has_no_key_release_x25519(tmp_path, monkeypatch):
    await _no_key_release_x25519(tmp_path, monkeypatch, "agent")


async def test_agent_session_has_no_api_endpoint(tmp_path, monkeypatch):
    await _no_api_endpoint(tmp_path, monkeypatch, "agent")


async def test_agent_has_no_runner_socket(tmp_path, monkeypatch):
    await _no_runner_socket(tmp_path, monkeypatch, "agent")


async def test_agent_has_no_relay(tmp_path, monkeypatch):
    await _no_relay(tmp_path, monkeypatch, "agent")


async def test_agent_has_no_release_dropin(tmp_path, monkeypatch):
    await _no_release_dropin(tmp_path, monkeypatch, "agent")


async def test_agent_begin_refuses_release(tmp_path):
    await _begin_refuses_release(tmp_path, "agent")


# grader --------------------------------------------------------------------------------------


async def test_grader_has_no_release_key(tmp_path, monkeypatch):
    await _no_release_key(tmp_path, monkeypatch, "grader")


async def test_grader_session_has_no_key_release_x25519(tmp_path, monkeypatch):
    await _no_key_release_x25519(tmp_path, monkeypatch, "grader")


async def test_grader_session_has_no_api_endpoint(tmp_path, monkeypatch):
    await _no_api_endpoint(tmp_path, monkeypatch, "grader")


async def test_grader_has_no_runner_socket(tmp_path, monkeypatch):
    await _no_runner_socket(tmp_path, monkeypatch, "grader")


async def test_grader_has_no_relay(tmp_path, monkeypatch):
    await _no_relay(tmp_path, monkeypatch, "grader")


async def test_grader_has_no_release_dropin(tmp_path, monkeypatch):
    await _no_release_dropin(tmp_path, monkeypatch, "grader")


async def test_grader_begin_refuses_release(tmp_path):
    await _begin_refuses_release(tmp_path, "grader")


# runner: each item present -------------------------------------------------------------------


async def test_runner_generates_and_stages_r(tmp_path, monkeypatch):
    seen = await _start(tmp_path, monkeypatch, "runner")
    assert seen["releases"] == [True]
    assert set(seen["files"]) == set(launch.RUNNER_CREDENTIALS)
    from cryptography.hazmat.primitives import serialization

    release = serialization.load_pem_private_key(
        seen["files"]["release.key"], password=None
    )
    assert (
        keys.release_public_hex(release)
        == seen["session"]["keys"]["key_release_x25519"]
    )
    # staged for sandboxd only, then removed with the other credentials
    assert not seen["td"].paths.creds_dir(seen["sandbox_id"]).exists()


async def test_runner_session_is_v4_with_r_and_the_measured_endpoint(
    tmp_path, monkeypatch
):
    seen = await _start(tmp_path, monkeypatch, "runner")
    session = seen["session"]
    ss.validate_session_v4(session)
    assert session["schema"] == ss.SESSION_SCHEMA_V4 and ss.runner_session(session)
    assert session["boundary"] == ss.ISOLATED_BOUNDARY
    assert (
        session["egress"]["api_endpoint"] == START_V2["api_endpoint_file"]["document"]
    )
    assert session["run_spec_sha256"] == _payload("runner")["run_spec_sha256"]
    assert session["process"]["argv"] == list(ss.RUNNER_ARGV)


async def test_runner_has_the_runner_socket(tmp_path, monkeypatch):
    seen = await _start(tmp_path, monkeypatch, "runner")
    assert seen["socket_dir"].is_dir()
    assert oct(seen["socket_dir"].stat().st_mode & 0o777) == "0o711"
    bind = (
        f"--mount=type=bind,source={seen['socket_dir']},"
        "destination=/run/chutes-runner,ro=true"
    )
    assert bind in seen["td"].created
    assert seen["session"]["posture"]["runner_socket"] == ss.RUNNER_SOCKET_PATH


async def test_runner_has_the_relay(tmp_path, monkeypatch):
    seen = await _start(tmp_path, monkeypatch, "runner")
    sandbox_id = seen["sandbox_id"]
    assert seen["started"] == [
        f"chutes-sandboxd@{sandbox_id}.service",
        f"chutes-sandbox-egress@{sandbox_id}.socket",
        f"chutes-sandbox-relay@{sandbox_id}.socket",
        f"chutes-sandbox-egress@{sandbox_id}.service",
    ]
    assert seen["td"].loaded_tables[-1].endswith("/sbx_egress_runner.nft")


async def test_runner_has_the_release_dropin(tmp_path, monkeypatch):
    seen = await _start(tmp_path, monkeypatch, "runner")
    dropin = seen["dropin"] / launch.RUNNER_DROPIN
    source = seen["td"].paths.creds_dir(seen["sandbox_id"]) / "release.key"
    assert dropin.read_text() == (f"[Service]\nLoadCredential=release.key:{source}\n")
    calls = [call[:3] for call in seen["td"].calls if call[0] == "systemctl"]
    reload = calls.index(["systemctl", "daemon-reload"])
    start = calls.index(
        ["systemctl", "start", f"chutes-sandboxd@{seen['sandbox_id']}.service"]
    )
    assert reload < start

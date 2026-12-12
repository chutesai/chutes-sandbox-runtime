"""A prepared slot's launch. ``load_warm_launch`` checks the seven handed-off files as
``load_launch`` checks a cold start's, and also against the slot: a v4 shared session in this
token's slot (index, port, scratch storage) and a sandboxd.json whose ``object_key`` is the token. A
cold launch's sandboxd.json names no object key. Function-based tests over the v4 fixtures.
"""

from __future__ import annotations

import json

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import config as sandboxd_config
from chutes_sandboxd.config import LaunchError, load_warm_launch

from ..warm_material import client_certificate_pem, isolated_files, warm_files

TOKEN = "slot-3-0"


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "client.crt"
    path.write_bytes(client_certificate_pem())
    return path


def test_a_prepared_slots_launch_takes_its_handed_off_files(client):
    files, session = warm_files(TOKEN)
    launch = load_warm_launch(TOKEN, files, client)
    assert launch.object_key == TOKEN
    assert launch.sandbox_id == session["sandbox_id"] != TOKEN
    assert launch.session == session
    assert launch.listen_port == 8103 == ss.slot_port(3)
    assert launch.storage_mode == "scratch"
    assert launch.release_key is None
    assert ss.boundary_mode(launch.session) == "shared_vm"


def test_a_later_generation_of_the_index_takes_the_same_slots_files(client):
    files, _session = warm_files(TOKEN)
    config = json.loads(files["sandboxd.json"])
    files["sandboxd.json"] = json.dumps(dict(config, object_key="slot-3-4")).encode()
    assert load_warm_launch("slot-3-4", files, client).object_key == "slot-3-4"


@pytest.mark.parametrize(
    ("token", "config", "match"),
    [
        # the token names another slot than the session's
        ("slot-4-0", {"object_key": "slot-4-0"}, "slot index, slot port"),
        # sandboxd.json names another token, or none
        (TOKEN, {"object_key": "slot-3-1"}, "object key"),
        (TOKEN, {"object_key": None}, "object key"),
        # the port is not the slot's
        (TOKEN, {"listen_port": 8002}, "slot port"),
        (TOKEN, {"listen_port": 8104}, "slot port"),
        # another sandbox's id
        (TOKEN, {"sandbox_id": "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918"}, "sandbox id"),
        # a storage mode that is not a shared slot's
        (TOKEN, {"storage_mode": "tmpfs"}, "storage mode, slot storage"),
    ],
)
def test_the_launch_must_be_the_tokens_slot(client, token, config, match):
    files, _session = warm_files(TOKEN, config=config)
    with pytest.raises(LaunchError, match=match):
        load_warm_launch(token, files, client)


def test_an_isolated_session_never_runs_in_a_prepared_slot(client):
    files, _session = isolated_files()
    with pytest.raises(LaunchError, match="boundary"):
        load_warm_launch(TOKEN, files, client)


def test_a_v3_session_never_runs_in_a_prepared_slot(client):
    # the v3 fixtures (warm_material puts tests/fixtures on the path); the sandboxd harness's
    # sessions are v4
    import sandbox_v3_vectors as V3

    files, _session = warm_files(TOKEN)
    session = V3.sandbox_session("console", "tdx")["session"]
    assert session["schema"] == ss.SESSION_SCHEMA_V3
    files["session.json"] = ss.canonical(session)
    with pytest.raises(LaunchError, match="SL-09 v4"):
        load_warm_launch(TOKEN, files, client)


def test_a_bundle_is_exactly_the_seven_files_and_a_token(client):
    files, _session = warm_files(TOKEN)
    with pytest.raises(LaunchError, match="exactly"):
        load_warm_launch(TOKEN, dict(files, **{"release.key": b"R"}), client)
    without = dict(files)
    del without["session.sig"]
    with pytest.raises(LaunchError, match="exactly"):
        load_warm_launch(TOKEN, without, client)
    with pytest.raises(LaunchError, match="not a slot token"):
        load_warm_launch(
            files and "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d", files, client
        )


def test_a_tampered_session_or_key_is_refused_as_on_a_cold_start(client):
    files, session = warm_files(TOKEN)
    tampered = dict(session, lifetime_max_seconds=session["lifetime_max_seconds"] - 1)
    with pytest.raises(LaunchError, match="session signature"):
        load_warm_launch(
            TOKEN, dict(files, **{"session.json": ss.canonical(tampered)}), client
        )
    other, _ = warm_files("slot-5-0")
    with pytest.raises(LaunchError, match="transcript key"):
        load_warm_launch(
            TOKEN, dict(files, **{"transcript.key": other["transcript.key"]}), client
        )


def test_a_cold_launch_names_no_object_key(tmp_path, client):
    from .test_runner_link import _write_launch

    session, _release, cold_client = _write_launch(tmp_path / "c", "launch/k10-cold")
    assert (
        sandboxd_config.load_launch(
            session["sandbox_id"], tmp_path / "c", cold_client
        ).object_key
        == session["sandbox_id"]
    )
    config = json.loads((tmp_path / "c" / "sandboxd.json").read_bytes())
    (tmp_path / "c" / "sandboxd.json").write_text(
        json.dumps(dict(config, object_key=session["sandbox_id"]))
    )
    with pytest.raises(LaunchError, match="object key"):
        sandboxd_config.load_launch(session["sandbox_id"], tmp_path / "c", cold_client)

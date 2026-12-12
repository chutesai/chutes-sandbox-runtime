"""In sandboxd, a gVisor slot's launch loads the image's measured runtime file and refuses one
that is not the file its signed session names; sandboxd's serve then runs its podman with the
runtime's flags, its process tree through runsc and its begin probe. A runc slot's launch reads no
runtime file. Function-based tests over the shared gVisor fixtures.
"""

from __future__ import annotations

import json
import sys

import pytest
from chutes_sandbox import launch as agent_launch
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import __main__ as sandboxd_main
from chutes_sandboxd import oci_runtime
from chutes_sandboxd.config import LaunchError, load_launch, load_warm_launch
from chutes_sandboxd.podman import member_store_view
from chutes_sandboxd.proctree import GvisorProcTree, ProcTree, protect_main
from cryptography.hazmat.primitives import serialization

from ..warm_material import GEN, LISTEN_HOST, _private, client_certificate_pem
from .harness import FIXTURES

if str(FIXTURES) not in sys.path:
    sys.path.append(str(FIXTURES))  # after the stdlib

import sandbox_gvisor_vectors as W3  # noqa: E402

TOKEN = "slot-2-0"


def _files(
    label: str, *, index: int = 2, token: str | None = None
) -> tuple[dict, dict]:
    member = W3.MemberV2(f"{label}/member", "tdx")
    built = W3.gvisor_session(member, index, "medium", label=label)
    ledger_open = member.open_slot(built)
    session = built["session"]
    config = json.loads(
        agent_launch.launch_config(
            session["sandbox_id"],
            LISTEN_HOST,
            "scratch",
            listen_port=ss.slot_port(index),
            ledger_open=ledger_open,
            image_store=member_store_view(),
            object_key=token,
        )
    )
    files = {
        "transcript.key": _private(built["transcript_key"]),
        "serving.key": _private(GEN.ec_key(f"{label}/serving")),
        "serving.crt": built["leaf"].public_bytes(serialization.Encoding.PEM),
        "issuer.crt": session["keys"]["issuer_cert_pem"].encode("ascii"),
        "session.json": ss.canonical(session),
        "session.sig": built["signature"].encode("ascii"),
        "sandboxd.json": json.dumps(config, sort_keys=True).encode("ascii"),
    }
    return files, session


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "client.crt"
    path.write_bytes(client_certificate_pem())
    return path


@pytest.fixture
def runtime_file(tmp_path):
    oci_runtime.forget_loaded()
    path = tmp_path / "oci-runtime-gvisor.json"
    path.write_bytes(W3.RUNTIME_FILE)
    yield path
    oci_runtime.forget_loaded()


def test_a_gvisor_slot_runs_in_a_prepared_slot_with_its_measured_runtime(
    client, runtime_file
):
    files, session = _files("f2/launch/warm", token=TOKEN)
    assert ss.is_gvisor_session(session)
    launch = load_warm_launch(TOKEN, files, client, runtime_file=runtime_file)
    assert launch.oci_runtime is not None
    assert launch.oci_runtime.config_sha256 == session["oci_runtime"]["config_sha256"]
    assert launch.oci_runtime.raw == W3.RUNTIME_FILE
    assert launch.release_key is None and launch.object_key == TOKEN


def test_a_gvisor_slot_runs_cold_with_its_measured_runtime(
    tmp_path, client, runtime_file
):
    files, session = _files("f2/launch/cold")
    credentials = tmp_path / "creds"
    credentials.mkdir()
    for name, data in files.items():
        (credentials / name).write_bytes(data)
    launch = load_launch(
        session["sandbox_id"], credentials, client, runtime_file=runtime_file
    )
    assert launch.oci_runtime.config_sha256 == session["oci_runtime"]["config_sha256"]


def test_another_runtime_file_or_none_is_refused(tmp_path, client):
    files, _session = _files("f2/launch/other", token=TOKEN)
    other = tmp_path / "other.json"
    other.write_bytes(W3.runtime_file(release="release-20261123.0"))
    oci_runtime.forget_loaded()
    with pytest.raises(LaunchError, match="gVisor runtime is refused"):
        load_warm_launch(TOKEN, files, client, runtime_file=other)
    oci_runtime.forget_loaded()
    with pytest.raises(LaunchError, match="unreadable"):
        load_warm_launch(TOKEN, files, client, runtime_file=tmp_path / "absent.json")
    bad = tmp_path / "bad.json"
    bad.write_bytes(
        W3.RUNTIME_FILE.replace(b'"--overlay2=none"', b'"--overlay2=root:self"')
    )
    oci_runtime.forget_loaded()
    with pytest.raises(LaunchError, match="does not check"):
        load_warm_launch(TOKEN, files, client, runtime_file=bad)
    oci_runtime.forget_loaded()


def test_a_runc_slot_reads_no_runtime_file(tmp_path, client):
    from ..warm_material import warm_files

    files, _session = warm_files("slot-3-0")
    launch = load_warm_launch(
        "slot-3-0", files, client, runtime_file=tmp_path / "absent.json"
    )
    assert launch.oci_runtime is None


@pytest.mark.asyncio
@pytest.mark.parametrize("gvisor", [True, False])
async def test_serve_wires_a_gvisor_slots_podman_tree_and_probe(
    tmp_path, monkeypatch, gvisor
):
    oci_runtime.forget_loaded()
    path = tmp_path / "oci-runtime-gvisor.json"
    path.write_bytes(W3.RUNTIME_FILE)
    runtime = oci_runtime.load_runtime(path)
    files, session = _files("f2/launch/serve", token=TOKEN)
    seen: dict = {}
    podmans: list = []

    class Stop(Exception):
        pass

    class Launch:
        sandbox_id = session["sandbox_id"]
        session_signature = ""
        serving_cert_pem = b""
        transcript_key = None
        storage_mode = "scratch"
        release_key = None
        ledger_open = {"seq": 1, "sha256": "0" * 64}
        image_store = tmp_path / "view"
        oci_runtime = runtime if gvisor else None

    Launch.session = (
        session
        if gvisor
        else {
            "sandbox_id": session["sandbox_id"],
            "role": "console",
            "schema": ss.SESSION_SCHEMA_V4,
        }
    )

    class Podman:
        def __init__(self, key, mode, **kwargs):
            podmans.append(kwargs)
            self.runtime = kwargs.get("runtime")

        async def spawn_helper(self, argv, **kwargs):
            raise AssertionError("no helper runs while serving is wired")

    def daemon(**kwargs):
        seen.update(kwargs)
        raise Stop

    monkeypatch.setattr(sandboxd_main, "self_check", lambda: GEN.ISOLATION_V3["tdx"])
    monkeypatch.setattr(sandboxd_main, "load_launch", lambda *args: Launch())
    monkeypatch.setattr(sandboxd_main, "Podman", Podman)
    monkeypatch.setattr(sandboxd_main, "Sandboxd", daemon)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(tmp_path / "runtime"))
    # A shared slot's store directory, which the agent makes and tags first
    monkeypatch.setattr(sandboxd_main, "SCRATCH_ROOT", tmp_path / "scratch")
    (tmp_path / "scratch" / Launch.sandbox_id).mkdir(parents=True)
    with pytest.raises(Stop):
        await sandboxd_main.serve(Launch.sandbox_id)
    (kwargs,) = podmans
    assert kwargs["runtime"] is (runtime if gvisor else None)
    tree = seen["operations"].proctree
    if gvisor:
        assert isinstance(tree, GvisorProcTree)
        assert tree.source.podman is seen["podman"]
        assert callable(seen["runtime_probe"])
        assert seen["operations"].exec_tar is True
    else:
        assert type(tree) is ProcTree
        assert seen["runtime_probe"] is None
        assert seen["operations"].exec_tar is False
    # A runc container's init is protected in begin; a gVisor slot's Sentry is not
    if gvisor:
        assert seen["protect_main"] is None
    else:
        assert seen["protect_main"].func is protect_main
        assert (
            seen["protect_main"].keywords["cgroup"]
            == f"/chutes-sandboxes/{Launch.sandbox_id}"
        )
        assert (
            seen["protect_main"].keywords["spawn_helper"] == seen["podman"].spawn_helper
        )
    oci_runtime.forget_loaded()

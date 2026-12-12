"""The agent's start of a variant sandbox on a fake TD (start payload v4 to session v5): the
standard container is never created, the session is v5 with the start's block and posture and
the key-release key, sandboxd gets that key through the drop-in, and a failed variant start
tears the OpenShell stack down."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from chutes_sandbox import launch
from chutes_sandbox.openshell import lifecycle
from chutes_sandbox.start import SandboxStarter
from chutes_sandbox_common import sandbox_egress_plan as plans
from chutes_sandbox_common import sandbox_session as ss

from .fakes import MEMBER_IP, START, FakeTD, payload, v3_payload

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))
import sandbox_v5_vectors as v5  # noqa: E402

pytestmark = pytest.mark.asyncio

PLAN = {
    "schema": plans.PLAN_SCHEMA,
    "setup": None,
    "agent": {
        "allow": [
            {"host": "api.github.com", "ports": [443]},
            {"host": "registry.npmjs.org", "ports": [443]},
        ]
    },
    "grading": None,
}


RELAY = {
    "address": "10.84.0.7",
    "name": "model-relay.sandbox.chutes.internal",
    "port": 18443,
}
PLAN_V2 = {
    "schema": plans.PLAN_SCHEMA_V2,
    "setup": None,
    "agent": {"allow": [{"host": "pypi.org", "ports": [443]}], "relay": dict(RELAY)},
    "grading": {"allow": []},
}
ISSUER_SPKI = "9" * 64


def _block(plan: dict, *, relay: dict | None = None) -> dict:
    """Start payload v4's block in its checked shape (the start's compile is faked here)."""
    return {
        "base_policy_sha256": "1" * 64,
        "compiled_policy_sha256": "2" * 64,
        "fence": {
            "derivation": "openshell-endpoints-v1",
            "plan_sha256": plans.plan_sha256(plan),
        },
        "policy": "version: 1\n",
        "providers": [],
        "relay": relay,
        "relay_ca_bundle_pem": None if relay is None else "-----BEGIN CERTIFICATE-----",
        # The admitted runner session (its binding is the start's check,
        # faked here with the compile; the payload holds its form).
        "relay_runner_session": (
            None if relay is None else {"session": {"schema": "x"}, "signature": "sig"}
        ),
        "telemetry_denied_names": ["telemetry.data.nvidia.com"],
    }


def _variant_payload() -> dict:
    request = payload(egress_plan=PLAN)
    request["process"] = {**request["process"], "user": None}
    request["sandbox_variant"] = "openshell"
    request["openshell"] = _block(PLAN)
    return request


def _hosted_payload() -> dict:
    """A run's hosted agent sandbox (role agent, owned by the runner) with its plan v2."""
    request = payload(egress_plan=PLAN_V2)
    request.update(
        role="agent", caller_kind="runner", run_id="run-0b5e", trial_id="trial-0b5e-1"
    )
    request["process"] = {**request["process"], "user": None}
    request["sandbox_variant"] = "openshell"
    request["openshell"] = _block(
        PLAN_V2, relay={**RELAY, "issuer_spki_sha256": ISSUER_SPKI}
    )
    return request


class Clock:
    def __init__(self):
        self.now = 0.0

    async def sleep(self, seconds: float) -> None:
        await asyncio.sleep(0)

    def monotonic(self) -> float:
        return self.now


def _starter(td: FakeTD) -> SandboxStarter:
    async def probe(upstreams, ca_bundle):
        td.probed = (upstreams, ca_bundle)

    clock = Clock()
    return SandboxStarter(
        server_id=START["registration"]["server_id"],
        provision_sentinel_path=str(td.root / "run/chutes-provision/provisioned"),
        owner_ssh_user="chutes",
        host=td.host,
        sleep=clock.sleep,
        monotonic=clock.monotonic,
        dot_probe=probe,
        provisioned_boot_reason=lambda path, user: None,
    )


def _readback() -> dict:
    """What ``_start_variant`` returns: the fixture's posture and block, fenced by PLAN."""
    session = v5.variant_session("console")["session"]
    block = json.loads(json.dumps(session["openshell"]))
    block["fence"]["plan_sha256"] = plans.plan_sha256(PLAN)
    return {
        "posture": session["posture"],
        "effective": ss.process_summary("1000:1000", "/", {}),
        "openshell": block,
    }


async def test_a_variant_start_signs_session_v5_with_the_key_release_key(
    tmp_path, monkeypatch
):
    td = FakeTD(tmp_path)
    starter = _starter(td)
    staged: dict = {}
    called: list = []

    async def start_variant(self, request, podman, image, measured, masks, context):
        called.append(request["sandbox_variant"])
        return _readback()

    original = launch.stage_credentials

    def capture(creds_dir, files, role="console", *, keyed=False, relay=False):
        staged.update(files)
        staged["keyed"] = keyed
        staged["relay"] = relay
        return original(creds_dir, files, role, keyed=keyed, relay=relay)

    monkeypatch.setattr(SandboxStarter, "_start_variant", start_variant)
    monkeypatch.setattr(launch, "stage_credentials", capture)
    request = _variant_payload()
    ack = await starter.start(request)
    assert ack["status"] == "ok", ack
    assert called == ["openshell"]
    session = json.loads(staged["session.json"])
    ss.validate_session_v5(session)
    assert session["sandbox_variant"] == "openshell"
    assert session["start_request_sha256"] == ss.canonical_sha256(request)
    assert staged["keyed"] is True and b"PRIVATE KEY" in staged["release.key"]
    from cryptography.hazmat.primitives import serialization

    release = serialization.load_pem_private_key(staged["release.key"], None)
    assert ss.x25519_public_hex(release) == session["keys"]["key_release_x25519"]
    # No standard container: no podman create of sbx-<id>.
    assert not any(
        "create" in call and any("--name=sbx-" in part for part in call)
        for call in td.calls
    )
    # sandboxd loads the key-release key through the drop-in.
    dropin = (
        launch.runner_dropin_dir(td.host, request["sandbox_id"]) / launch.RUNNER_DROPIN
    )
    assert "LoadCredential=release.key:" in dropin.read_text()
    assert starter._release is None


async def test_a_hosted_agent_start_takes_its_plan_v2_and_signs_session_v5(
    tmp_path, monkeypatch
):
    td = FakeTD(tmp_path)
    starter = _starter(td)
    staged: dict = {}
    seen: list = []

    async def start_variant(self, request, podman, image, measured, masks, context):
        seen.append((request["role"], request["egress_plan"]["schema"]))
        session = v5.variant_session("agent")["session"]
        block = json.loads(json.dumps(session["openshell"]))
        block["fence"]["plan_sha256"] = plans.plan_sha256(PLAN_V2)
        block["relay"] = dict(request["openshell"]["relay"])
        return {
            "posture": session["posture"],
            "effective": ss.process_summary("1000:1000", "/", {}),
            "openshell": block,
        }

    original = launch.stage_credentials

    def capture(creds_dir, files, role="console", *, keyed=False, relay=False):
        staged.update(files)
        return original(creds_dir, files, role, keyed=keyed, relay=relay)

    monkeypatch.setattr(SandboxStarter, "_start_variant", start_variant)
    monkeypatch.setattr(launch, "stage_credentials", capture)
    ack = await starter.start(_hosted_payload())
    assert ack["status"] == "ok", ack
    assert seen == [("agent", plans.PLAN_SCHEMA_V2)]
    session = json.loads(staged["session.json"])
    ss.validate_session_v5(session)
    assert session["role"] == "agent" and session["egress"]["plan"] == PLAN_V2
    assert session["openshell"]["relay"]["issuer_spki_sha256"] == ISSUER_SPKI


@pytest.mark.parametrize(
    "build",
    [
        # a direct sandbox never takes a plan v2
        lambda: {**_variant_payload(), "egress_plan": PLAN_V2},
        # nor does a standard agent sandbox
        lambda: {
            key: value
            for key, value in {**_hosted_payload()}.items()
            if key not in ("sandbox_variant", "openshell")
        }
        | {"process": {**_hosted_payload()["process"], "user": None}},
    ],
    ids=["direct", "standard-agent"],
)
async def test_a_plan_v2_is_body_invalid_outside_a_hosted_variant_agent(
    tmp_path, monkeypatch, build
):
    td = FakeTD(tmp_path)
    called: list = []

    async def start_variant(self, *arguments):
        called.append(True)

    monkeypatch.setattr(SandboxStarter, "_start_variant", start_variant)
    ack = await _starter(td).start(build())
    assert ack["status"] == "failed"
    detail = json.loads(ack["detail"])
    assert detail["code"] == "body_invalid" and "egress_plan" in detail["message"]
    assert called == [] and td.podman_calls == []


async def test_a_variant_runs_runner_gets_session_v5_with_no_openshell(
    tmp_path, monkeypatch
):
    td = FakeTD(tmp_path)
    starter = _starter(td)
    staged: dict = {}
    called: list = []

    async def start_variant(self, *arguments):
        called.append(True)

    original = launch.stage_credentials

    def capture(creds_dir, files, role="console", *, keyed=False, relay=False):
        staged.update(files)
        staged["keyed"] = keyed
        staged["relay"] = relay
        return original(creds_dir, files, role, keyed=keyed, relay=relay)

    monkeypatch.setattr(SandboxStarter, "_start_variant", start_variant)
    monkeypatch.setattr(launch, "stage_credentials", capture)
    request = v3_payload("runner_model_run_tdx")
    request["sandbox_variant"] = "openshell"
    ack = await starter.start(request)
    assert ack["status"] == "ok", ack
    # The runner's own container (no OpenShell), its session v5 with ``openshell: null``.
    assert called == []
    assert "--read-only" in td.created
    session = json.loads(staged["session.json"])
    ss.validate_session_v5(session)
    assert session["schema"] == ss.SESSION_SCHEMA_V5 and session["role"] == "runner"
    assert session["sandbox_variant"] == "openshell" and session["openshell"] is None
    assert ss.runner_session(session) and not ss.is_openshell_session(session)
    assert ss.runner_kind_stages(session) == ss.RUNNER_KIND_STAGES_V5
    assert staged["keyed"] is False and b"PRIVATE KEY" in staged["release.key"]
    # OpenShell: its relay handover, made in TD
    # memory, reaches only sandboxd's credentials, loaded by the runner's drop-in.
    _check_relay_handover(td, request, session, staged)


def _check_relay_handover(td, request, session, staged) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    assert staged["relay"] is True
    raw = staged[launch.RELAY_CREDENTIAL]
    relay = json.loads(raw)
    assert ss.canonical(relay) == raw and sorted(relay) == list(ss.RELAY_HANDOVER_KEYS)
    ss.check_relay_handover(relay)
    assert relay["address"] == MEMBER_IP
    # The leaf, then the relay root the signed session names (not the boot
    # certificate: the boot key signs no relay certificate).
    root = ss.check_relay_root(session["keys"]["relay_root_cert_pem"], session=session)
    leaf = ss.check_relay_leaf(
        relay["chain_pem"], session=session, name=ss.RELAY_ROOT_NAME
    )
    issuer = x509.load_pem_x509_certificates(relay["chain_pem"].encode())[1]
    assert issuer == root
    assert ss.spki_sha256(issuer) == session["keys"]["relay_root_spki_sha256"]
    assert ss.spki_sha256(issuer) != session["keys"]["issuer_spki_sha256"]
    key = serialization.load_pem_private_key(relay["key_pem"].encode(), None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    assert ss.spki_sha256(key.public_key()) == ss.spki_sha256(leaf)
    # Not the serving leaf's key, nor in the session.
    assert ss.spki_sha256(leaf) != session["keys"]["serving_leaf_spki_sha256"]
    assert relay["key_pem"] not in json.dumps(session)
    dropin = (
        launch.runner_dropin_dir(td.host, request["sandbox_id"]) / launch.RUNNER_DROPIN
    ).read_text()
    creds = td.host.paths.creds_dir(request["sandbox_id"])
    assert f"LoadCredential=relay.json:{creds / 'relay.json'}" in dropin
    # The staging directory is removed once sandboxd is ready (systemd keeps its own copy).
    assert not creds.exists()


@pytest.mark.parametrize(
    "name, variant, code",
    [
        ("runner_oracle_run_snp", "openshell", "class_refused"),
        ("runner_model_run_tdx", "standard", "body_invalid"),
    ],
)
async def test_a_runner_variant_off_a_variant_tee_or_not_openshell_is_refused(
    tmp_path, name, variant, code
):
    tee = "sev-snp" if name.endswith("snp") else "tdx"
    td = FakeTD(tmp_path, tee=tee)
    request = v3_payload(name)
    request["sandbox_variant"] = variant
    ack = await _starter(td).start(request)
    assert ack["status"] == "failed"
    assert json.loads(ack["detail"])["code"] == code
    assert td.podman_calls == []


async def test_a_failed_variant_start_tears_the_openshell_stack_down(
    tmp_path, monkeypatch
):
    td = FakeTD(tmp_path)
    starter = _starter(td)
    torn: list = []

    async def start_variant(self, request, podman, image, measured, masks, context):
        class Drivers:
            cli = None

            @staticmethod
            async def systemctl(*arguments):
                torn.append(arguments)
                return ""

        from chutes_sandbox.openshell.layout import Layout

        context["openshell"] = (
            Layout(request["sandbox_id"], td.paths.run_root),
            Drivers,
        )
        raise lifecycle.VariantFailed(
            "openshell_telemetry", "the setting did not read back"
        )

    monkeypatch.setattr(SandboxStarter, "_start_variant", start_variant)
    ack = await starter.start(_variant_payload())
    assert ack["status"] == "failed"
    detail = json.loads(ack["detail"])
    assert detail["code"] == "session_failed" and "reason" not in detail
    assert detail["message"].startswith("openshell_telemetry: ")
    for _ in range(20):
        await asyncio.sleep(0)
    await asyncio.wait_for(starter.drain(), 5)
    stopped = [arguments[1] for arguments in torn if arguments[0] == "stop"]
    assert any(unit.startswith("chutes-sandbox-openshell-gateway@") for unit in stopped)
    assert any(unit.startswith("chutes-sandbox-openshell-podman@") for unit in stopped)

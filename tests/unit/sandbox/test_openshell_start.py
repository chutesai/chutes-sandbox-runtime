"""The variant's start: start payload v4, the TD's checks, the start sequence with its telemetry
refusals, the session v5 it builds and the sealed credential helper."""

from __future__ import annotations

import asyncio
import io
import json
import os
import stat
import sys
from pathlib import Path

import pytest
from chutes_sandbox import payload as payload_module
from chutes_sandbox.errors import BodyInvalid, ClassRefused
from chutes_sandbox.openshell import agent as openshell_agent
from chutes_sandbox.openshell import (
    credentials,
    gateway,
    hook,
    images,
    lifecycle,
    nss,
    release,
    telemetry,
)
from chutes_sandbox.openshell.layout import Layout
from chutes_sandbox_common import openshell_policy as op
from chutes_sandbox_common import sandbox_session as ss

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
if str(FIXTURES) not in sys.path:
    sys.path.insert(0, str(FIXTURES))
import sandbox_gvisor_vectors as w3  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
import sandbox_v5_vectors as v5  # noqa: E402

PLATFORM = {
    "schema": "chutes.sandbox-platform-endpoints.v1",
    "names": ["sandbox-api.example", "internal", "telemetry.data.nvidia.com"],
    "cidrs": ["10.96.0.0/20"],
}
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
"""
PROVIDERS = [
    {"name": name, "profile": profile}
    for name, profile in sorted(v5.DIRECT_PROFILES.items())
]
# A hosted agent's relay (plan v2's ``agent.relay``) and the run's task and grading rules.
RELAY = {"address": "10.84.0.7", "name": op.RELAY_NAME, "port": 18443}
TASK_ALLOW = [
    {"host": "pypi.org", "ports": [443]},
    {"host": "*.pythonhosted.org", "ports": [443]},
]
GRADING = [{"host": "pypi.org"}]


def _issuer() -> tuple:
    """A runner issuer certificate (PEM, test-only, generated per call) and its SPKI sha256."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "runner issuer (test)")])
    now = datetime.datetime(2026, 11, 19, tzinfo=datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return pem, ss.spki_sha256(certificate)


def _runner(label: str = "os-start/runner", run_id: str = v4.RUN_ID) -> dict:
    """A variant run's runner: its signed v5 runner session naming its relay
    root (``w3.variant_runner``), as sandbox-api admitted it."""
    return w3.variant_runner(label=label, run_id=run_id)


def _hosted(agent: str = "codex") -> dict:
    """A hosted agent sandbox's inputs as sandbox-api builds them (``hosted_fence``): the relay
    names the runner's relay root, the CA bundle is that root, and the runner session with its
    signature rides along."""
    compiled, plan = op.hosted_fence(agent, TASK_ALLOW, GRADING, RELAY, PLATFORM)
    runner = _runner()
    keys = runner["session"]["keys"]
    pem, spki = keys["relay_root_cert_pem"], keys["relay_root_spki_sha256"]
    return {
        "policy": op.hosted_policy(agent, TASK_ALLOW),
        "providers": [
            {
                "name": op.RELAY_PROVIDER,
                "profile": op.relay_profile(agent, RELAY["port"], RELAY["name"]),
            }
        ],
        "plan": plan,
        "relay": {**RELAY, "issuer_spki_sha256": spki},
        "pem": pem,
        "runner_session": {
            "session": runner["session"],
            "signature": runner["signature"],
        },
        "run_id": runner["session"]["run_id"],
        "compiled": compiled,
    }


def _block(
    policy: str = POLICY,
    providers: list = PROVIDERS,
    *,
    plan: dict | None = None,
    relay: dict | None = None,
    pem: str | None = None,
    runner_session: dict | None = None,
) -> dict:
    """Start payload v4's ``openshell`` block as sandbox-api sends it (its own compile)."""
    compiled = op.compile_policy(policy, providers, hosted=relay is not None)
    if plan is None:
        plan = op.derive_fence(compiled, PLATFORM)
    return {
        "base_policy_sha256": compiled.received_sha256,
        "compiled_policy_sha256": compiled.compiled_sha256,
        "fence": {"derivation": op.DERIVATION, "plan_sha256": op.fence_sha256(plan)},
        "policy": policy,
        "providers": providers,
        "relay": relay,
        "relay_ca_bundle_pem": pem,
        "relay_runner_session": runner_session,
        "telemetry_denied_names": ["telemetry.data.nvidia.com"],
    }


# --- start payload v4 ----------------------------------------------------------------------------


def _v4_payload(base: dict, **changes) -> dict:
    payload = {
        **base,
        "sandbox_variant": "openshell",
        "openshell": _block(),
    }
    payload["process"] = {**payload["process"], "user": None}
    payload.update(changes)
    return payload


def _shape(tee="tdx") -> dict:
    return {
        "tee_type": tee,
        "machine_type": "c3-standard-4" if tee == "tdx" else "n2d-standard-4",
    }


def test_the_variant_payload_is_v3s_plus_sandbox_apis_block_on_tdx():
    assert set(payload_module.PAYLOAD_KEYS_V4) == set(
        payload_module.PAYLOAD_KEYS_V3
    ) | {"sandbox_variant", "openshell"}
    assert set(payload_module.RUNNER_PAYLOAD_KEYS_V4) == set(
        payload_module.RUNNER_PAYLOAD_KEYS_V3
    ) | {"sandbox_variant"}
    base = {"role": "console", "process": {"user": None, "workdir": None, "env": {}}}
    payload_module._check_variant(_v4_payload(base), _shape())
    with pytest.raises(ClassRefused):
        payload_module._check_variant(_v4_payload(base), _shape("sev-snp"))
    block = _v4_payload(base)["openshell"]
    for change, message in (
        ({"sandbox_variant": "standard"}, "sandbox_variant"),
        ({"role": "grader"}, "console sandbox or a run's hosted agent"),
        ({"role": "agent"}, "openshell.relay"),
        ({"process": {"user": "0", "workdir": None, "env": {}}}, "identity"),
        ({"openshell": {"policy": POLICY, "providers": PROVIDERS}}, "openshell is"),
        ({"openshell": {**block, "extra": 1}}, "openshell is"),
        ({"openshell": {**block, "policy": ""}}, "policy"),
        ({"openshell": {**block, "providers": [{"name": "x"}] * 2}}, "providers"),
        ({"openshell": {**block, "providers": PROVIDERS * 5}}, "providers"),
        ({"openshell": {**block, "base_policy_sha256": "A" * 64}}, "base_policy"),
        ({"openshell": {**block, "compiled_policy_sha256": None}}, "compiled_policy"),
        (
            {"openshell": {**block, "fence": {**block["fence"], "derivation": "x"}}},
            "fence",
        ),
        ({"openshell": {**block, "fence": {"plan_sha256": "a" * 64}}}, "fence"),
        ({"openshell": {**block, "telemetry_denied_names": []}}, "telemetry"),
        ({"openshell": {**block, "telemetry_denied_names": [7]}}, "telemetry"),
        ({"openshell": {**block, "relay": dict(RELAY)}}, "direct sandbox"),
        ({"openshell": {**block, "relay_ca_bundle_pem": "PEM"}}, "direct sandbox"),
        (
            {
                "openshell": {
                    **block,
                    "relay_runner_session": {"session": {}, "signature": ""},
                }
            },
            "direct sandbox",
        ),
    ):
        with pytest.raises(BodyInvalid, match=message):
            payload_module._check_variant({**_v4_payload(base), **change}, _shape())


def test_a_hosted_agents_payload_names_its_relay_and_issuer():
    hosted = _hosted()
    base = {"role": "agent", "process": {"user": None, "workdir": None, "env": {}}}
    block = _block(
        hosted["policy"],
        hosted["providers"],
        plan=hosted["plan"],
        relay=hosted["relay"],
        pem=hosted["pem"],
        runner_session=hosted["runner_session"],
    )
    payload_module._check_variant(_v4_payload(base, openshell=block), _shape())
    for change, message in (
        ({"relay": None}, "openshell.relay"),
        ({"relay": dict(RELAY)}, "openshell.relay"),
        ({"relay": {**hosted["relay"], "issuer_spki_sha256": "x"}}, "issuer_spki"),
        ({"relay_ca_bundle_pem": None}, "relay_ca_bundle_pem"),
        ({"relay_ca_bundle_pem": ""}, "relay_ca_bundle_pem"),
        ({"relay_ca_bundle_pem": "é"}, "relay_ca_bundle_pem"),
        (
            {"relay_ca_bundle_pem": "x" * (ss.MAX_RELAY_ROOT_PEM + 1)},
            "relay_ca_bundle_pem",
        ),
        ({"relay_runner_session": None}, "relay_runner_session"),
        (
            {"relay_runner_session": {"session": hosted["runner_session"]["session"]}},
            "relay_runner_session",
        ),
        (
            {"relay_runner_session": {**hosted["runner_session"], "signature": 7}},
            "relay_runner_session",
        ),
    ):
        with pytest.raises(BodyInvalid, match=message):
            payload_module._check_variant(
                _v4_payload(base, openshell={**block, **change}), _shape()
            )


def test_a_variant_runs_runner_names_the_variant_on_a_variant_tee():
    payload_module._check_runner_variant({"sandbox_variant": "openshell"}, _shape())
    with pytest.raises(BodyInvalid, match="sandbox_variant"):
        payload_module._check_runner_variant({"sandbox_variant": "standard"}, _shape())
    with pytest.raises(ClassRefused):
        payload_module._check_runner_variant(
            {"sandbox_variant": "openshell"}, _shape("sev-snp")
        )


# --- the TD's checks and the compile -------------------------------------------------------------


def _inputs(tmp_path: Path, **changes) -> lifecycle.VariantInputs:
    compiled = op.compile_policy(POLICY, PROVIDERS)
    plan = op.derive_fence(compiled, PLATFORM)
    block = _block(plan=plan)
    values = dict(
        sandbox_id="0f5b5c2a-0000-4000-8000-000000000001",
        key="0f5b5c2a-0000-4000-8000-000000000001",
        role="console",
        policy=POLICY.encode(),
        providers=PROVIDERS,
        base_policy_sha256=block["base_policy_sha256"],
        compiled_policy_sha256=block["compiled_policy_sha256"],
        fence=block["fence"],
        telemetry_denied_names=block["telemetry_denied_names"],
        relay=None,
        relay_ca_pem=None,
        plan=plan,
        platform=PLATFORM,
        runtime=ss.RUNTIME_POLICIES_V2["tmpfs"],
        image_reference="10.96.0.10:5002/sandbox/task@sha256:" + "1" * 64,
        manifest_digest="sha256:" + "1" * 64,
        image_working_dir="",
        env={"LANG": "C.UTF-8"},
        mask_args=["--security-opt=mask=/proc/bus/pci:/sys/bus/pci"],
        graphroot=tmp_path / "store/openshell/root",
        runroot=tmp_path / "store/openshell/runroot",
        tmpdir=tmp_path / "store/openshell/tmp",
        own_store_root=tmp_path / "store/root",
        seccomp_path=tmp_path / "workload-seccomp.json",
        seccomp_sha256="5" * 64,
        run_root=tmp_path / "run",
    )
    values.update(changes)
    return lifecycle.VariantInputs(**values)


def test_the_start_plan_must_be_the_policys_fence(tmp_path):
    inputs = _inputs(tmp_path)
    assert (
        lifecycle.compile_for_start(inputs).compiled_sha256
        == op.compile_policy(POLICY, PROVIDERS).compiled_sha256
    )
    wider = json.loads(json.dumps(inputs.plan))
    wider["agent"]["allow"].append({"host": "example.com", "ports": [443]})
    with pytest.raises(lifecycle.VariantFailed) as caught:
        lifecycle.compile_for_start(_inputs(tmp_path, plan=wider))
    assert caught.value.variant_reason == "openshell_policy"
    with pytest.raises(lifecycle.VariantFailed):
        lifecycle.compile_for_start(_inputs(tmp_path, policy=b"version: 2"))


def test_sandbox_apis_block_must_be_the_tds_own_compile(tmp_path):
    """The TD repeats the compile and the fence and fails the start (``openshell_policy``) on any
    difference from sandbox-api's block."""
    inputs = _inputs(tmp_path)
    for change in (
        {"base_policy_sha256": "0" * 64},
        {"compiled_policy_sha256": inputs.base_policy_sha256},
        {"fence": {**inputs.fence, "plan_sha256": "0" * 64}},
        {"fence": {**inputs.fence, "derivation": "openshell-endpoints-v0"}},
        {"relay": {**RELAY, "issuer_spki_sha256": "0" * 64}},
        {"relay_ca_pem": _issuer()[0]},
    ):
        with pytest.raises(lifecycle.VariantFailed) as caught:
            lifecycle.compile_for_start(_inputs(tmp_path, **change))
        assert caught.value.variant_reason == "openshell_policy", change
    # A telemetry name sandbox-api's fence denies and the TD's does not: the TD refuses.
    with pytest.raises(lifecycle.VariantFailed) as caught:
        lifecycle.compile_for_start(
            _inputs(
                tmp_path,
                telemetry_denied_names=["telemetry.data.nvidia.com", "t.example.com"],
            )
        )
    assert caught.value.variant_reason == "openshell_telemetry"


@pytest.mark.parametrize("agent", op.INSTALLED_AGENTS)
def test_a_hosted_agent_compiles_hosted_with_its_plan_v2_relay_and_issuer(
    tmp_path, agent
):
    hosted = _hosted(agent)
    block = _block(
        hosted["policy"],
        hosted["providers"],
        plan=hosted["plan"],
        relay=hosted["relay"],
        pem=hosted["pem"],
        runner_session=hosted["runner_session"],
    )

    def inputs(**changes):
        values = dict(
            role="agent",
            policy=hosted["policy"].encode(),
            providers=hosted["providers"],
            plan=hosted["plan"],
            base_policy_sha256=block["base_policy_sha256"],
            compiled_policy_sha256=block["compiled_policy_sha256"],
            fence=block["fence"],
            relay=hosted["relay"],
            relay_ca_pem=hosted["pem"],
            relay_runner_session=hosted["runner_session"],
            run_id=hosted["run_id"],
        )
        values.update(changes)
        return _inputs(tmp_path, **values)

    compiled = lifecycle.compile_for_start(inputs())
    assert compiled.compiled_sha256 == hosted["compiled"].compiled_sha256
    assert compiled.provider_names == [op.RELAY_PROVIDER]
    wrong_address = json.loads(json.dumps(hosted["plan"]))
    wrong_address["agent"]["relay"]["address"] = "10.84.0.8"
    other_pem, other_spki = _issuer()
    runner = hosted["runner_session"]
    other_runner = _runner(label="os-start/another-runner")
    boot_spki = runner["session"]["keys"]["issuer_spki_sha256"]
    for change in (
        # the relay is not the plan's, or the issuer is not the certificate's
        {"relay": {**hosted["relay"], "address": "10.84.0.8"}},
        {"plan": wrong_address},
        {"relay": {**hosted["relay"], "issuer_spki_sha256": other_spki}},
        {"relay_ca_pem": other_pem},
        {"relay_ca_pem": hosted["pem"] + other_pem},
        {"relay_ca_pem": "not a certificate"},
        {"relay": None},
        {"relay": dict(RELAY)},
        # The relay trust is bound to the signed runner session or refused
        {"relay": {**hosted["relay"], "issuer_spki_sha256": boot_spki}},
        {"relay_ca_pem": runner["session"]["keys"]["issuer_cert_pem"]},
        {"relay_runner_session": None},
        {"relay_runner_session": {**runner, "signature": other_runner["signature"]}},
        {
            "relay_runner_session": {
                "session": other_runner["session"],
                "signature": other_runner["signature"],
            }
        },
        {"run_id": "0f5b5c2a-0000-4000-8000-0000000000ff"},
        # a grading phase that is not the plan's, or none
        {"plan": {**hosted["plan"], "grading": None}},
        # a direct policy under a hosted agent, or a hosted one as a console
        {"policy": POLICY.encode(), "providers": PROVIDERS},
        {"role": "console"},
    ):
        with pytest.raises(lifecycle.VariantFailed) as caught:
            lifecycle.compile_for_start(inputs(**change))
        assert caught.value.variant_reason == "openshell_policy", change


def test_the_relay_is_named_as_hosted_policy_v1_names_it(tmp_path):
    """The TD pins the relay name (the runner's pre-use check and the client bound it too)."""
    hosted = _hosted(op.INSTALLED_AGENTS[0])
    inputs = _inputs(
        tmp_path,
        role="agent",
        relay=hosted["relay"],
        relay_ca_pem=hosted["pem"],
    )
    assert lifecycle._relay_of(inputs)["name"] == op.RELAY_NAME
    for name in ("model-relay.other.internal", "relay.sandbox.chutes.internal"):
        with pytest.raises(lifecycle.VariantFailed) as caught:
            lifecycle._relay_of(
                _inputs(
                    tmp_path,
                    role="agent",
                    relay={**hosted["relay"], "name": name},
                    relay_ca_pem=hosted["pem"],
                )
            )
        assert caught.value.variant_reason == "openshell_policy"
        assert "named" in str(caught.value)


def test_the_td_refuses_another_release_a_network_name_service_or_an_unfenced_telemetry_name(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    lifecycle.check_td(PLATFORM)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        lifecycle.check_td({**PLATFORM, "names": ["sandbox-api.example", "internal"]})
    assert caught.value.variant_reason == "openshell_telemetry"

    def mismatch(bin_dir):
        raise release.ReleaseMismatch("x")

    monkeypatch.setattr(release, "check_installed", mismatch)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        lifecycle.check_td(PLATFORM)
    assert caught.value.variant_reason == "openshell_release"
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})

    def oslogin():
        raise nss.MetadataSource("oslogin")

    monkeypatch.setattr(nss, "check", oslogin)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        lifecycle.check_td(PLATFORM)
    assert caught.value.variant_reason == "openshell_metadata_source"


def test_the_probe_report_must_qualify():
    report = {
        "qualified": True,
        "landlock_abi": 8,
        "capabilities_zero": True,
        "tcp_deny_round_trip": True,
        "uid": 1000,
    }
    assert lifecycle.probe_stages(report) == {
        "landlock_abi": 8,
        "qualified": True,
        "stages": ["capabilities_zero", "tcp_deny_round_trip"],
    }
    with pytest.raises(lifecycle.VariantFailed):
        lifecycle.probe_stages({**report, "qualified": False})


# --- the start sequence ----------------------------------------------------------------------------


class Result:
    def __init__(self, rc=0, stdout=b"", stderr=b""):
        self.rc, self.stdout, self.stderr = rc, stdout, stderr


class FakeCli:
    def __init__(self, log):
        self.log = log

    async def configure(self):
        self.log.append("configure")

    async def import_profile(self, path):
        self.log.append(("import", Path(path).name))

    async def create(self, **arguments):
        self.log.append(
            (
                "create",
                arguments["cpu_millis"],
                arguments["memory_bytes"],
                dict(arguments["env"]),
            )
        )

    async def wait_ready(self, bound):
        return {"id": "o-sandbox", "name": "sbx", "phase": "Ready"}

    async def loaded(self):
        return {"version": 2, "hash": "6" * 64, "status": "loaded"}

    async def delete(self):
        self.log.append("delete")


def _measured_archives(tmp_path: Path, image_ids: dict) -> tuple:
    """Stand-ins for the image's two measured archives and the image record pinning them."""
    archives = tmp_path / "opt/chutes-openshell/images"
    archives.mkdir(parents=True)
    record = {}
    for name in images.IMAGE_NAMES:
        data = f"the {name} archive".encode()
        (archives / images.archive_file(name)).write_bytes(data)
        (archives / images.archive_file(name)).chmod(0o444)
        record[name] = {
            "archive_sha256": ss.sha256_hex(data),
            "id": image_ids[name],
        }
    record_path = tmp_path / "etc/images.json"
    record_path.parent.mkdir(parents=True)
    record_path.write_text(json.dumps(record, sort_keys=True) + "\n")
    return archives, record_path


class ImageStore:
    """A fake podman of the sandbox's OpenShell image store: ``load`` answers ``load_rc``,
    ``images`` lists ``held`` (by default the record's two images, each under its reference).
    """

    def __init__(self, log, image_ids):
        self.log = log
        self.load_rc = 0
        self.raises = None  # an exception ``load`` raises (a timeout, a spawn failure)
        self.held = [
            {"Id": image_ids[name].removeprefix("sha256:"), "Names": [reference]}
            for name, reference in images.REFERENCES.items()
        ]

    async def run(self, *arguments, timeout=None):
        self.log.append(("image_store",) + arguments)
        if arguments[0] == "load" and self.raises is not None:
            raise self.raises
        if arguments[0] == "load":
            return Result(rc=self.load_rc, stderr=b"" if not self.load_rc else b"no")
        if arguments[0] == "images":
            return Result(stdout=json.dumps(self.held).encode())
        raise AssertionError(arguments)


def _session_with_plan(plan: dict) -> dict:
    built = v5.variant_session("console")
    session = json.loads(json.dumps(built["session"]))
    session["egress"]["plan"] = plan
    v5.finish(session)
    return session


def _drivers(
    tmp_path,
    log,
    session,
    *,
    environment="Environment=OPENSHELL_TELEMETRY_ENABLED=false PATH=/usr/bin",
    ready_after: int = 0,
):
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", tmp_path / "run")
    systemd_run = tmp_path / "systemd"
    probes = []

    async def systemctl(*arguments):
        log.append(("systemctl",) + arguments)
        if arguments[:3] == ("show", "-p", "Environment"):
            # As systemd merges them: the unit's Environment= and the per-sandbox drop-in's.
            return " ".join([environment, *_dropin_environment(systemd_run, lay)])
        if arguments[:3] == ("show", "-p", "MainPID"):
            return "4242\n"
        if arguments[0] == "start" and "podman" in arguments[1]:
            lay.podman_socket.parent.mkdir(parents=True, exist_ok=True)
            lay.podman_socket.write_text("")
        return ""

    async def run_tool(argv):
        if list(argv) == gateway.ready_argv(lay):
            probes.append(argv)
            log.append(("ready", len(probes)))
            return 0 if len(probes) > ready_after else 1
        assert "generate-certs" in argv, argv
        tls = lay.gateway_tls
        for path in (
            tls / "ca.crt",
            tls / "client" / "tls.crt",
            tls / "client" / "tls.key",
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("test certificate material (generated per sandbox)")
        log.append("generate-certs")
        return 0

    image_ids = {
        "runtime": "sha256:" + "7" * 64,
        "supervisor": session["openshell"]["images"]["supervisor"],
    }
    archives, record_path = _measured_archives(tmp_path, image_ids)

    supervisor_log = tmp_path / "ctr.log"
    load = {
        "class_uid": 5019,
        "time": 1794974053000,
        "message": "Acknowledged initial policy revision as loaded [version:2]",
        "unmapped": {"policy_hash": "8" * 64, "version": 2},
    }
    supervisor_log.write_bytes(
        b"2026-11-18T03:54:13.5Z stderr F " + v5.stderr_line(load) + b"\n"
    )

    class Service:
        async def run(self, *arguments, timeout=None):
            log.append(("service",) + arguments[:2])
            if arguments[0] == "ps":
                return Result(
                    stdout=json.dumps(
                        [
                            {
                                "Id": "w",
                                "Labels": {"openshell.ai/isolation-role": "sandbox"},
                            },
                            {
                                "Id": "s",
                                "Labels": {"openshell.ai/isolation-role": "supervisor"},
                            },
                        ]
                    ).encode()
                )
            if arguments[:2] == ("container", "inspect"):
                return Result(stdout=json.dumps([{"Id": arguments[2]}]).encode())
            if arguments[0] == "run":
                return Result(
                    stdout=json.dumps(
                        {
                            "qualified": True,
                            "landlock_abi": 8,
                            "capabilities_zero": True,
                        }
                    ).encode()
                )
            return Result()

    async def read_back(service, *, sandbox_id, graphroot, expected):
        log.append(
            ("read_back", sandbox_id, expected.uid, expected.supervisor_image_id)
        )
        log.append(
            (
                "read_back_mounts",
                expected.runtime_binary_sha256,
                expected.relay_ca_sha256,
                expected.volume_root,
                graphroot,
            )
        )
        log.append(("read_back_workspace", expected.image_working_dir))
        return {
            "ids": {"workload": "w", "supervisor": "s"},
            "workload": v5.readback("workload", session),
            "supervisor": v5.readback("supervisor", session),
        }

    async def reference_seccomp(service, **arguments):
        return v5.SECCOMP_OCI_SHA256

    async def no_sleep(seconds):
        return None

    bundle_dir = tmp_path / "store/openshell/root/overlay-containers/w/userdata"
    bundle_dir.mkdir(parents=True)
    (bundle_dir / "config.json").write_text(
        json.dumps({"process": {"user": {"uid": 1000, "gid": 1000}}})
    )
    return lifecycle.Drivers(
        systemctl=systemctl,
        cli=FakeCli(log),
        service=Service(),
        run_gateway_tool=run_tool,
        image_store=ImageStore(log, image_ids),
        supervisor_log=lambda container_id: supervisor_log,
        egress_netns_inode=lambda: 1,
        host_netns_inode=lambda: 2,
        host_userns_inode=lambda: 3,
        read_back=read_back,
        reference_seccomp=reference_seccomp,
        sleep=no_sleep,
        hook_program=Path(hook.__file__),
        bin_dir=tmp_path / "bin",
        images_record=record_path,
        image_archives=archives,
        systemd_run=systemd_run,
        # The test's own ids stand in for the CLI's user (a chown to them needs no root).
        cli_identity=lambda: (os.getuid(), os.getgid()),
    )


def _dropin_environment(systemd_run: Path, lay: Layout) -> list:
    path = lifecycle.gateway_dropin_dir(lay, systemd_run) / lifecycle.GATEWAY_DROPIN
    if not path.exists():
        return []
    return [
        line[len("Environment=") :]
        for line in path.read_text().splitlines()
        if line.startswith("Environment=")
    ]


def _gateway_environ(
    tmp_path: Path, setting: bytes = b"OPENSHELL_TELEMETRY_ENABLED=false"
):
    """``/proc/<gateway>/environ`` as systemd gives it: the unit's setting and the drop-in's."""
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", tmp_path / "run")

    def read(pid):
        entries = [
            setting,
            *(e.encode() for e in _dropin_environment(tmp_path / "systemd", lay)),
        ]
        return b"\0".join(entries) + b"\0"

    return read


def _start(tmp_path, monkeypatch, **drivers_kwargs):
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(telemetry, "read_process_environ", _gateway_environ(tmp_path))
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    session = _session_with_plan(inputs.plan)
    log: list = []
    drivers = _drivers(tmp_path, log, session, **drivers_kwargs)
    return inputs, session, log, asyncio.run(lifecycle.start(inputs, drivers))


def test_the_start_sequence_and_the_session_v5_it_builds(tmp_path, monkeypatch):
    inputs, session, log, (state, block, posture) = _start(tmp_path, monkeypatch)
    names = [entry if isinstance(entry, str) else entry[0] for entry in log]
    # The telemetry check precedes the gateway's start; nothing is created before both run.
    show = log.index(
        ("systemctl", "show", "-p", "Environment", state.layout.gateway_unit)
    )
    start_gateway = log.index(("systemctl", "start", state.layout.gateway_unit))
    assert names.index("generate-certs") < show < start_gateway < names.index("create")
    assert log.index(("systemctl", "start", state.layout.podman_unit)) < start_gateway
    assert ("create", 3000, 10737418240, {"LANG": "C.UTF-8"}) in log
    assert [entry for entry in log if isinstance(entry, tuple) and entry[0] == "import"] == [
        ("import", "profile-echo.json"), ("import", "profile-github.json"),
    ]  # fmt: skip
    assert state.probe == {
        "landlock_abi": 8,
        "qualified": True,
        "stages": ["capabilities_zero"],
    }
    assert state.base_load["policy_hash"] == "8" * 64
    assert block["gateway_policy"] == {
        "policy_hash": "6" * 64,
        "supervisor_policy_hash": "8" * 64,
        "version": 2,
    }
    assert (
        block["compiled_policy_sha256"]
        == op.compile_policy(POLICY, PROVIDERS).compiled_sha256
    )
    assert block["telemetry"]["denied_names"] == ["telemetry.data.nvidia.com"]
    # Embedded in a session, the block and the posture are a valid session v5.
    session["openshell"] = block
    session["posture"] = posture
    v5.finish(session)
    ss.validate_session_v5(session)
    # The configuration files the digests name are on the sandbox's /run.
    assert (state.layout.containers_conf).exists() and (
        state.layout.gateway_toml
    ).exists()
    assert (
        json.loads((state.layout.policy_dir / "base.json").read_bytes())
        == op.compile_policy(POLICY, PROVIDERS).compiled
    )


def test_the_start_gives_the_cli_its_home_and_the_policy_inputs_and_nothing_else(
    tmp_path, monkeypatch
):
    """The CLI runs as its own user (``layout.CLI_USER``; the test's ids stand in), so the
    start makes the base directory traversable by its group only, the policy inputs readable by
    it, gives it its home (written first, then handed over, 0700), and keeps everything else of
    the base root's: the gateway's TLS, database and state, the capture, the image store, the
    configuration files and the Podman service's socket (0600 once it appears)."""
    inputs, session, log, (state, shell, posture) = _start(tmp_path, monkeypatch)
    lay = state.layout
    uid, gid = os.getuid(), os.getgid()

    def mode(path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    assert mode(lay.base) == 0o710 and os.stat(lay.base).st_gid == gid
    assert mode(lay.policy_dir) == 0o750 and os.stat(lay.policy_dir).st_gid == gid
    inputs_written = sorted(path.name for path in lay.policy_dir.iterdir())
    assert inputs_written == sorted(
        ["base.json", *(f"profile-{p.name}.json" for p in state.compiled.providers)]
    )
    for path in lay.policy_dir.iterdir():
        assert mode(path) == 0o640 and os.stat(path).st_gid == gid, path
    assert mode(lay.cli_home) == 0o700
    written = [lay.cli_home, *lay.cli_home.rglob("*")]
    assert {path.relative_to(lay.cli_home).as_posix() for path in written[1:]} == {
        path.relative_to(lay.cli_home).as_posix()
        for client in gateway.client_files(lay)
        for path in [client, *client.parents]
        if lay.cli_home in path.parents
    }
    for path in written:
        info = os.lstat(path)
        assert (info.st_uid, info.st_gid) == (uid, gid), path
        assert stat.S_IMODE(info.st_mode) == (0o700 if path.is_dir() else 0o600), path
    for directory in (lay.gateway_dir, lay.capture_dir, lay.image_dir):
        assert mode(directory) == 0o700, directory
    for path in (
        lay.containers_conf,
        lay.storage_conf,
        lay.hook_config,
        lay.gateway_toml,
    ):
        assert mode(path) == 0o600, path
    assert mode(lay.podman_socket) == 0o600


def test_the_start_gives_the_cli_home_to_the_pinned_ids_not_the_processes_own(
    tmp_path, monkeypatch
):
    """With the CLI's pinned ids (850:850, not the test process's), the start gives every
    directory and file of the CLI's home to that user, without following a link (dirs 0700,
    files 0600), gives the base and the policy directory and its inputs to that group only,
    and gives nothing else to the CLI: the ownership calls are recorded (``os.chown`` as the
    seam), so the test does not depend on the ids it runs as."""
    from chutes_sandbox.openshell import layout

    owned: dict = {}

    def chown(path, uid, gid, *, follow_symlinks=True):
        owned[str(path)] = (uid, gid, follow_symlinks)

    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(telemetry, "read_process_environ", _gateway_environ(tmp_path))
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    drivers = _drivers(tmp_path, [], _session_with_plan(inputs.plan))
    pinned = (layout.CLI_UID, layout.CLI_GID)
    drivers.cli_identity = lambda: pinned
    monkeypatch.setattr(lifecycle.os, "chown", chown)
    state, _shell, _posture = asyncio.run(lifecycle.start(inputs, drivers))
    monkeypatch.undo()
    lay = state.layout
    home = [lay.cli_home, *lay.cli_home.rglob("*")]
    assert len(home) > 1
    for path in home:
        assert owned.get(str(path)) == (*pinned, False), path
        mode = stat.S_IMODE(os.lstat(path).st_mode)
        assert mode == (0o700 if path.is_dir() else 0o600), path
    assert owned[str(lay.base)] == (-1, layout.CLI_GID, True)
    assert owned[str(lay.policy_dir)] == (-1, layout.CLI_GID, True)
    written = sorted(path.name for path in lay.policy_dir.iterdir())
    for name in written:
        assert owned[str(lay.policy_dir / f".{name}.tmp")] == (-1, layout.CLI_GID, True)
    given = {
        path
        for path, (uid, gid, _follow) in owned.items()
        if uid == layout.CLI_UID or gid == layout.CLI_GID
    }
    assert given == {
        *(str(path) for path in home),
        str(lay.base),
        str(lay.policy_dir),
        *(str(lay.policy_dir / f".{name}.tmp") for name in written),
    }


def test_a_start_without_the_clis_user_fails_before_any_directory(
    tmp_path, monkeypatch
):
    def missing():
        raise KeyError("getpwnam(): name not found: 'chutes-osh-cli'")

    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    drivers.cli_identity = missing
    with pytest.raises(lifecycle.VariantFailed) as refused:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert refused.value.variant_reason == "openshell_unavailable"
    assert "the CLI's user" in str(refused.value)
    assert not Layout(inputs.key, inputs.run_root).base.exists()
    assert log == []


def test_the_cli_identity_is_the_name_services_and_exactly_the_pinned_ids(monkeypatch):
    import grp
    import pwd

    from chutes_sandbox.openshell import layout

    class Entry:
        def __init__(self, uid, gid):
            self.pw_uid, self.pw_gid, self.gr_gid = uid, gid, gid

    pinned = (layout.CLI_UID, layout.CLI_GID)
    users = {layout.CLI_USER: Entry(*pinned)}
    groups = {layout.CLI_USER: Entry(None, layout.CLI_GID)}
    monkeypatch.setattr(pwd, "getpwnam", lambda name: users[name])
    monkeypatch.setattr(grp, "getgrnam", lambda name: groups[name])
    assert layout.cli_identity() == pinned
    for user, group in (
        (Entry(0, layout.CLI_GID), Entry(None, layout.CLI_GID)),
        (Entry(layout.CLI_UID, 0), Entry(None, 0)),
        (Entry(990, 988), Entry(None, 988)),
        # The user's primary group is the CLI's own group.
        (Entry(layout.CLI_UID, 100), Entry(None, layout.CLI_GID)),
    ):
        users[layout.CLI_USER], groups[layout.CLI_USER] = user, group
        with pytest.raises(KeyError):
            layout.cli_identity()
    del users[layout.CLI_USER]
    with pytest.raises(KeyError):
        layout.cli_identity()


# The accounts of the release image the build starts from (Ubuntu 26.04 server cloud image
# release-20260823, ubuntu_base_image_url in ansible/guest/vars/cpu-release.yml), name:uid:gid and
# group:gid as its /etc/passwd and /etc/group hold them.
BASE_IMAGE_USERS = (
    "root:0:0 daemon:1:1 bin:2:2 sys:3:3 sync:4:65534 games:5:60 man:6:12 lp:7:7 mail:8:8 news:9:9 "
    "uucp:10:10 proxy:13:13 www-data:33:33 backup:34:34 list:38:38 irc:39:39 _apt:42:65534 "
    "nobody:65534:65534 systemd-network:998:998 dhcpcd:996:996 messagebus:995:995 syslog:100:101 "
    "systemd-resolve:989:989 _chrony:988:988 tss:987:987 uuidd:101:103 sshd:986:65534 "
    "tcpdump:985:985 landscape:102:106 fwupd-refresh:984:984 polkitd:983:983"
)
BASE_IMAGE_GROUPS = (
    "root:0 daemon:1 bin:2 sys:3 adm:4 tty:5 disk:6 lp:7 mail:8 news:9 uucp:10 man:12 proxy:13 "
    "kmem:15 dialout:20 fax:21 voice:22 cdrom:24 floppy:25 tape:26 sudo:27 audio:29 dip:30 "
    "www-data:33 backup:34 operator:37 list:38 irc:39 src:40 shadow:42 utmp:43 video:44 sasl:45 "
    "plugdev:46 staff:50 games:60 users:100 nogroup:65534 systemd-journal:999 systemd-network:998 "
    "crontab:997 dhcpcd:996 messagebus:995 syslog:101 input:994 sgx:993 clock:992 kvm:991 "
    "render:990 systemd-resolve:989 _chrony:988 tss:987 lxd:102 uuidd:103 _ssh:104 rdma:105 "
    "tcpdump:985 landscape:106 fwupd-refresh:984 polkitd:983 admin:107 netdev:108"
)


def _passwd(entries: str) -> str:
    return "".join(
        f"{name}:x:{uid}:{gid}::/nonexistent:/usr/sbin/nologin\n"
        for name, uid, gid in (entry.split(":") for entry in entries.split())
    )


def _group(entries: str) -> str:
    return "".join(
        f"{name}:x:{gid}:\n"
        for name, gid in (entry.split(":") for entry in entries.split())
    )


def test_the_clis_pinned_ids_are_free_in_the_base_image_and_a_collision_is_refused(
    tmp_path,
):
    """The base image's accounts leave ``CLI_UID`` and ``CLI_GID`` free (its system ids run from
    100 up and from 999 down); the build's check refuses another user on the uid, another group
    on the gid and ``CLI_USER`` with other ids, and passes the user it made itself."""
    from chutes_sandbox.openshell import layout

    passwd, group = _passwd(BASE_IMAGE_USERS), _group(BASE_IMAGE_GROUPS)
    assert layout.cli_id_collisions(passwd, group) == []
    made = (
        passwd
        + f"{layout.CLI_USER}:x:{layout.CLI_UID}:{layout.CLI_GID}::/nonexistent:x\n"
    )
    assert (
        layout.cli_id_collisions(
            made, group + f"{layout.CLI_USER}:x:{layout.CLI_GID}:\n"
        )
        == []
    )
    taken_uid = passwd + f"someone:x:{layout.CLI_UID}:100::/:/bin/sh\n"
    taken_gid = group + f"somegroup:x:{layout.CLI_GID}:\n"
    other_ids = passwd + f"{layout.CLI_USER}:x:999:999::/:x\n"
    assert layout.cli_id_collisions(taken_uid, group) == [
        f"uid {layout.CLI_UID} is user someone's"
    ]
    assert layout.cli_id_collisions(passwd, taken_gid) == [
        f"gid {layout.CLI_GID} is group somegroup's"
    ]
    assert layout.cli_id_collisions(other_ids, group) == [
        f"user {layout.CLI_USER} has uid 999 and gid 999"
    ]
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text(passwd)
    (etc / "group").write_text(group)
    layout.check_cli_ids(etc)
    (etc / "group").write_text(taken_gid)
    with pytest.raises(SystemExit) as refused:
        layout.check_cli_ids(etc)
    assert "collide" in str(refused.value) and "somegroup" in str(refused.value)


def test_a_hosted_agent_start_gives_the_gateway_its_runner_issuer(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(telemetry, "read_process_environ", _gateway_environ(tmp_path))
    hosted = _hosted("claude-code")
    block = _block(
        hosted["policy"],
        hosted["providers"],
        plan=hosted["plan"],
        relay=hosted["relay"],
        pem=hosted["pem"],
        runner_session=hosted["runner_session"],
    )
    inputs = _inputs(
        tmp_path,
        role="agent",
        policy=hosted["policy"].encode(),
        providers=hosted["providers"],
        plan=hosted["plan"],
        base_policy_sha256=block["base_policy_sha256"],
        compiled_policy_sha256=block["compiled_policy_sha256"],
        fence=block["fence"],
        relay=hosted["relay"],
        relay_ca_pem=hosted["pem"],
        relay_runner_session=hosted["runner_session"],
        run_id=hosted["run_id"],
    )
    (tmp_path / "workload-seccomp.json").write_text("{}")
    session = json.loads(json.dumps(v5.variant_session("agent")["session"]))
    log: list = []
    drivers = _drivers(tmp_path, log, session)
    state, shell, posture = asyncio.run(lifecycle.start(inputs, drivers))
    # The runner's relay root exactly as sent and bound (the export blob's bytes), named by the
    # gateway TOML.
    assert state.layout.relay_ca.read_text() == hosted["pem"]
    toml = state.layout.gateway_toml.read_text()
    assert "[openshell.supervisor.network]" in toml
    assert f'additional_ca_bundle = "{state.layout.relay_ca}"' in toml
    assert ("import", "profile-run-relay.json") in log
    # The read-back holds the supervisor's CA bundle bind to these bytes.
    (mounts,) = [entry for entry in log if entry[0] == "read_back_mounts"]
    assert mounts[1:] == (
        release.session_binaries()["sandbox"],
        ss.sha256_hex(hosted["pem"].encode("ascii")),
        Path(mounts[4]) / "volumes",
        mounts[4],
    )
    assert shell["relay"] == hosted["relay"]
    assert shell["providers"] == hosted["compiled"].providers_document
    # Embedded in an agent session with the plan v2, the block is a valid session v5.
    session["egress"]["plan"] = hosted["plan"]
    session["openshell"] = shell
    session["posture"] = posture
    v5.finish(session)
    ss.validate_session_v5(session)


def test_a_direct_start_names_no_relay_issuer(tmp_path, monkeypatch):
    inputs, session, log, (state, shell, posture) = _start(tmp_path, monkeypatch)
    assert shell["relay"] is None
    # No CA bundle bind is expected on a direct sandbox's supervisor; the runtime
    # binary is the pinned one, the volumes the service's own.
    (mounts,) = [entry for entry in log if entry[0] == "read_back_mounts"]
    assert mounts[1:] == (
        release.session_binaries()["sandbox"],
        None,
        Path(inputs.graphroot) / "volumes",
        inputs.graphroot,
    )
    assert not state.layout.relay_ca.exists()
    assert "additional_ca_bundle" not in state.layout.gateway_toml.read_text()


@pytest.mark.parametrize(
    "config, working_dir",
    [
        ({"User": "app", "WorkingDir": "/app", "Env": ["LANG=C.UTF-8"]}, "/app"),
        ({"User": "app", "WorkingDir": ""}, ""),
        ({"User": "app"}, ""),
        ({}, ""),
    ],
)
def test_the_start_takes_the_working_dir_from_the_pulled_images_config(
    tmp_path, monkeypatch, config, working_dir
):
    """The workspace the read-back expects follows the task image's WorkingDir as the pulled
    image's config names it (``pull.pull_image``'s ``image_config``), never the request's."""
    import types

    seccomp = tmp_path / "workload-seccomp.json"
    seccomp.write_text("{}")
    payload = {
        "sandbox_id": "0f5b5c2a-0000-4000-8000-000000000001",
        "role": "console",
        "openshell": _block(),
        "egress_plan": op.derive_fence(op.compile_policy(POLICY, PROVIDERS), PLATFORM),
        "runtime": ss.RUNTIME_POLICIES_V2["tmpfs"],
        "process": {"user": None, "workdir": "/request", "env": {}},
        "run_id": None,
    }
    image = {
        "reference": "10.96.0.10:5002/sandbox/task@sha256:" + "1" * 64,
        "image_config": {"config": config},
    }
    store = tmp_path / "store/openshell"
    inputs = openshell_agent.inputs(
        payload,
        key=payload["sandbox_id"],
        platform=PLATFORM,
        image=image,
        mask_args=[],
        own_store_root=tmp_path / "store/root",
        paths=types.SimpleNamespace(
            root=store / "root", runroot=store / "runroot", tmpdir=store / "tmp"
        ),
        seccomp_path=seccomp,
        run_root=tmp_path / "run",
    )
    assert inputs.image_working_dir == working_dir
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(telemetry, "read_process_environ", _gateway_environ(tmp_path))
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    asyncio.run(lifecycle.start(inputs, drivers))
    assert ("read_back_workspace", working_dir) in log


def test_a_unit_environment_without_telemetry_off_refuses_before_the_gateway_starts(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    session = _session_with_plan(inputs.plan)
    log: list = []
    drivers = _drivers(tmp_path, log, session, environment="Environment=PATH=/usr/bin")
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert caught.value.variant_reason == "openshell_telemetry"
    assert not any(
        entry[:2] == ("systemctl", "start") for entry in log if isinstance(entry, tuple)
    )


def test_a_gateway_process_without_the_setting_is_stopped_and_refused(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(
        telemetry, "read_process_environ", lambda pid: b"PATH=/usr/bin\0"
    )
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    session = _session_with_plan(inputs.plan)
    log: list = []
    drivers = _drivers(tmp_path, log, session)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert caught.value.variant_reason == "openshell_telemetry"
    lay = Layout(inputs.key, inputs.run_root)
    assert ("systemctl", "stop", lay.gateway_unit) in log
    assert not any(entry[0] == "create" for entry in log if isinstance(entry, tuple))


# --- the OpenShell image store -------------------------------------------------


def test_the_start_loads_the_measured_archives_into_the_sandboxs_own_image_store(
    tmp_path, monkeypatch
):
    inputs, session, log, (state, block, posture) = _start(tmp_path, monkeypatch)
    lay = state.layout
    archives = tmp_path / "opt/chutes-openshell/images"
    loads = [entry for entry in log if entry[:2] == ("image_store", "load")]
    assert loads == [
        ("image_store", "load", f"--input={archives / 'runtime.tar'}"),
        ("image_store", "load", f"--input={archives / 'supervisor.tar'}"),
    ]
    listing = log.index(
        ("image_store", "images", "--all", "--no-trunc", "--format=json")
    )
    assert log.index(loads[-1]) < listing
    # The store is checked before the service starts and before the configuration names it.
    assert listing < log.index(("systemctl", "start", lay.podman_unit))
    assert block["images"] == {
        "runtime": "sha256:" + "7" * 64,
        "supervisor": session["openshell"]["images"]["supervisor"],
    }
    storage = lay.storage_conf.read_text()
    assert (
        f'additionalimagestores = ["{lay.image_store}", "{inputs.own_store_root}"]'
        in storage
    )
    assert lay.image_store == lay.base / "images" / "root"
    for directory in (lay.image_dir, lay.image_store, lay.image_store / "tmp"):
        assert directory.is_dir() and directory.stat().st_mode & 0o777 == 0o700


def _image_store_start(tmp_path, monkeypatch, change):
    """A start whose image store, archives or record ``change(drivers)`` altered; returns the
    refusal and the log."""
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    tmp_path.mkdir(parents=True, exist_ok=True)
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    session = _session_with_plan(inputs.plan)
    log: list = []
    drivers = _drivers(tmp_path, log, session)
    change(drivers)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    # Nothing past the image store ran: no configuration, no unit.
    assert not Layout(inputs.key, inputs.run_root).storage_conf.exists()
    assert not any(entry[0] == "systemctl" for entry in log if isinstance(entry, tuple))
    return caught.value, log


def _rewrite(path: Path, data: bytes, mode: int = 0o444) -> None:
    path.chmod(0o644)
    path.write_bytes(data)
    path.chmod(mode)


@pytest.mark.parametrize(
    "archive",
    [
        "another supervisor archive",
        "a missing runtime archive",
        "a third file",
        "a writable archive",
        "a link to the archive",
        "a directory for the archive",
    ],
)
def test_archives_off_the_record_are_refused_before_podman_reads_either(
    tmp_path, monkeypatch, archive
):
    """Both archives are held to the record (exactly the two, each a regular 0444 file of
    this user, not through a link, with the record's sha256) before any podman runs, and no
    store is made."""

    def change(drivers):
        directory = drivers.image_archives
        supervisor = directory / "supervisor.tar"
        if archive == "another supervisor archive":
            _rewrite(supervisor, b"another archive")
        elif archive == "a missing runtime archive":
            (directory / "runtime.tar").unlink()
        elif archive == "a third file":
            (directory / "images.tar").write_bytes(b"")
        elif archive == "a writable archive":
            supervisor.chmod(0o644)
        elif archive == "a link to the archive":
            supervisor.rename(directory.parent / "supervisor.tar")
            supervisor.symlink_to(directory.parent / "supervisor.tar")
        else:
            supervisor.unlink()
            supervisor.mkdir()

    refused, log = _image_store_start(tmp_path, monkeypatch, change)
    assert refused.variant_reason == "openshell_release"
    assert not any(entry[0] == "image_store" for entry in log)
    assert not Layout(_inputs(tmp_path).key, tmp_path / "run").image_dir.exists()


def test_an_existing_image_store_is_refused_before_any_podman(tmp_path, monkeypatch):
    """The store is made fresh, so a store left from before (whose layers podman would take as they
    are) refuses."""

    def change(drivers):
        lay = Layout(_inputs(tmp_path).key, tmp_path / "run")
        (lay.image_store / "overlay").mkdir(parents=True)
        (lay.image_store / "overlay" / "layer").write_bytes(b"a layer, a pinned id")

    refused, log = _image_store_start(tmp_path, monkeypatch, change)
    assert refused.variant_reason == "openshell_unavailable"
    assert "made fresh" in str(refused)
    assert not any(entry[0] == "image_store" for entry in log)


def test_a_store_directory_that_does_not_read_back_is_refused(tmp_path, monkeypatch):
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", tmp_path / "run")
    lay.base.mkdir(parents=True)
    lifecycle.make_image_store(lay)
    for directory in (lay.image_dir, lay.image_store, lay.image_store / "tmp"):
        assert directory.stat().st_mode & 0o777 == 0o700
    for directory in (lay.image_runroot, lay.image_tmpdir):
        assert directory.stat().st_mode & 0o777 == 0o700
    assert lifecycle.remove_image_store(lay) is True
    # Another user's directory.
    monkeypatch.setattr(lifecycle.os, "geteuid", lambda: 4242)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        lifecycle.make_image_store(lay)
    assert caught.value.variant_reason == "openshell_unavailable"
    assert "not this user's directory" in str(caught.value)


def test_a_failed_load_is_unavailable(tmp_path, monkeypatch):
    def change(drivers):
        drivers.image_store.load_rc = 125

    refused, log = _image_store_start(tmp_path, monkeypatch, change)
    assert refused.variant_reason == "openshell_unavailable"
    assert "podman load" in str(refused)


@pytest.mark.parametrize(
    "error",
    [
        asyncio.TimeoutError(),
        FileNotFoundError(2, "no podman"),
        OSError(28, "no space"),
    ],
)
def test_a_timed_out_or_unstartable_load_is_unavailable(tmp_path, monkeypatch, error):
    """A timeout, a spawn failure or a full ``/run`` is the variant's ``openshell_unavailable``, not
    the generic failure."""

    def change(drivers):
        drivers.image_store.raises = error

    refused, _ = _image_store_start(tmp_path, monkeypatch, change)
    assert refused.variant_reason == "openshell_unavailable"
    assert type(error).__name__ in str(refused)


def test_a_store_that_cannot_be_made_is_unavailable(tmp_path, monkeypatch):
    """A ``mkdir`` of the store that fails (``/run`` full) is ``openshell_unavailable``."""
    real_mkdir = Path.mkdir

    def failing_mkdir(self, *arguments, **keywords):
        if self.name == "images":
            raise OSError(28, "No space left on device")
        return real_mkdir(self, *arguments, **keywords)

    def change(drivers):
        monkeypatch.setattr(Path, "mkdir", failing_mkdir)

    refused, log = _image_store_start(tmp_path, monkeypatch, change)
    assert refused.variant_reason == "openshell_unavailable"
    assert "No space left" in str(refused)
    assert not any(entry[0] == "image_store" for entry in log)


@pytest.mark.parametrize(
    "held",
    [
        "another id",
        "another name",
        "a second name",
        "a third image",
        "one image",
        "no list",
        "a repeated id",
    ],
)
def test_a_store_not_holding_exactly_the_pinned_images_is_refused(
    tmp_path, monkeypatch, held
):
    def change(drivers):
        rows = drivers.image_store.held
        if held == "another id":
            rows[1]["Id"] = "9" * 64
        elif held == "another name":
            rows[0]["Names"] = ["localhost/chutes-openshell/sandbox:0.1.9"]
        elif held == "a second name":
            rows[0]["Names"].append("docker.io/library/sandbox:latest")
        elif held == "a third image":
            rows.append({"Id": "a" * 64, "Names": []})
        elif held == "one image":
            del rows[1]
        elif held == "a repeated id":
            rows.append(dict(rows[1]))
        else:
            drivers.image_store.held = {"Id": "x"}

    refused, _ = _image_store_start(tmp_path, monkeypatch, change)
    unavailable = ("no list", "a repeated id")
    expected = "openshell_unavailable" if held in unavailable else "openshell_release"
    assert refused.variant_reason == expected


@pytest.mark.parametrize("record", ["missing", "not json", "the old ids-only record"])
def test_an_unreadable_or_other_image_record_is_refused(tmp_path, monkeypatch, record):
    def change(drivers):
        path = drivers.images_record
        if record == "missing":
            path.unlink()
        elif record == "not json":
            path.write_text("{")
        else:
            document = json.loads(path.read_text())
            path.write_text(
                json.dumps({name: entry["id"] for name, entry in document.items()})
            )

    refused, log = _image_store_start(tmp_path, monkeypatch, change)
    assert refused.variant_reason == "openshell_release"
    assert not any(entry[0] == "image_store" for entry in log)


def test_the_teardown_removes_the_image_store_after_the_units_stop(
    tmp_path, monkeypatch
):
    inputs, session, log, (state, block, posture) = _start(tmp_path, monkeypatch)
    lay = state.layout
    assert lay.image_dir.is_dir()
    (lay.image_store / "overlay").mkdir()
    (lay.image_store / "overlay" / "layer").write_bytes(b"x")
    seen: list = []

    async def systemctl(*arguments):
        seen.append((arguments, lay.image_dir.exists()))
        raise RuntimeError("the unit is gone")  # each step is best effort

    asyncio.run(lifecycle.teardown(state, cli=FakeCli(log), systemctl=systemctl))
    assert seen == [
        (("stop", lay.gateway_unit), True),
        (("stop", lay.podman_unit), True),
    ]
    assert "delete" in log
    assert not lay.image_dir.exists()
    # A start that failed before the store existed tears down the same way.
    asyncio.run(lifecycle.teardown(state, cli=None, systemctl=systemctl))
    assert lay.base.is_dir()


def test_the_store_removal_is_read_back(tmp_path, monkeypatch, caplog):
    """``remove_image_store`` says whether the store is gone, and logs a store it could not remove."""
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", tmp_path / "run")
    lay.base.mkdir(parents=True)
    lifecycle.make_image_store(lay)
    monkeypatch.setattr(lifecycle.shutil, "rmtree", lambda *a, **k: None)
    with caplog.at_level("WARNING", logger="chutes_sandbox.openshell"):
        assert lifecycle.remove_image_store(lay) is False
    assert "was not removed" in caplog.text
    monkeypatch.undo()
    assert lifecycle.remove_image_store(lay) is True
    assert lifecycle.remove_image_store(lay) is True  # nothing there: gone


def test_the_agents_image_store_is_on_the_sandboxs_run_in_its_cgroup(tmp_path):
    key = "0f5b5c2a-0000-4000-8000-000000000001"
    paths = type(
        "Paths",
        (),
        {
            "run_root": tmp_path / "run",
            "scratch_root": tmp_path / "scratch",
            "cgroup_root": tmp_path / "cgroup",
            "systemd_run": tmp_path / "systemd",
        },
    )()
    host = type("Host", (), {"paths": paths})()
    effects = openshell_agent.TdEffects(host, key, "tmpfs", podman=None)
    lay, _, built = openshell_agent.drivers(effects)
    store = built.image_store
    assert lay.image_store == tmp_path / "run" / key / "openshell" / "images" / "root"
    argv = store.argv("load", "--input=/opt/chutes-openshell/images/runtime.tar")
    assert argv[1:6] == [
        f"--root={lay.image_store}",
        f"--runroot={lay.image_runroot}",
        f"--tmpdir={lay.image_tmpdir}",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
    ]
    assert argv[6:] == ["load", "--input=/opt/chutes-openshell/images/runtime.tar"]
    # podman's TMPDIR for the load is inside the store (the directory load_images makes).
    assert store.environment(["load"])["TMPDIR"] == str(lay.image_store / "tmp")
    assert store.cgroup == tmp_path / "cgroup" / "chutes-sandboxes" / key
    assert built.systemd_run == tmp_path / "systemd"
    assert built.images_record == Path("/etc/chutes-sandbox/openshell/images.json")
    assert built.image_archives == Path("/opt/chutes-openshell/images")


# --- the gateway's start ------------------------------------------------------------


def test_the_gateway_gets_its_data_directory_on_the_sandboxs_store_and_is_awaited(
    tmp_path, monkeypatch
):
    """The gateway's ``XDG_DATA_HOME`` (the Podman driver's runtime binary cache, which the
    workload execs) is on the sandbox's own OpenShell store, not ``/run``: a drop-in the agent
    writes (and reloads) before the unit's environment is read back, its directory made fresh
    before the gateway starts, and the gateway process holding it. The start waits until
    the gateway accepts on its port before the first CLI call."""
    inputs, session, log, (state, block, posture) = _start(
        tmp_path, monkeypatch, ready_after=2
    )
    lay = state.layout
    data = Path(inputs.graphroot) / "xdg-data"
    dropin = (
        lifecycle.gateway_dropin_dir(lay, tmp_path / "systemd")
        / lifecycle.GATEWAY_DROPIN
    )
    assert dropin.read_text().splitlines()[1:] == [
        "[Service]",
        f"Environment=XDG_DATA_HOME={data}",
    ]
    assert dropin.stat().st_mode & 0o777 == 0o644
    assert data.is_dir() and data.stat().st_mode & 0o777 == 0o700
    assert not str(data).startswith(str(inputs.run_root))
    reload = log.index(("systemctl", "daemon-reload"))
    show = log.index(("systemctl", "show", "-p", "Environment", lay.gateway_unit))
    start_gateway = log.index(("systemctl", "start", lay.gateway_unit))
    ready = [entry for entry in log if isinstance(entry, tuple) and entry[0] == "ready"]
    assert ready == [("ready", 1), ("ready", 2), ("ready", 3)]
    assert reload < show < start_gateway < log.index(ready[0])
    assert log.index(ready[-1]) < log.index("configure")


def test_a_gateway_that_never_accepts_is_unavailable(tmp_path):
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", tmp_path / "run")
    calls = []

    async def run_tool(argv):
        calls.append(list(argv))
        return 1

    async def no_sleep(seconds):
        return None

    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.wait_for_gateway(lay, run_tool, 0.05, no_sleep))
    assert caught.value.variant_reason == "openshell_unavailable"
    assert "127.0.0.1:17680" in str(caught.value)
    assert calls and all(call == gateway.ready_argv(lay) for call in calls)


def test_the_readiness_probe_runs_in_the_egress_netns():
    lay = Layout("k", Path("/run/chutes-sandbox"))
    argv = gateway.ready_argv(lay)
    assert argv[:2] == ["/usr/bin/env", "-i"]
    nsenter = argv.index("/usr/bin/nsenter")
    assert argv[nsenter + 1 : nsenter + 6] == [
        "--net=/run/netns/sbx-k",
        "--",
        "/usr/bin/python3",
        "-I",
        "-B",
    ]
    assert argv[-1] == "17680" and argv[-2] == gateway.READY_PROBE
    assert "OPENSHELL" not in " ".join(argv[:nsenter])  # no OpenShell binary runs


def test_a_gateway_without_its_data_directory_is_refused(tmp_path, monkeypatch):
    """The drop-in did not reach the process (no ``XDG_DATA_HOME``): the driver would cache the
    runtime binary on ``/run``; refused before any CLI call."""
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(
        telemetry,
        "read_process_environ",
        lambda pid: b"OPENSHELL_TELEMETRY_ENABLED=false\0HOME=/run/x\0",
    )
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert caught.value.variant_reason == "openshell_unavailable"
    assert "XDG_DATA_HOME" in str(caught.value)
    assert "configure" not in log and not any(
        isinstance(entry, tuple) and entry[0] == "ready" for entry in log
    )


@pytest.mark.parametrize("environ", ["another path", "twice", "twice, the last ours"])
def test_a_gateway_with_another_or_a_repeated_data_directory_is_refused(
    tmp_path, monkeypatch, environ
):
    """The gateway's XDG_DATA_HOME is its data directory exactly once;
    another path, or the variable twice (whatever the last one), is refused before any ready
    probe or CLI call."""
    inputs = _inputs(tmp_path)
    data = str(Path(inputs.graphroot) / "xdg-data").encode()
    entries = {
        "another path": [b"XDG_DATA_HOME=/run/x"],
        "twice": [b"XDG_DATA_HOME=" + data, b"XDG_DATA_HOME=" + data],
        "twice, the last ours": [b"XDG_DATA_HOME=/run/x", b"XDG_DATA_HOME=" + data],
    }[environ]
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    environ = b"\0".join([b"OPENSHELL_TELEMETRY_ENABLED=false", *entries]) + b"\0"
    monkeypatch.setattr(telemetry, "read_process_environ", lambda pid: environ)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert caught.value.variant_reason == "openshell_unavailable"
    assert "XDG_DATA_HOME" in str(caught.value)
    assert "configure" not in log and not any(
        isinstance(entry, tuple) and entry[0] == "ready" for entry in log
    )


def test_an_existing_gateway_data_directory_is_refused(tmp_path, monkeypatch):
    def change(drivers):
        (tmp_path / "store/openshell/root/xdg-data/openshell").mkdir(parents=True)

    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(telemetry, "read_process_environ", _gateway_environ(tmp_path))
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    change(drivers)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert caught.value.variant_reason == "openshell_unavailable"
    lay = Layout(inputs.key, inputs.run_root)
    assert ("systemctl", "start", lay.gateway_unit) not in log


def test_a_data_path_that_is_not_plain_is_refused():
    for path in (
        "/var/lib/containers/sbx/a b",
        "/x/%i",
        "relative",
        "/x\nExecStart=/bin/sh",
    ):
        with pytest.raises(lifecycle.VariantFailed):
            lifecycle.gateway_dropin_text(Path(path))


def test_the_teardown_removes_the_gateway_dropin(tmp_path, monkeypatch):
    inputs, session, log, (state, block, posture) = _start(tmp_path, monkeypatch)
    directory = lifecycle.gateway_dropin_dir(state.layout, tmp_path / "systemd")
    assert directory.is_dir()

    async def systemctl(*arguments):
        return ""

    asyncio.run(
        lifecycle.teardown(
            state, cli=None, systemctl=systemctl, systemd_run=tmp_path / "systemd"
        )
    )
    assert not directory.exists()


def test_the_service_store_has_its_tmpdir_before_the_service_starts(
    tmp_path, monkeypatch
):
    """sandboxd's podman on the variant's store (``podman cp``, the grade handoff's store commands)
    runs with ``TMPDIR`` = ``<graph root>/tmp`` (``StoragePaths.temp``), which nothing made: the
    start makes it (fresh, 0700) before the Podman service starts."""
    from chutes_sandboxd.podman import openshell_storage_paths

    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    monkeypatch.setattr(telemetry, "read_process_environ", _gateway_environ(tmp_path))
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    temp = Path(inputs.graphroot) / "tmp"
    seen = []
    original = drivers.systemctl

    async def systemctl(*arguments):
        if arguments[:1] == ("start",):
            seen.append((arguments[1], temp.is_dir()))
        return await original(*arguments)

    drivers.systemctl = systemctl
    asyncio.run(lifecycle.start(inputs, drivers))
    lay = Layout(inputs.key, inputs.run_root)
    assert seen[0] == (lay.podman_unit, True)
    assert temp.stat().st_mode & 0o777 == 0o700
    assert Path(inputs.graphroot).stat().st_mode & 0o777 == 0o700
    # The agent's graph root and its tmp are sandboxd's (``openshell_storage_paths``), both modes.
    for mode in ("tmpfs", "scratch"):
        paths = openshell_storage_paths(
            inputs.key,
            mode,
            run_root=tmp_path / "run",
            scratch_root=tmp_path / "scratch",
        )
        assert paths.temp == paths.root / lifecycle.TEMP_DIRECTORY


def test_a_tmpdir_left_in_the_service_store_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(release, "check_installed", lambda bin_dir: {})
    monkeypatch.setattr(nss, "check", lambda: None)
    inputs = _inputs(tmp_path)
    (tmp_path / "workload-seccomp.json").write_text("{}")
    log: list = []
    drivers = _drivers(tmp_path, log, _session_with_plan(inputs.plan))
    (Path(inputs.graphroot) / "tmp").mkdir(parents=True)
    with pytest.raises(lifecycle.VariantFailed) as caught:
        asyncio.run(lifecycle.start(inputs, drivers))
    assert caught.value.variant_reason == "openshell_unavailable"
    assert not any(entry[:2] == ("systemctl", "start") for entry in log)


def test_the_probe_runs_with_the_workloads_ports_and_a_tmp(tmp_path):
    """The runtime image is FROM scratch (the Landlock probe's root is the temp dir) and the probe's
    own netns kept ``ip_unprivileged_port_start`` 1024 (its DNS relay probe binds :53); the driver
    gives the workload 0."""
    argv = lifecycle.probe_arguments(_inputs(tmp_path), 1000, 1000)
    image = argv.index(images.RUNTIME_REFERENCE)
    options = argv[:image]
    assert "--network=none" in options
    assert "--sysctl=net.ipv4.ip_unprivileged_port_start=0" in options
    assert "--tmpfs=/tmp:rw,nosuid,nodev,mode=1777" in options
    assert "--cap-drop=ALL" in options and "--privileged" not in options
    assert argv[image + 1 :] == ["capability-probe"]


def test_a_workload_identity_other_than_the_policys_refuses(tmp_path, monkeypatch):
    compiled = op.compile_policy(POLICY, PROVIDERS)
    assert lifecycle.numeric_identity(compiled, {"user": "1000:1000"}) == (1000, 1000)
    with pytest.raises(lifecycle.VariantFailed):
        lifecycle.numeric_identity(compiled, {"user": "1001:1000"})
    sandbox = op.compile_policy(POLICY.replace('"1000"', '"sandbox"'), PROVIDERS)
    assert lifecycle.numeric_identity(sandbox, {"user": "1500:1500"}) == (1500, 1500)
    with pytest.raises(lifecycle.VariantFailed):
        lifecycle.numeric_identity(sandbox, {"user": "0:0"})


# --- the sealed credential helper ----------------------------------------------------------------


def _children(monkeypatch, fake_run):
    """Every CLI child of the helper through ``fake_run(argv, **kwargs)``: the provider call
    (``credentials.run_cli_child``: ``argv`` the CLI and its arguments, its environment as
    ``env``, ``child=True``) and every other call (``subprocess.run`` of ``GatewayCli.argv``).
    """

    def child(lay, cli, arguments, environment, timeout=credentials.CLI_SECONDS):
        done = fake_run([str(cli), *arguments], env=dict(environment), child=True)
        return done.returncode

    monkeypatch.setattr(credentials, "run_cli_child", child)
    monkeypatch.setattr(credentials.subprocess, "run", fake_run)


def test_the_helper_opens_an_envelope_and_installs_values_through_one_child_each(
    tmp_path, monkeypatch, capsys
):
    built = v5.variant_session("console")
    session = built["session"]
    profiles = {name: dict(profile) for name, profile in v5.DIRECT_PROFILES.items()}
    values = {
        "echo": {
            key: f"dummy-{key.lower()}" for key in op.profile_env_vars(profiles["echo"])
        }
    }
    envelope = ss.seal_credential_release(
        session, values=values, profiles={"echo": profiles["echo"]}
    )
    seen = []
    environments = []
    children = []

    def fake_run(argv, **kwargs):
        seen.append(list(argv))
        environments.append(dict(kwargs["env"]) if kwargs.get("env") else None)
        children.append(kwargs.get("child", False))

        class Done:
            returncode = 0

        return Done()

    _children(monkeypatch, fake_run)
    from cryptography.hazmat.primitives import serialization

    raw = built["release_key"].private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    read_fd, write_fd = __import__("os").pipe()
    __import__("os").write(write_fd, raw)
    __import__("os").close(write_fd)
    request = {
        "envelope": envelope,
        "installed": [],
        "profiles": profiles,
        "session": session,
    }
    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))
    )
    assert credentials.main([str(read_fd), session["sandbox_id"]]) == 0
    answer = credentials.parse_answer(0, capsys.readouterr().out.encode())
    assert answer == {"installed": ["echo"], "result": "ok"}
    create, attach = seen
    assert "provider" in create and "create" in create
    # The values go to the one non-root child's environment (``run_cli_child``: the CLI
    # executed directly after its own netns entry and drop, no nsenter, nothing inherited),
    # never to any argv (``/proc/<pid>/cmdline`` is world-readable).
    assert children == [True, False]
    assert create[0] == str(release.binary_path("cli"))
    assert "/usr/bin/nsenter" not in create and "/usr/bin/setpriv" not in create
    # The attach, as every other CLI call: nsenter, then setpriv to the CLI's user.
    nsenter = attach.index("/usr/bin/nsenter")
    assert attach[nsenter + 3 : nsenter + 10] == [
        "/usr/bin/setpriv", "--reuid=chutes-osh-cli", "--regid=chutes-osh-cli",
        "--clear-groups", "--no-new-privs", "--", str(release.binary_path("cli")),
    ]  # fmt: skip
    create_env, attach_env = environments
    for key, value in values["echo"].items():
        assert create_env[key] == value
        assert value not in " ".join(create)
        assert value not in " ".join(attach)
        assert attach_env is None or value not in attach_env.values()
    assert create_env["OPENSHELL_TELEMETRY_ENABLED"] == "false"
    assert set(create_env) == set(values["echo"]) | {
        "PATH",
        "LANG",
        "HOME",
        "XDG_CONFIG_HOME",
        "NO_COLOR",
        "OPENSHELL_TELEMETRY_ENABLED",
    }
    assert attach[-3:] == ["attach", "sbx", "echo"]


def test_the_cli_child_enters_the_netns_then_drops_every_privilege_in_order(
    tmp_path, monkeypatch
):
    """The provider call's child enters the egress netns (the netns path's descriptor),
    clears its groups, takes the CLI's group then user (real, effective, saved) and sets
    no-new-privileges, in that order, then holds the result; root ids and a kept identity are
    refused."""
    netns = tmp_path / "sbx-k"
    netns.write_bytes(b"")
    calls = []
    ids = {"uid": (990, 990, 990), "gid": (988, 988, 988), "groups": []}
    monkeypatch.setattr(
        credentials.os, "setns", lambda fd, kind: calls.append(("setns", kind))
    )
    monkeypatch.setattr(
        credentials.os,
        "setgroups",
        lambda groups: calls.append(("setgroups", list(groups))),
    )
    monkeypatch.setattr(
        credentials.os, "setresgid", lambda *g: calls.append(("setresgid", g))
    )
    monkeypatch.setattr(
        credentials.os, "setresuid", lambda *u: calls.append(("setresuid", u))
    )
    monkeypatch.setattr(credentials.os, "getresuid", lambda: ids["uid"])
    monkeypatch.setattr(credentials.os, "getresgid", lambda: ids["gid"])
    monkeypatch.setattr(credentials.os, "getgroups", lambda: ids["groups"])

    def prctl(*arguments):
        calls.append(("prctl", *arguments))
        return 0

    credentials.enter_and_drop(str(netns), 990, 988, prctl)
    assert calls == [
        ("setns", os.CLONE_NEWNET),
        ("setgroups", []),
        ("setresgid", (988, 988, 988)),
        ("setresuid", (990, 990, 990)),
        ("prctl", credentials.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
    ]
    for uid, gid in ((0, 988), (990, 0)):
        calls.clear()
        with pytest.raises(PermissionError):
            credentials.enter_and_drop(str(netns), uid, gid, prctl)
        assert calls == []
    ids["groups"] = [27]
    with pytest.raises(PermissionError):
        credentials.enter_and_drop(str(netns), 990, 988, prctl)
    ids["groups"] = []
    with pytest.raises(OSError):
        credentials.enter_and_drop(str(netns), 990, 988, lambda *a: -1)


def _cli_report_script(path: Path) -> None:
    """A stand-in CLI: writes what it runs as and with to ``$HOME/report.json``."""
    path.write_text(
        "#!/usr/bin/python3 -I\n"
        "import json, os, sys\n"
        "fds = {}\n"
        "for name in os.listdir('/proc/self/fd'):\n"
        "    try:\n"
        "        fds[name] = os.readlink('/proc/self/fd/' + name)\n"
        "    except OSError:\n"
        "        pass\n"
        "status = dict(line.split(':', 1) for line in open('/proc/self/status'))\n"
        "report = {'argv': sys.argv[1:], 'uid': os.getresuid(), 'gid': os.getresgid(),\n"
        "          'groups': os.getgroups(), 'nnp': status['NoNewPrivs'].strip(),\n"
        "          'net': os.readlink('/proc/self/ns/net'), 'cwd': os.getcwd(),\n"
        "          'env': dict(os.environ), 'fds': fds}\n"
        "with open(os.path.join(os.environ['HOME'], 'report.json'), 'w') as out:\n"
        "    json.dump(report, out)\n"
        "if os.environ.get('CLI_SLEEP_TOKEN'):\n"
        "    import time; time.sleep(30)\n"
    )
    path.chmod(0o755)


def test_a_cli_child_whose_netns_cannot_be_entered_never_runs_the_cli(
    tmp_path, monkeypatch
):
    """A step before the exec that fails ends the child (127): the CLI never runs."""
    monkeypatch.setattr(
        credentials.layout_module, "cli_identity", lambda: (65534, 65534)
    )
    lay = Layout("absent-netns-key", tmp_path / "run")
    lay.cli_home.mkdir(parents=True)
    cli = tmp_path / "cli"
    _cli_report_script(cli)
    monkeypatch.setattr(
        Layout, "netns", property(lambda self: tmp_path / "no-such-netns")
    )
    returncode = credentials.run_cli_child(
        lay, cli, ["provider", "create"], {"HOME": str(lay.cli_home)}, 10
    )
    assert returncode == credentials.CHILD_FAILED
    assert not (lay.cli_home / "report.json").exists()


def _root_or_skip() -> None:
    if os.geteuid() == 0 and sys.platform == "linux":
        return
    reason = "the CLI child's drop needs root on Linux (setns, setresuid)"
    if os.environ.get("CHUTES_REQUIRE_TOOLING"):
        pytest.fail(
            f"{reason} (CHUTES_REQUIRE_TOOLING is set: a missing privilege fails)"
        )
    pytest.skip(reason)


def _child_netns(monkeypatch):
    """A process in a netns of its own (``unshare``), its ``ns/net`` the sandbox's netns path;
    returns ``(pid, path)``; the caller kills it."""
    import signal as signals

    ready_read, ready_write = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_read)
            os.unshare(os.CLONE_NEWNET)
            os.write(ready_write, b"1")
            signals.pause()
        finally:
            os._exit(0)
    os.close(ready_write)
    assert os.read(ready_read, 1) == b"1"
    os.close(ready_read)
    path = Path(f"/proc/{pid}/ns/net")
    monkeypatch.setattr(Layout, "netns", property(lambda self: path))
    return pid, path


def test_root_the_cli_child_runs_the_cli_unprivileged_in_the_netns_with_its_environment_alone(
    monkeypatch,
):
    """The real child (root): the CLI runs as the CLI's user and group with no
    supplementary group and NoNewPrivs 1, in the sandbox's netns, in its home, with exactly the
    environment given (nothing of the helper's), ``/dev/null`` as its standard descriptors and
    none of the helper's other descriptors."""
    import shutil
    import signal as signals
    import tempfile

    _root_or_skip()
    root = Path(tempfile.mkdtemp(prefix="sbx-test-cli-", dir="/var/tmp"))
    pid = None
    try:
        root.chmod(0o711)
        monkeypatch.setattr(
            credentials.layout_module, "cli_identity", lambda: (65534, 65534)
        )
        lay = Layout("k", root / "run")
        lay.cli_home.mkdir(parents=True)
        for directory in (lay.cli_home.parent, *lay.cli_home.parents):
            if directory == root:
                break
            directory.chmod(0o711)
        os.chown(lay.cli_home, 65534, 65534)
        lay.cli_home.chmod(0o700)
        cli = root / "cli"
        _cli_report_script(cli)
        pid, netns = _child_netns(monkeypatch)
        leak_read, leak_write = os.pipe()
        os.set_inheritable(leak_read, True)
        leaked = os.readlink(f"/proc/self/fd/{leak_read}")
        monkeypatch.setenv("LD_PRELOAD", "/nonexistent/helper-environment.so")
        environment = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "HOME": str(lay.cli_home),
            "ECHO_TOKEN": "dummy-echo-token",
        }
        try:
            returncode = credentials.run_cli_child(
                lay,
                cli,
                ["provider", "create", "--credential", "ECHO_TOKEN"],
                environment,
                30,
            )
        finally:
            os.close(leak_read)
            os.close(leak_write)
        assert returncode == 0
        report = json.loads((lay.cli_home / "report.json").read_text())
        assert report["argv"] == ["provider", "create", "--credential", "ECHO_TOKEN"]
        assert report["uid"] == [65534] * 3 and report["gid"] == [65534] * 3
        assert report["groups"] == [] and report["nnp"] == "1"
        assert report["net"] == f"net:[{os.stat(netns).st_ino}]"
        assert report["net"] != os.readlink("/proc/self/ns/net")
        assert report["cwd"] == str(lay.cli_home)
        assert report["env"] == environment
        assert {report["fds"][fd] for fd in ("0", "1", "2")} == {"/dev/null"}
        assert leaked not in report["fds"].values()
        assert len(report["fds"]) <= 4  # 0-2 and the listing's own descriptor
        # A child past its bound is killed and reaped.
        sleeper = {**environment, "CLI_SLEEP_TOKEN": "1"}
        with pytest.raises(credentials.subprocess.TimeoutExpired):
            credentials.run_cli_child(lay, cli, ["sandbox", "list"], sleeper, 2)
    finally:
        if pid is not None:
            os.kill(pid, signals.SIGKILL)
            os.waitpid(pid, 0)
        shutil.rmtree(root)


# OpenShell v0.1.10's ``provider create`` and ``provider update`` as its clap definitions parse them
# (``openshell-cli/src/main.rs`` ``ProviderCommands``: Create ``--name``/``--type`` options, Update
# ``<NAME>`` positional; the flags each takes with a value).
V0110_PROVIDER = {
    "create": {"positional": 0, "required": {"--name", "--type"},
               "valued": {"--name", "--type", "--label", "--credential", "--config"}},
    "update": {"positional": 1, "required": set(),
               "valued": {"--credential", "--config", "--credential-expires-at", "--timeout",
                          "-o", "--output"}},
}  # fmt: skip


def v0110_provider_exit(arguments) -> int:
    """The exit status v0.1.10's CLI parser gives ``provider <verb> ...`` (2: a usage error,
    as "error: unexpected argument '--name' found"), 0 when it parses."""
    if arguments[:1] != ["provider"] or arguments[1:2] == []:
        return 2
    usage = V0110_PROVIDER.get(arguments[1])
    if usage is None:
        return 2
    seen, positional, rest = set(), 0, list(arguments[2:])
    while rest:
        word = rest.pop(0)
        if word.startswith("-"):
            if word not in usage["valued"] or not rest:
                return 2
            seen.add(word)
            rest.pop(0)
        else:
            positional += 1
    if positional != usage["positional"] or not usage["required"] <= seen:
        return 2
    return 0


@pytest.mark.parametrize("replace", [False, True])
def test_the_provider_cli_argv_is_what_openshell_v0_1_10_parses(monkeypatch, replace):
    """``provider update`` takes the provider's name positionally in v0.1.10 (the helper's
    ``--name`` exited 2, so every replacing release was refused ``install``); ``provider create``
    takes ``--name`` and ``--type``. Each key goes as ``--credential KEY`` (the env lookup form),
    its value only in that child's environment."""
    profile = dict(v5.DIRECT_PROFILES["echo"])
    values = {key: f"dummy-{key.lower()}" for key in op.profile_env_vars(profile)}
    keys = sorted(values)
    calls = []

    def fake_run(argv, **kwargs):
        argv = list(argv)
        tail = argv[argv.index(str(release.binary_path("cli"))) + 1 :]
        calls.append((tail, dict(kwargs.get("env") or {})))

        class Done:
            returncode = v0110_provider_exit(tail) if tail[0] == "provider" else 0

        return Done()

    _children(monkeypatch, fake_run)
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", Path("/run/chutes-sandbox"))
    credentials._install(lay, "echo", profile, values, replace)
    (provider, provider_env), (attach, _) = calls
    credential_flags = [item for key in keys for item in ("--credential", key)]
    if replace:
        assert provider == ["provider", "update", "echo", *credential_flags]
    else:
        assert provider == [
            "provider", "create", "--name", "echo", "--type", str(profile["id"]),
            *credential_flags,
        ]  # fmt: skip
    assert v0110_provider_exit(provider) == 0
    assert attach == ["sandbox", "provider", "attach", "sbx", "echo"]
    for key, value in values.items():
        assert provider_env[key] == value and value not in " ".join(provider)
    # The fake parser refuses what v0.1.10 refuses: the earlier update argv, a create without
    # its options.
    assert v0110_provider_exit(["provider", "update", "--name", "echo"]) == 2
    assert v0110_provider_exit(["provider", "create", "echo"]) == 2


@pytest.mark.parametrize("replace", [False, True])
def test_a_replacing_release_blanks_each_profile_key_the_envelope_omits(
    monkeypatch, replace
):
    """The gateway keeps a stored key an update does not send (``merge_map``), so a replacing
    release sends each of the profile's keys it omits as ``--credential KEY=`` (an empty value,
    which v0.1.10 parses and the gateway deletes); no value in any argv. A create sends only the
    envelope's keys."""
    profile = dict(v5.DIRECT_PROFILES["echo"])
    assert op.profile_env_vars(profile) == ["ECHO_EXTRA_KEY", "ECHO_TOKEN"]
    values = {"ECHO_TOKEN": "dummy-echo-token"}
    calls = []

    def fake_run(argv, **kwargs):
        argv = list(argv)
        tail = argv[argv.index(str(release.binary_path("cli"))) + 1 :]
        calls.append((tail, dict(kwargs.get("env") or {})))

        class Done:
            returncode = v0110_provider_exit(tail) if tail[0] == "provider" else 0

        return Done()

    _children(monkeypatch, fake_run)
    lay = Layout("0f5b5c2a-0000-4000-8000-000000000001", Path("/run/chutes-sandbox"))
    credentials._install(lay, "echo", profile, values, replace)
    (provider, provider_env), _ = calls
    if replace:
        assert provider == [
            "provider", "update", "echo",
            "--credential", "ECHO_TOKEN", "--credential", "ECHO_EXTRA_KEY=",
        ]  # fmt: skip
    else:
        assert provider == [
            "provider", "create", "--name", "echo", "--type", str(profile["id"]),
            "--credential", "ECHO_TOKEN",
        ]  # fmt: skip
    assert v0110_provider_exit(provider) == 0
    assert provider_env["ECHO_TOKEN"] == "dummy-echo-token"
    assert "ECHO_EXTRA_KEY" not in provider_env
    assert "dummy-echo-token" not in " ".join(provider)


@pytest.mark.parametrize(
    "reserved",
    [
        "HOME",
        "PATH",
        "XDG_CONFIG_HOME",
        "OPENSHELL_TELEMETRY_ENABLED",
        "OPENSHELL_GATEWAY_ENDPOINT",
        "OPENSHELL_GATEWAY_INSECURE",
        # Names the loader, libc, a TLS stack, an interpreter or a proxy reads, and a
        # name outside the credential form, refused again here past the compiler.
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "MALLOC_CHECK_",
        "SSL_CERT_FILE",
        "SSL_CERT_KEY",
        "HTTPS_PROXY",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "RUSTC_WRAPPER",
        "ECHO_EXTRA",
    ],
)
def test_the_helper_refuses_a_key_the_cli_childs_environment_holds_without_any_child(
    monkeypatch, capsys, reserved
):
    """A profile key that is one of the CLI child's fixed environment names, an ``OPENSHELL_``
    name or any name outside the credential names a provider may use
    (``op.credential_env_name_allowed``) would set the CLI's own settings, or its loader's,
    from an envelope; the helper refuses the release ``plaintext`` (the route's reason for a
    key the release may not carry, so ``credential_release_refused``) before any child, even for
    a profile the compiler would have refused."""
    from cryptography.hazmat.primitives import serialization

    built = v5.variant_session("console")
    session = json.loads(json.dumps(built["session"]))
    profiles = {name: dict(profile) for name, profile in v5.DIRECT_PROFILES.items()}
    echo = json.loads(json.dumps(profiles["echo"]))
    echo["credentials"][1]["env_vars"] = [reserved]
    profiles["echo"] = echo
    for provider in session["openshell"]["providers"]:
        if provider["name"] == "echo":
            provider["profile_sha256"] = ss.openshell_profile_sha256(echo)
    envelope = ss.seal_credential_release(
        session,
        values={"echo": {"ECHO_TOKEN": "dummy", reserved: "dummy-reserved"}},
        profiles={"echo": echo},
    )
    _children(monkeypatch, lambda *a, **k: pytest.fail("no child"))
    raw = built["release_key"].private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    read_fd, write_fd = __import__("os").pipe()
    __import__("os").write(write_fd, raw)
    __import__("os").close(write_fd)
    request = {
        "envelope": envelope,
        "installed": [],
        "profiles": profiles,
        "session": session,
    }
    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))
    )
    assert credentials.main([str(read_fd), session["sandbox_id"]]) == 0
    answer = credentials.parse_answer(0, capsys.readouterr().out.encode())
    assert answer == {"reason": "plaintext", "result": "refused"}
    assert answer["reason"] in ss.CREDENTIAL_REFUSALS


def test_the_helper_refuses_another_sandboxs_envelope_without_any_child(
    tmp_path, monkeypatch, capsys
):
    built = v5.variant_session("console")
    other = v5.variant_session("console", label="another")
    profiles = {name: dict(profile) for name, profile in v5.DIRECT_PROFILES.items()}
    values = {"echo": {key: "dummy" for key in op.profile_env_vars(profiles["echo"])}}
    envelope = ss.seal_credential_release(
        other["session"], values=values, profiles={"echo": profiles["echo"]}
    )
    _children(monkeypatch, lambda *a, **k: pytest.fail("no child"))
    from cryptography.hazmat.primitives import serialization

    raw = built["release_key"].private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    read_fd, write_fd = __import__("os").pipe()
    __import__("os").write(write_fd, raw)
    __import__("os").close(write_fd)
    request = {
        "envelope": envelope,
        "installed": [],
        "profiles": profiles,
        "session": built["session"],
    }
    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))
    )
    assert credentials.main([str(read_fd), built["session"]["sandbox_id"]]) == 0
    assert credentials.parse_answer(0, capsys.readouterr().out.encode()) == {
        "reason": "sandbox",
        "result": "refused",
    }
    assert credentials.parse_answer(1, b"") == {
        "reason": "install",
        "result": "refused",
    }


def _helper_answer(
    monkeypatch,
    capsys,
    built,
    envelope,
    installed,
    fail=None,
    unattached=(),
    fail_attach=None,
):
    """The helper's ``main`` over ``envelope`` with sandboxd's ``installed`` and
    ``unattached`` lists, every CLI child held to v0.1.10's parser (``fail``: the provider whose
    ``provider`` call exits 1; ``fail_attach``: the provider whose attach exits 1):
    ``(answer, calls)``, each call the CLI's arguments after its binary."""
    from cryptography.hazmat.primitives import serialization

    calls = []

    def fake_run(argv, **kwargs):
        argv = list(argv)
        tail = argv[argv.index(str(release.binary_path("cli"))) + 1 :]
        calls.append(tail)

        class Done:
            returncode = v0110_provider_exit(tail) if tail[0] == "provider" else 0

        if tail[0] == "provider" and fail is not None and fail in tail:
            Done.returncode = 1
        if tail[:3] == ["sandbox", "provider", "attach"] and tail[-1] == fail_attach:
            Done.returncode = 1
        return Done()

    _children(monkeypatch, fake_run)
    raw = built["release_key"].private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    read_fd, write_fd = __import__("os").pipe()
    __import__("os").write(write_fd, raw)
    __import__("os").close(write_fd)
    request = {
        "envelope": envelope,
        "installed": sorted(installed),
        "unattached": sorted(unattached),
        "profiles": {name: dict(p) for name, p in v5.DIRECT_PROFILES.items()},
        "session": built["session"],
    }
    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))
    )
    assert credentials.main([str(read_fd), built["session"]["sandbox_id"]]) == 0
    return credentials.parse_answer(0, capsys.readouterr().out.encode()), calls


def _sealed(built, names, replace):
    profiles = {name: dict(v5.DIRECT_PROFILES[name]) for name in names}
    values = {
        name: {key: f"dummy-{key.lower()}" for key in op.profile_env_vars(profile)}
        for name, profile in profiles.items()
    }
    return ss.seal_credential_release(
        built["session"], values=values, profiles=profiles, replace=replace
    )


def test_a_mixed_replace_updates_the_held_provider_and_creates_the_new_one(
    monkeypatch, capsys
):
    """A replacing release names one provider the gateway holds (sandboxd's
    ``installed``) and one it does not: the held one is updated (its omitted keys blanked, its
    attach failure tolerated), the other created with its type and attached; both are
    installed. Every argv is one v0.1.10 parses."""
    built = v5.variant_session("console")
    envelope = _sealed(built, ["echo", "github"], replace=True)
    answer, calls = _helper_answer(monkeypatch, capsys, built, envelope, ["echo"])
    assert answer == {"installed": ["echo", "github"], "result": "ok"}
    providers = [call for call in calls if call[0] == "provider"]
    assert providers == [
        ["provider", "update", "echo",
         "--credential", "ECHO_EXTRA_KEY", "--credential", "ECHO_TOKEN"],
        ["provider", "create", "--name", "github", "--type", "github",
         "--credential", "GITHUB_TOKEN"],
    ]  # fmt: skip
    assert all(v0110_provider_exit(call) == 0 for call in providers)
    attaches = [call for call in calls if call[:3] == ["sandbox", "provider", "attach"]]
    assert [call[-1] for call in attaches] == ["echo", "github"]


def test_a_partial_install_is_answered_and_its_replace_updates_what_it_installed(
    monkeypatch, capsys
):
    """A release whose second provider fails installs the first: the helper's
    refusal (``install``) names it; sandboxd records it (``test_openshell_variant``), so the
    next release, a replace naming both, updates the first and creates the second rather than
    creating the first again (which the gateway refuses)."""
    built = v5.variant_session("console")
    first = _sealed(built, ["echo", "github"], replace=False)
    answer, calls = _helper_answer(monkeypatch, capsys, built, first, [], fail="github")
    assert answer == {"installed": ["echo"], "reason": "install", "result": "refused"}
    assert [call[1] for call in calls if call[0] == "provider"] == ["create", "create"]
    again = _sealed(built, ["echo", "github"], replace=True)
    answer, calls = _helper_answer(
        monkeypatch, capsys, built, again, answer["installed"]
    )
    assert answer == {"installed": ["echo", "github"], "result": "ok"}
    assert [call[1:3] for call in calls if call[0] == "provider"] == [
        ["update", "echo"],
        ["create", "--name"],
    ]


def test_a_replace_naming_a_provider_the_gateway_lacks_creates_it(monkeypatch, capsys):
    """A replace of a provider never installed (no earlier release) creates it
    (an update of an absent provider is refused by the gateway)."""
    built = v5.variant_session("console")
    envelope = _sealed(built, ["github"], replace=True)
    answer, calls = _helper_answer(monkeypatch, capsys, built, envelope, [])
    assert answer == {"installed": ["github"], "result": "ok"}
    (provider,) = [call for call in calls if call[0] == "provider"]
    assert provider[:4] == ["provider", "create", "--name", "github"]


@pytest.mark.parametrize("blank", [" ", "\t", "  \n ", "\u3000"])
def test_a_whitespace_only_value_is_refused_plaintext_before_any_child(
    monkeypatch, capsys, blank
):
    """The shared module admits a value of whitespace only (1 to 8,192 bytes, no
    NUL), which the CLI's environment lookup refuses; the helper refuses it ``plaintext`` (the
    route's reason for a value the release may not carry) before any child, rather than
    failing that child's ``install``."""
    built = v5.variant_session("console")
    profiles = {"echo": dict(v5.DIRECT_PROFILES["echo"])}
    envelope = ss.seal_credential_release(
        built["session"],
        values={"echo": {"ECHO_TOKEN": "dummy-token", "ECHO_EXTRA_KEY": blank}},
        profiles=profiles,
    )
    _children(monkeypatch, lambda *a, **k: pytest.fail("no child"))
    from cryptography.hazmat.primitives import serialization

    raw = built["release_key"].private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    read_fd, write_fd = __import__("os").pipe()
    __import__("os").write(write_fd, raw)
    __import__("os").close(write_fd)
    request = {
        "envelope": envelope,
        "installed": [],
        "profiles": {name: dict(p) for name, p in v5.DIRECT_PROFILES.items()},
        "session": built["session"],
    }
    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode()))
    )
    assert credentials.main([str(read_fd), built["session"]["sandbox_id"]]) == 0
    answer = credentials.parse_answer(0, capsys.readouterr().out.encode())
    assert answer == {"reason": "plaintext", "result": "refused"}
    assert credentials.blank_value(blank) and not credentials.blank_value(" x ")


def test_a_provider_created_but_not_attached_is_answered_and_updated_next_with_its_attach(
    monkeypatch, capsys
):
    """A provider the gateway took (``provider create`` exited 0) whose attach then failed is
    held unattached: the install refusal names it as ``unattached`` (not installed: it is not in
    effect). The next release naming it, a replace or not, updates it (its omitted keys
    blanked, as a fresh create would leave them) rather than creating it again, which the
    gateway refuses; its attach is then required, so a second attach failure leaves it
    unattached again, and a held, attached provider's attach failure is still tolerated.
    """
    built = v5.variant_session("console")
    first = _sealed(built, ["echo", "github"], replace=False)
    answer, calls = _helper_answer(
        monkeypatch, capsys, built, first, [], fail_attach="github"
    )
    assert answer == {
        "installed": ["echo"],
        "reason": "install",
        "result": "refused",
        "unattached": ["github"],
    }
    assert [call[1:3] for call in calls if call[0] == "provider"] == [
        ["create", "--name"],
        ["create", "--name"],
    ]
    # Not a replace: github is not installed (no "installed" refusal); it is updated.
    again = _sealed(built, ["github"], replace=False)
    answer, calls = _helper_answer(
        monkeypatch, capsys, built, again, ["echo"], unattached=["github"],
        fail_attach="github",
    )  # fmt: skip
    assert answer == {
        "installed": [],
        "reason": "install",
        "result": "refused",
        "unattached": ["github"],
    }
    (provider,) = [call for call in calls if call[0] == "provider"]
    assert provider == ["provider", "update", "github", "--credential", "GITHUB_TOKEN"]
    assert v0110_provider_exit(provider) == 0
    # A replace naming both: echo updated (attach failure tolerated: attached already),
    # github updated with its attach required, which now succeeds.
    both = _sealed(built, ["echo", "github"], replace=True)
    answer, calls = _helper_answer(
        monkeypatch, capsys, built, both, ["echo"], unattached=["github"],
        fail_attach="echo",
    )  # fmt: skip
    assert answer == {"installed": ["echo", "github"], "result": "ok"}
    assert [call[1:3] for call in calls if call[0] == "provider"] == [
        ["update", "echo"],
        ["update", "github"],
    ]

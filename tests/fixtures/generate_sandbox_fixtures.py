#!/usr/bin/env python3
"""Generate the sandbox contract fixtures (SL-08/09) byte-stably.

Writes, next to this file:

* ``sandbox_start_v1.json``: the SL-07 start vectors: the static runtime policy, limits, the
  measured mirror, the closed failure codes, valid and invalid payloads, acks, and the
  process-merge vectors (``process_vectors``);
* ``sandbox_session_v1.json``: SL-09 signed sessions (RSA and EC boot keys), the quote binding,
  the serving leaf, the exec-accept-as-sent vector and signed transcripts, valid and invalid
  (the close grammar, the fallback, the bootstrap boundary and the transitions);
* ``sandbox_egress_plan_v1.json``: SL-12 plans, refusals, containment, DNS and broker decisions;
* ``sandbox_podman_create_v1.json``: the exact ``podman create`` argv per storage mode,
  and a gVisor slot's create against the runc slot's (``gvisor_slot``);
* ``sandbox_pin_set_v2.json``: the pin set v2 render  of its inputs, which
  are generated beside it: ``sandbox_pin_set_v2.pins.yaml`` (the trust file: one TDX and one
  SEV-SNP pin), ``sandbox_pin_set_v2.provenance.tdx.json`` and ``.provenance.sev-snp.json``
  (the release provenances) and ``sandbox_pin_set_v2.capture.sev-snp.json`` (the capture fields
  the Secure Boot replay reads), with the placeholder release ids and trust-set fingerprint
  named below. ``sandbox_pin_set_v1.json`` and its pin file are the frozen SL-11
  vector (chutes-api's byte copies): the renderer renders v2 only, and
  ``tests/unit/sandbox/test_fixtures_stable.py`` holds their bytes;
* the hosted-run runner-TD fixtures of ``sandbox_runner_corpus.py`` (``build_v2``): payload
  and session v2 vectors and, under ``sandbox_runner_v1/``, the runner key-release envelope and
  intake line vectors;
* the v3 fixtures of ``sandbox_v3_vectors.py`` (``build_v3``):
  ``sandbox_session_v3.json``, ``sandbox_start_v3.json`` and, under ``sandbox_runner_v3/``,
  the runner corpus with v3 sessions and records and run spec v8 (v2's shape);
* the shared-VM fixtures of ``sandbox_v4_vectors.py`` (``build_v4``):
  ``sandbox_session_v4.json`` (v4 sessions for each role, slot class and TEE, invalid sessions
  and v4 transcripts), ``sandbox_member_v1.json`` (member sessions, the ledger corpus,
  co-tenancy cases, trust domains and J14 run views) and ``sandbox_run_spec_vectors_v1.json``
  (J14 run views of run specs v6 and v7).

Every key is derived from a fixed label (Ed25519 and P-256 from seeds; RSA from primes found by a
SHA-256 counter stream), so no private key is committed and a re-run yields identical bytes.
``tests/unit/sandbox/test_fixtures_stable.py`` regenerates and compares. Test-only material.

Usage: ``python tests/fixtures/generate_sandbox_fixtures.py [--check]``
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _path in (
    REPO / "src" / "chutes-sandbox-common",
    REPO / "src" / "chutes-sandbox",
    REPO / "src" / "chutes-sandbox" / "tools",
):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import yaml  # noqa: E402
from chutes_sandbox.serving_leaf import build_serving_leaf  # noqa: E402
from chutes_sandbox_common import sandbox_egress_plan as plan_module  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from render_pin_set import dumps as dump_pin_set  # noqa: E402
from render_pin_set import render_pin_set  # noqa: E402

GENERATOR = "tests/fixtures/generate_sandbox_fixtures.py"
# The fixtures' release id, in the loader's format (a uuid string).
PLACEHOLDER_RELEASE_ID = "5a4d0b1e-2f6c-4e8a-9b3d-7c1e0f2a4b6d"
# Pin set v2 fixture placeholders : one release per TEE, its id in the
# API's format (a uuid), and the trust-set fingerprint (64 lowercase hex; a consumer test may inject
# it as the loader's stamp so every other field is compared for real). A release names no receipt:
# the sandbox release statement binds the pin set by its sha256.
PIN_SET_V2 = "sandbox_pin_set_v2"
PIN_SET_V2_CHANNEL = "vms-sbx"
PIN_SET_V2_RELEASE_IDS = {
    "tdx": PLACEHOLDER_RELEASE_ID,
    "sev-snp": "8c2f6a1d-4b3e-4f7a-a6d9-0e1b2c3d4e5f",
}
PIN_SET_V2_TRUST_SET_FINGERPRINT = hashlib.sha256(
    b"chutes.sandbox-pin-set.v2 fixture trust set"
).hexdigest()
# The SEV-SNP platform policy of GCP's N2D guests as the real reports read
# (chutes-api tests/assets/snp/gcp-report.bin: Milan, policy 0x30000, VMPL 0), with chutes-attest's
# Milan baseline floor.
PIN_SET_V2_SNP_PLATFORM_POLICY = {
    "processor_model": "Milan",
    "policy": 0x30000,
    "expected_vmpl": 0,
    "min_tcb": {"bootloader": 0, "tee": 0, "snp": 0, "microcode": 0},
}
# The pin set v2's inputs are chutes-vm-images fixtures (its tests/fixtures/): the GCP cross-repo
# provenance vectors gcp_predicted_provenance_{tdx,snp}_v1.json and the committed GCP SEV-SNP vTPM
# log with Secure Boot on (gcp_vtpm_logs/). They are read from the chutes-vm-images checkout that
# holds this repository as the submodule external/chutes-sandbox-runtime (two directories above
# this repository's root), as render_pin_set.py's default --ccel-parser is.
SUPERPROJECT_FIXTURES = REPO.parent.parent / "tests" / "fixtures"
PIN_SET_V2_VTPM_LOG = SUPERPROJECT_FIXTURES / "gcp_vtpm_logs" / "gcpred-snp-dbg-sbon"


def superproject_input(path: Path) -> Path:
    """``path``, a chutes-vm-images fixture; refused when the checkout does not hold it."""
    if not path.exists():
        raise FileNotFoundError(
            f"{path}: the pin set v2's inputs are chutes-vm-images fixtures; run this generator"
            " from the chutes-vm-images checkout that holds this repository as"
            " external/chutes-sandbox-runtime"
        )
    return path

# Neutral values: documentation addresses and names, never a real stack's VPC address,
# project, zone or origin. The platform-endpoints document below has the shape of a measured one:
# an origin name and address, the API's single-label name and the platform name ``internal``, the
# VPC range.
NEUTRAL_ADDRESS = "198.51.100.10"
MIRROR_ENDPOINT = f"{NEUTRAL_ADDRESS}:5002"
# A mirror FQDN that is not the measured endpoint (the start refuses it).
FOREIGN_MIRROR = "sandbox-api.example:5002"
# A host-internal FQDN under the platform name ``internal`` (refused as a platform endpoint).
INTERNAL_FQDN = "sandbox-api.zone-a.c.example-project.internal"
REPOSITORY_PREFIX = "sandbox/"
PLATFORM_ENDPOINT_NAMES = ["93-184-216-34.sslip.example", "internal", "sandbox-api"]
PLATFORM_ENDPOINT_CIDRS = ["10.16.0.0/20", "93.184.216.34/32"]
RUNTIME_TMPFS = {
    "schema": "chutes.sandbox-runtime.v1",
    "shape": "c3-standard-4",
    "app": {"cpu_millis": 3000, "memory_bytes": 10737418240, "pids_max": 4096},
    "storage": {"mode": "tmpfs", "tmpfs_bytes": 8589934592},
    "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
}
RUNTIME_SCRATCH = {
    **RUNTIME_TMPFS,
    "storage": {"mode": "scratch", "tmpfs_bytes": 0},
}
# Runtime policy v2 and the v3 session's TEE-specific values.
RUNTIME_TMPFS_V2 = ss.RUNTIME_POLICIES_V2["tmpfs"]
RUNTIME_SCRATCH_V2 = ss.RUNTIME_POLICIES_V2["scratch"]
MEASUREMENT_NAMES_V3 = {
    "tdx": "cpu-gcp-tdx-1.15.0-4vcpu",
    "sev-snp": "cpu-gcp-snp-milan-sbx-1.15.0-4vcpu",
}
RELEASE_IDS_V3 = {
    "tdx": "5a4d0b1e-2f6c-4e8a-9b3d-7c1e0f2a4b6d",
    "sev-snp": "8c2f4a6e-1b3d-4f5a-8e7c-9d0b1a2c3e4f",
}
PLATFORMS_V3 = {
    "tdx": {
        "clocksource": "tsc",
        "machine_type": "c3-standard-4",
        "mem_total_bytes": 16374784000,
        "tsc_protection": "tdx-module",
        "vcpus": 4,
    },
    "sev-snp": {
        "clocksource": "kvm-clock",
        "machine_type": "n2d-standard-4",
        "mem_total_bytes": 16765308928,
        "tsc_protection": "none",
        "vcpus": 4,
    },
}
# The scratch filesystem's f_blocks * f_frsize on a fixture member (scratch mode only).
SCRATCH_TOTAL_BYTES = 107374182400
# The sandboxd self-check signed into ``open``: the other TEE's node is absent.
ISOLATION_V3 = {
    "tdx": {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": {
            "/dev/sev-guest": "absent",
            "/dev/tdx_guest": "hidden",
            "/dev/tpm0": "hidden",
            "/dev/tpmrm0": "hidden",
        },
        "tdx_measurements": "hidden",
    },
    "sev-snp": {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": {
            "/dev/sev-guest": "hidden",
            "/dev/tdx_guest": "absent",
            "/dev/tpm0": "hidden",
            "/dev/tpmrm0": "hidden",
        },
        "tdx_measurements": "absent",
    },
}
FAILURE_CODES = [
    "already_started",
    "provisioned_boot",
    "body_invalid",
    "image_pull_failed",
    "digest_mismatch",
    "resources_failed",
    "storage_failed",
    "namespace_failed",
    "readback_mismatch",
    "dns_unavailable_at_start",
    "session_failed",
    "start_deadline",
]
NOT_BEFORE = datetime(2026, 10, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2027, 10, 1, tzinfo=timezone.utc)
ISSUED_AT = datetime(2026, 10, 8, 12, 0, 0, tzinfo=timezone.utc)


# --- deterministic keys ----------------------------------------------------------------------


def _stream(label: bytes):
    counter = 0
    while True:
        yield hashlib.sha256(label + counter.to_bytes(8, "big")).digest()
        counter += 1


def _int_from(stream, bits: int) -> int:
    data = b""
    while len(data) * 8 < bits:
        data += next(stream)
    return int.from_bytes(data, "big") >> (len(data) * 8 - bits)


_SMALL_PRIMES = [
    p for p in range(3, 2000) if all(p % d for d in range(2, int(p**0.5) + 1))
]


def _probable_prime(n: int, stream) -> bool:
    if any(n % p == 0 for p in _SMALL_PRIMES):
        return n in _SMALL_PRIMES
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(40):
        a = 2 + _int_from(stream, n.bit_length() - 1) % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(label: bytes, bits: int) -> int:
    stream = _stream(label)
    witnesses = _stream(label + b"/mr")
    while True:
        candidate = _int_from(stream, bits) | (3 << (bits - 2)) | 1
        if candidate % 65537 != 1 and _probable_prime(candidate, witnesses):
            return candidate


def rsa_key(label: str, bits: int = 2048) -> rsa.RSAPrivateKey:
    p = _prime(f"{label}/p".encode(), bits // 2)
    q = _prime(f"{label}/q".encode(), bits // 2)
    if p == q:  # pragma: no cover - distinct labels
        raise AssertionError("p == q")
    if p < q:
        p, q = q, p
    e = 65537
    d = pow(e, -1, (p - 1) * (q - 1))
    numbers = rsa.RSAPrivateNumbers(
        p,
        q,
        d,
        rsa.rsa_crt_dmp1(d, p),
        rsa.rsa_crt_dmq1(d, q),
        rsa.rsa_crt_iqmp(p, q),
        rsa.RSAPublicNumbers(e, p * q),
    )
    return numbers.private_key()


def ec_key(label: str) -> ec.EllipticCurvePrivateKey:
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    value = int.from_bytes(hashlib.sha256(f"{label}/ec".encode()).digest(), "big") % (
        order - 1
    )
    return ec.derive_private_key(value + 1, ec.SECP256R1())


def ed25519_key(label: str) -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"{label}/ed25519".encode()).digest()
    )


def pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def boot_certificate(key, label: str) -> x509.Certificate:
    """The boot certificate profile of setup-tls-certs.sh (self-signed, serverAuth+clientAuth)."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "attestation-service")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(
            int.from_bytes(hashlib.sha256(label.encode()).digest()[:16], "big")
        )
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("attestation-service")]),
            critical=False,
        )
    )
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return builder.sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    return builder.sign(key, hashes.SHA256())


def client_certificate(key) -> x509.Certificate:
    """A synthetic stand-in for the baked sandbox-api client certificate (self-signed,
    clientAuth). The real one is infra/identity/sandbox/sandbox-api-client.crt."""
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "sandbox-api (fixture)")]
    )
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x5A4D)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )


# --- shared values ---------------------------------------------------------------------------

SANDBOX_ID = "3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b"
OTHER_SANDBOX_ID = "7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918"
SERVER_ID = "gcp-4815162342108"
MEASUREMENT_NAME = "cpu-gcp-tdx-1.14.0-4vcpu"
ENROLLMENT_GENERATION = 1
RELEASE_ID = PLACEHOLDER_RELEASE_ID
MANIFEST_DIGEST = "sha256:" + hashlib.sha256(b"fixture task image manifest").hexdigest()
SERVICE_NONCE = hashlib.sha256(b"fixture service nonce").hexdigest()
BUILD_RECORD_SHA256 = hashlib.sha256(b"fixture build record").hexdigest()
MIRROR_CA_SHA256 = hashlib.sha256(b"fixture validator CA").hexdigest()
SECCOMP_SHA256 = hashlib.sha256(b"fixture workload seccomp").hexdigest()
CA_BUNDLE_SHA256 = hashlib.sha256(b"fixture ca bundle").hexdigest()
EGRESS_SERVICE_SHA256 = hashlib.sha256(b"fixture egress manifest").hexdigest()
DNS_UPSTREAMS = [
    {"address": "1.1.1.1", "port": 853, "server_name": "cloudflare-dns.com"},
    {"address": "8.8.8.8", "port": 853, "server_name": "dns.google"},
]


def platform_endpoints() -> dict:
    return plan_module.platform_endpoints_document(
        PLATFORM_ENDPOINT_NAMES, PLATFORM_ENDPOINT_CIDRS
    )


def agent_plan() -> dict:
    return {
        "schema": plan_module.PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": [{"host": "pypi.org", "ports": [443]}]},
        "grading": None,
    }


def start_payload(**overrides) -> dict:
    client = client_certificate(ec_key("sandbox-api-client"))
    payload = {
        "sandbox_id": SANDBOX_ID,
        "run_id": None,
        "trial_id": None,
        "role": "console",
        "caller_kind": "password",
        "server_id": SERVER_ID,
        "release_id": RELEASE_ID,
        "measurement_name": MEASUREMENT_NAME,
        "enrollment_generation": ENROLLMENT_GENERATION,
        "image": {
            "mirror": MIRROR_ENDPOINT,
            "repository": "sandbox/library/python",
            "manifest_digest": MANIFEST_DIGEST,
            "platform": "linux/amd64",
            "build_record_sha256": None,
            "upstream_reference": "docker.io/library/python:3.12-slim",
        },
        "process": {"user": None, "workdir": None, "env": {}},
        "runtime": RUNTIME_TMPFS,
        "egress_plan": agent_plan(),
        "client_spki_sha256": ss.spki_sha256(client),
        "service_nonce": SERVICE_NONCE,
        "lifetime_max_seconds": 7200,
        "bootstrap_deadline_seconds": 600,
    }
    payload.update(overrides)
    return payload


IMAGE_CONFIG = {
    "architecture": "amd64",
    "os": "linux",
    "config": {
        "User": "app",
        "WorkingDir": "/srv/app",
        "Env": [
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "LANG=C.UTF-8",
            "PYTHONDONTWRITEBYTECODE=1",
        ],
    },
}


def process_vectors() -> list:
    cases = [
        (
            "image_defaults_no_override",
            IMAGE_CONFIG,
            {"user": None, "workdir": None, "env": {}},
        ),
        ("user_override", IMAGE_CONFIG, {"user": "root", "workdir": None, "env": {}}),
        (
            "workdir_override",
            IMAGE_CONFIG,
            {"user": None, "workdir": "/work", "env": {}},
        ),
        (
            "env_override_of_an_image_name",
            IMAGE_CONFIG,
            {
                "user": None,
                "workdir": None,
                "env": {"LANG": "en_US.UTF-8", "EXTRA": "1"},
            },
        ),
        (
            "every_override",
            IMAGE_CONFIG,
            {"user": "1000:1000", "workdir": "/tmp", "env": {"PATH": "/opt/bin"}},
        ),
        ("empty_image_config", {}, {"user": None, "workdir": None, "env": {}}),
        (
            "empty_config_object_with_env_override",
            {"config": {}},
            {"user": None, "workdir": None, "env": {"A": "1"}},
        ),
        (
            "later_image_entry_wins_and_bare_names_skipped",
            {"config": {"Env": ["A=1", "A=2", "BARE", "B=x=y"]}},
            {"user": None, "workdir": None, "env": {}},
        ),
    ]
    vectors = []
    for name, config, process in cases:
        effective = ss.effective_process(config, process)
        vectors.append(
            {
                "name": name,
                "storage_modes": ["tmpfs", "scratch"],
                "image_config": config,
                "process": process,
                "effective": effective,
                "effective_summary": ss.process_summary(
                    effective["user"], effective["workdir"], effective["env"]
                ),
                "requested_summary": ss.requested_process(process),
            }
        )
    return vectors


def build_start() -> dict:
    client = client_certificate(ec_key("sandbox-api-client"))
    valid = []
    console = start_payload()
    valid.append({"name": "console_tmpfs", "payload": console})
    run_owned = start_payload(
        run_id="run-0b5e",
        trial_id="trial-0b5e-1",
        role="agent",
        caller_kind="runner",
        runtime=RUNTIME_SCRATCH,
        process={"user": "1000:1000", "workdir": "/work", "env": {"LANG": "C.UTF-8"}},
        image={
            "mirror": MIRROR_ENDPOINT,
            "repository": "sandbox/tasks/swebench-verified/django__django-11099/agent_ready",
            "manifest_digest": MANIFEST_DIGEST,
            "platform": "linux/amd64",
            "build_record_sha256": BUILD_RECORD_SHA256,
            "upstream_reference": None,
        },
        egress_plan={
            "schema": plan_module.PLAN_SCHEMA,
            "setup": {"allow": [{"host": "pypi.org"}]},
            "agent": {"allow": [{"host": "*", "ports": [80, 443]}]},
            "grading": {"allow": []},
        },
        bootstrap_deadline_seconds=300,
        lifetime_max_seconds=86400,
    )
    valid.append({"name": "run_owned_scratch_with_setup", "payload": run_owned})
    for item in valid:
        item["start_request_sha256"] = ss.canonical_sha256(item["payload"])

    def without(key):
        payload = start_payload()
        del payload[key]
        return payload

    def image(**changes):
        value = dict(start_payload()["image"])
        value.update(changes)
        return start_payload(image=value)

    invalid = [
        ("missing_field", without("service_nonce")),
        ("unknown_field", start_payload(secret_env={"K": "v"})),
        ("sandbox_id_uppercase", start_payload(sandbox_id=SANDBOX_ID.upper())),
        (
            "sandbox_id_not_v4",
            start_payload(sandbox_id="3f1d2c4b-5a6e-1f70-8a9b-0c1d2e3f4a5b"),
        ),
        ("wrong_server_id", start_payload(server_id="gcp-1")),
        (
            "wrong_measurement_name",
            start_payload(measurement_name="cpu-gcp-tdx-1.14.0-8vcpu"),
        ),
        ("wrong_enrollment_generation", start_payload(enrollment_generation=2)),
        ("foreign_mirror", image(mirror="sandbox-api:5000")),
        (
            "mirror_fqdn_not_the_measured_value",
            image(mirror=FOREIGN_MIRROR),
        ),
        ("repository_outside_sandbox", image(repository="library/python")),
        ("digest_not_sha256", image(manifest_digest="sha512:" + "0" * 128)),
        ("platform_arm64", image(platform="linux/arm64")),
        (
            "non_static_runtime_memory",
            start_payload(
                runtime={
                    **RUNTIME_TMPFS,
                    "app": {**RUNTIME_TMPFS["app"], "memory_bytes": 12884901888},
                }
            ),
        ),
        (
            "non_static_runtime_tmpfs_size",
            start_payload(
                runtime={
                    **RUNTIME_TMPFS,
                    "storage": {"mode": "tmpfs", "tmpfs_bytes": 4294967296},
                }
            ),
        ),
        (
            "plan_refused_ip_literal",
            start_payload(
                egress_plan={
                    **agent_plan(),
                    "agent": {"allow": [{"host": NEUTRAL_ADDRESS}]},
                }
            ),
        ),
        (
            "plan_refused_platform_endpoint",
            start_payload(
                egress_plan={
                    **agent_plan(),
                    "agent": {"allow": [{"host": "metadata.google.internal"}]},
                }
            ),
        ),
        ("plan_shorthand_not_expanded", start_payload(egress_plan="none")),
        ("caller_kind_service", start_payload(caller_kind="service")),
        ("console_with_runner_caller", start_payload(caller_kind="runner")),
        ("client_spki_mismatch", start_payload(client_spki_sha256="0" * 64)),
        ("lifetime_above_86400", start_payload(lifetime_max_seconds=86401)),
        ("bootstrap_deadline_above_600", start_payload(bootstrap_deadline_seconds=601)),
        ("lifetime_float", start_payload(lifetime_max_seconds=7200.0)),
        (
            "env_name_invalid",
            start_payload(
                process={"user": None, "workdir": None, "env": {"1BAD": "x"}}
            ),
        ),
        (
            "workdir_relative",
            start_payload(process={"user": None, "workdir": "work", "env": {}}),
        ),
        ("service_nonce_short", start_payload(service_nonce="abc")),
    ]
    ok_detail = ss.canonical(
        {
            "start_request_sha256": valid[0]["start_request_sha256"],
            "session_sha256": "0" * 64,
        }
    ).decode("ascii")
    return {
        "schema": "chutes.sandbox-start-vectors.v1",
        "generator": GENERATOR,
        "command": "start_sandbox",
        "runtime_policies": {"tmpfs": RUNTIME_TMPFS, "scratch": RUNTIME_SCRATCH},
        "runtime_policy_sha256": {
            "tmpfs": ss.canonical_sha256(RUNTIME_TMPFS),
            "scratch": ss.canonical_sha256(RUNTIME_SCRATCH),
        },
        "limits": {
            "start_deadline_seconds": 900,
            "bootstrap_deadline_seconds_max": 600,
            "lifetime_max_seconds_max": 86400,
            "failure_poweroff_delay_seconds": 10,
        },
        "mirror": {"endpoint": MIRROR_ENDPOINT, "repository_prefix": REPOSITORY_PREFIX},
        "failure_codes": FAILURE_CODES,
        "payload_keys": sorted(start_payload()),
        "registration": {
            "server_id": SERVER_ID,
            "measurement_name": MEASUREMENT_NAME,
            "enrollment_generation": ENROLLMENT_GENERATION,
        },
        "client_certificate_pem": pem(client),
        "platform_endpoints": platform_endpoints(),
        "payloads": {
            "valid": valid,
            "invalid": [
                {"name": name, "payload": payload, "code": "body_invalid"}
                for name, payload in invalid
            ],
        },
        "acks": {
            "ok": {"status": "ok", "detail": ok_detail},
            "ok_detail_keys": ["session_sha256", "start_request_sha256"],
            "failed": {
                "status": "failed",
                "detail": ss.canonical(
                    {"code": "image_pull_failed", "message": "podman pull failed"}
                ).decode("ascii"),
            },
            "failed_detail_keys": ["code", "message"],
            "ordinary_command": {"status": "rejected", "detail": "sandbox_class"},
            "ordinary_commands": [
                "deploy_chute",
                "stop_instance",
                "seal_egress",
                "collect_runtime_evidence",
            ],
            "unknown_command": {"status": "unknown_command", "detail": "<command>"},
        },
        "process_vectors": process_vectors(),
    }


# --- sessions and transcripts ----------------------------------------------------------------


def make_session(
    boot_key, boot_cert, *, caller_kind="password", plan=None, process=None
):
    plan = plan or agent_plan()
    process = process or {"user": None, "workdir": None, "env": {"EXTRA": "1"}}
    payload = start_payload(
        caller_kind=caller_kind,
        role="console" if caller_kind == "password" else "agent",
        run_id=None if caller_kind == "password" else "run-0b5e",
        trial_id=None if caller_kind == "password" else "trial-0b5e-1",
        process=process,
        egress_plan=plan,
    )
    start_request_sha256 = ss.canonical_sha256(payload)
    serving_key = ec_key("serving-leaf")
    leaf = build_serving_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=serving_key.public_key(),
        sandbox_id=SANDBOX_ID,
        start_request_sha256=start_request_sha256,
        now=ISSUED_AT,
        serial_number=0x5E55,
        deterministic=True,
    )
    transcript_key = ed25519_key("transcript")
    effective = ss.effective_summary(IMAGE_CONFIG, process)
    session = {
        "schema": ss.SESSION_SCHEMA,
        "sandbox_id": SANDBOX_ID,
        "run_id": payload["run_id"],
        "trial_id": payload["trial_id"],
        "role": payload["role"],
        "caller_kind": caller_kind,
        "start_request_sha256": start_request_sha256,
        "service_nonce": SERVICE_NONCE,
        "server_id": SERVER_ID,
        "measurement_name": MEASUREMENT_NAME,
        "enrollment_generation": ENROLLMENT_GENERATION,
        "release_id": RELEASE_ID,
        "provider": "gcp",
        "tee_type": "tdx",
        "image_sha256": None,
        "task_image": {
            "mirror": MIRROR_ENDPOINT,
            "repository": payload["image"]["repository"],
            "manifest_digest": MANIFEST_DIGEST,
            "platform": "linux/amd64",
            "mirror_ca_sha256": MIRROR_CA_SHA256,
            "build_record_sha256": payload["image"]["build_record_sha256"],
            "upstream_reference": payload["image"]["upstream_reference"],
        },
        "process": {"requested": ss.requested_process(process), "effective": effective},
        "runtime": {
            "runtime_policy_sha256": ss.canonical_sha256(RUNTIME_TMPFS),
            "storage_mode": "tmpfs",
            "tmpfs_bytes": 8589934592,
        },
        "posture": {
            "version": ss.POSTURE_VERSION,
            "uid_map": "0:200000:65536",
            "gid_map": "0:200000:65536",
            "capabilities": sorted(
                "CAP_" + name
                for name in (
                    "CHOWN DAC_OVERRIDE FOWNER FSETID KILL NET_BIND_SERVICE SETFCAP SETGID "
                    "SETPCAP SETUID"
                ).split()
            ),
            "no_new_privileges": True,
            "seccomp_sha256": SECCOMP_SHA256,
            "healthcheck": "disabled",
            "maintenance_access": False,
        },
        "egress": {
            "plan": plan,
            "plan_sha256": plan_module.plan_sha256(plan),
            "mechanism": ss.EGRESS_MECHANISM,
            "dns_upstreams": DNS_UPSTREAMS,
            "platform_endpoints_sha256": ss.canonical_sha256(platform_endpoints()),
            "ca_bundle_sha256": CA_BUNDLE_SHA256,
        },
        "keys": {
            "transcript_ed25519": ss.transcript_public_hex(transcript_key),
            "serving_leaf_spki_sha256": ss.spki_sha256(serving_key.public_key()),
            "client_spki_sha256": payload["client_spki_sha256"],
            "issuer_spki_sha256": ss.spki_sha256(boot_cert),
            "issuer_cert_pem": pem(boot_cert),
        },
        "agent_version": "sandbox-agent-v1",
        "sandboxd_version": "sandboxd-v1",
        "egress_service_sha256": EGRESS_SERVICE_SHA256,
        "issued_at": ss.wall_time(ISSUED_AT),
        "monotonic_anchor_ns": 1_000_000_000,
        "lifetime_max_seconds": payload["lifetime_max_seconds"],
        "bootstrap_deadline_seconds": payload["bootstrap_deadline_seconds"],
    }
    signature = ss.sign_session(session, boot_key, deterministic=True)
    return session, signature, payload, leaf, transcript_key


def runtime_v2(policy: dict) -> dict:
    """A runtime policy v1 as its v2 form: without ``shape``, schema v2. A
    non-static v1 policy stays non-static."""
    out = {key: value for key, value in policy.items() if key != "shape"}
    out["schema"] = ss.RUNTIME_SCHEMA_V2
    return out


def payload_v3(tee: str) -> dict:
    """The start payload fields a v3 member's registration fixes (its TEE's release)."""
    return {
        "release_id": RELEASE_IDS_V3[tee],
        "measurement_name": MEASUREMENT_NAMES_V3[tee],
    }


def open_data_v3(tee: str) -> dict:
    return {
        "isolation": json.loads(json.dumps(ISOLATION_V3[tee])),
        "state": "bootstrap",
    }


def session_v3(session: dict, *, runtime: dict, tee: str = "tdx") -> dict:
    """The (unsigned) v3 form of a v1 or v2 session dict: ``image_sha256``
    dropped; ``tee_type``, ``platform``, release and measurement name of ``tee``; ``runtime`` and
    ``resources`` from the runtime policy v2 ``runtime`` as given (static or not); the
    runner-only keys null where the session has none; the egress policy digest recomputed.
    """
    mode = runtime["storage"]["mode"]
    out = {key: value for key, value in session.items() if key != "image_sha256"}
    out.update(
        schema=ss.SESSION_SCHEMA_V3,
        tee_type=tee,
        platform=dict(PLATFORMS_V3[tee]),
        runtime={
            "runtime_policy_sha256": ss.canonical_sha256(runtime),
            "storage_mode": mode,
            "tmpfs_bytes": runtime["storage"]["tmpfs_bytes"],
        },
        resources=ss.resources_from_policy(
            runtime,
            scratch_total_bytes=SCRATCH_TOTAL_BYTES if mode == "scratch" else None,
        ),
        run_spec_sha256=session.get("run_spec_sha256"),
        process={**session["process"], "argv": session["process"].get("argv")},
        egress={
            **session["egress"],
            "api_endpoint": session["egress"].get("api_endpoint"),
        },
        keys={
            **session["keys"],
            "key_release_x25519": session["keys"].get("key_release_x25519"),
        },
        **payload_v3(tee),
    )
    out["egress"]["policy_sha256"] = ss.egress_policy_sha256(out)
    return out


class Transcript:
    """A record writer for vectors (independent of sandboxd's sequencer)."""

    def __init__(self, session, transcript_key):
        self.session = session
        self.digest = ss.session_sha256(session)
        self.key = transcript_key
        self.entries: list = []
        self.prev = ss.ZERO_SHA256
        self.phase, self.revision, self.started = "bootstrap", 0, False
        self.unknown = 0
        # A v3 session's chain is record v3 with v3's ``open``.
        self.v3 = session["schema"] == ss.SESSION_SCHEMA_V3

    def add(
        self,
        op,
        stage,
        data,
        *,
        request_id=None,
        caller_kind=None,
        observer=None,
        **over,
    ):
        seq = over.pop("seq", len(self.entries))
        record = {
            "schema": ss.RECORD_SCHEMA_V3 if self.v3 else ss.RECORD_SCHEMA,
            "sandbox_id": self.session["sandbox_id"],
            "session_sha256": self.digest,
            "seq": seq,
            "prev_sha256": over.pop("prev_sha256", self.prev),
            "op": op,
            "stage": stage,
            "request_id": request_id,
            "caller_kind": caller_kind,
            "egress_phase": self.phase,
            "egress_revision": self.revision,
            "candidate_started": self.started,
            "observer": observer or ("egress" if op in ss.EGRESS_KINDS else "sandboxd"),
            "mono_start_ns": 1_000_000_000 + seq * 1_000_000,
            "mono_end_ns": 1_000_000_000 + seq * 1_000_000 + 500,
            "wall_time": ss.wall_time(ISSUED_AT + timedelta(seconds=seq)),
            "data": data,
        }
        record.update(over)
        signature = ss.sign_record(record, self.key)
        self.entries.append({"record": record, "signature": signature})
        self.prev = ss.record_link(record, signature)
        return record

    # helpers
    def open(self):
        if self.v3:
            return self.add("open", "outcome", open_data_v3(self.session["tee_type"]))
        return self.add("open", "outcome", {"state": "bootstrap"})

    def health(self, *, fenced=False, restarts=0, dot_failures=0, observer=None):
        return self.add(
            "egress_health",
            "outcome",
            {"restarts": restarts, "dot_failures": dot_failures, "fenced": fenced},
            observer=observer,
        )

    def begin(self, caller="service", *, phase="agent", status="completed"):
        rid = f"begin:{self.session['sandbox_id']}"
        self.add(
            "begin",
            "accept",
            {"if_session_sha256": self.digest},
            request_id=rid,
            caller_kind=caller,
        )
        if status == "completed":
            self.phase, self.revision = phase, self.revision + 1
            self.started = self.started or phase == "agent"
            data = {
                "status": "completed",
                "phase": phase,
                "candidate_started": phase == "agent",
                "error_code": None,
            }
        elif status == "failed":
            data = {
                "status": "failed",
                "phase": None,
                "candidate_started": False,
                "error_code": "sandbox_not_running",
            }
        else:
            self.unknown += 1
            data = {"status": "outcome_unknown"}
        return self.add("begin", "outcome", data, request_id=rid, caller_kind=caller)

    def exec_accept(self, exec_id="e1", caller="password", argv=None):
        return self.add(
            "exec",
            "accept",
            {
                "exec_id": exec_id,
                "argv": argv or ["bash", "-c", "echo hi"],
                "cwd": None,
                "user": None,
                "env_names": [],
                "env_sha256": ss.env_sha256({}),
                "timeout_seconds": 60,
            },
            request_id=f"exec:{exec_id}",
            caller_kind=caller,
        )

    def exec_outcome(self, exec_id="e1", caller="password", unknown=False):
        if unknown:
            self.unknown += 1
            data = {"status": "outcome_unknown"}
        else:
            out = b"hi\n"
            data = {
                "status": "completed",
                "exit_code": 0,
                "signal": None,
                "timed_out": False,
                "output_limit_exceeded": False,
                "stdout": {
                    "sha256": hashlib.sha256(out).hexdigest(),
                    "bytes": len(out),
                    "total_bytes": len(out),
                    "truncated": False,
                },
                "stderr": {
                    "sha256": hashlib.sha256(b"").hexdigest(),
                    "bytes": 0,
                    "total_bytes": 0,
                    "truncated": False,
                },
                "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
                "duration_ms": 12,
            }
        return self.add(
            "exec", "outcome", data, request_id=f"exec:{exec_id}", caller_kind=caller
        )

    def conn(self, conn_id, name="pypi.org", port=443, phase=None):
        return self.add(
            "egress_accept",
            "accept",
            {
                "conn_id": conn_id,
                "phase": phase or self.phase,
                "name": name,
                "port": port,
                "rule_index": 0,
                "authority": name,
                "dialled_address": "151.101.0.223",
            },
        )

    def end(self, conn_id, outcome="closed", observer=None):
        lost = outcome == "lost"
        return self.add(
            "egress_end",
            "outcome",
            {
                "conn_id": conn_id,
                "bytes_up": None if lost else 517,
                "bytes_down": None if lost else 4096,
                "outcome": outcome,
            },
            observer=observer,
        )

    def summary(
        self, phase=None, *, accepted=0, denied=None, unknown=False, observer=None
    ):
        denied = [] if denied is None else denied
        return self.add(
            "egress_summary",
            "outcome",
            {
                "phase": phase or self.phase,
                "accepted": accepted,
                "denied_total": (
                    None if unknown else sum(item["count"] for item in denied)
                ),
                "denied": None if unknown else denied,
                "udp_drops": 0,
                "icmp_drops": 0,
            },
            observer=observer,
        )

    def close_accept(
        self, *, reason="deleted", self_close=False, caller="password", rid=None
    ):
        sid = self.session["sandbox_id"]
        rid = rid or (f"self:{sid}" if self_close else f"close:{sid}")
        caller = None if self_close else caller
        return (
            self.add(
                "close",
                "accept",
                {"reason": reason},
                request_id=rid,
                caller_kind=caller,
            ),
            rid,
            caller,
        )

    def close_outcome(
        self, rid, caller, reason, *, egress_unknown=False, accepted=0, denied_total=0
    ):
        data = {
            "status": "completed",
            "records": len(self.entries),
            "head_sha256": self.prev,
            "unknown_outcomes": self.unknown,
            "work_events": {"oom_kill": 0, "pids_max": 0, "enospc": 0},
            "egress": {
                "accepted": accepted,
                "denied_total": None if egress_unknown else denied_total,
                "udp_drops": 0,
                "icmp_drops": 0,
            },
            "reason": reason,
        }
        return self.add("close", "outcome", data, request_id=rid, caller_kind=caller)

    def advance(
        self, to, caller="password", *, cuts=(), natural=(), summary=True, rid=None
    ):
        rid = rid or "key:" + hashlib.sha256(f"advance-{to}".encode()).hexdigest()
        before, old = self.started, self.phase
        self.add(
            "egress_advance",
            "accept",
            {"from": old, "to": to, "if_revision": self.revision},
            request_id=rid,
            caller_kind=caller,
        )
        listed = []
        for conn_id in natural:
            self.end(conn_id, "closed")
        for conn_id in cuts:
            record = self.end(conn_id, "cut")
            listed.append({"conn_id": conn_id, "seq": record["seq"]})
        if summary:
            self.summary(old, accepted=len(cuts) + len(natural))
        self.phase, self.revision = to, self.revision + 1
        self.started = self.started or to == "agent"
        return self.add(
            "egress_advance",
            "outcome",
            {
                "status": "completed",
                "from": old,
                "to": to,
                "revision": self.revision,
                "candidate_started_before": before,
                "candidate_started_after": self.started,
                "cut_connections": listed,
            },
            request_id=rid,
            caller_kind=caller,
        )


def _bootstrap_close(t, *, reason, self_close, caller="service"):
    _, rid, caller = t.close_accept(reason=reason, self_close=self_close, caller=caller)
    t.summary("bootstrap")
    t.health()
    t.close_outcome(rid, caller, reason)


def _running_close(
    t, *, reason="deleted", self_close=False, caller="password", accepted=0
):
    _, rid, caller = t.close_accept(reason=reason, self_close=self_close, caller=caller)
    t.summary(accepted=accepted)
    t.health()
    t.close_outcome(rid, caller, reason, accepted=accepted)


def transcripts(named: dict) -> list:
    """``named`` maps a session name to (session, signature, transcript key)."""
    vectors = []
    session = named[MAIN_SESSION][0]

    def vector(
        name,
        build,
        state,
        failure=None,
        close_reason=None,
        started=None,
        on=MAIN_SESSION,
    ):
        chosen, _signature, key = named[on]
        t = Transcript(chosen, key)
        build(t)
        item = {
            "name": name,
            "session": on,
            "records": t.entries,
            "expected": {"state": state},
        }
        if failure:
            item["expected"]["failure"] = failure
        if close_reason:
            item["expected"]["close_reason"] = close_reason
        if started is not None:
            item["expected"]["candidate_started"] = started
        vectors.append(item)

    def minimal_running(t):
        t.open()
        t.health()
        t.begin()
        t.exec_accept()
        t.exec_outcome()
        _running_close(t)

    vector("valid_minimal_running", minimal_running, "complete", None, "deleted", True)

    def delete_before_begin(t):
        t.open()
        t.health()
        _bootstrap_close(t, reason="deleted", self_close=False, caller="service")

    vector(
        "valid_delete_before_begin",
        delete_before_begin,
        "complete",
        None,
        "deleted",
        False,
    )

    def deadline(t):
        t.open()
        t.health()
        _bootstrap_close(t, reason="start_failed", self_close=True)

    vector(
        "valid_bootstrap_deadline", deadline, "complete", None, "start_failed", False
    )

    def failed_begin(t):
        t.open()
        t.health()
        t.begin(status="failed")
        _bootstrap_close(t, reason="start_failed", self_close=True)

    vector(
        "valid_failed_begin_then_self_close",
        failed_begin,
        "complete",
        None,
        "start_failed",
    )

    def sigterm_bootstrap(t):
        t.open()
        t.health()
        _bootstrap_close(t, reason="monitor_lost", self_close=True)

    vector(
        "valid_sigterm_in_bootstrap",
        sigterm_bootstrap,
        "complete",
        None,
        "monitor_lost",
    )

    def sigterm_during_begin(t):
        t.open()
        t.health()
        t.begin(status="outcome_unknown")
        _bootstrap_close(t, reason="monitor_lost", self_close=True)

    vector(
        "valid_sigterm_during_begin",
        sigterm_during_begin,
        "complete",
        None,
        "monitor_lost",
    )

    def exec_settled_after_close_accept(t):
        t.open()
        t.health()
        t.begin()
        t.exec_accept()
        _, rid, caller = t.close_accept()
        t.exec_outcome(unknown=True)
        t.summary()
        t.health()
        t.close_outcome(rid, caller, "deleted")

    vector(
        "valid_running_close_settles_exec_after_close_accept",
        exec_settled_after_close_accept,
        "complete",
        None,
        "deleted",
    )

    def link_down(t):
        t.open()
        t.health()
        t.begin()
        t.conn(1)
        _, rid, caller = t.close_accept(reason="deleted")
        t.end(1, "lost", observer="sandboxd")
        t.summary(accepted=1, unknown=True, observer="sandboxd")
        t.health(fenced=True, dot_failures=None, observer="sandboxd")
        t.close_outcome(rid, caller, "deleted", egress_unknown=True, accepted=1)

    vector("valid_egress_link_down_at_close", link_down, "complete", None, "deleted")

    def lifetime(t):
        t.open()
        t.health()
        t.begin()
        _running_close(t, reason="lifetime_expired", self_close=True)

    vector("valid_lifetime_expired", lifetime, "complete", None, "lifetime_expired")

    def grading_cut(t):
        t.open()
        t.health()
        t.begin()
        t.conn(1)
        t.advance("grading", cuts=(1,))
        t.exec_accept("after")
        t.exec_outcome("after")
        _running_close(t)

    vector(
        "valid_advance_cuts_open_connection",
        grading_cut,
        "complete",
        None,
        "deleted",
        True,
    )

    def natural_close_in_window(t):
        t.open()
        t.health()
        t.begin(phase="setup")
        # The setup-phase admission names the setup plan's own rule.
        t.conn(1, name="files.pythonhosted.org")
        t.advance("agent", natural=(1,))
        _running_close(t)

    vector(
        "valid_natural_close_in_window",
        natural_close_in_window,
        "complete",
        None,
        "deleted",
        True,
        on=SETUP_SESSION,
    )

    def dns_refusals(t):
        t.open()
        t.health()
        t.begin()
        _, rid, caller = t.close_accept()
        t.summary(
            denied=[
                {
                    "reason": "not_allowed",
                    "dest": "example.com",
                    "port": None,
                    "count": 3,
                },
                {
                    "reason": "platform_endpoint",
                    "dest": "metadata.google.internal",
                    "port": None,
                    "count": 1,
                },
                {
                    "reason": "platform_endpoint",
                    "dest": "sandbox-api",
                    "port": None,
                    "count": 1,
                },
                {
                    "reason": "limit",
                    "dest": "n4097.example.org",
                    "port": None,
                    "count": 1,
                },
                {"reason": "not_allowed", "dest": "pypi.org", "port": 8080, "count": 1},
                {
                    "reason": "ip_destination",
                    "dest": "93.184.216.34",
                    "port": 443,
                    "count": 1,
                },
            ]
        )
        t.health()
        t.close_outcome(rid, caller, "deleted", denied_total=8)

    vector(
        "valid_dns_refusal_reasons_in_summary",
        dns_refusals,
        "complete",
        None,
        "deleted",
    )

    def tar_get(t):
        t.open()
        t.health()
        t.begin()
        rid = "op:" + "0b5e1a2c-3d4e-4f60-8a7b-9c0d1e2f3a4b"
        t.add(
            "tar_get",
            "accept",
            {"path": "/work", "exclude": [".git"]},
            request_id=rid,
            caller_kind="password",
        )
        archive = b"fixture gzip archive bytes"
        manifest = ss.canonical([{"path": "./a.txt", "sha256": "0" * 64, "size": 1}])
        t.add(
            "tar_get",
            "outcome",
            {
                "status": "completed",
                "path": "/work",
                "exclude": [".git"],
                "archive": {
                    "sha256": hashlib.sha256(archive).hexdigest(),
                    "bytes": len(archive),
                },
                "member_manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                "members": 1,
            },
            request_id=rid,
            caller_kind="password",
        )
        _running_close(t)

    vector(
        "valid_tar_get_archive_digest_beside_member_manifest",
        tar_get,
        "complete",
        None,
        "deleted",
    )

    def incomplete(t):
        t.open()
        t.health()
        t.begin()
        t.exec_accept()

    vector(
        "incomplete_running_without_close", incomplete, "incomplete", None, None, True
    )

    # invalid vectors
    def exec_before_begin(t):
        t.open()
        t.exec_accept()

    vector(
        "invalid_exec_before_begin_outcome",
        exec_before_begin,
        "invalid",
        "bootstrap_boundary",
    )

    def egress_before_begin(t):
        t.open()
        t.conn(1, phase="agent")

    vector(
        "invalid_egress_accept_before_begin",
        egress_before_begin,
        "invalid",
        "bootstrap_boundary",
    )

    def second_begin(t):
        t.open()
        t.begin()
        t.begin()

    vector("invalid_second_begin", second_begin, "invalid", "bootstrap_boundary")

    def op_after_failed_begin(t):
        t.open()
        t.begin(status="failed")
        t.exec_accept()

    vector(
        "invalid_operation_after_failed_begin",
        op_after_failed_begin,
        "invalid",
        "bootstrap_boundary",
    )

    def suffix_missing_close_accept(t):
        t.open()
        t.health()
        t.summary("bootstrap")
        t.health()

    vector(
        "invalid_suffix_missing_close_accept",
        suffix_missing_close_accept,
        "invalid",
        "bootstrap_boundary",
    )

    def suffix_missing_summary(t):
        t.open()
        _, rid, caller = t.close_accept(reason="deleted", caller="service")
        t.health()
        t.close_outcome(rid, caller, "deleted")

    vector(
        "invalid_suffix_missing_summary",
        suffix_missing_summary,
        "invalid",
        "close_grammar",
    )

    def start_failed_after_begin(t):
        t.open()
        t.begin()
        _running_close(t, reason="start_failed", self_close=True)

    vector(
        "invalid_close_start_failed_after_completed_begin",
        start_failed_after_begin,
        "invalid",
        "close_grammar",
    )

    def close_in_begin(t):
        t.open()
        rid = f"begin:{session['sandbox_id']}"
        t.add(
            "begin",
            "accept",
            {"if_session_sha256": t.digest},
            request_id=rid,
            caller_kind="service",
        )
        t.close_accept(reason="monitor_lost", self_close=True)

    vector(
        "invalid_close_between_begin_accept_and_outcome",
        close_in_begin,
        "invalid",
        "close_grammar",
    )

    def close_outcome_without_accept(t):
        t.open()
        t.begin()
        t.close_outcome(f"close:{session['sandbox_id']}", "password", "deleted")

    vector(
        "invalid_close_outcome_without_accept",
        close_outcome_without_accept,
        "invalid",
        "close_grammar",
    )

    def two_close_accepts(t):
        t.open()
        t.begin()
        t.close_accept()
        t.close_accept(reason="lifetime_expired", self_close=True)

    vector("invalid_two_close_accepts", two_close_accepts, "invalid", "close_grammar")

    def self_close_with_caller(t):
        t.open()
        t.begin()
        sid = session["sandbox_id"]
        t.add(
            "close",
            "accept",
            {"reason": "lifetime_expired"},
            request_id=f"self:{sid}",
            caller_kind="service",
        )

    vector(
        "invalid_self_close_with_caller_kind",
        self_close_with_caller,
        "invalid",
        "close_grammar",
    )

    def wrong_close_id(t):
        t.open()
        t.begin()
        t.close_accept(rid=f"close:{OTHER_SANDBOX_ID}")

    vector(
        "invalid_requested_close_names_another_sandbox",
        wrong_close_id,
        "invalid",
        "close_grammar",
    )

    def op_after_close_accept(t):
        t.open()
        t.begin()
        t.close_accept()
        t.exec_accept()

    vector(
        "invalid_operation_after_close_accept",
        op_after_close_accept,
        "invalid",
        "record_after_close",
    )

    def egress_after_close_accept(t):
        t.open()
        t.begin()
        t.close_accept()
        t.conn(1)

    vector(
        "invalid_egress_accept_after_close_accept",
        egress_after_close_accept,
        "invalid",
        "record_after_close",
    )

    def record_after_close(t):
        minimal_running(t)
        t.health()

    vector(
        "invalid_record_after_close_outcome",
        record_after_close,
        "invalid",
        "record_after_close",
    )

    def admission_in_window(t):
        t.open()
        t.begin()
        rid = "key:" + "a" * 64
        t.add(
            "egress_advance",
            "accept",
            {"from": "agent", "to": "grading", "if_revision": 1},
            request_id=rid,
            caller_kind="password",
        )
        t.conn(1)

    vector(
        "invalid_admission_in_advance_window",
        admission_in_window,
        "invalid",
        "transition_consistent",
    )

    def missing_cut(t):
        t.open()
        t.begin()
        t.conn(1)
        t.advance("grading", cuts=())

    vector("invalid_missing_cut", missing_cut, "invalid", "transition_consistent")

    def extra_listed(t):
        t.open()
        t.begin()
        t.conn(1)
        rid = "key:" + "b" * 64
        t.add(
            "egress_advance",
            "accept",
            {"from": "agent", "to": "grading", "if_revision": 1},
            request_id=rid,
            caller_kind="password",
        )
        cut = t.end(1, "cut")
        t.summary("agent", accepted=1)
        t.phase, t.revision = "grading", 2
        t.add(
            "egress_advance",
            "outcome",
            {
                "status": "completed",
                "from": "agent",
                "to": "grading",
                "revision": 2,
                "candidate_started_before": True,
                "candidate_started_after": True,
                "cut_connections": [
                    {"conn_id": 1, "seq": cut["seq"]},
                    {"conn_id": 9, "seq": cut["seq"]},
                ],
            },
            request_id=rid,
            caller_kind="password",
        )

    vector(
        "invalid_extra_connection_listed",
        extra_listed,
        "invalid",
        "transition_consistent",
    )

    def cut_after_outcome(t):
        t.open()
        t.begin()
        t.conn(1)
        t.conn(2)
        rid = "key:" + "c" * 64
        t.add(
            "egress_advance",
            "accept",
            {"from": "agent", "to": "grading", "if_revision": 1},
            request_id=rid,
            caller_kind="password",
        )
        cut = t.end(1, "cut")
        t.end(2, "closed")
        t.summary("agent", accepted=2)
        t.phase, t.revision = "grading", 2
        t.add(
            "egress_advance",
            "outcome",
            {
                "status": "completed",
                "from": "agent",
                "to": "grading",
                "revision": 2,
                "candidate_started_before": True,
                "candidate_started_after": True,
                "cut_connections": [{"conn_id": 1, "seq": cut["seq"]}],
            },
            request_id=rid,
            caller_kind="password",
        )
        t.conn(3)
        t.end(3, "cut")

    vector(
        "invalid_cut_record_after_the_advance_outcome",
        cut_after_outcome,
        "invalid",
        "transition_consistent",
    )

    def broken_chain(t):
        t.open()
        t.add(
            "egress_health",
            "outcome",
            {"restarts": 0, "dot_failures": 0, "fenced": False},
            prev_sha256="1" * 64,
        )

    vector("invalid_chain_break", broken_chain, "invalid", "chain_break")

    def tampered(t):
        t.open()
        t.health()
        t.entries[-1] = {
            "record": {
                **t.entries[-1]["record"],
                "data": {"restarts": 1, "dot_failures": 0, "fenced": False},
            },
            "signature": t.entries[-1]["signature"],
        }

    vector("invalid_record_signature", tampered, "invalid", "signature")

    def fork(t):
        t.open()
        t.health()
        t.add(
            "egress_health",
            "outcome",
            {"restarts": 1, "dot_failures": 0, "fenced": True},
            seq=1,
        )

    vector("invalid_fork_two_records_one_seq", fork, "invalid", "fork")

    def unpaired_accept(t):
        t.open()
        t.begin()
        t.exec_accept()
        _running_close(t)

    vector(
        "invalid_unpaired_accept_at_close",
        unpaired_accept,
        "invalid",
        "unpaired_accept",
    )

    def wrong_caller(t):
        t.open()
        t.begin()
        t.exec_accept(caller="runner")

    vector(
        "invalid_caller_kind_conflicts_with_owner",
        wrong_caller,
        "invalid",
        "caller_kind",
    )

    def service_exec(t):
        t.open()
        t.begin()
        t.exec_accept(caller="service")

    vector("invalid_service_caller_on_exec", service_exec, "invalid", "caller_kind")

    def begin_unsettled(t):
        t.open()
        rid = f"begin:{session['sandbox_id']}"
        t.add(
            "begin",
            "accept",
            {"if_session_sha256": t.digest},
            request_id=rid,
            caller_kind="service",
        )

    vector("incomplete_begin_accept_unsettled", begin_unsettled, "incomplete")
    return vectors


MAIN_SESSION = "rsa_boot_key"
SETUP_SESSION = "rsa_boot_key_setup_plan"


def graded_plan() -> dict:
    return {
        **agent_plan(),
        "grading": {"allow": [{"host": "pypi.org", "ports": [443]}]},
    }


def setup_plan() -> dict:
    return {**agent_plan(), "setup": {"allow": [{"host": "files.pythonhosted.org"}]}}


def build_session() -> dict:
    rsa_boot = rsa_key("boot-rsa")
    ec_boot = ec_key("boot-ec")
    rsa_cert = boot_certificate(rsa_boot, "boot-rsa")
    ec_cert = boot_certificate(ec_boot, "boot-ec")
    sessions = []
    named = {}
    for name, key, cert, scheme, plan in (
        (MAIN_SESSION, rsa_boot, rsa_cert, "rsassa-pkcs1v15-sha256", graded_plan()),
        ("ec_boot_key", ec_boot, ec_cert, "ecdsa-p256-sha256", graded_plan()),
        (SETUP_SESSION, rsa_boot, rsa_cert, "rsassa-pkcs1v15-sha256", setup_plan()),
    ):
        session, signature, payload, leaf, transcript_key = make_session(
            key, cert, plan=plan
        )
        nonce = ss.quote_nonce(session, signature)
        sessions.append(
            {
                "name": name,
                "scheme": scheme,
                "session": session,
                "signature": signature,
                "session_sha256": ss.session_sha256(session),
                "start_payload": payload,
                # SL-09's ``n``: a nonce, not a report_data slot (the slot is derived
                # by report_data_tags, so no fixture here embeds it).
                "n_hex": nonce,
                "serving_cert_pem": pem(leaf),
                "image_config": IMAGE_CONFIG,
            }
        )
        named[name] = (session, signature, transcript_key)
    session, signature, transcript_key = named[MAIN_SESSION]
    tampered = json.loads(json.dumps(session))
    tampered["runtime"]["storage_mode"] = "scratch"
    tampered["runtime"]["tmpfs_bytes"] = 0
    invalid_sessions = [
        {
            "name": "signature_over_another_session",
            "session": tampered,
            "signature": signature,
            "failure": "signature",
        },
        {
            "name": "signature_not_base64",
            "session": session,
            "signature": "!!",
            "failure": "signature",
        },
        {
            "name": "extra_field",
            "session": {**session, "model_key": "x"},
            "signature": signature,
            "failure": "schema",
        },
        {
            "name": "image_sha256_not_null",
            "session": {**session, "image_sha256": "0" * 64},
            "signature": signature,
            "failure": "schema",
        },
    ]
    exec_vectors = [
        {
            "name": "all_omitted",
            "request": {
                "argv": ["bash", "-c", "printf 'a\\nb'"],
                "timeout_seconds": 30,
                "exec_id": "x1",
            },
            "accept_data": {
                "exec_id": "x1",
                "argv": ["bash", "-c", "printf 'a\\nb'"],
                "cwd": None,
                "user": None,
                "env_names": [],
                "env_sha256": ss.env_sha256({}),
                "timeout_seconds": 30,
            },
        },
        {
            "name": "all_set",
            "request": {
                "argv": ["python3", "-c", "print(1)"],
                "cwd": "/work",
                "user": "1000",
                "env": {"B": "2", "A": "1"},
                "timeout_seconds": 600,
                "exec_id": "x2",
            },
            "accept_data": {
                "exec_id": "x2",
                "argv": ["python3", "-c", "print(1)"],
                "cwd": "/work",
                "user": "1000",
                "env_names": ["A", "B"],
                "env_sha256": ss.env_sha256({"A": "1", "B": "2"}),
                "timeout_seconds": 600,
            },
        },
    ]
    leaf_payload = sessions[0]["start_payload"]
    return {
        "schema": "chutes.sandbox-session-vectors.v1",
        "generator": GENERATOR,
        "constants": {
            "session_schema": ss.SESSION_SCHEMA,
            "record_schema": ss.RECORD_SCHEMA,
            "session_signature_domain_hex": ss.SESSION_SIGNATURE_DOMAIN.hex(),
            "record_signature_domain_hex": ss.RECORD_SIGNATURE_DOMAIN.hex(),
            "quote_nonce_tag_hex": ss.QUOTE_NONCE_TAG.hex(),
            "public_quote_tag_hex": ss.PUBLIC_QUOTE_TAG.hex(),
            "serving_leaf_oid": ss.SANDBOX_SERVING_LEAF_OID,
            "podman_env_additions": list(ss.PODMAN_ENV_ADDITIONS),
            "echoed_fields": list(ss.ECHOED_FIELDS),
            "cross_checked_fields": list(ss.CROSS_CHECKED_FIELDS),
            "read_back_fields": list(ss.READ_BACK_FIELDS),
            "generated_fields": list(ss.GENERATED_FIELDS),
        },
        "serving_leaf_check": {
            "now": ss.wall_time(ISSUED_AT),
            "sandbox_id": SANDBOX_ID,
            "start_request_sha256": ss.canonical_sha256(leaf_payload),
        },
        "sessions": sessions,
        "invalid_sessions": invalid_sessions,
        "exec_accept_as_sent": exec_vectors,
        "transcripts": transcripts(named),
    }


# --- egress plan vectors ---------------------------------------------------------------------


def build_egress_plan() -> dict:
    platform = platform_endpoints()
    schema = plan_module.PLAN_SCHEMA

    def plan(agent, setup=None, grading=None):
        return {
            "schema": schema,
            "setup": None if setup is None else {"allow": setup},
            "agent": {"allow": agent},
            "grading": None if grading is None else {"allow": grading},
        }

    pypi = {"host": "pypi.org", "ports": [443]}
    star = {"host": "*", "ports": [80, 443]}
    valid_cases = [
        ("none_shorthand", plan_module.expand_shorthand("none")),
        ("agent_one_host", plan([pypi])),
        ("ports_omitted_default_443", plan([{"host": "pypi.org"}])),
        ("setup_then_agent", plan([pypi], setup=[{"host": "files.pythonhosted.org"}])),
        ("public_star", plan([star])),
        (
            "grading_equals_agent_harbor_shared",
            plan(
                [pypi, {"host": "*.github.com"}],
                grading=[pypi, {"host": "*.github.com"}],
            ),
        ),
        ("grading_empty_patch_transfer", plan([pypi], grading=[])),
        (
            "star_agent_contains_any_grading",
            plan([star], grading=[{"host": "example.org", "ports": [443]}]),
        ),
        (
            "wildcard_grading_under_agent_wildcard",
            plan(
                [{"host": "*.githubusercontent.com"}],
                grading=[{"host": "*.raw.githubusercontent.com"}],
            ),
        ),
        (
            "wildcard_covering_a_platform_name_is_allowed",
            plan([{"host": "*.sslip.io"}]),
        ),
        ("sixty_four_rules", plan([{"host": f"h{i}.example.org"} for i in range(64)])),
    ]
    valid = []
    for name, value in valid_cases:
        plan_module.validate_plan(value, platform)
        valid.append(
            {
                "name": name,
                "plan": value,
                "plan_sha256": plan_module.plan_sha256(value),
                "public_egress": plan_module.plan_is_public(value),
                "first_phase": plan_module.first_phase(value),
            }
        )

    def rule(host, ports=None):
        value = {"host": host}
        if ports is not None:
            value["ports"] = ports
        return value

    invalid_cases = [
        ("ip_literal", plan([rule(NEUTRAL_ADDRESS)])),
        ("public_ip_literal", plan([rule("93.184.216.34")])),
        ("cidr", plan([rule("10.0.0.0/8")])),
        ("url", plan([rule("https://pypi.org")])),
        ("uppercase", plan([rule("PyPI.org")])),
        ("single_label", plan([rule("localhost")])),
        ("wildcard_suffix_one_label", plan([rule("*.com")])),
        ("wildcard_not_leading", plan([rule("foo.*.org")])),
        ("wildcard_glued", plan([rule("*pypi.org")])),
        ("trailing_dot", plan([rule("pypi.org.")])),
        ("label_too_long", plan([rule("a" * 64 + ".org")])),
        (
            "mirror_fqdn_platform",
            plan([rule(INTERNAL_FQDN)]),
        ),
        ("metadata_platform", plan([rule("metadata.google.internal")])),
        ("origin_platform", plan([rule("93-184-216-34.sslip.example")])),
        ("wildcard_under_platform", plan([rule("*.google.internal")])),
        ("port_zero", plan([rule("pypi.org", [0])])),
        ("port_too_high", plan([rule("pypi.org", [65536])])),
        ("ports_empty", plan([rule("pypi.org", [])])),
        ("ports_seventeen", plan([rule("pypi.org", list(range(1, 18)))])),
        ("ports_duplicate", plan([rule("pypi.org", [443, 443])])),
        ("ports_string", plan([rule("pypi.org", "443")])),
        ("port_boolean", plan([rule("pypi.org", [True])])),
        ("sixty_five_rules", plan([rule(f"h{i}.example.org") for i in range(65)])),
        ("host_listed_twice", plan([rule("pypi.org"), rule("pypi.org", [80])])),
        ("unknown_rule_key", plan([{"host": "pypi.org", "comment": "x"}])),
        ("unknown_phase_key", {**plan([pypi]), "agent": {"allow": [pypi], "deny": []}}),
        ("unknown_top_level_key", {**plan([pypi]), "public": True}),
        (
            "set_hosts_refused",
            {**plan([pypi]), "grading": {"allow": [pypi], "set_hosts": [pypi]}},
        ),
        ("missing_agent", {"schema": schema, "setup": None, "grading": None}),
        ("wrong_schema", {**plan([pypi]), "schema": "chutes.sandbox-egress-plan.v0"}),
        ("grading_wider_than_agent", plan([pypi], grading=[pypi, rule("github.com")])),
        ("grading_star_under_named_agent", plan([pypi], grading=[rule("*")])),
        ("grading_port_outside_agent", plan([pypi], grading=[rule("pypi.org", [80])])),
        (
            "grading_apex_under_agent_wildcard",
            plan([rule("*.github.com")], grading=[rule("github.com")]),
        ),
    ]
    invalid = []
    for name, value in invalid_cases:
        try:
            plan_module.validate_plan(value, platform)
        except plan_module.EgressPlanError as exc:
            invalid.append(
                {"name": name, "plan": value, "reason": exc.reason, "path": exc.path}
            )
        else:  # pragma: no cover - generator self-check
            raise AssertionError(f"{name} was accepted")
    containment_cases = [
        (
            "same_host_subset_ports",
            [rule("pypi.org", [443])],
            [rule("pypi.org", [80, 443])],
        ),
        (
            "same_host_wider_ports",
            [rule("pypi.org", [80, 443])],
            [rule("pypi.org", [443])],
        ),
        ("default_ports_both_sides", [rule("pypi.org")], [rule("pypi.org")]),
        ("name_under_wildcard", [rule("api.github.com")], [rule("*.github.com")]),
        ("apex_not_under_wildcard", [rule("github.com")], [rule("*.github.com")]),
        ("wildcard_under_wildcard", [rule("*.a.github.com")], [rule("*.github.com")]),
        (
            "wildcard_under_same_wildcard",
            [rule("*.github.com")],
            [rule("*.github.com")],
        ),
        ("wildcard_not_under_name", [rule("*.github.com")], [rule("github.com")]),
        (
            "anything_under_star",
            [rule("pypi.org"), rule("*.x.org")],
            [rule("*", [80, 443])],
        ),
        ("star_not_under_named", [rule("*")], [rule("pypi.org")]),
        ("star_under_star", [rule("*", [443])], [rule("*", [80, 443])]),
        ("empty_inner", [], [rule("pypi.org")]),
        (
            "second_rule_uncontained",
            [rule("pypi.org"), rule("evil.org")],
            [rule("pypi.org")],
        ),
    ]
    containment = [
        {
            "name": name,
            "inner": inner,
            "outer": outer,
            "within": plan_module.rules_within(inner, outer),
            "first_uncontained": plan_module.first_uncontained(inner, outer),
        }
        for name, inner, outer in containment_cases
    ]
    named = plan(
        [pypi, rule("*.example.com", [443, 8443])],
        setup=[rule("files.pythonhosted.org")],
    )
    public = plan([star])
    dns_cases = [
        ("named_allowed", named, "agent", "pypi.org"),
        ("named_case_and_trailing_dot", named, "agent", "PyPI.org."),
        ("named_not_listed", named, "agent", "example.org"),
        ("wildcard_subdomain", named, "agent", "a.example.com"),
        ("wildcard_apex_not_matched", named, "agent", "example.com"),
        ("setup_only_name_in_agent", named, "agent", "files.pythonhosted.org"),
        ("setup_name_in_setup", named, "setup", "files.pythonhosted.org"),
        ("bootstrap_refuses_all", named, "bootstrap", "pypi.org"),
        ("closed_refuses_all", named, "closed", "pypi.org"),
        ("star_any_name", public, "agent", "random-host.example.net"),
        ("star_metadata_platform", public, "agent", "metadata.google.internal"),
        ("star_single_label_platform", public, "agent", "sandbox-api"),
        (
            "star_mirror_fqdn_platform",
            public,
            "agent",
            INTERNAL_FQDN,
        ),
        ("star_origin_platform", public, "agent", "93-184-216-34.sslip.example"),
        ("star_ip_literal_not_a_name", public, "agent", NEUTRAL_ADDRESS),
        ("star_single_label_name", public, "agent", "localhost"),
        ("named_platform_first", named, "agent", "metadata.google.internal"),
        ("underscore_label", public, "agent", "_dmarc.example.com"),
    ]
    dns = [
        {
            "name": name,
            "plan": value,
            "phase": phase,
            "query": query,
            "decision": plan_module.dns_decision(value, phase, query, platform),
        }
        for name, value, phase, query in dns_cases
    ]
    match_cases = [
        ("listed_port", named, "agent", "pypi.org", 443),
        ("unlisted_port", named, "agent", "pypi.org", 80),
        ("wildcard_second_port", named, "agent", "x.example.com", 8443),
        ("star_port_80", public, "agent", "random.example.net", 80),
        ("star_port_22", public, "agent", "random.example.net", 22),
        ("star_platform", public, "agent", "metadata.google.internal", 80),
        ("default_ports", plan([rule("pypi.org")]), "agent", "pypi.org", 443),
    ]
    matches = []
    for name, value, phase, host, port in match_cases:
        index, reason = plan_module.match(value, phase, host, port, platform)
        matches.append(
            {
                "name": name,
                "plan": value,
                "phase": phase,
                "name_queried": host,
                "port": port,
                "rule_index": index,
                "reason": reason,
            }
        )
    with_grading = plan([pypi], setup=[pypi], grading=[pypi])
    transitions = [
        {
            "from": current,
            "to": target,
            "plan": with_grading,
            "allowed": plan_module.allowed_advance(with_grading, current, target),
        }
        for current, target in (
            ("setup", "agent"),
            ("agent", "grading"),
            ("setup", "grading"),
            ("agent", "setup"),
            ("grading", "agent"),
            ("setup", "closed"),
            ("agent", "closed"),
            ("grading", "closed"),
            ("bootstrap", "agent"),
            ("closed", "agent"),
        )
    ] + [
        {
            "from": "agent",
            "to": "grading",
            "plan": named,
            "allowed": plan_module.allowed_advance(named, "agent", "grading"),
        }
    ]
    addresses = [
        {"address": address, "public": plan_module.address_is_public(address, platform)}
        for address in (
            "151.101.0.223",
            "8.8.8.8",
            "10.16.0.10",
            "93.184.216.34",
            "169.254.169.254",
            "198.18.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "192.168.1.1",
            "224.0.0.1",
            "0.0.0.0",
        )
    ]
    return {
        "schema": "chutes.sandbox-egress-plan-vectors.v1",
        "generator": GENERATOR,
        "plan_schema": schema,
        "platform_endpoints": platform,
        "platform_endpoints_sha256": ss.canonical_sha256(platform),
        "refusal_reasons": list(plan_module.REFUSAL_REASONS),
        "denial_reasons": list(plan_module.DENIAL_REASONS),
        "dns_reason_order": ["platform_endpoint", "not_allowed", "limit"],
        "synthetic_range": "198.18.0.0/15",
        "name_table_bound": 4096,
        "shorthand_none": plan_module.expand_shorthand("none"),
        "valid": valid,
        "invalid": invalid,
        "containment": containment,
        "dns": dns,
        "match": matches,
        "transitions": transitions,
        "addresses": addresses,
    }


# --- podman create argv ----------------------------------------------------------------

MASKS_PLACEHOLDER = "@WORKLOAD_MASKS@"


def storage_flags(sandbox_id: str, mode: str) -> list:
    if mode == "tmpfs":
        base = f"/run/chutes-sandbox/{sandbox_id}/storage"
        return [
            f"--root={base}/root",
            f"--runroot={base}/runroot",
            f"--tmpdir={base}/tmp",
            "--storage-driver=overlay",
            "--cgroup-manager=cgroupfs",
        ]
    return [
        f"--root=/var/lib/containers/sbx/{sandbox_id}",
        f"--runroot=/run/chutes-sandbox/{sandbox_id}/runroot",
        f"--tmpdir=/run/chutes-sandbox/{sandbox_id}/tmp",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
    ]


def create_argv(sandbox_id: str, mode: str, process: dict) -> list:
    reference = f"{MIRROR_ENDPOINT}/sandbox/library/python@{MANIFEST_DIGEST}"
    argv = ["/usr/bin/podman", *storage_flags(sandbox_id, mode), "create"]
    argv += [
        f"--name=sbx-{sandbox_id}",
        "--hostname=sandbox",
        f"--cgroup-parent=/chutes-sandboxes/{sandbox_id}",
        "--cgroupns=private",
        "--restart=no",
        "--pull=never",
        "--uidmap=0:200000:65536",
        "--gidmap=0:200000:65536",
        "--cap-drop=ALL",
        "--cap-add=CHOWN,DAC_OVERRIDE,FOWNER,FSETID,KILL,NET_BIND_SERVICE,SETFCAP,SETGID,"
        "SETPCAP,SETUID",
        "--security-opt=no-new-privileges",
        "--security-opt=seccomp=/etc/chutes-agent/workload-seccomp.json",
        MASKS_PLACEHOLDER,
        f"--network=ns:/run/netns/sbx-{sandbox_id}",
        "--dns=none",
        "--no-hosts",
        "--mount=type=bind,source=/etc/chutes-sandbox/resolv.conf,destination=/etc/resolv.conf,"
        "ro=true",
        "--mount=type=bind,source=/etc/chutes-sandbox/hosts,destination=/etc/hosts,ro=true",
        # The init, Harbor's PID 1 form with the image's measured static busybox
        "--mount=type=bind,source=/etc/chutes-sandbox/bin/busybox,destination=/.chutes-init/sh,"
        "ro=true",
        "--image-volume=ignore",
        "--no-healthcheck",
        "--log-driver=none",
        "--cpus=3",
        "--cpuset-cpus=1-3",
        "--memory=10737418240",
        "--memory-swap=10737418240",
        "--pids-limit=4096",
        # RLIMIT_CORE soft 0, hard unlimited (no core file is written: the TD's
        # core_pattern pipes to /bin/false)
        "--ulimit=core=0:-1",
        # A Docker-like OOM victim: the container at oom_score_adj 0, below
        # sandboxd's podman helpers and conmon at -1000
        "--oom-score-adj=0",
    ]
    if process["user"] is not None:
        argv.append(f"--user={process['user']}")
    if process["workdir"] is not None:
        argv.append(f"--workdir={process['workdir']}")
    for name in sorted(process["env"]):
        argv.append(f"--env={name}={process['env'][name]}")
    # The shell as PID 1 runs the idle sleep as its child and waits for it (it
    # reaps re-parented processes and ignores the signals sent to PID 1, as Harbor's sh -c)
    argv += [
        "--entrypoint=/.chutes-init/sh",
        reference,
        "-c",
        "sleep infinity; exit $?",
    ]
    return argv


def build_podman_create() -> dict:
    processes = {
        "image_defaults": {"user": None, "workdir": None, "env": {}},
        "overrides": {
            "user": "1000:1000",
            "workdir": "/work",
            "env": {"PYTHONUNBUFFERED": "1", "LANG": "C.UTF-8"},
        },
    }
    cases = []
    for mode in ("tmpfs", "scratch"):
        for name, process in processes.items():
            cases.append(
                {
                    "name": f"{mode}_{name}",
                    "storage_mode": mode,
                    "process": process,
                    "storage_flags": storage_flags(SANDBOX_ID, mode),
                    "argv": create_argv(SANDBOX_ID, mode, process),
                }
            )
    return {
        "schema": "chutes.sandbox-podman-create-vectors.v1",
        "generator": GENERATOR,
        "sandbox_id": SANDBOX_ID,
        "image": {
            "mirror": MIRROR_ENDPOINT,
            "repository": "sandbox/library/python",
            "manifest_digest": MANIFEST_DIGEST,
        },
        "memory_bytes": RUNTIME_TMPFS["app"]["memory_bytes"],
        "workload_masks_placeholder": MASKS_PLACEHOLDER,
        "workload_masks_source": "chutes_agent.workload_masks.workload_mask_args('cpu')",
        "bind_source_prefix": "/etc/chutes-sandbox/",
        "forbidden_flags": [
            "--privileged",
            "--pid=host",
            "--network=host",
            "--net=host",
            "--userns=host",
            "--env-file",
            "--tls-verify=false",
            "--cert-dir",
            "--creds",
            "--authfile",
            "--volume",
            "-v",
            "--secret",
            "--device",
            "--ipc=host",
            "--uts=host",
            "--cgroupns=host",
        ],
        "cases": cases,
        "gvisor_slot": build_gvisor_slot_create(),
    }


GVISOR_MASKS_PLACEHOLDER = "@WORKLOAD_MASKS_TMPFS@"
SLOT_TMP_PLACEHOLDER = "@SLOT_TMP@"


def build_gvisor_slot_create() -> dict:
    """A gVisor slot's create against the runc create of the same slot (a small slot, index 3, CPU
    2): podman's global runtime flags on every call of the slot, and the create arguments only the
    runc create has and only the gVisor create has; every other argument is the same. Placeholders:
    the runc masks (``workload_mask_args('cpu')``), the tmpfs masks (``workload_mask_args('cpu',
    form='tmpfs')``: each existing ``/sys`` mask directory, as a read-only tmpfs) and the slot's
    disk-backed ``/tmp`` (``storage.slot_tmp_dir``: ``workload-tmp`` in the slot's store).
    """
    return {
        "slot": {"index": 3, "slot_class": "small", "cpus": "2"},
        "workload_masks_placeholder": MASKS_PLACEHOLDER,
        "tmpfs_masks_placeholder": GVISOR_MASKS_PLACEHOLDER,
        "tmpfs_masks_source": (
            "chutes_agent.workload_masks.workload_mask_args('cpu', form='tmpfs')"
        ),
        "slot_tmp_placeholder": SLOT_TMP_PLACEHOLDER,
        "slot_tmp_source": "chutes_sandbox.storage.slot_tmp_dir(host, sandbox_id)",
        "podman_global_flags": [
            "--runtime=runsc",
            "--runtime-flag=platform=systrap",
            "--runtime-flag=network=host",
            "--runtime-flag=oci-seccomp",
            "--runtime-flag=overlay2=none",
        ],
        "runc_only": [
            "--security-opt=seccomp=/etc/chutes-agent/workload-seccomp.json",
            MASKS_PLACEHOLDER,
            "--pids-limit=1024",
            # The init's command (its bind and entrypoint are both's)
            "sleep infinity; exit $?",
        ],
        "gvisor_only": [
            "--security-opt=seccomp=/etc/chutes-sandbox/workload-seccomp-gvisor.json",
            GVISOR_MASKS_PLACEHOLDER,
            # the helper's directory (the destination is the mount point)
            "--mount=type=bind,source=/etc/chutes-sandbox/bin,"
            "destination=/.chutes-sandbox,ro=true",
            f"--mount=type=bind,source={SLOT_TMP_PLACEHOLDER},destination=/tmp",
            # 64 plus 3 per allowed process (the small class's 1,024)
            "--pids-limit=3136",
            # gVisor's init command (the same init; it handles every signal whose default
            # action ends or stops a process itself)
            "trap : HUP INT QUIT ILL TRAP ABRT BUS FPE USR1 SEGV USR2 PIPE ALRM TERM STKFLT TSTP TTIN TTOU"
            " XCPU XFSZ VTALRM PROF IO PWR SYS"
            + "".join(f" {number}" for number in range(34, 65))
            + "; sleep infinity; exit $?",
        ],
    }


# --- pin set v2  --------------------------------------------------------


def _canonical_provenance(document: dict) -> bytes:
    """guest-image-provenance.py's canonical bytes (its loader refuses any other form)."""
    return (
        json.dumps(
            document,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )


def _sandbox_provenance(tee: str) -> dict:
    """A sandbox release provenance: the committed GCP cross-repo vector of the TEE
    (``gcp_predicted_provenance_{tdx,snp}_v1.json``) restricted to its 4-vCPU row, the sandbox's
    one shape. The SEV-SNP row's PCRs are the committed Secure-Boot-on vTPM log's (so its PCR7
    replays to the pin) and it signs the platform policy."""
    name = "tdx" if tee == "tdx" else "snp"
    document = json.loads(
        superproject_input(
            SUPERPROJECT_FIXTURES / f"gcp_predicted_provenance_{name}_v1.json"
        ).read_text()
    )
    document["measurements"] = [
        row for row in document["measurements"] if row["vcpus"] == 4
    ]
    document["required_vcpu_sizes"] = [4]
    if tee == "sev-snp":
        quoted = json.loads(superproject_input(PIN_SET_V2_VTPM_LOG / "pcr256.json").read_text())
        (row,) = document["measurements"]
        row["values"]["vtpm_pcrs"] = {
            key: quoted[key].upper() for key in ("4", "7", "8", "9")
        }
        row["values"]["snp_platform_policy"] = json.loads(
            json.dumps(PIN_SET_V2_SNP_PLATFORM_POLICY)
        )
    return document


def _pin_group(provenance: dict) -> dict:
    """The trust-file group render-tee-measurements.py writes for the provenance's one row."""
    (row,) = provenance["measurements"]
    values = row["values"]
    tee = provenance["tee_type"]
    slug = "tdx" if tee == "tdx" else "snp"
    group = {
        "version": f"{provenance['version']}-{slug}-{row['vcpus']}vcpu",
        "tee_type": tee,
        "provider": "gcp",
        "debug": False,
        "rc": False,
        "image_sha256": provenance["image"]["sha256"],
        "image_measurement_names": [row["name"]],
        "gcp_firmware": values["gcp_firmware"],
    }
    description = (
        f"{provenance['version']} CPU-TEE chute {tee} dm-verity image; GCP Model-A, "
        f"{row['vcpus']} vCPU."
    )
    hardware = {
        "name": row["name"],
        "description": description,
        "expected_gpus": [],
        "gpu_count": 0,
    }
    if tee == "tdx":
        group["gcp_rtmr0_template"] = values["gcp_rtmr0_template"]
        group["gcp_rtmr0_alternatives"] = values["gcp_rtmr0_alternatives"]
        group.update(
            mrtd=values["mrtd"],
            runtime_rtmr3=values["runtime_rtmrs"]["RTMR3"],
            rtmr1=values["runtime_rtmrs"]["RTMR1"],
            rtmr2=values["runtime_rtmrs"]["RTMR2"],
            boot_rtmr3=values["boot_rtmrs"]["RTMR3"],
        )
        hardware[
            "description"
        ] += " Placements: us-central1-a/c3-standard-4#1 on build 53c558fe06714203."
        hardware["rtmr0"] = values["runtime_rtmrs"]["RTMR0"]
    else:
        policy = values["snp_platform_policy"]
        group.update(
            processor_model=policy["processor_model"],
            policy=hex(policy["policy"]),
            min_tcb=policy["min_tcb"],
            expected_vmpl=policy["expected_vmpl"],
            vtpm_pcrs=values["vtpm_pcrs"],
            vtpm_security_flags=values["vtpm_security_flags"],
        )
        hardware["description"] += " Secure Boot on. Sampled builds: 53c558fe06714203."
        hardware["measurement"] = values["measurement"]
    group["hardware"] = [hardware]
    return group


def _snp_capture(provenance: dict) -> dict:
    """The capture fields render_pin_set reads for the Secure Boot replay (a sandbox capture of
    the SEV-SNP row on n2d-standard-4, its vTPM quote over the committed log)."""
    (row,) = provenance["measurements"]
    log = superproject_input(PIN_SET_V2_VTPM_LOG / "tpmlog.bin").read_bytes()
    quoted = json.loads(superproject_input(PIN_SET_V2_VTPM_LOG / "pcr256.json").read_text())
    measurement = json.loads(json.dumps(row))
    del measurement["values"]["snp_platform_policy"]
    return {
        "kind": "chutes.tee-capture-evidence",
        "schema_version": 1,
        "provider": "gcp",
        "tee_type": "sev-snp",
        "role": provenance["role"],
        "version": provenance["version"],
        "image_sha256": provenance["image"]["sha256"],
        "measurement": measurement,
        "capture": {
            "raw": {
                "vtpm_quote": {
                    "event_log": base64.b64encode(log).decode("ascii"),
                    "event_log_sha256": hashlib.sha256(log).hexdigest(),
                    "pcrs": {
                        str(index): quoted[str(index)].upper() for index in range(10)
                    },
                }
            }
        },
        "verification": {"gcp_instance": {"machine_type": "n2d-standard-4"}},
    }


def build_pin_set_v2() -> dict:
    """``{file name: bytes}``: the pin set v2 fixture and the inputs it is rendered from."""
    provenances = {tee: _sandbox_provenance(tee) for tee in ("tdx", "sev-snp")}
    provenance_bytes = {
        tee: _canonical_provenance(document) for tee, document in provenances.items()
    }
    pins = {
        "measurements": [_pin_group(provenances[tee]) for tee in ("tdx", "sev-snp")],
        "revoked_measurements": [],
    }
    pins_bytes = yaml.safe_dump(
        pins, allow_unicode=False, default_flow_style=False, sort_keys=False
    ).encode("ascii")
    capture = _snp_capture(provenances["sev-snp"])
    document = render_pin_set(
        yaml.safe_load(pins_bytes),
        channel=PIN_SET_V2_CHANNEL,
        trust_set_fingerprint=PIN_SET_V2_TRUST_SET_FINGERPRINT,
        releases={
            tee: {
                "release_id": PIN_SET_V2_RELEASE_IDS[tee],
                "provenance": json.loads(provenance_bytes[tee]),
                "provenance_sha256": hashlib.sha256(provenance_bytes[tee]).hexdigest(),
                "captures": [capture] if tee == "sev-snp" else [],
            }
            for tee in ("tdx", "sev-snp")
        },
    )
    return {
        f"{PIN_SET_V2}.json": dump_pin_set(document),
        f"{PIN_SET_V2}.pins.yaml": pins_bytes,
        f"{PIN_SET_V2}.provenance.tdx.json": provenance_bytes["tdx"],
        f"{PIN_SET_V2}.provenance.sev-snp.json": provenance_bytes["sev-snp"],
        f"{PIN_SET_V2}.capture.sev-snp.json": _dump(capture),
    }


def _dump(document: dict) -> bytes:
    return (
        json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode("ascii")


def build_all() -> dict:
    """``{file name: bytes}`` for every generated fixture."""
    return {
        "sandbox_start_v1.json": _dump(build_start()),
        "sandbox_session_v1.json": _dump(build_session()),
        "sandbox_egress_plan_v1.json": _dump(build_egress_plan()),
        "sandbox_podman_create_v1.json": _dump(build_podman_create()),
        **build_pin_set_v2(),
    }


def build_v2() -> dict:
    """``{relative path: bytes}`` for the hosted-run runner-TD fixtures, built by
    ``sandbox_runner_corpus.py`` beside this file (imported lazily: it imports this module).
    """
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import sandbox_runner_corpus

    return sandbox_runner_corpus.build_v2()


def build_v3() -> dict:
    """``{relative path: bytes}`` for the v3 fixtures, built by ``sandbox_v3_vectors.py`` beside
    this file (imported lazily: it imports this module).
    """
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import sandbox_v3_vectors

    return sandbox_v3_vectors.build_v3()


def build_v4() -> dict:
    """``{relative path: bytes}`` for the shared-VM fixtures, built by
    ``sandbox_v4_vectors.py`` beside this file (imported lazily: it imports this module).
    """
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import sandbox_v4_vectors

    return sandbox_v4_vectors.build_v4()


def main(argv: list[str]) -> int:
    outputs = {**build_all(), **build_v2(), **build_v3(), **build_v4()}
    if "--check" in argv:
        stale = [
            name
            for name, data in outputs.items()
            if not (HERE / name).is_file() or (HERE / name).read_bytes() != data
        ]
        for name in stale:
            print(f"stale: {name}", file=sys.stderr)
        return 1 if stale else 0
    for name, data in outputs.items():
        (HERE / name).parent.mkdir(parents=True, exist_ok=True)
        (HERE / name).write_bytes(data)
        print(f"{name} sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

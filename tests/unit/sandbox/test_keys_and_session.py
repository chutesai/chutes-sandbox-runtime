"""Keys, the serving leaf S and the session built from enforced state: session v4 for every role and
both classes of shape (v3's fields, plus the boundary), checked field for field against the v4
session vectors.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from chutes_sandbox import keys, launch
from chutes_sandbox.errors import SessionFailed
from chutes_sandbox.serving_leaf import build_serving_leaf
from chutes_sandbox.session import build_session, sign_session
from chutes_sandbox_common import sandbox_session as ss
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from .fakes import (
    FIXTURES,
    SCRATCH_TOTAL_BYTES,
    SHAPES,
    START_V3,
    boot_material,
    payload,
)

SESSION_V4 = json.loads((FIXTURES / "sandbox_session_v4.json").read_text())
SANDBOX_ID = payload()["sandbox_id"]


def _resources(request: dict) -> dict:
    mode = request["runtime"]["storage"]["mode"]
    return ss.resources_v4(
        request["runtime"],
        scratch_total_bytes=SCRATCH_TOTAL_BYTES if mode == "scratch" else None,
    )


def _installed(request: dict) -> dict:
    return {
        "task_image": {
            "mirror": request["image"]["mirror"],
            "repository": request["image"]["repository"],
            "manifest_digest": request["image"]["manifest_digest"],
            "platform": "linux/amd64",
            "mirror_ca_sha256": "c" * 64,
        },
        "effective": ss.effective_summary(
            {"config": {"User": "app", "WorkingDir": "/srv", "Env": ["A=1"]}},
            request["process"],
        ),
        "runtime_policy_sha256": ss.canonical_sha256(request["runtime"]),
        "storage_mode": request["runtime"]["storage"]["mode"],
        "tmpfs_bytes": request["runtime"]["storage"]["tmpfs_bytes"],
        "posture": {
            "version": ss.POSTURE_VERSION,
            "uid_map": "0:200000:65536",
            "gid_map": "0:200000:65536",
            "capabilities": ["CAP_CHOWN"],
            "no_new_privileges": True,
            "seccomp_sha256": "d" * 64,
            "healthcheck": "disabled",
            "maintenance_access": False,
        },
        "plan": request["egress_plan"],
        "dns_upstreams": [
            {"address": "1.1.1.1", "port": 853, "server_name": "cloudflare-dns.com"}
        ],
        "platform_endpoints_sha256": "e" * 64,
        "ca_bundle_sha256": "f" * 64,
        "egress_service_sha256": "a" * 64,
        "platform": {**SHAPES["tdx"], "mem_total_bytes": 16 * 1024**3},
        "resources": _resources(request),
        "clocksource": "tsc",
    }


def _session(kind="rsa", request=None, installed=None, boundary=None):
    boot_key, boot_cert = boot_material(kind)
    request = request or payload()
    sandbox_keys = keys.generate()
    leaf = build_serving_leaf(
        issuer_certificate=boot_cert,
        issuer_private_key=boot_key,
        leaf_public_key=sandbox_keys.serving.public_key(),
        sandbox_id=request["sandbox_id"],
        start_request_sha256=ss.canonical_sha256(request),
    )
    session = build_session(
        request,
        installed or _installed(request),
        transcript_public_hex=ss.transcript_public_hex(sandbox_keys.transcript),
        serving_leaf_spki_sha256=ss.spki_sha256(leaf),
        boot_certificate=boot_cert,
        sandboxd_version="sandboxd-v1",
        boundary=boundary,
    )
    return session, leaf, boot_key, boot_cert, sandbox_keys


@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_s_chains_to_the_boot_certificate_with_the_oid_eku_and_validity(kind):
    session, leaf, _key, boot_cert, _ = _session(kind)
    ss.verify_serving_leaf(
        leaf.public_bytes(serialization.Encoding.PEM),
        session["keys"]["issuer_cert_pem"],
        sandbox_id=SANDBOX_ID,
        start_request_sha256=session["start_request_sha256"],
    )
    usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usage) == [ExtendedKeyUsageOID.SERVER_AUTH]
    assert (
        leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    )
    claims = leaf.extensions.get_extension_for_oid(
        x509.ObjectIdentifier(ss.SANDBOX_SERVING_LEAF_OID)
    ).value.value
    assert json.loads(claims) == {
        "sandbox_id": SANDBOX_ID,
        "start_request_sha256": session["start_request_sha256"],
        "issuer_spki_sha256": ss.spki_sha256(boot_cert),
    }
    with pytest.raises(x509.ExtensionNotFound):
        leaf.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.59999.1.1")
        )
    assert leaf.not_valid_after_utc == boot_cert.not_valid_after_utc
    assert leaf.not_valid_before_utc >= boot_cert.not_valid_before_utc


def test_s_is_refused_outside_the_boot_validity():
    boot_key, boot_cert = boot_material("rsa")
    with pytest.raises(ss.SessionError):
        build_serving_leaf(
            issuer_certificate=boot_cert,
            issuer_private_key=boot_key,
            leaf_public_key=keys.generate().serving.public_key(),
            sandbox_id=SANDBOX_ID,
            start_request_sha256="0" * 64,
            now=datetime.now(timezone.utc) + timedelta(days=400),
        )


@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_rsa_and_ec_signature_schemes(kind):
    session, _leaf, boot_key, boot_cert, _ = _session(kind)
    signature = sign_session(session, boot_key)
    pem = boot_cert.public_bytes(serialization.Encoding.PEM)
    assert ss.verify_session_signature(session, signature, pem)
    assert session["schema"] == ss.SESSION_SCHEMA_V4
    assert session["boundary"] == ss.ISOLATED_BOUNDARY
    assert ss.check_bundle_v4(session, signature, [])["state"] == "incomplete"


def test_read_back_fields_come_from_installed_state_only():
    request = payload()
    installed = _installed(request)
    session, *_ = _session(installed=installed)
    assert session["process"]["effective"] == installed["effective"]
    assert session["posture"] == installed["posture"]
    assert (
        session["task_image"]["mirror_ca_sha256"]
        == installed["task_image"]["mirror_ca_sha256"]
    )
    assert session["egress"]["dns_upstreams"] == installed["dns_upstreams"]
    assert session["resources"] == installed["resources"]
    assert session["platform"] == {
        "clocksource": "tsc",
        "machine_type": "c3-standard-4",
        "mem_total_bytes": 16 * 1024**3,
        "tsc_protection": "tdx-module",
        "vcpus": 4,
    }
    for missing in (
        "posture",
        "effective",
        "task_image",
        "plan",
        "egress_service_sha256",
        "platform",
        "resources",
        "clocksource",
    ):
        partial = dict(installed)
        del partial[missing]
        with pytest.raises(SessionFailed):
            _session(installed=partial)


@pytest.mark.parametrize(
    "change",
    [
        ("task_image", "manifest_digest", "sha256:" + "1" * 64),
        ("task_image", "repository", "sandbox/other"),
        (None, "storage_mode", "scratch"),
        (None, "tmpfs_bytes", 0),
        (None, "runtime_policy_sha256", "0" * 64),
        (
            None,
            "plan",
            {
                "schema": "chutes.sandbox-egress-plan.v1",
                "setup": None,
                "agent": {"allow": [{"host": "*"}]},
                "grading": None,
            },
        ),
        ("posture", "maintenance_access", True),
        # The resources, the shape and the clocksource must read back as the policy, the TEE's shape
        # and 1..32 printable characters
        ("resources", "pids_max", 8192),
        (
            "resources",
            "storage",
            {
                "mode": "scratch",
                "quota_bytes": None,
                "scratch_total_bytes": 1,
                "tmpfs_bytes": 0,
            },
        ),
        # An isolated session's storage names no project quota
        (
            "resources",
            "storage",
            {
                "mode": "tmpfs",
                "quota_bytes": 2147483648,
                "scratch_total_bytes": None,
                "tmpfs_bytes": 10737418240,
            },
        ),
        ("platform", "machine_type", "n2d-standard-4"),
        ("platform", "vcpus", 8),
        ("platform", "tee_type", "sev-snp"),
        ("platform", "mem_total_bytes", 10 * 1024**3),
        (None, "clocksource", ""),
    ],
)
def test_a_read_back_that_contradicts_the_request_is_refused(change):
    request = payload()
    installed = json.loads(json.dumps(_installed(request)))
    group, key, value = change
    (installed[group] if group else installed)[key] = value
    with pytest.raises(SessionFailed):
        _session(installed=installed)


def test_the_echoed_set_equals_the_list():
    request = payload(run_id=None)
    session, *_ = _session(request=request)
    echoed = {
        "schema": ss.SESSION_SCHEMA_V4,
        "sandbox_id": request["sandbox_id"],
        "run_id": request["run_id"],
        "trial_id": request["trial_id"],
        "role": request["role"],
        "caller_kind": request["caller_kind"],
        "start_request_sha256": ss.canonical_sha256(request),
        "service_nonce": request["service_nonce"],
        "release_id": request["release_id"],
        "task_image.build_record_sha256": request["image"]["build_record_sha256"],
        "task_image.upstream_reference": request["image"]["upstream_reference"],
        "lifetime_max_seconds": request["lifetime_max_seconds"],
        "bootstrap_deadline_seconds": request["bootstrap_deadline_seconds"],
        "process.requested": ss.requested_process(request["process"]),
    }
    assert set(echoed) == set(ss.ECHOED_FIELDS)
    for path, value in echoed.items():
        target = session
        for part in path.split("."):
            target = target[part]
        assert target == value, path
    for path in ("server_id", "measurement_name", "enrollment_generation"):
        assert session[path] == request[path] == START_V3["registrations"]["tdx"][path]
    assert session["keys"]["client_spki_sha256"] == request["client_spki_sha256"]
    assert "image_sha256" not in session
    assert session["provider"] == "gcp" and session["tee_type"] == "tdx"
    assert set(session) == set(ss.SESSION_KEYS_V4)
    assert session["boundary"] == ss.ISOLATED_BOUNDARY
    # the runner-only keys are present, null, for every other role
    assert session["run_spec_sha256"] is None
    assert session["egress"]["api_endpoint"] is None
    assert session["keys"]["key_release_x25519"] is None
    assert session["process"]["argv"] is None
    assert session["egress"]["policy_sha256"] == ss.egress_policy_sha256(session)


def test_the_boot_key_is_never_staged_for_sandboxd(tmp_path):
    boot_key, boot_cert = boot_material("rsa")
    assert "server.key" not in " ".join(launch.CREDENTIALS)
    assert not any("boot" in name and "key" in name for name in launch.CREDENTIALS)
    from cryptography.hazmat.primitives import serialization

    boot_pem = boot_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    sandbox_keys = keys.generate()
    files = {name: b"x" for name in launch.CREDENTIALS}
    files["transcript.key"] = keys.private_pem(sandbox_keys.transcript)
    files["serving.key"] = keys.private_pem(sandbox_keys.serving)
    creds = tmp_path / "creds"
    launch.stage_credentials(creds, files)
    assert oct(creds.stat().st_mode & 0o777) == "0o700"
    for name in launch.CREDENTIALS:
        assert oct((creds / name).stat().st_mode & 0o777) == "0o600"
        assert (creds / name).read_bytes() != boot_pem
    launch.remove_credentials(creds)
    assert not creds.exists()


# the v4 session vectors: what the agent emits, for every role, class and TEE ---------------------


def _vector_installed(session: dict) -> dict:
    """The read-back a TD would make, taken from a v4 session vector."""
    platform = session["platform"]
    installed = {
        "task_image": {
            key: session["task_image"][key]
            for key in ("mirror", "repository", "manifest_digest", "platform")
        }
        | {"mirror_ca_sha256": session["task_image"]["mirror_ca_sha256"]},
        "effective": session["process"]["effective"],
        "runtime_policy_sha256": session["runtime"]["runtime_policy_sha256"],
        "storage_mode": session["runtime"]["storage_mode"],
        "tmpfs_bytes": session["runtime"]["tmpfs_bytes"],
        "posture": session["posture"],
        "plan": session["egress"]["plan"],
        "dns_upstreams": session["egress"]["dns_upstreams"],
        "platform_endpoints_sha256": session["egress"]["platform_endpoints_sha256"],
        "ca_bundle_sha256": session["egress"]["ca_bundle_sha256"],
        "egress_service_sha256": session["egress_service_sha256"],
        "platform": {
            "machine_type": platform["machine_type"],
            "mem_total_bytes": platform["mem_total_bytes"],
            "provider": session["provider"],
            "tee_type": session["tee_type"],
            "vcpus": platform["vcpus"],
        },
        "resources": session["resources"],
        "clocksource": platform["clocksource"],
    }
    if session["role"] == ss.RUNNER_ROLE:
        installed["api_endpoint"] = session["egress"]["api_endpoint"]
        installed["argv"] = session["process"]["argv"]
    return installed


def _vector_build(vector: dict, **overrides) -> dict:
    session = vector["session"]
    installed = overrides.pop("installed", None) or _vector_installed(session)
    arguments = dict(
        transcript_public_hex=session["keys"]["transcript_ed25519"],
        serving_leaf_spki_sha256=session["keys"]["serving_leaf_spki_sha256"],
        boot_certificate=x509.load_pem_x509_certificate(
            session["keys"]["issuer_cert_pem"].encode()
        ),
        sandboxd_version=session["sandboxd_version"],
        issued_at=session["issued_at"],
        monotonic_anchor_ns=session["monotonic_anchor_ns"],
        key_release_x25519=session["keys"]["key_release_x25519"],
        boundary=session["boundary"],
    )
    arguments.update(overrides)
    return build_session(vector["start_payload"], installed, **arguments)


@pytest.mark.parametrize(
    "vector", SESSION_V4["sessions"], ids=lambda vector: vector["name"]
)
def test_the_agent_builds_each_v4_session_vector(vector):
    """For each role, class and TEE the agent's session is the signed v4 vector, field for
    field (the agent's version label aside: the vectors carry a neutral one), from the slot
    table's boundary block, and the vector's signature verifies over it."""
    built = _vector_build(vector)
    ss.validate_session_v4(built)
    assert built["agent_version"] == "sandbox-agent-v1"
    expected = dict(vector["session"], agent_version=built["agent_version"])
    assert built == expected
    assert ss.canonical_sha256(vector["start_payload"]) == built["start_request_sha256"]
    original = dict(built, agent_version=vector["session"]["agent_version"])
    assert ss.verify_session_signature(
        original, vector["signature"], original["keys"]["issuer_cert_pem"]
    )


def test_the_v4_vectors_cover_every_role_class_and_both_tees():
    seen = {
        (v["session"]["role"], v["slot_class"], v["session"]["tee_type"])
        for v in SESSION_V4["sessions"]
    }
    isolated = {(role, None, tee) for role in ss.ROLES_V3 for tee in ss.TEE_TYPES_V3}
    shared = {
        (role, slot_class, tee)
        for role in ss.ROLES
        for slot_class in ss.SLOT_CLASSES
        for tee in ss.TEE_TYPES_V3
    }
    assert seen == isolated | shared


def test_no_isolated_session_is_signed_on_a_shared_shape():
    """A v4 session that claims ``isolated`` on ``c3-standard-8`` is refused by the session rule
    before it is signed, and so is a shared boundary on the isolated shape."""
    shared = next(
        v for v in SESSION_V4["sessions"] if v["name"] == "shared_console_small_tdx"
    )
    with pytest.raises(SessionFailed, match="class of the session's shape"):
        _vector_build(shared, boundary=ss.ISOLATED_BOUNDARY)
    isolated = next(
        v for v in SESSION_V4["sessions"] if v["name"] == "isolated_console_tdx"
    )
    with pytest.raises(SessionFailed, match="class of the session's shape"):
        _vector_build(isolated, boundary=shared["session"]["boundary"])


def test_a_runner_never_gets_a_shared_boundary():
    runner = next(
        v for v in SESSION_V4["sessions"] if v["name"] == "isolated_runner_tdx"
    )
    shared = next(
        v for v in SESSION_V4["sessions"] if v["name"] == "shared_agent_small_tdx"
    )
    with pytest.raises(SessionFailed):
        _vector_build(runner, boundary=shared["session"]["boundary"])


def test_a_runner_session_without_r_is_refused():
    vector = next(v for v in SESSION_V4["sessions"] if v["role"] == ss.RUNNER_ROLE)
    with pytest.raises(SessionFailed):
        _vector_build(vector, key_release_x25519=None)


@pytest.mark.parametrize("missing", ["api_endpoint", "argv"])
def test_a_runner_session_needs_the_endpoint_and_argv_read_back(missing):
    vector = next(v for v in SESSION_V4["sessions"] if v["role"] == ss.RUNNER_ROLE)
    installed = _vector_installed(vector["session"])
    del installed[missing]
    with pytest.raises(SessionFailed):
        _vector_build(vector, installed=installed)


def test_a_sandbox_role_session_with_r_is_refused():
    with pytest.raises(SessionFailed):
        boot_key, boot_cert = boot_material("rsa")
        build_session(
            payload(),
            _installed(payload()),
            transcript_public_hex="0" * 64,
            serving_leaf_spki_sha256="0" * 64,
            boot_certificate=boot_cert,
            sandboxd_version="sandboxd-v1",
            key_release_x25519="1" * 64,
        )


def test_a_sandbox_role_session_ignores_a_runner_read_back():
    """Even with an endpoint and argv in the read-back, a console session's runner-only keys
    are null."""
    request = payload()
    installed = dict(_installed(request))
    installed["api_endpoint"] = {"address": "198.51.100.10", "port": 9443}
    installed["argv"] = ["/usr/local/bin/chutes-runner-td"]
    session, *_ = _session(installed=installed)
    assert session["schema"] == ss.SESSION_SCHEMA_V4
    assert session["run_spec_sha256"] is None
    assert session["egress"]["api_endpoint"] is None
    assert session["keys"]["key_release_x25519"] is None
    assert session["process"]["argv"] is None


def test_the_v3_start_vectors_use_runtime_policy_v2_only():
    from chutes_sandbox.payload import RUNTIME_POLICIES

    assert RUNTIME_POLICIES == ss.RUNTIME_POLICIES_V2 == START_V3["runtime_policies"]
    assert all("shape" not in policy for policy in RUNTIME_POLICIES.values())
    assert (FIXTURES / "sandbox_session_v3.json").is_file()


def test_r_is_x25519_and_its_public_half_is_raw_hex():
    from cryptography.hazmat.primitives.asymmetric import x25519

    key = keys.generate_release()
    assert isinstance(key, x25519.X25519PrivateKey)
    public = keys.release_public_hex(key)
    assert len(public) == 64 and public == public.lower()
    assert bytes.fromhex(public) == key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    loaded = serialization.load_pem_private_key(keys.private_pem(key), password=None)
    assert keys.release_public_hex(loaded) == public


def test_the_credential_set_is_role_dependent(tmp_path):
    assert launch.credentials_for("runner") == launch.CREDENTIALS + ("release.key",)
    for role in ("console", "agent", "grader"):
        assert launch.credentials_for(role) == launch.CREDENTIALS
        assert "release.key" not in launch.credentials_for(role)
    runner_files = {name: b"x" for name in launch.RUNNER_CREDENTIALS}
    with pytest.raises(SessionFailed):
        launch.stage_credentials(tmp_path / "a", runner_files, "console")
    with pytest.raises(SessionFailed):
        launch.stage_credentials(
            tmp_path / "b", {name: b"x" for name in launch.CREDENTIALS}, "runner"
        )
    launch.stage_credentials(tmp_path / "c", runner_files, "runner")
    assert oct((tmp_path / "c" / "release.key").stat().st_mode & 0o777) == "0o600"

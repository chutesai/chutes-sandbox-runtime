"""The session document (SL-09), built from enforced state and signed by the boot key.

Every role (``console``, ``agent``, ``grader``, ``runner``) on either class of shape gets
``chutes.sandbox-session.v4``: v3's keys plus
``boundary``, validated with ``validate_session_v4`` before it is signed, so a session whose
boundary is not its shape's class (an ``isolated`` session on ``c3-standard-8``, say) is never
signed. The boundary block comes from the agent's slot table: ``ss.ISOLATED_BOUNDARY`` for an
isolated shape, and for a shared slot its member (the member id, the member session's sha256,
``ledger_head_at_start`` and ``cotenants_at_start``), its slot block and its trust domain
(``chutes_sandbox.member``). ``resources.storage.quota_bytes`` is null on an isolated shape and the
slot's project quota as read back on a shared one. Field provenance:

* echoed (as the API asserts them): ``schema``, ``sandbox_id``, ``run_id``, ``trial_id``,
  ``role``, ``caller_kind``, ``start_request_sha256`` (computed from the payload),
  ``service_nonce``, ``release_id``, ``build_record_sha256``, ``upstream_reference``, the two
  deadlines, ``process.requested`` and, for ``runner``, ``run_spec_sha256``;
* cross-checked against local records before this point: ``server_id``,
  ``measurement_name``, ``enrollment_generation`` (saved Model-A registration) and
  ``client_spki_sha256`` (the baked client certificate);
* read back from installed state only: the task image, ``process.effective``, the runtime,
  the ``resources`` the TD enforces (cgroups and mounts), the posture and the egress group;
* measured and checked against the TD: ``provider``, ``tee_type`` and the ``platform`` shape
  (the ``platform-shapes.json`` row for the guest's CPU count, against its device nodes), with
  ``mem_total_bytes`` and ``clocksource`` read back and ``tsc_protection`` the TEE's constant;
* generated or computed: the keys and versions, ``issued_at``, ``monotonic_anchor_ns`` and
  ``egress.policy_sha256`` (``ss.egress_policy_sha256``).

The TD refuses to sign a session in which a read-back field contradicts the request (another
digest, storage mode, plan or posture): ``session_failed``.

A gVisor slot gets ``chutes.sandbox-session.v5`` with
``sandbox_variant: "standard"``, ``openshell: null`` and the ``oci_runtime`` block built from the
measured runtime file (``ss.gvisor_session_block``): v4's keys and rules for a shared console
session, its posture ``sandbox-posture-gvisor-v1`` (the read-back's) and
``resources.control_reserve`` a member v2's. A runc slot keeps v4 (on a member v2 its control
reserve is member v2's, which names the member version, ``ss.session_member_version``).

The runner-only keys are present for every role: for ``runner``
``run_spec_sha256`` (echoed), ``egress.api_endpoint`` (read back from the measured
``api-endpoint.json``), ``keys.key_release_x25519`` (R, generated) and ``process.argv`` (read
back), with the empty request, the fixed effective process and ``runner-posture-v1``; for every
other role each is null.
"""

from __future__ import annotations

import json
import time
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import SANDBOX_AGENT_VERSION
from .errors import SessionFailed

READ_BACK_KEYS = (
    "task_image",
    "effective",
    "runtime_policy_sha256",
    "storage_mode",
    "tmpfs_bytes",
    "posture",
    "plan",
    "dns_upstreams",
    "platform_endpoints_sha256",
    "ca_bundle_sha256",
    "egress_service_sha256",
    "platform",
    "resources",
    "clocksource",
)
# What a runner TD's read-back adds.
RUNNER_READ_BACK_KEYS = ("api_endpoint", "argv")


def build_session(
    payload: Mapping[str, Any],
    installed: Mapping[str, Any],
    *,
    transcript_public_hex: str,
    serving_leaf_spki_sha256: str,
    boot_certificate: x509.Certificate,
    sandboxd_version: str,
    issued_at: str | None = None,
    monotonic_anchor_ns: int | None = None,
    key_release_x25519: str | None = None,
    boundary: Mapping[str, Any] | None = None,
    openshell: Mapping[str, Any] | None = None,
    oci_runtime: Mapping[str, Any] | None = None,
    relay_root: x509.Certificate | None = None,
) -> dict:
    """Assemble session v4 from the validated payload, the installed read-back and the
    ``boundary`` block (``ss.ISOLATED_BOUNDARY`` when not given). ``key_release_x25519`` (R's
    public half) is given exactly for role ``runner``, or for the OpenShell variant.

    ``openshell``: the variant's block (``chutes_sandbox.openshell.lifecycle``): the session is
    then ``chutes.sandbox-session.v5``, ``sandbox_variant: "openshell"``, its
    posture the variant's two read-backs, and ``keys.key_release_x25519`` the key the client
    seals provider credentials to (required).

    A variant run's runner (a runner payload with ``sandbox_variant``) gets
    v4's runner session as ``chutes.sandbox-session.v5`` with ``sandbox_variant: "openshell"``
    and ``openshell: null`` (``validate_session_v5``): its chain is record v5, whose runner kinds
    carry the model relay's ``relay_call``. Its ``keys`` name the relay root (``relay_root``,
    required there and only there): ``relay_root_cert_pem`` and
    ``relay_root_spki_sha256``.

    ``oci_runtime``: a gVisor slot's block (``ss.gvisor_session_block``): the session is then
    v5 with ``sandbox_variant: "standard"`` and ``openshell: null`` (the module docstring).
    """
    runner = payload["role"] == ss.RUNNER_ROLE
    variant = openshell is not None
    runner_variant = runner and "sandbox_variant" in payload
    gvisor = oci_runtime is not None
    if gvisor and (variant or runner or runner_variant):
        raise SessionFailed("a gVisor session is a shared slot's standard sandbox")
    if variant and runner:
        raise SessionFailed("a runner TD is never the OpenShell variant")
    if runner_variant and payload["sandbox_variant"] != ss.OPENSHELL_VARIANT:
        raise SessionFailed("a variant run's runner names the openshell variant")
    if (runner or variant) != (key_release_x25519 is not None):
        raise SessionFailed(
            "a key-release key belongs to role runner or the variant, and only to them"
        )
    if runner_variant != (relay_root is not None):
        raise SessionFailed(
            "a relay root belongs to a variant run's runner, and only to it"
        )
    wanted = READ_BACK_KEYS + (RUNNER_READ_BACK_KEYS if runner else ())
    missing = [key for key in wanted if key not in installed]
    if missing:
        raise SessionFailed(f"read-back state lacks {missing}")
    image = payload["image"]
    task_image = dict(installed["task_image"])
    platform = dict(installed["platform"])
    contradictions = []
    for key in ("mirror", "repository", "manifest_digest", "platform"):
        if task_image.get(key) != image[key]:
            contradictions.append(f"task_image.{key}")
    if installed["storage_mode"] != payload["runtime"]["storage"]["mode"]:
        contradictions.append("storage_mode")
    if installed["tmpfs_bytes"] != payload["runtime"]["storage"]["tmpfs_bytes"]:
        contradictions.append("tmpfs_bytes")
    if installed["runtime_policy_sha256"] != ss.canonical_sha256(payload["runtime"]):
        contradictions.append("runtime_policy_sha256")
    if installed["resources"]["storage"]["mode"] != installed["storage_mode"]:
        contradictions.append("resources.storage.mode")
    if ss.canonical(installed["plan"]) != ss.canonical(payload["egress_plan"]):
        contradictions.append("egress.plan")
    if variant and payload.get("sandbox_variant") != ss.OPENSHELL_VARIANT:
        contradictions.append("sandbox_variant")
    if installed["posture"].get("maintenance_access") is not False:
        contradictions.append("posture.maintenance_access")
    if contradictions:
        raise SessionFailed(
            "read-back contradicts the request: " + ", ".join(contradictions)
        )
    tee = platform["tee_type"]
    session = {
        "schema": ss.SESSION_SCHEMA_V4,
        "sandbox_id": payload["sandbox_id"],
        "run_id": payload["run_id"],
        "trial_id": payload["trial_id"],
        "role": payload["role"],
        "caller_kind": payload["caller_kind"],
        "start_request_sha256": ss.canonical_sha256(payload),
        "service_nonce": payload["service_nonce"],
        "server_id": payload["server_id"],
        "measurement_name": payload["measurement_name"],
        "enrollment_generation": payload["enrollment_generation"],
        "release_id": payload["release_id"],
        "provider": platform["provider"],
        "tee_type": tee,
        "platform": {
            "clocksource": installed["clocksource"],
            "machine_type": platform["machine_type"],
            "mem_total_bytes": platform["mem_total_bytes"],
            "tsc_protection": ss.TSC_PROTECTION_V3.get(tee),
            "vcpus": platform["vcpus"],
        },
        "task_image": {
            "mirror": task_image["mirror"],
            "repository": task_image["repository"],
            "manifest_digest": task_image["manifest_digest"],
            "platform": task_image["platform"],
            "mirror_ca_sha256": task_image["mirror_ca_sha256"],
            "build_record_sha256": image["build_record_sha256"],
            "upstream_reference": image["upstream_reference"],
        },
        "process": {
            "requested": ss.requested_process(payload["process"]),
            "effective": dict(installed["effective"]),
            "argv": list(installed["argv"]) if runner else None,
        },
        "runtime": {
            "runtime_policy_sha256": installed["runtime_policy_sha256"],
            "storage_mode": installed["storage_mode"],
            "tmpfs_bytes": installed["tmpfs_bytes"],
        },
        "resources": installed["resources"],
        "posture": dict(installed["posture"]),
        "egress": {
            "plan": installed["plan"],
            "plan_sha256": ss.canonical_sha256(installed["plan"]),
            "mechanism": ss.EGRESS_MECHANISM,
            "dns_upstreams": installed["dns_upstreams"],
            "platform_endpoints_sha256": installed["platform_endpoints_sha256"],
            "ca_bundle_sha256": installed["ca_bundle_sha256"],
            "api_endpoint": dict(installed["api_endpoint"]) if runner else None,
        },
        "keys": {
            "transcript_ed25519": transcript_public_hex,
            "serving_leaf_spki_sha256": serving_leaf_spki_sha256,
            "client_spki_sha256": payload["client_spki_sha256"],
            "issuer_spki_sha256": ss.spki_sha256(boot_certificate),
            "issuer_cert_pem": boot_certificate.public_bytes(
                serialization.Encoding.PEM
            ).decode("ascii"),
            "key_release_x25519": key_release_x25519,
        },
        "agent_version": SANDBOX_AGENT_VERSION,
        "sandboxd_version": sandboxd_version,
        "egress_service_sha256": installed["egress_service_sha256"],
        "issued_at": issued_at or ss.wall_time(),
        "monotonic_anchor_ns": (
            monotonic_anchor_ns
            if monotonic_anchor_ns is not None
            else time.monotonic_ns()
        ),
        "lifetime_max_seconds": payload["lifetime_max_seconds"],
        "bootstrap_deadline_seconds": payload["bootstrap_deadline_seconds"],
        "run_spec_sha256": payload["run_spec_sha256"] if runner else None,
        "boundary": json.loads(
            json.dumps(boundary if boundary is not None else ss.ISOLATED_BOUNDARY)
        ),
    }
    if runner_variant:
        # The runner session names its relay root (the session's signature by
        # the boot key is the binding).
        session["keys"]["relay_root_cert_pem"] = relay_root.public_bytes(
            serialization.Encoding.PEM
        ).decode("ascii")
        session["keys"]["relay_root_spki_sha256"] = ss.spki_sha256(relay_root)
    if variant or runner_variant:
        session["schema"] = ss.SESSION_SCHEMA_V5
        session["sandbox_variant"] = ss.OPENSHELL_VARIANT
        session["openshell"] = json.loads(json.dumps(openshell)) if variant else None
        # In v5 the variant (any role) names no OCI runtime.
        session["oci_runtime"] = None
    if gvisor:
        session["schema"] = ss.SESSION_SCHEMA_V5
        session["sandbox_variant"] = ss.STANDARD_VARIANT
        session["openshell"] = None
        session["oci_runtime"] = json.loads(json.dumps(oci_runtime))
    v5 = variant or runner_variant or gvisor
    try:
        session["egress"]["policy_sha256"] = ss.egress_policy_sha256(session)
        if v5:
            ss.validate_session_v5(session)
        else:
            ss.validate_session_v4(session)
    except ss.SessionError as exc:
        version = "v5" if v5 else "v4"
        raise SessionFailed(
            f"the session does not meet SL-09 {version}: {exc}"
        ) from exc
    return session


def sign_session(session: Mapping[str, Any], boot_key) -> str:
    """The boot key signs ``sandbox-session`` (RSASSA-PKCS1-v1_5/SHA-256, or ECDSA/SHA-256)."""
    try:
        return ss.sign_session(session, boot_key)
    except ss.SessionError as exc:
        raise SessionFailed(str(exc)) from exc

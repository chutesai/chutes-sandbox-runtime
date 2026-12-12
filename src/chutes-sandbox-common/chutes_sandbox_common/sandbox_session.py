"""SL-09: sandbox evidence formats: the session, the records, their signatures, the
quote binding, the effective process and the transcript check ``check_bundle``.

This module is the owner copy; chutes-api holds the byte copy ``api/sandbox/session.py``. It uses
the standard library plus ``cryptography`` only and runs on CPython 3.12 and 3.13. It is the one
registered applier of the ``chutes-sig-v1`` signature-domain grammar under ``src/``, with
exactly four domains:

* ``chutes-sig-v1\\0sandbox-session\\0 || canonical(session)``, signed by the TD's boot key
  (RSASSA-PKCS1-v1_5 / SHA-256 for RSA, ECDSA / SHA-256 DER for EC);
* ``chutes-sig-v1\\0sandbox-record\\0 || canonical(record)``, signed by the transcript key T
  (Ed25519);
* ``chutes-sig-v1\\0sandbox-member-session\\0 || canonical(member_session)``, a shared VM's
  member session, signed by its boot key as a session is; and
* ``chutes-sig-v1\\0sandbox-member-record\\0 || canonical(record)``, a member ledger record,
  signed by the ledger key L (Ed25519) the member session names.

Quote binding: ``n = sha256("chutes-sandbox-quote-nonce-v1\\0" || sha256(canonical(session)) ||
sha256(signature bytes))``; ``report_data = sha256(PUBLIC_QUOTE_TAG || n) || sha256(boot SPKI)``,
so ``report_data[0:32]`` is ``report_data_nonce("public-quote", n.hex())`` of
``chutes_guest_common.report_data_tags``.

Records chain as ``prev_sha256 = sha256(canonical(prev) || prev_signature_bytes)`` with 32 zero
bytes at seq 0. ``check_bundle`` returns ``complete`` (a valid, signed, gapless chain closed by
a ``close`` accept and its matching outcome, every accept paired), ``incomplete`` (valid so far,
not closed) or ``invalid`` with a named failure: ``schema``, ``signature``, ``chain_break``,
``fork``, ``unpaired_accept``, ``unpaired_outcome``, ``record_after_close``, ``caller_kind``,
``bootstrap_boundary``, ``transition_consistent`` or ``close_grammar``.

Record stages: an operation has an ``accept`` and one ``outcome`` (paired by op and
``request_id``); ``egress_accept`` is an ``accept`` paired with its ``egress_end`` outcome by
``conn_id``; ``open``, ``egress_summary`` and ``egress_health`` are single ``outcome`` records.

Session and record v3 for every role (``validate_session_v3``, ``validate_record_v3``,
``check_bundle_v3`` with the further failures ``clock`` and ``process_unsettled``, and v3 runner
chains in ``RunnerChainWalk``) come with runtime policy v2 and the run rule J12 over run spec v2 (a
run spec v1 report has no J12 row). v1 and v2 stay readable and unchanged; ``validate_any_session``
and ``check_any_bundle`` dispatch on the signed ``schema`` string.

Shared-VM mode adds session and record v4 for every role (``validate_session_v4``,
``validate_record_v4``, ``check_bundle_v4``: v3 plus a ``boundary`` block and, for a shared
container, the ``cotenancy`` event), the shapes table ``SHAPES_V4``, the slot classes (runtime
policy v3, ``RUNTIME_POLICIES_V3``), ``trust_domain_id``, the member session v1 and the member
ledger v1 (``validate_member_session_v1``, ``validate_member_record_v1``, ``check_member_ledger``),
the co-tenant set (``cotenants_of``), the trust-domain document (``check_trust_domain_document``),
run spec v3's ``boundary`` (``run_boundary_refusal``) and the run rule J14 over run spec v3 (a run
spec v1 or v2 report has no J14 row). v1, v2 and v3 stay readable and unchanged.

Attested end-to-end encrypted model calls add the ``model_call`` attestation purposes
(``ATTESTATION_PURPOSES``) with their per-purpose method, the optional ``e2ee`` fields of a
``model_call`` accept and outcome and ``run_limits.model_attestation`` (each present only with a
value, so a record without them keeps its bytes and meaning), J6's host per purpose
(``model_call_host_ok``) and the trial rule J13 over run spec v3 model runs (an oracle run's report
and a run spec v1 or v2 report have no J13 row).

The OpenShell variant adds session and record v5 for a variant sandbox (``validate_session_v5``,
``validate_record_v5``, ``check_bundle_v5``: v4 plus ``sandbox_variant``, the ``openshell``
block, both containers' read-backs and the variant's records: readiness, policy revisions,
credential releases, OCSF decisions with their audit labels, log gaps, the decision summary and
the grade handoff), the OCSF decision mapping (``openshell_decision_fields``) and the credential
release ``chutes.sandbox-credential-release.v1`` (``seal_credential_release``,
``open_credential_release``: ``seal_release``'s construction under its own schema string). A
standard sandbox keeps v4; v1-v4 stay readable and unchanged.

The later revisions of this module and its sibling ``openshell_policy`` are numbered as shared
waves, from shared wave 2 to shared wave 6 with point revisions such as 3.1; "shared wave N" here
and in the comments below names the revision that added what it introduces.

Shared wave 2 adds the hosted variant run: a v5 session with role ``runner`` (v4's runner session
plus ``sandbox_variant`` and ``openshell: null``) whose record v5 chain carries the model relay's
``relay_call`` records, ``model_call.via`` and the ``relay_request`` body
(``RUNNER_KIND_STAGES_V5``, ``runner_kind_stages`` for intake; ``relay_calls``,
``relay_call_requests``), run spec v4 in J12 and J14, J5 over a variant agent TD
(``variant_agent_plan``), J6 over the relay's bodies, and the seven OpenShell rows of
``SL02_CODES``. v2-v4 runner sessions and chains, and every v1-v3 run spec report, are unchanged.

Shared wave 3 adds, in one version step, the gVisor runtime of shared-VM sandboxes and OpenShell's
shared items: the measured runtime file ``chutes.sandbox-oci-runtime.v1``, the provenance's
``sandbox_oci_runtimes``, a pin's ``oci_runtimes`` and the claim's optional ``oci_runtime``;
session v5 amended in place (``oci_runtime`` on every v5 session; a gVisor sandbox's v5 session,
record v5 chain with the begin probe and walk ``_WalkV5Gvisor``); member session v2 and member
record v2 (every member since member v2, gVisor or runc, its runtime signed; the egress cap
``SLOT_EGRESS_BYTES_V2`` and the refitted ``SHAPES_MEMBER_V2`` rows), with ``cotenants_of`` naming
each co-tenant's runtime; ``runtime_not_offered``, ``runtime_refused`` and ``gvisor_host_pids``;
and for the OpenShell variant the close reason ``gateway_lost``, the gap rules, ``counted_only``
and the record caps, and the relay handover's form. runc sandboxes keep session v4, on a member v1
or a runc member v2 (the reserved memory a v4 session signs names which); every v1-v4 document and
member v1 ledger verifies as before.

Shared wave 4 adds the code ``transcript_full`` (409, not retryable) to ``SL02_CODES`` and
``SL02_FROM_TD``: sandboxd's refusal, before any record, of an operation the sandbox's transcript
has no room for; the close reason ``container_exited`` (``CONTAINER_EXITED``): sandboxd's self
close after a completed begin when the sandbox container's main process ended by itself, admitted
in a v4 sandbox chain and a gVisor chain (record v5) and by J4 there, checked as v1's self close
``monitor_lost`` with its own rules so that the v1 tables and functions stay byte-unchanged; and
the five batch codes (``batch_not_found``, ``catalog_changed``, ``confirmation_required``,
``account_limit``, ``batch_conflict``) to ``SL02_CODES``. J4 takes each TD's self-close reasons
from its session (``self_close_reasons``), so a variant TD's ``gateway_lost`` (shared wave 3's self
close) no longer fails it. ``monitor_lost`` keeps its meaning, and every v1-v5 document and member
ledger verifies as before.

Shared wave 4.1 widens J13's I7 for Blackwell GPUs by one form: beside exactly the row's
``gpu_count`` GPUs each signing MPT (unchanged), exactly one GPU signing FEATURE_FLAG SPT
(``FEATURE_FLAG_SPT``) with OPAQUE_DATA_VERSION >= 1 and no PROTECTED_PCIE_STATUS 0xaa, switch
evidence absent and NVIDIA's tokens read as for every rule. The verdict keeps mode ``nvle``
(``GPU_MODES`` unchanged) with the row's count as ``expected_gpu_count`` and ``gpu_count`` 1. Any
other count or mode is refused, and Hopper's rule is unchanged. Such an instance is a pod on one
GPU of a TDX VM that can hold more, and its page sentence says so: "This instance runs as a pod on
1 of its TDX VM's GPUs. The VM (Intel TDX, measured image) and this pod's GPU (NVIDIA's verdict,
SPT) are attested. The VM's other GPUs and the other chutes' pods that share the VM are not
checked." I7's pass detail names it ("shared VM: 1 of 8 GPUs attested" for a row of 8).

Shared wave 5 adds run spec v5 (``RUN_SPEC_SCHEMA_V5``: the standard spec with ``parallel_trials``
1-20, the ``qa`` harness and its blocks, the ``separate_verifier`` mode, the set's ``agents``;
``run_spec_v5_refusal``), mapped to the standard sessions (runner v4, sandbox v4) under J12 and
J14; ``HARNESSES`` ``qa``, ``RUN_AGENTS`` ``direct`` and ``automationbench-api``, ``GRADING_MODES``
``separate_verifier`` and ``qa_runner``; the ``model_call`` purpose ``judge`` (charged like
``chat`` for a Chutes judge) with the accept's optional ``model_role``, ``messages_sha256`` and
``envelope_sha256`` (``request_digests``); the ``qa_grade`` event in v4 runner chains
(``RUNNER_KIND_STAGES_V4``, the table sandboxd's intake takes for a v4 runner session); the latch
reason ``answer_key_in_prompt``; the trial rules J15 (QA's offline checks) and J16 (the separate
verifier's artifact binding, ``artifact_binding``), stated only in a run spec v5 report; and rule
3a's resend after a request that could not be sent (``AGENT_TIMEOUT_NOT_SENT``). v2 and v3 runner
chains, record v5 chains, run specs v1-v4 and their reports are unchanged.

Shared wave 6 adds in-run re-runs: run spec v5's optional ``trial_rerun_rule``
(``TRIAL_RERUN_RULES``; ``run_spec_v5_refusal``'s ``trial_rerun_mismatch``) lets the runner re-run a
task's trial inside its run, attempts 1 to ``MAX_TRIAL_ATTEMPT``, for a provider or platform cause
(``TRIAL_PROVIDER_RERUNS``) and once for provider latency (``TRIAL_LATENCY_RERUNS``), by the class
table ``trial_rerun_kind`` reads from each earlier attempt's signed result; J10 re-derives each such
attempt (``trial_rerun_decision``), and a spec without the key keeps J10's earlier form. J2 compares
a variant chain's ``exec`` accept without its ``via``, which the v5 chain rule holds. Every earlier
document and report verifies as before.

Run specs v6-v9 (``RUN_SPEC_VERSIONS``) carry the shapes of v5, v4, v2 and v3 with the phase
budget's session start under ``session_start``; each takes its shape's rules (``run_spec_shape``),
and producers emit only them. The harness and agent tables hold ``harbor`` and ``qa`` and their
agents. Run specs v1-v5 and their reports verify as stored.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import posixpath
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from functools import partial
from typing import Any, Callable, Iterable, Mapping, Sequence, cast

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID

SESSION_SCHEMA = "chutes.sandbox-session.v1"
RECORD_SCHEMA = "chutes.sandbox-record.v1"
RUNTIME_SCHEMA = "chutes.sandbox-runtime.v1"
POSTURE_VERSION = "sandbox-posture-v1"
EGRESS_MECHANISM = "netns-broker-v1"
SESSION_SIGNATURE_DOMAIN = b"chutes-sig-v1\0sandbox-session\0"
RECORD_SIGNATURE_DOMAIN = b"chutes-sig-v1\0sandbox-record\0"
SIGNATURE_DOMAINS = ("sandbox-session", "sandbox-record")
QUOTE_NONCE_TAG = b"chutes-sandbox-quote-nonce-v1\0"
# Equal to chutes_guest_common.report_data_tags.PUBLIC_QUOTE_TAG (a test pins the equality; this
# module stays importable without chutes_guest_common so its byte copies need nothing else).
PUBLIC_QUOTE_TAG = b"chutes-report-data/public-quote-v1\0"
# The serving leaf S carries canonical {sandbox_id, start_request_sha256, issuer_spki_sha256}
# under this one OID (a 2.25 UUID arc; never the workload DELEGATION_EXTENSION_OID).
SANDBOX_SERVING_LEAF_OID = "2.25.105788382600086133396103550074379190839"
ZERO_SHA256 = "0" * 64

CALLER_KINDS = ("password", "runner", "service")
OWNER_KINDS = ("password", "runner")
ROLES = ("console", "agent", "grader")
STORAGE_MODES = ("tmpfs", "scratch")
CLOSE_REASONS = ("deleted", "lifetime_expired", "monitor_lost", "start_failed")
REQUESTED_CLOSE_REASONS = ("deleted", "lifetime_expired")
SELF_CLOSE_REASONS = ("start_failed", "lifetime_expired", "monitor_lost")
BOOTSTRAP_CLOSE_REASONS = ("deleted", "start_failed", "monitor_lost")
# Recorded operations, each an accept before any effect and one outcome.
OPERATIONS = (
    "begin",
    "exec",
    "process_start",
    "process_stop",
    "file_put",
    "file_get",
    "stat",
    "tar_put",
    "tar_get",
    "egress_advance",
    "close",
)
EGRESS_KINDS = ("egress_accept", "egress_end", "egress_summary", "egress_health")
EVENT_KINDS = ("open",) + EGRESS_KINDS
EXEC_STATUSES = ("completed", "cancelled", "timed_out", "failed", "outcome_unknown")
OUTCOME_STATUSES = ("completed", "failed", "outcome_unknown")
EGRESS_END_OUTCOMES = ("closed", "cut", "error", "lost")
PHASES = ("bootstrap", "setup", "agent", "grading", "closed")
# SL-08 error codes a failed non-exec outcome may carry.
OUTCOME_ERROR_CODES = (
    "invalid_request",
    "file_not_found",
    "process_not_found",
    "payload_too_large",
    "transcript_unavailable",
    "sandbox_not_running",
    "egress_transition_refused",
)
DENIAL_REASONS = (
    "not_allowed",
    "platform_endpoint",
    "authority_mismatch",
    "authority_required",
    "non_public_address",
    "ip_destination",
    "limit",
)
MAX_SUMMARY_DENIED = 256
# A denial's ``dest``: a query name (empty for the root name) or a destination, cut to this.
MAX_DENIAL_DEST = 253
# podman's own additions to a container environment, allowed in the read-back beside the effective
# env (only for names the effective env does not set). Measured (podman 5.7): HOSTNAME and
# container always, PATH only when the image sets none; HOME and TERM never appear in Config.Env.
PODMAN_ENV_ADDITIONS = ("HOSTNAME", "PATH", "container")

_HEX64 = re.compile(r"[0-9a-f]{64}")
_UUID4 = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_EXEC_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WALL_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class SessionError(ValueError):
    """A session, record or argument that does not meet SL-09."""


# --- canonical JSON and digests --------------------------------------------------------------


def canonical(value: Any) -> bytes:
    """Canonical JSON: sorted keys, compact separators, ASCII, no NaN, integers only."""
    _reject_floats(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise SessionError("canonical JSON carries integers only")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SessionError("canonical JSON keys are strings")
            _reject_floats(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_floats(item)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(value: Any) -> str:
    return sha256_hex(canonical(value))


def is_hex64(value: Any) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def is_uuid4(value: Any) -> bool:
    return isinstance(value, str) and _UUID4.fullmatch(value) is not None


def wall_time(moment: datetime | None = None) -> str:
    """RFC 3339 UTC with microseconds, the records' ``wall_time`` form."""
    moment = (moment or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def spki_der(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def spki_sha256(certificate_or_key) -> str:
    """sha256 hex of the DER SubjectPublicKeyInfo (the registered boot-SPKI construction)."""
    public_key = (
        certificate_or_key.public_key()
        if isinstance(certificate_or_key, x509.Certificate)
        else certificate_or_key
    )
    return sha256_hex(spki_der(public_key))


# --- process ---------------------------------------------------------------------------------


def env_sha256(env: Mapping[str, str]) -> str:
    return canonical_sha256(dict(env))


def process_summary(user: Any, workdir: Any, env: Mapping[str, str]) -> dict:
    """``{user, workdir, env_names, env_sha256}`` as the session and exec accepts record it."""
    return {
        "user": user,
        "workdir": workdir,
        "env_names": sorted(env),
        "env_sha256": env_sha256(env),
    }


def requested_process(process: Mapping[str, Any]) -> dict:
    """The session's ``process.requested`` from the SL-07 payload's ``process`` (echoed)."""
    return process_summary(
        process.get("user"), process.get("workdir"), process.get("env") or {}
    )


def _image_env(entries: Any) -> dict:
    env: dict[str, str] = {}
    for entry in entries or []:
        if not isinstance(entry, str) or "=" not in entry:
            # [I] An entry without "=" names a host variable in podman; the TD never forwards one.
            continue
        name, value = entry.split("=", 1)
        env[name] = value  # a later entry wins
    return env


def effective_process(
    image_config: Mapping[str, Any], process: Mapping[str, Any]
) -> dict:
    """The process podman runs: request overrides over the image defaults.

    ``image_config`` is the OCI image config blob (``{"config": {"User", "WorkingDir", "Env"}}``);
    ``process`` is the SL-07 payload's ``{user|null, workdir|null, env}``. ``user`` is the
    request's, else the image ``User``, else ``""``; ``workdir`` the request's, else the image
    ``WorkingDir``, else ``"/"``; ``env`` the image ``Env`` (split at the first ``=``, a later
    entry winning) overlaid by the request's ``env`` (the request wins). Returns
    ``{user, workdir, env}``.
    """
    config = (image_config or {}).get("config") or {}
    user = process.get("user")
    if user is None:
        user = config.get("User") or ""
    workdir = process.get("workdir")
    if workdir is None:
        workdir = config.get("WorkingDir") or "/"
    env = _image_env(config.get("Env"))
    env.update(process.get("env") or {})
    return {"user": user, "workdir": workdir, "env": env}


def effective_summary(
    image_config: Mapping[str, Any], process: Mapping[str, Any]
) -> dict:
    effective = effective_process(image_config, process)
    return process_summary(effective["user"], effective["workdir"], effective["env"])


def exec_accept_data(request: Mapping[str, Any]) -> dict:
    """The ``exec`` accept record's data: the request **as sent**. ``cwd`` and
    ``user`` are null when omitted; ``env_names``/``env_sha256`` cover the request's ``env``
    (``{}`` when omitted)."""
    env = request.get("env") or {}
    return {
        "exec_id": request["exec_id"],
        "argv": list(request["argv"]),
        "cwd": request.get("cwd"),
        "user": request.get("user"),
        "env_names": sorted(env),
        "env_sha256": env_sha256(env),
        "timeout_seconds": request["timeout_seconds"],
    }


def readback_env_matches(
    readback_env: Mapping[str, str], effective_env: Mapping[str, str]
) -> bool:
    """podman's container env is the effective env plus only podman's fixed additions."""
    for name, value in effective_env.items():
        if readback_env.get(name) != value:
            return False
    extra = set(readback_env) - set(effective_env)
    return extra <= set(PODMAN_ENV_ADDITIONS)


# --- signatures ------------------------------------------------------------------------------


def session_signing_input(session: Mapping[str, Any]) -> bytes:
    return SESSION_SIGNATURE_DOMAIN + canonical(session)


def record_signing_input(record: Mapping[str, Any]) -> bytes:
    return RECORD_SIGNATURE_DOMAIN + canonical(record)


def _sign_with_boot_key(
    private_key, message: bytes, *, deterministic: bool = False
) -> bytes:
    if isinstance(private_key, rsa.RSAPrivateKey):
        return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        algorithm = (
            ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
            if deterministic
            else ec.ECDSA(hashes.SHA256())
        )
        return private_key.sign(message, algorithm)
    raise SessionError("the boot key must be RSA or EC")


def _verify_with_boot_key(public_key, signature: bytes, message: bytes) -> None:
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    else:
        raise SessionError("the boot key must be RSA or EC")


def sign_session(
    session: Mapping[str, Any], boot_private_key, *, deterministic=False
) -> str:
    """Base64 boot-key signature over the ``sandbox-session`` domain."""
    signature = _sign_with_boot_key(
        boot_private_key, session_signing_input(session), deterministic=deterministic
    )
    return base64.b64encode(signature).decode("ascii")


def verify_session_signature(
    session: Mapping[str, Any], signature_b64: str, issuer_cert_pem: str | bytes
) -> bool:
    try:
        certificate = x509.load_pem_x509_certificate(_bytes(issuer_cert_pem))
        signature = base64.b64decode(signature_b64, validate=True)
        _verify_with_boot_key(
            certificate.public_key(), signature, session_signing_input(session)
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def sign_record(
    record: Mapping[str, Any], transcript_key: ed25519.Ed25519PrivateKey
) -> str:
    return base64.b64encode(transcript_key.sign(record_signing_input(record))).decode(
        "ascii"
    )


def transcript_public_hex(transcript_key) -> str:
    public = (
        transcript_key.public_key()
        if isinstance(transcript_key, ed25519.Ed25519PrivateKey)
        else transcript_key
    )
    return public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def verify_record_signature(
    record: Mapping[str, Any], signature_b64: str, transcript_public: str
) -> bool:
    try:
        key = ed25519.Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(transcript_public)
        )
        key.verify(
            base64.b64decode(signature_b64, validate=True), record_signing_input(record)
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def record_link(record: Mapping[str, Any], signature_b64: str) -> str:
    """``sha256(canonical(record) || signature bytes)``: the next record's ``prev_sha256``."""
    return sha256_hex(
        canonical(record) + base64.b64decode(signature_b64, validate=True)
    )


def _bytes(value: str | bytes) -> bytes:
    return value.encode("ascii") if isinstance(value, str) else value


# --- quote binding ---------------------------------------------------------------------------


def session_sha256(session: Mapping[str, Any]) -> str:
    return canonical_sha256(session)


def quote_nonce(session: Mapping[str, Any], signature_b64: str) -> str:
    """``n`` as 64 lowercase hex: the nonce the API sends to ``GET :8443/tdx/quote?nonce=``."""
    signature = base64.b64decode(signature_b64, validate=True)
    material = (
        QUOTE_NONCE_TAG
        + hashlib.sha256(canonical(session)).digest()
        + hashlib.sha256(signature).digest()
    )
    return hashlib.sha256(material).hexdigest()


def report_data(nonce_hex: str, boot_spki_der: bytes) -> bytes:
    """The 64 bytes the quote carries: ``sha256(PUBLIC_QUOTE_TAG || n) || sha256(boot SPKI)``."""
    if not is_hex64(nonce_hex):
        raise SessionError("the quote nonce is 64 lowercase hex")
    return (
        hashlib.sha256(PUBLIC_QUOTE_TAG + bytes.fromhex(nonce_hex)).digest()
        + hashlib.sha256(boot_spki_der).digest()
    )


# --- serving leaf ----------------------------------------------------------------------------


def serving_leaf_claims(
    sandbox_id: str, start_request_sha256: str, issuer_spki_sha256: str
) -> bytes:
    """The extension value under SANDBOX_SERVING_LEAF_OID (canonical JSON bytes)."""
    return canonical(
        {
            "sandbox_id": sandbox_id,
            "start_request_sha256": start_request_sha256,
            "issuer_spki_sha256": issuer_spki_sha256,
        }
    )


def verify_serving_leaf(
    leaf_pem: str | bytes,
    issuer_cert_pem: str | bytes,
    *,
    sandbox_id: str,
    start_request_sha256: str,
    now: datetime | None = None,
) -> None:
    """The API's pre-request check of S: signed by the boot key, within validity,
    ``serverAuth``, not a CA, and carrying this sandbox's claims under the shared OID.
    """
    leaf = x509.load_pem_x509_certificate(_bytes(leaf_pem))
    issuer = x509.load_pem_x509_certificate(_bytes(issuer_cert_pem))
    try:
        leaf.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise SessionError("the serving leaf is not signed by the boot key") from exc
    moment = now or datetime.now(timezone.utc)
    if not leaf.not_valid_before_utc <= moment <= leaf.not_valid_after_utc:
        raise SessionError("the serving leaf is outside its validity")
    if leaf.not_valid_after_utc > issuer.not_valid_after_utc:
        raise SessionError("the serving leaf outlives the boot certificate")
    try:
        usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        constraints = leaf.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        claims = leaf.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(SANDBOX_SERVING_LEAF_OID)
        ).value
    except x509.ExtensionNotFound as exc:
        raise SessionError("the serving leaf lacks a required extension") from exc
    if ExtendedKeyUsageOID.SERVER_AUTH not in usage or constraints.ca:
        raise SessionError(
            "the serving leaf is not a serverAuth end-entity certificate"
        )
    expected = serving_leaf_claims(
        sandbox_id, start_request_sha256, spki_sha256(issuer)
    )
    if not isinstance(claims, x509.UnrecognizedExtension) or claims.value != expected:
        raise SessionError("the serving leaf names another sandbox or issuer")


# --- request ids and caller kinds ------------------------------------------------------


def request_id_valid(
    op: str, request_id: Any, sandbox_id: str, *, exec_id: str | None = None
) -> bool:
    """The SL-08 ``request_id`` grammar and endpoint binding.

    ``begin:<sandbox_id>`` for begin; ``close:<sandbox_id>`` (requested) or the TD-only
    ``self:<sandbox_id>`` for close; ``exec:<exec_id>`` for exec; ``key:<64 hex>`` or
    ``op:<uuid4>`` for every other operation.
    """
    if not isinstance(request_id, str):
        return False
    prefix, _, rest = request_id.partition(":")
    if op == "begin":
        return request_id == f"begin:{sandbox_id}"
    if op == "close":
        return request_id in (f"close:{sandbox_id}", f"self:{sandbox_id}")
    if op == "exec":
        return prefix == "exec" and bool(_EXEC_ID.fullmatch(rest)) and rest == exec_id
    if prefix == "key":
        return _HEX64.fullmatch(rest) is not None
    if prefix == "op":
        return _UUID4.fullmatch(rest) is not None
    return False


def caller_kind_allowed(
    op: str, caller_kind: Any, owner_kind: str, *, to: Any = None
) -> bool:
    """The owner kind always; ``service`` only for begin, close and an advance ``to: closed``."""
    if caller_kind == owner_kind:
        return True
    if caller_kind != "service":
        return False
    return op in ("begin", "close") or (op == "egress_advance" and to == "closed")


# --- schemas ---------------------------------------------------------------------------------


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SessionError(message)


def _keys(value: Any, expected: Iterable[str], where: str) -> Mapping[str, Any]:
    _require(isinstance(value, Mapping), f"{where} is an object")
    expected = tuple(expected)
    _require(
        set(value) == set(expected),
        f"{where} keys {sorted(value)} != {sorted(expected)}",
    )
    return value


def _int(value: Any, where: str, *, minimum: int = 0, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _require(
        type(value) is int and value >= minimum, f"{where} is an integer >= {minimum}"
    )


def _bool(value: Any, where: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _require(type(value) is bool, f"{where} is a boolean")


def _str(
    value: Any, where: str, *, nullable: bool = False, max_len: int = 4096
) -> None:
    if nullable and value is None:
        return
    _require(isinstance(value, str) and len(value) <= max_len, f"{where} is a string")


def _hex(value: Any, where: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _require(is_hex64(value), f"{where} is 64 lowercase hex")


def check_denial(reason: Any, dest: Any, port: Any, where: str = "denial") -> None:
    """One denial's ``(reason, dest, port)`` as an ``egress_summary`` lists it: a reason of
    ``DENIAL_REASONS``, a ``dest`` of at most ``MAX_DENIAL_DEST`` characters (empty for a query
    of the root name), and a ``port`` of at least 1, or null for a resolver refusal.
    SessionError otherwise.

    The one rule for a denial: it is the rule ``_event_data_ok`` holds each
    summary entry to (that v1 function stays byte-unchanged, so the rule is stated here
    once more and a test holds the two equal), and the egress service's count (``Policy.deny``
    counts and reports only what this accepts) and sandboxd's ``denied`` reports
    (``egress_link``) take it from here, so no denial a workload can shape is counted by the
    service yet refused by sandboxd."""
    _require(reason in DENIAL_REASONS, f"{where}.reason")
    _str(dest, f"{where}.dest", max_len=MAX_DENIAL_DEST)
    _int(port, f"{where}.port", minimum=1, nullable=True)


def denial_ok(reason: Any, dest: Any, port: Any) -> bool:
    """Whether ``check_denial`` accepts ``(reason, dest, port)``."""
    try:
        check_denial(reason, dest, port)
    except SessionError:
        return False
    return True


SESSION_KEYS = (
    "schema",
    "sandbox_id",
    "run_id",
    "trial_id",
    "role",
    "caller_kind",
    "start_request_sha256",
    "service_nonce",
    "server_id",
    "measurement_name",
    "enrollment_generation",
    "release_id",
    "provider",
    "tee_type",
    "image_sha256",
    "task_image",
    "process",
    "runtime",
    "posture",
    "egress",
    "keys",
    "agent_version",
    "sandboxd_version",
    "egress_service_sha256",
    "issued_at",
    "monotonic_anchor_ns",
    "lifetime_max_seconds",
    "bootstrap_deadline_seconds",
)
TASK_IMAGE_KEYS = (
    "mirror",
    "repository",
    "manifest_digest",
    "platform",
    "mirror_ca_sha256",
    "build_record_sha256",
    "upstream_reference",
)
PROCESS_SUMMARY_KEYS = ("user", "workdir", "env_names", "env_sha256")
RUNTIME_KEYS = ("runtime_policy_sha256", "storage_mode", "tmpfs_bytes")
POSTURE_KEYS = (
    "version",
    "uid_map",
    "gid_map",
    "capabilities",
    "no_new_privileges",
    "seccomp_sha256",
    "healthcheck",
    "maintenance_access",
)
SESSION_EGRESS_KEYS = (
    "plan",
    "plan_sha256",
    "mechanism",
    "dns_upstreams",
    "platform_endpoints_sha256",
    "ca_bundle_sha256",
)
SESSION_KEY_KEYS = (
    "transcript_ed25519",
    "serving_leaf_spki_sha256",
    "client_spki_sha256",
    "issuer_spki_sha256",
    "issuer_cert_pem",
)
# Field provenance, used by the TD's session builder and its tests.
ECHOED_FIELDS = (
    "schema",
    "sandbox_id",
    "run_id",
    "trial_id",
    "role",
    "caller_kind",
    "start_request_sha256",
    "service_nonce",
    "release_id",
    "task_image.build_record_sha256",
    "task_image.upstream_reference",
    "lifetime_max_seconds",
    "bootstrap_deadline_seconds",
    "process.requested",
)
CROSS_CHECKED_FIELDS = (
    "server_id",
    "measurement_name",
    "enrollment_generation",
    "keys.client_spki_sha256",
)
READ_BACK_FIELDS = (
    "task_image.mirror",
    "task_image.repository",
    "task_image.manifest_digest",
    "task_image.platform",
    "task_image.mirror_ca_sha256",
    "process.effective",
    "runtime.runtime_policy_sha256",
    "runtime.storage_mode",
    "runtime.tmpfs_bytes",
    "posture",
    "egress.plan",
    "egress.plan_sha256",
    "egress.mechanism",
    "egress.dns_upstreams",
    "egress.platform_endpoints_sha256",
    "egress.ca_bundle_sha256",
)
GENERATED_FIELDS = (
    "keys.transcript_ed25519",
    "keys.serving_leaf_spki_sha256",
    "keys.issuer_spki_sha256",
    "keys.issuer_cert_pem",
    "agent_version",
    "sandboxd_version",
    "egress_service_sha256",
    "issued_at",
    "monotonic_anchor_ns",
)
CONSTANT_FIELDS = {"provider": "gcp", "tee_type": "tdx", "image_sha256": None}


def _process_summary_ok(value: Any, where: str) -> None:
    _keys(value, PROCESS_SUMMARY_KEYS, where)
    _str(value["user"], f"{where}.user", nullable=True)
    _str(value["workdir"], f"{where}.workdir", nullable=True)
    names = value["env_names"]
    _require(
        isinstance(names, list)
        and names == sorted(set(names))
        and all(isinstance(name, str) and _ENV_NAME.fullmatch(name) for name in names),
        f"{where}.env_names is a sorted list of env names",
    )
    _hex(value["env_sha256"], f"{where}.env_sha256")


def validate_session(session: Any) -> Mapping[str, Any]:
    """The closed SL-09 session schema. Raises SessionError."""
    _keys(session, SESSION_KEYS, "session")
    _require(session["schema"] == SESSION_SCHEMA, "session.schema")
    _require(is_uuid4(session["sandbox_id"]), "session.sandbox_id is a lowercase uuid4")
    _str(session["run_id"], "session.run_id", nullable=True, max_len=128)
    _str(session["trial_id"], "session.trial_id", nullable=True, max_len=128)
    _require(session["role"] in ROLES, "session.role")
    _require(session["caller_kind"] in OWNER_KINDS, "session.caller_kind")
    _hex(session["start_request_sha256"], "session.start_request_sha256")
    _hex(session["service_nonce"], "session.service_nonce")
    _str(session["server_id"], "session.server_id", max_len=128)
    _str(session["measurement_name"], "session.measurement_name", max_len=256)
    _int(session["enrollment_generation"], "session.enrollment_generation", minimum=1)
    _str(session["release_id"], "session.release_id", max_len=128)
    for name, value in CONSTANT_FIELDS.items():
        _require(session[name] == value, f"session.{name}")
    image = _keys(session["task_image"], TASK_IMAGE_KEYS, "session.task_image")
    _str(image["mirror"], "session.task_image.mirror", max_len=255)
    _require(
        isinstance(image["repository"], str)
        and image["repository"].startswith("sandbox/"),
        "session.task_image.repository",
    )
    _require(
        isinstance(image["manifest_digest"], str)
        and _DIGEST.fullmatch(image["manifest_digest"]) is not None,
        "session.task_image.manifest_digest",
    )
    _require(image["platform"] == "linux/amd64", "session.task_image.platform")
    _hex(image["mirror_ca_sha256"], "session.task_image.mirror_ca_sha256")
    _hex(
        image["build_record_sha256"],
        "session.task_image.build_record_sha256",
        nullable=True,
    )
    _str(
        image["upstream_reference"],
        "session.task_image.upstream_reference",
        nullable=True,
    )
    process = _keys(session["process"], ("requested", "effective"), "session.process")
    _process_summary_ok(process["requested"], "session.process.requested")
    _process_summary_ok(process["effective"], "session.process.effective")
    _require(
        isinstance(process["effective"]["user"], str)
        and isinstance(process["effective"]["workdir"], str),
        "session.process.effective holds the resolved user and workdir",
    )
    runtime = _keys(session["runtime"], RUNTIME_KEYS, "session.runtime")
    _hex(runtime["runtime_policy_sha256"], "session.runtime.runtime_policy_sha256")
    _require(runtime["storage_mode"] in STORAGE_MODES, "session.runtime.storage_mode")
    _int(runtime["tmpfs_bytes"], "session.runtime.tmpfs_bytes")
    _require(
        (runtime["storage_mode"] == "tmpfs") == (runtime["tmpfs_bytes"] > 0),
        "session.runtime.tmpfs_bytes agrees with the storage mode",
    )
    posture = _keys(session["posture"], POSTURE_KEYS, "session.posture")
    _require(posture["version"] == POSTURE_VERSION, "session.posture.version")
    _str(posture["uid_map"], "session.posture.uid_map")
    _str(posture["gid_map"], "session.posture.gid_map")
    caps = posture["capabilities"]
    _require(
        isinstance(caps, list) and caps == sorted(set(caps)),
        "session.posture.capabilities",
    )
    _require(posture["no_new_privileges"] is True, "session.posture.no_new_privileges")
    _hex(posture["seccomp_sha256"], "session.posture.seccomp_sha256")
    _require(posture["healthcheck"] == "disabled", "session.posture.healthcheck")
    _require(
        posture["maintenance_access"] is False, "session.posture.maintenance_access"
    )
    egress = _keys(session["egress"], SESSION_EGRESS_KEYS, "session.egress")
    _require(isinstance(egress["plan"], Mapping), "session.egress.plan")
    _require(
        egress["plan_sha256"] == canonical_sha256(egress["plan"]),
        "session.egress.plan_sha256",
    )
    _require(egress["mechanism"] == EGRESS_MECHANISM, "session.egress.mechanism")
    upstreams = egress["dns_upstreams"]
    _require(isinstance(upstreams, list) and upstreams, "session.egress.dns_upstreams")
    _hex(
        egress["platform_endpoints_sha256"], "session.egress.platform_endpoints_sha256"
    )
    _hex(egress["ca_bundle_sha256"], "session.egress.ca_bundle_sha256")
    keys = _keys(session["keys"], SESSION_KEY_KEYS, "session.keys")
    _hex(keys["transcript_ed25519"], "session.keys.transcript_ed25519")
    for name in (
        "serving_leaf_spki_sha256",
        "client_spki_sha256",
        "issuer_spki_sha256",
    ):
        _hex(keys[name], f"session.keys.{name}")
    _str(keys["issuer_cert_pem"], "session.keys.issuer_cert_pem", max_len=16384)
    for name in ("agent_version", "sandboxd_version"):
        _str(session[name], f"session.{name}", max_len=128)
    _hex(session["egress_service_sha256"], "session.egress_service_sha256")
    _require(
        isinstance(session["issued_at"], str)
        and _WALL_TIME.fullmatch(session["issued_at"]) is not None,
        "session.issued_at",
    )
    _int(session["monotonic_anchor_ns"], "session.monotonic_anchor_ns")
    _int(session["lifetime_max_seconds"], "session.lifetime_max_seconds", minimum=1)
    _require(
        session["lifetime_max_seconds"] <= 86400,
        "session.lifetime_max_seconds <= 86400",
    )
    _int(
        session["bootstrap_deadline_seconds"],
        "session.bootstrap_deadline_seconds",
        minimum=1,
    )
    _require(
        session["bootstrap_deadline_seconds"] <= 600,
        "session.bootstrap_deadline_seconds <= 600",
    )
    canonical(session)
    return session


RECORD_ENVELOPE_KEYS = (
    "schema",
    "sandbox_id",
    "session_sha256",
    "seq",
    "prev_sha256",
    "op",
    "stage",
    "request_id",
    "caller_kind",
    "egress_phase",
    "egress_revision",
    "candidate_started",
    "observer",
    "mono_start_ns",
    "mono_end_ns",
    "wall_time",
    "data",
)
STREAM_KEYS = ("sha256", "bytes", "total_bytes", "truncated")
WORK_EVENT_KEYS = ("oom_kill", "pids_max", "enospc")
ARCHIVE_KEYS = ("sha256", "bytes")
CLOSE_EGRESS_KEYS = ("accepted", "denied_total", "udp_drops", "icmp_drops")
EXEC_OUTCOME_KEYS = (
    "status",
    "exit_code",
    "signal",
    "timed_out",
    "output_limit_exceeded",
    "stdout",
    "stderr",
    "work_events",
    "duration_ms",
)


def _stream_ok(value: Any, where: str) -> None:
    _keys(value, STREAM_KEYS, where)
    _hex(value["sha256"], f"{where}.sha256")
    _int(value["bytes"], f"{where}.bytes")
    _int(value["total_bytes"], f"{where}.total_bytes")
    _bool(value["truncated"], f"{where}.truncated")
    _require(value["bytes"] <= value["total_bytes"], f"{where}.bytes <= total_bytes")
    _require(
        value["truncated"] == (value["total_bytes"] > value["bytes"]),
        f"{where}.truncated",
    )


def _work_events_ok(value: Any, where: str) -> None:
    _keys(value, WORK_EVENT_KEYS, where)
    for name in WORK_EVENT_KEYS:
        _int(value[name], f"{where}.{name}")


def _failed_ok(data: Mapping[str, Any], where: str) -> None:
    _keys(data, ("status", "error_code"), where)
    _require(data["error_code"] in OUTCOME_ERROR_CODES, f"{where}.error_code")


def _accept_data_ok(op: str, data: Any, where: str) -> None:
    if op == "begin":
        _keys(data, ("if_session_sha256",), where)
        _hex(data["if_session_sha256"], f"{where}.if_session_sha256")
    elif op in ("exec", "process_start"):
        fields = ["argv", "cwd", "user", "env_names", "env_sha256"]
        fields += ["exec_id", "timeout_seconds"] if op == "exec" else ["log_path"]
        _keys(data, fields, where)
        argv = data["argv"]
        _require(
            isinstance(argv, list)
            and 1 <= len(argv) <= 4096
            and all(isinstance(item, str) for item in argv),
            f"{where}.argv",
        )
        _str(data["cwd"], f"{where}.cwd", nullable=True)
        _str(data["user"], f"{where}.user", nullable=True)
        names = data["env_names"]
        _require(
            isinstance(names, list) and names == sorted(set(names)),
            f"{where}.env_names",
        )
        _hex(data["env_sha256"], f"{where}.env_sha256")
        if op == "exec":
            _require(
                isinstance(data["exec_id"], str)
                and _EXEC_ID.fullmatch(data["exec_id"]) is not None,
                f"{where}.exec_id",
            )
            _int(data["timeout_seconds"], f"{where}.timeout_seconds", minimum=1)
            _require(data["timeout_seconds"] <= 86400, f"{where}.timeout_seconds")
        else:
            _str(data["log_path"], f"{where}.log_path", nullable=True)
    elif op == "process_stop":
        _keys(data, ("process_id",), where)
        _str(data["process_id"], f"{where}.process_id", max_len=64)
    elif op == "file_put":
        _keys(data, ("path", "mode"), where)
        _str(data["path"], f"{where}.path")
        _int(data["mode"], f"{where}.mode")
    elif op in ("file_get", "stat", "tar_put"):
        _keys(data, ("path",), where)
        _str(data["path"], f"{where}.path")
    elif op == "tar_get":
        _keys(data, ("path", "exclude"), where)
        _str(data["path"], f"{where}.path")
        _require(
            isinstance(data["exclude"], list)
            and all(isinstance(item, str) for item in data["exclude"]),
            f"{where}.exclude",
        )
    elif op == "egress_advance":
        _keys(data, ("from", "to", "if_revision"), where)
        _require(data["from"] in PHASES and data["to"] in PHASES, f"{where} phases")
        _int(data["if_revision"], f"{where}.if_revision")
    elif op == "close":
        _keys(data, ("reason",), where)
        _require(data["reason"] in CLOSE_REASONS, f"{where}.reason")
    else:  # pragma: no cover - OPERATIONS is closed
        raise SessionError(f"{where}: unknown operation")


def _outcome_data_ok(op: str, data: Any, where: str) -> None:
    _require(isinstance(data, Mapping) and "status" in data, f"{where}.status")
    status = data["status"]
    if op == "exec":
        _require(status in EXEC_STATUSES, f"{where}.status")
        if status == "outcome_unknown":
            _keys(data, ("status",), where)
            return
        _keys(data, EXEC_OUTCOME_KEYS, where)
        _int(data["exit_code"], f"{where}.exit_code", nullable=True)
        _int(data["signal"], f"{where}.signal", nullable=True)
        _bool(data["timed_out"], f"{where}.timed_out")
        _bool(data["output_limit_exceeded"], f"{where}.output_limit_exceeded")
        _stream_ok(data["stdout"], f"{where}.stdout")
        _stream_ok(data["stderr"], f"{where}.stderr")
        _work_events_ok(data["work_events"], f"{where}.work_events")
        _int(data["duration_ms"], f"{where}.duration_ms")
        return
    _require(status in OUTCOME_STATUSES, f"{where}.status")
    if status == "outcome_unknown":
        _keys(data, ("status",), where)
        return
    if op == "begin":
        _keys(data, ("status", "phase", "candidate_started", "error_code"), where)
        if status == "completed":
            _require(data["phase"] in ("setup", "agent"), f"{where}.phase")
            _require(data["error_code"] is None, f"{where}.error_code")
            _require(
                data["candidate_started"] is (data["phase"] == "agent"),
                f"{where}.candidate_started is true iff the phase is agent",
            )
        else:
            _require(data["phase"] is None, f"{where}.phase")
            _require(data["candidate_started"] is False, f"{where}.candidate_started")
            _require(data["error_code"] in OUTCOME_ERROR_CODES, f"{where}.error_code")
        return
    if status == "failed":
        _failed_ok(data, where)
        return
    if op == "process_start":
        _keys(data, ("status", "process_id"), where)
        _str(data["process_id"], f"{where}.process_id", max_len=64)
    elif op == "process_stop":
        _keys(data, ("status", "process_id", "killed"), where)
        _str(data["process_id"], f"{where}.process_id", max_len=64)
        _bool(data["killed"], f"{where}.killed")
    elif op == "file_put":
        _keys(data, ("status", "path", "mode", "size", "sha256"), where)
        _int(data["mode"], f"{where}.mode")
        _int(data["size"], f"{where}.size")
        _hex(data["sha256"], f"{where}.sha256")
    elif op == "file_get":
        _keys(data, ("status", "path", "size", "sha256"), where)
        _int(data["size"], f"{where}.size")
        _hex(data["sha256"], f"{where}.sha256")
    elif op == "stat":
        _keys(
            data,
            ("status", "path", "exists", "is_file", "is_dir", "size", "mode"),
            where,
        )
        for name in ("exists", "is_file", "is_dir"):
            _bool(data[name], f"{where}.{name}")
        _int(data["size"], f"{where}.size", nullable=True)
        _int(data["mode"], f"{where}.mode", nullable=True)
        if not data["exists"]:
            _require(
                not data["is_file"]
                and not data["is_dir"]
                and data["size"] is None
                and data["mode"] is None,
                f"{where}: a missing path has null size and mode",
            )
    elif op in ("tar_put", "tar_get"):
        fields = ["status", "path", "archive", "member_manifest_sha256", "members"]
        if op == "tar_get":
            fields.append("exclude")
        _keys(data, fields, where)
        _keys(data["archive"], ARCHIVE_KEYS, f"{where}.archive")
        _hex(data["archive"]["sha256"], f"{where}.archive.sha256")
        _int(data["archive"]["bytes"], f"{where}.archive.bytes")
        _hex(data["member_manifest_sha256"], f"{where}.member_manifest_sha256")
        _int(data["members"], f"{where}.members")
    elif op == "egress_advance":
        _keys(
            data,
            (
                "status",
                "from",
                "to",
                "revision",
                "candidate_started_before",
                "candidate_started_after",
                "cut_connections",
            ),
            where,
        )
        _int(data["revision"], f"{where}.revision", minimum=1)
        _bool(data["candidate_started_before"], f"{where}.candidate_started_before")
        _bool(data["candidate_started_after"], f"{where}.candidate_started_after")
        cuts = data["cut_connections"]
        _require(isinstance(cuts, list), f"{where}.cut_connections")
        for index, cut in enumerate(cuts):
            _keys(cut, ("conn_id", "seq"), f"{where}.cut_connections[{index}]")
            _int(cut["conn_id"], f"{where}.cut_connections[{index}].conn_id", minimum=1)
            _int(cut["seq"], f"{where}.cut_connections[{index}].seq", minimum=1)
    elif op == "close":
        _keys(
            data,
            (
                "status",
                "records",
                "head_sha256",
                "unknown_outcomes",
                "work_events",
                "egress",
                "reason",
            ),
            where,
        )
        _require(status == "completed", f"{where}.status")
        _int(data["records"], f"{where}.records", minimum=1)
        _hex(data["head_sha256"], f"{where}.head_sha256")
        _int(data["unknown_outcomes"], f"{where}.unknown_outcomes")
        _work_events_ok(data["work_events"], f"{where}.work_events")
        _keys(data["egress"], CLOSE_EGRESS_KEYS, f"{where}.egress")
        for name in CLOSE_EGRESS_KEYS:
            _int(data["egress"][name], f"{where}.egress.{name}", nullable=True)
        _require(data["reason"] in CLOSE_REASONS, f"{where}.reason")


def _event_data_ok(op: str, data: Any, where: str) -> None:
    if op == "open":
        _keys(data, ("state",), where)
        _require(data["state"] == "bootstrap", f"{where}.state")
    elif op == "egress_accept":
        _keys(
            data,
            (
                "conn_id",
                "phase",
                "name",
                "port",
                "rule_index",
                "authority",
                "dialled_address",
            ),
            where,
        )
        _int(data["conn_id"], f"{where}.conn_id", minimum=1)
        _require(data["phase"] in ("setup", "agent", "grading"), f"{where}.phase")
        _str(data["name"], f"{where}.name", max_len=253)
        _int(data["port"], f"{where}.port", minimum=1)
        _int(data["rule_index"], f"{where}.rule_index")
        _str(data["authority"], f"{where}.authority", max_len=253)
        try:
            ipaddress.IPv4Address(data["dialled_address"])
        except (ValueError, TypeError) as exc:
            raise SessionError(f"{where}.dialled_address") from exc
    elif op == "egress_end":
        _keys(data, ("conn_id", "bytes_up", "bytes_down", "outcome"), where)
        _int(data["conn_id"], f"{where}.conn_id", minimum=1)
        _require(data["outcome"] in EGRESS_END_OUTCOMES, f"{where}.outcome")
        lost = data["outcome"] == "lost"
        _int(data["bytes_up"], f"{where}.bytes_up", nullable=lost)
        _int(data["bytes_down"], f"{where}.bytes_down", nullable=lost)
    elif op == "egress_summary":
        _keys(
            data,
            ("phase", "accepted", "denied_total", "denied", "udp_drops", "icmp_drops"),
            where,
        )
        _require(data["phase"] in PHASES, f"{where}.phase")
        _int(data["accepted"], f"{where}.accepted")
        _int(data["denied_total"], f"{where}.denied_total", nullable=True)
        _int(data["udp_drops"], f"{where}.udp_drops", nullable=True)
        _int(data["icmp_drops"], f"{where}.icmp_drops", nullable=True)
        denied = data["denied"]
        _require(
            (denied is None) == (data["denied_total"] is None),
            f"{where}: denied and denied_total are both known or both unknown",
        )
        if denied is not None:
            _require(
                isinstance(denied, list) and len(denied) <= MAX_SUMMARY_DENIED,
                f"{where}.denied",
            )
            seen = set()
            for index, entry in enumerate(denied):
                item = f"{where}.denied[{index}]"
                _keys(entry, ("reason", "dest", "port", "count"), item)
                _require(entry["reason"] in DENIAL_REASONS, f"{item}.reason")
                _str(entry["dest"], f"{item}.dest", max_len=253)
                _int(entry["port"], f"{item}.port", minimum=1, nullable=True)
                _int(entry["count"], f"{item}.count", minimum=1)
                key = (entry["reason"], entry["dest"], entry["port"])
                _require(key not in seen, f"{item} is distinct")
                seen.add(key)
            _require(
                sum(entry["count"] for entry in denied) <= data["denied_total"],
                f"{where}.denied_total covers the listed counts",
            )
    elif op == "egress_health":
        _keys(data, ("restarts", "dot_failures", "fenced"), where)
        _int(data["restarts"], f"{where}.restarts")
        _int(data["dot_failures"], f"{where}.dot_failures", nullable=True)
        _bool(data["fenced"], f"{where}.fenced")
    else:  # pragma: no cover - EVENT_KINDS is closed
        raise SessionError(f"{where}: unknown event")


def validate_record(record: Any, *, sandbox_id: str | None = None) -> Mapping[str, Any]:
    """The closed record envelope plus the per-op data schema. Raises SessionError.

    The close grammar (who may close, with which id and reason) is ``check_bundle``'s; this
    function checks only that a close carries a caller kind or null and a close-shaped id.
    """
    _keys(record, RECORD_ENVELOPE_KEYS, "record")
    where = f"record[{record.get('seq')}]"
    _require(record["schema"] == RECORD_SCHEMA, f"{where}.schema")
    _require(is_uuid4(record["sandbox_id"]), f"{where}.sandbox_id")
    _hex(record["session_sha256"], f"{where}.session_sha256")
    _int(record["seq"], f"{where}.seq")
    _hex(record["prev_sha256"], f"{where}.prev_sha256")
    op, stage = record["op"], record["stage"]
    _require(stage in ("accept", "outcome"), f"{where}.stage")
    _require(record["egress_phase"] in PHASES, f"{where}.egress_phase")
    _int(record["egress_revision"], f"{where}.egress_revision")
    _bool(record["candidate_started"], f"{where}.candidate_started")
    _require(record["observer"] in ("sandboxd", "egress"), f"{where}.observer")
    _int(record["mono_start_ns"], f"{where}.mono_start_ns")
    _int(record["mono_end_ns"], f"{where}.mono_end_ns")
    _require(record["mono_end_ns"] >= record["mono_start_ns"], f"{where}.mono_end_ns")
    _require(
        isinstance(record["wall_time"], str)
        and _WALL_TIME.fullmatch(record["wall_time"]) is not None,
        f"{where}.wall_time",
    )
    data = record["data"]
    if op in OPERATIONS:
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        request_id = record["request_id"]
        if op == "close":
            _require(
                record["caller_kind"] is None or record["caller_kind"] in CALLER_KINDS,
                f"{where}.caller_kind",
            )
            _require(
                isinstance(request_id, str)
                and request_id.split(":", 1)[0] in ("close", "self"),
                f"{where}.request_id",
            )
        else:
            _require(record["caller_kind"] in CALLER_KINDS, f"{where}.caller_kind")
        if stage == "accept":
            _accept_data_ok(op, data, f"{where}.data")
        else:
            _outcome_data_ok(op, data, f"{where}.data")
        sid = sandbox_id or record["sandbox_id"]
        if op == "exec" and stage == "accept":
            _require(
                request_id_valid(op, request_id, sid, exec_id=data["exec_id"]),
                f"{where}.request_id",
            )
        elif op == "exec":
            _require(
                isinstance(request_id, str) and request_id.startswith("exec:"),
                f"{where}.request_id",
            )
        elif op != "close":
            _require(request_id_valid(op, request_id, sid), f"{where}.request_id")
    elif op in EVENT_KINDS:
        _require(
            stage == ("accept" if op == "egress_accept" else "outcome"),
            f"{where}.stage",
        )
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: events carry no request",
        )
        if op == "open":
            _require(record["observer"] == "sandboxd", f"{where}.observer")
        _event_data_ok(op, data, f"{where}.data")
    else:
        raise SessionError(f"{where}.op {op!r} is not an SL-09 kind")
    canonical(record)
    return record


# --- the transcript check --------------------------------------------------------------------


class BundleFailure(Exception):
    def __init__(self, failure: str, detail: str, seq: int | None = None):
        super().__init__(f"{failure}: {detail}")
        self.failure = failure
        self.detail = detail
        self.seq = seq


def _fail(failure: str, detail: str, seq: int | None = None):
    raise BundleFailure(failure, detail, seq)


def _first_phase(plan: Mapping[str, Any]) -> str:
    """SL-12: ``begin`` enters ``setup`` when the plan has one, else ``agent``."""
    return "setup" if plan.get("setup") is not None else "agent"


def _advance_allowed(plan: Mapping[str, Any], current: str, target: str) -> bool:
    """SL-12 advances: ``setup -> agent``, ``agent -> grading`` (when present), any -> closed."""
    if current not in ("setup", "agent", "grading"):
        return False
    if target == "closed":
        return True
    if (current, target) == ("setup", "agent"):
        return True
    return (current, target) == ("agent", "grading") and plan.get("grading") is not None


class _Walk:
    """The record grammar of SL-09 with its close grammar."""

    def __init__(self, session: Mapping[str, Any]):
        self.session = session
        self.session_sha256 = session_sha256(session)
        self.sandbox_id = session["sandbox_id"]
        self.owner_kind = session["caller_kind"]
        self.phase = "bootstrap"
        self.revision = 0
        self.candidate_started = False
        self.begin = "none"  # none | accepted | completed | failed | outcome_unknown
        self.pending: dict[tuple[str, str], int] = {}
        self.open_conns: dict[int, int] = {}
        self.seen_conns: set[int] = set()
        self.window: dict | None = None
        self.close_accept: Mapping[str, Any] | None = None
        self.close_stage = "none"  # none | accepted | summary | health | done
        self.unknown_outcomes = 0

    def _envelope(self, record: Mapping[str, Any]) -> None:
        seq = record["seq"]
        if record["candidate_started"] is False and self.candidate_started:
            _fail("transition_consistent", "candidate_started reset", seq)
        if (
            record["egress_phase"] != self.phase
            or record["egress_revision"] != self.revision
            or record["candidate_started"] != self.candidate_started
        ):
            _fail(
                "transition_consistent",
                f"envelope ({record['egress_phase']}, {record['egress_revision']}, "
                f"{record['candidate_started']}) != ({self.phase}, {self.revision}, "
                f"{self.candidate_started})",
                seq,
            )

    def step(self, record: Mapping[str, Any]) -> None:
        seq, op = record["seq"], record["op"]
        if self.close_stage == "done":
            _fail("record_after_close", f"{op} after the close outcome", seq)
        if seq == 0:
            if op != "open":
                _fail("schema", "seq 0 is the open record", seq)
            self._envelope(record)
            return
        if op == "open":
            _fail("schema", "open appears only at seq 0", seq)
        if op == "close":
            self._close(record)
        elif op in OPERATIONS:
            self._operation(record)
        else:
            self._event(record)

    # operations -----------------------------------------------------------------------------

    def _operation(self, record):
        seq, op, stage, data = (
            record["seq"],
            record["op"],
            record["stage"],
            record["data"],
        )
        key = (op, record["request_id"])
        if stage == "accept":
            if self.close_accept is not None:
                _fail(
                    "record_after_close", f"{op} accepted after the close accept", seq
                )
            self._envelope(record)
            if not caller_kind_allowed(
                op, record["caller_kind"], self.owner_kind, to=data.get("to")
            ):
                _fail("caller_kind", f"{record['caller_kind']} may not {op}", seq)
            if op == "begin":
                if self.begin != "none":
                    _fail("bootstrap_boundary", "a second begin", seq)
                if data["if_session_sha256"] != self.session_sha256:
                    _fail("schema", "begin names another session", seq)
                self.begin = "accepted"
            elif self.begin != "completed":
                _fail("bootstrap_boundary", f"{op} before the begin outcome", seq)
            if op == "egress_advance":
                if self.window is not None:
                    _fail(
                        "transition_consistent",
                        "an advance inside another advance",
                        seq,
                    )
                if data["from"] != self.phase or data["if_revision"] != self.revision:
                    _fail(
                        "transition_consistent",
                        "advance from another phase/revision",
                        seq,
                    )
                if not _advance_allowed(
                    self.session["egress"]["plan"], data["from"], data["to"]
                ):
                    _fail(
                        "transition_consistent",
                        "a transition the plan does not allow",
                        seq,
                    )
                self.window = {
                    "request_id": record["request_id"],
                    "from": data["from"],
                    "to": data["to"],
                    "open_at_accept": set(self.open_conns),
                    "cuts": {},
                    "summary": False,
                }
            if key in self.pending:
                _fail(
                    "schema",
                    f"request_id {record['request_id']} reused while pending",
                    seq,
                )
            self.pending[key] = seq
            return
        if key not in self.pending:
            _fail("unpaired_outcome", f"{op} outcome without an accept", seq)
        if self.close_stage not in ("none", "accepted"):
            _fail("close_grammar", f"{op} outcome after the final summary", seq)
        del self.pending[key]
        if data["status"] == "outcome_unknown":
            self.unknown_outcomes += 1
        if op == "begin":
            status = data["status"]
            if status == "completed":
                if data["phase"] != _first_phase(self.session["egress"]["plan"]):
                    _fail(
                        "transition_consistent",
                        "begin entered another first phase",
                        seq,
                    )
                self.phase = data["phase"]
                self.revision += 1
                self.candidate_started = (
                    self.candidate_started or data["phase"] == "agent"
                )
            self.begin = status
            self._envelope(record)
        elif op == "egress_advance":
            self._advance_outcome(record)
        else:
            self._envelope(record)

    def _advance_outcome(self, record):
        seq, data = record["seq"], record["data"]
        window = self.window
        if window is None or window["request_id"] != record["request_id"]:
            _fail("transition_consistent", "advance outcome outside its window", seq)
        self.window = None
        if data["status"] != "completed":
            self._envelope(record)
            return
        if data["from"] != window["from"] or data["to"] != window["to"]:
            _fail(
                "transition_consistent", "advance outcome names another transition", seq
            )
        if data["revision"] != self.revision + 1:
            _fail("transition_consistent", "advance revision is not the next", seq)
        if data["candidate_started_before"] != self.candidate_started:
            _fail("transition_consistent", "candidate_started_before mismatch", seq)
        listed = {(cut["conn_id"], cut["seq"]) for cut in data["cut_connections"]}
        if listed != set(window["cuts"].items()):
            _fail(
                "transition_consistent",
                "cut_connections differ from the cut records",
                seq,
            )
        still_open = set(self.open_conns) & window["open_at_accept"]
        if still_open:
            _fail(
                "transition_consistent",
                f"connections {sorted(still_open)} were not cut",
                seq,
            )
        if not window["summary"]:
            _fail("transition_consistent", "no summary for the outgoing phase", seq)
        started = self.candidate_started or data["to"] == "agent"
        if data["candidate_started_after"] != started:
            _fail("transition_consistent", "candidate_started_after mismatch", seq)
        self.phase = data["to"]
        self.revision = data["revision"]
        self.candidate_started = started
        self._envelope(record)

    # close -----------------------------------------------------------------------------

    def _close(self, record):
        seq, stage, data = record["seq"], record["stage"], record["data"]
        request_id = record["request_id"]
        if stage == "accept":
            if self.close_accept is not None:
                _fail("close_grammar", "two close accepts", seq)
            if self.begin == "accepted":
                _fail(
                    "close_grammar",
                    "a close between the begin accept and its outcome",
                    seq,
                )
            self._envelope(record)
            if request_id == f"self:{self.sandbox_id}":
                if record["caller_kind"] is not None:
                    _fail("close_grammar", "a self close carries a caller kind", seq)
                if data["reason"] not in SELF_CLOSE_REASONS:
                    _fail("close_grammar", "a self close reason", seq)
            elif request_id == f"close:{self.sandbox_id}":
                if not caller_kind_allowed(
                    "close", record["caller_kind"], self.owner_kind
                ):
                    _fail("caller_kind", "close caller", seq)
                if data["reason"] not in REQUESTED_CLOSE_REASONS:
                    _fail("close_grammar", "a requested close reason", seq)
            else:
                _fail("close_grammar", "a close request id names another sandbox", seq)
            if self.begin == "completed":
                if data["reason"] == "start_failed":
                    _fail("close_grammar", "start_failed after a completed begin", seq)
            else:
                if data["reason"] not in BOOTSTRAP_CLOSE_REASONS:
                    _fail("close_grammar", "a bootstrap close reason", seq)
                if self.begin == "failed" and (
                    request_id != f"self:{self.sandbox_id}"
                    or data["reason"] != "start_failed"
                ):
                    _fail(
                        "close_grammar", "a failed begin closes self: start_failed", seq
                    )
            self.close_accept = record
            self.close_stage = "accepted"
            return
        if self.close_accept is None:
            _fail("close_grammar", "a close outcome without an accept", seq)
        if request_id != self.close_accept["request_id"]:
            _fail("close_grammar", "the close outcome answers another accept", seq)
        if record["caller_kind"] != self.close_accept["caller_kind"]:
            _fail("close_grammar", "the close outcome changes the caller", seq)
        if self.close_stage != "health":
            _fail(
                "close_grammar", "the close outcome before the summary and health", seq
            )
        self._envelope(record)
        if self.pending:
            _fail(
                "unpaired_accept",
                f"accepts {sorted(self.pending.values())} unsettled",
                seq,
            )
        if self.open_conns:
            _fail(
                "unpaired_accept",
                f"connections {sorted(self.open_conns)} never ended",
                seq,
            )
        if data["reason"] != self.close_accept["data"]["reason"]:
            _fail("close_grammar", "the close outcome changes the reason", seq)
        if data["records"] != seq:
            _fail("close_grammar", "close.records is not the close outcome's seq", seq)
        if data["head_sha256"] != record["prev_sha256"]:
            _fail("close_grammar", "close.head_sha256 is not the previous link", seq)
        if data["unknown_outcomes"] != self.unknown_outcomes:
            _fail("close_grammar", "close.unknown_outcomes miscounts", seq)
        self.close_stage = "done"

    # events ----------------------------------------------------------------------------------

    def _event(self, record):
        seq, op, data = record["seq"], record["op"], record["data"]
        self._envelope(record)
        bootstrap = self.begin != "completed"
        if op == "egress_health":
            if self.close_stage == "summary":
                self.close_stage = "health"
            elif self.close_stage == "health":
                _fail("close_grammar", "a second health after the final summary", seq)
            elif self.begin == "accepted":
                pass  # health may arrive while begin runs
            return
        if op == "egress_accept":
            if self.close_accept is not None:
                _fail("record_after_close", "egress_accept after the close accept", seq)
            if bootstrap:
                _fail(
                    "bootstrap_boundary", "egress_accept before the begin outcome", seq
                )
            if self.window is not None:
                _fail(
                    "transition_consistent",
                    "an admission inside an advance window",
                    seq,
                )
            if data["conn_id"] in self.seen_conns:
                _fail("schema", "conn_id reused", seq)
            if data["phase"] != self.phase:
                _fail("transition_consistent", "an admission for another phase", seq)
            self.seen_conns.add(data["conn_id"])
            self.open_conns[data["conn_id"]] = seq
            return
        if op == "egress_end":
            if bootstrap:
                _fail("bootstrap_boundary", "egress_end before the begin outcome", seq)
            conn = data["conn_id"]
            if conn not in self.open_conns:
                _fail("transition_consistent", f"egress_end for connection {conn}", seq)
            if self.close_stage not in ("none", "accepted"):
                _fail("close_grammar", "egress_end after the final summary", seq)
            if data["outcome"] == "lost" and record["observer"] != "sandboxd":
                _fail("schema", "only sandboxd records a lost connection", seq)
            del self.open_conns[conn]
            if data["outcome"] in ("cut", "lost"):
                if self.window is not None and conn in self.window["open_at_accept"]:
                    self.window["cuts"][conn] = seq
                elif self.close_stage != "accepted":
                    _fail(
                        "transition_consistent",
                        "a cut outside a transition or close",
                        seq,
                    )
            return
        # egress_summary
        if self.close_stage == "accepted":
            # An in-flight outcome or egress_end after this summary is close_grammar; one that
            # never comes is unpaired_accept at the close outcome.
            if data["phase"] != self.phase:
                _fail("close_grammar", "the final summary names another phase", seq)
            if bootstrap and (
                data["accepted"] != 0 or data["denied_total"] not in (0, None)
            ):
                _fail("bootstrap_boundary", "a bootstrap summary with counts", seq)
            self.close_stage = "summary"
            return
        if self.close_stage != "none":
            _fail("close_grammar", "a second final summary", seq)
        if bootstrap:
            _fail("bootstrap_boundary", "a summary before the begin outcome", seq)
        window = self.window
        if window is None:
            _fail(
                "transition_consistent", "a summary outside a transition or close", seq
            )
        if data["phase"] != window["from"] or window["summary"]:
            _fail("transition_consistent", "a summary for another phase", seq)
        window["summary"] = True


_BOOTSTRAP_SUFFIX = (
    ("close", "accept"),
    ("egress_summary", "outcome"),
    ("egress_health", "outcome"),
    ("close", "outcome"),
)


def _check_bootstrap_shape(records: Sequence[Mapping[str, Any]]) -> None:
    """Bootstrap boundary: before a completed begin only open, egress_health, the begin
    accept and outcome, and a close accept appear; without a completed begin the transcript
    ends with exactly close accept, egress_summary, egress_health, close outcome."""
    for index, record in enumerate(records):
        op, stage = record["op"], record["stage"]
        if (
            op == "begin"
            and stage == "outcome"
            and record["data"]["status"] == "completed"
        ):
            return
        if op == "close" and stage == "accept":
            tail = tuple((item["op"], item["stage"]) for item in records[index:])
            if tail != _BOOTSTRAP_SUFFIX[: len(tail)]:
                _fail(
                    "bootstrap_boundary", "the bootstrap close sequence", record["seq"]
                )
            return
        if op not in ("open", "egress_health", "begin"):
            _fail("bootstrap_boundary", f"{op} before the begin outcome", record["seq"])


def check_bundle(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """Verify a transcript: ``{state, failure, detail, seq, records, head, candidate_started,
    close_reason, unknown_outcomes}``. ``records`` is ``[{record, signature}]`` in seq order.
    """
    result: dict[str, Any] = {
        "state": "invalid",
        "failure": None,
        "detail": "",
        "seq": None,
        "records": len(records),
        "head": None,
        "candidate_started": False,
        "close_reason": None,
        "unknown_outcomes": 0,
    }
    try:
        try:
            validate_session(session)
        except SessionError as exc:
            _fail("schema", f"session: {exc}")
        keys = session["keys"]
        if not verify_session_signature(
            session, session_signature, keys["issuer_cert_pem"]
        ):
            _fail("signature", "the session signature does not verify")
        issuer = x509.load_pem_x509_certificate(keys["issuer_cert_pem"].encode("ascii"))
        if spki_sha256(issuer) != keys["issuer_spki_sha256"]:
            _fail("signature", "issuer_spki_sha256 is not the issuer certificate's")
        digest = session_sha256(session)
        seqs = []
        for entry in records:
            record = entry.get("record") if isinstance(entry, Mapping) else None
            seqs.append(record.get("seq") if isinstance(record, Mapping) else None)
        if len({repr(seq) for seq in seqs}) != len(seqs):
            _fail("fork", "two records share a seq")
        walk = _Walk(session)
        prev = ZERO_SHA256
        plain = []
        for index, entry in enumerate(records):
            if not isinstance(entry, Mapping) or set(entry) != {"record", "signature"}:
                _fail("schema", "a transcript entry is {record, signature}", index)
            record, signature = entry["record"], entry["signature"]
            try:
                validate_record(record, sandbox_id=session["sandbox_id"])
            except SessionError as exc:
                _fail("schema", str(exc), index)
            if record["seq"] != index:
                _fail("chain_break", f"seq {record['seq']} at position {index}", index)
            if (
                record["sandbox_id"] != session["sandbox_id"]
                or record["session_sha256"] != digest
            ):
                _fail("chain_break", "the record names another session", index)
            if record["prev_sha256"] != prev:
                _fail("chain_break", "prev_sha256 does not link", index)
            if not verify_record_signature(
                record, signature, keys["transcript_ed25519"]
            ):
                _fail("signature", "the record signature does not verify", index)
            walk.step(record)
            plain.append(record)
            prev = record_link(record, signature)
            result["head"] = {"seq": record["seq"], "sha256": prev}
        _check_bootstrap_shape(plain)
        result["candidate_started"] = walk.candidate_started
        result["unknown_outcomes"] = walk.unknown_outcomes
        if walk.close_stage == "done":
            result["state"] = "complete"
            result["close_reason"] = plain[-1]["data"]["reason"]
        else:
            result["state"] = "incomplete"
    except BundleFailure as exc:
        result.update(
            {
                "state": "invalid",
                "failure": exc.failure,
                "detail": exc.detail,
                "seq": exc.seq,
            }
        )
    return result


# =============================================================================================
# Hosted runs: session v2 and record v2, for role ``runner`` only. Every v1 function and constant
# above is unchanged; a session is dispatched on its signed ``schema`` string, and a v1 session
# never carries ``run_spec_sha256``, ``keys.key_release_x25519`` or ``egress.api_endpoint`` (not
# even as null).
# =============================================================================================

SESSION_SCHEMA_V2 = "chutes.sandbox-session.v2"
RECORD_SCHEMA_V2 = "chutes.sandbox-record.v2"
RUNNER_ROLE = "runner"
RUNNER_POSTURE_VERSION = "runner-posture-v1"
RUNNER_REPOSITORY_PREFIX = "sandbox/runner/"
RUNNER_SOCKET_PATH = "/run/chutes-runner/sandboxd.sock"
# The runner's process is fixed by measured code; the payload's must be empty.
RUNNER_ARGV = ("/usr/local/bin/chutes-runner-td",)
RUNNER_USER = "runner"
RUNNER_WORKDIR = "/work"
RUNNER_PROCESS_ENV = {
    "HF_DATASETS_OFFLINE": "1",
    "HF_HUB_OFFLINE": "1",
    "HOME": "/work",
    "LITELLM_LOCAL_MODEL_COST_MAP": "True",
}
SESSION_KEYS_V2 = SESSION_KEYS + ("run_spec_sha256",)
SESSION_EGRESS_KEYS_V2 = SESSION_EGRESS_KEYS + ("api_endpoint",)
SESSION_KEY_KEYS_V2 = SESSION_KEY_KEYS + ("key_release_x25519",)
SESSION_PROCESS_KEYS_V2 = ("requested", "effective", "argv")
RUNNER_POSTURE_KEYS = POSTURE_KEYS + ("read_only_root", "runner_socket")
API_ENDPOINT_KEYS = ("address", "port")
RUNNER_PLAN_KEYS = ("schema", "setup", "agent", "grading")
RUNNER_PLAN_SCHEMA = "chutes.sandbox-egress-plan.v1"
# The fixed provider host per provider; the runner code fixes the URL.
PROVIDER_HOSTS = {"chutes": "llm.chutes.ai", "openrouter": "openrouter.ai"}
PROVIDERS = tuple(PROVIDER_HOSTS)
# The hosts of a model run's runner plan per provider, sorted, each on 443 (the runner VM fetches
# everything it checks itself). A chutes run also reaches Chutes' inference API (the measurement
# list, chute and instance evidence, the instance listing, E2EE invoke), NVIDIA's attestation
# service (the GPU verdict and its key set) and Intel's PCS (the DCAP collateral and the root CA
# CRL). PROVIDER_HOSTS stays the model host the runner code and J6 use; only a runner's plan names
# these.
RUNNER_PLAN_HOSTS = {
    "chutes": (
        "api.chutes.ai",
        "api.trustedservices.intel.com",
        "certificates.trustedservices.intel.com",
        "llm.chutes.ai",
        "nras.attestation.nvidia.com",
    ),
    "openrouter": ("openrouter.ai",),
}
_X25519_HEX = re.compile(r"[0-9a-f]{64}")


def runner_process_effective() -> dict:
    """The fixed effective process of every runner session (``process.effective``)."""
    return process_summary(RUNNER_USER, RUNNER_WORKDIR, RUNNER_PROCESS_ENV)


def runner_process_requested() -> dict:
    """``process.requested`` of a runner session: the empty request (SL-07 payload v2)."""
    return process_summary(None, None, {})


def runner_plan(provider: str | None, judge_provider: str | None = None) -> dict:
    """SL-12's runner plan: one phase (``agent``), exactly the provider's ``RUNNER_PLAN_HOSTS``
    on 443 in that order for a model run, ``{allow: []}`` for an oracle run (``provider`` None).
    Shared wave 6: a QA run whose judge is on the other provider (``judge_provider`` a provider
    other than ``provider``) reaches both providers' hosts, their union sorted, whichever is the
    model's; a judge on the model's provider changes nothing."""
    if provider is None:
        allow: list = []
    elif judge_provider is None or judge_provider == provider:
        allow = [{"host": host, "ports": [443]} for host in RUNNER_PLAN_HOSTS[provider]]
    else:
        hosts = sorted(set(RUNNER_PLAN_HOSTS[provider]) | set(RUNNER_PLAN_HOSTS[judge_provider]))
        allow = [{"host": host, "ports": [443]} for host in hosts]
    return {
        "schema": RUNNER_PLAN_SCHEMA,
        "setup": None,
        "agent": {"allow": allow},
        "grading": None,
    }


def runner_plans() -> tuple:
    """Every runner plan a runner session may carry: each provider's, the dual-provider plan
    (both providers' hosts, shared wave 6) and the oracle run's (empty)."""
    first, second = PROVIDERS
    return (
        *(runner_plan(provider) for provider in PROVIDERS),
        runner_plan(first, second),
        runner_plan(None),
    )


def run_providers(spec: Any) -> tuple:
    """The providers a run's runner calls (shared wave 6): ``(model provider,)`` for a model run,
    ``(model provider, judge provider)`` for a QA run whose ``qa.judge.provider`` is another
    provider (a dual-provider run), ``()`` for an oracle run or a spec without a model."""
    model = _dig(spec, "model", "provider")
    if model not in PROVIDERS:
        return ()
    judge = _dig(spec, "qa", "judge", "provider")
    return (model, judge) if judge in PROVIDERS and judge != model else (model,)


def dual_provider_run(spec: Any) -> bool:
    """A run whose QA judge is on another provider than its model, both named."""
    return len(run_providers(spec)) == 2


def runner_plan_for_spec(spec: Any) -> dict:
    """The runner plan a run spec's runner TD carries: ``runner_plan`` of its providers."""
    return runner_plan(*run_providers(spec)) if run_providers(spec) else runner_plan(None)


def runner_plan_refusal(plan: Any, spec: Any) -> str | None:
    """None when ``plan`` is exactly the plan the run spec's runner TD carries
    (``runner_plan_for_spec``, compared as canonical JSON); else ``runner_plan_mismatch``: a
    dual-provider plan on a single-provider run, one provider's plan on a dual-provider run, any
    other plan. The cross-check's J8 and the API's runner session check hold a runner session's
    ``egress.plan`` to its run spec by it."""
    try:
        same = canonical(plan) == canonical(runner_plan_for_spec(spec))
    except (SessionError, TypeError, ValueError):
        same = False
    return None if same else "runner_plan_mismatch"


def _runner_plan_ok(plan: Any, where: str) -> None:
    """A runner's plan is exactly one of ``runner_plans()`` (each provider's, the dual-provider
    plan, the oracle run's), compared as canonical JSON (so its rules' order, an integer's type and
    every key count); no other form, the earlier one-host chutes plan included, is accepted. Which
    of them a run takes is its spec's (``runner_plan_refusal``)."""
    _keys(plan, RUNNER_PLAN_KEYS, where)
    _require(plan["schema"] == RUNNER_PLAN_SCHEMA, f"{where}.schema")
    _require(plan["setup"] is None and plan["grading"] is None, f"{where}: one phase")
    _keys(plan["agent"], ("allow",), f"{where}.agent")
    try:
        sent = canonical(plan)
    except (TypeError, ValueError) as exc:
        raise SessionError(f"{where} is not canonical JSON") from exc
    expected = {canonical(item) for item in runner_plans()}
    _require(
        sent in expected,
        f"{where}.agent.allow is a provider's runner hosts on 443, both providers', or empty",
    )


def api_endpoint_ok(endpoint: Any, where: str = "api_endpoint") -> Mapping[str, Any]:
    """``{address, port}``: an IPv4 address literal and a TCP port."""
    _keys(endpoint, API_ENDPOINT_KEYS, where)
    try:
        ipaddress.IPv4Address(endpoint["address"])
    except (ValueError, TypeError) as exc:
        raise SessionError(f"{where}.address is an IPv4 address") from exc
    _require(
        type(endpoint["port"]) is int and 1 <= endpoint["port"] <= 65535,
        f"{where}.port",
    )
    return endpoint


def api_endpoint_dest(endpoint: Mapping[str, Any]) -> str:
    """The ``dest`` a relay record names for this endpoint: ``"<address>:<port>"``."""
    return f"{endpoint['address']}:{endpoint['port']}"


def validate_session_v2(session: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-session.v2`` schema (role ``runner`` only). Raises
    SessionError. Every field shared with v1 keeps v1's rule unless a runner rule fixes it.
    """
    _keys(session, SESSION_KEYS_V2, "session")
    _require(session["schema"] == SESSION_SCHEMA_V2, "session.schema")
    _require(is_uuid4(session["sandbox_id"]), "session.sandbox_id is a lowercase uuid4")
    _require(
        isinstance(session["run_id"], str) and 1 <= len(session["run_id"]) <= 128,
        "session.run_id names the run",
    )
    _require(session["trial_id"] is None, "session.trial_id is null")
    _require(session["role"] == RUNNER_ROLE, "session.role is runner")
    _require(session["caller_kind"] == "runner", "session.caller_kind is runner")
    _hex(session["run_spec_sha256"], "session.run_spec_sha256")
    _hex(session["start_request_sha256"], "session.start_request_sha256")
    _hex(session["service_nonce"], "session.service_nonce")
    _str(session["server_id"], "session.server_id", max_len=128)
    _str(session["measurement_name"], "session.measurement_name", max_len=256)
    _int(session["enrollment_generation"], "session.enrollment_generation", minimum=1)
    _str(session["release_id"], "session.release_id", max_len=128)
    for name, value in CONSTANT_FIELDS.items():
        _require(session[name] == value, f"session.{name}")
    image = _keys(session["task_image"], TASK_IMAGE_KEYS, "session.task_image")
    _str(image["mirror"], "session.task_image.mirror", max_len=255)
    _require(
        isinstance(image["repository"], str)
        and image["repository"].startswith(RUNNER_REPOSITORY_PREFIX)
        and len(image["repository"]) > len(RUNNER_REPOSITORY_PREFIX),
        "session.task_image.repository is sandbox/runner/<harness>",
    )
    _require(
        isinstance(image["manifest_digest"], str)
        and _DIGEST.fullmatch(image["manifest_digest"]) is not None,
        "session.task_image.manifest_digest",
    )
    _require(image["platform"] == "linux/amd64", "session.task_image.platform")
    _hex(image["mirror_ca_sha256"], "session.task_image.mirror_ca_sha256")
    _hex(
        image["build_record_sha256"],
        "session.task_image.build_record_sha256 (the runner build record)",
    )
    _require(
        image["upstream_reference"] is None, "session.task_image.upstream_reference"
    )
    process = _keys(session["process"], SESSION_PROCESS_KEYS_V2, "session.process")
    _require(
        process["requested"] == runner_process_requested(),
        "session.process.requested is the empty request",
    )
    _require(
        process["effective"] == runner_process_effective(),
        "session.process.effective is the fixed runner process",
    )
    _require(process["argv"] == list(RUNNER_ARGV), "session.process.argv")
    runtime = _keys(session["runtime"], RUNTIME_KEYS, "session.runtime")
    _hex(runtime["runtime_policy_sha256"], "session.runtime.runtime_policy_sha256")
    _require(
        runtime["storage_mode"] == "tmpfs", "session.runtime.storage_mode is tmpfs"
    )
    _int(runtime["tmpfs_bytes"], "session.runtime.tmpfs_bytes", minimum=1)
    posture = _keys(session["posture"], RUNNER_POSTURE_KEYS, "session.posture")
    _require(posture["version"] == RUNNER_POSTURE_VERSION, "session.posture.version")
    _str(posture["uid_map"], "session.posture.uid_map")
    _str(posture["gid_map"], "session.posture.gid_map")
    _require(posture["capabilities"] == [], "session.posture.capabilities is empty")
    _require(posture["no_new_privileges"] is True, "session.posture.no_new_privileges")
    _hex(posture["seccomp_sha256"], "session.posture.seccomp_sha256")
    _require(posture["healthcheck"] == "disabled", "session.posture.healthcheck")
    _require(
        posture["maintenance_access"] is False, "session.posture.maintenance_access"
    )
    _require(posture["read_only_root"] is True, "session.posture.read_only_root")
    _require(
        posture["runner_socket"] == RUNNER_SOCKET_PATH, "session.posture.runner_socket"
    )
    egress = _keys(session["egress"], SESSION_EGRESS_KEYS_V2, "session.egress")
    _runner_plan_ok(egress["plan"], "session.egress.plan")
    _require(
        egress["plan_sha256"] == canonical_sha256(egress["plan"]),
        "session.egress.plan_sha256",
    )
    _require(egress["mechanism"] == EGRESS_MECHANISM, "session.egress.mechanism")
    upstreams = egress["dns_upstreams"]
    _require(isinstance(upstreams, list) and upstreams, "session.egress.dns_upstreams")
    _hex(
        egress["platform_endpoints_sha256"], "session.egress.platform_endpoints_sha256"
    )
    _hex(egress["ca_bundle_sha256"], "session.egress.ca_bundle_sha256")
    api_endpoint_ok(egress["api_endpoint"], "session.egress.api_endpoint")
    keys = _keys(session["keys"], SESSION_KEY_KEYS_V2, "session.keys")
    _hex(keys["transcript_ed25519"], "session.keys.transcript_ed25519")
    for name in (
        "serving_leaf_spki_sha256",
        "client_spki_sha256",
        "issuer_spki_sha256",
    ):
        _hex(keys[name], f"session.keys.{name}")
    _str(keys["issuer_cert_pem"], "session.keys.issuer_cert_pem", max_len=16384)
    _require(
        isinstance(keys["key_release_x25519"], str)
        and _X25519_HEX.fullmatch(keys["key_release_x25519"]) is not None,
        "session.keys.key_release_x25519 is 32 bytes as lowercase hex",
    )
    for name in ("agent_version", "sandboxd_version"):
        _str(session[name], f"session.{name}", max_len=128)
    _hex(session["egress_service_sha256"], "session.egress_service_sha256")
    _require(
        isinstance(session["issued_at"], str)
        and _WALL_TIME.fullmatch(session["issued_at"]) is not None,
        "session.issued_at",
    )
    _int(session["monotonic_anchor_ns"], "session.monotonic_anchor_ns")
    _int(session["lifetime_max_seconds"], "session.lifetime_max_seconds", minimum=1)
    _require(
        session["lifetime_max_seconds"] <= 86400,
        "session.lifetime_max_seconds <= 86400",
    )
    _int(
        session["bootstrap_deadline_seconds"],
        "session.bootstrap_deadline_seconds",
        minimum=1,
    )
    _require(
        session["bootstrap_deadline_seconds"] <= 600,
        "session.bootstrap_deadline_seconds <= 600",
    )
    canonical(session)
    return session


def validate_any_session(session: Any) -> Mapping[str, Any]:
    """Dispatch on the signed ``schema`` string: v1 (console, agent, grader), v2 (runner), v3
    (every role), v4 (every role) or v5 (the OpenShell variant's console and agent)."""
    _require(isinstance(session, Mapping), "session is an object")
    schema = session.get("schema")
    if schema == SESSION_SCHEMA:
        return validate_session(session)
    if schema == SESSION_SCHEMA_V2:
        return validate_session_v2(session)
    if schema == SESSION_SCHEMA_V3:
        return validate_session_v3(session)
    if schema == SESSION_SCHEMA_V4:
        return validate_session_v4(session)
    if schema == SESSION_SCHEMA_V5:
        return validate_session_v5(session)
    raise SessionError("session.schema is not v1, v2, v3 or v4, nor the variant's v5")


def session_is_v2(session: Mapping[str, Any]) -> bool:
    return isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V2


# =============================================================================================
# Session v3 and record v3 for every role, runner included, and runtime policy v2. v3 is
# one closed, TEE-agnostic schema per document: ``tee_type`` (``tdx`` or ``sev-snp``) with a
# ``platform`` block, the ``resources`` the TD read back, the runner-only keys present for every
# role (null where they do not apply) and one egress ``policy_sha256``. The quote binding and the
# signature domains are unchanged. Every v1 and v2 function above keeps its behaviour, so stored
# v1/v2 evidence still verifies; a document is dispatched on its signed ``schema`` string.
# =============================================================================================

SESSION_SCHEMA_V3 = "chutes.sandbox-session.v3"
RECORD_SCHEMA_V3 = "chutes.sandbox-record.v3"
RUNTIME_SCHEMA_V2 = "chutes.sandbox-runtime.v2"
TEE_TYPES_V3 = ("tdx", "sev-snp")
ROLES_V3 = ROLES + (RUNNER_ROLE,)
# (tee_type, machine_type) -> vcpus. A future shape adds a row; it never widens one.
SHAPES_V3 = {("tdx", "c3-standard-4"): 4, ("sev-snp", "n2d-standard-4"): 4}
# The TDX module fixes the guest TSC; GCP N2D is Milan, without Secure TSC.
TSC_PROTECTION_V3 = {"tdx": "tdx-module", "sev-snp": "none"}
SESSION_KEYS_V3 = (
    "schema",
    "sandbox_id",
    "run_id",
    "trial_id",
    "role",
    "caller_kind",
    "start_request_sha256",
    "service_nonce",
    "server_id",
    "measurement_name",
    "enrollment_generation",
    "release_id",
    "provider",
    "tee_type",
    "platform",
    "task_image",
    "process",
    "runtime",
    "resources",
    "posture",
    "egress",
    "keys",
    "agent_version",
    "sandboxd_version",
    "egress_service_sha256",
    "issued_at",
    "monotonic_anchor_ns",
    "lifetime_max_seconds",
    "bootstrap_deadline_seconds",
    "run_spec_sha256",
)
PLATFORM_KEYS = (
    "clocksource",
    "machine_type",
    "mem_total_bytes",
    "tsc_protection",
    "vcpus",
)
RESOURCE_KEYS = (
    "control_reserve",
    "cpu",
    "limits",
    "memory",
    "output",
    "pids_max",
    "storage",
)
RESOURCE_STORAGE_KEYS = ("mode", "scratch_total_bytes", "tmpfs_bytes")
SESSION_EGRESS_KEYS_V3 = SESSION_EGRESS_KEYS_V2 + ("policy_sha256",)
SESSION_KEY_KEYS_V3 = SESSION_KEY_KEYS_V2
# The constants of the ``resources`` block: CPU 0 and 4 GiB stay the control
# plane's; the app runs on CPUs 1-3 with a 100 ms CFS period; sandboxd's exec and upload bounds.
CONTROL_RESERVE_V3 = {"cpus": "0", "memory_bytes": 4 * 1024**3}
APP_CPUSET_V3 = "1-3"
CPU_PERIOD_US_V3 = 100000
RESOURCE_LIMITS_V3 = {
    "exec_timeout_max_seconds": 86400,
    "upload_body_max_bytes": 64 * 1024**2,
    "upload_expanded_max_bytes": 256 * 1024**2,
    "upload_members_max": 65536,
}
MAX_SESSION_BYTES_V3 = 65536
_CLOCKSOURCE = re.compile(r"[ -~]{1,32}")

# Runtime policy v2: v1's policy without ``shape`` (the shape is the session's
# ``platform``); one pair serves both TEEs. v1 sessions keep ``RUNTIME_POLICIES`` for reading.
_RUNTIME_TMPFS_V2: dict[str, Any] = {
    "schema": RUNTIME_SCHEMA_V2,
    "app": {"cpu_millis": 3000, "memory_bytes": 10737418240, "pids_max": 4096},
    "storage": {"mode": "tmpfs", "tmpfs_bytes": 8589934592},
    "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
}
RUNTIME_POLICIES_V2: dict[str, dict[str, Any]] = {
    "tmpfs": _RUNTIME_TMPFS_V2,
    "scratch": {**_RUNTIME_TMPFS_V2, "storage": {"mode": "scratch", "tmpfs_bytes": 0}},
}


def resources_from_policy(
    policy: Mapping[str, Any], *, scratch_total_bytes: int | None
) -> dict:
    """The session's ``resources`` block for a runtime policy: its app limits,
    output and storage plus the code constants. ``scratch_total_bytes`` is null in tmpfs mode and
    an integer >= 1 (the scratch filesystem's ``f_blocks * f_frsize``) in scratch mode; anything
    else raises SessionError."""
    app, storage = policy["app"], policy["storage"]
    if storage["mode"] == "tmpfs":
        _require(
            scratch_total_bytes is None, "scratch_total_bytes is null in tmpfs mode"
        )
    else:
        _int(scratch_total_bytes, "scratch_total_bytes in scratch mode", minimum=1)
    return {
        "control_reserve": dict(CONTROL_RESERVE_V3),
        "cpu": {
            "cpuset": APP_CPUSET_V3,
            "period_us": CPU_PERIOD_US_V3,
            "quota_millis": app["cpu_millis"],
        },
        "limits": dict(RESOURCE_LIMITS_V3),
        "memory": {"max_bytes": app["memory_bytes"], "swap_max_bytes": 0},
        "output": dict(policy["output"]),
        "pids_max": app["pids_max"],
        "storage": {
            "mode": storage["mode"],
            "scratch_total_bytes": scratch_total_bytes,
            "tmpfs_bytes": storage["tmpfs_bytes"],
        },
    }


def egress_policy_sha256(session: Mapping[str, Any]) -> str:
    """The one network-policy digest a receipt names: the canonical sha256 of
    the session's egress plan digest, platform endpoints, CA bundle, DNS upstreams, API endpoint
    and egress service, under the ``netns-broker-v1`` mechanism. Validators recompute it.
    """
    egress = session["egress"]
    return canonical_sha256(
        {
            "api_endpoint": egress["api_endpoint"],
            "ca_bundle_sha256": egress["ca_bundle_sha256"],
            "dns_upstreams": egress["dns_upstreams"],
            "mechanism": EGRESS_MECHANISM,
            "plan_sha256": egress["plan_sha256"],
            "platform_endpoints_sha256": egress["platform_endpoints_sha256"],
            "service_sha256": session["egress_service_sha256"],
        }
    )


def session_version(session: Any) -> int:
    """1, 2, 3, 4 or 5 from the signed ``schema`` string; SessionError for anything else."""
    schema = session.get("schema") if isinstance(session, Mapping) else None
    versions = {
        SESSION_SCHEMA: 1,
        SESSION_SCHEMA_V2: 2,
        SESSION_SCHEMA_V3: 3,
        SESSION_SCHEMA_V4: 4,
        SESSION_SCHEMA_V5: 5,
    }
    if isinstance(schema, str) and schema in versions:
        return versions[schema]
    raise SessionError("session.schema is not v1, v2, v3 or v4, nor the variant's v5")


def runner_session(session: Any) -> bool:
    """Whether a session heads a runner TD's chain (``RunnerChainWalk``): every v2 session, and
    a v3, v4 or v5 session with role ``runner`` (v5: an OpenShell variant run's runner). It
    replaces ``session_is_v2`` as "is this a runner chain"; ``session_is_v2`` stays."""
    if not isinstance(session, Mapping):
        return False
    schema = session.get("schema")
    return schema == SESSION_SCHEMA_V2 or (
        schema in (SESSION_SCHEMA_V3, SESSION_SCHEMA_V4, SESSION_SCHEMA_V5)
        and session.get("role") == RUNNER_ROLE
    )


def _v3_ids_ok(session: Mapping[str, Any]) -> None:
    role = session["role"]
    _require(role in ROLES_V3, "session.role")
    _require(
        session["caller_kind"] == ("password" if role == "console" else "runner"),
        "session.caller_kind is password for console and runner otherwise",
    )
    run_id, trial_id = session["run_id"], session["trial_id"]
    if role == "console":
        _require(run_id is None and trial_id is None, "a console names no run or trial")
    else:
        _require(
            isinstance(run_id, str) and 1 <= len(run_id) <= 128,
            "session.run_id names the run",
        )
        if role == RUNNER_ROLE:
            _require(trial_id is None, "session.trial_id is null for the runner")
        else:
            _require(
                isinstance(trial_id, str) and 1 <= len(trial_id) <= 128,
                "session.trial_id names the trial",
            )
    if role == RUNNER_ROLE:
        _hex(session["run_spec_sha256"], "session.run_spec_sha256")
    else:
        _require(session["run_spec_sha256"] is None, "session.run_spec_sha256 is null")


def _v3_platform_ok(session: Mapping[str, Any], policy: Mapping[str, Any]) -> None:
    _require(session["provider"] == "gcp", "session.provider")
    tee = session["tee_type"]
    _require(tee in TEE_TYPES_V3, "session.tee_type is tdx or sev-snp")
    platform = _keys(session["platform"], PLATFORM_KEYS, "session.platform")
    _require(
        isinstance(platform["clocksource"], str)
        and _CLOCKSOURCE.fullmatch(platform["clocksource"]) is not None,
        "session.platform.clocksource is 1..32 printable characters",
    )
    machine = platform["machine_type"]
    _require(
        isinstance(machine, str) and (tee, machine) in SHAPES_V3,
        "session.platform.machine_type is a shape of the session's TEE",
    )
    _int(platform["vcpus"], "session.platform.vcpus", minimum=1)
    _require(
        platform["vcpus"] == SHAPES_V3[(tee, machine)],
        "session.platform.vcpus is the shape's",
    )
    _require(
        platform["tsc_protection"] == TSC_PROTECTION_V3[tee],
        "session.platform.tsc_protection is the TEE's",
    )
    _int(platform["mem_total_bytes"], "session.platform.mem_total_bytes", minimum=1)
    _require(
        platform["mem_total_bytes"]
        >= policy["app"]["memory_bytes"] + CONTROL_RESERVE_V3["memory_bytes"],
        "session.platform.mem_total_bytes covers the app and the control reserve",
    )


def _v3_runtime_policy(session: Mapping[str, Any]) -> Mapping[str, Any]:
    """The static runtime policy v2 the session's ``runtime`` names (exactly)."""
    runtime = _keys(session["runtime"], RUNTIME_KEYS, "session.runtime")
    mode = runtime["storage_mode"]
    _require(
        isinstance(mode, str) and mode in RUNTIME_POLICIES_V2,
        "session.runtime.storage_mode",
    )
    if session["role"] == RUNNER_ROLE:
        _require(mode == "tmpfs", "session.runtime.storage_mode is tmpfs")
    policy = RUNTIME_POLICIES_V2[mode]
    _require(
        _same(
            runtime,
            {
                "runtime_policy_sha256": canonical_sha256(policy),
                "storage_mode": mode,
                "tmpfs_bytes": policy["storage"]["tmpfs_bytes"],
            },
        ),
        "session.runtime is a static runtime policy v2",
    )
    return policy


def _v3_resources_ok(session: Mapping[str, Any], policy: Mapping[str, Any]) -> None:
    resources = _keys(session["resources"], RESOURCE_KEYS, "session.resources")
    storage = _keys(
        resources["storage"], RESOURCE_STORAGE_KEYS, "session.resources.storage"
    )
    try:
        expected = resources_from_policy(
            policy, scratch_total_bytes=storage["scratch_total_bytes"]
        )
    except SessionError as exc:
        raise SessionError(f"session.resources.storage: {exc}") from None
    _require(
        _same(resources, expected),
        "session.resources equal the static policy of the storage mode",
    )


def _v3_task_image_ok(image: Any, role: str) -> None:
    image = _keys(image, TASK_IMAGE_KEYS, "session.task_image")
    _str(image["mirror"], "session.task_image.mirror", max_len=255)
    repository = image["repository"]
    if role == RUNNER_ROLE:
        _require(
            isinstance(repository, str)
            and repository.startswith(RUNNER_REPOSITORY_PREFIX)
            and len(repository) > len(RUNNER_REPOSITORY_PREFIX),
            "session.task_image.repository is sandbox/runner/<harness>",
        )
    else:
        _require(
            isinstance(repository, str) and repository.startswith("sandbox/"),
            "session.task_image.repository",
        )
    _require(
        isinstance(image["manifest_digest"], str)
        and _DIGEST.fullmatch(image["manifest_digest"]) is not None,
        "session.task_image.manifest_digest",
    )
    _require(image["platform"] == "linux/amd64", "session.task_image.platform")
    _hex(image["mirror_ca_sha256"], "session.task_image.mirror_ca_sha256")
    if role == RUNNER_ROLE:
        _hex(
            image["build_record_sha256"],
            "session.task_image.build_record_sha256 (the runner build record)",
        )
        _require(
            image["upstream_reference"] is None,
            "session.task_image.upstream_reference",
        )
    else:
        _hex(
            image["build_record_sha256"],
            "session.task_image.build_record_sha256",
            nullable=True,
        )
        _str(
            image["upstream_reference"],
            "session.task_image.upstream_reference",
            nullable=True,
        )


def _v3_process_ok(process: Any, role: str) -> None:
    process = _keys(process, SESSION_PROCESS_KEYS_V2, "session.process")
    if role == RUNNER_ROLE:
        _require(
            process["requested"] == runner_process_requested(),
            "session.process.requested is the empty request",
        )
        _require(
            process["effective"] == runner_process_effective(),
            "session.process.effective is the fixed runner process",
        )
        _require(process["argv"] == list(RUNNER_ARGV), "session.process.argv")
        return
    _process_summary_ok(process["requested"], "session.process.requested")
    _process_summary_ok(process["effective"], "session.process.effective")
    _require(
        isinstance(process["effective"]["user"], str)
        and isinstance(process["effective"]["workdir"], str),
        "session.process.effective holds the resolved user and workdir",
    )
    _require(process["argv"] is None, "session.process.argv is null")


def _v3_posture_ok(posture: Any, role: str) -> None:
    runner = role == RUNNER_ROLE
    posture = _keys(
        posture, RUNNER_POSTURE_KEYS if runner else POSTURE_KEYS, "session.posture"
    )
    _require(
        posture["version"] == (RUNNER_POSTURE_VERSION if runner else POSTURE_VERSION),
        "session.posture.version",
    )
    _str(posture["uid_map"], "session.posture.uid_map")
    _str(posture["gid_map"], "session.posture.gid_map")
    caps = posture["capabilities"]
    if runner:
        _require(caps == [], "session.posture.capabilities is empty")
    else:
        _require(
            isinstance(caps, list)
            and all(isinstance(cap, str) for cap in caps)
            and caps == sorted(set(caps)),
            "session.posture.capabilities",
        )
    _require(posture["no_new_privileges"] is True, "session.posture.no_new_privileges")
    _hex(posture["seccomp_sha256"], "session.posture.seccomp_sha256")
    _require(posture["healthcheck"] == "disabled", "session.posture.healthcheck")
    _require(
        posture["maintenance_access"] is False, "session.posture.maintenance_access"
    )
    if runner:
        _require(posture["read_only_root"] is True, "session.posture.read_only_root")
        _require(
            posture["runner_socket"] == RUNNER_SOCKET_PATH,
            "session.posture.runner_socket",
        )


def _v3_egress_ok(session: Mapping[str, Any]) -> None:
    runner = session["role"] == RUNNER_ROLE
    egress = _keys(session["egress"], SESSION_EGRESS_KEYS_V3, "session.egress")
    if runner:
        _runner_plan_ok(egress["plan"], "session.egress.plan")
        api_endpoint_ok(egress["api_endpoint"], "session.egress.api_endpoint")
    else:
        _require(isinstance(egress["plan"], Mapping), "session.egress.plan")
        _require(egress["api_endpoint"] is None, "session.egress.api_endpoint is null")
    _require(
        egress["plan_sha256"] == canonical_sha256(egress["plan"]),
        "session.egress.plan_sha256",
    )
    _require(egress["mechanism"] == EGRESS_MECHANISM, "session.egress.mechanism")
    upstreams = egress["dns_upstreams"]
    _require(
        isinstance(upstreams, list) and bool(upstreams), "session.egress.dns_upstreams"
    )
    _hex(
        egress["platform_endpoints_sha256"], "session.egress.platform_endpoints_sha256"
    )
    _hex(egress["ca_bundle_sha256"], "session.egress.ca_bundle_sha256")
    _hex(session["egress_service_sha256"], "session.egress_service_sha256")
    _require(
        egress["policy_sha256"] == egress_policy_sha256(session),
        "session.egress.policy_sha256 is the recomputed network policy digest",
    )


def _v3_keys_ok(keys: Any, role: str) -> None:
    keys = _keys(keys, SESSION_KEY_KEYS_V3, "session.keys")
    _hex(keys["transcript_ed25519"], "session.keys.transcript_ed25519")
    for name in (
        "serving_leaf_spki_sha256",
        "client_spki_sha256",
        "issuer_spki_sha256",
    ):
        _hex(keys[name], f"session.keys.{name}")
    _str(keys["issuer_cert_pem"], "session.keys.issuer_cert_pem", max_len=16384)
    if role == RUNNER_ROLE:
        _require(
            isinstance(keys["key_release_x25519"], str)
            and _X25519_HEX.fullmatch(keys["key_release_x25519"]) is not None,
            "session.keys.key_release_x25519 is 32 bytes as lowercase hex",
        )
    else:
        _require(
            keys["key_release_x25519"] is None,
            "session.keys.key_release_x25519 is null",
        )


def _v3_typed(where: str, check: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """``check`` over untrusted JSON, for a v3 entry point. The v1 and v2 rules v3 reuses
    (unchanged) sort and hash list items, which raises TypeError on an unhashable or mixed-type
    item; a v3 entry point answers SessionError for every malformed value, so the TypeError is
    a SessionError (``schema`` in a bundle check), never an exception out of the verifier.
    """
    try:
        return check(*args, **kwargs)
    except TypeError as exc:
        raise SessionError(f"{where}: a value of the wrong JSON type ({exc})") from None


def validate_session_v3(session: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-session.v3`` schema, every role. Raises
    SessionError, for a value of the wrong JSON type anywhere too. Fields shared with v1 keep
    v1's rules, the runner's keep v2's; ``platform`` is a shape of the session's TEE;
    ``runtime`` names a static runtime policy v2 and ``resources`` equal that policy's;
    ``egress.policy_sha256`` is recomputed; the runner-only keys are null for every other role;
    the canonical session is at most 64 KiB."""
    return _v3_typed("session", _session_v3_ok, session)


def _session_v3_ok(session: Any) -> Mapping[str, Any]:
    _keys(session, SESSION_KEYS_V3, "session")
    _require(session["schema"] == SESSION_SCHEMA_V3, "session.schema")
    _require(is_uuid4(session["sandbox_id"]), "session.sandbox_id is a lowercase uuid4")
    _v3_ids_ok(session)
    role = session["role"]
    _hex(session["start_request_sha256"], "session.start_request_sha256")
    _hex(session["service_nonce"], "session.service_nonce")
    _str(session["server_id"], "session.server_id", max_len=128)
    _str(session["measurement_name"], "session.measurement_name", max_len=256)
    _int(session["enrollment_generation"], "session.enrollment_generation", minimum=1)
    _str(session["release_id"], "session.release_id", max_len=128)
    policy = _v3_runtime_policy(session)
    _v3_platform_ok(session, policy)
    _v3_resources_ok(session, policy)
    _v3_task_image_ok(session["task_image"], role)
    _v3_process_ok(session["process"], role)
    _v3_posture_ok(session["posture"], role)
    _v3_egress_ok(session)
    _v3_keys_ok(session["keys"], role)
    for name in ("agent_version", "sandboxd_version"):
        _str(session[name], f"session.{name}", max_len=128)
    _require(
        isinstance(session["issued_at"], str)
        and _WALL_TIME.fullmatch(session["issued_at"]) is not None,
        "session.issued_at",
    )
    _int(session["monotonic_anchor_ns"], "session.monotonic_anchor_ns")
    _int(session["lifetime_max_seconds"], "session.lifetime_max_seconds", minimum=1)
    _require(
        session["lifetime_max_seconds"] <= 86400,
        "session.lifetime_max_seconds <= 86400",
    )
    _int(
        session["bootstrap_deadline_seconds"],
        "session.bootstrap_deadline_seconds",
        minimum=1,
    )
    _require(
        session["bootstrap_deadline_seconds"] <= 600,
        "session.bootstrap_deadline_seconds <= 600",
    )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


def _validate_runner_session(session: Any) -> Mapping[str, Any]:
    """A runner TD's session: v2, or v3, v4 or v5 with role ``runner``. Raises SessionError."""
    if isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V3:
        validate_session_v3(session)
        _require(session["role"] == RUNNER_ROLE, "session.role is runner")
        return session
    if isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V4:
        validate_session_v4(session)
        _require(session["role"] == RUNNER_ROLE, "session.role is runner")
        return session
    if isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V5:
        _require(session.get("role") == RUNNER_ROLE, "session.role is runner")
        validate_session_v5(session)
        return session
    return validate_session_v2(session)


# --- record v2: kinds, stages, observers ----------------------------------

# Runner-observed kinds and the stages each allows. ``run_deadline`` is frozen with the first
# runner format.
RUNNER_KIND_STAGES = {
    "run_open": ("event",),
    "run_limits": ("event",),
    "trial_open": ("event",),
    "sandbox_call": ("accept", "outcome"),
    "sandbox_bound": ("event",),
    "sandbox_unadmitted": ("event",),
    "model_call": ("accept", "outcome"),
    "trial_latch": ("event",),
    "run_call": ("accept", "outcome"),
    "trial_result": ("event",),
    "run_deadline": ("event",),
    "run_finish": ("event",),
}
RUNNER_KINDS = tuple(RUNNER_KIND_STAGES)
RUNNER_CALL_KINDS = ("sandbox_call", "model_call", "run_call")
# sandboxd-observed kinds of a v2 chain. A runner TD serves only begin and close as operations;
# ``runner_exit`` is its event; ``sandbox_call``/``model_call``/``run_call`` outcomes are the
# The terminal settlement of a runner accept still open at close.
SANDBOXD_KIND_STAGES_V2 = {
    "open": ("outcome",),
    "begin": ("accept", "outcome"),
    "close": ("accept", "outcome"),
    "runner_exit": ("event",),
    "egress_end": ("outcome",),
    "egress_summary": ("outcome",),
    "egress_health": ("outcome",),
    "sandbox_call": ("outcome",),
    "model_call": ("outcome",),
    "run_call": ("outcome",),
}
EGRESS_KIND_STAGES_V2 = {
    "egress_accept": ("accept",),
    "egress_end": ("outcome",),
    "egress_summary": ("outcome",),
    "egress_health": ("outcome",),
}
KIND_STAGES_V2 = {
    "runner": RUNNER_KIND_STAGES,
    "sandboxd": SANDBOXD_KIND_STAGES_V2,
    "egress": EGRESS_KIND_STAGES_V2,
}
# The runner chain of an OpenShell variant run (a v5 session with role ``runner``, record v5;
# shared wave 2, the relay's recording parity): v2's kinds plus the model
# relay's ``relay_call`` (accept, outcome; settled by sandboxd as the other call kinds). v2-v4
# runner chains keep exactly v2's tables.
RUNNER_KIND_STAGES_V5 = {**RUNNER_KIND_STAGES, "relay_call": ("accept", "outcome")}
RUNNER_CALL_KINDS_V5 = RUNNER_CALL_KINDS + ("relay_call",)
KIND_STAGES_V5_RUNNER = {
    "runner": RUNNER_KIND_STAGES_V5,
    "sandboxd": {**SANDBOXD_KIND_STAGES_V2, "relay_call": ("outcome",)},
    "egress": EGRESS_KIND_STAGES_V2,
}
# Shared wave 5: a v4 runner session's chain (record v4) also takes the
# ``qa_grade`` event, one per graded QA sample (``QA_GRADE_KEYS``). v2 and v3 runner chains keep
# v2's frozen tables; record v5 runner chains keep theirs.
QA_GRADE_KIND = "qa_grade"
RUNNER_KIND_STAGES_V4 = {**RUNNER_KIND_STAGES, QA_GRADE_KIND: ("event",)}
KIND_STAGES_V4_RUNNER = {**KIND_STAGES_V2, "runner": RUNNER_KIND_STAGES_V4}
OBSERVERS_V2 = ("sandboxd", "egress", "runner")
RECORD_STAGES_V2 = ("accept", "outcome", "event")
CLOSE_REASONS_V2 = CLOSE_REASONS + ("runner_exited",)
RUNNER_EXIT_CAUSES = ("exited", "close")
SETTLEMENT_CAUSES = ("runner_exit", "close")
SETTLEMENT_DATA_KEYS = ("call_id", "status", "settled_by", "cause")
BEGIN_ACCEPT_V2_KEYS = (
    "if_session_sha256",
    "release_sha256",
    "provider",
    "key_generation",
)
RELAY_ACCEPT_KEYS = ("conn_id", "route", "dest", "phase")
MAX_CALL_ID = 64
MAX_OPEN_ACCEPTS = 256
MAX_RUNNER_LINE_BYTES = 262144
# SL-08 operations a runner ``sandbox_call`` may name besides ``create`` and ``delete``.
RUNNER_SL08_OPS = (
    "exec",
    "process_start",
    "process_stop",
    "file_put",
    "file_get",
    "stat",
    "tar_put",
    "tar_get",
    "egress_advance",
)
RUNNER_CALL_OPS = ("create", "delete") + RUNNER_SL08_OPS
UPLOAD_OPS = ("file_put", "tar_put")
SANDBOX_CALL_STATUSES = ("completed", "failed", "refused", "outcome_unknown")
MODEL_CALL_STATUSES = ("completed", "failed", "outcome_unknown")
RUN_CALL_STATUSES = ("completed", "failed", "outcome_unknown")
RUN_CALL_ROUTES = ("trial_upsert", "result", "finish")
# ``chat`` and ``models``, then the attestation purposes of a Chutes TEE model's end-to-end
# encrypted calls (option A: the runner VM fetches everything it checks itself): Chutes'
# measurement list, chute or instance evidence, the E2E instance listing, Intel's DCAP collateral,
# NVIDIA's GPU verdict (NRAS) and its key set.
#
# Shared wave 5 appends ``judge``: a QA run's call to its judge model, through
# the judge's own gate (a chat call in form; ``JUDGE_PURPOSE``). The attestation purposes stay
# the six above it.
MODEL_CALL_PURPOSES = (
    "chat",
    "models",
    "measurements",
    "evidence",
    "e2e_instances",
    "collateral",
    "gpu_verdict",
    "gpu_keys",
    "judge",
)
ATTESTATION_PURPOSES = MODEL_CALL_PURPOSES[2:8]
JUDGE_PURPOSE = "judge"
# A model's own call (POST, a trial's, reserved, the chat e2ee form): the run's and the judge's.
CHAT_PURPOSES = ("chat", JUDGE_PURPOSE)
# Each purpose's method (the method rule is per purpose).
MODEL_CALL_METHODS = {
    "chat": "POST",
    "models": "GET",
    "measurements": "GET",
    "evidence": "GET",
    "e2e_instances": "GET",
    "collateral": "GET",
    "gpu_verdict": "POST",
    "gpu_keys": "GET",
    "judge": "POST",
}
# Shared wave 5: whose model a ``models`` or attestation call is for (``model_role``, optional on
# those accepts, present only with a value; absent means the run's model).
MODEL_ROLES = ("run", "judge")
WITHHELD_REASONS = ("secret_in_body", "body_too_large")
# Shared wave 5: ``answer_key_in_prompt``, a QA trial whose request carried a key string (nothing
# is sent).
ANSWER_KEY_IN_PROMPT = "answer_key_in_prompt"
LATCH_REASONS = (
    "secret_in_body",
    "body_too_large",
    "budget",
    "store_failed",
    "binding_mismatch",
    ANSWER_KEY_IN_PROMPT,
)
LATCH_REASONS_V3 = LATCH_REASONS[:5]
UNADMITTED_REASONS = ("not_running", "binding_mismatch", "abandoned")
TRIAL_CLASSES = ("completed", "failed", "platform_fault", "cancelled")
# Shared wave 5: the ``qa`` harness, its ``direct`` agent (one call per sample)
# and ``qa_runner`` grading; AutomationBench's function-calling agent; the
# ``separate_verifier`` grading mode.
QA_HARNESS = "qa"
DIRECT_AGENT = "direct"
AUTOMATIONBENCH_AGENT = "automationbench-api"
SEPARATE_VERIFIER = "separate_verifier"
QA_RUNNER = "qa_runner"
HARNESSES = ("harbor", QA_HARNESS)
# The values before shared wave 5, which record v2, v3 and v5 runner chains keep: only a v4
# runner chain (the standard runner of run spec v3 and v5) takes the new ones.
HARNESSES_V3 = ("harbor",)
RUN_AGENTS_V3 = ("terminus-2", "oracle")
RUN_AGENTS = (
    "terminus-2",
    "oracle",
    DIRECT_AGENT,
    AUTOMATIONBENCH_AGENT,
)
GRADING_MODES = ("shared", "patch_transfer", SEPARATE_VERIFIER, QA_RUNNER)
DEADLINE_SOURCES = ("runner_clock", "api_signal")
# The five dispositions of an error answer to an SL-08 operation.
DISPOSITIONS = (
    "not_forwarded",
    "td_unrecorded",
    "td_failed",
    "td_unknown",
    "unverified",
)
_CREATE_REQUEST_ID = re.compile(r"create:[0-9a-f]{32}")
_KEY_REQUEST_ID = re.compile(r"key:[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


def _call_id_ok(data: Mapping[str, Any], where: str) -> None:
    call_id = data.get("call_id")
    _require(
        isinstance(call_id, str) and 1 <= len(call_id) <= MAX_CALL_ID,
        f"{where}.call_id is a string of at most {MAX_CALL_ID} characters",
    )


def _settlement_ok(record: Mapping[str, Any], where: str) -> None:
    """A settlement: ``{call_id, status: outcome_unknown, settled_by: sandboxd, cause}`` only."""
    data = _keys(record["data"], SETTLEMENT_DATA_KEYS, f"{where}.data")
    _call_id_ok(data, f"{where}.data")
    _require(data["status"] == "outcome_unknown", f"{where}.data.status")
    _require(data["settled_by"] == "sandboxd", f"{where}.data.settled_by")
    _require(data["cause"] in SETTLEMENT_CAUSES, f"{where}.data.cause")


def is_settlement(record: Mapping[str, Any]) -> bool:
    """A terminal settlement: a runner call kind's outcome observed by sandboxd (in a record
    v5 runner chain ``relay_call`` is a call kind too)."""
    kinds = (
        RUNNER_CALL_KINDS_V5
        if record.get("schema") == RECORD_SCHEMA_V5
        else RUNNER_CALL_KINDS
    )
    return (
        record.get("observer") == "sandboxd"
        and record.get("op") in kinds
        and record.get("stage") == "outcome"
    )


def _v2_platform_record_ok(
    record: Mapping[str, Any], session: Mapping[str, Any], where: str
) -> None:
    """Full validation of a sandboxd- or egress-observed record of a v2 chain: v1's per-op
    rules plus the v2 deltas."""
    op, stage, data = record["op"], record["stage"], record["data"]
    sandbox_id = session["sandbox_id"]
    if is_settlement(record):
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: a settlement carries no request",
        )
        _settlement_ok(record, where)
        return
    if op in ("begin", "close"):
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        request_id = record["request_id"]
        if op == "begin":
            _require(record["caller_kind"] in CALLER_KINDS, f"{where}.caller_kind")
            _require(request_id == f"begin:{sandbox_id}", f"{where}.request_id")
            if stage == "accept":
                _keys(data, BEGIN_ACCEPT_V2_KEYS, f"{where}.data")
                _hex(data["if_session_sha256"], f"{where}.data.if_session_sha256")
                _hex(data["release_sha256"], f"{where}.data.release_sha256")
                _require(
                    data["provider"] is None or data["provider"] in PROVIDERS,
                    f"{where}.data.provider",
                )
                _int(
                    data["key_generation"],
                    f"{where}.data.key_generation",
                    minimum=1,
                    nullable=True,
                )
            else:
                _outcome_data_ok("begin", data, f"{where}.data")
            return
        _require(
            record["caller_kind"] is None or record["caller_kind"] in CALLER_KINDS,
            f"{where}.caller_kind",
        )
        _require(
            request_id in (f"close:{sandbox_id}", f"self:{sandbox_id}"),
            f"{where}.request_id",
        )
        reason = data.get("reason") if isinstance(data, Mapping) else None
        if reason == "runner_exited":
            _require(
                request_id == f"self:{sandbox_id}" and record["caller_kind"] is None,
                f"{where}: runner_exited is a TD-originated close",
            )
            # v1's rules for every other field, the v2-only reason aside.
            data = {**data, "reason": "start_failed"}
        if stage == "accept":
            _accept_data_ok("close", data, f"{where}.data")
        else:
            _outcome_data_ok("close", data, f"{where}.data")
        return
    _require(
        record["request_id"] is None and record["caller_kind"] is None,
        f"{where}: events carry no request",
    )
    if op == "runner_exit":
        _keys(data, ("exit_code", "oom_kill", "cause"), f"{where}.data")
        _int(data["exit_code"], f"{where}.data.exit_code", nullable=True)
        _bool(data["oom_kill"], f"{where}.data.oom_kill")
        _require(data["cause"] in RUNNER_EXIT_CAUSES, f"{where}.data.cause")
        return
    if op == "egress_accept" and isinstance(data, Mapping) and "route" in data:
        _keys(data, RELAY_ACCEPT_KEYS, f"{where}.data")
        _int(data["conn_id"], f"{where}.data.conn_id", minimum=1)
        _require(data["route"] == "api", f"{where}.data.route")
        _require(data["phase"] in ("setup", "agent", "grading"), f"{where}.data.phase")
        endpoint = session["egress"]["api_endpoint"]
        _require(
            data["dest"] == api_endpoint_dest(endpoint),
            f"{where}.data.dest is the session's egress.api_endpoint",
        )
        return
    _event_data_ok(op, data, f"{where}.data")


def validate_record_v2(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    """A ``chutes.sandbox-record.v2`` record of a runner TD's chain. Raises SessionError.

    ``mode="intake"``: the envelope keys and types, schema v2, the kind and stage enums, the
    observer, the ``call_id`` form and the settlement form (no runner record content).
    ``mode="full"``: also ``validate_runner_record`` for observer ``runner``, and for
    sandboxd- and egress-observed records v1's per-op rules plus the v2 deltas (the begin
    accept's release fields, the close reason ``runner_exited``, ``runner_exit``, the
    settlement form and relay records to the session's ``egress.api_endpoint``). v1's
    ``validate_record`` is untouched."""
    _require(mode in ("intake", "full"), "mode is intake or full")
    _keys(record, RECORD_ENVELOPE_KEYS, "record")
    where = f"record[{record.get('seq')}]"
    _require(record["schema"] == RECORD_SCHEMA_V2, f"{where}.schema")
    _require(
        is_uuid4(record["sandbox_id"])
        and record["sandbox_id"] == session["sandbox_id"],
        f"{where}.sandbox_id",
    )
    _hex(record["session_sha256"], f"{where}.session_sha256")
    _int(record["seq"], f"{where}.seq")
    _hex(record["prev_sha256"], f"{where}.prev_sha256")
    stage, observer, op = record["stage"], record["observer"], record["op"]
    _require(stage in RECORD_STAGES_V2, f"{where}.stage")
    _require(record["egress_phase"] in PHASES, f"{where}.egress_phase")
    _int(record["egress_revision"], f"{where}.egress_revision")
    _bool(record["candidate_started"], f"{where}.candidate_started")
    _require(observer in OBSERVERS_V2, f"{where}.observer")
    _int(record["mono_start_ns"], f"{where}.mono_start_ns")
    _int(record["mono_end_ns"], f"{where}.mono_end_ns")
    _require(record["mono_end_ns"] >= record["mono_start_ns"], f"{where}.mono_end_ns")
    _require(
        isinstance(record["wall_time"], str)
        and _WALL_TIME.fullmatch(record["wall_time"]) is not None,
        f"{where}.wall_time",
    )
    table = KIND_STAGES_V2[observer]
    _require(
        isinstance(op, str) and op in table,
        f"{where}.op {op!r} is not a {observer} kind",
    )
    _require(stage in table[op], f"{where}.stage {stage!r} for {op}")
    data = record["data"]
    _require(isinstance(data, Mapping), f"{where}.data is an object")
    if observer == "runner" or is_settlement(record):
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: runner records carry no request",
        )
        if stage in ("accept", "outcome"):
            _call_id_ok(data, f"{where}.data")
    if is_settlement(record):
        _settlement_ok(record, where)  # the settlement's closed form, in both modes
    if mode == "full":
        if observer == "runner":
            validate_runner_record(record)
        else:
            _v2_platform_record_ok(record, session, where)
    canonical(record)
    return record


# --- runner record content (validate_runner_record; used by J1 and check_bundle, never intake)

ARGV_VIEW_KEYS = ("argv_sha256", "argv_bytes", "argv_count")
EXCLUDE_VIEW_KEYS = ("exclude_sha256", "exclude_count")
CREATE_VIEW_KEYS = ("image", "run", "lifetime_seconds", "process", "plan_sha256")
RUN_BINDING_KEYS = ("run_id", "trial_id", "role")
SANDBOX_ROLES = ("agent", "grader")
IDENTITY_BUILD_KEYS = ("kind", "repository", "manifest_digest", "build_record_sha256")
IDENTITY_IMPORT_KEYS = (
    "kind",
    "repository",
    "manifest_digest",
    "source_reference",
    "import_id",
)
BODY_DIGEST_KEYS = ("sha256", "bytes")
SANDBOX_CALL_ACCEPT_KEYS = (
    "call_id",
    "trial_id",
    "sandbox_id",
    "op",
    "request_id",
    "params",
    "body",
)
SANDBOX_CALL_OUTCOME_KEYS = (
    "call_id",
    "status",
    "http_status",
    "error",
    "td",
    "sandbox_id",
    "records",
    "result_sha256",
    "raw",
)
MODEL_CALL_ACCEPT_KEYS = (
    "call_id",
    "purpose",
    "method",
    "logical_call_id",
    "wire_attempt",
    "trial_id",
    "attempt",
    "provider",
    "url",
    "request_sha256",
    "request_bytes",
    "reserved",
)
MODEL_CALL_OUTCOME_KEYS = (
    "call_id",
    "status",
    "http_status",
    "response_received",
    "response_sha256",
    "response_bytes",
    "withheld",
    "delivered",
    "usage",
    "tls_peer_spki_sha256",
    "error_code",
)
USAGE_KEYS = ("prompt_tokens", "completion_tokens", "total_tokens")
RUNNER_DATA_KEYS = {
    ("run_open", "event"): (
        "run_id",
        "run_spec_sha256",
        "runner_version",
        "harness",
        "agent",
        "provider",
        "model",
        "claim",
    ),
    ("run_limits", "event"): (
        "max_input_tokens",
        "max_output_tokens",
        "source_call_id",
    ),
    ("trial_open", "event"): (
        "trial_id",
        "task_id",
        "attempt",
        "set_id",
        "grading_mode",
    ),
    ("sandbox_call", "accept"): SANDBOX_CALL_ACCEPT_KEYS,
    ("sandbox_call", "outcome"): SANDBOX_CALL_OUTCOME_KEYS,
    ("sandbox_bound", "event"): (
        "trial_id",
        "sandbox_id",
        "role",
        "caller_kind",
        "session_sha256",
        "image",
        "plan_sha256",
    ),
    ("sandbox_unadmitted", "event"): (
        "trial_id",
        "sandbox_id",
        "reason",
        "observed_state",
        "error_code",
    ),
    ("model_call", "accept"): MODEL_CALL_ACCEPT_KEYS,
    ("model_call", "outcome"): MODEL_CALL_OUTCOME_KEYS,
    ("trial_latch", "event"): ("trial_id", "reason", "logical_call_id", "sandbox_id"),
    ("run_call", "accept"): ("call_id", "route", "trial_id", "body_sha256"),
    ("run_call", "outcome"): ("call_id", "status", "http_status"),
    ("trial_result", "event"): (
        "trial_id",
        "attempt",
        "result_sha256",
        "class",
        "reward_micros",
        "detail_codes",
    ),
    ("run_deadline", "event"): (
        "source",
        "elapsed_seconds",
        "cut_ns",
        "signal_received_ns",
        "in_flight",
    ),
    ("run_finish", "event"): ("run_id", "status", "manifest_sha256"),
}
# Keys a runner record's ``data`` may add to ``RUNNER_DATA_KEYS``. Each is
# present exactly when it has a value, never as null, so a record without it keeps its earlier
# bytes and meaning: a ``model_call`` without ``e2ee`` is a plaintext call (``models``, a plaintext
# ``chat``, ``measurements``, ``collateral``, ``gpu_keys``), and ``run_limits`` without
# ``model_attestation`` is a run whose model needs no attestation (an oracle, OpenRouter or
# non-TEE Chutes run).
#
# Shared wave 5 adds to a v2-v4 runner chain's ``model_call`` accept, each
# present only with a value: ``model_role`` (``run`` or ``judge``) on a ``models`` or attestation
# call, whose model it is for (absent: the run's); and on a ``chat`` or ``judge`` call
# ``messages_sha256`` (``canonical_sha256`` of the request's ``messages``) with
# ``envelope_sha256`` (``canonical_sha256`` of the request object without ``messages``), both or
# neither (``request_digests``). A QA run's chat calls carry both (J15). Record v5 runner chains
# keep their own table below, unchanged.
MODEL_CALL_ACCEPT_WAVE5_KEYS = ("model_role", "messages_sha256", "envelope_sha256")
RUNNER_DATA_OPTIONAL_KEYS = {
    ("model_call", "accept"): ("e2ee",) + MODEL_CALL_ACCEPT_WAVE5_KEYS,
    ("model_call", "outcome"): ("e2ee",),
    ("run_limits", "event"): ("model_attestation",),
}
# --- record v5 runner chains: the OpenShell variant run's model relay (shared wave 2) ---------
#
# The relay's recording parity. Only a v5 runner session's chain (record v5) has these; v2-v4
# runner chains keep every rule above.
#
# - ``relay_call`` (accept, outcome) per request the relay receives on a model path, admitted or
#   refused; its ``call_id`` pairs the two (the relay's ``relay_call_id``). The accept is appended
#   before the request is translated or refused: ``trial_id`` (null for a request no trial's
#   token admits), ``method`` POST, ``path`` one of the three model paths without its query and
#   ``protocol`` that path's, ``stream``, the ``requested_model`` the agent named, the agent's
#   request bytes as the body ``relay_request`` (sha256 and size), and the request fields it
#   ignored and the tools it dropped. The outcome: ``delivered`` (the agent received a reply:
#   the bytes it received are the body ``model_delivered``, and the gate's logical call is
#   named), ``refused`` (no gate call, no body) or ``failed``; ``http_status`` the status the
#   agent got, ``error_type`` its protocol's error type (null when delivered).
# - ``model_call``'s accept may carry ``via: "relay"``: a chat call the gate made for a relay
#   call, whose ``logical_call_id`` the relay outcome names.
# - ``run_open.agent`` is an installed agent CLI (``RUN_AGENTS_V5``): a variant run's
#   only agents; v2-v4 keep ``RUN_AGENTS``.
RELAY_PROTOCOLS = {
    "/v1/messages": "anthropic-messages",
    "/v1/responses": "openai-responses",
    "/v1/chat/completions": "openai-chat",
}
RELAY_MODEL_PATHS = tuple(RELAY_PROTOCOLS)
RELAY_CALL_STATUSES = ("delivered", "refused", "failed")
RELAY_VIA = "relay"
RELAY_BODY_KIND = "relay_request"
RUN_AGENTS_V5 = ("claude-code", "codex")
MAX_RELAY_NAMES = 256
RELAY_CALL_ACCEPT_KEYS = (
    "call_id",
    "trial_id",
    "method",
    "path",
    "protocol",
    "stream",
    "requested_model",
    "relay_request_sha256",
    "relay_request_bytes",
    "ignored",
    "dropped_tools",
)
RELAY_CALL_OUTCOME_KEYS = (
    "call_id",
    "status",
    "http_status",
    "error_type",
    "logical_call_id",
    "model_delivered_sha256",
    "model_delivered_bytes",
)
RUNNER_DATA_KEYS_V5 = {
    **RUNNER_DATA_KEYS,
    ("relay_call", "accept"): RELAY_CALL_ACCEPT_KEYS,
    ("relay_call", "outcome"): RELAY_CALL_OUTCOME_KEYS,
}
RUNNER_DATA_OPTIONAL_KEYS_V5 = {
    **RUNNER_DATA_OPTIONAL_KEYS,
    ("model_call", "accept"): ("e2ee", "via"),
}
# --- shared wave 5: the QA harness's ``qa_grade`` event (record v4 runner chains) -------------
#
# One per graded sample of a QA item (qa-evals' ``qa_run.py`` names): the item (the trial's
# ``task_id``), the sample index, the sample's ``messages_sha256`` and its chat call
# (``chat_call_id``, the reply's ``response_sha256``), the grader ``method`` and its
# ``score_micros`` with the grader's integer ``metrics``, the judge calls that graded it (none for
# a code method), the item key's keyed digest ``key_hmac`` and the set's ``reply_visible``. Never
# answer text: a correct reply's answer is the key.
QA_METHODS = ("mcq_letter", "graphwalks_f1", "hle_judge", "healthbench_rubric")
QA_JUDGED_METHODS = ("hle_judge", "healthbench_rubric")
QA_REPLIES_VISIBLE = ("none", "owner", "public")
QA_MAX_SAMPLES = 10
QA_MAX_JUDGE_CALLS = 64
QA_MAX_METRICS = 16
QA_GRADE_KEYS = (
    "trial_id",
    "item_id",
    "sample",
    "messages_sha256",
    "chat_call_id",
    "response_sha256",
    "method",
    "score_micros",
    "metrics",
    "judge_call_ids",
    "key_hmac",
    "reply_visible",
)
_QA_METRIC = re.compile(r"[a-z][a-z0-9_]{0,31}")
RUNNER_DATA_KEYS_V4 = {**RUNNER_DATA_KEYS, (QA_GRADE_KIND, "event"): QA_GRADE_KEYS}


def _qa_grade_ok(data: Mapping[str, Any], where: str) -> None:
    """A ``qa_grade`` event's data (``QA_GRADE_KEYS``)."""
    _id_ok(data["trial_id"], f"{where}.trial_id")
    _str(data["item_id"], f"{where}.item_id", max_len=512)
    _require(data["item_id"] != "", f"{where}.item_id")
    _int(data["sample"], f"{where}.sample")
    _require(
        data["sample"] < QA_MAX_SAMPLES, f"{where}.sample is below {QA_MAX_SAMPLES}"
    )
    _hex(data["messages_sha256"], f"{where}.messages_sha256")
    _str(data["chat_call_id"], f"{where}.chat_call_id", max_len=MAX_CALL_ID)
    _require(data["chat_call_id"] != "", f"{where}.chat_call_id")
    _hex(data["response_sha256"], f"{where}.response_sha256")
    _require(data["method"] in QA_METHODS, f"{where}.method")
    _require(type(data["score_micros"]) is int, f"{where}.score_micros")
    metrics = data["metrics"]
    _require(
        isinstance(metrics, Mapping)
        and len(metrics) <= QA_MAX_METRICS
        and all(
            isinstance(name, str)
            and _QA_METRIC.fullmatch(name) is not None
            and type(value) is int
            for name, value in metrics.items()
        ),
        f"{where}.metrics is at most {QA_MAX_METRICS} named integers",
    )
    ids = data["judge_call_ids"]
    _require(
        isinstance(ids, list)
        and len(ids) <= QA_MAX_JUDGE_CALLS
        and all(isinstance(item, str) and 1 <= len(item) <= MAX_CALL_ID for item in ids)
        and len(set(ids)) == len(ids),
        f"{where}.judge_call_ids is a list of distinct call ids",
    )
    # A code method has no judge call; a judged one has them, or none for an empty reply (scored
    # 0 without a judge call, as the official script does).
    _require(
        not ids or data["method"] in QA_JUDGED_METHODS,
        f"{where}.judge_call_ids name the judge calls of a judged method only",
    )
    _hex(data["key_hmac"], f"{where}.key_hmac")
    _require(data["reply_visible"] in QA_REPLIES_VISIBLE, f"{where}.reply_visible")


# --- the e2ee fields ---
#
# A ``model_call`` accept's ``e2ee``, one key set for every purpose that carries it, the fields a
# purpose does not use null:
#
# - ``chat``, end-to-end encrypted (``POST https://api.chutes.ai/e2e/invoke``): every field: the
#   chute and instance, the sha256 of the instance key's 1,184 bytes, the evidence call whose
#   outcome verified the instance, the Chutes invocation nonce (``X-E2E-Nonce``), the sha256 and
#   size of the sent blob, and ``e2e_path`` ``/v1/chat/completions``;
# - ``e2e_instances``: ``chute_id``;
# - ``evidence``: ``chute_id`` and ``nonce`` (64 hex); ``instance_id`` for the per-instance
#   route, null for the chute route;
# - ``gpu_verdict``: ``chute_id``, ``instance_id``, ``evidence_call_id`` and ``nonce``
#   (REPORTDATA[0:32] of the instance's quote, hex).
#
# A plaintext ``chat`` and the ``models``, ``measurements``, ``collateral`` and ``gpu_keys`` calls
# carry no ``e2ee``. An end-to-end encrypted chat call's outcome carries the chat form
# (``CHAT_OUTCOME_E2EE_KEYS``): ``aead`` ``ok`` or ``failed`` once a 200 answer's blob was opened
# (null otherwise), the blob's sha256 and size, and the decrypted reply's ``model``. Its
# ``response_sha256``/``response_bytes`` name the decrypted reply (stored as ``model_response``),
# or the blob itself when it did not decrypt. A completed evidence call's outcome carries the
# evidence form: one verdict per instance the runner checked against it
# (``INSTANCE_VERDICT_KEYS``). Never in a record or a body: the request as encrypted (it carries
# the response key), any secret key, shared secret or derived key, or the program key.
ACCEPT_E2EE_KEYS = (
    "chute_id",
    "instance_id",
    "e2e_pubkey_sha256",
    "evidence_call_id",
    "nonce",
    "ciphertext_sha256",
    "ciphertext_bytes",
    "e2e_path",
)
ACCEPT_E2EE_FIELDS = {
    "chat": ACCEPT_E2EE_KEYS,
    "e2e_instances": ("chute_id",),
    "evidence": ("chute_id", "nonce"),
    "gpu_verdict": ("chute_id", "instance_id", "evidence_call_id", "nonce"),
}
# The purposes whose accept always carries ``e2ee`` (a ``chat`` carries it only when encrypted).
ACCEPT_E2EE_REQUIRED = ("e2e_instances", "evidence", "gpu_verdict")
CHAT_OUTCOME_E2EE_KEYS = (
    "aead",
    "ciphertext_sha256",
    "ciphertext_bytes",
    "response_model",
)
EVIDENCE_OUTCOME_E2EE_KEYS = ("instances",)
AEAD_RESULTS = ("ok", "failed")
E2EE_PATH = "/v1/chat/completions"
# ML-KEM-768 ciphertext (1,088) + ChaCha20-Poly1305 nonce (12) + tag (16): the smallest blob.
E2EE_MIN_BLOB_BYTES = 1116
INSTANCE_CHECKS = ("I1", "I2", "I3", "I4", "I5", "I6", "I7")
CHECK_RESULTS = ("pass", "fail", "unproven")
INSTANCE_VERDICTS = ("pass", "fail", "unavailable")
# One instance's verdict on an evidence outcome. ``listing_call_id``: the ``e2e_instances`` call
# whose listing names the instance and its key; ``collateral`` the TCB Info's and QE Identity's
# dates (chutes-sandboxes ``e2ee.checks.collateral_dates``), ``collateral_sha256`` the collateral
# document assembled from the ``collateral_call_ids`` bodies only; ``measurements_call_id``
# the run's one list (``run_limits.model_attestation``) and ``measurement`` the first row the
# quote matches; ``gpu_count`` the GPU evidence entries; ``gpu`` the runner's appraisal of
# NVIDIA's answer to the ``gpu_call_id`` call under the key set of the ``gpu_keys_call_id`` call
# (``GPU_VERDICT_KEYS``); ``detail`` the failing or unproven checks' lines.
INSTANCE_VERDICT_KEYS = (
    "instance_id",
    "e2e_pubkey_sha256",
    "listing_call_id",
    "verdict",
    "checks",
    "quote_sha256",
    "tcb_status",
    "collateral",
    "collateral_sha256",
    "collateral_call_ids",
    "measurements_call_id",
    "measurement",
    "gpu_count",
    "gpu",
    "gpu_call_id",
    "gpu_keys_call_id",
    "detail",
)
COLLATERAL_DATE_KEYS = ("issue_date", "next_update", "evaluation_data_number")
# The GPU appraisal an instance verdict records. ``verifier`` ``nras``: NVIDIA's Remote
# Attestation Service's verdict, its tokens checked by the runner VM against NVIDIA's key set.
# ``mode`` the multi-GPU rule applied, chosen by the GPUs' architecture
# (``GPU_MODE_BY_ARCHITECTURE``), each chutes-api nv-attest's mode of that
# name:
# - ``ppcie-per-gpu`` for HOPPER sets, the rule of 2026-11-08 for Protected-PCIe H200s served
#   without switch evidence: FEATURE_FLAG PPCIE (OPAQUE_DATA_VERSION >= 1) and
#   PROTECTED_PCIE_STATUS 0xaa on every GPU;
# - ``nvle`` for BLACKWELL sets, the policy's audited Blackwell rule: FEATURE_FLAG MPT
#   (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS 0xaa on every GPU;
# and for both, exactly the row's ``gpu_count`` GPUs (``expected_gpu_count``), distinct device
# certificates and switch evidence absent. ``nvle`` also takes the one-GPU form (shared wave 4.1):
# exactly one GPU signing FEATURE_FLAG SPT (OPAQUE_DATA_VERSION >= 1) and no PROTECTED_PCIE_STATUS
# 0xaa, switch evidence absent, NVIDIA's overall and per-GPU verdict passing; its verdict names
# mode ``nvle`` and the row's ``gpu_count`` as ``expected_gpu_count``, and its ``gpu_count`` is 1.
# The instance is a pod on 1 of its TDX VM's GPUs: the VM and that GPU are attested, the VM's other
# GPUs and the other chutes' pods that share the VM are not checked. Any other count or mode is
# refused. Any other architecture, or GPUs naming more than one, has no rule (fail closed).
# ``policy_sha256`` the nv-attest appraisal policy applied; ``token_kid`` the overall token's key.
GPU_VERDICT_KEYS = (
    "verifier",
    "mode",
    "expected_gpu_count",
    "switch_evidence",
    "claims_version",
    "policy_sha256",
    "token_kid",
)
GPU_VERIFIER = "nras"
PPCIE_PER_GPU_MODE = "ppcie-per-gpu"
NVLE_MODE = "nvle"
GPU_MODES = ("none", NVLE_MODE, "protected-pcie", PPCIE_PER_GPU_MODE)
GPU_MODE_BY_ARCHITECTURE = {"HOPPER": PPCIE_PER_GPU_MODE, "BLACKWELL": NVLE_MODE}
# The modes whose verdicts carry the row's GPU count (every mode the rule applies).
COUNTED_GPU_MODES = (PPCIE_PER_GPU_MODE, NVLE_MODE)
SWITCH_EVIDENCE_STATES = ("absent", "present")
MAX_EVIDENCE_VERDICTS = 16
MAX_COLLATERAL_CALLS = 16
MAX_VERDICT_DETAIL = 2000
MODEL_ATTESTATION_KEYS = (
    "required",
    "measurements_call_id",
    "measurements_sha256",
    "measurements_bytes",
)
# A Chutes chute or instance id as a URL path and a header carry it (chutes-api's are UUIDs;
# chutes-sandboxes ``e2ee.nonce.INSTANCE_ID``).
_E2EE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
# A Chutes invocation nonce (``secrets.token_urlsafe(24)``; header-safe characters only).
_INVOCATION_NONCE = re.compile(r"[A-Za-z0-9_-]{16,128}")
RUN_FINISH_STATUSES = ("completed", "failed", "cancelled")
_DETAIL_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_URL_HOST = re.compile(r"https://([a-z0-9.-]+)(/[!-~]*)?")


def _id_ok(value: Any, where: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _require(
        isinstance(value, str) and _ID.fullmatch(value) is not None, f"{where} is an id"
    )


def _sandbox_id_ok(value: Any, where: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _require(is_uuid4(value), f"{where} is a lowercase uuid4")


def _e2ee_id_ok(value: Any, where: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _require(
        isinstance(value, str) and _E2EE_ID.fullmatch(value) is not None,
        f"{where} is a Chutes chute or instance id",
    )


def _digest_pair_ok(value: Any, where: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    _keys(value, BODY_DIGEST_KEYS, where)
    _hex(value["sha256"], f"{where}.sha256")
    _int(value["bytes"], f"{where}.bytes")


def identity_ok(value: Any, where: str = "identity") -> Mapping[str, Any]:
    """The built-or-imported identity union of the run spec."""
    _require(isinstance(value, Mapping), f"{where} is an object")
    kind = value.get("kind")
    if kind == "build":
        _keys(value, IDENTITY_BUILD_KEYS, where)
        _hex(value["build_record_sha256"], f"{where}.build_record_sha256")
    elif kind == "import":
        _keys(value, IDENTITY_IMPORT_KEYS, where)
        _str(value["source_reference"], f"{where}.source_reference", max_len=512)
        _str(value["import_id"], f"{where}.import_id", max_len=128)
    else:
        raise SessionError(f"{where}.kind is build or import")
    _require(
        isinstance(value["repository"], str)
        and value["repository"].startswith("sandbox/"),
        f"{where}.repository",
    )
    _require(
        isinstance(value["manifest_digest"], str)
        and _DIGEST.fullmatch(value["manifest_digest"]) is not None,
        f"{where}.manifest_digest",
    )
    return value


def _create_params_ok(params: Any, where: str) -> None:
    _keys(params, CREATE_VIEW_KEYS, where)
    image = params["image"]
    _require(isinstance(image, Mapping) and len(image) == 1, f"{where}.image")
    if "build_ref" in image:
        _hex(image["build_ref"], f"{where}.image.build_ref")
    else:
        _require(
            set(image) == {"image"}
            and isinstance(image["image"], str)
            and image["image"].startswith("sandbox/")
            and len(image["image"]) <= 512,
            f"{where}.image.image",
        )
    run = _keys(params["run"], RUN_BINDING_KEYS, f"{where}.run")
    _id_ok(run["run_id"], f"{where}.run.run_id")
    _id_ok(run["trial_id"], f"{where}.run.trial_id")
    _require(run["role"] in SANDBOX_ROLES, f"{where}.run.role")
    _require(
        type(params["lifetime_seconds"]) is int
        and 60 <= params["lifetime_seconds"] <= 86400,
        f"{where}.lifetime_seconds",
    )
    _process_summary_ok(params["process"], f"{where}.process")
    _hex(params["plan_sha256"], f"{where}.plan_sha256")


def argv_view(argv: Sequence[str]) -> dict:
    """``{argv_sha256, argv_bytes, argv_count}``: the sha256 and length of the canonical JSON of
    the argv list, and its length. Exact over every argv byte."""
    blob = canonical(list(argv))
    return {
        "argv_sha256": sha256_hex(blob),
        "argv_bytes": len(blob),
        "argv_count": len(argv),
    }


def exclude_view(exclude: Sequence[str]) -> dict:
    """``{exclude_sha256, exclude_count}`` of a ``tar_get`` exclude list."""
    return {
        "exclude_sha256": canonical_sha256(list(exclude)),
        "exclude_count": len(exclude),
    }


def _params_ok(op: str, params: Any, where: str) -> None:
    """``params`` of an SL-08 operation is ``params_view`` of its accept data: v1's accept-data
    schema with ``argv`` and ``exclude`` in digest form. A raw list fails."""
    _require(isinstance(params, Mapping), f"{where} is an object")
    probe = dict(params)
    if op in ("exec", "process_start"):
        view = _keys(params.get("argv"), ARGV_VIEW_KEYS, f"{where}.argv (digest form)")
        _hex(view["argv_sha256"], f"{where}.argv.argv_sha256")
        _int(view["argv_bytes"], f"{where}.argv.argv_bytes", minimum=1)
        _require(
            type(view["argv_count"]) is int and 1 <= view["argv_count"] <= 4096,
            f"{where}.argv.argv_count",
        )
        probe["argv"] = ["-"] * view["argv_count"]
    if op == "tar_get":
        view = _keys(
            params.get("exclude"), EXCLUDE_VIEW_KEYS, f"{where}.exclude (digest form)"
        )
        _hex(view["exclude_sha256"], f"{where}.exclude.exclude_sha256")
        _int(view["exclude_count"], f"{where}.exclude.exclude_count")
        probe["exclude"] = []
    _accept_data_ok(op, probe, where)


def _sandbox_call_accept_ok(data: Mapping[str, Any], where: str) -> None:
    _id_ok(data["trial_id"], f"{where}.trial_id")
    op = data["op"]
    _require(op in RUNNER_CALL_OPS, f"{where}.op")
    request_id = data["request_id"]
    if op == "create":
        _require(data["sandbox_id"] is None, f"{where}.sandbox_id is null for create")
        _require(
            isinstance(request_id, str)
            and _CREATE_REQUEST_ID.fullmatch(request_id) is not None,
            f"{where}.request_id is create:<32 hex>",
        )
        _create_params_ok(data["params"], f"{where}.params")
    else:
        _sandbox_id_ok(data["sandbox_id"], f"{where}.sandbox_id")
        if op == "delete":
            _require(
                request_id == f"close:{data['sandbox_id']}",
                f"{where}.request_id is close:<sandbox_id>",
            )
            _keys(data["params"], ("reason",), f"{where}.params")
            _require(data["params"]["reason"] == "deleted", f"{where}.params.reason")
        else:
            _params_ok(op, data["params"], f"{where}.params")
            if op == "exec":
                _require(
                    request_id == f"exec:{data['params']['exec_id']}",
                    f"{where}.request_id is exec:<exec_id>",
                )
            else:
                _require(
                    isinstance(request_id, str)
                    and _KEY_REQUEST_ID.fullmatch(request_id) is not None,
                    f"{where}.request_id is key:<64 hex>",
                )
    if op in UPLOAD_OPS:
        _digest_pair_ok(data["body"], f"{where}.body")
    else:
        _require(data["body"] is None, f"{where}.body is null")


def _sandbox_call_outcome_ok(data: Mapping[str, Any], where: str) -> None:
    status = data["status"]
    _require(status in SANDBOX_CALL_STATUSES, f"{where}.status")
    _int(data["http_status"], f"{where}.http_status", minimum=100, nullable=True)
    if data["http_status"] is not None:
        _require(data["http_status"] <= 599, f"{where}.http_status")
    error = data["error"]
    if error is not None:
        _keys(error, ("code", "disposition"), f"{where}.error")
        _require(
            isinstance(error["code"], str) and _DETAIL_CODE.fullmatch(error["code"]),
            f"{where}.error.code",
        )
        _require(
            error["disposition"] is None or error["disposition"] in DISPOSITIONS,
            f"{where}.error.disposition",
        )
    td = data["td"]
    if td is not None:
        _keys(td, ("status", "error_code"), f"{where}.td")
        _require(
            td["status"] is None or td["status"] in EXEC_STATUSES,
            f"{where}.td.status",
        )
        _require(
            td["error_code"] is None or td["error_code"] in OUTCOME_ERROR_CODES,
            f"{where}.td.error_code",
        )
    _sandbox_id_ok(data["sandbox_id"], f"{where}.sandbox_id", nullable=True)
    records = data["records"]
    if records is not None:
        _keys(records, ("accept_seq", "outcome_seq"), f"{where}.records")
        _int(records["accept_seq"], f"{where}.records.accept_seq", nullable=True)
        _int(records["outcome_seq"], f"{where}.records.outcome_seq", nullable=True)
    _hex(data["result_sha256"], f"{where}.result_sha256", nullable=True)
    _require(
        (data["result_sha256"] is not None) == (status == "completed"),
        f"{where}.result_sha256 is set exactly for a completed outcome",
    )
    _digest_pair_ok(data["raw"], f"{where}.raw", nullable=True)
    if data["raw"] is not None:
        _require(
            status == "outcome_unknown"
            and error is None
            and td is None
            and records is None,
            f"{where}: raw is only for a malformed answer recorded as outcome_unknown",
        )
    if status == "failed":
        _require(
            error is not None
            and td is not None
            and td["status"] == "failed"
            and records is not None
            and records["accept_seq"] is not None
            and records["outcome_seq"] is not None,
            f"{where}: a failed outcome names the TD failure and both records",
        )
    if status == "refused":
        _require(
            error is not None and records is None and td is None,
            f"{where}: a refused outcome names its code and no TD record",
        )
    if data["sandbox_id"] is not None:
        _require(
            status == "completed", f"{where}.sandbox_id only on a completed create"
        )


def _model_call_accept_ok(data: Mapping[str, Any], where: str) -> None:
    purpose = data["purpose"]
    _require(purpose in MODEL_CALL_PURPOSES, f"{where}.purpose")
    _require(data["method"] in ("GET", "POST"), f"{where}.method")
    _str(data["logical_call_id"], f"{where}.logical_call_id", max_len=MAX_CALL_ID)
    _require(data["logical_call_id"] != "", f"{where}.logical_call_id")
    _int(data["wire_attempt"], f"{where}.wire_attempt", minimum=1)
    if purpose == "models":
        _require(
            data["method"] == "GET"
            and data["trial_id"] is None
            and data["attempt"] is None,
            f"{where}: the models lookup is a run-level GET",
        )
    elif purpose in CHAT_PURPOSES:
        _require(data["method"] == "POST", f"{where}.method of a {purpose} call")
        _id_ok(data["trial_id"], f"{where}.trial_id")
        _require(data["attempt"] in TRIAL_ATTEMPTS, f"{where}.attempt")
    else:
        # An attestation call: run-level at prepare, or a trial's mid-run (a re-listing or a
        # new instance's evidence), with that trial's attempt.
        _require(
            data["method"] == MODEL_CALL_METHODS[purpose],
            f"{where}.method of a {purpose} call is {MODEL_CALL_METHODS[purpose]}",
        )
        _id_ok(data["trial_id"], f"{where}.trial_id", nullable=True)
        _require(
            (
                data["attempt"] is None
                if data["trial_id"] is None
                else data["attempt"] in TRIAL_ATTEMPTS
            ),
            f"{where}.attempt is the trial's attempt, null at run level",
        )
    _require(data["provider"] in PROVIDERS, f"{where}.provider")
    if purpose in ATTESTATION_PURPOSES:
        _require(
            data["provider"] == "chutes",
            f"{where}: a {purpose} call is made only for a Chutes model",
        )
    url = data["url"]
    match = _URL_HOST.fullmatch(url) if isinstance(url, str) else None
    _require(match is not None and len(url) <= 2048, f"{where}.url is an https URL")
    _hex(data["request_sha256"], f"{where}.request_sha256")
    _int(data["request_bytes"], f"{where}.request_bytes")
    reserved = _keys(data["reserved"], ("requests", "tokens"), f"{where}.reserved")
    _int(reserved["requests"], f"{where}.reserved.requests")
    _int(reserved["tokens"], f"{where}.reserved.tokens")
    if purpose == "models":
        _require(
            reserved["requests"] == 0 and reserved["tokens"] == 0,
            f"{where}.reserved is zero for the models lookup",
        )
    elif purpose not in CHAT_PURPOSES:
        _require(
            reserved["requests"] == 0 and reserved["tokens"] == 0,
            f"{where}.reserved is zero for a {purpose} call",
        )
    if "e2ee" in data:
        _accept_e2ee_ok(purpose, data["e2ee"], f"{where}.e2ee")
    else:
        _require(
            purpose not in ACCEPT_E2EE_REQUIRED,
            f"{where}.e2ee is required for a {purpose} call",
        )
    # Shared wave 5's optional keys (``MODEL_CALL_ACCEPT_WAVE5_KEYS``; present only with a value).
    if "model_role" in data:
        _require(
            purpose not in CHAT_PURPOSES and data["model_role"] in MODEL_ROLES,
            f"{where}.model_role is run or judge, on a models or attestation call",
        )
    digests = [name for name in ("messages_sha256", "envelope_sha256") if name in data]
    if digests:
        _require(
            purpose in CHAT_PURPOSES and len(digests) == 2,
            f"{where}: a chat or judge call carries messages_sha256 and envelope_sha256 "
            "together",
        )
        for name in digests:
            _hex(data[name], f"{where}.{name}")


def _accept_e2ee_ok(purpose: str, value: Any, where: str) -> None:
    """A ``model_call`` accept's ``e2ee`` (``ACCEPT_E2EE_KEYS``): the fields ``ACCEPT_E2EE_FIELDS``
    names for the purpose are set and the others null; an evidence call's ``instance_id`` is set
    for the per-instance route and null for the chute route. A ``judge`` call (shared wave 5)
    takes a chat call's fields."""
    form = "chat" if purpose in CHAT_PURPOSES else purpose
    _require(form in ACCEPT_E2EE_FIELDS, f"{where}: a {purpose} call carries no e2ee")
    _keys(value, ACCEPT_E2EE_KEYS, where)
    named = ACCEPT_E2EE_FIELDS[form]
    optional = ("instance_id",) if purpose == "evidence" else ()
    for name in ACCEPT_E2EE_KEYS:
        if name in named:
            _require(
                value[name] is not None, f"{where}.{name} is set for a {purpose} call"
            )
        elif name not in optional:
            _require(
                value[name] is None, f"{where}.{name} is null for a {purpose} call"
            )
    _e2ee_id_ok(value["chute_id"], f"{where}.chute_id")
    _e2ee_id_ok(value["instance_id"], f"{where}.instance_id", nullable=True)
    _hex(value["e2e_pubkey_sha256"], f"{where}.e2e_pubkey_sha256", nullable=True)
    _str(
        value["evidence_call_id"],
        f"{where}.evidence_call_id",
        nullable=True,
        max_len=MAX_CALL_ID,
    )
    _require(value["evidence_call_id"] != "", f"{where}.evidence_call_id")
    nonce = value["nonce"]
    if purpose in CHAT_PURPOSES:
        _require(
            isinstance(nonce, str) and _INVOCATION_NONCE.fullmatch(nonce) is not None,
            f"{where}.nonce is a Chutes invocation nonce",
        )
    elif nonce is not None:
        _hex(nonce, f"{where}.nonce")
    _hex(value["ciphertext_sha256"], f"{where}.ciphertext_sha256", nullable=True)
    _int(
        value["ciphertext_bytes"],
        f"{where}.ciphertext_bytes",
        minimum=E2EE_MIN_BLOB_BYTES,
        nullable=True,
    )
    _require(
        value["e2e_path"] is None or value["e2e_path"] == E2EE_PATH,
        f"{where}.e2e_path is {E2EE_PATH}",
    )


def _outcome_e2ee_ok(data: Mapping[str, Any], where: str) -> None:
    """A ``model_call`` outcome's ``e2ee``: the chat form (``CHAT_OUTCOME_E2EE_KEYS``) of an
    end-to-end encrypted chat call, or the evidence form (``{instances: [verdict]}``) of a
    completed evidence call. Which form an outcome takes follows its accept (J6)."""
    value, status = data["e2ee"], data["status"]
    _require(isinstance(value, Mapping), f"{where} is an object")
    if set(value) == set(CHAT_OUTCOME_E2EE_KEYS):
        aead = value["aead"]
        _require(aead is None or aead in AEAD_RESULTS, f"{where}.aead")
        _hex(value["ciphertext_sha256"], f"{where}.ciphertext_sha256", nullable=True)
        _int(value["ciphertext_bytes"], f"{where}.ciphertext_bytes", nullable=True)
        _require(
            (aead is None)
            == (value["ciphertext_sha256"] is None)
            == (value["ciphertext_bytes"] is None),
            f"{where}: the ciphertext is named exactly when a 200 answer was opened",
        )
        _str(
            value["response_model"],
            f"{where}.response_model",
            nullable=True,
            max_len=256,
        )
        _require(
            value["response_model"] is None or aead == "ok",
            f"{where}.response_model is read only from a decrypted reply",
        )
        if aead is not None:
            _require(
                data["response_received"] is True and data["http_status"] == 200,
                f"{where}: only a received 200 answer carries an E2EE blob",
            )
        if aead == "failed":
            _require(
                status == "failed"
                and data["response_sha256"] == value["ciphertext_sha256"]
                and data["response_bytes"] == value["ciphertext_bytes"],
                f"{where}: an answer that does not decrypt is a failed call whose response is "
                "the blob",
            )
        if status == "completed":
            _require(
                aead == "ok" and value["response_model"] is not None,
                f"{where}: a completed E2EE call was decrypted and its reply names a model",
            )
        return
    _keys(value, EVIDENCE_OUTCOME_E2EE_KEYS, where)
    _require(
        status == "completed", f"{where}: verdicts are recorded on a completed call"
    )
    instances = value["instances"]
    _require(
        isinstance(instances, list) and len(instances) <= MAX_EVIDENCE_VERDICTS,
        f"{where}.instances is a list of at most {MAX_EVIDENCE_VERDICTS} verdicts",
    )
    seen: set = set()
    for index, verdict in enumerate(instances):
        _instance_verdict_ok(verdict, f"{where}.instances[{index}]")
        _require(
            verdict["instance_id"] not in seen,
            f"{where}.instances names an instance twice",
        )
        seen.add(verdict["instance_id"])


def _instance_verdict_ok(value: Any, where: str) -> None:
    """One instance's verdict on an evidence outcome (``INSTANCE_VERDICT_KEYS``): ``verdict``
    follows ``checks`` (``pass`` when I1-I7 all pass, ``fail`` when one fails, else
    ``unavailable``), and a passing verdict names everything J13 re-checks and what its I3
    established: the TCB status and the collateral's dates (the run view shows the TCB status; the
    offline verifier prints the dates)."""
    _keys(value, INSTANCE_VERDICT_KEYS, where)
    _e2ee_id_ok(value["instance_id"], f"{where}.instance_id")
    _hex(value["e2e_pubkey_sha256"], f"{where}.e2e_pubkey_sha256")
    for name in (
        "listing_call_id",
        "measurements_call_id",
        "gpu_call_id",
        "gpu_keys_call_id",
    ):
        nullable = name != "listing_call_id"
        _str(value[name], f"{where}.{name}", nullable=nullable, max_len=MAX_CALL_ID)
        _require(value[name] != "", f"{where}.{name}")
    checks = _keys(value["checks"], INSTANCE_CHECKS, f"{where}.checks")
    for name in INSTANCE_CHECKS:
        _require(checks[name] in CHECK_RESULTS, f"{where}.checks.{name}")
    results = set(checks.values())
    expected = (
        "fail"
        if "fail" in results
        else "unavailable" if "unproven" in results else "pass"
    )
    _require(
        value["verdict"] == expected,
        f"{where}.verdict is {expected} for its checks",
    )
    _hex(value["quote_sha256"], f"{where}.quote_sha256", nullable=True)
    _str(value["tcb_status"], f"{where}.tcb_status", nullable=True, max_len=64)
    collateral = value["collateral"]
    if collateral is not None:
        _keys(collateral, ("tcb_info", "qe_identity"), f"{where}.collateral")
        for name in ("tcb_info", "qe_identity"):
            dates = _keys(
                collateral[name], COLLATERAL_DATE_KEYS, f"{where}.collateral.{name}"
            )
            _str(
                dates["issue_date"],
                f"{where}.collateral.{name}.issue_date",
                nullable=True,
                max_len=64,
            )
            _str(
                dates["next_update"],
                f"{where}.collateral.{name}.next_update",
                nullable=True,
                max_len=64,
            )
            _int(
                dates["evaluation_data_number"],
                f"{where}.collateral.{name}.evaluation_data_number",
                nullable=True,
            )
    _hex(value["collateral_sha256"], f"{where}.collateral_sha256", nullable=True)
    calls = value["collateral_call_ids"]
    _require(
        isinstance(calls, list)
        and len(calls) <= MAX_COLLATERAL_CALLS
        and all(isinstance(c, str) and 1 <= len(c) <= MAX_CALL_ID for c in calls)
        and len(set(calls)) == len(calls),
        f"{where}.collateral_call_ids is a list of distinct call ids",
    )
    measurement = value["measurement"]
    if measurement is not None:
        _keys(measurement, ("name", "version", "fingerprint"), f"{where}.measurement")
        _str(measurement["name"], f"{where}.measurement.name", max_len=256)
        _str(measurement["version"], f"{where}.measurement.version", max_len=64)
        _str(
            measurement["fingerprint"],
            f"{where}.measurement.fingerprint",
            nullable=True,
            max_len=256,
        )
    _int(value["gpu_count"], f"{where}.gpu_count", nullable=True)
    gpu = value["gpu"]
    if gpu is not None:
        _keys(gpu, GPU_VERDICT_KEYS, f"{where}.gpu")
        _require(
            gpu["verifier"] == GPU_VERIFIER, f"{where}.gpu.verifier is {GPU_VERIFIER}"
        )
        _require(gpu["mode"] in GPU_MODES, f"{where}.gpu.mode")
        _int(
            gpu["expected_gpu_count"],
            f"{where}.gpu.expected_gpu_count",
            minimum=1,
            nullable=True,
        )
        _require(
            gpu["mode"] not in COUNTED_GPU_MODES
            or gpu["expected_gpu_count"] is not None,
            f"{where}.gpu.expected_gpu_count is set in mode {gpu['mode']}",
        )
        _require(
            gpu["switch_evidence"] in SWITCH_EVIDENCE_STATES,
            f"{where}.gpu.switch_evidence",
        )
        _str(gpu["claims_version"], f"{where}.gpu.claims_version", max_len=16)
        _hex(gpu["policy_sha256"], f"{where}.gpu.policy_sha256")
        _str(gpu["token_kid"], f"{where}.gpu.token_kid", nullable=True, max_len=256)
    _str(value["detail"], f"{where}.detail", max_len=MAX_VERDICT_DETAIL)
    if value["verdict"] == "pass":
        _require(
            all(
                value[name] is not None
                for name in (
                    "quote_sha256",
                    "tcb_status",
                    "collateral",
                    "collateral_sha256",
                    "measurements_call_id",
                    "measurement",
                    "gpu_count",
                    "gpu",
                    "gpu_call_id",
                    "gpu_keys_call_id",
                )
            )
            and bool(calls)
            and value["gpu_count"] >= 1
            and gpu["token_kid"] is not None,
            f"{where}: a passing verdict names its quote, TCB status, collateral, measurement "
            "list and row, GPU count, GPU verdict and its calls",
        )


def _model_attestation_ok(value: Any, where: str) -> None:
    """``run_limits.model_attestation``: ``required`` true and the run's one measurement list, the
    call that fetched it and its bytes' digest and size (all three null when no list was recorded:
    the run then stops before any trial)."""
    _keys(value, MODEL_ATTESTATION_KEYS, where)
    _require(value["required"] is True, f"{where}.required is true")
    _str(
        value["measurements_call_id"],
        f"{where}.measurements_call_id",
        nullable=True,
        max_len=MAX_CALL_ID,
    )
    _require(value["measurements_call_id"] != "", f"{where}.measurements_call_id")
    _hex(value["measurements_sha256"], f"{where}.measurements_sha256", nullable=True)
    _int(value["measurements_bytes"], f"{where}.measurements_bytes", nullable=True)
    _require(
        (value["measurements_call_id"] is None)
        == (value["measurements_sha256"] is None)
        == (value["measurements_bytes"] is None),
        f"{where}: the list's call, digest and size are set together",
    )


def _model_call_outcome_ok(data: Mapping[str, Any], where: str) -> None:
    status = data["status"]
    _require(status in MODEL_CALL_STATUSES, f"{where}.status")
    _int(data["http_status"], f"{where}.http_status", minimum=100, nullable=True)
    _bool(data["response_received"], f"{where}.response_received")
    received = data["response_received"]
    _require(
        data["withheld"] is None or data["withheld"] in WITHHELD_REASONS,
        f"{where}.withheld",
    )
    _hex(data["response_sha256"], f"{where}.response_sha256", nullable=True)
    _int(data["response_bytes"], f"{where}.response_bytes", nullable=True)
    if not received:
        _require(
            data["http_status"] is None
            and data["response_sha256"] is None
            and data["response_bytes"] is None
            and data["withheld"] is None
            and data["delivered"] is None
            and data["usage"] is None
            and status == "outcome_unknown",
            f"{where}: nothing received is an outcome_unknown with no response fields",
        )
    else:
        _require(
            data["http_status"] is not None and data["response_bytes"] is not None,
            f"{where}: a received response has its status and size",
        )
        _require(
            (data["response_sha256"] is None) == (data["withheld"] == "secret_in_body"),
            f"{where}.response_sha256 is withheld only for a secret",
        )
    _digest_pair_ok(data["delivered"], f"{where}.delivered", nullable=True)
    usage = data["usage"]
    if usage is not None:
        _keys(usage, USAGE_KEYS, f"{where}.usage")
        for name in USAGE_KEYS:
            _int(usage[name], f"{where}.usage.{name}")
    _hex(data["tls_peer_spki_sha256"], f"{where}.tls_peer_spki_sha256", nullable=True)
    _require(
        data["error_code"] is None
        or (
            isinstance(data["error_code"], str)
            and _DETAIL_CODE.fullmatch(data["error_code"]) is not None
        ),
        f"{where}.error_code",
    )
    _require(
        (status == "completed") == (data["error_code"] is None),
        f"{where}.error_code is set exactly when the call did not complete",
    )
    if "e2ee" in data:
        _outcome_e2ee_ok(data, f"{where}.e2ee")


def _relay_names_ok(value: Any, where: str) -> None:
    _require(
        isinstance(value, list)
        and len(value) <= MAX_RELAY_NAMES
        and all(isinstance(item, str) and 1 <= len(item) <= 256 for item in value)
        and len(set(value)) == len(value),
        f"{where} is a list of distinct names",
    )


def _relay_call_accept_ok(data: Mapping[str, Any], where: str) -> None:
    """A ``relay_call`` accept (the "record v5 runner chains" table)."""
    _id_ok(data["trial_id"], f"{where}.trial_id", nullable=True)
    _require(data["method"] == "POST", f"{where}.method is POST")
    _require(
        data["path"] in RELAY_PROTOCOLS,
        f"{where}.path is a model path (without its query)",
    )
    _require(
        data["protocol"] == RELAY_PROTOCOLS.get(data["path"]),
        f"{where}.protocol is its path's",
    )
    _bool(data["stream"], f"{where}.stream")
    _str(
        data["requested_model"], f"{where}.requested_model", nullable=True, max_len=256
    )
    _hex(data["relay_request_sha256"], f"{where}.relay_request_sha256")
    _int(data["relay_request_bytes"], f"{where}.relay_request_bytes")
    _relay_names_ok(data["ignored"], f"{where}.ignored")
    _relay_names_ok(data["dropped_tools"], f"{where}.dropped_tools")


def _relay_call_outcome_ok(data: Mapping[str, Any], where: str) -> None:
    """A ``relay_call`` outcome: ``delivered`` names the gate's logical call and the bytes the
    agent received with no error type; ``refused`` made no gate call and delivered nothing;
    ``failed`` carries its error type."""
    status = data["status"]
    _require(status in RELAY_CALL_STATUSES, f"{where}.status")
    _int(data["http_status"], f"{where}.http_status", minimum=100)
    _require(data["http_status"] <= 599, f"{where}.http_status")
    _require(
        data["error_type"] is None
        or (
            isinstance(data["error_type"], str)
            and _DETAIL_CODE.fullmatch(data["error_type"]) is not None
        ),
        f"{where}.error_type",
    )
    _str(
        data["logical_call_id"],
        f"{where}.logical_call_id",
        nullable=True,
        max_len=MAX_CALL_ID,
    )
    _require(data["logical_call_id"] != "", f"{where}.logical_call_id")
    _hex(
        data["model_delivered_sha256"], f"{where}.model_delivered_sha256", nullable=True
    )
    _int(data["model_delivered_bytes"], f"{where}.model_delivered_bytes", nullable=True)
    _require(
        (data["model_delivered_sha256"] is None)
        == (data["model_delivered_bytes"] is None),
        f"{where}: the delivered body has its sha256 and size",
    )
    if status == "delivered":
        _require(
            data["error_type"] is None
            and data["logical_call_id"] is not None
            and data["model_delivered_sha256"] is not None,
            f"{where}: a delivered call names its logical call and the bytes delivered",
        )
    else:
        _require(
            data["error_type"] is not None,
            f"{where}: a {status} call has an error type",
        )
    if status == "refused":
        _require(
            data["logical_call_id"] is None and data["model_delivered_sha256"] is None,
            f"{where}: a refused call made no gate call and delivered nothing",
        )


def relay_calls(records: Sequence[Mapping[str, Any]], trial_id: Any) -> list:
    """``[(accept, outcome | None)]`` of a verified runner chain's ``relay_call`` records naming
    ``trial_id`` (None: the requests no trial's token admitted)."""
    outcomes = _call_outcomes(records, "relay_call")
    return [
        (record, outcomes.get(record["data"]["call_id"]))
        for record in records
        if record.get("observer") == "runner"
        and record.get("op") == "relay_call"
        and record.get("stage") == "accept"
        and record["data"].get("trial_id") == trial_id
    ]


def relay_call_requests(records: Sequence[Mapping[str, Any]], trial_id: str) -> list:
    """The runner side of the relay's recording parity: the sorted multiset ``[(method, path)]`` of
    a trial's ``relay_call`` accepts."""
    return sorted(
        (accept["data"]["method"], accept["data"]["path"])
        for accept, _ in relay_calls(records, trial_id)
    )


def relay_call_bodies(accept: Mapping[str, Any], outcome: Any) -> list:
    """``[(kind, sha256, bytes)]``: the bodies one ``relay_call`` names: its ``relay_request``
    and, when the agent received a reply, its ``model_delivered``."""
    data = accept["data"]
    bodies = [
        (RELAY_BODY_KIND, data["relay_request_sha256"], data["relay_request_bytes"])
    ]
    if outcome is not None and outcome.get("observer") == "runner":
        result = outcome["data"]
        if result["model_delivered_sha256"] is not None:
            bodies.append(
                (
                    "model_delivered",
                    result["model_delivered_sha256"],
                    result["model_delivered_bytes"],
                )
            )
    return bodies


def validate_runner_record(record: Any) -> Mapping[str, Any]:
    """The closed ``data`` schema of a runner-observed record: digest forms,
    integers and enums. Used by the API's J1 and by ``check_bundle``; never by sandboxd's intake,
   so a content fix here needs no image roll. A runner record is record v2, or
    record v3 or v4 in a v3 or v4 runner chain (the runner kinds are unchanged), or record v5 in
    an OpenShell variant run's runner chain (v2's kinds plus ``relay_call``, ``model_call.via``
    and the installed agent CLIs; the "record v5 runner chains" table above). Raises
    SessionError.
    """
    _require(isinstance(record, Mapping), "record is an object")
    where = f"record[{record.get('seq')}]"
    _require(
        record.get("schema")
        in (RECORD_SCHEMA_V2, RECORD_SCHEMA_V3, RECORD_SCHEMA_V4, RECORD_SCHEMA_V5),
        f"{where}.schema",
    )
    v5 = record.get("schema") == RECORD_SCHEMA_V5
    v4 = record.get("schema") == RECORD_SCHEMA_V4
    stages = (
        RUNNER_KIND_STAGES_V5
        if v5
        else RUNNER_KIND_STAGES_V4 if v4 else RUNNER_KIND_STAGES
    )
    _require(record.get("observer") == "runner", f"{where}.observer is runner")
    kind, stage = record.get("op"), record.get("stage")
    _require(
        kind in stages and stage in stages[kind],
        f"{where}: {kind!r}/{stage!r} is not a runner kind",
    )
    _require(
        record.get("request_id") is None and record.get("caller_kind") is None,
        f"{where}: runner records carry no request",
    )
    keys = (
        RUNNER_DATA_KEYS_V5 if v5 else RUNNER_DATA_KEYS_V4 if v4 else RUNNER_DATA_KEYS
    )[(kind, stage)]
    raw = record.get("data")
    optional = tuple(
        name
        for name in (
            RUNNER_DATA_OPTIONAL_KEYS_V5 if v5 else RUNNER_DATA_OPTIONAL_KEYS
        ).get((kind, stage), ())
        if isinstance(raw, Mapping) and name in raw
    )
    data = _keys(raw, keys + optional, f"{where}.data")
    where = f"{where}.data"
    for name in optional:
        _require(data[name] is not None, f"{where}.{name} is absent rather than null")
    if stage in ("accept", "outcome"):
        _call_id_ok(data, where)
    if kind == "run_open":
        _id_ok(data["run_id"], f"{where}.run_id")
        _hex(data["run_spec_sha256"], f"{where}.run_spec_sha256")
        version = _keys(
            data["runner_version"], ("version", "commit"), f"{where}.runner_version"
        )
        _str(version["version"], f"{where}.runner_version.version", max_len=128)
        _str(version["commit"], f"{where}.runner_version.commit", max_len=64)
        _require(
            data["harness"] in (HARNESSES if v4 else HARNESSES_V3), f"{where}.harness"
        )
        _require(
            data["agent"]
            in (RUN_AGENTS_V5 if v5 else RUN_AGENTS if v4 else RUN_AGENTS_V3),
            f"{where}.agent",
        )
        _require(
            data["provider"] is None or data["provider"] in PROVIDERS,
            f"{where}.provider",
        )
        _str(data["model"], f"{where}.model", nullable=True, max_len=256)
        _require(
            (data["provider"] is None) == (data["model"] is None),
            f"{where}: provider and model are both set or both null",
        )
        claim = _keys(data["claim"], ("sent_ns", "received_ns"), f"{where}.claim")
        _int(claim["sent_ns"], f"{where}.claim.sent_ns")
        _int(claim["received_ns"], f"{where}.claim.received_ns")
    elif kind == "run_limits":
        _int(
            data["max_input_tokens"],
            f"{where}.max_input_tokens",
            minimum=1,
            nullable=True,
        )
        _int(
            data["max_output_tokens"],
            f"{where}.max_output_tokens",
            minimum=1,
            nullable=True,
        )
        _str(
            data["source_call_id"],
            f"{where}.source_call_id",
            nullable=True,
            max_len=MAX_CALL_ID,
        )
        if "model_attestation" in data:
            _model_attestation_ok(
                data["model_attestation"], f"{where}.model_attestation"
            )
    elif kind == "trial_open":
        _id_ok(data["trial_id"], f"{where}.trial_id")
        _str(data["task_id"], f"{where}.task_id", max_len=512)
        _require(data["task_id"] != "", f"{where}.task_id")
        _require(data["attempt"] in TRIAL_ATTEMPTS, f"{where}.attempt")
        _str(data["set_id"], f"{where}.set_id", max_len=64)
        _require(
            data["grading_mode"] in (GRADING_MODES if v4 else GRADING_MODES_V3),
            f"{where}.grading_mode",
        )
    elif kind == "sandbox_call":
        if stage == "accept":
            _sandbox_call_accept_ok(data, where)
        else:
            _sandbox_call_outcome_ok(data, where)
    elif kind == "sandbox_bound":
        _id_ok(data["trial_id"], f"{where}.trial_id")
        _sandbox_id_ok(data["sandbox_id"], f"{where}.sandbox_id")
        _require(data["role"] in SANDBOX_ROLES, f"{where}.role")
        _require(data["caller_kind"] in OWNER_KINDS, f"{where}.caller_kind")
        _hex(data["session_sha256"], f"{where}.session_sha256")
        identity_ok(data["image"], f"{where}.image")
        _hex(data["plan_sha256"], f"{where}.plan_sha256")
    elif kind == "sandbox_unadmitted":
        _id_ok(data["trial_id"], f"{where}.trial_id")
        _sandbox_id_ok(data["sandbox_id"], f"{where}.sandbox_id")
        _require(data["reason"] in UNADMITTED_REASONS, f"{where}.reason")
        _str(
            data["observed_state"], f"{where}.observed_state", nullable=True, max_len=64
        )
        _str(data["error_code"], f"{where}.error_code", nullable=True, max_len=64)
    elif kind == "model_call":
        if stage == "accept":
            _model_call_accept_ok(data, where)
            # Shared wave 5's judge and accept keys are a v4 runner chain's (record
            # v2, v3 and v5 runner chains keep their earlier purposes and keys).
            _require(
                v4
                or (
                    data["purpose"] != JUDGE_PURPOSE
                    and not set(MODEL_CALL_ACCEPT_WAVE5_KEYS) & set(data)
                ),
                f"{where}: only a v4 runner chain has a judge call or the accept's model_role, "
                "messages_sha256 or envelope_sha256",
            )
            if "via" in data:
                _require(data["via"] == RELAY_VIA, f"{where}.via is relay")
                _require(
                    data["purpose"] == "chat",
                    f"{where}: a relay call's model call is a chat call",
                )
        else:
            _model_call_outcome_ok(data, where)
    elif kind == "relay_call":
        if stage == "accept":
            _relay_call_accept_ok(data, where)
        else:
            _relay_call_outcome_ok(data, where)
    elif kind == "trial_latch":
        _id_ok(data["trial_id"], f"{where}.trial_id")
        _require(
            data["reason"] in (LATCH_REASONS if v4 else LATCH_REASONS_V3),
            f"{where}.reason",
        )
        _str(
            data["logical_call_id"],
            f"{where}.logical_call_id",
            nullable=True,
            max_len=MAX_CALL_ID,
        )
        _sandbox_id_ok(data["sandbox_id"], f"{where}.sandbox_id", nullable=True)
    elif kind == "run_call":
        if stage == "accept":
            _require(data["route"] in RUN_CALL_ROUTES, f"{where}.route")
            _id_ok(data["trial_id"], f"{where}.trial_id", nullable=True)
            _require(
                (data["trial_id"] is None) == (data["route"] == "finish"),
                f"{where}.trial_id names the trial except on finish",
            )
            _hex(data["body_sha256"], f"{where}.body_sha256")
        else:
            _require(data["status"] in RUN_CALL_STATUSES, f"{where}.status")
            _int(
                data["http_status"], f"{where}.http_status", minimum=100, nullable=True
            )
    elif kind == "trial_result":
        _id_ok(data["trial_id"], f"{where}.trial_id")
        _require(data["attempt"] in TRIAL_ATTEMPTS, f"{where}.attempt")
        _hex(data["result_sha256"], f"{where}.result_sha256")
        _require(data["class"] in TRIAL_CLASSES, f"{where}.class")
        _require(
            data["reward_micros"] is None or type(data["reward_micros"]) is int,
            f"{where}.reward_micros",
        )
        codes = data["detail_codes"]
        _require(
            isinstance(codes, list)
            and len(codes) <= 64
            and all(
                isinstance(code, str) and _DETAIL_CODE.fullmatch(code) is not None
                for code in codes
            ),
            f"{where}.detail_codes is the claim's detail[].code list",
        )
    elif kind == "run_deadline":
        _require(data["source"] in DEADLINE_SOURCES, f"{where}.source")
        _int(data["elapsed_seconds"], f"{where}.elapsed_seconds")
        _int(data["cut_ns"], f"{where}.cut_ns")
        _int(data["signal_received_ns"], f"{where}.signal_received_ns", nullable=True)
        _require(
            (data["signal_received_ns"] is None) == (data["source"] == "runner_clock"),
            f"{where}.signal_received_ns is set exactly for an api_signal",
        )
        in_flight = data["in_flight"]
        _require(
            isinstance(in_flight, list)
            and len(in_flight) == len(set(map(repr, in_flight))),
            f"{where}.in_flight is a list of distinct trial ids",
        )
        for index, trial_id in enumerate(in_flight):
            _id_ok(trial_id, f"{where}.in_flight[{index}]")
    elif kind == "run_finish":
        _id_ok(data["run_id"], f"{where}.run_id")
        _require(data["status"] in RUN_FINISH_STATUSES, f"{where}.status")
        _hex(data["manifest_sha256"], f"{where}.manifest_sha256")
    elif kind == QA_GRADE_KIND:
        _qa_grade_ok(data, where)
    canonical(record)
    return record


# --- the key release envelope ``chutes.runner-key-release.v1`` ----------

RELEASE_SCHEMA = "chutes.runner-key-release.v1"
RELEASE_KEYS = ("header", "ciphertext")
RELEASE_HEADER_KEYS = (
    "schema",
    "sandbox_id",
    "run_id",
    "role",
    "session_sha256",
    "run_spec_sha256",
    "recipient_x25519",
    "ephemeral_x25519",
    "provider",
    "key_generation",
)
RELEASE_PLAINTEXT_KEYS = ("credential", "provider", "provider_key")
RELEASE_INFO_PREFIX = b"chutes.runner-key-release.v1|"
MAX_RELEASE_PLAINTEXT = 8192
# The distinct refusals of ``open_release``, in the order it checks them.
RELEASE_REFUSALS = (
    "role",
    "session",
    "malformed",
    "sandbox",
    "run",
    "session_sha256",
    "run_spec",
    "recipient",
    "decrypt",
    "plaintext",
)
_RELEASE_NONCE = b"\0" * 12


class ReleaseError(Exception):
    """A refused release. ``reason`` is one of RELEASE_REFUSALS; the message never carries
    envelope plaintext."""

    def __init__(self, reason: str):
        super().__init__(f"release refused: {reason}")
        self.reason = reason


def x25519_public_hex(key: x25519.X25519PrivateKey) -> str:
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )


def _release_header_ok(header: Any) -> None:
    _keys(header, RELEASE_HEADER_KEYS, "release.header")
    _require(header["schema"] == RELEASE_SCHEMA, "release.header.schema")
    _sandbox_id_ok(header["sandbox_id"], "release.header.sandbox_id")
    _id_ok(header["run_id"], "release.header.run_id")
    _require(
        header["role"] in ROLES + (RUNNER_ROLE,),
        "release.header.role is a sandbox role",
    )
    _hex(header["session_sha256"], "release.header.session_sha256")
    _hex(header["run_spec_sha256"], "release.header.run_spec_sha256")
    for name in ("recipient_x25519", "ephemeral_x25519"):
        _require(
            isinstance(header[name], str) and _X25519_HEX.fullmatch(header[name]),
            f"release.header.{name}",
        )
    _require(
        header["provider"] is None or header["provider"] in PROVIDERS,
        "release.header.provider",
    )
    if header["provider"] is None:
        _require(header["key_generation"] is None, "release.header.key_generation")
    else:
        _int(header["key_generation"], "release.header.key_generation", minimum=1)


def _release_plaintext_ok(plaintext: Any, provider: Any) -> None:
    _keys(plaintext, RELEASE_PLAINTEXT_KEYS, "release plaintext")
    _str(plaintext["credential"], "release plaintext credential", max_len=512)
    _require(plaintext["credential"] != "", "release plaintext credential")
    _require(plaintext["provider"] == provider, "release plaintext provider")
    if provider is None:
        _require(plaintext["provider_key"] is None, "release plaintext provider_key")
    else:
        _str(plaintext["provider_key"], "release plaintext provider_key", max_len=1024)
        _require(plaintext["provider_key"] != "", "release plaintext provider_key")


def _release_key(shared: bytes, header: Mapping[str, Any]) -> bytes:
    """HKDF-SHA256: salt = the session digest (32 bytes), info = the schema id, ``|`` and the
    canonical header."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(header["session_sha256"]),
        info=RELEASE_INFO_PREFIX + canonical(header),
    ).derive(shared)


def release_header(
    session: Mapping[str, Any],
    *,
    ephemeral_x25519: str,
    provider: str | None,
    key_generation: int | None,
) -> dict:
    """The cleartext, authenticated header for ``session``."""
    return {
        "schema": RELEASE_SCHEMA,
        "sandbox_id": session["sandbox_id"],
        "run_id": session["run_id"],
        "role": session["role"],
        "session_sha256": session_sha256(session),
        "run_spec_sha256": session["run_spec_sha256"],
        "recipient_x25519": session["keys"]["key_release_x25519"],
        "ephemeral_x25519": ephemeral_x25519,
        "provider": provider,
        "key_generation": key_generation,
    }


def seal_release(
    session: Mapping[str, Any],
    *,
    credential: str,
    provider: str | None,
    provider_key: str | None,
    key_generation: int | None,
    ephemeral: x25519.X25519PrivateKey | None = None,
) -> dict:
    """The API's sealing to a verified runner session (v2, or v3 or v4 with role ``runner``):
    ``{header, ciphertext}`` with a fresh ephemeral X25519 key (``ephemeral`` exists for fixed test
    vectors only), so the fixed zero nonce is safe. ``provider_key`` is null for oracle runs.
    Raises SessionError."""
    _validate_runner_session(session)
    if ephemeral is None:
        ephemeral = x25519.X25519PrivateKey.generate()
    header = release_header(
        session,
        ephemeral_x25519=x25519_public_hex(ephemeral),
        provider=provider,
        key_generation=key_generation,
    )
    _release_header_ok(header)
    plaintext = {
        "credential": credential,
        "provider": provider,
        "provider_key": provider_key,
    }
    _release_plaintext_ok(plaintext, provider)
    blob = canonical(plaintext)
    _require(len(blob) <= MAX_RELEASE_PLAINTEXT, "release plaintext size")
    recipient = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex(header["recipient_x25519"])
    )
    key = _release_key(ephemeral.exchange(recipient), header)
    ciphertext = AESGCM(key).encrypt(_RELEASE_NONCE, blob, canonical(header))
    return {
        "header": header,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def release_sha256(release: Mapping[str, Any]) -> str:
    """``begin``'s ``release_sha256``: the digest of the canonical sealed envelope."""
    return canonical_sha256(release)


def _release_shape(release: Any) -> bytes | None:
    try:
        _keys(release, RELEASE_KEYS, "release")
        _release_header_ok(release["header"])
        text = release["ciphertext"]
        _require(isinstance(text, str), "release.ciphertext")
        ciphertext = base64.b64decode(text, validate=True)
    except (SessionError, ValueError, TypeError):
        return None
    if not 16 < len(ciphertext) <= MAX_RELEASE_PLAINTEXT + 16:
        return None
    if base64.b64encode(ciphertext).decode("ascii") != text:
        return None
    return ciphertext


def _release_decrypt(
    recipient: x25519.X25519PrivateKey, header: Mapping[str, Any], ciphertext: bytes
) -> bytes | None:
    try:
        ephemeral = x25519.X25519PublicKey.from_public_bytes(
            bytes.fromhex(header["ephemeral_x25519"])
        )
        key = _release_key(recipient.exchange(ephemeral), header)
        return AESGCM(key).decrypt(_RELEASE_NONCE, ciphertext, canonical(header))
    except (InvalidTag, ValueError):
        return None


def _release_plaintext(raw: bytes, provider: Any) -> dict | None:
    try:
        plaintext = json.loads(raw.decode("utf-8"))
        _release_plaintext_ok(plaintext, provider)
        if canonical(plaintext) != raw:
            return None
    except (ValueError, SessionError):
        return None
    return plaintext


def open_release(
    release: Any,
    *,
    session: Mapping[str, Any],
    recipient: x25519.X25519PrivateKey,
) -> dict:
    """sandboxd's opening in role ``runner``: the header is checked against the
    TD's own session (sandbox, run, role, the session digest it computes itself, the run spec
    and the recipient key) before decryption. Returns ``{credential, provider, provider_key}``.
    Raises ReleaseError with a distinct reason; no refusal carries plaintext or chains an
    exception that could."""
    if not runner_session(session) or session.get("role") != RUNNER_ROLE:
        raise ReleaseError("role")
    try:
        _validate_runner_session(session)
    except SessionError:
        raise ReleaseError("session") from None
    ciphertext = _release_shape(release)
    if ciphertext is None:
        raise ReleaseError("malformed")
    header = release["header"]
    if header["role"] != RUNNER_ROLE:
        raise ReleaseError("role")
    if header["sandbox_id"] != session["sandbox_id"]:
        raise ReleaseError("sandbox")
    if header["run_id"] != session["run_id"]:
        raise ReleaseError("run")
    if header["session_sha256"] != session_sha256(session):
        raise ReleaseError("session_sha256")
    if header["run_spec_sha256"] != session["run_spec_sha256"]:
        raise ReleaseError("run_spec")
    if header["recipient_x25519"] != session["keys"]["key_release_x25519"] or header[
        "recipient_x25519"
    ] != x25519_public_hex(recipient):
        raise ReleaseError("recipient")
    raw = _release_decrypt(recipient, header, ciphertext)
    if raw is None:
        raise ReleaseError("decrypt")
    plaintext = _release_plaintext(raw, header["provider"])
    if plaintext is None:
        raise ReleaseError("plaintext")
    return plaintext


# --- SL-19 intake: the line, the envelope and the legal order -----------

RUNNER_LINE_KEYS = ("op", "kind", "stage", "data")
INTAKE_ERRORS = ("invalid_record", "closed")


class IntakeError(Exception):
    """An SL-19 append refused before any record: ``code`` is ``invalid_record`` or
    ``closed``."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _no_duplicate_keys(pairs: list) -> dict:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def runner_kind_stages(session: Any) -> Mapping[str, tuple]:
    """The runner kinds a runner TD's sandboxd admits at intake: ``RUNNER_KIND_STAGES_V5`` for a
    v5 runner session (an OpenShell variant run's runner, which records ``relay_call``),
    ``RUNNER_KIND_STAGES_V4`` for a v4 runner session (shared wave 5: ``qa_grade``), v2's
    ``RUNNER_KIND_STAGES`` for every other."""
    if (
        isinstance(session, Mapping)
        and session.get("schema") == SESSION_SCHEMA_V5
        and session.get("role") == RUNNER_ROLE
    ):
        return RUNNER_KIND_STAGES_V5
    if (
        isinstance(session, Mapping)
        and session.get("schema") == SESSION_SCHEMA_V4
        and session.get("role") == RUNNER_ROLE
    ):
        return RUNNER_KIND_STAGES_V4
    return RUNNER_KIND_STAGES


def parse_runner_line(line: bytes, *, kinds: Mapping[str, tuple] | None = None) -> dict:
    """One SL-19 request line (without its newline): at most 262,144 bytes of UTF-8 JSON, either
    ``{"op": "handover"}`` or exactly ``{op: "append", kind, stage, data}`` with ``data`` an
    object, ``kind`` a runner kind, ``stage`` one it allows, and for an accept or outcome a
    ``data.call_id`` string of 1-64 characters. Record content is not checked.
    ``kinds``: the session's table (``runner_kind_stages``); v2's when None. Raises IntakeError
    ``invalid_record``."""
    table = RUNNER_KIND_STAGES if kinds is None else kinds
    if not isinstance(line, (bytes, bytearray)):
        raise IntakeError("invalid_record", "a line is bytes")
    if len(line) > MAX_RUNNER_LINE_BYTES:
        raise IntakeError(
            "invalid_record", f"a line over {MAX_RUNNER_LINE_BYTES} bytes"
        )
    try:
        request = json.loads(
            bytes(line).decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_constant,
        )
    except ValueError:
        raise IntakeError("invalid_record", "the line is not one JSON object") from None
    if not isinstance(request, dict):
        raise IntakeError("invalid_record", "the line is not one JSON object")
    if request.get("op") == "handover":
        if set(request) != {"op"}:
            raise IntakeError("invalid_record", "handover carries nothing else")
        return request
    if request.get("op") != "append" or set(request) != set(RUNNER_LINE_KEYS):
        raise IntakeError("invalid_record", "the envelope is {op, kind, stage, data}")
    kind, stage, data = request["kind"], request["stage"], request["data"]
    if not isinstance(kind, str) or kind not in table:
        raise IntakeError("invalid_record", "kind is not a runner kind")
    if stage not in table[kind]:
        raise IntakeError("invalid_record", f"stage is not one {kind} allows")
    if not isinstance(data, dict):
        raise IntakeError("invalid_record", "data is an object")
    if stage in ("accept", "outcome"):
        call_id = data.get("call_id")
        if not isinstance(call_id, str) or not 1 <= len(call_id) <= MAX_CALL_ID:
            raise IntakeError("invalid_record", "data.call_id")
    try:
        canonical(data)
    except SessionError:
        raise IntakeError("invalid_record", "data has no canonical form") from None
    return request


class RunnerOrder:
    """SL-19's legal order over runner appends, shared by sandboxd's intake and
    ``check_bundle_v2``: ``run_open`` first and once; an outcome needs an open accept of its kind
    with its ``call_id`` (a ``call_id`` is never reused); at most 256 open accepts; ``run_finish``
    once, then only one ``run_call`` accept with ``route == "finish"`` and its outcome; after
    ``runner_exit`` every append is ``closed`` and each open accept is settled, in accept-seq
    order. ``state()`` is JSON for a stored walk."""

    def __init__(self, state: Mapping[str, Any] | None = None):
        state = state or {}
        self.opened = bool(state.get("opened", False))
        self.finished = bool(state.get("finished", False))
        self.finish_call = state.get("finish_call")
        self.exited = bool(state.get("exited", False))
        self.open = {
            call_id: (kind, seq) for call_id, kind, seq in state.get("open", ())
        }
        self.used = set(state.get("used", ()))

    def state(self) -> dict:
        return {
            "opened": self.opened,
            "finished": self.finished,
            "finish_call": self.finish_call,
            "exited": self.exited,
            "open": [
                [call_id, kind, seq] for call_id, (kind, seq) in self.open.items()
            ],
            "used": sorted(self.used),
        }

    def admit(self, kind: str, stage: str, data: Mapping[str, Any], seq: int) -> None:
        """Check one runner append against the order and apply it; raises IntakeError and
        changes nothing on a refusal."""
        if self.exited:
            raise IntakeError("closed", "the runner has exited")
        if not self.opened:
            if kind != "run_open":
                raise IntakeError("invalid_record", "run_open comes first")
            self.opened = True
            return
        if kind == "run_open":
            raise IntakeError("invalid_record", "a second run_open")
        if kind == "run_finish":
            if self.finished:
                raise IntakeError("invalid_record", "a second run_finish")
            self.finished = True
            return
        call_id = data.get("call_id")
        if self.finished:
            finish_accept = (
                kind == "run_call"
                and stage == "accept"
                and data.get("route") == "finish"
                and self.finish_call is None
            )
            finish_outcome = (
                kind == "run_call"
                and stage == "outcome"
                and call_id is not None
                and call_id == self.finish_call
            )
            if not (finish_accept or finish_outcome):
                raise IntakeError(
                    "invalid_record", "after run_finish only the finish run_call pair"
                )
        if stage == "accept":
            if call_id in self.used:
                raise IntakeError("invalid_record", "a call_id is used once")
            if len(self.open) >= MAX_OPEN_ACCEPTS:
                raise IntakeError("invalid_record", "256 accepts are open")
            self.used.add(call_id)
            self.open[call_id] = (kind, seq)
            if self.finished:
                self.finish_call = call_id
        elif stage == "outcome":
            if self.open.get(call_id, (None,))[0] != kind:
                raise IntakeError(
                    "invalid_record", "an outcome without its open accept"
                )
            del self.open[call_id]

    def runner_exit(self) -> list:
        """sandboxd's ``runner_exit``: from now on every append is ``closed``. Returns the open
        accepts to settle, ``[(call_id, kind, accept_seq)]`` in accept-seq order."""
        self.exited = True
        return self.unsettled()

    def unsettled(self) -> list:
        return sorted(
            ((call_id, kind, seq) for call_id, (kind, seq) in self.open.items()),
            key=lambda item: item[2],
        )

    def settle(self, kind: str, call_id: str) -> None:
        """A settlement: after ``runner_exit``, of the oldest open accept, in order."""
        pending = self.unsettled()
        if not self.exited:
            raise IntakeError("invalid_record", "a settlement before runner_exit")
        if not pending or pending[0][:2] != (call_id, kind):
            raise IntakeError("invalid_record", "settlements follow accept-seq order")
        del self.open[call_id]


def intake_line(
    order: RunnerOrder,
    line: bytes,
    seq: int,
    *,
    kinds: Mapping[str, tuple] | None = None,
) -> dict:
    """SL-19's whole intake decision for one line, before any record: ``closed`` once the
    runner has exited, else ``parse_runner_line`` (with ``kinds``) and, for an append,
    ``order.admit`` with the seq the record would get. Returns the parsed request; raises
    IntakeError."""
    if order.exited:
        raise IntakeError("closed", "the runner has exited")
    request = parse_runner_line(line, kinds=kinds)
    if request["op"] == "append":
        order.admit(request["kind"], request["stage"], request["data"], seq)
    return request


# --- the v2 runner chain: an incremental walk and check_bundle_v2 (J1) ------

SETTLEMENT_CAUSE_OF_EXIT = {"exited": "runner_exit", "close": "close"}


class _WalkV2(_Walk):
    """v1's record grammar for a runner TD's chain, plus the runner records under SL-19's legal
    order, ``runner_exit`` (before the self-close ``runner_exited`` when the runner exits, after
    the close accept on a requested close), the settlements (after ``runner_exit``, before the
    final summary, in accept-seq order) and the incremental bootstrap shape."""

    def __init__(self, session: Mapping[str, Any]):
        super().__init__(session)
        self.order = RunnerOrder()
        self.runner_exit: dict | None = None
        self.shape = "scan"  # scan | suffix | free
        self.suffix_at: int | None = None
        self.suffix_pos = 0
        self.call_trials: dict[str, Any] = {}

    # state (JSON) ----------------------------------------------------------------------------

    def state(self) -> dict:
        window = self.window
        if window is not None:
            window = {
                "request_id": window["request_id"],
                "from": window["from"],
                "to": window["to"],
                "open_at_accept": sorted(window["open_at_accept"]),
                "cuts": sorted([conn, seq] for conn, seq in window["cuts"].items()),
                "summary": window["summary"],
            }
        return {
            "phase": self.phase,
            "revision": self.revision,
            "candidate_started": self.candidate_started,
            "begin": self.begin,
            "pending": sorted(
                [op, rid, seq] for (op, rid), seq in self.pending.items()
            ),
            "open_conns": sorted([conn, seq] for conn, seq in self.open_conns.items()),
            "seen_conns": sorted(self.seen_conns),
            "window": window,
            "close_accept": self.close_accept,
            "close_stage": self.close_stage,
            "unknown_outcomes": self.unknown_outcomes,
            "order": self.order.state(),
            "runner_exit": self.runner_exit,
            "shape": self.shape,
            "suffix_at": self.suffix_at,
            "suffix_pos": self.suffix_pos,
            "call_trials": dict(sorted(self.call_trials.items())),
        }

    @classmethod
    def resume(cls, session: Mapping[str, Any], state: Mapping[str, Any]) -> "_WalkV2":
        walk = cls(session)
        walk.phase = state["phase"]
        walk.revision = state["revision"]
        walk.candidate_started = state["candidate_started"]
        walk.begin = state["begin"]
        walk.pending = {(op, rid): seq for op, rid, seq in state["pending"]}
        walk.open_conns = {conn: seq for conn, seq in state["open_conns"]}
        walk.seen_conns = set(state["seen_conns"])
        window = state["window"]
        if window is not None:
            window = {
                "request_id": window["request_id"],
                "from": window["from"],
                "to": window["to"],
                "open_at_accept": set(window["open_at_accept"]),
                "cuts": {conn: seq for conn, seq in window["cuts"]},
                "summary": window["summary"],
            }
        walk.window = window
        walk.close_accept = state["close_accept"]
        walk.close_stage = state["close_stage"]
        walk.unknown_outcomes = state["unknown_outcomes"]
        walk.order = RunnerOrder(state["order"])
        walk.runner_exit = state["runner_exit"]
        walk.shape = state["shape"]
        walk.suffix_at = state["suffix_at"]
        walk.suffix_pos = state["suffix_pos"]
        walk.call_trials = dict(state["call_trials"])
        return walk

    # grammar ---------------------------------------------------------------------------------

    def _bootstrap_shape(self, record: Mapping[str, Any]) -> None:
        """v1's ``_check_bootstrap_shape``, one record at a time."""
        if self.shape == "free":
            return
        op, stage, seq = record["op"], record["stage"], record["seq"]
        if self.shape == "suffix":
            expected = _BOOTSTRAP_SUFFIX[self.suffix_pos : self.suffix_pos + 1]
            if expected != ((op, stage),):
                _fail(
                    "bootstrap_boundary", "the bootstrap close sequence", self.suffix_at
                )
            self.suffix_pos += 1
            return
        if (
            op == "begin"
            and stage == "outcome"
            and record["data"]["status"] == "completed"
        ):
            self.shape = "free"
        elif op == "close" and stage == "accept":
            self.shape, self.suffix_at, self.suffix_pos = "suffix", seq, 1
        elif op not in ("open", "egress_health", "begin"):
            _fail("bootstrap_boundary", f"{op} before the begin outcome", seq)

    def step(self, record: Mapping[str, Any]) -> None:
        seq, op, stage = record["seq"], record["op"], record["stage"]
        if self.close_stage == "done":
            _fail("record_after_close", f"{op} after the close outcome", seq)
        if seq > 0:
            self._bootstrap_shape(record)
        if record["observer"] == "runner":
            self._runner(record)
        elif is_settlement(record):
            self._settlement(record)
        elif op == "runner_exit":
            self._runner_exit(record)
        elif (
            op == "close"
            and stage == "accept"
            and record["data"]["reason"] == "runner_exited"
        ):
            self._close_runner_exited(record)
        else:
            if op == "close" and stage == "accept" and self.runner_exit is not None:
                _fail(
                    "close_grammar", "after runner_exit the close is runner_exited", seq
                )
            if op == "close" and stage == "outcome":
                self._before_close_outcome(record)
            super().step(record)

    def _order(self, record: Mapping[str, Any]) -> None:
        try:
            self.order.admit(
                record["op"], record["stage"], record["data"], record["seq"]
            )
        except IntakeError as exc:
            _fail("runner_order", exc.detail, record["seq"])

    def _runner(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        if self.begin != "completed":
            _fail("bootstrap_boundary", "a runner record before the begin outcome", seq)
        if self.runner_exit is not None:
            _fail("runner_order", "a runner record after runner_exit", seq)
        if self.close_stage not in ("none", "accepted"):
            _fail("close_grammar", "a runner record after the final summary", seq)
        self._envelope(record)
        self._order(record)
        if record["stage"] == "accept":
            self.call_trials[data["call_id"]] = data.get("trial_id")

    def _runner_exit(self, record: Mapping[str, Any]) -> None:
        seq, cause = record["seq"], record["data"]["cause"]
        if self.runner_exit is not None:
            _fail("runner_order", "a second runner_exit", seq)
        if self.begin != "completed":
            _fail("bootstrap_boundary", "runner_exit before the begin outcome", seq)
        if self.close_stage not in ("none", "accepted"):
            _fail("close_grammar", "runner_exit after the final summary", seq)
        if (cause == "exited") != (self.close_accept is None):
            _fail(
                "close_grammar",
                "runner_exit exited precedes the close; close follows the close accept",
                seq,
            )
        self._envelope(record)
        self.order.runner_exit()
        self.runner_exit = {
            "seq": seq,
            "cause": cause,
            "exit_code": record["data"]["exit_code"],
            "oom_kill": record["data"]["oom_kill"],
        }

    def _settlement(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        if self.runner_exit is None:
            _fail("runner_order", "a settlement before runner_exit", seq)
        if self.close_stage not in ("none", "accepted"):
            _fail("close_grammar", "a settlement after the final summary", seq)
        if data["cause"] != SETTLEMENT_CAUSE_OF_EXIT[self.runner_exit["cause"]]:
            _fail("close_grammar", "the settlement cause is not the exit's", seq)
        self._envelope(record)
        try:
            self.order.settle(record["op"], data["call_id"])
        except IntakeError as exc:
            _fail("runner_order", exc.detail, seq)
        self.unknown_outcomes += 1

    def _close_runner_exited(self, record: Mapping[str, Any]) -> None:
        seq = record["seq"]
        if self.close_accept is not None:
            _fail("close_grammar", "two close accepts", seq)
        if self.runner_exit is None or self.runner_exit["cause"] != "exited":
            _fail("close_grammar", "runner_exited without the runner's exit", seq)
        if (
            record["request_id"] != f"self:{self.sandbox_id}"
            or record["caller_kind"] is not None
        ):
            _fail("close_grammar", "runner_exited is a self close", seq)
        self._envelope(record)
        self.close_accept = record
        self.close_stage = "accepted"

    def _before_close_outcome(self, record: Mapping[str, Any]) -> None:
        seq = record["seq"]
        if self.begin == "completed" and self.runner_exit is None:
            _fail("runner_order", "no runner_exit before the close outcome", seq)
        if self.order.open:
            _fail(
                "unpaired_accept",
                f"runner calls {sorted(self.order.open)} unsettled",
                seq,
            )


def _content_trial(walk: _WalkV2, record: Mapping[str, Any]) -> Any:
    data = record.get("data")
    if not isinstance(data, Mapping):
        return None
    trial_id = data.get("trial_id")
    if isinstance(trial_id, str):
        return trial_id
    call_id = data.get("call_id")
    if record.get("stage") == "outcome" and isinstance(call_id, str):
        trial_id = walk.call_trials.get(call_id)
        return trial_id if isinstance(trial_id, str) else None
    return None


class RunnerChainWalk:
    """J1's incremental walk of a runner TD's chain: signatures under the
    session's T, ``prev_sha256`` links, observers, no fork, schema v2, the SL-19 legal order and
    the v2 close grammar; sandboxd and egress records with ``validate_record_v2(mode="full")``;
    runner records with ``validate_runner_record``, whose failures are listed per record (they
    fail J1 for the named trial, or every trial when none is named) without ending the walk.

    ``extend(entries)`` continues from the stored verified head; ``state()`` is canonical JSON
    to store with it; ``RunnerChainWalk(session, signature, state=...)`` resumes. A walk that
    is invalid stays invalid. ``check_bundle_v2`` is one ``extend`` over the whole chain.

    A v3 session with role ``runner`` is walked the same way over record v3
    (``validate_record_v3``), with v3's ``open`` data and the ``clock`` rule. Its stored state
    also carries ``schema`` (the session's) and its result ``clock``; a v2 walk's state and
    result are unchanged. A v4 runner session (always isolated) is walked
    as a v3 one over record v4 (``validate_record_v4``: ``open`` names the isolated boundary),
    and a v5 runner session (an OpenShell variant run's runner) as a v4 one over record v5
    (``validate_record_v5``: the runner kinds gain ``relay_call``).
    """

    def __init__(
        self,
        session: Mapping[str, Any],
        session_signature: str,
        *,
        state: Mapping[str, Any] | None = None,
    ):
        self.session = session
        self.schema = session.get("schema") if isinstance(session, Mapping) else None
        self.v3 = self.schema in (
            SESSION_SCHEMA_V3,
            SESSION_SCHEMA_V4,
            SESSION_SCHEMA_V5,
        )
        self.result: dict[str, Any] = {
            "state": "incomplete",
            "failure": None,
            "detail": "",
            "seq": None,
            "records": 0,
            "head": None,
            "candidate_started": False,
            "close_reason": None,
            "unknown_outcomes": 0,
            "runner_exit": None,
            "content_failures": [],
        }
        if self.v3:
            self.result["clock"] = _Clock.empty()
        self.walk: _WalkV2 | None = None
        try:
            try:
                _validate_runner_session(session)
            except SessionError as exc:
                _fail("schema", f"session: {exc}")
            keys = session["keys"]
            if not verify_session_signature(
                session, session_signature, keys["issuer_cert_pem"]
            ):
                _fail("signature", "the session signature does not verify")
            issuer = x509.load_pem_x509_certificate(
                keys["issuer_cert_pem"].encode("ascii")
            )
            if spki_sha256(issuer) != keys["issuer_spki_sha256"]:
                _fail("signature", "issuer_spki_sha256 is not the issuer certificate's")
        except BundleFailure as exc:
            self._invalid(exc)
            return
        self.digest = session_sha256(session)
        walk_type = _RunnerWalkV3 if self.v3 else _WalkV2
        if state is None:
            self.walk = walk_type(session)
            self.prev = ZERO_SHA256
        else:
            if state["session_sha256"] != self.digest or state.get("schema") != (
                self.schema if self.v3 else None
            ):
                raise SessionError("the stored walk is for another session")
            self.result = json.loads(json.dumps(state["result"]))
            self.prev = state["prev"]
            self.walk = (
                None
                if self.result["state"] == "invalid"
                else walk_type.resume(session, state["walk"])
            )

    def _invalid(self, exc: BundleFailure) -> None:
        self.walk = None
        self.result.update(
            {
                "state": "invalid",
                "failure": exc.failure,
                "detail": exc.detail,
                "seq": exc.seq,
            }
        )

    def state(self) -> dict:
        state = {
            "session_sha256": getattr(self, "digest", None),
            "prev": getattr(self, "prev", ZERO_SHA256),
            "result": self.result,
            "walk": None if self.walk is None else self.walk.state(),
        }
        if self.v3:
            state["schema"] = self.schema
        return state

    def extend(self, entries: Sequence[Mapping[str, Any]]) -> dict:
        """Walk ``[{record, signature}]`` continuing at seq ``result.records``."""
        if self.walk is None:
            return self.result
        walk, result = self.walk, self.result
        validate = {
            SESSION_SCHEMA_V3: validate_record_v3,
            SESSION_SCHEMA_V4: validate_record_v4,
            SESSION_SCHEMA_V5: validate_record_v5,
        }.get(self.schema, validate_record_v2)
        # A runner record's content: v2's ``validate_runner_record``; for record v3 (v4) through
        # ``validate_record_v3`` (``validate_record_v4``) (``full``), which adds no other check
        # once the intake passed and answers SessionError for a value of the wrong JSON type.
        content = (
            partial(validate, session=self.session, mode="full")
            if self.v3
            else validate_runner_record
        )
        try:
            for entry in entries:
                index = result["records"]
                if not isinstance(entry, Mapping) or set(entry) != {
                    "record",
                    "signature",
                }:
                    _fail("schema", "a transcript entry is {record, signature}", index)
                record, signature = entry["record"], entry["signature"]
                try:
                    validate(record, session=self.session, mode="intake")
                    if record["observer"] != "runner":
                        validate(record, session=self.session, mode="full")
                except SessionError as exc:
                    _fail("schema", str(exc), index)
                if record["seq"] < index:
                    _fail("fork", f"a second record with seq {record['seq']}", index)
                if record["seq"] != index:
                    _fail(
                        "chain_break", f"seq {record['seq']} at position {index}", index
                    )
                if record["session_sha256"] != self.digest:
                    _fail("chain_break", "the record names another session", index)
                if record["prev_sha256"] != self.prev:
                    _fail("chain_break", "prev_sha256 does not link", index)
                if not verify_record_signature(
                    record, signature, self.session["keys"]["transcript_ed25519"]
                ):
                    _fail("signature", "the record signature does not verify", index)
                walk.step(record)
                if record["observer"] == "runner":
                    try:
                        content(record)
                    except SessionError as exc:
                        result["content_failures"].append(
                            {
                                "seq": index,
                                "trial_id": _content_trial(walk, record),
                                "detail": str(exc),
                            }
                        )
                self.prev = record_link(record, signature)
                result["records"] = index + 1
                result["head"] = {"seq": index, "sha256": self.prev}
                result["candidate_started"] = walk.candidate_started
                result["unknown_outcomes"] = walk.unknown_outcomes
                result["runner_exit"] = walk.runner_exit
                if isinstance(walk, _RunnerWalkV3):
                    result["clock"] = walk.clock.state()
                if walk.close_stage == "done":
                    result["state"] = "complete"
                    result["close_reason"] = record["data"]["reason"]
        except BundleFailure as exc:
            self._invalid(exc)
        return result


def check_bundle_v2(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """``check_bundle`` for a runner TD chain (v2, or v3, v4 or v5 with role ``runner``): ``{state,
    failure, detail, seq, records, head, candidate_started, close_reason, unknown_outcomes,
    runner_exit, content_failures}`` (and ``clock`` for v3 and v4). ``records`` (the verified
    prefix) counts the records before an ``invalid`` failure.
    """
    return RunnerChainWalk(session, session_signature).extend(records)


# --- record v3, its walk rules and check_bundle_v3 ---------------------------

# The isolation self-check sandboxd signs into ``open``: every value is
# ``absent`` or ``hidden``; a TD whose self-check fails never reaches ``open``.
ISOLATION_DEVICE_PATHS = (
    "/dev/sev-guest",
    "/dev/tdx_guest",
    "/dev/tpm0",
    "/dev/tpmrm0",
)
ISOLATION_KEYS = ("boot_key", "configfs", "devices", "tdx_measurements")
ISOLATION_STATES = ("absent", "hidden")
OPEN_DATA_KEYS_V3 = ("isolation", "state")
# ``process_exit`` (sandboxd, outcome): a started background process ended by itself
# (``exited``) or sandboxd killed its tree (``killed``, at a ``process_stop`` or the close).
PROCESS_EXIT_KEYS = (
    "drained",
    "duration_ms",
    "exit_code",
    "process_id",
    "signal",
    "status",
    "stderr",
    "stdout",
)
PROCESS_EXIT_STATUSES = ("exited", "killed")
EVENT_KINDS_V3 = EVENT_KINDS + ("process_exit",)


def _open_data_v3_ok(data: Any, where: str) -> None:
    _keys(data, OPEN_DATA_KEYS_V3, where)
    _require(data["state"] == "bootstrap", f"{where}.state")
    isolation = _keys(data["isolation"], ISOLATION_KEYS, f"{where}.isolation")
    for name in ("boot_key", "configfs", "tdx_measurements"):
        _require(
            isolation[name] in ISOLATION_STATES,
            f"{where}.isolation.{name} is absent or hidden",
        )
    devices = _keys(
        isolation["devices"], ISOLATION_DEVICE_PATHS, f"{where}.isolation.devices"
    )
    for path in ISOLATION_DEVICE_PATHS:
        _require(
            devices[path] in ISOLATION_STATES,
            f"{where}.isolation.devices[{path}] is absent or hidden",
        )


def _process_exit_data_ok(data: Any, where: str) -> None:
    _keys(data, PROCESS_EXIT_KEYS, where)
    _bool(data["drained"], f"{where}.drained")
    _int(data["duration_ms"], f"{where}.duration_ms")
    _int(data["exit_code"], f"{where}.exit_code", nullable=True)
    _str(data["process_id"], f"{where}.process_id", max_len=64)
    _int(data["signal"], f"{where}.signal", nullable=True)
    _require(data["status"] in PROCESS_EXIT_STATUSES, f"{where}.status")
    _stream_ok(data["stdout"], f"{where}.stdout")
    _stream_ok(data["stderr"], f"{where}.stderr")


def _sandbox_record_v3_ok(record: Mapping[str, Any], where: str) -> None:
    """v1's per-op rules (``validate_record``) for a v3 sandbox chain's operations and egress
    events."""
    op, stage, data = record["op"], record["stage"], record["data"]
    _require(stage in ("accept", "outcome"), f"{where}.stage")
    _require(record["observer"] in ("sandboxd", "egress"), f"{where}.observer")
    if op in OPERATIONS:
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        request_id = record["request_id"]
        if op == "close":
            _require(
                record["caller_kind"] is None or record["caller_kind"] in CALLER_KINDS,
                f"{where}.caller_kind",
            )
            _require(
                isinstance(request_id, str)
                and request_id.split(":", 1)[0] in ("close", "self"),
                f"{where}.request_id",
            )
        else:
            _require(record["caller_kind"] in CALLER_KINDS, f"{where}.caller_kind")
        if stage == "accept":
            _accept_data_ok(op, data, f"{where}.data")
        else:
            _outcome_data_ok(op, data, f"{where}.data")
        sid = record["sandbox_id"]
        if op == "exec" and stage == "accept":
            _require(
                request_id_valid(op, request_id, sid, exec_id=data["exec_id"]),
                f"{where}.request_id",
            )
        elif op == "exec":
            _require(
                isinstance(request_id, str) and request_id.startswith("exec:"),
                f"{where}.request_id",
            )
        elif op != "close":
            _require(request_id_valid(op, request_id, sid), f"{where}.request_id")
    elif op in EGRESS_KINDS:
        _require(
            stage == ("accept" if op == "egress_accept" else "outcome"),
            f"{where}.stage",
        )
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: events carry no request",
        )
        _event_data_ok(op, data, f"{where}.data")
    else:
        raise SessionError(f"{where}.op {op!r} is not a record v3 kind")


def _runner_record_v3_ok(
    record: Mapping[str, Any], session: Mapping[str, Any], mode: str, where: str
) -> None:
    """v2's per-observer rules (``validate_record_v2``) for a v3, v4 or v5 runner chain's
    records; a record v5 runner chain's tables are ``KIND_STAGES_V5_RUNNER`` (``relay_call``).
    """
    stage, observer, op, data = (
        record["stage"],
        record["observer"],
        record["op"],
        record["data"],
    )
    _require(stage in RECORD_STAGES_V2, f"{where}.stage")
    _require(observer in OBSERVERS_V2, f"{where}.observer")
    tables = {
        RECORD_SCHEMA_V5: KIND_STAGES_V5_RUNNER,
        RECORD_SCHEMA_V4: KIND_STAGES_V4_RUNNER,  # shared wave 5: ``qa_grade``
    }.get(record["schema"], KIND_STAGES_V2)
    table = cast(Mapping[str, tuple], tables[observer])
    _require(
        isinstance(op, str) and op in table,
        f"{where}.op {op!r} is not a {observer} kind",
    )
    _require(stage in table[op], f"{where}.stage {stage!r} for {op}")
    _require(isinstance(data, Mapping), f"{where}.data is an object")
    if observer == "runner" or is_settlement(record):
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: runner records carry no request",
        )
        if stage in ("accept", "outcome"):
            _call_id_ok(data, f"{where}.data")
    if is_settlement(record):
        _settlement_ok(record, where)  # the settlement's closed form, in both modes
    if mode == "full":
        if observer == "runner":
            validate_runner_record(record)
        else:
            _v2_platform_record_ok(record, session, where)


def validate_record_v3(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    """A ``chutes.sandbox-record.v3`` record of ``session``'s chain. Raises
    SessionError.

    The envelope is v1's 17 keys with their types; the record names the session's sandbox.
    ``open`` carries v3's data (the isolation self-check). In a sandbox chain (console, agent,
    grader) the kinds are v1's operations and egress events plus ``process_exit`` (sandboxd,
    ``outcome``, no request), each with v1's rules; ``mode`` changes nothing there. In a runner
    chain the kinds are v2's per-observer table, and ``mode`` is as ``validate_record_v2``'s:
    ``intake`` checks the envelope, the kind and stage, the ``call_id`` form and the
    settlement form; ``full`` adds the runner record content and the v2 platform deltas.
    A value of the wrong JSON type anywhere is a SessionError too.
    """
    return _v3_typed("record", _record_v3_ok, record, session=session, mode=mode)


def _record_v3_ok(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    where = _record_envelope_v3_ok(record, session, mode, RECORD_SCHEMA_V3)
    op = record["op"]
    if not runner_session(session):
        # A sandbox chain's kinds: v1's operations and ``EVENT_KINDS_V3``.
        _require(
            isinstance(op, str) and (op in OPERATIONS or op in EVENT_KINDS_V3),
            f"{where}.op {op!r} is not a record v3 kind",
        )
    if op in ("open", "process_exit"):
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        _require(record["stage"] == "outcome", f"{where}.stage")
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: events carry no request",
        )
        if op == "open":
            _open_data_v3_ok(record["data"], f"{where}.data")
        else:
            _require(
                not runner_session(session), f"{where}: a runner chain has no processes"
            )
            _process_exit_data_ok(record["data"], f"{where}.data")
    elif runner_session(session):
        _runner_record_v3_ok(record, session, mode, where)
    else:
        _sandbox_record_v3_ok(record, where)
    canonical(record)
    return record


def _record_envelope_v3_ok(
    record: Any, session: Mapping[str, Any], mode: str, schema: str
) -> str:
    """The envelope of a record v3 or v4 (v1's 17 keys with their types, the record naming the
    session's sandbox); returns the record's ``where`` label."""
    _require(mode in ("intake", "full"), "mode is intake or full")
    _require(isinstance(session, Mapping), "the session is an object")
    _keys(record, RECORD_ENVELOPE_KEYS, "record")
    where = f"record[{record.get('seq')}]"
    _require(record["schema"] == schema, f"{where}.schema")
    _require(
        is_uuid4(record["sandbox_id"])
        and record["sandbox_id"] == session.get("sandbox_id"),
        f"{where}.sandbox_id",
    )
    _hex(record["session_sha256"], f"{where}.session_sha256")
    _int(record["seq"], f"{where}.seq")
    _hex(record["prev_sha256"], f"{where}.prev_sha256")
    _require(record["egress_phase"] in PHASES, f"{where}.egress_phase")
    _int(record["egress_revision"], f"{where}.egress_revision")
    _bool(record["candidate_started"], f"{where}.candidate_started")
    _int(record["mono_start_ns"], f"{where}.mono_start_ns")
    _int(record["mono_end_ns"], f"{where}.mono_end_ns")
    _require(record["mono_end_ns"] >= record["mono_start_ns"], f"{where}.mono_end_ns")
    _require(
        isinstance(record["wall_time"], str)
        and _WALL_TIME.fullmatch(record["wall_time"]) is not None,
        f"{where}.wall_time",
    )
    return where


class _Clock:
    """v3's clock rule (failure ``clock``): record 0 ends at or after the session's
    ``monotonic_anchor_ns`` and every later record ends at or after the one before it
    (``mono_start_ns <= mono_end_ns`` is the record's own rule). ``wall_time`` is reported,
    never ordered: a stepped TD clock is not a transcript defect. The walks apply it after a
    record's grammar and process rules, so a record those refuse is named by them, not
    ``clock``."""

    KEYS = ("first_mono_ns", "last_mono_ns", "first_wall", "last_wall")

    def __init__(self, anchor: int, state: Mapping[str, Any] | None = None):
        self.anchor = anchor
        state = state or {}
        self.first_mono_ns = state.get("first_mono_ns")
        self.last_mono_ns = state.get("last_mono_ns")
        self.first_wall = state.get("first_wall")
        self.last_wall = state.get("last_wall")

    @classmethod
    def empty(cls) -> dict:
        return {name: None for name in cls.KEYS}

    def step(self, record: Mapping[str, Any]) -> None:
        end = record["mono_end_ns"]
        if self.last_mono_ns is None:
            if end < self.anchor:
                _fail(
                    "clock",
                    "the first record ends before the session's monotonic anchor",
                    record["seq"],
                )
            self.first_mono_ns, self.first_wall = end, record["wall_time"]
        elif end < self.last_mono_ns:
            _fail("clock", "mono_end_ns is before the previous record's", record["seq"])
        self.last_mono_ns, self.last_wall = end, record["wall_time"]

    def state(self) -> dict:
        return {name: getattr(self, name) for name in self.KEYS}


class _WalkV3(_Walk):
    """v1's record grammar (close grammar, bootstrap boundary, transitions) for a v3 sandbox
    chain, plus the ``clock`` rule and the process rules: a started process is
    one whose ``process_start`` outcome is ``completed``, naming a ``process_id`` not seen
    before; every ``process_exit`` names a started process that has not exited; a completed
    ``process_stop`` of a started process follows its ``process_exit``; ``process_exit`` may
    come until the final egress summary (sandboxd kills live processes after the close accept);
    and at the close outcome no started process lacks its ``process_exit``
    (``process_unsettled``). A ``process_start`` settled ``failed`` or ``outcome_unknown`` names
    no process and gets no ``process_exit``."""

    def __init__(self, session: Mapping[str, Any]):
        super().__init__(session)
        self.clock = _Clock(session["monotonic_anchor_ns"])
        self.started: dict[str, int] = {}  # process_id -> its start outcome's seq
        self.exited: dict[str, int] = {}  # process_id -> its process_exit's seq

    def step(self, record: Mapping[str, Any]) -> None:
        # The grammar and the process rules name a record first; the clock orders the records
        # they admit (a record after the close outcome is ``record_after_close``, a seq 0 that
        # is not ``open`` is ``schema``, whatever their times).
        if record["op"] == "process_exit":
            self._process_exit(record)
        else:
            super().step(record)
            self._process_rules(record)
        self.clock.step(record)

    def _process_rules(self, record: Mapping[str, Any]) -> None:
        seq, op, data = record["seq"], record["op"], record["data"]
        if record["stage"] != "outcome" or data.get("status") != "completed":
            return
        if op == "process_start":
            process_id = data["process_id"]
            if process_id in self.started:
                _fail("schema", f"process {process_id!r} is started twice", seq)
            self.started[process_id] = seq
        elif op == "process_stop":
            process_id = data["process_id"]
            if process_id in self.started and process_id not in self.exited:
                _fail(
                    "schema",
                    f"the stop of process {process_id!r} precedes its process_exit",
                    seq,
                )
        elif op == "close":
            unsettled = sorted(set(self.started) - set(self.exited))
            if unsettled:
                _fail(
                    "process_unsettled",
                    f"processes {unsettled} have no process_exit",
                    seq,
                )

    def _process_exit(self, record: Mapping[str, Any]) -> None:
        seq, process_id = record["seq"], record["data"]["process_id"]
        if self.close_stage == "done":
            _fail("record_after_close", "process_exit after the close outcome", seq)
        if seq == 0:
            _fail("schema", "seq 0 is the open record", seq)
        self._envelope(record)
        if self.close_stage not in ("none", "accepted"):
            _fail("close_grammar", "process_exit after the final summary", seq)
        if process_id not in self.started:
            _fail(
                "schema", f"process_exit names process {process_id!r}, not started", seq
            )
        if process_id in self.exited:
            _fail("schema", f"a second process_exit for process {process_id!r}", seq)
        self.exited[process_id] = seq


class _RunnerWalkV3(_WalkV2):
    """``_WalkV2`` for a v3 runner chain, plus the ``clock`` rule (its state carries the
    clock)."""

    def __init__(self, session: Mapping[str, Any]):
        super().__init__(session)
        self.clock = _Clock(session["monotonic_anchor_ns"])

    def state(self) -> dict:
        return {**super().state(), "clock": self.clock.state()}

    @classmethod
    def resume(
        cls, session: Mapping[str, Any], state: Mapping[str, Any]
    ) -> "_RunnerWalkV3":
        walk = cast(_RunnerWalkV3, super().resume(session, state))
        walk.clock = _Clock(session["monotonic_anchor_ns"], state["clock"])
        return walk

    def step(self, record: Mapping[str, Any]) -> None:
        # The grammar names a record first; the clock orders the records it admits.
        super().step(record)
        self.clock.step(record)


def check_bundle_v3(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """``check_bundle`` for a v3 sandbox chain (console, agent or grader): v1's
    checks over record v3 (``validate_record_v3``), v1's grammar and bootstrap shape, v3's
    ``open`` data, and the ``clock`` and process rules (failures ``clock`` and
    ``process_unsettled``). Returns v1's keys plus ``clock {first_mono_ns, last_mono_ns,
    first_wall, last_wall}`` (``mono_end_ns`` and ``wall_time`` of the first and last records)
    and ``processes {started, exited}`` (counts). A v3 runner chain is ``RunnerChainWalk``'s:
    here it is ``schema`` (``check_any_bundle`` dispatches)."""
    return _check_sandbox_chain(session, session_signature, records, version=3)


def _check_sandbox_chain(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
    *,
    version: int,
) -> dict:
    """``check_bundle_v3`` (``version`` 3), ``check_bundle_v4`` (``version`` 4) and
    ``check_bundle_v5`` (``version`` 5): one walk over a sandbox chain with the version's
    session and record validators and grammar. A v5 session with ``sandbox_variant:
    "standard"`` (a gVisor sandbox, shared wave 3) is walked by ``_WalkV5Gvisor`` and its result
    carries ``oci_runtime``.
    """
    validate_session, validate_record, walk_type = {
        3: (validate_session_v3, validate_record_v3, _WalkV3),
        4: (validate_session_v4, validate_record_v4, _WalkV4),
        5: (validate_session_v5, validate_record_v5, _WalkV5),
    }[version]
    gvisor = version == 5 and is_gvisor_session(session)
    if gvisor:
        walk_type = _WalkV5Gvisor
    result: dict[str, Any] = {
        "state": "invalid",
        "failure": None,
        "detail": "",
        "seq": None,
        "records": len(records),
        "head": None,
        "candidate_started": False,
        "close_reason": None,
        "unknown_outcomes": 0,
        "clock": _Clock.empty(),
        "processes": {"started": 0, "exited": 0},
    }
    if version >= 4:
        result["boundary"] = None
    if version == 5:
        result["openshell"] = None
    if gvisor:
        result["oci_runtime"] = None
    try:
        try:
            validate_session(session)
        except SessionError as exc:
            _fail("schema", f"session: {exc}")
        if session["role"] == RUNNER_ROLE:
            _fail("schema", "session: a runner chain is walked by RunnerChainWalk")
        keys = session["keys"]
        if not verify_session_signature(
            session, session_signature, keys["issuer_cert_pem"]
        ):
            _fail("signature", "the session signature does not verify")
        issuer = x509.load_pem_x509_certificate(keys["issuer_cert_pem"].encode("ascii"))
        if spki_sha256(issuer) != keys["issuer_spki_sha256"]:
            _fail("signature", "issuer_spki_sha256 is not the issuer certificate's")
        digest = session_sha256(session)
        seqs = []
        for entry in records:
            record = entry.get("record") if isinstance(entry, Mapping) else None
            seqs.append(record.get("seq") if isinstance(record, Mapping) else None)
        if len({repr(seq) for seq in seqs}) != len(seqs):
            _fail("fork", "two records share a seq")
        walk = walk_type(session)
        prev = ZERO_SHA256
        plain = []
        for index, entry in enumerate(records):
            if not isinstance(entry, Mapping) or set(entry) != {"record", "signature"}:
                _fail("schema", "a transcript entry is {record, signature}", index)
            record, signature = entry["record"], entry["signature"]
            try:
                validate_record(record, session=session, mode="full")
            except SessionError as exc:
                _fail("schema", str(exc), index)
            if record["seq"] != index:
                _fail("chain_break", f"seq {record['seq']} at position {index}", index)
            if (
                record["sandbox_id"] != session["sandbox_id"]
                or record["session_sha256"] != digest
            ):
                _fail("chain_break", "the record names another session", index)
            if record["prev_sha256"] != prev:
                _fail("chain_break", "prev_sha256 does not link", index)
            if not verify_record_signature(
                record, signature, keys["transcript_ed25519"]
            ):
                _fail("signature", "the record signature does not verify", index)
            walk.step(record)
            plain.append(record)
            prev = record_link(record, signature)
            result["head"] = {"seq": record["seq"], "sha256": prev}
        if isinstance(walk, _WalkV5):
            walk.finish(walk.close_stage == "done")
        # A shared chain's bootstrap close carries its cotenancy event before the close
        # outcome (the walk places it); the bootstrap shape is v1's around it.
        _check_bootstrap_shape([item for item in plain if item["op"] != "cotenancy"])
        result["candidate_started"] = walk.candidate_started
        result["unknown_outcomes"] = walk.unknown_outcomes
        result["clock"] = walk.clock.state()
        result["processes"] = {"started": len(walk.started), "exited": len(walk.exited)}
        if isinstance(walk, _WalkV4):
            result["boundary"] = walk.boundary()
        if isinstance(walk, _WalkV5):
            result["openshell"] = walk.openshell()
        if isinstance(walk, _WalkV5Gvisor):
            result["oci_runtime"] = walk.oci_runtime()
        if walk.close_stage == "done":
            result["state"] = "complete"
            result["close_reason"] = plain[-1]["data"]["reason"]
        else:
            result["state"] = "incomplete"
    except BundleFailure as exc:
        result.update(
            {
                "state": "invalid",
                "failure": exc.failure,
                "detail": exc.detail,
                "seq": exc.seq,
            }
        )
    return result


def check_any_bundle(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """A TD chain checked by its session's signed ``schema`` string: a runner chain (v2, or v3
    or v4 with role ``runner``) by ``check_bundle_v2``, a v3 sandbox chain by
    ``check_bundle_v3``, a v4 sandbox chain by ``check_bundle_v4``, a v5 (OpenShell variant)
    chain by ``check_bundle_v5``, anything else by v1's ``check_bundle`` (which refuses a
    session that is not v1 as ``schema``)."""
    if runner_session(session):
        return check_bundle_v2(session, session_signature, records)
    if isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V3:
        return check_bundle_v3(session, session_signature, records)
    if isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V4:
        return check_bundle_v4(session, session_signature, records)
    if isinstance(session, Mapping) and session.get("schema") == SESSION_SCHEMA_V5:
        return check_bundle_v5(session, session_signature, records)
    return check_bundle(session, session_signature, records)


# =============================================================================================
# Shared-VM mode: session v4 and record v4 for every role (v3 plus a ``boundary`` block and the
# ``cotenancy`` event), the member session v1 and the member ledger v1 (member records), the shapes
# table ``SHAPES_V4``, the slot classes (runtime policy v3), trust domains and the co-tenant set. A
# shared VM is one trust domain: a container's evidence names the domain, its VM's member session
# (bound to the member quote as a v3 session is) and the ledger of every slot that VM opened and
# closed. v1, v2 and v3 keep their behaviour; a document is dispatched on its signed ``schema``
# string.
# =============================================================================================

SESSION_SCHEMA_V4 = "chutes.sandbox-session.v4"
RECORD_SCHEMA_V4 = "chutes.sandbox-record.v4"
RUNTIME_SCHEMA_V3 = "chutes.sandbox-runtime.v3"
MEMBER_SESSION_SCHEMA_V1 = "chutes.sandbox-member-session.v1"
MEMBER_RECORD_SCHEMA_V1 = "chutes.sandbox-member-record.v1"
TRUST_DOMAIN_SCHEMA_V1 = "chutes.sandbox-trust-domain.v1"
# The member session (signed by the boot key) and the member records (signed by the ledger key
# L) have their own domains, so the document types stay distinct (the module's third and
# fourth registered domains).
MEMBER_SESSION_SIGNATURE_DOMAIN = b"chutes-sig-v1\0sandbox-member-session\0"
MEMBER_RECORD_SIGNATURE_DOMAIN = b"chutes-sig-v1\0sandbox-member-record\0"
MEMBER_SIGNATURE_DOMAINS = ("sandbox-member-session", "sandbox-member-record")
# memberd's serving leaf carries canonical {member_id, claim_request_sha256, issuer_spki_sha256}
# under this OID (a 2.25 UUID arc of its own, beside SANDBOX_SERVING_LEAF_OID).
SANDBOX_MEMBER_LEAF_OID = "2.25.60734324684695992532991478957239727692"
TRUST_DOMAIN_TAG = b"chutes-sandbox-trust-domain-v1\0"
BOUNDARY_MODES = ("isolated", "shared_vm")
TRUST_DOMAIN_KINDS = ("direct", "run", "trial")
SLOT_CLASSES = ("small", "medium", "large")
ISOLATED_BOUNDARY: dict[str, Any] = {
    "member": None,
    "mode": "isolated",
    "slot": None,
    "trust_domain": None,
}
# Per-slot planning values: one slot's sandboxd in chutes-control.slice and one slot's egress
# service in chutes-sandbox-egress.slice; the member agent measures both before the first shared
# capture. A shape's reserved memory is 4 GiB plus slots_max x SLOT_OVERHEAD_BYTES.
SLOT_CONTROL_BYTES = 100663296
SLOT_EGRESS_BYTES = 67108864
SLOT_OVERHEAD_BYTES = SLOT_CONTROL_BYTES + SLOT_EGRESS_BYTES
# A slot's identifiers follow from its index: its sandboxd port, its host uid and gid
# range and its ext4 project id.
SLOT_PORT_BASE = 8100
SLOT_UID_BASE = 1000000
SLOT_UID_COUNT = 65536
SLOT_PROJECT_QUOTA_BASE = 1000
# CPU groups: a small slot takes a quarter of one CPU shared by at most four small slots;
# medium one exclusive CPU; large three exclusive CPUs.
SMALL_SLOTS_PER_CPU = 4
SLOT_CLASS_CPUS = {"small": 1, "medium": 1, "large": 3}
SLOT_CLASS_EXCLUSIVE = {"small": False, "medium": True, "large": True}
# (tee_type, machine_type) -> the shape. ``class`` is the boundary the shape's VMs run: the quote
# identifies the shape, so a VM's class is fixed at create. ``topology`` is the disk topology
# (null: the boot disk only; ``pd1``: one data disk attached at create, the scratch). It names the
# disks the VM is created with (both shared rows boot with one data disk), on either TEE, and a
# member session signs it in ``shape``. It is not the measurement predictor's row form: whether a
# SEV-SNP prediction row also names a topology (only if the data disk moves a pinned PCR) does not
# change this value. ``reserved_memory_bytes`` is the control plane's and the egress services';
# ``classes`` the slot classes a shared shape offers. A future shape adds a row; it never widens
# one. ``slot_inode_limits``: each slot class's hard inode limit on its store's project quota,
# beside the class's block limit (``quota_bytes``). The ext4 project quota held blocks only, so one
# container could use every inode of the member's scratch (6.5 million empty files in 3 minutes,
# measured), and its co-tenants then failed to create files. Each class gets its block limit over
# the scratch's bytes per inode (``SCRATCH_BYTES_PER_INODE``, mke2fs's default ratio, which
# ``chutes-scratch-setup`` keeps): small 131072, medium 524288, large
# 1572864. A CPU then carries at most 524288 slot inodes whatever its classes (four small, one
# medium or a third of a large), so the slots of a full member hold at most
# ``slot_inodes_ceiling`` (slots_max x the small limit, the scratch_min_bytes less the image
# store's quota over that ratio); the agent checks at claim that the scratch has that many
# inodes (``chutes_sandbox.storage.check_scratch_inodes``). Isolated rows have none.
SCRATCH_BYTES_PER_INODE = 16384
SHAPES_V4: dict[tuple[str, str], dict[str, Any]] = {
    ("tdx", "c3-standard-4"): {
        "class": "isolated",
        "topology": None,
        "vcpus": 4,
        "control_cpus": "0",
        "app_cpus": "1-3",
        "slots_max": 1,
        "classes": (),
        "reserved_memory_bytes": 4294967296,
        "image_store_quota_bytes": None,
        "scratch_min_bytes": None,
        "slot_inode_limits": None,
    },
    ("sev-snp", "n2d-standard-4"): {
        "class": "isolated",
        "topology": None,
        "vcpus": 4,
        "control_cpus": "0",
        "app_cpus": "1-3",
        "slots_max": 1,
        "classes": (),
        "reserved_memory_bytes": 4294967296,
        "image_store_quota_bytes": None,
        "scratch_min_bytes": None,
        "slot_inode_limits": None,
    },
    ("tdx", "c3-standard-8"): {
        "class": "shared_vm",
        "topology": "pd1",
        "vcpus": 8,
        "control_cpus": "0",
        "app_cpus": "1-7",
        "slots_max": 28,
        "classes": SLOT_CLASSES,
        "reserved_memory_bytes": 8992587776,
        "image_store_quota_bytes": 34359738368,
        "scratch_min_bytes": 94489280512,
        "slot_inode_limits": {"small": 131072, "medium": 524288, "large": 1572864},
    },
    ("sev-snp", "n2d-standard-32"): {
        "class": "shared_vm",
        "topology": "pd1",
        "vcpus": 32,
        "control_cpus": "0-1",
        "app_cpus": "2-31",
        "slots_max": 120,
        "classes": SLOT_CLASSES,
        "reserved_memory_bytes": 24427626496,
        "image_store_quota_bytes": 68719476736,
        "scratch_min_bytes": 326417514496,
        "slot_inode_limits": {"small": 131072, "medium": 524288, "large": 1572864},
    },
}
# Runtime policy v3: the three static slot classes. A shared slot's session names its
# class's canonical sha256 as ``runtime.runtime_policy_sha256``; storage is scratch only, under
# the slot's project quota. Isolated shapes keep runtime policy v2.
RUNTIME_POLICIES_V3: dict[str, dict[str, Any]] = {
    "small": {
        "app": {"cpu_millis": 250, "memory_bytes": 1073741824, "pids_max": 1024},
        "class": "small",
        "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
        "schema": RUNTIME_SCHEMA_V3,
        "storage": {"mode": "scratch", "quota_bytes": 2147483648, "tmpfs_bytes": 0},
    },
    "medium": {
        "app": {"cpu_millis": 1000, "memory_bytes": 4294967296, "pids_max": 2048},
        "class": "medium",
        "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
        "schema": RUNTIME_SCHEMA_V3,
        "storage": {"mode": "scratch", "quota_bytes": 8589934592, "tmpfs_bytes": 0},
    },
    "large": {
        "app": {"cpu_millis": 3000, "memory_bytes": 10737418240, "pids_max": 4096},
        "class": "large",
        "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
        "schema": RUNTIME_SCHEMA_V3,
        "storage": {"mode": "scratch", "quota_bytes": 25769803776, "tmpfs_bytes": 0},
    },
}
SESSION_KEYS_V4 = SESSION_KEYS_V3 + ("boundary",)
BOUNDARY_KEYS = ("member", "mode", "slot", "trust_domain")
BOUNDARY_MEMBER_KEYS = (
    "cotenants_at_start",
    "ledger_head_at_start",
    "member_id",
    "member_session_sha256",
)
BOUNDARY_SLOT_KEYS = ("class", "index", "port", "project_quota_id", "uid_base")
TRUST_DOMAIN_REF_KEYS = ("id", "kind")
LEDGER_HEAD_KEYS = ("seq", "sha256")
RESOURCE_STORAGE_KEYS_V4 = ("mode", "quota_bytes", "scratch_total_bytes", "tmpfs_bytes")
_CPUSET = re.compile(r"[0-9]{1,4}(-[0-9]{1,4})?(,[0-9]{1,4}(-[0-9]{1,4})?){0,255}")


def shape_v4(tee_type: Any, machine_type: Any) -> Mapping[str, Any]:
    """The ``SHAPES_V4`` row of ``(tee_type, machine_type)``; SessionError for any other."""
    _require(
        isinstance(tee_type, str)
        and isinstance(machine_type, str)
        and (tee_type, machine_type) in SHAPES_V4,
        "the machine type is a shape of the TEE (SHAPES_V4)",
    )
    return SHAPES_V4[(tee_type, machine_type)]


def cpuset_text(cpus: Iterable[int]) -> str:
    """The kernel's canonical cpuset list (``cpuset.cpus`` as read back): ascending, each run of
    two or more consecutive CPUs as ``a-b``, comma-separated."""
    ordered = sorted(set(cpus))
    parts = []
    index = 0
    while index < len(ordered):
        end = index
        while end + 1 < len(ordered) and ordered[end + 1] == ordered[end] + 1:
            end += 1
        low, high = ordered[index], ordered[end]
        parts.append(str(low) if low == high else f"{low}-{high}")
        index = end + 1
    return ",".join(parts)


def cpuset_cpus(text: Any) -> frozenset:
    """The CPUs of a cpuset list in the kernel's canonical form (``cpuset_text``); SessionError
    for any other text, an empty list among them."""
    _require(
        isinstance(text, str) and _CPUSET.fullmatch(text) is not None,
        "a cpuset is a list of CPUs and CPU ranges",
    )
    cpus: set[int] = set()
    for part in text.split(","):
        low, _, high = part.partition("-")
        first, last = int(low), int(high) if high else int(low)
        _require(first <= last, "a cpuset range ascends")
        cpus.update(range(first, last + 1))
    _require(cpuset_text(cpus) == text, "the cpuset is in the kernel's canonical form")
    return frozenset(cpus)


def slot_port(index: int) -> int:
    """A slot's sandboxd TLS port (``sandboxd.json``'s ``listen_port``)."""
    return SLOT_PORT_BASE + index


def slot_uid_base(index: int) -> int:
    """The first host uid (and gid) of a slot's user namespace."""
    return SLOT_UID_BASE + SLOT_UID_COUNT * index


def slot_project_quota_id(index: int) -> int:
    """The ext4 project id of a slot's storage directory."""
    return SLOT_PROJECT_QUOTA_BASE + index


def slot_inode_limit(row: Mapping[str, Any], slot_class: str) -> int:
    """A shared shape's (a ``SHAPES_V4`` row's) hard inode limit for a slot of ``slot_class``
    (``slot_inode_limits``); SessionError for an isolated row or a class it does not offer.
    """
    limits = row.get("slot_inode_limits")
    _require(
        isinstance(limits, Mapping) and slot_class in row["classes"],
        "the shape offers the slot class an inode limit",
    )
    return limits[slot_class]


def slot_inodes_ceiling(row: Mapping[str, Any]) -> int:
    """The most inodes a shared shape's slots can hold at once under their limits: each app CPU
    at its most (four small slots, one medium, or a third of a large one, by the shape's CPU
    groups), so ``slots_max x`` the small limit for ``SHAPES_V4``'s rows. A ``SHAPES_MEMBER_V2``
    row's smaller ``slots_max`` still reaches it (a medium slot on every app CPU), so its ceiling
    is its ``SHAPES_V4`` row's."""
    limits = row["slot_inode_limits"]
    per_cpu = max(
        SMALL_SLOTS_PER_CPU * limits["small"],
        limits["medium"] // SLOT_CLASS_CPUS["medium"],
        -(-limits["large"] // SLOT_CLASS_CPUS["large"]),
    )
    return len(cpuset_cpus(row["app_cpus"])) * per_cpu


def slot_id_map(index: int) -> str:
    """A slot's ``uid_map`` and ``gid_map`` (the session's posture)."""
    return f"0:{slot_uid_base(index)}:{SLOT_UID_COUNT}"


def slot_block(index: int, slot_class: str) -> dict:
    """The session's ``boundary.slot`` for a slot index and class."""
    return {
        "class": slot_class,
        "index": index,
        "port": slot_port(index),
        "project_quota_id": slot_project_quota_id(index),
        "uid_base": slot_uid_base(index),
    }


def slot_runtime(slot_class: str) -> dict:
    """The session's ``runtime`` block for a slot class (its runtime policy v3)."""
    policy = RUNTIME_POLICIES_V3[slot_class]
    return {
        "runtime_policy_sha256": canonical_sha256(policy),
        "storage_mode": "scratch",
        "tmpfs_bytes": 0,
    }


def _slot_cpus(cpuset: Any, row: Mapping[str, Any], slot_class: str, where: str):
    """The CPUs of a slot's CPU group: a canonical cpuset of the class's size inside the shape's
    app CPUs."""
    try:
        cpus = cpuset_cpus(cpuset)
    except SessionError as exc:
        raise SessionError(f"{where}: {exc}") from None
    _require(
        len(cpus) == SLOT_CLASS_CPUS[slot_class],
        f"{where} is one CPU for small and medium, three for large",
    )
    _require(
        cpus <= cpuset_cpus(row["app_cpus"]), f"{where} is inside the shape's app CPUs"
    )
    return cpus


def resources_v4(policy: Mapping[str, Any], *, scratch_total_bytes: int | None) -> dict:
    """An isolated v4 session's ``resources``: v3's (``resources_from_policy``) with
    ``storage.quota_bytes`` null."""
    resources = resources_from_policy(policy, scratch_total_bytes=scratch_total_bytes)
    resources["storage"]["quota_bytes"] = None
    return resources


def slot_resources(
    tee_type: str,
    machine_type: str,
    slot_class: str,
    *,
    cpuset: str,
    scratch_total_bytes: int,
    member_version: int = 1,
) -> dict:
    """A shared slot's ``resources``: the shape's control reserve (its control CPUs and
    reserved memory), the slot's CPU group with the class's quota, the class's memory, pids and
    output, and scratch storage under the class's project quota. ``scratch_total_bytes`` is the
    scratch filesystem's size (an integer >= 1). Raises SessionError for a cpuset that is not a
    group of the class inside the shape's app CPUs. ``member_version`` (shared wave 3) is the
    member session's version: the reserved memory of a member v2 is v2's
    (``shape_reserved_memory_bytes``); a member v1's is the ``SHAPES_V4`` row's, as before.
    """
    row = shape_v4(tee_type, machine_type)
    _require(
        row["class"] == "shared_vm" and slot_class in row["classes"],
        "the shape offers the slot class",
    )
    _slot_cpus(cpuset, row, slot_class, "cpuset")
    _int(scratch_total_bytes, "scratch_total_bytes", minimum=1)
    policy = RUNTIME_POLICIES_V3[slot_class]
    app = policy["app"]
    return {
        "control_reserve": {
            "cpus": row["control_cpus"],
            "memory_bytes": shape_reserved_memory_bytes(
                tee_type, machine_type, member_version=member_version
            ),
        },
        "cpu": {
            "cpuset": cpuset,
            "period_us": CPU_PERIOD_US_V3,
            "quota_millis": app["cpu_millis"],
        },
        "limits": dict(RESOURCE_LIMITS_V3),
        "memory": {"max_bytes": app["memory_bytes"], "swap_max_bytes": 0},
        "output": dict(policy["output"]),
        "pids_max": app["pids_max"],
        "storage": {
            "mode": "scratch",
            "quota_bytes": policy["storage"]["quota_bytes"],
            "scratch_total_bytes": scratch_total_bytes,
            "tmpfs_bytes": 0,
        },
    }


def trust_domain_id(kind: str, *parts: str) -> str:
    """A trust domain's id, 64 lowercase hex: ``sha256("chutes-sandbox-trust-domain-v1\\0"
    || kind || "\\0" || parts joined by "\\0")``. ``direct`` takes the uuid4 sandbox-api issued at
    the domain's creation; ``run`` the run id; ``trial`` the run id and the trial id. Raises
    SessionError for another kind, arity, an empty part or a part carrying NUL."""
    arity = {"direct": 1, "run": 1, "trial": 2}
    _require(
        isinstance(kind, str) and kind in arity, "the kind is direct, run or trial"
    )
    _require(len(parts) == arity[kind], f"a {kind} trust domain id takes {arity[kind]}")
    for part in parts:
        _require(
            isinstance(part, str) and part != "" and "\0" not in part,
            "a trust domain id part is a non-empty string without NUL",
        )
    if kind == "direct":
        _require(
            is_uuid4(parts[0]), "a direct trust domain is named by a lowercase uuid4"
        )
    return sha256_hex(
        TRUST_DOMAIN_TAG
        + kind.encode("ascii")
        + b"\0"
        + b"\0".join(part.encode("utf-8") for part in parts)
    )


def _session_boundary_v4(session: Any) -> Mapping[str, Any]:
    boundary = session.get("boundary") if isinstance(session, Mapping) else None
    _require(
        isinstance(boundary, Mapping)
        and isinstance(boundary.get("mode"), str)
        and boundary["mode"] in BOUNDARY_MODES,
        "the session names its boundary mode",
    )
    return boundary


def _dig(value: Any, *path: str) -> Any:
    """``value[path[0]][path[1]]...`` through objects only; None where a step is missing."""
    for name in path:
        if not isinstance(value, Mapping):
            return None
        value = value.get(name)
    return value


def boundary_mode(session: Any) -> str:
    """A session's boundary: a v4 session's ``boundary.mode``; ``isolated`` for every v1, v2 and
    v3 session (its VM took a single start). Raises SessionError for a document of no known
    session version or a v4 session without a known mode."""
    if session_version(session) < 4:
        return "isolated"
    return _session_boundary_v4(session)["mode"]


def _ledger_head_ok(value: Any, where: str, *, minimum: int = 0) -> Mapping[str, Any]:
    head = _keys(value, LEDGER_HEAD_KEYS, where)
    _int(head["seq"], f"{where}.seq", minimum=minimum)
    _hex(head["sha256"], f"{where}.sha256")
    return head


def _v4_platform_ok(session: Mapping[str, Any]) -> Mapping[str, Any]:
    """v3's platform rules over ``SHAPES_V4``; returns the shape's row."""
    _require(session["provider"] == "gcp", "session.provider")
    tee = session["tee_type"]
    _require(tee in TEE_TYPES_V3, "session.tee_type is tdx or sev-snp")
    platform = _keys(session["platform"], PLATFORM_KEYS, "session.platform")
    _require(
        isinstance(platform["clocksource"], str)
        and _CLOCKSOURCE.fullmatch(platform["clocksource"]) is not None,
        "session.platform.clocksource is 1..32 printable characters",
    )
    machine = platform["machine_type"]
    _require(
        isinstance(machine, str) and (tee, machine) in SHAPES_V4,
        "session.platform.machine_type is a shape of the session's TEE",
    )
    row = SHAPES_V4[(tee, machine)]
    _int(platform["vcpus"], "session.platform.vcpus", minimum=1)
    _require(platform["vcpus"] == row["vcpus"], "session.platform.vcpus is the shape's")
    _require(
        platform["tsc_protection"] == TSC_PROTECTION_V3[tee],
        "session.platform.tsc_protection is the TEE's",
    )
    _int(platform["mem_total_bytes"], "session.platform.mem_total_bytes", minimum=1)
    return row


def _v4_boundary_ok(session: Mapping[str, Any], row: Mapping[str, Any]) -> str:
    """The ``boundary`` block; returns its mode."""
    boundary = _keys(session["boundary"], BOUNDARY_KEYS, "session.boundary")
    mode = boundary["mode"]
    _require(
        isinstance(mode, str) and mode in BOUNDARY_MODES,
        "session.boundary.mode is isolated or shared_vm",
    )
    role = session["role"]
    _require(
        role != RUNNER_ROLE or mode == "isolated",
        "session.boundary.mode is isolated for the runner",
    )
    _require(
        mode == row["class"],
        "session.boundary.mode is the class of the session's shape (SHAPES_V4)",
    )
    if mode == "isolated":
        _require(
            _same(boundary, ISOLATED_BOUNDARY),
            "an isolated session.boundary names no member, slot or trust domain",
        )
        return mode
    slot = _keys(boundary["slot"], BOUNDARY_SLOT_KEYS, "session.boundary.slot")
    index = slot["index"]
    _int(index, "session.boundary.slot.index")
    _require(
        index < row["slots_max"],
        "session.boundary.slot.index is below the shape's slots_max",
    )
    _require(
        isinstance(slot["class"], str) and slot["class"] in row["classes"],
        "session.boundary.slot.class is a slot class of the shape",
    )
    _require(
        _same(slot, slot_block(index, slot["class"])),
        "session.boundary.slot's port, uid_base and project_quota_id follow from its index",
    )
    domain = _keys(
        boundary["trust_domain"], TRUST_DOMAIN_REF_KEYS, "session.boundary.trust_domain"
    )
    kind = domain["kind"]
    _require(
        isinstance(kind, str) and kind in TRUST_DOMAIN_KINDS,
        "session.boundary.trust_domain.kind is direct, run or trial",
    )
    _hex(domain["id"], "session.boundary.trust_domain.id")
    if role == "console":
        _require(kind == "direct", "a console's trust domain is direct")
    else:
        _require(
            kind in ("run", "trial"),
            "an agent's or grader's trust domain is its run or its trial",
        )
        parts = (
            (session["run_id"],)
            if kind == "run"
            else (session["run_id"], session["trial_id"])
        )
        _require(
            domain["id"] == trust_domain_id(kind, *parts),
            "session.boundary.trust_domain.id is trust_domain_id over the session's own "
            "run (and trial)",
        )
    member = _keys(boundary["member"], BOUNDARY_MEMBER_KEYS, "session.boundary.member")
    _require(
        is_uuid4(member["member_id"]),
        "session.boundary.member.member_id is a lowercase uuid4",
    )
    _hex(
        member["member_session_sha256"], "session.boundary.member.member_session_sha256"
    )
    _ledger_head_ok(
        member["ledger_head_at_start"], "session.boundary.member.ledger_head_at_start"
    )
    _int(member["cotenants_at_start"], "session.boundary.member.cotenants_at_start")
    _require(
        member["cotenants_at_start"] < row["slots_max"],
        "session.boundary.member.cotenants_at_start is below the shape's slots_max",
    )
    return mode


def validate_session_v4(session: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-session.v4`` schema, every role: v3's
    30 keys plus ``boundary``. Raises SessionError, for a value of the wrong JSON type anywhere
    too. Every v3 rule holds except these:

    * the platform is a ``SHAPES_V4`` shape of the session's TEE, and ``boundary.mode`` is that
      shape's class; the runner is isolated;
    * isolated: ``boundary`` names no member, slot or trust domain; ``runtime`` names a static
      runtime policy v2 and ``resources`` equal v3's for it, with ``storage.quota_bytes`` null;
    * shared: the slot index is below the shape's ``slots_max`` and its port, uid base and
      project quota id follow from it; its class is one the shape offers; the trust domain is
      ``direct`` for a console and the session's run or trial (``trust_domain_id`` over its own
      ``run_id`` and ``trial_id``) for an agent or grader; ``runtime`` is the class's runtime
      policy v3 and ``resources`` the class's (``slot_resources``) with a CPU group of the class
      inside the shape's app CPUs; ``posture.uid_map`` and ``gid_map`` are the slot's; the
      platform's memory covers the shape's reserved memory and the class's;
    * the canonical session is at most 64 KiB.

    Shared wave 3: a shared session runs on a member v1 or a runc member v2. Its
    slot rules (``slots_max``, ``cotenants_at_start``, the reserved memory in ``resources`` and
    in the memory rule) take the row of the member version whose reserved memory
    ``resources.control_reserve.memory_bytes`` signs (``session_member_version``,
    ``member_shape_row``); ``cotenants_of`` holds that version to the member's ledger. A session
    of a member v1 keeps every rule and value it had."""
    return _v3_typed("session", _session_v4_ok, session)


def _session_v4_ok(
    session: Any, *, member_version: int | None = None
) -> Mapping[str, Any]:
    _keys(session, SESSION_KEYS_V4, "session")
    _require(session["schema"] == SESSION_SCHEMA_V4, "session.schema")
    _require(is_uuid4(session["sandbox_id"]), "session.sandbox_id is a lowercase uuid4")
    _v3_ids_ok(session)
    role = session["role"]
    _hex(session["start_request_sha256"], "session.start_request_sha256")
    _hex(session["service_nonce"], "session.service_nonce")
    _str(session["server_id"], "session.server_id", max_len=128)
    _str(session["measurement_name"], "session.measurement_name", max_len=256)
    _int(session["enrollment_generation"], "session.enrollment_generation", minimum=1)
    _str(session["release_id"], "session.release_id", max_len=128)
    row = _v4_platform_ok(session)
    # Shared wave 3: a shared slot's rules take its member version's row (``member_shape_row``):
    # a v4 session's is the version whose reserved memory it signs (``session_member_version``:
    # a runc slot of a member v2, else a member v1's), a gVisor session's member v2's.
    if member_version is None:
        member_version = session_member_version(session)
    if row["class"] == "shared_vm":
        row = member_shape_row(
            session["tee_type"],
            session["platform"]["machine_type"],
            member_version=member_version,
        )
    mode = _v4_boundary_ok(session, row)
    mem_total = session["platform"]["mem_total_bytes"]
    if mode == "isolated":
        policy = _v3_runtime_policy(session)
        _require(
            mem_total
            >= policy["app"]["memory_bytes"] + CONTROL_RESERVE_V3["memory_bytes"],
            "session.platform.mem_total_bytes covers the app and the control reserve",
        )
        resources = _keys(session["resources"], RESOURCE_KEYS, "session.resources")
        storage = _keys(
            resources["storage"], RESOURCE_STORAGE_KEYS_V4, "session.resources.storage"
        )
        try:
            expected = resources_v4(
                policy, scratch_total_bytes=storage["scratch_total_bytes"]
            )
        except SessionError as exc:
            raise SessionError(f"session.resources.storage: {exc}") from None
        _require(
            _same(resources, expected),
            "session.resources equal the static policy of the storage mode",
        )
        _v3_posture_ok(session["posture"], role)
    else:
        slot = session["boundary"]["slot"]
        slot_class = slot["class"]
        runtime = _keys(session["runtime"], RUNTIME_KEYS, "session.runtime")
        _require(
            _same(runtime, slot_runtime(slot_class)),
            "session.runtime is the slot class's runtime policy v3",
        )
        reserved = shape_reserved_memory_bytes(
            session["tee_type"],
            session["platform"]["machine_type"],
            member_version=member_version,
        )
        _require(
            mem_total
            >= reserved + RUNTIME_POLICIES_V3[slot_class]["app"]["memory_bytes"],
            "session.platform.mem_total_bytes covers the shape's reserved memory and the "
            "slot class",
        )
        resources = _keys(session["resources"], RESOURCE_KEYS, "session.resources")
        storage = _keys(
            resources["storage"], RESOURCE_STORAGE_KEYS_V4, "session.resources.storage"
        )
        cpuset = _dig(resources, "cpu", "cpuset")
        _slot_cpus(cpuset, row, slot_class, "session.resources.cpu.cpuset")
        _int(
            storage["scratch_total_bytes"],
            "session.resources.storage.scratch_total_bytes",
            minimum=1,
        )
        expected = slot_resources(
            session["tee_type"],
            session["platform"]["machine_type"],
            slot_class,
            cpuset=cpuset,
            scratch_total_bytes=storage["scratch_total_bytes"],
            member_version=member_version,
        )
        _require(_same(resources, expected), "session.resources equal the slot class's")
        _v3_posture_ok(session["posture"], role)
        id_map = slot_id_map(slot["index"])
        _require(
            session["posture"]["uid_map"] == id_map
            and session["posture"]["gid_map"] == id_map,
            "session.posture.uid_map and gid_map are the slot's",
        )
    _v3_task_image_ok(session["task_image"], role)
    _v3_process_ok(session["process"], role)
    _v3_egress_ok(session)
    _v3_keys_ok(session["keys"], role)
    for name in ("agent_version", "sandboxd_version"):
        _str(session[name], f"session.{name}", max_len=128)
    _require(
        isinstance(session["issued_at"], str)
        and _WALL_TIME.fullmatch(session["issued_at"]) is not None,
        "session.issued_at",
    )
    _int(session["monotonic_anchor_ns"], "session.monotonic_anchor_ns")
    _int(session["lifetime_max_seconds"], "session.lifetime_max_seconds", minimum=1)
    _require(
        session["lifetime_max_seconds"] <= 86400,
        "session.lifetime_max_seconds <= 86400",
    )
    _int(
        session["bootstrap_deadline_seconds"],
        "session.bootstrap_deadline_seconds",
        minimum=1,
    )
    _require(
        session["bootstrap_deadline_seconds"] <= 600,
        "session.bootstrap_deadline_seconds <= 600",
    )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


# --- record v4 and check_bundle_v4 ----------------------------------------------------

OPEN_DATA_KEYS_V4 = ("boundary", "isolation", "state")
OPEN_SHARED_BOUNDARY_KEYS = ("ledger_head", "mode")
COTENANCY_KEYS = ("container_stopped", "ledger_head")
EVENT_KINDS_V4 = EVENT_KINDS_V3 + ("cotenancy",)


def _open_data_v4_ok(data: Any, session: Mapping[str, Any], where: str) -> None:
    _keys(data, OPEN_DATA_KEYS_V4, where)
    _open_data_v3_ok({"isolation": data["isolation"], "state": data["state"]}, where)
    boundary = _session_boundary_v4(session)
    if boundary["mode"] == "isolated":
        _require(
            _same(data["boundary"], {"mode": "isolated"}),
            f"{where}.boundary is the session's: isolated",
        )
        return
    opened = _keys(data["boundary"], OPEN_SHARED_BOUNDARY_KEYS, f"{where}.boundary")
    _require(opened["mode"] == "shared_vm", f"{where}.boundary.mode is the session's")
    head = _ledger_head_ok(
        opened["ledger_head"], f"{where}.boundary.ledger_head", minimum=1
    )
    start = _dig(boundary, "member", "ledger_head_at_start", "seq")
    _require(
        type(start) is int and head["seq"] == start + 1,
        f"{where}.boundary.ledger_head is the slot_open after the session's "
        "ledger_head_at_start",
    )


def _cotenancy_data_ok(data: Any, where: str) -> None:
    _keys(data, COTENANCY_KEYS, where)
    _bool(data["container_stopped"], f"{where}.container_stopped")
    if data["ledger_head"] is not None:
        _ledger_head_ok(data["ledger_head"], f"{where}.ledger_head", minimum=1)


# Shared wave 4: ``container_exited``, sandboxd's self close when the sandbox container's main
# process ended by itself after a completed begin (a runc container's init, a gVisor slot's Sentry:
# an OOM kill in the slot's cgroup, a crash), so no process is left to run an operation in.
# sandboxd watches that process in a console, agent or grader sandbox of either runtime, isolated
# or shared, never in a runner TD (its link closes ``runner_exited``) nor in the OpenShell variant
# (its gateway watch closes ``gateway_lost``). So a v4 sandbox chain and a gVisor chain (record v5)
# may give it, as a self close after a completed begin; v1-v3 chains, runner chains and the
# variant's refuse it (``schema``). ``monitor_lost`` keeps its meaning (a SIGTERM, the agent's
# restart, the variant's lost stack). v1's tables stay byte-unchanged: the record validators and
# the walk check ``container_exited`` as v1's self close ``monitor_lost``
# (``_container_exited_as_monitor_lost``) and add its own rules.
CONTAINER_EXITED = "container_exited"
# The close reasons and self-close reasons of a v4 sandbox chain and a gVisor chain.
CONTAINER_CLOSE_REASONS = CLOSE_REASONS + (CONTAINER_EXITED,)
CONTAINER_SELF_CLOSE_REASONS = SELF_CLOSE_REASONS + (CONTAINER_EXITED,)


def container_exited_session(session: Any) -> bool:
    """Whether ``session``'s chain may close ``container_exited``: a v4 sandbox session (not a
    runner) or a gVisor sandbox's v5 session."""
    if not isinstance(session, Mapping) or runner_session(session):
        return False
    schema = session.get("schema")
    return schema == SESSION_SCHEMA_V4 or (
        schema == SESSION_SCHEMA_V5 and is_gvisor_session(session)
    )


def self_close_reasons(session: Any) -> tuple:
    """The self-close reasons a sandbox chain of ``session`` may give (J4): v1's, plus
    ``container_exited`` for a v4 sandbox or gVisor session (shared wave 4) and ``gateway_lost``
    for an OpenShell variant session (shared wave 3's self close, which J4 refused until shared
    wave 4).
    """
    if container_exited_session(session):
        return CONTAINER_SELF_CLOSE_REASONS
    if is_openshell_session(session):
        return SELF_CLOSE_REASONS + (GATEWAY_LOST,)
    return SELF_CLOSE_REASONS


def _container_exited_as_monitor_lost(record: Mapping[str, Any]) -> Mapping[str, Any]:
    """A ``close`` record with ``container_exited`` in v1's form: the same record with
    ``monitor_lost``, v1's self-close reason, in its place (any other record unchanged).
    """
    data = record.get("data")
    if (
        record.get("op") == "close"
        and isinstance(data, Mapping)
        and data.get("reason") == CONTAINER_EXITED
    ):
        return {**record, "data": {**data, "reason": "monitor_lost"}}
    return record


def validate_record_v4(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    """A ``chutes.sandbox-record.v4`` record of ``session``'s chain. Raises
    SessionError, for a value of the wrong JSON type anywhere too.

    Record v3's envelope, kinds and rules (``validate_record_v3``) with two changes: ``open``
    data gains ``boundary`` (``{"mode": "isolated"}``, or for a shared session ``{"mode":
    "shared_vm", "ledger_head": {seq, sha256}}`` whose seq follows the session's
    ``ledger_head_at_start``), and a shared sandbox chain has the event ``cotenancy`` (sandboxd,
    ``outcome``, no request; ``{container_stopped, ledger_head: {seq, sha256} | null}``). An
    isolated chain and a runner chain have no ``cotenancy``.

    Shared wave 4: a sandbox chain's ``close`` may give ``container_exited``
    (``CONTAINER_CLOSE_REASONS``); a runner chain's may not."""
    return _v3_typed("record", _record_v4_ok, record, session=session, mode=mode)


def _record_v4_ok(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    where = _record_envelope_v3_ok(record, session, mode, RECORD_SCHEMA_V4)
    op = record["op"]
    runner = runner_session(session)
    if not runner:
        _require(
            isinstance(op, str) and (op in OPERATIONS or op in EVENT_KINDS_V4),
            f"{where}.op {op!r} is not a record v4 kind",
        )
    if op in ("open", "process_exit", "cotenancy"):
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        _require(record["stage"] == "outcome", f"{where}.stage")
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: events carry no request",
        )
        if op == "open":
            _open_data_v4_ok(record["data"], session, f"{where}.data")
        elif op == "process_exit":
            _require(not runner, f"{where}: a runner chain has no processes")
            _process_exit_data_ok(record["data"], f"{where}.data")
        else:
            _require(not runner, f"{where}: a runner chain has no cotenancy event")
            _require(
                _session_boundary_v4(session)["mode"] == "shared_vm",
                f"{where}: an isolated chain has no cotenancy event",
            )
            _cotenancy_data_ok(record["data"], f"{where}.data")
    elif runner:
        _runner_record_v3_ok(record, session, mode, where)
    else:
        # Shared wave 4: a sandbox chain may close ``container_exited``, checked as v1's self
        # close (the v1 functions stay byte-unchanged).
        _sandbox_record_v3_ok(_container_exited_as_monitor_lost(record), where)
    canonical(record)
    return record


class _WalkV4(_WalkV3):
    """``_WalkV3`` for a v4 sandbox chain, plus the boundary rules: a shared chain has
    exactly one ``cotenancy`` event, the record before its close outcome (after the final
    summary and health; elsewhere it is ``close_grammar``), whose ledger head, when stated, is
    not before the ``open``'s; a shared chain whose close outcome comes without it is
    ``schema``. An isolated chain has none (``validate_record_v4`` refuses it), and the ``open``
    boundary is the session's.

    Shared wave 4: a self close may give ``container_exited`` (sandboxd closes the sandbox when
    its container's main process ended by itself), only after a completed begin (without one it
    is ``close_grammar``), and the close outcome's reason is the accept's (``close_grammar``, "the
    close outcome changes the reason"). ``_WalkV5Gvisor`` inherits the rule; ``_WalkV5`` (the
    OpenShell variant) does not (``CONTAINER_EXITED_CLOSE``)."""

    # Whether the chain may close ``container_exited`` (a class constant: a paged walk's state
    # carries only the instance's fields).
    CONTAINER_EXITED_CLOSE = True

    def __init__(self, session: Mapping[str, Any]):
        super().__init__(session)
        self.shared = session["boundary"]["mode"] == "shared_vm"
        self.ledger_open: dict | None = None
        self.cotenancy: dict | None = None

    def step(self, record: Mapping[str, Any]) -> None:
        op, seq = record["op"], record["seq"]
        if op == "cotenancy":
            self._cotenancy(record)
            self.clock.step(record)
            return
        if (
            self.shared
            and op == "close"
            and record["stage"] == "outcome"
            and self.close_stage == "health"
            and self.cotenancy is None
        ):
            _fail(
                "schema",
                "a shared chain's close outcome comes after its cotenancy",
                seq,
            )
        if (
            op == "close"
            and seq != 0
            and self.close_stage != "done"
            and self.CONTAINER_EXITED_CLOSE
        ):
            self._container_close(record)
        else:
            super().step(record)
        if seq == 0 and op == "open" and self.shared:
            self.ledger_open = dict(record["data"]["boundary"]["ledger_head"])

    def _container_close(self, record: Mapping[str, Any]) -> None:
        """A ``close`` record before the close outcome settled (shared wave 4).
        ``container_exited`` is sandboxd's self close for a container whose main process ended
        by itself, after a completed begin: its accept and its outcome are held to that, and the
        outcome's raw reason to the accept's raw reason, before v1's grammar reads both in v1's
        form (``_container_exited_as_monitor_lost``). The stored accept stays raw (a paged walk
        persists it). Any other reason takes v1's grammar unchanged."""
        seq, stage = record["seq"], record["stage"]
        reason = record["data"]["reason"]
        accepted = self.close_accept
        if stage == "outcome" and accepted is not None:
            if CONTAINER_EXITED in (reason, accepted["data"]["reason"]) and (
                reason != accepted["data"]["reason"]
            ):
                _fail("close_grammar", "the close outcome changes the reason", seq)
        if reason == CONTAINER_EXITED and (accepted is None) == (stage == "accept"):
            if record["request_id"] != f"self:{self.sandbox_id}":
                _fail("close_grammar", "container_exited is a self close", seq)
            if self.begin != "completed":
                _fail("close_grammar", "container_exited before a completed begin", seq)
        if stage == "outcome" and accepted is not None:
            # v1's grammar compares the outcome with the accept, both in v1's form.
            self.close_accept = _container_exited_as_monitor_lost(accepted)
            try:
                super().step(_container_exited_as_monitor_lost(record))
            finally:
                self.close_accept = accepted
        else:
            super().step(_container_exited_as_monitor_lost(record))
            if stage == "accept" and self.close_accept is not None:
                self.close_accept = record

    def _cotenancy(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        if self.close_stage == "done":
            _fail("record_after_close", "cotenancy after the close outcome", seq)
        if seq == 0:
            _fail("schema", "seq 0 is the open record", seq)
        self._envelope(record)
        if not self.shared:
            _fail("schema", "an isolated chain has no cotenancy event", seq)
        if self.cotenancy is not None:
            _fail("schema", "a second cotenancy event", seq)
        if self.close_stage != "health":
            _fail(
                "close_grammar",
                "cotenancy is the record before the close outcome, after the final summary "
                "and health",
                seq,
            )
        head = data["ledger_head"]
        if (
            head is not None
            and self.ledger_open is not None
            and head["seq"] < self.ledger_open["seq"]
        ):
            _fail("schema", "the cotenancy ledger head is before the open's", seq)
        self.cotenancy = {
            "seq": seq,
            "container_stopped": data["container_stopped"],
            "ledger_head": None if head is None else dict(head),
        }

    def boundary(self) -> dict:
        return {
            "mode": "shared_vm" if self.shared else "isolated",
            "ledger_open": self.ledger_open,
            "cotenancy": self.cotenancy,
        }


def check_bundle_v4(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """``check_bundle_v3`` for a v4 sandbox chain (console, agent or grader): session and record v4
    and the boundary rules of ``_WalkV4``. Returns ``check_bundle_v3``'s keys plus ``boundary
    {mode, ledger_open, cotenancy}``: the ``open`` record's ledger head ``a`` (shared) and the
    ``cotenancy`` event ``{seq, container_stopped, ledger_head}`` (null while there is none);
    ``boundary`` is null for an invalid chain. A v4 runner chain is ``RunnerChainWalk``'s: here it
    is ``schema``."""
    return _check_sandbox_chain(session, session_signature, records, version=4)


# --- the member session v1 and the member ledger v1 -----------------------------------

MEMBER_SESSION_KEYS_V1 = (
    "schema",
    "member_id",
    "claim_request_sha256",
    "service_nonce",
    "server_id",
    "measurement_name",
    "enrollment_generation",
    "release_id",
    "provider",
    "tee_type",
    "platform",
    "shape",
    "trust_domain",
    "keys",
    "agent_version",
    "memberd_version",
    "issued_at",
    "monotonic_anchor_ns",
    "lifetime_max_seconds",
)
MEMBER_SHAPE_KEYS = (
    "app_cpus",
    "class",
    "control_cpus",
    "control_memory_bytes",
    "egress_memory_bytes",
    "image_store_quota_bytes",
    "scratch_min_bytes",
    "scratch_total_bytes",
    "slots_max",
    "topology",
)
MEMBER_KEY_KEYS = (
    "ledger_ed25519",
    "serving_leaf_spki_sha256",
    "client_spki_sha256",
    "issuer_spki_sha256",
    "issuer_cert_pem",
)
MEMBER_RECORD_KEYS_V1 = (
    "schema",
    "member_id",
    "member_session_sha256",
    "seq",
    "prev_sha256",
    "kind",
    "mono_ns",
    "wall_time",
    "data",
)
# Member record v1's kinds are closed. None reclaims a quarantined (``teardown_failed``) slot:
# its index never opens again and its CPU group, memory and quota stay held until
# ``member_close``. An agent that reclaims one, for example after a retried
# teardown, needs a new member record version: the v1 walk still counts the slot, so a later
# slot_open that uses what it held fails ``capacity``.
#
# ``slot_prepare`` records a prepared (warm) slot, made ahead of any start under its slot token
# ``slot-<i>-<g>``, and ``slot_discard`` the teardown of one that no start took. A prepared slot
# holds its index, CPU group, memory and quota from its ``slot_prepare`` on; the ``slot_open`` of
# its index takes it (same class and CPU group), and a ``slot_discard`` ends it
# (``teardown_failed`` quarantines the index as a slot's does). A ledger with either kind is
# refused by a walk that predates them (client 0.4.1 and earlier): a closed kind set, never read
# past.
MEMBER_RECORD_KINDS = (
    "member_open",
    "slot_prepare",
    "slot_open",
    "slot_close",
    "slot_discard",
    "member_close",
)
MEMBER_OPEN_KEYS = (
    "cpu_siblings",
    "isolation",
    "lower_layers",
    "shape",
    "trust_domain",
)
MEMBER_ISOLATION_KEYS = ISOLATION_KEYS + ("ksm",)
# ``member_open.lower_layers``, the member's lower-layer mode as the agent detected it at the claim
# (podman's ``Supports shifting`` for the member image store, as the member agent measures
# it). ``idmapped_shared``: the slots share the store's read-only image layers, mapped per slot at
# mount time, so a slot's quota holds its own writes only; ``per_slot_copy``: each slot's ``podman
# create`` makes a chowned copy of the image in the slot's store, held to the slot's block and
# inode limits. sandbox-api applies the image's slot limits only to a member that signed
# ``per_slot_copy``, and treats a mode it has no signed value for as ``per_slot_copy`` (fail
# closed).
LOWER_LAYER_MODES = ("idmapped_shared", "per_slot_copy")
# The slot limits read back from the store (and the two values a run without root cannot see):
# * ``slot_open.inode_limit``: the hard inode limit of the slot's project quota as read back
#   (``Q_GETQUOTA``), the class's ``slot_inode_limits`` value of the shape;
# * ``slot_open.control_cpus_effective``: ``cpuset.cpus.effective`` of the two slices the
#   control processes run under, read at the slot's open: ``control_slice``
#   (``chutes-control.slice``: every sandboxd and memberd) and ``egress_slice``
#   (``chutes-sandbox-egress.slice``: every slot's egress broker). No unit below either sets
#   its own CPUs, so each process of theirs runs on that set. The walk requires both inside the
#   shape's control CPUs (``control_cpus``);
# * ``slot_close.egress_slice_oom`` and ``member_close.egress_slice_oom``: the egress slice's
#   OOM counters as read then, ``oom`` and ``oom_kill`` from its ``memory.events`` (every
#   broker's below it counted too) and ``local_oom``, the ``oom`` of its ``memory.events.local``
#   (the times the slice itself reached its ``MemoryMax``, which the shape's sizing rules out), or
#   null when unreadable. The local ``oom_kill`` is not reported: the kernel counts a kill in
#   the victim's own cgroup, a broker's service below the slice, and a slice holds no process,
# so it would always read 0.
CONTROL_CPUS_EFFECTIVE_KEYS = ("control_slice", "egress_slice")
EGRESS_SLICE_OOM_KEYS = ("local_oom", "oom", "oom_kill")
SLOT_OPEN_KEYS = (
    "class",
    "control_cpus_effective",
    "cpuset",
    "image_manifest_digest",
    "inode_limit",
    "port",
    "project_quota_id",
    "role",
    "run_id",
    "sandbox_id",
    "session_sha256",
    "slot",
    "start_request_sha256",
    "trial_id",
    "trust_domain_id",
    "uid_base",
)
SLOT_CLOSE_KEYS = (
    "close",
    "egress_slice_oom",
    "sandbox_id",
    "slot",
    "status",
    "teardown",
)
SLOT_CLOSE_STATUSES = ("released", "lost", "teardown_failed")
SLOT_TEARDOWN_KEYS = ("cgroup", "container", "netns", "storage", "units")
TEARDOWN_RESULTS = ("removed", "failed")
# A prepared slot's record, and the teardown of one no start took. ``images`` are the manifest
# digests the slot holds in the member image store (its domain's ``warm.images``, at most eight,
# sorted, each once); ``token`` is its object key, ``slot-<slot>-<g>``. ``container_image`` is the
# manifest digest of the container the slot holds, created (never started) with that image's
# default process before this record, one of ``images``, or null when it holds none: a start into
# the slot whose image is that one and whose process names no user, workdir or environment takes
# that container (its container was then created before its ``slot_prepare``); any other start's
# container is created after its take. ``container_reference`` is that container's image reference,
# ``<mirror>/<repository>@<container_image>``, as the agent created it (null exactly when
# ``container_image`` is): the agent takes the container only for a start whose ``podman create``
# is its own, the reference included, so a start of the same digest under another repository gets a
# container of its own. A session takes it exactly when its ``task_image`` names that reference and
# its ``process.requested`` is the default process.
SLOT_PREPARE_KEYS = (
    "class",
    "container_image",
    "container_reference",
    "cpuset",
    "images",
    "port",
    "project_quota_id",
    "slot",
    "token",
    "trust_domain_id",
    "uid_base",
)
SLOT_DISCARD_KEYS = ("slot", "status", "teardown", "token")
# ``slot_prepare.container_reference``: ``<mirror>/<repository>@sha256:<64 hex>``, the form a
# start's image reference takes (``chutes_sandbox.pull.image_reference``).
CONTAINER_REFERENCE_MAX = 512
_CONTAINER_REFERENCE = re.compile(
    r"[A-Za-z0-9.:\[\]-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}"
)
SLOT_DISCARD_STATUSES = ("discarded", "teardown_failed")
PREPARED_IMAGES_MAX = 8
# A prepared slot's state in ``check_member_ledger``'s ``prepared`` list: still ready at the
# walk's end, taken by its index's ``slot_open``, ended by its ``slot_discard`` (``discarded``,
# or ``teardown_failed``: its index quarantined) or by ``member_close`` (``closed``).
PREPARED_STATES = ("ready", "taken", "discarded", "teardown_failed", "closed")
# ``chutes_sandboxd.objects``'s slot token form (an index and a generation without leading
# zeros).
_SLOT_TOKEN_FORM = re.compile(r"slot-(0|[1-9][0-9]{0,3})-(0|[1-9][0-9]{0,8})")
MEMBER_CLOSE_KEYS = ("egress_slice_oom", "head_sha256", "reason", "records")
MEMBER_CLOSE_REASONS = ("released", "agent_restart", "lifetime", "sigterm")
# check_member_ledger's failure names.
LEDGER_FAILURES = (
    "schema",
    "signature",
    "chain_break",
    "fork",
    "record_after_close",
    "trust_domain",
    "slot_state",
    "capacity",
    "member_close",
    "clock",
    "control_cpus",
)


def member_shape(
    tee_type: str,
    machine_type: str,
    *,
    scratch_total_bytes: int,
    member_version: int = 1,
) -> dict:
    """The member session's ``shape``: the member version's row of a shared shape
    (``member_shape_row``: ``SHAPES_V4`` for a member v1, ``SHAPES_MEMBER_V2`` with its refitted
    ``slots_max`` for a member v2, shared wave 3) with the two slices' memory
    (``chutes-control.slice``'s ``MemoryMin``, 4 GiB plus ``slots_max x`` the member version's
    control reserve, ``slot_control_bytes``: SLOT_CONTROL_BYTES for a member v1,
    SLOT_CONTROL_BYTES_V2 for a member v2, shared wave 3.2; and ``chutes-sandbox-egress.slice``'s
    ``MemoryMax``, ``slots_max x`` the member version's egress cap: ``SLOT_EGRESS_BYTES`` for a
    member v1, ``SLOT_EGRESS_BYTES_V2`` for a member v2) and the scratch filesystem's size as read
    back.
    """
    row = member_shape_row(tee_type, machine_type, member_version=member_version)
    _require(row["class"] == "shared_vm", "a member is a shared_vm shape")
    slots_max = row["slots_max"]
    return {
        "app_cpus": row["app_cpus"],
        "class": row["class"],
        "control_cpus": row["control_cpus"],
        "control_memory_bytes": CONTROL_RESERVE_V3["memory_bytes"]
        + slots_max * slot_control_bytes(member_version),
        "egress_memory_bytes": slots_max * slot_egress_bytes(member_version),
        "image_store_quota_bytes": row["image_store_quota_bytes"],
        "scratch_min_bytes": row["scratch_min_bytes"],
        "scratch_total_bytes": scratch_total_bytes,
        "slots_max": slots_max,
        "topology": row["topology"],
    }


def member_session_signing_input(session: Mapping[str, Any]) -> bytes:
    return MEMBER_SESSION_SIGNATURE_DOMAIN + canonical(session)


def member_record_signing_input(record: Mapping[str, Any]) -> bytes:
    return MEMBER_RECORD_SIGNATURE_DOMAIN + canonical(record)


def sign_member_session(
    session: Mapping[str, Any], boot_private_key, *, deterministic=False
) -> str:
    """Base64 boot-key signature over the ``sandbox-member-session`` domain."""
    signature = _sign_with_boot_key(
        boot_private_key,
        member_session_signing_input(session),
        deterministic=deterministic,
    )
    return base64.b64encode(signature).decode("ascii")


def verify_member_session_signature(
    session: Mapping[str, Any], signature_b64: str, issuer_cert_pem: str | bytes
) -> bool:
    try:
        certificate = x509.load_pem_x509_certificate(_bytes(issuer_cert_pem))
        signature = base64.b64decode(signature_b64, validate=True)
        _verify_with_boot_key(
            certificate.public_key(), signature, member_session_signing_input(session)
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def sign_member_record(
    record: Mapping[str, Any], ledger_key: ed25519.Ed25519PrivateKey
) -> str:
    """Base64 Ed25519 signature of the ledger key L over the ``sandbox-member-record`` domain."""
    return base64.b64encode(
        ledger_key.sign(member_record_signing_input(record))
    ).decode("ascii")


def verify_member_record_signature(
    record: Mapping[str, Any], signature_b64: str, ledger_public: str
) -> bool:
    try:
        key = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(ledger_public))
        key.verify(
            base64.b64decode(signature_b64, validate=True),
            member_record_signing_input(record),
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def member_leaf_claims(
    member_id: str, claim_request_sha256: str, issuer_spki_sha256: str
) -> bytes:
    """The extension value under SANDBOX_MEMBER_LEAF_OID (canonical JSON bytes)."""
    return canonical(
        {
            "member_id": member_id,
            "claim_request_sha256": claim_request_sha256,
            "issuer_spki_sha256": issuer_spki_sha256,
        }
    )


def verify_member_leaf(
    leaf_pem: str | bytes,
    issuer_cert_pem: str | bytes,
    *,
    member_id: str,
    claim_request_sha256: str,
    now: datetime | None = None,
) -> None:
    """sandbox-api's check of memberd's serving leaf before it calls port 8001, as
    ``verify_serving_leaf`` checks S: signed by the boot key, within its validity and the boot
    certificate's, ``serverAuth``, not a CA, and carrying this member's claims under
    SANDBOX_MEMBER_LEAF_OID. Raises SessionError."""
    leaf = x509.load_pem_x509_certificate(_bytes(leaf_pem))
    issuer = x509.load_pem_x509_certificate(_bytes(issuer_cert_pem))
    try:
        leaf.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise SessionError("the member leaf is not signed by the boot key") from exc
    moment = now or datetime.now(timezone.utc)
    if not leaf.not_valid_before_utc <= moment <= leaf.not_valid_after_utc:
        raise SessionError("the member leaf is outside its validity")
    if leaf.not_valid_after_utc > issuer.not_valid_after_utc:
        raise SessionError("the member leaf outlives the boot certificate")
    try:
        usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        constraints = leaf.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        claims = leaf.extensions.get_extension_for_oid(
            x509.ObjectIdentifier(SANDBOX_MEMBER_LEAF_OID)
        ).value
    except x509.ExtensionNotFound as exc:
        raise SessionError("the member leaf lacks a required extension") from exc
    if ExtendedKeyUsageOID.SERVER_AUTH not in usage or constraints.ca:
        raise SessionError("the member leaf is not a serverAuth end-entity certificate")
    expected = member_leaf_claims(member_id, claim_request_sha256, spki_sha256(issuer))
    if not isinstance(claims, x509.UnrecognizedExtension) or claims.value != expected:
        raise SessionError("the member leaf names another member or issuer")


def _member_row(member_session: Any) -> Mapping[str, Any]:
    """The shape row of a member session's version (``member_shape_row``): ``SHAPES_V4``'s for a
    member v1, ``SHAPES_MEMBER_V2``'s for a member v2 (shared wave 3)."""
    return member_shape_row(
        _dig(member_session, "tee_type"),
        _dig(member_session, "platform", "machine_type"),
        member_version=member_session_version(member_session),
    )


def validate_member_session_v1(session: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-member-session.v1`` schema. Raises SessionError, for a
    value of the wrong JSON type anywhere too. The platform is a ``shared_vm`` shape of the
    member's TEE whose memory covers its reserved memory and its largest slot class; ``shape``
    is that row as read back (``member_shape``) with a scratch filesystem of at least
    ``scratch_min_bytes``; ``trust_domain`` names one domain; ``keys`` the ledger key L
    (Ed25519, raw hex), memberd's serving leaf, the API client and the boot certificate; the
    lifetime is at most 86400 s and the canonical session at most 64 KiB."""
    return _v3_typed("member session", _member_session_v1_ok, session)


def _member_session_v1_ok(
    session: Any, *, member_version: int = 1
) -> Mapping[str, Any]:
    where = "member_session"
    _keys(session, MEMBER_SESSION_KEYS_V1, where)
    _require(session["schema"] == MEMBER_SESSION_SCHEMA_V1, f"{where}.schema")
    _require(is_uuid4(session["member_id"]), f"{where}.member_id is a lowercase uuid4")
    _hex(session["claim_request_sha256"], f"{where}.claim_request_sha256")
    _hex(session["service_nonce"], f"{where}.service_nonce")
    _str(session["server_id"], f"{where}.server_id", max_len=128)
    _str(session["measurement_name"], f"{where}.measurement_name", max_len=256)
    _int(session["enrollment_generation"], f"{where}.enrollment_generation", minimum=1)
    _str(session["release_id"], f"{where}.release_id", max_len=128)
    _require(session["provider"] == "gcp", f"{where}.provider")
    tee = session["tee_type"]
    _require(tee in TEE_TYPES_V3, f"{where}.tee_type is tdx or sev-snp")
    platform = _keys(session["platform"], PLATFORM_KEYS, f"{where}.platform")
    _require(
        isinstance(platform["clocksource"], str)
        and _CLOCKSOURCE.fullmatch(platform["clocksource"]) is not None,
        f"{where}.platform.clocksource is 1..32 printable characters",
    )
    machine = platform["machine_type"]
    _require(
        isinstance(machine, str)
        and (tee, machine) in SHAPES_V4
        and SHAPES_V4[(tee, machine)]["class"] == "shared_vm",
        f"{where}.platform.machine_type is a shared_vm shape of the member's TEE",
    )
    row = SHAPES_V4[(tee, machine)]
    _int(platform["vcpus"], f"{where}.platform.vcpus", minimum=1)
    _require(
        platform["vcpus"] == row["vcpus"], f"{where}.platform.vcpus is the shape's"
    )
    _require(
        platform["tsc_protection"] == TSC_PROTECTION_V3[tee],
        f"{where}.platform.tsc_protection is the TEE's",
    )
    _int(platform["mem_total_bytes"], f"{where}.platform.mem_total_bytes", minimum=1)
    largest = max(
        RUNTIME_POLICIES_V3[name]["app"]["memory_bytes"] for name in row["classes"]
    )
    reserved = shape_reserved_memory_bytes(tee, machine, member_version=member_version)
    _require(
        platform["mem_total_bytes"] >= reserved + largest,
        f"{where}.platform.mem_total_bytes covers the reserved memory and the largest "
        "slot class",
    )
    shape = _keys(session["shape"], MEMBER_SHAPE_KEYS, f"{where}.shape")
    _int(shape["scratch_total_bytes"], f"{where}.shape.scratch_total_bytes", minimum=1)
    _require(
        _same(
            shape,
            member_shape(
                tee,
                machine,
                scratch_total_bytes=shape["scratch_total_bytes"],
                member_version=member_version,
            ),
        ),
        f"{where}.shape is the SHAPES_V4 row of its platform",
    )
    _require(
        shape["scratch_total_bytes"] >= row["scratch_min_bytes"],
        f"{where}.shape.scratch_total_bytes is at least scratch_min_bytes",
    )
    domain = _keys(
        session["trust_domain"], TRUST_DOMAIN_REF_KEYS, f"{where}.trust_domain"
    )
    _require(
        isinstance(domain["kind"], str) and domain["kind"] in TRUST_DOMAIN_KINDS,
        f"{where}.trust_domain.kind is direct, run or trial",
    )
    _hex(domain["id"], f"{where}.trust_domain.id")
    keys = _keys(session["keys"], MEMBER_KEY_KEYS, f"{where}.keys")
    _hex(keys["ledger_ed25519"], f"{where}.keys.ledger_ed25519")
    for name in (
        "serving_leaf_spki_sha256",
        "client_spki_sha256",
        "issuer_spki_sha256",
    ):
        _hex(keys[name], f"{where}.keys.{name}")
    _str(keys["issuer_cert_pem"], f"{where}.keys.issuer_cert_pem", max_len=16384)
    for name in ("agent_version", "memberd_version"):
        _str(session[name], f"{where}.{name}", max_len=128)
    _require(
        isinstance(session["issued_at"], str)
        and _WALL_TIME.fullmatch(session["issued_at"]) is not None,
        f"{where}.issued_at",
    )
    _int(session["monotonic_anchor_ns"], f"{where}.monotonic_anchor_ns")
    _int(session["lifetime_max_seconds"], f"{where}.lifetime_max_seconds", minimum=1)
    _require(
        session["lifetime_max_seconds"] <= 86400,
        f"{where}.lifetime_max_seconds <= 86400",
    )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical member session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


def _member_open_ok(data: Any, member_session: Mapping[str, Any], where: str) -> None:
    _keys(data, MEMBER_OPEN_KEYS, where)
    isolation = _keys(data["isolation"], MEMBER_ISOLATION_KEYS, f"{where}.isolation")
    for name in ("boot_key", "configfs", "tdx_measurements"):
        _require(
            isolation[name] in ISOLATION_STATES,
            f"{where}.isolation.{name} is absent or hidden",
        )
    devices = _keys(
        isolation["devices"], ISOLATION_DEVICE_PATHS, f"{where}.isolation.devices"
    )
    for path in ISOLATION_DEVICE_PATHS:
        _require(
            devices[path] in ISOLATION_STATES,
            f"{where}.isolation.devices[{path}] is absent or hidden",
        )
    _require(isolation["ksm"] == "off", f"{where}.isolation.ksm is off")
    _require(
        isinstance(data["lower_layers"], str)
        and data["lower_layers"] in LOWER_LAYER_MODES,
        f"{where}.lower_layers is idmapped_shared or per_slot_copy",
    )
    _require(
        _same(data["shape"], _dig(member_session, "shape")),
        f"{where}.shape is the member session's",
    )
    domain = _keys(data["trust_domain"], TRUST_DOMAIN_REF_KEYS, f"{where}.trust_domain")
    _require(
        isinstance(domain["kind"], str) and domain["kind"] in TRUST_DOMAIN_KINDS,
        f"{where}.trust_domain.kind",
    )
    _hex(domain["id"], f"{where}.trust_domain.id")
    siblings = data["cpu_siblings"]
    vcpus = _dig(member_session, "platform", "vcpus")
    _require(type(vcpus) is int, "the member session names its vCPUs")
    _require(
        isinstance(siblings, list) and len(siblings) == vcpus,
        f"{where}.cpu_siblings lists every CPU's thread siblings",
    )
    for cpu, text in enumerate(siblings):
        try:
            group = cpuset_cpus(text)
        except SessionError as exc:
            raise SessionError(f"{where}.cpu_siblings[{cpu}]: {exc}") from None
        _require(
            cpu in group and max(group) < vcpus,
            f"{where}.cpu_siblings[{cpu}] names the CPU and CPUs of the VM",
        )


def _slot_open_ok(data: Any, member_session: Mapping[str, Any], where: str) -> None:
    _keys(data, SLOT_OPEN_KEYS, where)
    row = _member_row(member_session)
    index = data["slot"]
    _int(index, f"{where}.slot")
    _require(index < row["slots_max"], f"{where}.slot is below the shape's slots_max")
    _require(is_uuid4(data["sandbox_id"]), f"{where}.sandbox_id is a lowercase uuid4")
    _hex(data["session_sha256"], f"{where}.session_sha256")
    _hex(data["start_request_sha256"], f"{where}.start_request_sha256")
    _require(data["role"] in ROLES_V3, f"{where}.role")
    for name in ("run_id", "trial_id"):
        value = data[name]
        _require(
            value is None or (isinstance(value, str) and 1 <= len(value) <= 128),
            f"{where}.{name} is null or 1..128 characters",
        )
    slot_class = data["class"]
    _require(
        isinstance(slot_class, str) and slot_class in row["classes"],
        f"{where}.class is a slot class of the shape",
    )
    _slot_cpus(data["cpuset"], row, slot_class, f"{where}.cpuset")
    _require(
        type(data["port"]) is int
        and type(data["uid_base"]) is int
        and type(data["project_quota_id"]) is int
        and data["port"] == slot_port(index)
        and data["uid_base"] == slot_uid_base(index)
        and data["project_quota_id"] == slot_project_quota_id(index),
        f"{where}: port, uid_base and project_quota_id follow from the slot index",
    )
    _require(
        isinstance(data["image_manifest_digest"], str)
        and _DIGEST.fullmatch(data["image_manifest_digest"]) is not None,
        f"{where}.image_manifest_digest",
    )
    _hex(data["trust_domain_id"], f"{where}.trust_domain_id")
    _require(
        type(data["inode_limit"]) is int
        and data["inode_limit"] == slot_inode_limit(row, slot_class),
        f"{where}.inode_limit is the shape's inode limit of the slot class",
    )
    effective = _keys(
        data["control_cpus_effective"],
        CONTROL_CPUS_EFFECTIVE_KEYS,
        f"{where}.control_cpus_effective",
    )
    vcpus = _dig(member_session, "platform", "vcpus")
    for name in CONTROL_CPUS_EFFECTIVE_KEYS:
        try:
            cpus = cpuset_cpus(effective[name])
        except SessionError as exc:
            raise SessionError(
                f"{where}.control_cpus_effective.{name}: {exc}"
            ) from None
        _require(
            type(vcpus) is int and max(cpus) < vcpus,
            f"{where}.control_cpus_effective.{name} names CPUs of the VM",
        )


def _egress_slice_oom_ok(value: Any, where: str) -> None:
    """``egress_slice_oom``: null (unread), or the slice's three OOM counters, each a count; the
    slice's own ``oom`` (``memory.events.local``) never exceeds that of the slice with its
    brokers.
    """
    if value is None:
        return
    counters = _keys(value, EGRESS_SLICE_OOM_KEYS, where)
    for name in EGRESS_SLICE_OOM_KEYS:
        _int(counters[name], f"{where}.{name}")
    _require(
        counters["local_oom"] <= counters["oom"],
        f"{where}: the slice's own oom is within its hierarchical one",
    )


def _slot_close_ok(data: Any, member_session: Mapping[str, Any], where: str) -> None:
    _keys(data, SLOT_CLOSE_KEYS, where)
    row = _member_row(member_session)
    _int(data["slot"], f"{where}.slot")
    _require(data["slot"] < row["slots_max"], f"{where}.slot is below slots_max")
    _require(is_uuid4(data["sandbox_id"]), f"{where}.sandbox_id is a lowercase uuid4")
    _egress_slice_oom_ok(data["egress_slice_oom"], f"{where}.egress_slice_oom")
    if data["close"] is not None:
        _ledger_head_ok(data["close"], f"{where}.close")
    _require(data["status"] in SLOT_CLOSE_STATUSES, f"{where}.status")
    teardown = _keys(data["teardown"], SLOT_TEARDOWN_KEYS, f"{where}.teardown")
    for name in SLOT_TEARDOWN_KEYS:
        _require(
            teardown[name] in TEARDOWN_RESULTS,
            f"{where}.teardown.{name} is removed or failed",
        )
    failed = any(teardown[name] == "failed" for name in SLOT_TEARDOWN_KEYS)
    _require(
        failed == (data["status"] == "teardown_failed"),
        f"{where}.status is teardown_failed exactly when a teardown step failed",
    )


def _slot_token_ok(token: Any, index: int, where: str) -> None:
    match = _SLOT_TOKEN_FORM.fullmatch(token) if isinstance(token, str) else None
    _require(
        match is not None and int(match.group(1)) == index,
        f"{where} is the slot's token slot-<slot>-<generation>",
    )


def _teardown_ok(data: Mapping[str, Any], failed_status: str, where: str) -> None:
    teardown = _keys(data["teardown"], SLOT_TEARDOWN_KEYS, f"{where}.teardown")
    for name in SLOT_TEARDOWN_KEYS:
        _require(
            teardown[name] in TEARDOWN_RESULTS,
            f"{where}.teardown.{name} is removed or failed",
        )
    failed = any(teardown[name] == "failed" for name in SLOT_TEARDOWN_KEYS)
    _require(
        failed == (data["status"] == failed_status),
        f"{where}.status is {failed_status} exactly when a teardown step failed",
    )


def _slot_prepare_ok(data: Any, member_session: Mapping[str, Any], where: str) -> None:
    _keys(data, SLOT_PREPARE_KEYS, where)
    row = _member_row(member_session)
    index = data["slot"]
    _int(index, f"{where}.slot")
    _require(index < row["slots_max"], f"{where}.slot is below the shape's slots_max")
    _slot_token_ok(data["token"], index, f"{where}.token")
    slot_class = data["class"]
    _require(
        isinstance(slot_class, str) and slot_class in row["classes"],
        f"{where}.class is a slot class of the shape",
    )
    _slot_cpus(data["cpuset"], row, slot_class, f"{where}.cpuset")
    _require(
        type(data["port"]) is int
        and type(data["uid_base"]) is int
        and type(data["project_quota_id"]) is int
        and data["port"] == slot_port(index)
        and data["uid_base"] == slot_uid_base(index)
        and data["project_quota_id"] == slot_project_quota_id(index),
        f"{where}: port, uid_base and project_quota_id follow from the slot index",
    )
    images = data["images"]
    _require(
        isinstance(images, list)
        and len(images) <= PREPARED_IMAGES_MAX
        and all(
            isinstance(digest, str) and _DIGEST.fullmatch(digest) is not None
            for digest in images
        )
        and images == sorted(set(images)),
        f"{where}.images is at most {PREPARED_IMAGES_MAX} sorted, distinct manifest digests",
    )
    container_image = data["container_image"]
    _require(
        container_image is None
        or (isinstance(container_image, str) and container_image in images),
        f"{where}.container_image is null or one of its images",
    )
    reference = data["container_reference"]
    _require(
        (reference is None) == (container_image is None)
        and (
            reference is None
            or (
                isinstance(reference, str)
                and len(reference) <= CONTAINER_REFERENCE_MAX
                and _CONTAINER_REFERENCE.fullmatch(reference) is not None
                and reference.endswith("@" + container_image)
            )
        ),
        f"{where}.container_reference is <mirror>/<repository>@<container_image>, null "
        "exactly when container_image is",
    )
    _hex(data["trust_domain_id"], f"{where}.trust_domain_id")


def _slot_discard_ok(data: Any, member_session: Mapping[str, Any], where: str) -> None:
    _keys(data, SLOT_DISCARD_KEYS, where)
    row = _member_row(member_session)
    _int(data["slot"], f"{where}.slot")
    _require(data["slot"] < row["slots_max"], f"{where}.slot is below slots_max")
    _slot_token_ok(data["token"], data["slot"], f"{where}.token")
    _require(data["status"] in SLOT_DISCARD_STATUSES, f"{where}.status")
    _teardown_ok(data, "teardown_failed", where)


def _member_close_ok(data: Any, where: str) -> None:
    _keys(data, MEMBER_CLOSE_KEYS, where)
    _require(data["reason"] in MEMBER_CLOSE_REASONS, f"{where}.reason")
    _int(data["records"], f"{where}.records")
    _hex(data["head_sha256"], f"{where}.head_sha256")
    _egress_slice_oom_ok(data["egress_slice_oom"], f"{where}.egress_slice_oom")


def validate_member_record_v1(
    record: Any, *, member_session: Mapping[str, Any]
) -> Mapping[str, Any]:
    """A ``chutes.sandbox-member-record.v1`` record of ``member_session``'s ledger, the
    closed nine-key envelope and its kind's closed data. Raises SessionError, for a value of the
    wrong JSON type anywhere too.

    * ``member_open``: the isolation self-check with ``ksm`` ``off``, the member session's
      ``shape``, ``cpu_siblings`` (each CPU's ``thread_siblings_list`` as read, a canonical
      cpuset naming that CPU), the lower-layer mode the agent detected (``lower_layers``, one of
      ``LOWER_LAYER_MODES``) and a trust domain;
    * ``slot_open``: a slot index below ``slots_max`` with the port, uid base and project quota
      id that follow from it, a class the shape offers with a CPU group of it inside the app
      CPUs, the sandbox, its session and start request, role, run and trial, image digest and
      trust domain id, the class's inode limit (``inode_limit``, the shape's
      ``slot_inode_limits``) and the control and egress slices' effective CPUs
      (``control_cpus_effective``, canonical cpusets of the VM's CPUs; that they are inside the
      control CPUs is the walk's rule ``control_cpus``);
    * ``slot_close``: the slot and sandbox, the sandbox's close head or null, a status and the
      teardown, ``teardown_failed`` exactly when a teardown step failed, and the egress slice's
      OOM counters (``egress_slice_oom``, null when unread);
    * ``slot_prepare``: a prepared slot's index with its token ``slot-<slot>-<g>``, the port,
      uid base and project quota id that follow from it, a class the shape offers with a CPU
      group of it inside the app CPUs, the manifest digests it holds (at most eight, sorted,
      distinct), the image of the container it holds (``container_image``, one of them, or null),
      that container's image reference (``container_reference``, null exactly
      with it) and the trust domain id;
    * ``slot_discard``: the slot and its token, ``discarded`` or ``teardown_failed`` (exactly
      when a teardown step failed) and the teardown;
    * ``member_close``: a reason, the records before it, the head it closes and the egress
      slice's OOM counters (``egress_slice_oom``).

    The member session itself is not validated here (``check_member_ledger`` does)."""
    return _v3_typed(
        "member record", _member_record_v1_ok, record, member_session=member_session
    )


def _member_record_v1_ok(
    record: Any, *, member_session: Mapping[str, Any]
) -> Mapping[str, Any]:
    _require(isinstance(member_session, Mapping), "the member session is an object")
    _keys(record, MEMBER_RECORD_KEYS_V1, "member_record")
    where = f"member_record[{record.get('seq')}]"
    _require(record["schema"] == MEMBER_RECORD_SCHEMA_V1, f"{where}.schema")
    _require(
        is_uuid4(record["member_id"])
        and record["member_id"] == member_session.get("member_id"),
        f"{where}.member_id is the member session's",
    )
    _hex(record["member_session_sha256"], f"{where}.member_session_sha256")
    _int(record["seq"], f"{where}.seq")
    _hex(record["prev_sha256"], f"{where}.prev_sha256")
    kind = record["kind"]
    _require(
        isinstance(kind, str) and kind in MEMBER_RECORD_KINDS,
        f"{where}.kind is a member record kind",
    )
    _int(record["mono_ns"], f"{where}.mono_ns")
    _require(
        isinstance(record["wall_time"], str)
        and _WALL_TIME.fullmatch(record["wall_time"]) is not None,
        f"{where}.wall_time",
    )
    data, at = record["data"], f"{where}.data"
    if kind == "member_open":
        _member_open_ok(data, member_session, at)
    elif kind == "slot_open":
        _slot_open_ok(data, member_session, at)
    elif kind == "slot_close":
        _slot_close_ok(data, member_session, at)
    elif kind == "slot_prepare":
        _slot_prepare_ok(data, member_session, at)
    elif kind == "slot_discard":
        _slot_discard_ok(data, member_session, at)
    else:
        _member_close_ok(data, at)
    canonical(record)
    return record


class _LedgerWalk:
    """The member ledger's walk rules over records ``validate_member_record_v1`` admits,
    in seq order: seq 0 is ``member_open``, whose trust domain is the member session's; every
    ``slot_open`` names that domain's id, a role other than ``runner``, ``console`` exactly when
    the domain is ``direct`` (then no run or trial), and otherwise a run and trial whose
    ``trust_domain_id`` is the domain's (``trust_domain``); a slot index opens only when it was
    never open or was closed ``released``, a sandbox opens once and ``slot_close`` names a live
    slot of its sandbox (``slot_state``); the slots held, live or quarantined
    (``teardown_failed``: its CPU group, memory and quota stay reserved until the member
    closes), fit the shape: at most ``slots_max``, their memory within app memory (MemTotal
    less the reserved memory), an exclusive CPU never shared, at most four small slots on one
    CPU and their quotas plus the image store's within the scratch filesystem (``capacity``);
    every ``slot_open``'s control and egress slices ran on the shape's control CPUs only, their
    ``cpuset.cpus.effective`` as read at the open inside the row's ``control_cpus`` (the
    control CPU rule; ``control_cpus``);
    ``member_close`` counts the records before it and names the previous link
    (``member_close``), and nothing follows it (``record_after_close``); ``mono_ns`` starts at
    or after the session's monotonic anchor and never decreases (``clock``, applied after the
    other rules).

    Prepared slots: a ``slot_prepare`` names the domain's id (``trust_domain``), an
    index that is not live, prepared or retired and a token never used before (``slot_state``);
    it holds its index, CPU group, memory and quota (``capacity`` counts it as a held slot). The
    index's next ``slot_open`` takes it: that open's class and CPU group must be the prepared
    slot's (``slot_state``), and its capacity passes to the open slot. A ``slot_discard`` names
    a ready prepared slot by its index and token (``slot_state``) and ends it; ``teardown_failed``
    quarantines the index as a slot's ``slot_close`` does. Neither is a co-tenant: no container
    ran in a prepared slot before its ``slot_open``.

    ``step`` checks every rule of a record before it changes the walk (``clock`` last, which
    memberd's own stamping never fails), so a record it refuses leaves the walk as it was:
    memberd walks each record before it signs it and keeps its walk after a refusal."""

    def __init__(self, member_session: Mapping[str, Any]):
        self.session = member_session
        self.row = _member_row(member_session)
        self.domain = dict(member_session["trust_domain"])
        # Shared wave 3: the reserved memory of the member session's version.
        self.app_memory = member_session["platform"][
            "mem_total_bytes"
        ] - member_reserved_memory_bytes(member_session)
        self.scratch_budget = (
            member_session["shape"]["scratch_total_bytes"]
            - self.row["image_store_quota_bytes"]
        )
        self.control_cpus = cpuset_cpus(self.row["control_cpus"])
        self.anchor = member_session["monotonic_anchor_ns"]
        self.last_mono: int | None = None
        self.live: dict[int, dict] = {}
        self.quarantined: dict[int, dict] = {}
        self.retired: dict[int, str] = {}  # index -> the close status that retired it
        self.sandboxes: set[str] = set()
        self.slots: list[dict] = []
        self.close: dict | None = None
        # The ready prepared slots by index, every token used, and every prepared slot in
        # ``slot_prepare`` order (its state as the walk reached it).
        self.ready: dict[int, dict] = {}
        self.tokens: set[str] = set()
        self.prepared: list[dict] = []
        # The lower-layer mode the verified ``member_open`` signs (None before).
        self.lower_layers: str | None = None

    def step(self, record: Mapping[str, Any]) -> None:
        seq, kind, data = record["seq"], record["kind"], record["data"]
        if self.close is not None:
            _fail("record_after_close", f"{kind} after member_close", seq)
        if seq == 0 and kind != "member_open":
            _fail("schema", "seq 0 is member_open", seq)
        if kind == "member_open":
            if seq != 0:
                _fail("schema", "member_open appears only at seq 0", seq)
            if not _same(data["trust_domain"], self.domain):
                _fail("trust_domain", "member_open names another trust domain", seq)
            self.lower_layers = data["lower_layers"]
        elif kind == "slot_open":
            self._slot_open(seq, data)
        elif kind == "slot_close":
            self._slot_close(seq, data)
        elif kind == "slot_prepare":
            self._slot_prepare(seq, data, record)
        elif kind == "slot_discard":
            self._slot_discard(seq, data)
        else:
            if data["records"] != seq:
                _fail("member_close", "member_close.records is not its seq", seq)
            if data["head_sha256"] != record["prev_sha256"]:
                _fail("member_close", "member_close.head_sha256 is not the link", seq)
            self.close = {"seq": seq, "reason": data["reason"]}
            for entry in self.ready.values():
                entry["state"], entry["end_seq"] = "closed", seq
            self.ready = {}
        mono = record["mono_ns"]
        if self.last_mono is None and mono < self.anchor:
            _fail("clock", "the first record is before the session's anchor", seq)
        if self.last_mono is not None and mono < self.last_mono:
            _fail("clock", "mono_ns is before the previous record's", seq)
        self.last_mono = mono

    def _slot_open(self, seq: int, data: Mapping[str, Any]) -> None:
        domain = self.domain
        role, run_id, trial_id = data["role"], data["run_id"], data["trial_id"]
        if data["trust_domain_id"] != domain["id"]:
            _fail("trust_domain", "slot_open names another trust domain", seq)
        if role == RUNNER_ROLE:
            _fail("trust_domain", "a runner never shares a VM", seq)
        if (role == "console") != (domain["kind"] == "direct"):
            _fail("trust_domain", "role console exactly when the domain is direct", seq)
        if domain["kind"] == "direct":
            if run_id is not None or trial_id is not None:
                _fail("trust_domain", "a direct slot names no run or trial", seq)
        else:
            if run_id is None or trial_id is None:
                _fail("trust_domain", "an agent or grader names its run and trial", seq)
            parts = (run_id,) if domain["kind"] == "run" else (run_id, trial_id)
            try:
                recomputed = trust_domain_id(domain["kind"], *parts)
            except SessionError as exc:
                _fail("trust_domain", f"the slot's trust domain id: {exc}", seq)
            if recomputed != domain["id"]:
                _fail(
                    "trust_domain",
                    "the slot's run (and trial) is not the member's trust domain",
                    seq,
                )
        index = data["slot"]
        if index in self.live:
            _fail("slot_state", f"slot {index} opens while live", seq)
        if index in self.retired:
            _fail(
                "slot_state",
                f"slot {index}, closed {self.retired[index]}, never opens again",
                seq,
            )
        if data["sandbox_id"] in self.sandboxes:
            _fail("slot_state", "a sandbox opens a second slot", seq)
        control = self.control_cpus
        for name in CONTROL_CPUS_EFFECTIVE_KEYS:
            if not cpuset_cpus(data["control_cpus_effective"][name]) <= control:
                _fail(
                    "control_cpus",
                    f"the {name} runs on CPUs outside the shape's control CPUs "
                    f"{self.row['control_cpus']}",
                    seq,
                )
        # Read, not popped: the walk changes nothing until every rule passed (memberd walks
        # each record before it signs it and keeps its walk when it refuses one).
        prepared = self.ready.get(index)
        if prepared is not None and (
            prepared["class"] != data["class"] or prepared["cpuset"] != data["cpuset"]
        ):
            _fail(
                "slot_state",
                f"slot {index} opens with another class or CPU group than its prepared slot",
                seq,
            )
        entry = {
            **data,
            "open_seq": seq,
            "close_seq": None,
            "status": "live",
            "_cpus": cpuset_cpus(data["cpuset"]),
        }
        # A prepared slot's capacity passes to the slot that takes it.
        self._fits(seq, entry, taking=index if prepared is not None else None)
        if prepared is not None:
            del self.ready[index]
        self.live[index] = entry
        self.sandboxes.add(data["sandbox_id"])
        self.slots.append(entry)
        if prepared is not None:
            prepared.update(
                state="taken", sandbox_id=data["sandbox_id"], open_seq=seq, end_seq=seq
            )

    def _slot_prepare(
        self, seq: int, data: Mapping[str, Any], record: Mapping[str, Any]
    ) -> None:
        if data["trust_domain_id"] != self.domain["id"]:
            _fail("trust_domain", "slot_prepare names another trust domain", seq)
        index, token = data["slot"], data["token"]
        if index in self.live or index in self.ready:
            _fail("slot_state", f"slot {index} is prepared while it is held", seq)
        if index in self.retired:
            _fail(
                "slot_state",
                f"slot {index}, closed {self.retired[index]}, is never prepared again",
                seq,
            )
        if token in self.tokens:
            _fail("slot_state", f"the slot token {token} is prepared twice", seq)
        entry = {
            "token": token,
            "slot": index,
            "class": data["class"],
            "cpuset": data["cpuset"],
            "images": list(data["images"]),
            "container_image": data["container_image"],
            "container_reference": data["container_reference"],
            **({"oci_runtime": data["oci_runtime"]} if "oci_runtime" in data else {}),
            "prepare_seq": seq,
            "prepared_at": record["wall_time"],
            "state": "ready",
            "sandbox_id": None,
            "open_seq": None,
            "end_seq": None,
            "_cpus": cpuset_cpus(data["cpuset"]),
        }
        self._fits(seq, entry)
        self.ready[index] = entry
        self.tokens.add(token)
        self.prepared.append(entry)

    def _slot_discard(self, seq: int, data: Mapping[str, Any]) -> None:
        index = data["slot"]
        entry = self.ready.get(index)
        if entry is None or entry["token"] != data["token"]:
            _fail("slot_state", "slot_discard names no ready prepared slot", seq)
        del self.ready[index]
        entry["end_seq"] = seq
        if data["status"] == "teardown_failed":
            entry["state"] = "teardown_failed"
            # The index stays quarantined with its capacity, as a slot's failed teardown.
            self.quarantined[index] = entry
            self.retired[index] = "teardown_failed"
        else:
            entry["state"] = "discarded"

    def _fits(
        self, seq: int, entry: Mapping[str, Any], *, taking: int | None = None
    ) -> None:
        """``entry`` fits beside the held slots (``capacity``); ``taking``: the index of the
        ready prepared slot ``entry`` takes, whose capacity passes to it."""
        held = [
            *self.live.values(),
            *self.quarantined.values(),
            *(item for index, item in self.ready.items() if index != taking),
            entry,
        ]
        if len(held) > self.row["slots_max"]:
            _fail("capacity", "more slots than slots_max", seq)
        policies = [RUNTIME_POLICIES_V3[item["class"]] for item in held]
        if sum(p["app"]["memory_bytes"] for p in policies) > self.app_memory:
            _fail("capacity", "the slots' memory exceeds the app memory", seq)
        if sum(p["storage"]["quota_bytes"] for p in policies) > self.scratch_budget:
            _fail(
                "capacity", "the slots' quotas and the image store exceed scratch", seq
            )
        cpus = entry["_cpus"]
        others = held[:-1]
        if SLOT_CLASS_EXCLUSIVE[entry["class"]]:
            if any(cpus & item["_cpus"] for item in others):
                _fail("capacity", "an exclusive CPU is shared", seq)
            return
        for item in others:
            if SLOT_CLASS_EXCLUSIVE[item["class"]] and cpus & item["_cpus"]:
                _fail("capacity", "a small slot is on an exclusive CPU", seq)
        small = sum(
            1 for item in others if item["class"] == "small" and item["_cpus"] == cpus
        )
        if small + 1 > SMALL_SLOTS_PER_CPU:
            _fail("capacity", "a small group holds more than four slots", seq)

    def _slot_close(self, seq: int, data: Mapping[str, Any]) -> None:
        index = data["slot"]
        entry = self.live.get(index)
        if entry is None or entry["sandbox_id"] != data["sandbox_id"]:
            _fail("slot_state", "slot_close names no live slot of its sandbox", seq)
        del self.live[index]
        entry["close_seq"], entry["status"] = seq, data["status"]
        if data["status"] == "teardown_failed":
            self.quarantined[index] = entry
        if data["status"] != "released":
            self.retired[index] = data["status"]

    def public_slots(self) -> list:
        return [
            {key: value for key, value in entry.items() if key != "_cpus"}
            for entry in self.slots
        ]

    def public_prepared(self) -> list:
        return [
            {key: value for key, value in entry.items() if key != "_cpus"}
            for entry in self.prepared
        ]


def check_member_ledger(
    member_session: Mapping[str, Any],
    signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """Walk a member ledger: ``records`` is ``[{record, signature}]`` in seq order, from
    seq 0 (an export's prefix of the ledger). The member session validates
    (``validate_member_session_v1``) and its boot-key signature verifies with an issuer whose
    SPKI is ``keys.issuer_spki_sha256``; the chain is gapless and linked as a transcript's
    (``prev_sha256`` the link of the record before it, 32 zero bytes at seq 0), every record
    names this member session and verifies under ``keys.ledger_ed25519``; and ``_LedgerWalk``'s
    rules hold.

    Returns ``{state, failure, detail, seq, member_id, member_session_sha256, trust_domain,
    lower_layers, records, head, links, slots, prepared, close}``: ``lower_layers`` is the mode the
    verified ``member_open`` signs (null until seq 0 verifies); ``state`` is
    ``sealed`` (a valid ledger
    closed by ``member_close``), ``open`` (valid so far) or ``invalid`` with a
    ``LEDGER_FAILURES`` failure; ``records`` counts the verified records, ``head`` is ``{seq,
    sha256}`` of the last (null before any) and ``links[i]`` the link after record ``i`` (a
    head's ``sha256``); ``slots`` is every slot the verified records opened, in order: the
    ``slot_open`` data plus ``open_seq``, ``close_seq`` (null while live) and ``status``
    (``live``, ``released``, ``lost`` or ``teardown_failed``); ``prepared`` is every
    prepared slot, in ``slot_prepare`` order: ``{token, slot, class, cpuset, images,
    container_image, container_reference, prepare_seq, prepared_at, state, sandbox_id, open_seq,
    end_seq}``, ``container_image`` and ``container_reference`` the image (digest and reference)
    of the container it held from its ``slot_prepare`` (or null),
    ``prepared_at`` its
    ``slot_prepare``'s signed ``wall_time``, ``state`` one of ``PREPARED_STATES`` (``taken``
    with the sandbox and ``slot_open`` seq that took it; ``end_seq`` the record that ended it:
    its ``slot_open``, ``slot_discard`` or ``member_close``); ``close`` is ``{seq, reason}`` of
    ``member_close``.

    Shared wave 3: a member session v2 (every current member, gVisor or runc,
    ``validate_member_session_v2``) heads a ledger of member record v2
    (``validate_member_record_v2``: ``member_open``, every ``slot_open`` and every
    ``slot_prepare`` name the member session's runtime), walked over the ``SHAPES_MEMBER_V2``
    row (``slots_max``, the reserved memory in the app memory); its result adds ``oci_runtime``
    (the member session's ``{config_sha256, name, release}``) and each slot and prepared slot its
    signed ``oci_runtime``. A v1 ledger's records are v1 and its result is v1's.
    """
    result: dict[str, Any] = {
        "state": "invalid",
        "failure": None,
        "detail": "",
        "seq": None,
        "member_id": None,
        "member_session_sha256": None,
        "trust_domain": None,
        "lower_layers": None,
        "records": 0,
        "head": None,
        "links": [],
        "slots": [],
        "prepared": [],
        "close": None,
    }
    walk: _LedgerWalk | None = None
    try:
        try:
            validate_any_member_session(member_session)
        except SessionError as exc:
            _fail("schema", f"member session: {exc}")
        keys = member_session["keys"]
        if not verify_member_session_signature(
            member_session, signature, keys["issuer_cert_pem"]
        ):
            _fail("signature", "the member session signature does not verify")
        try:
            issuer = x509.load_pem_x509_certificate(
                keys["issuer_cert_pem"].encode("ascii")
            )
        except ValueError:
            _fail("signature", "the issuer certificate does not parse")
        if spki_sha256(issuer) != keys["issuer_spki_sha256"]:
            _fail("signature", "issuer_spki_sha256 is not the issuer certificate's")
        digest = session_sha256(member_session)
        result.update(
            member_id=member_session["member_id"],
            member_session_sha256=digest,
            trust_domain=dict(member_session["trust_domain"]),
        )
        if member_session["schema"] == MEMBER_SESSION_SCHEMA_V2:
            # Shared wave 3: a member v2's runtime (gVisor or runc), as its session signs
            # it; a v1 ledger's result keeps v1's keys.
            result["oci_runtime"] = dict(member_session["oci_runtime"])
        seqs = []
        for entry in records:
            record = entry.get("record") if isinstance(entry, Mapping) else None
            seqs.append(record.get("seq") if isinstance(record, Mapping) else None)
        if len({repr(seq) for seq in seqs}) != len(seqs):
            _fail("fork", "two records share a seq")
        walk = _LedgerWalk(member_session)
        prev = ZERO_SHA256
        for index, entry in enumerate(records):
            if not isinstance(entry, Mapping) or set(entry) != {"record", "signature"}:
                _fail("schema", "a ledger entry is {record, signature}", index)
            record, record_signature = entry["record"], entry["signature"]
            try:
                validate_any_member_record(record, member_session=member_session)
            except SessionError as exc:
                _fail("schema", str(exc), index)
            if record["seq"] != index:
                _fail("chain_break", f"seq {record['seq']} at position {index}", index)
            if record["member_session_sha256"] != digest:
                _fail("chain_break", "the record names another member session", index)
            if record["prev_sha256"] != prev:
                _fail("chain_break", "prev_sha256 does not link", index)
            if not verify_member_record_signature(
                record, record_signature, keys["ledger_ed25519"]
            ):
                _fail("signature", "the record signature does not verify", index)
            walk.step(record)
            prev = record_link(record, record_signature)
            result["links"].append(prev)
            result["records"] = index + 1
            result["head"] = {"seq": index, "sha256": prev}
        result["state"] = "sealed" if walk.close is not None else "open"
        result["close"] = walk.close
    except BundleFailure as exc:
        result.update(
            {
                "state": "invalid",
                "failure": exc.failure,
                "detail": exc.detail,
                "seq": exc.seq,
            }
        )
    if walk is not None:
        result["slots"] = walk.public_slots()
        result["prepared"] = walk.public_prepared()
        if result["records"]:
            result["lower_layers"] = walk.lower_layers
    return result


# --- the co-tenant set and the trust-domain document ---------------------------

COTENANT_RELATIONS = ("before", "during")
# Why a co-tenant set is not proven complete (``cotenants_of``'s ``incomplete``), in this order:
# the container's stop was not recorded, and the member ledger is an open prefix that stops
# before ``b`` (the recorded one, or the TD's ``slot_close`` the fallback would take).
COTENANT_GAPS = ("stop_not_recorded", "ledger_short")
# A gap's entry in the run's evidence ``missing`` list when J14 is unproven: (what, reason).
J14_GAPS = {
    "stop_not_recorded": ("cotenancy", "stop_not_recorded"),
    "ledger_short": ("member_ledger", "member_ledger_short"),
}


def cotenants_of(
    ledger: Mapping[str, Any],
    session: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """The co-tenant set of a shared TD and its binding to its VM's ledger.

    ``ledger`` is ``check_member_ledger``'s result for the member the session names (``open``
    or ``sealed``); ``session`` the TD's verified v4 shared session; ``records`` its chain's
    verified records (the records, not ``{record, signature}`` entries, from seq 0). Raises
    SessionError when the TD is not bound to the ledger:

    * the session names this member, member session and trust domain, and the ledger opens its
      slot exactly once (by sandbox id), with the session's slot block, CPU group, session
      sha256, start request, role, run, trial, image digest and trust domain id;
    * that ``slot_open`` chains on the session's ``ledger_head_at_start`` (its seq is the head's
      plus one and the head's sha256 is the ledger's link there), and ``cotenants_at_start`` is
      the number of slots live there (opened and still open);
    * the chain's ``open`` names ``a``, the ``slot_open``'s link;
    * a ``cotenancy`` ledger head the ledger reaches is the ledger's link there, and a sealed
      ledger (nothing follows its ``member_close``) reaches a recorded stop's head.

    ``b`` is the ``cotenancy`` event's ledger head when the container's stop was recorded
    (``container_stopped`` true, a head stated). Otherwise ``b`` is the TD's own
    ``slot_close``, or the export's head when the ledger has none, and ``stop_recorded`` is
    false ("co-tenants up to <seq> (the sandbox's stop was not recorded)").

    The co-tenants are every other slot whose ``slot_open`` seq is at most ``b``'s seq (the
    last record that head covers): every sandbox that ran in the VM before or during the TD's
    life, including predecessors that closed before ``a`` (the VM is never wiped) and
    quarantined slots. Each is ``before`` when it closed below ``a`` (``released`` or ``lost``)
    and ``during`` otherwise: a ``teardown_failed`` slot's container may still have been alive.

    The set is proven ``complete`` only when the stop was recorded and the ledger reaches its
    ``b``. Otherwise ``incomplete`` names why, in ``COTENANT_GAPS`` order: ``stop_not_recorded``
    (the fallback ``b`` is not where the container stopped), and ``ledger_short`` when the
    ledger is an open prefix that stops before the recorded ``b``, or, without a recorded
    stop, before the TD's ``slot_close`` (the set then holds the slots the prefix shows). A
    caller never reads an incomplete set as the whole one.

    Returns ``{member_id, slot, a, b, b_source, stop_recorded, complete, incomplete,
    cotenants_at_start, cotenants}``; ``b_source`` is ``cotenancy``, ``slot_close`` or
    ``export_head`` and each co-tenant is ``{sandbox_id, role, run_id, trial_id,
    image_manifest_digest, session_sha256, slot, class, open_seq, close_seq, status,
    relation}``, in ``slot_open`` order.

    Shared wave 3: ``session`` may be a v5 gVisor session; it is bound to a gVisor
    member only (the ledger's member session v2 names its runtime: name, release and config
    digest), as a v4 session is to a runc member only: a member v1, or a runc member
    v2 (its runtime ``runc``), the session's reserved memory being that member version's
    (``session_member_version``). Over a v2 ledger the session's own ``slot_open`` names the
    member's runtime. Over a v2 ledger the answer adds ``oci_runtime`` (the
    member's) and each co-tenant its ``oci_runtime`` from its own signed ``slot_open``; over a v1
    ledger it is v1's."""
    try:
        return _cotenants_of(ledger, session, records)
    except (KeyError, IndexError, TypeError) as exc:
        raise SessionError(f"cotenants_of: a malformed input ({exc!r})") from None


def _cotenants_of(
    ledger: Mapping[str, Any],
    session: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
) -> dict:
    _require(
        isinstance(ledger, Mapping) and ledger.get("state") in ("open", "sealed"),
        "the member ledger is valid (check_member_ledger)",
    )
    _require(
        isinstance(session, Mapping)
        and (session.get("schema") == SESSION_SCHEMA_V4 or is_gvisor_session(session)),
        "the session is a v4 session or a v5 gVisor session",
    )
    boundary = _session_boundary_v4(session)
    _require(boundary["mode"] == "shared_vm", "the session is a shared_vm session")
    # Shared wave 3: a gVisor sandbox runs only on a gVisor member (member session v2,
    # whose runtime is the session's), and a runc sandbox (v4) only on a runc member: a member v1,
    # or a runc member v2 (its runtime ``runc``), with the reserved memory of that
    # member version (``session_member_version``; a v2 ledger's result names ``oci_runtime``).
    member_runtime = ledger.get("oci_runtime")
    if is_gvisor_session(session):
        runtime = session["oci_runtime"]
        _require(
            isinstance(member_runtime, Mapping)
            and member_runtime.get("name") == runtime["name"]
            and member_runtime.get("release") == runtime["release"]
            and member_runtime.get("config_sha256") == runtime["config_sha256"],
            "the gVisor session's runtime is not its member's",
        )
    else:
        _require(
            member_runtime is None
            or (
                isinstance(member_runtime, Mapping)
                and member_runtime.get("name") == RUNC_RUNTIME
            ),
            "a runc session names a gVisor member",
        )
        _require(
            session_member_version(session) == (1 if member_runtime is None else 2),
            "the session's reserved memory is not its member session version's",
        )
    member, slot, domain = (
        boundary["member"],
        boundary["slot"],
        boundary["trust_domain"],
    )
    _require(
        member["member_id"] == ledger["member_id"], "the session names another member"
    )
    _require(
        member["member_session_sha256"] == ledger["member_session_sha256"],
        "the session names another member session",
    )
    _require(
        _same(domain, ledger["trust_domain"]),
        "the session names another trust domain than its member's",
    )
    slots = ledger["slots"]
    links = ledger["links"]
    own = [entry for entry in slots if entry["sandbox_id"] == session["sandbox_id"]]
    _require(len(own) == 1, "the ledger opens the session's slot exactly once")
    entry = own[0]
    expected = {
        "slot": slot["index"],
        "class": slot["class"],
        "port": slot["port"],
        "uid_base": slot["uid_base"],
        "project_quota_id": slot["project_quota_id"],
        "cpuset": session["resources"]["cpu"]["cpuset"],
        "session_sha256": session_sha256(session),
        "start_request_sha256": session["start_request_sha256"],
        "role": session["role"],
        "run_id": session["run_id"],
        "trial_id": session["trial_id"],
        "image_manifest_digest": session["task_image"]["manifest_digest"],
        "trust_domain_id": domain["id"],
    }
    if member_runtime is not None:
        expected["oci_runtime"] = member_runtime["name"]
    for name, value in expected.items():
        _require(entry[name] == value, f"the slot_open's {name} is not the session's")
    start = member["ledger_head_at_start"]
    _require(
        entry["open_seq"] == start["seq"] + 1
        and links[start["seq"]] == start["sha256"],
        "the slot_open does not chain on the session's ledger_head_at_start",
    )
    live = sum(
        1
        for other in slots
        if other["open_seq"] <= start["seq"]
        and (other["close_seq"] is None or other["close_seq"] > start["seq"])
    )
    _require(
        member["cotenants_at_start"] == live,
        "cotenants_at_start is not the number of slots live at ledger_head_at_start",
    )
    a = {"seq": entry["open_seq"], "sha256": links[entry["open_seq"]]}
    _require(
        len(records) > 0
        and records[0]["op"] == "open"
        and _same(_dig(records[0], "data", "boundary", "ledger_head"), a),
        "the open record's ledger head is not its slot_open link",
    )
    stated = next(
        (record["data"] for record in records if record["op"] == "cotenancy"), None
    )
    head = None if stated is None else stated["ledger_head"]
    reaches = head is not None and head["seq"] < len(links)
    if reaches:
        _require(
            links[head["seq"]] == head["sha256"],
            "the cotenancy ledger head is not a link of this ledger",
        )
    sealed = ledger["state"] == "sealed"
    incomplete = []
    if stated is not None and stated["container_stopped"] is True and head is not None:
        _require(
            reaches or not sealed,
            "the sealed member ledger ends before the cotenancy head",
        )
        _require(head["seq"] >= a["seq"], "the cotenancy head is before the open's")
        if not reaches:
            incomplete.append("ledger_short")
        b, source = {"seq": head["seq"], "sha256": head["sha256"]}, "cotenancy"
    elif entry["close_seq"] is not None:
        incomplete.append("stop_not_recorded")
        b = {"seq": entry["close_seq"], "sha256": links[entry["close_seq"]]}
        source = "slot_close"
    else:
        incomplete.append("stop_not_recorded")
        if not sealed:
            incomplete.append("ledger_short")
        b, source = dict(ledger["head"]), "export_head"
    cotenants = []
    for other in sorted(slots, key=lambda item: item["open_seq"]):
        if other["sandbox_id"] == session["sandbox_id"] or other["open_seq"] > b["seq"]:
            continue
        before = (
            other["close_seq"] is not None
            and other["close_seq"] < a["seq"]
            and other["status"] != "teardown_failed"
        )
        cotenant = {
            "sandbox_id": other["sandbox_id"],
            "role": other["role"],
            "run_id": other["run_id"],
            "trial_id": other["trial_id"],
            "image_manifest_digest": other["image_manifest_digest"],
            "session_sha256": other["session_sha256"],
            "slot": other["slot"],
            "class": other["class"],
            "open_seq": other["open_seq"],
            "close_seq": other["close_seq"],
            "status": other["status"],
            "relation": "before" if before else "during",
        }
        if member_runtime is not None:
            # Each co-tenant's runtime from its own signed slot_open (member record v2).
            cotenant["oci_runtime"] = other["oci_runtime"]
        cotenants.append(cotenant)
    answer = {
        "member_id": ledger["member_id"],
        "slot": {
            "index": entry["slot"],
            "open_seq": entry["open_seq"],
            "close_seq": entry["close_seq"],
            "status": entry["status"],
        },
        "a": a,
        "b": b,
        "b_source": source,
        "stop_recorded": source == "cotenancy",
        "complete": not incomplete,
        "incomplete": incomplete,
        "cotenants_at_start": live,
        "cotenants": cotenants,
    }
    if member_runtime is not None:
        answer["oci_runtime"] = dict(member_runtime)
    return answer


TRUST_DOMAIN_DOCUMENT_KEYS = (
    "created_at",
    "id",
    "kind",
    "name",
    "run_id",
    "schema",
    "tee_type",
    "trial_id",
    "uuid",
)
_TRUST_DOMAIN_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def check_trust_domain_document(
    document: Any, member_session: Mapping[str, Any] | None
) -> Mapping[str, Any]:
    """The bundle's ``trust_domain.json``, service-asserted except its id: the closed
    ``chutes.sandbox-trust-domain.v1`` document, with ``uuid`` and ``name`` for ``direct`` (null
    otherwise) and ``run_id`` (and ``trial_id``) for ``run`` (and ``trial``); its ``id`` is
    recomputed (``trust_domain_id``) from the uuid, or the run and trial. With a member session,
    the document's id and kind are the session's ``trust_domain`` and its TEE the session's.
    Raises SessionError; returns the document."""
    return _v3_typed(
        "trust-domain document", _trust_domain_document_ok, document, member_session
    )


def _trust_domain_document_ok(
    document: Any, member_session: Mapping[str, Any] | None
) -> Mapping[str, Any]:
    where = "trust_domain"
    _keys(document, TRUST_DOMAIN_DOCUMENT_KEYS, where)
    _require(document["schema"] == TRUST_DOMAIN_SCHEMA_V1, f"{where}.schema")
    kind = document["kind"]
    _require(
        isinstance(kind, str) and kind in TRUST_DOMAIN_KINDS,
        f"{where}.kind is direct, run or trial",
    )
    _require(document["tee_type"] in TEE_TYPES_V3, f"{where}.tee_type")
    _require(
        isinstance(document["created_at"], str)
        and _WALL_TIME.fullmatch(document["created_at"]) is not None,
        f"{where}.created_at",
    )
    _hex(document["id"], f"{where}.id")
    if kind == "direct":
        _require(is_uuid4(document["uuid"]), f"{where}.uuid is a lowercase uuid4")
        _require(
            isinstance(document["name"], str)
            and _TRUST_DOMAIN_NAME.fullmatch(document["name"]) is not None,
            f"{where}.name",
        )
        _require(
            document["run_id"] is None and document["trial_id"] is None,
            f"{where}: a direct domain names no run or trial",
        )
        parts: tuple = (document["uuid"],)
    else:
        _require(
            document["uuid"] is None and document["name"] is None,
            f"{where}: a run or trial domain has no uuid or name",
        )
        for name in ("run_id", "trial_id"):
            value = document[name]
            if name == "trial_id" and kind == "run":
                _require(value is None, f"{where}.trial_id is null for a run domain")
                continue
            _require(
                isinstance(value, str) and 1 <= len(value) <= 128,
                f"{where}.{name} names the {name[:-3]}",
            )
        parts = (
            (document["run_id"],)
            if kind == "run"
            else (document["run_id"], document["trial_id"])
        )
    _require(
        document["id"] == trust_domain_id(kind, *parts),
        f"{where}.id is recomputed from its uuid, or its run and trial",
    )
    if member_session is not None:
        _require(
            _same(
                _dig(member_session, "trust_domain"),
                {"id": document["id"], "kind": kind},
            ),
            f"{where}.id and kind are the member session's trust domain",
        )
        _require(
            _dig(member_session, "tee_type") == document["tee_type"],
            f"{where}.tee_type is the member session's",
        )
    return document


# --- run spec v3's boundary -------------------------------------------------------------

RUN_BOUNDARY_SCOPES = ("trial", "run")
RUN_BOUNDARY_SHARED_KEYS = ("agent_grader_opt_in", "mode", "scope", "slot_class")
ORACLE_AGENT = "oracle"
RUN_BOUNDARY_REFUSALS = (
    "boundary_malformed",
    "run_scope_needs_oracle",
    "nothing_to_share",
    "agent_grader_needs_opt_in",
)


def run_boundary_refusal(boundary: Any, *, agent: Any, grading_mode: Any) -> str | None:
    """None when a run spec v3 ``boundary`` is ``{"mode": "isolated"}``, or ``{"mode":
    "shared_vm", "scope": "trial" | "run", "slot_class": <class>, "agent_grader_opt_in": <bool>}``
    passing the three boundary rules for the spec's ``agent`` and ``set.grading_mode``; else the
    reason, in this order: ``boundary_malformed`` (neither closed form), ``run_scope_needs_oracle``
    (run scope for an agent other than ``oracle``), ``nothing_to_share`` (grading mode
    ``shared``; shared wave 5: also ``separate_verifier`` and ``qa_runner``, so a shared VM stays
    patch transfer's) or ``agent_grader_needs_opt_in`` (an agent other than ``oracle``
    without ``agent_grader_opt_in`` true)."""
    if _same(boundary, {"mode": "isolated"}):
        return None
    if not (
        isinstance(boundary, Mapping)
        and set(boundary) == set(RUN_BOUNDARY_SHARED_KEYS)
        and boundary["mode"] == "shared_vm"
        and boundary["scope"] in RUN_BOUNDARY_SCOPES
        and boundary["slot_class"] in SLOT_CLASSES
        and type(boundary["agent_grader_opt_in"]) is bool
    ):
        return "boundary_malformed"
    oracle = agent == ORACLE_AGENT
    if boundary["scope"] == "run" and not oracle:
        return "run_scope_needs_oracle"
    if grading_mode in ("shared", SEPARATE_VERIFIER, QA_RUNNER):
        return "nothing_to_share"
    if not oracle and boundary["agent_grader_opt_in"] is not True:
        return "agent_grader_needs_opt_in"
    return None


# --- shared content functions -------------------------------

# SL-02's code table (the API's ``api/sandbox/contract/error-codes.json``, plus the hosted-run
# rows, ``rate_limited``, ``tee_not_offered`` and ``catalog_unsigned``, shared-VM
# mode's six boundary and trust-domain codes, ``model_attestation_unavailable``, the API's refusal
# of a Chutes TEE model run's create while the stack signs run spec v2, the OpenShell variant's
# seven codes, shared wave 3's ``runtime_not_offered``, and shared wave 4's ``transcript_full`` and
# the five batch codes): code -> HTTP status. ``classify_answer`` checks an envelope against it.
SL02_CODES = {
    "invalid_request": 400,
    "runtime_not_offered": 400,
    "openshell_policy_invalid": 400,
    "openshell_outside_fence": 400,
    "variant_isolated_only": 400,
    "variant_not_offered": 400,
    "credential_release_refused": 400,
    "image_not_allowed": 400,
    "image_build_required": 400,
    "egress_policy_invalid": 400,
    "task_not_listed": 400,
    "tee_not_offered": 400,
    "boundary_not_offered": 400,
    "boundary_refused": 400,
    "unauthorized": 401,
    "forbidden": 403,
    "run_owned_sandbox": 403,
    "sandbox_not_found": 404,
    "run_not_found": 404,
    "trial_not_found": 404,
    "trust_domain_not_found": 404,
    "file_not_found": 404,
    "process_not_found": 404,
    "output_not_found": 404,
    "not_found": 404,
    # The batch routes (the password caller only; never an answer the runner reads).
    "batch_not_found": 404,
    "method_not_allowed": 405,
    "sandbox_not_running": 409,
    "idempotency_key_reused": 409,
    "exec_id_reused": 409,
    "egress_transition_refused": 409,
    "egress_revision_conflict": 409,
    "runner_busy": 409,
    "retry_not_allowed": 409,
    "trust_domain_closed": 409,
    "trust_domain_exists": 409,
    "openshell_revision_conflict": 409,
    # Shared wave 4: sandboxd's refusal, before any record, of an operation the sandbox's
    # transcript has no room for (its records budget at its line). Not retryable: the room is
    # never freed.
    "transcript_full": 409,
    # The batch routes (the password caller only; never an answer the runner reads).
    "catalog_changed": 409,
    "confirmation_required": 409,
    "account_limit": 409,
    "batch_conflict": 409,
    "payload_too_large": 413,
    "sandbox_quota_exceeded": 429,
    "too_many_operations": 429,
    "rate_limited": 429,
    "trust_domain_full": 429,
    "internal_error": 500,
    "bundle_secret_hit": 500,
    "transcript_unavailable": 502,
    "image_pull_failed": 502,
    "attestation_failed": 502,
    "start_timeout": 502,
    "sandbox_start_failed": 502,
    "capacity_unavailable": 503,
    "runner_unavailable": 503,
    "model_provider_unavailable": 503,
    "model_budget_unavailable": 503,
    "catalog_unsigned": 503,
    "model_attestation_unavailable": 503,
    "openshell_unavailable": 503,
}
# sandboxd codes onto SL-02: one to one except request_id_reused, and role_refused.
SL02_FROM_TD = {
    "invalid_request": "invalid_request",
    "sandbox_not_running": "sandbox_not_running",
    "exec_id_reused": "exec_id_reused",
    "request_id_reused": "idempotency_key_reused",
    "egress_transition_refused": "egress_transition_refused",
    "egress_revision_conflict": "egress_revision_conflict",
    "file_not_found": "file_not_found",
    "process_not_found": "process_not_found",
    "output_not_found": "output_not_found",
    "payload_too_large": "payload_too_large",
    "too_many_operations": "too_many_operations",
    "transcript_unavailable": "transcript_unavailable",
    "transcript_full": "transcript_full",
    "role_refused": "forbidden",
}
# A create or delete answered 5xx with one of these codes left no resource.
NO_RESOURCE_5XX = ("capacity_unavailable",)
ENVELOPE_KEYS = ("error_code", "message", "retryable", "request_id")
OPERATION_DETAIL_KEYS = ("disposition", "records", "td_status", "td_error_code")
RECORDS_KEYS = ("accept_seq", "outcome_seq")
MAX_ANSWER_BYTES = 65536
ANSWER_KEYS = ("status", "http_status", "error", "td", "records", "raw")


def normalise_path(path: Any) -> str:
    """sandboxd's path form for a file, stat or tar operation (an absolute path, normalised)."""
    _require(
        isinstance(path, str)
        and path.startswith("/")
        and "\0" not in path
        and len(path) <= 4096,
        "path is an absolute path",
    )
    normalised = posixpath.normpath(path)
    if normalised.startswith("//"):
        normalised = "/" + normalised.lstrip("/")
    return normalised


def accept_data(op: str, request: Mapping[str, Any]) -> dict:
    """The SL-09 accept data a sandbox TD records for ``request`` as the API forwards it (exec and
    processes: ``env`` as names and digest, never values; file, stat and tar paths normalised;
    ``file_put``'s mode an integer, 0o644 when absent; an advance names its ``from`` phase).
    """
    if op == "exec":
        return exec_accept_data(request)
    if op == "process_start":
        env = request.get("env") or {}
        return {
            "argv": list(request["argv"]),
            "cwd": request.get("cwd"),
            "user": request.get("user"),
            "env_names": sorted(env),
            "env_sha256": env_sha256(env),
            "log_path": request.get("log_path"),
        }
    if op == "process_stop":
        return {"process_id": request["process_id"]}
    if op == "file_put":
        return {
            "path": normalise_path(request["path"]),
            "mode": request.get("mode", 0o644),
        }
    if op in ("file_get", "stat", "tar_put"):
        return {"path": normalise_path(request["path"])}
    if op == "tar_get":
        return {
            "path": normalise_path(request["path"]),
            "exclude": list(request.get("exclude") or []),
        }
    if op == "egress_advance":
        return {
            "from": request["from"],
            "to": request["to"],
            "if_revision": request["if_revision"],
        }
    if op == "close":
        return {"reason": request["reason"]}
    raise SessionError(f"accept_data: {op!r} is not an SL-08 operation")


def params_view(op: str, data: Mapping[str, Any]) -> dict:
    """A runner accept's ``params``: the accept data with ``argv`` and ``exclude`` in digest form.
   J2 compares ``params_view(td_accept.op, td_accept.data)`` with it."""
    view = dict(data)
    if op in ("exec", "process_start"):
        view["argv"] = argv_view(data["argv"])
    if op == "tar_get":
        view["exclude"] = exclude_view(data["exclude"])
    return view


def create_view(body: Mapping[str, Any]) -> dict:
    """A run-owned create's recorded params: the image reference (``build_ref`` as a build record
    sha256, or ``image``), the run binding, ``lifetime_seconds`` (the API's default 7200), the
    process form and the plan digest; never env values or the plan itself."""
    _require(isinstance(body, Mapping), "create body is an object")
    build_ref = body.get("build_ref")
    if build_ref is not None:
        _require(
            isinstance(build_ref, str) and _HEX64.fullmatch(build_ref) is not None,
            "create.build_ref is a build record sha256",
        )
        image: dict = {"build_ref": build_ref}
    else:
        _require(isinstance(body.get("image"), str), "create.image")
        image = {"image": body["image"]}
    run = _keys(body.get("run"), RUN_BINDING_KEYS, "create.run")
    _require(isinstance(body.get("egress"), Mapping), "create.egress is a plan")
    return {
        "image": image,
        "run": {name: run[name] for name in RUN_BINDING_KEYS},
        "lifetime_seconds": body.get("lifetime_seconds", 7200),
        "process": process_summary(
            body.get("user"), body.get("workdir"), body.get("env") or {}
        ),
        "plan_sha256": canonical_sha256(body["egress"]),
    }


def outcome_view(op: str, data: Mapping[str, Any]) -> dict:
    """The fields of a completed outcome a caller relies on, in TD outcome form; the runner
    builds the same view from the bytes it consumed. ``delete`` is ``{"op": "delete"}``.
   """
    if op == "delete":
        return {"op": "delete"}
    if op == "create":
        return {"op": "create", "sandbox_id": data["sandbox_id"]}

    def pick(*names: str) -> dict:
        return {"op": op, **{name: data[name] for name in names}}

    if op == "exec":
        view = pick("exit_code", "signal", "timed_out", "output_limit_exceeded")
        for stream in ("stdout", "stderr"):
            view[stream] = {name: data[stream][name] for name in STREAM_KEYS}
        return view
    if op == "process_start":
        return pick("process_id")
    if op == "process_stop":
        return pick("process_id", "killed")
    if op in ("file_put", "file_get"):
        return pick("path", "size", "sha256")
    if op == "stat":
        return pick("path", "exists", "is_file", "is_dir", "size", "mode")
    if op == "tar_put":
        return pick("path", "archive", "member_manifest_sha256", "members")
    if op == "tar_get":
        return pick("path", "archive")
    if op == "egress_advance":
        return {
            "op": op,
            "phase": data["to"],
            "revision": data["revision"],
            "candidate_started": data["candidate_started_after"],
            "cut_connections": data["cut_connections"],
        }
    raise SessionError(f"outcome_view: {op!r}")


def outcome_digest(op: str, data: Mapping[str, Any]) -> str:
    """A completed runner outcome's ``result_sha256``: the digest of ``outcome_view``."""
    return canonical_sha256(outcome_view(op, data))


def close_kind_view(close_records: Iterable[Mapping[str, Any]]) -> dict | None:
    """``{close_kind, reason}`` of a sandbox's close accept: ``self`` for a TD-originated close
    (``self:<id>``), else its caller kind (``runner`` or ``service``); None before any close.
    """
    for record in close_records:
        if record.get("op") == "close" and record.get("stage") == "accept":
            request_id = record.get("request_id")
            if isinstance(request_id, str) and request_id.startswith("self:"):
                kind = "self"
            else:
                kind = record.get("caller_kind")
            return {"close_kind": kind, "reason": record["data"].get("reason")}
    return None


def _answer(status: str, http_status: Any, **fields: Any) -> dict:
    answer = {name: None for name in ANSWER_KEYS}
    answer.update(status=status, http_status=http_status, **fields)
    return answer


def _seq_ok(value: Any) -> bool:
    return value is None or (type(value) is int and value >= 0)


def _parse_answer(body: Any) -> Any:
    if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_ANSWER_BYTES:
        return None
    try:
        return json.loads(
            bytes(body).decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_constant,
        )
    except ValueError:
        return None


def _envelope(op: str, http_status: int, body: Any) -> tuple | None:
    """``(error_code, operation)`` of a grammatical SL-02 envelope, else None (malformed)."""
    value = _parse_answer(body)
    if not isinstance(value, dict):
        return None
    if not set(ENVELOPE_KEYS) <= set(value) <= set(ENVELOPE_KEYS) | {"details"}:
        return None
    code = value["error_code"]
    if not isinstance(code, str) or SL02_CODES.get(code) != http_status:
        return None
    if not (
        isinstance(value["message"], str)
        and isinstance(value["retryable"], bool)
        and isinstance(value["request_id"], str)
    ):
        return None
    details = value.get("details")
    if details is not None and not isinstance(details, dict):
        return None
    if op in ("create", "delete"):
        return code, None
    operation = (details or {}).get("operation")
    if not isinstance(operation, dict) or set(operation) != set(OPERATION_DETAIL_KEYS):
        return None
    if operation["disposition"] not in DISPOSITIONS:
        return None
    records = operation["records"]
    if records is not None and not (
        isinstance(records, dict)
        and set(records) == set(RECORDS_KEYS)
        and all(_seq_ok(records[name]) for name in RECORDS_KEYS)
    ):
        return None
    statuses = EXEC_STATUSES if op == "exec" else OUTCOME_STATUSES
    if operation["td_status"] is not None and operation["td_status"] not in statuses:
        return None
    if (
        operation["td_error_code"] is not None
        and operation["td_error_code"] not in OUTCOME_ERROR_CODES
    ):
        return None
    return code, operation


def _success_records(body: Any) -> dict | None:
    value = _parse_answer(body)
    records = value.get("records") if isinstance(value, dict) else None
    if (
        isinstance(records, dict)
        and set(records) <= set(RECORDS_KEYS)
        and type(records.get("accept_seq")) is int
        and all(_seq_ok(records.get(name)) for name in RECORDS_KEYS)
    ):
        return {name: records.get(name) for name in RECORDS_KEYS}
    return None


def _classify(op: str, http_status: Any, body: Any) -> dict:
    if http_status is None:
        return _answer("outcome_unknown", None)  # a lost reply
    _require(
        type(http_status) is int and 100 <= http_status <= 599,
        "http_status is an HTTP status or None",
    )
    if 200 <= http_status <= 299:
        records = _success_records(body) if op in RUNNER_SL08_OPS else None
        return _answer("completed", http_status, records=records)
    envelope = _envelope(op, http_status, body)
    if envelope is None:
        raw = bytes(body) if isinstance(body, (bytes, bytearray)) else b""
        return _answer(
            "outcome_unknown",
            http_status,
            raw={"sha256": sha256_hex(raw), "bytes": len(raw)},
        )
    code, operation = envelope
    if op in ("create", "delete"):
        error = {"code": code, "disposition": None}
        if http_status < 500 or code in NO_RESOURCE_5XX:
            return _answer("refused", http_status, error=error)
        return _answer("outcome_unknown", http_status, error=error)
    disposition, records = operation["disposition"], operation["records"]
    td_status, td_error = operation["td_status"], operation["td_error_code"]
    error = {"code": code, "disposition": disposition}
    td = None
    if td_status is not None or td_error is not None:
        td = {"status": td_status, "error_code": td_error}
    if disposition in ("not_forwarded", "td_unrecorded"):
        if records is None and td is None:
            return _answer("refused", http_status, error=error)
    elif disposition == "td_failed":
        if (
            records is not None
            and records["accept_seq"] is not None
            and records["outcome_seq"] is not None
            and td_status == "failed"
            and td_error is not None
        ):
            return _answer("failed", http_status, error=error, td=td, records=records)
    elif disposition == "td_unknown":
        if (
            records is not None
            and records["accept_seq"] is not None
            and (td_status is None) == (records["outcome_seq"] is None)
        ):
            return _answer(
                "outcome_unknown", http_status, error=error, td=td, records=records
            )
    elif records is None and td is None:  # unverified
        return _answer("outcome_unknown", http_status, error=error)
    # An envelope that contradicts its disposition: recorded as received, status unknown.
    return _answer("outcome_unknown", http_status, error=error, td=td, records=records)


def classify_answer(
    op: str, http_status: Any, body: Any, *, after_unknown: bool = False
) -> dict:
    """The runner outcome fields ``{status, http_status, error, td, records, raw}`` for the API's
    final answer to a runner-level call.

    ``http_status`` None is a lost reply. Grammar first: an error body is an SL-02 envelope at most
    64 KiB whose code is in ``SL02_CODES`` with that HTTP status, and for an SL-08 operation
    ``details.operation`` names one of the five dispositions, SL-08 statuses and error codes and
    integer seqs; anything else is malformed: ``outcome_unknown`` with ``raw`` only. A grammatical
    envelope is recorded as received and classified by its disposition; one that contradicts its
    disposition is ``outcome_unknown``. ``create`` and ``delete``: 2xx ``completed``; an envelope
    4xx, or a 5xx with a no-resource code, ``refused``; any other 5xx ``outcome_unknown``.
    ``after_unknown`` (the client's sticky flag): for a ``create`` an earlier HTTP attempt of the
    call may have allocated a TD that no chain can show, so a refusal cannot prove that nothing
    happened and is ``outcome_unknown``. Every other op (SL-08 operations and ``delete``) follows
    its final answer as classified above: J2 checks a refusal against the sandbox's own chain
    (the dispositions' precedence)."""
    _require(op in RUNNER_CALL_OPS, "classify_answer: a runner call op")
    answer = _classify(op, http_status, body)
    if after_unknown and op == "create" and answer["status"] == "refused":
        answer["status"] = "outcome_unknown"
    return answer


# --- per-trial helpers over a verified runner chain (J7, J8) --------------------


def _runner_events(records: Iterable[Mapping[str, Any]], kind: str) -> list:
    return [
        record
        for record in records
        if record.get("observer") == "runner"
        and record.get("op") == kind
        and isinstance(record.get("data"), Mapping)
    ]


def _deadline_cut(record: Mapping[str, Any]) -> bool:
    data = record["data"]
    codes = data.get("detail_codes")
    return (
        data.get("class") == "platform_fault"
        and isinstance(codes, list)
        and "run_deadline" in codes
    )


def established_cut(runner_records: Sequence[Mapping[str, Any]], trial_id: str) -> bool:
    """Whether ``trial_id`` was cut by the run deadline, from the verified runner chain.
    (a) Claim path: the trial's own ``trial_result`` is ``platform_fault`` with ``run_deadline``
    in ``detail_codes``, follows the ``run_deadline`` record and the trial is in its
    ``in_flight``. (b) API path: the trial is in ``in_flight`` and the chain holds no
    ``trial_result`` for it, or only one, a cut one. A signed non-cut result is never
    overwritten: any non-cut ``trial_result`` of the trial, whatever follows it, and any second
    terminal result (a J1 failure) make it false. The one predicate for crosscheck (J8 (h)),
    finalization, the late path and SL-20's ``deadline_cut``."""
    deadline_seq = None
    in_flight: list = []
    results = []
    for record in runner_records:
        if record.get("observer") != "runner" or not isinstance(
            record.get("data"), Mapping
        ):
            continue
        if record.get("op") == "run_deadline" and deadline_seq is None:
            deadline_seq = record.get("seq")
            in_flight = record["data"].get("in_flight") or []
        elif (
            record.get("op") == "trial_result"
            and record["data"].get("trial_id") == trial_id
        ):
            results.append(record)
    if deadline_seq is None or trial_id not in in_flight or len(results) > 1:
        return False
    return all(_deadline_cut(r) for r in results)


# SL-06 rule 3a: the gate's resent refusals (a failed wire attempt followed by the next attempt of
# the same logical call latches nothing). 529, Chutes' "overloaded", is resent like 429 and 503.
AGENT_TIMEOUT_RESENT_STATUSES = (429, 502, 503, 504, 529)
# The instance failures the encrypted path resends at once to another attested instance: every 5xx
# but the resent 502, 503, 504 and 529, the runner gate's ``INSTANCE_FAILURE_STATUSES``. Such an
# answer followed by the next wire attempt of its logical call counts for rule 3a as a resent
# refusal does. A 5xx the gate latched on has no next wire attempt, so it still gives None.
AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES = frozenset(range(500, 600)) - frozenset(
    AGENT_TIMEOUT_RESENT_STATUSES
)
# Shared wave 5 (rule 3a, as ``one_rerun_v2`` reads it): a chat attempt whose request could not be
# sent (``outcome_unknown`` with this ``error_code``, the runner gate's ``REQUEST_NOT_SENT``)
# followed by the next wire attempt of its logical call counts as a resent one too
# (``batch_rules.agent_timeout_cut(not_sent=True)``).
AGENT_TIMEOUT_NOT_SENT = "request_not_sent"
AGENT_TIMEOUT_MESSAGE = (
    "Harbor's agent timeout ended the agent phase (egress_advance agent -> grading, runner seq "
    "{seq}) with model call {calls} in flight; the verifier's reward decides the trial"
)


def agent_timeout_cut(
    records: Sequence[Mapping[str, Any]],
    trial_id: str,
    agent_sandbox_id: str | None,
    runner_sandbox_id: str | None,
) -> dict | None:
    """SL-06 rule 3a: the API ``agent_timeout`` detail when the verified runner records
    show that Harbor's agent timeout cut the trial's agent phase with a model call in flight,
    and that the cut explains the gate's latch; else None. The API's rule, shared so the offline
    verifier re-derives an ``agent_timeout`` upgrade from the same records.

    The cut is the runner's first ``egress_advance`` accept from ``agent`` to ``grading`` on the
    trial's agent sandbox (Harbor's restoration after the agent phase, which seals the gate before
    it is awaited). It holds when the trial has no ``trial_latch`` record, at least one chat call
    whose accept precedes the cut and whose ``outcome_unknown`` outcome follows it, and every other
    chat call of the trial ``completed`` or was resent: a ``failed`` refusal (429, 502, 503, 504 or
    529, ``AGENT_TIMEOUT_RESENT_STATUSES``) or instance failure (any other 5xx,
    ``AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES``) followed by the next wire attempt of its logical
    call, or (shared wave 5) an attempt whose request could not be sent (``outcome_unknown``
    with ``error_code`` ``AGENT_TIMEOUT_NOT_SENT``) followed by the next wire attempt of its
    logical call. Any other latch (a provider error or instance failure that was not resent, a
    call without an outcome, an ``outcome_unknown`` before the cut such as the call deadline, a
    withheld or unstored response, the budget) gives None, and the claim keeps its class.
    """
    if agent_sandbox_id is None or runner_sandbox_id is None:
        return None
    advance = None
    accepts: dict[Any, Mapping[str, Any]] = {}
    outcomes: dict[Any, Mapping[str, Any]] = {}
    attempts: set[tuple] = set()
    for record in records:
        op, stage, data = (
            record.get("op"),
            record.get("stage"),
            record.get("data") or {},
        )
        if op == "trial_latch" and data.get("trial_id") == trial_id:
            return None
        if record.get("observer") == "runner" and data.get("trial_id") == trial_id:
            if op == "sandbox_call" and stage == "accept" and advance is None:
                params = data.get("params") or {}
                if (
                    data.get("op") == "egress_advance"
                    and data.get("sandbox_id") == agent_sandbox_id
                    and (params.get("from"), params.get("to")) == ("agent", "grading")
                ):
                    advance = record
            elif (
                op == "model_call"
                and stage == "accept"
                and data.get("purpose") == "chat"
            ):
                accepts[data.get("call_id")] = record
                attempts.add((data.get("logical_call_id"), data.get("wire_attempt")))
        if op == "model_call" and stage == "outcome" and data.get("call_id") in accepts:
            outcomes.setdefault(data["call_id"], record)
    if advance is None:
        return None
    cut = []
    for call_id, accept in sorted(accepts.items(), key=lambda item: item[1]["seq"]):
        outcome = outcomes.get(call_id)
        if outcome is None:
            return None
        status, data = outcome["data"].get("status"), accept["data"]
        if status == "completed":
            continue
        following = (
            data.get("logical_call_id"),
            (data.get("wire_attempt") or 0) + 1,
        ) in attempts
        if (
            status == "outcome_unknown"
            and outcome["data"].get("error_code") == AGENT_TIMEOUT_NOT_SENT
            and following
        ):
            continue  # shared wave 5: not sent, then sent again
        if (
            status == "outcome_unknown"
            and accept["seq"] < advance["seq"] < outcome["seq"]
        ):
            cut.append(data.get("logical_call_id"))
            continue
        http_status = outcome["data"].get("http_status")
        if (
            status == "failed"
            and (
                http_status in AGENT_TIMEOUT_RESENT_STATUSES
                or (
                    type(http_status) is int
                    and http_status in AGENT_TIMEOUT_INSTANCE_FAILURE_STATUSES
                )
            )
            and following
        ):
            continue
        return None
    if not cut:
        return None
    message = AGENT_TIMEOUT_MESSAGE.format(
        seq=advance["seq"], calls=", ".join(map(str, cut))
    )
    return {
        "source": "api",
        "code": "agent_timeout",
        "sandbox_id": runner_sandbox_id,
        "seq": advance["seq"],
        "message": message[:1024],
    }


def _call_outcomes(records: Iterable[Mapping[str, Any]], kind: str) -> dict:
    """call_id -> the outcome of a runner call (the runner's own, or a settlement)."""
    outcomes: dict = {}
    for record in records:
        if record.get("op") == kind and record.get("stage") == "outcome":
            data = record.get("data")
            if isinstance(data, Mapping):
                outcomes.setdefault(data.get("call_id"), record)
    return outcomes


def _model_calls(records: Sequence[Mapping[str, Any]], trial_id: Any) -> list:
    """``[(accept, outcome | None)]`` of the runner's ``model_call``s naming ``trial_id``."""
    outcomes = _call_outcomes(records, "model_call")
    return [
        (record, outcomes.get(record["data"].get("call_id")))
        for record in records
        if record.get("observer") == "runner"
        and record.get("op") == "model_call"
        and record.get("stage") == "accept"
        and record["data"].get("trial_id") == trial_id
    ]


def model_calls_aggregate(
    runner_records: Sequence[Mapping[str, Any]], trial_id: str
) -> dict:
    """SL-05's ``model_calls`` for a trial, derived from its ``chat`` records (J7): one call per
    ``logical_call_id``; a call failed when no wire attempt of it completed; tokens from the
    completed attempts' ``usage``. Provider and model from ``run_open`` (``"none"`` and ``""``
    for an oracle run)."""
    provider, model = "none", ""
    for record in _runner_events(runner_records, "run_open")[:1]:
        provider = record["data"].get("provider") or "none"
        model = record["data"].get("model") or ""
    logical: dict = {}
    for accept, outcome in _model_calls(runner_records, trial_id):
        if accept["data"].get("purpose") != "chat":
            continue
        entry = logical.setdefault(accept["data"].get("logical_call_id"), [])
        if outcome is not None and outcome["data"].get("status") == "completed":
            entry.append(outcome["data"].get("usage") or {})
    return {
        "provider": provider,
        "model": model,
        "calls": len(logical),
        "failed_calls": sum(1 for usages in logical.values() if not usages),
        "prompt_tokens": sum(
            u.get("prompt_tokens") or 0 for usages in logical.values() for u in usages
        ),
        "completion_tokens": sum(
            u.get("completion_tokens") or 0
            for usages in logical.values()
            for u in usages
        ),
    }


# A refusal before processing whose stored response settles to 0 tokens: 429, 503 and
# Chutes' 529 "overloaded".
KNOWN_REFUSAL_STATUSES = (429, 503, 529)


def _attempt_tokens(
    accept: Mapping[str, Any],
    outcome: Mapping[str, Any] | None,
    stored: Mapping[str, Any],
) -> int:
    """The tokens the settlement table charges one ``chat`` wire attempt."""
    reserved = accept["reserved"]["tokens"]
    data = outcome.get("data") if outcome is not None else None
    if not isinstance(data, Mapping):
        return reserved  # no outcome
    status = data.get("status")
    if status == "completed":
        usage = data.get("usage")
        total = usage.get("total_tokens") if isinstance(usage, Mapping) else None
        return total if type(total) is int and total >= 0 else reserved
    digest = data.get("response_sha256")
    if (
        status == "failed"
        and data.get("http_status") in KNOWN_REFUSAL_STATUSES
        and data.get("response_received") is True
        and data.get("withheld") is None
        and digest is not None
        and stored.get(digest) == data.get("response_bytes")
    ):
        return 0  # a known refusal whose response is retained
    return (
        reserved  # any other failed, and outcome_unknown (settled by sandboxd included)
    )


def model_call_charges(
    runner_records: Sequence[Mapping[str, Any]],
    trial_id: Any = None,
    *,
    stored: Mapping[str, Any],
) -> dict:
    """The settlement over a verified terminal chain whose call inventory is proven
    complete (J1 and J6(b) over the whole chain; without one the caller keeps the full grant
    charged, and the caller caps the charge at the grant). Every ``chat`` wire attempt, and
    (shared wave 5) every ``judge`` wire attempt to a Chutes judge (accept ``provider``
    ``chutes``: the program key's; an OpenRouter judge is on the user's own key), ``trial_id``
    None: every one, is charged one request and these tokens; ``models`` lookups are charged
    nothing:

    - ``completed`` with ``usage.total_tokens`` an integer >= 0: that value;
    - ``completed`` with ``usage`` null, absent or unusable: ``reserved.tokens``;
    - ``failed`` with HTTP 429, 503 or 529 (``KNOWN_REFUSAL_STATUSES``) and its response
      stored (received, not withheld, and its blob in ``stored`` with its size): 0;
    - any other ``failed``: ``reserved.tokens``;
    - ``outcome_unknown`` (accepts settled by sandboxd at close included) or no outcome:
      ``reserved.tokens``.

    ``stored`` ``{sha256: bytes}``: the verified availability of the run's body blobs.
    """
    outcomes = _call_outcomes(runner_records, "model_call")
    requests = tokens = 0
    for record in runner_records:
        data = record.get("data")
        if not (
            record.get("observer") == "runner"
            and record.get("op") == "model_call"
            and record.get("stage") == "accept"
            and isinstance(data, Mapping)
            and (
                data.get("purpose") == "chat"
                or (
                    data.get("purpose") == JUDGE_PURPOSE
                    and data.get("provider") == "chutes"
                )
            )
        ):
            continue
        if trial_id is not None and data.get("trial_id") != trial_id:
            continue
        requests += 1
        tokens += _attempt_tokens(data, outcomes.get(data.get("call_id")), stored)
    return {"requests": requests, "tokens": tokens}


def parse_context_length(body: bytes, model: str) -> int | None:
    """The model's ``context_length`` from a provider's ``GET /v1/models`` response body
    (``data[].context_length`` for the entry whose ``id`` is the model), else None."""
    value = _parse_answer(body) if len(body) <= MAX_ANSWER_BYTES else None
    if value is None:
        try:
            value = json.loads(bytes(body).decode("utf-8"))
        except ValueError:
            return None
    if not isinstance(value, dict) or not isinstance(value.get("data"), list):
        return None
    for entry in value["data"]:
        if isinstance(entry, dict) and entry.get("id") == model:
            window = entry.get("context_length")
            if type(window) is int and window >= 1:
                return window
            return None
    return None


# --- shared wave 6: in-run re-runs -------------------------------------------------------------
#
# Run spec v5's optional ``trial_rerun_rule`` (``TRIAL_RERUN_RULES``): the runner re-runs a task's
# trial inside its run when the trial is not scored for a provider or platform cause, at most
# ``TRIAL_PROVIDER_RERUNS`` times, and once (``TRIAL_LATENCY_RERUNS``) when a graded trial's agent
# phase ran out while the provider held a model call. The classes are the batch rule
# ``provider_rerun_v3``'s (chutes-sandboxes ``batch_rules.py``, the same forms and bounds), read
# from the runner's signed trial result (its claim) and the run's verified runner records, so J10
# re-derives every re-run the runner opened. Every attempt is a trial of its own in the record.
# A spec without the key keeps the rule before it: one attempt 2 after a platform fault that
# reached no model (J10's first form).
TRIAL_RERUN_RULE = "in_run_provider_v1"
TRIAL_RERUN_RULES = (TRIAL_RERUN_RULE,)
TRIAL_PROVIDER_RERUNS = 3
TRIAL_LATENCY_RERUNS = 1
MAX_TRIAL_ATTEMPT = 1 + TRIAL_PROVIDER_RERUNS + TRIAL_LATENCY_RERUNS
TRIAL_ATTEMPTS = tuple(range(1, MAX_TRIAL_ATTEMPT + 1))
# The runner's wait before a task's 1st, 2nd and 3rd provider re-run (not verified); a latency
# re-run starts at once.
TRIAL_RERUN_BACKOFF_SECONDS = (60, 300, 900)
TRIAL_RERUN_PROVIDER = "provider"
TRIAL_RERUN_LATENCY = "provider_latency"
TRIAL_RERUN_KINDS = (TRIAL_RERUN_PROVIDER, TRIAL_RERUN_LATENCY)
TRIAL_RERUN_BUDGETS = {
    TRIAL_RERUN_PROVIDER: TRIAL_PROVIDER_RERUNS,
    TRIAL_RERUN_LATENCY: TRIAL_LATENCY_RERUNS,
}
TRIAL_NOT_SCORED_CAUSES = (
    "model_unavailable",
    "provider_overloaded",
    "provider_error",
    "billing",
    "attestation_failed",
    "platform_fault",
)
TRIAL_PROVIDER_CAUSES = TRIAL_NOT_SCORED_CAUSES[:3]
# A call in flight this long when the agent's time ran out, or the retry waits of the trial's
# calls at least this share (parts per million) of the agent phase: provider latency.
TRIAL_LATENCY_IN_FLIGHT_SECONDS = 300
TRIAL_LATENCY_HOLD_SHARE_PPM = 100_000
# The runner's message for a trial its run's attempt deadline ended, and the codes of a runner loss.
TRIAL_ATTEMPT_DEADLINE = "attempt_deadline"
_TRIAL_LOSS_CODES = ("runner_lost", "runner_restarted")
_TRIAL_LOSS_SOURCES = ("api", "runner_chain")
# The runner gate's latch forms (``batch_rules`` names each): <N> wire attempts, <S> a 5xx other
# than 502, 503, 504 and 529.
_TRIAL_N = r"[1-9][0-9]*"
_TRIAL_S = r"(?:50[015-9]|51[0-9]|52[0-8]|5[3-9][0-9])"
_TRIAL_NOT_SENT = "the request could not be sent"
_TRIAL_LATCHED = "the model gate latched: "
_TRIAL_LATCH_WORDS = "the model gate latched"
_TRIAL_ATTESTATION_FAILED = _TRIAL_LATCHED + "model_attestation_failed"
_TRIAL_PLATFORM_NOTE = re.compile(
    _TRIAL_LATCHED
    + r"model_attestation_unavailable; "
    + r"(?:an attestation record was not appended|the request was not encrypted) \([^()]*\)"
)
# Shared wave 6 (the batch rules' forms): a model_call record the runner could not append, and a
# first wire attempt whose run hold or QA rate turn fell past the call's deadline (the gate's
# ``TRIAL_DEADLINE_PASSED``, alone in a QA trial's message or named in a latch): platform faults.
TRIAL_DEADLINE_PASSED = "model gate: the call's deadline passed"
_TRIAL_RECORD_NOT_APPENDED = re.compile(
    _TRIAL_LATCHED + r"(?:accept|outcome) not appended \([^()]*\)"
)
_TRIAL_DEADLINE_FORM = re.compile(
    r"(?:" + _TRIAL_LATCHED + r")?" + re.escape(TRIAL_DEADLINE_PASSED)
)
_TRIAL_NOTE_CAUSES = (
    (
        re.compile(
            _TRIAL_LATCHED + r"(?:credential_expired|billing_refused)(?:; .+)?", re.S
        ),
        "billing",
    ),
    (
        re.compile(_TRIAL_LATCHED + r"model_attestation_failed(?:; .+)?", re.S),
        "attestation_failed",
    ),
    (
        re.compile(_TRIAL_LATCHED + r"model_attestation_unavailable(?:; .+)?", re.S),
        "model_unavailable",
    ),
)
_TRIAL_GONE_CAUSE = re.compile(
    r"upstream 403: the invocation nonce was refused"
    r"|upstream (?:404|409|410): the instance is gone"
)
_TRIAL_RETRY_WAIT_END = "; the trial ended during the retry wait"
_TRIAL_ENDED = (
    rf"(?: after {_TRIAL_N}(?:; the deadline passed before the send)?"
    rf"|{_TRIAL_RETRY_WAIT_END})"
)
_TRIAL_OVERLOADED_LATCH = re.compile(
    _TRIAL_LATCHED + rf"upstream (?:429|529){_TRIAL_ENDED}"
)
_TRIAL_PROVIDER_ERROR_LATCH = re.compile(
    _TRIAL_LATCHED
    + r"(?:"
    + rf"upstream (?:50[2-4]|{_TRIAL_S}){_TRIAL_ENDED}"
    + r"|instance failure: .+"
    + rf"|{_TRIAL_NOT_SENT}(?: after {_TRIAL_N}(?:; .+)?|{_TRIAL_RETRY_WAIT_END})"
    + r"|no reply by the call's deadline"
    + r"|(?:reply cut after headers|malformed reply|no complete reply) \([A-Za-z_][A-Za-z0-9_]*\)"
    + r"|upstream 200: .+"
    + r")",
    re.S,
)
_TRIAL_SEAL_WAIT = re.compile(
    _TRIAL_LATCHED
    + r"model_attestation_unavailable; (?:.+; )?"
    + r"the trial ended while the call waited ([0-9]+) s for an instance",
    re.S,
)
# The answers after which the gate holds a call to send it again: 429 and every 5xx on either
# path; a refused nonce or an instance gone (403, 404, 409, 410) only on the encrypted path (the
# plaintext path latches on them).
_TRIAL_RESENT_STATUSES = frozenset({429}) | frozenset(range(500, 600))
_TRIAL_ENCRYPTED_WAIT_STATUSES = frozenset({403, 404, 409, 410})


def _trial_details(result: Any) -> list:
    detail = result.get("detail") if isinstance(result, Mapping) else None
    return [item for item in detail or [] if isinstance(item, Mapping)]


def _trial_latch_messages(result: Any) -> list:
    """The runner's ``model_provider_error`` messages of a trial result, a QA trial's ("<note>;
    <cause>", without the prefix) read with the prefix."""
    qa = _dig(result, "harness", "name") == QA_HARNESS
    out = []
    for item in _trial_details(result):
        message = item.get("message")
        if (
            item.get("source") == "runner"
            and item.get("code") == "model_provider_error"
            and isinstance(message, str)
        ):
            if qa and not message.startswith(_TRIAL_LATCH_WORDS):
                message = _TRIAL_LATCHED + message
            out.append(message)
    return out


def trial_latch_cause(message: str) -> str | None:
    """The not-scored cause a runner ``model_provider_error`` message names, or None for a form
    the class table does not name (the model's own refusals, a budget, any other text): the batch
    rules' ``latch_cause``. A bare "the model gate latched" is ``provider_error``."""
    if message == _TRIAL_LATCH_WORDS:
        return "provider_error"
    if (
        _TRIAL_PLATFORM_NOTE.fullmatch(message)
        or _TRIAL_RECORD_NOT_APPENDED.fullmatch(message)
        or _TRIAL_DEADLINE_FORM.fullmatch(message)
    ):
        return "platform_fault"
    for form, cause in _TRIAL_NOTE_CAUSES:
        if form.fullmatch(message):
            return cause
    if not message.startswith(_TRIAL_LATCHED):
        return None
    if _TRIAL_GONE_CAUSE.search(message):
        return "model_unavailable"
    if _TRIAL_OVERLOADED_LATCH.fullmatch(message):
        return "provider_overloaded"
    if _TRIAL_PROVIDER_ERROR_LATCH.fullmatch(message):
        return "provider_error"
    return None


def trial_not_scored_cause(result: Any) -> str | None:
    """Why a trial result is not scored (one of ``TRIAL_NOT_SCORED_CAUSES``), or None when it is:
    the batch rules' ``not_scored_cause`` over a trial result document. Scored: any trial with a
    verdict, and every ``failed`` trial whose first runner latch names no cause. Not scored: a
    platform fault, a runner loss or the run's attempt deadline (``platform_fault``), or a
    ``failed`` trial without a verdict whose first latch names a cause (``trial_latch_cause``)."""
    if not isinstance(result, Mapping):
        return None
    details = _trial_details(result)
    klass = result.get("class")
    lost = klass == "failed" and any(
        item.get("code") in _TRIAL_LOSS_CODES
        and item.get("source") in _TRIAL_LOSS_SOURCES
        for item in details
    )
    if klass == "platform_fault" or lost:
        return "platform_fault"
    if klass != "failed" or result.get("verdict") is not None:
        return None
    if any(
        item.get("source") == "runner"
        and item.get("code") == "harness_error"
        and item.get("message") == TRIAL_ATTEMPT_DEADLINE
        for item in details
    ):
        return "platform_fault"
    messages = _trial_latch_messages(result)
    return trial_latch_cause(messages[0]) if messages else None


def _trial_micros(
    start: Mapping[str, Any] | None, end: Mapping[str, Any] | None
) -> int | None:
    """Microseconds from ``start`` to ``end``: their ``mono_end_ns`` when both are the runner's,
    else their ``wall_time`` (None when either has neither)."""
    first, last = start or {}, end or {}
    if (
        first.get("observer") == last.get("observer") == "runner"
        and type(first.get("mono_end_ns")) is int
        and type(last.get("mono_end_ns")) is int
    ):
        return (last["mono_end_ns"] - first["mono_end_ns"]) // 1000
    try:
        return _wall_us(last["wall_time"]) - _wall_us(first["wall_time"])
    except (KeyError, TypeError, ValueError):
        return None


def _trial_resent(outcome: Mapping[str, Any]) -> bool:
    """An outcome after which the call was sent again: ``failed``, or not sent."""
    data = outcome.get("data") or {}
    if data.get("status") == "outcome_unknown":
        return data.get("error_code") == AGENT_TIMEOUT_NOT_SENT
    return data.get("status") == "failed"


def _trial_waiting(accept: Mapping[str, Any], outcome: Mapping[str, Any]) -> bool:
    """An answer the gate holds its call on to send it again: not sent, 429 or a 5xx, or on the
    encrypted path (the accept's ``e2ee``) a refused nonce or an instance gone."""
    data = outcome.get("data") or {}
    if data.get("status") == "outcome_unknown":
        return data.get("error_code") == AGENT_TIMEOUT_NOT_SENT
    if data.get("status") != "failed":
        return False
    status = data.get("http_status")
    if status in _TRIAL_RESENT_STATUSES:
        return True
    return status in _TRIAL_ENCRYPTED_WAIT_STATUSES and "e2ee" in (accept.get("data") or {})


def trial_provider_latency(result: Any, records: Sequence[Mapping[str, Any]]) -> tuple:
    """``(latency, reason)``: the batch rules' ``provider_latency`` over a trial result and the
    run's verified runner records. A Harbor trial with a verdict whose runner details are all
    ``model_provider_error``, outside a run-deadline cut, when one chat call had waited at least
    ``TRIAL_LATENCY_IN_FLIGHT_SECONDS`` or the trial's waits were at least
    ``TRIAL_LATENCY_HOLD_SHARE_PPM`` of the agent phase (the agent sandbox's ``egress_advance`` to
    ``agent`` to its advance from ``agent`` to ``grading``).

    A call's wait: in flight at the agent-timeout cut (``agent_timeout_cut``; its accept to the
    cut); open at the cut (its last wire attempt ended on an answer the gate holds a call on,
    ``_trial_waiting``, before the cut and was not sent again: that outcome to the cut), counted
    only when the trial's first latch is a seal-time form (it ends "; the trial ended during the
    retry wait", or names the seconds the call waited for an instance), the only latches written
    while the gate still held a call; or sealed while it waited for an instance (those seconds). The
    trial's waits: its retry waits (a resent outcome to the next wire attempt's accept), plus the
    larger of its open waits and the sealed wait."""
    if not isinstance(result, Mapping):
        return False, "no trial result"
    details = _trial_details(result)
    runner = [item.get("code") for item in details if item.get("source") == "runner"]
    decided = any(
        item.get("source") == "api" and item.get("code") == "agent_timeout"
        for item in details
    )
    if not (
        _dig(result, "harness", "name") == "harbor"
        and result.get("verdict") is not None
        and all(code == "model_provider_error" for code in runner)
        and (runner or decided)
    ):
        return False, "not an agent-timeout claim (Harbor, a verdict, only model_provider_error)"
    agents = [
        item.get("sandbox_id")
        for item in result.get("sandboxes") or []
        if isinstance(item, Mapping) and item.get("role") == "agent"
    ]
    if len(agents) != 1:
        return False, f"{len(agents)} agent sandboxes, not one"
    trial_id, agent = result.get("trial_id"), agents[0]
    if established_cut(records, trial_id):
        return False, "a run-deadline cut holds for the trial"
    to_agent = to_grading = None
    accepts: dict = {}
    outcomes: dict = {}
    by_attempt: dict = {}
    for record in records:
        op, stage = record.get("op"), record.get("stage")
        data = record.get("data") or {}
        if record.get("observer") != "runner" or data.get("trial_id") != trial_id:
            if op == "model_call" and stage == "outcome" and data.get("call_id") in accepts:
                outcomes.setdefault(data["call_id"], record)
            continue
        if op == "sandbox_call" and stage == "accept" and data.get("op") == "egress_advance":
            params = data.get("params") or {}
            if data.get("sandbox_id") == agent:
                if params.get("to") == "agent" and to_agent is None:
                    to_agent = record
                if (params.get("from"), params.get("to")) == (
                    "agent",
                    "grading",
                ) and to_grading is None:
                    to_grading = record
        elif op == "model_call" and stage == "accept" and data.get("purpose") == "chat":
            accepts[data.get("call_id")] = record
            by_attempt[(data.get("logical_call_id"), data.get("wire_attempt"))] = record
        elif op == "model_call" and stage == "outcome" and data.get("call_id") in accepts:
            outcomes.setdefault(data["call_id"], record)
    longest, why = 0, ""
    cut = agent_timeout_cut(records, trial_id, agent, "runner")
    if cut is not None and to_grading is not None:
        for call_id, accept in accepts.items():
            outcome = outcomes.get(call_id)
            if (
                outcome is not None
                and (outcome.get("data") or {}).get("status") == "outcome_unknown"
                and accept["seq"] < to_grading["seq"] < outcome["seq"]
            ):
                held = _trial_micros(accept, to_grading)
                if held is not None and held > longest:
                    longest = held
                    why = f"in flight when the agent's time ran out (runner seq {cut['seq']})"
    messages = _trial_latch_messages(result)
    sealed_match = _TRIAL_SEAL_WAIT.fullmatch(messages[0]) if messages else None
    seal_form = bool(messages) and (
        messages[0].endswith(_TRIAL_RETRY_WAIT_END) or sealed_match is not None
    )
    closed = open_waits = 0
    last: dict = {}
    for call_id, accept in accepts.items():
        data = accept["data"]
        key = data.get("logical_call_id")
        if key not in last or (data.get("wire_attempt") or 0) > (
            last[key]["data"].get("wire_attempt") or 0
        ):
            last[key] = accept
        outcome = outcomes.get(call_id)
        if outcome is None or not _trial_resent(outcome):
            continue
        following = by_attempt.get((key, (data.get("wire_attempt") or 0) + 1))
        if following is not None:
            wait = _trial_micros(outcome, following)
            if wait is not None and wait > 0:
                closed += wait
    if seal_form and to_grading is not None:
        for accept in last.values():
            outcome = outcomes.get(accept["data"].get("call_id"))
            if (
                outcome is not None
                and _trial_waiting(accept, outcome)
                and outcome["seq"] < to_grading["seq"]
            ):
                wait = _trial_micros(outcome, to_grading)
                if wait is not None and wait > 0:
                    open_waits += wait
                    if wait > longest:
                        longest = wait
                        why = "waiting to be sent again when the trial was sealed"
    sealed = int(sealed_match.group(1)) * 1_000_000 if sealed_match else 0
    if sealed > longest:
        longest, why = sealed, "waiting for an instance when the trial ended"
    if longest >= TRIAL_LATENCY_IN_FLIGHT_SECONDS * 1_000_000:
        return True, f"a chat call {why}: {longest // 1_000_000} s"
    phase = _trial_micros(to_agent, to_grading)
    if phase is None or phase <= 0:
        return False, "no call waited that long, and no agent phase to weigh the waits by"
    waited = closed + max(open_waits, sealed)
    if waited * 1_000_000 >= TRIAL_LATENCY_HOLD_SHARE_PPM * phase:
        return (
            True,
            f"waits of {waited // 1_000_000} s, {waited * 100 // phase} % of the agent phase",
        )
    return False, "no call waited that long and the waits are under the share of the agent phase"


def trial_rerun_kind(
    result: Any, records: Sequence[Mapping[str, Any]] | None
) -> tuple:
    """``(kind, reason)``: the in-run re-run a trial result justifies, ``TRIAL_RERUN_PROVIDER``
    (a platform fault, the run's attempt deadline, a provider cause: ``TRIAL_PROVIDER_CAUSES``),
    ``TRIAL_RERUN_LATENCY`` (a graded trial the provider slowed, ``trial_provider_latency``; never
    without ``records``) or None: a trial the run deadline cut, a ``model_attestation_failed``
    latch (a stop), a trial not scored for ``billing`` or ``attestation_failed``, or a scored
    trial without latency."""
    if not isinstance(result, Mapping):
        return None, "no trial result"
    trial_id = result.get("trial_id")
    if (
        result.get("class") == "platform_fault"
        and any(item.get("code") == "run_deadline" for item in _trial_details(result))
    ) or (records is not None and isinstance(trial_id, str) and established_cut(records, trial_id)):
        return None, "the run deadline cut the trial"
    if any(m.startswith(_TRIAL_ATTESTATION_FAILED) for m in _trial_latch_messages(result)):
        return None, "a model_attestation_failed latch: never re-run"
    if result.get("class") == "platform_fault":
        return TRIAL_RERUN_PROVIDER, "a platform fault"
    cause = trial_not_scored_cause(result)
    if cause == "platform_fault":
        if any(
            item.get("code") == "harness_error"
            and item.get("message") == TRIAL_ATTEMPT_DEADLINE
            for item in _trial_details(result)
        ):
            return TRIAL_RERUN_PROVIDER, "the run's attempt deadline ended the trial"
        return TRIAL_RERUN_PROVIDER, "not scored: platform_fault"
    if cause in TRIAL_PROVIDER_CAUSES:
        return TRIAL_RERUN_PROVIDER, f"not scored: {cause}"
    if cause is not None:
        return None, f"not scored: {cause}, never re-run"
    if records is None:
        return None, "scored (no runner records read)"
    latency, why = trial_provider_latency(result, records)
    return (TRIAL_RERUN_LATENCY, why) if latency else (None, f"scored; {why}")


def trial_rerun_backoff(used: int) -> int:
    """Seconds before a task's next provider re-run in its run, after ``used`` of them."""
    return TRIAL_RERUN_BACKOFF_SECONDS[
        min(max(used, 0), len(TRIAL_RERUN_BACKOFF_SECONDS) - 1)
    ]


def trial_rerun_rule(spec: Any) -> str | None:
    """The in-run re-run rule a run spec signs (``trial_rerun_rule`` of a spec of v5's shape), or
    None."""
    if run_spec_shape(spec) != RUN_SPEC_SCHEMA_V5:
        return None
    rule = spec.get("trial_rerun_rule")
    return rule if rule in TRIAL_RERUN_RULES else None


def trial_rerun_decision(
    spec: Any,
    results: Sequence[Any],
    records: Sequence[Mapping[str, Any]] | None,
) -> tuple:
    """``(allowed, kind, reason)``: whether a task's next attempt may open inside its run.
    ``results`` the task's attempts 1..n in order (each its trial result, the runner's claim);
    ``records`` the run's verified runner records (None: no latency re-run). Allowed when the spec
    signs a rule of ``TRIAL_RERUN_RULES``, n is below ``MAX_TRIAL_ATTEMPT``, every attempt's
    ``trial_rerun_kind`` is a kind, and the kinds stay within ``TRIAL_RERUN_BUDGETS``. The
    runner opens the next attempt by it, the API admits it by it and J10 re-derives it."""
    if trial_rerun_rule(spec) is None:
        return False, None, "the run spec signs no in-run re-run rule"
    if not results:
        return False, None, "no earlier attempt"
    if len(results) >= MAX_TRIAL_ATTEMPT:
        return False, None, f"attempt {len(results)} is the last ({MAX_TRIAL_ATTEMPT})"
    used = {kind: 0 for kind in TRIAL_RERUN_KINDS}
    kind, why = None, ""
    for index, result in enumerate(results, 1):
        if not isinstance(result, Mapping) or result.get("attempt") != index:
            return False, None, f"the results are not attempts 1 to {len(results)} in order"
        kind, why = trial_rerun_kind(result, records)
        if kind is None:
            return False, None, f"attempt {index}: {why}"
        used[kind] += 1
        if used[kind] > TRIAL_RERUN_BUDGETS[kind]:
            return (
                False,
                None,
                f"attempt {index}: beyond the task's {TRIAL_RERUN_BUDGETS[kind]} {kind} re-runs",
            )
    return True, kind, why


def trial_final_attempt(spec: Any, classes: Mapping[int, Any]) -> int | None:
    """The final attempt of a task in its run from ``{attempt: class}`` of its finished attempts
    (None without one): under the spec's in-run re-run rule the highest; otherwise attempt 1
    unless its class is ``platform_fault``, else the highest (the rule before in-run re-runs)."""
    attempts = sorted(a for a in classes if type(a) is int)
    if not attempts:
        return None
    if trial_rerun_rule(spec) is None and 1 in classes and classes[1] != "platform_fault":
        return 1
    return attempts[-1]


# --- J2: the mapping between runner calls and TD records -----------

_NEVER = (
    1 << 62
)  # a seq that never occurs (o(E) or O(E) of an effect with no such record)
LIFECYCLE_CALLERS = ("service", None)
DISPOSITION_KINDS = ("sandbox_bound", "sandbox_unadmitted")
# What each class status requires of the TD accepts with its request id: (min, max).
_CLASS_ACCEPTS = {
    "completed": (1, 1),
    "failed": (1, 1),
    "outcome_unknown": (0, 1),
    "refused": (0, 0),
}


def _same(left: Any, right: Any) -> bool:
    try:
        return canonical(left) == canonical(right)
    except SessionError:
        return False


def _td_op(op: str) -> str:
    return "close" if op == "delete" else op


def _status(outcome: Mapping[str, Any] | None) -> Any:
    return None if outcome is None else outcome["data"].get("status")


def _at(sandbox_id: Any, seq: Any, call_id: Any = None) -> dict:
    return {"sandbox_id": sandbox_id, "seq": seq, "call_id": call_id}


def operation_accepts(records: Iterable[Mapping[str, Any]]) -> list:
    """T's members in one sandbox's verified records: operation accepts whose caller kind is
    neither ``service`` nor null (lifecycle records are J4's)."""
    return [
        record
        for record in records
        if record.get("stage") == "accept"
        and record.get("op") in OPERATIONS
        and record.get("caller_kind") not in LIFECYCLE_CALLERS
    ]


def _class_status(invocations: Sequence[tuple]) -> str:
    decided = [
        outcome
        for _, outcome in invocations
        if _status(outcome) in ("completed", "failed")
    ]
    if decided:
        return _status(min(decided, key=lambda record: record["seq"]))
    if any(_status(outcome) in (None, "outcome_unknown") for _, outcome in invocations):
        return "outcome_unknown"
    return "refused"


def _upload_digest(op: str, data: Mapping[str, Any]) -> dict:
    if op == "file_put":
        return {"sha256": data["sha256"], "bytes": data["size"]}
    return {"sha256": data["archive"]["sha256"], "bytes": data["archive"]["bytes"]}


def _request_equal(record: Mapping[str, Any], cls: Mapping[str, Any]) -> bool:
    """Request equality of a TD accept with its class: sandbox and request id (by the index),
    op, caller kind ``runner`` and ``params_view`` of the TD accept data. Shared wave 6: a
    record v5 ``exec`` accept is compared without its ``via``, which the runner's request does
    not carry and the v5 chain rules hold: a variant chain's by ``_exec_v5_ok``, a gVisor chain's
    by the accept's exact keys (``_accept_data_ok``, which refuse a ``via``); a v1-v4 record's
    data is compared whole, so a ``via`` there fails."""
    if (
        record["op"] != _td_op(cls["op"])
        or record["request_id"] != cls["request_id"]
        or record["caller_kind"] != "runner"
    ):
        return False
    data = record["data"]
    if (
        record["op"] == "exec"
        and record.get("schema") == RECORD_SCHEMA_V5
        and isinstance(data, Mapping)
    ):
        data = {name: value for name, value in data.items() if name != "via"}
    try:
        return _same(params_view(record["op"], data), cls["params"])
    except (KeyError, TypeError, SessionError):
        return False


def _td_failed_bound(
    outcome: Mapping[str, Any],
    accept_td: Mapping[str, Any] | None,
    outcome_td: Mapping[str, Any] | None,
) -> bool:
    """The ``td_failed`` disposition: the class has a TD accept and a recorded failed outcome, and
    the runner's failed outcome carries that TD error code and the API's SL-02 mapping of it.
    Whether the records the answer names exist and are the class's is J3's."""
    data = outcome["data"]
    error, td = data.get("error") or {}, data.get("td") or {}
    return (
        error.get("disposition") == "td_failed"
        and td.get("status") == "failed"
        and accept_td is not None
        and outcome_td is not None
        and outcome_td["data"].get("status") == "failed"
        and outcome_td["data"].get("error_code") == td.get("error_code")
        and error.get("code") == SL02_FROM_TD.get(td.get("error_code"))
    )


def _completed_matches(
    op: str, outcome: Mapping[str, Any], outcome_td: Mapping[str, Any] | None
) -> bool:
    if outcome_td is None:
        return False
    status = outcome_td["data"].get("status")
    if status == "outcome_unknown" or (op != "exec" and status != "completed"):
        return False
    try:
        return outcome["data"].get("result_sha256") == outcome_digest(
            op, outcome_td["data"]
        )
    except (KeyError, TypeError, SessionError):
        return False


def j2_map(
    runner_calls: Sequence[Mapping[str, Any]],
    td_records: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    runner_sandbox_id: str,
    trial_id: Any = None,
    final: bool = True,
) -> dict:
    """The J2 mapping of one trial.

    ``runner_calls``: the trial's verified runner records in chain order: its ``sandbox_call``
    accepts and their outcomes (the runner's, or settlements) and its ``sandbox_bound`` /
    ``sandbox_unadmitted`` events. ``td_records``: ``{sandbox_id: verified records}`` of the
    trial's sandboxes. ``final``: the trial's runner records are complete (its
    ``trial_result`` is in the chain, or the chain is closed), so every allocation must have its
    one disposition record.

    Returns ``{classes, mismatches, input_unverified, allocation_unverified, allocated,
    effects}``: ``mismatches`` are J2's failures (``{sandbox_id, seq, call_id, reason}``), runner
    side first in chain order, then TD accepts no class names; ``effects`` per sandbox are J9's
    effect classes ``{call_id, a, o, A, O}``."""
    accepts = [
        record
        for record in runner_calls
        if record["op"] == "sandbox_call" and record["stage"] == "accept"
    ]
    outcomes = _call_outcomes(runner_calls, "sandbox_call")
    dispositions = [
        record for record in runner_calls if record["op"] in DISPOSITION_KINDS
    ]
    found: list = []

    def miss(record: Mapping[str, Any], reason: str, call_id: Any = None) -> None:
        found.append(
            (
                (0, record["seq"]),
                {**_at(runner_sandbox_id, record["seq"], call_id), "reason": reason},
            )
        )

    td_index: dict = {}
    td_outcome: dict = {}
    for sandbox_id in sorted(td_records):
        for record in td_records[sandbox_id]:
            if record["stage"] == "outcome" and record["op"] in OPERATIONS:
                td_outcome.setdefault(
                    (sandbox_id, record["request_id"], record["op"]), record
                )
        for record in operation_accepts(td_records[sandbox_id]):
            td_index.setdefault((sandbox_id, record["request_id"]), []).append(record)
    close_kinds = {sid: close_kind_view(records) for sid, records in td_records.items()}
    bound: dict = {}
    named: dict = {}
    for record in dispositions:
        sandbox_id = record["data"]["sandbox_id"]
        named.setdefault(sandbox_id, []).append(record)
        if record["op"] == "sandbox_bound":
            bound.setdefault(sandbox_id, []).append(record)

    classes: list = []
    by_key: dict = {}
    for accept in accepts:
        data = accept["data"]
        key = (
            ("create", data["request_id"])
            if data["op"] == "create"
            else (data["sandbox_id"], data["request_id"])
        )
        cls = by_key.get(key)
        if cls is None:
            cls = by_key[key] = {
                "op": data["op"],
                "sandbox_id": data["sandbox_id"],
                "request_id": data["request_id"],
                "params": data["params"],
                "body": data["body"],
                "call_id": data["call_id"],
                "invocations": [],
            }
            classes.append(cls)
        cls["invocations"].append((accept, outcomes.get(data["call_id"])))

    allocated: dict = {}
    allocation_unverified: list = []
    input_unverified: list = []
    effects: dict = {}
    for cls in classes:
        invocations = cls["invocations"]
        first, call_id = invocations[0][0], cls["call_id"]
        for accept, _ in invocations[1:]:
            data = accept["data"]
            if not _same(
                [data["op"], data["params"], data["body"]],
                [cls["op"], cls["params"], cls["body"]],
            ):
                miss(accept, "the invocations of one class differ", data["call_id"])
        status = cls["status"] = _class_status(invocations)
        cls["a"] = min(
            (a["seq"] for a, o in invocations if _status(o) != "refused"),
            default=_NEVER,
        )
        cls["o"] = min(
            (o["seq"] for _, o in invocations if _status(o) in ("completed", "failed")),
            default=_NEVER,
        )
        cls["td_accept"] = cls["td_outcome"] = None
        if cls["op"] == "create":
            completed = [o for _, o in invocations if _status(o) == "completed"]
            names = {o["data"].get("sandbox_id") for o in completed}
            if len(names) > 1 or None in names:
                miss(
                    completed[0],
                    "completed creates of one class name other sandboxes",
                    call_id,
                )
            if completed and None not in names:
                sandbox_id = completed[0]["data"]["sandbox_id"]
                allocated[sandbox_id] = cls
                count = len(named.get(sandbox_id, ()))
                if count > 1 or (final and count != 1):
                    miss(
                        first,
                        "an allocation has exactly one disposition record",
                        call_id,
                    )
            elif not completed and status == "outcome_unknown":
                allocation_unverified.append(
                    {
                        "trial_id": trial_id,
                        "call_id": call_id,
                        "request_id": cls["request_id"],
                    }
                )
            continue
        sandbox_id = cls["sandbox_id"]
        matched = td_index.pop((sandbox_id, cls["request_id"]), [])
        if cls["op"] == "delete":
            view = close_kinds.get(sandbox_id)
            if view is not None and view["close_kind"] == "runner":
                if len(matched) != 1 or not _request_equal(matched[0], cls):
                    miss(
                        first,
                        "the runner-kind close does not equal the delete",
                        call_id,
                    )
                if status == "refused":
                    miss(
                        first, "a runner-kind close with no non-refused delete", call_id
                    )
                if len(matched) == 1:
                    close = matched[0]
                    outcome_td = td_outcome.get(
                        (sandbox_id, cls["request_id"], "close")
                    )
                    cls["td_accept"], cls["td_outcome"] = close, outcome_td
                    effects.setdefault(sandbox_id, []).append(
                        {
                            "call_id": call_id,
                            "a": cls["a"],
                            "o": cls["o"],
                            "A": close["seq"],
                            "O": outcome_td["seq"] if outcome_td else _NEVER,
                        }
                    )
            elif matched:
                miss(first, "a TD close accept the delete row does not allow", call_id)
            continue
        if sandbox_id not in bound:
            miss(first, "an operation on a sandbox this trial did not bind", call_id)
        low, high = _CLASS_ACCEPTS[status]
        if not low <= len(matched) <= high:
            miss(first, f"a {status} class has {len(matched)} TD accepts", call_id)
        accept_td = matched[0] if len(matched) == 1 else None
        if accept_td is not None and not _request_equal(accept_td, cls):
            miss(first, "request equality", call_id)
        outcome_td = None
        if accept_td is not None:
            outcome_td = td_outcome.get((sandbox_id, cls["request_id"], cls["op"]))
            cls["td_accept"], cls["td_outcome"] = accept_td, outcome_td
            effects.setdefault(sandbox_id, []).append(
                {
                    "call_id": call_id,
                    "a": cls["a"],
                    "o": cls["o"],
                    "A": accept_td["seq"],
                    "O": outcome_td["seq"] if outcome_td else _NEVER,
                }
            )
            if cls["op"] in UPLOAD_OPS:
                if (
                    outcome_td is not None
                    and outcome_td["data"].get("status") == "completed"
                ):
                    if not _same(
                        _upload_digest(cls["op"], outcome_td["data"]), cls["body"]
                    ):
                        miss(first, "the upload digest differs from the TD's", call_id)
                else:
                    input_unverified.append(
                        {
                            "trial_id": trial_id,
                            "sandbox_id": sandbox_id,
                            "call_id": call_id,
                        }
                    )
        for accept, outcome in invocations:
            outcome_status = _status(outcome)
            if outcome_status == "completed":
                if not _completed_matches(cls["op"], outcome, outcome_td):
                    miss(
                        outcome, "the outcome view differs from the TD outcome", call_id
                    )
            elif outcome_status == "failed":
                if not _td_failed_bound(outcome, accept_td, outcome_td):
                    miss(
                        outcome,
                        "a failed outcome is not the TD's recorded failure",
                        call_id,
                    )
            elif (
                outcome_status == "outcome_unknown" and outcome["observer"] == "runner"
            ):
                error = outcome["data"].get("error")
                if error is not None and error.get("code") != "transcript_unavailable":
                    miss(
                        outcome,
                        "an unknown answer carries a request-scoped code",
                        call_id,
                    )

    for record in dispositions:
        if record["data"]["sandbox_id"] not in allocated:
            miss(record, "a disposition record names no allocation of this trial")
    for (sandbox_id, _), records in sorted(
        td_index.items(), key=lambda item: (item[0][0], item[1][0]["seq"])
    ):
        for record in records:
            found.append(
                (
                    (1, sandbox_id, record["seq"]),
                    {
                        **_at(sandbox_id, record["seq"]),
                        "reason": "a TD accept no runner class names",
                    },
                )
            )
    found.sort(key=lambda item: item[0])
    return {
        "classes": classes,
        "mismatches": [mismatch for _, mismatch in found],
        "input_unverified": input_unverified,
        "allocation_unverified": allocation_unverified,
        "allocated": allocated,
        "effects": effects,
    }


# --- attested end-to-end encrypted model calls: what J13 reads -------------
#
# The attested-inference design, for option A (the runner VM fetches everything it checks itself,
# no relay), with the GPU rules chosen by architecture (``GPU_MODE_BY_ARCHITECTURE``). The runner
# TD makes every check (I1-I8) before the first byte is encrypted to a key, and records what it
# checked: every call's request and response bodies, and one verdict per checked instance on the
# evidence outcome. J13 re-reads those bodies. For every instance the runner passed it recomputes
# I1 (the listing names the instance and its key), I2 (the evidence was asked at the fixed URL with
# the run's derived nonce), I4 (REPORTDATA[0:32] binds that nonce and the listed key), I5's key
# hash (REPORTDATA[32:64] is the certificate's key), I6 (the quote matches a row of the run's one
# measurement list) and I7 (NVIDIA's tokens verify under the stored key set up to the pinned
# anchors, for this nonce and these GPUs, with NVIDIA's overall verdict true; the GPUs sign the
# mode the rule for their architecture accepts); and for every completed chat call I8 from the
# stored reply. I3 (Intel DCAP over the stored collateral) and NVIDIA's per-device claims under
# nv-attest's whole appraisal policy are the offline verifier's, which carries chutes-attest and
# the nv-attest copies: this module has the standard library and ``cryptography`` only.

CHUTES_E2EE_HOST = "api.chutes.ai"
NRAS_HOST = "nras.attestation.nvidia.com"
INTEL_PCS_HOSTS = (
    "api.trustedservices.intel.com",
    "certificates.trustedservices.intel.com",
)
# J6(a)'s host per purpose for a Chutes run. ``models`` and a plaintext ``chat``
# go to the provider's ``PROVIDER_HOSTS`` host, an end-to-end encrypted ``chat`` to
# ``CHUTES_E2EE_HOST``. Every one is a direct connection from the runner VM (no relay).
ATTESTATION_HOSTS = {
    "measurements": (CHUTES_E2EE_HOST,),
    "evidence": (CHUTES_E2EE_HOST,),
    "e2e_instances": (CHUTES_E2EE_HOST,),
    "collateral": INTEL_PCS_HOSTS,
    "gpu_verdict": (NRAS_HOST,),
    "gpu_keys": (NRAS_HOST,),
}
# The fixed URLs J13 reads (NRAS answers claims 3.0 only on /v4).
E2EE_INVOKE_URL = f"https://{CHUTES_E2EE_HOST}/e2e/invoke"
MEASUREMENTS_URL = f"https://{CHUTES_E2EE_HOST}/servers/tee/measurements"
NRAS_ATTEST_URL = f"https://{NRAS_HOST}/v4/attest/gpu"
NRAS_JWKS_URL = f"https://{NRAS_HOST}/.well-known/jwks.json"
# The body kind of each purpose's response (the API's ``bodies.KINDS``). Every
# request is a ``model_request``, and only a chat call has a ``model_delivered``.
MODEL_RESPONSE_KINDS = {
    "chat": "model_response",
    "models": "model_response",
    "measurements": "model_measurements",
    "evidence": "model_evidence",
    "e2e_instances": "model_listing",
    "collateral": "model_collateral",
    "gpu_verdict": "model_gpu_result",
    "gpu_keys": "model_gpu_keys",
    "judge": "model_response",  # shared wave 5: a QA run's judge reply, as a chat reply
}
MODEL_EVIDENCE_NONCE_LABEL = b"chutes-sandbox-model-evidence-v1"
TEE_MODEL_SUFFIX = "-TEE"
MLKEM768_PUBLIC_KEY_BYTES = 1184
CHAT_COMPLETION = "chat.completion"
# NRAS as chutes-api nv-attest appraises it (``policy/gpu_claims_v3.json``
# version 3): the claims version, the issuer, and the pinned anchors of its key set's ``x5c``,
# the sha256 of the DER of the NVIDIA Attestation Service GPU Intermediates 004 (RSA) and 005
# (EC P-384), which issue every signing certificate NRAS serves (its root, NVIDIA Attestation
# Service CA 001, is not in the ``x5c``). A test holds them equal to nv-attest's
# ``signer.x5c_anchor_sha256s``: a new intermediate refuses every token it signs until both pin
# it.
NRAS_CLAIMS_VERSION = "3.0"
NRAS_ISSUER = f"https://{NRAS_HOST}"
NRAS_X5C_ANCHOR_SHA256S = (
    "2df8907cf4d6c277b855d407ec178a649930a8e73f7294e8fce66e6ee27c5175",
    "38e3daf3cdbd5243bb15dd7993edcdd83a7238cb6745b980f8f3bf0a31a0d343",
)
NRAS_SIGNATURE_ALGORITHM = "ES384"
# NVIDIA's Hopper and Blackwell GPU types as a measurement row's ``expected_gpus`` names them, by
# the architecture a GPU evidence entry names (chutes-sandboxes ``e2ee.checks.ARCHITECTURE_GPUS``).
HOPPER_GPUS = ("h100", "h100_nvl", "h100_sxm", "h800", "h200", "h20")
BLACKWELL_GPUS = ("b200", "b300", "pro_6000", "5090")
ARCHITECTURE_GPUS = {"HOPPER": HOPPER_GPUS, "BLACKWELL": BLACKWELL_GPUS}
# A GPU report's opaque-data types (nv-attest ``spdm.py``, from NVIDIA's verifier): FEATURE_FLAG
# 0 is SPT, 1 MPT and 2 PPCIE, read only with OPAQUE_DATA_VERSION >= 1; PROTECTED_PCIE_STATUS 0xaa
# is on.
SPDM_REQUEST_BYTES = 37
SPDM_FEATURE_FLAG = 36
SPDM_OPAQUE_DATA_VERSION = 34
SPDM_PROTECTED_PCIE_STATUS = 21
FEATURE_FLAG_SPT = 0
FEATURE_FLAG_MPT = 1
FEATURE_FLAG_PPCIE = 2
FEATURE_FLAG_NAMES = {
    FEATURE_FLAG_SPT: "SPT",
    FEATURE_FLAG_MPT: "MPT",
    FEATURE_FLAG_PPCIE: "PPCIE",
}
PROTECTED_PCIE_ON = 0xAA
# A collateral call's body: Intel PCS's response bytes with the issuer chain it sends in
# a header (none for the root CA CRL), in one canonical form (``collateral_response``).
COLLATERAL_RESPONSE_SCHEMA = "chutes.sandbox-collateral-response.v1"
COLLATERAL_RESPONSE_KEYS = (
    "schema",
    "url",
    "http_status",
    "issuer_chain_header",
    "issuer_chain",
    "body",
)
COLLATERAL_ISSUER_HEADERS = (
    "SGX-PCK-CRL-Issuer-Chain",
    "TCB-Info-Issuer-Chain",
    "SGX-Enclave-Identity-Issuer-Chain",
)
MAX_COLLATERAL_BODY_BYTES = 1 << 20
MAX_ISSUER_CHAIN = 65536
# The bounds J13 reads each body under (none above the API's 16 MiB body bound).
MAX_MODEL_LIST_BYTES = 16 << 20
MAX_MEASUREMENTS_BYTES = 1 << 20
MAX_MEASUREMENT_ROWS = 4096
MAX_LISTING_BYTES = 1 << 20
MAX_EVIDENCE_BYTES = 16 << 20
MAX_NRAS_BYTES = 4 << 20
MAX_NRAS_X5C = 8
MAX_REPLY_BYTES = 16 << 20
_TDX_TEE_TYPE = 0x81
_TDX_HEADER = 48
_TD10_REPORT = 584
_TDX_V5_BODIES = {2: 584, 3: 648}
_HEX96 = re.compile(r"[0-9A-Fa-f]{96}")
_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_RTMR_NAMES = ("RTMR0", "RTMR1", "RTMR2", "RTMR3")


def model_evidence_nonce(session_sha256: str, name: str) -> str:
    """A hosted run's evidence nonce: ``sha256(label || 0x00 || session_sha256 (its 32 bytes) ||
    0x00 || name)`` in lowercase hex, ``name`` the chute id for the chute route and the instance id
    for the per-instance route, ``session_sha256`` the runner session's (``session_sha256``).
    chutes-sandboxes ``e2ee.nonce`` derives the same."""
    _hex(session_sha256, "session_sha256")
    _e2ee_id_ok(name, "the evidence nonce's name")
    return sha256_hex(
        MODEL_EVIDENCE_NONCE_LABEL
        + b"\0"
        + bytes.fromhex(session_sha256)
        + b"\0"
        + name.encode("ascii")
    )


def model_key_binding(nonce: str, e2e_pubkey: str) -> bytes:
    """``sha256(nonce + e2e_pubkey)`` over the text the instance hashes: the nonce as sent and the
    key exactly as listed (REPORTDATA[0:32] and the GPU reports' nonce)."""
    _require(
        isinstance(nonce, str)
        and isinstance(e2e_pubkey, str)
        and (nonce + e2e_pubkey).isascii(),
        "the key binding takes the nonce and the listed key as ASCII text",
    )
    return hashlib.sha256((nonce + e2e_pubkey).encode("ascii")).digest()


def chute_evidence_url(chute_id: str, nonce: str) -> str:
    """The chute route (keyless for a public chute; every instance's evidence in one call)."""
    return f"https://{CHUTES_E2EE_HOST}/chutes/{chute_id}/evidence?nonce={nonce}"


def instance_evidence_url(instance_id: str, nonce: str) -> str:
    """The per-instance route, for an instance a later listing names."""
    return f"https://{CHUTES_E2EE_HOST}/instances/{instance_id}/evidence?nonce={nonce}"


def e2e_instances_url(chute_id: str) -> str:
    return f"https://{CHUTES_E2EE_HOST}/e2e/instances/{chute_id}"


def model_call_host_ok(data: Mapping[str, Any], provider: Any) -> bool:
    """J6(a): a ``model_call`` accept's URL host is its purpose's for the run's
    provider: ``PROVIDER_HOSTS[provider]`` for ``models`` and a plaintext ``chat``; for a Chutes
    run, ``CHUTES_E2EE_HOST`` for an end-to-end encrypted ``chat`` and ``ATTESTATION_HOSTS`` for
    the attestation purposes. Shared wave 5: a ``judge`` call takes a chat call's rule; the caller
    passes the judge's provider for a judge call and a ``model_role: "judge"`` call
    (``call_provider``)."""
    url = data.get("url")
    match = _URL_HOST.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        return False
    host, purpose = match.group(1), data.get("purpose")
    if purpose == "models" or (purpose in CHAT_PURPOSES and "e2ee" not in data):
        return host == PROVIDER_HOSTS.get(provider)
    if provider != "chutes":
        return False
    if purpose in CHAT_PURPOSES:
        return host == CHUTES_E2EE_HOST
    return host in ATTESTATION_HOSTS.get(purpose, ())


def judge_call(data: Mapping[str, Any]) -> bool:
    """Shared wave 5: a ``model_call`` accept for a QA run's judge: purpose ``judge``, or a
    ``models`` or attestation call with ``model_role: "judge"``."""
    return data.get("purpose") == JUDGE_PURPOSE or data.get("model_role") == "judge"


def call_provider(data: Mapping[str, Any], spec: Any) -> Any:
    """The provider a ``model_call`` accept's host rule reads (J6(a)): the spec's judge provider
    (run spec v5 ``qa.judge.provider``) for a judge call (``judge_call``), else the spec model's.
    """
    if judge_call(data):
        return _dig(spec, "qa", "judge", "provider")
    return _dig(spec, "model", "provider")


def _e2ee_paired(accept: Mapping[str, Any], outcome: Any) -> bool:
    """J6: a runner outcome's ``e2ee`` takes the form its accept implies: the chat form for an
    end-to-end encrypted chat call, the evidence form for a completed evidence call, and none
    otherwise."""
    if outcome is None or outcome["observer"] != "runner":
        return True
    data, result = accept["data"], outcome["data"]
    form = result.get("e2ee")
    if data["purpose"] in CHAT_PURPOSES and "e2ee" in data:
        return isinstance(form, Mapping) and set(form) == set(CHAT_OUTCOME_E2EE_KEYS)
    if data["purpose"] == "evidence" and result.get("status") == "completed":
        return isinstance(form, Mapping) and set(form) == set(
            EVIDENCE_OUTCOME_E2EE_KEYS
        )
    return form is None


def _json_body(body: Any, what: str, max_bytes: int) -> Any:
    """``body`` as strict JSON (UTF-8, no duplicate key, no NaN or Infinity), at most
    ``max_bytes``; SessionError otherwise."""
    _require(isinstance(body, (bytes, bytearray)), f"{what} is bytes")
    _require(len(body) <= max_bytes, f"{what} is at most {max_bytes} bytes")
    try:
        return json.loads(
            bytes(body).decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SessionError(f"{what} is not strict JSON") from exc


def model_attestation_decision(body: Any, model: Any) -> dict:
    """Whether a Chutes model's calls must be end-to-end encrypted to an attested instance, read
    from the recorded ``GET /v1/models`` answer (chutes-sandboxes
    ``e2ee.listing.attestation_required``): ``{required, chute_id, detail}``. ``required`` is
    True when the model's entry says ``confidential_compute: true`` or its id ends in ``-TEE``,
    False otherwise, and None (undecided) for an unreadable list, two entries for the model, an id
    ending in ``-TEE`` marked ``confidential_compute: false``, a flag or ``chute_id`` of the wrong
    form, or a model the list does not carry whose id does not end in ``-TEE``."""

    def undecided(detail: str) -> dict:
        return {"required": None, "chute_id": None, "detail": detail}

    try:
        value = _json_body(body, "the model list", MAX_MODEL_LIST_BYTES)
    except SessionError as exc:
        return undecided(str(exc))
    data = value.get("data") if isinstance(value, dict) else None
    if not isinstance(data, list):
        return undecided("the model list has no data list")
    entries = [e for e in data if isinstance(e, dict) and e.get("id") == model]
    suffix = isinstance(model, str) and model.endswith(TEE_MODEL_SUFFIX)
    if len(entries) > 1:
        return undecided(f"the model list has {len(entries)} entries for the model")
    if not entries:
        if suffix:
            return {
                "required": True,
                "chute_id": None,
                "detail": "the model list does not carry the model, whose id ends in -TEE",
            }
        return undecided("the model list does not carry the model")
    entry = entries[0]
    flag = entry.get("confidential_compute")
    if flag is not None and not isinstance(flag, bool):
        return undecided("the model's confidential_compute is not a boolean")
    if suffix and flag is False:
        return undecided(
            "the model's id ends in -TEE but the list marks it confidential_compute false"
        )
    chute_id = entry.get("chute_id")
    if chute_id is not None and not (
        isinstance(chute_id, str) and _E2EE_ID.fullmatch(chute_id)
    ):
        return undecided("the model's chute_id is not a chute id")
    required = suffix or flag is True
    return {
        "required": required,
        "chute_id": chute_id,
        "detail": (
            "the list marks the model as a TEE model"
            if required
            else "the list marks the model as not a TEE model"
        ),
    }


def parse_model_listing(body: Any) -> dict:
    """``{instance_id: e2e_pubkey}`` of a ``GET /e2e/instances/{chute_id}`` answer, each key the
    listed base64 text, the canonical encoding of an ML-KEM-768 public key's 1,184 bytes.
    SessionError for anything else (an instance listed twice included)."""
    value = _json_body(body, "the instance listing", MAX_LISTING_BYTES)
    instances = value.get("instances") if isinstance(value, dict) else None
    if not isinstance(instances, list):
        raise SessionError("the instance listing has an instances list")
    out: dict = {}
    for index, item in enumerate(instances):
        where = f"listed instance {index}"
        _require(isinstance(item, dict), f"{where} is an object")
        instance_id, key = item.get("instance_id"), item.get("e2e_pubkey")
        _e2ee_id_ok(instance_id, f"{where}.instance_id")
        _require(instance_id not in out, "the instance listing names an instance twice")
        _require(
            isinstance(key, str) and key.isascii(), f"{where}.e2e_pubkey is base64 text"
        )
        try:
            raw = base64.b64decode(key, validate=True)
        except ValueError as exc:
            raise SessionError(f"{where}.e2e_pubkey is not base64") from exc
        _require(
            len(raw) == MLKEM768_PUBLIC_KEY_BYTES
            and base64.b64encode(raw).decode("ascii") == key,
            f"{where}.e2e_pubkey is the canonical base64 of an ML-KEM-768 public key",
        )
        out[instance_id] = key
    return out


def tdx_quote_fields(raw: Any) -> dict:
    """A TDX quote's ``version``, ``mrtd``, ``rtmrs`` (RTMR0-3; upper-case hex) and
    ``report_data`` (64 bytes): a v4 quote, or a v5 quote whose body is a TD 1.0 or TD 1.5 report,
    at chutes-sandboxes ``e2ee.evidence.parse_tdx_quote``'s offsets. SessionError when it is not
    one. Parsing is not verification: Intel's signature and the TDX policy are I3's.
    """
    _require(
        isinstance(raw, (bytes, bytearray)) and len(raw) >= _TDX_HEADER,
        "the quote is shorter than a quote header",
    )
    raw = bytes(raw)
    version = int.from_bytes(raw[0:2], "little")
    key_type = int.from_bytes(raw[2:4], "little")
    _require(int.from_bytes(raw[4:8], "little") == _TDX_TEE_TYPE, "not a TDX quote")
    _require(version in (4, 5), f"TDX quote version {version} is not 4 or 5")
    _require(key_type in (2, 3), f"attestation key type {key_type} is not ECDSA")
    if version == 4:
        start, size = _TDX_HEADER, _TD10_REPORT
    else:
        _require(
            len(raw) >= _TDX_HEADER + 6, "the TDX quote v5 body descriptor is truncated"
        )
        body_type = int.from_bytes(raw[48:50], "little")
        size = int.from_bytes(raw[50:54], "little")
        _require(
            _TDX_V5_BODIES.get(body_type) == size,
            "the TDX quote v5 body is not a TD report",
        )
        start = _TDX_HEADER + 6
    end = start + size
    _require(len(raw) >= end + 4, "the TDX quote body is truncated")
    signature = int.from_bytes(raw[end : end + 4], "little")
    _require(
        0 < signature <= len(raw) - end - 4,
        "the TDX quote's signature section is empty or truncated",
    )
    td = raw[start : start + _TD10_REPORT]
    return {
        "version": version,
        "mrtd": td[136:184].hex().upper(),
        "rtmrs": tuple(td[at : at + 48].hex().upper() for at in (328, 376, 424, 472)),
        "report_data": td[520:584],
    }


def _rtmr_values(value: Any, where: str) -> tuple:
    _require(isinstance(value, dict), f"{where} is an object")
    out: dict = {}
    for key, item in value.items():
        name = key.upper() if isinstance(key, str) else None
        _require(
            name in _RTMR_NAMES and name not in out, f"{where} names {str(key)[:16]!r}"
        )
        _require(
            isinstance(item, str) and _HEX96.fullmatch(item) is not None,
            f"{where}.{name} is 48 bytes of hex",
        )
        out[name] = item.upper()
    _require(len(out) == len(_RTMR_NAMES), f"{where} has RTMR0-3")
    return tuple(out[name] for name in _RTMR_NAMES)


def parse_measurement_rows(body: Any) -> list:
    """Chutes' measurement list as recorded (``GET /servers/tee/measurements``; chutes-sandboxes
    ``e2ee.measurements``): each row's ``name``, ``version``, ``fingerprint``, ``mrtd`` and
    runtime RTMR0-3 (``rtmrs``, upper-case hex), ``expected_gpus`` and ``gpu_count``. A list that
    is not a non-empty JSON list of such rows is refused whole (SessionError), as the runner
    refuses it."""
    value = _json_body(body, "the measurement list", MAX_MEASUREMENTS_BYTES)
    _require(
        isinstance(value, list) and 0 < len(value) <= MAX_MEASUREMENT_ROWS,
        "the measurement list is a non-empty JSON list",
    )
    rows = []
    for index, item in enumerate(value):
        where = f"measurement row {index}"
        _require(isinstance(item, dict), f"{where} is an object")
        version, name, mrtd = item.get("version"), item.get("name"), item.get("mrtd")
        _require(
            isinstance(version, str) and isinstance(name, str),
            f"{where}: version and name are text",
        )
        _require(
            isinstance(mrtd, str) and _HEX96.fullmatch(mrtd) is not None,
            f"{where}.mrtd is 48 bytes of hex",
        )
        _rtmr_values(item.get("boot_rtmrs"), f"{where}.boot_rtmrs")
        rtmrs = _rtmr_values(item.get("runtime_rtmrs"), f"{where}.runtime_rtmrs")
        gpus = item.get("expected_gpus")
        _require(
            isinstance(gpus, list) and all(isinstance(gpu, str) for gpu in gpus),
            f"{where}.expected_gpus is a list of text",
        )
        count = item.get("gpu_count")
        _require(type(count) is int and count >= 0, f"{where}.gpu_count")
        fingerprint = item.get("fingerprint")
        _require(
            fingerprint is None or isinstance(fingerprint, str),
            f"{where}.fingerprint is text",
        )
        rows.append(
            {
                "name": name,
                "version": version,
                "fingerprint": fingerprint,
                "mrtd": mrtd.upper(),
                "rtmrs": rtmrs,
                "expected_gpus": list(gpus),
                "gpu_count": count,
            }
        )
    return rows


def matching_measurement(
    rows: Sequence[Mapping[str, Any]], quote: Mapping[str, Any]
) -> Any:
    """The first row whose ``mrtd`` and runtime RTMR0-3 equal the quote's (a runtime quote, as
    chutes-api matches one), or None."""
    for row in rows:
        if row["mrtd"] == quote["mrtd"] and tuple(row["rtmrs"]) == tuple(
            quote["rtmrs"]
        ):
            return row
    return None


def gpu_report_mode(report: Any) -> dict:
    """The device-signed mode fields of an NVIDIA GPU attestation report (the GET_MEASUREMENTS
    request, then the MEASUREMENTS response with its opaque-data TLVs; nv-attest ``spdm.py``):
    ``feature_flag``, ``opaque_data_version`` and ``protected_pcie_status`` as integers, None when
    absent. SessionError for a truncated report, a TLV past the opaque block, a mode field that
    occurs twice, or an empty flag or version."""
    _require(
        isinstance(report, (bytes, bytearray)) and len(report) > SPDM_REQUEST_BYTES,
        "the GPU report is not longer than its request",
    )
    response = bytes(report)[SPDM_REQUEST_BYTES:]
    _require(len(response) >= 8, "the MEASUREMENTS response header is truncated")
    offset = 8 + int.from_bytes(response[5:8], "little")
    _require(
        offset + 34 <= len(response),
        "the MEASUREMENTS response is truncated before its opaque data",
    )
    offset += 32
    length = int.from_bytes(response[offset : offset + 2], "little")
    offset += 2
    _require(offset + length <= len(response), "the opaque data runs past the report")
    opaque = response[offset : offset + length]
    kinds = (SPDM_FEATURE_FLAG, SPDM_OPAQUE_DATA_VERSION, SPDM_PROTECTED_PCIE_STATUS)
    values: dict = {}
    position = 0
    while position < len(opaque):
        _require(
            position + 4 <= len(opaque), "an opaque-data TLV header runs past the block"
        )
        kind = int.from_bytes(opaque[position : position + 2], "little")
        size = int.from_bytes(opaque[position + 2 : position + 4], "little")
        position += 4
        _require(
            position + size <= len(opaque),
            f"opaque-data TLV {kind} runs past the block",
        )
        if kind in kinds:
            _require(kind not in values, f"opaque-data type {kind} occurs twice")
            values[kind] = opaque[position : position + size]
        position += size

    def number(kind: int) -> Any:
        raw = values.get(kind)
        if raw is None:
            return None
        _require(
            bool(raw) or kind == SPDM_PROTECTED_PCIE_STATUS,
            f"opaque-data type {kind} is empty",
        )
        return int.from_bytes(raw, "little")

    return {
        "feature_flag": number(SPDM_FEATURE_FLAG),
        "opaque_data_version": number(SPDM_OPAQUE_DATA_VERSION),
        "protected_pcie_status": number(SPDM_PROTECTED_PCIE_STATUS),
    }


def _signs_spt(entry: Mapping[str, Any]) -> bool:
    """Whether a GPU evidence entry's report signs FEATURE_FLAG SPT with OPAQUE_DATA_VERSION >= 1
    (``gpu_report_mode``; the flag is read only with the version, as nv-attest reads it): I7's
    choice of the one-GPU form where the row's own count is 1 (I7 then checks every field of the
    report, and refuses one that does not read)."""
    text = entry.get("evidence")
    if not isinstance(text, str):
        return False
    try:
        mode = gpu_report_mode(base64.b64decode(text, validate=True))
    except (SessionError, TypeError, ValueError):
        return False
    return (
        mode["feature_flag"] == FEATURE_FLAG_SPT
        and (mode["opaque_data_version"] or 0) >= 1
    )


def _b64url(text: Any, what: str) -> bytes:
    _require(
        isinstance(text, str)
        and _B64URL.fullmatch(text) is not None
        and len(text) % 4 != 1,
        f"{what} is base64url",
    )
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# What ``cryptography`` may raise when it reads bytes it cannot take as a certificate's parts.
# Reading a certificate's extensions parses all of them, and two of its refusals are not
# ValueErrors: ``DuplicateExtension`` (a certificate naming one extension twice) and
# ``UnsupportedGeneralNameType`` (an x400Address or ediPartyName in any extension).
_X509_UNREADABLE = (
    ValueError,
    TypeError,
    UnsupportedAlgorithm,
    x509.DuplicateExtension,
    x509.UnsupportedGeneralNameType,
)


def _x509_extension(certificate: Any, kind: Any, what: str) -> Any:
    """A certificate's extension of ``kind`` (its value), or None when absent. ``cryptography``
    parses extensions only when read, so a malformed one raises here: SessionError (``what``
    names the certificate), never a bare ValueError, DuplicateExtension or
    UnsupportedGeneralNameType out of the evaluator."""
    try:
        return certificate.extensions.get_extension_for_class(kind).value
    except x509.ExtensionNotFound:
        return None
    except _X509_UNREADABLE as exc:
        raise SessionError(f"{what} has malformed extensions") from exc


def _nras_chain(key: Mapping[str, Any], kid: str, pinned: frozenset) -> tuple:
    """``(certificates, anchor sha256)`` of a key's ``x5c``: every link verified (issuer name and
    signature; each issuer a CA within its path length that may sign certificates) and one
    certificate pinned (the sha256 of its DER as served)."""
    chain = key.get("x5c")
    if not (isinstance(chain, list) and 1 <= len(chain) <= MAX_NRAS_X5C):
        raise SessionError(
            f"the key of kid {kid!r} has an x5c of 1-{MAX_NRAS_X5C} certificates"
        )
    certificates, digests = [], []
    for position, text in enumerate(chain):
        try:
            _require(isinstance(text, str), "x5c entries are text")
            der = base64.b64decode(text, validate=True)
            certificates.append(x509.load_der_x509_certificate(der))
        except (SessionError, ValueError, TypeError) as exc:
            raise SessionError(
                f"x5c[{position}] of kid {kid!r} is not a DER certificate"
            ) from exc
        digests.append(sha256_hex(der))
    for position in range(len(certificates) - 1):
        subject, issuer = certificates[position], certificates[position + 1]
        try:
            subject.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as exc:
            raise SessionError(
                f"x5c[{position}] of kid {kid!r} is not issued by x5c[{position + 1}]"
            ) from exc
        where = f"x5c[{position + 1}] of kid {kid!r}"
        constraints = _x509_extension(issuer, x509.BasicConstraints, where)
        if constraints is None or not constraints.ca:
            raise SessionError(
                f"x5c[{position + 1}] of kid {kid!r} issues a certificate but is not a CA"
            )
        _require(
            constraints.path_length is None or position <= constraints.path_length,
            f"x5c[{position + 1}] of kid {kid!r} exceeds its path length constraint",
        )
        usage = _x509_extension(issuer, x509.KeyUsage, where)
        _require(
            usage is None or usage.key_cert_sign,
            f"x5c[{position + 1}] of kid {kid!r} may not sign certificates",
        )
    anchor = next((digest for digest in digests if digest in pinned), None)
    _require(anchor is not None, f"the x5c of kid {kid!r} reaches no pinned anchor")
    return certificates, anchor


def verify_nras_token(
    token: Any, jwks: Any, *, now: int, anchors: Iterable[str] | None = None
) -> dict:
    """One NRAS token, checked as chutes-api nv-attest's ``jwks.verify_token`` checks it, with
    ``cryptography`` only: a ``kid`` that exactly one key of ``jwks`` carries; that key's ``x5c``
    verified link by link up to a pinned anchor (``anchors``, by default
    ``NRAS_X5C_ANCHOR_SHA256S``); a P-384 signing key that may sign; an ES384 signature over the
    token; integer ``iat`` and ``exp``; every certificate valid at ``iat``; and ``now`` (the
    recorded time of NVIDIA's answer, in seconds) before ``exp``. Returns ``{kid, claims,
    anchor_sha256}``; SessionError otherwise."""
    pinned = frozenset(NRAS_X5C_ANCHOR_SHA256S if anchors is None else anchors)
    _require(bool(pinned), "no NRAS anchor is pinned")
    _require(
        isinstance(token, str)
        and token.count(".") == 2
        and len(token) <= MAX_NRAS_BYTES,
        "the token is a compact JWS",
    )
    head, body, signed = token.split(".")
    header_bytes = _b64url(head, "the token header")
    claims_bytes = _b64url(body, "the token claims")
    try:
        header = json.loads(header_bytes, object_pairs_hook=_no_duplicate_keys)
        claims = json.loads(claims_bytes, object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SessionError("the token's header or claims are not JSON") from exc
    _require(isinstance(header, dict), "the token header is an object")
    _require(
        header.get("alg") == NRAS_SIGNATURE_ALGORITHM,
        f"the token is signed {NRAS_SIGNATURE_ALGORITHM}",
    )
    kid = header.get("kid")
    _require(isinstance(kid, str) and 1 <= len(kid) <= 256, "the token names a kid")
    keys = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(keys, list):
        raise SessionError("the key set is a JSON key set")
    matching = [
        key for key in keys if isinstance(key, Mapping) and key.get("kid") == kid
    ]
    _require(len(matching) == 1, f"the key set carries kid {kid!r} exactly once")
    certificates, anchor = _nras_chain(matching[0], kid, pinned)
    try:
        public_key = certificates[0].public_key()
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise SessionError(
            f"the signing certificate of kid {kid!r} holds no usable key"
        ) from exc
    _require(
        isinstance(public_key, ec.EllipticCurvePublicKey)
        and isinstance(public_key.curve, ec.SECP384R1),
        f"the signing certificate of kid {kid!r} holds a P-384 key",
    )
    usage = _x509_extension(
        certificates[0], x509.KeyUsage, f"the signing certificate of kid {kid!r}"
    )
    _require(
        usage is None or usage.digital_signature,
        f"the signing certificate of kid {kid!r} may sign",
    )
    signature = _b64url(signed, "the token signature")
    _require(len(signature) == 96, "an ES384 signature is 96 bytes")
    try:
        public_key.verify(
            encode_dss_signature(
                int.from_bytes(signature[:48], "big"),
                int.from_bytes(signature[48:], "big"),
            ),
            f"{head}.{body}".encode("ascii"),
            ec.ECDSA(hashes.SHA384()),
        )
    except InvalidSignature as exc:
        raise SessionError("the token's signature does not verify") from exc
    _require(isinstance(claims, dict), "the token claims are an object")
    issued, expires = claims.get("iat"), claims.get("exp")
    _require(
        type(issued) is int and type(expires) is int,
        "the token's iat and exp are integers",
    )
    for position, certificate in enumerate(certificates):
        _require(
            certificate.not_valid_before_utc.timestamp()
            <= issued
            <= certificate.not_valid_after_utc.timestamp(),
            f"x5c[{position}] of kid {kid!r} is not valid at the token's iat",
        )
    _require(
        type(now) is int and now < expires, "the token had expired when it was recorded"
    )
    return {"kid": kid, "claims": claims, "anchor_sha256": anchor}


def parse_nras_answer(body: Any) -> tuple:
    """NRAS's answer to ``POST /v4/attest/gpu``: ``[["JWT", overall], {"GPU-0": token, ...}]``
    as ``(overall, {name: token})``; SessionError otherwise."""
    value = _json_body(body, "NRAS's answer", MAX_NRAS_BYTES)
    _require(
        isinstance(value, list) and len(value) == 2,
        "NRAS's answer is its overall token and one token per GPU",
    )
    head, detached = value
    _require(
        isinstance(head, list)
        and len(head) == 2
        and head[0] == "JWT"
        and isinstance(head[1], str),
        "NRAS's answer begins with its overall token",
    )
    _require(
        isinstance(detached, dict)
        and bool(detached)
        and all(isinstance(token, str) for token in detached.values()),
        "NRAS's answer carries one token per GPU",
    )
    return head[1], dict(detached)


def collateral_response(
    *,
    url: str,
    http_status: int,
    issuer_chain_header: str | None,
    issuer_chain: str | None,
    body: bytes,
) -> bytes:
    """A collateral call's body: canonical ``{schema, url, http_status,
    issuer_chain_header, issuer_chain, body}`` with the response bytes in base64 and the issuer
    chain exactly as Intel PCS sends it in ``issuer_chain_header`` (both null for a response that
    carries none, the root CA CRL). The runner stores it as ``model_collateral`` and names it in
    the outcome; the collateral document the offline verifier reads is assembled from these bodies
    only."""
    raw = canonical(
        {
            "schema": COLLATERAL_RESPONSE_SCHEMA,
            "url": url,
            "http_status": http_status,
            "issuer_chain_header": issuer_chain_header,
            "issuer_chain": issuer_chain,
            "body": base64.b64encode(bytes(body)).decode("ascii"),
        }
    )
    parse_collateral_response(raw)
    return raw


def parse_collateral_response(raw: Any) -> dict:
    """A collateral body in its one canonical form (``collateral_response``), with ``body``
    decoded; SessionError otherwise."""
    value = _json_body(raw, "the collateral body", 2 * MAX_COLLATERAL_BODY_BYTES)
    _keys(value, COLLATERAL_RESPONSE_KEYS, "the collateral body")
    _require(
        value["schema"] == COLLATERAL_RESPONSE_SCHEMA, "the collateral body's schema"
    )
    url = value["url"]
    match = _URL_HOST.fullmatch(url) if isinstance(url, str) else None
    _require(
        match is not None and len(url) <= 2048 and match.group(1) in INTEL_PCS_HOSTS,
        "the collateral body's url is Intel PCS's",
    )
    _int(value["http_status"], "the collateral body's http_status", minimum=100)
    header, chain = value["issuer_chain_header"], value["issuer_chain"]
    _require(
        (header is None) == (chain is None)
        and (header is None or header in COLLATERAL_ISSUER_HEADERS),
        "the collateral body names an issuer chain header with its value, or neither",
    )
    _require(
        chain is None
        or (
            isinstance(chain, str)
            and chain.isascii()
            and len(chain) <= MAX_ISSUER_CHAIN
        ),
        "the collateral body's issuer chain is ASCII text",
    )
    try:
        data = base64.b64decode(value["body"], validate=True)
    except (TypeError, ValueError) as exc:
        raise SessionError("the collateral body's body is not base64") from exc
    _require(
        len(data) <= MAX_COLLATERAL_BODY_BYTES,
        "the collateral response is at most 1 MiB",
    )
    _require(
        canonical(value) == bytes(raw), "the collateral body is in its canonical form"
    )
    return {**value, "body": data}


class _ModelAttestation:
    """J13's reading of one run (``_Check.attestation``; the section's comment above).

    ``failures`` are the run's own findings, ``(result, reason, first_mismatch)`` in the order
    found: a chat call on the plaintext route of a run whose model needs attestation fails every
    row, and so does an instance the runner passed whose recorded evidence does not
    recompute, an undecided run that opened a trial or made a chat call, run_limits and the
    measurement list out of step, or run_limits whose ``source_call_id`` is not the models call
    the TEE decision reads (the first completed run-level lookup; J8 reads the same call).
    ``instances`` holds every recorded instance verdict and, for a passing one, J13's
    recomputation."""

    def __init__(self, check: _Check) -> None:
        self.check = check
        spec = check.spec if isinstance(check.spec, Mapping) else {}
        named = spec.get("model")
        model: Mapping[str, Any] = named if isinstance(named, Mapping) else {}
        self.provider = model.get("provider")
        self.model = model.get("model") if isinstance(model.get("model"), str) else None
        self.accepts: dict = {}
        for record in check.records:
            if (
                record["observer"] == "runner"
                and record["op"] == "model_call"
                and record["stage"] == "accept"
                # Shared wave 5: J13 reads the run model's calls; a QA judge's are not its.
                and not judge_call(record["data"])
            ):
                self.accepts.setdefault(record["data"]["call_id"], record)
        self.outcomes = _call_outcomes(check.records, "model_call")
        self.required: bool | None = None
        self.chute_id: str | None = None
        self.decision = ""
        self.attestation: Mapping[str, Any] | None = None
        self.rows: list | None = None
        self.rows_problem: tuple = ("fail", "the run recorded no measurement list")
        self.failures: list = []
        self.instances: dict = {}
        self.not_applicable = False
        self._blobs: dict = {}
        self._read()

    # inputs ------------------------------------------------------------------------------------

    def body(self, sha: Any) -> bytes | None:
        """The bytes of a stored body the view carries (``bodies``, checked against ``sha``)."""
        if not isinstance(sha, str):
            return None
        if sha not in self._blobs:
            bodies = self.check.view.get("bodies")
            text = bodies.get(sha) if isinstance(bodies, Mapping) else None
            raw = None
            if isinstance(text, str):
                try:
                    raw = base64.b64decode(text, validate=True)
                except ValueError:
                    raw = None
            self._blobs[sha] = (
                raw if raw is not None and sha256_hex(raw) == sha else None
            )
        return self._blobs[sha]

    def completed(
        self, call_id: Any, purpose: str, *, before: int | None = None
    ) -> Any:
        """``(accept, outcome)`` of a call of ``purpose`` the runner recorded as completed with a
        200 answer (before seq ``before`` when given), else None."""
        accept = self.accepts.get(call_id) if isinstance(call_id, str) else None
        outcome = self.outcomes.get(call_id) if accept is not None else None
        if (
            accept is None
            or accept["data"]["purpose"] != purpose
            or outcome is None
            or outcome["observer"] != "runner"
        ):
            return None
        result = outcome["data"]
        if (
            result.get("status") != "completed"
            or result.get("http_status") != 200
            or result.get("response_sha256") is None
            or (before is not None and outcome["seq"] >= before)
        ):
            return None
        return accept, outcome

    def _at(self, record: Mapping[str, Any]) -> dict:
        return self.check._at_runner(record["seq"], record["data"].get("call_id"))

    def _fail(self, reason: str, at: Any) -> None:
        self.failures.append(("fail", reason, at))

    def _unproven(self, reason: str, at: Any) -> None:
        self.failures.append(("unproven", reason, at))

    def _progressed(self) -> bool:
        return any(
            record["observer"] == "runner"
            and (
                record["op"] == "trial_open"
                or (
                    record["op"] == "model_call"
                    and record["stage"] == "accept"
                    and record["data"]["purpose"] == "chat"
                )
            )
            for record in self.check.records
        )

    def _session(self) -> str | None:
        try:
            return session_sha256(self.check.runner_session)
        except (SessionError, TypeError, ValueError):
            return None

    # the run -----------------------------------------------------------------------------------

    def _read(self) -> None:
        check = self.check
        limits = check._first("run_limits")
        attestation = limits["data"].get("model_attestation") if limits else None
        if self.provider != "chutes":
            if limits is not None and attestation is not None:
                self._fail(
                    "run_limits names a model attestation in a run that is not a Chutes one",
                    check._at_runner(limits["seq"]),
                )
            self.not_applicable = not self.failures
            return
        lookup = next(
            (
                pair
                for pair in (
                    self.completed(record["data"]["call_id"], "models")
                    for record in self.accepts.values()
                    if record["data"]["purpose"] == "models"
                    and record["data"]["trial_id"] is None
                )
                if pair is not None
            ),
            None,
        )
        if lookup is None:
            self._undecided(
                "no completed models call records whether the model needs attestation",
                check._at_runner(),
            )
            return
        # J13's TEE decision and J8's run_limits.source_call_id name the same models call. The
        # decision reads the first completed run-level lookup; run_limits, once recorded, names it.
        if (
            limits is not None
            and limits["data"]["source_call_id"] != lookup[0]["data"]["call_id"]
        ):
            self._fail(
                "run_limits' source_call_id is not the models call J13's TEE decision reads",
                check._at_runner(limits["seq"]),
            )
        body = self.body(lookup[1]["data"]["response_sha256"])
        if body is None:
            self._unproven(
                "the models answer's bytes are not in the view", self._at(lookup[1])
            )
            return
        decision = model_attestation_decision(body, self.model)
        self.decision = decision["detail"]
        if decision["required"] is None:
            self._undecided(decision["detail"], self._at(lookup[1]))
            return
        self.required, self.chute_id = decision["required"], decision["chute_id"]
        if not self.required:
            if limits is not None and attestation is not None:
                self._fail(
                    "run_limits names a model attestation for a model the list does not mark "
                    "TEE",
                    check._at_runner(limits["seq"]),
                )
            stray = next(
                (
                    record
                    for record in self.accepts.values()
                    if "e2ee" in record["data"]
                    or record["data"]["purpose"] in ATTESTATION_PURPOSES
                ),
                None,
            )
            if stray is not None:
                self._fail(
                    "an attestation or end-to-end encrypted call for a model the list does not "
                    "mark TEE",
                    self._at(stray),
                )
            self.not_applicable = not self.failures
            return
        plaintext = next(
            (
                record
                for record in self.accepts.values()
                if record["data"]["purpose"] == "chat" and "e2ee" not in record["data"]
            ),
            None,
        )
        if plaintext is not None:
            self._fail(
                "a chat call went on the plaintext route in a run whose model needs "
                "attestation",
                self._at(plaintext),
            )
        if limits is None:
            if self._progressed() or check.walk["state"] == "complete":
                self._fail(
                    "the run recorded no run_limits before its trials or its end",
                    check._at_runner(),
                )
            else:
                self._unproven(
                    "the run has not recorded run_limits yet", check._at_runner()
                )
            return
        if attestation is None:
            self._fail(
                "run_limits names no model attestation for a model that needs it",
                check._at_runner(limits["seq"]),
            )
            return
        self.attestation = attestation
        self._measurements(check._at_runner(limits["seq"]))
        self._verdicts()

    def _undecided(self, reason: str, at: Any) -> None:
        """Whether the model needs attestation cannot be read: a run that opened a trial or made
        a chat call fails (it is never passed as not attested); a run still before both
        is unproven; a run that ended before both made no model call to attest."""
        if self._progressed():
            self._fail(reason, at)
        elif self.check.walk["state"] != "complete":
            self._unproven(reason, at)

    def _measurements(self, limits_at: Any) -> None:
        """Exactly one completed ``measurements`` call, the one ``run_limits`` names, with its
        digest and size; it precedes every evidence verdict."""
        attestation = self.attestation
        if attestation is None:
            return
        done = [
            record
            for record in self.accepts.values()
            if record["data"]["purpose"] == "measurements"
            and self.completed(record["data"]["call_id"], "measurements") is not None
        ]
        call_id = attestation["measurements_call_id"]
        if call_id is None:
            if done:
                self._fail(
                    "a completed measurements call that run_limits does not name",
                    self._at(done[0]),
                )
            return
        pair = self.completed(call_id, "measurements")
        if (
            pair is None
            or pair[0]["data"]["trial_id"] is not None
            or pair[0]["data"]["url"] != MEASUREMENTS_URL
        ):
            self._fail(
                "run_limits' measurements call is not a completed run-level GET of Chutes' "
                "list",
                limits_at,
            )
            return
        if len(done) != 1:
            self._fail(
                "the run completed more than one measurements call (one list per run)",
                self._at(done[1]),
            )
            return
        outcome = pair[1]
        if (
            outcome["data"]["response_sha256"] != attestation["measurements_sha256"]
            or outcome["data"]["response_bytes"] != attestation["measurements_bytes"]
        ):
            self._fail(
                "run_limits names another list than its call's answer", limits_at
            )
            return
        for accept in self.accepts.values():
            other = self.outcomes.get(accept["data"]["call_id"])
            if (
                accept["data"]["purpose"] == "evidence"
                and other is not None
                and other["observer"] == "runner"
                and "e2ee" in other["data"]
                and other["seq"] < outcome["seq"]
            ):
                self._fail(
                    "an evidence verdict precedes the measurement list", self._at(other)
                )
                return
        body = self.body(outcome["data"]["response_sha256"])
        if body is None:
            self.rows_problem = (
                "unproven",
                "the measurement list's bytes are not in the view",
            )
            return
        try:
            self.rows = parse_measurement_rows(body)
        except SessionError as exc:
            self.rows_problem = (
                "fail",
                f"the recorded measurement list is refused: {exc}",
            )

    def _verdicts(self) -> None:
        attestation = self.attestation
        if attestation is None:
            return
        for accept in list(self.accepts.values()):
            data = accept["data"]
            outcome = self.outcomes.get(data["call_id"])
            if (
                data["purpose"] != "evidence"
                or outcome is None
                or outcome["observer"] != "runner"
            ):
                continue
            form = outcome["data"].get("e2ee")
            if not isinstance(form, Mapping) or not isinstance(
                form.get("instances"), list
            ):
                continue
            at = self._at(outcome)
            for verdict in form["instances"]:
                entry = {
                    "evidence_call_id": data["call_id"],
                    "instance_id": verdict["instance_id"],
                    "e2e_pubkey_sha256": verdict["e2e_pubkey_sha256"],
                    "verdict": verdict["verdict"],
                    "seq": outcome["seq"],
                    "recheck": {},
                    "result": None,
                }
                self.instances[(data["call_id"], verdict["instance_id"])] = entry
                named = verdict["measurements_call_id"]
                if named is not None and named != attestation["measurements_call_id"]:
                    self._fail(
                        f"instance {verdict['instance_id']}'s verdict names another "
                        "measurement list than the run's",
                        at,
                    )
                if verdict["verdict"] != "pass":
                    continue
                checks = self._recheck(accept, outcome, verdict)
                entry["recheck"] = checks
                results = {result for result, _ in checks.values()}
                entry["result"] = (
                    "fail"
                    if "fail" in results
                    else "unproven" if "unproven" in results else "pass"
                )
                if entry["result"] != "pass":
                    lines = "; ".join(
                        f"{name}: {detail}"
                        for name, (result, detail) in checks.items()
                        if result != "pass"
                    )
                    finding = (
                        f"the runner passed instance {verdict['instance_id']}, but its recorded "
                        f"evidence does not recompute ({lines})"
                    )
                    if entry["result"] == "fail":
                        self._fail(finding, at)
                    else:
                        self._unproven(finding, at)

    # one instance ------------------------------------------------------------------------------

    def _recheck(
        self, accept: Mapping[str, Any], outcome: Mapping[str, Any], verdict: Any
    ) -> dict:
        """J13's recomputation of a passed instance: ``{check: (result, detail)}`` for I1, I2,
        I4, I5 (its key hash), I6, I7 and the collateral calls' record."""
        out: dict = {}
        data = accept["data"]
        e2ee = data["e2ee"]
        instance_id = verdict["instance_id"]
        chute_route = e2ee["instance_id"] is None
        nonce = e2ee["nonce"]
        out["I2"] = self._nonce(data, e2ee, instance_id, chute_route)
        document, problem = self._document(outcome, instance_id, chute_route)
        out["I1"], key = self._listing(
            verdict, outcome["seq"], e2ee, problem, chute_route
        )
        quote, raw = None, b""
        if document is not None:
            try:
                _require(
                    document.get("tee_type") in (None, "tdx"),
                    "the evidence is not TDX evidence",
                )
                raw = base64.b64decode(document.get("quote"), validate=True)
                quote = tdx_quote_fields(raw)
            except (SessionError, TypeError, ValueError) as exc:
                problem = ("fail", f"the evidence quote is refused: {exc}")
        if quote is None:
            for name in ("I4", "I5", "I6", "I7"):
                out[name] = problem
        else:
            if verdict["quote_sha256"] != sha256_hex(raw):
                out["I4"] = (
                    "fail",
                    "the verdict names another quote than the evidence's",
                )
            elif key is None:
                listed = "unproven" if out["I1"][0] == "unproven" else "fail"
                out["I4"] = (listed, "no listed key to bind (I1)")
            elif quote["report_data"][:32] != model_key_binding(nonce, key):
                out["I4"] = (
                    "fail",
                    "REPORTDATA[0:32] is not sha256(nonce + the listed key)",
                )
            else:
                out["I4"] = (
                    "pass",
                    "REPORTDATA[0:32] binds the run's nonce and the listed key",
                )
            out["I5"] = self._responder(document, quote)
            row, out["I6"] = self._measurement(quote, verdict)
            if row is None and out["I6"][0] == "unproven":
                out["I7"] = ("unproven", "no measurement row gives the GPU count (I6)")
            else:
                out["I7"] = self._gpu(
                    verdict, document, quote, row, outcome["seq"], data
                )
        out["collateral"] = self._collateral(verdict, outcome["seq"])
        return {
            name: out[name]
            for name in ("I1", "I2", "I4", "I5", "I6", "I7", "collateral")
        }

    def _nonce(
        self,
        data: Mapping[str, Any],
        e2ee: Mapping[str, Any],
        instance_id: str,
        chute_route: bool,
    ) -> tuple:
        """I2: the fixed URL with the run's derived nonce (``model_evidence_nonce`` over the
        runner session and the chute id, or the instance id for the per-instance route).
        """
        name = e2ee["chute_id"] if chute_route else e2ee["instance_id"]
        session = self._session()
        try:
            expected = model_evidence_nonce(session, name) if session else None
        except SessionError:
            expected = None
        url = (
            chute_evidence_url(e2ee["chute_id"], e2ee["nonce"])
            if chute_route
            else instance_evidence_url(e2ee["instance_id"], e2ee["nonce"])
        )
        if expected is None:
            return "fail", "the runner session gives no evidence nonce"
        if data["url"] != url:
            return "fail", "the evidence call's URL is not the fixed one with its nonce"
        if not chute_route and e2ee["instance_id"] != instance_id:
            return "fail", "the per-instance evidence was asked for another instance"
        if e2ee["nonce"] != expected:
            return "fail", "the evidence was asked with another nonce than the run's"
        return "pass", "the evidence was asked with the run's derived nonce"

    def _document(
        self, outcome: Mapping[str, Any], instance_id: str, chute_route: bool
    ) -> tuple:
        """``(evidence document, None)`` for the instance, or ``(None, (result, detail))``."""
        body = self.body(outcome["data"]["response_sha256"])
        if body is None:
            return None, ("unproven", "the evidence bytes are not in the view")
        try:
            value = _json_body(body, "the evidence answer", MAX_EVIDENCE_BYTES)
        except SessionError as exc:
            return None, ("fail", str(exc))
        if chute_route:
            entries = value.get("evidence") if isinstance(value, dict) else None
            if not isinstance(entries, list):
                return None, ("fail", "the chute evidence has no evidence list")
            named = [
                entry
                for entry in entries
                if isinstance(entry, dict) and entry.get("instance_id") == instance_id
            ]
            if len(named) != 1:
                return None, (
                    "fail",
                    f"the chute evidence has {len(named)} entries naming the instance",
                )
            return named[0], None
        if not isinstance(value, dict) or value.get("instance_id") not in (
            None,
            instance_id,
        ):
            return None, ("fail", "the evidence document does not name the instance")
        return value, None

    def _listing(
        self,
        verdict: Any,
        before: int,
        e2ee: Mapping[str, Any],
        problem: Any,
        chute_route: bool,
    ) -> tuple:
        """I1: ``(check, key)``: the model list's chute, a completed listing of that chute before
        the verdict naming the instance with the verdict's key, and (chute route) an entry of
        the chute's evidence naming the instance."""
        if self.chute_id is None:
            return ("fail", "the model list names no chute for the model"), None
        if e2ee["chute_id"] != self.chute_id:
            return (
                "fail",
                "the evidence was asked for another chute than the model's",
            ), None
        pair = self.completed(
            verdict["listing_call_id"], "e2e_instances", before=before
        )
        if pair is None:
            return (
                "fail",
                "the verdict's listing is not a completed e2e_instances call before it",
            ), None
        listing, answer = pair
        if (
            listing["data"]["url"] != e2e_instances_url(self.chute_id)
            or listing["data"]["e2ee"]["chute_id"] != self.chute_id
        ):
            return (
                "fail",
                "the listing was asked for another chute than the model's",
            ), None
        body = self.body(answer["data"]["response_sha256"])
        if body is None:
            return ("unproven", "the listing's bytes are not in the view"), None
        try:
            listed = parse_model_listing(body)
        except SessionError as exc:
            return ("fail", f"the recorded listing is refused: {exc}"), None
        key = listed.get(verdict["instance_id"])
        if key is None:
            return ("fail", "the listing does not name the instance"), None
        if sha256_hex(base64.b64decode(key)) != verdict["e2e_pubkey_sha256"]:
            return ("fail", "the verdict names another key than the listed one"), key
        if chute_route and problem is not None and problem[0] == "fail":
            return problem, key
        return (
            "pass",
            "the listing of the model's chute names the instance and its key",
        ), key

    def _responder(
        self, document: Mapping[str, Any], quote: Mapping[str, Any]
    ) -> tuple:
        """I5's key hash: REPORTDATA[32:64] is the sha256 of the certificate's DER
        SubjectPublicKeyInfo (the offline check verifies its signature over the attested body)."""
        text = document.get("certificate")
        if not isinstance(text, str):
            return "fail", "the evidence names no certificate"
        try:
            der = base64.b64decode(text, validate=True)
            spki = (
                x509.load_der_x509_certificate(der)
                .public_key()
                .public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
        except (TypeError, ValueError, UnsupportedAlgorithm):
            return "fail", "the evidence certificate is not a DER certificate"
        if quote["report_data"][32:] != hashlib.sha256(spki).digest():
            return (
                "fail",
                "REPORTDATA[32:64] is not the sha256 of the certificate's key",
            )
        return "pass", "REPORTDATA[32:64] binds the evidence certificate's key"

    def _measurement(self, quote: Mapping[str, Any], verdict: Any) -> tuple:
        """I6: ``(row, check)``: the first row of the run's list the quote matches, the row the
        verdict names."""
        if self.rows is None:
            return None, self.rows_problem
        row = matching_measurement(self.rows, quote)
        if row is None:
            return None, ("fail", "MRTD and RTMR0-3 match no row of the run's list")
        identity = {
            "name": row["name"],
            "version": row["version"],
            "fingerprint": row["fingerprint"],
        }
        if verdict["measurement"] != identity:
            return row, (
                "fail",
                "the verdict names another row than the first the quote matches",
            )
        return row, (
            "pass",
            f"MRTD and RTMR0-3 equal row {row['name']!r} of the run's list",
        )

    def _gpu(
        self,
        verdict: Any,
        document: Mapping[str, Any],
        quote: Mapping[str, Any],
        row: Any,
        before: int,
        evidence: Mapping[str, Any],
    ) -> tuple:
        """I7 under the rule for the GPUs' architecture (``GPU_MODE_BY_ARCHITECTURE``:
        ``ppcie-per-gpu`` for HOPPER, ``nvle`` for BLACKWELL, no rule for any other or a mix):
        the GPU evidence, NVIDIA's answer to the recorded request for it and the recorded key
        set. ``nvle`` takes exactly the row's ``gpu_count`` GPUs, each signing MPT, or the
        one-GPU form: exactly one GPU signing SPT (OPAQUE_DATA_VERSION >= 1, not 0xaa), the
        verdict naming the row's count (shared wave 4.1). One GPU where the row's count is not 1
        is read as the one-GPU form, and so is one GPU signing SPT where it is 1."""
        gpus = document.get("gpu_evidence")
        if not isinstance(gpus, list) or not all(isinstance(gpu, dict) for gpu in gpus):
            return "fail", "the evidence's gpu_evidence is not a list of objects"
        count = len(gpus)
        gpu = verdict["gpu"]
        if verdict["gpu_count"] != count:
            return (
                "fail",
                f"the verdict counts {verdict['gpu_count']} GPUs; the evidence has {count}",
            )
        if row is None:
            return "fail", "no measurement row gives the GPU count (I6)"
        if not gpus:
            return "fail", "the evidence carries no GPU"
        architecture = gpus[0].get("arch")
        if not isinstance(architecture, str) or any(
            entry.get("arch") != architecture for entry in gpus
        ):
            return (
                "fail",
                "the GPUs do not name one architecture (a mix or a missing one has no rule)",
            )
        rule = GPU_MODE_BY_ARCHITECTURE.get(architecture)
        if rule is None:
            return (
                "fail",
                f"no GPU rule takes architecture {ascii(architecture)[:40]} (HOPPER: "
                f"{PPCIE_PER_GPU_MODE}, BLACKWELL: {NVLE_MODE})",
            )
        if gpu["mode"] != rule:
            return (
                "fail",
                f"the runner applied mode {gpu['mode']}; the rule for {architecture} GPUs is "
                f"{rule}",
            )
        single = (
            rule == NVLE_MODE
            and count == 1
            and (row["gpu_count"] != 1 or _signs_spt(gpus[0]))
        )
        if single:
            if not 1 <= row["gpu_count"] == gpu["expected_gpu_count"]:
                return (
                    "fail",
                    f"the verdict's expected GPU count {gpu['expected_gpu_count']} is not the "
                    f"row's {row['gpu_count']}",
                )
        elif not 1 <= count == row["gpu_count"] == gpu["expected_gpu_count"]:
            return (
                "fail",
                f"{count} GPUs where the rule takes exactly the row's {row['gpu_count']}"
                + (
                    " signing MPT, or exactly 1 signing SPT"
                    if rule == NVLE_MODE
                    else ""
                ),
            )
        if not {name.lower() for name in row["expected_gpus"]} & set(
            ARCHITECTURE_GPUS[architecture]
        ):
            return (
                "fail",
                f"the matched row expects no {architecture.capitalize()} GPU",
            )
        if (
            gpu["switch_evidence"] != "absent"
            or gpu["claims_version"] != NRAS_CLAIMS_VERSION
        ):
            return (
                "fail",
                "the verdict's switch evidence or claims version is not the rule's",
            )
        for index, entry in enumerate(gpus):
            try:
                _require(isinstance(entry.get("certificate"), str), "a certificate")
                mode = gpu_report_mode(
                    base64.b64decode(entry.get("evidence"), validate=True)
                )
            except (SessionError, TypeError, ValueError) as exc:
                return "fail", f"GPU {index}'s report is refused: {exc}"
            versioned = (mode["opaque_data_version"] or 0) >= 1
            if single:
                flag = mode["feature_flag"]
                if not versioned:
                    return (
                        "fail",
                        f"GPU {index} signs no OPAQUE_DATA_VERSION >= 1, so no single-GPU "
                        "passthrough mode (SPT) is read from it",
                    )
                if flag != FEATURE_FLAG_SPT:
                    signed = FEATURE_FLAG_NAMES.get(
                        flag, "none" if flag is None else flag
                    )
                    return (
                        "fail",
                        f"GPU {index} signs FEATURE_FLAG {signed}, not SPT: one Blackwell GPU "
                        f"where the row has {row['gpu_count']} takes single-GPU passthrough mode",
                    )
                if mode["protected_pcie_status"] == PROTECTED_PCIE_ON:
                    return (
                        "fail",
                        f"GPU {index} signs SPT with PROTECTED_PCIE_STATUS 0xaa",
                    )
            if rule == PPCIE_PER_GPU_MODE and (
                mode["feature_flag"] != FEATURE_FLAG_PPCIE
                or not versioned
                or mode["protected_pcie_status"] != PROTECTED_PCIE_ON
            ):
                return (
                    "fail",
                    f"GPU {index} does not sign Protected-PCIe mode (PPCIE, 0xaa)",
                )
            if (
                rule == NVLE_MODE
                and not single
                and (
                    mode["feature_flag"] != FEATURE_FLAG_MPT
                    or not versioned
                    or mode["protected_pcie_status"] == PROTECTED_PCIE_ON
                )
            ):
                return (
                    "fail",
                    f"GPU {index} does not sign multi-GPU passthrough mode (MPT, not 0xaa)",
                )
        if len({entry["certificate"] for entry in gpus}) != count:
            return "fail", "two GPUs carry one certificate"
        nonce = quote["report_data"][:32].hex()
        call = self.completed(verdict["gpu_call_id"], "gpu_verdict", before=before)
        keys = self.completed(verdict["gpu_keys_call_id"], "gpu_keys", before=before)
        if call is None or keys is None:
            return (
                "fail",
                "the verdict's NRAS or key set call is not a completed one before it",
            )
        sent, answer = call
        named = sent["data"]["e2ee"]
        if (
            sent["data"]["url"] != NRAS_ATTEST_URL
            or keys[0]["data"]["url"] != NRAS_JWKS_URL
            or named["chute_id"] != self.chute_id
            or named["instance_id"] != verdict["instance_id"]
            or named["evidence_call_id"] != evidence["call_id"]
            or named["nonce"] != nonce
        ):
            return (
                "fail",
                "the NRAS calls are not the fixed ones for this instance and nonce",
            )
        request = self.body(sent["data"]["request_sha256"])
        reply = self.body(answer["data"]["response_sha256"])
        jwks_body = self.body(keys[1]["data"]["response_sha256"])
        if request is None or reply is None or jwks_body is None:
            return "unproven", "the NRAS request, answer or key set is not in the view"
        try:
            expected = {
                "nonce": nonce,
                "evidence_list": [
                    {"evidence": entry["evidence"], "certificate": entry["certificate"]}
                    for entry in gpus
                ],
                "arch": architecture,
                "claims_version": NRAS_CLAIMS_VERSION,
            }
            _require(
                _json_body(request, "the NRAS request", MAX_NRAS_BYTES) == expected,
                "the NRAS request is not this instance's GPU evidence under its nonce",
            )
            jwks = _json_body(jwks_body, "NRAS's key set", MAX_NRAS_BYTES)
            overall, detached = parse_nras_answer(reply)
            now = _wall_us(answer["wall_time"]) // 10**6
            top = verify_nras_token(overall, jwks, now=now)
            claims = top["claims"]
            names = {f"GPU-{index}" for index in range(count)}
            _require(
                claims.get("x-nvidia-ver") == NRAS_CLAIMS_VERSION,
                f"the overall token's claims version is not {NRAS_CLAIMS_VERSION}",
            )
            _require(
                claims.get("iss") == NRAS_ISSUER,
                "the overall token's issuer is not NRAS",
            )
            _require(
                claims.get("eat_nonce") == nonce,
                "the overall token names another nonce",
            )
            _require(
                claims.get("x-nvidia-overall-att-result") is True,
                "NVIDIA's overall verdict is not true",
            )
            _require(
                top["kid"] == gpu["token_kid"], "the verdict names another token key"
            )
            submods = claims.get("submods")
            _require(
                isinstance(submods, dict)
                and set(submods) == names
                and set(detached) == names,
                f"NVIDIA's answer does not cover exactly the {count} GPUs sent",
            )
            for name, token in sorted(detached.items()):
                _require(
                    submods[name]
                    == ["DIGEST", ["SHA-256", sha256_hex(token.encode("ascii"))]],
                    f"the overall token's digest of {name} is not its token's",
                )
                device = verify_nras_token(token, jwks, now=now)["claims"]
                _require(
                    device.get("iss") == NRAS_ISSUER
                    and device.get("eat_nonce") == nonce,
                    f"{name}'s token names another issuer or nonce",
                )
                _require(
                    device.get("x-nvidia-gpu-attestation-report-nonce-match") is True,
                    f"NVIDIA did not match {name}'s report to the nonce",
                )
        except _X509_UNREADABLE as exc:
            # SessionError, and anything ``cryptography`` raises on a body it cannot read
            # (DuplicateExtension and UnsupportedGeneralNameType included): a recorded answer or
            # key set J13 cannot verify fails I7, never the evaluator.
            return "fail", f"NVIDIA's verdict does not verify: {exc}"
        if single:
            # A pod on 1 of its TDX VM's GPUs (module docstring): a row of more names the shared
            # VM, a row of 1 its own count.
            shared = (
                f"shared VM: 1 of {row['gpu_count']} GPUs attested"
                if row["gpu_count"] != 1
                else "1 GPU, the row's count"
            )
            return (
                "pass",
                "NVIDIA's verdict on the one Blackwell GPU, signing single-GPU passthrough mode "
                f"(SPT), verifies under the recorded key set (mode {NVLE_MODE}, {shared}, switch "
                "evidence absent)",
            )
        if rule == NVLE_MODE:
            return (
                "pass",
                f"NVIDIA's verdict on each of {count} Blackwell GPUs signing MPT verifies under "
                f"the recorded key set (mode {NVLE_MODE}, switch evidence absent)",
            )
        return (
            "pass",
            f"NVIDIA's verdict on each of {count} Protected-PCIe GPUs verifies under the recorded "
            "key set (switch evidence absent)",
        )

    def _collateral(self, verdict: Any, before: int) -> tuple:
        """The collateral calls the verdict names: completed Intel PCS calls before it, each body
        in the canonical collateral form of its own call (the offline check runs Intel DCAP over
        them)."""
        for call_id in verdict["collateral_call_ids"]:
            pair = self.completed(call_id, "collateral", before=before)
            if pair is None:
                return (
                    "fail",
                    f"collateral call {call_id} is not a completed call before the verdict",
                )
            accept, outcome = pair
            body = self.body(outcome["data"]["response_sha256"])
            if body is None:
                return "unproven", "a collateral body is not in the view"
            try:
                document = parse_collateral_response(body)
            except SessionError as exc:
                return "fail", f"collateral call {call_id}'s body is refused: {exc}"
            if (
                document["url"] != accept["data"]["url"]
                or document["http_status"] != 200
            ):
                return "fail", f"collateral call {call_id}'s body is another call's"
        return (
            "pass",
            "the collateral calls are recorded, and the offline check runs Intel DCAP over them",
        )

    # one row -----------------------------------------------------------------------------------

    def chat(self, accept: Mapping[str, Any], outcome: Any) -> tuple | None:
        """A chat call of the trial: None, or ``(result, reason, first_mismatch)``. Every
        encrypted call names a passed instance verified before it and that instance's key; a
        completed one decrypted to a chat completion naming the run's model (I8)."""
        data = accept["data"]
        e2ee = data.get("e2ee")
        at = self._at(accept)
        if e2ee is None:
            return "fail", "a chat call on the plaintext route", at
        if data["url"] != E2EE_INVOKE_URL:
            return "fail", "an encrypted chat call not sent to Chutes' invoke URL", at
        if self.chute_id is None or e2ee["chute_id"] != self.chute_id:
            return (
                "fail",
                "an encrypted chat call to another chute than the model's",
                at,
            )
        entry = self.instances.get((e2ee["evidence_call_id"], e2ee["instance_id"]))
        if entry is None or entry["seq"] >= accept["seq"]:
            return (
                "fail",
                "an encrypted chat call names no verdict recorded before it",
                at,
            )
        if entry["verdict"] != "pass":
            return (
                "fail",
                "a chat call encrypted to an instance the runner did not pass",
                at,
            )
        if entry["e2e_pubkey_sha256"] != e2ee["e2e_pubkey_sha256"]:
            return (
                "fail",
                "a chat call encrypted to another key than the verified one",
                at,
            )
        if entry["result"] == "fail":
            return (
                "fail",
                "a chat call encrypted to an instance whose evidence fails",
                at,
            )
        if entry["result"] == "unproven":
            return "unproven", "the instance's evidence is not in the view", at
        if outcome is None or outcome["observer"] != "runner":
            return None
        result = outcome["data"]
        if result["status"] != "completed":
            return None
        form = result.get("e2ee")
        if not isinstance(form, Mapping) or form.get("aead") != "ok":
            return (
                "fail",
                "a completed encrypted chat call that was not decrypted",
                self._at(outcome),
            )
        if form.get("response_model") != self.model:
            return (
                "fail",
                "the reply names another model than the run's (I8)",
                self._at(outcome),
            )
        body = self.body(result["response_sha256"])
        if body is None:
            if self.check.by_rule(
                MODEL_RESPONSE_KINDS["chat"],
                result["response_sha256"],
                result["response_bytes"],
            ):
                return (
                    "withheld",
                    "the decrypted reply is withheld by rule from this export",
                    self._at(outcome),
                )
            return (
                "unproven",
                "the decrypted reply is not in the view",
                self._at(outcome),
            )
        try:
            value = _json_body(body, "the decrypted reply", MAX_REPLY_BYTES)
        except SessionError:
            value = None
        if (
            not isinstance(value, dict)
            or value.get("object") != CHAT_COMPLETION
            or value.get("model") != self.model
        ):
            return (
                "fail",
                "the stored reply is not a chat completion naming the run's model (I8)",
                self._at(outcome),
            )
        return None

    def scope(self, trial_id: str | None) -> tuple:
        """J13's ``(result, first_mismatch)`` for a trial, or for the run (``trial_id`` None)."""
        if self.not_applicable:
            return "not_applicable", None
        found = next((item for item in self.failures if item[0] == "fail"), None)
        if found is not None:
            return "fail", found[2]
        open_ = next((item for item in self.failures if item[0] == "unproven"), None)
        held = None
        if trial_id is not None and self.required:
            for accept, outcome in _model_calls(self.check.records, trial_id):
                if accept["data"]["purpose"] != "chat":
                    continue
                item = self.chat(accept, outcome)
                if item is None:
                    continue
                if item[0] == "fail":
                    return "fail", item[2]
                if item[0] == "withheld":
                    held = held or item
                else:
                    open_ = open_ or item
        if open_ is not None:
            return "unproven", open_[2]
        if held is not None:
            # Every check passed but a reply the export withholds by rule.
            return "withheld", held[2]
        return "pass", None

    def detail(self) -> dict:
        trials = {trial_id: self.scope(trial_id) for trial_id in self.check.trials}
        return {
            "provider": self.provider,
            "model": self.model,
            "required": self.required,
            "chute_id": self.chute_id,
            "decision": self.decision,
            "attestation": (
                dict(self.attestation) if self.attestation is not None else None
            ),
            "run": self.scope(None)[0],
            "trials": {trial_id: result for trial_id, (result, _) in trials.items()},
            "findings": [
                {"result": result, "reason": reason, "first_mismatch": at}
                for result, reason, at in self.failures
            ],
            "instances": [
                {
                    "evidence_call_id": entry["evidence_call_id"],
                    "instance_id": entry["instance_id"],
                    "verdict": entry["verdict"],
                    "result": entry["result"],
                    "recheck": {
                        name: {"result": result, "detail": text}
                        for name, (result, text) in entry["recheck"].items()
                    },
                }
                for entry in self.instances.values()
            ],
        }


def model_attestation_detail(view: Mapping[str, Any]) -> dict | None:
    """J13's reading of a view, with reasons (the report states results and positions only):
    None when J13 has no row for the run (``_Check.j13_applies``); otherwise ``{provider, model,
    required, chute_id, decision, attestation, run, trials {trial_id: result}, findings [{result,
    reason, first_mismatch}], instances [{evidence_call_id, instance_id, verdict, result,
    recheck {I1, I2, I4, I5, I6, I7, collateral: {result, detail}}}]}``. ``run`` is the result of
    the run's own row as a run without trials states it; each trial's adds its chat calls.
    """
    check = _Check(view)
    if not check.j13_applies():
        return None
    return check.attestation.detail()


# --- the one evaluator: crosscheck(view) -> report -----------------------

VIEW_SCHEMA = "chutes.sandbox-crosscheck-view.v1"
# J13 (the attested-inference rule): a trial rule of run spec v3 model runs only
# (``_Check.j13_applies``), so a run spec v1 or v2 report and an oracle run's report state exactly
# the rules they stated before it.
#
# J15 and J16 (shared wave 5) are trial rules of run spec v5 only (``_Check.v5``): QA's offline
# checks and the separate verifier's artifact binding. A run spec v1-v4 report has no row of
# either.
RULES = (
    "J1",
    "J2",
    "J3",
    "J4",
    "J5",
    "J6",
    "J7",
    "J8",
    "J9",
    "J10",
    "J11",
    "J12",
    "J13",
    "J14",
    "J15",
    "J16",
)
RUN_RULES = ("J8", "J11", "J12", "J14")
V5_RULES = ("J15", "J16")
J15_TEXT = (
    "QA answer keys never reached the run's model, "
    "and every grade is bound to its reply and key"
)
J16_TEXT = "artifacts graded in a separate grader TD from the task's verifier image"
RULE_TEXTS = {"J15": J15_TEXT, "J16": J16_TEXT}
# J12: run spec v2 signs the caller's requested TEE and the resolved one.
# A run spec v1 report has no J12 row (``_Check.j12_applies``).
RUN_SPEC_SCHEMA = "chutes.sandbox-run-spec.v1"
RUN_SPEC_SCHEMA_V2 = "chutes.sandbox-run-spec.v2"
# J14: run spec v3 is v2 plus the signed ``boundary``. A run spec v1 or
# v2 report has no J14 row (``_Check.j14_applies``).
RUN_SPEC_SCHEMA_V3 = "chutes.sandbox-run-spec.v3"
# The OpenShell variant (shared wave 2): run spec v4 is v3 plus ``sandbox_variant: "openshell"``
# and ``openshell {policy_template_sha256, run_relay_profile_sha256}``. Its TDs are session v5 (the
# runner and the agents; no grader: every trial is graded in its agent's TD), J12 and J14 hold it
# to that, and J5 checks each agent TD's plan v2, provider and relay against the spec and the
# runner. v1-v3 reports are unchanged.
RUN_SPEC_SCHEMA_V4 = "chutes.sandbox-run-spec.v4"
# Shared wave 5: run spec v5 is the standard spec (v3) with ``parallel_trials`` 1-20, the QA
# harness (``set.qa``, item tasks, ``qa`` {samples, sampling, judge, parallel_calls,
# calls_per_minute}, no sandbox members), the separate verifier and AutomationBench's agent, and
# the set's ``agents``, and an optional ``billing`` (``run_spec_v5_refusal``). Its TDs are the
# standard ones: the runner's session v4 and v4 sandbox sessions. J12, J13 and J14 apply as to
# v3; J15 and J16 are its own.
RUN_SPEC_SCHEMA_V5 = "chutes.sandbox-run-spec.v5"
# Run specs v6-v9 carry the shapes of v5, v4, v2 and v3 with the phase budget's session start under
# the key ``session_start``. Every shape still emitted has its own id, and no id changes meaning:
# producers emit v6 (standard and QA runs), v7 (the OpenShell variant), v8 (v2's shape) and v9 (v3's
# shape); v1-v5 are verified as stored, each bound by its sha256 in the run's signed chain. The
# module checks no phase key, so an id takes exactly its shape's rules (``run_spec_shape``).
RUN_SPEC_SCHEMA_V6 = "chutes.sandbox-run-spec.v6"
RUN_SPEC_SCHEMA_V7 = "chutes.sandbox-run-spec.v7"
RUN_SPEC_SCHEMA_V8 = "chutes.sandbox-run-spec.v8"
RUN_SPEC_SCHEMA_V9 = "chutes.sandbox-run-spec.v9"
# Schema id -> (the shape it carries, emitted by producers).
RUN_SPEC_VERSIONS = {
    RUN_SPEC_SCHEMA: (RUN_SPEC_SCHEMA, False),
    RUN_SPEC_SCHEMA_V2: (RUN_SPEC_SCHEMA_V2, False),
    RUN_SPEC_SCHEMA_V3: (RUN_SPEC_SCHEMA_V3, False),
    RUN_SPEC_SCHEMA_V4: (RUN_SPEC_SCHEMA_V4, False),
    RUN_SPEC_SCHEMA_V5: (RUN_SPEC_SCHEMA_V5, False),
    RUN_SPEC_SCHEMA_V6: (RUN_SPEC_SCHEMA_V5, True),
    RUN_SPEC_SCHEMA_V7: (RUN_SPEC_SCHEMA_V4, True),
    RUN_SPEC_SCHEMA_V8: (RUN_SPEC_SCHEMA_V2, True),
    RUN_SPEC_SCHEMA_V9: (RUN_SPEC_SCHEMA_V3, True),
}
RUN_SPEC_SCHEMAS_EMITTED = tuple(
    schema for schema, (_shape, emitted) in RUN_SPEC_VERSIONS.items() if emitted
)
# The TDs' session version under each shape (J12 and J14); run spec v1 has none.
_SHAPE_SESSION_SCHEMAS = {
    RUN_SPEC_SCHEMA_V2: "chutes.sandbox-session.v3",
    RUN_SPEC_SCHEMA_V3: "chutes.sandbox-session.v4",
    RUN_SPEC_SCHEMA_V4: "chutes.sandbox-session.v5",
    RUN_SPEC_SCHEMA_V5: "chutes.sandbox-session.v4",
}
RUN_SESSION_SCHEMAS = {
    schema: _SHAPE_SESSION_SCHEMAS[shape]
    for schema, (shape, _emitted) in RUN_SPEC_VERSIONS.items()
    if shape in _SHAPE_SESSION_SCHEMAS
}


def run_spec_shape(spec: Any) -> str | None:
    """The shape a run spec carries (``RUN_SPEC_VERSIONS``): the schema id of the version whose
    rules it takes; None for a value that is not a run spec of a known schema."""
    if not isinstance(spec, Mapping):
        return None
    entry = RUN_SPEC_VERSIONS.get(spec.get("schema"))
    return entry[0] if entry is not None else None

# The grading modes run spec v3 and v4 sign (v5 signs every one of ``GRADING_MODES``).
GRADING_MODES_V3 = ("shared", "patch_transfer")
PARALLEL_TRIALS_MAX_V5 = 20
SET_AGENTS_MAX = 8
_SET_AGENT = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
RUN_SPEC_V5_REFUSALS = (
    "harness_mode_mismatch",
    "agent_not_for_harness",
    "agent_not_allowed",
    "members_not_for_harness",
    "qa_block_mismatch",
    "grader_image_missing",
    "billing_mismatch",
    "parallel_trials_out_of_range",
    "trial_rerun_mismatch",
)
# Run spec v5's optional ``billing``: which account pays for the run's model calls, evidence
# for verify and the export, never a credential. Present only for a run whose calls a Chutes
# account pays (a Chutes model run, or a QA run whose judge is Chutes, shared wave 6):
# ``{"provider": "chutes", "account": <a salted commitment to the signed-in user's Chutes user
# id>}``, ``c1:`` followed by the lowercase hex sha256 of the run's 32-byte salt and the user id
# (the salt and the id reach only the run's owner, so a public export shows that a Chutes account
# was billed, not which); absent for a run with no Chutes call (its account is not known) and an
# oracle run. The module checks the form only: a token-shaped string is still a string, so a
# producer checks that it writes the commitment and never a credential, token or key.
BILLING_KEYS = ("provider", "account")
BILLING_PROVIDERS = ("chutes",)
_BILLING_ACCOUNT = re.compile(r"[\x21-\x7e]{1,128}")
TEE_REQUESTS = TEE_TYPES_V3 + ("any",)
RULE_RESULTS = ("pass", "fail", "unproven", "not_applicable")
REPORT_STATES = ("pending", "pass", "fail", "incomplete")
DEADLINE_SKEW_SECONDS = 60
_WALL_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def _wall_us(text: str) -> int:
    moment = datetime.strptime(text, _WALL_FORMAT).replace(tzinfo=timezone.utc)
    return (moment - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(
        microseconds=1
    )


def _td_prefix(session: Mapping[str, Any], entries: Sequence[Any]) -> list:
    """The signature-verified, linked prefix of a sandbox TD's v1, v3 or v4 chain (each record
    valid by ``validate_record``, or ``validate_record_v3`` for a v3 session and
    ``validate_record_v4`` for a v4 one), whatever its grammar: J4 counts over it and T is drawn
    from it.
    """
    out: list = []
    prev, digest = ZERO_SHA256, session_sha256(session)
    schema = session.get("schema")
    validate = (
        {
            SESSION_SCHEMA_V3: validate_record_v3,
            SESSION_SCHEMA_V4: validate_record_v4,
            SESSION_SCHEMA_V5: validate_record_v5,
        }.get(schema)
        if isinstance(schema, str)
        else None
    )
    for index, entry in enumerate(entries):
        try:
            record, signature = entry["record"], entry["signature"]
            if validate is not None:
                validate(record, session=session, mode="full")
            else:
                validate_record(record, sandbox_id=session["sandbox_id"])
            if (
                record["seq"] != index
                or record["prev_sha256"] != prev
                or record["session_sha256"] != digest
                or not verify_record_signature(
                    record, signature, session["keys"]["transcript_ed25519"]
                )
            ):
                break
            prev = record_link(record, signature)
        except (SessionError, KeyError, TypeError, ValueError):
            break
        out.append(record)
    return out


# SL-07's static runtime policies by storage mode (``sandbox_start_v1.json``
# ``runtime_policies``; the agent accepts only these) and its storage rule: ``tmpfs`` when the
# image's uncompressed size is at most 4 GiB, SL-14's ``image.uncompressed_bytes`` for a build,
# else 4 x the SL-18 import record's ``compressed_bytes``.
_RUNTIME_TMPFS = {
    "schema": RUNTIME_SCHEMA,
    "shape": "c3-standard-4",
    "app": {"cpu_millis": 3000, "memory_bytes": 10737418240, "pids_max": 4096},
    "storage": {"mode": "tmpfs", "tmpfs_bytes": 8589934592},
    "output": {"inline_bytes": 16777216, "stored_bytes": 67108864},
}
RUNTIME_POLICIES = {
    "tmpfs": _RUNTIME_TMPFS,
    "scratch": {**_RUNTIME_TMPFS, "storage": {"mode": "scratch", "tmpfs_bytes": 0}},
}
# The static policies by runtime schema: v1 (v1 sessions, kept for reading) and v2 (v3 sessions).
RUNTIME_POLICY_SETS = {
    RUNTIME_SCHEMA: RUNTIME_POLICIES,
    RUNTIME_SCHEMA_V2: RUNTIME_POLICIES_V2,
}
TMPFS_LIMIT_BYTES = 4 * 1024**3
IMPORT_SIZE_FACTOR = 4


def expected_runtime(
    identity: Mapping[str, Any],
    builds: Mapping[str, Any],
    imports: Mapping[str, Any],
    *,
    schema: str = RUNTIME_SCHEMA_V2,
) -> dict | None:
    """The session ``runtime`` block the spec implies for a task image identity (J5): the
    static policy of the storage mode SL-07's rule selects from the image size, read from the
    build record the identity names (only when its canonical sha256 is that
    ``build_record_sha256``) or from the import record it names. None when the size cannot be
    read. ``schema`` names the policy set: runtime policy v2 (v3 sessions, the default) or v1
    (``RUNTIME_SCHEMA``, v1 sessions)."""
    _require(
        isinstance(schema, str) and schema in RUNTIME_POLICY_SETS,
        "expected_runtime: schema is a runtime policy schema",
    )
    size = None
    try:
        if identity.get("kind") == "build":
            brs = identity.get("build_record_sha256")
            record = builds.get(brs)
            if isinstance(record, Mapping) and canonical_sha256(record) == brs:
                image = record.get("image")
                if isinstance(image, Mapping):
                    size = image.get("uncompressed_bytes")
        else:
            row = imports.get(identity.get("import_id"))
            compressed = (
                row.get("compressed_bytes") if isinstance(row, Mapping) else None
            )
            if type(compressed) is int:
                size = IMPORT_SIZE_FACTOR * compressed
    except (SessionError, TypeError):
        return None
    if type(size) is not int or size < 1:
        return None
    mode = "tmpfs" if size <= TMPFS_LIMIT_BYTES else "scratch"
    policy = RUNTIME_POLICY_SETS[schema][mode]
    return {
        "runtime_policy_sha256": canonical_sha256(policy),
        "storage_mode": mode,
        "tmpfs_bytes": policy["storage"]["tmpfs_bytes"],
    }


def _blob_sizes(blobs: Any) -> dict:
    """``{sha256: bytes}`` of the view's verified body availability (malformed entries
    dropped)."""
    if not isinstance(blobs, Mapping):
        return {}
    return {
        digest: size
        for digest, size in blobs.items()
        if isinstance(digest, str) and type(size) is int and size >= 0
    }


def verified_blobs(bodies: Any) -> dict:
    """``{sha256: bytes}`` of the body blobs whose actual bytes (base64 in ``bodies``,
    keyed by sha256) hash to their key: the availability ``check_run_bundle`` derives.
    """
    out: dict = {}
    if not isinstance(bodies, Mapping):
        return out
    for digest, text in bodies.items():
        try:
            raw = base64.b64decode(text, validate=True)
        except (TypeError, ValueError):
            continue
        if sha256_hex(raw) == digest:
            out[digest] = len(raw)
    return out


def collateral_present(collateral: Any) -> bool:
    """A TD's collateral, as the view states it (SL-10's ``collateral {fetched_at, source,
    documents_sha256}``; null when not captured)."""
    return (
        isinstance(collateral, Mapping)
        and isinstance(collateral.get("documents_sha256"), str)
        and _HEX64.fullmatch(collateral["documents_sha256"]) is not None
    )


def shared_member_id(session: Any) -> str | None:
    """The member a v4 ``shared_vm`` session, or a v5 gVisor one (shared wave 3), names
    (``boundary.member.member_id``), or None for any other session. A TD in a Shared VM has no
    quote of its own: its quote-stage evidence, its collateral included, is its member's.
   """
    if not isinstance(session, Mapping) or session.get("schema") not in (
        SESSION_SCHEMA_V4,
        SESSION_SCHEMA_V5,
    ):
        return None
    boundary = session.get("boundary")
    if not isinstance(boundary, Mapping) or boundary.get("mode") != "shared_vm":
        return None
    member_id = _dig(boundary, "member", "member_id")
    return member_id if isinstance(member_id, str) else None


def run_spec_v5_refusal(spec: Any) -> str | None:
    """None when a run spec v5's harness, grading mode, agent, set agents, members, QA blocks and
    ``parallel_trials`` cohere; else the first reason of ``RUN_SPEC_V5_REFUSALS``, in order:

    * ``harness_mode_mismatch``: ``qa`` without ``qa_runner`` or ``qa_runner`` without ``qa``;
      ``separate_verifier`` outside ``harbor``;
    * ``agent_not_for_harness``: a ``qa`` run's agent is ``direct`` or ``oracle``, ``direct`` is
      only a ``qa`` run's, ``automationbench-api`` only a ``harbor`` run's;
    * ``agent_not_allowed``: ``set.agents`` (1-8 distinct names) is present and a model run's
      agent is not in it (an oracle run is exempt);
    * ``members_not_for_harness``: ``limits.max_sandbox_members`` is 0 exactly for ``qa``;
    * ``qa_block_mismatch``: ``set.qa`` and ``qa`` are objects exactly for ``qa``; a ``direct``
      run's ``qa.judge`` is null exactly for a code method (``QA_METHODS`` less
      ``QA_JUDGED_METHODS``); ``qa.sampling`` and ``qa.judge.settings`` are
      ``qa_sampling_ok``'s form (integers only: no float anywhere in a run spec);
    * ``grader_image_missing``: a ``patch_transfer`` or ``separate_verifier`` task has no
      ``images.grader`` (the grader TD's image; the verifier image for a separate verifier);
    * ``billing_mismatch``: ``billing``, when present, is not exactly ``{provider, account}``
      with ``provider`` ``chutes`` (the spec model's provider, or a QA run's judge's) and
      ``account`` 1-128 printable ASCII characters without whitespace (``billing_ok``);
    * ``parallel_trials_out_of_range``: ``parallel_trials`` is 1-20, and 1 for ``qa``;
    * ``trial_rerun_mismatch`` (shared wave 6): ``trial_rerun_rule``, when present, is not one of
      ``TRIAL_RERUN_RULES``.

    The JSON schema checks the fields' shapes; this is the rule J14 adds for a run spec of v5's
    shape (v5 or v6, ``run_spec_shape``). Not such a spec: ``harness_mode_mismatch``."""
    if run_spec_shape(spec) != RUN_SPEC_SCHEMA_V5:
        return "harness_mode_mismatch"
    harness = _dig(spec, "set", "harness")
    mode = _dig(spec, "set", "grading_mode")
    agent = spec.get("agent")
    qa = harness == QA_HARNESS
    if (
        harness not in HARNESSES
        or mode not in GRADING_MODES
        or qa != (mode == QA_RUNNER)
        or (mode == SEPARATE_VERIFIER and harness != "harbor")
    ):
        return "harness_mode_mismatch"
    if (
        agent not in RUN_AGENTS
        or (qa and agent not in (DIRECT_AGENT, ORACLE_AGENT))
        or (agent == DIRECT_AGENT and not qa)
        or (agent == AUTOMATIONBENCH_AGENT and harness != "harbor")
    ):
        return "agent_not_for_harness"
    set_doc = spec.get("set")
    if isinstance(set_doc, Mapping) and "agents" in set_doc:
        agents = set_doc["agents"]
        if not (
            isinstance(agents, list)
            and 1 <= len(agents) <= SET_AGENTS_MAX
            and all(
                isinstance(name, str) and _SET_AGENT.fullmatch(name) is not None
                for name in agents
            )
            and len(set(agents)) == len(agents)
        ):
            return "agent_not_allowed"
        if agent != ORACLE_AGENT and agent not in agents:
            return "agent_not_allowed"
    members = _dig(spec, "limits", "max_sandbox_members")
    if type(members) is not int or (members == 0) != qa or members < 0:
        return "members_not_for_harness"
    set_qa, run_qa = _dig(spec, "set", "qa"), spec.get("qa")
    if qa:
        method = _dig(set_qa, "method")
        if (
            not isinstance(set_qa, Mapping)
            or not isinstance(run_qa, Mapping)
            or method not in QA_METHODS
            or (
                agent == DIRECT_AGENT
                and (run_qa.get("judge") is None) == (method in QA_JUDGED_METHODS)
            )
            or not qa_sampling_ok(run_qa.get("sampling"))
            or not (
                run_qa.get("judge") is None
                or qa_sampling_ok(_dig(run_qa, "judge", "settings"))
            )
        ):
            return "qa_block_mismatch"
    elif set_qa is not None or run_qa is not None:
        return "qa_block_mismatch"
    if mode in ("patch_transfer", SEPARATE_VERIFIER):
        tasks = spec.get("tasks")
        if not isinstance(tasks, list) or not all(
            isinstance(_dig(task, "images", "grader"), Mapping) for task in tasks
        ):
            return "grader_image_missing"
    if "billing" in spec and not billing_ok(spec["billing"], spec):
        return "billing_mismatch"
    parallel = spec.get("parallel_trials")
    if (
        type(parallel) is not int
        or not 1 <= parallel <= PARALLEL_TRIALS_MAX_V5
        or (qa and parallel != 1)
    ):
        return "parallel_trials_out_of_range"
    if "trial_rerun_rule" in spec and spec["trial_rerun_rule"] not in TRIAL_RERUN_RULES:
        return "trial_rerun_mismatch"
    return None


def billing_ok(billing: Any, spec: Any) -> bool:
    """Run spec v5 ``billing`` (``BILLING_KEYS``): ``provider`` ``chutes``, a provider the run's
    calls use (the spec model's, or, from shared wave 6, a QA run's judge's: an OpenRouter model's
    run whose judge is Chutes bills the judge's calls), and ``account`` the salted commitment to
    the Chutes user id (``c1:`` and 64 lowercase hex), 1-128 printable ASCII characters without
    whitespace. The form only: whether the string is the commitment and not a credential is the
    producer's check."""
    return (
        isinstance(billing, Mapping)
        and set(billing) == set(BILLING_KEYS)
        and billing["provider"] in BILLING_PROVIDERS
        and billing["provider"] in run_providers(spec)
        and isinstance(billing["account"], str)
        and _BILLING_ACCOUNT.fullmatch(billing["account"]) is not None
    )


def _json_sha256(value: Any) -> str:
    """sha256 of ``value``'s canonical JSON form (sorted keys, compact separators, ASCII, no NaN),
    with a float in Python's shortest ``repr``: ``canonical_sha256`` for a value without floats.
    A request's sampling may carry floats; its messages never do."""
    return sha256_hex(
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    )


def request_digests(body: Any) -> dict | None:
    """Shared wave 5: ``{messages_sha256, envelope_sha256}`` of a chat or judge request body (the
    stored ``model_request`` bytes, strict JSON): the digest of its ``messages`` (the QA pack's
    ``messages_sha256``: canonical JSON) and of the request object without ``messages`` (the
    exportable envelope), each by ``_json_sha256``. None when the body is not a JSON object with
    a ``messages`` list."""
    try:
        value = json.loads(
            bytes(body).decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_constant,
        )
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict) or not isinstance(value.get("messages"), list):
        return None
    try:
        return {
            "messages_sha256": _json_sha256(value["messages"]),
            "envelope_sha256": _json_sha256(
                {name: item for name, item in value.items() if name != "messages"}
            ),
        }
    except (TypeError, ValueError):
        return None


# Shared wave 5: a QA run's export withholds by rule the request body of every ``chat`` and
# ``judge`` call, every ``judge`` reply and, when the spec's ``replies_visible`` is not ``public``
# (the export is the one document served to the public share view and to the owner alike), every
# ``chat`` reply; a reply's ``delivered`` body goes with it. It lists each in ``qa_withheld``
# (``QA_WITHHELD_KEYS``), a request with its envelope (the request object without ``messages``,
# whose ``_json_sha256`` is the accept's ``envelope_sha256``) and its key order. Nothing else may
# be withheld: any other body the export does not carry is missing.
QA_WITHHELD_KEYS = ("sha256", "bytes", "kind", "call_id", "envelope", "key_order")
QA_WITHHELD_KINDS = ("model_request", "model_response", "model_delivered")
QA_REPLIES_WITHHELD = ("none", "owner")


def qa_withheld_rule(records: Sequence[Mapping[str, Any]], spec: Any) -> tuple:
    """``(allowed, others)`` over a QA run's verified runner records: ``allowed``
    ``{(kind, sha256): {call_id: (bytes, accept data)}}`` of the model-call bodies its export may
    withhold by rule (a ``chat`` or ``judge`` request whose accept carries its two digests, a
    ``judge`` reply, a ``chat`` reply under ``QA_REPLIES_WITHHELD``, and such a reply's delivered
    body), and ``others`` the ``(kind, sha256)`` of every other model-call body."""
    replies = _dig(spec, "set", "qa", "replies_visible") in QA_REPLIES_WITHHELD
    outcomes = _call_outcomes(records, "model_call")
    allowed: dict = {}
    others: set = set()
    for accept in records:
        if not (
            accept.get("observer") == "runner"
            and accept.get("op") == "model_call"
            and accept.get("stage") == "accept"
        ):
            continue
        data = accept["data"]
        purpose, call_id = data["purpose"], data["call_id"]
        bodies = [
            (
                "model_request",
                data["request_sha256"],
                data["request_bytes"],
                purpose in CHAT_PURPOSES and "envelope_sha256" in data,
            )
        ]
        outcome = outcomes.get(call_id)
        if outcome is not None and outcome["observer"] == "runner":
            result = outcome["data"]
            reply = purpose == JUDGE_PURPOSE or (purpose == "chat" and replies)
            if result["response_received"] and result["withheld"] is None:
                bodies.append(
                    (
                        MODEL_RESPONSE_KINDS[purpose],
                        result["response_sha256"],
                        result["response_bytes"],
                        reply,
                    )
                )
            delivered = result["delivered"]
            if delivered is not None:
                bodies.append(
                    ("model_delivered", delivered["sha256"], delivered["bytes"], reply)
                )
        for kind, sha, size, by_rule in bodies:
            if not isinstance(sha, str):
                continue
            if by_rule:
                allowed.setdefault((kind, sha), {})[call_id] = (size, data)
            else:
                others.add((kind, sha))
    return allowed, others


def _qa_envelope_bound(entry: Mapping[str, Any], data: Mapping[str, Any]) -> bool:
    """A withheld request's envelope: an object without ``messages`` whose ``_json_sha256`` is
    the accept's ``envelope_sha256``, and ``key_order`` its keys and ``messages``, each once.
    """
    envelope, order = entry["envelope"], entry["key_order"]
    if not (
        isinstance(envelope, Mapping)
        and "messages" not in envelope
        and isinstance(order, list)
        and all(isinstance(name, str) for name in order)
        and len(set(order)) == len(order)
        and set(order) == set(envelope) | {"messages"}
    ):
        return False
    try:
        return _json_sha256(dict(envelope)) == data.get("envelope_sha256")
    except (TypeError, ValueError):
        return False


def qa_withheld_key(entry: Any, allowed: Mapping[tuple, Any]) -> tuple | None:
    """``(kind, sha256)`` of a ``qa_withheld`` entry that holds by rule (``qa_withheld_rule``'s
    ``allowed``: its kind, digest, call and size; a request's envelope bound, a reply's
    ``envelope`` and ``key_order`` null), else None."""
    if not (isinstance(entry, Mapping) and set(entry) == set(QA_WITHHELD_KEYS)):
        return None
    kind, sha, size, call_id = (
        entry["kind"],
        entry["sha256"],
        entry["bytes"],
        entry["call_id"],
    )
    if not (
        kind in QA_WITHHELD_KINDS
        and isinstance(sha, str)
        and type(size) is int
        and isinstance(call_id, str)
    ):
        return None
    named = allowed.get((kind, sha), {}).get(call_id)
    if named is None or named[0] != size:
        return None
    if kind == "model_request":
        if not _qa_envelope_bound(entry, named[1]):
            return None
    elif entry["envelope"] is not None or entry["key_order"] is not None:
        return None
    return kind, sha


def qa_withheld_entry(
    kind: str, call_id: str, sha256: str, size: int, request: Any = None
) -> dict:
    """For an export's producer: one ``qa_withheld`` entry. A ``model_request`` entry
    takes the stored request bytes (``request``) for its envelope and key order; a reply's
    ``envelope`` and ``key_order`` are null. Raises ``SessionError`` for a request that is not a
    JSON object with a ``messages`` list."""
    entry = {
        "sha256": sha256,
        "bytes": size,
        "kind": kind,
        "call_id": call_id,
        "envelope": None,
        "key_order": None,
    }
    if kind == "model_request":
        try:
            value = json.loads(
                bytes(request).decode("utf-8"),
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_no_constant,
            )
        except (TypeError, ValueError) as exc:
            raise SessionError("a withheld request is strict JSON") from exc
        _require(
            isinstance(value, dict) and isinstance(value.get("messages"), list),
            "a withheld request is a JSON object with a messages list",
        )
        entry["envelope"] = {
            name: item for name, item in value.items() if name != "messages"
        }
        entry["key_order"] = list(value)
    return entry


def qa_rebuild_request(entry: Any, messages: Any) -> bytes | None:
    """``verify --qa-pack``: a withheld request rebuilt from its ``qa_withheld`` entry's
    envelope and the user's own ``messages``, in its ``key_order``, as the runner's gate
    serializes a request (compact JSON, ASCII, no NaN); None unless the bytes are the entry's
    sha256 and size. The verifier adds them to the view's ``bodies`` and checks again.
    """
    if not (
        isinstance(entry, Mapping)
        and set(entry) == set(QA_WITHHELD_KEYS)
        and entry["kind"] == "model_request"
    ):
        return None
    envelope, order = entry["envelope"], entry["key_order"]
    if not (
        isinstance(envelope, Mapping)
        and isinstance(order, list)
        and all(isinstance(name, str) for name in order)
        and len(set(order)) == len(order)
        and set(order) == set(envelope) | {"messages"}
    ):
        return None
    body = {
        name: (messages if name == "messages" else envelope[name]) for name in order
    }
    try:
        raw = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (TypeError, ValueError):
        return None
    if sha256_hex(raw) != entry["sha256"] or len(raw) != entry["bytes"]:
        return None
    return raw


_QA_SPACE = re.compile(r"\s+")


def qa_normal_form(text: str) -> str:
    """The QA key scan's normal form (equal to ``chutes_sandboxes.qa.graders.normalize_text``):
    NFKC, case-folded, whitespace runs collapsed to one space, trimmed."""
    return _QA_SPACE.sub(" ", unicodedata.normalize("NFKC", text).casefold()).strip()


def _strings_of(value: Any) -> list:
    """Every string in a decoded JSON value (object keys excluded), depth first."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [text for item in value.values() for text in _strings_of(item)]
    if isinstance(value, (list, tuple)):
        return [text for item in value for text in _strings_of(item)]
    return []


def qa_scan_hits(messages: Any, scan_strings: Sequence[str]) -> list:
    """Indexes of the (already normalized) scan strings found in the messages' strings, as the
    runner's scan reads them (``chutes_sandboxes.qa.graders.scan_hits`` over a request's
    ``messages``)."""
    haystack = "\x00".join(qa_normal_form(text) for text in _strings_of(messages))
    return [
        index
        for index, needle in enumerate(scan_strings)
        if isinstance(needle, str) and needle and needle in haystack
    ]


# The sampling a QA run's request may carry (the QA pack's ``check_sampling``: numbers, and
# ``reasoning_effort`` by name), so no text reaches a request outside its ``messages``. The run
# spec carries no float (it is hashed in integer-only canonical JSON), so a non-integer parameter is
# signed as ``<name>_micros``, the value times 10**6 exactly (``QA_SAMPLING_MICROS``), and an
# integer one under its own name (``QA_SAMPLING_INTEGERS``); each is an integer within its bounds.
# The runner sends ``<name>`` = micros / 10**6 as a JSON number.
QA_SAMPLING_NUMBERS = (
    "temperature",
    "top_p",
    "top_k",
    "min_p",
    "max_tokens",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "repetition_penalty",
)
QA_SAMPLING_INTEGERS = {
    "top_k": (-1, 1_000_000),
    "max_tokens": (1, 10_000_000),
    "seed": (0, 2**63 - 1),
}
QA_SAMPLING_MICROS = {
    "temperature": (0, 2_000_000),
    "top_p": (0, 1_000_000),
    "min_p": (0, 1_000_000),
    "presence_penalty": (-2_000_000, 2_000_000),
    "frequency_penalty": (-2_000_000, 2_000_000),
    "repetition_penalty": (0, 10_000_000),
}
QA_MICROS_SUFFIX = "_micros"
QA_REASONING_EFFORTS = ("low", "medium", "high", "max", "xhigh")


def qa_sampling_keys() -> dict:
    """``{spec key: (request name, bounds, micros)}`` of every signed sampling parameter."""
    keys: dict = {
        name: (name, bounds, False) for name, bounds in QA_SAMPLING_INTEGERS.items()
    }
    for name, bounds in QA_SAMPLING_MICROS.items():
        keys[name + QA_MICROS_SUFFIX] = (name, bounds, True)
    return keys


def qa_sampling_ok(sampling: Any) -> bool:
    """Run spec v5 ``qa.sampling`` (and ``qa.judge.settings``): an object of the keys
    ``qa_sampling_keys`` names, each an integer (never a float or a boolean) within its bounds,
    and ``reasoning_effort`` (one of ``QA_REASONING_EFFORTS``)."""
    if not isinstance(sampling, Mapping):
        return False
    keys = qa_sampling_keys()
    for name, value in sampling.items():
        if name == "reasoning_effort":
            if value not in QA_REASONING_EFFORTS:
                return False
            continue
        if name not in keys or type(value) is not int:
            return False
        low, high = keys[name][1]
        if not low <= value <= high:
            return False
    return True


def qa_envelope_ok(request: Mapping[str, Any], spec: Any) -> bool:
    """A QA run's chat request without its ``messages`` is the one the runner builds from the
    signed spec (``qa_run.request_body`` through the gate): ``model`` the spec model's, ``stream``
    false, exactly the spec's ``qa.sampling`` parameters under their request names (a micros one
    a JSON number whose ``round(value * 10**6)`` is the signed integer; an integer one equal; the
    effort's name), and ``max_tokens``, which the gate sets by rule (an integer from 1 to the spec
    model's ``max_output_tokens`` and to the sampling's ``max_tokens``)."""
    sampling = _dig(spec, "qa", "sampling")
    if not qa_sampling_ok(sampling):
        return False
    keys = qa_sampling_keys()
    sent = {
        (keys[name][0] if name in keys else name): (name, value)
        for name, value in sampling.items()
    }
    envelope = {name: value for name, value in request.items() if name != "messages"}
    if set(envelope) != {"model", "stream", "max_tokens"} | set(sent):
        return False
    caps = [_dig(spec, "model", "max_output_tokens"), sampling.get("max_tokens")]
    tokens = envelope["max_tokens"]
    if not (
        envelope["model"] == _dig(spec, "model", "model")
        and envelope["stream"] is False
        and type(tokens) is int
        and tokens >= 1
        and all(cap is None or (type(cap) is int and tokens <= cap) for cap in caps)
    ):
        return False
    for request_name, (name, value) in sent.items():
        got = envelope[request_name]
        if name == "max_tokens":
            continue
        if name in keys and keys[name][2]:
            if not (
                isinstance(got, (int, float))
                and not isinstance(got, bool)
                and math.isfinite(got)
                and round(got * 10**6) == value
            ):
                return False
        elif type(got) is not type(value) or got != value:
            return False
    return True


def _mean_micros(values: Sequence[int]) -> int:
    """The mean of integer scores, rounded half away from zero (the QA graders' ``mean_micros``)."""
    mean = Fraction(sum(values), len(values))
    whole = abs(mean.numerator) // mean.denominator
    if (abs(mean) - whole) * 2 >= 1:
        whole += 1
    return -whole if mean < 0 else whole


# --- J16: the separate verifier's artifact binding (shared wave 5) ---------------------------
#
# The agent TD's artifact downloads are its completed ``tar_get``/``file_get`` operations whose
# accept follows every ``exec`` and ``process_start`` record of the TD (after the agent's last
# exec and its ``verifier.collect`` execs). An upload into the agent TD after that fails the
# binding when its path overlaps an artifact download's (elsewhere, such as Harbor's
# ``/logs/agent`` upload-back, it is recorded and harmless). Every completed upload into the grader
# TD (``tar_put``, ``file_put``) carries the path, sha256 and size of an artifact download
# (``archive`` for the tar forms, ``sha256``/``size`` for the file forms). A scored trial
# (``completed``, or a claim with a verdict) has every grader upload completed and before an
# ``exec`` accept of the grader TD, received every artifact download, and read its verdict in the
# grader TD after the last upload. The rule cannot tell the test exec from another exec (records
# hold no argv meaning): "precedes an exec" is order, not proof that the tests read the artifacts.
ARTIFACT_DOWNLOAD_OPS = ("tar_get", "file_get")
ARTIFACT_UPLOAD_OPS = ("tar_put", "file_put")
# The agent TD's operations an artifact download follows (its last exec or process start).
ARTIFACT_LAST_CHANGE_OPS = ("exec", "process_start")
# The detail code (trial result v2, source ``api``) a consumer serves when the rule fails a trial
# (the module reports the rule; the API maps it).
RULE_FAILURE_CODES = {"J15": "qa_unbound", "J16": "artifacts_unbound"}
ARTIFACT_TRANSFER_KEYS = (
    "path",
    "agent_download_seq",
    "grader_upload_seq",
    "sha256",
    "bytes",
)
MAX_ARTIFACTS = 32


def _operation_pairs(records: Sequence[Mapping[str, Any]], ops: Sequence[str]) -> list:
    """``[(accept, outcome | None)]`` of a TD's verified operation records of ``ops`` (callers
    other than ``service``), paired by op and request id, in accept order."""
    outcomes: dict = {}
    for record in records:
        if record["stage"] == "outcome" and record["op"] in ops:
            outcomes.setdefault((record["op"], record["request_id"]), record)
    return [
        (accept, outcomes.get((accept["op"], accept["request_id"])))
        for accept in operation_accepts(records)
        if accept["op"] in ops
    ]


def _transfer(op: str, outcome: Mapping[str, Any]) -> tuple:
    """``(path, sha256, bytes)`` of a completed file or tar transfer's outcome."""
    data = outcome["data"]
    if op in ("tar_get", "tar_put"):
        return data["path"], data["archive"]["sha256"], data["archive"]["bytes"]
    return data["path"], data["sha256"], data["size"]


def _upload_seq_of(item: Any) -> int:
    """A listed transfer's ``grader_upload_seq`` for ordering (-1 when it has none)."""
    seq = item.get("grader_upload_seq") if isinstance(item, Mapping) else None
    return seq if type(seq) is int else -1


def _paths_overlap(left: Any, right: Any) -> bool:
    """Two TD paths name the same file or one lies under the other (after ``posixpath.normpath``)."""
    if not (isinstance(left, str) and isinstance(right, str)):
        return False
    a, b = posixpath.normpath(left), posixpath.normpath(right)
    if a == b or "/" in (a, b):
        return True
    return a.startswith(b + "/") or b.startswith(a + "/")


def artifact_binding(
    agent_records: Sequence[Mapping[str, Any]],
    grader_records: Sequence[Mapping[str, Any]],
) -> dict:
    """J16's binding over a trial's agent TD and grader TD verified records: ``{result, reason,
    td, seq, downloads, transfers, late_puts, incomplete, unexecuted}``.

    ``downloads`` are the artifact downloads ``[{path, sha256, bytes, seq}]`` (``seq`` the
    outcome's): the agent TD's completed downloads whose accept follows its last exec or process
    start (``ARTIFACT_LAST_CHANGE_OPS``). ``late_puts`` ``[{path, seq}]`` are the uploads into the
    agent TD after that (Harbor's ``/logs/agent`` upload-back when the task has no collect hook);
    ``transfers`` are the grader TD's completed uploads, each carrying an artifact download
    (``ARTIFACT_TRANSFER_KEYS``; ``agent_download_seq``, the latest such download, and
    ``grader_upload_seq`` outcome seqs), in upload order; ``incomplete`` ``[{seq, status}]`` are
    its uploads that did not complete (``failed``, ``outcome_unknown`` or no outcome) and
    ``unexecuted`` the ``grader_upload_seq`` of transfers no grader ``exec`` accept follows.

    ``result`` is ``fail`` (``reason``; the first failing record: ``td`` ``agent`` or
    ``grader`` with its ``seq``) only for a contradiction that holds whatever the trial's claim:
    a late put whose path overlaps an artifact download's (equal, or one under the other: bytes
    the runner put where an artifact is read), a completed grader upload whose path, sha256 and
    size no artifact download names, or more than ``MAX_ARTIFACTS`` transfers. Whether the rest
    holds depends on whether the trial is scored (``_Check.j16``)."""
    last_exec = max(
        (r["seq"] for r in agent_records if r["op"] in ARTIFACT_LAST_CHANGE_OPS),
        default=-1,
    )
    downloads = [
        dict(
            zip(("path", "sha256", "bytes"), _transfer(accept["op"], outcome)),
            seq=outcome["seq"],
        )
        for accept, outcome in _operation_pairs(agent_records, ARTIFACT_DOWNLOAD_OPS)
        if outcome is not None
        and outcome["data"].get("status") == "completed"
        and accept["seq"] > last_exec
    ]
    late_puts = [
        {"path": accept["data"].get("path"), "seq": accept["seq"]}
        for accept, _ in _operation_pairs(agent_records, ARTIFACT_UPLOAD_OPS)
        if accept["seq"] > last_exec
    ]
    out: dict = {
        "result": "pass",
        "reason": None,
        "td": None,
        "seq": None,
        "downloads": downloads,
        "transfers": [],
        "late_puts": late_puts,
        "incomplete": [],
        "unexecuted": [],
    }

    def fail(reason: str, td: str, seq: Any) -> dict:
        out.update(result="fail", reason=reason, td=td, seq=seq)
        return out

    for put in late_puts:
        if any(_paths_overlap(put["path"], item["path"]) for item in downloads):
            return fail(
                "bytes were put into the agent TD where an artifact is read",
                "agent",
                put["seq"],
            )
    test_execs = [
        r["seq"] for r in operation_accepts(grader_records) if r["op"] == "exec"
    ]
    for accept, outcome in _operation_pairs(grader_records, ARTIFACT_UPLOAD_OPS):
        status = None if outcome is None else outcome["data"].get("status")
        if outcome is None or status != "completed":
            out["incomplete"].append({"seq": accept["seq"], "status": status})
            continue
        path, sha, size = _transfer(accept["op"], outcome)
        named = [
            item
            for item in downloads
            if (item["path"], item["sha256"], item["bytes"]) == (path, sha, size)
        ]
        if not named:
            return fail(
                "the grader TD received bytes the agent TD's artifact downloads do not name",
                "grader",
                outcome["seq"],
            )
        if not any(seq > outcome["seq"] for seq in test_execs):
            out["unexecuted"].append(outcome["seq"])
        out["transfers"].append(
            {
                "path": path,
                "agent_download_seq": named[-1]["seq"],
                "grader_upload_seq": outcome["seq"],
                "sha256": sha,
                "bytes": size,
            }
        )
    if len(out["transfers"]) > MAX_ARTIFACTS:
        return fail(
            f"more than {MAX_ARTIFACTS} artifact transfers",
            "grader",
            out["transfers"][MAX_ARTIFACTS]["grader_upload_seq"],
        )
    return out


class _Check:
    """One evaluation of J1-J16 over a ``chutes.sandbox-crosscheck-view.v1`` view. Sandbox TDs
    may hold v1, v3 or v4 sessions and the runner TD a v2, v3 or v4 runner session."""

    def __init__(self, view: Mapping[str, Any]):
        _require(isinstance(view, Mapping), "the view is an object")
        _require(view.get("schema") == VIEW_SCHEMA, "view.schema")
        self.view = view
        self.run_id = view["run_id"]
        self.spec = view.get("spec")
        self.manifest = view.get("manifest")
        self.claims = dict(view.get("claims") or {})
        self.results = dict(view.get("results") or {})
        self.without = list(view.get("tds_without_transcript") or [])
        self.refs = {
            (ref["kind"], ref["sha256"]): ref["bytes"]
            for ref in view.get("body_refs") or []
        }
        self.blobs = _blob_sizes(view.get("blobs"))
        members = view.get("members")
        self.members = dict(members) if isinstance(members, Mapping) else {}
        self.ledgers: dict = {}
        self.j14_missing: list = []
        self._attestation: _ModelAttestation | None = None
        # Shared wave 5: J15 and J16 have rows only in the report of a run spec of v5's shape.
        self.v5 = run_spec_shape(self.spec) == RUN_SPEC_SCHEMA_V5
        runner = view["runner"]
        self.runner_sid = runner["sandbox_id"]
        self.runner_session = runner.get("session")
        self.runner_collateral = collateral_present(runner.get("collateral"))
        self.admitted = runner.get("admitted") is True
        entries = list(runner.get("records") or [])
        self.walk = check_bundle_v2(
            self.runner_session, runner.get("session_signature"), entries
        )
        self.entries = entries[: self.walk["records"]]
        self.prefix = [entry["record"] for entry in self.entries]
        content = {failure["seq"] for failure in self.walk["content_failures"]}
        self.records = [
            record for record in self.prefix if record["seq"] not in content
        ]
        self.tds = {
            sandbox_id: self._td(sandbox_id, entry)
            for sandbox_id, entry in sorted((view.get("sandboxes") or {}).items())
        }
        self.call_trial = {
            record["data"]["call_id"]: record["data"].get("trial_id")
            for record in self.records
            if record["observer"] == "runner" and record["stage"] == "accept"
        }
        self.trials = self._trials()
        # The bodies a QA run's export withholds by rule (``qa_withheld``).
        self.qa_run = self.v5 and _dig(self.spec, "set", "harness") == QA_HARNESS
        self.qa_withheld: dict = {}
        if self.qa_run:
            self.qa_withheld = self._qa_withheld()
        self.dispositions = [
            record
            for record in self.records
            if record["observer"] == "runner" and record["op"] in DISPOSITION_KINDS
        ]
        self.maps = {trial_id: self._j2(trial_id) for trial_id in self.trials}

    # inputs ----------------------------------------------------------------------------------

    def _qa_withheld(self) -> dict:
        """``{(kind, sha256): entry}`` of the view's ``qa_withheld`` entries that hold by
        rule (``qa_withheld_key``) for a body the view does not carry and no other body of the
        run names; any other entry is not read, so its body stays missing."""
        entries = self.view.get("qa_withheld")
        if not isinstance(entries, list):
            return {}
        allowed, others = qa_withheld_rule(self.records, self.spec)
        others |= {
            (kind, sha)
            for scope in (None, *self.trials)
            for accept, outcome in relay_calls(self.records, scope)
            for kind, sha, _ in relay_call_bodies(accept, outcome)
        }
        out: dict = {}
        for entry in entries:
            key = qa_withheld_key(entry, allowed)
            if (
                key is None
                or key in others
                or key in out
                or self.blobs.get(key[1]) == entry["bytes"]
            ):
                continue
            out[key] = entry
        return out

    def by_rule(self, kind: str, sha: Any, size: Any) -> bool:
        """The body is withheld by rule from this export (``qa_withheld``)."""
        entry = self.qa_withheld.get((kind, sha)) if isinstance(sha, str) else None
        return entry is not None and entry["bytes"] == size

    def _qa_envelope(self, data: Mapping[str, Any]) -> Mapping[str, Any] | None:
        """The envelope of a chat or judge request withheld by rule, else None."""
        sha, size = data["request_sha256"], data["request_bytes"]
        if not self.by_rule("model_request", sha, size):
            return None
        return self.qa_withheld[("model_request", sha)]["envelope"]

    def _td(self, sandbox_id: str, entry: Mapping[str, Any]) -> dict:
        info: dict = {
            "row": dict(entry.get("row") or {}),
            "session": None,
            "runner_run_id": None,
            "records": [],
            "bundle": None,
            "collateral": collateral_present(entry.get("collateral")),
        }
        session = entry.get("session")
        if session is None:
            return info
        if runner_session(session):
            info["runner_run_id"] = session.get("run_id")
            return info
        bundle = check_any_bundle(
            session, entry.get("session_signature"), entry.get("records") or []
        )
        info["bundle"] = bundle
        if (
            bundle["state"] == "invalid"
            and bundle["seq"] is None
            and bundle["failure"] in ("schema", "signature")
        ) or session.get("sandbox_id") != sandbox_id:
            return info
        info["session"] = session
        info["records"] = _td_prefix(session, entry.get("records") or [])
        member_id = shared_member_id(session)
        if member_id is not None:
            # A shared TD's collateral is its member's (the view's ``members[member_id]``), never
            # an entry under its own sandbox id: it has no quote of its own.
            member = self.members.get(member_id)
            info["collateral"] = isinstance(member, Mapping) and collateral_present(
                member.get("collateral")
            )
        return info

    def _trials(self) -> dict:
        trials: dict = {}
        for record in self.prefix:
            data = record.get("data")
            if record.get("op") == "trial_open" and isinstance(data, Mapping):
                trial_id = data.get("trial_id")
                if isinstance(trial_id, str) and trial_id not in trials:
                    trials[trial_id] = {
                        "task_id": data.get("task_id"),
                        "attempt": data.get("attempt"),
                    }
        extra = set(self.claims) | set(self.results)
        extra |= {failure["trial_id"] for failure in self.walk["content_failures"]}
        for record in self.records:
            trial_id = record["data"].get("trial_id")
            if record["observer"] == "runner" and isinstance(trial_id, str):
                extra.add(trial_id)
        for trial_id in sorted(
            t for t in extra if isinstance(t, str) and t not in trials
        ):
            claim = self.claims.get(trial_id) or {}
            trials[trial_id] = {
                "task_id": claim.get("task_id"),
                "attempt": claim.get("attempt"),
            }
        return trials

    def _trial_records(self, trial_id: str, kinds: Sequence[str]) -> list:
        return [
            record
            for record in self.records
            if record["observer"] == "runner"
            and record["op"] in kinds
            and record["data"].get("trial_id") == trial_id
        ]

    def _trial_sandboxes(self, trial_id: str) -> list:
        sandboxes = {
            record["data"]["sandbox_id"]
            for record in self.dispositions
            if record["data"].get("trial_id") == trial_id
        }
        for sandbox_id, info in self.tds.items():
            session = info["session"]
            if session is not None:
                if session["run_id"] == self.run_id and session["trial_id"] == trial_id:
                    sandboxes.add(sandbox_id)
            elif (
                info["runner_run_id"] is None
                and info["row"].get("trial_id") == trial_id
            ):
                sandboxes.add(sandbox_id)
        return sorted(sandboxes)

    def _final(self, trial_id: str) -> bool:
        return self.walk["state"] == "complete" or bool(
            self._trial_records(trial_id, ("trial_result",))
        )

    def _j2(self, trial_id: str) -> dict:
        calls = [
            record
            for record in self.records
            if (
                record["op"] == "sandbox_call"
                and self.call_trial.get(record["data"].get("call_id")) == trial_id
            )
            or (
                record["observer"] == "runner"
                and record["op"] in DISPOSITION_KINDS
                and record["data"].get("trial_id") == trial_id
            )
        ]
        td_records = {
            sandbox_id: self.tds[sandbox_id]["records"]
            for sandbox_id in self._trial_sandboxes(trial_id)
            if sandbox_id in self.tds
        }
        return j2_map(
            calls,
            td_records,
            runner_sandbox_id=self.runner_sid,
            trial_id=trial_id,
            final=self._final(trial_id),
        )

    def _at_runner(self, seq: Any = None, call_id: Any = None) -> dict:
        return _at(self.runner_sid, seq, call_id)

    # J1 --------------------------------------------------------------------------------------

    def j1(self, trial_id: str) -> tuple:
        walk = self.walk
        if not self.admitted:
            return "fail", self._at_runner()
        if walk["state"] == "invalid":
            return "fail", self._at_runner(walk["seq"])
        if self.runner_session.get("run_id") != self.run_id:
            return "fail", self._at_runner()
        for failure in walk["content_failures"]:
            if failure["trial_id"] in (trial_id, None):
                return "fail", self._at_runner(failure["seq"])
        results = self._trial_records(trial_id, ("trial_result",))
        if len(results) > 1:  # at most one terminal result per trial
            return "fail", self._at_runner(results[1]["seq"])
        if trial_id in self.claims and not results:
            return "fail", self._at_runner()
        return "pass", None

    # J2, J3, J9 ------------------------------------------------------------------------------

    def j2(self, trial_id: str) -> tuple:
        mismatches = self.maps[trial_id]["mismatches"]
        if mismatches:
            first = mismatches[0]
            return "fail", _at(first["sandbox_id"], first["seq"], first["call_id"])
        return "pass", None

    def j3(self, trial_id: str) -> tuple:
        for cls in self.maps[trial_id]["classes"]:
            sandbox_id = cls["sandbox_id"]
            chain = {
                record["seq"]: record
                for record in (self.tds.get(sandbox_id) or {}).get("records", [])
            }
            for _, outcome in cls["invocations"]:
                if outcome is None or outcome["observer"] != "runner":
                    continue
                named = outcome["data"].get("records")
                if named is None:
                    continue
                at = self._at_runner(outcome["seq"], cls["call_id"])
                if cls["op"] == "create":
                    return "fail", at
                for name, stage in (
                    ("accept_seq", "accept"),
                    ("outcome_seq", "outcome"),
                ):
                    seq = named.get(name)
                    if seq is None:
                        continue
                    record = chain.get(seq)
                    if (
                        record is None
                        or record["stage"] != stage
                        or record["request_id"] != cls["request_id"]
                        or record["op"] != _td_op(cls["op"])
                    ):
                        return "fail", at
                td = outcome["data"].get("td")
                seq = named.get("outcome_seq")
                if td is not None and td.get("status") is not None and seq is not None:
                    if chain[seq]["data"].get("status") != td["status"]:
                        return "fail", at
        return "pass", None

    def j9(self, trial_id: str) -> tuple:
        for sandbox_id, effects in sorted(self.maps[trial_id]["effects"].items()):
            for later in sorted(effects, key=lambda effect: effect["a"]):
                if later["a"] == _NEVER:
                    continue  # never issued past a refusal: a TD accept for it is J2's
                for earlier in effects:
                    if earlier is later:
                        continue
                    if earlier["o"] < later["a"] and not earlier["O"] < later["A"]:
                        return "fail", self._at_runner(later["a"], later["call_id"])
        return "pass", None

    # J4 --------------------------------------------------------------------------------------

    def j4(self, trial_id: str) -> tuple:
        for sandbox_id in self._trial_sandboxes(trial_id):
            info = self.tds.get(sandbox_id)
            if info is None or info["session"] is None:
                continue
            counts = {"begin": 0, "advance": 0, "requested": 0, "self": 0, "close": 0}
            for record in info["records"]:
                if record["stage"] != "accept" or record["op"] not in OPERATIONS:
                    continue
                caller, op = record["caller_kind"], record["op"]
                at = _at(sandbox_id, record["seq"])
                if op == "close":
                    counts["close"] += 1
                    if record["request_id"] == f"self:{sandbox_id}":
                        counts["self"] += 1
                        # Shared wave 4: the self-close reasons of the TD's own chain.
                        if record["data"]["reason"] not in self_close_reasons(
                            info["session"]
                        ):
                            return "fail", at
                    elif caller == "service":
                        counts["requested"] += 1
                elif caller == "service":
                    if op == "begin":
                        counts["begin"] += 1
                    elif op == "egress_advance" and record["data"]["to"] == "closed":
                        counts["advance"] += 1
                    else:
                        return "fail", at
                elif caller is None:
                    return "fail", at
                if max(counts.values()) > 1:
                    return "fail", at
        return "pass", None

    # J5 --------------------------------------------------------------------------------------

    def _task(self, trial_id: str) -> Mapping[str, Any] | None:
        task_id = self.trials[trial_id]["task_id"]
        for task in (self.spec or {}).get("tasks") or []:
            if task.get("task_id") == task_id:
                return task
        return None

    def _expected_runtime(
        self, session: Mapping[str, Any], identity: Mapping[str, Any]
    ) -> dict | None:
        """The ``runtime`` the spec implies for a TD: a shared v4 TD's is the run spec v3
        boundary's slot class (runtime policy v3; none without a shared boundary); any other
        TD's is ``expected_runtime`` of its image, runtime policy v2 for a v3 or v4 session and
        v1 for a v1 session."""
        if (
            session["schema"] == SESSION_SCHEMA_V4
            and session["boundary"]["mode"] == "shared_vm"
        ):
            boundary = _dig(self.spec, "boundary")
            slot_class = _dig(boundary, "slot_class")
            if _dig(boundary, "mode") != "shared_vm" or not (
                isinstance(slot_class, str) and slot_class in RUNTIME_POLICIES_V3
            ):
                return None
            return slot_runtime(slot_class)
        return expected_runtime(
            identity,
            self.view.get("builds") or {},
            self.view.get("imports") or {},
            schema=(
                RUNTIME_SCHEMA_V2
                if session["schema"]
                in (SESSION_SCHEMA_V3, SESSION_SCHEMA_V4, SESSION_SCHEMA_V5)
                else RUNTIME_SCHEMA
            ),
        )

    def _variant_agent_ok(
        self, session: Mapping[str, Any], spec_plan: Any, create: Mapping[str, Any]
    ) -> bool:
        """J5 for a v5 agent TD of a run spec v4 (the OpenShell variant): the runner posted the
        spec's agent plan (``create.plan_sha256``); the session's plan is the plan v2
        ``hosted-policy-v1`` derives from it with the session's relay
        (``variant_agent_plan``); its one provider is ``run-relay`` with the spec's profile
        digest; and its relay names this run's runner TD's relay root (shared wave 3.1:
        the runner session's ``keys.relay_root_spki_sha256``, which its boot key signed).
        """
        spec = self.spec or {}
        try:
            shell = session["openshell"]
            relay = shell["relay"]
            runner = self.runner_session
            return (
                run_spec_shape(spec) == RUN_SPEC_SCHEMA_V4
                and spec.get("sandbox_variant") == OPENSHELL_VARIANT
                and session["role"] == "agent"
                and session["sandbox_variant"] == OPENSHELL_VARIANT
                and isinstance(spec_plan, Mapping)
                and create.get("plan_sha256") == canonical_sha256(spec_plan)
                and _same(
                    session["egress"]["plan"], variant_agent_plan(spec_plan, relay)
                )
                and _same(
                    shell["providers"],
                    [
                        {
                            "name": OPENSHELL_RELAY_PROVIDER,
                            "profile_sha256": _dig(
                                spec, "openshell", "run_relay_profile_sha256"
                            ),
                        }
                    ],
                )
                and isinstance(runner, Mapping)
                and relay["issuer_spki_sha256"]
                == runner["keys"]["relay_root_spki_sha256"]
            )
        except (KeyError, TypeError, SessionError):
            return False

    def j5(self, trial_id: str) -> tuple:
        j2 = self.maps[trial_id]
        for sandbox_id in self._trial_sandboxes(trial_id):
            info = self.tds.get(sandbox_id)
            if info is None or info["session"] is None:
                continue
            bundle = info["bundle"]
            if bundle["state"] == "invalid":
                return "fail", _at(sandbox_id, bundle["seq"])
        task = self._task(trial_id)
        bounds = self._trial_records(trial_id, ("sandbox_bound",))
        seen: set = set()
        for record in bounds:
            data = record["data"]
            sandbox_id = data["sandbox_id"]
            at = self._at_runner(record["seq"])
            if sandbox_id in seen or sandbox_id not in j2["allocated"]:
                return "fail", at
            seen.add(sandbox_id)
            info = self.tds.get(sandbox_id)
            session = info["session"] if info else None
            if session is None:
                return "fail", at
            create = j2["allocated"][sandbox_id]["params"]
            role = data["role"]
            identity = ((task or {}).get("images") or {}).get(role)
            plans = ((self.spec or {}).get("egress") or {}).get("plans") or {}
            image = session["task_image"]
            if session["schema"] == SESSION_SCHEMA_V5:
                # The OpenShell variant: the session's plan is the one the spec's derives.
                plan_checks = [self._variant_agent_ok(session, plans.get(role), create)]
            else:
                plan_checks = [
                    create.get("plan_sha256") == session["egress"]["plan_sha256"],
                    plans.get(role) is not None
                    and canonical_sha256(plans[role])
                    == session["egress"]["plan_sha256"],
                ]
            checks = [
                data["session_sha256"] == session_sha256(session),
                session["caller_kind"] == "runner",
                session["role"] == role,
                session["run_id"] == self.run_id,
                session["trial_id"] == trial_id,
                identity is not None and _same(data["image"], identity),
                _same(
                    create.get("run"),
                    {"run_id": self.run_id, "trial_id": trial_id, "role": role},
                ),
                data["plan_sha256"] == session["egress"]["plan_sha256"],
                *plan_checks,
                _same(create.get("process"), session["process"]["requested"]),
                create.get("lifetime_seconds") == session["lifetime_max_seconds"],
            ]
            if identity is not None:
                checks += [
                    image["repository"] == identity.get("repository"),
                    image["manifest_digest"] == identity.get("manifest_digest"),
                    _same(
                        session["runtime"], self._expected_runtime(session, identity)
                    ),
                ]
                if identity.get("kind") == "build":
                    brs = identity.get("build_record_sha256")
                    checks += [
                        image["build_record_sha256"] == brs,
                        _same(create.get("image"), {"build_ref": brs}),
                    ]
                    tree = (task or {}).get("tree_sha256")
                    if tree is not None:
                        build = (self.view.get("builds") or {}).get(brs) or {}
                        checks.append(
                            (build.get("source") or {}).get("tree_sha256") == tree
                        )
                else:
                    imported = (self.view.get("imports") or {}).get(
                        identity.get("import_id")
                    )
                    checks += [
                        image["build_record_sha256"] is None,
                        image["upstream_reference"] == identity.get("source_reference"),
                        _same(
                            create.get("image"),
                            {
                                "image": f"{identity.get('repository')}@{identity.get('manifest_digest')}"
                            },
                        ),
                        imported is not None
                        and imported.get("source_reference")
                        == identity.get("source_reference")
                        and imported.get("repository") == identity.get("repository")
                        and imported.get("manifest_digest")
                        == identity.get("manifest_digest"),
                    ]
            if not all(checks):
                return "fail", at
            begun = None
            for td in info["records"]:
                if (
                    td["op"] == "begin"
                    and td["stage"] == "outcome"
                    and td["caller_kind"] == "service"
                    and td["data"].get("status") == "completed"
                ):
                    begun = td["seq"]
                    break
            first_t = min(
                (r["seq"] for r in operation_accepts(info["records"])), default=None
            )
            if first_t is not None and (begun is None or begun > first_t):
                return "fail", _at(sandbox_id, first_t)
        return "pass", None

    # J6 --------------------------------------------------------------------------------------

    def _ref(self, kind: str, sha: Any, size: Any) -> bool:
        """A body named by the chain is referenced and its blob is available (verified bytes
        with that sha256 and length) or withheld by rule from a QA run's export.
        """
        return (
            sha is not None
            and self.refs.get((kind, sha)) == size
            and self._available(kind, sha, size)
        )

    def _available(self, kind: str, sha: Any, size: Any) -> bool:
        return self.blobs.get(sha) == size or self.by_rule(kind, sha, size)

    def _bodies(self, accept: Mapping[str, Any], outcome: Any) -> list:
        """``[(kind, sha256, bytes, at)]``: the bodies one verified ``model_call`` names (its
        request; its response when received and not withheld, of its purpose's kind,
        ``MODEL_RESPONSE_KINDS``; its delivered body), each with the position J6 reports. J6(a)
        and the run's completeness require every one (``_ref``).
        """
        data = accept["data"]
        bodies = [
            (
                "model_request",
                data["request_sha256"],
                data["request_bytes"],
                self._at_runner(accept["seq"], data["call_id"]),
            )
        ]
        if outcome is None or outcome["observer"] != "runner":
            return bodies
        result = outcome["data"]
        at = self._at_runner(outcome["seq"], data["call_id"])
        if result["response_received"] and result["withheld"] is None:
            bodies.append(
                (
                    MODEL_RESPONSE_KINDS[data["purpose"]],
                    result["response_sha256"],
                    result["response_bytes"],
                    at,
                )
            )
        delivered = result["delivered"]
        if delivered is not None:
            bodies.append(
                ("model_delivered", delivered["sha256"], delivered["bytes"], at)
            )
        return bodies

    def _relay_calls(self, trial_id: str | None) -> list:
        """The relay calls J6 covers for ``trial_id``: the trial's and the run's own (no trial's
        token admitted them); for ``trial_id`` None the run's own alone."""
        calls = relay_calls(self.records, None)
        if trial_id is not None:
            calls += relay_calls(self.records, trial_id)
        return sorted(calls, key=lambda pair: pair[0]["seq"])

    def _withheld(self, trial_id: str | None) -> list:
        """The withheld responses of a trial's model calls (``trial_id`` None: the run's own)."""
        return [
            outcome
            for _, outcome in _model_calls(self.records, trial_id)
            if outcome is not None
            and outcome["observer"] == "runner"
            and outcome["data"].get("withheld") is not None
        ]

    def j6(self, trial_id: str | None) -> tuple:
        """J6 for a trial over its model calls and the run's own (``trial_id`` null); with
        ``trial_id`` None, for a run with no trial, over the run's own calls alone. J6(b) is
        run-wide either way. J6(a): each call's URL host is its purpose's for the run's provider
        (``model_call_host_ok``), each runner outcome's ``e2ee`` takes
        the form its accept implies, and every body is referenced and available (or
        withheld by rule from a QA run's export, ``qa_withheld``; J6 reads no body). Every
        ``model_call`` accept, whatever its purpose, witnesses one direct connection (J6(b)).
        """
        calls = _model_calls(self.records, None)
        if trial_id is not None:
            calls += _model_calls(self.records, trial_id)
        claim = self.claims.get(trial_id) or {}
        for accept, outcome in sorted(calls, key=lambda pair: pair[0]["seq"]):
            data = accept["data"]
            if not model_call_host_ok(data, call_provider(data, self.spec)):
                return "fail", self._at_runner(accept["seq"], data["call_id"])
            if not _e2ee_paired(accept, outcome):
                return "fail", self._at_runner(outcome["seq"], data["call_id"])
            for kind, sha, size, at in self._bodies(accept, outcome):
                if not self._ref(kind, sha, size):
                    return "fail", at
            if (
                outcome is not None
                and outcome["observer"] == "runner"
                and outcome["data"]["response_received"]
                and outcome["data"]["withheld"] is not None
                and claim.get("class") == "completed"
            ):
                return "fail", self._at_runner(outcome["seq"], data["call_id"])
        # A variant run's relay calls (record v5 runner chains only): every body each names,
        # the agent's request and the bytes it received, is referenced and available too.
        for accept, outcome in self._relay_calls(trial_id):
            for kind, sha, size in relay_call_bodies(accept, outcome):
                if not self._ref(kind, sha, size):
                    seq = accept["seq"] if kind == RELAY_BODY_KIND else outcome["seq"]
                    return "fail", self._at_runner(seq, accept["data"]["call_id"])
        pending = 0
        for record in self.records:
            if record["op"] == "model_call" and record["stage"] == "accept":
                pending += 1
            elif (
                record["op"] == "egress_accept"
                and record["observer"] == "egress"
                and "route" not in record["data"]
            ):
                if pending == 0:
                    return "fail", self._at_runner(record["seq"])
                pending -= 1
        return "pass", None

    # J13 -------------------------------------------------------------------------------------

    def j13_applies(self) -> bool:
        """J13 is a rule of run spec v3 model runs only: a run spec v1 or v2 report (every run
        before shared-VM mode), an oracle run's report (no ``model``) and a view without a spec
        get no J13 row at all, not even ``not_applicable``, so each states exactly the rules it
        stated before J13 (as J12 for v1 and J14 for v1 and v2). The pin set v2
        admission exports are oracle runs: their reports are unchanged.
        """
        spec = self.spec
        return (
            isinstance(spec, Mapping)
            and run_spec_shape(spec) not in (RUN_SPEC_SCHEMA, RUN_SPEC_SCHEMA_V2)
            and spec.get("model") is not None
        )

    @property
    def attestation(self) -> _ModelAttestation:
        if self._attestation is None:
            self._attestation = _ModelAttestation(self)
        return self._attestation

    def j13(self, trial_id: str | None) -> tuple:
        """J13 (only where ``j13_applies``), for a trial or, for a run with no trial, for the run:

        - ``not_applicable`` for a model that needs no attestation: an OpenRouter model, or a
          Chutes model the run's recorded ``GET /v1/models`` answer does not mark TEE (neither
          ``confidential_compute: true`` nor an id ending in ``-TEE``), when the run records no
          ``model_attestation`` and no attestation or encrypted call;
        - otherwise, for a Chutes TEE model: ``run_limits.model_attestation`` names the run's one
          measurement list, the one completed ``measurements`` call, before every evidence
          verdict; no chat call of the run went on the plaintext route (one fails every row:
          the run "would have sent plaintext"); every instance the runner passed
          recomputes from the stored bodies (I1, I2, I4, I5's key hash, I6, and I7 under the
          rule for its GPUs' architecture, ``ppcie-per-gpu`` for Hopper and ``nvle`` for
          Blackwell, the row's count signing MPT or one GPU signing SPT, with NVIDIA's tokens
          verified under the stored key set up to
          ``NRAS_X5C_ANCHOR_SHA256S``); and every chat call of the trial was encrypted to
          an instance passed before it, under that instance's key, and, when completed, was
          decrypted (``aead`` ``ok``) to a stored chat completion naming the run's model (I8);
        - a Chutes run whose models answer is missing or undecidable fails once it opened a
          trial or made a chat call (it is never passed as not attested).

        ``unproven`` when a body J13 re-reads is not in the view (the API passes the run's
        model-call bodies; ``check_run_bundle`` has them all), and ``withheld`` when every check
        passes but a decrypted chat reply a QA run's export withholds by rule. A passed instance
        whose GPUs have no rule (another architecture, or a mix) or whose verdict names another
        mode than the rule for its GPUs' architecture fails. I3 (Intel DCAP) and nv-attest's
        per-device appraisal are the offline verifier's. ``model_attestation_detail`` gives the
        reasons."""
        return self.attestation.scope(trial_id)

    # J7 --------------------------------------------------------------------------------------

    def j7(self, trial_id: str) -> tuple:
        claim = self.claims.get(trial_id)
        if claim is None:
            return "not_applicable", None
        results = self._trial_records(trial_id, ("trial_result",))
        if len(results) != 1:
            return "fail", self._at_runner(results[1]["seq"] if results else None)
        record = results[0]
        data, at = record["data"], self._at_runner(record["seq"])
        try:
            digest = canonical_sha256(claim)
        except SessionError:
            return "fail", at
        details = claim.get("detail") or []
        codes = [item.get("code") for item in details if isinstance(item, Mapping)]
        if (
            data["result_sha256"] != digest
            or data["class"] != claim.get("class")
            or data["reward_micros"] != claim.get("reward_micros")
            or data["detail_codes"] != codes
            or not _same(
                claim.get("model_calls"), model_calls_aggregate(self.records, trial_id)
            )
        ):
            return "fail", at
        refused = {
            outcome["seq"]
            for outcome in self.records
            if outcome["observer"] == "runner"
            and outcome["op"] == "sandbox_call"
            and outcome["stage"] == "outcome"
            and outcome["data"].get("status") == "refused"
            and self.call_trial.get(outcome["data"].get("call_id")) == trial_id
        }
        for item in details:
            if isinstance(item, Mapping) and item.get("code") == "api_refused":
                if (
                    item.get("sandbox_id") != self.runner_sid
                    or item.get("seq") not in refused
                ):
                    return "fail", at
        return "pass", None

    # J8 (run) --------------------------------------------------------------------------------

    def _first(self, kind: str) -> Mapping[str, Any] | None:
        records = _runner_events(self.records, kind)
        return records[0] if records else None

    def _context_limit(self, limits: Mapping[str, Any]) -> Any:
        model = (self.spec or {}).get("model") or {}
        source = limits["data"]["source_call_id"]
        outcome = _call_outcomes(self.records, "model_call").get(source)
        accept = next(
            (
                record
                for record in self.records
                if record["op"] == "model_call"
                and record["stage"] == "accept"
                and record["data"]["call_id"] == source
            ),
            None,
        )
        if (
            accept is None
            or outcome is None
            or accept["data"]["purpose"] != "models"
            or outcome["data"].get("status") != "completed"
        ):
            return False
        body = (self.view.get("bodies") or {}).get(outcome["data"]["response_sha256"])
        if body is None:
            return False
        raw = base64.b64decode(body)
        if sha256_hex(raw) != outcome["data"]["response_sha256"]:
            return False
        window = parse_context_length(raw, model.get("model"))
        if window is None:
            return False
        cap = model.get("max_input_tokens")
        return window if cap is None else min(cap, window)

    def deadline(self) -> dict | None:
        record, run_open = self._first("run_deadline"), self._first("run_open")
        if record is None or run_open is None:
            return None
        claim, data = run_open["data"]["claim"], record["data"]
        wall_ns = (
            _wall_us(record["wall_time"]) - _wall_us(run_open["wall_time"])
        ) * 1000
        return {
            "source": data["source"],
            "elapsed_seconds": data["elapsed_seconds"],
            "wall_elapsed_seconds": (
                wall_ns + run_open["mono_start_ns"] - claim["sent_ns"]
            )
            // 10**9,
            "claim_latency_seconds": (claim["received_ns"] - claim["sent_ns"]) // 10**9,
        }

    def early_signal(self) -> bool:
        record = self._first("run_deadline")
        limit = ((self.spec or {}).get("limits") or {}).get("run_deadline_seconds")
        return (
            record is not None
            and limit is not None
            and record["data"]["source"] == "api_signal"
            and record["data"]["elapsed_seconds"] < limit - DEADLINE_SKEW_SECONDS
        )

    def j8(self) -> tuple:
        run_open = self._first("run_open")
        if run_open is None:
            return "not_applicable", None
        spec, manifest = self.spec, self.manifest
        session_spec = self.runner_session.get("run_spec_sha256")
        if run_open["data"]["run_spec_sha256"] != session_spec or (
            spec is not None and canonical_sha256(spec) != session_spec
        ):
            return "fail", self._at_runner(run_open["seq"])
        # Shared wave 6: the runner session's egress plan is the one its spec's run carries
        # (``runner_plan_refusal``: a dual-provider plan only for a QA run whose judge is on the
        # other provider, one provider's plan for a model run, the empty plan for an oracle run).
        plan = _dig(self.runner_session, "egress", "plan")
        if spec is not None and runner_plan_refusal(plan, spec) is not None:
            return "fail", self._at_runner(run_open["seq"])
        finish = self._first("run_finish")
        if finish is not None:
            at = self._at_runner(finish["seq"])
            if (
                manifest is None
                or canonical_sha256(manifest) != finish["data"]["manifest_sha256"]
            ):
                return "fail", at
            head = manifest.get("chain_head") or {}
            seq = head.get("seq")
            if not (
                type(seq) is int
                and 0 <= seq < len(self.entries)
                and record_link(
                    self.entries[seq]["record"], self.entries[seq]["signature"]
                )
                == head.get("chain_sha256")
            ):
                return "fail", at
            listed = {task.get("task_id") for task in manifest.get("tasks") or []}
            wanted = {task.get("task_id") for task in (spec or {}).get("tasks") or []}
            if listed != wanted:
                return "fail", at
        elif manifest is not None:
            return "fail", self._at_runner()
        opened = _runner_events(self.records, "trial_open")
        if (
            spec is not None
            and spec["set"]["harness"] == "harbor"
            and spec.get("model")
        ):
            limits = self._first("run_limits")
            if limits is None:
                if opened:
                    return "fail", self._at_runner(opened[0]["seq"])
            else:
                at = self._at_runner(limits["seq"])
                if opened and limits["seq"] > opened[0]["seq"]:
                    return "fail", at
                value = limits["data"]["max_input_tokens"]
                if value is None:
                    if opened:
                        return "fail", at
                elif value != self._context_limit(limits):
                    return "fail", at
        deadlines = _runner_events(self.records, "run_deadline")
        record = deadlines[0] if deadlines else None
        claim = run_open["data"]["claim"]
        if not claim["sent_ns"] <= claim["received_ns"] <= run_open["mono_start_ns"]:
            return "fail", self._at_runner(run_open["seq"])
        if len(deadlines) > 1:
            return "fail", self._at_runner(deadlines[1]["seq"])
        for result in _runner_events(self.records, "trial_result"):
            if "run_deadline" in result["data"]["detail_codes"] and not (
                record is not None
                and result["seq"] > record["seq"]
                and result["data"]["trial_id"] in record["data"]["in_flight"]
            ):
                return "fail", self._at_runner(result["seq"])
        if manifest is not None:
            stopped = manifest.get("stopped") == "deadline"
            expected = (
                None
                if record is None
                else {
                    "source": record["data"]["source"],
                    "elapsed_seconds": record["data"]["elapsed_seconds"],
                }
            )
            if stopped != (record is not None) or not _same(
                manifest.get("deadline"), expected
            ):
                return "fail", self._at_runner(record["seq"] if record else None)
        if record is not None:
            data, at = record["data"], self._at_runner(record["seq"])
            limit = ((spec or {}).get("limits") or {}).get("run_deadline_seconds")
            if not (
                record["seq"] > run_open["seq"]
                and (finish is None or record["seq"] < finish["seq"])
                and claim["received_ns"] <= data["cut_ns"] <= record["mono_start_ns"]
                and (
                    data["signal_received_ns"] is None
                    or claim["received_ns"]
                    <= data["signal_received_ns"]
                    <= data["cut_ns"]
                )
                and data["elapsed_seconds"]
                == (data["cut_ns"] - claim["sent_ns"]) // 10**9
            ):
                return "fail", at
            if data["source"] == "runner_clock" and (
                limit is None or data["elapsed_seconds"] < limit + DEADLINE_SKEW_SECONDS
            ):
                return "fail", at
            wall_ns = (
                _wall_us(record["wall_time"]) - _wall_us(run_open["wall_time"])
            ) * 1000
            bound = wall_ns + run_open["mono_start_ns"] - claim["sent_ns"]
            if (
                abs(data["elapsed_seconds"] * 10**9 - bound)
                > DEADLINE_SKEW_SECONDS * 10**9
            ):
                return "fail", at
        for trial_id, result in sorted(self.results.items()):
            if (
                result.get("source") == "api"
                and result.get("class") == "platform_fault"
                and "run_deadline" in (result.get("detail_codes") or [])
                and not established_cut(self.records, trial_id)
            ):
                return "fail", self._at_runner()
        return "pass", None

    # J10 -------------------------------------------------------------------------------------

    def j10(self, trial_id: str) -> tuple:
        trial = self.trials[trial_id]
        in_run = trial_rerun_rule(self.spec) is not None
        if in_run and self._j10_duplicate(trial_id, trial):
            # Under the in-run rule a task has at most one trial per attempt, attempt 1 included:
            # a later trial of the same task and attempt fails at its trial_open.
            return "fail", self._at_runner(self._trial_open_seq(trial_id))
        if type(trial["attempt"]) is not int or trial["attempt"] < 2:
            return "not_applicable", None
        if in_run:
            return self._j10_in_run(trial_id, trial)
        if trial["attempt"] != 2:
            # Without the in-run rule a task has at most an attempt 2.
            return "fail", self._at_runner(self._trial_open_seq(trial_id))
        first = next(
            (
                other
                for other, info in self.trials.items()
                if info["task_id"] == trial["task_id"] and info["attempt"] == 1
            ),
            None,
        )
        if first is None:
            return "fail", self._at_runner()
        for accept, _ in _model_calls(self.records, first):
            if accept["data"]["purpose"] == "chat":
                return "fail", self._at_runner(accept["seq"], accept["data"]["call_id"])
        j2 = self.maps[first]
        unverified = {item["call_id"] for item in j2["allocation_unverified"]}
        resting = None
        for cls in j2["classes"]:
            if (
                cls["op"] != "create"
                or (cls["params"].get("run") or {}).get("role") != "agent"
            ):
                continue
            if cls["status"] == "refused":
                continue
            if cls["call_id"] in unverified:
                resting = resting or self._at_runner(
                    cls["invocations"][0][0]["seq"], cls["call_id"]
                )
                continue
            sandbox_id = next(
                (sid for sid, allocated in j2["allocated"].items() if allocated is cls),
                None,
            )
            if sandbox_id is None:
                return "fail", self._at_runner(
                    cls["invocations"][0][0]["seq"], cls["call_id"]
                )
            info = self.tds.get(sandbox_id)
            if (info is None or info["session"] is None) and sandbox_id in self.without:
                resting = resting or _at(sandbox_id, None, cls["call_id"])
                continue
            bundle = (info or {}).get("bundle")
            if info is None or info["session"] is None or bundle["state"] != "complete":
                return "fail", _at(sandbox_id, None, cls["call_id"])
            started = next(
                (r["seq"] for r in info["records"] if r["candidate_started"]), None
            )
            if started is not None:
                return "fail", _at(sandbox_id, started, cls["call_id"])
        if resting is not None:
            return "unproven", resting
        return "pass", None

    def _trial_open_seq(self, trial_id: str) -> Any:
        return next(
            (
                record["seq"]
                for record in self.prefix
                if record.get("op") == "trial_open"
                and (record.get("data") or {}).get("trial_id") == trial_id
            ),
            None,
        )

    def _j10_duplicate(self, trial_id: str, trial: Mapping[str, Any]) -> bool:
        """Another trial of the same task and attempt was opened before this one (by its
        ``trial_open`` seq; a trial without one comes after every opened trial). Only known pairs
        compare: a trial whose task or attempt is unknown (no ``trial_open``, no claim) is no one's
        duplicate."""
        if not isinstance(trial["task_id"], str) or type(trial["attempt"]) is not int:
            return False
        mine = self._trial_open_seq(trial_id)
        for other, info in self.trials.items():
            if (
                other == trial_id
                or info["task_id"] != trial["task_id"]
                or info["attempt"] != trial["attempt"]
            ):
                continue
            theirs = self._trial_open_seq(other)
            if mine is None or (theirs is not None and (theirs, other) < (mine, trial_id)):
                return True
        return False

    def _j10_in_run(self, trial_id: str, trial: Mapping[str, Any]) -> tuple:
        """Shared wave 6: J10 of attempt n >= 2 under the spec's in-run re-run rule. Attempts 1 to
        n-1 of the task each exist once, each bound to its claim (the claim's sha256 is its
        ``trial_result``'s), attempt n-1's ``trial_result`` precedes attempt n's ``trial_open``,
        and ``trial_rerun_decision`` over those claims and the run's verified records allows
        attempt n."""
        opened = self._trial_open_seq(trial_id)
        attempt = trial["attempt"]
        if opened is None:
            return "fail", self._at_runner()
        earlier: dict = {}
        for other, info in self.trials.items():
            if (
                info["task_id"] == trial["task_id"]
                and type(info["attempt"]) is int
                and info["attempt"] < attempt
            ):
                earlier.setdefault(info["attempt"], []).append(other)
        claims = []
        for index in range(1, attempt):
            ids = earlier.get(index) or []
            if len(ids) != 1:
                return "fail", self._at_runner(opened)
            results = self._trial_records(ids[0], ("trial_result",))
            claim = self.claims.get(ids[0])
            if len(results) != 1 or not isinstance(claim, Mapping):
                return "fail", self._at_runner(results[0]["seq"] if results else opened)
            try:
                bound = canonical_sha256(claim) == results[0]["data"]["result_sha256"]
            except SessionError:
                bound = False
            if not bound or (index == attempt - 1 and results[0]["seq"] > opened):
                return "fail", self._at_runner(results[0]["seq"])
            claims.append(claim)
        allowed, _kind, _why = trial_rerun_decision(self.spec, claims, self.records)
        if not allowed:
            return "fail", self._at_runner(opened)
        return "pass", None

    # J11 (run) -------------------------------------------------------------------------------

    def unused(self) -> list:
        named = {record["data"]["sandbox_id"] for record in self.dispositions}
        return sorted(
            sandbox_id
            for sandbox_id, info in self.tds.items()
            if sandbox_id not in named
            and sandbox_id != self.runner_sid
            and info["runner_run_id"] is None
        )

    def j11(self) -> tuple:
        counts: dict = {}
        for record in self.dispositions:
            counts.setdefault(record["data"]["sandbox_id"], []).append(record)
        for sandbox_id, records in sorted(counts.items()):
            if (
                len({r["data"]["trial_id"] for r in records}) > 1
                or len([r for r in records if r["op"] == "sandbox_bound"]) > 1
            ):
                return "fail", self._at_runner(records[1]["seq"])
        for sandbox_id, info in self.tds.items():
            if sandbox_id == self.runner_sid:
                continue
            if info["runner_run_id"] is not None:
                if info["runner_run_id"] == self.run_id:
                    return "fail", _at(sandbox_id, None)
                continue
            session = info["session"]
            row_run = info["row"].get("run_id")
            if (
                session is not None
                and session["run_id"] != self.run_id
                and row_run != self.run_id
            ):
                continue
            records = counts.get(sandbox_id)
            if records is None:
                accepts = operation_accepts(info["records"])
                if accepts:
                    return "fail", _at(sandbox_id, accepts[0]["seq"])
            if (
                sandbox_id in self.without
                and records
                and any(r["op"] == "sandbox_bound" for r in records)
            ):
                return "fail", _at(sandbox_id, None)
        for sandbox_id in self.without:
            records = counts.get(sandbox_id) or []
            if any(r["op"] == "sandbox_bound" for r in records):
                return "fail", _at(sandbox_id, None)
        return "pass", None

    # J12 (run) -------------------------------------------------------------------------------

    def _run_tds(self) -> list:
        """``[(sandbox_id, session)]`` of the run's TDs with a verified session: the runner TD
        unless its walk refused the session, then each sandbox TD of the run (its session or its
        row names the run) whose chain check did not refuse the session."""
        tds = []
        walk = self.walk
        if not (
            walk["state"] == "invalid"
            and walk["seq"] is None
            and walk["failure"] in ("schema", "signature")
        ):
            tds.append((self.runner_sid, self.runner_session))
        for sandbox_id, info in self.tds.items():
            session = info["session"]
            if session is None or (
                session["run_id"] != self.run_id
                and info["row"].get("run_id") != self.run_id
            ):
                continue
            tds.append((sandbox_id, session))
        return tds

    def j12_applies(self) -> bool:
        """J12 is a rule of run spec v2 only. A run spec v1 or a view without a spec gets no J12
        row at all, not even ``not_applicable``: a stored run spec v1 report states J1-J11, and a
        reader that counts an unstated rule as failed must find every rule of the evaluation
        stated. Any other spec, a v2 one or one of an unknown schema, gets the row."""
        spec = self.spec
        return spec is not None and not (
            isinstance(spec, Mapping) and run_spec_shape(spec) == RUN_SPEC_SCHEMA
        )

    def j12(self) -> tuple:
        """J12 over a run spec of v2's, v3's, v4's or v5's shape (only where ``j12_applies``):
        ``tee_requested`` is ``tdx``, ``sev-snp`` or ``any`` and ``tee_type`` is ``tdx`` or
        ``sev-snp``, allowed by the request (equal to it, or either under ``any``); every TD of the
        run with a verified session is a TD of the spec's session version (v3 under v2's shape, v4
        under v3's, v5 under v4's, v4 under v5's: ``RUN_SESSION_SCHEMAS``) whose session
        ``tee_type`` is the spec's (any other TD fails). A spec of no such shape fails."""
        spec = self.spec
        if not isinstance(spec, Mapping):
            return "fail", self._at_runner()
        requested, tee = spec.get("tee_requested"), spec.get("tee_type")
        sessions = RUN_SESSION_SCHEMAS
        schema = spec.get("schema")
        if (
            not isinstance(schema, str)
            or schema not in sessions
            or requested not in TEE_REQUESTS
            or tee not in TEE_TYPES_V3
            or requested not in (tee, "any")
        ):
            return "fail", self._at_runner()
        for sandbox_id, session in self._run_tds():
            if session["schema"] != sessions[schema] or session["tee_type"] != tee:
                return "fail", _at(sandbox_id, None)
        return "pass", None

    # J14 (run) -------------------------------------------------------------------------------

    def j14_applies(self) -> bool:
        """J14 is a rule of run spec v3 only. A run spec v1 or v2 (every run before shared-VM
        mode) or a view without a spec gets no J14 row at all, not even ``not_applicable``, so
        a stored report states every rule of its own evaluation (as J12 for v1). Any other
        spec, a v3 one or one of an unknown schema, gets the row."""
        spec = self.spec
        return spec is not None and not (
            isinstance(spec, Mapping)
            and run_spec_shape(spec) in (RUN_SPEC_SCHEMA, RUN_SPEC_SCHEMA_V2)
        )

    def _ledger(self, member_id: Any) -> dict | None:
        """``check_member_ledger`` over the view's ``members[member_id]`` (once per member);
        None when the view does not carry the member."""
        if not isinstance(member_id, str) or not isinstance(
            self.members.get(member_id), Mapping
        ):
            return None
        if member_id not in self.ledgers:
            entry = self.members[member_id]
            records = entry.get("records")
            self.ledgers[member_id] = check_member_ledger(
                entry.get("session"),
                entry.get("session_signature"),
                list(records) if isinstance(records, list) else [],
            )
        return self.ledgers[member_id]

    def j14(self) -> tuple:
        """J14 over run spec v3 (only where ``j14_applies``; a run spec v1
        or v2 is ``not_applicable``):

        1. the spec's ``boundary`` passes the boundary rules (``run_boundary_refusal`` over its
           ``agent`` and ``set.grading_mode``);
        2. the runner TD's session is v4 and isolated;
        3. with ``isolated``, every agent and grader TD of the run is v4 and isolated;
        4. with ``shared_vm``, every agent and grader TD is v4 and shared, with the spec's slot
           class, a trust domain of the spec's scope whose id is ``trust_domain_id`` over the
           run's id (and the TD's trial);
        5. every co-tenant of each shared TD (``cotenants_of``: every slot opened in its VM up
           to its ``b``, predecessors and quarantined slots included) is a TD of this run, and
           in trial scope of the TD's trial: its signed ``slot_open`` names the run (and the
           trial), and a runner disposition of the run (``sandbox_bound`` or
           ``sandbox_unadmitted``) names its sandbox, with the co-tenant's trial (a
           ``sandbox_bound`` also with its role and session sha256). The member's ledger comes
           from the view's ``members``; a ledger that is invalid, or a TD it does not bind,
           fails, and so does a co-tenant no disposition names once the runner chain is
           complete.

        TDs without a verified session are J1's or J5's, never J14's. J14 never passes on
        missing evidence: when rules 1-5 find no failure but a shared TD's co-tenant set is not
        proven, J14 is ``unproven`` at the first such TD, with each gap in ``j14_missing``
        (``{sandbox_id, trial_id, what, reason}``):

        * the TD's member is not in the view (``member_ledger``, ``member_ledger_unavailable``);
        * the member's ledger is an open prefix that stops before the TD's own ``slot_open``,
          before its recorded ``b``, or, when its stop was not recorded, before its
          ``slot_close`` (``member_ledger``, ``member_ledger_short``);
        * the TD's container stop was not recorded: no ``cotenancy`` record, ``ledger_head``
          null or ``container_stopped`` false (``cotenancy``, ``stop_not_recorded``), so the
          fallback ``b`` bounds a set that is not proven to be the whole one;
        * a co-tenant has no runner disposition while the runner chain is not complete (the
          report then lists the runner chain as incomplete).

        Run spec v4 (the OpenShell variant, shared wave 2) is held to the same rules with its
        own: the boundary is ``{"mode": "isolated"}``, ``sandbox_variant`` is ``openshell``,
        ``tee_type`` a TEE with a variant release and ``agent`` an installed agent CLI; every
        TD is v5 (the runner and the agents) and isolated, and every TD but the runner's is an
        ``agent`` TD (a variant trial is graded in its agent's TD).

        Run spec v5 (shared wave 5) is held to run spec v3's rules over v4 TDs, with every grading
        mode of ``GRADING_MODES`` (v3 and v4 sign ``GRADING_MODES_V3``) and
        ``run_spec_v5_refusal``. Run specs v6-v9 are held to the rules of their shape
        (``run_spec_shape``)."""
        spec = self.spec
        self.j14_missing = []
        if not isinstance(spec, Mapping):
            return "fail", self._at_runner()
        shape = run_spec_shape(spec)
        if shape in (RUN_SPEC_SCHEMA, RUN_SPEC_SCHEMA_V2):
            return "not_applicable", None
        grading = _dig(spec, "set", "grading_mode")
        boundary = spec.get("boundary")
        variant = shape == RUN_SPEC_SCHEMA_V4
        v5 = shape == RUN_SPEC_SCHEMA_V5
        if (
            shape not in (RUN_SPEC_SCHEMA_V3, RUN_SPEC_SCHEMA_V4, RUN_SPEC_SCHEMA_V5)
            or not (
                isinstance(grading, str)
                and grading in (GRADING_MODES if v5 else GRADING_MODES_V3)
            )
            or run_boundary_refusal(
                boundary, agent=spec.get("agent"), grading_mode=grading
            )
            is not None
            # Run spec v5 (shared wave 5): its harness, agents, members and QA blocks cohere.
            or (v5 and run_spec_v5_refusal(spec) is not None)
            # Run spec v4 (the OpenShell variant): isolated only, the variant's TEEs, an
            # installed agent CLI.
            or (
                variant
                and (
                    not _same(boundary, {"mode": "isolated"})
                    or spec.get("sandbox_variant") != OPENSHELL_VARIANT
                    or spec.get("tee_type") not in OPENSHELL_TEE_TYPES
                    or spec.get("agent") not in RUN_AGENTS_V5
                )
            )
        ):
            return "fail", self._at_runner()
        shared = boundary["mode"] == "shared_vm"
        tds = []
        for sandbox_id, session in self._run_tds():
            if session["schema"] != (
                SESSION_SCHEMA_V5 if variant else SESSION_SCHEMA_V4
            ):
                return "fail", _at(sandbox_id, None)
            mode = session["boundary"]["mode"]
            if sandbox_id == self.runner_sid or session["role"] == RUNNER_ROLE:
                if mode != "isolated":
                    return "fail", _at(sandbox_id, None)
                continue
            if variant and session["role"] != "agent":
                return "fail", _at(sandbox_id, None)  # a variant trial has no grader TD
            if mode != ("shared_vm" if shared else "isolated"):
                return "fail", _at(sandbox_id, None)
            if not shared:
                continue
            domain, slot = (
                session["boundary"]["trust_domain"],
                session["boundary"]["slot"],
            )
            scope = boundary["scope"]
            parts = (
                (self.run_id,) if scope == "run" else (self.run_id, session["trial_id"])
            )
            try:
                expected = trust_domain_id(scope, *parts)
            except SessionError:
                return "fail", _at(sandbox_id, None)
            if (
                slot["class"] != boundary["slot_class"]
                or domain["kind"] != scope
                or domain["id"] != expected
            ):
                return "fail", _at(sandbox_id, None)
            tds.append((sandbox_id, session))
        named: dict = {}
        for record in self.dispositions:
            named.setdefault(record["data"]["sandbox_id"], []).append(record)
        runner_complete = self.walk["state"] == "complete"
        missing: list = []
        unproven = None  # the first shared TD whose co-tenant set is not proven

        def gap(sandbox_id: str, trial_id: Any, what: str, reason: str) -> None:
            missing.append(
                {
                    "sandbox_id": sandbox_id,
                    "trial_id": trial_id,
                    "what": what,
                    "reason": reason,
                }
            )

        for sandbox_id, session in tds:
            trial_id = session["trial_id"]
            member = session["boundary"]["member"]
            ledger = self._ledger(member["member_id"])
            records = self.tds[sandbox_id]["records"]
            if ledger is None:
                gap(sandbox_id, trial_id, "member_ledger", "member_ledger_unavailable")
                unproven = unproven or sandbox_id
                continue
            if ledger["state"] == "invalid":
                return "fail", _at(sandbox_id, None)
            if (
                ledger["state"] == "open"
                and ledger["records"] <= member["ledger_head_at_start"]["seq"] + 1
            ):
                # The prefix stops before the TD's own slot_open: nothing binds it yet.
                gap(sandbox_id, trial_id, "member_ledger", "member_ledger_short")
                unproven = unproven or sandbox_id
                continue
            try:
                found = cotenants_of(ledger, session, records)
            except SessionError:
                return "fail", _at(sandbox_id, None)
            for other in found["cotenants"]:
                if (
                    other["run_id"] != self.run_id
                    or other["role"] not in SANDBOX_ROLES
                    or (boundary["scope"] == "trial" and other["trial_id"] != trial_id)
                ):
                    return "fail", _at(sandbox_id, None)
                dispositions = named.get(other["sandbox_id"])
                if not dispositions:
                    if runner_complete:
                        return "fail", _at(sandbox_id, None)
                    unproven = unproven or sandbox_id  # not dispositioned yet
                    continue
                for record in dispositions:
                    data = record["data"]
                    if data["trial_id"] != other["trial_id"] or (
                        record["op"] == "sandbox_bound"
                        and (
                            data["role"] != other["role"]
                            or data["session_sha256"] != other["session_sha256"]
                        )
                    ):
                        return "fail", _at(sandbox_id, None)
            for reason in found["incomplete"]:
                gap(sandbox_id, trial_id, *J14_GAPS[reason])
                unproven = unproven or sandbox_id
        self.j14_missing = missing
        if unproven is not None:
            return "unproven", _at(unproven, None)
        return "pass", None

    # J15 (shared wave 5: QA) --------------------------------------------------------------------

    def _view_body(self, sha: Any) -> bytes | None:
        """The bytes of a body the view carries (``bodies``), checked against ``sha``."""
        bodies = self.view.get("bodies")
        text = (
            bodies.get(sha)
            if isinstance(bodies, Mapping) and isinstance(sha, str)
            else None
        )
        if not isinstance(text, str):
            return None
        try:
            raw = base64.b64decode(text, validate=True)
        except ValueError:
            return None
        return raw if sha256_hex(raw) == sha else None

    def _qa_view(self) -> tuple:
        """``(index, scan)`` of the view's QA pack documents (``view["qa"]``: never exported;
        the API passes them from its pack store, verify from the user's own pack), each only when
        its ``canonical_sha256`` is the spec's ``set.qa`` digest; None for one that is not.
        """
        qa = self.view.get("qa")
        index = scan = None
        if isinstance(qa, Mapping):
            for name, field in (("index", "index_sha256"), ("scan", "scan_sha256")):
                document = qa.get(name)
                try:
                    good = isinstance(document, Mapping) and canonical_sha256(
                        document
                    ) == _dig(self.spec, "set", "qa", field)
                except SessionError:
                    good = False
                if good and name == "index":
                    index = document
                elif good:
                    scan = document
        return index, scan

    def _qa_entry(self, index: Any, task_id: Any) -> Mapping[str, Any] | None:
        items = index.get("items") if isinstance(index, Mapping) else None
        for entry in items if isinstance(items, list) else []:
            if isinstance(entry, Mapping) and entry.get("item_id") == task_id:
                return entry
        return None

    def j15(self, trial_id: str) -> tuple:
        """J15 over a run spec v5 QA trial (``not_applicable`` for another
        harness, unless the trial records a ``qa_grade``, which fails):

        (a) every chat accept carries ``messages_sha256`` and ``envelope_sha256`` equal to its
            stored request's (``request_digests``), the messages one of the item's signed prompt
            digests (the index), and the rest of the request the spec's (``qa_envelope_ok``), so
            no text but the messages reaches the run's model;
        (b) no chat call follows the trial's ``answer_key_in_prompt`` latch, and no chat
            request's messages hold a scan string (``qa_scan_hits``);
        (c) every judge accept follows the final outcome of every chat call of the trial; chat
            calls name the spec model's provider and model, judge calls the spec judge's;
        (d) each ``qa_grade`` names the trial's item, the spec's method and ``replies_visible``,
            a completed chat call of the trial with its messages and response digests, completed
            judge calls of the trial before it, and the index's key digest and prompt digest for
            its sample; a completed claim has exactly the spec's samples, its reward the mean of
            the scores and its ``qa_grade`` verdict bound to those records.

        ``unproven`` when a check needs a body or a pack document the view does not carry;
        else ``withheld`` when it needs the bytes of a request the export withholds by
        rule, whose envelope passes (a) and (c).
        """
        spec: Mapping[str, Any] = self.spec if isinstance(self.spec, Mapping) else {}
        trial = self.trials[trial_id]
        grades = self._trial_records(trial_id, (QA_GRADE_KIND,))
        if _dig(spec, "set", "harness") != QA_HARNESS:
            if grades:
                return "fail", self._at_runner(grades[0]["seq"])
            return "not_applicable", None
        missing = held = None
        index, scan = self._qa_view()
        entry = self._qa_entry(index, trial["task_id"]) if index is not None else None
        if index is not None and entry is None:
            return "fail", self._at_runner()  # the item is not in the signed index
        signed = (entry or {}).get("prompt_sha256")
        prompts = signed if isinstance(signed, list) else [signed]

        def prompt_of(sample: int) -> Any:
            """The signed prompt digest of a sample: one per sample (GPQA), or the item's."""
            if not isinstance(signed, list):
                return signed
            return signed[sample] if sample < len(signed) else None

        oracle = spec.get("agent") == ORACLE_AGENT
        calls = sorted(
            _model_calls(self.records, trial_id), key=lambda pair: pair[0]["seq"]
        )
        chats = [pair for pair in calls if pair[0]["data"]["purpose"] == "chat"]
        judges = [pair for pair in calls if pair[0]["data"]["purpose"] == JUDGE_PURPOSE]
        if oracle and (chats or judges):
            return "fail", self._at_runner(
                calls[0][0]["seq"], calls[0][0]["data"]["call_id"]
            )
        model = _dig(spec, "model", "model")
        judge = _dig(spec, "qa", "judge")
        latches = [
            record
            for record in self._trial_records(trial_id, ("trial_latch",))
            if record["data"]["reason"] == ANSWER_KEY_IN_PROMPT
        ]
        # (a), (b), (c) per call
        for accept, _ in chats + judges:
            data = accept["data"]
            at = self._at_runner(accept["seq"], data["call_id"])
            chat = data["purpose"] == "chat"
            want = (
                _dig(spec, "model", "provider")
                if chat
                else (judge.get("provider") if isinstance(judge, Mapping) else None)
            )
            if data["provider"] != want:
                return "fail", at
            if chat and (
                "messages_sha256" not in data
                or (latches and accept["seq"] > latches[0]["seq"])
                or (entry is not None and data["messages_sha256"] not in prompts)
            ):
                return "fail", at
            body = self._view_body(data["request_sha256"])
            name = model if chat else _dig(judge, "model")
            if body is None:
                envelope = self._qa_envelope(data)
                if envelope is None:
                    missing = missing or at
                    continue
                # A request withheld by rule is checked on its envelope (bound to the
                # accept's envelope_sha256): its model and the chat sampling; its messages'
                # digest and the scan need its bytes, so the call is withheld.
                if envelope.get("model") != name or (
                    chat and not qa_envelope_ok(envelope, spec)
                ):
                    return "fail", at
                held = held or at
                continue
            digests = request_digests(body)
            if digests is None:
                return "fail", at
            if "messages_sha256" in data and any(
                data[name] != digests[name]
                for name in ("messages_sha256", "envelope_sha256")
            ):
                return "fail", at
            request = json.loads(body.decode("utf-8"))
            if request.get("model") != name:
                return "fail", at
            if chat and not qa_envelope_ok(request, spec):
                return "fail", at
            if chat:
                strings = scan.get("strings") if isinstance(scan, Mapping) else None
                if not isinstance(strings, list):
                    missing = missing or at
                elif qa_scan_hits(request["messages"], strings):
                    return "fail", at
        if judges:
            first_judge = judges[0][0]["seq"]
            for accept, outcome in chats:
                if (
                    outcome is None
                    or outcome["observer"] != "runner"
                    or outcome["seq"] > first_judge
                ):
                    at = judges[0][0]
                    return "fail", self._at_runner(at["seq"], at["data"]["call_id"])
        # (d) the grades
        chat_by_id = {pair[0]["data"]["call_id"]: pair for pair in chats}
        judge_by_id = {pair[0]["data"]["call_id"]: pair for pair in judges}
        samples: list = []
        for record in grades:
            data, at = record["data"], self._at_runner(record["seq"])
            if (
                data["item_id"] != trial["task_id"]
                or data["method"] != _dig(spec, "set", "qa", "method")
                or data["reply_visible"] != _dig(spec, "set", "qa", "replies_visible")
                or data["sample"] in samples
            ):
                return "fail", at
            samples.append(data["sample"])
            if not oracle:
                pair = chat_by_id.get(data["chat_call_id"])
                accept, outcome = pair if pair is not None else (None, None)
                if (
                    accept is None
                    or outcome is None
                    or outcome["observer"] != "runner"
                    or outcome["data"]["status"] != "completed"
                    or outcome["data"]["response_sha256"] != data["response_sha256"]
                    or accept["data"].get("messages_sha256") != data["messages_sha256"]
                    or outcome["seq"] > record["seq"]
                ):
                    return "fail", at
                for call_id in data["judge_call_ids"]:
                    pair = judge_by_id.get(call_id)
                    outcome = pair[1] if pair is not None else None
                    if (
                        outcome is None
                        or outcome["observer"] != "runner"
                        or outcome["data"]["status"] != "completed"
                        or outcome["seq"] > record["seq"]
                    ):
                        return "fail", at
            if entry is None:
                missing = missing or at
            elif data["key_hmac"] != entry.get("key_hmac") or data[
                "messages_sha256"
            ] != prompt_of(data["sample"]):
                return "fail", at
        claim = self.claims.get(trial_id)
        if isinstance(claim, Mapping) and claim.get("class") == "completed":
            at = self._at_runner()
            k = _dig(spec, "qa", "samples")
            verdict = claim.get("verdict")
            if (
                not grades
                or type(k) is not int
                or sorted(samples) != list(range(k))
                or claim.get("reward_micros")
                != _mean_micros([r["data"]["score_micros"] for r in grades])
                or not isinstance(verdict, Mapping)
                or verdict.get("kind") != QA_GRADE_KIND
                or not _same(
                    verdict.get("binding"),
                    {
                        "sandbox_id": self.runner_sid,
                        "seqs": [record["seq"] for record in grades],
                    },
                )
            ):
                return "fail", at
        if missing is not None:
            return "unproven", missing
        if held is not None:
            return "withheld", held
        return "pass", None

    # J16 (shared wave 5: the separate verifier's artifact binding) ------------------------------

    def j16(self, trial_id: str) -> tuple:
        """J16 over a run spec v5 ``separate_verifier`` trial (``not_applicable`` for another
        mode): its one bound agent TD and its bound grader TD (distinct) hold
        ``artifact_binding`` (its contradictions fail every trial); a trial with no bound grader
        passes only when its claim is not scored and lists no transfer. A claim lists exactly the
        binding's ``transfers`` in ``artifacts``. A scored claim (``completed``, or one with a
        verdict) also has every grader upload completed and before a grader exec, every artifact
        download delivered (at least one), and its verdict read from the grader TD after the last
        upload; an unscored claim's failed or undecided uploads are consistent with it.
        ``unproven`` when a bound TD has no transcript in the view."""
        if _dig(self.spec, "set", "grading_mode") != SEPARATE_VERIFIER:
            return "not_applicable", None
        roles: dict = {}
        for record in self._trial_records(trial_id, ("sandbox_bound",)):
            roles.setdefault(record["data"]["role"], []).append(record)
        agents, graders = roles.get("agent", []), roles.get("grader", [])
        claim = self.claims.get(trial_id)
        # Scored = ``completed``, or a claim with a verdict (rule 3a decides such a ``failed``
        # claim as its completed form).
        scored = isinstance(claim, Mapping) and (
            claim.get("class") == "completed" or claim.get("verdict") is not None
        )
        if len(agents) > 1 or len(graders) > 1:
            return "fail", self._at_runner((agents + graders)[1]["seq"])
        if not graders:
            # No grader: nothing was graded or transferred, so a claim scores nothing and lists
            # no transfer.
            listed = claim.get("artifacts") if isinstance(claim, Mapping) else []
            if scored or listed != []:
                return "fail", self._at_runner()
            return "pass", None
        if not agents:
            return "fail", self._at_runner(graders[0]["seq"])
        agent, grader = (
            agents[0]["data"]["sandbox_id"],
            graders[0]["data"]["sandbox_id"],
        )
        if agent == grader:
            return "fail", self._at_runner(graders[0]["seq"])
        for sandbox_id in (agent, grader):
            if sandbox_id in self.without:
                return "unproven", _at(sandbox_id, None)
            info = self.tds.get(sandbox_id)
            if info is None or info["session"] is None:
                return "fail", _at(sandbox_id, None)
        binding = artifact_binding(
            self.tds[agent]["records"], self.tds[grader]["records"]
        )
        if binding["result"] == "fail":
            return "fail", _at(
                agent if binding["td"] == "agent" else grader, binding["seq"]
            )
        transfers = binding["transfers"]
        delivered = {(t["path"], t["sha256"], t["bytes"]) for t in transfers}
        if scored and (binding["incomplete"] or binding["unexecuted"]):
            # A scored trial's grader uploads all completed (one that did not may have written
            # part of an archive) and each precedes a grader exec.
            first = (binding["incomplete"] or [{"seq": binding["unexecuted"][0]}])[0]
            return "fail", _at(grader, first["seq"])
        if scored and (
            not binding["downloads"]
            or any(
                (item["path"], item["sha256"], item["bytes"]) not in delivered
                for item in binding["downloads"]
            )
        ):
            # The grader of a scored trial received every artifact download (the
            # ``verifier.collect`` output included), at least one.
            return "fail", _at(agent, None)
        if isinstance(claim, Mapping):
            listed = claim.get("artifacts")
            at = self._at_runner()
            if not isinstance(listed, list) or len(listed) != len(transfers):
                return "fail", at
            downloads = {
                (item["seq"], item["path"], item["sha256"], item["bytes"])
                for item in binding["downloads"]
            }
            for item, transfer in zip(
                sorted(listed, key=_upload_seq_of),
                transfers,
            ):
                if not (
                    isinstance(item, Mapping)
                    and set(item) == set(ARTIFACT_TRANSFER_KEYS)
                    and type(item["agent_download_seq"]) is int
                    and item["grader_upload_seq"] == transfer["grader_upload_seq"]
                    and all(
                        item[name] == transfer[name]
                        for name in ("path", "sha256", "bytes")
                    )
                    and (
                        item["agent_download_seq"],
                        item["path"],
                        item["sha256"],
                        item["bytes"],
                    )
                    in downloads
                ):
                    return "fail", at
            if scored:
                verdict = claim.get("verdict")
                bound = _dig(verdict, "binding", "sandbox_id")
                seq = _dig(verdict, "binding", "seq")
                last = max((t["grader_upload_seq"] for t in transfers), default=-1)
                if bound != grader or not (type(seq) is int and seq > last):
                    return "fail", at
        return "pass", None

    # flags and the report --------------------------------------------------------------

    def trial_flags(self, trial_id: str, rules: Mapping[str, tuple]) -> dict:
        j2 = self.maps[trial_id]
        complete = rules["J1"][0] == "pass" and rules["J6"][0] == "pass"
        complete = (
            complete and not j2["input_unverified"] and not j2["allocation_unverified"]
        )
        complete = complete and not self._withheld(trial_id)
        j10 = rules["J10"][0]
        complete = complete and j10 in ("pass", "not_applicable")
        complete = complete and rules.get("J13", ("pass", None))[0] != "unproven"
        complete = complete and all(
            rules.get(rule, ("pass", None))[0] != "unproven" for rule in V5_RULES
        )
        sandboxes = set(self._trial_sandboxes(trial_id)) | set(j2["allocated"])
        for sandbox_id in sandboxes:
            info = self.tds.get(sandbox_id) or {}
            bundle = info.get("bundle")
            if bundle is None or bundle["state"] != "complete":
                complete = False
            if not info.get("collateral"):
                complete = False
        return {
            "execution_evidence_complete": complete,
            "j10": None if j10 == "not_applicable" else j10,
            "input_unverified": [item["call_id"] for item in j2["input_unverified"]],
            "allocation_unverified": [
                item["call_id"] for item in j2["allocation_unverified"]
            ],
            "deadline_cut": established_cut(self.records, trial_id),
        }

    def evaluate(self) -> tuple:
        j13 = self.j13_applies()
        per_trial = {
            trial_id: {
                "J1": self.j1(trial_id),
                "J2": self.j2(trial_id),
                "J3": self.j3(trial_id),
                "J4": self.j4(trial_id),
                "J5": self.j5(trial_id),
                "J6": self.j6(trial_id),
                "J7": self.j7(trial_id),
                "J9": self.j9(trial_id),
                "J10": self.j10(trial_id),
                **({"J13": self.j13(trial_id)} if j13 else {}),
                **(
                    {"J15": self.j15(trial_id), "J16": self.j16(trial_id)}
                    if self.v5
                    else {}
                ),
            }
            for trial_id in self.trials
        }
        run = {"J8": self.j8(), "J11": self.j11()}
        if self.j12_applies():
            run["J12"] = self.j12()
        if self.j14_applies():
            run["J14"] = self.j14()
        if not self.trials:
            # No trial carries the run's own model calls: J6 (and J13 where it applies) is
            # evaluated for the run.
            run["J6"] = self.j6(None)
            if j13:
                run["J13"] = self.j13(None)
        rules = []
        for rule in RULES:
            if rule in run:
                result, first = run[rule]
                rules.append(
                    {
                        "id": rule,
                        "result": result,
                        "trial_id": None,
                        "first_mismatch": first,
                    }
                )
                continue
            if (
                rule in RUN_RULES
                or (rule == "J13" and not j13)
                or (rule in V5_RULES and not self.v5)
            ):
                # J12 for run spec v1, J14 for v1 and v2, J13 per j13_applies, J15 and J16
                # before run spec v5: no row.
                continue
            for trial_id, results in per_trial.items():
                result, first = results[rule]
                rules.append(
                    {
                        "id": rule,
                        "result": result,
                        "trial_id": trial_id,
                        "first_mismatch": first,
                    }
                )
        trials = {
            trial_id: self.trial_flags(trial_id, results)
            for trial_id, results in per_trial.items()
        }
        allocation = [
            item for j2 in self.maps.values() for item in j2["allocation_unverified"]
        ]
        uploads = [item for j2 in self.maps.values() for item in j2["input_unverified"]]
        runner_complete = self.walk["state"] == "complete"
        uncollected = [] if self.runner_collateral else [(self.runner_sid, None)]
        uncollected += [
            (sandbox_id, info["session"]["trial_id"])
            for sandbox_id, info in self.tds.items()
            if info["session"] is not None and not info["collateral"]
        ]
        scopes = (None, *self.trials)  # the run's own model calls, then each trial's
        bodies = [
            body
            for scope in scopes
            for accept, outcome in _model_calls(self.records, scope)
            for body in self._bodies(accept, outcome)
        ]
        bodies += [
            (kind, sha, size, None)
            for scope in scopes
            for accept, outcome in relay_calls(self.records, scope)
            for kind, sha, size in relay_call_bodies(accept, outcome)
        ]
        withheld = [
            (scope, outcome) for scope in scopes for outcome in self._withheld(scope)
        ]
        complete = (
            runner_complete
            and all(flags["execution_evidence_complete"] for flags in trials.values())
            and run.get("J6", ("pass", None))[0] == "pass"
            and run.get("J13", ("pass", None))[0] != "unproven"
            and run.get("J14", ("pass", None))[0] != "unproven"
            and all(self._ref(kind, sha, size) for kind, sha, size, _ in bodies)
            and not withheld
            and self.spec is not None
            and self.manifest is not None
            and not self.without
            and not allocation
            and not uncollected
            and all(
                self._available(kind, sha, size)
                for (kind, sha), size in self.refs.items()
            )
        )
        missing = [
            {
                "what": "allocation",
                "sandbox_id": None,
                "call_id": item["call_id"],
                "request_id": item["request_id"],
                "trial_id": item["trial_id"],
                "reason": "allocation_unverified",
            }
            for item in allocation
        ]
        missing += [
            {
                "what": "upload_td_digest",
                "sandbox_id": item["sandbox_id"],
                "call_id": item["call_id"],
                "request_id": None,
                "trial_id": item["trial_id"],
                "reason": "input_unverified",
            }
            for item in uploads
        ]
        missing += [
            {
                "what": "model_response",
                "sandbox_id": self.runner_sid,
                "call_id": outcome["data"]["call_id"],
                "request_id": None,
                "trial_id": trial_id,
                "reason": "response_withheld",
            }
            for trial_id, outcome in withheld
        ]
        missing += [
            {
                "what": "collateral",
                "sandbox_id": sandbox_id,
                "call_id": None,
                "request_id": None,
                "trial_id": trial_id,
                "reason": "collateral_not_captured",
            }
            for sandbox_id, trial_id in uncollected
        ]
        missing += [
            {
                "what": item["what"],
                "sandbox_id": item["sandbox_id"],
                "call_id": None,
                "request_id": None,
                "trial_id": item["trial_id"],
                "reason": item["reason"],
            }
            for item in self.j14_missing
        ]
        if not runner_complete:
            missing.append(
                {
                    "what": "runner_chain",
                    "sandbox_id": self.runner_sid,
                    "call_id": None,
                    "request_id": None,
                    "trial_id": None,
                    "reason": "runner_chain_incomplete",
                }
            )
        flags = {
            "execution_evidence_complete": complete,
            "runner_chain_complete": runner_complete,
            "trials": trials,
            "missing": missing,
        }
        if any(rule["result"] == "fail" for rule in rules):
            state = "fail"
        elif not runner_complete:
            state = "pending"
        elif not complete:
            state = "incomplete"
        else:
            state = "pass"
        unproven = [
            rule["trial_id"]
            for rule in rules
            if rule["id"] == "J10" and rule["result"] == "unproven"
        ]
        report = {
            "state": state,
            "rules": rules,
            "unused_sandboxes": self.unused(),
            "unproven_retries": unproven,
            "input_unverified": uploads,
            "allocation_unverified": allocation,
            "early_signal": self.early_signal(),
            "deadline": self.deadline(),
        }
        if self.qa_run:
            # A QA run's report names how many bodies its export withholds by rule.
            report["withheld_by_rule"] = len(self.qa_withheld)
        return report, flags


def crosscheck(view: Mapping[str, Any]) -> dict:
    """The pure evaluation of J1-J16 over a ``chutes.sandbox-crosscheck-view.v1`` view: ``{run_id,
    spec, manifest, claims, results, runner {sandbox_id, admitted, session, session_signature,
    records, collateral}, sandboxes {sandbox_id: {row, session, session_signature, records,
    collateral}}, members {member_id: {session, session_signature, records, collateral}},
    tds_without_transcript, body_refs, blobs, bodies, builds, imports}``. ``blobs`` ``{sha256:
    bytes}`` is the producer's verified body availability (the bytes are held, with that sha256 and
    length; the API checks both on every PUT) and ``collateral`` a TD's SL-10 collateral view or
    null; J6 and the completeness flags require them. A TD in a Shared VM (a v4 ``shared_vm``
    session) has no quote of its own: its collateral is its member's,
    ``members[member_id].collateral`` (``shared_member_id``), and an entry under its own sandbox id
    is not read for it. ``bodies`` ``{sha256: base64}`` carries the bytes a check re-reads (the
    ``models`` response for J8; for J13 of a Chutes TEE model run the bodies of its ``models``,
    ``measurements``, ``e2e_instances``, ``evidence``, ``collateral``, ``gpu_verdict`` and
    ``gpu_keys`` calls and the responses of its completed chat calls, without which J13 is
    ``unproven``) and, for ``check_run_bundle``, every body. ``members`` (optional) carries each
    shared VM's member session and ledger prefix ``[{record, signature}]`` for J14, and the
    member's SL-10 collateral view or null (optional) for its TDs' completeness. Returns the
    report: ``{state, rules: [{id, result, trial_id, first_mismatch}], unused_sandboxes,
    unproven_retries, input_unverified, allocation_unverified, early_signal, deadline}``. J8, J11,
    J12 and J14 are run rules (``trial_id`` null); J12 has a row only for a run spec that is not
    v1, so a run spec v1 report states J1-J11 as before, and J14 only for a run spec that is
    neither v1 nor v2, so a run spec v2 report states J1-J12 as before shared-VM mode. J13
    (attested, end-to-end encrypted model calls) is a trial rule with rows only for a run spec v3
    model run (``_Check.j13_applies``), so an oracle run's report and a run spec v1 or v2 report
    state the rules they stated before it. A run with no trial also gets J6 (and J13 where it
    applies) for the run, over its own model calls (``trial_id`` null), which every trial's rows
    cover otherwise. J15 (a QA run's checks) and J16 (the separate verifier's artifact binding) are
    trial rules with rows only in a run spec v5 report; for J15 the view may carry ``qa`` ``{index,
    scan}``, the QA pack's documents (never exported). A QA run's view (its export) may carry
    ``qa_withheld``, ``[{sha256, bytes, kind, call_id, envelope, key_order}]``, the bodies it
    withholds by rule (``qa_withheld_rule``); each counts as available, a check that needs its
    bytes (J13's decrypted reply, J15's messages and scan) gives ``withheld``, and the report names
    their count, ``withheld_by_rule`` (a QA run's report only). ``state`` is ``fail`` when any rule
    fails, else ``pending`` while the runner chain is not closed, else ``incomplete`` when the
    run's evidence is incomplete (a J13 ``unproven``, or a J14 ``unproven``, whose gaps ``missing``
    lists: ``member_ledger_unavailable`` for a member the view does not carry,
    ``member_ledger_short`` for a ledger prefix that stops too early and ``stop_not_recorded`` for
    a TD whose container stop its chain does not record), else ``pass``.
    """
    return _Check(view).evaluate()[0]


def evidence_flags(view: Mapping[str, Any]) -> dict:
    """SL-20's completeness for the view: ``{execution_evidence_complete,
    runner_chain_complete, trials {trial_id: {execution_evidence_complete, j10,
    input_unverified, allocation_unverified, deadline_cut}}, missing}``. The run's flag
    requires every body the verified ``model_call`` records name, the run's own (``trial_id``
    null) and each trial's (or withheld by rule, ``qa_withheld``), and no withheld
    response; ``missing`` lists a withheld response of the run's own calls with ``trial_id``
    null."""
    return _Check(view).evaluate()[1]


def check_run_bundle(view: Mapping[str, Any]) -> dict:
    """``check_bundle`` for a hosted run: the runner chain (``check_bundle_v2``), each sandbox
    chain (``check_bundle``), the cross-check report and the evidence flags. A bundle's
    availability is checked on its actual bytes: ``blobs`` is derived from ``bodies``
    (``verified_blobs``), never taken from the view."""
    check = _Check({**view, "blobs": verified_blobs(view.get("bodies"))})
    report, flags = check.evaluate()
    return {
        "runner": check.walk,
        "sandboxes": {
            sandbox_id: info["bundle"]
            for sandbox_id, info in check.tds.items()
            if info["bundle"] is not None
        },
        "crosscheck": report,
        "flags": flags,
    }


# =============================================================================================
# The OpenShell variant: session v5 and record v5 for a variant sandbox, its
# transcript check ``check_bundle_v5``, the OCSF decision mapping with the audit labels, and the
# credential release ``chutes.sandbox-credential-release.v1``. A variant sandbox is isolated, on
# TDX, in role ``console`` (direct) or ``agent`` (hosted); a standard sandbox keeps issuing v4.
# v1-v4 keep their behaviour: a document is dispatched on its signed ``schema`` string, and the
# signature domains are unchanged.
# =============================================================================================

SESSION_SCHEMA_V5 = "chutes.sandbox-session.v5"
RECORD_SCHEMA_V5 = "chutes.sandbox-record.v5"
SANDBOX_VARIANTS = ("standard", "openshell")
OPENSHELL_VARIANT = "openshell"
# Shared wave 3: a v5 session with the standard variant is a gVisor sandbox's.
STANDARD_VARIANT = "standard"
OPENSHELL_ROLES = ("console", "agent")
# TDX first: the variant's TEEs are those with a variant release.
OPENSHELL_TEE_TYPES = ("tdx",)
OPENSHELL_POSTURE_VERSION = "sandbox-posture-openshell-v1"
# The qualified form. ``sandboxd-driver-v1`` has no fixed read-back values, so a session naming it
# is refused until they are fixed.
OPENSHELL_PLACEMENTS = ("podman-service-v1",)
OPENSHELL_FENCE_DERIVATION = "openshell-endpoints-v1"
OPENSHELL_TELEMETRY_SETTING = "OPENSHELL_TELEMETRY_ENABLED=false"
OPENSHELL_TELEMETRY_NAME = "telemetry.data.nvidia.com"
OPENSHELL_OTLP_SINK = "sandboxd-loopback-v1"
OPENSHELL_LANDLOCK_MODES = ("hard_requirement", "best_effort")
OPENSHELL_RELAY_PROVIDER = "run-relay"
OPENSHELL_MAX_PROVIDERS = 8
# The runner TD's VPC address the relay rule names: RFC 1918 space only (never the synthetic
# 198.18.0.0/15, a documentation, shared or public range).
RELAY_ADDRESS_NETWORKS = tuple(
    ipaddress.IPv4Network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
EGRESS_PLAN_SCHEMA_V1 = "chutes.sandbox-egress-plan.v1"
EGRESS_PLAN_SCHEMA_V2 = "chutes.sandbox-egress-plan.v2"
# Shared wave 3 amends v5 in place: every v5 session names ``oci_runtime``, null for the OpenShell
# variant (any role) and the gVisor block for a standard sandbox in a gVisor trust domain.
SESSION_KEYS_V5 = SESSION_KEYS_V4 + ("sandbox_variant", "openshell", "oci_runtime")
OPENSHELL_SESSION_KEYS = (
    "advisor",
    "base_policy_sha256",
    "binaries",
    "compiled_policy_sha256",
    "fence",
    "gateway_config_sha256",
    "gateway_policy",
    "hook_config_sha256",
    "hook_json_sha256",
    "hook_program_sha256",
    "hooks_sha256",
    "images",
    "otlp",
    "placement",
    "podman_conf_sha256",
    "providers",
    "rego_sha256",
    "relay",
    "release",
    "storage_conf_sha256",
    "supervisor",
    "telemetry",
    "version",
    "workload",
)
OPENSHELL_RELEASE_KEYS = ("checksum_files", "tarballs")
OPENSHELL_BINARY_KEYS = ("gateway", "sandbox", "supervisor")
OPENSHELL_IMAGE_KEYS = ("runtime", "supervisor")
OPENSHELL_GATEWAY_POLICY_KEYS = ("policy_hash", "supervisor_policy_hash", "version")
OPENSHELL_FENCE_KEYS = ("derivation", "plan_sha256")
OPENSHELL_TELEMETRY_KEYS = ("checked", "denied_names", "enabled", "setting")
OPENSHELL_WORKLOAD_KEYS = (
    "capabilities",
    "gid",
    "landlock",
    "network",
    "seccomp_oci_sha256",
    "seccomp_sha256",
    "uid",
)
OPENSHELL_SUPERVISOR_KEYS = ("capabilities", "gid", "network", "resources", "uid")
OPENSHELL_SUPERVISOR_RESOURCE_KEYS = ("cpu_millis", "memory_bytes", "pids_max")
OPENSHELL_PROVIDER_KEYS = ("name", "profile_sha256")
OPENSHELL_RELAY_KEYS = ("address", "issuer_spki_sha256", "name", "port")
POSTURE_KEYS_V5 = ("maintenance_access", "supervisor", "version", "workload")
# One container's posture as sandboxd read it back before ``begin``.
READBACK_KEYS = (
    "apparmor",
    "binds_sha256",
    "capabilities",
    "cgroup_parent",
    "container",
    "cpuset",
    "devices",
    "gid_map",
    "image_id",
    "masked_paths_sha256",
    "memory_bytes",
    "memory_swap_bytes",
    "nano_cpus",
    "network_mode",
    "no_new_privileges",
    "pids_limit",
    "privileged",
    "readback_sha256",
    "readonly_paths_sha256",
    "seccomp_oci_sha256",
    "uid_map",
    "user",
)
# The read-back network modes of ``podman-service-v1``: the workload has its own netns, and the
# supervisor's Podman "host" network is the per-sandbox service's netns, the egress netns.
OPENSHELL_WORKLOAD_NETWORK_MODE = "none"
OPENSHELL_SUPERVISOR_NETWORK_MODE = "host"
_OPENSHELL_VERSION = re.compile(
    r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})"
)
_ASSET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_PROVIDER_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_DNS_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_DNS_NAME = re.compile(rf"{_DNS_LABEL}(\.{_DNS_LABEL})+")
_HOST_PATTERN = re.compile(rf"(\*\*?\.)?{_DNS_LABEL}(\.{_DNS_LABEL})+")
_RULE_KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_USER_IDS = re.compile(r"(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9})")
_PATH_KIND = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_PROBE_STAGE = re.compile(r"[ -~]{1,128}")
MAX_OPENSHELL_ASSETS = 16
MAX_DENIED_NAMES = 64
MAX_PROBE_STAGES = 64


def _v5_name_ok(value: Any, where: str) -> None:
    _require(
        isinstance(value, str)
        and len(value) <= 253
        and _DNS_NAME.fullmatch(value) is not None
        and not value.rsplit(".", 1)[-1].isdigit(),
        f"{where} is a DNS name",
    )


def _v5_ids_ok(value: Any, where: str) -> None:
    _int(value, where, minimum=1)
    _require(value <= 4294967294, f"{where} is a uid or gid")


def _sorted_strings(value: Any, where: str, *, max_items: int, max_len: int) -> list:
    _require(
        isinstance(value, list)
        and len(value) <= max_items
        and all(isinstance(item, str) and 1 <= len(item) <= max_len for item in value)
        and value == sorted(set(value)),
        f"{where} is a sorted list of distinct strings",
    )
    return value


def _v5_readback_ok(value: Any, where: str) -> Mapping[str, Any]:
    """A ``Readback``'s types; the values each field must hold are the callers'."""
    readback = _keys(value, READBACK_KEYS, where)
    _str(readback["container"], f"{where}.container", max_len=255)
    _require(readback["container"] != "", f"{where}.container is named")
    _require(
        isinstance(readback["image_id"], str)
        and _DIGEST.fullmatch(readback["image_id"]) is not None,
        f"{where}.image_id is sha256:<hex>",
    )
    _str(readback["uid_map"], f"{where}.uid_map")
    _str(readback["gid_map"], f"{where}.gid_map")
    _require(
        isinstance(readback["user"], str)
        and _USER_IDS.fullmatch(readback["user"]) is not None,
        f"{where}.user is <uid>:<gid>",
    )
    _sorted_strings(
        readback["capabilities"], f"{where}.capabilities", max_items=64, max_len=64
    )
    _bool(readback["no_new_privileges"], f"{where}.no_new_privileges")
    _bool(readback["privileged"], f"{where}.privileged")
    _str(readback["network_mode"], f"{where}.network_mode", max_len=255)
    _str(readback["cgroup_parent"], f"{where}.cgroup_parent")
    _str(readback["apparmor"], f"{where}.apparmor", max_len=255)
    for name in ("memory_bytes", "memory_swap_bytes", "nano_cpus", "pids_limit"):
        _int(readback[name], f"{where}.{name}")
    cpuset = readback["cpuset"]
    _require(
        isinstance(cpuset, str)
        and (cpuset == "" or _CPUSET.fullmatch(cpuset) is not None),
        f"{where}.cpuset is a cpuset list or empty",
    )
    _sorted_strings(
        readback["devices"], f"{where}.devices", max_items=256, max_len=4096
    )
    for name in (
        "seccomp_oci_sha256",
        "readonly_paths_sha256",
        "masked_paths_sha256",
        "binds_sha256",
        "readback_sha256",
    ):
        _hex(readback[name], f"{where}.{name}")
    return readback


def _v5_no_privilege(readback: Mapping[str, Any], where: str) -> None:
    _require(readback["capabilities"] == [], f"{where}.capabilities is empty")
    _require(readback["no_new_privileges"] is True, f"{where}.no_new_privileges")
    _require(readback["privileged"] is False, f"{where}.privileged is false")
    _require(readback["devices"] == [], f"{where}.devices is empty")


def _v5_posture_ok(session: Mapping[str, Any]) -> None:
    """``posture`` (v5): both read-backs (types), and the values the placement rules fix for
    ``podman-service-v1``: neither container has a capability, a device or privileges; both run
    the variant's seccomp profile as Podman converted it; the workload runs as the policy's
    non-root identity with ``network_mode`` none and the session's runtime-policy resources; the
    supervisor runs as the same identity in the egress netns, from the pinned supervisor image,
    with ``openshell.supervisor.resources``."""
    posture = _keys(session["posture"], POSTURE_KEYS_V5, "session.posture")
    _require(posture["version"] == OPENSHELL_POSTURE_VERSION, "session.posture.version")
    _require(
        posture["maintenance_access"] is False, "session.posture.maintenance_access"
    )
    shell = session["openshell"]
    workload = _v5_readback_ok(posture["workload"], "session.posture.workload")
    supervisor = _v5_readback_ok(posture["supervisor"], "session.posture.supervisor")
    oci = shell["workload"]["seccomp_oci_sha256"]
    for side, readback in (("workload", workload), ("supervisor", supervisor)):
        where = f"session.posture.{side}"
        _v5_no_privilege(readback, where)
        _require(
            readback["seccomp_oci_sha256"] == oci,
            f"{where}.seccomp_oci_sha256 is openshell.workload.seccomp_oci_sha256",
        )
    ids = f"{shell['workload']['uid']}:{shell['workload']['gid']}"
    for side, readback in (("workload", workload), ("supervisor", supervisor)):
        _require(
            readback["user"] == ids,
            f"session.posture.{side}.user is the policy's identity",
        )
    _require(
        workload["network_mode"] == OPENSHELL_WORKLOAD_NETWORK_MODE,
        "session.posture.workload.network_mode is none",
    )
    _require(
        supervisor["network_mode"] == OPENSHELL_SUPERVISOR_NETWORK_MODE,
        "session.posture.supervisor.network_mode is the egress netns (Podman host)",
    )
    _require(
        workload["uid_map"] != "" and workload["gid_map"] != "",
        "session.posture.workload runs in its own user namespace",
    )
    _require(
        supervisor["image_id"] == shell["images"]["supervisor"],
        "session.posture.supervisor.image_id is openshell.images.supervisor",
    )
    resources = session["resources"]
    memory = resources["memory"]["max_bytes"]
    _require(
        workload["memory_bytes"] == memory and workload["memory_swap_bytes"] == memory,
        "session.posture.workload memory and swap are the runtime policy's",
    )
    _require(
        workload["nano_cpus"] == resources["cpu"]["quota_millis"] * 1000000,
        "session.posture.workload.nano_cpus is the runtime policy's",
    )
    _require(
        workload["cpuset"] == resources["cpu"]["cpuset"],
        "session.posture.workload.cpuset is the app CPUs",
    )
    _require(
        workload["pids_limit"] == resources["pids_max"],
        "session.posture.workload.pids_limit is the runtime policy's",
    )
    limits = shell["supervisor"]["resources"]
    _require(
        supervisor["memory_bytes"] == limits["memory_bytes"]
        and supervisor["memory_swap_bytes"] == limits["memory_bytes"],
        "session.posture.supervisor memory and swap are openshell.supervisor.resources'",
    )
    _require(
        supervisor["nano_cpus"] == limits["cpu_millis"] * 1000000,
        "session.posture.supervisor.nano_cpus is openshell.supervisor.resources'",
    )
    _require(
        supervisor["pids_limit"] == limits["pids_max"],
        "session.posture.supervisor.pids_limit is openshell.supervisor.resources'",
    )


def _v5_assets_ok(value: Any, where: str) -> None:
    _require(
        isinstance(value, Mapping) and 1 <= len(value) <= MAX_OPENSHELL_ASSETS,
        f"{where} names 1 to {MAX_OPENSHELL_ASSETS} release assets",
    )
    for name, digest in value.items():
        _require(
            isinstance(name, str) and _ASSET_NAME.fullmatch(name) is not None,
            f"{where} names a release asset",
        )
        _hex(digest, f"{where}[{name}]")


def _v5_plan_ok(session: Mapping[str, Any], relay: Any) -> None:
    """The egress plan a variant session carries: a direct sandbox's is plan v1 with the derived
    agent phase only; a hosted agent sandbox's is plan v2 whose ``agent.relay`` is the session's
    relay and whose ``grading`` phase is present (so the advance that triggers the grade handoff
    exists). The plan's own rules are SL-12's and the egress plan module's."""
    plan = session["egress"]["plan"]
    agent = plan.get("agent")
    _require(isinstance(agent, Mapping), "session.egress.plan.agent is a phase")
    _require(plan.get("setup") is None, "session.egress.plan.setup is null")
    if session["role"] == "console":
        _require(
            plan.get("schema") == EGRESS_PLAN_SCHEMA_V1,
            "a direct variant sandbox's plan is chutes.sandbox-egress-plan.v1",
        )
        _require(plan.get("grading") is None, "session.egress.plan.grading is null")
        _require("relay" not in agent, "a direct variant sandbox's plan has no relay")
        return
    _require(
        plan.get("schema") == EGRESS_PLAN_SCHEMA_V2,
        "a hosted agent sandbox's plan is chutes.sandbox-egress-plan.v2",
    )
    _require(
        isinstance(plan.get("grading"), Mapping),
        "a hosted agent sandbox's plan has a grading phase",
    )
    _require(
        _same(
            agent.get("relay"),
            {"address": relay["address"], "name": relay["name"], "port": relay["port"]},
        ),
        "session.egress.plan.agent.relay is openshell.relay's name, address and port",
    )


# The hook files ``hooks_sha256`` lists, by the name each has in the sandbox's layout (the sandbox
# package's ``chutes_sandbox.openshell.layout``: ``hooks.d/chutes-openshell-masks.json``,
# ``hook-config.json`` and the program ``hook.py``) and the session digest that names it.
OPENSHELL_HOOK_FILES = (
    ("chutes-openshell-masks.json", "hook_json_sha256"),
    ("hook-config.json", "hook_config_sha256"),
    ("hook.py", "hook_program_sha256"),
)


def openshell_hooks_list(
    hook_json_sha256: str, hook_config_sha256: str, hook_program_sha256: str
) -> bytes:
    """The canonical list of the variant's hook files (the export's blob ``hooks_sha256``
    names): ``[{name, sha256}]`` sorted by name, over ``OPENSHELL_HOOK_FILES``."""
    digests = {
        "hook_json_sha256": hook_json_sha256,
        "hook_config_sha256": hook_config_sha256,
        "hook_program_sha256": hook_program_sha256,
    }
    listing = [
        {"name": name, "sha256": digests[key]}
        for name, key in sorted(OPENSHELL_HOOK_FILES)
    ]
    return canonical(listing)


def openshell_hooks_sha256(
    hook_json_sha256: str, hook_config_sha256: str, hook_program_sha256: str
) -> str:
    """``hooks_sha256`` for the three hook digests (``openshell_hooks_list``'s sha256)."""
    return sha256_hex(
        openshell_hooks_list(hook_json_sha256, hook_config_sha256, hook_program_sha256)
    )


def _v5_openshell_ok(session: Mapping[str, Any]) -> None:
    """The ``openshell`` block."""
    role = session["role"]
    shell = _keys(session["openshell"], OPENSHELL_SESSION_KEYS, "session.openshell")
    where = "session.openshell"
    _require(
        isinstance(shell["version"], str)
        and _OPENSHELL_VERSION.fullmatch(shell["version"]) is not None,
        f"{where}.version is a release version",
    )
    release = _keys(shell["release"], OPENSHELL_RELEASE_KEYS, f"{where}.release")
    _v5_assets_ok(release["tarballs"], f"{where}.release.tarballs")
    _v5_assets_ok(release["checksum_files"], f"{where}.release.checksum_files")
    binaries = _keys(shell["binaries"], OPENSHELL_BINARY_KEYS, f"{where}.binaries")
    for name in OPENSHELL_BINARY_KEYS:
        _hex(binaries[name], f"{where}.binaries.{name}")
    images = _keys(shell["images"], OPENSHELL_IMAGE_KEYS, f"{where}.images")
    for name in OPENSHELL_IMAGE_KEYS:
        _require(
            isinstance(images[name], str)
            and _DIGEST.fullmatch(images[name]) is not None,
            f"{where}.images.{name} is sha256:<hex>",
        )
    _require(shell["placement"] in OPENSHELL_PLACEMENTS, f"{where}.placement")
    # podman-service-v1 gives the supervisor no rules file (its binary's digest covers its
    # embedded rules) and names the service's containers.conf override and hook files.
    _require(shell["rego_sha256"] is None, f"{where}.rego_sha256 is null")
    # Shared wave 3: every file the export carries for ``podman-service-v1`` is named by its own
    # digest, so it can be fetched by name: ``storage_conf_sha256`` (the service's
    # ``storage.conf``), ``hook_json_sha256``, ``hook_config_sha256`` and ``hook_program_sha256``
    # (the files ``hooks_sha256`` lists).
    for name in (
        "gateway_config_sha256",
        "podman_conf_sha256",
        "storage_conf_sha256",
        "hooks_sha256",
        "hook_json_sha256",
        "hook_config_sha256",
        "hook_program_sha256",
        "base_policy_sha256",
        "compiled_policy_sha256",
    ):
        _hex(shell[name], f"{where}.{name}")
    # ``hooks_sha256`` is the canonical list of exactly those three hook files under
    # their pinned names (``openshell_hooks_sha256``), so each digest names the file it lists.
    _require(
        shell["hooks_sha256"]
        == openshell_hooks_sha256(
            shell["hook_json_sha256"],
            shell["hook_config_sha256"],
            shell["hook_program_sha256"],
        ),
        f"{where}.hooks_sha256 lists the hook JSON, its configuration and its program",
    )
    gateway = _keys(
        shell["gateway_policy"],
        OPENSHELL_GATEWAY_POLICY_KEYS,
        f"{where}.gateway_policy",
    )
    _int(gateway["version"], f"{where}.gateway_policy.version", minimum=1)
    _hex(gateway["policy_hash"], f"{where}.gateway_policy.policy_hash")
    _hex(
        gateway["supervisor_policy_hash"],
        f"{where}.gateway_policy.supervisor_policy_hash",
    )
    fence = _keys(shell["fence"], OPENSHELL_FENCE_KEYS, f"{where}.fence")
    _require(
        fence["derivation"] == OPENSHELL_FENCE_DERIVATION, f"{where}.fence.derivation"
    )
    _require(
        fence["plan_sha256"] == session["egress"]["plan_sha256"],
        f"{where}.fence.plan_sha256 is session.egress.plan_sha256",
    )
    telemetry = _keys(
        shell["telemetry"], OPENSHELL_TELEMETRY_KEYS, f"{where}.telemetry"
    )
    _require(telemetry["enabled"] is False, f"{where}.telemetry.enabled is false")
    _require(telemetry["checked"] is True, f"{where}.telemetry.checked is true")
    _require(
        telemetry["setting"] == OPENSHELL_TELEMETRY_SETTING,
        f"{where}.telemetry.setting",
    )
    denied = _sorted_strings(
        telemetry["denied_names"],
        f"{where}.telemetry.denied_names",
        max_items=MAX_DENIED_NAMES,
        max_len=253,
    )
    for index, name in enumerate(denied):
        _v5_name_ok(name, f"{where}.telemetry.denied_names[{index}]")
    _require(
        OPENSHELL_TELEMETRY_NAME in denied,
        f"{where}.telemetry.denied_names names {OPENSHELL_TELEMETRY_NAME}",
    )
    workload = _keys(shell["workload"], OPENSHELL_WORKLOAD_KEYS, f"{where}.workload")
    _v5_ids_ok(workload["uid"], f"{where}.workload.uid")
    _v5_ids_ok(workload["gid"], f"{where}.workload.gid")
    _require(workload["network"] == "none", f"{where}.workload.network is none")
    _require(workload["capabilities"] == [], f"{where}.workload.capabilities is empty")
    _hex(workload["seccomp_sha256"], f"{where}.workload.seccomp_sha256")
    _hex(workload["seccomp_oci_sha256"], f"{where}.workload.seccomp_oci_sha256")
    _require(
        workload["landlock"] in OPENSHELL_LANDLOCK_MODES, f"{where}.workload.landlock"
    )
    supervisor = _keys(
        shell["supervisor"], OPENSHELL_SUPERVISOR_KEYS, f"{where}.supervisor"
    )
    _require(
        supervisor["uid"] == workload["uid"] and supervisor["gid"] == workload["gid"],
        f"{where}.supervisor runs as the workload's uid and gid (P-3)",
    )
    _require(supervisor["network"] == "egress", f"{where}.supervisor.network is egress")
    _require(
        supervisor["capabilities"] == [], f"{where}.supervisor.capabilities is empty"
    )
    limits = _keys(
        supervisor["resources"],
        OPENSHELL_SUPERVISOR_RESOURCE_KEYS,
        f"{where}.supervisor.resources",
    )
    for name in OPENSHELL_SUPERVISOR_RESOURCE_KEYS:
        _int(limits[name], f"{where}.supervisor.resources.{name}", minimum=1)
    providers = shell["providers"]
    _require(
        isinstance(providers, list) and len(providers) <= OPENSHELL_MAX_PROVIDERS,
        f"{where}.providers lists at most {OPENSHELL_MAX_PROVIDERS} providers",
    )
    for index, provider in enumerate(providers):
        item = _keys(provider, OPENSHELL_PROVIDER_KEYS, f"{where}.providers[{index}]")
        _require(
            isinstance(item["name"], str)
            and _PROVIDER_NAME.fullmatch(item["name"]) is not None,
            f"{where}.providers[{index}].name",
        )
        _hex(item["profile_sha256"], f"{where}.providers[{index}].profile_sha256")
    names = [provider["name"] for provider in providers]
    _require(
        names == sorted(set(names)), f"{where}.providers are sorted by distinct name"
    )
    _require(shell["advisor"] == "off", f"{where}.advisor is off")
    _require(_same(shell["otlp"], {"sink": OPENSHELL_OTLP_SINK}), f"{where}.otlp.sink")
    relay = shell["relay"]
    if role == "console":
        _require(
            OPENSHELL_RELAY_PROVIDER not in names,
            f"{where}.providers: {OPENSHELL_RELAY_PROVIDER} is reserved for hosted runs",
        )
        _require(relay is None, f"{where}.relay is null for a direct sandbox")
    else:
        _require(
            names == [OPENSHELL_RELAY_PROVIDER],
            f"{where}.providers is exactly {OPENSHELL_RELAY_PROVIDER} for a hosted agent",
        )
        relay = _keys(relay, OPENSHELL_RELAY_KEYS, f"{where}.relay")
        _v5_name_ok(relay["name"], f"{where}.relay.name")
        try:
            address = ipaddress.IPv4Address(relay["address"])
        except (ValueError, TypeError):
            raise SessionError(f"{where}.relay.address is an IPv4 address") from None
        _require(
            relay["address"] == str(address)
            and any(address in network for network in RELAY_ADDRESS_NETWORKS),
            f"{where}.relay.address is the runner TD's VPC address (RFC 1918)",
        )
        _int(relay["port"], f"{where}.relay.port", minimum=1)
        _require(relay["port"] <= 65535, f"{where}.relay.port")
        _hex(relay["issuer_spki_sha256"], f"{where}.relay.issuer_spki_sha256")
    _v5_plan_ok(session, relay)


def _v5_keys_ok(keys: Any) -> None:
    """v3's keys with ``key_release_x25519`` required (the client seals to it)."""
    keys = _keys(keys, SESSION_KEY_KEYS_V3, "session.keys")
    _hex(keys["transcript_ed25519"], "session.keys.transcript_ed25519")
    for name in (
        "serving_leaf_spki_sha256",
        "client_spki_sha256",
        "issuer_spki_sha256",
    ):
        _hex(keys[name], f"session.keys.{name}")
    _str(keys["issuer_cert_pem"], "session.keys.issuer_cert_pem", max_len=16384)
    _require(
        isinstance(keys["key_release_x25519"], str)
        and _X25519_HEX.fullmatch(keys["key_release_x25519"]) is not None,
        "session.keys.key_release_x25519 is 32 bytes as lowercase hex",
    )


def validate_session_v5(session: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-session.v5`` schema of an OpenShell variant sandbox:
   v4's 31 keys plus ``sandbox_variant`` and ``openshell``. Raises
    SessionError, for a value of the wrong JSON type anywhere too. v4's rules hold for an
    isolated console or agent session, except:

    * ``sandbox_variant`` is ``openshell`` (a standard sandbox stays on v4); the role is
      ``console`` or ``agent``; ``tee_type`` is one of ``OPENSHELL_TEE_TYPES``; the boundary is
      isolated;
    * ``posture`` is ``sandbox-posture-openshell-v1`` with the workload's and the supervisor's
      read-backs (``_v5_posture_ok``);
    * ``keys.key_release_x25519`` is required;
    * ``openshell`` names the pinned release, the binary and image digests, the placement, the
      base and compiled policy digests, the gateway's loaded base, the fence (equal to
      ``egress.plan_sha256``), telemetry off and checked, the workload and supervisor identity,
      the providers, the advisor off, the OTLP sink and, for a hosted agent only, the relay
      bound to the plan v2 ``agent.relay``;
    * the canonical session is at most 64 KiB.

    A v5 session with role ``runner`` (shared wave 2) is the runner TD of an OpenShell variant
    run: v4's runner session exactly (``validate_session_v4`` over it without the two keys),
    plus ``sandbox_variant: "openshell"`` and ``openshell: null`` (the runner runs no OpenShell;
    the key marks its chain as record v5, whose runner kinds carry the model relay's
    ``relay_call``), on a TEE with a variant release (``OPENSHELL_TEE_TYPES``). v2-v4 runner
    sessions and their chains are unchanged. Shared wave 3.1 (v5 in place): its ``keys`` also
    name the relay root, ``relay_root_cert_pem`` (PEM, at most ``MAX_RELAY_ROOT_PEM``
    characters) and ``relay_root_spki_sha256``, held to ``check_relay_root``; no other session
    carries them.

    Shared wave 3 amends v5 in place (no client release reads v5): every v5 session names
    ``oci_runtime``, null for the variant (any role); a session with ``sandbox_variant:
    "standard"`` is a gVisor sandbox's (``_gvisor_session_v5_ok``: v4's shared console session,
    ``openshell`` null, the posture ``sandbox-posture-gvisor-v1`` and the ``oci_runtime`` block).
    A runc sandbox keeps issuing v4."""
    return _v3_typed("session", _session_v5_ok, session)


def _runner_session_v5_ok(session: Mapping[str, Any]) -> Mapping[str, Any]:
    _require(session["schema"] == SESSION_SCHEMA_V5, "session.schema")
    _require(
        session["sandbox_variant"] == OPENSHELL_VARIANT,
        "session.sandbox_variant is openshell (the runner of a variant run)",
    )
    _require(
        session["openshell"] is None,
        "session.openshell is null for a variant run's runner",
    )
    _require(
        session["oci_runtime"] is None,
        "session.oci_runtime is null for a variant run's runner",
    )
    # Shared wave 3.1: the runner's keys name the relay root (``RELAY_ROOT_KEYS``), held to
    # ``check_relay_root``; v4's runner rules hold over the rest.
    keys = _keys(session["keys"], SESSION_KEY_KEYS_V3 + RELAY_ROOT_KEYS, "session.keys")
    _str(
        keys["relay_root_cert_pem"],
        "session.keys.relay_root_cert_pem",
        max_len=MAX_RELAY_ROOT_PEM,
    )
    _hex(keys["relay_root_spki_sha256"], "session.keys.relay_root_spki_sha256")
    projection = {
        name: value
        for name, value in session.items()
        if name not in ("sandbox_variant", "openshell", "oci_runtime")
    }
    projection["schema"] = SESSION_SCHEMA_V4
    projection["keys"] = {
        name: value for name, value in keys.items() if name not in RELAY_ROOT_KEYS
    }
    _session_v4_ok(projection)
    _relay_root_ok(keys["relay_root_cert_pem"], session)
    _require(
        session["tee_type"] in OPENSHELL_TEE_TYPES,
        "session.tee_type is a TEE with a variant release",
    )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


def _session_v5_ok(session: Any) -> Mapping[str, Any]:
    _keys(session, SESSION_KEYS_V5, "session")
    if session["role"] == RUNNER_ROLE:
        return _runner_session_v5_ok(session)
    _require(session["schema"] == SESSION_SCHEMA_V5, "session.schema")
    if session["sandbox_variant"] == STANDARD_VARIANT:
        return _gvisor_session_v5_ok(session)
    _require(
        session["sandbox_variant"] == OPENSHELL_VARIANT,
        "session.sandbox_variant is openshell, or standard in a gVisor trust domain (a runc "
        "sandbox stays on v4)",
    )
    _require(
        session["oci_runtime"] is None,
        "session.oci_runtime is null for the OpenShell variant",
    )
    _require(is_uuid4(session["sandbox_id"]), "session.sandbox_id is a lowercase uuid4")
    _require(
        session["role"] in OPENSHELL_ROLES,
        "session.role is console or agent for the variant",
    )
    _v3_ids_ok(session)
    role = session["role"]
    _hex(session["start_request_sha256"], "session.start_request_sha256")
    _hex(session["service_nonce"], "session.service_nonce")
    _str(session["server_id"], "session.server_id", max_len=128)
    _str(session["measurement_name"], "session.measurement_name", max_len=256)
    _int(session["enrollment_generation"], "session.enrollment_generation", minimum=1)
    _str(session["release_id"], "session.release_id", max_len=128)
    row = _v4_platform_ok(session)
    _require(
        session["tee_type"] in OPENSHELL_TEE_TYPES,
        "session.tee_type is a TEE with a variant release",
    )
    mode = _v4_boundary_ok(session, row)
    _require(mode == "isolated", "session.boundary.mode is isolated for the variant")
    policy = _v3_runtime_policy(session)
    _require(
        session["platform"]["mem_total_bytes"]
        >= policy["app"]["memory_bytes"] + CONTROL_RESERVE_V3["memory_bytes"],
        "session.platform.mem_total_bytes covers the app and the control reserve",
    )
    resources = _keys(session["resources"], RESOURCE_KEYS, "session.resources")
    storage = _keys(
        resources["storage"], RESOURCE_STORAGE_KEYS_V4, "session.resources.storage"
    )
    try:
        expected = resources_v4(
            policy, scratch_total_bytes=storage["scratch_total_bytes"]
        )
    except SessionError as exc:
        raise SessionError(f"session.resources.storage: {exc}") from None
    _require(
        _same(resources, expected),
        "session.resources equal the static policy of the storage mode",
    )
    _v3_task_image_ok(session["task_image"], role)
    _v3_process_ok(session["process"], role)
    _v3_egress_ok(session)
    _v5_keys_ok(session["keys"])
    _v5_openshell_ok(session)
    _v5_posture_ok(session)
    for name in ("agent_version", "sandboxd_version"):
        _str(session[name], f"session.{name}", max_len=128)
    _require(
        isinstance(session["issued_at"], str)
        and _WALL_TIME.fullmatch(session["issued_at"]) is not None,
        "session.issued_at",
    )
    _int(session["monotonic_anchor_ns"], "session.monotonic_anchor_ns")
    _int(session["lifetime_max_seconds"], "session.lifetime_max_seconds", minimum=1)
    _require(
        session["lifetime_max_seconds"] <= 86400,
        "session.lifetime_max_seconds <= 86400",
    )
    _int(
        session["bootstrap_deadline_seconds"],
        "session.bootstrap_deadline_seconds",
        minimum=1,
    )
    _require(
        session["bootstrap_deadline_seconds"] <= 600,
        "session.bootstrap_deadline_seconds <= 600",
    )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


def is_openshell_session(session: Any) -> bool:
    """Whether a document claims to be a variant sandbox's session: its signed ``schema`` is v5,
    its role is not ``runner`` (a v5 runner session is a variant run's runner TD, which runs no
    OpenShell; ``runner_session`` names it) and it is not a gVisor sandbox's (a v5 session with
    ``sandbox_variant: "standard"``, shared wave 3: ``is_gvisor_session``)."""
    return (
        isinstance(session, Mapping)
        and session.get("schema") == SESSION_SCHEMA_V5
        and session.get("role") != RUNNER_ROLE
        and session.get("sandbox_variant") != STANDARD_VARIANT
    )


# --- record v5 ------------------------------------------------

# The variant's operations (an accept before any effect and one outcome, paired by op and
# ``request_id``) and events (sandboxd, stage ``outcome``, no request, as every sandbox-chain
# event: ``open``, the egress events, ``process_exit``, ``cotenancy``).
OPENSHELL_OPERATIONS = ("openshell_policy", "openshell_credentials", "grade_handoff")
OPENSHELL_EVENTS = (
    "openshell_ready",
    "openshell_decision",
    "openshell_log_gap",
    "openshell_decision_summary",
)
OPENSHELL_KINDS = OPENSHELL_OPERATIONS + OPENSHELL_EVENTS
EVENT_KINDS_V5 = EVENT_KINDS_V3 + OPENSHELL_EVENTS
EXEC_VIA = ("openshell", "grader")
ENDPOINT_KEYS = ("enforcement", "host", "ports", "rule")
ENDPOINT_ENFORCEMENTS = ("enforce", "audit", "l4")
OPENSHELL_DECISIONS = ("allow", "deny", "audit", "cut")
BINARY_SOURCES = ("event", "correlated", "unknown")
OPENSHELL_PROTOCOLS = ("tcp", "dns", "rest", "rest-transformed", "graphql", "json-rpc")
OPENSHELL_L7_PROTOCOLS = ("rest", "rest-transformed", "graphql", "json-rpc")
OCSF_SOURCES = ("gateway", "supervisor")
OCSF_CAPTURE_NAMES = {
    "gateway": "gateway-ocsf.jsonl",
    "supervisor": "supervisor-stderr.log",
}
LOG_GAP_SOURCES = ("supervisor", "gateway", "otlp")
LOG_GAP_KINDS = (
    "truncated",
    "restarted",
    "unmatched_broker",
    "parse_error",
    "capped",
    "capture_error",
    # Shared wave 3: decisions sandboxd counted without recording them (its record
    # budget for decisions and gaps refused one, or the relay-allow cap was reached).
    "counted_only",
)
# At most 1,000 decision records per sandbox; once 900 are recorded only deny, audit and cut
# decisions are recorded individually. Relay allows are outside the cap.
DECISION_CAP = 1000
DECISION_CAP_ANY = 900
CAPPED_DECISIONS = ("deny", "audit", "cut")
# Shared wave 3: the variant's decision and gap records get their own bound. Relay allows were
# outside every cap, bounded only by the relay's per-trial request cap, which a looping tool can
# pass over keep-alive (each such request still reaches the relay and logs an allow in the agent
# TD). At most RELAY_DECISION_CAP of them are recorded (four per request of the relay's 500, a
# request's connection and layer-7 decisions and a retry's); past it they are counted only
# (``beyond_cap``, with a ``counted_only`` gap). At most LOG_GAP_CAP gap records per chain (a gap
# carries a count, so sandboxd aggregates).
RELAY_DECISION_CAP = 2000
LOG_GAP_CAP = 256
MAX_SUMMARY_COUNTS = 4096
MAX_ENDPOINTS = 512
MAX_OTLP_FILES = 256
CAPTURE_EXPORT_MAX_BYTES = 32 * 1024**2
# The most bytes one stored capture line takes, its LF included. sandboxd's LogTail
# (the sandbox package's ``chutes_sandbox.openshell.capture``) keeps a pending line of at most 1 MiB
# (``MAX_PENDING_LINE``) and reads 1 MiB at a time (``READ_CHUNK``), so a line it stores is at most
# 2 MiB; ``CaptureFile.append`` stores whole lines and caps only when the next one does not fit.
# So a capture file that reached its cap (``truncated``, the source's ``capped`` gap) holds more
# than CAPTURE_EXPORT_MAX_BYTES - CAPTURE_LINE_MAX_BYTES bytes; a smaller one is refused.
CAPTURE_LINE_MAX_BYTES = 2 * 1024**2 + 1
OTLP_CAPTURE_MAX_BYTES = 32 * 1024**2
# What a completed grade handoff stopped: the OpenShell pair, the gateway and the
# per-sandbox Podman service.
HANDOFF_STOPPED = ("gateway", "podman-service", "supervisor", "workload")
HANDOFF_STATUSES = ("completed", "failed")
# Shared wave 3: sandboxd does not restart a lost gateway; it fails the sandbox with this
# self-close reason (the API answers ``openshell_unavailable``, reason ``gateway_lost``). Only a
# variant chain's close may give it.
GATEWAY_LOST = "gateway_lost"
OPENSHELL_CLOSE_REASONS = CLOSE_REASONS + (GATEWAY_LOST,)
OPENSHELL_POLICY_ERROR_CODES = (
    "openshell_policy_invalid",
    "openshell_outside_fence",
    "openshell_unavailable",
    "sandbox_not_running",
)
CREDENTIAL_ERROR_CODES = (
    "credential_release_refused",
    "openshell_unavailable",
    "sandbox_not_running",
)
OPENSHELL_READY_KEYS = ("base", "ocsf_sources", "posture", "probe", "telemetry")
PROBE_KEYS = ("landlock_abi", "qualified", "stages")
READY_BASE_KEYS = (
    "audit_endpoints",
    "compiled_sha256",
    "gateway_policy_hash",
    "gateway_version",
    "policy_sha256",
    "supervisor_policy_hash",
)
OCSF_SOURCE_KEYS = ("path_kind", "source")
POLICY_ACCEPT_KEYS = (
    "added",
    "audit_endpoints",
    "compiled_sha256",
    "note_sha256",
    "policy_sha256",
    "removed",
    "requester",
    "revision",
    "within_fence",
)
POLICY_REQUESTER_KEYS = ("caller_kind", "owner")
POLICY_OUTCOME_KEYS = (
    "connections_closed",
    "error_code",
    "gateway_policy_hash",
    "gateway_version",
    "loaded_at_ms",
    "status",
    "supervisor_policy_hash",
)
CREDENTIALS_ACCEPT_KEYS = (
    "envelope_sha256",
    "providers",
    "recipient_x25519",
    "replace",
)
CREDENTIALS_OUTCOME_KEYS = ("error_code", "installed", "refusal", "status")
DECISION_KEYS = (
    "binary",
    "binary_sha256",
    "binary_source",
    "decision",
    "enforcement",
    "engine",
    "host",
    "method",
    "ocsf_time_ms",
    "path",
    "policy",
    "port",
    "protocol",
    "reason",
    "relay",
    "revision",
    "revision_window",
    "source_line_sha256",
)
LOG_GAP_KEYS = ("count", "detail", "kind", "source")
SUMMARY_KEYS = (
    "beyond_cap",
    "counts",
    "ocsf_files",
    "otlp_files",
    "recorded",
    "relay_recorded",
)
SUMMARY_COUNT_KEYS = ("binary", "count", "decision", "enforcement", "host", "method")
OCSF_FILE_KEYS = ("bytes", "name", "sha256", "source", "truncated")
OTLP_FILE_KEYS = ("bytes", "name", "sha256", "truncated")
HANDOFF_ACCEPT_KEYS = ("workload_container",)
HANDOFF_OUTCOME_KEYS = (
    "diff_entries",
    "diff_sha256",
    "error_code",
    "grader_posture",
    "image_id",
    "status",
    "stopped",
    "workspace_sha256",
)
# The caps of the strings a decision carries (the OCSF mapping cuts to them, so the mapping and
# the record agree).
DECISION_STRING_CAPS = {
    "binary": 4096,
    "host": 253,
    "method": 16,
    "path": 4096,
    "engine": 64,
    "policy": 128,
    "reason": 512,
}


def _endpoints_ok(value: Any, where: str, *, audit_only: bool = False) -> list:
    """A list of ``Endpoint = {rule, host, ports, enforcement}``, sorted by
    ``(rule, host)`` with each pair once; ``audit_only`` for a list of audit endpoints.
    """
    _require(
        isinstance(value, list) and len(value) <= MAX_ENDPOINTS,
        f"{where} is a list of at most {MAX_ENDPOINTS} endpoints",
    )
    pairs = []
    for index, entry in enumerate(value):
        item = f"{where}[{index}]"
        endpoint = _keys(entry, ENDPOINT_KEYS, item)
        _require(
            isinstance(endpoint["rule"], str)
            and _RULE_KEY.fullmatch(endpoint["rule"]) is not None,
            f"{item}.rule is a policy rule key",
        )
        host = endpoint["host"]
        _require(
            isinstance(host, str)
            and len(host) <= 253
            and _HOST_PATTERN.fullmatch(host) is not None,
            f"{item}.host is a host or wildcard pattern",
        )
        ports = endpoint["ports"]
        _require(
            isinstance(ports, list)
            and 1 <= len(ports) <= 16
            and all(type(port) is int and 1 <= port <= 65535 for port in ports)
            and ports == sorted(set(ports)),
            f"{item}.ports is a sorted list of 1 to 16 distinct ports",
        )
        _require(
            endpoint["enforcement"] in ENDPOINT_ENFORCEMENTS, f"{item}.enforcement"
        )
        if audit_only:
            _require(endpoint["enforcement"] == "audit", f"{item} is an audit endpoint")
        pairs.append((endpoint["rule"], host))
    _require(
        pairs == sorted(set(pairs)), f"{where} is sorted by (rule, host), each once"
    )
    return value


def _nullable_str(value: Any, where: str, max_len: int) -> None:
    _str(value, where, nullable=True, max_len=max_len)


def _openshell_ready_ok(data: Any, session: Mapping[str, Any], where: str) -> None:
    ready = _keys(data, OPENSHELL_READY_KEYS, where)
    probe = _keys(ready["probe"], PROBE_KEYS, f"{where}.probe")
    _require(probe["qualified"] is True, f"{where}.probe.qualified is true")
    _int(probe["landlock_abi"], f"{where}.probe.landlock_abi", minimum=1)
    stages = probe["stages"]
    _require(
        isinstance(stages, list)
        and len(stages) <= MAX_PROBE_STAGES
        and all(
            isinstance(stage, str) and _PROBE_STAGE.fullmatch(stage) is not None
            for stage in stages
        ),
        f"{where}.probe.stages is a list of stage names",
    )
    posture = _keys(ready["posture"], ("supervisor", "workload"), f"{where}.posture")
    for side in ("supervisor", "workload"):
        _require(
            posture[side] == _dig(session, "posture", side, "readback_sha256"),
            f"{where}.posture.{side} is the session's read-back digest",
        )
    base = _keys(ready["base"], READY_BASE_KEYS, f"{where}.base")
    shell = session.get("openshell")
    expected = {
        "policy_sha256": _dig(shell, "base_policy_sha256"),
        "compiled_sha256": _dig(shell, "compiled_policy_sha256"),
        "gateway_version": _dig(shell, "gateway_policy", "version"),
        "gateway_policy_hash": _dig(shell, "gateway_policy", "policy_hash"),
        "supervisor_policy_hash": _dig(
            shell, "gateway_policy", "supervisor_policy_hash"
        ),
    }
    for name, value in expected.items():
        _require(base[name] == value, f"{where}.base.{name} is the session's")
    _endpoints_ok(
        base["audit_endpoints"], f"{where}.base.audit_endpoints", audit_only=True
    )
    _require(
        _same(ready["telemetry"], {"checked": True, "enabled": False}),
        f"{where}.telemetry is off and checked",
    )
    sources = ready["ocsf_sources"]
    _require(
        isinstance(sources, list) and len(sources) == len(OCSF_SOURCES),
        f"{where}.ocsf_sources names both sources",
    )
    for index, source in enumerate(sources):
        item = _keys(source, OCSF_SOURCE_KEYS, f"{where}.ocsf_sources[{index}]")
        _require(
            item["source"] == OCSF_SOURCES[index],
            f"{where}.ocsf_sources[{index}].source (sorted: gateway, supervisor)",
        )
        _require(
            isinstance(item["path_kind"], str)
            and _PATH_KIND.fullmatch(item["path_kind"]) is not None,
            f"{where}.ocsf_sources[{index}].path_kind",
        )


def _openshell_policy_ok(
    record: Mapping[str, Any], session: Mapping[str, Any], where: str
) -> None:
    data = record["data"]
    _require(
        session.get("role") == "console",
        f"{where}: a run-owned agent sandbox's policy is fixed for the trial",
    )
    if record["stage"] == "accept":
        _keys(data, POLICY_ACCEPT_KEYS, where)
        _int(data["revision"], f"{where}.revision", minimum=1)
        _hex(data["policy_sha256"], f"{where}.policy_sha256")
        _hex(data["compiled_sha256"], f"{where}.compiled_sha256")
        requester = _keys(
            data["requester"], POLICY_REQUESTER_KEYS, f"{where}.requester"
        )
        _require(
            requester["caller_kind"] == record["caller_kind"],
            f"{where}.requester.caller_kind is the record's",
        )
        _str(requester["owner"], f"{where}.requester.owner", max_len=128)
        _require(requester["owner"] != "", f"{where}.requester.owner")
        _hex(data["note_sha256"], f"{where}.note_sha256", nullable=True)
        _endpoints_ok(data["added"], f"{where}.added")
        _endpoints_ok(data["removed"], f"{where}.removed")
        _endpoints_ok(
            data["audit_endpoints"], f"{where}.audit_endpoints", audit_only=True
        )
        _require(data["within_fence"] is True, f"{where}.within_fence is true")
        return
    _keys(data, POLICY_OUTCOME_KEYS, where)
    status = data["status"]
    _require(status in OUTCOME_STATUSES, f"{where}.status")
    if status == "completed":
        _int(data["gateway_version"], f"{where}.gateway_version", minimum=1)
        _hex(data["gateway_policy_hash"], f"{where}.gateway_policy_hash")
        _hex(data["supervisor_policy_hash"], f"{where}.supervisor_policy_hash")
        _int(data["loaded_at_ms"], f"{where}.loaded_at_ms")
        _int(data["connections_closed"], f"{where}.connections_closed", nullable=True)
        _require(data["error_code"] is None, f"{where}.error_code is null")
    elif status == "failed":
        _require(
            data["error_code"] in OPENSHELL_POLICY_ERROR_CODES, f"{where}.error_code"
        )
        _int(
            data["gateway_version"],
            f"{where}.gateway_version",
            minimum=1,
            nullable=True,
        )
        _hex(data["gateway_policy_hash"], f"{where}.gateway_policy_hash", nullable=True)
        _hex(
            data["supervisor_policy_hash"],
            f"{where}.supervisor_policy_hash",
            nullable=True,
        )
        _require(
            data["loaded_at_ms"] is None and data["connections_closed"] is None,
            f"{where}: a failed revision never loaded",
        )
    else:
        _require(
            all(data[name] is None for name in POLICY_OUTCOME_KEYS if name != "status"),
            f"{where}: an unknown outcome states nothing else",
        )


def _provider_names(session: Mapping[str, Any]) -> list:
    providers = _dig(session, "openshell", "providers")
    if not isinstance(providers, list):
        return []
    return [_dig(provider, "name") for provider in providers]


def _openshell_credentials_ok(
    record: Mapping[str, Any], session: Mapping[str, Any], where: str
) -> None:
    data = record["data"]
    names = _provider_names(session)
    if record["stage"] == "accept":
        _keys(data, CREDENTIALS_ACCEPT_KEYS, where)
        _hex(data["envelope_sha256"], f"{where}.envelope_sha256")
        _require(
            data["recipient_x25519"] == _dig(session, "keys", "key_release_x25519"),
            f"{where}.recipient_x25519 is the session's key-release key",
        )
        providers = _sorted_strings(
            data["providers"],
            f"{where}.providers",
            max_items=OPENSHELL_MAX_PROVIDERS,
            max_len=63,
        )
        _require(providers != [], f"{where}.providers names at least one provider")
        _require(set(providers) <= set(names), f"{where}.providers are the session's")
        _bool(data["replace"], f"{where}.replace")
        return
    _keys(data, CREDENTIALS_OUTCOME_KEYS, where)
    status = data["status"]
    _require(status in OUTCOME_STATUSES, f"{where}.status")
    installed = _sorted_strings(
        data["installed"],
        f"{where}.installed",
        max_items=OPENSHELL_MAX_PROVIDERS,
        max_len=63,
    )
    _require(set(installed) <= set(names), f"{where}.installed are the session's")
    if status == "completed":
        _require(installed != [], f"{where}.installed names the providers")
        _require(
            data["error_code"] is None and data["refusal"] is None,
            f"{where}: a completed release carries no error",
        )
    elif status == "failed":
        _require(data["error_code"] in CREDENTIAL_ERROR_CODES, f"{where}.error_code")
        if data["error_code"] == "credential_release_refused":
            _require(
                data["refusal"] in CREDENTIAL_REFUSALS + ("install",),
                f"{where}.refusal is a credential release refusal",
            )
        else:
            _require(data["refusal"] is None, f"{where}.refusal is null")
    else:
        _require(
            installed == [] and data["error_code"] is None and data["refusal"] is None,
            f"{where}: an unknown outcome states nothing else",
        )


def _openshell_decision_ok(data: Any, session: Mapping[str, Any], where: str) -> None:
    decision = _keys(data, DECISION_KEYS, where)
    _int(decision["revision"], f"{where}.revision")
    _bool(decision["revision_window"], f"{where}.revision_window")
    _require(decision["binary_source"] in BINARY_SOURCES, f"{where}.binary_source")
    for name, cap in DECISION_STRING_CAPS.items():
        _nullable_str(decision[name], f"{where}.{name}", cap)
    _require(
        (decision["binary"] is None) == (decision["binary_source"] == "unknown"),
        f"{where}.binary is named exactly when its source is known",
    )
    _hex(decision["binary_sha256"], f"{where}.binary_sha256", nullable=True)
    _require(
        decision["binary"] is not None or decision["binary_sha256"] is None,
        f"{where}.binary_sha256 names a binary",
    )
    _int(decision["port"], f"{where}.port", minimum=1, nullable=True)
    _require(decision["port"] is None or decision["port"] <= 65535, f"{where}.port")
    protocol = decision["protocol"]
    _require(protocol in OPENSHELL_PROTOCOLS, f"{where}.protocol")
    if protocol not in OPENSHELL_L7_PROTOCOLS:
        _require(
            decision["method"] is None and decision["path"] is None,
            f"{where}: only a layer-7 decision names a method and path",
        )
    _require(decision["decision"] in OPENSHELL_DECISIONS, f"{where}.decision")
    _require(
        decision["enforcement"] is None
        or decision["enforcement"] in ENDPOINT_ENFORCEMENTS,
        f"{where}.enforcement",
    )
    if protocol == "dns":
        _require(
            decision["port"] is None and decision["decision"] == "deny",
            f"{where}: a policy-DNS decision is a refusal with no port",
        )
    if decision["decision"] == "cut":
        _require(protocol == "tcp", f"{where}: a revision cut is a connection event")
    _int(decision["ocsf_time_ms"], f"{where}.ocsf_time_ms")
    _hex(decision["source_line_sha256"], f"{where}.source_line_sha256")
    _bool(decision["relay"], f"{where}.relay")
    relay_name = _dig(session, "openshell", "relay", "name")
    _require(
        decision["relay"]
        is (
            session.get("role") == "agent"
            and decision["host"] is not None
            and decision["host"] == relay_name
        ),
        f"{where}.relay is true exactly for a hosted agent's relay host",
    )


def _openshell_log_gap_ok(data: Any, where: str) -> None:
    gap = _keys(data, LOG_GAP_KEYS, where)
    _require(gap["source"] in LOG_GAP_SOURCES, f"{where}.source")
    _require(gap["kind"] in LOG_GAP_KINDS, f"{where}.kind")
    _int(gap["count"], f"{where}.count", minimum=1)
    _nullable_str(gap["detail"], f"{where}.detail", 512)
    # Shared wave 3: a restart and a counted-only decision are an OpenShell process's (the
    # supervisor or the gateway); an unmatched broker admission is the supervisor's, a count only.
    if gap["kind"] in ("restarted", "counted_only"):
        _require(
            gap["source"] in OCSF_SOURCES,
            f"{where}.source is the supervisor or the gateway for {gap['kind']}",
        )
    elif gap["kind"] == "unmatched_broker":
        _require(
            gap["source"] == "supervisor",
            f"{where}.source is the supervisor for unmatched_broker",
        )
        _require(gap["detail"] is None, f"{where}.detail is null (a count only)")


def summary_count_key(entry: Mapping[str, Any]) -> tuple:
    """The key an ``openshell_decision_summary`` count is listed by (and sorted on): ``(binary,
    host, method, decision, enforcement)``, a missing value before any string."""
    return tuple(
        (entry.get(name) is not None, entry.get(name) or "")
        for name in ("binary", "host", "method", "decision", "enforcement")
    )


def _openshell_summary_ok(data: Any, where: str) -> None:
    summary = _keys(data, SUMMARY_KEYS, where)
    counts = summary["counts"]
    _require(
        isinstance(counts, list) and len(counts) <= MAX_SUMMARY_COUNTS,
        f"{where}.counts is a list of at most {MAX_SUMMARY_COUNTS} counts",
    )
    keys = []
    for index, entry in enumerate(counts):
        item = f"{where}.counts[{index}]"
        count = _keys(entry, SUMMARY_COUNT_KEYS, item)
        for name in ("binary", "host", "method"):
            _nullable_str(count[name], f"{item}.{name}", DECISION_STRING_CAPS[name])
        _require(count["decision"] in OPENSHELL_DECISIONS, f"{item}.decision")
        _require(
            count["enforcement"] is None
            or count["enforcement"] in ENDPOINT_ENFORCEMENTS,
            f"{item}.enforcement",
        )
        _int(count["count"], f"{item}.count", minimum=1)
        keys.append(summary_count_key(count))
    _require(keys == sorted(set(keys)), f"{where}.counts are sorted by distinct key")
    _int(summary["recorded"], f"{where}.recorded")
    _require(summary["recorded"] <= DECISION_CAP, f"{where}.recorded is within the cap")
    _int(summary["beyond_cap"], f"{where}.beyond_cap")
    _int(summary["relay_recorded"], f"{where}.relay_recorded")
    _require(
        summary["relay_recorded"] <= RELAY_DECISION_CAP,
        f"{where}.relay_recorded is within the relay cap",
    )
    _require(
        sum(entry["count"] for entry in counts)
        == summary["recorded"] + summary["relay_recorded"] + summary["beyond_cap"],
        f"{where}.counts add up to the recorded and the counted decisions",
    )
    files = summary["ocsf_files"]
    _require(
        isinstance(files, list) and len(files) == len(OCSF_SOURCES),
        f"{where}.ocsf_files names both capture files",
    )
    for index, entry in enumerate(files):
        item = f"{where}.ocsf_files[{index}]"
        file = _keys(entry, OCSF_FILE_KEYS, item)
        source = OCSF_SOURCES[index]
        _require(
            file["source"] == source, f"{item}.source (sorted: gateway, supervisor)"
        )
        _require(file["name"] == OCSF_CAPTURE_NAMES[source], f"{item}.name")
        _hex(file["sha256"], f"{item}.sha256")
        _int(file["bytes"], f"{item}.bytes")
        _require(file["bytes"] <= CAPTURE_EXPORT_MAX_BYTES, f"{item}.bytes is capped")
        _bool(file["truncated"], f"{item}.truncated")
        # A truncated capture file reached its cap, within one stored line of it.
        _require(
            file["truncated"] is False
            or file["bytes"] > CAPTURE_EXPORT_MAX_BYTES - CAPTURE_LINE_MAX_BYTES,
            f"{item}: a truncated capture file holds more than CAPTURE_EXPORT_MAX_BYTES less "
            "one stored line (CAPTURE_LINE_MAX_BYTES)",
        )
    otlp = summary["otlp_files"]
    _require(
        isinstance(otlp, list) and len(otlp) <= MAX_OTLP_FILES,
        f"{where}.otlp_files is a list of at most {MAX_OTLP_FILES} files",
    )
    names = []
    for index, entry in enumerate(otlp):
        item = f"{where}.otlp_files[{index}]"
        file = _keys(entry, OTLP_FILE_KEYS, item)
        _require(
            isinstance(file["name"], str)
            and _ASSET_NAME.fullmatch(file["name"]) is not None,
            f"{item}.name",
        )
        _hex(file["sha256"], f"{item}.sha256")
        _int(file["bytes"], f"{item}.bytes")
        _bool(file["truncated"], f"{item}.truncated")
        names.append(file["name"])
    _require(names == sorted(set(names)), f"{where}.otlp_files are sorted by name")
    _require(
        sum(file["bytes"] for file in otlp) <= OTLP_CAPTURE_MAX_BYTES,
        f"{where}.otlp_files hold at most {OTLP_CAPTURE_MAX_BYTES} bytes",
    )


def _grader_posture_ok(value: Any, session: Mapping[str, Any], where: str) -> None:
    """The grader's read-back: the standard posture with root (its capabilities, no new
    privileges, unprivileged, no device) under the workload's user namespace map."""
    grader = _v5_readback_ok(value, where)
    _require(grader["user"] == "0:0", f"{where}.user is root")
    _require(grader["capabilities"] != [], f"{where}.capabilities are the standard set")
    _require(grader["no_new_privileges"] is True, f"{where}.no_new_privileges")
    _require(grader["privileged"] is False, f"{where}.privileged is false")
    _require(grader["devices"] == [], f"{where}.devices is empty")
    workload = _dig(session, "posture", "workload")
    _require(
        grader["uid_map"] == _dig(workload, "uid_map")
        and grader["gid_map"] == _dig(workload, "gid_map"),
        f"{where} runs under the workload's uid and gid map",
    )


def _grade_handoff_ok(
    record: Mapping[str, Any], session: Mapping[str, Any], where: str
) -> None:
    data = record["data"]
    _require(
        session.get("role") == "agent",
        f"{where}: only a hosted agent sandbox hands off to a grader",
    )
    if record["stage"] == "accept":
        _keys(data, HANDOFF_ACCEPT_KEYS, where)
        _require(
            data["workload_container"]
            == _dig(session, "posture", "workload", "container"),
            f"{where}.workload_container is the session's workload",
        )
        return
    _keys(data, HANDOFF_OUTCOME_KEYS, where)
    status = data["status"]
    _require(status in HANDOFF_STATUSES, f"{where}.status is completed or failed")
    stopped = _sorted_strings(
        data["stopped"], f"{where}.stopped", max_items=4, max_len=32
    )
    _require(set(stopped) <= set(HANDOFF_STOPPED), f"{where}.stopped")
    failed = status == "failed"
    if not failed:
        _require(
            stopped == list(HANDOFF_STOPPED),
            f"{where}.stopped names the pair, the gateway and the Podman service",
        )
    _hex(data["diff_sha256"], f"{where}.diff_sha256", nullable=failed)
    _int(data["diff_entries"], f"{where}.diff_entries", nullable=failed)
    _hex(data["workspace_sha256"], f"{where}.workspace_sha256", nullable=failed)
    if data["image_id"] is not None or not failed:
        _require(
            isinstance(data["image_id"], str)
            and _DIGEST.fullmatch(data["image_id"]) is not None,
            f"{where}.image_id is sha256:<hex>",
        )
    if data["grader_posture"] is not None or not failed:
        _grader_posture_ok(data["grader_posture"], session, f"{where}.grader_posture")
    if failed:
        _require(
            isinstance(data["error_code"], str)
            and _DETAIL_CODE.fullmatch(data["error_code"]) is not None,
            f"{where}.error_code",
        )
    else:
        _require(data["error_code"] is None, f"{where}.error_code is null")


def _exec_v5_ok(record: Mapping[str, Any], where: str) -> None:
    """``exec`` in a variant chain: v1's record with ``via`` on the accept (``openshell``, or
    ``grader`` after a handoff; through OpenShell the ``user`` field is refused, the identity
    being the policy's) and ``runtime_pid`` on every outcome but an unknown one."""
    data = record["data"]
    _require(isinstance(data, Mapping), f"{where}.data is an object")
    if record["stage"] == "accept":
        _require("via" in data, f"{where}.data.via")
        _require(data["via"] in EXEC_VIA, f"{where}.data.via is openshell or grader")
        if data["via"] == "openshell":
            _require(
                data.get("user") is None,
                f"{where}.data.user is null (the identity is the policy's)",
            )
        stripped = {name: value for name, value in data.items() if name != "via"}
    elif data.get("status") == "outcome_unknown":
        stripped = data
    else:
        _require("runtime_pid" in data, f"{where}.data.runtime_pid")
        _int(data["runtime_pid"], f"{where}.data.runtime_pid", minimum=1, nullable=True)
        stripped = {
            name: value for name, value in data.items() if name != "runtime_pid"
        }
    _sandbox_record_v3_ok({**record, "data": stripped}, where)


def validate_record_v5(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    """A ``chutes.sandbox-record.v5`` record of a variant session's chain. Raises SessionError, for
    a value of the wrong JSON type anywhere too.

    v4's envelope and isolated ``open``, v3's operations and egress events and ``process_exit``
    with their rules, plus ``exec``'s ``via`` and ``runtime_pid`` (``_exec_v5_ok``), the
    operations ``openshell_policy`` (direct sandboxes only), ``openshell_credentials`` and
    ``grade_handoff`` (hosted agent sandboxes only), each with an SL-08 request id (``key:`` or
    ``op:``) and a caller kind, and the events ``openshell_ready``, ``openshell_decision``,
    ``openshell_log_gap`` and ``openshell_decision_summary``: sandboxd's, stage ``outcome``, no
    request. Their order is ``check_bundle_v5``'s. ``mode`` changes nothing.

    Shared wave 3: a variant chain's close may give ``gateway_lost``; the gap kinds
    name their sources and ``counted_only`` joins them; a gVisor chain's record
    v5 is ``_gvisor_record_v5_ok``'s (v4's shared kinds and the begin probe). Shared wave 4: a
    gVisor chain's close may give ``container_exited``; a variant chain's may not."""
    return _v3_typed("record", _record_v5_ok, record, session=session, mode=mode)


def _record_v5_ok(
    record: Any, *, session: Mapping[str, Any], mode: str
) -> Mapping[str, Any]:
    where = _record_envelope_v3_ok(record, session, mode, RECORD_SCHEMA_V5)
    if is_gvisor_session(session):
        return _gvisor_record_v5_ok(record, session, where)
    _require(
        session.get("schema") == SESSION_SCHEMA_V5
        and session.get("sandbox_variant") == OPENSHELL_VARIANT,
        f"{where}: a record v5 belongs to a variant session or a gVisor session",
    )
    op = record["op"]
    if runner_session(session):
        # A variant run's runner chain: record v4's runner rules (an isolated ``open``, no
        # processes, no cotenancy) over the v5 runner tables (``relay_call``).
        if op == "open":
            _require(record["observer"] == "sandboxd", f"{where}.observer")
            _require(record["stage"] == "outcome", f"{where}.stage")
            _require(
                record["request_id"] is None and record["caller_kind"] is None,
                f"{where}: events carry no request",
            )
            _open_data_v4_ok(record["data"], session, f"{where}.data")
        else:
            _require(
                op not in ("process_exit", "cotenancy"),
                f"{where}: a runner chain has no {op}",
            )
            _runner_record_v3_ok(record, session, mode, where)
        canonical(record)
        return record
    _require(
        isinstance(op, str)
        and (op in OPERATIONS or op in EVENT_KINDS_V5 or op in OPENSHELL_OPERATIONS),
        f"{where}.op {op!r} is not a record v5 kind",
    )
    if op in ("open", "process_exit") or op in OPENSHELL_EVENTS:
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        _require(record["stage"] == "outcome", f"{where}.stage")
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: events carry no request",
        )
        data = record["data"]
        if op == "open":
            _open_data_v4_ok(data, session, f"{where}.data")
        elif op == "process_exit":
            _process_exit_data_ok(data, f"{where}.data")
        elif op == "openshell_ready":
            _openshell_ready_ok(data, session, f"{where}.data")
        elif op == "openshell_decision":
            _openshell_decision_ok(data, session, f"{where}.data")
        elif op == "openshell_log_gap":
            _openshell_log_gap_ok(data, f"{where}.data")
        else:
            _openshell_summary_ok(data, f"{where}.data")
    elif op in OPENSHELL_OPERATIONS:
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        _require(record["stage"] in ("accept", "outcome"), f"{where}.stage")
        _require(record["caller_kind"] in CALLER_KINDS, f"{where}.caller_kind")
        _require(
            request_id_valid(op, record["request_id"], record["sandbox_id"]),
            f"{where}.request_id",
        )
        _require(isinstance(record["data"], Mapping), f"{where}.data is an object")
        if op == "openshell_policy":
            _openshell_policy_ok(record, session, f"{where}.data")
        elif op == "openshell_credentials":
            _openshell_credentials_ok(record, session, f"{where}.data")
        else:
            _grade_handoff_ok(record, session, f"{where}.data")
    elif op == "exec":
        _exec_v5_ok(record, where)
    else:
        # Shared wave 3: a variant chain may close ``gateway_lost``, checked as the self
        # close it is (v1's close data with v1's own self-close reason in its place; the v1
        # functions stay byte-unchanged).
        _sandbox_record_v3_ok(_gateway_lost_as_monitor_lost(record), where)
    canonical(record)
    return record


def _gateway_lost_as_monitor_lost(record: Mapping[str, Any]) -> Mapping[str, Any]:
    """A variant chain's ``close`` record with ``gateway_lost`` in v1's form: the same record
    with ``monitor_lost``, v1's self-close reason, in its place (any other record unchanged).
    The record validators and the walk check ``gateway_lost`` as a self close this way, and add
    its own rules (a completed begin, a serving gateway)."""
    data = record.get("data")
    if (
        record.get("op") == "close"
        and isinstance(data, Mapping)
        and data.get("reason") == GATEWAY_LOST
    ):
        return {**record, "data": {**data, "reason": "monitor_lost"}}
    return record


# --- check_bundle_v5: the variant's order rules -----------------------------------------------


class _WalkV5(_WalkV4):
    """``_WalkV4`` (an isolated chain: no ``cotenancy``) for a variant chain, plus the order
    rules of record v5's kinds and the checks a verifier can make from the chain
    alone (the decision order, the revision rule, the cap, the summary, the handoff):

    * ``openshell_ready`` once, after a completed ``begin`` and before any other variant kind
      and any operation accept but ``close``; a chain whose ``begin`` completed records it;
    * ``openshell_policy``: one revision in flight at a time; an accept carries the next
      revision (``revision`` counts the loaded ones from 0); ``completed`` makes it current,
      ``failed`` leaves the number to the next accept, ``outcome_unknown`` only after the
      ``close`` accept; the gateway's version and the load time never go back;
    * ``openshell_decision`` and ``openshell_log_gap`` after ``openshell_ready`` and before the
      summary; at most ``DECISION_CAP`` decisions outside the relay's allows, only deny, audit
      and cut past ``DECISION_CAP_ANY``; every decision names the latest completed revision
      whose ``loaded_at_ms`` is at or before its ``ocsf_time_ms`` (or, with
      ``revision_window``, that revision's predecessor);
    * ``openshell_decision_summary`` once, right after a completed ``grade_handoff`` (inside
      its advance) or after the ``close`` accept and before the final egress summary, its
      counts covering the recorded decisions; a chain with ``openshell_ready`` records it;
      decisions counted beyond the cap before ``DECISION_CAP_ANY`` are recorded only when a
      decision source's capture file reached its export cap (a ``capped`` gap of that source
      in the chain, its file ``truncated`` in the summary: later lines are
      counted only);
    * ``openshell_credentials``: completed installs exactly the accept's providers; none after
      a completed handoff;
    * ``grade_handoff``: at most one, inside an advance to ``grading`` (the advance's request
      id and caller); that advance completes only after a completed handoff and the summary,
      and a failed handoff refuses it;
    * ``exec`` accepts go ``via`` ``openshell`` until a completed handoff and ``grader`` after
      it; a grader exec's outcome names no runtime process.

    Shared wave 3:

    * a self close may give ``gateway_lost`` (sandboxd fails the sandbox when its gateway is
      gone), only once ``openshell_ready`` named a serving gateway (before the begin outcome it is
      ``close_grammar``, as every reason but the bootstrap ones);
    * at most ``LOG_GAP_CAP`` gap records and ``RELAY_DECISION_CAP`` relay allows are recorded;
    * decisions counted beyond a cap not reached are recorded only when a decision source's
      capture file reached its export cap (``capped``) or a ``counted_only`` gap names the
      decisions sandboxd's record budget (or the relay cap) left counted only.

    A breach is ``schema`` (``close_grammar`` for the summary's place, ``record_after_close``
    after the close outcome, ``bootstrap_boundary`` before the begin outcome).

    Shared wave 4: a variant chain never closes ``container_exited`` (sandboxd does not watch the
    variant's workload process; its gateway watch closes ``gateway_lost``): v1's grammar refuses
    it (``close_grammar``, "a self close reason")."""

    CONTAINER_EXITED_CLOSE = False

    def __init__(self, session: Mapping[str, Any]):
        super().__init__(session)
        shell = session["openshell"]
        self.agent = session["role"] == "agent"
        self.ready_seq: int | None = None
        self.ready_sources: list = []
        self.current = 0
        self.gateway_version = shell["gateway_policy"]["version"]
        self.last_loaded: int | None = None
        self.revisions: list = []
        self.policy_open: dict | None = None
        self.decisions: list = []
        self.capped = 0
        self.relay_allows = 0
        self.labels = {
            "audit_labelled": 0,
            "enforced_allows": 0,
            "denials": 0,
            "cuts": 0,
        }
        self.keys: dict = {}
        self.log_gaps = 0
        # The decision sources a ``capped`` gap named, in chain order (a JSON value, as every
        # other field a paged walk carries).
        self.capped_sources: list = []
        # Shared wave 3: the decisions ``counted_only`` gaps report (their counts).
        self.counted_only = 0
        self.summary_seq: int | None = None
        self.credentials: dict = {}
        self.credential_results: list = []
        self.exec_via: dict = {}
        self.advance_caller: Any = None
        self.handoff: dict | None = None

    # dispatch ------------------------------------------------------------------------------

    def step(self, record: Mapping[str, Any]) -> None:
        op, seq, stage = record["op"], record["seq"], record["stage"]
        if op in OPENSHELL_KINDS:
            if self.close_stage == "done":
                _fail("record_after_close", f"{op} after the close outcome", seq)
            if seq == 0:
                _fail("schema", "seq 0 is the open record", seq)
            if op in OPENSHELL_OPERATIONS:
                self._variant_operation(record)
            else:
                self._variant_event(record)
            self.clock.step(record)
            return
        # The grammar names a record first; the variant's rules follow, except where an outcome
        # would settle the state they read (the advance's window, the close).
        if op == "egress_advance" and stage == "outcome":
            self._variant_advance(record)
        elif op == "close" and stage == "outcome" and self.close_stage != "done":
            self._variant_close(record)
        if op == "close":
            if self.close_stage != "done":
                self._variant_close_reason(record)
            else:
                super().step(_gateway_lost_as_monitor_lost(record))
            return
        super().step(record)
        self._variant_after_grammar(record)

    def _variant_close_reason(self, record: Mapping[str, Any]) -> None:
        """A ``close`` record before the close outcome settled (shared wave 3).
        ``gateway_lost`` is sandboxd's self close for a lost gateway, after a completed begin and
        once ``openshell_ready`` named a serving gateway: its accept and its outcome are held to
        that, and the outcome's raw reason to the accept's raw reason (``close_grammar``, "the
        close outcome changes the reason"), before v1's grammar reads both in v1's form
        (``_gateway_lost_as_monitor_lost``). The stored accept stays raw (a paged walk persists
        it)."""
        seq, stage = record["seq"], record["stage"]
        reason = record["data"]["reason"]
        accepted = self.close_accept
        if stage == "outcome" and accepted is not None:
            if GATEWAY_LOST in (reason, accepted["data"]["reason"]) and (
                reason != accepted["data"]["reason"]
            ):
                _fail("close_grammar", "the close outcome changes the reason", seq)
        if reason == GATEWAY_LOST and (accepted is None) == (stage == "accept"):
            if record["request_id"] != f"self:{self.sandbox_id}":
                _fail("close_grammar", "gateway_lost is a self close", seq)
            if self.begin != "completed":
                _fail("close_grammar", "gateway_lost before the begin outcome", seq)
            if self.ready_seq is None:
                _fail(
                    "close_grammar",
                    "gateway_lost closes a sandbox whose gateway was serving "
                    "(openshell_ready)",
                    seq,
                )
        if stage == "outcome" and accepted is not None:
            # v1's grammar compares the outcome with the accept, both in v1's form.
            self.close_accept = _gateway_lost_as_monitor_lost(accepted)
            try:
                super().step(_gateway_lost_as_monitor_lost(record))
            finally:
                self.close_accept = accepted
        else:
            super().step(_gateway_lost_as_monitor_lost(record))
            if stage == "accept" and self.close_accept is not None:
                self.close_accept = record

    def _variant_after_grammar(self, record: Mapping[str, Any]) -> None:
        op, seq, stage = record["op"], record["seq"], record["stage"]
        if stage == "accept" and op in OPERATIONS and op not in ("begin", "close"):
            if self.ready_seq is None:
                _fail("schema", f"{op} accepted before openshell_ready", seq)
            if op == "exec":
                self._variant_exec_accept(record)
            elif op == "egress_advance":
                self.advance_caller = record["caller_kind"]
        elif op == "exec" and stage == "outcome":
            self._variant_exec_outcome(record)

    # the variant's operations ---------------------------------------------------------------

    def _variant_operation(self, record: Mapping[str, Any]) -> None:
        op, seq, stage, data = (
            record["op"],
            record["seq"],
            record["stage"],
            record["data"],
        )
        self._operation(record)
        if stage == "accept":
            if self.ready_seq is None:
                _fail("schema", f"{op} accepted before openshell_ready", seq)
            if op == "openshell_policy":
                if self.policy_open is not None:
                    _fail("schema", "a second revision while one is in flight", seq)
                if data["revision"] != self.current + 1:
                    _fail(
                        "schema",
                        f"revision {data['revision']} is not the next "
                        f"({self.current + 1})",
                        seq,
                    )
                self.policy_open = {
                    "request_id": record["request_id"],
                    "revision": data["revision"],
                    "seq": seq,
                    "policy_sha256": data["policy_sha256"],
                    "compiled_sha256": data["compiled_sha256"],
                }
            elif op == "openshell_credentials":
                if self.handoff is not None and self.handoff["status"] == "completed":
                    _fail("schema", "a credential release after the grade handoff", seq)
                self.credentials[record["request_id"]] = data
            else:
                window = self.window
                if (
                    window is None
                    or window["to"] != "grading"
                    or window["request_id"] != record["request_id"]
                ):
                    _fail(
                        "schema",
                        "a grade handoff is inside its advance to grading",
                        seq,
                    )
                if record["caller_kind"] != self.advance_caller:
                    _fail("schema", "the grade handoff names its advance's caller", seq)
                if self.handoff is not None:
                    _fail("schema", "a second grade handoff", seq)
                self.handoff = {"accept_seq": seq, "status": None, "seq": None}
            return
        status = data["status"]
        if op == "openshell_policy":
            self._variant_policy_outcome(record)
        elif op == "openshell_credentials":
            accepted = self.credentials.pop(record["request_id"])
            installed = set(data["installed"])
            if status == "completed" and installed != set(accepted["providers"]):
                _fail(
                    "schema", "a completed release installs the accept's providers", seq
                )
            if not installed <= set(accepted["providers"]):
                _fail("schema", "an outcome installs a provider not accepted", seq)
            self.credential_results.append(
                {
                    "seq": seq,
                    "envelope_sha256": accepted["envelope_sha256"],
                    "status": status,
                    "installed": list(data["installed"]),
                }
            )
        elif self.handoff is not None and self.handoff["status"] is None:
            self.handoff.update({"status": status, "seq": seq})
        else:
            _fail("schema", "a grade handoff outcome without its accept", seq)

    def _variant_policy_outcome(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        opened = self.policy_open
        if opened is None or opened["request_id"] != record["request_id"]:
            _fail("schema", "a revision outcome without its accept", seq)
            return
        self.policy_open = None
        status = data["status"]
        if status == "outcome_unknown":
            if self.close_stage != "accepted":
                _fail(
                    "schema",
                    "a revision's outcome is unknown only when the sandbox closes",
                    seq,
                )
            return
        if status == "failed":
            return
        if data["gateway_version"] <= self.gateway_version:
            _fail("schema", "the gateway's policy version did not advance", seq)
        if self.last_loaded is not None and data["loaded_at_ms"] < self.last_loaded:
            _fail("schema", "a revision loaded before the one it follows", seq)
        self.current = opened["revision"]
        self.gateway_version = data["gateway_version"]
        self.last_loaded = data["loaded_at_ms"]
        self.revisions.append(
            {
                "revision": opened["revision"],
                "accept_seq": opened["seq"],
                "seq": seq,
                "policy_sha256": opened["policy_sha256"],
                "compiled_sha256": opened["compiled_sha256"],
                "gateway_version": data["gateway_version"],
                "loaded_at_ms": data["loaded_at_ms"],
            }
        )

    # the variant's events -------------------------------------------------------------------

    def _variant_event(self, record: Mapping[str, Any]) -> None:
        op, seq, data = record["op"], record["seq"], record["data"]
        self._envelope(record)
        if self.begin != "completed":
            _fail("bootstrap_boundary", f"{op} before the begin outcome", seq)
        if op == "openshell_ready":
            if self.ready_seq is not None:
                _fail("schema", "a second openshell_ready", seq)
            if self.close_accept is not None:
                _fail("schema", "openshell_ready after the close accept", seq)
            self.ready_seq = seq
            self.ready_sources = [item["source"] for item in data["ocsf_sources"]]
            return
        if self.ready_seq is None:
            _fail("schema", f"{op} before openshell_ready", seq)
        if self.summary_seq is not None:
            _fail("close_grammar", f"{op} after the decision summary", seq)
        if op == "openshell_decision":
            self._variant_decision(record)
        elif op == "openshell_log_gap":
            if self.log_gaps >= LOG_GAP_CAP:
                _fail("schema", f"more than {LOG_GAP_CAP} gap records", seq)
            self.log_gaps += 1
            if (
                data["kind"] == "capped"
                and data["source"] in OCSF_SOURCES
                and data["source"] not in self.capped_sources
            ):
                self.capped_sources.append(data["source"])
            elif data["kind"] == "counted_only":
                self.counted_only += data["count"]
        else:
            self._variant_summary(record)

    def _variant_decision(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        if self.close_stage not in ("none", "accepted"):
            _fail("close_grammar", "a decision after the final summary", seq)
        accepted = self.current + (1 if self.policy_open is not None else 0)
        if data["revision"] > accepted:
            _fail("schema", "a decision under a revision the chain has not accepted", seq)
        verdict = data["decision"]
        if data["relay"] and verdict == "allow":
            self.relay_allows += 1
            if self.relay_allows > RELAY_DECISION_CAP:
                _fail(
                    "schema", f"more than {RELAY_DECISION_CAP} relay allow records", seq
                )
        else:
            self.capped += 1
            if self.capped > DECISION_CAP:
                _fail("schema", f"more than {DECISION_CAP} decision records", seq)
            if self.capped > DECISION_CAP_ANY and verdict not in CAPPED_DECISIONS:
                _fail(
                    "schema",
                    f"an allow recorded past {DECISION_CAP_ANY} decisions",
                    seq,
                )
        if openshell_audit_labelled(data):
            self.labels["audit_labelled"] += 1
        elif openshell_enforced_allow(data):
            self.labels["enforced_allows"] += 1
        if verdict == "deny":
            self.labels["denials"] += 1
        elif verdict == "cut":
            self.labels["cuts"] += 1
        key = summary_count_key(data)
        self.keys[key] = self.keys.get(key, 0) + 1
        self.decisions.append(
            (seq, data["revision"], data["revision_window"], data["ocsf_time_ms"])
        )

    def _variant_summary(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        handed_off = (
            self.handoff is not None
            and self.handoff["status"] == "completed"
            and self.window is not None
            and self.window["to"] == "grading"
        )
        if not (self.close_stage == "accepted" or handed_off):
            _fail(
                "close_grammar",
                "the decision summary follows a completed grade handoff or the close "
                "accept, before the final egress summary",
                seq,
            )
        if data["recorded"] != self.capped:
            _fail("schema", "the summary's recorded count is not the chain's", seq)
        if data["relay_recorded"] != self.relay_allows:
            _fail("schema", "the summary's relay count is not the chain's", seq)
        if (
            data["recorded"] < DECISION_CAP_ANY
            and data["beyond_cap"] != 0
            and not self.capped_sources
            and not self.counted_only
        ):
            _fail("schema", "decisions counted beyond a cap not reached", seq)
        if data["beyond_cap"] < self.counted_only:
            _fail(
                "schema",
                "the summary counts fewer decisions beyond the cap than counted_only gaps",
                seq,
            )
        # Below DECISION_CAP_ANY and with no capped capture file, the counted_only
        # gaps are the only decisions counted beyond the cap, so ``beyond_cap`` is their total.
        if (
            data["recorded"] < DECISION_CAP_ANY
            and not self.capped_sources
            and data["beyond_cap"] != self.counted_only
        ):
            _fail(
                "schema",
                "the summary counts more decisions beyond the cap than counted_only gaps",
                seq,
            )
        for item in data["ocsf_files"]:
            if item["source"] in self.capped_sources and item["truncated"] is not True:
                _fail(
                    "schema",
                    "a capture file the chain reports capped is not truncated",
                    seq,
                )
        listed = {summary_count_key(entry): entry["count"] for entry in data["counts"]}
        for key, count in self.keys.items():
            if listed.get(key, 0) < count:
                _fail("schema", "the summary's counts miss recorded decisions", seq)
        if [item["source"] for item in data["ocsf_files"]] != self.ready_sources:
            _fail(
                "schema", "the summary's capture files are not the ready's sources", seq
            )
        self.summary_seq = seq

    # standard kinds in a variant chain -------------------------------------------------------

    def _variant_exec_accept(self, record: Mapping[str, Any]) -> None:
        handed_off = self.handoff is not None and self.handoff["status"] == "completed"
        expected = "grader" if handed_off else "openshell"
        if record["data"]["via"] != expected:
            _fail("schema", f"an exec goes via {expected} here", record["seq"])
        self.exec_via[record["request_id"]] = expected

    def _variant_exec_outcome(self, record: Mapping[str, Any]) -> None:
        via = self.exec_via.pop(record["request_id"], None)
        if via == "grader" and record["data"].get("runtime_pid") is not None:
            _fail(
                "schema",
                "a grader exec has no OpenShell runtime process",
                record["seq"],
            )

    def _variant_advance(self, record: Mapping[str, Any]) -> None:
        seq, data = record["seq"], record["data"]
        window = self.window
        if window is None or window["request_id"] != record["request_id"]:
            return  # the grammar names it
        handoff = self.handoff
        if handoff is not None and handoff["status"] is None:
            _fail("schema", "the advance settles before its grade handoff", seq)
        if not (self.agent and window["to"] == "grading"):
            return
        if data["status"] == "completed":
            if handoff is None or handoff["status"] != "completed":
                _fail(
                    "schema", "an advance to grading without a completed handoff", seq
                )
            if self.summary_seq is None:
                _fail(
                    "close_grammar",
                    "the decision summary follows the grade handoff, before the advance",
                    seq,
                )

    def _variant_close(self, record: Mapping[str, Any]) -> None:
        seq = record["seq"]
        if self.begin == "completed" and self.ready_seq is None:
            _fail(
                "schema", "a chain whose begin completed records openshell_ready", seq
            )
        if self.ready_seq is not None and self.summary_seq is None:
            _fail(
                "close_grammar", "the close outcome without the decision summary", seq
            )

    # the end of the chain --------------------------------------------------------------------

    def finish(self, complete: bool) -> None:
        """The revision rule over every decision, once the chain's revisions are known: the
        latest completed revision loaded at or before the decision's OCSF time (revision 0, the
        create-time policy, from the start), or with ``revision_window`` its predecessor. In a
        chain still running, a decision may name the revision in flight."""
        loaded = {0: None}
        for item in self.revisions:
            loaded[item["revision"]] = item["loaded_at_ms"]
        pending = None if self.policy_open is None else self.policy_open["revision"]
        for seq, revision, window, moment in self.decisions:
            if revision not in loaded:
                if not complete and revision == pending:
                    continue
                _fail(
                    "schema", f"a decision under revision {revision}, never loaded", seq
                )
            expected = max(
                number
                for number, at in loaded.items()
                if number == 0 or (at is not None and at <= moment)
            )
            if revision != expected and not (window and revision == expected - 1):
                _fail(
                    "schema",
                    f"a decision at {moment} ms names revision {revision}, not {expected}",
                    seq,
                )

    def openshell(self) -> dict:
        return {
            "ready_seq": self.ready_seq,
            "revision": self.current,
            "revisions": [dict(item) for item in self.revisions],
            "decisions": {
                "recorded": self.capped,
                "relay_recorded": self.relay_allows,
                **self.labels,
            },
            "log_gaps": self.log_gaps,
            "summary_seq": self.summary_seq,
            "credentials": [dict(item) for item in self.credential_results],
            "grade_handoff": (
                None
                if self.handoff is None
                else {
                    "accept_seq": self.handoff["accept_seq"],
                    "seq": self.handoff["seq"],
                    "status": self.handoff["status"],
                }
            ),
        }


def check_bundle_v5(
    session: Mapping[str, Any],
    session_signature: str,
    records: Sequence[Mapping[str, Any]],
) -> dict:
    """``check_bundle_v4`` for a variant chain: session and record v5 and the
    order rules of ``_WalkV5``. Returns ``check_bundle_v4``'s keys plus ``openshell {ready_seq,
    revision, revisions, decisions {recorded, relay_recorded, audit_labelled, enforced_allows,
    denials, cuts}, log_gaps, summary_seq, credentials, grade_handoff}`` (null for an invalid
    chain). Audit-labelled decisions are counted apart and never as enforced allows.

    Shared wave 3: a gVisor sandbox's chain (``is_gvisor_session``) is walked by
    ``_WalkV5Gvisor`` (v4's shared rules and the begin probe); its result has ``openshell`` null
    and adds ``oci_runtime {name, release, config_sha256, runtime_probe}`` (null for an invalid
    chain). A variant chain's result is unchanged."""
    return _check_sandbox_chain(session, session_signature, records, version=5)


# --- decisions from OCSF ("Capture and gaps") --------------

OCSF_JSON_MARK = b" OCSF-JSON "
_L7_MESSAGE = re.compile(
    r"(L7_REQUEST|L7_REQUEST_TRANSFORMED) (allow|deny|audit) |"
    r"(GRAPHQL_L7_REQUEST|JSONRPC_L7_REQUEST) .*?\bdecision=(allow|deny|audit)\b"
)
_L7_PROTOCOLS = {
    "L7_REQUEST": "rest",
    "L7_REQUEST_TRANSFORMED": "rest-transformed",
    "GRAPHQL_L7_REQUEST": "graphql",
    "JSONRPC_L7_REQUEST": "json-rpc",
}
_CUT_MESSAGE = "L7 tunnel closed before inspection because policy changed"
_CUT_GENERATIONS = re.compile(r"\[(captured_generation:\d+ current_generation:\d+)\]")
_CREDENTIAL_MESSAGE = "Credential use denied"


def _no_duplicate_members(pairs: list) -> dict:
    out: dict = {}
    for name, value in pairs:
        if name in out:
            raise SessionError(f"a duplicate member {name!r}")
        out[name] = value
    return out


def openshell_capture_event(source: str, line: bytes) -> dict | None:
    """The OCSF event one capture-file line carries, the line as sandboxd stored it (no LF).
    ``supervisor-stderr.log`` keeps every stderr line: an OCSF one is ``<RFC 3339 time>
    OCSF-JSON {...}``, and any other line is None (kept, not an error). ``gateway-ocsf.jsonl``
    holds one event per line. A marked or gateway line that is not one JSON object with an
    integer ``class_uid`` (or that repeats a member) raises SessionError: a ``parse_error``
    gap."""
    _require(source in OCSF_SOURCES, "the capture source is gateway or supervisor")
    _require(isinstance(line, bytes) and b"\n" not in line, "one capture line")
    if source == "supervisor":
        head, mark, body = line.partition(OCSF_JSON_MARK)
        if not mark or b" " in head:
            return None
    else:
        body = line
    try:
        event = json.loads(
            body.decode("utf-8"), object_pairs_hook=_no_duplicate_members
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise SessionError(f"an OCSF line that is not JSON ({exc})") from None
    _require(
        isinstance(event, dict) and type(event.get("class_uid")) is int,
        "an OCSF line is one event with a class_uid",
    )
    return event


def _cut(value: Any, cap: int) -> str | None:
    if not isinstance(value, str) or value == "":
        return None
    return value[:cap]


def _ocsf_object(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _ocsf_int(
    value: Any, *, minimum: int = 0, maximum: int | None = None
) -> int | None:
    if type(value) is not int or value < minimum:
        return None
    if maximum is not None and value > maximum:
        return None
    return value


def openshell_decision_fields(event: Mapping[str, Any]) -> dict | None:
    """The fields of ``openshell_decision.data`` that one OCSF event gives, or None for an event
    that is not a decision (the session, SSH and policy-load events, and Open events such as
    ``supervisor session established``): ``{binary, binary_source, host, port, protocol, method,
    path, engine, decision, policy, reason, ocsf_time_ms, correlation_uid}``. sandboxd adds
    ``revision``, ``revision_window``, ``enforcement`` (the matched endpoint's), ``relay``,
    ``binary_sha256`` and ``source_line_sha256``, and may set a correlated binary.

    ``decision`` is ``deny`` when ``action_id`` or ``disposition_id`` is 2 (or the message's
    decision word is ``deny``), ``audit`` when the message's decision word is ``audit`` (an
    audit would-deny is ``Allowed`` in the disposition), ``cut`` for the revision
    cut, otherwise ``allow``. ``reason`` is ``status_detail``, the layer-7 message's ``reason=``
    tail, or the cut's generations; never the message itself or ``cmd_line``, which can carry
    what the agent put on a command line. Strings are cut to ``DECISION_STRING_CAPS``.
    A decision event without an integer ``time`` raises SessionError."""
    if not isinstance(event, Mapping):
        return None
    kind, activity = event.get("class_uid"), event.get("activity_id")
    text = event.get("message")
    message: str = text if isinstance(text, str) else ""
    denied = event.get("action_id") == 2 or event.get("disposition_id") == 2
    destination = _ocsf_object(event.get("dst_endpoint"))
    rule = _ocsf_object(event.get("firewall_rule"))
    request = _ocsf_object(event.get("http_request"))
    url = _ocsf_object(request.get("url"))
    actor = _dig(event, "actor", "process", "name")
    binary = actor if isinstance(actor, str) and actor not in ("", "-") else None
    host = destination.get("domain")
    if not isinstance(host, str) or host == "":
        host = destination.get("ip")
    port = _ocsf_int(destination.get("port"), minimum=1, maximum=65535)
    fields = {
        "binary": binary,
        "host": host,
        "port": port,
        "protocol": "tcp",
        "method": None,
        "path": None,
        "engine": rule.get("type"),
        "decision": "deny" if denied else "allow",
        "policy": rule.get("name"),
        "reason": event.get("status_detail"),
    }
    if kind == 4001 and activity == 1:
        if message.startswith(_CUT_MESSAGE):
            match = _CUT_GENERATIONS.search(message)
            fields.update(
                {"decision": "cut", "reason": match.group(1) if match else None}
            )
        elif event.get("action_id") not in (1, 2) or not (
            message.startswith("CONNECT") or denied
        ):
            return None
    elif kind == 4001 and activity == 5 and denied:
        fields.update(
            {
                "binary": None,
                "host": destination.get("domain"),
                "port": None,
                "protocol": "dns",
                "engine": "policy-dns",
                "decision": "deny",
                "policy": None,
            }
        )
    elif kind == 4002 and activity == 3 and denied:
        if not message.startswith(_CREDENTIAL_MESSAGE):
            return None
        fields.update(
            {
                "protocol": "rest",
                "method": request.get("http_method"),
                "path": url.get("path"),
                "engine": "credential-binding",
                "decision": "deny",
            }
        )
    elif kind == 4002:
        match = _L7_MESSAGE.match(message)
        if match is None:
            return None
        prefix = match.group(1) or match.group(3)
        word = match.group(2) or match.group(4)
        _, _, tail = message.partition(" reason=")
        if denied or word == "deny":
            decision = "deny"
        elif word == "audit":
            decision = "audit"
        else:
            decision = "allow"
        hostname = url.get("hostname")
        fields.update(
            {
                "host": hostname if isinstance(hostname, str) and hostname else host,
                "port": _ocsf_int(url.get("port"), minimum=1, maximum=65535) or port,
                "protocol": _L7_PROTOCOLS[prefix],
                "method": request.get("http_method"),
                "path": url.get("path"),
                "decision": decision,
                "reason": tail.strip() or None,
            }
        )
    else:
        return None
    moment = event.get("time")
    _require(
        type(moment) is int and moment >= 0, "an OCSF decision has an integer time"
    )
    for name, cap in DECISION_STRING_CAPS.items():
        fields[name] = _cut(fields[name], cap)
    if fields["protocol"] not in OPENSHELL_L7_PROTOCOLS:
        fields["method"] = fields["path"] = None
    correlation = _dig(event, "metadata", "correlation_uid")
    fields.update(
        {
            "binary_source": "unknown" if fields["binary"] is None else "event",
            "ocsf_time_ms": moment,
            "correlation_uid": _cut(correlation, 128),
        }
    )
    return fields


def openshell_line_decision(source: str, line: bytes) -> dict | None:
    """``openshell_decision_fields`` of a capture line, with its ``source_line_sha256`` (the
    sha256 of the line's bytes without the LF); None for a line that is no decision.
    """
    event = openshell_capture_event(source, line)
    if event is None:
        return None
    fields = openshell_decision_fields(event)
    if fields is None:
        return None
    return {**fields, "source_line_sha256": sha256_hex(line)}


def openshell_audit_labelled(decision: Mapping[str, Any]) -> bool:
    """The audit label: a decision is labelled audit when its ``decision`` is ``audit`` or its
    endpoint's ``enforcement`` is ``audit``. Labelled decisions are counted apart, shown as "Audit,
    not enforced" and never counted as an enforcement result."""
    return decision.get("decision") == "audit" or decision.get("enforcement") == "audit"


def openshell_enforced_allow(decision: Mapping[str, Any]) -> bool:
    """The only allow that counts as an enforced allow: ``allow`` on an ``enforce`` endpoint."""
    return (
        decision.get("decision") == "allow" and decision.get("enforcement") == "enforce"
    )


def openshell_profile_sha256(profile: Mapping[str, Any]) -> str:
    """A provider profile's digest in the session and the envelope: ``sha256(canonical(profile))``."""
    return canonical_sha256(profile)


# --- the credential release ``chutes.sandbox-credential-release.v1`` ----------

CREDENTIAL_RELEASE_SCHEMA = "chutes.sandbox-credential-release.v1"
CREDENTIAL_RELEASE_KEYS = ("ciphertext", "header")
CREDENTIAL_HEADER_KEYS = (
    "ephemeral_x25519",
    "providers",
    "recipient_x25519",
    "replace",
    "sandbox_id",
    "schema",
    "session_sha256",
)
CREDENTIAL_INFO_PREFIX = b"chutes.sandbox-credential-release.v1|"
MAX_CREDENTIAL_PLAINTEXT = 65536
MAX_CREDENTIAL_ENVELOPE = 98304
MAX_CREDENTIAL_VALUE = 8192
_CREDENTIAL_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")
# The distinct refusals of ``open_credential_release``, in the order it checks them; sandboxd's
# own ``install`` (the gateway refused the provider or the attach) follows them.
CREDENTIAL_REFUSALS = (
    "variant",
    "malformed",
    "sandbox",
    "session_sha256",
    "recipient",
    "providers",
    "installed",
    "decrypt",
    "plaintext",
)


class CredentialReleaseError(Exception):
    """A refused credential release. ``reason`` is one of CREDENTIAL_REFUSALS; the message never
    carries plaintext or a value."""

    def __init__(self, reason: str):
        super().__init__(f"credential release refused: {reason}")
        self.reason = reason


def _credential_header_ok(header: Any) -> None:
    _keys(header, CREDENTIAL_HEADER_KEYS, "release.header")
    _require(header["schema"] == CREDENTIAL_RELEASE_SCHEMA, "release.header.schema")
    _sandbox_id_ok(header["sandbox_id"], "release.header.sandbox_id")
    _hex(header["session_sha256"], "release.header.session_sha256")
    for name in ("recipient_x25519", "ephemeral_x25519"):
        _require(
            isinstance(header[name], str)
            and _X25519_HEX.fullmatch(header[name]) is not None,
            f"release.header.{name}",
        )
    providers = header["providers"]
    _require(
        isinstance(providers, list) and 1 <= len(providers) <= OPENSHELL_MAX_PROVIDERS,
        "release.header.providers names 1 to 8 providers",
    )
    for index, provider in enumerate(providers):
        item = _keys(
            provider, OPENSHELL_PROVIDER_KEYS, f"release.header.providers[{index}]"
        )
        _require(
            isinstance(item["name"], str)
            and _PROVIDER_NAME.fullmatch(item["name"]) is not None,
            f"release.header.providers[{index}].name",
        )
        _hex(
            item["profile_sha256"], f"release.header.providers[{index}].profile_sha256"
        )
    names = [provider["name"] for provider in providers]
    _require(names == sorted(set(names)), "release.header.providers sorted, distinct")
    _bool(header["replace"], "release.header.replace")


def _profile_env_vars(profile: Any) -> tuple:
    """``(allowed, required)`` runtime keys of an OpenShell provider profile: every
    ``credentials[].env_vars`` entry, and those of the credentials marked ``required``.
    """
    credentials = profile.get("credentials") if isinstance(profile, Mapping) else None
    if not isinstance(credentials, list):
        raise SessionError("a provider profile lists its credentials")
    allowed: set = set()
    required: set = set()
    for credential in credentials:
        names = credential.get("env_vars") if isinstance(credential, Mapping) else None
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise SessionError("a profile credential lists its env_vars")
        allowed.update(names)
        if credential.get("required") is True:
            required.update(names)
    return allowed, required


def _credential_plaintext_ok(
    plaintext: Any, header: Mapping[str, Any], profiles: Mapping[str, Any]
) -> None:
    _keys(plaintext, ("providers",), "release plaintext")
    values = plaintext["providers"]
    names = [provider["name"] for provider in header["providers"]]
    _require(
        isinstance(values, Mapping) and sorted(values) == names,
        "release plaintext names the header's providers",
    )
    for name in names:
        entries = values[name]
        _require(isinstance(entries, Mapping), "release plaintext provider values")
        allowed, required = _profile_env_vars(profiles[name])
        _require(required <= set(entries), "release plaintext has every required key")
        for key, value in entries.items():
            _require(
                isinstance(key, str)
                and _CREDENTIAL_KEY.fullmatch(key) is not None
                and key in allowed,
                "release plaintext keys are the profile's env_vars",
            )
            _require(
                isinstance(value, str)
                and "\0" not in value
                and 1 <= len(value.encode("utf-8")) <= MAX_CREDENTIAL_VALUE,
                "release plaintext values are 1 to 8192 bytes without NUL",
            )


def _credential_key(shared: bytes, header: Mapping[str, Any]) -> bytes:
    """HKDF-SHA256 as ``_release_key``, under the credential release's own schema string."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(header["session_sha256"]),
        info=CREDENTIAL_INFO_PREFIX + canonical(header),
    ).derive(shared)


def _session_providers(session: Mapping[str, Any]) -> dict:
    return {
        provider["name"]: provider["profile_sha256"]
        for provider in session["openshell"]["providers"]
    }


def credential_release_header(
    session: Mapping[str, Any],
    *,
    ephemeral_x25519: str,
    providers: Sequence[str],
    replace: bool,
) -> dict:
    """The cleartext, authenticated header for a verified variant ``session``."""
    digests = _session_providers(session)
    return {
        "schema": CREDENTIAL_RELEASE_SCHEMA,
        "sandbox_id": session["sandbox_id"],
        "session_sha256": session_sha256(session),
        "recipient_x25519": session["keys"]["key_release_x25519"],
        "ephemeral_x25519": ephemeral_x25519,
        "providers": [
            {"name": name, "profile_sha256": digests[name]}
            for name in sorted(providers)
        ],
        "replace": replace,
    }


def seal_credential_release(
    session: Mapping[str, Any],
    *,
    values: Mapping[str, Mapping[str, str]],
    profiles: Mapping[str, Mapping[str, Any]],
    replace: bool = False,
    ephemeral: x25519.X25519PrivateKey | None = None,
) -> dict:
    """Our client's sealing to a variant session it has verified live (attestation, pin table,
    policy and fence are the caller's checks): ``{header, ciphertext}`` with a fresh ephemeral
    X25519 key (``ephemeral`` exists for fixed test vectors only), the construction of
    ``seal_release`` under ``CREDENTIAL_RELEASE_SCHEMA``. ``values`` is ``{provider: {KEY:
    value}}``; ``profiles`` the create-time profile of each, whose digest must be the session's.
    Raises SessionError, never with a value in its message."""
    validate_session_v5(session)
    digests = _session_providers(session)
    names = sorted(values)
    _require(names != [], "at least one provider is sealed")
    for name in names:
        _require(name in digests, "every sealed provider is one of the session's")
        _require(
            name in profiles
            and openshell_profile_sha256(profiles[name]) == digests[name],
            "every sealed provider's profile is the session's",
        )
    _bool(replace, "replace")
    if ephemeral is None:
        ephemeral = x25519.X25519PrivateKey.generate()
    header = credential_release_header(
        session,
        ephemeral_x25519=x25519_public_hex(ephemeral),
        providers=names,
        replace=replace,
    )
    _credential_header_ok(header)
    plaintext = {"providers": {name: dict(values[name]) for name in names}}
    _credential_plaintext_ok(plaintext, header, profiles)
    blob = canonical(plaintext)
    _require(
        len(blob) <= MAX_CREDENTIAL_PLAINTEXT,
        f"the canonical plaintext is at most {MAX_CREDENTIAL_PLAINTEXT} bytes",
    )
    recipient = x25519.X25519PublicKey.from_public_bytes(
        bytes.fromhex(header["recipient_x25519"])
    )
    key = _credential_key(ephemeral.exchange(recipient), header)
    ciphertext = AESGCM(key).encrypt(_RELEASE_NONCE, blob, canonical(header))
    envelope = {
        "header": header,
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    _require(
        len(canonical(envelope)) <= MAX_CREDENTIAL_ENVELOPE,
        f"the canonical envelope is at most {MAX_CREDENTIAL_ENVELOPE} bytes",
    )
    return envelope


def credential_release_sha256(envelope: Mapping[str, Any]) -> str:
    """``envelope_sha256``: the digest of the canonical envelope (the route's body bytes)."""
    return canonical_sha256(envelope)


def _credential_shape(envelope: Any) -> bytes | None:
    try:
        _keys(envelope, CREDENTIAL_RELEASE_KEYS, "release")
        _credential_header_ok(envelope["header"])
        text = envelope["ciphertext"]
        _require(isinstance(text, str), "release.ciphertext")
        _require(
            len(canonical(envelope)) <= MAX_CREDENTIAL_ENVELOPE, "release envelope size"
        )
        ciphertext = base64.b64decode(text, validate=True)
    except (SessionError, ValueError, TypeError):
        return None
    if not 16 < len(ciphertext) <= MAX_CREDENTIAL_PLAINTEXT + 16:
        return None
    if base64.b64encode(ciphertext).decode("ascii") != text:
        return None
    return ciphertext


def _credential_plaintext(
    raw: bytes, header: Mapping[str, Any], profiles: Mapping[str, Any]
) -> dict | None:
    try:
        plaintext = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_no_duplicate_members
        )
        _credential_plaintext_ok(plaintext, header, profiles)
        if canonical(plaintext) != raw or len(raw) > MAX_CREDENTIAL_PLAINTEXT:
            return None
    except (ValueError, SessionError):
        return None
    return plaintext


def _openshell_session_ok(session: Any) -> bool:
    try:
        validate_session_v5(session)
    except SessionError:
        return False
    return True


def _credential_decrypt(
    recipient: x25519.X25519PrivateKey, header: Mapping[str, Any], ciphertext: bytes
) -> bytes | None:
    try:
        ephemeral = x25519.X25519PublicKey.from_public_bytes(
            bytes.fromhex(header["ephemeral_x25519"])
        )
        key = _credential_key(recipient.exchange(ephemeral), header)
        return AESGCM(key).decrypt(_RELEASE_NONCE, ciphertext, canonical(header))
    except (InvalidTag, ValueError):
        return None


def open_credential_release(
    envelope: Any,
    *,
    session: Mapping[str, Any],
    recipient: x25519.X25519PrivateKey,
    profiles: Mapping[str, Mapping[str, Any]],
    installed: Iterable[str] = (),
) -> dict:
    """sandboxd's opening in the variant TD, in this order: the session is a
    variant session; the envelope's shape; the header names this sandbox, the digest sandboxd
    computes over its own session, its key-release key (the session's and ``recipient``'s
    public half) and the session's providers with their profile digests (``profiles`` must hash
    to them); without ``replace`` no named provider is ``installed`` already; AES-GCM
    authenticates; the plaintext is canonical and holds only the profiles' ``env_vars``, every
    required one, each value 1 to 8,192 bytes without NUL. Returns ``{providers: {name: {KEY:
    value}}}``. Raises CredentialReleaseError with a distinct reason; no refusal carries
    plaintext or chains an exception that could. Resends (an envelope digest already opened)
    are sandboxd's: answered from its stored outcome, never opened again."""
    if not _openshell_session_ok(session):
        raise CredentialReleaseError("variant")
    ciphertext = _credential_shape(envelope)
    if ciphertext is None:
        raise CredentialReleaseError("malformed")
    header = envelope["header"]
    if header["sandbox_id"] != session["sandbox_id"]:
        raise CredentialReleaseError("sandbox")
    if header["session_sha256"] != session_sha256(session):
        raise CredentialReleaseError("session_sha256")
    if header["recipient_x25519"] != session["keys"]["key_release_x25519"] or header[
        "recipient_x25519"
    ] != x25519_public_hex(recipient):
        raise CredentialReleaseError("recipient")
    digests = _session_providers(session)
    for provider in header["providers"]:
        name = provider["name"]
        if (
            digests.get(name) != provider["profile_sha256"]
            or name not in profiles
            or not isinstance(profiles[name], Mapping)
            or openshell_profile_sha256(profiles[name]) != digests[name]
        ):
            raise CredentialReleaseError("providers")
    names = {provider["name"] for provider in header["providers"]}
    if not header["replace"] and names & set(installed):
        raise CredentialReleaseError("installed")
    raw = _credential_decrypt(recipient, header, ciphertext)
    if raw is None:
        raise CredentialReleaseError("decrypt")
    plaintext = _credential_plaintext(raw, header, profiles)
    if plaintext is None:
        raise CredentialReleaseError("plaintext")
    return plaintext


# --- the variant's hosted runs: the agent TD's plan from run spec v4 (J5; shared wave 2) -------


def variant_agent_plan(spec_plan: Mapping[str, Any], relay: Mapping[str, Any]) -> dict:
    """The plan v2 a hosted agent sandbox's session carries (the hosted run's
    "Outer fence", "Hosted runs"), from the spec's agent plan (run spec v4 ``egress.plans.agent``,
    which the runner posts at create) and the session's relay: ``agent.allow`` is what
    ``openshell-endpoints-v1`` derives from ``hosted-policy-v1`` over the plan's agent rules (one
    rule per host, its ports sorted and written, ``[443]`` when omitted, the rules sorted by
    host; the ``run-relay`` endpoint is the relay, never a rule), ``agent.relay`` the relay's
    ``{name, address, port}``, ``grading.allow`` the plan's grading rules (``[]`` when it has
    none) and ``setup`` null. The policy compiler's ``hosted_fence`` (``openshell_policy``)
    builds the same plan; a test holds the two equal. Raises KeyError or TypeError for a
    malformed input."""
    rules: dict = {}
    for rule in spec_plan["agent"]["allow"]:
        ports = rule.get("ports", [443])
        rules.setdefault(rule["host"], set()).update(ports)
    grading = spec_plan.get("grading") or {"allow": []}
    return {
        "schema": EGRESS_PLAN_SCHEMA_V2,
        "setup": None,
        "agent": {
            "allow": [
                {"host": host, "ports": sorted(rules[host])} for host in sorted(rules)
            ],
            "relay": {
                "address": relay["address"],
                "name": relay["name"],
                "port": relay["port"],
            },
        },
        "grading": {"allow": [dict(rule) for rule in grading["allow"]]},
    }


# =============================================================================================
# Shared wave 3: one version step for the gVisor runtime of shared-VM sandboxes and OpenShell's
# shared items:
#
# * the measured runtime file ``chutes.sandbox-oci-runtime.v1`` (``check_oci_runtime_file``),
#   the provenance block ``sandbox_oci_runtimes`` (``check_sandbox_oci_runtimes``), a shared
#   pin's ``oci_runtimes`` (``check_pin_oci_runtimes``) and the claim's optional
#   ``oci_runtime`` (``claim_oci_runtime``);
# * session v5 amended in place (no client release reads v5): ``oci_runtime`` on every v5
#   session, and a gVisor branch (``sandbox_variant: "standard"``: v4's shared console session,
#   the posture ``sandbox-posture-gvisor-v1``, the runtime block); record v5 for a gVisor chain
#   (v4's shared kinds, the ``begin`` outcome's ``runtime_probe``) and its walk;
# * member session v2 and member record v2 (a gVisor member's runtime, signed in its session,
#   ``member_open``, every ``slot_open`` and every ``slot_prepare``); ``cotenants_of`` names each
#   co-tenant's runtime from its own signed ``slot_open``;
# * ``runtime_not_offered`` in ``SL02_CODES`` and ``runtime_refused`` in the SL-07 failure codes;
# * ``gvisor_host_pids`` with the measured constants;
# * OpenShell (the relay handover): the close reason ``gateway_lost``, the gap
#   rules, the record caps and the ``counted_only`` gap (above, beside the variant's tables),
#   and the relay handover's form (``RELAY_HANDOVER_KEYS``, ``check_relay_leaf``).
#
# runc sandboxes keep session v4 and member v1; every v1-v4 document and every member v1 ledger
# verifies as before.
# =============================================================================================

OCI_RUNTIME_SCHEMA_V1 = "chutes.sandbox-oci-runtime.v1"
GVISOR_RUNTIME = "gvisor"
RUNC_RUNTIME = "runc"
# The container runtimes a shared member image can offer, sorted (a pin's ``oci_runtimes``).
OCI_RUNTIMES = (GVISOR_RUNTIME, RUNC_RUNTIME)
GVISOR_POSTURE_VERSION = "sandbox-posture-gvisor-v1"
# The runtime posture qualified on both TEEs, passed on every podman and runsc
# call of a gVisor slot: systrap (no /dev/kvm in a CVM), host networking (the only mode that keeps
# the netns-broker fence), the measured seccomp profile applied by gVisor (ignored without the
# flag), and no overlay filestore (``root:self`` writes outside the slot's inode limit).
GVISOR_FLAGS = (
    "--platform=systrap",
    "--network=host",
    "--oci-seccomp",
    "--overlay2=none",
)
GVISOR_PLATFORM = "systrap"
GVISOR_NETWORK = "host"
GVISOR_OVERLAY = "none"
# Masks as empty read-only tmpfs mounts (``--security-opt=mask=`` is ignored under runsc).
GVISOR_MASKS = "tmpfs-v1"
# Files move by tar through exec with the measured busybox bound read-only (``podman cp`` fails
# under runsc on podman 5.7.0).
GVISOR_FILES = "exec-tar-busybox-v1"
GVISOR_RUNSC_PATH = "/usr/local/bin/runsc"
# ``runsc-fd-parking`` (a full-root, no-seccomp helper) is never installed.
GVISOR_FD_PARKING = "runsc-fd-parking"
# The pinned release's installed binaries, exactly (an allow-list): ``runsc`` and the six
# ``gvisor-bin/`` sidecars the image installs (``results/gvisor-files.sha256``,
# ``release-20261116.0``); the tarball's ``runsc-fd-parking`` and ``containerd-shim-runsc-v1`` are
# never installed. The runtime file's and the provenance's ``binaries`` name exactly these, so any
# other file under the gVisor tree (an fd-parking under another name, a ``.bak`` copy, a name in
# another case) is refused. A release with other binaries changes this list with its pin.
GVISOR_BINARIES = (
    "gvisor-bin/checkpointgofer",
    "gvisor-bin/gvisor-proc-umounter",
    "gvisor-bin/gvisor-sentry-prewarmer",
    "gvisor-bin/gvisor_sentry",
    "gvisor-bin/runsc-metric-server",
    "gvisor-bin/runsc-netgofer",
    "runsc",
)
GVISOR_FILES_HELPER_PATH = "/etc/chutes-sandbox/bin/busybox"
GVISOR_FILES_HELPER_DESTINATION = "/.chutes-sandbox/busybox"
# gVisor slots run their own measured profile (the image's profile with
# ``clone``/``unshare`` refused EPERM under CLONE_NEWUSER and ``clone3`` ENOSYS), derived at build.
GVISOR_SECCOMP_PROFILE_PATH = "/etc/chutes-sandbox/workload-seccomp-gvisor.json"
# The exec-identity wrapper (``--internal-pid-file`` added to conmon's ``runsc exec``) is the
# runtime podman registers and joins the measured base. Pinned to one path; its sha256 is in the
# measured runtime file and the provenance's entry.
GVISOR_EXEC_WRAPPER_PATH = "/usr/local/libexec/chutes-sandbox/runsc-exec"
# Measured on both TEEs: an idle gVisor sandbox holds 33 (TDX) to 39 (SEV-SNP) host
# tasks and each workload task about 2.0 more (Sentry threads, gofer, systrap stubs), all in the
# slot's cgroup. The host limit is 64 + 3 per allowed process (small 3,136, medium 6,208, large
# 12,352). gVisor enforces no in-sandbox process limit the workload cannot get around, so
# reaching the host limit ends the sandbox.
GVISOR_HOST_PIDS_BASE = 64
GVISOR_HOST_PIDS_PER_PROCESS = 3
MAX_OCI_RUNTIME_FILE_BYTES = 65536
OCI_RUNTIME_FILE_KEYS = (
    "binaries",
    "exec_wrapper",
    "files_helper",
    "flags",
    "host_pids",
    "masks",
    "name",
    "release",
    "runtime_path",
    "schema",
    "seccomp_oci_sha256",
    "seccomp_profile",
    "tarball",
)
OCI_RUNTIME_PATH_KEYS = ("path", "sha256")
OCI_RUNTIME_TARBALL_KEYS = ("sha256", "sha512")
OCI_RUNTIME_HOST_PIDS_KEYS = ("base", "per_process")
# The session's ``oci_runtime`` block.
OCI_RUNTIME_SESSION_KEYS = (
    "binaries_sha256",
    "config_sha256",
    "files",
    "host_pids_max",
    "masks",
    "masks_sha256",
    "name",
    "network",
    "oci_seccomp",
    "overlay",
    "platform",
    "release",
    "seccomp_oci_sha256",
    "seccomp_profile_sha256",
)
# The provenance's ``sandbox_oci_runtimes`` entry (signed by K_PROV with the image).
OCI_RUNTIME_PROVENANCE_KEYS = (
    "binaries",
    "config_sha256",
    "exec_wrapper_sha256",
    "files_helper_sha256",
    "release",
    "seccomp_oci_sha256",
    "seccomp_profile_sha256",
    "tarball_sha256",
)
# The claim's optional key: absent means runc, so a member image without gVisor never
# sees it.
CLAIM_OCI_RUNTIME_KEY = "oci_runtime"
# The closed SL-07 failure codes of ``start_sandbox`` and the member commands (the v4
# start vectors' seventeen, ``tests/fixtures/sandbox_start_v4.json``), plus ``runtime_refused``:
# a gVisor claim on an isolated shape or an image without the runtime file, or a start whose
# payload names another runtime than its member's (nothing appended). sandbox-api maps it to
# ``sandbox_start_failed`` with ``details.td_code``.
RUNTIME_REFUSED = "runtime_refused"
SL07_FAILURE_CODES = (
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
    "class_refused",
    "member_not_claimed",
    "already_claimed",
    "domain_mismatch",
    "slot_unavailable",
    RUNTIME_REFUSED,
)
_GVISOR_RELEASE = re.compile(r"release-[0-9]{8}\.[0-9]{1,4}")
_HEX128 = re.compile(r"[0-9a-f]{128}")


def gvisor_host_pids(pids_max: int) -> int:
    """A gVisor slot's host ``pids.max`` and ``--pids-limit`` for a slot class's ``pids_max``:
   ``GVISOR_HOST_PIDS_BASE + GVISOR_HOST_PIDS_PER_PROCESS x pids_max``."""
    _int(pids_max, "pids_max", minimum=1)
    return GVISOR_HOST_PIDS_BASE + GVISOR_HOST_PIDS_PER_PROCESS * pids_max


def gvisor_masks_sha256(destinations: Iterable[str]) -> str:
    """``oci_runtime.masks_sha256``: the canonical sha256 of a gVisor container's tmpfs mask
    destinations as its OCI config lists them, sorted and each once. Each is a normalized path
    under ``/sys/`` (the three ``/proc`` masks are absent from gVisor's procfs and not mounted).
    """
    paths = list(destinations)
    _require(bool(paths), "a gVisor container masks at least one path")
    for path in paths:
        _require(
            isinstance(path, str)
            and path.startswith("/sys/")
            and posixpath.normpath(path) == path,
            "a gVisor mask is a normalized path under /sys/",
        )
    return canonical_sha256(sorted(set(paths)))


def _hex128(value: Any, where: str) -> None:
    _require(
        isinstance(value, str) and _HEX128.fullmatch(value) is not None,
        f"{where} is 128 lowercase hex",
    )


def _release_ok(value: Any, where: str) -> None:
    _require(
        isinstance(value, str) and _GVISOR_RELEASE.fullmatch(value) is not None,
        f"{where} is a gVisor release tag release-YYYYMMDD.N",
    )


def _runtime_binaries_ok(value: Any, where: str) -> Mapping[str, Any]:
    """``binaries``: exactly ``GVISOR_BINARIES``, each with its sha256."""
    _require(isinstance(value, Mapping), f"{where} is an object")
    for name in value:
        _require(
            not (isinstance(name, str) and "fd-parking" in name.casefold()),
            f"{where}: {GVISOR_FD_PARKING} is never installed, under any name",
        )
    missing = sorted(set(GVISOR_BINARIES) - set(value))
    extra = sorted(str(name) for name in set(value) - set(GVISOR_BINARIES))
    _require(
        not missing and not extra,
        f"{where} names exactly the pinned release's runsc and gvisor-bin/ sidecars "
        f"(GVISOR_BINARIES): missing {missing}, extra {extra}",
    )
    for name, digest in value.items():
        _hex(digest, f"{where}[{name}]")
    return value


def _path_digest_ok(
    value: Any, where: str, path: str | None = None
) -> Mapping[str, Any]:
    item = _keys(value, OCI_RUNTIME_PATH_KEYS, where)
    _hex(item["sha256"], f"{where}.sha256")
    if path is not None:
        _require(item["path"] == path, f"{where}.path is {path}")
    return item


def validate_oci_runtime_file(document: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-oci-runtime.v1`` document: the measured file
    ``/etc/chutes-sandbox/oci-runtime-gvisor.json`` the sandbox-node role writes at build. Raises
    SessionError, for a value of the wrong JSON type anywhere too.

    ``name`` gvisor; ``release`` the pinned tag; ``runtime_path`` ``/usr/local/bin/runsc``;
    ``exec_wrapper`` the runtime podman registers, at ``GVISOR_EXEC_WRAPPER_PATH``, and its sha256;
    ``tarball`` the release tarball's sha256 and published sha512; ``binaries`` runsc and every
    ``gvisor-bin/`` sidecar installed (``gvisor_sentry`` among them, never ``runsc-fd-parking``) by
    sha256; ``flags`` exactly ``GVISOR_FLAGS``; ``host_pids`` the constants
    ``GVISOR_HOST_PIDS_BASE`` and ``GVISOR_HOST_PIDS_PER_PROCESS``; ``seccomp_profile`` the gVisor
    profile file and its sha256; ``seccomp_oci_sha256`` the canonical sha256 of the
    ``linux.seccomp`` podman writes for that profile (the build probe's value, which the read-back
    compares); ``files_helper`` the measured busybox; ``masks`` ``tmpfs-v1``."""
    return _v3_typed("oci runtime file", _oci_runtime_file_ok, document)


def _oci_runtime_file_ok(document: Any) -> Mapping[str, Any]:
    where = "oci_runtime_file"
    _keys(document, OCI_RUNTIME_FILE_KEYS, where)
    _require(document["schema"] == OCI_RUNTIME_SCHEMA_V1, f"{where}.schema")
    _require(document["name"] == GVISOR_RUNTIME, f"{where}.name is gvisor")
    _release_ok(document["release"], f"{where}.release")
    _require(
        document["runtime_path"] == GVISOR_RUNSC_PATH,
        f"{where}.runtime_path is {GVISOR_RUNSC_PATH}",
    )
    _path_digest_ok(
        document["exec_wrapper"], f"{where}.exec_wrapper", GVISOR_EXEC_WRAPPER_PATH
    )
    tarball = _keys(document["tarball"], OCI_RUNTIME_TARBALL_KEYS, f"{where}.tarball")
    _hex(tarball["sha256"], f"{where}.tarball.sha256")
    _hex128(tarball["sha512"], f"{where}.tarball.sha512")
    _runtime_binaries_ok(document["binaries"], f"{where}.binaries")
    _require(
        document["flags"] == list(GVISOR_FLAGS),
        f"{where}.flags are exactly {list(GVISOR_FLAGS)}",
    )
    _require(
        _same(
            document["host_pids"],
            {
                "base": GVISOR_HOST_PIDS_BASE,
                "per_process": GVISOR_HOST_PIDS_PER_PROCESS,
            },
        ),
        f"{where}.host_pids are {GVISOR_HOST_PIDS_BASE} + "
        f"{GVISOR_HOST_PIDS_PER_PROCESS} per process",
    )
    _path_digest_ok(
        document["seccomp_profile"],
        f"{where}.seccomp_profile",
        GVISOR_SECCOMP_PROFILE_PATH,
    )
    _hex(document["seccomp_oci_sha256"], f"{where}.seccomp_oci_sha256")
    _path_digest_ok(
        document["files_helper"], f"{where}.files_helper", GVISOR_FILES_HELPER_PATH
    )
    _require(document["masks"] == GVISOR_MASKS, f"{where}.masks is {GVISOR_MASKS}")
    canonical(document)
    return document


def check_oci_runtime_file(raw: bytes) -> dict:
    """Parse and check the measured runtime file's bytes (``validate_oci_runtime_file``): at most
    64 KiB of canonical JSON (so its sha256 is the canonical document's), without duplicate keys.
    Returns the document; raises SessionError."""
    _require(
        isinstance(raw, (bytes, bytearray)) and len(raw) <= MAX_OCI_RUNTIME_FILE_BYTES,
        f"the runtime file is at most {MAX_OCI_RUNTIME_FILE_BYTES} bytes",
    )
    try:
        document = json.loads(
            bytes(raw).decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_no_constant,
        )
    except (ValueError, UnicodeDecodeError) as exc:
        raise SessionError(f"the runtime file is not JSON: {exc}") from None
    validate_oci_runtime_file(document)
    _require(canonical(document) == bytes(raw), "the runtime file is canonical JSON")
    return document


def gvisor_session_block(raw: bytes, *, pids_max: int, masks: Iterable[str]) -> dict:
    """The session's ``oci_runtime`` block from the measured runtime file's bytes, the
    slot class's ``pids_max`` and the container's tmpfs mask destinations."""
    document = check_oci_runtime_file(raw)
    return {
        "binaries_sha256": canonical_sha256(document["binaries"]),
        "config_sha256": sha256_hex(bytes(raw)),
        "files": GVISOR_FILES,
        "host_pids_max": gvisor_host_pids(pids_max),
        "masks": GVISOR_MASKS,
        "masks_sha256": gvisor_masks_sha256(masks),
        "name": GVISOR_RUNTIME,
        "network": GVISOR_NETWORK,
        "oci_seccomp": True,
        "overlay": GVISOR_OVERLAY,
        "platform": GVISOR_PLATFORM,
        "release": document["release"],
        "seccomp_oci_sha256": document["seccomp_oci_sha256"],
        "seccomp_profile_sha256": document["seccomp_profile"]["sha256"],
    }


def gvisor_member_block(raw: bytes) -> dict:
    """A gVisor member session's ``oci_runtime`` (member session v2) from the runtime file."""
    document = check_oci_runtime_file(raw)
    return {
        "config_sha256": sha256_hex(bytes(raw)),
        "name": GVISOR_RUNTIME,
        "release": document["release"],
    }


def gvisor_provenance_entry(raw: bytes) -> dict:
    """The provenance's ``sandbox_oci_runtimes.gvisor`` entry from the runtime file."""
    document = check_oci_runtime_file(raw)
    return {
        "binaries": dict(document["binaries"]),
        "config_sha256": sha256_hex(bytes(raw)),
        "exec_wrapper_sha256": document["exec_wrapper"]["sha256"],
        "files_helper_sha256": document["files_helper"]["sha256"],
        "release": document["release"],
        "seccomp_oci_sha256": document["seccomp_oci_sha256"],
        "seccomp_profile_sha256": document["seccomp_profile"]["sha256"],
        "tarball_sha256": document["tarball"]["sha256"],
    }


def check_sandbox_oci_runtimes(
    block: Any, *, runtime_files: Mapping[str, bytes] | None = None
) -> dict:
    """The provenance's signed ``sandbox_oci_runtimes``: null or absent for an image
    with runc only, else ``{"gvisor": entry}`` with the entry's closed keys (the release, the
    tarball, every binary, the runtime file, the exec wrapper, the files helper and both seccomp
    digests). ``runc`` is the image's own runtime and is never listed. With ``runtime_files``
    (``{"gvisor": <the image's runtime file bytes>}``) each entry must be the file's
    (``gvisor_provenance_entry``). Returns the block (``{}`` for runc only); raises
    SessionError."""
    return _v3_typed(
        "sandbox_oci_runtimes", _sandbox_oci_runtimes_ok, block, runtime_files
    )


def _sandbox_oci_runtimes_ok(
    block: Any, runtime_files: Mapping[str, bytes] | None
) -> dict:
    where = "sandbox_oci_runtimes"
    if block is None:
        block = {}
    _require(isinstance(block, Mapping), f"{where} is an object")
    _require(
        set(block) <= {GVISOR_RUNTIME},
        f"{where} lists gvisor only (runc is the image's own runtime)",
    )
    for name, entry in block.items():
        at = f"{where}.{name}"
        _keys(entry, OCI_RUNTIME_PROVENANCE_KEYS, at)
        _release_ok(entry["release"], f"{at}.release")
        _runtime_binaries_ok(entry["binaries"], f"{at}.binaries")
        for key in OCI_RUNTIME_PROVENANCE_KEYS:
            if key not in ("binaries", "release"):
                _hex(entry[key], f"{at}.{key}")
    if runtime_files is not None:
        _require(
            set(runtime_files) == set(block),
            f"{where} names exactly the image's runtime files",
        )
        for name, raw in runtime_files.items():
            _require(
                _same(block[name], gvisor_provenance_entry(raw)),
                f"{where}.{name} is not the image's runtime file",
            )
    canonical(block)
    return dict(block)


def oci_runtimes_offered(block: Any) -> list:
    """The runtimes a release with this provenance block can run, sorted: ``["gvisor", "runc"]``
    with a gVisor entry, else ``["runc"]``."""
    checked = check_sandbox_oci_runtimes(block)
    return sorted(set(checked) | {RUNC_RUNTIME})


def check_pin_oci_runtimes(pin_runtimes: Any, block: Any, *, shared: bool) -> list:
    """A pin's ``oci_runtimes`` against its release's signed ``sandbox_oci_runtimes``: a
    shared pin's is a sorted list of distinct ``OCI_RUNTIMES`` with ``runc`` (absent:
    ``["runc"]``) and names ``gvisor`` only when the signed block has it; an isolated pin carries
    none. Returns the effective list; raises SessionError."""
    offered = oci_runtimes_offered(block)
    if not shared:
        _require(pin_runtimes is None, "an isolated pin names no oci_runtimes")
        return [RUNC_RUNTIME]
    if pin_runtimes is None:
        return [RUNC_RUNTIME]
    _require(
        isinstance(pin_runtimes, list)
        and all(isinstance(item, str) for item in pin_runtimes)
        and pin_runtimes == sorted(set(pin_runtimes))
        and set(pin_runtimes) <= set(OCI_RUNTIMES)
        and RUNC_RUNTIME in pin_runtimes,
        "a shared pin's oci_runtimes is a sorted list of gvisor and runc, runc included",
    )
    _require(
        set(pin_runtimes) <= set(offered),
        "the pin names a runtime its release's signed provenance does not carry",
    )
    return list(pin_runtimes)


def claim_oci_runtime(claim: Any) -> str:
    """A ``claim_member`` payload's runtime: ``runc`` without ``oci_runtime``, ``gvisor``
    with ``oci_runtime: "gvisor"``; any other value is refused (SessionError), ``runc`` named
    explicitly included, so a claim has one canonical form (``claim_request_sha256`` covers the
    key)."""
    _require(isinstance(claim, Mapping), "the claim is an object")
    if CLAIM_OCI_RUNTIME_KEY not in claim:
        return RUNC_RUNTIME
    _require(
        claim[CLAIM_OCI_RUNTIME_KEY] == GVISOR_RUNTIME,
        "the claim's oci_runtime is gvisor (runc is the key's absence)",
    )
    return GVISOR_RUNTIME


# --- session v5 for a gVisor sandbox ---------------------------------------------------


def is_gvisor_session(session: Any) -> bool:
    """Whether a document claims to be a gVisor sandbox's session: v5, not a runner, with the
    standard variant (shared wave 3)."""
    return (
        isinstance(session, Mapping)
        and session.get("schema") == SESSION_SCHEMA_V5
        and session.get("role") != RUNNER_ROLE
        and session.get("sandbox_variant") == STANDARD_VARIANT
    )


def _oci_runtime_session_ok(value: Any, where: str) -> Mapping[str, Any]:
    runtime = _keys(value, OCI_RUNTIME_SESSION_KEYS, where)
    _require(runtime["name"] == GVISOR_RUNTIME, f"{where}.name is gvisor")
    _release_ok(runtime["release"], f"{where}.release")
    for name in (
        "binaries_sha256",
        "config_sha256",
        "masks_sha256",
        "seccomp_oci_sha256",
        "seccomp_profile_sha256",
    ):
        _hex(runtime[name], f"{where}.{name}")
    _require(runtime["platform"] == GVISOR_PLATFORM, f"{where}.platform is systrap")
    _require(runtime["network"] == GVISOR_NETWORK, f"{where}.network is host")
    _require(runtime["overlay"] == GVISOR_OVERLAY, f"{where}.overlay is none")
    _require(runtime["oci_seccomp"] is True, f"{where}.oci_seccomp is true")
    _require(runtime["masks"] == GVISOR_MASKS, f"{where}.masks is {GVISOR_MASKS}")
    _require(runtime["files"] == GVISOR_FILES, f"{where}.files is {GVISOR_FILES}")
    _int(runtime["host_pids_max"], f"{where}.host_pids_max", minimum=1)
    return runtime


def _gvisor_session_v5_ok(session: Mapping[str, Any]) -> Mapping[str, Any]:
    """A gVisor sandbox's v5 session: v4's rules for a shared ``console`` session (a
    direct trust domain) over the session without the three v5 keys and with v4's posture
    version, plus: ``openshell`` null; ``posture.version`` ``sandbox-posture-gvisor-v1`` and
    ``posture.seccomp_sha256`` the runtime's gVisor profile; ``oci_runtime`` the closed gVisor
    block with ``host_pids_max`` ``gvisor_host_pids`` of the slot class's ``pids_max`` (which is
    ``resources.pids_max``); ``resources.control_reserve.memory_bytes`` and the platform's memory
    rule are a member v2's (a gVisor sandbox runs on a member v2: ``SLOT_EGRESS_BYTES_V2``).
    """
    _require(
        session["openshell"] is None, "session.openshell is null for a gVisor sandbox"
    )
    _require(
        session["role"] == "console",
        "a gVisor session is a direct sandbox's (role console)",
    )
    posture = session["posture"]
    _require(
        isinstance(posture, Mapping)
        and posture.get("version") == GVISOR_POSTURE_VERSION,
        f"session.posture.version is {GVISOR_POSTURE_VERSION}",
    )
    projection = {
        name: value
        for name, value in session.items()
        if name not in ("sandbox_variant", "openshell", "oci_runtime")
    }
    projection["schema"] = SESSION_SCHEMA_V4
    projection["posture"] = {**posture, "version": POSTURE_VERSION}
    # A gVisor sandbox runs on a member v2: its control reserve is v2's (the egress cap).
    _session_v4_ok(projection, member_version=2)
    boundary = session["boundary"]
    _require(
        boundary["mode"] == "shared_vm",
        "session.boundary.mode is shared_vm for a gVisor sandbox",
    )
    runtime = _oci_runtime_session_ok(session["oci_runtime"], "session.oci_runtime")
    pids_max = RUNTIME_POLICIES_V3[boundary["slot"]["class"]]["app"]["pids_max"]
    _require(
        session["resources"]["pids_max"] == pids_max,
        "session.resources.pids_max is the slot class's",
    )
    _require(
        runtime["host_pids_max"] == gvisor_host_pids(pids_max),
        "session.oci_runtime.host_pids_max is gvisor_host_pids of the class's pids_max",
    )
    _require(
        posture["seccomp_sha256"] == runtime["seccomp_profile_sha256"],
        "session.posture.seccomp_sha256 is the runtime's gVisor profile",
    )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


# --- record v5 for a gVisor chain ------------------------------------------------------

RUNTIME_PROBE_KEYS = ("inside", "sentry")
# Each probe value is closed; the first is the passing one. ``sentry``: the Sentry's host
# ``Seccomp`` mode and ``NoNewPrivs``, whether it runs as the slot's host uid base, whether it
# and every runsc process of the container sit in the slot's cgroup, and whether its network
# namespace is the slot's fenced netns (hostinet's sockets live there). ``inside``, as uid 65534
# through the bound busybox: ``Seccomp`` mode, ``unshare -U`` (refused with EPERM),
# every masked directory empty, the three ``/proc`` mask paths absent.
RUNTIME_PROBE_VALUES: dict[str, dict[str, tuple]] = {
    "sentry": {
        "cgroup": ("slot", "outside"),
        "netns": ("slot", "other"),
        "no_new_privs": (1, 0),
        "seccomp": (2, 0, 1),
        "uid": ("slot", "other"),
    },
    "inside": {
        "masks_empty": (True, False),
        "proc_masks_absent": (True, False),
        "seccomp": (2, 0, 1),
        "unshare": ("refused", "allowed", "error"),
    },
}


def _probe_value_ok(value: Any, choices: tuple) -> bool:
    return any(type(value) is type(choice) and value == choice for choice in choices)


def _runtime_probe_ok(value: Any, where: str) -> Mapping[str, Any]:
    probe = _keys(value, RUNTIME_PROBE_KEYS, where)
    for part, values in RUNTIME_PROBE_VALUES.items():
        group = _keys(probe[part], tuple(sorted(values)), f"{where}.{part}")
        for name, choices in values.items():
            _require(
                _probe_value_ok(group[name], choices),
                f"{where}.{part}.{name} is one of {list(choices)}",
            )
    return probe


def runtime_probe_passes(probe: Any) -> bool:
    """Whether a ``runtime_probe`` holds every passing value (``RUNTIME_PROBE_VALUES``' first)."""
    if not isinstance(probe, Mapping) or set(probe) != set(RUNTIME_PROBE_KEYS):
        return False
    for part, values in RUNTIME_PROBE_VALUES.items():
        group = probe[part]
        if not isinstance(group, Mapping) or set(group) != set(values):
            return False
        for name, choices in values.items():
            if not _probe_value_ok(group[name], choices[:1]):
                return False
    return True


def _gvisor_record_v5_ok(
    record: Mapping[str, Any], session: Mapping[str, Any], where: str
) -> Mapping[str, Any]:
    """A record v5 of a gVisor chain: record v4's shared sandbox kinds (v1's operations,
    the egress events, ``process_exit``, ``cotenancy``) with their rules, no OpenShell kind, and
    the ``begin`` outcome's ``runtime_probe`` (required on a completed or failed begin, null
    allowed on a failed one: a probe that never ran). Shared wave 4: its ``close`` may give
    ``container_exited``."""
    op = record["op"]
    _require(
        isinstance(op, str) and (op in OPERATIONS or op in EVENT_KINDS_V4),
        f"{where}.op {op!r} is not a gVisor record v5 kind",
    )
    if op in ("open", "process_exit", "cotenancy"):
        _require(record["observer"] == "sandboxd", f"{where}.observer")
        _require(record["stage"] == "outcome", f"{where}.stage")
        _require(
            record["request_id"] is None and record["caller_kind"] is None,
            f"{where}: events carry no request",
        )
        data = record["data"]
        if op == "open":
            _open_data_v4_ok(data, session, f"{where}.data")
        elif op == "process_exit":
            _process_exit_data_ok(data, f"{where}.data")
        else:
            _cotenancy_data_ok(data, f"{where}.data")
    elif op == "begin" and record["stage"] == "outcome":
        data = record["data"]
        _require(isinstance(data, Mapping), f"{where}.data is an object")
        stripped = data
        if data.get("status") in ("completed", "failed"):
            _require("runtime_probe" in data, f"{where}.data.runtime_probe")
            probe = data["runtime_probe"]
            if data["status"] == "completed" or probe is not None:
                _runtime_probe_ok(probe, f"{where}.data.runtime_probe")
            stripped = {
                name: value for name, value in data.items() if name != "runtime_probe"
            }
        _sandbox_record_v3_ok({**record, "data": stripped}, where)
    else:
        # Shared wave 4: a gVisor chain may close ``container_exited`` (its Sentry ended).
        _sandbox_record_v3_ok(_container_exited_as_monitor_lost(record), where)
    canonical(record)
    return record


class _WalkV5Gvisor(_WalkV4):
    """``_WalkV4`` (a shared chain: one ``cotenancy`` before the close outcome) for a gVisor
    chain, plus the probe rule: a completed ``begin`` carries a ``runtime_probe`` with every value
    passing (``schema`` otherwise), so no API operation is accepted before the begin probe
    proved the posture."""

    def __init__(self, session: Mapping[str, Any]):
        super().__init__(session)
        self.runtime_probe: dict | None = None

    def step(self, record: Mapping[str, Any]) -> None:
        super().step(record)
        if record["op"] == "begin" and record["stage"] == "outcome":
            data = record["data"]
            if data.get("status") == "completed" and not runtime_probe_passes(
                data["runtime_probe"]
            ):
                _fail(
                    "schema",
                    "a completed begin's runtime probe does not pass",
                    record["seq"],
                )
            if "runtime_probe" in data:
                probe = data["runtime_probe"]
                self.runtime_probe = (
                    None if probe is None else json.loads(json.dumps(probe))
                )

    def oci_runtime(self) -> dict:
        runtime = self.session["oci_runtime"]
        return {
            "name": runtime["name"],
            "release": runtime["release"],
            "config_sha256": runtime["config_sha256"],
            "runtime_probe": self.runtime_probe,
        }


def sandbox_walk_type(session: Any) -> type:
    """The walk class of a sandbox (not runner) chain by its session's signed ``schema`` (and a
    v5 session's ``sandbox_variant``): ``_Walk`` (v1), ``_WalkV3``, ``_WalkV4``, ``_WalkV5`` (the
    OpenShell variant) or ``_WalkV5Gvisor`` (a gVisor sandbox). A paged walk takes its class
    here."""
    schema = session.get("schema") if isinstance(session, Mapping) else None
    if schema == SESSION_SCHEMA_V3:
        return _WalkV3
    if schema == SESSION_SCHEMA_V4:
        return _WalkV4
    if schema == SESSION_SCHEMA_V5:
        return _WalkV5Gvisor if is_gvisor_session(session) else _WalkV5
    return _Walk


# --- member session v2 and member record v2 --------------------------------------------

MEMBER_SESSION_SCHEMA_V2 = "chutes.sandbox-member-session.v2"
MEMBER_RECORD_SCHEMA_V2 = "chutes.sandbox-member-record.v2"
# v1's keys plus the runtime the member was claimed for (signed by the boot key in the member
# session domain, unchanged; the member quote's nonce is over the session, so the quote binds it).
# Every member claimed now is a member v2, of either runtime: a gVisor member names its release and
# measured runtime file; a runc member names ``runc`` with a null release and runtime file (runc
# is the image's own runtime, measured with the image). Member v1 stays verifiable for the
# exports that hold it.
MEMBER_SESSION_KEYS_V2 = MEMBER_SESSION_KEYS_V1 + ("oci_runtime",)
MEMBER_OCI_RUNTIME_KEYS = ("config_sha256", "name", "release")
MEMBER_OPEN_OCI_RUNTIME_KEYS = ("config_sha256", "name")
# The member record v2 kinds that name the runtime (``member_open`` its name and runtime file
# digest, ``slot_open`` and ``slot_prepare`` its name).
MEMBER_RUNTIME_KINDS = ("member_open", "slot_open", "slot_prepare")


# The egress cap, version-gated by the member session: a member v1 keeps SLOT_EGRESS_BYTES (64 MiB
# per slot's egress service) and the SHAPES_V4 rows; a member v2, of either runtime, carries
# SLOT_EGRESS_BYTES_V2 (256 MiB: the egress broker's computed bound of 233.8 MiB with 9.5% margin)
# and the SHAPES_MEMBER_V2 rows.
SLOT_EGRESS_BYTES_V2 = 268435456
# Shared wave 3.2: a member v2's per-slot control reserve, the budget of one shared slot's sandboxd
# (its per-slot ``MemoryMax``: the process, the 128 MiB record budget, the upload spool and a
# margin, 228 MiB), is 240 MiB; a member v1 keeps SLOT_CONTROL_BYTES (96 MiB) and the SHAPES_V4
# rows.
SLOT_CONTROL_BYTES_V2 = 251658240
SLOT_OVERHEAD_BYTES_V2 = SLOT_CONTROL_BYTES_V2 + SLOT_EGRESS_BYTES_V2
# Member v2's shared shapes: the SHAPES_V4 row with ``slots_max`` refitted to the largest S whose
# own reserved memory (4 GiB + S x SLOT_OVERHEAD_BYTES_V2) still leaves S small slots of 1 GiB at
# the shape's MemTotal as read (TDX ``c3-standard-8`` 32,627,183,616, SEV-SNP ``n2d-standard-32``
# 134,036,484,096; the egress record), and ``reserved_memory_bytes`` that formula over the refitted
# ``slots_max`` (the SHAPES_V4 values are the same formula over SLOT_OVERHEAD_BYTES). Every other
# value is the SHAPES_V4 row's. The slot index bounds follow from the smaller ``slots_max``: a
# slot index, and so its port (``SLOT_PORT_BASE + index``), uid range and project id, is below it,
# as is ``cotenants_at_start``. The inode limits are per slot class and their ceiling per app CPU
# (``slot_inodes_ceiling``: four small, one medium or a third of a large slot on each), which the
# refitted ``slots_max`` still reaches (7 medium slots on TDX, 30 on SEV-SNP), so the ceiling and
# ``scratch_min_bytes`` are the SHAPES_V4 row's. Isolated shapes have no members and no v2 row.
# Shared wave 3.2 refits them over SLOT_OVERHEAD_BYTES_V2 = 240 MiB control + 256 MiB egress: TDX 17
# (was 19), SEV-SNP 81 (was 89).
SHAPES_MEMBER_V2: dict[tuple[str, str], dict[str, Any]] = {
    key: {
        **SHAPES_V4[key],
        "slots_max": slots_max,
        "reserved_memory_bytes": reserved_memory_bytes,
    }
    for key, (slots_max, reserved_memory_bytes) in {
        ("tdx", "c3-standard-8"): (17, 13136560128),
        ("sev-snp", "n2d-standard-32"): (81, 46422556672),
    }.items()
}


def member_reserves_distinct(
    v1_rows: Mapping[tuple, Mapping[str, Any]],
    v2_rows: Mapping[tuple, Mapping[str, Any]],
) -> None:
    """A v4 session names its member version by the reserved memory it signs
    (``session_member_version``), so no member v2 row's ``reserved_memory_bytes`` may equal the
    reserved memory of any member v1 row (``SHAPES_V4``) of the same TEE. Raises AssertionError
    naming the shape otherwise; the module checks its own tables at import."""
    for (tee, machine), row in v2_rows.items():
        v1_reserves = {
            other["reserved_memory_bytes"]
            for (other_tee, _), other in v1_rows.items()
            if other_tee == tee
        }
        if row["reserved_memory_bytes"] in v1_reserves:
            raise AssertionError(
                f"member v2's reserved memory of {tee} {machine} equals a member v1 "
                "reserve: session_member_version would be ambiguous"
            )


member_reserves_distinct(SHAPES_V4, SHAPES_MEMBER_V2)


def member_shape_row(
    tee_type: Any, machine_type: Any, *, member_version: int = 1
) -> Mapping[str, Any]:
    """The shape row a VM of ``(tee_type, machine_type)`` runs on a member of ``member_version``:
    the ``SHAPES_V4`` row for a member v1 and for an isolated shape, the ``SHAPES_MEMBER_V2`` row
    for a member v2. SessionError for any other shape or version."""
    row = shape_v4(tee_type, machine_type)
    _require(member_version in (1, 2), "the member session version is 1 or 2")
    if member_version == 1 or row["class"] != "shared_vm":
        return row
    return SHAPES_MEMBER_V2[(tee_type, machine_type)]


def member_session_version(session: Any) -> int:
    """2 for a member session v2, 1 for any other document (v1's validator names its defects)."""
    if (
        isinstance(session, Mapping)
        and session.get("schema") == MEMBER_SESSION_SCHEMA_V2
    ):
        return 2
    return 1


def slot_egress_bytes(member_version: int) -> int:
    """One slot's egress service ``MemoryMax`` on a member of ``member_version``."""
    _require(member_version in (1, 2), "the member session version is 1 or 2")
    return SLOT_EGRESS_BYTES if member_version == 1 else SLOT_EGRESS_BYTES_V2


def slot_control_bytes(member_version: int) -> int:
    """One slot's control reserve (its sandboxd's share of ``chutes-control.slice``, and on a
    member v2 its per-slot ``MemoryMax``) on a member of ``member_version``: SLOT_CONTROL_BYTES
    for a member v1, SLOT_CONTROL_BYTES_V2 for a member v2 (shared wave 3.2)."""
    _require(member_version in (1, 2), "the member session version is 1 or 2")
    return SLOT_CONTROL_BYTES if member_version == 1 else SLOT_CONTROL_BYTES_V2


def shape_reserved_memory_bytes(
    tee_type: Any, machine_type: Any, *, member_version: int = 1
) -> int:
    """The shape's reserved memory (the control plane's and the egress services') on a member of
    ``member_version``: its ``member_shape_row``'s (``SHAPES_V4`` for an isolated shape or a member
    v1, ``SHAPES_MEMBER_V2`` for a member v2)."""
    row = member_shape_row(tee_type, machine_type, member_version=member_version)
    return row["reserved_memory_bytes"]


def session_member_version(session: Any) -> int:
    """The member version a shared session's slot runs on: 2 for a gVisor session (a gVisor
    member is a member v2); for a v4 session, 2 when its signed
    ``resources.control_reserve.memory_bytes`` is member v2's reserved memory of its shape (a
    runc slot of a member v2), else 1 (a member v1's slot, and any session v4's
    rules refuse under member v1's values, as before)."""
    if is_gvisor_session(session):
        return 2
    try:
        tee, machine = session["tee_type"], session["platform"]["machine_type"]
        reserve = session["resources"]["control_reserve"]["memory_bytes"]
    except (KeyError, TypeError):
        return 1
    if (
        isinstance(tee, str)
        and isinstance(machine, str)
        and (tee, machine) in SHAPES_MEMBER_V2
        and type(reserve) is int
        and reserve == SHAPES_MEMBER_V2[(tee, machine)]["reserved_memory_bytes"]
    ):
        return 2
    return 1


def runc_member_block() -> dict:
    """A runc member's ``oci_runtime`` (member session v2): ``runc``, with a null release and
    runtime file (runc is the image's own runtime, measured with the image)."""
    return {"config_sha256": None, "name": RUNC_RUNTIME, "release": None}


def member_reserved_memory_bytes(member_session: Mapping[str, Any]) -> int:
    """A member session's reserved memory, by its version (``shape_reserved_memory_bytes``)."""
    return shape_reserved_memory_bytes(
        _dig(member_session, "tee_type"),
        _dig(member_session, "platform", "machine_type"),
        member_version=member_session_version(member_session),
    )


def admitted_small_slots(member_session: Mapping[str, Any]) -> int:
    """How many small slots a member admits at once, as the ledger walk's capacity rule counts
    them: at most ``slots_max``, four per app CPU, their memory within the app memory (MemTotal
    less the member version's reserved memory) and their quotas within the scratch less the
    image store's quota."""
    row = _member_row(member_session)
    small = RUNTIME_POLICIES_V3["small"]
    app_memory = member_session["platform"]["mem_total_bytes"] - (
        member_reserved_memory_bytes(member_session)
    )
    scratch = (
        member_session["shape"]["scratch_total_bytes"] - row["image_store_quota_bytes"]
    )
    return max(
        0,
        min(
            row["slots_max"],
            SMALL_SLOTS_PER_CPU * len(cpuset_cpus(row["app_cpus"])),
            app_memory // small["app"]["memory_bytes"],
            scratch // small["storage"]["quota_bytes"],
        ),
    )


def validate_member_session_v2(session: Any) -> Mapping[str, Any]:
    """The closed ``chutes.sandbox-member-session.v2`` schema: the session of a member
    v2, of either runtime. v1's keys and rules (``validate_member_session_v1``
    over the session without ``oci_runtime``) over the ``SHAPES_MEMBER_V2`` row: ``shape`` is
    ``member_shape(..., member_version=2)`` (the refitted ``slots_max``, its control slice and
    ``egress_memory_bytes`` ``slots_max x SLOT_EGRESS_BYTES_V2``) and the platform's memory covers
    member v2's reserved memory; plus ``oci_runtime {config_sha256, name, release}``: for a
    gVisor member (a gVisor claim) the pinned release and the measured runtime file's sha256, and
    a direct trust domain (gVisor is offered on direct domains first); for a runc member (a runc
    claim) ``runc_member_block()``, on any trust domain kind. Raises SessionError."""
    return _v3_typed("member session", _member_session_v2_ok, session)


def _member_session_v2_ok(session: Any) -> Mapping[str, Any]:
    where = "member_session"
    _keys(session, MEMBER_SESSION_KEYS_V2, where)
    _require(session["schema"] == MEMBER_SESSION_SCHEMA_V2, f"{where}.schema")
    projection = {
        name: value for name, value in session.items() if name != "oci_runtime"
    }
    projection["schema"] = MEMBER_SESSION_SCHEMA_V1
    # v1's rules with member v2's reserved memory and egress slice (shared wave 3).
    _member_session_v1_ok(projection, member_version=2)
    runtime = _keys(
        session["oci_runtime"], MEMBER_OCI_RUNTIME_KEYS, f"{where}.oci_runtime"
    )
    _require(
        isinstance(runtime["name"], str) and runtime["name"] in OCI_RUNTIMES,
        f"{where}.oci_runtime.name is gvisor or runc",
    )
    if runtime["name"] == RUNC_RUNTIME:
        _require(
            _same(runtime, runc_member_block()),
            f"{where}.oci_runtime of a runc member names no release and no runtime file",
        )
    else:
        _release_ok(runtime["release"], f"{where}.oci_runtime.release")
        _hex(runtime["config_sha256"], f"{where}.oci_runtime.config_sha256")
        _require(
            session["trust_domain"]["kind"] == "direct",
            f"{where}.trust_domain is direct for a gVisor member",
        )
    _require(
        len(canonical(session)) <= MAX_SESSION_BYTES_V3,
        f"the canonical member session is at most {MAX_SESSION_BYTES_V3} bytes",
    )
    return session


def validate_any_member_session(session: Any) -> Mapping[str, Any]:
    """A member session by its signed ``schema``: v1 (an earlier runc member, kept verifiable for
    old exports) or v2 (a current member, gVisor or runc)."""
    _require(isinstance(session, Mapping), "the member session is an object")
    if session.get("schema") == MEMBER_SESSION_SCHEMA_V2:
        return validate_member_session_v2(session)
    return validate_member_session_v1(session)


def validate_member_record_v2(
    record: Any, *, member_session: Mapping[str, Any]
) -> Mapping[str, Any]:
    """A ``chutes.sandbox-member-record.v2`` record of a member session v2's ledger: v1's
    envelope, kinds and data (``validate_member_record_v1``) plus, on ``member_open``,
    ``oci_runtime {config_sha256, name}`` and, on every ``slot_open`` and ``slot_prepare``,
    ``oci_runtime`` (the name), each equal to the member session's (a runc member's
    ``member_open`` names ``{config_sha256: null, name: "runc"}``). The slot rules take the
    member v2 row (``SHAPES_MEMBER_V2``: a slot index below its ``slots_max``). Raises
    SessionError.
    """
    return _v3_typed(
        "member record", _member_record_v2_ok, record, member_session=member_session
    )


def _member_record_v2_ok(
    record: Any, *, member_session: Mapping[str, Any]
) -> Mapping[str, Any]:
    _require(
        isinstance(member_session, Mapping)
        and member_session.get("schema") == MEMBER_SESSION_SCHEMA_V2,
        "the member session is v2",
    )
    _keys(record, MEMBER_RECORD_KEYS_V1, "member_record")
    where = f"member_record[{record.get('seq')}]"
    _require(record["schema"] == MEMBER_RECORD_SCHEMA_V2, f"{where}.schema")
    data = record["data"]
    if record["kind"] in MEMBER_RUNTIME_KINDS:
        _require(
            isinstance(data, Mapping) and "oci_runtime" in data,
            f"{where}.data.oci_runtime",
        )
        runtime = _keys(
            member_session.get("oci_runtime"),
            MEMBER_OCI_RUNTIME_KEYS,
            "member_session.oci_runtime",
        )
        expected: Any = (
            {name: runtime[name] for name in MEMBER_OPEN_OCI_RUNTIME_KEYS}
            if record["kind"] == "member_open"
            else runtime["name"]
        )
        _require(
            _same(data["oci_runtime"], expected),
            f"{where}.data.oci_runtime is the member session's",
        )
        data = {name: value for name, value in data.items() if name != "oci_runtime"}
    # v1's envelope and kinds over the member session v2 itself: its slot rules take the member
    # version's row (``_member_row``).
    _member_record_v1_ok(
        {**record, "schema": MEMBER_RECORD_SCHEMA_V1, "data": data},
        member_session=member_session,
    )
    canonical(record)
    return record


def validate_any_member_record(
    record: Any, *, member_session: Mapping[str, Any]
) -> Mapping[str, Any]:
    """A member record of its member session's version: v2 for a v2 session, v1 otherwise."""
    if (
        isinstance(member_session, Mapping)
        and member_session.get("schema") == MEMBER_SESSION_SCHEMA_V2
    ):
        return validate_member_record_v2(record, member_session=member_session)
    return validate_member_record_v1(record, member_session=member_session)


# --- a runtime bound to the image's signed provenance -------------------------------


def check_session_oci_runtime(session: Any, block: Any) -> str:
    """The runtime a sandbox session runs, bound to its image's signed provenance block
    ``sandbox_oci_runtimes`` (``check_sandbox_oci_runtimes``). A gVisor session
    (``is_gvisor_session``) needs the block's ``gvisor`` entry, and its ``oci_runtime``'s
    ``release``, ``config_sha256`` (the measured runtime file), ``binaries_sha256``
    (``canonical_sha256`` of the entry's ``binaries``), ``seccomp_oci_sha256`` and
    ``seccomp_profile_sha256`` are the entry's. Any other session (v1-v4, the OpenShell variant
    and its runner, whose ``oci_runtime`` is absent or null) runs runc, the image's own runtime,
    under any block. Returns ``gvisor`` or ``runc``; raises SessionError. The session's own
    validator checks the rest; chutes-api (check 3) and the client call this beside it.
    """
    return _v3_typed("session.oci_runtime", _session_oci_runtime_bound, session, block)


def _session_oci_runtime_bound(session: Any, block: Any) -> str:
    entries = check_sandbox_oci_runtimes(block)
    _require(isinstance(session, Mapping), "the session is an object")
    if not is_gvisor_session(session):
        _require(
            session.get("oci_runtime") is None,
            "session.oci_runtime is absent or null for a runc session",
        )
        return RUNC_RUNTIME
    runtime = _oci_runtime_session_ok(session.get("oci_runtime"), "session.oci_runtime")
    entry = entries.get(GVISOR_RUNTIME)
    if entry is None:
        raise SessionError(
            "the session runs gvisor and its image's provenance carries no gvisor entry"
        )
    expected = {
        "release": entry["release"],
        "config_sha256": entry["config_sha256"],
        "binaries_sha256": canonical_sha256(entry["binaries"]),
        "seccomp_oci_sha256": entry["seccomp_oci_sha256"],
        "seccomp_profile_sha256": entry["seccomp_profile_sha256"],
    }
    for name, value in expected.items():
        _require(
            runtime[name] == value,
            f"session.oci_runtime.{name} is not the image's provenance's",
        )
    return GVISOR_RUNTIME


def check_member_oci_runtime(member_session: Any, block: Any) -> str:
    """The runtime a member runs, bound to its image's signed provenance block: a
    member v1 runs runc; a member v2's ``oci_runtime`` is a gVisor member's, whose ``release``
    and ``config_sha256`` are the block's ``gvisor`` entry's (the block must carry one), or a
    runc member's (``runc_member_block()``, under any block). Returns ``gvisor`` or ``runc``;
    raises SessionError. ``validate_any_member_session`` checks the rest."""
    return _v3_typed(
        "member_session.oci_runtime", _member_oci_runtime_bound, member_session, block
    )


def _member_oci_runtime_bound(member_session: Any, block: Any) -> str:
    entries = check_sandbox_oci_runtimes(block)
    _require(isinstance(member_session, Mapping), "the member session is an object")
    if member_session_version(member_session) == 1:
        _require(
            "oci_runtime" not in member_session,
            "a member v1 names no oci_runtime (it runs runc)",
        )
        return RUNC_RUNTIME
    runtime = _keys(
        member_session.get("oci_runtime"),
        MEMBER_OCI_RUNTIME_KEYS,
        "member_session.oci_runtime",
    )
    if runtime["name"] == RUNC_RUNTIME:
        _require(
            _same(runtime, runc_member_block()),
            "member_session.oci_runtime of a runc member names no release and no "
            "runtime file",
        )
        return RUNC_RUNTIME
    _require(
        runtime["name"] == GVISOR_RUNTIME,
        "member_session.oci_runtime.name is gvisor or runc",
    )
    entry = entries.get(GVISOR_RUNTIME)
    if entry is None:
        raise SessionError(
            "the member runs gvisor and its image's provenance carries no gvisor entry"
        )
    for name in ("release", "config_sha256"):
        _require(
            runtime[name] == entry[name],
            f"member_session.oci_runtime.{name} is not the image's provenance's",
        )
    return GVISOR_RUNTIME


# --- the relay handover and the relay root (shared wave 3.1) ---------------

# The SL-19 handover's ``relay`` of a variant run's runner : the runner TD's VPC address, the
# relay's chain (its leaf, then the relay root) and the leaf's private key. Custody: the runner
# TD's agent makes the relay root (a P-256 key and a self-signed CA certificate, path length 0,
# name-constrained to ``RELAY_ROOT_NAME``, within the runner session's lifetime) before it signs
# the runner session, which names the root in ``keys`` (``RELAY_ROOT_KEYS``): the boot key's
# signature over the session is the binding, and the boot key signs only the serving leaf and the
# session. The root key signs one relay leaf (serverAuth, not a CA, the relay name only, within the
# root's validity) and is then dropped; the leaf's key reaches only the runner process, over the
# runner socket inside the TD; neither key is written to a host-visible disk, a record, a log or an
# export. The producer and the runner hold the root to ``check_relay_root`` and the chain to
# ``check_relay_leaf``; each agent TD holds its relay trust to ``check_relay_binding``.
RELAY_HANDOVER_KEYS = ("address", "chain_pem", "key_pem")
MAX_RELAY_CHAIN_PEM = 16384
MAX_RELAY_KEY_PEM = 8192
# Shared wave 3.1: the relay name the relay root is constrained to (openshell_policy's
# ``RELAY_NAME``), the runner session's two keys naming the root, the root's PEM bound, its
# exact extensions, and the agent start payload's ``openshell.relay_runner_session``.
RELAY_ROOT_NAME = "model-relay.sandbox.chutes.internal"
RELAY_ROOT_KEYS = ("relay_root_cert_pem", "relay_root_spki_sha256")
MAX_RELAY_ROOT_PEM = 4096
RELAY_ROOT_EXTENSIONS = (
    x509.OID_BASIC_CONSTRAINTS,
    x509.OID_KEY_USAGE,
    x509.OID_NAME_CONSTRAINTS,
    x509.OID_SUBJECT_KEY_IDENTIFIER,
)
RELAY_RUNNER_SESSION_KEYS = ("session", "signature")


def check_relay_handover(relay: Any) -> Mapping[str, Any]:
    """The handover's ``relay``: exactly ``RELAY_HANDOVER_KEYS``; the address an IPv4 address in
    canonical form in RFC 1918 space (``RELAY_ADDRESS_NETWORKS``); the chain and key non-empty
    PEM text within their bounds (the key is never parsed here). Raises SessionError."""
    item = _keys(relay, RELAY_HANDOVER_KEYS, "relay")
    try:
        address = ipaddress.IPv4Address(item["address"])
    except (ValueError, TypeError):
        raise SessionError("relay.address is an IPv4 address") from None
    _require(
        item["address"] == str(address)
        and any(address in network for network in RELAY_ADDRESS_NETWORKS),
        "relay.address is the runner TD's VPC address (RFC 1918)",
    )
    for name, bound in (
        ("chain_pem", MAX_RELAY_CHAIN_PEM),
        ("key_pem", MAX_RELAY_KEY_PEM),
    ):
        _require(
            isinstance(item[name], str) and 0 < len(item[name]) <= bound,
            f"relay.{name} is PEM text of at most {bound} characters",
        )
    return item


def session_lifetime_end(session: Mapping[str, Any]) -> datetime:
    """The end of a session's lifetime: its ``issued_at`` plus ``lifetime_max_seconds`` (UTC)."""
    try:
        issued = datetime.strptime(session["issued_at"], _WALL_FORMAT)
        lifetime = session["lifetime_max_seconds"]
    except (KeyError, TypeError, ValueError):
        raise SessionError("the session names its issued_at and lifetime") from None
    _int(lifetime, "session.lifetime_max_seconds", minimum=1)
    return issued.replace(tzinfo=timezone.utc) + timedelta(seconds=lifetime)


def _relay_root_bounds(session: Mapping[str, Any]) -> tuple:
    """The validity a relay root may have: from the session's ``issued_at`` (whole seconds, as an
    X.509 time is) to its lifetime's end."""
    end = session_lifetime_end(session)
    start = datetime.strptime(session["issued_at"], _WALL_FORMAT).replace(
        tzinfo=timezone.utc, microsecond=0
    )
    return start, end


def _relay_root_ok(cert_pem: Any, session: Mapping[str, Any]) -> x509.Certificate:
    keys = session["keys"]
    _require(
        isinstance(cert_pem, (str, bytes))
        and 0 < len(cert_pem) <= MAX_RELAY_ROOT_PEM
        and (cert_pem.isascii() if isinstance(cert_pem, str) else True),
        f"the relay root is PEM text of at most {MAX_RELAY_ROOT_PEM} characters",
    )
    try:
        certificates = x509.load_pem_x509_certificates(_bytes(cert_pem))
        named = x509.load_pem_x509_certificates(_bytes(keys["relay_root_cert_pem"]))
    except (ValueError, TypeError):
        raise SessionError("the relay root does not parse") from None
    _require(
        len(certificates) == 1 and len(named) == 1,
        "the relay root is one certificate",
    )
    root = certificates[0]
    _require(
        root.public_bytes(serialization.Encoding.DER)
        == named[0].public_bytes(serialization.Encoding.DER),
        "the relay root is not the one the runner session names",
    )
    _require(
        spki_sha256(root) == keys["relay_root_spki_sha256"],
        "the relay root's SPKI is not the runner session's relay_root_spki_sha256",
    )
    key = root.public_key()
    _require(
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
        "the relay root's key is P-256",
    )
    _require(root.subject == root.issuer, "the relay root is self-signed")
    try:
        root.verify_directly_issued_by(root)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        raise SessionError("the relay root's self-signature does not verify") from None
    try:
        extensions = {item.oid: item for item in root.extensions}
    except ValueError:
        raise SessionError("the relay root's extensions do not parse") from None
    _require(
        set(extensions) == set(RELAY_ROOT_EXTENSIONS),
        "the relay root carries exactly basicConstraints, keyUsage, nameConstraints and "
        "subjectKeyIdentifier",
    )
    constraints = extensions[x509.OID_BASIC_CONSTRAINTS]
    _require(
        constraints.critical
        and constraints.value.ca is True
        and constraints.value.path_length == 0,
        "the relay root is a CA with path length 0 (critical basicConstraints)",
    )
    usage = extensions[x509.OID_KEY_USAGE]
    _require(
        usage.critical
        and usage.value.key_cert_sign
        and not any(
            getattr(usage.value, name)
            for name in (
                "digital_signature",
                "content_commitment",
                "key_encipherment",
                "data_encipherment",
                "key_agreement",
                "crl_sign",
            )
        ),
        "the relay root's key usage is keyCertSign only (critical)",
    )
    names = extensions[x509.OID_NAME_CONSTRAINTS]
    _require(
        names.critical
        and names.value.permitted_subtrees == [x509.DNSName(RELAY_ROOT_NAME)]
        and names.value.excluded_subtrees is None,
        f"the relay root is name-constrained to {RELAY_ROOT_NAME} only (critical)",
    )
    identifier = extensions[x509.OID_SUBJECT_KEY_IDENTIFIER]
    _require(
        identifier.value.digest
        == x509.SubjectKeyIdentifier.from_public_key(key).digest,
        "the relay root's subjectKeyIdentifier is its key's",
    )
    start, end = _relay_root_bounds(session)
    _require(
        start <= root.not_valid_before_utc
        and root.not_valid_before_utc <= root.not_valid_after_utc
        and root.not_valid_after_utc <= end,
        "the relay root is valid within the runner session's lifetime",
    )
    return root


def check_relay_root(cert_pem: str | bytes, *, session: Any) -> x509.Certificate:
    """The relay root a variant run's runner session names (shared wave 3.1): ``cert_pem`` is
    exactly one certificate, the session's ``keys.relay_root_cert_pem`` (its SPKI
    ``keys.relay_root_spki_sha256``), with a P-256 key, self-signed, carrying exactly a critical
    basicConstraints (CA, path length 0), a critical keyUsage (keyCertSign only), a critical
    nameConstraints (permitted DNS ``RELAY_ROOT_NAME`` only, nothing excluded) and its key's
    subjectKeyIdentifier, valid from the session's ``issued_at`` (whole seconds) to no later
    than its lifetime's end (``session_lifetime_end``). The session's own rules are
    ``validate_session_v5``'s, which runs this over the root it names. Returns the root; raises
    SessionError."""
    return _v3_typed("relay root", _check_relay_root, cert_pem, session)


def _check_relay_root(cert_pem: Any, session: Any) -> x509.Certificate:
    _require(
        isinstance(session, Mapping)
        and isinstance(session.get("keys"), Mapping)
        and set(RELAY_ROOT_KEYS) <= set(session["keys"]),
        "the runner session names a relay root (keys.relay_root_cert_pem and "
        "relay_root_spki_sha256)",
    )
    return _relay_root_ok(cert_pem, session)


def check_relay_leaf(
    chain_pem: str | bytes,
    *,
    session: Any,
    name: str,
    now: datetime | None = None,
) -> x509.Certificate:
    """The relay's chain (the handover's ``chain_pem``; shared wave 3.1): exactly the leaf and
    the relay root ``session`` (the runner session) names, the root held to
    ``check_relay_root`` and the leaf signed by it; the leaf is a ``serverAuth`` end-entity
    certificate with a P-256 key whose only subject alternative name is the DNS name ``name``,
    which is ``RELAY_ROOT_NAME`` (the root's name constraint), whose authorityKeyIdentifier is
    the root's, valid at ``now``, within the root's validity and ending no later than the runner
    session (``session_lifetime_end``), carrying neither the sandbox serving leaf's nor the
    member leaf's claims. Returns the leaf; raises SessionError."""
    return _v3_typed("relay leaf", _check_relay_leaf, chain_pem, session, name, now)


def _check_relay_leaf(
    chain_pem: Any, session: Any, name: Any, now: datetime | None
) -> x509.Certificate:
    try:
        chain = x509.load_pem_x509_certificates(_bytes(chain_pem))
    except (ValueError, TypeError):
        raise SessionError("the relay chain does not parse") from None
    _require(len(chain) == 2, "the relay chain is the leaf and the relay root")
    leaf, root = chain
    _check_relay_root(root.public_bytes(serialization.Encoding.PEM), session)
    try:
        leaf.verify_directly_issued_by(root)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        raise SessionError("the relay leaf is not signed by the relay root") from None
    try:
        constraints = leaf.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        authority = leaf.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
    except x509.ExtensionNotFound:
        raise SessionError("the relay leaf lacks a required extension") from None
    except ValueError:
        raise SessionError("the relay leaf's extensions do not parse") from None
    _require(not constraints.ca, "the relay leaf is not a CA")
    _require(
        ExtendedKeyUsageOID.SERVER_AUTH in usage, "the relay leaf is for server auth"
    )
    key = leaf.public_key()
    _require(
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
        "the relay leaf's key is P-256",
    )
    _require(
        name == RELAY_ROOT_NAME and list(names) == [x509.DNSName(name)],
        f"the relay leaf names the relay ({RELAY_ROOT_NAME}, its one DNS name) and "
        "nothing else",
    )
    _require(
        authority.key_identifier
        == x509.SubjectKeyIdentifier.from_public_key(root.public_key()).digest,
        "the relay leaf's authorityKeyIdentifier is the relay root's",
    )
    for oid in (SANDBOX_SERVING_LEAF_OID, SANDBOX_MEMBER_LEAF_OID):
        try:
            leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
        except x509.ExtensionNotFound:
            continue
        raise SessionError("the relay leaf carries another leaf's claims")
    moment = now or datetime.now(timezone.utc)
    _require(
        leaf.not_valid_before_utc <= moment <= leaf.not_valid_after_utc,
        "the relay leaf is valid now",
    )
    _require(
        root.not_valid_before_utc <= leaf.not_valid_before_utc
        and leaf.not_valid_after_utc <= root.not_valid_after_utc,
        "the relay leaf is valid within the relay root's validity",
    )
    _require(
        leaf.not_valid_after_utc <= session_lifetime_end(session),
        "the relay leaf does not outlive the runner session",
    )
    return leaf


def check_relay_binding(
    relay: Any,
    relay_ca_bundle_pem: Any,
    relay_runner_session: Any,
    *,
    run_id: Any,
) -> x509.Certificate:
    """What a hosted agent TD checks before its supervisor trusts the relay (shared wave 3.1):
    the start payload's ``openshell.relay``, ``openshell.relay_ca_bundle_pem`` and
    ``openshell.relay_runner_session`` (``RELAY_RUNNER_SESSION_KEYS``: the admitted runner
    session and its signature). The runner session is a valid v5 runner session of an OpenShell
    variant run (``validate_session_v5``) of the agent's own run (``run_id``), signed by the boot
    key of its ``keys.issuer_cert_pem`` (whose SPKI is ``keys.issuer_spki_sha256``); the bundle
    is the relay root it names (``check_relay_root``); the relay names that root
    (``issuer_spki_sha256`` is ``keys.relay_root_spki_sha256``) and the name it constrains
    (``RELAY_ROOT_NAME``). Returns the root; raises SessionError."""
    return _v3_typed(
        "relay binding",
        _check_relay_binding,
        relay,
        relay_ca_bundle_pem,
        relay_runner_session,
        run_id,
    )


def _check_relay_binding(
    relay: Any, bundle: Any, runner: Any, run_id: Any
) -> x509.Certificate:
    item = _keys(runner, RELAY_RUNNER_SESSION_KEYS, "relay_runner_session")
    session, signature = item["session"], item["signature"]
    validate_session_v5(session)
    _require(
        runner_session(session) and session["sandbox_variant"] == OPENSHELL_VARIANT,
        "relay_runner_session is a variant run's runner session",
    )
    _require(
        isinstance(run_id, str) and session["run_id"] == run_id,
        "relay_runner_session is the runner of the agent's own run",
    )
    keys = session["keys"]
    try:
        issuer = x509.load_pem_x509_certificate(keys["issuer_cert_pem"].encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise SessionError(
            "the runner session's issuer certificate does not parse"
        ) from None
    _require(
        spki_sha256(issuer) == keys["issuer_spki_sha256"],
        "the runner session's issuer_spki_sha256 is not its issuer certificate's",
    )
    _require(
        isinstance(signature, str)
        and verify_session_signature(session, signature, keys["issuer_cert_pem"]),
        "the runner session's boot-key signature does not verify",
    )
    root = check_relay_root(bundle, session=session)
    relay_item = _keys(relay, OPENSHELL_RELAY_KEYS, "relay")
    _require(
        relay_item["issuer_spki_sha256"] == keys["relay_root_spki_sha256"],
        "the relay's issuer_spki_sha256 is not the runner session's relay root",
    )
    _require(
        relay_item["name"] == RELAY_ROOT_NAME,
        f"the relay's name is {RELAY_ROOT_NAME}, the name the relay root constrains",
    )
    return root

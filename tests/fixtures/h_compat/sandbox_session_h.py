"""SL-09: sandbox evidence formats: the session, the records, their signatures, the
quote binding, the effective process and the transcript check ``check_bundle``.

This module is the owner copy; chutes-api holds the byte copy ``api/sandbox/session.py``. It uses
the standard library plus ``cryptography`` only and runs on CPython 3.12 and 3.13. It is the one
registered applier of the ``chutes-sig-v1`` signature-domain grammar under ``src/`` , with
exactly two domains:

* ``chutes-sig-v1\\0sandbox-session\\0 || canonical(session)``, signed by the TD's boot key
  (RSASSA-PKCS1-v1_5 / SHA-256 for RSA, ECDSA / SHA-256 DER for EC); and
* ``chutes-sig-v1\\0sandbox-record\\0 || canonical(record)``, signed by the transcript key T
  (Ed25519).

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
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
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
# Recorded operations (SL-08), each an accept before any effect and one outcome.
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

"""memberd's launch inputs: the ``LoadCredential=`` files,
cross-checked, and the data of ``member_open``.

The agent stages L (``ledger.key``), memberd's serving key and leaf, the public boot certificate,
the member session and its signature and ``memberd.json`` (``{member_id, listen_host,
listen_port, lower_layers}``) in ``/run/chutes-sandbox/member/creds/`` and removes them once
memberd is ready.
memberd refuses to start (``LaunchError``) unless the member session validates
(``validate_any_member_session``: v1, or v2, which the agent's claims sign) and verifies under
the boot certificate, and L, the serving leaf (``verify_member_leaf``), the client certificate,
the issuer and ``memberd.json`` all match it, with ``memberd_version`` this code's.

``member_open`` signs what memberd found at its start (``open_data``): sandboxd's isolation
self-check (``chutes_sandboxd.config.self_check``; memberd's unit hides the same paths) with
``ksm: "off"`` (``/sys/kernel/mm/ksm/run`` reads ``0``, or the kernel has no KSM; any other
value refuses the start), the member session's shape, the thread-sibling map as read
(``/sys/devices/system/cpu/cpu<N>/topology/thread_siblings_list`` for every vCPU; a GCP vCPU is
one SMT thread, so an exclusive CPU is an exclusive thread), the lower-layer mode the agent
detected at the claim (``lower_layers``, from ``memberd.json``: ``idmapped_shared`` or
``per_slot_copy``; memberd signs what the agent found, as it signs the shape) and the trust
domain. A member session v2's ``member_open`` also names its runtime (member record v2):
``oci_runtime {config_sha256, name}``, the member session's.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.config import CLIENT_CERT_PATH, LaunchError
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import MEMBERD_VERSION

CREDENTIAL_NAMES = (
    "ledger.key",
    "serving.key",
    "serving.crt",
    "issuer.crt",
    "member-session.json",
    "member-session.sig",
    "memberd.json",
)
MEMBERD_CONFIG_KEYS = ("listen_host", "listen_port", "lower_layers", "member_id")
MEMBER_PORT = 8001
KSM_RUN = Path("/sys/kernel/mm/ksm/run")
CPU_ROOT = Path("/sys/devices/system/cpu")


@dataclass
class MemberLaunch:
    session: dict
    session_signature: str
    ledger_key: ed25519.Ed25519PrivateKey
    serving_cert_pem: bytes
    serving_key_pem: bytes
    issuer_cert_pem: bytes
    client_cert_pem: bytes
    listen_host: str
    listen_port: int
    # The member's lower-layer mode as the agent detected it (``member_open``).
    lower_layers: str


def load_member_launch(
    credentials: Path, client_cert: Path = CLIENT_CERT_PATH
) -> MemberLaunch:
    try:
        files = {name: (credentials / name).read_bytes() for name in CREDENTIAL_NAMES}
        client_cert_pem = client_cert.read_bytes()
        session = json.loads(files["member-session.json"])
        config = json.loads(files["memberd.json"])
        ledger_key = serialization.load_pem_private_key(files["ledger.key"], None)
        serving_key = serialization.load_pem_private_key(files["serving.key"], None)
        serving_cert = x509.load_pem_x509_certificate(files["serving.crt"])
        issuer_cert = x509.load_pem_x509_certificate(files["issuer.crt"])
        client = x509.load_pem_x509_certificate(client_cert_pem)
    except (OSError, ValueError, TypeError) as exc:
        raise LaunchError(f"memberd's credentials are unreadable: {exc}") from exc
    signature = files["member-session.sig"].decode("ascii").strip()
    if ss.canonical(session) != files["member-session.json"]:
        raise LaunchError("member-session.json is not canonical")
    try:
        ss.validate_any_member_session(session)
    except ss.SessionError as exc:
        raise LaunchError(f"the member session does not validate: {exc}") from exc
    if not isinstance(config, dict) or set(config) != set(MEMBERD_CONFIG_KEYS):
        raise LaunchError(
            "memberd.json is not {listen_host, listen_port, lower_layers, member_id}"
        )
    keys = session["keys"]
    checks = {
        "member id": config["member_id"] == session["member_id"],
        "port": config["listen_port"] == MEMBER_PORT,
        "lower layers": config["lower_layers"] in ss.LOWER_LAYER_MODES,
        "version": session["memberd_version"] == MEMBERD_VERSION,
        "session signature": ss.verify_member_session_signature(
            session, signature, files["issuer.crt"]
        ),
        "issuer": ss.spki_sha256(issuer_cert) == keys["issuer_spki_sha256"]
        and keys["issuer_cert_pem"].encode("ascii") == files["issuer.crt"],
        "ledger key": isinstance(ledger_key, ed25519.Ed25519PrivateKey)
        and ss.transcript_public_hex(ledger_key) == keys["ledger_ed25519"],
        "serving key": ss.spki_sha256(serving_key.public_key())
        == ss.spki_sha256(serving_cert),
        "serving leaf": ss.spki_sha256(serving_cert)
        == keys["serving_leaf_spki_sha256"],
        "client certificate": ss.spki_sha256(client) == keys["client_spki_sha256"],
    }
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        raise LaunchError("memberd's launch inputs disagree: " + ", ".join(failed))
    try:
        ss.verify_member_leaf(
            files["serving.crt"],
            files["issuer.crt"],
            member_id=session["member_id"],
            claim_request_sha256=session["claim_request_sha256"],
        )
    except ss.SessionError as exc:
        raise LaunchError(f"the serving leaf is not this member's: {exc}") from exc
    return MemberLaunch(
        session=session,
        session_signature=signature,
        ledger_key=ledger_key,
        serving_cert_pem=files["serving.crt"],
        serving_key_pem=files["serving.key"],
        issuer_cert_pem=files["issuer.crt"],
        client_cert_pem=client_cert_pem,
        listen_host=config["listen_host"],
        listen_port=config["listen_port"],
        lower_layers=config["lower_layers"],
    )


def ksm_state(path: Path = KSM_RUN) -> str:
    """``off`` when KSM cannot merge pages (``run`` reads ``0``, or the kernel has no KSM);
    LaunchError otherwise (a shared VM never runs with KSM)."""
    try:
        value = path.read_text("ascii").strip()
    except FileNotFoundError:
        return "off"
    except (OSError, UnicodeDecodeError) as exc:
        raise LaunchError(f"KSM's state is unreadable: {exc}") from exc
    if value != "0":
        raise LaunchError(f"KSM is on ({path} reads {value!r})")
    return "off"


def _cpu_list(text: str) -> str:
    """A ``thread_siblings_list`` as read, in the canonical cpuset form."""
    cpus: set[int] = set()
    for part in text.strip().split(","):
        low, _, high = part.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            raise LaunchError(f"a thread-sibling list reads {text!r}")
        cpus.update(range(int(low), int(high or low) + 1))
    return ss.cpuset_text(cpus)


def cpu_siblings(vcpus: int, cpu_root: Path = CPU_ROOT) -> list[str]:
    """Every vCPU's ``thread_siblings_list``, CPU 0 first. LaunchError when one is unreadable."""
    siblings = []
    for cpu in range(vcpus):
        path = cpu_root / f"cpu{cpu}" / "topology" / "thread_siblings_list"
        try:
            siblings.append(_cpu_list(path.read_text("ascii")))
        except (OSError, UnicodeDecodeError) as exc:
            raise LaunchError(f"{path} is unreadable: {exc}") from exc
    return siblings


def open_data(
    session: Mapping[str, Any],
    isolation: Mapping[str, Any],
    *,
    ksm: str,
    siblings: list[str],
    lower_layers: str,
) -> dict:
    """``member_open``'s data; a member v2's names its runtime (member record v2:
    ``{config_sha256, name}`` of the member session's ``oci_runtime``)."""
    data = {
        "cpu_siblings": list(siblings),
        "isolation": {**json.loads(json.dumps(dict(isolation))), "ksm": ksm},
        "lower_layers": lower_layers,
        "shape": json.loads(json.dumps(session["shape"])),
        "trust_domain": dict(session["trust_domain"]),
    }
    if ss.member_session_version(session) == 2:
        runtime = session["oci_runtime"]
        data["oci_runtime"] = {
            name: runtime[name] for name in ss.MEMBER_OPEN_OCI_RUNTIME_KEYS
        }
    return data

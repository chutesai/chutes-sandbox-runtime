"""Shared wave 3 fixtures: the measured gVisor runtime file, a gVisor member (member session v2 and
its member record v2 ledger), signed v5 sessions of gVisor sandboxes in its slots (built from the
shared v4 sessions of ``sandbox_v4_vectors``), a record v5 writer with the begin probe, and the
relay handover's leaf. Test-only material: every key is derived from a fixed label, so a re-run
yields identical bytes and no private key is committed; every digest is a label's.
"""

from __future__ import annotations

import copy
import hashlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
for _path in (
    HERE,
    REPO / "src" / "chutes-sandbox-common",
    REPO / "src" / "chutes-sandbox",
    REPO / "src" / "chutes-sandbox" / "tools",
):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import generate_sandbox_fixtures as v1  # noqa: E402
import sandbox_v4_vectors as v4  # noqa: E402
from chutes_sandbox_common import sandbox_session as ss  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402


def digest(label: str) -> str:
    return hashlib.sha256(f"w3 fixture/{label}".encode()).hexdigest()


RELEASE = "release-20261116.0"
# The sidecars installed beside runsc (``runsc-fd-parking`` left out).
SIDECARS = (
    "checkpointgofer",
    "gvisor-proc-umounter",
    "gvisor-sentry-prewarmer",
    "gvisor_sentry",
    "runsc-metric-server",
    "runsc-netgofer",
)
PROFILE_SHA256 = digest("workload-seccomp-gvisor.json")
WRAPPER_PATH = ss.GVISOR_EXEC_WRAPPER_PATH
RUNTIME_DOCUMENT = {
    "binaries": {
        "runsc": digest("bin/runsc"),
        **{f"gvisor-bin/{name}": digest(f"bin/{name}") for name in SIDECARS},
    },
    "exec_wrapper": {"path": WRAPPER_PATH, "sha256": digest("bin/runsc-exec")},
    "files_helper": {
        "path": ss.GVISOR_FILES_HELPER_PATH,
        "sha256": digest("bin/busybox"),
    },
    "flags": list(ss.GVISOR_FLAGS),
    "host_pids": {
        "base": ss.GVISOR_HOST_PIDS_BASE,
        "per_process": ss.GVISOR_HOST_PIDS_PER_PROCESS,
    },
    "masks": ss.GVISOR_MASKS,
    "name": ss.GVISOR_RUNTIME,
    "release": RELEASE,
    "runtime_path": ss.GVISOR_RUNSC_PATH,
    "schema": ss.OCI_RUNTIME_SCHEMA_V1,
    "seccomp_oci_sha256": digest("seccomp-oci-gvisor"),
    "seccomp_profile": {
        "path": ss.GVISOR_SECCOMP_PROFILE_PATH,
        "sha256": PROFILE_SHA256,
    },
    "tarball": {"sha256": digest("tarball"), "sha512": "c8" * 64},
}
RUNTIME_FILE = ss.canonical(RUNTIME_DOCUMENT)
# The sysfs masks a gVisor slot mounts as empty read-only tmpfs (every one empty).
MASKS = (
    "/sys/block",
    "/sys/bus/acpi",
    "/sys/bus/pci",
    "/sys/bus/pnp",
    "/sys/bus/virtio",
    "/sys/class/block",
    "/sys/class/rtc",
    "/sys/dev",
    "/sys/devices/pnp0",
    "/sys/firmware",
)
PASSING_PROBE = {
    "inside": {
        "masks_empty": True,
        "proc_masks_absent": True,
        "seccomp": 2,
        "unshare": "refused",
    },
    "sentry": {
        "cgroup": "slot",
        "netns": "slot",
        "no_new_privs": 1,
        "seccomp": 2,
        "uid": "slot",
    },
}


def runtime_file(**changes) -> bytes:
    document = copy.deepcopy(RUNTIME_DOCUMENT)
    document.update(changes)
    return ss.canonical(document)


def probe(**changes) -> dict:
    """``PASSING_PROBE`` with ``part__name=value`` changes."""
    out = copy.deepcopy(PASSING_PROBE)
    for key, value in changes.items():
        part, name = key.split("__", 1)
        out[part][name] = value
    return out


class MemberV2(v4.Member):
    """A member v2: ``v4.Member`` whose session is member session v2 (the runtime block, the
    SHAPES_MEMBER_V2 row) and whose ledger is member record v2 (``member_open``, ``slot_open``
    and ``slot_prepare`` name the runtime). A gVisor member (``runtime="gvisor"``, the default)
    has a direct trust domain; a runc member (``runtime="runc"``) any kind.
    ``mem_total`` replaces the platform's MemTotal before the session is signed."""

    def __init__(
        self,
        label: str,
        tee: str,
        *,
        raw: bytes = RUNTIME_FILE,
        runtime: str = "gvisor",
        kind: str = "direct",
        parts: tuple = (),
        mem_total: int | None = None,
        **kw,
    ):
        super().__init__(label, tee, kind, parts, **kw)
        if mem_total is not None:
            self.session["platform"]["mem_total_bytes"] = mem_total
        self.row = ss.member_shape_row(tee, self.machine, member_version=2)
        self.session["schema"] = ss.MEMBER_SESSION_SCHEMA_V2
        self.session["oci_runtime"] = (
            ss.gvisor_member_block(raw)
            if runtime == ss.GVISOR_RUNTIME
            else ss.runc_member_block()
        )
        # A member v2's egress cap and reserves (SLOT_EGRESS_BYTES_V2).
        self.session["shape"] = ss.member_shape(
            tee,
            self.machine,
            scratch_total_bytes=v4.SCRATCH_TOTAL_V4[tee],
            member_version=2,
        )
        self.signature = ss.sign_member_session(
            self.session, self.boot_key, deterministic=True
        )
        self.digest = ss.session_sha256(self.session)
        first = copy.deepcopy(self.entries[0]["record"]["data"])
        self.entries, self.prev, self.mono = [], ss.ZERO_SHA256, v4.ANCHOR_NS
        first["oci_runtime"] = self.open_runtime()
        first["shape"] = copy.deepcopy(self.session["shape"])
        self.append("member_open", first)

    def open_runtime(self) -> dict:
        runtime = self.session["oci_runtime"]
        return {"config_sha256": runtime["config_sha256"], "name": runtime["name"]}

    def append(self, kind: str, data: dict, *, signer=None, **over) -> dict:
        over.setdefault("schema", ss.MEMBER_RECORD_SCHEMA_V2)
        return super().append(kind, data, signer=signer, **over)

    def open_slot(self, built: dict, **changes) -> dict:
        changes.setdefault("oci_runtime", self.session["oci_runtime"]["name"])
        return super().open_slot(built, **changes)

    def prepare(self, index: int, slot_class: str, cpuset: str, **changes) -> dict:
        changes.setdefault("oci_runtime", self.session["oci_runtime"]["name"])
        data = v4.prepare_data(self, index, slot_class, cpuset, **changes)
        self.append("slot_prepare", data)
        return data


def gvisor_session(
    member: v4.Member,
    slot: int,
    slot_class: str,
    *,
    label: str,
    cpuset: str | None = None,
    raw: bytes = RUNTIME_FILE,
) -> dict:
    """A signed v5 session of a gVisor console sandbox in slot ``slot`` of ``member`` (the
    member's boot key, its next ledger head and live count), as ``v4.td_session`` builds the
    shared v4 one, with the three v5 keys and the gVisor posture."""
    if cpuset is not None:
        offset = min(ss.cpuset_cpus(member.row["app_cpus"])) - 1
        cpuset = ss.cpuset_text(cpu + offset for cpu in ss.cpuset_cpus(cpuset))
    built = v4.td_session(
        "console",
        member.tee,
        label=label,
        member=member,
        slot=slot,
        slot_class=slot_class,
        cpuset=cpuset,
    )
    session = copy.deepcopy(built["session"])
    pids_max = ss.RUNTIME_POLICIES_V3[slot_class]["app"]["pids_max"]
    session["schema"] = ss.SESSION_SCHEMA_V5
    session["sandbox_variant"] = ss.STANDARD_VARIANT
    session["openshell"] = None
    session["oci_runtime"] = ss.gvisor_session_block(
        raw, pids_max=pids_max, masks=MASKS
    )
    # A gVisor sandbox runs on a member v2: its control reserve is member v2's.
    session["resources"] = ss.slot_resources(
        member.tee,
        member.machine,
        slot_class,
        cpuset=session["resources"]["cpu"]["cpuset"],
        scratch_total_bytes=session["resources"]["storage"]["scratch_total_bytes"],
        member_version=2,
    )
    session["posture"]["version"] = ss.GVISOR_POSTURE_VERSION
    session["posture"]["seccomp_sha256"] = PROFILE_SHA256
    return sign({**built, "session": session})


def runc_session(
    member: v4.Member,
    slot: int,
    slot_class: str,
    *,
    label: str,
    role: str = "console",
    cpuset: str | None = None,
) -> dict:
    """A signed v4 session of a runc sandbox in slot ``slot`` of a runc member v2:
    ``v4.td_session``'s, with member v2's control reserve (``slot_resources(...,
    member_version=2)``)."""
    if cpuset is not None:
        offset = min(ss.cpuset_cpus(member.row["app_cpus"])) - 1
        cpuset = ss.cpuset_text(cpu + offset for cpu in ss.cpuset_cpus(cpuset))
    built = v4.td_session(
        role,
        member.tee,
        label=label,
        member=member,
        slot=slot,
        slot_class=slot_class,
        cpuset=cpuset,
    )
    session = copy.deepcopy(built["session"])
    session["resources"] = ss.slot_resources(
        member.tee,
        member.machine,
        slot_class,
        cpuset=session["resources"]["cpu"]["cpuset"],
        scratch_total_bytes=session["resources"]["storage"]["scratch_total_bytes"],
        member_version=2,
    )
    return sign({**built, "session": session})


def sign(built: dict) -> dict:
    built["signature"] = ss.sign_session(
        built["session"], built["boot_key"], deterministic=True
    )
    return built


def resigned(built: dict, session: dict) -> dict:
    return sign({**built, "session": session})


class TranscriptW3(v4.TranscriptV4):
    """``TranscriptV4`` writing record v5 for a gVisor chain: the ``begin`` outcome carries the
    begin probe (``runtime_probe``)."""

    def add(self, op, stage, data, **over):
        over.setdefault("schema", ss.RECORD_SCHEMA_V5)
        return super().add(op, stage, data, **over)

    def begin(
        self,
        caller="service",
        *,
        phase="agent",
        status="completed",
        runtime_probe=PASSING_PROBE,
        with_probe=True,
    ):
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
                # v1's closed begin error codes hold; the probe names the cause.
                "error_code": "sandbox_not_running",
            }
        else:
            self.unknown += 1
            data = {"status": "outcome_unknown"}
        if with_probe and status != "outcome_unknown":
            data["runtime_probe"] = copy.deepcopy(runtime_probe)
        return self.add("begin", "outcome", data, request_id=rid, caller_kind=caller)


def chain(built: dict, ledger_open: dict) -> TranscriptW3:
    return TranscriptW3(
        built["session"], built["transcript_key"], ledger_open=ledger_open
    )


def gvisor_member_with_sandboxes(tee: str = "tdx", label: str = "w3/member") -> tuple:
    """A gVisor member with a released predecessor (slot 0, small), the sandbox K (slot 0
    reused, medium), a co-tenant B during K (slot 1, small) and a prepared slot taken by a
    later sandbox C (slot 2, small), K's chain run and closed with its cotenancy head, and the
    ledger sealed. Returns ``(member, k, t, others)``."""
    m = MemberV2(label, tee)
    a = gvisor_session(m, 0, "small", label=f"{label}/a", cpuset="1")
    m.open_slot(a)
    m.close_slot(a)
    k = gvisor_session(m, 0, "medium", label=f"{label}/k", cpuset="2")
    ledger_open = m.open_slot(k)
    b = gvisor_session(m, 1, "small", label=f"{label}/b", cpuset="1")
    m.open_slot(b)
    t = chain(k, ledger_open)
    v4.run_and_close(t, m.head())
    offset = min(ss.cpuset_cpus(m.row["app_cpus"])) - 1
    m.prepare(2, "small", ss.cpuset_text({1 + offset}))
    c = gvisor_session(m, 2, "small", label=f"{label}/c", cpuset="1")
    m.open_slot(c)
    m.close_slot(k)
    m.close_slot(b)
    m.close_slot(c)
    m.close()
    return m, k, t, {"a": a, "b": b, "c": c}


def runc_member_with_sandboxes(
    tee: str = "tdx",
    label: str = "w3/runc-member",
    *,
    kind: str = "direct",
    role: str = "console",
) -> tuple:
    """A runc member v2 with the same story as ``gvisor_member_with_sandboxes``: a released
    predecessor (slot 0, small), the sandbox K (slot 0 reused, medium), a co-tenant B during K
    (slot 1, small) and a prepared slot taken by a later sandbox C (slot 2, small), K's v4 chain
    run and closed with its cotenancy head, and the ledger sealed; every sandbox of ``role`` on a
    trust domain of ``kind``. Returns ``(member, k, t, others)``."""
    m = MemberV2(label, tee, runtime=ss.RUNC_RUNTIME, kind=kind)

    def session(slot, slot_class, name, cpuset):
        return runc_session(
            m, slot, slot_class, label=f"{label}/{name}", role=role, cpuset=cpuset
        )

    a = session(0, "small", "a", "1")
    m.open_slot(a)
    m.close_slot(a)
    k = session(0, "medium", "k", "2")
    ledger_open = m.open_slot(k)
    b = session(1, "small", "b", "1")
    m.open_slot(b)
    t = v4.chain(k, ledger_open)
    v4.run_and_close(t, m.head())
    offset = min(ss.cpuset_cpus(m.row["app_cpus"])) - 1
    m.prepare(2, "small", ss.cpuset_text({1 + offset}))
    c = session(2, "small", "c", "1")
    m.open_slot(c)
    m.close_slot(k)
    m.close_slot(b)
    m.close_slot(c)
    m.close()
    return m, k, t, {"a": a, "b": b, "c": c}


def entries(t) -> list:
    return copy.deepcopy(t.entries)


def check(built: dict, records: list) -> dict:
    return ss.check_bundle_v5(built["session"], built["signature"], records)


# --- the relay root and leaf (shared wave 3.1) ---------------------------------------------------

RELAY_NAME = ss.RELAY_ROOT_NAME
RELAY_NOW = v1.ISSUED_AT + timedelta(minutes=1)
_NO_NAME_CONSTRAINT = object()


def relay_issuer(label: str = "w3/runner"):
    """A runner TD's boot key and certificate (as ``v1.boot_certificate`` makes it: not a CA)."""
    key = v1.ec_key(f"{label}/boot")
    return key, v1.boot_certificate(key, f"{label}/boot")


def _sign(builder, key):
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return builder.sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    return builder.sign(key, hashes.SHA256())


def relay_root(
    session: dict,
    *,
    label: str = "w3/relay-root",
    key=None,
    ca: bool = True,
    path_length: int | None = 0,
    permitted=(RELAY_NAME,),
    excluded=None,
    name_constraint_critical: bool = True,
    basic_constraints_critical: bool = True,
    cert_sign_only: bool = True,
    subject_key_identifier=True,
    not_before=None,
    not_after=None,
    extra=(),
    signer=None,
    issuer=None,
    common_name: str = "chutes sandbox relay root",
):
    """The relay root the runner TD's agent makes (shared wave 3.1): a P-256 key and a self-signed
    CA certificate, path length 0, keyCertSign only, name-constrained to the relay name, its key's
    subjectKeyIdentifier, valid from the runner session's issued_at (whole seconds) to its
    lifetime's end. The keywords make the negatives (``issuer``: a CA certificate under that
    issuer, its subject ``common_name``). Returns ``(key, certificate)``."""
    key = key or v1.ec_key(f"{label}/key")
    issued = datetime.strptime(session["issued_at"], ss._WALL_FORMAT).replace(
        tzinfo=timezone.utc, microsecond=0
    )
    end = issued + timedelta(seconds=session["lifetime_max_seconds"])
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name if issuer is None else issuer.subject)
        .public_key(key.public_key())
        .serial_number(0x524F4F54)
        .not_valid_before(not_before or issued)
        .not_valid_after(not_after or end)
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_length if ca else None),
            critical=basic_constraints_critical,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=not cert_sign_only,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if permitted is not _NO_NAME_CONSTRAINT:
        builder = builder.add_extension(
            x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(item) for item in permitted],
                excluded_subtrees=excluded,
            ),
            critical=name_constraint_critical,
        )
    if subject_key_identifier is True:
        subject_key_identifier = x509.SubjectKeyIdentifier.from_public_key(
            key.public_key()
        )
    if subject_key_identifier:
        builder = builder.add_extension(subject_key_identifier, critical=False)
    for extension, critical in extra:
        builder = builder.add_extension(extension, critical=critical)
    return key, _sign(builder, signer or key)


def with_relay_root(session: dict, root) -> dict:
    """``session`` naming ``root`` in its keys (``relay_root_cert_pem``, ``relay_root_spki_sha256``)."""
    out = copy.deepcopy(session)
    out["keys"]["relay_root_cert_pem"] = v1.pem(root)
    out["keys"]["relay_root_spki_sha256"] = ss.spki_sha256(root)
    return out


def variant_runner(
    tee: str = "tdx", *, label: str = "w3/runner", run_id: str = v4.RUN_ID
) -> dict:
    """A variant run's runner TD: its signed v5 runner session (v4's runner session with
    ``sandbox_variant``, ``openshell`` and ``oci_runtime`` null, and the relay root it names),
    the relay root's key and certificate."""
    built = v4.runner_session_v4(tee, label=label, run_id=run_id)
    session = copy.deepcopy(built["session"])
    session.update(
        schema=ss.SESSION_SCHEMA_V5,
        sandbox_variant=ss.OPENSHELL_VARIANT,
        openshell=None,
        oci_runtime=None,
    )
    root_key, root = relay_root(session, label=f"{label}/relay-root")
    session = with_relay_root(session, root)
    return {
        **built,
        "session": session,
        "signature": ss.sign_session(session, built["boot_key"], deterministic=True),
        "relay_root_key": root_key,
        "relay_root": root,
    }


def relay_leaf(
    issuer_key,
    issuer_cert,
    *,
    label: str = "w3/relay",
    names: tuple = (RELAY_NAME,),
    ca: bool = False,
    usage: tuple = (ExtendedKeyUsageOID.SERVER_AUTH,),
    not_after=None,
    not_before=None,
    extra_oid: str | None = None,
    signer=None,
    key=None,
    authority_key_identifier=True,
) -> x509.Certificate:
    """The relay leaf the relay root signs (shared wave 3.1; ``issuer_key``/``issuer_cert`` another
    issuer for the negatives): a P-256 key (``key`` another), ``serverAuth``, not a CA, the relay
    name as its only DNS name, the issuer's authorityKeyIdentifier, valid over the issuer's
    validity (``not_before``/``not_after`` others)."""
    key = key or v1.ec_key(f"{label}/leaf")
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(0x52454C)
        .not_valid_before(not_before or issuer_cert.not_valid_before_utc)
        .not_valid_after(not_after or issuer_cert.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage(list(usage)), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in names]),
            critical=False,
        )
    )
    if authority_key_identifier is True:
        authority_key_identifier = x509.AuthorityKeyIdentifier.from_issuer_public_key(
            issuer_cert.public_key()
        )
    if authority_key_identifier:
        builder = builder.add_extension(authority_key_identifier, critical=False)
    if extra_oid is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier(extra_oid), b"{}"),
            critical=False,
        )
    return _sign(builder, signer or issuer_key)


def chain_pem(*certificates) -> str:
    return "".join(v1.pem(certificate) for certificate in certificates)

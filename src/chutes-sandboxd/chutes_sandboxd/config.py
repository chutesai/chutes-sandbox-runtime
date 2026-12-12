"""sandboxd's launch inputs: the ``LoadCredential=`` files and the measured configuration, all
cross-checked, and the start self-check.

sandboxd refuses to run (its start fails, so the agent's start fails ``session_failed``) if it
can open the boot key ``/etc/attestation-service/certs/server.key`` or use configfs-tsm
``/sys/kernel/config/tsm`` (its ``report`` entry, or any listed entry): the unit's
``InaccessiblePaths=`` masks the certificate directory and the whole of ``/sys/kernel/config``
with an empty mode-000 directory (the masked paths still exist; ``tsm`` is then absent).

The same unit line hides the TEE guest devices (``ss.ISOLATION_DEVICE_PATHS``), the TDX RTMR
sysfs directory, the SEV-SNP guest device's sysfs directory and each TPM's sysfs device directory
(``DEVICE_SYSFS_PATHS``), each ``-``-prefixed so one unit serves both TEEs. sandboxd also refuses
to run if it can open one of those nodes or list one of those directories. The self-check
returns what it found, ``{boot_key, configfs, devices, tdx_measurements}`` with every value
``absent`` or ``hidden``, which sandboxd signs into the v3 ``open`` record. A TPM's ``devices``
entry covers the node and its sysfs directory together (unmasked, an SEV-SNP workload reads the
vTPM's PCRs from ``/sys/class/tpm/tpm0``): ``absent`` when neither exists, ``hidden`` when
each one present is hidden, so the record's shape is unchanged. That meaning is the image's: an
image built before the sysfs mask signed the same ``hidden`` with the sysfs directory readable, so a
verifier takes it from the pinned release (the measurement), never from the record alone. The
SEV-SNP guest device's entry covers its node and its misc-class sysfs directory
(``/sys/class/misc/sev-guest``) the same way (unmasked, an SEV-SNP workload can list that
directory's ``dev`` and ``power``); an image built before that mask signed ``hidden`` with that
directory listable. A TPM
other than tpm0 and tpmrm0 (``other_tpms``: a second one) is neither masked nor nameable in the
record, so it refuses the start. These masks are defence in
depth: sandboxd runs as root, so they do not bound sandboxd itself. The workload's barrier is
the container's device policy (``chutes_sandbox.container``); the workload containers' ``/sys``
comes from sandboxd's mount namespace (sandboxd runs ``podman start``), so the sysfs masks reach
the workload too.

The session must be ``chutes.sandbox-session.v4`` (``validate_session_v4``, every role),
or for the OpenShell variant ``chutes.sandbox-session.v5``
(``validate_session_v5``; never in a prepared slot, whose sessions are shared): a v1, v2 or v3
session is refused. The variant's ``release.key`` is its key-release key, loaded and checked as a
runner's. A v5 session with role ``runner`` is a variant run's runner (``openshell: null``): it is
validated as v5 and is a runner TD in every other respect. A runner TD (role ``runner``):
only once the session validates is ``release.key`` (R, loaded by the runner's
drop-in) read and its public half checked against the session's ``keys.key_release_x25519``. Any
other role with a ``release.key`` credential is refused (no sandbox role holds R). A variant run's
runner also takes ``relay.json`` (its relay handover;
``load_relay``), which no other session may carry.

``sandboxd.json`` is closed: ``{sandbox_id, listen_host, listen_port, storage_mode}`` for an
isolated session, and for a shared slot's (``boundary.mode: "shared_vm"``) also ``ledger_open``,
the ``{seq, sha256}`` link memberd returned for the slot's ``slot_open`` (its seq the one after
the session's ``ledger_head_at_start``), and ``image_store``, the member image store's view. Those
two keys are accepted on a shared session only, and required there; the port must be the slot's
(``8100 + index``) and the storage mode scratch. sandboxd signs ``ledger_open`` into its ``open``
record as the boundary's ``ledger_head``, and never reads memberd's head for it.

A gVisor slot (``ss.is_gvisor_session``: a v5 session with the standard
variant and an ``oci_runtime`` block, a shared slot of a direct trust domain): the launch loads the
image's measured runtime file (``chutes_sandboxd.oci_runtime.load_runtime``) and refuses one whose
sha256 is not the session's ``oci_runtime.config_sha256`` (``Launch.oci_runtime``; its podman then
runs runsc). Unlike the OpenShell variant it runs cold and in a prepared slot, and holds no
key-release key.

A prepared slot: ``chutes-sandboxd-warm@<slot token>`` takes the same
seven files from the agent's one handoff (``chutes_sandboxd.handoff``) instead of
``LoadCredential=``, and ``load_warm_launch`` checks them as ``load_launch`` checks a shared
slot's, plus the slot: the session's index and port are the token's, the storage is scratch, and
sandboxd.json also names the token as its ``object_key``, the one key a prepared slot's adds. A
cold launch's sandboxd.json names no ``object_key`` (its unit's instance is its sandbox id).
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.oci_runtime import (
    RUNTIME_FILE,
    GvisorRuntime,
    RuntimeRefused,
    load_runtime,
)
from chutes_sandboxd.podman import member_store_view
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from .objects import parse_slot_token

BOOT_KEY_PATH = Path("/etc/attestation-service/certs/server.key")
TSM_PATH = Path("/sys/kernel/config/tsm")
CLIENT_CERT_PATH = Path("/etc/chutes-sandbox/sandbox-api-client.crt")
CREDENTIAL_NAMES = (
    "transcript.key",
    "serving.key",
    "serving.crt",
    "issuer.crt",
    "session.json",
    "session.sig",
    "sandboxd.json",
)
LAUNCH_CONFIG_KEYS = ("listen_host", "listen_port", "sandbox_id", "storage_mode")
SHARED_LAUNCH_CONFIG_KEYS = LAUNCH_CONFIG_KEYS + ("image_store", "ledger_open")
RELEASE_CREDENTIAL = "release.key"
# A variant run's runner's relay handover:
# canonical ``{address, chain_pem, key_pem}``, loaded by the runner's drop-in beside R.
RELAY_CREDENTIAL = "relay.json"
# The TDX RTMR sysfs directory; its measurements/rtmr* files extend the RTMRs.
TDX_MEASUREMENTS_PATH = "/sys/class/misc/tdx_guest"
# Each TPM device node's sysfs class entry (a symlink to its device directory), whose
# pcr-<bank>/<index> files read the TPM's PCRs. The self-check judges each with its node.
TPM_SYSFS_PATHS = {
    "/dev/tpm0": "/sys/class/tpm/tpm0",
    "/dev/tpmrm0": "/sys/class/tpmrm/tpmrm0",
}
# The SEV-SNP guest device's misc-class sysfs entry (a symlink to its device directory, which
# lists dev, power, subsystem and uevent), the twin of TDX's /sys/class/misc/tdx_guest. The
# units hide it and the self-check judges it with /dev/sev-guest.
SEV_GUEST_SYSFS_PATH = "/sys/class/misc/sev-guest"
# Every device node whose ``devices`` entry also covers a sysfs directory: (directory, the entry
# that shows it, what it is).
DEVICE_SYSFS_PATHS = {
    **{
        node: (directory, "dev", "the TPM's sysfs interface")
        for node, directory in TPM_SYSFS_PATHS.items()
    },
    "/dev/sev-guest": (
        SEV_GUEST_SYSFS_PATH,
        "dev",
        "the SEV-SNP guest device's sysfs interface",
    ),
}
# Where every TPM the kernel registers shows: its nodes in /dev and its entries in the two sysfs
# classes. The units mask, and the open record names, tpm0 and tpmrm0 only, so any other TPM there
# (a second one: tpm1, tpmrm1) refuses the start.
TPM_DEVICE_DIRECTORY = "/dev"
TPM_NODE_NAME = re.compile(r"tpm(?:rm)?[0-9]+")
TPM_CLASS_DIRECTORIES = ("/sys/class/tpm", "/sys/class/tpmrm")
# An open of a masked node fails with one of these: EACCES or EPERM for a node the caller may
# not open (mode 000, a nodev mount), ENXIO or ENODEV for a node with no device behind it, such
# as the AF_UNIX socket node systemd mounts where it could not create its 0:0 character node.
HIDDEN_OPEN_ERRNOS = frozenset({errno.EACCES, errno.EPERM, errno.ENXIO, errno.ENODEV})


class LaunchError(RuntimeError):
    pass


@dataclass
class Launch:
    sandbox_id: str
    session: dict
    session_signature: str
    transcript_key: ed25519.Ed25519PrivateKey
    serving_cert_pem: bytes
    serving_key_pem: bytes
    issuer_cert_pem: bytes
    client_cert_pem: bytes
    listen_host: str
    listen_port: int
    storage_mode: str
    # R, for a runner TD only (role runner); None for every sandbox role.
    release_key: x25519.X25519PrivateKey | None = None
    # A variant run's runner's relay handover ``{address, chain_pem, key_pem}``, checked
    # (``load_relay``); None for every other session.
    relay: dict | None = None
    # A shared slot's: its slot_open link (the open record's ledger head) and the member image
    # store's view its podman attaches; None for an isolated sandbox.
    ledger_open: dict | None = None
    image_store: Path | None = None
    # The unit's object key (the sandbox id, or a prepared slot's token).
    object_key: str | None = None
    # A gVisor slot's measured runtime (the session's oci_runtime.config_sha256); None for runc.
    oci_runtime: GvisorRuntime | None = None


def _interface_visible(path: Path, entry: str) -> bool:
    """A kernel interface directory is visible when ``entry`` exists in it or it lists anything.
    A masked directory lists nothing (root) or refuses the listing (EACCES); an absent one is not
    visible either."""
    if os.path.lexists(path / entry):
        return True
    try:
        return bool(os.listdir(path))
    except FileNotFoundError:
        return False
    except NotADirectoryError:
        return True
    except PermissionError:
        return False


def tsm_visible(tsm: Path = TSM_PATH) -> bool:
    """Whether configfs-tsm's interface is usable from here.

    ``InaccessiblePaths=`` does not remove the path: systemd mounts an empty, mode-000 directory
    over it, so the path still exists. The interface counts as visible only when its ``report``
    entry exists or the directory lists anything; a masked directory lists nothing (root) or
    refuses the listing (EACCES), and an absent one is not visible either.
    """
    return _interface_visible(tsm, "report")


def device_state(path: Path) -> str:
    """``absent`` or ``hidden`` for one TEE device node; ``LaunchError`` when it is usable.

    absent: ``lstat`` raises ``FileNotFoundError``. hidden: a character device 0:0 (systemd's
    inaccessible node), or an open that fails with one of ``HIDDEN_OPEN_ERRNOS``. Anything else
    is visible, and an open that succeeds is closed at once.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise LaunchError(
            f"sandboxd cannot tell whether {path} is hidden ({exc.strerror}): "
            "InaccessiblePaths is not in force"
        ) from exc
    if stat.S_ISCHR(info.st_mode) and info.st_rdev == os.makedev(0, 0):
        return "hidden"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno in HIDDEN_OPEN_ERRNOS:
            return "hidden"
        raise LaunchError(
            f"sandboxd can reach {path} ({exc.strerror}): InaccessiblePaths is not in force"
        ) from exc
    os.close(fd)
    raise LaunchError(f"sandboxd can open {path}: InaccessiblePaths is not in force")


def sysfs_directory_state(path: Path, entry: str, what: str) -> str:
    """``absent`` or ``hidden`` for a sysfs directory (or the class symlink to it), by
    ``tsm_visible``'s rule (its ``entry``); ``LaunchError`` naming ``what`` when it is visible.
    """
    try:
        os.lstat(path)
        visible = _interface_visible(path, entry)
    except FileNotFoundError:  # from lstat: the listing's own is caught inside
        return "absent"
    except OSError as exc:
        raise LaunchError(
            f"sandboxd cannot tell whether {path} is hidden ({exc.strerror}): "
            "InaccessiblePaths is not in force"
        ) from exc
    if visible:
        raise LaunchError(
            f"sandboxd can see {what} ({path}): InaccessiblePaths is not in force"
        )
    return "hidden"


def tdx_measurements_state(path: Path = Path(TDX_MEASUREMENTS_PATH)) -> str:
    """``absent`` or ``hidden`` for the TDX RTMR sysfs directory (its ``measurements`` entry);
    ``LaunchError`` when it is visible."""
    return sysfs_directory_state(path, "measurements", "the TDX measurement registers")


def device_with_sysfs_state(
    node: Path, sysfs: Path, entry: str = "dev", what: str = "the TPM's sysfs interface"
) -> str:
    """A ``devices`` entry that covers a node (``device_state``) and its sysfs class entry (by
    ``tsm_visible``'s rule, its ``entry``) together: a TPM's, and the SEV-SNP guest device's.
    ``absent`` when neither exists, ``hidden`` when each one present is hidden; ``LaunchError``
    naming ``what`` when either is usable.
    """
    states = {device_state(node), sysfs_directory_state(sysfs, entry, what)}
    return "absent" if states == {"absent"} else "hidden"


def tpm_device_state(node: Path, sysfs: Path) -> str:
    """A TPM's ``devices`` entry: its node and its sysfs class entry together
    (``device_with_sysfs_state``)."""
    return device_with_sysfs_state(node, sysfs, "dev", "the TPM's sysfs interface")


def sev_guest_device_state(node: Path, sysfs: Path) -> str:
    """The SEV-SNP guest device's ``devices`` entry: ``/dev/sev-guest`` and
    ``/sys/class/misc/sev-guest`` together (``device_with_sysfs_state``)."""
    return device_with_sysfs_state(
        node, sysfs, "dev", "the SEV-SNP guest device's sysfs interface"
    )


def _under(root: Path, path: str) -> Path:
    return root / path.lstrip("/")


def other_tpms(root: Path = Path("/")) -> list[str]:
    """Every TPM node in ``/dev`` and every entry of the TPM sysfs classes that is not one of
    ``TPM_SYSFS_PATHS``' (the absolute paths, sorted). A directory that is absent or refuses its
    listing (a masked one, seen by a non-root caller) shows none; any other failure to list
    raises ``LaunchError``."""
    known = set(TPM_SYSFS_PATHS) | set(TPM_SYSFS_PATHS.values())
    found = []
    for directory in (TPM_DEVICE_DIRECTORY, *TPM_CLASS_DIRECTORIES):
        try:
            names = os.listdir(_under(root, directory))
        except (FileNotFoundError, PermissionError):
            continue
        except OSError as exc:
            raise LaunchError(
                f"sandboxd cannot tell which TPMs {directory} lists ({exc.strerror})"
            ) from exc
        for name in names:
            if directory == TPM_DEVICE_DIRECTORY and not TPM_NODE_NAME.fullmatch(name):
                continue
            if f"{directory}/{name}" not in known:
                found.append(f"{directory}/{name}")
    return sorted(found)


def self_check(
    boot_key: Path = BOOT_KEY_PATH, tsm: Path = TSM_PATH, *, root: Path = Path("/")
) -> dict:
    """Refuse to run when the boot key is readable, configfs-tsm is usable, a TEE device node can
    be opened, a TPM's or the SEV-SNP guest device's sysfs interface is visible, a TPM other than
    tpm0 and tpmrm0 exists (``other_tpms``: the units do not mask it and the record cannot name
    it) or the TDX measurement registers are visible. Otherwise return the isolation dict for the
    ``open``
    record. ``root`` re-roots the device nodes and the sysfs directories; the dict's keys are
    always the absolute paths of ``ss.ISOLATION_DEVICE_PATHS``."""
    try:
        with open(boot_key, "rb"):
            pass
    except OSError:
        pass
    else:
        raise LaunchError(
            "sandboxd can read the boot key: InaccessiblePaths is not in force"
        )
    if tsm_visible(tsm):
        raise LaunchError(
            "sandboxd can see configfs-tsm: InaccessiblePaths is not in force"
        )
    others = other_tpms(root)
    if others:
        raise LaunchError(
            f"sandboxd sees a TPM the units do not hide ({', '.join(others)}): "
            "the open record names tpm0 and tpmrm0 only"
        )
    devices = {
        path: (
            device_with_sysfs_state(
                _under(root, path),
                _under(root, DEVICE_SYSFS_PATHS[path][0]),
                DEVICE_SYSFS_PATHS[path][1],
                DEVICE_SYSFS_PATHS[path][2],
            )
            if path in DEVICE_SYSFS_PATHS
            else device_state(_under(root, path))
        )
        for path in ss.ISOLATION_DEVICE_PATHS
    }
    return {
        "boot_key": "hidden",
        "configfs": "hidden",
        "devices": devices,
        "tdx_measurements": tdx_measurements_state(_under(root, TDX_MEASUREMENTS_PATH)),
    }


def load_launch(
    sandbox_id: str,
    credentials: Path,
    client_cert: Path = CLIENT_CERT_PATH,
    *,
    image_store_view: Path | None = None,
    runtime_file: Path = RUNTIME_FILE,
) -> Launch:
    """A cold start's launch (``chutes-sandboxd@<sandbox id>``): the credentials systemd staged
    in ``credentials`` (``$CREDENTIALS_DIRECTORY``), cross-checked (the module docstring).
    ``image_store_view``: the member image store's view a shared slot must name
    (``member_store_view()`` unless given)."""
    try:
        files = {name: (credentials / name).read_bytes() for name in CREDENTIAL_NAMES}
        client_cert_pem = client_cert.read_bytes()
    except OSError as exc:
        raise LaunchError(f"the launch credentials are unreadable: {exc}") from exc
    return _launch(
        sandbox_id,
        files,
        client_cert_pem,
        release_path=credentials / RELEASE_CREDENTIAL,
        image_store_view=image_store_view,
        runtime_file=runtime_file,
    )


def load_warm_launch(
    token: str,
    files: Mapping[str, bytes],
    client_cert: Path = CLIENT_CERT_PATH,
    *,
    image_store_view: Path | None = None,
    runtime_file: Path = RUNTIME_FILE,
) -> Launch:
    """A prepared slot's launch (``chutes-sandboxd-warm@<slot token>``): the seven files
    of the one bundle the agent handed off (``chutes_sandboxd.handoff``), checked as a cold
    shared slot's are (``ledger_open`` and ``image_store``, ``image_store_view`` as for
    ``load_launch``) and also against the slot. The session must be a shared slot's (v4,
    ``boundary.mode`` ``shared_vm``) in this token's slot: its index, its port (``8100 + i``,
    sandboxd.json's ``listen_port``) and scratch storage; sandboxd.json names the token as its
    ``object_key`` and the session's sandbox id. A warm slot never holds R (no runner shares a
    VM)."""
    parsed = parse_slot_token(token)
    if parsed is None:
        raise LaunchError(f"{token!r} is not a slot token")
    if set(files) != set(CREDENTIAL_NAMES):
        raise LaunchError(f"a handoff carries exactly {CREDENTIAL_NAMES}")
    try:
        client_cert_pem = client_cert.read_bytes()
    except OSError as exc:
        raise LaunchError(f"the client certificate is unreadable: {exc}") from exc
    return _launch(
        token,
        dict(files),
        client_cert_pem,
        release_path=None,
        slot=parsed[0],
        image_store_view=image_store_view,
        runtime_file=runtime_file,
    )


def _warm_checks(
    token: str, index: int, session: Mapping[str, Any], config: Mapping[str, Any]
) -> dict:
    """A prepared slot's own checks: the token names this session's slot."""
    boundary = session.get("boundary") or {}
    slot = boundary.get("slot") or {}
    return {
        "object key": config.get("object_key") == token,
        "boundary": boundary.get("mode") == "shared_vm",
        "slot index": slot.get("index") == index,
        "slot port": config.get("listen_port")
        == slot.get("port")
        == ss.slot_port(index),
        "slot storage": config.get("storage_mode") == "scratch",
    }


def _launch(
    key: str,
    files: Mapping[str, bytes],
    client_cert_pem: bytes,
    *,
    release_path: Path | None,
    slot: int | None = None,
    image_store_view: Path | None = None,
    runtime_file: Path = RUNTIME_FILE,
) -> Launch:
    """Check one launch's files: ``key`` is the unit's instance (a cold start's sandbox id, or
    a prepared slot's token with its index ``slot``); ``release_path`` the cold unit's R
    credential, which a warm launch never has."""
    warm = slot is not None
    try:
        session = json.loads(files["session.json"])
        config = json.loads(files["sandboxd.json"])
        if not isinstance(session, dict) or not isinstance(config, dict):
            raise ValueError("session.json and sandboxd.json are JSON objects")
        transcript_key = serialization.load_pem_private_key(
            files["transcript.key"], None
        )
        serving_key = serialization.load_pem_private_key(files["serving.key"], None)
        serving_cert = x509.load_pem_x509_certificate(files["serving.crt"])
        issuer_cert = x509.load_pem_x509_certificate(files["issuer.crt"])
        client = x509.load_pem_x509_certificate(client_cert_pem)
        signature = files["session.sig"].decode("ascii").strip()
    except (ValueError, TypeError) as exc:
        raise LaunchError(f"the launch credentials are unreadable: {exc}") from exc
    if ss.canonical(session) != files["session.json"]:
        raise LaunchError("session.json is not canonical")
    variant = ss.is_openshell_session(session)
    # v5: the variant's sandbox, or a variant run's runner (``ss.runner_session`` below).
    v5 = isinstance(session, dict) and session.get("schema") == ss.SESSION_SCHEMA_V5
    try:
        if v5:
            ss.validate_session_v5(session)
        else:
            ss.validate_session_v4(session)
    except ss.SessionError as exc:
        version = "v5" if v5 else "v4"
        raise LaunchError(f"the session does not meet SL-09 {version}: {exc}") from exc
    if variant and warm:
        raise LaunchError("the OpenShell variant never runs in a prepared slot")
    sandbox_id = session["sandbox_id"] if warm else key
    runner = ss.runner_session(session)
    release_key = None
    if (runner or variant) and not warm:
        try:
            release_key = serialization.load_pem_private_key(
                release_path.read_bytes(), None
            )
        except (OSError, ValueError, TypeError) as exc:
            raise LaunchError(f"release.key is unreadable: {exc}") from exc
    elif runner:
        raise LaunchError("a runner TD never runs in a prepared slot")
    elif release_path is not None and os.path.lexists(release_path):
        raise LaunchError("a sandbox role holds no key-release key")
    relay = None
    relay_path = (
        None if release_path is None else release_path.parent / RELAY_CREDENTIAL
    )
    if runner and v5:
        # A variant run's runner (always cold): its relay handover, checked before it serves.
        relay = load_relay(relay_path, session)
    elif relay_path is not None and os.path.lexists(relay_path):
        raise LaunchError("only a variant run's runner holds a relay handover")
    shared = session["boundary"]["mode"] == "shared_vm"
    oci_runtime = None
    if ss.is_gvisor_session(session):
        try:
            oci_runtime = load_runtime(
                runtime_file,
                expect_sha256=session["oci_runtime"]["config_sha256"],
            )
        except RuntimeRefused as exc:
            raise LaunchError(
                f"the session's gVisor runtime is refused: {exc}"
            ) from exc
    ledger_open, image_store = _launch_boundary(
        session, config, shared, image_store_view or member_store_view(), warm=warm
    )
    keys = session["keys"]
    checks = {
        "sandbox id": session["sandbox_id"] == sandbox_id == config.get("sandbox_id"),
        "session signature": ss.verify_session_signature(
            session, signature, files["issuer.crt"]
        ),
        "issuer": ss.spki_sha256(issuer_cert) == keys["issuer_spki_sha256"],
        "transcript key": isinstance(transcript_key, ed25519.Ed25519PrivateKey)
        and ss.transcript_public_hex(transcript_key) == keys["transcript_ed25519"],
        "serving key": ss.spki_sha256(serving_key.public_key())
        == ss.spki_sha256(serving_cert),
        "serving leaf": ss.spki_sha256(serving_cert)
        == keys["serving_leaf_spki_sha256"],
        "client certificate": ss.spki_sha256(client) == keys["client_spki_sha256"],
        "storage mode": config.get("storage_mode")
        == session["runtime"]["storage_mode"],
    }
    if shared and not warm:  # a prepared slot's port is also its token's (_warm_checks)
        checks["slot port"] = (
            config["listen_port"] == session["boundary"]["slot"]["port"]
        )
    if runner or variant:
        checks["key-release key"] = (
            isinstance(release_key, x25519.X25519PrivateKey)
            and ss.x25519_public_hex(release_key) == keys["key_release_x25519"]
        )
    if warm:
        checks.update(_warm_checks(key, slot, session, config))
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        raise LaunchError("launch inputs disagree: " + ", ".join(failed))
    try:
        ss.verify_serving_leaf(
            files["serving.crt"],
            files["issuer.crt"],
            sandbox_id=sandbox_id,
            start_request_sha256=session["start_request_sha256"],
        )
    except ss.SessionError as exc:
        raise LaunchError(f"the serving leaf is not this sandbox's: {exc}") from exc
    return Launch(
        sandbox_id=sandbox_id,
        session=session,
        session_signature=signature,
        transcript_key=transcript_key,
        serving_cert_pem=files["serving.crt"],
        serving_key_pem=files["serving.key"],
        issuer_cert_pem=files["issuer.crt"],
        client_cert_pem=client_cert_pem,
        listen_host=config["listen_host"],
        listen_port=int(config["listen_port"]),
        storage_mode=config["storage_mode"],
        release_key=release_key,
        relay=relay,
        ledger_open=ledger_open,
        image_store=image_store,
        object_key=key,
        oci_runtime=oci_runtime,
    )


def load_relay(path: Path | None, session: Mapping[str, Any]) -> dict:
    """A variant run's runner's relay handover: ``relay.json``, the canonical ``{address, chain_pem, key_pem}`` the agent made in TD
    memory, held to the shared module's rules before sandboxd serves (``ss.check_relay_handover``;
    ``ss.check_relay_leaf(session=...)``: the leaf, then the relay root the signed runner session
    names, within the session's end) and its key the leaf's own P-256 key. The
    key stays in sandboxd's memory until the SL-19 handover (``RunnerLink``). Raises LaunchError.
    """
    from cryptography.hazmat.primitives.asymmetric import ec

    if path is None:
        raise LaunchError("a variant run's runner needs its relay handover")
    try:
        raw = path.read_bytes()
        relay = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise LaunchError(f"relay.json is unreadable: {exc}") from exc
    try:
        if ss.canonical(relay) != raw:
            raise ss.SessionError("relay.json is not canonical")
        ss.check_relay_handover(relay)
        leaf = ss.check_relay_leaf(
            relay["chain_pem"], session=session, name=ss.RELAY_ROOT_NAME
        )
        key = serialization.load_pem_private_key(relay["key_pem"].encode("ascii"), None)
    except (ss.SessionError, ValueError, TypeError, UnicodeEncodeError) as exc:
        raise LaunchError(f"the relay handover is refused: {exc}") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or ss.spki_sha256(
        key.public_key()
    ) != ss.spki_sha256(leaf):
        raise LaunchError("the relay key is not the relay leaf's")
    return dict(relay)


def _launch_boundary(session, config, shared: bool, view: Path, *, warm: bool = False):
    """``sandboxd.json``'s closed key set for the session's boundary (a prepared slot's adds
    ``object_key``), and a shared slot's ``(ledger_open, image_store)`` (``(None, None)``
    for an isolated session)."""
    keys = SHARED_LAUNCH_CONFIG_KEYS if shared else LAUNCH_CONFIG_KEYS
    if warm:
        keys += ("object_key",)
    if not isinstance(config, dict) or set(config) != set(keys):
        if not shared and isinstance(config, dict) and "ledger_open" in config:
            raise LaunchError("ledger_open is a shared slot's only")
        if not warm and isinstance(config, dict) and "object_key" in config:
            # A cold unit's instance is its sandbox id: it names no other object key.
            raise LaunchError("a cold launch names no object key")
        raise LaunchError(f"sandboxd.json is not {{{', '.join(keys)}}}")
    if type(config["listen_port"]) is not int:
        raise LaunchError("sandboxd.json's listen_port is an integer")
    if not shared:
        return None, None
    head = config["ledger_open"]
    start = session["boundary"]["member"]["ledger_head_at_start"]
    if (
        not isinstance(head, dict)
        or set(head) != {"seq", "sha256"}
        or type(head["seq"]) is not int
        or head["seq"] != start["seq"] + 1
        or not ss.is_hex64(head["sha256"])
    ):
        raise LaunchError(
            "ledger_open is not the slot_open link after the session's ledger_head_at_start"
        )
    if config["image_store"] != str(view):
        raise LaunchError("image_store is not the member image store's view")
    return {"seq": head["seq"], "sha256": head["sha256"]}, Path(config["image_store"])

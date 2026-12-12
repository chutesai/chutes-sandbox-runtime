"""The variant's per-sandbox names, paths, units and ports.

Everything of one sandbox's OpenShell stack lives under ``/run/chutes-sandbox/<key>/openshell``
(TD memory): the per-sandbox Podman service's socket and configuration, the gateway's TOML, TLS
material, database and OCSF file (the gateway's state is on a TD tmpfs, so no
credential reaches a host-visible disk), the CLI's client configuration (owned by the CLI's
user, ``CLI_USER``), sandboxd's capture
files and the sandbox's OpenShell image store (``images``: the start loads the image's measured
archives into it; the service reads it as a read-only additional image store; the teardown
removes it). The Podman service's store sits on the sandbox's own
storage (its tmpfs, or the encrypted scratch), beside the store the task image was pulled into.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

RUN_ROOT = Path("/run/chutes-sandbox")
ETC = Path("/etc/chutes-sandbox/openshell")
# The image's measured OpenShell image archives (one OCI archive per image, written at build by
# ``openshell_install.py``) and the image record pinning each archive's sha256 and image id. The
# image carries no podman store.
IMAGE_ARCHIVES = Path("/opt/chutes-openshell/images")
IMAGES_RECORD = ETC / "images.json"
HOOK_PROGRAM = Path("/opt/chutes-sandbox/chutes_sandbox/openshell/hook.py")
HOOK_PYTHON = Path("/usr/bin/python3")
PODMAN_UNIT = "chutes-sandbox-openshell-podman@{key}.service"
GATEWAY_UNIT = "chutes-sandbox-openshell-gateway@{key}.service"
GATEWAY_PORT = 17680
OTLP_PORT = 4318
# The one OpenShell sandbox a TD-local gateway runs.
SANDBOX_NAME = "sbx"
GATEWAY_NAME = "chutes-td"
# The driver's uid map for the workload (the same map as the standard sandbox).
WORKLOAD_UID_MAP = "0:200000:65536"
# The supervisor's fixed limits (``openshell.supervisor.resources``; the variant
# role's own values, not the runtime policy's).
SUPERVISOR_RESOURCES = {
    "cpu_millis": 500,
    "memory_bytes": 512 * 1024**2,
    "pids_max": 512,
}
# The per-sandbox Podman service runs in the TD's mount namespace (its container mounts must be
# visible to sandboxd's ``podman cp`` and to the grade handoff), so the TEE guest devices' sysfs
# directories and configfs that sandboxd's unit hides from the standard container are masked in
# both OpenShell containers by the hook instead (``config.DEVICE_SYSFS_PATHS``'s directories).
TEE_SYSFS_MASKS = (
    "/sys/class/misc/sev-guest",
    "/sys/class/misc/tdx_guest",
    "/sys/class/tpm/tpm0",
    "/sys/class/tpmrm/tpmrm0",
    "/sys/kernel/config",
)
# Podman's k8s-file log bound on the supervisor's stderr (the OCSF source).
LOG_SIZE_MAX = 64 * 1024**2
# The OpenShell CLI's own user and group (the sandbox-node role's variant tasks make both: a
# system user with no login shell): every CLI process runs as it, with no new privileges, so no
# root process ever runs the CLI or takes a provider credential into its environment. It reads
# its home (``Layout.cli_home``, its own, 0700) and the policy inputs (``Layout.policy_dir``,
# root's, group-readable) and reaches nothing else of the sandbox's.
CLI_USER = "chutes-osh-cli"
# Its ids, pinned (the role makes the user and group with them and refuses an image where another
# account holds either): a system id below 1000, away from both ends of the dynamic system range
# (adduser takes ids from 100 up, useradd -r and systemd-sysusers from 999 down).
CLI_UID = 850
CLI_GID = 850


def cli_identity() -> tuple:
    """``CLI_USER``'s ``(uid, gid)`` from the image's name service: exactly ``CLI_UID`` and
    ``CLI_GID``, its user's primary group its own group."""
    import grp
    import pwd

    user = pwd.getpwnam(CLI_USER)
    group = grp.getgrnam(CLI_USER)
    if (user.pw_uid, user.pw_gid, group.gr_gid) != (CLI_UID, CLI_GID, CLI_GID):
        raise KeyError(
            f"{CLI_USER} is not the CLI's own user and group {CLI_UID}:{CLI_GID}"
        )
    return user.pw_uid, group.gr_gid


def cli_id_collisions(passwd: str, group: str) -> list:
    """What in the image's account files (``/etc/passwd`` and ``/etc/group`` text) stands in the
    way of ``CLI_USER`` with ``CLI_UID`` and ``CLI_GID``: another user holding the uid, another
    group holding the gid, or ``CLI_USER`` already there with other ids."""
    problems = []
    for line in passwd.splitlines():
        fields = line.split(":")
        if len(fields) < 4:
            continue
        name, uid, gid = fields[0], fields[2], fields[3]
        if name == CLI_USER:
            if (uid, gid) != (str(CLI_UID), str(CLI_GID)):
                problems.append(f"user {name} has uid {uid} and gid {gid}")
        elif uid == str(CLI_UID):
            problems.append(f"uid {CLI_UID} is user {name}'s")
    for line in group.splitlines():
        fields = line.split(":")
        if len(fields) < 3:
            continue
        name, gid = fields[0], fields[2]
        if name == CLI_USER:
            if gid != str(CLI_GID):
                problems.append(f"group {name} has gid {gid}")
        elif gid == str(CLI_GID):
            problems.append(f"gid {CLI_GID} is group {name}'s")
    return problems


def check_cli_ids(etc: Path = Path("/etc")) -> None:
    """The build's check before it makes ``CLI_USER``: no account holds its pinned ids."""
    problems = cli_id_collisions(
        (etc / "passwd").read_text("utf-8"), (etc / "group").read_text("utf-8")
    )
    if problems:
        raise SystemExit(
            f"{CLI_USER}'s pinned ids {CLI_UID}:{CLI_GID} collide: "
            + "; ".join(problems)
        )


@dataclass(frozen=True)
class Layout:
    """One sandbox's paths (``key``: its object key, the sandbox id for an isolated TD)."""

    key: str
    run_root: Path = RUN_ROOT

    @property
    def base(self) -> Path:
        return self.run_root / self.key / "openshell"

    @property
    def netns(self) -> Path:
        return Path("/run/netns") / f"sbx-{self.key}"

    @property
    def podman_socket(self) -> Path:
        return self.base / "podman.sock"

    @property
    def podman_url(self) -> str:
        return f"unix://{self.podman_socket}"

    @property
    def containers_conf(self) -> Path:
        return self.base / "containers.conf"

    @property
    def storage_conf(self) -> Path:
        return self.base / "storage.conf"

    @property
    def hooks_dir(self) -> Path:
        return self.base / "hooks.d"

    @property
    def hook_json(self) -> Path:
        return self.hooks_dir / "chutes-openshell-masks.json"

    @property
    def hook_config(self) -> Path:
        return self.base / "hook-config.json"

    @property
    def gateway_dir(self) -> Path:
        return self.base / "gateway"

    @property
    def gateway_toml(self) -> Path:
        return self.gateway_dir / "gateway.toml"

    @property
    def gateway_db(self) -> Path:
        return self.gateway_dir / "gateway.db"

    @property
    def gateway_tls(self) -> Path:
        return self.gateway_dir / "tls"

    @property
    def gateway_ocsf(self) -> Path:
        return self.gateway_dir / "gateway-ocsf.jsonl"

    @property
    def relay_ca(self) -> Path:
        return self.gateway_dir / "relay-ca.pem"

    @property
    def cli_home(self) -> Path:
        return self.base / "cli"

    @property
    def capture_dir(self) -> Path:
        return self.base / "capture"

    @property
    def otlp_dir(self) -> Path:
        return self.capture_dir / "otlp"

    @property
    def policy_dir(self) -> Path:
        return self.base / "policies"

    @property
    def image_dir(self) -> Path:
        """The sandbox's OpenShell image store, all of it (root-only, TD memory)."""
        return self.base / "images"

    @property
    def image_store(self) -> Path:
        """The store's podman root: the service's read-only additional image store."""
        return self.image_dir / "root"

    @property
    def image_runroot(self) -> Path:
        return self.image_dir / "runroot"

    @property
    def image_tmpdir(self) -> Path:
        return self.image_dir / "tmp"

    @property
    def podman_unit(self) -> str:
        return PODMAN_UNIT.format(key=self.key)

    @property
    def gateway_unit(self) -> str:
        return GATEWAY_UNIT.format(key=self.key)

    @property
    def gateway_endpoint(self) -> str:
        return f"https://127.0.0.1:{GATEWAY_PORT}"

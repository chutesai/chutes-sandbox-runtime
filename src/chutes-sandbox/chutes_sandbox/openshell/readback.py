"""The posture read-back of both OpenShell containers, before the first command.

sandboxd's start reads both containers of the sandbox back once the
gateway reports it Ready, and before ``begin`` (so before any user command), from three sources:

* ``podman inspect`` on the sandbox's own Podman service (name, image, user, network mode,
  devices, privilege, AppArmor, mounts);
* the OCI bundle ``config.json`` the service wrote (``<graphroot>/overlay-containers/<id>/
  userdata/config.json``: the seccomp filter, masked and read-only paths, the process user and
  no-new-privileges exactly as handed to runc, the hook's changes included);
* ``/proc/<pid>`` of each container's init (every capability set, ``NoNewPrivs``, ``Seccomp``,
  the uid and gid maps, the network namespace's inode) and its cgroup's limit files (memory,
  swap, CPU quota, cpuset, pids: what the kernel enforces, which is what the hook may set).

The seccomp filter is compared with a reference container the same service creates from our
profile (``--cap-drop=ALL``, ``podman init``; Podman's own conversion), by canonical sha256. Any
difference from the variant posture refuses (``ReadbackMismatch``, ``readback_mismatch``):

* both: no capability in any set, no-new-privileges on, seccomp mode 2 with our filter, not
  privileged, no device, an AppArmor profile, the policy's identity (never 0), the telemetry
  setting ``false`` wherever their environment names it, and exactly the placement's mounts
  (``expected_mounts``: type, destination and read-only, each volume one of the sandbox
  service's own named volumes, each bind's source the pinned runtime binary or a hosted
  agent's relay CA bundle by sha256; ``binds_sha256`` is their projection);
* the workload: the task image, ``network_mode`` none in a netns of its own (neither the egress
  netns nor the TD's), the driver's uid map ``0:200000:65536``, our masks, the runtime policy's
  memory (swap equal), CPU, cpuset and pids;
* the supervisor: the pinned supervisor image, Podman "host" network, which is the egress netns
  (its inode), the TD's user namespace, the variant role's fixed limits.

The workspace follows OpenShell's rule (``workspace_root``) on the task image's WorkingDir,
as the pulled image's config names it: an image with none, ``/`` or ``/sandbox`` has the
driver's workspace volume at ``/sandbox``; for any other WorkingDir that directory, in the
workload's own filesystem, is the workspace, and no volume is made. Then the workload has no
workspace volume, its working directory is the driver's ``/`` and the supervisor's
``--workdir`` names the image's WorkingDir.

Each side's ``Readback`` is returned with ``readback_sha256``, the sha256 of the
canonical projection of every field compared.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss

from ..errors import ReadbackMismatch
from . import layout as layout_module
from . import telemetry

ROLE_LABEL = "openshell.ai/isolation-role"
SANDBOX_LABEL = "openshell.ai/sandbox-id"
ROLES = {"sandbox": "workload", "supervisor": "supervisor"}
HOST_UID_MAP = "0:0:4294967295"
CAPABILITY_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
# linux/capability.h, 0..40.
CAPABILITY_NAMES = (
    "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID",
    "SETUID", "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST",
    "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO",
    "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN", "SYS_BOOT", "SYS_NICE",
    "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE",
    "AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM",
    "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE",
)  # fmt: skip


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(ss.canonical(value)).hexdigest()


def capability_names(mask_hex: str) -> list:
    value = int(mask_hex, 16)
    names = []
    for bit in range(value.bit_length()):
        if value >> bit & 1:
            names.append(
                f"CAP_{CAPABILITY_NAMES[bit]}"
                if bit < len(CAPABILITY_NAMES)
                else f"CAP_{bit}"
            )
    return names


def id_map(text: str) -> str:
    """``/proc/<pid>/uid_map`` as ``inside:outside:count`` entries joined by ``,``."""
    rows = []
    for line in text.splitlines():
        fields = line.split()
        if fields:
            if len(fields) != 3:
                raise ReadbackMismatch(f"an id map line {line!r}")
            rows.append(":".join(fields))
    return ",".join(rows)


@dataclass
class ProcInfo:
    status: dict
    uid_map: str
    gid_map: str
    netns: int
    userns: int
    cgroup: str
    environ: list


def read_proc(pid: int, proc_root: Path = Path("/proc")) -> ProcInfo:
    base = proc_root / str(pid)
    try:
        status = {}
        for line in (base / "status").read_text("ascii").splitlines():
            key, _, value = line.partition(":")
            status[key] = value.strip()
        cgroup = ""
        for line in (base / "cgroup").read_text("ascii").splitlines():
            if line.startswith("0::"):
                cgroup = line[3:]
        environ = [
            item.decode("utf-8", "replace")
            for item in (base / "environ").read_bytes().split(b"\0")
            if item
        ]
        return ProcInfo(
            status=status,
            uid_map=id_map((base / "uid_map").read_text("ascii")),
            gid_map=id_map((base / "gid_map").read_text("ascii")),
            netns=os.stat(base / "ns" / "net").st_ino,
            userns=os.stat(base / "ns" / "user").st_ino,
            cgroup=cgroup,
            environ=environ,
        )
    except (OSError, UnicodeDecodeError) as exc:
        raise ReadbackMismatch(f"/proc/{pid} is unreadable: {exc}") from exc


def _limit(path: Path) -> int | None:
    """A cgroup v2 limit file's integer, or None for ``max``."""
    try:
        text = path.read_text("ascii").strip()
    except OSError as exc:
        raise ReadbackMismatch(f"{path} is unreadable: {exc}") from exc
    if text == "max":
        return None
    try:
        return int(text)
    except ValueError:
        raise ReadbackMismatch(f"{path} reads {text!r}") from None


def read_limits(cgroup: str, cgroup_root: Path = Path("/sys/fs/cgroup")) -> dict:
    """The limits the kernel enforces on a container's cgroup: memory, memory plus swap (as
    Podman's ``MemorySwap`` counts it), the CPU quota in nano-CPUs, the cpuset and pids.
    """
    if not cgroup.startswith("/"):
        raise ReadbackMismatch(f"the container's cgroup {cgroup!r} is not a v2 path")
    base = cgroup_root / cgroup.lstrip("/")
    memory = _limit(base / "memory.max")
    swap_path = base / "memory.swap.max"
    swap = _limit(swap_path) if swap_path.exists() else 0
    try:
        quota, period = (base / "cpu.max").read_text("ascii").split()
        nano = 0 if quota == "max" else int(quota) * 1_000_000_000 // int(period)
        cpuset = (base / "cpuset.cpus").read_text("ascii").strip()
    except (OSError, ValueError) as exc:
        raise ReadbackMismatch(f"{base} CPU limits are unreadable: {exc}") from exc
    pids = _limit(base / "pids.max")
    return {
        "memory_bytes": memory if memory is not None else 0,
        "memory_swap_bytes": (
            (memory + swap) if memory is not None and swap is not None else 0
        ),
        "nano_cpus": nano,
        "cpuset": cpuset,
        "pids_limit": pids if pids is not None else 0,
    }


def bundle_path(graphroot: Path, container_id: str) -> Path:
    return graphroot / "overlay-containers" / container_id / "userdata" / "config.json"


def read_bundle(graphroot: Path, container_id: str) -> dict:
    try:
        return json.loads(bundle_path(graphroot, container_id).read_bytes())
    except (OSError, ValueError) as exc:
        raise ReadbackMismatch(
            f"the OCI bundle of {container_id} is unreadable: {exc}"
        ) from exc


@dataclass(frozen=True)
class Expected:
    """What both containers must show (from the start's own inputs)."""

    task_manifest_digest: str
    supervisor_image_id: str
    uid: int
    gid: int
    masks: Sequence[str]
    tmpfs_masks: Sequence[str]
    workload_limits: Mapping[str, Any]  # memory_bytes, nano_cpus, cpuset, pids_limit
    supervisor_limits: Mapping[str, Any]
    egress_netns_inode: int
    host_netns_inode: int
    host_userns_inode: int
    seccomp_oci_sha256: str
    # The mounts: the pinned runtime binary's sha256 (``openshell.binaries.sandbox``),
    # a hosted agent's relay CA bundle's sha256 (None for a direct sandbox, which has none) and
    # the sandbox service's named-volume directory (``<graphroot>/volumes``).
    runtime_binary_sha256: str
    relay_ca_sha256: str | None
    volume_root: Path
    # The task image's WorkingDir from the pulled image's config ("" when it names none): it
    # decides the workload's workspace (``workspace_root``).
    image_working_dir: str


# The posture's binds and the driver's volumes:
# the workload has the runtime binary read-only from the driver's cache, the channel and
# control volumes and, for a managed workspace only, its workspace volume; the supervisor the
# channel read-only, the control volume and, for a hosted agent only, the relay CA bundle
# read-only (the gateway TOML's ``additional_ca_bundle``). Bind mounts for users are off in the
# driver.
RUNTIME_BINARY_DESTINATION = "/opt/openshell/bin/openshell-sandbox"
RELAY_CA_DESTINATION = "/etc/openshell/tls/additional/ca-bundle.pem"
CHANNEL_DESTINATION = "/.openshell/channel"
CONTROL_DESTINATION = "/.openshell/channel/control"
WORKSPACE_DESTINATION = "/sandbox"
MAX_BIND_FILE_BYTES = 512 * 1024**2
# The driver starts both containers in ``/`` and names the workspace to the supervisor alone,
# by its ``--workdir`` argument.
DRIVER_WORKING_DIR = "/"
WORKDIR_OPTION = "--workdir"


def workspace_root(working_dir: Any) -> str:
    """The workspace root OpenShell v0.1.10 resolves from an image's WorkingDir
    (``openshell-core`` ``driver_mounts::resolve_oci_workspace_root``): ``/sandbox`` for an
    empty WorkingDir or ``/``; otherwise the WorkingDir without its trailing ``/``, which must
    be absolute and normalized (no surrounding whitespace, no control character, no empty, ``.``
    or ``..`` segment). ReadbackMismatch for a WorkingDir that is not a string or not of that
    form. The driver also refuses a root at, under or over one of its reserved paths (among
    them ``/proc``, ``/sys``, ``/dev``, ``/.openshell``, ``/opt/openshell``, ``/etc/openshell``
    and ``/run/openshell``, so ``/etc``, ``/opt`` and ``/run`` themselves too). That check is
    not repeated here: the driver makes it before any container exists, so no such workload
    reaches the read-back.
    """
    if not isinstance(working_dir, str):
        raise ReadbackMismatch(f"the image's WorkingDir {working_dir!r} is not a string")
    if working_dir in ("", "/"):
        return WORKSPACE_DESTINATION
    segments = working_dir.split("/")[1:]
    if (
        working_dir != working_dir.strip()
        or any(unicodedata.category(char) == "Cc" for char in working_dir)
        or not working_dir.startswith("/")
        or "" in segments[:-1]
        or "." in segments
        or ".." in segments
    ):
        raise ReadbackMismatch(
            f"the image's WorkingDir {working_dir!r} is not a normalized absolute path"
        )
    return working_dir.rstrip("/")


def managed_workspace(working_dir: Any) -> bool:
    """Whether the driver gives the workload its workspace volume at ``/sandbox`` (the Podman
    driver's ``uses_managed_workspace``: the resolved root is ``/sandbox``); for any other root
    the image's own directory is the workspace and no volume is made."""
    return workspace_root(working_dir) == WORKSPACE_DESTINATION


def workdir_argument(args: Any) -> str | None:
    """The value of the one ``--workdir`` option among a process's arguments (after the
    program); None for none, a repeated one or another spelling of it (``--workdir=``,
    ``-w``)."""
    if not isinstance(args, list):
        return None
    rest = args[1:]
    places = [index for index, argument in enumerate(rest) if argument == WORKDIR_OPTION]
    if len(places) != 1 or places[0] + 1 >= len(rest):
        return None
    if any(
        isinstance(argument, str)
        and (argument.startswith(WORKDIR_OPTION + "=") or argument.startswith("-w"))
        for argument in rest
    ):
        return None
    value = rest[places[0] + 1]
    return value if isinstance(value, str) else None


def expected_mounts(side: str, expected: Expected) -> dict:
    """``{(type, destination, rw): (source rule, sha256)}`` of one side: a ``volume`` is one of
    the sandbox service's named volumes, a ``file`` bind's source has the given sha256. The
    workload's workspace volume is expected only where the driver makes it
    (``managed_workspace``).
    """
    if side == "workload":
        mounts = {
            ("bind", RUNTIME_BINARY_DESTINATION, False): (
                "file",
                expected.runtime_binary_sha256,
            ),
            ("volume", CHANNEL_DESTINATION, True): ("volume", None),
            ("volume", CONTROL_DESTINATION, True): ("volume", None),
        }
        if managed_workspace(expected.image_working_dir):
            mounts[("volume", WORKSPACE_DESTINATION, True)] = ("volume", None)
        return mounts
    mounts: dict = {
        ("volume", CHANNEL_DESTINATION, False): ("volume", None),
        ("volume", CONTROL_DESTINATION, True): ("volume", None),
    }
    if expected.relay_ca_sha256 is not None:
        mounts[("bind", RELAY_CA_DESTINATION, False)] = (
            "file",
            expected.relay_ca_sha256,
        )
    return mounts


def bind_file_sha256(path: Path) -> str | None:
    """The sha256 of a bind source that is a regular file of at most 512 MiB (what the
    container sees at its destination), or None for anything else or an unreadable one.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_BIND_FILE_BYTES:
            return None
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                return digest.hexdigest()
            digest.update(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)


def mount_problems(
    side: str,
    document: Mapping[str, Any],
    expected: Expected,
    file_sha256: Callable[[Path], str | None] = bind_file_sha256,
) -> list:
    """Every mount of one side outside its expected set (type, destination, read-only, and
    source): an extra or missing mount, a volume that is not the sandbox service's own, a
    bind whose source is not the pinned file. Any difference refuses.
    """
    observed = []
    for mount in document.get("Mounts") or []:
        if not isinstance(mount, Mapping):
            return [f"a mount that is not an object: {mount!r}"]
        observed.append(
            ((mount.get("Type"), mount.get("Destination"), mount.get("RW")), mount)
        )
    wanted = expected_mounts(side, expected)
    if sorted(repr(key) for key, _ in observed) != sorted(repr(key) for key in wanted):
        return [
            "mounts "
            + str(sorted(repr(key) for key, _ in observed))
            + " are not "
            + str(sorted(repr(key) for key in wanted))
        ]
    problems = []
    for key, mount in observed:
        rule, digest = wanted[key]
        destination, source = key[1], mount.get("Source")
        if rule == "volume":
            name = mount.get("Name")
            if (
                not isinstance(name, str)
                or not name
                or "/" in name
                or name in (".", "..")
                or source != str(expected.volume_root / name / "_data")
            ):
                problems.append(
                    f"the volume at {destination} is not the sandbox service's ({source!r})"
                )
        elif not isinstance(source, str) or not source.startswith("/"):
            problems.append(f"the bind at {destination} has no absolute source")
        elif file_sha256(Path(source)) != digest:
            problems.append(
                f"the bind at {destination} is not the pinned file {source}"
            )
    return problems


def projection(
    name: str,
    document: Mapping[str, Any],
    bundle: Mapping[str, Any],
    proc: ProcInfo,
    limits: Mapping[str, Any],
) -> dict:
    """The ``Readback`` fields, without ``readback_sha256``."""
    host = document.get("HostConfig") or {}
    process = bundle.get("process") or {}
    user = process.get("user") or {}
    linux = bundle.get("linux") or {}
    capabilities: set = set(document.get("EffectiveCaps") or [])
    for field in CAPABILITY_FIELDS:
        capabilities.update(capability_names(proc.status.get(field, "0")))
    for key, values in (process.get("capabilities") or {}).items():
        capabilities.update(values or [])
    mounts = sorted(
        [mount.get("Type") or "", mount.get("Destination") or "", bool(mount.get("RW"))]
        for mount in document.get("Mounts") or []
    )
    devices = sorted(
        (
            str(device.get("PathOnHost") or device)
            if isinstance(device, Mapping)
            else str(device)
        )
        for device in host.get("Devices") or []
    )
    image = document.get("Image") or ""
    return {
        "container": document.get("Name") or "",
        "image_id": image if image.startswith("sha256:") else f"sha256:{image}",
        "uid_map": proc.uid_map,
        "gid_map": proc.gid_map,
        "user": f"{user.get('uid')}:{user.get('gid')}",
        "capabilities": sorted(capabilities),
        "no_new_privileges": bool(process.get("noNewPrivileges"))
        and proc.status.get("NoNewPrivs") == "1",
        "seccomp_oci_sha256": canonical_sha256(linux.get("seccomp")),
        "network_mode": host.get("NetworkMode") or "",
        "readonly_paths_sha256": canonical_sha256(
            sorted(linux.get("readonlyPaths") or [])
        ),
        "masked_paths_sha256": canonical_sha256(sorted(linux.get("maskedPaths") or [])),
        "cgroup_parent": proc.cgroup.rsplit("/", 1)[0] if "/" in proc.cgroup else "",
        "memory_bytes": limits["memory_bytes"],
        "memory_swap_bytes": limits["memory_swap_bytes"],
        "nano_cpus": limits["nano_cpus"],
        "cpuset": limits["cpuset"],
        "pids_limit": limits["pids_limit"],
        "devices": devices,
        "privileged": bool(host.get("Privileged")),
        "apparmor": document.get("AppArmorProfile") or "",
        "binds_sha256": canonical_sha256(mounts),
    }


def finish(fields: Mapping[str, Any]) -> dict:
    out = dict(fields)
    out["readback_sha256"] = canonical_sha256(fields)
    return out


def check_side(
    side: str,
    fields: Mapping[str, Any],
    document: Mapping[str, Any],
    bundle: Mapping[str, Any],
    proc: ProcInfo,
    expected: Expected,
    file_sha256: Callable[[Path], str | None] = bind_file_sha256,
) -> list:
    """Every difference of one side from the variant posture (module docstring)."""
    problems = mount_problems(side, document, expected, file_sha256)
    if fields["capabilities"]:
        problems.append(f"capabilities {fields['capabilities']}")
    if not fields["no_new_privileges"]:
        problems.append("no_new_privileges is off")
    if proc.status.get("Seccomp") != "2":
        problems.append(f"seccomp mode {proc.status.get('Seccomp')!r}")
    if fields["seccomp_oci_sha256"] != expected.seccomp_oci_sha256:
        problems.append("the seccomp filter is not our profile's")
    if fields["privileged"] or fields["devices"]:
        problems.append("privileged or devices")
    if not fields["apparmor"] or fields["apparmor"] == "unconfined":
        problems.append(f"AppArmor {fields['apparmor']!r}")
    if fields["user"] != f"{expected.uid}:{expected.gid}" or 0 in (
        expected.uid,
        expected.gid,
    ):
        problems.append(f"user {fields['user']}")
    try:
        telemetry.check_container_environment(
            (document.get("Config") or {}).get("Env"), f"{side} Config.Env"
        )
        telemetry.check_container_environment(proc.environ, f"{side} environ")
    except telemetry.TelemetryRefused as exc:
        problems.append(str(exc))
    linux = bundle.get("linux") or {}
    if side == "workload":
        if document.get("ImageDigest") != expected.task_manifest_digest:
            problems.append(f"image {document.get('ImageDigest')!r}")
        if fields["network_mode"] != ss.OPENSHELL_WORKLOAD_NETWORK_MODE:
            problems.append(f"network {fields['network_mode']!r}")
        if proc.netns in (expected.egress_netns_inode, expected.host_netns_inode):
            problems.append("the workload shares the egress or the TD's netns")
        if proc.uid_map != layout_module.WORKLOAD_UID_MAP or proc.gid_map != (
            layout_module.WORKLOAD_UID_MAP
        ):
            problems.append(f"id maps {proc.uid_map!r} {proc.gid_map!r}")
        missing = sorted(set(expected.masks) - set(linux.get("maskedPaths") or []))
        if missing:
            problems.append(f"masks missing {missing}")
        tmpfs = {
            mount.get("destination")
            for mount in bundle.get("mounts") or []
            if mount.get("type") == "tmpfs" and "ro" in (mount.get("options") or [])
        }
        if not set(expected.tmpfs_masks) <= tmpfs:
            problems.append("tmpfs masks missing")
        working_dir = (document.get("Config") or {}).get("WorkingDir")
        if not managed_workspace(expected.image_working_dir) and (
            working_dir != DRIVER_WORKING_DIR
        ):
            problems.append(f"working directory {working_dir!r}")
        limits = expected.workload_limits
    else:
        if fields["image_id"] != expected.supervisor_image_id:
            problems.append(f"image {fields['image_id']}")
        if fields["network_mode"] != ss.OPENSHELL_SUPERVISOR_NETWORK_MODE:
            problems.append(f"network {fields['network_mode']!r}")
        if proc.netns != expected.egress_netns_inode:
            problems.append("the supervisor is not in the egress netns")
        if proc.userns != expected.host_userns_inode or proc.uid_map != HOST_UID_MAP:
            problems.append("the supervisor is not in the TD's user namespace")
        if not managed_workspace(expected.image_working_dir):
            workdir = workdir_argument((bundle.get("process") or {}).get("args"))
            if workdir != workspace_root(expected.image_working_dir):
                problems.append(f"workspace {workdir!r}")
        limits = expected.supervisor_limits
    for name in ("memory_bytes", "nano_cpus", "cpuset", "pids_limit"):
        if name in limits and fields[name] != limits[name]:
            problems.append(f"{name} {fields[name]!r} != {limits[name]!r}")
    if (
        fields["memory_swap_bytes"] != fields["memory_bytes"]
        or fields["memory_bytes"] == 0
    ):
        problems.append("swap or memory is unlimited")
    return problems


Runner = Callable[..., Any]


async def reference_seccomp(
    service, *, runtime_image: str, profile: Path, graphroot: Path
) -> str:
    """Our profile as this service converts it: a reference container (created, initialised,
    read and removed), by canonical sha256."""
    result = await service.run(
        "create",
        "--cap-drop=ALL",
        f"--security-opt=seccomp={profile}",
        "--security-opt=no-new-privileges",
        "--network=none",
        "--annotation=org.chutes.sandbox.openshell-role=reference",
        "--pull=never",
        runtime_image,
        timeout=60,
    )
    if result.rc != 0:
        raise ReadbackMismatch("the reference seccomp container could not be created")
    container = result.stdout.decode("ascii", "replace").strip()
    try:
        init = await service.run("init", container, timeout=60)
        if init.rc != 0:
            raise ReadbackMismatch(
                "the reference seccomp container could not be initialised"
            )
        bundle = read_bundle(graphroot, container)
        return canonical_sha256((bundle.get("linux") or {}).get("seccomp"))
    finally:
        await service.run("rm", "--force", "--time=0", container, timeout=60)


async def containers(service, sandbox_id: str) -> dict:
    """``{"workload": id, "supervisor": id}`` of the OpenShell sandbox, by the driver's labels;
    exactly one of each, or a mismatch."""
    result = await service.run(
        "ps",
        "--all",
        f"--filter=label={SANDBOX_LABEL}={sandbox_id}",
        "--format=json",
        timeout=60,
    )
    if result.rc != 0:
        raise ReadbackMismatch("podman ps on the sandbox's service failed")
    try:
        rows = json.loads(result.stdout or b"[]")
    except ValueError as exc:
        raise ReadbackMismatch("podman ps returned no JSON") from exc
    found: dict = {}
    for row in rows:
        role = ROLES.get(str((row.get("Labels") or {}).get(ROLE_LABEL)))
        if role is None:
            raise ReadbackMismatch(f"an unexpected container {row.get('Names')}")
        if role in found:
            raise ReadbackMismatch(f"two {role} containers")
        found[role] = row.get("Id")
    if set(found) != {"workload", "supervisor"}:
        raise ReadbackMismatch(f"the sandbox's containers are {sorted(found)}")
    return found


async def inspect(service, container_id: str) -> dict:
    result = await service.run("container", "inspect", container_id, timeout=60)
    if result.rc != 0:
        raise ReadbackMismatch(f"podman inspect {container_id} failed")
    try:
        (document,) = json.loads(result.stdout)
    except (ValueError, TypeError) as exc:
        raise ReadbackMismatch("podman inspect returned no single container") from exc
    return document


async def read_back(
    service,
    *,
    sandbox_id: str,
    graphroot: Path,
    expected: Expected,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = Path("/sys/fs/cgroup"),
) -> dict:
    """``{"workload": Readback, "supervisor": Readback, "ids": {...}}`` or ReadbackMismatch."""
    ids = await containers(service, sandbox_id)
    out: dict = {"ids": ids}
    problems = []
    for side in ("workload", "supervisor"):
        document = await inspect(service, ids[side])
        pid = (document.get("State") or {}).get("Pid")
        if not isinstance(pid, int) or pid <= 0:
            problems.append(f"{side}: not running")
            continue
        bundle = read_bundle(graphroot, ids[side])
        proc = read_proc(pid, proc_root)
        limits = read_limits(proc.cgroup, cgroup_root)
        fields = projection(document.get("Name") or "", document, bundle, proc, limits)
        problems.extend(
            f"{side}: {problem}"
            for problem in check_side(side, fields, document, bundle, proc, expected)
        )
        out[side] = finish(fields)
    if problems:
        raise ReadbackMismatch("variant read-back: " + "; ".join(problems))
    return out


def netns_inode(path: Path) -> int:
    try:
        return os.stat(path).st_ino
    except OSError as exc:
        raise ReadbackMismatch(f"{path} is unreadable: {exc}") from exc

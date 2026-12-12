"""A gVisor slot's begin probe (record v5's ``runtime_probe``, ``ss.RUNTIME_PROBE_VALUES``).

sandboxd runs it after ``podman start`` and before the ``begin`` outcome. Every value it reports
is one of the module's closed values, the first the passing one; any other value fails ``begin``
(its error code stays in v1's closed set: ``sandbox_not_running``), the
outcome names the probe, and the sandbox closes ``start_failed`` before any API exec. A probe
that could not read something reports the failing value, never the passing one.

* **Host side**, from the container's read-back (``podman container inspect``: ``.State.Pid`` is
  the Sentry, ``.Id`` the container id, ``.OCIConfigPath`` its OCI config):
  * ``sentry.seccomp`` and ``sentry.no_new_privs``: the Sentry's ``/proc/<pid>/status``
    ``Seccomp`` (2) and ``NoNewPrivs`` (1);
  * ``sentry.uid``: its real and effective uid are the slot's host uid base (the session's
    ``boundary.slot.uid_base``): ``slot``;
  * ``sentry.cgroup``: it and every runsc process of the container (a host process whose
    ``argv[0]`` is runsc's or gVisor's and whose command line names the container id: the gofer,
    the Sentry and its stubs) sit in the slot's cgroup ``/chutes-sandboxes/<key>/...``: ``slot``;
  * ``sentry.netns``: its ``/proc/<pid>/ns/net`` inode is ``/run/netns/sbx-<key>``'s (hostinet's
    sockets are made in the fenced namespace): ``slot``.
* **Inside**, as uid 65534 through the bound busybox (``podman exec --user=65534:65534``), which
  the workload cannot swap: the launcher binds the helper's read-only directory at
  ``/.chutes-sandbox``, so the destination is itself a mount point (renaming or unlinking it is
  EBUSY, nothing can be planted in it), and refuses an image that already has that path; the
  probe runs ``busybox env -i busybox sh`` (no image environment) with the shell's builtins and
  ``"$B"`` applets only. sandboxd runs it under the process tree's lock:
  * ``inside.seccomp``: ``/proc/self/status`` ``Seccomp`` (2);
  * ``inside.unshare``: ``busybox unshare -U busybox true`` is refused with EPERM:
    ``refused``; it succeeds: ``allowed``; anything else: ``error``;
  * ``inside.masks_empty``: every tmpfs mask the container's OCI config mounts read-only under
    ``/sys/`` is an empty directory, and those destinations' ``ss.gvisor_masks_sha256`` is the
    session's ``oci_runtime.masks_sha256`` (the masks enforced are the ones the session signs);
  * ``inside.proc_masks_absent``: the three ``/proc`` mask paths do not exist (gVisor's procfs
    has none of them; the runc posture masks them).

The probe also binds the gVisor process source to the container (``GvisorProcTree.source.bind``),
so the execs that follow find their internal PID records.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

from chutes_sandbox_common import sandbox_session as ss

logger = logging.getLogger("chutes_sandboxd")

# The runc posture's /proc masks (``chutes_agent.workload_masks``), absent from gVisor's procfs.
PROC_MASKS = ("/proc/bus/pci", "/proc/driver/rtc", "/proc/partitions")
PROBE_USER = "--user=65534:65534"
# The bound helper with no environment, then its shell (the helper's directory is a
# read-only mount point the workload cannot rename or plant into, and nothing the image chose,
# such as IFS or PATH, reaches the script, which uses the shell's builtins and "$B" applets only).
PROBE_HELPER_ARGV = (
    ss.GVISOR_FILES_HELPER_DESTINATION,
    "env",
    "-i",
    ss.GVISOR_FILES_HELPER_DESTINATION,
)
PROBE_SECONDS = 60
CGROUP_BASE = "/chutes-sandboxes"
# A host process is one of the container's runsc processes when its argv[0]'s name starts with
# ``runsc`` (runsc, runsc-gofer, runsc-sandbox) or is one of these, and its command line names the
# container id.
RUNSC_PROCESS_NAMES = ("gvisor_sentry",)
EPERM_TEXT = "Operation not permitted"
# ``sh -c PROBE_SCRIPT probe <mask>...`` as uid 65534; one ``name=value`` line per check.
PROBE_SCRIPT = (
    f"B={ss.GVISOR_FILES_HELPER_DESTINATION}; "
    's=; while read -r k v r; do [ "$k" = Seccomp: ] && s=$v; done < /proc/self/status; '
    'echo "seccomp=$s"; '
    'out=$("$B" unshare -U "$B" true 2>&1); rc=$?; '
    'if [ "$rc" = 0 ]; then u=allowed; else case "$out" in '
    f'*"{EPERM_TEXT}"*) u=refused ;; *) u=error ;; esac; fi; '
    'echo "unshare=$u"; '
    'm=1; for p in "$@"; do '
    'if [ ! -d "$p" ] || [ -L "$p" ] || [ -n "$("$B" ls -A -- "$p" 2>&1)" ]; then m=0; fi; '
    "done; "
    'echo "masks_empty=$m"; '
    f"a=1; for p in {' '.join(PROC_MASKS)}; do "
    'if [ -e "$p" ] || [ -L "$p" ]; then a=0; fi; done; '
    'echo "proc_masks_absent=$a"'
)


def failing_probe() -> dict:
    """Every value the failing one (the probe never read it)."""
    return {
        "inside": {
            "masks_empty": False,
            "proc_masks_absent": False,
            "seccomp": 0,
            "unshare": "error",
        },
        "sentry": {
            "cgroup": "outside",
            "netns": "other",
            "no_new_privs": 0,
            "seccomp": 0,
            "uid": "other",
        },
    }


def _status(proc_root: Path, pid: int) -> dict[str, str]:
    try:
        text = (proc_root / str(pid) / "status").read_text("utf-8", "replace")
    except OSError:
        return {}
    fields = {}
    for line in text.splitlines():
        name, _, value = line.partition(":")
        fields[name.strip()] = value.strip()
    return fields


def _seccomp(value: Any) -> int:
    return int(value) if value in ("0", "1", "2") else 0


def _cgroup_of(proc_root: Path, pid: int) -> str | None:
    try:
        text = (proc_root / str(pid) / "cgroup").read_text("utf-8", "replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    return None


def in_slot_cgroup(path: str | None, key: str) -> bool:
    """Whether a cgroup v2 path lies under the slot's ``/chutes-sandboxes/<key>/``."""
    return path is not None and path.startswith(f"{CGROUP_BASE}/{key}/")


def runsc_processes(proc_root: Path, container_id: str) -> list[int]:
    """The host processes of the container's gVisor sandbox: ``argv[0]``'s name is runsc's or
    gVisor's and the command line names the container id."""
    found = []
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return found
    for name in entries:
        if not name.isdigit():
            continue
        try:
            raw = (proc_root / name / "cmdline").read_bytes()
        except OSError:
            continue
        argv = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
        if not argv or container_id not in " ".join(argv):
            continue
        program = Path(argv[0]).name
        if program.startswith("runsc") or program in RUNSC_PROCESS_NAMES:
            found.append(int(name))
    return sorted(found)


def oci_masks(config: Mapping[str, Any]) -> list[str]:
    """The tmpfs mounts a gVisor container's OCI config makes read-only under ``/sys/``."""
    masks = []
    for mount in config.get("mounts") or []:
        if not isinstance(mount, Mapping):
            continue
        destination = mount.get("destination")
        options = mount.get("options") or []
        if (
            mount.get("type") == "tmpfs"
            and isinstance(destination, str)
            and destination.startswith("/sys/")
            and "ro" in options
        ):
            masks.append(destination)
    return sorted(set(masks))


def parse_inside(text: str) -> dict:
    """The inside probe's ``name=value`` lines, each value held to its closed set (anything else
    is the failing value)."""
    seen: dict[str, str] = {}
    for line in text.splitlines():
        name, separator, value = line.strip().partition("=")
        if separator and name not in seen:
            seen[name] = value
    unshare = seen.get("unshare")
    return {
        "masks_empty": seen.get("masks_empty") == "1",
        "proc_masks_absent": seen.get("proc_masks_absent") == "1",
        "seccomp": _seccomp(seen.get("seccomp")),
        "unshare": unshare if unshare in ("refused", "allowed") else "error",
    }


async def runtime_probe(
    podman,
    session: Mapping[str, Any],
    key: str,
    *,
    bind: Callable[[str], None] | None = None,
    proc_root: Path = Path("/proc"),
    netns_dir: str = "/run/netns",
    netns_inode: Callable[..., int | None] | None = None,
    process_netns_inode: Callable[..., int | None] | None = None,
    read_config: Callable[[str], Mapping[str, Any]] | None = None,
) -> dict:
    """The begin probe's ``runtime_probe`` (the module docstring) for the slot of object key
    ``key``. ``bind(container_id)`` is given the container's id once read (the gVisor process
    source). Never raises for a probe that fails: its values say so."""
    if netns_inode is None or process_netns_inode is None:
        from chutes_sandbox import network

        netns_inode = netns_inode or network.netns_inode
        process_netns_inode = process_netns_inode or network.process_netns_inode
    probe = failing_probe()
    container = f"sbx-{session['sandbox_id']}"
    try:
        result = await podman.run(
            "container", "inspect", container, timeout=PROBE_SECONDS
        )
        (document,) = json.loads(result.stdout) if result.rc == 0 else [None]
        pid = int(document["State"]["Pid"])
        container_id = str(document["Id"])
        config_path = str(document["OCIConfigPath"])
    except Exception as exc:  # noqa: BLE001 - an unread container fails every value
        logger.warning("the begin probe could not read the container back: %s", exc)
        return probe
    if bind is not None:
        bind(container_id)
    sentry = probe["sentry"]
    status = _status(proc_root, pid)
    sentry["seccomp"] = _seccomp(status.get("Seccomp"))
    sentry["no_new_privs"] = 1 if status.get("NoNewPrivs") == "1" else 0
    uids = status.get("Uid", "").split()
    uid_base = session["boundary"]["slot"]["uid_base"]
    if len(uids) >= 2 and uids[0] == uids[1] == str(uid_base):
        sentry["uid"] = "slot"
    others = runsc_processes(proc_root, container_id)
    if in_slot_cgroup(_cgroup_of(proc_root, pid), key) and all(
        in_slot_cgroup(_cgroup_of(proc_root, other), key) for other in others
    ):
        sentry["cgroup"] = "slot"
    slot_netns = netns_inode(key, netns_dir=netns_dir)
    if slot_netns is not None and slot_netns == process_netns_inode(
        pid, proc_root=str(proc_root)
    ):
        sentry["netns"] = "slot"
    try:
        if read_config is not None:
            config = read_config(config_path)
        else:
            config = json.loads(Path(config_path).read_text("utf-8"))
        masks = oci_masks(config)
        masks_signed = ss.gvisor_masks_sha256(masks) == (
            session["oci_runtime"]["masks_sha256"]
        )
    except (OSError, ValueError, TypeError, KeyError, ss.SessionError) as exc:
        logger.warning("the begin probe could not read the OCI config's masks: %s", exc)
        masks, masks_signed = [], False
    try:
        result = await podman.run(
            "exec",
            PROBE_USER,
            container,
            passthrough=[
                *PROBE_HELPER_ARGV,
                "sh",
                "-c",
                PROBE_SCRIPT,
                "probe",
                *masks,
            ],
            timeout=PROBE_SECONDS,
        )
        inside = parse_inside(result.stdout.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - an inside probe that did not run fails
        logger.warning("the begin probe's inside check did not run: %s", exc)
        inside = dict(probe["inside"])
    if not masks_signed:
        inside["masks_empty"] = False
    probe["inside"] = inside
    if not ss.runtime_probe_passes(probe):
        logger.warning("the begin probe does not pass: %s", json.dumps(probe))
    return probe


ProbeFunction = Callable[[], Awaitable[dict]]

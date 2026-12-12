"""The sandbox's resources.

The TD must expose at least 4 CPUs and ``MemTotal >= app.memory_bytes + 4 GiB`` (CPU 0 and the
4 GiB ``chutes-control.slice`` reserve stay the control plane's), else ``resources_failed``.
The parent cgroup ``/sys/fs/cgroup/chutes-sandboxes/<id>`` carries ``memory.max``,
``memory.swap.max = 0``, ``cpu.max``, ``cpuset.cpus = 1-3`` and ``pids.max``; its two leaves are
``pull`` (the image pull) and ``helpers`` (every later podman process, joined by the wrapper in
``chutes_sandboxd.podman`` before exec). The container sits under the parent
(``--cgroup-parent``). Every value is read back.

``resources_readback`` builds the session's ``resources`` block from
what the TD reads back: ``cpu.max`` (``quota_millis``, ``period_us``), ``cpuset.cpus``,
``memory.max``, ``memory.swap.max`` and ``pids.max`` from the sandbox cgroup, the store's mount
(``storage.readback_storage``) and, in scratch mode, the scratch filesystem's size; with the
code's constants (the control reserve, sandboxd's output caps and request limits). Any value
other than the runtime policy's is ``ReadbackMismatch``. Session v4 adds
``storage.quota_bytes``, null on an isolated shape (``ss.resources_v4``).

A shared slot (``Slot``, from ``chutes_sandbox.member``'s slot table) keeps
the same cgroup path with the class's controls (``slot_controls``): ``cpuset.cpus`` is the slot's
CPU group, ``cpu.max`` its class quota, ``memory.max``, ``memory.swap.max = 0`` and ``pids.max``
the class's, and the ``io`` controller is enabled with the default ``io.weight`` written and
read back for every slot (equal weights). ``memory.max`` is a slot's only memory bound: its
``memory.high`` is written ``max`` and read back (``slot_controls``), so a workload that passes its
class's memory meets the slot's OOM killer at once, as under Docker. A ``memory.high`` at 7/8 of
``memory.max`` would keep heavy disk writes from meeting the slot's OOM killer (a small slot held
40-45% of its memory dirty or under writeback), but with no swap a memory overrun is then
throttled for minutes instead of killed (a 1,088 MiB one-allocation hog about 225 s under runc, a
1 MiB-step leak more than 20 min). The cause of the write kills is controlled
instead: the member's dirty page limits (``MEMBER_DIRTY_BYTES``, ``MEMBER_DIRTY_BACKGROUND_BYTES``;
``apply_dirty_limits``, written and read back at the member's claim) keep a slot's dirty and
writeback pages a small share of its memory, so reclaim at ``memory.max`` always finds clean page
cache. ``memory.high`` and the dirty limits are not in the session's ``resources`` block (like
``io.weight``). The container's own flags follow (``--cpus`` as the class's fraction,
``--cpuset-cpus`` the group). ``slot_resources_readback`` builds a shared
session's block (``ss.slot_resources``: the shape's control reserve, the group and class, the
slot's project quota as read back by ``storage.readback_slot_storage``).

A gVisor slot (``Slot.oci_runtime`` ``gvisor``): its cgroup's ``pids.max`` (and the container's
``--pids-limit``) is the host limit ``ss.gvisor_host_pids`` of the class's ``pids_max``, because
the Sentry, the gofer and the systrap stubs are host tasks of the slot (measured: 33-39 idle plus
about 2.0 per workload task); the session's ``resources.pids_max`` stays the class's (the
module's gVisor session rule) and ``oci_runtime.host_pids_max`` names the host limit.
``slot_resources_readback`` reads the host limit back and reports the class's. The control
reserve is the member session version's (``member_version``; every claim is a member v2, whose
reserve carries ``SLOT_EGRESS_BYTES_V2``).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import CHILD_CGROUPS, SANDBOX_CGROUP_BASE, sandbox_cgroup
from chutes_sandboxd.store import INLINE_STREAM_BYTES, STORED_STREAM_BYTES
from chutes_sandboxd.upload import UPLOAD_EXPANDED_MAX_BYTES, UPLOAD_MAX_MEMBERS

from . import storage
from .errors import ReadbackMismatch, ResourcesFailed
from .host import Host, mem_total_bytes

CONTROL_RESERVE_BYTES = 4 * 1024**3
REQUIRED_CPUS = 4
CONTROLLERS = ("cpu", "cpuset", "memory", "pids")
SUBTREE = "+cpu +cpuset +memory +pids"
# A shared slot also takes the io controller, every slot with the same default weight.
SLOT_CONTROLLERS = CONTROLLERS + ("io",)
SLOT_SUBTREE = "+cpu +cpuset +io +memory +pids"
IO_WEIGHT = "default 100"
CPUSET = "1-3"
# CPU 0 is the control plane's (the app's cpuset is 1-3).
CONTROL_CPUS = "0"
CPU_PERIOD_US = 100000
# sandboxd's request bounds (chutes_sandboxd: exec timeouts, upload body and expansion).
EXEC_TIMEOUT_MAX_SECONDS = 86400
UPLOAD_BODY_MAX_BYTES = 64 * 1024**2


@dataclass(frozen=True)
class Slot:
    """A shared slot as the slot table assigned it: its index, class and CPU group (canonical
    cpuset text), with the identifiers that follow from the index.
    """

    index: int
    slot_class: str
    cpuset: str
    # The member's container runtime (fixed at its claim): ``runc`` or ``gvisor``.
    oci_runtime: str = ss.RUNC_RUNTIME

    @property
    def gvisor(self) -> bool:
        return self.oci_runtime == ss.GVISOR_RUNTIME

    @property
    def pids_limit(self) -> int:
        """The slot cgroup's ``pids.max`` and the container's ``--pids-limit``: the class's, or
        a gVisor slot's host limit."""
        pids_max = self.runtime["app"]["pids_max"]
        return ss.gvisor_host_pids(pids_max) if self.gvisor else pids_max

    @property
    def port(self) -> int:
        return ss.slot_port(self.index)

    @property
    def uid_base(self) -> int:
        return ss.slot_uid_base(self.index)

    @property
    def project_quota_id(self) -> int:
        return ss.slot_project_quota_id(self.index)

    @property
    def id_map(self) -> str:
        return ss.slot_id_map(self.index)

    @property
    def runtime(self) -> dict:
        return ss.RUNTIME_POLICIES_V3[self.slot_class]

    def block(self) -> dict:
        """The session's ``boundary.slot``."""
        return ss.slot_block(self.index, self.slot_class)


def controls(runtime: Mapping[str, Any], cpuset: str = CPUSET) -> dict[str, str]:
    app = runtime["app"]
    return {
        "memory.max": str(app["memory_bytes"]),
        "memory.swap.max": "0",
        "cpu.max": f"{app['cpu_millis'] * CPU_PERIOD_US // 1000} {CPU_PERIOD_US}",
        "cpuset.cpus": cpuset,
        "pids.max": str(app["pids_max"]),
    }


# A slot's ``memory.high``, read back: no throttle below ``memory.max`` (the module docstring).
SLOT_MEMORY_HIGH = "max"


def slot_controls(slot: Slot) -> dict[str, str]:
    """A shared slot's cgroup controls: the class's, on its CPU group, with the io weight (a
    gVisor slot's ``pids.max`` the host limit, ``Slot.pids_limit``) and ``memory.high`` ``max``
    (``memory.max`` is the slot's only memory bound)."""
    return {
        **controls(slot.runtime, slot.cpuset),
        "memory.high": SLOT_MEMORY_HIGH,
        "pids.max": str(slot.pids_limit),
        "io.weight": IO_WEIGHT,
    }


# The member's dirty page limits, written at a shared member's claim and read back
# (``apply_dirty_limits``). The kernel holds the dirty and writeback pages of every cgroup to its
# share of these (a cgroup's limit is the bytes scaled by its memory over the member's), so a heavy
# writer in a small slot is paced at the disk's speed with a few MiB in flight, and reclaim at the
# slot's ``memory.max`` always finds clean page cache (the module docstring).
MEMBER_DIRTY_BYTES = 64 * 1024**2
MEMBER_DIRTY_BACKGROUND_BYTES = 16 * 1024**2
DIRTY_SYSCTLS = (
    ("dirty_bytes", MEMBER_DIRTY_BYTES),
    ("dirty_background_bytes", MEMBER_DIRTY_BACKGROUND_BYTES),
)


def apply_dirty_limits(host: Host) -> dict[str, int]:
    """A shared member's ``vm.dirty_bytes`` and ``vm.dirty_background_bytes`` (``DIRTY_SYSCTLS``,
    under ``host.paths.sysctl_vm``), written then read back; returns what was read back.
    ResourcesFailed when a write fails, ReadbackMismatch when a value reads back otherwise (a
    byte limit set makes the kernel ignore its ratio, so the bytes are the limits in force).
    """
    directory = host.paths.sysctl_vm
    try:
        for name, value in DIRTY_SYSCTLS:
            _write(directory / name, str(value))
    except OSError as exc:
        raise ResourcesFailed(f"vm dirty limits could not be set: {exc}") from exc
    observed: dict[str, int] = {}
    try:
        for name, _ in DIRTY_SYSCTLS:
            observed[name] = int(_read(directory / name))
    except (OSError, ValueError) as exc:
        raise ReadbackMismatch(f"vm dirty limits are unreadable: {exc}") from exc
    wanted = dict(DIRTY_SYSCTLS)
    if observed != wanted:
        raise ReadbackMismatch(f"vm dirty limits read back {observed}, wanted {wanted}")
    return observed


def _cpus_flag(millis: int) -> str:
    """podman's ``--cpus`` for a quota in millis: ``3`` for 3000, ``0.25`` for 250."""
    whole, fraction = divmod(millis, 1000)
    if not fraction:
        return str(whole)
    return f"{whole}.{fraction:03d}".rstrip("0")


def container_resource_args(
    runtime: Mapping[str, Any], cpuset: str = CPUSET, *, pids_limit: int | None = None
) -> list[str]:
    """``pids_limit``: a gVisor slot's host limit (``ss.gvisor_host_pids``), else the class's."""
    app = runtime["app"]
    memory = str(app["memory_bytes"])
    return [
        f"--cpus={_cpus_flag(app['cpu_millis'])}",
        f"--cpuset-cpus={cpuset}",
        f"--memory={memory}",
        f"--memory-swap={memory}",
        f"--pids-limit={app['pids_max'] if pids_limit is None else pids_limit}",
    ]


def check_shape(host: Host, runtime: Mapping[str, Any]) -> dict:
    cpus = host.cpus()
    if cpus < REQUIRED_CPUS:
        raise ResourcesFailed(f"the TD exposes {cpus} CPUs, fewer than {REQUIRED_CPUS}")
    memory = mem_total_bytes(host.paths.meminfo)
    needed = runtime["app"]["memory_bytes"] + CONTROL_RESERVE_BYTES
    if memory < needed:
        raise ResourcesFailed(f"MemTotal {memory} is below {needed}")
    return {"cpus": cpus, "mem_total_bytes": memory}


def _write(path: Path, value: str) -> None:
    path.write_text(value)


def _read(path: Path) -> str:
    return path.read_text().strip()


def prepare_cgroups(
    host: Host,
    sandbox_id: str,
    runtime: Mapping[str, Any],
    *,
    slot: Slot | None = None,
) -> dict:
    """Create the sandbox cgroup and its leaves; return the read-back values. ``sandbox_id`` is
    the object key (a prepared slot's token). ``slot``: a shared slot (its class's controls
    on its CPU group, and the io weight), a cold or a prepared one."""
    root = host.paths.cgroup_root
    base = root / SANDBOX_CGROUP_BASE
    parent = sandbox_cgroup(sandbox_id, root)
    needed, subtree = (
        (CONTROLLERS, SUBTREE) if slot is None else (SLOT_CONTROLLERS, SLOT_SUBTREE)
    )
    try:
        available = set(_read(root / "cgroup.controllers").split())
        if not set(needed) <= available:
            raise ResourcesFailed("required cgroup v2 controllers are unavailable")
        _write(root / "cgroup.subtree_control", subtree)
        base.mkdir(exist_ok=True)
        _write(base / "cgroup.subtree_control", subtree)
        parent.mkdir(exist_ok=False)
        _write(parent / "cpuset.mems", _read(root / "cpuset.mems.effective"))
        wanted = controls(runtime) if slot is None else slot_controls(slot)
        for name, value in wanted.items():
            _write(parent / name, value)
        _write(parent / "cgroup.subtree_control", subtree)
        for child in CHILD_CGROUPS:
            (parent / child).mkdir(exist_ok=False)
    except ResourcesFailed:
        raise
    except OSError as exc:
        raise ResourcesFailed(f"cgroup setup failed: {exc}") from exc
    return readback_cgroups(host, sandbox_id, runtime, slot=slot)


def readback_cgroups(
    host: Host,
    sandbox_id: str,
    runtime: Mapping[str, Any],
    *,
    slot: Slot | None = None,
) -> dict:
    parent = sandbox_cgroup(sandbox_id, host.paths.cgroup_root)
    wanted = controls(runtime) if slot is None else slot_controls(slot)
    try:
        observed = {name: _read(parent / name) for name in wanted}
    except OSError as exc:
        raise ReadbackMismatch(f"the cgroup controls are unreadable: {exc}") from exc
    if "io.weight" in observed:
        # io.weight lists the default first and any per-device weight after it.
        observed["io.weight"] = observed["io.weight"].splitlines()[0].strip()
    if observed != wanted:
        raise ReadbackMismatch(f"cgroup controls read back {observed}, wanted {wanted}")
    for child in CHILD_CGROUPS:
        if not (parent / child).is_dir():
            raise ReadbackMismatch(f"cgroup leaf {child} is missing")
    return {"cgroup": str(parent), **observed}


def _cpu_max(value: str) -> tuple[int, int]:
    """``cpu.max`` ``"<quota_us> <period_us>"`` as integers (``max`` has no quota)."""
    quota, _, period = value.partition(" ")
    if not quota.isdigit() or not period.isdigit():
        raise ReadbackMismatch(f"cpu.max reads back as {value!r}")
    return int(quota), int(period)


def resources_readback(
    host: Host, sandbox_id: str, runtime: Mapping[str, Any], storage_mode: str
) -> dict:
    """An isolated session's ``resources`` block, built from the values read back now: the
    cgroup controls (``readback_cgroups``), the store's mount (``storage.readback_storage``) and,
    in scratch mode, the scratch filesystem's ``f_blocks * f_frsize``. ReadbackMismatch unless
    it equals ``ss.resources_v4`` of ``runtime`` (v3's block with ``storage.quota_bytes``
    null)."""
    observed = readback_cgroups(host, sandbox_id, runtime)
    stored = storage.readback_storage(host, sandbox_id, runtime)
    if stored["storage_mode"] != storage_mode:
        raise ReadbackMismatch(
            f"the store reads back as {stored['storage_mode']}, not {storage_mode}"
        )
    quota_us, period_us = _cpu_max(observed["cpu.max"])
    scratch_total = (
        storage.scratch_total_bytes(host) if storage_mode == "scratch" else None
    )
    try:
        block = {
            "control_reserve": {
                "cpus": CONTROL_CPUS,
                "memory_bytes": CONTROL_RESERVE_BYTES,
            },
            "cpu": {
                "cpuset": observed["cpuset.cpus"],
                "period_us": period_us,
                "quota_millis": quota_us * 1000 // period_us,
            },
            "limits": {
                "exec_timeout_max_seconds": EXEC_TIMEOUT_MAX_SECONDS,
                "upload_body_max_bytes": UPLOAD_BODY_MAX_BYTES,
                "upload_expanded_max_bytes": UPLOAD_EXPANDED_MAX_BYTES,
                "upload_members_max": UPLOAD_MAX_MEMBERS,
            },
            "memory": {
                "max_bytes": int(observed["memory.max"]),
                "swap_max_bytes": int(observed["memory.swap.max"]),
            },
            "output": {
                "inline_bytes": INLINE_STREAM_BYTES,
                "stored_bytes": STORED_STREAM_BYTES,
            },
            "pids_max": int(observed["pids.max"]),
            "storage": {
                "mode": stored["storage_mode"],
                "quota_bytes": None,
                "scratch_total_bytes": scratch_total,
                "tmpfs_bytes": stored["tmpfs_bytes"],
            },
        }
        expected = ss.resources_v4(runtime, scratch_total_bytes=scratch_total)
    except (ValueError, ZeroDivisionError, ss.SessionError) as exc:
        raise ReadbackMismatch(f"the resources do not read back: {exc}") from exc
    if quota_us * 1000 % period_us or block != expected:
        raise ReadbackMismatch(
            f"the resources read back as {block}, the policy's are {expected}"
        )
    return block


def slot_resources_readback(
    host: Host,
    sandbox_id: str,
    slot: Slot,
    platform: Mapping[str, Any],
    *,
    member_version: int,
) -> dict:
    """A shared slot's session ``resources`` block from the values read back now: the slot's
    cgroup controls, its store's project quota (``storage.readback_slot_storage``) and the
    scratch filesystem's size, with the shape's control reserve of the member session's version
    (``platform``: the chosen ``platform-shapes.json`` row; ``member_version``: 1 or 2).
    ReadbackMismatch unless it equals ``ss.slot_resources`` for the slot's class and CPU group (a
    gVisor slot's ``pids.max`` reads back as its host limit, and the block names the class's).
    """
    runtime = slot.runtime
    row = ss.shape_v4(platform["tee_type"], platform["machine_type"])
    observed = readback_cgroups(host, sandbox_id, runtime, slot=slot)
    stored = storage.readback_slot_storage(
        host,
        sandbox_id,
        slot.index,
        runtime,
        inode_limit=ss.slot_inode_limit(row, slot.slot_class),
    )
    quota_us, period_us = _cpu_max(observed["cpu.max"])
    scratch_total = storage.scratch_total_bytes(host)
    try:
        block = {
            "control_reserve": {
                "cpus": row["control_cpus"],
                "memory_bytes": ss.shape_reserved_memory_bytes(
                    platform["tee_type"],
                    platform["machine_type"],
                    member_version=member_version,
                ),
            },
            "cpu": {
                "cpuset": observed["cpuset.cpus"],
                "period_us": period_us,
                "quota_millis": quota_us * 1000 // period_us,
            },
            "limits": {
                "exec_timeout_max_seconds": EXEC_TIMEOUT_MAX_SECONDS,
                "upload_body_max_bytes": UPLOAD_BODY_MAX_BYTES,
                "upload_expanded_max_bytes": UPLOAD_EXPANDED_MAX_BYTES,
                "upload_members_max": UPLOAD_MAX_MEMBERS,
            },
            "memory": {
                "max_bytes": int(observed["memory.max"]),
                "swap_max_bytes": int(observed["memory.swap.max"]),
            },
            "output": {
                "inline_bytes": INLINE_STREAM_BYTES,
                "stored_bytes": STORED_STREAM_BYTES,
            },
            "pids_max": (
                runtime["app"]["pids_max"]
                if slot.gvisor and int(observed["pids.max"]) == slot.pids_limit
                else int(observed["pids.max"])
            ),
            "storage": {
                "mode": stored["storage_mode"],
                "quota_bytes": stored["quota_bytes"],
                "scratch_total_bytes": scratch_total,
                "tmpfs_bytes": stored["tmpfs_bytes"],
            },
        }
        expected = ss.slot_resources(
            platform["tee_type"],
            platform["machine_type"],
            slot.slot_class,
            cpuset=slot.cpuset,
            scratch_total_bytes=scratch_total,
            member_version=member_version,
        )
    except (ValueError, ZeroDivisionError, ss.SessionError) as exc:
        raise ReadbackMismatch(f"the slot's resources do not read back: {exc}") from exc
    if quota_us * 1000 % period_us or block != expected:
        raise ReadbackMismatch(
            f"the slot's resources read back as {block}, the class's are {expected}"
        )
    return block


def remove_cgroups(host: Host, sandbox_id: str) -> None:
    """The leaves, any child podman made (its ``conmon`` cgroup), the parent."""
    parent = sandbox_cgroup(sandbox_id, host.paths.cgroup_root)
    try:
        made = sorted(
            child
            for child in parent.iterdir()
            if child.is_dir() and child.name not in CHILD_CGROUPS
        )
    except OSError:
        made = []
    for path in (*(parent / child for child in CHILD_CGROUPS), *made, parent):
        try:
            host.rmdir(path)
        except OSError:
            pass


def work_event_counters(host_cgroup_root: Path, sandbox_id: str) -> dict:
    """The sandbox's cgroup event counters: ``oom_kill`` (memory.events) and ``max``
    (pids.events). Missing files read as 0."""
    parent = sandbox_cgroup(sandbox_id, host_cgroup_root)
    counters = {"oom_kill": 0, "pids_max": 0}
    for name, key, field in (
        ("memory.events", "oom_kill", "oom_kill"),
        ("pids.events", "max", "pids_max"),
    ):
        try:
            for line in (parent / name).read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] == key:
                    counters[field] = int(parts[1])
        except (OSError, ValueError):
            pass
    return counters

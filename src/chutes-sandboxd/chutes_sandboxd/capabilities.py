"""sandboxd's own capabilities.

sandboxd runs as root. ``CAP_SYS_RESOURCE`` exempts a process's writes from an ext4 project's hard
limits (the kernel's ``ignore_hardlimit``), so with it a shared slot's outputs and spooled uploads,
which sandboxd writes into the slot's store, would pass the slot's quota. sandboxd itself uses it
for nothing but the ``oom_score_adj`` floor below (no rlimit above its unit's, no quota setup). At the start of
``main``, before any thread exists, it drops the capability from its own effective, permitted and
inheritable sets (``drop_sys_resource``) and refuses to serve if it still holds it; the kernel then
holds its own writes to the slot's quota.

A Docker-like OOM victim: sandboxd's podman processes (``podman exec``, ``cp``, ``start`` and the ``conmon`` they start) run at
``oom_score_adj`` -1000 (``podman.HELPER_OOM_SCORE_ADJ``), so the slot's OOM killer takes a workload
process, never the API's helper, and the containers are created at 0 (``--oom-score-adj=0``). A process
may lower its ``oom_score_adj`` without ``CAP_SYS_RESOURCE`` only down to its ``oom_score_adj_min``, which
a privileged write sets: so before the drop sandboxd writes -1000 to its own (``set_oom_floor``, the
floor every child inherits), and after it raises its own back to 0 (``release_oom_score``, allowed
unprivileged; the floor stays), proving with one more unprivileged write of -1000 and back that a
helper's write will hold. sandboxd itself stays at 0: past its own ``MemoryMax`` the kernel still
ends it alone.

The bounding set keeps it, and the unit files are unchanged: every podman sandboxd runs is root
and takes the bounding set again at exec, so podman keeps the quota exemption for its small
state writes (its SQLite state DB and c/storage's JSON in the slot's store, which a slot the
workload has filled would otherwise refuse, and with them exec, file operations and the close's
kill). Capabilities are per thread: the drop needs the process's one thread, and every thread made
later (the executor's, aiohttp's) inherits the dropped sets. The agent reads the running unit's
effective capabilities back (``chutes_sandbox.launch.readback_sandboxd_capabilities``).
"""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
from typing import Callable

CAP_SYS_RESOURCE = 24
# ``_LINUX_CAPABILITY_VERSION_3``: two 32-bit words per set.
CAPABILITY_VERSION_3 = 0x20080522
STATUS_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapAmb")


class CapabilityError(RuntimeError):
    """sandboxd could not drop ``CAP_SYS_RESOURCE``, or still holds it."""


class _Header(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _Data(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def _libc_call(name: str) -> Callable:
    function = getattr(ctypes.CDLL(None, use_errno=True), name)

    def call(header, data) -> None:
        if function(ctypes.byref(header), data) != 0:
            error = ctypes.get_errno()
            raise OSError(error, f"{name}: {os.strerror(error)}")

    return call


def status_capabilities(text: str) -> dict[str, int]:
    """``/proc/<pid>/status``'s capability sets (``CapInh``, ``CapPrm``, ``CapEff``, ``CapBnd``,
    ``CapAmb``) as integers."""
    sets = {}
    for line in text.splitlines():
        name, _, value = line.partition(":")
        if name.startswith("Cap") and value.strip():
            sets[name] = int(value.strip(), 16)
    return sets


def holds(sets: dict[str, int], capability: int = CAP_SYS_RESOURCE) -> bool:
    """Whether any of the process's own sets (not the bounding set) has ``capability``; a set
    missing from ``sets`` counts as holding it."""
    return any((sets.get(name, -1) >> capability) & 1 for name in STATUS_FIELDS)


def drop_sys_resource(
    *,
    capget: Callable | None = None,
    capset: Callable | None = None,
    task_dir: Path = Path("/proc/self/task"),
    status: Path = Path("/proc/self/status"),
) -> dict[str, int]:
    """Drop ``CAP_SYS_RESOURCE`` from this process's effective, permitted and inheritable sets
    (its ambient set follows), keeping the bounding set, then read ``status`` back; returns the
    read-back sets. CapabilityError when the process has more than one thread, when the calls
    fail or when the read-back still holds it."""
    tasks = os.listdir(task_dir)
    if len(tasks) != 1:
        raise CapabilityError(
            f"the capability is dropped before any thread starts ({len(tasks)} exist)"
        )
    capget = capget or _libc_call("capget")
    capset = capset or _libc_call("capset")
    header = _Header(CAPABILITY_VERSION_3, 0)
    data = (_Data * 2)()
    word, bit = divmod(CAP_SYS_RESOURCE, 32)
    try:
        capget(header, data)
        for field in ("effective", "permitted", "inheritable"):
            setattr(data[word], field, getattr(data[word], field) & ~(1 << bit))
        capset(header, data)
    except OSError as exc:
        raise CapabilityError(f"CAP_SYS_RESOURCE could not be dropped: {exc}") from exc
    sets = status_capabilities(status.read_text())
    if holds(sets):
        raise CapabilityError("sandboxd still holds CAP_SYS_RESOURCE")
    return sets


OOM_SCORE_ADJ = Path("/proc/self/oom_score_adj")
OOM_FLOOR = -1000


def _write_oom_score(value: int, path: Path) -> None:
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, str(value).encode("ascii"))
    finally:
        os.close(fd)


def set_oom_floor(*, path: Path = OOM_SCORE_ADJ) -> None:
    """Before ``drop_sys_resource``: this process's ``oom_score_adj`` (and, written with
    ``CAP_SYS_RESOURCE``, its ``oom_score_adj_min``) to ``OOM_FLOOR``. CapabilityError when the
    write fails."""
    try:
        _write_oom_score(OOM_FLOOR, path)
    except OSError as exc:
        raise CapabilityError(f"oom_score_adj {OOM_FLOOR} could not be set: {exc}") from exc


def release_oom_score(*, path: Path = OOM_SCORE_ADJ) -> int:
    """After ``drop_sys_resource``: this process's own ``oom_score_adj`` back to 0, then the
    floor proven without the capability (``OOM_FLOOR`` written and 0 again); returns the value
    read back (0). CapabilityError when a write fails or the read-back is not 0."""
    try:
        _write_oom_score(0, path)
        _write_oom_score(OOM_FLOOR, path)
        _write_oom_score(0, path)
        value = int(path.read_text().strip())
    except (OSError, ValueError) as exc:
        raise CapabilityError(f"the oom_score_adj floor does not hold: {exc}") from exc
    if value != 0:
        raise CapabilityError(f"sandboxd's oom_score_adj reads back {value}, not 0")
    return value

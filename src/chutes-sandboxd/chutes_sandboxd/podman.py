"""The one podman subprocess wrapper for a sandbox.

Every podman process the agent or sandboxd starts for a sandbox goes through this module:

* it carries the sandbox's storage flags (``--root``, ``--runroot``, ``--tmpdir``, the
  overlay driver and the cgroupfs manager) on every call, so the image and the writable layer
  live in the sandbox's own store (TD-memory tmpfs or the encrypted scratch);
* the child writes its own pid into the sandbox's leaf cgroup (``pull`` for the image pull,
  ``helpers`` for create, start, exec, cp, inspect and kill) before it execs podman, so memory a
  host-side copier instantiates (tmpfs pages written by ``podman cp``) is charged inside the
  sandbox's ``memory.max``;
* it passes a fixed, minimal environment and never a credential, auth file or
  ``--tls-verify=false``;
* a process that pulls an image also gets ``TMPDIR``, the sandbox's per-spawn
  staging directory on its own store filesystem, so podman stages compressed blobs there rather
  than in ``/var/tmp`` on the TD's RAM overlay root; ``image_copy_tmp_dir`` stays unset in the
  measured ``containers.conf`` (one static file cannot name a per-sandbox store);
* every other podman process gets ``TMPDIR`` too (``Podman.tmpdir``): podman takes
  an unset ``TMPDIR`` from ``image_copy_tmp_dir``, which an image-wide ``containers.conf.d``
  drop-in (loaded before ``CONTAINERS_CONF_OVERRIDE``) may point at a directory every slot
  shares, under no slot's quota, and ``podman cp -`` spools its whole input there. It is the
  store's ``temp`` (``<root>/tmp``, root-only: on the sandbox's tmpfs, or on the encrypted scratch
  under a shared slot's project), made with the store and gone with it; a process fed on its
  stdin gets a directory of its own inside it, removed when the process has ended, so a copy
  killed before its deferred delete leaves no spool file. ``podman start`` alone gets the
  sandbox's ``start_tmp`` on ``/run``: podman 5.7 bind-mounts a user-namespaced container's root
  on a mount point it makes in ``TMPDIR`` (``intermediate-mountpoint-<uid>.<n>``), which the
  container's own root user must reach, so that one directory is searchable by others (0711)
  and holds nothing else.

sandboxd's own helper program (``PUT /tar``'s expansion, ``chutes_sandboxd.upload``) starts
through ``spawn_helper`` the same way: it joins the sandbox's ``helpers`` leaf before exec, so the
expanded archive it writes is charged inside the sandbox's ``memory.max``. The OpenShell variant's
file copier (``chutes_sandboxd.rootcopy``) starts through ``spawn_helper`` and its blocking twin
``popen_helper`` with a bounding set of ``COPIER_CAPABILITIES`` only (``copier_bounding_drop``:
``CAP_SYS_RESOURCE`` among the dropped, so the slot's quota holds its writes), ``no_new_privs``, and
at ``HELPER_OOM_SCORE_ADJ``.

A shared member's slot keeps this store in scratch mode, under its own ext4 project quota, and reads
image layers from the member image store: the store's read-only bind-mount view
(``member_store_view``) is attached as an additional image store (``SHARED_STORAGE_OPTIONS`` and
``overlay.additionalimagestore``, on every call of that slot, the same way). The member image store
itself is a podman store of its own (``member_store_paths``) that only the agent writes; its podman
processes run without ``CAP_SYS_RESOURCE`` (``bounding_drop``), so the kernel holds their writes to
the store's project quota. So does the agent's ``podman create`` of a slot
(``chutes_sandbox.host.Host.slot_copy_podman``), which makes the slot's chowned image copy under the
per-slot-copy fallback: the copy is held to the slot's block and inode limits. Every other podman of
a slot keeps it: sandboxd's, which starts the container (the OCI runtime sets the container's
rlimits) and whose writes into the container's root pass through overlayfs, which lowers the
capability itself; and the agent's ``rm``, ``container exists`` and read-back ``inspect``
(``Host.podman``), which write podman's state (its SQLite state DB and c/storage's JSON, each
through a new file) in the slot's store and must work once the workload has filled the slot's
limits. sandboxd itself does not keep it (``capabilities``): its podman takes it again from the
bounding set at exec, except a put's copy into the container (``PUT /files``, ``PUT /tar``: ``podman
cp`` of a runc slot, a gVisor slot's extracting exec), which writes the workload's data (a bound
directory such as the slot's ``/tmp`` is written past overlayfs) and so runs without it
(``PUT_BOUNDING_DROP``): the kernel holds the copy to the slot's quota, and a copy that meets it
fails (``payload_too_large``). The slot project's room is checked first as the early refusal
(``app.Sandboxd._reserve_put``).

A gVisor slot (``chutes_sandboxd.oci_runtime``): every podman call of
the slot (create, start, exec, inspect, kill, rm, cp) carries the measured runtime's global flags
after the storage flags, ``--runtime=runsc`` and one ``--runtime-flag=`` per measured flag
(``GvisorRuntime.podman_flags``). Those two flags are refused anywhere else
(``FORBIDDEN_ARGUMENTS``), so a podman argument can never choose another runtime or flag; a runc
slot's calls carry neither.

A runc slot's ``podman exec`` (``chutes_sandboxd.oci_runtime``): sandboxd's execs, background
processes and log copiers carry one more global flag, ``--runtime-flag=chutes-exec=<token>``
(``spawn``'s ``exec_token``, a new token per call), which the measured runtime wrapper records
beside runc's own pid file, so sandboxd takes the exec's identity from it. Only ``spawn`` adds it,
only to ``exec``; a gVisor slot's execs carry it too, after the runtime's flags (its runsc-exec
records the token beside conmon's pid file as runc-exec does).

A created container's OCI spec (``created_spec``): podman 5.7.0 records it at create in the
store's SQLite state database (``<root>/db.sql``, table ``ContainerConfig``, the record's
``spec``) and writes the bundle's ``config.json`` from it only at init (``podman init``, or
``start``), so a created container's inspect has no ``OCIConfigPath`` (measured: config.json's
``linux.seccomp`` and ``/sys`` tmpfs mounts equal the recorded spec's). The build probe
(``tools/build_oci_runtimes.py``) and a gVisor slot's read-back before start
(``chutes_sandbox.container``) read it here, read-only, with the same strictness.

A direct ``subprocess``/``asyncio`` call to podman anywhere else in the sandbox packages fails a
static check (``tests/unit/sandbox/test_resources.py``).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Sequence

from .oci_runtime import exec_token_flag

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .oci_runtime import GvisorRuntime

PODMAN = "/usr/bin/podman"
RUN_ROOT = Path("/run/chutes-sandbox")
SCRATCH_ROOT = Path("/var/lib/containers/sbx")
CGROUP_ROOT = Path("/sys/fs/cgroup")
SANDBOX_CGROUP_BASE = "chutes-sandboxes"
CHILD_CGROUPS = ("pull", "helpers")
# A process fed on its stdin (``feed_stdin``) is written at most this much at a
# time, so the pipe transport never holds more of a body than one write.
FEED_WRITE_BYTES = 256 * 1024
# The measured containers.conf override: no default sysctls.
CONTAINERS_CONF = "/etc/chutes-sandbox/containers.conf"
# The only environment podman runs with (no proxy, credential or registry auth variable).
PODMAN_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "CONTAINERS_CONF_OVERRIDE": CONTAINERS_CONF,
}
FORBIDDEN_ARGUMENTS = (
    "--tls-verify=false",
    "--cert-dir",
    "--creds",
    "--authfile",
    "--privileged",
    "--env-file",
    # The OCI runtime and its flags come only from the measured runtime file
    # (``Podman.runtime``), never from an argument.
    "--runtime",
    "--runtime-flag",
)
# The member image store. Its directory on the encrypted scratch holds
# the podman root and each fill's staging directory (both under the store's project quota); its
# read-only bind-mount view is the only path a slot's podman is given.
MEMBER_STORE_NAME = "member-images"
# The storage options a shared slot's podman carries besides its additional image store. Any
# --storage-opt replaces every storage.conf option, so the overlay mount options are restated
# (nodev); the storage measurement (``tools/measure_shared_storage.py``) compares the slot's graph
# options with an isolated store's.
SHARED_STORAGE_OPTIONS = ("overlay.mountopt=nodev",)
IMAGE_STORE_OPTION = "overlay.additionalimagestore"
# A store's ``TMPDIR`` directories. ``<root>/tmp`` is the name podman's own
# ``image_copy_tmp_dir = "storage"`` uses under a graph root; ``start-tmp`` is in the sandbox's
# /run directory.
TEMP_DIRECTORY = "tmp"
START_TEMP_DIRECTORY = "start-tmp"
# podman 5's state database in a store's ``--root`` and its table of container records
# (``ID``, ``Name``, ``PodID``, ``JSON``; ``created_spec``).
STATE_DB = "db.sql"
STATE_TABLE = "ContainerConfig"
# The podman commands that hand a container's root to the OCI runtime.
ROOT_MOUNT_COMMANDS = ("start",)
# prctl(2): the capability bounding set.
PR_CAPBSET_READ = 23
PR_CAPBSET_DROP = 24
CAP_SYS_RESOURCE = 24
# A put's copy into the container: ``podman cp`` of a runc slot's
# ``PUT /files`` and ``PUT /tar``, a gVisor slot's extracting exec. It writes the workload's data,
# so it runs without CAP_SYS_RESOURCE and the kernel holds it to the slot's quota; podman's
# other commands (exec, inspect, kill, the close's) keep the capability for their state writes.
PUT_BOUNDING_DROP = (CAP_SYS_RESOURCE,)
# The variant's file copier keeps only what a root copy needs: ownership (CAP_CHOWN, CAP_FOWNER,
# CAP_FSETID) and access (CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH); every other capability leaves its
# bounding set (``copier_bounding_drop``), and it runs with no new privileges.
CAP_CHOWN = 0
CAP_DAC_OVERRIDE = 1
CAP_DAC_READ_SEARCH = 2
CAP_FOWNER = 3
CAP_FSETID = 4
COPIER_CAPABILITIES = (
    CAP_CHOWN,
    CAP_DAC_OVERRIDE,
    CAP_DAC_READ_SEARCH,
    CAP_FOWNER,
    CAP_FSETID,
)
CAP_LAST_CAP_PATH = Path("/proc/sys/kernel/cap_last_cap")
PR_SET_NO_NEW_PRIVS = 38
# A Docker-like OOM victim: sandboxd's podman processes, and the conmon each starts, run at this
# oom_score_adj, so the slot's OOM killer never takes the API's helper (a podman exec helper
# killed would end the exec with signal 9) but a workload process; the container itself is created
# at 0 (``--oom-score-adj=0``, which runc applies to the container's init and every exec, and runsc
# to its sandbox and gofer). The child writes it before exec, without CAP_SYS_RESOURCE: sandboxd
# set the floor (``capabilities.set_oom_floor``).
HELPER_OOM_SCORE_ADJ = -1000
OOM_SCORE_ADJ_PATH = "/proc/self/oom_score_adj"


@dataclass(frozen=True)
class StoragePaths:
    mode: str
    root: Path
    runroot: Path
    tmpdir: Path
    mountpoint: Path | None  # the tmpfs mount in tmpfs mode, else None
    # A pull's TMPDIR: inside the tmpfs mount, or beside the root on the encrypted scratch.
    staging: Path
    # A shared slot's read-only view of the member image store, else None.
    image_store: Path | None = None
    # ``podman start``'s TMPDIR, searchable by others (0711), in the sandbox's /run
    # directory; None for a store no container starts in (the member image store).
    start_tmp: Path | None = None

    @property
    def temp(self) -> Path:
        """The TMPDIR of every podman process but a pull's and ``podman start``'s:
        root-only, inside the store (on the sandbox's tmpfs, or on the encrypted scratch under a
        shared slot's project), so it is made with the store and removed with it."""
        return self.root / TEMP_DIRECTORY


def member_store_dir(scratch_root: Path = SCRATCH_ROOT) -> Path:
    """The member image store's directory on the encrypted scratch
    (``/var/lib/containers/member-images``, project id 999)."""
    return scratch_root.parent / MEMBER_STORE_NAME


def member_store_view(run_root: Path = RUN_ROOT) -> Path:
    """The read-only bind-mount view of the member image store's podman root."""
    return run_root / MEMBER_STORE_NAME / "view"


def member_store_paths(
    *, run_root: Path = RUN_ROOT, scratch_root: Path = SCRATCH_ROOT
) -> StoragePaths:
    """The member image store's own podman store (the agent's fills and evictions): its root
    and each fill's staging directory in the store directory on the encrypted scratch, its
    runroot and tmpdir on /run."""
    store = member_store_dir(scratch_root)
    base = run_root / MEMBER_STORE_NAME
    return StoragePaths(
        "scratch",
        store / "root",
        base / "runroot",
        base / "tmp",
        None,
        store / "staging",
    )


def storage_paths(
    key: str,
    mode: str,
    *,
    run_root: Path = RUN_ROOT,
    scratch_root: Path = SCRATCH_ROOT,
    image_store: Path | None = None,
) -> StoragePaths:
    """The per-sandbox podman store. tmpfs: root, runroot and tmpdir on the sandbox's
    tmpfs; scratch: the root on the encrypted scratch, runroot and tmpdir on /run. A pull's
    staging directory is on the store's filesystem in both modes. ``image_store`` (a shared
    slot, scratch mode only) is the member image store's read-only view. ``key`` is the
    sandbox's object key (``chutes_sandboxd.objects``): its sandbox id, or a prepared
    slot's token."""
    if image_store is not None and mode != "scratch":
        raise ValueError("a member image store is attached in scratch mode only")
    base = run_root / key
    if mode == "tmpfs":
        mount = base / "storage"
        return StoragePaths(
            mode,
            mount / "root",
            mount / "runroot",
            mount / "tmp",
            mount,
            mount / "staging",
            start_tmp=base / START_TEMP_DIRECTORY,
        )
    if mode == "scratch":
        return StoragePaths(
            mode,
            scratch_root / key,
            base / "runroot",
            base / "tmp",
            None,
            scratch_root / f"{key}.staging",
            image_store,
            start_tmp=base / START_TEMP_DIRECTORY,
        )
    raise ValueError(f"unknown storage mode {mode!r}")


def global_flags(paths: StoragePaths) -> list[str]:
    """The flags every podman invocation of this sandbox carries, sandboxd's included; a
    shared slot's also attach the member image store's view."""
    flags = [
        f"--root={paths.root}",
        f"--runroot={paths.runroot}",
        f"--tmpdir={paths.tmpdir}",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
    ]
    if paths.image_store is not None:
        flags += [f"--storage-opt={option}" for option in SHARED_STORAGE_OPTIONS]
        flags.append(f"--storage-opt={IMAGE_STORE_OPTION}={paths.image_store}")
    return flags


def runtime_flags(runtime: GvisorRuntime | None) -> list[str]:
    """A gVisor slot's podman global flags (``GvisorRuntime.podman_flags``); none for runc."""
    return [] if runtime is None else runtime.podman_flags()


class StateRecordError(ValueError):
    """A store's state database does not hold exactly the expected container's record; the
    message says what it holds."""


def created_spec(root: Path, container_id: str, name: str, runtime: str) -> dict:
    """The OCI spec podman recorded at create (the module docstring) for the container ``name``
    whose id is ``container_id`` (``podman container inspect``'s ``.Id``), in the store whose
    ``--root`` is ``root``. The state database ``<root>/db.sql`` is opened read-only (nothing is
    written to the store) and its ``ContainerConfig`` table must hold exactly one record, that
    container's (its ID and Name), created for OCI runtime ``runtime``; that record's ``spec`` is
    returned. StateRecordError otherwise."""
    database = Path(root) / STATE_DB
    if not database.is_file():
        raise StateRecordError(f"the store has no state database {database}")
    try:
        with closing(
            sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
        ) as connection:
            rows = connection.execute(
                f"SELECT ID, Name, JSON FROM {STATE_TABLE}"
            ).fetchall()
    except sqlite3.Error as exc:
        raise StateRecordError(f"the store's state database: {exc}") from exc
    if len(rows) != 1:
        raise StateRecordError(f"the store holds {len(rows)} containers, not one")
    ((row_id, row_name, raw),) = rows
    if row_id != container_id or row_name != name:
        raise StateRecordError(
            f"the store's container record is {row_name!r} ({row_id}), not its own"
            f" ({name!r}, {container_id})"
        )
    try:
        record = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise StateRecordError(f"the container record is not JSON: {exc}") from exc
    if not isinstance(record, dict) or record.get("runtime") != runtime:
        raise StateRecordError(f"the container was not created for runtime {runtime}")
    spec = record.get("spec")
    if not isinstance(spec, dict):
        raise StateRecordError("the container record carries no OCI spec")
    return spec


def openshell_storage_paths(
    key: str,
    mode: str,
    *,
    run_root: Path = RUN_ROOT,
    scratch_root: Path = SCRATCH_ROOT,
) -> StoragePaths:
    """The OpenShell variant's per-sandbox Podman service store, beside the
    sandbox's own store on the same storage: in tmpfs mode inside the sandbox's tmpfs mount
    (``<mount>/openshell/{root,runroot,tmp}``), in scratch mode its root on the encrypted scratch
    (``<scratch>/<key>.openshell``) with runroot and tmpdir on /run. The workload's writable
    layer lands there, so it is held where the standard container's is."""
    own = storage_paths(key, mode, run_root=run_root, scratch_root=scratch_root)
    base = run_root / key
    if mode == "tmpfs":
        mount = own.mountpoint
        assert mount is not None
        return StoragePaths(
            mode,
            mount / "openshell" / "root",
            mount / "openshell" / "runroot",
            mount / "openshell" / "tmp",
            None,
            mount / "openshell" / "staging",
            start_tmp=base / START_TEMP_DIRECTORY,
        )
    return StoragePaths(
        mode,
        scratch_root / f"{key}.openshell",
        base / "openshell-runroot",
        base / "openshell-tmp",
        None,
        scratch_root / f"{key}.openshell.staging",
        start_tmp=base / START_TEMP_DIRECTORY,
    )


def sandbox_cgroup(key: str, cgroup_root: Path = CGROUP_ROOT) -> Path:
    """The sandbox's parent cgroup, ``/sys/fs/cgroup/chutes-sandboxes/<key>``, by its object key
    (the sandbox id, or a prepared slot's token)."""
    return cgroup_root / SANDBOX_CGROUP_BASE / key


@dataclass
class Result:
    rc: int
    stdout: bytes
    stderr: bytes


Spawner = Callable[..., Awaitable[asyncio.subprocess.Process]]


_PRCTL = None


def _prctl_function():
    """libc's ``prctl``, resolved once and in the parent: a child between fork and exec never
    loads or looks up a symbol (the loader's lock may be held by another thread at fork).
    """
    global _PRCTL
    if _PRCTL is None:
        _PRCTL = ctypes.CDLL(None, use_errno=True).prctl
    return _PRCTL


def copier_bounding_drop(last_cap: Path = CAP_LAST_CAP_PATH) -> tuple[int, ...]:
    """Every capability this kernel knows (0 to ``cap_last_cap``) but ``COPIER_CAPABILITIES``."""
    last = int(last_cap.read_text().strip())
    return tuple(cap for cap in range(last + 1) if cap not in COPIER_CAPABILITIES)


def drop_bounding_capabilities(capabilities: Sequence[int]) -> None:
    """Drop each capability from the calling process's bounding set and confirm it is gone
    (runs in a podman child before exec: root's exec then never regains it). Raises OSError.
    """
    function = _prctl_function()

    def prctl(option: int, argument: int) -> int:
        # prctl is variadic over unsigned long: pass every argument at that width.
        zero = ctypes.c_ulong(0)
        return function(
            ctypes.c_int(option), ctypes.c_ulong(argument), zero, zero, zero
        )

    for capability in capabilities:
        if prctl(PR_CAPBSET_DROP, capability) != 0:
            error = ctypes.get_errno()
            raise OSError(error, f"PR_CAPBSET_DROP {capability}: {os.strerror(error)}")
        if prctl(PR_CAPBSET_READ, capability) != 0:
            raise OSError(f"capability {capability} is still in the bounding set")


def _join_cgroup(
    procs: Path,
    drop: Sequence[int] = (),
    dropper: Callable[[Sequence[int]], None] = drop_bounding_capabilities,
    oom_score_adj: int | None = None,
    oom_path: str = OOM_SCORE_ADJ_PATH,
    no_new_privs: bool = False,
) -> Callable[[], None]:
    if (drop and dropper is drop_bounding_capabilities) or no_new_privs:
        _prctl_function()  # resolved here, in the parent
    score = None if oom_score_adj is None else str(int(oom_score_adj)).encode("ascii")

    def join() -> None:  # runs in the child between fork and exec
        with open(procs, "w") as handle:
            handle.write(str(os.getpid()))
        if score is not None:
            # a failed write fails the spawn (the child never execs)
            fd = os.open(oom_path, os.O_WRONLY)
            try:
                os.write(fd, score)
            finally:
                os.close(fd)
        if drop:
            dropper(tuple(drop))
        if no_new_privs:
            zero = ctypes.c_ulong(0)
            function = _prctl_function()
            if (
                function(
                    ctypes.c_int(PR_SET_NO_NEW_PRIVS),
                    ctypes.c_ulong(1),
                    zero,
                    zero,
                    zero,
                )
                != 0
            ):
                raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS")

    return join


class Podman:
    """podman for one sandbox: its storage flags and its cgroup leaves."""

    def __init__(
        self,
        key: str,
        storage_mode: str,
        *,
        run_root: Path = RUN_ROOT,
        scratch_root: Path = SCRATCH_ROOT,
        cgroup_root: Path = CGROUP_ROOT,
        binary: str = PODMAN,
        spawner: Spawner | None = None,
        popen=None,
        helper_spawner: Spawner | None = None,
        helper_popen=None,
        image_store: Path | None = None,
        paths: StoragePaths | None = None,
        bounding_drop: Sequence[int] = (),
        capability_dropper: Callable[
            [Sequence[int]], None
        ] = drop_bounding_capabilities,
        sandbox_id: str | None = None,
        runtime: GvisorRuntime | None = None,
    ):
        """``key``: the sandbox's object key (``chutes_sandboxd.objects``), which names its
        store and its cgroup: the sandbox id, or a prepared slot's token. ``sandbox_id``: the
        sandbox id that names the container (``sbx-<sandbox id>``), when the key is a slot
        token; by default the key itself. ``image_store``: a shared slot's view of the member
        image store. ``paths``: a store other than the sandbox's own (the member image
        store, whose podman runs in the cgroup of the sandbox it fills for).
        ``bounding_drop``: capabilities every podman process of this store runs without.
        ``runtime``: a gVisor slot's measured runtime, whose global flags every call
        carries; None for runc.
        """
        self.key = key
        self.sandbox_id = sandbox_id if sandbox_id is not None else key
        if paths is not None and image_store is not None:
            raise ValueError("a store given by its paths names its own image store")
        self.paths = paths or storage_paths(
            key,
            storage_mode,
            run_root=run_root,
            scratch_root=scratch_root,
            image_store=image_store,
        )
        self.cgroup = sandbox_cgroup(key, cgroup_root)
        self.binary = binary
        self._spawner = spawner or asyncio.create_subprocess_exec
        self._popen = popen
        self._helper_spawner = helper_spawner or asyncio.create_subprocess_exec
        self._helper_popen = helper_popen
        self._drop = tuple(bounding_drop)
        self._dropper = capability_dropper
        self.runtime = runtime
        # Every podman process of this store at this oom_score_adj (sandboxd's
        # ``HELPER_OOM_SCORE_ADJ`` for a workload or runner sandbox); None leaves the inherited one.
        self.oom_score_adj: int | None = None
        self.oom_path = OOM_SCORE_ADJ_PATH

    def _preexec(self, child: str, drop: Sequence[int] = ()) -> Callable[[], None]:
        return _join_cgroup(
            self.cgroup / child / "cgroup.procs",
            (*self._drop, *drop),
            self._dropper,
            self.oom_score_adj,
            self.oom_path,
        )

    @property
    def container(self) -> str:
        """``sbx-<sandbox id>``: the container is named by the sandbox id, never by a slot
        token."""
        return f"sbx-{self.sandbox_id}"

    def argv(
        self,
        *arguments: str,
        passthrough: Sequence[str] = (),
        exec_token: str | None = None,
    ) -> list[str]:
        """``podman <storage flags> [<runtime flags>] [<exec token flag>] <arguments>
        <passthrough>``: podman's own arguments are checked; ``passthrough`` (an exec'd program's
        argv, after the container name) is appended unchanged. A gVisor slot's calls carry its
        runtime's global flags (``runtime_flags``); an ``exec`` with ``exec_token`` carries
        ``--runtime-flag=chutes-exec=<token>`` (``oci_runtime.exec_token_flag``; a gVisor slot's
        too, which the runsc-exec wrapper records as runc-exec does).
        """
        for argument in arguments:
            if any(
                argument == bad or argument.startswith(bad + "=")
                for bad in FORBIDDEN_ARGUMENTS
            ):
                raise ValueError(f"podman argument {argument!r} is never used")
        token_flags: list[str] = []
        if exec_token is not None:
            if arguments[:1] != ("exec",):
                raise ValueError("an exec token goes on podman exec only")
            token_flags.append(exec_token_flag(exec_token))
        return [
            self.binary,
            *global_flags(self.paths),
            *runtime_flags(self.runtime),
            *token_flags,
            *arguments,
            *passthrough,
        ]

    def runsc(self, *arguments: str) -> list[str]:
        """A gVisor slot's ``runsc`` argv (``GvisorRuntime.runsc_argv``: podman's runsc state
        root and the measured flags), run with ``spawn_helper`` in the slot's ``helpers`` leaf.
        ValueError for a runc slot."""
        if self.runtime is None:
            raise ValueError("a runc slot runs no runsc")
        return self.runtime.runsc_argv(*arguments)

    def tmpdir(self, arguments: Sequence[str], *, staging: bool = False) -> Path:
        """The ``TMPDIR`` of ``podman <arguments>``, never podman's own default: a
        pull's (``staging``) is the sandbox's staging directory, ``podman start``'s its
        ``start_tmp``, every other process's the store's ``temp`` (the module docstring).
        """
        if staging:
            return self.paths.staging
        starts = bool(arguments) and arguments[0] in ROOT_MOUNT_COMMANDS
        if starts and self.paths.start_tmp is not None:
            return self.paths.start_tmp
        return self.paths.temp

    def environment(
        self,
        arguments: Sequence[str],
        *,
        staging: bool = False,
        tmpdir: Path | str | None = None,
    ) -> dict[str, str]:
        """The whole environment of ``podman <arguments>``: the fixed set and its ``TMPDIR``
        (``tmpdir``, by default ``self.tmpdir``)."""
        if tmpdir is None:
            tmpdir = self.tmpdir(arguments, staging=staging)
        return {**PODMAN_ENV, "TMPDIR": str(tmpdir)}

    async def spawn(
        self,
        *arguments: str,
        passthrough: Sequence[str] = (),
        child: str = "helpers",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        staging: bool = False,
        tmpdir: Path | str | None = None,
        bounding_drop: Sequence[int] = (),
        exec_token: str | None = None,
    ) -> asyncio.subprocess.Process:
        """Start podman in the sandbox's ``child`` cgroup (the child joins it before exec);
        ``staging``: an image pull, whose ``TMPDIR`` is the sandbox's staging directory;
        ``tmpdir``: this process's own ``TMPDIR`` (``run``'s, for a process fed on its stdin);
        ``bounding_drop``: capabilities this one process runs without, besides the store's
        (a put's copy: ``PUT_BOUNDING_DROP``); ``exec_token``: an exec's token (``argv``).
        """
        if child not in CHILD_CGROUPS:
            raise ValueError(f"unknown sandbox cgroup child {child!r}")
        env = self.environment(arguments, staging=staging, tmpdir=tmpdir)
        return await self._spawner(
            *self.argv(*arguments, passthrough=passthrough, exec_token=exec_token),
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            env=env,
            preexec_fn=self._preexec(child, bounding_drop),
            start_new_session=True,
        )

    def _helper_preexec(
        self,
        child: str,
        argv: Sequence[str],
        bounding_drop,
        oom_score_adj,
        no_new_privs: bool = False,
    ) -> Callable[[], None]:
        if child not in CHILD_CGROUPS:
            raise ValueError(f"unknown sandbox cgroup child {child!r}")
        if not argv or Path(argv[0]).name == "podman" or argv_contains_forbidden(argv):
            raise ValueError("spawn_helper never runs podman")
        return _join_cgroup(
            self.cgroup / child / "cgroup.procs",
            tuple(bounding_drop),
            self._dropper,
            oom_score_adj,
            self.oom_path,
            no_new_privs,
        )

    async def spawn_helper(
        self,
        argv: Sequence[str],
        *,
        child: str = "helpers",
        pass_fds: Sequence[int] = (),
        bounding_drop: Sequence[int] = (),
        oom_score_adj: int | None = None,
        no_new_privs: bool = False,
    ) -> asyncio.subprocess.Process:
        """One of sandboxd's own helper programs (never podman) in the sandbox's ``child``
        cgroup, joined before exec like podman's processes, with a fixed environment and only
        ``pass_fds`` inherited; stdin, stdout and stderr are pipes. ``bounding_drop``: the
        capabilities it runs without (the variant's copier: ``copier_bounding_drop()``);
        ``oom_score_adj``: written before exec (the copier: ``HELPER_OOM_SCORE_ADJ``, as
        podman's processes); ``no_new_privs``: set before exec (the copier); by default none of
        them, as before."""
        preexec = self._helper_preexec(
            child, argv, bounding_drop, oom_score_adj, no_new_privs
        )
        return await self._helper_spawner(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={"PATH": PODMAN_ENV["PATH"], "LANG": "C.UTF-8"},
            preexec_fn=preexec,
            start_new_session=True,
            pass_fds=tuple(pass_fds),
        )

    def popen_helper(
        self,
        argv: Sequence[str],
        *,
        child: str = "helpers",
        pass_fds: Sequence[int] = (),
        bounding_drop: Sequence[int] = (),
        oom_score_adj: int | None = None,
        no_new_privs: bool = False,
    ):
        """``spawn_helper``'s blocking twin, for worker-thread streaming (the variant copier's
        reads): the same cgroup, environment, descriptors and drops; stdin is /dev/null,
        stdout and stderr are pipes."""
        import subprocess

        preexec = self._helper_preexec(
            child, argv, bounding_drop, oom_score_adj, no_new_privs
        )
        factory = self._helper_popen or subprocess.Popen
        return factory(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PATH": PODMAN_ENV["PATH"], "LANG": "C.UTF-8"},
            preexec_fn=preexec,
            start_new_session=True,
            pass_fds=tuple(pass_fds),
        )

    def popen(
        self,
        *arguments: str,
        passthrough: Sequence[str] = (),
        child: str = "helpers",
        stdin=None,
    ):
        """A blocking podman process for worker-thread streaming (``podman cp`` tar reads and
        writes); the same flags, environment and cgroup leaf as ``spawn``."""
        import subprocess

        if child not in CHILD_CGROUPS:
            raise ValueError(f"unknown sandbox cgroup child {child!r}")
        factory = self._popen or subprocess.Popen
        return factory(
            self.argv(*arguments, passthrough=passthrough),
            stdin=stdin if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.environment(arguments),
            preexec_fn=self._preexec(child),
            start_new_session=True,
        )

    async def run(
        self,
        *arguments: str,
        passthrough: Sequence[str] = (),
        child: str = "helpers",
        input: bytes | None = None,
        feed: Sequence[Any] | None = None,
        stdin_fd: int | None = None,
        timeout: float | None = None,
        staging: bool = False,
        wrap_start: (
            Callable[[Callable[[], Awaitable[Any]]], Awaitable[Any]] | None
        ) = None,
        bounding_drop: Sequence[int] = (),
    ) -> Result:
        """Run podman to completion, its stdin ``input`` (bytes), ``feed`` (bytes-like pieces
        written in turn by ``feed_stdin``, never joined), ``stdin_fd`` (an open file descriptor,
        read by podman itself) or nothing; on timeout the process is killed and TimeoutError
        raised. A process fed on its stdin (``podman cp -`` spools it in ``TMPDIR``) runs with
        a directory of its own in the store's ``temp``, removed once the process has ended,
        however it ended. ``wrap_start``: the process is started by ``await
        wrap_start(start)`` (``start()`` spawns it), so a caller can start it inside a section
        of its own (sandboxd's internal execs). ``bounding_drop``: as ``spawn``'s.
        """
        if sum(item is not None for item in (input, feed, stdin_fd)) > 1:
            raise ValueError("podman takes one of input, feed and stdin_fd")
        if input is not None or feed is not None:
            stdin = asyncio.subprocess.PIPE
        elif stdin_fd is not None:
            stdin = stdin_fd
        else:
            stdin = asyncio.subprocess.DEVNULL
        fed = input is not None or feed is not None or stdin_fd is not None
        spool = self._spool_directory() if fed and not staging else None
        try:

            def start() -> Awaitable[Any]:
                return self.spawn(
                    *arguments,
                    passthrough=passthrough,
                    child=child,
                    stdin=stdin,
                    staging=staging,
                    tmpdir=spool,
                    bounding_drop=bounding_drop,
                )

            process = await (start() if wrap_start is None else wrap_start(start))
            try:
                stdout, stderr = await asyncio.wait_for(
                    (
                        process.communicate(input)
                        if feed is None
                        else feed_stdin(process, feed)
                    ),
                    timeout,
                )
            except (asyncio.TimeoutError, asyncio.CancelledError):
                _kill(process)
                await process.wait()
                raise
        finally:
            if spool is not None:
                shutil.rmtree(spool, ignore_errors=True)
        return Result(process.returncode, stdout, stderr)

    def _spool_directory(self) -> str | None:
        """A fresh root-only directory in the store's ``temp`` for one process, or None when
        ``temp`` cannot take one (the process then runs with ``temp`` itself). Named by a
        string, never a pathlib path, whose parts would be interned for the process's life
        (one name per upload)."""
        try:
            return tempfile.mkdtemp(prefix="stdin-", dir=self.paths.temp)
        except OSError:
            return None


async def feed_stdin(process, pieces: Sequence[Any]) -> tuple[bytes, bytes]:
    """``communicate`` for a body sandboxd already holds: each piece is written
    through a ``memoryview`` at most ``FEED_WRITE_BYTES`` at a time, each write drained before
    the next, while stdout and stderr are read; then stdin is closed and the process awaited.
    No piece is copied or joined: beyond the pieces themselves the pipe transport holds at most
    one write. A piece with ``chunks`` (a shared slot's spooled body, ``spool.SpooledBody``) is
    read back ``FEED_WRITE_BYTES`` at a time. A process that stops reading (a broken pipe) is fed
    no more; its status and stderr say why."""

    def writes(piece):
        if callable(getattr(piece, "chunks", None)):
            yield from piece.chunks(FEED_WRITE_BYTES)
            return
        view = memoryview(piece).cast("B")
        for at in range(0, len(view), FEED_WRITE_BYTES):
            yield view[at : at + FEED_WRITE_BYTES]

    async def write() -> None:
        try:
            for piece in pieces:
                for data in writes(piece):
                    process.stdin.write(data)
                    await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            process.stdin.close()

    _written, stdout, stderr = await asyncio.gather(
        write(), process.stdout.read(), process.stderr.read()
    )
    await process.wait()
    return stdout, stderr


def _kill(process: asyncio.subprocess.Process) -> None:
    try:
        process.kill()
    except ProcessLookupError:
        pass


def require_success(result: Result, what: str) -> Result:
    if result.rc != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[:300]
        raise PodmanError(f"{what} failed (rc={result.rc}): {detail}")
    return result


class PodmanError(RuntimeError):
    pass


def argv_contains_forbidden(argv: Sequence[str]) -> bool:
    return any(
        argument == bad or argument.startswith(bad + "=")
        for argument in argv
        for bad in FORBIDDEN_ARGUMENTS
    )


class ServicePodman(Podman):
    """The OpenShell variant's per-sandbox Podman service, as its client:
    ``podman --url unix://<socket>``, for the read-back's ``ps``/``inspect`` and the reference
    seccomp container while the service runs. A remote client takes no storage flag (the
    service owns its store), and runs in the sandbox's ``helpers`` leaf like every podman of the
    sandbox."""

    def __init__(self, key: str, storage_mode: str, socket: Path, **kwargs):
        kwargs.setdefault(
            "paths",
            openshell_storage_paths(
                key,
                storage_mode,
                run_root=kwargs.get("run_root", RUN_ROOT),
                scratch_root=kwargs.get("scratch_root", SCRATCH_ROOT),
            ),
        )
        super().__init__(key, storage_mode, **kwargs)
        self.socket = Path(socket)

    def argv(
        self,
        *arguments: str,
        passthrough: Sequence[str] = (),
        exec_token: str | None = None,
    ) -> list[str]:
        """``Podman.argv``'s form for the remote client. A service client takes no exec token
        (``spawn`` passes ``exec_token=None`` on every call)."""
        if exec_token is not None:
            raise ValueError("the variant's Podman service client takes no exec token")
        for argument in arguments:
            if any(
                argument == bad or argument.startswith(bad + "=")
                for bad in FORBIDDEN_ARGUMENTS
            ):
                raise ValueError(f"podman argument {argument!r} is never used")
        return [self.binary, f"--url=unix://{self.socket}", *arguments, *passthrough]

    def environment(self, arguments, *, staging=False, tmpdir=None) -> dict[str, str]:
        env = super().environment(arguments, staging=staging, tmpdir=tmpdir)
        env.pop("CONTAINERS_CONF_OVERRIDE", None)
        return env


class StorePodman(Podman):
    """The variant service's store, directly (no service): the grade handoff's ``diff``,
    ``commit``, ``save`` and ``volume export`` once the service and the gateway are stopped, and
    sandboxd's file operations on the workload. It reads the service's own ``storage.conf``,
    with the storage flags of ``openshell_storage_paths``,
    and names the service's read-only additional image stores (``image_stores``: the OpenShell
    images and the sandbox's own store with the task image) on its command line: with
    ``--root``/``--runroot`` given, podman does not apply ``storage.conf``'s
    ``additionalimagestores`` (the stopped workload's inspect would fail, its image not
    known). Any ``--storage-opt`` replaces ``storage.conf``'s options, so the overlay mount
    options are restated (``SHARED_STORAGE_OPTIONS``), as a shared slot's are."""

    def __init__(
        self,
        key: str,
        storage_mode: str,
        storage_conf: Path,
        *,
        image_stores: Sequence[Path] = (),
        **kwargs,
    ):
        kwargs.setdefault(
            "paths",
            openshell_storage_paths(
                key,
                storage_mode,
                run_root=kwargs.get("run_root", RUN_ROOT),
                scratch_root=kwargs.get("scratch_root", SCRATCH_ROOT),
            ),
        )
        super().__init__(key, storage_mode, **kwargs)
        self.storage_conf = Path(storage_conf)
        self.image_stores = tuple(Path(path) for path in image_stores)

    def argv(
        self,
        *arguments: str,
        passthrough: Sequence[str] = (),
        exec_token: str | None = None,
    ) -> list[str]:
        """``Podman.argv`` with the store's overlay options and image stores after the binary.
        The variant's store podman takes no exec token (``spawn`` passes
        ``exec_token=None`` on every call; its execs go through the gateway, no host-side root).
        """
        if exec_token is not None:
            raise ValueError("the variant's store podman takes no exec token")
        command = super().argv(*arguments, passthrough=passthrough)
        options = [f"--storage-opt={option}" for option in SHARED_STORAGE_OPTIONS]
        options += [
            f"--storage-opt={IMAGE_STORE_OPTION}={path}" for path in self.image_stores
        ]
        return [command[0], *options, *command[1:]]

    def environment(self, arguments, *, staging=False, tmpdir=None) -> dict[str, str]:
        env = super().environment(arguments, staging=staging, tmpdir=tmpdir)
        env["CONTAINERS_STORAGE_CONF"] = str(self.storage_conf)
        return env

"""The sandbox container's posture (created, not started).

The argv is fixed (``tests/fixtures/sandbox_podman_create_v1.json``): a private cgroup namespace
under the sandbox cgroup, a fixed uid/gid map, ten capabilities, ``no-new-privileges``, the
measured workload seccomp profile, the CPU device masks imported from
``chutes_agent.workload_masks`` (never copied), the sandbox network namespace with no DNS or
hosts file from podman and the measured constant ``resolv.conf``/``hosts`` bound read-only,
no image volumes, no healthcheck, no container log (``--log-driver=none``), the resource
flags, the request's user/workdir/env, and the idle command so the image ENTRYPOINT and HEALTHCHECK
never run: the workload init (below), for a runc container and a gVisor slot alike. Never
``--privileged``, a host namespace, ``--env-file``, a podman socket, a key, token or credential
mount, or any ``/run/chutes-*`` mount. The read-back (``podman inspect``) must equal the effective
process of ``sandbox_session.effective_process`` and the posture, else ``readback_mismatch``.

A shared slot (``resources.Slot``) is created with the same argv except its
own host uid and gid range, ``0:<1000000 + 65536 × index>:65536`` (no two slots share a host
uid, so no per-uid kernel object is shared), and its class's resource flags on its CPU group
(``--cpus`` the class's fraction, ``--cpuset-cpus`` the group); the read-back checks both. Its
podman carries the member image store's read-only view as an additional image store
(``Host.podman``'s ``image_store``), so the image's layers are never written by the slot.

The device policy is the workload's barrier to the TEE guest devices (``/dev/sev-guest``,
``/dev/tdx_guest``, ``/dev/tpm0``, ``/dev/tpmrm0``): ``--device`` and
``--privileged`` are refused, so podman gives the container only its default device set, and the
read-back of both postures requires ``HostConfig.Devices`` to be empty or null.

RLIMIT_CORE: the workload container is created with
``--ulimit=core=0:-1``, soft 0 and hard unlimited, and the read-back requires exactly that
``RLIMIT_CORE`` in ``HostConfig.Ulimits``. Without it the container inherits sandboxd's
``LimitCORE=0`` as its hard limit, and a workload, which has no ``CAP_SYS_RESOURCE``, cannot
run ``ulimit -c unlimited`` (custom-memory-heap-crash's ``solve.sh`` does, under ``set -e``). The
raised limit writes nothing: the TD's ``kernel.core_pattern`` is ``|/bin/false`` and
``fs.suid_dumpable`` is 0 (``roles/security/tasks/no-egress.yml``), a pipe pattern ignores
RLIMIT_CORE, and ``/bin/false`` reads none of the dump, so no core file exists anywhere in the TD
whatever the limit. If the pattern ever named a file, the dump would land in the crashing
process's own working directory inside its container, under that container's storage quota.
sandboxd keeps ``LimitCORE=0``; the runner posture sets no ulimit.

The init: a runc workload container's PID 1 is Harbor's own (its Docker
environment's ``sh -c "sleep infinity"``, the benchmark's reference), a shell that runs the idle
``sleep`` as its child and waits for it. The shell is the image's measured static busybox (the
pinned busybox-static's, ``ss.GVISOR_FILES_HELPER_PATH``, the gVisor slots' files helper; img-verify
checks it), bound read-only at ``/.chutes-init/sh`` and run as ``sh -c 'sleep infinity; exit $?'``:
busybox's sh would exec a last ``sleep`` (and so reap nothing), so the ``exit $?`` keeps it the
sleep's parent. Measured on podman 5.7.0 / runc 1.4.0 in this posture and on Docker 29.1.3 beside
Harbor's form on ubuntu:24.04 (dash), signal by signal, the two agree: every process re-parented
to PID 1 is reaped (the idle ``sleep`` as PID 1 reaped nothing, so ``qemu -daemonize``'s double
fork left a zombie that Terminal-Bench 2's install-windows-3.11 counted with ``pgrep``); TERM, HUP,
INT, USR1 and QUIT sent to PID 1 from inside are ignored (the shell handles none of them in its
pid namespace), so a workload cannot end its own container that way; the sleep killed ends the
container with the sleep's status (130 for INT, 143 for TERM, 137 for ``kill -9 -1``), which
closes the sandbox ``container_exited``. The read-back requires ``Path`` ``/.chutes-init/sh``,
``Args`` (and ``Config.Cmd``) ``["-c", "sleep infinity; exit $?"]``,
``Config.Entrypoint`` ``["/.chutes-init/sh"]``, no ``HostConfig.Init`` and the bind in ``Mounts``
(read-only); no signed posture key names the
init. sandboxd's begin sets both the shell and its ``sleep`` to oom_score_adj -1000
(``chutes_sandboxd.proctree.protect_main``). podman's ``--init`` family is refused; a runner has no
init bind.

**gVisor's init**: a gVisor slot's container
runs the same init, the same bind (``RUNC_INIT_BIND``) and entrypoint, with ``GVISOR_INIT_COMMAND``
``sh -c 'trap : HUP INT QUIT ... SYS 34 ... 64; sleep infinity; exit $?'`` (``GVISOR_INIT_SIGNALS``).
Measured on runsc release-20261116.0 (``GVISOR_FLAGS``; tests/host/test_gvisor_runsc_host.py): the
idle ``sleep`` as PID 1 left 22 zombies of 22 orphans, the shell reaps every one; but gVisor does not
give a container's PID 1 the protection Linux gives a pid namespace's init from a signal it does not
handle (runc's command under runsc ends on ``kill -TERM 1``, and a probe ended five-trap
gVisor inits with USR2, ALRM, PIPE and VTALRM), so the gVisor init handles with ``:`` every signal
whose default action ends or stops a process and that its shell can take (a handler, not an ignore:
the idle sleep it starts takes each signal's default action, so INT ends the container 130 and TERM
143, as under runc). Left as under Docker's runc only in that the kernel would drop them there:
``kill -KILL 1`` and STOP, which no handler can take, and signals 32 and 33, which glibc reserves (the
busybox shell cannot handle them); each still reaches a gVisor sandbox's PID 1. The
argument check requires exactly one init bind and the init entrypoint in a gVisor create, and the
read-back requires the same ``Path``, ``Args``, ``Config.Cmd`` and bind as a runc container's, with
gVisor's command.

Role ``runner`` (``runner-posture-v1``): a read-only root with a
writable ``/work`` tmpfs, no capabilities at all, ``no-new-privileges``, the same measured
seccomp profile, its own uid/gid range, the fixed entry ``/usr/local/bin/chutes-runner-td`` run as
the image's ``runner`` user in ``/work`` with the fixed environment (image and podman defaults
unset), and exactly one more bind: the SL-19 socket directory
``/run/chutes-sandbox/<id>/runner`` at ``/run/chutes-runner`` (read-only; sandboxd creates the
socket in it). The runner's process starts at ``begin``, as the container's main process.

A prepared slot's container is created at its start, named by its
sandbox id (``sbx-<sandbox id>``), in the cgroup and the network namespace its slot token names
(``key``: ``--cgroup-parent=/chutes-sandboxes/<token>``, ``--network=ns:/run/netns/sbx-<token>``)
and read back with the same key. A runner is always started cold: its key is its sandbox id.

A gVisor slot (``GvisorSlot``):
its podman carries the measured runtime's global flags (``chutes_sandboxd.oci_runtime``, never an
argument: ``--runtime`` and ``--runtime-flag`` are forbidden create flags), and its create argv
differs from a runc slot's in exactly these ways:

* the seccomp profile is the gVisor slots' own measured profile (``ss.GVISOR_SECCOMP_PROFILE_PATH``:
  the image's profile with ``clone``/``unshare`` refused EPERM under ``CLONE_NEWUSER`` and
  ``clone3`` ENOSYS);
* the masks are empty read-only tmpfs mounts (``workload_masks(..., form="tmpfs")``: runsc ignores
  ``--security-opt=mask=``), so no ``mask=`` element is admitted;
* the measured busybox's directory (``/etc/chutes-sandbox/bin``, the busybox alone, checked before
  the create) is bound read-only at ``/.chutes-sandbox``, so ``ss.GVISOR_FILES_HELPER_DESTINATION``
  sits on a mount point: renaming or unlinking the destination is EBUSY and nothing can be
  planted in it (a file bind protects the file, not its parent; files move by tar through
  exec: ``podman cp`` fails under runsc);
* the slot's own disk-backed directory (``storage.slot_tmp_dir``: in the slot's store, under its
  project quota) is bound at ``/tmp`` read-write (gVisor's default ``/tmp`` is its own
  tmpfs, charged to the slot's memory); ``check_arguments`` admits exactly that source;
* ``--pids-limit`` is the host limit ``ss.gvisor_host_pids`` of the class's ``pids_max`` (the
  Sentry, the gofer and the systrap stubs are host tasks of the slot; gVisor enforces no
  in-sandbox process limit, so reaching it ends the sandbox);
* its init's command is ``GVISOR_INIT_COMMAND`` (above); the init's bind sits beside the helper
  directory's and ``/tmp``'s.

Its read-back adds: ``.OCIRuntime`` is ``runsc``; the container's OCI spec as podman recorded it at
create (podman's ``Mounts`` lists binds only) holds exactly the expected tmpfs masks under ``/sys``,
each ``ro``, and a ``linux.seccomp`` whose canonical sha256 is the runtime file's
``seccomp_oci_sha256``. The read-back runs before start, and podman 5.7.0 writes the bundle's
``config.json`` (``.OCIConfigPath``) only at init, so a created container has none: the spec is
read from the slot store's state database (``chutes_sandboxd.podman.created_spec``, as the build
probe measures it: exactly one record, this container's id and name, created for runtime
``runsc``). The profile file is the runtime file's (its sha256);
``PidsLimit`` is the host limit; the binds are the two constant files, the helper directory
(read-only), the init's bind (read-only) and the ``/tmp`` directory (read-write); no layer of the
container's image has
``/.chutes-sandbox`` (``.GraphDriver.Data``: an image path there, a symlink above all, could
redirect the bind and be swapped later); and the posture group reads ``version:
"sandbox-posture-gvisor-v1"``, its other keys compared as a runc container's. A runc container
reads back with any OCI runtime but ``runsc``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import posixpath
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.oci_runtime import PODMAN_RUNTIME_NAME, GvisorRuntime
from chutes_sandboxd.podman import Podman, StateRecordError, created_spec
from chutes_sandboxd.proctree import kill_and_drain

from .errors import ReadbackMismatch, SessionFailed
from .network import netns_name
from .resources import CPUSET, Slot, container_resource_args

logger = logging.getLogger("chutes_sandbox.container")

UID_MAP = "0:200000:65536"
GID_MAP = "0:200000:65536"
CAPABILITIES = (
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
)
SECCOMP_PROFILE = "/etc/chutes-agent/workload-seccomp.json"
# No container log: conmon (started by sandboxd's ``podman start``, host root with
# ``CAP_SYS_RESOURCE``) would append PID 1's output to ``ctr.log`` in the store with no size cap,
# and a shared slot's project quota does not hold that writer. Nothing reads the log.
LOG_DRIVER = "none"
# A shared slot's container removal: its bound, and the part of it the slot's
# cgroup has to empty once it is killed.
SLOT_REMOVE_SECONDS = 60.0
SLOT_DRAIN_SECONDS = 10.0
HOSTNAME = "sandbox"
BIND_SOURCE_PREFIX = "/etc/chutes-sandbox/"
CONSTANT_BINDS = (
    ("/etc/chutes-sandbox/resolv.conf", "/etc/resolv.conf"),
    ("/etc/chutes-sandbox/hosts", "/etc/hosts"),
)
# The runner posture. Its own host range, so SL-19's peer check can tell the
# runner container's processes by uid.
RUNNER_UID_MAP = "0:300000:65536"
RUNNER_GID_MAP = "0:300000:65536"
RUNNER_UID_RANGE = range(300000, 300000 + 65536)
RUNNER_SOCKET_DIR = ss.RUNNER_SOCKET_PATH.rsplit("/", 1)[0]  # /run/chutes-runner
RUNNER_WORK_TMPFS = "/work:rw,mode=1777,nosuid,nodev"
RUNNER_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
USERNS_CLONE_SYSCTL = "kernel.unprivileged_userns_clone"
# The security role's no-core-dump
# sysctls (``roles/security``, re-applied by ``chutes-no-coredump.service`` after apport) must be
# in force before a container is created, as the user-namespace sysctl must.
CORE_PATTERN_SYSCTL = "kernel.core_pattern"
CORE_PATTERN = "|/bin/false"
SUID_DUMPABLE_SYSCTL = "fs.suid_dumpable"
SUID_DUMPABLE = "0"
# The workload's only rlimit flag: RLIMIT_CORE soft 0, hard unlimited (see the module docstring).
# podman 5.7.0 (the image's package) reads it back in ``HostConfig.Ulimits`` as
# ``{"Name": "RLIMIT_CORE", "Soft": 0, "Hard": -1}``: RLIM_INFINITY as Go's int64 -1 (measured).
CORE_ULIMIT = "core=0:-1"
CORE_ULIMIT_READBACK = {"Name": "RLIMIT_CORE", "Soft": 0, "Hard": -1}
# As under Docker, every container is created at oom_score_adj 0. sandboxd's podman processes and
# the conmon they start run at -1000 (``chutes_sandboxd.podman.HELPER_OOM_SCORE_ADJ``), so without
# the flag the container would inherit -1000; with it runc sets 0 on the container's init and on
# every exec (podman copies the container's process spec into each exec's) and runsc on its sandbox
# and gofer, so the slot's OOM killer takes a workload process. Read back from
# ``HostConfig.OomScoreAdj`` and, for a gVisor slot, from the recorded OCI spec's
# ``process.oomScoreAdj`` (present and 0).
OOM_SCORE_ADJ_FLAG = "--oom-score-adj=0"
# A runc workload container's init (the module docstring): the measured static
# busybox (= ss.GVISOR_FILES_HELPER_PATH; img-verify reads this line) bound read-only as the shell
# that runs and waits for the idle sleep; podman 5.7.0 reads it back as below (measured).
RUNC_INIT_PATH = "/etc/chutes-sandbox/bin/busybox"
RUNC_INIT_DESTINATION = "/.chutes-init/sh"
RUNC_INIT_BIND = f"--mount=type=bind,source={RUNC_INIT_PATH},destination={RUNC_INIT_DESTINATION},ro=true"
RUNC_INIT_COMMAND = ("-c", "sleep infinity; exit $?")
# A gVisor slot's container runs the same init with this command (the module docstring,
# "gVisor's init"): gVisor gives PID 1 no protection from a signal it does not handle, so the shell
# handles with ``:`` every signal whose default action ends or stops a process and that a handler can
# take (its children keep each default action). Not here: KILL and STOP (no handler
# takes them), CHLD, CONT, URG and WINCH (ignored by default), and 32 and 33, which glibc keeps for
# itself (its sigaction refuses them, so the busybox shell cannot handle them); 34 to 64 are
# SIGRTMIN to SIGRTMAX.
GVISOR_INIT_SIGNALS = tuple(
    (
        "HUP INT QUIT ILL TRAP ABRT BUS FPE USR1 SEGV USR2 PIPE ALRM TERM STKFLT TSTP TTIN TTOU"
        " XCPU XFSZ VTALRM PROF IO PWR SYS"
    ).split()
) + tuple(str(number) for number in range(34, 65))
GVISOR_INIT_COMMAND = (
    "-c",
    f"trap : {' '.join(GVISOR_INIT_SIGNALS)}; sleep infinity; exit $?",
)
INIT_DIR = posixpath.dirname(RUNC_INIT_DESTINATION)
# Mount flags only ever given in their ``=`` form (the two-token form is refused).
TWO_TOKEN_MOUNT_FLAGS = ("--mount", "--tmpfs")
FORBIDDEN_FLAGS = (
    "--privileged",
    "--pid=host",
    "--network=host",
    "--net=host",
    "--userns=host",
    "--env-file",
    "--volume",
    "-v",
    "--secret",
    "--device",
    "--device-cgroup-rule",
    "--gpus",
    "--ipc=host",
    "--uts=host",
    "--cgroupns=host",
    # The runtime is podman's global flag from the measured runtime file, never a create's.
    "--runtime",
    "--runtime-flag",
)
# A gVisor slot: the helper directory's destination and the /tmp bind's destination.
GVISOR_HELPER_DIR_DESTINATION = posixpath.dirname(ss.GVISOR_FILES_HELPER_DESTINATION)
GVISOR_TMP_DESTINATION = "/tmp"


@dataclass(frozen=True)
class GvisorSlot:
    """A gVisor slot's create and read-back inputs: the measured runtime file and the slot's
    disk-backed ``/tmp`` source (``storage.slot_tmp_dir``)."""

    runtime: GvisorRuntime
    tmp_source: str
    # The helper directory as this process reads it (the bind source's host path; tests: a
    # fake tree's), by default the runtime file's helper's directory.
    helper_dir: Path | None = None

    @property
    def seccomp_profile(self) -> str:
        return str(self.runtime.seccomp_profile)

    @property
    def helper_source(self) -> str:
        """The bind source: the runtime file's helper's directory (``/etc/chutes-sandbox/bin``)."""
        return posixpath.dirname(str(self.runtime.files_helper))

    def binds(self) -> tuple[tuple[str, str, bool], ...]:
        """``(source, destination, read_only)`` of the two binds a gVisor create adds: the
        helper's directory at ``/.chutes-sandbox`` (the destination is the mount
        point) and the slot's ``/tmp``."""
        return (
            (self.helper_source, GVISOR_HELPER_DIR_DESTINATION, True),
            (self.tmp_source, GVISOR_TMP_DESTINATION, False),
        )

    def check_helper_dir(self) -> None:
        """The helper directory holds the helper alone, a regular file, and neither is a symlink
        (whatever else it held would be visible in every gVisor slot); SessionFailed otherwise.
        """
        directory = (
            self.helper_dir if self.helper_dir is not None else Path(self.helper_source)
        )
        name = posixpath.basename(str(self.runtime.files_helper))
        try:
            if not stat.S_ISDIR(os.lstat(directory).st_mode):
                raise SessionFailed(
                    f"the gVisor helper directory {directory} is not one"
                )
            entries = sorted(os.listdir(directory))
            helper = os.lstat(Path(directory) / name)
        except OSError as exc:
            raise SessionFailed(
                f"the gVisor helper directory is unreadable: {exc}"
            ) from exc
        if entries != [name] or not stat.S_ISREG(helper.st_mode):
            raise SessionFailed(
                f"the gVisor helper directory holds {entries}, not the helper {name} alone"
            )

    def bind_arguments(self) -> list[str]:
        return [
            f"--mount=type=bind,source={source},destination={destination}"
            + (",ro=true" if read_only else "")
            for source, destination, read_only in self.binds()
        ]

    def host_pids(self, runtime: Mapping[str, Any]) -> int:
        return ss.gvisor_host_pids(runtime["app"]["pids_max"])


def container_name(sandbox_id: str) -> str:
    return f"sbx-{sandbox_id}"


def process_args(process: Mapping[str, Any]) -> list[str]:
    args = []
    if process.get("user") is not None:
        args.append(f"--user={process['user']}")
    if process.get("workdir") is not None:
        args.append(f"--workdir={process['workdir']}")
    env = process.get("env") or {}
    for name in sorted(env):
        args.append(f"--env={name}={env[name]}")
    return args


def id_maps(slot: Slot | None) -> tuple[str, str]:
    """``(uid_map, gid_map)``: the fixed isolated map, or a shared slot's own range."""
    if slot is None:
        return UID_MAP, GID_MAP
    return slot.id_map, slot.id_map


def create_arguments(
    sandbox_id: str,
    reference: str,
    process: Mapping[str, Any],
    runtime: Mapping[str, Any],
    masks: Sequence[str],
    *,
    slot: Slot | None = None,
    key: str | None = None,
    gvisor: GvisorSlot | None = None,
) -> list[str]:
    """The ``podman create`` arguments after the global storage flags (``slot``: a shared
    slot's uid map, class and CPU group). The container is named by the sandbox id; its cgroup
    parent and network namespace by the object key ``key`` (a prepared slot's token), by
    default the sandbox id. ``gvisor``: a gVisor slot (the module docstring; shared only, with
    ``masks`` in the tmpfs form)."""
    if gvisor is not None and slot is None:
        raise SessionFailed("a gVisor container is a shared slot's")
    uid_map, gid_map = id_maps(slot)
    cpuset = CPUSET if slot is None else slot.cpuset
    key = sandbox_id if key is None else key
    seccomp = SECCOMP_PROFILE if gvisor is None else gvisor.seccomp_profile
    pids_limit = None if gvisor is None else gvisor.host_pids(runtime)
    arguments = [
        "create",
        f"--name={container_name(sandbox_id)}",
        f"--hostname={HOSTNAME}",
        f"--cgroup-parent=/chutes-sandboxes/{key}",
        "--cgroupns=private",
        "--restart=no",
        "--pull=never",
        f"--uidmap={uid_map}",
        f"--gidmap={gid_map}",
        "--cap-drop=ALL",
        "--cap-add=" + ",".join(CAPABILITIES),
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={seccomp}",
        *masks,
        f"--network=ns:/run/netns/{netns_name(key)}",
        "--dns=none",
        "--no-hosts",
        *(
            f"--mount=type=bind,source={source},destination={destination},ro=true"
            for source, destination in CONSTANT_BINDS
        ),
        *(gvisor.bind_arguments() if gvisor is not None else ()),
        RUNC_INIT_BIND,
        "--image-volume=ignore",
        "--no-healthcheck",
        f"--log-driver={LOG_DRIVER}",
        *container_resource_args(runtime, cpuset, pids_limit=pids_limit),
        f"--ulimit={CORE_ULIMIT}",
        OOM_SCORE_ADJ_FLAG,
        *process_args(process),
        f"--entrypoint={RUNC_INIT_DESTINATION}",
        reference,
        *(GVISOR_INIT_COMMAND if gvisor is not None else RUNC_INIT_COMMAND),
    ]
    check_arguments(arguments, gvisor=gvisor)
    return arguments


def runner_socket_dir(run_root: Path | str, sandbox_id: str) -> str:
    """The host directory sandboxd puts the SL-19 socket in, bound at ``/run/chutes-runner``."""
    return f"{run_root}/{sandbox_id}/runner"


def runner_create_arguments(
    sandbox_id: str,
    reference: str,
    runtime: Mapping[str, Any],
    masks: Sequence[str],
    *,
    socket_dir: str,
) -> list[str]:
    """The runner container's ``podman create`` arguments (``runner-posture-v1``)."""
    arguments = [
        "create",
        f"--name={container_name(sandbox_id)}",
        f"--hostname={HOSTNAME}",
        f"--cgroup-parent=/chutes-sandboxes/{sandbox_id}",
        "--cgroupns=private",
        "--restart=no",
        "--pull=never",
        f"--uidmap={RUNNER_UID_MAP}",
        f"--gidmap={RUNNER_GID_MAP}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={SECCOMP_PROFILE}",
        *masks,
        f"--network=ns:/run/netns/{netns_name(sandbox_id)}",
        "--dns=none",
        "--no-hosts",
        *(
            f"--mount=type=bind,source={source},destination={destination},ro=true"
            for source, destination in CONSTANT_BINDS
        ),
        f"--mount=type=bind,source={socket_dir},destination={RUNNER_SOCKET_DIR},ro=true",
        "--read-only",
        f"--tmpfs={RUNNER_WORK_TMPFS}",
        "--image-volume=ignore",
        "--no-healthcheck",
        *container_resource_args(runtime),
        OOM_SCORE_ADJ_FLAG,
        f"--user={ss.RUNNER_USER}",
        f"--workdir={ss.RUNNER_WORKDIR}",
        "--unsetenv-all",
        f"--env=PATH={RUNNER_PATH}",
        *(
            f"--env={name}={ss.RUNNER_PROCESS_ENV[name]}"
            for name in sorted(ss.RUNNER_PROCESS_ENV)
        ),
        f"--entrypoint={ss.RUNNER_ARGV[0]}",
        reference,
    ]
    check_arguments(arguments, runner_bind=(socket_dir, RUNNER_SOCKET_DIR))
    if any(argument.startswith("--cap-add") for argument in arguments):
        raise SessionFailed("a runner container has no capabilities")
    return arguments


def check_arguments(
    arguments: Sequence[str],
    *,
    runner_bind: tuple[str, str] | None = None,
    gvisor: GvisorSlot | None = None,
) -> None:
    """Refuse a forbidden flag or a bind source outside the measured constant files; in role
    ``runner`` exactly one more bind, ``runner_bind`` (source, destination), is allowed. The
    only rlimit flag allowed is the workload's ``--ulimit=core=0:-1``, never in role ``runner``.
    A gVisor slot (``gvisor``): exactly one busybox bind (read-only) and exactly one
    ``/tmp`` bind of the slot's own directory (read-write), the only bind source admitted outside
    ``/etc/chutes-sandbox/``; the gVisor profile and no other; no ``--security-opt=mask=`` (the
    masks are tmpfs mounts); exactly one ``--pids-limit``, the host limit.
    podman's ``--init`` family is refused; the one bind under ``/.chutes-init`` is
    ``RUNC_INIT_BIND``, at most once, never in role ``runner`` (``create_arguments`` gives a runc
    workload exactly one; a gVisor create must have exactly one, and the init's
    entrypoint). The two-token ``--mount
    <spec>`` and ``--tmpfs <dir>`` forms (whose destination this check would not read) and
    ``--rootfs`` (in any form) are refused, so every mount is read in its ``=`` form.
    """
    runner_binds = 0
    gvisor_binds = {bind: 0 for bind in (gvisor.binds() if gvisor else ())}
    unread = [
        a
        for a in arguments
        if a in TWO_TOKEN_MOUNT_FLAGS or a == "--rootfs" or a.startswith("--rootfs=")
    ]
    if unread:
        raise SessionFailed(
            f"podman create mount forms this check does not read {unread!r}"
        )
    init_flags = [a for a in arguments if a.startswith("--init")]
    if init_flags:
        raise SessionFailed(f"podman create's init flags {init_flags!r}")
    init_mounts = [a for a in arguments if _under_init_dir(_mount_destination(a))]
    if init_mounts and (runner_bind is not None or init_mounts != [RUNC_INIT_BIND]):
        raise SessionFailed(f"podman create's init mounts {init_mounts!r}")
    for argument in arguments:
        if any(
            argument == bad or argument.startswith(bad + "=") for bad in FORBIDDEN_FLAGS
        ):
            raise SessionFailed(f"forbidden podman create flag {argument!r}")
        if argument == "--ulimit" or argument.startswith("--ulimit="):
            if runner_bind is not None or argument != f"--ulimit={CORE_ULIMIT}":
                raise SessionFailed(f"forbidden podman create flag {argument!r}")
        if argument.startswith("--mount=") and "type=bind" in argument:
            fields = argument[len("--mount=") :].split(",")
            options = dict(item.split("=", 1) for item in fields if "=" in item)
            source = options.get("source", options.get("src", ""))
            destination = options.get("destination", options.get("dst", ""))
            if runner_bind is not None and (source, destination) == runner_bind:
                runner_binds += 1
                continue
            read_only = options.get("ro") == "true" or "ro" in fields
            if gvisor is not None and (source, destination, read_only) in gvisor_binds:
                gvisor_binds[(source, destination, read_only)] += 1
                continue
            if not source.startswith(BIND_SOURCE_PREFIX) or source.startswith(
                "/run/chutes"
            ):
                raise SessionFailed(
                    f"bind source {source!r} is outside {BIND_SOURCE_PREFIX}"
                )
            if destination in (
                GVISOR_HELPER_DIR_DESTINATION,
                GVISOR_TMP_DESTINATION,
            ) or destination.startswith(GVISOR_HELPER_DIR_DESTINATION + "/"):
                raise SessionFailed(f"a bind at {destination} is a gVisor slot's only")
    for required in ("--image-volume=ignore", "--no-healthcheck", "--cap-drop=ALL"):
        if required not in arguments:
            raise SessionFailed(f"podman create lacks {required}")
    if runner_bind is None and list(arguments).count(f"--ulimit={CORE_ULIMIT}") != 1:
        raise SessionFailed(f"podman create lacks exactly one --ulimit={CORE_ULIMIT}")
    oom = [a for a in arguments if a == "--oom-score-adj" or a.startswith("--oom-score-adj=")]
    if oom != [OOM_SCORE_ADJ_FLAG]:
        raise SessionFailed(f"podman create has exactly one {OOM_SCORE_ADJ_FLAG}")
    if runner_bind is not None and runner_binds != 1:
        raise SessionFailed("a runner container has exactly one runner socket bind")
    if gvisor is not None:
        _check_gvisor_arguments(arguments, gvisor, gvisor_binds)


def _under_init_dir(destination: str | None) -> bool:
    """Whether a mount destination is ``/.chutes-init`` or a path under it."""
    if not destination:
        return False
    path = posixpath.normpath(destination).lstrip("/")
    return path == INIT_DIR.lstrip("/") or path.startswith(INIT_DIR.lstrip("/") + "/")


def _mount_destination(argument: str) -> str | None:
    """The destination of a ``--mount=`` (any type) or ``--tmpfs=`` argument, else None."""
    if argument.startswith("--tmpfs="):
        return argument[len("--tmpfs=") :].split(":", 1)[0]
    if not argument.startswith("--mount="):
        return None
    fields = argument[len("--mount=") :].split(",")
    options = dict(item.split("=", 1) for item in fields if "=" in item)
    return options.get("destination", options.get("dst", options.get("target")))


def _check_gvisor_arguments(
    arguments: Sequence[str], gvisor: GvisorSlot, binds: Mapping[tuple, int]
) -> None:
    if any(count != 1 for count in binds.values()):
        raise SessionFailed(
            "a gVisor create has exactly one helper directory bind (read-only) and one /tmp"
            " bind"
        )
    seccomp = [a for a in arguments if a.startswith("--security-opt=seccomp=")]
    if seccomp != [f"--security-opt=seccomp={gvisor.seccomp_profile}"]:
        raise SessionFailed("a gVisor create carries the gVisor seccomp profile only")
    if any(a.startswith("--security-opt=mask=") for a in arguments):
        raise SessionFailed("a gVisor create masks with tmpfs mounts, never mask=")
    if len([a for a in arguments if a.startswith("--pids-limit=")]) != 1:
        raise SessionFailed("a gVisor create has exactly one --pids-limit")
    # gVisor's init, exactly as the create gives it
    entrypoints = [a for a in arguments if a.startswith("--entrypoint")]
    if list(arguments).count(RUNC_INIT_BIND) != 1 or entrypoints != [
        f"--entrypoint={RUNC_INIT_DESTINATION}"
    ]:
        raise SessionFailed(
            "a gVisor create has exactly one init bind and the init's entrypoint"
        )


def require_no_unprivileged_userns(path: Path) -> None:
    """The sandbox-node role's sysctl drop-in must be in force before a
    container is created, else ``readback_mismatch``. With unprivileged user namespaces
    allowed, a container process (uid 0 or any other) gets a capable nested namespace; a
    kernel without the key, or any value but 0, is refused."""
    try:
        value = path.read_text("ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ReadbackMismatch(f"{USERNS_CLONE_SYSCTL} is unreadable: {exc}") from exc
    if value != "0":
        raise ReadbackMismatch(f"{USERNS_CLONE_SYSCTL} reads {value!r}, not 0")


def require_no_core_dumps(core_pattern: Path, suid_dumpable: Path) -> None:
    """Refuse (``readback_mismatch``, nothing created) unless ``kernel.core_pattern`` reads
    exactly ``|/bin/false`` and ``fs.suid_dumpable`` reads ``0`` (fail closed, as
    ``require_no_unprivileged_userns``). The workload's ``--ulimit=core=0:-1`` writes nothing only
    while the pattern pipes to ``/bin/false``: a pattern apport (or anything else) put back would
    hand a workload's crash to a root helper inside the member. An unreadable file is
    refused too."""
    for path, name, wanted in (
        (core_pattern, CORE_PATTERN_SYSCTL, CORE_PATTERN),
        (suid_dumpable, SUID_DUMPABLE_SYSCTL, SUID_DUMPABLE),
    ):
        try:
            value = path.read_text("ascii").rstrip("\n")
        except (OSError, UnicodeDecodeError) as exc:
            raise ReadbackMismatch(f"{name} is unreadable: {exc}") from exc
        if value != wanted:
            raise ReadbackMismatch(f"{name} reads {value!r}, not {wanted!r}")


def workload_masks(sys_root: Path, *, form: str = "mask") -> list[str]:
    """The CPU masks (``form``: ``"mask"``, or ``"tmpfs"`` for a gVisor slot)."""
    from chutes_agent.workload_masks import workload_mask_args

    return workload_mask_args("cpu", sys_root=str(sys_root), form=form)


def mask_destinations(masks: Sequence[str]) -> list[str]:
    """A gVisor container's tmpfs mask destinations, sorted (``ss.gvisor_masks_sha256``)."""
    from chutes_agent.workload_masks import tmpfs_mask_destinations

    return tmpfs_mask_destinations(masks)


async def create_container(
    podman: Podman,
    sandbox_id: str,
    reference: str,
    process: Mapping[str, Any],
    runtime: Mapping[str, Any],
    masks: Sequence[str],
    *,
    runner_socket: str | None = None,
    slot: Slot | None = None,
    key: str | None = None,
    gvisor: GvisorSlot | None = None,
) -> None:
    """``runner_socket`` (the SL-19 socket directory) is given exactly for role ``runner``;
    ``slot`` for a shared slot (never a runner); ``key``: the object key of a prepared slot,
    never with ``runner_socket`` (a runner is always started cold, in an isolated VM).
    ``gvisor``: a gVisor slot, whose ``podman`` carries that runtime's global flags.
    """
    if runner_socket is not None:
        if slot is not None or gvisor is not None:
            raise SessionFailed("a runner never takes a shared slot")
        if key not in (None, sandbox_id):
            raise SessionFailed("a runner container is keyed by its sandbox id")
        arguments = runner_create_arguments(
            sandbox_id, reference, runtime, masks, socket_dir=runner_socket
        )
    else:
        if (gvisor is None) != (getattr(podman, "runtime", None) is None):
            raise SessionFailed(
                "a gVisor create's podman carries that runtime, only it"
            )
        if gvisor is not None:
            gvisor.check_helper_dir()
        arguments = create_arguments(
            sandbox_id,
            reference,
            process,
            runtime,
            masks,
            slot=slot,
            key=key,
            gvisor=gvisor,
        )
    result = await podman.run(*arguments, timeout=120)
    if result.rc != 0:
        raise create_failure(result.rc, result.stderr)


# podman's text for EDQUOT (c/storage's chown of a per-slot copy: "error during chown:
# storage-chown-by-maps: lchown <path>: disk quota exceeded: exit status 1").
DISK_QUOTA_EXCEEDED = "disk quota exceeded"


def create_failure(rc: int, stderr: bytes) -> SessionFailed:
    """A failed ``podman create``: its message keeps podman's last ``Error:`` line (warning
    lines may come first), cut to 300 characters; ``quota_exceeded`` is read from the whole
    stderr first, so a long path or warning lines before the error never hide EDQUOT."""
    text = stderr.decode("utf-8", "replace").strip()
    errors = [line for line in text.splitlines() if line.startswith("Error:")]
    detail = (errors[-1] if errors else text)[:300]
    failure = SessionFailed(f"podman create failed (rc={rc}): {detail}")
    failure.quota_exceeded = DISK_QUOTA_EXCEEDED in text.lower()
    return failure


def devices_problem(host_config: Mapping[str, Any]) -> str | None:
    """``HostConfig.Devices`` read back: empty or null, else the problem to report."""
    devices = host_config.get("Devices")
    if devices is None or devices == []:
        return None
    return f"devices={devices!r}"


def log_driver(host_config: Mapping[str, Any]) -> Any:
    """``HostConfig.LogConfig.Type`` read back (``--log-driver``), or None when it is absent."""
    log_config = host_config.get("LogConfig")
    if not isinstance(log_config, Mapping):
        return None
    return log_config.get("Type")


def core_ulimit_problem(host_config: Mapping[str, Any]) -> str | None:
    """``HostConfig.Ulimits`` read back: exactly one ``RLIMIT_CORE`` entry, and it is
    ``CORE_ULIMIT_READBACK`` (soft 0, hard unlimited), else the problem to report. podman lists
    only the rlimits a create set, so any other entry is reported too."""
    ulimits = host_config.get("Ulimits")
    if not isinstance(ulimits, list) or ulimits != [CORE_ULIMIT_READBACK]:
        return f"ulimits={ulimits!r}"
    (entry,) = ulimits
    if any(type(entry[key]) is not int for key in ("Soft", "Hard")):
        return f"ulimits={ulimits!r}"
    return None


def _env_map(entries: Sequence[str] | None) -> dict:
    env = {}
    for entry in entries or []:
        name, _, value = entry.partition("=")
        env[name] = value
    return env


def posture_from_inspect(
    document: Mapping[str, Any],
    seccomp_sha256: str,
    *,
    version: str = ss.POSTURE_VERSION,
) -> dict:
    """The session's posture group, read from ``podman inspect`` (SL-09); ``version`` is
    ``ss.GVISOR_POSTURE_VERSION`` for a gVisor slot's container."""
    host_config = document.get("HostConfig") or {}
    mappings = host_config.get("IDMappings") or {}
    uid_map = ",".join(mappings.get("UidMap") or [])
    gid_map = ",".join(mappings.get("GidMap") or [])
    security = host_config.get("SecurityOpt") or []
    return {
        "version": version,
        "uid_map": uid_map,
        "gid_map": gid_map,
        "capabilities": sorted(document.get("EffectiveCaps") or []),
        "no_new_privileges": "no-new-privileges" in security,
        "seccomp_sha256": seccomp_sha256,
        "healthcheck": healthcheck_state(
            (document.get("Config") or {}).get("Healthcheck")
        ),
        "maintenance_access": False,
    }


def healthcheck_state(healthcheck: Any) -> str:
    """``--no-healthcheck`` reads back as ``{"Test": ["NONE"]}``, or none."""
    if not healthcheck:
        return "disabled"
    if isinstance(healthcheck, Mapping) and list(healthcheck.get("Test") or []) == [
        "NONE"
    ]:
        return "disabled"
    return "configured"


async def readback_container(
    podman: Podman,
    sandbox_id: str,
    *,
    reference: str,
    image_config: Mapping[str, Any],
    process: Mapping[str, Any],
    runtime: Mapping[str, Any],
    seccomp_path: Path,
    slot: Slot | None = None,
    key: str | None = None,
    gvisor: GvisorSlot | None = None,
    masks: Sequence[str] = (),
) -> dict:
    """Read the created container back; return ``{posture, effective}`` or raise mismatch
    (``slot``: a shared slot, whose uid map and CPU group are its own). ``key``: the object key
    its cgroup parent and namespace were named by (by default the sandbox id).
    ``gvisor``: a gVisor slot (``seccomp_path`` is then the gVisor profile's host path, and
    ``masks`` the create's tmpfs mask arguments; the module docstring's gVisor read-back).
    """
    key = sandbox_id if key is None else key
    result = await podman.run(
        "container", "inspect", container_name(sandbox_id), timeout=60
    )
    if result.rc != 0:
        raise ReadbackMismatch("podman inspect of the sandbox container failed")
    try:
        (document,) = json.loads(result.stdout)
    except (ValueError, TypeError) as exc:
        raise ReadbackMismatch("podman inspect returned no single container") from exc
    seccomp_sha256 = hashlib.sha256(seccomp_path.read_bytes()).hexdigest()
    version = ss.POSTURE_VERSION if gvisor is None else ss.GVISOR_POSTURE_VERSION
    posture = posture_from_inspect(document, seccomp_sha256, version=version)
    config = document.get("Config") or {}
    host_config = document.get("HostConfig") or {}
    app = runtime["app"]
    uid_map, gid_map = id_maps(slot)
    expected_posture = {
        "version": version,
        "uid_map": uid_map,
        "gid_map": gid_map,
        "capabilities": sorted(f"CAP_{name}" for name in CAPABILITIES),
        "no_new_privileges": True,
        "seccomp_sha256": seccomp_sha256,
        "healthcheck": "disabled",
        "maintenance_access": False,
    }
    problems = []
    if posture != expected_posture:
        problems.append(f"posture {posture}")
    security = host_config.get("SecurityOpt") or []
    if gvisor is not None:
        if f"seccomp={gvisor.seccomp_profile}" not in security:
            problems.append("seccomp profile")
        if seccomp_sha256 != gvisor.runtime.document["seccomp_profile"]["sha256"]:
            problems.append("the gVisor profile is not the runtime file's")
    elif f"seccomp={seccomp_path}" not in security and (
        f"seccomp={SECCOMP_PROFILE}" not in security
    ):
        problems.append("seccomp profile")
    pids = app["pids_max"] if gvisor is None else gvisor.host_pids(runtime)
    entrypoint = [RUNC_INIT_DESTINATION]
    command = list(GVISOR_INIT_COMMAND if gvisor is not None else RUNC_INIT_COMMAND)
    checks = {
        "name": (document.get("Name"), container_name(sandbox_id)),
        "hostname": (config.get("Hostname"), HOSTNAME),
        "entrypoint": (_list(config.get("Entrypoint")), entrypoint),
        "cmd": (_list(config.get("Cmd")), command),
        "network": (
            host_config.get("NetworkMode"),
            f"ns:/run/netns/{netns_name(key)}",
        ),
        "cgroup_parent": (
            host_config.get("CgroupParent"),
            f"/chutes-sandboxes/{key}",
        ),
        "privileged": (host_config.get("Privileged"), False),
        "log_driver": (log_driver(host_config), LOG_DRIVER),
        "memory": (host_config.get("Memory"), app["memory_bytes"]),
        "memory_swap": (host_config.get("MemorySwap"), app["memory_bytes"]),
        "cpuset": (
            host_config.get("CpusetCpus"),
            CPUSET if slot is None else slot.cpuset,
        ),
        "pids": (host_config.get("PidsLimit"), pids),
        "oom_score_adj": (host_config.get("OomScoreAdj"), 0),
        "nano_cpus": (host_config.get("NanoCpus"), app["cpu_millis"] * 1_000_000),
        "image_digest": (document.get("ImageDigest"), reference.rsplit("@", 1)[1]),
    }
    if gvisor is not None:
        checks["oci_runtime"] = (document.get("OCIRuntime"), PODMAN_RUNTIME_NAME)
    elif document.get("OCIRuntime") == PODMAN_RUNTIME_NAME:
        # A runc slot's container never runs under runsc.
        problems.append(f"oci_runtime={document.get('OCIRuntime')!r}")
    # The shell as PID 1 (a gVisor slot's too), the idle sleep its
    # child; no podman init
    checks["init"] = (bool(host_config.get("Init")), False)
    checks["path"] = (document.get("Path"), RUNC_INIT_DESTINATION)
    checks["args"] = (_list(document.get("Args")), command)
    for name, (observed, wanted) in checks.items():
        if observed != wanted:
            problems.append(f"{name}={observed!r}")
    if (devices := devices_problem(host_config)) is not None:
        problems.append(devices)
    if (core := core_ulimit_problem(host_config)) is not None:
        problems.append(core)
    mounts = sorted(
        (mount.get("Source"), mount.get("Destination"), mount.get("RW"))
        for mount in document.get("Mounts") or []
    )
    wanted_mounts = [(source, dest, False) for source, dest in CONSTANT_BINDS]
    wanted_mounts.append((RUNC_INIT_PATH, RUNC_INIT_DESTINATION, False))
    if gvisor is not None:
        wanted_mounts += [
            (source, dest, not read_only) for source, dest, read_only in gvisor.binds()
        ]
    if mounts != sorted(wanted_mounts):
        problems.append(f"mounts {mounts}")
    if gvisor is not None:
        problems.extend(
            oci_config_problems(
                podman.paths.root,
                document,
                container_name(sandbox_id),
                gvisor,
                masks,
            )
        )
        problems.extend(image_helper_path_problems(document))
    effective = ss.effective_process(image_config, process)
    observed_env = _env_map(config.get("Env"))
    if config.get("User", "") != effective["user"]:
        problems.append(f"user {config.get('User')!r}")
    if (config.get("WorkingDir") or "/") != effective["workdir"]:
        problems.append(f"workdir {config.get('WorkingDir')!r}")
    if not ss.readback_env_matches(observed_env, effective["env"]):
        problems.append("env differs from the effective process")
    if problems:
        raise ReadbackMismatch("container read-back: " + "; ".join(problems))
    return {
        "posture": posture,
        "effective": ss.process_summary(
            effective["user"], effective["workdir"], effective["env"]
        ),
    }


def image_helper_path_problems(document: Mapping[str, Any]) -> list[str]:
    """No layer of the container's image (``.GraphDriver.Data``: ``LowerDir``,
    colon-separated, and ``UpperDir``) has ``/.chutes-sandbox``, of any type: the runtime would
    place the helper bind through a symlink there, which the workload could swap later. Read on
    the host before the container starts; an unreadable layer list is a problem too (fail
    closed)."""
    driver = document.get("GraphDriver") or {}
    data = driver.get("Data") if isinstance(driver, Mapping) else None
    if not isinstance(data, Mapping) or driver.get("Name") != "overlay":
        return ["the container's image layers are unreadable"]
    layers = [
        layer
        for layer in str(data.get("LowerDir") or "").split(":") + [data.get("UpperDir")]
        if layer
    ]
    if not layers:
        return ["the container's image layers are unreadable"]
    name = GVISOR_HELPER_DIR_DESTINATION.lstrip("/")
    for layer in layers:
        if os.path.lexists(Path(str(layer)) / name):
            return [f"the image has {GVISOR_HELPER_DIR_DESTINATION} (layer {layer})"]
    return []


def oci_config_problems(
    root: Path,
    document: Mapping[str, Any],
    name: str,
    gvisor: GvisorSlot,
    masks: Sequence[str],
) -> list[str]:
    """A gVisor container's OCI spec as podman recorded it at create, before start (the module
    docstring): ``created_spec`` of the store whose ``--root`` is ``root``, whose one record must
    be this container's (``document``'s ``Id``, its name ``name``, runtime ``runsc``). Its tmpfs
    mounts under ``/sys`` are exactly the create's masks (``mask_destinations``), each read-only,
    and its ``linux.seccomp`` has the runtime file's ``seccomp_oci_sha256`` (the canonical sha256
    the build probe measured from the same record: the same for every container of the
    profile). Returns the problems found (none when it holds)."""
    try:
        config = created_spec(
            root, str(document.get("Id") or ""), name, PODMAN_RUNTIME_NAME
        )
    except StateRecordError as exc:
        return [f"the container's OCI spec: {exc}"]
    problems = []
    tmpfs = {}
    for mount in config.get("mounts") or []:
        if not isinstance(mount, Mapping):
            return ["the OCI config's mounts are not objects"]
        destination = mount.get("destination")
        if (
            mount.get("type") == "tmpfs"
            and isinstance(destination, str)
            and (destination == "/sys" or destination.startswith("/sys/"))
        ):
            tmpfs[destination] = mount.get("options") or []
    wanted = mask_destinations(masks)
    if sorted(tmpfs) != wanted:
        problems.append(f"tmpfs masks {sorted(tmpfs)}")
    not_ro = sorted(dest for dest, options in tmpfs.items() if "ro" not in options)
    if not_ro:
        problems.append(f"tmpfs masks not read-only {not_ro}")
    # The Sentry and gofer take the spec's oom_score_adj (OOM_SCORE_ADJ_FLAG); one
    # without it would inherit the helpers' -1000 and never be the OOM killer's.
    process_spec = config.get("process") if isinstance(config.get("process"), Mapping) else {}
    if "oomScoreAdj" not in process_spec or process_spec["oomScoreAdj"] != 0:
        problems.append(f"oomScoreAdj={process_spec.get('oomScoreAdj')!r}")
    seccomp = (config.get("linux") or {}).get("seccomp")
    try:
        digest = ss.canonical_sha256(seccomp) if seccomp is not None else None
    except ss.SessionError:
        digest = None
    if digest != gvisor.runtime.seccomp_oci_sha256:
        problems.append("the OCI config's seccomp is not the runtime file's")
    return problems


async def readback_runner_container(
    podman: Podman,
    sandbox_id: str,
    *,
    reference: str,
    runtime: Mapping[str, Any],
    seccomp_path: Path,
    socket_dir: str,
) -> dict:
    """Read the created runner container back (``runner-posture-v1``); return
    ``{posture, effective, argv}`` or raise ``readback_mismatch``."""
    result = await podman.run(
        "container", "inspect", container_name(sandbox_id), timeout=60
    )
    if result.rc != 0:
        raise ReadbackMismatch("podman inspect of the runner container failed")
    try:
        (document,) = json.loads(result.stdout)
    except (ValueError, TypeError) as exc:
        raise ReadbackMismatch("podman inspect returned no single container") from exc
    seccomp_sha256 = hashlib.sha256(seccomp_path.read_bytes()).hexdigest()
    config = document.get("Config") or {}
    host_config = document.get("HostConfig") or {}
    security = host_config.get("SecurityOpt") or []
    mappings = host_config.get("IDMappings") or {}
    binds = sorted(
        (mount.get("Source"), mount.get("Destination"), mount.get("RW"))
        for mount in document.get("Mounts") or []
        if mount.get("Type", "bind") == "bind"
    )
    expected_binds = sorted(
        [(source, dest, False) for source, dest in CONSTANT_BINDS]
        + [(socket_dir, RUNNER_SOCKET_DIR, False)]
    )
    socket_bound = binds == expected_binds
    posture = {
        "version": ss.RUNNER_POSTURE_VERSION,
        "uid_map": ",".join(mappings.get("UidMap") or []),
        "gid_map": ",".join(mappings.get("GidMap") or []),
        "capabilities": sorted(document.get("EffectiveCaps") or []),
        "no_new_privileges": "no-new-privileges" in security,
        "seccomp_sha256": seccomp_sha256,
        "healthcheck": healthcheck_state(config.get("Healthcheck")),
        "maintenance_access": False,
        "read_only_root": host_config.get("ReadonlyRootfs") is True,
        "runner_socket": ss.RUNNER_SOCKET_PATH if socket_bound else None,
    }
    expected_posture = {
        **posture,
        "uid_map": RUNNER_UID_MAP,
        "gid_map": RUNNER_GID_MAP,
        "capabilities": [],
        "no_new_privileges": True,
        "healthcheck": "disabled",
        "read_only_root": True,
        "runner_socket": ss.RUNNER_SOCKET_PATH,
    }
    problems = []
    if posture != expected_posture:
        problems.append(f"posture {posture}")
    if f"seccomp={seccomp_path}" not in security and (
        f"seccomp={SECCOMP_PROFILE}" not in security
    ):
        problems.append("seccomp profile")
    app = runtime["app"]
    argv = _list(config.get("Entrypoint")) + _list(config.get("Cmd"))
    checks = {
        "name": (document.get("Name"), container_name(sandbox_id)),
        "hostname": (config.get("Hostname"), HOSTNAME),
        "argv": (argv, list(ss.RUNNER_ARGV)),
        "network": (
            host_config.get("NetworkMode"),
            f"ns:/run/netns/{netns_name(sandbox_id)}",
        ),
        "cgroup_parent": (
            host_config.get("CgroupParent"),
            f"/chutes-sandboxes/{sandbox_id}",
        ),
        "privileged": (host_config.get("Privileged"), False),
        "memory": (host_config.get("Memory"), app["memory_bytes"]),
        "memory_swap": (host_config.get("MemorySwap"), app["memory_bytes"]),
        "cpuset": (host_config.get("CpusetCpus"), "1-3"),
        "pids": (host_config.get("PidsLimit"), app["pids_max"]),
        "nano_cpus": (host_config.get("NanoCpus"), app["cpu_millis"] * 1_000_000),
        "image_digest": (document.get("ImageDigest"), reference.rsplit("@", 1)[1]),
        "user": (config.get("User"), ss.RUNNER_USER),
        "workdir": (config.get("WorkingDir"), ss.RUNNER_WORKDIR),
    }
    for name, (observed, wanted) in checks.items():
        if observed != wanted:
            problems.append(f"{name}={observed!r}")
    if (devices := devices_problem(host_config)) is not None:
        problems.append(devices)
    others = [
        mount.get("Destination")
        for mount in document.get("Mounts") or []
        if mount.get("Type", "bind") != "bind"
    ]
    if any(destination != ss.RUNNER_WORKDIR for destination in others):
        problems.append(f"mounts {others}")
    if not socket_bound:
        problems.append(f"binds {binds}")
    observed_env = _env_map(config.get("Env"))
    if (
        not ss.readback_env_matches(observed_env, ss.RUNNER_PROCESS_ENV)
        or observed_env.get("PATH") != RUNNER_PATH
    ):
        problems.append("env differs from the runner's fixed environment")
    if problems:
        raise ReadbackMismatch("runner container read-back: " + "; ".join(problems))
    return {
        "posture": posture,
        "effective": ss.runner_process_effective(),
        "argv": argv,
    }


def _list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


async def kill_slot_processes(
    podman: Podman, bound: float = SLOT_REMOVE_SECONDS
) -> float:
    """The first step of a slot's container removal: every process in the slot's
    cgroup (the container, its conmon, any podman sandboxd left) is killed through
    ``cgroup.kill``, a write of the agent's own (the agent is outside that cgroup), and the
    cgroup is given ``SLOT_DRAIN_SECONDS`` to empty. ``podman rm`` is a new process inside the
    slot's ``pids.max``: in a slot held at that limit it cannot start before this. Returns what
    is left of ``bound`` seconds for the removal, which runs either way (its result is the
    teardown's, and a cgroup that still holds a process fails the teardown's cgroup step).
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + bound
    emptied = await kill_and_drain([podman.cgroup], min(bound, SLOT_DRAIN_SECONDS))
    if not emptied and podman.cgroup.is_dir():
        logger.warning(
            "the cgroup %s was not killed and emptied before the container removal",
            podman.cgroup,
        )
    return max(1.0, deadline - loop.time())


async def remove_container(podman: Podman, sandbox_id: str) -> None:
    try:
        await podman.run(
            "rm", "--force", "--time=0", container_name(sandbox_id), timeout=60
        )
    except Exception:  # noqa: BLE001 - best-effort cleanup
        pass

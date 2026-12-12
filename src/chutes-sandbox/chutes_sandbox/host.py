"""Host access for the sandbox agent side: fixed paths, the non-podman command runner, and the
read-back helpers (mountinfo, meminfo). Tests replace the paths with a temporary tree and the
runner with a fake; production uses the defaults below."""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Awaitable, Callable, Sequence

from chutes_sandboxd.objects import slot_directory
from chutes_sandboxd.oci_runtime import GvisorRuntime
from chutes_sandboxd.podman import (
    CAP_SYS_RESOURCE,
    CGROUP_ROOT,
    RUN_ROOT,
    SCRATCH_ROOT,
    Podman,
    drop_bounding_capabilities,
    member_store_paths,
)

from .quota import Ext4ProjectQuota


@dataclass
class HostPaths:
    """Every path the agent side reads or writes (the measured configuration included)."""

    agent_run: Path = Path("/run/chutes-agent")
    registration: Path = Path("/run/chutes-agent/model-a-registration.json")
    state_dir: Path = Path("/run/chutes-agent/sandbox")
    run_root: Path = RUN_ROOT
    scratch_root: Path = SCRATCH_ROOT
    cgroup_root: Path = CGROUP_ROOT
    netns_dir: Path = Path("/run/netns")
    etc_sandbox: Path = Path("/etc/chutes-sandbox")
    certs_d: Path = Path("/etc/containers/certs.d")
    boot_cert: Path = Path("/etc/attestation-service/certs/server.crt")
    boot_key: Path = Path("/etc/attestation-service/certs/server.key")
    seccomp: Path = Path("/etc/chutes-agent/workload-seccomp.json")
    # The gVisor slots' own measured profile (``ss.GVISOR_SECCOMP_PROFILE_PATH``).
    seccomp_gvisor: Path = Path("/etc/chutes-sandbox/workload-seccomp-gvisor.json")
    meminfo: Path = Path("/proc/meminfo")
    # A running unit's process (a shared slot's sandboxd's capabilities).
    proc_root: Path = Path("/proc")
    mountinfo: Path = Path("/proc/self/mountinfo")
    sys_root: Path = Path("/sys")
    # The guest's device nodes (the TEE check of platform-shapes.json).
    dev_root: Path = Path("/dev")
    userns_clone: Path = Path("/proc/sys/kernel/unprivileged_userns_clone")
    # No core dump leaves the kernel.
    core_pattern: Path = Path("/proc/sys/kernel/core_pattern")
    suid_dumpable: Path = Path("/proc/sys/fs/suid_dumpable")
    # The vm sysctls a shared member's claim sets (``resources.apply_dirty_limits``).
    sysctl_vm: Path = Path("/proc/sys/vm")
    # The measured gVisor runtime file (absent on an image without gVisor).
    oci_runtime_gvisor: Path = Path("/etc/chutes-sandbox/oci-runtime-gvisor.json")
    # The gVisor files helper's directory (the measured busybox alone), bound
    # read-only at /.chutes-sandbox.
    gvisor_helper_dir: Path = Path("/etc/chutes-sandbox/bin")
    install_root: Path = Path("/opt/chutes-sandbox")
    # Runtime unit drop-ins (role runner's release-key credential).
    systemd_run: Path = Path("/run/systemd/system")
    # The agent's relayed start socket, when not ``<run_root>/agent/start.sock`` (tests:
    # AF_UNIX paths are at most 108 bytes).
    agent_socket_path: Path | None = None

    @property
    def state_file(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def member_state_file(self) -> Path:
        """A shared member's single-use claim record."""
        return self.state_dir / "member-state.json"

    def sandbox_dir(self, sandbox_id: str) -> Path:
        """``/run/chutes-sandbox/<key>``, by the object key (a prepared slot's token)."""
        return self.run_root / sandbox_id

    def creds_dir(self, sandbox_id: str) -> Path:
        return self.sandbox_dir(sandbox_id) / "creds"

    def slot_dir(self, index: int) -> Path:
        """``/run/chutes-sandbox/slots/<i>`` (the slot index's handoff socket)."""
        return slot_directory(index, self.run_root)

    @property
    def agent_socket(self) -> Path:
        """The agent's relayed start socket (``chutes_sandbox.slot_relay``):
        ``/run/chutes-sandbox/agent/start.sock``."""
        if self.agent_socket_path is not None:
            return self.agent_socket_path
        return self.run_root / "agent" / "start.sock"


@dataclass
class CommandResult:
    rc: int
    stdout: str
    stderr: str


Runner = Callable[[Sequence[str], float | None, bytes | None], Awaitable[CommandResult]]


async def run_command(
    argv: Sequence[str], timeout: float | None = 60, input: bytes | None = None
) -> CommandResult:
    """Run a host command (ip, nft, sysctl, mount, systemctl); never podman (see podman.py)."""
    process = await asyncio.create_subprocess_exec(
        *argv,
        stdin=(
            asyncio.subprocess.PIPE if input is not None else asyncio.subprocess.DEVNULL
        ),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(input), timeout)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        try:
            process.kill()
        except ProcessLookupError:
            pass
        await process.wait()
        raise
    return CommandResult(
        process.returncode,
        stdout.decode("utf-8", "replace"),
        stderr.decode("utf-8", "replace"),
    )


@dataclass
class Host:
    """The agent's handle on the TD: paths, the command runner and the podman factory."""

    paths: HostPaths = field(default_factory=HostPaths)
    runner: Runner = run_command
    podman_spawner: Callable | None = None
    cpu_count: Callable[[], int | None] = None  # type: ignore[assignment]
    # cgroupfs removes a cgroup directory with its interface files (rmdir of an empty cgroup).
    rmdir: Callable[[Path], None] = os.rmdir
    # The scratch filesystem's size for session v3's resources.
    statvfs: Callable[[Path], os.statvfs_result] = os.statvfs
    # The ext4 project quotas on the scratch, and the bounding-set drop of the member image
    # store's podman processes.
    quota: Ext4ProjectQuota = field(default_factory=Ext4ProjectQuota)
    capability_dropper: Callable = drop_bounding_capabilities

    async def run(
        self,
        argv: Sequence[str],
        timeout: float | None = 60,
        input: bytes | None = None,
    ) -> CommandResult:
        return await self.runner(list(argv), timeout, input)

    async def check(
        self, argv: Sequence[str], what: str, timeout: float | None = 60
    ) -> str:
        result = await self.run(argv, timeout)
        if result.rc != 0:
            raise HostCommandError(
                f"{what} failed (rc={result.rc}): {result.stderr.strip()[:300]}"
            )
        return result.stdout

    def podman(
        self,
        key: str,
        storage_mode: str,
        *,
        image_store: Path | None = None,
        sandbox_id: str | None = None,
        runtime: GvisorRuntime | None = None,
    ) -> Podman:
        """The sandbox's podman by its object key (the sandbox id, or a prepared slot's token,
        whose container is named by ``sandbox_id``); ``image_store``: a shared slot's view of
        the member image store; ``runtime``: a gVisor slot's measured runtime, whose global
        flags every call carries.

        It keeps ``CAP_SYS_RESOURCE``, a shared slot's as sandboxd's podman of the slot does:
        its ``rm``, ``container exists`` and the read-back ``inspect`` write podman's state in
        the slot's store (the SQLite state DB ``<root>/db.sql``, whose journal is a new file,
        and c/storage's JSON, rewritten through a temporary file beside it), so they take an
        inode and blocks of the slot's project, and must still work once the workload has
        filled the slot's inode or block limit: a teardown that failed there would quarantine
        the index for the boot. Only the slot's ``podman create`` runs without it
        (``slot_copy_podman``)."""
        return Podman(
            key,
            storage_mode,
            run_root=self.paths.run_root,
            scratch_root=self.paths.scratch_root,
            cgroup_root=self.paths.cgroup_root,
            spawner=self.podman_spawner,
            image_store=image_store,
            sandbox_id=sandbox_id,
            runtime=runtime,
        )

    def slot_copy_podman(
        self,
        key: str,
        *,
        image_store: Path,
        sandbox_id: str | None = None,
        runtime: GvisorRuntime | None = None,
    ) -> Podman:
        """The podman of a shared slot's ``podman create`` alone: ``podman(key, "scratch",
        image_store=..., sandbox_id=...)`` without ``CAP_SYS_RESOURCE``, as the member image
        store's podman. The create's own writes into the slot's store, above all its chowned copy
        of the image under the per-slot-copy fallback, are then held to the slot's project quota,
        its block and its inode limit, rather than passing them (``ignore_hardlimit``;
        ``chutes_sandbox.quota``): an image with more files than the class allows fails at its
        copy. Every other podman of the slot keeps the capability (``podman``)."""
        return Podman(
            key,
            "scratch",
            run_root=self.paths.run_root,
            scratch_root=self.paths.scratch_root,
            cgroup_root=self.paths.cgroup_root,
            spawner=self.podman_spawner,
            image_store=image_store,
            sandbox_id=sandbox_id,
            bounding_drop=(CAP_SYS_RESOURCE,),
            capability_dropper=self.capability_dropper,
            runtime=runtime,
        )

    def member_store_podman(self, sandbox_id: str) -> Podman:
        """podman on the member image store, in the cgroup of the sandbox ``sandbox_id``
        it fills for, without ``CAP_SYS_RESOURCE`` (held to the store's project quota).
        """
        return Podman(
            sandbox_id,
            "scratch",
            cgroup_root=self.paths.cgroup_root,
            spawner=self.podman_spawner,
            paths=member_store_paths(
                run_root=self.paths.run_root, scratch_root=self.paths.scratch_root
            ),
            bounding_drop=(CAP_SYS_RESOURCE,),
            capability_dropper=self.capability_dropper,
        )

    def cpus(self) -> int:
        counter = self.cpu_count or os.cpu_count
        return counter() or 0


class HostCommandError(RuntimeError):
    pass


def mem_total_bytes(meminfo: Path) -> int:
    """``MemTotal`` in bytes, read the way ``runtime_resources.guest_memory_bytes`` does."""
    for line in meminfo.read_text().splitlines():
        if line.startswith("MemTotal:"):
            value = int(line.split()[1]) * 1024
            if value > 0:
                return value
    raise RuntimeError("Actual guest memory is unavailable")


@dataclass(frozen=True)
class Mount:
    mount_point: str
    fstype: str
    source: str
    options: str
    super_options: str
    # The mount's root within its filesystem (a bind mount's source directory).
    root: str = "/"


def _unescape(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def read_mounts(mountinfo: Path) -> list[Mount]:
    """Parse /proc/self/mountinfo (proc(5))."""
    mounts = []
    for line in mountinfo.read_text().splitlines():
        left, _, right = line.partition(" - ")
        fields = left.split()
        tail = right.split()
        if len(fields) < 6 or len(tail) < 3:
            continue
        mounts.append(
            Mount(
                mount_point=_unescape(fields[4]),
                fstype=tail[0],
                source=_unescape(tail[1]),
                options=fields[5],
                super_options=tail[2],
                root=_unescape(fields[3]),
            )
        )
    return mounts


def mount_of(path: Path, mountinfo: Path) -> Mount | None:
    """The mount a path lies on (the longest mount-point prefix, last mount wins)."""
    target = str(path)
    best: Mount | None = None
    for mount in read_mounts(mountinfo):
        point = mount.mount_point
        if (
            target == point
            or target.startswith(point.rstrip("/") + "/")
            or point == "/"
        ):
            if best is None or len(point) >= len(best.mount_point):
                best = mount
    return best

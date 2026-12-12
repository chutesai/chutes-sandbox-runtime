"""sandboxd's side of the OpenShell variant (session v5).

The agent's start left the sandbox's OpenShell stack running (its Podman service and gateway in
the egress netns, the sandbox Ready with an inert command, both containers read back into the
session) and a state file beside it (``chutes_sandbox.openshell.agent``). sandboxd takes it over:

* **begin**: the pair still serves (the gateway reports the sandbox Ready and the driver's two
  containers are the read-back's); right after the begin outcome, ``openshell_ready``
  (the runtime's qualification report, both read-back digests, the base policy as loaded, the
  telemetry check, the two capture sources), then the capture runs;
* **exec** goes through the gateway's exec (``via: "openshell"``; an exec ``user`` is refused, the
  identity being the policy's); background processes are not offered through OpenShell (400
  ``invalid_request``, reason ``not_offered``);
* **files** go through sandboxd's own copier (``chutes_sandboxd.rootcopy``; ``RootCopier``), never
  ``podman cp`` and with nothing paused: at the begin sandboxd holds the workload container's main
  process by a pidfd, its root directory, ``/.openshell`` and the identities of its channel mount
  roots, and every path resolves from that root one component at a time beneath the held
  descriptors (links followed as the container follows them, inside the container). ``/.openshell``
  is refused by its text and by its identity at every step (``check_path`` when the request
  arrives, the copier again while it copies), left out of ``GET /tar`` trees and refused as a
  ``PUT /tar`` member; other file systems (``/proc``, ``/sys``) are refused (reasons
  ``reserved_path``, ``link_in_path``, ``link_loop``, ``not_workload_files``). Puts are owned by the
  workload's uid and gid, mapped. A workload container no longer running refuses file operations
  (503 ``transcript_unavailable``). The grade handoff waits until no file operation runs and
  releases the held descriptors (``RootCopier.handing_off``); operations that arrive during it
  run afterwards on the grader through ``podman cp``;
* **policy revisions** (``openshell_policy``; direct sandboxes): compiled and checked against the
  session's fence in the TD, given to the gateway, and settled once the supervisor reports the
  new version loaded (its own 5019 event gives ``loaded_at_ms`` and its hash);
* **credentials** (``openshell_credentials``): each envelope opened once, in a helper process
  (``chutes_sandbox.openshell.credentials``); a resend is answered from its stored outcome;
* **the grade handoff** (``grade_handoff``, hosted agent sandboxes) inside the advance to
  grading; afterwards every operation acts on the grader ``sbx-<id>`` in sandboxd's own store;
* **the close**: the pair stopped, the last captures read, ``openshell_decision_summary`` before
  the egress fence, then the gateway and the Podman service stopped and the sandbox's OpenShell
  image store (the agent loaded it at the start) removed.
* **the record budget** (``chutes_sandbox.openshell.capture``): decisions and gaps are
  appended below the store's reserve line; a decision the store refuses is counted only and
  reported by a ``counted_only`` gap, and gap records past ``GapBudget``'s share are aggregated;
  the aggregated gaps, the ``counted_only`` gaps and the ``unmatched_broker`` count go out (on
  the terminal reserve, at most one record per source and kind) right before the summary.
* **the gateway watch**: from ``openshell_ready`` until the grade handoff or the summary, every
  ``WATCH_SECONDS`` the gateway's unit is read; gone (not active), the sandbox fails:
  ``on_gateway_lost`` (sandboxd's self close ``gateway_lost``); sandboxd never restarts it. A new
  gateway main process, or a supervisor container that OpenShell restarted (its ``RestartCount`` or
  start time moved), is a ``restarted`` gap of its source.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import signal
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from chutes_sandbox.openshell import agent as openshell_agent
from chutes_sandbox.openshell import capture as capture_module
from chutes_sandbox.openshell import configs as configs_module
from chutes_sandbox.openshell import credentials as credentials_module
from chutes_sandbox.openshell import gateway as gateway_module
from chutes_sandbox.openshell import handoff as handoff_module
from chutes_sandbox.openshell import layout as layout_module
from chutes_sandbox.openshell import lifecycle as lifecycle_module
from chutes_sandbox.openshell import otlp as otlp_module
from chutes_sandbox.openshell import readback as readback_module
from chutes_sandbox.openshell.layout import HOOK_PROGRAM, OTLP_PORT, Layout
from chutes_sandbox_common import openshell_policy as op
from chutes_sandbox_common import sandbox_session as ss

from . import proctree as proctree_module
from . import rootcopy
from .container_fs import RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS, openat2
from .operations import OperationFailed, _module_roots
from .podman import (
    SANDBOX_CGROUP_BASE,
    ServicePodman,
    StorePodman,
    openshell_storage_paths,
)
from .sequencer import TranscriptUnavailable

logger = logging.getLogger("chutes_sandboxd")

CAPTURE_POLL_SECONDS = 0.5
# The gateway watch's interval (a systemctl read and a podman inspect over the service's
# socket, on the member's control CPUs).
WATCH_SECONDS = 5.0
# The gateway unit states that still serve; any other is a lost gateway.
GATEWAY_SERVING_STATES = ("active", "reloading")
LOAD_ROUTE_SECONDS = 30
# The providers' readiness wait, inside the credentials route's own deadline, ends early enough for
# chutes-api's 60 s forward to carry its 503 (two 10 s settings polls of the supervisor and its 5 s
# report cadence fit); a superseded status is asked again after this pause.
PROVIDER_READY_SECONDS = 40
PROVIDER_SUPERSEDED_PAUSE_SECONDS = 0.25
LOAD_BOUND_SECONDS = 300
RESERVED_PREFIX = "/.openshell"
# Below ``/.openshell``, the channel and control volumes' mount roots (``readback``'s
# ``CHANNEL_DESTINATION`` and ``CONTROL_DESTINATION``): their identities are reserved too.
RESERVED_MOUNTS = (b"channel", b"control")
WORKLOAD_NOT_RUNNING = "the workload container is not running"
REFUSAL_MESSAGES = {
    "reserved_path": "a reserved path",
    "link_in_path": "a link on the path",
    "link_loop": "too many links on the path",
    "not_workload_files": "not the workload's files",
}
MAX_ENVELOPE_BYTES = ss.MAX_CREDENTIAL_ENVELOPE
MAX_NOTE = 256
POLICY_BODY_KEYS = ("caller_kind", "if_revision", "note", "policy", "request_id")
# A TD-held export blob is at most a capture file's cap (the OCSF and OTLP captures).
HELD_BLOB_MAX_BYTES = ss.CAPTURE_EXPORT_MAX_BYTES


class Lease:
    """One file operation's hold on the workload's root: duplicates of the held descriptors,
    inherited by its copier (``pass_fds``) and closed when the operation ends."""

    def __init__(self, copier: "RootCopier"):
        self.copier = copier
        self.root = os.dup(copier.root)
        try:
            self.reserved_fd = os.dup(copier.reserved_fd)
        except OSError:
            os.close(self.root)
            raise

    @property
    def pass_fds(self) -> tuple:
        return (self.root, self.reserved_fd)

    def argv(self, op: str, path: str, *, input_fd: int | None = None) -> list[str]:
        """The copier's argv for ``op`` on ``path`` (``rootcopy.helper_command``)."""
        copier = self.copier
        return rootcopy.helper_command(
            _module_roots(),
            op,
            self.root,
            copier.root_identity,
            self.reserved_fd,
            copier.reserved,
            copier.uid_map,
            copier.gid_map,
            copier.owner,
            path,
            input_fd,
        )

    def close(self) -> None:
        for fd in (self.root, self.reserved_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class RootCopier:
    """The variant's file copier as ``Operations`` drives it (``retarget``'s ``copier``): the
    workload's root and reserved directory held from the begin (``hold``), the request-time check
    (``check``), and the gate between file operations and the grade handoff (``gate``,
    ``handing_off``). ``owner``: the workload's in-container uid and gid
    (``session.openshell.workload``), which puts take through the map."""

    def __init__(
        self,
        owner: tuple[int, int],
        *,
        proc_root: Path = Path("/proc"),
        td_root: Path = Path("/"),
    ):
        self.owner = owner
        self.proc_root = proc_root
        self.td_root = td_root
        self.pidfd: int | None = None
        self.root: int | None = None
        self.root_identity: tuple[int, int] | None = None
        self.reserved_fd: int | None = None
        self.reserved: tuple = ()
        self.uid_map = ""
        self.gid_map = ""
        # File operations running (each holds a lease); the handoff waits for none.
        self.running = 0
        self.idle = asyncio.Event()
        self.idle.set()
        # The grade handoff: None, "running", then "done" once it released the held root (its
        # end wakes the waiting operations); back to None when it ended before that.
        self.handoff: str | None = None
        self.handoff_ended = asyncio.Event()

    # holding the root ---------------------------------------------------------------------

    def hold(self, pid: int, cgroup: str) -> None:
        """At the begin: the workload container's main process ``pid`` held by a pidfd, in the
        workload container's own cgroup ``cgroup`` (its leaf, not a sibling's such as the
        supervisor's), its id maps the workload's (``layout.WORKLOAD_UID_MAP``) and its root opened
        once (``/proc/<pid>/root``, ``O_PATH``), all read while the pidfd still names a live
        process (checked after them), the root not the TD's own; then ``adopt``. Raises
        RuntimeError (the begin then fails)."""
        handle = os.pidfd_open(pid)
        root = None
        try:
            if _cgroup(self.proc_root, pid) != cgroup:
                raise RuntimeError(
                    "the workload's main process is not in its container"
                )
            maps = []
            for name in ("uid_map", "gid_map"):
                text = (self.proc_root / str(pid) / name).read_text("ascii")
                maps.append(readback_module.id_map(text))
            root = os.open(
                self.proc_root / str(pid) / "root",
                os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC,
            )
            try:
                signal.pidfd_send_signal(handle, 0)
            except ProcessLookupError:
                raise RuntimeError("the workload's main process ended") from None
            if maps != [layout_module.WORKLOAD_UID_MAP] * 2:
                raise RuntimeError(f"the workload's id maps are {maps}")
            info, td = os.fstat(root), os.stat(self.td_root)
            if (info.st_dev, info.st_ino) == (td.st_dev, td.st_ino):
                raise RuntimeError("the workload's root is the TD's own")
            self.adopt(handle, root, *maps)
        except BaseException:
            os.close(handle)
            if root is not None:
                os.close(root)
            raise

    def adopt(self, pidfd: int, root: int, uid_map: str, gid_map: str) -> None:
        """Hold ``pidfd`` and ``root`` (taken over) with the maps, and ``/.openshell`` beneath the
        root (a directory, no link) with the identities of it and of its channel mount roots.
        Raises RuntimeError."""
        reserved_fd = None
        opened = []
        try:
            try:
                reserved_fd = openat2(
                    root,
                    RESERVED_PREFIX.lstrip("/"),
                    os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                    RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
                )
                ids = [os.fstat(reserved_fd)]
                parent = reserved_fd
                for name in RESERVED_MOUNTS:
                    child = rootcopy.open_child(parent, name)
                    opened.append(child)
                    ids.append(os.fstat(child))
                    parent = child
            except OSError as exc:
                raise RuntimeError(f"the workload's /.openshell: {exc}") from None
            if not all(stat.S_ISDIR(info.st_mode) for info in ids):
                raise RuntimeError("the workload's /.openshell is not its directories")
        except BaseException:
            if reserved_fd is not None:
                os.close(reserved_fd)
            raise
        finally:
            for fd in opened:
                os.close(fd)
        self.close()
        info = os.fstat(root)
        self.pidfd, self.root, self.reserved_fd = pidfd, root, reserved_fd
        self.root_identity = (info.st_dev, info.st_ino)
        self.reserved = tuple(rootcopy.identity(item) for item in ids)
        self.uid_map, self.gid_map = uid_map, gid_map

    @property
    def held(self) -> bool:
        return self.root is not None

    def alive(self) -> bool:
        """The held workload process still runs (its pidfd names a live process)."""
        if self.pidfd is None:
            return False
        try:
            signal.pidfd_send_signal(self.pidfd, 0)
        except ProcessLookupError:
            return False
        return True

    def close(self) -> None:
        """The held descriptors released (the handoff and the teardown)."""
        for name in ("root", "reserved_fd", "pidfd"):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                os.close(fd)

    # the request-time check and the gate ---------------------------------------------------

    def check(self, path: str) -> None:
        """``path`` resolved in the held root (``rootcopy.resolve``, the last link followed):
        refused when it reaches a reserved identity, passes a link loop or another file system,
        or when the root cannot be read (``reserved_path``, failing closed); a path that does not
        resolve passes (nothing past it can lead anywhere). 503 while the workload is not
        running."""
        if not self.held or not self.alive():
            raise VariantRefused(503, "transcript_unavailable", WORKLOAD_NOT_RUNNING)
        try:
            fd = rootcopy.resolve(self.root, path, self.reserved, follow_last=True)
        except rootcopy.Missing:
            return
        except rootcopy.Refused as exc:
            raise VariantRefused(
                400,
                "invalid_request",
                REFUSAL_MESSAGES[exc.reason],
                {"reason": exc.reason},
            ) from None
        except OSError:
            raise VariantRefused(
                400, "invalid_request", "a reserved path", {"reason": "reserved_path"}
            ) from None
        os.close(fd)

    def lease(self) -> Lease:
        if not self.held or not self.alive():
            raise OperationFailed("transcript_unavailable", WORKLOAD_NOT_RUNNING)
        return Lease(self)

    @contextlib.asynccontextmanager
    async def gate(self):
        """One file operation: with a lease of the held root while no grade handoff has begun
        (operations run together); during one, after it ended: with None once it released the
        root (the operations act on what the handoff left: the grader), else as before it.
        """
        while self.handoff == "running":
            await self.handoff_ended.wait()
        if self.handoff == "done":
            yield None
            return
        lease = self.lease()
        self.running += 1
        self.idle.clear()
        try:
            yield lease
        finally:
            lease.close()
            self.running -= 1
            if not self.running:
                self.idle.set()

    @contextlib.asynccontextmanager
    async def handing_off(self):
        """The grade handoff: marked (new file operations wait for its end), then, once no file
        operation runs (each is bounded by its own time), the held descriptors closed before it
        runs; its end wakes the waiting operations. A handoff that ends before it closed them (a
        cancel while it waited) reopens the gate: the root is still held."""
        self.handoff = "running"
        self.handoff_ended = asyncio.Event()
        released = False
        try:
            await self.idle.wait()
            self.close()
            released = True
            yield
        finally:
            self.handoff = "done" if released else None
            self.handoff_ended.set()


def _cgroup(proc_root: Path, pid: int) -> str:
    """``pid``'s cgroup v2 path (``/proc/<pid>/cgroup``'s ``0::`` line), or ""."""
    try:
        lines = (proc_root / str(pid) / "cgroup").read_text().splitlines()
    except OSError:
        return ""
    for line in lines:
        if line.startswith("0::"):
            return line[3:]
    return ""


class VariantRefused(Exception):
    """A request the variant refuses before any record: ``(status, code, message, details)``."""

    def __init__(
        self, status: int, code: str, message: str, details: Mapping | None = None
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = dict(details or {})


@dataclass
class PolicyRequest:
    revision: op.Revision
    data: bytes
    note: str | None


def _compile_base(lay: Layout, session: Mapping[str, Any]) -> op.Compiled:
    providers = []
    for entry in session["openshell"]["providers"]:
        path = lay.policy_dir / f"profile-{entry['name']}.json"
        providers.append(
            {"name": entry["name"], "profile": json.loads(path.read_bytes())}
        )
    compiled = op.compile_policy(
        (lay.policy_dir / "base.json").read_bytes(),
        providers,
        hosted=session["role"] == "agent",
    )
    if compiled.compiled_sha256 != session["openshell"]["compiled_policy_sha256"]:
        raise ValueError("the compiled base policy on /run is not the session's")
    for provider in compiled.providers:
        wanted = {
            item["name"]: item["profile_sha256"]
            for item in session["openshell"]["providers"]
        }
        if wanted.get(provider.name) != provider.sha256:
            raise ValueError(f"the profile of {provider.name} is not the session's")
    return compiled


class Variant:
    def __init__(
        self,
        *,
        session: Mapping[str, Any],
        key: str,
        storage_mode: str,
        own_podman,
        release_key,
        spawn_helper: Callable[..., Awaitable[Any]],
        systemctl: Callable[..., Awaitable[str]],
        run_root: Path = Path("/run/chutes-sandbox"),
        scratch_root: Path | None = None,
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        masks: list | None = None,
        sleep=asyncio.sleep,
        clock_ms: Callable[[], int] = lambda: int(time.time() * 1000),
        hook_program: Path = HOOK_PROGRAM,
        watch_seconds: float = WATCH_SECONDS,
    ):
        if not ss.is_openshell_session(session):
            raise ValueError("the variant serves a session v5 only")
        self.session = session
        self.key = key
        self.agent = session["role"] == "agent"
        self.layout = Layout(key, run_root)
        self.state = openshell_agent.read_state(self.layout)
        self.base = _compile_base(self.layout, session)
        self.current = self.base
        self.revision = 0
        self.own = own_podman
        self.release_key = release_key
        self.spawn_helper = spawn_helper
        self.systemctl = systemctl
        self.sleep = sleep
        self.clock_ms = clock_ms
        self.masks = list(masks if masks is not None else self.state["masks"])
        extra = {"run_root": run_root, "cgroup_root": cgroup_root}
        if scratch_root is not None:
            extra["scratch_root"] = scratch_root
        self.paths = openshell_storage_paths(
            key,
            storage_mode,
            run_root=run_root,
            **({"scratch_root": scratch_root} if scratch_root else {}),
        )
        self.service = ServicePodman(
            key, storage_mode, self.layout.podman_socket, **extra
        )
        # The service's additional image stores, as the agent rendered its storage.conf
        # (``lifecycle.start``): the OpenShell images, then the sandbox's own store.
        self.store = StorePodman(
            key,
            storage_mode,
            self.layout.storage_conf,
            image_stores=[self.layout.image_store, own_podman.paths.root],
            **extra,
        )
        self.cli = gateway_module.GatewayCli(self.layout, self._spawn)
        base_load = self.state["base_load"]
        self.revisions = capture_module.Revisions(
            self.base.endpoints, base_load["time_ms"]
        )
        self.recorder = capture_module.Recorder(session, self.revisions)
        supervisor = self.state["ids"]["supervisor"]
        self.capture = capture_module.Capture(
            self.layout.capture_dir,
            self.recorder,
            supervisor_log=lambda: capture_module.k8s_log_path(
                self.paths.root, supervisor
            ),
            gateway_log=lambda: self.layout.gateway_ocsf,
            on_load=self._on_load,
        )
        self.otlp = otlp_module.OtlpSink(self.layout.otlp_dir)
        self.loads: list = []
        # ``handoff_recorded``: a grade_handoff accept is in the chain (at most one);
        # ``handed_off``: it completed.
        self.handoff_recorded = False
        self.handed_off = False
        self.ready_recorded = False
        self.summarized = False
        self.capture_task: asyncio.Task | None = None
        self.gaps: list = []
        self.revision_log: list = []
        # Set and cleared by sandboxd's policy route, in the sequencer's locked sections: from
        # a revision's accept to its recorded outcome (one revision in flight).
        self.policy_in_flight = False
        self.credential_outcomes: dict = {}
        # The providers the gateway holds: attached (``installed``), and created by a release
        # whose attach then failed (``unattached``: the next release naming one updates it and
        # requires its attach).
        self.installed: set = set()
        self.unattached: set = set()
        self.workload_container = session["posture"]["workload"]["container"]
        workload = session["openshell"]["workload"]
        # The workload's files (``RootCopier``): held from the begin.
        self.copier = RootCopier((workload["uid"], workload["gid"]))
        self.grader_posture: dict | None = None
        self.hook_program = hook_program
        # The chain's gap records (``capture.GapBudget``).
        self.budget = capture_module.GapBudget()
        # The gateway watch.
        self.watch_seconds = watch_seconds
        self.watch_task: asyncio.Task | None = None
        self.gateway_lost = False
        self._gateway_pid: str | None = None
        self._supervisor_start: tuple | None = None
        # The workload container's main process, read at the begin; its root is held from
        # then on (``copier``).
        self.workload_pid: int | None = None
        # The sandbox's file lock: the grade handoff holds it for its whole run.
        self._file_lock = asyncio.Lock()

    # helpers ------------------------------------------------------------------------------

    async def _spawn(self, argv):
        return await self.spawn_helper(list(argv))

    def _on_load(self, load: Mapping[str, Any]) -> None:
        self.loads.append(dict(load))

    async def exec_spawn(self, request: Mapping[str, Any]):
        """The exec helper of ``Operations`` before a handoff: the gateway's exec."""
        argv = self.cli.exec_argv(
            request["argv"],
            cwd=request.get("cwd"),
            env=request.get("env") or {},
            timeout_seconds=request["timeout_seconds"],
        )
        process = await self.spawn_helper(argv)
        # An exec carries no stdin (the standard exec's podman runs with /dev/null). The
        # helper's stdin is a pipe: closed at once, the CLI reads EOF within its grace and the
        # command sees EOF, not an open pipe (a command that reads its stdin would otherwise
        # wait to its timeout).
        if getattr(process, "stdin", None) is not None:
            process.stdin.close()
        return process

    def attach(self, operations) -> None:
        """Point the operations at the workload container (files through the copier on its held
        root, execs through the gateway)."""
        operations.retarget(
            self.store,
            self.workload_container,
            exec_spawn=self.exec_spawn,
            copier=self.copier,
        )

    def check_exec(self, request: Mapping[str, Any]) -> dict:
        """The exec accept's ``via`` (refusing an exec ``user`` through OpenShell)."""
        if self.handed_off:
            return {"via": "grader"}
        if request.get("user") is not None:
            raise VariantRefused(
                400,
                "invalid_request",
                "the identity is the policy's",
                {"reason": "identity_from_policy"},
            )
        return {"via": "openshell"}

    def check_path(self, path: str) -> None:
        """Before the handoff, a file operation's ``path`` (normalised) never reaches
        ``/.openshell``: not by its text, and not through a link in the workload's tree, resolved
        in the root held from the begin (``RootCopier.check``, with its other refusals). Not once
        the handoff began: its operations run on the grader, or are refused."""
        if self.handed_off or self.copier.handoff is not None:
            return
        if path == RESERVED_PREFIX or path.startswith(RESERVED_PREFIX + "/"):
            raise VariantRefused(
                400, "invalid_request", "a reserved path", {"reason": "reserved_path"}
            )
        self.copier.check(path)

    def check_process(self) -> None:
        if not self.handed_off:
            raise VariantRefused(
                400,
                "invalid_request",
                "background processes are not offered through OpenShell in this build",
                {"reason": "not_offered"},
            )

    # begin and ready ------------------------------------------------------------------------

    async def begin(self) -> None:
        """The pair still serves: the sandbox Ready and its containers the read-back's."""
        row = await self.cli.sandbox()
        if (
            row.get("phase") != gateway_module.READY_PHASE
            or row.get("id") != self.state["ids"]["openshell_sandbox"]
        ):
            raise RuntimeError(
                "the OpenShell sandbox is not the one read back, or not Ready"
            )
        ids = await readback_module.containers(self.service, row["id"])
        if (
            ids["workload"] != self.state["ids"]["workload"]
            or ids["supervisor"] != self.state["ids"]["supervisor"]
        ):
            raise RuntimeError("the driver's containers changed since the read-back")
        document = await readback_module.inspect(self.service, ids["workload"])
        pid = (document.get("State") or {}).get("Pid")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
            raise RuntimeError("the workload container has no main process")
        self.workload_pid = pid
        # The workload container's own cgroup: podman's leaf of that container under the parent
        # the read-back recorded (``libpod-<container id>``).
        parent = self.session["posture"]["workload"]["cgroup_parent"]
        self.copier.hold(pid, f"{parent}/libpod-{ids['workload']}")

    def ready_data(self) -> dict:
        shell = self.session["openshell"]
        posture = self.session["posture"]
        return {
            "base": {
                "audit_endpoints": self.base.audit_endpoints,
                "compiled_sha256": shell["compiled_policy_sha256"],
                "gateway_policy_hash": shell["gateway_policy"]["policy_hash"],
                "gateway_version": shell["gateway_policy"]["version"],
                "policy_sha256": shell["base_policy_sha256"],
                "supervisor_policy_hash": shell["gateway_policy"][
                    "supervisor_policy_hash"
                ],
            },
            "ocsf_sources": capture_module.ocsf_source_list(),
            "posture": {
                "supervisor": posture["supervisor"]["readback_sha256"],
                "workload": posture["workload"]["readback_sha256"],
            },
            "probe": dict(self.state["probe"]),
            "telemetry": {"checked": True, "enabled": False},
        }

    # the capture -----------------------------------------------------------------------------

    async def start_capture(
        self,
        append: Callable[..., Awaitable[Any]],
        on_gateway_lost: Callable[[], Any] | None = None,
    ) -> None:
        """From ``openshell_ready``: the OTLP sink, the capture loop and the gateway watch, which
        calls ``on_gateway_lost`` once when the gateway is gone. ``append(op, data, *, terminal)``
        appends one variant record."""
        self.ready_recorded = True
        try:
            sock = otlp_module.bind_in_netns(self.layout.netns, "127.0.0.1", OTLP_PORT)
            await self.otlp.start(sock)
        except OSError as exc:
            await self._gap(
                append, capture_module.Gap("otlp", "capture_error", 1, str(exc)).data()
            )
        self.capture_task = asyncio.ensure_future(self._capture_loop(append))
        if on_gateway_lost is not None:
            self.watch_task = asyncio.ensure_future(
                self._watch_loop(append, on_gateway_lost)
            )

    async def _capture_loop(self, append) -> None:
        while True:
            await self.poll(append)
            await self.sleep(CAPTURE_POLL_SECONDS)

    async def poll(self, append) -> None:
        for source, op_name, data in self.capture.poll_sources():
            if op_name == "openshell_log_gap":
                await self._gap(append, data)
            else:
                await self._decision(append, source, data)
        self.capture.broker.expire(self.clock_ms())

    async def _decision(self, append, source: str, data: Mapping[str, Any]) -> None:
        """One decision record, below the store's reserve line; a decision whose record cannot be
        appended is counted only (``Recorder.unrecord``), for a ``counted_only`` gap.
        """
        try:
            await append("openshell_decision", data, terminal=False)
        except TranscriptUnavailable:
            self.recorder.unrecord(data, source)
        except Exception:  # noqa: BLE001 - counted only, never hidden
            logger.exception("an OpenShell decision could not be appended")
            self.recorder.unrecord(data, source)

    async def _gap(self, append, data: Mapping[str, Any]) -> None:
        """One gap: a record of its own, below the reserve line, while ``GapBudget`` admits
        it; otherwise (or when its record cannot be appended) kept for the flush."""
        if self.budget.admits():
            try:
                record = await append("openshell_log_gap", data, terminal=False)
            except Exception:  # noqa: BLE001 - kept for the flush, never hidden
                record = None
            if record is not None:
                self.budget.recorded_one()
                self.gaps.append(dict(data))
                return
        self.budget.defer(data)

    async def _flush_gaps(self, append) -> None:
        """Before the summary: the ``unmatched_broker`` count, the ``counted_only`` gaps and
        every deferred gap, one record per source and kind, on the terminal reserve."""
        unmatched = self.capture.broker.finish()
        if unmatched:
            self.budget.defer(
                capture_module.Gap("supervisor", "unmatched_broker", unmatched).data()
            )
        for gap in self.recorder.counted_only_gaps():
            self.budget.defer(gap)
        for gap in self.budget.flush():
            try:
                record = await append("openshell_log_gap", gap, terminal=True)
            except Exception:  # noqa: BLE001 - the summary still follows
                logger.exception("an OpenShell gap could not be appended")
                continue
            if record is not None:
                self.budget.recorded_one()
                self.gaps.append(dict(gap))

    async def finish_capture(self, append) -> dict:
        """The pair stopped: the last lines read, the capture closed; the summary's data."""
        await self.stop_watch()
        if self.capture_task is not None:
            self.capture_task.cancel()
            await asyncio.gather(self.capture_task, return_exceptions=True)
            self.capture_task = None
        await self.poll(append)
        await self.otlp.stop()
        if self.otlp.capped:
            # The OTLP sink's bodies past its 32 MiB cap (or its file bound) were counted only: a
            # gap, before the summary, never hidden. Each file the sink kept is whole, so no
            # ``otlp_files`` entry is truncated.
            self.budget.defer(
                capture_module.Gap(
                    "otlp",
                    "capped",
                    self.otlp.capped,
                    f"{self.otlp.capped} OTLP request bodies past the capture cap",
                ).data()
            )
        await self._flush_gaps(append)
        self.capture.close()
        self.summarized = True
        return self.recorder.summary(self.capture.entries(), self.otlp.entries())

    # the gateway watch -----------------------------------------------------------------------

    def broker_accept(self, record: Mapping[str, Any]) -> None:
        """A broker ``egress_accept`` sandboxd recorded: an admission ``BrokerMatch`` expects
        an Open event for, while the capture runs (from ``openshell_ready`` until the grade
        handoff or the summary; the grader's own connections have no supervisor). The API
        relay's admissions (``route``) name no host."""
        data = record.get("data") or {}
        if (
            not self.ready_recorded
            or self.handoff_recorded
            or self.summarized
            or "name" not in data
        ):
            return
        self.capture.broker.accept(data["name"], data.get("port"), self.clock_ms())

    def _watching(self) -> bool:
        return not (self.handoff_recorded or self.summarized or self.gateway_lost)

    async def stop_watch(self) -> None:
        task, self.watch_task = self.watch_task, None
        if task is not None and task is not asyncio.current_task():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _watch_loop(self, append, on_gateway_lost) -> None:
        while self._watching():
            await self.sleep(self.watch_seconds)
            if not self._watching():
                return
            try:
                lost = await self.watch_once(append, on_gateway_lost)
            except Exception:  # noqa: BLE001 - an unreadable state is read again
                logger.exception("the OpenShell gateway watch could not read its state")
                continue
            if lost:
                return

    async def watch_once(self, append, on_gateway_lost=None) -> bool:
        """One look: True when the gateway is gone (``gateway_lost`` set once and the sandbox
        failed through the watch's ``on_gateway_lost``); records ``restarted`` gaps."""
        state = await self._gateway_state()
        if not self._watching():
            return False  # a handoff or the close stopped it meanwhile
        if state is not None:
            active, pid = state
            if active not in GATEWAY_SERVING_STATES or pid in (None, "0"):
                self.gateway_lost = True
                logger.warning(
                    "the OpenShell gateway is gone (%s, MainPID %s): the sandbox fails",
                    active,
                    pid,
                )
                if on_gateway_lost is not None:
                    result = on_gateway_lost()
                    if asyncio.iscoroutine(result):
                        await result
                return True
            if self._gateway_pid is None:
                self._gateway_pid = pid
            elif pid != self._gateway_pid:
                self._gateway_pid = pid
                await self._gap(
                    append,
                    capture_module.Gap(
                        "gateway", "restarted", 1, "the gateway's main process changed"
                    ).data(),
                )
        await self._watch_supervisor(append)
        return False

    async def _gateway_state(self) -> tuple | None:
        """``(ActiveState, MainPID)`` of the gateway's unit, or None when unread."""
        out = await self.systemctl(
            "show", "-p", "ActiveState", "-p", "MainPID", self.layout.gateway_unit
        )
        shown = {}
        for line in (out or "").splitlines():
            name, separator, value = line.partition("=")
            if separator:
                shown[name.strip()] = value.strip()
        if "ActiveState" not in shown:
            return None
        return shown["ActiveState"], shown.get("MainPID")

    async def _watch_supervisor(self, append) -> None:
        """A supervisor container OpenShell restarted (its ``RestartCount`` grew, or its start
        time moved): a ``restarted`` gap of the supervisor (its log queue may have held events).
        An unreadable container is left to the next look."""
        try:
            document = await readback_module.inspect(
                self.service, self.state["ids"]["supervisor"]
            )
        except Exception:  # noqa: BLE001 - read again at the next look
            return
        count = document.get("RestartCount")
        started = (document.get("State") or {}).get("StartedAt")
        if type(count) is not int:
            count = 0
        current = (count, started)
        previous, self._supervisor_start = self._supervisor_start, current
        if previous is None or previous == current:
            return
        restarts = max(1, count - previous[0])
        await self._gap(
            append,
            capture_module.Gap(
                "supervisor",
                "restarted",
                restarts,
                "OpenShell restarted the supervisor container",
            ).data(),
        )

    # policy revisions -----------------------------------------------------------------------

    def check_policy(self, body: Mapping[str, Any]) -> PolicyRequest:
        if self.agent:
            raise VariantRefused(
                400,
                "invalid_request",
                "the hosted policy is fixed for the trial",
                {"reason": "set_by_run"},
            )
        if self.handed_off:
            raise VariantRefused(
                409, "sandbox_not_running", "the sandbox was handed to its grader"
            )
        # ``POST .../openshell/policy``: ``{policy, if_revision, note}`` (note null, absent or a
        # string of at most 256), with sandboxd's ``request_id`` and ``caller_kind``; any other key
        # is refused.
        if not set(body) <= set(POLICY_BODY_KEYS) or not (
            set(POLICY_BODY_KEYS) - {"note"}
        ) <= set(body):
            raise VariantRefused(
                400, "invalid_request", "policy takes {policy, if_revision, note}"
            )
        if type(body["if_revision"]) is not int or body["if_revision"] < 0:
            raise VariantRefused(
                400, "invalid_request", "if_revision is an integer >= 0"
            )
        if self.policy_in_flight or body["if_revision"] != self.revision:
            raise VariantRefused(
                409,
                "openshell_revision_conflict",
                "a stale or concurrent revision",
                {"current": self.revision},
            )
        note = body.get("note")
        if note is not None and (not isinstance(note, str) or len(note) > MAX_NOTE):
            raise VariantRefused(
                400, "invalid_request", "note is at most 256 characters"
            )
        policy = body["policy"]
        if not isinstance(policy, str):
            raise VariantRefused(400, "invalid_request", "policy is a string")
        data = policy.encode("utf-8")
        try:
            revision = op.check_revision(
                self.current, data, self.session["egress"]["plan"], self._platform()
            )
        except op.PolicyInvalid as exc:
            raise VariantRefused(
                400, "openshell_policy_invalid", str(exc), exc.details()
            ) from None
        except op.OutsideFence as exc:
            raise VariantRefused(
                400, "openshell_outside_fence", str(exc), exc.details()
            ) from None
        return PolicyRequest(revision, data, note)

    def _platform(self) -> Mapping[str, Any]:
        path = Path("/etc/chutes-sandbox/platform-endpoints.json")
        return json.loads(path.read_bytes())

    def policy_accept(self, request: PolicyRequest, caller_kind: str) -> dict:
        import hashlib

        owner = self.session["caller_kind"]
        return {
            "added": request.revision.added,
            "audit_endpoints": request.revision.audit_endpoints,
            "compiled_sha256": request.revision.compiled.compiled_sha256,
            "note_sha256": (
                None
                if request.note is None
                else hashlib.sha256(request.note.encode("utf-8")).hexdigest()
            ),
            "policy_sha256": request.revision.compiled.received_sha256,
            "removed": request.revision.removed,
            "requester": {"caller_kind": caller_kind, "owner": owner},
            "revision": self.revision + 1,
            "within_fence": True,
        }

    async def apply_policy(self, request: PolicyRequest, accepted_ms: int) -> dict:
        """Give the gateway the revision and wait (up to 300 s from the accept) for the
        supervisor to report the new version loaded. The outcome data, ``completed`` or
        ``failed``; an unsettled version at 300 s leaves the sandbox to fail (TimeoutError).

        ``failed`` only when the revision is known not to be in force: nothing was given to
        the gateway (``openshell_unavailable``), the gateway refused it, or its version reads
        back failed (``openshell_policy_invalid``); each settles ``Revisions``. Once the CLI
        was started, an error, a hang or an unreadable list is not a refusal: the version may
        still load, so it is polled again until the 300 s bound. sandboxd's route holds
        ``policy_in_flight`` from the accept to the recorded outcome."""
        number = self.revision + 1
        self.revisions.accept(number, accepted_ms)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + LOAD_BOUND_SECONDS
        try:
            path = self.layout.policy_dir / f"revision-{number}.json"
            # Root's, readable by the CLI's group as the start's policy inputs are.
            configs_module.write_private(
                path,
                request.revision.compiled.compiled_bytes,
                0o640,
                group=os.stat(self.layout.policy_dir).st_gid,
            )
            before = {row["version"] for row in await self.cli.revisions()}
        except (gateway_module.GatewayError, OSError, TimeoutError) as exc:
            logger.warning("the revision was not given to the gateway: %s", exc)
            self.revisions.settle()
            return self._policy_failed("openshell_unavailable")
        loads_before = len(self.loads)
        try:
            result = await self.cli.set_policy(path, timeout=LOAD_ROUTE_SECONDS)
        except (gateway_module.GatewayError, OSError, TimeoutError) as exc:
            logger.warning("policy set ended without an answer: %s", exc)
            result = None
        if (
            result is not None
            and result.rc != 0
            and b"timeout" not in result.stderr.lower()
        ):
            self.revisions.settle()
            return self._policy_failed("openshell_policy_invalid")
        while True:
            try:
                rows = await self.cli.revisions()
            except (gateway_module.GatewayError, OSError, TimeoutError) as exc:
                logger.warning("policy list did not read back: %s", exc)
                rows = None
            if rows is not None:
                new = [row for row in rows if row["version"] not in before]
                loaded = [row for row in new if row.get("status") == "loaded"]
                failed = [row for row in new if row.get("status") == "failed"]
                load = next(
                    (
                        entry
                        for entry in self.loads[loads_before:]
                        if entry.get("policy_hash")
                    ),
                    None,
                )
                if loaded and load is not None:
                    row = loaded[-1]
                    self.revisions.complete(
                        number, load["time_ms"], request.revision.compiled.endpoints
                    )
                    self.current = request.revision.compiled
                    self.revision = number
                    self.revision_log.append(
                        {
                            "audit_endpoints": request.revision.audit_endpoints,
                            "policy_sha256": request.revision.compiled.received_sha256,
                            "requester": self.session["caller_kind"],
                            "revision": number,
                            "time": ss.wall_time(),
                        }
                    )
                    return {
                        "connections_closed": None,
                        "error_code": None,
                        "gateway_policy_hash": row["hash"],
                        "gateway_version": row["version"],
                        "loaded_at_ms": load["time_ms"],
                        "status": "completed",
                        "supervisor_policy_hash": load["policy_hash"],
                    }
                if failed:
                    self.revisions.settle()
                    return self._policy_failed("openshell_policy_invalid")
            if loop.time() > deadline:
                raise TimeoutError("the revision did not load within 300 s")
            await self.sleep(0.5)

    @staticmethod
    def _policy_failed(code: str) -> dict:
        return {
            "connections_closed": None,
            "error_code": code,
            "gateway_policy_hash": None,
            "gateway_version": None,
            "loaded_at_ms": None,
            "status": "failed",
            "supervisor_policy_hash": None,
        }

    # credentials ------------------------------------------------------------------------------

    def check_envelope(self, body: bytes) -> tuple:
        """``(envelope, sha256, accept data)`` or a refusal before any record; a resend of an
        opened envelope is answered from its stored outcome (``("resend", outcome)``).
        """
        import hashlib

        if len(body) > MAX_ENVELOPE_BYTES:
            raise VariantRefused(
                413, "payload_too_large", "an envelope is at most 96 KiB"
            )
        digest = hashlib.sha256(body).hexdigest()
        if digest in self.credential_outcomes:
            return "resend", digest, self.credential_outcomes[digest]
        if self.handed_off:
            raise VariantRefused(
                409, "sandbox_not_running", "the sandbox was handed to its grader"
            )

        def refused(reason: str) -> VariantRefused:
            return VariantRefused(
                400, "credential_release_refused", reason, {"reason": reason}
            )

        # The cleartext checks before any record, in this order (the helper repeats them and opens
        # the envelope with the shared ``open_credential_release``): the shape (canonical bytes, the
        # shared module's envelope and header form), this sandbox, this session, its key-release
        # key, its providers with their profile digests (a hosted agent's only ``run-relay``).
        try:
            envelope = json.loads(body)
            if ss.canonical(envelope) != body:
                raise ValueError("not canonical")
        except (ValueError, TypeError, ss.SessionError):
            raise refused("malformed") from None
        if ss._credential_shape(envelope) is None:
            raise refused("malformed")
        header = envelope["header"]
        if header["sandbox_id"] != self.session["sandbox_id"]:
            raise refused("sandbox")
        if header["session_sha256"] != ss.session_sha256(self.session):
            raise refused("session_sha256")
        recipient = header["recipient_x25519"]
        if recipient != self.session["keys"]["key_release_x25519"]:
            raise refused("recipient")
        digests = {
            item["name"]: item["profile_sha256"]
            for item in self.session["openshell"]["providers"]
        }
        names = [provider["name"] for provider in header["providers"]]
        if any(
            digests.get(provider["name"]) != provider["profile_sha256"]
            for provider in header["providers"]
        ) or (self.agent and names != [ss.OPENSHELL_RELAY_PROVIDER]):
            raise refused("providers")
        replace = header["replace"]
        accept = {
            "envelope_sha256": digest,
            "providers": names,
            "recipient_x25519": recipient,
            "replace": replace,
        }
        return envelope, digest, accept

    async def open_envelope(self, envelope: Mapping[str, Any], digest: str) -> dict:
        """The helper's run, then the installed providers held to be in effect for the workload's
        new processes; the outcome data (no value, no value digest). The whole stays within the
        route's ``credentials.HELPER_SECONDS``."""
        import os

        from cryptography.hazmat.primitives import serialization

        loop = asyncio.get_running_loop()
        deadline = loop.time() + credentials_module.HELPER_SECONDS

        raw = self.release_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        fd = (
            os.memfd_create("chutes-openshell-key", os.MFD_CLOEXEC)
            if hasattr(os, "memfd_create")
            else None
        )
        if fd is None:
            raise RuntimeError("no memfd for the key descriptor")
        try:
            os.write(fd, raw)
            os.lseek(fd, 0, os.SEEK_SET)
            os.set_inheritable(fd, True)
            argv = credentials_module.helper_command(
                credentials_module.module_roots(), fd, self.key
            )
            process = await self.own.spawn_helper(argv, pass_fds=(fd,))
            request = {
                "envelope": envelope,
                "installed": sorted(self.installed),
                "unattached": sorted(self.unattached - self.installed),
                "profiles": {
                    provider.name: dict(provider.profile)
                    for provider in self.base.providers
                },
                "session": self.session,
            }
            stdout, _ = await asyncio.wait_for(
                process.communicate(json.dumps(request).encode("utf-8")),
                credentials_module.HELPER_SECONDS,
            )
            answer = credentials_module.parse_answer(process.returncode, stdout)
        finally:
            os.close(fd)
        if answer.get("result") == "ok":
            installed = sorted(answer.get("installed") or [])
            # In the gateway and attached from here on, in effect or not.
            self.installed.update(installed)
            self.unattached.difference_update(installed)
            if await self._providers_in_effect(installed, deadline):
                outcome = {
                    "error_code": None,
                    "installed": installed,
                    "refusal": None,
                    "status": "completed",
                }
            else:
                outcome = {
                    "error_code": "openshell_unavailable",
                    "installed": installed,
                    "refusal": None,
                    "status": "failed",
                }
        else:
            reason = answer.get("reason")
            if reason not in ss.CREDENTIAL_REFUSALS + ("install",):
                reason = "install"
            installed = []
            if reason == "install":
                # The providers the helper installed and attached before its failure are in
                # the gateway: recorded, so the outcome names them and a later release (a
                # replace) updates them rather than creating them again. A provider the gateway
                # took but whose attach failed is recorded apart (not installed: not in
                # effect), so the next release naming it updates it and requires its attach.
                installed = partly_installed(answer, self.session)
                self.installed.update(installed)
                self.unattached.difference_update(installed)
                self.unattached.update(
                    partly_installed(answer, self.session, "unattached")
                )
            outcome = {
                "error_code": "credential_release_refused",
                "installed": installed,
                "refusal": reason,
                "status": "failed",
            }
        self.credential_outcomes[digest] = outcome
        return outcome

    async def _providers_in_effect(self, names: Sequence[str], deadline: float) -> bool:
        """``sandbox provider attach`` returns once the gateway stored the
        attachment; the supervisor takes the provider's environment for new processes on its
        next settings poll (several seconds). Each installed provider is held to
        OpenShell's own readiness report (``GatewayCli.provider_in_effect``: READY with the
        workload boundary's launch environment installed) before the release reads
        ``completed``, within what is left of the route's deadline and at most
        ``PROVIDER_READY_SECONDS`` from now, so a release not in effect answers 503 within
        chutes-api's 60 s forward. A status the gateway ended as ``superseded`` (a policy
        revision or another release during the wait) is asked again while time is left.
        """
        loop = asyncio.get_running_loop()
        deadline = min(deadline, loop.time() + PROVIDER_READY_SECONDS)
        for name in names:
            while True:
                # The CLI's own --timeout ends its process's margin before the deadline.
                remaining = int(deadline - loop.time()) - (
                    gateway_module.PROVIDER_STATUS_MARGIN_SECONDS
                )
                if remaining < 1:
                    return False
                try:
                    state = await self.cli.provider_in_effect(name, remaining)
                except (asyncio.TimeoutError, OSError):
                    return False
                if state == gateway_module.PROVIDER_READY:
                    break
                if state != gateway_module.PROVIDER_SUPERSEDED:
                    return False
                await self.sleep(PROVIDER_SUPERSEDED_PAUSE_SECONDS)
        return True

    # the grade handoff ------------------------------------------------------------------------

    async def handoff(self, runtime: Mapping[str, Any], operations) -> dict:
        """The grade handoff (``handoff_module.run_handoff``), holding the sandbox's file lock
        (``_file_lock``) from before the watch ends until the operations are retargeted, and
        the copier's gate (``RootCopier.handing_off``): it starts once no file operation runs,
        the held root released first.
        """
        async with self._file_lock:
            async with self.copier.handing_off():
                return await self._handoff(runtime, operations)

    async def _handoff(self, runtime: Mapping[str, Any], operations) -> dict:
        # The handoff stops the gateway itself: the watch ends first.
        await self.stop_watch()

        async def stop_unit(name: str) -> None:
            unit = (
                self.layout.gateway_unit
                if name == "gateway"
                else self.layout.podman_unit
            )
            await self.systemctl("stop", unit)

        async def read_back() -> dict:
            return await grader_readback(self.own, self.session, self.key)

        async def protect_init() -> None:
            await protect_grader_init(
                self.own, self.session, self.key, self.spawn_helper
            )

        context = handoff_module.HandoffContext(
            key=self.key,
            sandbox_id=self.session["sandbox_id"],
            stop_pair=self.cli.stop,
            stop_unit=stop_unit,
            store=self.store,
            own=self.own,
            workload_container=self.workload_container,
            scratch=self.layout.base / "handoff",
            runtime=runtime,
            masks=self.masks,
            read_back=read_back,
            protect_init=protect_init,
        )
        outcome = await handoff_module.run_handoff(context)
        if isinstance(outcome.get("grader_posture"), Mapping):
            self.grader_posture = dict(outcome["grader_posture"])
        if outcome["status"] == "completed":
            self.handed_off = True
            operations.retarget(
                self.own, f"sbx-{self.session['sandbox_id']}", exec_spawn=None
            )
        return outcome

    # teardown and view ------------------------------------------------------------------------

    async def stop_pair(self) -> None:
        if not self.handed_off:
            try:
                await self.cli.stop()
            except Exception:  # noqa: BLE001 - the close goes on
                logger.exception("the OpenShell pair could not be stopped")

    async def teardown(self) -> None:
        self.copier.close()
        if not self.handed_off:
            try:
                await self.cli.delete()
            except Exception:  # noqa: BLE001
                pass
        for unit in (self.layout.gateway_unit, self.layout.podman_unit):
            try:
                await self.systemctl("stop", unit)
            except Exception:  # noqa: BLE001
                pass
        lifecycle_module.remove_image_store(self.layout)

    # the TD-held blobs ------------------------------------------------------------------------

    def _held_documents(self) -> list:
        """The export blobs sandboxd builds rather than keeps as files: the canonical posture
        read-back projections (both containers', and the grader's after a handoff), whose
        sha256 is each one's ``readback_sha256``, and the canonical list of the hook files
        (``hooks_sha256``)."""
        documents = []
        posture = self.session["posture"]
        for side in (posture["workload"], posture["supervisor"], self.grader_posture):
            if isinstance(side, Mapping):
                fields = {k: v for k, v in side.items() if k != "readback_sha256"}
                documents.append(ss.canonical(fields))
        lay = self.layout
        hook_files = {}
        for path in (lay.hook_json, lay.hook_config, self.hook_program):
            try:
                hook_files[path.name] = path.read_bytes()
            except OSError:
                return documents
        listing = [
            {"name": name, "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in sorted(hook_files.items())
        ]
        documents.append(
            json.dumps(listing, sort_keys=True, separators=(",", ":")).encode("ascii")
        )
        return documents

    def _held_files(self) -> list:
        """The export blobs the TD keeps as files: the gateway TOML, the Podman service's
        ``containers.conf`` and ``storage.conf``, the hook's JSON, its configuration and program, a
        hosted agent's relay CA bundle, the two OCSF capture files and the OTLP capture files. Never
        the gateway's database, its TLS material, the CLI's client files or an envelope."""
        lay = self.layout
        paths = [
            lay.gateway_toml,
            lay.containers_conf,
            lay.storage_conf,
            lay.hook_json,
            lay.hook_config,
            self.hook_program,
            lay.relay_ca,
            lay.capture_dir / ss.OCSF_CAPTURE_NAMES["gateway"],
            lay.capture_dir / ss.OCSF_CAPTURE_NAMES["supervisor"],
        ]
        try:
            paths += sorted(
                path for path in lay.otlp_dir.iterdir() if path.name.startswith("otlp-")
            )
        except OSError:
            pass
        return paths

    def held_blob(self, digest: str) -> bytes | None:
        """The TD-held export blob named by ``digest`` (sandbox-api's final sync reads it at
        ``GET /outputs/<sha256>`` and stores it when its bytes hash to the name), or None.
        """
        for data in self._held_documents():
            if hashlib.sha256(data).hexdigest() == digest:
                return data
        for path in self._held_files():
            try:
                if not path.is_file() or path.stat().st_size > HELD_BLOB_MAX_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if hashlib.sha256(data).hexdigest() == digest:
                return data
        return None

    def view(self) -> dict:
        shell = self.session["openshell"]
        installed = self.installed
        return {
            "advisor": "off",
            "base_audit_endpoints": self.base.audit_endpoints,
            "base_policy_sha256": shell["base_policy_sha256"],
            "binaries": dict(shell["binaries"]),
            "decisions": {
                "by": self.recorder.summary_counts(),
                "recorded": self.recorder.recorded,
            },
            "fence": {
                "allow": list(self.session["egress"]["plan"]["agent"]["allow"]),
                "derivation": shell["fence"]["derivation"],
                "plan_sha256": shell["fence"]["plan_sha256"],
            },
            "log_gaps": [
                {"count": gap["count"], "kind": gap["kind"], "source": gap["source"]}
                for gap in self.gaps
            ],
            "placement": shell["placement"],
            "providers": [
                {
                    "name": item["name"],
                    "profile_sha256": item["profile_sha256"],
                    "sealed": item["name"] in installed,
                }
                for item in shell["providers"]
            ],
            "revisions": list(self.revision_log),
            "telemetry": {
                "denied_names": list(shell["telemetry"]["denied_names"]),
                "enabled": False,
            },
            "version": shell["version"],
        }


def partly_installed(
    answer: Mapping[str, Any], session: Mapping[str, Any], field: str = "installed"
) -> list:
    """The sorted, distinct names an ``install`` refusal's answer lists in ``field``
    (``installed``: installed and attached before its failure; ``unattached``: taken by the
    gateway, its attach failed), each one of the session's providers (the shared module's rule
    for the outcome's ``installed``); anything else in the answer is dropped."""
    names = {item["name"] for item in session["openshell"]["providers"]}
    listed = answer.get(field)
    if not isinstance(listed, list):
        return []
    return sorted({name for name in listed if isinstance(name, str) and name in names})


async def protect_grader_init(
    own,
    session: Mapping[str, Any],
    key: str,
    spawn_helper: Callable[..., Any],
    *,
    protect: Callable[..., Awaitable[Any]] = proctree_module.protect_main,
) -> Any:
    """The grader's init (the standard workload's: the shell and its idle sleep) at
    ``proctree.INIT_OOM_SCORE_ADJ``, read back, as a standard runc workload's begin sets its
    container's (``proctree.protect_main``: the pid held by a pidfd, one of the sandbox's own
    cgroup's processes before and after the write); the grader's main pid from its inspect.
    Raises when it cannot be done (the handoff then fails)."""
    container = f"sbx-{session['sandbox_id']}"
    document = await readback_module.inspect(own, container)
    pid = (document.get("State") or {}).get("Pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        pid = None
    return await protect(pid, f"/{SANDBOX_CGROUP_BASE}/{key}", spawn_helper)


async def grader_readback(own, session: Mapping[str, Any], key: str) -> dict:
    """The grader's ``Readback``: its inspect, bundle, /proc and cgroup limits."""
    container = f"sbx-{session['sandbox_id']}"
    document = await readback_module.inspect(own, container)
    pid = (document.get("State") or {}).get("Pid")
    if not isinstance(pid, int) or pid <= 0:
        raise RuntimeError("the grader is not running")
    bundle = readback_module.read_bundle(own.paths.root, document.get("Id") or "")
    proc = readback_module.read_proc(pid)
    limits = readback_module.read_limits(proc.cgroup)
    fields = readback_module.projection(container, document, bundle, proc, limits)
    return readback_module.finish(fields)

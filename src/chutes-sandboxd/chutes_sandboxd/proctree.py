"""Finding and killing an exec's process tree from the host side.

Every container process lives in the container's cgroup under
``/sys/fs/cgroup/chutes-sandboxes/<id>/`` (not the ``pull``/``helpers`` leaves). An exec's root is
a container process whose parent lies outside the container (the exec session's conmon), other
than the container's main process. sandboxd attributes a new root to an exec by a snapshot taken
before and after it starts the exec, serialized by one lock, and kills the tree (the root and its
descendants by parent pid) with SIGKILL. A process that detaches stays confined to the container
cgroup, as with Docker providers.

**runc's setup stages are not roots.** While ``runc exec`` sets an exec up, its stages
(``runc:[0:PARENT]``, ``runc:[1:CHILD]``, ``runc:[2:INIT]``) are each a process of the container's
cgroup whose parent, the ``runc`` process, is outside it: three new roots at once, the first two of
which exit within milliseconds. A root attributed then (the lowest pid, ``runc:[0:PARENT]``) can be
gone when a cancel comes, so the cancel would signal nothing, kill only the podman helper
(``outcome_unknown``) and leave the exec's tree running. A new root counts only once it is
``settled``: its parent is not the OCI runtime (``RUNTIME_COMMS``, read from the host process's
``comm``, which no workload can set). ``runc`` exits once the exec's process runs, which its
session's conmon (a subreaper) then parents; the setup stages have ended by then. An exec whose root
is still not seen when it is killed gets one more look then (``Operations``).

**A runc exec's root is runc's own pid file.** Each runc ``podman exec`` sandboxd starts carries a
token of its own (``oci_runtime.exec_token_flag``); the runtime wrapper records it beside conmon's
pid file, and runc writes the exec's process id there (``oci_runtime.runc_exec_pid``). ``attribute``
with a ``token`` waits for that pid (``take_token_root``: a process of the container, not its main
process), so no snapshot, no setup stage and no other exec's process enters it; an exec not seen in
its window is found later by the same token (``Operations``), whatever other exec is unseen, while
its runtime call is still pending (``token_pending``: a process of the slot's own leaves names its
token: the session's conmon, the wrapper, or a podman child before it runs conmon). The snapshot
attribution above (with ``settled``) stays for a gVisor slot's records and sandboxd's own execs
there; no runc exec uses it. A runtime call still pending when that late look's bound ends is ended
(``kill_token_call``): the processes naming its token and every process of the slot descending from
them (runc, its setup stages, anything runc started) are stopped, then SIGKILLed, so none of the
call is left running until the close.

A saved root is only a number, and Linux reuses pids: before any signal the root must still be a
process of the container's cgroup with the start time recorded when it was attributed, and the
descendants are drawn from the container's cgroup only. A root that exited (or whose pid now
names another process, inside or outside the container), or whose start time was never read, is
never signalled.

Signals go through pidfds, never a bare pid: each candidate is first held by a pidfd, then its
identity and container membership are checked, then it is signalled through that pidfd. A pid that
changed hands after its pidfd was opened fails the check; one that changes hands after the check
cannot be reached through the pidfd (it names the exited process, ESRCH), so a reused pid of a host
process is never signalled. ``kill_tree`` returns the pids actually signalled.

The main process's pid (``main_pid``) is read once the container started (``begin``); the read (a
``podman container inspect``, in the slot's cgroup) runs beside the begin's outcome, not before it
(``read_main_pid``), and every exec and background process waits for it (``main_pid_ready``)
before it takes its snapshot, so each is attributed with the main process known. The read's own
time and each wait for it are logged, so sandboxd's journal shows how long an exec or process that
came just after ``running`` waited for the read.

A whole cgroup is killed through ``cgroup.kill`` (``kill_cgroup``, ``kill_and_drain``): one write by
the calling process, which is outside the sandbox's cgroup. A podman started inside a slot that is
held at its ``pids.max`` cannot create its threads, so neither ``podman kill`` nor ``podman rm`` can
be the first step of a close or a teardown. sandboxd kills the container's own cgroups this way
(``container_cgroups``: conmon, in ``helpers``, lives to record the exit podman reads back); the
agent's teardown kills the whole of the slot's cgroup.

**A gVisor slot.** Its workload processes are not host processes (the Sentry runs them), so
``GvisorProcTree`` keeps the attribution and kill algorithm above over another process source,
``RunscProcSource``:

* **The exec's root** is runsc's own internal PID record for that exec: the measured exec wrapper
  (``ss.GVISOR_EXEC_WRAPPER_PATH``) adds ``--internal-pid-file`` to conmon's ``runsc exec``, and
  runsc writes the exec's sandbox PID to ``<userdata>/<exec session>/exec_pid.internal``
  (``oci_runtime.exec_pid_records``). podman deletes the session directory when the exec ends, so
  the record is read while the exec runs: the before and after snapshot under the one lock sees
  the new exec session's record, and its PID is the root. An exec sandboxd starts for the
  API (an exec, a background process, a log copier) is bound by its token instead, as a runc exec
  is: the wrapper also writes the token beside conmon's pid file, and the root is the record of the
  session that token names (``GvisorProcTree.take_token_root``); sandboxd's own execs (the copiers,
  the begin probe) keep the snapshot. A pending call ended at its late look's bound
  (``kill_token_call``) is ended on the host only (its exec's process is the Sentry's), and a record
  it left is taken by its token (``late_record_root``) for the tree kill. The container's main
  process (PID 1 inside: the workload init's shell, its idle ``sleep`` a child in PID 1's process
  group) has no record and is never a root.
* **Its tree** comes from one ``runsc ps`` listing of the container (the table: at this release
  ``--format=json`` prints the PIDs only), read by its numeric ``PID``, ``PPID`` and ``PGID``
  columns only (never ``CMD``, a short name, or ``STIME``, minutes): the root's descendants by
  parent PID, plus every process still in the root's process group with its own descendants (a
  background child whose parent exited is re-parented to PID 1 and keeps the group).
* **The kill** is ``runsc kill --pid=<p> <container id> KILL`` per process, descendants first
  (deepest first), the root last, each runsc from the slot's ``helpers`` leaf. A root that answers
  "no such process" once its descendants were signalled ended by their deaths (a shell exits when
  its children die) and counts as signalled; a root gone before any of its tree was signalled
  does not.
* **Identity.** Before the listing and again before the first signal, the exec's record must still
  exist and name the same PID: a root whose record is gone (its exec ended) is never signalled by
  number, nor is its process group (a new process holding the number would lead a group of that
  number). Within one exec session the record and the root's PID belong together; a PID inside one
  gVisor sandbox is reused only after a wrap of its PID space (residual: a root that exited and
  whose number was reused by another process of the same sandbox before podman removed the exec
  session's directory; its effects stay within the sandbox's own processes).
* **Bounded, never on the loop.** A gVisor tree kill runs runsc: one listing (8-24 ms per call,
  measured), then the kills, ``RUNSC_KILL_CONCURRENCY`` at a time, within
  ``RUNSC_KILL_BOUND_SECONDS`` in all; a tree larger than the bound allows is signalled in part and
  the rest logged (the class's host pids limit bounds it; the close kills the slot's whole cgroup).
  sandboxd's operations kill a gVisor tree with ``kill_tree_async`` on asyncio subprocesses, bounded
  by ``KILL_TREE_SECONDS`` in all, so the event loop keeps serving meanwhile; the synchronous
  ``kill_tree`` stays for direct callers. A host tree's kill (pidfds) never blocks and runs at once
  either way.
"""

from __future__ import annotations

import asyncio
import ctypes
import logging
import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .oci_runtime import (
    exec_pid_records,
    gvisor_exec_pid,
    names_exec_token,
    runc_exec_pid,
    untokened_exec_pid_records,
)
from .podman import (
    CHILD_CGROUPS,
    PODMAN_ENV,
    _join_cgroup,
    argv_contains_forbidden,
    sandbox_cgroup,
)

# Linux's unified syscall numbers (x86_64 and every architecture with the generic table), used
# when the Python build has no os.pidfd_open / signal.pidfd_send_signal wrappers.
SYS_PIDFD_SEND_SIGNAL = 424
SYS_PIDFD_OPEN = 434

# The wait for a killed cgroup to empty polls at this interval.
CGROUP_DRAIN_POLL_SECONDS = 0.02

# The OCI runtime's process names (``/proc/<pid>/comm`` of a host process): while one is a new
# root's parent, that root is one of its setup stages, not the exec's own process.
RUNTIME_COMMS = frozenset({"runc"})
# A tree kill stops the tree round by round, at most this many rounds, before it kills.
STOP_ROUNDS = 64

logger = logging.getLogger("chutes_sandboxd")


def kill_cgroup(cgroup: Path) -> bool:
    """SIGKILL every process in ``cgroup`` and below it: ``1`` written to its ``cgroup.kill``
    (cgroup v2). False when there is no such cgroup or file, or the write is refused. The file
    is never created: a cgroup has it or not."""
    try:
        fd = os.open(cgroup / "cgroup.kill", os.O_WRONLY)
    except OSError:
        return False
    try:
        os.write(fd, b"1")
    except OSError:
        return False
    finally:
        os.close(fd)
    return True


def cgroup_empty(cgroup: Path) -> bool:
    """No process is left in ``cgroup`` or below it: its ``cgroup.events`` reads ``populated 0``
    and, where the pids controller counts there (``pids.current``), no task is still charged (a
    killed process counts against ``pids.max`` until it is reaped). A cgroup that is gone is
    empty; one that cannot be read is not."""
    try:
        events = (cgroup / "cgroup.events").read_text()
    except FileNotFoundError:
        return not cgroup.exists()
    except OSError:
        return False
    if "populated 0" not in events.splitlines():
        return False
    try:
        return (cgroup / "pids.current").read_text().strip() == "0"
    except FileNotFoundError:
        return True
    except OSError:
        return False


def container_cgroups(parent: Path) -> list[Path]:
    """The cgroups under the sandbox's ``parent`` that hold the container's processes: every
    child but the wrapper's leaves (``container_pids`` reads the same ones)."""
    try:
        return sorted(
            child
            for child in parent.iterdir()
            if child.is_dir() and child.name not in CHILD_CGROUPS
        )
    except OSError:
        return []


async def kill_and_drain(
    cgroups,
    bound: float,
    *,
    poll: float = CGROUP_DRAIN_POLL_SECONDS,
    sleep=asyncio.sleep,
) -> bool:
    """``kill_cgroup`` each of ``cgroups``, then wait, for at most ``bound`` seconds, until every
    one it killed is empty (``cgroup_empty``). True when all of them were killed and are empty;
    False when one could not be killed (nothing is waited for it) or still holds a process.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + bound
    cgroups = list(cgroups)
    killed = [cgroup for cgroup in cgroups if kill_cgroup(cgroup)]
    while not all(cgroup_empty(cgroup) for cgroup in killed):
        if loop.time() + poll > deadline:
            return False
        await sleep(poll)
    return len(killed) == len(cgroups)


def _syscall(number: int, *arguments) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.syscall(number, *arguments)
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))  # ESRCH is ProcessLookupError
    return result


def pidfd_open(pid: int) -> int:
    """A pidfd for ``pid`` (the process holding it now)."""
    if hasattr(os, "pidfd_open"):
        return os.pidfd_open(pid)
    return _syscall(SYS_PIDFD_OPEN, ctypes.c_int(pid), ctypes.c_uint(0))


def pidfd_send_signal(pidfd: int, sig: int) -> None:
    """Signal the process the pidfd was opened for; ProcessLookupError once it has exited."""
    if hasattr(signal, "pidfd_send_signal"):
        signal.pidfd_send_signal(pidfd, sig)
        return
    _syscall(
        SYS_PIDFD_SEND_SIGNAL,
        ctypes.c_int(pidfd),
        ctypes.c_int(sig),
        None,
        ctypes.c_uint(0),
    )


def in_container_cgroup(pid: int, cgroup: str, proc_root: Path = Path("/proc")) -> bool:
    """Whether ``pid``'s cgroup v2 path lies under ``cgroup`` (``/chutes-sandboxes/<key>``, as
    ``/proc/<pid>/cgroup`` names it in sandboxd's cgroup namespace) and outside its ``pull`` and
    ``helpers`` leaves: one of the container's own processes."""
    try:
        lines = (proc_root / str(pid) / "cgroup").read_text().splitlines()
    except OSError:
        return False
    for line in lines:
        if line.startswith("0::"):
            path = line[3:].rstrip("/")
            if not path.startswith(cgroup + "/"):
                return False
            return path[len(cgroup) + 1 :].split("/", 1)[0] not in CHILD_CGROUPS
    return False


async def wait_main_exit(
    pid: int,
    cgroup: str,
    *,
    proc_root: Path = Path("/proc"),
    open_handle: Callable[[int], int] = pidfd_open,
    signal_handle: Callable[[int, int], None] = pidfd_send_signal,
) -> bool:
    """Wait until the container's main process ``pid`` has ended, through a pidfd (it
    becomes readable when the process exits; sandboxd is not its parent, and no process is
    started for the wait). True once it ended, or when it was already gone; False at once for a
    pid that is not one of the container's own processes (``in_container_cgroup``): a reused
    number is never watched."""
    try:
        handle = open_handle(pid)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    try:
        if not in_container_cgroup(pid, cgroup, proc_root):
            try:
                signal_handle(handle, 0)
            except ProcessLookupError:
                return True  # it ended between the pidfd and the read of its cgroup
            return False
        loop = asyncio.get_running_loop()
        ended = loop.create_future()

        def readable() -> None:
            if not ended.done():
                ended.set_result(None)

        loop.add_reader(handle, readable)
        try:
            await ended
        finally:
            loop.remove_reader(handle)
        return True
    finally:
        os.close(handle)


# A runc workload container's init, the idle ``sleep infinity`` the container runs as its main
# process, at this oom_score_adj. The container is created at 0 (``--oom-score-adj=0``), which
# runc gives the init and every exec (podman copies the container's process spec into each
# exec's), so the slot's OOM killer would weigh the init like a workload process; at -1000 it
# never takes it, and a runc OOM ends a workload process while the sandbox runs on, as under
# Docker. Every exec keeps 0. The init is a shell with the idle sleep its one child
# (``chutes_sandbox.container``); both are set.
INIT_OOM_SCORE_ADJ = -1000
# util-linux's choom, run as one of sandboxd's helpers (``Podman.spawn_helper``): a root process
# takes the bounding set again at exec, so it holds CAP_SYS_RESOURCE, which a score below the
# init's ``oom_score_adj_min`` (0, set by runc's privileged write) needs and sandboxd itself
# dropped (``capabilities``).
CHOOM = "/usr/bin/choom"
PROTECT_SECONDS = 30.0
# How often protect_main looks for the init's child while the init starts it.
INIT_CHILD_POLL_SECONDS = 0.01


class ProtectError(RuntimeError):
    """The container's init could not be set to ``INIT_OOM_SCORE_ADJ`` and read back."""


def parent_pid(pid: int, proc_root: Path = Path("/proc")) -> int | None:
    """proc(5) ``stat``'s ppid of ``pid`` (None once it has exited)."""
    try:
        stat = (proc_root / str(pid) / "stat").read_text()
        return int(stat[stat.rfind(")") + 2 :].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def init_children(pid: int, cgroup: str, proc_root: Path = Path("/proc")) -> list[int]:
    """The container's own processes (``in_container_cgroup``) whose parent is ``pid``,
    sorted. Read from every process's ``stat`` (no ``/proc/<pid>/task/<tid>/children``, which a
    kernel without CONFIG_PROC_CHILDREN lacks)."""
    try:
        names = [entry.name for entry in proc_root.iterdir()]
    except OSError:
        return []
    return sorted(
        int(name)
        for name in names
        if name.isdigit()
        and parent_pid(int(name), proc_root) == pid
        and in_container_cgroup(int(name), cgroup, proc_root)
    )


async def protect_main(
    pid: int | None,
    cgroup: str,
    spawn_helper: Callable[..., Any],
    *,
    proc_root: Path = Path("/proc"),
    open_handle: Callable[[int], int] = pidfd_open,
    signal_handle: Callable[[int, int], None] = pidfd_send_signal,
    close_handle: Callable[[int], None] = os.close,
    timeout: float = PROTECT_SECONDS,
    pause: Callable[[float], Any] = asyncio.sleep,
) -> int:
    """Set the container's main process ``pid`` (a runc container's init) to
    ``INIT_OOM_SCORE_ADJ`` with ``choom`` and read it back; returns the value read. The pid is
    held by a pidfd first and must be one of the container's own processes
    (``in_container_cgroup``) before the write and still alive, in the container, after it, so a
    reused number is never changed. ProtectError otherwise (begin then fails closed).

    The init (the zombie-reaping init, ``chutes_sandbox.container``) is a shell, and its one child
    the idle ``sleep``, which runc started at 0 too. An OOM kill of the sleep would end the shell
    with it, and so the container, so the child is set
    and read back the same way, and must also be the init's child before the write and after it.
    The shell forks it as it starts: it is waited for within ``timeout``; none then, or more than
    one, is a ProtectError."""
    if pid is None:
        raise ProtectError("the container's main pid is unknown")
    deadline = time.monotonic() + timeout
    kwargs = {
        "proc_root": proc_root,
        "open_handle": open_handle,
        "signal_handle": signal_handle,
        "close_handle": close_handle,
        "timeout": timeout,
    }
    value = await _protect_one(pid, "main process", cgroup, spawn_helper, **kwargs)
    while True:
        children = init_children(pid, cgroup, proc_root)
        if len(children) > 1:
            raise ProtectError(
                f"the container's init {pid} has {len(children)} children, not its one sleep"
            )
        if children:
            break
        if time.monotonic() >= deadline:
            raise ProtectError(
                f"the container's init {pid} started no child within {timeout:g} s"
            )
        await pause(INIT_CHILD_POLL_SECONDS)
    await _protect_one(
        children[0], "init's child", cgroup, spawn_helper, parent=pid, **kwargs
    )
    return value


async def _protect_one(
    pid: int,
    what: str,
    cgroup: str,
    spawn_helper: Callable[..., Any],
    *,
    proc_root: Path,
    open_handle: Callable[[int], int],
    signal_handle: Callable[[int, int], None],
    close_handle: Callable[[int], None],
    timeout: float,
    parent: int | None = None,
) -> int:
    """``protect_main``'s write and read-back of one process ``pid`` (``what`` names it);
    ``parent``: the parent it must have, before the write and after it."""

    def ours() -> bool:
        return in_container_cgroup(pid, cgroup, proc_root) and (
            parent is None or parent_pid(pid, proc_root) == parent
        )

    try:
        handle = open_handle(pid)
    except OSError as exc:
        raise ProtectError(f"the container's {what} {pid} is gone: {exc}") from exc
    try:
        if not ours():
            raise ProtectError(f"pid {pid} is not one of the container's processes")
        process = await spawn_helper(
            [CHOOM, "-n", str(INIT_OOM_SCORE_ADJ), "-p", str(pid)]
        )
        try:
            _, stderr = await asyncio.wait_for(process.communicate(), timeout)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
            raise ProtectError(f"choom did not end within {timeout:g} s") from None
        if process.returncode != 0:
            detail = (stderr or b"")[:200].decode("utf-8", "replace").strip()
            raise ProtectError(f"choom exited {process.returncode}: {detail}")
        try:
            signal_handle(handle, 0)
        except ProcessLookupError:
            raise ProtectError(f"the container's {what} {pid} ended") from None
        try:
            value = int((proc_root / str(pid) / "oom_score_adj").read_text().strip())
        except (OSError, ValueError) as exc:
            raise ProtectError(f"oom_score_adj of {pid} is unreadable: {exc}") from exc
        if value != INIT_OOM_SCORE_ADJ or not ours():
            raise ProtectError(
                f"the container's {what} {pid} reads back oom_score_adj {value}"
            )
        logger.info(
            "the container's %s %s at oom_score_adj %s (read back)", what, pid, value
        )
        return value
    finally:
        close_handle(handle)


class ProcTree:
    def __init__(
        self,
        key: str,
        *,
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        proc_root: Path = Path("/proc"),
        open_handle: Callable[[int], Any] = pidfd_open,
        signal_handle: Callable[[Any, int], None] = pidfd_send_signal,
        close_handle: Callable[[Any], None] = os.close,
        sleep=asyncio.sleep,
    ):
        """``key``: the sandbox's object key, which names its cgroup: the sandbox id, or a
        prepared slot's token."""
        self.parent_cgroup = sandbox_cgroup(key, cgroup_root)
        self.proc_root = proc_root
        self._open = open_handle
        self._signal = signal_handle
        self._close = close_handle
        self._sleep = sleep
        self.main_pid: int | None = None
        self.main_pid_task: asyncio.Task | None = None
        self.lock = asyncio.Lock()
        self.known_roots: set[int] = set()
        # root pid -> its start time (proc(5) stat field 22) when it was attributed
        self.identities: dict[int, int | None] = {}
        # Roots of sandboxd's own execs (a gVisor slot's copiers and begin probe):
        # registered, under the lock, while they run, so no exec's attribution and no sweep
        # takes them (they are known roots too).
        self.internal_roots: set[int] = set()

    def read_main_pid(self, reader: Callable[[], Any]) -> asyncio.Task:
        """Read the main process's pid with ``reader`` (an async callable answering the pid or
        None) in a task of its own; ``main_pid_ready`` waits for it. The read's time is logged
        once it ends."""
        began = time.monotonic()

        async def read() -> None:
            try:
                self.main_pid = await reader()
            finally:
                logger.info(
                    "the main process's pid read (beside begin's outcome) took %.3f s",
                    time.monotonic() - began,
                )

        self.main_pid_task = asyncio.ensure_future(read())
        return self.main_pid_task

    async def main_pid_ready(self) -> float:
        """Until the main process's pid read ended (a failed read leaves ``main_pid`` None, as a
        read that answered nothing does). Returns the seconds waited for it (0 when it had
        ended), which the caller logs."""
        task = self.main_pid_task
        if task is None or task.done():
            return 0.0
        began = time.monotonic()
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            if not task.cancelled():
                raise
        except Exception:  # noqa: BLE001 - the pid stays unknown, as an unanswered read
            pass
        return time.monotonic() - began

    def container_pids(self) -> set[int]:
        pids: set[int] = set()
        if not self.parent_cgroup.is_dir():
            return pids
        for directory in self.parent_cgroup.iterdir():
            if not directory.is_dir() or directory.name in CHILD_CGROUPS:
                continue
            for procs in [
                directory / "cgroup.procs",
                *directory.rglob("*/cgroup.procs"),
            ]:
                try:
                    pids.update(int(line) for line in procs.read_text().split())
                except (OSError, ValueError):
                    continue
        return pids

    def _stat_fields(self, pid: int) -> list[str] | None:
        try:
            stat = (self.proc_root / str(pid) / "stat").read_text()
        except OSError:
            return None
        return stat[stat.rfind(")") + 2 :].split()

    def parent_of(self, pid: int) -> int | None:
        fields = self._stat_fields(pid)
        try:
            return int(fields[1]) if fields is not None else None
        except (IndexError, ValueError):
            return None

    def comm(self, pid: int) -> str | None:
        """A process's ``comm`` (None once it has exited)."""
        try:
            return (self.proc_root / str(pid) / "comm").read_text().rstrip("\n")
        except OSError:
            return None

    def settled(self, root: int) -> bool:
        """Whether a new root is a process's own: its parent is not the OCI runtime still
        setting it up (``RUNTIME_COMMS``; runc's setup stages are its children until it exits). A
        root that has exited is not settled. A parent whose name cannot be read has exited: runc
        outlives its setup stages (it waits for them), so the root it left is the exec's own.
        """
        parent = self.parent_of(root)
        if parent is None:
            return False
        return self.comm(parent) not in RUNTIME_COMMS

    def new_roots(self, before: set[int]) -> set[int]:
        """The settled roots new since ``before`` and attributed to nothing."""
        return {
            root
            for root in self.exec_roots() - before - self.known_roots
            if self.settled(root)
        }

    def start_time(self, pid: int) -> int | None:
        """proc(5) ``starttime`` (field 22): with the pid, a process's identity."""
        fields = self._stat_fields(pid)
        try:
            return int(fields[19]) if fields is not None else None
        except (IndexError, ValueError):
            return None

    def exec_roots(self) -> set[int]:
        pids = self.container_pids()
        roots = set()
        for pid in pids:
            if pid == self.main_pid:
                continue
            parent = self.parent_of(pid)
            if parent is not None and parent not in pids:
                roots.add(pid)
        return roots

    def descendants(self, root: int) -> list[int]:
        pids = self.container_pids()
        children: dict[int, list[int]] = {}
        for pid in pids:
            parent = self.parent_of(pid)
            if parent is not None:
                children.setdefault(parent, []).append(pid)
        order, queue = [], [root]
        while queue:
            current = queue.pop(0)
            for child in sorted(children.get(current, [])):
                if child not in order:
                    order.append(child)
                    queue.append(child)
        return order

    def remember(self, root: int) -> int:
        """Record an attributed root and its identity."""
        self.known_roots.add(root)
        self.identities[root] = self.start_time(root)
        return root

    def kill_tree(self, root: int | None) -> list[int]:
        """SIGKILL the root's descendants and the root through pidfds, only while the root is
        still the attributed process of the container; returns the pids signalled.

        The tree is stopped before it is killed, so no process of it forks a child the
        kill would miss (a cancel right at an exec's start met its shell while it forked: the
        children were reparented to the container's init and ran on). The root is held by a
        pidfd and checked (a process of the container, its recorded start time), then
        SIGSTOPped; then, round by round, every process of the container that descends from it
        is held, checked a member, and SIGSTOPped, until a round finds none new (a stopped
        process forks nothing more; ``STOP_ROUNDS`` at most). Every held process is then
        SIGKILLed, descendants deepest first and the root last.

        Only ESRCH from a pidfd open means "exited already"; any other error (a
        process's fd limit, say) raises. Whatever raises once the root is stopped, every held
        process is still SIGKILLed before the handles are released, so nothing is left stopped.
        """
        if root is None:
            return []
        recorded = self.identities.pop(root, None)
        self.known_roots.discard(root)
        if recorded is None:
            return (
                []
            )  # no identity was ever read: a bare number is never signalled
        if root not in self.container_pids() or self.start_time(root) != recorded:
            return []
        handles: dict[int, Any] = {}
        # once the root is stopped, until every held process got its SIGKILL
        stopped = False
        try:
            try:
                handles[root] = self._open(root)
            except ProcessLookupError:
                return []  # exited already: nothing to hold
            # Identity and membership are checked only now, with the root held.
            if root not in self.container_pids() or self.start_time(root) != recorded:
                return []
            try:
                self._signal(handles[root], signal.SIGSTOP)
            except OSError:
                return []  # it exited after the check (ESRCH)
            stopped = True
            for _ in range(STOP_ROUNDS):
                new = [pid for pid in self.descendants(root) if pid not in handles]
                for pid in new:
                    try:
                        handles[pid] = self._open(pid)
                    except ProcessLookupError:
                        continue  # exited already
                members = self.container_pids()
                stopped_any = False
                for pid in new:
                    if pid not in handles:
                        continue
                    if pid not in members:
                        self._release(handles.pop(pid))
                        continue
                    try:
                        self._signal(handles[pid], signal.SIGSTOP)
                    except OSError:
                        continue  # it exited after the check
                    stopped_any = True
                if not stopped_any:
                    break
            order = [pid for pid in reversed(self.descendants(root)) if pid in handles]
            order += [pid for pid in handles if pid not in order and pid != root]
            order.append(root)
            signalled = []
            for pid in order:
                try:
                    self._signal(handles[pid], signal.SIGKILL)
                except OSError:
                    continue  # it exited (ESRCH): its pid is not reached
                signalled.append(pid)
            stopped = False
            return signalled
        finally:
            if stopped:
                # Something raised after the root's SIGSTOP: no held process stays stopped.
                for handle in handles.values():
                    try:
                        self._signal(handle, signal.SIGKILL)
                    except OSError:
                        pass
            for handle in handles.values():
                self._release(handle)

    def _release(self, handle: Any) -> None:
        try:
            self._close(handle)
        except OSError:
            pass

    # Whether ``kill_tree`` can block (it runs another program): sandboxd's operations then kill a
    # tree only through ``kill_tree_async``. A host tree signals through pidfds and never blocks.
    kill_blocks = False

    async def kill_tree_async(self, root: int | None) -> list[int]:
        """``kill_tree`` for the event loop: the host tree's runs at once (no await)."""
        return self.kill_tree(root)

    # This tree's execs are bound by token (a runc slot: runc's own pid file through the
    # runtime wrapper's record); a gVisor slot's are not (its records, by snapshot).
    exec_tokens = True

    async def attribute(
        self,
        before: set[int] | None,
        *,
        finished: Callable[[], bool] = lambda: False,
        attempts: int = 100,
        step: float = 0.02,
        token: str | None = None,
        store_root: Path | None = None,
    ):
        """The exec's root; None when the exec ended before it was seen (nothing is left to kill)
        or none appeared within ``attempts * step`` seconds. With ``token`` (a runc exec):
        the process runc's pid file names for that token (``take_token_root``), ``before`` unused.
        Otherwise the one new root since ``before``, where only a ``settled`` root counts (never
        one of runc's setup stages).
        """
        for _ in range(attempts):
            if token is not None:
                root = self.take_token_root(token, store_root)
                if root is not None:
                    return root
            else:
                new = self.new_roots(before)
                if new:
                    return self.remember(min(new))
            if finished():
                return None
            await self._sleep(step)
        return None

    def token_pid(self, token: str, store_root: Path | None) -> int | None:
        """The pid runc wrote for the exec bound to ``token`` (``oci_runtime.runc_exec_pid``)."""
        if store_root is None:
            return None
        return runc_exec_pid(store_root, token)

    def take_token_root(self, token: str, store_root: Path | None) -> int | None:
        """One look for the exec bound to ``token``: the pid runc's pid file names, taken (and
        remembered) only while it is an exec root of this container (a container process whose
        parent is outside it, never the main process) that no other operation holds."""
        pid = self.token_pid(token, store_root)
        if pid is None or pid in self.known_roots or pid not in self.exec_roots():
            return None
        return self.remember(pid)

    def token_pending(self, token: str) -> bool:
        """Whether the runtime call of the exec bound to ``token`` may still start or record it:
        a process of the slot's own leaves (``pull``, ``helpers``: conmon and the runtime run in
        the leaf podman was started in) names the token (``oci_runtime.names_exec_token``). Once
        none does (conmon has ended, or never started) and runc wrote no pid file, the exec never
        started a process. podman also makes an empty ``<slot>/conmon`` cgroup (its move of
        conmon there fails); if it ever holds a process, the conmons are no longer
        in the leaves read here, which is logged once."""
        self._note_conmon_leaf()
        return bool(self.token_processes(token))

    def leaf_pids(self) -> set[int]:
        """The processes of the slot's own leaves (``pull``, ``helpers``)."""
        pids: set[int] = set()
        for leaf in CHILD_CGROUPS:
            try:
                text = (self.parent_cgroup / leaf / "cgroup.procs").read_text()
            except OSError:
                continue
            pids.update(int(pid) for pid in text.split() if pid.isdigit())
        return pids

    def slot_pids(self) -> set[int]:
        """Every process of the slot's cgroup: its leaves and the container's cgroups."""
        return self.leaf_pids() | self.container_pids()

    def names_token(self, pid: int, token: str) -> bool:
        """Whether the process ``pid`` (its ``cmdline``) names ``token``."""
        try:
            argv = (self.proc_root / str(pid) / "cmdline").read_bytes().split(b"\0")
        except OSError:
            return False
        return names_exec_token(argv, token)

    def token_processes(self, token: str) -> list[int]:
        """The processes of the slot's own leaves whose argv names ``token`` (``token_pending``),
        sorted: the exec's conmon, the runtime wrapper before it runs runc, a podman child before it
        runs conmon."""
        return sorted(pid for pid in self.leaf_pids() if self.names_token(pid, token))

    def kill_token_call(
        self, token: str, store_root: Path | None
    ) -> tuple[list[int], int | None]:
        """End the runtime call of the exec bound
        to ``token`` that is still pending at the late look's deadline. Every process of the
        slot's leaves that names the token (``token_processes``: conmon, the wrapper, a podman
        child) is held by a pidfd, checked again (it still names the token and is in a leaf) and
        SIGSTOPped; then, round by round (``STOP_ROUNDS`` at most), every process of the slot's
        cgroup (``slot_pids``: the leaves and the container's cgroups) whose parent is a held one
        (runc, its setup stages, an exec process runc started) is held, checked a process of the
        slot whose parent is still held, and SIGSTOPped, until a round finds none new. While all
        of them are stopped, runc's pid file for the token is read once: when it names a held
        process that is an exec root of the container, that is the exec's own process,
        identified. Then every held process is SIGKILLed, the deepest first and the token's
        processes last, as ``kill_tree`` does; whatever raises after the first stop, every held
        process is still SIGKILLed before the handles are released.

        Returns ``(signalled, root)``: the pids SIGKILLed, and the identified exec process when it
        is among them (else None). Only ESRCH from a pidfd open means "exited already".
        """
        handles: dict[int, Any] = {}
        parents: dict[int, int | None] = {}
        stopped = False
        root = None
        try:
            for pid in self.token_processes(token):
                try:
                    handle = self._open(pid)
                except ProcessLookupError:
                    continue  # exited already
                # checked only now, held: the pid still names the token, in one of the leaves
                if not self.names_token(pid, token) or pid not in self.leaf_pids():
                    self._release(handle)
                    continue
                handles[pid] = handle
                parents[pid] = None
                try:
                    self._signal(handle, signal.SIGSTOP)
                except OSError:
                    continue  # it exited after the check (ESRCH)
                stopped = True
            for _ in range(STOP_ROUNDS):
                members = self.slot_pids()
                new = [
                    pid
                    for pid in sorted(members)
                    if pid not in handles and self.parent_of(pid) in handles
                ]
                stopped_any = False
                for pid in new:
                    try:
                        handle = self._open(pid)
                    except ProcessLookupError:
                        continue
                    parent = self.parent_of(pid)
                    if parent not in handles or pid not in self.slot_pids():
                        self._release(handle)
                        continue
                    handles[pid] = handle
                    parents[pid] = parent
                    try:
                        self._signal(handle, signal.SIGSTOP)
                    except OSError:
                        continue
                    stopped = stopped_any = True
                if not stopped_any:
                    break
            if handles and store_root is not None:
                pid = self.token_pid(token, store_root)
                if pid in handles and pid in self.exec_roots():
                    root = pid
            signalled = []
            for pid in sorted(handles, key=lambda p: -_depth(p, parents)):
                try:
                    self._signal(handles[pid], signal.SIGKILL)
                except OSError:
                    continue
                signalled.append(pid)
            stopped = False
            return signalled, (root if root in signalled else None)
        finally:
            if stopped:
                for handle in handles.values():
                    try:
                        self._signal(handle, signal.SIGKILL)
                    except OSError:
                        pass
            for handle in handles.values():
                self._release(handle)

    def late_record_root(self, token: str, store_root: Path | None) -> int | None:
        """Once a pending call was ended (``kill_token_call``), the exec's own process it
        recorded and that still runs, for the caller's tree kill. None here: a runc exec's
        processes are host processes, and the call's end killed every one of them (runc's pid file
        named one only as it was killed)."""
        return None

    def _note_conmon_leaf(self) -> None:
        if getattr(self, "_conmon_leaf_noted", False):
            return
        try:
            held = (self.parent_cgroup / "conmon" / "cgroup.procs").read_text().split()
        except OSError:
            return
        if held:
            self._conmon_leaf_noted = True
            logger.warning(
                "the slot's conmon cgroup holds %s: an exec's pending runtime call is read "
                "from the pull and helpers leaves only",
                held[:8],
            )


def _depth(pid: int, parents: Mapping[int, int | None]) -> int:
    """A held process's depth below the token's processes (``kill_token_call``: 0 for those)."""
    depth = 0
    while parents.get(pid) is not None and depth <= len(parents):
        pid = parents[pid]
        depth += 1
    return depth


# --- a gVisor slot's process source --------------------------------------------------------------

# Each runsc call's own bound, the kills in flight at once and the bound of one tree's kills.
RUNSC_CALL_SECONDS = 10.0
RUNSC_KILL_CONCURRENCY = 16
RUNSC_KILL_BOUND_SECONDS = 10.0
# The wait for a runsc call killed at its bound (or cancelled) to be reaped.
RUNSC_REAP_SECONDS = 2.0
# One tree kill on the event loop in all: the listing, the bounded kills and the root's kill,
# each with its reap, and a margin, so the inner bounds end before this one; past
# it the kill is cancelled and every runsc still running is killed and reaped.
KILL_TREE_SECONDS = (
    2 * RUNSC_CALL_SECONDS + RUNSC_KILL_BOUND_SECONDS + 3 * RUNSC_REAP_SECONDS + 2.0
)
# runsc ps's table columns the source reads (by name, from its header).
PS_COLUMNS = ("UID", "PID", "PPID", "PGID")
# What runsc kill prints for a PID the Sentry no longer has (rc 128).
NO_SUCH_PROCESS = "no such process"
# The container's main process inside gVisor.
GVISOR_MAIN_PID = 1


@dataclass(frozen=True)
class PsRow:
    """One process of ``runsc ps``'s table: its numeric columns only."""

    uid: int
    pid: int
    ppid: int
    pgid: int


class PsUnreadable(RuntimeError):
    """``runsc ps`` failed or its table is not the one this source reads."""


def parse_ps_table(text: str) -> list[PsRow]:
    """``runsc ps``'s table (``UID PID PPID PGID C TTY STIME TIME CMD``) as rows of its numeric
    columns, found by the header's names; ``CMD`` (the executable's short name, which may hold
    spaces) and ``STIME`` (minutes) are never read. PsUnreadable for a table without those
    columns or a row whose numeric columns do not parse."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise PsUnreadable("runsc ps printed no table")
    header = lines[0].split()
    if any(name not in header for name in PS_COLUMNS) or header[-1] != "CMD":
        raise PsUnreadable(f"runsc ps's header is {header}")
    at = {name: header.index(name) for name in PS_COLUMNS}
    rows = []
    for line in lines[1:]:
        fields = line.split(None, len(header) - 1)
        try:
            values = {name: int(fields[index]) for name, index in at.items()}
        except (IndexError, ValueError):
            raise PsUnreadable(f"a runsc ps row does not parse: {line!r}") from None
        if min(values.values()) < 0:
            raise PsUnreadable(f"a runsc ps row does not parse: {line!r}")
        rows.append(PsRow(values["UID"], values["PID"], values["PPID"], values["PGID"]))
    return rows


class RunscRunner:
    """runsc from the sandbox's ``helpers`` leaf: ``podman.runsc(...)``'s argv, the child joining
    the leaf before exec as ``Podman.spawn_helper``'s do, with a fixed environment. ``run``
    answers ``(rc, stdout, stderr)``; ``run_many`` runs several, at most ``concurrency`` at once,
    within ``bound`` seconds in all (a call not started by then answers None). ``run_async`` and
    ``run_many_async`` are the same on asyncio subprocesses, for the event loop: sandboxd's
    operations kill through them, and the synchronous pair stays for direct callers."""

    def __init__(
        self,
        podman,
        *,
        popen=subprocess.Popen,
        create=asyncio.create_subprocess_exec,
        call_seconds: float = RUNSC_CALL_SECONDS,
        concurrency: int = RUNSC_KILL_CONCURRENCY,
        monotonic: Callable[[], float] = time.monotonic,
    ):
        self.podman = podman
        self._popen = popen
        self._create = create
        self.call_seconds = call_seconds
        self.concurrency = concurrency
        self._monotonic = monotonic

    def _argv(self, arguments: Sequence[str]) -> list[str]:
        argv = self.podman.runsc(*arguments)
        if not argv or Path(argv[0]).name == "podman" or argv_contains_forbidden(argv):
            raise ValueError("a runsc call never runs podman")
        return list(argv)

    def _options(self) -> dict:
        return {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "env": {"PATH": PODMAN_ENV["PATH"], "LANG": "C.UTF-8"},
            "preexec_fn": _join_cgroup(self.podman.cgroup / "helpers" / "cgroup.procs"),
            "start_new_session": True,
        }

    def _start(self, arguments: Sequence[str]):
        return self._popen(self._argv(arguments), **self._options())

    def _finish(self, process, seconds: float) -> tuple[int, str, str]:
        try:
            out, err = process.communicate(timeout=max(0.01, seconds))
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate()
            return -signal.SIGKILL, "", "runsc timed out"
        return (
            process.returncode,
            (out or b"").decode("utf-8", "replace"),
            (err or b"").decode("utf-8", "replace"),
        )

    def run(self, *arguments: str) -> tuple[int, str, str]:
        try:
            process = self._start(arguments)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return -1, "", f"runsc did not start: {exc}"
        return self._finish(process, self.call_seconds)

    def run_many(
        self, calls: Sequence[Sequence[str]], bound: float = RUNSC_KILL_BOUND_SECONDS
    ) -> list[tuple[int, str, str] | None]:
        results: list[tuple[int, str, str] | None] = [None] * len(calls)
        deadline = self._monotonic() + bound
        index = 0
        while index < len(calls) and self._monotonic() < deadline:
            batch = []
            for at in range(index, min(len(calls), index + self.concurrency)):
                try:
                    batch.append((at, self._start(calls[at])))
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    results[at] = (-1, "", f"runsc did not start: {exc}")
            for at, process in batch:
                left = min(self.call_seconds, deadline - self._monotonic())
                results[at] = self._finish(process, left)
            index += self.concurrency
        return results

    # on the event loop ---------------------------------------------------------------------------

    async def _start_async(self, arguments: Sequence[str]):
        return await self._create(*self._argv(arguments), **self._options())

    async def _finish_async(self, process, seconds: float) -> tuple[int, str, str]:
        try:
            out, err = await asyncio.wait_for(process.communicate(), max(0.01, seconds))
        except asyncio.TimeoutError:
            await _kill_and_reap(process)
            return -signal.SIGKILL, "", "runsc timed out"
        except asyncio.CancelledError:
            # The tree kill's own bound (or the close's) passed: this runsc never outlives it.
            await asyncio.shield(_kill_and_reap(process))
            raise
        return (
            process.returncode,
            (out or b"").decode("utf-8", "replace"),
            (err or b"").decode("utf-8", "replace"),
        )

    async def run_async(self, *arguments: str) -> tuple[int, str, str]:
        try:
            process = await self._start_async(arguments)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return -1, "", f"runsc did not start: {exc}"
        return await self._finish_async(process, self.call_seconds)

    async def run_many_async(
        self, calls: Sequence[Sequence[str]], bound: float = RUNSC_KILL_BOUND_SECONDS
    ) -> list[tuple[int, str, str] | None]:
        results: list[tuple[int, str, str] | None] = [None] * len(calls)
        deadline = self._monotonic() + bound
        index = 0
        while index < len(calls) and self._monotonic() < deadline:
            batch = []
            try:
                for at in range(index, min(len(calls), index + self.concurrency)):
                    try:
                        batch.append((at, await self._start_async(calls[at])))
                    except (OSError, ValueError, subprocess.SubprocessError) as exc:
                        results[at] = (-1, "", f"runsc did not start: {exc}")
            except asyncio.CancelledError:
                await asyncio.shield(
                    asyncio.gather(*(_kill_and_reap(process) for _at, process in batch))
                )
                raise
            left = min(self.call_seconds, deadline - self._monotonic())
            finished = await asyncio.gather(
                *(self._finish_async(process, left) for _at, process in batch)
            )
            for (at, _process), result in zip(batch, finished):
                results[at] = result
            index += self.concurrency
        return results


async def _kill_and_reap(process) -> None:
    """SIGKILL an asyncio runsc child and wait for it, at most ``RUNSC_REAP_SECONDS``."""
    try:
        process.kill()
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(process.wait(), RUNSC_REAP_SECONDS)
    except (asyncio.TimeoutError, asyncio.CancelledError):
        pass


class RunscProcSource:
    """A gVisor container's processes, as runsc sees them (the module docstring): the exec
    sessions' internal PID records under the container's ``userdata`` directory, ``runsc ps``'s
    table and ``runsc kill --pid``. Unbound (no container id yet: the begin probe binds it from
    the container's read-back) it knows no exec root and lists nothing."""

    def __init__(self, podman, *, runner: RunscRunner | None = None):
        self.podman = podman
        self.runner = runner or RunscRunner(podman)
        self.container_id: str | None = None
        self.userdata: Path | None = None

    def bind(self, container_id: str, userdata: Path | None = None) -> None:
        """The container's id (from ``podman container inspect``) and its ``userdata`` directory
        (by default podman's overlay layout in the slot's store:
        ``<root>/overlay-containers/<id>/userdata``)."""
        self.container_id = container_id
        self.userdata = (
            userdata
            if userdata is not None
            else Path(self.podman.paths.root)
            / "overlay-containers"
            / container_id
            / "userdata"
        )

    def records(self) -> dict[str, int]:
        """``{exec session: internal PID}`` of the execs running now."""
        if self.userdata is None:
            return {}
        return exec_pid_records(self.userdata)

    def untokened_records(self) -> dict[str, int]:
        """``records`` without the API's execs, bound by token."""
        if self.userdata is None:
            return {}
        return untokened_exec_pid_records(self.userdata)

    def ps(self) -> list[PsRow]:
        if self.container_id is None:
            raise PsUnreadable("the container is not bound")
        return self._table(*self.runner.run("ps", self.container_id))

    async def ps_async(self) -> list[PsRow]:
        if self.container_id is None:
            raise PsUnreadable("the container is not bound")
        return self._table(*await self.runner.run_async("ps", self.container_id))

    @staticmethod
    def _table(rc: int, out: str, err: str) -> list[PsRow]:
        if rc != 0:
            raise PsUnreadable(f"runsc ps exited {rc}: {err.strip()[-200:]}")
        return parse_ps_table(out)

    def kill_calls(self, pids: Sequence[int]) -> list[tuple[str, ...]]:
        assert self.container_id is not None
        return [("kill", f"--pid={pid}", self.container_id, "KILL") for pid in pids]


class GvisorProcTree(ProcTree):
    """``ProcTree`` over a gVisor container (``RunscProcSource``; the module docstring): the same
    lock, known roots, attribution window and main-pid wait, with the exec roots, the tree and
    the kill read and done through runsc. An identity is the exec session whose record named the
    root when it was attributed."""

    def __init__(self, key: str, *, source: RunscProcSource, **kwargs):
        super().__init__(key, **kwargs)
        self.source = source

    # A gVisor exec is bound by token, as a runc exec is (the runsc-exec wrapper records
    # it beside conmon's pid file): its root is the internal PID record of the session its token
    # names (``take_token_root``); sandboxd's own execs keep the snapshot (``_start_internal``).
    exec_tokens = True

    def token_pid(self, token: str, store_root: Path | None) -> int | None:
        """The internal PID runsc recorded for the exec bound to ``token`` (the container's
        ``userdata``, ``oci_runtime.gvisor_exec_pid``); ``store_root`` is not needed."""
        found = self._token_record(token)
        return None if found is None else found[1]

    def _token_record(self, token: str) -> tuple[str, int] | None:
        if self.source.userdata is None:
            return None
        return gvisor_exec_pid(self.source.userdata, token)

    def take_token_root(self, token: str, store_root: Path | None) -> int | None:
        """One look for the gVisor exec bound to ``token``: the internal PID its session records,
        taken only while it is an exec root of the container (a record of a running exec) that no
        other operation holds, and remembered with that session as its identity."""
        found = self._token_record(token)
        if found is None:
            return None
        session, pid = found
        if pid in self.known_roots or pid not in self.exec_roots():
            return None
        self.known_roots.add(pid)
        self.identities[pid] = session
        return pid

    def kill_token_call(
        self, token: str, store_root: Path | None
    ) -> tuple[list[int], int | None]:
        """A gVisor call's processes on the host (conmon, the wrapper, ``runsc exec``) are ended as
        a runc call's are; its exec's own process is the Sentry's, never one of them, so nothing
        is identified here (``late_record_root`` finds a record the call left)."""
        signalled, _ = super().kill_token_call(token, None)
        return signalled, None

    def late_record_root(self, token: str, store_root: Path | None) -> int | None:
        """An exec process runsc recorded for the ended call and still running inside the
        sandbox (``take_token_root``), for the caller's tree kill through runsc."""
        return self.take_token_root(token, store_root)

    def exec_roots(self) -> set[int]:
        return set(self.source.records().values())

    def settled(self, root: int) -> bool:
        """A gVisor exec's root comes from runsc's own record of it, written once the exec's
        process exists: always settled."""
        return True

    def new_roots(self, before: set[int]) -> set[int]:
        """The snapshot attribution's new roots (sandboxd's own execs, ``_start_internal``: an API
        exec is bound by its token), from the records of sessions that carry no exec token only:
        a refused start's token sweep runs outside the process-tree lock,
        so its exec's record may appear in such an exec's window, and is never taken for it.
        """
        return (
            set(self.source.untokened_records().values())
            - set(before or ())
            - self.known_roots
        )

    def remember(self, root: int) -> int:
        """Record an attributed root and its exec session (the record that names it)."""
        self.known_roots.add(root)
        sessions = sorted(
            session for session, pid in self.source.records().items() if pid == root
        )
        self.identities[root] = sessions[0] if sessions else None
        return root

    def _held(self, root: int, session: str) -> bool:
        return self.source.records().get(session) == root

    @staticmethod
    def tree_of(root: int, rows: Sequence[PsRow]) -> list[int]:
        """The root's descendants by parent PID and every other process of its process group
        with its descendants, in breadth-first order (the root and PID 1 excluded)."""
        children: dict[int, list[int]] = {}
        for row in rows:
            children.setdefault(row.ppid, []).append(row.pid)
        order: list[int] = []
        seen = {root, GVISOR_MAIN_PID}

        def walk(start: int) -> None:
            queue = [start]
            while queue:
                current = queue.pop(0)
                for child in sorted(children.get(current, [])):
                    if child not in seen:
                        seen.add(child)
                        order.append(child)
                        queue.append(child)

        walk(root)
        for row in sorted(rows, key=lambda item: item.pid):
            if row.pgid == root and row.pid not in seen:
                seen.add(row.pid)
                order.append(row.pid)
                walk(row.pid)
        return order

    def descendants(self, root: int) -> list[int]:
        try:
            return self.tree_of(root, self.source.ps())
        except PsUnreadable:
            return []

    # Whether the tree kill runs another program (runsc): sandboxd's operations kill through
    # ``kill_tree_async`` only.
    kill_blocks = True

    def kill_tree(self, root: int | None) -> list[int]:
        """SIGKILL the root's tree (descendants deepest first, the root last) through ``runsc
        kill``, only while the root's exec record still names it; returns the PIDs signalled.
        Runs runsc to completion: never on the event loop (``kill_tree_async``)."""
        session = self._claim(root)
        if session is None:
            return []
        try:
            rows = self.source.ps()
        except PsUnreadable as exc:
            logger.warning("exec root %s: its tree is not listed (%s)", root, exc)
            return []
        tree = self._tree_to_kill(root, session, rows)
        if tree is None:
            return []
        results = self.source.runner.run_many(self.source.kill_calls(tree))
        root_result = self.source.runner.run(*self.source.kill_calls([root])[0])
        return self._signalled(root, tree, results, root_result)

    async def kill_tree_async(self, root: int | None) -> list[int]:
        """``kill_tree`` on asyncio subprocesses, so the event loop keeps serving while runsc
        lists and kills; the whole kill is bounded by ``KILL_TREE_SECONDS`` (past it nothing more
        is counted as signalled, and the warning names the root)."""
        session = self._claim(root)
        if session is None:
            return []
        try:
            return await asyncio.wait_for(
                self._kill_claimed_async(root, session), KILL_TREE_SECONDS
            )
        except asyncio.TimeoutError:
            logger.warning(
                "exec root %s: its tree kill passed %ss", root, KILL_TREE_SECONDS
            )
            return []

    async def _kill_claimed_async(self, root: int, session: str) -> list[int]:
        try:
            rows = await self.source.ps_async()
        except PsUnreadable as exc:
            logger.warning("exec root %s: its tree is not listed (%s)", root, exc)
            return []
        tree = self._tree_to_kill(root, session, rows)
        if tree is None:
            return []
        results = await self.source.runner.run_many_async(self.source.kill_calls(tree))
        root_result = await self.source.runner.run_async(
            *self.source.kill_calls([root])[0]
        )
        return self._signalled(root, tree, results, root_result)

    def _claim(self, root: int | None) -> str | None:
        """The root's exec session while its record still names it (its identity is dropped
        either way), else None: a root not held is never signalled."""
        if root is None:
            return None
        session = self.identities.pop(root, None)
        self.known_roots.discard(root)
        if session is None or not self._held(root, session):
            return None
        return session

    def _tree_to_kill(
        self, root: int, session: str, rows: Sequence[PsRow]
    ) -> list[int] | None:
        """The root's tree, deepest first, when the root is listed and its record still names
        it (checked again before the first signal); else None."""
        if root not in {row.pid for row in rows}:
            return None
        tree = list(reversed(self.tree_of(root, rows)))
        if not self._held(root, session):
            return None
        return tree

    @staticmethod
    def _signalled(root: int, tree, results, root_result) -> list[int]:
        signalled = []
        for pid, result in zip(tree, results):
            if result is None:
                logger.warning("exec root %s: %s was not signalled in time", root, pid)
            elif result[0] == 0:
                signalled.append(pid)
        rc, _out, err = root_result
        if rc == 0 or (signalled and NO_SUCH_PROCESS in err.lower()):
            signalled.append(root)
        return signalled

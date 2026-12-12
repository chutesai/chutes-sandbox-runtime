"""The gVisor runtime as the agent, the launcher and sandboxd read it.

The sandbox-node role writes ``/etc/chutes-sandbox/oci-runtime-gvisor.json`` at build, measured with
the root (``chutes.sandbox-oci-runtime.v1``, ``ss.check_oci_runtime_file``). Every reader parses it
once per process (``load_runtime``) and refuses a file whose schema, name or flag set differ from
the shared module's ``GVISOR_FLAGS``; a caller that holds a digest it was signed under (a session's
``oci_runtime.config_sha256``, a member session v2's) refuses a file with another sha256.

* **podman** (``Podman``, ``chutes_sandboxd.podman``): every podman call of a gVisor slot carries
  ``podman_flags``: ``--runtime=runsc`` and one ``--runtime-flag=`` per measured flag, as podman's
  own global flags (never in a create argv; ``FORBIDDEN_ARGUMENTS`` refuses ``--runtime`` and
  ``--runtime-flag`` anywhere else). ``runsc`` is the name ``containers.conf`` registers for the
  exec-identity wrapper ``ss.GVISOR_EXEC_WRAPPER_PATH`` (``[engine.runtimes] runsc = [...]``),
  which runs ``/usr/local/bin/runsc``. A container's ``.OCIRuntime`` reads ``runsc``.
* **runsc itself** (``runsc_argv``): sandboxd's own ``runsc ps`` and ``runsc kill`` of a gVisor
  container, with podman's runsc state root (``RUNSC_ROOT``, podman's default) and the same
  measured flags, from the slot's ``helpers`` leaf (``Podman.spawn_helper``).
* **The exec identity**: conmon runs ``runsc exec --pid-file <userdata>/<exec session>/exec_pid``;
  the wrapper adds ``--internal-pid-file`` with that path plus ``INTERNAL_PID_SUFFIX``, and runsc
  writes the exec's sandbox-internal PID there before the host pid file (``runsc/cmd/exec.go``).
  podman deletes the exec session's directory when the exec ends, so sandboxd reads the record
  while the exec runs (``exec_pid_records``). A gVisor exec is bound by token as a runc exec is
  (below): the wrapper writes the token beside conmon's pid file too, and the exec's root is the
  internal PID in the session its token names (``gvisor_exec_pid``), never a record taken by
  snapshot.

**A runc exec's identity**: runc's own pid file, bound to the exec by a token, through a runtime
wrapper as gVisor's is. ``containers.conf`` registers the wrapper ``RUNC_EXEC_WRAPPER_PATH`` as the
runtime ``runc`` (``[engine.runtimes] runc = [...]``; a runc container's ``.OCIRuntime`` still reads
``runc``), and it runs ``RUNC_PATH``. sandboxd starts each runc ``podman exec`` (an exec, a
background process, a log copier) with podman's global ``--runtime-flag=chutes-exec=<token>``
(``exec_token_flag``; a new ``new_exec_token`` per call), which podman hands to conmon and conmon to
the runtime, before its subcommand, as ``--chutes-exec=<token>``. For conmon's ``exec --pid-file
<userdata>/<exec session>/exec_pid``, the wrapper writes the token to ``exec_pid.token`` beside the
pid file (``EXEC_TOKEN_FILE``) before it runs runc without the flag; runc writes the exec's process
id to ``exec_pid`` (a temporary file renamed into place) once that process runs. The session whose
record names an exec's token is that exec's, and its ``exec_pid`` is its root (``runc_exec_pid``):
no exec's root is inferred from the process tree, and another exec's can never be taken for it. runc
without the wrapper refuses the flag (``flag provided but not defined``), so an exec never runs
unbound.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss

RUNTIME_FILE = Path("/etc/chutes-sandbox/oci-runtime-gvisor.json")
# The runtime name containers.conf registers for the exec-identity wrapper, and so podman's
# ``--runtime`` and a gVisor container's ``.OCIRuntime``.
PODMAN_RUNTIME_NAME = "runsc"
# podman's runsc state root (one for every slot).
RUNSC_ROOT = Path("/var/run/runsc")
# conmon's exec pid file and the wrapper's internal record beside it.
EXEC_PID_FILE = "exec_pid"
INTERNAL_PID_SUFFIX = ".internal"
INTERNAL_PID_FILE = EXEC_PID_FILE + INTERNAL_PID_SUFFIX
# An internal PID record is a decimal number of at most this many digits (gVisor's PID space).
MAX_INTERNAL_PID_DIGITS = 10

# The runc exec-identity wrapper (the runtime containers.conf names ``runc``), the runc it
# runs (the first of podman's default runc paths, the one podman ran before the wrapper), the
# runtime flag that carries an exec's token, and the token record beside conmon's pid file.
RUNC_EXEC_WRAPPER_PATH = "/usr/local/libexec/chutes-sandbox/runc-exec"
RUNC_PATH = "/usr/bin/runc"
EXEC_TOKEN_FLAG = "chutes-exec"
EXEC_TOKEN_SUFFIX = ".token"
EXEC_TOKEN_FILE = EXEC_PID_FILE + EXEC_TOKEN_SUFFIX
# A token is 128 random bits as 32 lowercase hex digits (the wrapper refuses any other form).
EXEC_TOKEN_RE = re.compile(r"[0-9a-f]{32}")
# A host pid in runc's pid file: a decimal number (the kernel's pid_max is at most 2^22).
MAX_HOST_PID_DIGITS = 10
# podman's container and exec session ids, 64 lowercase hex digits. Only such
# directories are read for records: never a container's ``shm`` (the workload's /dev/shm, which it
# can write), ``artifacts`` or ``secrets``, nor a mount point.
PODMAN_ID_RE = re.compile(r"[0-9a-f]{64}")
# A record file is at most this many bytes (a token or a pid, and a newline).
MAX_RECORD_BYTES = 64


class RuntimeRefused(RuntimeError):
    """The measured runtime file is absent, does not check, or is not the one a signed document
    names (the agent maps it to ``runtime_refused`` or ``readback_mismatch``)."""


@dataclass(frozen=True)
class GvisorRuntime:
    """The measured runtime file, checked: its bytes, its document and its sha256 (the session's
    and the member session v2's ``config_sha256``)."""

    raw: bytes
    document: Mapping[str, Any]
    path: Path = RUNTIME_FILE

    @property
    def config_sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    @property
    def release(self) -> str:
        return self.document["release"]

    @property
    def flags(self) -> tuple[str, ...]:
        return tuple(self.document["flags"])

    @property
    def seccomp_profile(self) -> Path:
        return Path(self.document["seccomp_profile"]["path"])

    @property
    def seccomp_oci_sha256(self) -> str:
        return self.document["seccomp_oci_sha256"]

    @property
    def files_helper(self) -> Path:
        return Path(self.document["files_helper"]["path"])

    @property
    def runsc(self) -> Path:
        return Path(self.document["runtime_path"])

    def host_pids(self, pids_max: int) -> int:
        """The slot's host ``pids.max`` and ``--pids-limit`` for a class's ``pids_max``."""
        return ss.gvisor_host_pids(pids_max)

    def podman_flags(self) -> list[str]:
        """podman's global runtime flags for a gVisor slot: ``--runtime=runsc`` and each
        measured flag without its dashes (``--runtime-flag=platform=systrap``, ...)."""
        return [
            f"--runtime={PODMAN_RUNTIME_NAME}",
            *(f"--runtime-flag={flag[2:]}" for flag in self.flags),
        ]

    def runsc_argv(self, *arguments: str) -> list[str]:
        """``runsc --root=<podman's root> <measured flags> <arguments>``."""
        return [str(self.runsc), f"--root={RUNSC_ROOT}", *self.flags, *arguments]

    def session_block(self, *, pids_max: int, masks) -> dict:
        """The session's ``oci_runtime`` block (``ss.gvisor_session_block``)."""
        return ss.gvisor_session_block(self.raw, pids_max=pids_max, masks=masks)

    def member_block(self) -> dict:
        """A gVisor member session v2's ``oci_runtime`` (``ss.gvisor_member_block``)."""
        return ss.gvisor_member_block(self.raw)


_LOADED: dict[Path, GvisorRuntime] = {}


def runtime_present(path: Path = RUNTIME_FILE) -> bool:
    """Whether the image carries the runtime file (a member image without gVisor does not)."""
    return os.path.lexists(path)


def load_runtime(
    path: Path = RUNTIME_FILE, *, expect_sha256: str | None = None
) -> GvisorRuntime:
    """The checked runtime file, parsed once per process and path (later calls answer the same
    object). ``expect_sha256``: the digest a signed document names; another file is refused.
    Raises ``RuntimeRefused``."""
    path = Path(path)
    loaded = _LOADED.get(path)
    if loaded is None:
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise RuntimeRefused(
                f"the gVisor runtime file is unreadable: {exc}"
            ) from exc
        try:
            document = ss.check_oci_runtime_file(raw)
        except ss.SessionError as exc:
            raise RuntimeRefused(
                f"the gVisor runtime file does not check: {exc}"
            ) from exc
        loaded = _LOADED[path] = GvisorRuntime(raw, document, path)
    if expect_sha256 is not None and loaded.config_sha256 != expect_sha256:
        raise RuntimeRefused(
            "the gVisor runtime file is not the one the signed document names"
        )
    return loaded


def forget_loaded() -> None:
    """Tests: drop the per-process cache."""
    _LOADED.clear()


def read_record(path: Path, limit: int = MAX_RECORD_BYTES) -> bytes | None:
    """A record file's bytes, read without ever blocking or following a link: opened
    ``O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC``, then ``fstat``: only a regular file of at
    most ``limit`` bytes is read. None for anything else (absent, a link, a FIFO, a
    socket, a device, a directory, a larger file)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        data = os.read(fd, limit + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data if len(data) <= limit else None


def _decimal(data: bytes | None, digits: int) -> int | None:
    """A record's positive decimal number (surrounding whitespace allowed), else None."""
    if data is None:
        return None
    text = data.strip()
    if text.isdigit() and 0 < len(text) <= digits and int(text) > 0:
        return int(text)
    return None


def exec_sessions(userdata: Path) -> list[Path]:
    """The exec session directories under a container's ``userdata``: entries named as podman
    names a session (``PODMAN_ID_RE``), directories (a link is not followed) on ``userdata``'s
    own file system (never a mount point such as the container's ``shm``)."""
    try:
        own = os.stat(userdata).st_dev
        entries = list(os.scandir(userdata))
    except OSError:
        return []
    sessions = []
    for entry in entries:
        if not PODMAN_ID_RE.fullmatch(entry.name):
            continue
        try:
            if (
                entry.is_dir(follow_symlinks=False)
                and entry.stat(follow_symlinks=False).st_dev == own
            ):
                sessions.append(Path(entry.path))
        except OSError:
            continue
    return sessions


def exec_pid_records(userdata: Path) -> dict[str, int]:
    """Every exec session's internal PID record under a container's ``userdata`` directory, by
    the session directory's name: ``<userdata>/<session>/exec_pid.internal`` holding a decimal
    PID. A record that is not one yet (runsc writes it, then the host pid file) or that vanished
    (podman removes the session directory when the exec ends) is left out. Only podman's exec
    session directories are read, each record without blocking (``exec_sessions``,
    ``read_record``)."""
    found: dict[str, int] = {}
    for session in exec_sessions(userdata):
        pid = _decimal(
            read_record(session / INTERNAL_PID_FILE), MAX_INTERNAL_PID_DIGITS
        )
        if pid is not None:
            found[session.name] = pid
    return found


def untokened_exec_pid_records(userdata: Path) -> dict[str, int]:
    """``exec_pid_records`` without the sessions that carry an exec token
    (``exec_pid.token``): those are the API's execs, bound by their tokens, never one of sandboxd's
    own (which carry none), so a snapshot attribution of sandboxd's own execs never takes one. The
    wrapper writes the token before runsc writes the record, so a session whose record is read has
    its token record already; a session whose token record is absent counts only while its record
    is still there after the token look (an exec that ended between the reads is left out).
    """
    found: dict[str, int] = {}
    for session in exec_sessions(userdata):
        pid = _decimal(
            read_record(session / INTERNAL_PID_FILE), MAX_INTERNAL_PID_DIGITS
        )
        if pid is None or read_record(session / EXEC_TOKEN_FILE) is not None:
            continue
        if (
            _decimal(read_record(session / INTERNAL_PID_FILE), MAX_INTERNAL_PID_DIGITS)
            == pid
        ):
            found[session.name] = pid
    return found


# --- a runc exec's identity -------------------------------------------------------------------


def new_exec_token() -> str:
    """A new exec token: 128 random bits, 32 lowercase hex digits."""
    return secrets.token_hex(16)


def exec_token_flag(token: str) -> str:
    """podman's global flag that carries ``token`` to the runtime wrapper
    (``--runtime-flag=chutes-exec=<token>``). ValueError for a token not of the form."""
    if not isinstance(token, str) or not EXEC_TOKEN_RE.fullmatch(token):
        raise ValueError("an exec token is 32 lowercase hex digits")
    return f"--runtime-flag={EXEC_TOKEN_FLAG}={token}"


def names_exec_token(argv: list[bytes], token: str) -> bool:
    """Whether a process's argv (``/proc/<pid>/cmdline`` split at NUL) carries ``token``: as the
    runtime's ``--chutes-exec=<token>`` (conmon's ``--runtime-arg``, the wrapper before it runs
    runc) or as podman's ``--runtime-flag=chutes-exec=<token>`` (a podman child before it runs
    conmon).
    """
    wanted = {
        f"--{EXEC_TOKEN_FLAG}={token}".encode(),
        f"--runtime-flag={EXEC_TOKEN_FLAG}={token}".encode(),
    }
    return any(argument in wanted for argument in argv)


def exec_session(userdata: Path, token: str) -> Path | None:
    """The exec session directory under one container's ``userdata`` whose token record
    (``exec_pid.token``, the runtime wrapper's) names ``token``, else None (the wrapper has not
    run yet, or podman removed the session when the exec ended). Only podman's exec session
    directories are read, each record without blocking or following a link (``exec_sessions``,
    ``read_record``)."""
    if not isinstance(token, str) or not EXEC_TOKEN_RE.fullmatch(token):
        return None
    wanted = token.encode()
    for session in exec_sessions(Path(userdata)):
        if read_record(session / EXEC_TOKEN_FILE) == wanted:
            return session
    return None


def gvisor_exec_pid(userdata: Path, token: str) -> tuple[str, int] | None:
    """``(session, internal PID)`` of the gVisor exec whose token is ``token``: the
    internal PID record (``exec_pid.internal``, runsc's) in the session ``exec_session`` finds
    under the container's ``userdata``. None until runsc wrote it or once the session is gone.
    """
    session = exec_session(userdata, token)
    if session is None:
        return None
    pid = _decimal(read_record(session / INTERNAL_PID_FILE), MAX_INTERNAL_PID_DIGITS)
    return None if pid is None else (session.name, pid)


def runc_exec_session(store_root: Path, token: str) -> Path | None:
    """The exec session directory whose token record (``exec_pid.token``, the wrapper's) names
    ``token``, under any container of the store at ``store_root``
    (``<root>/overlay-containers/<id>/userdata/<session>/``); None while there is none (the
    wrapper has not run yet, or podman removed the session when the exec ended). Only podman's
    container and exec session directories are read, and each record without blocking or
    following a link (``exec_sessions``, ``read_record``): a FIFO or link the workload makes in
    its /dev/shm (``userdata/shm``) is never opened."""
    if not isinstance(token, str) or not EXEC_TOKEN_RE.fullmatch(token):
        return None
    try:
        containers = list(os.scandir(Path(store_root) / "overlay-containers"))
    except OSError:
        return None
    for container in containers:
        try:
            if not PODMAN_ID_RE.fullmatch(container.name) or not container.is_dir(
                follow_symlinks=False
            ):
                continue
        except OSError:
            continue
        session = exec_session(Path(container.path) / "userdata", token)
        if session is not None:
            return session
    return None


def runc_exec_pid(store_root: Path, token: str) -> int | None:
    """The process id runc wrote for the exec whose token is ``token``: ``exec_pid`` in the session
    ``runc_exec_session`` finds (``read_record``). None until runc wrote it (it renames a whole
    file into place) or once the session is gone."""
    session = runc_exec_session(store_root, token)
    if session is None:
        return None
    return _decimal(read_record(session / EXEC_PID_FILE), MAX_HOST_PID_DIGITS)

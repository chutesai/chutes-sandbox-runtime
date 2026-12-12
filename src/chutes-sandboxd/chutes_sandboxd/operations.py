"""The operations sandboxd runs through podman, after their accept record.

* **exec**: ``podman exec [--user U] [--workdir C] [--env K=V ...] sbx-<id> <argv...>``, the argv
  unchanged (no shell added). Each stream is stored up to 64 MiB (inline up to 16 MiB); past the
  stored cap, or on the timeout, the exec's process tree is killed (``proctree``).
* **processes** (background): ``podman exec`` attached, like exec, in the
  ``helpers`` leaf; sandboxd pumps its stdout and stderr into the store, 64 MiB stored per
  stream. Past that cap (or the store's line) it keeps reading and counting both pipes and
  stores nothing more (``truncated``); unlike exec it never kills the process for it. With
  ``log_path`` every byte read, past the cap included, is also fed to a copier,
  ``podman exec --interactive sbx-<id> sh -c 'exec cat >>"$0"' <log_path>`` (needs ``sh`` in the
  image; one that ends before the process starts fails the start): the in-container file is a
  convenience copy, the store's is the evidence. A copier that takes more than
  ``LOG_COPY_STALL_SECONDS`` to take one chunk is killed and the copy ends, so it never holds
  up the capture. The copier's root is attributed before the process starts; a copier still
  running whose root was not seen refuses the start (``outcome_unknown``) before the process
  is spawned, so the copier's ``cat`` is never taken for the process's root. A start that
  does not settle ``completed`` has whatever it started killed and gets no ``process_exit``;
  a start refused for a root that was not seen also kills, in one look under the
  process-tree lock, any root new since its snapshot and attributed to nothing (none while an
  exec with an unseen root runs: that root may be the exec's). On exit sandboxd drains both
  pipes to end of file; a stop or the close kills the process's tree and drains the pipes for
  at most ``PROCESS_DRAIN_SECONDS`` (``PROCESS_DRAIN_SIGTERM_SECONDS`` on SIGTERM), and a drain
  the bound cut is ``drained: false``; a helper still running then is killed and awaited for
  at most ``PROCESS_REAP_SECONDS``. ``exit_data`` is the ``process_exit`` record's data.
* **files**: ``PUT /files`` streams a one-member tar, ending at its end blocks, to
  ``podman cp - sbx-<id>:<dir>``; a copy that fails (the slot's quota part way, a killed copy) has
  the partial file podman's copier left removed (``container_fs``), so a refused put leaves no file
  behind;
  ``GET /files`` and ``GET /stat`` read only the first tar header of
  ``podman cp sbx-<id>:<path> -``, then act on it.
* **tar**: ``PUT /tar`` refuses absolute paths, ``..``, links leaving the root, devices and FIFOs
  before any record, then runs ``podman cp``; a gzip body is decompressed as a stream and
  refused ``payload_too_large`` past 256 MiB expanded or 65 536 members, before any record.
  The expansion and the member check run in a helper process in the sandbox's ``helpers``
  cgroup (``upload``), which writes the plain tar into a memfd that becomes ``podman cp``'s
  stdin, truncated at the archive's end the helper found: the expanded archive is charged to
  the sandbox's ``memory.max`` and sandboxd never holds it. The helper gives every member the
  owner 0:0 with no names, so whatever owner an archive names (a runc slot's own ``GET /tar`` of
  host-side ids before, a client's high ids), podman cp maps it to the container's root. Three
  paths read that memfd: a runc slot's ``podman cp -`` and a gVisor slot's ``busybox tar -x -o``
  (its stdin), and the variant's copier (its input descriptor, owners set to the workload's).
  sandboxd takes one upload at a time, from that check through the copy;
  ``GET /tar`` re-roots podman's tar (member names and hard-link targets) at ``.``, lists each
  member's owner as the container sees it (``ContainerIds``: podman cp lists host-side ids, mapped
  back through the container's id maps as the session's posture records them, ids outside them
  ``rootcopy.OVERFLOW_ID``, names cleared; a gVisor slot's reader and the variant's copier list
  in-container owners already), applies
  ``exclude`` (a hard link whose target is excluded is excluded too), writes one gzip archive
  (header mtime 0) into the store and serves exactly those stored bytes; the archive's
  sha256/bytes are separate from ``member_manifest_sha256``.
* ``GET /stat`` and ``GET /files`` record a missing path only when podman's last stderr line is
  exactly its error for that path in that container (``MISSING_PATH_FORMAT``); any other copier
  failure (a host storage ENOENT, another path, a wildcard path podman never looks up) is
  ``transcript_unavailable``.
* **A gVisor slot** (``podman cp`` fails under runsc on podman 5.7.0): its podman carries the
  measured runtime (``Podman.runtime``), and every file operation runs the measured busybox the
  container binds read-only at ``ss.GVISOR_FILES_HELPER_DESTINATION`` through ``podman exec
  --user=0:0`` instead of ``podman cp`` (``exec_tar``): ``PUT /tar`` feeds the checked memfd to
  ``busybox tar -x -o -f - -C <dir>`` (``podman exec --interactive``; ``-o`` extracts with the
  extracting user's owner, 0:0 inside, as ``podman cp`` sets every owner to 0:0), and ``PUT /files``
  its one-member tar, the member under a temporary name, to ``EXEC_TAR_PUT_SCRIPT``, which extracts
  it the same way and renames it onto the path once whole or removes it;
  ``GET /files``, ``GET /stat`` and ``GET /tar`` run ``EXEC_TAR_GET_SCRIPT``, which prints
  ``CHUTES-MISSING`` as its last stderr line and exits 2 for a missing path, else writes ``tar -c
  -f - -C <parent> -- <name>`` (``/`` itself: ``tar -c -f - .`` in ``/``). For ``GET /files`` and
  ``GET /stat`` (``one``) a directory is not archived (that would read its whole tree inside the
  sandbox after sandboxd stopped reading): the script exits 3 with ``CHUTES-DIR <raw mode in
  hex>`` as its last stderr line (``busybox stat -c %f``). A missing path is recorded only for
  exit 2 with exactly that last line (``exec_tar_missing``); anything else is
  ``transcript_unavailable``, as a podman cp failure is. Paths resolve inside the sandbox, so
  ``/tmp`` and gVisor's own mounts are seen as the workload sees them. Stream hashing, the caps
  and the re-rooting are unchanged. A known difference from ``podman cp``: busybox keeps no
  symlink mtime on extract. runc slots keep ``podman cp``.
* **The OpenShell variant** (before its grade handoff; ``retarget``'s ``copier``,
  ``variant.RootCopier``): the five file operations run sandboxd's own copier
  (``chutes_sandboxd.rootcopy``) instead of ``podman cp``. It resolves every path from the workload's
  root directory, which sandboxd holds from ``begin``, one component at a time with ``openat2``
  beneath the held descriptors and without the kernel following any link (a link is followed as the
  container would follow it, ``/.openshell`` refused by its identity at every step), and it runs in
  the sandbox's ``helpers`` cgroup with only the five capabilities a root copy needs
  (``podman.COPIER_CAPABILITIES``: no ``CAP_SYS_RESOURCE``) and no new privileges, nothing paused. A
  read is stopped at ``COPIER_READ_SECONDS`` (its copier killed, ``payload_too_large`` naming the
  bound). Its reads speak the
  gVisor reader's markers (``marker_protocol``), plus ``CHUTES-REFUSED <reason>`` and exit 4, which
  is ``invalid_request`` (``CopierRefused``); a tree lists in-container owners and leaves
  ``/.openshell`` out. Its puts write each file into an ``O_TMPFILE`` inode owned by the workload's
  mapped ids and link and rename it into place (a refused or killed put leaves no file, so no
  leftover is removed), refuse a link on a member's path and any member under ``/.openshell``, and
  keep the copies' bounds (300 s and 600 s). Each operation runs inside the variant's gate
  (``RootCopier.gate``): operations run together, the grade handoff waits until none runs (each is
  bounded, and its copier is killed and reaped before it leaves the gate, a cancel included), and one
  that arrives during it runs afterwards on the grader through ``podman cp``.
* **An empty directory's archive** (``GET /tar`` of an empty directory: its only member the ``.``
  directory) is put back by ``PUT /tar`` into an existing directory with no copier (``podman cp``
  refuses it): the upload helper's answer names it (one member, and the manifest of the ``.``
  directory's one entry, ``dot_only_mode``), and the destination takes the member's mode in the
  container's own view. A runc slot's is set from the host side through the destination's own
  descriptor, resolved from the container's main process's root while a pidfd holds that process
  (``container_fs.apply_directory_mode``); a gVisor slot's main process is the Sentry, whose root is
  not the sandbox's and whose paths resolve inside the sandbox only, so the bound busybox's
  ``chmod`` sets it there (``EXEC_TAR_MODE_SCRIPT``). A missing destination is ``file_not_found``.
  The record's archive sha256, bytes and manifest are the upload's, as for any put. The variant's
  copier gives the destination a ``.`` member's mode itself (``rootcopy.put_tar``).
* **Nothing the workload can swap**: the helper's directory is bound read-only at
  ``/.chutes-sandbox``, so the destination is itself a mount point (a rename or unlink of it is
  EBUSY, nothing can be planted in it; the launcher refuses an image that already has the path);
  every copier and the begin probe run the helper under ``busybox env -i`` (no image environment)
  with busybox's own applets and shell builtins only, never a ``PATH`` lookup. The tar stream a
  copier writes is still read as untrusted (``_GuardedTarReader``): each extended header (PAX
  ``x``/``g``, GNU ``L``/``K``) is held to ``TAR_EXTENDED_HEADER_MAX_BYTES`` before tarfile buffers
  it, the members to ``TAR_MAX_MEMBERS``, the member types to the plain ones, and ``GET /tar``
  refuses a member or hard-link target that is absolute or has a ``..`` part and a member placed
  under an earlier symlink member (``transcript_unavailable``; the bounds ``payload_too_large``),
  streaming with the read cap's memory bound.
* **sandboxd's own execs** (a gVisor slot's copiers): each starts under the process tree's lock and
  its root is registered (``ProcTree.internal_roots``, a known root) until it ends, so no exec's
  attribution, kill or late-root sweep takes it.
* An exec is cancelled by ``DELETE /processes/{exec_id}``: its tree is killed and its outcome is
  ``cancelled``. A cancel that arrives while the exec's root is still being attributed is carried
  out once it is (the podman helper is not killed first). An exec whose process was never identified
  and signalled is not reported cancelled: its outcome is ``outcome_unknown`` and the stop says
  ``killed: false``. A root is never one of runc's setup stages (``ProcTree.settled``), and an exec
  whose root was not seen in its attribution window gets one more look for it when it is killed and
  once its helper was killed (``_late_root``: the one settled root new since its snapshot,
  attributed to nothing, while no other exec's root is unseen), so its tree is killed rather than
  left running. An exec cancelled while it still waits for the process-tree lock is never started:
  it settles ``cancelled`` with ``signal: null`` and the stop says ``killed: false``.
* **A runc slot's execs are bound by token**: each ``podman exec`` sandboxd starts there (an exec, a
  background process, a log copier) carries a token of its own (``oci_runtime.new_exec_token``,
  ``Podman.spawn``'s ``exec_token``), and its root is the process runc's own pid file names for that
  token (``ProcTree.attribute`` with ``token``), never a root inferred from the process tree. A root
  not seen in its window is looked for by that token when the exec is killed and, once its helper
  was killed, again until it is found or the exec's runtime call is no longer pending
  (``ProcTree.token_pending``), at most ``LATE_ROOT_PENDING_SECONDS``: no other exec's root can be
  taken for it, so another unseen exec never stops the look (it does stop a snapshot attribution's
  late look). A refused start's sweep looks for its own tokens' roots the same way. A gVisor slot's
  execs are bound by token too (the runsc-exec wrapper records the token; the root is the internal
  PID record of that session), so the snapshot rules above stay only for sandboxd's own execs there
  (``_start_internal``). A runtime call still pending when that bound ends is ended
  (``ProcTree.kill_token_call``): the processes naming its token (its conmon, the wrapper, a podman
  child) and every process of the slot descending from them (runc, its setup stages, whatever runc
  started) are stopped and then SIGKILLed, so nothing of it runs on until the close. Its outcome
  stays truthful: the exec counts as killed only when runc's pid file, read while they were stopped,
  named one of them as the exec's own process; otherwise a cancel stays ``outcome_unknown``.
* Exec ids and background process ids share ``DELETE /processes/{id}``: a process id never
  equals an exec id, and an exec id never names a background process.

The ``sha256`` and ``bytes`` of every exec stream, ``file_get`` and ``tar_get`` cover exactly the
bytes the API receives, and ``file_put``/``tar_put`` exactly the bytes received.
"""

from __future__ import annotations

import asyncio
import ctypes
import fnmatch
import gzip
import hashlib
import json
import logging
import os
import posixpath
import re
import signal
import subprocess
import tarfile
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss

from . import container_fs, rootcopy, upload
from .oci_runtime import new_exec_token
from .podman import (
    HELPER_OOM_SCORE_ADJ,
    PUT_BOUNDING_DROP,
    Podman,
    Result,
    copier_bounding_drop,
    feed_stdin,
)
from .proctree import KILL_TREE_SECONDS, ProcTree
from .spool import body_sha256
from .store import (
    READ_CAP_BYTES,
    OutputCapped,
    OutputFile,
    OutputWriter,
    Store,
    StoreFull,
)
from .upload import (
    UPLOAD_EXPANDED_MAX_BYTES,
    UPLOAD_MAX_MEMBERS,
    InvalidRequest,
    UploadTooLarge,
    manifest_entry,
)

logger = logging.getLogger("chutes_sandboxd")

READ_CHUNK = 65536
# A file_get's file is copied into the store at most this much at a time.
READ_COPY_BYTES = 256 * 1024
WAIT_AFTER_KILL_SECONDS = 5
# Once a cancelled exec's helper was killed before its root was seen, its root is looked for
# this many times, this far apart (about a second), before its outcome is recorded.
LATE_ROOT_ATTEMPTS = 50
LATE_ROOT_STEP_SECONDS = 0.02
# A runc exec bound by token, once its helper was killed: its root is looked for while its
# runtime call is still pending (``ProcTree.token_pending``), at most this long; a call
# still pending then is ended (``ProcTree.kill_token_call``).
LATE_ROOT_PENDING_SECONDS = 10.0
# A close's gVisor tree kills, run together: one tree kill's bound and a margin.
CLOSE_KILL_SECONDS = KILL_TREE_SECONDS + 5
# A background process's pipes are drained for at most this long after a stop's or the close's
# kill (in all, for the close's kills together); on SIGTERM for at most the second, within the
# 5 s SIGTERM close.
PROCESS_DRAIN_SECONDS = 2
PROCESS_DRAIN_SIGTERM_SECONDS = 0.5
# A helper still running when a drain ends is killed and awaited for at most this long (in all),
# so its exit status is read and no helper is left unreaped (on SIGTERM too: 0.5 + 0.5 s).
PROCESS_REAP_SECONDS = 0.5
# The log_path copier: the bytes sandboxd read, appended to the file inside the container.
LOG_COPIER = ("sh", "-c", 'exec cat >>"$0"')
# A copier that does not take one chunk within this long (a FIFO nobody reads, a stopped cat)
# is killed and the copy ends; the capture goes on. Shorter than PROCESS_DRAIN_SECONDS, so a
# stalled copier never cuts a drain by itself.
LOG_COPY_STALL_SECONDS = 1
# A failed podman cp's stderr in sandboxd's log: its last bytes (podman's error line comes last)
COPY_STDERR_LOG_BYTES = 200
# The upload helper's bound (its expansion and check of at most 256 MiB).
UPLOAD_CHECK_SECONDS = 120
# The OpenShell variant copier's reads (stat, file_get, tar_get): stopped past this bound.
COPIER_READ_SECONDS = 120
MFD_CLOEXEC = 1  # linux/memfd.h
# podman 5.7's error for a container path that does not exist, as its main prints it
# ("Error: " + err): cmd/podman/containers/cp.go copyFromContainer returns
# fmt.Errorf("%q could not be found on container %s: %w", containerPath, container, err), and
# for a missing path err is pkg/copy.ErrENOENT, errors.New("no such file or directory")
# (podman v5.7.0 source; the real podman prints the same).
MISSING_PATH_FORMAT = (
    "Error: {path} could not be found on container {container}: "
    "no such file or directory"
)
# A gVisor slot's files by tar through exec (the module docstring).
EXEC_TAR_HELPER = ss.GVISOR_FILES_HELPER_DESTINATION
# The helper run with no environment (nothing the image chose, such as IFS or
# PATH, reaches the scripts), then the applet or shell.
EXEC_TAR_HELPER_ARGV = (EXEC_TAR_HELPER, "env", "-i", EXEC_TAR_HELPER)
EXEC_TAR_USER = "--user=0:0"
EXEC_TAR_EXTRACT = ("tar", "-x", "-o", "-f", "-", "-C")
EXEC_TAR_MISSING = "CHUTES-MISSING"
EXEC_TAR_MISSING_RC = 2
EXEC_TAR_DIRECTORY = "CHUTES-DIR"
EXEC_TAR_DIRECTORY_RC = 3
# ``sh -c EXEC_TAR_GET_SCRIPT <mode> <path>``: mode ``one`` (GET /files, GET /stat: a directory is
# reported, not archived) or ``tree`` (GET /tar). Every applet is the bound busybox's.
EXEC_TAR_GET_SCRIPT = (
    f'B={EXEC_TAR_HELPER}; p="$1"; '
    f'if [ ! -e "$p" ] && [ ! -L "$p" ]; then echo {EXEC_TAR_MISSING} >&2; '
    f"exit {EXEC_TAR_MISSING_RC}; fi; "
    'if [ "$0" = one ] && [ -d "$p" ] && [ ! -L "$p" ]; then '
    f'echo "{EXEC_TAR_DIRECTORY} $("$B" stat -c %f -- "$p")" >&2; '
    f"exit {EXEC_TAR_DIRECTORY_RC}; fi; "
    'if [ "$p" = / ]; then cd / && exec "$B" tar -c -f - .; fi; '
    'exec "$B" tar -c -f - -C "$("$B" dirname "$p")" -- "$("$B" basename "$p")"'
)
# ``sh -c EXEC_TAR_PUT_SCRIPT <directory> <temporary> <name>``, a gVisor slot's ``PUT
# /files``: its one member (named ``<temporary>``, ``PUT_TEMPORARY_PREFIX`` and 32 random hex) is
# extracted into the directory and renamed onto ``<name>`` once it is whole; an extract or rename
# that fails (the slot's quota, a killed copy) removes the temporary file, so a refused put leaves
# no file behind and an earlier file at the path stays as it was. Every applet is the bound
# busybox's; tar's stderr (the kernel's error text) reaches ``_copy_failed``.
PUT_TEMPORARY_PREFIX = ".chutes-put-"
EXEC_TAR_PUT_SCRIPT = (
    f'B={EXEC_TAR_HELPER}; cd -- "$0" || exit 1; '
    '"$B" tar -x -o -f -; rc=$?; '
    'if [ "$rc" -eq 0 ]; then "$B" mv -f -- "$1" "$2"; rc=$?; fi; '
    'if [ "$rc" -ne 0 ]; then "$B" rm -f -- "$1"; fi; '
    'exit "$rc"'
)
# ``sh -c EXEC_TAR_MODE_SCRIPT <dir> <octal mode>``: a gVisor slot's ``PUT /tar`` of an empty
# directory's archive (``dot_only_mode``): the existing directory takes the mode, set on the
# directory the ``cd`` reached (``.``); a missing one (or a non-directory) fails the ``cd``.
EXEC_TAR_MODE_SCRIPT = (
    f'B={EXEC_TAR_HELPER}; cd -- "$0" || exit 1; exec "$B" chmod "$1" .'
)
# The copier's tar stream is untrusted. An extended header's declared size, the
# members of one archive, and the member types read (tarfile's plain ones; no sparse, no vendor).
TAR_EXTENDED_HEADER_MAX_BYTES = 64 * 1024
TAR_MAX_MEMBERS = 65536
# What a ``GET /tar`` keeps of its members while it runs: each member's manifest line and the
# names a later member is checked against (the names emitted, for hard links; the symbolic
# links seen); tarfile keeps none of them (its member lists are emptied member by member) and the
# manifest is hashed from the kept lines. Measured, they cost about 310 bytes a member and 2
# bytes a name byte. Past its bound a tree is ``payload_too_large``, the message naming it.
# - A shared slot (``Operations.tar_kept_shared``): each member counted at its real cost,
#   ``TAR_KEPT_MEMBER_BYTES`` plus ``TAR_KEPT_FACTOR`` times its name and link-name bytes, at most
#   ``TAR_KEPT_MAX_BYTES`` in all (about 6,600 members of 40-byte names); the route holds that much
#   of the slot's JSON budget while it runs (``app.Sandboxd.tar_get``).
# - An isolated sandbox: at most ``TAR_NAMES_MAX_BYTES`` of names and link names in all, beside
#   the reader's ``TAR_MAX_MEMBERS``; at most about 52 MiB (65,536 members of 256-byte names),
#   within sandboxd's 256 MiB margin (``memory.MEMORY_MARGIN_BYTES``).
TAR_KEPT_MAX_BYTES = 4 * 1024**2
TAR_KEPT_FACTOR = 3
TAR_KEPT_MEMBER_BYTES = 512
TAR_NAMES_MAX_BYTES = 16 * 1024**2
_TAR_EXTENDED_TYPES = (b"x", b"g", b"L", b"K")
_TAR_DATA_TYPES = (b"0", b"\0", b"7")
_TAR_MEMBER_TYPES = _TAR_DATA_TYPES + (b"1", b"2", b"3", b"4", b"5", b"6")
# An internal exec's root is looked for this many times, 20 ms apart, under the lock (5 s).
INTERNAL_ROOT_ATTEMPTS = 250
_GO_ESCAPES = {
    "\a": "\\a",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\v": "\\v",
    '"': '\\"',
    "\\": "\\\\",
}


def go_quote(text: str) -> str:
    """Go's ``%q`` (strconv.Quote) of ``text``, as podman formats the path."""
    out = ['"']
    for char in text:
        code = ord(char)
        if char in _GO_ESCAPES:
            out.append(_GO_ESCAPES[char])
        elif char == " " or (char.isprintable() and not char.isspace()):
            out.append(char)
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        elif code < 0x10000:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    out.append('"')
    return "".join(out)


def missing_path_message(path: str, container: str) -> str:
    return MISSING_PATH_FORMAT.format(path=go_quote(path), container=container)


class OperationFailed(RuntimeError):
    """A failed non-exec outcome: ``code`` is the SL-08 error code it records."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


class CopierRefused(OperationFailed):
    """The variant copier refused the operation's path or a member (``CHUTES-REFUSED <reason>``,
    exit 4): ``invalid_request``, its reason (one of ``rootcopy.REFUSALS``) in ``details``.
    """

    def __init__(self, reason: str):
        super().__init__("invalid_request", reason)
        self.details = {"reason": reason}


class LimitExceeded(OperationFailed):
    """``payload_too_large`` past one of sandboxd's own bounds on a read: its message names the
    bound and holds nothing of the request, so the caller's error carries it."""

    def __init__(self, message: str):
        super().__init__("payload_too_large", message)


class _GuardedTarReader:
    """A copier's tar stream as tarfile's stream reader reads it, checked header by header as
    it passes: an extended header (PAX ``x``/``g``, GNU ``L``/``K``) declaring
    more than ``header_max`` bytes, more than ``members_max`` members, a member type outside
    ``_TAR_MEMBER_TYPES``, a size field that does not parse, a global PAX header that sets a
    size or a PAX sparse record are refused (``OperationFailed``) before tarfile reads past the
    header, so tarfile never buffers more than ``header_max`` bytes of a header. A PAX ``size``
    record sets the next member's data length, as tarfile reads it. After the first zero block
    (tarfile's end of the archive) the bytes pass unchecked: tarfile reads no further.
    """

    def __init__(
        self,
        raw,
        *,
        header_max: int | None = None,
        members_max: int | None = None,
    ):
        self.raw = raw
        self.header_max = (
            TAR_EXTENDED_HEADER_MAX_BYTES if header_max is None else header_max
        )
        self.members_max = TAR_MAX_MEMBERS if members_max is None else members_max
        self.members = 0
        self._out = bytearray()
        self._block = bytearray()
        self._skip = 0  # bytes of the current member's data (and padding) still to pass
        self._collect: bytearray | None = (
            None  # an extended header's body, while it passes
        )
        self._collect_left = 0
        self._collect_type = b""
        self._next_size: int | None = None
        self._ended = False
        self._eof = False

    def read(self, size: int = -1) -> bytes:
        while not self._eof and (size < 0 or len(self._out) < size):
            chunk = self.raw.read(
                max(tarfile.BLOCKSIZE, size if size > 0 else 16 * tarfile.BLOCKSIZE)
            )
            if not chunk:
                self._eof = True
                break
            self._feed(chunk)
        count = len(self._out) if size < 0 else min(size, len(self._out))
        data = bytes(self._out[:count])
        del self._out[:count]
        return data

    def _feed(self, chunk: bytes) -> None:
        at = 0
        while at < len(chunk):
            if self._ended:
                self._out += chunk[at:]
                return
            if self._skip:
                count = min(self._skip, len(chunk) - at)
                data = chunk[at : at + count]
                if self._collect is not None and self._collect_left:
                    kept = data[: self._collect_left]
                    self._collect += kept
                    self._collect_left -= len(kept)
                self._out += data
                self._skip -= count
                at += count
                if not self._skip and self._collect is not None:
                    self._extended_done()
                continue
            take = chunk[at : at + tarfile.BLOCKSIZE - len(self._block)]
            self._block += take
            at += len(take)
            if len(self._block) == tarfile.BLOCKSIZE:
                block, self._block = bytes(self._block), bytearray()
                self._header(block)
                self._out += block

    @staticmethod
    def _size(block: bytes) -> int:
        field = block[124:136]
        if field[0] & 0x80:
            if field[0] != 0x80:
                raise OperationFailed(
                    "transcript_unavailable", "a tar header's size is negative"
                )
            return int.from_bytes(field[1:], "big")
        text = field.split(b"\0", 1)[0].strip(b" ")
        try:
            return int(text, 8) if text else 0
        except ValueError:
            raise OperationFailed(
                "transcript_unavailable", "a tar header's size does not parse"
            ) from None

    def _header(self, block: bytes) -> None:
        if not block.strip(b"\0"):
            self._ended = True
            return
        size = self._size(block)
        kind = block[156:157]
        padded = size + (-size) % tarfile.BLOCKSIZE
        if kind in _TAR_EXTENDED_TYPES:
            if size > self.header_max:
                raise OperationFailed(
                    "payload_too_large",
                    f"a tar extended header declares {size} bytes (at most "
                    f"{self.header_max})",
                )
            self._collect = bytearray()
            self._collect_left = size
            self._collect_type = kind
            self._skip = padded
            if not self._skip:
                self._extended_done()
            return
        if kind not in _TAR_MEMBER_TYPES:
            raise OperationFailed(
                "transcript_unavailable", f"a tar member of type {kind!r} is not read"
            )
        self.members += 1
        if self.members > self.members_max:
            raise LimitExceeded(
                f"the archive holds more than {self.members_max} members"
            )
        if self._next_size is not None:
            size, self._next_size = self._next_size, None
            padded = size + (-size) % tarfile.BLOCKSIZE
        self._skip = padded if kind in _TAR_DATA_TYPES else 0

    def _extended_done(self) -> None:
        body, kind = bytes(self._collect or b""), self._collect_type
        self._collect = None
        if kind not in (b"x", b"g"):
            return
        records = _pax_records(body)
        if any(key.startswith(b"GNU.sparse") for key in records):
            raise OperationFailed(
                "transcript_unavailable", "a sparse tar member is not read"
            )
        if b"size" in records:
            if kind == b"g":
                raise OperationFailed(
                    "transcript_unavailable", "a global PAX header sets a size"
                )
            try:
                self._next_size = int(records[b"size"])
            except ValueError:
                raise OperationFailed(
                    "transcript_unavailable", "a PAX size does not parse"
                ) from None
            if self._next_size < 0:
                raise OperationFailed(
                    "transcript_unavailable", "a PAX size is negative"
                )


def _pax_records(body: bytes) -> dict[bytes, bytes]:
    """A PAX extended header's records (``<length> <key>=<value>\\n``; the last of a key wins,
    as tarfile reads them); a malformed record is refused."""
    records: dict[bytes, bytes] = {}
    at = 0
    while at < len(body):
        if not body[at:].strip(b"\0"):
            break
        space = body.find(b" ", at)
        try:
            length = int(body[at:space]) if space > at else -1
        except ValueError:
            length = -1
        if (
            length <= 0
            or at + length > len(body)
            or body[at + length - 1 : at + length] != b"\n"
        ):
            raise OperationFailed("transcript_unavailable", "a PAX record is malformed")
        key, equals, value = body[space + 1 : at + length - 1].partition(b"=")
        if not equals:
            raise OperationFailed("transcript_unavailable", "a PAX record is malformed")
        records[key] = value
        at += length
    return records


def _archive_name_problem(name: str) -> str | None:
    """A copier's member or hard-link name that is absolute or has a ``..`` part
    (tar -c never writes one; a forged stream could)."""
    if name.startswith("/") or "\0" in name:
        return f"the archive names {name!r} absolutely"
    if ".." in name.split("/"):
        return f"the archive names {name!r} above its root"
    return None


def _process_ended(process) -> bool:
    """Whether an asyncio process or a ``subprocess.Popen`` has ended."""
    poll = getattr(process, "poll", None)
    if callable(poll):
        return poll() is not None
    return process.returncode is not None


def file_put_stream(name: str, mode: int, body) -> tuple:
    """``PUT /files``' one-member tar as pieces fed in turn: the member's header
    blocks, the body itself (never copied), its padding to a block and the two end blocks. The
    bytes are those ``tarfile`` writes in PAX format with mtime 0, ending at the end blocks:
    tarfile's record padding after them makes podman cp exit non-zero once it has written the
    file, for some body sizes."""
    info = tarfile.TarInfo(name)
    info.size = len(body)
    info.mode = mode & 0o7777
    info.mtime = 0
    header = info.tobuf(tarfile.PAX_FORMAT, tarfile.ENCODING, "surrogateescape")
    padding = bytes(-len(body) % tarfile.BLOCKSIZE)
    return (header, body, padding + bytes(2 * tarfile.BLOCKSIZE))


# A put's copy refused by the slot's disk (the copy runs without CAP_SYS_RESOURCE): the kernel's
# EDQUOT or ENOSPC as Go prints them, or SQLite's full disk; or SQLite's I/O errors for podman's
# state DB (EDQUOT on its WAL is SQLITE_IOERR) with the slot's room under COPY_ROOM_LOW_BYTES or
# COPY_ROOM_LOW_INODES.
COPY_DISK_FULL = re.compile(
    r"disk quota exceeded|no space left on device|database or disk is full",
    re.IGNORECASE,
)
COPY_STATE_DB_FAILED = re.compile(
    r"disk I/O error|unable to open database file", re.IGNORECASE
)
COPY_ROOM_LOW_BYTES = 256 * 1024
COPY_ROOM_LOW_INODES = 16
# podman cp's refusal of an archive owner the container's id map has no host id for
COPY_ID_UNMAPPED = re.compile(r"cannot be mapped to a host ID", re.IGNORECASE)


def _copy_failed(
    op: str, result, room=None, copier: str = "podman cp"
) -> OperationFailed:
    """``podman cp -`` exited non-zero: ``payload_too_large`` when the slot's disk refused it
    (``COPY_DISK_FULL``, or ``COPY_STATE_DB_FAILED`` with ``room()``, the slot's room, low),
    ``invalid_request`` when an archive owner cannot be mapped into the container
    (``COPY_ID_UNMAPPED``), else ``file_not_found``. Its outcome records only the code: nothing of
    the body (no size, no sha256). sandboxd's log has the exit status and podman's last stderr
    line (its last ``COPY_STDERR_LOG_BYTES`` bytes): podman's own message, never a body or other
    secret material.
    """
    lines = result.stderr.decode("utf-8", "replace").strip().splitlines()
    detail = lines[-1].strip()[-COPY_STDERR_LOG_BYTES:] if lines else ""
    logger.warning("%s: %s exited %s: %r", op, copier, result.rc, detail)
    whole = result.stderr.decode("utf-8", "replace")
    full = COPY_DISK_FULL.search(whole) is not None
    if not full and room is not None and COPY_STATE_DB_FAILED.search(whole):
        try:
            left, inodes = room()
        except OSError:
            left, inodes = 0, 0
        full = left < COPY_ROOM_LOW_BYTES or inodes < COPY_ROOM_LOW_INODES
    if full:
        return OperationFailed(
            "payload_too_large", "the slot's disk cannot hold the upload"
        )
    if COPY_ID_UNMAPPED.search(whole):
        return OperationFailed(
            "invalid_request",
            "an archive member's owner cannot be mapped into the sandbox",
        )
    return OperationFailed("file_not_found", detail)


class ContainerIds:
    """A container's id maps (``inside:outside:count`` ranges, comma-separated, as podman's
    ``IDMappings`` read back into the session's posture): a host id's id inside the container,
    ``rootcopy.OVERFLOW_ID`` for one outside every range."""

    def __init__(self, uid_map: str, gid_map: str):
        self._uids = [rootcopy.IdMap(part) for part in uid_map.split(",")]
        self._gids = [rootcopy.IdMap(part) for part in gid_map.split(",")]

    @staticmethod
    def _inside(maps, host_id: int) -> int:
        for item in maps:
            if item.outside <= host_id < item.outside + item.count:
                return item.inside_id(host_id)
        return rootcopy.OVERFLOW_ID

    def uid(self, host_id: int) -> int:
        return self._inside(self._uids, host_id)

    def gid(self, host_id: int) -> int:
        return self._inside(self._gids, host_id)


def container_ids(session: Mapping[str, Any]) -> ContainerIds | None:
    """The workload container's id maps as the signed session records them (its posture, read
    back from the container by the agent: ``posture.uid_map`` and ``gid_map``, or the OpenShell
    variant's ``posture.workload``'s, which the grader after a handoff keeps); None when the
    session holds none it can read (owners are then listed as podman lists them)."""
    posture = session.get("posture") or {}
    if ss.is_openshell_session(session):
        posture = posture.get("workload") or {}
    try:
        return ContainerIds(posture["uid_map"], posture["gid_map"])
    except (KeyError, TypeError, ValueError):
        logger.warning("the session's posture holds no readable id map")
        return None


def _stderr_lines(process) -> list[str] | None:
    try:
        stderr = process.stderr.read() if process.stderr is not None else b""
    except (OSError, ValueError):
        return None
    return [
        line.strip()
        for line in stderr.decode("utf-8", "replace").splitlines()
        if line.strip()
    ]


def exec_tar_outcome(process, *, refusals: bool = False) -> tuple[str, Any]:
    """A gVisor read whose tar did not come: ``("missing", None)`` for exit 2 with
    ``CHUTES-MISSING`` as the last stderr line, ``("directory", mode)`` for exit 3 with
    ``CHUTES-DIR <raw mode in hex>``, else ``("unknown", None)`` (still running, killed by a
    signal, any other exit or last line). With ``refusals`` (the variant copier's reads),
    ``("refused", reason)`` for exit 4 with ``CHUTES-REFUSED <reason>``, a reason of
    ``rootcopy.REFUSALS``."""
    try:
        returncode = process.wait(timeout=WAIT_AFTER_KILL_SECONDS)
    except Exception:  # noqa: BLE001 - still running or unwaitable: unknown
        return "unknown", None
    codes = (EXEC_TAR_MISSING_RC, EXEC_TAR_DIRECTORY_RC)
    if returncode not in codes + ((rootcopy.REFUSED_RC,) if refusals else ()):
        return "unknown", None
    lines = _stderr_lines(process)
    if not lines:
        return "unknown", None
    last = lines[-1]
    if returncode == rootcopy.REFUSED_RC:
        reason = _refusal(last)
        return ("unknown", None) if reason is None else ("refused", reason)
    if returncode == EXEC_TAR_MISSING_RC and last == EXEC_TAR_MISSING:
        return "missing", None
    if returncode == EXEC_TAR_DIRECTORY_RC:
        word, _, raw = last.partition(" ")
        if word == EXEC_TAR_DIRECTORY and raw and len(raw) <= 8:
            try:
                mode = int(raw, 16)
            except ValueError:
                return "unknown", None
            if (mode & 0o170000) == 0o040000:
                return "directory", mode & 0o7777
    return "unknown", None


def _refusal(line: str) -> str | None:
    """The reason of a copier's ``CHUTES-REFUSED <reason>`` line, or None."""
    word, _, reason = line.partition(" ")
    return reason if word == rootcopy.REFUSED and reason in rootcopy.REFUSALS else None


def copier_refusal(result: Result) -> str | None:
    """A variant copier's put refused: exit 4 with ``CHUTES-REFUSED <reason>`` as its last
    stderr line; the reason, or None."""
    if result.rc != rootcopy.REFUSED_RC:
        return None
    lines = [
        line.strip()
        for line in result.stderr.decode("utf-8", "replace").splitlines()
        if line.strip()
    ]
    return _refusal(lines[-1]) if lines else None


def _kill_now(process) -> None:
    """SIGKILL to a copier from the event loop's own thread (its reap may wait for a thread)."""
    try:
        process.kill()
    except (ProcessLookupError, OSError):
        pass


async def _uncancelled(awaitable) -> Any:
    """Await ``awaitable`` to its end even when cancelled meanwhile (a variant copier's kill and
    reap: its lease is never released while it still runs); a cancel is raised after it.
    """
    task = asyncio.ensure_future(awaitable)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        raise asyncio.CancelledError()
    return task.result()


class UploadUnchecked(RuntimeError):
    """The upload helper ended without its answer (an OOM kill inside the sandbox's budget, a
    crash or its bound): refused before any record (503 ``transcript_unavailable``)."""


@dataclass
class CheckedUpload:
    """A checked ``PUT /tar`` upload: its plain tar sits in a memfd written by the helper
    (charged to the sandbox) and read only by ``podman cp``, up to ``end``, the archive's end the
    helper found; closed after the copy."""

    fd: int | None
    members: int
    member_manifest_sha256: str
    end: int
    # what its members expand to (a sparse member's realsize; for the pre-put check)
    expanded: int = 0

    def close(self) -> None:
        fd, self.fd = self.fd, None
        if fd is not None:
            os.close(fd)


# The member manifest sha256 of an archive whose only member is the ``.`` directory, for each mode
# (``upload.manifest_entry``'s entry, as the upload helper hashes it): built once, when first used.
_DOT_ONLY_MODES: dict[str, int] = {}


def _dot_entry(mode: int) -> dict:
    info = tarfile.TarInfo(".")
    info.type = tarfile.DIRTYPE
    info.mode = mode
    return upload.manifest_entry(info, ".", None)


def dot_only_mode(checked: CheckedUpload) -> int | None:
    """The mode (``& 0o7777``) of a checked upload whose only member is the ``.`` directory (an
    empty directory's ``GET /tar``), from the upload helper's answer alone (its one member, and its
    manifest sha256 that of the ``.`` directory's one entry); None for any other upload. The
    archive is not read again."""
    if checked.members != 1:
        return None
    if not _DOT_ONLY_MODES:
        _DOT_ONLY_MODES.update(
            (upload.manifest_sha256([_dot_entry(mode)]), mode)
            for mode in range(0o10000)
        )
    return _DOT_ONLY_MODES.get(checked.member_manifest_sha256)


def memfd_create(name: str) -> int:
    """An anonymous memory file, close-on-exec (its pages are charged to the process that
    writes them). Without ``os.memfd_create`` in the build, libc's (glibc >= 2.27)."""
    if hasattr(os, "memfd_create"):
        return os.memfd_create(name, os.MFD_CLOEXEC)
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.memfd_create(name.encode(), ctypes.c_uint(MFD_CLOEXEC))
    if fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return fd


def _module_roots() -> list[str]:
    """The directories holding ``chutes_sandboxd`` and ``chutes_sandbox_common`` (the install
    root in the guest), for the isolated helper interpreter's path."""
    roots: list[str] = []
    for module in (upload, ss):
        root = os.path.dirname(os.path.dirname(os.path.abspath(module.__file__)))
        if root not in roots:
            roots.append(root)
    return roots


def _helper_answer(returncode: int | None, stdout: bytes) -> dict:
    if returncode != 0:
        raise UploadUnchecked(f"the upload helper ended with {returncode}")
    try:
        answer = json.loads(stdout.decode("utf-8").strip().splitlines()[-1])
    except (UnicodeDecodeError, IndexError, ValueError) as exc:
        raise UploadUnchecked("the upload helper gave no answer") from exc
    if not isinstance(answer, dict):
        raise UploadUnchecked("the upload helper gave no answer")
    return answer


def normalise_path(path: Any) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or "\0" in path
        or len(path) > 4096
    ):
        raise InvalidRequest("path is an absolute path")
    normalised = posixpath.normpath(path)
    if normalised.startswith("//"):
        normalised = "/" + normalised.lstrip("/")
    return normalised


@dataclass
class ExecState:
    exec_id: str
    accept_seq: int
    started: float
    task: asyncio.Task | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    outcome: dict | None = None
    outcome_seq: int | None = None
    root: int | None = None
    process: Any = None
    cancelled: bool = False
    # The root is being attributed (a cancel then waits for it rather than killing the helper).
    attributing: bool = False
    # The exec's root was signalled; the host-side podman helper was killed by sandboxd.
    killed: bool = False
    helper_killed: bool = False
    # Its helper runs but its root was not seen (counted in Operations._unseen_execs).
    unseen: bool = False
    # A cancel's tree kill (``Operations._cancel_kill``) while it runs or once it ran: the outcome
    # waits for it (a gVisor tree's kill runs runsc, and the exec's own process can
    # end before the kill of its root has answered).
    killing: asyncio.Future | None = None
    # The exec roots before it started (its attribution's snapshot), while its helper runs: an
    # unseen root's late look reads it.
    before: set[int] | None = None
    # A runc exec's token (its root is the pid runc wrote for it).
    token: str | None = None


@dataclass
class BackgroundProcess:
    """One background process: its attached ``podman exec`` (the helper), whose stdout and
    stderr sandboxd pumps into two store writers, its attributed tree root, and its log copier
    when it has a ``log_path``. ``start_seq`` is set once its completed start outcome is
    recorded; ``exit`` and ``exit_seq`` only once its ``process_exit`` is (``unrecorded_exit``
    holds the data of an append that failed, for a later stop or the close)."""

    process_id: str
    stdout: OutputWriter
    stderr: OutputWriter
    started: float
    # When it ended or sandboxd killed it (its duration's end); set when its drain starts.
    ended: float | None = None
    helper: Any = None
    root: int | None = None
    pumps: asyncio.Future | None = None
    log: Any = None
    log_root: int | None = None
    # A runc slot's tokens of the process's helper and of its log copier.
    token: str | None = None
    log_token: str | None = None
    log_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    killed: bool = False
    # sandboxd killed its helper at the end of a drain (the process had not been killed).
    helper_killed: bool = False
    start_seq: int | None = None
    exit: dict | None = None
    exit_seq: int | None = None
    unrecorded_exit: dict | None = None
    # The task recording its process_exit (one per process, whoever asks first; reset when the
    # append fails, so a later stop or the close records it).
    finishing: asyncio.Future | None = None
    supervisor: asyncio.Task | None = None
    discarded: bool = False


class Operations:
    def __init__(
        self,
        sandbox_id: str,
        podman: Podman,
        store: Store,
        proctree: ProcTree,
        *,
        work_events: Callable[[], dict],
        storage_full: Callable[[], bool],
        sleep=asyncio.sleep,
        monotonic=time.monotonic,
    ):
        self.sandbox_id = sandbox_id
        self.container = f"sbx-{sandbox_id}"
        self.podman = podman
        # A shared slot's room, ``(bytes, inodes)`` (``store.slot_room``; set by sandboxd with
        # its ``put_room``): a put's copy refused by the slot's full disk is payload_too_large.
        self.room = None
        self.store = store
        self.proctree = proctree
        self.work_events = work_events
        self.storage_full = storage_full
        self.sleep = sleep
        self.monotonic = monotonic
        # Started background processes (their start outcome is recorded completed), by id;
        # an exited one stays (its view and a stop's replay read it).
        self.processes: dict[str, BackgroundProcess] = {}
        # Processes whose start is running or unrecorded.
        self.starting: dict[str, BackgroundProcess] = {}
        # SIGTERM: every drain still running ends within PROCESS_DRAIN_SIGTERM_SECONDS.
        self._hastened = asyncio.Event()
        self._reapers: set[asyncio.Task] = set()
        # Execs whose helper runs but whose root was not seen: a late root may be theirs, so a
        # refused start's sweep kills nothing while any runs.
        self._unseen_execs = 0
        # A runc call ended at its late look's deadline whose own exec process runc's
        # pid file named among the killed ones, by token (``_end_pending_call``), until read.
        self.ended_roots: dict[str, int] = {}
        # The OpenShell variant (before a grade handoff): each exec's helper is the gateway's
        # client, whose command runs under the runtime's launcher in the workload container
        # (``openshell.exec_spawn``); no host-side root is attributed, and a timeout or a cancel
        # ends the client (the command's own ``--timeout`` bounds it in the sandbox too).
        self.exec_spawn: Callable[[Mapping[str, Any]], Any] | None = None
        # A runc slot's failed put's partial file is removed by this
        # (``container_fs.remove_copier_leftover``; a test's fake in its place).
        self.remove_leftover: Callable[..., str] = container_fs.remove_copier_leftover
        # A runc slot's empty-directory put sets the destination's mode with this
        # (``container_fs.apply_directory_mode``; a test's fake in its place).
        self.apply_mode: Callable[..., str] = container_fs.apply_directory_mode
        # The container's id maps (``container_ids``; sandboxd sets them from its session): a
        # ``podman cp`` read's host-side owners listed as the container sees them.
        self.id_maps: ContainerIds | None = None
        # A shared slot's ``GET /tar`` bound (``TAR_KEPT_MAX_BYTES`` at real cost) rather than
        # an isolated sandbox's (``TAR_NAMES_MAX_BYTES``); sandboxd sets it from its session.
        self.tar_kept_shared = False
        # The OpenShell variant's copier before its grade handoff (``variant.RootCopier``):
        # the file operations run ``rootcopy`` inside its gate; None everywhere else.
        self.copier = None
        self.copier_read_seconds = COPIER_READ_SECONDS

    def retarget(
        self,
        podman: Podman,
        container: str,
        *,
        exec_spawn: Callable[[Mapping[str, Any]], Any] | None = None,
        copier: Any = None,
    ) -> None:
        """Point the operations at another container (the variant's workload in its service's
        store, its files through ``copier``, or after a grade handoff the grader ``sbx-<id>`` in
        sandboxd's own store, through ``podman cp``).
        """
        self.podman = podman
        self.container = container
        self.exec_spawn = exec_spawn
        self.copier = copier

    @property
    def exec_tar(self) -> bool:
        """Whether files move by tar through exec: the container's podman runs runsc (a gVisor
        slot, ``Podman.runtime``)."""
        return getattr(self.podman, "runtime", None) is not None

    @property
    def marker_protocol(self) -> bool:
        """Whether the file reads speak the marker protocol (``EXEC_TAR_GET_SCRIPT``'s exit
        statuses and last stderr lines, ``/`` rooted at ``.``): a gVisor slot's busybox reader,
        and the variant's copier (``rootcopy``)."""
        return self.exec_tar or self.copier is not None

    @property
    def exec_tokens(self) -> bool:
        """Whether each ``podman exec`` here is bound by its own token (a process tree
        that attributes by token: a runc slot's, a gVisor slot's too; not the OpenShell
        variant's gateway execs, which have no host-side root)."""
        return self.exec_spawn is None and getattr(self.proctree, "exec_tokens", False)

    def _store_root(self):
        """The store whose containers' exec sessions hold the token records (the current
        podman's: ``retarget`` moves it)."""
        return self.podman.paths.root

    def _exec_tar_extract(self, directory: str) -> tuple[list[str], list[str]]:
        """``podman exec --interactive --user=0:0 sbx-<id>`` and busybox's extract into
        ``directory``: (podman's arguments, the passthrough)."""
        return (
            ["exec", "--interactive", EXEC_TAR_USER, self.container],
            [*EXEC_TAR_HELPER_ARGV, *EXEC_TAR_EXTRACT, directory],
        )

    async def _start_internal(self, start: Callable[[], Any]) -> tuple[Any, int | None]:
        """Start one of sandboxd's own execs in a gVisor slot (``start()``: a
        process, or an awaitable of one) under the process tree's lock, and register its root
        (``ProcTree.internal_roots``, a known root) so no exec's attribution, kill or sweep takes
        it; ``(process, root)``. The lock is held until its root is seen or it has ended; one
        still running unseen after ``INTERNAL_ROOT_ATTEMPTS`` is killed and the operation fails
        (``transcript_unavailable``), so no internal record appears unregistered later. A runc
        slot's copier (``podman cp``) is no exec: it starts with no root.

        While an API exec runs whose root was not seen (``_unseen_execs``, counted
        under the same lock), its record may still appear, and would be a new record in this
        exec's window; none is started then and the operation fails (``transcript_unavailable``).
        An API exec's root is attributed under the same lock, so once it is free every running
        API exec's root is known or counted there."""
        if not self.exec_tar:
            process = start()
            if asyncio.iscoroutine(process):
                process = await process
            return process, None
        async with self.proctree.lock:
            if self._unseen_execs:
                raise OperationFailed(
                    "transcript_unavailable",
                    "an exec's root is still unseen: sandboxd starts no exec of its own",
                )
            before = self.proctree.exec_roots()
            process = start()
            if asyncio.iscoroutine(process):
                process = await process
            root = await self.proctree.attribute(
                before,
                finished=lambda: _process_ended(process),
                attempts=INTERNAL_ROOT_ATTEMPTS,
            )
            if root is None and not _process_ended(process):
                await self._kill_internal(process)
                raise OperationFailed(
                    "transcript_unavailable",
                    "sandboxd's exec was not seen in the sandbox",
                )
            if root is not None:
                self.proctree.internal_roots.add(root)
        return process, root

    async def _kill_internal(self, process) -> None:
        try:
            process.kill()
        except (ProcessLookupError, OSError):
            pass
        if callable(getattr(process, "poll", None)):
            await asyncio.to_thread(self._stop, process)
        else:
            try:
                await asyncio.wait_for(process.wait(), WAIT_AFTER_KILL_SECONDS)
            except asyncio.TimeoutError:
                pass

    def _end_internal(self, root: int | None) -> None:
        """An internal exec ended: its root is no longer registered."""
        if root is not None:
            self.proctree.internal_roots.discard(root)
            self._forget(root)

    # exec -------------------------------------------------------------------------------------

    def exec_arguments(self, request: Mapping[str, Any]) -> list[str]:
        arguments = ["exec"]
        if request.get("user") is not None:
            arguments.append(f"--user={request['user']}")
        if request.get("cwd") is not None:
            arguments.append(f"--workdir={request['cwd']}")
        env = request.get("env") or {}
        for name in sorted(env):
            arguments.append(f"--env={name}={env[name]}")
        arguments.append(self.container)
        return arguments

    async def run_exec(self, state: ExecState, request: Mapping[str, Any]) -> dict:
        """Run one exec to its outcome data (the caller appends the outcome record)."""
        try:
            return await self._run_exec(state, request)
        finally:
            if state.unseen:
                state.unseen = False
                self._unseen_execs -= 1
            # Its helper has ended (or was killed and awaited): no kill needs it now, and the
            # state lives as long as the sandbox, so it does not keep the process's objects
            # (the memory each operation keeps), nor its snapshot.
            state.process = None
            state.before = None

    async def _run_exec(self, state: ExecState, request: Mapping[str, Any]) -> dict:
        before_events = self.work_events()
        started = self.monotonic()
        out, err = self.store.writer(), self.store.writer()
        try:
            waited = await self.proctree.main_pid_ready()
            if waited:
                logger.info(
                    "exec %s waited %.3f s for the main process's pid read",
                    state.exec_id,
                    waited,
                )
            async with self.proctree.lock:
                if state.cancelled:
                    # Cancelled while it waited for the process-tree lock: it is never started,
                    # nothing was signalled (signal null; the stop says killed: false).
                    return self._exec_outcome(
                        "cancelled",
                        None,
                        None,
                        False,
                        False,
                        out,
                        err,
                        started,
                        before_events,
                    )
                tokens = self.exec_tokens
                before = None if tokens else self.proctree.exec_roots()
                state.before = before
                state.token = new_exec_token() if tokens else None
                state.attributing = True
                if self.exec_spawn is not None:
                    process = await self.exec_spawn(request)
                    state.process = process
                    state.root = None
                else:
                    process = await self.podman.spawn(
                        *self.exec_arguments(request),
                        passthrough=request["argv"],
                        child="helpers",
                        exec_token=state.token,
                    )
                    state.process = process
                    state.root = await self.proctree.attribute(
                        before,
                        finished=lambda: process.returncode is not None,
                        **self._token_kwargs(state.token),
                    )
                if (
                    self.exec_spawn is None
                    and state.root is None
                    and process.returncode is None
                ):
                    # Counted under the lock, so no sweep can take this exec's late root.
                    state.unseen = True
                    self._unseen_execs += 1
        except OSError:
            return self._exec_outcome(
                "failed", None, None, False, False, out, err, started, before_events
            )
        finally:
            state.attributing = False
        if (
            state.cancelled
        ):  # cancelled while it was being started: kill what was attributed
            await self._cancel_kill(state)
        stop = asyncio.Event()

        async def pump(stream, writer):
            while True:
                chunk = await stream.read(READ_CHUNK)
                if not chunk:
                    return
                if not writer.feed(chunk):
                    stop.set()

        pumps = asyncio.ensure_future(
            asyncio.gather(pump(process.stdout, out), pump(process.stderr, err))
        )
        waiter = asyncio.ensure_future(process.wait())
        timer = asyncio.ensure_future(self.sleep(request["timeout_seconds"]))
        stopper = asyncio.ensure_future(stop.wait())
        try:
            done, _ = await asyncio.wait(
                {waiter, timer, stopper}, return_when=asyncio.FIRST_COMPLETED
            )
        except asyncio.CancelledError:
            await self._kill(state)
            for task in (pumps, waiter, timer, stopper):
                task.cancel()
            await asyncio.gather(pumps, waiter, timer, stopper, return_exceptions=True)
            raise
        timed_out = timer in done and waiter not in done
        limited = stopper in done and waiter not in done and not timed_out
        if timed_out or limited:
            await self._kill(state)
        for task in (timer, stopper):
            task.cancel()
        try:
            await asyncio.wait_for(asyncio.shield(waiter), WAIT_AFTER_KILL_SECONDS)
            await asyncio.wait_for(pumps, WAIT_AFTER_KILL_SECONDS)
        except asyncio.TimeoutError:
            pumps.cancel()
        limited = (
            limited or out.capped or err.capped or out.store_full or err.store_full
        )
        if state.cancelled and state.killing is not None:
            # A cancel's tree kill may still run when the exec's helper ends: a gVisor
            # tree is killed through runsc, descendants first and the root last, and a shell
            # whose child was killed exits by itself (status 0) before the root's kill answers.
            # The outcome reads what the kill signalled, so it waits for the kill (bounded by
            # the tree kill's own bound).
            await asyncio.wait(
                {state.killing}, timeout=KILL_TREE_SECONDS + WAIT_AFTER_KILL_SECONDS
            )
        returncode = process.returncode
        if (
            not state.killed
            and state.root is None
            and state.unseen
            and (state.cancelled or (state.token is not None and state.helper_killed))
        ):
            # Its helper was killed before its root was seen; podman's conmon may still
            # have started it since: more looks, and its tree is killed when it is found.
            # A runc exec bound by token gets them after any kill of its helper (a
            # cancel, its timeout or its output cap), while its runtime call is pending.
            await self._late_root(state, LATE_ROOT_ATTEMPTS)
            if (
                not state.killed
                and state.root is not None
                and state.root in await self._kill_tree(state.root)
            ):
                state.killed = True
        if state.cancelled and state.killed:
            status, exit_code, sig = "cancelled", None, 9
        elif state.cancelled and state.helper_killed:
            # Only the host-side helper was stopped: no process of the exec was identified
            # and signalled, so how it ended is unknown (never "cancelled").
            self.proctree.known_roots.discard(state.root)
            out.finish()
            err.finish()
            return {"status": "outcome_unknown"}
        elif timed_out:
            status, exit_code, sig = "timed_out", None, 9
        elif limited:
            status, exit_code, sig = "completed", None, 9
        elif returncode is not None and returncode < 0:
            # The host-side podman helper was killed by a signal (an OOM kill in the helpers
            # cgroup): asyncio reports -N. Record the signal, never a negative exit code, and
            # kill the exec's tree, which may outlive its helper.
            await self._kill(state)
            status, exit_code, sig = "completed", None, -returncode
        else:
            status, exit_code, sig = "completed", returncode, None
        self.proctree.known_roots.discard(state.root)
        return self._exec_outcome(
            status, exit_code, sig, timed_out, limited, out, err, started, before_events
        )

    def _exec_outcome(
        self,
        status,
        exit_code,
        sig,
        timed_out,
        limited,
        out,
        err,
        started,
        before_events,
    ) -> dict:
        after = self.work_events()
        return {
            "status": status,
            "exit_code": exit_code,
            "signal": sig,
            "timed_out": timed_out,
            "output_limit_exceeded": limited,
            "stdout": out.finish(),
            "stderr": err.finish(),
            "work_events": {
                "oom_kill": max(0, after["oom_kill"] - before_events["oom_kill"]),
                "pids_max": max(0, after["pids_max"] - before_events["pids_max"]),
                "enospc": 1 if self.storage_full() else 0,
            },
            "duration_ms": int((self.monotonic() - started) * 1000),
        }

    async def _kill_tree(self, root: int | None) -> list[int]:
        """The tree's kill on the event loop (``ProcTree.kill_tree_async``): a host tree's at once,
        a gVisor tree's on asyncio subprocesses, so the loop keeps serving meanwhile."""
        return await self.proctree.kill_tree_async(root)

    def _kill_tree_soon(self, root: int | None) -> None:
        """A tree kill whose result nobody reads: a host tree's at once; a tree whose kill runs
        another program (gVisor) in a task of its own, never on the loop's own turn."""
        if not getattr(self.proctree, "kill_blocks", False):
            self.proctree.kill_tree(root)
            return
        if root is None:
            return
        task = asyncio.ensure_future(self._kill_tree(root))
        self._reapers.add(task)
        task.add_done_callback(self._reapers.discard)

    async def _late_root(self, state: ExecState, attempts: int = 1) -> None:
        """An exec whose root was not seen in its attribution window (``unseen``), being
        killed: up to ``attempts`` looks (``LATE_ROOT_STEP_SECONDS`` apart), each under the
        process-tree lock, for its root since. It is this exec's only when it is the one settled
        root new since the exec's snapshot and attributed to nothing while no other exec's root
        is unseen (a root then could be the other's); it is then remembered as the exec's root.
        Otherwise nothing is attributed and the outcome stays what was signalled
        (``outcome_unknown`` for a cancel that reached no process). A runc exec bound by token
        is looked for by its token instead (``_late_token_root``)."""
        if state.token is not None:
            if state.unseen and state.root is None:
                state.root = await self._late_token_root(
                    state.token, pending=attempts > 1
                )
                ended = self.ended_roots.pop(state.token, None)
                if state.root is None and ended is not None:
                    # Its pending call was ended at the deadline, its own process
                    # identified by runc's pid file and SIGKILLed with it
                    state.root = ended
                    state.killed = True
                if state.root is not None:
                    logger.warning(
                        "exec %s: its root %s was seen late, at its kill (by its token)",
                        state.exec_id,
                        state.root,
                    )
            return
        for attempt in range(attempts):
            if state.before is None or not state.unseen or state.root is not None:
                return
            if attempt:
                # real time: the root appears on the host's clock, whatever ``self.sleep`` is
                await asyncio.sleep(LATE_ROOT_STEP_SECONDS)
            async with self.proctree.lock:
                if self._unseen_execs != 1 or state.root is not None:
                    return
                late = (
                    self.proctree.new_roots(state.before) - self.proctree.internal_roots
                )
                if len(late) > 1:
                    return  # more than one: none of them is attributed
                if late:
                    state.root = self.proctree.remember(late.pop())
                    break
        else:
            return
        logger.warning(
            "exec %s: its root %s was seen late, at its kill", state.exec_id, state.root
        )

    def _token_kwargs(self, token: str | None) -> dict:
        """``ProcTree.attribute``'s token arguments for a runc call bound by ``token``."""
        if token is None:
            return {}
        return {"token": token, "store_root": self._store_root()}

    async def _late_token_root(
        self, token: str, *, pending: bool, deadline: float | None = None
    ) -> int | None:
        """The root of the runc call bound by ``token``, not seen in its window: one look
        (``pending`` false: its helper still runs), or, once its helper was killed, looks
        ``LATE_ROOT_STEP_SECONDS`` apart until it is found or its runtime call is no longer pending
        (``ProcTree.token_pending``: no process of the slot's own leaves names the token, so runc
        will write no pid file for it), at most ``LATE_ROOT_PENDING_SECONDS``. The token names
        this call alone, so no other unseen call stops the look. Remembered when found.
        ``deadline`` (``time.monotonic()``): a bound shared with other calls' looks (a refused
        start's sweep); by default ``LATE_ROOT_PENDING_SECONDS`` from now. A call
        still pending at the deadline is ended (``_end_pending_call``) and None returned.
        """
        if deadline is None:
            deadline = time.monotonic() + LATE_ROOT_PENDING_SECONDS
        store_root = self._store_root()
        while True:
            root = self.proctree.take_token_root(token, store_root)
            if root is not None or not pending:
                return root
            # its pid file once more after the last look found it still pending
            if not self.proctree.token_pending(token):
                return self.proctree.take_token_root(token, store_root)
            if time.monotonic() >= deadline:
                self._end_pending_call(token, store_root)
                # A gVisor exec's own process is the Sentry's, not among the host
                # processes ended: one its runsc recorded is the caller's to kill
                return self.proctree.late_record_root(token, store_root)
            # real time: the root appears on the host's clock, whatever ``self.sleep`` is
            await asyncio.sleep(LATE_ROOT_STEP_SECONDS)

    def _end_pending_call(self, token: str, store_root) -> None:
        """A runc call still pending at its late look's deadline
        is ended (``ProcTree.kill_token_call``: the processes naming its token, runc and whatever
        runc started, stopped then SIGKILLed), so none of it runs on until the close. When runc's
        pid file named one of the killed processes as the exec's own (read while they were
        stopped), the exec was identified and signalled: ``ended_roots[token]`` holds it for the
        caller's outcome; otherwise the exec's own process was never identified and its outcome
        stays what was signalled (a cancel's ``outcome_unknown``)."""
        signalled, root = self.proctree.kill_token_call(token, store_root)
        logger.warning(
            "runtime call %s: still pending after %ss: ended, %d host processes killed%s",
            token[:8],
            LATE_ROOT_PENDING_SECONDS,
            len(signalled),
            "" if root is None else f", the exec's own process {root} among them",
        )
        if root is not None:
            self.ended_roots[token] = root

    async def _kill(self, state: ExecState) -> None:
        if state.root is None:
            await self._late_root(state)
        if state.root is not None and state.root in await self._kill_tree(state.root):
            state.killed = True
        process = state.process
        if process is not None and process.returncode is None:
            try:
                process.kill()
                state.helper_killed = True
            except ProcessLookupError:
                pass

    async def cancel_exec(self, state: ExecState) -> None:
        """``DELETE /processes/{exec_id}``: the exec's tree is killed and it settles
        ``cancelled``; while its root is still being attributed, ``run_exec`` kills the tree once
        it is; before it holds the process-tree lock, ``run_exec`` never starts it."""
        state.cancelled = True
        if state.attributing:
            return
        await self._cancel_kill(state)

    async def _cancel_kill(self, state: ExecState) -> None:
        """The cancel's one tree kill (``ExecState.killing``), shared by the cancel and the exec's
        outcome, which waits for it; a second cancel awaits the same kill."""
        if state.killing is None:
            state.killing = asyncio.ensure_future(self._kill(state))
        await asyncio.shield(state.killing)

    # processes --------------------------------------------------------------------------------

    def names_process(self, identifier: str) -> bool:
        """Whether ``identifier`` is a background process's id, started or starting (one id
        namespace with exec ids)."""
        return identifier in self.processes or identifier in self.starting

    def _log_arguments(self, request: Mapping[str, Any]) -> list[str]:
        arguments = ["exec", "--interactive"]
        if request.get("user") is not None:
            arguments.append(f"--user={request['user']}")
        arguments.append(self.container)
        return arguments

    async def start_process(
        self,
        request: Mapping[str, Any],
        *,
        reserved: Callable[[str], bool] = lambda _identifier: False,
    ) -> tuple[dict, BackgroundProcess | None]:
        """Start one background process; returns its start outcome data and the process. The
        process is ``starting`` until ``register`` (its completed outcome recorded) or
        ``discard`` (any other end of its start). ``completed`` once its helper runs: a process
        whose tree was not seen while its helper still ran is ``outcome_unknown`` (its helper
        is killed, then ``_refuse`` sweeps once for its late root); one whose helper already
        ended (it ran and exited, or podman refused it: its stderr says which) is ``completed``
        and exits at once. No helper (``OSError``) or a log copier that ended first is
        ``failed``. A log copier still running whose root was not seen is ``outcome_unknown``
        before the process is spawned: the copier is killed and swept for the same way, and the
        copier's ``cat`` is never attributed as the process's root.
        """
        log_path = (
            normalise_path(request["log_path"])
            if request.get("log_path") is not None
            else None
        )
        process_id = "p-" + uuid.uuid4().hex[:16]
        while self.names_process(process_id) or reserved(process_id):
            process_id = "p-" + uuid.uuid4().hex[:16]  # never an exec id
        proc = BackgroundProcess(
            process_id=process_id,
            stdout=self.store.writer(),
            stderr=self.store.writer(),
            started=self.monotonic(),
        )
        self.starting[process_id] = proc
        try:
            waited = await self.proctree.main_pid_ready()
            if waited:
                logger.info(
                    "process %s waited %.3f s for the main process's pid read",
                    process_id,
                    waited,
                )
            tokens = self.exec_tokens
            refused = False
            async with self.proctree.lock:
                if log_path is not None:
                    before = None if tokens else self.proctree.exec_roots()
                    proc.log_token = new_exec_token() if tokens else None
                    proc.log = await self.podman.spawn(
                        *self._log_arguments(request),
                        passthrough=[*LOG_COPIER, log_path],
                        child="helpers",
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                        exec_token=proc.log_token,
                    )
                    log = proc.log
                    proc.log_root = await self.proctree.attribute(
                        before,
                        finished=lambda: log.returncode is not None,
                        **self._token_kwargs(proc.log_token),
                    )
                    if log.returncode is not None:
                        raise OperationFailed(
                            "invalid_request",
                            "the log_path copier ended (it needs sh in the image)",
                        )
                    if proc.log_root is None:
                        # The copier runs but its root was not seen in the window: its cat may
                        # still appear, and would be the only new root in the process's own
                        # window. Refused before the process is spawned.
                        logger.warning(
                            "process %s: its log_path copier was not identified",
                            process_id,
                        )
                        if not tokens:
                            return await self._refuse(proc, before)
                        refused = True
                if not refused:
                    before = None if tokens else self.proctree.exec_roots()
                    proc.token = new_exec_token() if tokens else None
                    proc.helper = await self.podman.spawn(
                        *self.exec_arguments(request),
                        passthrough=request["argv"],
                        child="helpers",
                        exec_token=proc.token,
                    )
                    helper = proc.helper
                    proc.pumps = asyncio.ensure_future(
                        asyncio.gather(
                            self._pump(proc, helper.stdout, proc.stdout),
                            self._pump(proc, helper.stderr, proc.stderr),
                        )
                    )
                    proc.pumps.add_done_callback(_retrieved)
                    proc.root = await self.proctree.attribute(
                        before,
                        finished=lambda: helper.returncode is not None,
                        **self._token_kwargs(proc.token),
                    )
                    if proc.root is None and helper.returncode is None:
                        if not tokens:
                            return await self._refuse(proc, before)
                        refused = True
            if refused:
                # A runc start's sweep looks for its own calls' roots by
                # their tokens, after the process-tree lock is released (nothing it reads needs
                # the lock), so other operations start meanwhile.
                return await self._refuse(proc, before)
        except OSError:
            self.discard(proc)
            raise OperationFailed("invalid_request", "podman exec failed") from None
        except BaseException:
            self.discard(proc)
            raise
        return {"status": "completed", "process_id": process_id}, proc

    async def _refuse(
        self, proc: BackgroundProcess, before: set[int] | None
    ) -> tuple[dict, None]:
        """A start refused ``outcome_unknown`` because a root it started (the process's or its
        log copier's) was not seen while its helper ran; the caller holds the process-tree
        lock, except for a runc start bound by tokens (below). Whatever it started is killed
        (``discard``), its killed helpers are awaited for at most ``PROCESS_REAP_SECONDS``,
        then one look kills any root new since ``before`` and
        attributed to nothing: the late root of this start (or of an earlier one), unless an
        exec whose root was not seen still runs (that root may be the exec's own, so nothing is
        killed). A root that appears later still is left to the close's ``podman kill``.

        A runc start bound by tokens looks instead for its own calls' roots by their
        tokens, each until found or its runtime call is no longer pending (``_late_token_root``),
        all within one ``LATE_ROOT_PENDING_SECONDS``, and kills each found tree;
        no other call's root can be taken, so it looks whatever exec is unseen, and it runs after
        the caller released the process-tree lock.
        """
        helpers = [item for item in (proc.helper, proc.log) if item is not None]
        bound = proc.token is not None or proc.log_token is not None
        # the calls whose root was not seen (an attributed one is killed by ``discard``)
        tokens = [
            token
            for token, root in (
                (proc.log_token, proc.log_root),
                (proc.token, proc.root),
            )
            if token is not None and root is None
        ]
        self.discard(proc)
        await _reap(helpers, PROCESS_REAP_SECONDS)
        if bound:
            deadline = time.monotonic() + LATE_ROOT_PENDING_SECONDS
            for token in tokens:
                root = await self._late_token_root(
                    token, pending=True, deadline=deadline
                )
                ended = self.ended_roots.pop(token, None)
                if (root is not None and await self._kill_tree(root)) or (
                    root is None and ended is not None
                ):
                    logger.warning(
                        "process %s: a late root %s was killed (by its token)",
                        proc.process_id,
                        root if root is not None else ended,
                    )
        elif self._unseen_execs:
            logger.warning(
                "process %s: no sweep for its root while an exec's root is unseen",
                proc.process_id,
            )
        else:
            late = self.proctree.new_roots(before)
            for root in sorted(late):
                self.proctree.remember(root)
                if await self._kill_tree(root):
                    logger.warning(
                        "process %s: a late root %s was killed", proc.process_id, root
                    )
        return {"status": "outcome_unknown"}, None

    async def _pump(
        self, proc: BackgroundProcess, stream, writer: OutputWriter
    ) -> None:
        """Read a pipe to its end: every byte is counted, stored up to the cap (never a kill
        for it) and copied to the log copier."""
        while True:
            chunk = await stream.read(READ_CHUNK)
            if not chunk:
                return
            writer.feed(chunk)
            await self._copy_to_log(proc, chunk)

    async def _copy_to_log(self, proc: BackgroundProcess, chunk: bytes) -> None:
        log = proc.log
        if log is None or log.stdin is None:
            return
        async with proc.log_lock:
            if proc.log is None:
                return
            try:
                log.stdin.write(chunk)
                taken = await self._within(log.stdin.drain(), LOG_COPY_STALL_SECONDS)
            except (OSError, RuntimeError):  # the copier ended: the store copy goes on
                logger.warning("process %s: its log_path copier ended", proc.process_id)
                self._close_log(proc)
                return
            if not taken:
                # A stalled copier (a FIFO nobody reads, a stopped cat) never holds up the
                # capture: it is killed and the copy ends.
                logger.warning(
                    "process %s: its log_path copier stalled; the copy ends",
                    proc.process_id,
                )
                self._close_log(proc, kill=True)

    async def _within(self, awaitable, seconds: float) -> bool:
        """Whether ``awaitable`` finished within ``seconds`` (``self.sleep``); it is cancelled
        when it did not. Its exception, if any, is raised."""
        task = asyncio.ensure_future(awaitable)
        timer = asyncio.ensure_future(self.sleep(seconds))
        try:
            await asyncio.wait({task, timer}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            timer.cancel()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, timer, return_exceptions=True)
        if task.cancelled():
            return False
        task.result()
        return True

    def _close_log(self, proc: BackgroundProcess, *, kill: bool = False) -> None:
        """End the log copier's input; one that does not then exit is killed (``kill``: at
        once, its tree and its helper)."""
        log, proc.log = proc.log, None
        if log is None:
            return
        if kill:
            self._kill_tree_soon(proc.log_root)
            try:
                log.kill()
            except (ProcessLookupError, OSError):
                pass
        try:
            if log.stdin is not None:
                log.stdin.close()
        except (OSError, RuntimeError):
            pass
        reaper = asyncio.ensure_future(self._reap_log(log, proc.log_root))
        self._reapers.add(reaper)
        reaper.add_done_callback(self._reapers.discard)

    async def _reap_log(self, log, root: int | None) -> None:
        try:
            await asyncio.wait_for(log.wait(), WAIT_AFTER_KILL_SECONDS)
            self._forget(root)
            return
        except (asyncio.TimeoutError, OSError):
            pass
        await self._kill_tree(root)
        try:
            log.kill()
        except (ProcessLookupError, OSError):
            pass

    def _forget(self, root: int | None) -> None:
        """An ended process's attributed root is forgotten (as an exec's is), so a later exec
        or process whose root reuses the pid is attributed."""
        if root is not None:
            self.proctree.known_roots.discard(root)
            self.proctree.identities.pop(root, None)

    def register(self, proc: BackgroundProcess, *, start_seq: int) -> None:
        """Its completed start outcome is recorded (seq ``start_seq``): the process is
        started."""
        self.starting.pop(proc.process_id, None)
        proc.start_seq = start_seq
        self.processes[proc.process_id] = proc

    def discard(self, proc: BackgroundProcess) -> None:
        """A start that did not settle ``completed``: kill whatever it started (the process's
        tree and helper, the log copier), stop its pumps; it never gets a ``process_exit``.
        """
        if proc.discarded:
            return
        proc.discarded = True
        self.starting.pop(proc.process_id, None)
        self._kill_tree_soon(proc.root)
        helper = proc.helper
        if helper is not None and helper.returncode is None:
            try:
                helper.kill()
            except (ProcessLookupError, OSError):
                pass
        if proc.pumps is not None:
            proc.pumps.cancel()
        if proc.log is not None:
            self._kill_tree_soon(proc.log_root)
            try:
                proc.log.kill()
            except (ProcessLookupError, OSError):
                pass
            proc.log = None
        proc.stdout.finish()  # its stored bytes stay accounted, unreferenced
        proc.stderr.finish()

    async def kill(self, proc: BackgroundProcess) -> None:
        """SIGKILL the process's tree (a stop or the close): ``killed`` only when its root was
        still the attributed process and was signalled."""
        proc.ended = proc.ended if proc.ended is not None else self.monotonic()
        if proc.root is not None and proc.root in await self._kill_tree(proc.root):
            proc.killed = True

    async def kill_all(self, procs: Sequence[BackgroundProcess]) -> None:
        """A close's kills: a tree whose kill runs another program (gVisor)
        concurrently, within ``CLOSE_KILL_SECONDS`` in all (past it the kills are cancelled,
        each killing its runsc children); a host tree's one after another, at once."""
        if not getattr(self.proctree, "kill_blocks", False):
            for proc in procs:
                await self.kill(proc)
            return
        tasks = [asyncio.ensure_future(self.kill(proc)) for proc in procs]
        if not tasks:
            return
        done, pending = await asyncio.wait(tasks, timeout=CLOSE_KILL_SECONDS)
        for task in pending:
            task.cancel()
        if pending:
            logger.warning(
                "%d tree kills passed %ss and were cancelled",
                len(pending),
                CLOSE_KILL_SECONDS,
            )
        await asyncio.gather(*tasks, return_exceptions=True)

    async def reap(self, proc: BackgroundProcess) -> None:
        """Its helper was killed by a signal (an OOM kill in the helpers leaf): its tree may
        outlive it, so it is killed too, without making the process ``killed`` by sandboxd.
        """
        await self._kill_tree(proc.root)

    def hasten(self) -> None:
        """SIGTERM: every drain still running ends within ``PROCESS_DRAIN_SIGTERM_SECONDS``."""
        self._hastened.set()

    async def drain(
        self, procs: list[BackgroundProcess], bound: float
    ) -> dict[str, bool]:
        """Wait until each process's pumps read both pipes to their end and its helper
        exited, for at most ``bound`` seconds in all (cut to ``PROCESS_DRAIN_SIGTERM_SECONDS``
        from a ``hasten``). Then every pump still reading is stopped, a helper still running is
        killed (``helper_killed``) and every unreaped helper is awaited for at most
        ``PROCESS_REAP_SECONDS``, and the log copiers' input ends. Returns ``process_id ->
        drained`` (both pipes read to their end)."""

        async def settled(proc: BackgroundProcess) -> None:
            if proc.pumps is not None:
                await asyncio.shield(proc.pumps)
            if proc.helper is not None:
                await proc.helper.wait()

        started = self.monotonic()
        for proc in procs:
            proc.ended = proc.ended if proc.ended is not None else started
        waits = {asyncio.ensure_future(settled(proc)) for proc in procs}
        if self._hastened.is_set():
            bound = min(bound, PROCESS_DRAIN_SIGTERM_SECONDS)
        timer = asyncio.ensure_future(self.sleep(bound))
        hastened = asyncio.ensure_future(self._hastened.wait())
        pending = set(waits)
        try:
            while pending:
                done, _ = await asyncio.wait(
                    pending | {timer, hastened}, return_when=asyncio.FIRST_COMPLETED
                )
                pending -= done
                if timer in done:
                    break
                if hastened in done and not hastened.cancelled():
                    left = bound - (self.monotonic() - started)
                    timer.cancel()
                    timer = asyncio.ensure_future(
                        self.sleep(max(0.0, min(left, PROCESS_DRAIN_SIGTERM_SECONDS)))
                    )
                    hastened = asyncio.ensure_future(asyncio.Event().wait())
        finally:
            for task in (*waits, timer, hastened):
                task.cancel()
            await asyncio.gather(*waits, timer, hastened, return_exceptions=True)
        drained = {}
        for proc in procs:
            pumps = proc.pumps
            drained[proc.process_id] = (
                pumps is None
                or pumps.done()
                and not pumps.cancelled()
                and pumps.exception() is None
            )
            if pumps is not None and not pumps.done():
                pumps.cancel()
            helper = proc.helper
            if helper is not None and helper.returncode is None:
                try:
                    helper.kill()
                    proc.helper_killed = True
                except (ProcessLookupError, OSError):
                    pass
        pumping = [proc.pumps for proc in procs if proc.pumps is not None]
        await asyncio.gather(*pumping, return_exceptions=True)
        # exit_data reads the helper's status only once it is reaped.
        await _reap(
            [proc.helper for proc in procs if proc.helper is not None],
            PROCESS_REAP_SECONDS,
        )
        for proc in procs:
            self._close_log(proc)
            self._forget(proc.root)
        return drained

    def exit_data(self, proc: BackgroundProcess, drained: bool) -> dict:
        """The ``process_exit`` data; the streams are finished here. A
        process whose helper sandboxd had to kill at the end of a drain (after the process
        ended by itself) has no reported status unless the helper had already ended with its
        own: ``exit_code`` and ``signal`` are then both null (unknown), never sandboxd's own
        SIGKILL of the helper."""
        returncode = proc.helper.returncode if proc.helper is not None else None
        if proc.killed:
            status, exit_code, sig = "killed", None, 9
        elif proc.helper_killed and returncode in (None, -signal.SIGKILL):
            status, exit_code, sig = "exited", None, None
        elif returncode is not None and returncode < 0:
            # The helper was killed by a signal: record the signal, never a negative code.
            status, exit_code, sig = "exited", None, -returncode
        else:
            status, exit_code, sig = "exited", returncode, None
        ended = proc.ended if proc.ended is not None else self.monotonic()
        return {
            "drained": drained,
            "duration_ms": max(0, int((ended - proc.started) * 1000)),
            "exit_code": exit_code,
            "process_id": proc.process_id,
            "signal": sig,
            "status": status,
            "stderr": proc.stderr.finish(),
            "stdout": proc.stdout.finish(),
        }

    # files ------------------------------------------------------------------------------------

    async def _gated(self, run):
        """A file operation, ``run(lease)``: on the variant inside its copier's gate with the
        held root's lease (``variant.RootCopier``), else with none. A gate that answers no lease
        let the grade handoff run first: the operations then act on their target as the handoff
        left it (the grader, through ``podman cp``), or refuse when it did not retarget them.
        """
        copier = self.copier
        if copier is None:
            return await run(None)
        async with copier.gate() as lease:
            if lease is None and self.copier is not None:
                raise OperationFailed(
                    "transcript_unavailable",
                    "the grade handoff did not complete: the workload's files are released",
                )
            return await run(lease)

    async def _run_copier(
        self,
        lease,
        op: str,
        path: str,
        *,
        feed: Sequence[Any] = (),
        input_fd: int | None = None,
        timeout: float,
    ) -> Result:
        """The variant copier's put (``rootcopy`` ``op`` on ``path``) in the sandbox's ``helpers``
        leaf with the copier's capabilities only, fed ``feed`` on its stdin or reading
        ``input_fd``; killed past ``timeout`` (TimeoutError), as ``podman.run`` kills a copy, and
        reaped before a cancel goes on (``_uncancelled``)."""
        fds = tuple(lease.pass_fds) + (() if input_fd is None else (input_fd,))
        process = await self.podman.spawn_helper(
            lease.argv(op, path, input_fd=input_fd),
            pass_fds=fds,
            bounding_drop=copier_bounding_drop(),
            oom_score_adj=HELPER_OOM_SCORE_ADJ,
            no_new_privs=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(feed_stdin(process, feed), timeout)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await _uncancelled(process.wait())
            raise
        return Result(process.returncode, stdout, stderr)

    async def file_put(self, path: str, mode: int, body: bytes) -> dict:
        return await self._gated(lambda lease: self._file_put(path, mode, body, lease))

    async def _file_put(self, path: str, mode: int, body: bytes, lease) -> dict:
        path = normalise_path(path)
        directory, name = posixpath.split(path)
        if not name:
            raise InvalidRequest("path names a file")
        copier = "podman cp"
        # The copy writes the workload's data, held to the slot's quota
        if lease is not None:
            # The variant's copier: an O_TMPFILE inode linked and renamed into place.
            copier = "the copier"
            result = await self._run_copier(
                lease,
                "put-file",
                path,
                feed=file_put_stream(name, mode, body),
                timeout=300,
            )
            reason = copier_refusal(result)
            if reason is not None:
                raise CopierRefused(reason)
        elif self.exec_tar:
            # Under a temporary name, renamed onto the path once whole
            # (``EXEC_TAR_PUT_SCRIPT``); the body is streamed, never copied.
            temporary = PUT_TEMPORARY_PREFIX + uuid.uuid4().hex
            stream = file_put_stream(temporary, mode, body)
            result = await self._run_internal(
                "exec",
                "--interactive",
                EXEC_TAR_USER,
                self.container,
                passthrough=[
                    *EXEC_TAR_HELPER_ARGV,
                    "sh",
                    "-c",
                    EXEC_TAR_PUT_SCRIPT,
                    directory or "/",
                    temporary,
                    name,
                ],
                feed=stream,
                timeout=300,
                bounding_drop=PUT_BOUNDING_DROP,
            )
        else:
            # The body is streamed, never copied (``file_put_stream``).
            stream = file_put_stream(name, mode, body)
            result = await self.podman.run(
                "cp",
                "-",
                f"{self.container}:{directory or '/'}",
                feed=stream,
                timeout=300,
                bounding_drop=PUT_BOUNDING_DROP,
            )
            if result.rc != 0:
                # podman's copier leaves the file it was writing (host uid 0, 0600);
                # it is removed inside the container's own view (``container_fs``).
                self._remove_put_leftover(directory or "/", name)
        if result.rc != 0:
            raise _copy_failed("file_put", result, self.room, copier)
        return {
            "status": "completed",
            "path": path,
            "mode": mode & 0o7777,
            "size": len(body),
            "sha256": body_sha256(body),
        }

    def _remove_put_leftover(self, directory: str, name: str) -> str:
        """A runc slot's failed ``PUT /files`` copy: its partial file, if podman's copier left
        one, removed (``container_fs.remove_copier_leftover``); a removal is logged as a warning,
        any other result at info (podman's own failure line is the copy's warning)."""
        # ``/chutes-sandboxes/<key>``, the slot's cgroup as /proc/<pid>/cgroup names it
        cgroup = "/" + "/".join(self.proctree.parent_cgroup.parts[-2:])
        try:
            result = self.remove_leftover(
                self.proctree.main_pid, cgroup, directory, name
            )
        except Exception:  # noqa: BLE001 - the put's answer stands; logged
            logger.exception("file_put: the failed copy's file was not checked")
            return "error"
        log = logger.warning if result == "removed" else logger.info
        log("file_put: the failed copy's file in %s: %s", directory, result)
        return result

    def _copier(self, path: str, mode: str = "tree", lease=None):
        """The tar reader of ``path``: ``podman cp <ctr>:<path> -``, or for a gVisor slot the
        bound busybox's ``EXEC_TAR_GET_SCRIPT`` in ``mode`` (``one`` or ``tree``), with no
        environment; with a ``lease`` (the variant) ``rootcopy`` in ``mode`` on the held root, in
        the sandbox's ``helpers`` leaf without ``CAP_SYS_RESOURCE``."""
        if lease is not None:
            return self.podman.popen_helper(
                lease.argv(mode, path),
                pass_fds=lease.pass_fds,
                bounding_drop=copier_bounding_drop(),
                oom_score_adj=HELPER_OOM_SCORE_ADJ,
                no_new_privs=True,
            )
        if self.exec_tar:
            return self.podman.popen(
                "exec",
                EXEC_TAR_USER,
                self.container,
                passthrough=[
                    *EXEC_TAR_HELPER_ARGV,
                    "sh",
                    "-c",
                    EXEC_TAR_GET_SCRIPT,
                    mode,
                    path,
                ],
            )
        return self.podman.popen("cp", f"{self.container}:{path}", "-")

    async def _with_copier(self, path: str, mode: str, sync, *args, lease=None):
        """Run ``sync(path, *args, process=...)`` in a worker thread on a copier started here
        (``_start_internal``: a gVisor slot's under the lock, its root registered until it ends;
        ``lease``: the variant's, ``_copier``).
        """
        path = normalise_path(path)
        process, root = await self._start_internal(
            lambda: self._copier(path, mode, lease)
        )
        try:
            if lease is None:
                return await asyncio.to_thread(sync, path, *args, process=process)
            return await self._bounded_read(sync, path, args, process)
        finally:
            if lease is not None:
                # killed at once, then reaped before the lease goes, whatever cancels meanwhile
                if not _process_ended(process):
                    _kill_now(process)
                    await _uncancelled(asyncio.to_thread(self._stop, process))
            elif not _process_ended(process):
                await asyncio.to_thread(self._stop, process)
            self._end_internal(root)

    async def _bounded_read(self, sync, path: str, args, process):
        """A variant copier's read within ``copier_read_seconds``: past it the copier is killed
        (its reader then ends) and the read is ``payload_too_large``, naming the bound.
        """
        work = asyncio.ensure_future(
            asyncio.to_thread(sync, path, *args, process=process)
        )
        work.add_done_callback(_retrieved)
        done, _pending = await asyncio.wait({work}, timeout=self.copier_read_seconds)
        if work in done:
            return work.result()
        _kill_now(process)  # at the bound itself, not when an executor thread is free
        await _uncancelled(asyncio.to_thread(self._stop, process))
        await _uncancelled(asyncio.wait({work}, timeout=WAIT_AFTER_KILL_SECONDS))
        bound = self.copier_read_seconds
        raise LimitExceeded(f"the read passed its {bound:g} s bound")

    async def stat(self, path: str) -> dict:
        return await self._gated(
            lambda lease: self._with_copier(path, "one", self.stat_sync, lease=lease)
        )

    async def file_get(self, path: str) -> dict:
        return await self._gated(
            lambda lease: self._with_copier(
                path, "one", self.file_get_sync, lease=lease
            )
        )

    async def tar_get(self, path: str, exclude: list[str]) -> dict:
        return await self._gated(
            lambda lease: self._with_copier(
                path, "tree", self.tar_get_sync, exclude, lease=lease
            )
        )

    @staticmethod
    def _stop(process) -> None:
        try:
            process.kill()
        except (ProcessLookupError, OSError):
            pass
        try:
            process.wait(timeout=WAIT_AFTER_KILL_SECONDS)
        except Exception:  # noqa: BLE001 - best effort
            pass

    def _first_member(self, path: str, process=None):
        """Read only the first tar header of ``podman cp <path> -`` (a gVisor slot's ``one``
        read), through ``_GuardedTarReader``; ``process``: a copier already started."""
        if process is None:
            process = self._copier(path, "one")
        try:
            # bufsize = one block: the stream reads header blocks only, never a record ahead.
            tar = tarfile.open(
                fileobj=_GuardedTarReader(process.stdout),
                mode="r|",
                bufsize=tarfile.BLOCKSIZE,
            )
            member = tar.next()
        except tarfile.TarError:
            tar, member = None, None
        except OperationFailed:
            self._stop(process)
            raise
        return process, tar, member

    def _missing(self, process, path: str) -> bool:
        """No tar came back: true only when the copier exited and podman's last stderr line is
        exactly its missing-path error for ``path`` in this container. An OOM-killed or
        otherwise failed copier, a host-side ENOENT, or a wildcard path (podman reports those
        missing without a lookup) is not evidence of absence. A gVisor slot's
        reader is missing only for exit 2 with ``CHUTES-MISSING`` as its last stderr line (its
        script quotes the path: no wildcard is expanded), and so is the variant's copier, whose
        refusal raises ``CopierRefused`` (``_marker_outcome``)."""
        if self.marker_protocol:
            return self._marker_outcome(process)[0] == "missing"
        if "*" in path:
            return False
        try:
            returncode = process.wait(timeout=WAIT_AFTER_KILL_SECONDS)
        except Exception:  # noqa: BLE001 - still running or unwaitable: unknown
            return False
        if returncode in (0, None) or returncode < 0:
            return False
        try:
            stderr = process.stderr.read() if process.stderr is not None else b""
        except (OSError, ValueError):
            return False
        lines = [
            line.strip()
            for line in stderr.decode("utf-8", "replace").splitlines()
            if line.strip()
        ]
        return bool(lines) and lines[-1] == missing_path_message(path, self.container)

    @staticmethod
    def _copier_ended(process) -> None:
        """The variant copier's tree read is whole only when the copier exited 0: one that
        stopped at its budget (exit 5, ``CHUTES-LIMIT entries``) is ``payload_too_large`` naming
        the bound; any other end, ``transcript_unavailable`` (its archive may stop at a member's
        end and still read as complete)."""
        try:
            returncode = process.wait(timeout=WAIT_AFTER_KILL_SECONDS)
        except Exception:  # noqa: BLE001 - still running or unwaitable: not whole
            returncode = None
        if returncode == 0:
            return
        lines = _stderr_lines(process) or []
        if (
            returncode == rootcopy.LIMIT_RC
            and lines
            and lines[-1] == f"{rootcopy.LIMIT} entries"
        ):
            raise LimitExceeded(f"the tree holds more than {TAR_MAX_MEMBERS} entries")
        raise OperationFailed(
            "transcript_unavailable", "the copier ended without the whole tree"
        )

    def _marker_outcome(self, process) -> tuple[str, Any]:
        """``exec_tar_outcome`` of a marker-protocol reader; the variant copier's refusal raises
        ``CopierRefused`` (its process stopped)."""
        found, value = exec_tar_outcome(process, refusals=self.copier is not None)
        if found == "refused":
            self._stop(process)
            raise CopierRefused(value)
        return found, value

    def stat_sync(self, path: str, process=None) -> dict:
        path = normalise_path(path)
        process, _tar, member = self._first_member(path, process)
        if member is None and self.marker_protocol:
            found, mode = self._marker_outcome(process)
            self._stop(process)
            if found == "directory":
                return {
                    "status": "completed",
                    "path": path,
                    "exists": True,
                    "is_file": False,
                    "is_dir": True,
                    "size": 0,
                    "mode": mode,
                }
            if found != "missing":
                raise OperationFailed(
                    "transcript_unavailable", "the copier failed without a tar"
                )
            return {
                "status": "completed",
                "path": path,
                "exists": False,
                "is_file": False,
                "is_dir": False,
                "size": None,
                "mode": None,
            }
        if member is None:
            missing = self._missing(process, path)
            self._stop(process)
            if not missing:
                raise OperationFailed(
                    "transcript_unavailable", "the copier failed without a tar"
                )
            return {
                "status": "completed",
                "path": path,
                "exists": False,
                "is_file": False,
                "is_dir": False,
                "size": None,
                "mode": None,
            }
        self._stop(process)
        return {
            "status": "completed",
            "path": path,
            "exists": True,
            "is_file": member.isreg(),
            "is_dir": member.isdir(),
            "size": member.size if member.isreg() else 0,
            "mode": member.mode & 0o7777,
        }

    def file_get_sync(self, path: str, process=None) -> dict:
        """The file's bytes go into the store as they arrive (``OutputFile``);
        the body is served from there by its sha256."""
        path = normalise_path(path)
        process, tar, member = self._first_member(path, process)
        output = None
        try:
            if member is None and self.marker_protocol:
                # A gVisor slot's directory is reported, not archived: not a file.
                if self._marker_outcome(process)[0] not in ("missing", "directory"):
                    raise OperationFailed(
                        "transcript_unavailable", "the copier failed without a tar"
                    )
                raise OperationFailed("file_not_found")
            if member is None and not self._missing(process, path):
                raise OperationFailed(
                    "transcript_unavailable", "the copier failed without a tar"
                )
            if member is None or not member.isreg():
                raise OperationFailed("file_not_found")
            if member.size > READ_CAP_BYTES:
                raise OperationFailed("payload_too_large")
            if self.store.outputs_full(member.size):
                raise OperationFailed("transcript_unavailable")
            handle = tar.extractfile(member)
            output = self.store.output(member.size)
            remaining = member.size
            while remaining and handle is not None:
                chunk = handle.read(min(remaining, READ_COPY_BYTES))
                if not chunk:
                    break
                output.write(chunk)
                remaining -= len(chunk)
            if remaining:
                raise OperationFailed("file_not_found", "short read")
            digest = output.finish()
        except StoreFull as exc:
            raise OperationFailed("transcript_unavailable") from exc
        finally:
            if output is not None:
                output.discard()
            self._stop(process)
        return {
            "status": "completed",
            "path": path,
            "size": member.size,
            "sha256": digest,
        }

    def tar_get_sync(self, path: str, exclude: list[str], process=None) -> dict:
        """The gzip archive goes into the store as it is written (``OutputFile``); the body is
        served from there by its sha256."""
        path = normalise_path(path)
        if process is None:
            process = self._copier(path)
        output = _BoundedOutput(self.store.output(READ_CAP_BYTES))
        entries: list[tuple[str, bytes]] = []
        emitted: set[str] = set()
        symlinks: set[str] = set()
        kept = 0

        shared = self.tar_kept_shared
        bound = TAR_KEPT_MAX_BYTES if shared else TAR_NAMES_MAX_BYTES

        def keep(*names: str) -> None:
            nonlocal kept
            size = sum(len(name.encode("utf-8", "surrogateescape")) for name in names)
            if shared:
                size = TAR_KEPT_MEMBER_BYTES + TAR_KEPT_FACTOR * size
            kept += size
            if kept > bound:
                raise LimitExceeded(
                    f"the archive's member names pass {bound} bytes"
                    + (" as a shared slot counts them" if shared else "")
                )

        try:
            try:
                source = tarfile.open(
                    fileobj=_GuardedTarReader(process.stdout), mode="r|"
                )
            except tarfile.TarError as exc:
                if not self._missing(process, path):
                    raise OperationFailed(
                        "transcript_unavailable", "the copier failed without a tar"
                    ) from exc
                raise OperationFailed("file_not_found") from exc
            gz = gzip.GzipFile(fileobj=output, mode="wb", mtime=0, filename="")
            with tarfile.open(
                fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT
            ) as target:
                # A gVisor slot's (and the variant copier's) archive of / itself is rooted at "."
                # already.
                reroot = (
                    _reroot_dot if self.marker_protocol and path == "/" else _reroot
                )
                # podman cp lists host-side owners: listed as the container sees them
                owners = None if self.marker_protocol else self.id_maps
                while True:
                    member = source.next()
                    if member is None:
                        break
                    # tarfile keeps every member it reads (and writes): none is kept here.
                    source.members.clear()
                    problem = _archive_name_problem(member.name) or (
                        _archive_name_problem(member.linkname)
                        if member.islnk()
                        else None
                    )
                    if problem is not None:
                        raise OperationFailed("transcript_unavailable", problem)
                    relative = reroot(member.name)
                    parts = relative.split("/") if relative else []
                    if any(
                        "/".join(parts[:depth]) in symlinks
                        for depth in range(1, len(parts))
                    ):
                        # A member placed through a symlink: never in an archive tar -c wrote.
                        raise OperationFailed(
                            "transcript_unavailable",
                            f"the archive places {member.name!r} under a symlink",
                        )
                    if member.issym():
                        keep(relative)
                        symlinks.add(relative)
                    if any(_excluded(relative, pattern) for pattern in exclude):
                        continue
                    name = "./" + relative if relative else "."
                    linkname = member.linkname
                    if member.islnk():
                        # A hard link names another archive member: re-root it the same way;
                        # one whose target was excluded is excluded with it.
                        link_target = reroot(member.linkname)
                        linkname = "./" + link_target if link_target else "."
                        if linkname not in emitted:
                            continue
                    info = tarfile.TarInfo(name)
                    for attribute in (
                        "mode",
                        "size",
                        "mtime",
                        "type",
                        "linkname",
                        "uid",
                        "gid",
                        "uname",
                        "gname",
                    ):
                        setattr(info, attribute, getattr(member, attribute))
                    if owners is not None:
                        info.uid = owners.uid(member.uid)
                        info.gid = owners.gid(member.gid)
                        info.uname = info.gname = ""
                    info.linkname = linkname
                    keep(name, linkname)
                    emitted.add(name)
                    digest = None
                    if member.isreg():
                        reader = _HashingReader(source.extractfile(member))
                        target.addfile(info, reader)
                        digest = reader.hexdigest()
                    else:
                        info.size = 0
                        target.addfile(info)
                    target.members.clear()
                    entries.append(
                        (name, ss.canonical(manifest_entry(info, name, digest)))
                    )
            if self.copier is not None:
                self._copier_ended(process)
            gz.close()
            digest = output.output.finish()
        except _OutputFull as exc:
            raise OperationFailed(exc.code) from exc
        finally:
            output.output.discard()
            self._stop(process)
        return {
            "status": "completed",
            "path": path,
            "exclude": list(exclude),
            "archive": {"sha256": digest, "bytes": output.output.size},
            "member_manifest_sha256": kept_manifest_sha256(entries),
            "members": len(entries),
        }

    async def _run_internal(self, *arguments: str, **options):
        """``podman.run`` of one of sandboxd's own execs in a gVisor slot: started by
        ``_start_internal`` (under the lock, its root registered until it has ended)."""
        roots: list[int | None] = []

        async def wrap_start(start):
            process, root = await self._start_internal(start)
            roots.append(root)
            return process

        try:
            return await self.podman.run(*arguments, wrap_start=wrap_start, **options)
        finally:
            for root in roots:
                self._end_internal(root)

    async def check_upload(self, body: bytes) -> CheckedUpload:
        """``PUT /tar``'s expansion and member check, before any record, in a helper process in
        the sandbox's ``helpers`` cgroup: the helper writes the plain tar into a memfd
        sandboxd never reads. Raises ``UploadTooLarge``/``InvalidRequest`` for the helper's
        refusals and ``UploadUnchecked`` when it ends without its answer."""
        memfd = memfd_create("chutes-sandbox-upload")
        try:
            try:
                process = await self.podman.spawn_helper(
                    upload.helper_command(
                        _module_roots(),
                        memfd,
                        UPLOAD_EXPANDED_MAX_BYTES,
                        UPLOAD_MAX_MEMBERS,
                    ),
                    pass_fds=(memfd,),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                # no process (the sandbox's pids.max, its cgroup leaf gone): refused unrecorded
                raise UploadUnchecked(
                    f"the upload helper did not start: {exc}"
                ) from None
            try:
                stdout, _stderr = await asyncio.wait_for(
                    feed_stdin(process, (body,)), UPLOAD_CHECK_SECONDS
                )
            except (asyncio.TimeoutError, asyncio.CancelledError) as exc:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
                if isinstance(exc, asyncio.TimeoutError):
                    raise UploadUnchecked("the upload helper timed out") from None
                raise
            answer = _helper_answer(process.returncode, stdout)
            message = str(answer.get("message", ""))[:300]
            if answer.get("result") == "payload_too_large":
                raise UploadTooLarge(message or "payload_too_large")
            if answer.get("result") == "invalid_request":
                raise InvalidRequest(message or "invalid_request")
            members = answer.get("members")
            digest = answer.get("member_manifest_sha256")
            end = answer.get("end")
            expanded = answer.get("expanded")
            if (
                answer.get("result") != "ok"
                or not isinstance(members, int)
                or not ss.is_hex64(digest)
                or not isinstance(end, int)
                or not 0 <= end <= os.fstat(memfd).st_size
                or type(expanded) is not int
                or expanded < 0
            ):
                raise UploadUnchecked("the upload helper gave no answer")
            os.lseek(memfd, 0, os.SEEK_SET)
            return CheckedUpload(memfd, members, digest, end, expanded)
        except BaseException:
            os.close(memfd)
            raise

    async def tar_put(self, path: str, body: bytes, checked: CheckedUpload) -> dict:
        """``podman cp -`` with the checked upload's memfd as its stdin (no copy in sandboxd),
        truncated first at the archive's end the helper found: a client's padding after the
        end blocks never reaches podman (defence in depth). The variant's copier reads the same
        memfd as its input descriptor. An empty directory's archive runs no copier
        (``_directory_mode``)."""
        return await self._gated(
            lambda lease: self._tar_put(path, body, checked, lease)
        )

    async def _tar_put(
        self, path: str, body: bytes, checked: CheckedUpload, lease
    ) -> dict:
        path = normalise_path(path)
        os.ftruncate(checked.fd, checked.end)
        mode = None if lease is not None else dot_only_mode(checked)
        if mode is not None:
            # An empty directory's archive: nothing to copy, the directory takes its mode
            await self._directory_mode(path, mode)
        else:
            await self._tar_copy(path, checked, lease)
        return {
            "status": "completed",
            "path": path,
            "archive": {"sha256": body_sha256(body), "bytes": len(body)},
            "member_manifest_sha256": checked.member_manifest_sha256,
            "members": checked.members,
        }

    async def _tar_copy(self, path: str, checked: CheckedUpload, lease) -> None:
        """The checked upload copied into the directory ``path``: by the variant's copier
        (``lease``), a gVisor slot's extract, or ``podman cp -``."""
        copier = "podman cp"
        # The copy writes the workload's data, held to the slot's quota
        if lease is not None:
            copier = "the copier"
            result = await self._run_copier(
                lease, "put-tar", path, input_fd=checked.fd, timeout=600
            )
            reason = copier_refusal(result)
            if reason is not None:
                raise CopierRefused(reason)
        elif self.exec_tar:
            arguments, passthrough = self._exec_tar_extract(path)
            result = await self._run_internal(
                *arguments,
                passthrough=passthrough,
                stdin_fd=checked.fd,
                timeout=600,
                bounding_drop=PUT_BOUNDING_DROP,
            )
        else:
            result = await self.podman.run(
                "cp",
                "-",
                f"{self.container}:{path}",
                stdin_fd=checked.fd,
                timeout=600,
                bounding_drop=PUT_BOUNDING_DROP,
            )
        if result.rc != 0:
            raise _copy_failed("tar_put", result, self.room, copier)

    async def _directory_mode(self, path: str, mode: int) -> None:
        """An empty directory's archive put (``dot_only_mode``): the existing directory ``path``
        takes ``mode`` in the container's own view, with no copier. A runc slot's from the host
        side (``container_fs.apply_directory_mode``: resolved from the container's main process's
        root while a pidfd holds that process, set through the directory's own descriptor); a
        gVisor slot's by the bound busybox inside the sandbox (``EXEC_TAR_MODE_SCRIPT``). A
        missing destination, or one that is not a directory, is ``file_not_found``."""
        if self.exec_tar:
            result = await self._run_internal(
                "exec",
                EXEC_TAR_USER,
                self.container,
                passthrough=[
                    *EXEC_TAR_HELPER_ARGV,
                    "sh",
                    "-c",
                    EXEC_TAR_MODE_SCRIPT,
                    path,
                    format(mode, "o"),
                ],
                timeout=60,
                bounding_drop=PUT_BOUNDING_DROP,
            )
            if result.rc != 0:
                # A mode change writes no data, so its failure is never the disk's: the stderr
                # (which quotes the caller's path) is only logged, never matched.
                detail = result.stderr[-COPY_STDERR_LOG_BYTES:].decode(
                    "utf-8", "replace"
                )
                logger.warning(
                    "tar_put: busybox chmod exited %s: %r", result.rc, detail.strip()
                )
                raise OperationFailed(
                    "file_not_found", "the destination directory's mode was not set"
                )
            return
        # ``/chutes-sandboxes/<key>``, the slot's cgroup as /proc/<pid>/cgroup names it
        cgroup = "/" + "/".join(self.proctree.parent_cgroup.parts[-2:])
        outcome = self.apply_mode(await self._main_pid(), cgroup, path, mode)
        if outcome != "applied":
            logger.warning("tar_put: the destination directory's mode: %s", outcome)
            # absent, unreachable, or refused (a read-only mount): file_not_found, as podman cp's
            # failure was; the log names which
            raise OperationFailed(
                "file_not_found",
                f"the destination directory's mode was not set: {outcome}",
            )

    async def _main_pid(self) -> int | None:
        """The container's main process: the one read beside begin (``ProcTree.main_pid``), or
        where none was read (the grader after the variant's grade handoff) its inspect's.
        """
        await self.proctree.main_pid_ready()
        if self.proctree.main_pid is not None:
            return self.proctree.main_pid
        result = await self.podman.run(
            "container",
            "inspect",
            "--format",
            "{{.State.Pid}}",
            self.container,
            timeout=30,
        )
        text = result.stdout.decode("ascii", "replace").strip()
        if result.rc != 0 or not text.isdigit() or int(text) <= 0:
            return None
        return int(text)


async def _reap(processes, seconds: float) -> None:
    """Await each unreaped process (``returncode`` None) for at most ``seconds`` in all."""
    waits = [
        asyncio.ensure_future(item.wait())
        for item in processes
        if item.returncode is None
    ]
    if not waits:
        return
    try:
        await asyncio.wait(waits, timeout=seconds)
    finally:
        for wait in waits:
            wait.cancel()
        await asyncio.gather(*waits, return_exceptions=True)


def _retrieved(future: asyncio.Future) -> None:
    """Retrieve a finished future's exception (a cancelled ``gather`` holds a CancelledError
    as its exception), so asyncio never logs it as unretrieved."""
    if not future.cancelled():
        future.exception()


def kept_manifest_sha256(entries: Sequence[tuple[str, bytes]]) -> str:
    """``upload.manifest_sha256`` of a manifest whose entries ``entries`` holds as ``(path, its
    canonical JSON)``: the entries sorted by path (a stable sort, as there) and hashed as the
    canonical list, one line at a time, so no list of the whole manifest is built."""
    digest = hashlib.sha256(b"[")
    for index, (_path, line) in enumerate(sorted(entries, key=lambda entry: entry[0])):
        if index:
            digest.update(b",")
        digest.update(line)
    digest.update(b"]")
    return digest.hexdigest()


def _reroot(member_name: str) -> str:
    """podman's tar names start with the copied path's base name; the archive is rooted at
    ``.`` instead (member names and hard-link targets alike)."""
    parts = [part for part in member_name.split("/") if part not in ("", ".")]
    return "/".join(parts[1:])


def _reroot_dot(member_name: str) -> str:
    """A gVisor slot's archive of ``/`` (``tar -c -f - .`` in ``/``): its names are rooted at
    ``.`` already, so only ``.`` parts are dropped."""
    return "/".join(part for part in member_name.split("/") if part not in ("", "."))


def _excluded(relative: str, pattern: str) -> bool:
    pattern = pattern.strip("/")
    if not pattern:
        return False
    if relative == pattern or relative.startswith(pattern + "/"):
        return True
    return any(fnmatch.fnmatchcase(part, pattern) for part in relative.split("/")) or (
        fnmatch.fnmatchcase(relative, pattern)
    )


class _OutputFull(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _BoundedOutput:
    """The gzip output, written into the store (``OutputFile``): stops at 64 MiB
    (payload_too_large) or the store line (transcript_unavailable)."""

    def __init__(self, output: OutputFile):
        self.output = output

    def write(self, data) -> int:
        try:
            return self.output.write(data)
        except OutputCapped as exc:
            raise _OutputFull("payload_too_large") from exc
        except StoreFull as exc:
            raise _OutputFull("transcript_unavailable") from exc

    def flush(self) -> None:
        pass


class _HashingReader:
    def __init__(self, handle):
        self.handle = handle
        self.hash = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        data = self.handle.read(size) if self.handle is not None else b""
        self.hash.update(data)
        return data

    def hexdigest(self) -> str:
        return self.hash.hexdigest()

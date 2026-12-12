"""The peer checks of the prepared-slot local sockets, by the peer's systemd unit.

A local socket of the shared member is checked the way the egress link checks its peer
(``egress_link.peer_is_the_egress_service``): the peer's ``SO_PEERCRED`` uid, and the unit its pid
runs in, read from ``/proc/<pid>/cgroup`` (the last component of its cgroup path). The sockets:

* a prepared slot's handoff socket (``/run/chutes-sandbox/slots/<i>/handoff.sock``,
  ``chutes_sandboxd.handoff``): only **the agent**, uid 0 in ``chutes-agent.service``
  (``agent_peer``);
* the agent's relayed start socket (``/run/chutes-sandbox/agent/start.sock``,
  ``chutes_sandbox.slot_relay``): only **memberd**, uid 0 in ``chutes-sandbox-member.service``
  (``member_peer``).

memberd's own local socket (``ledger.sock``) has its own peer check
(``chutes_sandbox_member.local.peer_role``): the agent may ask ``head`` and ``append``, and a
slot's sandboxd, cold ``chutes-sandboxd@<sandbox id>.service`` or warm
``chutes-sandboxd-warm@<slot token>.service``, ``head`` only. That check already admits the warm
template, so a warm slot's ``cotenancy`` head read is not refused;
this module adds nothing to it.
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Callable

from .objects import AGENT_UNIT, MEMBER_UNIT

PROC_ROOT = Path("/proc")
ROOT_UID = 0


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    """``(pid, uid, gid)`` of a connected AF_UNIX peer (``SO_PEERCRED``)."""
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def peer_unit(pid: int, proc_root: Path = PROC_ROOT) -> str | None:
    """The unit ``pid`` runs in: the last component of its cgroup v2 path (``0::/...``); None
    when the process is gone, has no unified-hierarchy line or runs in the root cgroup.
    """
    try:
        text = (proc_root / str(pid) / "cgroup").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        hierarchy, _, path = line.partition("::")
        if hierarchy == "0":
            leaf = path.strip().rstrip("/").split("/")[-1]
            return leaf or None
    return None


def _runs_as(
    pid: int,
    uid: int,
    admit: Callable[[str], bool],
    *,
    proc_root: Path,
    root_uid: int,
) -> bool:
    if uid != root_uid:
        return False
    unit = peer_unit(pid, proc_root)
    return unit is not None and admit(unit)


def agent_peer(
    pid: int, uid: int, *, proc_root: Path = PROC_ROOT, root_uid: int = ROOT_UID
) -> bool:
    """The peer is the agent: uid 0 in ``chutes-agent.service``."""
    return _runs_as(
        pid,
        uid,
        lambda unit: unit == AGENT_UNIT,
        proc_root=proc_root,
        root_uid=root_uid,
    )


def member_peer(
    pid: int, uid: int, *, proc_root: Path = PROC_ROOT, root_uid: int = ROOT_UID
) -> bool:
    """The peer is memberd: uid 0 in ``chutes-sandbox-member.service``."""
    return _runs_as(
        pid,
        uid,
        lambda unit: unit == MEMBER_UNIT,
        proc_root=proc_root,
        root_uid=root_uid,
    )

"""The object key of a sandbox's per-sandbox objects, and the unit names that follow from it.

A cold start names every per-sandbox object by the sandbox id: the podman store, the cgroup
``/sys/fs/cgroup/chutes-sandboxes/<key>``, the network namespace ``sbx-<key>``, the units
``chutes-sandboxd@<key>`` and ``chutes-sandbox-egress@<key>``, and the egress link socket
``/run/chutes-sandbox/<key>/egress/egress.sock``. A prepared (warm) slot makes these objects before
its sandbox id is known, so they are named by an **object key**:

* the sandbox id (a lowercase uuid4) for every sandbox started cold, isolated or shared;
* the **slot token** ``slot-<i>-<g>`` for a prepared slot, where ``i`` is the slot index and ``g``
  counts that index's reuses in this boot.

The two forms cannot be confused (a uuid4 never starts with ``slot-``), and each picks its
sandboxd unit: ``chutes-sandboxd@<sandbox id>.service`` (credentials by ``LoadCredential=``) or
``chutes-sandboxd-warm@<slot token>.service`` (credentials over the slot's handoff socket,
``/run/chutes-sandbox/slots/<i>/handoff.sock``). The session, the container name
``sbx-<sandbox id>`` and the serving leaf always carry the sandbox id; the API addresses a slot by
its port, never by its object key.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from chutes_sandbox_common import sandbox_session as ss

RUN_ROOT = Path("/run/chutes-sandbox")
# A slot index is below every shape's slots_max (at most 120); a generation counts an index's
# reuses in one boot. Neither has a leading zero, so a slot's token is unique and canonical.
_SLOT_TOKEN = re.compile(r"slot-(0|[1-9][0-9]{0,3})-(0|[1-9][0-9]{0,8})")
SANDBOXD_UNIT = "chutes-sandboxd@{}.service"
WARM_SANDBOXD_UNIT = "chutes-sandboxd-warm@{}.service"
EGRESS_SERVICE = "chutes-sandbox-egress@{}.service"
EGRESS_SOCKET = "chutes-sandbox-egress@{}.socket"
# The units whose processes the prepared-slot peer checks name (chutes_sandboxd.peers);
# memberd's ledger-socket check is chutes_sandbox_member.local.peer_role.
AGENT_UNIT = "chutes-agent.service"
MEMBER_UNIT = "chutes-sandbox-member.service"
SLOTS_DIRECTORY = "slots"
HANDOFF_SOCKET_NAME = "handoff.sock"


def slot_token(index: int, generation: int) -> str:
    """A prepared slot's object key, ``slot-<index>-<generation>``."""
    for name, value in (("index", index), ("generation", generation)):
        if type(value) is not int or value < 0:
            raise ValueError(f"a slot {name} is a non-negative integer, not {value!r}")
    token = f"slot-{index}-{generation}"
    if not _SLOT_TOKEN.fullmatch(token):
        raise ValueError(f"slot {index} generation {generation} is out of range")
    return token


def parse_slot_token(value: Any) -> tuple[int, int] | None:
    """``(index, generation)`` of a slot token; None for anything else."""
    match = _SLOT_TOKEN.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def is_slot_token(value: Any) -> bool:
    return parse_slot_token(value) is not None


def is_object_key(value: Any) -> bool:
    """A sandbox id (lowercase uuid4) or a slot token."""
    return ss.is_uuid4(value) or is_slot_token(value)


def require_object_key(value: Any) -> str:
    """``value`` when it is an object key; ValueError otherwise (it names paths and units)."""
    if not is_object_key(value):
        raise ValueError(
            f"{value!r} is neither a sandbox id nor a slot token (slot-<i>-<g>)"
        )
    return value


def sandboxd_unit(key: str) -> str:
    """The sandboxd unit of an object key: the warm template for a slot token, the cold one
    for a sandbox id."""
    require_object_key(key)
    return (WARM_SANDBOXD_UNIT if is_slot_token(key) else SANDBOXD_UNIT).format(key)


def slot_directory(index: int, run_root: Path = RUN_ROOT) -> Path:
    """The slot index's runtime directory, ``/run/chutes-sandbox/slots/<i>`` (root 0700)."""
    if type(index) is not int or index < 0:
        raise ValueError(f"slot index {index!r} is not a non-negative integer")
    return run_root / SLOTS_DIRECTORY / str(index)


def handoff_socket(key: str, run_root: Path = RUN_ROOT) -> Path:
    """A prepared slot's credential handoff socket, ``/run/chutes-sandbox/slots/<i>/handoff.sock``
    (root 0600), for its slot token."""
    parsed = parse_slot_token(key)
    if parsed is None:
        raise ValueError(f"{key!r} is not a slot token: only a prepared slot hands off")
    return slot_directory(parsed[0], run_root) / HANDOFF_SOCKET_NAME


def egress_socket_path(key: str, run_root: Path = RUN_ROOT) -> Path:
    """The egress link socket of an object key, ``/run/chutes-sandbox/<key>/egress/egress.sock``
    (sandboxd listens; the egress service of the same key connects)."""
    return run_root / require_object_key(key) / "egress" / "egress.sock"

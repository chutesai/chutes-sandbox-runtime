"""The agent's reads of the control and egress slices for the member ledger.

The readers are memberd's (``chutes_sandbox_member.slices``, whose docstring gives the meaning),
over the TD's cgroup root (``host.paths.cgroup_root``):

* ``read_control_cpus`` for each ``slot_open``: both slices' effective CPUs, which must lie
  within the shape's control CPUs; ReadbackMismatch otherwise (the ledger walk's
  ``control_cpus`` rule would refuse the record), so a VM whose control processes could run on a
  slot's CPUs opens no slot;
* ``read_egress_slice_oom`` for ``slot_close`` and ``member_close``: the egress slice's OOM
  counters, or None when they cannot be read (a close is never refused for them).
"""

from __future__ import annotations

from typing import Any, Mapping

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandbox_member.slices import (
    SliceReadError,
    control_cpus_effective,
    egress_slice_oom,
)

from .errors import ReadbackMismatch
from .host import Host


def read_control_cpus(host: Host, row: Mapping[str, Any]) -> dict:
    """``{control_slice, egress_slice}`` as read now; ReadbackMismatch when either cannot be read
    or names a CPU outside the shape's (``row``'s) control CPUs."""
    try:
        found = control_cpus_effective(host.paths.cgroup_root)
    except SliceReadError as exc:
        raise ReadbackMismatch(
            f"the control slices' CPUs are unreadable: {exc}"
        ) from exc
    allowed = ss.cpuset_cpus(row["control_cpus"])
    for name, text in found.items():
        if not ss.cpuset_cpus(text) <= allowed:
            raise ReadbackMismatch(
                f"the {name} runs on CPUs {text}, outside the shape's control CPUs "
                f"{row['control_cpus']}"
            )
    return found


def read_egress_slice_oom(host: Host) -> dict | None:
    """The egress slice's OOM counters, or None."""
    return egress_slice_oom(host.paths.cgroup_root)

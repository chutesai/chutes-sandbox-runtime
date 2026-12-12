"""What the member ledger reports of the two slices every slot's control processes run under,
read in the VM by root and signed, so that a verifier outside it needs no root to check them.

* ``control_cpus_effective``: ``cpuset.cpus.effective`` of ``chutes-control.slice`` (every
  slot's sandboxd, memberd and the agent) and of ``chutes-sandbox-egress.slice`` (every slot's
  egress broker), each in the canonical cpuset form. A process can only run on its cgroup's
  effective CPUs, which are always within its parent's, and no unit below either slice sets CPUs
  of its own, so these are the CPUs those processes run on. The agent puts them in each
  ``slot_open``; the ledger walk requires both within the shape's control CPUs.
* ``egress_slice_oom``: the egress slice's OOM counters, ``oom`` and ``oom_kill`` of its
  ``memory.events`` (the slice with every broker below it) and ``local_oom``, the ``oom`` of its
  ``memory.events.local`` (the times the slice itself reached its ``MemoryMax``, which the
  slice's sizing rules out; a broker over its own ``MemoryMax`` counts in ``oom`` and ``oom_kill``
  only). ``memory.events.local``'s ``oom_kill`` is not reported: the kernel
  counts a kill in the victim's own cgroup, a broker's service below the slice, and a slice
  holds no process, so it would always read 0 and say nothing of a kill at the slice's own
  limit (``local_oom`` does). ``slot_close`` and ``member_close`` carry them, or null when they
  cannot be read: a close is never refused for them.

A slice's cgroup is where systemd puts it: its name is its path from the root slice, each dash a
level (systemd.slice(5)), so ``chutes-control.slice`` is ``/chutes.slice/chutes-control.slice``
and ``chutes-sandbox-egress.slice`` is
``/chutes.slice/chutes-sandbox.slice/chutes-sandbox-egress.slice`` (``slice_path``). The agent
reads systemd's ``ControlGroup`` of both at claim and refuses a claim where it is another
(``chutes_sandbox.launch.apply_slices``), so memberd and the agent read the slices' own files.
"""

from __future__ import annotations

from pathlib import Path

from chutes_sandbox_common import sandbox_session as ss

CGROUP_ROOT = Path("/sys/fs/cgroup")
CONTROL_SLICE = "chutes-control.slice"
EGRESS_SLICE = "chutes-sandbox-egress.slice"
# control_cpus_effective's keys, in ss.CONTROL_CPUS_EFFECTIVE_KEYS order, and their slices.
SLICES = {"control_slice": CONTROL_SLICE, "egress_slice": EGRESS_SLICE}


class SliceReadError(RuntimeError):
    """A slice's cgroup file is missing, unreadable or malformed."""


def slice_path(name: str) -> Path:
    """A slice's cgroup below the cgroup root, by systemd's naming rule: ``a-b-c.slice`` is
    ``a.slice/a-b.slice/a-b-c.slice``. ValueError for a name that is not a plain slice name.
    """
    stem = name[: -len(".slice")] if name.endswith(".slice") else ""
    parts = stem.split("-")
    if not stem or not all(parts) or "\\" in stem or "/" in stem:
        raise ValueError(f"{name!r} is not a slice name")
    return Path(*("-".join(parts[: i + 1]) + ".slice" for i in range(len(parts))))


def _cpuset(text: str) -> str:
    """A cpuset as the kernel prints it, in the canonical form (``ss.cpuset_text``); an empty
    one is refused (a cgroup always has effective CPUs)."""
    cpus: set[int] = set()
    for part in text.strip().split(","):
        low, _, high = part.partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            raise SliceReadError(f"a cpuset reads {text!r}")
        if int(low) > int(high or low):
            raise SliceReadError(f"a cpuset range descends in {text!r}")
        cpus.update(range(int(low), int(high or low) + 1))
    return ss.cpuset_text(cpus)


def control_cpus_effective(cgroup_root: Path = CGROUP_ROOT) -> dict:
    """``{control_slice, egress_slice}``: each slice's ``cpuset.cpus.effective``, canonical.
    SliceReadError when either cannot be read."""
    found = {}
    for key in ss.CONTROL_CPUS_EFFECTIVE_KEYS:
        path = cgroup_root / slice_path(SLICES[key]) / "cpuset.cpus.effective"
        try:
            found[key] = _cpuset(path.read_text("ascii"))
        except (OSError, UnicodeDecodeError) as exc:
            raise SliceReadError(f"{path} is unreadable: {exc}") from exc
    return found


def _events(path: Path) -> dict:
    """``oom`` and ``oom_kill`` of a ``memory.events`` (or ``.local``) file."""
    counters = {}
    for line in path.read_text("ascii").splitlines():
        name, _, value = line.partition(" ")
        if name in ("oom", "oom_kill"):
            if not value.isdigit():
                raise SliceReadError(f"{path} reads {line!r}")
            counters[name] = int(value)
    if set(counters) != {"oom", "oom_kill"}:
        raise SliceReadError(f"{path} lacks oom or oom_kill")
    return counters


def egress_slice_oom(cgroup_root: Path = CGROUP_ROOT) -> dict | None:
    """The egress slice's OOM counters (the module docstring), or None when they cannot be
    read."""
    directory = cgroup_root / slice_path(EGRESS_SLICE)
    try:
        # The slice's own counters first: an OOM between the two reads then raises only the
        # hierarchical ones, so the slice's own never read above them.
        local = _events(directory / "memory.events.local")
        tree = _events(directory / "memory.events")
    except (OSError, UnicodeDecodeError, SliceReadError):
        return None
    return {
        "local_oom": local["oom"],
        "oom": tree["oom"],
        "oom_kill": tree["oom_kill"],
    }

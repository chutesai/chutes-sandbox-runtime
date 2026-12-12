"""The shared member's measurement gate: one slot's memory overhead and the control-CPU budget,
measured on a dev build with every slot of the shape live. The table is measured code: the gate
fixes it, and changing it is a reviewed change of the shared module (``SHAPES_V4`` and the
``SLOT_*_BYTES`` constants).

**Every slot live.** ``slots_max`` is never live: the slot table refuses a slot past the app
memory (MemTotal less the reserved memory) first. The gate measures at the live slot count and
records it with two others (``slot_count``):

* ``admitted``, what the agent's slot table (``member.SlotTable``) admits on this member for the
  measured class mix, from the MemTotal and scratch size the record carries
  (``admitted_slots``): for ``small`` on a member v2 (every claim's)
  17 on TDX ``c3-standard-8`` and 81 on SEV-SNP ``n2d-standard-32``, at 97.5% or 100% of nominal
  (on a member v1, 22 or 23 and 102 to 105);
* ``planned``, the per-VM figure: the ``small`` count at the planned MemTotal, 97.5% of the
  shape's nominal memory (``planned_slots``: 17 on TDX, 81 on SEV-SNP for a member v2; 22 and 102
  for a member v1).

The count fits when every slot the table admits is live and that is at least the planned figure;
otherwise the gate fails. A record with more live slots than the table admits is inconclusive.

**Memory.** The member version's per-slot overhead (``SLOT_CONTROL_BYTES + SLOT_EGRESS_BYTES`` on
a member v1; ``SLOT_CONTROL_BYTES_V2 + SLOT_EGRESS_BYTES_V2``, 240 + 256 MiB, on a member v2) is
the reserved memory per slot: one slot's sandboxd in ``chutes-control.slice`` (on a member v2 its
unit's own ``MemoryMax``) and one slot's egress service in ``chutes-sandbox-egress.slice``. The
measurement reads each live slot's sandboxd unit (a cold slot's ``chutes-sandboxd@<id>.service``
or a prepared slot's ``chutes-sandboxd-warm@<token>.service``) and its
``chutes-sandbox-egress@<id or token>.service``, and where every ``conmon`` process is charged
(the slot's own cgroup under ``chutes-sandboxes/<id>``, as podman's helpers are, or a unit's).

* **sandboxd**: its unit is held to exactly the member version's control
  reserve (``ss.slot_control_bytes``), and the page cache of its outputs and spooled uploads fills
  it to that limit, so its ``memory.peak`` says nothing; past the limit the kernel kills inside the
  unit. The gate reads each unit's ``memory.events`` ``oom_kill`` (none) and ``max`` (reported: the
  reclaim at the bound) and its ``memory.stat`` ``anon``, the most seen over the run
  (``sandboxd_anon_bytes``, within the reserve), and ``chutes-control.slice``'s ``oom_kill``
  (``control_slice_oom_kills``: nothing in the slice, memberd's or any sandboxd's, was killed). The
  peak is reported beside them.
* **egress**: its unit's ``memory.peak`` (the most it used; the egress instance's own
  ``MemoryMax`` is the member version's egress cap, so a broker past it is OOM-killed inside its
  cgroup), within ``ss.slot_egress_bytes``.

A conmon charged to a sandboxd unit counts against the reserve there (its anon includes it); one
charged elsewhere outside the slot is reported (``conmon_outside``) and fails the gate.

**Control CPU.** Every sandboxd, every egress broker and memberd run on the shape's control CPUs
(the slices' ``AllowedCPUs``). With every slot live and every container driving egress (package
installs through its broker; the load is the live run's, driven through sandbox-api), the
measurement samples ``/proc/stat`` and the gate takes the 95th percentile of the control CPUs'
use over the samples. Above 70% the row's control CPUs widen: SEV-SNP
``n2d-standard-32`` to ``0-3`` (app ``4-31``, ``slots_max`` 112), TDX ``c3-standard-8`` to ``0-1``
(app ``2-7``, ``slots_max`` 24); the decision names that row.

**Member version.** A record names the member session version its member signed
(``member_version``; absent means 1): the slot table and the planned figure
take that version's shape row (``ss.member_shape_row``: member v2's ``slots_max`` refitted, its
reserved memory), and the egress peak is held to that version's cap (``ss.slot_egress_bytes``:
``SLOT_EGRESS_BYTES_V2`` for a member v2).

**gVisor.** A record of a gVisor member
(``oci_runtime: "gvisor"``) also carries:

* ``runsc``: every runsc process (the Sentry, the gofer, the systrap stubs; ``runsc`` or
  ``gvisor_sentry``) and where it is charged (``classify_conmon``'s rule): one outside its slot's
  cgroup is reported (``runsc_outside``) and fails the gate, as a conmon outside does;
* each slot's ``sentry_rss_bytes`` (the Sentry's resident memory, inside the slot's own memory: it
  is reported, not a separate budget);
* ``environment.host_tasks_max`` (the most host tasks seen), ``environment.pid_max`` and
  ``environment.threads_max``: the gate requires the sum of the admitted slots' host limits
  (``ss.gvisor_host_pids`` of the measured classes, the slots' ``pids.max``) and the tasks seen to
  stay within ``min(pid_max, threads_max)``, so no slot reaching its own limit can exhaust the
  member's task space (``host_tasks``).

**Slot memory.** ``memory.max`` is a slot's only memory bound and the member's dirty page limits
keep heavy writes from meeting its OOM killer (``chutes_sandbox.resources``). With every slot
live and driving its load, the gate requires every slot's ``memory.high`` to read ``max``
(``slot_memory_high``), no OOM kill in any slot's own cgroup (``slot_oom_kills``: the run drives no
memory overrun, so a kill there is a write or page-cache kill) and the member's
``environment.dirty_bytes`` and ``dirty_background_bytes`` to be the claim's
(``resources.DIRTY_SYSCTLS``).

A measurement with more slots than the table admits, a slot without its class, its sandboxd's
anon memory and kill count, its own ``memory.high`` and kill count or its egress peak, no dirty
limits, no control slice kill count, no MemTotal or
scratch size, too few CPU samples, or a gVisor record without its runsc list, Sentry memory or
task limits is inconclusive (``ValueError``): it is repeated, never guessed.
``tools/measure_slot_overhead.py`` is the live driver; nothing here runs on an image by itself.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Any, Iterable, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss

from .errors import SlotUnavailable
from .member import SlotTable
from .resources import DIRTY_SYSCTLS, SLOT_MEMORY_HIGH

MEASUREMENT_SCHEMA = "chutes.sandbox-slot-overhead-measurement.v1"
CONTROL_CPU_BUDGET = 0.70
CONTROL_CPU_PERCENTILE = 95
MIN_CPU_SAMPLES = 60
# The per-VM figures plan MemTotal at 97.5% of the shape's nominal memory. The nominal memory of
# each shared shape.
NOMINAL_MEMORY_BYTES = {
    ("tdx", "c3-standard-8"): 32 * 1024**3,
    ("sev-snp", "n2d-standard-32"): 128 * 1024**3,
}
PLANNED_MEM_TOTAL_PERMILLE = 975
# The class the per-VM figure counts: the densest, so the most slots live.
PLANNED_CLASS = "small"
# The widened rows when the control CPUs are over their budget.
WIDENED_ROWS = {
    ("sev-snp", "n2d-standard-32"): {
        "control_cpus": "0-3",
        "app_cpus": "4-31",
        "slots_max": 112,
    },
    ("tdx", "c3-standard-8"): {
        "control_cpus": "0-1",
        "app_cpus": "2-7",
        "slots_max": 24,
    },
}
# /proc/stat's per-CPU columns: user nice system idle iowait irq softirq steal (guest columns
# are already in user and nice).
IDLE_COLUMNS = (3, 4)


def percentile(values: Sequence[float], rank: float) -> float:
    """The nearest-rank percentile of ``values`` (``rank`` in 0..100)."""
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no values")
    index = max(0, math.ceil(rank / 100 * len(ordered)) - 1)
    return ordered[index]


def parse_proc_stat(text: str) -> dict[int, tuple[int, int]]:
    """``{cpu: (busy, total)}`` jiffies from ``/proc/stat``'s ``cpuN`` lines."""
    counters = {}
    for line in text.splitlines():
        name, *fields = line.split()
        if not name.startswith("cpu") or name == "cpu":
            continue
        values = [int(field) for field in fields[:8]]
        total = sum(values)
        idle = sum(values[column] for column in IDLE_COLUMNS if column < len(values))
        counters[int(name[3:])] = (total - idle, total)
    return counters


def control_cpu_use(
    samples: Sequence[Mapping[int, tuple[int, int]]], control_cpus: Iterable[int]
) -> list[float]:
    """The control CPUs' use (0..1) over each interval between consecutive samples."""
    cpus = sorted(set(control_cpus))
    use = []
    for before, after in zip(samples, samples[1:]):
        busy = sum(after[cpu][0] - before[cpu][0] for cpu in cpus)
        total = sum(after[cpu][1] - before[cpu][1] for cpu in cpus)
        if total > 0:
            use.append(busy / total)
    return use


def _memory(slot_class: str) -> int:
    return ss.RUNTIME_POLICIES_V3[slot_class]["app"]["memory_bytes"]


def admitted_slots(
    row: Mapping[str, Any],
    classes: Mapping[str, int],
    *,
    mem_total_bytes: int,
    scratch_total_bytes: int,
) -> int:
    """How many slots the agent's slot table admits on a member of ``row`` for the class mix
    ``classes`` (``{class: count}``), at that MemTotal and scratch size: the mix's slots of every
    class but its smallest, the largest class first, then slots of its smallest class until the
    table refuses one. For one class this is the per-VM ``slots(c)`` at that MemTotal."""
    if not classes:
        raise ValueError("no slot class")
    table = SlotTable(
        row, mem_total_bytes=mem_total_bytes, scratch_total_bytes=scratch_total_bytes
    )  # the row is the member version's (``ss.member_shape_row``)
    order = sorted(classes, key=_memory, reverse=True)
    count = 0

    def add(slot_class: str) -> bool:
        nonlocal count
        if count >= row["slots_max"]:
            return False
        try:
            table.reserve(count, slot_class, f"slot-{count}", "")
        except SlotUnavailable:
            return False
        count += 1
        return True

    for slot_class in order[:-1]:
        for _ in range(classes[slot_class]):
            if not add(slot_class):
                return count
    while add(order[-1]):
        pass
    return count


def planned_mem_total_bytes(tee_type: str, machine_type: str) -> int:
    """The planned MemTotal: 97.5% of the shape's nominal memory."""
    nominal = NOMINAL_MEMORY_BYTES[(tee_type, machine_type)]
    return nominal * PLANNED_MEM_TOTAL_PERMILLE // 1000


def planned_slots(
    tee_type: str,
    machine_type: str,
    slot_class: str = PLANNED_CLASS,
    *,
    member_version: int = 1,
) -> int:
    """The per-VM figure for ``slot_class``: what the slot table admits at the planned
    MemTotal and the shape's minimum scratch (``scratch_min_bytes``), on a member of
    ``member_version`` (its shape row)."""
    row = ss.member_shape_row(tee_type, machine_type, member_version=member_version)
    return admitted_slots(
        row,
        {slot_class: 1},
        mem_total_bytes=planned_mem_total_bytes(tee_type, machine_type),
        scratch_total_bytes=row["scratch_min_bytes"],
    )


def _positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


def _count(value: Any) -> bool:
    return type(value) is int and value >= 0


def slot_count(measurement: Mapping[str, Any], row: Mapping[str, Any]) -> dict:
    """The record's ``slot_count`` (the module docstring); ValueError when it is inconclusive."""
    slots = measurement["slots"]
    classes = Counter(slot.get("slot_class") for slot in slots)
    if not set(classes) <= set(row["classes"]):
        raise ValueError(
            f"inconclusive: a slot's class is not one of the shape's {list(row['classes'])}"
        )
    environment = measurement.get("environment")
    environment = environment if isinstance(environment, Mapping) else {}
    memory = environment.get("mem_total_bytes")
    scratch = environment.get("scratch_total_bytes")
    if not _positive_int(memory) or not _positive_int(scratch):
        raise ValueError(
            "inconclusive: the record does not name the member's mem_total_bytes and "
            "scratch_total_bytes"
        )
    admitted = admitted_slots(
        row, classes, mem_total_bytes=memory, scratch_total_bytes=scratch
    )
    measured = len(slots)
    if measured > admitted:
        raise ValueError(
            f"inconclusive: {measured} slots live, more than the {admitted} the slot table "
            f"admits at MemTotal {memory}"
        )
    planned = planned_slots(
        measurement["tee_type"],
        measurement["machine_type"],
        member_version=_member_version(measurement),
    )
    return {
        "measured": measured,
        "classes": dict(sorted(classes.items())),
        "admitted": admitted,
        "planned": planned,
        "planned_class": PLANNED_CLASS,
        "mem_total_bytes": memory,
        "fits": measured == admitted and measured >= planned,
    }


def _member_version(measurement: Mapping[str, Any]) -> int:
    version = measurement.get("member_version", 1)
    if version not in (1, 2) or type(version) is not int:
        raise ValueError("inconclusive: member_version is 1 or 2")
    return version


def classify_runsc(cgroup: str, slot_ids: Iterable[str]) -> dict:
    """Where one runsc process is charged: its slot's own cgroup (``slot``) or ``elsewhere`` (a
    runsc process in a sandboxd unit is outside the slot too: the gate wants every one inside).
    """
    found = classify_conmon(cgroup, slot_ids)
    if found["charged_to"] != "slot":
        found = {**found, "charged_to": "elsewhere"}
    return found


def host_tasks(measurement: Mapping[str, Any], slots: Sequence[Mapping]) -> dict:
    """A gVisor record's host task check (the module docstring); ValueError when inconclusive."""
    environment = measurement.get("environment") or {}
    seen = environment.get("host_tasks_max")
    pid_max = environment.get("pid_max")
    threads_max = environment.get("threads_max")
    if not all(_positive_int(value) for value in (seen, pid_max, threads_max)):
        raise ValueError(
            "inconclusive: a gVisor record names host_tasks_max, pid_max and threads_max"
        )
    limits = sum(
        ss.gvisor_host_pids(
            ss.RUNTIME_POLICIES_V3[slot["slot_class"]]["app"]["pids_max"]
        )
        for slot in slots
    )
    ceiling = min(pid_max, threads_max)
    return {
        "seen_max": seen,
        "slot_limits": limits,
        "ceiling": ceiling,
        "fits": seen <= ceiling and limits <= ceiling,
    }


def decide(measurement: Mapping[str, Any]) -> dict:
    """The gate's decision over a ``chutes.sandbox-slot-overhead-measurement.v1`` record (the
    module docstring). ``passed`` is true only when every planned value holds; ValueError for an
    inconclusive record."""
    if measurement.get("schema") != MEASUREMENT_SCHEMA:
        raise ValueError("not a chutes.sandbox-slot-overhead-measurement.v1 record")
    key = (measurement.get("tee_type"), measurement.get("machine_type"))
    row = ss.shape_v4(*key) if key in ss.SHAPES_V4 else None
    if row is None or row["class"] != "shared_vm":
        raise ValueError(f"{key} is not a shared shape")
    version = _member_version(measurement)
    row = ss.member_shape_row(*key, member_version=version)
    runtime = measurement.get("oci_runtime", ss.RUNC_RUNTIME)
    if runtime not in ss.OCI_RUNTIMES:
        raise ValueError("inconclusive: oci_runtime is runc or gvisor")
    gvisor = runtime == ss.GVISOR_RUNTIME
    slots = measurement.get("slots")
    if not isinstance(slots, list) or not slots:
        raise ValueError("inconclusive: no slot is live")
    for slot in slots:
        if not isinstance(slot, Mapping):
            raise ValueError("inconclusive: a slot is not an object")
        names = ("sandboxd_anon_bytes", "egress_peak_bytes")
        for name in names + (("sentry_rss_bytes",) if gvisor else ()):
            if not _positive_int(slot.get(name)):
                raise ValueError(f"inconclusive: a slot has no {name}")
        if not _count(slot.get("sandboxd_oom_kills")):
            raise ValueError("inconclusive: a slot has no sandboxd_oom_kills")
        if not _count(slot.get("slot_oom_kills")):
            raise ValueError("inconclusive: a slot has no slot_oom_kills")
        if not isinstance(slot.get("slot_memory_high"), str):
            raise ValueError("inconclusive: a slot has no slot_memory_high")
    environment = measurement.get("environment")
    environment = environment if isinstance(environment, Mapping) else {}
    dirty = {name: environment.get(name) for name, _ in DIRTY_SYSCTLS}
    if not all(_count(value) for value in dirty.values()):
        raise ValueError("inconclusive: no dirty_bytes and dirty_background_bytes")
    slice_kills = measurement.get("control_slice_oom_kills")
    if not _count(slice_kills):
        raise ValueError("inconclusive: no control_slice_oom_kills")
    count = slot_count(measurement, row)
    use = measurement.get("control_cpu_use")
    if not isinstance(use, list) or len(use) < MIN_CPU_SAMPLES:
        raise ValueError(
            f"inconclusive: the control CPUs were sampled over fewer than {MIN_CPU_SAMPLES} "
            "intervals"
        )
    control_max = max(slot["sandboxd_anon_bytes"] for slot in slots)
    oom_kills = sum(slot["sandboxd_oom_kills"] for slot in slots)
    egress_max = max(slot["egress_peak_bytes"] for slot in slots)
    conmon = measurement.get("conmon") or []
    outside = [item for item in conmon if item.get("charged_to") == "elsewhere"]
    egress_cap = ss.slot_egress_bytes(version)
    control_cap = ss.slot_control_bytes(version)
    runsc_outside: list = []
    tasks = None
    if gvisor:
        runsc = measurement.get("runsc")
        if not isinstance(runsc, list) or not runsc:
            raise ValueError("inconclusive: a gVisor record lists its runsc processes")
        runsc_outside = [item for item in runsc if item.get("charged_to") != "slot"]
        tasks = host_tasks(measurement, slots)
    p95 = percentile(use, CONTROL_CPU_PERCENTILE)
    cpu_fits = p95 <= CONTROL_CPU_BUDGET
    decision = {
        "slot_count": count,
        "slot_control_bytes": {
            "measured_max": control_max,
            "planned": control_cap,
            "oom_kills": oom_kills,
            "control_slice_oom_kills": slice_kills,
            "peak_max": max(
                (slot.get("sandboxd_peak_bytes") or 0 for slot in slots), default=0
            ),
            "max_events": sum(slot.get("sandboxd_max_events") or 0 for slot in slots),
            "fits": control_max <= control_cap and oom_kills == 0 and slice_kills == 0,
        },
        "slot_egress_bytes": {
            "measured_max": egress_max,
            "planned": egress_cap,
            "fits": egress_max <= egress_cap,
        },
        "slot_memory": {
            "memory_high": sorted({slot["slot_memory_high"] for slot in slots}),
            "oom_kills": sum(slot["slot_oom_kills"] for slot in slots),
            "dirty": dirty,
            "planned_dirty": dict(DIRTY_SYSCTLS),
        },
        "conmon_outside": outside,
        "control_cpu": {
            "p95": p95,
            "budget": CONTROL_CPU_BUDGET,
            "fits": cpu_fits,
            "widen_to": None if cpu_fits else dict(WIDENED_ROWS[key]),
        },
    }
    memory = decision["slot_memory"]
    memory["fits"] = (
        memory["memory_high"] == [SLOT_MEMORY_HIGH]
        and memory["oom_kills"] == 0
        and dirty == dict(DIRTY_SYSCTLS)
    )
    if gvisor:
        decision["runsc_outside"] = runsc_outside
        decision["host_tasks"] = tasks
        decision["sentry_rss_bytes_max"] = max(
            slot["sentry_rss_bytes"] for slot in slots
        )
    decision["passed"] = (
        count["fits"]
        and decision["slot_control_bytes"]["fits"]
        and decision["slot_egress_bytes"]["fits"]
        and memory["fits"]
        and not outside
        and cpu_fits
        and not runsc_outside
        and (tasks is None or tasks["fits"])
    )
    return decision


def slot_class_of(memory_max: str) -> str | None:
    """A live slot's class from its cgroup's ``memory.max`` (every class has its own memory, and
    the agent read it back at the start); None for any other value."""
    for slot_class, policy in ss.RUNTIME_POLICIES_V3.items():
        if memory_max.strip() == str(policy["app"]["memory_bytes"]):
            return slot_class
    return None


def classify_conmon(cgroup: str, slot_ids: Iterable[str]) -> dict:
    """Where one ``conmon`` is charged, from its unified cgroup path: the slot's own cgroup
    (``slot``), a slot's sandboxd unit (``sandboxd``), or ``elsewhere``."""
    for sandbox_id in slot_ids:
        if f"/chutes-sandboxes/{sandbox_id}/" in cgroup + "/":
            return {"charged_to": "slot", "sandbox_id": sandbox_id, "cgroup": cgroup}
        if cgroup.rstrip("/").endswith(f"/chutes-sandboxd@{sandbox_id}.service"):
            return {
                "charged_to": "sandboxd",
                "sandbox_id": sandbox_id,
                "cgroup": cgroup,
            }
    return {"charged_to": "elsewhere", "sandbox_id": None, "cgroup": cgroup}


def measurement(
    *,
    tee_type: str,
    machine_type: str,
    slots: Iterable[Mapping[str, Any]],
    control_cpu_use: Sequence[float],
    conmon: Iterable[Mapping[str, Any]],
    environment: Mapping[str, Any],
    member_version: int = 1,
    oci_runtime: str = ss.RUNC_RUNTIME,
    runsc: Iterable[Mapping[str, Any]] | None = None,
    control_slice_oom_kills: int | None = None,
) -> dict:
    """A ``chutes.sandbox-slot-overhead-measurement.v1`` record with its decision (or, when it
    is inconclusive, ``decision: null`` and the reason). ``member_version``, ``oci_runtime``,
    a gVisor member's ``runsc`` list and ``control_slice_oom_kills`` are the module
    docstring's."""
    record = {
        "schema": MEASUREMENT_SCHEMA,
        "tee_type": tee_type,
        "machine_type": machine_type,
        "member_version": member_version,
        "oci_runtime": oci_runtime,
        "control_slice_oom_kills": control_slice_oom_kills,
        "slots": [dict(slot) for slot in slots],
        "control_cpu_use": list(control_cpu_use),
        "conmon": [dict(item) for item in conmon],
        "environment": dict(environment),
    }
    if runsc is not None:
        record["runsc"] = [dict(item) for item in runsc]
    try:
        record["decision"] = decide(record)
        record["inconclusive"] = None
    except ValueError as exc:
        record["decision"] = None
        record["inconclusive"] = str(exc)
    return record

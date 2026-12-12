#!/usr/bin/env python3
"""The measurement gate for one slot's overhead and the control-CPU budget, run as root on a
development build of the sandbox image booted in a shared shape, claimed, with every slot the
slot table admits live (``small`` slots until the agent refuses the next one
``memory_unavailable``: on a member v2, which the agent's claims make, 17 on TDX
``c3-standard-8`` and 81 on SEV-SNP ``n2d-standard-32``; on a member v1, 22 or 23 and 102 to
105) and every container driving egress (package installs through its broker, driven through
sandbox-api), before the first shared capture. Nothing in the image runs this file; it reads
what the image's units use, with the sandbox packages on ``PYTHONPATH``, and decides with
``chutes_sandbox.overhead``.

It records one ``chutes.sandbox-slot-overhead-measurement.v1`` document::

    {schema, tee_type, machine_type, control_slice_oom_kills,
     slots: [{sandbox_id, slot_class, sandboxd_unit, sandboxd_anon_bytes, sandboxd_oom_kills,
              sandboxd_max_events, sandboxd_peak_bytes, egress_peak_bytes, slot_memory_high,
              slot_oom_kills}],
     control_cpu_use: [<0..1 per interval>],
     conmon: [{pid, cgroup, charged_to: slot | sandboxd | elsewhere, sandbox_id}],
     environment: {kernel, mem_total_bytes, scratch_total_bytes, slots_max, dirty_bytes,
                   dirty_background_bytes, ...},
     decision, inconclusive}

The decision's ``slot_count`` names the count measured, the count the slot table admits at this
MemTotal for the measured classes, and the planned figure; the gate fails below either.

* **Slots.** Each live slot's class, from its cgroup's ``memory.max``; the member's MemTotal and
  the scratch filesystem's size, as the agent's slot table reads them.
* **Memory.** Each live slot's sandboxd unit, a cold slot's
  ``chutes-sandboxd@<id>.service`` or a prepared slot's ``chutes-sandboxd-warm@<token>.service``,
  and its ``chutes-sandbox-egress@<id or token>.service``, by their cgroups
  (``systemctl show -p ControlGroup``): the sandboxd unit's ``memory.stat`` ``anon`` sampled with
  ``/proc/stat`` (the most seen), its ``memory.events`` ``oom_kill`` and ``max`` and its
  ``memory.peak`` at the end of the run; the egress unit's ``memory.peak``; and
  ``chutes-control.slice``'s ``memory.events`` ``oom_kill`` (every kill in the slice).
* **Slot memory.** Each live slot's own cgroup (``chutes-sandboxes/<id or token>``): its
  ``memory.high`` (``slot_memory_high``) and its ``memory.events`` ``oom_kill`` (``slot_oom_kills``,
  every kill in the slot over its life); and the member's ``vm.dirty_bytes`` and
  ``vm.dirty_background_bytes``. The gate requires ``memory.high`` ``max`` in every slot, no slot
  OOM kill under the run's load, and the member's dirty limits in force.
* **conmon.** Every process named ``conmon`` and its unified cgroup.
* **Control CPU.** ``/proc/stat`` sampled every ``--interval`` seconds for ``--duration``
  seconds; the use of the shape's control CPUs over each interval.
* **Member version and runtime**: the claim's, given as
  ``--member-version`` (2, the default) and ``--oci-runtime`` (``runc`` or ``gvisor``);
  the record names both and the gate takes the version's shape row and egress cap.
* **gVisor**: every ``runsc``/``gvisor_sentry`` process and its cgroup (``runsc``), each
  slot's Sentry RSS (``sentry_rss_bytes``: the container's ``.State.Pid``, read as ``VmRSS``), the
  most host tasks seen (``/proc/loadavg``'s fourth field's total, sampled with ``/proc/stat``),
  ``kernel.pid_max`` and ``kernel.threads-max``.

Usage::

    measure_slot_overhead.py --out RECORD.json [--duration 600] [--interval 1]
        [--member-version 2] [--oci-runtime runc|gvisor]

Exit 0 when the gate passes, 1 otherwise (the record is written either way). A failed gate is a
reviewed change of the shared module's ``SLOT_*_BYTES`` or ``SHAPES_MEMBER_V2`` (``SHAPES_V4`` for
a member v1) before the capture. A member v2's planned values are ``slot_control_bytes(2)`` (240 MiB,
each sandboxd unit's own ``MemoryMax``) and ``slot_egress_bytes(2)`` (256 MiB) per slot.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import sys
from pathlib import Path
from typing import Iterable

from chutes_sandbox import overhead, storage
from chutes_sandbox.host import Host, mem_total_bytes
from chutes_sandbox.measured import load_measured, shape_class
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import sandbox_cgroup

CGROUP_ROOT = Path("/sys/fs/cgroup")
PROC_ROOT = Path("/proc")


# A slot's sandboxd unit: a cold slot's (by its sandbox id) or a prepared slot's (by its
# token); the slot's egress unit, its cgroup and its podman are named by the same key.
SANDBOXD_UNITS = ("chutes-sandboxd@", "chutes-sandboxd-warm@")
CONTROL_SLICE = "chutes-control.slice"


async def live_slots(host: Host) -> list[tuple[str, str]]:
    """``(key, sandboxd unit)`` of every active ``chutes-sandboxd@<id>.service`` and
    ``chutes-sandboxd-warm@<token>.service`` (a slot started from a
    prepared unit is measured too), by key."""
    output = await host.check(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=active",
            "--plain",
            "--no-legend",
            *(f"{prefix}*.service" for prefix in SANDBOXD_UNITS),
        ],
        "list the slots' sandboxd units",
    )
    slots = []
    for line in output.splitlines():
        unit = line.split()[0] if line.split() else ""
        for prefix in SANDBOXD_UNITS:
            if unit.startswith(prefix) and unit.endswith(".service"):
                slots.append((unit[len(prefix) : -len(".service")], unit))
    return sorted(slots)


async def unit_cgroup(host: Host, unit: str, cgroup_root: Path = CGROUP_ROOT) -> Path:
    """The unit's (or slice's) cgroup directory."""
    path = (
        await host.check(
            ["systemctl", "show", "-p", "ControlGroup", "--value", unit],
            f"the cgroup of {unit}",
        )
    ).strip()
    return cgroup_root / path.lstrip("/")


async def unit_peak(host: Host, unit: str, cgroup_root: Path = CGROUP_ROOT) -> int:
    """The unit cgroup's ``memory.peak`` (bytes)."""
    cgroup = await unit_cgroup(host, unit, cgroup_root)
    return int((cgroup / "memory.peak").read_text().strip())


def _keyed(text: str) -> dict[str, int]:
    """``memory.events`` or ``memory.stat``: ``name value`` per line."""
    values = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    return values


def memory_events(cgroup: Path) -> dict[str, int]:
    """The cgroup's ``memory.events`` (``oom_kill``, ``max``, ...; hierarchical)."""
    return _keyed((cgroup / "memory.events").read_text())


def anon_bytes(cgroup: Path) -> int:
    """The cgroup's ``memory.stat`` ``anon`` (bytes)."""
    return _keyed((cgroup / "memory.stat").read_text())["anon"]


def runsc_processes(slot_ids: Iterable[str], proc_root: Path = PROC_ROOT) -> list[dict]:
    """Every runsc process (``comm`` ``runsc*`` or ``gvisor_sentry``, or a systrap stub whose
    executable is runsc's sentry) and where it is charged (``overhead.classify_runsc``).
    """
    slot_ids = list(slot_ids)
    found = []
    for entry in sorted(proc_root.iterdir(), key=lambda path: path.name):
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text().strip()
            if not (comm.startswith("runsc") or comm.startswith("gvisor")):
                continue
            cgroup = next(
                line[3:]
                for line in (entry / "cgroup").read_text().splitlines()
                if line.startswith("0::")
            )
        except (OSError, StopIteration):
            continue
        found.append(
            {
                "pid": int(entry.name),
                "comm": comm,
                **overhead.classify_runsc(cgroup, slot_ids),
            }
        )
    return found


def process_rss_bytes(pid: int, proc_root: Path = PROC_ROOT) -> int | None:
    """A process's ``VmRSS`` in bytes, or None when unreadable."""
    try:
        for line in (proc_root / str(pid) / "status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def host_tasks_now(proc_root: Path = PROC_ROOT) -> int:
    """The host's task count now: ``/proc/loadavg``'s ``running/total`` total."""
    fields = (proc_root / "loadavg").read_text().split()
    return int(fields[3].split("/")[1])


def read_int(path: Path) -> int | None:
    try:
        return int(path.read_text().strip())
    except (OSError, ValueError):
        return None


def conmon_processes(
    slot_ids: Iterable[str], proc_root: Path = PROC_ROOT
) -> list[dict]:
    """Every ``conmon`` and where it is charged (``overhead.classify_conmon``)."""
    slot_ids = list(slot_ids)
    found = []
    for entry in sorted(proc_root.iterdir(), key=lambda path: path.name):
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "comm").read_text().strip() != "conmon":
                continue
            cgroup = next(
                line[3:]
                for line in (entry / "cgroup").read_text().splitlines()
                if line.startswith("0::")
            )
        except (OSError, StopIteration):
            continue
        found.append(
            {"pid": int(entry.name), **overhead.classify_conmon(cgroup, slot_ids)}
        )
    return found


async def sample_cpu(
    duration: float,
    interval: float,
    proc_root: Path = PROC_ROOT,
    tasks: list | None = None,
    on_sample=None,
) -> list[dict]:
    """``/proc/stat`` every ``interval`` seconds; with ``tasks``, the host task count beside;
    ``on_sample()`` at each sample too (the sandboxd units' anon memory)."""
    samples = []
    loop = asyncio.get_running_loop()
    end = loop.time() + duration
    while True:
        samples.append(overhead.parse_proc_stat((proc_root / "stat").read_text()))
        if tasks is not None:
            tasks.append(host_tasks_now(proc_root))
        if on_sample is not None:
            on_sample()
        if loop.time() + interval > end:
            return samples
        await asyncio.sleep(interval)


def slot_class(sandbox_id: str, cgroup_root: Path = CGROUP_ROOT) -> str | None:
    """The slot's class, from its cgroup's ``memory.max`` (``overhead.slot_class_of``)."""
    try:
        text = (sandbox_cgroup(sandbox_id, cgroup_root) / "memory.max").read_text()
    except OSError:
        return None
    return overhead.slot_class_of(text)


async def sentry_pid(host: Host, key: str) -> int | None:
    """A gVisor slot's Sentry: its container's ``.State.Pid``. A cold slot's container is
    ``sbx-<sandbox id>`` (its key); a slot started from a prepared unit (keyed by its token)
    renamed its container ``sbx-<sandbox id>``, the one running container in its store.
    """
    podman = host.podman(key, "scratch")
    name = f"sbx-{key}"
    listed = await podman.run(
        "ps", "--filter", "status=running", "--format", "{{.Names}}"
    )
    if listed.rc == 0:
        names = [
            line.strip()
            for line in listed.stdout.decode("ascii", "replace").splitlines()
            if line.strip().startswith("sbx-")
        ]
        if name not in names and len(names) == 1:
            name = names[0]
    result = await podman.run(
        "container", "inspect", "--format", "{{.State.Pid}}", name
    )
    text = result.stdout.decode("ascii", "replace").strip()
    return int(text) if result.rc == 0 and text.isdigit() and text != "0" else None


async def measure(
    host: Host,
    *,
    duration: float,
    interval: float,
    member_version: int,
    oci_runtime: str,
    proc_root: Path = PROC_ROOT,
) -> dict:
    measured = load_measured(host.paths.etc_sandbox, host.paths.certs_d)
    shape = measured.shape_for(host.cpus())
    if shape_class(shape) != "shared_vm":
        raise SystemExit(f"{shape['machine_type']} is not a shared shape")
    row = ss.member_shape_row(
        shape["tee_type"], shape["machine_type"], member_version=member_version
    )
    gvisor = oci_runtime == ss.GVISOR_RUNTIME
    cgroup_root = host.paths.cgroup_root
    tasks: list = []
    # The slots first, so each sandboxd unit's anon memory is sampled through the run.
    live = await live_slots(host)
    slot_ids = [key for key, _unit in live]
    cgroups = {key: await unit_cgroup(host, unit, cgroup_root) for key, unit in live}
    anon_max = dict.fromkeys(slot_ids, 0)

    def sample_anon() -> None:
        for key, cgroup in cgroups.items():
            try:
                anon_max[key] = max(anon_max[key], anon_bytes(cgroup))
            except (OSError, KeyError):
                pass  # the slot ended meanwhile: its record is inconclusive below

    samples = await sample_cpu(
        duration,
        interval,
        proc_root,
        tasks=tasks if gvisor else None,
        on_sample=sample_anon,
    )
    slots = []
    for key, unit in live:
        events = memory_events(cgroups[key])
        slot = {
            "sandbox_id": key,
            "slot_class": slot_class(key, cgroup_root),
            "sandboxd_unit": unit,
            "sandboxd_anon_bytes": anon_max[key] or None,
            "sandboxd_oom_kills": events.get("oom_kill"),
            "sandboxd_max_events": events.get("max"),
            "sandboxd_peak_bytes": int(
                (cgroups[key] / "memory.peak").read_text().strip()
            ),
            "egress_peak_bytes": await unit_peak(
                host, f"chutes-sandbox-egress@{key}.service", cgroup_root
            ),
        }
        slot_cgroup = sandbox_cgroup(key, cgroup_root)
        slot["slot_memory_high"] = (slot_cgroup / "memory.high").read_text().strip()
        slot["slot_oom_kills"] = memory_events(slot_cgroup).get("oom_kill")
        if gvisor:
            pid = await sentry_pid(host, key)
            slot["sentry_rss_bytes"] = (
                process_rss_bytes(pid, proc_root) if pid is not None else None
            )
        slots.append(slot)
    environment = {
        "kernel": platform.release(),
        "duration_seconds": duration,
        "interval_seconds": interval,
        "mem_total_bytes": mem_total_bytes(host.paths.meminfo),
        "scratch_total_bytes": storage.scratch_total_bytes(host),
        "slots_max": row["slots_max"],
        "dirty_bytes": read_int(proc_root / "sys/vm/dirty_bytes"),
        "dirty_background_bytes": read_int(proc_root / "sys/vm/dirty_background_bytes"),
    }
    if gvisor:
        environment["host_tasks_max"] = max(tasks) if tasks else None
        environment["pid_max"] = read_int(proc_root / "sys/kernel/pid_max")
        environment["threads_max"] = read_int(proc_root / "sys/kernel/threads-max")
    control_slice = await unit_cgroup(host, CONTROL_SLICE, cgroup_root)
    return overhead.measurement(
        tee_type=shape["tee_type"],
        machine_type=shape["machine_type"],
        slots=slots,
        control_slice_oom_kills=memory_events(control_slice).get("oom_kill"),
        control_cpu_use=overhead.control_cpu_use(
            samples, ss.cpuset_cpus(row["control_cpus"])
        ),
        conmon=conmon_processes(slot_ids, proc_root),
        environment=environment,
        member_version=member_version,
        oci_runtime=oci_runtime,
        runsc=runsc_processes(slot_ids, proc_root) if gvisor else None,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--duration", type=float, default=600.0)
    parser.add_argument("--interval", type=float, default=1.0)
    # The member's session version and runtime (the claim's).
    parser.add_argument("--member-version", type=int, choices=(1, 2), default=2)
    parser.add_argument(
        "--oci-runtime", choices=ss.OCI_RUNTIMES, default=ss.RUNC_RUNTIME
    )
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("measure_slot_overhead.py runs as root", file=sys.stderr)
        return 2
    record = asyncio.run(
        measure(
            Host(),
            duration=args.duration,
            interval=args.interval,
            member_version=args.member_version,
            oci_runtime=args.oci_runtime,
        )
    )
    args.out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    passed = bool(record["decision"] and record["decision"]["passed"])
    count = record["decision"]["slot_count"] if record["decision"] else None
    print(
        json.dumps(
            {
                "passed": passed,
                "inconclusive": record["inconclusive"],
                "slot_count": count,
            }
        )
    )
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())

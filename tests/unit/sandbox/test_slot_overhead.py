"""The measurement gate: SLOT_CONTROL_BYTES, SLOT_EGRESS_BYTES and the control-CPU
budget, decided on a record of a dev build with every slot live. The live run is the dev build's;
here the decision and the driver's readers run over crafted records and a fake ``/proc``.
Function-based tests.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from chutes_sandbox import overhead, resources
from chutes_sandbox.host import CommandResult, Host
from chutes_sandbox_common import sandbox_session as ss

REPO = Path(__file__).resolve().parents[3]
TOOL = REPO / "src/chutes-sandbox/tools/measure_slot_overhead.py"


def _tool():
    spec = importlib.util.spec_from_file_location("_k8_measure_slot_overhead", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MACHINES = {"tdx": "c3-standard-8", "sev-snp": "n2d-standard-32"}
GIB = 1024**3
# Nominal memory, and MemTotal at the planned 97.5% of it.
NOMINAL = {"tdx": 32 * GIB, "sev-snp": 128 * GIB}
PLANNED_MEM = {tee: nominal * 975 // 1000 for tee, nominal in NOMINAL.items()}
# The planned per-VM figures (small, medium, large) and slots_max, which is never live.
PER_VM = {"tdx": (22, 5, 2), "sev-snp": (102, 25, 10)}
# Member v2's small-slot counts at the fixtures' MemTotal (the egress refit).
PER_VM_V2 = {"tdx": 17, "sev-snp": 81}  # refitted
FULL_SMALL = {"tdx": 23, "sev-snp": 105}  # at MemTotal 100% of nominal


# The member's dirty limits as the claim sets them (chutes_sandbox.resources).
DIRTY = dict(resources.DIRTY_SYSCTLS)


def _record(
    tee="tdx",
    *,
    sandboxd=50 * 1024**2,
    egress=30 * 1024**2,
    oom_kills=0,
    slice_kills=0,
    use=0.4,
    slots=None,
    classes=None,
    mem_total=None,
    samples=120,
    conmon=(),
    environment=None,
    slot_high="max",
    slot_kills=0,
):
    """A record with ``slots`` small slots (default: the planned figure) or the ``classes``
    mix, at MemTotal ``mem_total`` (default: the planned 97.5%)."""
    if classes is None:
        count = PER_VM[tee][0] if slots is None else slots
        classes = {"small": count}
    names = [name for name, count in classes.items() for _ in range(count)]
    return overhead.measurement(
        tee_type=tee,
        machine_type=MACHINES[tee],
        slots=[
            {
                "sandbox_id": f"slot-{n}",
                "slot_class": name,
                "sandboxd_unit": f"chutes-sandboxd@slot-{n}.service",
                "sandboxd_anon_bytes": sandboxd,
                "sandboxd_oom_kills": oom_kills,
                "sandboxd_max_events": 3,
                # its page cache fills its unit to the limit: reported, never gated
                "sandboxd_peak_bytes": ss.SLOT_CONTROL_BYTES_V2,
                "egress_peak_bytes": egress,
                # The slot's own memory.high and OOM kills
                "slot_memory_high": slot_high,
                "slot_oom_kills": slot_kills,
            }
            for n, name in enumerate(names)
        ],
        control_slice_oom_kills=slice_kills,
        control_cpu_use=[use] * samples,
        conmon=list(conmon),
        environment=(
            {
                "kernel": "test",
                "mem_total_bytes": PLANNED_MEM[tee] if mem_total is None else mem_total,
                "scratch_total_bytes": ss.SHAPES_V4[(tee, MACHINES[tee])][
                    "scratch_min_bytes"
                ],
                **DIRTY,
            }
            if environment is None
            else environment
        ),
    )


def test_a_member_within_every_planned_value_passes():
    record = _record()
    assert record["inconclusive"] is None
    decision = record["decision"]
    assert decision["passed"] is True
    assert decision["slot_control_bytes"] == {
        "measured_max": 50 * 1024**2,
        "planned": ss.SLOT_CONTROL_BYTES,
        "oom_kills": 0,
        "control_slice_oom_kills": 0,
        "peak_max": ss.SLOT_CONTROL_BYTES_V2,
        "max_events": 3 * 22,
        "fits": True,
    }
    assert decision["slot_egress_bytes"]["planned"] == ss.SLOT_EGRESS_BYTES
    assert decision["slot_memory"] == {
        "memory_high": ["max"],
        "oom_kills": 0,
        "dirty": DIRTY,
        "planned_dirty": DIRTY,
        "fits": True,
    }
    assert decision["control_cpu"]["widen_to"] is None
    assert decision["slot_count"] == {
        "measured": 22,
        "classes": {"small": 22},
        "admitted": 22,
        "planned": 22,
        "planned_class": "small",
        "mem_total_bytes": PLANNED_MEM["tdx"],
        "fits": True,
    }
    assert ss.SLOT_OVERHEAD_BYTES == ss.SLOT_CONTROL_BYTES + ss.SLOT_EGRESS_BYTES


@pytest.mark.parametrize(
    ("changes", "failing"),
    [
        ({"sandboxd": ss.SLOT_CONTROL_BYTES + 1}, "slot_control_bytes"),
        ({"egress": ss.SLOT_EGRESS_BYTES + 1}, "slot_egress_bytes"),
        # A sandboxd killed inside its unit, or anything in the control slice, fails whatever its
        # anon memory
        ({"oom_kills": 1}, "slot_control_bytes"),
        ({"slice_kills": 1}, "slot_control_bytes"),
    ],
)
def test_a_slot_over_its_planned_memory_fails_the_gate(changes, failing):
    decision = _record(**changes)["decision"]
    assert decision["passed"] is False
    assert decision[failing]["fits"] is False


@pytest.mark.parametrize(
    "changes",
    [
        # the earlier throttle: 7/8 of the small class
        {"slot_high": "939524096"},
        # a write (or page-cache) kill in a slot under the run's load
        {"slot_kills": 1},
        # the kernel's default ratios, not the member's limits
        {"environment": None, "dirty": {"dirty_bytes": 0, "dirty_background_bytes": 0}},
    ],
    ids=["memory_high_below_max", "a_slot_oom_kill", "dirty_limits_not_in_force"],
)
def test_a_slot_throttled_killed_or_without_the_dirty_limits_fails_the_gate(
    changes,
):
    """memory.max is every slot's only memory bound, no slot is OOM-killed under the load, and the
    member's dirty limits are in force."""
    changes = dict(changes)
    dirty = changes.pop("dirty", None)
    record = _record(**changes)
    if dirty is not None:
        record = overhead.measurement(
            tee_type=record["tee_type"],
            machine_type=record["machine_type"],
            slots=record["slots"],
            control_slice_oom_kills=record["control_slice_oom_kills"],
            control_cpu_use=record["control_cpu_use"],
            conmon=record["conmon"],
            environment={**record["environment"], **dirty},
        )
    decision = record["decision"]
    assert record["inconclusive"] is None
    assert decision["slot_memory"]["fits"] is False
    assert decision["passed"] is False
    for other in ("slot_control_bytes", "slot_egress_bytes", "control_cpu"):
        assert decision[other]["fits"] is True


@pytest.mark.parametrize(
    ("tee", "widened"),
    [
        ("sev-snp", {"control_cpus": "0-3", "app_cpus": "4-31", "slots_max": 112}),
        ("tdx", {"control_cpus": "0-1", "app_cpus": "2-7", "slots_max": 24}),
    ],
)
def test_control_cpus_over_seventy_percent_at_p95_widen_the_row(tee, widened):
    """p95 over 70% widens SNP to 0-3 (112 slots), TDX to 0-1 (24)."""
    use = [0.5] * 94 + [0.9] * 6  # p95 is 0.9
    base = _record(tee)
    record = overhead.measurement(
        tee_type=tee,
        machine_type=MACHINES[tee],
        slots=base["slots"],
        control_slice_oom_kills=0,
        control_cpu_use=use,
        conmon=[],
        environment=base["environment"],
    )
    decision = record["decision"]
    assert decision["control_cpu"]["p95"] == 0.9
    assert decision["control_cpu"]["fits"] is False
    assert decision["control_cpu"]["widen_to"] == widened
    assert decision["passed"] is False
    # the widened rows keep slots_max = 4 x app CPUs
    low, high = (int(part) for part in widened["app_cpus"].split("-"))
    assert widened["slots_max"] == 4 * (high - low + 1)
    within = [0.5] * 95 + [0.9] * 5  # p95 is 0.5
    assert overhead.percentile(within, 95) == 0.5


@pytest.mark.parametrize(
    "changes",
    [
        {"slots": 23},
        {"slots": 0},
        {"samples": 10},
        {"sandboxd": 0},
        {"oom_kills": None},
        {"slice_kills": None},
        {"environment": {"kernel": "test", **DIRTY}},
        {"environment": {"mem_total_bytes": 1, "scratch_total_bytes": "1", **DIRTY}},
        {"slot_kills": None},
        {"slot_high": None},
        {"environment": {"kernel": "test"}},
        {"classes": {"tiny": 22}},
        {"classes": {None: 22}},
    ],
    ids=[
        "more_slots_than_the_table_admits",
        "no_slot",
        "too_few_samples",
        "no_anon",
        "no_oom_kills",
        "no_control_slice_oom_kills",
        "no_mem_total_or_scratch",
        "scratch_not_an_int",
        "no_slot_oom_kills",
        "no_slot_memory_high",
        "no_dirty_limits",
        "a_class_the_shape_does_not_offer",
        "no_class",
    ],
)
def test_an_incomplete_measurement_is_inconclusive(changes):
    record = _record(**changes)
    assert record["decision"] is None
    assert record["inconclusive"].startswith("inconclusive")


# every slot live: the count the slot table admits, not slots_max -----------------------------


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_the_planned_figures_are_the_spec_per_vm_figures(tee):
    """At MemTotal 97.5% of nominal the slot table admits small 22, medium 5, large 2 on TDX
    c3-standard-8 and 102, 25, 10 on SEV-SNP n2d-standard-32; at 100% it admits 23 and 105 small.
    slots_max (28, 120) is never admitted."""
    machine = MACHINES[tee]
    row = ss.SHAPES_V4[(tee, machine)]
    assert overhead.planned_mem_total_bytes(tee, machine) == PLANNED_MEM[tee]
    assert (
        tuple(
            overhead.planned_slots(tee, machine, name)
            for name in ("small", "medium", "large")
        )
        == PER_VM[tee]
    )
    assert overhead.planned_slots(tee, machine) == PER_VM[tee][0]
    full = overhead.admitted_slots(
        row,
        {"small": 1},
        mem_total_bytes=NOMINAL[tee],
        scratch_total_bytes=row["scratch_min_bytes"],
    )
    assert full == FULL_SMALL[tee] < row["slots_max"]


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_a_live_slots_max_record_is_inconclusive(tee):
    """An earlier gate wanted slots_max live, which the slot table never admits; such a record
    claims more slots than the member can hold."""
    record = _record(tee, slots=ss.SHAPES_V4[(tee, MACHINES[tee])]["slots_max"])
    assert record["decision"] is None
    assert "more than the" in record["inconclusive"]


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_the_gate_measures_at_the_count_the_slot_table_admits(tee):
    """At the planned MemTotal every admitted slot is the planned figure; at 100% of nominal
    the table admits one to three more, and the gate passes with those live and records it.
    """
    planned = PER_VM[tee][0]
    at_plan = _record(tee)["decision"]
    assert at_plan["passed"] is True
    assert at_plan["slot_count"]["measured"] == planned
    full = _record(tee, slots=FULL_SMALL[tee], mem_total=NOMINAL[tee])["decision"]
    assert full["passed"] is True
    assert full["slot_count"] == {
        "measured": FULL_SMALL[tee],
        "classes": {"small": FULL_SMALL[tee]},
        "admitted": FULL_SMALL[tee],
        "planned": planned,
        "planned_class": "small",
        "mem_total_bytes": NOMINAL[tee],
        "fits": True,
    }


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_a_slot_the_table_admits_that_is_not_live_fails_the_gate(tee):
    """Every slot the table admits is live: at 100% of nominal the planned figure alone is
    short of what the member holds."""
    decision = _record(tee, slots=PER_VM[tee][0], mem_total=NOMINAL[tee])["decision"]
    assert decision["slot_count"]["measured"] == PER_VM[tee][0]
    assert decision["slot_count"]["admitted"] == FULL_SMALL[tee]
    assert decision["slot_count"]["fits"] is False
    assert decision["passed"] is False


@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
def test_a_count_below_the_planned_figure_fails_the_gate(tee):
    """Below the planned figure the gate fails: fewer slots live than planned, or a member whose
    MemTotal admits fewer than planned with all of them live."""
    planned = PER_VM[tee][0]
    short = _record(tee, slots=planned - 1)["decision"]
    assert short["slot_count"]["fits"] is False and short["passed"] is False
    row = ss.SHAPES_V4[(tee, MACHINES[tee])]
    low_memory = row["reserved_memory_bytes"] + (planned - 1) * GIB + GIB // 2
    low = _record(tee, slots=planned - 1, mem_total=low_memory)["decision"]
    assert low["slot_count"]["admitted"] == planned - 1
    assert low["slot_count"]["measured"] == planned - 1
    assert low["slot_count"]["fits"] is False
    assert low["passed"] is False


def test_a_class_mix_is_measured_at_the_count_the_table_admits_for_it():
    """The admitted count follows the measured mix: one medium slot takes four small slots'
    memory. On SEV-SNP at 100% of nominal one medium and 101 small fill the table (102, the
    planned figure); on TDX one medium and 19 small fill it at 20, below the planned 22.
    """
    snp = _record(
        "sev-snp", classes={"medium": 1, "small": 101}, mem_total=NOMINAL["sev-snp"]
    )
    assert snp["decision"]["slot_count"]["admitted"] == 102
    assert snp["decision"]["slot_count"]["classes"] == {"medium": 1, "small": 101}
    assert snp["decision"]["passed"] is True
    shy = _record(
        "sev-snp", classes={"medium": 1, "small": 100}, mem_total=NOMINAL["sev-snp"]
    )
    assert shy["decision"]["slot_count"]["fits"] is False
    tdx = _record("tdx", classes={"medium": 1, "small": 19}, mem_total=NOMINAL["tdx"])
    assert tdx["decision"]["slot_count"]["admitted"] == 20
    assert tdx["decision"]["slot_count"]["planned"] == 22
    assert tdx["decision"]["passed"] is False
    over = _record("tdx", classes={"large": 3}, mem_total=NOMINAL["tdx"])
    assert over["decision"] is None and "more than the" in over["inconclusive"]


def test_a_slots_class_is_its_cgroups_memory_max():
    for name, policy in ss.RUNTIME_POLICIES_V3.items():
        assert overhead.slot_class_of(f"{policy['app']['memory_bytes']}\n") == name
    assert overhead.slot_class_of("max\n") is None
    assert overhead.slot_class_of("1073741823") is None


def test_an_isolated_shape_is_not_measured():
    with pytest.raises(ValueError, match="not a shared shape"):
        overhead.decide({**_record(), "machine_type": "c3-standard-4"})
    with pytest.raises(ValueError, match="slot-overhead"):
        overhead.decide({**_record(), "schema": "other"})


def test_a_conmon_charged_outside_its_slot_fails_and_one_in_its_slot_is_fine():
    slot = overhead.classify_conmon(
        "/chutes-sandboxes/slot-1/libpod-conmon-abc", ["slot-0", "slot-1"]
    )
    assert slot["charged_to"] == "slot" and slot["sandbox_id"] == "slot-1"
    unit = overhead.classify_conmon(
        "/chutes.slice/chutes-control.slice/chutes-sandboxd@slot-0.service",
        ["slot-0"],
    )
    assert unit["charged_to"] == "sandboxd"
    elsewhere = overhead.classify_conmon("/system.slice/podman.service", ["slot-0"])
    assert elsewhere["charged_to"] == "elsewhere"
    assert _record(conmon=[slot, unit])["decision"]["passed"] is True
    decision = _record(conmon=[slot, elsewhere])["decision"]
    assert decision["passed"] is False and decision["conmon_outside"] == [elsewhere]


def test_proc_stat_samples_give_the_control_cpus_use():
    first = overhead.parse_proc_stat(
        "cpu  10 0 10 80 0 0 0 0 0 0\n"
        "cpu0 100 0 0 900 0 0 0 0 0 0\n"
        "cpu1 0 0 0 1000 0 0 0 0 0 0\n"
        "intr 1 2 3\n"
    )
    assert first == {0: (100, 1000), 1: (0, 1000)}
    second = {0: (190, 1100), 1: (100, 1100)}
    assert overhead.control_cpu_use([first, second], [0]) == [0.9]
    assert overhead.control_cpu_use([first, second], [0, 1]) == [0.95]
    assert overhead.control_cpu_use([first, first], [0]) == []


@pytest.mark.asyncio
async def test_the_driver_reads_the_slots_peaks_and_conmon(tmp_path):
    tool = _tool()
    cgroup = tmp_path / "cgroup"
    proc = tmp_path / "proc"
    for unit, peak in (
        ("chutes-sandboxd@a.service", "1000"),
        ("chutes-sandbox-egress@a.service", "2000"),
    ):
        (cgroup / "chutes.slice" / unit).mkdir(parents=True)
        (cgroup / "chutes.slice" / unit / "memory.peak").write_text(peak + "\n")
    unit = cgroup / "chutes.slice" / "chutes-sandboxd@a.service"
    (unit / "memory.events").write_text(
        "low 0\nhigh 0\nmax 10664\noom 1\noom_kill 1\noom_group_kill 0\n"
    )
    (unit / "memory.stat").write_text("anon 145752064\nfile 98566144\nshmem 0\n")
    for pid, comm, path in (
        (10, "conmon", "/chutes-sandboxes/a/conmon"),
        (11, "python3", "/chutes.slice/x.service"),
        (12, "conmon", "/system.slice/elsewhere.service"),
    ):
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "comm").write_text(comm + "\n")
        (proc / str(pid) / "cgroup").write_text(f"0::{path}\n")
    (proc / "self").mkdir()

    async def runner(argv, timeout=None, input=None):
        if argv[:2] == ["systemctl", "list-units"]:
            # A slot started from a prepared unit is listed by its token
            assert "chutes-sandboxd-warm@*.service" in argv
            return CommandResult(
                0,
                "chutes-sandboxd@a.service loaded active running x\n"
                "chutes-sandboxd-warm@slot-3-0.service loaded active running x\n"
                "chutes-sandboxd@b.service loaded active running x\n",
                "",
            )
        if argv[:2] == ["systemctl", "show"]:
            return CommandResult(0, f"/chutes.slice/{argv[-1]}\n", "")
        return CommandResult(1, "", "unexpected")

    host = Host(runner=runner)
    assert await tool.live_slots(host) == [
        ("a", "chutes-sandboxd@a.service"),
        ("b", "chutes-sandboxd@b.service"),
        ("slot-3-0", "chutes-sandboxd-warm@slot-3-0.service"),
    ]
    assert await tool.unit_peak(host, "chutes-sandboxd@a.service", cgroup) == 1000
    assert tool.memory_events(unit)["oom_kill"] == 1
    assert tool.memory_events(unit)["max"] == 10664
    assert tool.anon_bytes(unit) == 145752064
    assert await tool.unit_peak(host, "chutes-sandbox-egress@a.service", cgroup) == 2000
    found = tool.conmon_processes(["a"], proc)
    assert [(item["pid"], item["charged_to"]) for item in found] == [
        (10, "slot"),
        (12, "elsewhere"),
    ]


def test_the_driver_needs_root(tmp_path, monkeypatch, capsys):
    tool = _tool()
    monkeypatch.setattr(tool.os, "geteuid", lambda: 1000)
    assert tool.main(["--out", str(tmp_path / "r.json")]) == 2
    assert "root" in capsys.readouterr().err


@pytest.mark.asyncio
@pytest.mark.parametrize("member_version", [1, 2])
@pytest.mark.parametrize("tee", ["tdx", "sev-snp"])
async def test_the_driver_records_each_slots_class_the_memtotal_and_the_scratch(
    tmp_path, monkeypatch, tee, member_version
):
    """The live driver over a fake shared TD (its measured shapes, MemTotal at about 97.5% of
    nominal and its scratch): every slot the table admits live, each slot's class read from its
    cgroup's memory.max, and the member's MemTotal and scratch size in the record. The gate passes
    at the planned figure and names the count it measured. A member v2 (every claim)
    admits member v2's count (17 on TDX, 81 on SEV-SNP)."""
    from .member_fakes import MEM_TOTAL, SCRATCH_TOTAL, MemberTD

    tool = _tool()
    td = MemberTD(tmp_path / "td", tee=tee)
    cgroup = td.paths.cgroup_root
    count = PER_VM[tee][0] if member_version == 1 else PER_VM_V2[tee]
    ids = [f"slot-{n:03d}" for n in range(count)]
    # The last slot was started from a prepared unit, keyed by its token
    units = {
        sandbox_id: f"chutes-sandboxd@{sandbox_id}.service" for sandbox_id in ids[:-1]
    }
    units[ids[-1]] = f"chutes-sandboxd-warm@{ids[-1]}.service"
    for sandbox_id in ids:
        slot = cgroup / "chutes-sandboxes" / sandbox_id
        slot.mkdir(parents=True)
        (slot / "memory.max").write_text("1073741824\n")
        # No throttle below memory.max; its page cache met memory.max, nothing killed
        (slot / "memory.high").write_text("max\n")
        (slot / "memory.events").write_text(
            "low 0\nhigh 0\nmax 120\noom 0\noom_kill 0\n"
        )
        for unit, peak in (
            (units[sandbox_id], str(ss.SLOT_CONTROL_BYTES_V2)),
            (f"chutes-sandbox-egress@{sandbox_id}.service", "2000"),
        ):
            (cgroup / "chutes.slice" / unit).mkdir(parents=True)
            (cgroup / "chutes.slice" / unit / "memory.peak").write_text(peak + "\n")
        (cgroup / "chutes.slice" / units[sandbox_id] / "memory.events").write_text(
            "max 7\noom 0\noom_kill 0\n"
        )
        (cgroup / "chutes.slice" / units[sandbox_id] / "memory.stat").write_text(
            "anon 1000\nfile 5000\n"
        )
    (cgroup / "chutes.slice" / "chutes-control.slice").mkdir(parents=True)
    (cgroup / "chutes.slice" / "chutes-control.slice" / "memory.events").write_text(
        "max 7\noom 0\noom_kill 0\n"
    )
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "sys/vm").mkdir(parents=True)
    for name, value in DIRTY.items():
        (proc / "sys/vm" / name).write_text(f"{value}\n")

    async def runner(argv, timeout=None, input=None):
        if argv[:2] == ["systemctl", "list-units"]:
            lines = "".join(
                f"{units[sandbox_id]} loaded active running x\n" for sandbox_id in ids
            )
            return CommandResult(0, lines, "")
        if argv[:2] == ["systemctl", "show"]:
            return CommandResult(0, f"/chutes.slice/{argv[-1]}\n", "")
        return CommandResult(1, "", "unexpected")

    seen = []

    async def samples(duration, interval, proc_root, tasks=None, on_sample=None):
        # one sandboxd's anon peaks between samples: the record keeps the most seen
        first = cgroup / "chutes.slice" / units[ids[0]] / "memory.stat"
        first.write_text("anon 2000\n")
        on_sample()
        first.write_text("anon 1000\n")
        on_sample()
        seen.append(True)
        return [{0: (n, 10 * n), 1: (n, 10 * n)} for n in range(1, 80)]

    monkeypatch.setattr(tool, "sample_cpu", samples)
    host = Host(
        paths=td.paths,
        runner=runner,
        cpu_count=lambda: td.cpus,
        statvfs=td._statvfs,
    )
    record = await tool.measure(
        host,
        duration=1,
        interval=1,
        proc_root=proc,
        member_version=member_version,
        oci_runtime="runc",
    )
    assert record["inconclusive"] is None, record["inconclusive"]
    assert record["member_version"] == member_version
    assert {slot["slot_class"] for slot in record["slots"]} == {"small"}
    by_key = {slot["sandbox_id"]: slot for slot in record["slots"]}
    assert by_key[ids[-1]]["sandboxd_unit"] == units[ids[-1]]
    assert by_key[ids[0]]["sandboxd_anon_bytes"] == 2000
    assert by_key[ids[1]]["sandboxd_anon_bytes"] == 1000
    assert {slot["sandboxd_oom_kills"] for slot in record["slots"]} == {0}
    assert record["control_slice_oom_kills"] == 0
    assert record["decision"]["slot_control_bytes"]["peak_max"] == (
        ss.SLOT_CONTROL_BYTES_V2
    )
    assert record["environment"]["mem_total_bytes"] == MEM_TOTAL[tee]
    assert record["environment"]["scratch_total_bytes"] == SCRATCH_TOTAL[tee]
    assert {record["environment"][name] for name in DIRTY} == set(DIRTY.values())
    assert {slot["slot_memory_high"] for slot in record["slots"]} == {"max"}
    assert {slot["slot_oom_kills"] for slot in record["slots"]} == {0}
    decision = record["decision"]
    assert decision["slot_count"]["measured"] == count
    assert decision["slot_count"]["admitted"] == count
    assert decision["slot_count"]["planned"] == count
    assert decision["passed"] is True
    # one slot short of what the table admits fails the gate
    ids.pop()
    short = await tool.measure(
        host,
        duration=1,
        interval=1,
        proc_root=proc,
        member_version=member_version,
        oci_runtime="runc",
    )
    assert short["decision"]["slot_count"]["measured"] == count - 1
    assert short["decision"]["passed"] is False
    # A sandboxd killed inside its unit fails the gate, its peak and anon within the cap
    ids.append(units_last := list(units)[-1])
    assert units_last == ids[-1]
    (cgroup / "chutes.slice" / units[ids[2]] / "memory.events").write_text(
        "max 9\noom 1\noom_kill 1\n"
    )
    killed = await tool.measure(
        host,
        duration=1,
        interval=1,
        proc_root=proc,
        member_version=member_version,
        oci_runtime="runc",
    )
    assert killed["decision"]["slot_count"]["fits"] is True
    assert killed["decision"]["slot_control_bytes"]["oom_kills"] == 1
    assert killed["decision"]["slot_control_bytes"]["fits"] is False
    assert killed["decision"]["passed"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("key", "running", "inspected"),
    [
        ("sbx-cold", "sbx-sbx-cold\n", "sbx-sbx-cold"),
        # A slot started from a prepared unit, keyed by its token, renamed its container
        ("slot-3-0", "sbx-sandbox-9\n", "sbx-sandbox-9"),
    ],
)
async def test_a_slots_sentry_is_its_running_container_cold_or_prepared(
    key, running, inspected
):
    from types import SimpleNamespace

    tool = _tool()
    calls = []

    class Podman:
        async def run(self, *argv):
            calls.append(argv)
            if argv[0] == "ps":
                return SimpleNamespace(rc=0, stdout=running.encode())
            return SimpleNamespace(rc=0, stdout=b"4242\n")

    host = SimpleNamespace(podman=lambda found, mode: Podman())
    assert await tool.sentry_pid(host, key) == 4242
    assert calls[-1][-1] == inspected

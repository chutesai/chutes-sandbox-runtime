"""The gVisor runtime file as the agent and sandboxd read it, podman's runtime flags, a gVisor
slot's create argv and read-back, the tmpfs mask form, and the no-core-dump check before a create.
Function-based tests on ``fakes.FakeTD``.
"""

from __future__ import annotations

import json
import os
import posixpath
import sqlite3
from pathlib import Path

import pytest
from chutes_agent.workload_masks import tmpfs_mask_destinations, workload_mask_args
from chutes_sandbox import container, storage
from chutes_sandbox.errors import ReadbackMismatch, SessionFailed
from chutes_sandbox.resources import Slot
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import oci_runtime
from chutes_sandboxd.gvisor_probe import oci_masks
from chutes_sandboxd.podman import FORBIDDEN_ARGUMENTS, Podman

from .fakes import IMAGE_CONFIG, MIRROR, FakeTD, payload
from .gvisor_fakes import install_runtime, runtime_document

SANDBOX_ID = "3f1d2c4b-5a6e-4f70-8a9b-0c1d2e3f4a5b"
PROCESS = {"user": None, "workdir": None, "env": {}}
SMALL = ss.RUNTIME_POLICIES_V3["small"]
# podman 5.7.0's state database in a store's root (measured).
STATE_DB = "db.sql"
PODMAN_CREATE = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "fixtures"
        / "sandbox_podman_create_v1.json"
    ).read_text()
)


def _reference() -> str:
    return f"{MIRROR}/sandbox/library/python@{payload()['image']['manifest_digest']}"


def _sysfs(root) -> None:
    """A guest sysfs with a few of the masked directories, a colon-named PCI root and the ACPI
    tree (``/sys/devices/pnp0`` and ``/sys/firmware`` absent)."""
    for path in (
        "bus/pci/devices",
        "block",
        "class/block",
        "dev",
        "bus/virtio",
        "class/rtc",
        "bus/pnp",
        "bus/acpi",
        "devices/pci0000:00",
        "devices/LNXSYSTM:00",
    ):
        (root / path).mkdir(parents=True, exist_ok=True)


def _gvisor_slot(td: FakeTD, runtime) -> container.GvisorSlot:
    return container.GvisorSlot(
        runtime,
        str(storage.slot_tmp_dir(td.host, SANDBOX_ID)),
        td.paths.gvisor_helper_dir,
    )


# the runtime file ---------------------------------------------------------------------------


def test_the_runtime_file_loads_once_and_binds_to_a_signed_digest(tmp_path):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    raw = td.paths.oci_runtime_gvisor.read_bytes()
    assert runtime.config_sha256 == ss.sha256_hex(raw)
    assert runtime.release == "release-20261116.0"
    assert runtime.flags == ss.GVISOR_FLAGS
    # parsed once per process: a later change of the file is not read again
    assert oci_runtime.load_runtime(td.paths.oci_runtime_gvisor) is runtime
    assert (
        oci_runtime.load_runtime(
            td.paths.oci_runtime_gvisor, expect_sha256=ss.sha256_hex(raw)
        )
        is runtime
    )
    with pytest.raises(oci_runtime.RuntimeRefused, match="signed document"):
        oci_runtime.load_runtime(td.paths.oci_runtime_gvisor, expect_sha256="0" * 64)
    oci_runtime.forget_loaded()


@pytest.mark.parametrize(
    "change",
    [
        {"flags": ["--platform=systrap", "--network=host", "--overlay2=none"]},
        {"name": "runc"},
        {"schema": "chutes.sandbox-oci-runtime.v2"},
        {"binaries_extra": True},
    ],
)
def test_a_runtime_file_that_does_not_check_is_refused(tmp_path, change):
    td = FakeTD(tmp_path)
    document = runtime_document("1" * 64, "2" * 64)
    if change.pop("binaries_extra", False):
        document["binaries"]["gvisor-bin/runsc-fd-parking"] = "3" * 64
    document.update(change)
    td._write(td.paths.oci_runtime_gvisor, ss.canonical(document))
    oci_runtime.forget_loaded()
    with pytest.raises(oci_runtime.RuntimeRefused):
        oci_runtime.load_runtime(td.paths.oci_runtime_gvisor)
    oci_runtime.forget_loaded()


def test_a_runtime_file_that_is_not_canonical_or_absent_is_refused(tmp_path):
    td = FakeTD(tmp_path)
    assert not oci_runtime.runtime_present(td.paths.oci_runtime_gvisor)
    oci_runtime.forget_loaded()
    with pytest.raises(oci_runtime.RuntimeRefused, match="unreadable"):
        oci_runtime.load_runtime(td.paths.oci_runtime_gvisor)
    document = runtime_document("1" * 64, "2" * 64)
    td._write(td.paths.oci_runtime_gvisor, json.dumps(document, indent=1))
    with pytest.raises(oci_runtime.RuntimeRefused, match="canonical"):
        oci_runtime.load_runtime(td.paths.oci_runtime_gvisor)
    oci_runtime.forget_loaded()


def test_the_exec_pid_records_are_read_from_the_exec_sessions(tmp_path):
    # podman's exec session directories are named by 64 lowercase hex digits
    userdata = tmp_path / "userdata"
    for name, text in (("a", "3\n"), ("b", "17"), ("c", ""), ("d", "x1")):
        (userdata / (name * 64)).mkdir(parents=True)
        (userdata / (name * 64) / oci_runtime.INTERNAL_PID_FILE).write_text(text)
    (userdata / ("e" * 64)).mkdir()  # an exec whose record is not written yet
    (userdata / "config.json").write_text("{}")
    assert oci_runtime.exec_pid_records(userdata) == {"a" * 64: 3, "b" * 64: 17}
    assert oci_runtime.exec_pid_records(tmp_path / "gone") == {}


# podman -------------------------------------------------------------------------------------


def test_every_podman_call_of_a_gvisor_slot_carries_the_runtimes_flags(tmp_path):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    gvisor = Podman(SANDBOX_ID, "scratch", runtime=runtime)
    runc = Podman(SANDBOX_ID, "scratch")
    wanted = [
        "--runtime=runsc",
        "--runtime-flag=platform=systrap",
        "--runtime-flag=network=host",
        "--runtime-flag=oci-seccomp",
        "--runtime-flag=overlay2=none",
    ]
    for command in (("create", "x"), ("start", "x"), ("exec", "x"), ("rm", "x")):
        argv = gvisor.argv(*command)
        flags = argv[1 : argv.index(command[0])]
        assert flags[-len(wanted) :] == wanted
        assert not any(a.startswith("--runtime") for a in runc.argv(*command))
    assert gvisor.runsc("ps", "cid") == [
        "/usr/local/bin/runsc",
        "--root=/var/run/runsc",
        *ss.GVISOR_FLAGS,
        "ps",
        "cid",
    ]
    with pytest.raises(ValueError):
        runc.runsc("ps", "cid")


@pytest.mark.parametrize(
    "argument", ["--runtime=runc", "--runtime", "--runtime-flag=network=sandbox"]
)
def test_a_runtime_argument_is_never_passed_to_podman(argument):
    assert (
        "--runtime" in FORBIDDEN_ARGUMENTS and "--runtime-flag" in FORBIDDEN_ARGUMENTS
    )
    with pytest.raises(ValueError):
        Podman(SANDBOX_ID, "scratch").argv("create", argument)


# masks ------------------------------------------------------------------------------


def test_the_default_mask_form_is_unchanged(tmp_path):
    """Container rental's and runc slots' masks are byte for byte as before the tmpfs form."""
    _sysfs(tmp_path)
    default = workload_mask_args("cpu", sys_root=str(tmp_path))
    assert default == workload_mask_args("cpu", sys_root=str(tmp_path), form="mask")
    assert default == [
        "--security-opt=mask=/proc/bus/pci:/proc/driver/rtc:/proc/partitions:/sys/block:"
        "/sys/bus/acpi:/sys/bus/pci:/sys/bus/pnp:/sys/bus/virtio:/sys/class/block:"
        "/sys/class/rtc:/sys/dev:/sys/devices/pnp0:/sys/firmware",
        "--mount=type=tmpfs,destination=/sys/devices/LNXSYSTM:00,ro=true,notmpcopyup",
        "--mount=type=tmpfs,destination=/sys/devices/pci0000:00,ro=true,notmpcopyup",
    ]
    assert workload_mask_args("gpu", sys_root=str(tmp_path), form="tmpfs") == []


def test_the_tmpfs_form_mounts_every_existing_sys_mask_and_no_proc_one(tmp_path):
    _sysfs(tmp_path)
    masks = workload_mask_args("cpu", sys_root=str(tmp_path), form="tmpfs")
    assert all(m.startswith("--mount=type=tmpfs,destination=/sys/") for m in masks)
    assert all(m.endswith(",ro=true,notmpcopyup") for m in masks)
    assert tmpfs_mask_destinations(masks) == [
        "/sys/block",
        "/sys/bus/acpi",
        "/sys/bus/pci",
        "/sys/bus/pnp",
        "/sys/bus/virtio",
        "/sys/class/block",
        "/sys/class/rtc",
        "/sys/dev",
        "/sys/devices/LNXSYSTM:00",
        "/sys/devices/pci0000:00",
    ]
    assert container.mask_destinations(masks) == tmpfs_mask_destinations(masks)


def test_the_tmpfs_form_refuses_a_mask_path_that_is_a_file(tmp_path):
    _sysfs(tmp_path)
    (tmp_path / "firmware").write_text("not a directory")
    with pytest.raises(ValueError, match="not a directory"):
        workload_mask_args("cpu", sys_root=str(tmp_path), form="tmpfs")
    with pytest.raises(ValueError):
        workload_mask_args("cpu", sys_root=str(tmp_path), form="bind")


# create -----------------------------------------------------------------------------


def _arguments(td, runtime, *, masks=None, **changes):
    slot = Slot(3, "small", "2", ss.GVISOR_RUNTIME)
    if masks is None:
        _sysfs(td.paths.sys_root)
        masks = container.workload_masks(td.paths.sys_root, form="tmpfs")
    return container.create_arguments(
        SANDBOX_ID,
        _reference(),
        PROCESS,
        SMALL,
        masks,
        slot=slot,
        gvisor=_gvisor_slot(td, runtime),
        **changes,
    )


def _expand(items, lists: dict, text: dict) -> list:
    """The fixture's items with each whole-item placeholder replaced by its list of arguments
    and each in-item placeholder by its text."""
    out = []
    for item in items:
        if item in lists:
            out.extend(lists[item])
            continue
        for placeholder, value in text.items():
            item = item.replace(placeholder, value)
        out.append(item)
    return out


def test_the_gvisor_create_differs_from_the_runc_create_as_the_fixture_says(
    tmp_path,
):
    """``sandbox_podman_create_v1.json``'s ``gvisor_slot``: every argument of a gVisor slot's create
    is the runc create's but for the fixture's deltas, and every podman call of the slot carries its
    global runtime flags."""
    fixture = PODMAN_CREATE["gvisor_slot"]
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    _sysfs(td.paths.sys_root)
    slot = fixture["slot"]
    runc_masks = container.workload_masks(td.paths.sys_root)
    runc = container.create_arguments(
        SANDBOX_ID,
        _reference(),
        PROCESS,
        SMALL,
        runc_masks,
        slot=Slot(slot["index"], slot["slot_class"], slot["cpus"]),
    )
    tmpfs_masks = container.workload_masks(td.paths.sys_root, form="tmpfs")
    gvisor = _arguments(td, runtime, masks=tmpfs_masks)
    lists = {
        fixture["workload_masks_placeholder"]: [
            a for a in runc_masks if a.startswith("--security-opt=mask=")
        ],
        fixture["tmpfs_masks_placeholder"]: [a for a in tmpfs_masks if a not in runc],
    }
    text = {
        fixture["slot_tmp_placeholder"]: str(storage.slot_tmp_dir(td.host, SANDBOX_ID))
    }
    only_runc = [a for a in runc if a not in gvisor]
    only_gvisor = [a for a in gvisor if a not in runc]
    assert only_runc == _expand(fixture["runc_only"], lists, text)
    assert sorted(only_gvisor) == sorted(_expand(fixture["gvisor_only"], lists, text))
    # the tmpfs masks only the gVisor create has: the /sys directories the runc create masks
    assert lists[fixture["tmpfs_masks_placeholder"]] == [
        f"--mount=type=tmpfs,destination={path},ro=true,notmpcopyup"
        for path in (
            "/sys/block",
            "/sys/bus/acpi",
            "/sys/bus/pci",
            "/sys/bus/pnp",
            "/sys/bus/virtio",
            "/sys/class/block",
            "/sys/class/rtc",
            "/sys/dev",
        )
    ]
    assert f"--pids-limit={ss.gvisor_host_pids(1024)}" in fixture["gvisor_only"]
    assert (
        f"--security-opt=seccomp={ss.GVISOR_SECCOMP_PROFILE_PATH}"
        in fixture["gvisor_only"]
    )
    assert not any(a.startswith("--runtime") for a in gvisor)
    argv = Podman(SANDBOX_ID, "scratch", runtime=runtime).argv("create", *gvisor)
    flags = argv[1 : argv.index("create")]
    assert flags[-len(fixture["podman_global_flags"]) :] == (
        fixture["podman_global_flags"]
    )


@pytest.mark.parametrize(
    "bad",
    [
        "--runtime=runsc",
        "--runtime-flag=network=sandbox",
        "--security-opt=mask=/sys/firmware",
        "--mount=type=bind,source=/var/lib/containers/sbx/other/workload-tmp,destination=/tmp",
        "--mount=type=bind,source=/etc/chutes-sandbox/hosts,destination=/tmp,ro=true",
        # podman's init is refused; a second init bind, another init mount, another
        # entrypoint
        "--init",
        "--init-path=/usr/bin/docker-init",
        "--mount=type=bind,source=/etc/chutes-sandbox/bin/busybox,destination=/.chutes-init/sh,ro=true",
        "--mount=type=bind,source=/etc/chutes-sandbox/hosts,destination=/.chutes-init/x,ro=true",
        "--entrypoint=sleep",
        # A mount form the check does not read
        "--rootfs=/",
        "--tmpfs",
    ],
)
def test_a_gvisor_create_refuses_anything_beyond_its_deltas(tmp_path, bad):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    arguments = _arguments(td, runtime)
    index = arguments.index("--image-volume=ignore")
    arguments[index:index] = [bad]
    with pytest.raises(SessionFailed):
        container.check_arguments(arguments, gvisor=_gvisor_slot(td, runtime))


def test_a_gvisor_create_runs_the_workload_init_with_gvisors_command(tmp_path):
    """For gVisor: a gVisor create carries the runc create's init, its one bind (the measured
    busybox at /.chutes-init/sh, read-only) and its entrypoint, with ``GVISOR_INIT_COMMAND``, which
    handles the signals that would end or stop it itself; podman's own --init is still refused."""
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    arguments = _arguments(td, runtime)
    assert arguments.count(container.RUNC_INIT_BIND) == 1
    assert arguments[-4:] == [
        f"--entrypoint={container.RUNC_INIT_DESTINATION}",
        _reference(),
        *container.GVISOR_INIT_COMMAND,
    ]
    assert container.GVISOR_INIT_COMMAND[1].endswith(container.RUNC_INIT_COMMAND[1])
    entry = arguments.index(f"--entrypoint={container.RUNC_INIT_DESTINATION}")
    with pytest.raises(SessionFailed, match="init flags"):
        container.check_arguments(
            [*arguments[:entry], "--init", *arguments[entry:]],
            gvisor=_gvisor_slot(td, runtime),
        )


def test_gvisors_init_handles_every_signal_that_would_end_or_stop_it():
    """gVisor gives PID 1 no protection from a signal it does not handle, so its init traps ``:`` on
    every signal whose default action ends or stops a process and a handler can take: 1 to 31 but
    KILL, STOP (no handler takes them) and CHLD, CONT, URG, WINCH (ignored by default), and the
    real-time 34 to 64; 32 and 33 are glibc's own (its sigaction refuses them).
    """
    import signal

    command = container.GVISOR_INIT_COMMAND[1]
    traps, _, rest = command.partition("; ")
    assert rest == "sleep infinity; exit $?"
    words = traps.split()
    assert words[:2] == ["trap", ":"]
    numbers = sorted(
        int(word) if word.isdigit() else signal.Signals[f"SIG{word}"]
        for word in words[2:]
    )
    default_ignored = {signal.SIGCHLD, signal.SIGCONT, signal.SIGURG, signal.SIGWINCH}
    no_handler = {signal.SIGKILL, signal.SIGSTOP}
    wanted = [
        number
        for number in range(1, 65)
        if number not in default_ignored | no_handler | {32, 33}
    ]
    assert numbers == wanted and len(words[2:]) == len(set(words[2:]))
    assert tuple(words[2:]) == container.GVISOR_INIT_SIGNALS


@pytest.mark.parametrize("change", ["no init bind", "no entrypoint", "two binds"])
def test_a_gvisor_create_without_exactly_its_init_is_refused(tmp_path, change):
    """The argument check holds a gVisor create to exactly one init bind and the init's entrypoint."""
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    arguments = _arguments(td, runtime)
    if change == "no init bind":
        arguments.remove(container.RUNC_INIT_BIND)
    elif change == "no entrypoint":
        arguments.remove(f"--entrypoint={container.RUNC_INIT_DESTINATION}")
    else:
        arguments.insert(
            arguments.index(container.RUNC_INIT_BIND), container.RUNC_INIT_BIND
        )
    with pytest.raises(SessionFailed):
        container.check_arguments(arguments, gvisor=_gvisor_slot(td, runtime))


@pytest.mark.parametrize("drop", ["busybox", "/tmp", "seccomp", "pids"])
def test_a_gvisor_create_without_a_delta_is_refused(tmp_path, drop):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    arguments = _arguments(td, runtime)
    if drop == "busybox":
        arguments = [a for a in arguments if "destination=/.chutes-sandbox" not in a]
    elif drop == "/tmp":
        arguments = [a for a in arguments if not a.endswith("destination=/tmp")]
    elif drop == "seccomp":
        arguments = [
            (
                f"--security-opt=seccomp={container.SECCOMP_PROFILE}"
                if a.startswith("--security-opt=seccomp=")
                else a
            )
            for a in arguments
        ]
    else:
        arguments = [a for a in arguments if not a.startswith("--pids-limit=")]
    with pytest.raises(SessionFailed):
        container.check_arguments(arguments, gvisor=_gvisor_slot(td, runtime))


def test_a_runc_create_refuses_the_gvisor_binds_and_runtime_flags():
    for bad in (
        "--mount=type=bind,source=/etc/chutes-sandbox/bin,"
        "destination=/.chutes-sandbox,ro=true",
        "--mount=type=bind,source=/etc/chutes-sandbox/bin/busybox,"
        "destination=/.chutes-sandbox/busybox,ro=true",
        "--runtime=runsc",
    ):
        arguments = container.create_arguments(
            SANDBOX_ID, _reference(), PROCESS, SMALL, [], slot=Slot(3, "small", "2")
        )
        index = arguments.index("--image-volume=ignore")
        arguments[index:index] = [bad]
        with pytest.raises(SessionFailed):
            container.check_arguments(arguments)


@pytest.mark.asyncio
async def test_a_gvisor_create_needs_a_podman_with_the_runtime_and_a_shared_slot(
    tmp_path,
):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    with pytest.raises(SessionFailed, match="podman"):
        await container.create_container(
            td.host.podman(SANDBOX_ID, "scratch"),
            SANDBOX_ID,
            _reference(),
            PROCESS,
            SMALL,
            [],
            slot=Slot(3, "small", "2", ss.GVISOR_RUNTIME),
            gvisor=_gvisor_slot(td, runtime),
        )
    with pytest.raises(SessionFailed, match="shared slot"):
        container.create_arguments(
            SANDBOX_ID,
            _reference(),
            PROCESS,
            SMALL,
            [],
            gvisor=_gvisor_slot(td, runtime),
        )


# read-back --------------------------------------------------------------------------


async def _create(td: FakeTD, runtime):
    """A gVisor slot's container, created (not started); returns its podman and masks."""
    for child in ("pull", "helpers"):
        (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / child).mkdir(
            parents=True, exist_ok=True
        )
    _sysfs(td.paths.sys_root)
    masks = container.workload_masks(td.paths.sys_root, form="tmpfs")
    podman = td.host.podman(SANDBOX_ID, "scratch", runtime=runtime)
    await container.create_container(
        podman,
        SANDBOX_ID,
        _reference(),
        PROCESS,
        SMALL,
        masks,
        slot=Slot(3, "small", "2", ss.GVISOR_RUNTIME),
        gvisor=_gvisor_slot(td, runtime),
    )
    return podman, masks


async def _read_back(td: FakeTD, runtime, podman, masks):
    return await container.readback_container(
        podman,
        SANDBOX_ID,
        reference=_reference(),
        image_config={"config": IMAGE_CONFIG},
        process=PROCESS,
        runtime=SMALL,
        seccomp_path=td.paths.seccomp_gvisor,
        slot=Slot(3, "small", "2", ss.GVISOR_RUNTIME),
        gvisor=_gvisor_slot(td, runtime),
        masks=masks,
    )


async def _create_and_read_back(td: FakeTD, runtime, **changes):
    podman, masks = await _create(td, runtime)
    return await _read_back(td, runtime, podman, changes.get("masks", masks))


def _state_record(podman, statement: str, *parameters) -> None:
    """Change the slot store's state database as a writer other than podman would."""
    connection = sqlite3.connect(podman.paths.root / STATE_DB)
    with connection:
        connection.execute(statement, parameters)
    connection.close()


def _recorded(podman) -> str:
    """The JSON of the store's one container record."""
    connection = sqlite3.connect(podman.paths.root / STATE_DB)
    ((raw,),) = connection.execute("SELECT JSON FROM ContainerConfig").fetchall()
    connection.close()
    return raw


@pytest.mark.asyncio
async def test_a_gvisor_container_reads_back_with_the_gvisor_posture(tmp_path):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    result = await _create_and_read_back(td, runtime)
    assert result["posture"]["version"] == ss.GVISOR_POSTURE_VERSION
    assert result["posture"]["seccomp_sha256"] == (
        runtime.document["seccomp_profile"]["sha256"]
    )
    created = td.created
    assert "--runtime=runsc" in created
    assert f"--pids-limit={ss.gvisor_host_pids(1024)}" in created


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("OCIRuntime", "runc"),
        ("HostConfig.PidsLimit", 1024),
        ("HostConfig.SecurityOpt", ["no-new-privileges", "seccomp=/x.json"]),
        (
            "Mounts",
            [
                {
                    "Source": "/etc/chutes-sandbox/hosts",
                    "Destination": "/etc/hosts",
                    "RW": False,
                },
                {
                    "Source": "/etc/chutes-sandbox/resolv.conf",
                    "Destination": "/etc/resolv.conf",
                    "RW": False,
                },
            ],
        ),
    ],
)
async def test_the_gvisor_readback_refuses_any_difference(tmp_path, path, value):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    td.inspect_overrides[path] = value
    with pytest.raises(ReadbackMismatch):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
async def test_the_gvisor_readback_reads_the_workload_init(tmp_path):
    """A created gVisor container reads back with the init's ``Path``, ``Args``,
    ``Config.Entrypoint`` and ``Config.Cmd`` (gVisor's command) and its read-only bind.
    """
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    await _create_and_read_back(td, runtime)
    command = list(container.GVISOR_INIT_COMMAND)
    assert td.created[-4:] == [
        f"--entrypoint={container.RUNC_INIT_DESTINATION}",
        _reference(),
        *command,
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("Path", "sleep"),
        ("Args", ["infinity"]),
        ("Args", list(container.RUNC_INIT_COMMAND)),
        ("Config.Entrypoint", ["sleep"]),
        ("Config.Cmd", list(container.RUNC_INIT_COMMAND)),
        ("HostConfig.Init", True),
    ],
)
async def test_the_gvisor_readback_refuses_another_init(tmp_path, path, value):
    """The idle sleep of before, runc's command (no signal handlers: a TERM to PID 1 would end a
    gVisor container) or podman's own init is refused."""
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    td.inspect_overrides[path] = value
    with pytest.raises(ReadbackMismatch):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
async def test_the_gvisor_readback_refuses_a_missing_init_bind(tmp_path):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    await _create_and_read_back(td, runtime)
    mounts = []
    for item in td.created:
        if item.startswith("--mount=type=bind") and "/.chutes-init" not in item:
            options = dict(p.split("=", 1) for p in item[8:].split(",") if "=" in p)
            mounts.append(
                {
                    "Source": options["source"],
                    "Destination": options["destination"],
                    "RW": "ro=true" not in item,
                }
            )
    td.inspect_overrides["Mounts"] = mounts
    with pytest.raises(ReadbackMismatch, match="mounts"):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
async def test_the_gvisor_readback_refuses_a_writable_busybox(tmp_path):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    await _create_and_read_back(td, runtime)
    mounts = []
    for item in td.created:
        if item.startswith("--mount=type=bind"):
            options = dict(p.split("=", 1) for p in item[8:].split(",") if "=" in p)
            mounts.append(
                {
                    "Source": options["source"],
                    "Destination": options["destination"],
                    "RW": True,
                }
            )
    td.inspect_overrides["Mounts"] = mounts
    with pytest.raises(ReadbackMismatch, match="mounts"):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    ["a mask missing", "a tmpfs writable", "an extra tmpfs", "seccomp", "no seccomp"],
)
async def test_the_gvisor_readback_reads_the_oci_config(tmp_path, change):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    _sysfs(td.paths.sys_root)
    masks = container.workload_masks(td.paths.sys_root, form="tmpfs")
    entries = [
        {"destination": d, "options": ["ro"], "type": "tmpfs"}
        for d in container.mask_destinations(masks)
    ]
    if change == "a mask missing":
        entries = entries[1:]
    elif change == "a tmpfs writable":
        entries[0]["options"] = ["rw"]
    elif change == "an extra tmpfs":
        entries.append(
            {"destination": "/sys/kernel", "options": ["ro"], "type": "tmpfs"}
        )
    td.oci_overrides["mounts"] = entries
    if change == "seccomp":
        td.oci_seccomp = {**td.oci_seccomp, "defaultErrnoRet": 1}
    elif change == "no seccomp":
        td.oci_overrides["linux"] = {}
    with pytest.raises(ReadbackMismatch):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
async def test_the_gvisor_readback_before_start_reads_the_spec_podman_recorded_at_create(
    tmp_path,
):
    # podman 5.7.0 writes the bundle's config.json only at init: a created container's inspect has
    # no OCIConfigPath and no config.json exists (READBACK-FIX, measured). The read-back reads the
    # spec podman recorded at create in the slot store's state database.
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    podman, masks = await _create(td, runtime)
    inspect = await podman.run("container", "inspect", "sbx-" + SANDBOX_ID)
    (document,) = json.loads(inspect.stdout)
    assert "OCIConfigPath" not in document
    assert not list(tmp_path.rglob("config.json"))
    assert (podman.paths.root / STATE_DB).is_file()
    result = await _read_back(td, runtime, podman, masks)
    assert result["posture"]["version"] == ss.GVISOR_POSTURE_VERSION


@pytest.mark.asyncio
async def test_the_gvisor_readback_judges_the_recorded_spec_not_a_config_json(tmp_path):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    podman, masks = await _create(td, runtime)
    # a config.json that differs from the recorded spec does not change the verdict
    wrong = tmp_path / "wrong-config.json"
    wrong.write_text(json.dumps({"mounts": [], "linux": {}}))
    td.inspect_overrides["OCIConfigPath"] = str(wrong)
    await _read_back(td, runtime, podman, masks)
    # a recorded spec whose seccomp differs is refused, whatever config.json says
    td.inspect_overrides.clear()
    await podman.run("start", "sbx-" + SANDBOX_ID)
    record = json.loads(_recorded(podman))
    record["spec"]["linux"]["seccomp"]["defaultErrnoRet"] = 1
    _state_record(podman, "UPDATE ContainerConfig SET JSON = ?", json.dumps(record))
    with pytest.raises(ReadbackMismatch, match="seccomp is not the runtime file's"):
        await _read_back(td, runtime, podman, masks)


_OTHER_ID = "d" * 64


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("change", "match"),
    [
        ("no database", "no state database"),
        ("no record", "holds 0 containers"),
        ("two records", "holds 2 containers"),
        ("another id", "not its own"),
        ("another name", "not its own"),
        ("runtime runc", "runtime runsc"),
        ("no spec", "no OCI spec"),
        ("not JSON", "not JSON"),
    ],
)
async def test_the_gvisor_readback_refuses_a_state_record_that_is_not_its_containers(
    tmp_path, change, match
):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    podman, masks = await _create(td, runtime)
    database = podman.paths.root / STATE_DB
    raw = _recorded(podman)
    record = json.loads(raw)
    if change == "no database":
        database.unlink()
    elif change == "no record":
        _state_record(podman, "DELETE FROM ContainerConfig")
    elif change == "two records":
        _state_record(
            podman,
            "INSERT INTO ContainerConfig VALUES (?, ?, NULL, ?)",
            _OTHER_ID,
            "sbx-other",
            raw,
        )
    elif change == "another id":
        _state_record(podman, "UPDATE ContainerConfig SET ID = ?", _OTHER_ID)
    elif change == "another name":
        _state_record(podman, "UPDATE ContainerConfig SET Name = ?", "sbx-other")
    elif change == "runtime runc":
        record["runtime"] = "runc"
        _state_record(podman, "UPDATE ContainerConfig SET JSON = ?", json.dumps(record))
    elif change == "no spec":
        del record["spec"]
        _state_record(podman, "UPDATE ContainerConfig SET JSON = ?", json.dumps(record))
    else:
        _state_record(podman, "UPDATE ContainerConfig SET JSON = ?", "{not json")
    with pytest.raises(ReadbackMismatch, match=match):
        await _read_back(td, runtime, podman, masks)


@pytest.mark.asyncio
async def test_after_start_the_begin_probe_reads_the_bundle_config_podman_wrote_at_init(
    tmp_path,
):
    """sandboxd's begin probe runs after ``podman start`` (which inits the container), so it
    reads ``.OCIConfigPath``: the bundle's config.json, written from the recorded spec.
    """
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    podman, masks = await _create(td, runtime)
    await podman.run("start", "sbx-" + SANDBOX_ID)
    inspect = await podman.run("container", "inspect", "sbx-" + SANDBOX_ID)
    (document,) = json.loads(inspect.stdout)
    path = Path(document["OCIConfigPath"])
    assert path.is_relative_to(podman.paths.root)
    assert path.parts[-4:] == (
        "overlay-containers",
        document["Id"],
        "userdata",
        "config.json",
    )
    config = json.loads(path.read_text())
    assert oci_masks(config) == container.mask_destinations(masks)
    assert ss.canonical_sha256(config["linux"]["seccomp"]) == runtime.seccomp_oci_sha256


@pytest.mark.asyncio
async def test_the_gvisor_readback_refuses_a_profile_other_than_the_runtime_files(
    tmp_path,
):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    td.paths.seccomp_gvisor.write_text('{"defaultAction": "SCMP_ACT_ALLOW"}\n')
    with pytest.raises(ReadbackMismatch, match="runtime file"):
        await _create_and_read_back(td, runtime)


# the slot's /tmp --------------------------------------------------------------------


def test_the_slots_tmp_is_a_sticky_directory_in_its_store(tmp_path):
    td = FakeTD(tmp_path)
    store = td.paths.scratch_root / SANDBOX_ID
    store.mkdir(parents=True)
    path = storage.prepare_slot_tmp(td.host, SANDBOX_ID)
    assert path == store / storage.SLOT_TMP_DIRECTORY
    assert path.name != "tmp"  # podman's own temp is <root>/tmp
    assert oct(os.stat(path).st_mode & 0o7777) == oct(0o1777)
    with pytest.raises(Exception):
        storage.prepare_slot_tmp(td.host, SANDBOX_ID)


# no core dumps -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "dumpable"),
    [
        ("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E", "2"),
        ("core", "0"),
        ("|/bin/false", "2"),
        ("|/bin/false", "1"),
        (None, "0"),
        ("|/bin/false", None),
        ("|/bin/false ", "0"),
    ],
)
def test_a_create_is_refused_unless_no_core_dump_leaves_the_kernel(
    tmp_path, pattern, dumpable
):
    core, suid = tmp_path / "core_pattern", tmp_path / "suid_dumpable"
    if pattern is not None:
        core.write_text(pattern + "\n")
    if dumpable is not None:
        suid.write_text(dumpable + "\n")
    with pytest.raises(ReadbackMismatch):
        container.require_no_core_dumps(core, suid)


def test_the_role_values_pass_the_core_dump_check(tmp_path):
    core, suid = tmp_path / "core_pattern", tmp_path / "suid_dumpable"
    core.write_text("|/bin/false\n")
    suid.write_text("0\n")
    container.require_no_core_dumps(core, suid)


# Nothing the workload or the image can swap -------------------------------------


def test_the_helper_is_bound_as_a_directory_whose_destination_is_the_mount_point(
    tmp_path,
):
    """A file bind protects the file, not its parent (a root process can rename the parent and plant
    a replacement): the helper's directory is bound, so ``/.chutes-sandbox`` itself is the mount
    point (renaming or unlinking it is EBUSY; nothing can be planted in it)."""
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    gvisor = _gvisor_slot(td, runtime)
    (helper, tmp) = gvisor.binds()
    assert helper == ("/etc/chutes-sandbox/bin", "/.chutes-sandbox", True)
    assert posixpath.join(helper[1], "busybox") == ss.GVISOR_FILES_HELPER_DESTINATION
    assert posixpath.join(helper[0], "busybox") == ss.GVISOR_FILES_HELPER_PATH
    assert tmp[1] == "/tmp" and tmp[2] is False
    arguments = _arguments(td, runtime)
    assert (
        "--mount=type=bind,source=/etc/chutes-sandbox/bin,destination=/.chutes-sandbox,"
        "ro=true" in arguments
    )
    assert not any("destination=/.chutes-sandbox/busybox" in a for a in arguments)


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["/tmp", "../etc", "dir", "file"])
async def test_an_image_that_has_the_helper_path_is_refused(tmp_path, kind):
    """The second route: an image whose ``/.chutes-sandbox`` exists (a symlink
    the runtime would follow when it places the bind, and the workload could swap later; or any
    other entry) is refused before the container starts."""
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    td.image_paths[".chutes-sandbox"] = kind
    with pytest.raises(ReadbackMismatch, match="the image has /.chutes-sandbox"):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "driver",
    [{"Name": "vfs", "Data": {}}, {"Name": "overlay", "Data": {}}, None],
)
async def test_unreadable_image_layers_fail_the_gvisor_readback(tmp_path, driver):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    td.inspect_overrides["GraphDriver"] = driver
    with pytest.raises(ReadbackMismatch, match="image layers are unreadable"):
        await _create_and_read_back(td, runtime)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["extra file", "helper symlink", "no helper"])
async def test_a_helper_directory_holding_more_or_less_than_the_helper_is_refused(
    tmp_path, change
):
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    helper_dir = td.paths.gvisor_helper_dir
    if change == "extra file":
        (helper_dir / "sh").write_text("planted")
    elif change == "helper symlink":
        (helper_dir / "busybox").unlink()
        (helper_dir / "busybox").symlink_to("/bin/sh")
    else:
        (helper_dir / "busybox").unlink()
    with pytest.raises(SessionFailed, match="helper"):
        await _create_and_read_back(td, runtime)
    assert not any(call[:1] == ["create"] for call in td.podman_calls)


@pytest.mark.asyncio
async def test_a_runc_container_never_reads_back_under_runsc(tmp_path):
    """A runc slot's read-back refuses ``.OCIRuntime runsc``."""
    td = FakeTD(tmp_path)
    _sysfs(td.paths.sys_root)
    for child in ("pull", "helpers"):
        (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / child).mkdir(
            parents=True, exist_ok=True
        )
    slot = Slot(3, "small", "2")
    masks = container.workload_masks(td.paths.sys_root)
    podman = td.host.podman(SANDBOX_ID, "scratch")
    await container.create_container(
        podman, SANDBOX_ID, _reference(), PROCESS, SMALL, masks, slot=slot
    )
    td.inspect_overrides["OCIRuntime"] = "runsc"
    with pytest.raises(ReadbackMismatch, match="oci_runtime='runsc'"):
        await container.readback_container(
            podman,
            SANDBOX_ID,
            reference=_reference(),
            image_config={"config": IMAGE_CONFIG},
            process=PROCESS,
            runtime=SMALL,
            seccomp_path=td.paths.seccomp,
            slot=slot,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("process", [{}, {"oomScoreAdj": -1000}, {"oomScoreAdj": 1}])
async def test_the_gvisor_readback_needs_oom_score_adj_0_in_the_recorded_spec(tmp_path, process):
    """runsc gives its sandbox (the Sentry) and gofer the spec's oom_score_adj; a spec without it
    would leave them at the podman helpers' -1000, never the OOM killer's."""
    td = FakeTD(tmp_path)
    runtime = install_runtime(td)
    _sysfs(td.paths.sys_root)
    td.oci_overrides["process"] = process
    with pytest.raises(ReadbackMismatch, match="oomScoreAdj"):
        await _create_and_read_back(td, runtime)

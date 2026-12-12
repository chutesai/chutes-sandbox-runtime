"""Resources on an emulated cgroupfs, and the one podman wrapper."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
from chutes_sandbox import resources
from chutes_sandbox.errors import ReadbackMismatch, ResourcesFailed
from chutes_sandbox.payload import RUNTIME_SCRATCH, RUNTIME_TMPFS
from chutes_sandbox_common import sandbox_session as ss

from .fakes import SCRATCH_TOTAL_BYTES, START, START_V3, FakeTD, payload

REPO = Path(__file__).resolve().parents[3]
SANDBOX_ID = payload()["sandbox_id"]
SANDBOX_PACKAGES = (
    "src/chutes-sandbox",
    "src/chutes-sandboxd",
    "src/chutes-sandbox-egress",
    "src/chutes-sandbox-common",
)


def test_values_and_leaves_are_written_and_read_back(tmp_path):
    td = FakeTD(tmp_path)
    readback = resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)
    parent = td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID
    assert readback["memory.max"] == str(RUNTIME_TMPFS["app"]["memory_bytes"])
    assert (parent / "memory.max").read_text() == "10737418240"
    assert (parent / "memory.swap.max").read_text() == "0"
    assert (parent / "cpu.max").read_text() == "300000 100000"
    assert (parent / "cpuset.cpus").read_text() == "1-3"
    assert (parent / "pids.max").read_text() == "4096"
    assert (parent / "cpuset.mems").read_text() == "0"
    assert (
        parent / "cgroup.subtree_control"
    ).read_text() == "+cpu +cpuset +memory +pids"
    assert (parent / "pull").is_dir() and (parent / "helpers").is_dir()
    assert (td.paths.cgroup_root / "cgroup.subtree_control").read_text() == (
        "+cpu +cpuset +memory +pids"
    )


def test_a_changed_value_fails_the_readback(tmp_path):
    td = FakeTD(tmp_path)
    resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)
    (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / "pids.max").write_text(
        "max"
    )
    with pytest.raises(ReadbackMismatch):
        resources.readback_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)


def test_missing_controllers_are_refused(tmp_path):
    td = FakeTD(tmp_path)
    (td.paths.cgroup_root / "cgroup.controllers").write_text("cpu memory\n")
    with pytest.raises(ResourcesFailed):
        resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)


def test_a_second_sandbox_cgroup_is_refused(tmp_path):
    td = FakeTD(tmp_path)
    resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)
    with pytest.raises(ResourcesFailed):
        resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)


@pytest.mark.parametrize(
    ("cpus", "mem_kib", "ok"),
    [
        (4, (10 + 4) * 1024 * 1024, True),
        (4, (10 + 4) * 1024 * 1024 - 1, False),
        (3, 64 * 1024 * 1024, False),
        (8, 64 * 1024 * 1024, True),
        # A c3-standard-4 TDX kernel's MemTotal (15 742 148 608 B) fits the 10 GiB app plus the 4
        # GiB reserve; it did not fit 11 GiB
        (4, 15742148608 // 1024, True),
    ],
)
def test_refusal_below_the_stated_shape(tmp_path, cpus, mem_kib, ok):
    td = FakeTD(tmp_path)
    td.cpus = cpus
    td.paths.meminfo.write_text(f"MemTotal: {mem_kib} kB\n")
    if ok:
        resources.check_shape(td.host, RUNTIME_TMPFS)
    else:
        with pytest.raises(ResourcesFailed):
            resources.check_shape(td.host, RUNTIME_TMPFS)


def test_the_app_memory_is_10_gib():
    """app.memory_bytes is 10 GiB."""
    assert RUNTIME_TMPFS["app"]["memory_bytes"] == 10 * 1024**3
    for policy in START["runtime_policies"].values():
        assert policy["app"]["memory_bytes"] == 10 * 1024**3
    for policy in START_V3["runtime_policies"].values():
        assert policy["app"]["memory_bytes"] == 10 * 1024**3


def test_container_resource_flags():
    assert resources.container_resource_args(RUNTIME_TMPFS) == [
        "--cpus=3",
        "--cpuset-cpus=1-3",
        "--memory=10737418240",
        "--memory-swap=10737418240",
        "--pids-limit=4096",
    ]


def test_work_event_counters(tmp_path):
    td = FakeTD(tmp_path)
    resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)
    parent = td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID
    (parent / "memory.events").write_text("low 0\nhigh 0\nmax 3\noom 1\noom_kill 2\n")
    (parent / "pids.events").write_text("max 5\n")
    assert resources.work_event_counters(td.paths.cgroup_root, SANDBOX_ID) == {
        "oom_kill": 2,
        "pids_max": 5,
    }


def test_removal_takes_the_leaves_and_the_parent(tmp_path):
    td = FakeTD(tmp_path)
    resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)
    resources.remove_cgroups(td.host, SANDBOX_ID)
    assert not (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID).exists()


def _subprocess_calls(tree: ast.AST):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in (
            "run",
            "Popen",
            "call",
            "check_call",
            "check_output",
            "create_subprocess_exec",
            "create_subprocess_shell",
            "spawn",
            "execvp",
            "execv",
            "system",
        ):
            yield node


def test_only_the_wrapper_runs_podman():
    """A direct subprocess call to podman anywhere but chutes_sandboxd/podman.py fails here."""
    wrapper = REPO / "src/chutes-sandboxd/chutes_sandboxd/podman.py"
    offenders = []
    for package in SANDBOX_PACKAGES:
        for path in sorted((REPO / package).rglob("*.py")):
            if path == wrapper:
                continue
            tree = ast.parse(path.read_text("utf-8"))
            for call in _subprocess_calls(tree):
                for node in ast.walk(call):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        if node.value == "podman" or node.value.endswith("/podman"):
                            offenders.append(f"{path.relative_to(REPO)}:{call.lineno}")
                    if isinstance(node, ast.Name) and node.id == "PODMAN":
                        offenders.append(f"{path.relative_to(REPO)}:{call.lineno}")
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "argv"
                    ):
                        offenders.append(
                            f"{path.relative_to(REPO)}:{call.lineno} (argv)"
                        )
            source = path.read_text("utf-8")
            if '"/usr/bin/podman"' in source:
                offenders.append(f"{path.relative_to(REPO)}: names the podman binary")
    assert offenders == []


def test_the_wrapper_joins_a_sandbox_leaf_before_exec():
    source = (REPO / "src/chutes-sandboxd/chutes_sandboxd/podman.py").read_text("utf-8")
    # sandboxd's own helpers (spawn_helper and its blocking twin popen_helper) join the leaf
    # through _helper_preexec, podman's processes through _preexec
    assert re.search(
        r'return _join_cgroup\(\s*self\.cgroup / child / "cgroup\.procs",', source
    )
    assert source.count("preexec_fn=preexec,") == 2
    assert 'CHILD_CGROUPS = ("pull", "helpers")' in source


def test_removal_takes_a_child_cgroup_podman_made(tmp_path):
    """podman's cgroupfs manager leaves an empty ``conmon`` child."""
    td = FakeTD(tmp_path)
    resources.prepare_cgroups(td.host, SANDBOX_ID, RUNTIME_TMPFS)
    parent = td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID
    (parent / "conmon").mkdir()
    (parent / "conmon" / "cgroup.procs").write_text("")
    resources.remove_cgroups(td.host, SANDBOX_ID)
    assert not parent.exists()


# The session v3 resources block, read back -------------------------------


async def _prepared(td: FakeTD, runtime) -> None:
    from chutes_sandbox import storage

    resources.prepare_cgroups(td.host, SANDBOX_ID, runtime)
    await storage.prepare_storage(td.host, SANDBOX_ID, runtime)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("runtime", "scratch"),
    [(RUNTIME_TMPFS, None), (RUNTIME_SCRATCH, SCRATCH_TOTAL_BYTES)],
    ids=["tmpfs", "scratch"],
)
async def test_the_resources_block_is_the_read_back_and_the_policy(
    tmp_path, runtime, scratch
):
    td = FakeTD(tmp_path)
    await _prepared(td, runtime)
    block = resources.resources_readback(
        td.host, SANDBOX_ID, runtime, runtime["storage"]["mode"]
    )
    # Session v4: v3's block with an isolated storage's quota null.
    assert block == ss.resources_v4(runtime, scratch_total_bytes=scratch)
    v3 = ss.resources_from_policy(runtime, scratch_total_bytes=scratch)
    assert block == {**v3, "storage": {**v3["storage"], "quota_bytes": None}}
    assert block["cpu"] == {"cpuset": "1-3", "period_us": 100000, "quota_millis": 3000}
    assert block["storage"]["scratch_total_bytes"] == scratch


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("pids.max", "max"),
        ("cpu.max", "600000 200000"),
        ("cpuset.cpus", "0-3"),
        ("memory.max", "max"),
        ("memory.swap.max", "max"),
    ],
)
async def test_a_cgroup_value_other_than_the_policy_is_a_mismatch(
    tmp_path, name, value
):
    td = FakeTD(tmp_path)
    await _prepared(td, RUNTIME_TMPFS)
    (td.paths.cgroup_root / "chutes-sandboxes" / SANDBOX_ID / name).write_text(value)
    with pytest.raises(ReadbackMismatch):
        resources.resources_readback(td.host, SANDBOX_ID, RUNTIME_TMPFS, "tmpfs")


@pytest.mark.asyncio
async def test_a_code_limit_other_than_the_policy_is_a_mismatch(tmp_path, monkeypatch):
    """The block is checked whole against the policy: a sandboxd bound that drifted (here the
    upload member limit) fails the start rather than being signed."""
    td = FakeTD(tmp_path)
    await _prepared(td, RUNTIME_TMPFS)
    monkeypatch.setattr(resources, "UPLOAD_MAX_MEMBERS", 1024)
    with pytest.raises(ReadbackMismatch, match="policy"):
        resources.resources_readback(td.host, SANDBOX_ID, RUNTIME_TMPFS, "tmpfs")


@pytest.mark.asyncio
async def test_the_storage_mode_must_be_the_one_asked(tmp_path):
    td = FakeTD(tmp_path)
    await _prepared(td, RUNTIME_TMPFS)
    with pytest.raises(ReadbackMismatch):
        resources.resources_readback(td.host, SANDBOX_ID, RUNTIME_TMPFS, "scratch")


@pytest.mark.asyncio
async def test_the_scratch_size_is_read_on_the_encrypted_scratch_only(tmp_path):
    from chutes_sandbox import storage

    td = FakeTD(tmp_path)
    await _prepared(td, RUNTIME_SCRATCH)
    assert storage.scratch_total_bytes(td.host) == SCRATCH_TOTAL_BYTES
    td.mounts = [line for line in td.mounts if "chutes-scratch" not in line]
    td._write_mounts()
    with pytest.raises(ReadbackMismatch):
        storage.scratch_total_bytes(td.host)


def test_the_block_constants_are_sandboxds_and_the_shared_modules():
    """The control reserve, sandboxd's request bounds and its output caps."""
    from chutes_sandboxd import app, store, upload

    assert resources.UPLOAD_BODY_MAX_BYTES == app.MAX_BODY_BYTES
    assert resources.UPLOAD_EXPANDED_MAX_BYTES == upload.UPLOAD_EXPANDED_MAX_BYTES
    assert resources.UPLOAD_MAX_MEMBERS == upload.UPLOAD_MAX_MEMBERS
    assert ss.RESOURCE_LIMITS_V3 == {
        "exec_timeout_max_seconds": resources.EXEC_TIMEOUT_MAX_SECONDS,
        "upload_body_max_bytes": app.MAX_BODY_BYTES,
        "upload_expanded_max_bytes": upload.UPLOAD_EXPANDED_MAX_BYTES,
        "upload_members_max": upload.UPLOAD_MAX_MEMBERS,
    }
    assert ss.CONTROL_RESERVE_V3 == {
        "cpus": resources.CONTROL_CPUS,
        "memory_bytes": resources.CONTROL_RESERVE_BYTES,
    }
    assert (ss.APP_CPUSET_V3, ss.CPU_PERIOD_US_V3) == (
        resources.CPUSET,
        resources.CPU_PERIOD_US,
    )
    for policy in ss.RUNTIME_POLICIES_V2.values():
        assert policy["output"] == {
            "inline_bytes": store.INLINE_STREAM_BYTES,
            "stored_bytes": store.STORED_STREAM_BYTES,
        }

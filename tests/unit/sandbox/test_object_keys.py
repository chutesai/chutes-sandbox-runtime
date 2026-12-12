"""The object key. A sandbox's per-sandbox objects (its store, cgroup, network namespace, egress
units and link socket) are named by its object key: the sandbox id for a cold start, the slot token
``slot-<i>-<g>`` for a prepared slot. The session, the container ``sbx-<sandbox id>`` and the
serving leaf keep the sandbox id. Function-based tests.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from chutes_sandbox import container, network
from chutes_sandbox.errors import SessionFailed
from chutes_sandbox.host import Host, HostPaths
from chutes_sandboxd import objects
from chutes_sandboxd.podman import Podman, global_flags, sandbox_cgroup, storage_paths
from chutes_sandboxd.proctree import ProcTree

SANDBOX_ID = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
TOKEN = "slot-3-0"
RUNTIME = {
    "app": {"cpu_millis": 1000, "memory_bytes": 4294967296, "pids_max": 2048},
    "storage": {"mode": "scratch", "quota_bytes": 8589934592, "tmpfs_bytes": 0},
}
PROCESS = {"user": None, "workdir": None, "env": {}}
REFERENCE = "mirror.example:5000/sandbox/t@sha256:" + "a" * 64


# the key forms -----------------------------------------------------------------------------------


def test_a_slot_token_names_its_index_and_generation():
    assert objects.slot_token(3, 0) == "slot-3-0"
    assert objects.slot_token(119, 12) == "slot-119-12"
    assert objects.parse_slot_token("slot-119-12") == (119, 12)
    assert objects.is_slot_token("slot-0-0")


@pytest.mark.parametrize(
    "value",
    [
        "slot-03-0",  # a leading zero: one token per (index, generation)
        "slot-3-01",
        "slot--1-0",
        "slot-3",
        "slot-3-0-1",
        "slot-3-0/../x",
        "../slot-3-0",
        "Slot-3-0",
        "slot-12345-0",
        SANDBOX_ID,
        "",
        None,
        3,
    ],
)
def test_anything_else_is_not_a_slot_token(value):
    assert objects.parse_slot_token(value) is None
    assert not objects.is_slot_token(value)


@pytest.mark.parametrize(
    ("index", "generation"), [(-1, 0), (0, -1), ("1", 0), (True, 0)]
)
def test_a_slot_token_needs_non_negative_integers(index, generation):
    with pytest.raises(ValueError):
        objects.slot_token(index, generation)


def test_an_object_key_is_a_sandbox_id_or_a_slot_token():
    assert objects.is_object_key(SANDBOX_ID)
    assert objects.is_object_key(TOKEN)
    for value in ("../etc", "sbx-" + SANDBOX_ID, SANDBOX_ID.upper(), "slot-3-x", ""):
        assert not objects.is_object_key(value)
        with pytest.raises(ValueError):
            objects.require_object_key(value)


def test_each_key_form_picks_its_sandboxd_template():
    assert objects.sandboxd_unit(SANDBOX_ID) == f"chutes-sandboxd@{SANDBOX_ID}.service"
    assert objects.sandboxd_unit(TOKEN) == f"chutes-sandboxd-warm@{TOKEN}.service"
    with pytest.raises(ValueError):
        objects.sandboxd_unit("x")


def test_the_slot_paths_follow_the_token():
    run = Path("/run/chutes-sandbox")
    assert objects.slot_directory(3) == run / "slots" / "3"
    assert objects.handoff_socket(TOKEN) == run / "slots" / "3" / "handoff.sock"
    assert objects.handoff_socket("slot-3-7") == objects.handoff_socket(TOKEN)
    with pytest.raises(ValueError):
        objects.handoff_socket(SANDBOX_ID)  # only a prepared slot hands off
    assert objects.egress_socket_path(TOKEN) == run / TOKEN / "egress" / "egress.sock"
    assert (
        objects.egress_socket_path(SANDBOX_ID)
        == run / SANDBOX_ID / "egress" / "egress.sock"
    )
    with pytest.raises(ValueError):
        objects.egress_socket_path("../x")


# the five keyed objects (Podman, ProcTree, netns_name, sandbox_cgroup, storage_paths) ----------


def test_podman_keys_its_store_and_cgroup_by_the_token_and_names_the_container_by_the_sandbox_id():
    podman = Podman(TOKEN, "scratch", sandbox_id=SANDBOX_ID)
    assert podman.key == TOKEN
    assert podman.sandbox_id == SANDBOX_ID
    assert podman.container == f"sbx-{SANDBOX_ID}"
    assert podman.cgroup == Path("/sys/fs/cgroup/chutes-sandboxes") / TOKEN
    assert podman.paths == storage_paths(TOKEN, "scratch")
    assert podman.paths.root == Path("/var/lib/containers/sbx") / TOKEN
    assert podman.argv("ps")[1:6] == global_flags(storage_paths(TOKEN, "scratch"))
    assert all(SANDBOX_ID not in flag for flag in podman.argv("ps")[1:6])


def test_a_cold_podman_is_keyed_and_named_by_its_sandbox_id():
    podman = Podman(SANDBOX_ID, "scratch")
    assert podman.key == podman.sandbox_id == SANDBOX_ID
    assert podman.container == f"sbx-{SANDBOX_ID}"
    assert podman.cgroup == sandbox_cgroup(SANDBOX_ID)


def test_the_host_podman_passes_the_sandbox_id_through(tmp_path):
    host = Host(paths=HostPaths(run_root=tmp_path / "run", cgroup_root=tmp_path / "cg"))
    podman = host.podman(TOKEN, "scratch", sandbox_id=SANDBOX_ID)
    assert podman.container == f"sbx-{SANDBOX_ID}"
    assert podman.cgroup == tmp_path / "cg" / "chutes-sandboxes" / TOKEN
    assert podman.paths.runroot == tmp_path / "run" / TOKEN / "runroot"


def test_the_process_tree_and_namespace_are_keyed_by_the_token(tmp_path):
    tree = ProcTree(TOKEN, cgroup_root=tmp_path)
    assert tree.parent_cgroup == tmp_path / "chutes-sandboxes" / TOKEN
    assert network.netns_name(TOKEN) == f"sbx-{TOKEN}"
    assert sandbox_cgroup(TOKEN, tmp_path) == tmp_path / "chutes-sandboxes" / TOKEN
    staging = storage_paths(TOKEN, "scratch").staging
    assert staging == Path("/var/lib/containers/sbx") / f"{TOKEN}.staging"


def test_the_container_takes_the_slots_cgroup_and_namespace_and_keeps_its_name():
    arguments = container.create_arguments(
        SANDBOX_ID, REFERENCE, PROCESS, RUNTIME, [], key=TOKEN
    )
    assert f"--name=sbx-{SANDBOX_ID}" in arguments
    assert f"--cgroup-parent=/chutes-sandboxes/{TOKEN}" in arguments
    assert f"--network=ns:/run/netns/sbx-{TOKEN}" in arguments
    cold = container.create_arguments(SANDBOX_ID, REFERENCE, PROCESS, RUNTIME, [])
    assert cold == container.create_arguments(
        SANDBOX_ID, REFERENCE, PROCESS, RUNTIME, [], key=SANDBOX_ID
    )
    assert f"--cgroup-parent=/chutes-sandboxes/{SANDBOX_ID}" in cold


@pytest.mark.asyncio
async def test_a_runner_container_is_never_keyed_by_a_token():
    with pytest.raises(SessionFailed, match="keyed by its sandbox id"):
        await container.create_container(
            None,
            SANDBOX_ID,
            REFERENCE,
            PROCESS,
            RUNTIME,
            [],
            runner_socket="/run/chutes-sandbox/x/runner",
            key=TOKEN,
        )

#!/usr/bin/env python3
"""The measurement gates for shared-VM storage, run as root on a development build of the sandbox
image booted in a shared shape with its data disk, before the first shared capture. Nothing in
the image runs this file; it drives the image's own code (``chutes_sandbox.storage``,
``image_store`` and the podman wrapper) with the sandbox packages on ``PYTHONPATH``.

It records one JSON document::

    {schema: "chutes.sandbox-shared-storage-measurement.v1",
     scratch: {total_bytes, available_bytes, mapper_bytes, scratch_min_bytes, fits},
     lower_layers: <chutes.sandbox-lower-layers.v1 record, with its decision>,
     graph_options: {isolated, shared, isolated_options_kept},
     passed}

* **Data disk.** The encrypted scratch's ``f_blocks * f_frsize`` against the row's
  ``scratch_min_bytes``. Below it, the row's disk grows before the first capture (the size is in
  the VM's create argv, not in the measurement).
* **Lower layers.** One test image (at least 1000 files, with ``stat`` and a root-owned
  ``--probe-path``, ``/etc/passwd`` by default) is filled into the member image store; two
  slots with different uid maps each create a container from it with the product's uid map
  form, and each slot's project use is read back (``Q_GETQUOTA``) right after its create. Each
  container is then run (``podman start --attach``) and records its exit status and the owner
  it sees on the probe file (``stat -c %u:%g``; ``0:0`` when the uid map applies). As on a
  member, the create runs through the agent's create podman (``Host.slot_copy_podman``,
  without ``CAP_SYS_RESOURCE``, so a copy is held to the slot's quota) and the start through a
  podman as sandboxd's (which keeps it).
  ``decide_lower_layers`` gives ``idmapped_shared`` (only when both containers ran and saw
  ``0:0``) or ``per_slot_copy`` (else the measurement is inconclusive and is repeated). A member
  detects its own mode at each claim from podman's ``Supports shifting``
  (``MemberImageStore.detect_lower_layers``, signed in ``member_open``); the
  gate's record shows that a build whose podman shifts does share its lowers.
* **Storage options.** ``podman info``'s graph options of an isolated store and of a shared
  slot's: every isolated option must be kept (``chutes_sandboxd.podman.SHARED_STORAGE_OPTIONS``
  restates them because any ``--storage-opt`` replaces storage.conf's).

Usage::

    measure_shared_storage.py --out RECORD.json --repository sandbox/<repo> \\
        --digest sha256:<64 hex> --scratch-min-bytes N --store-quota-bytes N \\
        [--slot-quota-bytes N] [--probe-path /etc/passwd]

Exit 0 when every gate passes, 1 otherwise (the record is written either way).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any, Mapping

from chutes_sandbox import image_store, storage
from chutes_sandbox.host import Host
from chutes_sandbox.measured import load_measured
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import (
    CHILD_CGROUPS,
    SANDBOX_CGROUP_BASE,
    Podman,
    member_store_view,
)

SCHEMA = "chutes.sandbox-shared-storage-measurement.v1"
# The product's uid map form: 0:<1000000 + 65536 x index>:65536.
UID_BASE = 1000000
UID_RANGE = 65536
MEASURED_SLOTS = (0, 1)
LARGE_QUOTA_BYTES = 25769803776  # the large class's quota_bytes
# A root-owned file of the test image, read only from its lower layers.
PROBE_PATH = "/etc/passwd"
RUN_TIMEOUT_SECONDS = 300


def uid_map(index: int) -> str:
    return f"0:{UID_BASE + UID_RANGE * index}:{UID_RANGE}"


def _graph_options(info: bytes) -> dict:
    document = json.loads(info)
    return dict(document["store"].get("graphOptions") or {})


def options_kept(isolated: Mapping[str, Any], shared: Mapping[str, Any]) -> bool:
    """Every isolated store's graph option holds, with its value, for the shared slot."""
    return all(shared.get(key) == value for key, value in isolated.items())


def _cgroup(host: Host, sandbox_id: str) -> None:
    parent = host.paths.cgroup_root / SANDBOX_CGROUP_BASE / sandbox_id
    for child in CHILD_CGROUPS:
        (parent / child).mkdir(parents=True, exist_ok=True)


def _sandboxd_podman(host: Host, sandbox_id: str, view: Path) -> Podman:
    """The podman sandboxd starts a slot's container with (``chutes_sandboxd.__main__``): the
    slot's store and the store's view, keeping ``CAP_SYS_RESOURCE``, which the agent's create
    (``Host.slot_copy_podman``) alone runs without."""
    return Podman(
        sandbox_id,
        "scratch",
        run_root=host.paths.run_root,
        scratch_root=host.paths.scratch_root,
        cgroup_root=host.paths.cgroup_root,
        spawner=host.podman_spawner,
        image_store=view,
    )


async def _info(podman) -> bytes:
    result = await podman.run("info", "--format", "json", timeout=60)
    if result.rc != 0:
        raise RuntimeError(f"podman info failed: {result.stderr[:300]!r}")
    return result.stdout


async def measure(
    host: Host,
    *,
    image: Mapping[str, Any],
    mirror: Mapping[str, str],
    scratch_min_bytes: int,
    store_quota_bytes: int,
    slot_quota_bytes: int = LARGE_QUOTA_BYTES,
    probe_path: str = PROBE_PATH,
    new_id=lambda: str(uuid.uuid4()),
) -> dict:
    """The measurement on ``host`` (the module docstring); leaves the slots and the store in
    place for the caller's inspection and cleanup."""
    total = storage.scratch_total_bytes(host)
    info = host.statvfs(host.paths.scratch_root.parent)
    mapper = await host.check(
        ["blockdev", "--getsize64", storage.SCRATCH_DEVICE],
        "the scratch mapping's size",
    )
    scratch = {
        "total_bytes": total,
        "available_bytes": info.f_bavail * info.f_frsize,
        "mapper_bytes": int(mapper.strip()),
        "scratch_min_bytes": scratch_min_bytes,
        "fits": total >= scratch_min_bytes,
    }
    store = image_store.MemberImageStore(
        host,
        quota_bytes=store_quota_bytes,
        mirror=mirror,
        lower_layers="per_slot_copy",  # measured, not assumed: no shifting check here
    )
    await store.prepare()
    view = member_store_view(host.paths.run_root)
    runtime = {
        "storage": {
            "mode": "scratch",
            "tmpfs_bytes": 0,
            "quota_bytes": slot_quota_bytes,
        }
    }
    slots = []
    reference = None
    shared_options: dict = {}
    for index in MEASURED_SLOTS:
        sandbox_id = new_id()
        _cgroup(host, sandbox_id)
        readback = await store.acquire(
            image,
            sandbox_id,
            sandbox_id=sandbox_id,
            slot_quota_bytes=slot_quota_bytes,
        )
        reference = readback["reference"]
        await storage.prepare_slot_storage(
            host,
            sandbox_id,
            index,
            runtime,
            # the slot classes' rule (SHAPES_V4 slot_inode_limits): the quota's inode share
            inode_limit=slot_quota_bytes // ss.SCRATCH_BYTES_PER_INODE,
        )
        podman = host.podman(sandbox_id, "scratch", image_store=view)
        name = f"k9-measure-{index}"
        result = await host.slot_copy_podman(sandbox_id, image_store=view).run(
            "create",
            f"--name={name}",
            "--pull=never",
            "--network=none",
            f"--uidmap={uid_map(index)}",
            f"--gidmap={uid_map(index)}",
            reference,
            "stat",
            "-c",
            "%u:%g",
            probe_path,
            timeout=600,
        )
        if result.rc != 0:
            raise RuntimeError(f"podman create failed: {result.stderr[:300]!r}")
        usage = host.quota.usage(storage.SCRATCH_DEVICE, storage.slot_project_id(index))
        # the container runs from the shared (or copied) lowers: its exit status and the owner
        # it sees on the probe file
        try:
            run = await _sandboxd_podman(host, sandbox_id, view).run(
                "start", "--attach", name, timeout=RUN_TIMEOUT_SECONDS
            )
            run_rc = run.rc
            owner = run.stdout.decode("utf-8", "replace").strip()
            run_stderr = run.stderr.decode("utf-8", "replace").strip()[:300]
        except (OSError, asyncio.TimeoutError) as exc:
            run_rc, owner, run_stderr = None, "", f"podman start did not finish: {exc}"
        slots.append(
            {
                "index": index,
                "uid_base": UID_BASE + UID_RANGE * index,
                "inodes": usage.used_inodes,
                "space_bytes": usage.used_bytes,
                "probe_path": probe_path,
                "run_rc": run_rc,
                "owner": owner,
                "run_stderr": run_stderr,
            }
        )
        shared_options = _graph_options(await _info(podman))
    isolated_id = new_id()
    _cgroup(host, isolated_id)
    (host.paths.scratch_root / isolated_id).mkdir(mode=0o700)
    isolated_options = _graph_options(await _info(host.podman(isolated_id, "scratch")))
    store_usage = host.quota.usage(
        storage.SCRATCH_DEVICE, storage.IMAGE_STORE_PROJECT_ID
    )
    version = await host.podman(isolated_id, "scratch").run(
        "version", "--format", "{{.Client.Version}}", timeout=60
    )
    lower = image_store.lower_layers_measurement(
        supports_shifting=store.supports_shifting,
        store_inodes=store_usage.used_inodes,
        store_bytes=store_usage.used_bytes,
        image={"reference": reference},
        slots=slots,
        graph_options=shared_options,
        environment={
            "kernel": os.uname().release,
            "podman": version.stdout.decode("utf-8", "replace").strip(),
        },
    )
    graph = {
        "isolated": isolated_options,
        "shared": shared_options,
        "isolated_options_kept": options_kept(isolated_options, shared_options),
    }
    return {
        "schema": SCHEMA,
        "scratch": scratch,
        "lower_layers": lower,
        "graph_options": graph,
        "passed": bool(
            scratch["fits"]
            and lower["decision"] is not None
            and graph["isolated_options_kept"]
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--scratch-min-bytes", required=True, type=int)
    parser.add_argument("--store-quota-bytes", required=True, type=int)
    parser.add_argument("--slot-quota-bytes", type=int, default=LARGE_QUOTA_BYTES)
    parser.add_argument("--probe-path", default=PROBE_PATH)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("measure_shared_storage.py runs as root on a dev build", file=sys.stderr)
        return 2
    host = Host()
    measured = load_measured(host.paths.etc_sandbox, host.paths.certs_d)
    image = {
        "mirror": measured.mirror["endpoint"],
        "repository": args.repository,
        "manifest_digest": args.digest,
        "platform": "linux/amd64",
    }
    record = asyncio.run(
        measure(
            host,
            image=image,
            mirror=measured.mirror,
            scratch_min_bytes=args.scratch_min_bytes,
            store_quota_bytes=args.store_quota_bytes,
            slot_quota_bytes=args.slot_quota_bytes,
            probe_path=args.probe_path,
        )
    )
    args.out.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(
        json.dumps(
            {"passed": record["passed"], "decision": record["lower_layers"]["decision"]}
        )
    )
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())

"""The per-sandbox Podman service's precreate OCI hook.

Podman runs it (``/usr/bin/python3 -I -B hook.py <config>``, stage ``precreate``, always) with a
container's OCI spec on stdin and takes the spec it prints as the one handed to runc. Standard
library only: it runs isolated from every site path. It sets what the service's
``containers.conf`` cannot:

* our CPU device masks (``chutes_agent.workload_masks``, computed by the agent at the sandbox's
  start into the hook's config): the colon-free paths appended to ``linux.maskedPaths``, and each
  ``:``-named directory (a PCI root, ``LNXSYSTM:00``) as an empty read-only tmpfs mount;
* for the workload, the app CPUs as ``linux.resources.cpu.cpus`` (the driver's Podman path has no
  cpuset field) and the memory swap limit equal to the memory limit, always (Podman
  fills swap as twice the memory limit when only memory is set, which the read-back refuses);
  for the supervisor the variant role's fixed memory (swap equal to it), CPU quota and pids limits
  (``openshell.supervisor.resources``), whatever the driver's template gave it;
* optionally ``linux.cgroupsPath`` under the sandbox's cgroup, where Podman's stop and stats work
  with it (off unless the config names a parent).

Which container a spec belongs to is read from its process: the workload runs the runtime
binary the driver bind-mounts (``/opt/openshell/bin/openshell-sandbox``), the supervisor
``/openshell-supervisor``, and the read-back's reference container carries the annotation
``org.chutes.sandbox.openshell-role=reference`` (left unchanged but for the masks). Any other
container is refused (exit 1, so Podman fails its start): the service runs nothing else.
"""

from __future__ import annotations

import json
import sys
from typing import Any

WORKLOAD_ENTRY = "/opt/openshell/bin/openshell-sandbox"
SUPERVISOR_ENTRY = "/openshell-supervisor"
ROLE_ANNOTATION = "org.chutes.sandbox.openshell-role"
CONFIG_KEYS = {"masks", "tmpfs_masks", "workload", "supervisor", "cgroup_parent"}
TMPFS_OPTIONS = ["ro", "nosuid", "nodev", "noexec", "size=0", "mode=555"]


class HookRefused(Exception):
    pass


def role_of(spec: dict) -> str:
    annotations = spec.get("annotations") or {}
    if annotations.get(ROLE_ANNOTATION) == "reference":
        return "reference"
    args = (spec.get("process") or {}).get("args") or []
    entry = args[0] if args else None
    if entry == WORKLOAD_ENTRY:
        return "workload"
    if entry == SUPERVISOR_ENTRY:
        return "supervisor"
    raise HookRefused(f"the service runs no container with entry {entry!r}")


def check_config(config: Any) -> dict:
    if not isinstance(config, dict) or set(config) != CONFIG_KEYS:
        raise HookRefused("the hook config is not the agent's")
    masks, tmpfs = config["masks"], config["tmpfs_masks"]
    if not all(
        isinstance(path, str) and path.startswith("/") and ":" not in path
        for path in masks
    ):
        raise HookRefused("a mask is an absolute colon-free path")
    if not all(isinstance(path, str) and path.startswith("/sys/") for path in tmpfs):
        raise HookRefused("a tmpfs mask is a /sys path")
    wanted: dict[str, dict[str, type]] = {
        "workload": {"cpuset": str, "memory_bytes": int},
        "supervisor": {"cpu_millis": int, "memory_bytes": int, "pids_max": int},
    }
    for side, fields in wanted.items():
        limits = config[side]
        if not isinstance(limits, dict) or set(limits) != set(fields):
            raise HookRefused(f"the {side} limits are named")
        for name, kind in fields.items():
            value: Any = limits[name]
            positive = kind is not int or (type(value) is int and value >= 1)
            if type(value) is not kind or not positive:
                raise HookRefused(
                    f"the {side} limit {name} is a positive {kind.__name__}"
                )
    parent = config["cgroup_parent"]
    if parent is not None and (
        not isinstance(parent, str) or not parent.startswith("/")
    ):
        raise HookRefused("the cgroup parent is an absolute path or null")
    return config


def apply(spec: dict, config: dict) -> dict:
    """The spec with our masks and limits (module docstring); refuses an unknown container."""
    config = check_config(config)
    role = role_of(spec)
    linux = spec.setdefault("linux", {})
    masked = list(linux.get("maskedPaths") or [])
    linux["maskedPaths"] = masked + [
        path for path in config["masks"] if path not in masked
    ]
    mounts = list(spec.get("mounts") or [])
    present = {mount.get("destination") for mount in mounts}
    for path in config["tmpfs_masks"]:
        if path not in present:
            mounts.append(
                {
                    "destination": path,
                    "type": "tmpfs",
                    "source": "tmpfs",
                    "options": list(TMPFS_OPTIONS),
                }
            )
    spec["mounts"] = mounts
    if role == "reference":
        return spec
    resources = linux.setdefault("resources", {})
    memory = resources.setdefault("memory", {})
    limits = config[role]
    if role == "workload":
        # The driver's template carries the runtime policy's memory, CPU and pids limits; the
        # hook adds what its Podman path cannot set.
        if memory.get("limit") is None:
            memory["limit"] = limits["memory_bytes"]
        # No swap beyond the memory limit, whatever Podman filled in (2 x the limit).
        memory["swap"] = memory["limit"]
        resources.setdefault("cpu", {})["cpus"] = limits["cpuset"]
    else:
        # The supervisor runs at the variant role's own fixed limits, whatever the template.
        memory["limit"] = limits["memory_bytes"]
        memory["swap"] = limits["memory_bytes"]
        cpu = resources.setdefault("cpu", {})
        cpu["period"] = 100000
        cpu["quota"] = limits["cpu_millis"] * 100
        resources["pids"] = {"limit": limits["pids_max"]}
    if config["cgroup_parent"] is not None:
        linux["cgroupsPath"] = f"{config['cgroup_parent']}/{role}"
    return spec


def main(argv: list) -> int:
    if len(argv) != 2:
        print("usage: hook.py <config>", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as handle:
            config = json.loads(handle.read())
        spec = json.loads(sys.stdin.buffer.read())
        out = apply(spec, config)
    except (OSError, ValueError, HookRefused) as exc:
        print(f"chutes-openshell hook refused: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(out, separators=(",", ":")))
    return 0


if __name__ == "__main__":  # pragma: no cover - Podman runs it
    sys.exit(main(sys.argv))

"""The agent's side of a variant start: the TD's drivers for ``lifecycle.start`` and the state
file sandboxd reads at its launch (``state.json`` beside the gateway's files: the OpenShell
sandbox's id, the two container ids, the runtime qualification report and the base policy's
load event), and the cleanup of a failed start."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd.podman import (
    Podman,
    ServicePodman,
    StoragePaths,
    openshell_storage_paths,
)

from ..errors import SessionFailed
from . import capture, configs, gateway
from . import layout as layout_module
from . import lifecycle
from .layout import Layout

STATE_FILE = "state.json"
UNIT_TIMEOUT = 60


def state_path(lay: Layout) -> Path:
    return lay.base / STATE_FILE


def write_state(state: lifecycle.VariantState) -> None:
    document = {
        "base_load": state.base_load,
        "ids": state.ids,
        "masks": list(state.mask_args),
        "probe": state.probe,
    }
    configs.write_private(
        state_path(state.layout),
        json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii"),
    )


def read_state(lay: Layout) -> dict:
    try:
        document = json.loads(state_path(lay).read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError(f"the variant state is unreadable: {exc}") from exc
    if set(document) != {"base_load", "ids", "masks", "probe"}:
        raise ValueError("the variant state is not the agent's")
    return document


def image_store_paths(lay: Layout, mode: str) -> StoragePaths:
    """The sandbox's OpenShell image store (``Layout.image_dir``, on /run): its podman root,
    run root and tmpdir; podman's ``TMPDIR`` is the root's ``tmp`` (``.temp``)."""
    return StoragePaths(
        mode,
        lay.image_store,
        lay.image_runroot,
        lay.image_tmpdir,
        None,
        lay.image_dir / "staging",
    )


@dataclass
class TdEffects:
    """The agent's effects for one variant start."""

    host: Any
    key: str
    mode: str
    podman: Any  # the sandbox's own podman (its helpers cgroup)

    async def systemctl(self, *arguments: str) -> str:
        result = await self.host.run(["systemctl", *arguments], UNIT_TIMEOUT)
        if result.rc != 0 and arguments[0] != "show":
            raise SessionFailed(
                f"systemctl {' '.join(arguments)} failed: {result.stderr.strip()[:200]}"
            )
        return result.stdout

    async def spawn(self, argv: Sequence[str]):
        return await self.podman.spawn_helper(list(argv))

    async def run_tool(self, argv: Sequence[str]) -> int:
        process = await self.spawn(argv)
        await process.communicate(b"")
        return process.returncode


def drivers(effects: TdEffects) -> tuple:
    lay = Layout(effects.key, effects.host.paths.run_root)
    paths = openshell_storage_paths(
        effects.key,
        effects.mode,
        run_root=effects.host.paths.run_root,
        scratch_root=effects.host.paths.scratch_root,
    )
    service = ServicePodman(
        effects.key,
        effects.mode,
        lay.podman_socket,
        run_root=effects.host.paths.run_root,
        scratch_root=effects.host.paths.scratch_root,
        cgroup_root=effects.host.paths.cgroup_root,
    )
    cli = gateway.GatewayCli(lay, effects.spawn)
    # The load runs in the sandbox's helpers leaf like every podman of the sandbox, so the
    # store's pages are charged to the sandbox.
    image_store = Podman(
        effects.key,
        effects.mode,
        paths=image_store_paths(lay, effects.mode),
        cgroup_root=effects.host.paths.cgroup_root,
    )
    proc = (
        effects.host.paths.proc_root
        if hasattr(effects.host.paths, "proc_root")
        else Path("/proc")
    )
    built = lifecycle.Drivers(
        systemctl=effects.systemctl,
        cli=cli,
        service=service,
        run_gateway_tool=effects.run_tool,
        image_store=image_store,
        supervisor_log=lambda container_id: capture.k8s_log_path(
            paths.root, container_id
        ),
        systemd_run=effects.host.paths.systemd_run,
        egress_netns_inode=lambda: os.stat(lay.netns).st_ino,
        host_netns_inode=lambda: os.stat(proc / "1" / "ns" / "net").st_ino,
        host_userns_inode=lambda: os.stat(proc / "1" / "ns" / "user").st_ino,
    )
    return lay, paths, built


def inputs(
    payload: Mapping[str, Any],
    *,
    key: str,
    platform: Mapping[str, Any],
    image: Mapping[str, Any],
    mask_args: Sequence[str],
    own_store_root: Path,
    paths,
    seccomp_path: Path,
    run_root: Path = layout_module.RUN_ROOT,
) -> lifecycle.VariantInputs:
    """The start's inputs from a validated start payload v4 (``payload._check_variant``) and
    the pulled image (``pull.pull_image``: its WorkingDir is the pulled image's config's)."""
    import hashlib

    block = payload["openshell"]
    config = (image.get("image_config") or {}).get("config") or {}
    return lifecycle.VariantInputs(
        sandbox_id=payload["sandbox_id"],
        key=key,
        role=payload["role"],
        policy=block["policy"].encode("utf-8"),
        providers=block["providers"],
        plan=payload["egress_plan"],
        platform=platform,
        runtime=payload["runtime"],
        image_reference=image["reference"],
        manifest_digest=image["reference"].rsplit("@", 1)[1],
        image_working_dir=config.get("WorkingDir", ""),
        env=payload["process"]["env"],
        mask_args=mask_args,
        graphroot=paths.root,
        runroot=paths.runroot,
        tmpdir=paths.tmpdir,
        own_store_root=own_store_root,
        seccomp_path=seccomp_path,
        seccomp_sha256=hashlib.sha256(seccomp_path.read_bytes()).hexdigest(),
        base_policy_sha256=block["base_policy_sha256"],
        compiled_policy_sha256=block["compiled_policy_sha256"],
        fence=block["fence"],
        telemetry_denied_names=list(block["telemetry_denied_names"]),
        relay=block["relay"],
        relay_ca_pem=block["relay_ca_bundle_pem"],
        relay_runner_session=block["relay_runner_session"],
        run_id=payload["run_id"],
        run_root=run_root,
    )


def effective_process(
    image_config: Mapping[str, Any], process: Mapping[str, Any], uid: int, gid: int
) -> dict:
    """The session's ``process.effective``: the request's workdir and env over the image's, as
    the policy's identity."""
    effective = ss.effective_process(image_config, {**process, "user": f"{uid}:{gid}"})
    return ss.process_summary(effective["user"], effective["workdir"], effective["env"])

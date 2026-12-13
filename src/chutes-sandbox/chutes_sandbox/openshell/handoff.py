"""The grade handoff of a hosted variant trial.

Triggered by the egress advance to ``grading`` on a hosted agent sandbox, and recorded
(``grade_handoff``) before that advance's outcome, which it gates:

1. stop the OpenShell pair through the gateway, then the gateway and the per-sandbox Podman
   service, so no OpenShell process and no OpenShell-driven Podman API remains while the grader
   runs;
2. read the workload container's filesystem diff and commit it to an image in the service's own
   store (directly, the service being stopped: ``StorePodman``, which names the service's
   additional image stores), and export its workspace volume when it has one. The workspace
   follows OpenShell's rule on the task image's WorkingDir (``workspace_of``, read from the
   image's config in sandboxd's own store, where the pull put it): an image with none, ``/``
   or ``/sandbox`` has the driver's workspace volume; for any other WorkingDir that directory
   is the workspace, in the workload's own filesystem, so the agent's changes there (files
   written, changed and removed) are in that diff and the committed image, and there is no
   volume;
3. move the image into **sandboxd's own** store (``podman save`` / ``podman load``; a grader made
   through the OpenShell-managed service is stopped by the driver's reconciliation, because the
   committed image carries ``openshell.ai/*`` labels) and import the workspace, when it has a
   volume, into a volume there, its root owned by the grader's root (host 200000);
4. create the grader there as ``sbx-<sandbox id>``, so every later exec, process and file
   operation acts on it as on a standard sandbox: root, our ten capabilities, our seccomp profile,
   no-new-privileges, the egress netns of the grading phase, the uid map ``0:200000:65536`` (the
   agent's files, host uid 201000, are the grader's uid 1000, so root can chown them), the
   workspace at its path and as its working directory, the image's ``openshell.ai/*`` labels
   cleared, and the standard
   workload's init as its PID 1 (``container.RUNC_INIT_BIND``, ``--entrypoint=/.chutes-init/sh``,
   ``container.RUNC_INIT_COMMAND``: the measured static busybox's shell running the idle sleep as
   its child), so every process the grading re-parents to PID 1 is reaped;
5. read it back as created (its core rlimit, podman's start adding its own ``NOFILE``/``NPROC``;
   its entrypoint, command and init bind), start it and read its posture back; any difference
   from that posture fails the handoff (``grader_problems``);
6. set its init (the shell and its idle sleep) out of the OOM killer's reach
   (``HandoffContext.protect_init``: sandboxd's ``proctree.protect_main``, as a standard
   workload's begin does), so an OOM in the grading ends a grading process and not the grader's
   PID 1, which would end the container and every later exec; a failure fails the handoff.

The outcome names what was stopped, the diff's sha256 and entry count, ``workspace_sha256``,
the grader image id and the grader's read-back. ``workspace_sha256`` is the sha256 of what
carries the workspace to the grader: for a managed workspace, the tar of its exported volume
(``grade-workspace.tar``); for an image whose WorkingDir is its workspace, the archive of the
committed grade image (``grade-image.tar``, the ``podman save`` of step 3). A failure at any
step is a ``failed`` outcome with its code, and the advance is refused
(``grade_handoff_failed``).
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from .. import container as standard
from ..errors import ReadbackMismatch
from ..network import netns_name
from . import layout as layout_module
from . import readback

logger = logging.getLogger("chutes_sandbox.openshell.handoff")

GRADE_IMAGE = "localhost/chutes-openshell/grade:{key}"
GRADE_VOLUME = "chutes-grade-{key}"
WORKSPACE_SUFFIX = "-workspace"
OPENSHELL_LABEL_PREFIX = "openshell.ai/"


def grader_root_ids() -> tuple:
    """The host uid and gid of the grader's root (``standard.UID_MAP``: 0 -> 200000)."""
    uid = standard.UID_MAP.split(":")
    gid = standard.GID_MAP.split(":")
    if uid[0] != "0" or gid[0] != "0":
        raise ValueError("the grader's maps start at its root")
    return int(uid[1]), int(gid[1])


class HandoffFailed(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class HandoffContext:
    """What the handoff drives (each a callable or a podman wrapper of the sandbox)."""

    key: str
    sandbox_id: str
    stop_pair: Callable[[], Awaitable[None]]
    stop_unit: Callable[[str], Awaitable[None]]
    store: Any  # StorePodman: the variant service's store, the service stopped
    own: Any  # Podman: sandboxd's own store
    workload_container: str
    scratch: Path
    runtime: Mapping[str, Any]
    masks: Sequence[str]
    read_back: Callable[[], Awaitable[dict]]
    # The grader's init set out of the OOM killer's reach once it reads back (step 6).
    protect_init: Callable[[], Awaitable[Any]]
    stopped: list = field(default_factory=list)


def grader_create_arguments(
    key: str,
    sandbox_id: str,
    image: str,
    runtime: Mapping[str, Any],
    masks: Sequence[str],
    *,
    volume: str | None,
    workspace: str,
    clear_labels: Sequence[str],
) -> list:
    """The grader's ``podman create`` (the standard posture, root, the workspace volume when the
    workspace has one, the workspace as its working directory and the standard workload's init
    as PID 1)."""
    from ..resources import CPUSET, container_resource_args

    arguments = [
        "create",
        f"--name={standard.container_name(sandbox_id)}",
        f"--hostname={standard.HOSTNAME}",
        f"--cgroup-parent=/chutes-sandboxes/{key}",
        "--cgroupns=private",
        "--restart=no",
        "--pull=never",
        f"--uidmap={standard.UID_MAP}",
        f"--gidmap={standard.GID_MAP}",
        "--cap-drop=ALL",
        "--cap-add=" + ",".join(standard.CAPABILITIES),
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={standard.SECCOMP_PROFILE}",
        *masks,
        f"--network=ns:/run/netns/{netns_name(key)}",
        "--dns=none",
        "--no-hosts",
        *(
            f"--mount=type=bind,source={source},destination={destination},ro=true"
            for source, destination in standard.CONSTANT_BINDS
        ),
        *(
            [f"--mount=type=volume,source={volume},destination={workspace}"]
            if volume is not None
            else []
        ),
        # The standard workload's init: the measured busybox read-only at /.chutes-init/sh
        # (``container.check_arguments`` admits exactly this one init bind).
        standard.RUNC_INIT_BIND,
        "--image-volume=ignore",
        "--no-healthcheck",
        f"--log-driver={standard.LOG_DRIVER}",
        *container_resource_args(runtime, CPUSET),
        # The standard workload posture's one rlimit flag (RLIMIT_CORE soft 0, hard
        # unlimited; ``container.check_arguments`` requires exactly one): a grader is a
        # standard sandbox's container from the handoff on.
        f"--ulimit={standard.CORE_ULIMIT}",
        # The container's own oom_score_adj, 0 (``container.check_arguments`` requires
        # exactly one ``--oom-score-adj=0``, so the processes in it are not left at the -1000 of a
        # podman helper or conmon).
        standard.OOM_SCORE_ADJ_FLAG,
        "--user=0:0",
        f"--workdir={workspace}",
        *(f"--label={name}=" for name in sorted(clear_labels)),
        f"--entrypoint={standard.RUNC_INIT_DESTINATION}",
        image,
        *standard.RUNC_INIT_COMMAND,
    ]
    standard.check_arguments(arguments)
    if any(
        argument.startswith("--volume") or argument.startswith("-v")
        for argument in arguments
    ):
        raise HandoffFailed(
            "grade_handoff_failed", "the grader takes its workspace by --mount"
        )
    return arguments


def _list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def grader_init_problems(document: Mapping[str, Any]) -> list:
    """Every difference of the grader's init, as its create-time inspect (``document``) reads
    it, from the standard workload's (``grader_create_arguments``; the standard read-back's
    checks, ``container.readback_container``): ``Config.Entrypoint`` ``["/.chutes-init/sh"]``,
    ``Config.Cmd`` and ``Args`` ``container.RUNC_INIT_COMMAND``, ``Path`` the init, no
    ``HostConfig.Init``, and exactly one mount under ``/.chutes-init``: the measured busybox,
    bound read-only at the init's path."""
    config = document.get("Config") or {}
    host_config = document.get("HostConfig") or {}
    command = list(standard.RUNC_INIT_COMMAND)
    checks = {
        "entrypoint": (
            _list(config.get("Entrypoint")),
            [standard.RUNC_INIT_DESTINATION],
        ),
        "cmd": (_list(config.get("Cmd")), command),
        "path": (document.get("Path"), standard.RUNC_INIT_DESTINATION),
        "args": (_list(document.get("Args")), command),
        "init": (bool(host_config.get("Init")), False),
    }
    problems = [
        f"{name}={observed!r}"
        for name, (observed, wanted) in checks.items()
        if observed != wanted
    ]
    init_mounts = [
        (
            mount.get("Type"),
            mount.get("Source"),
            mount.get("Destination"),
            mount.get("RW"),
        )
        for mount in document.get("Mounts") or []
        if isinstance(mount, Mapping)
        and isinstance(mount.get("Destination"), str)
        and standard._under_init_dir(mount["Destination"])
    ]
    if init_mounts != [
        ("bind", standard.RUNC_INIT_PATH, standard.RUNC_INIT_DESTINATION, False)
    ]:
        problems.append(f"init mounts {init_mounts}")
    return problems


def grader_problems(
    posture: Mapping[str, Any],
    key: str,
    host_config: Mapping[str, Any] | None = None,
    created: Mapping[str, Any] | None = None,
) -> list:
    """Every difference of the grader's read-back from the posture it was created with
    (``grader_create_arguments``: the standard ten capabilities, no-new-privileges, the
    standard uid and gid maps, root, the egress netns of the grading phase, nothing
    privileged and no device); compared in the TD before the handoff completes, as
    the start compares its two containers, and again offline by the verifier. With the
    grader's ``HostConfig`` (``host_config``), its core rlimit is read back too, as the standard
    path's (``container.core_ulimit_problem``: soft 0, hard unlimited, nothing
    else). With its create-time inspect (``created``), its init too (``grader_init_problems``).
    The signed ``grader_posture`` keeps its keys."""
    problems = []
    if host_config is not None:
        core = standard.core_ulimit_problem(host_config)
        if core is not None:
            problems.append(core)
    if created is not None:
        problems.extend(grader_init_problems(created))
    wanted = sorted(f"CAP_{name}" for name in standard.CAPABILITIES)
    if sorted(posture.get("capabilities") or []) != wanted:
        problems.append(f"capabilities {posture.get('capabilities')}")
    if posture.get("no_new_privileges") is not True:
        problems.append("no_new_privileges is off")
    if posture.get("uid_map") != standard.UID_MAP or (
        posture.get("gid_map") != standard.GID_MAP
    ):
        problems.append(
            f"id maps {posture.get('uid_map')!r} {posture.get('gid_map')!r}"
        )
    if posture.get("user") != "0:0":
        problems.append(f"user {posture.get('user')!r}")
    if posture.get("network_mode") != f"ns:/run/netns/{netns_name(key)}":
        problems.append(f"network {posture.get('network_mode')!r}")
    if posture.get("privileged") is not False or posture.get("devices") != []:
        problems.append("privileged or devices")
    return problems


def _ok(result, what: str) -> Any:
    if result.rc != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[-300:]
        raise HandoffFailed(
            "grade_handoff_failed", f"{what} failed (rc={result.rc}): {detail}"
        )
    return result


async def _inspect(podman, container: str) -> dict:
    result = _ok(
        await podman.run("container", "inspect", container, timeout=60), "inspect"
    )
    (document,) = json.loads(result.stdout)
    return document


async def image_working_dir(podman, image: Any) -> Any:
    """The WorkingDir of the workload's image (its id, the inspect's ``Image``) as the image's
    own config names it, ``""`` for none: ``podman image inspect`` on sandboxd's own store,
    where the pull put the task image."""
    if not isinstance(image, str) or not image:
        raise HandoffFailed("grade_handoff_failed", f"the workload's image is {image!r}")
    result = _ok(
        await podman.run("image", "inspect", image, timeout=60), "image inspect"
    )
    try:
        (document,) = json.loads(result.stdout)
        return (document.get("Config") or {}).get("WorkingDir", "")
    except (ValueError, TypeError, AttributeError):
        raise HandoffFailed(
            "grade_handoff_failed", "podman image inspect returned no single image"
        ) from None


def _overlaps(destination: Any, root: str) -> bool:
    """Whether a mount's destination is ``root``, under it or over it (one that is not a
    string counts as over it)."""
    if not isinstance(destination, str):
        return True
    destination = destination.rstrip("/")
    return (
        destination == root
        or destination.startswith(root + "/")
        or root.startswith(destination + "/")
    )


def workspace_of(document: Mapping[str, Any], working_dir: Any) -> tuple:
    """``(volume, destination)`` of the workload's workspace under OpenShell's rule on its
    image's WorkingDir (``readback.managed_workspace``). A managed workspace is its one
    workspace volume (the driver's ``openshell-sandbox-<id>-workspace``). Otherwise the
    WorkingDir is the workspace, in the workload's own filesystem: ``(None, WorkingDir)``,
    and only while the workload has no workspace volume and no mount at, over or under that
    directory (whose files would not be in the container's diff)."""
    try:
        managed = readback.managed_workspace(working_dir)
        root = readback.workspace_root(working_dir)
    except ReadbackMismatch as exc:
        raise HandoffFailed("grade_handoff_failed", str(exc)) from None
    found = [
        (mount.get("Name"), mount.get("Destination"))
        for mount in document.get("Mounts") or []
        if mount.get("Type") == "volume"
        and str(mount.get("Name", "")).endswith(WORKSPACE_SUFFIX)
    ]
    if managed:
        if len(found) != 1 or not found[0][1]:
            raise HandoffFailed(
                "grade_handoff_failed", f"the workspace volume is {found!r}"
            )
        return found[0]
    covering = [
        mount.get("Destination")
        for mount in document.get("Mounts") or []
        if _overlaps(mount.get("Destination"), root)
    ]
    if found or covering:
        raise HandoffFailed(
            "grade_handoff_failed",
            f"the workspace is the image's WorkingDir {root}, yet the workload has "
            f"workspace volumes {found!r} and mounts {covering!r} over it",
        )
    return None, root


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


async def run_handoff(context: HandoffContext) -> dict:
    """The handoff's outcome data (the ``grade_handoff`` outcome); raises nothing: a
    failure is a ``failed`` outcome naming what had been stopped. A completed outcome's
    ``workspace_sha256`` is the sha256 of the exported workspace volume's tar for a managed
    workspace, and of the committed grade image's archive for an image whose WorkingDir is its
    workspace (the module docstring)."""
    outcome: dict[str, Any] = {
        "diff_entries": None,
        "diff_sha256": None,
        "error_code": None,
        "grader_posture": None,
        "image_id": None,
        "status": "failed",
        "stopped": [],
        "workspace_sha256": None,
    }
    try:
        await context.stop_pair()
        context.stopped += ["supervisor", "workload"]
        await context.stop_unit("gateway")
        context.stopped.append("gateway")
        await context.stop_unit("podman-service")
        context.stopped.append("podman-service")
        store, own, key = context.store, context.own, context.key
        document = await _inspect(store, context.workload_container)
        volume, workspace = workspace_of(
            document, await image_working_dir(own, document.get("Image"))
        )
        diff = _ok(
            await store.run("diff", context.workload_container, timeout=120),
            "podman diff",
        )
        lines = sorted(
            line for line in diff.stdout.decode("utf-8", "replace").splitlines() if line
        )
        listing = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
        image = GRADE_IMAGE.format(key=key)
        commit = _ok(
            await store.run(
                "commit", "--quiet", context.workload_container, image, timeout=300
            ),
            "podman commit",
        )
        image_id = "sha256:" + commit.stdout.decode(
            "ascii", "replace"
        ).strip().removeprefix("sha256:")
        context.scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
        archive = context.scratch / "grade-image.tar"
        workspace_tar = context.scratch / "grade-workspace.tar"
        _ok(
            await store.run(
                "save",
                "--format=oci-archive",
                f"--output={archive}",
                image,
                timeout=600,
            ),
            "podman save",
        )
        if volume is not None:
            _ok(
                await store.run(
                    "volume", "export", f"--output={workspace_tar}", volume, timeout=600
                ),
                "volume export",
            )
        _ok(await own.run("load", f"--input={archive}", timeout=600), "podman load")
        grade_volume = None
        if volume is not None:
            grade_volume = GRADE_VOLUME.format(key=key)
            # The volume's root owned by the grader's root (podman 5.7 makes a plain
            # local volume's root host root's, which the grader's user namespace does not map,
            # and ``volume import`` keeps it): the grader can write in its workspace. Its files
            # keep their owners (the agent's, the grader's uid 1000).
            uid, gid = grader_root_ids()
            _ok(
                await own.run(
                    "volume",
                    "create",
                    f"--opt=o=uid={uid},gid={gid}",
                    grade_volume,
                    timeout=60,
                ),
                "volume create",
            )
            _ok(
                await own.run(
                    "volume", "import", grade_volume, str(workspace_tar), timeout=600
                ),
                "volume import",
            )
        labels = [
            name
            for name in ((document.get("Config") or {}).get("Labels") or {})
            if name.startswith(OPENSHELL_LABEL_PREFIX)
        ]
        arguments = grader_create_arguments(
            key,
            context.sandbox_id,
            image,
            context.runtime,
            context.masks,
            volume=grade_volume,
            workspace=workspace,
            clear_labels=labels,
        )
        _ok(await own.run(*arguments, timeout=120), "grader create")
        # The grader is read as created, before the start, as the standard path reads its
        # container before begin: its HostConfig (podman 5.7's start adds its own RLIMIT_NOFILE
        # and RLIMIT_NPROC to the spec), its entrypoint, command and init bind.
        grader = await _inspect(own, standard.container_name(context.sandbox_id))
        _ok(
            await own.run(
                "start", standard.container_name(context.sandbox_id), timeout=120
            ),
            "grader start",
        )
        posture = await context.read_back()
        problems = grader_problems(
            posture, key, host_config=grader.get("HostConfig") or {}, created=grader
        )
        if problems:
            raise HandoffFailed(
                "grade_handoff_failed", "grader read-back: " + "; ".join(problems)
            )
        try:
            await context.protect_init()
        except Exception as exc:  # noqa: BLE001 - the handoff fails closed
            raise HandoffFailed(
                "grade_handoff_failed",
                f"the grader's init is not protected from the OOM killer: {exc}",
            ) from exc
        outcome.update(
            {
                "diff_entries": len(lines),
                "diff_sha256": hashlib.sha256(listing).hexdigest(),
                "grader_posture": posture,
                "image_id": image_id,
                "status": "completed",
                # The volume's tar for a managed workspace; without a volume, the committed
                # image's archive, which carries the workspace.
                "workspace_sha256": sha256_file(
                    workspace_tar if volume is not None else archive
                ),
            }
        )
        for path in (archive, workspace_tar):
            path.unlink(missing_ok=True)
    except HandoffFailed as exc:
        # The outcome carries the code only; the cause goes to sandboxd's journal.
        logger.warning("the grade handoff failed (%s): %s", exc.code, exc)
        outcome["error_code"] = exc.code
    except Exception:  # noqa: BLE001 - a handoff always settles
        logger.exception("the grade handoff failed")
        outcome["error_code"] = "grade_handoff_failed"
    outcome["stopped"] = sorted(set(context.stopped))
    return outcome


def handoff_layout_check() -> (
    None
):  # pragma: no cover - import-time documentation anchor
    assert layout_module.WORKLOAD_UID_MAP == standard.UID_MAP

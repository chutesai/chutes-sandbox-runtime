#!/usr/bin/env python3
"""The build's lower-layer measurement: the image's expected lower-layer mode, measured from the
image's own podman the way a member's claim reads it, so that the release declares it.

Run as root in the sandbox class's build VM (``roles/sandbox-node``), after the image's podman and
its containers configuration are installed, with the sandbox packages on ``PYTHONPATH``. It asks
the image's podman what ``MemberImageStore.detect_lower_layers`` asks it at a claim: ``podman info``
on a member image store (``member_store_paths``: its root in ``member-images`` on the scratch, its
runroot and tmpdir on /run, with ``global_flags`` and ``PODMAN_ENV``) whose root is on an ext4
filesystem made and mounted as the member's encrypted scratch is (``chutes-scratch-setup``'s
``mkfs.ext4`` options, project quotas, ``nosuid,nodev,prjquota``). Its graph driver's ``Supports
shifting`` gives the mode (``image_store.lower_layers_mode``: ``idmapped_shared`` for ``true``
only); the record (``image_store.build_record``, ``chutes.sandbox-build-lower-layers.v1``) also
names the podman version and kernel podman reported. The build host keeps it beside the image,
and the GCP provenance step signs its block (``guest-image-provenance.py --sandbox-lower-layers``):
the release provenance's ``sandbox_lower_layers``, which the pin set's shared pins carry as
``lower_layers``. sandbox-api admits by that declared mode and refuses at claim a member whose
signed mode differs.

Nothing of the probe stays in the image. The tool refuses to run outside a mount namespace of its
own (the role's command is ``unshare --mount --propagation private``). There it mounts a tmpfs on
its work directory under /run, makes the root filesystem read-only for the namespace (a podman
that wanted to write elsewhere fails the build instead of leaving a file in the image), makes the
probe's ext4 in a file on that tmpfs and mounts it by loop; it unmounts both and removes the work
directory before it writes ``--out`` (on /run, outside the image).

Usage (root, in the build VM)::

    unshare --mount --propagation private -- env -i PYTHONPATH=/opt/chutes-sandbox \\
        PYTHONDONTWRITEBYTECODE=1 /opt/chutes-guest/venv/bin/python -B build_lower_layers.py \\
        --out /run/chutes-sandbox-build-lower-layers.json

Exit 0 with the record written, 1 when the measurement fails, 2 when run in the wrong place.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

from chutes_sandbox import image_store
from chutes_sandboxd.podman import PODMAN, PODMAN_ENV, global_flags, member_store_paths

# The work directory's tmpfs (on /run: never in the image) and the probe's scratch file in it.
WORK = Path("/run/chutes-sandbox-build-probe")
WORK_TMPFS_OPTIONS = "mode=0700,size=512m"
SCRATCH_FILE_BYTES = 256 * 1024**2
# ``chutes-scratch-setup``: the member's encrypted scratch, formatted and mounted the same way.
SCRATCH_MKFS = (
    "mkfs.ext4",
    "-q",
    "-F",
    "-O",
    "project,quota",
    "-E",
    "quotatype=prjquota,lazy_itable_init=0",
)
SCRATCH_MOUNT_OPTIONS = "loop,nosuid,nodev,prjquota"
INFO_TIMEOUT_SECONDS = image_store.INFO_TIMEOUT_SECONDS
COMMAND_TIMEOUT_SECONDS = 120
# The environment of the probe's own commands (mount, mkfs.ext4, umount): the role runs the tool
# under ``env -i``, so their search path is podman's (``/usr/sbin`` included), never inherited.
COMMAND_ENV = {"PATH": PODMAN_ENV["PATH"], "LANG": "C.UTF-8"}


@dataclass(frozen=True)
class Result:
    rc: int
    stdout: bytes
    stderr: bytes


# run(argv, env, timeout) -> Result.
Runner = Callable[[Sequence[str], Mapping[str, str], float], Result]


class ProbeFailed(RuntimeError):
    """The measurement could not be made; the message names the step."""


def run_command(argv: Sequence[str], env: Mapping[str, str], timeout: float) -> Result:
    completed = subprocess.run(
        list(argv),
        env=dict(env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    return Result(completed.returncode, completed.stdout, completed.stderr)


def _check(run: Runner, argv: Sequence[str], what: str) -> None:
    result = run(argv, COMMAND_ENV, COMMAND_TIMEOUT_SECONDS)
    if result.rc != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[:300]
        raise ProbeFailed(f"{what} failed (rc={result.rc}): {detail}")


def store_paths(work: Path):
    """The member image store's paths with the scratch at ``work/containers`` and /run at
    ``work/run`` (``member_store_paths``, the claim's)."""
    return member_store_paths(
        run_root=work / "run", scratch_root=work / "containers" / "sbx"
    )


def podman_info_argv(work: Path) -> list[str]:
    """The claim's ``podman info --format json`` on the probe's member image store, its network
    configuration directory in the work tree (podman makes it when missing, and the root is
    read-only here; the storage flags, which ``Supports shifting`` answers for, are the
    claim's)."""
    return [
        PODMAN,
        *global_flags(store_paths(work)),
        f"--network-config-dir={work / 'run' / 'networks'}",
        "info",
        "--format",
        "json",
    ]


def measure(run: Runner, work: Path = WORK) -> dict:
    """Mount the work tmpfs, make the root read-only (this namespace only), make and mount the
    probe's scratch, read podman info on the member image store, and undo every mount and the
    work directory, whatever happened. Returns the checked build record; ProbeFailed when a
    step fails or podman's answer is out of form."""
    work.mkdir(mode=0o700, exist_ok=False)
    mounted: list[Path] = []
    try:
        _check(
            run,
            ["mount", "-t", "tmpfs", "-o", WORK_TMPFS_OPTIONS, "tmpfs", str(work)],
            "the work tmpfs",
        )
        mounted.append(work)
        _check(run, ["mount", "-o", "remount,bind,ro", "/"], "the read-only root")
        scratch_file = work / "scratch.img"
        with open(scratch_file, "wb") as handle:
            handle.truncate(SCRATCH_FILE_BYTES)
        _check(
            run, [*SCRATCH_MKFS, str(scratch_file)], "mkfs.ext4 of the probe's scratch"
        )
        scratch = work / "containers"
        scratch.mkdir(mode=0o700)
        _check(
            run,
            ["mount", "-o", SCRATCH_MOUNT_OPTIONS, str(scratch_file), str(scratch)],
            "the probe's scratch mount",
        )
        mounted.append(scratch)
        paths = store_paths(work)
        for directory in (paths.root, paths.runroot, paths.tmpdir):
            directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        result = run(podman_info_argv(work), PODMAN_ENV, INFO_TIMEOUT_SECONDS)
        if result.rc != 0:
            detail = result.stderr.decode("utf-8", "replace").strip()[:300]
            raise ProbeFailed(f"podman info failed (rc={result.rc}): {detail}")
        try:
            return image_store.build_record(
                image_store.podman_info_facts(result.stdout)
            )
        except ValueError as exc:
            raise ProbeFailed(f"podman info's answer: {exc}") from exc
    finally:
        failures = []
        for point in reversed(mounted):
            result = run(["umount", str(point)], COMMAND_ENV, COMMAND_TIMEOUT_SECONDS)
            if result.rc != 0:
                failures.append(str(point))
        if not failures:
            try:
                work.rmdir()
            except OSError as exc:
                failures.append(f"{work} ({exc})")
        if failures:
            print(
                f"build_lower_layers: left behind: {', '.join(failures)}",
                file=sys.stderr,
            )


def in_private_mount_namespace() -> bool:
    """The tool's own mount namespace is not init's (``unshare --mount``)."""
    return os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino


def canonical(record: Mapping) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def main(argv: list[str] | None = None, *, run: Runner = run_command) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("build_lower_layers.py runs as root in the build VM", file=sys.stderr)
        return 2
    if not in_private_mount_namespace():
        print(
            "build_lower_layers.py runs in a mount namespace of its own "
            "(unshare --mount --propagation private)",
            file=sys.stderr,
        )
        return 2
    try:
        record = measure(run, WORK)
    except (ProbeFailed, OSError, subprocess.TimeoutExpired) as exc:
        print(f"build_lower_layers: {exc}", file=sys.stderr)
        return 1
    args.out.write_bytes(canonical(record))
    print(json.dumps(record, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

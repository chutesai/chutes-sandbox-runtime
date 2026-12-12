#!/usr/bin/env python3
"""The gVisor runtime's measured files, made in the sandbox class's build VM.

``roles/sandbox-node`` (``tasks/gvisor.yml``) runs it as root with the sandbox packages on
``PYTHONPATH``, after ``gvisor_install.py`` installed the pinned binaries, the exec-identity wrapper
and the files helper are in place and ``containers.conf`` registers the runtime. Three steps:

* ``derive``: the gVisor slots' own seccomp profile, ``/etc/chutes-sandbox/workload-seccomp-gvisor.json``,
  from the image's measured runc profile (``/etc/chutes-agent/workload-seccomp.json``), so that the
  profile itself refuses every new user namespace: gVisor implements user namespaces in its Sentry
  and never reads the guest's ``kernel.unprivileged_userns_clone``. The result, never wider
  than the runc profile: ``clone`` and ``unshare`` with ``CLONE_NEWUSER`` refused with EPERM,
  ``clone3`` refused with ENOSYS (so libc falls back to ``clone``, whose flags the filter reads).
  Rule by rule (``derive_profile``):

  - a rule that allows ``clone``, ``clone3`` or ``unshare`` with no condition loses them; ``clone``
    and ``unshare`` then get an allow when ``arg0 & CLONE_NEWUSER == 0`` and an EPERM when it is set
    (``SCMP_CMP_MASKED_EQ``, Docker's form), ``clone3`` an ENOSYS (the 1.21.0 profile
    ``28997a74…`` derives to ``55437469…``);
  - a rule that refuses one of them with no condition stays (the current line's profile,
    ``3739659c…``, refuses ``unshare`` with EPERM and ``clone3`` with ENOSYS itself);
  - an allow of ``clone`` alone whose conditions are masked equalities on ``arg0`` that **all**
    require the ``CLONE_NEWUSER`` bit clear stays (``3739659c…``'s namespace-flag narrowing;
    conditions on one argument are OR-ed, so one condition that leaves the bit free would admit a
    new user namespace), and ``clone`` gets the EPERM rule for ``CLONE_NEWUSER``;
  - any other rule naming them (another condition, another action, ``clone3`` refused with another
    errno) is refused, and so is a profile left without an ENOSYS ``clone3``;
  - a profile whose default action is not a refusal (``REFUSING_DEFAULTS``: errno or kill) is
    refused: an allowing default would admit ``clone`` and ``unshare`` whenever no rule names them.

  The output's form is ``indent=2``, sorted keys, a final newline.
* ``probe`` (in a mount namespace of its own: ``unshare --mount --propagation private``): the
  canonical sha256 of the ``linux.seccomp`` podman writes into a container's OCI config for that
  profile, the read-back's constant (``seccomp_oci_sha256``). It makes one create-only container
  from an empty root filesystem, with exactly a slot's security flags (the ten capabilities,
  ``no-new-privileges``, the gVisor profile: podman resolves a profile's capability conditions at
  create) and the runtime's global flags, in a podman store on a tmpfs under ``/run``, reads its
  OCI spec, and removes everything. Nothing of it stays in the image. podman 5.7.0 writes a
  container's bundle ``config.json`` only at init (a created container has no ``OCIConfigPath``),
  so the probe reads the spec podman recorded at create, in the store's state database
  (``db.sql``, table ``ContainerConfig``, the record's ``spec``): the spec init writes into
  ``config.json`` unchanged, ``linux.seccomp`` included (measured equal on podman 5.7.0 under
  runsc). No runtime runs.
* ``write``: the measured runtime file ``/etc/chutes-sandbox/oci-runtime-gvisor.json``
  (``chutes.sandbox-oci-runtime.v1``, canonical JSON, checked with ``ss.check_oci_runtime_file``)
  from the installed files' sha256s (``runsc`` and every pinned sidecar, the wrapper, the profile,
  the files helper, which must be a static executable), the release pin and the probe's value; and
  the provenance record ``{"gvisor": entry}`` (``ss.gvisor_provenance_entry``) on ``/run`` for the
  build host, the GCP provenance step's ``--sandbox-oci-runtimes`` input.

Exit 0 when done, 1 when a check fails, 2 when run in the wrong place.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import podman
from chutes_sandboxd.podman import PODMAN, PODMAN_ENV

RUNC_PROFILE = Path("/etc/chutes-agent/workload-seccomp.json")
GVISOR_PROFILE = Path(ss.GVISOR_SECCOMP_PROFILE_PATH)
RUNTIME_FILE = Path("/etc/chutes-sandbox/oci-runtime-gvisor.json")
BIN_DIR = Path("/usr/local/bin")
WORK = Path("/run/chutes-sandbox-build-oci-runtimes")
WORK_TMPFS_OPTIONS = "mode=0700,size=256m"
COMMAND_TIMEOUT_SECONDS = 120
COMMAND_ENV = {"PATH": PODMAN_ENV["PATH"], "LANG": "C.UTF-8"}
CLONE_NEWUSER = 0x10000000
EPERM = 1
ENOSYS = 38
GATED = ("clone", "clone3", "unshare")
# A slot container's capabilities (chutes_sandbox.container.CAPABILITIES): podman resolves a
# profile's ``includes``/``excludes`` capability conditions against them at create.
CAPABILITIES = (
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "FSETID",
    "KILL",
    "NET_BIND_SERVICE",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
)
PROBE_NAME = "chutes-oci-runtime-probe"
# The runtime name the probe's create records (the containers.conf entry the slots' podman calls
# name).
PROBE_RUNTIME = "runsc"
ELF_MAGIC = b"\x7fELF"
PT_INTERP = 3


@dataclass(frozen=True)
class Result:
    rc: int
    stdout: bytes
    stderr: bytes


Runner = Callable[[Sequence[str], Mapping[str, str], float], Result]


class BuildFailed(RuntimeError):
    """A step failed; the message names it."""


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


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


# --- derive ------------------------------------------------------------------------------------


def _masked(value: int, value_two: int) -> list:
    return [
        {
            "index": 0,
            "value": value,
            "valueTwo": value_two,
            "op": "SCMP_CMP_MASKED_EQ",
        }
    ]


def _allow_newuser_clear(name: str) -> dict:
    return {
        "names": [name],
        "action": "SCMP_ACT_ALLOW",
        "args": _masked(CLONE_NEWUSER, 0),
    }


def _eperm_newuser_set(name: str) -> dict:
    return {
        "names": [name],
        "action": "SCMP_ACT_ERRNO",
        "errnoRet": EPERM,
        "args": _masked(CLONE_NEWUSER, CLONE_NEWUSER),
    }


def _unconditional(rule: Mapping[str, Any]) -> bool:
    return (
        not rule.get("args")
        and not (rule.get("includes") or {})
        and not (rule.get("excludes") or {})
    )


def _clone_allow_without_newuser(rule: Mapping[str, Any]) -> bool:
    """An allow of ``clone`` alone whose conditions are all masked equalities on ``arg0``, each
    requiring the ``CLONE_NEWUSER`` bit clear. Conditions on one argument are OR-ed (runc,
    libseccomp and runsc's OCI conversion), so the rule never admits a new user namespace only
    when every one of them keeps the bit clear (one that does not fails the build).
    """
    args = rule.get("args") or []
    if (
        list(rule.get("names") or []) != ["clone"]
        or rule.get("action") != "SCMP_ACT_ALLOW"
        or (rule.get("includes") or {})
        or (rule.get("excludes") or {})
        or not args
    ):
        return False
    for condition in args:
        if condition.get("index") != 0 or condition.get("op") != "SCMP_CMP_MASKED_EQ":
            return False
    return all(
        int(condition.get("value", 0)) & CLONE_NEWUSER
        and not int(condition.get("valueTwo", 0)) & CLONE_NEWUSER
        for condition in args
    )


# The default actions a derived profile may keep: a refusal (an allowing default
# would admit clone and unshare with CLONE_NEWUSER whenever no rule names them).
REFUSING_DEFAULTS = (
    "SCMP_ACT_ERRNO",
    "SCMP_ACT_KILL",
    "SCMP_ACT_KILL_PROCESS",
    "SCMP_ACT_KILL_THREAD",
)


def derive_profile(profile: Mapping[str, Any]) -> dict:
    """The gVisor profile from the runc profile (the module docstring's ``derive``)."""
    out = json.loads(json.dumps(profile))
    syscalls = out.get("syscalls")
    if not isinstance(syscalls, list):
        raise BuildFailed("the runc profile has no syscalls list")
    if out.get("defaultAction") not in REFUSING_DEFAULTS:
        raise BuildFailed(
            f"the runc profile's default action {out.get('defaultAction')!r} is not a refusal"
        )
    rules = []
    freed: list[str] = []  # gated names an unconditional allow lost
    refused: dict[str, int] = {}  # gated name -> the errno an unconditional rule gives
    narrowed = False  # a clone allow that never admits CLONE_NEWUSER stays
    for rule in syscalls:
        names = list(rule.get("names") or [])
        hit = [name for name in names if name in GATED]
        if not hit:
            rules.append(rule)
            continue
        if rule.get("action") == "SCMP_ACT_ALLOW" and _unconditional(rule):
            freed.extend(name for name in hit if name not in freed)
            names = [name for name in names if name not in GATED]
            if names:
                rules.append(dict(rule, names=names))
            continue
        if rule.get("action") == "SCMP_ACT_ERRNO" and _unconditional(rule):
            for name in hit:
                refused[name] = int(rule.get("errnoRet", EPERM))
            rules.append(rule)
            continue
        if _clone_allow_without_newuser(rule):
            narrowed = True
            rules.append(rule)
            continue
        raise BuildFailed(f"a conditional rule names {hit}")
    if refused.get("clone3", ENOSYS) != ENOSYS:
        raise BuildFailed("clone3 is refused with another errno than ENOSYS")
    for name in ("clone", "unshare"):
        if name in freed:
            rules.append(_allow_newuser_clear(name))
            rules.append(_eperm_newuser_set(name))
        elif name in refused:
            continue  # refused for every flag set already
        elif name == "clone" and narrowed:
            rules.append(_eperm_newuser_set(name))
    if "clone3" in freed:
        rules.append(
            {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": ENOSYS}
        )
    elif refused.get("clone3") != ENOSYS and not (
        out.get("defaultAction") == "SCMP_ACT_ERRNO"
        and out.get("defaultErrnoRet") == ENOSYS
    ):
        raise BuildFailed("the profile leaves clone3 without ENOSYS")
    out["syscalls"] = rules
    return out


def profile_bytes(profile: Mapping[str, Any]) -> bytes:
    """The file form: ``indent=2``, sorted keys, a final newline."""
    return (json.dumps(profile, indent=2, sort_keys=True) + "\n").encode("utf-8")


# --- probe -------------------------------------------------------------------------------------


def _store_flags(work: Path) -> list[str]:
    return [
        f"--root={work / 'root'}",
        f"--runroot={work / 'runroot'}",
        f"--tmpdir={work / 'tmp'}",
        "--storage-driver=overlay",
        "--cgroup-manager=cgroupfs",
    ]


def probe_argv(work: Path, profile: Path) -> list[str]:
    """The probe's ``podman create`` in its own store under ``work``, with a slot's security
    flags and the runtime's global flags (``--runtime=runsc``, the measured flags).

    podman's ``--rootfs`` is a boolean flag: the root filesystem's path is the positional
    argument after it (where an image would be), then the command. ``--rootfs=<path>`` fails
    podman's flag parsing (exit 125, ``strconv.ParseBool``)."""
    return [
        PODMAN,
        *_store_flags(work),
        f"--network-config-dir={work / 'networks'}",
        "--runtime=runsc",
        *(f"--runtime-flag={flag[2:]}" for flag in ss.GVISOR_FLAGS),
        "create",
        f"--name={PROBE_NAME}",
        "--cap-drop=ALL",
        "--cap-add=" + ",".join(CAPABILITIES),
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={profile}",
        "--network=none",
        "--rootfs",
        str(work / "rootfs"),
        "true",
    ]


def inspect_argv(work: Path) -> list[str]:
    """The probe container's id, as podman reports it (the state record read must be its)."""
    return [
        PODMAN,
        *_store_flags(work),
        "container",
        "inspect",
        "--format",
        "{{.Id}}",
        PROBE_NAME,
    ]


def created_spec(work: Path, container_id: str) -> dict:
    """The OCI spec podman recorded at create for the probe container
    (``chutes_sandboxd.podman.created_spec``, the read a gVisor slot's read-back makes): the one
    ``ContainerConfig`` record of the store's state database (``<root>/db.sql``, read-only), which
    must be the probe's (its id, name and runtime ``runsc``), and that record's ``spec``. podman
    writes the bundle's ``config.json`` from it only at init."""
    try:
        return podman.created_spec(
            work / "root", container_id, PROBE_NAME, PROBE_RUNTIME
        )
    except podman.StateRecordError as exc:
        raise BuildFailed(f"the probe's container: {exc}") from exc


def seccomp_oci_sha256(config: Mapping[str, Any]) -> str:
    """The canonical sha256 of an OCI config's ``linux.seccomp`` (the read-back's rule)."""
    seccomp = (config.get("linux") or {}).get("seccomp")
    if not isinstance(seccomp, Mapping) or not seccomp.get("syscalls"):
        raise BuildFailed("the probe's OCI config carries no seccomp")
    return ss.canonical_sha256(seccomp)


def _check(run: Runner, argv: Sequence[str], what: str, env=None) -> Result:
    result = run(argv, env or COMMAND_ENV, COMMAND_TIMEOUT_SECONDS)
    if result.rc != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[:300]
        raise BuildFailed(f"{what} failed (rc={result.rc}): {detail}")
    return result


def probe(run: Runner, profile: Path, work: Path = WORK) -> dict:
    """Mount the work tmpfs, create the probe container, read the seccomp digest of the OCI spec
    podman recorded for it (``created_spec``), and unmount, whatever happened. Returns
    ``{seccomp_oci_sha256, seccomp_profile_sha256}``.
    """
    work.mkdir(mode=0o700, exist_ok=False)
    mounted = False
    try:
        _check(
            run,
            ["mount", "-t", "tmpfs", "-o", WORK_TMPFS_OPTIONS, "tmpfs", str(work)],
            "the work tmpfs",
        )
        mounted = True
        for name in ("root", "runroot", "tmp", "networks", "rootfs"):
            (work / name).mkdir(mode=0o700)
        env = {**PODMAN_ENV, "TMPDIR": str(work / "tmp")}
        _check(run, probe_argv(work, profile), "the probe's podman create", env)
        answer = _check(run, inspect_argv(work), "the probe's inspect", env)
        container_id = answer.stdout.decode("utf-8", "replace").strip()
        spec = created_spec(work, container_id)
        return {
            "seccomp_oci_sha256": seccomp_oci_sha256(spec),
            "seccomp_profile_sha256": file_sha256(profile),
        }
    finally:
        if mounted:
            result = run(["umount", str(work)], COMMAND_ENV, COMMAND_TIMEOUT_SECONDS)
            if result.rc != 0:
                print(f"build_oci_runtimes: left mounted: {work}", file=sys.stderr)
        try:
            work.rmdir()
        except OSError:
            pass


# --- write -------------------------------------------------------------------------------------


def is_static_executable(path: Path) -> bool:
    """A 64-bit little-endian ELF executable with no ``PT_INTERP`` program header (static)."""
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != ELF_MAGIC or data[4] != 2 or data[5] != 1:
        return False
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize < 4 or phoff + phentsize * phnum > len(data):
        return False
    for index in range(phnum):
        (kind,) = struct.unpack_from("<I", data, phoff + index * phentsize)
        if kind == PT_INTERP:
            return False
    return True


def runtime_document(
    *,
    release: str,
    tarball: Mapping[str, str],
    binaries: Mapping[str, str],
    wrapper_sha256: str,
    profile_sha256: str,
    seccomp_oci: str,
    helper_sha256: str,
) -> dict:
    """The ``chutes.sandbox-oci-runtime.v1`` document (``ss.validate_oci_runtime_file``)."""
    document = {
        "schema": ss.OCI_RUNTIME_SCHEMA_V1,
        "name": ss.GVISOR_RUNTIME,
        "release": release,
        "runtime_path": ss.GVISOR_RUNSC_PATH,
        "exec_wrapper": {
            "path": ss.GVISOR_EXEC_WRAPPER_PATH,
            "sha256": wrapper_sha256,
        },
        "tarball": {"sha256": tarball["sha256"], "sha512": tarball["sha512"]},
        "binaries": dict(binaries),
        "flags": list(ss.GVISOR_FLAGS),
        "host_pids": {
            "base": ss.GVISOR_HOST_PIDS_BASE,
            "per_process": ss.GVISOR_HOST_PIDS_PER_PROCESS,
        },
        "seccomp_profile": {
            "path": ss.GVISOR_SECCOMP_PROFILE_PATH,
            "sha256": profile_sha256,
        },
        "seccomp_oci_sha256": seccomp_oci,
        "files_helper": {
            "path": ss.GVISOR_FILES_HELPER_PATH,
            "sha256": helper_sha256,
        },
        "masks": ss.GVISOR_MASKS,
    }
    try:
        ss.validate_oci_runtime_file(document)
    except ss.SessionError as exc:
        raise BuildFailed(f"the runtime file does not check: {exc}") from exc
    return document


def write_runtime(
    *,
    release: str,
    tarball: Mapping[str, str],
    probed: Mapping[str, str],
    root: Path = Path("/"),
) -> tuple[bytes, bytes]:
    """The runtime file's bytes and the provenance record's bytes, from the files installed under
    ``root`` (the image) and the probe's record."""

    def at(path: str) -> Path:
        return root / path.lstrip("/")

    binaries = {
        name: file_sha256(at(str(BIN_DIR / name))) for name in ss.GVISOR_BINARIES
    }
    sidecars = at(str(BIN_DIR / "gvisor-bin"))
    present = {f"gvisor-bin/{name}" for name in os.listdir(sidecars)}
    pinned = {name for name in ss.GVISOR_BINARIES if name.startswith("gvisor-bin/")}
    if present != pinned:
        raise BuildFailed(
            f"{sidecars} holds {sorted(present)}, not exactly {sorted(pinned)}"
        )
    helper = at(ss.GVISOR_FILES_HELPER_PATH)
    if not is_static_executable(helper):
        raise BuildFailed(f"{helper} is not a static executable")
    profile_sha256 = file_sha256(at(ss.GVISOR_SECCOMP_PROFILE_PATH))
    if profile_sha256 != probed["seccomp_profile_sha256"]:
        raise BuildFailed("the probe ran another profile than the image's")
    document = runtime_document(
        release=release,
        tarball=tarball,
        binaries=binaries,
        wrapper_sha256=file_sha256(at(ss.GVISOR_EXEC_WRAPPER_PATH)),
        profile_sha256=profile_sha256,
        seccomp_oci=probed["seccomp_oci_sha256"],
        helper_sha256=file_sha256(helper),
    )
    raw = ss.canonical(document)
    ss.check_oci_runtime_file(raw)
    record = ss.canonical({ss.GVISOR_RUNTIME: ss.gvisor_provenance_entry(raw)}) + b"\n"
    return raw, record


def in_private_mount_namespace() -> bool:
    return os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino


def main(argv: list[str] | None = None, *, run: Runner = run_command) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    steps = parser.add_subparsers(dest="step", required=True)
    derive = steps.add_parser("derive")
    derive.add_argument("--runc-profile", type=Path, default=RUNC_PROFILE)
    derive.add_argument("--out", type=Path, default=GVISOR_PROFILE)
    probing = steps.add_parser("probe")
    probing.add_argument("--profile", type=Path, default=GVISOR_PROFILE)
    probing.add_argument("--out", required=True, type=Path)
    writing = steps.add_parser("write")
    writing.add_argument("--probe", required=True, type=Path)
    writing.add_argument("--release", required=True)
    writing.add_argument("--tarball-sha256", required=True)
    writing.add_argument("--tarball-sha512", required=True)
    writing.add_argument("--out", type=Path, default=RUNTIME_FILE)
    writing.add_argument("--record", required=True, type=Path)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("build_oci_runtimes.py runs as root in the build VM", file=sys.stderr)
        return 2
    try:
        if args.step == "derive":
            profile = json.loads(args.runc_profile.read_bytes())
            args.out.write_bytes(profile_bytes(derive_profile(profile)))
            os.chmod(args.out, 0o644)
            print(json.dumps({"seccomp_profile_sha256": file_sha256(args.out)}))
        elif args.step == "probe":
            if not in_private_mount_namespace():
                print(
                    "build_oci_runtimes.py probe runs in a mount namespace of its own "
                    "(unshare --mount --propagation private)",
                    file=sys.stderr,
                )
                return 2
            record = probe(run, args.profile)
            args.out.write_bytes(ss.canonical(record) + b"\n")
            print(json.dumps(record, sort_keys=True))
        else:
            probed = json.loads(args.probe.read_bytes())
            raw, record = write_runtime(
                release=args.release,
                tarball={
                    "sha256": args.tarball_sha256,
                    "sha512": args.tarball_sha512,
                },
                probed=probed,
            )
            args.out.write_bytes(raw)
            os.chmod(args.out, 0o644)
            args.record.write_bytes(record)
            print(json.dumps({"config_sha256": hashlib.sha256(raw).hexdigest()}))
    except (BuildFailed, OSError, ValueError, KeyError, ss.SessionError) as exc:
        print(f"build_oci_runtimes: {exc}", file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired as exc:
        print(f"build_oci_runtimes: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

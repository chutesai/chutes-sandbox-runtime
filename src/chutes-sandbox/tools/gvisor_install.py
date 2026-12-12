#!/usr/bin/env python3
"""Install the pinned gVisor release into the sandbox image, every file checked against the
role's pin table.

Run as root in the sandbox class's build VM by ``roles/sandbox-node`` (``tasks/gvisor.yml``), with the
image's own interpreter (``/usr/bin/python3 -I -B``; standard library only), after the release
tarball was downloaded to the build VM's ``/run`` staging directory (never into the image):

* the tarball's sha256 and its published sha512 must be the role's (``sandbox_gvisor_tarball``);
* the members installed are exactly the pin table's names (``sandbox_gvisor_binaries``, which a test
  holds equal to the shared module's ``GVISOR_BINARIES``: ``runsc`` and the six ``gvisor-bin/``
  sidecars), each a regular file whose sha256 is its pin, written root-owned 0755 under
  ``--bin-dir`` (``/usr/local/bin``); a pinned name missing from the tarball fails;
* the tarball's other members are never installed (``runsc-fd-parking``, a full-root, no-seccomp
  helper, and ``containerd-shim-runsc-v1``); a member that is a link, a device or a path outside the
  tree fails the build;
* afterwards ``<bin-dir>/gvisor-bin`` holds exactly the pinned sidecars: any other entry there (an
  fd-parking under any name, a stale file) fails.

Usage::

    gvisor_install.py --tarball /run/.../gvisor.tar.bz2 --sha256 HEX --sha512 HEX \\
        --pins PINS.json --bin-dir /usr/local/bin

``PINS.json`` is the role's table as JSON (``[{name, sha256}]``). Exit 0 when installed, 1 when a
check fails (nothing is half-installed silently: each file is written beside its target and renamed).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Iterable, Mapping

SIDECAR_DIR = "gvisor-bin"
NEVER_INSTALLED = ("runsc-fd-parking", "containerd-shim-runsc-v1")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_NAME = re.compile(r"(gvisor-bin/)?[A-Za-z0-9_.-]{1,64}")
READ_CHUNK = 1 << 20


class InstallError(RuntimeError):
    pass


def file_digests(path: Path) -> tuple[str, str]:
    """``(sha256, sha512)`` of a file."""
    sha256, sha512 = hashlib.sha256(), hashlib.sha512()
    with open(path, "rb") as handle:
        while chunk := handle.read(READ_CHUNK):
            sha256.update(chunk)
            sha512.update(chunk)
    return sha256.hexdigest(), sha512.hexdigest()


def check_pins(pins: object) -> dict[str, str]:
    """The pin table as ``{name: sha256}``: a list of ``{name, sha256}``, each name a release path
    (``runsc`` or ``gvisor-bin/<name>``) once, never one of ``NEVER_INSTALLED``."""
    if not isinstance(pins, list) or not pins:
        raise InstallError("the pin table is a non-empty list")
    table: dict[str, str] = {}
    for pin in pins:
        if not isinstance(pin, Mapping) or set(pin) != {"name", "sha256"}:
            raise InstallError("each pin is {name, sha256}")
        name, digest = pin["name"], pin["sha256"]
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise InstallError(f"pin name {name!r} is not a release path")
        if any(bad in name.casefold() for bad in ("fd-parking", "containerd-shim")):
            raise InstallError(f"{name} is never installed")
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise InstallError(f"the pin of {name} is not 64 lowercase hex")
        if name in table:
            raise InstallError(f"{name} is pinned twice")
        table[name] = digest
    return table


def check_tarball(path: Path, sha256: str, sha512: str) -> None:
    if not _HEX64.fullmatch(sha256 or "") or not _HEX128.fullmatch(sha512 or ""):
        raise InstallError("the tarball's sha256 and sha512 are lowercase hex")
    got256, got512 = file_digests(path)
    if got512 != sha512:
        raise InstallError("the tarball is not the published release (sha512)")
    if got256 != sha256:
        raise InstallError("the tarball is not the pinned release (sha256)")


def _member_name(member: tarfile.TarInfo) -> str:
    name = member.name
    while name.startswith("./"):
        name = name[2:]
    return name.rstrip("/")


def install(
    tarball: Path,
    pins: Mapping[str, str],
    bin_dir: Path,
    *,
    owner: tuple[int, int] | None = (0, 0),
) -> list[str]:
    """Install the pinned members of ``tarball`` under ``bin_dir`` (the module docstring);
    returns the names installed, sorted. ``owner``: the files' (uid, gid), None to keep the
    caller's (tests)."""
    installed: dict[str, str] = {}
    with tarfile.open(tarball, "r:*") as archive:
        for member in archive:
            name = _member_name(member)
            if not name or name in (".", SIDECAR_DIR) and member.isdir():
                continue
            parts = name.split("/")
            if (
                name.startswith("/")
                or ".." in parts
                or len(parts) > 2
                or (len(parts) == 2 and parts[0] != SIDECAR_DIR)
            ):
                raise InstallError(
                    f"tar member {member.name!r} leaves the release tree"
                )
            if not member.isreg():
                raise InstallError(f"tar member {member.name!r} is not a regular file")
            if name not in pins:
                if parts[-1] not in NEVER_INSTALLED:
                    raise InstallError(f"tar member {name!r} has no pin")
                continue  # the members that are never installed
            if name in installed:
                raise InstallError(f"tar member {name!r} appears twice")
            source = archive.extractfile(member)
            if source is None:
                raise InstallError(f"tar member {name!r} has no content")
            target = bin_dir / name
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            digest = hashlib.sha256()
            fd, temporary = tempfile.mkstemp(prefix=".gvisor-", dir=target.parent)
            try:
                with os.fdopen(fd, "wb") as handle:
                    while chunk := source.read(READ_CHUNK):
                        digest.update(chunk)
                        handle.write(chunk)
                if digest.hexdigest() != pins[name]:
                    raise InstallError(f"{name} is not its pin")
                os.chmod(temporary, 0o755)
                if owner is not None:
                    os.chown(temporary, *owner)
                os.replace(temporary, target)
            except BaseException:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass
                raise
            installed[name] = digest.hexdigest()
    missing = sorted(set(pins) - set(installed))
    if missing:
        raise InstallError(f"the tarball lacks pinned members {missing}")
    check_installed(bin_dir, pins)
    return sorted(installed)


def check_installed(bin_dir: Path, pins: Mapping[str, str]) -> None:
    """``<bin-dir>/gvisor-bin`` holds exactly the pinned sidecars, and each installed file is its
    pin (an fd-parking under any name, or any stale entry, fails)."""
    sidecars = {
        name[len(SIDECAR_DIR) + 1 :]
        for name in pins
        if name.startswith(SIDECAR_DIR + "/")
    }
    directory = bin_dir / SIDECAR_DIR
    present = set(os.listdir(directory)) if directory.is_dir() else set()
    extra = sorted(present - sidecars)
    if extra:
        raise InstallError(f"{directory} holds entries that are not pinned: {extra}")
    for name, digest in pins.items():
        path = bin_dir / name
        if path.is_symlink() or not path.is_file():
            raise InstallError(f"{path} is not a regular file")
        if file_digests(path)[0] != digest:
            raise InstallError(f"{path} is not its pin")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tarball", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--sha512", required=True)
    parser.add_argument("--pins", required=True, type=Path)
    parser.add_argument("--bin-dir", required=True, type=Path)
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        pins = check_pins(json.loads(args.pins.read_text()))
        check_tarball(args.tarball, args.sha256, args.sha512)
        names = install(args.tarball, pins, args.bin_dir)
    except (InstallError, OSError, ValueError, tarfile.TarError) as exc:
        print(f"gvisor_install: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"installed": names}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""The pinned OpenShell release (one per member image).

The release publishes checksums of its tarballs only, so the pin carries both the
release's tarball sha256s (each equal to its line in the release's checksum file, whose own digest
is pinned too) and the sha256 of each unpacked binary. The variant role installs the binaries
from tarballs it verified against this table and checks every unpacked binary against it; the
session's ``openshell.release`` and ``openshell.binaries`` are this table's, and the agent
re-reads the installed binaries against it before the first OpenShell process of a sandbox
starts (``check_installed``). v0.1.10, published 2026-11-24 at
``github.com/ai-openshell/openshell`` (where ``NVIDIA/OpenShell`` now redirects): each tarball's
sha256 equal to its checksum file line and the GitHub API asset digest, the binaries' sha256s as
unpacked.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import tarfile
from pathlib import Path
from typing import Mapping

VERSION = "0.1.10"
RELEASE_URL = f"https://github.com/ai-openshell/openshell/releases/download/v{VERSION}/"
# The release tarballs (x86_64) and the checksum file each is listed in.
TARBALLS = {
    "openshell-gateway-x86_64-unknown-linux-gnu.tar.gz": (
        "2d609a3fa586aacdd29834f66379bb6ec565549a6dc572285115d2c129d078ac"
    ),
    "openshell-sandbox-x86_64-unknown-linux-musl.tar.gz": (
        "4ee38fbf38a9d3f383f958f868f1eefabb31f1e095d4e08f44a1394ab0a0b95c"
    ),
    "openshell-supervisor-x86_64-unknown-linux-gnu.tar.gz": (
        "d7aa20027d37ec828969fc9179082aa99578ba270d617116ac348c008c7a6ef6"
    ),
    "openshell-x86_64-unknown-linux-musl.tar.gz": (
        "2467a09d839bb9af43bf1d649d72e77e596578cbd8e567b6e55a0c504c222f5f"
    ),
}
CHECKSUM_FILES = {
    "openshell-checksums-sha256.txt": (
        "b3ce5e8c3f7af02d4b9b397c0a48dfecfc2d6839c3da6386fd1aad5f47332fda"
    ),
    "openshell-gateway-checksums-sha256.txt": (
        "44bfaeed7b58ed3f27d0b0696b6d982241ad7f20ca55a1f934211144901ecb7d"
    ),
    "openshell-sandbox-checksums-sha256.txt": (
        "7175a15606b4b7f06b10901a7fa7457737a8a0bfdf1c1e706942c5a9a90897da"
    ),
    "openshell-supervisor-checksums-sha256.txt": (
        "3b9e201f203c55ddabd1161eb2eb70638da9e892ace2ca387c96fd98a5defe67"
    ),
}
# Which checksum file lists which tarball.
CHECKSUM_FILE_OF = {
    "openshell-gateway-x86_64-unknown-linux-gnu.tar.gz": "openshell-gateway-checksums-sha256.txt",
    "openshell-sandbox-x86_64-unknown-linux-musl.tar.gz": "openshell-sandbox-checksums-sha256.txt",
    "openshell-supervisor-x86_64-unknown-linux-gnu.tar.gz": (
        "openshell-supervisor-checksums-sha256.txt"
    ),
    "openshell-x86_64-unknown-linux-musl.tar.gz": "openshell-checksums-sha256.txt",
}
# The unpacked binaries: (tarball, executable name) -> sha256. ``cli`` is the gateway's client,
# which only sandboxd runs; it is not a session binary.
BINARIES = {
    "gateway": (
        "openshell-gateway-x86_64-unknown-linux-gnu.tar.gz",
        "openshell-gateway",
        "ae8aeaf1e498ae605bc81953a941daffe0fd150c6b69ac46df90341c34f7619c",
    ),
    "sandbox": (
        "openshell-sandbox-x86_64-unknown-linux-musl.tar.gz",
        "openshell-sandbox",
        "31c58b2d4acadd1fd9b13033522e77b55bd80e00fe51e786579b00d9597a4900",
    ),
    "supervisor": (
        "openshell-supervisor-x86_64-unknown-linux-gnu.tar.gz",
        "openshell-supervisor",
        "68809b32ac13f1eb520eaa7c79242d4d4a8454642a2cfdc0598be95236eb06c2",
    ),
    "cli": (
        "openshell-x86_64-unknown-linux-musl.tar.gz",
        "openshell",
        "d5a9917ac5b774f15f98b3a5f5a5ccc5297bbe5a0bcc81dac7e12244c44e6c70",
    ),
}
SESSION_BINARIES = ("gateway", "sandbox", "supervisor")
# NVIDIA's telemetry names: the variant image's egress service excludes them
# under every rule (they are platform endpoint names of the variant image), and the session names
# them in ``openshell.telemetry.denied_names``.
DENIED_NAMES = ("telemetry.data.nvidia.com",)
INSTALL_ROOT = Path("/opt/chutes-openshell")
BIN_DIR = INSTALL_ROOT / "bin"
MAX_BINARY_BYTES = 512 * 1024**2
_CHECKSUM_LINE = re.compile(r"([0-9a-f]{64})[ \t]+\*?([A-Za-z0-9._+-]+)")


class ReleaseMismatch(RuntimeError):
    """A tarball, checksum file or binary that is not the pinned release's."""


def sha256_file(path: Path | str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def session_release() -> dict:
    """``openshell.release``: NVIDIA's assets as installed."""
    return {"checksum_files": dict(CHECKSUM_FILES), "tarballs": dict(TARBALLS)}


def session_binaries() -> dict:
    """``openshell.binaries``: the unpacked binaries the session names."""
    return {name: BINARIES[name][2] for name in SESSION_BINARIES}


def binary_path(name: str, bin_dir: Path = BIN_DIR) -> Path:
    return bin_dir / BINARIES[name][1]


def check_checksum_file(name: str, data: bytes) -> dict:
    """A release checksum file: its digest pinned, and each line ``<sha256>  <asset>``; returns
    the listing. Every pinned tarball it is the file of must be listed with its pinned digest.
    """
    if CHECKSUM_FILES.get(name) != hashlib.sha256(data).hexdigest():
        raise ReleaseMismatch(f"{name} is not the pinned checksum file")
    listing: dict = {}
    for line in data.decode("ascii").splitlines():
        if not line.strip():
            continue
        match = _CHECKSUM_LINE.fullmatch(line.strip())
        if match is None:
            raise ReleaseMismatch(f"{name}: an unreadable line")
        listing[match.group(2)] = match.group(1)
    for tarball, file in CHECKSUM_FILE_OF.items():
        if file == name and listing.get(tarball) != TARBALLS[tarball]:
            raise ReleaseMismatch(
                f"{name} does not list {tarball} at its pinned digest"
            )
    return listing


def check_tarball(name: str, path: Path | str) -> None:
    if TARBALLS.get(name) is None or sha256_file(path) != TARBALLS[name]:
        raise ReleaseMismatch(f"{name} is not the pinned tarball")


def extract_binary(tarball: Path | str, member_name: str) -> bytes:
    """The one regular-file member named ``member_name`` (at any depth) of a checked tarball,
    read without extracting anything to disk; a link, a device or two such members refuse.
    """
    found = []
    with tarfile.open(tarball, "r:gz") as archive:
        for member in archive:
            if os.path.basename(member.name.rstrip("/")) != member_name:
                continue
            if not member.isreg() or member.size > MAX_BINARY_BYTES:
                raise ReleaseMismatch(f"{member_name} is not one regular file")
            handle = archive.extractfile(member)
            if handle is None:
                raise ReleaseMismatch(f"{member_name} cannot be read")
            found.append(handle.read())
    if len(found) != 1:
        raise ReleaseMismatch(
            f"{tarball} holds {len(found)} members named {member_name}"
        )
    return found[0]


def install(download_dir: Path, bin_dir: Path = BIN_DIR) -> dict:
    """Check every checksum file and tarball of the pin in ``download_dir``, unpack each binary,
    check its digest and write it to ``bin_dir`` (0555, root). Returns ``{name: sha256}``.
    """
    for name in CHECKSUM_FILES:
        check_checksum_file(name, (download_dir / name).read_bytes())
    for name in TARBALLS:
        check_tarball(name, download_dir / name)
    bin_dir.mkdir(parents=True, exist_ok=True)
    installed = {}
    for name, (tarball, executable, digest) in BINARIES.items():
        data = extract_binary(download_dir / tarball, executable)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ReleaseMismatch(
                f"{executable} unpacks to another binary than the pin"
            )
        target = bin_dir / executable
        temporary = target.with_name(f".{executable}.tmp")
        with open(temporary, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, 0o555)
        os.replace(temporary, target)
        installed[name] = digest
    return installed


def check_installed(bin_dir: Path = BIN_DIR) -> dict:
    """Read every installed binary back against the pin; ``{name: sha256}`` or ReleaseMismatch."""
    out = {}
    for name, (_, executable, digest) in BINARIES.items():
        path = bin_dir / executable
        try:
            observed = sha256_file(path)
        except OSError as exc:
            raise ReleaseMismatch(f"{executable} is unreadable: {exc}") from exc
        if observed != digest:
            raise ReleaseMismatch(f"{executable} is not the pinned binary")
        out[name] = observed
    return out


def pin_table() -> Mapping[str, object]:
    """The pin as one document (the inventory record and the client's pin table row)."""
    return {
        "version": VERSION,
        "release": session_release(),
        "binaries": {name: entry[2] for name, entry in sorted(BINARIES.items())},
        "denied_names": list(DENIED_NAMES),
    }


def tar_member_bytes(name: str, data: bytes) -> bytes:  # pragma: no cover - test helper
    """A one-member gzip tar (tests build stand-in tarballs with it)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()

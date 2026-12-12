"""The supervisor and runtime OCI images, built offline from the pinned binaries.

Upstream builds them from Dockerfiles (``deploy/docker/Dockerfile.sandbox``: ``FROM scratch``, the
binary at ``/openshell-sandbox``, ``USER 65532:65532``; ``Dockerfile.supervisor``: a distroless
base pulled by digest, the binary at ``/openshell-supervisor``). The variant image pulls nothing:
each image is one deterministic layer written here (entries sorted, mtime 0, root-owned, the
binaries 0555), and its config has no creation time, so its id (the config's sha256) is a function
of the bytes alone and two builds of the same image agree. The supervisor's
layer carries the binary's shared-library closure from the image's own pinned glibc
(``ldd``, read by the role at build), the image's pinned CA bundle and a minimal ``/etc`` whose
name service is files only (nothing in it can consult a network source).

``write_archives`` writes each image to its own OCI archive (``write_oci_archive``: an OCI image
layout tar of one image, which podman 5.7.0's ``podman load`` reads; it refuses an archive of two),
byte-reproducible, and returns the image record that pins each archive's sha256 and image id
(``/etc/chutes-sandbox/openshell/images.json``). The image carries the archives and no podman
store: a store loaded at build is not reproducible (the overlay driver's random short names, load
times, lock tokens). At each variant start the agent loads them into that sandbox's own image
store and holds it to the record (``lifecycle.load_images``).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

RUNTIME_REFERENCE = "localhost/chutes-openshell/sandbox:0.1.10"
SUPERVISOR_REFERENCE = "localhost/chutes-openshell/supervisor:0.1.10"
RUNTIME_BINARY_PATH = "openshell-sandbox"
SUPERVISOR_BINARY_PATH = "openshell-supervisor"
RUNTIME_USER = "65532:65532"
PATH_ENV = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
CA_BUNDLE_PATH = "etc/ssl/certs/ca-certificates.crt"
# The supervisor image's /etc: no account but root and the agent-less defaults, and a name
# service of files only.
SUPERVISOR_ETC = {
    "etc/passwd": b"root:x:0:0:root:/root:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n",
    "etc/group": b"root:x:0:\nnogroup:x:65534:\n",
    "etc/nsswitch.conf": b"passwd: files\ngroup: files\nshadow: files\nhosts: files dns\n",
}
LAYER_MEDIA = "application/vnd.oci.image.layer.v1.tar"
CONFIG_MEDIA = "application/vnd.oci.image.config.v1+json"
MANIFEST_MEDIA = "application/vnd.oci.image.manifest.v1+json"
# The two images by their record names, each with its reference (the tag ``podman load`` gives it).
REFERENCES = {"runtime": RUNTIME_REFERENCE, "supervisor": SUPERVISOR_REFERENCE}
IMAGE_NAMES = tuple(REFERENCES)
RECORD_KEYS = ("archive_sha256", "id")
ARCHIVE_MODE = 0o444
_LDD_PATH = re.compile(r"(/[^\s]+)\s+\(0x[0-9a-f]+\)$")
_HEX64 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class File:
    path: str  # relative, no leading slash
    data: bytes
    mode: int = 0o444


@dataclass(frozen=True)
class Image:
    reference: str
    layer: bytes
    config: bytes
    manifest: bytes

    @property
    def image_id(self) -> str:
        """Podman's image id: ``sha256:`` and the config's digest."""
        return "sha256:" + hashlib.sha256(self.config).hexdigest()

    @property
    def layer_sha256(self) -> str:
        return hashlib.sha256(self.layer).hexdigest()


def _directories(paths: Iterable[str]) -> list:
    out = set()
    for path in paths:
        parts = path.split("/")[:-1]
        for index in range(1, len(parts) + 1):
            out.add("/".join(parts[:index]))
    return sorted(out)


def layer_tar(files: Sequence[File]) -> bytes:
    """One uncompressed tar layer, deterministic: parent directories first (0755), entries
    sorted by path, mtime 0, uid and gid 0, no user or group names, PAX-free GNU format.
    """
    names = [file.path for file in files]
    if len(set(names)) != len(names) or any(
        name.startswith("/") or ".." in name.split("/") or name == "" for name in names
    ):
        raise ValueError("layer paths are unique, relative and without ..")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for directory in _directories(names):
            info = tarfile.TarInfo(directory)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.mtime = 0
            archive.addfile(info)
        for file in sorted(files, key=lambda item: item.path):
            info = tarfile.TarInfo(file.path)
            info.size = len(file.data)
            info.mode = file.mode
            info.mtime = 0
            archive.addfile(info, io.BytesIO(file.data))
    return buffer.getvalue()


def _json(value: Mapping) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def image(
    reference: str,
    files: Sequence[File],
    *,
    entrypoint: Sequence[str],
    user: str | None = None,
) -> Image:
    layer = layer_tar(files)
    diff_id = "sha256:" + hashlib.sha256(layer).hexdigest()
    container_config: dict = {"Entrypoint": list(entrypoint), "Env": [PATH_ENV]}
    if user is not None:
        container_config["User"] = user
    config = _json(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": container_config,
            "rootfs": {"type": "layers", "diff_ids": [diff_id]},
            "history": [{"created_by": "chutes-sandbox openshell images (offline)"}],
        }
    )
    manifest = _json(
        {
            "schemaVersion": 2,
            "mediaType": MANIFEST_MEDIA,
            "config": {
                "mediaType": CONFIG_MEDIA,
                "digest": "sha256:" + hashlib.sha256(config).hexdigest(),
                "size": len(config),
            },
            "layers": [
                {"mediaType": LAYER_MEDIA, "digest": diff_id, "size": len(layer)}
            ],
        }
    )
    return Image(reference, layer, config, manifest)


def runtime_image(binary: bytes) -> Image:
    """``openshell-sandbox`` as upstream's ``Dockerfile.sandbox`` lays it out."""
    return image(
        RUNTIME_REFERENCE,
        [File(RUNTIME_BINARY_PATH, binary, 0o555)],
        entrypoint=["/" + RUNTIME_BINARY_PATH],
        user=RUNTIME_USER,
    )


def supervisor_image(
    binary: bytes, libraries: Mapping[str, bytes], ca_bundle: bytes
) -> Image:
    """``openshell-supervisor`` with its library closure (``{absolute path: bytes}``), the CA
    bundle and the files-only ``/etc``; no other file, no shell."""
    files = [File(SUPERVISOR_BINARY_PATH, binary, 0o555)]
    for path, data in sorted(libraries.items()):
        if not path.startswith("/") or ".." in path.split("/"):
            raise ValueError(f"library path {path!r} is absolute without ..")
        files.append(File(path.lstrip("/"), data, 0o555))
    files.append(File(CA_BUNDLE_PATH, ca_bundle, 0o444))
    files.extend(File(path, data, 0o444) for path, data in SUPERVISOR_ETC.items())
    files.append(File("tmp/.keep", b"", 0o444))
    return image(SUPERVISOR_REFERENCE, files, entrypoint=["/" + SUPERVISOR_BINARY_PATH])


def ldd_closure(ldd_output: str) -> list:
    """The absolute library paths ``ldd <binary>`` lists (the loader included), sorted; a
    ``not found`` line refuses."""
    paths = set()
    for line in ldd_output.splitlines():
        line = line.strip()
        if not line or line.startswith("linux-vdso") or line.startswith("statically"):
            continue
        if "not found" in line:
            raise ValueError(f"a library is missing: {line}")
        match = _LDD_PATH.search(line)
        if match is None:
            raise ValueError(f"an ldd line is unreadable: {line}")
        paths.add(match.group(1))
    return sorted(paths)


def write_oci_archive(target: Path | str, item: Image) -> None:
    """An OCI image layout tar holding the one image ``item`` (``podman load -i`` reads it),
    deterministic."""
    blobs = {
        hashlib.sha256(data).hexdigest(): data
        for data in (item.layer, item.config, item.manifest)
    }
    entry = {
        "mediaType": MANIFEST_MEDIA,
        "digest": "sha256:" + hashlib.sha256(item.manifest).hexdigest(),
        "size": len(item.manifest),
        "annotations": {"org.opencontainers.image.ref.name": item.reference},
    }
    files = [
        File("oci-layout", _json({"imageLayoutVersion": "1.0.0"})),
        File("index.json", _json({"schemaVersion": 2, "manifests": [entry]})),
    ]
    files.extend(File(f"blobs/sha256/{digest}", data) for digest, data in blobs.items())
    Path(target).write_bytes(layer_tar(files))


def archive_file(name: str) -> str:
    """The file name of an image's archive in the image's archive directory (``<name>.tar``)."""
    if name not in IMAGE_NAMES:
        raise ValueError(f"no OpenShell image is named {name!r}")
    return f"{name}.tar"


def write_archives(directory: Path | str, built: Mapping[str, Image]) -> dict:
    """Each image of ``built`` (``{runtime, supervisor}``) to its own archive in ``directory``
    (read-only, 0444); returns the image record: ``{name: {archive_sha256, id}}``."""
    if set(built) != set(IMAGE_NAMES):
        raise ValueError("the archives are the runtime and supervisor images")
    record = {}
    for name in IMAGE_NAMES:
        item = built[name]
        if item.reference != REFERENCES[name]:
            raise ValueError(f"the {name} image is tagged {item.reference!r}")
        target = Path(directory) / archive_file(name)
        target.unlink(missing_ok=True)
        write_oci_archive(target, item)
        os.chmod(target, ARCHIVE_MODE)
        record[name] = {
            "archive_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "id": item.image_id,
        }
    return record


def parse_record(document: Any) -> dict:
    """The image record as ``write_archives`` returns it: exactly the two images, each exactly
    its archive's sha256 and its image id. ValueError otherwise."""
    if not isinstance(document, dict) or set(document) != set(IMAGE_NAMES):
        raise ValueError("the image record names the runtime and supervisor images")
    record = {}
    for name in IMAGE_NAMES:
        entry = document[name]
        if not isinstance(entry, dict) or set(entry) != set(RECORD_KEYS):
            raise ValueError(f"the {name} entry names its archive_sha256 and id only")
        digest, image_id = entry["archive_sha256"], entry["id"]
        if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
            raise ValueError(f"the {name} archive_sha256 is not a sha256")
        if (
            not isinstance(image_id, str)
            or not image_id.startswith("sha256:")
            or not _HEX64.fullmatch(image_id[len("sha256:") :])
        ):
            raise ValueError(f"the {name} id is not an image id")
        record[name] = {"archive_sha256": digest, "id": image_id}
    return record


def check_archives(record: Mapping[str, Any], directory: Path | str) -> None:
    """The archive directory against the image record: exactly the two archives, each a regular
    file (opened without following a link) of this process's user, mode 0444, whose sha256 is
    the record's. The start's check before any load, and the role's at build. ValueError, or
    OSError for an unreadable directory or archive."""
    directory = Path(directory)
    listed = sorted(entry.name for entry in directory.iterdir())
    expected = sorted(archive_file(name) for name in IMAGE_NAMES)
    if listed != expected:
        raise ValueError(f"{directory} holds {listed}, not {expected}")
    for name in IMAGE_NAMES:
        path = directory / archive_file(name)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_IMODE(info.st_mode) != ARCHIVE_MODE
                or info.st_uid != os.geteuid()
            ):
                raise ValueError(
                    f"{path} is not this user's regular file of mode {ARCHIVE_MODE:04o}"
                )
            digest = hashlib.sha256()
            for chunk in iter(lambda: os.read(fd, 1024 * 1024), b""):
                digest.update(chunk)
        finally:
            os.close(fd)
        if digest.hexdigest() != record[name]["archive_sha256"]:
            raise ValueError(
                f"the {name} archive {path} is not the image record's"
                f" ({digest.hexdigest()})"
            )

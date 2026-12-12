"""The task image, pulled by digest from the stack mirror without a credential.

``podman <storage flags> pull <mirror>/<repository>@<manifest_digest>`` runs in the sandbox's
``pull`` cgroup. TLS is verified against the measured ``certs.d`` entry for the mirror;
the argv never carries ``--tls-verify``, ``--cert-dir``, ``--creds`` or ``--authfile``, and
podman runs with a fixed environment (no auth file, no proxy). Afterwards
``podman image inspect`` must give exactly ``manifest_digest`` and ``linux/amd64``. A pull
failure, a tmpfs that fills during the pull included, is ``image_pull_failed``; a mismatch is
``digest_mismatch``. Integrity comes from the digest.

The pull's ``TMPDIR`` is the sandbox's per-spawn staging directory on its own store filesystem
(``storage.prepare_staging``): made and read back after the source checks and
before the pull, removed after it whatever its result.

The same pull fills a shared member's image store (``chutes_sandbox.image_store``), with that
store's podman. The read-back also carries the image's unpacked size (``podman image inspect``'s
``Size``, ``size_bytes``) and its id (``Id``, ``image_id``), each None when podman gives none;
the store accounts for the size and tracks the id. An error raised after ``podman pull`` itself
succeeded (a refused read-back, or a staging directory that could not be removed) carries
``pulled = True``: the image is in the store, and the member image store removes it at once.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from chutes_sandboxd.podman import Podman, PodmanError

from .errors import BodyInvalid, DigestMismatch, ImagePullFailed, StorageFailed
from .quota import quota_exhausted
from .storage import prepare_staging, remove_staging

PULL_TIMEOUT_SECONDS = 840
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# The OCI distribution path-component grammar: separators ".", "_", "__" or runs of "-".
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPOSITORY = re.compile(rf"{_COMPONENT}(?:/{_COMPONENT})*")


def image_reference(image: Mapping[str, Any]) -> str:
    return f"{image['mirror']}/{image['repository']}@{image['manifest_digest']}"


def check_image_source(image: Mapping[str, Any], mirror: Mapping[str, str]) -> None:
    """Before any network action: the measured endpoint, the ``sandbox/`` prefix, a digest."""
    if image.get("mirror") != mirror["endpoint"]:
        raise BodyInvalid("image.mirror is not the measured mirror endpoint")
    repository = image.get("repository")
    if (
        not isinstance(repository, str)
        or not repository.startswith(mirror["repository_prefix"])
        or len(repository) > 255
        or not _REPOSITORY.fullmatch(repository)
    ):
        raise BodyInvalid("image.repository is outside the mirror's sandbox/ namespace")
    if not isinstance(image.get("manifest_digest"), str) or not _DIGEST.fullmatch(
        image["manifest_digest"]
    ):
        raise BodyInvalid("image.manifest_digest is not a sha256 digest")
    if image.get("platform") != "linux/amd64":
        raise BodyInvalid("image.platform is not linux/amd64")


def mirror_ca_sha256(certs_d: Path, endpoint: str) -> str:
    """sha256 of the installed ``/etc/containers/certs.d/<endpoint>/ca.crt`` (read back)."""
    return hashlib.sha256((certs_d / endpoint / "ca.crt").read_bytes()).hexdigest()


async def pull_image(
    podman: Podman,
    image: Mapping[str, Any],
    mirror: Mapping[str, str],
    *,
    mountinfo: Path,
    timeout: float = PULL_TIMEOUT_SECONDS,
) -> dict:
    """Pull by digest and read back; returns the task-image read-back and the image config."""
    check_image_source(image, mirror)
    reference = image_reference(image)
    prepare_staging(podman.paths, mountinfo)
    try:
        result = await podman.run(
            "pull", reference, child="pull", timeout=timeout, staging=True
        )
    except (OSError, PodmanError) as exc:
        raise ImagePullFailed(f"podman pull could not run: {exc}") from exc
    finally:
        removed = remove_staging(podman.paths)
    if not removed:
        error = StorageFailed("the pull's staging directory could not be removed")
        error.pulled = result.rc == 0
        raise error
    if result.rc != 0:
        stderr = result.stderr.decode("utf-8", "replace")
        error = ImagePullFailed(
            f"podman pull failed (rc={result.rc}): {stderr.strip()[:300]}"
        )
        # A pull that ran out of room (EDQUOT or ENOSPC, anywhere in podman's message) is
        # what the member image store evicts for.
        error.out_of_room = quota_exhausted(stderr)
        raise error
    try:
        return await _read_back(podman, image, reference)
    except (ImagePullFailed, DigestMismatch) as exc:
        exc.pulled = True  # pulled, then refused (the module docstring)
        raise


async def _read_back(podman: Podman, image: Mapping[str, Any], reference: str) -> dict:
    """``podman image inspect`` of the pulled image: exactly the requested digest and
    ``linux/amd64``."""
    inspected = await podman.run("image", "inspect", reference)
    if inspected.rc != 0:
        raise ImagePullFailed("podman image inspect failed after the pull")
    try:
        (document,) = json.loads(inspected.stdout)
    except (ValueError, TypeError) as exc:
        raise DigestMismatch("podman image inspect returned no single image") from exc
    platform = f"{document.get('Os')}/{document.get('Architecture')}"
    if document.get("Digest") != image["manifest_digest"]:
        raise DigestMismatch(
            f"the pulled image's digest {document.get('Digest')} is not the requested one"
        )
    if platform != "linux/amd64":
        raise DigestMismatch(f"the pulled image's platform is {platform}")
    config = document.get("Config") or {}
    size = document.get("Size")
    image_id = document.get("Id")
    return {
        "mirror": image["mirror"],
        "repository": image["repository"],
        "manifest_digest": document["Digest"],
        "platform": platform,
        "reference": reference,
        "image_config": {
            "config": {
                key: config[key]
                for key in ("User", "WorkingDir", "Env")
                if key in config
            }
        },
        "size_bytes": (size if type(size) is int and size >= 0 else None),  # noqa: E721
        "image_id": image_id if isinstance(image_id, str) else None,
    }

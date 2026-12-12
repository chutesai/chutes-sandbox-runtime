"""The shared member's image store, its eviction, and the lower-layer gate.

**The store.** ``/var/lib/containers/member-images`` on the member's encrypted scratch holds a
podman store of its own (``root``) and each fill's staging directory (``staging``). The directory
is tagged with ext4 project id 999 (inherited by everything under it) and held to the shape's
``image_store_quota_bytes`` and to that quota's share of the scratch's inodes
(``storage.image_store_inode_limit``: an image of very many small files runs out of the store's
inodes as a large one runs out of its bytes). The agent fills it by digest from the measured
mirror (``chutes_sandbox.pull``, the same checks as a sandbox's own pull), with podman in the
cgroup of the sandbox it fills for and without ``CAP_SYS_RESOURCE``, so the kernel holds the fill
to the store's quota. A slot never writes it: each slot's podman is given only a read-only, nosuid,
nodev bind mount of the store's root (``/run/chutes-sandbox/member-images/view``), attached as an
additional image store (``chutes_sandboxd.podman.global_flags``); the slot's writable layer and
any copy live in the slot's own store, under the slot's own quota.

**Eviction.** The store never grows past its quota. An image's unpacked size is known only once
it is pulled, so a fill that runs out of room (EDQUOT or ENOSPC) evicts the least recently used
image that no live or prepared slot holds (``acquire``'s holder; ``release`` drops it and counts
as the image's last use), and pulls again, until it fits. An image podman cannot remove is
skipped for the rest of that fill, and the next least recently used one is tried. When nothing
can be evicted the start fails ``slot_unavailable`` with reason ``image_store_full``
(``SlotUnavailable``) and nothing is appended to the member's ledger. Each fill and eviction is
logged on the member (this module's logger, the agent's journal), never in any container's
transcript.

**Only tracked content.** The store tracks each image it filled by its podman image id. An image
podman pulled but a later check refused (a digest or platform mismatch, an inspect failure, no
size or id) is removed at once (``podman rmi``), and the removal is checked: podman's listing of
the store must then hold no image the store does not track, else the start fails
``storage_failed``. The store starts empty (``prepare`` refuses a project that holds anything),
so the reclaim sweep runs at the start of every fill: it removes any untracked image an earlier
fill left (a pull killed after it committed the image, or a removal that failed) and checks the
listing again, so a leftover never turns into ``image_store_full``. Layers that no image owns
are not in podman's listing; the ``image_store_full`` log line gives the project's use beside
the tracked images' sizes, so such a leftover shows.

**Lower layers (the member's mode).** Every slot has its own uid map. Read-only
layers are shared between slots only if podman mounts them as idmapped overlay lower layers;
otherwise it makes a chowned copy of the image in each slot's store. The agent detects the mode
at each claim (``detect_lower_layers``, after ``prepare``): podman's ``Supports shifting`` for the
store, read as root, as the gate measures it (measured: a 155,724-path image ran in a small slot
whose project held 88 inodes). ``true`` is
``idmapped_shared``; anything else, the key absent included, is ``per_slot_copy`` (fail closed).
memberd signs the mode in ``member_open`` (``lower_layers``). The build measures the image's
expected mode the same way, from the image's own podman in the build VM (``build_record``,
``tools/build_lower_layers.py``), and its release declares it: the release provenance's
``sandbox_lower_layers`` and the pin set's shared pins' ``lower_layers``. sandbox-api applies its
image size and file count rules by the declared mode of the release in force, and refuses at
claim a member whose signed mode differs from its release's. The gate
(``tools/measure_shared_storage.py`` on a dev build) records a ``chutes.sandbox-lower-layers.v1``
measurement, and ``decide_lower_layers`` checks that a member that shifts really shares its
lowers (no copy in any slot, every container ran and saw ``0:0``).

* **``idmapped_shared``:** one copy of each image, in this store, mapped per slot at mount time.
  A slot's quota holds only what the slot writes (its container's upper layer, podman's state),
  so ``check_slot_image`` keeps only the writable rule: 512 MiB of writable space within the
  class's quota, whatever the image's size. A slot's own writes stay under its block and inode
  limits: they are files in its project, and the create still runs without
  ``CAP_SYS_RESOURCE``.
* **``per_slot_copy``:** each slot's copy counts against its ``quota_bytes``, so an image whose
  unpacked size plus 512 MiB of writable space exceeds the slot class's quota is refused before
  the container is created (``check_slot_image``: ``slot_unavailable``, reason
  ``image_exceeds_slot_class``; the API refuses it first). The copy's files count against
  the slot's inode limit too, and the slot's ``podman create`` runs without ``CAP_SYS_RESOURCE``
  (``Host.slot_copy_podman``; its other podman calls keep it, ``Host.podman``), so the kernel
  holds the copy to both limits: an image with more files than the class's inode limit fails at
  its copy (``slot_unavailable``, reason ``image_too_many_files``, its message naming the class's
  limits: ``member.copy_refusal``), and copies can never take the scratch's inodes past what
  the claim checked. The agent has no inode counterpart of
  ``check_slot_image``: the store shares layers between images, so a fill's inode use is not an
  image's file count. The API refuses such an image at create when it knows the image's file
  count (``image_too_many_files``).

A store made with ``idmapped_shared`` and never detected (the gate's tool, tests) checks at its
first fill that podman reports ``Supports shifting: true`` for it, and refuses otherwise.

Live checks: the gate and the data-disk size are measured on a dev build of each TEE; a domain's
containers run from the store; a slot's podman cannot write the store, and one slot's fill or
quota exhaustion leaves a co-tenant running; the store's fill and eviction log is read on a
packed member.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from chutes_sandboxd.podman import (
    CHILD_CGROUPS,
    member_store_dir,
    member_store_paths,
    member_store_view,
    sandbox_cgroup,
)

from . import pull
from .errors import (
    ImagePullFailed,
    ReadbackMismatch,
    SlotUnavailable,
    StartError,
    StorageFailed,
)
from .host import Host, HostCommandError, mount_of
from .storage import (
    IMAGE_STORE_PROJECT_ID,
    SCRATCH_DEVICE,
    image_store_inode_limit,
    prepare_temp,
)

logger = logging.getLogger("chutes_sandbox.image_store")

# The member's lower-layer modes (module docstring), the shared module's ``member_open`` values
# (``ss.LOWER_LAYER_MODES``; sandbox-api's ``shapes`` reads these literals).
IDMAPPED_SHARED = "idmapped_shared"
PER_SLOT_COPY = "per_slot_copy"
LOWER_LAYER_MODES = ("idmapped_shared", "per_slot_copy")
# The mode of a store before its claim's detection, and of an unknown shifting answer.
FAIL_CLOSED_LOWER_LAYERS = "per_slot_copy"
# The writable rule: this much writable space fits the slot class's quota, in either mode; under
# the per-slot copy the image's unpacked size counts beside it.
WRITABLE_RESERVE_BYTES = 512 * 1024**2
# The claim's ``podman info`` runs in a cgroup of its own under the sandboxes' base (no slot
# exists then), made for it and removed after it. No sandbox id or slot token has this form.
LOWER_LAYERS_PROBE_KEY = "member-lower-layers"
MEASUREMENT_SCHEMA = "chutes.sandbox-lower-layers.v1"
# The gate's test image must carry at least this many inodes, so that a per-slot copy (one
# upper inode per file) and no copy cannot be confused.
MIN_MEASURED_INODES = 1000
VIEW_OPTIONS = "remount,bind,ro,nosuid,nodev"
INFO_TIMEOUT_SECONDS = 60
LIST_TIMEOUT_SECONDS = 60
RMI_TIMEOUT_SECONDS = 120
# podman's image id: the image's config digest, 64 lowercase hex digits.
_IMAGE_ID = re.compile(r"[0-9a-f]{64}")
# The gate's probe: ``stat -c %u:%g`` of a root-owned file of the test image, run in each
# measured slot. A uid map applied correctly shows it as root's inside the container.
PROBE_OWNER = "0:0"
# The image's expected mode, measured at build time from the image's own podman as the
# claim reads it (``podman_info_facts``; ``tools/build_lower_layers.py`` in the build VM). The
# build's record (``build_record``) is kept beside the build's outputs; its provenance block
# (``PROVENANCE_BLOCK_KEYS``, ``provenance_block``) is the release provenance's
# ``sandbox_lower_layers``, which the pin set's shared pins carry as ``lower_layers``.
BUILD_RECORD_SCHEMA = "chutes.sandbox-build-lower-layers.v1"
BUILD_RECORD_KEYS = (
    "kernel_release",
    "mode",
    "podman_version",
    "schema",
    "supports_shifting",
)
PROVENANCE_BLOCK_KEYS = ("mode", "podman_version", "supports_shifting")
# A version or kernel release as podman reports it; a shifting answer as ``_read_shifting``
# keeps it (lowercased, "" when podman names none).
_BUILD_TEXT = re.compile(r"[0-9A-Za-z._+~:-]{1,64}")
_SHIFTING_TEXT = re.compile(r"[a-z0-9]{0,16}")


def lower_layers_mode(supports_shifting: str | None) -> str:
    """The member's mode from podman's ``Supports shifting`` as read: ``idmapped_shared`` for
    ``true`` only, else ``per_slot_copy`` (fail closed: ``false``, absent or anything else).
    """
    if isinstance(supports_shifting, str) and supports_shifting.lower() == "true":
        return IDMAPPED_SHARED
    return PER_SLOT_COPY


def podman_info_facts(stdout: bytes | str) -> dict:
    """``podman info --format json``'s facts the mode is read from: the store's graph driver's
    ``Supports shifting`` (lowercased; ``""`` when podman names none), podman's version and the
    kernel it reports (``version.Version``, ``host.kernel``; None when absent). ValueError when
    the output is not podman info's JSON with a graph status (the claim's StorageFailed).
    """
    try:
        document = json.loads(stdout)
        status = document["store"]["graphStatus"]
        if not isinstance(status, dict):
            raise TypeError("graphStatus is not an object")
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("podman info gave no graph status") from exc
    value = status.get("Supports shifting")

    def text(*keys: str) -> str | None:
        item: Any = document
        for key in keys:
            item = item.get(key) if isinstance(item, dict) else None
        return item if isinstance(item, str) else None

    return {
        "supports_shifting": "" if value is None else str(value).lower(),
        "podman_version": text("version", "Version"),
        "kernel_release": text("host", "kernel"),
    }


def build_record(facts: Mapping[str, Any]) -> dict:
    """The build's ``chutes.sandbox-build-lower-layers.v1`` record from ``podman_info_facts``:
    the mode ``lower_layers_mode`` gives the shifting answer, as the claim's detection does.
    ValueError when a fact is missing or out of form (``check_build_record``)."""
    return check_build_record(
        {
            "schema": BUILD_RECORD_SCHEMA,
            "mode": lower_layers_mode(facts.get("supports_shifting")),
            "supports_shifting": facts.get("supports_shifting"),
            "podman_version": facts.get("podman_version"),
            "kernel_release": facts.get("kernel_release"),
        }
    )


def check_build_record(record: Any) -> dict:
    """A build record as ``build_record`` writes it: exactly ``BUILD_RECORD_KEYS``, the schema,
    the shifting answer as the claim keeps it, the version and kernel podman reported, and the
    mode that answer gives (``idmapped_shared`` for ``true`` only). ValueError otherwise.
    """
    if not isinstance(record, dict) or sorted(record) != list(BUILD_RECORD_KEYS):
        raise ValueError(f"a build record holds exactly {list(BUILD_RECORD_KEYS)}")
    if record["schema"] != BUILD_RECORD_SCHEMA:
        raise ValueError(f"the build record is not {BUILD_RECORD_SCHEMA}")
    shifting = record["supports_shifting"]
    if not isinstance(shifting, str) or not _SHIFTING_TEXT.fullmatch(shifting):
        raise ValueError("the build record's supports_shifting is out of form")
    for key in ("podman_version", "kernel_release"):
        if not isinstance(record[key], str) or not _BUILD_TEXT.fullmatch(record[key]):
            raise ValueError(f"the build record's {key} is out of form")
    if record["mode"] != lower_layers_mode(shifting):
        raise ValueError("the build record's mode is not its shifting answer's")
    return dict(record)


def provenance_block(record: Mapping[str, Any]) -> dict:
    """The release provenance's ``sandbox_lower_layers`` of a checked build record."""
    checked = check_build_record(dict(record))
    return {key: checked[key] for key in PROVENANCE_BLOCK_KEYS}


def slot_image_fits(image_bytes: int, quota_bytes: int, lower_layers: str) -> bool:
    """The image size rule: 512 MiB of writable space fits the quota, always; under the per-slot
    copy the image's unpacked size counts beside it (with ``idmapped_shared`` the copy is not
    made).
    """
    if lower_layers not in LOWER_LAYER_MODES:
        raise ValueError(f"unknown lower-layer mode {lower_layers!r}")
    copied = image_bytes if lower_layers == PER_SLOT_COPY else 0
    return copied + WRITABLE_RESERVE_BYTES <= quota_bytes


def check_slot_image(image_bytes: int, quota_bytes: int, lower_layers: str) -> None:
    """The image size rule at the agent: refuse an image that does not fit the slot class
    (``slot_unavailable``, ``image_exceeds_slot_class``) by ``slot_image_fits`` in the member's
    mode."""
    if not slot_image_fits(image_bytes, quota_bytes, lower_layers):
        copied = (
            f"the image's {image_bytes} bytes plus "
            if lower_layers == PER_SLOT_COPY
            else ""
        )
        raise SlotUnavailable(
            "image_exceeds_slot_class",
            f"{copied}{WRITABLE_RESERVE_BYTES} writable bytes exceed the slot class's "
            f"quota of {quota_bytes} bytes ({lower_layers})",
        )


def decide_lower_layers(measurement: Mapping[str, Any]) -> str:
    """The gate's decision over a ``chutes.sandbox-lower-layers.v1`` measurement: two or more
    slots with distinct uid bases each created a container from one image of the store and then
    ran it (``run_rc``, and ``owner``: the probe's ``stat -c %u:%g`` of a root-owned file of the
    image, read inside the container).

    ``idmapped_shared``: podman reports ``Supports shifting: true``, no slot's project holds more than
    a tenth of the store's inodes after its create (no copy), and every slot's container ran
    (``run_rc`` 0) and saw the probe file as ``0:0`` (the shared lowers mounted and mapped).
    ``per_slot_copy``: every slot holds at least half of them (a copy of the image), or podman
    cannot shift. Anything else is inconclusive (ValueError): the measurement is repeated,
    never guessed."""
    if measurement.get("schema") != MEASUREMENT_SCHEMA:
        raise ValueError("not a chutes.sandbox-lower-layers.v1 measurement")
    store_inodes = measurement.get("store_inodes")
    slots = measurement.get("slots")
    if type(store_inodes) is not int or store_inodes < MIN_MEASURED_INODES:
        raise ValueError(
            f"the test image holds {store_inodes!r} inodes; the gate needs at least "
            f"{MIN_MEASURED_INODES}"
        )
    if not isinstance(slots, list) or len(slots) < 2:
        raise ValueError("the gate measures at least two slots")
    bases = [slot.get("uid_base") for slot in slots]
    inodes = [slot.get("inodes") for slot in slots]
    if len(set(bases)) != len(bases) or not all(
        type(value) is int and value >= 0 for value in inodes
    ):
        raise ValueError("each measured slot has its own uid base and an inode count")
    shifting = measurement.get("supports_shifting") == "true"
    no_copy = all(value * 10 <= store_inodes for value in inodes)
    copied = all(value * 2 >= store_inodes for value in inodes)
    ran = all(
        type(slot.get("run_rc")) is int
        and slot["run_rc"] == 0
        and slot.get("owner") == PROBE_OWNER
        for slot in slots
    )
    if shifting and no_copy and ran:
        return IDMAPPED_SHARED
    if copied:
        return PER_SLOT_COPY
    runs = [(slot.get("run_rc"), slot.get("owner")) for slot in slots]
    raise ValueError(
        f"inconclusive: supports_shifting {measurement.get('supports_shifting')!r}, slot "
        f"inodes {inodes} against {store_inodes} in the store, runs (rc, owner) {runs}"
    )


@dataclass
class StoredImage:
    reference: str
    image_id: str
    size_bytes: int
    readback: dict
    last_used: int
    holders: set = field(default_factory=set)
    # Set while a fill's eviction removes it (``podman rmi``): no new holder takes it then.
    evicting: bool = False


class MemberImageStore:
    """The member image store of one shared member (one per agent, from the claim on)."""

    def __init__(
        self,
        host: Host,
        *,
        quota_bytes: int,
        mirror: Mapping[str, str],
        lower_layers: str = FAIL_CLOSED_LOWER_LAYERS,
        clock: Callable[[], int] = time.monotonic_ns,
    ):
        if lower_layers not in LOWER_LAYER_MODES:
            raise ValueError(f"unknown lower-layer mode {lower_layers!r}")
        if type(quota_bytes) is not int or quota_bytes <= 0 or quota_bytes % 1024:
            raise ValueError(f"image store quota {quota_bytes!r}")
        self.host = host
        self.quota_bytes = quota_bytes
        self.mirror = dict(mirror)
        self.lower_layers = lower_layers
        self.clock = clock
        self.directory = member_store_dir(host.paths.scratch_root)
        self.paths = member_store_paths(
            run_root=host.paths.run_root, scratch_root=host.paths.scratch_root
        )
        self.view = member_store_view(host.paths.run_root)
        self.supports_shifting: str | None = None
        self._images: dict[str, StoredImage] = {}
        self._lock = asyncio.Lock()
        self._prepared = False

    # the claim ------------------------------------------------------------------------------

    async def prepare(self) -> dict:
        """At claim, before any slot: the store directory (0700, project 999 with inherit, the
        hard limit), the podman root, the run-side directories and the read-only view; read
        back. The project must be empty (a fresh scratch). StorageFailed or ReadbackMismatch.
        """
        quota = self.host.quota
        try:
            mount = mount_of(self.directory.parent, self.host.paths.mountinfo)
            if mount is None or mount.source != SCRATCH_DEVICE:
                raise ReadbackMismatch(
                    f"{self.directory.parent} is not on {SCRATCH_DEVICE}: {mount}"
                )
            before = quota.usage(SCRATCH_DEVICE, IMAGE_STORE_PROJECT_ID)
            if before.used_bytes or before.used_inodes:
                raise StorageFailed(
                    f"project {IMAGE_STORE_PROJECT_ID} already holds {before.used_bytes} bytes"
                )
            self.directory.mkdir(mode=0o700, exist_ok=False)
            os.chmod(self.directory, 0o700)
            quota.set_project(self.directory, IMAGE_STORE_PROJECT_ID)
            quota.set_limit(
                SCRATCH_DEVICE,
                IMAGE_STORE_PROJECT_ID,
                self.quota_bytes,
                image_store_inode_limit(self.quota_bytes),
            )
            self.paths.root.mkdir(mode=0o700, exist_ok=False)
            prepare_temp(self.paths)  # its podman's TMPDIR, under the store's project
            base = self.view.parent
            base.mkdir(mode=0o700, exist_ok=False)
            for directory in (self.paths.runroot, self.paths.tmpdir, self.view):
                directory.mkdir(mode=0o700, exist_ok=False)
            await self.host.check(
                ["mount", "--bind", str(self.paths.root), str(self.view)],
                "bind the member image store's view",
            )
            await self.host.check(
                ["mount", "-o", VIEW_OPTIONS, str(self.view)],
                "make the member image store's view read-only",
            )
        except (OSError, HostCommandError) as exc:
            raise StorageFailed(f"the member image store setup failed: {exc}") from exc
        readback = self.readback()
        self._prepared = True
        logger.info(
            "member image store prepared: %s bytes, lower layers %s",
            self.quota_bytes,
            self.lower_layers,
        )
        return readback

    def readback(self) -> dict:
        """The store as it reads back: its tag and limit, its use, and the view (a read-only,
        nosuid, nodev bind of the store's root on the encrypted scratch). ReadbackMismatch.
        """
        quota = self.host.quota
        try:
            tag = quota.project_of(self.directory)
            usage = quota.usage(SCRATCH_DEVICE, IMAGE_STORE_PROJECT_ID)
        except OSError as exc:
            raise ReadbackMismatch(
                f"the member image store's quota is unreadable: {exc}"
            ) from exc
        if tag != (IMAGE_STORE_PROJECT_ID, True):
            raise ReadbackMismatch(f"the member image store is tagged {tag}")
        if usage.hard_bytes != self.quota_bytes:
            raise ReadbackMismatch(
                f"the member image store's limit reads back as {usage.hard_bytes}"
            )
        if usage.hard_inodes != image_store_inode_limit(self.quota_bytes):
            raise ReadbackMismatch(
                f"the member image store's inode limit reads back as {usage.hard_inodes}"
            )
        scratch = mount_of(self.directory.parent, self.host.paths.mountinfo)
        view = mount_of(self.view, self.host.paths.mountinfo)
        if scratch is None or view is None:
            raise ReadbackMismatch("the member image store's view is not mounted")
        root = "/" + str(self.paths.root.relative_to(scratch.mount_point))
        options = set(view.options.split(","))
        if (
            view.mount_point != str(self.view)
            or view.source != SCRATCH_DEVICE
            or view.root != root
            or not {"ro", "nosuid", "nodev"} <= options
        ):
            raise ReadbackMismatch(
                f"the member image store's view reads back as {view}"
            )
        return {
            "directory": str(self.directory),
            "project_quota_id": IMAGE_STORE_PROJECT_ID,
            "quota_bytes": usage.hard_bytes,
            "inode_limit": usage.hard_inodes,
            "used_bytes": usage.used_bytes,
            "view": str(self.view),
            "lower_layers": self.lower_layers,
            "supports_shifting": self.supports_shifting,
            "images": sorted(self._images),
        }

    # slots ----------------------------------------------------------------------------------

    def holds(self) -> set[str]:
        """References some live or prepared slot holds."""
        return {ref for ref, entry in self._images.items() if entry.holders}

    async def acquire(
        self,
        image: Mapping[str, Any],
        holder: str,
        *,
        sandbox_id: str,
        slot_quota_bytes: int,
    ) -> dict:
        """The image for the slot ``holder`` (a sandbox id or a prepared slot's token): taken
        from the store, or pulled into it (evicting as the module docstring says) with podman in
        ``sandbox_id``'s cgroup; then, under the per-slot-copy fallback, checked against the
        slot class's quota. Returns the pull read-back (``chutes_sandbox.pull``). Raises
        SlotUnavailable (``image_store_full``, ``image_exceeds_slot_class``), BodyInvalid,
        ImagePullFailed, DigestMismatch, StorageFailed or ReadbackMismatch; the holder is
        registered only on success.

        An image the store holds is taken at once, without waiting for a fill of another image
        under way (a warm start's image beside a prepared slot's fill): only a
        fill and its evictions wait for each other, and an image being evicted is not taken
        until its eviction ends (then filled again, or taken if podman kept it)."""
        if not self._prepared:
            raise StorageFailed("the member image store is not prepared")
        pull.check_image_source(image, self.mirror)
        reference = pull.image_reference(image)
        entry = self._images.get(reference)
        if entry is not None and not entry.evicting:
            check_slot_image(entry.size_bytes, slot_quota_bytes, self.lower_layers)
            entry.holders.add(holder)
            entry.last_used = self.clock()
            return copy.deepcopy(entry.readback)
        async with self._lock:
            entry = self._images.get(reference)
            if entry is None:
                podman = self.host.member_store_podman(sandbox_id)
                await self._check_lower_layers(podman)
                entry = await self._fill(podman, image, reference)
            check_slot_image(entry.size_bytes, slot_quota_bytes, self.lower_layers)
            entry.holders.add(holder)
            entry.last_used = self.clock()
            return copy.deepcopy(entry.readback)

    def release(self, holder: str) -> list[str]:
        """The slot ``holder`` no longer uses its images (its teardown ended, or its start
        failed); each image it held was last used now. Returns the references it held.

        Not for a slot whose storage teardown failed (``storage.release_slot_storage``
        ``"failed"``, the index quarantined): its container's overlay may still use the store's
        layers as lowers, so it keeps holding its images until the index is cleared."""
        released = []
        now = None
        for reference, entry in self._images.items():
            if holder in entry.holders:
                entry.holders.discard(holder)
                if now is None:
                    now = self.clock()
                entry.last_used = now
                released.append(reference)
        return sorted(released)

    # fills and evictions --------------------------------------------------------------------

    async def detect_lower_layers(self) -> str:
        """At the claim, after ``prepare`` (module docstring): podman's
        ``Supports shifting`` for the store decides the member's mode (``lower_layers_mode``),
        which the store applies to every slot from then on and memberd signs in
        ``member_open``. podman runs in a cgroup of its own (``LOWER_LAYERS_PROBE_KEY``: no slot
        exists yet), removed after it. StorageFailed when podman info cannot run or answers
        out of form; a missing shifting answer is ``per_slot_copy``."""
        if not self._prepared:
            raise StorageFailed("the member image store is not prepared")
        parent = sandbox_cgroup(LOWER_LAYERS_PROBE_KEY, self.host.paths.cgroup_root)
        # The sandboxes' base too when the probe makes it: the probe leaves no cgroup behind.
        wanted = [parent.parent] if not parent.parent.exists() else []
        wanted += [parent, *(parent / child for child in CHILD_CGROUPS)]
        # Only what this probe made is removed: a cgroup that was there
        # already (a leftover probe of an earlier attempt) fails the claim and stays.
        made: list = []
        try:
            for path in wanted:
                path.mkdir(exist_ok=False)
                made.append(path)
        except OSError as exc:
            self._remove_probe(made)
            raise StorageFailed(f"the lower-layer probe's cgroup: {exc}") from exc
        try:
            podman = self.host.member_store_podman(LOWER_LAYERS_PROBE_KEY)
            shifting = await self._read_shifting(podman)
        finally:
            self._remove_probe(made)
        self.supports_shifting = shifting
        self.lower_layers = lower_layers_mode(shifting)
        logger.info(
            "member image store: podman reports Supports shifting %r: lower layers %s",
            shifting,
            self.lower_layers,
        )
        return self.lower_layers

    def _remove_probe(self, made: list) -> None:
        """The cgroups this probe made (``made``, in the order made), deepest first."""
        for path in reversed(made):
            if not path.exists():
                continue
            try:
                self.host.rmdir(path)
            except OSError:
                logger.warning("the lower-layer probe's cgroup %s stays", path)

    async def _read_shifting(self, podman) -> str:
        """podman info's ``Supports shifting`` for the store's graph driver, lowercased (``""``
        when podman names none). StorageFailed when podman info fails or is not its JSON.
        """
        try:
            result = await podman.run(
                "info", "--format", "json", timeout=INFO_TIMEOUT_SECONDS
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise StorageFailed(f"podman info could not run: {exc}") from exc
        if result.rc != 0:
            raise StorageFailed("podman info failed on the member image store")
        try:
            return podman_info_facts(result.stdout)["supports_shifting"]
        except ValueError as exc:
            raise StorageFailed(
                "podman info gave no graph status for the member image store"
            ) from exc

    async def _check_lower_layers(self, podman) -> None:
        """Once, at the first fill of a store whose claim did not detect its mode (the gate's
        tool, tests): what podman reports for the store's graph driver. In the
        ``idmapped_shared`` mode, a podman that cannot shift is ReadbackMismatch."""
        if self.supports_shifting is not None:
            return
        shifting = await self._read_shifting(podman)
        self.supports_shifting = shifting
        logger.info(
            "member image store: podman reports Supports shifting %r (lower layers %s)",
            shifting,
            self.lower_layers,
        )
        if self.lower_layers == IDMAPPED_SHARED and shifting != "true":
            raise ReadbackMismatch(
                "the idmapped shared lower layers are not available on this member"
            )

    async def _fill(self, podman, image: Mapping[str, Any], reference: str):
        """Pull ``reference`` into the store (the module docstring: the reclaim sweep first,
        eviction while out of room, a refused image removed at once)."""
        await self._reclaim(podman)
        unremovable: list[str] = []
        while True:
            try:
                readback = await pull.pull_image(
                    podman, image, self.mirror, mountinfo=self.host.paths.mountinfo
                )
                entry = self._new_entry(reference, readback)
                break
            except StartError as exc:
                if getattr(exc, "pulled", False):
                    await self._discard(podman, reference, exc)
                if not getattr(exc, "out_of_room", False):
                    raise
                victim = self._lru_unheld(unremovable)
                if victim is None:
                    self._log_full(reference, unremovable)
                    raise SlotUnavailable(
                        "image_store_full",
                        f"the member image store cannot take {reference}: {exc}",
                    ) from exc
                if not await self._evict(podman, victim):
                    unremovable.append(victim.reference)
        self._images[reference] = entry
        logger.info(
            "member image store: filled %s (%d bytes, image %s)",
            reference,
            entry.size_bytes,
            entry.image_id,
        )
        return entry

    def _new_entry(self, reference: str, readback: dict) -> StoredImage:
        """The pulled image's entry; ImagePullFailed (``pulled``) when podman gave no size or
        no id for it."""
        size = readback.get("size_bytes")
        image_id = readback.get("image_id")
        problem = None
        if type(size) is not int or size < 0:
            problem = "podman image inspect gave no image size"
        elif not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
            problem = "podman image inspect gave no image id"
        if problem is not None:
            error = ImagePullFailed(problem)
            error.pulled = True
            raise error
        return StoredImage(
            reference=reference,
            image_id=image_id,
            size_bytes=size,
            readback=readback,
            last_used=self.clock(),
        )

    def _lru_unheld(self, skip: Iterable[str] = ()) -> StoredImage | None:
        skip = set(skip)
        candidates = [
            entry
            for entry in self._images.values()
            if not entry.holders and entry.reference not in skip
        ]
        if not candidates:
            return None
        return min(candidates, key=lambda entry: (entry.last_used, entry.reference))

    def _log_full(self, reference: str, unremovable: list[str]) -> None:
        """The refusal's log line, with the store's project use beside the tracked images'
        sizes, so content the store does not account for shows."""
        tracked = sum(entry.size_bytes for entry in self._images.values())
        try:
            used = self.host.quota.usage(
                SCRATCH_DEVICE, IMAGE_STORE_PROJECT_ID
            ).used_bytes
        except OSError:
            used = None
        logger.warning(
            "member image store full: %s does not fit and nothing is evictable (held %s, "
            "not removable %s; project %d uses %s bytes, its tracked images %d bytes)",
            reference,
            sorted(self.holds()),
            unremovable,
            IMAGE_STORE_PROJECT_ID,
            used,
            tracked,
        )

    async def _evict(self, podman, entry: StoredImage) -> bool:
        """``podman rmi`` of an unheld image: True when it is gone, False when podman could
        not remove it (logged; the fill goes on to the next least recently used image).
        """
        if entry.holders:
            raise AssertionError("an image a slot holds is never evicted")
        entry.evicting = True
        try:
            failure = await self._rmi(podman, entry.reference)
        finally:
            entry.evicting = False
        if failure is not None:
            logger.warning(
                "member image store: could not evict %s: %s", entry.reference, failure
            )
            return False
        del self._images[entry.reference]
        logger.info(
            "member image store: evicted %s (%d bytes, least recently used)",
            entry.reference,
            entry.size_bytes,
        )
        return True

    async def _rmi(self, podman, target: str) -> str | None:
        """``podman rmi`` of a reference or an image id: None when it succeeded, else why not."""
        try:
            result = await podman.run("rmi", target, timeout=RMI_TIMEOUT_SECONDS)
        except (OSError, asyncio.TimeoutError) as exc:
            return f"podman rmi could not run: {exc}"
        if result.rc != 0:
            detail = result.stderr.decode("utf-8", "replace").strip()[:300]
            return f"podman rmi failed (rc={result.rc}): {detail}"
        return None

    # tracked content only -------------------------------------------------------------------

    async def _stored_ids(self, podman) -> list[str]:
        """The ids of every image podman lists in the store. StorageFailed."""
        try:
            result = await podman.run(
                "images", "--all", "--format", "json", timeout=LIST_TIMEOUT_SECONDS
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise StorageFailed(f"podman images could not run: {exc}") from exc
        if result.rc != 0:
            detail = result.stderr.decode("utf-8", "replace").strip()[:300]
            raise StorageFailed(
                f"podman images failed on the member image store: {detail}"
            )
        try:
            listed = json.loads(result.stdout) if result.stdout.strip() else []
            ids = [entry["Id"] for entry in listed or []]
        except (ValueError, KeyError, TypeError) as exc:
            raise StorageFailed("podman images listed no image ids") from exc
        if not all(
            isinstance(value, str) and _IMAGE_ID.fullmatch(value) for value in ids
        ):
            raise StorageFailed(f"podman images listed ids {ids!r}")
        return list(dict.fromkeys(ids))

    def _untracked(self, ids: Iterable[str]) -> list[str]:
        tracked = {entry.image_id for entry in self._images.values()}
        return [value for value in ids if value not in tracked]

    async def _reclaim(self, podman) -> None:
        """The reclaim sweep: ``podman rmi`` of every image in the store that it does not track,
        then the listing again must hold none. StorageFailed (logged)."""
        untracked = self._untracked(await self._stored_ids(podman))
        if not untracked:
            return
        failures = {}
        for image_id in untracked:
            failure = await self._rmi(podman, image_id)
            if failure is not None:
                failures[image_id] = failure
        left = self._untracked(await self._stored_ids(podman))
        if left:
            logger.error(
                "member image store: untracked images %s remain after the reclaim sweep (%s)",
                left,
                failures,
            )
            raise StorageFailed(
                f"the member image store holds untracked images {left}: {failures}"
            )
        logger.warning(
            "member image store: reclaimed untracked images %s", sorted(untracked)
        )

    async def _discard(self, podman, reference: str, error: StartError) -> None:
        """An image podman pulled but a check refused: ``podman rmi`` of it, checked by the
        reclaim sweep. StorageFailed (from ``error``) when it is not gone."""
        logger.warning(
            "member image store: %s was pulled and refused (%s); removing it",
            reference,
            error,
        )
        failure = await self._rmi(podman, reference)
        try:
            await self._reclaim(podman)
        except StorageFailed as failed:
            raise StorageFailed(
                f"the refused image {reference} was not removed ({failed}); the fill had "
                f"failed: {error}"
            ) from error
        logger.info(
            "member image store: removed the refused %s (rmi: %s)",
            reference,
            failure or "ok",
        )


def lower_layers_measurement(
    *,
    supports_shifting: str | None,
    store_inodes: int,
    store_bytes: int,
    image: Mapping[str, Any],
    slots: Iterable[Mapping[str, Any]],
    graph_options: Mapping[str, Any],
    environment: Mapping[str, Any],
) -> dict:
    """A ``chutes.sandbox-lower-layers.v1`` record (the gate's evidence) with its decision; an
    inconclusive measurement records ``decision: null`` and the reason."""
    record = {
        "schema": MEASUREMENT_SCHEMA,
        "supports_shifting": supports_shifting,
        "store_inodes": store_inodes,
        "store_bytes": store_bytes,
        "image": dict(image),
        "slots": [dict(slot) for slot in slots],
        "graph_options": dict(graph_options),
        "environment": dict(environment),
    }
    try:
        record["decision"] = decide_lower_layers(record)
        record["inconclusive"] = None
    except ValueError as exc:
        record["decision"] = None
        record["inconclusive"] = str(exc)
    return record

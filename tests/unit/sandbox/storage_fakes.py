"""Fakes: ext4 project quotas over a temporary tree, and a shared member's TD.

``FakeQuota`` keeps the project tags and limits the agent sets and computes each project's use
from the files under its tagged directories (a file belongs to the nearest tagged ancestor, as
``FS_XFLAG_PROJINHERIT`` makes it); ``write`` is a writer held to that project's hard limit
(EDQUOT). Files grow sparse, so a "GiB" costs no disk. ``touch`` (and ``write`` of a new file)
takes an inode: EDQUOT at the project's inode limit, ENOSPC when the filesystem's inodes
(``inodes_total``, counted over ``root``) are all used, as ext4 answers. A writer that keeps
``CAP_SYS_RESOURCE`` (``held=False``) is not held to a project's hard limits, as the kernel's
``ignore_hardlimit``; the filesystem's own inodes still run out.

``SharedTD`` is ``FakeTD`` with that quota, a statvfs of a chosen size, the bind and remount of the
member image store's view, ``rm`` and ``blockdev``, and a podman that fills, inspects, lists and
removes images in the member image store (by size, against the store's quota; ``rmi`` by reference
or by image id), creates slot containers (with ``copies``: a chowned copy of the image in the slot's
own store, the per-slot-copy fallback; without: idmapped lowers, no copy) and starts them (``start
--attach`` prints ``run_owner`` and exits ``start_rc``). A podman process whose child did not drop
``CAP_SYS_RESOURCE`` before exec (``Host.capability_dropper``) writes past the project limits, as
root does on ext4. Every podman command on a store that exists also writes podman's state there
first (``_state_db``): podman keeps its SQLite state DB in the store's root (``<root>/db.sql``) and
c/storage rewrites its JSON through a temporary file beside it, so each command makes a new file
there (the DB's journal: an inode and ``STATE_DB_BYTES``) and removes it at its clean close. Held to
the project's limits like the command's other writes, it fails ``unable to open database file`` (rc
125) in a store the workload filled to its inode or block limit, unless the podman kept
``CAP_SYS_RESOURCE`` (as measured live: under inode exhaustion podman failed so and the slot's
teardown failed). ``state_db_failures`` lists each refusal ``(command, errno, held)``. A create
refused at the quota answers podman's own message for it (libpod's setupStorage over c/storage's
ID-map chown, ``COPY_REFUSAL``: the failing file's absolute path, then ``disk quota exceeded``),
after any ``create_warnings`` lines (podman's ``level=warning`` lines come first); ``copy_dir`` puts
the copy's files under that image directory, so the path can be as long as a deep ``node_modules``
tree's. Each created container's argv is kept by name (``created_by_name``; ``container inspect``
reads the named one back), and ``rename`` and ``rm`` (any number of names, ``--ignore``) follow
podman's effect on that table (``renamed``, ``removed_containers``: a prepared
slot's container is renamed at its take and removed by name at its teardown), and on the store's
state record of it (``FakeTD.record_create``: a create records its OCI spec in ``<root>/db.sql``, a
successful ``start`` writes its ``config.json``). ``image_overrides`` and ``inspect_fails`` make a
pulled image's inspect refuse it, ``rmi_fails`` makes its removal fail, and ``plant`` leaves an
image in the store that the store did not fill (an interrupted pull).

The kernel and podman behaviour these stand in for is measured live.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

from chutes_sandbox.quota import QuotaUsage
from chutes_sandbox.storage import SCRATCH_DEVICE
from chutes_sandboxd.podman import CAP_SYS_RESOURCE, member_store_paths

from .fakes import MIRROR, FakeProcess, FakeTD

GIB = 1024**3
# One podman command's state write in its store's root: the state DB's journal (SQLite's WAL
# and shared-memory pages; c/storage's temporary JSON is the same kind of write).
STATE_DB_BYTES = 32768
# FakeQuota counts a project's inodes exactly (a tree walk) at most this far from its limit.
NEAR_LIMIT = 32
DIGESTS = {
    name: "sha256:" + (name * 64)[:64] for name in ("a", "b", "c", "d", "e", "f")
}


def image(name: str, repository: str = "sandbox/k9/test") -> dict:
    """A start payload's ``image`` block for the fake mirror's image ``name``."""
    return {
        "mirror": MIRROR,
        "repository": repository,
        "manifest_digest": DIGESTS[name],
        "platform": "linux/amd64",
    }


def reference(name: str, repository: str = "sandbox/k9/test") -> str:
    return f"{MIRROR}/{repository}@{DIGESTS[name]}"


def image_id(ref: str) -> str:
    """The fake podman's image id of a reference (64 hex)."""
    return hashlib.sha256(ref.encode()).hexdigest()


class FakeQuota:
    def __init__(self, *, root: Path | None = None, inodes_total: int | None = None):
        self.tags: dict[Path, int] = {}
        self.limits: dict[int, int] = {}
        self.inode_limits: dict[int, int] = {}
        # the filesystem: its mount point and inode count (None: no inode bound)
        self.root = root
        self.inodes_total = inodes_total
        # project -> its inodes as last counted, plus the files taken since (a count walks
        # the tree, so it is taken again only near the project's limit)
        self._inode_counts: dict[int, int] = {}

    def set_project(self, path, project_id: int) -> None:
        path = Path(path)
        assert path.is_dir(), path
        self.tags[path] = project_id

    def project_of(self, path) -> tuple[int, bool]:
        path = Path(path)
        if path in self.tags:
            return self.tags[path], True
        return 0, False

    def project_at(self, path) -> int:
        """The project of a path: its nearest tagged ancestor's (inheritance)."""
        path = Path(path)
        for candidate in (path, *path.parents):
            if candidate in self.tags and candidate.exists():
                return self.tags[candidate]
        return 0

    def set_limit(
        self, device: str, project_id: int, hard_bytes: int, hard_inodes: int = 0
    ) -> None:
        assert device == SCRATCH_DEVICE, device
        self.limits[project_id] = hard_bytes
        self.inode_limits[project_id] = hard_inodes

    def usage(self, device: str, project_id: int) -> QuotaUsage:
        assert device == SCRATCH_DEVICE, device
        used = inodes = 0
        for top, tag in self.tags.items():
            if tag != project_id or not top.exists():
                continue
            for path in (top, *top.rglob("*")):
                if self.project_at(path) != project_id:
                    continue
                inodes += 1
                if path.is_file():
                    used += path.stat().st_size
        return QuotaUsage(
            self.limits.get(project_id, 0),
            used,
            inodes,
            self.inode_limits.get(project_id, 0),
        )

    def inodes_used(self) -> int:
        """The filesystem's inodes in use: every path under its mount point."""
        if self.root is None:
            return 0
        return sum(1 for _ in self.root.rglob("*"))

    def _take_inode(self, path: Path, held: bool = True) -> None:
        """A new file: EDQUOT at its project's inode limit (unless the writer is not ``held``),
        ENOSPC when the filesystem has no inode left."""
        project = self.project_at(path.parent)
        limit = self.inode_limits.get(project, 0)
        if held and project and limit:
            counted = self._inode_counts.get(project)
            if counted is None or counted + 1 + NEAR_LIMIT > limit:
                counted = self.usage(SCRATCH_DEVICE, project).used_inodes
            if counted + 1 > limit:
                self._inode_counts[project] = counted
                raise OSError(errno.EDQUOT, "Disk quota exceeded", str(path))
            self._inode_counts[project] = counted + 1
        if self.inodes_total is not None and self.inodes_used() + 1 > self.inodes_total:
            raise OSError(errno.ENOSPC, "No space left on device", str(path))

    def touch(self, path, *, held: bool = True) -> None:
        """An empty file: an inode, no blocks. ``held``: the writer lacks ``CAP_SYS_RESOURCE``
        and is held to the project's limits (a container's write through overlayfs always is).
        """
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            self._take_inode(path, held)
        path.touch()

    def write(self, path, size: int, *, held: bool = True) -> None:
        """Append ``size`` bytes (sparse) to ``path``, held to its project's hard limit unless
        the writer is not ``held`` (it keeps ``CAP_SYS_RESOURCE``)."""
        path = Path(path)
        project = self.project_at(path.parent)
        limit = self.limits.get(project, 0)
        if held and project and limit:
            if self.usage(SCRATCH_DEVICE, project).used_bytes + size > limit:
                raise OSError(errno.EDQUOT, "Disk quota exceeded", str(path))
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            self._take_inode(path, held)
        current = path.stat().st_size if path.exists() else 0
        with open(path, "ab") as handle:
            handle.truncate(current + size)


# podman's message for a per-slot copy refused at the slot's quota: libpod's setupStorage
# wrapping c/storage's UpdateLayerIDMap -> ChownPathByMaps (the failing file's absolute path).
COPY_REFUSAL = (
    "Error: creating container storage: error during chown: storage-chown-by-maps: "
    "lchown {path}: {error}: exit status 1"
)


class SharedTD(FakeTD):
    """A shared member's TD (the module docstring)."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        tee: str = "tdx",
        scratch_total: int = 100 * GIB,
        copies: bool = True,
        supports_shifting: str | None = "true",
    ):
        super().__init__(tmp_path, tee=tee)
        # The scratch's inodes at ext4's 16 KiB per inode (chutes-scratch-setup's -i), as
        # statvfs reports them; the fake filesystem enforces an inode count only when a test
        # sets ``quota.inodes_total`` (counting is a walk of the tree).
        self.scratch_inodes = scratch_total // 16384
        self.quota = FakeQuota(root=self.paths.scratch_root.parent)
        self.host.quota = self.quota
        self.dropped: list[tuple] = []
        self.host.capability_dropper = lambda caps: self.dropped.append(tuple(caps))
        self.scratch_total = scratch_total
        self.copies = copies
        # podman info's ``Supports shifting`` (None: podman names none); ``info_override``
        # breaks the answer: ``rc`` (a failure), ``not json``, ``no graph status``
        self.supports_shifting = supports_shifting
        self.info_override: str | None = None
        # the mirror's images: reference -> (unpacked size, file count)
        self.mirror_images: dict[str, tuple[int, int]] = {}
        self.store_images: dict[str, tuple[int, int]] = {}
        self.pull_errors: dict[str, str] = {}
        # a pulled image's inspect: fields that refuse it, or a failed inspect
        self.image_overrides: dict[str, dict] = {}
        self.inspect_fails: set[str] = set()
        # references whose rmi (by reference or by id) fails
        self.rmi_fails: set[str] = set()
        self.evicted: list[str] = []
        self.rm_fails: set[str] = set()
        self.created_in: dict[str, str] = {}
        # container name -> its create argv; renames and removals
        self.created_by_name: dict[str, list] = {}
        # container name -> its writable layer (the per-slot copy's files), which rm removes
        self.layers: dict[str, Path] = {}
        self.renamed: list[tuple[str, str]] = []
        self.removed_containers: list[str] = []
        self.started: list[str] = []
        self.run_owner = "0:0"
        self.start_rc = 0
        self.store = member_store_paths(
            run_root=self.paths.run_root, scratch_root=self.paths.scratch_root
        )
        # podman commands whose state write was refused: (command, errno, held)
        self.state_db_failures: list[tuple[str, int, bool]] = []
        # podman's warning lines before a refused create's error, and the image directory the
        # per-slot copy's files are under (the module docstring)
        self.create_warnings: list[str] = []
        self.copy_dir = ""

    def offer(self, name: str, size: int, files: int = 1) -> str:
        """Put image ``name`` on the fake mirror."""
        self.mirror_images[reference(name)] = (size, files)
        return reference(name)

    def plant(self, name: str, size: int) -> str:
        """Image ``name`` in the member image store without a fill (a pull killed after it
        committed the image): charged to the store's project, unknown to the store."""
        ref = reference(name)
        self.quota.write(self._blob(self.store.root, ref) / "layer.bin", size)
        self.store_images[ref] = (size, 1)
        return ref

    # host commands ----------------------------------------------------------------------------

    def _statvfs(self, path: Path):
        assert path == self.paths.scratch_root.parent, path
        blocks = self.scratch_total // 4096
        return SimpleNamespace(
            f_blocks=blocks,
            f_bavail=blocks,
            f_frsize=4096,
            f_files=self.scratch_inodes,
        )

    async def run(self, argv, timeout=None, input=None):
        argv = list(argv)
        scratch = f"{self.root}/var/lib/containers"
        if argv[:2] == ["mount", "--bind"] and not self._failed(argv):
            self.calls.append(argv)
            root = "/" + str(Path(argv[2]).relative_to(scratch))
            self.mounts.append(
                f"60 40 253:5 {root} {argv[3]} rw,nosuid,nodev,relatime - ext4 "
                f"{SCRATCH_DEVICE} rw"
            )
            self._write_mounts()
            return await self._ok()
        if argv[:2] == ["mount", "-o"] and argv[2].startswith("remount,bind"):
            failed = self._failed(argv)
            self.calls.append(argv)
            if failed:
                return failed
            options = argv[2].split(",", 2)[2]
            self.mounts = [
                (
                    line.replace(" rw,nosuid,nodev,relatime - ", f" {options} - ")
                    if f" {argv[3]} " in line
                    else line
                )
                for line in self.mounts
            ]
            self._write_mounts()
            return await self._ok()
        if argv[:4] == ["rm", "-rf", "--one-file-system", "--"]:
            self.calls.append(argv)
            if argv[4] in self.rm_fails:
                from chutes_sandbox.host import CommandResult

                return CommandResult(
                    1, "", "rm: cannot remove: Device or resource busy"
                )
            shutil.rmtree(argv[4], ignore_errors=True)
            return await self._ok()
        if argv[:2] == ["blockdev", "--getsize64"]:
            self.calls.append(argv)
            from chutes_sandbox.host import CommandResult

            return CommandResult(0, f"{self.scratch_total + 4096 * 1024}\n", "")
        return await super().run(argv, timeout, input)

    @staticmethod
    async def _ok():
        from chutes_sandbox.host import CommandResult

        return CommandResult(0, "", "")

    # podman -----------------------------------------------------------------------------------

    def _state_db(self, root: Path, command: str, held: bool) -> FakeProcess | None:
        """podman's state write in ``root`` (the module docstring): None when it was made (and
        removed again at the clean close), else the refused command's process."""
        if not root.is_dir():
            return None
        journal = root / "db.sql-wal"
        try:
            self.quota.write(journal, STATE_DB_BYTES, held=held)
        except OSError as exc:
            journal.unlink(missing_ok=True)
            self.state_db_failures.append((command, exc.errno, held))
            return FakeProcess(rc=125, stderr=b"Error: unable to open database file")
        journal.unlink()
        return None

    async def spawn(
        self,
        *argv,
        stdin=None,
        stdout=None,
        stderr=None,
        env=None,
        preexec_fn=None,
        start_new_session=False,
    ):
        argv = list(argv)
        words = [item for item in argv[1:] if not item.startswith("--")]
        flags = {
            item.split("=", 1)[0]: item.split("=", 1)[1]
            for item in argv
            if item.startswith("--") and "=" in item
        }
        if words[:2] == ["container", "inspect"] and words[-1] in self.created_by_name:
            self.created = self.created_by_name[words[-1]]
        if words[:1] not in (
            ["pull"],
            ["rmi"],
            ["info"],
            ["create"],
            ["version"],
            ["images"],
            ["start"],
        ) and (words[:2] != ["image", "inspect"]):
            dropped = len(self.dropped)
            process = await super().spawn(
                *argv,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                env=env,
                preexec_fn=preexec_fn,
                start_new_session=start_new_session,
            )
            held = any(CAP_SYS_RESOURCE in caps for caps in self.dropped[dropped:])
            if "--root" in flags and not getattr(process, "_hang", False):
                refused = self._state_db(
                    Path(flags["--root"]), " ".join(words[:2]), held
                )
                if refused is not None:
                    return refused
            if not getattr(process, "_hang", False) and getattr(process, "_rc", 0) == 0:
                self._containers_changed(words)
            return process
        self.podman_calls.append(argv)
        assert env is not None and "REGISTRY_AUTH_FILE" not in env
        line = " ".join(argv)
        for prefix, (rc, stderr_text) in self.failures.items():
            # a test's failure of one of these podman commands (``fail("podman create")``)
            if prefix.startswith("podman ") and prefix[len("podman ") :] in line:
                return FakeProcess(rc=rc, stderr=stderr_text.encode())
        dropped = len(self.dropped)
        if preexec_fn is not None:
            preexec_fn()
        # podman as root keeps CAP_SYS_RESOURCE unless its child dropped it before exec: its
        # own writes then pass the project limits (ignore_hardlimit)
        held = any(CAP_SYS_RESOURCE in caps for caps in self.dropped[dropped:])
        options = [
            item.split("=", 1)[1] for item in argv if item.startswith("--storage-opt=")
        ]
        root = Path(flags["--root"])
        refused = self._state_db(root, words[0], held)
        if refused is not None:
            return refused
        if words[0] == "pull":
            return self._pull(root, words[1], env, held=held)
        if words[:2] == ["image", "inspect"]:
            return self._inspect_image(root, words[2])
        if words[0] == "rmi":
            return self._rmi(root, words[1])
        if words[0] == "images":
            return self._images(root)
        if words[0] == "start":
            self.started.append(words[1])
            if self.start_rc == 0:
                self.initialize(words[1])
            return FakeProcess(rc=self.start_rc, stdout=f"{self.run_owner}\n".encode())
        if words[0] == "info":
            if self.info_override == "rc":
                return FakeProcess(rc=125, stderr=b"Error: info failed")
            if self.info_override == "not json":
                return FakeProcess(stdout=b"store: overlay\n")
            graph = dict(option.split("=", 1) for option in options) or {
                "overlay.mountopt": "nodev"
            }
            status = {"Backing Filesystem": "extfs", "Native Overlay Diff": "true"}
            if self.supports_shifting is not None:
                status["Supports shifting"] = self.supports_shifting
            store = {"graphStatus": status, "graphOptions": graph}
            if self.info_override == "no graph status":
                del store["graphStatus"]
            return FakeProcess(stdout=json.dumps({"store": store}).encode())
        if words[0] == "version":
            return FakeProcess(stdout=b"5.7.0\n")
        return self._create(root, argv, options, held=held)

    def _containers_changed(self, words: list) -> None:
        """``rename <old> <new>`` and ``rm <name>...`` as podman applies them to its containers."""
        if words[:1] == ["rename"] and words[1] in self.created_by_name:
            old, new = words[1], words[2]
            self.created_by_name[new] = [
                f"--name={new}" if item == f"--name={old}" else item
                for item in self.created_by_name.pop(old)
            ]
            if old in self.created_in:
                self.created_in[new] = self.created_in.pop(old)
            if old in self.layers:
                self.layers[new] = self.layers.pop(old)
            self.renamed_container(old, new)
            self.renamed.append((old, new))
        elif words[:1] == ["rm"]:
            for name in words[1:]:
                if self.created_by_name.pop(name, None) is not None:
                    self.removed_containers.append(name)
                self.removed_container(name)
                layer = self.layers.pop(name, None)
                if layer is not None:
                    shutil.rmtree(layer.parent, ignore_errors=True)

    def _blob(self, root: Path, ref: str) -> Path:
        return root / "overlay" / ref.rsplit(":", 1)[1][:16] / "diff"

    def _pull(self, root: Path, ref: str, env, *, held: bool = True) -> FakeProcess:
        assert root == self.store.root, root
        assert env["TMPDIR"] == str(self.store.staging)
        assert Path(env["TMPDIR"]).is_dir()
        if ref in self.pull_errors:
            return FakeProcess(rc=125, stderr=self.pull_errors[ref].encode())
        size, files = self.mirror_images[ref]
        blob = self._blob(root, ref)
        try:
            self.quota.write(blob / "layer.bin", size, held=held)
            for index in range(files - 1):
                self.quota.touch(blob / f"f{index}", held=held)
        except OSError as exc:
            shutil.rmtree(blob.parent, ignore_errors=True)
            return FakeProcess(
                rc=125,
                stderr=(
                    f'Error: writing blob: adding layer with blob "{ref}": '
                    f"processing tar file(write /usr/lib/x: {exc.strerror.lower()}): "
                    "exit status 1"
                ).encode(),
            )
        self.store_images[ref] = (size, files)
        return FakeProcess()

    def _inspect_image(self, root: Path, ref: str) -> FakeProcess:
        if root != self.store.root or ref not in self.store_images:
            return FakeProcess(rc=125, stderr=b"Error: image not known")
        if ref in self.inspect_fails:
            return FakeProcess(rc=125, stderr=b"Error: reading image config: EIO")
        document = {
            "Id": image_id(ref),
            "Digest": ref.rsplit("@", 1)[1],
            "Os": "linux",
            "Architecture": "amd64",
            "Config": self.image_config,
            "Size": self.store_images[ref][0],
            **self.image_overrides.get(ref, {}),
        }
        return FakeProcess(stdout=json.dumps([document]).encode())

    def _images(self, root: Path) -> FakeProcess:
        assert root == self.store.root, root
        listed = [
            {"Id": image_id(ref), "Names": [ref], "Size": size}
            for ref, (size, _files) in self.store_images.items()
        ]
        return FakeProcess(stdout=json.dumps(listed).encode())

    def _rmi(self, root: Path, target: str) -> FakeProcess:
        assert root == self.store.root, root
        ref = next(
            (ref for ref in self.store_images if target in (ref, image_id(ref))), None
        )
        if ref is None:
            return FakeProcess(rc=125, stderr=b"Error: image not known")
        if ref in self.rmi_fails:
            return FakeProcess(rc=2, stderr=b"Error: image is in use by a container")
        shutil.rmtree(self._blob(root, ref).parent, ignore_errors=True)
        del self.store_images[ref]
        self.evicted.append(ref)
        return FakeProcess()

    def _create(self, root: Path, argv, options, *, held: bool = True) -> FakeProcess:
        ref = next(item for item in argv if "@sha256:" in item)
        view = next(
            (
                option.split("=", 1)[1]
                for option in options
                if option.startswith("overlay.additionalimagestore=")
            ),
            None,
        )
        if view is None or ref not in self.store_images:
            return FakeProcess(rc=125, stderr=b"Error: image not known")
        name = next(item for item in argv if item.startswith("--name="))
        self.created_in[name.split("=", 1)[1]] = str(root)
        # the argv inspect reads back (a refused create's too, as before)
        self.created = list(argv)
        size, files = self.store_images[ref]
        layer = root / "overlay" / name.split("=", 1)[1] / "diff"
        try:
            self.quota.write(layer / "hosts", 4096, held=held)
            if (
                self.copies
            ):  # the per-slot copy: every file chowned into the slot's layer
                self.quota.write(layer / "copy.bin", size, held=held)
                copy = layer / self.copy_dir if self.copy_dir else layer
                for index in range(files - 1):
                    self.quota.touch(copy / f"c{index}", held=held)
        except OSError as exc:
            error = COPY_REFUSAL.format(path=exc.filename, error=exc.strerror.lower())
            return FakeProcess(
                rc=125, stderr="\n".join([*self.create_warnings, error]).encode()
            )
        self.created_by_name[name.split("=", 1)[1]] = list(argv)
        self.layers[name.split("=", 1)[1]] = layer
        self.record_create(argv)
        return FakeProcess()


def slot_cgroup(td: FakeTD, sandbox_id: str) -> None:
    """The slot's sandbox cgroup leaves (podman's children join them before exec)."""
    for child in ("pull", "helpers"):
        os.makedirs(
            td.paths.cgroup_root / "chutes-sandboxes" / sandbox_id / child,
            exist_ok=True,
        )

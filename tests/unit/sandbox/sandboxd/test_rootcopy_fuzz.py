"""A seeded fuzz of link shapes against the OpenShell variant's file copier.

Random workload trees are built from directories, files, absolute and relative links, chains, ``..``
climbs, a ``/proc/self/root`` stand-in, dangling links, loops, links to the reserved tree and links to
a TD directory outside the root. Random requests (``GET /stat`` and ``GET /files`` as ``one``,
``GET /tar`` as ``tree``, ``PUT /files``, ``PUT /tar`` with file, directory, symlink and hard-link
members, some under ``.openshell/``, hard links to the archive's files, to the tree's paths and to
the reserved tree) run as sandboxd runs them: the request-time check, then the copier, in this
process (``rootcopy.main``). In a share of the cases a random directory of the tree is exchanged with
a random link (``renameat2(RENAME_EXCHANGE)``) at a random event of the copier's run (its ``_step``
hook). Properties: no result carries a canary's bytes; the reserved tree and the outside directory are
unchanged after every put and no reserved file gets a second name; every file a put wrote lies under
the destination it resolved to (its directory's identity as the kernel resolves the path inside the
root, before or after the exchange); refusals carry only the copier's codes and reasons. On the older
code the same requests run podman cp's running path (``FollowingPodman``'s model) behind the old
walk, and reach the canaries. ``ROOTCOPY_FUZZ_SEED`` picks another seed; a failing case is printed
whole. Function-based tests."""

from __future__ import annotations

import io
import os
import posixpath
import random
import shutil
import stat

from chutes_sandboxd import upload
from chutes_sandboxd import variant as variant_module

from .copier_fixtures import (
    CANARY,
    HEAD,
    OUTSIDE,
    _in_root,
    archive,
    exchange_supported,
    held_copier,
    leaks,
    model_check,
    model_put,
    model_read,
    protected,
    put_stream,
    renameat2_exchange,
    run_inprocess,
    workload_tree,
)

try:
    from chutes_sandboxd import rootcopy
except ImportError:  # pragma: no cover - the older code
    rootcopy = None

SEED = int(os.environ.get("ROOTCOPY_FUZZ_SEED", "20261208"))
CASES = 5000
CASES_PER_TREE = 25
KINDS = (
    "dir",
    "file",
    "absolute",
    "relative",
    "chain",
    "climb",
    "proc",
    "dangling",
    "loop",
    "reserved",
    "outside",
)
RESERVED_TARGETS = (
    "/.openshell",
    "/.openshell/channel",
    "/.openshell/channel/control",
    "/.openshell/bin",
    "/tmp/../.openshell/channel",
)
SUFFIXES = ("", "", "/x", "/control", "/canary", "/secret", "/channel/control", "/..")
CODES = ("ok", "missing", "directory", "failed")
# Hard-link sources in the reserved tree (relative to an archive put at /).
RESERVED_FILES = (
    ".openshell/bin/supervisor",
    "./.openshell/channel/sock",
    ".openshell/channel/control/canary",
)
SWAP_SHARE = 0.25


class Subject:
    """The request path under test (module docstring) on ``root``."""

    def __init__(self, root):
        self.root = root
        self.copier = held_copier(root) if HEAD else None
        self.fd = os.open(root, os.O_PATH | os.O_DIRECTORY)

    def close(self):
        os.close(self.fd)
        if self.copier is not None:
            self.copier.close()

    def request(
        self, op: str, path: str, data: bytes = b"", swap=None
    ) -> tuple[str, bytes]:
        """``(outcome, output)``: outcome ``ok``, ``missing``, ``directory``, ``failed`` or
        ``refused:<reason>`` (the check's or the copier's). ``swap``: ``(index, exchange)``, the
        exchange made at the copier's ``index``-th event (on the older code, right after the
        check)."""
        try:
            if HEAD:
                if path == "/.openshell" or path.startswith("/.openshell/"):
                    return "refused:reserved_path", b""
                self.copier.check(path)
            else:
                model_check(self.fd, path)
        except variant_module.VariantRefused as exc:
            return f"refused:{(exc.details or {}).get('reason')}", b""
        if HEAD:
            original = rootcopy._step
            if swap is not None:
                index, exchange = swap
                count = [0]

                def hook(kind, detail):
                    count[0] += 1
                    if count[0] == index:
                        exchange()

                rootcopy._step = hook
            try:
                rc, out, err = run_inprocess(self.copier, op, path, data=data)
            finally:
                rootcopy._step = original
            if rc == rootcopy.REFUSED_RC:
                return "refused:" + err.strip().split()[-1], out
            return {0: "ok", 2: "missing", 3: "directory"}.get(rc, "failed"), out
        if swap is not None:
            swap[1]()
        try:
            if op in ("one", "tree"):
                rc, out, _err = model_read(self.fd, path)
                return ("ok" if rc == 0 else "missing"), out
            directory = posixpath.dirname(path) if op == "put-file" else path
            rc, _err = model_put(self.fd, directory, data)
            return ("ok" if rc == 0 else "failed"), b""
        except OSError:
            return "failed", b""


def _all_paths(root) -> list[str]:
    paths = []
    for top, dirs, files in os.walk(root):
        relative = os.path.relpath(top, root)
        if relative.split(os.sep)[0] == ".openshell":
            continue
        for name in dirs + files:
            paths.append(
                "/" + os.path.normpath(os.path.join(relative, name)).lstrip("./")
            )
    return sorted(set(p for p in paths if p != "/"))


def build_tree(rng: random.Random, base, case: int) -> tuple:
    """A workload tree with random entries; ``(root, description, paths)``."""
    root = workload_tree(base)
    outside = str(base / "outside")
    (root / "proc" / "self").mkdir(parents=True)
    os.symlink("/", root / "proc" / "self" / "root")
    dirs = ["/tmp", "/sandbox", "/var", "/sandbox/work", "/etc"]
    links: list[str] = []
    described = []
    for index in range(rng.randint(8, 20)):
        parent = rng.choice(dirs)
        path = f"{parent}/n{index}"
        kind = rng.choice(KINDS)
        existing = _all_paths(root)
        host = os.path.join(str(root), path.lstrip("/"))
        target = None
        if kind == "dir":
            os.mkdir(host)
            dirs.append(path)
        elif kind == "file":
            with open(host, "wb") as handle:
                handle.write(f"file {case} {index}\n".encode())
        elif kind == "absolute":
            target = rng.choice(existing)
        elif kind == "relative":
            target = posixpath.relpath(rng.choice(existing), parent)
            if rng.random() < 0.3:
                target = "../" * rng.randint(1, 6) + target.lstrip("./")
        elif kind == "chain":
            target = rng.choice(links) if links else "/tmp"
        elif kind == "climb":
            target = "../" * rng.randint(2, 8) + rng.choice(
                ["etc", ".openshell/channel", "outside", "sandbox/work", "tmp/.."]
            )
        elif kind == "proc":
            target = "/proc/self/root" + rng.choice(["", "/etc", "/.openshell/channel"])
        elif kind == "dangling":
            target = f"/missing/{index}"
        elif kind == "loop":
            target = rng.choice([path, f"{parent}/n{index + 1}", f"n{index}/x"])
        elif kind == "reserved":
            target = rng.choice(RESERVED_TARGETS)
            if rng.random() < 0.3:
                target = posixpath.relpath(target, parent)
        elif kind == "outside":
            target = rng.choice(
                [outside, outside + "/secret", "../" * 7 + "outside", "/../../outside"]
            )
        if target is not None:
            os.symlink(target, host)
            links.append(path)
        described.append((kind, path, target))
    paths = _all_paths(root) + ["/", "/.openshell/channel", "/proc/self/root"]
    return root, described, paths


def _archive(rng: random.Random, paths: list[str], marker: bytes, at: str) -> bytes:
    entries = [("e.txt", "file", marker, 0o644)]
    files = ["e.txt"]
    for index in range(rng.randint(0, 4)):
        shape = rng.choice(
            ["file", "nested", "dir", "symlink", "hardlink", "reserved", "through"]
        )
        if shape == "file":
            name = f"f{index}.txt"
            entries.append((name, "file", marker, 0o644))
            files.append(name)
        elif shape == "nested":
            name = f"d{index}/g{index}.txt"
            entries.append((name, "file", marker, 0o644))
            files.append(name)
        elif shape == "dir":
            entries.append((f"dir{index}", "dir", b"", 0o755))
        elif shape == "symlink":
            entries.append(
                (f"s{index}", "symlink:" + (files[-1] if files else "x"), b"", 0o777)
            )
        elif shape == "hardlink":
            # the archive's own file, a path of the tree below the destination, or (at /) a
            # file of the reserved tree
            below = [p for p in paths if p.startswith(at.rstrip("/") + "/")]
            sources = [files[0]]
            if below:
                sources.append(posixpath.relpath(rng.choice(below), at))
            if at == "/":
                sources.append(rng.choice(RESERVED_FILES))
                sources.append(rng.choice(RESERVED_TARGETS).lstrip("/") + "/supervisor")
            entries.append((f"h{index}", "hardlink:" + rng.choice(sources), b"", 0o644))
        elif shape == "reserved":
            entries.append(
                (".openshell/channel/control/m" + str(index), "file", marker, 0o644)
            )
        elif shape == "through":
            # a member through a name already in the tree (perhaps a link) under the destination
            below = [p for p in paths if p.startswith(at.rstrip("/") + "/")]
            if below:
                relative = posixpath.relpath(rng.choice(below), at)
                entries.append((f"{relative}/t{index}", "file", marker, 0o644))
    return archive(entries)


def _swap(rng: random.Random, root, described: list):
    """``(index, exchange)``: a random directory and a random link of the tree, exchanged at a
    random event; None when the tree has neither."""
    dirs = [path for kind, path, _target in described if kind == "dir"]
    links = [path for kind, path, target in described if target is not None]
    if not dirs or not links:
        return None
    first, second = rng.choice(dirs), rng.choice(links)

    def exchange():
        fd = os.open(root, os.O_PATH | os.O_DIRECTORY)
        try:
            renameat2_exchange(fd, first.lstrip("/"), second.lstrip("/"))
        except OSError:
            pass  # an ancestor of the other, or moved by an earlier exchange
        finally:
            os.close(fd)

    return rng.randint(1, 12), exchange


def _identity_in_root(root, path: str):
    """The identity of the directory ``path`` names inside ``root`` (links followed in it, as
    the container sees it), or None."""
    fd = os.open(root, os.O_PATH | os.O_DIRECTORY)
    try:
        found = _in_root(fd, path)
        if found is None:
            return None
        try:
            info = os.fstat(found)
            return (info.st_dev, info.st_ino) if stat.S_ISDIR(info.st_mode) else None
        finally:
            os.close(found)
    except OSError:
        return None
    finally:
        os.close(fd)


def _under(root, path: str, allowed: set) -> bool:
    """Whether a directory on ``path``'s way up to ``root`` (inclusive) has an allowed identity."""
    current = os.path.dirname(path)
    while True:
        info = os.lstat(current)
        if (info.st_dev, info.st_ino) in allowed:
            return True
        if os.path.samefile(current, root) or len(current) <= len(str(root)):
            return False
        current = os.path.dirname(current)


def _reserved_links(root) -> list:
    """Files of the reserved tree with more than one name."""
    found = []
    for top, _dirs, names in os.walk(root / ".openshell"):
        for name in names:
            path = os.path.join(top, name)
            if os.lstat(path).st_nlink != 1:
                found.append(path)
    return found


def _landed(root, marker: bytes) -> list[str]:
    found = []
    for top, _dirs, names in os.walk(root):
        for name in names:
            path = os.path.join(top, name)
            if not os.path.islink(path):
                with open(path, "rb") as handle:
                    if marker in handle.read():
                        found.append(path)
    return found


def test_link_shapes_never_leave_the_workload_tree(tmp_path, capsys):
    rng = random.Random(SEED)
    print(f"rootcopy fuzz seed {SEED}, {CASES} cases")
    subject = None
    described: list = []
    paths: list = []
    before = None
    trees = 0
    seen: dict = {}
    swaps = 0
    exchanging = exchange_supported(tmp_path)
    try:
        for case in range(CASES):
            if case % CASES_PER_TREE == 0:
                if subject is not None:
                    subject.close()
                    assert protected(root) == before, ("tree", trees - 1, described)
                    shutil.rmtree(tmp_path / f"t{trees - 1}")
                root, described, paths = build_tree(rng, tmp_path / f"t{trees}", case)
                trees += 1
                subject = Subject(root)
                before = protected(root)
            op = rng.choice(("one", "one", "tree", "put-file", "put-tar"))
            marker = f"MARK-{SEED}-{case}-".encode() * 2
            data = b""
            path = rng.choice(paths)
            if op in ("one", "tree"):
                path = (path + rng.choice(SUFFIXES)).replace("//", "/") or "/"
            elif op == "put-file":
                path = path.rstrip("/") + f"/p{case}.bin"
                data = put_stream(f"p{case}.bin", 0o644, marker)
            else:
                data = _archive(rng, paths, marker, path)
                try:
                    upload.expand_and_check(data, io.BytesIO())
                except (upload.InvalidRequest, upload.UploadTooLarge):
                    data = archive([("e.txt", "file", marker, 0o644)])
            path = os.path.normpath(path) if path != "/" else "/"
            if path.startswith("//"):
                path = "/" + path.lstrip("/")
            swap = None
            if exchanging and rng.random() < SWAP_SHARE:
                swap = _swap(rng, root, described)
                swaps += swap is not None
            destination = posixpath.dirname(path) if op == "put-file" else path
            allowed = {_identity_in_root(root, destination)} - {None}
            outcome, output = subject.request(op, path, data, swap)
            allowed |= {_identity_in_root(root, destination)} - {None}
            seen[(op, outcome)] = seen.get((op, outcome), 0) + 1
            report = {
                "seed": SEED,
                "case": case,
                "tree": described,
                "op": op,
                "path": path,
                "outcome": outcome,
                "archive": data if op == "put-tar" else None,
                "swap": swap is not None,
            }
            assert not leaks(output), report
            if outcome.startswith("refused:"):
                assert outcome.split(":", 1)[1] in (
                    rootcopy.REFUSALS if HEAD else ("reserved_path",)
                ), report
            else:
                assert outcome in CODES, report
            if op.startswith("put"):
                assert protected(root) == before, report
                assert not _reserved_links(root), report
                landed = _landed(root, marker)
                if outcome == "ok":
                    assert landed, report
                for path_landed in landed:
                    assert _under(root, path_landed, allowed), (path_landed, report)
                assert not _landed(root / ".openshell", marker), report
                assert not _landed(root.parent / "outside", marker), report
        assert protected(root) == before, ("tree", trees - 1, described)
    finally:
        if subject is not None:
            subject.close()
    print("outcomes:", sorted(seen.items()), "exchanges:", swaps)
    assert CANARY and OUTSIDE  # the canaries the trees carry
    assert trees == CASES // CASES_PER_TREE
    if HEAD:
        # the shapes reached every outcome the copier has (the fuzz is not vacuous)
        outcomes = {outcome for _op, outcome in seen}
        assert {
            "ok",
            "missing",
            "directory",
            "failed",
            "refused:reserved_path",
            "refused:link_in_path",
            "refused:link_loop",
        } <= outcomes, sorted(seen.items())
        assert seen.get(("put-tar", "refused:reserved_path")), sorted(seen.items())
        assert seen.get(("tree", "ok")), sorted(seen.items())
        assert not exchanging or swaps > CASES * SWAP_SHARE / 2, swaps

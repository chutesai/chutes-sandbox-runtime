"""A component swapped in the middle of a copy, deterministically.

The workload exchanges a directory with a link to the reserved tree (or a file with such a link)
with ``renameat2(RENAME_EXCHANGE)`` at a chosen point of the copier's run: before its k-th lookup, its
k-th tree entry, its k-th archive member or its n-th data chunk (``rootcopy._step``, the copier's own
hook, run in this process). For every point, the answer is either a refusal or the original inode's
data and placement, and the reserved tree and the outside directory are untouched. On the older code
the same swap made after the request's check sends podman cp's running path (its model) into the
reserved tree. Function-based tests."""

from __future__ import annotations

import os
import shutil

import pytest

from .copier_fixtures import (
    CANARY,
    HEAD,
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
    require,
    run_inprocess,
    workload_tree,
)

try:
    from chutes_sandboxd import rootcopy
except ImportError:  # pragma: no cover - the older code
    rootcopy = None

ORIGINAL = b"the original file\n"


def _tree(base):
    """The workload tree with /tmp/sw (a real directory) and /tmp/evil (a link to the channel's
    control directory) to exchange, and inside /tmp/sw a file and a link to the reserved
    canary, a deep tree, and a put destination with a directory and a link beside it. The
    control directory holds canaries under the names those paths would reach there."""
    root = workload_tree(base)
    # the reserved tree holds what a swapped path would name there
    control = root / ".openshell" / "channel" / "control"
    (control / "file").write_bytes(CANARY)
    (control / "deep" / "a" / "b").mkdir(parents=True)
    (control / "deep" / "a" / "b" / "leaf").write_bytes(CANARY)
    sw = root / "tmp" / "sw"
    (sw / "deep" / "a" / "b").mkdir(parents=True)
    (sw / "deep" / "a" / "b" / "leaf").write_bytes(ORIGINAL)
    (sw / "deep" / "a" / "x").write_bytes(ORIGINAL)
    os.symlink("/.openshell/channel/control", sw / "deep" / "a" / "alink")
    (sw / "file").write_bytes(ORIGINAL)
    os.symlink("/.openshell/channel/control/canary", sw / "flink")
    (sw / "dest" / "d").mkdir(parents=True)
    os.symlink("/.openshell/channel/control", sw / "dest" / "dlink")
    os.symlink("/.openshell/channel/control", root / "tmp" / "evil")
    return root


class Swap:
    """One exchange of two names in a directory of the tree, at the ``index``-th ``kind`` event."""

    def __init__(self, directory, first: str, second: str, kind: str, index: int):
        self.directory = directory
        self.names = (first, second)
        self.kind, self.index = kind, index
        self.count = 0
        self.done = False

    def __call__(self, kind, detail):
        if kind != self.kind or self.done:
            return
        self.count += 1
        if self.count == self.index:
            self.swap()

    def swap(self):
        fd = os.open(self.directory, os.O_PATH | os.O_DIRECTORY)
        try:
            renameat2_exchange(fd, *self.names)
        finally:
            os.close(fd)
        self.done = True


def _events(op: str, path: str, data: bytes, kind: str, base) -> int:
    """How many ``kind`` events the copier's run makes (a dry run on a fresh tree)."""
    root = _tree(base)
    copier = held_copier(root)
    counted = []
    original = rootcopy._step
    rootcopy._step = lambda event, detail: counted.append(event)
    try:
        run_inprocess(copier, op, path, data=data)
    finally:
        rootcopy._step = original
        copier.close()
        shutil.rmtree(base)
    return counted.count(kind)


def _run(base, op, path, data, pair, kind, index):
    """The copier's run with the exchange of ``pair`` (in /tmp or below) at the ``index``-th
    ``kind`` event; on the older code, the exchange between the request's check and the copy.
    ``(rc or outcome, output, root, before)``."""
    root = _tree(base)
    before = protected(root)
    directory, first, second = pair
    swap = Swap(root / directory, first, second, kind, index)
    if not HEAD:
        fd = os.open(root, os.O_PATH | os.O_DIRECTORY)
        try:
            model_check(fd, path)
            swap.swap()
            if op in ("one", "tree"):
                rc, out, _ = model_read(fd, path)
                return rc, out, root, before
            target = os.path.dirname(path) if op == "put-file" else path
            rc, _ = model_put(fd, target, data)
            return rc, b"", root, before
        finally:
            os.close(fd)
    copier = held_copier(root)
    original = rootcopy._step
    rootcopy._step = swap
    try:
        rc, out, err = run_inprocess(copier, op, path, data=data)
    finally:
        rootcopy._step = original
        copier.close()
    assert swap.done or not HEAD, (op, kind, index)
    return rc, out, root, before


@pytest.fixture
def exchange(tmp_path):
    require(
        exchange_supported(tmp_path),
        "renameat2(RENAME_EXCHANGE) of a directory and a link is not supported here",
    )


SCENARIOS = [
    # (op, path, exchanged names (directory, first, second), event kind)
    ("one", "/tmp/sw/file", ("tmp", "sw", "evil"), "lookup"),
    ("one", "/tmp/sw/file", ("tmp/sw", "file", "flink"), "lookup"),
    ("tree", "/tmp/sw/deep", ("tmp/sw/deep", "a", "../../evil"), "entry"),
    ("tree", "/tmp/sw/deep", ("tmp", "sw", "evil"), "lookup"),
    ("tree", "/tmp/sw/deep", ("tmp/sw/deep/a", "x", "alink"), "entry"),
]


@pytest.mark.parametrize(("op", "path", "pair", "kind"), SCENARIOS)
def test_a_read_with_a_component_swapped_is_refused_or_contained(
    tmp_path, exchange, op, path, pair, kind
):
    total = _events(op, path, b"", kind, tmp_path / "count") if HEAD else 1
    assert total >= 1
    for index in range(1, total + 1):
        rc, out, root, before = _run(
            tmp_path / f"r{index}", op, path, b"", pair, kind, index
        )
        assert not leaks(out), (op, kind, index)
        if HEAD:
            assert rc in (0, rootcopy.REFUSED_RC, rootcopy.MISSING_RC), (
                op,
                kind,
                index,
                rc,
            )
            if rc == 0 and op == "one":
                assert ORIGINAL in out, (op, kind, index)
        assert protected(root) == before, (op, kind, index)
        assert (
            root / ".openshell" / "channel" / "control" / "canary"
        ).read_bytes() == CANARY
        shutil.rmtree(tmp_path / f"r{index}")


def test_a_64_member_put_with_its_directory_swapped_is_refused_or_contained(
    tmp_path, exchange
):
    """``PUT /tar`` of 64 members under ``d``: ``d`` exchanged with a link to the channel at each
    member in turn; every member lands in the original directory or the put is refused
    ``link_in_path``, and nothing reaches the reserved tree."""
    body = archive(
        [(f"d/m{index:02d}", "file", b"member", 0o644) for index in range(64)]
    )
    pair = ("tmp/sw/dest", "d", "dlink")
    total = (
        _events("put-tar", "/tmp/sw/dest", body, "member", tmp_path / "count")
        if HEAD
        else 1
    )
    assert total == (64 if HEAD else 1)
    for index in range(1, total + 1):
        rc, _out, root, before = _run(
            tmp_path / f"p{index}",
            "put-tar",
            "/tmp/sw/dest",
            body,
            pair,
            "member",
            index,
        )
        assert protected(root) == before, index
        if HEAD:
            assert rc in (0, rootcopy.REFUSED_RC), index
            # every member that landed is in the original directory (now named dlink)
            original = root / "tmp" / "sw" / "dest" / "dlink"
            if os.path.isdir(original) and not os.path.islink(original):
                landed = set(os.listdir(original))
            else:
                landed = set(os.listdir(root / "tmp" / "sw" / "dest" / "d"))
            assert landed <= {f"m{n:02d}" for n in range(64)}, index
        shutil.rmtree(tmp_path / f"p{index}")


def test_a_large_file_put_with_its_directory_swapped_lands_in_the_original(
    tmp_path, exchange
):
    """``PUT /files`` of a 5 MiB file: /tmp/sw exchanged with a link to the channel after each
    data chunk in turn; the file lands whole in the original directory (the inode the copier
    resolved), never in the reserved tree."""
    body = os.urandom(5 << 20)
    stream = put_stream("big.bin", 0o644, body)
    pair = ("tmp", "sw", "evil")
    total = (
        _events("put-file", "/tmp/sw/big.bin", stream, "data", tmp_path / "count")
        if HEAD
        else 1
    )
    assert total >= (5 if HEAD else 1)
    for index in range(1, total + 1):
        rc, _out, root, before = _run(
            tmp_path / f"f{index}",
            "put-file",
            "/tmp/sw/big.bin",
            stream,
            pair,
            "data",
            index,
        )
        assert protected(root) == before, index
        if HEAD:
            assert rc == 0, index
            assert (root / "tmp" / "evil" / "big.bin").read_bytes() == body, index
        shutil.rmtree(tmp_path / f"f{index}")


def test_a_put_with_its_destination_swapped_before_any_lookup_is_refused(
    tmp_path, exchange
):
    """The destination exchanged with a link to the channel before the copier's lookups: the
    destination resolves into the reserved tree and is refused."""
    stream = put_stream("x.bin", 0o644, b"x")
    rc, _out, root, before = _run(
        tmp_path / "a",
        "put-file",
        "/tmp/sw/x.bin",
        stream,
        ("tmp", "sw", "evil"),
        "lookup",
        1,
    )
    assert protected(root) == before
    if HEAD:
        assert rc == rootcopy.REFUSED_RC

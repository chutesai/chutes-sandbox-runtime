"""A racer swapping links and directories while the OpenShell variant's copier runs.

A separate process exchanges directories with links to the reserved tree and to the outside
directory, and files with links, in a loop (``renameat2(RENAME_EXCHANGE)``), while 2,000 copier
operations run (reads of single files and trees, file puts, archive puts; in this process, as
``rootcopy.main``) and then a batch of the real helper through sandboxd's operations. The fuzz's
properties hold throughout: no result carries a canary's bytes, the reserved tree and the outside
directory stay as they were, and every completed put landed inside the workload's tree. Bounded at 30
seconds. Function-based tests."""

from __future__ import annotations

import asyncio
import os
import random
import subprocess
import sys
import time

import pytest
from chutes_sandboxd.operations import OperationFailed

from .copier_fixtures import (
    CANARY,
    HEAD,
    Workload,
    archive,
    exchange_supported,
    leaks,
    protected,
    put_stream,
    require,
    run_inprocess,
)

try:
    from chutes_sandboxd import rootcopy
except ImportError:  # pragma: no cover - the older code
    rootcopy = None

OPERATIONS = 2000
HELPER_OPERATIONS = 60
BOUND_SECONDS = 30

_RACER = r"""
import ctypes, os, sys, time
root, stop = sys.argv[1], sys.argv[2]
libc = ctypes.CDLL(None, use_errno=True)
pairs = [("tmp", "sw", "evil"), ("tmp/sw", "sub", "sublink"), ("tmp/sw", "file", "flink"),
         ("tmp", "put", "putlink"), ("tmp/put", "inner", "innerlink"), ("tmp", "sw", "out")]
swaps = 0
while not os.path.exists(stop):
    for directory, first, second in pairs:
        # never through a link: a swapped directory is skipped until it is back
        try:
            fd = os.open(os.path.join(root, directory), os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            continue
        if libc.renameat2(fd, first.encode(), fd, second.encode(), 2) == 0:
            swaps += 1
        os.close(fd)
print(swaps)
"""


def _tree(root):
    control = root / ".openshell" / "channel" / "control"
    for name in ("file", "x"):
        (control / name).write_bytes(CANARY)
    (control / "sub").mkdir()
    (control / "sub" / "leaf").write_bytes(CANARY)
    (control / "inner").mkdir()
    sw = root / "tmp" / "sw"
    (sw / "sub").mkdir(parents=True)
    (sw / "sub" / "leaf").write_bytes(b"leaf")
    (sw / "file").write_bytes(b"file")
    os.symlink("/.openshell/channel/control/file", sw / "flink")
    os.symlink("/.openshell/channel/control/sub", sw / "sublink")
    os.symlink("/.openshell/channel/control", root / "tmp" / "evil")
    os.symlink("../../outside", root / "tmp" / "out")
    put = root / "tmp" / "put"
    (put / "inner").mkdir(parents=True)
    os.symlink("/.openshell/channel/control", put / "innerlink")
    os.symlink("/.openshell/channel/control", root / "tmp" / "putlink")


def _landed_outside_the_tree(root, marker: bytes) -> bool:
    for directory in (root / ".openshell", root.parent / "outside"):
        for top, _dirs, names in os.walk(directory):
            for name in names:
                path = os.path.join(top, name)
                if not os.path.islink(path) and marker in open(path, "rb").read():
                    return True
    return False


@pytest.mark.asyncio
async def test_a_racer_swapping_links_never_moves_a_copy_out_of_the_tree(tmp_path):
    require(
        exchange_supported(tmp_path),
        "renameat2(RENAME_EXCHANGE) of a directory and a link is not supported here",
    )
    if not HEAD:
        pytest.fail(
            "the older code has no copier of its own (podman cp follows the racer's links)"
        )
    workload = Workload(tmp_path / "w")
    root = workload.root
    _tree(root)
    before = protected(root)
    stop = tmp_path / "stop"
    racer = subprocess.Popen(
        [sys.executable, "-c", _RACER, str(root), str(stop)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    started = time.monotonic()
    rng = random.Random(20261208)
    seen: dict = {}
    markers = []
    try:
        for index in range(OPERATIONS):
            assert time.monotonic() - started < BOUND_SECONDS, index
            op = rng.choice(("one", "tree", "put-file", "put-tar"))
            marker = f"RACE-{index}-".encode() * 2
            data = b""
            if op == "one":
                path = rng.choice(
                    ("/tmp/sw/file", "/tmp/sw/sub/leaf", "/tmp/evil/file")
                )
            elif op == "tree":
                path = rng.choice(("/tmp/sw", "/tmp/sw/sub", "/tmp"))
            elif op == "put-file":
                path = (
                    rng.choice(("/tmp/put/inner", "/tmp/sw", "/tmp/put")) + f"/r{index}"
                )
                data = put_stream(f"r{index}", 0o644, marker)
            else:
                path = rng.choice(("/tmp/put", "/tmp/sw"))
                data = archive(
                    [
                        ("inner/r.txt", "file", marker, 0o644),
                        (f"q{index}", "file", marker, 0o644),
                    ]
                )
            rc, out, err = run_inprocess(workload.copier, op, path, data=data)
            assert not leaks(out), (index, op, path)
            assert rc in (0, 1, 2, 3, 4), (index, op, path, rc, err)
            if rc == rootcopy.REFUSED_RC:
                assert err.split()[-1] in rootcopy.REFUSALS, err
            seen[rc] = seen.get(rc, 0) + 1
            if op.startswith("put"):
                markers.append(marker)
        # the real helper, through sandboxd's operations, while the racer runs
        for index in range(HELPER_OPERATIONS):
            assert time.monotonic() - started < BOUND_SECONDS, index
            choice = index % 3
            try:
                if choice == 0:
                    answer = await workload.ops.file_get("/tmp/sw/file")
                    assert not leaks(workload.output(answer))
                elif choice == 1:
                    answer = await workload.ops.tar_get("/tmp/sw", [])
                    assert not leaks(workload.output(answer))
                else:
                    marker = f"HELPER-{index}-".encode() * 2
                    markers.append(marker)
                    await workload.ops.file_put(
                        f"/tmp/put/inner/h{index}", 0o644, marker
                    )
            except OperationFailed as exc:
                assert exc.code in ("invalid_request", "file_not_found"), exc.code
    finally:
        stop.write_bytes(b"")
        swaps, _ = racer.communicate(timeout=30)
        workload.close()
    assert int(swaps) > 1000
    assert protected(root) == before
    for marker in markers:
        assert not _landed_outside_the_tree(root, marker), marker
    assert time.monotonic() - started < BOUND_SECONDS
    assert seen.get(0) and seen.get(rootcopy.REFUSED_RC), seen
    await asyncio.sleep(0)

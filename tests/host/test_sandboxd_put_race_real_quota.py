"""The parallel-put race against a REAL ext4 project quota, through sandboxd's own put
path.

An ext4 filesystem made as a shared member's scratch is (``-O quota,project -E
quotatype=prjquota``, mounted ``prjquota``) on a loop device; a slot's store (``scratch_root/<key>``,
as ``podman.storage_paths`` names it) tagged with a project and a 64 MiB limit by the agent's own
calls; podman's state DB in it, made while it had room. Then, as
``put_race_probe.py``:

1. sandboxd's pre-put check (``Sandboxd._reserve_put`` over ``store.slot_room``) admits four
   puts of 12 MiB;
2. the workload (without ``CAP_SYS_RESOURCE``, as a container's writes are) fills the slot to
   within 2 MiB of its limit;
3. the four admitted copies run at once through ``Podman.run(..., bounding_drop=
   PUT_BOUNDING_DROP)``, sandboxd's put copy: its child joins the sandbox's cgroup and drops the
   capability from its bounding set before exec, as root. The podman is a stand-in (no podman on
   such a host): it writes podman's state (SQLite, WAL) and then the tar's file into the
   container, as ``podman cp -`` does.

The kernel refuses each copy at the quota: every copy fails ``payload_too_large``
(``operations._copy_failed``), and the slot ends at or under its limit. Then a podman command
that keeps the exemption (``inspect``, no drop) at the full slot finds the state DB whole
(``pragma integrity_check``: ok) and writes it: the refused copies' transactions rolled back.

Skipped unless ``CHUTES_TEST_PROJECT_QUOTA=1``, and FAILED (not skipped) on a missing
prerequisite once it is set (root; ``losetup``, ``mkfs.ext4``, ``mount``, ``umount``,
``setpriv``; a kernel with loop devices and ext4 project quotas).
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
for _root in ("chutes-sandbox", "chutes-sandboxd", "chutes-sandbox-common"):
    if str(REPO / "src" / _root) not in sys.path:
        sys.path.insert(0, str(REPO / "src" / _root))

from chutes_sandbox.quota import Ext4ProjectQuota  # noqa: E402
from chutes_sandboxd.app import ApiError, Sandboxd  # noqa: E402
from chutes_sandboxd.operations import _copy_failed, file_put_stream  # noqa: E402
from chutes_sandboxd.podman import PUT_BOUNDING_DROP, Podman  # noqa: E402
from chutes_sandboxd.store import slot_room  # noqa: E402

VARIABLE = "CHUTES_TEST_PROJECT_QUOTA"
TOOLS = ("losetup", "mkfs.ext4", "mount", "umount", "setpriv")
MIB = 1024**2
LIMIT = 64 * MIB
PROJECT = 1000
PUTS, PUT_BYTES = 4, 12 * MIB
LEFT = 2 * MIB
KEY = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
# the exempt inspect's own state write past a full slot (SQLite's WAL and shared memory)
STATE_SLACK = 256 * 1024
DROP = ["setpriv", "--bounding-set=-sys_resource", "--inh-caps=-sys_resource", "--"]

# podman's stand-in: every command writes its state first (SQLite in WAL mode, as podman 5's
# db.sql), then ``cp -`` writes the tar's files into the container, ``inspect`` checks the DB.
FAKE_PODMAN = r"""
import os, sqlite3, sys, tarfile
args = sys.argv[1:]
root = next(a.split("=", 1)[1] for a in args if a.startswith("--root="))
words = [a for a in args if not a.startswith("--")]
command = words[0]
try:
    db = sqlite3.connect(os.path.join(root, "db.sql"))
    db.execute("pragma journal_mode=wal")
    db.execute("insert into state values (?)", (command,))
    db.commit()
    if command == "cp":
        target = os.path.join(root, "container", words[2].split(":", 1)[1].lstrip("/"))
        os.makedirs(target, exist_ok=True)
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
            for member in tar:
                source = tar.extractfile(member)
                with open(os.path.join(target, member.name), "wb") as out:
                    while chunk := source.read(1 << 20):
                        out.write(chunk)
    elif command == "inspect":
        print(db.execute("pragma integrity_check").fetchone()[0])
    db.close()
except OSError as exc:
    print(f"Error: write {exc.filename}: {(exc.strerror or '').lower()}", file=sys.stderr)
    sys.exit(125)
except sqlite3.Error as exc:
    print(f"Error: {exc}", file=sys.stderr)
    sys.exit(125)
"""


def _run(argv, **kwargs):
    return subprocess.run(
        argv, capture_output=True, text=True, check=True, **kwargs
    ).stdout


@pytest.fixture
def slot(tmp_path):
    if os.environ.get(VARIABLE) != "1":
        pytest.skip(f"set {VARIABLE}=1 (root, loop devices, ext4 project quotas)")
    problems = [] if os.geteuid() == 0 else ["not running as root"]
    problems += [
        f"{tool} is not on PATH" for tool in TOOLS if shutil.which(tool) is None
    ]
    if problems:
        pytest.fail(f"{VARIABLE}=1 but " + "; ".join(problems))
    backing = tmp_path / "scratch.img"
    with open(backing, "wb") as handle:
        handle.truncate(256 * MIB)
    _run(
        [
            "mkfs.ext4",
            "-q",
            "-O",
            "quota,project",
            "-E",
            "quotatype=prjquota",
            str(backing),
        ]
    )
    loop = _run(["losetup", "--find", "--show", str(backing)]).strip()
    mount = tmp_path / "mnt"
    mount.mkdir()
    mounted = False
    try:
        _run(["mount", "-o", "prjquota", loop, str(mount)])
        mounted = True
        store = mount / KEY
        store.mkdir(mode=0o700)
        quota = Ext4ProjectQuota()
        quota.set_project(store, PROJECT)
        quota.set_limit(loop, PROJECT, LIMIT, 0)
        (store / "container").mkdir(mode=0o777)
        # podman's state DB, made at the slot's start (while it had room)
        db = sqlite3.connect(store / "db.sql")
        db.execute("pragma journal_mode=wal")
        db.execute("create table state (command)")
        db.commit()
        db.close()
        yield loop, mount, store, quota
    finally:
        if mounted:
            subprocess.run(["umount", str(mount)], capture_output=True, timeout=120)
        subprocess.run(["losetup", "-d", loop], capture_output=True, timeout=120)


def test_parallel_puts_end_at_or_under_the_quota_and_podmans_state_stays_whole(
    tmp_path, slot
):
    loop, mount, store, quota = slot
    fake = tmp_path / "podman"
    fake.write_text(f"#!{sys.executable} -I\n" + FAKE_PODMAN)
    fake.chmod(0o755)
    podman = Podman(
        KEY,
        "scratch",
        run_root=tmp_path / "run",
        scratch_root=mount,
        cgroup_root=tmp_path / "cgroup",
        binary=str(fake),
    )
    assert podman.paths.root == store
    (podman.cgroup / "helpers").mkdir(parents=True)

    # 1. the pre-put check admits the four puts (their holds)
    daemon = types.SimpleNamespace(
        put_room=lambda: slot_room(store), _put_reserved=[0, 0]
    )
    holds = [Sandboxd._reserve_put(daemon, PUT_BYTES, 1) for _ in range(PUTS)]
    assert all(isinstance(hold, tuple) for hold in holds)

    # 2. the workload fills its quota to within LEFT bytes (its writes held by the kernel)
    used = quota.usage(loop, PROJECT).used_bytes
    _run(
        [
            *DROP,
            "dd",
            "if=/dev/zero",
            f"of={store / 'container' / 'workload.bin'}",
            "bs=1M",
            f"count={(LIMIT - used - LEFT) // MIB}",
            "conv=fsync",
        ]
    )

    # 3. the admitted copies land at once, through sandboxd's put copy
    body = bytearray(b"p" * PUT_BYTES)

    async def copies():
        return await asyncio.gather(
            *(
                podman.run(
                    "cp",
                    "-",
                    f"{podman.container}:/put-{index}",
                    feed=file_put_stream(f"put-{index}.bin", 0o644, body),
                    timeout=120,
                    bounding_drop=PUT_BOUNDING_DROP,
                )
                for index in range(PUTS)
            )
        )

    results = asyncio.run(copies())
    codes = [
        (
            "completed"
            if result.rc == 0
            else _copy_failed("file_put", result, daemon.put_room).code
        )
        for result in results
    ]
    after_puts = quota.usage(loop, PROJECT).used_bytes
    assert codes == ["payload_too_large"] * PUTS, (
        codes,
        [result.stderr[-200:] for result in results],
    )
    assert after_puts <= LIMIT, after_puts - LIMIT

    # a put refused at the full slot by the pre-put check, before any copy
    with pytest.raises(ApiError) as caught:
        Sandboxd._reserve_put(
            types.SimpleNamespace(put_room=daemon.put_room, _put_reserved=[0, 0]),
            PUT_BYTES,
            1,
        )
    assert caught.value.status == 413

    # 4. podman's next command (inspect keeps the exemption) finds its state DB whole
    inspected = asyncio.run(podman.run("inspect", podman.container, timeout=60))
    assert (inspected.rc, inspected.stdout.decode().strip()) == (0, "ok"), inspected
    db = sqlite3.connect(store / "db.sql")
    try:
        assert db.execute("pragma integrity_check").fetchone()[0] == "ok"
        commands = [row[0] for row in db.execute("select command from state")]
    finally:
        db.close()
    assert commands.count("inspect") == 1
    assert commands.count("cp") <= PUTS  # a refused copy's row is never half written
    assert quota.usage(loop, PROJECT).used_bytes <= LIMIT + STATE_SLACK

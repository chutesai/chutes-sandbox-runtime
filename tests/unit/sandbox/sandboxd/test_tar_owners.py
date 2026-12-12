"""Archive owners: a runc slot's ``GET /tar`` lists each member's owner as the container sees it
(podman cp lists host-side ids; they are mapped back through the container's id maps from the
session's posture), and ``PUT /tar`` gives every member the owner 0:0 with no names before any copier
reads it (the upload helper rewrites the checked plain tar in place), so a runc slot puts back its
own archive and an archive naming owners outside the container's map, as podman cp, which maps 0:0
to the container's root, takes them. podman cp's refusal of an unmappable owner is
``invalid_request``. The id maps apply to podman cp's owners only: a gVisor slot's reader and the
variant's copier keep the owners they list. An archive that reads otherwise once given 0:0 is
refused before any record. Function-based tests.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import logging
import os
import tarfile

import pytest
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd import upload
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import ContainerIds, memfd_create

from .copier_fixtures import ROOT, Workload, id_maps, put_owner
from .harness import Harness, records
from .test_gvisor_files import GvisorFilesHarness

# The harness session's posture maps (the isolated map): container 0 is host 200000.
BASE = 200000


def _header(
    name: bytes, mode: int, size: int, typeflag: bytes, gnu: bool = False
) -> bytes:
    """One tar header block, field by field: ``name``, ``mode``, uid and gid 0, ``size``, mtime 0,
    ``typeflag``, the POSIX (``ustar\\0`` ``00``) or GNU (``ustar  \\0``) magic, everything else zero,
    and its checksum."""
    block = bytearray(tarfile.BLOCKSIZE)
    block[: len(name)] = name
    block[100:108] = b"%07o\0" % mode
    block[108:124] = b"0000000\0" * 2
    block[124:136] = b"%011o\0" % size
    block[136:148] = b"%011o\0" % 0
    block[156:157] = typeflag
    block[257:265] = b"ustar  \0" if gnu else b"ustar\x0000"
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def _padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % tarfile.BLOCKSIZE)


def _reread_case() -> bytes:
    """A seeded fuzz archive (4 KiB, no end blocks: it ends at EOF): a directory ``b/``; a GNU
    sparse 1.0 member (``s.bin``, realsize 8) whose map ``2\\n0\\n2\\n4\\n2\\n`` (two runs of 2 bytes,
    at 0 and 4) is its whole stored block, so its runs reference data past its stored size; an
    owner-only PAX header; a symbolic link ``x/y/z.bin``. tarfile reads the runs' bytes from what
    follows the sparse member, so giving the next member 0:0 changes them."""
    sparse = (
        b"22 GNU.sparse.major=1\n22 GNU.sparse.minor=0\n"
        b"25 GNU.sparse.name=s.bin\n25 GNU.sparse.realsize=8\n"
    )
    owners = b"12 gname=-1\n11 uname=u\n"
    return b"".join(
        [
            _header(b"b/", 0o644, 0, b"5"),
            _header(b"././@PaxHeader", 0o644, len(sparse), b"x"),
            _padded(sparse),
            _header(b"GNUSparseFile.0/s", 0o4755, tarfile.BLOCKSIZE, b"0", gnu=True),
            _padded(b"2\n0\n2\n4\n2\n"),
            _header(b"././@PaxHeader", 0o644, len(owners), b"x"),
            _padded(owners),
            _header(b"x/y/z.bin", 0o4755, 0, b"2", gnu=True),
        ]
    )


# The sha256 of the archive ``_reread_case`` writes (4,096 bytes)
REREAD_CASE_SHA256 = "202c56004c163359637826804a3ea4f11a93d63fd3d182ca037fd283c712b9e1"
# podman 5.7's refusal of a member owner with no host id (the live message)
UNMAPPED = (
    b"Error: 1 error occurred:\n\t* copying to container: mapping container filesystem owner 0,0"
    b" to host filesystem owners: container ID %d cannot be mapped to a host ID\n\n"
)


def _archive(entries, tar_format=tarfile.PAX_FORMAT) -> bytes:
    """A plain tar of ``(name, kind, data, mode, uid, gid, uname, gname)``: kind file, dir,
    symlink:<target> or hardlink:<target>; mtime 1700000000."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tar_format) as tar:
        for name, kind, data, mode, uid, gid, uname, gname in entries:
            info = tarfile.TarInfo(name)
            info.mode, info.mtime = mode, 1700000000
            info.uid, info.gid, info.uname, info.gname = uid, gid, uname, gname
            if kind == "file":
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
                continue
            if kind == "dir":
                info.type = tarfile.DIRTYPE
            elif kind.startswith("symlink:"):
                info.type, info.linkname = tarfile.SYMTYPE, kind.split(":", 1)[1]
            else:
                info.type, info.linkname = tarfile.LNKTYPE, kind.split(":", 1)[1]
            tar.addfile(info)
    return buffer.getvalue()


def _members(data: bytes) -> list:
    """(name, type, mode, size, mtime, linkname, uid, gid, uname, gname, data) of each member."""
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
        return [
            (
                m.name,
                m.type,
                m.mode,
                m.size,
                m.mtime,
                m.linkname,
                m.uid,
                m.gid,
                m.uname,
                m.gname,
                tar.extractfile(m).read() if m.isreg() else b"",
            )
            for m in tar.getmembers()
        ]


def _owners(data: bytes) -> list:
    return [(m[0], m[6], m[7], m[8], m[9]) for m in _members(data)]


def _without_owners(members: list) -> list:
    return [m[:6] + m[10:] for m in members]


def _checked(archive: bytes) -> tuple[bytes, list, int]:
    """The upload helper's expansion, check and rewrite on a memfd (as ``upload.main``): the
    plain tar podman would read (up to the end), the manifest and the end."""
    with os.fdopen(memfd_create("chutes-test-upload"), "r+b") as target:
        entries, end = upload.expand_and_check(archive, target)
        target.seek(0)
        plain = target.read(end)
    return plain, entries, end


def _podman_cp_maps_owners(data: bytes):
    """``podman cp -``'s answer for a container whose map covers ids 0..65535: a member owner
    outside it has no host id (rc 125, podman's message)."""
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar:
            for owner in (member.uid, member.gid):
                if not 0 <= owner < 65536:
                    return 125, b"", UNMAPPED % owner
    return 0, b"", b""


HIGH = [
    ("tree", "dir", b"", 0o2775, 1000000, 1000000, "builder", "staff"),
    (
        "tree/run.sh",
        "file",
        b"#!/bin/sh\necho run\n",
        0o4755,
        4294967294,
        4294967294,
        "",
        "",
    ),
    ("tree/both", "file", b"both", 0o6755, 1000000, 4294967294, "u" * 40, "g" * 40),
    ("tree/plain.txt", "file", b"plain\n" * 300, 0o644, 7, 8, "seven", "eight"),
    ("tree/link", "symlink:run.sh", b"", 0o777, 1000000, 1000000, "builder", "staff"),
    ("tree/again", "hardlink:tree/plain.txt", b"", 0o644, 9, 9, "", ""),
    ("tree/" + "long-" * 30, "file", b"long name", 0o600, 4294967294, 0, "ü", "ß"),
]


def _as_root(entries) -> list:
    return [entry[:4] + (0, 0, "", "") for entry in entries]


# the upload helper -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tar_format", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT], ids=["pax", "gnu"]
)
def test_every_member_is_given_root_and_nothing_else_changes(tar_format):
    """High ids (PAX records, GNU base-256), names and a long name: each member reads back with
    0:0 and no names, and the same name, type, mode (set-id bits kept), size, time, link and data;
    the manifest is the archive's."""
    archive = _archive(HIGH, tar_format)
    plain, entries, _end = _checked(archive)
    assert _without_owners(_members(plain)) == _without_owners(_members(archive))
    assert {m[6:10] for m in _members(plain)} == {(0, 0, "", "")}
    original = _archive(_as_root(HIGH), tar_format)
    assert entries == _checked(original)[1]


def test_set_id_bits_put_as_a_0_0_archive_puts_them():
    """Set-uid and set-gid members of an archive naming other owners reach the copier exactly as
    the same archive with 0:0 and no names (a gVisor slot's ``GET /tar``) does today."""
    named, as_root = _archive(HIGH), _archive(_as_root(HIGH))
    assert _checked(named)[0] == _checked(as_root)[0]
    assert _checked(gzip.compress(named))[0] == _checked(as_root)[0]
    modes = {m[0]: m[2] for m in _members(_checked(named)[0])}
    assert (modes["tree"], modes["tree/run.sh"], modes["tree/both"]) == (
        0o2775,
        0o4755,
        0o6755,
    )


def test_a_pax_header_holding_only_owners_is_dropped_and_the_members_after_it_move():
    """Six members whose PAX headers hold only a uid: each header (1 KiB) is dropped and every
    later member moves toward the start; the result is byte for byte the 0:0 archive's.
    """
    entries = [
        (
            f"f{index}",
            "file",
            bytes([65 + index]) * (700 * index + 1),
            0o640,
            4294967294,
            5,
        )
        + ("", "")
        for index in range(6)
    ]
    plain, _manifest, end = _checked(_archive(entries))
    as_root, _manifest, root_end = _checked(_archive(_as_root(entries)))
    assert plain == as_root and end == root_end
    assert _without_owners(_members(plain)) == _without_owners(
        _members(_archive(entries))
    )


def test_the_reread_case_builds_the_known_archive():
    case = _reread_case()
    assert len(case) == 4096 and hashlib.sha256(case).hexdigest() == REREAD_CASE_SHA256


def test_an_archive_that_reads_otherwise_once_its_owners_are_0_0_is_refused():
    """The first check alone accepts ``_reread_case()``; once the owner-only PAX header after the
    sparse member is dropped, the re-read finds the member's data changed and refuses it. Go
    refuses the archive itself ("sparse file references non-existent data")."""
    case = _reread_case()
    manifest, _end, _spans = upload._members(
        io.BytesIO(case), upload.UPLOAD_MAX_MEMBERS, upload.UPLOAD_EXPANDED_MAX_BYTES
    )
    assert [entry["path"] for entry in manifest] == ["./b", "./s.bin", "./x/y/z.bin"]
    with pytest.raises(upload.InvalidRequest, match="reads otherwise once its owners"):
        _checked(case)


@pytest.mark.asyncio
async def test_a_put_of_that_archive_is_refused_before_any_record(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    count = len(records(h))
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), _reread_case())
    assert caught.value.status == 400
    assert len(records(h)) == count and not h.uploads


# a runc slot --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_runc_slot_puts_back_its_own_archive_of_a_tree(tmp_path):
    """The live failure: a runc slot's ``GET /tar`` of a small tree, then ``PUT /tar`` of exactly
    those bytes. The GET lists the container's owners; the put completes and podman cp gets every
    member as 0:0, the container's root."""
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = _podman_cp_maps_owners
    h.files["/tmp/small"] = _archive(
        [
            ("small", "dir", b"", 0o755, BASE, BASE, "", ""),
            ("small/a.txt", "file", b"alpha\n", 0o644, BASE, BASE, "", ""),
            ("small/sub", "dir", b"", 0o750, BASE + 1000, BASE + 1000, "", ""),
            ("small/sub/b.txt", "file", b"beta\n", 0o4755, BASE + 1000, BASE, "", ""),
        ]
    )
    get, data, _seq = await h.daemon.tar_get(h.query("/tmp/small"), [])
    assert _owners(data) == [
        (".", 0, 0, "", ""),
        ("./a.txt", 0, 0, "", ""),
        ("./sub", 1000, 1000, "", ""),
        ("./sub/b.txt", 1000, 0, "", ""),
    ]
    response = await h.daemon.tar_put(h.query("/tmp/copy"), data)
    assert response["members"] == 4
    assert response["member_manifest_sha256"] == get["member_manifest_sha256"]
    assert records(h)[-1]["data"]["status"] == "completed"
    _argv, uploaded = h.uploads[-1]
    assert {owner[1:] for owner in _owners(uploaded)} == {(0, 0, "", "")}
    assert _without_owners(_members(uploaded)) == _without_owners(_members(data))


@pytest.mark.asyncio
async def test_a_tar_with_high_owner_ids_puts_on_a_runc_slot(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = _podman_cp_maps_owners
    archive = _archive(HIGH)
    response = await h.daemon.tar_put(h.query("/work"), archive)
    assert response["members"] == len(HIGH)
    _argv, uploaded = h.uploads[-1]
    assert {owner[1:] for owner in _owners(uploaded)} == {(0, 0, "", "")}
    assert _without_owners(_members(uploaded)) == _without_owners(_members(archive))


@pytest.mark.asyncio
async def test_a_runc_get_lists_the_owners_the_container_sees(tmp_path):
    """Host ids inside the posture's map become the container's; one outside it is the
    overflow id 65534; names are cleared. The manifest has no ids, so it is unchanged.
    """
    h = Harness(tmp_path)
    await h.begin()
    assert h.session["posture"]["uid_map"] == f"0:{BASE}:65536"
    tree = [
        ("w", "dir", b"", 0o755, BASE, BASE, "root", "root"),
        ("w/user", "file", b"u", 0o644, BASE + 1000, BASE + 1001, "", ""),
        ("w/last", "file", b"l", 0o644, BASE + 65535, BASE + 65535, "", ""),
        ("w/below", "file", b"b", 0o644, BASE - 1, 0, "x", "y"),
        ("w/above", "file", b"a", 0o644, BASE + 65536, 4294967294, "", ""),
    ]
    h.files["/w"] = _archive(tree)
    get, data, _seq = await h.daemon.tar_get(h.query("/w"), [])
    assert _owners(data) == [
        (".", 0, 0, "", ""),
        ("./user", 1000, 1001, "", ""),
        ("./last", 65535, 65535, "", ""),
        ("./below", 65534, 65534, "", ""),
        ("./above", 65534, 65534, "", ""),
    ]
    h.files["/v"] = _archive([("v" + e[0][1:],) + e[1:] for e in _as_root(tree)])
    same, _data, _seq = await h.daemon.tar_get(h.query("/v"), [])
    assert same["member_manifest_sha256"] == get["member_manifest_sha256"]


def test_the_id_maps_come_from_the_sessions_posture():
    container_ids = getattr(operations_module, "container_ids", None)
    assert container_ids is not None, "no id maps from the session"
    shared = container_ids(
        {"posture": {"uid_map": "0:1000000:65536", "gid_map": "0:1000000:65536"}}
    )
    assert (shared.uid(1000000), shared.gid(1065535), shared.uid(1065536)) == (
        0,
        65535,
        65534,
    )
    two = container_ids(
        {"posture": {"uid_map": "0:200000:1000,1000:5000:10", "gid_map": "0:300000:5"}}
    )
    assert (two.uid(200999), two.uid(5009), two.uid(5010), two.gid(300004)) == (
        999,
        1009,
        65534,
        4,
    )
    assert container_ids({"posture": {"uid_map": "", "gid_map": ""}}) is None


@pytest.mark.asyncio
async def test_a_gvisor_extract_gets_the_archive_as_0_0(tmp_path):
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    archive = _archive(HIGH)
    await h.daemon.tar_put(h.query("/work"), archive)
    _rest, fed = h.extracts[-1]
    assert {owner[1:] for owner in _owners(fed)} == {(0, 0, "", "")}
    assert _without_owners(_members(fed)) == _without_owners(_members(archive))


@pytest.mark.asyncio
async def test_a_gvisor_get_keeps_the_owners_its_reader_lists(tmp_path):
    """The container's id maps apply to podman cp's host-side owners only: a gVisor slot's reader
    runs inside the sandbox and lists in-container owners, kept as listed."""
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    assert h.operations.id_maps is not None  # set from the session, as on runc
    h.paths["/w"] = (
        "tar",
        _archive(
            [
                ("w", "dir", b"", 0o755, 0, 0, "root", "root"),
                ("w/user", "file", b"u", 0o644, 1000, 1001, "user", "group"),
            ]
        ),
    )
    _get, data, _seq = await h.daemon.tar_get(h.query("/w"), [])
    assert _owners(data) == [
        (".", 0, 0, "root", "root"),
        ("./user", 1000, 1001, "user", "group"),
    ]


@pytest.mark.asyncio
async def test_the_variant_copiers_get_keeps_the_owners_it_lists(tmp_path):
    """The variant's copier lists owners through the workload's own map; the container's id maps
    sandboxd also holds for a variant (its session's workload map) are not applied again.
    """
    uid_map, gid_map, owner = id_maps()
    work = Workload(tmp_path)
    try:
        work.ops.id_maps = ContainerIds(uid_map, gid_map)
        if ROOT:
            os.chown(work.root / "sandbox" / "work" / "file.txt", *put_owner())
        result = await work.request("tar_get", "/sandbox/work")
        owners = {item[0]: item[1:3] for item in _owners(work.output(result))}
        assert owners["./file.txt"] == owner
    finally:
        work.close()


# podman cp's failures ----------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_unmappable_owner_is_invalid_request_and_the_log_names_the_status_and_line(
    tmp_path, caplog
):
    h = Harness(tmp_path)
    await h.begin()
    h.podman_cp = lambda _data: (125, b"", UNMAPPED % 1000000)
    caplog.set_level(logging.WARNING, logger="chutes_sandboxd")
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_put(h.query("/work"), _archive(_as_root(HIGH)))
    assert (caught.value.status, caught.value.code) == (400, "invalid_request")
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "invalid_request",
    }
    (logged,) = [
        r.getMessage() for r in caplog.records if "podman cp" in r.getMessage()
    ]
    assert logged == (
        "tar_put: podman cp exited 125: '* copying to container: mapping container filesystem"
        " owner 0,0 to host filesystem owners: container ID 1000000 cannot be mapped to a host ID'"
    )
    # a full disk stays payload_too_large, any other failure file_not_found
    for stderr, status in (
        (b"Error: copier: put: disk quota exceeded\n" + UNMAPPED % 7, 413),
        (b"Error: io: read/write on closed pipe\n", 404),
    ):
        h.podman_cp = lambda _data, stderr=stderr: (125, b"", stderr)
        with pytest.raises(ApiError) as caught:
            await h.daemon.tar_put(h.query("/work"), _archive(_as_root(HIGH)))
        assert caught.value.status == status

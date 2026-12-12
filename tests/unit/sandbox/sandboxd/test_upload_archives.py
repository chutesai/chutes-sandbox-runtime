"""The upload helper's archive check, run in process on a memfd as
``upload.main`` runs it. The module imports no HTTP or TLS code, so it also runs on the guest's
CPython 3.13.15. Any failure to read or parse the caller's archive is 400. An archive ends where
Go's ``archive/tar`` (podman's reader) ends it, and its sparse maps are checked as Go checks them.
Sparse runs count toward the members cap. Only the forms on which tarfile and Go read the same
members are accepted, and tarfile must read them as Go does. The sparse members built here store
exactly their runs' bytes, as GNU tar writes them."""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import tarfile
import time
import tracemalloc

import pytest
from chutes_sandboxd import operations as ops
from chutes_sandboxd import upload

BLOCK = tarfile.BLOCKSIZE
END = bytes(2 * BLOCK)
CAP = upload.UPLOAD_MAX_MEMBERS


def check(archive: bytes, **bounds) -> list[dict]:
    """The helper's expansion and check on a memfd, as ``upload.main`` runs it."""
    with os.fdopen(ops.memfd_create("chutes-test-upload"), "r+b") as target:
        entries, _end = upload.expand_and_check(archive, target, **bounds)
        return entries


def number(value: int) -> bytes:
    """A 12-byte tar number field: octal, or base-256 when negative or past 8**11."""
    if 0 <= value < 8**11:
        return b"%011o\0" % value
    if value >= 0:
        return bytes([0o200]) + value.to_bytes(11, "big")
    return bytes([0o377]) + (256**11 + value).to_bytes(11, "big")


def checksummed(block: bytearray) -> bytes:
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % BLOCK)


def regular(name: str, data: bytes) -> bytes:
    """A regular member, without the archive's end blocks."""
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info.tobuf(tarfile.GNU_FORMAT) + padded(data)


def with_size(member: bytes, size: int) -> bytes:
    """``member``'s header with its size field rewritten (checksum kept valid)."""
    header = bytearray(member[:BLOCK])
    header[124:136] = number(size)
    return checksummed(header) + member[BLOCK:]


def bad_checksum(member: bytes) -> bytes:
    header = bytearray(member[:BLOCK])
    header[0] ^= 1  # the name changes, the stored checksum does not
    return bytes(header) + member[BLOCK:]


def runs_of(count: int) -> list[tuple[int, int]]:
    """``count`` one-byte runs with a one-byte hole after each."""
    return [(2 * index, 1) for index in range(count)]


def old_gnu_sparse(name, runs, realsize, *, stored=None, extended=None) -> bytes:
    """An old GNU sparse member ('S'): four runs in its header, the rest in extension blocks of
    21, then its stored bytes (by default exactly the runs' bytes)."""
    data = b"d" * sum(numbytes for _, numbytes in runs)
    info = tarfile.TarInfo(name)
    info.type = tarfile.GNUTYPE_SPARSE
    header = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    header[124:136] = number(len(data) if stored is None else stored)
    header[483:495] = number(realsize)
    fields = [number(offset) + number(numbytes) for offset, numbytes in runs]
    head, rest = fields[:4], fields[4:]
    header[386 : 386 + 24 * len(head)] = b"".join(head)
    header[482] = int(bool(rest)) if extended is None else extended
    blocks = b""
    for at in range(0, len(rest), 21):
        block = bytearray(BLOCK)
        chunk = rest[at : at + 21]
        block[: 24 * len(chunk)] = b"".join(chunk)
        block[504] = int(at + 21 < len(rest))
        blocks += bytes(block)
    return checksummed(header) + blocks + padded(data)


def go_refuses_a_number(member: bytes, at: int, field: bytes) -> bytes:
    """``member`` with the 12-byte number field at ``at`` replaced by ``field``, which tarfile
    reads and Go's ``parseNumeric`` refuses (the header's checksum kept valid)."""
    changed = bytearray(member)
    changed[at : at + 12] = field
    return checksummed(changed[:BLOCK]) + bytes(changed[BLOCK:])


def pax_record(key: str, value: str) -> bytes:
    body = f" {key}={value}\n".encode()
    length = len(body) + 1
    while len(str(length)) + len(body) != length:
        length = len(str(length)) + len(body)
    return str(length).encode() + body


def pax_header(records: list[tuple[str, str]], kind: bytes = tarfile.XHDTYPE) -> bytes:
    """A PAX extended (or, with ``kind`` 'g', global) header with ``records``, repeated keys
    kept, without the member it describes."""
    payload = b"".join(pax_record(key, value) for key, value in records)
    extended = tarfile.TarInfo("././@PaxHeader")
    extended.type = kind
    extended.size = len(payload)
    return extended.tobuf(tarfile.USTAR_FORMAT) + padded(payload)


def pax_member(records: list[tuple[str, str]], name: str, data: bytes) -> bytes:
    """A PAX extended header with ``records`` (repeated keys kept), then a regular member."""
    member = tarfile.TarInfo(name)
    member.size = len(data)
    return pax_header(records) + member.tobuf(tarfile.USTAR_FORMAT) + padded(data)


def gnu_long(kind: bytes, value: bytes) -> bytes:
    """A GNU long name ('L') or long link name ('K') header holding ``value`` as given."""
    info = tarfile.TarInfo("././@LongLink")
    info.type = kind
    info.size = len(value)
    return info.tobuf(tarfile.GNU_FORMAT) + padded(value)


def special(name: str, kind: bytes, linkname: str = "") -> bytes:
    """A header-only member (a link, a directory, a device) in GNU form."""
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = linkname
    return info.tobuf(tarfile.GNU_FORMAT)


def rewritten(member: bytes, at: int, field: bytes) -> bytes:
    """``member`` with the bytes at ``at`` in its header replaced (checksum kept valid)."""
    header = bytearray(member[:BLOCK])
    header[at : at + len(field)] = field
    return checksummed(header) + member[BLOCK:]


def v7(name: str, kind: bytes, data: bytes = b"") -> bytes:
    """A V7 header (no magic, no owner names or device numbers), then its data."""
    info = tarfile.TarInfo(name)
    info.type = kind
    info.size = len(data)
    header = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    header[257:BLOCK] = bytes(BLOCK - 257)
    return checksummed(header) + padded(data)


def pax_sparse(form: str, name: str, runs, realsize: int) -> bytes:
    """A GNU PAX sparse member in format 0.0, 0.1 or 1.0, storing exactly its runs' bytes."""
    data = b"d" * sum(numbytes for _, numbytes in runs)
    if form == "1.0":
        mapping = b"%d\n" % len(runs) + b"".join(b"%d\n%d\n" % run for run in runs)
        records = [
            ("GNU.sparse.major", "1"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", name),
            ("GNU.sparse.realsize", str(realsize)),
        ]
        return pax_member(records, "GNUSparseFile.0/" + name, padded(mapping) + data)
    records = [
        ("GNU.sparse.size", str(realsize)),
        ("GNU.sparse.numblocks", str(len(runs))),
    ]
    if form == "0.1":
        records.append(("GNU.sparse.map", ",".join(f"{o},{n}" for o, n in runs)))
    else:
        for offset, numbytes in runs:
            records += [
                ("GNU.sparse.offset", str(offset)),
                ("GNU.sparse.numbytes", str(numbytes)),
            ]
    return pax_member(records, name, data)


def sparse(form: str, name: str, runs, realsize: int) -> bytes:
    if form == "old-gnu":
        return old_gnu_sparse(name, runs, realsize)
    return pax_sparse(form, name, runs, realsize)


def expanded(runs, realsize: int) -> bytes:
    content = bytearray(realsize)
    for offset, numbytes in runs:
        content[offset : offset + numbytes] = b"d" * numbytes
    return bytes(content)


# The sparse forms the helper accepts: old GNU ('S') and GNU sparse 1.0, the one PAX form; PAX
# 0.0 and 0.1 are refused, see test_pax_sparse_0_0_and_0_1_are_refused.
FORMS = ["old-gnu", "1.0"]
REFUSED_FORMS = ["0.0", "0.1"]
A = regular("a.txt", b"AAAA")
C = regular("c.txt", b"CCCC")


# ----------------------------------------------------------

# An old GNU sparse member whose header announces an extension block the archive cuts short:
# tarfile indexed past the short block and the helper ended with IndexError (503 at 5a1ca2a7).
TRUNCATED_EXTENSIONS = {
    "missing": old_gnu_sparse("s.bin", [(0, 0)], 10, extended=1),
    "100-bytes": old_gnu_sparse("s.bin", [(0, 0)], 10, extended=1) + bytes(100),
    "504-bytes": old_gnu_sparse("s.bin", [(0, 0)], 10, extended=1) + bytes(504),
    # a well-formed sparse archive cut off inside its first extension block
    "cut-inside-a-real-archive": (old_gnu_sparse("s.bin", runs_of(30), 60) + END)[
        : BLOCK + 300
    ],
}


@pytest.mark.parametrize("label", sorted(TRUNCATED_EXTENSIONS))
def test_a_truncated_sparse_extension_block_is_invalid_request(label):
    body = TRUNCATED_EXTENSIONS[label]
    for archive in (body, gzip.compress(body)):
        with pytest.raises(upload.InvalidRequest):
            check(archive)


def _raise(error: type[Exception]):
    def raising(*args, **kwargs):
        raise error("raised inside the read and check")

    return raising


@pytest.mark.parametrize(
    "error", [IndexError, KeyError, AttributeError, TypeError, RuntimeError, Exception]
)
@pytest.mark.parametrize("where", ["header", "member data", "gzip stream"])
def test_any_exception_while_reading_the_archive_is_invalid_request(
    monkeypatch, error, where
):
    """The catch is structural: whatever tarfile or gzip raises while the helper reads or parses the
    caller's archive is 400, not only the classes earlier probes met."""
    body = A + END
    if where == "header":
        monkeypatch.setattr(tarfile.TarInfo, "fromtarfile", classmethod(_raise(error)))
    elif where == "member data":
        monkeypatch.setattr(tarfile.TarFile, "extractfile", _raise(error))
    else:
        monkeypatch.setattr(gzip.GzipFile, "read", _raise(error))
        body = gzip.compress(body)
    with pytest.raises(upload.InvalidRequest) as caught:
        check(body)
    assert isinstance(caught.value.__cause__, error)


def test_a_failure_outside_the_read_and_check_is_not_a_refusal():
    """A failed write of the expanded archive (the memfd) is not the caller's: it escapes, so the
    helper ends without its answer (503 with no record), as before."""

    class Full(io.BytesIO):
        def write(self, data):
            raise OSError(28, "No space left on device")

    for body in (A + END, gzip.compress(A + END)):
        with pytest.raises(OSError) as caught:
            upload.expand_and_check(body, Full())
        assert not isinstance(caught.value, ValueError)


# Go's end rule and sparse-map checks ----------------------------

# Each body's first member is valid; Go's archive/tar returns it and then fails, so podman would
# extract it before failing. On 3.13.15 tarfile ended each of these archives silently after the
# first member, and the helper accepted it (5a1ca2a7).
SECOND_POSITION = {
    "bad-checksum": A + bad_checksum(regular("b.txt", b"BBBB")) + C + END,
    "not-a-header": A + b"not a tar header".ljust(BLOCK, b"!") + C + END,
    "negative-size": A + with_size(regular("b.txt", b""), -1024) + C + END,
    "sparse-negative-stored-size": A
    + old_gnu_sparse("s.bin", [(0, 10)], 10, stored=-1536)
    + C
    + END,
    "lone-zero-block-then-a-member": A + bytes(BLOCK) + C + END,
    "zero-block-then-a-partial-block": A + bytes(BLOCK + 100),
    "partial-header": A + C[:300],
    "partial-end-block": A + bytes(300),
    "old-gnu-sparse-overlapping-runs": A
    + old_gnu_sparse("s.bin", [(0, 10), (5, 10)], 100)
    + END,
    "old-gnu-sparse-runs-out-of-order": A
    + old_gnu_sparse("s.bin", [(50, 10), (0, 10)], 100)
    + END,
    "old-gnu-sparse-run-past-realsize": A
    + old_gnu_sparse("s.bin", [(0, 10), (95, 10)], 100)
    + END,
    # an old GNU map's numbers as Go reads them: tarfile took "0_10" as 8 and "+14" as 12
    "old-gnu-sparse-run-number-go-refuses": A
    + go_refuses_a_number(
        old_gnu_sparse("s.bin", runs_of(6), 12), BLOCK, b"000000000_10"
    )
    + END,
    "old-gnu-sparse-realsize-number-go-refuses": A
    + go_refuses_a_number(
        old_gnu_sparse("s.bin", runs_of(2), 12), 483, b"+0000000014\0"
    )
    + END,
    "pax-1.0-sparse-run-past-realsize": A
    + pax_sparse("1.0", "s.bin", [(0, 10), (95, 10)], 100)
    + END,
    "pax-0.1-sparse-overlapping-runs": A
    + pax_sparse("0.1", "s.bin", [(0, 10), (5, 10)], 100)
    + END,
    "pax-0.0-sparse-runs-out-of-order": A
    + pax_sparse("0.0", "s.bin", [(50, 10), (0, 10)], 100)
    + END,
    "pax-1.0-negative-run-count": A
    + pax_member(
        [("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0")],
        "GNUSparseFile.0/s.bin",
        padded(b"-1\n"),
    )
    + END,
}


@pytest.mark.parametrize("label", sorted(SECOND_POSITION))
def test_an_invalid_header_or_map_after_the_first_member_is_invalid_request(label):
    body = SECOND_POSITION[label]
    for archive in (body, gzip.compress(body)):
        with pytest.raises(upload.InvalidRequest):
            check(archive)


# Go ends these archives cleanly (EOF, or a zero block followed by EOF or by a second zero block,
# after which it reads nothing more): each is still accepted, with its one member.
CLEAN_ENDS = {
    "eof-after-the-last-member": A,
    "one-zero-block": A + bytes(BLOCK),
    "two-zero-blocks": A + END,
    "two-zero-blocks-then-bytes-go-never-reads": A + END + b"trailing",
    "gnu-tar-record-padding": (A + END).ljust(10240, b"\0"),
}


@pytest.mark.parametrize("label", sorted(CLEAN_ENDS))
def test_archive_ends_go_accepts_are_still_accepted(label):
    body = CLEAN_ENDS[label]
    for archive in (body, gzip.compress(body)):
        assert [entry["path"] for entry in check(archive)] == ["./a.txt"]
    for empty in (END, bytes(BLOCK)):
        assert check(empty) == []


@pytest.mark.parametrize("form", FORMS)
def test_valid_sparse_members_hash_their_expanded_content(form):
    """A valid map in each accepted GNU format (an old GNU map with extension blocks
    included) is accepted after a regular member, and its digest is that of the expanded file,
    holes as zeros: the old GNU map is read as Go reads it, and the PAX counts change nothing.
    """
    runs = runs_of(30) + [(100, 5)]
    entries = check(A + sparse(form, "s.bin", runs, 120) + END)
    assert [entry["path"] for entry in entries] == ["./a.txt", "./s.bin"]
    content = expanded(runs, 120)
    assert entries[1]["size"] == 120
    assert entries[1]["sha256"] == hashlib.sha256(content).hexdigest()
    # runs touching each other and an empty last run at the realsize are in order
    touching = [(0, 10), (10, 10), (40, 0)]
    entries = check(sparse(form, "t.bin", touching, 40) + END)
    assert entries[0]["sha256"] == hashlib.sha256(expanded(touching, 40)).hexdigest()


# Sparse runs count toward the members cap ------------------------


@pytest.mark.parametrize("form", FORMS)
def test_sparse_runs_count_toward_the_members_cap(form):
    """Members and sparse runs together: three regular members and a sparse member with six
    runs fill a cap of 10; a seventh run is refused (413) before any member is read."""
    members = b"".join(regular(f"r{index}.txt", b"r") for index in range(3))
    check(members + sparse(form, "s.bin", runs_of(6), 12) + END, max_members=10)
    with pytest.raises(upload.UploadTooLarge):
        check(members + sparse(form, "s.bin", runs_of(7), 14) + END, max_members=10)


@pytest.mark.parametrize("form", FORMS)
def test_a_sparse_map_past_the_real_cap_is_refused(form):
    """At the real cap (65 536 entries): a sparse member with 65 536 runs is one entry over and
    is refused; at 5a1ca2a7 it was accepted in every format."""
    with pytest.raises(upload.UploadTooLarge):
        check(sparse(form, "s.bin", runs_of(CAP), 2 * CAP) + END)


def test_a_pax_sparse_map_just_under_the_real_cap_is_accepted():
    """GNU sparse 1.0 with 65 535 runs: with its member, exactly the cap."""
    body = gzip.compress(sparse("1.0", "s.bin", runs_of(CAP - 1), 2 * CAP) + END)
    entries = check(body)
    assert len(entries) == 1 and entries[0]["size"] == 2 * CAP


def test_a_map_of_16_million_runs_is_refused_quickly_with_bounded_memory():
    """The case: a GNU sparse 1.0 map of 2**24 zero runs (a 64 MiB plain archive, a
    small gzip body). At 5a1ca2a7 tarfile built the map: 13.7 s and 3 GiB on 3.13.15. It is now
    refused from the map's declared count, before any run is parsed."""
    runs = 1 << 24
    mapping = b"%d\n" % runs + b"0\n0\n" * runs
    body = gzip.compress(
        pax_member(
            [
                ("GNU.sparse.major", "1"),
                ("GNU.sparse.minor", "0"),
                ("GNU.sparse.name", "s.bin"),
                ("GNU.sparse.realsize", "10"),
            ],
            "GNUSparseFile.0/s.bin",
            padded(mapping) + b"x" * 10,
        )
        + END,
        1,
    )
    del mapping
    assert len(body) < 1 << 20
    tracemalloc.start()
    try:
        started = time.monotonic()
        with pytest.raises(upload.UploadTooLarge):
            check(body)
        elapsed = time.monotonic() - started
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert elapsed < 30, elapsed
    assert peak < 32 << 20, peak


# One reading -----------------

# The longest PAX path record whose extended header holds exactly 1 MiB, Go's limit.
LONGEST_PAX_PATH = (1 << 20) - 14
B = regular("b.txt", b"HELLO WORLD!")
# Members the helper must check: at 8223ebdb some of them passed it unchecked behind a header
# tarfile and Go read differently, or one tarfile dropped after reading it.
EVIL = {
    "dotdot": regular("../escape.txt", b"HELLO"),
    "absolute": regular("/abs.txt", b"HELLO"),
    "link-out": special("evil", tarfile.SYMTYPE, "/etc/passwd"),
    "device": special("dev", tarfile.CHRTYPE),
}
SPARSE_1_0 = [
    ("GNU.sparse.major", "1"),
    ("GNU.sparse.minor", "0"),
    ("GNU.sparse.name", "s.bin"),
    ("GNU.sparse.realsize", "8"),
]
SPARSE_1_0_DATA = padded(b"1\n6\n1\n") + b"d"
# PAX 0.0 records tarfile fails on after it has read the next header (an unknown major for Go)
MAJOR_9 = [
    ("GNU.sparse.size", "1"),
    ("GNU.sparse.offset", "z"),
    ("GNU.sparse.major", "9"),
]


def _pax_padding_holding(record: bytes) -> bytes:
    """A PAX header holding one mtime record, with ``record`` in its padding: Go reads the
    header's size, tarfile its whole block up to a NUL."""
    header = pax_header([("mtime", "1")])
    size = len(pax_record("mtime", "1"))
    return header[: BLOCK + size] + record.ljust(BLOCK - size, b"\0")


DIFFERENTIAL_BODIES = {
    # The minimal case: GNU.sparse records on a member that is not sparse, which tarfile
    # applies and Go does not (tarfile checked "safe.txt", podman received the member)
    **{
        f"sparse-name-on-a-plain-member-then-{label}": pax_header(
            [("GNU.sparse.name", "safe.txt")]
        )
        + member
        + END
        for label, member in EVIL.items()
    },
    "sparse-realsize-on-a-plain-member": A
    + pax_header([("GNU.sparse.realsize", "0")])
    + B
    + END,
    "sparse-size-on-a-plain-member": A
    + pax_header([("GNU.sparse.size", "2")])
    + B
    + END,
    # GNU sparse 1.0 only as its four records: Go takes GNU.sparse.size over the realsize
    # (1 GiB written, 1 byte counted at 8223ebdb), tarfile the last of the two
    "sparse-1.0-with-a-sparse-size": pax_member(
        SPARSE_1_0[:3]
        + [("GNU.sparse.size", str(1 << 30)), ("GNU.sparse.realsize", "1")],
        "GNUSparseFile.0/s.bin",
        padded(b"0\n"),
    )
    + END,
    "sparse-1.0-with-minor-1": pax_member(
        [("GNU.sparse.major", "1"), ("GNU.sparse.minor", "1")] + SPARSE_1_0[2:],
        "../escape.txt",
        SPARSE_1_0_DATA,
    )
    + END,
    "sparse-1.0-and-0.1-records": pax_member(
        SPARSE_1_0 + [("GNU.sparse.map", "0,1"), ("GNU.sparse.numblocks", "1")],
        "GNUSparseFile.0/s.bin",
        SPARSE_1_0_DATA,
    )
    + END,
    "sparse-1.0-with-a-path": pax_member(
        SPARSE_1_0 + [("path", "p.bin")], "GNUSparseFile.0/s.bin", SPARSE_1_0_DATA
    )
    + END,
    "sparse-1.0-with-a-size": pax_member(
        SPARSE_1_0 + [("size", str(len(SPARSE_1_0_DATA)))],
        "GNUSparseFile.0/s.bin",
        SPARSE_1_0_DATA,
    )
    + END,
    "sparse-1.0-without-its-name": pax_member(
        SPARSE_1_0[:2] + SPARSE_1_0[3:], "GNUSparseFile.0/s.bin", SPARSE_1_0_DATA
    )
    + END,
    "sparse-1.0-on-a-symlink": pax_header(SPARSE_1_0)
    + special("l", tarfile.SYMTYPE, "a.txt")
    + END,
    "old-gnu-sparse-with-a-pax-header": pax_header([("path", "s.bin")])
    + old_gnu_sparse("s.bin", runs_of(2), 4)
    + END,
    "old-gnu-sparse-with-1.0-records": pax_header(SPARSE_1_0)
    + old_gnu_sparse("s.bin", runs_of(2), 4)
    + END,
    "old-gnu-sparse-without-gnu-magic": rewritten(
        old_gnu_sparse("s.bin", runs_of(2), 4), 257, b"ustar\x0000"
    )
    + END,
    # no global header: tarfile applies it to every later member, Go returns it as an entry
    "global-path-then-dotdot": pax_header([("path", "safe.txt")], tarfile.XGLTYPE)
    + EVIL["dotdot"]
    + END,
    "global-mtime": pax_header([("mtime", "1")], tarfile.XGLTYPE) + A + END,
    # at most one extended header per member
    "two-pax-headers": pax_header([("path", "checked.txt")])
    + pax_header([("path", "actual.txt")])
    + regular("base.txt", b"AAAA")
    + END,
    "two-gnu-long-names": gnu_long(tarfile.GNUTYPE_LONGNAME, b"checked.txt\0")
    + gnu_long(tarfile.GNUTYPE_LONGNAME, b"actual.txt\0")
    + regular("base.txt", b"AAAA")
    + END,
    "a-gnu-long-name-then-a-pax-header": gnu_long(
        tarfile.GNUTYPE_LONGNAME, b"checked.txt\0"
    )
    + pax_header([("path", "actual.txt")])
    + regular("base.txt", b"AAAA")
    + END,
    "a-long-link-and-a-long-name": gnu_long(tarfile.GNUTYPE_LONGLINK, b"t" * 200)
    + gnu_long(tarfile.GNUTYPE_LONGNAME, b"n" * 200)
    + special("l", tarfile.SYMTYPE, "x")
    + END,
    "an-extended-header-at-the-end": A + pax_header([("path", "x")]) + END,
    # PAX records outside the allowlist, repeated, empty or in a form both do not read alike
    "pax-atime": A + pax_header([("atime", "1")]) + C + END,
    "pax-comment": A + pax_header([("comment", "x")]) + C + END,
    "pax-xattr": pax_header([("SCHILY.xattr.user.a", "b")]) + A + END,
    "pax-hdrcharset": pax_header([("hdrcharset", "BINARY"), ("path", "a.txt")])
    + A
    + END,
    "pax-repeated-path": pax_header([("path", "checked.txt"), ("path", "actual.txt")])
    + regular("base.txt", b"x")
    + END,
    "pax-empty-path-then-dotdot": pax_header([("path", "")]) + EVIL["dotdot"] + END,
    "pax-empty-size": A + pax_header([("size", "")]) + B + END,
    "pax-signed-size": A + pax_header([("size", "+12")]) + B + END,
    "pax-path-with-a-nul": pax_header([("path", "a\0b")]) + A + END,
    "pax-plain-path-with-a-slash": pax_header([("path", "a.txt/")]) + A + END,
    "pax-path-in-the-padding": _pax_padding_holding(pax_record("path", "safe.txt"))
    + EVIL["dotdot"]
    + END,
    "long-name-continued-in-the-padding": gnu_long(tarfile.GNUTYPE_LONGNAME, b"a")[
        : BLOCK + 1
    ]
    + b"b".ljust(BLOCK - 1, b"\0")
    + regular("x", b"x")
    + END,
    "empty-long-name-then-dotdot": gnu_long(tarfile.GNUTYPE_LONGNAME, b"\0")
    + EVIL["dotdot"]
    + END,
    # A negative PAX size after the first member (accepted on 3.13.15 at 8223ebdb)
    "pax-negative-size-second": A + pax_header([("size", "-1")]) + B + END,
    # members tarfile read and then dropped at 8223ebdb on 3.13.15, which Go extracts
    **{
        f"dropped-after-pax-0.0-records-{label}": A + pax_header(MAJOR_9) + member + END
        for label, member in EVIL.items()
    },
    "dropped-first-member": pax_header(MAJOR_9) + EVIL["absolute"] + END,
    "dropped-after-a-negative-realsize": A
    + pax_header([("size", "5"), ("GNU.sparse.realsize", "-5")])
    + EVIL["dotdot"]
    + END,
    # An extended header past 1 MiB, refused before tarfile parses it
    "pax-header-past-1-mib": pax_header([("path", "p" * (LONGEST_PAX_PATH + 1))])
    + regular("x", b"x")
    + END,
    "gnu-long-name-past-1-mib": gnu_long(
        tarfile.GNUTYPE_LONGNAME, b"n" * ((1 << 20) + 1)
    )
    + regular("x", b"x")
    + END,
    # header forms tarfile and Go read differently
    "gnu-header-with-a-prefix": rewritten(regular("x.txt", b"x"), 345, b"pre\0") + END,
    "v7-header-with-a-prefix": rewritten(v7("x.txt", b"0", b"x"), 345, b"pre\0") + END,
    "star-header": rewritten(
        rewritten(regular("x.txt", b"x"), 257, b"ustar\x0000"), 508, b"tar\0"
    )
    + END,
    "v7-name-with-a-slash-under-a-pax-path": pax_header([("path", "d/")])
    + v7("x", b"\0", b"abc")
    + END,
    "mode-after-a-nul": rewritten(A, 100, b"\x000000644") + END,
    "size-after-a-nul": rewritten(regular("b.txt", b"x" * 15), 124, b"\x000000000017\0")
    + END,
    "uid-go-refuses": rewritten(A, 108, b"0_00000\0") + END,
    "contiguous-file": rewritten(A, 156, b"7") + END,
    "volume-header": rewritten(A, 156, b"V") + END,
}

# The forms the helper accepts, read alike by Go (test_upload_go_differential checks it).
DIFFERENTIAL_ACCEPTED = {
    "one-pax-header": pax_member([("path", "p.txt"), ("mtime", "1.5")], "x", b"abc")
    + END,
    "pax-directory-path-with-a-slash": pax_header([("path", "d/")])
    + special("d", tarfile.DIRTYPE)
    + END,
    "one-gnu-long-name": gnu_long(tarfile.GNUTYPE_LONGNAME, b"n" * 150 + b"\0")
    + regular("x", b"abc")
    + END,
    "one-gnu-long-link": gnu_long(tarfile.GNUTYPE_LONGLINK, b"t" * 150 + b"\0")
    + special("l", tarfile.SYMTYPE, "x")
    + END,
    "pax-header-of-1-mib": pax_header([("path", "p" * LONGEST_PAX_PATH)])
    + regular("x", b"x")
    + END,
    "gnu-long-name-of-1-mib": gnu_long(tarfile.GNUTYPE_LONGNAME, b"n" * (1 << 20))
    + regular("x", b"x")
    + END,
    "sparse-1.0": A
    + pax_member(SPARSE_1_0, "GNUSparseFile.0/s.bin", SPARSE_1_0_DATA)
    + END,
    "old-gnu-sparse-with-a-long-name": gnu_long(tarfile.GNUTYPE_LONGNAME, b"s" * 150)
    + old_gnu_sparse("s.bin", runs_of(3), 6)
    + END,
    "v7-directory-and-file": v7("v7dir/", b"\0") + v7("v7dir/f", b"\0", b"abc") + END,
}


@pytest.mark.parametrize("label", sorted(DIFFERENTIAL_BODIES))
def test_archives_tarfile_and_go_would_read_differently_are_invalid_request(label):
    """Each body is read differently by tarfile and Go's archive/tar, or is outside the accepted
    forms: 400 before any record."""
    body = DIFFERENTIAL_BODIES[label]
    for archive in (body, gzip.compress(body)):
        with pytest.raises(upload.InvalidRequest):
            check(archive)


@pytest.mark.parametrize("label", sorted(DIFFERENTIAL_ACCEPTED))
def test_the_accepted_forms_are_still_accepted(label):
    assert check(DIFFERENTIAL_ACCEPTED[label])


@pytest.mark.parametrize("form", REFUSED_FORMS)
def test_pax_sparse_0_0_and_0_1_are_refused(form):
    """GNU sparse 0.0 and 0.1 are not the one PAX sparse form: refused (400) before tarfile builds
    any map, at the real cap too (413 at 8223ebdb)."""
    for runs in (runs_of(6), runs_of(CAP)):
        for archive in (sparse(form, "s.bin", runs, 2 * len(runs)) + END,):
            with pytest.raises(upload.InvalidRequest):
                check(archive)


@pytest.mark.parametrize(
    "label",
    [
        "pax-negative-size-second",
        "dropped-after-a-negative-realsize",
        *(f"dropped-after-pax-0.0-records-{label}" for label in EVIL),
    ],
)
def test_the_end_rule_is_checked_where_the_last_returned_member_ends(
    monkeypatch, label
):
    """The PAX case on its own (the one-reading check disabled): tarfile reads the next member's
    header and then fails on the PAX header before it, which it drops; tar.offset has moved past
    that member. The end rule now reads where the last member tarfile returned ends, finds the
    dropped header and refuses. At 8223ebdb it read at tar.offset and accepted on 3.13.15, while Go
    extracts the dropped member or fails after the first.
    """
    monkeypatch.setattr(upload, "_go_read", lambda plain, cap: [], raising=False)
    monkeypatch.setattr(upload, "_one_reading", lambda *args: True, raising=False)
    with pytest.raises(upload.InvalidRequest):
        check(DIFFERENTIAL_BODIES[label])
    assert [entry["path"] for entry in check(A + C + END)] == ["./a.txt", "./c.txt"]


def test_an_extended_header_past_1_mib_is_refused_before_tarfile_parses_it():
    """One PAX header of 4M minimal records (24 MiB plain, a small gzip body). At 8223ebdb
    tarfile parsed every record into memory before any check; it is now refused from the
    header's size, quickly and with bounded memory (Go refuses it the same way)."""
    records = b"6 ab=\n" * (4 << 20)
    header = tarfile.TarInfo("././@PaxHeader")
    header.type = tarfile.XHDTYPE
    header.size = len(records)
    body = gzip.compress(
        header.tobuf(tarfile.USTAR_FORMAT) + padded(records) + A + END, 1
    )
    del records
    assert len(body) < 1 << 20
    tracemalloc.start()
    try:
        started = time.monotonic()
        with pytest.raises(upload.InvalidRequest):
            check(body)
        elapsed = time.monotonic() - started
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert elapsed < 30, elapsed
    assert peak < 32 << 20, peak


# A directory named only by slashes. tarfile strips a directory's trailing slashes and reads ''
# (recorded '.'); Go's archive/tar reads an absolute name, which is what podman extracts. Both read
# the rest alike, so only Go's name shows it.


def _ustar_prefix_only(prefix: bytes) -> bytes:
    """A ustar directory whose name is empty and whose prefix is ``prefix``."""
    info = tarfile.TarInfo("d")
    info.type = tarfile.DIRTYPE
    header = bytearray(info.tobuf(tarfile.USTAR_FORMAT))
    header[0:100] = bytes(100)
    header[345 : 345 + len(prefix)] = prefix
    return checksummed(header)


ROOTED_FOR_GO = {
    "dir-slash": special("/", tarfile.DIRTYPE) + END,
    "dir-slashes": special("//", tarfile.DIRTYPE) + END,
    "dir-slash-after-a-file": regular("a.txt", b"a")
    + special("/", tarfile.DIRTYPE)
    + END,
    "dir-slash-pax": pax_header([("path", "///")])
    + special("d", tarfile.DIRTYPE)
    + END,
    "dir-slash-v7": v7("/", b"\0") + END,
    "dir-slash-ustar-prefix": _ustar_prefix_only(b"/") + END,
}
ROOTED_ACCEPTED = {
    "dir-with-a-trailing-slash": special("d/", tarfile.DIRTYPE) + END,
    "dir-dot-slash": special("./", tarfile.DIRTYPE) + END,
    "pax-dir-path-with-slashes": pax_header([("path", "d//")])
    + special("d", tarfile.DIRTYPE)
    + END,
}


@pytest.mark.parametrize("label", sorted(ROOTED_FOR_GO))
def test_a_member_go_reads_as_absolute_is_refused(label):
    body = ROOTED_FOR_GO[label]
    for archive in (body, gzip.compress(body)):
        with pytest.raises(upload.InvalidRequest, match="absolute"):
            check(archive)


@pytest.mark.parametrize("label", sorted(ROOTED_ACCEPTED))
def test_relative_directory_names_are_still_accepted(label):
    assert [entry["type"] for entry in check(ROOTED_ACCEPTED[label])] == ["dir"]


def test_the_tar_allowlist_is_not_widened():
    """The allowlist is unchanged; a GNU member needing both L and K stays refused."""
    both = (
        gnu_long(tarfile.GNUTYPE_LONGLINK, b"t" * 150 + b"\0")
        + gnu_long(tarfile.GNUTYPE_LONGNAME, b"n" * 150 + b"\0")
        + special("l", tarfile.SYMTYPE, "x")
        + END
    )
    with pytest.raises(upload.InvalidRequest):
        check(both)

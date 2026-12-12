"""``PUT /tar``'s expansion and member check, run in the sandbox's ``helpers`` cgroup.

sandboxd never expands an upload in its own process (``chutes-control.slice``). For each
``PUT /tar`` it creates an empty memfd and starts this module through ``Podman.spawn_helper``,
which joins the sandbox's ``helpers`` cgroup before exec, with the request body on stdin::

    python -I -B -c BOOT <module roots> <memfd> <expanded cap> <max members>

The helper writes the upload's plain tar into the memfd (a gzip body is decompressed as a stream
and refused past the expanded cap), accepts only the archive forms on which tarfile and podman's
reader, Go's ``archive/tar``, read the same members, and requires both to read them alike (see
``_go_read``), checks every member (absolute paths, ``..``, links leaving the root, devices and
FIFOs, a negative size, a sparse map Go's ``archive/tar`` would refuse, an end other than Go's;
at most ``max members`` members and sparse runs together, expanding to at most the expanded cap
with a sparse member counting its realsize; an archive it cannot read is ``invalid_request``),
hashes each regular file, then gives every member the owner 0:0 with no user or group name
(``_give_root_owner``, in place: the header's ids and names, and a PAX header's ``uid``, ``gid``,
``uname`` and ``gname`` records; an archive's owners are never the sandbox's to choose, and podman
cp maps 0:0 to the container's root), reads the result again and requires the same members and
manifest, and prints one JSON line: ``{"result": "ok", "members",
"member_manifest_sha256", "end", "expanded"}``, or ``{"result":
"payload_too_large" | "invalid_request", "message"}``. Its writes instantiate the memfd's pages,
so the expanded archive is charged to the sandbox's ``memory.max``, never to the control
slice; sandboxd truncates the same memfd at ``end`` (where Go's reader stops, so podman cp
never meets bytes it leaves unread), hands it to ``podman cp -`` as its stdin
and closes it once the copy has ended. A helper that ends without its line (an OOM kill inside
the sandbox's budget, for example) refuses the upload, before any record.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tarfile
from typing import BinaryIO, NamedTuple, Sequence

from chutes_sandbox_common import sandbox_session as ss

# PUT /tar bounds: a gzip body expands to at most this many tar bytes, with at most this many
# members and sparse runs together, checked before any record.
UPLOAD_EXPANDED_MAX_BYTES = 256 * 1024**2
UPLOAD_MAX_MEMBERS = 65536
CHUNK = 1 << 20
# Go's archive/tar, which podman's copier uses, ends an archive only at EOF, or at a zero block
# followed by EOF or by a second zero block.
_ZERO_BLOCK = bytes(tarfile.BLOCKSIZE)
_ARCHIVE_ENDS = (b"", _ZERO_BLOCK, 2 * _ZERO_BLOCK)
# The archive forms the helper accepts: those on which tarfile and Go's
# archive/tar read the same members. A member has at most one extended header: a GNU long name
# ('L') or long link name ('K'), or a PAX header ('x') whose records are among _PAX_RECORDS, each
# key once, with a non-empty value of the given form; the GNU.sparse records only as the four of
# GNU sparse 1.0 on a regular member, which then has no path or size record. An extended header
# holds at most 1 MiB (Go's maxSpecialFileSize) and is refused past it before tarfile parses it.
# No global PAX header ('g') and no member type outside _MEMBER_KINDS.
_EXTENDED_MAX_BYTES = 1 << 20
_EXTENDED_TYPES = (b"x", b"L", b"K")
# (devices and FIFOs, "other", are read alike and then refused as such)
_MEMBER_KINDS = {
    b"0": "file",
    b"\0": "file",
    b"S": "file",
    b"5": "dir",
    b"1": "hardlink",
    b"2": "symlink",
    b"3": "other",
    b"4": "other",
    b"6": "other",
}
_HEADER_ONLY_TYPES = (b"1", b"2", b"3", b"4", b"5", b"6")
_HIGH_BYTES = bytes(range(128, 256))
_TEXT = re.compile(rb"[^\0]+")
_DECIMAL = re.compile(rb"[0-9]{1,18}")
_PAX_RECORDS = {
    b"path": _TEXT,
    b"linkpath": _TEXT,
    b"uname": _TEXT,
    b"gname": _TEXT,
    b"size": _DECIMAL,
    b"uid": _DECIMAL,
    b"gid": _DECIMAL,
    b"mtime": re.compile(rb"-?[0-9]{1,18}(\.[0-9]{1,18})?"),
}
_SPARSE_RECORDS = {
    b"GNU.sparse.major": re.compile(rb"1"),
    b"GNU.sparse.minor": re.compile(rb"0"),
    b"GNU.sparse.name": _TEXT,
    b"GNU.sparse.realsize": _DECIMAL,
}
# The helper's entry point: its module roots go first on an isolated interpreter's path.
BOOT = (
    "import sys; sys.path[:0] = sys.argv[1].split(':'); "
    "from chutes_sandboxd.upload import main; sys.exit(main(sys.argv[2:]))"
)


class InvalidRequest(ValueError):
    """Refused before any record (400 ``invalid_request``)."""


class UploadTooLarge(ValueError):
    """Refused before any record (413 ``payload_too_large``)."""


class _Entries:
    """The members cap, counting members and sparse runs together."""

    def __init__(self, cap: int):
        self.cap = cap
        self.left = cap

    def take(self, count: int) -> None:
        if count > self.left:
            raise UploadTooLarge(
                f"the archive has more than {self.cap} members and sparse runs"
            )
        self.left -= count


def _go_number(field: bytes) -> int:
    """A tar number field as Go's ``archive/tar`` reads it (``parseNumeric``): base-256 when
    the first byte's high bit is set, within 64 bits; otherwise octal digits only, once leading
    and trailing spaces and NULs are trimmed (up to an inner NUL). tarfile reads some fields Go
    refuses (``0_1``, ``+1``, a tab) and others differently (digits after a leading NUL).
    """
    if field and field[0] & 0x80:
        inverted = 0xFF if field[0] & 0x40 else 0
        value = 0
        for index, byte in enumerate(field):
            byte ^= inverted
            if index == 0:
                byte &= 0x7F
            if value >> 56:
                raise InvalidRequest("a tar number field overflows")
            value = value << 8 | byte
        if value >> 63:
            raise InvalidRequest("a tar number field overflows")
        return ~value if inverted else value
    digits = field.strip(b" \0").split(b"\0", 1)[0]
    if digits and not re.fullmatch(rb"[0-7]+", digits):
        raise InvalidRequest("a tar number field is not octal")
    return int(digits, 8) if digits else 0


class _Read(NamedTuple):
    """A member as Go's ``archive/tar`` reads it: where its first header (its extended
    header's, if any) starts and where its data, padded to a block, ends; its name and link name
    (bytes); its kind as the manifest names it; its size (a sparse member's realsize); its mode;
    whether it is sparse."""

    start: int
    end: int
    name: bytes
    linkname: bytes
    kind: str
    size: int
    mode: int
    sparse: bool


def _go_header(block: bytes) -> int:
    """A header block as Go's ``readHeader`` takes it: a whole block with a valid checksum
    (unsigned or signed sum, the field read as octal) and number fields Go parses; returns its
    size field."""
    if len(block) != tarfile.BLOCKSIZE:
        raise InvalidRequest("the archive ends inside a header")
    blank = block[:148] + b" " * 8 + block[156:]
    negative = len(blank) - len(blank.translate(None, _HIGH_BYTES))  # as signed bytes
    sums = (sum(blank), sum(blank) - 256 * negative)
    if block[148] & 0x80 or _go_number(block[148:156]) not in sums:
        raise InvalidRequest("a header's checksum is wrong")
    fields = [(100, 108), (108, 116), (116, 124), (136, 148)]
    if block[257:263] == b"ustar\0" or block[257:265] == b"ustar  \0":
        fields += [(329, 337), (337, 345)]  # devmajor and devminor (not in a V7 header)
    for start, end in fields:
        _go_number(block[start:end])
    return _go_number(block[124:136])


def _pax_records(data: bytes) -> dict[bytes, bytes]:
    """A PAX extended header's records as Go's ``parsePAX`` reads them, accepting only the
    records in ``_PAX_RECORDS`` and ``_SPARSE_RECORDS``, each once and in its form."""
    records: dict[bytes, bytes] = {}
    at = 0
    while at < len(data):
        space = data.find(b" ", at, at + 8)
        if space < 0 or not data[at:space].isdigit():
            raise InvalidRequest("a PAX record's length is not a number")
        end = at + int(data[at:space])
        if end - at < 5 or end > len(data) or end <= space + 1 or data[end - 1] != 0x0A:
            raise InvalidRequest("a PAX record is malformed")
        key, equals, value = data[space + 1 : end - 1].partition(b"=")
        form = _PAX_RECORDS.get(key) or _SPARSE_RECORDS.get(key)
        if not equals or form is None or key in records:
            raise InvalidRequest(f"PAX record {key[:40]!r} is not accepted")
        if not form.fullmatch(value):
            raise InvalidRequest(f"PAX record {key[:40]!r} has an invalid value")
        records[key] = value
        at = end
    return records


def _go_read(plain: BinaryIO, max_members: int) -> list[_Read]:
    """The members as Go's ``archive/tar`` reads them, before tarfile parses anything, for the
    accepted forms only: anything else is refused here. The
    caller then requires tarfile to read exactly these members, so a member the helper did not
    check, or checked under another name, type, size or link, never reaches podman. Stops at the
    first zero block or at EOF; the end rule itself is checked after tarfile's loop.
    """
    length = plain.seek(0, os.SEEK_END)
    members: list[_Read] = []
    at = 0
    while True:
        plain.seek(at)
        block = plain.read(tarfile.BLOCKSIZE)
        if not block or block == _ZERO_BLOCK:
            return members
        if len(members) >= max_members:
            raise UploadTooLarge(
                f"the archive has more than {max_members} members and sparse runs"
            )
        start, extended = at, None
        size = _go_header(block)
        while block[156:157] in _EXTENDED_TYPES:
            if extended is not None:
                raise InvalidRequest("a member has more than one extended header")
            if not 0 <= size <= _EXTENDED_MAX_BYTES:
                raise InvalidRequest("an extended header holds more than 1 MiB")
            data = plain.read(size)
            padding = plain.read(-size % tarfile.BLOCKSIZE)
            if len(data) != size or padding != bytes(-size % tarfile.BLOCKSIZE):
                raise InvalidRequest(
                    "an extended header is truncated or padded with data"
                )
            extended = (block[156:157], data)
            at = plain.tell()
            block = plain.read(tarfile.BLOCKSIZE)
            if block == _ZERO_BLOCK:
                raise InvalidRequest("an extended header has no member")
            size = _go_header(block)
        typeflag = block[156:157]
        if typeflag == b"g":
            raise InvalidRequest("a global PAX header is not accepted")
        kind = _MEMBER_KINDS.get(typeflag)
        if kind is None:
            raise InvalidRequest(f"member type {typeflag!r} is not accepted")
        if block[257:263] == b"ustar\0":
            if block[508:512] == b"tar\0":
                raise InvalidRequest("a star header is not accepted")
            prefix = block[345:500].split(b"\0", 1)[0]
        elif block[345]:
            # tarfile would read a prefix there, Go would not (GNU and V7 headers)
            raise InvalidRequest("a GNU or V7 header has data in its prefix field")
        else:
            prefix = b""
        name = block[:100].split(b"\0", 1)[0]
        name = prefix + b"/" + name if prefix else name
        linkname = block[157:257].split(b"\0", 1)[0]
        mode, logical, sparse = _go_number(block[100:108]), size, False
        at += tarfile.BLOCKSIZE
        if typeflag == b"S":
            # old GNU sparse: GNU magic, no PAX header, its extension blocks before its data
            if block[257:265] != b"ustar  \0" or extended and extended[0] != b"L":
                raise InvalidRequest("an old GNU sparse member in another form")
            logical, sparse, more = _go_number(block[483:495]), True, block[482]
            while more:
                plain.seek(at)
                extension = plain.read(tarfile.BLOCKSIZE)
                if len(extension) != tarfile.BLOCKSIZE:
                    raise InvalidRequest("a sparse extension block is truncated")
                more, at = extension[504], at + tarfile.BLOCKSIZE
        if extended is not None:
            if typeflag == b"\0":
                raise InvalidRequest(
                    "an old-style regular member has an extended header"
                )
            header, data = extended
            if header != b"x":
                value = data.split(b"\0", 1)[0]
                if not value:
                    raise InvalidRequest("a GNU long name or link name is empty")
                name, linkname = (value, linkname) if header == b"L" else (name, value)
            else:
                records = _pax_records(data)
                if _SPARSE_RECORDS.keys() & records.keys():
                    if (
                        not _SPARSE_RECORDS.keys() <= records.keys()
                        or b"path" in records
                        or b"size" in records
                        or typeflag != b"0"
                    ):
                        raise InvalidRequest(
                            "GNU sparse records outside GNU sparse 1.0"
                        )
                    name = records[b"GNU.sparse.name"]
                    logical, sparse = int(records[b"GNU.sparse.realsize"]), True
                name = records.get(b"path", name)
                linkname = records.get(b"linkpath", linkname)
                if b"size" in records:
                    size = logical = int(records[b"size"])
        if typeflag == b"\0" and name.endswith(b"/"):
            kind = "dir"  # Go and tarfile read a V7 regular member named "x/" as a directory
        stored = 0 if typeflag in _HEADER_ONLY_TYPES or kind == "dir" else size
        if stored < 0:
            raise InvalidRequest("a member's size is negative")
        end = at + stored + -stored % tarfile.BLOCKSIZE
        if end > length:
            raise InvalidRequest("a member's data runs past the end of the archive")
        members.append(_Read(start, end, name, linkname, kind, logical, mode, sparse))
        at = end


class _Member(tarfile.TarInfo):
    """tarfile's member, with every sparse run counted toward the members cap before tarfile
    builds the map (a map of millions of runs from a small body would take gigabytes), and an
    old GNU sparse map read as Go's ``archive/tar`` reads it. ``entries`` is set on the subclass made for each archive."""

    entries: _Entries

    def _proc_sparse(self, archive):
        # tarfile keeps all four header entries, drops extension entries holding a zero and
        # indexes past a short extension block (IndexError). Go, as GNU
        # and BSD tar, ends a block's entries at the first whose offset starts with NUL, reads
        # the numbers with its own rules and refuses a short extension block and a negative
        # stored size.
        del self._sparse_structs
        if self.size < 0:
            raise tarfile.ReadError("a sparse member's stored size is negative")
        fileobj = archive.fileobj
        data = fileobj.tell()
        fileobj.seek(self.offset + 386)
        header = fileobj.read(109)  # 4 entries, the isextended byte, then the realsize
        fileobj.seek(data)
        realsize = _go_number(header[97:109])
        fields = header[:97]
        sparse = []
        while True:
            for at in range(0, len(fields) - 1, 24):
                if fields[at] == 0:
                    break
                self.entries.take(1)
                offset, numbytes = fields[at : at + 12], fields[at + 12 : at + 24]
                sparse.append((_go_number(offset), _go_number(numbytes)))
            if not fields[-1]:
                break
            block = fileobj.read(tarfile.BLOCKSIZE)
            if len(block) != tarfile.BLOCKSIZE:
                raise tarfile.ReadError("a sparse extension block is truncated")
            fields = block[:505]  # 21 entries, then the isextended byte
        self.sparse = sparse
        self.offset_data = fileobj.tell()
        archive.offset = self.offset_data + self._block(self.size)
        self.size = realsize
        return self

    def _proc_gnusparse_10(self, member, pax_headers, archive):
        # GNU sparse 1.0, the one PAX sparse form accepted (0.0 and 0.1 are refused before
        # tarfile parses anything): the run count is the first line of the member's data
        start = archive.fileobj.tell()
        runs = int(archive.fileobj.read(tarfile.BLOCKSIZE).split(b"\n", 1)[0])
        archive.fileobj.seek(start)
        if runs < 0:
            raise InvalidRequest("a sparse map declares a negative number of runs")
        self.entries.take(runs)
        super()._proc_gnusparse_10(member, pax_headers, archive)


def _sparse_map_valid(sparse: list[tuple[int, int]], size: int) -> bool:
    """Go's ``validateSparseEntries``: no negative value, and the runs in order, not
    overlapping and within the member's realsize."""
    if size < 0:
        return False
    end = 0
    for offset, numbytes in sparse:
        if offset < 0 or numbytes < 0 or offset < end or offset + numbytes > size:
            return False
        end = offset + numbytes
    return True


def _kind(info: tarfile.TarInfo) -> str:
    if info.isreg():
        return "file"
    if info.isdir():
        return "dir"
    return "symlink" if info.issym() else "hardlink" if info.islnk() else "other"


def manifest_entry(info: tarfile.TarInfo, name: str, digest: str | None) -> dict:
    entry = {
        "path": name,
        "type": _kind(info),
        "mode": info.mode & 0o7777,
        "size": info.size,
    }
    if digest is not None:
        entry["sha256"] = digest
    if info.issym() or info.islnk():
        entry["linkname"] = info.linkname
    return entry


def manifest_sha256(entries: list[dict]) -> str:
    return ss.canonical_sha256(sorted(entries, key=lambda entry: entry["path"]))


# The owner records a PAX header may hold (dropped when every member is given 0:0).
_OWNER_RECORDS = (b"uid", b"gid", b"uname", b"gname")


def _root_header(block: bytes, size: int | None = None) -> bytes:
    """A header block with uid and gid 0 and no user or group name (``size``: a new size field),
    its checksum recomputed as tarfile and GNU tar write it."""
    header = bytearray(block)
    header[108:124] = b"0000000\0" * 2
    header[265:329] = bytes(64)
    if size is not None:
        header[124:136] = b"%011o\0" % size
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header)


def _pax_without_owners(data: bytes) -> bytes:
    """A checked PAX header's records (``_pax_records`` accepted them) without the owner
    records; each kept record keeps its own length."""
    kept, at = [], 0
    while at < len(data):
        space = data.find(b" ", at)
        end = at + int(data[at:space])
        if data[space + 1 : end - 1].partition(b"=")[0] not in _OWNER_RECORDS:
            kept.append(data[at:end])
        at = end
    return b"".join(kept)


def _move(plain: BinaryIO, source: int, stop: int, target: int) -> int:
    """The bytes ``source``..``stop`` copied to ``target`` (never after ``source``), front to
    back, so no byte is overwritten before it is read; returns where they end."""
    if source == target:
        return stop
    while source < stop:
        plain.seek(source)
        chunk = plain.read(min(CHUNK, stop - source))
        if not chunk:
            raise InvalidRequest("the archive ended while its members were rewritten")
        plain.seek(target)
        plain.write(chunk)
        source += len(chunk)
        target += len(chunk)
    return target


def _give_root_owner(plain: BinaryIO, spans: list[tuple[int, int]], end: int) -> int:
    """Every member of the checked plain tar in ``plain`` (``spans``: where each starts, at its
    first header, and where its padded data ends; ``end``: the archive's end) given uid and gid 0
    and no user or group name, in place: each header block (an extended header's too) rewritten, a
    PAX header's owner records dropped (and the PAX header itself when it holds nothing else),
    everything else (names, links, modes, times, sparse maps, data) kept byte for byte. Nothing
    grows, so each member only moves toward the start. Returns the archive's new end (its end
    blocks kept); an archive that shrank is cut there."""
    last = spans[-1][1] if spans else 0
    plain.seek(last)
    trailer = plain.read(end - last)
    write = 0
    for start, stop in spans:
        plain.seek(start)
        block = plain.read(tarfile.BLOCKSIZE)
        at = start + tarfile.BLOCKSIZE
        pieces = []
        if block[156:157] in _EXTENDED_TYPES:
            size = _go_number(block[124:136])
            data = plain.read(size)
            at += size + -size % tarfile.BLOCKSIZE
            if block[156:157] == b"x":
                data = _pax_without_owners(data)
            if data:
                padding = bytes(-len(data) % tarfile.BLOCKSIZE)
                pieces += [_root_header(block, len(data)), data + padding]
            plain.seek(at)
            block = plain.read(tarfile.BLOCKSIZE)
            at += tarfile.BLOCKSIZE
        pieces.append(_root_header(block))
        head = b"".join(pieces)
        plain.seek(write)
        plain.write(head)
        write = _move(plain, at, stop, write + len(head))
    plain.seek(write)
    plain.write(trailer)
    if write + len(trailer) < end:
        plain.truncate(write + len(trailer))
    return write + len(trailer)


def _expand(archive: bytes, target: BinaryIO, cap: int) -> None:
    """Write the plain tar of an upload into ``target``: a gzip body is decompressed as a
    stream and refused once it passes ``cap`` bytes; any failure to read it is
    ``invalid_request``. A failed write to ``target`` is not
    the caller's and stays a helper without its answer."""
    if archive[:2] != b"\x1f\x8b":
        target.write(archive)
        return
    written = 0
    with gzip.GzipFile(fileobj=io.BytesIO(archive), mode="rb") as stream:
        while True:
            try:
                chunk = stream.read(CHUNK)
            except Exception as exc:  # noqa: BLE001 - a corrupt gzip body
                raise InvalidRequest("the gzip body is corrupt") from exc
            if not chunk:
                return
            written += len(chunk)
            if written > cap:
                raise UploadTooLarge(f"the gzip body expands past {cap} bytes")
            target.write(chunk)


def _read_alike(member: tarfile.TarInfo, end: int, read: _Read, tar) -> bool:
    """Whether tarfile read ``member`` as Go reads it: the same headers and
    data, name and link name (a directory's trailing slashes aside, which tarfile strips),
    kind, size, mode and sparseness."""
    name = member.name.encode(tar.encoding, tar.errors)
    expected = read.name
    if read.kind == "dir":
        name, expected = name.rstrip(b"/"), expected.rstrip(b"/")
    return (
        member.offset == read.start
        and end == read.end
        and name == expected
        and member.linkname.encode(tar.encoding, tar.errors) == read.linkname
        and _kind(member) == read.kind
        and member.size == read.size
        and member.mode == read.mode
        and (member.sparse is not None) == read.sparse
    )


def _one_reading(members: list, ends: list[int], reads: list[_Read], tar) -> bool:
    """Whether tarfile read exactly the members Go reads, so the checks and the manifest cover
    what podman extracts."""
    return len(members) == len(reads) and all(
        _read_alike(*pair, tar) for pair in zip(members, ends, reads)
    )


def _members(
    plain: BinaryIO, max_members: int, expanded_cap: int
) -> tuple[list[dict], int, list[tuple[int, int]]]:
    entries = _Entries(max_members)
    member_class = type("_ArchiveMember", (_Member,), {"entries": entries})
    try:
        reads = _go_read(plain, max_members)
        plain.seek(0)
        tar = tarfile.open(fileobj=plain, mode="r:", tarinfo=member_class)
        members, ends = [], []
        while True:
            member = tar.next()
            if member is None:
                break
            members.append(member)
            # where this member's data ends, padded: the end rule is checked after the last
            # member tarfile returned, not at tar.offset, which tarfile moves past a header it
            # read and then dropped)
            ends.append(tar.offset)
            entries.take(1)
            # Before the next header and before any member is read: tarfile checks neither a
            # size nor a GNU sparse map, and a negative one moves its reads to positions before
            # the member; podman's Go reader refuses a map out of order, overlapping
            # or past the realsize.
            if member.size < 0 or (
                member.sparse is not None
                and not _sparse_map_valid(member.sparse, member.size)
            ):
                raise InvalidRequest(
                    f"member {member.name!r} has a negative size or an invalid sparse map"
                )
        # tarfile also ends the archive at an invalid header after the first member, or at a
        # lone zero block before more members, where podman's copier would fail after
        # extracting the members before it.
        plain.seek(ends[-1] if ends else 0)
        trailer = plain.read(2 * tarfile.BLOCKSIZE)
        if trailer not in _ARCHIVE_ENDS:
            raise InvalidRequest("the archive does not end where its members end")
        # where Go's reader stops: podman reads the archive up to here only
        end = (ends[-1] if ends else 0) + len(trailer)
        if not _one_reading(members, ends, reads, tar):
            raise InvalidRequest(
                "tarfile and Go's archive/tar read the archive differently"
            )
        # The name podman extracts is Go's. A directory named only by slashes ('/',
        # '//', a PAX path '///', a ustar prefix '/') reads alike above once its trailing
        # slashes are stripped, and tarfile names it '' (recorded '.'), while Go names it
        # absolutely: refuse a Go name that is absolute or a non-empty one that strips to ''.
        for read in reads:
            if read.name.startswith(b"/") or (read.name and not read.name.strip(b"/")):
                raise InvalidRequest(f"member {read.name!r} is absolute as Go reads it")
        # What the members expand to, before any is read: a sparse member's size is its
        # realsize. Summed once every header has been read, so a member whose size
        # the archive does not hold is refused as unreadable first.
        expanded = sum(member.size for member in members if member.isreg())
        if expanded > expanded_cap:
            raise UploadTooLarge(
                f"the archive's members expand past {expanded_cap} bytes"
            )
        manifest = []
        for member in members:
            name = member.name
            if name.startswith("/") or "\0" in name:
                raise InvalidRequest(f"absolute member {name!r}")
            parts = [part for part in name.split("/") if part not in ("", ".")]
            if ".." in parts:
                raise InvalidRequest(f"member {name!r} leaves the root")
            if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
                raise InvalidRequest(f"member {name!r} is a device or FIFO")
            if member.issym() or member.islnk():
                target = member.linkname
                if target.startswith("/"):
                    raise InvalidRequest(f"link {name!r} points outside the root")
                base = posixpath.dirname("/".join(parts)) if member.issym() else ""
                resolved = posixpath.normpath(posixpath.join(base, target))
                if resolved == ".." or resolved.startswith("../"):
                    raise InvalidRequest(f"link {name!r} leaves the root")
            digest = None
            if member.isreg():
                handle = tar.extractfile(member)
                hashed = hashlib.sha256()
                while handle is not None and (chunk := handle.read(CHUNK)):
                    hashed.update(chunk)
                digest = hashed.hexdigest()
            manifest.append(
                manifest_entry(member, "./" + "/".join(parts) if parts else ".", digest)
            )
    except (InvalidRequest, UploadTooLarge):
        raise
    except Exception as exc:  # noqa: BLE001 - reading the caller's archive
        # Any failure to read or parse the caller's archive is invalid_request, never a helper
        # without its answer (tarfile's parsing, or a read of the memfd at a position the headers
        # made invalid, can raise ValueError, OSError, OverflowError, MemoryError, RecursionError
        # or IndexError).
        # The sandbox's memory.max never raises MemoryError: past it the kernel OOM-kills the
        # helper, which stays a refusal without an answer, as does any failure outside this
        # read and check (the memfd's writes, the answer).
        raise InvalidRequest("the body is not a valid tar archive") from exc
    # where each member starts (its first header, as Go's reading starts it) and its data ends
    spans = [(member.offset, stop) for member, stop in zip(members, ends)]
    return manifest, end, spans


def expand_and_check(
    archive: bytes,
    target: BinaryIO,
    *,
    expanded_cap: int = UPLOAD_EXPANDED_MAX_BYTES,
    max_members: int = UPLOAD_MAX_MEMBERS,
) -> tuple[list[dict], int]:
    """Write the upload's plain tar into ``target`` (seekable), check it and return the member
    manifest and the archive's end: the offset after its last member and its end blocks, where
    Go's ``archive/tar`` stops reading (tarfile's record padding lies past it). Refuses an
    archive outside the accepted forms or that tarfile reads otherwise than Go's
    ``archive/tar`` (``_go_read``), absolute paths, ``..``, links leaving the root, devices
    and FIFOs, a negative size, a sparse map or an archive end Go's ``archive/tar`` refuses and
    any archive it cannot read (``InvalidRequest``), and an expansion past ``expanded_cap``
    (the plain tar, or its members with a sparse member counting its realsize) or more than
    ``max_members`` members and sparse runs together (``UploadTooLarge``). Every member is
    then given the owner 0:0 with no names (``_give_root_owner``) and read again: the end
    returned is the rewritten archive's."""
    _expand(archive, target, expanded_cap)
    target.flush()
    target.seek(0)
    manifest, end, spans = _members(target, max_members, expanded_cap)
    end = _give_root_owner(target, spans, end)
    target.flush()
    target.seek(0)
    # read again: the members podman extracts are the ones checked, now owned by 0:0
    again, again_end, _spans = _members(target, max_members, expanded_cap)
    if again != manifest or again_end != end:
        raise InvalidRequest("the archive reads otherwise once its owners are 0:0")
    return manifest, end


def helper_command(
    roots: Sequence[str], memfd: int, expanded_cap: int, max_members: int
) -> list[str]:
    """The helper's argv (an isolated interpreter: no environment, user site or cwd)."""
    return [
        sys.executable,
        "-I",
        "-B",
        "-c",
        BOOT,
        ":".join(roots),
        str(memfd),
        str(expanded_cap),
        str(max_members),
    ]


def main(argv: Sequence[str]) -> int:
    memfd, expanded_cap, max_members = (int(value) for value in argv)
    archive = sys.stdin.buffer.read()
    with os.fdopen(memfd, "r+b") as target:
        try:
            entries, end = expand_and_check(
                archive, target, expanded_cap=expanded_cap, max_members=max_members
            )
        except UploadTooLarge as exc:
            result = {"result": "payload_too_large", "message": str(exc)[:300]}
        except InvalidRequest as exc:
            result = {"result": "invalid_request", "message": str(exc)[:300]}
        else:
            result = {
                "result": "ok",
                "members": len(entries),
                "member_manifest_sha256": manifest_sha256(entries),
                "end": end,
                # what the members expand to (a sparse member's realsize): sandboxd's pre-put
                # check of a shared slot's room
                "expanded": sum(entry["size"] for entry in entries),
            }
    sys.stdout.write(json.dumps(result, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0

"""The upload helper's reading of a ``PUT /tar`` archive against Go's ``archive/tar``, the reader
podman's copier uses. Go reads what podman's copier reads: the helper's memfd, the archive with every
member given the owner 0:0 (up to the end the helper returns). For every archive the helper accepts
in this corpus and in a seeded fuzz, Go reads the same members there: names, types, sizes, modes,
link targets and content digests are equal; Go's walk of the memfd is its walk of the client's
archive in all but the owners, and Go reads every member's owner as 0:0 with no names and no owner
PAX record.
Where Go refuses an archive the helper accepted (the documented residual), the members Go
returns before it fails must be the helper's first members, read alike. A divergence where both
succeed with different views fails.

The Go reader is ``gotar/main.go``, built with the Go toolchain on ``PATH`` or the one
``SANDBOXD_TEST_GO`` names; without one the differential is skipped, with that reason. Like
``test_upload_archives``, this module imports no HTTP or TLS code, so it also runs on the guest's
CPython 3.13.15."""

from __future__ import annotations

import gzip
import io
import json
import os
import random
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest
from chutes_sandboxd import operations as ops
from chutes_sandboxd import upload

from . import test_upload_archives as archives

BLOCK = tarfile.BLOCKSIZE
END = archives.END
GO_SOURCE = Path(__file__).with_name("gotar")
KINDS = {"0": "file", "S": "file", "5": "dir", "1": "hardlink", "2": "symlink"}
# What gotar reports of a member's owner (the helper gives every member 0:0 with no names).
OWNER_FIELDS = ("uid", "gid", "uname", "gname", "pax_owner_keys")


@pytest.fixture(scope="module")
def gotar(tmp_path_factory) -> Path:
    """gotar/main.go built into a temporary directory, with the Go caches, configuration and
    telemetry kept there too."""
    go = os.environ.get("SANDBOXD_TEST_GO") or shutil.which("go")
    if go is None:
        pytest.skip(
            "skipped: no Go toolchain (no go on PATH, SANDBOXD_TEST_GO unset), so the "
            "differential against Go's archive/tar did not run"
        )
    root = tmp_path_factory.mktemp("gotar")
    for name in ("cache", "path", "config", "tmp"):
        (root / name).mkdir()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(root),
        "XDG_CONFIG_HOME": str(root / "config"),
        "GOCACHE": str(root / "cache"),
        "GOPATH": str(root / "path"),
        "GOMODCACHE": str(root / "path" / "mod"),
        "GOTMPDIR": str(root / "tmp"),
        "GOTOOLCHAIN": "local",
        "GOFLAGS": "",
        "CGO_ENABLED": "0",
    }
    binary = root / "gotar"
    subprocess.run(
        [go, "build", "-o", str(binary), "."],
        cwd=GO_SOURCE,
        env=env,
        check=True,
        capture_output=True,
        timeout=600,
    )
    return binary


def go_walks(binary: Path, plains: list[bytes], directory: Path) -> list[dict]:
    """Go's walk of each plain archive (gotar's JSON lines, in order)."""
    paths = []
    for index, plain in enumerate(plains):
        path = directory / f"a{index}.tar"
        path.write_bytes(plain)
        paths.append(str(path))
    walks = []
    for start in range(0, len(paths), 400):
        result = subprocess.run(
            [str(binary), *paths[start : start + 400]],
            check=True,
            capture_output=True,
            timeout=600,
        )
        walks += [json.loads(line) for line in result.stdout.splitlines()]
    for path in paths:
        os.unlink(path)
    assert [walk["path"] for walk in walks] == paths
    return walks


def helper_reads(plain: bytes) -> tuple[list[dict], list, bytes] | None:
    """The helper's manifest, the memfd it leaves for podman's copier (up to the end it returns)
    and its own reading of Go's view of that memfd (``_go_read``), or None if the helper refuses
    the archive."""
    try:
        with os.fdopen(ops.memfd_create("chutes-test-upload"), "r+b") as target:
            manifest, end = upload.expand_and_check(plain, target)
            target.seek(0)
            memfd = target.read(end)
    except (upload.InvalidRequest, upload.UploadTooLarge):
        return None
    return manifest, upload._go_read(io.BytesIO(memfd), archives.CAP), memfd


def _without_owners(walk: dict) -> dict:
    members = [
        {key: value for key, value in member.items() if key not in OWNER_FIELDS}
        for member in walk["members"]
    ]
    return {"members": members, "end": walk["end"]}


def _owned_by_root(walk: dict) -> bool:
    return all(
        (member["uid"], member["gid"], member["uname"], member["gname"])
        == (0, 0, "", "")
        and member["pax_owner_keys"] == []
        for member in walk["members"]
    )


def _manifest_path(name: bytes) -> str:
    parts = [part for part in name.split(b"/") if part not in (b"", b".")]
    return (
        ("./" + b"/".join(parts).decode("utf-8", "surrogateescape")) if parts else "."
    )


def compare(manifest: list[dict], reads: list, walk: dict) -> str:
    """Go's walk against the helper's manifest and reading: "equal" when Go reads the archive to its
    end with every member alike; "go-refuses" when Go fails after returning only the helper's first
    members, read alike; anything else fails the assertion."""
    members = walk["members"]
    assert len(members) <= len(manifest), (walk, manifest)
    if walk["end"] == "END":
        assert len(members) == len(manifest), (walk, manifest)
    for index, (entry, read, member) in enumerate(zip(manifest, reads, members)):
        name = bytes.fromhex(member["name_hex"])
        kind = KINDS.get(chr(member["typeflag"]), "other")
        assert kind == entry["type"] == read.kind, (member, entry)
        expected = read.name
        if kind == "dir":
            name, expected = name.rstrip(b"/"), expected.rstrip(b"/")
        assert name == expected, (member, read)
        assert _manifest_path(name) == entry["path"], (member, entry)
        assert member["size"] == entry["size"], (member, entry)
        assert member["mode"] & 0o7777 == entry["mode"], (member, entry)
        if kind in ("symlink", "hardlink"):
            linkname = bytes.fromhex(member["linkname_hex"])
            assert linkname.decode("utf-8", "surrogateescape") == entry["linkname"]
        last = index == len(members) - 1
        if kind == "file" and not (last and walk["end"].startswith("DATA")):
            assert member["sha256"] == entry["sha256"], (member, entry)
    return "equal" if walk["end"] == "END" else "go-refuses"


def differential(binary: Path, plains: dict[str, bytes], directory: Path) -> dict:
    """Run the helper on every archive and Go on every one it accepts, on the client's archive and
    on the helper's memfd: Go's walk of the memfd must be its walk of the archive in all but the
    owners, every owner 0:0 with no names, and the helper's manifest and reading of the memfd as Go
    reads it. Return each label's verdict: "refused" by the helper, "equal", or "go-refuses".
    """
    verdicts, accepted = {}, {}
    for label, plain in plains.items():
        reading = helper_reads(plain)
        if reading is None:
            verdicts[label] = "refused"
        else:
            accepted[label] = reading
    labels = sorted(accepted)
    originals = go_walks(binary, [plains[label] for label in labels], directory)
    walks = go_walks(binary, [accepted[label][2] for label in labels], directory)
    for label, original, walk in zip(labels, originals, walks):
        manifest, reads, _memfd = accepted[label]
        try:
            assert _without_owners(walk) == _without_owners(original), (original, walk)
            assert _owned_by_root(walk), walk
            verdicts[label] = compare(manifest, reads, walk)
        except AssertionError as error:
            raise AssertionError(
                f"{label}: Go reads the archive differently"
            ) from error
    return verdicts


# The corpus: what real producers write, in the forms the helper accepts -------------------------


def _python_archive(form: int) -> bytes:
    """Python's tarfile writer: directories, files (empty, small, several blocks), symbolic and
    hard links, long and non-ASCII names and a long link target, float mtimes and owner
    names."""
    buffer = io.BytesIO()
    long = "/".join(["l" * 50] * 3)  # past 100 bytes: ustar splits it into its prefix
    entries = [
        ("d", tarfile.DIRTYPE, b"", ""),
        ("d/empty", tarfile.REGTYPE, b"", ""),
        ("d/a.txt", tarfile.REGTYPE, b"hello\n", ""),
        ("d/blocks.bin", tarfile.REGTYPE, bytes(range(256)) * 9, ""),
        ("d/link", tarfile.SYMTYPE, b"", "a.txt"),
        ("d/hard", tarfile.LNKTYPE, b"", "d/a.txt"),
        (f"d/{long}", tarfile.DIRTYPE, b"", ""),
        (f"d/{long}/f", tarfile.REGTYPE, b"long", ""),
        ("d/ü.txt", tarfile.REGTYPE, b"u", ""),
    ]
    if form != tarfile.USTAR_FORMAT:  # names and link targets past what ustar holds
        entries += [
            ("d/" + "n" * 120, tarfile.REGTYPE, b"n", ""),
            ("d/to-long", tarfile.SYMTYPE, b"", "t" * 120),
        ]
    with tarfile.open(fileobj=buffer, mode="w", format=form) as tar:
        for name, kind, data, link in entries:
            info = tarfile.TarInfo(name)
            info.type, info.linkname, info.size = kind, link, len(data)
            info.mode, info.mtime = 0o640, 1_700_000_000.25
            info.uname, info.gname = "user", "group"
            tar.addfile(info, io.BytesIO(data) if data else None)
    return buffer.getvalue()


def _corpus() -> dict[str, bytes]:
    runs = archives.runs_of(30) + [(100, 5)]
    corpus = {
        f"python-{label}": _python_archive(form)
        for label, form in (
            ("gnu", tarfile.GNU_FORMAT),
            ("pax", tarfile.PAX_FORMAT),
            ("ustar", tarfile.USTAR_FORMAT),
        )
    }
    corpus.update({f"clean-end-{k}": v for k, v in archives.CLEAN_ENDS.items()})
    corpus.update(
        {
            "old-gnu-sparse": archives.A
            + archives.sparse("old-gnu", "s.bin", runs, 120),
            "old-gnu-sparse-long-name": archives.gnu_long(
                tarfile.GNUTYPE_LONGNAME, b"s" * 150 + b"\0"
            )
            + archives.sparse("old-gnu", "s.bin", runs, 120),
            "pax-1.0-sparse": archives.A + archives.sparse("1.0", "s.bin", runs, 120),
            "pax-1.0-sparse-with-owner": archives.pax_member(
                [
                    ("GNU.sparse.major", "1"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.name", "s.bin"),
                    ("GNU.sparse.realsize", "20"),
                    ("mtime", "1.5"),
                    ("uname", "u"),
                ],
                "GNUSparseFile.0/s.bin",
                archives.padded(b"1\n10\n4\n") + b"dddd",
            ),
            "pax-every-accepted-record": archives.pax_member(
                [
                    ("path", "p/q.txt"),
                    ("size", "3"),
                    ("mtime", "-1.000000001"),
                    ("uid", "7"),
                    ("gid", "8"),
                    ("uname", "u"),
                    ("gname", "g"),
                ],
                "ignored",
                b"abc",
            ),
            "pax-linkpath": archives.pax_header([("linkpath", "t" * 200)])
            + archives.special("s", tarfile.SYMTYPE, "x"),
            "gnu-long-link": archives.gnu_long(tarfile.GNUTYPE_LONGLINK, b"t" * 200)
            + archives.special("h", tarfile.LNKTYPE, "x"),
            "pax-path-of-1-mib": archives.pax_header(
                [("path", "p" * archives.LONGEST_PAX_PATH)]
            )
            + archives.regular("x", b"x"),
            "gnu-long-name-of-1-mib": archives.gnu_long(
                tarfile.GNUTYPE_LONGNAME, b"n" * (1 << 20)
            )
            + archives.regular("x", b"x"),
            "v7-directory": archives.v7("v7dir/", b"\0"),
            "devices": archives.special("dev", tarfile.CHRTYPE),
        }
    )
    return {label: body + END for label, body in corpus.items()}


def test_go_reads_the_corpus_as_the_helper_does(gotar, tmp_path):
    verdicts = differential(gotar, _corpus(), tmp_path)
    assert verdicts.pop("devices") == "refused"  # the helper's own refusal
    assert set(verdicts.values()) == {"equal"}, verdicts


def test_go_reads_every_accepted_differential_body_as_the_helper_does(gotar, tmp_path):
    """The extension-header refusals are refused, and the accepted controls are read alike."""
    verdicts = differential(gotar, dict(archives.DIFFERENTIAL_BODIES), tmp_path)
    assert set(verdicts.values()) == {"refused"}, verdicts
    verdicts = differential(gotar, dict(archives.DIFFERENTIAL_ACCEPTED), tmp_path)
    assert set(verdicts.values()) == {"equal"}, verdicts


# The fuzz: archives near the accepted forms, with the variations probes found ----------------

SAFE_NAMES = [
    "a.txt",
    "b",
    "d/",
    "d/e.txt",
    "x/y/z.bin",
    "f",
    "ü.txt",
    "d/" + "n" * 120,
]
NAMES = SAFE_NAMES + ["../out", "/abs", "d/../e", "./f", "g//h", "", "a.txt/"]
LINKS = ["a.txt", "d/e.txt", "../x", "/etc/passwd", "", "d/", "t" * 120]
KEYS = ["path", "linkpath", "size", "mtime", "uid", "gid", "uname", "gname"]
OTHER_KEYS = ["atime", "comment", "hdrcharset", "SCHILY.xattr.user.a"]
OTHER_KEYS += ["GNU.sparse." + key for key in ("name", "realsize", "size", "map")]
OTHER_KEYS += [
    "GNU.sparse." + key for key in ("numblocks", "offset", "numbytes", "major")
]
GOOD = {
    "path": SAFE_NAMES,
    "linkpath": LINKS[:2],
    "size": ["0", "3", "5", "12", "600"],
    "mtime": ["0", "1.5", "-1", "1700000000.123456789"],
    "uid": ["0", "1000"],
    "gid": ["0", "1000"],
    "uname": ["u", "ü"],
    "gname": ["g"],
}
BAD = [
    "-1",
    "z",
    "",
    "../out",
    "/abs",
    " 5",
    "+5",
    "1_0",
    "0,3",
    "1.0",
    "a\0b",
    "07",
    "1e3",
]
TYPES = [b"0"] * 6 + [
    b"5",
    b"5",
    b"2",
    b"2",
    b"1",
    b"\0",
    b"3",
    b"6",
    b"7",
    b"S",
    b"S",
    b"g",
]


def _header(rng: random.Random, name: str, typeflag: bytes, data: bytes) -> bytes:
    """One member header block, now and then with a field in a form the readers differ on."""
    info = tarfile.TarInfo(name)
    info.type, info.size = typeflag, len(data)
    info.linkname = rng.choice(LINKS) if typeflag in (b"1", b"2") else ""
    info.mode = rng.choice([0o644, 0o755, 0o4755])
    form = rng.choice([tarfile.GNU_FORMAT, tarfile.USTAR_FORMAT])
    try:
        block = bytearray(info.tobuf(form, "utf-8", "surrogateescape")[-BLOCK:])
    except ValueError:  # past what ustar holds
        block = bytearray(info.tobuf(tarfile.GNU_FORMAT)[-BLOCK:])
    variations = [
        (
            124,
            [
                b"\x0000000000017",
                b"+0000000003\0",
                b"0_3\0",
                b" 3 ",
                b"\x80" + bytes(11),
            ],
        ),
        (100, [b"\x000000644", b"0644\0\0\0\0", b"+644\0\0\0\0"]),
        (345, [b"pre\0\0", b"\x00pre\0", b"../x\0"]),
        (257, [bytes(8), b"ustar\x0000", b"ustar  \0"]),
        (508, [b"tar\0"]),
        (rng.randrange(BLOCK), [bytes([rng.randrange(256)])]),
    ]
    if rng.random() < 0.12:
        at, fields = rng.choice(variations)
        field = rng.choice(fields)
        block[at : at + len(field)] = field[: BLOCK - at]
    return archives.checksummed(block) if rng.random() < 0.99 else bytes(block)


def _member(rng: random.Random) -> bytes:
    typeflag = rng.choice(TYPES)
    name = rng.choice(SAFE_NAMES if rng.random() < 0.85 else NAMES)
    if typeflag == b"S":
        runs = [(0, rng.randint(0, 4)), (rng.randint(4, 8), rng.randint(0, 4))]
        return archives.old_gnu_sparse(name or "s", runs, rng.choice([12, 12, 20, 5]))
    data = bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 1, 5, 600])))
    if typeflag == b"g":
        data = _records(rng)
    elif typeflag != b"0" and typeflag != b"\0" and rng.random() < 0.9:
        data = b""
    return _header(rng, name, typeflag, data) + archives.padded(data)


def _record(rng: random.Random) -> tuple[str, str]:
    if rng.random() < 0.85:
        key = rng.choice(KEYS)
        return key, rng.choice(GOOD[key] if rng.random() < 0.85 else BAD)
    return rng.choice(OTHER_KEYS), rng.choice(BAD + ["1", "0", "s.bin"])


def _records(rng: random.Random) -> bytes:
    records = b"".join(
        archives.pax_record(*_record(rng)) for _ in range(rng.randint(1, 3))
    )
    if rng.random() < 0.03:
        records = records[: rng.randrange(len(records))]
    return records


def _extended(rng: random.Random) -> bytes:
    roll = rng.random()
    if roll < 0.55:
        header = archives.pax_header(
            [_record(rng) for _ in range(rng.randint(1, 3))],
            tarfile.XGLTYPE if rng.random() < 0.05 else tarfile.XHDTYPE,
        )
        if rng.random() < 0.03:  # a record in the padding, which Go never reads
            size = int(header[124:135], 8)  # the PAX header's size field
            record = archives.pax_record("path", rng.choice(NAMES))
            header = header[: BLOCK + size] + record[: BLOCK - size].ljust(
                len(header) - BLOCK - size, b"\0"
            )
        return header
    if roll < 0.7:
        records = list(archives.SPARSE_1_0)
        if rng.random() < 0.3:
            records[rng.randrange(4)] = _record(rng)
        if rng.random() < 0.2:
            records.append(_record(rng))
        return archives.pax_header(records)
    value = rng.choice(NAMES + LINKS).encode()
    if rng.random() < 0.3:
        value += rng.choice([b"\0", b"\0junk", b"/"])
    extended = archives.gnu_long(
        rng.choice([tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK]), value
    )
    if rng.random() < 0.05:  # data in the padding, which Go never reads
        extended = (
            extended[: BLOCK + len(value)]
            + b"evil".ljust(len(extended) - BLOCK - len(value), b"\0")[
                : len(extended) - BLOCK - len(value)
            ]
        )
    return extended


def _sparse_1_0_data(rng: random.Random) -> bytes:
    runs = rng.choice(
        [b"1\n6\n1\n", b"1\n6\n1\n", b"2\n0\n2\n4\n2\n", b"0\n", b"1\n7\n2\n"]
    )
    return archives.padded(runs) + b"d" * rng.choice([1, 1, 4, 2, 0])


def fuzz_archive(rng: random.Random) -> bytes:
    """One archive near the accepted forms."""
    parts = []
    for _ in range(rng.randint(1, 4)):
        roll = rng.random()
        if roll < 0.5:
            parts.append(_member(rng))
        elif roll < 0.95:
            extended = _extended(rng)
            if rng.random() < 0.06:
                extended += _extended(rng)
            if b"GNU.sparse.major" in extended and rng.random() < 0.85:
                data = _sparse_1_0_data(rng)
                member = _header(rng, "GNUSparseFile.0/s", b"0", data)
                parts.append(extended + member + archives.padded(data))
            else:
                parts.append(extended + _member(rng))
        elif roll < 0.98:
            parts.append(bytes(BLOCK))
        else:
            parts.append(bytes(rng.getrandbits(8) for _ in range(BLOCK)))
    body = b"".join(parts)
    roll = rng.random()
    if roll < 0.85:
        body += END
    elif roll < 0.92:
        body = body[: rng.randrange(len(body) + 1)]
    return body


def fuzz_corpus(seed: int, count: int) -> dict[str, bytes]:
    rng = random.Random(seed)
    return {f"fuzz-{seed}-{index}": fuzz_archive(rng) for index in range(count)}


def test_go_reads_every_archive_the_helper_accepts_in_the_fuzz(gotar, tmp_path):
    """2 000 seeded archives near the accepted forms: Go reads every one the helper accepts
    as the helper does. The writer's larger runs (other seeds and counts, every interpreter)
    use the same generator."""
    verdicts = list(differential(gotar, fuzz_corpus(7, 2000), tmp_path).values())
    assert verdicts.count("equal") >= 300, verdicts.count("equal")  # it reaches them


def test_gzip_bodies_are_expanded_before_the_same_reading():
    """The differential feeds Go the helper's memfd, which is what podman's copier reads (the
    plain archive, every member given 0:0); a gzip body leaves that same memfd."""
    plain = _python_archive(tarfile.PAX_FORMAT) + END
    assert archives.check(gzip.compress(plain)) == archives.check(plain)
    assert helper_reads(gzip.compress(plain))[2] == helper_reads(plain)[2]


def test_go_reads_the_rooted_bodies_as_absolute_and_the_helper_refuses_them(
    gotar, tmp_path
):
    """Before the fix the helper accepted these, recording '.', while Go's reader (podman's) names a
    member absolutely; now each is refused, and the relative controls are still read alike."""
    labels = sorted(archives.ROOTED_FOR_GO)
    walks = go_walks(
        gotar, [archives.ROOTED_FOR_GO[label] for label in labels], tmp_path
    )
    for label, walk in zip(labels, walks):
        assert walk["end"] == "END", (label, walk)
        names = [bytes.fromhex(member["name_hex"]) for member in walk["members"]]
        assert any(name.startswith(b"/") for name in names), (label, names)
    verdicts = differential(gotar, dict(archives.ROOTED_FOR_GO), tmp_path)
    assert set(verdicts.values()) == {"refused"}, verdicts
    verdicts = differential(gotar, dict(archives.ROOTED_ACCEPTED), tmp_path)
    assert set(verdicts.values()) == {"equal"}, verdicts

"""A gVisor slot's files move by tar through exec (``podman cp`` fails under runsc on podman 5.7.0)
with the measured busybox the container binds read-only.

The sandboxd harness's podman carries the measured gVisor runtime (so every call has runsc's global
flags and the operations run ``exec_tar``); a fake ``podman exec`` extracts what it is fed or runs
the fixed read script against a table of paths. The read script itself also runs under a real
``sh`` with a shim standing in for the busybox (coreutils' ``tar``, ``stat``, ``dirname`` and
``basename``), so its missing-path, directory and archive rules are exercised as written.
Function-based tests.
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile

import pytest
from chutes_sandbox_common import sandbox_session as ss
from chutes_sandboxd import oci_runtime
from chutes_sandboxd import operations as operations_module
from chutes_sandboxd.app import ApiError
from chutes_sandboxd.operations import (
    EXEC_TAR_GET_SCRIPT,
    EXEC_TAR_HELPER,
    EXEC_TAR_HELPER_ARGV,
    EXEC_TAR_PUT_SCRIPT,
    PUT_TEMPORARY_PREFIX,
    exec_tar_outcome,
)

from .harness import (
    EXEC_TOKEN_PREFIX,
    FIXTURES,
    Copier,
    FedProcess,
    Harness,
    records,
    tar_of,
)

if str(FIXTURES) not in sys.path:
    sys.path.append(str(FIXTURES))  # after the stdlib

import sandbox_gvisor_vectors as W3  # noqa: E402

BUSYBOX = ss.GVISOR_FILES_HELPER_DESTINATION
# The helper with no environment, then its applet or shell.
HELPER = [BUSYBOX, "env", "-i", BUSYBOX]
assert tuple(HELPER) == EXEC_TAR_HELPER_ARGV


def _runtime(tmp_path):
    path = tmp_path / "oci-runtime-gvisor.json"
    path.write_bytes(W3.RUNTIME_FILE)
    oci_runtime.forget_loaded()
    return oci_runtime.load_runtime(path)


class GvisorFilesHarness(Harness):
    """The harness with a gVisor slot's podman: ``exec`` extracts or runs the read script."""

    def __init__(self, tmp_path, **kwargs):
        super().__init__(tmp_path, **kwargs)
        self.runtime = _runtime(tmp_path)
        self.podman.runtime = self.runtime
        # path -> ("tar", bytes) | ("dir", raw mode) ; absent: missing
        self.paths: dict[str, tuple] = {}
        self.extracts: list[tuple[list[str], bytes]] = []
        self.extract_result = (0, b"", b"")
        # (rc, stderr) a read answers instead of its table entry
        self.read_failure: tuple[int, bytes] | None = None
        self.reads: list[list[str]] = []
        # the roots of sandboxd's own execs (the copiers and extracts), as they appeared
        self.internal_seen: list[int] = []

    def subcommand(self, argv) -> list[str]:
        flags = 6 + len(self.runtime.podman_flags())
        assert argv[6:flags] == self.runtime.podman_flags(), argv
        rest = argv[flags:]
        # A gVisor API exec's token flag, after the runtime's flags
        if rest[:1] and rest[0].startswith(EXEC_TOKEN_PREFIX):
            rest = rest[1:]
        return rest

    async def spawn(self, *argv, stdin=None, **kwargs):
        rest = self.subcommand(list(argv))
        # PUT /tar's extract, or PUT /files' put script
        if rest[:1] == ["exec"] and EXEC_TAR_HELPER in rest and (
            "-x" in rest or EXEC_TAR_PUT_SCRIPT in rest
        ):
            self.spawned.append(list(argv))
            harness = self

            class Extract(FedProcess):
                def answer(self, input):
                    harness.extracts.append((rest, input))
                    return harness.extract_result

            extract = Extract(stdin)
            self.fed.append(extract)
            # its exec record appears, as a real exec's
            extract.pid_root = self.new_root(extract)
            self.internal_seen.append(extract.pid_root)
            return extract
        return await super().spawn(*argv, stdin=stdin, **kwargs)

    def popen(self, argv, **kwargs):
        rest = self.subcommand(list(argv))
        self.reads.append(rest)
        assert rest[:3] == ["exec", "--user=0:0", f"sbx-{self.sandbox_id}"], rest
        assert rest[3:9] == [*HELPER, "sh", "-c"] and rest[9] == EXEC_TAR_GET_SCRIPT
        mode, path = rest[10], rest[11]
        assert mode in ("one", "tree")
        if self.read_failure is not None:
            copier = Copier(b"", *self.read_failure)
        elif path not in self.paths:
            copier = Copier(b"", 2, b"CHUTES-MISSING\n")
        elif self.paths[path][0] == "dir" and mode == "one":
            copier = Copier(b"", 3, f"CHUTES-DIR {self.paths[path][1]:x}\n".encode())
        else:
            copier = Copier(self.paths[path][1], 0, b"")
        self.copiers.append(copier)
        # its exec record appears, as a real exec's
        copier.pid_root = self.new_root(copier)
        self.internal_seen.append(copier.pid_root)
        return copier


async def _harness(tmp_path) -> GvisorFilesHarness:
    h = GvisorFilesHarness(tmp_path)
    await h.begin()
    return h


# writes -------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_file_put_extracts_its_one_member_tar_through_the_bound_busybox(tmp_path):
    h = await _harness(tmp_path)
    body = b"#!/bin/sh\necho x\n"
    response = await h.daemon.file_put(h.query("/work/x.sh", mode="755"), body)
    assert response["sha256"] == hashlib.sha256(body).hexdigest()
    rest, fed = h.extracts[-1]
    # The member under a temporary name, renamed onto the path once whole
    temporary = rest[-2]
    assert temporary.startswith(PUT_TEMPORARY_PREFIX)
    assert len(temporary) == len(PUT_TEMPORARY_PREFIX) + 32
    assert rest == [
        "exec",
        "--interactive",
        "--user=0:0",
        f"sbx-{h.sandbox_id}",
        *HELPER,
        "sh",
        "-c",
        EXEC_TAR_PUT_SCRIPT,
        "/work",
        temporary,
        "x.sh",
    ]
    assert fed[-1024:] == bytes(1024) and len(fed) % 512 == 0
    with tarfile.open(fileobj=io.BytesIO(fed)) as tar:
        (member,) = tar.getmembers()
        assert member.name == temporary and member.mode == 0o755
        assert (member.uid, member.gid) == (0, 0)
        assert tar.extractfile(member).read() == body
    assert not h.uploads  # no podman cp


@pytest.mark.asyncio
async def test_a_failed_extract_is_file_not_found(tmp_path):
    h = await _harness(tmp_path)
    h.extract_result = (1, b"", b"tar: can't change directory to '/nope'\n")
    with pytest.raises(ApiError):
        await h.daemon.file_put(h.query("/nope/x", mode="644"), b"x")
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }


@pytest.mark.asyncio
async def test_tar_put_feeds_the_checked_archive_to_the_extract(tmp_path):
    h = await _harness(tmp_path)
    plain = tar_of([("d", "dir", b"", 0o755), ("d/a.txt", "file", b"alpha", 0o640)])
    response = await h.daemon.tar_put(h.query("/work"), plain)
    assert response["members"] == 2
    rest, fed = h.extracts[-1]
    assert rest[:4] == ["exec", "--interactive", "--user=0:0", f"sbx-{h.sandbox_id}"]
    assert rest[4:] == [*HELPER, "tar", "-x", "-o", "-f", "-", "-C", "/work"]
    # the plain tar up to the end the upload helper found (tarfile's record padding cut)
    assert plain.startswith(fed) and plain[len(fed) :] == bytes(len(plain) - len(fed))
    assert fed[-1024:] == bytes(1024)
    assert not h.uploads


# reads --------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_file_get_reads_the_first_member_of_the_read_scripts_tar(tmp_path):
    h = await _harness(tmp_path)
    h.paths["/work/a.txt"] = ("tar", tar_of([("a.txt", "file", b"alpha", 0o644)]))
    response, data, _seq = await h.daemon.file_get(h.query("/work/a.txt"))
    assert (
        data == b"alpha" and response["sha256"] == hashlib.sha256(b"alpha").hexdigest()
    )
    assert h.reads[-1][10:] == ["one", "/work/a.txt"]


@pytest.mark.asyncio
async def test_stat_names_a_directory_without_archiving_it(tmp_path):
    h = await _harness(tmp_path)
    h.paths["/work"] = ("dir", 0o41777)
    stat = await h.daemon.stat(h.query("/work"))
    assert stat["exists"] and stat["is_dir"] and not stat["is_file"]
    assert stat["mode"] == 0o1777 and stat["size"] == 0
    assert h.reads[-1][10:] == ["one", "/work"]
    # a directory is not a file
    with pytest.raises(ApiError):
        await h.daemon.file_get(h.query("/work"))
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }


@pytest.mark.asyncio
async def test_stat_of_a_file(tmp_path):
    h = await _harness(tmp_path)
    h.paths["/work/run.sh"] = ("tar", tar_of([("run.sh", "file", b"#!", 0o4755)]))
    stat = await h.daemon.stat(h.query("/work/run.sh"))
    assert {
        key: stat[key] for key in ("exists", "is_file", "is_dir", "size", "mode")
    } == {
        "exists": True,
        "is_file": True,
        "is_dir": False,
        "size": 2,
        "mode": 0o4755,
    }


@pytest.mark.asyncio
async def test_a_missing_path_is_exit_2_with_exactly_that_last_line(tmp_path):
    h = await _harness(tmp_path)
    stat = await h.daemon.stat(h.query("/work/nope*"))  # quoted: no wildcard lookup
    assert stat["exists"] is False
    with pytest.raises(ApiError):
        await h.daemon.file_get(h.query("/work/nope"))
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }
    with pytest.raises(ApiError):
        await h.daemon.tar_get(h.query("/work/nope"), [])
    assert records(h)[-1]["data"] == {
        "status": "failed",
        "error_code": "file_not_found",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        (1, b"CHUTES-MISSING\n"),  # the line with another exit
        (2, b"CHUTES-MISSING\nsomething after\n"),  # not the last line
        (2, b"Error: OCI runtime error\n"),  # exit 2 from podman itself
        (125, b"Error: no such container\n"),
        (-9, b""),  # the reader killed (an OOM kill in the helpers leaf)
        (3, b"CHUTES-DIR zz\n"),  # a directory report that does not parse
        (3, b"CHUTES-DIR 81a4\n"),  # a "directory" whose mode is a regular file's
    ],
)
async def test_any_other_failure_is_transcript_unavailable(tmp_path, failure):
    h = await _harness(tmp_path)
    h.read_failure = failure
    for call in (
        lambda: h.daemon.stat(h.query("/work/x")),
        lambda: h.daemon.file_get(h.query("/work/x")),
        lambda: h.daemon.tar_get(h.query("/work/x"), []),
    ):
        with pytest.raises(ApiError) as caught:
            await call()
        assert caught.value.status == 503
        assert records(h)[-1]["data"]["error_code"] == "transcript_unavailable"


@pytest.mark.asyncio
async def test_tar_get_re_roots_the_archive_and_applies_its_excludes(tmp_path):
    h = await _harness(tmp_path)
    h.paths["/work"] = (
        "tar",
        tar_of(
            [
                ("work", "dir", b"", 0o755),
                ("work/a.txt", "file", b"alpha", 0o644),
                ("work/.git", "dir", b"", 0o755),
                ("work/.git/HEAD", "file", b"ref", 0o644),
            ]
        ),
    )
    response, data, _seq = await h.daemon.tar_get(h.query("/work"), [".git"])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        assert tar.getnames() == [".", "./a.txt"]
    assert response["members"] == 2
    assert h.reads[-1][10:] == ["tree", "/work"]


@pytest.mark.asyncio
async def test_tar_get_of_the_root_keeps_its_dot_rooted_names(tmp_path):
    h = await _harness(tmp_path)
    h.paths["/"] = (
        "tar",
        tar_of([(".", "dir", b"", 0o755), ("./etc", "dir", b"", 0o755)]) + b"",
    )
    _response, data, _seq = await h.daemon.tar_get(h.query("/"), [])
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        assert tar.getnames() == [".", "./etc"]


@pytest.mark.asyncio
async def test_an_over_cap_tar_get_is_payload_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(operations_module, "READ_CAP_BYTES", 2048)
    h = await _harness(tmp_path)
    h.paths["/w"] = (
        "tar",
        tar_of([("w", "dir", b"", 0o755), ("w/r", "file", os.urandom(65536), 0o644)]),
    )
    with pytest.raises(ApiError) as caught:
        await h.daemon.tar_get(h.query("/w"), [])
    assert caught.value.status == 413


@pytest.mark.asyncio
async def test_a_runc_slot_keeps_podman_cp(tmp_path):
    h = Harness(tmp_path)
    await h.begin()
    assert h.operations.exec_tar is False
    await h.daemon.file_put(h.query("/work/x", mode="644"), b"x")
    assert h.uploads[-1][0][6:] == ["cp", "-", f"sbx-{h.sandbox_id}:/work"]


def test_the_outcome_reader_needs_the_exit_and_the_last_line():
    assert exec_tar_outcome(Copier(b"", 2, b"CHUTES-MISSING\n")) == ("missing", None)
    assert exec_tar_outcome(Copier(b"", 3, b"x\nCHUTES-DIR 41ed\n")) == (
        "directory",
        0o755,
    )
    assert exec_tar_outcome(Copier(b"", 0, b"CHUTES-MISSING\n")) == ("unknown", None)
    assert exec_tar_outcome(Copier(b"", 2, b"")) == ("unknown", None)


# the read script, run --------------------------------------------------------------------------

needs_tools = pytest.mark.skipif(
    not all(
        shutil.which(tool) for tool in ("sh", "tar", "stat", "dirname", "basename")
    ),
    reason="needs sh and coreutils' tar, stat, dirname and basename",
)


def _shim(tmp_path):
    """A stand-in for the bound busybox: ``<shim> <applet> args...`` runs the host's tool."""
    shim = tmp_path / "busybox"
    shim.write_text('#!/bin/sh\napplet="$1"; shift; exec "$applet" "$@"\n')
    shim.chmod(0o755)
    return shim


def _run_script(tmp_path, mode, path):
    script = EXEC_TAR_GET_SCRIPT.replace(EXEC_TAR_HELPER, str(_shim(tmp_path)))
    assert EXEC_TAR_HELPER not in script
    return subprocess.run(
        ["sh", "-c", script, mode, str(path)], capture_output=True, timeout=30
    )


@needs_tools
def test_the_read_script_reports_a_missing_path(tmp_path):
    done = _run_script(tmp_path, "tree", tmp_path / "nope")
    assert done.returncode == 2 and done.stdout == b""
    assert done.stderr.decode().splitlines()[-1] == "CHUTES-MISSING"
    # a dangling symlink exists as a link
    (tmp_path / "dangling").symlink_to(tmp_path / "nowhere")
    done = _run_script(tmp_path, "one", tmp_path / "dangling")
    assert done.returncode == 0
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as tar:
        (member,) = tar.getmembers()
        assert member.name == "dangling" and member.issym()


@needs_tools
def test_the_read_script_names_a_directory_in_one_mode_and_archives_it_in_tree_mode(
    tmp_path,
):
    directory = tmp_path / "work dir"
    (directory / "sub").mkdir(parents=True)
    (directory / "sub" / "a.txt").write_bytes(b"alpha")
    directory.chmod(0o1755)
    done = _run_script(tmp_path, "one", directory)
    assert done.returncode == 3 and done.stdout == b""
    found, mode = exec_tar_outcome(Copier(b"", done.returncode, done.stderr))
    assert (found, mode) == ("directory", 0o1755)
    done = _run_script(tmp_path, "tree", directory)
    assert done.returncode == 0
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as tar:
        names = sorted(name.rstrip("/") for name in tar.getnames())
    assert names == ["work dir", "work dir/sub", "work dir/sub/a.txt"]


@needs_tools
def test_the_read_script_archives_a_file_under_its_base_name(tmp_path):
    (tmp_path / "-n.txt").write_bytes(b"x")  # a name that looks like an option
    done = _run_script(tmp_path, "one", tmp_path / "-n.txt")
    assert done.returncode == 0, done.stderr
    with tarfile.open(fileobj=io.BytesIO(done.stdout)) as tar:
        (member,) = tar.getmembers()
        assert member.name == "-n.txt" and tar.extractfile(member).read() == b"x"


# The copier's stream is untrusted ----------------------------------------------


def _pax_header(size: int, body: bytes | None = None, kind=tarfile.XHDTYPE) -> bytes:
    """A PAX (or GNU long-name) header declaring ``size`` bytes, and its body padded."""
    header = tarfile.TarInfo("././@PaxHeader")
    header.type = kind
    header.size = size
    block = header.tobuf(format=tarfile.USTAR_FORMAT)
    if body is None:
        body = b"9 a=b\n" + b"\0" * (size - 6)
    return block + body + b"\0" * ((-len(body)) % 512)


def _last_error(h) -> str:
    return records(h)[-1]["data"]["error_code"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "entries",
    [
        # the probe: a member climbing out of the archive root
        [
            ("work", "dir", b"", 0o755),
            ("work/../../etc/cron.d/x", "file", b"evil", 0o644),
        ],
        # an absolute member
        [("work", "dir", b"", 0o755), ("/abs/path", "file", b"abs", 0o644)],
        # a member placed through a symlink the archive made first
        [
            ("work", "dir", b"", 0o755),
            ("work/link", "symlink:/etc", b"", 0o777),
            ("work/link/cron.d", "file", b"evil", 0o644),
        ],
    ],
)
async def test_a_forged_tar_with_escaping_names_is_refused(tmp_path, entries):
    h = await _harness(tmp_path)
    h.paths["/work"] = ("tar", tar_of(entries))
    with pytest.raises(ApiError):
        await h.daemon.tar_get(h.query("/work"), [])
    assert _last_error(h) == "transcript_unavailable"


@pytest.mark.asyncio
async def test_a_hard_link_climbing_out_of_the_archive_is_refused(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        directory = tarfile.TarInfo("work")
        directory.type = tarfile.DIRTYPE
        tar.addfile(directory)
        info = tarfile.TarInfo("work/hard")
        info.type = tarfile.LNKTYPE
        info.linkname = "work/../../etc/shadow"
        tar.addfile(info)
    h = await _harness(tmp_path)
    h.paths["/work"] = ("tar", buffer.getvalue())
    with pytest.raises(ApiError):
        await h.daemon.tar_get(h.query("/work"), [])
    assert _last_error(h) == "transcript_unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize("op", ["file_get", "stat", "tar_get"])
async def test_a_32_mib_pax_header_fails_within_a_fixed_memory_bound(tmp_path, op):
    """The probe: a PAX header declaring 32 MiB peaked at 75 MB in file_get. It is
    refused at its header (payload_too_large), and the read stays within a small bound.
    """
    import tracemalloc

    h = await _harness(tmp_path)
    size = 32 * 1024 * 1024
    stream = _pax_header(size) + tar_of([("f", "file", b"x", 0o644)])
    h.paths["/f"] = ("tar", stream)
    tracemalloc.start()
    try:
        with pytest.raises(ApiError):
            if op == "tar_get":
                await h.daemon.tar_get(h.query("/f"), [])
            elif op == "stat":
                await h.daemon.stat(h.query("/f"))
            else:
                await h.daemon.file_get(h.query("/f"))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert _last_error(h) == "payload_too_large"
    assert peak < 4 * 1024 * 1024, peak


@pytest.mark.asyncio
async def test_a_gnu_long_name_over_the_bound_is_refused(tmp_path):
    h = await _harness(tmp_path)
    size = operations_module.TAR_EXTENDED_HEADER_MAX_BYTES + 1
    stream = _pax_header(size, b"a" * size, kind=tarfile.GNUTYPE_LONGNAME) + tar_of(
        [("f", "file", b"x", 0o644)]
    )
    h.paths["/f"] = ("tar", stream)
    with pytest.raises(ApiError):
        await h.daemon.tar_get(h.query("/f"), [])
    assert _last_error(h) == "payload_too_large"


@pytest.mark.asyncio
async def test_an_archive_past_the_member_bound_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(operations_module, "TAR_MAX_MEMBERS", 3)
    h = await _harness(tmp_path)
    h.paths["/work"] = (
        "tar",
        tar_of(
            [("work", "dir", b"", 0o755)]
            + [(f"work/{n}", "file", b"x", 0o644) for n in range(3)]
        ),
    )
    with pytest.raises(ApiError):
        await h.daemon.tar_get(h.query("/work"), [])
    assert _last_error(h) == "payload_too_large"


def _guarded_members(stream: bytes) -> list:
    reader = operations_module._GuardedTarReader(io.BytesIO(stream))
    with tarfile.open(fileobj=reader, mode="r|") as tar:
        return [
            (m.name, m.size, tar.extractfile(m).read() if m.isreg() else None)
            for m in tar
        ]


def test_the_guard_passes_a_pax_size_record_as_tarfile_reads_it():
    """A PAX ``size`` record sets the next member's data length (the ustar field then reads 0):
    the guard follows it, so the member after it is read whole and in place."""
    records = b"10 size=5\n"
    pax = _pax_header(len(records), records)
    member = tarfile.TarInfo("a")
    member.size = 0
    block = member.tobuf(format=tarfile.USTAR_FORMAT)
    stream = (
        pax + block + b"hello" + b"\0" * 507 + tar_of([("b", "file", b"bee", 0o644)])
    )
    assert _guarded_members(stream) == [("a", 5, b"hello"), ("b", 3, b"bee")]
    plain = tar_of(
        [("d", "dir", b"", 0o755), ("d/" + "n" * 200, "file", b"long", 0o644)]
    )
    assert [name for name, *_ in _guarded_members(plain)] == ["d", "d/" + "n" * 200]


@pytest.mark.parametrize(
    "case",
    ["sparse type", "global size", "sparse record", "negative size", "bad record"],
)
def test_the_guard_refuses_what_tar_c_never_writes(case):
    member = tarfile.TarInfo("a")
    block = bytearray(member.tobuf(format=tarfile.USTAR_FORMAT))
    if case == "sparse type":
        block[156:157] = b"S"
        stream = bytes(block)
    elif case == "global size":
        records = b"10 size=5\n"
        stream = _pax_header(len(records), records, kind=tarfile.XGLTYPE) + bytes(block)
    elif case == "sparse record":
        records = b"22 GNU.sparse.major=1\n"
        stream = _pax_header(len(records), records) + bytes(block)
    elif case == "negative size":
        block[124:136] = b"\xff" * 12
        stream = bytes(block)
    else:
        records = b"99 size=5\n"
        stream = _pax_header(len(records), records) + bytes(block)
    with pytest.raises(operations_module.OperationFailed):
        _guarded_members(stream + b"\0" * 1024)

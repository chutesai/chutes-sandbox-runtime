"""sandboxd drops CAP_SYS_RESOURCE from its own sets at the start of ``main``, before any thread,
keeps the bounding set (its podman children take it again at exec), and refuses to serve if it still
holds it.
"""

from __future__ import annotations

import functools
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from chutes_sandboxd import __main__ as sandboxd_main
from chutes_sandboxd import capabilities
from chutes_sandboxd.capabilities import (
    CAP_SYS_RESOURCE,
    CapabilityError,
    drop_sys_resource,
    holds,
    status_capabilities,
)

ALL = 0x000001FFFFFFFFFF
DROPPED = ALL & ~(1 << CAP_SYS_RESOURCE)
SID = "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"


@functools.cache
def _oom_floor_refusal() -> str:
    """Empty when this process may set sandboxd's ``oom_score_adj`` floor, else the kernel's
    refusal. A child of this process makes the write (it inherits the capabilities and the
    ``oom_score_adj_min`` the kernel checks): this process's own score stays as is."""
    write = (
        "import os; fd = os.open('/proc/self/oom_score_adj', os.O_WRONLY); "
        f"os.write(fd, b'{capabilities.OOM_FLOOR}')"
    )
    child = subprocess.run(
        [sys.executable, "-I", "-c", write], capture_output=True, text=True, timeout=60
    )
    if child.returncode == 0:
        return ""
    return (child.stderr.strip().splitlines() or [f"exit {child.returncode}"])[-1]


def _requires_the_oom_floor() -> None:
    """``main`` sets the floor on this process before it serves (``set_oom_floor``), which needs
    CAP_SYS_RESOURCE: skipped without it, a failure under CHUTES_REQUIRE_TOOLING."""
    refusal = _oom_floor_refusal()
    if refusal:
        reason = (
            f"main sets sandboxd's oom_score_adj floor ({capabilities.OOM_FLOOR}), which needs "
            f"CAP_SYS_RESOURCE: this process may not ({refusal})"
        )
        if os.environ.get("CHUTES_REQUIRE_TOOLING"):
            pytest.fail(f"{reason} (CHUTES_REQUIRE_TOOLING is set)")
        pytest.skip(reason)


def _status(tmp_path: Path, **sets: int) -> Path:
    values = {"CapInh": 0, "CapPrm": ALL, "CapEff": ALL, "CapBnd": ALL, "CapAmb": 0}
    values.update(sets)
    path = tmp_path / "status"
    path.write_text(
        "Name:\tpython3\n" + "".join(f"{k}:\t{v:016x}\n" for k, v in values.items())
    )
    return path


def _tasks(tmp_path: Path, count: int) -> Path:
    directory = tmp_path / "task"
    directory.mkdir()
    for index in range(count):
        (directory / str(1000 + index)).mkdir()
    return directory


class _Kernel:
    """capget/capset over one process's sets (two 32-bit words each, version 3)."""

    def __init__(self, effective=ALL, permitted=ALL, inheritable=ALL, fail=None):
        self.sets = {
            "effective": effective,
            "permitted": permitted,
            "inheritable": inheritable,
        }
        self.fail = fail
        self.versions = []

    def capget(self, header, data):
        self.versions.append(header.version)
        for name, value in self.sets.items():
            setattr(data[0], name, value & 0xFFFFFFFF)
            setattr(data[1], name, value >> 32)

    def capset(self, header, data):
        if self.fail:
            raise OSError(self.fail, "refused")
        for name in self.sets:
            self.sets[name] = getattr(data[0], name) | (getattr(data[1], name) << 32)


def test_the_drop_clears_only_cap_sys_resource_from_the_processs_own_sets(tmp_path):
    kernel = _Kernel()
    sets = drop_sys_resource(
        capget=kernel.capget,
        capset=kernel.capset,
        task_dir=_tasks(tmp_path, 1),
        status=_status(tmp_path, CapPrm=DROPPED, CapEff=DROPPED),
    )
    assert kernel.versions == [capabilities.CAPABILITY_VERSION_3]
    assert kernel.sets == {
        "effective": DROPPED,
        "permitted": DROPPED,
        "inheritable": DROPPED,
    }
    # the bounding set is the kernel's and is left alone: podman takes it again at exec
    assert sets["CapBnd"] == ALL and not holds(sets)


@pytest.mark.parametrize(
    "case",
    ["two_threads", "capset_refused", "still_held", "no_ambient_line"],
)
def test_sandboxd_refuses_when_it_cannot_show_the_capability_dropped(tmp_path, case):
    kernel = _Kernel(fail=1 if case == "capset_refused" else None)
    status = _status(tmp_path, CapPrm=DROPPED, CapEff=DROPPED)
    if case == "still_held":
        status = _status(tmp_path, CapEff=ALL)
    if case == "no_ambient_line":
        status.write_text(
            "".join(
                line + "\n"
                for line in status.read_text().splitlines()
                if not line.startswith("CapAmb")
            )
        )
    with pytest.raises(CapabilityError):
        drop_sys_resource(
            capget=kernel.capget,
            capset=kernel.capset,
            task_dir=_tasks(tmp_path, 2 if case == "two_threads" else 1),
            status=status,
        )


def test_the_status_parser_reads_every_set():
    sets = status_capabilities(
        "CapInh:\t0000000000000000\nCapPrm:\t000001fffeffffff\nCapEff:\t000001fffeffffff\n"
        "CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
    )
    assert sets == {
        "CapInh": 0,
        "CapPrm": DROPPED,
        "CapEff": DROPPED,
        "CapBnd": ALL,
        "CapAmb": 0,
    }
    assert not holds(sets)
    assert holds({**sets, "CapAmb": 1 << CAP_SYS_RESOURCE})


def test_the_real_drop_in_a_process_of_its_own():
    """The real calls in a fresh interpreter (one thread): afterwards its own sets lack the
    capability and its bounding set is its parent's."""
    code = (
        "import json; from chutes_sandboxd.capabilities import drop_sys_resource; "
        "print(json.dumps(drop_sys_resource()))"
    )
    root = Path(capabilities.__file__).resolve().parents[1]
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            f"import sys; sys.path.insert(0, {str(root)!r}); {code}",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    sets = json.loads(result.stdout)
    assert not holds(sets)
    parent = status_capabilities(Path("/proc/self/status").read_text())
    assert sets["CapBnd"] == parent["CapBnd"]


def test_main_drops_the_capability_before_it_serves_and_refuses_otherwise(
    monkeypatch,
):
    _requires_the_oom_floor()
    events = []

    async def serve(key, *, warm=False):
        events.append(("serve", key))
        return 0

    monkeypatch.setattr(sandboxd_main, "serve", serve)
    monkeypatch.setattr(
        sandboxd_main, "drop_sys_resource", lambda: events.append("drop") or {}
    )
    assert sandboxd_main.main([SID]) == 0
    assert events == ["drop", ("serve", SID)]

    def refused():
        raise CapabilityError("sandboxd still holds CAP_SYS_RESOURCE")

    events.clear()
    monkeypatch.setattr(sandboxd_main, "drop_sys_resource", refused)
    assert sandboxd_main.main([SID]) == 78
    assert events == []  # never served
    # a usage error is answered before anything else
    assert sandboxd_main.main([]) == 2

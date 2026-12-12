"""A runc workload container's init, the idle ``sleep infinity`` the container runs as its main
process, at oom_score_adj -1000, so a runc OOM ends a workload process and the sandbox runs on, as
under Docker. Function-based tests.

* begin awaits ``protect_main`` with the container's main pid once the container started, and fails
  closed (``sandbox_not_running``, then the self close ``start_failed``) when it cannot;
* ``proctree.protect_main`` holds the pid by a pidfd, requires one of the container's own processes,
  runs ``choom -n -1000 -p <pid>`` as one of sandboxd's helpers, and reads the score back;
* The init is a shell, and its one child, the idle sleep, is set and read back the same way
  (waited for while the shell starts it; none, two, or one that is not the init's child at the
  write, and begin fails closed).

The kernel's side (a choom helper lowers a runc-like init below its ``oom_score_adj_min`` where
sandboxd, without CAP_SYS_RESOURCE, cannot) is ``tests/host/test_sandboxd_init_oom_score_real.py``.
"""

from __future__ import annotations

import asyncio

import pytest
from chutes_sandboxd import proctree
from chutes_sandboxd.app import ApiError

from .harness import Harness, records

MAIN_PID = 4321
CHILD_PID = 4322  # The init's idle sleep
SLOT = "/chutes-sandboxes/k1"
LINE = "0::/chutes-sandboxes/k1/libpod-abc"


class Protect:
    def __init__(self, error: Exception | None = None):
        self.error = error
        self.pids: list = []

    async def __call__(self, pid):
        self.pids.append(pid)
        if self.error is not None:
            raise self.error
        return proctree.INIT_OOM_SCORE_ADJ


def _protected(tmp_path, protect, main_pid=MAIN_PID) -> Harness:
    async def read_pid():
        return main_pid

    return Harness(
        tmp_path,
        daemon_kwargs={"container_main_pid": read_pid, "protect_main": protect},
    )


# begin -------------------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_begin_protects_the_runc_init_before_the_sandbox_runs(tmp_path):
    protect = Protect()
    h = _protected(tmp_path, protect)
    response = await h.begin()
    assert protect.pids == [MAIN_PID]
    assert h.daemon.begin_state == "completed", response
    outcome = next(
        r for r in records(h) if r["op"] == "begin" and r["stage"] == "outcome"
    )
    assert outcome["data"]["status"] == "completed"


@pytest.mark.asyncio
async def test_begin_fails_closed_when_the_init_cannot_be_protected(tmp_path):
    protect = Protect(proctree.ProtectError("choom exited 1: permission denied"))
    h = _protected(tmp_path, protect)
    with pytest.raises(ApiError) as refused:
        await h.begin()
    assert refused.value.code == "sandbox_not_running"
    assert protect.pids == [MAIN_PID]
    assert h.daemon.begin_state == "failed"
    outcome = next(
        r for r in records(h) if r["op"] == "begin" and r["stage"] == "outcome"
    )
    assert outcome["data"]["status"] == "failed"
    assert outcome["data"]["error_code"] == "sandbox_not_running"
    for _ in range(200):
        if h.daemon.sequencer.closed:
            break
        await asyncio.sleep(0)
    closes = [r for r in records(h) if r["op"] == "close" and r["stage"] == "accept"]
    assert [c["data"]["reason"] for c in closes] == ["start_failed"]
    assert h.check()["state"] == "complete"


@pytest.mark.asyncio
async def test_an_unread_main_pid_fails_begin_through_the_protection(tmp_path):
    async def protect(pid):
        return await proctree.protect_main(pid, SLOT, spawn_helper=None)

    h = _protected(tmp_path, protect, main_pid=None)
    with pytest.raises(ApiError):
        await h.begin()
    assert h.daemon.begin_state == "failed"


@pytest.mark.asyncio
async def test_the_protection_is_given_only_with_the_main_pid_read(tmp_path):
    with pytest.raises(ValueError, match="protect_main"):
        Harness(tmp_path, daemon_kwargs={"protect_main": Protect()})
    # without it (gVisor, a runner, the variant, an isolated or shared runc sandbox on earlier images)
    # begin is as before
    plain = Harness(tmp_path / "plain")
    await plain.begin()
    assert plain.daemon.protect_main is None and plain.daemon.begin_state == "completed"


# proctree.protect_main ---------------------------------------------------------------------------


class Helper:
    """``spawn_helper``: records the argv; the fake choom writes ``value`` to the pid's score."""

    def __init__(self, root, value="-1000", rc=0, stderr=b""):
        self.root, self.value, self.rc, self.stderr = root, value, rc, stderr
        self.argvs: list = []

    async def __call__(self, argv):
        self.argvs.append(list(argv))
        helper = self

        class Process:
            returncode = None

            async def communicate(self):
                if helper.rc == 0:
                    pid = argv[argv.index("-p") + 1]
                    (helper.root / pid / "oom_score_adj").write_text(
                        helper.value + "\n"
                    )
                self.returncode = helper.rc
                return b"", helper.stderr

            def kill(self):
                pass

            async def wait(self):
                return self.returncode

        return Process()


def _process(root, pid, parent, line=LINE, score="0", comm="sleep"):
    (root / str(pid)).mkdir(parents=True, exist_ok=True)
    (root / str(pid) / "cgroup").write_text(line + "\n")
    (root / str(pid) / "oom_score_adj").write_text(score + "\n")
    # proc(5) stat: pid (comm) state ppid ...
    (root / str(pid) / "stat").write_text(f"{pid} ({comm}) S {parent} {pid} {pid} 0\n")


def _proc(tmp_path, pid=MAIN_PID, line=LINE, score="0", child=True):
    """The container's init (``pid``, parent conmon's 4000) and, with ``child``, its idle sleep."""
    root = tmp_path / "proc"
    _process(root, pid, 4000, line, score, comm="sh")
    if child:
        _process(root, CHILD_PID, pid)
    return root


def _handles(alive=True):
    closed: list = []

    def open_handle(pid):
        return 900 + pid % 7  # distinct for MAIN_PID and CHILD_PID

    def signal_handle(handle, sig):
        assert sig == 0
        if not alive:
            raise ProcessLookupError

    return open_handle, signal_handle, closed.append, closed


async def _protect(root, helper, **kwargs):
    open_handle, signal_handle, close_handle, closed = _handles(
        kwargs.pop("alive", True)
    )
    open_handle = kwargs.pop("open_handle", open_handle)
    try:
        return await proctree.protect_main(
            kwargs.pop("pid", MAIN_PID),
            SLOT,
            helper,
            proc_root=root,
            open_handle=open_handle,
            signal_handle=signal_handle,
            close_handle=close_handle,
            **kwargs,
        )
    finally:
        # each pid held is released once: the init's and the child's
        assert len(closed) == len(set(closed)) <= 2


@pytest.mark.asyncio
async def test_protect_main_runs_choom_on_the_containers_init_and_reads_it_back(
    tmp_path,
):
    root = _proc(tmp_path)
    helper = Helper(root)
    assert await _protect(root, helper) == -1000
    # The init (the shell) first, then its idle sleep
    assert helper.argvs == [
        ["/usr/bin/choom", "-n", "-1000", "-p", str(MAIN_PID)],
        ["/usr/bin/choom", "-n", "-1000", "-p", str(CHILD_PID)],
    ]
    assert (root / str(MAIN_PID) / "oom_score_adj").read_text().strip() == "-1000"
    assert (root / str(CHILD_PID) / "oom_score_adj").read_text().strip() == "-1000"
    assert proctree.INIT_OOM_SCORE_ADJ == -1000


@pytest.mark.parametrize(
    "line",
    [
        "0::/chutes-sandboxes/k1/helpers",  # a podman helper or conmon, never the init
        "0::/chutes-sandboxes/k2/libpod-abc",  # another slot's
        "0::/system.slice/sshd.service",  # a reused number outside the slot
    ],
)
@pytest.mark.asyncio
async def test_a_pid_that_is_not_the_containers_is_never_changed(tmp_path, line):
    root = _proc(tmp_path, line=line)
    helper = Helper(root)
    with pytest.raises(proctree.ProtectError, match="not one of the container's"):
        await _protect(root, helper)
    assert helper.argvs == []
    assert (root / str(MAIN_PID) / "oom_score_adj").read_text().strip() == "0"


@pytest.mark.parametrize(
    ("kwargs", "helper_kwargs", "match"),
    [
        (
            {},
            {"rc": 1, "stderr": b"choom: failed to set score: Permission denied"},
            "exited 1",
        ),
        ({}, {"value": "0"}, "reads back oom_score_adj 0"),
        ({"alive": False}, {}, "ended"),
        ({"pid": None}, {}, "unknown"),
    ],
)
@pytest.mark.asyncio
async def test_a_protection_that_does_not_hold_is_refused(
    tmp_path, kwargs, helper_kwargs, match
):
    root = _proc(tmp_path)
    with pytest.raises(proctree.ProtectError, match=match):
        await _protect(root, Helper(root, **helper_kwargs), **kwargs)


@pytest.mark.asyncio
async def test_a_main_process_gone_before_its_pidfd_is_refused(tmp_path):
    def gone(pid):
        raise ProcessLookupError

    with pytest.raises(proctree.ProtectError, match="gone"):
        await proctree.protect_main(
            MAIN_PID, SLOT, Helper(tmp_path), proc_root=tmp_path, open_handle=gone
        )


# The init's idle sleep -------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_inits_child_is_waited_for_while_the_init_starts_it(tmp_path):
    root = _proc(tmp_path, child=False)
    pauses: list = []

    async def pause(seconds):
        pauses.append(seconds)
        if len(pauses) == 3:  # the shell forks its sleep
            _process(root, CHILD_PID, MAIN_PID)

    helper = Helper(root)
    assert await _protect(root, helper, pause=pause) == -1000
    assert pauses == [proctree.INIT_CHILD_POLL_SECONDS] * 3
    assert [argv[-1] for argv in helper.argvs] == [str(MAIN_PID), str(CHILD_PID)]
    assert (root / str(CHILD_PID) / "oom_score_adj").read_text().strip() == "-1000"


@pytest.mark.asyncio
async def test_an_init_that_starts_no_child_fails_closed(tmp_path):
    root = _proc(tmp_path, child=False)
    # a process of the slot's helpers leaf whose parent is the init's number is not its child
    _process(root, 4400, MAIN_PID, line="0::/chutes-sandboxes/k1/helpers")
    helper = Helper(root)
    with pytest.raises(proctree.ProtectError, match="started no child within 0.05 s"):
        await _protect(root, helper, timeout=0.05)
    assert [argv[-1] for argv in helper.argvs] == [str(MAIN_PID)]
    assert (root / "4400" / "oom_score_adj").read_text().strip() == "0"


@pytest.mark.asyncio
async def test_an_init_with_two_children_fails_closed(tmp_path):
    root = _proc(tmp_path)
    _process(root, 4323, MAIN_PID)
    helper = Helper(root)
    with pytest.raises(proctree.ProtectError, match="has 2 children"):
        await _protect(root, helper)
    assert [argv[-1] for argv in helper.argvs] == [str(MAIN_PID)]
    for pid in (CHILD_PID, 4323):
        assert (root / str(pid) / "oom_score_adj").read_text().strip() == "0"


@pytest.mark.asyncio
async def test_a_child_that_is_no_longer_the_inits_is_never_changed(tmp_path):
    root = _proc(tmp_path)
    open_handle, *_ = _handles()

    def reparented(pid):
        # the number now names another process, not the init's child
        if pid == CHILD_PID:
            _process(root, CHILD_PID, 1)
        return open_handle(pid)

    helper = Helper(root)
    with pytest.raises(proctree.ProtectError, match="not one of the container's"):
        await _protect(root, helper, open_handle=reparented)
    assert [argv[-1] for argv in helper.argvs] == [str(MAIN_PID)]
    assert (root / str(CHILD_PID) / "oom_score_adj").read_text().strip() == "0"


@pytest.mark.asyncio
async def test_a_child_whose_score_does_not_hold_fails_closed(tmp_path):
    root = _proc(tmp_path)

    class ChildHelper(Helper):
        async def __call__(self, argv):
            self.value = "-1000" if argv[-1] == str(MAIN_PID) else "0"
            return await super().__call__(argv)

    with pytest.raises(
        proctree.ProtectError,
        match=f"init's child {CHILD_PID} reads back oom_score_adj 0",
    ):
        await _protect(root, ChildHelper(root))


def test_init_children_reads_each_processs_stat_in_the_container(tmp_path):
    root = tmp_path / "proc"
    _process(root, MAIN_PID, 4000)
    _process(root, 10, MAIN_PID)
    _process(root, 11, MAIN_PID, comm="a) S 1 (b")  # a comm with ") S <n>" in it
    _process(root, 12, 99)
    _process(root, 13, MAIN_PID, line="0::/chutes-sandboxes/k2/libpod-x")
    (root / "self").mkdir()
    (root / "14").mkdir()  # exited: no stat
    assert proctree.init_children(MAIN_PID, SLOT, root) == [10, 11]
    assert proctree.parent_pid(11, root) == MAIN_PID
    assert proctree.parent_pid(14, root) is None
    assert proctree.init_children(MAIN_PID, SLOT, tmp_path / "none") == []

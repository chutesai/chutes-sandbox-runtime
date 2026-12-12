"""The hosted policy template's filesystem rules under Landlock on this host: a child process
restricts itself to exactly the template's ``read_only`` and ``read_write`` paths and the workdir
(as OpenShell applies them, ``hard_requirement``), then runs a shell's device uses. Redirects to
/dev/null, reads of /dev/zero and /dev/urandom, /dev/std* and process substitution work; /dev/random
and /dev/shm stay denied, and /dev/tty fails only for want of a controlling terminal. Skipped where
the kernel offers no Landlock or the host has no /bin/bash. Synthetic: no network, no sandbox.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest
from chutes_sandbox_common import openshell_policy as op

# The child: Landlock rules for the given paths (read-only: execute, read files and directories;
# read-write: every right the ABI handles; a file gets only the file rights), then the checks.
CHILD = r"""
import ctypes, json, os, subprocess, sys

libc = ctypes.CDLL(None, use_errno=True)
CREATE, ADD, RESTRICT = 444, 445, 446
abi = libc.syscall(CREATE, None, 0, 1)
if abi < 1:
    print(json.dumps({"abi": abi}))
    sys.exit(0)
EXEC, WRITE, READ, READ_DIR = 1, 2, 4, 8
ALL = (1 << 13) - 1
if abi >= 2:
    ALL |= 1 << 13
TRUNCATE = 1 << 14
if abi >= 3:
    ALL |= TRUNCATE
if abi >= 5:
    ALL |= 1 << 15
FILE = (EXEC | WRITE | READ | TRUNCATE | (1 << 15)) & ALL
READ_ONLY = EXEC | READ | READ_DIR


class Attr(ctypes.Structure):
    _fields_ = [("handled", ctypes.c_uint64)]


class Beneath(ctypes.Structure):
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = [("allowed", ctypes.c_uint64), ("fd", ctypes.c_int32)]


spec = json.loads(sys.argv[1])
attr = Attr(ALL)
ruleset = libc.syscall(CREATE, ctypes.byref(attr), ctypes.sizeof(attr), 0)
assert ruleset >= 0, ctypes.get_errno()
rules = [(path, READ_ONLY) for path in spec["read_only"]]
rules += [(path, ALL) for path in spec["read_write"]]
for path, rights in rules:
    if not os.path.exists(path):
        continue
    fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
    if not os.path.isdir(path):
        rights &= FILE
    rule = Beneath(rights, fd)
    assert libc.syscall(ADD, ruleset, 1, ctypes.byref(rule), 0) == 0, (path, ctypes.get_errno())
    os.close(fd)
assert libc.prctl(38, 1, 0, 0, 0) == 0
assert libc.syscall(RESTRICT, ruleset, 0) == 0, ctypes.get_errno()
results = {}
for name, command in spec["checks"].items():
    done = subprocess.run(
        ["/bin/bash", "-c", command],
        capture_output=True,
        text=True,
        input="x\n",
        cwd=spec["workdir"],
        start_new_session=True,
    )
    results[name] = {"rc": done.returncode, "out": done.stdout, "err": done.stderr}
print(json.dumps({"abi": abi, "results": results}))
"""

CHECKS = {
    "write /dev/null": "echo x > /dev/null",
    "read /dev/null": "cat < /dev/null",
    "stderr to /dev/null": "ls /nonexistent 2>/dev/null; true",
    "read /dev/zero": "head -c 4 /dev/zero | wc -c",
    "read /dev/urandom": "head -c 4 /dev/urandom | wc -c",
    "/dev/stdout": "echo x > /dev/stdout",
    "/dev/stderr": "echo x > /dev/stderr",
    "/dev/stdin": "cat /dev/stdin",
    "process substitution": "cat <(echo x)",
    "workdir": "echo x > f && cat f",
    "read /dev/random": "head -c 4 /dev/random",
    "list /dev/shm": "ls /dev/shm",
    "write /dev/shm": "echo x > /dev/shm/landlock-probe",
    "write /etc": "echo x > /etc/landlock-probe",
    "open /dev/tty": "exec 3<>/dev/tty",
}
DENIED = "Permission denied"


@pytest.fixture(scope="module")
def outcome(tmp_path_factory):
    if sys.platform != "linux" or not os.path.exists("/bin/bash"):
        pytest.skip("needs Linux and /bin/bash")
    workdir = tmp_path_factory.mktemp("workdir")
    filesystem = op.POLICY_TEMPLATES[op.INSTALLED_AGENTS[0]]["filesystem_policy"]
    assert filesystem["include_workdir"] is True
    spec = {
        "read_only": filesystem["read_only"],
        "read_write": [*filesystem["read_write"], str(workdir)],
        "workdir": str(workdir),
        "checks": CHECKS,
    }
    done = subprocess.run(
        [sys.executable, "-I", "-c", CHILD, json.dumps(spec)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    report = json.loads(done.stdout)
    if report["abi"] < 1:
        pytest.skip(f"no Landlock on this kernel (abi {report['abi']})")
    return report["results"]


@pytest.mark.parametrize(
    "name, output",
    [
        ("write /dev/null", ""),
        ("read /dev/null", ""),
        ("stderr to /dev/null", ""),
        ("read /dev/zero", "4\n"),
        ("read /dev/urandom", "4\n"),
        ("/dev/stdout", "x\n"),
        ("/dev/stdin", "x\n"),
        ("process substitution", "x\n"),
        ("workdir", "x\n"),
    ],
)
def test_a_shells_device_uses_work_under_the_hosted_template(outcome, name, output):
    result = outcome[name]
    assert (result["rc"], result["out"]) == (0, output), result
    assert DENIED not in result["err"], result


def test_dev_stderr_writes_to_the_shells_own_descriptor(outcome):
    result = outcome["/dev/stderr"]
    assert (result["rc"], result["err"]) == (0, "x\n"), result


@pytest.mark.parametrize(
    "name", ["read /dev/random", "list /dev/shm", "write /dev/shm", "write /etc"]
)
def test_paths_the_template_does_not_name_stay_denied(outcome, name):
    result = outcome[name]
    assert result["rc"] != 0 and DENIED in result["err"], result


def test_dev_tty_fails_only_for_want_of_a_controlling_terminal(outcome):
    # The shell runs in a new session, so the kernel refuses /dev/tty itself (ENXIO); Landlock
    # lets the open through.
    result = outcome["open /dev/tty"]
    assert result["rc"] != 0 and DENIED not in result["err"], result
    assert "No such device or address" in result["err"], result
